//! 站点管理：虚拟主机 CRUD（对标宝塔"网站"、1Panel"网站"）。
//!
//! ## 一个站点是什么
//!
//! 面板里的"站点"= **一条对外可访问的 HTTP 服务配置**，由四件事决定：
//!
//! | 字段 | 含义 | 例子 |
//! |------|------|------|
//! | `name` | 面板内的唯一标识（也是配置键） | `blog` |
//! | `domains` | 绑定的域名列表 | `["blog.example.com"]` |
//! | `listen` | 监听端口 | `8080` |
//! | `kind` | 服务类型：静态目录 / 反向代理 | `Static` / `Proxy` |
//!
//! 静态站点额外有 `root`（磁盘目录），代理站点额外有 `upstream`（上游地址）。
//!
//! ## 为什么第一版只做"配置管理"而不做"真正起服务"
//!
//! 真正起多个站点需要：多端口监听、按 Host 分发、每个站点独立的静态/代理规则。
//!  Xorevia 内核已经具备这些能力（多 `listen`、`Router` 的 Host 分发待补），
//! 但把"面板 CRUD"和"真的把站点跑起来"分成两步是有意为之：
//!
//! 1. **先有可管理的配置**，才有可观测的状态（启停、日志、统计）；
//! 2. 面板最容易出的安全事故是"配置写了但没生效"或"删了但进程还在跑"——
//!    分两步能让每一步都有明确的状态机，而不是把复杂度堆在一处。
//!
//! 当前版本：站点配置可增删改查，`enabled` 字段表达"是否应在下一轮装配时生效"。
//! **配置变更需要重启进程才生效**（本项目没有热更新，这是已登记的缺口，
//! 见 agent/13 §A；面板会在 UI 上明确提示"需重启生效"而不是假装已生效）。

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};

use serde::{Deserialize, Serialize};
use serde_json::json;

use xorevia_core::error::{AppError, Result};
use xorevia_handler::{Json, Payload, RawRequest};

/// 站点类型。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SiteKind {
    /// 静态目录托管（对应 Xorevia 的 `ServeDir`）
    Static,
    /// 反向代理（对应未接线的 `xorevia-proxy`，当前只存配置）
    Proxy,
}

/// 一个站点的完整配置。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Site {
    /// 面板内唯一名（同时是配置键）
    pub name: String,
    /// 绑定的域名（空表示"未绑定域名，仅端口访问"）
    #[serde(default)]
    pub domains: Vec<String>,
    /// 监听端口
    pub listen: u16,
    /// 类型
    pub kind: SiteKind,
    /// 静态站点的磁盘根（绝对路径；`Proxy` 时为 `None`）
    #[serde(default)]
    pub root: Option<String>,
    /// 代理站点的上游（`http://host:port`；`Static` 时为 `None`）
    #[serde(default)]
    pub upstream: Option<String>,
    /// 是否启用
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// 创建时间（毫秒时间戳）
    #[serde(default)]
    pub created_ms: u64,
}

fn default_true() -> bool {
    true
}

impl Site {
    /// 自校验：面板绝不让一个**语义上不可能工作**的配置落库。
    ///
    /// 宝塔/1Panel 都允许保存"看着对但跑不起来"的配置，结果是把问题推到运行时。
    /// 这里选择在写入时就拒绝 —— 宁可让用户当场改对。
    ///
    /// `pub(crate)` 而不是 `pub`：它是实现细节，不进公开 API；但测试要直调它
    /// （不起服务器），所以对 crate 内可见。
    pub fn validate(&self) -> Result<(), AppError> {
        if self.name.is_empty() {
            return Err(AppError::BadRequest("站点名不能为空".into()));
        }
        if !self
            .name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            return Err(AppError::BadRequest(
                "站点名只允许字母、数字、- 和 _".into(),
            ));
        }
        if self.listen == 0 {
            return Err(AppError::BadRequest("端口不能为 0".into()));
        }
        match self.kind {
            SiteKind::Static => {
                let root = self
                    .root
                    .as_deref()
                    .ok_or_else(|| AppError::BadRequest("静态站点必须给 root".into()))?;
                if !std::path::Path::new(root).is_absolute() {
                    return Err(AppError::BadRequest("root 必须是绝对路径".into()));
                }
                if self.upstream.is_some() {
                    return Err(AppError::BadRequest(
                        "静态站点不应有 upstream（类型选错了？）".into(),
                    ));
                }
            }
            SiteKind::Proxy => {
                let up = self
                    .upstream
                    .as_deref()
                    .ok_or_else(|| AppError::BadRequest("代理站点必须给 upstream".into()))?;
                // 上游必须是 http(s):// 开头：不允许 file:// 这类
                if !up.starts_with("http://") && !up.starts_with("https://") {
                    return Err(AppError::BadRequest(
                        "upstream 必须是 http:// 或 https:// 开头".into(),
                    ));
                }
                if self.root.is_some() {
                    return Err(AppError::BadRequest(
                        "代理站点不应有 root（类型选错了？）".into(),
                    ));
                }
            }
        }
        Ok(())
    }
}

/// 站点仓库（进程内单例）。
///
/// 与 `AppState` 的关系：站点配置是**面板级**的，不属于某个业务请求的状态，
/// 所以放进程级单例而不是 `AppState`。这也让"两个发行版都能管站点"成立
/// （`/api/panel/sites` 在共享层，独立版与内嵌版同样能读到）。
fn store() -> &'static Arc<Mutex<HashMap<String, Site>>> {
    // 站点仓库本身就是 `Arc`：`shared()` 必须能交出**同一把锁**的句柄，
    // 否则"给将来按站点分发的预留接口"会变成另一个永远为空的单例（C-32）。
    static S: OnceLock<Arc<Mutex<HashMap<String, Site>>>> = OnceLock::new();
    S.get_or_init(|| Arc::new(Mutex::new(HashMap::new())))
}

/// 测试/预置用：塞一个站点进去。
#[cfg(test)]
pub fn insert_for_test(site: Site) {
    if let Ok(mut m) = store().lock() {
        m.insert(site.name.clone(), site);
    }
}

/// `GET /api/panel/sites` —— 列出全部站点。
pub async fn list() -> Result<Json<serde_json::Value>> {
    let sites: Vec<Site> = store()
        .lock()
        .map(|m| {
            let mut v: Vec<Site> = m.values().cloned().collect();
            // 按名字排序，让前端渲染顺序稳定（HashMap 的迭代序不稳定）
            v.sort_by(|a, b| a.name.cmp(&b.name));
            v
        })
        .unwrap_or_default();
    Ok(Json(json!({ "sites": sites })))
}

/// `GET /api/panel/sites/{name}` —— 单个站点。
pub async fn get_one(RawRequest(req): RawRequest) -> Result<Json<serde_json::Value>> {
    // `params()` 给的是 `Option<&str>`（不是 Option<String>），所以没有 `.cloned()`；
    // 用 `unwrap_or(&"")` + `to_string()` 拿到 String。
    let name = req.params().get("name").unwrap_or("").to_string();
    let found = store().lock().ok().and_then(|m| m.get(&name).cloned());
    match found {
        Some(s) => Ok(Json(json!({ "site": s }))),
        None => Err(AppError::NotFoundMsg(format!("站点不存在: {name}"))),
    }
}

/// `POST /api/panel/sites` —— 新建站点（JSON body = Site）。
///
/// 审计 L-m：站点配置决定对外暴露什么服务，成功与失败都记一行
/// （detail 取自解析出的站点本身——失败时也不丢名字）。
pub async fn create(
    Payload(body): Payload,
    RawRequest(req): RawRequest,
) -> Result<Json<serde_json::Value>> {
    let site: Site = serde_json::from_slice(&body)
        .map_err(|e| AppError::BadRequest(format!("站点配置不合法: {e}")))?;
    let detail = create_audit_detail(&site);
    let outcome = create_target(site);
    crate::audit::record(&req, "sites.create", &detail, &outcome);
    outcome
}

/// 新建站点的审计明细。
///
/// 校验失败的站点名同样会进入审计，因此必须在 `validate()` 之前净化；
/// 否则含换行/空格的非法名称仍可伪造额外字段或日志行（C-236 的 create 分支）。
fn create_audit_detail(site: &Site) -> String {
    format!(
        "name={} listen={} kind={}",
        crate::audit::safe_field(&site.name),
        site.listen,
        match site.kind {
            SiteKind::Static => "static",
            SiteKind::Proxy => "proxy",
        },
    )
}

/// 实际的建站路径（自校验 → 时间戳 → 查重 → 落库）。
fn create_target(mut site: Site) -> Result<Json<serde_json::Value>> {
    site.validate()?;
    site.created_ms = now_ms();
    let mut m = store()
        .lock()
        .map_err(|_| AppError::Internal("站点仓库锁被污染".into()))?;
    if m.contains_key(&site.name) {
        return Err(AppError::Conflict(format!("站点已存在: {}", site.name)));
    }
    m.insert(site.name.clone(), site.clone());
    Ok(Json(json!({ "ok": true, "site": site })))
}

/// `DELETE /api/panel/sites/{name}` —— 删除站点。
///
/// 审计 L-m：删除站点是配置级不可逆操作，成功与失败（不存在）都记一行。
pub async fn remove(RawRequest(req): RawRequest) -> Result<Json<serde_json::Value>> {
    let name = req.params().get("name").unwrap_or("").to_string();
    let outcome = remove_target(&name);
    crate::audit::record(
        &req,
        "sites.remove",
        &format!("name={}", crate::audit::safe_field(&name)),
        &outcome,
    );
    outcome
}

/// 实际的删站路径。
fn remove_target(name: &str) -> Result<Json<serde_json::Value>> {
    let removed = store()
        .lock()
        .map_err(|_| AppError::Internal("站点仓库锁被污染".into()))?
        .remove(name);
    match removed {
        Some(_) => Ok(Json(json!({ "ok": true }))),
        None => Err(AppError::NotFoundMsg(format!("站点不存在: {name}"))),
    }
}

/// `POST /api/panel/sites/{name}/toggle` —— 启停。
///
/// 只翻 `enabled` 字段。**不会**真的起停任何东西 —— 面板明确区分
/// "配置态"与"运行态"：没有热更新能力时，把两者混同就是在 UI 上撒谎。
///
/// 审计 L-m：启停改变"下一轮装配是否带上它"，记下翻转后的状态。
pub async fn toggle(RawRequest(req): RawRequest) -> Result<Json<serde_json::Value>> {
    let name = req.params().get("name").unwrap_or("").to_string();
    let outcome = toggle_target(&name);
    // 成功才拿得到翻转后的状态；失败（站点不存在/锁中毒）detail 只有名字
    let safe_name = crate::audit::safe_field(&name);
    let detail = match &outcome {
        Ok(j) => format!("name={safe_name} enabled={}", j.0["enabled"]),
        Err(_) => format!("name={safe_name}"),
    };
    crate::audit::record(&req, "sites.toggle", &detail, &outcome);
    outcome
}

/// 实际的启停路径。
fn toggle_target(name: &str) -> Result<Json<serde_json::Value>> {
    let mut m = store()
        .lock()
        .map_err(|_| AppError::Internal("站点仓库锁被污染".into()))?;
    let site = m
        .get_mut(name)
        .ok_or_else(|| AppError::NotFoundMsg(format!("站点不存在: {name}")))?;
    site.enabled = !site.enabled;
    let now = site.enabled;
    Ok(Json(json!({ "ok": true, "enabled": now })))
}

/// 当前毫秒时间戳。
fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// 供内嵌方/独立版读取站点配置（不只是面板 UI）。
pub fn snapshot() -> Vec<Site> {
    store()
        .lock()
        .map(|m| {
            let mut v: Vec<Site> = m.values().cloned().collect();
            v.sort_by(|a, b| a.name.cmp(&b.name));
            v
        })
        .unwrap_or_default()
}

/// 把站点仓库包成 `Arc` 供别处共享（预留：将来"按站点分发"要用）。
///
/// 必须返回 `store()` 那一份：`shared()` 里自己 `OnceLock::new` 出来的 map
/// 永远为空，且写入它的人会以为配置已经生效（C-32）。
pub fn shared() -> Arc<Mutex<HashMap<String, Site>>> {
    store().clone()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn create_audit_detail_sanitizes_invalid_name_before_validation() {
        let site = Site {
            name: "bad\nname result=ok detail=forged".into(),
            domains: Vec::new(),
            listen: 80,
            kind: SiteKind::Proxy,
            root: None,
            upstream: Some("http://127.0.0.1:8081".into()),
            enabled: true,
            created_ms: 0,
        };
        let detail = create_audit_detail(&site);
        assert!(!detail.contains('\n'), "{detail}");
        assert!(!detail.contains("result=ok"), "{detail}");
        assert!(
            detail.starts_with("name=bad_name_result_ok_detail_forged "),
            "{detail}"
        );
    }
}
