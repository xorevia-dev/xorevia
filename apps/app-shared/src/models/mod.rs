//! DTO：请求/响应结构体。全部实现 `Serialize`/`Deserialize`，
//! 由框架的 `Json` / `Query` / `Path` 提取器直接消费。

use serde::{Deserialize, Serialize};

/// 分页查询参数（`?page=1&limit=20&keyword=abc`）。
#[derive(Debug, Clone, Deserialize)]
pub struct PageQuery {
    /// 页码，从 1 开始
    #[serde(default = "default_page")]
    pub page: u32,
    /// 每页条数（上限 200，超出会被裁剪）
    #[serde(default = "default_limit")]
    pub limit: u32,
    /// 可选关键字
    #[serde(default)]
    pub keyword: Option<String>,
}

fn default_page() -> u32 {
    1
}
fn default_limit() -> u32 {
    20
}

/// 页码上限：`offset = (page-1) * limit` 中 `page` 是客户端可控的 `u32`，
/// 32 位目标上 `u32::MAX` 级页码会让乘法溢出（debug panic / release 回绕成
/// 错误 offset）。100 万页 × 每页 200 条 = 2 亿条，真实数据集到不了这个深度，
/// 超出即等价于"页码越界返回空页"。
const MAX_PAGE: u32 = 1_000_000;

/// 关键字截断上限（字节）：匹配逻辑会对 keyword 与每条记录各做一次
/// `to_lowercase()`（`services::user::list`），超长关键字是纯 CPU/内存放大；
/// URI 长度上限只是间接约束且依赖连接层配置，在入口统一收口。
const MAX_KEYWORD_BYTES: usize = 256;

impl PageQuery {
    /// 归一化后的分页参数。
    pub fn normalized(&self) -> (u32, u32) {
        let page = self.page.clamp(1, MAX_PAGE);
        let limit = self.limit.clamp(1, 200);
        (page, limit)
    }

    /// 起始下标。
    pub fn offset(&self) -> usize {
        let (page, limit) = self.normalized();
        // 页码已被 MAX_PAGE 夹紧（32 位上乘积也远小于 usize::MAX）；
        // saturating_mul 是纵深防御：上限将来若被调大，宁可给一个大
        // offset 让分页返回空页，也不在 32 位 debug 构建里 panic。
        (page as usize - 1).saturating_mul(limit as usize)
    }

    /// 关键字（按字节截断到 [`MAX_KEYWORD_BYTES`]，落在 UTF-8 字符边界上）。
    pub fn keyword_truncated(&self) -> Option<&str> {
        let k = self.keyword.as_deref()?;
        let mut end = k.len().min(MAX_KEYWORD_BYTES);
        while end > 0 && !k.is_char_boundary(end) {
            end -= 1;
        }
        Some(&k[..end])
    }
}

/// 分页响应包装。
#[derive(Debug, Serialize)]
pub struct Page<T> {
    pub items: Vec<T>,
    pub page: u32,
    pub limit: u32,
    pub total: u64,
    pub pages: u32,
}

impl<T> Page<T> {
    pub fn new(items: Vec<T>, page: u32, limit: u32, total: u64) -> Page<T>
    where
        T: Sized,
    {
        let pages = if limit == 0 {
            0
        } else {
            total.div_ceil(limit as u64) as u32
        };
        Page {
            items,
            page,
            limit,
            total,
            pages,
        }
    }
}

/// 用户实体。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct User {
    pub id: u64,
    pub name: String,
    pub email: String,
    /// 角色：admin / member / guest
    #[serde(default = "default_role")]
    pub role: String,
    pub created_at_ms: u64,
}

fn default_role() -> String {
    "member".to_string()
}

/// 创建用户请求体。
#[derive(Debug, Clone, Deserialize)]
pub struct CreateUser {
    pub name: String,
    pub email: String,
    #[serde(default)]
    pub role: Option<String>,
}

/// 更新用户请求体（字段可选，仅覆盖提供的字段）。
#[derive(Debug, Clone, Deserialize)]
pub struct UpdateUser {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub role: Option<String>,
}

/// 统一 API 响应外壳（前端可稳定解析 `ok` / `error`）。
#[derive(Debug, Serialize)]
pub struct ApiResult<T: Serialize> {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<T>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl<T: Serialize> ApiResult<T> {
    pub fn done(data: T) -> ApiResult<T> {
        ApiResult {
            ok: true,
            data: Some(data),
            error: None,
        }
    }

    /// 骨架预留：业务需要“正常响应里带错误语义”时使用（多数场景直接用 `AppError`）。
    #[allow(dead_code)]
    pub fn failed(msg: impl Into<String>) -> ApiResult<T> {
        ApiResult {
            ok: false,
            data: None,
            error: Some(msg.into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn page_query_defaults_and_clamp() {
        let q: PageQuery = serde_json::from_str("{}").unwrap();
        assert_eq!(q.normalized(), (1, 20));
        let q2: PageQuery = serde_json::from_str(r#"{"page":0,"limit":9999}"#).unwrap();
        assert_eq!(q2.normalized(), (1, 200));
        assert_eq!(q2.offset(), 0);
        let q3: PageQuery = serde_json::from_str(r#"{"page":3,"limit":10}"#).unwrap();
        assert_eq!(q3.offset(), 20);
    }

    #[test]
    fn absurd_page_number_is_capped_not_overflowed() {
        // 32 位目标上 `(u32::MAX-1)*200` 会溢出；页码夹紧后 offset 是
        // 一个大而合法的值（分页返回空页），任何平台都不 panic。
        let q: PageQuery = serde_json::from_str(r#"{"page":4294967295,"limit":200}"#).unwrap();
        assert_eq!(q.normalized(), (MAX_PAGE, 200));
        assert_eq!(q.offset(), (MAX_PAGE as usize - 1) * 200);
    }

    #[test]
    fn keyword_truncation_respects_char_boundaries() {
        // 纯 ASCII：按字节截断
        let q: PageQuery =
            serde_json::from_str(&format!(r#"{{"keyword":"{}"}}"#, "a".repeat(300))).unwrap();
        assert_eq!(q.keyword_truncated().unwrap().len(), MAX_KEYWORD_BYTES);

        // 中文 3 字节/字符：256 不在字符边界上，必须退到 255，不 panic
        let zh = "汉".repeat(200); // 600 字节
        let q: PageQuery = serde_json::from_str(&format!(r#"{{"keyword":"{zh}"}}"#)).unwrap();
        let got = q.keyword_truncated().unwrap();
        assert!(got.len() <= MAX_KEYWORD_BYTES);
        assert!(got.len() >= MAX_KEYWORD_BYTES - 2);
        assert!(zh.starts_with(got), "截断结果必须是原串前缀");

        // 短关键字原样返回
        let q: PageQuery = serde_json::from_str(r#"{"keyword":"ab"}"#).unwrap();
        assert_eq!(q.keyword_truncated(), Some("ab"));
        // 缺省返回 None
        let q: PageQuery = serde_json::from_str("{}").unwrap();
        assert_eq!(q.keyword_truncated(), None);
    }

    #[test]
    fn page_math() {
        let p: Page<u32> = Page::new(vec![1, 2], 1, 20, 45);
        assert_eq!(p.pages, 3);
        let json = serde_json::to_string(&p).unwrap();
        assert!(json.contains("\"total\":45"), "{json}");
    }

    #[test]
    fn api_result_shape() {
        let ok = ApiResult::done("x");
        let json = serde_json::to_string(&ok).unwrap();
        assert!(json.contains("\"ok\":true"), "{json}");
        assert!(!json.contains("error"), "{json}");
        let bad: ApiResult<&str> = ApiResult::failed("boom");
        let json = serde_json::to_string(&bad).unwrap();
        assert!(json.contains("\"error\":\"boom\""), "{json}");
    }
}
