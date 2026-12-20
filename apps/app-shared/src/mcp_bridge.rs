//! AI MCP 桥接:把运维面板能力注册为 MCP tools(feature `mcp`,面板工具随 `panel` 联动)。
//!
//! ## 为什么桥接层住在 app-shared 而不是 xorevia-panel
//!
//! `xorevia-mcp` 是通用协议组件(不认识"面板");`xorevia-panel` 是面板能力本身。
//! "面板能力 → MCP 工具"的映射属于**装配决策**,与"哪些端点挂进 /api"同级,
//! 因此与装配层同住:feature `mcp` 编译进 MCP 端点,feature `panel` 决定
//! 面板工具是否注册——两者独立裁剪,交集就是实际暴露面。
//!
//! ## 安全口径
//!
//! 所有工具与面板 HTTP 端点走**同一道闸门**:`xorevia::panel::files::{validate_abs,
//! is_protected_root}`(2026-11-12 提为 pub,专门为此)与 `Site::validate`。
//! write/rename 的保护根检查与 delete 的递归删除语义在 2026-11-15 逐条补齐到
//! 与面板 files.rs 一致——此前 write/rename 只有 validate_abs,模块文档声称
//! 的"同一道闸门"对这两条工具并不成立,少一条检查就是一条绕过面板的旁路。
//! 端点本身的回环守卫在 `xorevia_mcp::Mcp::handle` 内部(fail-closed),
//! 与 PanelGuard 同源三要点。**没有**新增任何绕过面板闸门的路径。
//!
//! ## 边界
//!
//! 监控历史(`monitor.history`)需要环形缓冲的快照访问器,本轮未暴露
//! (只提供 `monitor_status` 报告采样器状态);工具集后续按需扩充。

use xorevia::mcp::{Mcp, Tool};
use serde_json::json;
use std::sync::Arc;

/// 构建 MCP 服务端:独立版挂 `/api/mcp`。
///
/// `mcp_token` 是 MCP **自己的** Bearer 令牌（`[mcp].token`）：面板在
/// 2026-11-28 改成"账号 + 会话 Cookie"之后，AI 客户端这条没有浏览器的路
/// 不能跟着走 Cookie，因此保留独立令牌。装配层默认关闭 MCP，显式开启时该
/// 参数必须非空；空白令牌在 `build_with` 已拒绝，单独使用本组件时
/// `Mcp::with_token` 也会拒绝空白令牌。
///
/// `panel_enabled` 必须与 `[panel] enabled` 同源:面板工具是**面板能力的镜像**,
/// 关掉面板却留着 `files_write`/`files_delete` 等于配置开关说谎。
///
/// 无 `panel` feature 时只返回带说明的裸服务端(工具清单为空,initialize 照常可用)。
pub fn server(mcp_token: Option<&str>, panel_enabled: bool) -> Mcp {
    server_with_hosts(mcp_token, panel_enabled, &[])
}

/// 带 Host/Origin 白名单的 MCP 装配入口；白名单与面板共用同一份配置。
pub fn server_with_hosts(
    mcp_token: Option<&str>,
    panel_enabled: bool,
    allowed_hosts: &[String],
) -> Mcp {
    let mut mcp = Mcp::new("xorevia")
        .version(env!("CARGO_PKG_VERSION"))
        .instructions(
            "Xorevia 服务器的运维 MCP。tools 直接映射管理面板能力(系统/文件/站点);\
             所有文件工具与面板 HTTP 端点共用同一套路径校验与保护根闸门。",
        )
        .session_ttl(std::time::Duration::from_secs(30 * 60))
        .with_allowed_hosts(allowed_hosts.to_vec());
    #[cfg(feature = "panel")]
    {
        if panel_enabled {
            mcp = panel_tools(mcp);
        }
    }
    // 令牌放在工具注册之后:with_token 只是字段赋值,顺序无语义,
    // 但"这道令牌管住整个工具面"必须在最后的对象上生效。
    match mcp_token {
        Some(t) => mcp.with_token(Arc::from(t)),
        None => mcp,
    }
}

/// 面板能力 → MCP 工具(feature `panel` 编译时)。
#[cfg(feature = "panel")]
fn panel_tools(mcp: Mcp) -> Mcp {
    use xorevia::panel::{sites, system};

    // ---- 系统 ----
    let mcp = mcp.tool(Tool::new(
        "system_overview",
        "一屏系统总览:主机名 / CPU 采样 / 内存 / 磁盘 / 网络 / 进程榜(前 10)",
        Arc::new(|_args| {
            Box::pin(async move {
                Ok(json!({
                    "hostname": system::hostname(),
                    "cpu": system::sample_cpu(),
                    "memory": system::sample_mem(),
                    "disks": system::sample_disks(),
                    "net": system::sample_net(),
                    "top_processes": system::top_processes(10),
                }))
            })
        }),
    ));

    // ---- 文件(与面板同一道闸门)----
    let mcp = mcp.tool(Tool::new(
        "files_list",
        "列目录(绝对路径;与面板 files/list 同闸门)",
        Arc::new(|args| {
            Box::pin(async move { files_tool::list(args["path"].as_str().unwrap_or_default()) })
        }),
    ));
    let mcp = mcp.tool(Tool::new(
        "files_read",
        "读文本文件(绝对路径,上限 2 MiB,二进制拒绝)",
        Arc::new(|args| {
            Box::pin(async move { files_tool::read(args["path"].as_str().unwrap_or_default()) })
        }),
    ));
    let mcp = mcp.tool(Tool::new(
        "files_write",
        "写文本文件(JSON: path / content)",
        Arc::new(|args| {
            Box::pin(async move {
                let raw = args["path"].as_str().unwrap_or_default();
                let content = args["content"].as_str().unwrap_or_default();
                files_tool::write(raw, content)
            })
        }),
    ));
    let mcp = mcp.tool(Tool::new(
        "files_rename",
        "重命名/移动(JSON: from / to;目标已存在拒绝)",
        Arc::new(|args| {
            Box::pin(async move {
                files_tool::rename(
                    args["from"].as_str().unwrap_or_default(),
                    args["to"].as_str().unwrap_or_default(),
                )
            })
        }),
    ));
    let mcp = mcp.tool(Tool::new(
        "files_delete",
        "删除(JSON: paths[];整批先验后删,受保护根拒绝)",
        Arc::new(|args| {
            Box::pin(async move {
                let paths: Vec<String> = args["paths"]
                    .as_array()
                    .map(|a| {
                        a.iter()
                            .filter_map(|v| v.as_str().map(String::from))
                            .collect()
                    })
                    .unwrap_or_default();
                files_tool::delete(&paths)
            })
        }),
    ));

    // ---- 站点 ----
    let mcp = mcp.tool(Tool::new(
        "sites_list",
        "列出全部站点配置",
        Arc::new(|_args| Box::pin(async move { Ok(json!({ "sites": sites::snapshot() })) })),
    ));
    let mcp = mcp.tool(Tool::new(
        "sites_create",
        "创建站点(JSON 即 Site: name/domains/listen/kind/root|upstream)",
        Arc::new(|args| Box::pin(async move { sites_tool::create(args) })),
    ));
    let mcp = mcp.tool(Tool::new(
        "sites_delete",
        "删除站点(JSON: name)",
        Arc::new(|args| {
            Box::pin(async move { sites_tool::remove(args["name"].as_str().unwrap_or_default()) })
        }),
    ));
    let mcp = mcp.tool(Tool::new(
        "sites_toggle",
        "启停站点(JSON: name;只翻 enabled,生效需重启)",
        Arc::new(|args| {
            Box::pin(async move { sites_tool::toggle(args["name"].as_str().unwrap_or_default()) })
        }),
    ));

    // ---- 监控 ----
    mcp.tool(Tool::new(
        "monitor_status",
        "监控采样器状态(已产出点数;历史曲线访问器登记为边界)",
        Arc::new(|_args| {
            Box::pin(async move {
                Ok(json!({ "produced_samples": xorevia::panel::monitor::produced_count() }))
            })
        }),
    ))
}

/// 文件工具:闸门与面板 HTTP 端点完全一致(校验 → 保护根 → 操作)。
#[cfg(feature = "panel")]
mod files_tool {
    use xorevia::panel::files::{ensure_writable_file_target, is_protected_root, validate_abs};
    use serde_json::{Value, json};

    pub fn list(raw: &str) -> Result<Value, String> {
        let dir = validate_abs(raw).map_err(err)?;
        let md =
            std::fs::metadata(&dir).map_err(|_| err(format!("目录不存在: {}", dir.display())))?;
        if !md.is_dir() {
            return Err(err("目标不是目录"));
        }
        let mut items = Vec::new();
        for e in std::fs::read_dir(&dir)
            .map_err(|e| err(format!("读取目录失败: {e}")))?
            .flatten()
        {
            items.push(entry_json(&e.path()));
        }
        items.sort_by(|a, b| {
            let ad = a["is_dir"].as_bool().unwrap_or(false);
            let bd = b["is_dir"].as_bool().unwrap_or(false);
            bd.cmp(&ad).then(
                a["name"]
                    .as_str()
                    .unwrap_or("")
                    .cmp(b["name"].as_str().unwrap_or("")),
            )
        });
        Ok(json!({
            "path": dir.to_string_lossy(),
            "parent": dir.parent().map(|p| p.to_string_lossy().into_owned()),
            "entries": items,
            "protected_root": is_protected_root(&dir),
        }))
    }

    pub fn read(raw: &str) -> Result<Value, String> {
        const MAX: usize = 2 * 1024 * 1024;
        let file = validate_abs(raw).map_err(err)?;
        // 与面板 HTTP 端点共用同一道闸：只认普通文件 + 读取量硬封顶。
        // 旧实现先 `metadata().len()` 预检再 `std::fs::read` 一次性无上限读，
        // 字符设备（len=0）或两次 syscall 之间被追加的文件能直接把进程读爆。
        let bytes =
            xorevia::panel::files::read_file_capped(&file, MAX).map_err(|e| err(e.to_string()))?;
        let is_binary = bytes.iter().take(8192).any(|b| *b == 0);
        if is_binary {
            return Ok(json!({ "is_binary": true, "size": bytes.len() }));
        }
        Ok(json!({
            "is_binary": false,
            "content": String::from_utf8_lossy(&bytes),
            "size": bytes.len(),
        }))
    }

    pub fn write(raw: &str, content: &str) -> Result<Value, String> {
        let file = validate_abs(raw).map_err(err)?;
        // 与面板 files.rs 的 write 同一道可用性保护：把 `C:\Windows` 本身整个
        // 覆盖掉与 remove_dir_all 一样不可撤销（子目录不拦，正常运维不受影响）。
        // 这里曾漏掉这道闸——模块头声称"与面板 HTTP 端点同一道闸门"，
        // 少一条检查就是一条绕过面板的旁路。
        if is_protected_root(&file) {
            return Err(err(format!("拒绝写入受保护的根目录: {}", file.display())));
        }
        // 目标类型闸与面板 write 同一道：FIFO/设备/目录在 create 时阻塞
        // 或把数据打进设备（第九轮 W-2），一条工具调用就能挂死 tokio worker。
        ensure_writable_file_target(&file).map_err(|e| err(e.to_string()))?;
        std::fs::write(&file, content).map_err(|e| err(format!("写入失败: {e}")))?;
        Ok(json!({ "ok": true, "bytes": content.len() }))
    }

    pub fn rename(from_raw: &str, to_raw: &str) -> Result<Value, String> {
        let from = validate_abs(from_raw).map_err(err)?;
        let to = validate_abs(to_raw).map_err(err)?;
        // 与面板 files.rs 的 rename 逐条对齐：rename 原先没有任何保护根检查，
        // `/etc → /etc.bak` 在 root 下可以直接得手（Windows 系统目录多半被锁
        // 失败，Linux root 下则是真实的破坏）
        for (label, p) in [("源", &from), ("目标", &to)] {
            if is_protected_root(p) {
                return Err(err(format!(
                    "拒绝重命名受保护的根目录（{label}）: {}",
                    p.display()
                )));
            }
        }
        if !from.exists() {
            return Err(err(format!("源不存在: {}", from.display())));
        }
        if to.exists() {
            return Err(err(format!("目标已存在: {}", to.display())));
        }
        std::fs::rename(&from, &to).map_err(|e| err(format!("重命名失败: {e}")))?;
        Ok(json!({ "ok": true, "from": from.to_string_lossy(), "to": to.to_string_lossy() }))
    }

    pub fn delete(paths: &[String]) -> Result<Value, String> {
        // 与面板 files.rs 的 delete 逐条对齐：三道闸（校验 → 保护根 → 存在性），
        // 先全部验完再动手；目录删除用 remove_dir_all（面板语义），目录非空
        // 时不再"删除失败后人工善后"
        let mut targets = Vec::with_capacity(paths.len());
        for raw in paths {
            let p = validate_abs(raw).map_err(err)?;
            if is_protected_root(&p) {
                return Err(err(format!("拒绝删除受保护的根目录: {}", p.display())));
            }
            if !p.exists() {
                return Err(err(format!("不存在: {}", p.display())));
            }
            targets.push(p);
        }
        let mut removed = 0usize;
        for p in &targets {
            let md = std::fs::symlink_metadata(p);
            let is_dir = md.as_ref().map(|m| m.is_dir()).unwrap_or(false);
            let n = if is_dir {
                std::fs::remove_dir_all(p)
            } else {
                std::fs::remove_file(p)
            };
            n.map_err(|e| err(format!("删除 {} 失败: {e}", p.display())))?;
            removed += 1;
        }
        Ok(json!({ "ok": true, "removed": removed }))
    }

    fn entry_json(p: &std::path::Path) -> Value {
        let md = std::fs::metadata(p).ok();
        json!({
            "name": p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default(),
            "is_dir": md.as_ref().is_some_and(|m| m.is_dir()),
            "size": md.as_ref().map(|m| m.len()).unwrap_or(0),
        })
    }

    /// 统一把面板错误转成 MCP 工具的业务错误(isError=true 的文本)。
    fn err(e: impl std::fmt::Display) -> String {
        e.to_string()
    }
}

/// 文件工具的保护根闸门测试(feature `panel`)。
///
/// 纯词法检查(与面板 files.rs 同源),不起服务器、不碰受保护根本身——
/// 拒绝发生在任何磁盘操作之前。路径按平台选:盘符路径只在 Windows 上
/// 是绝对路径,`/etc` 只在 Unix 上是,断言必须放在能走到保护根闸的平台
/// 分支里(与 xorevia-panel 自身测试同构)。
#[cfg(all(test, feature = "panel"))]
mod files_gate_tests {
    use super::files_tool;

    #[test]
    fn write_to_protected_root_is_refused() {
        // 与面板 HTTP write 的同一道闸：覆盖 `C:\Windows` 本身不可撤销
        #[cfg(windows)]
        for p in ["C:\\Windows", "C:\\Program Files"] {
            let e = files_tool::write(p, "boom").unwrap_err();
            assert!(
                e.contains("受保护的根目录"),
                "{p:?} 必须被保护根闸拒绝，实际 {e}"
            );
        }
        #[cfg(not(windows))]
        for p in ["/etc", "/usr"] {
            let e = files_tool::write(p, "boom").unwrap_err();
            assert!(
                e.contains("受保护的根目录"),
                "{p:?} 必须被保护根闸拒绝，实际 {e}"
            );
        }
    }

    #[test]
    fn rename_of_protected_root_is_refused_for_both_ends() {
        // 源受保护：把系统根本身改名 = 破坏它
        // 目标受保护：把别的东西改名覆盖到系统根上
        // （与面板 rename 逐条对齐：源/目标两端都过保护根闸）
        #[cfg(windows)]
        {
            let e = files_tool::rename("C:\\Windows", "C:\\Windows.bak").unwrap_err();
            assert!(e.contains("（源）"), "源端必须被拒，实际 {e}");
            let e = files_tool::rename("C:\\some-dir", "C:\\Windows").unwrap_err();
            assert!(e.contains("（目标）"), "目标端必须被拒，实际 {e}");
            // 只挡根，不挡子目录：非保护根走的是存在性检查而非保护根闸
            let e = files_tool::rename("C:\\definitely-nope", "C:\\Windows\\sub").unwrap_err();
            assert!(e.contains("源不存在"), "非保护根走存在性检查，实际 {e}");
        }
        #[cfg(not(windows))]
        {
            let e = files_tool::rename("/etc", "/etc.bak").unwrap_err();
            assert!(e.contains("（源）"), "源端必须被拒，实际 {e}");
            let e = files_tool::rename("/tmp/innocent", "/usr").unwrap_err();
            assert!(e.contains("（目标）"), "目标端必须被拒，实际 {e}");
            let e = files_tool::rename("/definitely-nope", "/etc/nginx").unwrap_err();
            assert!(e.contains("源不存在"), "非保护根走存在性检查，实际 {e}");
        }
    }

    #[test]
    fn delete_keeps_protected_root_gate_and_panel_semantics() {
        #[cfg(windows)]
        let cases = [r"C:\Windows", r"C:\ProgramData"];
        #[cfg(not(windows))]
        let cases = ["/etc", "/usr"];
        for p in cases {
            let e = files_tool::delete(&[p.to_string()]).unwrap_err();
            assert!(e.contains("受保护的根目录"), "{p:?} 实际 {e}");
        }
    }

    #[test]
    fn write_still_works_outside_protected_roots() {
        // 证明补的闸没有误伤正常路径：临时目录里写读删一轮
        let path =
            std::env::temp_dir().join(format!("xorevia-mcp-bridge-probe-{}.txt", std::process::id()));
        let raw = path.to_string_lossy().into_owned();
        let written = files_tool::write(&raw, "probe").expect("临时目录写入应通过");
        assert_eq!(written["bytes"], 5);
        let content = std::fs::read_to_string(&path).expect("写盘内容可读回");
        assert_eq!(content, "probe");
        std::fs::remove_file(&path).expect("清理探针文件");
    }
}

/// 站点工具:与面板同用 `Site::validate` 与同一个 store 单例。
#[cfg(feature = "panel")]
mod sites_tool {
    use xorevia::panel::sites::{self, Site};
    use serde_json::{Value, json};

    pub fn create(args: Value) -> Result<Value, String> {
        let site: Site =
            serde_json::from_value(args).map_err(|e| format!("站点配置不合法: {e}"))?;
        site.validate().map_err(|e| e.to_string())?;
        let name = site.name.clone();
        let shared = sites::shared();
        let mut store = shared.lock().expect("站点库 poisoned");
        // 与面板 REST `create_target` 的 409 语义一致：AI 工具不能借 insert
        // 静默改写同名站点的 root/upstream（那等于绕过操作者确认改配置）。
        if store.contains_key(&name) {
            return Err(format!("站点已存在: {name}"));
        }
        store.insert(name.clone(), site);
        Ok(json!({ "ok": true, "name": name }))
    }

    pub fn remove(name: &str) -> Result<Value, String> {
        match sites::shared()
            .lock()
            .expect("站点库 poisoned")
            .remove(name)
        {
            Some(_) => Ok(json!({ "ok": true, "name": name })),
            None => Err(format!("站点不存在: {name}")),
        }
    }

    pub fn toggle(name: &str) -> Result<Value, String> {
        let shared = sites::shared();
        let mut store = shared.lock().expect("站点库 poisoned");
        match store.get_mut(name) {
            Some(site) => {
                site.enabled = !site.enabled;
                let now = site.enabled;
                Ok(json!({ "ok": true, "enabled": now }))
            }
            None => Err(format!("站点不存在: {name}")),
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn create_does_not_silently_overwrite_an_existing_site() {
            let name = format!(
                "mcp-duplicate-{}",
                std::time::UNIX_EPOCH.elapsed().unwrap().as_nanos()
            );
            let _ = remove(&name);
            let root = std::env::temp_dir();
            let args = |listen: u16| {
                json!({
                    "name": name,
                    "listen": listen,
                    "kind": "static",
                    "root": root.to_string_lossy(),
                })
            };
            create(args(18_080)).expect("首次创建应成功");
            let err = create(args(18_081)).expect_err("同名第二次创建必须拒绝");
            assert!(err.contains("站点已存在"), "{err}");
            let saved = sites::shared()
                .lock()
                .expect("站点库 poisoned")
                .get(&name)
                .expect("原站点仍在")
                .clone();
            assert_eq!(saved.listen, 18_080, "失败的创建不得覆盖原配置");
            remove(&name).expect("清理测试站点");
        }
    }
}
