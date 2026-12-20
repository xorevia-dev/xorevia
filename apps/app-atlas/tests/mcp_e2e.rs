//! MCP 端点全栈集成测试:起真实服务器,验证「initialize 握手 / tools 发现 / 面板工具调用」。
//!
//! 客户端为测试专用的极简阻塞 HTTP/1.1 实现(不复用框架代码,见 12 代码约定);
//! MCP 会话头(`Mcp-Session-Id`)按大小写不敏感方式从响应头提取。
#![cfg(all(feature = "mcp", feature = "panel"))]

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

use xorevia::Shutdown;
use xorevia::prelude::*;

struct Srv {
    addr: SocketAddr,
    shutdown: Shutdown,
}

/// MCP 端点默认关闭（`AssemblyConfig` 契约：显式开启必须配非空白 `[mcp].token`）。
/// 本夹具显式开启 panel + MCP，所有请求带 MCP 自己的 Bearer 头（见 [`post`]）。
/// 面板的账号体系与 MCP 无关：这里开 panel 只是为了注册面板工具。
const TOKEN: &str = "e2e-mcp-token";

impl Srv {
    async fn start() -> Srv {
        set_level(Level::Error);
        let gov = xorevia_app_shared::AssemblyConfig {
            panel_enabled: Some(true),
            mcp_enabled: Some(true),
            mcp_token: xorevia_app_shared::SecretToken::new(Some(TOKEN.into())),
            // 面板账号库是进程级单例：给个临时路径，别在仓库里留文件
            panel_db: Some(
                std::env::temp_dir().join(format!("xorevia-atlas-mcp-{}.db", std::process::id())),
            ),
            panel_setup_token: xorevia_app_shared::SecretToken::new(Some(
                "atlas-panel-setup-token".into(),
            )),
            ..xorevia_app_shared::AssemblyConfig::default()
        };
        let app = xorevia_app_shared::build_with(
            xorevia_app_atlas::AppState::new(),
            xorevia_app_shared::StaticMode::Disabled,
            xorevia_app_atlas::SERVICE_NAME,
            &gov,
        )
        .listen("127.0.0.1:0".parse::<SocketAddr>().expect("监听地址"));
        let shutdown = app.shutdown();
        let probe = app.clone();
        let join = tokio::spawn(app.run());
        for _ in 0..400 {
            if let Some(a) = probe.bound_addresses().first()
                && tokio::net::TcpStream::connect(a).await.is_ok()
            {
                return Srv { addr: *a, shutdown };
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        drop(join);
        panic!("合并版发行版未就绪");
    }
}

impl Drop for Srv {
    fn drop(&mut self) {
        self.shutdown.trigger();
    }
}

/// 裸 socket POST(阻塞;服务器端在回环,延迟可忽略)。
fn post(addr: SocketAddr, path: &str, body: &str, session: Option<&str>) -> (u16, Vec<(String, String)>, serde_json::Value) {
    let mut s = TcpStream::connect(addr).expect("连接");
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let session_line = session
        .map(|v| format!("mcp-session-id: {v}\r\n"))
        .unwrap_or_default();
    write!(
        s,
        "POST {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nAuthorization: Bearer {TOKEN}\r\n{session_line}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
    let mut buf = Vec::new();
    let _ = s.read_to_end(&mut buf);
    let split = find(&buf, b"\r\n\r\n").expect("响应头完整");
    let head = String::from_utf8_lossy(&buf[..split]).into_owned();
    let mut lines = head.lines();
    let status: u16 = lines
        .next()
        .unwrap()
        .split(' ')
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let headers: Vec<(String, String)> = lines
        .filter_map(|l| {
            l.split_once(':')
                .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string()))
        })
        .collect();
    let body = serde_json::from_slice(&buf[split + 4..]).unwrap_or(serde_json::Value::Null);
    (status, headers, body)
}

/// 手写子序列查找(测试专用,性能无所谓)。
fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    (0..hay.len().checked_sub(needle.len())? + 1).find(|&i| &hay[i..i + needle.len()] == needle)
}

fn session_of(headers: &[(String, String)]) -> Option<String> {
    headers
        .iter()
        .find(|(k, _)| k == "mcp-session-id")
        .map(|(_, v)| v.clone())
}

fn rpc(id: u64, method: &str, params: &str) -> String {
    let params = if params.is_empty() { "{}".to_string() } else { params.to_string() };
    format!(r#"{{"jsonrpc":"2.0","id":{id},"method":"{method}","params":{params}}}"#)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn initialize_handshake_issues_a_session_and_negotiates() {
    let srv = Srv::start().await;
    let (status, headers, body) = post(srv.addr, "/api/mcp", &rpc(1, "initialize", r#"{"protocolVersion":"2025-06-18"}"#), None);
    assert_eq!(status, 200);
    assert_eq!(body["result"]["protocolVersion"], "2025-06-18");
    assert_eq!(body["result"]["serverInfo"]["name"], "xorevia");
    assert!(
        body["result"]["capabilities"]["tools"].is_object(),
        "必须宣告 tools 能力面: {body}"
    );
    let sid = session_of(&headers).expect("initialize 必须颁发 Mcp-Session-Id");
    assert!(!sid.is_empty());

    // 客户端确认通知 → 202 无体(通知不带 id)
    let (status, _, body) = post(
        srv.addr,
        "/api/mcp",
        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
        Some(&sid),
    );
    assert_eq!(status, 202);
    assert_eq!(body, serde_json::Value::Null);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tools_list_exposes_the_panel_tools() {
    let srv = Srv::start().await;
    let (_, headers, _) = post(srv.addr, "/api/mcp", &rpc(1, "initialize", r#"{"protocolVersion":"2025-06-18"}"#), None);
    let sid = session_of(&headers).expect("会话头");

    let (status, _, body) = post(srv.addr, "/api/mcp", &rpc(2, "tools/list", ""), Some(&sid));
    assert_eq!(status, 200);
    let names: Vec<&str> = body["result"]["tools"]
        .as_array()
        .expect("tools 数组")
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    for expected in [
        "system_overview",
        "files_list",
        "files_read",
        "files_write",
        "files_rename",
        "files_delete",
        "sites_list",
        "sites_create",
        "sites_delete",
        "sites_toggle",
        "monitor_status",
    ] {
        assert!(names.contains(&expected), "面板工具 {expected} 必须在 tools 清单里: {names:?}");
    }

    // 无会话调用必须 404(spec:过期/未知会话 → 客户端重新 initialize)
    let (status, _, body) = post(srv.addr, "/api/mcp", &rpc(3, "tools/list", ""), None);
    assert_eq!(status, 404);
    assert_eq!(body, serde_json::Value::Null);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tools_call_runs_the_panel_tools_end_to_end() {
    let srv = Srv::start().await;
    let (_, headers, _) = post(srv.addr, "/api/mcp", &rpc(1, "initialize", r#"{"protocolVersion":"2025-06-18"}"#), None);
    let sid = session_of(&headers).unwrap();

    // 系统总览:走面板同一套采集函数
    let (status, _, body) = post(srv.addr, "/api/mcp", &rpc(2, "tools/call", r#"{"name":"system_overview","arguments":{}}"#), Some(&sid));
    assert_eq!(status, 200);
    assert_eq!(body["result"]["isError"], false);
    let text = body["result"]["content"][0]["text"].as_str().unwrap();
    assert!(text.contains("hostname"), "总览应包含 hostname 字段: {text}");

    // 站点清单(空库起步,返回空数组而不是错误)
    let (status, _, body) = post(srv.addr, "/api/mcp", &rpc(3, "tools/call", r#"{"name":"sites_list","arguments":{}}"#), Some(&sid));
    assert_eq!(status, 200);
    assert_eq!(body["result"]["isError"], false);
    assert!(body["result"]["content"][0]["text"].as_str().unwrap().contains("\"sites\""));

    // 文件读取不存在的路径 → 工具业务错误(isError=true),不是协议错误
    let (status, _, body) = post(
        srv.addr,
        "/api/mcp",
        &rpc(4, "tools/call", r#"{"name":"files_read","arguments":{"path":"/definitely/not/here.txt"}}"#),
        Some(&sid),
    );
    assert_eq!(status, 200);
    assert_eq!(body["result"]["isError"], true);

    // 未知工具 → 协议错误 -32602
    let (status, _, body) = post(srv.addr, "/api/mcp", &rpc(5, "tools/call", r#"{"name":"nope","arguments":{}}"#), Some(&sid));
    assert_eq!(status, 200);
    assert_eq!(body["error"]["code"], -32602);
}
