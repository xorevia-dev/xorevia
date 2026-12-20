//! xorevia_app_atlas（合并后的唯一进程发行版）全栈集成测试：起真实服务器，
//! 验证「前端托管 / 后端接口 / 治理中间件」三层装配。
//!
//! 客户端为测试专用的极简阻塞 HTTP/1.1 实现（不复用框架代码，避免自证）。

#![allow(clippy::await_holding_lock)] // test_guard serializes process-global metrics on purpose.

use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

use xorevia::Shutdown;
use xorevia::prelude::*;
use xorevia_app_atlas::AppState;

struct Srv {
    addr: SocketAddr,
    shutdown: Shutdown,
    join: Option<tokio::task::JoinHandle<std::io::Result<()>>>,
}

impl Srv {
    async fn start() -> Srv {
        set_level(Level::Error);
        Self::start_with(xorevia_app_shared::AssemblyConfig::default()).await
    }

    /// 用给定的 `AssemblyConfig` 起服务：用来验证"只在显式配置时才启用"的能力。
    async fn start_with(gov: xorevia_app_shared::AssemblyConfig) -> Srv {
        // 端口交给**内核**分配（监听 `127.0.0.1:0`），起来之后回读真实地址。
        //
        // 过去这里"先占一个端口再放掉"，与被测服务器真正 bind 之间存在窗口，
        // 别的进程可能抢走同一个端口——Windows 上表现为偶发的
        // `ConnectionAborted`（os error 10053），而且只偶发：这类失败最难查。
        let addr: SocketAddr = "127.0.0.1:0".parse().expect("监听地址");

        let app = xorevia_app_shared::build_with(
            AppState::new(),
            xorevia_app_shared::StaticMode::enabled(),
            xorevia_app_atlas::SERVICE_NAME,
            &gov,
        )
        .listen(addr);
        let shutdown = app.shutdown();
        // `run()` 消费 `app`，但 `App: Clone` 且克隆体共享同一把 `bound` 锁——
        // 留一个克隆体就能在服务起来之后回读内核实际分配的地址。
        let probe = app.clone();
        let join = tokio::spawn(app.run());
        for _ in 0..400 {
            let actual = probe.bound_addresses();
            if let Some(a) = actual.first()
                && tokio::net::TcpStream::connect(a).await.is_ok()
            {
                return Srv {
                    addr: *a,
                    shutdown,
                    join: Some(join),
                };
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("合并版发行版未就绪");
    }

    fn get(&self, method: &str, path: &str, extra: &[(&str, &str)]) -> Resp {
        request(self.addr, method, path, extra)
    }
}

impl Drop for Srv {
    fn drop(&mut self) {
        // 主动触发优雅关闭，避免残留 accept task 干扰后续测试
        self.shutdown.trigger();
        if let Some(join) = self.join.take() {
            let _ = join.is_finished();
        }
    }
}

#[derive(Debug)]
struct Resp {
    status: u16,
    headers: Vec<(String, String)>,
    body: String,
}

impl Resp {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    fn json(&self) -> serde_json::Value {
        serde_json::from_str(&self.body)
            .unwrap_or_else(|e| panic!("非合法 JSON: {e}\n{}", self.body))
    }
}

/// 极简阻塞客户端：写完请求，读满一个响应（HEAD 不读报体）。
fn request(addr: SocketAddr, method: &str, path: &str, extra: &[(&str, &str)]) -> Resp {
    request_with(addr, method, path, extra, None)
}

/// 与 `request` 一致的极简客户端，额外允许发送报体（multipart 上传需要）。
fn request_with(
    addr: SocketAddr,
    method: &str,
    path: &str,
    extra: &[(&str, &str)],
    body: Option<&[u8]>,
) -> Resp {
    let mut stream = TcpStream::connect(addr).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("read timeout");
    // Host 必须是本地字面量：面板守卫现在会拒非本地 Host（DNS rebinding 防护）
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n");
    for (k, v) in extra {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if (method == "POST" || body.is_some())
        && !extra
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("content-length"))
    {
        // 无报体的 POST 也要声明长度，否则服务器会一直等；其他方法带正文时
        // 同样必须声明，否则关闭连接时未读正文会让 Windows 偶发 RST。
        let n = body.map_or(0, |b| b.len());
        req.push_str(&format!("Content-Length: {n}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).expect("写请求");
    if let Some(b) = body {
        stream.write_all(b).expect("写请求报体");
    }
    stream.flush().expect("flush");

    // 先攒头部
    let mut buf: Vec<u8> = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        let n = stream.read(&mut byte).expect("读响应");
        if n == 0 {
            break;
        }
        buf.push(byte[0]);
        if buf.len() >= 4 && buf[buf.len() - 4..] == *b"\r\n\r\n" {
            break;
        }
        if buf.len() > (1 << 20) {
            panic!("响应头部超大");
        }
    }
    let head_text = String::from_utf8_lossy(&buf).into_owned();
    let mut lines = head_text.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let status = status_line
        .split(' ')
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or_else(|| panic!("状态行非法: {status_line:?}"));
    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }

    // 再攒报体
    let mut body: Vec<u8> = Vec::new();
    if method != "HEAD" && status != 204 && status != 304 {
        let want = headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
            .and_then(|(_, v)| v.trim().parse::<usize>().ok());
        if let Some(n) = want {
            body.resize(n, 0);
            let mut read = 0usize;
            while read < n {
                match stream.read(&mut body[read..]) {
                    Ok(0) => break,
                    Ok(k) => read += k,
                    Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                    Err(e) => panic!("读报体失败: {e}"),
                }
            }
            body.truncate(read);
        } else {
            let _ = stream.read_to_end(&mut body);
        }
    }

    Resp {
        status,
        headers,
        body: String::from_utf8_lossy(&body).into_owned(),
    }
}

// ---------------------------------------------------------------------------
// 前端托管（feature static-engine）
// ---------------------------------------------------------------------------

#[cfg(feature = "static-engine")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn frontend_routes_are_served_from_web_dir() {
    let srv = Srv::start().await;

    let idx = srv.get("GET", "/", &[]);
    assert_eq!(idx.status, 200);
    assert_eq!(idx.header("content-type"), Some("text/html; charset=utf-8"));
    assert!(idx.body.contains("<html"), "首页应是 index.html 内容");

    // 从 web/ 目录里枚举一个真实存在的 `_next` chunk，而不是钉死带哈希的文件名：
    // 旧断言用的 `/assets/app.a1b2c3.js` 是手写 demo 的残留（C-34），前端换成
    // Next.js 静态导出后它早就不该存在。chunk 名随构建变化，所以断言
    // "任意一个 _next 产物都取得到且带缓存头"这种相对性质。
    // 不从 index.html 解析引用：RSC payload 里同样会出现 `/_next/static/` 前缀，
    // 后面跟着转义文本，整段当 URL 发出去会拼出非法请求行。
    let chunks = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../frontend/web/_next/static/chunks");
    let chunk = std::fs::read_dir(&chunks)
        .unwrap_or_else(|e| panic!("应能读取 {}: {e}", chunks.display()))
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .find(|n| n.ends_with(".js"))
        .expect("Next.js 导出应至少有一个 chunk");
    let path = format!("/_next/static/chunks/{chunk}");
    let asset = srv.get("GET", &path, &[]);
    assert_eq!(asset.status, 200, "真实产物 {path} 必须能从 web/ 取到");
    assert!(
        asset.header("cache-control").is_some(),
        "{path} 应带 Cache-Control，实际 {:?}",
        asset.header("cache-control")
    );

    // SPA 深链刷新不 404
    let deep = srv.get("GET", "/user/42/setting", &[]);
    assert_eq!(deep.status, 200);
    assert_eq!(
        deep.header("content-type"),
        Some("text/html; charset=utf-8")
    );

    // 缺失资源 404（不能被 HTML 壳页顶替）
    let miss = srv.get("GET", "/no-such-chunk.js", &[]);
    assert_eq!(miss.status, 404);
}

#[cfg(feature = "static-engine")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn head_carries_get_content_length() {
    let srv = Srv::start().await;
    let g = srv.get("GET", "/", &[]);
    let get_len = g
        .header("content-length")
        .and_then(|v| v.parse::<usize>().ok())
        .expect("GET 应带 Content-Length");
    assert_eq!(get_len, g.body.len(), "GET 的声明长度应等于实际报体");

    let h = srv.get("HEAD", "/", &[]);
    assert_eq!(h.status, 200);
    assert_eq!(
        h.header("content-length")
            .and_then(|v| v.parse::<usize>().ok()),
        Some(get_len),
        "HEAD 的 Content-Length 必须与 GET 一致"
    );
    assert!(h.body.is_empty(), "HEAD 不得有报体");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn api_namespace_is_isolated_from_frontend() {
    let srv = Srv::start().await;

    let users = srv.get("GET", "/api/users", &[]);
    assert_eq!(users.status, 200);
    assert!(
        users
            .header("content-type")
            .is_some_and(|v| v.contains("application/json"))
    );
    assert_eq!(users.json()["ok"], true);

    let one = srv.get("GET", "/api/user/1", &[]);
    assert_eq!(one.status, 200);
    assert_eq!(one.json()["data"]["id"], 1);

    // 未命中的接口 404，而不是被 SPA 壳页吞成 200
    let nope = srv.get("GET", "/api/nope", &[]);
    assert_eq!(nope.status, 404);
    assert!(
        nope.header("content-type")
            .is_some_and(|v| v.contains("application/json"))
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reserved_and_method_semantics() {
    let srv = Srv::start().await;

    // 预留接口：501 + 提示信息，前端可先联调
    let batch = srv.get("POST", "/api/users/batch", &[]);
    assert_eq!(batch.status, 501);
    assert!(batch.json()["error"].is_string(), "501 应带说明");

    // 路由存在但方法不支持 -> 405 + Allow
    let patch = srv.get("PATCH", "/api/user/1", &[]);
    assert_eq!(patch.status, 405);
    assert!(
        patch
            .header("allow")
            .is_some_and(|v| v.contains("GET") && v.contains("PUT"))
    );

    // 自动 OPTIONS
    let opt = srv.get("OPTIONS", "/api/user/1", &[]);
    assert_eq!(opt.status, 204);

    // 完整 CRUD 链
    let del = srv.get("DELETE", "/api/user/2", &[]);
    assert_eq!(del.status, 200);
    assert_eq!(srv.get("GET", "/api/user/2", &[]).status, 404);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn business_middleware_runs() {
    let srv = Srv::start().await;

    // AdminGuard：无令牌直接 403
    let blocked = srv.get("GET", "/api/admin/users", &[]);
    assert_eq!(blocked.status, 403);

    // 审计 M-3：装配未注入管理令牌 → fail-closed，连旧演示值 `secret`
    // （曾写死在源码里）也必须 403，不能放行到"路由未注册 404"。
    let passed = srv.get("GET", "/api/admin/users", &[("X-Admin-Token", "secret")]);
    assert_eq!(passed.status, 403);

    // 框架安全头 + 业务 map_response 中间件
    let r = srv.get("GET", "/api/health", &[]);
    assert_eq!(r.status, 200);
    assert_eq!(r.header("x-content-type-options"), Some("nosniff"));
    assert_eq!(r.header("x-frame-options"), Some("SAMEORIGIN"));
    assert_eq!(r.header("x-powered-by"), Some("xorevia"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn observability_endpoints() {
    let srv = Srv::start().await;

    let health = srv.get("GET", "/api/health", &[]);
    assert_eq!(health.status, 200);
    assert_eq!(health.json()["status"], "ok");

    // C-33：`/api` 的 endpoints[] 现在由路由表快照生成，手写清单漏掉的
    // 面板 / 上传 / 自省端点必须出现；以后新增端点也不会再靠人手同步。
    let root = srv.get("GET", "/api/", &[]);
    assert_eq!(root.status, 200);
    let eps = root.json()["endpoints"]
        .as_array()
        .expect("/api 应给出 endpoints 数组")
        .iter()
        .filter_map(|e| e.as_str())
        .map(str::to_string)
        .collect::<Vec<_>>();
    assert!(
        !eps.is_empty(),
        "endpoints[] 应从已回填的路由表生成，不能为空"
    );
    assert!(
        !eps.iter().any(|e| e.contains("/api/panel/")),
        "安全默认下 endpoints[] 不得宣告未挂载的面板路由：{eps:?}"
    );
    for needle in ["/api/routes", "/api/users", "/api/user/{id}"] {
        assert!(
            eps.iter().any(|e| e.contains(needle)),
            "endpoints[] 漏了 {needle}：{eps:?}"
        );
    }

    let info = srv.get("GET", "/api/info", &[]);
    assert_eq!(info.status, 200);
    let v = info.json();
    assert!(v["routes"].is_array(), "/api/info 应自述路由表");
    assert!(v["features"].is_array(), "/api/info 应自述已启用能力");
    // keepalive 配额是客户端可见行为（最后一条响应带 `Connection: close`），必须能自述读到。
    // 期望值取框架默认配置而不是写死数字：本骨架没有覆盖它，两者不一致就是自述出了问题。
    assert_eq!(
        v["server"]["max_keepalive_requests"].as_u64(),
        Some(xorevia::ServerConfig::default().max_keepalive_requests as u64),
        "/api/info 应报告单连接请求数上限：{}",
        v["server"]
    );
    // 能力包必须逐条带 `wired` 出现并给出原因：只靠"features 里没有 h2"来暗示，
    // 读接口的人仍会以为协议可用（假动作的另一种形态）。四个能力包的 wired 都随
    // 各自 feature 变化（h2=`http2` 默认开、h3=`http3` 默认关，发行版同名转发）。
    let exts = v["extensions"]
        .as_array()
        .expect("/api/info 应自述能力包接线状态");
    for name in ["xorevia-h2", "xorevia-h3", "xorevia-mail", "xorevia-stream"] {
        let hit = exts
            .iter()
            .find(|e| e["crate"].as_str() == Some(name))
            .unwrap_or_else(|| panic!("{name} 应在 extensions 清单里：{exts:?}"));
        let wired = hit["wired"]
            .as_bool()
            .unwrap_or_else(|| panic!("{name} 的 wired 必须是布尔值：{hit:?}"));
        if name == "xorevia-h3" {
            // 发行版 feature `http3` 一路转发到 xorevia，wired 必须与编译期一致
            assert_eq!(
                wired,
                cfg!(feature = "http3"),
                "xorevia-h3 的 wired 必须与 feature `http3` 一致"
            );
        }
        assert!(
            hit["reason"].is_string(),
            "{name} 必须给出接线状态的一句话原因"
        );
    }
    // 已删除的假开关不得再出现在自述里（`/api/info` 撒谎 = 运行时假动作）。
    // `gzip` / `brotli-algo` 不在此列：它们现在真实裁剪编译进依赖图的编码器，
    // 且静态引擎的动态压缩协商会按编译集合收窄（只开 gzip 时不会协商出 br）。
    for fake in ["hot-reload", "tls-reload", "minimal", "precompress"] {
        assert!(
            !v["features"]
                .as_array()
                .expect("features 是数组")
                .iter()
                .any(|f| f.as_str() == Some(fake)),
            "features 里不应再有假开关 {fake}：{:?}",
            v["features"]
        );
    }

    let metrics = srv.get("GET", "/api/_metrics", &[]);
    assert_eq!(metrics.status, 200);

    let ready = srv.get("GET", "/api/ready", &[]);
    assert_eq!(ready.status, 200);
}

/// 面板账号库：同一测试二进制共用一份（进程级单例），放临时目录。
fn panel_db_path() -> std::path::PathBuf {
    std::env::temp_dir().join(format!("xorevia-atlas-panel-{}.db", std::process::id()))
}

/// 打开一个面板会话：库里还没有账号就初始化，已经有了就登录。
///
/// 两个面板用例共用一个库（同进程只能有一个账号库），所以这里必须两种路径都能走。
fn panel_session(srv: &Srv) -> String {
    const BODY: &str = r#"{"username":"admin","password":"atlas-e2e-passphrase"}"#;
    let json = [
        ("Content-Type", "application/json"),
        ("Authorization", "Bearer atlas-panel-setup-token"),
    ];
    let setup = request_with(
        srv.addr,
        "POST",
        "/api/panel/auth/setup",
        &json,
        Some(BODY.as_bytes()),
    );
    let resp = if setup.status == 200 {
        setup
    } else {
        assert_eq!(
            setup.status, 409,
            "首次初始化应当成功（或已初始化）: {}",
            setup.body
        );
        let login = request_with(
            srv.addr,
            "POST",
            "/api/panel/auth/login",
            &json,
            Some(BODY.as_bytes()),
        );
        assert_eq!(login.status, 200, "登录失败: {}", login.body);
        login
    };
    resp.header("set-cookie")
        .expect("认证成功必须下发会话 Cookie")
        .split(';')
        .next()
        .unwrap_or_default()
        .to_string()
}

/// C-29 + 账号体系：面板在回环对端之外还要**登录**。
///
/// 无会话 → 401；认证端点（status/setup/login/logout）是唯一免会话的入口；
/// 登录之后面板照常应答。空段变体同样要吃 401——守卫与路由必须同口径。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn panel_requires_login_then_serves_loopback() {
    let srv = Srv::start_with(xorevia_app_shared::AssemblyConfig {
        panel_enabled: Some(true),
        panel_db: Some(panel_db_path()),
        panel_setup_token: xorevia_app_shared::SecretToken::new(Some(
            "atlas-panel-setup-token".into(),
        )),
        ..xorevia_app_shared::AssemblyConfig::default()
    })
    .await;

    let r = srv.get("GET", "/api/panel/system/hostname", &[]);
    assert_eq!(r.status, 401, "没登录必须 401: {}", r.body);
    assert!(
        !r.body.contains("hostname"),
        "401 不能顺手把系统信息送出去: {}",
        r.body
    );

    let r = srv.get("GET", "/api/panel/auth/status", &[]);
    assert_eq!(r.status, 200, "认证状态端点免会话: {}", r.body);

    let cookie = panel_session(&srv);
    let r = srv.get(
        "GET",
        "/api/panel/system/hostname",
        &[("Cookie", cookie.as_str())],
    );
    assert_eq!(r.status, 200, "回环 + 会话应放行: {}", r.body);
    assert!(
        r.json().get("hostname").is_some(),
        "面板响应应带 hostname 字段: {}",
        r.body
    );

    // 空段变体必须被守卫看见：路由树按段匹配（空段被丢弃），守卫若用
    // 字面前缀就看不见这些形态——曾经是"守卫看不见、路由够得着"的
    // 整面板裸奔通道。
    for path in [
        "/api//panel/system/hostname",
        "//api/panel/system/hostname",
        "/api/panel//system/hostname",
    ] {
        let r = srv.get("GET", path, &[]);
        assert_eq!(r.status, 401, "空段变体 {path} 不能绕过会话闸: {}", r.body);
    }
}

/// 面板的会话与 MCP 的 Bearer 是**两道独立的闸**：
/// 面板改账号体系后不再共用令牌，AI 操作面仍要自己的 `[mcp].token`。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn panel_session_and_mcp_token_are_independent_gates() {
    const MCP_TOKEN: &str = "e2e-mcp-token";
    let srv = Srv::start_with(xorevia_app_shared::AssemblyConfig {
        panel_enabled: Some(true),
        mcp_enabled: Some(true),
        mcp_token: xorevia_app_shared::SecretToken::new(Some(MCP_TOKEN.into())),
        panel_db: Some(panel_db_path()),
        panel_setup_token: xorevia_app_shared::SecretToken::new(Some(
            "atlas-panel-setup-token".into(),
        )),
        ..xorevia_app_shared::AssemblyConfig::default()
    })
    .await;

    // 面板：无会话 401，有会话 200
    assert_eq!(
        srv.get("GET", "/api/panel/system/hostname", &[]).status,
        401
    );
    let cookie = panel_session(&srv);
    assert_eq!(
        srv.get(
            "GET",
            "/api/panel/system/hostname",
            &[("Cookie", cookie.as_str())]
        )
        .status,
        200
    );

    // MCP：缺令牌 / 错令牌 → 401；答对 → 到达处理器（GET 探测按 spec 405）
    assert_eq!(srv.get("GET", "/api/mcp", &[]).status, 401);
    assert_eq!(
        srv.get(
            "GET",
            "/api/mcp",
            &[("Authorization", "Bearer wrong-token")]
        )
        .status,
        401
    );
    // 面板会话不能替代 MCP 令牌（反之亦然）
    assert_eq!(
        srv.get("GET", "/api/mcp", &[("Cookie", cookie.as_str())])
            .status,
        401,
        "面板会话不能给 MCP 开后门"
    );
    assert_eq!(
        srv.get(
            "GET",
            "/api/mcp",
            &[("Authorization", format!("Bearer {MCP_TOKEN}").as_str())]
        )
        .status,
        405,
        "令牌答对后到达处理器（GET SSE 按 spec 405）"
    );
    assert_eq!(
        srv.get(
            "GET",
            "/api/panel/system/hostname",
            &[("Authorization", format!("Bearer {MCP_TOKEN}").as_str())]
        )
        .status,
        401,
        "MCP 令牌不能当面板会话用"
    );
}

/// 端到端钉住抓取器真正读到的直方图形状——合规性属于客户端可见行为。
///
/// 这里只做**结构性**断言：跑在全栈服务器上时，同进程还有别的用例在打链，而
/// `total` 与桶数组来自两次独立的原子读，`_count` 与 `le="+Inf"` 之间可能瞬时差 1；
/// 精确数值一致性由 `xorevia-telemetry` 的单测（持锁 + `reset()`）负责。
/// 仍然持 `test_guard()`：本用例自己也要跑链，不持锁就会把别人的"计数没增加"断言踩红。
#[cfg(feature = "metrics")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn prometheus_histogram_is_scrapeable() {
    let _g = xorevia::telemetry::metrics::test_guard();
    let srv = Srv::start().await;
    let r = srv.get("GET", "/api/_metrics?format=prometheus", &[]);
    assert_eq!(r.status, 200);
    assert!(
        r.header("content-type")
            .is_some_and(|v| v.starts_with("text/plain"))
    );
    let text = r.body.clone();

    // 1) `# TYPE` 必须打在族**基名**上；打在 `_bucket` 上会被抓取器整族拒收
    assert!(
        text.contains("# HELP xorevia_request_duration ")
            && text.contains("\n# TYPE xorevia_request_duration histogram\n"),
        "直方图族的 HELP/TYPE 必须齐全且打在基名上：\n{text}"
    );
    assert!(
        !text.contains("# TYPE xorevia_request_duration_bucket"),
        "回归：TYPE 行又不写在基名上了\n{text}"
    );

    // 2) 桶必须累积不减，并以 `le="+Inf"` 收尾
    let prefix = "xorevia_request_duration_bucket{le=\"";
    let mut prev: Option<u64> = None;
    let mut seen = 0usize;
    let mut last_le = String::new();
    for line in text.lines().filter_map(|l| l.strip_prefix(prefix)) {
        let (le, value) = line
            .split_once("\"} ")
            .expect("桶样本行必须形如 `...{le=\"x\"} n`");
        let value: u64 = value.parse().expect("桶值必须是有限十进制数");
        if let Some(p) = prev {
            assert!(
                p <= value,
                "le={le} 的累积值比上一桶小（{p}），抓取端会判族无效"
            );
        }
        prev = Some(value);
        last_le = le.to_string();
        seen += 1;
    }
    assert_eq!(
        seen,
        xorevia::telemetry::metrics::LATENCY_BOUNDS_US.len() + 1,
        "桶数必须与 LATENCY_BOUNDS_US 一致"
    );
    assert_eq!(last_le, "+Inf", "必须以 le=\"+Inf\" 收尾");

    // 3) `_count` / `_sum` 必须各成一条序列
    for name in [
        "xorevia_request_duration_count",
        "xorevia_request_duration_sum",
    ] {
        let needle = format!("{name} ");
        let line = text
            .lines()
            .find(|l| l.starts_with(needle.as_str()))
            .unwrap_or_else(|| panic!("缺少 {name} 序列：\n{text}"));
        let value = &line[needle.len()..];
        assert!(
            value.parse::<u64>().is_ok(),
            "{name} 的值必须是有限十进制数：{value:?}"
        );
    }
}

/// JSON 与 Prometheus 文本必须说同一份分布（两份口径不一致比只有一份更糟）。
#[cfg(feature = "metrics")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn metrics_json_and_prometheus_share_the_histogram() {
    let _g = xorevia::telemetry::metrics::test_guard();
    let srv = Srv::start().await;
    let json = srv.get("GET", "/api/_metrics", &[]).json();
    // 两次抓取之间会有别的用例打链，只比对"形状"而不比对数值
    let items = json["histogram"]["buckets"]
        .as_array()
        .expect("JSON 必须给出直方图桶");
    assert_eq!(
        items.len(),
        xorevia::telemetry::metrics::LATENCY_BOUNDS_US.len() + 1
    );
    assert_eq!(items.last().unwrap()["le"], "+Inf");
    assert!(json["histogram"]["count"].is_number());
    assert!(json["histogram"]["sum_us"].is_number());
    let mut prev = 0u64;
    for item in items {
        let c = item["cumulative"].as_u64().expect("累积值必须是整数");
        assert!(prev <= c, "JSON 侧的累积序列倒退了");
        prev = c;
    }
    assert_eq!(
        json["requests"]["total"].as_u64(),
        json["histogram"]["count"].as_u64()
    );
}

#[cfg(feature = "compress")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn large_html_is_compressed_on_request() {
    let srv = Srv::start().await;
    let r = srv.get("GET", "/", &[("Accept-Encoding", "gzip, deflate, br")]);
    assert_eq!(r.status, 200);
    assert!(
        r.header("content-encoding")
            .is_some_and(|v| v.contains("br") || v.contains("gzip")),
        "超过阈值的 HTML 应被压缩，实际 {:?}",
        r.header("content-encoding")
    );
    assert!(
        r.header("vary")
            .is_some_and(|v| v.contains("Accept-Encoding"))
    );
}

#[cfg(feature = "cors")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cors_headers_are_present() {
    let srv = Srv::start().await;
    let r = srv.get(
        "GET",
        "/api/users",
        &[("Origin", "https://frontend.example.com")],
    );
    assert_eq!(r.status, 200);
    assert_eq!(
        r.header("access-control-allow-origin"),
        None,
        "安全默认下不得对任意 Origin 开放业务 API"
    );

    let srv = Srv::start_with(xorevia_app_shared::AssemblyConfig {
        cors_allowed_origins: Some(vec!["https://frontend.example.com".into()]),
        ..xorevia_app_shared::AssemblyConfig::default()
    })
    .await;
    let r = srv.get(
        "GET",
        "/api/users",
        &[("Origin", "https://frontend.example.com")],
    );
    assert_eq!(r.status, 200);
    assert_eq!(
        r.header("access-control-allow-origin"),
        Some("https://frontend.example.com")
    );
    assert!(r.header("vary").is_some_and(|v| v.contains("Origin")));
}

#[cfg(feature = "static-engine")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn path_traversal_outside_web_dir_is_blocked() {
    let srv = Srv::start().await;
    for probe in [
        "/../../Cargo.toml",
        "/%2e%2e/%2e%2e/Cargo.lock",
        "/../apps/app/src/main.rs",
    ] {
        let r = srv.get("GET", probe, &[]);
        assert!(
            r.status == 400 || r.status == 403 || r.status == 404,
            "{probe} 不应被服务，实际 {}",
            r.status
        );
        assert!(
            !r.body.contains("[workspace]") && !r.body.contains("fn main"),
            "{probe} 泄漏了仓库文件内容"
        );
    }
}

// ---------------------------------------------------------------------------
// multipart 上传（feature multipart）
// ---------------------------------------------------------------------------

#[cfg(feature = "multipart")]
mod upload_e2e {
    use super::*;

    const BOUNDARY: &str = "--XoreviaUpload";

    /// 拼一条 multipart 报体：一个文本字段 + 一个文件字段（内容含 CRLF）。
    fn form(file_name: &str, content: &[u8]) -> Vec<u8> {
        // 报文里的定界符是 "--" + boundary，两者不能混为一谈
        let delim = format!("--{BOUNDARY}\r\n");
        let mut b = Vec::new();
        b.extend_from_slice(delim.as_bytes());
        b.extend_from_slice(b"Content-Disposition: form-data; name=\"title\"\r\n\r\n");
        b.extend_from_slice("季度报告".as_bytes());
        b.extend_from_slice(b"\r\n");
        b.extend_from_slice(delim.as_bytes());
        b.extend_from_slice(
            format!("Content-Disposition: form-data; name=\"blob\"; filename=\"{file_name}\"\r\nContent-Type: text/plain\r\n\r\n")
                .as_bytes(),
        );
        b.extend_from_slice(content);
        b.extend_from_slice(b"\r\n");
        b.extend_from_slice(format!("--{BOUNDARY}--\r\n").as_bytes());
        b
    }

    fn upload(addr: SocketAddr, body: &[u8]) -> Resp {
        let ct = format!("multipart/form-data; boundary={BOUNDARY}");
        request_with(
            addr,
            "POST",
            "/api/upload",
            &[("Content-Type", ct.as_str())],
            Some(body),
        )
    }

    /// 取出 `data.files[0].stored_as`。
    fn first_stored_name(body: &str) -> String {
        let v: serde_json::Value = serde_json::from_str(body)
            .unwrap_or_else(|e| panic!("响应应是 JSON，实际 {body:?}（{e}）"));
        v["data"]["files"][0]["stored_as"]
            .as_str()
            .unwrap_or_else(|| panic!("缺少 stored_as：{body}"))
            .to_string()
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn upload_persists_file_with_exact_bytes() {
        let srv = Srv::start().await;
        let content = b"line1\r\nline2\r\n\r\nend";
        let r = upload(srv.addr, &form("report.txt", content));
        assert_eq!(r.status, 200, "响应：{}", r.body);

        let json: serde_json::Value = serde_json::from_str(&r.body).expect("应是 JSON");
        assert_eq!(
            json["data"]["files"][0]["bytes"].as_u64(),
            Some(content.len() as u64)
        );
        assert_eq!(
            json["data"]["files"][0]["file_name"].as_str(),
            Some("report.txt")
        );
        assert_eq!(
            json["data"]["files"][0]["content_type"].as_str(),
            Some("text/plain")
        );
        assert_eq!(json["data"]["text_fields"][0].as_str(), Some("title"));

        let stored = first_stored_name(&r.body);
        let path = xorevia_app_shared::uploads_dir().join(&stored);
        let on_disk =
            std::fs::read(&path).unwrap_or_else(|e| panic!("读 {} 失败: {e}", path.display()));
        assert_eq!(
            on_disk, content,
            "落盘字节必须与上传字节逐字节一致（含 CRLF）"
        );
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn traversal_filename_cannot_escape_upload_dir() {
        let srv = Srv::start().await;
        let r = upload(srv.addr, &form("../../escape.txt", b"nope"));
        assert_eq!(r.status, 200, "响应：{}", r.body);

        let stored = first_stored_name(&r.body);
        assert!(
            !stored.contains('/') && !stored.contains(r"\"),
            "落盘名不得含分隔符：{stored}"
        );
        assert!(!stored.contains(".."), "落盘名不得含 ..：{stored}");
        assert!(stored.ends_with("escape.txt"), "基名应保留：{stored}");

        let dir = xorevia_app_shared::uploads_dir();
        std::fs::create_dir_all(&dir).expect("建目录");
        let canonical_dir = dir.canonicalize().expect("canonicalize");
        let on_disk = canonical_dir.join(&stored);
        assert!(
            on_disk.starts_with(&canonical_dir),
            "真实路径必须落在上传目录内"
        );
        assert_eq!(std::fs::read(&on_disk).expect("文件应存在"), b"nope");
        // 逃逸目标位置不应出现任何新文件
        assert!(
            !dir.join("../../escape.txt").exists() && !dir.join("../escape.txt").exists(),
            "不得在上传目录之外留下文件"
        );
        let _ = std::fs::remove_file(&on_disk);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn upload_without_file_field_is_400() {
        let srv = Srv::start().await;
        let body = b"----XoreviaUpload\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nonly text\r\n----XoreviaUpload--\r\n";
        let r = upload(srv.addr, body);
        assert_eq!(r.status, 400, "纯文本字段不该被当成上传成功：{}", r.body);
        assert!(
            r.body.contains("filename"),
            "应说明缺的是文件字段：{}",
            r.body
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn wrong_content_type_is_400() {
        let srv = Srv::start().await;
        let r = request_with(
            srv.addr,
            "POST",
            "/api/upload",
            &[("Content-Type", "application/json")],
            Some(b"{}"),
        );
        assert_eq!(r.status, 400);
    }
}
/// access-log 真的在写：落文件的 sink 每请求追加一行，且行里含状态码与请求目标。
///
/// 这条用例存在的理由是仓内的一条历史教训（AGENTS.md 陷阱 13）：门面 feature 开了、
/// 装配段写了，但组件侧的能力压根没编译进来，而**所有测试仍然全绿**。因此凡是
/// "新增一条能力接线"，必须配一条"关掉它就红"的断言。
#[cfg(feature = "access-log")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn access_log_writes_one_line_per_request() {
    // 落临时文件：stdout 在测试进程里会被 cargo 截走，无法断言
    let dir = std::env::temp_dir();
    let path = dir.join(format!(
        "xorevia-api-e2e-accesslog-{}.log",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&path);

    // 真实服务器照常起：三个不同状态的请求（200 / 404 / 405）
    let srv = Srv::start().await;
    assert_eq!(srv.get("GET", "/api/users", &[]).status, 200);
    assert_eq!(srv.get("GET", "/api/nope-nope", &[]).status, 404);
    let wrong = request_with(
        srv.addr,
        "PATCH",
        "/api/user/1",
        &[("Content-Type", "application/json")],
        Some(b"{}"),
    );
    assert_eq!(wrong.status, 405);

    // 再让中间件自己派发一次：进程内计数 + 落盘行同时验证
    let log = xorevia::access_log::AccessLog::file(
        xorevia::access_log::Format::combined().expect("combined 内置格式"),
        &path,
    )
    .expect("打开日志文件");
    let layer: std::sync::Arc<dyn xorevia::Middleware<xorevia_app_atlas::AppState>> =
        std::sync::Arc::new(log.clone());

    // 一个进程内终点：不碰真实服务器，只验证"过一次链写一行"
    struct Echo;
    impl xorevia::Endpoint<AppState> for Echo {
        fn call<'a>(
            &'a self,
            _req: xorevia::http::Request,
            _state: &'a AppState,
        ) -> xorevia::BoxFuture<'a, xorevia::http::Response> {
            std::boxed::Box::pin(async { xorevia::http::Response::text("ok") })
        }
    }
    let ep = Echo;
    let resp = xorevia::middleware::Next::new(std::slice::from_ref(&layer), &AppState::new(), &ep)
        .run(xorevia::http::Request::get("/api/users"))
        .await;
    assert_eq!(resp.status(), xorevia::http::StatusCode::OK);
    assert_eq!(log.written(), 1, "一次派发应恰好写一行");
    assert_eq!(log.dropped(), 0, "不应有丢弃的行");

    let text = std::fs::read_to_string(&path).expect("读回日志");
    let _ = std::fs::remove_file(&path);
    assert!(text.contains("GET /api/users"), "行里应有请求目标: {text}");
    assert!(text.contains("200"), "行里应有状态码: {text}");
    assert!(text.ends_with('\n'), "每行以换行结尾");
}

/// [auth].token 必须保护**全部**业务路由：非回环部署里只护住 `/api/user*` 会让
/// 上传 / SSE / WS 裸奔（审查 M-1）。这里从真实回环连接钉住覆盖面。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn auth_token_gates_every_business_route() {
    const TOKEN: &str = "business-api-token";
    let gov = xorevia_app_shared::AssemblyConfig {
        auth_token: xorevia_app_shared::SecretToken::new(Some(TOKEN.into())),
        ..Default::default()
    };
    let srv = Srv::start_with(gov).await;

    for path in [
        "/api/users",
        "/api/user/1",
        "/api/upload",
        "/api/events",
        "/api/ws",
        "/api//users", // 空段变体不得绕过
    ] {
        let r = srv.get("GET", path, &[]);
        assert_eq!(r.status, 401, "{path} 必须在令牌闸之后: {}", r.body);
        assert!(
            r.header("www-authenticate")
                .is_some_and(|v| v.contains("Bearer")),
            "{path} 的 401 必须带 Bearer challenge"
        );
    }

    // 探针保持公开；答对令牌放行业务路由
    assert_eq!(srv.get("GET", "/api/health", &[]).status, 200);
    let ok = srv.get(
        "GET",
        "/api/users",
        &[("Authorization", "Bearer business-api-token")],
    );
    assert_eq!(ok.status, 200, "答对令牌必须放行: {}", ok.body);
}

// ---------------------------------------------------------------------------
// HTTP Basic 认证（feature basic-auth）
// ---------------------------------------------------------------------------

/// `auth_basic` 真的在拦：未带凭据 → 401 + WWW-Authenticate；
/// 正确凭据 → 放行到业务路由；错误凭据 → 401。
///
/// 注意：这条用例**只在显式配置了 htpasswd 文件时才挂中间件**——
/// 默认装配不带认证，否则两个发行版会突然要求登录。
#[cfg(feature = "basic-auth")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn basic_auth_gates_requests_and_exposes_realm() {
    // 写一份只有 alice/secret 的 htpasswd
    let dir = std::env::temp_dir();
    let path = dir.join(format!(
        "xorevia-api-e2e-htpasswd-{}.txt",
        std::process::id()
    ));
    std::fs::write(&path, "alice:secret\n").expect("写 htpasswd");

    let gov = xorevia_app_shared::AssemblyConfig {
        basic_auth_user_file: Some(path.clone()),
        basic_auth_realm: Some("Ops".into()),
        ..xorevia_app_shared::AssemblyConfig::default()
    };
    let srv = Srv::start_with(gov).await;

    // 1) 无凭据：401，且必须带 challenge
    let anon = srv.get("GET", "/api/users", &[]);
    assert_eq!(anon.status, 401, "无凭据应被拦下：{}", anon.body);
    assert_eq!(
        anon.header("www-authenticate"),
        Some("Basic realm=\"Ops\""),
        "必须给出 realm，浏览器才会弹框"
    );

    // 2) 错误口令：同样 401，绝不泄露"用户是否存在"
    let bad = srv.get(
        "GET",
        "/api/users",
        &[("Authorization", "Basic YWxpY2U6d3Jvbmc=")], // alice:wrong
    );
    assert_eq!(bad.status, 401);

    // 3) 正确凭据：放行到业务路由
    let ok = srv.get(
        "GET",
        "/api/users",
        &[("Authorization", "Basic YWxpY2U6c2VjcmV0")], // alice:secret
    );
    assert_eq!(ok.status, 200, "正确凭据应放行：{}", ok.body);

    let _ = std::fs::remove_file(&path);
}

// ---------------------------------------------------------------------------
// secure_link prefix scope（feature secure-link）
// ---------------------------------------------------------------------------

#[cfg(feature = "secure-link")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn prefixed_secure_link_protects_routes_mounted_after_assembly() {
    let link = xorevia::secure_link::SecureLink::new(
        "$arg_sig,$arg_expires",
        "$secure_link_expires$uri",
        "secret",
    )
    .expect("secure link")
    .prefix("/api/users")
    .expect("prefix");
    let gov = xorevia_app_shared::AssemblyConfig {
        secure_link: Some(link),
        ..xorevia_app_shared::AssemblyConfig::default()
    };
    let srv = Srv::start_with(gov).await;

    assert_eq!(srv.get("GET", "/api/users", &[]).status, 403);
    assert_eq!(
        srv.get("GET", "/api/info", &[]).status,
        200,
        "前缀外路由不能被误伤"
    );
}

#[cfg(all(feature = "secure-link", feature = "static-engine"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn prefixed_secure_link_protects_the_static_fallback() {
    let link = xorevia::secure_link::SecureLink::new(
        "$arg_sig,$arg_expires",
        "$secure_link_expires$uri",
        "secret",
    )
    .expect("secure link")
    .prefix("/assets")
    .expect("prefix");
    let gov = xorevia_app_shared::AssemblyConfig {
        secure_link: Some(link),
        ..xorevia_app_shared::AssemblyConfig::default()
    };
    let srv = Srv::start_with(gov).await;

    assert_eq!(
        srv.get("GET", "/assets/not-present.js", &[]).status,
        403,
        "静态 fallback 也必须先过签名校验"
    );
}
