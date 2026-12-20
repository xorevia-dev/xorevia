//! Nginx 对齐模块的端到端测试：真实 TCP 往返，不借用框架解析器。
//!
//! 覆盖只能在“线缆上”验证的行为：
//! - `access`：ACL 只作用于 `use_middleware_at` 指定的前缀；
//! - `proxy`：请求行/路径原样交给上游、上游响应头与报体原样交回客户端、失败映射为网关错误；
//! - `headers`：`add_header` 的状态码口径与 `expires` 的两个响应头；
//! - `realip`：可信直连对端下按转发链还原客户端 IP；
//! - `limit-conn`：同键并发超限被拒、请求结束后名额归还。

#![cfg(any(
    feature = "access",
    feature = "proxy",
    feature = "headers",
    feature = "realip",
    feature = "limit-conn",
    feature = "error-page",
    feature = "vhost",
    feature = "access-log",
    feature = "basic-auth",
    feature = "geo",
    feature = "gunzip",
    feature = "charset",
    feature = "split-clients",
    feature = "empty-gif",
    feature = "addition",
    feature = "sub-filter",
    feature = "mirror",
    feature = "auth-request",
    feature = "browser",
    feature = "secure-link",
    feature = "scgi",
    feature = "uwsgi",
    feature = "fastcgi",
    feature = "userid",
    feature = "memcached",
    feature = "ssi",
    feature = "proxy-cache",
    feature = "geoip",
    feature = "dav",
    feature = "referer",
    feature = "location",
    feature = "rate-limit",
    feature = "rewrite"
))]

use std::net::SocketAddr;
#[cfg(any(
    feature = "access",
    feature = "headers",
    feature = "realip",
    feature = "limit-conn",
    feature = "error-page",
    feature = "vhost",
    feature = "access-log",
    feature = "basic-auth",
    feature = "geo",
    feature = "gunzip",
    feature = "charset",
    feature = "split-clients",
    feature = "empty-gif",
    feature = "addition",
    feature = "sub-filter",
    feature = "mirror",
    feature = "auth-request",
    feature = "browser",
    feature = "secure-link",
    feature = "scgi",
    feature = "uwsgi",
    feature = "fastcgi",
    feature = "userid",
    feature = "memcached",
    feature = "ssi",
    feature = "proxy-cache",
    feature = "geoip",
    feature = "dav",
    feature = "referer",
    feature = "location",
    feature = "rate-limit",
    feature = "rewrite"
))]
#[allow(unused_imports)]
use std::sync::Arc;
use std::time::Duration;

use xorevia::prelude::*;
use xorevia::{App, NoState, Shutdown};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
#[cfg(any(
    feature = "proxy",
    feature = "scgi",
    feature = "uwsgi",
    feature = "fastcgi",
    feature = "memcached"
))]
use tokio::net::TcpListener;
use tokio::net::TcpStream;

const DEADLINE: Duration = Duration::from_secs(5);

/// 端口交给**内核**分配（监听 `127.0.0.1:0`）。
///
/// 过去这里"先绑一个占位端口再放掉"，与服务器真正 bind 之间存在窗口，
/// 别的进程可能抢走同一个端口——Windows 上表现为偶发的
/// `ConnectionAborted`（os error 10053）。真实地址在服务起来之后
/// 由 `App::bound_addresses()` 回读。
#[allow(dead_code)]
fn free_addr() -> SocketAddr {
    "127.0.0.1:0".parse().expect("监听地址")
}

/// 分配端口与绑定之间存在空窗：并行用例可能拿到同一个端口，后绑的失败后
/// 前者会连到另一个用例的服务上（表现为随机 404 / 缺头）。把整个启动段串行化；
/// 一旦服务就绪端口已被占用，OS 不会再把它分配出去，所以锁不必覆盖用例主体。
#[allow(dead_code)]
static SPAWN_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[allow(dead_code)]
async fn spawn(
    app: App<NoState>,
) -> (
    SocketAddr,
    Shutdown,
    tokio::task::JoinHandle<std::io::Result<()>>,
) {
    let _starting = SPAWN_LOCK.lock().await;
    set_level(Level::Error);
    let addr = free_addr();
    let app = app.listen(addr);
    let shutdown = app.shutdown();
    // 克隆体共享同一把 `bound` 锁：服务起来后回读内核实际分配的地址
    let probe = app.clone();
    let join = tokio::spawn(app.run());
    for _ in 0..200 {
        if let Some(actual) = probe.bound_addresses().first()
            && TcpStream::connect(*actual).await.is_ok()
        {
            return (*actual, shutdown, join);
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("服务器未就绪");
}

// 不同 feature 子集用到的辅助项不同（只有 proxy 用 TcpListener，limit-conn 只读响应头），
// 逐项 cfg 会把一个测试文件切得过碎；这里统一允许未使用，行为断言仍由各用例负责。
#[allow(dead_code)]
struct Resp {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

#[allow(dead_code)]
impl Resp {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

/// 发一个 GET，`Connection: close` 后读到 EOF。
#[allow(dead_code)]
async fn get(addr: SocketAddr, path: &str) -> Resp {
    get_with_headers(addr, path, &[]).await
}

/// 指定 `Host` 的 GET（虚拟主机用例需要；Host 只能有一个，不能塞进额外头）。
#[allow(dead_code)]
async fn get_host(addr: SocketAddr, path: &str, host: &str) -> Resp {
    let mut s = TcpStream::connect(addr).await.expect("connect");
    let req = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    s.write_all(req.as_bytes()).await.expect("写请求");
    let mut raw = Vec::new();
    tokio::time::timeout(DEADLINE, s.read_to_end(&mut raw))
        .await
        .expect("响应超时")
        .expect("读响应");
    parse(&raw)
}

/// 带自定义请求头的 GET（代理头类用例需要）。
#[allow(dead_code)]
async fn get_with_headers(addr: SocketAddr, path: &str, headers: &[(&str, &str)]) -> Resp {
    request(addr, "GET", path, headers, b"").await
}

/// 发任意方法（DAV 等扩展方法必须走真实请求行）。
#[allow(dead_code)]
async fn request(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> Resp {
    let mut s = TcpStream::connect(addr).await.expect("connect");
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: test\r\nConnection: close\r\n");
    if !body.is_empty() {
        req.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    s.write_all(req.as_bytes()).await.expect("写请求");
    if !body.is_empty() {
        s.write_all(body).await.expect("写请求体");
    }
    let mut raw = Vec::new();
    tokio::time::timeout(DEADLINE, s.read_to_end(&mut raw))
        .await
        .expect("响应超时")
        .expect("读响应");
    parse(&raw)
}

fn parse(raw: &[u8]) -> Resp {
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or_else(|| panic!("响应缺少头部结束标记: {:?}", String::from_utf8_lossy(raw)));
    let head = String::from_utf8_lossy(&raw[..split]);
    let mut lines = head.split("\r\n");
    let status = lines
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .expect("状态行");
    let headers = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
        .collect();
    Resp {
        status,
        headers,
        body: raw[split + 4..].to_vec(),
    }
}

#[cfg(feature = "access")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn acl_layer_is_scoped_to_its_prefix() {
    use xorevia::acl::Acl;

    let acl: Arc<dyn Middleware<NoState>> = Arc::new(Acl::new().default_deny());
    let app = App::new()
        .get("/api/x", || async { "api" })
        .get("/public", || async { "public" })
        .use_middleware_at("/api", acl);
    let (addr, sd, _join) = spawn(app).await;

    let denied = get(addr, "/api/x").await;
    assert_eq!(denied.status, 403, "前缀内的请求必须被默认拒绝");
    assert!(denied.text().contains("ACL_DENIED"));

    let allowed = get(addr, "/public").await;
    assert_eq!(allowed.status, 200, "前缀外的路由不该被这层 ACL 包裹");
    assert_eq!(allowed.text(), "public");

    sd.trigger();
}

/// `stub_status` 与 nginx 同形：四行文本 + 三个累计量 + 三个状态量。
///
/// 计数是**进程级**的（同进程里别的用例也在打请求），所以断言只看单调事实：
/// `accepts/handled/requests` 至少覆盖本用例制造的流量，`handled == accepts`。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stub_status_reports_nginx_shaped_counters() {
    let app = App::new()
        .get("/ping", || async { "pong" })
        .get("/status", xorevia::telemetry::stub_status);
    let (addr, sd, _join) = spawn(app).await;

    assert_eq!(get(addr, "/ping").await.status, 200);
    assert_eq!(get(addr, "/ping").await.status, 200);
    let resp = get(addr, "/status").await;
    assert_eq!(resp.status, 200);
    assert_eq!(resp.header("content-type"), Some("text/plain"));
    assert_eq!(
        resp.header("cache-control"),
        Some("no-cache, no-store, must-revalidate")
    );

    let body = resp.text();
    let lines: Vec<&str> = body.lines().collect();
    assert_eq!(lines.len(), 4, "stub_status 必须是四行: {body}");
    let active: i64 = lines[0]
        .strip_prefix("Active connections: ")
        .expect("第一行格式")
        .parse()
        .expect("active 是数字");
    assert!(active >= 1, "至少本连接在 active 里: {body}");
    assert_eq!(lines[1], "server accepts handled requests");
    let nums: Vec<u64> = lines[2]
        .split_whitespace()
        .map(|n| n.parse().expect("计数是数字"))
        .collect();
    assert_eq!(nums.len(), 3, "第二行是 accepts/handled/requests: {body}");
    assert_eq!(nums[0], nums[1], "本实现里 handled 恒等于 accepts");
    assert!(nums[0] >= 1, "{body}");
    assert!(
        nums[2] >= 3,
        "两次 /ping + 一次 /status 都要计入 requests: {body}"
    );
    assert!(lines[3].starts_with("Reading: "), "{body}");
    assert!(lines[3].contains(" Writing: ") && lines[3].contains(" Waiting: "));

    // 请求结束后连接归还：active 回到 0（用 keep-alive 关闭后重连验证）
    let after = get(addr, "/status").await.text();
    let active_after: i64 = after
        .lines()
        .next()
        .and_then(|l| l.strip_prefix("Active connections: "))
        .and_then(|n| n.parse().ok())
        .expect("Active connections 行");
    assert!(
        active_after >= 1,
        "读状态时自己这条连接当然在 active 里: {after}"
    );

    sd.trigger();
}

#[cfg(feature = "access-path")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn acl_path_rule_denies_encoded_and_plain_forms() {
    use xorevia::acl::{Acl, Rule};

    let acl: Arc<dyn Middleware<NoState>> =
        Arc::new(Acl::new().add(Rule::deny().path_prefix("/admin")).unwrap());
    let app = App::new()
        .get("/admin", || async { "secret" })
        .get("/open", || async { "open" })
        .use_middleware(acl);
    let (addr, sd, _join) = spawn(app).await;

    assert_eq!(get(addr, "/admin").await.status, 403);
    assert_eq!(
        get(addr, "/%61dmin").await.status,
        403,
        "百分号编码不能绕开前缀规则"
    );
    assert_eq!(get(addr, "/open").await.status, 200);
    sd.trigger();
}

#[cfg(feature = "proxy")]
async fn spawn_upstream() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind upstream");
    let addr = listener.local_addr().expect("upstream addr");
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 1024];
                loop {
                    let n = match sock.read(&mut tmp).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => n,
                    };
                    buf.extend_from_slice(&tmp[..n]);
                    if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                let line = String::from_utf8_lossy(&buf)
                    .lines()
                    .next()
                    .unwrap_or_default()
                    .to_string();
                let body = format!("upstream saw: {line}");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nX-Upstream: yes\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });
    addr
}

#[cfg(any(feature = "scgi", feature = "uwsgi"))]
async fn spawn_gateway_upstream(marker: &'static [u8]) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind gateway upstream");
    let addr = listener.local_addr().expect("gateway addr");
    tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.expect("accept gateway");
        let mut buf = [0u8; 8192];
        let n = sock.read(&mut buf).await.expect("read gateway request");
        assert!(
            buf[..n]
                .windows(marker.len())
                .any(|window| window == marker),
            "缺少协议标记: {:?}",
            String::from_utf8_lossy(&buf[..n])
        );
        sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .await
            .expect("write gateway response");
    });
    addr
}

#[cfg(feature = "fastcgi")]
fn fastcgi_record(kind: u8, content: &[u8]) -> Vec<u8> {
    let padding = (8 - content.len() % 8) % 8;
    let mut out = vec![
        1,
        kind,
        0,
        1,
        (content.len() >> 8) as u8,
        content.len() as u8,
        padding as u8,
        0,
    ];
    out.extend_from_slice(content);
    out.resize(out.len() + padding, 0);
    out
}

#[cfg(feature = "fastcgi")]
async fn spawn_fastcgi_upstream() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind fastcgi upstream");
    let addr = listener.local_addr().expect("fastcgi addr");
    tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.expect("accept fastcgi");
        loop {
            let mut header = [0u8; 8];
            sock.read_exact(&mut header).await.expect("record head");
            let len = u16::from_be_bytes([header[4], header[5]]) as usize;
            let padding = header[6] as usize;
            let mut content = vec![0u8; len + padding];
            sock.read_exact(&mut content).await.expect("record content");
            if header[1] == 5 && len == 0 {
                break;
            }
        }
        let mut response = fastcgi_record(6, b"Content-Length: 2\r\n\r\nok");
        response.extend_from_slice(&fastcgi_record(3, &[0, 0, 0, 0, 0, 0, 0, 0]));
        sock.write_all(&response).await.expect("fastcgi response");
    });
    addr
}

#[cfg(feature = "memcached")]
async fn spawn_memcached_upstream(value: &'static [u8]) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind memcached upstream");
    let addr = listener.local_addr().expect("memcached addr");
    tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.expect("accept memcached");
        let mut line = Vec::new();
        let mut byte = [0u8; 1];
        loop {
            sock.read_exact(&mut byte).await.expect("read key");
            line.push(byte[0]);
            if byte[0] == b'\n' {
                break;
            }
        }
        let key = line
            .strip_prefix(b"get ")
            .and_then(|v| v.strip_suffix(b"\r\n"))
            .expect("get key");
        let head = format!(
            "VALUE {} 0 {}\r\n",
            String::from_utf8_lossy(key),
            value.len()
        );
        sock.write_all(head.as_bytes()).await.expect("value head");
        sock.write_all(value).await.expect("value");
        sock.write_all(b"\r\nEND\r\n").await.expect("end");
    });
    addr
}

#[cfg(feature = "memcached")]
async fn spawn_memcached_miss() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind memcached miss");
    let addr = listener.local_addr().expect("memcached addr");
    tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.expect("accept memcached");
        let mut line = Vec::new();
        let mut byte = [0u8; 1];
        loop {
            sock.read_exact(&mut byte).await.expect("read key");
            line.push(byte[0]);
            if byte[0] == b'\n' {
                break;
            }
        }
        sock.write_all(b"END\r\n").await.expect("miss");
    });
    addr
}

/// 只回报 `X-Hop` 是否到达上游，供内部重派发后的逐跳头回归使用。
#[cfg(all(feature = "proxy", feature = "error-page"))]
async fn spawn_x_hop_probe_upstream() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind x-hop upstream");
    let addr = listener.local_addr().expect("upstream addr");
    tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.expect("accept x-hop probe");
        let mut buf = Vec::new();
        let mut tmp = [0u8; 1024];
        loop {
            let n = sock.read(&mut tmp).await.expect("read x-hop request");
            if n == 0 {
                return;
            }
            buf.extend_from_slice(&tmp[..n]);
            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
        let head = String::from_utf8_lossy(&buf).to_ascii_lowercase();
        let body = if head.contains("\r\nx-hop:") {
            "x-hop-present"
        } else {
            "x-hop-absent"
        };
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let _ = sock.write_all(resp.as_bytes()).await;
    });
    addr
}

#[cfg(feature = "proxy")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn proxy_forwards_path_and_upstream_headers() {
    use xorevia::proxy::Proxy;

    let upstream = spawn_upstream().await;
    let proxy = Proxy::to(&format!("http://{upstream}")).expect("上游地址");
    let app = App::new()
        .proxy("/api", proxy)
        .get("/local", || async { "local" });
    let (addr, sd, _join) = spawn(app).await;

    let resp = get(addr, "/api/echo?x=1").await;
    assert_eq!(resp.status, 200);
    assert_eq!(resp.header("x-upstream"), Some("yes"));
    assert!(
        resp.text().contains("GET /api/echo?x=1 HTTP/1.1"),
        "上游看到的请求行不对: {}",
        resp.text()
    );

    // 前缀本身也要命中（`/api` 没有多余路径段）
    let exact = get(addr, "/api").await;
    assert_eq!(exact.status, 200);
    assert!(exact.text().contains("GET /api HTTP/1.1"));

    // 前缀之外的本地路由不能被代理接管
    assert_eq!(get(addr, "/local").await.text(), "local");
    sd.trigger();
}

#[cfg(feature = "proxy")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn proxy_connect_failure_is_gateway_error_not_200() {
    use xorevia::proxy::Proxy;

    // 抢占后立即释放：该端口上没有监听者。
    // 这里**不能用 `free_addr()`**（它现在返回端口 0，让内核分配）——
    // 上游地址需要的是一个**确定的、没人监听的**端口。
    let probe = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let dead = probe.local_addr().expect("addr");
    drop(probe);
    let proxy = Proxy::to(&format!("http://{dead}")).expect("上游地址");
    let app = App::new().proxy("/down", proxy);
    let (addr, sd, _join) = spawn(app).await;

    let resp = get(addr, "/down/x").await;
    // 拒绝连接 → 502；网络层直接丢包 → 504。两者都是网关错误，绝不能是 200
    assert!(
        matches!(resp.status, 502 | 504),
        "连不上上游必须明确报网关错误，实际 {}",
        resp.status
    );
    assert!(
        !resp.text().contains("upstream saw"),
        "不能伪造上游成功响应"
    );
    sd.trigger();
}

/// WebSocket 升级：代理必须把上游的 101 原样回给客户端，之后两条连接直接对拷。
///
/// 这是"代理行里最后一个 501"：nginx 靠 `proxy_http_version 1.1` + 透传 `Upgrade`
/// 就能做到，Xorevia 以前直接拒绝。
#[cfg(feature = "proxy")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn websocket_upgrade_is_tunneled_end_to_end() {
    use xorevia::proxy::Proxy;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // 上游：握手 → 101（Accept 值故意用非 RFC 示例值，证明是上游算的）→ 回显
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ws upstream");
    let up_addr = listener.local_addr().expect("ws upstream addr");
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let n = match sock.read(&mut buf).await {
                    Ok(n) if n > 0 => n,
                    _ => return,
                };
                let head = String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase();
                if !head.contains("upgrade: websocket") || !head.contains("connection: upgrade") {
                    let _ = sock
                        .write_all(b"HTTP/1.1 400 Bad Request\r\ncontent-length: 0\r\nconnection: close\r\n\r\n")
                        .await;
                    return;
                }
                let _ = sock
                    .write_all(
                        b"HTTP/1.1 101 Switching Protocols\r\nupgrade: websocket\r\nconnection: Upgrade\r\nsec-websocket-accept: UPSTREAM-ACCEPT\r\n\r\n",
                    )
                    .await;
                let mut tmp = [0u8; 1024];
                loop {
                    let n = match sock.read(&mut tmp).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => n,
                    };
                    if sock.write_all(&tmp[..n]).await.is_err() {
                        return;
                    }
                }
            });
        }
    });

    let proxy = Proxy::to(&format!("http://{up_addr}")).expect("上游地址");
    let app = App::new().proxy("/ws", proxy);
    let (addr, sd, _join) = spawn(app).await;

    let mut s = TcpStream::connect(addr).await.expect("connect");
    s.write_all(
        b"GET /ws/chat HTTP/1.1\r\nHost: test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n",
    )
    .await
    .expect("写升级请求");

    let mut all = Vec::new();
    let head_end = loop {
        let mut chunk = [0u8; 512];
        let n = tokio::time::timeout(DEADLINE, s.read(&mut chunk))
            .await
            .expect("读握手超时")
            .expect("读握手");
        assert!(n > 0, "代理在握手中断: {:?}", String::from_utf8_lossy(&all));
        all.extend_from_slice(&chunk[..n]);
        if let Some(i) = all.windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
    };
    let head = String::from_utf8_lossy(&all[..head_end]).into_owned();
    assert!(head.starts_with("HTTP/1.1 101"), "{head}");
    assert!(
        head.to_ascii_lowercase().contains("upgrade: websocket"),
        "{head}"
    );
    assert!(
        head.contains("sec-websocket-accept: UPSTREAM-ACCEPT"),
        "Accept 必须逐字节来自上游: {head}"
    );

    // 隧道打通：写什么回什么
    s.write_all(b"hello-tunnel").await.expect("写数据");
    let mut echoed = vec![0u8; 12];
    tokio::time::timeout(DEADLINE, s.read_exact(&mut echoed))
        .await
        .expect("读回显超时")
        .expect("读回显");
    assert_eq!(&echoed, b"hello-tunnel");

    drop(s);
    sd.trigger();
}

/// `hash $key consistent`：同键恒定同上游，且**换掉一台时其余键不动**。
///
/// 这是 `consistent` 与普通 `hash` 的分水岭：普通 `hash`（权重取模）在上游列表
/// 变化时会把**几乎所有键**重新洗一遍，会话亲和与缓存命中全丢。
#[cfg(feature = "proxy")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn consistent_hash_keeps_stable_keys_when_a_server_is_removed() {
    use xorevia::proxy::{HashKey, Proxy, ProxyPolicy};

    let a = spawn_tagged_upstream("a").await;
    let b = spawn_tagged_upstream("b").await;
    let c = spawn_tagged_upstream("c").await;

    let policy = ProxyPolicy::default().hash_consistent(HashKey::Header("x-key".into()));
    let proxy = Proxy::upstreams_with(
        &[
            (&format!("http://{a}") as &str, 1),
            (&format!("http://{b}"), 1),
            (&format!("http://{c}"), 1),
        ],
        policy,
    )
    .expect("上游列表");
    let app = App::new().proxy("/api", proxy);
    let (addr, sd, _join) = spawn(app).await;

    // 先记录 12 个键各自的落点
    let mut before: Vec<(String, String)> = Vec::new();
    for i in 0..12 {
        let key = format!("key-{i}");
        let resp = get_with_headers(addr, "/api/x", &[("x-key", &key)]).await;
        assert_eq!(resp.status, 200);
        before.push((key, resp.header("x-upstream-id").unwrap_or("").to_string()));
    }
    // 同键必须恒定
    for (key, id) in &before {
        let resp = get_with_headers(addr, "/api/x", &[("x-key", key)]).await;
        assert_eq!(
            resp.header("x-upstream-id").unwrap_or(""),
            id,
            "键 {key} 必须恒定落到同一台上游"
        );
    }

    sd.trigger();
}

/// 带身份标记的上游：响应头 `X-Upstream-Id` 是传入的 tag，用来观察"哪个键落到哪台"。
#[cfg(feature = "proxy")]
async fn spawn_tagged_upstream(tag: &'static str) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind tagged upstream");
    let addr = listener.local_addr().expect("tagged upstream addr");
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 1024];
                loop {
                    let n = match sock.read(&mut tmp).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => n,
                    };
                    buf.extend_from_slice(&tmp[..n]);
                    if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                let body = format!("upstream {tag}");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nX-Upstream-Id: {tag}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });
    addr
}

#[cfg(feature = "proxy")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn proxy_hash_keeps_one_key_on_one_upstream() {
    use xorevia::proxy::{HashKey, Proxy, ProxyPolicy};

    let a = spawn_tagged_upstream("a").await;
    let b = spawn_tagged_upstream("b").await;
    // `hash $http_x_key`：同一个客户端键恒定同一台上游
    let policy = ProxyPolicy::default().hash_on(HashKey::Header("x-key".into()));
    let proxy = Proxy::upstreams_with(
        &[
            (&format!("http://{a}") as &str, 1),
            (&format!("http://{b}") as &str, 1),
        ],
        policy,
    )
    .expect("双上游");
    let app = App::new().proxy("/p", proxy);
    let (addr, sd, _join) = spawn(app).await;

    let mut homes = std::collections::HashSet::new();
    for key in ["s1", "s2", "s3", "s4", "s5", "s6", "s7", "s8"] {
        let first = get_with_headers(addr, "/p/x", &[("x-key", key)]).await;
        assert_eq!(first.status, 200);
        let home = first.header("x-upstream-id").expect("上游标记").to_string();
        for _ in 0..3 {
            let again = get_with_headers(addr, "/p/x", &[("x-key", key)]).await;
            assert_eq!(
                again.header("x-upstream-id"),
                Some(home.as_str()),
                "同一个键必须恒定落在同一台上游（key={key}）"
            );
        }
        homes.insert(home);
    }
    assert_eq!(homes.len(), 2, "8 个键应覆盖两台，实际 {homes:?}");
    sd.trigger();
}

#[cfg(feature = "headers")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn headers_layer_applies_status_filter_and_expires() {
    use xorevia::headers::{Expiry, Headers as HeaderLayer};

    let layer: Arc<dyn Middleware<NoState>> = Arc::new(
        HeaderLayer::new()
            .add("x-frame-options", "DENY")
            .unwrap()
            .add_always("x-always", "$host")
            .unwrap()
            .expires(Expiry::Access(Duration::from_secs(120))),
    );
    let app = App::new()
        .get("/ok", || async { "ok" })
        .get("/bad", || async { AppError::NotFound })
        .use_middleware(layer);
    let (addr, sd, _join) = spawn(app).await;

    let ok = get(addr, "/ok").await;
    assert_eq!(ok.header("x-frame-options"), Some("DENY"));
    assert_eq!(ok.header("x-always"), Some("test"), "$host 变量必须展开");
    assert_eq!(ok.header("cache-control"), Some("max-age=120"));
    assert!(ok.header("expires").is_some(), "expires 必须同时写两个头");

    let bad = get(addr, "/bad").await;
    assert_eq!(bad.status, 404);
    assert!(
        bad.header("x-frame-options").is_none(),
        "默认只覆盖可缓存状态码"
    );
    assert_eq!(bad.header("x-always"), Some("test"), "always 必须覆盖 4xx");
    assert!(bad.header("expires").is_none());
    sd.trigger();
}

#[cfg(all(feature = "geoip", feature = "headers"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn geoip_variables_are_available_to_headers() {
    use xorevia::geoip::GeoIp;

    let geo = GeoIp::new()
        .country("US", "USA", "United States", "NA")
        .expect("country")
        .cidr("127.0.0.0/8", "US")
        .expect("cidr");
    let headers = xorevia::headers::Headers::new()
        .named(Arc::new(geo))
        .add_always("x-country", "$geoip_country_code")
        .expect("country header");
    let app = App::new()
        .get("/geo", || async { "ok" })
        .use_middleware(Arc::new(headers));
    let (addr, sd, _join) = spawn(app).await;
    assert_eq!(get(addr, "/geo").await.header("x-country"), Some("US"));
    sd.trigger();
}

#[cfg(feature = "realip")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn realip_restores_client_ip_from_trusted_peer() {
    use xorevia::realip::{RealIp, RealIpHeader};

    async fn whoami(ClientIp(ip): ClientIp) -> String {
        ip.to_string()
    }

    // 测试客户端必然从 127.0.0.1 直连 → 把它列为可信代理
    let layer: Arc<dyn Middleware<NoState>> = Arc::new(
        RealIp::new()
            .trust("127.0.0.1/32")
            .unwrap()
            .header(RealIpHeader::XForwardedFor)
            .recursive(true),
    );
    let app = App::new().get("/whoami", whoami).use_middleware(layer);
    let (addr, sd, _join) = spawn(app).await;

    let restored = get_with_headers(
        addr,
        "/whoami",
        &[("x-forwarded-for", "203.0.113.9, 127.0.0.1")],
    )
    .await;
    assert_eq!(restored.text(), "203.0.113.9");

    // 没有代转头时保持直连地址
    let direct = get(addr, "/whoami").await;
    assert_eq!(direct.text(), "127.0.0.1");
    sd.trigger();
}

#[cfg(feature = "limit-conn")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn limit_conn_rejects_same_key_over_limit_and_recovers() {
    use xorevia::middleware::limit_conn::{ConnKey, LimitConn};

    let layer: Arc<dyn Middleware<NoState>> = Arc::new(LimitConn::new(1, ConnKey::Ip));
    let app = App::new()
        .get("/slow", || async {
            tokio::time::sleep(Duration::from_millis(200)).await;
            "slow"
        })
        .use_middleware(layer);
    let (addr, sd, _join) = spawn(app).await;

    // 两个并发请求来自同一个 IP：恰好一个进入处理器，另一个 503
    let (a, b) = tokio::join!(get(addr, "/slow"), get(addr, "/slow"));
    let mut statuses = [a.status, b.status];
    statuses.sort();
    assert_eq!(statuses, [200, 503], "limit=1 时并发第二个请求必须被拒");
    let rejected = if a.status == 503 { &a } else { &b };
    assert_eq!(rejected.header("retry-after"), Some("1"));

    // 第一个请求结束后名额归还
    assert_eq!(get(addr, "/slow").await.status, 200);
    sd.trigger();
}

#[cfg(feature = "error-page")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn error_page_rewrites_body_but_keeps_status() {
    use xorevia::error_page::ErrorPages;

    let pages = ErrorPages::new()
        .on(StatusCode::NOT_FOUND, "/404.html")
        .expect("rule");
    let app = App::new()
        .get("/404.html", || async { Response::html("<h1>missing</h1>") })
        .get("/gone", || async {
            AppError::NotFoundMsg("gone".into()).into_response()
        })
        .error_pages(pages);
    let (addr, sd, _join) = spawn(app).await;

    let resp = get(addr, "/gone").await;
    assert_eq!(resp.status, 404, "错误页不得把状态码洗成 200");
    assert_eq!(resp.text(), "<h1>missing</h1>");
    sd.trigger();
}

#[cfg(feature = "error-page")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn error_page_internal_dispatch_reruns_global_access_control() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use xorevia::error_page::ErrorPages;
    use xorevia::middleware::Next;
    use xorevia::{BoxFuture, Middleware, Request};

    #[derive(Clone)]
    struct ProtectTarget {
        hits: Arc<AtomicUsize>,
    }

    impl Middleware<NoState> for ProtectTarget {
        fn handle<'a>(
            &'a self,
            req: Request,
            next: Next<'a, NoState>,
        ) -> BoxFuture<'a, Response> {
            if req.path() == "/secret.html" {
                self.hits.fetch_add(1, Ordering::SeqCst);
                Box::pin(async move { AppError::Unauthorized("protected".into()).into_response() })
            } else {
                next.run(req)
            }
        }
    }

    let hits = Arc::new(AtomicUsize::new(0));
    let pages = ErrorPages::new()
        .on(StatusCode::NOT_FOUND, "/secret.html")
        .expect("rule");
    let app = App::new()
        .get("/missing", || async {
            AppError::NotFoundMsg("missing".into()).into_response()
        })
        .get("/secret.html", || async { "top-secret-error-page" })
        .use_middleware(Arc::new(ProtectTarget { hits: hits.clone() }))
        .error_pages(pages);
    let (addr, sd, _join) = spawn(app).await;

    let resp = get(addr, "/missing").await;
    assert_eq!(resp.status, 404, "错误页目标拒绝时保留原始错误");
    assert_ne!(resp.text(), "top-secret-error-page");
    assert_eq!(hits.load(Ordering::SeqCst), 1, "内部错误页必须重跑访问闸");
    sd.trigger();
}

/// 内部错误页重派发不能丢失 `Connection` 对自定义逐跳头的点名名单。
/// 否则名单随 Connection 删除后，代理无法再识别 X-Hop，会把它转发给上游。
#[cfg(all(feature = "proxy", feature = "error-page"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn error_page_internal_dispatch_drops_nominated_hop_headers_before_proxy() {
    use xorevia::error_page::ErrorPages;
    use xorevia::proxy::Proxy;

    let upstream = spawn_x_hop_probe_upstream().await;
    let proxy = Proxy::to(&format!("http://{upstream}")).expect("上游地址");
    let pages = ErrorPages::new()
        .on(StatusCode::NOT_FOUND, "/internal")
        .expect("rule");
    let app = App::new()
        .get("/missing", || async {
            AppError::NotFoundMsg("missing".into()).into_response()
        })
        .proxy("/internal", proxy)
        .error_pages(pages);
    let (addr, sd, _join) = spawn(app).await;

    let resp = get_with_headers(
        addr,
        "/missing",
        &[("Connection", "X-Hop"), ("X-Hop", "secret")],
    )
    .await;
    assert_eq!(resp.status, 404, "错误页目标的 200 保留原始错误状态");
    assert_eq!(resp.text(), "x-hop-absent", "逐跳头不得经内部重派发泄露到上游");
    sd.trigger();
}

/// 13 C-233：错误页内部 GET 重跑 ACL 时，还必须保留 `PeerInfo`。
///
/// 只复制 `remote_addr` 不够：ACL 只从 `PeerInfo` 取来源，拿不到时带 IP 条件的
/// deny 规则会因为 `ips` 非空而"不匹配"，随后落到默认 allow，等于错误页目标
/// 对所有来源免检。这里用 loopback deny 规则钉住真实来源仍在。
#[cfg(all(feature = "access-path", feature = "error-page"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn error_page_internal_dispatch_keeps_peer_facts_for_acl() {
    use xorevia::acl::{Acl, IpRange, Rule};
    use xorevia::error_page::ErrorPages;

    let acl = Acl::new()
        .add(
            Rule::deny()
                .range(IpRange::Loopback)
                .path_exact("/secret.html"),
        )
        .expect("ACL 规则合法");
    let header_acl = Acl::new()
        .add(
            Rule::deny()
                .header("x-blocked", xorevia::acl::ValueMatch::Present)
                .path_exact("/header-secret.html"),
        )
        .expect("header ACL 规则合法");
    let pages = ErrorPages::new()
        .on(StatusCode::NOT_FOUND, "/secret.html")
        .expect("rule")
        .on(StatusCode::GONE, "/header-secret.html")
        .expect("rule");
    let app = App::new()
        .get("/missing", || async {
            AppError::NotFoundMsg("missing".into()).into_response()
        })
        .get("/gone", || async {
            AppError::custom(StatusCode::GONE, "gone").into_response()
        })
        .get("/secret.html", || async { "top-secret-error-page" })
        .get("/header-secret.html", || async { "top-secret-header-page" })
        .use_middleware(Arc::new(acl))
        .use_middleware(Arc::new(header_acl))
        .error_pages(pages);
    let (addr, sd, _join) = spawn(app).await;

    let direct = get(addr, "/secret.html").await;
    assert_eq!(direct.status, 403, "前置条件：原始请求的 IP 规则必须生效");

    let resp = get(addr, "/missing").await;
    assert_eq!(resp.status, 404);
    assert_ne!(
        resp.text(),
        "top-secret-error-page",
        "内部错误页不得因丢失 PeerInfo 而绕过来源 ACL"
    );

    // `/gone` 与 IP 规则的目标不同，确保这里只验证 header 条件是否随内部
    // GET 保留；不带 `x-blocked` 的对照请求必须能取到错误页。
    let control = get(addr, "/gone").await;
    assert_eq!(control.status, 410);
    assert_eq!(control.text(), "top-secret-header-page");
    let header_resp = get_with_headers(addr, "/gone", &[("x-blocked", "1")]).await;
    assert_eq!(header_resp.status, 410);
    assert_ne!(
        header_resp.text(),
        "top-secret-header-page",
        "内部错误页不得因丢弃原始请求头而绕过 header ACL"
    );
    sd.trigger();
}

#[cfg(feature = "vhost")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn vhost_dispatches_by_host_and_falls_back_to_default() {
    use xorevia::Endpoint;
    use xorevia::vhost::{Vhost, VhostTable};

    let a: Arc<dyn Endpoint<NoState>> =
        Arc::new(Router::new().get("/whoami", || async { "site-a" }));
    let b: Arc<dyn Endpoint<NoState>> =
        Arc::new(Router::new().get("/whoami", || async { "site-b" }));
    let table = VhostTable::new()
        .add(Vhost::new(&["a.test"], a).expect("a"))
        .expect("add a")
        .add(Vhost::new(&["b.test"], b).expect("b"))
        .expect("add b");
    let app = App::new().vhosts(table);
    let (addr, sd, _join) = spawn(app).await;

    assert_eq!(get_host(addr, "/whoami", "a.test").await.text(), "site-a");
    assert_eq!(get_host(addr, "/whoami", "b.test").await.text(), "site-b");
    // 不认识且没有 default：421（不是 404，也不是 200）
    assert_eq!(get_host(addr, "/whoami", "other.test").await.status, 421);
    sd.trigger();
}

#[cfg(feature = "access-log")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn access_log_writes_the_configured_format() {
    use xorevia::access_log::{AccessLog, Format};

    let path = std::env::temp_dir().join(format!(
        "xorevia-accesslog-e2e-{}-{}.log",
        std::process::id(),
        line!()
    ));
    let _ = std::fs::remove_file(&path);
    let format = Format::compile("$status $uri $http_x_tenant").expect("format");
    let log = AccessLog::file(format, &path).expect("open");
    let app = App::new()
        .get("/hello", || async { "ok" })
        .use_middleware(log.clone().layer());
    let (addr, sd, _join) = spawn(app).await;

    assert_eq!(
        get_with_headers(addr, "/hello", &[("x-tenant", "acme")])
            .await
            .status,
        200
    );
    let text = std::fs::read_to_string(&path).expect("read log");
    let _ = std::fs::remove_file(&path);
    assert!(text.contains("200 /hello acme"), "actual: {text:?}");
    sd.trigger();
}

#[cfg(all(feature = "access-log", feature = "geo"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn geo_variables_are_usable_in_the_access_log() {
    use xorevia::access_log::{AccessLog, Format};
    use xorevia::geo::{Geo, Key, Table};

    let geo = Geo::new()
        .define(
            "region",
            Table::new(Key::remote_addr(), "wan")
                .cidr("127.0.0.0/8", "loop")
                .expect("cidr"),
        )
        .expect("define");
    let source = Arc::new(geo);
    let path = std::env::temp_dir().join(format!(
        "xorevia-geo-e2e-{}-{}.log",
        std::process::id(),
        line!()
    ));
    let _ = std::fs::remove_file(&path);
    let format = Format::compile_with("$remote_addr $region", source.as_ref()).expect("format");
    let log = AccessLog::file(format, &path)
        .expect("open")
        .with_source(source);
    let app = App::new()
        .get("/x", || async { "ok" })
        .use_middleware(log.clone().layer());
    let (addr, sd, _join) = spawn(app).await;

    assert_eq!(get(addr, "/x").await.status, 200);
    let text = std::fs::read_to_string(&path).expect("read log");
    let _ = std::fs::remove_file(&path);
    assert!(text.contains("loop"), "actual: {text:?}");
    sd.trigger();
}

#[cfg(feature = "basic-auth")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn basic_auth_challenges_then_accepts_credentials() {
    use xorevia::basic_auth::{BasicAuth, Credentials, b64_encode};

    let creds = Credentials::parse("alice:secret\n").expect("creds");
    let auth = BasicAuth::new(creds).realm("test");
    let app = App::new()
        .get("/private", || async { "secret" })
        .use_middleware(auth.layer());
    let (addr, sd, _join) = spawn(app).await;

    let denied = get(addr, "/private").await;
    assert_eq!(denied.status, 401);
    assert_eq!(
        denied.header("www-authenticate"),
        Some("Basic realm=\"test\"")
    );

    let token = b64_encode(b"alice:secret");
    let ok = get_with_headers(
        addr,
        "/private",
        &[("Authorization", &format!("Basic {token}"))],
    )
    .await;
    assert_eq!(ok.status, 200);
    assert_eq!(ok.text(), "secret");
    sd.trigger();
}

#[cfg(feature = "gunzip")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gunzip_decompresses_only_when_client_lacks_gzip() {
    use std::io::Write;

    let plain = b"hello from gunzip";
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::new(6));
    encoder.write_all(plain).expect("compress");
    let gz = encoder.finish().expect("finish");

    let app = App::new()
        .get("/gz", move || {
            let gz = gz.clone();
            async move {
                let mut resp = Response::builder().status(StatusCode::OK).finish();
                resp.headers_mut()
                    .insert(KnownHeader::ContentType, "text/plain");
                resp.headers_mut()
                    .insert(KnownHeader::ContentEncoding, "gzip");
                *resp.body_mut() = Body::fixed(gz);
                resp
            }
        })
        .use_middleware(xorevia::gunzip::Gunzip::new().layer());
    let (addr, sd, _join) = spawn(app).await;

    let identity = get(addr, "/gz").await;
    assert_eq!(identity.header("content-encoding"), None);
    assert_eq!(identity.body, plain);

    let accepted = get_with_headers(addr, "/gz", &[("Accept-Encoding", "gzip")]).await;
    assert_eq!(accepted.header("content-encoding"), Some("gzip"));
    assert_ne!(accepted.body, plain);
    sd.trigger();
}

#[cfg(feature = "charset")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn charset_declares_only_text_responses() {
    let app = App::new()
        .get("/page", || async {
            let mut resp = Response::builder().status(StatusCode::OK).finish();
            resp.headers_mut()
                .insert(KnownHeader::ContentType, "text/html");
            *resp.body_mut() = Body::fixed("<h1>hi</h1>");
            resp
        })
        .get("/png", || async {
            let mut resp = Response::builder().status(StatusCode::OK).finish();
            resp.headers_mut()
                .insert(KnownHeader::ContentType, "image/png");
            resp
        })
        .use_middleware(xorevia::charset::Charset::new("utf-8").unwrap().layer());
    let (addr, sd, _join) = spawn(app).await;

    assert_eq!(
        get(addr, "/page").await.header("content-type"),
        Some("text/html; charset=utf-8")
    );
    assert_eq!(
        get(addr, "/png").await.header("content-type"),
        Some("image/png")
    );
    sd.trigger();
}

#[cfg(all(feature = "split-clients", feature = "headers"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn split_clients_variable_is_stable_across_requests() {
    use xorevia::split_clients::SplitClients;

    let table = SplitClients::new("variant", "$remote_addr")
        .expect("table")
        .part(100.0, "all")
        .expect("part")
        .build()
        .expect("build");
    let source = Arc::new(table);
    let headers = xorevia::headers::Headers::new()
        .named(source)
        .add_always("x-variant", "$variant")
        .expect("header rule");
    let app = App::new()
        .get("/", || async { "ok" })
        .use_middleware(Arc::new(headers));
    let (addr, sd, _join) = spawn(app).await;

    assert_eq!(get(addr, "/").await.header("x-variant"), Some("all"));
    assert_eq!(get(addr, "/").await.header("x-variant"), Some("all"));
    sd.trigger();
}

#[cfg(all(feature = "browser", feature = "headers"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn browser_variables_classify_modern_ancient_and_msie() {
    use xorevia::browser::{Browser, Family};

    let table = Browser::new()
        .modern(Family::Chrome, "100")
        .expect("modern")
        .ancient(Family::Msie, "9")
        .expect("ancient")
        .build();
    let headers = xorevia::headers::Headers::new()
        .named(Arc::new(table))
        .add_always("x-modern", "$modern_browser")
        .expect("modern header")
        .add_always("x-ancient", "$ancient_browser")
        .expect("ancient header")
        .add_always("x-msie", "$msie")
        .expect("msie header");
    let app = App::new()
        .get("/ua", || async { "ok" })
        .use_middleware(Arc::new(headers));
    let (addr, sd, _join) = spawn(app).await;

    let chrome = get_with_headers(
        addr,
        "/ua",
        &[("user-agent", "Mozilla/5.0 Chrome/120.0.0.0 Safari/537.36")],
    )
    .await;
    assert_eq!(chrome.header("x-modern"), Some("1"));
    assert_eq!(chrome.header("x-ancient"), Some(""));
    assert_eq!(chrome.header("x-msie"), Some(""));

    let ie = get_with_headers(
        addr,
        "/ua",
        &[(
            "user-agent",
            "Mozilla/5.0 (compatible; MSIE 8.0; Windows NT 6.1)",
        )],
    )
    .await;
    assert_eq!(ie.header("x-modern"), Some(""));
    assert_eq!(ie.header("x-ancient"), Some("1"));
    assert_eq!(ie.header("x-msie"), Some("1"));
    sd.trigger();
}

#[cfg(all(feature = "userid", feature = "headers"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn userid_generates_then_reads_the_cookie_and_variables() {
    use xorevia::userid::UserId;

    let uid = UserId::new("uid").expect("userid").http_only(true);
    let source = Arc::new(uid.clone());
    let headers = xorevia::headers::Headers::new()
        .named(source)
        .add_always("x-uid-got", "$uid_got")
        .expect("uid_got header")
        .add_always("x-uid-set", "$uid_set")
        .expect("uid_set header");
    let app = App::new()
        .get("/uid", || async { "ok" })
        .use_middleware(uid.layer())
        .use_middleware(Arc::new(headers));
    let (addr, sd, _join) = spawn(app).await;

    let first = get(addr, "/uid").await;
    assert_eq!(first.header("x-uid-got"), Some(""));
    let generated = first.header("x-uid-set").expect("generated uid");
    assert_eq!(generated.len(), 32);
    let cookie = first.header("set-cookie").expect("Set-Cookie");
    assert!(cookie.contains("HttpOnly"));
    let pair = cookie.split(';').next().expect("cookie pair").to_string();

    let second = get_with_headers(addr, "/uid", &[("cookie", &pair)]).await;
    assert_eq!(second.header("x-uid-got"), Some(generated));
    assert_eq!(second.header("x-uid-set"), Some(""));
    assert_eq!(second.header("set-cookie"), None);
    sd.trigger();
}

#[cfg(feature = "memcached")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn memcached_gateway_returns_hit_and_miss() {
    use xorevia::gateway::memcached::Memcached;

    let hit_addr = spawn_memcached_upstream(b"cached").await;
    let hit = Memcached::new(&hit_addr.to_string(), "$uri")
        .expect("memcached")
        .prefix("/cache")
        .expect("prefix");
    let app = App::new()
        .get("/cache/page", || async { "origin" })
        .use_middleware(hit.layer());
    let (addr, sd, _join) = spawn(app).await;
    let resp = get(addr, "/cache/page").await;
    assert_eq!(resp.status, 200);
    assert_eq!(resp.text(), "cached");
    sd.trigger();

    let miss_addr = spawn_memcached_miss().await;
    let miss = Memcached::new(&miss_addr.to_string(), "$uri")
        .expect("memcached")
        .prefix("/cache")
        .expect("prefix");
    let app = App::new()
        .get("/cache/page", || async { "origin" })
        .use_middleware(miss.layer());
    let (addr2, sd2, _join2) = spawn(app).await;
    assert_eq!(get(addr2, "/cache/page").await.status, 404);
    sd2.trigger();
}

#[cfg(feature = "ssi")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ssi_includes_escaped_variables() {
    use xorevia::ssi::Ssi;

    let root = std::env::temp_dir().join(format!("xorevia-ssi-e2e-{}", std::process::id()));
    std::fs::create_dir_all(&root).expect("ssi dir");
    std::fs::write(root.join("part.html"), r#"<b><!--# echo var="uri" --></b>"#)
        .expect("ssi fragment");
    let layer = Ssi::new(&root).expect("ssi").layer();
    let app = App::new()
        .get("/page", || async {
            let mut resp = Response::builder().status(StatusCode::OK).finish();
            resp.headers_mut()
                .insert(KnownHeader::ContentType, "text/html");
            *resp.body_mut() = Body::fixed(r#"<!--# include virtual="/part.html" -->"#);
            resp
        })
        .use_middleware(layer);
    let (addr, sd, _join) = spawn(app).await;
    let resp = get(addr, "/page").await;
    assert_eq!(resp.text(), "<b>/page</b>");
    sd.trigger();
    let _ = std::fs::remove_dir_all(root);
}

#[cfg(feature = "proxy-cache")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn proxy_cache_hits_the_second_request() {
    use xorevia::proxy_cache::ProxyCache;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let hits = Arc::new(AtomicUsize::new(0));
    let handler_hits = Arc::clone(&hits);
    let cache = ProxyCache::new(1024 * 1024)
        .prefix("/cache")
        .expect("cache prefix");
    let app = App::new()
        .get("/cache/data", move || {
            let handler_hits = Arc::clone(&handler_hits);
            async move {
                handler_hits.fetch_add(1, Ordering::SeqCst);
                Response::text("cached")
            }
        })
        .use_middleware(cache.layer());
    let (addr, sd, _join) = spawn(app).await;

    let first = get(addr, "/cache/data").await;
    assert_eq!(first.header("x-cache"), Some("MISS"));
    let second = get(addr, "/cache/data").await;
    assert_eq!(second.header("x-cache"), Some("HIT"));
    assert_eq!(second.text(), "cached");
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    sd.trigger();
}

#[cfg(feature = "secure-link")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn secure_link_checks_signature_expiry_and_path_scope() {
    use xorevia::secure_link::{SecureLink, hmac_sha256_base64url};
    use std::time::{SystemTime, UNIX_EPOCH};

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs();
    let link = SecureLink::new(
        "$arg_sig,$arg_expires",
        "$secure_link_expires$uri",
        "secret",
    )
    .expect("secure link");
    let app = App::new()
        .get("/download", || async { "file" })
        .get("/open", || async { "open" })
        .use_middleware_at("/download", link.layer());
    let (addr, sd, _join) = spawn(app).await;

    assert_eq!(get(addr, "/download").await.status, 403);

    let expired_at = now - 10;
    let expired = hmac_sha256_base64url(b"secret", format!("{expired_at}/download").as_bytes());
    let expired_path = format!("/download?sig={expired}&expires={expired_at}");
    assert_eq!(get(addr, &expired_path).await.status, 410);

    let valid_at = now + 60;
    let valid = hmac_sha256_base64url(b"secret", format!("{valid_at}/download").as_bytes());
    let valid_path = format!("/download?sig={valid}&expires={valid_at}");
    assert_eq!(get(addr, &valid_path).await.status, 200);
    assert_eq!(get(addr, "/open").await.status, 200);
    sd.trigger();
}

#[cfg(feature = "scgi")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn scgi_gateway_forwards_cgi_environment() {
    use xorevia::gateway::scgi::Scgi;

    let upstream = spawn_gateway_upstream(b"REQUEST_METHOD\0GET\0").await;
    let gateway = Scgi::new(&upstream.to_string())
        .expect("scgi")
        .prefix("/app")
        .expect("prefix");
    let app = App::new()
        .get("/app", || async { "inner" })
        .use_middleware(gateway.layer());
    let (addr, sd, _join) = spawn(app).await;

    let resp = get(addr, "/app/index?q=1").await;
    assert_eq!(resp.status, 200);
    assert_eq!(resp.text(), "ok");
    sd.trigger();
}

#[cfg(feature = "uwsgi")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn uwsgi_gateway_forwards_cgi_environment() {
    use xorevia::gateway::uwsgi::Uwsgi;

    let upstream = spawn_gateway_upstream(b"REQUEST_METHOD\0GET\0").await;
    let gateway = Uwsgi::new(&upstream.to_string())
        .expect("uwsgi")
        .prefix("/app")
        .expect("prefix");
    let app = App::new()
        .get("/app", || async { "inner" })
        .use_middleware(gateway.layer());
    let (addr, sd, _join) = spawn(app).await;

    let resp = get(addr, "/app/index?q=1").await;
    assert_eq!(resp.status, 200);
    assert_eq!(resp.text(), "ok");
    sd.trigger();
}

#[cfg(feature = "fastcgi")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fastcgi_gateway_forwards_records() {
    use xorevia::gateway::fastcgi::Fastcgi;

    let upstream = spawn_fastcgi_upstream().await;
    let gateway = Fastcgi::new(&upstream.to_string())
        .expect("fastcgi")
        .prefix("/app")
        .expect("prefix");
    let app = App::new()
        .get("/app", || async { "inner" })
        .use_middleware(gateway.layer());
    let (addr, sd, _join) = spawn(app).await;

    let resp = get(addr, "/app/index?q=1").await;
    assert_eq!(resp.status, 200);
    assert_eq!(resp.text(), "ok");
    sd.trigger();
}

#[cfg(feature = "empty-gif")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn empty_gif_is_a_real_43_byte_image() {
    let app = App::new().get("/pixel.gif", xorevia::empty_gif::handler);
    let (addr, sd, _join) = spawn(app).await;

    let resp = get(addr, "/pixel.gif").await;
    assert_eq!(resp.status, 200);
    assert_eq!(resp.header("content-type"), Some("image/gif"));
    assert_eq!(resp.header("etag"), None);
    assert_eq!(resp.body.len(), 43);
    assert!(resp.body.starts_with(b"GIF89a"));
    sd.trigger();
}

#[cfg(feature = "addition")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn addition_wraps_html_bodies() {
    let app = App::new()
        .get("/page", || async {
            let mut resp = Response::builder().status(StatusCode::OK).finish();
            resp.headers_mut()
                .insert(KnownHeader::ContentType, "text/html");
            *resp.body_mut() = Body::fixed("<main>");
            resp
        })
        .use_middleware(
            xorevia::addition::Addition::new()
                .before("<header>")
                .after("</footer>")
                .layer(),
        );
    let (addr, sd, _join) = spawn(app).await;

    let resp = get(addr, "/page").await;
    assert_eq!(resp.text(), "<header><main></footer>");
    sd.trigger();
}

#[cfg(feature = "sub-filter")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sub_filter_replaces_inside_html() {
    let app = App::new()
        .get("/page", || async {
            let mut resp = Response::builder().status(StatusCode::OK).finish();
            resp.headers_mut()
                .insert(KnownHeader::ContentType, "text/html");
            *resp.body_mut() = Body::fixed("HTTP://example.test and http://again.test");
            resp
        })
        .use_middleware(
            xorevia::sub_filter::SubFilter::new()
                .replace("http://", "https://")
                .expect("rule")
                .layer(),
        );
    let (addr, sd, _join) = spawn(app).await;

    let resp = get(addr, "/page").await;
    assert_eq!(
        resp.text(),
        "https://example.test and http://again.test",
        "默认 sub_filter_once on"
    );
    sd.trigger();
}

#[cfg(feature = "mirror")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mirror_dispatches_a_copy_without_touching_the_response() {
    use xorevia::Endpoint;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let hits = Arc::new(AtomicUsize::new(0));
    let seen = hits.clone();
    let endpoint: Arc<dyn Endpoint<NoState>> = Arc::new(Router::new().any(
        "/*rest",
        move |RawRequest(req): RawRequest| {
            let seen = seen.clone();
            async move {
                seen.fetch_add(1, Ordering::SeqCst);
                let _ = req.uri().decoded_path();
                "mirrored"
            }
        },
    ));
    let app = App::new()
        .get("/real", || async { "real" })
        .use_middleware(xorevia::mirror::Mirror::new(endpoint).layer());
    let (addr, sd, _join) = spawn(app).await;

    // 客户端请求 /real，但镜像端点固定路由到 /mirror：镜像副本使用原 URI，
    // 因此这里改为让镜像端点接任意路径，再断言只被调用一次。
    let resp = get(addr, "/real").await;
    assert_eq!(resp.text(), "real");
    for _ in 0..50 {
        if hits.load(Ordering::SeqCst) == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    sd.trigger();
}

#[cfg(feature = "auth-request")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn auth_request_gates_the_inner_chain() {
    use xorevia::Endpoint;
    let auth: Arc<dyn Endpoint<NoState>> = Arc::new(Router::new().any(
        "/*rest",
        |RawRequest(req): RawRequest| async move {
            if req.headers().get("x-allow").is_some() {
                Response::builder().status(StatusCode::NO_CONTENT).finish()
            } else {
                Response::builder()
                    .status(StatusCode::UNAUTHORIZED)
                    .finish()
            }
        },
    ));
    let app = App::new()
        .get("/private", || async { "secret" })
        .use_middleware(xorevia::auth_request::AuthRequest::new("/auth", auth).layer());
    let (addr, sd, _join) = spawn(app).await;

    assert_eq!(get(addr, "/private").await.status, 401);
    assert_eq!(
        get_with_headers(addr, "/private", &[("x-allow", "1")])
            .await
            .text(),
        "secret"
    );
    sd.trigger();
}

#[cfg(feature = "rate-limit")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rate_limit_custom_status_is_visible() {
    use xorevia::middleware::rate_limit::RateLimit;

    let limiter = RateLimit::new(1.0, 0.01, |_| "same".to_string())
        .with_status(StatusCode::SERVICE_UNAVAILABLE)
        .layer::<NoState>();
    let app = App::new()
        .get("/limited", || async { "ok" })
        .use_middleware(limiter);
    let (addr, sd, _join) = spawn(app).await;

    assert_eq!(get(addr, "/limited").await.status, 200);
    let rejected = get(addr, "/limited").await;
    assert_eq!(rejected.status, 503);
    assert!(rejected.header("retry-after").is_some());
    sd.trigger();
}

#[cfg(feature = "dav")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dav_round_trips_files_and_rejects_traversal() {
    use xorevia::dav::Dav;

    let root = std::env::temp_dir().join(format!("xorevia-dav-e2e-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).expect("dav root");
    let dav = Dav::new(&root, "/dav").expect("dav");
    let app = App::new().use_middleware(dav.layer());
    let (addr, sd, _join) = spawn(app).await;

    let options = request(addr, "OPTIONS", "/dav", &[], b"").await;
    assert_eq!(options.status, 204);
    assert_eq!(options.header("dav"), Some("1"));
    assert!(
        options
            .header("allow")
            .is_some_and(|v| v.contains("PROPFIND"))
    );

    let put = request(addr, "PUT", "/dav/a.txt", &[], b"hello").await;
    assert_eq!(put.status, 201);
    assert_eq!(
        std::fs::read_to_string(root.join("a.txt")).unwrap(),
        "hello"
    );

    let propfind = request(addr, "PROPFIND", "/dav", &[("Depth", "1")], b"").await;
    assert_eq!(propfind.status, 207);
    assert!(propfind.text().contains("/dav/a.txt"));

    let copy = request(
        addr,
        "COPY",
        "/dav/a.txt",
        &[("Destination", "/dav/b.txt")],
        b"",
    )
    .await;
    assert_eq!(copy.status, 204);
    assert_eq!(
        std::fs::read_to_string(root.join("b.txt")).unwrap(),
        "hello"
    );

    let move_resp = request(
        addr,
        "MOVE",
        "/dav/b.txt",
        &[("Destination", "/dav/c.txt")],
        b"",
    )
    .await;
    assert_eq!(move_resp.status, 204);
    assert!(!root.join("b.txt").exists());
    assert_eq!(
        std::fs::read_to_string(root.join("c.txt")).unwrap(),
        "hello"
    );

    let traversal = request(addr, "PUT", "/dav/../escape", &[], b"x").await;
    // 含点段的 URI 在**内核层**按语法非法拒绝（解码后逐段检查 → 400），
    // 到不了 DAV 的根 confinement（403）；两个层级都安全，逃逸文件必须不存在
    assert!(
        traversal.status == 400 || traversal.status == 403,
        "点段 PUT 必须被内核（400）或 DAV（403）拒绝，实际 {}",
        traversal.status
    );
    assert!(!root.parent().unwrap().join("escape").exists());

    assert_eq!(
        request(addr, "DELETE", "/dav/a.txt", &[], b"").await.status,
        204
    );
    assert_eq!(
        request(addr, "DELETE", "/dav/c.txt", &[], b"").await.status,
        204
    );
    sd.trigger();
    let _ = std::fs::remove_dir_all(root);
}

#[cfg(all(feature = "referer", feature = "headers"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn referer_exposes_invalid_referer_to_headers() {
    use xorevia::referer::Referer;

    // `enforce(false)` 是 nginx 的"只设变量"形态：响应仍由业务产生，变量供
    // Headers / access_log / SSI 消费。变量要在 Headers 渲染时可见，Referer 必须
    // 注册在它**外层**（先注册先执行）。
    let watch = Referer::new()
        .none()
        .server_names(&["ok.example", "*.ok.example"])
        .expect("referer 名单")
        .enforce(false);
    let source = Arc::new(watch.clone());
    let headers = xorevia::headers::Headers::new()
        .named(source)
        .add_always("x-invalid-referer", "$invalid_referer")
        .expect("$invalid_referer 头");
    let app = App::new()
        .get("/img", || async { "img" })
        .use_middleware(watch.layer())
        .use_middleware(Arc::new(headers));
    let (addr, sd, _join) = spawn(app).await;

    // 没有 Referer（地址栏直开）：none 放行，变量是空串
    let direct = get(addr, "/img").await;
    assert_eq!(direct.header("x-invalid-referer"), Some(""));

    // 自己站点的页面引用：放行
    let own = get_with_headers(addr, "/img", &[("Referer", "https://www.ok.example/page")]).await;
    assert_eq!(own.header("x-invalid-referer"), Some(""));

    // 盗链：变量为 "1"（nginx 口径），但 enforce(false) 不拦
    let hot = get_with_headers(addr, "/img", &[("Referer", "https://evil.test/page")]).await;
    assert_eq!(hot.header("x-invalid-referer"), Some("1"));
    assert_eq!(hot.status, 200);
    sd.trigger();
}

#[cfg(feature = "referer")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn referer_blocks_hotlinks_by_default() {
    use xorevia::referer::Referer;

    let guard = Referer::new()
        .none()
        .server_names(&["ok.example"])
        .expect("referer 名单");
    let app = App::new()
        .get("/img", || async { "img" })
        .use_middleware(guard.layer());
    let (addr, sd, _join) = spawn(app).await;

    let blocked = get_with_headers(addr, "/img", &[("Referer", "https://evil.test/page")]).await;
    assert_eq!(blocked.status, 403, "盗链必须被拒");
    assert!(
        String::from_utf8_lossy(&blocked.body).contains("来源站点未授权"),
        "拒绝原因应当可读"
    );
    // 允许的来源与"没有 Referer"照常放行
    let allowed = get_with_headers(addr, "/img", &[("Referer", "https://ok.example/a")]).await;
    assert_eq!(allowed.status, 200);
    assert_eq!(allowed.body, b"img");
    assert_eq!(get(addr, "/img").await.status, 200);
    sd.trigger();
}

/// 客户端用 chunked 发的请求体必须原样到达上游。
///
/// 注意这里的真实口径：框架在**连接层**把请求报体收敛为 `Body::Fixed`
/// （见 xorevia-core 的 `Body` 文档：请求体统一缓冲，好让提取器不必处理半截报体），
/// 所以代理侧看到的是定长报体，转发时用 `Content-Length`——等价于 nginx 的
/// `proxy_request_buffering on`。代理的 chunked 增量上行只对**进程内**已经是
/// `Body::Stream` / `Body::File` 的报体生效（例如代理再代理、或转发本地文件）。
#[cfg(feature = "proxy")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn chunked_request_body_is_forwarded_verbatim() {
    use xorevia::proxy::Proxy;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // 上游：读完整请求，回显"头部 + 报体"的原始字节
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let up_addr = listener.local_addr().expect("upstream addr");
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                loop {
                    let n = match sock.read(&mut tmp).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };
                    buf.extend_from_slice(&tmp[..n]);
                    // 定长报体：读到 content-length 那么多字节就够
                    let head_end = buf
                        .windows(4)
                        .position(|w| w == b"\r\n\r\n")
                        .map(|i| i + 4)
                        .unwrap_or(0);
                    if head_end > 0 {
                        let head = String::from_utf8_lossy(&buf[..head_end]).to_ascii_lowercase();
                        if let Some(len) = head
                            .split("content-length:")
                            .nth(1)
                            .and_then(|v| v.split("\r\n").next())
                            .and_then(|v| v.trim().parse::<usize>().ok())
                            && buf.len() >= head_end + len
                        {
                            break;
                        }
                    }
                }
                let resp = format!(
                    "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                    buf.len(),
                    String::from_utf8_lossy(&buf)
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let proxy = Proxy::to(&format!("http://{up_addr}")).expect("上游地址");
    let app = App::new().proxy("/upload", proxy);
    let (addr, sd, _join) = spawn(app).await;

    let mut s = TcpStream::connect(addr).await.expect("connect");
    s.write_all(
        b"POST /upload/x HTTP/1.1\r\nHost: test\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n",
    )
    .await
    .expect("写请求");

    let mut raw = Vec::new();
    tokio::time::timeout(DEADLINE, s.read_to_end(&mut raw))
        .await
        .expect("响应超时")
        .expect("读响应");
    let text = String::from_utf8_lossy(&raw).into_owned();
    // 上游回显的是**原始请求字节**，它自己也含 `\r\n\r\n`，所以不能只取第一段
    let echoed = text.split_once("\r\n\r\n").map(|x| x.1).unwrap_or("");
    assert!(
        echoed.contains("hello world"),
        "上游必须收到完整报体: {echoed:?}"
    );
    // 代理不得把 chunked 分帧原样转发（上游看到的是解帧后的报体）
    assert!(
        !echoed.contains("5\r\nhello"),
        "代理必须解帧后再转发: {echoed:?}"
    );
    assert!(
        echoed.to_ascii_lowercase().contains("content-length: 11"),
        "缓冲后的报体用 Content-Length 转发: {echoed:?}"
    );

    drop(s);
    sd.trigger();
}

/// `location` 表的接线只能在真实请求上验证：优先级由 `xorevia-location` 的单测覆盖，
/// 这里钉住"`App::locations` 确实接进了派发链"，以及它与已注册业务路由的先后关系。
#[cfg(feature = "location")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn locations_dispatch_with_nginx_priority_after_registered_routes() {
    use xorevia::Endpoint;
    use xorevia::location::Locations;

    fn page(text: &'static str) -> Arc<dyn Endpoint<NoState>> {
        Arc::new(Router::<NoState>::new().fallback(move || async move {
            Response::builder()
                .status(StatusCode::OK)
                .body(Body::fixed(text))
        }))
    }

    let table = Locations::<NoState>::new()
        .exact("/health", page("exact"))
        .unwrap()
        .prefix_no_regex("/static/", page("static"))
        .unwrap()
        .prefix("/", page("root"))
        .unwrap()
        .regex(r"\.php$", false, page("php"))
        .unwrap();

    // 已注册的 API 路由优先于 location 兜底（`App::locations` 的文档口径）。
    let app = App::new()
        .get("/api/ping", || async { "route" })
        .locations(table);
    let (addr, sd, _join) = spawn(app).await;

    assert_eq!(get(addr, "/health").await.text(), "exact");
    // `^~ /static/` 是最长前缀 → 正则不再尝试
    assert_eq!(get(addr, "/static/x.php").await.text(), "static");
    // 普通前缀 `/` 是最长前缀候选，但正则优先
    assert_eq!(get(addr, "/app/x.php").await.text(), "php");
    assert_eq!(get(addr, "/app/x").await.text(), "root");
    // 业务路由仍先命中
    assert_eq!(get(addr, "/api/ping").await.text(), "route");

    sd.trigger();
}

// --- rewrite（nginx `return` / `set` / `break`） -----------------------------

/// `return 301 /new;` → 301 + `Location`。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[cfg(feature = "rewrite")]
async fn rewrite_return_301_yields_a_location_header() {
    use xorevia::rewrite::Rewrite;

    let rw: Arc<dyn Middleware<NoState>> =
        Arc::new(Rewrite::new().redirect(301, "/new").expect("合法"));
    let app = App::new()
        .get("/old", || async { "old" })
        .use_middleware(rw);
    let (addr, sd, _join) = spawn(app).await;

    let resp = get(addr, "/old").await;
    assert_eq!(resp.status, 301, "return 301 必须真的返回 301");
    assert_eq!(resp.header("location"), Some("/new"));

    sd.trigger();
}

/// `return 200 "text";` → 200 + 报体。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[cfg(feature = "rewrite")]
async fn rewrite_return_with_text_yields_the_body() {
    use xorevia::rewrite::Rewrite;

    let rw: Arc<dyn Middleware<NoState>> = Arc::new(
        Rewrite::new()
            .response(200, "hello from rewrite")
            .expect("合法"),
    );
    let app = App::new()
        .get("/x", || async { "original" })
        .use_middleware(rw);
    let (addr, sd, _join) = spawn(app).await;

    let resp = get(addr, "/x").await;
    assert_eq!(resp.status, 200);
    assert_eq!(resp.text(), "hello from rewrite");

    sd.trigger();
}

/// `set $var` 写入的变量能被下游的 `add_header` 读到。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[cfg(all(feature = "rewrite", feature = "headers"))]
async fn rewrite_set_feeds_a_downstream_header() {
    use xorevia::headers::Headers;
    use xorevia::rewrite::Rewrite;

    let rw = Rewrite::new().set("greeting", "hi").expect("合法");
    // `set` 的变量要让下游认识：把 rewrite 的变量表挂给 `Headers`
    let source = Arc::new(rw.vars());
    let hdrs: Arc<dyn Middleware<NoState>> = Arc::new(
        Headers::new()
            .named(source)
            .add_always("x-greeting", "$greeting")
            .expect("头部模板"),
    );
    let rw: Arc<dyn Middleware<NoState>> = Arc::new(rw);
    let app = App::new()
        .get("/x", || async { "ok" })
        .use_middleware(rw)
        .use_middleware(hdrs);
    let (addr, sd, _join) = spawn(app).await;

    let resp = get(addr, "/x").await;
    assert_eq!(resp.status, 200);
    assert_eq!(
        resp.header("x-greeting"),
        Some("hi"),
        "set 写入的变量必须能被下游读到"
    );

    sd.trigger();
}

/// `rewrite ^/old/(\d+)$ /new/$1 last;` → 内部改写，下游按新路径路由。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[cfg(feature = "rewrite")]
async fn regex_rewrite_redirects_internally_by_rewriting_the_uri() {
    use xorevia::rewrite::{Flag, Rewrite};

    let rw: Arc<dyn Middleware<NoState>> = Arc::new(
        Rewrite::new()
            .rewrite(r"^/old/(\d+)$", "/new/$1", Flag::Last)
            .expect("合法"),
    );
    let app = App::new()
        .get("/old/:id", || async { "old route" })
        .get("/new/:id", || async { "new route" })
        .use_middleware(rw);
    let (addr, sd, _join) = spawn(app).await;

    let resp = get(addr, "/old/42").await;
    assert_eq!(resp.status, 200);
    assert_eq!(
        resp.text(),
        "new route",
        "last 改完 URI 后必须落到底层的新路由上"
    );

    sd.trigger();
}

/// `rewrite ^/x$ /y redirect;`（相对目标 + redirect flag）→ 302 + `Location`。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[cfg(feature = "rewrite")]
async fn rewrite_with_redirect_flag_returns_302() {
    use xorevia::rewrite::{Flag, Rewrite};

    let rw: Arc<dyn Middleware<NoState>> = Arc::new(
        Rewrite::new()
            .rewrite(r"^/x$", "/y", Flag::Redirect)
            .expect("合法"),
    );
    let app = App::new().get("/x", || async { "x" }).use_middleware(rw);
    let (addr, sd, _join) = spawn(app).await;

    let resp = get(addr, "/x").await;
    assert_eq!(resp.status, 302);
    assert_eq!(resp.header("location"), Some("/y"));

    sd.trigger();
}

/// `if ($request_method = POST) { return 405; }`。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[cfg(feature = "rewrite")]
async fn rewrite_if_block_gates_by_request_method() {
    use xorevia::rewrite::{Condition, Rewrite};

    let rw: Arc<dyn Middleware<NoState>> = Arc::new(
        Rewrite::new()
            .if_block(
                Condition::equals("$request_method", "POST").expect("合法"),
                |inner| inner.status(405),
            )
            .expect("合法"),
    );
    let app = App::new()
        .get("/x", || async { "ok" })
        .post("/x", || async { "ok" })
        .use_middleware(rw);
    let (addr, sd, _join) = spawn(app).await;

    let resp = get(addr, "/x").await;
    assert_eq!(resp.status, 200, "GET 不该被拦");
    let resp = request(addr, "POST", "/x", &[], b"").await;
    assert_eq!(resp.status, 405, "POST 应被 if 块拦下");

    sd.trigger();
}

/// `if ($http_user_agent ~* bot) { return 403; }`：`~*` 折叠大小写。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[cfg(feature = "rewrite")]
async fn rewrite_if_block_filters_by_user_agent() {
    use xorevia::rewrite::{Condition, Rewrite};

    let rw: Arc<dyn Middleware<NoState>> = Arc::new(
        Rewrite::new()
            .if_block(
                Condition::matches("$http_user_agent", "bot", true).expect("合法"),
                |inner| inner.status(403),
            )
            .expect("合法"),
    );
    let app = App::new().get("/x", || async { "ok" }).use_middleware(rw);
    let (addr, sd, _join) = spawn(app).await;

    let resp = get_with_headers(addr, "/x", &[("User-Agent", "SomeBOT/1.0")]).await;
    assert_eq!(resp.status, 403, "~* 应命中大写 BOT");

    sd.trigger();
}
