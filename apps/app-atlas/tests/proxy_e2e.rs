//! 独立版的 HTTP 反向代理 / gRPC 反代端到端测试。
//!
//! 这里**起真实进程**（`CARGO_BIN_EXE_xorevia` + 临时 config.toml），
//! 上游也是真实监听：HTTP/1.1 用裸 `TcpListener` 手写，gRPC 用 `xorevia-h2` 的
//! 服务端会话。断言只走线上协议，不直接调用 `Proxy` / `GrpcProxy`，
//! 因此覆盖的是「配置 → 装配 → 监听 → 转发」整条链。
#![cfg(all(feature = "proxy", feature = "grpc"))]

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// 进程守卫：测试结束/恐慌时都杀掉子进程。
struct Daemon(Child);

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn free_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind 临时端口");
    l.local_addr().expect("local_addr").port()
    // 监听器在这里 drop，端口随即释放（测试内不会与其它进程抢）。
}

/// 一个**确定失败**的上游：`0.0.0.0` 不能作为目的地址，建连立即报错
/// （Windows `WSAEADDRNOTAVAIL`、Linux `ECONNREFUSED`），不受本机
/// 「未监听回环端口的 SYN 被静默丢弃」影响——那种情况下错的是超时口径（504）。
const UNCONNECTABLE: &str = "0.0.0.0:1";

fn temp_config(tag: &str, body: &str) -> (PathBuf, PathBuf) {
    let dir = std::env::temp_dir().join(format!("xorevia-proxy-e2e-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("创建临时目录");
    let cfg = dir.join("config.toml");
    std::fs::write(&cfg, body).expect("写 config.toml");
    (dir, cfg)
}

fn spawn_atlas(cfg: &std::path::Path, port: u16) -> Daemon {
    // stderr 落盘而不是继承：继承的句柄会让测试运行器在子进程退出后仍被
    // 外层管道/重定向拖住；落盘同时保住启动失败时的诊断信息。
    let log = cfg.with_file_name("atlas.log");
    let stderr = std::fs::File::create(&log)
        .map(Stdio::from)
        .unwrap_or_else(|_| Stdio::null());
    let child = Command::new(env!("CARGO_BIN_EXE_xorevia"))
        .arg("--config")
        .arg(cfg)
        .stdout(Stdio::null())
        .stderr(stderr)
        .spawn()
        .expect("启动 xorevia");
    let daemon = Daemon(child);
    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline {
        if TcpStream::connect(("127.0.0.1", port)).is_ok() {
            return daemon;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    panic!(
        "xorevia 未在 15s 内监听 127.0.0.1:{port}；日志见 {}",
        log.display()
    );
}

/// 最小 HTTP/1.1 客户端：返回 (状态码, 响应文本)。
fn http_get(port: u16, path: &str, extra: &[(&str, &str)]) -> (u16, String) {
    let mut sock = TcpStream::connect(("127.0.0.1", port)).expect("连接独立版");
    sock.set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let mut req = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n");
    for (k, v) in extra {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    sock.write_all(req.as_bytes()).expect("发请求");
    let mut buf = String::new();
    sock.read_to_string(&mut buf).expect("读响应");
    let status = buf
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| panic!("响应首行不合法: {buf}"));
    (status, buf)
}

/// 真实 HTTP/1.1 上游：把收到的 `X-Edge` 回显到响应头，`/slow` 故意拖 1s。
fn spawn_http_upstream() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind 上游");
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for conn in listener.incoming() {
            let Ok(mut sock) = conn else { continue };
            let mut head = Vec::new();
            let mut buf = [0u8; 1024];
            // 读到请求头结束即可（GET 没有报体）。
            loop {
                match sock.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        head.extend_from_slice(&buf[..n]);
                        if head.windows(4).any(|w| w == b"\r\n\r\n") {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
            let text = String::from_utf8_lossy(&head);
            let path = text
                .lines()
                .next()
                .and_then(|l| l.split_whitespace().nth(1))
                .unwrap_or("/")
                .to_string();
            if path.starts_with("/slow") {
                std::thread::sleep(Duration::from_millis(1_000));
            }
            let edge = text
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    k.eq_ignore_ascii_case("x-edge")
                        .then(|| v.trim().to_string())
                })
                .unwrap_or_default();
            let body = format!("echo:{path}");
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nX-Seen-Edge: {edge}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = sock.write_all(resp.as_bytes());
        }
    });
    port
}

#[test]
fn http_reverse_proxy_passes_headers_and_maps_timeouts_and_errors() {
    let http_port = spawn_http_upstream();
    let port = free_port();
    let cfg = format!(
        r#"
[server]
listen = ["127.0.0.1:{port}"]
worker_threads = 2

[proxy]
connect_timeout = "300ms"
read_timeout = "3s"

[[proxy.upstream]]
name = "backend"
[[proxy.upstream.server]]
address = "127.0.0.1:{http_port}"

[[proxy.route]]
location = "/echo"
proxy_pass = "http://backend"
proxy_set_header = {{ "X-Edge" = "xorevia" }}

[[proxy.route]]
location = "/slow"
proxy_pass = "http://backend"
read_timeout = "500ms"

[[proxy.route]]
location = "/dead"
proxy_pass = "http://{UNCONNECTABLE}"
connect_timeout = "300ms"
"#
    );
    let (_dir, cfg_path) = temp_config("http", &cfg);
    let _daemon = spawn_atlas(&cfg_path, port);

    // 1) header 透传：代理补的 X-Edge 被上游看到，响应体保留原始路径。
    let (status, body) = http_get(port, "/echo/abc", &[("X-Client", "downstream")]);
    assert_eq!(status, 200, "{body}");
    assert!(
        body.contains("X-Seen-Edge: xorevia"),
        "上游没收到 proxy_set_header: {body}"
    );
    assert!(body.contains("echo:/echo/abc"), "路径被改写: {body}");

    // 2) 读超时：上游 1s 才回，代理 500ms 放弃 → 504。
    let (status, _) = http_get(port, "/slow/x", &[]);
    assert_eq!(status, 504, "读超时未映射为 504");

    // 3) 连接失败：无人监听 → 502。
    let (status, _) = http_get(port, "/dead", &[]);
    assert_eq!(status, 502, "连接失败未映射为 502");
}

#[test]
fn proxy_pass_uri_rewrites_path_and_preserves_query() {
    let http_port = spawn_http_upstream();
    let port = free_port();
    let cfg = format!(
        r#"
[server]
listen = ["127.0.0.1:{port}"]
worker_threads = 2

[proxy]
[[proxy.upstream]]
name = "backend"
[[proxy.upstream.server]]
address = "127.0.0.1:{http_port}"

[[proxy.route]]
location = "/edge/"
proxy_pass = "http://backend/v1/"

[[proxy.route]]
location = "/var/"
proxy_pass = "http://backend/pre$uri"
"#
    );
    let (_dir, cfg_path) = temp_config("rewrite", &cfg);
    let _daemon = spawn_atlas(&cfg_path, port);

    // 1) 字面量 URI：命中 location 的前缀被替换成 /v1/，查询串沿用客户端的。
    let (status, body) = http_get(port, "/edge/abc?x=1", &[]);
    assert_eq!(status, 200, "{body}");
    assert!(
        body.contains("echo:/v1/abc?x=1"),
        "上游请求行路径改写不符: {body}"
    );

    // 2) 含 $uri 的 URI：整体按变量展开结果发送（不再拼剩余路径）。
    let (status, body) = http_get(port, "/var/xyz", &[]);
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("echo:/pre/var/xyz"), "$uri 展开不符: {body}");
}

#[cfg(feature = "proxy-cache")]
#[test]
fn proxy_cache_serves_hits_honours_bypass_and_survives_restart() {
    let http_port = spawn_http_upstream();
    let port = free_port();
    let dir = std::env::temp_dir().join(format!("xorevia-proxy-e2e-cache-{}", std::process::id()));
    let cache_dir = dir.join("cache");
    let cfg = format!(
        r#"
[server]
listen = ["127.0.0.1:{port}"]
worker_threads = 2

[proxy]
[proxy.cache]
path = '{}'
max_size = "8m"

[[proxy.upstream]]
name = "backend"
[[proxy.upstream.server]]
address = "127.0.0.1:{http_port}"

[[proxy.route]]
location = "/c/"
proxy_pass = "http://backend"
cache = true
cache_valid = ["200 10m"]
cache_bypass = ["$http_x_nocache"]
"#,
        cache_dir.display()
    );
    let (_dir, cfg_path) = temp_config("cache", &cfg);

    let daemon = spawn_atlas(&cfg_path, port);
    let (status, first) = http_get(port, "/c/item", &[]);
    assert_eq!(status, 200, "{first}");
    assert!(
        first.to_ascii_lowercase().contains("x-cache: miss"),
        "首次请求应为 MISS: {first}"
    );
    let (status, second) = http_get(port, "/c/item", &[]);
    assert_eq!(status, 200, "{second}");
    assert!(
        second.to_ascii_lowercase().contains("x-cache: hit"),
        "第二次请求应为 HIT: {second}"
    );

    // bypass：`$http_x_nocache` 非空 → 不读缓存（仍回源、仍写入）。
    let (status, bypass) = http_get(port, "/c/item", &[("X-Nocache", "1")]);
    assert_eq!(status, 200, "{bypass}");
    assert!(
        bypass.to_ascii_lowercase().contains("x-cache: miss"),
        "bypass 请求应绕过缓存: {bypass}"
    );

    // 磁盘落盘：重启后同一条目仍可命中。
    drop(daemon);
    let _daemon = spawn_atlas(&cfg_path, port);
    let (status, after) = http_get(port, "/c/item", &[]);
    assert_eq!(status, 200, "{after}");
    assert!(
        after.to_ascii_lowercase().contains("x-cache: hit"),
        "重启后应从磁盘命中: {after}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(feature = "http2")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn grpc_reverse_proxy_forwards_body_and_trailers() {
    use bytes::Bytes;
    use xorevia_core::context::BoxFuture;
    use xorevia_core::http::headers::KnownHeader;
    use xorevia_core::http::{Body, HeaderMap, Method, Request, Response, StatusCode};
    use xorevia_h2::client::{Client, ClientConfig, OutboundRequest};
    use xorevia_h2::session::{self, H2Config, Service, Start};
    use std::sync::Arc;

    struct Echo;

    impl Service for Echo {
        fn call(&self, req: Request) -> BoxFuture<'static, Response> {
            Box::pin(async move {
                let echo = match req.body() {
                    Body::Fixed(b) => b.clone(),
                    _ => Bytes::new(),
                };
                let mut resp = Response::builder()
                    .status(StatusCode::OK)
                    .header(KnownHeader::ContentType, "application/grpc")
                    .body(Body::Fixed(echo));
                resp.append_trailer("grpc-status", "0");
                resp.append_trailer("grpc-message", "");
                resp
            })
        }
    }

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind gRPC 上游");
    let upstream: SocketAddr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((sock, peer)) = listener.accept().await {
            let service = Arc::new(Echo);
            let cfg = Arc::new(H2Config::default());
            tokio::spawn(async move {
                let _ = session::serve(sock, peer, false, service, cfg, Start::Preface).await;
            });
        }
    });

    let port = free_port();
    let cfg = format!(
        r#"
[server]
listen = ["127.0.0.1:{port}"]
worker_threads = 2
http2 = true

[proxy]
[[proxy.route]]
location = "/pkg.Svc/"
grpc_pass = "grpc://{upstream}"
"#
    );
    let (_dir, cfg_path) = temp_config("grpc", &cfg);
    let _daemon = spawn_atlas(&cfg_path, port);

    let sock = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("连接独立版");
    let mut client = Client::connect(sock, ClientConfig::default())
        .await
        .expect("h2 握手");
    let mut headers = HeaderMap::new();
    headers.append(KnownHeader::ContentType, "application/grpc");
    headers.append("te", "trailers");
    let out = OutboundRequest::new(
        Method::Post,
        "/pkg.Svc/Echo",
        "http",
        format!("127.0.0.1:{port}"),
        headers,
        Body::Fixed(Bytes::from_static(b"\x00\x00\x00\x00\x05hello")),
    );
    let resp = client.request(out).await.expect("代理请求");
    assert_eq!(resp.status(), StatusCode::OK);
    match resp.body() {
        Body::Fixed(b) => assert_eq!(&b[..], b"\x00\x00\x00\x00\x05hello"),
        other => panic!("报体形态不对: {other:?}"),
    }
    let trailers = resp.trailers();
    assert!(
        trailers
            .iter()
            .any(|(n, v)| n.as_bytes() == b"grpc-status" && &v[..] == b"0"),
        "trailers 未透传: {trailers:?}"
    );
}

#[test]
fn check_accepts_proxy_and_grpc_configuration() {
    let cfg = r#"
[server]
listen = ["127.0.0.1:0"]

[proxy]
[[proxy.upstream]]
name = "backend"
[[proxy.upstream.server]]
address = "127.0.0.1:9000"

[[proxy.route]]
location = "/v2/"
proxy_pass = "http://backend"

[[proxy.route]]
location = "/pkg.Svc/"
grpc_pass = "grpc://127.0.0.1:50051"
"#;
    let (_dir, cfg_path) = temp_config("check", cfg);
    let out = Command::new(env!("CARGO_BIN_EXE_xorevia"))
        .arg("--config")
        .arg(&cfg_path)
        .arg("--check")
        .output()
        .expect("运行 --check");
    assert!(
        out.status.success(),
        "--check 应通过: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("配置有效"),
        "stdout={}",
        String::from_utf8_lossy(&out.stdout)
    );
}
