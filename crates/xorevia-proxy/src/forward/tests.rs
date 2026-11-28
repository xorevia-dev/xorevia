//! `forward` 的线上行为测试：全部用裸 `TcpListener` 手写假上游，
//! 不复用框架自身的编码器 —— 否则等于让被测代码自证。

use super::*;
use crate::balance::BalancePolicy;
use crate::pool::PoolPolicy;
use xorevia_core::http::headers::KnownHeader;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

/// 读完整一个请求（含声明的报体），保证 keep-alive 下下一次读到的仍是干净请求。
async fn accept_request(sock: &mut TcpStream) -> Option<Vec<u8>> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    loop {
        if let Some(end) = head_end(&buf)
            && buf.len() >= end + declared_body_len(&buf).unwrap_or(0)
        {
            return Some(buf);
        }
        match sock.read(&mut tmp).await {
            Ok(0) => return (!buf.is_empty()).then_some(buf),
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
            Err(_) => return None,
        }
    }
}

fn head_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4)
}

fn declared_body_len(head: &[u8]) -> Option<usize> {
    let text = String::from_utf8_lossy(head).to_ascii_lowercase();
    let (_, rest) = text.split_once("content-length:")?;
    let digits: String = rest
        .trim_start()
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    digits.parse().ok()
}

/// 假上游的观测句柄：连接数与请求数分开计数，才能证明"复用"真的发生了。
struct Fake {
    addr: SocketAddr,
    hits: Arc<AtomicUsize>,
    conns: Arc<AtomicUsize>,
}

impl Fake {
    fn hits(&self) -> usize {
        self.hits.load(Ordering::SeqCst)
    }

    fn conns(&self) -> usize {
        self.conns.load(Ordering::SeqCst)
    }
}

/// 常驻上游：`keep_alive` 为真时在同一条连接上持续应答。
async fn fake_service(response: Vec<u8>, keep_alive: bool) -> Fake {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let conns = Arc::new(AtomicUsize::new(0));
    let task_hits = Arc::clone(&hits);
    let task_conns = Arc::clone(&conns);
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            let hits = Arc::clone(&task_hits);
            let response = response.clone();
            task_conns.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                loop {
                    if accept_request(&mut sock).await.is_none() {
                        return;
                    }
                    hits.fetch_add(1, Ordering::SeqCst);
                    if sock.write_all(&response).await.is_err() || !keep_alive {
                        let _ = sock.shutdown().await;
                        return;
                    }
                }
            });
        }
    });
    Fake { addr, hits, conns }
}

fn ok200(extra: &str) -> Vec<u8> {
    format!("HTTP/1.1 200 OK\r\ncontent-length: 2\r\n{extra}\r\nok").into_bytes()
}

/// 声明 `connection: close`：我方必须不攒它的连接。
async fn upstream_announces_close() -> Fake {
    fake_service(ok200("connection: close\r\n"), false).await
}

/// 不声明但回完就关：池里会留下一条死连接，考验复用失败后的兜底。
async fn upstream_closes_quietly() -> Fake {
    fake_service(ok200(""), false).await
}

/// 正经 keep-alive 上游：一条连接服务多个请求。
async fn upstream_keepalive() -> Fake {
    fake_service(ok200(""), true).await
}

/// 单发型上游：每次连接回一个响应就收尾（第一个请求的原始字节回传给测试）。
async fn fake_once(
    response: Vec<u8>,
    delay: Option<Duration>,
) -> (SocketAddr, oneshot::Receiver<Vec<u8>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = oneshot::channel();
    tokio::spawn(async move {
        let mut tx = Some(tx);
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            let req = accept_request(&mut sock).await.unwrap_or_default();
            if let Some(sender) = tx.take() {
                let _ = sender.send(req);
            }
            if let Some(d) = delay {
                tokio::time::sleep(d).await;
            }
            if response.is_empty() {
                drop(sock); // 一个字节都不回，直接关闭
            } else {
                let _ = sock.write_all(&response).await;
                let _ = sock.shutdown().await;
            }
        }
    });
    (addr, rx)
}

fn proxy_for(addr: SocketAddr, prefix: &str) -> Proxy {
    Proxy::to(&format!("http://{addr}{prefix}")).expect("地址应当合法")
}

fn get(path: &str) -> Request {
    let mut r = Request::get(path);
    r.headers_mut().insert(KnownHeader::Host, "www.example.com");
    r.headers_mut()
        .insert("x-forwarded-for", "10.0.0.1, 6.6.6.6");
    r.extensions_mut().insert(PeerInfo {
        addr: "203.0.113.9:51234".parse().unwrap(),
        trust_proxy: false,
    });
    r
}

fn with_body(method: Method, path: &str, body: &'static str) -> Request {
    Request::build(
        method,
        path,
        HeaderMap::new(),
        Body::fixed(body.as_bytes().to_vec()),
    )
    .expect("构造应当成功")
}

fn text(s: &[u8]) -> String {
    String::from_utf8_lossy(s).into_owned()
}

/// 策略只能在构造时给定（见 `Proxy::policy` 的说明），测试里统一走这两个构造助手。
fn proxy_tuned(url: &str, tune: impl FnOnce(&mut ProxyPolicy)) -> Proxy {
    let mut policy = ProxyPolicy::default();
    tune(&mut policy);
    Proxy::with(
        Origin::parse(url).expect("测试里的上游地址应当合法"),
        policy,
    )
}

fn proxies_tuned(list: &[(&str, u32)], tune: impl FnOnce(&mut ProxyPolicy)) -> Proxy {
    let mut policy = ProxyPolicy::default();
    tune(&mut policy);
    Proxy::upstreams_with(list, policy).expect("构造应当成功")
}

/// 攒 N 条空闲连接、ttl 很长（避免各测试受默认值牵动）。
fn keepalive(policy: &mut ProxyPolicy, max_idle: usize) {
    policy.pool = PoolPolicy {
        max_idle_per_origin: max_idle,
        idle_ttl: Duration::from_secs(30),
        ..PoolPolicy::default()
    };
}

fn fail_closed(policy: &mut ProxyPolicy, max_failures: u32, timeout: Duration) {
    policy.balance = BalancePolicy {
        max_failures,
        fail_timeout: timeout,
        use_all_when_everyone_down: false,
        ..BalancePolicy::default()
    };
}

// ------------------------------------------------------------------------------------------
// M1：编解码与头改写
// ------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn forwards_clean_headers_and_decodes_chunked_body() {
    let (addr, rx) = fake_once(
        b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\nset-cookie: a=1\r\ncontent-type: text/plain\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n".to_vec(),
        None,
    )
    .await;
    let mut req = get("/users?id=3");
    let resp = proxy_for(addr, "").send(&mut req).await.unwrap();

    let sent_raw = text(&rx.await.expect("上游应当收到请求"));
    // 已知头部会被规范成大写形式（`X-Forwarded-For`），断言一律大小写不敏感
    let sent = sent_raw.to_ascii_lowercase();
    assert!(
        sent.starts_with("get /users?id=3 http/1.1\r\n"),
        "请求行不对: {sent_raw}"
    );
    assert!(
        sent.contains("x-forwarded-for: 203.0.113.9"),
        "未信任时客户端伪造的链必须被整条丢弃: {sent_raw}"
    );
    assert!(
        !sent.contains("6.6.6.6") && !sent.contains("10.0.0.1"),
        "{sent_raw}"
    );
    assert!(sent.contains("x-real-ip: 203.0.113.9"), "{sent_raw}");
    assert!(sent.contains("x-forwarded-proto: http"), "{sent_raw}");
    assert!(
        sent.contains("x-forwarded-host: www.example.com"),
        "{sent_raw}"
    );
    assert!(
        sent.contains(&format!("host: {addr}")),
        "Host 必须改写成上游: {sent_raw}"
    );
    assert!(
        !sent.contains("keep-alive"),
        "逐跳头不得越过代理: {sent_raw}"
    );
    assert!(!sent.contains("transfer-encoding"), "{sent_raw}");
    assert!(
        !sent.contains("content-length"),
        "GET 不该被强加一个长度声明: {sent_raw}"
    );

    assert_eq!(resp.status().as_u16(), 200);
    assert_eq!(resp.body().as_bytes(), Some(&b"hello world"[..]));
    assert_eq!(resp.headers().get_all("set-cookie").len(), 1);
    assert_eq!(resp.headers().get("content-type"), Some(&b"text/plain"[..]));
    assert!(
        !resp.headers().contains("transfer-encoding"),
        "分帧声明必须由我方重新产出"
    );
}

/// `$upstream_addr` / `$upstream_status` 的数据来源：代理必须把每次尝试写进
/// 请求扩展，访问日志才能在 `next.run` 之后读到它。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn upstream_attempts_are_recorded_for_access_log() {
    let (addr, _rx) = fake_once(
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nconnection: close\r\n\r\nok".to_vec(),
        None,
    )
    .await;
    let mut req = get("/log");
    let resp = proxy_for(addr, "").send(&mut req).await.unwrap();
    assert_eq!(resp.status().as_u16(), 200);

    let trace = req
        .extensions()
        .get::<Arc<UpstreamTrace>>()
        .expect("代理必须写入 UpstreamTrace");
    assert_eq!(trace.render(), (addr.to_string(), "200".to_string()));
}

/// 连接失败也要留痕：nginx 在这种尝试里日志的 upstream_status 是 502。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn failed_upstream_attempt_is_recorded_with_gateway_status() {
    let p = Proxy::to("http://no-such-upstream.invalid").unwrap();
    let mut req = get("/x");
    let _ = p.send(&mut req).await.unwrap_err();

    let trace = req
        .extensions()
        .get::<Arc<UpstreamTrace>>()
        .expect("失败路径同样必须写入 UpstreamTrace");
    let (addrs, statuses) = trace.render();
    assert!(addrs.contains("no-such-upstream.invalid"), "{addrs}");
    assert_eq!(statuses, "502");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn head_response_keeps_the_size_a_get_would_report() {
    let (addr, _) = fake_once(
        b"HTTP/1.1 200 OK\r\ncontent-length: 4000\r\ncontent-type: text/plain\r\n\r\n".to_vec(),
        None,
    )
    .await;
    let mut req = with_body(Method::Head, "/big", "");
    let p = proxy_tuned(&format!("http://{addr}"), |x| x.preserve_host = true);
    let resp = p.send(&mut req).await.unwrap();
    assert!(resp.body().is_empty());
    assert_eq!(
        resp.headers().content_length(),
        Some(4000),
        "HEAD 丢掉上游长度会破坏\"HEAD 与 GET 头部逐字段一致\"这条不变量"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn prefix_origin_joins_the_client_path() {
    let (addr, rx) = fake_once(b"HTTP/1.1 204 No Content\r\n\r\n".to_vec(), None).await;
    let mut req = get("/users/42");
    proxy_for(addr, "/api/v2").send(&mut req).await.unwrap();
    let sent = text(&rx.await.unwrap());
    assert!(
        sent.starts_with("GET /api/v2/users/42 HTTP/1.1\r\n"),
        "{sent}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn absolute_form_target_is_rewritten_to_origin_relative() {
    let (addr, rx) = fake_once(ok200(""), None).await;
    let mut req = get("http://other/a/b?z=1");
    proxy_for(addr, "").send(&mut req).await.unwrap();
    let sent = text(&rx.await.unwrap());
    assert!(sent.starts_with("GET /a/b?z=1 HTTP/1.1\r\n"), "{sent}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn interim_100_is_skipped_and_the_final_response_forwarded() {
    let (addr, _) = fake_once(
        b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 201 Created\r\ncontent-length: 2\r\n\r\nhi"
            .to_vec(),
        None,
    )
    .await;
    let mut req = get("/x");
    let resp = proxy_for(addr, "").send(&mut req).await.unwrap();
    assert_eq!(resp.status().as_u16(), 201);
    assert_eq!(resp.body().as_bytes(), Some(&b"hi"[..]));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn silent_upstream_is_502_not_an_empty_success() {
    let (addr, _) = fake_once(Vec::new(), None).await;
    let mut req = get("/x");
    let e = proxy_for(addr, "").send(&mut req).await.unwrap_err();
    assert_eq!(e.status().as_u16(), 502, "上游一声不响绝不能算成功: {e}");
    assert_eq!(e.code(), "PROXY_CONNECT_FAILED");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn truncated_content_length_is_502() {
    let (addr, _) = fake_once(
        b"HTTP/1.1 200 OK\r\ncontent-length: 100\r\n\r\nshort".to_vec(),
        None,
    )
    .await;
    let mut req = get("/x");
    let e = proxy_for(addr, "").send(&mut req).await.unwrap_err();
    assert_eq!(e.status().as_u16(), 502);
    assert!(e.detail().contains("截断"), "{e}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn truncated_chunked_stream_is_502() {
    let (addr, _) = fake_once(
        b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n5\r\nhel".to_vec(),
        None,
    )
    .await;
    let mut req = get("/x");
    let e = proxy_for(addr, "").send(&mut req).await.unwrap_err();
    assert_eq!(e.status().as_u16(), 502, "{e}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn oversized_response_is_refused_before_it_binds_memory() {
    let filler = vec![b'x'; 1000];

    let mut by_len = b"HTTP/1.1 200 OK\r\ncontent-length: 1000\r\n\r\n".to_vec();
    by_len.extend_from_slice(&filler);
    let (addr, _) = fake_once(by_len, None).await;
    let p = proxy_tuned(&format!("http://{addr}"), |x| x.max_response_bytes = 64);
    let mut req = get("/x");
    let e = p.send(&mut req).await.unwrap_err();
    assert_eq!(e.status().as_u16(), 502);
    assert_eq!(e.code(), "PROXY_UPSTREAM_TOO_LARGE");

    let mut by_chunk = b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n400\r\n".to_vec();
    by_chunk.extend_from_slice(&filler);
    by_chunk.extend_from_slice(b"\r\n0\r\n\r\n");
    let (addr, _) = fake_once(by_chunk, None).await;
    let p = proxy_tuned(&format!("http://{addr}"), |x| x.max_response_bytes = 64);
    let mut req = get("/x");
    let e = p.send(&mut req).await.unwrap_err();
    assert_eq!(e.code(), "PROXY_UPSTREAM_TOO_LARGE", "{e}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn streaming_mode_enforces_max_response_bytes() {
    // 缓冲路径有 max_response_bytes，流式路径曾经完全漏传这个上限：
    // 恶意上游声明 1TB 报体慢慢滴灌就能把连接与下游钉死。
    let filler = vec![b'x'; 1000];
    let mut wire = b"HTTP/1.1 200 OK\r\ncontent-length: 1000\r\n\r\n".to_vec();
    wire.extend_from_slice(&filler);
    let (addr, _) = fake_once(wire, None).await;
    let p = proxy_tuned(&format!("http://{addr}"), |x| {
        x.streaming = Streaming::Always;
        x.max_response_bytes = 64;
    });
    let mut req = get("/x");
    let resp = p.send(&mut req).await.expect("头部本身合法");
    let mut rx = stream_of(resp);
    let err = rx
        .recv()
        .await
        .expect("超限必须以错误块终止流")
        .expect_err("不能把超限报体当成功响应");
    assert!(
        err.to_string().contains("超出上限"),
        "错误说明应指向上限：{err}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn slow_upstream_hits_504() {
    let (addr, _) = fake_once(ok200(""), Some(Duration::from_millis(400))).await;
    let p = proxy_tuned(&format!("http://{addr}"), |x| {
        x.read_timeout = Duration::from_millis(50)
    });
    let mut req = get("/x");
    let e = p.send(&mut req).await.unwrap_err();
    assert_eq!(e.status().as_u16(), 504, "上游太慢必须是网关超时: {e}");
    assert_eq!(e.code(), "PROXY_UPSTREAM_TIMEOUT");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unreachable_origin_is_502() {
    // `.invalid` 按 RFC 6761 永不解析成功；"占一个端口再释放"会和其他测试抢临时端口
    let p = Proxy::to("http://no-such-upstream.invalid").unwrap();
    let mut req = get("/x");
    let e = p.send(&mut req).await.unwrap_err();
    assert_eq!(e.status().as_u16(), 502, "{e}");
    assert_eq!(e.code(), "PROXY_CONNECT_FAILED");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn capabilities_we_do_not_have_yet_say_so() {
    let p = Proxy::to("https://example.com").unwrap();
    let mut req = get("/x");
    let e = p.send(&mut req).await.unwrap_err();
    assert_eq!(e.status().as_u16(), 501, "{e}");

    let (addr, _) = fake_once(
        b"HTTP/1.1 101 Switching Protocols\r\nupgrade: websocket\r\n\r\n".to_vec(),
        None,
    )
    .await;
    let mut req = get("/socket");
    let e = proxy_for(addr, "").send(&mut req).await.unwrap_err();
    assert_eq!(e.status().as_u16(), 501, "WS 升级不能被当成普通响应: {e}");

    // 流式上行已实现（chunked 增量转发），不再是 501；对应能力由
    // `streaming_upload_reaches_the_upstream_as_chunked` 钉住。
}

// ------------------------------------------------------------------------------------------
// M2：连接池、多上游、摘除与探活
// ------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn keepalive_connection_is_reused_not_reconnected() {
    let f = upstream_keepalive().await;
    let url = format!("http://{}", f.addr);
    let p = proxy_tuned(&url, |x| keepalive(x, 4));

    let mut r1 = get("/a");
    p.send(&mut r1).await.unwrap();
    assert_eq!(
        p.idle_connections(),
        1,
        "读完的 keep-alive 连接必须回到池里"
    );

    let mut r2 = get("/b");
    p.send(&mut r2).await.unwrap();
    assert_eq!(f.hits(), 2, "两次请求都要被服务");
    assert_eq!(f.conns(), 1, "两次请求落在同一条连接上才叫复用");

    p.clear_idle();
    assert_eq!(p.idle_connections(), 0, "clear_idle 必须真的把空闲连接放掉");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pooling_can_be_turned_off() {
    let f = upstream_keepalive().await;
    let url = format!("http://{}", f.addr);
    let p = proxy_tuned(&url, |x| keepalive(x, 0));
    for _ in 0..2 {
        let mut req = get("/x");
        p.send(&mut req).await.unwrap();
        assert_eq!(p.idle_connections(), 0, "关掉复用就不该攒连接");
    }
    assert_eq!(f.conns(), 2, "关掉复用就是每次新连接");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stale_pooled_connection_falls_back_to_a_fresh_one() {
    // 上游回完就关但不声明 `connection: close`：池里留下一条死连接。
    // 借出后读不到东西 → 判定为"连接已废"，幂等请求换新连接透明重试
    let f = upstream_closes_quietly().await;
    let url = format!("http://{}", f.addr);
    let p = proxy_tuned(&url, |x| keepalive(x, 2));
    let mut r1 = get("/a");
    assert_eq!(p.send(&mut r1).await.unwrap().status().as_u16(), 200);
    assert_eq!(
        p.idle_connections(),
        1,
        "我方按声明留了连接，此时上游已经关了"
    );
    let mut r2 = get("/a");
    assert_eq!(
        p.send(&mut r2).await.unwrap().status().as_u16(),
        200,
        "复用失败必须透明重试"
    );
    assert_eq!(
        f.hits(),
        2,
        "重试只能补一次没送达的请求，不能把同一个请求打到上游两次"
    );
    assert_eq!(f.conns(), 2, "死连接必须被丢掉而不是反复借出");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn connection_close_from_upstream_is_not_pooled() {
    let f = upstream_announces_close().await;
    let url = format!("http://{}", f.addr);
    let p = proxy_tuned(&url, |x| keepalive(x, 4));
    let mut req = get("/a");
    p.send(&mut req).await.unwrap();
    assert_eq!(p.idle_connections(), 0, "上游点名要关，就不该攒它的连接");
    assert_eq!(f.hits(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn undeclared_upstream_body_is_never_pooled() {
    // 1.1 上游既无 CL 也无 TE 也未点名 close：按 RFC 9112 §6.3 #8，
    // 报体以连接关闭收尾。判成"无报体"回池的话，残留的报体字节会被
    // 下一个复用者当作响应头解析（跨请求响应替换/投毒）。
    let f = fake_service(b"HTTP/1.1 200 OK\r\n\r\nFRAMED-LATER".to_vec(), false).await;
    let url = format!("http://{}", f.addr);
    let p = proxy_tuned(&url, |x| keepalive(x, 4));
    let mut req = get("/a");
    let resp = p.send(&mut req).await.unwrap();
    assert_eq!(resp.status().as_u16(), 200);
    assert_eq!(
        text(resp.body().as_bytes().unwrap_or_default()),
        "FRAMED-LATER",
        "无分帧声明的报体必须按读到关闭收尾"
    );
    assert_eq!(p.idle_connections(), 0, "读到关闭收尾的连接绝不能回池");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn weighted_upstreams_split_traffic_evenly_at_equal_weight() {
    let a = fake_service(
        b"HTTP/1.1 200 OK\r\ncontent-length: 1\r\nconnection: close\r\n\r\na".to_vec(),
        false,
    )
    .await;
    let b = fake_service(
        b"HTTP/1.1 200 OK\r\ncontent-length: 1\r\nconnection: close\r\n\r\nb".to_vec(),
        false,
    )
    .await;
    let url_a = format!("http://{}", a.addr);
    let url_b = format!("http://{}", b.addr);
    let p = proxies_tuned(&[(&url_a, 1), (&url_b, 1)], |x| x.max_attempts = 1);

    let mut seen = Vec::new();
    for _ in 0..4 {
        let mut req = get("/x");
        let resp = p.send(&mut req).await.unwrap();
        seen.push(text(resp.body().as_bytes().unwrap_or_default()));
    }
    assert_eq!(seen, vec!["a", "b", "a", "b"], "等权必须严格轮转");
    assert_eq!(a.hits() + b.hits(), 4);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn weighted_round_robin_respects_the_ratio() {
    let heavy = fake_service(ok200("connection: close\r\n"), false).await;
    let light = fake_service(ok200("connection: close\r\n"), false).await;
    let a = format!("http://{}", heavy.addr);
    let b = format!("http://{}", light.addr);
    let p = proxies_tuned(&[(&a, 3), (&b, 1)], |x| x.max_attempts = 1);
    for _ in 0..4 {
        let mut req = get("/x");
        p.send(&mut req).await.unwrap();
    }
    assert_eq!(heavy.hits(), 3, "权重 3/1 一轮内应分到 3 次");
    assert_eq!(light.hits(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn failing_upstream_is_ejected_and_survivor_serves() {
    let bad = fake_service(Vec::new(), false).await;
    let good = upstream_announces_close().await;
    let a = format!("http://{}", bad.addr);
    let b = format!("http://{}", good.addr);
    let p = proxies_tuned(&[(&a, 1), (&b, 1)], |x| {
        x.max_attempts = 1;
        fail_closed(x, 2, Duration::from_secs(60));
    });

    // 等权轮转下坏上游是"隔一次"才被选中，所以要先打三次攒满两次失败
    let mut errors = 0;
    for _ in 0..3 {
        let mut req = get("/x");
        match p.send(&mut req).await {
            Err(e) => {
                assert_eq!(e.status().as_u16(), 502);
                errors += 1;
            }
            Ok(r) => assert_eq!(r.status().as_u16(), 200),
        }
    }
    assert_eq!(errors, 2, "三次里应有两次打到坏上游");
    let status = p.status();
    assert!(status[0].down, "连续失败后必须被摘除: {status:?}");
    assert!(!status[1].down);
    assert_eq!(bad.hits(), 2);

    for _ in 0..3 {
        let mut req = get("/x");
        assert_eq!(p.send(&mut req).await.unwrap().status().as_u16(), 200);
    }
    assert_eq!(good.hits(), 4, "摘除后流量应全给活着的上游");
    assert_eq!(bad.hits(), 2, "冷却期内不该再碰坏的那台");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn everyone_down_follows_the_policy() {
    let bad = fake_service(Vec::new(), false).await;
    let url = format!("http://{}", bad.addr);

    let closed = proxy_tuned(&url, |x| {
        x.max_attempts = 1;
        fail_closed(x, 1, Duration::from_secs(60));
    });
    let mut req = get("/x");
    assert_eq!(
        closed.send(&mut req).await.unwrap_err().status().as_u16(),
        502
    );
    let mut req = get("/x");
    let e = closed.send(&mut req).await.unwrap_err();
    assert_eq!(e.status().as_u16(), 503, "全摘除且 fail-closed → 503: {e}");
    assert_eq!(e.code(), "PROXY_NO_HEALTHY_UPSTREAM");

    // fail-open：全摘除时仍然发起请求。一次抖动不该把服务打成整段不可用
    let open = proxy_tuned(&url, |x| {
        x.max_attempts = 1;
        x.balance = BalancePolicy {
            max_failures: 1,
            fail_timeout: Duration::from_secs(60),
            use_all_when_everyone_down: true,
            ..BalancePolicy::default()
        };
    });
    for _ in 0..3 {
        let mut req = get("/x");
        assert_eq!(
            open.send(&mut req).await.unwrap_err().status().as_u16(),
            502,
            "fail-open 时仍是真请求的失败，不是 503"
        );
    }
    // closed 打了 1 次（第 2 次直接 503 没上线），open 打了 3 次
    assert_eq!(bad.hits(), 4);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn non_idempotent_request_is_never_retried() {
    let bad = fake_service(Vec::new(), false).await;
    let good = upstream_announces_close().await;
    let a = format!("http://{}", bad.addr);
    let b = format!("http://{}", good.addr);
    let p = proxies_tuned(&[(&a, 1), (&b, 1)], |x| x.max_attempts = 2);

    let mut req = with_body(Method::Post, "/orders", "{\"a\":1}");
    let e = p.send(&mut req).await.unwrap_err();
    assert_eq!(e.status().as_u16(), 502, "POST 打到坏上游就该 502");
    assert_eq!(bad.hits(), 1);
    assert_eq!(good.hits(), 0, "写请求绝不能打到第二台上");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn write_side_failure_is_treated_as_delivered_but_connect_failure_is_not() {
    // 上游 A 连不上（一个字节都没上线）→ 换 B 是安全的，POST 也该重试；
    // 上游 B 收下请求后沉默关闭（可能已送达）→ POST 绝不换台
    let good = upstream_announces_close().await;
    let b = format!("http://{}", good.addr);

    let p = proxies_tuned(&[("http://no-such-upstream.invalid", 1), (&b, 1)], |x| {
        x.max_attempts = 2
    });
    let mut req = with_body(Method::Post, "/orders", "{}");
    assert_eq!(
        p.send(&mut req).await.unwrap().status().as_u16(),
        200,
        "连接阶段失败时 POST 也可以换一台"
    );
    assert_eq!(good.hits(), 1);

    let bad = fake_service(Vec::new(), false).await;
    let a = format!("http://{}", bad.addr);
    let good2 = upstream_announces_close().await;
    let c = format!("http://{}", good2.addr);
    let q = proxies_tuned(&[(&a, 1), (&c, 1)], |x| x.max_attempts = 2);
    let mut req = with_body(Method::Post, "/orders", "{}");
    assert_eq!(q.send(&mut req).await.unwrap_err().status().as_u16(), 502);
    assert_eq!(bad.hits(), 1);
    assert_eq!(good2.hits(), 0, "可能已送达的写请求不该打到第二台");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn idempotent_request_falls_over_to_the_next_upstream() {
    let bad = fake_service(Vec::new(), false).await;
    let good = upstream_announces_close().await;
    let a = format!("http://{}", bad.addr);
    let b = format!("http://{}", good.addr);
    let p = Proxy::upstreams(&[(&a, 1), (&b, 1)]).unwrap();

    let mut req = get("/x");
    let resp = p.send(&mut req).await.unwrap();
    assert_eq!(resp.status().as_u16(), 200, "GET 应该自动换一台重来");
    assert_eq!(bad.hits(), 1);
    assert_eq!(good.hits(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn prober_marks_the_sick_upstream_down() {
    let sick = fake_service(
        b"HTTP/1.1 500 Internal Server Error\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
            .to_vec(),
        false,
    )
    .await;
    let well = upstream_announces_close().await;
    let a = format!("http://{}", sick.addr);
    let b = format!("http://{}", well.addr);
    let p = Proxy::upstreams(&[(&a, 1), (&b, 1)]).unwrap();

    let handle = p.spawn_prober(
        "/_health",
        Duration::from_millis(20),
        Duration::from_millis(500),
    );
    tokio::time::sleep(Duration::from_millis(150)).await;
    let status = p.status();
    assert!(status[0].down, "500 的上游应被判不健康: {status:?}");
    assert!(!status[1].down, "200 的上游必须仍判健康: {status:?}");
    assert!(
        sick.hits() > 0 && well.hits() > 0,
        "探活必须真的发出请求，而不是只改内存标记"
    );
    assert!(!handle.stopped());
    handle.stop();
    assert!(
        handle.stopped(),
        "stop() 必须置位；句柄离开作用域时后台任务被 abort"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn status_reports_urls_weights_and_counters() {
    let a = upstream_announces_close().await;
    let b = upstream_announces_close().await;
    let url_a = format!("http://{}", a.addr);
    let url_b = format!("http://{}", b.addr);
    let p = Proxy::upstreams(&[(&url_a, 3), (&url_b, 1)]).unwrap();
    let origins = p.origins();
    assert_eq!(origins.len(), 2);
    assert_eq!(origins[0], url_a);
    let status = p.status();
    assert_eq!(status[0].weight, 3);
    assert_eq!(status[1].weight, 1);
    assert!(!status[0].down);
    assert_eq!(status[0].failures, 0);
}

// ------------------------------------------------------------------------------------------
// M3：逐块下行
// ------------------------------------------------------------------------------------------

/// 会"半途停顿"的 chunked 上游：写完给定前缀就等指示（指示靠 drop 返回的发送端给出）。
async fn sse_upstream(
    first: &'static [u8],
    tail: Option<&'static [u8]>,
) -> (SocketAddr, oneshot::Sender<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (go_tx, go_rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.expect("上游应当被连接");
        let mut req = Vec::new();
        let mut tmp = [0u8; 1024];
        loop {
            let n = sock.read(&mut tmp).await.unwrap_or(0);
            if n == 0 {
                return;
            }
            req.extend_from_slice(&tmp[..n]);
            if req.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
        if sock.write_all(first).await.is_err() {
            return;
        }
        // 测试 drop 掉发送端即放行（Err 分支）
        let _ = go_rx.await;
        match tail {
            Some(bytes) => {
                let _ = sock.write_all(bytes).await;
                let _ = sock.shutdown().await;
            }
            None => drop(sock),
        }
    });
    (addr, go_tx)
}

fn stream_of(resp: Response) -> tokio::sync::mpsc::Receiver<xorevia_core::http::BodyChunk> {
    match resp.into_body() {
        Body::Stream { rx } => rx,
        other => panic!("期望流式报体，实际 {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sse_body_is_forwarded_before_the_upstream_finishes() {
    // 这条测试的关键是 oneshot 顺序：第一块必须能在上游被放行之前就被读到，
    // 否则说明代理偷偷缓冲了整个报体
    let (addr, go) = sse_upstream(
        b"HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\ntransfer-encoding: chunked\r\n\r\n7\r\ndata: 1\r\n",
        Some(b"7\r\ndata: 2\r\n0\r\n\r\n"),
    )
    .await;
    let p = proxy_tuned(&format!("http://{addr}"), |x| {
        x.streaming = Streaming::ChunkedOnly
    });
    let mut req = get("/events");
    let resp = p.send(&mut req).await.unwrap();
    assert_eq!(resp.status().as_u16(), 200);
    assert!(resp.body().is_stream(), "chunked 响应应以下行流交出");
    assert!(
        !resp.headers().contains("content-length"),
        "流式响应不能声明长度"
    );

    let mut rx = stream_of(resp);
    let first = rx
        .recv()
        .await
        .expect("第一块不该等上游写完")
        .expect("第一块不该是错误");
    assert_eq!(first.as_ref(), b"data: 1".as_slice());
    // 到这里上游还没被放行：能读到第一块就证明没有整体缓冲
    drop(go);
    let second = rx
        .recv()
        .await
        .expect("放行后应当收到第二块")
        .expect("第二块不该是错误");
    assert_eq!(second.as_ref(), b"data: 2".as_slice());
    assert!(rx.recv().await.is_none(), "终止块之后流必须干净收尾");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn upstream_dying_mid_stream_surfaces_as_an_error_chunk() {
    let (addr, go) = sse_upstream(
        b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n7\r\ndata: 1\r\n",
        None,
    )
    .await;
    let p = proxy_tuned(&format!("http://{addr}"), |x| {
        x.streaming = Streaming::Always
    });
    let mut req = get("/events");
    let resp = p.send(&mut req).await.unwrap();
    let mut rx = stream_of(resp);
    assert_eq!(
        rx.recv().await.unwrap().unwrap().as_ref(),
        b"data: 1".as_slice()
    );
    drop(go); // 放行后上游直接关连接
    let tail = rx.recv().await.expect("应当有一个结尾块");
    assert!(
        tail.is_err(),
        "上游半途而废时必须给下游一个错误，而不是看起来完整的半截报体"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn streaming_always_also_covers_content_length_bodies() {
    let f = upstream_keepalive().await;
    let p = proxy_tuned(&format!("http://{}", f.addr), |x| {
        x.streaming = Streaming::Always
    });
    let mut req = get("/a");
    let resp = p.send(&mut req).await.unwrap();
    assert!(resp.body().is_stream());
    let bytes = resp.into_body().into_bytes_async(64).await.unwrap();
    assert_eq!(&bytes[..], b"ok", "逐块下行也要把报体完整交清");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn buffering_is_the_default() {
    let f = fake_service(
        b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n2\r\nhi\r\n0\r\n\r\n".to_vec(),
        true,
    )
    .await;
    let p = proxy_tuned(&format!("http://{}", f.addr), |_| {});
    let mut req = get("/a");
    let resp = p.send(&mut req).await.unwrap();
    assert!(
        !resp.body().is_stream(),
        "默认整体缓冲（与 Nginx proxy_buffering on 一致）"
    );
    assert_eq!(resp.body().as_bytes(), Some(&b"hi"[..]));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn streamed_response_returns_its_connection_to_the_pool_when_done() {
    let f = fake_service(
        b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n2\r\nhi\r\n0\r\n\r\n".to_vec(),
        true,
    )
    .await;
    let p = proxy_tuned(&format!("http://{}", f.addr), |x| {
        x.streaming = Streaming::ChunkedOnly
    });
    let mut req = get("/a");
    let resp = p.send(&mut req).await.unwrap();
    let mut rx = stream_of(resp);
    // 先把报体读干，搬运任务才有机会收尾
    while let Some(chunk) = rx.recv().await {
        chunk.expect("完整读到的块不该是错误");
    }
    // 必须按**借出键**（`scheme://authority`）回池：只看跨桶总数会掩盖
    // "连接被还进 take 永远查不到的桶"这种死桶——既不复用又滞留到 idle_ttl
    let pool_key = format!("http://{}", f.addr);
    let mut pooled = 0;
    for _ in 0..50 {
        pooled = p.pool.idle_count(&pool_key);
        if pooled == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(pooled, 1, "读干净的 keep-alive 连接必须按借出键回池");
    assert_eq!(
        p.idle_connections(),
        1,
        "也不允许有连接滞留在错误键的桶里"
    );
    assert_eq!(f.hits(), 1);

    // 行为闭环：池里这条连接必须真的能被下一次流式请求借到——
    // 两次请求落在同一条 TCP 连接上，而不是每次都新建
    let mut req2 = get("/b");
    let resp2 = p.send(&mut req2).await.unwrap();
    let mut rx2 = stream_of(resp2);
    while let Some(chunk) = rx2.recv().await {
        chunk.expect("第二次读到的块不该是错误");
    }
    assert_eq!(f.hits(), 2);
    assert_eq!(f.conns(), 1, "流式响应回池的连接必须可以被 take 借到");
}

/// `Streaming::Always` 对 CL 定界响应同样逐块下行：读干净后也必须按借出键
/// 回池并能在下一次请求里复用（与 ChunkedOnly 同一条归还路径）。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn streaming_always_pools_under_the_same_key_it_borrowed() {
    let f = upstream_keepalive().await;
    let p = proxy_tuned(&format!("http://{}", f.addr), |x| {
        x.streaming = Streaming::Always;
        keepalive(x, 4);
    });
    let mut req = get("/a");
    let resp = p.send(&mut req).await.unwrap();
    assert!(resp.body().is_stream());
    let bytes = resp.into_body().into_bytes_async(64).await.unwrap();
    assert_eq!(&bytes[..], b"ok", "逐块下行也要把报体完整交清");

    let pool_key = format!("http://{}", f.addr);
    let mut pooled = 0;
    for _ in 0..50 {
        pooled = p.pool.idle_count(&pool_key);
        if pooled == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        pooled, 1,
        "Always 流式（CL 定界）读干净后同样按借出键回池"
    );

    let mut req2 = get("/b");
    let resp2 = p.send(&mut req2).await.unwrap();
    let bytes2 = resp2.into_body().into_bytes_async(64).await.unwrap();
    assert_eq!(&bytes2[..], b"ok");
    assert_eq!(f.hits(), 2);
    assert_eq!(f.conns(), 1, "回池的连接必须被第二条流式请求复用");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn single_origin_helpers_stay_available() {
    let f = upstream_keepalive().await;
    let url = format!("http://{}", f.addr);
    let origin = Origin::parse(&url).unwrap();
    let p = Proxy::with(origin.clone(), ProxyPolicy::default());
    assert_eq!(p.origin().url(), origin.url());
    assert_eq!(p.origins().len(), 1);
    let mut req = get("/x");
    assert_eq!(p.send(&mut req).await.unwrap().status().as_u16(), 200);
    assert_eq!(p.idle_connections(), 1, "默认策略是复用连接");

    let q = proxy_tuned(&url, |x| keepalive(x, 0));
    let mut req = get("/x");
    assert_eq!(q.send(&mut req).await.unwrap().status().as_u16(), 200);
    assert_eq!(q.idle_connections(), 0);
    assert_eq!(f.conns(), 2, "一个复用、一个不复用，各自一条连接");
}
// --- proxy_next_upstream ---------------------------------------------------

fn status502() -> Vec<u8> {
    b"HTTP/1.1 502 Bad Gateway\r\ncontent-length: 3\r\nconnection: close\r\n\r\nbad".to_vec()
}

/// 占一个端口再释放：该地址上没有监听者（连接会被拒绝）。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn upstream_5xx_is_retried_only_when_the_token_is_enabled() {
    // 开了 http_502：第一台的 502 换到第二台
    let bad = fake_service(status502(), false).await;
    let good = fake_service(ok200(""), false).await;
    let proxy = proxies_tuned(
        &[
            (&format!("http://{}", bad.addr), 1),
            (&format!("http://{}", good.addr), 1),
        ],
        |p| {
            p.max_attempts = 2;
            p.next_upstream = NextUpstream::default().http(502).expect("502 token");
        },
    );
    let mut req = get("/x");
    let resp = proxy.send(&mut req).await.expect("换台后应当成功");
    assert_eq!(resp.status().as_u16(), 200);
    assert_eq!(bad.hits(), 1);
    assert_eq!(good.hits(), 1);

    // 不配 http_502（默认只有 error/timeout）：客户端原样拿到 502，第二台不被碰
    let bad2 = fake_service(status502(), false).await;
    let good2 = fake_service(ok200(""), false).await;
    let strict = proxies_tuned(
        &[
            (&format!("http://{}", bad2.addr), 1),
            (&format!("http://{}", good2.addr), 1),
        ],
        |p| p.max_attempts = 2,
    );
    let mut req = get("/x");
    let resp = strict
        .send(&mut req)
        .await
        .expect("上游 502 是响应而不是错误");
    assert_eq!(resp.status().as_u16(), 502, "默认不因 5xx 换台");
    assert_eq!(good2.hits(), 0, "默认 token 下第二台不该被调用");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn non_idempotent_retry_requires_the_token() {
    let bad = fake_service(status502(), false).await;
    let good = fake_service(ok200(""), false).await;
    let bad_url = format!("http://{}", bad.addr);
    let good_url = format!("http://{}", good.addr);
    let list: [(&str, u32); 2] = [(bad_url.as_str(), 1), (good_url.as_str(), 1)];

    // 只开 http_502：POST 已经送出，不允许重放
    let strict = proxies_tuned(&list, |p| {
        p.max_attempts = 2;
        p.next_upstream = NextUpstream::default().http(502).expect("502 token");
    });
    let mut req = with_body(Method::Post, "/x", "payload");
    let resp = strict.send(&mut req).await.expect("502 是响应");
    assert_eq!(
        resp.status().as_u16(),
        502,
        "幂等性防线：POST 不能悄悄打两台"
    );
    assert_eq!(good.hits(), 0);

    // 显式 non_idempotent：允许重放
    let loose = proxies_tuned(&list, |p| {
        p.max_attempts = 2;
        p.next_upstream = NextUpstream::default()
            .http(502)
            .expect("502 token")
            .non_idempotent();
    });
    let mut req = with_body(Method::Post, "/x", "payload");
    let resp = loose.send(&mut req).await.expect("换台后应当成功");
    assert_eq!(resp.status().as_u16(), 200);
    assert_eq!(good.hits(), 1);
}

#[test]
fn pooled_write_failure_does_not_ignore_sent_flag() {
    // 池化连接的连接阶段失败（sent=false）可以还额度、忽略幂等性；
    // 写阶段失败（sent=true）字节可能已送达，POST 绝不能因此重放。
    let connect = ProxyError::Connect("连接已关闭".into());
    // 连接阶段失败：没送达，与方法幂等性无关。
    assert!(may_reuse_stale_pool_slot(true, false, false, &connect, 1));
    // 读/写阶段失败：只有幂等或显式可重放的方法才能借池化额度重试。
    assert!(may_reuse_stale_pool_slot(true, true, true, &connect, 1));
    assert!(!may_reuse_stale_pool_slot(true, true, false, &connect, 1));
    assert!(!may_reuse_stale_pool_slot(false, false, false, &connect, 1));
    assert!(!may_reuse_stale_pool_slot(true, false, false, &connect, 0));
    assert!(!may_reuse_stale_pool_slot(
        true,
        false,
        false,
        &ProxyError::Timeout("超时".into()),
        1
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn off_disables_error_retry_entirely() {
    // 死上游用 RFC 6761 保证不可解析的 `.invalid` 域名（13 F-9）：占端口再
    // drop 的写法在 workspace 并行下会被其它测试的临时服务复用，"死上游"
    // 偶尔变成活的，off 断言随机翻红
    let alive = fake_service(ok200(""), false).await;
    let proxy = proxies_tuned(
        &[
            ("http://no-such-upstream.invalid", 1),
            (&format!("http://{}", alive.addr), 1),
        ],
        |p| {
            p.max_attempts = 2;
            p.next_upstream = NextUpstream::off();
        },
    );
    let mut req = get("/x");
    let err = proxy.send(&mut req).await.expect_err("off 时不得换台");
    // 拒绝连接 → 502；某些平台/防火墙下表现为丢包 → 504。两者都说明"没有换台"
    assert!(
        matches!(err.status().as_u16(), 502 | 504),
        "off 时必须把第一台的失败原样报出，实际 {}",
        err.status().as_u16()
    );
    assert_eq!(alive.hits(), 0, "off 之后一台都不该被调用");
}
// --- proxy_redirect / proxy_cookie_domain ----------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn response_headers_are_localised_on_the_way_back() {
    use crate::rewrite::{CookieRewrite, RedirectRewrite};

    let response = b"HTTP/1.1 302 Found\r\nlocation: http://up.internal/app/home\r\nset-cookie: sid=1; Domain=up.internal; Path=/app; HttpOnly\r\ncontent-length: 0\r\nconnection: close\r\n\r\n".to_vec();
    let up = fake_service(response, false).await;
    let proxy = proxy_tuned(&format!("http://{}", up.addr), |p| {
        p.redirect_rewrite = RedirectRewrite::map("http://up.internal/", "/");
        p.cookie_domain = CookieRewrite::map("up.internal", "example.com");
        p.cookie_path = CookieRewrite::map("/app", "/");
    });
    let mut req = get("/x");
    let resp = proxy.send(&mut req).await.expect("上游可达");
    assert_eq!(resp.status().as_u16(), 302);
    assert_eq!(
        resp.headers()
            .get(KnownHeader::Location)
            .map(|v| v.to_vec()),
        Some(b"/app/home".to_vec()),
        "Location 指向上游内网地址必须被本地化"
    );
    let cookie = resp
        .headers()
        .get(KnownHeader::SetCookie)
        .map(|v| String::from_utf8_lossy(v).into_owned())
        .expect("Set-Cookie");
    assert_eq!(cookie, "sid=1; Domain=example.com; Path=/; HttpOnly");

    // 默认（Off）：两条都原样透传，证明改写是显式开关
    let up2 = fake_service(
        b"HTTP/1.1 302 Found\r\nlocation: http://up.internal/x\r\nset-cookie: a=1; Domain=up.internal\r\ncontent-length: 0\r\nconnection: close\r\n\r\n".to_vec(),
        false,
    )
    .await;
    let plain = proxy_tuned(&format!("http://{}", up2.addr), |_| {});
    let mut req = get("/x");
    let resp = plain.send(&mut req).await.expect("上游可达");
    assert_eq!(
        resp.headers()
            .get(KnownHeader::Location)
            .map(|v| v.to_vec()),
        Some(b"http://up.internal/x".to_vec())
    );
    assert_eq!(
        resp.headers()
            .get(KnownHeader::SetCookie)
            .map(|v| String::from_utf8_lossy(v).into_owned()),
        Some("a=1; Domain=up.internal".to_string())
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn http_version_10_is_written_on_the_request_line() {
    use crate::forward::UpstreamVersion;

    let up = recording_service().await;
    let proxy = proxy_tuned(&format!("http://{}", up.addr), |p| {
        p.http_version = UpstreamVersion::V10;
    });
    let mut req = get("/probe?v=1");
    let resp = proxy.send(&mut req).await.expect("上游可达");
    assert_eq!(resp.status().as_u16(), 200);

    let head = String::from_utf8_lossy(&up.seen.lock().await.clone()).into_owned();
    assert!(
        head.starts_with("GET /probe?v=1 HTTP/1.0\r\n"),
        "请求行必须是 1.0: {head}"
    );
    assert!(
        head.to_ascii_lowercase().contains("connection: keep-alive"),
        "1.0 复用必须显式 keep-alive: {head}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn http_version_11_is_the_default_and_writes_no_connection_header() {
    let up = recording_service().await;
    let proxy = proxy_tuned(&format!("http://{}", up.addr), |_| {});
    let mut req = get("/x");
    assert_eq!(
        proxy
            .send(&mut req)
            .await
            .expect("上游可达")
            .status()
            .as_u16(),
        200
    );
    let head = String::from_utf8_lossy(&up.seen.lock().await.clone()).to_string();
    assert!(head.starts_with("GET /x HTTP/1.1\r\n"), "{head}");
    assert!(
        !head.to_ascii_lowercase().contains("connection: keep-alive"),
        "1.1 默认 keep-alive，不该多写: {head}"
    );
}

/// 记录**首个请求头**的上游：验证请求行版本这类"线缆上的字节"必须真的读回来看。
struct Recording {
    addr: std::net::SocketAddr,
    seen: tokio::sync::Mutex<Vec<u8>>,
}

async fn recording_service() -> Arc<Recording> {
    use std::sync::Arc;
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let rec = Arc::new(Recording {
        addr,
        seen: tokio::sync::Mutex::new(Vec::new()),
    });
    let inner = rec.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            let rec = inner.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = match sock.read(&mut buf).await {
                    Ok(0) | Err(_) => return,
                    Ok(n) => n,
                };
                {
                    let mut g = rec.seen.lock().await;
                    if g.is_empty() {
                        *g = buf[..n].to_vec();
                    }
                }
                let _ = sock
                    .write_all(
                        b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok",
                    )
                    .await;
                let _ = sock.flush().await;
                // 给客户端留出读完响应的时间；连接随任务结束而关
                let mut sink = [0u8; 256];
                let _ = sock.read(&mut sink).await;
            });
        }
    });
    rec
}

// --- WebSocket / Upgrade 隧道 --------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn websocket_upgrade_becomes_a_bidirectional_tunnel() {
    use xorevia_core::http::{Body, Method, Request, SocketHandoff};
    use xorevia_rt::{BoxedIo, UpgradeHandle};

    // 上游：读到升级请求 → 回 101 → 之后原样回显
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let seen = Arc::new(tokio::sync::Mutex::new(String::new()));
    let seen2 = seen.clone();
    tokio::spawn(async move {
        let Ok((mut sock, _)) = listener.accept().await else {
            return;
        };
        let mut buf = [0u8; 4096];
        let n = match sock.read(&mut buf).await {
            Ok(n) if n > 0 => n,
            _ => return,
        };
        *seen2.lock().await = String::from_utf8_lossy(&buf[..n]).into_owned();
        let _ = sock
            .write_all(
                b"HTTP/1.1 101 Switching Protocols\r\nupgrade: websocket\r\nconnection: Upgrade\r\nsec-websocket-accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n",
            )
            .await;
        // 客户端夹带的首帧可能和请求头落在同一个包里：握手之后要把它原样回显，
        // 否则"回显服务器"会静默吞掉这几个字节，测试只能等到超时
        if let Some(end) = buf[..n].windows(4).position(|w| w == b"\r\n\r\n") {
            let rest = &buf[end + 4..n];
            if !rest.is_empty() && sock.write_all(rest).await.is_err() {
                return;
            }
        }
        loop {
            let n = match sock.read(&mut buf).await {
                Ok(0) | Err(_) => return,
                Ok(n) => n,
            };
            if sock.write_all(&buf[..n]).await.is_err() {
                return;
            }
        }
    });

    let proxy = proxy_tuned(&format!("http://{addr}"), |_| {});

    // 客户端一侧：用内存双工代替真 socket，槽位里交给代理的正是连接层交出的那个流
    let (client_io, mut client_user) = tokio::io::duplex(64 * 1024);
    let slot = Arc::new(tokio::sync::Mutex::new(Some(BoxedIo::new(client_io))));
    let mut req = Request::build(Method::Get, "/ws", HeaderMap::new(), Body::Empty).expect("请求");
    req.headers_mut().insert("connection", "Upgrade");
    req.headers_mut().insert("upgrade", "websocket");
    req.headers_mut()
        .insert("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==");
    req.extensions_mut().insert(UpgradeHandle {
        slot,
        leftover: bytes::Bytes::from_static(b"FIRST"),
        peer: "127.0.0.1:5000".parse().expect("peer"),
    });

    let resp = proxy.send(&mut req).await.expect("升级应当成功");
    assert_eq!(resp.status().as_u16(), 101);
    assert!(
        resp.extensions().contains::<SocketHandoff>(),
        "必须交出 socket"
    );

    // 客户端读到的第一段必须是上游的 101（含上游算出的 accept），而不是我们自己编的。
    // 注意 101 头与"夹带首帧的回显"可能落在同一个读里，必须按终止串切分，不能假设分两次到达。
    // 所有客户端读都带超时：卡住要变成 5s 内的失败，而不是挂死整个 workspace 测试
    async fn read_some(io: &mut tokio::io::DuplexStream, buf: &mut [u8]) -> usize {
        tokio::time::timeout(std::time::Duration::from_secs(5), io.read(buf))
            .await
            .expect("客户端读超时（隧道没有数据过来）")
            .expect("读响应")
    }

    let mut all = Vec::new();
    let head_end = loop {
        let mut chunk = [0u8; 512];
        let n = read_some(&mut client_user, &mut chunk).await;
        assert!(
            n > 0,
            "代理在 101 之后就断了: {:?}",
            String::from_utf8_lossy(&all)
        );
        all.extend_from_slice(&chunk[..n]);
        if let Some(i) = all.windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
    };
    let head = String::from_utf8_lossy(&all[..head_end]).to_ascii_lowercase();
    assert!(
        head.starts_with("http/1.1 101 switching protocols"),
        "{head}"
    );
    assert!(
        head.contains("sec-websocket-accept: s3pplmbitxaq9kygzzhzrbk+xoo="),
        "{head}"
    );

    // 握手期夹带的首帧要转给上游（会立刻被回显）
    while all.len() < head_end + 5 {
        let mut chunk = [0u8; 64];
        let n = read_some(&mut client_user, &mut chunk).await;
        assert!(n > 0);
        all.extend_from_slice(&chunk[..n]);
    }
    assert_eq!(&all[head_end..head_end + 5], b"FIRST");

    // 双向：写什么回什么
    client_user.write_all(b"ping").await.expect("写帧");
    let mut back = [0u8; 4];
    let mut got = 0;
    while got < back.len() {
        let n = read_some(&mut client_user, &mut back[got..]).await;
        assert!(n > 0, "回显中断");
        got += n;
    }
    assert_eq!(&back, b"ping");

    // 上游确实看到了升级语义（Connection/Upgrade 不能被逐跳头规则吃掉）
    let upstream_saw = seen.lock().await.to_ascii_lowercase();
    assert!(
        upstream_saw.contains("upgrade: websocket"),
        "{upstream_saw}"
    );
    assert!(
        upstream_saw.contains("connection: upgrade"),
        "{upstream_saw}"
    );
    assert!(
        upstream_saw.contains("sec-websocket-key:"),
        "{upstream_saw}"
    );
}

// ---- CONNECT（authority-form 转发隧道，2026-11-14）----

/// 策略默认关：CONNECT 必须明确 501（Unsupported），而不是"当普通请求转发"。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn connect_is_unsupported_when_policy_off_by_default() {
    use xorevia_core::http::{Body, Method, Request};

    let proxy = proxy_tuned("http://127.0.0.1:9", |_| {});
    let mut req =
        Request::build(Method::Connect, "example.com:443", HeaderMap::new(), Body::Empty)
            .expect("请求");
    let err = proxy.send(&mut req).await.expect_err("默认关必须拒绝");
    assert!(
        matches!(err, ProxyError::Unsupported(_)),
        "默认拒绝应归 Unsupported（501），实际: {err:?}"
    );
    assert_eq!(err.status().as_u16(), 501);
}

/// 缺端口的 authority-form 目标不猜默认值，直接 400 类配置错误。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn connect_without_port_is_rejected() {
    use xorevia_core::http::{Body, Method, Request};

    let proxy = proxy_tuned("http://127.0.0.1:9", |p| {
        *p = p.clone().connect(true);
    });
    let mut req =
        Request::build(Method::Connect, "example.com", HeaderMap::new(), Body::Empty)
            .expect("请求");
    let err = proxy.send(&mut req).await.expect_err("缺端口必须拒绝");
    assert!(matches!(err, ProxyError::BadOrigin(_)), "实际: {err:?}");
}

/// `CONNECT host:port` → 回 `200 Connection Established` → 之后是与目标之间的
/// 透明字节管道（目标就是回显服务器）。握手期夹带的首帧先转给目标。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn connect_tunnel_dials_the_authority_form_target() {
    use xorevia_core::http::{Body, Method, Request, SocketHandoff};
    use xorevia_rt::{BoxedIo, UpgradeHandle};

    // 目标：回显服务器（CONNECT 之后的一切字节都要原样回来）
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let Ok((mut sock, _)) = listener.accept().await else {
            return;
        };
        let mut buf = [0u8; 4096];
        loop {
            let n = match sock.read(&mut buf).await {
                Ok(0) | Err(_) => return,
                Ok(n) => n,
            };
            if sock.write_all(&buf[..n]).await.is_err() {
                return;
            }
        }
    });

    let port = addr.port();
    let proxy = proxy_tuned("http://127.0.0.1:9", |p| {
        // 目标是本机回显服务：必须显式加进 (CIDR, 端口) 白名单，
        // 并显式允许环回地址。默认策略下这两条都不成立。
        *p = p
            .clone()
            .connect(true)
            .connect_allow("127.0.0.1/32", port)
            .connect_allow_internal(true);
    });

    // 客户端一侧：内存双工代替真 socket（与 WS 隧道用例同一手法）
    let (client_io, mut client_user) = tokio::io::duplex(64 * 1024);
    let slot = Arc::new(tokio::sync::Mutex::new(Some(BoxedIo::new(client_io))));
    let mut req = Request::build(
        Method::Connect,
        &format!("{addr}"),
        HeaderMap::new(),
        Body::Empty,
    )
    .expect("请求");
    req.extensions_mut().insert(UpgradeHandle {
        slot,
        leftover: bytes::Bytes::from_static(b"HELLO"),
        peer: "127.0.0.1:5000".parse().expect("peer"),
    });

    let resp = proxy.send(&mut req).await.expect("CONNECT 应当成功");
    // 返回给派发层的是"socket 已被接管"的标记（与 WS 隧道同一形态）；
    // 客户端读到的 200 行由隧道自己写进管道，见下面的断言。
    assert_eq!(resp.status().as_u16(), 101);
    assert!(
        resp.extensions().contains::<SocketHandoff>(),
        "隧道接管后必须交出 socket"
    );

    async fn read_some(io: &mut tokio::io::DuplexStream, buf: &mut [u8]) -> usize {
        tokio::time::timeout(std::time::Duration::from_secs(5), io.read(buf))
            .await
            .expect("客户端读超时（隧道没有数据过来）")
            .expect("读响应")
    }

    // 客户端读到的第一段必须是本进程生成的 200 行
    let mut all = Vec::new();
    while !all
        .windows(4)
        .any(|w| w == b"\r\n\r\n")
    {
        let mut chunk = [0u8; 512];
        let n = read_some(&mut client_user, &mut chunk).await;
        assert!(n > 0, "代理在 200 之后立刻断了");
        all.extend_from_slice(&chunk[..n]);
    }
    let head = String::from_utf8_lossy(&all).to_ascii_lowercase();
    assert!(
        head.starts_with("http/1.1 200 connection established"),
        "{head}"
    );

    // 握手期夹带的首帧被转给目标（回显回来）
    while all.len() < 5 + "HTTP/1.1 200 Connection Established\r\n\r\n".len() {
        let mut chunk = [0u8; 64];
        let n = read_some(&mut client_user, &mut chunk).await;
        assert!(n > 0);
        all.extend_from_slice(&chunk[..n]);
    }
    assert!(
        all.ends_with(b"HELLO"),
        "夹带首帧必须穿过隧道: {:?}",
        String::from_utf8_lossy(&all)
    );

    // 双向透明：写什么回什么
    client_user.write_all(b"ping").await.expect("写隧道");
    let mut back = [0u8; 4];
    let mut got = 0;
    while got < back.len() {
        let n = read_some(&mut client_user, &mut back[got..]).await;
        assert!(n > 0, "回显中断");
        got += n;
    }
    assert_eq!(&back, b"ping");
}

/// 只开 `connect` 而没配白名单 → 403，绝不能变成对任意地址开放的代理。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn connect_without_allowlist_is_forbidden() {
    use xorevia_core::http::{Body, Method, Request};

    let proxy = proxy_tuned("http://127.0.0.1:9", |p| {
        *p = p.clone().connect(true);
    });
    let mut req =
        Request::build(Method::Connect, "example.com:443", HeaderMap::new(), Body::Empty)
            .expect("请求");
    let err = proxy.send(&mut req).await.expect_err("没配白名单必须拒绝");
    assert!(matches!(err, ProxyError::Forbidden(_)), "实际: {err:?}");
    assert_eq!(err.status().as_u16(), 403);
}

/// 默认禁止内网/环回目标：即便把网段写进白名单，没开 allow_internal 仍 403。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn connect_internal_target_is_forbidden_by_default() {
    use xorevia_core::http::{Body, Method, Request};

    let proxy = proxy_tuned("http://127.0.0.1:9", |p| {
        *p = p.clone().connect(true).connect_allow("127.0.0.1/32", 9);
    });
    let mut req = Request::build(
        Method::Connect,
        "127.0.0.1:9",
        HeaderMap::new(),
        Body::Empty,
    )
    .expect("请求");
    let err = proxy.send(&mut req).await.expect_err("环回目标默认必须拒绝");
    assert!(matches!(err, ProxyError::Forbidden(_)), "实际: {err:?}");
    assert_eq!(err.status().as_u16(), 403);
}

/// 端口不在白名单 → 403（规则按 (CIDR, 端口) 成对生效，不是笛卡尔积）。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn connect_port_outside_allowlist_is_forbidden() {
    use xorevia_core::http::{Body, Method, Request};

    let proxy = proxy_tuned("http://127.0.0.1:9", |p| {
        *p = p
            .clone()
            .connect(true)
            .connect_allow("127.0.0.1/32", 443)
            .connect_allow_internal(true);
    });
    let mut req = Request::build(
        Method::Connect,
        "127.0.0.1:9",
        HeaderMap::new(),
        Body::Empty,
    )
    .expect("请求");
    let err = proxy.send(&mut req).await.expect_err("端口越界必须拒绝");
    assert!(matches!(err, ProxyError::Forbidden(_)), "实际: {err:?}");
}

#[test]
fn connect_cidr_and_internal_ip_rules_hold() {
    let c = ConnectCidr::parse("10.0.0.0/8").expect("CIDR");
    assert!(c.contains("10.1.2.3".parse().unwrap()));
    assert!(!c.contains("11.1.2.3".parse().unwrap()));
    assert!(ConnectCidr::parse("127.0.0.1/32").unwrap().contains("127.0.0.1".parse().unwrap()));
    assert!(ConnectCidr::parse("0.0.0.0/0").unwrap().contains("8.8.8.8".parse().unwrap()));
    assert!(ConnectCidr::parse("10.0.0.0/33").is_none());
    assert!(ConnectCidr::parse("bad/8").is_none());
    for ip in [
        "127.0.0.1", "10.0.0.1", "169.254.169.254", "172.16.0.1",
        "192.168.1.1", "100.64.0.1", "0.0.0.0", "224.0.0.1",
        "::1", "fd00::1", "fe80::1",
        // 过渡前缀编码的 169.254.169.254：NAT64 / NAT64 本地使用 / 6to4 / Teredo
        "64:ff9b::a9fe:a9fe",
        "64:ff9b:1:a9fe:a9fe::",
        "2002:a9fe:a9fe::",
        "2001::5601:5601",
        // IPv4-compatible ::a.b.c.d 形态的云元数据（s[5]==0，区别于 v4-mapped）
        "::a9fe:a9fe",
        // 历史 site-local fec0::/10 与组播 ff00::/8
        "fec0::1",
        "ff02::1",
    ] {
        assert!(is_internal_ip(ip.parse().unwrap()), "内网地址必须被拦: {ip}");
    }
    for ip in ["8.8.8.8", "93.184.216.34", "2606:4700::1111"] {
        assert!(!is_internal_ip(ip.parse().unwrap()), "公网地址不应被拦: {ip}");
    }
}

/// 上游声明 100 字节只发 10 字节就关闭：流式搬运失败 → 半关闭 socket 不得回池。
/// 修之前 `reusable_now && carry.is_empty()` 为真会把它放回池，下一个复用者读到
/// 残缺响应甚至把残留字节当成新响应头。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn failed_streaming_pump_never_pools_the_connection() {
    let response = b"HTTP/1.1 200 OK\r\ncontent-length: 100\r\n\r\n0123456789".to_vec();
    let (addr, _rx) = fake_once(response, None).await;
    let p = proxy_tuned(&format!("http://{addr}"), |x| {
        x.streaming = Streaming::Always;
        keepalive(x, 4);
    });
    let mut req = get("/a");
    let resp = p.send(&mut req).await.expect("响应头本身合法");
    assert!(resp.body().is_stream());
    let _ = resp.into_body().into_bytes_async(64).await; // 中途会收到错误块
    for _ in 0..50 {
        if p.idle_connections() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(p.idle_connections(), 0, "搬运失败的半关闭连接绝不能回池");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn refused_upgrade_falls_back_to_a_normal_error_response() {
    use xorevia_core::http::{Body, Method, Request};
    use xorevia_rt::{BoxedIo, UpgradeHandle};

    let up = fake_service(
        b"HTTP/1.1 400 Bad Request\r\ncontent-length: 0\r\nconnection: close\r\n\r\n".to_vec(),
        false,
    )
    .await;
    let proxy = proxy_tuned(&format!("http://{}", up.addr), |_| {});
    let (client_io, _client_user) = tokio::io::duplex(8 * 1024);
    let slot = Arc::new(tokio::sync::Mutex::new(Some(BoxedIo::new(client_io))));
    let mut req = Request::build(Method::Get, "/ws", HeaderMap::new(), Body::Empty).expect("请求");
    req.headers_mut().insert("connection", "Upgrade");
    req.headers_mut().insert("upgrade", "websocket");
    req.extensions_mut().insert(UpgradeHandle {
        slot,
        leftover: bytes::Bytes::new(),
        peer: "127.0.0.1:5001".parse().expect("peer"),
    });

    // 上游不升级：代理必须报错（由上层映射成 502），并且把通道还回去
    assert!(proxy.send(&mut req).await.is_err());
    assert!(
        req.extensions().get::<UpgradeHandle>().is_some(),
        "拒绝升级时通道要还回去，否则服务端无法写普通响应"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn websocket_off_falls_back_to_the_unsupported_path() {
    use xorevia_core::http::{Body, Method, Request};
    use xorevia_rt::{BoxedIo, UpgradeHandle};

    let up = fake_service(
        b"HTTP/1.1 101 Switching Protocols\r\nupgrade: websocket\r\n\r\n".to_vec(),
        false,
    )
    .await;
    let proxy = proxy_tuned(&format!("http://{}", up.addr), |p| p.websocket = false);
    let (client_io, _client_user) = tokio::io::duplex(8 * 1024);
    let slot = Arc::new(tokio::sync::Mutex::new(Some(BoxedIo::new(client_io))));
    let mut req = Request::build(Method::Get, "/ws", HeaderMap::new(), Body::Empty).expect("请求");
    req.headers_mut().insert("connection", "Upgrade");
    req.headers_mut().insert("upgrade", "websocket");
    req.extensions_mut().insert(UpgradeHandle {
        slot,
        leftover: bytes::Bytes::new(),
        peer: "127.0.0.1:5002".parse().expect("peer"),
    });
    // 关掉隧道时按"不支持"处理，而不是静默降级
    assert!(matches!(
        proxy.send(&mut req).await,
        Err(crate::error::ProxyError::Unsupported(_))
    ));
}

// --- 流式 / 文件请求体上行（nginx `proxy_request_buffering off`） ------------

/// 流式请求体必须以 chunked **增量**送到上游，且上游拿到的是逐字节相同的报体。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn streaming_upload_reaches_the_upstream_as_chunked() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // 上游：读完整个请求（头部 + chunked 报体），把看到的原始字节回显
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let seen = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let seen2 = seen.clone();
    tokio::spawn(async move {
        let Ok((mut sock, _)) = listener.accept().await else {
            return;
        };
        let mut buf = Vec::new();
        let mut tmp = [0u8; 4096];
        // 读到 chunked 结束块 `0\r\n\r\n` 为止
        loop {
            let n = match sock.read(&mut tmp).await {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            };
            buf.extend_from_slice(&tmp[..n]);
            if buf.windows(5).any(|w| w == b"0\r\n\r\n") {
                break;
            }
        }
        *seen2.lock().await = buf;
        let _ = sock
            .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok")
            .await;
    });

    let proxy = proxy_tuned(&format!("http://{addr}"), |_| {});
    let (tx, stream) = Body::channel(4);
    let mut req = with_body(Method::Post, "/upload", "");
    req.set_body(stream);
    // 异步投递两个分片 + 关闭（模拟客户端边发边等）
    tokio::spawn(async move {
        let _ = tx.send(Ok(bytes::Bytes::from_static(b"hello "))).await;
        let _ = tx.send(Ok(bytes::Bytes::from_static(b"world"))).await;
    });

    let resp = proxy.send(&mut req).await.expect("上传应当成功");
    assert_eq!(resp.status().as_u16(), 200);

    let raw = String::from_utf8_lossy(&seen.lock().await).into_owned();
    let head_end = raw.find("\r\n\r\n").expect("有头部") + 4;
    let head = raw[..head_end].to_ascii_lowercase();
    assert!(head.starts_with("post /upload http/1.1"), "请求行: {head}");
    assert!(
        head.contains("transfer-encoding: chunked"),
        "流式上行必须用 chunked: {head}"
    );
    assert!(
        !head.contains("content-length:"),
        "chunked 与 content-length 不能并存: {head}"
    );
    // 上游看到的 chunk 序列：6 + 5 + 结束块
    let body = &raw[head_end..];
    assert_eq!(
        body, "6\r\nhello \r\n5\r\nworld\r\n0\r\n\r\n",
        "上游看到的报体: {body:?}"
    );
}

/// 文件请求体按 chunked 增量上行，内容逐字节一致。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn file_upload_is_streamed_to_the_upstream() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let dir = std::env::temp_dir().join(format!("xorevia-proxy-upload-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("建临时目录");
    let file = dir.join("payload.bin");
    let payload: Vec<u8> = (0u8..=255).cycle().take(5000).collect();
    std::fs::write(&file, &payload).expect("写文件");

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let seen = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let seen2 = seen.clone();
    tokio::spawn(async move {
        let Ok((mut sock, _)) = listener.accept().await else {
            return;
        };
        let mut buf = Vec::new();
        let mut tmp = [0u8; 8192];
        loop {
            let n = match sock.read(&mut tmp).await {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            };
            buf.extend_from_slice(&tmp[..n]);
            if buf.windows(5).any(|w| w == b"0\r\n\r\n") {
                break;
            }
        }
        *seen2.lock().await = buf;
        let _ = sock
            .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok")
            .await;
    });

    let proxy = proxy_tuned(&format!("http://{addr}"), |_| {});
    let mut req = with_body(Method::Post, "/upload", "");
    req.set_body(Body::file(&file, payload.len() as u64));
    let resp = proxy.send(&mut req).await.expect("上传应当成功");
    assert_eq!(resp.status().as_u16(), 200);

    let raw = seen.lock().await.clone();
    let head_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("有头部")
        + 4;
    let head = String::from_utf8_lossy(&raw[..head_end]).to_ascii_lowercase();
    assert!(head.contains("transfer-encoding: chunked"), "{head}");
    // 解出 chunked 报体，逐字节比对
    let mut decoded = Vec::new();
    let mut at = head_end;
    loop {
        let nl = raw[at..]
            .windows(2)
            .position(|w| w == b"\r\n")
            .expect("尺寸行")
            + at;
        let size = std::str::from_utf8(&raw[at..nl])
            .expect("ASCII")
            .trim()
            .parse::<usize>()
            .expect("尺寸是数字");
        at = nl + 2;
        if size == 0 {
            break;
        }
        decoded.extend_from_slice(&raw[at..at + size]);
        at += size + 2;
    }
    assert_eq!(decoded, payload, "上游收到的文件内容必须逐字节一致");

    std::fs::remove_dir_all(&dir).ok();
}

// --- max_conns（nginx `max_conns`） ------------------------------------------

/// 达到 `max_conns` 的上游被跳过；全满时明确报 503（"没人能服务"，不是网关错误）。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn max_conns_skips_saturated_upstreams() {
    // 两台上游，其中一台先被占满（在途计数 1），请求应当落到另一台
    let a = fake_service(ok200("connection: close\r\n"), false).await;
    let b = fake_service(ok200("connection: close\r\n"), false).await;
    let proxy = proxies_tuned(
        &[
            (&format!("http://{}", a.addr), 1),
            (&format!("http://{}", b.addr), 1),
        ],
        |p| p.max_conns = 1,
    );

    // 连续两个请求都应成功（第二个落到另一台，而不是被上限挡住）
    for i in 0..2 {
        let resp = proxy
            .send(&mut get(&format!("/x{i}")))
            .await
            .expect("应当成功");
        assert_eq!(resp.status().as_u16(), 200);
    }
    assert!(a.hits() >= 1 && b.hits() >= 1, "两台都该被用到");
}

// --- sticky cookie（nginx `sticky cookie`） -----------------------------------

/// 会话亲和：带同一个 Cookie 的请求必须回到同一台上游。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sticky_cookie_pins_a_client_to_one_upstream() {
    use crate::sticky::StickyCookie;

    let a = fake_service(ok200("connection: close\r\n"), false).await;
    let b = fake_service(ok200("connection: close\r\n"), false).await;

    let proxy = proxies_tuned(
        &[
            (&format!("http://{}", a.addr), 1),
            (&format!("http://{}", b.addr), 1),
        ],
        |p| p.sticky = Some(StickyCookie::new().name("srv_id")),
    );

    // 第一个请求：还没有 Cookie → 正常选路，并写回一个 sticky Cookie
    let first = proxy.send(&mut get("/x")).await.expect("应当成功");
    let cookie = first
        .headers()
        .get(KnownHeader::SetCookie)
        .map(|v| String::from_utf8_lossy(v).into_owned())
        .expect("应当写回 sticky Cookie");
    assert!(cookie.starts_with("srv_id="), "{cookie}");
    assert!(cookie.contains("path=/"), "{cookie}");

    // 带这个 Cookie 的后续请求必须回到同一台
    let id = cookie
        .trim_start_matches("srv_id=")
        .split(';')
        .next()
        .unwrap()
        .to_string();
    let mut req = get("/y");
    req.headers_mut()
        .insert(KnownHeader::Cookie, format!("srv_id={id}"));
    let second = proxy.send(&mut req).await.expect("应当成功");
    assert_eq!(second.status().as_u16(), 200);

    // 同一 Cookie 反复请求 → 始终同一台上游
    for i in 0..5 {
        let mut req = get(&format!("/z{i}"));
        req.headers_mut()
            .insert(KnownHeader::Cookie, format!("srv_id={id}"));
        let resp = proxy.send(&mut req).await.expect("应当成功");
        assert_eq!(resp.status().as_u16(), 200);
    }
    let (a_hits, b_hits) = (a.hits(), b.hits());
    assert!(
        a_hits == 0 || b_hits == 0,
        "带同一 Cookie 的请求不该在两台上游之间摇摆: a={a_hits} b={b_hits}"
    );
}

/// 认不出的 ID → 回退正常选路（nginx 同样如此），不报错。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unknown_sticky_id_falls_back_to_normal_selection() {
    use crate::sticky::StickyCookie;

    let a = fake_service(ok200("connection: close\r\n"), false).await;
    let proxy = proxies_tuned(&[(&format!("http://{}", a.addr), 1)], |p| {
        p.sticky = Some(StickyCookie::new())
    });
    let mut req = get("/x");
    req.headers_mut()
        .insert(KnownHeader::Cookie, "route=deadbeef");
    let resp = proxy.send(&mut req).await.expect("应当回退并成功");
    assert_eq!(resp.status().as_u16(), 200);
}

// --- proxy_hide_header / proxy_pass_header / proxy_ignore_headers -----------

/// `proxy_hide_header`：上游的 `X-Internal` 头不交给客户端。
///
/// nginx 的**默认隐藏集**（`Date` / `Server` / `X-Pad` / `X-Accel-*`）始终生效。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hide_header_removes_the_upstream_header_from_the_client_response() {
    use crate::visibility::HeaderVisibility;

    let response = b"HTTP/1.1 200 OK\r\nx-internal: secret\r\nserver: nginx/1.27\r\nx-accel-buffering: no\r\ncontent-type: text/plain\r\ncontent-length: 2\r\nconnection: close\r\n\r\nhi".to_vec();
    let up = fake_service(response, false).await;
    let proxy = proxy_tuned(&format!("http://{}", up.addr), |p| {
        p.visibility = HeaderVisibility::new().hide("X-Internal");
    });
    let mut req = get("/x");
    let resp = proxy.send(&mut req).await.expect("上游可达");

    assert!(
        resp.headers().get("x-internal").is_none(),
        "proxy_hide_header 的头不该交给客户端"
    );
    assert!(
        resp.headers().get("server").is_none(),
        "nginx 默认隐藏集里的 Server 必须藏起来"
    );
    assert!(
        resp.headers().get("x-accel-buffering").is_none(),
        "nginx 默认隐藏集里的 X-Accel-* 必须藏起来"
    );
    assert_eq!(
        resp.headers().get("content-type"),
        Some(&b"text/plain"[..]),
        "普通头必须照常透传"
    );
}

/// `proxy_pass_header`：把默认隐藏集里的头放行。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pass_header_reopens_a_default_hidden_header() {
    use crate::visibility::HeaderVisibility;

    let response =
        b"HTTP/1.1 200 OK\r\nx-accel-buffering: no\r\nserver: nginx/1.27\r\ncontent-length: 2\r\nconnection: close\r\n\r\nhi".to_vec();
    let up = fake_service(response, false).await;
    let proxy = proxy_tuned(&format!("http://{}", up.addr), |p| {
        p.visibility = HeaderVisibility::new().pass("X-Accel-Buffering");
    });
    let mut req = get("/x");
    let resp = proxy.send(&mut req).await.expect("上游可达");

    assert_eq!(
        resp.headers().get("x-accel-buffering"),
        Some(&b"no"[..]),
        "proxy_pass_header 必须放行这个头"
    );
    assert!(
        resp.headers().get("server").is_none(),
        "其它默认隐藏项不受影响"
    );
}

/// `proxy_ignore_headers` 与 `hide` 是两回事：被 ignore 的头**照常发给客户端**。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ignore_headers_does_not_hide_the_header() {
    use crate::visibility::HeaderVisibility;

    let response =
        b"HTTP/1.1 200 OK\r\nset-cookie: a=1\r\ncontent-length: 2\r\nconnection: close\r\n\r\nhi"
            .to_vec();
    let up = fake_service(response, false).await;
    let proxy = proxy_tuned(&format!("http://{}", up.addr), |p| {
        p.visibility = HeaderVisibility::new().ignore("Set-Cookie").expect("合法");
    });
    let mut req = get("/x");
    let resp = proxy.send(&mut req).await.expect("上游可达");

    assert_eq!(
        resp.headers()
            .get(KnownHeader::SetCookie)
            .map(|v| v.to_vec()),
        Some(b"a=1".to_vec()),
        "ignore 只影响处理，不影响可见性"
    );
}

// --- proxy_set_header -------------------------------------------------------

/// `proxy_set_header`：上游看到的头是**改写后**的。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn set_header_rewrites_the_headers_the_upstream_sees() {
    use crate::set_header::SetHeaders;

    let up = recording_service().await;
    let proxy = proxy_tuned(&format!("http://{}", up.addr), |p| {
        p.set_headers = SetHeaders::new()
            .set("X-Foo", "bar")
            .expect("合法")
            .set("X-Drop", "")
            .expect("合法");
    });
    let mut req = get("/x");
    req.headers_mut().insert("x-foo", "old");
    req.headers_mut().insert("x-drop", "remove-me");
    let resp = proxy.send(&mut req).await.expect("上游可达");
    assert_eq!(resp.status().as_u16(), 200);

    let head = String::from_utf8_lossy(&up.seen.lock().await.clone()).into_owned();
    assert!(
        head.to_ascii_lowercase().contains("x-foo: bar"),
        "上游必须看到改写后的值: {head}"
    );
    assert!(
        !head.to_ascii_lowercase().contains("remove-me"),
        "空值规则必须把这个头删掉: {head}"
    );
}

/// `proxy_set_header` 的值可以是 nginx 变量。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn set_header_values_interpolate_variables() {
    use crate::set_header::SetHeaders;

    let up = recording_service().await;
    let proxy = proxy_tuned(&format!("http://{}", up.addr), |p| {
        p.set_headers = SetHeaders::new()
            .set("X-Path", "$request_uri")
            .expect("合法");
    });
    let mut req = get("/some/path?q=1");
    let resp = proxy.send(&mut req).await.expect("上游可达");
    assert_eq!(resp.status().as_u16(), 200);

    let head = String::from_utf8_lossy(&up.seen.lock().await.clone()).into_owned();
    assert!(
        head.contains("X-Path: /some/path?q=1"),
        "变量必须在请求时展开: {head}"
    );
}

/// nginx 的幂等判定：PUT / DELETE 是幂等方法，允许换上游重试；
/// POST / PATCH 需要显式 `non_idempotent` token。
///
/// 这条钉住"写请求默认不重试"那条旧口径被修正后，幂等写请求**确实**能换台。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn idempotent_write_methods_may_switch_upstreams_like_nginx() {
    let bad = fake_service(status502(), false).await;
    let good = fake_service(ok200(""), false).await;
    let bad_url = format!("http://{}", bad.addr);
    let good_url = format!("http://{}", good.addr);
    let list: [(&str, u32); 2] = [(bad_url.as_str(), 1), (good_url.as_str(), 1)];

    let proxy = proxies_tuned(&list, |p| {
        p.max_attempts = 2;
        p.next_upstream = NextUpstream::default().http(502).expect("502 token");
    });

    // PUT 是幂等的：nginx 允许换台
    let mut req = with_body(Method::Put, "/x", "payload");
    let resp = proxy.send(&mut req).await.expect("502 是响应");
    assert_eq!(
        resp.status().as_u16(),
        200,
        "PUT 是幂等方法，应当像 nginx 一样换台重试"
    );
    assert_eq!(good.hits(), 1);

    // DELETE 同样是幂等的
    let bad2 = fake_service(status502(), false).await;
    let good2 = fake_service(ok200(""), false).await;
    let bad2_url = format!("http://{}", bad2.addr);
    let good2_url = format!("http://{}", good2.addr);
    let list2: [(&str, u32); 2] = [(bad2_url.as_str(), 1), (good2_url.as_str(), 1)];
    let proxy2 = proxies_tuned(&list2, |p| {
        p.max_attempts = 2;
        p.next_upstream = NextUpstream::default().http(502).expect("502 token");
    });
    let mut req = with_body(Method::Delete, "/x", "");
    let resp = proxy2.send(&mut req).await.expect("502 是响应");
    assert_eq!(resp.status().as_u16(), 200, "DELETE 同样是幂等方法");
    assert_eq!(good2.hits(), 1);
}

/// `http_403` / `http_404` 不计入上游失败：换台可以，但**不参与被动摘除**
/// （nginx 用 `NGX_PEER_NEXT`，那台上游是好的）。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn forbidden_and_not_found_do_not_mark_the_upstream_as_failed() {
    let not_found = fake_service(
        b"HTTP/1.1 404 Not Found\r\ncontent-length: 3\r\nconnection: close\r\n\r\nno!".to_vec(),
        false,
    )
    .await;
    let good = fake_service(ok200(""), false).await;
    let proxy = proxies_tuned(
        &[
            (&format!("http://{}", not_found.addr), 1),
            (&format!("http://{}", good.addr), 1),
        ],
        |p| {
            p.max_attempts = 2;
            p.next_upstream = NextUpstream::default().http(404).expect("404 token");
        },
    );
    let mut req = get("/x");
    let resp = proxy.send(&mut req).await.expect("404 是响应");
    assert_eq!(resp.status().as_u16(), 200, "404 命中 token → 换台");
    assert_eq!(good.hits(), 1);

    // 第一台的失败计数没被 404 推上去（`counts_as_failure(404) == false`）
    assert!(
        proxy.status()[0].failures == 0,
        "404 不该计入上游失败（nginx 用 NGX_PEER_NEXT），实际 {:?}",
        proxy.status()[0].failures
    );
}

/// `proxy_intercept_errors`：默认 off 时上游错误要打标（错误页不得替换它），
/// on 时不打标（交给本进程的错误页）。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn upstream_errors_are_marked_unless_intercept_errors_is_on() {
    let not_found = fake_service(
        b"HTTP/1.1 404 Not Found\r\ncontent-length: 3\r\nconnection: close\r\n\r\nno!".to_vec(),
        false,
    )
    .await;
    let url = format!("http://{}", not_found.addr);
    let list: [(&str, u32); 1] = [(url.as_str(), 1)];

    let plain = proxies_tuned(&list, |_| {});
    let mut req = get("/missing");
    let resp = plain.send(&mut req).await.expect("404 是响应");
    assert!(
        resp.extensions()
            .contains::<xorevia_core::context::UpstreamErrorResponse>(),
        "默认 intercept_errors off：上游 404 必须打标，错误页不得替换"
    );

    let intercepting = proxies_tuned(&list, |p| {
        p.intercept_errors = true;
    });
    let mut req = get("/missing");
    let resp = intercepting.send(&mut req).await.expect("404 是响应");
    assert!(
        !resp
            .extensions()
            .contains::<xorevia_core::context::UpstreamErrorResponse>(),
        "intercept_errors on：不打标，错误页可以接管"
    );
}

/// `proxy_next_upstream_timeout`：重试阶段的总时长预算。
///
/// nginx 的口径（`ngx_http_upstream_next`）：从**第一次尝试开始**计时，
/// 超过后即使还有次数预算也不再换台，直接把上一次的错误/响应返回。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn next_upstream_timeout_cuts_off_retries() {
    use std::time::Duration;

    let bad = fake_service(status502(), false).await;
    let good = fake_service(ok200(""), false).await;
    let bad_url = format!("http://{}", bad.addr);
    let good_url = format!("http://{}", good.addr);
    let list: [(&str, u32); 2] = [(bad_url.as_str(), 1), (good_url.as_str(), 1)];

    // 预算给 1 纳秒：第一次尝试结束后预算立即用光 → 不换台。
    // （`Duration::ZERO` 是 nginx 默认的"不限时"，不能拿来当"零预算"用。）
    let strict = proxies_tuned(&list, |p| {
        p.max_attempts = 2;
        p.next_upstream = NextUpstream::default().http(502).expect("502 token");
        p.next_upstream_timeout = Duration::from_nanos(1);
    });
    let mut req = get("/x");
    let resp = strict.send(&mut req).await.expect("502 是响应");
    assert_eq!(
        resp.status().as_u16(),
        502,
        "预算已尽 → 必须把第一台的 502 原样返回"
    );
    assert_eq!(good.hits(), 0, "预算用尽后不该再碰第二台");

    // 预算充足：正常换台
    let loose = proxies_tuned(&list, |p| {
        p.max_attempts = 2;
        p.next_upstream = NextUpstream::default().http(502).expect("502 token");
        p.next_upstream_timeout = Duration::from_secs(5);
    });
    let mut req = get("/x");
    let resp = loose.send(&mut req).await.expect("换台后应当成功");
    assert_eq!(resp.status().as_u16(), 200);
    assert_eq!(good.hits(), 1);
}

/// nginx 的口径：`tries` 初值是**上游台数**，`next_upstream_tries` 只能压小。
///
/// 一台上游时预算就是 1 —— **绝不**把同一个请求重发给同一台
/// （重发等于把一个请求打两遍）。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_single_upstream_is_never_retried_on_itself() {
    use std::time::Duration;

    let bad = fake_service(status502(), false).await;
    let proxy = proxies_tuned(&[(&format!("http://{}", bad.addr), 1)], |p| {
        // 显式要 5 次，但只有一台上游 → 实际预算仍被钳到 1
        p.max_attempts = 5;
        p.next_upstream = NextUpstream::default().http(502).expect("502 token");
        p.next_upstream_timeout = Duration::from_secs(5);
    });
    let mut req = get("/x");
    let resp = proxy.send(&mut req).await.expect("502 是响应");
    assert_eq!(resp.status().as_u16(), 502);
    assert_eq!(
        bad.hits(),
        1,
        "一台上游只能打一次（nginx：tries 初值 = 台数，重试同一台会把请求打两遍）"
    );
}

/// `max_attempts = 0`（默认）= 每台上游各试一次（nginx 的默认语义）。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn zero_max_attempts_means_one_try_per_upstream() {
    let bad = fake_service(status502(), false).await;
    let good = fake_service(ok200(""), false).await;
    let bad_url = format!("http://{}", bad.addr);
    let good_url = format!("http://{}", good.addr);
    let list: [(&str, u32); 2] = [(bad_url.as_str(), 1), (good_url.as_str(), 1)];

    // 不设 max_attempts（默认 0）→ 两台上游各试一次
    let proxy = proxies_tuned(&list, |p| {
        p.next_upstream = NextUpstream::default().http(502).expect("502 token");
    });
    let mut req = get("/x");
    let resp = proxy.send(&mut req).await.expect("换台后应当成功");
    assert_eq!(resp.status().as_u16(), 200);
    assert_eq!(bad.hits(), 1);
    assert_eq!(good.hits(), 1);
}

/// 收到 chunked 结束块（`0\r\n\r\n`）之后才应答的上游。
///
/// 普通的 `fake_service` 见到请求头就应答并关连接，而流式上行的报体是
/// 头部之后才泵出去的——那样泵的收尾写可能撞上已关闭的 socket（EPIPE），
/// 请求就会走 Err 分支而不是被测的 Ok 分支。等结束块再应答，把
/// "报体泵完 → 上游才回 502 → 代理读到响应"变成确定顺序。
async fn after_terminator_service(response: Vec<u8>) -> Fake {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let conns = Arc::new(AtomicUsize::new(0));
    let task_hits = Arc::clone(&hits);
    let task_conns = Arc::clone(&conns);
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            let hits = Arc::clone(&task_hits);
            let response = response.clone();
            task_conns.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                loop {
                    // 头部齐了且看到了结束块才应答
                    if head_end(&buf).is_some() && buf.windows(5).any(|w| w == b"0\r\n\r\n") {
                        break;
                    }
                    match sock.read(&mut tmp).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => buf.extend_from_slice(&tmp[..n]),
                    }
                }
                hits.fetch_add(1, Ordering::SeqCst);
                let _ = sock.write_all(&response).await;
                let _ = sock.flush().await;
            });
        }
    });
    Fake { addr, hits, conns }
}

/// 状态码换台重试必须同样过 `replayable` 闸门（与 Err 分支同口径）：
/// 流式报体的上行通道在首次尝试里已被消费，换台重发只会写出
/// `Transfer-Encoding: chunked` 头却没有一个块——上游悬等报体直到超时，
/// 等于凭空造半个请求。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn status_code_retry_needs_a_replayable_upload() {
    // PUT 是幂等方法（`may_repeat` 天然为真）：闸门必须拦在"报体不可重放"上
    let bad = after_terminator_service(status502()).await;
    let good = fake_service(ok200(""), false).await;
    let proxy = proxies_tuned(
        &[
            (&format!("http://{}", bad.addr), 1),
            (&format!("http://{}", good.addr), 1),
        ],
        |p| {
            p.max_attempts = 2;
            p.next_upstream = NextUpstream::default().http(502).expect("502 token");
            fail_closed(p, 100, Duration::from_secs(60));
        },
    );
    let (tx, stream) = Body::channel(4);
    let mut req = with_body(Method::Put, "/upload", "");
    req.set_body(stream);
    tokio::spawn(async move {
        let _ = tx.send(Ok(bytes::Bytes::from_static(b"hi"))).await;
    });

    let resp = proxy.send(&mut req).await.expect("502 是响应，不是错误");
    assert_eq!(
        resp.status().as_u16(),
        502,
        "报体不可重放时必须把第一台的 502 原样返回，不得换台"
    );
    assert_eq!(bad.hits(), 1);
    assert_eq!(good.hits(), 0, "消费过的流式报体绝不能打到第二台上");

    // 显式 non_idempotent 也一样：方法层面已给足许可，闸门拦的仍是"报体已消费"
    let bad2 = after_terminator_service(status502()).await;
    let good2 = fake_service(ok200(""), false).await;
    let proxy2 = proxies_tuned(
        &[
            (&format!("http://{}", bad2.addr), 1),
            (&format!("http://{}", good2.addr), 1),
        ],
        |p| {
            p.max_attempts = 2;
            p.next_upstream = NextUpstream::default()
                .http(502)
                .expect("502 token")
                .non_idempotent();
            fail_closed(p, 100, Duration::from_secs(60));
        },
    );
    let (tx2, stream2) = Body::channel(4);
    let mut req2 = with_body(Method::Post, "/upload", "");
    req2.set_body(stream2);
    tokio::spawn(async move {
        let _ = tx2.send(Ok(bytes::Bytes::from_static(b"hi"))).await;
    });
    let resp2 = proxy2.send(&mut req2).await.expect("502 是响应");
    assert_eq!(resp2.status().as_u16(), 502);
    assert_eq!(
        good2.hits(),
        0,
        "即使显式 non_idempotent，被消费的流式报体也不能重放"
    );

    // 对照：缓冲报体（定长）可重放，仍按既有语义换台（nginx 同款行为）
    let bad3 = fake_service(status502(), false).await;
    let good3 = fake_service(ok200(""), false).await;
    let proxy3 = proxies_tuned(
        &[
            (&format!("http://{}", bad3.addr), 1),
            (&format!("http://{}", good3.addr), 1),
        ],
        |p| {
            p.max_attempts = 2;
            p.next_upstream = NextUpstream::default().http(502).expect("502 token");
            fail_closed(p, 100, Duration::from_secs(60));
        },
    );
    let mut req3 = with_body(Method::Put, "/upload", "payload");
    let resp3 = proxy3.send(&mut req3).await.expect("换台后应当成功");
    assert_eq!(resp3.status().as_u16(), 200, "定长报体可重放，换台照常进行");
    assert_eq!(bad3.hits(), 1);
    assert_eq!(good3.hits(), 1);
}
