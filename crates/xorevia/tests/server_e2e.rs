//! 端到端集成测试：真实 TCP 监听 + 原始 HTTP/1.1 报文往返。
//!
//! 与 lib 内部单测的分工：单测验证"单元行为"，这里验证"线缆上看到的字节"——
//! 报头框架、keep-alive、pipelining、错误码、优雅关闭、静态资源语义都只能在此处断言。

use std::net::SocketAddr;
use std::time::Duration;

use bytes::Bytes;
use xorevia::prelude::*;
use xorevia::{Body, Shutdown};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

// ---------------------------------------------------------------------------
// 测试夹具：裸连接 HTTP 客户端（不依赖任何第三方 HTTP 库）
// ---------------------------------------------------------------------------

const DEADLINE: Duration = Duration::from_secs(5);
static SPAWN_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// 抢占一个空闲端口（绑定后立即释放，交给被测服务器）。
/// 端口交给**内核**分配（监听 `127.0.0.1:0`）。
///
/// 过去这里"先绑一个占位端口再放掉"，与服务器真正 bind 之间存在窗口，
/// 别的进程可能抢走同一个端口——Windows 上表现为偶发的
/// `ConnectionAborted`（os error 10053），而且只偶发：这类失败最难查。
/// 真正的地址在服务起来之后由 `App::bound_addresses()` 回读。
fn free_addr() -> SocketAddr {
    "127.0.0.1:0".parse().expect("监听地址")
}

/// 启动服务器；返回地址、关闭句柄与任务句柄。
async fn spawn(
    app: App<NoState>,
) -> (
    SocketAddr,
    Shutdown,
    tokio::task::JoinHandle<std::io::Result<()>>,
) {
    // 端口从“探测空闲”到“实际 bind”之间不能与其他用例交错，否则可能连到别人的服务。
    let _starting = SPAWN_LOCK.lock().await;
    set_level(Level::Error);
    let addr = free_addr();
    let app = app.listen(addr);
    let shutdown = app.shutdown();
    // 克隆体共享同一把 `bound` 锁：服务起来后回读内核实际分配的地址
    let probe = app.clone();
    let join = tokio::spawn(app.run());
    // 等待 accept 就绪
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

#[derive(Debug)]
struct Resp {
    status: u16,
    version: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    /// 收到的 1xx 临时响应原文（如 `HTTP/1.1 100 Continue`）
    interim: Vec<String>,
}

impl Resp {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    fn content_length(&self) -> Option<u64> {
        self.header("content-length")
            .and_then(|v| v.trim().parse().ok())
    }

    fn is_chunked(&self) -> bool {
        self.header("transfer-encoding")
            .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
    }

    fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    fn has(&self, name: &str) -> bool {
        self.headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case(name))
    }
}

/// 一条可复用的连接（支持 keep-alive / pipelining 场景）。
struct Conn {
    stream: TcpStream,
    buf: Vec<u8>,
    pos: usize,
}

impl Conn {
    async fn open(addr: SocketAddr) -> Conn {
        let stream = TcpStream::connect(addr).await.expect("connect");
        Conn {
            stream,
            buf: Vec::new(),
            pos: 0,
        }
    }

    async fn write_raw(&mut self, bytes: &[u8]) {
        self.stream
            .write_all(bytes)
            .await
            .expect("写请求失败（连接可能已被服务器关闭）");
        self.stream.flush().await.expect("flush");
    }

    async fn get(&mut self, path_and_query: &str) -> Resp {
        self.write_raw(format!("GET {path_and_query} HTTP/1.1\r\nHost: t\r\n\r\n").as_bytes())
            .await;
        self.recv().await
    }

    /// 有界探测连接状态：`within` 内读到字节就原样放回缓冲（后续 `recv` 仍可解析），
    /// 返回 `Ok(true)` 表示对端还在发东西；读到 EOF 或连接被重置返回 `Ok(false)`；
    /// 超时返回 `Err(())`（这段时间服务器一个字节都没发）。
    async fn probe(&mut self, within: Duration) -> Result<bool, ()> {
        let mut tmp = [0u8; 1024];
        match tokio::time::timeout(within, self.stream.read(&mut tmp)).await {
            Err(_) => Err(()),
            // EOF 与 RST 都算"连接已被服务器回收"
            Ok(Ok(0)) | Ok(Err(_)) => Ok(false),
            Ok(Ok(n)) => {
                self.buf.extend_from_slice(&tmp[..n]);
                Ok(true)
            }
        }
    }

    /// 发一个请求但**不 panic**：连接被服务器关闭时返回 `None`。
    ///
    /// keep-alive 回收类断言必须用它——`get`/`recv` 在对端关闭时直接 panic，
    /// 会把"连接按策略被正常回收"这一预期表现成测试崩溃，看不出是 bug 还是行为。
    async fn try_get(&mut self, path_and_query: &str) -> Option<Resp> {
        let req = format!("GET {path_and_query} HTTP/1.1\r\nHost: t\r\n\r\n");
        if self.stream.write_all(req.as_bytes()).await.is_err() {
            return None;
        }
        if self.stream.flush().await.is_err() {
            return None;
        }
        match self.probe(DEADLINE).await {
            Ok(false) => None,
            // 有字节（或沉默到超时后由 recv 给出诊断）都交给 recv：probe 不丢字节
            _ => Some(self.recv().await),
        }
    }

    /// 从缓冲区里解析出一个完整响应。
    async fn recv(&mut self) -> Resp {
        let mut interim = Vec::new();
        loop {
            let head_end = self.read_head_end().await;
            let head =
                String::from_utf8_lossy(&self.buf[self.pos..self.pos + head_end]).into_owned();
            let mut lines = head.split("\r\n");
            let status_line = lines.next().unwrap_or("");
            let mut parts = status_line.splitn(3, ' ');
            let version = parts.next().unwrap_or("").to_string();
            let status: u16 = parts
                .next()
                .unwrap_or("0")
                .parse()
                .unwrap_or_else(|_| panic!("状态行非法: {status_line:?}"));
            let mut headers = Vec::new();
            for line in lines {
                if line.is_empty() {
                    continue;
                }
                if let Some((k, v)) = line.split_once(':') {
                    headers.push((k.trim().to_string(), v.trim().to_string()));
                }
            }
            self.pos += head_end;

            if (100..=199).contains(&status) {
                interim.push(format!("{version} {status}"));
                continue;
            }

            let resp_headers = headers;
            let body = if status == 204 || status == 304 {
                Vec::new()
            } else if has_chunked(&resp_headers) {
                self.read_chunked().await
            } else if let Some(n) = length_of(&resp_headers) {
                self.read_exact_body(n).await
            } else {
                // 关闭终止型
                self.read_until_eof().await
            };

            return Resp {
                status,
                version,
                headers: resp_headers,
                body,
                interim,
            };
        }
    }

    /// 读到头部结束（含 `\r\n\r\n`），返回头部字节数。EOF 时 panic 由调用方解释。
    async fn read_head_end(&mut self) -> usize {
        let mut tmp = [0u8; 4096];
        loop {
            if let Some(idx) = find_seq(&self.buf[self.pos..], b"\r\n\r\n") {
                return idx + 4;
            }
            if self.buf.len() - self.pos > (1 << 20) {
                panic!("头部超出 1MB，疑似协议实现错误");
            }
            let n = tokio::time::timeout(DEADLINE, self.stream.read(&mut tmp))
                .await
                .expect("读头部超时")
                .expect("读头部 IO 错误");
            if n == 0 {
                panic!("连接被对端关闭且未收到完整头部");
            }
            self.buf.extend_from_slice(&tmp[..n]);
        }
    }

    async fn read_exact_body(&mut self, n: usize) -> Vec<u8> {
        let mut tmp = [0u8; 4096];
        loop {
            if self.buf.len() - self.pos >= n {
                let out = self.buf[self.pos..self.pos + n].to_vec();
                self.pos += n;
                return out;
            }
            let got = tokio::time::timeout(DEADLINE, self.stream.read(&mut tmp))
                .await
                .expect("读报体超时")
                .expect("读报体 IO 错误");
            if got == 0 {
                panic!("报体被截断：期望 {n} 字节");
            }
            self.buf.extend_from_slice(&tmp[..got]);
        }
    }

    /// 读取 chunked 报体并拼装；返回拼接后的明文（不含分块长度行）。
    async fn read_chunked(&mut self) -> Vec<u8> {
        let mut tmp = [0u8; 4096];
        let mut out = Vec::new();
        loop {
            // 保证有一个完整的 "hex-length\r\n"
            loop {
                if let Some(idx) = find_seq(&self.buf[self.pos..], b"\r\n") {
                    let line =
                        String::from_utf8_lossy(&self.buf[self.pos..self.pos + idx]).into_owned();
                    let size =
                        usize::from_str_radix(line.trim().split(';').next().unwrap_or("0"), 16)
                            .unwrap_or_else(|_| panic!("分块长度行非法: {line:?}"));
                    self.pos += idx + 2;
                    if size == 0 {
                        // 跳过尾部 CRLF（可能还有 trailer）
                        if find_seq(&self.buf[self.pos..], b"\r\n").is_some() {
                            self.pos += 2;
                        }
                        return out;
                    }
                    // 读 size 字节 + CRLF
                    loop {
                        if self.buf.len() - self.pos >= size + 2 {
                            out.extend_from_slice(&self.buf[self.pos..self.pos + size]);
                            self.pos += size + 2;
                            break;
                        }
                        let got = tokio::time::timeout(DEADLINE, self.stream.read(&mut tmp))
                            .await
                            .expect("读分块超时")
                            .expect("读分块 IO 错误");
                        if got == 0 {
                            panic!("分块报体被截断");
                        }
                        self.buf.extend_from_slice(&tmp[..got]);
                    }
                    break;
                }
                let got = tokio::time::timeout(DEADLINE, self.stream.read(&mut tmp))
                    .await
                    .expect("读分块长度超时")
                    .expect("读分块长度 IO 错误");
                if got == 0 {
                    panic!("分块流被截断");
                }
                self.buf.extend_from_slice(&tmp[..got]);
            }
        }
    }

    async fn read_until_eof(&mut self) -> Vec<u8> {
        let mut tmp = [0u8; 4096];
        let mut out = Vec::new();
        loop {
            let got = tokio::time::timeout(DEADLINE, self.stream.read(&mut tmp))
                .await
                .unwrap_or(Ok(0))
                .unwrap_or(0);
            if got == 0 {
                return out;
            }
            out.extend_from_slice(&tmp[..got]);
        }
    }
}

fn find_seq(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

fn has_chunked(headers: &[(String, String)]) -> bool {
    headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("transfer-encoding"))
        .any(|(_, v)| v.to_ascii_lowercase().contains("chunked"))
}

fn length_of(headers: &[(String, String)]) -> Option<usize> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, v)| v.trim().parse::<usize>().ok())
}

// ---------------------------------------------------------------------------
// 内核：报头框架 / keep-alive / 错误码 / 流式 / 关闭
// ---------------------------------------------------------------------------

async fn big_text() -> Response {
    Response::text("x".repeat(4000))
}

async fn echo(Payload(bytes): Payload) -> Response {
    Response::text(format!("echo:{}", String::from_utf8_lossy(&bytes)))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn get_and_head_agree_on_content_length() {
    let app = App::new().get("/big", big_text);
    let (addr, sd, join) = spawn(app).await;

    let mut c = Conn::open(addr).await;
    let g = c.get("/big").await;
    assert_eq!(g.status, 200);
    assert_eq!(g.version, "HTTP/1.1");
    assert_eq!(g.content_length(), Some(4000));
    assert_eq!(g.body.len(), 4000);
    assert_eq!(g.header("content-type"), Some("text/plain; charset=utf-8"));

    // HEAD 落到同一个 GET 处理器，头部必须与 GET 一致，且不得写出报体
    c.write_raw(b"HEAD /big HTTP/1.1\r\nHost: t\r\n\r\n").await;
    let head_end = {
        // 直接读头部，避免等待不存在的报体
        let mut tmp = [0u8; 1024];
        loop {
            if let Some(idx) = find_seq(&c.buf[c.pos..], b"\r\n\r\n") {
                break idx + 4;
            }
            let n = c.stream.read(&mut tmp).await.unwrap();
            assert!(n > 0, "HEAD 响应头部未收齐");
            c.buf.extend_from_slice(&tmp[..n]);
        }
    };
    let head_txt = String::from_utf8_lossy(&c.buf[c.pos..c.pos + head_end])
        .into_owned()
        .to_ascii_lowercase();
    assert!(head_txt.starts_with("http/1.1 200"), "{head_txt}");
    assert!(
        head_txt.contains("content-length: 4000"),
        "HEAD 应保留 GET 的 Content-Length，实际头部：{head_txt}"
    );
    drop(c);
    sd.trigger();
    join.await.expect("join").expect("服务器退出无 IO 错误");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn keep_alive_serves_two_requests_on_one_connection() {
    let app = App::new().get("/ka", move || async move { Response::text("ka") });
    let (addr, sd, join) = spawn(app).await;

    let mut c = Conn::open(addr).await;
    let r1 = c.get("/ka").await;
    assert_eq!(r1.status, 200);
    assert_eq!(r1.text(), "ka");
    assert_eq!(
        r1.header("connection"),
        None,
        "HTTP/1.1 默认可复用，不该下发 Connection: close"
    );

    // pipelining：一次写入两个请求，顺序读回两个响应
    c.write_raw(b"GET /ka HTTP/1.1\r\nHost: t\r\n\r\nGET /ka HTTP/1.1\r\nHost: t\r\n\r\n")
        .await;
    let r2 = c.recv().await;
    let r3 = c.recv().await;
    assert_eq!((r2.status, r2.text().as_str()), (200, "ka"));
    assert_eq!((r3.status, r3.text().as_str()), (200, "ka"));
    drop(c);
    sd.trigger();
    join.await.expect("join").expect("服务器退出无 IO 错误");
}

/// `keepalive_idle` 与 `read_timeout` 各管一段：空闲期不该被 `read_timeout` 钳死。
/// 历史实现取 `min(keepalive_idle, read_timeout)`，于是 65s 的默认值实际只有 30s。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn keepalive_idle_is_not_clamped_by_read_timeout() {
    const READ: Duration = Duration::from_millis(200);
    const IDLE: Duration = Duration::from_millis(1_200);
    let app = App::new()
        .configure(|c| {
            c.read_timeout = READ;
            c.keepalive_idle = IDLE;
        })
        .get("/ka", move || async move { Response::text("ka") });
    let (addr, sd, join) = spawn(app).await;

    let mut c = Conn::open(addr).await;
    assert_eq!(c.get("/ka").await.status, 200);

    // 空闲 3×read_timeout、但仍在 keepalive_idle 内：连接必须还能用
    tokio::time::sleep(READ * 3).await;
    assert!(
        c.try_get("/ka").await.is_some(),
        "空闲期只该由 keepalive_idle({IDLE:?}) 决定，不该被 read_timeout({READ:?}) 提前掐断"
    );

    // 再空闲超过 keepalive_idle：服务器应安静回收连接（不发响应，只关）
    tokio::time::sleep(IDLE + Duration::from_millis(400)).await;
    assert!(
        c.try_get("/ka").await.is_none(),
        "超过 keepalive_idle({IDLE:?}) 后连接应已被服务器回收"
    );

    // 回收只针对那一条连接：新连接照常服务
    let mut fresh = Conn::open(addr).await;
    assert_eq!(fresh.get("/ka").await.status, 200);
    drop(fresh);
    drop(c);
    sd.trigger();
    join.await.expect("join").expect("服务器退出无 IO 错误");
}

/// `max_keepalive_requests` 必须真实生效：达到上限时最后一条响应带 `Connection: close`，
/// 随后连接被服务器关闭；新连接不受影响（回收是策略，不是故障）。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn max_keepalive_requests_closes_the_connection_at_the_cap() {
    const CAP: usize = 3;
    let app = App::new()
        .configure(|c| c.max_keepalive_requests = CAP)
        .get("/ka", move || async move { Response::text("ka") });
    let (addr, sd, join) = spawn(app).await;

    let mut c = Conn::open(addr).await;
    for i in 1..=CAP {
        let r = c
            .try_get("/ka")
            .await
            .unwrap_or_else(|| panic!("第 {i} 个请求时连接就断了（上限是 {CAP}）"));
        assert_eq!(r.status, 200);
        let conn_header = r.header("connection").unwrap_or_default().to_string();
        if i < CAP {
            assert_eq!(conn_header, "", "未达上限前不该下发 Connection: close");
        } else {
            assert_eq!(
                conn_header, "close",
                "最后一条响应要明确告知关闭，客户端才能重连"
            );
        }
    }
    assert!(
        c.try_get("/ka").await.is_none(),
        "达到上限后服务器应关闭连接，而不是继续服务第 {} 个请求",
        CAP + 1
    );

    let mut fresh = Conn::open(addr).await;
    assert_eq!(fresh.get("/ka").await.status, 200, "重连后必须正常服务");
    drop(fresh);
    drop(c);
    sd.trigger();
    join.await.expect("join").expect("服务器退出无 IO 错误");
}

/// 上限与 pipelining 同时生效：一次写入的两个请求都必须有响应（顺序不错），
/// 第二条即达到上限，带 `Connection: close` 后连接关闭。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pipelined_requests_count_toward_the_keepalive_cap() {
    let app = App::new()
        .configure(|c| c.max_keepalive_requests = 2)
        .get("/ka", move || async move { Response::text("ka") });
    let (addr, sd, join) = spawn(app).await;

    let mut c = Conn::open(addr).await;
    c.write_raw(b"GET /ka HTTP/1.1\r\nHost: t\r\n\r\nGET /ka HTTP/1.1\r\nHost: t\r\n\r\n")
        .await;
    let r1 = c.recv().await;
    let r2 = c.recv().await;
    assert_eq!((r1.status, r1.text().as_str()), (200, "ka"));
    assert_eq!((r2.status, r2.text().as_str()), (200, "ka"));
    assert_eq!(r1.header("connection"), None, "第一条不应关闭连接");
    assert_eq!(
        r2.header("connection").unwrap_or_default(),
        "close",
        "第二条已达上限，应带 Connection: close"
    );
    assert!(
        c.try_get("/ka").await.is_none(),
        "上限之后连接应已被服务器回收"
    );

    drop(c);
    sd.trigger();
    join.await.expect("join").expect("服务器退出无 IO 错误");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn single_line_over_max_line_bytes_still_delivers_431() {
    // 客户端还在猛发数据时发生协议错误：响应必须能读到，而不是被 RST 掉
    let app = App::new()
        .configure(|c| {
            c.max_head_bytes = 64 * 1024;
            c.max_line_bytes = 4096;
        })
        .get("/", move || async move { Response::text("r") });
    let (addr, sd, join) = spawn(app).await;

    let filler = "x".repeat(9000);
    let mut c = Conn::open(addr).await;
    c.write_raw(format!("GET / HTTP/1.1\r\nHost: t\r\nX-Filler: {filler}\r\n\r\n").as_bytes())
        .await;
    let r = c.recv().await;
    assert_eq!(r.status, 431, "单行超限应回 431，实际 {}", r.status);
    drop(c);
    sd.trigger();
    join.await.expect("join").expect("服务器退出无 IO 错误");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn illegal_uri_is_400_not_414() {
    // 414 只用于“URI 过长”；NUL 等语法非法属于 400
    let app = App::new().get("/", move || async move { Response::text("r") });
    let (addr, sd, join) = spawn(app).await;

    let mut c = Conn::open(addr).await;
    c.write_raw(b"GET /index.html%00.txt HTTP/1.1\r\nHost: t\r\n\r\n")
        .await;
    let r = c.recv().await;
    assert_eq!(r.status, 400, "编码 NUL 的路径应是 400，实际 {}", r.status);
    drop(c);
    sd.trigger();
    join.await.expect("join").expect("服务器退出无 IO 错误");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn streaming_body_is_chunked() {
    async fn stream_ep() -> Response {
        let (tx, body) = Body::channel(4);
        tokio::spawn(async move {
            let _ = tx.send(Ok(Bytes::from_static(b"ab"))).await;
            let _ = tx.send(Ok(Bytes::from_static(b"cdef"))).await;
        });
        Response::builder().body(body)
    }
    let app = App::new().get("/stream", stream_ep);
    let (addr, sd, join) = spawn(app).await;

    let mut c = Conn::open(addr).await;
    let r = c.get("/stream").await;
    assert_eq!(r.status, 200);
    assert!(r.is_chunked(), "流式响应必须用 chunked");
    assert_eq!(
        r.header("content-length"),
        None,
        "chunked 与 Content-Length 不得共存"
    );
    assert_eq!(r.text(), "abcdef");
    drop(c);
    sd.trigger();
    join.await.expect("join").expect("服务器退出无 IO 错误");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bare_lf_in_headers_is_rejected() {
    let app = App::new().get("/", move || async move { Response::text("root") });
    let (addr, sd, join) = spawn(app).await;

    let mut c = Conn::open(addr).await;
    c.write_raw(b"GET / HTTP/1.1\nHost: t\n\n").await;
    let r = c.recv().await;
    assert_eq!(r.status, 400, "裸 LF 结尾的头部必须判为非法");
    drop(c);
    sd.trigger();
    join.await.expect("join").expect("服务器退出无 IO 错误");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ambiguous_framing_is_rejected() {
    // Content-Length + Transfer-Encoding 共存：拒绝，防请求走私
    let app = App::new().post("/echo", move || async move { Response::text("ok") });
    let (addr, sd, join) = spawn(app).await;

    let mut c = Conn::open(addr).await;
    c.write_raw(
        b"POST /echo HTTP/1.1\r\nHost: t\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
    )
    .await;
    let r = c.recv().await;
    assert_eq!(r.status, 400);
    drop(c);
    sd.trigger();
    join.await.expect("join").expect("服务器退出无 IO 错误");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn oversized_head_is_431() {
    let app = App::new()
        .configure(|c| c.max_head_bytes = 2048)
        .get("/", move || async move { Response::text("r") });
    let (addr, sd, join) = spawn(app).await;

    let filler = "x".repeat(3000);
    let mut c = Conn::open(addr).await;
    c.write_raw(format!("GET / HTTP/1.1\r\nHost: t\r\nX-Filler: {filler}\r\n\r\n").as_bytes())
        .await;
    let r = c.recv().await;
    assert_eq!(r.status, 431, "超出 max_head_bytes 应回 431");
    drop(c);
    sd.trigger();
    join.await.expect("join").expect("服务器退出无 IO 错误");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn oversized_uri_is_414() {
    let app = App::new()
        .configure(|c| c.max_uri_bytes = 256)
        .get("/long", move || async move { Response::text("r") });
    let (addr, sd, join) = spawn(app).await;

    let path = format!("/long?x={}", "y".repeat(400));
    let mut c = Conn::open(addr).await;
    c.write_raw(format!("GET {path} HTTP/1.1\r\nHost: t\r\n\r\n").as_bytes())
        .await;
    let r = c.recv().await;
    assert_eq!(r.status, 414);
    drop(c);
    sd.trigger();
    join.await.expect("join").expect("服务器退出无 IO 错误");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn oversized_body_is_413() {
    let app = App::new()
        .configure(|c| c.max_body_bytes = 64)
        .post("/up", move || async move { Response::text("up") });
    let (addr, sd, join) = spawn(app).await;

    let body = "z".repeat(200);
    let mut c = Conn::open(addr).await;
    c.write_raw(
        format!(
            "POST /up HTTP/1.1\r\nHost: t\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
        .as_bytes(),
    )
    .await;
    let r = c.recv().await;
    assert_eq!(r.status, 413);
    drop(c);
    sd.trigger();
    join.await.expect("join").expect("服务器退出无 IO 错误");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn method_not_allowed_carries_allow_and_options_is_204() {
    let app = App::new().get("/only", move || async move { Response::text("g") });
    let (addr, sd, join) = spawn(app).await;

    let mut c = Conn::open(addr).await;
    c.write_raw(b"POST /only HTTP/1.1\r\nHost: t\r\nContent-Length: 0\r\n\r\n")
        .await;
    let r = c.recv().await;
    assert_eq!(r.status, 405);
    let allow = r.header("allow").unwrap_or_default().to_string();
    assert!(allow.contains("GET"), "Allow 应含 GET，实际 {allow}");

    c.write_raw(b"OPTIONS /only HTTP/1.1\r\nHost: t\r\n\r\n")
        .await;
    let o = c.recv().await;
    assert_eq!(o.status, 204);
    assert!(o.has("allow"));
    drop(c);
    sd.trigger();
    join.await.expect("join").expect("服务器退出无 IO 错误");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unmatched_path_is_404() {
    let app = App::new().get("/hit", move || async move { Response::text("h") });
    let (addr, sd, join) = spawn(app).await;
    let mut c = Conn::open(addr).await;
    let r = c.get("/nope").await;
    assert_eq!(r.status, 404);
    assert!(
        r.header("content-type")
            .is_some_and(|v| v.contains("application/json")),
        "错误响应统一为 JSON"
    );
    drop(c);
    sd.trigger();
    join.await.expect("join").expect("服务器退出无 IO 错误");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn expect_continue_is_answered() {
    let app = App::new().post("/echo", echo);
    let (addr, sd, join) = spawn(app).await;

    let mut c = Conn::open(addr).await;
    c.write_raw(
        b"POST /echo HTTP/1.1\r\nHost: t\r\nExpect: 100-continue\r\nContent-Length: 3\r\n\r\n",
    )
    .await;
    // 先收 100，再补报体
    tokio::time::sleep(Duration::from_millis(50)).await;
    c.write_raw(b"hi!").await;
    let r = c.recv().await;
    assert_eq!(r.status, 200);
    assert_eq!(r.text(), "echo:hi!");
    assert!(
        r.interim.iter().any(|l| l.contains("100")),
        "应有一条 100 Continue，实际 {:?}",
        r.interim
    );
    drop(c);
    sd.trigger();
    join.await.expect("join").expect("服务器退出无 IO 错误");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn graceful_shutdown_drains_and_returns() {
    let app = App::new().get("/", move || async move { Response::text("bye") });
    let (addr, sd, join) = spawn(app).await;

    let mut c = Conn::open(addr).await;
    assert_eq!(c.get("/").await.status, 200);
    drop(c);

    sd.trigger();
    tokio::time::timeout(Duration::from_secs(10), join)
        .await
        .expect("优雅关闭未在超时内返回")
        .expect("join")
        .expect("服务器应正常退出");
    assert!(sd.is_draining(), "关闭后应处于排空/已关闭状态");
}

#[cfg(feature = "metrics")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn builtin_observability_routes() {
    let app = App::new()
        .get("/api/ping", move || async move { Response::text("pong") })
        .with_builtin_routes();
    let (addr, sd, join) = spawn(app).await;

    let mut c = Conn::open(addr).await;
    for path in ["/api/health", "/api/ready", "/api/info", "/api/_metrics"] {
        let r = c.get(path).await;
        assert_eq!(r.status, 200, "{path} 应可访问");
        assert!(
            r.header("content-type").is_some_and(|v| v.contains("json")),
            "{path} 应返回 JSON"
        );
    }
    let h = c.get("/api/health").await;
    let v: serde_json::Value = serde_json::from_slice(&h.body).expect("health 是合法 JSON");
    assert_eq!(v["status"], "ok");

    // 信息自述应包含已启用能力清单
    let info = c.get("/api/info").await;
    let info_v: serde_json::Value = serde_json::from_slice(&info.body).expect("info 是合法 JSON");
    assert!(info_v["features"].is_array(), "info 应自述 features");
    // 自述必须只报真实能力：keepalive 配额要可见，未接线的能力包要显式 `wired = false`
    assert_eq!(
        info_v["server"]["max_keepalive_requests"].as_u64(),
        Some(xorevia::server::config::DEFAULT_MAX_KEEPALIVE_REQUESTS as u64),
        "info 应报告单连接请求数上限：{}",
        info_v["server"]
    );
    let exts = info_v["extensions"]
        .as_array()
        .expect("info 应自述 extensions（能力包接线状态）");
    // 能力包自述：每个能力包的 wired 都与各自的编译 feature 一致（h2 默认开、h3 默认关）；
    // 每条都必须给出原因，不允许出现"没有 wired 字段"的半成品。
    let find = |name: &str| {
        exts.iter()
            .find(|e| e["crate"].as_str() == Some(name))
            .unwrap_or_else(|| panic!("extensions 缺少 {name}：{exts:?}"))
    };
    assert_eq!(
        find("xorevia-h2")["wired"].as_bool(),
        Some(cfg!(feature = "http2")),
        "xorevia-h2 的 wired 必须与 feature `http2` 一致：{exts:?}"
    );
    assert_eq!(
        find("xorevia-h3")["wired"].as_bool(),
        Some(cfg!(feature = "http3")),
        "xorevia-h3 的 wired 必须与 feature `http3` 一致：{exts:?}"
    );
    for name in ["xorevia-mail", "xorevia-stream"] {
        let feature = name.trim_start_matches("xorevia-");
        let e = find(name);
        let expected = match feature {
            "mail" => cfg!(feature = "mail"),
            "stream" => cfg!(feature = "stream"),
            _ => unreachable!(),
        };
        assert_eq!(
            e["wired"].as_bool(),
            Some(expected),
            "{name} 的 wired 必须与 feature `{feature}` 一致：{e:?}"
        );
    }
    assert!(
        exts.iter().all(|e| e["reason"].is_string()),
        "每个能力包都必须给出接线状态的原因：{exts:?}"
    );
    for fake in ["hot-reload", "tls-reload"] {
        assert!(
            !info_v["features"]
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f.as_str() == Some(fake)),
            "{fake} 没有实现，不得出现在自述里：{:?}",
            info_v["features"]
        );
    }

    // Prometheus 文本 Exposition（供抓取器直接使用）
    let prom = c.get("/api/_metrics?format=prometheus").await;
    assert_eq!(prom.status, 200);
    assert!(
        prom.header("content-type")
            .is_some_and(|v| v.starts_with("text/plain")),
        "实际 {:?}",
        prom.header("content-type")
    );
    assert!(
        String::from_utf8_lossy(&prom.body).contains("xorevia_"),
        "应为 xorevia_ 前缀的指标文本"
    );
    drop(c);
    sd.trigger();
    join.await.expect("join").expect("服务器退出无 IO 错误");
}

// ---------------------------------------------------------------------------
// 静态资源引擎（feature static-engine）
// ---------------------------------------------------------------------------

#[cfg(feature = "static-engine")]
mod static_e2e {
    use super::*;
    use xorevia::static_files::ServeDir;

    /// 静态引擎 e2e 的自建夹具：不该依赖前端构建产物。
    ///
    /// C-34 清掉 `frontend/web/` 里的手写 demo 后，`/assets/app.a1b2c3.js` 消失，
    /// 曾让本模块两个用例一起挂掉。夹具放在 `target/` 下（已 gitignore），进程内
    /// 只初始化一次；文件名刻意带纯十六进制哈希，用来覆盖 `CachePolicy::auto`
    /// 的 `immutable` 判定。前端产物由 `apps/app` 的 `api_e2e` 单独负责验证。
    fn web_root() -> std::path::PathBuf {
        static ROOT: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();
        ROOT.get_or_init(|| {
            let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../target/static_e2e_fixture");
            std::fs::create_dir_all(root.join("assets")).expect("创建静态夹具目录");
            std::fs::write(
                root.join("index.html"),
                b"<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>xorevia static fixture</title></head><body><h1>fixture</h1><p>owned by server_e2e::static_e2e, not by the frontend build</p></body></html>",
            )
            .expect("写夹具 index.html");
            std::fs::write(
                root.join("assets/app.a1b2c3.js"),
                b"console.log('xorevia static fixture');\n",
            )
            .expect("写夹具 js");
            root
        })
        .clone()
    }

    fn app() -> App<NoState> {
        App::new()
            .mount(
                "/api",
                Router::new().get("/users", move || async move { Response::text("[]") }),
            )
            .serve_engine(
                ServeDir::new()
                    .dir("/", web_root())
                    .exclude_prefix("/api")
                    .spa_mode(SpaMode::Index)
                    .memory_cache(4 * 1024 * 1024)
                    .precompressed(false)
                    .dir_listing(false),
                "/",
            )
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn index_asset_spa_and_api_prefix() {
        let (addr, sd, join) = spawn(app()).await;
        let mut c = Conn::open(addr).await;

        let idx = c.get("/").await;
        assert_eq!(idx.status, 200);
        assert_eq!(idx.header("content-type"), Some("text/html; charset=utf-8"));
        assert!(idx.body.len() > 100);

        let js = c.get("/assets/app.a1b2c3.js").await;
        assert_eq!(js.status, 200);
        assert!(
            js.header("content-type")
                .is_some_and(|v| v.starts_with("text/javascript")),
            "MIME 表应识别 .js"
        );
        // 哈希命名产物 -> immutable
        assert!(
            js.header("cache-control")
                .is_some_and(|v| v.contains("immutable")),
            "实际 {:?}",
            js.header("cache-control")
        );

        // SPA 深链回退到壳页
        let deep = c.get("/user/42/setting").await;
        assert_eq!(deep.status, 200);
        assert_eq!(
            deep.header("content-type"),
            Some("text/html; charset=utf-8")
        );

        // 未命中的资源 404
        let miss = c.get("/no-such-file.js").await;
        assert_eq!(miss.status, 404);

        // /api 前缀不被 SPA 壳页吞掉
        let api404 = c.get("/api/nothing").await;
        assert_eq!(api404.status, 404, "被排除的前缀必须 404，而不是 SPA 200");
        assert!(
            api404
                .header("content-type")
                .is_some_and(|v| v.contains("json")),
            "接口 404 应是 JSON 而非 HTML 壳页"
        );
        // /api 已注册路由照常命中
        assert_eq!(c.get("/api/users").await.text(), "[]");

        drop(c);
        sd.trigger();
        join.await.expect("join").expect("服务器退出无 IO 错误");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn head_matches_get_content_length() {
        let (addr, sd, join) = spawn(app()).await;
        let mut c = Conn::open(addr).await;
        let g = c.get("/").await;
        let get_len = g.content_length().expect("GET 应有 Content-Length");
        assert_eq!(g.body.len(), get_len as usize);

        c.write_raw(b"HEAD / HTTP/1.1\r\nHost: t\r\n\r\n").await;
        let head_end = {
            let mut tmp = [0u8; 1024];
            loop {
                if let Some(idx) = find_seq(&c.buf[c.pos..], b"\r\n\r\n") {
                    break idx + 4;
                }
                let n = c.stream.read(&mut tmp).await.unwrap();
                assert!(n > 0);
                c.buf.extend_from_slice(&tmp[..n]);
            }
        };
        let head = String::from_utf8_lossy(&c.buf[c.pos..c.pos + head_end])
            .into_owned()
            .to_ascii_lowercase();
        assert!(head.contains("http/1.1 200"), "{head}");
        assert!(
            head.contains(&format!("content-length: {get_len}")),
            "HEAD 的 Content-Length 应与 GET 一致：期望 {get_len}，实际头部 {head}"
        );
        drop(c);
        sd.trigger();
        join.await.expect("join").expect("服务器退出无 IO 错误");
    }

    #[cfg(feature = "cache-control")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn etag_conditional_request_is_304() {
        let (addr, sd, join) = spawn(app()).await;
        let mut c = Conn::open(addr).await;
        let first = c.get("/").await;
        let etag = first.header("etag").expect("静态资源应带 ETag").to_string();

        c.write_raw(
            format!("GET / HTTP/1.1\r\nHost: t\r\nIf-None-Match: {etag}\r\n\r\n").as_bytes(),
        )
        .await;
        // 304 无报体，read_head_end 足够
        let head_end = {
            let mut tmp = [0u8; 1024];
            loop {
                if let Some(idx) = find_seq(&c.buf[c.pos..], b"\r\n\r\n") {
                    break idx + 4;
                }
                let n = c.stream.read(&mut tmp).await.unwrap();
                assert!(n > 0);
                c.buf.extend_from_slice(&tmp[..n]);
            }
        };
        let head = String::from_utf8_lossy(&c.buf[c.pos..c.pos + head_end]).into_owned();
        assert!(head.starts_with("HTTP/1.1 304"), "{head}");
        assert!(
            !head.to_ascii_lowercase().contains("content-length"),
            "304 不得带 Content-Length：{head}"
        );
        drop(c);
        sd.trigger();
        join.await.expect("join").expect("服务器退出无 IO 错误");
    }

    #[cfg(feature = "range")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn range_request_is_206_with_content_range() {
        let (addr, sd, join) = spawn(app()).await;
        let mut c = Conn::open(addr).await;
        c.write_raw(b"GET /assets/app.a1b2c3.js HTTP/1.1\r\nHost: t\r\nRange: bytes=0-9\r\n\r\n")
            .await;
        let r = c.recv().await;
        assert_eq!(r.status, 206);
        assert_eq!(r.body.len(), 10);
        let cr = r.header("content-range").unwrap_or_default().to_string();
        assert!(cr.starts_with("bytes 0-9/"), "实际 {cr}");
        assert_eq!(r.header("accept-ranges"), Some("bytes"));

        // 非法区间 -> 416
        c.write_raw(
            b"GET /assets/app.a1b2c3.js HTTP/1.1\r\nHost: t\r\nRange: bytes=999999-\r\n\r\n",
        )
        .await;
        let bad = c.recv().await;
        assert_eq!(bad.status, 416);
        drop(c);
        sd.trigger();
        join.await.expect("join").expect("服务器退出无 IO 错误");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn non_get_methods_on_static_paths_are_rejected() {
        let (addr, sd, join) = spawn(app()).await;
        let mut c = Conn::open(addr).await;

        // 静态引擎不能什么方法都答 200：否则 POST /index.html 会返回页面
        c.write_raw(b"POST /index.html HTTP/1.1\r\nHost: t\r\nContent-Length: 0\r\n\r\n")
            .await;
        let post = c.recv().await;
        assert_eq!(post.status, 405, "POST 静态资源应 405");
        assert!(
            post.header("allow")
                .is_some_and(|a| a.contains("GET") && a.contains("HEAD")),
            "405 应带 Allow，实际 {:?}",
            post.header("allow")
        );

        c.write_raw(b"PUT /some/route HTTP/1.1\r\nHost: t\r\nContent-Length: 0\r\n\r\n")
            .await;
        assert_eq!(c.recv().await.status, 405, "SPA 路径同样不接受写方法");

        // OPTIONS 只声明能力，不读盘
        c.write_raw(b"OPTIONS /index.html HTTP/1.1\r\nHost: t\r\n\r\n")
            .await;
        let opt = c.recv().await;
        assert_eq!(opt.status, 204);
        assert_eq!(opt.header("allow"), Some("GET, HEAD, OPTIONS"));

        // 星号形式只对 OPTIONS 有效
        c.write_raw(b"GET * HTTP/1.1\r\nHost: t\r\n\r\n").await;
        assert_eq!(c.recv().await.status, 400, "GET * 应 400");

        drop(c);
        sd.trigger();
        join.await.expect("join").expect("服务器退出无 IO 错误");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn path_traversal_is_blocked() {
        let (addr, sd, join) = spawn(app()).await;
        // 编码后的 ..%2f 也必须在解码后被拦住
        for probe in [
            "/../../Cargo.toml",
            "/%2e%2e/%2e%2e/Cargo.toml",
            "/.%2e/server.rs",
            // Windows 专属：反斜杠段会被 PathBuf::join 当成带根路径（UNC / 盘符），
            // 把第一次 fs 调用推出根外——探测/出网副作用先于任何包含性检查发生
            #[cfg(target_os = "windows")]
            "/%5C%5C127.0.0.1%5Cshare%5Cx",
            #[cfg(target_os = "windows")]
            "/%5CWindows",
        ] {
            // 每个探针独立连接：含点段的 URI 在内核层按语法非法拒绝
            //（400 + 读完即关闭，协议错误不复用连接），keep-alive 无法跨探针复用
            let mut c = Conn::open(addr).await;
            c.write_raw(format!("GET {probe} HTTP/1.1\r\nHost: t\r\n\r\n").as_bytes())
                .await;
            let r = c.recv().await;
            assert!(
                r.status == 400 || r.status == 403 || r.status == 404,
                "{probe} 不应被服务出去，实际 {}",
                r.status
            );
            assert!(
                !String::from_utf8_lossy(&r.body).contains("workspace"),
                "{probe} 泄漏了仓库文件内容"
            );
            drop(c);
        }
        sd.trigger();
        join.await.expect("join").expect("服务器退出无 IO 错误");
    }
}

// ---------------------------------------------------------------------------
// multipart 上传（feature multipart）
// ---------------------------------------------------------------------------

#[cfg(feature = "multipart")]
mod multipart_e2e {
    use super::*;
    use xorevia::Multipart;

    /// 把解析结果原样回显，用于断言"线缆上发的字节"与"提取器看到的字节"一致。
    async fn ingest(mp: Multipart) -> Response {
        let file = mp.file("blob");
        let head = file
            .map(|f| String::from_utf8_lossy(&f.data).into_owned())
            .unwrap_or_default();
        Response::text(format!(
            "n={} title={} name={} bytes={} head={}",
            mp.len(),
            mp.text("title").unwrap_or("-"),
            file.and_then(|f| f.file_name.as_deref()).unwrap_or("-"),
            head.len(),
            head,
        ))
    }

    fn post(content_type: &str, body: &[u8]) -> Vec<u8> {
        let head = format!(
            "POST /upload HTTP/1.1\r\nHost: t\r\nContent-Type: {content_type}\r\n\
             Content-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        let mut out = head.into_bytes();
        out.extend_from_slice(body);
        out
    }

    const BOUNDARY: &str = "XOREVIA-E2E";

    fn form_body() -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(
            b"--XOREVIA-E2E\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\n",
        );
        b.extend_from_slice("季度报告".as_bytes());
        b.extend_from_slice(b"\r\n--XOREVIA-E2E\r\nContent-Disposition: form-data; name=\"blob\"; filename=\"a,b.txt\"\r\nContent-Type: text/plain\r\n\r\n");
        // 分段内容里带 CRLF：这是边界判定最容易出错的地方
        b.extend_from_slice(b"line1\r\nline2");
        b.extend_from_slice(b"\r\n--XOREVIA-E2E--\r\n");
        b
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn multipart_fields_survive_the_wire() {
        let app = App::new().post("/upload", ingest);
        let (addr, sd, join) = spawn(app).await;

        let mut c = Conn::open(addr).await;
        c.write_raw(&post(
            &format!("multipart/form-data; boundary={BOUNDARY}"),
            &form_body(),
        ))
        .await;
        let r = c.recv().await;
        assert_eq!(r.status, 200, "报体：{}", r.text());
        assert_eq!(
            r.text(),
            "n=2 title=季度报告 name=a,b.txt bytes=12 head=line1\r\nline2",
            "字段数、文本值、文件名与原始字节都应完整还原"
        );
        drop(c);
        sd.trigger();
        join.await.expect("join").expect("服务器退出无 IO 错误");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn multipart_without_boundary_is_400() {
        let app = App::new().post("/upload", ingest);
        let (addr, sd, join) = spawn(app).await;

        let mut c = Conn::open(addr).await;
        c.write_raw(&post("multipart/form-data", &form_body()))
            .await;
        let r = c.recv().await;
        assert_eq!(r.status, 400, "缺 boundary 不得凭空猜测分隔符");
        assert!(
            r.text().contains("multipart"),
            "错误信息应说明原因：{}",
            r.text()
        );
        drop(c);
        sd.trigger();
        join.await.expect("join").expect("服务器退出无 IO 错误");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn multipart_over_body_limit_is_413_before_handler() {
        // 上限在连接层生效：提取器根本不会被调用
        let app = App::new()
            .configure(|c| c.max_body_bytes = 128)
            .post("/upload", ingest);
        let (addr, sd, join) = spawn(app).await;

        let mut c = Conn::open(addr).await;
        c.write_raw(&post(
            &format!("multipart/form-data; boundary={BOUNDARY}"),
            &form_body(),
        ))
        .await;
        let r = c.recv().await;
        assert_eq!(r.status, 413);
        drop(c);
        sd.trigger();
        join.await.expect("join").expect("服务器退出无 IO 错误");
    }
}

/// 服务标识必须在线缆上可见且自洽：`Server:` 头与 `/api/info` 的 `service` 同源。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn service_name_drives_server_header_and_info() {
    let app = App::new().service_name("svc-e2e").with_builtin_routes();
    let (addr, sd, join) = spawn(app).await;

    let mut c = Conn::open(addr).await;
    let h = c.get("/api/health").await;
    assert_eq!(h.status, 200);
    let server = h.header("server").unwrap_or("");
    assert!(
        server.starts_with("svc-e2e/"),
        "`Server` 头应跟随服务名，实际 {server:?}"
    );

    let info = c.get("/api/info").await;
    assert_eq!(info.status, 200);
    assert!(
        info.text().contains("\"service\":\"svc-e2e\""),
        "/api/info 应报告同一个服务名：{}",
        info.text()
    );

    drop(c);
    sd.trigger();
    join.await.expect("join").expect("服务器退出无 IO 错误");
}

// ---------------------------------------------------------------------------
// PROXY protocol（nginx `listen ... proxy_protocol`）
// ---------------------------------------------------------------------------

/// e2e 全部从回环连入，所以"可信来源"就是回环。
///
/// 不登记任何可信段就打开 `proxy_protocol` 会在**绑定阶段**报错（缺省即拒绝，
/// 见 `ServerConfig::validate`）——这正是第九轮 T-3 要的行为：配置说"入口会加
/// PROXY 头"却没说"谁算入口"，等于让任何人自称任意源 IP。
fn proxy_from_loopback(c: &mut ServerConfig) {
    c.proxy_protocol = true;
    c.add_proxy_protocol_trusted("127.0.0.1/32").expect("回环 v4");
    c.add_proxy_protocol_trusted("::1/128").expect("回环 v6");
}

/// 首个请求前声明真实对端：`$remote_addr` / `PeerInfo` 必须换成头里的地址。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn proxy_protocol_header_rewrites_the_peer_before_http() {
    let app = App::new().configure(proxy_from_loopback).get(
        "/ip",
        |req: RawRequest| async move {
            let addr = req
                .0
                .remote_addr()
                .map(|a| a.to_string())
                .unwrap_or_else(|| "none".into());
            Response::text(addr)
        },
    );
    let (addr, sd, _join) = spawn(app).await;

    let mut c = Conn::open(addr).await;
    c.write_raw(b"PROXY TCP4 203.0.113.9 10.0.0.1 5555 8080\r\n")
        .await;
    let r = c.get("/ip").await;
    assert_eq!(r.status, 200);
    assert_eq!(
        r.text(),
        "203.0.113.9:5555",
        "PROXY 头声明的源地址必须成为连接对端"
    );

    // 同一条连接上的后续请求仍用同一个对端（头只描述连接）
    let again = c.get("/ip").await;
    assert_eq!(again.text(), "203.0.113.9:5555");
    drop(c);
    sd.trigger();
}

/// 第九轮 T-1：PROXY 头给出的是**权威**来源，不能被 `X-Forwarded-For` 覆盖。
///
/// 修复前 `consume_proxy_protocol` 会顺手把 `trust_proxy` 置真，于是下游（ACL /
/// 限流 / 限连 / `ClientIp`）改去读可伪造的 XFF 最左值：客户端带一行
/// `X-Forwarded-For: 10.0.0.1` 就能让 `allow 10.0.0.0/8` 的白名单整段失效。
/// 同一条 socket 上换成 h2c 又走另一套判定——同一客户端换协议就能换身份。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn proxy_protocol_source_wins_over_spoofable_forwarded_for() {
    let app = App::new().configure(proxy_from_loopback).get(
        "/ip",
        |req: RawRequest| async move {
            let addr = req
                .0
                .client_ip()
                .map(|a| a.to_string())
                .unwrap_or_else(|| "none".into());
            Response::text(addr)
        },
    );
    let (addr, sd, _join) = spawn(app).await;

    let mut c = Conn::open(addr).await;
    c.write_raw(b"PROXY TCP4 203.0.113.9 10.0.0.1 5555 8080\r\n")
        .await;
    // 客户端自称内网地址：PROXY 头里的 203.0.113.9 才是权威值
    c.write_raw(b"GET /ip HTTP/1.1\r\nHost: t\r\nX-Forwarded-For: 10.0.0.1\r\n\r\n")
        .await;
    let r = c.recv().await;
    assert_eq!(r.status, 200);
    assert_eq!(
        r.text(),
        "203.0.113.9",
        "PROXY 头声明的权威来源不得被 X-Forwarded-For 覆盖"
    );
    drop(c);
    sd.trigger();
}

/// 开启后不带头的直连必须被拒：放过去就等于允许自称任意源 IP。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn proxy_protocol_required_rejects_a_direct_request() {
    let app = App::new()
        .configure(proxy_from_loopback)
        .get("/ip", || async { "ok" });
    let (addr, sd, _join) = spawn(app).await;

    let mut c = Conn::open(addr).await;
    let r = c.get("/ip").await;
    assert_eq!(r.status, 400, "没有 PROXY 头的直连必须 400");
    drop(c);

    // 伪造头同样被拒（TCP4 里塞 v6 地址）
    let mut c = Conn::open(addr).await;
    c.write_raw(b"PROXY TCP4 ::1 10.0.0.1 1 2\r\n").await;
    let r = c.get("/ip").await;
    assert_eq!(r.status, 400, "非法 PROXY 头必须 400");

    sd.trigger();
}

/// PROXY 头里的源地址是客户端"自称"的，绝不能把直连对端改成回环：
/// 否则任意远程客户端一行 `PROXY TCP4 127.0.0.1 ...` 就能让
/// `peer_ip().is_loopback()` 成立，架空 /api/panel/** 与 /api/mcp 的回环闸。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn proxy_protocol_loopback_claim_is_rejected() {
    let app = App::new()
        .configure(proxy_from_loopback)
        .get("/ip", || async { "ok" });
    let (addr, sd, _join) = spawn(app).await;

    // 旧实现会把这几种都当成合法头并改写 peer，随后 /ip 返回 200 与回环地址
    for claim in [
        "PROXY TCP4 127.0.0.1 10.0.0.1 5555 8080\r\n",
        "PROXY TCP4 127.0.0.2 10.0.0.1 5555 8080\r\n",
        "PROXY TCP6 ::1 2001:db8::1 5555 8080\r\n",
    ] {
        let mut c = Conn::open(addr).await;
        c.write_raw(claim.as_bytes()).await;
        let r = c.get("/ip").await;
        assert_eq!(r.status, 400, "回环声明必须被拒: {claim:?}");
        drop(c);
    }

    sd.trigger();
}

/// 第九轮 T-3：不在可信网段里的直连对端，其 `PROXY` 行**不被采信**。
///
/// PROXY 头本身没有任何完整性保护，能连上明文端口的任何人都会写。所以"信谁的"
/// 只能由 socket 对端决定（nginx `set_real_ip_from` 同职责）。不可信来源连头都不读：
/// 按普通连接处理（源 = socket 对端），冒充入口发一行 `PROXY TCP4 10.0.0.1 ...`
/// 只会得到一行非法请求行的 400。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn proxy_protocol_from_untrusted_peer_is_not_parsed() {
    let app = App::new()
        .configure(|c| {
            c.proxy_protocol = true;
            // 只信 10.0.0.0/8：e2e 从回环连入，正属于"不可信来源"
            c.add_proxy_protocol_trusted("10.0.0.0/8").expect("v4 网段");
        })
        .get("/ip", |req: RawRequest| async move {
            Response::text(
                req.0
                    .remote_addr()
                    .map(|a| a.to_string())
                    .unwrap_or_else(|| "none".into()),
            )
        });
    let (addr, sd, _join) = spawn(app).await;

    // 普通请求照常服务，来源是 socket 对端而不是任何头
    let mut c = Conn::open(addr).await;
    let r = c.get("/ip").await;
    assert_eq!(r.status, 200);
    assert!(
        r.text().starts_with("127.0.0.1"),
        "不可信对端必须按普通连接处理，实际来源: {}",
        r.text()
    );
    drop(c);

    // 冒充入口发 PROXY 头：不解析 → 非法请求行 → 400
    let mut c = Conn::open(addr).await;
    c.write_raw(b"PROXY TCP4 203.0.113.9 10.0.0.1 5555 8080\r\n")
        .await;
    let r = c.get("/ip").await;
    assert_eq!(r.status, 400, "不可信来源的 PROXY 头不得被采信");
    drop(c);

    sd.trigger();
}

/// 没开启时，`PROXY ...` 就是一行非法请求行 → 400（绝不静默当普通请求处理）。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn proxy_protocol_off_treats_the_line_as_a_bad_request_line() {
    let app = App::new().get("/ip", || async { "ok" });
    let (addr, sd, _join) = spawn(app).await;

    let mut c = Conn::open(addr).await;
    c.write_raw(b"PROXY TCP4 203.0.113.9 10.0.0.1 5555 8080\r\n")
        .await;
    let r = c.get("/ip").await;
    assert_eq!(r.status, 400);
    drop(c);
    sd.trigger();
}

/// v2 二进制头（带 TLV 填充）同样生效。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn proxy_protocol_v2_binary_header_is_accepted() {
    let app = App::new().configure(proxy_from_loopback).get(
        "/ip",
        |req: RawRequest| async move {
            Response::text(
                req.0
                    .remote_addr()
                    .map(|a| a.to_string())
                    .unwrap_or_else(|| "none".into()),
            )
        },
    );
    let (addr, sd, _join) = spawn(app).await;

    let mut head = b"\r\n\r\n\0\r\nQUIT\n".to_vec();
    head.push(0x21); // v2 + PROXY
    head.push(0x11); // TCP4
    head.extend_from_slice(&12u16.to_be_bytes());
    head.extend_from_slice(&[198, 51, 100, 7, 10, 0, 0, 1]);
    head.extend_from_slice(&60001u16.to_be_bytes());
    head.extend_from_slice(&443u16.to_be_bytes());

    let mut c = Conn::open(addr).await;
    c.write_raw(&head).await;
    let r = c.get("/ip").await;
    assert_eq!(r.status, 200);
    assert_eq!(r.text(), "198.51.100.7:60001");
    drop(c);
    sd.trigger();
}
