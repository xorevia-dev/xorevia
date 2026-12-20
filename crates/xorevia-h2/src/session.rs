//! HTTP/2 连接驱动：帧循环 + 请求/响应映射 + 流控调度。
//!
//! 结构分成两半，各自只拥一份状态，避免锁住整个连接：
//! - **读半**（`Reader`）拥有 `Streams`、HPACK 解码器、头部块重组器；
//!   负责校验、解头、把请求交给业务，并把"要写什么帧"投递给写半。
//! - **写半**（`Writer`）拥有 HPACK 编码器与 socket 写端；`DATA` 按连接/流
//!   窗口切片发送，窗口不足时挂起等待读半的 `WINDOW_UPDATE`。
//!   两个任务通过 mpsc 单向投递命令；只有"发送窗口"和"关闭标记"是共享的，
//!   因为读半必须能在写半阻塞时直接把窗口补上并唤醒它（否则大响应会把整条连接卡死）。
//!
//! 与 HTTP/1.1 语义对齐（nginx 同款做法）：
//! - 响应头复用 `xorevia-core` 的 `encoder::prepare`：`Date`、`Content-Length`、
//!   204/304 清空报体等规则与 HTTP/1.1 完全一致；
//! - 再按 RFC 9113 §8.2.2 去掉连接相关头（`connection`/`keep-alive`/
//!   `transfer-encoding`/`upgrade` 及 `Connection` 里点名的字段）；
//! - 请求侧把 `:authority` 映射成 `host`，`cookie` 多字段按 RFC 合并为 `"; "`；
//!   走 HTTP/1.1 的 `Request`/`Response` 模型，业务代码无需感知协议差异。
//!
//! 已知限制（后续里程碑处理）：
//! - 响应写半按命令顺序串行发送，没有按流轮转的公平调度；慢的大响应会推后其它流；
//! - 请求 trailers 会并入 `Request` 头部，响应 trailers 暂不支持（`Body` 无该模型）；
//! - 服务端推送（`PUSH_PROMISE`）未实现，对端发来按协议错误处理。

use std::collections::{BTreeSet, HashMap};
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{Mutex, Notify, mpsc};
use tokio::time::{Instant, timeout, timeout_at};

use xorevia_core::context::BoxFuture;
use xorevia_core::http::encoder::{self, EncodeCtx};
use xorevia_core::http::headers::{HeaderMap, HeaderName};
use xorevia_core::http::parser::is_token_byte;
use xorevia_core::http::{Body, FileBody, Method, Request, Response, StatusCode, Version};

use crate::conn::{HeaderBlockAssembler, headers_fragment};
use crate::frame::{
    self, FrameType, Head, MAX_FRAME_SIZE_DEFAULT, PREFACE, Settings, code, flag, goaway, ping,
    rst_stream, window_update,
};
// 我方 HPACK **编码器**允许使用的动态表上限（对端 `SETTINGS_HEADER_TABLE_SIZE`
// 是"你可以用到这么大"，不是"你必须用这么大"）。不夹上限时，对端报 `u32::MAX`
// 会让动态表永不淘汰、每个响应头都入表，单连接内存随请求数无界增长。
// 16 KiB 是 nginx / Envoy 量级的常规值，足够吃到压缩收益。
// 常量本体在 `hpack` 里，`xorevia_h2::client` 的 gRPC 上游共用同一个上限。
use crate::hpack::{Decoder, Encoder, Field, MAX_ENCODER_TABLE_SIZE};
use crate::streams::{Streams, Violation};

/// 业务处理入口。`xorevia-rt` 用一个薄适配器把 `Dispatcher` 接进来。
pub trait Service: Send + Sync + 'static {
    fn call(&self, req: Request) -> BoxFuture<'static, Response>;
}

/// HTTP/2 连接的配置。
#[derive(Clone, Debug)]
pub struct H2Config {
    /// 我方通告的 `MAX_CONCURRENT_STREAMS`（nginx 默认 128）。
    pub max_concurrent_streams: u32,
    /// 我方通告的 `SETTINGS_INITIAL_WINDOW_SIZE`。
    pub initial_window_size: u32,
    /// 我方通告的 `SETTINGS_MAX_FRAME_SIZE`（同时是接收帧长硬上限）。
    pub max_frame_size: u32,
    /// 解出的头部列表上限（超过只重置该流，对应 nginx `http2_max_field_size` 的取向）。
    pub max_header_list_size: usize,
    /// 单个头部块（未解码字节）的硬上限，超过只能关连接（半截块无法安全解码）。
    pub max_header_block_bytes: usize,
    /// 请求体上限。
    pub max_body_bytes: usize,
    /// 是否对响应头启用 Huffman 打包。
    pub huffman: bool,
    /// 连接空闲（等下一帧）与写阻塞的超时。
    pub idle_timeout: Duration,
    /// 每连接最多派发多少个请求；达到后发 `GOAWAY(NO_ERROR)`，与 h1 的
    /// `max_keepalive_requests` 同口径。0 = 不限（显式选择）。
    pub max_requests: usize,
    /// 可选的 `Server` 响应头。
    pub server_header: Option<String>,
}

impl Default for H2Config {
    fn default() -> H2Config {
        H2Config {
            max_concurrent_streams: 128,
            initial_window_size: 65_535,
            max_frame_size: MAX_FRAME_SIZE_DEFAULT,
            max_header_list_size: 32 * 1024,
            max_header_block_bytes: 64 * 1024,
            max_body_bytes: 8 * 1024 * 1024,
            huffman: true,
            idle_timeout: Duration::from_secs(65),
            max_requests: 1000,
            server_header: None,
        }
    }
}

impl H2Config {
    fn advertised(&self) -> Settings {
        Settings {
            header_table_size: Some(4096),
            enable_push: Some(false),
            max_concurrent_streams: Some(self.max_concurrent_streams),
            initial_window_size: Some(self.initial_window_size),
            max_frame_size: Some(self.max_frame_size),
            max_header_list_size: Some(self.max_header_list_size as u32),
        }
    }
}

/// 连接如何开始。
// 变体大小差异来自内嵌的 `Request`；这里保持按值持有以维持调用方 API，
// 不为此引入 `Box` 间接层。
#[allow(clippy::large_enum_variant)]
pub enum Start {
    /// TLS ALPN 协商到 `h2`，或 h2c prior knowledge：对端直接发连接前言。
    Preface,
    /// HTTP/1.1 `Upgrade: h2c`：流 1 的请求已由 HTTP/1.1 读完，仍需读前言。
    Upgraded {
        stream_id: u32,
        request: Request,
        settings: Option<Settings>,
    },
}

/// 服务一条 HTTP/2 连接。
pub async fn serve<S>(
    io: S,
    peer: SocketAddr,
    secure: bool,
    service: Arc<dyn Service>,
    cfg: Arc<H2Config>,
    start: Start,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (rd, wr) = tokio::io::split(io);
    let (tx, rx) = mpsc::channel::<Cmd>(64);
    let budget = Arc::new(Mutex::new(Budget::new()));
    let notify = Arc::new(Notify::new());

    let writer = tokio::spawn(writer_loop(
        wr,
        rx,
        cfg.clone(),
        budget.clone(),
        notify.clone(),
    ));

    let streams = Streams::new(cfg.max_concurrent_streams, cfg.initial_window_size, 65_535);
    // 并发闸门额度取自我方通告的 MAX_CONCURRENT_STREAMS：业务任务在途期间一直占一个
    // 许可，抢不到就回 REFUSED_STREAM，堵住瞬间 RST 泛滥把任务无上限堆积
    //（CVE-2023-44487 Rapid Reset 同构）。先在 cfg 被 move 进 Reader 之前读完字段。
    let slots = Arc::new(tokio::sync::Semaphore::new(
        cfg.max_concurrent_streams as usize,
    ));
    let mut reader = Reader {
        cfg,
        service,
        tx: tx.clone(),
        budget,
        notify,
        streams,
        decoder: Decoder::new(),
        assembler: HeaderBlockAssembler::new(),
        pending: HashMap::new(),
        peer,
        secure,
        peer_initial_window: 65_535,
        dispatch_slots: slots,
        body_inflight: 0,
        served: 0,
        goaway_sent: false,
        goaway_last_peer_id: None,
        request_deadline: None,
    };

    let result = reader.run(rd, start).await;
    // 读半结束即没有新的流量控制信息：写半可能阻塞在 WINDOW_UPDATE 或 socket 上，
    // 必须主动取消，不能等它自己超时后才释放连接任务。
    writer.abort();
    let _ = writer.await;
    result
}

// ---------------------------------------------------------------------------
// 共享发送窗口
// ---------------------------------------------------------------------------

/// `closed` 流记录集的容量上限：超过就淘汰较小的一半 ID（内存有界）
const CLOSED_CAP: usize = 8192;

#[derive(Debug)]
struct Budget {
    conn: i64,
    streams: HashMap<u32, i64>,
    closed: BTreeSet<u32>,
}

impl Budget {
    fn new() -> Budget {
        Budget {
            conn: 65_535,
            streams: HashMap::new(),
            closed: BTreeSet::new(),
        }
    }

    fn open(&mut self, id: u32, window: i64) {
        if !self.closed.contains(&id) {
            self.streams.insert(id, window);
        }
    }

    fn add_conn(&mut self, inc: i64) {
        self.conn = (self.conn + inc).min(crate::streams::MAX_WINDOW);
    }

    fn add_stream(&mut self, id: u32, inc: i64) {
        if let Some(w) = self.streams.get_mut(&id) {
            *w = (*w + inc).min(crate::streams::MAX_WINDOW);
        }
    }

    fn shift_initial(&mut self, delta: i64) {
        for w in self.streams.values_mut() {
            *w += delta;
        }
    }

    fn close(&mut self, id: u32) {
        self.closed.insert(id);
        self.streams.remove(&id);
        // closed 集合只进不出会让长命连接的内存随累计流数无界增长
        // （每流一条记录，开关 1 亿次流 = 数 GB）。流 ID 单调递增，
        // open()/allowance() 只会触碰未关闭的（更大）ID——淘汰较小的一半
        // 记录不会影响任何判定，只丢掉"已关闭很久的老流"这条信息
        if self.closed.len() > CLOSED_CAP {
            let cut = *self
                .closed
                .iter()
                .nth(self.closed.len() / 2)
                .expect("集合非空");
            self.closed.retain(|id| *id >= cut);
        }
    }

    fn close_all(&mut self) {
        for id in self.streams.keys().copied().collect::<Vec<_>>() {
            self.closed.insert(id);
        }
        self.streams.clear();
    }

    fn allowance(&self, id: u32) -> Option<i64> {
        if self.closed.contains(&id) {
            return None;
        }
        let s = self.streams.get(&id).copied().unwrap_or(0);
        Some(self.conn.min(s).max(0))
    }

    fn spend(&mut self, id: u32, n: usize) {
        let n = n as i64;
        self.conn -= n;
        if let Some(w) = self.streams.get_mut(&id) {
            *w -= n;
        }
    }
}

// ---------------------------------------------------------------------------
// 写半
// ---------------------------------------------------------------------------

// 同 `Start`：内嵌 `Response` 占大头，但这是写半唯一的命令通道，
// 加 `Box` 只会把分配挪到每次响应；保持按值传递。
#[allow(clippy::large_enum_variant)]
enum Cmd {
    Response {
        id: u32,
        head_only: bool,
        response: Response,
    },
    Rst {
        id: u32,
        code: u32,
    },
    SettingsAck,
    PingAck([u8; 8]),
    WindowUpdate {
        id: u32,
        inc: u32,
    },
    GoAway {
        last: u32,
        code: u32,
    },
    SetTableSize(usize),
    SetMaxFrame(u32),
}

async fn writer_loop<W>(
    mut wr: W,
    mut rx: mpsc::Receiver<Cmd>,
    cfg: Arc<H2Config>,
    budget: Arc<Mutex<Budget>>,
    notify: Arc<Notify>,
) where
    W: AsyncWrite + Unpin,
{
    let mut enc = Encoder::new().with_huffman(cfg.huffman);
    let mut peer_frame = MAX_FRAME_SIZE_DEFAULT;

    // 服务器自己的 SETTINGS 必须在读前言后尽快发出
    let mut buf = Vec::new();
    cfg.advertised().write(&mut buf, false);
    if matches!(
        timeout(cfg.idle_timeout, wr.write_all(&buf)).await,
        Err(_) | Ok(Err(_))
    ) {
        return;
    }

    while let Some(cmd) = rx.recv().await {
        // 每条命令（包括阻塞写与等待对端窗口）都有上限。socket 写和 flush
        // 都不能无限占住连接任务；超时后丢弃命令并关闭写半。
        let completed = timeout(cfg.idle_timeout, async {
            let ok = match cmd {
                Cmd::Response {
                    id,
                    head_only,
                    response,
                } => {
                    send_response(
                        &mut wr, &mut enc, &cfg, &budget, &notify, peer_frame, id, head_only,
                        response,
                    )
                    .await
                }
                Cmd::Rst { id, code } => {
                    let mut b = Vec::new();
                    rst_stream::write(&mut b, id, code);
                    {
                        let mut g = budget.lock().await;
                        g.close(id);
                    }
                    notify.notify_waiters();
                    wr.write_all(&b).await
                }
                Cmd::SettingsAck => {
                    let mut b = Vec::new();
                    Settings::default().write(&mut b, true);
                    wr.write_all(&b).await
                }
                Cmd::PingAck(opaque) => {
                    let mut b = Vec::new();
                    ping::write(&mut b, &opaque, true);
                    wr.write_all(&b).await
                }
                Cmd::WindowUpdate { id, inc } => {
                    let mut b = Vec::new();
                    if window_update::write(&mut b, id, inc).is_err() {
                        Ok(())
                    } else {
                        wr.write_all(&b).await
                    }
                }
                Cmd::GoAway { last, code } => {
                    let mut b = Vec::new();
                    goaway::write(
                        &mut b,
                        &goaway::GoAway {
                            last_stream_id: last,
                            error_code: code,
                            debug: Vec::new(),
                        },
                    );
                    {
                        let mut g = budget.lock().await;
                        g.close_all();
                    }
                    notify.notify_waiters();
                    wr.write_all(&b).await
                }
                Cmd::SetTableSize(size) => {
                    enc.set_max_size(size);
                    Ok(())
                }
                Cmd::SetMaxFrame(size) => {
                    peer_frame = size.clamp(MAX_FRAME_SIZE_DEFAULT, 0x00ff_ffff);
                    Ok(())
                }
            };
            if ok.is_ok() { wr.flush().await } else { ok }
        })
        .await;
        if matches!(completed, Err(_) | Ok(Err(_))) {
            break;
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn send_response<W>(
    wr: &mut W,
    enc: &mut Encoder,
    cfg: &H2Config,
    budget: &Arc<Mutex<Budget>>,
    notify: &Arc<Notify>,
    peer_frame: u32,
    id: u32,
    head_only: bool,
    response: Response,
) -> io::Result<()>
where
    W: AsyncWrite + Unpin,
{
    if budget.lock().await.closed.contains(&id) {
        return Ok(()); // 对端已 RST_STREAM，别再写
    }
    let mut resp = response;
    let ctx = EncodeCtx {
        req_version: Version::Http11,
        head_only,
        keep_alive: true,
    };
    // 复用 HTTP/1.1 的头部准备：Date / Content-Length / 空报体状态等语义完全一致
    let _prepared = encoder::prepare(&mut resp, &ctx);
    if let Some(server) = cfg.server_header.as_deref() {
        let name = HeaderName::from_raw(Bytes::from_static(b"server"));
        resp.headers_mut().insert(name, server.to_owned());
    }

    let status = resp.status();
    let mut fields = vec![Field::new(
        b":status".to_vec(),
        status.as_u16().to_string().into_bytes(),
    )];
    let mut connection_tokens: Vec<Vec<u8>> = Vec::new();
    if let Some(v) = resp.headers().get("connection") {
        for token in v.split(|b| *b == b',') {
            let t = token.trim_ascii().to_ascii_lowercase();
            if !t.is_empty() {
                connection_tokens.push(t);
            }
        }
    }
    for (name, value) in resp.headers().iter() {
        let lower = name.as_bytes().to_ascii_lowercase();
        if is_hop_by_hop(&lower) || connection_tokens.iter().any(|t| t == &lower) {
            continue;
        }
        fields.push(Field::new(lower, value.to_vec()));
    }

    let body = std::mem::take(resp.body_mut());
    // gRPC 的 `grpc-status`/`grpc-message` 等响应 trailer：写完整报体后作为末尾 HEADERS。
    let mut trailers = resp.take_trailers();
    let no_body = head_only || status.body_must_be_empty();
    if no_body {
        // HEAD/204/304 不允许带报体，也就没有合法的 trailers 位置
        trailers.clear();
    }
    let has_trailers = !trailers.is_empty();
    let empty_body = matches!(body, Body::Empty) || body.content_length() == Some(0);
    let end_on_head = no_body || (empty_body && !has_trailers);

    write_headers(wr, enc, id, &fields, end_on_head, peer_frame).await?;
    if end_on_head {
        budget.lock().await.close(id);
        return Ok(());
    }

    let ended = match body {
        Body::Fixed(bytes) => send_bytes(wr, budget, notify, peer_frame, id, bytes).await?,
        Body::File(file) => send_file(wr, budget, notify, peer_frame, id, file).await?,
        Body::Stream { mut rx } => {
            while let Some(chunk) = rx.recv().await {
                let chunk = chunk.map_err(|_| io::Error::other("上游报体流中断"))?;
                if !send_bytes(wr, budget, notify, peer_frame, id, chunk).await? {
                    return Ok(());
                }
            }
            true
        }
        Body::Empty => true,
    };
    if ended {
        let mut tf = Vec::new();
        for (name, value) in trailers {
            let lower = name.as_bytes().to_ascii_lowercase();
        if lower.first() == Some(&b':')
            || is_hop_by_hop(&lower)
            || &lower[..] == b"content-length"
            || connection_tokens.iter().any(|t| t == &lower)
        {
                continue;
            }
            tf.push(Field::new(lower, value.to_vec()));
        }
        if tf.is_empty() {
            write_data_frame(wr, id, true, &[]).await?;
        } else {
            write_headers(wr, enc, id, &tf, true, peer_frame).await?;
        }
        budget.lock().await.close(id);
    }
    Ok(())
}

fn is_hop_by_hop(name: &[u8]) -> bool {
    matches!(
        name,
        b"connection"
            | b"keep-alive"
            | b"proxy-connection"
            | b"transfer-encoding"
            | b"upgrade"
            | b"te"
    )
}

/// 把 HPACK 块切成 `HEADERS` + `CONTINUATION`（受对端 `MAX_FRAME_SIZE` 约束）。
async fn write_headers<W: AsyncWrite + Unpin>(
    wr: &mut W,
    enc: &mut Encoder,
    id: u32,
    fields: &[Field],
    end_stream: bool,
    peer_frame: u32,
) -> io::Result<()> {
    let block = enc.encode(fields, true);
    let block = block.as_bytes();
    let max = peer_frame as usize;
    let mut buf = Vec::new();
    if block.len() <= max {
        let flags = flag::END_HEADERS | if end_stream { flag::END_STREAM } else { 0 };
        frame::write_frame(&mut buf, FrameType::Headers, flags, id, block);
        return wr.write_all(&buf).await;
    }
    let first_flags = if end_stream { flag::END_STREAM } else { 0 };
    frame::write_frame(&mut buf, FrameType::Headers, first_flags, id, &block[..max]);
    wr.write_all(&buf).await?;
    let mut rest = &block[max..];
    while !rest.is_empty() {
        let n = rest.len().min(max);
        let (part, tail) = rest.split_at(n);
        let mut b = Vec::new();
        let flags = if tail.is_empty() {
            flag::END_HEADERS
        } else {
            0
        };
        frame::write_frame(&mut b, FrameType::Continuation, flags, id, part);
        wr.write_all(&b).await?;
        rest = tail;
    }
    Ok(())
}

/// 发送一段报体；返回 `false` 表示流已被对端重置（应停止发送）。
async fn send_bytes<W: AsyncWrite + Unpin>(
    wr: &mut W,
    budget: &Arc<Mutex<Budget>>,
    notify: &Arc<Notify>,
    peer_frame: u32,
    id: u32,
    mut data: Bytes,
) -> io::Result<bool> {
    while !data.is_empty() {
        let Some(allow) = wait_allowance(budget, notify, id).await? else {
            return Ok(false);
        };
        let n = (allow as usize).min(peer_frame as usize).min(data.len());
        if n == 0 {
            continue;
        }
        write_data_frame(wr, id, false, &data[..n]).await?;
        budget.lock().await.spend(id, n);
        data = data.slice(n..);
    }
    Ok(true)
}

async fn send_file<W: AsyncWrite + Unpin>(
    wr: &mut W,
    budget: &Arc<Mutex<Budget>>,
    notify: &Arc<Notify>,
    peer_frame: u32,
    id: u32,
    file: Arc<FileBody>,
) -> io::Result<bool> {
    use tokio::io::AsyncSeekExt;
    // `FileBody::prefix`：FLV/MP4 伪流式的合成头，必须先于文件字节发送
    //（与 HTTP/1 编码器同一口径；空前缀是零成本分支）。
    if !file.prefix.is_empty()
        && !send_bytes(wr, budget, notify, peer_frame, id, file.prefix.clone()).await?
    {
        return Ok(false);
    }
    // 与 H1/H3 共用已验证句柄入口，避免按路径重开跟随替换后的链接。
    let mut f = file.open_for_send().await?;
    if file.start > 0 {
        f.seek(io::SeekFrom::Start(file.start)).await?;
    }
    let mut remaining = file.len;
    let mut chunk = vec![0u8; 64 * 1024];
    while remaining > 0 {
        let want = (chunk.len() as u64).min(remaining) as usize;
        let n = f.read(&mut chunk[..want]).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "HTTP/2 文件响应在声明长度之前结束",
            ));
        }
        if !send_bytes(
            wr,
            budget,
            notify,
            peer_frame,
            id,
            Bytes::from(chunk[..n].to_vec()),
        )
        .await?
        {
            return Ok(false);
        }
        remaining -= n as u64;
    }
    Ok(true)
}

async fn wait_allowance(
    budget: &Arc<Mutex<Budget>>,
    notify: &Arc<Notify>,
    id: u32,
) -> io::Result<Option<i64>> {
    loop {
        let notified = notify.notified();
        {
            let g = budget.lock().await;
            match g.allowance(id) {
                None => return Ok(None),
                Some(a) if a > 0 => return Ok(Some(a)),
                Some(_) => {}
            }
        }
        // 对端迟迟不发 WINDOW_UPDATE 时不能把任务永远挂住
        if timeout(Duration::from_secs(65), notified).await.is_err() {
            return Err(io::Error::other("等待 WINDOW_UPDATE 超时"));
        }
    }
}

async fn write_data_frame<W: AsyncWrite + Unpin>(
    wr: &mut W,
    id: u32,
    end_stream: bool,
    body: &[u8],
) -> io::Result<()> {
    let mut buf = Vec::new();
    frame::write_data(&mut buf, id, end_stream, body).map_err(io::Error::other)?;
    wr.write_all(&buf).await
}

// ---------------------------------------------------------------------------
// 读半
// ---------------------------------------------------------------------------

struct PendingReq {
    req: Request,
    method: Method,
    body: Vec<u8>,
    too_large: bool,
    declared_body: Option<usize>,
}

struct Reader {
    cfg: Arc<H2Config>,
    service: Arc<dyn Service>,
    tx: mpsc::Sender<Cmd>,
    budget: Arc<Mutex<Budget>>,
    notify: Arc<Notify>,
    streams: Streams,
    decoder: Decoder,
    assembler: HeaderBlockAssembler,
    pending: HashMap<u32, PendingReq>,
    peer: SocketAddr,
    secure: bool,
    peer_initial_window: u32,
    /// 连接级并发闸门：业务任务在途期间占一个许可，防止 Rapid Reset 把任务无限堆积。
    dispatch_slots: Arc<tokio::sync::Semaphore>,
    /// 连接级报体总账：所有在途流已缓存的请求体字节数之和（不是每流各算一份）。
    body_inflight: usize,
    /// 本连接已经派发的请求数：与 h1 的 `max_keepalive_requests` 同口径。
    served: u64,
    /// 已发出 `GOAWAY(NO_ERROR)`：`last_stream_id` 及更早的已接收流照常完成，
    /// 更晚的新流一律 `REFUSED_STREAM`。
    goaway_sent: bool,
    /// GOAWAY 帧里承诺处理的最高对端流编号；不能用当前 `last_peer_id` 代替，
    /// 因为发完 GOAWAY 后收到的新流也会推进后者。
    goaway_last_peer_id: Option<u32>,
    /// 从收到首字节开始累计的首个请求（含前言/帧头/载荷）截止时间。
    /// 每次完整读取一小段都不能重置它；所有待处理请求结束后才重新计窗。
    request_deadline: Option<Instant>,
}

impl Reader {
    async fn run<R: AsyncRead + Unpin>(&mut self, mut rd: R, start: Start) -> io::Result<()> {
        let mut active_request_window = true;
        let mut saw_headers = false;
        let mut pre = [0u8; 24];
        self.request_deadline = Some(Instant::now() + self.cfg.idle_timeout);
        let deadline = self.request_deadline.expect("刚设置");
        let preface = timeout_at(deadline, read_exact_opt(&mut rd, &mut pre)).await;
        match preface {
            Err(_) => return Ok(()),
            Ok(Err(e)) => return Err(e),
            Ok(Ok(false)) => return Ok(()),
            Ok(Ok(true)) if pre != *PREFACE => return Ok(()),
            Ok(Ok(true)) => {}
        }

        if let Start::Upgraded {
            stream_id,
            request,
            settings,
        } = start
        {
            if let Some(s) = settings
                && let Err(v) = self.apply_peer_settings(&s).await
            {
                self.fatal(v).await;
                return Ok(());
            }
            // HTTP/1.1 侧只放行无报体的升级请求；请求头已完整，直接视为 END_STREAM
            if let Err(v) = self.streams.open_upgraded(stream_id, true) {
                self.fatal(v).await;
                return Ok(());
            }
            let window = self.peer_initial_window as i64;
            self.budget.lock().await.open(stream_id, window);
            self.pending.insert(
                stream_id,
                PendingReq {
                    method: request.method().clone(),
                    req: request,
                    body: Vec::new(),
                    too_large: false,
                    declared_body: None,
                },
            );
            self.dispatch(stream_id).await;
            saw_headers = true;
        }

        loop {
            // 写半因超时/写失败退出后 rx 被 drop：读半若继续跑，就会在没人能
            // 回写字节的连接上无限派发业务任务（每 dispatch 还重置读窗口）。
            // 这里是唯一的收口点——所有读取路径都经过本循环。
            if self.tx.is_closed() {
                return Ok(());
            }
            if !self.pending.is_empty() {
                active_request_window = true;
                if self.request_deadline.is_none() {
                    self.request_deadline = Some(Instant::now() + self.cfg.idle_timeout);
                }
            } else if active_request_window && saw_headers {
                // 前言、SETTINGS 与首个请求共享一个窗口；只有请求真的结束才重开。
                self.request_deadline = None;
                active_request_window = false;
            }
            let read = if let Some(deadline) = self.request_deadline {
                timeout_at(deadline, read_frame(&mut rd, self.cfg.max_frame_size)).await
            } else {
                timeout(
                    self.cfg.idle_timeout,
                    read_frame(&mut rd, self.cfg.max_frame_size),
                )
                .await
            };
            let frame = read;
            let (head, body) = match frame {
                Err(_) => return Ok(()), // 空闲超时：安静关闭
                Ok(Ok(Some(f))) => f,
                Ok(Ok(None)) => return Ok(()), // 对端关闭
                Ok(Err(ReadError::FrameTooLarge)) => {
                    self.fatal(Violation::Connection(code::FRAME_SIZE_ERROR))
                        .await;
                    return Ok(());
                }
                Ok(Err(ReadError::Io(e))) => return Err(e),
            };

            if head.kind == Some(FrameType::Headers) {
                saw_headers = true;
            }
            if let Err(v) = self.handle(head, body).await {
                self.fatal(v).await;
                return Ok(());
            }
        }
    }

    async fn fatal(&mut self, v: Violation) {
        let (last, _code) = (self.streams.last_peer_id(), 0);
        match v {
            Violation::Connection(code) => {
                let _ = self.tx.send(Cmd::GoAway { last, code }).await;
            }
            Violation::Stream(id, code) => {
                // 流级错误也要把账本收掉，否则后续帧会被误判
                let _ = self.streams.recv_rst(id);
                if let Some(p) = self.pending.remove(&id) {
                    // 流被整条丢弃，还回它占的连接级报体额度
                    self.body_inflight = self.body_inflight.saturating_sub(p.body.len());
                }
                self.budget.lock().await.close(id);
                let _ = self.tx.send(Cmd::Rst { id, code }).await;
            }
        }
    }

    async fn handle(&mut self, head: Head, body: Vec<u8>) -> Result<(), Violation> {
        if self.assembler.is_pending() && head.kind != Some(FrameType::Continuation) {
            return Err(Violation::Connection(code::PROTOCOL_ERROR));
        }

        match head.kind {
            None => Ok(()), // 未知帧：忽略
            Some(FrameType::Settings) => self.on_settings(head, &body).await,
            Some(FrameType::Ping) => {
                require_stream0(&head)?;
                let opaque = ping::parse(&body)
                    .map_err(|_| Violation::Connection(code::FRAME_SIZE_ERROR))?;
                if head.flags & flag::ACK == 0 {
                    let _ = self.tx.send(Cmd::PingAck(opaque)).await;
                }
                Ok(())
            }
            Some(FrameType::WindowUpdate) => {
                let inc = window_update::parse(&body)
                    .map_err(|_| Violation::Connection(code::PROTOCOL_ERROR))?;
                self.streams.recv_window_update(head.stream_id, inc)?;
                let mut g = self.budget.lock().await;
                if head.stream_id == 0 {
                    g.add_conn(inc as i64);
                } else {
                    g.add_stream(head.stream_id, inc as i64);
                }
                self.notify.notify_waiters();
                Ok(())
            }
            Some(FrameType::RstStream) => {
                let code = rst_stream::parse(&body)
                    .map_err(|_| Violation::Connection(code::FRAME_SIZE_ERROR))?;
                // recv_rst 对已关闭流是幂等的，但 RFC 9113 §5.1 要求忽略这种
                // RST。旧实现无条件回一个 RST_STREAM：对端只需反复 reset 同一
                // 条已关闭的流就能 1:1 放大我们的帧与 CPU（不需开新流）。
                let was_live = self.streams.get(head.stream_id).is_some();
                self.streams.recv_rst(head.stream_id)?;
                if let Some(p) = self.pending.remove(&head.stream_id) {
                    self.body_inflight = self.body_inflight.saturating_sub(p.body.len());
                }
                self.budget.lock().await.close(head.stream_id);
                self.notify.notify_waiters();
                if was_live {
                    let _ = self
                        .tx
                        .send(Cmd::Rst {
                            id: head.stream_id,
                            code,
                        })
                        .await;
                }
                Ok(())
            }
            Some(FrameType::GoAway) => {
                require_stream0(&head)?;
                let g = goaway::parse(&body)
                    .map_err(|_| Violation::Connection(code::FRAME_SIZE_ERROR))?;
                self.streams.on_peer_goaway(g.last_stream_id, g.error_code);
                self.streams.drop_streams_above(g.last_stream_id);
                for id in self.pending.keys().copied().collect::<Vec<_>>() {
                    if id > g.last_stream_id {
                        if let Some(p) = self.pending.remove(&id) {
                            self.body_inflight = self.body_inflight.saturating_sub(p.body.len());
                        }
                        self.budget.lock().await.close(id);
                    }
                }
                self.notify.notify_waiters();
                Ok(())
            }
            Some(FrameType::Priority) => {
                if head.stream_id == 0 || body.len() != 5 {
                    return Err(Violation::Connection(code::PROTOCOL_ERROR));
                }
                // nginx 同样不实现优先级调度：只校验格式，丢弃
                Ok(())
            }
            Some(FrameType::PushPromise) => {
                // 客户端不得发送 PUSH_PROMISE
                Err(Violation::Connection(code::PROTOCOL_ERROR))
            }
            Some(FrameType::Headers) => self.on_headers(head, &body).await,
            Some(FrameType::Continuation) => self.on_continuation(head, &body).await,
            Some(FrameType::Data) => self.on_data(head, &body).await,
        }
    }

    async fn on_settings(&mut self, head: Head, body: &[u8]) -> Result<(), Violation> {
        require_stream0(&head)?;
        if head.flags & flag::ACK != 0 {
            Settings::parse(body, true)
                .map_err(|_| Violation::Connection(code::FRAME_SIZE_ERROR))?;
            return Ok(());
        }
        let s = Settings::parse(body, false)
            .map_err(|_| Violation::Connection(code::PROTOCOL_ERROR))?;
        self.apply_peer_settings(&s).await?;
        let _ = self.tx.send(Cmd::SettingsAck).await;
        Ok(())
    }

    async fn apply_peer_settings(&mut self, s: &Settings) -> Result<(), Violation> {
        if let Some(w) = s.initial_window_size {
            let delta = w as i64 - self.peer_initial_window as i64;
            self.streams.apply_initial_send_window(w)?;
            self.budget.lock().await.shift_initial(delta);
            self.peer_initial_window = w;
            self.notify.notify_waiters();
        }
        if let Some(size) = s.header_table_size {
            // 夹到本地上限：对端只能缩小、不能放大我方的动态表（见常量注释）。
            let capped = (size as usize).min(MAX_ENCODER_TABLE_SIZE);
            let _ = self.tx.send(Cmd::SetTableSize(capped)).await;
        }
        if let Some(size) = s.max_frame_size {
            let _ = self.tx.send(Cmd::SetMaxFrame(size)).await;
        }
        Ok(())
    }

    async fn on_headers(&mut self, head: Head, body: &[u8]) -> Result<(), Violation> {
        if head.stream_id == 0 {
            return Err(Violation::Connection(code::PROTOCOL_ERROR));
        }
        let fragment = headers_fragment(head.flags, body)
            .map_err(|_| Violation::Connection(code::PROTOCOL_ERROR))?;
        let end_headers = head.flags & flag::END_HEADERS != 0;
        let done = self
            .assembler
            .start(
                head.stream_id,
                head.flags & flag::END_STREAM != 0,
                fragment,
                end_headers,
                self.cfg.max_header_block_bytes,
            )
            .map_err(|e| e.violation())?;
        if let Some(done) = done {
            self.complete_headers(done.stream_id, done.end_stream, &done.bytes)
                .await?;
        }
        Ok(())
    }

    async fn on_continuation(&mut self, head: Head, body: &[u8]) -> Result<(), Violation> {
        let done = self
            .assembler
            .continuation(
                head.stream_id,
                body,
                head.flags & flag::END_HEADERS != 0,
                self.cfg.max_header_block_bytes,
            )
            .map_err(|e| e.violation())?;
        if let Some(done) = done {
            self.complete_headers(done.stream_id, done.end_stream, &done.bytes)
                .await?;
        }
        Ok(())
    }

    async fn complete_headers(
        &mut self,
        id: u32,
        end_stream: bool,
        block: &[u8],
    ) -> Result<(), Violation> {
        // 无论流是否合法都要先解完 HPACK，否则动态表会和客户端失步。
        // 但"解完"必须带预算：一条 1 字节的索引表示就能从动态表取回一个几 KB 的
        // 字段（`0xBE` = 索引 62），64 KiB 的块可以展开成数百 MiB（第八轮 E-1）。
        // 超预算就在解到一半时中止，并按**连接级** COMPRESSION_ERROR 关连接：
        // 中止后动态表已与对端失步，这条连接不能再复用。这与下面 build_request
        // 失败只需 RST 该流的处理不是一回事。
        let fields = self
            .decoder
            .decode_bytes_capped(block, self.cfg.max_header_list_size)
            .map_err(|_| Violation::Connection(code::COMPRESSION_ERROR))?;

        // 已达每连接请求上限：HPACK 已解完（动态表必须保持同步），但不再
        // 派发新流；在途流（pending 中的 trailers）照常走完。
        if self.goaway_sent && !self.pending.contains_key(&id) {
            let _ = self.streams.recv_rst(id);
            let _ = self
                .tx
                .send(Cmd::Rst {
                    id,
                    code: code::REFUSED_STREAM,
                })
                .await;
            return Ok(());
        }

        if self.pending.contains_key(&id) {
            // trailers：并入请求头（业务模型没有独立 trailer 容器）。
            // 必须与首部同口径做 token 名 + 控制字符值校验：这条分支不经过
            // build_request，HPACK 字面量又允许任意字节，若把含 CRLF 的字段名
            // 原样 append，代理 encode_request_head 只过滤头值、头名逐字节写出，
            // 上游 HTTP/1.1 就会解析出 injection 的第二个请求——跨协议请求走私。
            // 与 h3 的 apply_trailers 完全一致（RFC 9113 §8.2.1）。
            //
            // 但校验之前必须先过**流状态机**（第八轮 E-2）：`recv_headers` 会拒掉
            // "trailers 没带 END_STREAM"（RFC 9113 §8.1），并在 `end_stream` 时把
            // 状态推到 `HalfClosedRemote`。跳过它的后果是 `dispatch` 里的
            // `send_end` 只把 `Open` 推到 `HalfClosedLocal`，流永远出不了 `live`：
            // 并发额度逐条泄漏，128 条之后整条连接对所有新流回 `REFUSED_STREAM`。
            self.streams.recv_headers(id, end_stream)?;
            let mut connection_tokens: Vec<Vec<u8>> = Vec::new();
            for f in &fields {
                if f.name.eq_ignore_ascii_case(b"connection") {
                    for token in f.value.split(|b| *b == b',') {
                        let token = token.trim_ascii().to_ascii_lowercase();
                        if !token.is_empty() {
                            connection_tokens.push(token);
                        }
                    }
                }
            }
            let Some(p) = self.pending.get_mut(&id) else {
                return Ok(());
            };
            for f in fields {
                if f.name.first() == Some(&b':') {
                    // trailers 里出现伪头是消息结构错误（首部已收过伪头）
                    return Err(Violation::Stream(id, code::PROTOCOL_ERROR));
                }
                let name = f
                    .name
                    .iter()
                    .copied()
                    .map(|b| b.to_ascii_lowercase())
                    .collect::<Vec<u8>>();
                if name.is_empty() || name.iter().any(|b| !is_token_byte(*b)) {
                    return Err(Violation::Stream(id, code::PROTOCOL_ERROR));
                }
                if f.value
                    .iter()
                    .any(|b| (*b < 0x20 && *b != b'\t') || *b == 0x7f)
                {
                    return Err(Violation::Stream(id, code::PROTOCOL_ERROR));
                }
                if matches!(
                    &name[..],
                    b"connection"
                        | b"keep-alive"
                        | b"proxy-connection"
                        | b"transfer-encoding"
                        | b"upgrade"
                        | b"te"
                        | b"content-length"
                        | b"host"
                ) || connection_tokens.iter().any(|t| t == &name)
                {
                    return Err(Violation::Stream(id, code::PROTOCOL_ERROR));
                }
                // trailer 字段的**累计**增长已由上面那行 `recv_headers` 关掉：
                // 不带 END_STREAM 的 trailers 一律被拒，所以每条流最多接受一块
                // trailers，而单块已由解码器的 `max_header_list_size` 封顶。
                // 这里不再叠加"首部 + trailers"的累计预算 —— 按 RFC 9113 §6.5.2
                // 该设置是**每个字段段**的上限，跨段累加会比规范更严，
                // 可能误伤带大 trailers 的合法 gRPC 客户端。
                p.req
                    .headers_mut()
                    .append(HeaderName::from_raw(Bytes::from(name)), f.value);
            }
            if end_stream {
                self.dispatch(id).await;
            }
            return Ok(());
        }

        let end = end_stream;
        self.streams.recv_headers(id, end)?;
        let req = match build_request(fields, self.peer, self.secure) {
            Ok(r) => r,
            Err(()) => {
                // 请求语法不合法：重置该流；HPACK 已同步，连接可继续
                let _ = self.streams.recv_rst(id);
                return Err(Violation::Stream(id, code::PROTOCOL_ERROR));
            }
        };
        let method = req.method().clone();
        let declared_body = parse_content_length(req.headers())
            .map_err(|()| Violation::Stream(id, code::PROTOCOL_ERROR))?;
        if declared_body.is_some_and(|n| n > self.cfg.max_body_bytes) {
            let _ = self.streams.recv_rst(id);
            return Err(Violation::Stream(id, code::ENHANCE_YOUR_CALM));
        }
        let window = self.peer_initial_window as i64;
        self.budget.lock().await.open(id, window);
        if end && declared_body.is_some_and(|n| n != 0) {
            let _ = self.streams.recv_rst(id);
            return Err(Violation::Stream(id, code::PROTOCOL_ERROR));
        }
        self.pending.insert(
            id,
            PendingReq {
                req,
                method,
                body: Vec::new(),
                too_large: false,
                declared_body,
            },
        );
        if end {
            self.dispatch(id).await;
        }
        Ok(())
    }

    async fn on_data(&mut self, head: Head, body: &[u8]) -> Result<(), Violation> {
        if head.stream_id == 0 {
            return Err(Violation::Connection(code::PROTOCOL_ERROR));
        }
        let end_stream = head.flags & flag::END_STREAM != 0;
        // 流控按整帧负载计数（含填充），必须用 head.len
        self.streams
            .recv_data(head.stream_id, head.len as u32, end_stream)?;
        let payload = frame::data_payload(head.flags, body)
            .map_err(|_| Violation::Connection(code::PROTOCOL_ERROR))?;

        // 先检查消息长度与聚合预算，再补任何窗口。超限时若先 UPDATE，对端会
        // 继续上传并消耗解密/复制成本；RST 之前不得再为这条流争取信用。
        if let Some(p) = self.pending.get(&head.stream_id) {
            let total = p.body.len().checked_add(payload.len());
            let declared_exceeded = p
                .declared_body
                .is_some_and(|n| total.is_none_or(|got| got > n));
            if declared_exceeded {
                return Err(Violation::Stream(head.stream_id, code::PROTOCOL_ERROR));
            }
            if p.too_large
                || total.is_none_or(|got| got > self.cfg.max_body_bytes)
                || self
                    .body_inflight
                    .checked_add(payload.len())
                    .is_none_or(|got| got > self.cfg.max_body_bytes)
            {
                return Err(Violation::Stream(head.stream_id, code::ENHANCE_YOUR_CALM));
            }
        }

        let (conn_inc, stream_inc) = self.streams.replenish_recv(head.stream_id);
        if conn_inc > 0 {
            let _ = self
                .tx
                .send(Cmd::WindowUpdate {
                    id: 0,
                    inc: conn_inc,
                })
                .await;
        }
        if let Some(inc) = stream_inc
            && inc > 0
        {
            let _ = self
                .tx
                .send(Cmd::WindowUpdate {
                    id: head.stream_id,
                    inc,
                })
                .await;
        }

        if let Some(p) = self.pending.get_mut(&head.stream_id)
            && !p.too_large
        {
            p.body.extend_from_slice(payload);
            self.body_inflight += payload.len();
        }
        if end_stream {
            if let Some(p) = self.pending.get(&head.stream_id)
                && p.declared_body.is_some_and(|n| p.body.len() != n)
            {
                return Err(Violation::Stream(head.stream_id, code::PROTOCOL_ERROR));
            }
            self.dispatch(head.stream_id).await;
        }
        Ok(())
    }

    async fn dispatch(&mut self, id: u32) {
        let Some(mut p) = self.pending.remove(&id) else {
            return;
        };
        // 流已交给业务或被拒绝，先还回它在连接级报体总账里占的额度。
        // 必须放在闸门判定之前：被 REFUSED_STREAM 拒绝的流同样要还账，否则
        // Rapid Reset 反复开关流会把总账吃满，后续合法请求全被误判超限。
        self.body_inflight = self.body_inflight.saturating_sub(p.body.len());
        self.streams.send_end(id);

        // 每连接请求数封顶：与 h1 的 max_keepalive_requests 同一口径。
        // 第 cap 个请求照常完成，同时发 GOAWAY(NO_ERROR) 通知对端另开连接；
        // 之后的流直接 REFUSED_STREAM，在途流不受影响。max_requests = 0 表示不限。
        if self.cfg.max_requests > 0 {
            self.served += 1;
            if self.served == self.cfg.max_requests as u64 && !self.goaway_sent {
                self.goaway_sent = true;
                let last = self.streams.last_peer_id();
                self.goaway_last_peer_id = Some(last);
                let _ = self
                    .tx
                    .send(Cmd::GoAway {
                        last,
                        code: code::NO_ERROR,
                    })
                    .await;
            } else if self.goaway_sent && self.goaway_last_peer_id.is_none_or(|last| id > last) {
                let _ = self.streams.recv_rst(id);
                let _ = self
                    .tx
                    .send(Cmd::Rst {
                        id,
                        code: code::REFUSED_STREAM,
                    })
                    .await;
                return;
            }
        }

        // 并发闸门：在真正 spawn 业务任务之前抢占许可，抢不到就回 REFUSED_STREAM，
        // 不建业务任务——避免 CVE-2023-44487 同构的瞬间 RST 泛滥把任务无上限堆积。
        let Ok(permit) = self.dispatch_slots.clone().try_acquire_owned() else {
            let _ = self
                .tx
                .send(Cmd::Rst {
                    id,
                    code: code::REFUSED_STREAM,
                })
                .await;
            return;
        };

        if p.too_large {
            drop(permit); // 该分支不 spawn，立刻归还许可
            let resp = xorevia_core::http::Response::builder()
                .status(StatusCode::PAYLOAD_TOO_LARGE)
                .finish();
            let _ = self
                .tx
                .send(Cmd::Response {
                    id,
                    head_only: p.method == Method::Head,
                    response: resp,
                })
                .await;
            return;
        }

        if !p.body.is_empty() {
            p.req
                .set_body(Body::Fixed(Bytes::from(std::mem::take(&mut p.body))));
        }
        let head_only = p.method == Method::Head;
        let service = self.service.clone();
        let tx = self.tx.clone();
        tokio::spawn(async move {
            let resp = service.call(p.req).await;
            // 许可代表"业务任务在途"，不是"响应已排队"：写完响应前就归还，
            // 否则 writer 背压/文件读取阻塞时会把 128 个槽位全钉住，后续流
            // 一律 REFUSED_STREAM（第三轮审计 H-3）。有界 channel 自身已提供背压。
            drop(permit);
            let _ = tx
                .send(Cmd::Response {
                    id,
                    head_only,
                    response: resp,
                })
                .await;
        });
    }
}

fn require_stream0(head: &Head) -> Result<(), Violation> {
    if head.stream_id == 0 {
        Ok(())
    } else {
        Err(Violation::Connection(code::PROTOCOL_ERROR))
    }
}

fn parse_content_length_value(value: &[u8]) -> Result<usize, ()> {
    let text = std::str::from_utf8(value).map_err(|_| ())?;
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return Err(());
    }
    text.parse::<usize>().map_err(|_| ())
}

fn parse_content_length(headers: &HeaderMap) -> Result<Option<usize>, ()> {
    let values = headers.get_all("content-length");
    if values.is_empty() {
        return Ok(None);
    }
    let mut values = values.into_iter();
    let first = parse_content_length_value(values.next().ok_or(())?)?;
    for value in values {
        if parse_content_length_value(value)? != first {
            return Err(());
        }
    }
    Ok(Some(first))
}

/// 把 HPACK 字段映射成框架的 `Request`。
fn build_request(fields: Vec<Field>, peer: SocketAddr, secure: bool) -> Result<Request, ()> {
    let mut method: Option<Method> = None;
    let mut path: Option<String> = None;
    let mut scheme: Option<String> = None;
    let mut authority: Option<String> = None;
    let mut regular_seen = false;
    let mut host_seen = false;
    let mut headers = HeaderMap::with_capacity(fields.len());
    let mut cookies: Vec<Vec<u8>> = Vec::new();

    for f in fields {
        if f.name.is_empty() {
            return Err(());
        }
        let name = f
            .name
            .iter()
            .copied()
            .map(|b| b.to_ascii_lowercase())
            .collect::<Vec<u8>>();
        // RFC 9113 §8.2.1：字段名必须是合法 HTTP token（伪头跳过引导':'），
        // 字段值不得含控制字符——与 h1 解析器同口径。HPACK 字面量允许任意
        // 字节，放走 CR/LF 会被代理的 encode_request_head 原样写给
        // HTTP/1.1 上游，构成跨协议请求走私。
        let token_span: &[u8] = if name[0] == b':' { &name[1..] } else { &name };
        if token_span.is_empty() || token_span.iter().any(|b| !is_token_byte(*b)) {
            return Err(());
        }
        if f.value
            .iter()
            .any(|b| (*b < 0x20 && *b != b'\t') || *b == 0x7f)
        {
            return Err(());
        }
        if name[0] == b':' {
            if regular_seen {
                return Err(());
            }
            let value = String::from_utf8(f.value).map_err(|_| ())?;
            match &name[1..] {
                b"method" => {
                    if method.is_some() {
                        return Err(());
                    }
                    // 字段值的通用检查只挡控制字符，空格与 obs-text 仍能通过；
                    // :method 会被 codec 原样写进 h1 上游请求行（目标字段反而做了
                    // percent 编码），所以这里必须与 h1 解析器同口径要求整串 token，
                    // 否则 "GET /admin" 之类会变成畸形请求行并绕过按路径判定 ACL。
                    if value.is_empty()
                        || value.as_bytes().iter().any(|b| !is_token_byte(*b))
                    {
                        return Err(());
                    }
                    method = Some(Method::from_token(value.as_bytes()));
                }
                b"path" => {
                    if path.is_some() {
                        return Err(());
                    }
                    if value.is_empty() {
                        return Err(());
                    }
                    path = Some(value);
                }
                b"scheme" => {
                    if scheme.is_some() {
                        return Err(());
                    }
                    if !matches!(value.as_str(), "http" | "https") {
                        return Err(());
                    }
                    scheme = Some(value);
                }
                b"authority" => {
                    if authority.is_some() {
                        return Err(());
                    }
                    if value.is_empty() {
                        return Err(());
                    }
                    authority = Some(value);
                }
                _ => return Err(()),
            }
            continue;
        }
        regular_seen = true;
        if f.name.iter().any(|b| b.is_ascii_uppercase()) {
            return Err(());
        }
        if matches!(
            &name[..],
            b"connection" | b"keep-alive" | b"proxy-connection" | b"transfer-encoding" | b"upgrade"
        ) {
            return Err(());
        }
        if &name[..] == b"te" && f.value != b"trailers" {
            return Err(());
        }
        if &name[..] == b"host" {
            if host_seen || f.value.iter().all(|b| *b == b' ' || *b == b'\t') {
                return Err(());
            }
            host_seen = true;
        }
        if &name[..] == b"content-length" {
            parse_content_length_value(&f.value)?;
        }
        if &name[..] == b"cookie" {
            cookies.push(f.value);
            continue;
        }
        headers.append(HeaderName::from_raw(Bytes::from(name)), f.value);
    }

    let method = method.ok_or(())?;
    // CONNECT 之外都要求 :path；这里不支持 CONNECT
    let path = path.ok_or(())?;
    if scheme.is_none() {
        return Err(());
    }
    parse_content_length(&headers)?;
    if let Some(a) = authority {
        if let Some(host) = headers.get("host") {
            if host.trim_ascii() != a.as_bytes() {
                return Err(());
            }
        } else {
            headers.insert(
                HeaderName::from_raw(Bytes::from_static(b"host")),
                a.into_bytes(),
            );
        }
    }
    if !headers.contains("host") {
        return Err(());
    }
    if !cookies.is_empty() {
        let mut merged: Vec<u8> = Vec::new();
        for (i, c) in cookies.into_iter().enumerate() {
            if i > 0 {
                merged.extend_from_slice(b"; ");
            }
            merged.extend_from_slice(&c);
        }
        headers.remove("cookie");
        headers.insert(HeaderName::from_raw(Bytes::from_static(b"cookie")), merged);
    }

    let mut req = Request::build(method, &path, headers, Body::Empty).ok_or(())?;
    req.set_remote_addr(peer);
    req.extensions_mut().insert(xorevia_core::context::PeerInfo {
        addr: peer,
        trust_proxy: false,
    });
    req.extensions_mut()
        .insert(xorevia_core::context::TlsEstablished(secure));
    Ok(req)
}

// ---------------------------------------------------------------------------
// 帧读取
// ---------------------------------------------------------------------------

#[derive(Debug)]
enum ReadError {
    Io(io::Error),
    FrameTooLarge,
}

async fn read_frame<R: AsyncRead + Unpin>(
    rd: &mut R,
    max_frame: u32,
) -> Result<Option<(Head, Vec<u8>)>, ReadError> {
    let mut raw = [0u8; frame::HEAD_LEN];
    match read_exact_opt(rd, &mut raw).await {
        Ok(true) => {}
        Ok(false) => return Ok(None),
        Err(e) => return Err(ReadError::Io(e)),
    }
    let head = frame::parse_head(&raw).map_err(|_| ReadError::FrameTooLarge)?;
    if head.len as u32 > max_frame {
        return Err(ReadError::FrameTooLarge);
    }
    let mut body = vec![0u8; head.len];
    if head.len > 0
        && let Err(e) = read_exact_opt(rd, &mut body).await
    {
        return Err(ReadError::Io(e));
    }
    Ok(Some((head, body)))
}

/// 读满 `buf`；返回 `false` 表示开头就遇到 EOF（干净关闭）。
async fn read_exact_opt<R: AsyncRead + Unpin>(rd: &mut R, buf: &mut [u8]) -> io::Result<bool> {
    let mut got = 0usize;
    while got < buf.len() {
        match rd.read(&mut buf[got..]).await {
            Ok(0) => {
                if got == 0 {
                    return Ok(false);
                }
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "帧读到一半连接被关闭",
                ));
            }
            Ok(n) => got += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(true)
}

/// 供 `xorevia-rt` 在 HTTP/1.1 头部里读取 `HTTP2-Settings` 值。
pub fn decode_http2_settings(value: &[u8]) -> io::Result<Settings> {
    // 该头是 base64url 编码的 SETTINGS 负载（RFC 7540 §3.2.1）
    let decoded = base64url_decode(value).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "HTTP2-Settings 不是合法 base64url",
        )
    })?;
    Settings::parse(&decoded, false)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "HTTP2-Settings 内容非法"))
}

/// 只实现 base64url 解码（不引入第三方依赖）：字母表 `A-Za-z0-9-_`，可带 `=` 填充。
fn base64url_decode(src: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(src.len() / 4 * 3 + 3);
    let mut acc = 0u32;
    let mut bits = 0u32;
    for &c in src {
        if c == b'=' {
            continue;
        }
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            b'+' => 62, // 兼容标准 base64
            b'/' => 63,
            _ => return None,
        } as u32;
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hpack::Encoder;

    struct Echo;

    impl Service for Echo {
        fn call(&self, req: Request) -> BoxFuture<'static, Response> {
            Box::pin(async move {
                let body = match req.body() {
                    Body::Fixed(b) => b.clone(),
                    _ => Bytes::new(),
                };
                let body = if body.is_empty() {
                    Bytes::from_static(b"hello")
                } else {
                    body
                };
                Response::builder()
                    .status(StatusCode::OK)
                    .header("content-type", "text/plain")
                    .body(Body::Fixed(body))
            })
        }
    }

    fn peer() -> SocketAddr {
        "127.0.0.1:1234".parse().unwrap()
    }

    fn fields(pairs: &[(&str, &str)]) -> Vec<Field> {
        pairs
            .iter()
            .map(|(n, v)| Field::new(n.as_bytes().to_vec(), v.as_bytes().to_vec()))
            .collect()
    }

    fn minimal_request() -> Vec<Field> {
        fields(&[
            (":method", "GET"),
            (":path", "/"),
            (":scheme", "https"),
            (":authority", "example.com"),
        ])
    }

    #[test]
    fn header_value_with_crlf_is_rejected_not_forwarded() {
        // HPACK 字面量允许任意字节：值里藏 CRLF 会被代理的 encode_request_head
        // 原样写给 HTTP/1.1 上游（跨协议请求走私），必须整流拒绝
        let mut fs = minimal_request();
        fs.push(Field::new(
            b"x-a".to_vec(),
            b"v\r\nHost: evil.example\r\n\r\nGET /admin HTTP/1.1".to_vec(),
        ));
        assert!(
            build_request(fs, peer(), false).is_err(),
            "头值带 CRLF 必须拒绝"
        );
    }

    #[test]
    fn pseudo_authority_with_crlf_is_rejected() {
        // :authority 会变成 Host 头写给上游，与普通头值同口径校验
        let fs = fields(&[
            (":method", "GET"),
            (":path", "/"),
            (":scheme", "https"),
            (":authority", "h\r\nX: y"),
        ]);
        assert!(build_request(fs, peer(), false).is_err());
    }

    #[test]
    fn header_name_outside_token_charset_is_rejected() {
        let mut fs = minimal_request();
        fs.push(Field::new(b"x a".to_vec(), b"v".to_vec()));
        assert!(
            build_request(fs, peer(), false).is_err(),
            "头名含空格（非 token）必须拒绝"
        );
    }

    #[test]
    fn method_outside_token_charset_is_rejected_before_it_reaches_the_upstream() {
        // ":method: GET /admin" 会被 proxy/codec.rs 原样写成
        // "GET /admin /public HTTP/1.1"，而本地 ACL 只看 :path=/public。
        let fs = fields(&[
            (":method", "GET /admin"),
            (":path", "/public"),
            (":scheme", "https"),
            (":authority", "example.com"),
        ]);
        assert!(
            build_request(fs, peer(), false).is_err(),
            "含空格的 :method 必须拒绝，不能原样转发给 HTTP/1.1 上游"
        );
    }

    /// 走 complete_headers 的 trailers 分支（pending 已含该 stream id）。
    /// 用 Encoder 编码字段块，模拟客户端在第二个 HEADERS 里夹带恶意 trailer。
    async fn trailers_violation(trailers: Vec<Field>) -> Option<Violation> {
        let (mut reader, _rx) = make_reader(H2Config::default());
        let id = 1u32;
        reader.pending.insert(id, pending_req());
        let block = Encoder::new().encode(&trailers, true);
        reader.complete_headers(id, true, block.as_bytes()).await.err()
    }

    #[tokio::test]
    async fn trailer_name_with_crlf_is_rejected_not_forwarded() {
        // 头名里塞 CRLF + 伪造请求行：代理 encode_request_head 对头名逐字节写出，
        // 只有头值经 push_header_value 过滤。这条分支不经过 build_request，
        // 旧实现原样 append → 上游 HTTP/1.1 解析出走私的第二个请求。
        let bad = vec![Field::new(
            b"x\r\n\r\nGET /admin HTTP/1.1\r\nHost: x".to_vec(),
            b"v".to_vec(),
        )];
        assert!(
            matches!(
                trailers_violation(bad).await,
                Some(Violation::Stream(_, _))
            ),
            "trailer 头名含 CRLF 必须回 PROTOCOL_ERROR"
        );
    }

    #[tokio::test]
    async fn trailer_value_with_crlf_is_rejected_not_forwarded() {
        let bad = vec![Field::new(
            b"x-a".to_vec(),
            b"v\r\nX-Injected: yes".to_vec(),
        )];
        assert!(
            matches!(
                trailers_violation(bad).await,
                Some(Violation::Stream(_, _))
            ),
            "trailer 头值含 CRLF 必须回 PROTOCOL_ERROR"
        );
    }

    #[tokio::test]
    async fn trailers_with_pseudo_header_are_rejected() {
        let bad = fields(&[(":method", "GET")]);
        assert!(
            matches!(
                trailers_violation(bad).await,
                Some(Violation::Stream(_, _))
            ),
            "trailers 里出现伪头必须回 PROTOCOL_ERROR"
        );
    }

    /// 第八轮 E-2：trailers 必须走流状态机，且必须带 END_STREAM。
    ///
    /// 修复前这条分支直接 `return Ok(())`，绕过了 `Streams::recv_headers`：
    /// 流状态不推进 → `live` 里永久多一条记录 → 并发额度逐条泄漏，128 条之后
    /// 整条连接对所有新流回 `REFUSED_STREAM`；不带 END_STREAM 的 trailers
    /// 也被静默接受（请求永不投递，`pending` 条目与报体永久驻留）。
    #[tokio::test]
    async fn trailers_must_end_the_stream_on_the_wire() {
        let id = 1u32;
        let block = Encoder::new().encode(&fields(&[("x-a", "1")]), true);

        // 不带 END_STREAM：必须按 RFC 9113 §8.1 报流错误
        let (mut reader, _rx) = make_reader(H2Config::default());
        // 先让流真的存在（真实路径里首部已把它建进 `live`，只塞 `pending`
        // 会让 recv_headers 把它当成新流）
        reader.streams.recv_headers(id, false).unwrap();
        reader.pending.insert(id, pending_req());
        let err = reader
            .complete_headers(id, false, block.as_bytes())
            .await
            .unwrap_err();
        assert!(
            matches!(err, Violation::Stream(_, code::PROTOCOL_ERROR)),
            "不带 END_STREAM 的 trailers 必须被拒"
        );

        // 带 END_STREAM：正常 trailers 不能被误杀（rx 必须活着，dispatch 要投递命令）
        let (mut reader, _rx) = make_reader(H2Config::default());
        reader.streams.recv_headers(id, false).unwrap();
        reader.pending.insert(id, pending_req());
        assert!(
            reader
                .complete_headers(id, true, block.as_bytes())
                .await
                .is_ok(),
            "合法的 trailers 必须照常接受"
        );
    }

    #[test]
    fn closed_budget_is_pruned_but_active_streams_are_kept() {
        let mut b = Budget::new();
        for id in 1..=(CLOSED_CAP as u32 + 100) {
            b.open(id, 1000);
            b.close(id);
        }
        assert!(
            b.closed.len() <= CLOSED_CAP + 1,
            "closed 集合必须有界（实际 {}）",
            b.closed.len()
        );
        // 新流不受淘汰影响
        b.open(CLOSED_CAP as u32 + 200, 1000);
        assert_eq!(b.allowance(CLOSED_CAP as u32 + 200), Some(1000));
    }

    async fn start_server() -> (
        tokio::io::DuplexStream,
        tokio::task::JoinHandle<io::Result<()>>,
    ) {
        let (client, server) = tokio::io::duplex(64 * 1024);
        let svc: Arc<dyn Service> = Arc::new(Echo);
        let handle = tokio::spawn(serve(
            server,
            peer(),
            false,
            svc,
            Arc::new(H2Config::default()),
            Start::Preface,
        ));
        (client, handle)
    }

    fn headers_block(fields: &[(&str, &str)]) -> Vec<u8> {
        let mut enc = Encoder::new();
        let fields = fields
            .iter()
            .map(|(n, v)| Field::new(n.as_bytes().to_vec(), v.as_bytes().to_vec()))
            .collect::<Vec<_>>();
        enc.encode(&fields, true).as_bytes().to_vec()
    }

    async fn handshake<W: AsyncWrite + Unpin>(w: &mut W) {
        w.write_all(PREFACE).await.unwrap();
        let mut buf = Vec::new();
        Settings::default().write(&mut buf, false);
        w.write_all(&buf).await.unwrap();
    }

    struct Reply {
        status: Option<u16>,
        headers: Vec<(Vec<u8>, Vec<u8>)>,
        body: Vec<u8>,
    }

    async fn read_reply<R: AsyncRead + Unpin>(rd: &mut R, id: u32) -> Reply {
        let mut dec = Decoder::new();
        let mut out = Reply {
            status: None,
            headers: Vec::new(),
            body: Vec::new(),
        };
        loop {
            let (head, payload) = timeout(
                Duration::from_secs(5),
                read_frame(rd, MAX_FRAME_SIZE_DEFAULT),
            )
            .await
            .expect("读响应超时")
            .expect("读帧失败")
            .expect("服务器提前断开");
            match head.kind {
                Some(FrameType::Headers) if head.stream_id == id => {
                    let frag = headers_fragment(head.flags, &payload).unwrap();
                    for f in dec.decode_bytes(frag).unwrap() {
                        if f.name == b":status" {
                            out.status = Some(String::from_utf8_lossy(&f.value).parse().unwrap());
                        } else {
                            out.headers.push((f.name, f.value));
                        }
                    }
                }
                Some(FrameType::Data) if head.stream_id == id => {
                    out.body
                        .extend_from_slice(frame::data_payload(head.flags, &payload).unwrap());
                }
                Some(FrameType::GoAway) => panic!("收到 GOAWAY"),
                _ => {}
            }
            if head.flags & flag::END_STREAM != 0 && head.stream_id == id {
                return out;
            }
        }
    }

    fn frame_bytes(ty: FrameType, flags: u8, id: u32, payload: &[u8]) -> Vec<u8> {
        let mut buf = Vec::new();
        frame::write_frame(&mut buf, ty, flags, id, payload);
        buf
    }

    #[tokio::test]
    async fn get_request_maps_status_headers_and_body() {
        let (mut client, server) = start_server().await;
        handshake(&mut client).await;
        let block = headers_block(&[
            (":method", "GET"),
            (":path", "/hello?x=1"),
            (":scheme", "http"),
            (":authority", "example.com"),
            ("accept", "*/*"),
        ]);
        client
            .write_all(&frame_bytes(
                FrameType::Headers,
                flag::END_HEADERS | flag::END_STREAM,
                1,
                &block,
            ))
            .await
            .unwrap();

        let reply = read_reply(&mut client, 1).await;
        assert_eq!(reply.status, Some(200));
        assert_eq!(reply.body, b"hello");
        let cl = reply
            .headers
            .iter()
            .find(|(n, _)| n == b"content-length")
            .map(|(_, v)| v.clone());
        assert_eq!(
            cl.as_deref(),
            Some(&b"5"[..]),
            "Content-Length 必须和 HTTP/1.1 语义一致"
        );
        let ct = reply
            .headers
            .iter()
            .any(|(n, v)| n == b"content-type" && v == b"text/plain");
        assert!(ct, "业务响应头必须原样透传");

        drop(client);
        let _ = server.await;
    }

    #[tokio::test]
    async fn post_body_is_reassembled_and_echoed() {
        let (mut client, server) = start_server().await;
        handshake(&mut client).await;
        let block = headers_block(&[
            (":method", "POST"),
            (":path", "/echo"),
            (":scheme", "http"),
            (":authority", "example.com"),
            ("content-type", "text/plain"),
        ]);
        client
            .write_all(&frame_bytes(
                FrameType::Headers,
                flag::END_HEADERS,
                1,
                &block,
            ))
            .await
            .unwrap();
        client
            .write_all(&frame_bytes(FrameType::Data, flag::END_STREAM, 1, b"abc"))
            .await
            .unwrap();

        let reply = read_reply(&mut client, 1).await;
        assert_eq!(reply.status, Some(200));
        assert_eq!(reply.body, b"abc", "DATA 必须拼成请求体交给业务");

        drop(client);
        let _ = server.await;
    }

    #[tokio::test]
    async fn headers_split_across_continuation_are_reassembled() {
        let (mut client, server) = start_server().await;
        handshake(&mut client).await;
        let block = headers_block(&[
            (":method", "GET"),
            (":path", "/split"),
            (":scheme", "http"),
            (":authority", "example.com"),
        ]);
        let (first, rest) = block.split_at(6);
        // END_STREAM 放在 HEADERS 上，END_HEADERS 放在最后一段 CONTINUATION
        client
            .write_all(&frame_bytes(FrameType::Headers, flag::END_STREAM, 1, first))
            .await
            .unwrap();
        client
            .write_all(&frame_bytes(
                FrameType::Continuation,
                flag::END_HEADERS,
                1,
                rest,
            ))
            .await
            .unwrap();

        let reply = read_reply(&mut client, 1).await;
        assert_eq!(reply.status, Some(200));
        assert_eq!(reply.body, b"hello");

        drop(client);
        let _ = server.await;
    }

    // ---- 并发闸门 / 连接级报体总账的回归测试 ----

    /// 业务任务永不返回：让 dispatch 出去的任务一直"在途"，从而一直占着并发许可。
    struct Hanging;

    impl Service for Hanging {
        fn call(&self, _req: Request) -> BoxFuture<'static, Response> {
            Box::pin(async { std::future::pending::<Response>().await })
        }
    }

    /// 直接构造一个"头已收完、等着分发"的 pending 请求，绕过帧解析。
    fn pending_req() -> PendingReq {
        let req = build_request(minimal_request(), peer(), false).unwrap();
        let method = req.method().clone();
        PendingReq {
            req,
            method,
            body: Vec::new(),
            too_large: false,
            declared_body: None,
        }
    }

    /// 造一个完整 Reader（不启动 writer_loop），用于直接驱动 dispatch / on_data。
    fn make_reader_with(
        cfg: H2Config,
        service: Arc<dyn Service>,
    ) -> (Reader, mpsc::Receiver<Cmd>) {
        let (tx, rx) = mpsc::channel::<Cmd>(64);
        let cfg = Arc::new(cfg);
        let streams = Streams::new(cfg.max_concurrent_streams, cfg.initial_window_size, 65_535);
        let dispatch_slots =
            Arc::new(tokio::sync::Semaphore::new(cfg.max_concurrent_streams as usize));
        let reader = Reader {
            cfg,
            service,
            tx,
            budget: Arc::new(Mutex::new(Budget::new())),
            notify: Arc::new(Notify::new()),
            streams,
            decoder: Decoder::new(),
            assembler: HeaderBlockAssembler::new(),
            pending: HashMap::new(),
            peer: peer(),
            secure: false,
            peer_initial_window: 65_535,
            dispatch_slots,
            body_inflight: 0,
            served: 0,
            goaway_sent: false,
            goaway_last_peer_id: None,
            request_deadline: None,
        };
        (reader, rx)
    }

    fn make_reader(cfg: H2Config) -> (Reader, mpsc::Receiver<Cmd>) {
        make_reader_with(cfg, Arc::new(Echo))
    }

    /// 造一个 DATA 帧头；测试里都用 end_stream=false，避免顺带触发 dispatch。
    fn data_head(id: u32, len: usize, end_stream: bool) -> Head {
        Head {
            len,
            kind: Some(FrameType::Data),
            raw_type: FrameType::Data as u8,
            flags: if end_stream { flag::END_STREAM } else { 0 },
            stream_id: id,
        }
    }

    #[tokio::test]
    async fn dispatch_refuses_stream_when_concurrency_gate_is_full() {
        let cfg = H2Config {
            max_concurrent_streams: 1,
            ..H2Config::default()
        };
        let (mut reader, mut rx) = make_reader_with(cfg, Arc::new(Hanging));
        for id in [1u32, 3u32] {
            reader.pending.insert(id, pending_req());
        }

        // 第一条流抢到唯一许可并 spawn（Hanging 永不结束，许可一直在途）；
        // 第二条流再 dispatch 时闸门已满，必须被 REFUSED_STREAM 拒绝。
        reader.dispatch(1).await;
        reader.dispatch(3).await;

        // 修复前没有闸门：两次都直接 spawn，通道里不会有任何 RST；用 timeout
        // 兜住 recv，让"没有拒绝"这条路径明确失败而不是把测试挂死。
        let cmd = timeout(Duration::from_secs(1), rx.recv())
            .await
            .expect("超出并发闸门时必须立即回 RST_STREAM");
        assert!(
            matches!(cmd, Some(Cmd::Rst { code: c, .. }) if c == crate::frame::code::REFUSED_STREAM),
            "第二条流的命令必须是 REFUSED_STREAM"
        );
    }

    #[tokio::test]
    async fn request_cap_sends_goaway_and_refuses_later_streams() {
        let cfg = H2Config {
            max_requests: 1,
            ..H2Config::default()
        };
        let (mut reader, mut rx) = make_reader(cfg);
        reader.pending.insert(1, pending_req());
        reader.dispatch(1).await;
        let cmd = rx.recv().await.expect("达到上限必须发 GOAWAY");
        assert!(
            matches!(cmd, Cmd::GoAway { code, .. } if code == crate::frame::code::NO_ERROR),
            "第一条请求照常完成并收到 NO_ERROR GOAWAY"
        );
        reader.pending.insert(3, pending_req());
        reader.dispatch(3).await;
        let cmd = rx.recv().await.expect("上限后必须拒绝新流");
        assert!(matches!(cmd, Cmd::Rst { code, .. } if code == crate::frame::code::REFUSED_STREAM));
    }

    #[tokio::test]
    async fn goaway_still_completes_a_stream_that_was_visible_when_it_was_sent() {
        let cfg = H2Config {
            max_requests: 1,
            ..H2Config::default()
        };
        let (mut reader, mut rx) = make_reader(cfg);
        // 流 3 的 HEADERS 已在 cap 触发前收到，但 END_STREAM 尚未到达，因此
        // 还在 pending 中。GOAWAY 的 last_stream_id 会包含 3，不能在它随后
        // 结束时误回 REFUSED_STREAM。
        reader
            .streams
            .recv_headers(1, true)
            .expect("流 1 建流并结束");
        reader
            .streams
            .recv_headers(3, false)
            .expect("流 3 先收首部");
        reader.pending.insert(1, pending_req());
        reader.pending.insert(3, pending_req());
        reader.dispatch(1).await;
        let goaway = rx.recv().await.expect("达到上限必须发 GOAWAY");
        assert!(matches!(goaway, Cmd::GoAway { last: 3, .. }));

        reader.dispatch(3).await;
        loop {
            let cmd = rx.recv().await.expect("旧流必须正常完成");
            match cmd {
                Cmd::Response { id: 3, .. } => break,
                Cmd::Rst { id: 3, .. } => panic!("GOAWAY 范围内的旧流被误拒绝"),
                _ => {} // 流 1 的响应可能先入队
            }
        }

        reader
            .streams
            .recv_headers(5, true)
            .expect("GOAWAY 后收到新流");
        reader.pending.insert(5, pending_req());
        reader.dispatch(5).await;
        loop {
            let cmd = rx.recv().await.expect("新流仍必须拒绝");
            if matches!(
                cmd,
                Cmd::Rst { id: 5, code } if code == crate::frame::code::REFUSED_STREAM
            ) {
                break;
            }
        }
    }

    #[tokio::test]
    async fn rst_on_an_already_closed_stream_is_ignored() {
        let (mut reader, mut rx) = make_reader(H2Config::default());
        // 流 1 先被服务端关闭；对端再回一个 RST 不应得到 1:1 的 RST 回显。
        reader.streams.recv_headers(1, false).expect("开流");
        let _ = reader.streams.recv_rst(1);
        let mut frame = Vec::new();
        rst_stream::write(&mut frame, 1, crate::frame::code::NO_ERROR);
        let body = frame[9..].to_vec(); // 去掉 9 字节帧头，只留负载
        let head = crate::frame::Head {
            len: body.len(),
            kind: Some(crate::frame::FrameType::RstStream),
            raw_type: crate::frame::FrameType::RstStream as u8,
            flags: 0,
            stream_id: 1,
        };
        reader.handle(head, body).await.expect("幂等 RST 不应报错");
        assert!(rx.try_recv().is_err(), "已关闭流上的 RST 不得回显");
    }

    #[tokio::test]
    async fn body_budget_is_connection_wide_across_streams() {
        let cfg = H2Config {
            max_body_bytes: 10,
            ..H2Config::default()
        };
        let (mut reader, rx) = make_reader(cfg.clone());
        // on_data 每帧都会回 WINDOW_UPDATE，没有 writer_loop 消费；后台排空命令通道，
        // 避免塞满 64 槽后 tx.send().await 把测试挂住。
        tokio::spawn(async move {
            let mut rx = rx;
            while rx.recv().await.is_some() {
                // 丢弃即可
            }
        });

        let ids = [1u32, 3, 5, 7];
        for &id in &ids {
            reader.streams.recv_headers(id, false).unwrap(); // 建流，recv_data 才合法
            reader.pending.insert(id, pending_req());
        }

        // 每条流各写 6 字节（< 单流上限 10），四条合计 24 > 连接预算 10。
        // 超限流必须立即返回流错误，由连接驱动发 RST_STREAM，不能继续补窗口。
        let mut rejected = 0usize;
        for &id in &ids {
            let payload = vec![b'x'; 6];
            let head = data_head(id, payload.len(), false);
            if reader.on_data(head, &payload).await.is_err() {
                rejected += 1;
            }
            assert!(
                reader.body_inflight <= cfg.max_body_bytes,
                "连接级总账不得超预算：{} > {}",
                reader.body_inflight,
                cfg.max_body_bytes
            );
        }
        assert!(reader.body_inflight > 0, "总账必须真实累计在途报体");
        assert!(rejected > 0, "连接预算耗尽后必须拒绝后续超限流");
    }
}
