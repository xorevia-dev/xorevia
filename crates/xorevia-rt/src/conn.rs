//! 单连接服务循环：增量解析、keep-alive、pipelining、报体读取、优雅关闭、协议升级。
//!
//! 每连接一个 tokio 任务，关键设计：
//! - 读缓冲 `BytesMut` 取自线程本地池，连接结束时归还（无跨线程同步）；
//! - `scan_head` 增量定位头部，未到位则 `read_buf` 追加（受 `max_head_bytes` 保护）；
//! - 头部字节 `freeze` 成 `Bytes`，URI 与头部值均为其切片 —— 解析阶段零字符串分配；
//! - pipelining：缓冲区保留未消费字节，下一轮从偏移 0 继续解析；
//! - 两段读窗口：等下一个请求**首字节**只看 `keepalive_idle`，已经开始收的请求只看
//!   `read_timeout`（历史实现把二者取 `min`，导致 `keepalive_idle` 永远被 30s 钳死）；
//! - 单连接请求数上限 `max_keepalive_requests`：达到后最后一条响应带 `Connection: close`
//!   并干净收尾，客户端重连即可；
//! - 报体超限/超时/截断一律"响应 + 关闭连接"，杜绝半读取状态下复用连接；
//! - 协议升级：socket 装入 `Arc<Mutex<Option<BoxedIo>>>` 交给 Handler，
//!   Handler 接管后本任务立即结束；未接管（如路由未命中）则取回写出响应后关闭。

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

use bytes::{Buf, Bytes, BytesMut};
use tokio::io::AsyncReadExt;
use tokio::sync::Mutex;
use tokio::time::{Duration, timeout, timeout_at};

use xorevia_core::error::AppError;
use xorevia_core::http::encoder::{self, EncodeCtx};
use xorevia_core::http::headers::{HeaderName, KnownHeader};
use xorevia_core::http::parser::{self, BodyPlan, Scan};
use xorevia_core::http::response::SocketHandoff;
use xorevia_core::http::{Body, IntoResponse, Method, Response, StatusCode, Version};
use xorevia_core::util::buf;
use xorevia_telemetry::{self as telemetry, Level};

use super::io::{BoxedIo, Connection, IntoBoxed};
use super::shutdown::Shutdown;
use super::{Dispatcher, PeerInfo, ServerConfig};

/// 服务一条连接（明文 TCP 或已装箱的 TLS 连接）。
pub(crate) async fn serve<S, D>(
    stream: S,
    peer: SocketAddr,
    local: SocketAddr,
    cfg: Arc<ServerConfig>,
    disp: Arc<D>,
    shutdown: Shutdown,
    secure: bool,
) where
    S: Connection,
    D: Dispatcher,
{
    // 连接级统计（stub_status 的数据源）：accepts/handled/active 在这里进出，
    // 读/写/处理三个状态由下面的守卫在各自阶段维护
    let _stats = xorevia_core::stats::connection_opened();
    let serial = xorevia_core::stats::next_connection_serial();
    let mut conn = Conn::new(stream, peer, local, serial, &cfg, secure);
    conn.run(&cfg, &disp, &shutdown).await;
    conn.recycle_buffers();
}

struct Conn<S> {
    io: Option<S>,
    buf: BytesMut,
    peer: SocketAddr,
    /// 本地侧地址（`$server_addr` / `$server_port`）。
    local: SocketAddr,
    /// 连接序号（`$connection`）。
    serial: u64,
    /// 该连接是否为 TLS 会话（写入 `TlsEstablished` 扩展）
    secure: bool,
    /// PROXY protocol 头是否已经处理完（只在开启该能力的连接上使用）
    proxy_done: bool,
    /// 本连接的对端是否被 PROXY 头改写过（运维端点据此拒绝伪造回环）
    proxy_rewritten: bool,
    /// 本连接已处理的请求数：既用于区分"首个请求"与 keep-alive 空闲，
    /// 也是 `max_keepalive_requests` 的计数依据
    requests: u64,
    /// 连接建立时就把这些固定响应头值转成 `Bytes`：每请求只需一次引用计数
    /// 递增，不再把同一个 `&str` 反复 `copy_from_slice` 成新的堆对象。
    server_header: Option<Bytes>,
    alt_svc: Option<Bytes>,
}

/// 本轮读取该用哪个时间窗口，以及超时后是按空闲退出还是回 408。
///
/// 返回 `(读取窗口, 超时后是否按空闲退出)`。
///
/// 为什么必须把两段超时分开（曾经写成 `min(keepalive_idle, read_timeout)`）：
/// - 连接上还没有这个请求的任何字节（`begun == false`）时，等待的是**下一个请求的首字节**，
///   这段时间属于连接复用策略，只应由 `keepalive_idle` 决定。取 `min` 会让 65s 的默认值
///   被 30s 的 `read_timeout` 永久钳死——参数对外承诺了却不生效；而反过来把空闲期放开成
///   无限，又会让一个哑连接永久占住任务与读缓冲。
/// - 落地方式是 `timeout(keepalive_idle, read_buf)`：语义即"睡到首字节到达即被唤醒"，
///   任何一个可读字节都会取消计时器，因此空闲期**不会**因为客户端发了一半而继续按
///   `keepalive_idle` 拖长。
/// - 一旦有字节落地（`begun == true`），本轮请求就是"半截请求"，改由 `read_timeout`
///   逐次读数兜底：慢客户端/停滞的报体必须在有限时间内读完，否则 `read_timeout` 形同虚设，
///   而且攻击面（slowloris）会从"每连接一个定时器"变成"每连接无限驻留"。
/// - `idle_exit` 决定超时后的表现：空闲到期就**静默关闭**（对端可能早就走人，回 408 只是
///   多发一个没人读的响应）；半截请求到期才回 408。
fn read_window(requests: u64, begun: bool, cfg: &ServerConfig) -> (Duration, bool) {
    let idle = requests > 0 && !begun;
    if idle {
        (cfg.keepalive_idle, true)
    } else {
        (cfg.read_timeout, false)
    }
}

/// 把"头部阶段累计 deadline"压到本次读窗口上；`None` 表示总时限已到，必须回 408。
///
/// `read_window` 给的是**单次 read** 的窗口，每收到一个字节都会重新计时 ——
/// slowloris 正是靠这一点把 `max_head_bytes × read_timeout` 摊成十几天。
/// 这里用从本轮头部起算、不刷新的 deadline 做上限：正常请求（几十字节一次到齐）
/// 完全不受影响，慢速 drip 则在 `header_timeout` 内被收口。
/// 空闲 keep-alive（`begun == false`）不套这个上限，仍只由 `keepalive_idle` 决定。
fn head_deadline_window(
    per_read: Duration,
    begun: bool,
    deadline: Instant,
    now: Instant,
) -> Option<Duration> {
    if !begun {
        return Some(per_read);
    }
    let remain = deadline.saturating_duration_since(now);
    if remain.is_zero() {
        return None;
    }
    Some(per_read.min(remain))
}

/// 本请求之后还允许复用该连接吗。
///
/// `cap` 是 `max_keepalive_requests`（已在配置层钳到 >= 1）；`served` 是**包含本请求**
/// 的累计数，所以 `served == cap` 时最后一条响应就要收尾 —— 恰好服务 `cap` 个请求。
/// 没有这个上限，单个客户端可以用长连接把一条 tokio 任务和一块读缓冲永久钉住。
fn may_keep_alive(peer_wants: bool, served: u64, cap: usize) -> bool {
    peer_wants && served < cap.max(1) as u64
}

/// `fill` 的失败阶段。
enum Phase {
    Timeout,
    Io,
    Gone,
}

/// 精确读剩余报体的结果（与 `BodyRead` 分开，避免伪造一个空的 `Ok(Bytes)`）。
#[derive(Debug)]
enum ExactRead {
    Done,
    Closed,
    Io,
    Timeout,
}

/// 把 `out` 精确补到 `want` 字节：每次只把"还差多少"那一片可写区间交给 `read`。
///
/// 之前这里用 `io.read_buf(&mut out)` 直接读满，是个确定性分帧 Bug：
/// `Vec::reserve` 会把 capacity 撑到**大于** `want`，而 `BufMut::chunk_mut()`
/// 用的是整块剩余容量，于是一次 read 可能把同一连接上紧随其后的流水线请求
/// 字节吞进本请求报体，后续分帧整体错位（CWE-444）。保留分片与几何扩容的
/// 初衷（不按声明量一次 commit），但把每次读的上界钉死在 `want - out.len()`。
async fn read_exact_capped<S: Connection>(
    io: &mut S,
    out: &mut Vec<u8>,
    want: usize,
    read_timeout: Duration,
    deadline: Instant,
) -> ExactRead {
    while out.len() < want {
        let start = out.len();
        let n = (want - start).min(64 * 1024);
        out.resize(start + n, 0);
        // 报体累计 deadline（2026-11-17）：每次读的窗口取 min(单次读超时, 剩余总预算)。
        // 与头部共用同一条 head_deadline——它每请求重算，所以 keep-alive 下一条请求
        // 自然拿到新的总预算；慢速 drip 每次只送 1 字节也无法跨过这条累计上限。
        let dur = match head_deadline_window(read_timeout, true, deadline, Instant::now()) {
            Some(d) => d,
            None => {
                out.truncate(start);
                return ExactRead::Timeout;
            }
        };
        match timeout(dur, io.read(&mut out[start..start + n])).await {
            Ok(Ok(0)) => {
                out.truncate(start);
                return ExactRead::Closed;
            }
            Ok(Ok(k)) => out.truncate(start + k),
            Ok(Err(_)) => {
                out.truncate(start);
                return ExactRead::Io;
            }
            Err(_) => {
                out.truncate(start);
                return ExactRead::Timeout;
            }
        }
    }
    ExactRead::Done
}

/// 报体读取结果。
enum BodyRead {
    Ok(Bytes),
    TooLarge,
    Timeout,
    Closed,
    Malformed(&'static str),
    Io,
}

impl BodyRead {
    fn status(&self) -> StatusCode {
        match self {
            BodyRead::TooLarge => StatusCode::PAYLOAD_TOO_LARGE,
            BodyRead::Timeout => StatusCode::REQUEST_TIMEOUT,
            _ => StatusCode::BAD_REQUEST,
        }
    }

    /// 对外原因文字走多语言注册表（默认英文）；解析器给出的原始错误原样保留。
    fn reason(&self) -> String {
        match self {
            BodyRead::TooLarge => xorevia_core::i18n::translate("error.payload_too_large"),
            BodyRead::Timeout => "Request body read timed out".to_string(),
            BodyRead::Closed => "Connection closed before the body was complete".to_string(),
            BodyRead::Malformed(m) => m.to_string(),
            BodyRead::Io => "Failed to read request body".to_string(),
            BodyRead::Ok(_) => "ok".to_string(),
        }
    }
}

impl<S: Connection> Conn<S> {
    fn new(
        io: S,
        peer: SocketAddr,
        local: SocketAddr,
        serial: u64,
        cfg: &ServerConfig,
        secure: bool,
    ) -> Conn<S> {
        Conn {
            io: Some(io),
            buf: buf::take_read_buf(cfg.read_buf_capacity),
            peer,
            local,
            serial,
            secure,
            proxy_done: false,
            proxy_rewritten: false,
            requests: 0,
            server_header: cfg
                .server_header
                .as_deref()
                .map(|s| Bytes::copy_from_slice(s.as_bytes())),
            alt_svc: cfg
                .alt_svc
                .as_deref()
                .map(|s| Bytes::copy_from_slice(s.as_bytes())),
        }
    }

    fn recycle_buffers(mut self) {
        let b = std::mem::take(&mut self.buf);
        buf::put_read_buf(b);
    }

    async fn run<D: Dispatcher>(&mut self, cfg: &ServerConfig, disp: &Arc<D>, shutdown: &Shutdown) {
        let limits = cfg.parser_limits();
        let state = disp.state();

        loop {
            // 头部阶段的总 deadline 必须在 PROXY 头之前起算：PROXY 阶段同样是
            // "收连接头部"，慢速 drip 一个永不补齐的 PROXY 头也要被累计上限收口；
            // 否则每 read_timeout/2 发一字节就能把连接、读缓冲与 ConnGuard 钉住数小时。
            // 每轮请求只起算一次，之后无论收到多少字节都不刷新。
            let head_deadline = Instant::now() + cfg.header_timeout;

            // ---------- 0. PROXY protocol（nginx `listen ... proxy_protocol`） ----------
            // 只在连接的第一个请求之前处理一次：这个头描述的是连接，不是请求。
            // 只对**可信直连对端**采信：不在 `proxy_protocol_trusted` 里的来源连头都不读，
            // 按普通连接处理（源 = socket 对端）。否则任意能连上明文端口的客户端
            // 都能用 `PROXY TCP4 <任意地址> ...` 冒充内网地址，ACL / 限流 / 审计一起失效
            // （第九轮 T-3；`xorevia-stream` 的 `proxy_protocol_in` 一直是这个口径）。
            if cfg.proxy_protocol && !self.proxy_done && self.proxy_peer_is_trusted(cfg) {
                if let Err(status) = self.consume_proxy_protocol(cfg, head_deadline).await {
                    let msg = if status == StatusCode::REQUEST_TIMEOUT {
                        "请求头读取超时"
                    } else {
                        "PROXY protocol 头非法"
                    };
                    self.reply_error(status, msg, cfg).await;
                    return;
                }
            }

            // ---------- 0.5 h2c prior knowledge（明文 HTTP/2） ----------
            // 放在 PROXY 头之后：对端声明的真实地址先落地，再判断它说的是 h1 还是 h2。
            // 探测是一次性的：前缀一旦与连接前言不符就交回 HTTP/1.1，不额外读字节。
            #[cfg(feature = "h2")]
            if cfg.http2
                && self.requests == 0
                && self
                    .try_h2_prior_knowledge(cfg, disp, shutdown, head_deadline.into())
                    .await
            {
                return;
            }

            // ---------- 1. 定位头部 ----------
            // `read_timeout` 管单次读，上面起算的累计 deadline 压顶，两者取小。
            // `reading` 只在"已经有字节可读"时计数：空闲 keep-alive 属于 waiting。
            // 用 Option 守卫，保证流水线请求与正常请求都只计一次。
            let mut reading: Option<xorevia_core::stats::ReadingGuard> = None;
            let head_len = loop {
                if reading.is_none() && !self.buf.is_empty() {
                    reading = Some(xorevia_core::stats::begin_reading());
                }
                match parser::scan_head(&self.buf[..], &limits) {
                    Scan::Found { head_len } => break head_len,
                    Scan::Malformed => {
                        self.reply_error(StatusCode::BAD_REQUEST, "请求行或头部格式非法", cfg)
                            .await;
                        return;
                    }
                    Scan::TooLarge => {
                        self.reply_error(
                            StatusCode::HEADER_FIELDS_TOO_LARGE,
                            "请求头超出限制",
                            cfg,
                        )
                        .await;
                        return;
                    }
                    Scan::Incomplete => {
                        if self.buf.len() > limits.max_head_bytes {
                            self.reply_error(
                                StatusCode::HEADER_FIELDS_TOO_LARGE,
                                "请求头超出限制",
                                cfg,
                            )
                            .await;
                            return;
                        }
                        // 时间窗口由 `read_window` 决定：等下一个请求的首字节只看
                        // `keepalive_idle`，已经开始收的本请求只看 `read_timeout`；
                        // 再用头部总 deadline 压顶，堵住"每字节刷新计时器"的 slowloris。
                        let begun = !self.buf.is_empty();
                        let (per_read, idle_exit) = read_window(self.requests, begun, cfg);
                        let dur = match head_deadline_window(
                            per_read,
                            begun,
                            head_deadline,
                            Instant::now(),
                        ) {
                            Some(d) => d,
                            None => {
                                self.reply_error(
                                    StatusCode::REQUEST_TIMEOUT,
                                    "请求头读取超时",
                                    cfg,
                                )
                                .await;
                                return;
                            }
                        };
                        match self.fill(dur).await {
                            Ok(0) => return, // 对端关闭
                            Ok(_) => continue,
                            Err(Phase::Timeout) if idle_exit => return, // 空闲超时安静关闭
                            Err(Phase::Timeout) => {
                                self.reply_error(StatusCode::REQUEST_TIMEOUT, "读取超时", cfg)
                                    .await;
                                return;
                            }
                            Err(_) => return,
                        }
                    }
                }
            };

            // 排空期不再接受该连接上的后续请求
            if self.requests > 0 && shutdown.is_draining() {
                return;
            }

            // ---------- 2. 解析请求 ----------
            let head = self.freeze_head(head_len);
            let mut req = match parser::build_request(head, &limits) {
                Ok(r) => r,
                Err(e) => {
                    self.reply_error(e.status(), e.as_str(), cfg).await;
                    return;
                }
            };
            req.set_remote_addr(self.peer);
            req.extensions_mut().insert(PeerInfo {
                addr: self.peer,
                // 只用配置里的信任位。**不能**因为"收到了 PROXY 头"就置真：
                // PROXY 头已经把 `self.peer` 换成了权威来源，再置真等于让下游
                // 丢掉它、改去读可伪造的 `X-Forwarded-For` 最左值
                // （第七轮 H-3 / 第九轮 T-1）；h2 一直就是按配置取，这里必须同口径。
                trust_proxy: cfg.trust_proxy,
            });
            req.extensions_mut().insert(xorevia_core::context::ProxyProtocolPeer(
                self.proxy_rewritten,
            ));
            req.extensions_mut()
                .insert(xorevia_core::context::TlsEstablished(self.secure));
            self.requests += 1;
            req.extensions_mut()
                .insert(xorevia_core::context::ConnectionInfo {
                    local_addr: self.local,
                    serial: self.serial,
                    requests: self.requests,
                });
            // 未配置 server_name 时不需要往扩展表里塞一个空的 String：
            // `$server_name` 的消费方本来就用 `unwrap_or_default()` 兜底。
            if let Some(name) = cfg.server_name.as_deref() {
                req.extensions_mut()
                    .insert(xorevia_core::context::ServerName(name.to_string()));
            }
            xorevia_core::stats::note_request();

            let method = req.method().clone();
            let version = req.version();
            // 达到 `max_keepalive_requests` 后本请求就是该连接的最后一次复用：
            // `keep_alive = false` 会让编码器写 `Connection: close` 并置 `must_close`，
            // 于是响应发完才关闭（客户端可感知、可重连），而不是半途掐断
            let keep_alive =
                may_keep_alive(req.keep_alive(), self.requests, cfg.max_keepalive_requests)
                    && !shutdown.is_draining();

            // ---------- 3. Expect: 100-continue ----------
            if req.expects_continue()
                && version.is_http11()
                && let Some(io) = self.io.as_mut()
                && timeout(cfg.write_timeout, encoder::write_continue(io))
                    .await
                    .is_err()
            {
                return;
            }

            // ---------- 4. 读取报体 ----------
            match parser::plan_body(req.headers()) {
                Ok(BodyPlan::None) => {}
                Ok(BodyPlan::Fixed(len)) => {
                    if len > cfg.max_body_bytes as u64 {
                        let msg = xorevia_core::i18n::translate("error.payload_too_large");
                        self.reply_error(StatusCode::PAYLOAD_TOO_LARGE, &msg, cfg).await;
                        return;
                    }
                    match self.read_fixed(len as usize, cfg, head_deadline).await {
                        BodyRead::Ok(b) => req.set_body(Body::Fixed(b)),
                        other => {
                            self.reply_error(other.status(), &other.reason(), cfg).await;
                            return;
                        }
                    }
                }
                Ok(BodyPlan::Chunked) => match self.read_chunked(cfg, head_deadline).await {
                    BodyRead::Ok(b) => req.set_body(Body::Fixed(b)),
                    other => {
                        self.reply_error(other.status(), &other.reason(), cfg).await;
                        return;
                    }
                },
                Err(e) => {
                    self.reply_error(e.status(), e.as_str(), cfg).await;
                    return;
                }
            }

            // ---------- 4.5 h2c Upgrade（`Upgrade: h2c` + `HTTP2-Settings`） ----------
            // 请求头与报体都解析完了才做：必须确认无报体（RFC 9113 §3.2 要求升级请求
            // 不带报体），否则回 400 —— 携带报体却只回 101 会让未发送的字节卡在连接里。
            #[cfg(feature = "h2")]
            if cfg.http2 {
                match xorevia_h2::upgrade_request(req.headers()) {
                    xorevia_h2::Upgrade::NotRequested => {}
                    xorevia_h2::Upgrade::Invalid(reason) => {
                        self.reply_error(StatusCode::BAD_REQUEST, reason, cfg).await;
                        return;
                    }
                    xorevia_h2::Upgrade::Requested(settings) => {
                        use tokio::io::AsyncWriteExt as _;
                        if req.headers().content_length().is_some() || req.headers().is_chunked() {
                            self.reply_error(
                                StatusCode::BAD_REQUEST,
                                "h2c 升级请求不得携带报体",
                                cfg,
                            )
                            .await;
                            return;
                        }
                        let Some(mut io) = self.io.take() else { return };
                        if timeout(cfg.write_timeout, io.write_all(xorevia_h2::UPGRADE_RESPONSE))
                            .await
                            .is_err()
                        {
                            return;
                        }
                        // 客户端可能已在同一个包里发了连接前言（甚至更多帧）
                        let prefix = self.buf.split().freeze();
                        let start = xorevia_h2::Start::Upgraded {
                            stream_id: 1,
                            request: req,
                            settings: Some(settings),
                        };
                        let _ = super::h2::serve(
                            xorevia_h2::PrefixedIo::new(prefix, io),
                            super::h2::Connection {
                                peer: self.peer,
                                local: self.local,
                                serial: self.serial,
                                secure: self.secure,
                                proxy_rewritten: self.proxy_rewritten,
                            },
                            disp.clone(),
                            cfg,
                            shutdown,
                            start,
                        )
                        .await;
                        return;
                    }
                }
            }

            // ---------- 5. 派发 ----------
            // CONNECT（authority-form）与 WS 升级同属"处理方接管 socket"的形态：
            // 隧道被接管后服务端不再序列化响应；处理方拒绝接管（如策略关闭
            // 返回 501）时，服务端从 slot 取回连接照常写出错误响应。
            let is_upgrade = req.is_upgrade() || method == Method::Connect;
            let mut upgrade_slot: Option<Arc<Mutex<Option<BoxedIo>>>> = None;
            // 请求头与报体都已读完：读取阶段到此结束（此后是派发与写出）
            drop(reading.take());
            let handling = xorevia_core::stats::begin_handling();
            let resp = if is_upgrade {
                let slot: Arc<Mutex<Option<BoxedIo>>> = match self.io.take() {
                    Some(stream) => Arc::new(Mutex::new(Some(stream.into_boxed()))),
                    None => return,
                };
                let leftover = self.buf.split().freeze();
                req.extensions_mut().insert(super::UpgradeHandle {
                    slot: slot.clone(),
                    leftover,
                    peer: self.peer,
                });
                upgrade_slot = Some(slot);
                let _in_flight = shutdown.request_guard();
                disp.dispatch(req, state.clone()).await
            } else {
                let _in_flight = shutdown.request_guard();
                disp.dispatch(req, state.clone()).await
            };

            // ---------- 6. 写出 ----------
            if resp.extensions().contains::<SocketHandoff>() {
                // Handler 已完全接管 socket
                return;
            }

            drop(handling);
            let _writing = xorevia_core::stats::begin_writing();
            let ctx = EncodeCtx {
                req_version: version,
                head_only: method == Method::Head,
                keep_alive,
            };
            let mut resp = resp;
            if let Some(server) = self.server_header.clone() {
                resp.headers_mut()
                    .insert_if_absent(KnownHeader::Server, server);
            }
            // HTTP/3 端点存在时向 TLS 客户端宣告 Alt-Svc；明文上宣告不会被采用
            if self.secure
                && let Some(alt) = self.alt_svc.clone()
            {
                let name = HeaderName::from_raw(Bytes::from_static(b"alt-svc"));
                if !resp.headers().contains(&name) {
                    resp.headers_mut().append(name, alt);
                }
            }

            if let Some(slot) = upgrade_slot {
                // 升级请求：要么取回 socket 写出错误响应，要么已被 Handler 消费
                let mut guard = slot.lock().await;
                if let Some(mut io) = guard.take() {
                    write_response(&mut io, &mut resp, &ctx, cfg.write_timeout).await;
                }
                return;
            }

            match self.io.as_mut() {
                Some(io) => {
                    // 响应可主动要求关闭（如报体超限拦截、流中途出错）
                    let want_close = resp.must_close_connection();
                    let prepared = write_response(io, &mut resp, &ctx, cfg.write_timeout).await;
                    if prepared.must_close || !keep_alive || want_close {
                        return;
                    }
                }
                None => return,
            }

            if shutdown.is_draining() {
                return;
            }
        }
    }

    /// 直连对端是否在 `proxy_protocol_trusted` 里（决定要不要读 PROXY 头）。
    ///
    /// 判定的是 **socket 对端**，不是头里自称的地址——否则一个不可信来源只要先写
    /// `PROXY TCP4 10.0.0.1 ...` 就能让自己变成"可信来源"。v4-mapped 先归一化，
    /// 双栈 socket 交上来的 `::ffff:10.1.2.3` 必须能命中写给 v4 的网段。
    fn proxy_peer_is_trusted(&self, cfg: &ServerConfig) -> bool {
        let peer = xorevia_core::util::addr::normalize_mapped(self.peer.ip());
        cfg.proxy_protocol_trusted
            .iter()
            .any(|net| net.contains(peer))
    }

    /// 读并剥掉连接开头的 PROXY protocol 头。
    ///
    /// **只对可信直连对端调用**（见 [`Conn::proxy_peer_is_trusted`]）。
    ///
    /// 成功时把 `self.peer` 换成头里声明的源地址。失败**绝不降级**：没有头/头非法
    /// 一律 400 关连接，因为"放过去"等价于允许任意客户端自称任意 IP。
    ///
    /// 注意：这里换的是**权威地址**，不会顺带把 `trust_proxy` 置真——那会让下游
    /// 丢掉这个权威值、转去读可伪造的 `X-Forwarded-For`（第九轮 T-1）。
    async fn consume_proxy_protocol(
        &mut self,
        cfg: &ServerConfig,
        head_deadline: Instant,
    ) -> Result<(), StatusCode> {
        loop {
            match xorevia_core::util::proxy_protocol::parse(&self.buf[..]) {
                xorevia_core::util::proxy_protocol::ProxyProtocol::Complete {
                    src, consumed, ..
                } => {
                    self.buf.advance(consumed);
                    if let Some(src) = src {
                        // PROXY 头里的地址是"自称"，与 X-Forwarded-For 同级：
                        // 允许它把直连对端改成回环，等于让任意能连上端口的客户端
                        // 用一行 `PROXY TCP4 127.0.0.1 ...` 架空 /api/panel/** 与
                        // /api/mcp 的回环闸。与 realip 的"回环值不还原"同口径，
                        // 归一化 v4-mapped 后拒绝（fail-closed）。
                        if xorevia_core::util::addr::normalize_mapped(src.ip()).is_loopback() {
                            return Err(StatusCode::BAD_REQUEST);
                        }
                        self.peer = src;
                        // 即便这里已经拒绝"自称回环"，仍记下"对端来自 PROXY 头"：
                        // 面板/MCP 的回环闸只认 socket 直连，内嵌宿主没有配置层
                        // 的互斥检查，必须在运行时据此彻底拒绝运维端点。
                        self.proxy_rewritten = true;
                    }
                    self.proxy_done = true;
                    return Ok(());
                }
                xorevia_core::util::proxy_protocol::ProxyProtocol::Invalid(_) => {
                    return Err(StatusCode::BAD_REQUEST);
                }
                xorevia_core::util::proxy_protocol::ProxyProtocol::Incomplete => {
                    // 单次读仍受 read_timeout 约束，同时用不刷新的累计 deadline
                    // 压顶：每收一字节就重开 read_timeout 的 slowloris 在这里被收口。
                    let begun = !self.buf.is_empty();
                    let dur = match head_deadline_window(
                        cfg.read_timeout,
                        begun,
                        head_deadline,
                        Instant::now(),
                    ) {
                        Some(d) => d,
                        None => return Err(StatusCode::REQUEST_TIMEOUT),
                    };
                    match self.fill(dur).await {
                        Ok(n) if n > 0 => {}
                        _ => return Err(StatusCode::BAD_REQUEST),
                    }
                }
            }
        }
    }

    /// 明文的 h2c prior knowledge 探测：对端是否直接以 HTTP/2 连接前言开头。
    ///
    /// 返回值语义：`true` 表示该连接已经交给 h2（或已结束），调用方应直接 `return`；
    /// `false` 表示确定不是 h2，继续走 HTTP/1.1 解析。
    #[cfg(feature = "h2")]
    async fn try_h2_prior_knowledge<D: Dispatcher>(
        &mut self,
        cfg: &ServerConfig,
        disp: &Arc<D>,
        shutdown: &Shutdown,
        head_deadline: tokio::time::Instant,
    ) -> bool {
        use xorevia_h2::PrefaceMatch;
        loop {
            match xorevia_h2::preface_state(&self.buf[..]) {
                PrefaceMatch::Mismatch => return false,
                PrefaceMatch::Complete => {
                    let Some(io) = self.io.take() else {
                        return true;
                    };
                    // 前言字节已经读进来了，回填给 h2 的读半，避免二次等待
                    let prefix = self.buf.split().freeze();
                    let _ = super::h2::serve(
                        xorevia_h2::PrefixedIo::new(prefix, io),
                        super::h2::Connection {
                            peer: self.peer,
                            local: self.local,
                            serial: self.serial,
                            secure: self.secure,
                            proxy_rewritten: self.proxy_rewritten,
                        },
                        disp.clone(),
                        cfg,
                        shutdown,
                        xorevia_h2::Start::Preface,
                    )
                    .await;
                    return true;
                }
                // 24 字节前言每收一字节都重起 read_timeout 会让客户端以
                // "每 29 秒一字节"把连接钉住十几分钟；与头部阶段共用同一条
                // 累计 head_deadline，单次读仍受 read_timeout 约束，取两者更小。
                PrefaceMatch::Incomplete => {
                    match timeout_at(head_deadline, self.fill(cfg.read_timeout)).await {
                        Ok(Ok(0)) | Ok(Err(_)) | Err(_) => return true,
                        Ok(Ok(_)) => continue,
                    }
                }
            }
        }
    }

    /// 冻结头部字节（去掉前导空行），缓冲区剩余部分留给报体/下一个请求。
    fn freeze_head(&mut self, head_len: usize) -> Bytes {
        let mut part = self.buf.split_to(head_len);
        while part.len() >= 2 && part[0] == b'\r' && part[1] == b'\n' {
            part.advance(2);
        }
        part.freeze()
    }

    /// 追加读取数据。返回新增字节数（0 表示对端关闭）。
    async fn fill(&mut self, dur: Duration) -> Result<usize, Phase> {
        let io = match self.io.as_mut() {
            Some(io) => io,
            None => return Err(Phase::Gone),
        };
        if self.buf.capacity() - self.buf.len() < 4096 {
            self.buf.reserve(8 * 1024);
        }
        match timeout(dur, io.read_buf(&mut self.buf)).await {
            Ok(Ok(n)) => Ok(n),
            Ok(Err(_)) => Err(Phase::Io),
            Err(_) => Err(Phase::Timeout),
        }
    }

    /// 读取恰好 `want` 字节。
    async fn read_fixed(&mut self, want: usize, cfg: &ServerConfig, deadline: Instant) -> BodyRead {
        if want == 0 {
            return BodyRead::Ok(Bytes::new());
        }
        let mut out: Vec<u8> = Vec::with_capacity(std::cmp::min(want, 1 << 16));
        let io = match self.io.as_mut() {
            Some(io) => io,
            None => return BodyRead::Closed,
        };

        // 1) 先消费缓冲区中已有的字节
        let avail = std::cmp::min(self.buf.len(), want);
        if avail > 0 {
            out.extend_from_slice(&self.buf[..avail]);
            self.buf.advance(avail);
        }

        // 2) 不足则精确读剩余量：既不按声明量预分配，也不把超过 want 的
        //    可写区间交给一次 read（见 `read_exact_capped` 的说明）。
        match read_exact_capped(io, &mut out, want, cfg.read_timeout, deadline).await {
            ExactRead::Done => BodyRead::Ok(Bytes::from(out)),
            ExactRead::Closed => BodyRead::Closed,
            ExactRead::Io => BodyRead::Io,
            ExactRead::Timeout => BodyRead::Timeout,
        }
    }

    /// 读取一行（必须 CRLF 结尾，返回值不含 CRLF）。
    ///
    /// 所有调用点都是 chunked 分帧行（尺寸行 / 块尾 / trailer）：头部解析在
    /// `scan_head` 已拒绝裸 LF，这里若容忍裸 LF，整条裸 LF 分帧的 chunked
    /// 报体会被接受——与对 CRLF 严格的对端产生分帧口径差（走私前置条件）。
    async fn read_line(
        &mut self,
        max_len: usize,
        cfg: &ServerConfig,
        deadline: Instant,
    ) -> Result<Vec<u8>, BodyRead> {
        let io = match self.io.as_mut() {
            Some(io) => io,
            None => return Err(BodyRead::Closed),
        };
        loop {
            if let Some(rel) = memchr::memchr(b'\n', &self.buf[..]) {
                if rel == 0 || self.buf[rel - 1] != b'\r' {
                    return Err(BodyRead::Malformed("chunked 行必须以 CRLF 结尾"));
                }
                let line_len = rel - 1;
                if line_len > max_len {
                    self.buf.advance(rel + 1);
                    return Err(BodyRead::Malformed("行长度超限"));
                }
                let line = self.buf[..line_len].to_vec();
                self.buf.advance(rel + 1);
                return Ok(line);
            }
            if self.buf.len() > max_len {
                return Err(BodyRead::Malformed("行长度超限"));
            }
            if self.buf.capacity() - self.buf.len() < 4096 {
                self.buf.reserve(8 * 1024);
            }
            // 与定长报体共用请求级累计 deadline：逐行 drip 也不能无限续命。
            let dur = match head_deadline_window(cfg.read_timeout, true, deadline, Instant::now()) {
                Some(d) => d,
                None => return Err(BodyRead::Timeout),
            };
            match timeout(dur, io.read_buf(&mut self.buf)).await {
                Ok(Ok(0)) => return Err(BodyRead::Closed),
                Ok(Ok(_)) => continue,
                Ok(Err(_)) => return Err(BodyRead::Io),
                Err(_) => return Err(BodyRead::Timeout),
            }
        }
    }

    /// 读取 chunked 报体。
    async fn read_chunked(&mut self, cfg: &ServerConfig, deadline: Instant) -> BodyRead {
        let mut out: Vec<u8> = Vec::new();
        loop {
            let line = match self.read_line(1024, cfg, deadline).await {
                Ok(l) => l,
                Err(r) => return r,
            };
            let size = match parser::parse_chunk_size(&line) {
                Ok(s) => s,
                Err(_) => return BodyRead::Malformed("chunked 长度行非法"),
            };
            if size == 0 {
                // 结尾：消费 trailer 行直到空行。trailer 总量必须封顶：
                // 没有上限的话，`0\r\n` 之后的垃圾行可以无限续写（每行都在
                // read_timeout 内送达，计时器每次刷新），单个请求就能
                // 无限期钉死一条连接任务并无限吸收带宽
                let mut trailer_bytes = 0usize;
                loop {
                    match self.read_line(cfg.max_line_bytes, cfg, deadline).await {
                        Ok(l) if l.is_empty() => break,
                        Ok(l) => {
                            trailer_bytes += l.len() + 2;
                            if trailer_bytes > 16 * 1024 {
                                return BodyRead::Malformed("chunked trailer 超限");
                            }
                        }
                        Err(r) => return r,
                    }
                }
                break;
            }
            // u64 全程比较：size 可达 u64::MAX，`out.len() + size as usize`
            // 在 64 位平台会加法回绕——回绕通过检查后 read_fixed 的
            // reserve 触发 capacity overflow panic（远程可触发的 panic）
            if size > (cfg.max_body_bytes - out.len()) as u64 {
                return BodyRead::TooLarge;
            }
            let data = match self.read_fixed(size as usize, cfg, deadline).await {
                BodyRead::Ok(b) => b,
                other => return other,
            };
            out.extend_from_slice(&data);
            // 帧后必须紧跟 CRLF（read_line 读到空行即为该 CRLF）
            match self.read_line(2, cfg, deadline).await {
                Ok(l) if l.is_empty() => {}
                Ok(_) => return BodyRead::Malformed("chunked 帧结束符缺失"),
                Err(r) => return r,
            }
        }
        BodyRead::Ok(Bytes::from(out))
    }

    /// 写出错误响应并结束连接。
    async fn reply_error(&mut self, status: StatusCode, msg: &str, cfg: &ServerConfig) {
        // 协议错误也是"正在写响应"：stub_status 的 writing 不该漏掉错误路径
        let _writing = xorevia_core::stats::begin_writing();
        let level = if status.is_server_error() {
            Level::Warn
        } else {
            Level::Debug
        };
        telemetry::log(
            level,
            "http",
            &format!("协议错误 {status} {msg}（来自 {}）", self.peer),
        );
        let mut resp = AppError::custom(status, msg).into_response();
        let ctx = EncodeCtx {
            req_version: Version::Http11,
            head_only: false,
            keep_alive: false,
        };
        if let Some(io) = self.io.as_mut() {
            write_response(io, &mut resp, &ctx, cfg.write_timeout).await;
            // 协议错误往往发生在“客户端还在发数据”时（超大头部/超长行）：
            // 此时直接关闭会让对端收到 RST 而丢弃刚写出的响应，
            // 所以有限度地读干残留字节再关闭（时间/字节双上限）。
            drain_leftover(io).await;
        }
    }
}

/// 有界排空 socket 残留字节，保证错误响应能被对端读到。
async fn drain_leftover<S>(io: &mut S)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::AsyncReadExt;
    const WINDOW: Duration = Duration::from_millis(80);
    const MAX_DRAIN: usize = 1 << 20;
    // deadline 必须在循环外算一次：若把 80ms 套在每次 read 上，客户端每 79ms
    // 滴一个字节就能把"有界排空"变成数十小时的连接占用（与头部阶段的
    // drip 攻击同一形态）。字节上限继续兜底防止单次大流量写满缓冲。
    let deadline = tokio::time::Instant::now() + WINDOW;
    let mut sink = [0u8; 8 * 1024];
    let mut drained = 0usize;
    while drained < MAX_DRAIN {
        match timeout_at(deadline, io.read(&mut sink)).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
            Ok(Ok(n)) => drained += n,
        }
    }
}

/// 写出一个响应并返回框架决策。
async fn write_response<S: tokio::io::AsyncWrite + Unpin>(
    io: &mut S,
    resp: &mut Response,
    ctx: &EncodeCtx,
    write_timeout: Duration,
) -> encoder::Prepared {
    let version = resp.version_override().unwrap_or(ctx.req_version);
    let mut prepared = encoder::prepare(resp, ctx);
    let head = encoder::build_head(resp, version);
    let body = std::mem::replace(resp.body_mut(), Body::Empty);
    let framing = prepared.framing;
    match timeout(
        write_timeout,
        encoder::write(io, body, head, framing, ctx.head_only),
    )
    .await
    {
        Ok(Ok(_)) => prepared,
        // 写失败/超时：连接不可再复用
        Ok(Err(_)) | Err(_) => {
            prepared.must_close = true;
            prepared
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 两个 knob 故意取可区分的值，这样"取 min"的老实现一定会被断言抓到
    fn cfg() -> ServerConfig {
        ServerConfig {
            read_timeout: Duration::from_millis(200),
            keepalive_idle: Duration::from_secs(60),
            max_keepalive_requests: 5,
            ..ServerConfig::default()
        }
    }

    #[test]
    fn idle_wait_is_governed_by_keepalive_idle_alone() {
        let c = cfg();
        // 已服务过请求、缓冲区为空 = keep-alive 空闲期：只看 keepalive_idle，超时静默关闭
        assert_eq!(read_window(1, false, &c), (Duration::from_secs(60), true));
        // 首请求（还没服务过任何请求）不算空闲：由 read_timeout 兜底并回 408
        assert_eq!(
            read_window(0, false, &c),
            (Duration::from_millis(200), false)
        );
    }

    #[test]
    fn half_received_request_is_bounded_by_read_timeout() {
        let c = cfg();
        // 已经收到字节 = 半截请求：必须换回 read_timeout，否则"每 59 秒发 1 字节"
        // 的客户端能把空闲窗口无限延长
        assert_eq!(
            read_window(3, true, &c),
            (Duration::from_millis(200), false)
        );
    }

    #[test]
    fn idle_window_is_never_clamped_by_read_timeout() {
        // 钉住历史缺陷：min(keepalive_idle, read_timeout) 会让 65s 默认值实际变成 30s
        let c = cfg();
        let (dur, idle_exit) = read_window(2, false, &c);
        assert_eq!(dur, c.keepalive_idle);
        assert!(dur > c.read_timeout);
        assert!(idle_exit);
    }

    #[test]
    fn head_phase_has_a_total_deadline_that_per_byte_reads_cannot_reset() {
        let mut c = cfg();
        c.header_timeout = Duration::from_millis(500);
        let now = Instant::now();
        let deadline = now + c.header_timeout;
        // 头部刚开始：单次读窗口仍是 read_timeout
        assert_eq!(
            head_deadline_window(c.read_timeout, true, deadline, now),
            Some(Duration::from_millis(200))
        );
        // 慢速 drip 到第 450ms：本次读窗口必须被压到剩余 50ms，
        // 而不是"又收到一个字节 → 重新发 200ms"（旧 slowloris 行为）
        let later = now + Duration::from_millis(450);
        assert_eq!(
            head_deadline_window(c.read_timeout, true, deadline, later),
            Some(Duration::from_millis(50))
        );
        let expired = now + Duration::from_millis(501);
        assert_eq!(
            head_deadline_window(c.read_timeout, true, deadline, expired),
            None,
            "总时限到点必须回 408 并关闭，不能继续等下一个字节"
        );
        // 空闲 keep-alive 不受累计上限影响：仍是 keepalive_idle 单独决定
        assert_eq!(
            head_deadline_window(c.keepalive_idle, false, deadline, expired),
            Some(c.keepalive_idle)
        );
    }

    #[tokio::test]
    async fn drain_leftover_stops_at_the_cumulative_deadline() {
        use tokio::io::AsyncWriteExt;

        // 旧实现把 80ms 套在每次 read 上：对端每 20ms 滴一个字节就能
        // 把"有界排空"拖成 64*20ms = 1.28s，足以钉住连接名额。
        let (mut read_half, mut write_half) = tokio::io::duplex(1024);
        let writer = tokio::spawn(async move {
            for _ in 0..64 {
                if write_half.write_all(b"x").await.is_err() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        });
        let started = Instant::now();
        drain_leftover(&mut read_half).await;
        writer.abort();
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "排空必须在 80ms 累计窗口内结束，实际 {:?}",
            started.elapsed()
        );
    }

    #[tokio::test]
    async fn exact_reader_never_swallows_the_next_pipelined_request() {
        use tokio::io::AsyncWriteExt;

        let want = 200 * 1024; // 足以让 Vec::reserve 的几何增长超过 want
        let (mut client, mut server) = tokio::io::duplex(1024 * 1024);
        let writer = tokio::spawn(async move {
            let mut payload = vec![b'A'; want];
            payload.extend_from_slice(b"NEXT");
            client.write_all(&payload).await.expect("写入");
            tokio::time::sleep(Duration::from_secs(2)).await;
        });
        let mut out = Vec::with_capacity(1 << 16);
        let far_future = Instant::now() + Duration::from_secs(60);
        assert!(matches!(
            read_exact_capped(&mut server, &mut out, want, Duration::from_secs(2), far_future)
                .await,
            ExactRead::Done
        ));
        assert_eq!(out.len(), want, "报体必须恰好是声明的字节数");
        let mut tail = [0u8; 4];
        server
            .read_exact(&mut tail)
            .await
            .expect("后续请求字节仍应留在线上");
        assert_eq!(&tail, b"NEXT", "流水线请求的字节不能被前一个报体吞掉");
        writer.abort();
    }

    #[tokio::test]
    async fn body_read_respects_the_cumulative_deadline() {
        use tokio::io::AsyncWriteExt;

        // 每次 read_timeout 很长（10s），但请求级 deadline 只有 60ms。
        // 客户端慢慢滴 1 字节——单次看永远不超时，累计必须在 deadline 处收口。
        let want = 16usize;
        let (mut client, mut server) = tokio::io::duplex(1024);
        let writer = tokio::spawn(async move {
            for _ in 0..4 {
                client.write_all(b"x").await.expect("写入");
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            // 保持连接打开，不做 EOF
            tokio::time::sleep(Duration::from_secs(2)).await;
        });
        let deadline = Instant::now() + Duration::from_millis(60);
        let mut out = Vec::new();
        let started = Instant::now();
        let result = read_exact_capped(
            &mut server,
            &mut out,
            want,
            Duration::from_secs(10),
            deadline,
        )
        .await;
        assert!(
            matches!(result, ExactRead::Timeout),
            "慢速 drip 必须在累计 deadline 处超时，实际 {result:?}"
        );
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "不能退化成等单次 read_timeout（10s）"
        );
        writer.abort();
    }

    #[tokio::test]
    async fn body_read_with_expired_deadline_times_out_immediately() {
        // 头部已经耗尽预算时，报体阶段不能再拿到一个新的完整 read_timeout。
        let (_client, mut server) = tokio::io::duplex(1024);
        let mut out = Vec::new();
        let past = Instant::now() - Duration::from_secs(1);
        let started = Instant::now();
        let result = read_exact_capped(&mut server, &mut out, 8, Duration::from_secs(10), past).await;
        assert!(matches!(result, ExactRead::Timeout));
        assert!(
            started.elapsed() < Duration::from_millis(200),
            "已过期的 deadline 必须立即返回"
        );
    }

    #[test]
    fn connection_is_reused_until_the_cap() {
        let c = cfg();
        // cap = 5：第 1..4 个请求后可复用，第 5 个（served == cap）必须收尾
        for served in 1..5u64 {
            assert!(
                may_keep_alive(true, served, c.max_keepalive_requests),
                "served={served} 时应继续复用"
            );
        }
        assert!(!may_keep_alive(true, 5, c.max_keepalive_requests));
        assert!(!may_keep_alive(true, 6, c.max_keepalive_requests));
        // 客户端自己要求关闭时也关
        assert!(!may_keep_alive(false, 1, c.max_keepalive_requests));
        // 0 按 1 处理：不允许"配 0 就把 keep-alive 整个关掉"的隐式语义
        assert!(!may_keep_alive(true, 1, 0));
    }
}

/// h2c 接线测试：明文连接上 "prior knowledge / Upgrade / 仍是 HTTP/1.1" 三条路径。
///
/// 单独放一个模块是为了整块挂在 `h2` feature 上：未编译协议层时这些测试不该存在。
#[cfg(all(test, feature = "h2"))]
mod h2c_tests {
    use std::net::SocketAddr;
    use std::sync::Arc;

    use bytes::Bytes;
    use xorevia_core::context::BoxFuture;
    use xorevia_core::http::{Body, Method, Request, Response, StatusCode};
    use xorevia_h2::frame::{self, FrameType, PREFACE, Settings, flag};
    use xorevia_h2::hpack::{Decoder, Encoder, Field};
    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};

    use super::serve;
    use crate::Dispatcher;
    use crate::config::ServerConfig;
    use crate::shutdown::Shutdown;

    struct Echo;

    impl Dispatcher for Echo {
        type State = ();

        fn dispatch(&self, req: Request, _state: ()) -> BoxFuture<'static, Response> {
            Box::pin(async move {
                assert_eq!(req.method(), &Method::Get);
                Response::builder()
                    .status(StatusCode::OK)
                    .body(Body::Fixed(Bytes::from_static(b"h2c")))
            })
        }

        fn state(&self) {}
    }

    fn peer() -> SocketAddr {
        "127.0.0.1:5555".parse().unwrap()
    }

    fn cfg() -> ServerConfig {
        ServerConfig::default().with_http2(true)
    }

    fn spawn_server(server: tokio::io::DuplexStream) -> tokio::task::JoinHandle<()> {
        let cfg = Arc::new(cfg());
        let shutdown = Shutdown::new();
        tokio::spawn(async move {
            let p = peer();
            serve(server, p, p, cfg, Arc::new(Echo), shutdown, false).await;
        })
    }

    fn frame_bytes(kind: FrameType, flags: u8, id: u32, payload: &[u8]) -> Vec<u8> {
        let mut buf = Vec::new();
        frame::write_frame(&mut buf, kind, flags, id, payload);
        buf
    }

    fn headers_block(fields: &[(&str, &str)]) -> Vec<u8> {
        let mut enc = Encoder::new();
        let fs = fields
            .iter()
            .map(|(n, v)| Field::new(n.as_bytes().to_vec(), v.as_bytes().to_vec()))
            .collect::<Vec<_>>();
        enc.encode(&fs, true).as_bytes().to_vec()
    }

    /// 读一个帧：返回 (类型字节, flags, stream_id, 负载)。
    async fn read_frame<R: AsyncRead + Unpin>(rd: &mut R) -> (u8, u8, u32, Vec<u8>) {
        let mut head = [0u8; 9];
        rd.read_exact(&mut head).await.expect("读帧头失败");
        let len = ((head[0] as usize) << 16) | ((head[1] as usize) << 8) | head[2] as usize;
        let mut body = vec![0u8; len];
        rd.read_exact(&mut body).await.expect("读帧体失败");
        (
            head[3],
            head[4],
            u32::from_be_bytes([head[5], head[6], head[7], head[8]]) & 0x7fff_ffff,
            body,
        )
    }

    /// 读到流 `id` 的响应结束，顺便跳过 SETTINGS/PING 等连接级帧。
    async fn read_reply<R: AsyncRead + Unpin>(rd: &mut R, id: u32) -> (u16, Vec<u8>) {
        let mut dec = Decoder::new();
        let mut status = None;
        let mut body = Vec::new();
        loop {
            let (kind, flags, sid, payload) =
                tokio::time::timeout(std::time::Duration::from_secs(5), read_frame(rd))
                    .await
                    .expect("等响应超时");
            match (kind, sid) {
                (0x1, s) if s == id => {
                    // HEADERS（服务端不会带 PADDED/PRIORITY）
                    for f in dec
                        .decode_bytes(&payload)
                        .unwrap_or_else(|_| panic!("响应头 HPACK 解码失败"))
                    {
                        if f.name == b":status" {
                            status = String::from_utf8_lossy(&f.value).parse().ok();
                        }
                    }
                }
                (0x0, s) if s == id => {
                    body.extend_from_slice(
                        frame::data_payload(flags, &payload)
                            .unwrap_or_else(|_| panic!("响应 DATA 解码失败")),
                    );
                }
                (0x7, _) => panic!("收到 GOAWAY"),
                _ => {}
            }
            if flags & flag::END_STREAM != 0 && sid == id {
                return (status.expect("响应缺少 :status"), body);
            }
        }
    }

    fn client_settings() -> Vec<u8> {
        let mut buf = Vec::new();
        Settings::default().write(&mut buf, false);
        buf
    }

    #[tokio::test]
    async fn prior_knowledge_is_dispatched_to_h2() {
        let (mut client, server) = tokio::io::duplex(256 * 1024);
        spawn_server(server);

        client.write_all(PREFACE).await.unwrap();
        client.write_all(&client_settings()).await.unwrap();
        let block = headers_block(&[
            (":method", "GET"),
            (":path", "/"),
            (":scheme", "http"),
            (":authority", "example.com"),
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

        let (status, body) = read_reply(&mut client, 1).await;
        assert_eq!(status, 200);
        assert_eq!(body, b"h2c");
    }

    #[tokio::test]
    async fn upgrade_h2c_switches_and_serves_stream_one() {
        let (mut client, server) = tokio::io::duplex(256 * 1024);
        spawn_server(server);

        client
            .write_all(
                b"GET /up HTTP/1.1\r\nHost: example.com\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: \r\n\r\n",
            )
            .await
            .unwrap();

        // 先读到 101 响应头（逐字节直到空行，避免把后续 h2 帧吞进来）
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            let mut b = [0u8; 1];
            client.read_exact(&mut b).await.unwrap();
            head.push(b[0]);
        }
        let text = String::from_utf8_lossy(&head);
        assert!(text.starts_with("HTTP/1.1 101"), "实际: {text}");
        assert!(text.to_ascii_lowercase().contains("upgrade: h2c"));

        // 升级后客户端照常发连接前言与 SETTINGS；流 1 的请求已由 1.1 报文提供
        client.write_all(PREFACE).await.unwrap();
        client.write_all(&client_settings()).await.unwrap();

        let (status, body) = read_reply(&mut client, 1).await;
        assert_eq!(status, 200);
        assert_eq!(body, b"h2c");
    }

    #[tokio::test]
    async fn plain_http11_request_still_takes_the_http11_path() {
        let (mut client, server) = tokio::io::duplex(256 * 1024);
        spawn_server(server);

        client
            .write_all(b"GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut out = Vec::new();
        client.read_to_end(&mut out).await.unwrap();
        let text = String::from_utf8_lossy(&out);
        assert!(text.starts_with("HTTP/1.1 200"), "实际: {text}");
        assert!(text.ends_with("h2c"), "报体应与 h2 路径一致: {text}");
    }
}
