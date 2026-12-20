//! HTTP/3 与框架的薄适配层：UDP 监听、每对端连接任务、`Dispatcher` 适配与 `Alt-Svc`。
//!
//! 分层与 HTTP/2 完全对称：协议细节在 `xorevia-h3`（QUIC/QPACK/HTTP/3 帧），这里只负责
//! "包怎么收、事件怎么转、响应怎么分片发出去"。请求扩展（`PeerInfo`/`TlsEstablished`）
//! 与在途计数在这一层补齐，保证 h1/h2/h3 三条协议下业务看到的环境一致。
//!
//! ## 路由选择（首版约束）
//!
//! 按**对端 SocketAddr** 路由到连接任务：QUIC 的一个 UDP 四元组就是一条连接，
//! 而本实现的 QUIC 明确关闭连接迁移（`disable_active_migration`），因此
//! `(ip, port)` 足以唯一标识一条连接，不需要维护 CID 表。
//! 代价是：客户端换源端口重连会被当作新连接（QUIC 语义下本来就是新连接）。
//!
//! ## 与 nginx 对齐的取舍
//!
//! - **同一端口**：TCP 监听 `:443` 时 UDP 也绑 `:443`（nginx `listen ... quic` 的惯例）；
//!   端口写 0 时用 TCP 实际分配到的端口，保证 `Alt-Svc` 宣告的端口真实可达。
//! - **只服务 TLS 端点**：QUIC 强制 TLS 1.3，明文端点不绑 UDP；h3 连接的 ALPN
//!   由 `TlsAcceptor::quic_config()` 收窄为 `h3`，与 TCP 的 h2/1.1 不串台。
//! - **排空**：收到关闭信号后先发 GOAWAY（不再承诺新流），已开的请求继续服务，
//!   在途归零或 2s 宽限到期后 `H3_NO_ERROR` 关闭（对应 nginx 的优雅退出）。
//! - **响应报体全部按 16KB 分片发送**：`Fixed`/`File`/`Stream`/`Empty` 都支持；文件按
//!   16KB 读，流式报体用非阻塞 `try_recv` 拉取，背压同时受 `send_backlog` 与业务通道
//!   容量约束；上游通道报错时只 `RESET_STREAM` 该请求流。请求方向的大报体由
//!   `xorevia-h3` 转成 `Body::Stream` 后交给业务，这里不额外缓冲。

use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use tokio::io::{AsyncReadExt, AsyncSeekExt};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::time::{MissedTickBehavior, timeout};

use xorevia_core::context::{PeerInfo, TlsEstablished};
use xorevia_core::error::AppError;
use xorevia_core::http::headers::HeaderName;
use xorevia_core::http::{Body, BodyChunk, IntoResponse, Method, Response, StatusCode};
use xorevia_h3::ErrorCode;
use xorevia_h3::frame as h3frame;
use xorevia_h3::h3::{self, Event as H3Event, H3Config, H3Error};
use xorevia_h3::quic::{self, QuicConfig};
use xorevia_telemetry::{self as telemetry, Level};
use xorevia_tls::TlsAcceptor;

use super::Dispatcher;
use super::config::ServerConfig;
use super::shutdown::Shutdown;

/// UDP 接收轮询周期：只为周期性检查排空，取消 `recv_from` 不会丢包（包留在内核缓冲）。
const UDP_POLL: Duration = Duration::from_millis(100);
/// 连接任务的传输节拍：ACK/重传/响应分片的推进粒度。
const TICK: Duration = Duration::from_millis(2);
/// 单个 UDP 数据报的接收缓冲上限（QUIC 常规包 ≤ 1500B，留足余量）。
const MAX_DATAGRAM: usize = 16 * 1024;
/// 一次向流里追加的报体分片。
const BODY_CHUNK: usize = 16 * 1024;
/// 单流待发字节超过它就先不发新数据，等 ACK 把队列消化（背压，避免整段报体驻留内存）。
const BACKLOG_LIMIT: u64 = 256 * 1024;
/// 排空宽限：GOAWAY 之后最多再等这么久。
const DRAIN_GRACE: Duration = Duration::from_secs(2);

/// 绑定并服务一个 HTTP/3 端点（UDP）。
///
/// 调用方保证：`socket` 已绑定到与 TLS 监听相同的端口，且 `cfg.http3 == true`。
pub(crate) async fn listen<D: Dispatcher>(
    socket: UdpSocket,
    cfg_slot: Arc<crate::reload::ConfigSlot>,
    disp: Arc<D>,
    shutdown: Shutdown,
    tls: Arc<TlsAcceptor>,
) {
    let socket = Arc::new(socket);
    // Retry 令牌服务（nginx `quic_retry`）：密钥每次 listen 混合熵生成一次，
    // 重启后旧令牌自然失效（客户端重新走一遍 Retry 即可，无需兼容）。
    let retry_guard = quic::retry::RetryGuard::new_random();
    // 不在启动时快照 TLS 配置：每条新连接都从 `TlsAcceptor` 取当前配置。
    // 证书热更新由 acceptor 内的 RotatingResolver 承载，监听 socket 全程不重建。
    let mut routes: HashMap<SocketAddr, mpsc::Sender<Vec<u8>>> = HashMap::new();
    let (done_tx, mut done_rx) = mpsc::unbounded_channel::<SocketAddr>();
    let mut buf = vec![0u8; MAX_DATAGRAM];

    loop {
        if shutdown.is_draining() && routes.is_empty() {
            return;
        }
        // 每条新 QUIC 连接读当前配置快照：reload 后新连接即见新参数，
        // 在途 QUIC 连接继续用旧快照跑完。
        let cfg = cfg_slot.current();
        tokio::select! {
            // 连接任务结束：清掉已关闭的发送端（未关闭的仍要保留）
            _ = done_rx.recv() => {
                routes.retain(|_, tx| !tx.is_closed());
            }
            recv = timeout(UDP_POLL, socket.recv_from(&mut buf)) => {
                // tokio 的 `recv_from` 返回 `(读到的字节数, 对端地址)`
                let Ok(Ok((n, peer))) = recv else { continue };
                if n == 0 {
                    continue;
                }
                let datagram = buf[..n].to_vec();

                if let Some(tx) = routes.get(&peer) {
                    // 队列满就丢（QUIC 会重传），绝不阻塞整个监听循环
                    let _ = tx.try_send(datagram);
                    continue;
                }
                if shutdown.is_draining() {
                    continue;
                }
                // 检查与自增必须是同一个原子操作：conn_task 是被 spawn 的，
                // 若在任务内部才 +1，一批积压的 Initial 包会在任务被调度前
                // 全部通过 active_conns() 检查，连接对象数量顶穿上限。
                // guard 在监听循环里同步取得，随任务存活到 conn_task 结束。
                let Some(conn_guard) = shutdown.try_conn_guard(cfg.max_connections as u64) else {
                    telemetry::log(
                        Level::Warn,
                        "http3",
                        &format!("QUIC 连接数已达上限 {}，忽略 {peer}", cfg.max_connections),
                    );
                    continue;
                };
                if !is_initial(&datagram) {
                    // 不是 QUIC Initial（例如扫描器发的垃圾包）：不建连接任务
                    continue;
                }

                // ---- Retry 闸门（nginx `quic_retry`，默认关；RFC 9000 §8.1.2）----
                // Initial 带有效令牌 → 放行并按令牌里承诺的 CID 建连；
                // 不带/无效 → 回 Retry（新 SCID + 一次性令牌）并丢弃原报文。
                let mut retry_handshake: Option<(Vec<u8>, Vec<u8>)> = None;
                if cfg.quic_retry {
                    let Ok(header) = quic::packet::parse_long(&datagram, 0) else {
                        continue;
                    };
                    // 令牌校验对着新 Initial 的 DCID（必须等于签发时的 retry SCID）。
                    // 通过则拿到原始 ODCID；失败/缺失一律回 Retry，绝不放行。
                    match retry_guard.validate(
                        header.token,
                        &peer,
                        header.dcid,
                        quic::retry::RetryGuard::now_secs(),
                    ) {
                        Ok(odcid) => {
                            retry_handshake = Some((header.dcid.to_vec(), odcid));
                        }
                        Err(_) => {
                            let rcid = quic::Connection::new_connection_id();
                            send_retry(&socket, &retry_guard, &peer, &header, &rcid).await;
                            continue;
                        }
                    }
                }

                // 每次新建连接读取当前 TLS 配置：`reload_certificates()` 后新 QUIC
                // 连接立即使用新证书，在途连接与 UDP 监听都不受影响。
                let conn = quic::Connection::new(tls.quic_config(), quic_config(&cfg));
                let conn = match retry_handshake {
                    Some((rcid, odcid)) => conn
                        .with_retry_handshake(rcid, odcid)
                        .with_address_validated(true),
                    None => conn,
                };
                let (tx, rx) = mpsc::channel(256);
                let _ = tx.try_send(datagram);
                routes.insert(peer, tx);

                let socket = socket.clone();
                let cfg = cfg.clone();
                let disp = disp.clone();
                let shutdown = shutdown.clone();
                let done = done_tx.clone();
                tokio::spawn(async move {
                    // 额度已在监听循环里占用；guard 随任务存活到连接结束
                    let _guard = conn_guard;
                    conn_task(conn, rx, socket, peer, cfg, disp, shutdown).await;
                    // 通知监听循环回收该对端的路由
                    let _ = done.send(peer);
                });
            }
        }
    }
}

/// 只有长头 Initial 才可能开启一条新连接；其余包交给已有连接处理。
fn is_initial(datagram: &[u8]) -> bool {
    matches!(
        quic::packet::parse_long(datagram, 0),
        Ok(h) if h.ty == quic::PacketType::Initial
    )
}

/// 回一个 Retry 包（RFC 9000 §8.1.2）：新 SCID + 一次性 HMAC 令牌。
///
/// `header` 是客户端 Initial 的长头：其 DCID 就是 ODCID（进伪包 + 令牌），
/// 其 SCID 是 Retry 包头的 DCID（Retry 以客户端的 SCID 寻址）。
async fn send_retry(
    socket: &UdpSocket,
    guard: &quic::retry::RetryGuard,
    peer: &SocketAddr,
    header: &quic::packet::LongHeader<'_>,
    rcid: &[u8],
) {
    let Ok(token) = guard.mint(header.dcid, rcid, peer) else {
        telemetry::log(Level::Warn, "http3", "Retry CID 长度非法，拒绝签发令牌");
        return;
    };
    let mut out = Vec::with_capacity(64 + token.len());
    quic::retry::write_retry(&mut out, header.dcid, header.scid, rcid, &token, 0xf);
    let _ = socket.send_to(&out, peer).await;
    telemetry::log(
        Level::Debug,
        "http3",
        &format!("已回 Retry（rcid={}B, token={}B）给 {peer}", rcid.len(), token.len()),
    );
}

/// 由 `ServerConfig` 派生 QUIC 参数。
///
/// 数值取向与 nginx 的默认量级一致：连接级 16MB、单流 64KB、并发流 100。
/// 流上限按服务端单端口径（h3 的每条请求一条双向流）。
fn quic_config(_cfg: &ServerConfig) -> QuicConfig {
    QuicConfig {
        initial_max_data: 16 << 20,
        initial_stream_window: 64 << 10,
        max_streams: 100,
    }
}

/// 由 `ServerConfig` 派生 HTTP/3 参数：头/报体上限直接复用框架配置。
fn h3_config(cfg: &ServerConfig) -> H3Config {
    H3Config {
        max_field_section_size: cfg.max_head_bytes as u64,
        max_body_bytes: cfg.max_body_bytes,
        ..H3Config::default()
    }
}

/// 一条 QUIC 连接的驱动任务。
async fn conn_task<D: Dispatcher>(
    mut quic: quic::Connection,
    mut rx: mpsc::Receiver<Vec<u8>>,
    socket: Arc<UdpSocket>,
    peer: SocketAddr,
    cfg: Arc<ServerConfig>,
    disp: Arc<D>,
    shutdown: Shutdown,
) {
    // 连接额度由监听循环在 spawn 之前原子占用（见 listen），本任务不重复计数；
    // 若在这里 conn_guard()，检查与自增之间就会留下调度窗口。
    let state = disp.state();
    // 连接级事实：本地侧地址在 UDP 套接字上取一次即可（QUIC 一个四元组一条连接）
    let local = socket.local_addr().unwrap_or(peer);
    let serial = xorevia_core::stats::next_connection_serial();
    let mut requests: u64 = 0;
    let mut h3 = h3::Connection::new(h3_config(&cfg));
    let mut jobs: VecDeque<ResponseJob> = VecDeque::new();
    // GOAWAY 承诺"已处理的最大请求流 ID"：收到请求即抬升
    let mut last_request_id = 0u64;
    let mut last_activity = Instant::now();
    let mut goaway_at: Option<Instant> = None;
    // 0-RTT 拒绝计数：连接层每丢一个 0-RTT 包就 +1；这里只在首次看到时记一条
    // INFO（明确拒绝 early data 是对外可观测的决策，不能只是无声丢弃）
    let mut early_data_reported: u64 = 0;

    let mut tick = tokio::time::interval(TICK);
    tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    // 第一个 tick 立即就绪，跳过它（首包已经在路由阶段塞进来了）
    tick.tick().await;

    // 每条 QUIC 连接上的请求并发派发：业务在独立任务里跑，结果回到本任务编码/发送。
    // 与 h2 的每流任务口径一致；QUIC 的流写入本来就是多路复用，顺序无关。
    let (resp_tx, mut resp_rx) = mpsc::channel::<(u64, bool, Response)>(32);
    // 在途业务闸门（对齐 h2 的 `dispatch_slots`，2026-11-17 审计残余项）：
    // 抢不到许可时直接 RESET_STREAM(H3_REQUEST_REJECTED)，不 spawn 业务任务，
    // 避免大量并发请求把业务/线程池瞬间打满。容量与 h2 默认 max_concurrent_streams
    // 对齐；permit 由 spawn 出的任务持有，任务结束（含响应发送失败）自动归还。
    // 注意：QUIC 流号单调不可复用，单连接请求总数另由 QUIC 层 max_streams 累计封顶，
    // 这道闸门管的是"同时有多少请求在业务里跑"，与那道累计上限互补、不重复。
    const H3_MAX_INFLIGHT: usize = 128;
    let dispatch_slots = Arc::new(tokio::sync::Semaphore::new(H3_MAX_INFLIGHT));

    loop {
        let mut route_closed = false;
        tokio::select! {
            maybe = rx.recv() => {
                match maybe {
                    Some(datagram) => {
                        last_activity = Instant::now();
                        if let Err(e) = quic.on_datagram(&datagram, Instant::now()) {
                            handle_quic_error(&mut quic, e);
                        }
                        let dropped = quic.early_data_dropped();
                        if dropped > early_data_reported {
                            telemetry::log(
                                Level::Info,
                                "http3",
                                &format!(
                                    "{peer} 送来 {dropped} 个 0-RTT 包已拒绝丢弃（early data 未开放），等待 1-RTT 重传"
                                ),
                            );
                            early_data_reported = dropped;
                        }
                    }
                    None => route_closed = true,
                }
            }
            Some((id, head_only, resp)) = resp_rx.recv() => {
                last_activity = Instant::now();
                match make_job(&mut h3, id, head_only, resp, cfg.alt_svc.as_deref()).await {
                    Ok(job) => jobs.push_back(job),
                    Err(e) => handle_h3_error(&mut quic, e, &mut jobs),
                }
            }
            _ = tick.tick() => {}
        }

        // QUIC 事件 → HTTP/3 引擎
        for ev in quic.events() {
            if let Err(e) = h3.on_quic_event(&mut quic, ev) {
                handle_h3_error(&mut quic, e, &mut jobs);
            }
        }

        // HTTP/3 事件 → 业务派发
        for ev in h3.events() {
            match ev {
                H3Event::Request {
                    id,
                    request,
                    too_large,
                } => {
                    last_request_id = last_request_id.max(id);
                    let head_only = *request.method() == Method::Head;
                    if too_large {
                        let resp = AppError::custom(
                            StatusCode::PAYLOAD_TOO_LARGE,
                            "HTTP/3 请求体超出限制",
                        )
                        .into_response();
                        match make_job(&mut h3, id, head_only, resp, cfg.alt_svc.as_deref()).await {
                            Ok(job) => jobs.push_back(job),
                            Err(e) => handle_h3_error(&mut quic, e, &mut jobs),
                        }
                        continue;
                    }
                    // 在途闸门：抢不到许可就拒绝该请求流，绝不 spawn 业务任务。
                    // H3_REQUEST_REJECTED 明确告诉客户端"服务端拒绝、可安全重试"；
                    // 同时 STOP_SENDING 让对端别再往这条流灌报体（双向止流）。
                    let Ok(permit) = Arc::clone(&dispatch_slots).try_acquire_owned() else {
                        let code = ErrorCode::H3_REQUEST_REJECTED.0;
                        quic.stop_sending(id, code);
                        quic.reset_stream(id, code);
                        continue;
                    };
                    xorevia_core::stats::note_request();
                    requests += 1;
                    let mut request = request;
                    request.set_remote_addr(peer);
                    request.extensions_mut().insert(PeerInfo {
                        addr: peer,
                        // QUIC 的连接由 TLS 与传输参数共同约束，不存在 PROXY 头
                        trust_proxy: false,
                    });
                    request
                        .extensions_mut()
                        .insert(xorevia_core::context::ConnectionInfo {
                            local_addr: local,
                            serial,
                            requests,
                        });
                    request
                        .extensions_mut()
                        .insert(xorevia_core::context::ServerName(
                            cfg.server_name.clone().unwrap_or_default(),
                        ));
                    request.extensions_mut().insert(TlsEstablished(true));
                    // 派发到独立任务：同一连接上的多个请求并行处理（与 h2 每流任务一致）。
                    // 响应回来后再由本任务按流编码/发送，保证 QUIC 连接状态的独占访问。
                    let tx = resp_tx.clone();
                    let disp = disp.clone();
                    let state = state.clone();
                    let shutdown2 = shutdown.clone();
                    tokio::spawn(async move {
                        let _in_flight = shutdown2.request_guard();
                        let resp = disp.dispatch(request, state).await;
                        // 许可代表"业务任务在途"，不是"响应已排队"：先归还再入队，
                        // 否则连接任务的响应通道背压会把 128 个槽位全钉住，
                        // 后续流被无谓地 RESET（第三轮审计 H-3）。channel 本身有界。
                        drop(permit);
                        // 连接任务已结束（对端断开/排空）时发送失败，直接丢弃响应
                        let _ = tx.send((id, head_only, resp)).await;
                    });
                }
                H3Event::Cancelled { id } => {
                    jobs.retain(|j| j.id != id);
                }
                // SETTINGS 只做诊断；对端 GOAWAY 表示它不再开新流，本端照常服务已开流
                H3Event::GoAway { .. } | H3Event::Settings(_) => {}
            }
        }

        // 排空：先发 GOAWAY，再等服务已开的流结束
        if shutdown.is_draining() && goaway_at.is_none() {
            h3.send_goaway(&mut quic, last_request_id);
            goaway_at = Some(Instant::now());
        }

        pump_jobs(&mut jobs, &mut quic).await;
        drain_transmit(&mut quic, &socket, peer).await;

        if quic.is_closed() {
            break;
        }
        if route_closed {
            // 监听循环已经不在（通常是整体关闭）：显式关连接，让对端立即知道
            quic.close_app(ErrorCode::H3_NO_ERROR.0, "server shutting down");
            drain_transmit(&mut quic, &socket, peer).await;
            break;
        }
        if let Some(at) = goaway_at
            && ((jobs.is_empty() && h3.open_requests() == 0) || at.elapsed() > DRAIN_GRACE)
        {
            quic.close_app(ErrorCode::H3_NO_ERROR.0, "server shutting down");
            drain_transmit(&mut quic, &socket, peer).await;
            break;
        }
        if last_activity.elapsed() > cfg.keepalive_idle {
            quic.close(quic::error_code::NO_ERROR, "idle timeout");
            drain_transmit(&mut quic, &socket, peer).await;
            break;
        }
    }
}

/// 把 QUIC 层的传输错误映射成"关连接"（AEAD 失败按丢包处理）。
fn handle_quic_error(q: &mut quic::Connection, e: quic::QuicError) {
    match e {
        quic::QuicError::Protocol(msg, code) => q.close(code, msg),
        quic::QuicError::Tls(msg) => q.close(quic::error_code::INTERNAL_ERROR, &msg),
        quic::QuicError::Decrypt => {}
        quic::QuicError::Closed { .. } => {}
    }
}

/// 连接级错误关连接，流级错误只重置那一条请求流（并丢掉它的响应任务）。
fn handle_h3_error(q: &mut quic::Connection, e: H3Error, jobs: &mut VecDeque<ResponseJob>) {
    match e {
        H3Error::Connection { code, msg } => q.close_app(code.0, &msg),
        H3Error::Stream { id, code, .. } => {
            q.reset_stream(id, code.0);
            jobs.retain(|j| j.id != id);
        }
    }
}

/// 响应在发送队列中的形态。
enum JobBody {
    Empty,
    Fixed {
        bytes: Bytes,
        at: usize,
    },
    File {
        file: tokio::fs::File,
        remaining: u64,
        prefix: Option<Bytes>,
    },
    Stream {
        rx: mpsc::Receiver<BodyChunk>,
        /// 上一次从通道取出但还没来得及发完的尾巴（single-chunk 上限 16KB）。
        pending: Option<Bytes>,
    },
}

/// 一条待发送的响应：头部帧先发，报体按 `BODY_CHUNK` 分片（DATA 帧），
/// 最后由 `finish_job` 发 trailers（或空写）并附 FIN。
struct ResponseJob {
    id: u64,
    head: Vec<u8>,
    head_sent: bool,
    /// 头部即结束（HEAD/204/304/空报体）。
    end_on_head: bool,
    body: JobBody,
    /// 末尾 HEADERS 的编码结果（gRPC 的 `grpc-status` 等）；FIN 附在它后面。
    trailers: Option<Vec<u8>>,
    finished: bool,
}

/// 把 `Response` 编码成 HEADERS 帧并准备报体。
///
/// 文件报体在编码前先打开：打开失败要能改成 500，而不是发出一个"头部正常、
/// 报体永远不来"的响应。流式报体保留 `Body::Stream`，由 [`pump_job`] 按块拉取。
async fn make_job(
    h3: &mut h3::Connection,
    id: u64,
    head_only: bool,
    mut resp: Response,
    alt_svc: Option<&str>,
) -> Result<ResponseJob, H3Error> {
    let file_plan = match resp.body() {
        Body::File(f) => Some(f.clone()),
        _ => None,
    };
    let mut opened = None;
    if let Some(file_body) = file_plan {
        let mut file_ok = None;
        // 与 H1/H2 共用已验证句柄入口，避免在写出前按路径重开而跟随替换后的链接。
        if let Ok(mut file) = file_body.open_for_send().await {
            let start = file_body.start;
            let len = file_body.len;
            let prefix = file_body.prefix.clone();
            let mut ok = true;
            if start > 0 {
                use std::io::SeekFrom;
                ok = file.seek(SeekFrom::Start(start)).await.is_ok();
            }
            if ok {
                file_ok = Some((file, len, (!prefix.is_empty()).then_some(prefix)));
            }
        }
        match file_ok {
            Some(v) => opened = Some(v),
            None => {
                resp = AppError::custom(StatusCode::INTERNAL_SERVER_ERROR, "打开响应文件失败")
                    .into_response();
            }
        }
    }

    if let Some(value) = alt_svc {
        let name = HeaderName::from_raw(Bytes::from_static(b"alt-svc"));
        if !resp.headers().contains(&name) {
            resp.headers_mut().append(name, value);
        }
    }

    let enc = h3.encode_response(id, head_only, &mut resp)?;
    // gRPC 的响应 trailer：报体结束后再发一个 HEADERS 帧，FIN 附在它上面。
    // HEAD/204/304 不允许带报体，也就不发 trailers（与 h2 侧同一口径）。
    let trailers = if enc.end_on_head {
        None
    } else {
        let fields: Vec<(Vec<u8>, Vec<u8>)> = resp
            .take_trailers()
            .into_iter()
            .map(|(n, v)| (n.as_bytes().to_vec(), v.to_vec()))
            .collect();
        if fields.is_empty() {
            None
        } else {
            Some(h3.encode_trailers(&fields))
        }
    };
    let body = match (opened, enc.body) {
        (Some((file, remaining, prefix)), _) => JobBody::File {
            file,
            remaining,
            prefix,
        },
        // 头部即结束：报体被框架裁掉，流式通道直接丢弃（业务侧 sender 会收到断开）
        (None, _) if enc.end_on_head => JobBody::Empty,
        (None, Body::Empty) => JobBody::Empty,
        (None, Body::Fixed(bytes)) => JobBody::Fixed { bytes, at: 0 },
        (None, Body::Stream { rx }) => JobBody::Stream { rx, pending: None },
        // 编码阶段已经处理过文件；这里的 File 只是兜底，不应出现
        (None, Body::File(_)) => JobBody::Empty,
    };
    Ok(ResponseJob {
        id,
        head: enc.header_frame,
        head_sent: false,
        end_on_head: enc.end_on_head,
        body,
        trailers,
        finished: false,
    })
}

/// 把一段报体包成 HTTP/3 DATA 帧后写入请求流（FIN 统一由 `finish_job` 收尾）。
fn send_data(quic: &mut quic::Connection, id: u64, data: &[u8]) {
    let mut frame = Vec::with_capacity(data.len() + 8);
    h3frame::write_data(&mut frame, data);
    quic.send_stream_data(id, &frame, false);
}

/// 每个节拍推进所有响应任务；`send_backlog` 高的流先跳过，把通道留给 ACK 回程。
async fn pump_jobs(jobs: &mut VecDeque<ResponseJob>, quic: &mut quic::Connection) {
    // 一个节拍内最多补 8 * 16KB，避免单个大文件把一次循环拖得太久
    for _ in 0..8 {
        let mut progressed = false;
        for job in jobs.iter_mut() {
            if job.finished || quic.send_backlog(job.id) > BACKLOG_LIMIT {
                continue;
            }
            // 流式报体此刻可能没有新块：不算推进，避免空转 8 轮
            progressed |= pump_job(job, quic).await;
        }
        jobs.retain(|j| !j.finished);
        if !progressed {
            break;
        }
    }
}

/// 推进一个响应任务；返回本**次**是否真正产生了可发送数据或结束了该流。
async fn pump_job(job: &mut ResponseJob, quic: &mut quic::Connection) -> bool {
    let mut progressed = false;
    if !job.head_sent {
        quic.send_stream_data(job.id, &job.head, job.end_on_head);
        job.head_sent = true;
        progressed = true;
        if job.end_on_head {
            job.finished = true;
            return true;
        }
    }
    // 报体分片一律不带 FIN：FIN 统一附在 trailers（或空帧）上，这样有 trailers 时
    // 客户端不会把"报体结束"与"末尾 HEADERS"拆成两次语义事件。
    // 每个分片必须包成 HTTP/3 DATA 帧 —— 裸字节会被对端当帧类型解析（互操作实测过）。
    let mut done = false;
    match &mut job.body {
        JobBody::Empty => done = true,
        JobBody::Fixed { bytes, at } => {
            let end = (*at + BODY_CHUNK).min(bytes.len());
            send_data(quic, job.id, &bytes[*at..end]);
            *at = end;
            done = end == bytes.len();
            progressed = true;
        }
        JobBody::File {
            file,
            remaining,
            prefix,
        } => {
            if let Some(p) = prefix.take() {
                send_data(quic, job.id, &p);
            }
            if *remaining == 0 {
                done = true;
            } else {
                let want = (*remaining).min(BODY_CHUNK as u64) as usize;
                let mut buf = vec![0u8; want];
                match file.read(&mut buf).await {
                    Ok(n) if n > 0 => {
                        let left = remaining.saturating_sub(n as u64);
                        *remaining = left;
                        send_data(quic, job.id, &buf[..n]);
                        done = left == 0;
                    }
                    _ => {
                        // 读到一半失败：重置这条流（而不是关掉整条连接）
                        quic.reset_stream(job.id, ErrorCode::H3_INTERNAL_ERROR.0);
                        job.finished = true;
                        return true;
                    }
                }
            }
            progressed = true;
        }
        JobBody::Stream { rx, pending } => {
            // 先把上一次没发完的尾巴送出去（单次最多 16KB，保持分片粒度）
            if let Some(buf) = pending.take() {
                let n = buf.len().min(BODY_CHUNK);
                send_data(quic, job.id, &buf[..n]);
                if n < buf.len() {
                    *pending = Some(buf.slice(n..));
                }
                progressed = true;
                if pending.is_some() {
                    // 还有剩余：本次不再拉新块，下一次节拍继续
                    return true;
                }
            }
            match rx.try_recv() {
                Ok(Ok(chunk)) => {
                    if !chunk.is_empty() {
                        let n = chunk.len().min(BODY_CHUNK);
                        send_data(quic, job.id, &chunk[..n]);
                        if n < chunk.len() {
                            *pending = Some(chunk.slice(n..));
                        }
                    }
                    // 空块也视为一次推进，避免通道里连续空块把循环卡住
                    progressed = true;
                }
                Ok(Err(_)) => {
                    // 上游流式报体出错：RESET_STREAM 只终止这一条请求流，
                    // 与 h2 侧"chunked 报体中途失败"的处置口径一致。
                    quic.reset_stream(job.id, ErrorCode::H3_INTERNAL_ERROR.0);
                    job.finished = true;
                    return true;
                }
                Err(mpsc::error::TryRecvError::Empty) => {}
                Err(mpsc::error::TryRecvError::Disconnected) => done = true,
            }
        }
    }
    if done {
        finish_job(job, quic);
    }
    progressed || done
}

/// 报体结束：有 trailers 就先发末尾 HEADERS 再 FIN，否则直接空帧 FIN。
fn finish_job(job: &mut ResponseJob, quic: &mut quic::Connection) {
    match job.trailers.take() {
        Some(t) => quic.send_stream_data(job.id, &t, true),
        None => quic.send_stream_data(job.id, &[], true),
    }
    job.finished = true;
}

/// 把所有可发数据报发给对端；单次节拍有上限，避免饿死入站处理。
async fn drain_transmit(quic: &mut quic::Connection, socket: &UdpSocket, peer: SocketAddr) {
    for _ in 0..64 {
        let Some(datagram) = quic.poll_transmit(Instant::now()) else {
            break;
        };
        if socket.send_to(&datagram, peer).await.is_err() {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn stream_response_is_kept_for_chunked_send() {
        let mut h3 = h3::Connection::new(H3Config::default());
        let (_tx, body) = Body::channel(4);
        let resp = Response::with_status(StatusCode::OK).body(body);
        let job = make_job(&mut h3, 4, false, resp, None)
            .await
            .expect("流式响应应可编码");
        assert!(
            matches!(job.body, JobBody::Stream { .. }),
            "Body::Stream 不能被改写成 500"
        );
    }

    #[tokio::test]
    async fn head_response_drops_stream_body() {
        let mut h3 = h3::Connection::new(H3Config::default());
        let (_tx, body) = Body::channel(4);
        let resp = Response::with_status(StatusCode::OK).body(body);
        let job = make_job(&mut h3, 4, true, resp, None)
            .await
            .expect("HEAD 响应应可编码");
        assert!(job.end_on_head, "HEAD 必须只发头");
        assert!(
            matches!(job.body, JobBody::Empty),
            "HEAD 下流式报体应直接丢弃"
        );
    }
}
