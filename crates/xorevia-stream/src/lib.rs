//! # xorevia-stream：nginx `stream` 模块的 Rust 等价物
//!
//! 四层代理组件：TCP/UDP、upstream 分组与多种均衡、PROXY protocol、
//! `ssl_preread`、TLS 终结/透传、限连限速、access、stream 日志。
//!
//! ## 配置模型
//!
//! 与仓库其它组件一致：**代码即配置**，不解析 nginx.conf。
//!
//! ```
//! use std::net::SocketAddr;
//! use xorevia_stream::{Stream, StreamServer};
//!
//! # async fn demo() -> xorevia_core::Result<()> {
//! let listen: SocketAddr = "127.0.0.1:12345".parse().unwrap();
//! let server = StreamServer::new(listen).proxy_pass("127.0.0.1:9000");
//! let bound = Stream::new().server(server).bind().await?;
//! let addrs = bound.local_addrs();
//! # let _ = addrs;
//! // bound.serve().await?;
//! # Ok(())
//! # }
//! ```
//!
//! ## 与 nginx 的差异（刻意保留）
//!
//! - 没有配置文件/热重载；`StreamServer` 构建后即冻结。
//! - 限连/限速是进程内计数，不跨 worker 共享（与 http 侧同边界）；nginx 用
//!   `limit_conn_zone` / `limit_req_zone` 的共享内存，多 worker 下是全局口径。
//!   若将来要严格对齐，需把 `StreamLimitConn`/`StreamLimitReq` 换成跨进程序列化
//!   （如共享内存或外部 store）；当前按"单进程多线程"模型，语义在同一进程内等价。
//! - 无主动健康检查、无 upstream `zone` 共享内存、无 `slow_start`。被动健康检查
//!   （`max_fails` / `fail_timeout`）与 nginx 开源版一致；主动检查属 NGINX Plus。
//! - UDP 不支持 PROXY protocol / TLS / DTLS（nginx 的 stream UDP 同样不做这些）。
//! - UDP 会话表有每监听上限（`udp_max_sessions`，默认 1024）：nginx 无对应指令，
//!   靠进程 fd 配额兜底；这里做成显式护栏——UDP 源地址可伪造，表满后新源的包
//!   直接丢弃（记 503 日志行），既有会话不受影响。
//! - TLS 不提供 `ssl_verify_client`（mTLS 留待后续）。
//! - `proxy_buffer_size` 决定双向 pump 每个方向的读缓冲；不做 nginx 那种
//!   "preread 缓冲跨 recv 合并"的细节。
//! - 半关闭：任一侧 EOF 后向对端发 FIN，另一方向继续到 EOF（近似
//!   `proxy_half_close on`）；nginx 默认在任一侧关闭时立刻结束整个会话。
//! - 出站 `proxy_protocol` 同时支持 v1/v2；nginx 上游只发 v2，v1 是额外便利。
//!
//! 零 unsafe：所有缓冲/协议解析都在安全 Rust 内完成。

pub mod access;
pub mod config;
pub mod limits;
pub mod log;
pub mod preread;
pub mod proxy_protocol;
#[cfg(feature = "tls")]
pub mod tls;
pub mod upstream;

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream, UdpSocket, lookup_host};
use tokio::sync::{Semaphore, mpsc, watch};
use tokio::task::JoinHandle;
use tokio::time::Instant as DeadlineInstant;

use xorevia_core::error::{AppError, Result};
use xorevia_core::util::proxy_protocol::{ProxyProtocol, V2_MAX_LEN, parse as parse_proxy_protocol};

pub use access::{AccessAction, AccessList, AccessRule, AccessScope};
pub use config::{SniMatcher, SniRoute, StreamServer};
pub use limits::{ConnPermit, StreamLimitConn, StreamLimitReq};
pub use log::{StreamLog, StreamLogFacts, StreamLogFormat};
pub use proxy_protocol::ProxyProtocolVersion;
pub use upstream::{Algorithm, HashKey, Pick, ServerSpec, Upstream};

static NEXT_CONNECTION: AtomicU64 = AtomicU64::new(0);
static START: OnceLock<Instant> = OnceLock::new();

fn next_connection() -> u64 {
    NEXT_CONNECTION.fetch_add(1, Ordering::Relaxed) + 1
}

fn start_instant() -> Instant {
    *START.get_or_init(Instant::now)
}

fn activity_now_ms() -> u64 {
    start_instant().elapsed().as_millis() as u64
}

/// 一组 stream server；`bind()` 同时绑定所有 listen。
pub struct Stream {
    servers: Vec<StreamServer>,
    max_connections: usize,
}

impl Default for Stream {
    fn default() -> Self {
        Self {
            servers: Vec::new(),
            max_connections: 1024,
        }
    }
}

impl Stream {
    pub fn new() -> Stream {
        Stream::default()
    }

    /// 一组监听共享的全局在途连接/会话上限；满载时直接拒绝，不建立等待队列。
    pub fn max_connections(mut self, max: usize) -> Stream {
        self.max_connections = max;
        self
    }

    pub fn server(mut self, server: StreamServer) -> Stream {
        self.servers.push(server);
        self
    }

    /// 绑定全部 `listen`。任一校验/绑定失败都整体失败（不做半启动）。
    pub async fn bind(self) -> Result<BoundStream> {
        if self.servers.is_empty() {
            return Err(AppError::Internal("没有配置任何 stream server".into()));
        }
        if self.max_connections == 0 {
            return Err(AppError::Internal("stream max_connections 不能为 0".into()));
        }
        let slots = Arc::new(Semaphore::new(self.max_connections));
        let mut entries = Vec::with_capacity(self.servers.len());
        for server in self.servers {
            server.validate()?;
            let server = Arc::new(server);
            if server.udp {
                let socket = UdpSocket::bind(server.listen).await.map_err(|e| {
                    AppError::Internal(format!("UDP 监听 {} 失败: {e}", server.listen))
                })?;
                let addr = socket
                    .local_addr()
                    .map_err(|e| AppError::Internal(format!("UDP local_addr 失败: {e}")))?;
                entries.push(BoundEntry {
                    addr,
                    server: server.clone(),
                    kind: BoundKind::Udp(socket),
                });
            } else {
                let listener = TcpListener::bind(server.listen).await.map_err(|e| {
                    AppError::Internal(format!("TCP 监听 {} 失败: {e}", server.listen))
                })?;
                let addr = listener
                    .local_addr()
                    .map_err(|e| AppError::Internal(format!("TCP local_addr 失败: {e}")))?;
                entries.push(BoundEntry {
                    addr,
                    server: server.clone(),
                    kind: BoundKind::Tcp(listener),
                });
            }
        }
        Ok(BoundStream { entries, slots })
    }
}

enum BoundKind {
    Tcp(TcpListener),
    Udp(UdpSocket),
}

struct BoundEntry {
    addr: SocketAddr,
    server: Arc<StreamServer>,
    kind: BoundKind,
}

/// 已绑定的一组监听；`serve()` 进入接受循环。
pub struct BoundStream {
    entries: Vec<BoundEntry>,
    slots: Arc<Semaphore>,
}

impl BoundStream {
    /// 实际监听地址（支持 `:0` 端口，测试用）。
    pub fn local_addrs(&self) -> Vec<SocketAddr> {
        self.entries.iter().map(|e| e.addr).collect()
    }

    /// 一直服务，直到任务被取消。
    pub async fn serve(self) -> Result<()> {
        self.serve_until(std::future::pending::<()>()).await
    }

    /// 服务到 `shutdown` 完成；随后停止接受新连接（在途会话不等待）。
    pub async fn serve_until<F>(self, shutdown: F) -> Result<()>
    where
        F: std::future::Future<Output = ()>,
    {
        let (tx, _rx) = watch::channel(false);
        let slots = Arc::clone(&self.slots);
        let mut handles: Vec<JoinHandle<()>> = Vec::with_capacity(self.entries.len());
        for entry in self.entries {
            let mut stop = tx.subscribe();
            let server = entry.server.clone();
            let addr = entry.addr;
            let handle = match entry.kind {
                BoundKind::Tcp(listener) => {
                    let slots = slots.clone();
                    tokio::spawn(
                        async move { run_tcp(listener, addr, server, slots, &mut stop).await },
                    )
                }
                BoundKind::Udp(socket) => {
                    let slots = slots.clone();
                    tokio::spawn(
                        async move { run_udp(socket, addr, server, slots, &mut stop).await },
                    )
                }
            };
            handles.push(handle);
        }
        shutdown.await;
        let _ = tx.send(true);
        for handle in handles {
            let _ = handle.await;
        }
        Ok(())
    }
}

#[derive(Debug)]
struct AcceptBackoff(Duration);

impl AcceptBackoff {
    fn new() -> Self {
        Self(Duration::from_millis(10))
    }

    fn next_delay(&mut self) -> Duration {
        let delay = self.0;
        self.0 = (self.0 * 2).min(Duration::from_secs(1));
        delay
    }

    fn reset(&mut self) {
        self.0 = Duration::from_millis(10);
    }
}

async fn run_tcp(
    listener: TcpListener,
    listen_addr: SocketAddr,
    server: Arc<StreamServer>,
    slots: Arc<Semaphore>,
    stop: &mut watch::Receiver<bool>,
) {
    let mut backoff = AcceptBackoff::new();
    loop {
        tokio::select! {
            _ = stop.changed() => {
                if *stop.borrow() { break; }
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((socket, peer)) => {
                        backoff.reset();
                        let Ok(permit) = slots.clone().try_acquire_owned() else {
                            let mut facts = base_facts(&server, listen_addr, "TCP");
                            facts.remote_addr = ip_key(peer.ip());
                            facts.remote_port = peer.port();
                            facts.status = 503;
                            finish_log(&server, &mut facts, Instant::now());
                            drop(socket);
                            continue;
                        };
                        let server = server.clone();
                        tokio::spawn(async move { handle_tcp(server, socket, listen_addr, permit).await });
                    }
                    Err(_) => {
                        let delay = backoff.next_delay();
                        tokio::select! {
                            _ = stop.changed() => {
                                if *stop.borrow() { break; }
                            }
                            _ = tokio::time::sleep(delay) => {}
                        }
                    }
                }
            }
        }
    }
}

fn base_facts(server: &StreamServer, addr: SocketAddr, protocol: &'static str) -> StreamLogFacts {
    StreamLogFacts {
        server_addr: addr.ip().to_string(),
        server_port: addr.port(),
        protocol,
        tz_offset_secs: server.tz_offset_secs,
        connection: next_connection(),
        connection_requests: 1,
        ..StreamLogFacts::default()
    }
}

async fn handle_tcp(
    server: Arc<StreamServer>,
    socket: TcpStream,
    listen_addr: SocketAddr,
    _permit: tokio::sync::OwnedSemaphorePermit,
) {
    let started = Instant::now();
    let mut facts = base_facts(&server, listen_addr, "TCP");
    let status = tcp_session(&server, socket, listen_addr, &mut facts).await;
    facts.status = status;
    finish_log(&server, &mut facts, started);
}

async fn tcp_session(
    server: &StreamServer,
    mut socket: TcpStream,
    listen_addr: SocketAddr,
    facts: &mut StreamLogFacts,
) -> u16 {
    let socket_peer = match socket.peer_addr() {
        Ok(peer) => peer,
        Err(_) => return 400,
    };
    facts.remote_addr = ip_key(socket_peer.ip());
    facts.remote_port = socket_peer.port();
    let mut peer = socket_peer;
    let mut prefix = Vec::new();

    // PROXY 头只在 TCP 直连对端可信时才采信（nginx `set_real_ip_from` 同职责）。
    // 否则任意客户端都能发一个 `PROXY TCP4 1.2.3.4 ...` 伪造源 IP，绕过后面的
    // access / limit_conn / limit_req，并把伪造源写进日志与上游信任链。
    // 不可信来源：连 PROXY 头都不读，按普通连接处理（源=直连对端），字节原样转发。
    let proxy_trusted = server
        .proxy_protocol_trusted
        .iter()
        .any(|net| net.contains(socket_peer.ip()));
    if server.proxy_protocol_in && proxy_trusted {
        let deadline = DeadlineInstant::now() + server.proxy_protocol_timeout;
        match read_inbound_proxy_protocol(&mut socket, deadline).await {
            Ok((src, leftover)) => {
                if let Some(src) = src {
                    peer = src;
                    facts.remote_addr = ip_key(src.ip());
                    facts.remote_port = src.port();
                }
                prefix = leftover;
            }
            Err(_) => return 400,
        }
    }

    let key = ip_key(peer.ip());
    let _conn_permit = match &server.limit_conn {
        Some(limit) => match limit.acquire(key.clone()) {
            Some(permit) => Some(permit),
            None => return 503,
        },
        None => None,
    };
    if let Some(limit) = &server.limit_req
        && !limit.check(key.clone())
    {
        return 503;
    }
    if server.access.check(peer.ip()) == AccessAction::Deny {
        return 403;
    }

    if server.ssl_preread {
        // 不是 TLS / 读超时：按明文继续，已读字节由 Prefixed 原样转发
        let deadline = DeadlineInstant::now() + server.preread_timeout;
        if let Ok(Some(hello)) = preread::read_client_hello_until(
            &mut socket,
            &mut prefix,
            server.preread_buffer_size,
            deadline,
        )
        .await
        {
            if let Some(name) = hello.server_name {
                facts.ssl_preread_server_name = name;
            }
            if let Some(proto) = hello.protocol {
                facts.ssl_preread_protocol = proto;
            }
            facts.ssl_preread_alpn_protocols = hello.alpn.join(",");
        }
    }

    // 先克隆再选路：TLS 终结分支会回填 SNI，不能持有 facts 的借用
    let sni_name = facts.ssl_preread_server_name.clone();
    let sni = Some(sni_name.as_str()).filter(|s| !s.is_empty());
    let upstream = server.upstream_for(sni);

    #[cfg(feature = "tls")]
    if let Some(tls) = &server.tls {
        let io = Prefixed::new(socket, std::mem::take(&mut prefix));
        let handshake = tokio::time::timeout(server.ssl_handshake_timeout, tls.accept(io)).await;
        let tls_stream = match handshake {
            Ok(Ok(stream)) => stream,
            Ok(Err(_)) | Err(_) => return 502,
        };
        {
            let (_, conn) = tls_stream.get_ref();
            if let Some(name) = conn.server_name() {
                facts.ssl_server_name = name.to_string();
                if facts.ssl_preread_server_name.is_empty() {
                    facts.ssl_preread_server_name = name.to_string();
                }
            }
            if let Some(version) = conn.protocol_version() {
                facts.ssl_protocol = tls::protocol_label(version).to_string();
            }
        }
        let (mut upstream_stream, pick) =
            match connect_with_retry(server, &upstream, peer, sni).await {
                Some(pair) => pair,
                None => return 502,
            };
        facts.upstream_addr = pick.address().to_string();
        if let Some(version) = server.proxy_protocol_out
            && write_proxy_header(&mut upstream_stream, version, peer, listen_addr)
                .await
                .is_err()
        {
            return 502;
        }
        let mut sent = 0u64;
        let mut received = 0u64;
        let result = pipe(
            tls_stream,
            upstream_stream,
            server.proxy_timeout,
            &mut received,
            &mut sent,
            server.proxy_buffer_size,
        )
        .await;
        facts.bytes_received += received;
        facts.bytes_sent += sent;
        // 大量 TLS 客户端不发 close_notify 就直接断 TCP；rustls 会报 UnexpectedEof，
        // 这在 nginx 里不是上游故障，按正常会话记 200，避免把客户端行为算成 502。
        return match &result {
            Ok(()) => 200,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset
                ) =>
            {
                200
            }
            Err(_) => 502,
        };
    }

    // 明文路径：连接上游（失败按 nginx 的 proxy_next_upstream 语义换下一台）
    let (mut upstream_stream, pick) = match connect_with_retry(server, &upstream, peer, sni).await {
        Some(pair) => pair,
        None => return 502,
    };
    facts.upstream_addr = pick.address().to_string();
    if let Some(version) = server.proxy_protocol_out
        && write_proxy_header(&mut upstream_stream, version, peer, listen_addr)
            .await
            .is_err()
    {
        return 502;
    }

    let client_io = Prefixed::new(socket, std::mem::take(&mut prefix));
    let mut sent = 0u64;
    let mut received = 0u64;
    let result = pipe(
        client_io,
        upstream_stream,
        server.proxy_timeout,
        &mut received,
        &mut sent,
        server.proxy_buffer_size,
    )
    .await;
    facts.bytes_received += received;
    facts.bytes_sent += sent;
    if result.is_ok() { 200 } else { 502 }
}

fn finish_log(server: &StreamServer, facts: &mut StreamLogFacts, started: Instant) {
    facts.session_time_ms = started.elapsed().as_millis() as u64;
    if let Some(log) = &server.access_log {
        log.write(facts);
    }
}

/// 尝试连接 upstream；连接失败记一次被动失败并换下一台（最多一圈）。
async fn connect_with_retry(
    server: &StreamServer,
    upstream: &Upstream,
    peer: SocketAddr,
    sni: Option<&str>,
) -> Option<(TcpStream, Pick)> {
    let attempts = upstream.servers().len().max(1);
    for _ in 0..attempts {
        let pick = upstream.pick(peer, sni)?;
        match dial_tcp(pick.address(), server.proxy_connect_timeout).await {
            Ok(stream) => {
                pick.succeed();
                return Some((stream, pick));
            }
            Err(_) => pick.fail(),
        }
    }
    None
}

async fn dial_tcp(addr: &str, timeout: Duration) -> io::Result<TcpStream> {
    let addr = addr.to_string();
    let connect = async move {
        let mut addrs = lookup_host(&addr).await?;
        let target = addrs
            .next()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "upstream 地址解析为空"))?;
        TcpStream::connect(target).await
    };
    match tokio::time::timeout(timeout, connect).await {
        Ok(result) => result,
        Err(_) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "连接 upstream 超时",
        )),
    }
}

async fn write_proxy_header(
    upstream: &mut TcpStream,
    version: ProxyProtocolVersion,
    src: SocketAddr,
    dst: SocketAddr,
) -> io::Result<()> {
    let header = proxy_protocol::encode(version, src, dst);
    upstream.write_all(&header).await
}

/// 读入站 PROXY 头；返回真实源地址与**已被读进来的剩余字节**（可能是首段业务数据）。
async fn read_inbound_proxy_protocol<R>(
    socket: &mut R,
    deadline: DeadlineInstant,
) -> io::Result<(Option<SocketAddr>, Vec<u8>)>
where
    R: AsyncRead + Unpin,
{
    let mut buf = Vec::with_capacity(64);
    loop {
        match parse_proxy_protocol(&buf) {
            ProxyProtocol::Complete { src, consumed, .. } => {
                let leftover = buf[consumed..].to_vec();
                return Ok((src, leftover));
            }
            ProxyProtocol::Invalid(reason) => {
                return Err(io::Error::new(io::ErrorKind::InvalidData, reason));
            }
            ProxyProtocol::Incomplete => {}
        }
        if buf.len() > V2_MAX_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "PROXY 头超过上限",
            ));
        }
        let mut chunk = [0u8; 128];
        let read = tokio::time::timeout_at(deadline, socket.read(&mut chunk))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "读取 PROXY 头超时"))??;
        if read == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "连接在 PROXY 头之前关闭",
            ));
        }
        buf.extend_from_slice(&chunk[..read]);
    }
}

/// 双向转发；任何方向空闲超过 `idle` 就结束（nginx `proxy_timeout` 的会话空闲口径）。
///
/// `buffer_size` 对应 `proxy_buffer_size`：每个方向各分配一份读缓冲。
async fn pipe<C>(
    client: C,
    upstream: TcpStream,
    idle: Duration,
    received: &mut u64,
    sent: &mut u64,
    buffer_size: usize,
) -> io::Result<()>
where
    C: AsyncRead + AsyncWrite + Unpin,
{
    let (mut client_read, mut client_write) = tokio::io::split(client);
    let (mut upstream_read, mut upstream_write) = tokio::io::split(upstream);

    let activity = Arc::new(AtomicU64::new(activity_now_ms()));
    let received_bytes = Arc::new(AtomicU64::new(0));
    let sent_bytes = Arc::new(AtomicU64::new(0));

    let idle_ms = idle.as_millis().max(1) as u64;
    let outcome = {
        let traffic = async {
            tokio::try_join!(
                pump(
                    &mut client_read,
                    &mut upstream_write,
                    buffer_size,
                    received_bytes.clone(),
                    activity.clone(),
                ),
                pump(
                    &mut upstream_read,
                    &mut client_write,
                    buffer_size,
                    sent_bytes.clone(),
                    activity.clone(),
                ),
            )?;
            Ok::<(), io::Error>(())
        };
        tokio::pin!(traffic);
        loop {
            let now = activity_now_ms();
            let last = activity.load(Ordering::Relaxed);
            let remaining = (last + idle_ms).saturating_sub(now);
            if remaining == 0 {
                break Err(io::Error::new(io::ErrorKind::TimedOut, "proxy_timeout"));
            }
            tokio::select! {
                result = &mut traffic => break result.map(|_| ()),
                _ = tokio::time::sleep(Duration::from_millis(remaining)) => {
                    let last = activity.load(Ordering::Relaxed);
                    if activity_now_ms().saturating_sub(last) >= idle_ms {
                        break Err(io::Error::new(io::ErrorKind::TimedOut, "proxy_timeout"));
                    }
                }
            }
        }
    };
    *received = received_bytes.load(Ordering::Relaxed);
    *sent = sent_bytes.load(Ordering::Relaxed);
    outcome
}

/// 单方向复制：读端 EOF 时向写端发 FIN（半关闭），另一方向继续跑到 EOF 或空闲超时。
async fn pump<R, W>(
    reader: &mut R,
    writer: &mut W,
    buffer_size: usize,
    bytes: Arc<AtomicU64>,
    activity: Arc<AtomicU64>,
) -> io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf = vec![0u8; buffer_size.max(1)];
    loop {
        let n = match reader.read(&mut buf).await {
            Ok(0) => {
                let _ = writer.shutdown().await;
                return Ok(());
            }
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        bytes.fetch_add(n as u64, Ordering::Relaxed);
        activity.store(activity_now_ms(), Ordering::Relaxed);
        writer.write_all(&buf[..n]).await?;
        activity.store(activity_now_ms(), Ordering::Relaxed);
    }
}

impl BoundStream {
    /// 供测试/观测：底层监听数量。
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// 前缀流：先吐出已读字节，再读 socket。用于 ssl_preread / PROXY 头之后不丢数据。
struct Prefixed<S> {
    inner: S,
    prefix: Vec<u8>,
    pos: usize,
}

impl<S> Prefixed<S> {
    fn new(inner: S, prefix: Vec<u8>) -> Prefixed<S> {
        Prefixed {
            inner,
            prefix,
            pos: 0,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Prefixed<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        if this.pos < this.prefix.len() {
            let remaining = &this.prefix[this.pos..];
            let take = remaining.len().min(buf.remaining());
            buf.put_slice(&remaining[..take]);
            this.pos += take;
            if this.pos == this.prefix.len() {
                this.prefix = Vec::new();
                this.pos = 0;
            }
            return std::task::Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Prefixed<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        Pin::new(&mut self.as_mut().get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        Pin::new(&mut self.as_mut().get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        Pin::new(&mut self.as_mut().get_mut().inner).poll_shutdown(cx)
    }
}

// ---------------- UDP ----------------

struct UdpSession {
    id: u64,
    tx: mpsc::Sender<Vec<u8>>,
}

async fn run_udp(
    socket: UdpSocket,
    listen_addr: SocketAddr,
    server: Arc<StreamServer>,
    slots: Arc<Semaphore>,
    stop: &mut watch::Receiver<bool>,
) {
    let socket = Arc::new(socket);
    let sessions: Arc<Mutex<HashMap<SocketAddr, UdpSession>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let mut buf = vec![0u8; server.proxy_buffer_size.max(1024)];
    let session_counter = Arc::new(AtomicU64::new(0));

    loop {
        let received = tokio::select! {
            _ = stop.changed() => {
                if *stop.borrow() { break; }
                continue;
            }
            received = socket.recv_from(&mut buf) => received,
        };
        let (n, client) = match received {
            Ok(pair) => pair,
            Err(_) => continue,
        };
        let payload = buf[..n].to_vec();

        // 已有会话 → 直接投递；发送端关闭说明会话刚结束，走新建
        {
            let mut map = sessions
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(session) = map.get(&client) {
                match session.tx.try_send(payload.clone()) {
                    Ok(()) => continue,
                    Err(mpsc::error::TrySendError::Full(_)) => continue, // UDP 不排队，满即丢
                    Err(mpsc::error::TrySendError::Closed(_)) => {
                        map.remove(&client);
                    }
                }
            }
        }

        let key = ip_key(client.ip());
        if server.access.check(client.ip()) == AccessAction::Deny {
            let mut facts = base_facts(&server, listen_addr, "UDP");
            facts.remote_addr = key;
            facts.remote_port = client.port();
            facts.status = 403;
            let started = Instant::now();
            finish_log(&server, &mut facts, started);
            continue;
        }
        // UDP 会话表上限：走到这里说明是新源（已有会话的包在上面快路径投递了）。
        // UDP 源地址可伪造，每个新源都会占用一个会话（任务 + channel + 上游
        // socket + 64KB 级缓冲，存活至 proxy_timeout），不封顶时伪造源流量就能
        // 把 fd 与内存耗尽。表满后新源的包直接丢弃——UDP 无连接，客户端本来就要
        // 容忍丢包；既有会话的投递走快路径，不受影响。丢弃跟随拒绝的日志模式
        // 记 503 行。检查放在选路/拨号之前，省掉注定白费的上游工作；本循环是
        // 串行的（拨号 await 期间不会有别的 insert），检查到插入之间不会超卖。
        let table_full = {
            let map = sessions
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            map.len() >= server.udp_max_sessions
        };
        if table_full {
            let mut facts = base_facts(&server, listen_addr, "UDP");
            facts.remote_addr = client.ip().to_string();
            facts.remote_port = client.port();
            facts.status = 503;
            let started = Instant::now();
            finish_log(&server, &mut facts, started);
            continue;
        }
        let Ok(session_slot) = slots.clone().try_acquire_owned() else {
            let mut facts = base_facts(&server, listen_addr, "UDP");
            facts.remote_addr = key;
            facts.remote_port = client.port();
            facts.status = 503;
            finish_log(&server, &mut facts, Instant::now());
            continue;
        };
        let permit = match &server.limit_conn {
            Some(limit) => match limit.acquire(key.clone()) {
                Some(permit) => Some(permit),
                None => continue,
            },
            None => None,
        };
        if let Some(limit) = &server.limit_req
            && !limit.check(key.clone())
        {
            continue;
        }
        let upstream = server.upstream_for(None);
        let Some(pick) = upstream.pick(client, None) else {
            continue;
        };
        let upstream_socket = match dial_udp(pick.address(), server.proxy_connect_timeout).await {
            Ok(sock) => sock,
            Err(_) => {
                pick.fail();
                continue;
            }
        };
        pick.succeed();

        let id = session_counter.fetch_add(1, Ordering::Relaxed) + 1;
        let (tx, rx) = mpsc::channel(64);
        sessions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(client, UdpSession { id, tx });

        let server = server.clone();
        let socket = socket.clone();
        let sessions = sessions.clone();
        tokio::spawn(async move {
            let _session_slot = session_slot;
            let started = Instant::now();
            let mut facts = base_facts(&server, listen_addr, "UDP");
            facts.remote_addr = ip_key(client.ip());
            facts.remote_port = client.port();
            facts.upstream_addr = pick.address().to_string();
            let mut bytes_received = payload.len() as u64;
            let mut bytes_sent = 0u64;
            let result = udp_session(
                &upstream_socket,
                &socket,
                client,
                payload,
                rx,
                server.proxy_timeout,
                &mut bytes_received,
                &mut bytes_sent,
            )
            .await;
            facts.bytes_received = bytes_received;
            facts.bytes_sent = bytes_sent;
            facts.status = if result.is_ok() { 200 } else { 502 };
            finish_log(&server, &mut facts, started);
            drop(permit);
            drop(pick);
            let mut map = sessions
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if map.get(&client).map(|s| s.id) == Some(id) {
                map.remove(&client);
            }
        });
    }
}

async fn dial_udp(addr: &str, timeout: Duration) -> io::Result<UdpSocket> {
    let addr = addr.to_string();
    let bind = async move {
        let mut addrs = lookup_host(&addr).await?;
        let target = addrs
            .next()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "upstream 地址解析为空"))?;
        let local = if target.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        };
        let socket = UdpSocket::bind(local).await?;
        socket.connect(target).await?;
        Ok::<UdpSocket, io::Error>(socket)
    };
    match tokio::time::timeout(timeout, bind).await {
        Ok(result) => result,
        Err(_) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "连接 UDP upstream 超时",
        )),
    }
}

#[allow(clippy::too_many_arguments)]
async fn udp_session(
    upstream: &UdpSocket,
    client_socket: &UdpSocket,
    client: SocketAddr,
    first: Vec<u8>,
    mut rx: mpsc::Receiver<Vec<u8>>,
    idle: Duration,
    bytes_received: &mut u64,
    bytes_sent: &mut u64,
) -> io::Result<()> {
    upstream.send(&first).await?;
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        tokio::select! {
            _ = tokio::time::sleep(idle) => {
                return Ok(());
            }
            maybe = rx.recv() => {
                match maybe {
                    Some(data) => {
                        if upstream.send(&data).await.is_err() {
                            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "UDP 上游发送失败"));
                        }
                        *bytes_received += data.len() as u64;
                    }
                    None => return Ok(()),
                }
            }
            received = upstream.recv(&mut buf) => {
                match received {
                    Ok(n) => {
                        if client_socket.send_to(&buf[..n], client).await.is_err() {
                            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "UDP 回程发送失败"));
                        }
                        *bytes_sent += n as u64;
                    }
                    Err(_) => return Ok(()),
                }
            }
        }
    }
}

/// 便捷入口：单 server 启动。
pub async fn serve(server: StreamServer) -> Result<()> {
    Stream::new().server(server).bind().await?.serve().await
}

/// 把 IP 统一转字符串（日志/限流键），避免 v4-mapped 出现两种写法。
pub fn ip_key(ip: IpAddr) -> String {
    xorevia_core::util::addr::normalize_mapped(ip).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::sync::oneshot;

    async fn spawn_tcp_echo(marker: Option<&'static str>) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    return;
                };
                tokio::spawn(async move {
                    if let Some(marker) = marker {
                        let _ = socket.write_all(marker.as_bytes()).await;
                    }
                    let mut buf = [0u8; 4096];
                    loop {
                        match socket.read(&mut buf).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => {
                                if socket.write_all(&buf[..n]).await.is_err() {
                                    return;
                                }
                            }
                        }
                    }
                });
            }
        });
        addr
    }

    async fn spawn_udp_echo() -> SocketAddr {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            loop {
                let Ok((n, peer)) = socket.recv_from(&mut buf).await else {
                    return;
                };
                if socket.send_to(&buf[..n], peer).await.is_err() {
                    return;
                }
            }
        });
        addr
    }

    struct Running {
        addr: SocketAddr,
        stop: Option<oneshot::Sender<()>>,
        handle: JoinHandle<Result<()>>,
    }

    async fn start(server: StreamServer) -> Running {
        let bound = Stream::new().server(server).bind().await.unwrap();
        let addr = bound.local_addrs()[0];
        let (tx, rx) = oneshot::channel();
        let handle = tokio::spawn(async move {
            bound
                .serve_until(async move {
                    let _ = rx.await;
                })
                .await
        });
        Running {
            addr,
            stop: Some(tx),
            handle,
        }
    }

    impl Drop for Running {
        fn drop(&mut self) {
            if let Some(tx) = self.stop.take() {
                let _ = tx.send(());
            }
            self.handle.abort();
        }
    }

    fn listen() -> SocketAddr {
        "127.0.0.1:0".parse().unwrap()
    }

    async fn read_until_close(stream: &mut TcpStream, at_least: usize) -> Vec<u8> {
        let mut out = Vec::new();
        let mut chunk = [0u8; 2048];
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while out.len() < at_least {
            let read = tokio::time::timeout_at(deadline, stream.read(&mut chunk))
                .await
                .expect("读超时")
                .unwrap();
            if read == 0 {
                break;
            }
            out.extend_from_slice(&chunk[..read]);
        }
        out
    }

    #[test]
    fn mapped_ipv4_uses_one_limit_and_log_key() {
        assert_eq!(ip_key("::ffff:127.0.0.1".parse().unwrap()), "127.0.0.1");
        assert_eq!(ip_key("127.0.0.1".parse().unwrap()), "127.0.0.1");
        assert_eq!(ip_key("2001:db8::1".parse().unwrap()), "2001:db8::1");
    }

    #[test]
    fn accept_backoff_grows_and_resets() {
        let mut backoff = AcceptBackoff::new();
        assert_eq!(backoff.next_delay(), Duration::from_millis(10));
        assert_eq!(backoff.next_delay(), Duration::from_millis(20));
        assert_eq!(backoff.next_delay(), Duration::from_millis(40));
        backoff.reset();
        assert_eq!(backoff.next_delay(), Duration::from_millis(10));
    }

    #[tokio::test]
    async fn proxy_protocol_reads_share_one_deadline() {
        let (mut reader, mut writer) = tokio::io::duplex(64);
        let writer_task = tokio::spawn(async move {
            for byte in b"PROXY TCP4 203.0.113.7 10.0.0.1 51234 443\r\n" {
                if writer.write_all(&[*byte]).await.is_err() {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(8)).await;
            }
        });
        let result = read_inbound_proxy_protocol(
            &mut reader,
            DeadlineInstant::now() + Duration::from_millis(40),
        )
        .await;
        writer_task.abort();
        assert_eq!(
            result.expect_err("累计超时必须触发").kind(),
            io::ErrorKind::TimedOut
        );
    }

    #[tokio::test]
    async fn global_connection_gate_rejects_without_spawning_a_session() {
        let echo = spawn_tcp_echo(None).await;
        let bound = Stream::new()
            .max_connections(1)
            .server(StreamServer::new(listen()).proxy_pass(echo.to_string()))
            .bind()
            .await
            .unwrap();
        let addr = bound.local_addrs()[0];
        let (tx, rx) = oneshot::channel();
        let service = tokio::spawn(async move {
            bound
                .serve_until(async move {
                    let _ = rx.await;
                })
                .await
        });
        let mut first = TcpStream::connect(addr).await.unwrap();
        first.write_all(b"1").await.unwrap();
        assert_eq!(read_until_close(&mut first, 1).await, b"1");
        let mut second = TcpStream::connect(addr).await.unwrap();
        assert!(
            read_until_close(&mut second, 1).await.is_empty(),
            "全局闸满后必须直接关闭"
        );
        drop(first);
        drop(second);
        let _ = tx.send(());
        service.abort();
    }

    #[tokio::test]
    async fn tcp_proxy_round_trip() {
        let echo = spawn_tcp_echo(None).await;
        let running = start(StreamServer::new(listen()).proxy_pass(echo.to_string())).await;
        let mut client = TcpStream::connect(running.addr).await.unwrap();
        client.write_all(b"ping").await.unwrap();
        assert_eq!(read_until_close(&mut client, 4).await, b"ping");
    }

    #[tokio::test]
    async fn tcp_proxy_moves_both_directions() {
        let echo = spawn_tcp_echo(None).await;
        let running = start(StreamServer::new(listen()).proxy_pass(echo.to_string())).await;
        let mut client = TcpStream::connect(running.addr).await.unwrap();
        for i in 0..10u8 {
            client.write_all(&[i]).await.unwrap();
            assert_eq!(read_until_close(&mut client, 1).await, vec![i]);
        }
    }

    #[tokio::test]
    async fn tcp_access_deny_closes_without_upstream() {
        let echo = spawn_tcp_echo(Some("SHOULD-NOT-REACH")).await;
        let running = start(
            StreamServer::new(listen())
                .proxy_pass(echo.to_string())
                .deny("127.0.0.0/8")
                .unwrap(),
        )
        .await;
        let mut client = TcpStream::connect(running.addr).await.unwrap();
        let got = read_until_close(&mut client, 1).await;
        assert!(got.is_empty(), "被拒连接不应拿到上游数据");
    }

    #[tokio::test]
    async fn tcp_proxy_protocol_in_rewrites_remote_addr() {
        // 上游把收到的首字节回显；PROXY 头之后的数据必须原样到达
        let echo = spawn_tcp_echo(None).await;
        let log_dir = std::env::temp_dir().join(format!("xorevia-stream-pp-{}", std::process::id()));
        std::fs::create_dir_all(&log_dir).unwrap();
        let log_path = log_dir.join("access.log");
        let _ = std::fs::remove_file(&log_path);
        let log = StreamLog::file(
            &log_path,
            StreamLogFormat::compile("$remote_addr $status").unwrap(),
        )
        .unwrap();
        let running = start(
            StreamServer::new(listen())
                .proxy_pass(echo.to_string())
                .proxy_protocol_in(true)
                // 测试客户端来自 127.0.0.1：声明它是可信的 PROXY 头来源
                .proxy_protocol_trusted("127.0.0.0/8")
                .unwrap()
                .access_log(log),
        )
        .await;
        let mut client = TcpStream::connect(running.addr).await.unwrap();
        client
            .write_all(b"PROXY TCP4 203.0.113.7 10.0.0.1 51234 443\r\nhello")
            .await
            .unwrap();
        assert_eq!(read_until_close(&mut client, 5).await, b"hello");
        drop(client);
        // 等会话收尾（日志在会话结束时写）
        tokio::time::sleep(Duration::from_millis(100)).await;
        drop(running);
        let content = std::fs::read_to_string(&log_path).unwrap_or_default();
        assert!(
            content.contains("203.0.113.7 200"),
            "日志应记录 PROXY 头里的真实源地址: {content}"
        );
        let _ = std::fs::remove_dir_all(&log_dir);
    }

    #[tokio::test]
    async fn untrusted_peer_cannot_spoof_source_via_proxy_header() {
        // trusted 只含 10.0.0.0/8；测试客户端来自 127.0.0.1（不可信）。
        // 它发的 PROXY 头声明 203.0.113.7 不应被采信——日志必须记直连对端。
        let echo = spawn_tcp_echo(None).await;
        let log_dir =
            std::env::temp_dir().join(format!("xorevia-stream-pp-untrusted-{}", std::process::id()));
        std::fs::create_dir_all(&log_dir).unwrap();
        let log_path = log_dir.join("access.log");
        let _ = std::fs::remove_file(&log_path);
        let log = StreamLog::file(
            &log_path,
            StreamLogFormat::compile("$remote_addr $status").unwrap(),
        )
        .unwrap();
        let running = start(
            StreamServer::new(listen())
                .proxy_pass(echo.to_string())
                .proxy_protocol_in(true)
                .proxy_protocol_trusted("10.0.0.0/8")
                .unwrap()
                .access_log(log),
        )
        .await;
        let mut client = TcpStream::connect(running.addr).await.unwrap();
        client
            .write_all(b"PROXY TCP4 203.0.113.7 10.0.0.1 51234 443\r\nhello")
            .await
            .unwrap();
        let _ = read_until_close(&mut client, 5).await;
        drop(client);
        tokio::time::sleep(Duration::from_millis(100)).await;
        drop(running);
        let content = std::fs::read_to_string(&log_path).unwrap_or_default();
        assert!(
            content.starts_with("127.0.0.1 "),
            "不可信来源的 PROXY 头不得伪造源地址: {content}"
        );
        assert!(
            !content.contains("203.0.113.7"),
            "日志不得出现被伪造的源地址: {content}"
        );
        let _ = std::fs::remove_dir_all(&log_dir);
    }

    #[tokio::test]
    async fn tcp_proxy_protocol_out_is_sent_to_upstream() {
        // 上游原样回显收到的字节：客户端应看到 PROXY v1 头
        let echo = spawn_tcp_echo(None).await;
        let running = start(
            StreamServer::new(listen())
                .proxy_pass(echo.to_string())
                .proxy_protocol_out(ProxyProtocolVersion::V1),
        )
        .await;
        let mut client = TcpStream::connect(running.addr).await.unwrap();
        client.write_all(b"x").await.unwrap();
        let got = read_until_close(&mut client, 6).await;
        assert!(
            got.starts_with(b"PROXY TCP4 "),
            "上游应收到 PROXY 头，实际: {:?}",
            String::from_utf8_lossy(&got)
        );
    }

    #[tokio::test]
    async fn ssl_preread_buffered_bytes_are_not_lost() {
        let hello = crate::preread::tests::client_hello_bytes(Some("api.example.com"));
        let echo = spawn_tcp_echo(None).await;
        let running = start(
            StreamServer::new(listen())
                .proxy_pass(echo.to_string())
                .ssl_preread(true),
        )
        .await;
        let mut client = TcpStream::connect(running.addr).await.unwrap();
        client.write_all(&hello).await.unwrap();
        let got = read_until_close(&mut client, hello.len()).await;
        assert_eq!(got, hello, "preread 读掉的 ClientHello 必须转发给上游");
    }

    #[tokio::test]
    async fn udp_proxy_round_trip() {
        let echo = spawn_udp_echo().await;
        let running = start(
            StreamServer::new(listen())
                .udp()
                .proxy_pass(echo.to_string()),
        )
        .await;
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        socket.connect(running.addr).await.unwrap();
        socket.send(b"udp-ping").await.unwrap();
        let mut buf = [0u8; 256];
        let n = tokio::time::timeout(Duration::from_secs(2), socket.recv(&mut buf))
            .await
            .expect("UDP 应答超时")
            .unwrap();
        assert_eq!(&buf[..n], b"udp-ping");
    }

    #[tokio::test]
    async fn udp_keeps_sessions_isolated() {
        let echo = spawn_udp_echo().await;
        let running = start(
            StreamServer::new(listen())
                .udp()
                .proxy_pass(echo.to_string()),
        )
        .await;
        let a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        a.connect(running.addr).await.unwrap();
        b.connect(running.addr).await.unwrap();
        a.send(b"a1").await.unwrap();
        b.send(b"b1").await.unwrap();
        let mut buf = [0u8; 64];
        let n = tokio::time::timeout(Duration::from_secs(2), a.recv(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], b"a1");
        let n = tokio::time::timeout(Duration::from_secs(2), b.recv(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], b"b1");
    }

    /// UDP 会话表满：新源的包被直接丢弃（伪造源地址的资源耗尽护栏），
    /// 既有会话的收发不受影响。
    #[tokio::test]
    async fn udp_session_table_full_drops_new_sources_and_keeps_existing() {
        let echo = spawn_udp_echo().await;
        let running = start(
            StreamServer::new(listen())
                .udp()
                .proxy_pass(echo.to_string())
                .udp_max_sessions(2),
        )
        .await;

        // 三个客户端 socket = 三个不同源；前两个建会话，第三个的包必须被丢弃
        let mut clients = Vec::new();
        for _ in 0..3 {
            let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            s.connect(running.addr).await.unwrap();
            clients.push(s);
        }

        // 逐个发并等到回包：回包意味着该源已进会话表（会话表 insert 发生在
        // 回程之前），这也保证了断言"表满"时两个表项确实都在
        for c in clients.iter().take(2) {
            c.send(b"ping").await.unwrap();
            let mut buf = [0u8; 32];
            let n = tokio::time::timeout(Duration::from_secs(2), c.recv(&mut buf))
                .await
                .expect("前两个源应建会话并收到回包")
                .unwrap();
            assert_eq!(&buf[..n], b"ping");
        }

        // 第三个源：会话表已满，包被丢弃——没有会话就没有回程，永远等不到回包
        clients[2].send(b"dropped").await.unwrap();
        let mut buf = [0u8; 32];
        let reply =
            tokio::time::timeout(Duration::from_millis(300), clients[2].recv(&mut buf)).await;
        assert!(reply.is_err(), "表满后新源的包必须被丢弃，不应有回包");

        // 既有会话不受影响
        clients[0].send(b"still-alive").await.unwrap();
        let n = tokio::time::timeout(Duration::from_secs(2), clients[0].recv(&mut buf))
            .await
            .expect("既有会话应继续工作")
            .unwrap();
        assert_eq!(&buf[..n], b"still-alive");
    }

    #[tokio::test]
    async fn limit_conn_rejects_second_session() {
        let echo = spawn_tcp_echo(None).await;
        let running = start(
            StreamServer::new(listen())
                .proxy_pass(echo.to_string())
                .limit_conn_per_ip(1),
        )
        .await;
        let mut first = TcpStream::connect(running.addr).await.unwrap();
        first.write_all(b"1").await.unwrap();
        assert_eq!(read_until_close(&mut first, 1).await, b"1");
        let mut second = TcpStream::connect(running.addr).await.unwrap();
        assert!(
            read_until_close(&mut second, 1).await.is_empty(),
            "超过 limit_conn 的会话必须被拒"
        );
    }

    #[tokio::test]
    async fn upstream_group_weighted_round_robin_is_useable() {
        let a = spawn_tcp_echo(Some("A")).await;
        let b = spawn_tcp_echo(Some("B")).await;
        let group = Upstream::new("g")
            .server(ServerSpec::new(a.to_string()))
            .server(ServerSpec::new(b.to_string()).weight(2));
        let running = start(StreamServer::new(listen()).proxy_pass_upstream(group)).await;
        let mut seen = [0usize; 2];
        for _ in 0..6 {
            let mut client = TcpStream::connect(running.addr).await.unwrap();
            let first = read_until_close(&mut client, 1).await;
            match first.first() {
                Some(&b'B') => seen[1] += 1,
                Some(&b'A') => seen[0] += 1,
                other => panic!("意外的上游标记: {other:?}"),
            }
        }
        assert_eq!(seen, [2, 4], "1:2 权重下应约为 2:4");
    }

    #[tokio::test]
    async fn proxy_timeout_closes_idle_session() {
        let echo = spawn_tcp_echo(None).await;
        let running = start(
            StreamServer::new(listen())
                .proxy_pass(echo.to_string())
                .proxy_timeout(Duration::from_millis(80)),
        )
        .await;
        let mut client = TcpStream::connect(running.addr).await.unwrap();
        client.write_all(b"x").await.unwrap();
        assert_eq!(read_until_close(&mut client, 1).await, b"x");
        // 保持不写，等空闲超时后连接应被关闭
        tokio::time::sleep(Duration::from_millis(200)).await;
        let mut buf = [0u8; 8];
        let read = tokio::time::timeout(Duration::from_secs(2), client.read(&mut buf))
            .await
            .unwrap()
            .unwrap_or(0);
        assert_eq!(read, 0, "空闲会话应被 proxy_timeout 关闭");
    }

    #[tokio::test]
    async fn sni_route_splits_traffic_and_passes_ciphertext_through() {
        // ssl_preread + sni_route：按 ClientHello 里的 SNI 选不同上游，且不终结 TLS
        let api = spawn_tcp_echo(Some("A")).await;
        let fallback = spawn_tcp_echo(Some("D")).await;
        let running = start(
            StreamServer::new(listen())
                .proxy_pass(fallback.to_string())
                .ssl_preread(true)
                .sni_route("api.example.com", Upstream::single(api.to_string()))
                .unwrap(),
        )
        .await;

        let hello = crate::preread::tests::client_hello_bytes(Some("api.example.com"));
        let mut client = TcpStream::connect(running.addr).await.unwrap();
        client.write_all(&hello).await.unwrap();
        // 上游先写标记再回显：标记 + 原样 ClientHello 证明密文透传未丢字节
        let got = read_until_close(&mut client, 1 + hello.len()).await;
        assert_eq!(got.first(), Some(&b'A'), "SNI 命中 api 后端");
        assert_eq!(&got[1..], &hello[..], "TLS 密文必须原样透传");

        let hello = crate::preread::tests::client_hello_bytes(Some("other.example.com"));
        let mut client = TcpStream::connect(running.addr).await.unwrap();
        client.write_all(&hello).await.unwrap();
        let got = read_until_close(&mut client, 1 + hello.len()).await;
        assert_eq!(got.first(), Some(&b'D'), "未命中的 SNI 走 proxy_pass 默认");
        assert_eq!(&got[1..], &hello[..]);
    }

    #[tokio::test]
    async fn limit_req_rejects_after_burst_is_spent() {
        // rate 极低 → 几乎不衰减：第 3 个会话必须被拒（nginx 漏桶口径）
        let echo = spawn_tcp_echo(None).await;
        let running = start(
            StreamServer::new(listen())
                .proxy_pass(echo.to_string())
                .limit_req_rate(0.001, 1),
        )
        .await;
        for round in 0..2 {
            let mut client = TcpStream::connect(running.addr).await.unwrap();
            client.write_all(b"x").await.unwrap();
            assert_eq!(
                read_until_close(&mut client, 1).await,
                b"x",
                "burst 内的第 {} 个会话应放行",
                round + 1
            );
        }
        let mut client = TcpStream::connect(running.addr).await.unwrap();
        assert!(
            read_until_close(&mut client, 1).await.is_empty(),
            "burst 耗尽后的会话必须被拒"
        );
    }

    #[tokio::test]
    async fn log_bytes_variables_reflect_traffic() {
        let echo = spawn_tcp_echo(None).await;
        let log_dir =
            std::env::temp_dir().join(format!("xorevia-stream-bytes-{}", std::process::id()));
        std::fs::create_dir_all(&log_dir).unwrap();
        let log_path = log_dir.join("access.log");
        let _ = std::fs::remove_file(&log_path);
        let log = StreamLog::file(
            &log_path,
            StreamLogFormat::compile("$bytes_received $bytes_sent $status").unwrap(),
        )
        .unwrap();
        let running = start(
            StreamServer::new(listen())
                .proxy_pass(echo.to_string())
                .access_log(log),
        )
        .await;
        let mut client = TcpStream::connect(running.addr).await.unwrap();
        client.write_all(b"hello").await.unwrap();
        assert_eq!(read_until_close(&mut client, 5).await, b"hello");
        drop(client);
        tokio::time::sleep(Duration::from_millis(100)).await;
        drop(running);
        let content = std::fs::read_to_string(&log_path).unwrap_or_default();
        assert!(
            content.contains("5 5 200"),
            "$bytes_received/$bytes_sent 应记录实际转发量: {content}"
        );
        let _ = std::fs::remove_dir_all(&log_dir);
    }

    #[tokio::test]
    async fn multiple_listen_tcp_and_udp_bind_together() {
        let tcp_echo = spawn_tcp_echo(None).await;
        let udp_echo = spawn_udp_echo().await;
        let bound = Stream::new()
            .server(StreamServer::new(listen()).proxy_pass(tcp_echo.to_string()))
            .server(
                StreamServer::new(listen())
                    .udp()
                    .proxy_pass(udp_echo.to_string()),
            )
            .bind()
            .await
            .unwrap();
        let addrs = bound.local_addrs();
        assert_eq!(addrs.len(), 2, "TCP + UDP 应各自占用一个端口");

        let tcp_addr = addrs[0];
        let udp_addr = addrs[1];
        let (tx, rx) = oneshot::channel();
        let handle = tokio::spawn(async move {
            bound
                .serve_until(async move {
                    let _ = rx.await;
                })
                .await
        });

        let mut client = TcpStream::connect(tcp_addr).await.unwrap();
        client.write_all(b"tcp").await.unwrap();
        assert_eq!(read_until_close(&mut client, 3).await, b"tcp");

        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        socket.connect(udp_addr).await.unwrap();
        socket.send(b"udp").await.unwrap();
        let mut buf = [0u8; 64];
        let n = tokio::time::timeout(Duration::from_secs(2), socket.recv(&mut buf))
            .await
            .expect("UDP 应答超时")
            .unwrap();
        assert_eq!(&buf[..n], b"udp");

        let _ = tx.send(());
        handle.abort();
    }

    #[tokio::test]
    async fn proxy_buffer_size_does_not_truncate_large_payload() {
        // 小于默认 16k 的 buffer 也必须完整搬运大包（按块泵送而不是一次读满）
        let echo = spawn_tcp_echo(None).await;
        let running = start(
            StreamServer::new(listen())
                .proxy_pass(echo.to_string())
                .proxy_buffer_size(1024),
        )
        .await;
        let mut client = TcpStream::connect(running.addr).await.unwrap();
        let payload: Vec<u8> = (0..64 * 1024).map(|i| (i % 251) as u8).collect();
        client.write_all(&payload).await.unwrap();
        let got = read_until_close(&mut client, payload.len()).await;
        assert_eq!(got, payload, "proxy_buffer_size 只影响每次读的块大小");
    }

    #[test]
    fn prefixed_stream_replays_prefix_then_inner() {
        // 用切片验证前缀优先；只测读路径，不需要运行时
        let inner: &[u8] = b"tail";
        let mut prefixed = Prefixed::new(inner, b"head".to_vec());
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let text = rt.block_on(async {
            let mut out = Vec::new();
            use tokio::io::AsyncReadExt;
            prefixed.read_to_end(&mut out).await.unwrap();
            out
        });
        assert_eq!(text, b"headtail");
    }

    #[tokio::test]
    async fn connection_ids_are_monotonic() {
        let a = next_connection();
        let b = next_connection();
        assert!(b > a);
        let _ = start_instant();
    }
}
