//! `xorevia-h2` 与框架的薄适配层：把 `Dispatcher` 包装成 `xorevia_h2::Service`，
//! 并从 `ServerConfig` 派生 `H2Config`。
//!
//! 这里刻意不掺业务逻辑：HTTP/1.1 与 HTTP/2 共享同一个 `Dispatcher`，差异只在
//! "连接怎么读帧、响应怎么分帧"。请求扩展（`PeerInfo`/`TlsEstablished`）与
//! 在途计数在这一层补齐，保证两条协议下业务看到的环境一致。

use std::net::SocketAddr;
use std::sync::Arc;

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncWrite};

use xorevia_core::context::{BoxFuture, PeerInfo, TlsEstablished};
use xorevia_core::http::headers::HeaderName;
use xorevia_core::http::{Request, Response};

use super::Dispatcher;
use super::config::ServerConfig;
use super::shutdown::Shutdown;

/// 每连接一份的服务实现：状态快照只取一次，请求处理时克隆。
pub(crate) struct H2Service<D: Dispatcher> {
    disp: Arc<D>,
    state: D::State,
    peer: SocketAddr,
    /// 连接本地侧地址（`$server_addr` / `$server_port`）。
    local: SocketAddr,
    /// 连接序号（`$connection`）。
    serial: u64,
    /// 该连接上已处理的请求数（`$connection_requests`），跨流共享。
    requests: Arc<std::sync::atomic::AtomicU64>,
    /// 服务块名（`$server_name`）。
    server_name: String,
    secure: bool,
    trust_proxy: bool,
    /// 对端来自 PROXY protocol 头（运维端点必须拒绝）
    proxy_rewritten: bool,
    shutdown: Shutdown,
    /// HTTP/3 已启用时的 `Alt-Svc` 值；只在 TLS 连接上注入
    alt_svc: Option<String>,
}

impl<D: Dispatcher> xorevia_h2::Service for H2Service<D> {
    fn call(&self, req: Request) -> BoxFuture<'static, Response> {
        let disp = self.disp.clone();
        let state = self.state.clone();
        let peer = self.peer;
        let local = self.local;
        let serial = self.serial;
        let requests = Arc::clone(&self.requests);
        let server_name = self.server_name.clone();
        let secure = self.secure;
        let trust_proxy = self.trust_proxy;
        let proxy_rewritten = self.proxy_rewritten;
        let shutdown = self.shutdown.clone();
        let alt_svc = self.alt_svc.clone();
        Box::pin(async move {
            // 与 HTTP/1.1 同口径：请求计数与在途守卫在派发入口进出
            xorevia_core::stats::note_request();
            let served = requests.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
            let mut req = req;
            req.set_remote_addr(peer);
            req.extensions_mut().insert(PeerInfo {
                addr: peer,
                // h2c 在 PROXY protocol 之后才分流到本模块，对端地址已经可信
                trust_proxy,
            });
            req.extensions_mut()
                .insert(xorevia_core::context::ConnectionInfo {
                    local_addr: local,
                    serial,
                    requests: served,
                });
            req.extensions_mut()
                .insert(xorevia_core::context::ServerName(server_name));
            req.extensions_mut().insert(TlsEstablished(secure));
            req.extensions_mut().insert(xorevia_core::context::ProxyProtocolPeer(
                proxy_rewritten,
            ));
            let _in_flight = shutdown.request_guard();
            let mut resp = disp.dispatch(req, state).await;
            // Alt-Svc 只在 TLS 上注入（h2c 明文连接上宣告 h3 没有意义）
            if secure && let Some(value) = alt_svc.as_deref() {
                let name = HeaderName::from_raw(Bytes::from_static(b"alt-svc"));
                if !resp.headers().contains(&name) {
                    resp.headers_mut().append(name, value);
                }
            }
            resp
        })
    }
}

/// 由 `ServerConfig` 派生 h2 参数。
///
/// 数值取向对齐 nginx：并发流上限 128（`http2_max_concurrent_streams` 之外
/// nginx 内部的固定量级）、头列表上限复用 `max_head_bytes`、报体上限复用
/// `max_body_bytes`、空闲窗口复用 `keepalive_idle`。
pub(crate) fn h2_config(cfg: &ServerConfig) -> xorevia_h2::H2Config {
    xorevia_h2::H2Config {
        max_concurrent_streams: 128,
        initial_window_size: 65_535,
        max_frame_size: xorevia_h2::MAX_FRAME_SIZE_DEFAULT,
        max_header_list_size: cfg.max_head_bytes,
        // 未解码的头部块允许到解码头列表上限的两倍：CONTINUATION 分片与
        // Huffman 编码都会让原始字节略大于解码后的大小，但不能无限放宽——
        // 半截块超限只能关连接（否则 HPACK 动态表会失步）。
        max_header_block_bytes: cfg.max_head_bytes.saturating_mul(2),
        max_body_bytes: cfg.max_body_bytes,
        huffman: true,
        idle_timeout: cfg.keepalive_idle,
        // 与 h1 的 `max_keepalive_requests` 共用同一个旋钮：h2 连接同样不能
        // 靠一条 TCP 连接无限次派发业务任务（并发闸门只管"同时在途"，不管累计）。
        max_requests: cfg.max_keepalive_requests,
        server_header: cfg.server_header.clone(),
    }
}

/// 连接层事实：h2 服务入口的参数聚合，避免入口函数越过 clippy 的参数上限。
pub(crate) struct Connection {
    pub peer: SocketAddr,
    pub local: SocketAddr,
    pub serial: u64,
    pub secure: bool,
    pub proxy_rewritten: bool,
}

/// 服务一条已确定走 HTTP/2 的连接（TLS ALPN 或 h2c）。
pub(crate) async fn serve<S, D>(
    io: S,
    conn: Connection,
    disp: Arc<D>,
    cfg: &ServerConfig,
    shutdown: &Shutdown,
    start: xorevia_h2::Start,
) -> std::io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    D: Dispatcher,
{
    let Connection {
        peer,
        local,
        serial,
        secure,
        proxy_rewritten,
    } = conn;
    let service = Arc::new(H2Service {
        state: disp.state(),
        disp,
        peer,
        local,
        serial,
        requests: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        server_name: cfg.server_name.clone().unwrap_or_default(),
        secure,
        trust_proxy: cfg.trust_proxy,
        proxy_rewritten,
        shutdown: shutdown.clone(),
        alt_svc: cfg.alt_svc.clone(),
    });
    xorevia_h2::serve(io, peer, secure, service, Arc::new(h2_config(cfg)), start).await
}
