//! 邮件代理服务器：Builder（代码即配置）→ bind → accept 循环。
//!
//! 一个 [`MailServer`] 可以挂多个监听端，每个监听端有独立协议与 STARTTLS 模式
//! （对齐 nginx 的 `mail { server { listen ...; protocol ...; } }`）。
//! 全局设置（auth_http / timeout / xclient / …）对所有监听端共享。

use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use xorevia_core::error::AppError;
use xorevia_telemetry::Level;
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::JoinSet;

use crate::auth::AuthHttp;
use crate::config::{ListenerSpec, MailProtocol, MailSettings, MailTls, Starttls};
use crate::io::StreamIo;
use crate::limits::{Limiter, MailLimits, rejection_line};
use crate::line::Conn;
use crate::log::MailLog;
use crate::session::Session;

/// 未绑定前的配置收集器。
pub struct MailServer {
    settings: MailSettings,
    listeners: Vec<ListenerSpec>,
    auth_http_url: Option<String>,
    auth_http_headers: Vec<(String, String)>,
    auth_http_timeout: Option<Duration>,
    auth_http_ca_pem: Vec<Vec<u8>>,
    allow_plaintext_auth_http: bool,
    allow_plaintext_listeners: bool,
    log: Option<Arc<MailLog>>,
}

impl Default for MailServer {
    fn default() -> Self {
        Self::new()
    }
}

impl MailServer {
    pub fn new() -> Self {
        MailServer {
            settings: MailSettings::default(),
            listeners: Vec::new(),
            auth_http_url: None,
            auth_http_headers: Vec::new(),
            auth_http_timeout: None,
            auth_http_ca_pem: Vec::new(),
            allow_plaintext_auth_http: false,
            allow_plaintext_listeners: false,
            log: None,
        }
    }

    /// `auth_http host:port/path`；https 需要同时配置 [`Self::auth_http_ca`]。
    pub fn auth_http(mut self, url: &str) -> Result<Self, AppError> {
        // 提前解析：地址错误在构造期暴露，而不是第一次认证时
        AuthHttp::new(url)?;
        self.auth_http_url = Some(url.to_string());
        Ok(self)
    }

    /// `auth_http_header name value`。
    pub fn auth_http_header(mut self, name: &str, value: &str) -> Result<Self, AppError> {
        let probe = AuthHttp::new("http://127.0.0.1/")
            .expect("固定的本地地址一定合法")
            .header(name, value)?;
        drop(probe);
        self.auth_http_headers
            .push((name.to_string(), value.to_string()));
        Ok(self)
    }

    /// HTTPS auth_http 的信任锚（PEM），可多次调用。
    pub fn auth_http_ca(mut self, ca_pem: &[u8]) -> Self {
        self.auth_http_ca_pem.push(ca_pem.to_vec());
        self
    }

    /// 显式允许非回环 HTTP auth_http；默认拒绝，避免公网明文发送凭据。
    pub fn allow_plaintext_auth_http(mut self, allow: bool) -> Self {
        self.allow_plaintext_auth_http = allow;
        self
    }

    /// 显式允许公网监听端在 STARTTLS 前接收明文认证；默认公网监听必须 Only。
    pub fn allow_plaintext_listeners(mut self, allow: bool) -> Self {
        self.allow_plaintext_listeners = allow;
        self
    }

    /// 上游 STARTTLS 策略。
    pub fn upstream_tls(mut self, policy: crate::MailUpstreamTls) -> Self {
        self.settings.upstream_tls = policy;
        self
    }

    /// 上游 STARTTLS 的信任锚（PEM），可多次调用。
    pub fn upstream_tls_ca(mut self, ca_pem: &[u8]) -> Self {
        self.settings.upstream_ca_pem.push(ca_pem.to_vec());
        self
    }

    /// `auth_http_timeout`（默认 60s）。
    pub fn auth_http_timeout(mut self, timeout: Duration) -> Self {
        self.auth_http_timeout = Some(timeout);
        self
    }

    /// `timeout`：客户端命令 / 转发阶段的空闲超时（默认 60s）。
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.settings.timeout = timeout;
        self
    }

    /// 上游建连超时（默认 10s）。
    pub fn connect_timeout(mut self, timeout: Duration) -> Self {
        self.settings.connect_timeout = timeout;
        self
    }

    /// `server_name`：问候语里的服务名。
    pub fn server_name(mut self, name: &str) -> Self {
        self.settings.server_name = name.to_string();
        self
    }

    /// `proxy_pass_error_message on|off`。
    pub fn proxy_pass_error_message(mut self, on: bool) -> Self {
        self.settings.proxy_pass_error_message = on;
        self
    }

    /// `xclient on|off`（只对 SMTP 监听端生效）。
    pub fn xclient(mut self, on: bool) -> Self {
        self.settings.xclient = on;
        self
    }

    /// SMTP 是否接受 AUTH；关闭后 EHLO 不宣告 AUTH 且 AUTH 命令被拒。
    pub fn smtp_auth(mut self, on: bool) -> Self {
        self.settings.smtp_auth = on;
        self
    }

    /// 会话内允许的协议错误次数（超过即断开）。
    pub fn max_errors(mut self, max: usize) -> Self {
        self.settings.max_errors = max;
        self
    }

    /// 单行长度上限（默认 8 KiB）。
    pub fn max_line_bytes(mut self, max: usize) -> Self {
        self.settings.max_line_bytes = max;
        self
    }

    /// 连接数限制（语义见 [`crate::limits`]）。
    pub fn limits(mut self, limits: MailLimits) -> Self {
        self.settings.limits = limits;
        self
    }

    /// 会话日志（默认不记）。
    pub fn access_log(mut self, log: MailLog) -> Self {
        self.log = Some(Arc::new(log));
        self
    }

    /// `listen addr; protocol pop3; starttls off;`
    pub fn listen(self, addr: &str, protocol: MailProtocol) -> Result<Self, AppError> {
        self.push_listener(addr, protocol, Starttls::Off, None)
    }

    /// 带 STARTTLS 模式的监听端。
    pub fn listen_starttls(
        self,
        addr: &str,
        protocol: MailProtocol,
        starttls: Starttls,
    ) -> Result<Self, AppError> {
        self.push_listener(addr, protocol, starttls, None)
    }

    /// 带 STARTTLS 证书的监听端。
    pub fn listen_tls(
        self,
        addr: &str,
        protocol: MailProtocol,
        starttls: Starttls,
        tls: MailTls,
    ) -> Result<Self, AppError> {
        self.push_listener(addr, protocol, starttls, Some(tls))
    }

    fn push_listener(
        mut self,
        addr: &str,
        protocol: MailProtocol,
        starttls: Starttls,
        tls: Option<MailTls>,
    ) -> Result<Self, AppError> {
        if !protocol_compiled(protocol) {
            return Err(AppError::Internal(format!(
                "mail 协议 {protocol} 未编译：请启用 xorevia-mail 的 `{protocol}` feature"
            )));
        }
        let addr: SocketAddr = addr.parse().map_err(|_| {
            AppError::Internal(format!(
                "mail 监听地址不合法: {addr}（需要 `IP:端口`，例如 127.0.0.1:110）"
            ))
        })?;
        if self.listeners.iter().any(|l| l.addr == addr) {
            return Err(AppError::Internal(format!("mail 监听地址重复: {addr}")));
        }

        if starttls.is_enabled() {
            #[cfg(not(feature = "tls"))]
            {
                return Err(AppError::Internal(
                    "starttls 需要 xorevia-mail 的 `tls` feature；当前构建未启用".into(),
                ));
            }
            #[cfg(feature = "tls")]
            if tls.is_none() {
                return Err(AppError::Internal(format!(
                    "监听 {addr} 启用 starttls 但未配置 TLS 证书"
                )));
            }
        } else if tls.is_some() {
            return Err(AppError::Internal(format!(
                "监听 {addr} 配置了 TLS 证书但 starttls=off：证书不会生效，配置互相矛盾"
            )));
        }

        if !addr.ip().is_loopback() && !self.allow_plaintext_listeners && !starttls.is_only() {
            return Err(AppError::Internal(format!(
                "监听 {addr} 面向非回环但未强制 STARTTLS：默认拒绝明文凭据链路；请使用 Starttls::Only 或显式 allow_plaintext_listeners"
            )));
        }

        self.listeners.push(ListenerSpec {
            addr,
            protocol,
            starttls,
            tls,
        });
        Ok(self)
    }

    /// 绑定所有监听端并构建运行期服务。
    pub async fn bind(self) -> Result<MailService, AppError> {
        let url = self.auth_http_url.ok_or_else(|| {
            AppError::Internal("mail 未配置 auth_http：邮件代理必须把凭据交给外部认证服务".into())
        })?;
        if self.listeners.is_empty() {
            return Err(AppError::Internal("mail 没有配置任何监听端".into()));
        }

        let mut auth_http = AuthHttp::new(&url)?;
        if let Some(timeout) = self.auth_http_timeout {
            auth_http = auth_http.timeout(timeout);
        }
        for (name, value) in &self.auth_http_headers {
            auth_http = auth_http.header(name, value)?;
        }
        auth_http = auth_http.allow_plaintext(self.allow_plaintext_auth_http);
        auth_http = auth_http.trusted_cas(&self.auth_http_ca_pem)?;
        auth_http.validate_transport()?;

        #[cfg(feature = "tls")]
        let upstream_tls = if self.settings.upstream_ca_pem.is_empty() {
            None
        } else {
            Some(crate::auth::tls_client_config(
                &self.settings.upstream_ca_pem,
            )?)
        };
        #[cfg(not(feature = "tls"))]
        if !self.settings.upstream_ca_pem.is_empty()
            || self.settings.upstream_tls == crate::MailUpstreamTls::RequireTls
        {
            return Err(AppError::Internal(
                "上游 TLS 策略需要 xorevia-mail 的 tls feature".into(),
            ));
        }

        let mut listeners = Vec::with_capacity(self.listeners.len());
        for spec in self.listeners {
            let listener = TcpListener::bind(spec.addr).await.map_err(|e| {
                AppError::Internal(format!("绑定 mail 监听 {} 失败: {e}", spec.addr))
            })?;
            let addr = listener.local_addr().map_err(|e| {
                AppError::Internal(format!("读取 mail 监听 {} 的本地地址失败: {e}", spec.addr))
            })?;

            #[cfg(feature = "tls")]
            let tls = if spec.starttls.is_enabled() {
                spec.tls
                    .as_ref()
                    .map(|certs| certs.acceptor())
                    .transpose()?
                    .map(Arc::new)
            } else {
                None
            };

            listeners.push(BoundListener {
                addr,
                protocol: spec.protocol,
                starttls: spec.starttls,
                listener,
                #[cfg(feature = "tls")]
                tls,
            });
        }

        let limits = self.settings.limits;
        let inner = Arc::new(ServiceInner {
            settings: Arc::new(self.settings),
            auth_http: Arc::new(auth_http),
            #[cfg(feature = "tls")]
            upstream_tls,
            limiter: Limiter::new(limits),
            log: self.log,
        });

        Ok(MailService { inner, listeners })
    }
}

fn protocol_compiled(protocol: MailProtocol) -> bool {
    match protocol {
        MailProtocol::Smtp => cfg!(feature = "smtp"),
        MailProtocol::Pop3 => cfg!(feature = "pop3"),
        MailProtocol::Imap => cfg!(feature = "imap"),
    }
}

struct ServiceInner {
    settings: Arc<MailSettings>,
    auth_http: Arc<AuthHttp>,
    #[cfg(feature = "tls")]
    upstream_tls: Option<Arc<rustls::ClientConfig>>,
    limiter: Arc<Limiter>,
    log: Option<Arc<MailLog>>,
}

struct BoundListener {
    addr: SocketAddr,
    protocol: MailProtocol,
    starttls: Starttls,
    listener: TcpListener,
    #[cfg(feature = "tls")]
    tls: Option<Arc<tokio_rustls::TlsAcceptor>>,
}

/// 已绑定端口的运行期服务。
pub struct MailService {
    inner: Arc<ServiceInner>,
    listeners: Vec<BoundListener>,
}

impl MailService {
    /// 实际绑定的地址（端口写 0 时用于取内核分配的端口）。
    pub fn addresses(&self) -> Vec<SocketAddr> {
        self.listeners.iter().map(|l| l.addr).collect()
    }

    /// 监听端摘要（地址 / 协议 / STARTTLS 模式），便于启动日志。
    pub fn listeners(&self) -> Vec<(SocketAddr, MailProtocol, Starttls)> {
        self.listeners
            .iter()
            .map(|l| (l.addr, l.protocol, l.starttls))
            .collect()
    }

    /// 常驻运行。
    pub async fn run(self) -> Result<(), AppError> {
        self.run_until(std::future::pending::<()>()).await
    }

    /// 运行直到 `shutdown` 完成。
    ///
    /// 关机时停止 accept 并**直接终止在途会话**：邮件会话可能空闲数分钟，
    /// 等待它们自然结束会把进程退出拖到不可预期的时长。这是有意的取舍。
    pub async fn run_until<F>(self, shutdown: F) -> Result<(), AppError>
    where
        F: Future<Output = ()> + Send,
    {
        let (tx, _) = watch::channel(false);
        let mut tasks = JoinSet::new();
        for listener in self.listeners {
            xorevia_telemetry::log(
                Level::Info,
                "mail",
                &format!(
                    "监听 {} protocol={} starttls={}",
                    listener.addr,
                    listener.protocol,
                    listener.starttls.as_str()
                ),
            );
            let inner = Arc::clone(&self.inner);
            let rx = tx.subscribe();
            tasks.spawn(async move { accept_loop(inner, listener, rx).await });
        }

        shutdown.await;
        let _ = tx.send(true);
        while tasks.join_next().await.is_some() {}
        Ok(())
    }
}

async fn accept_loop(
    inner: Arc<ServiceInner>,
    listener: BoundListener,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut sessions: JoinSet<()> = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            _ = shutdown.changed() => break,
            result = listener.listener.accept() => {
                match result {
                    Ok((tcp, peer)) => {
                        if let Some(guard) = inner.limiter.acquire(peer.ip()) {
                            let inner = Arc::clone(&inner);
                            let spec = SessionSpec {
                                protocol: listener.protocol,
                                starttls: listener.starttls,
                                #[cfg(feature = "tls")]
                                tls: listener.tls.clone(),
                                local: listener.addr,
                            };
                            sessions.spawn(async move {
                                // guard 与连接任务同生命周期：任务结束即归还名额
                                let _guard = guard;
                                serve(inner, spec, tcp, peer).await;
                            });
                        } else {
                            let protocol = listener.protocol;
                            sessions.spawn(async move { reject_connection(tcp, protocol).await });
                        }
                    }
                    Err(e) => {
                        xorevia_telemetry::log(
                            Level::Warn,
                            "mail",
                            &format!("accept 失败（{}）: {e}", listener.addr),
                        );
                        // 与 xorevia-rt 一致：accept 错误不让循环失控空转
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                }
            }
        }
    }

    sessions.abort_all();
    while sessions.join_next().await.is_some() {}
}

async fn reject_connection(mut tcp: TcpStream, protocol: MailProtocol) {
    let _ = tokio::time::timeout(
        Duration::from_secs(2),
        tcp.write_all(rejection_line(protocol).as_bytes()),
    )
    .await;
    let _ = tcp.shutdown().await;
}

struct SessionSpec {
    protocol: MailProtocol,
    starttls: Starttls,
    #[cfg(feature = "tls")]
    tls: Option<Arc<tokio_rustls::TlsAcceptor>>,
    local: SocketAddr,
}

async fn serve(inner: Arc<ServiceInner>, spec: SessionSpec, tcp: TcpStream, peer: SocketAddr) {
    let _ = tcp.set_nodelay(true);
    let local = tcp.local_addr().unwrap_or(spec.local);
    let session = Session {
        settings: Arc::clone(&inner.settings),
        auth_http: Arc::clone(&inner.auth_http),
        #[cfg(feature = "tls")]
        upstream_tls: inner.upstream_tls.clone(),
        protocol: spec.protocol,
        starttls: spec.starttls,
        #[cfg(feature = "tls")]
        tls: spec.tls,
        conn: Conn::new(StreamIo::plain(tcp), inner.settings.max_line_bytes),
        peer,
        local,
        log: inner.log.clone(),
        auth_user: None,
        upstream: None,
        upstream_bytes_in: 0,
        upstream_bytes_out: 0,
        started: Instant::now(),
        tls_active: false,
        errors: 0,
    };

    match spec.protocol {
        #[cfg(feature = "smtp")]
        MailProtocol::Smtp => crate::smtp::handle(session).await,
        #[cfg(feature = "pop3")]
        MailProtocol::Pop3 => crate::pop3::handle(session).await,
        #[cfg(feature = "imap")]
        MailProtocol::Imap => crate::imap::handle(session).await,
        #[allow(unreachable_patterns)]
        _ => {
            // listen() 已拒绝未编译协议；走到这里说明内部状态不一致
            xorevia_telemetry::log(
                Level::Error,
                "mail",
                &format!("{} 无处理实现（对应 feature 未编译）", spec.protocol),
            );
        }
    }
}
