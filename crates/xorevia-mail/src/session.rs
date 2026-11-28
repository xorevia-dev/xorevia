//! 会话公共层：认证回调、上游建连、双向转发、会话终态与日志。
//!
//! 三种协议的前端报文不同，但"认证 → 建连 → 上游握手 → 透传"这条骨架相同，
//! 差异只在各自的 [`crate::smtp`] / [`crate::pop3`] / [`crate::imap`] 里。

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use xorevia_telemetry::Level;
use tokio::net::TcpStream;

use crate::auth::{AuthGrant, AuthHttp, AuthOutcome, AuthQuery};
use crate::config::{MailProtocol, MailSettings, Starttls};
use crate::io::StreamIo;
use crate::line::{Conn, ConnError};
use crate::log::{MailLog, MailSessionRecord};

/// 会话期间的共享状态。
pub(crate) struct Session {
    pub(crate) settings: Arc<MailSettings>,
    pub(crate) auth_http: Arc<AuthHttp>,
    #[cfg(feature = "tls")]
    pub(crate) upstream_tls: Option<Arc<rustls::ClientConfig>>,
    pub(crate) protocol: MailProtocol,
    pub(crate) starttls: Starttls,
    #[cfg(feature = "tls")]
    pub(crate) tls: Option<Arc<tokio_rustls::TlsAcceptor>>,
    pub(crate) conn: Conn,
    pub(crate) peer: SocketAddr,
    pub(crate) local: SocketAddr,
    pub(crate) log: Option<Arc<MailLog>>,
    /// 认证通过的用户名（auth_http 的 Auth-User 可回填改写）
    pub(crate) auth_user: Option<String>,
    pub(crate) upstream: Option<SocketAddr>,
    pub(crate) upstream_bytes_in: u64,
    pub(crate) upstream_bytes_out: u64,
    pub(crate) started: Instant,
    pub(crate) tls_active: bool,
    /// 协议错误计数，超过 `max_errors` 时断开（nginx `max_errors` 语义）
    pub(crate) errors: usize,
}

/// 认证阶段的三类失败。区分它们是为了给客户端正确的错误码：
/// 凭据错是 4xx，回调故障和上游故障是服务侧问题。
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum AuthFailure {
    /// auth_http 明确拒绝，`text` 可回给客户端
    Rejected(String),
    /// auth_http 不可用/响应不合法
    Service(String),
    /// 上游建连或上游握手失败
    Upstream(String),
}

/// 会话终态。`status` 直接写进 `$mail_status`。
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum SessionEnd {
    /// 客户端主动退出（QUIT / LOGOUT）
    Quit,
    /// 任意一侧正常关闭
    Closed,
    /// 空闲超时
    Timeout,
    /// 认证后转发阶段正常结束
    RelayDone,
    AuthRejected(String),
    AuthService(String),
    Upstream(String),
    /// 客户端报文不合法（或错误次数超限）
    Protocol(String),
}

impl SessionEnd {
    pub(crate) fn status(&self) -> &'static str {
        match self {
            SessionEnd::Quit | SessionEnd::RelayDone => "ok",
            SessionEnd::Closed => "closed",
            SessionEnd::Timeout => "timeout",
            SessionEnd::AuthRejected(_) => "auth_failed",
            SessionEnd::AuthService(_) => "auth_service_error",
            SessionEnd::Upstream(_) => "upstream_error",
            SessionEnd::Protocol(_) => "protocol_error",
        }
    }

    pub(crate) fn detail(&self) -> Option<&str> {
        match self {
            SessionEnd::AuthRejected(t)
            | SessionEnd::AuthService(t)
            | SessionEnd::Upstream(t)
            | SessionEnd::Protocol(t) => Some(t),
            _ => None,
        }
    }
}

impl From<ConnError> for SessionEnd {
    fn from(e: ConnError) -> Self {
        match e {
            ConnError::Timeout => SessionEnd::Timeout,
            ConnError::Closed | ConnError::Io(_) => SessionEnd::Closed,
            ConnError::TooLong(n) => SessionEnd::Protocol(format!("单行超过 {n} 字节")),
            ConnError::Protocol(msg) => SessionEnd::Protocol(msg),
        }
    }
}

impl Session {
    pub(crate) fn timeout(&self) -> Duration {
        self.settings.timeout
    }

    pub(crate) async fn read_line(&mut self) -> Result<String, ConnError> {
        let timeout = self.timeout();
        self.conn.read_line(timeout).await
    }

    pub(crate) async fn read_line_opt(&mut self) -> Result<Option<String>, ConnError> {
        let timeout = self.timeout();
        self.conn.read_line_or_eof(timeout).await
    }

    pub(crate) async fn write_line(&mut self, line: &str) -> Result<(), ConnError> {
        let timeout = self.timeout();
        self.conn.write_line(line, timeout).await
    }

    /// 协议错误计数；返回 `true` 表示应结束会话。
    pub(crate) fn note_error(&mut self) -> bool {
        self.errors += 1;
        self.errors > self.settings.max_errors
    }

    /// 在已建立的明文连接上升级 STARTTLS。
    #[cfg(feature = "tls")]
    pub(crate) async fn upgrade_tls(&mut self) -> Result<(), ConnError> {
        let acceptor = self.tls.clone().ok_or_else(|| {
            ConnError::Protocol("该监听端未配置 TLS 证书，starttls 不可用".into())
        })?;
        let timeout = self.timeout();
        tokio::time::timeout(timeout, self.conn.upgrade_tls(&acceptor))
            .await
            .map_err(|_| ConnError::Timeout)??;
        self.tls_active = true;
        Ok(())
    }

    /// 调 auth_http。成功时用返回值里的凭据（可能被认证服务改写）。
    pub(crate) async fn authorize(
        &mut self,
        user: &str,
        pass: &str,
        login_attempt: u32,
    ) -> Result<AuthGrant, AuthFailure> {
        let query = AuthQuery {
            user,
            pass,
            protocol: self.protocol.as_str(),
            login_attempt,
            ssl: self.tls_active,
        };
        match self.auth_http.authenticate(&query).await {
            AuthOutcome::Granted(mut grant) => {
                // auth_http 未回填 Auth-User/Auth-Pass 时沿用客户端凭据
                // （nginx 同样只在响应头出现时才改写上游登录信息）。
                if grant.user.is_empty() {
                    grant.user = user.to_string();
                }
                if grant.pass.is_empty() {
                    grant.pass = pass.to_string();
                }
                self.auth_user = Some(grant.user.clone());
                Ok(grant)
            }
            AuthOutcome::Rejected { text } => Err(AuthFailure::Rejected(text)),
            AuthOutcome::Failed(msg) => {
                xorevia_telemetry::log(
                    Level::Warn,
                    "mail-auth-http",
                    &format!("{} 客户端 {} 认证回调失败: {msg}", self.protocol, self.peer),
                );
                Err(AuthFailure::Service(msg))
            }
        }
    }

    pub(crate) fn upstream_requires_tls(&self) -> bool {
        self.upstream
            .is_some_and(|peer| self.settings.upstream_tls.requires_tls(peer.ip()))
    }

    /// 在发送任何上游凭据前完成 STARTTLS；证书链与主机名始终校验。
    pub(crate) async fn start_upstream_tls(
        &self,
        upstream: &mut Conn,
        server: &str,
    ) -> Result<(), AuthFailure> {
        if !self.upstream_requires_tls() {
            return Ok(());
        }
        #[cfg(feature = "tls")]
        {
            let config = self
                .upstream_tls
                .clone()
                .ok_or_else(|| AuthFailure::Upstream("上游要求 STARTTLS，但未配置信任锚".into()))?;
            let name = match server.parse::<IpAddr>() {
                Ok(ip) => rustls::pki_types::ServerName::IpAddress(ip.into()),
                Err(_) => rustls::pki_types::ServerName::try_from(server.to_string())
                    .map_err(|_| AuthFailure::Upstream("上游 TLS 主机名非法".into()))?,
            };
            tokio::time::timeout(self.timeout(), upstream.upgrade_client_tls(name, config))
                .await
                .map_err(|_| AuthFailure::Upstream("上游 STARTTLS 握手超时".into()))?
                .map_err(|e| AuthFailure::Upstream(format!("上游 STARTTLS 握手失败: {e}")))
        }
        #[cfg(not(feature = "tls"))]
        {
            let _ = (upstream, server);
            Err(AuthFailure::Upstream(
                "上游要求 STARTTLS，但当前构建未启用 tls feature".into(),
            ))
        }
    }

    /// 连接 auth_http 指定的上游。
    pub(crate) async fn connect_upstream(
        &mut self,
        grant: &AuthGrant,
    ) -> Result<Conn, AuthFailure> {
        let timeout = self.settings.connect_timeout;
        if let Ok(ip) = grant.server.parse::<IpAddr>()
            && self.settings.upstream_tls.requires_tls(ip)
        {
            #[cfg(not(feature = "tls"))]
            return Err(AuthFailure::Upstream(
                "非回环上游需要 STARTTLS，但当前构建未启用 tls feature".into(),
            ));
            #[cfg(feature = "tls")]
            if self.upstream_tls.is_none() {
                return Err(AuthFailure::Upstream(
                    "非回环上游需要 STARTTLS 信任锚（upstream_tls_ca）".into(),
                ));
            }
        }
        let tcp = tokio::time::timeout(
            timeout,
            TcpStream::connect((grant.server.as_str(), grant.port)),
        )
        .await
        .map_err(|_| {
            AuthFailure::Upstream(format!(
                "连接上游 {}:{} 超时（{}ms）",
                grant.server,
                grant.port,
                timeout.as_millis()
            ))
        })?
        .map_err(|e| {
            AuthFailure::Upstream(format!(
                "连接上游 {}:{} 失败: {e}",
                grant.server, grant.port
            ))
        })?;
        let _ = tcp.set_nodelay(true);
        let peer = tcp
            .peer_addr()
            .map_err(|e| AuthFailure::Upstream(format!("读取上游对端失败: {e}")))?;
        if self.settings.upstream_tls.requires_tls(peer.ip()) {
            #[cfg(not(feature = "tls"))]
            return Err(AuthFailure::Upstream(
                "非回环上游需要 STARTTLS，但当前构建未启用 tls feature".into(),
            ));
            #[cfg(feature = "tls")]
            if self.upstream_tls.is_none() {
                return Err(AuthFailure::Upstream(
                    "非回环上游需要 STARTTLS 信任锚（upstream_tls_ca）".into(),
                ));
            }
        }
        self.upstream = Some(peer);
        Ok(Conn::new(
            StreamIo::plain(tcp),
            self.settings.max_line_bytes,
        ))
    }

    /// 会话收尾：写日志 + 非正常结束记一条 WARN。
    pub(crate) fn finish(&mut self, end: SessionEnd) {
        let status = end.status();
        if let Some(detail) = end.detail() {
            xorevia_telemetry::log(
                Level::Warn,
                "mail",
                &format!(
                    "{} 会话结束（{status}）客户端 {} 用户 {}: {detail}",
                    self.protocol,
                    self.peer,
                    self.auth_user.as_deref().unwrap_or("-"),
                ),
            );
        }

        if let Some(log) = &self.log {
            let record = MailSessionRecord {
                protocol: self.protocol.as_str(),
                client: self.peer,
                server: self.local,
                starttls: self.tls_active,
                upstream: self.upstream,
                auth_user: self.auth_user.clone(),
                status,
                duration: self.started.elapsed(),
                client_bytes_in: self.conn.bytes_in,
                client_bytes_out: self.conn.bytes_out,
                upstream_bytes_in: self.upstream_bytes_in,
                upstream_bytes_out: self.upstream_bytes_out,
            };
            log.write(&record);
        }
    }

    /// 把上游的字节计数搬进会话记录。
    pub(crate) fn absorb_upstream_counts(&mut self, upstream: &Conn) {
        self.upstream_bytes_in = upstream.bytes_in;
        self.upstream_bytes_out = upstream.bytes_out;
    }
}

/// 只保留第一行并剥掉控制字符：把外部文本回给客户端前的统一净化
/// （auth_http 的 Auth-Status 与上游错误行都来自进程外，不能原文直出）。
pub(crate) fn one_line(text: &str) -> String {
    let line: String = text
        .lines()
        .next()
        .unwrap_or("")
        .chars()
        .filter(|c| !c.is_control())
        .collect();
    if line.trim().is_empty() {
        "Authentication failed".to_string()
    } else {
        line.trim().to_string()
    }
}

/// 认证成功后进入透传。
///
/// 语义：
/// - 先把握手阶段残留在两个缓冲区里的字节按原方向补发，再开始双向复制；
/// - 任意方向 `timeout` 内无数据即结束会话（nginx `timeout` 是空闲超时）；
/// - 任意一侧正常关闭即结束（邮件协议没有需要额外协商的关闭流程）。
pub(crate) async fn relay(
    client: &mut Conn,
    upstream: &mut Conn,
    idle: Duration,
) -> Result<(), ConnError> {
    let pending = client.take_pending();
    if !pending.is_empty() {
        upstream.write_all(&pending, idle).await?;
    }
    let pending = upstream.take_pending();
    if !pending.is_empty() {
        client.write_all(&pending, idle).await?;
    }

    loop {
        let (from_client, read) = tokio::select! {
            r = client.read_chunk(idle) => (true, r),
            r = upstream.read_chunk(idle) => (false, r),
        };
        match read {
            Ok(bytes) => {
                if from_client {
                    upstream.write_all(&bytes, idle).await?;
                } else {
                    client.write_all(&bytes, idle).await?;
                }
            }
            // 正常关闭：结束透传而不是报错
            Err(ConnError::Closed) => return Ok(()),
            Err(e) => return Err(e),
        }
    }
}
