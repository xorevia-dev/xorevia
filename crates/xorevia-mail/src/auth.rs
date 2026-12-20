//! `auth_http` 认证回调客户端（自研最小 HTTP/1.0 客户端）。
//!
//! 凭据通过 `Auth-User`/`Auth-Pass` 头发给认证服务，因此只接受两种链路：
//! `https://`（校验证书与主机名）或显式标记为允许的回环 `http://`。

#[cfg(feature = "tls")]
use std::sync::Arc;
use std::time::Duration;

use xorevia_core::error::AppError;
use xorevia_core::util::addr::split_authority;
#[cfg(feature = "tls")]
use rustls::pki_types::{CertificateDer, ServerName};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::io::StreamIo;

/// 认证通过后拿到的上游信息。
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AuthGrant {
    pub server: String,
    pub port: u16,
    pub user: String,
    pub pass: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum AuthOutcome {
    Granted(AuthGrant),
    Rejected { text: String },
    Failed(String),
}

#[derive(Clone, Debug)]
struct Endpoint {
    host: String,
    port: u16,
    path: String,
    host_header: String,
    #[cfg(feature = "tls")]
    server_name: String,
    tls: bool,
}

#[derive(Clone, Debug)]
pub(crate) struct AuthHttp {
    endpoint: Endpoint,
    headers: Vec<(String, String)>,
    timeout: Duration,
    max_head_bytes: usize,
    #[cfg(feature = "tls")]
    tls_config: Option<Arc<rustls::ClientConfig>>,
    allow_plaintext: bool,
}

pub(crate) struct AuthQuery<'a> {
    pub user: &'a str,
    pub pass: &'a str,
    pub protocol: &'a str,
    pub login_attempt: u32,
    pub ssl: bool,
}

/// 构造邮件客户端共用的 TLS 配置：信任锚由调用方显式提供，绝不关闭校验。
#[cfg(feature = "tls")]
pub(crate) fn tls_client_config(cas: &[Vec<u8>]) -> Result<Arc<rustls::ClientConfig>, AppError> {
    let mut roots = rustls::RootCertStore::empty();
    for pem in cas {
        for der in xorevia_core::util::pem::certificates(pem)
            .map_err(|e| AppError::Internal(format!("mail TLS 信任锚解析失败: {e}")))?
        {
            roots
                .add(CertificateDer::from(der))
                .map_err(|e| AppError::Internal(format!("mail TLS 信任锚无效: {e}")))?;
        }
    }
    if roots.is_empty() {
        return Err(AppError::Internal("mail TLS 未配置任何可用信任锚".into()));
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(|e| AppError::Internal(format!("mail TLS 协议版本配置失败: {e}")))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(config))
}

impl AuthHttp {
    pub(crate) fn new(url: &str) -> Result<Self, AppError> {
        let endpoint = parse_endpoint(url)?;
        Ok(AuthHttp {
            endpoint,
            headers: Vec::new(),
            timeout: Duration::from_secs(60),
            max_head_bytes: 16 * 1024,
            #[cfg(feature = "tls")]
            tls_config: None,
            allow_plaintext: false,
        })
    }

    pub(crate) fn header(mut self, name: &str, value: &str) -> Result<Self, AppError> {
        validate_header_name(name)?;
        if value.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
            return Err(AppError::Internal(format!(
                "auth_http_header {name} 的值包含 CR/LF/NUL"
            )));
        }
        let lower = name.to_ascii_lowercase();
        self.headers
            .retain(|(n, _)| n.to_ascii_lowercase() != lower);
        self.headers.push((name.to_string(), value.to_string()));
        Ok(self)
    }

    pub(crate) fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    pub(crate) fn allow_plaintext(mut self, allow: bool) -> Self {
        self.allow_plaintext = allow;
        self
    }

    #[cfg_attr(not(feature = "tls"), allow(unused_mut))] // 无 TLS 时只校验 https 并返回错误，不改配置。
    pub(crate) fn trusted_cas(mut self, cas: &[Vec<u8>]) -> Result<Self, AppError> {
        // 无 tls 构建遇到 https 端点必须在这里报错：静默丢掉信任锚 = 假开关
        #[cfg(feature = "tls")]
        {
            if self.endpoint.tls {
                self.tls_config = Some(tls_client_config(cas)?);
            }
        }
        #[cfg(not(feature = "tls"))]
        {
            let _ = cas;
            if self.endpoint.tls {
                return Err(AppError::Internal(
                    "本构建未编译 'tls' feature，https auth_http 不可用（请启用 xorevia-mail/tls）".into(),
                ));
            }
        }
        Ok(self)
    }

    pub(crate) fn validate_transport(&self) -> Result<(), AppError> {
        if self.endpoint.tls {
            #[cfg(feature = "tls")]
            {
                if self.tls_config.is_none() {
                    return Err(AppError::Internal(
                        "https auth_http 需要显式配置信任锚（MailServer::auth_http_ca）".into(),
                    ));
                }
            }
            #[cfg(not(feature = "tls"))]
            {
                return Err(AppError::Internal(
                    "本构建未编译 'tls' feature，https auth_http 不可用（请启用 xorevia-mail/tls）".into(),
                ));
            }
        } else if !self.allow_plaintext
            && !self.endpoint.host.eq_ignore_ascii_case("localhost")
            && !self
                .endpoint
                .host
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_loopback())
        {
            return Err(AppError::Internal(
                "非回环 auth_http 禁止默认明文凭据链路；请使用 https + auth_http_ca，或显式 allow_plaintext_auth_http".into(),
            ));
        }
        Ok(())
    }

    /// 建立到 auth_http 的流：tls feature 编译时按需做客户端 TLS 握手；
    /// 未编译时 https 端点直接报错——凭据链路绝不静默降级明文。
    #[cfg(feature = "tls")]
    async fn open_stream(&self, tcp: TcpStream) -> Result<StreamIo, String> {
        if !self.endpoint.tls {
            return Ok(StreamIo::plain(tcp));
        }
        let config = self
            .tls_config
            .clone()
            .ok_or_else(|| "https auth_http 未配置 TLS 信任锚".to_string())?;
        let name = ServerName::try_from(self.endpoint.server_name.clone())
            .map_err(|_| "auth_http 主机名不是合法 TLS ServerName".to_string())?;
        let connector = tokio_rustls::TlsConnector::from(config);
        StreamIo::plain(tcp)
            .into_client_tls(&connector, name)
            .await
            .map_err(|e| format!("auth_http TLS 握手失败: {e}"))
    }

    #[cfg(not(feature = "tls"))]
    async fn open_stream(&self, tcp: TcpStream) -> Result<StreamIo, String> {
        if self.endpoint.tls {
            return Err(
                "本构建未编译 'tls' feature，https auth_http 不可用（请启用 xorevia-mail/tls）".to_string(),
            );
        }
        Ok(StreamIo::plain(tcp))
    }

    pub(crate) async fn authenticate(&self, query: &AuthQuery<'_>) -> AuthOutcome {
        let request = self.build_request(query);
        let fut = async {
            let tcp = TcpStream::connect((self.endpoint.host.as_str(), self.endpoint.port))
                .await
                .map_err(|e| format!("连接 auth_http 失败: {e}"))?;
            let peer = tcp
                .peer_addr()
                .map_err(|e| format!("读取 auth_http 对端失败: {e}"))?;
            // DNS 解析结果也要过回环门，避免 localhost 被 hosts/解析层改写到公网。
            if !self.endpoint.tls && !self.allow_plaintext && !peer.ip().is_loopback() {
                return Err("非回环 auth_http 明文凭据链路被拒绝".to_string());
            }
            let _ = tcp.set_nodelay(true);
            let mut stream = self.open_stream(tcp).await?;
            stream
                .write_all(&request)
                .await
                .map_err(|e| format!("写 auth_http 请求失败: {e}"))?;
            let head = read_head(&mut stream, self.max_head_bytes).await?;
            Ok(parse_response(&head, query.protocol))
        };

        match tokio::time::timeout(self.timeout, fut).await {
            Ok(Ok(outcome)) => outcome,
            Ok(Err(msg)) => AuthOutcome::Failed(msg),
            Err(_) => {
                AuthOutcome::Failed(format!("auth_http 超时（{}ms）", self.timeout.as_millis()))
            }
        }
    }

    fn build_request(&self, query: &AuthQuery<'_>) -> Vec<u8> {
        let mut req = String::with_capacity(512);
        req.push_str("POST ");
        req.push_str(&self.endpoint.path);
        req.push_str(" HTTP/1.0\r\nHost: ");
        req.push_str(&self.endpoint.host_header);
        req.push_str("\r\nAuth-User: ");
        req.push_str(&sanitize(query.user));
        req.push_str("\r\nAuth-Pass: ");
        req.push_str(&sanitize(query.pass));
        req.push_str("\r\nAuth-Protocol: ");
        req.push_str(query.protocol);
        req.push_str("\r\nAuth-Login-Attempt: ");
        req.push_str(&query.login_attempt.to_string());
        req.push_str("\r\nAuth-SSL: ");
        req.push_str(if query.ssl { "on" } else { "off" });
        req.push_str("\r\n");
        for (name, value) in &self.headers {
            req.push_str(name);
            req.push_str(": ");
            req.push_str(value);
            req.push_str("\r\n");
        }
        req.push_str("Content-Length: 0\r\nConnection: close\r\n\r\n");
        req.into_bytes()
    }
}

/// 配置错误会把原始 URL 带进启动日志；userinfo 中的口令不能随之泄露。
/// 只遮蔽 authority 中最后一个 `@` 之前的内容，保留主机、端口、路径与查询，
/// 便于定位拼写错误。无 scheme 的坏输入也按同一规则处理。
fn redact_endpoint_url(url: &str) -> String {
    let (prefix, rest) = match url.find("://") {
        Some(pos) => (&url[..pos + 3], &url[pos + 3..]),
        None => ("", url),
    };
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    let Some(at) = authority.rfind('@') else {
        return url.to_string();
    };
    format!(
        "{prefix}***@{}{}",
        &authority[at + 1..],
        &rest[authority_end..]
    )
}

fn parse_endpoint(url: &str) -> Result<Endpoint, AppError> {
    let redacted = redact_endpoint_url(url);
    let (tls, rest) = if let Some(rest) = url.strip_prefix("https://") {
        (true, rest)
    } else if let Some(rest) = url.strip_prefix("http://") {
        (false, rest)
    } else {
        return Err(AppError::Internal(format!(
            "auth_http 只支持 http:// 或 https://（收到 {redacted}）"
        )));
    };
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let auth = split_authority(authority)
        .ok_or_else(|| AppError::Internal(format!("auth_http 地址不合法: {redacted}")))?;
    if auth.bracketed && auth.port.is_none() {
        return Err(AppError::Internal(format!(
            "auth_http 的 IPv6 地址必须带端口: {redacted}"
        )));
    }
    if path.bytes().any(|b| b <= b' ' || b == 0x7f) {
        return Err(AppError::Internal(format!(
            "auth_http 路径含空白/控制字符: {redacted}"
        )));
    }
    Ok(Endpoint {
        host: auth.host.to_string(),
        #[cfg(feature = "tls")]
        server_name: auth.host.to_string(),
        port: auth.port.unwrap_or(if tls { 443 } else { 80 }),
        path: path.to_string(),
        host_header: authority.to_string(),
        tls,
    })
}

fn validate_header_name(name: &str) -> Result<(), AppError> {
    if name.is_empty()
        || !name.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'-' | b'_'
                        | b'.'
                        | b'!'
                        | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'^'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
    {
        return Err(AppError::Internal(format!(
            "auth_http_header 名称不合法: {name}"
        )));
    }
    Ok(())
}

fn sanitize(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        if ch == '\r' || ch == '\n' || ch == '\0' {
            out.push(' ');
        } else {
            out.push(ch);
        }
    }
    out
}

async fn read_head<R>(stream: &mut R, limit: usize) -> Result<String, String>
where
    R: AsyncRead + Unpin,
{
    let mut buf = Vec::with_capacity(1024);
    loop {
        if let Some(end) = head_end(&buf) {
            buf.truncate(end);
            return Ok(String::from_utf8_lossy(&buf).into_owned());
        }
        if buf.len() > limit {
            return Err(format!("auth_http 响应头超过 {limit} 字节"));
        }
        let mut chunk = [0u8; 1024];
        let n = stream
            .read(&mut chunk)
            .await
            .map_err(|e| format!("读 auth_http 响应失败: {e}"))?;
        if n == 0 {
            return Err("auth_http 在响应头中间关闭连接".to_string());
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

fn head_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4)
}

pub(crate) fn parse_response(head: &str, protocol: &str) -> AuthOutcome {
    let mut lines = head.split('\n').map(|l| l.strip_suffix('\r').unwrap_or(l));
    let Some(status_line) = lines.next() else {
        return AuthOutcome::Failed("auth_http 响应为空".into());
    };
    let mut parts = status_line.split_whitespace();
    let _version = parts.next();
    let code = parts.next().unwrap_or("");
    if code != "200" {
        return AuthOutcome::Failed(format!("auth_http 返回 HTTP {code}（只接受 200）"));
    }

    let mut auth_status: Option<String> = None;
    let mut auth_server: Option<String> = None;
    let mut auth_port: Option<u16> = None;
    let mut auth_user: Option<String> = None;
    let mut auth_pass: Option<String> = None;
    let mut auth_protocol: Option<String> = None;

    for line in lines {
        if line.is_empty() {
            break;
        }
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim().to_ascii_lowercase();
        let value = value.trim();
        match name.as_str() {
            "auth-status" => auth_status = Some(value.to_string()),
            "auth-server" => auth_server = Some(value.to_string()),
            "auth-port" => match value.parse::<u16>() {
                Ok(p) => auth_port = Some(p),
                Err(_) => {
                    return AuthOutcome::Failed(format!(
                        "auth_http 的 Auth-Port 不是合法端口: {value}"
                    ));
                }
            },
            "auth-user" => auth_user = Some(value.to_string()),
            "auth-pass" => auth_pass = Some(value.to_string()),
            "auth-protocol" => auth_protocol = Some(value.to_string()),
            _ => {}
        }
    }

    let Some(status) = auth_status else {
        return AuthOutcome::Failed("auth_http 响应缺少 Auth-Status".into());
    };
    if !status.eq_ignore_ascii_case("OK") {
        let text = first_line(&status);
        return AuthOutcome::Rejected {
            text: if text.is_empty() {
                "Authentication failed".to_string()
            } else {
                text
            },
        };
    }
    if let Some(p) = auth_protocol
        && !p.eq_ignore_ascii_case(protocol)
    {
        return AuthOutcome::Failed(format!(
            "auth_http 的 Auth-Protocol={p} 与会话协议 {protocol} 不一致"
        ));
    }

    let server = match auth_server {
        Some(s) if !s.is_empty() => s,
        _ => return AuthOutcome::Failed("auth_http 认证通过但缺少 Auth-Server".into()),
    };
    let port = match auth_port {
        Some(p) => p,
        None => return AuthOutcome::Failed("auth_http 认证通过但缺少 Auth-Port".into()),
    };
    AuthOutcome::Granted(AuthGrant {
        server,
        port,
        user: auth_user.unwrap_or_default(),
        pass: auth_pass.unwrap_or_default(),
    })
}

fn first_line(text: &str) -> String {
    text.lines()
        .next()
        .unwrap_or("")
        .chars()
        .filter(|c| !c.is_control())
        .collect::<String>()
        .trim()
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoint_accepts_http_and_https() {
        assert!(AuthHttp::new("127.0.0.1:9000/auth").is_err());
        let a = AuthHttp::new("http://127.0.0.1:9000/auth").unwrap();
        assert_eq!(a.endpoint.port, 9000);
        assert_eq!(a.endpoint.path, "/auth");
        let b = AuthHttp::new("https://auth.example.com").unwrap();
        assert!(b.endpoint.tls);
        assert_eq!(b.endpoint.port, 443);
        assert_eq!(b.endpoint.path, "/");
    }

    #[test]
    fn endpoint_errors_never_echo_userinfo_secrets() {
        let detail = |url| match AuthHttp::new(url) {
            Err(AppError::Internal(detail)) => detail,
            other => panic!("期望内部配置错误，实际为 {other:?}"),
        };

        let raw = "http://admin:top-secret@127.0.0.1:bad/auth";
        let text = detail(raw);
        assert!(!text.contains("top-secret"), "{text}");
        assert!(!text.contains("admin:"), "{text}");
        assert!(text.contains("***@127.0.0.1:bad/auth"), "{text}");

        let text = detail("http://admin:top-secret@[::1]/auth");
        assert!(!text.contains("top-secret"), "{text}");

        let text = detail("ftp://admin:top-secret@127.0.0.1/auth");
        assert!(!text.contains("top-secret"), "{text}");
    }

    #[test]
    fn public_plaintext_auth_requires_explicit_opt_out() {
        assert!(
            AuthHttp::new("http://192.0.2.10/auth")
                .unwrap()
                .validate_transport()
                .is_err()
        );
        assert!(
            AuthHttp::new("http://auth.example.com/auth")
                .unwrap()
                .validate_transport()
                .is_err()
        );
        assert!(
            AuthHttp::new("http://127.0.0.1/auth")
                .unwrap()
                .validate_transport()
                .is_ok()
        );
        assert!(
            AuthHttp::new("http://192.0.2.10/auth")
                .unwrap()
                .allow_plaintext(true)
                .validate_transport()
                .is_ok()
        );
        assert!(
            AuthHttp::new("https://auth.example.com/auth")
                .unwrap()
                .validate_transport()
                .is_err(),
            "https 必须有信任锚"
        );
    }

    #[test]
    fn header_value_rejects_crlf() {
        let a = AuthHttp::new("http://127.0.0.1:9000/auth").unwrap();
        assert!(a.header("X-Auth-Key", "secret").is_ok());
        let a = AuthHttp::new("http://127.0.0.1:9000/auth").unwrap();
        assert!(a.header("X-Auth-Key", "a\r\nInjected: 1").is_err());
    }

    #[test]
    fn parses_success() {
        let head = "HTTP/1.0 200 OK\r\nAuth-Status: OK\r\nAuth-Server: 10.0.0.1\r\nAuth-Port: 110\r\nAuth-User: alice\r\nAuth-Pass: s3cret\r\n\r\n";
        assert_eq!(
            parse_response(head, "pop3"),
            AuthOutcome::Granted(AuthGrant {
                server: "10.0.0.1".into(),
                port: 110,
                user: "alice".into(),
                pass: "s3cret".into(),
            })
        );
    }

    #[test]
    fn parses_rejection_text() {
        let head = "HTTP/1.0 200 OK\r\nAuth-Status: Invalid credentials\r\n\r\n";
        assert_eq!(
            parse_response(head, "imap"),
            AuthOutcome::Rejected {
                text: "Invalid credentials".into()
            }
        );
    }

    #[test]
    fn rejects_non_200_and_missing_fields() {
        let head = "HTTP/1.0 403 Forbidden\r\nAuth-Status: OK\r\n\r\n";
        assert!(matches!(
            parse_response(head, "smtp"),
            AuthOutcome::Failed(_)
        ));
        let head = "HTTP/1.0 200 OK\r\nAuth-Status: OK\r\nAuth-Server: 10.0.0.1\r\n\r\n";
        assert!(matches!(
            parse_response(head, "smtp"),
            AuthOutcome::Failed(_)
        ));
        let head = "HTTP/1.0 200 OK\r\nAuth-Server: 10.0.0.1\r\nAuth-Port: 25\r\n\r\n";
        assert!(matches!(
            parse_response(head, "smtp"),
            AuthOutcome::Failed(_)
        ));
    }

    #[test]
    fn protocol_mismatch_is_failure() {
        let head = "HTTP/1.0 200 OK\r\nAuth-Status: OK\r\nAuth-Protocol: pop3\r\nAuth-Server: 10.0.0.1\r\nAuth-Port: 110\r\n\r\n";
        assert!(matches!(
            parse_response(head, "smtp"),
            AuthOutcome::Failed(_)
        ));
    }
}
