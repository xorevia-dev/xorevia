//! SMTP 代理前端（对齐 nginx `ngx_mail_smtp_module` 的主流程）。
//!
//! 会话形态：
//!
//! ```text
//! 客户端                 代理                         auth_http        上游 SMTP
//!   |  连接                 |                              |                |
//!   |<---- 220 ESMTP ----   |                              |                |
//!   |---- EHLO -----------> |<---- 250 能力 -------------  |                |
//!   |---- AUTH PLAIN -----> |---- POST /auth -------------->|                |
//!   |                       |<---- Auth-Server/Port --------|                |
//!   |                       |---- 连接 / EHLO / [XCLIENT] ----------------->|
//!   |                       |---- AUTH PLAIN <重建凭据> ------------------->|
//!   |                       |<---- 235 ---------------------                |
//!   |<---- 235 ------------- |                                             |
//!   |<==================== 双向透传（空闲超时）====================>|
//! ```
//!
//! 与 nginx 对齐的部分：
//! - 问候/能力行、`STARTTLS`、`AUTH PLAIN`/`AUTH LOGIN`、`xclient`、
//!   `proxy_pass_error_message`、认证失败 `535 5.7.8`；
//! - 上游统一用 **AUTH PLAIN** 重建凭据（auth_http 可改写 Auth-User/Auth-Pass），
//!   不转发客户端原始 AUTH 行——客户端用 LOGIN 时上游仍然拿 PLAIN。
//!
//! 已知缺口（记录在 `agent/14-Nginx功能对齐.md`）：
//! - 不支持 `AUTH CRAM-MD5` / `AUTH XOAUTH2` / `smtp_auth none` 以外的机制清单配置；
//! - 不做 SMTP 内容（DATA）审查，纯字节透传；
//! - 不实现 `proxy_smtp_auth`（代理到上游时使用上游已认证状态）等扩展指令。

use base64::Engine;
use xorevia_telemetry::Level;

use crate::auth::AuthGrant;
use crate::line::ConnError;
use crate::session::{AuthFailure, Session, SessionEnd, one_line, relay};

const AUTH_FAIL: &str = "535 5.7.8 Authentication failed";
const AUTH_SERVICE_FAIL: &str = "451 4.4.0 Authentication service unavailable";
const UPSTREAM_FAIL: &str = "421 4.4.0 Upstream server unavailable";
const STARTTLS_REQUIRED: &str = "530 5.7.0 Must issue a STARTTLS command first";

pub(crate) async fn handle(mut session: Session) {
    let end = dialogue(&mut session).await;
    session.finish(end);
}

async fn dialogue(s: &mut Session) -> SessionEnd {
    let name = s.settings.server_name.clone();
    if let Err(e) = s.write_line(&format!("220 {name} ESMTP")).await {
        return e.into();
    }

    let mut attempts = 0u32;
    loop {
        let line = match s.read_line_opt().await {
            Ok(Some(line)) => line,
            Ok(None) => return SessionEnd::Closed,
            Err(e) => return e.into(),
        };
        let (verb, rest) = split_command(&line);
        let verb = verb.to_ascii_uppercase();

        // starttls only：TLS 建立前只放行 TLS 协商与无副作用命令
        if s.starttls.is_only()
            && !s.tls_active
            && !matches!(
                verb.as_str(),
                "EHLO" | "HELO" | "STARTTLS" | "NOOP" | "QUIT"
            )
        {
            if let Err(e) = s.write_line(STARTTLS_REQUIRED).await {
                return e.into();
            }
            if s.note_error() {
                return SessionEnd::Protocol("强制 STARTTLS 前的命令被拒".into());
            }
            continue;
        }

        match verb.as_str() {
            "EHLO" => {
                let caps = capabilities(s);
                let mut out = String::new();
                for (i, cap) in caps.iter().enumerate() {
                    out.push_str(if i + 1 == caps.len() { "250 " } else { "250-" });
                    out.push_str(cap);
                    out.push_str("\r\n");
                }
                let timeout = s.timeout();
                if let Err(e) = s.conn.write_all(out.as_bytes(), timeout).await {
                    return e.into();
                }
            }
            "HELO" => {
                if let Err(e) = s.write_line(&format!("250 {name}")).await {
                    return e.into();
                }
            }
            "STARTTLS" => match start_tls(s).await {
                Ok(()) => {}
                Err(end) => return end,
            },
            "AUTH" => {
                if !s.settings.smtp_auth {
                    if let Err(e) = s.write_line("503 5.5.1 Authentication not enabled").await {
                        return e.into();
                    }
                    continue;
                }
                let creds = match read_credentials(s, rest).await {
                    Ok(Some(creds)) => creds,
                    Ok(None) => {
                        // 已向客户端回了具体错误，允许重试（受 max_errors 约束）
                        if s.note_error() {
                            return SessionEnd::Protocol("AUTH 参数不合法".into());
                        }
                        continue;
                    }
                    Err(end) => return end,
                };
                attempts += 1;
                match s.authorize(&creds.0, &creds.1, attempts).await {
                    Ok(grant) => {
                        return match proxy_upstream(s, &grant).await {
                            Ok(()) => SessionEnd::RelayDone,
                            Err(end) => end,
                        };
                    }
                    Err(failure) => {
                        if let Err(e) = send_auth_failure(s, &failure).await {
                            return e.into();
                        }
                        if s.note_error() {
                            return auth_end(&failure);
                        }
                    }
                }
            }
            "NOOP" | "RSET" => {
                if let Err(e) = s.write_line("250 2.0.0 OK").await {
                    return e.into();
                }
            }
            "QUIT" => {
                let _ = s.write_line("221 2.0.0 Bye").await;
                return SessionEnd::Quit;
            }
            "VRFY" | "EXPN" => {
                if let Err(e) = s.write_line("502 5.5.1 Command not implemented").await {
                    return e.into();
                }
            }
            "HELP" => {
                if let Err(e) = s.write_line("214 2.0.0 See RFC 5321").await {
                    return e.into();
                }
            }
            _ => {
                if let Err(e) = s.write_line("500 5.5.2 Command not recognized").await {
                    return e.into();
                }
                if s.note_error() {
                    return SessionEnd::Protocol(format!("无法识别的命令: {verb}"));
                }
            }
        }
    }
}

fn capabilities(s: &Session) -> Vec<String> {
    let mut caps = vec![
        s.settings.server_name.clone(),
        "PIPELINING".to_string(),
        "SIZE 10240000".to_string(),
        "8BITMIME".to_string(),
    ];
    if s.starttls.is_enabled() && !s.tls_active {
        caps.push("STARTTLS".to_string());
    }
    // 强制 STARTTLS 时不宣告明文 AUTH：宣告了等于诱导客户端明文认证
    if s.settings.smtp_auth && (!s.starttls.is_only() || s.tls_active) {
        caps.push("AUTH PLAIN LOGIN".to_string());
    }
    caps.push("HELP".to_string());
    caps
}

async fn start_tls(s: &mut Session) -> Result<(), SessionEnd> {
    if !s.starttls.is_enabled() {
        s.write_line("454 4.7.0 TLS not available")
            .await
            .map_err(SessionEnd::from)?;
        return Ok(());
    }
    if s.tls_active {
        s.write_line("503 5.5.1 TLS already active")
            .await
            .map_err(SessionEnd::from)?;
        return Ok(());
    }
    if !s.conn.pending().is_empty() {
        // 明文流水字节不能带进 TLS（STARTTLS 注入）
        return Err(SessionEnd::Protocol(
            "STARTTLS 前存在未消费的明文流水字节".into(),
        ));
    }

    #[cfg(feature = "tls")]
    {
        s.write_line("220 2.0.0 Ready to start TLS")
            .await
            .map_err(SessionEnd::from)?;
        s.upgrade_tls().await.map_err(SessionEnd::from)
    }
    #[cfg(not(feature = "tls"))]
    {
        s.write_line("454 4.7.0 TLS not available")
            .await
            .map_err(SessionEnd::from)?;
        Ok(())
    }
}

/// AUTH 参数解析。`Ok(None)` 表示已回复错误、会话可继续。
async fn read_credentials(
    s: &mut Session,
    rest: &str,
) -> Result<Option<(String, String)>, SessionEnd> {
    let mut parts = rest.split_whitespace();
    let Some(mech) = parts.next() else {
        s.write_line("501 5.5.2 Missing authentication mechanism")
            .await?;
        return Ok(None);
    };

    match mech.to_ascii_uppercase().as_str() {
        "PLAIN" => {
            let data = match parts.next() {
                Some(initial) => initial.to_string(),
                None => {
                    // 空挑战：客户端再发一行 base64
                    s.write_line("334 ").await?;
                    s.read_line().await?
                }
            };
            match decode_plain(&data) {
                Some(creds) => Ok(Some(creds)),
                None => {
                    s.write_line("501 5.5.2 Cannot decode AUTH PLAIN").await?;
                    Ok(None)
                }
            }
        }
        "LOGIN" => {
            let user_b64 = match parts.next() {
                Some(initial) => initial.to_string(),
                None => {
                    s.write_line("334 VXNlcm5hbWU6").await?;
                    s.read_line().await?
                }
            };
            let Some(user) = decode_b64_text(&user_b64) else {
                s.write_line("501 5.5.2 Cannot decode username").await?;
                return Ok(None);
            };
            s.write_line("334 UGFzc3dvcmQ6").await?;
            let pass_b64 = s.read_line().await?;
            let Some(pass) = decode_b64_text(&pass_b64) else {
                s.write_line("501 5.5.2 Cannot decode password").await?;
                return Ok(None);
            };
            Ok(Some((user, pass)))
        }
        _ => {
            s.write_line("504 5.5.4 Unrecognized authentication type")
                .await?;
            Ok(None)
        }
    }
}

async fn proxy_upstream(s: &mut Session, grant: &AuthGrant) -> Result<(), SessionEnd> {
    let timeout = s.settings.timeout;
    let mut upstream = match s.connect_upstream(grant).await {
        Ok(conn) => conn,
        Err(failure) => {
            let _ = send_auth_failure(s, &failure).await;
            return Err(auth_end(&failure));
        }
    };

    let greeting = upstream.read_line(timeout).await.map_err(upstream_err)?;
    if !is_code(&greeting, 220) {
        return Err(upstream_error(s, format!("上游问候不是 220: {greeting}")).await);
    }

    let name = s.settings.server_name.clone();
    upstream
        .write_line(&format!("EHLO {name}"), timeout)
        .await
        .map_err(upstream_err)?;
    let ehlo_lines = read_reply_lines(&mut upstream, timeout)
        .await
        .map_err(upstream_err)?;
    let reply = ehlo_lines.last().cloned().unwrap_or_default();
    if !is_2xx(&reply) {
        return Err(upstream_error(s, format!("上游 EHLO 被拒: {reply}")).await);
    }

    if s.upstream_requires_tls() {
        let advertises_starttls = ehlo_lines.iter().any(|line| {
            line.len() >= 4
                && &line[..3] == "250"
                && line[4..].trim().eq_ignore_ascii_case("STARTTLS")
        });
        if !advertises_starttls {
            return Err(upstream_error(s, "上游未宣告 STARTTLS".into()).await);
        }
        upstream
            .write_line("STARTTLS", timeout)
            .await
            .map_err(upstream_err)?;
        let reply = read_reply(&mut upstream, timeout)
            .await
            .map_err(upstream_err)?;
        if !is_code(&reply, 220) {
            return Err(upstream_error(s, format!("上游 STARTTLS 被拒: {reply}")).await);
        }
        if let Err(failure) = s.start_upstream_tls(&mut upstream, &grant.server).await {
            let _ = send_auth_failure(s, &failure).await;
            return Err(auth_end(&failure));
        }
        // RFC 3207 要求 TLS 后重新 EHLO，不能沿用握手前的能力缓存。
        upstream
            .write_line(&format!("EHLO {name}"), timeout)
            .await
            .map_err(upstream_err)?;
        let reply = read_reply(&mut upstream, timeout)
            .await
            .map_err(upstream_err)?;
        if !is_2xx(&reply) {
            return Err(upstream_error(s, format!("TLS 后上游 EHLO 被拒: {reply}")).await);
        }
    }

    if s.settings.xclient {
        let login = xclient_login(&grant.user);
        let cmd = match login {
            Some(user) => format!("XCLIENT ADDR={} LOGIN={user}", s.peer.ip()),
            None => format!("XCLIENT ADDR={}", s.peer.ip()),
        };
        upstream
            .write_line(&cmd, timeout)
            .await
            .map_err(upstream_err)?;
        let reply = upstream.read_line(timeout).await.map_err(upstream_err)?;
        if !is_2xx(&reply) {
            return Err(upstream_error(s, format!("上游 XCLIENT 被拒: {reply}")).await);
        }
    }

    let plain = encode_plain(&grant.user, &grant.pass);
    upstream
        .write_line(&format!("AUTH PLAIN {plain}"), timeout)
        .await
        .map_err(upstream_err)?;
    let reply = read_reply(&mut upstream, timeout)
        .await
        .map_err(upstream_err)?;
    let code = code_of(&reply);
    if !matches!(code, Some(235) | Some(503)) {
        if s.settings.proxy_pass_error_message {
            let _ = s.write_line(&reply).await;
        } else {
            let _ = s.write_line(AUTH_FAIL).await;
        }
        return Err(SessionEnd::AuthRejected(format!("上游认证失败: {reply}")));
    }

    s.write_line("235 2.7.0 Authentication successful")
        .await
        .map_err(SessionEnd::from)?;

    let idle = s.timeout();
    let relayed = relay(&mut s.conn, &mut upstream, idle).await;
    s.absorb_upstream_counts(&upstream);
    relayed.map_err(SessionEnd::from)
}

async fn send_auth_failure(s: &mut Session, failure: &AuthFailure) -> Result<(), ConnError> {
    let line = match failure {
        AuthFailure::Rejected(text) => format!("535 5.7.8 {}", one_line(text)),
        AuthFailure::Service(_) => AUTH_SERVICE_FAIL.to_string(),
        AuthFailure::Upstream(_) => UPSTREAM_FAIL.to_string(),
    };
    s.write_line(&line).await
}

/// 上游在握手阶段失败：先把错误回给客户端，再结束会话。
async fn upstream_error(s: &mut Session, detail: String) -> SessionEnd {
    let line = if s.settings.proxy_pass_error_message {
        one_line(&detail)
    } else {
        UPSTREAM_FAIL.to_string()
    };
    let _ = s.write_line(&line).await;
    SessionEnd::Upstream(detail)
}

fn auth_end(failure: &AuthFailure) -> SessionEnd {
    match failure {
        AuthFailure::Rejected(text) => SessionEnd::AuthRejected(text.clone()),
        AuthFailure::Service(text) => SessionEnd::AuthService(text.clone()),
        AuthFailure::Upstream(text) => SessionEnd::Upstream(text.clone()),
    }
}

fn upstream_err(e: ConnError) -> SessionEnd {
    SessionEnd::Upstream(format!("上游读写失败: {e}"))
}

async fn read_reply_lines(
    upstream: &mut crate::line::Conn,
    timeout: std::time::Duration,
) -> Result<Vec<String>, ConnError> {
    let mut lines = Vec::new();
    loop {
        let line = upstream.read_line(timeout).await?;
        let more = line.len() >= 4 && line.as_bytes()[3] == b'-';
        lines.push(line);
        if !more {
            return Ok(lines);
        }
    }
}

/// 读一个（可能多行的）SMTP 回复，返回最后一行。
async fn read_reply(
    upstream: &mut crate::line::Conn,
    timeout: std::time::Duration,
) -> Result<String, ConnError> {
    Ok(read_reply_lines(upstream, timeout)
        .await?
        .pop()
        .unwrap_or_default())
}

fn split_command(line: &str) -> (&str, &str) {
    let line = line.trim_start();
    match line.find([' ', '\t']) {
        Some(i) => (&line[..i], line[i..].trim_start()),
        None => (line, ""),
    }
}

fn code_of(reply: &str) -> Option<u16> {
    if reply.len() < 3 {
        return None;
    }
    reply[..3].parse().ok()
}

fn is_code(reply: &str, want: u16) -> bool {
    code_of(reply) == Some(want)
}

fn is_2xx(reply: &str) -> bool {
    matches!(code_of(reply), Some(200..=299))
}

fn decode_b64(input: &str) -> Option<Vec<u8>> {
    base64::engine::general_purpose::STANDARD
        .decode(input.trim().as_bytes())
        .ok()
}

fn decode_b64_text(input: &str) -> Option<String> {
    decode_b64(input).map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
}

/// `AUTH PLAIN` 的 payload：`authzid\0authcid\0password`。
fn decode_plain(input: &str) -> Option<(String, String)> {
    let raw = decode_b64(input)?;
    let mut parts = raw.split(|b| *b == 0);
    let authzid = parts.next()?;
    let authcid = parts.next()?;
    let pass = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    let user = if authcid.is_empty() { authzid } else { authcid };
    Some((
        String::from_utf8_lossy(user).into_owned(),
        String::from_utf8_lossy(pass).into_owned(),
    ))
}

fn encode_plain(user: &str, pass: &str) -> String {
    let payload = format!("{user}\0{user}\0{pass}");
    base64::engine::general_purpose::STANDARD.encode(payload.as_bytes())
}

/// XCLIENT 的参数没有引号语法：含空白/控制字符的用户名直接省略 LOGIN，
/// 避免把上游命令拼坏（宁可不宣告身份，也不注入）。
fn xclient_login(user: &str) -> Option<&str> {
    if user.is_empty() || user.bytes().any(|b| b <= b' ' || b == 0x7f) {
        if !user.is_empty() {
            xorevia_telemetry::log(
                Level::Warn,
                "mail-smtp",
                "auth_http 返回的用户名含空白/控制字符，XCLIENT 省略 LOGIN 参数",
            );
        }
        return None;
    }
    Some(user)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Starttls;

    #[test]
    fn plain_roundtrip() {
        let encoded = encode_plain("alice", "s3cret");
        assert_eq!(
            decode_plain(&encoded),
            Some(("alice".to_string(), "s3cret".to_string()))
        );
    }

    #[test]
    fn plain_with_authzid() {
        let payload =
            base64::engine::general_purpose::STANDARD.encode(b"alice\0bob\0pw".as_slice());
        assert_eq!(
            decode_plain(&payload),
            Some(("bob".to_string(), "pw".to_string()))
        );
    }

    #[test]
    fn malformed_plain_is_rejected() {
        let payload = base64::engine::general_purpose::STANDARD.encode(b"only-user".as_slice());
        assert_eq!(decode_plain(&payload), None);
        assert_eq!(decode_plain("!!!not-base64!!!"), None);
    }

    #[test]
    fn reply_codes() {
        assert_eq!(code_of("250 2.0.0 OK"), Some(250));
        assert_eq!(code_of("bad"), None);
        assert!(is_2xx("220 upstream"));
        assert!(!is_2xx("535 nope"));
    }

    #[test]
    fn xclient_login_rejects_whitespace() {
        assert_eq!(xclient_login("alice"), Some("alice"));
        assert_eq!(xclient_login("a b"), None);
        assert_eq!(xclient_login(""), None);
    }

    #[test]
    fn one_line_strips_controls() {
        // 外部文本只取首行：多行内容（含潜在的伪造响应行）一并丢弃
        assert_eq!(one_line("Fail\r\nInjected: 1"), "Fail");
        assert_eq!(one_line("Fa\u{1}il"), "Fail");
    }

    #[test]
    fn starttls_off_constant_is_configured() {
        // 只校验常量确实是 nginx 的强制 STARTTLS 文案，避免后续改动漂移
        assert_eq!(Starttls::Only.as_str(), "only");
        assert!(STARTTLS_REQUIRED.starts_with("530 5.7.0"));
    }
}
