//! POP3 代理前端（RFC 1939 + RFC 2595 STLS）。
//!
//! 与 nginx 对齐的部分：`+OK` 问候、`USER`/`PASS` 两步认证、`CAPA`、`STLS`、
//! `starttls only` 的强制、认证失败 `-ERR [AUTH] Authentication failed`。
//!
//! 有意差异（记录在 `agent/14-Nginx功能对齐.md`）：
//! - `APOP` 不实现：没有共享密钥就无法本地校验摘要，直接回 `-ERR`，
//!   而不是把摘要冒充满地传给 auth_http 造成误判；
//! - 上游认证通过后**转发上游自己的 `+OK` 行**（nginx 用固定 `+OK` 并丢弃
//!   上游文本）。转发保留上游的补充信息，行为更透明；
//! - POP3 的 `AUTH`（SASL）扩展未实现。

use crate::auth::AuthGrant;
use crate::line::ConnError;
use crate::session::{AuthFailure, Session, SessionEnd, one_line, relay};

const AUTH_FAIL: &str = "-ERR [AUTH] Authentication failed";
const AUTH_SERVICE_FAIL: &str = "-ERR [SYS/TEMP] Authentication service unavailable";
const UPSTREAM_FAIL: &str = "-ERR [SYS/TEMP] Upstream server unavailable";
const STARTTLS_REQUIRED: &str = "-ERR [AUTH] Plaintext authentication forbidden; issue STLS";

pub(crate) async fn handle(mut session: Session) {
    let end = dialogue(&mut session).await;
    session.finish(end);
}

async fn dialogue(s: &mut Session) -> SessionEnd {
    let name = s.settings.server_name.clone();
    if let Err(e) = s.write_line(&format!("+OK {name} POP3 ready")).await {
        return e.into();
    }

    let mut user: Option<String> = None;
    let mut attempts = 0u32;

    loop {
        let line = match s.read_line_opt().await {
            Ok(Some(line)) => line,
            Ok(None) => return SessionEnd::Closed,
            Err(e) => return e.into(),
        };
        let (verb, rest) = split_command(&line);
        let verb = verb.to_ascii_uppercase();

        if s.starttls.is_only()
            && !s.tls_active
            && !matches!(verb.as_str(), "CAPA" | "STLS" | "QUIT")
        {
            if let Err(e) = s.write_line(STARTTLS_REQUIRED).await {
                return e.into();
            }
            if s.note_error() {
                return SessionEnd::Protocol("强制 STLS 前的命令被拒".into());
            }
            continue;
        }

        match verb.as_str() {
            "CAPA" => {
                let mut out = String::from("+OK Capability list follows\r\nUSER\r\nPASS\r\n");
                if s.starttls.is_enabled() && !s.tls_active {
                    out.push_str("STLS\r\n");
                }
                out.push_str(".\r\n");
                let timeout = s.timeout();
                if let Err(e) = s.conn.write_all(out.as_bytes(), timeout).await {
                    return e.into();
                }
            }
            "STLS" => match start_tls(s).await {
                Ok(()) => {}
                Err(end) => return end,
            },
            "USER" => {
                if rest.is_empty() {
                    if let Err(e) = s.write_line("-ERR Missing username").await {
                        return e.into();
                    }
                    if s.note_error() {
                        return SessionEnd::Protocol("USER 缺少参数".into());
                    }
                    continue;
                }
                user = Some(rest.to_string());
                if let Err(e) = s.write_line("+OK").await {
                    return e.into();
                }
            }
            "PASS" => {
                let Some(pass_user) = user.take() else {
                    if let Err(e) = s.write_line("-ERR USER required first").await {
                        return e.into();
                    }
                    if s.note_error() {
                        return SessionEnd::Protocol("PASS 前没有 USER".into());
                    }
                    continue;
                };
                attempts += 1;
                match s.authorize(&pass_user, rest, attempts).await {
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
            "APOP" => {
                if let Err(e) = s.write_line("-ERR [AUTH] APOP is not supported").await {
                    return e.into();
                }
                if s.note_error() {
                    return SessionEnd::Protocol("APOP 未实现".into());
                }
            }
            "AUTH" => {
                if let Err(e) = s.write_line("-ERR [AUTH] AUTH is not supported").await {
                    return e.into();
                }
                if s.note_error() {
                    return SessionEnd::Protocol("POP3 AUTH 未实现".into());
                }
            }
            "QUIT" => {
                let _ = s.write_line("+OK Bye").await;
                return SessionEnd::Quit;
            }
            _ => {
                if let Err(e) = s.write_line("-ERR Unknown command").await {
                    return e.into();
                }
                if s.note_error() {
                    return SessionEnd::Protocol(format!("无法识别的命令: {verb}"));
                }
            }
        }
    }
}

async fn start_tls(s: &mut Session) -> Result<(), SessionEnd> {
    if !s.starttls.is_enabled() {
        s.write_line("-ERR STLS not supported")
            .await
            .map_err(SessionEnd::from)?;
        return Ok(());
    }
    if s.tls_active {
        s.write_line("-ERR TLS already active")
            .await
            .map_err(SessionEnd::from)?;
        return Ok(());
    }
    if !s.conn.pending().is_empty() {
        return Err(SessionEnd::Protocol(
            "STLS 前存在未消费的明文流水字节".into(),
        ));
    }

    #[cfg(feature = "tls")]
    {
        s.write_line("+OK Begin TLS negotiation now")
            .await
            .map_err(SessionEnd::from)?;
        s.upgrade_tls().await.map_err(SessionEnd::from)
    }
    #[cfg(not(feature = "tls"))]
    {
        s.write_line("-ERR STLS not supported")
            .await
            .map_err(SessionEnd::from)?;
        Ok(())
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
    if !greeting.starts_with("+OK") {
        return Err(upstream_error(s, format!("上游问候不是 +OK: {greeting}")).await);
    }

    if s.upstream_requires_tls() {
        upstream
            .write_line("STLS", timeout)
            .await
            .map_err(upstream_err)?;
        let reply = upstream.read_line(timeout).await.map_err(upstream_err)?;
        if !reply.starts_with("+OK") {
            return Err(upstream_error(s, format!("上游 STLS 被拒: {reply}")).await);
        }
        if let Err(failure) = s.start_upstream_tls(&mut upstream, &grant.server).await {
            let _ = send_auth_failure(s, &failure).await;
            return Err(auth_end(&failure));
        }
    }

    // POP3 的 USER 参数是单个词；PASS 取行内剩余部分。控制字符一律拒绝，
    // 否则会把上游命令行拼断（"USER a\r\n..." 就是命令注入）。
    if has_control(&grant.user) || grant.user.contains(' ') {
        return Err(upstream_error(s, "上游用户名含空白/控制字符".into()).await);
    }
    if has_control(&grant.pass) {
        return Err(upstream_error(s, "上游密码含控制字符".into()).await);
    }

    upstream
        .write_line(&format!("USER {}", grant.user), timeout)
        .await
        .map_err(upstream_err)?;
    let reply = upstream.read_line(timeout).await.map_err(upstream_err)?;
    if !reply.starts_with("+OK") {
        return Err(upstream_auth_failed(s, reply).await);
    }

    upstream
        .write_line(&format!("PASS {}", grant.pass), timeout)
        .await
        .map_err(upstream_err)?;
    let reply = upstream.read_line(timeout).await.map_err(upstream_err)?;
    if !reply.starts_with("+OK") {
        return Err(upstream_auth_failed(s, reply).await);
    }

    // 转发上游的 +OK（保留其补充文本），然后进入透传
    s.write_line(&reply).await.map_err(SessionEnd::from)?;

    let idle = s.timeout();
    let relayed = relay(&mut s.conn, &mut upstream, idle).await;
    s.absorb_upstream_counts(&upstream);
    relayed.map_err(SessionEnd::from)
}

async fn send_auth_failure(s: &mut Session, failure: &AuthFailure) -> Result<(), ConnError> {
    let line = match failure {
        AuthFailure::Rejected(text) => format!("-ERR [AUTH] {}", one_line(text)),
        AuthFailure::Service(_) => AUTH_SERVICE_FAIL.to_string(),
        AuthFailure::Upstream(_) => UPSTREAM_FAIL.to_string(),
    };
    s.write_line(&line).await
}

async fn upstream_auth_failed(s: &mut Session, reply: String) -> SessionEnd {
    let line = if s.settings.proxy_pass_error_message {
        one_line(&reply)
    } else {
        AUTH_FAIL.to_string()
    };
    let _ = s.write_line(&line).await;
    SessionEnd::AuthRejected(format!("上游认证失败: {reply}"))
}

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

fn has_control(value: &str) -> bool {
    value.bytes().any(|b| b < b' ' || b == 0x7f)
}

fn split_command(line: &str) -> (&str, &str) {
    let line = line.trim_start();
    match line.find([' ', '\t']) {
        Some(i) => (&line[..i], line[i..].trim_start()),
        None => (line, ""),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_command_and_keeps_rest() {
        assert_eq!(split_command("PASS a b c"), ("PASS", "a b c"));
        assert_eq!(split_command("QUIT"), ("QUIT", ""));
        assert_eq!(split_command("  USER  alice "), ("USER", "alice "));
    }

    #[test]
    fn control_chars_rejected() {
        assert!(has_control("alice\r\nDELE 1"));
        assert!(!has_control("alice"));
    }

    #[test]
    fn auth_fail_constant_matches_nginx_wording() {
        assert!(AUTH_FAIL.contains("[AUTH]"));
        assert!(STARTTLS_REQUIRED.contains("STLS"));
    }
}
