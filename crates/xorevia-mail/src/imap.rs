//! IMAP 代理前端（RFC 3501 子集 + RFC 2595 STARTTLS 时机）。
//!
//! 前端只解析认证有关的命令（`LOGIN` / `AUTHENTICATE PLAIN` / `CAPABILITY` /
//! `STARTTLS` / `NOOP` / `LOGOUT`）；认证成功进入透传后，客户端之后的全部
//! 命令（含 `SELECT` / `FETCH` / `IDLE` / literal）都是纯字节转发，因此
//! 前端解析范围不影响客户端能力。
//!
//! 与 nginx 对齐的部分：`* OK` 问候、tag 回显顺序、`STARTTLS only` 的强制、
//! 失败响应 `<tag> NO <text>`。
//!
//! 已知缺口（记录在 `agent/14-Nginx功能对齐.md`）：
//! - 不支持 IMAP literal（`{n}`）：认证命令里出现 literal 直接 `BAD`，
//!   而不是半解析后错位；
//! - 上游统一用 `a1 LOGIN` 重建认证（不转发客户端的 AUTHENTICATE 行）；
//! - 不实现 `imap_auth` 指令的机制白名单（固定只接受 PLAIN / LOGIN）。

use base64::Engine;

use crate::auth::AuthGrant;
use crate::line::ConnError;
use crate::session::{AuthFailure, Session, SessionEnd, one_line, relay};

const AUTH_SERVICE_FAIL: &str = "NO [UNAVAILABLE] Authentication service unavailable";
const UPSTREAM_FAIL: &str = "NO [UNAVAILABLE] Upstream server unavailable";
const STARTTLS_REQUIRED: &str = "BAD [AUTH] Plaintext authentication forbidden; issue STARTTLS";

pub(crate) async fn handle(mut session: Session) {
    let end = dialogue(&mut session).await;
    session.finish(end);
}

async fn dialogue(s: &mut Session) -> SessionEnd {
    let name = s.settings.server_name.clone();
    if let Err(e) = s.write_line(&format!("* OK IMAP4rev1 {name} ready")).await {
        return e.into();
    }

    let mut attempts = 0u32;
    loop {
        let line = match s.read_line_opt().await {
            Ok(Some(line)) => line,
            Ok(None) => return SessionEnd::Closed,
            Err(e) => return e.into(),
        };

        let Some((tag, verb, args)) = split_imap(&line) else {
            if let Err(e) = s.write_line("* BAD Invalid command").await {
                return e.into();
            }
            if s.note_error() {
                return SessionEnd::Protocol("IMAP 命令格式不合法".into());
            }
            continue;
        };
        let verb = verb.to_ascii_uppercase();

        if s.starttls.is_only()
            && !s.tls_active
            && !matches!(verb.as_str(), "CAPABILITY" | "NOOP" | "STARTTLS" | "LOGOUT")
        {
            if let Err(e) = s.write_line(&format!("{tag} {STARTTLS_REQUIRED}")).await {
                return e.into();
            }
            if s.note_error() {
                return SessionEnd::Protocol("强制 STARTTLS 前的命令被拒".into());
            }
            continue;
        }

        match verb.as_str() {
            "CAPABILITY" => {
                let mut caps = String::from("* CAPABILITY IMAP4rev1");
                if s.starttls.is_enabled() && !s.tls_active {
                    caps.push_str(" STARTTLS");
                }
                if !s.starttls.is_only() || s.tls_active {
                    caps.push_str(" AUTH=PLAIN");
                }
                caps.push_str("\r\n");
                caps.push_str(&format!("{tag} OK CAPABILITY completed\r\n"));
                let timeout = s.timeout();
                if let Err(e) = s.conn.write_all(caps.as_bytes(), timeout).await {
                    return e.into();
                }
            }
            "NOOP" => {
                if let Err(e) = s.write_line(&format!("{tag} OK NOOP completed")).await {
                    return e.into();
                }
            }
            "STARTTLS" => match start_tls(s, tag).await {
                Ok(()) => {}
                Err(end) => return end,
            },
            "LOGIN" => {
                let parsed = parse_args(args);
                let (user, pass) = match parsed {
                    Some(ref values) if values.len() == 2 => (values[0].clone(), values[1].clone()),
                    _ => {
                        if let Err(e) = s.write_line(&format!("{tag} BAD Invalid arguments")).await
                        {
                            return e.into();
                        }
                        if s.note_error() {
                            return SessionEnd::Protocol("LOGIN 参数不合法".into());
                        }
                        continue;
                    }
                };
                attempts += 1;
                match s.authorize(&user, &pass, attempts).await {
                    Ok(grant) => {
                        return match proxy_upstream(s, &grant, tag, "OK LOGIN completed").await {
                            Ok(()) => SessionEnd::RelayDone,
                            Err(end) => end,
                        };
                    }
                    Err(failure) => {
                        if let Err(e) = send_auth_failure(s, tag, &failure).await {
                            return e.into();
                        }
                        if s.note_error() {
                            return auth_end(&failure);
                        }
                    }
                }
            }
            "AUTHENTICATE" => {
                let mut parts = args.split_whitespace();
                let Some(mech) = parts.next() else {
                    if let Err(e) = s.write_line(&format!("{tag} BAD Missing mechanism")).await {
                        return e.into();
                    }
                    if s.note_error() {
                        return SessionEnd::Protocol("AUTHENTICATE 缺少机制".into());
                    }
                    continue;
                };
                if !mech.eq_ignore_ascii_case("PLAIN") {
                    if let Err(e) = s
                        .write_line(&format!("{tag} NO [AUTH] Unsupported mechanism"))
                        .await
                    {
                        return e.into();
                    }
                    if s.note_error() {
                        return SessionEnd::Protocol(format!("AUTHENTICATE {mech} 未实现"));
                    }
                    continue;
                }
                let data = match parts.next() {
                    Some(initial) => initial.to_string(),
                    None => {
                        // 空挑战续行
                        if let Err(e) = s.write_line("+").await {
                            return e.into();
                        }
                        match s.read_line().await {
                            Ok(line) => line,
                            Err(e) => return e.into(),
                        }
                    }
                };
                let Some((user, pass)) = decode_plain(&data) else {
                    if let Err(e) = s
                        .write_line(&format!("{tag} BAD [AUTH] Cannot decode credentials"))
                        .await
                    {
                        return e.into();
                    }
                    if s.note_error() {
                        return SessionEnd::Protocol("AUTHENTICATE PLAIN 解码失败".into());
                    }
                    continue;
                };
                attempts += 1;
                match s.authorize(&user, &pass, attempts).await {
                    Ok(grant) => {
                        return match proxy_upstream(s, &grant, tag, "OK AUTHENTICATE completed")
                            .await
                        {
                            Ok(()) => SessionEnd::RelayDone,
                            Err(end) => end,
                        };
                    }
                    Err(failure) => {
                        if let Err(e) = send_auth_failure(s, tag, &failure).await {
                            return e.into();
                        }
                        if s.note_error() {
                            return auth_end(&failure);
                        }
                    }
                }
            }
            "LOGOUT" => {
                let _ = s.write_line("* BYE IMAP4rev1 server logging out").await;
                let _ = s.write_line(&format!("{tag} OK LOGOUT completed")).await;
                return SessionEnd::Quit;
            }
            _ => {
                if let Err(e) = s
                    .write_line(&format!("{tag} BAD Unrecognized command"))
                    .await
                {
                    return e.into();
                }
                if s.note_error() {
                    return SessionEnd::Protocol(format!("无法识别的命令: {verb}"));
                }
            }
        }
    }
}

async fn start_tls(s: &mut Session, tag: &str) -> Result<(), SessionEnd> {
    if !s.starttls.is_enabled() {
        s.write_line(&format!("{tag} BAD STARTTLS not supported"))
            .await
            .map_err(SessionEnd::from)?;
        return Ok(());
    }
    if s.tls_active {
        s.write_line(&format!("{tag} BAD TLS already active"))
            .await
            .map_err(SessionEnd::from)?;
        return Ok(());
    }
    if !s.conn.pending().is_empty() {
        return Err(SessionEnd::Protocol(
            "STARTTLS 前存在未消费的明文流水字节".into(),
        ));
    }

    #[cfg(feature = "tls")]
    {
        s.write_line("* OK Begin TLS negotiation now")
            .await
            .map_err(SessionEnd::from)?;
        s.upgrade_tls().await.map_err(SessionEnd::from)
    }
    #[cfg(not(feature = "tls"))]
    {
        s.write_line(&format!("{tag} BAD STARTTLS not supported"))
            .await
            .map_err(SessionEnd::from)?;
        Ok(())
    }
}

async fn proxy_upstream(
    s: &mut Session,
    grant: &AuthGrant,
    tag: &str,
    completion: &str,
) -> Result<(), SessionEnd> {
    let timeout = s.settings.timeout;
    let mut upstream = match s.connect_upstream(grant).await {
        Ok(conn) => conn,
        Err(failure) => {
            let _ = send_auth_failure(s, tag, &failure).await;
            return Err(auth_end(&failure));
        }
    };

    // 上游问候：读到 * OK / * PREAUTH 为止；* BYE 表示上游拒服
    let preauthed = loop {
        let line = upstream.read_line(timeout).await.map_err(upstream_err)?;
        if line.starts_with("* PREAUTH") {
            break true;
        }
        if line.starts_with("* OK") {
            break false;
        }
        if line.starts_with("* BYE") {
            return Err(upstream_error(s, tag, format!("上游拒绝服务: {line}")).await);
        }
        // 其他 untagged 问候行（例如 * CAPABILITY）忽略：认证阶段没有透传意义
    };

    if s.upstream_requires_tls() {
        upstream
            .write_line("a0 STARTTLS", timeout)
            .await
            .map_err(upstream_err)?;
        loop {
            let line = upstream.read_line(timeout).await.map_err(upstream_err)?;
            if line.starts_with("a0 OK") {
                break;
            }
            if line.starts_with("a0 NO") || line.starts_with("a0 BAD") {
                return Err(upstream_error(s, tag, format!("上游 STARTTLS 被拒: {line}")).await);
            }
        }
        if let Err(failure) = s.start_upstream_tls(&mut upstream, &grant.server).await {
            let _ = send_auth_failure(s, tag, &failure).await;
            return Err(auth_end(&failure));
        }
    }

    if !preauthed {
        let user = match quote_imap(&grant.user) {
            Some(value) => value,
            None => return Err(upstream_error(s, tag, "上游用户名含控制字符".into()).await),
        };
        let pass = match quote_imap(&grant.pass) {
            Some(value) => value,
            None => return Err(upstream_error(s, tag, "上游密码含控制字符".into()).await),
        };
        upstream
            .write_line(&format!("a1 LOGIN {user} {pass}"), timeout)
            .await
            .map_err(upstream_err)?;

        loop {
            let line = upstream.read_line(timeout).await.map_err(upstream_err)?;
            if line.starts_with("a1 OK") {
                break;
            }
            if line.starts_with("a1 NO") || line.starts_with("a1 BAD") {
                return Err(upstream_auth_failed(s, tag, line).await);
            }
            // 登录阶段的 untagged 响应丢弃（成功后才开始透传）
        }
    }

    s.write_line(&format!("{tag} {completion}"))
        .await
        .map_err(SessionEnd::from)?;

    let idle = s.timeout();
    let relayed = relay(&mut s.conn, &mut upstream, idle).await;
    s.absorb_upstream_counts(&upstream);
    relayed.map_err(SessionEnd::from)
}

async fn send_auth_failure(
    s: &mut Session,
    tag: &str,
    failure: &AuthFailure,
) -> Result<(), ConnError> {
    let line = match failure {
        AuthFailure::Rejected(text) => {
            format!("{tag} NO [AUTHENTICATIONFAILED] {}", one_line(text))
        }
        AuthFailure::Service(_) => format!("{tag} {AUTH_SERVICE_FAIL}"),
        AuthFailure::Upstream(_) => format!("{tag} {UPSTREAM_FAIL}"),
    };
    s.write_line(&line).await
}

async fn upstream_auth_failed(s: &mut Session, tag: &str, reply: String) -> SessionEnd {
    let line = if s.settings.proxy_pass_error_message {
        let text = reply
            .strip_prefix("a1 NO")
            .or_else(|| reply.strip_prefix("a1 BAD"))
            .unwrap_or(&reply);
        format!("{tag} NO {}", one_line(text))
    } else {
        format!("{tag} NO [AUTHENTICATIONFAILED] Authentication failed")
    };
    let _ = s.write_line(&line).await;
    SessionEnd::AuthRejected(format!("上游认证失败: {reply}"))
}

async fn upstream_error(s: &mut Session, tag: &str, detail: String) -> SessionEnd {
    let line = if s.settings.proxy_pass_error_message {
        format!("{tag} NO {}", one_line(&detail))
    } else {
        format!("{tag} {UPSTREAM_FAIL}")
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

/// `tag SP verb SP args`。tag 必须是合法 atom；`*`/`+` 开头是服务端响应的形状，
/// 客户端不应该发，直接判非法。
fn split_imap(line: &str) -> Option<(&str, &str, &str)> {
    let line = line.trim();
    if line.is_empty() {
        return None;
    }
    let tag_end = line.find(' ')?;
    let tag = &line[..tag_end];
    if !valid_tag(tag) {
        return None;
    }
    let rest = line[tag_end..].trim_start();
    if rest.is_empty() {
        return None;
    }
    match rest.find([' ', '\t']) {
        Some(i) => Some((tag, &rest[..i], rest[i..].trim_start())),
        None => Some((tag, rest, "")),
    }
}

fn valid_tag(tag: &str) -> bool {
    !tag.is_empty()
        && !tag.starts_with('*')
        && !tag.starts_with('+')
        && !tag.bytes().any(|b| {
            matches!(
                b,
                b'(' | b')' | b'{' | b'}' | b'"' | b'\\' | b'%' | b']' | b'\r' | b'\n'
            )
        })
}

/// 解析 IMAP 命令参数：atom 或 quoted string。literal（`{n}`）返回 `None`。
fn parse_args(input: &str) -> Option<Vec<String>> {
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0;
    let mut out = Vec::new();

    while i < chars.len() {
        while i < chars.len() && (chars[i] == ' ' || chars[i] == '\t') {
            i += 1;
        }
        if i >= chars.len() {
            break;
        }
        match chars[i] {
            '"' => {
                i += 1;
                let mut value = String::new();
                let mut closed = false;
                while i < chars.len() {
                    match chars[i] {
                        '\\' => {
                            i += 1;
                            if i >= chars.len() {
                                return None;
                            }
                            value.push(chars[i]);
                            i += 1;
                        }
                        '"' => {
                            closed = true;
                            i += 1;
                            break;
                        }
                        '\r' | '\n' => return None,
                        c => {
                            value.push(c);
                            i += 1;
                        }
                    }
                }
                if !closed {
                    return None;
                }
                out.push(value);
            }
            '{' => return None,
            _ => {
                let mut value = String::new();
                while i < chars.len() && chars[i] != ' ' && chars[i] != '\t' {
                    value.push(chars[i]);
                    i += 1;
                }
                out.push(value);
            }
        }
    }
    Some(out)
}

/// 把凭据变成 IMAP quoted string；控制字符会让上游命令行断裂，直接拒绝。
fn quote_imap(value: &str) -> Option<String> {
    if value.bytes().any(|b| b < b' ' || b == 0x7f) {
        return None;
    }
    let escaped = value.replace('\\', "\\\\").replace('"', "\\\"");
    Some(format!("\"{escaped}\""))
}

fn decode_plain(input: &str) -> Option<(String, String)> {
    let raw = base64::engine::general_purpose::STANDARD
        .decode(input.trim().as_bytes())
        .ok()?;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_tag_verb_args() {
        assert_eq!(
            split_imap("a1 LOGIN alice pw"),
            Some(("a1", "LOGIN", "alice pw"))
        );
        assert_eq!(split_imap("a2 NOOP"), Some(("a2", "NOOP", "")));
        assert_eq!(split_imap("* OK hi"), None);
        assert_eq!(split_imap("+ go"), None);
        assert_eq!(split_imap("no-space"), None);
    }

    #[test]
    fn parses_quoted_and_atoms() {
        assert_eq!(
            parse_args(r#"alice "p w\"x""#),
            Some(vec!["alice".into(), "p w\"x".into()])
        );
        assert_eq!(parse_args("one"), Some(vec!["one".into()]));
        assert_eq!(parse_args(r#""unterminated"#), None);
    }

    #[test]
    fn literals_are_rejected() {
        assert_eq!(parse_args("{5}"), None);
        assert_eq!(parse_args(r#"alice {5}"#), None);
    }

    #[test]
    fn quotes_credentials() {
        assert_eq!(quote_imap("alice").as_deref(), Some("\"alice\""));
        assert_eq!(quote_imap("a b").as_deref(), Some("\"a b\""));
        assert_eq!(quote_imap("a\"b").as_deref(), Some("\"a\\\"b\""));
        assert_eq!(quote_imap("a\r\nb"), None);
    }

    #[test]
    fn plain_decode() {
        let encoded = base64::engine::general_purpose::STANDARD.encode(b"\0alice\0pw".as_slice());
        assert_eq!(
            decode_plain(&encoded),
            Some(("alice".to_string(), "pw".to_string()))
        );
        assert_eq!(decode_plain("nope"), None);
    }
}
