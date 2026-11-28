//! 上游地址：手写解析 `scheme://host[:port][/前缀路径]`。
//!
//! 不用 `Url`  crate、不用第三方解析器：代理的上游地址是运维写在代码里的少量常量，
//! 需要的只是"要么明确接受、要么明确拒绝"，因此这里刻意把可接受范围收窄：
//! 带凭据（`user:pass@`）、带 fragment、空主机、端口 0 一律拒绝，
//! 不做任何"看起来能跑"的宽容处理。
//!
//! 拒绝分两档（2026-11-14 修正，见 13 A）：**语法/写法非法**（缺 scheme、缺主机、
//! 凭据、端口 0、裸写 IPv6…）是配置错误 → `BadOrigin`（500，运维必须改配置）；
//! **`fastcgi://` 这类本框架不支持的协议**不是"写错了"，是"该协议没有" →
//! `Unsupported`（501）。归错档会让运维把"协议不支持"当成服务端 bug 排查。

use std::fmt;
use std::net::Ipv6Addr;

use crate::error::ProxyError;

/// 上游协议。`Https` 能解析但不能连接（连接时报 [`ProxyError::Unsupported`]），
/// 客户端侧 TLS 属于 M3。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scheme {
    Http,
    Https,
}

impl Scheme {
    pub fn as_str(self) -> &'static str {
        match self {
            Scheme::Http => "http",
            Scheme::Https => "https",
        }
    }

    pub fn default_port(self) -> u16 {
        match self {
            Scheme::Http => 80,
            Scheme::Https => 443,
        }
    }
}

impl fmt::Display for Scheme {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// 一个上游节点。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Origin {
    pub scheme: Scheme,
    /// 主机名或 IP 字面量；IPv6 保留方括号原样（拼 `Host:` 与连接时都要它）。
    pub host: String,
    pub port: u16,
    /// 转发时拼在原始路径之前的前缀（无尾斜杠）。
    pub base_path: String,
}

impl Origin {
    /// 解析上游地址。
    pub fn parse(input: &str) -> Result<Origin, ProxyError> {
        // 配置错误会进日志；带 userinfo 的输入不能让用户名/口令原样出现在错误里。
        let label = redact_origin_label(input);
        let bad = |why: &str| ProxyError::BadOrigin(format!("{label}: {why}"));

        let (scheme, rest) = match input.split_once("://") {
            Some((s, r)) => (s, r),
            None => return Err(bad("缺少 scheme://")),
        };
        let scheme = match scheme.to_ascii_lowercase().as_str() {
            "http" => Scheme::Http,
            "https" => Scheme::Https,
            // 语法没毛病，只是协议不在支持面内 → 501（PROXY_UNSUPPORTED），
            // 不是配置语法错误（500）。归错档会让运维去排查服务端 bug。
            other => {
                let protocol = if input.contains('@') {
                    "<redacted>"
                } else {
                    other
                };
                return Err(ProxyError::Unsupported(format!(
                    "{label}: 不支持的上游协议 {protocol}（本框架只支持 http/https）"
                )));
            }
        };
        if rest.is_empty() {
            return Err(bad("缺少主机"));
        }
        // 凭据、fragment、查询串明确拒绝：代理上游不该由 URL 携带身份，
        // 而后两者出现在上游地址里说明配置写错了，猜哪一段是主机都会指错上游
        if rest.contains('@') {
            return Err(bad("上游地址不得包含凭据"));
        }
        if rest.contains('#') {
            return Err(bad("上游地址不得包含 fragment"));
        }
        if rest.contains('?') {
            return Err(bad("上游地址不得包含查询串"));
        }
        if rest.bytes().any(|b| b.is_ascii_whitespace()) {
            return Err(bad("上游地址不得包含空白"));
        }

        // authority 到第一个 `/` 为止，后面是前缀路径
        let (authority, path) = match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, ""),
        };

        let (host, port) = match xorevia_core::util::addr::split_authority(authority) {
            // 括号形式必须是合法 IPv6：`http://[nope]:80` 过去会被照单收下并连出去
            Some(a) if !a.bracketed || a.host.parse::<Ipv6Addr>().is_ok() => (
                if a.bracketed {
                    format!("[{}]", a.host)
                } else {
                    a.host.to_string()
                },
                a.port.unwrap_or_else(|| scheme.default_port()),
            ),
            Some(_) => return Err(bad("方括号里必须是合法的 IPv6 地址")),
            // 裸写的 v6（`http://2001:db8::1`）在这里一律拒绝：
            // 按最后一个冒号切会静默把上游指到 host `2001:db8:` 端口 `1`
            None => return Err(bad("主机部分非法，IPv6 字面量必须用方括号包裹")),
        };
        if host.is_empty() {
            return Err(bad("主机为空"));
        }
        if port == 0 {
            return Err(bad("端口不得为 0"));
        }

        let base_path = path.trim_end_matches('/').to_string();
        Ok(Origin {
            scheme,
            host,
            port,
            base_path,
        })
    }

    /// 拼 `Host:` 头部与连接用的 `host:port`（默认端口省略，与浏览器习惯一致）。
    pub fn authority(&self) -> String {
        if self.port == self.scheme.default_port() {
            self.host.clone()
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    /// 转发目标：把客户端的 `path[?query]` 拼到上游前缀之后。
    ///
    /// `target` 可以是 `*`（`OPTIONS *`）、绝对形式（`http://a/b`，取不到就原样交回由调用方处理）
    /// 或普通 `path?query`。绝对形式必须拆成相对形式，否则上游会把它当成给它的代理请求。
    pub fn target_for(&self, target: &str) -> String {
        // 只有起始处完整的 http(s):// 才是 absolute-form。query/path 中的 ://
        // 是普通数据，不能拿来截断客户端请求目标。
        let relative = absolute_target_path(target).unwrap_or(std::borrow::Cow::Borrowed(target));
        if relative == "*" || relative.is_empty() {
            return relative.to_string();
        }
        if self.base_path.is_empty() {
            return if relative.starts_with('/') {
                relative.to_string()
            } else {
                format!("/{relative}")
            };
        }
        let tail = relative.trim_start_matches('/');
        if tail.is_empty() {
            format!("{}/", self.base_path)
        } else {
            format!("{}/{}", self.base_path, tail)
        }
    }

    /// 日志与安全边界用的可读形式（永不包含凭据，因为压根不接受）。
    pub fn url(&self) -> String {
        format!("{}://{}{}", self.scheme, self.authority(), self.base_path)
    }
}

/// 错误标签：含 `@` 时整段脱敏，避免 malformed scheme 把口令误当 scheme。
fn redact_origin_label(input: &str) -> String {
    if input.contains('@') {
        "<redacted-origin>".to_string()
    } else {
        input.to_string()
    }
}

/// 拆开 absolute-form 的 authority；query 无路径时补 `/` 并保留查询串。
fn absolute_target_path(target: &str) -> Option<std::borrow::Cow<'_, str>> {
    let (scheme, after) = target.split_once("://")?;
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return None;
    }
    let end = after.find(['/', '?', '#']).unwrap_or(after.len());
    if end == 0 {
        return None;
    }
    match after.as_bytes().get(end) {
        Some(b'/') => Some(std::borrow::Cow::Borrowed(&after[end..])),
        Some(b'?') => Some(std::borrow::Cow::Owned(format!("/{}", &after[end..]))),
        Some(b'#') | None => Some(std::borrow::Cow::Borrowed("/")),
        _ => None,
    }
}

impl fmt::Display for Origin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.url())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use xorevia_core::http::StatusCode;

    #[test]
    fn parses_plain_and_default_ports() {
        let o = Origin::parse("http://127.0.0.1:8081").unwrap();
        assert_eq!(o.scheme, Scheme::Http);
        assert_eq!((o.host.as_str(), o.port), ("127.0.0.1", 8081));
        assert_eq!(o.authority(), "127.0.0.1:8081");

        let o = Origin::parse("http://backend.internal").unwrap();
        assert_eq!(o.port, 80);
        assert_eq!(o.authority(), "backend.internal", "默认端口不该写进 Host");

        let o = Origin::parse("HTTPS://api.example.com").unwrap();
        assert_eq!(o.scheme, Scheme::Https, "scheme 大小写不敏感");
        assert_eq!(o.port, 443);
    }

    #[test]
    fn parses_ipv6_literal_with_port() {
        let o = Origin::parse("http://[::1]:9000").unwrap();
        assert_eq!(o.host, "[::1]", "IPv6 必须保留方括号，否则拼 Host 时歧义");
        assert_eq!(o.port, 9000);
        assert_eq!(o.authority(), "[::1]:9000");

        let o = Origin::parse("http://[2001:db8::7]").unwrap();
        assert_eq!(o.host, "[2001:db8::7]");
        assert_eq!(o.port, 80);
    }

    #[test]
    fn rejects_ambiguous_or_unsafe_origins() {
        // 每一条都必须是明确拒绝，而不是"猜一个能用"
        for bad in [
            "127.0.0.1:8080",      // 无 scheme
            "http://",             // 无主机
            "http://user:pw@host", // 凭据
            "http://host/ok#frag", // fragment
            "http://host?q=1",     // 查询串
            "http://ho st",        // 空白
            "http://host:0",       // 端口 0
            "http://host:99999",   // 端口越界
            "http://host:8o80",    // 端口非数字
            "http://host?a=b",     // 前缀里带查询串
            "http://[::1",         // IPv6 未闭合
            "http://[::1]x",       // 括号后拖尾巴
            "http://[nope]:80",    // 括号里不是 IPv6
            "http://[]:80",        // 空括号
            "http://2001:db8::1",  // 裸写 IPv6：切端口必然切错
            "http://::1:8080",     // 同上
        ] {
            let e = Origin::parse(bad).expect_err("应当拒绝");
            assert!(
                matches!(e, ProxyError::BadOrigin(_)),
                "{bad} 的拒绝理由不对: {e:?}"
            );
        }
    }

    #[test]
    fn unknown_scheme_is_unsupported_not_bad_origin() {
        // 协议不在支持面内是 501（"该协议没有"），不是 500（"写错了"）：
        // 归错档会让运维把配置问题当成服务端 bug 排查（13 A 登记项）
        for (input, why) in [
            ("fastcgi://h:9000", "fastcgi"),
            ("grpc://h:50051", "grpc"),
            ("ftp://host", "ftp"),
            ("FCGI://h", "scheme 大小写不敏感"),
        ] {
            let e = Origin::parse(input).expect_err("未知协议必须拒绝");
            assert!(
                matches!(e, ProxyError::Unsupported(_)),
                "{input}（{why}）应归 Unsupported 而不是 BadOrigin: {e:?}"
            );
            assert_eq!(e.status(), StatusCode::NOT_IMPLEMENTED, "{input} → 501");
        }
    }

    #[test]
    fn bracketed_ipv6_keeps_brackets_in_host_only() {
        let o = Origin::parse("http://[fe80::1]:8080").unwrap();
        assert_eq!(o.host, "[fe80::1]", "Host 头里必须带括号");
        assert_eq!(o.port, 8080);
        assert_eq!(o.authority(), "[fe80::1]:8080");
        // 默认端口时也不许丢掉括号，否则 Host 头歧义
        let o = Origin::parse("http://[fe80::1]").unwrap();
        assert_eq!(o.authority(), "[fe80::1]");
        assert_eq!(o.port, 80);
    }

    #[test]
    fn base_path_is_normalized_without_trailing_slash() {
        let o = Origin::parse("http://h/api/v2/").unwrap();
        assert_eq!(o.base_path, "/api/v2");
        assert_eq!(o.url(), "http://h/api/v2");
    }

    #[test]
    fn query_scheme_text_never_changes_the_request_path() {
        let plain = Origin::parse("http://h:8080").unwrap();
        assert_eq!(
            plain.target_for("/p?u=http://h/admin"),
            "/p?u=http://h/admin",
            "query 里的 :// 不是请求目标的 absolute-form 前缀"
        );
        let prefixed = Origin::parse("http://h/api").unwrap();
        assert_eq!(
            prefixed.target_for("/p?u=https://h/admin"),
            "/api/p?u=https://h/admin"
        );
        assert_eq!(
            plain.target_for("http://other?u=http://h/admin"),
            "/?u=http://h/admin",
            "absolute-form 无路径时保留查询串"
        );
    }

    #[test]
    fn origin_errors_redact_userinfo() {
        for bad in [
            "http://alice:s3cret@backend:8080",
            "http://alice:s3cret@backend:8080/base",
            "ftp://alice:s3cret@backend:21",
            "alice:s3cret@backend:8080",
            "alice:s3cret://credential@backend:8080",
        ] {
            let message = Origin::parse(bad).unwrap_err().to_string();
            assert!(!message.contains("alice"), "错误不得回显用户名: {message}");
            assert!(!message.contains("s3cret"), "错误不得回显口令: {message}");
        }
    }

    #[test]
    fn target_joining_covers_star_absolute_and_prefixed() {
        let plain = Origin::parse("http://h:8080").unwrap();
        assert_eq!(plain.target_for("/users?id=3"), "/users?id=3");
        assert_eq!(plain.target_for("users"), "/users", "缺前导斜杠要补上");
        assert_eq!(plain.target_for("*"), "*", "OPTIONS * 必须原样转发");
        assert_eq!(
            plain.target_for("http://other/path?x=1"),
            "/path?x=1",
            "绝对形式必须拆成相对形式"
        );
        assert_eq!(
            plain.target_for("http://other"),
            "/",
            "绝对形式无路径时补 /"
        );

        let prefixed = Origin::parse("http://h/api/v2").unwrap();
        assert_eq!(prefixed.target_for("/users"), "/api/v2/users");
        assert_eq!(prefixed.target_for("/"), "/api/v2/", "根路径要留尾斜杠");
        assert_eq!(prefixed.target_for("*"), "*");
    }
}
