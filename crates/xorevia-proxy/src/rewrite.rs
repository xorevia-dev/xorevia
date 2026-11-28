//! 上游响应头的本地化改写：`proxy_redirect` / `proxy_cookie_domain` / `proxy_cookie_path`。
//!
//! 上游不知道自己被代理：它可能在 `Location` 里写自己的内网地址，在 `Set-Cookie`
//! 里写自己的域名。这两类值原样交给客户端就是**把内网拓扑与失效链接一起发出去**。
//! nginx 用三条指令处理，这里逐条对齐：
//!
//! | nginx | Xorevia | 默认 |
//! |-------|------|------|
//! | `proxy_redirect off \| default \| <from> <to>` | [`RedirectRewrite`] | `Off`（见下方说明） |
//! | `proxy_cookie_domain off \| <from> <to>` | [`CookieRewrite`] | `Off` |
//! | `proxy_cookie_path off \| <from> <to>` | [`CookieRewrite`] | `Off` |
//!
//! 为什么 `proxy_redirect` 的默认取 `Off` 而不是 nginx 的 `default`：Xorevia 的代理**不剥前缀**，
//! 上游看到的路径就是客户端路径，`Location` 里出现上游 origin 时几乎一定是上游自己拼的
//! 绝对地址；自动改写会把"上游本来就想跳到别处"的场景一起改掉。需要 nginx 语义时显式写
//! `RedirectRewrite::Default`（把上游 origin 前缀替换成空，得到相对 Location）。
//!
//! 三条改写都只作用于**单个头值**，且只做前缀/精确匹配：不做正则替换（本仓没有正则引擎），
//! 也不碰 `Refresh`、`Content-Location` 等次要头。

use xorevia_core::http::Response;
use xorevia_core::http::headers::KnownHeader;

use crate::origin::Origin;

/// `proxy_redirect` 的口径。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum RedirectRewrite {
    /// 原样透传（默认）。
    #[default]
    Off,
    /// 把上游 origin 前缀（`scheme://host[:port]`）替换成空串 → 相对 Location。
    Default,
    /// 显式前缀替换（nginx `proxy_redirect http://up/ /;`）。
    Map { from: String, to: String },
}

impl RedirectRewrite {
    pub fn off() -> RedirectRewrite {
        RedirectRewrite::Off
    }

    /// nginx 的 `default`：`Location` 以上游 origin 开头时，去掉这段前缀。
    pub fn origin_relative() -> RedirectRewrite {
        RedirectRewrite::Default
    }

    pub fn map(from: impl Into<String>, to: impl Into<String>) -> RedirectRewrite {
        RedirectRewrite::Map {
            from: from.into(),
            to: to.into(),
        }
    }

    /// 对单个 `Location` 值求新值；`None` = 不改。
    fn rewrite(&self, upstream_prefix: &str, value: &str) -> Option<String> {
        match self {
            RedirectRewrite::Off => None,
            RedirectRewrite::Default => value.strip_prefix(upstream_prefix).map(|rest| {
                if rest.is_empty() {
                    "/".to_string()
                } else if rest.starts_with('/') {
                    rest.to_string()
                } else {
                    format!("/{rest}")
                }
            }),
            RedirectRewrite::Map { from, to } => value
                .strip_prefix(from.as_str())
                .map(|rest| format!("{to}{rest}")),
        }
    }
}

/// `proxy_cookie_domain` / `proxy_cookie_path` 的口径。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum CookieRewrite {
    #[default]
    Off,
    /// 属性值与 `from` 完全相等时替换为 `to`（nginx 同样按整值匹配）。
    Map { from: String, to: String },
}

impl CookieRewrite {
    pub fn off() -> CookieRewrite {
        CookieRewrite::Off
    }

    pub fn map(from: impl Into<String>, to: impl Into<String>) -> CookieRewrite {
        CookieRewrite::Map {
            from: from.into(),
            to: to.into(),
        }
    }

    fn rewrite(&self, value: &str) -> Option<String> {
        match self {
            CookieRewrite::Off => None,
            CookieRewrite::Map { from, to } => {
                value.trim().eq_ignore_ascii_case(from).then(|| to.clone())
            }
        }
    }
}

/// 把三条规则作用到一个上游响应上。
///
/// 只动 `Location` 与 `Set-Cookie`：其它头即便含上游地址也不在本组件职责内
/// （例如 `Link`、自定义 `X-Backend`），改写它们反而会制造"看似本地化"的假象。
pub fn apply(
    redirect: &RedirectRewrite,
    cookie_domain: &CookieRewrite,
    cookie_path: &CookieRewrite,
    upstream: &Origin,
    resp: &mut Response,
) {
    if !matches!(redirect, RedirectRewrite::Off) {
        let prefix = format!("{}://{}", upstream.scheme, upstream.authority());
        if let Some(location) = resp
            .headers()
            .get(KnownHeader::Location)
            .map(|v| String::from_utf8_lossy(v).into_owned())
            && let Some(new) = redirect.rewrite(&prefix, &location)
        {
            resp.headers_mut().insert(KnownHeader::Location, new);
        }
    }
    if matches!(cookie_domain, CookieRewrite::Off) && matches!(cookie_path, CookieRewrite::Off) {
        return;
    }
    let cookies: Vec<String> = resp
        .headers()
        .get_all(KnownHeader::SetCookie)
        .iter()
        .map(|v| String::from_utf8_lossy(v).into_owned())
        .collect();
    if cookies.is_empty() {
        return;
    }
    // 必须 remove_all：`Set-Cookie` 天然是多值头，remove 只删首个
    resp.headers_mut().remove_all(KnownHeader::SetCookie);
    for cookie in cookies {
        let rewritten = rewrite_cookie(&cookie, cookie_domain, cookie_path);
        resp.headers_mut().append(KnownHeader::SetCookie, rewritten);
    }
}

/// 改写一条 `Set-Cookie` 的 Domain/Path 属性；其余部分逐字节保留。
fn rewrite_cookie(cookie: &str, domain: &CookieRewrite, path: &CookieRewrite) -> String {
    let mut out = String::with_capacity(cookie.len());
    for (i, part) in cookie.split(';').enumerate() {
        if i > 0 {
            out.push(';');
        }
        let trimmed = part.trim_start();
        let (name, value) = match trimmed.split_once('=') {
            Some(pair) => pair,
            None => {
                out.push_str(part);
                continue;
            }
        };
        let rewritten = if name.trim().eq_ignore_ascii_case("domain") {
            domain.rewrite(value)
        } else if name.trim().eq_ignore_ascii_case("path") {
            path.rewrite(value)
        } else {
            None
        };
        match rewritten {
            Some(new) => {
                // 保留原来的前导空白，避免把 `a=b; Domain=x` 拧成 `a=b;Domain=x`
                let lead = &part[..part.len() - trimmed.len()];
                out.push_str(lead);
                out.push_str(name);
                out.push('=');
                out.push_str(&new);
            }
            None => out.push_str(part),
        }
    }
    out
}

/// 从 `Set-Cookie` 的多个值里挑出要改写的那些（测试与诊断用）。
#[cfg(test)]
fn cookie_values(headers: &xorevia_core::http::HeaderMap) -> Vec<String> {
    headers
        .get_all(KnownHeader::SetCookie)
        .iter()
        .map(|v| String::from_utf8_lossy(v).into_owned())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use xorevia_core::http::Response;

    fn origin() -> Origin {
        Origin::parse("http://10.0.0.7:8080").expect("origin")
    }

    fn resp_with(location: Option<&str>, cookies: &[&str]) -> Response {
        let mut b = Response::builder().status(xorevia_core::http::StatusCode::FOUND);
        if let Some(loc) = location {
            b = b.header(KnownHeader::Location, loc);
        }
        for c in cookies {
            b = b.header(KnownHeader::SetCookie, *c);
        }
        b.finish()
    }

    #[test]
    fn redirect_default_strips_the_upstream_origin() {
        let mut resp = resp_with(Some("http://10.0.0.7:8080/api/next?x=1"), &[]);
        apply(
            &RedirectRewrite::origin_relative(),
            &CookieRewrite::off(),
            &CookieRewrite::off(),
            &origin(),
            &mut resp,
        );
        assert_eq!(
            resp.headers()
                .get(KnownHeader::Location)
                .map(|v| v.to_vec()),
            Some(b"/api/next?x=1".to_vec())
        );

        // 不以该 origin 开头 → 原样保留
        let mut other = resp_with(Some("https://elsewhere.test/x"), &[]);
        apply(
            &RedirectRewrite::origin_relative(),
            &CookieRewrite::off(),
            &CookieRewrite::off(),
            &origin(),
            &mut other,
        );
        assert_eq!(
            other
                .headers()
                .get(KnownHeader::Location)
                .map(|v| v.to_vec()),
            Some(b"https://elsewhere.test/x".to_vec())
        );
    }

    #[test]
    fn redirect_map_replaces_an_explicit_prefix() {
        let mut resp = resp_with(Some("http://up.internal/app/x"), &[]);
        apply(
            &RedirectRewrite::map("http://up.internal/", "/"),
            &CookieRewrite::off(),
            &CookieRewrite::off(),
            &origin(),
            &mut resp,
        );
        assert_eq!(
            resp.headers()
                .get(KnownHeader::Location)
                .map(|v| v.to_vec()),
            Some(b"/app/x".to_vec())
        );
    }

    #[test]
    fn cookies_rewrite_domain_and_path_only() {
        let mut resp = resp_with(
            None,
            &[
                "sid=abc; Domain=up.internal; Path=/app; HttpOnly",
                "theme=dark; domain=UP.INTERNAL",
                "plain=1",
            ],
        );
        apply(
            &RedirectRewrite::off(),
            &CookieRewrite::map("up.internal", "example.com"),
            &CookieRewrite::map("/app", "/"),
            &origin(),
            &mut resp,
        );
        let cookies = cookie_values(resp.headers());
        assert_eq!(
            cookies,
            vec![
                "sid=abc; Domain=example.com; Path=/; HttpOnly".to_string(),
                "theme=dark; domain=example.com".to_string(),
                "plain=1".to_string(),
            ],
            "只改 Domain/Path 值，其余属性逐字节保留"
        );
    }

    #[test]
    fn off_leaves_everything_untouched() {
        let mut resp = resp_with(Some("http://10.0.0.7:8080/x"), &["a=1; Domain=up.internal"]);
        apply(
            &RedirectRewrite::off(),
            &CookieRewrite::off(),
            &CookieRewrite::off(),
            &origin(),
            &mut resp,
        );
        assert_eq!(
            resp.headers()
                .get(KnownHeader::Location)
                .map(|v| v.to_vec()),
            Some(b"http://10.0.0.7:8080/x".to_vec())
        );
        assert_eq!(
            cookie_values(resp.headers()),
            vec!["a=1; Domain=up.internal".to_string()]
        );
    }
}
