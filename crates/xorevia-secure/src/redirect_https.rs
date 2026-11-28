//! HTTP → HTTPS 强制跳转（仅在启用 TLS 时有意义）。

use std::sync::Arc;

use xorevia_core::context::BoxFuture;
use xorevia_core::http::headers::KnownHeader;
use xorevia_core::http::uri::percent_encode_keep;
use xorevia_core::http::{Request, Response, StatusCode};
use xorevia_middleware::{Middleware, Next};

/// 跳转中间件。
pub struct RedirectHttps {
    /// 目标主机（`None` 表示沿用请求 Host）
    host: Option<String>,
    /// 301（永久）或 308（保留方法/报体）
    permanent: bool,
    /// 免跳转路径前缀（如健康检查、ACME 校验）
    exempt: Vec<String>,
}

impl RedirectHttps {
    #[allow(clippy::new_ret_no_self)] // builder 统一返回中间件层。
    pub fn new<S: Clone + Send + Sync + 'static>() -> Arc<dyn Middleware<S>> {
        Arc::new(RedirectHttps {
            host: None,
            permanent: true,
            exempt: Vec::new(),
        })
    }

    pub fn builder() -> RedirectHttps {
        RedirectHttps {
            host: None,
            permanent: true,
            exempt: Vec::new(),
        }
    }

    /// 固定跳转域名（反向代理未透传 Host 时使用）。
    pub fn host(mut self, host: impl Into<String>) -> RedirectHttps {
        self.host = Some(host.into());
        self
    }

    /// 使用 308（保留请求方法），默认 301。
    pub fn temporary(mut self) -> RedirectHttps {
        self.permanent = false;
        self
    }

    /// 追加免跳转前缀。
    pub fn exempt(mut self, prefix: impl Into<String>) -> RedirectHttps {
        self.exempt.push(prefix.into());
        self
    }

    fn is_exempt(&self, path: &str) -> bool {
        self.exempt
            .iter()
            .any(|p| path == p.as_str() || path.starts_with(p.as_str()))
    }
}

/// `Location` 里的 authority 必须能被安全插值。
///
/// `req.host()` 是客户端原文，`trusted.example.com@evil.example` 会让浏览器
/// 把前半段当 userinfo，实际跳到 evil.example（钓鱼/OAuth 回调劫持）。
/// 这里只放行 reg-name/可选数字端口与带方括号的 IPv6 字面量。
fn safe_redirect_host(host: &str) -> bool {
    fn reg_name(s: &str) -> bool {
        !s.is_empty()
            && s.bytes().all(|b| {
                b.is_ascii_alphanumeric()
                    || b >= 0x80
                    || matches!(
                        b,
                        b'-' | b'.' | b'_' | b'~' | b'!' | b'$' | b'&' | b'\''
                            | b'(' | b')' | b'*' | b'+' | b',' | b';' | b'=' | b'%'
                    )
            })
    }

    fn port(s: &str) -> bool {
        !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
    }

    if host.is_empty() || host.bytes().any(|b| b <= b' ' || b == 0x7f) {
        return false;
    }
    if let Some(rest) = host.strip_prefix('[') {
        let Some(end) = rest.find(']') else {
            return false;
        };
        if rest[..end].parse::<std::net::Ipv6Addr>().is_err() {
            return false;
        }
        let tail = &rest[end + 1..];
        return tail.is_empty() || (tail.starts_with(':') && port(&tail[1..]));
    }
    // 裸 IPv6（无方括号）不是合法 Host authority，直接拒绝。
    if host.contains(':') {
        let mut parts = host.rsplitn(2, ':');
        let p = parts.next().expect("rsplitn 至少一段");
        let name = parts.next().unwrap_or_default();
        return port(p) && reg_name(name);
    }
    reg_name(host)
}

impl<S> Middleware<S> for RedirectHttps
where
    S: Clone + Send + Sync + 'static,
{
    fn handle<'a>(&'a self, req: Request, next: Next<'a, S>) -> BoxFuture<'a, Response> {
        std::boxed::Box::pin(async move {
            // 已走 HTTPS（直连 TLS 端点由 acceptor 保证，此处看代理声明）
            let secure = req.is_secure()
                || req
                    .extensions()
                    .get::<xorevia_core::context::TlsEstablished>()
                    .is_some_and(|t| t.0);
            if secure || self.is_exempt(req.path()) {
                return next.run(req).await;
            }
            let host = match self.host.as_deref() {
                Some(h) => h.to_string(),
                None => match req.host() {
                    Some(h) => h.to_string(),
                    None => {
                        // 无 Host 无法构造绝对 URL：放行并交由业务处理
                        return next.run(req).await;
                    }
                },
            };
            // 客户端可控 Host 先过 authority 校验；不可信就不发 Location，
            // 按无 Host 同样放行给业务，绝不能拼出开放重定向。
            if !safe_redirect_host(&host) {
                return next.run(req).await;
            }
            let target = format!(
                "https://{}{}",
                host,
                percent_encode_keep(&req.uri().path_and_query(), b"/:?&=@[]%,")
            );
            let status = if self.permanent {
                StatusCode::MOVED_PERMANENTLY
            } else {
                StatusCode::PERMANENT_REDIRECT
            };
            let mut resp = Response::builder().status(status).finish();
            resp.headers_mut().insert(KnownHeader::Location, target);
            resp.headers_mut()
                .insert(KnownHeader::CacheControl, "no-store");
            resp
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use xorevia_core::context::TlsEstablished;
    use xorevia_core::http::{Body, HeaderMap, Method};
    use xorevia_middleware::Endpoint;

    #[derive(Clone)]
    struct St;

    struct Ep;
    impl Endpoint<St> for Ep {
        fn call<'a>(&'a self, _req: Request, _state: &'a St) -> BoxFuture<'a, Response> {
            std::boxed::Box::pin(async { Response::text("plain") })
        }
    }

    fn req(target: &str, host: Option<&str>) -> Request {
        let mut h = HeaderMap::new();
        if let Some(x) = host {
            h.insert(KnownHeader::Host, x);
        }
        Request::build(Method::Get, target, h, Body::Empty).unwrap()
    }

    async fn run(mw: RedirectHttps, req: Request) -> Response {
        let layer: Arc<dyn Middleware<St>> = Arc::new(mw);
        Next::new(&[layer], &St, &Ep).run(req).await
    }

    #[tokio::test]
    async fn redirects_to_https_with_host_from_header() {
        let resp = run(
            RedirectHttps::builder(),
            req("/api/list?page=2", Some("example.com")),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::MOVED_PERMANENTLY);
        assert_eq!(
            resp.headers().get(KnownHeader::Location),
            Some(b"https://example.com/api/list?page=2".as_slice())
        );
    }

    #[tokio::test]
    async fn host_with_userinfo_or_delimiters_never_becomes_a_location() {
        for hostile in [
            "trusted.example.com@evil.example",
            "example.com/evil",
            "example.com?x=1",
            "example.com#frag",
            "example.com\\evil",
            "[::1",
            "example.com:abc",
            "example.com:80:90",
        ] {
            let resp = run(RedirectHttps::builder(), req("/login", Some(hostile))).await;
            assert_eq!(
                resp.status(),
                StatusCode::OK,
                "恶意 Host 应放行业务而不发跳转：{hostile}"
            );
            assert!(
                resp.headers().get(KnownHeader::Location).is_none(),
                "恶意 Host 生成了 Location：{hostile}"
            );
        }
        // 正常 authority 与 IPv6 字面量继续跳转
        for good in ["example.com:8443", "[2001:db8::1]:443"] {
            let resp = run(RedirectHttps::builder(), req("/x", Some(good))).await;
            assert_eq!(resp.status(), StatusCode::MOVED_PERMANENTLY);
            assert!(resp
                .headers()
                .get(KnownHeader::Location)
                .is_some_and(|v| v.starts_with(format!("https://{good}/").as_bytes())));
        }
    }

    #[tokio::test]
    async fn trusted_proxy_https_declaration_skips_redirect() {
        let mut r = req("/x", Some("example.com"));
        r.headers_mut()
            .insert(KnownHeader::XForwardedProto, "https");
        // XFP 可被客户端伪造：只有对端是可信代理时才可信（is_secure 的信任门）
        r.extensions_mut().insert(xorevia_core::context::PeerInfo {
            addr: "10.0.0.5:40000".parse().unwrap(),
            trust_proxy: true,
        });
        let resp = run(RedirectHttps::builder(), r).await;
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn untrusted_peer_cannot_forged_its_way_out_of_the_redirect() {
        // 明文客户端自带 X-Forwarded-Proto: https 曾经能直接跳过强制跳转
        //（is_secure 不看信任位），"全站必须 HTTPS"被无声打穿
        let mut r = req("/x", Some("example.com"));
        r.headers_mut()
            .insert(KnownHeader::XForwardedProto, "https");
        r.extensions_mut().insert(xorevia_core::context::PeerInfo {
            addr: "203.0.113.7:40000".parse().unwrap(),
            trust_proxy: false,
        });
        let resp = run(RedirectHttps::builder(), r).await;
        assert_eq!(resp.status(), StatusCode::MOVED_PERMANENTLY);
    }

    #[tokio::test]
    async fn established_tls_session_skips_redirect() {
        let mut r = req("/x", Some("example.com"));
        r.extensions_mut().insert(TlsEstablished(true));
        let resp = run(RedirectHttps::builder(), r).await;
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn exempt_paths_pass_through() {
        let mw = RedirectHttps::builder().exempt("/.well-known/acme-challenge");
        let resp = run(mw, req("/.well-known/acme-challenge/token", Some("a.com"))).await;
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn fixed_host_override() {
        let resp = run(
            RedirectHttps::builder().host("www.fixed.io"),
            req("/p", Some("ignored.com")),
        )
        .await;
        assert_eq!(
            resp.headers().get(KnownHeader::Location),
            Some(b"https://www.fixed.io/p".as_slice())
        );
    }

    #[tokio::test]
    async fn temporary_mode_uses_308() {
        let resp = run(
            RedirectHttps::builder().temporary(),
            req("/p", Some("a.com")),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::PERMANENT_REDIRECT);
    }

    #[tokio::test]
    async fn missing_host_without_override_falls_through() {
        let resp = run(RedirectHttps::builder(), req("/p", None)).await;
        assert_eq!(resp.status(), StatusCode::OK);
    }
}
