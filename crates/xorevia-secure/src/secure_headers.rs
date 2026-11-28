//! 安全响应头中间件：统一补齐浏览器侧防护头。

use std::sync::Arc;

use xorevia_core::context::BoxFuture;
use xorevia_core::http::headers::KnownHeader;
use xorevia_core::http::{Request, Response};
use xorevia_middleware::{Middleware, Next};

/// `X-Frame-Options` 取值。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameOptions {
    Deny,
    SameOrigin,
    /// 不下发该头（改由 CSP 的 `frame-ancestors` 接管）。
    Disabled,
}

/// 安全响应头策略集合。
#[derive(Clone, Debug)]
pub struct SecureHeaders {
    frame: FrameOptions,
    content_type_nosniff: bool,
    referrer_policy: Option<&'static str>,
    hsts: Option<String>,
    csp: Option<String>,
    permissions_policy: Option<&'static str>,
}

impl Default for SecureHeaders {
    fn default() -> SecureHeaders {
        SecureHeaders {
            frame: FrameOptions::SameOrigin,
            content_type_nosniff: true,
            referrer_policy: Some("strict-origin-when-cross-origin"),
            hsts: None,
            csp: None,
            permissions_policy: None,
        }
    }
}

impl SecureHeaders {
    /// 默认策略（不含 HSTS/CSP）。
    #[allow(clippy::new_ret_no_self)] // builder 统一返回中间件层。
    pub fn new<S: Clone + Send + Sync + 'static>() -> Arc<dyn Middleware<S>> {
        Arc::new(Self::default())
    }

    /// 严格策略：HSTS + nosniff + deny framing + CSP。
    pub fn strict<S: Clone + Send + Sync + 'static>(
        csp: impl Into<String>,
    ) -> Arc<dyn Middleware<S>> {
        Arc::new(SecureHeaders {
            frame: FrameOptions::Deny,
            content_type_nosniff: true,
            referrer_policy: Some("no-referrer"),
            hsts: Some("max-age=31536000; includeSubDomains".to_string()),
            csp: Some(csp.into()),
            permissions_policy: Some("camera=(), microphone=(), geolocation=()"),
        })
    }

    pub fn frame(mut self, opts: FrameOptions) -> SecureHeaders {
        self.frame = opts;
        self
    }

    pub fn hsts(mut self, value: impl Into<String>) -> SecureHeaders {
        self.hsts = Some(value.into());
        self
    }

    pub fn content_security_policy(mut self, csp: impl Into<String>) -> SecureHeaders {
        self.csp = Some(csp.into());
        self
    }

    pub fn builder() -> SecureHeaders {
        SecureHeaders::default()
    }

    /// 转为已擦除的中间件（链式注册用）。
    pub fn into_layer<S: Clone + Send + Sync + 'static>(self) -> Arc<dyn Middleware<S>> {
        Arc::new(self)
    }
}

impl<S> Middleware<S> for SecureHeaders
where
    S: Clone + Send + Sync + 'static,
{
    fn handle<'a>(&'a self, req: Request, next: Next<'a, S>) -> BoxFuture<'a, Response> {
        std::boxed::Box::pin(async move {
            let secure = req.is_secure();
            let mut resp = next.run(req).await;
            let headers = resp.headers_mut();
            if self.content_type_nosniff {
                headers.insert_if_absent(KnownHeader::XContentTypeOptions, "nosniff");
            }
            match self.frame {
                FrameOptions::Deny => {
                    headers.insert("X-Frame-Options", "DENY");
                }
                FrameOptions::SameOrigin => {
                    headers.insert("X-Frame-Options", "SAMEORIGIN");
                }
                FrameOptions::Disabled => {}
            }
            if let Some(rp) = self.referrer_policy {
                headers.insert("Referrer-Policy", rp);
            }
            if let Some(csp) = self.csp.as_deref() {
                // 只在业务未设置 CSP 时填基线：本中间件在装配链最外层，
                // 响应阶段晚于内层 handler，insert 会覆盖业务按页面下发的严格
                // 策略（如 default-src 'none'; script-src 'self'），让脚本重新
                // 全局放行。基线只兜底，不夺权（C-121）。
                headers.insert_if_absent("Content-Security-Policy", csp);
            }
            if let Some(pp) = self.permissions_policy {
                headers.insert("Permissions-Policy", pp);
            }
            // HSTS 只在 HTTPS 上下文下发，避免污染明文响应。
            if let Some(hsts) = self.hsts.as_deref()
                && secure
            {
                headers.insert("Strict-Transport-Security", hsts);
            }
            resp
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use xorevia_middleware::Endpoint;

    #[derive(Clone)]
    struct St;

    struct Ep;
    impl Endpoint<St> for Ep {
        fn call<'a>(&'a self, _req: Request, _state: &'a St) -> BoxFuture<'a, Response> {
            std::boxed::Box::pin(async { Response::text("x") })
        }
    }

    async fn run(layer: SecureHeaders, req: Request) -> Response {
        let dyn_layer: Arc<dyn Middleware<St>> = Arc::new(layer);
        Next::new(&[dyn_layer], &St, &Ep).run(req).await
    }

    #[tokio::test]
    async fn defaults_applied() {
        let resp = run(SecureHeaders::default(), Request::get("/")).await;
        assert_eq!(
            resp.headers().get(KnownHeader::XContentTypeOptions),
            Some(b"nosniff".as_slice())
        );
        assert_eq!(
            resp.headers().get("X-Frame-Options"),
            Some(b"SAMEORIGIN".as_slice())
        );
        assert_eq!(
            resp.headers().get("Referrer-Policy"),
            Some(b"strict-origin-when-cross-origin".as_slice())
        );
        assert_eq!(resp.headers().get("Strict-Transport-Security"), None);
    }

    #[tokio::test]
    async fn hsts_only_for_secure_requests() {
        let layer = SecureHeaders::builder().hsts("max-age=10");
        // 。
        let resp = run(layer.clone(), Request::get("/")).await;
        assert_eq!(resp.headers().get("Strict-Transport-Security"), None);
        //  https
        let mut req = Request::get("/");
        req.headers_mut()
            .insert(KnownHeader::XForwardedProto, "https");
        // XFP 只有在"对端是可信代理"时才可信（is_secure 的信任门）
        req.extensions_mut().insert(xorevia_core::context::PeerInfo {
            addr: "10.0.0.5:40000".parse().unwrap(),
            trust_proxy: true,
        });
        let resp = run(layer, req).await;
        assert_eq!(
            resp.headers().get("Strict-Transport-Security"),
            Some(b"max-age=10".as_slice())
        );
    }

    #[tokio::test]
    async fn strict_sets_deny_and_csp() {
        let layer = SecureHeaders {
            frame: FrameOptions::Deny,
            content_type_nosniff: true,
            referrer_policy: Some("no-referrer"),
            hsts: None,
            csp: Some("default-src 'self'".to_string()),
            permissions_policy: Some("camera=()"),
        };
        let resp = run(layer, Request::get("/")).await;
        assert_eq!(
            resp.headers().get("X-Frame-Options"),
            Some(b"DENY".as_slice())
        );
        assert_eq!(
            resp.headers().get("Content-Security-Policy"),
            Some(b"default-src 'self'".as_slice())
        );
        assert_eq!(
            resp.headers().get("Permissions-Policy"),
            Some(b"camera=()".as_slice())
        );
    }

    #[tokio::test]
    async fn disabled_frame_option_writes_nothing() {
        let layer = SecureHeaders::builder().frame(FrameOptions::Disabled);
        let resp = run(layer, Request::get("/")).await;
        assert_eq!(resp.headers().get("X-Frame-Options"), None);
    }

    #[tokio::test]
    async fn security_baseline_wins_over_business_headers() {
        struct CustomEp;
        impl Endpoint<St> for CustomEp {
            fn call<'a>(&'a self, _req: Request, _state: &'a St) -> BoxFuture<'a, Response> {
                std::boxed::Box::pin(async {
                    Response::builder()
                        .header("X-Frame-Options", "deny")
                        .header("Referrer-Policy", "unsafe-url")
                        .finish()
                })
            }
        }
        let dyn_layer: Arc<dyn Middleware<St>> = Arc::new(SecureHeaders::default());
        // 这里用 insert 而非 insert_if_absent：安全基线以中间件为准，业务要放行需自行 map_response 处理
        let resp = Next::new(&[dyn_layer], &St, &CustomEp)
            .run(Request::get("/"))
            .await;
        assert_eq!(
            resp.headers().get("X-Frame-Options"),
            Some(b"SAMEORIGIN".as_slice())
        );
    }

    #[tokio::test]
    async fn business_csp_is_not_overwritten_by_the_baseline() {
        // C-121：装配层 CSP 基线只兜底。业务按页面下发的严格脚本策略
        // 必须保留，否则 XSS 纵深防御失效。
        struct StrictCspEp;
        impl Endpoint<St> for StrictCspEp {
            fn call<'a>(&'a self, _req: Request, _state: &'a St) -> BoxFuture<'a, Response> {
                std::boxed::Box::pin(async {
                    Response::builder()
                        .header("Content-Security-Policy", "default-src 'none'; script-src 'self'")
                        .finish()
                })
            }
        }
        let layer = SecureHeaders::builder()
            .content_security_policy("frame-ancestors 'self'");
        let dyn_layer: Arc<dyn Middleware<St>> = Arc::new(layer);
        let resp = Next::new(&[dyn_layer], &St, &StrictCspEp)
            .run(Request::get("/"))
            .await;
        assert_eq!(
            resp.headers().get("Content-Security-Policy"),
            Some(b"default-src 'none'; script-src 'self'".as_slice()),
            "业务 CSP 必须胜过基线"
        );
    }

    #[tokio::test]
    async fn baseline_csp_fills_in_when_business_has_none() {
        let layer = SecureHeaders::builder()
            .content_security_policy("frame-ancestors 'self'");
        let resp = run(layer, Request::get("/")).await;
        assert_eq!(
            resp.headers().get("Content-Security-Policy"),
            Some(b"frame-ancestors 'self'".as_slice()),
            "业务无 CSP 时基线必须兜底"
        );
    }

    #[test]
    fn builder_chains() {
        let l = SecureHeaders::builder()
            .frame(FrameOptions::Deny)
            .content_security_policy("default-src 'none'")
            .hsts("max-age=63072000");
        assert_eq!(l.frame, FrameOptions::Deny);
        assert_eq!(l.csp.as_deref(), Some("default-src 'none'"));
        assert_eq!(l.hsts.as_deref(), Some("max-age=63072000"));
    }
}
