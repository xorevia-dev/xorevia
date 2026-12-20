//! # xorevia-auth-request — 子请求鉴权（Nginx `auth_request` 的等价物）
//!
//! 在进入业务链之前，把原请求的"身份信息"发给一个内部鉴权端点：
//!
//! ```text
//! 2xx        -> 放行，继续原请求
//! 401 / 403  -> 原样返回鉴权端点的响应（含 WWW-Authenticate）
//! 其它状态   -> 500 AUTH_REQUEST_FAILED（鉴权服务坏了，不能默认放行）
//! ```
//!
//! Nginx 的 `auth_request` 是子请求；本 crate 用 `Endpoint` 直接派发（不会重跑
//! 整条中间件链，避免把鉴权中间件自己再套一层）。
//!
//! ## 边界
//!
//! - 只转发**请求头**与 `X-Original-URI` / `X-Original-Method`；不转发报体（鉴权
//!   端点不应依赖大上传内容，nginx 默认也不传）。
//! - `Upgrade` 请求先走普通鉴权，再进入内层链；鉴权端点看不到隧道。
//! - 鉴权端点返回的 401/403 会原样交给客户端，但不会带原请求的响应头（与 nginx
//!   的子请求返回口径一致：以鉴权响应为准）。

use std::sync::Arc;
use std::time::Duration;

use xorevia_core::context::BoxFuture;
use xorevia_core::error::AppError;
use xorevia_core::http::headers::KnownHeader;
use xorevia_core::http::{IntoResponse, Request, Response, StatusCode};
use xorevia_middleware::{Endpoint, Middleware, Next};

/// 鉴权子请求的默认超时。鉴权端点通常是内存路由，10s 已是极宽松的上限；
/// 超时即 fail-closed（500），绝不因鉴权端点挂起而默认放行或无限等待。
pub const DEFAULT_AUTH_TIMEOUT: Duration = Duration::from_secs(10);

/// 子请求鉴权中间件。
pub struct AuthRequest<S>
where
    S: Clone + Send + Sync + 'static,
{
    target: String,
    endpoint: Arc<dyn Endpoint<S>>,
    timeout: Duration,
}

impl<S> AuthRequest<S>
where
    S: Clone + Send + Sync + 'static,
{
    /// `auth_request /auth;`：`target` 是鉴权端点内的路径，`endpoint` 通常是
    /// 一棵只含鉴权路由的 `Router`（`Router` 实现了 `Endpoint`）。
    pub fn new(target: &str, endpoint: Arc<dyn Endpoint<S>>) -> AuthRequest<S> {
        AuthRequest {
            target: target.to_string(),
            endpoint,
            timeout: DEFAULT_AUTH_TIMEOUT,
        }
    }

    /// 自定义鉴权子请求超时。设为 `Duration::ZERO` 等价于关闭超时（不推荐，
    /// 仅用于鉴权端点确实需要长耗时的场景）。
    pub fn timeout(mut self, timeout: Duration) -> AuthRequest<S> {
        self.timeout = timeout;
        self
    }

    pub fn layer(self) -> Arc<dyn Middleware<S>> {
        Arc::new(self)
    }

    fn subrequest(&self, original: &Request) -> Request {
        let mut auth = Request::get(&self.target);
        // 复制原始头（鉴权服务常用 Cookie / Authorization / X-Api-Key）
        *auth.headers_mut() = original.headers().clone();
        // 同名多行必须全部移除；只删首个会给无报体子请求留下旧的分帧头。
        auth.headers_mut().remove_all(KnownHeader::ContentLength);
        auth.headers_mut().remove_all(KnownHeader::TransferEncoding);
        // `x-original-uri` 保持 nginx `$request_uri` 的语义（原始未解码）；
        // `x-original-uri-decoded` 与主路由**同口径**（`decoded_path()`）。
        // 鉴权端点做路径授权必须用后者：`/%61dmin` 在原始串里不匹配 `/admin`
        // 的拒绝规则，而路由按解码后的 `/admin` 命中受保护 handler。
        auth.headers_mut()
            .insert("x-original-uri", original.uri().path_and_query());
        auth.headers_mut().insert(
            "x-original-uri-decoded",
            original.uri().decoded_path().into_owned(),
        );
        auth.headers_mut()
            .insert("x-original-method", original.method().as_str());
        // 鉴权子请求也必须保留 PeerInfo / TLS 等连接事实：授权端点若用
        // ACL、限流或 `is_secure()` 做决定，不能因为重建请求而看成"无来源"。
        auth.inherit_connection_facts_from(original);
        auth
    }
}

impl<S> Middleware<S> for AuthRequest<S>
where
    S: Clone + Send + Sync + 'static,
{
    fn handle<'a>(&'a self, req: Request, next: Next<'a, S>) -> BoxFuture<'a, Response> {
        let endpoint = Arc::clone(&self.endpoint);
        let state = next.state().clone();
        let auth_req = self.subrequest(&req);
        let timeout = self.timeout;
        std::boxed::Box::pin(async move {
            // 鉴权端点挂起不能拖死原请求；超时与其它非 2xx/401/403 一样
            // fail-closed 返回 500，绝不因"鉴权没回应"而默认放行。
            let auth = if timeout.is_zero() {
                endpoint.call(auth_req, &state).await
            } else {
                match tokio::time::timeout(timeout, endpoint.call(auth_req, &state)).await {
                    Ok(resp) => resp,
                    Err(_) => {
                        return AppError::custom(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "AUTH_REQUEST_TIMEOUT",
                        )
                        .into_response();
                    }
                }
            };
            let status = auth.status();
            if status.is_success() {
                return next.run(req).await;
            }
            if status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN {
                // 原样返回鉴权响应：WWW-Authenticate 等头必须保留
                return auth;
            }
            AppError::custom(StatusCode::INTERNAL_SERVER_ERROR, "AUTH_REQUEST_FAILED")
                .into_response()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use xorevia_core::http::{HeaderMap, Method};
    use xorevia_middleware::Endpoint;

    #[derive(Clone)]
    struct St;

    struct Inner;
    impl Endpoint<St> for Inner {
        fn call<'a>(&'a self, _req: Request, _state: &'a St) -> BoxFuture<'a, Response> {
            std::boxed::Box::pin(async { Response::text("secret") })
        }
    }

    struct Auth;
    impl Endpoint<St> for Auth {
        fn call<'a>(&'a self, req: Request, _state: &'a St) -> BoxFuture<'a, Response> {
            let ok = req.headers().get("x-allow").is_some();
            let uri = req
                .headers()
                .get("x-original-uri")
                .map(|v| v.to_vec())
                .unwrap_or_default();
            let method = req
                .headers()
                .get("x-original-method")
                .map(|v| v.to_vec())
                .unwrap_or_default();
            assert_eq!(uri, b"/private?q=1");
            assert_eq!(method, b"GET");
            let resp = if ok {
                Response::builder().status(StatusCode::NO_CONTENT).finish()
            } else {
                let mut r = Response::builder()
                    .status(StatusCode::UNAUTHORIZED)
                    .finish();
                r.headers_mut()
                    .insert("www-authenticate", "Basic realm=\"x\"");
                r
            };
            std::boxed::Box::pin(async move { resp })
        }
    }

    #[tokio::test]
    async fn allows_on_2xx_and_passes_original_request() {
        let layer = AuthRequest::new("/auth", Arc::new(Auth)).layer();
        let layers: Vec<Arc<dyn Middleware<St>>> = vec![layer];
        let mut req = Request::build(
            Method::Get,
            "/private?q=1",
            HeaderMap::new(),
            xorevia_core::http::Body::Empty,
        )
        .unwrap();
        req.headers_mut().insert("x-allow", "1");
        let resp = Next::new(&layers, &St, &Inner).run(req).await;
        assert_eq!(resp.body().as_bytes(), Some(b"secret".as_slice()));
    }

    /// 编码路径下两个头的口径必须分开：原始串给兼容，解码串给路径授权。
    struct AuthDecoded;
    impl Endpoint<St> for AuthDecoded {
        fn call<'a>(&'a self, req: Request, _state: &'a St) -> BoxFuture<'a, Response> {
            let raw = req
                .headers()
                .get("x-original-uri")
                .map(|v| v.to_vec())
                .unwrap_or_default();
            let decoded = req
                .headers()
                .get("x-original-uri-decoded")
                .map(|v| v.to_vec())
                .unwrap_or_default();
            assert_eq!(raw, b"/%61dmin?q=1", "原始 URI 保持未解码（nginx 口径）");
            assert_eq!(decoded, b"/admin", "解码路径必须与路由匹配口径一致");
            std::boxed::Box::pin(async {
                Response::builder().status(StatusCode::NO_CONTENT).finish()
            })
        }
    }

    /// 鉴权端点挂起时超时 fail-closed：返回 500，且绝不把请求放到下游
    /// （Inner 的 "secret" 不能出现）。这是可用性加固，不是放宽鉴权。
    struct Hanging;
    impl Endpoint<St> for Hanging {
        fn call<'a>(&'a self, _req: Request, _state: &'a St) -> BoxFuture<'a, Response> {
            std::boxed::Box::pin(async {
                tokio::time::sleep(std::time::Duration::from_secs(60)).await;
                Response::builder().status(StatusCode::NO_CONTENT).finish()
            })
        }
    }

    #[tokio::test]
    async fn hanging_auth_endpoint_times_out_fail_closed() {
        let layer = AuthRequest::new("/auth", Arc::new(Hanging))
            .timeout(std::time::Duration::from_millis(50))
            .layer();
        let layers: Vec<Arc<dyn Middleware<St>>> = vec![layer];
        let req = Request::build(
            Method::Get,
            "/private",
            HeaderMap::new(),
            xorevia_core::http::Body::Empty,
        )
        .unwrap();
        let resp = Next::new(&layers, &St, &Inner).run(req).await;
        assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert_ne!(resp.body().as_bytes(), Some(b"secret".as_slice()), "超时后不得放行");
    }

    #[tokio::test]
    async fn decoded_uri_header_matches_the_router_path() {
        let layer = AuthRequest::new("/auth", Arc::new(AuthDecoded)).layer();
        let layers: Vec<Arc<dyn Middleware<St>>> = vec![layer];
        let req = Request::build(
            Method::Get,
            "/%61dmin?q=1",
            HeaderMap::new(),
            xorevia_core::http::Body::Empty,
        )
        .unwrap();
        // 鉴权 2xx → 放行到原 handler（Inner 返回 "secret"）；
        // 两个头的断言在 AuthDecoded 内部，写错会直接 panic。
        let resp = Next::new(&layers, &St, &Inner).run(req).await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.body().as_bytes(), Some(b"secret".as_slice()));
    }

    #[tokio::test]
    async fn denies_and_preserves_www_authenticate() {
        let layer = AuthRequest::new("/auth", Arc::new(Auth)).layer();
        let layers: Vec<Arc<dyn Middleware<St>>> = vec![layer];
        let req = Request::build(
            Method::Get,
            "/private?q=1",
            HeaderMap::new(),
            xorevia_core::http::Body::Empty,
        )
        .unwrap();
        let resp = Next::new(&layers, &St, &Inner).run(req).await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            resp.headers().get("www-authenticate"),
            Some(b"Basic realm=\"x\"".as_slice())
        );
    }
}
