//! 请求体大小闸门（比连接层 `max_body_bytes` 更细粒度的业务级限制）。
//!
//! 连接层已在派发前完整读取报体（受 `ServerConfig::max_body_bytes` 保护），
//! 因此本中间件短路返回时连接状态是干净的，可安全复用。

use std::sync::Arc;

use xorevia_core::context::BoxFuture;
use xorevia_core::error::AppError;
use xorevia_core::http::{IntoResponse, Request, Response};
use xorevia_middleware::{Middleware, Next};

/// 报体上限中间件。
pub struct BodyLimit {
    max: u64,
}

impl BodyLimit {
    /// 上限 `max` 字节。
    #[allow(clippy::new_ret_no_self)] // builder 统一返回中间件层。
    pub fn new<S: Clone + Send + Sync + 'static>(max: u64) -> Arc<dyn Middleware<S>> {
        Arc::new(BodyLimit { max })
    }

    /// 上限 `mb` 兆字节。
    pub fn mb<S: Clone + Send + Sync + 'static>(mb: u64) -> Arc<dyn Middleware<S>> {
        Self::new::<S>(mb * 1024 * 1024)
    }

    /// 当前上限。
    pub fn limit(&self) -> u64 {
        self.max
    }

    /// 返回声明长度（超限值）。
    fn violation(&self, req: &Request) -> Option<u64> {
        if let Some(len) = req.headers().content_length()
            && len > self.max
        {
            return Some(len);
        }
        // 部分客户端在 chunked 时同时给出预估长度，一并校验（提前拒绝的优化）
        if req.headers().is_chunked()
            && let Some(v) = req.headers().get("x-content-length")
            && let Ok(s) = std::str::from_utf8(v)
            && let Ok(len) = s.trim().parse::<u64>()
            && len > self.max
        {
            return Some(len);
        }
        // 兜底：报体在连接层已物化（见模块注释），实际长度是权威值。
        // 只查声明头等于没有闸门——chunked 请求不带 x-content-length 即可
        // 穿透业务级上限（连接层 max_body_bytes 是另一层，管不到这个更细的值）。
        if let Some(actual) = req.body().content_length()
            && actual > self.max
        {
            return Some(actual);
        }
        None
    }
}

impl<S> Middleware<S> for BodyLimit
where
    S: Clone + Send + Sync + 'static,
{
    fn handle<'a>(&'a self, req: Request, next: Next<'a, S>) -> BoxFuture<'a, Response> {
        std::boxed::Box::pin(async move {
            if let Some(actual) = self.violation(&req) {
                return AppError::PayloadTooLarge { limit: self.max }
                    .with_header("x-declared-length", actual.to_string())
                    .into_response();
            }
            next.run(req).await
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use xorevia_core::http::headers::KnownHeader;
    use xorevia_core::http::{Body, HeaderMap, Method, StatusCode};
    use xorevia_middleware::Endpoint;

    #[derive(Clone)]
    struct St;

    struct Ep;
    impl Endpoint<St> for Ep {
        fn call<'a>(&'a self, _req: Request, _state: &'a St) -> BoxFuture<'a, Response> {
            std::boxed::Box::pin(async { Response::text("ok") })
        }
    }

    fn request_with_headers(build: impl FnOnce(&mut HeaderMap)) -> Request {
        let mut headers = HeaderMap::new();
        build(&mut headers);
        Request::build(Method::Get, "/", headers, Body::Empty).expect("合法请求")
    }

    async fn run(limit: u64, req: Request) -> Response {
        let layer: Arc<dyn Middleware<St>> = BodyLimit::new::<St>(limit);
        Next::new(&[layer], &St, &Ep).run(req).await
    }

    #[tokio::test]
    async fn under_limit_passes() {
        let req = request_with_headers(|h| {
            h.insert(KnownHeader::ContentLength, 10u64);
        });
        assert_eq!(run(100, req).await.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn over_limit_is_413() {
        let req = request_with_headers(|h| {
            h.insert(KnownHeader::ContentLength, 1000u64);
        });
        let resp = run(100, req).await;
        assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(
            resp.headers().get("x-declared-length"),
            Some(b"1000".as_slice())
        );
    }

    #[tokio::test]
    async fn chunked_hint_is_checked() {
        let req = request_with_headers(|h| {
            h.insert(KnownHeader::TransferEncoding, "chunked");
            h.insert("x-content-length", "4096");
        });
        assert_eq!(run(100, req).await.status(), StatusCode::PAYLOAD_TOO_LARGE);
    }

    #[tokio::test]
    async fn chunked_without_hint_falls_back_to_actual_body_length() {
        // chunked 且不带 x-content-length：声明头两查全部落空，
        // 只有实际报体长度能拦住超限（历史绕过形态）。
        let mut headers = HeaderMap::new();
        headers.insert(KnownHeader::TransferEncoding, "chunked");
        let req = Request::build(Method::Post, "/", headers, Body::fixed(vec![0u8; 1000]))
            .expect("合法请求");
        let resp = run(100, req).await;
        assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(
            resp.headers().get("x-declared-length"),
            Some(b"1000".as_slice())
        );
    }

    #[tokio::test]
    async fn lying_content_length_still_falls_back_to_actual_body() {
        // 声明头说 50（未超限）而实际报体 1000：声明可被构造层说谎，
        // 实际长度是权威值。
        let mut headers = HeaderMap::new();
        headers.insert(KnownHeader::ContentLength, 50u64);
        let req = Request::build(Method::Post, "/", headers, Body::fixed(vec![0u8; 1000]))
            .expect("合法请求");
        let resp = run(100, req).await;
        assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(
            resp.headers().get("x-declared-length"),
            Some(b"1000".as_slice())
        );
    }

    #[tokio::test]
    async fn no_length_information_is_allowed() {
        let req = request_with_headers(|_h| {});
        assert_eq!(run(100, req).await.status(), StatusCode::OK);
    }

    #[test]
    fn limit_accessor_reports_bytes() {
        let l = BodyLimit {
            max: 20 * 1024 * 1024,
        };
        assert_eq!(l.limit(), 20 * 1024 * 1024);
    }
}
