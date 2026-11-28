//! 请求级超时保护：慢 Handler 不得拖垮连接与并发预算。

use std::sync::Arc;
use std::time::Duration;

use xorevia_core::context::BoxFuture;
use xorevia_core::error::AppError;
use xorevia_core::http::{IntoResponse, Request, Response};
use xorevia_middleware::{Middleware, Next};

/// 超时层。报体在连接层已完整读取，超时仅取消 Handler Future，
/// 因此连接可安全复用（不残留未读字节）。
pub struct TimeoutLayer {
    dur: Duration,
}

impl TimeoutLayer {
    #[allow(clippy::new_ret_no_self)] // builder 统一返回中间件层。
    pub fn new<S: Clone + Send + Sync + 'static>(dur: Duration) -> Arc<dyn Middleware<S>> {
        Arc::new(TimeoutLayer { dur })
    }

    /// 超时时长。
    pub fn limit(&self) -> Duration {
        self.dur
    }
}

impl<S> Middleware<S> for TimeoutLayer
where
    S: Clone + Send + Sync + 'static,
{
    fn handle<'a>(&'a self, req: Request, next: Next<'a, S>) -> BoxFuture<'a, Response> {
        std::boxed::Box::pin(async move {
            match tokio::time::timeout(self.dur, next.run(req)).await {
                Ok(resp) => resp,
                Err(_) => AppError::timeout().into_response(),
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use xorevia_core::http::StatusCode;
    use xorevia_middleware::Endpoint;

    #[derive(Clone)]
    struct St;

    struct SlowEndpoint(Duration);
    impl Endpoint<St> for SlowEndpoint {
        fn call<'a>(&'a self, _req: Request, _state: &'a St) -> BoxFuture<'a, Response> {
            let d = self.0;
            std::boxed::Box::pin(async move {
                tokio::time::sleep(d).await;
                Response::text("slow")
            })
        }
    }

    async fn run(chain: Vec<Arc<dyn Middleware<St>>>, delay: Duration) -> Response {
        let ep = SlowEndpoint(delay);
        Next::new(&chain, &St, &ep).run(Request::get("/")).await
    }

    #[tokio::test]
    async fn fast_handler_passes_through() {
        let layer = TimeoutLayer::new::<St>(Duration::from_millis(200));
        let resp = run(vec![layer], Duration::from_millis(1)).await;
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn slow_handler_is_cut_off_with_408() {
        let layer = TimeoutLayer::new::<St>(Duration::from_millis(20));
        let resp = run(vec![layer], Duration::from_secs(5)).await;
        assert_eq!(resp.status(), StatusCode::REQUEST_TIMEOUT);
    }

    #[test]
    fn limit_is_readable() {
        let l = TimeoutLayer {
            dur: Duration::from_secs(3),
        };
        assert_eq!(l.limit(), Duration::from_secs(3));
    }
}
