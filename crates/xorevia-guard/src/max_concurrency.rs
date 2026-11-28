//! 并发闸门：限制同时在处理的请求数，超载时快速失败而非排队雪崩。

use std::sync::Arc;

use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use xorevia_core::context::BoxFuture;
use xorevia_core::error::AppError;
use xorevia_core::http::{IntoResponse, Request, Response};
use xorevia_middleware::{Middleware, Next};

/// 最大并发中间件。
///
/// 采用 `try_acquire`（不排队）：请求洪峰时立刻返回 503，
/// 让上游负载均衡/客户端退避生效，避免排队把延迟放大成雪崩。
pub struct MaxConcurrency {
    sem: Arc<Semaphore>,
    /// 允许在许可证耗尽时等待的最长时间；`0` 表示直接拒绝
    wait: std::time::Duration,
}

impl MaxConcurrency {
    /// 最多 `permits` 个并发请求，超载立即 503。
    #[allow(clippy::new_ret_no_self)] // builder 统一返回中间件层。
    pub fn new<S: Clone + Send + Sync + 'static>(permits: usize) -> Arc<dyn Middleware<S>> {
        Arc::new(MaxConcurrency {
            sem: Arc::new(Semaphore::new(permits)),
            wait: std::time::Duration::ZERO,
        })
    }

    /// 允许在拒绝前最多等待 `wait`（排队缓冲突发）。
    pub fn with_wait<S: Clone + Send + Sync + 'static>(
        permits: usize,
        wait: std::time::Duration,
    ) -> Arc<dyn Middleware<S>> {
        Arc::new(MaxConcurrency {
            sem: Arc::new(Semaphore::new(permits)),
            wait,
        })
    }

    /// 当前空闲许可数。
    pub fn available(&self) -> usize {
        self.sem.available_permits()
    }

    async fn acquire(&self) -> Option<OwnedSemaphorePermit> {
        if self.wait.is_zero() {
            self.sem.clone().try_acquire_owned().ok()
        } else {
            match tokio::time::timeout(self.wait, self.sem.clone().acquire_owned()).await {
                Ok(Ok(g)) => Some(g),
                Ok(Err(_)) => None,
                Err(_) => None,
            }
        }
    }
}

impl<S> Middleware<S> for MaxConcurrency
where
    S: Clone + Send + Sync + 'static,
{
    fn handle<'a>(&'a self, req: Request, next: Next<'a, S>) -> BoxFuture<'a, Response> {
        std::boxed::Box::pin(async move {
            match self.acquire().await {
                Some(guard) => {
                    let resp = next.run(req).await;
                    drop(guard);
                    resp
                }
                None => AppError::ServiceUnavailable("服务器并发已达上限，请稍后重试".to_string())
                    .with_header(xorevia_core::http::KnownHeader::RetryAfter, "1")
                    .into_response(),
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use xorevia_core::http::{KnownHeader, StatusCode};
    use xorevia_middleware::Endpoint;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    #[derive(Clone)]
    struct St;

    struct BusyEndpoint(Arc<AtomicUsize>, Arc<AtomicUsize>);
    impl Endpoint<St> for BusyEndpoint {
        fn call<'a>(&'a self, _req: Request, _state: &'a St) -> BoxFuture<'a, Response> {
            let active = self.0.clone();
            let max_seen = self.1.clone();
            std::boxed::Box::pin(async move {
                let now = active.fetch_add(1, Ordering::SeqCst) + 1;
                max_seen.fetch_max(now, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(10)).await;
                active.fetch_sub(1, Ordering::SeqCst);
                Response::text("done")
            })
        }
    }

    #[tokio::test]
    async fn sequential_requests_all_pass_with_two_permits() {
        let layer: Arc<dyn Middleware<St>> = MaxConcurrency::new::<St>(2);
        let active = Arc::new(AtomicUsize::new(0));
        let max_seen = Arc::new(AtomicUsize::new(0));
        let ep = BusyEndpoint(active.clone(), max_seen.clone());

        for _ in 0..6 {
            let chain = vec![layer.clone()];
            let resp = Next::new(&chain, &St, &ep).run(Request::get("/")).await;
            assert_eq!(resp.status(), StatusCode::OK);
        }
        assert_eq!(active.load(Ordering::SeqCst), 0, "许可应全部归还");
        assert_eq!(max_seen.load(Ordering::SeqCst), 1, "顺序执行时并发恒为 1");
    }

    #[tokio::test]
    async fn rejects_when_no_permit_available() {
        // 0 许可：任何请求都被拒绝
        let layer: Arc<dyn Middleware<St>> = MaxConcurrency::new::<St>(0);
        let chain = vec![layer];
        let ep = BusyEndpoint(Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let resp = Next::new(&chain, &St, &ep).run(Request::get("/")).await;
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            resp.headers().get(KnownHeader::RetryAfter),
            Some(b"1".as_slice())
        );
    }

    #[tokio::test]
    async fn concurrent_tasks_share_semaphore() {
        let layer: Arc<dyn Middleware<St>> = MaxConcurrency::new::<St>(2);
        let active = Arc::new(AtomicUsize::new(0));
        let max_seen = Arc::new(AtomicUsize::new(0));

        struct Shared(Arc<dyn Middleware<St>>, Arc<AtomicUsize>, Arc<AtomicUsize>);
        let shared = Arc::new(Shared(layer, active.clone(), max_seen.clone()));

        let mut handles = Vec::new();
        for _ in 0..8 {
            let s = shared.clone();
            handles.push(tokio::spawn(async move {
                let chain: Vec<Arc<dyn Middleware<St>>> = vec![s.0.clone()];
                let ep = BusyEndpoint(s.1.clone(), s.2.clone());
                Next::new(&chain, &St, &ep).run(Request::get("/")).await
            }));
        }
        let mut oks = 0;
        let mut busy = 0;
        for h in handles {
            match h.await.unwrap().status() {
                StatusCode::OK => oks += 1,
                StatusCode::SERVICE_UNAVAILABLE => busy += 1,
                other => panic!("unexpected {other}"),
            }
        }
        assert!(oks >= 2, "至少 2 个请求应成功，实际 {oks}");
        assert!(oks + busy == 8);
        assert!(max_seen.load(Ordering::SeqCst) <= 2, "并发不得超过许可数");
    }

    #[tokio::test]
    async fn with_wait_can_queue_bursts() {
        let layer: Arc<dyn Middleware<St>> =
            MaxConcurrency::with_wait::<St>(1, Duration::from_millis(200));
        let chain = vec![layer];
        let ep = BusyEndpoint(Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let resp = Next::new(&chain, &St, &ep).run(Request::get("/")).await;
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[test]
    fn available_permits_reports_state() {
        let l = MaxConcurrency {
            sem: Arc::new(Semaphore::new(3)),
            wait: Duration::ZERO,
        };
        assert_eq!(l.available(), 3);
    }
}
