//! # xorevia-mirror — 请求镜像（Nginx `mirror` 模块的等价物）
//!
//! 主请求继续走内层链，副本异步派发到影子端点，响应完全丢弃。镜像有进程内
//! 并发闸与单次超时：挂死端点不会导致无限任务增长，也不会拖住主响应。

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use xorevia_core::context::BoxFuture;
use xorevia_core::http::headers::KnownHeader;
use xorevia_core::http::{Body, Request, Response};
use xorevia_middleware::{Endpoint, Middleware, Next};
use xorevia_telemetry::{Level, log};
use tokio::sync::Semaphore;

/// 镜像任务的原子计数。计数只用于观测，不参与放行决策。
#[derive(Clone, Debug, Default)]
pub struct MirrorStats {
    dispatched: Arc<AtomicU64>,
    completed: Arc<AtomicU64>,
    timed_out: Arc<AtomicU64>,
    dropped: Arc<AtomicU64>,
    skipped: Arc<AtomicU64>,
}

impl MirrorStats {
    pub fn dispatched(&self) -> u64 {
        self.dispatched.load(Ordering::Relaxed)
    }

    pub fn completed(&self) -> u64 {
        self.completed.load(Ordering::Relaxed)
    }

    pub fn timed_out(&self) -> u64 {
        self.timed_out.load(Ordering::Relaxed)
    }

    /// 因并发闸已满或没有 runtime 而丢弃的副本数。
    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    /// 因 Upgrade/不可复制请求而主动跳过的副本数。
    pub fn skipped(&self) -> u64 {
        self.skipped.load(Ordering::Relaxed)
    }
}

/// 请求镜像中间件。
pub struct Mirror<S>
where
    S: Clone + Send + Sync + 'static,
{
    endpoint: Arc<dyn Endpoint<S>>,
    slots: Arc<Semaphore>,
    timeout: Duration,
    stats: MirrorStats,
}

impl<S> Mirror<S>
where
    S: Clone + Send + Sync + 'static,
{
    pub const DEFAULT_MAX_INFLIGHT: usize = 64;
    pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(5);

    pub fn new(endpoint: Arc<dyn Endpoint<S>>) -> Mirror<S> {
        Mirror {
            endpoint,
            slots: Arc::new(Semaphore::new(Self::DEFAULT_MAX_INFLIGHT)),
            timeout: Self::DEFAULT_TIMEOUT,
            stats: MirrorStats::default(),
        }
    }

    /// 同时存在的镜像任务上限与单次镜像总超时；0 个并发按 1 处理。
    pub fn with_limits(mut self, max_inflight: usize, timeout: Duration) -> Mirror<S> {
        self.slots = Arc::new(Semaphore::new(max_inflight.max(1)));
        self.timeout = timeout;
        self
    }

    pub fn stats(&self) -> MirrorStats {
        self.stats.clone()
    }

    pub fn layer(self) -> Arc<dyn Middleware<S>> {
        Arc::new(self)
    }

    fn spawn(&self, state: S, req: &Request) {
        // 先抢许可再复制报体，满载时连 Fixed body 的副本也不创建。
        let Ok(permit) = self.slots.clone().try_acquire_owned() else {
            self.stats.dropped.fetch_add(1, Ordering::Relaxed);
            log(
                Level::Warn,
                "mirror",
                "镜像并发已满，丢弃副本（主请求不受影响）",
            );
            return;
        };
        let Some(copy) = mirrored_request(req) else {
            self.stats.skipped.fetch_add(1, Ordering::Relaxed);
            return;
        };
        if tokio::runtime::Handle::try_current().is_err() {
            self.stats.dropped.fetch_add(1, Ordering::Relaxed);
            log(Level::Warn, "mirror", "没有 tokio runtime，丢弃镜像副本");
            return;
        }

        let endpoint = Arc::clone(&self.endpoint);
        let timeout = self.timeout;
        let stats = self.stats.clone();
        // 只有成功 spawn 才计入 dispatched；permit 随任务移动，取消/超时都会归还。
        tokio::spawn(async move {
            let _permit = permit;
            match tokio::time::timeout(timeout, endpoint.call(copy, &state)).await {
                Ok(_) => {
                    stats.completed.fetch_add(1, Ordering::Relaxed);
                }
                Err(_) => {
                    stats.timed_out.fetch_add(1, Ordering::Relaxed);
                    log(Level::Warn, "mirror", "镜像请求超时，丢弃副本结果");
                }
            }
        });
        self.stats.dispatched.fetch_add(1, Ordering::Relaxed);
    }
}

impl<S> Middleware<S> for Mirror<S>
where
    S: Clone + Send + Sync + 'static,
{
    fn handle<'a>(&'a self, req: Request, next: Next<'a, S>) -> BoxFuture<'a, Response> {
        let state = next.state().clone();
        self.spawn(state, &req);
        next.run(req)
    }
}

/// 由请求构造可独立派发的副本；不可复制的东西（流式报体/Upgrade）在这里被剔除。
fn mirrored_request(req: &Request) -> Option<Request> {
    if req.headers().get(KnownHeader::Upgrade).is_some() {
        log(Level::Warn, "mirror", "跳过 Upgrade 请求的镜像");
        return None;
    }
    let body = match req.body() {
        Body::Empty => Body::Empty,
        Body::Fixed(b) => Body::fixed(b.clone()),
        _ => {
            log(
                Level::Warn,
                "mirror",
                "文件/流式报体不复制，镜像请求将不带报体",
            );
            Body::Empty
        }
    };
    let target = req.uri().path_and_query();
    let mut copy = Request::build(req.method().clone(), &target, req.headers().clone(), body)?;
    // 镜像副本代表同一来源的请求；丢失 PeerInfo 会让影子端点的 ACL/限流
    // 把所有副本当成无来源，也会让 https 变量与原请求不一致。
    copy.inherit_connection_facts_from(req);
    if !matches!(copy.body(), Body::Fixed(_)) {
        copy.headers_mut().remove_all(KnownHeader::ContentLength);
        copy.headers_mut().remove_all(KnownHeader::TransferEncoding);
    }
    Some(copy)
}

#[cfg(test)]
mod tests {
    use super::*;
    use xorevia_core::http::{HeaderMap, Method, StatusCode};
    use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};
    use tokio::sync::Notify;

    #[derive(Clone)]
    struct St;

    struct Inner;
    impl Endpoint<St> for Inner {
        fn call<'a>(&'a self, _req: Request, _state: &'a St) -> BoxFuture<'a, Response> {
            std::boxed::Box::pin(async { Response::text("real") })
        }
    }

    struct Counter(Arc<AtomicUsize>);
    impl Endpoint<St> for Counter {
        fn call<'a>(&'a self, req: Request, _state: &'a St) -> BoxFuture<'a, Response> {
            self.0.fetch_add(1, AtomicOrdering::SeqCst);
            assert_eq!(req.uri().decoded_path(), "/audit");
            assert_eq!(req.method(), &Method::Get);
            std::boxed::Box::pin(async { Response::builder().status(StatusCode::OK).finish() })
        }
    }

    struct ActiveGuard(Arc<AtomicUsize>);
    impl Drop for ActiveGuard {
        fn drop(&mut self) {
            self.0.fetch_sub(1, AtomicOrdering::SeqCst);
        }
    }

    struct Hanging {
        started: Arc<Notify>,
        release: Arc<Notify>,
        active: Arc<AtomicUsize>,
        peak: Arc<AtomicUsize>,
    }

    impl Endpoint<St> for Hanging {
        fn call<'a>(&'a self, _req: Request, _state: &'a St) -> BoxFuture<'a, Response> {
            let active = self.active.clone();
            let peak = self.peak.clone();
            let started = self.started.clone();
            let release = self.release.clone();
            std::boxed::Box::pin(async move {
                let now = active.fetch_add(1, AtomicOrdering::SeqCst) + 1;
                let _guard = ActiveGuard(active);
                peak.fetch_max(now, AtomicOrdering::SeqCst);
                started.notify_one();
                release.notified().await;
                Response::text("ignored")
            })
        }
    }

    fn request() -> Request {
        Request::build(Method::Get, "/audit?x=1", HeaderMap::new(), Body::Empty).unwrap()
    }

    #[tokio::test]
    async fn mirrors_request_and_ignores_its_response() {
        let count = Arc::new(AtomicUsize::new(0));
        let mirror = Mirror::new(Arc::new(Counter(count.clone())));
        let stats = mirror.stats();
        let layers: Vec<Arc<dyn Middleware<St>>> = vec![mirror.layer()];
        let resp = Next::new(&layers, &St, &Inner).run(request()).await;
        assert_eq!(resp.body().as_bytes(), Some(b"real".as_slice()));
        for _ in 0..50 {
            if stats.completed() == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        assert_eq!(count.load(AtomicOrdering::SeqCst), 1);
        assert_eq!(stats.dispatched(), 1);
        assert_eq!(stats.completed(), 1);
    }

    #[tokio::test]
    async fn saturated_mirror_drops_without_spawning_and_timeout_releases_slot() {
        let started = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let active = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let mirror = Mirror::new(Arc::new(Hanging {
            started: started.clone(),
            release: release.clone(),
            active: active.clone(),
            peak: peak.clone(),
        }))
        .with_limits(1, Duration::from_millis(40));
        let stats = mirror.stats();
        let layers: Vec<Arc<dyn Middleware<St>>> = vec![mirror.layer()];

        let first = Next::new(&layers, &St, &Inner).run(request()).await;
        assert_eq!(first.body().as_bytes(), Some(b"real".as_slice()));
        started.notified().await;
        let second = Next::new(&layers, &St, &Inner).run(request()).await;
        assert_eq!(second.body().as_bytes(), Some(b"real".as_slice()));
        assert_eq!(stats.dropped(), 1, "满载时必须丢弃而不是无限 spawn");

        for _ in 0..100 {
            if stats.timed_out() == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        assert_eq!(stats.timed_out(), 1);
        assert_eq!(
            peak.load(AtomicOrdering::SeqCst),
            1,
            "并发闸必须覆盖整个镜像生命周期"
        );

        // 任务 #1 已在 40ms 超时处被丢弃（槽位随任务归还，timed_out=1 已断言）。
        // 这里**不能**预发 release 许可：没有等待者时 Notify 会把许可存起来，
        // 第三个镜像的 `release.notified()` 会立即消费它——镜像根本不挂起，
        // "在途"断言就永远测不到真实状态（这就是本测试此前的假失败根因）。
        let third = Next::new(&layers, &St, &Inner).run(request()).await;
        assert_eq!(third.body().as_bytes(), Some(b"real".as_slice()));
        started.notified().await;
        // `active` 在 `started.notify_one()` 之前递增（Hanging 的实现顺序），
        // 所以此刻断言是确定性的
        assert_eq!(
            active.load(AtomicOrdering::SeqCst),
            1,
            "第三个镜像必须处于在途"
        );
        release.notify_one();
        // 归还发生在被唤醒任务的 Drop 里，等它跑完（轮询而非硬断言）
        for _ in 0..50 {
            if active.load(AtomicOrdering::SeqCst) == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        assert_eq!(active.load(AtomicOrdering::SeqCst), 0, "归还后名额必须清零");
    }

    #[tokio::test]
    async fn upgrade_requests_are_not_mirrored() {
        let count = Arc::new(AtomicUsize::new(0));
        let mirror = Mirror::new(Arc::new(Counter(count.clone())));
        let stats = mirror.stats();
        let layers: Vec<Arc<dyn Middleware<St>>> = vec![mirror.layer()];
        let mut req = request();
        req.headers_mut().insert(KnownHeader::Upgrade, "websocket");
        let _ = Next::new(&layers, &St, &Inner).run(req).await;
        assert_eq!(count.load(AtomicOrdering::SeqCst), 0);
        assert_eq!(stats.skipped(), 1);
    }

    #[test]
    fn fixed_body_is_copied_and_stream_body_is_dropped() {
        let req =
            Request::build(Method::Post, "/a", HeaderMap::new(), Body::fixed("hello")).unwrap();
        let copy = mirrored_request(&req).unwrap();
        assert_eq!(copy.body().as_bytes(), Some(b"hello".as_slice()));
        assert_eq!(copy.method(), &Method::Post);
    }
}
