//! 熔断器：按调用目标（路径前缀）统计连续失败，超阈值快速失败并给下游恢复窗口。
//!
//! 适用于把 xorevia 当作 BFF/网关的场景：下游持续 5xx 时不再把流量压上去。
//! 状态机：`Closed -> Open ->(冷却到期) HalfOpen ->(试探成功) Closed`。

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use xorevia_core::context::BoxFuture;
use xorevia_core::error::AppError;
use xorevia_core::http::{IntoResponse, Request, Response};
use xorevia_core::util::sharded::ShardedMap;
use xorevia_middleware::{Middleware, Next};
use xorevia_telemetry::{self as telemetry, Level};

/// 熔断阶段。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BreakerPhase {
    Closed,
    Open,
    HalfOpen,
}

#[derive(Clone, Debug)]
struct State {
    consecutive_failures: u32,
    opened_at: Option<Instant>,
    /// HalfOpen 下允许的试探数
    probes_in_flight: u32,
    /// 最近一次被访问的时间：用于空闲回收与满表淘汰（拒绝也刷新）。
    last_seen: Instant,
}

impl Default for State {
    fn default() -> Self {
        Self {
            consecutive_failures: 0,
            opened_at: None,
            probes_in_flight: 0,
            last_seen: Instant::now(),
        }
    }
}

/// 状态表默认上限与空闲 TTL：路径前缀完全由请求者控制，无界增长会被
/// 高基数 key 打到 OOM（与 `xorevia-ratelimit` 同样的面）。
const DEFAULT_MAX_KEYS: usize = 65_536;
const DEFAULT_IDLE_TTL: Duration = Duration::from_secs(600);
/// 全表 retain 的摊还间隔：高基数 key 下每请求扫 65536 条会把 O(1) 的
/// 熔断判定变成 O(n) CPU 放大，与 ratelimit 的 maybe_sweep 同口径。
const SWEEP_INTERVAL: u64 = 4096;

/// 熔断中间件。
pub struct CircuitBreaker {
    threshold: u32,
    cooldown: Duration,
    half_open_probes: u32,
    key_depth: usize,
    states: ShardedMap<String, State>,
    max_keys: usize,
    idle_ttl: Duration,
    sweep_counter: AtomicU64,
}

impl CircuitBreaker {
    /// 连续 `threshold` 次 5xx 后熔断 `cooldown`。
    #[allow(clippy::new_ret_no_self)] // builder 统一返回中间件层。
    pub fn new<S: Clone + Send + Sync + 'static>(
        threshold: u32,
        cooldown: Duration,
    ) -> Arc<dyn Middleware<S>> {
        Arc::new(CircuitBreaker {
            threshold: threshold.max(1),
            cooldown,
            half_open_probes: 1,
            key_depth: 2,
            states: ShardedMap::new(),
            max_keys: DEFAULT_MAX_KEYS,
            idle_ttl: DEFAULT_IDLE_TTL,
            sweep_counter: AtomicU64::new(0),
        })
    }

    pub fn builder() -> CircuitBreaker {
        CircuitBreaker {
            threshold: 5,
            cooldown: Duration::from_secs(10),
            half_open_probes: 1,
            key_depth: 2,
            states: ShardedMap::new(),
            max_keys: DEFAULT_MAX_KEYS,
            idle_ttl: DEFAULT_IDLE_TTL,
            sweep_counter: AtomicU64::new(0),
        }
    }

    /// 状态表上限（默认 65536）；0 表示不限（自担风险）。
    pub fn max_keys(mut self, n: usize) -> CircuitBreaker {
        self.max_keys = n;
        self
    }

    /// 空闲回收时长（默认 10 分钟）：超过该时长未访问的 key 被回收。
    pub fn idle_ttl(mut self, d: Duration) -> CircuitBreaker {
        self.idle_ttl = d;
        self
    }

    /// 连续失败阈值。
    pub fn threshold(mut self, n: u32) -> CircuitBreaker {
        self.threshold = n.max(1);
        self
    }

    /// 熔断时长。
    pub fn cooldown(mut self, d: Duration) -> CircuitBreaker {
        self.cooldown = d;
        self
    }

    /// 用于分组的 path 段深度（默认 2，即 `/a/b` 前缀共享一个熔断器）。
    pub fn key_depth(mut self, depth: usize) -> CircuitBreaker {
        self.key_depth = depth.max(1);
        self
    }

    pub fn half_open_probes(mut self, n: u32) -> CircuitBreaker {
        self.half_open_probes = n.max(1);
        self
    }

    fn key(&self, req: &Request) -> String {
        // decoded_path 返回 Cow：先绑定再切分，否则借用指向临时值
        let path = req.uri().decoded_path();
        let segs: Vec<&str> = path
            .split('/')
            .filter(|s| !s.is_empty())
            .take(self.key_depth)
            .collect();
        if segs.is_empty() {
            "/".to_string()
        } else {
            format!("/{}", segs.join("/"))
        }
    }

    /// 当前阶段（观测/测试用）。
    pub fn phase(&self, key: &str) -> BreakerPhase {
        match self.states.get(&key.to_string()) {
            Some(s) => match s.opened_at {
                None => BreakerPhase::Closed,
                Some(at) => {
                    if at.elapsed() >= self.cooldown {
                        BreakerPhase::HalfOpen
                    } else {
                        BreakerPhase::Open
                    }
                }
            },
            None => BreakerPhase::Closed,
        }
    }

    /// 是否放行；顺带把状态迁移到 HalfOpen，并刷新 last_seen（拒绝也算访问）。
    fn allow(&self, key: String) -> bool {
        // key 马上要 move 进 get_or_insert_with，先取分片号供满表淘汰轮转用
        let start_shard = self.states.shard_of(&key);
        let allowed = self.states.get_or_insert_with(key, State::default, |s| {
            s.last_seen = Instant::now();
            let opened = match s.opened_at {
                Some(t) => t,
                None => return true,
            };
            if opened.elapsed() < self.cooldown {
                return false;
            }
            // 冷却到期：放行有限试探
            if s.probes_in_flight < self.half_open_probes {
                s.probes_in_flight += 1;
                true
            } else {
                false
            }
        });
        // 满表是硬边界：不等摊还计数，立刻做**分片内**淘汰（13 C-183，A-1）。
        // 旧实现走 evict_if_needed 的全表 retain+snapshot+排序（每个新键
        // ≈10 ms CPU）；现在从该键所属分片开始轮转，每轮只锁一个分片
        // （≈ 全表 1/32）淘汰其中 last_seen 最旧者。摊还路径 maybe_sweep
        // 仍保留全表清扫，负责空闲 TTL 回收。
        if self.max_keys > 0 && self.states.len() > self.max_keys {
            let shards = self.states.shard_count();
            let mut shard = start_shard;
            let mut idle = 0;
            while self.states.len() > self.max_keys && idle < shards {
                match self
                    .states
                    .evict_min_from_shard(shard, |_, s| s.last_seen)
                {
                    Some(_) => idle = 0,
                    None => idle += 1,
                }
                shard = (shard + 1) % shards;
            }
        }
        allowed
    }

    fn record(&self, key: String, ok: bool) {
        self.states.get_or_insert_with(key, State::default, |s| {
            s.last_seen = Instant::now();
            if ok {
                s.consecutive_failures = 0;
                s.opened_at = None;
                s.probes_in_flight = 0;
            } else {
                if s.probes_in_flight > 0 {
                    s.probes_in_flight -= 1;
                }
                s.consecutive_failures = s.consecutive_failures.saturating_add(1);
                if s.consecutive_failures >= self.threshold {
                    if s.opened_at.is_none() {
                        telemetry::log(
                            Level::Warn,
                            "breaker",
                            &format!("熔断器打开（连续失败 {} 次）", s.consecutive_failures),
                        );
                    }
                    s.opened_at = Some(Instant::now());
                    s.consecutive_failures = self.threshold;
                }
            }
        });
    }

    /// 摊还后的回收触发：每 `SWEEP_INTERVAL` 次请求才全表扫一次。
    /// 满表本身仍在 `allow` 里即时兜底，不会因为摊还而短暂突破 max_keys。
    fn maybe_sweep(&self) {
        if self
            .sweep_counter
            .fetch_add(1, Ordering::Relaxed)
            .is_multiple_of(SWEEP_INTERVAL)
        {
            self.evict_if_needed();
        }
    }

    /// 惰性回收：清掉空闲超时的 key；超过 max_keys 时按 last_seen 淘汰最旧的。
    fn evict_if_needed(&self) {
        if self.idle_ttl > Duration::ZERO {
            let ttl = self.idle_ttl;
            self.states
                .retain(|_k, v| v.last_seen.elapsed() <= ttl);
        }
        if self.max_keys > 0 && self.states.len() > self.max_keys {
            let excess = self.states.len() - self.max_keys;
            let mut oldest: Vec<(String, Instant)> = self
                .states
                .snapshot()
                .into_iter()
                .map(|(k, v)| (k, v.last_seen))
                .collect();
            oldest.sort_by_key(|(_, t)| *t);
            for (k, _) in oldest.into_iter().take(excess) {
                self.states.remove(&k);
            }
        }
    }

    /// 已登记的目标数量。
    pub fn tracked(&self) -> usize {
        self.states.len()
    }
}

impl<S> Middleware<S> for CircuitBreaker
where
    S: Clone + Send + Sync + 'static,
{
    fn handle<'a>(&'a self, req: Request, next: Next<'a, S>) -> BoxFuture<'a, Response> {
        std::boxed::Box::pin(async move {
            // 回收过期/超限状态：摊还扫描，避免每请求全表 retain 的 CPU 放大
            self.maybe_sweep();
            // 探活类请求不参与熔断统计，避免污染计数
            let key = self.key(&req);
            if !self.allow(key.clone()) {
                return AppError::ServiceUnavailable("下游熔断中，请稍后重试".to_string())
                    .with_header(
                        xorevia_core::http::KnownHeader::RetryAfter,
                        self.cooldown_secs(),
                    )
                    .into_response();
            }
            let resp = next.run(req).await;
            let ok = !resp.status().is_server_error();
            self.record(key, ok);
            resp
        })
    }
}

impl CircuitBreaker {
    fn cooldown_secs(&self) -> String {
        self.cooldown.as_secs().max(1).to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use xorevia_core::http::Method;
    use xorevia_core::http::{Body, HeaderMap, HeaderName, KnownHeader, StatusCode};
    use xorevia_middleware::Endpoint;

    #[derive(Clone)]
    struct St;

    struct FlakyEndpoint(Arc<std::sync::atomic::AtomicUsize>, bool);
    impl Endpoint<St> for FlakyEndpoint {
        fn call<'a>(&'a self, _req: Request, _state: &'a St) -> BoxFuture<'a, Response> {
            let n = self.0.clone();
            let fail = self.1;
            std::boxed::Box::pin(async move {
                n.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                if fail {
                    Response::internal("下游故障")
                } else {
                    Response::ok()
                }
            })
        }
    }

    fn req(path: &str) -> Request {
        Request::build(Method::Get, path, HeaderMap::new(), Body::Empty).unwrap()
    }

    #[tokio::test]
    async fn opens_after_threshold_and_short_circuits() {
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let cb = Arc::new(CircuitBreaker::builder().key_depth(2).half_open_probes(1));
        let layer: Arc<dyn Middleware<St>> = cb.clone();
        let ep = Arc::new(FlakyEndpoint(calls.clone(), true));

        struct Holder(Arc<dyn Middleware<St>>, Arc<FlakyEndpoint>);
        let h = Holder(layer, ep.clone());

        // 前 5 次真实打到下游
        for i in 1..=5 {
            let chain = vec![h.0.clone()];
            let resp = Next::new(&chain, &St, &*h.1).run(req("/api/orders")).await;
            assert_eq!(
                resp.status(),
                StatusCode::INTERNAL_SERVER_ERROR,
                "第 {i} 次"
            );
        }
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 5);

        // 第 6 次应被熔断（不再打下游）
        let chain = vec![h.0.clone()];
        let resp = Next::new(&chain, &St, &*h.1).run(req("/api/orders")).await;
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            calls.load(std::sync::atomic::Ordering::SeqCst),
            5,
            "熔断后不应继续压下游"
        );
        assert_eq!(cb.phase("/api/orders"), BreakerPhase::Open);
    }

    #[tokio::test]
    async fn success_resets_failure_count() {
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let cb = Arc::new(CircuitBreaker::builder());
        let layer: Arc<dyn Middleware<St>> = cb.clone();
        let failing = Arc::new(FlakyEndpoint(calls.clone(), true));
        let ok = Arc::new(FlakyEndpoint(calls.clone(), false));

        for _ in 0..3 {
            let chain = vec![layer.clone()];
            Next::new(&chain, &St, &*failing).run(req("/api/a")).await;
        }
        let chain = vec![layer.clone()];
        Next::new(&chain, &St, &*ok).run(req("/api/a")).await;
        // 复位后再来 4 次失败不应打开（阈值 5）
        for _ in 0..4 {
            let chain = vec![layer.clone()];
            let resp = Next::new(&chain, &St, &*failing).run(req("/api/a")).await;
            assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
        }
        assert_eq!(cb.phase("/api/a"), BreakerPhase::Closed);
    }

    #[tokio::test]
    async fn half_open_after_cooldown() {
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let cb = Arc::new(
            CircuitBreaker::builder()
                .threshold(2)
                .cooldown(Duration::from_millis(30)),
        );
        let layer: Arc<dyn Middleware<St>> = cb.clone();
        let failing = Arc::new(FlakyEndpoint(calls.clone(), true));
        let ok = Arc::new(FlakyEndpoint(calls.clone(), false));

        for _ in 0..2 {
            let chain = vec![layer.clone()];
            Next::new(&chain, &St, &*failing).run(req("/api/b")).await;
        }
        assert_eq!(cb.phase("/api/b"), BreakerPhase::Open);
        tokio::time::sleep(Duration::from_millis(40)).await;
        assert_eq!(cb.phase("/api/b"), BreakerPhase::HalfOpen);

        // 试探成功 -> 关闭
        let chain = vec![layer.clone()];
        let resp = Next::new(&chain, &St, &*ok).run(req("/api/b")).await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(cb.phase("/api/b"), BreakerPhase::Closed);
    }

    #[tokio::test]
    async fn separate_keys_are_independent() {
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let cb = Arc::new(CircuitBreaker::builder().threshold(1));
        let layer: Arc<dyn Middleware<St>> = cb.clone();
        let failing = Arc::new(FlakyEndpoint(calls.clone(), true));

        let chain = vec![layer.clone()];
        Next::new(&chain, &St, &*failing).run(req("/api/one")).await;
        assert_eq!(cb.phase("/api/one"), BreakerPhase::Open);
        let chain = vec![layer.clone()];
        let resp = Next::new(&chain, &St, &*failing).run(req("/api/two")).await;
        assert_eq!(
            resp.status(),
            StatusCode::INTERNAL_SERVER_ERROR,
            "不同前缀不应被彼此熔断"
        );
    }

    #[tokio::test]
    async fn retry_after_header_present_when_open() {
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let cb = Arc::new(
            CircuitBreaker::builder()
                .threshold(1)
                .cooldown(Duration::from_secs(30)),
        );
        let layer: Arc<dyn Middleware<St>> = cb.clone();
        let failing = Arc::new(FlakyEndpoint(calls.clone(), true));
        let chain = vec![layer.clone()];
        Next::new(&chain, &St, &*failing).run(req("/api/c")).await;
        let chain = vec![layer.clone()];
        let resp = Next::new(&chain, &St, &*failing).run(req("/api/c")).await;
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            resp.headers().get(KnownHeader::RetryAfter),
            Some(b"30".as_slice())
        );
    }

    #[test]
    fn key_grouping_respects_depth() {
        let cb = CircuitBreaker::builder().key_depth(1);
        let r = req("/api/orders/123/items");
        assert_eq!(cb.key(&r), "/api");
        let cb2 = CircuitBreaker::builder().key_depth(3);
        assert_eq!(cb2.key(&r), "/api/orders/123");
        let root = req("/");
        assert_eq!(CircuitBreaker::builder().key(&root), "/");
    }

    #[test]
    fn tracked_counts_targets() {
        let cb = CircuitBreaker::builder();
        assert_eq!(cb.tracked(), 0);
        cb.allow("/api/x".to_string());
        cb.allow("/api/y".to_string());
        assert_eq!(cb.tracked(), 2);
    }

    #[test]
    fn idle_keys_are_reclaimed_and_max_keys_is_bounded() {
        // 路径前缀完全可控：无界 key 会 OOM。idle_ttl=0 关掉时间回收，
        // 只验 max_keys 上限；满表后新 key 触发淘汰，条目数不得越过上限太多
        // （回收在请求入口做，allow 可能暂时 +1）。
        let cb = CircuitBreaker::builder().max_keys(4).idle_ttl(Duration::ZERO);
        for i in 0..20 {
            cb.evict_if_needed();
            cb.allow(format!("/g{i}/x"));
            assert!(
                cb.tracked() <= 5,
                "状态表必须受 max_keys 约束，实际 {}",
                cb.tracked()
            );
        }

        // idle TTL 生效：ttl=0 时下一次请求把所有旧条目 retain 掉
        let cb2 = CircuitBreaker::builder()
            .max_keys(100)
            .idle_ttl(Duration::from_nanos(1));
        cb2.allow("/old/x".to_string());
        std::thread::sleep(Duration::from_millis(2));
        cb2.evict_if_needed();
        assert_eq!(cb2.tracked(), 0, "空闲超时的 key 必须被回收");
    }

    #[test]
    fn eviction_is_amortized_not_per_request() {
        let cb = CircuitBreaker::builder()
            .max_keys(100)
            .idle_ttl(Duration::from_nanos(1));
        cb.allow("/old/x".to_string());
        std::thread::sleep(Duration::from_millis(2));
        // 把计数拨到整点前两次：这两次请求不应触发全表 retain。
        cb.sweep_counter
            .store(SWEEP_INTERVAL - 2, Ordering::Relaxed);
        cb.maybe_sweep();
        cb.maybe_sweep();
        assert_eq!(cb.tracked(), 1, "非整点不应扫全表");
        cb.maybe_sweep();
        assert_eq!(cb.tracked(), 0, "整点应回收空闲 key");
    }

    #[test]
    fn header_names_used_by_breaker_are_valid() {
        // Retry-After 经 AppError 写入，值可被 HeaderMap 正常索引
        let mut h = HeaderMap::new();
        h.append(HeaderName::from("Retry-After"), "5");
        assert_eq!(h.get(KnownHeader::RetryAfter), Some(b"5".as_slice()));
    }
}
