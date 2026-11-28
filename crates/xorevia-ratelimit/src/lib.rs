//! 令牌桶限流：分片表承载每键独立桶，突发容量 + 恒定补充速率。
//!
//! 键策略默认客户端 IP（`trust_proxy` 关闭时即 TCP 对端，杜绝头伪造绕过限流），
//! 也可用 `per_key_fn` 自定义（用户 ID、租户、路径组等）。

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use xorevia_core::context::BoxFuture;
use xorevia_core::error::AppError;
use xorevia_core::http::headers::KnownHeader;
use xorevia_core::http::{IntoResponse, Request, Response, StatusCode};
use xorevia_core::util::sharded::ShardedMap;
use xorevia_middleware::{Middleware, Next};
use xorevia_telemetry::metrics;

/// 默认活跃键上限（见 `RateLimit::max_keys`）。
///
/// 键基数由客户端决定时，"不限"就是一个内存耗尽面；默认有界、显式调大才放开。
pub const DEFAULT_MAX_KEYS: usize = 65_536;

/// 单个限流桶。
///
/// **两种算法**（nginx 两种都有，语义不同）：
///
/// - `TokenBucket`（默认）：容量 `burst` 个令牌，按 `rate` 匀速补充。
///   突发能力 = `burst`，与 nginx `limit_req burst=N` 的"允许 N 个突发"直觉一致。
/// - `LeakyBucket`（nginx 的精确算法）：记 `excess`（"超出速率的毫秒数"），
///   每经过 `ms` 毫秒减去 `rate * ms / 1000`；本次请求让 `excess += 1000`。
///   `excess > burst` 即拒绝；`excess > delay` 时按 `excess - delay` 延迟放行。
///   nginx 的 `limit_req` **就是**这个算法——它的 `burst` 不是"令牌个数"，
///   而是"允许超出速率多少毫秒"。
#[derive(Clone, Debug)]
struct Bucket {
    /// 当前令牌数（`TokenBucket` 模式）
    tokens: f64,
    /// 延迟队列占用（`TokenBucket` + `nodelay(false)` 模式）
    queued: f64,
    /// 漏桶的"超出毫秒数"（`LeakyBucket` 模式）
    excess: f64,
    /// 上次记账时间（nginx 语义：拒绝时不推进，避免多拒回补额度）
    updated: Instant,
    /// 上次被访问时间（含被拒绝的请求）：用于满表淘汰与 TTL sweep。
    /// 与 updated 分开，否则被限流的桶因拒绝不刷 updated 而被当"最旧"
    /// 淘汰/回收，重建后 excess=0 直接放行——限流可被高基数 key 轮换绕过。
    last_seen: Instant,
}

/// 限流算法（对应 nginx `limit_req` 的两种实现路径）。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum LimitAlgorithm {
    /// 令牌桶（默认）：`burst` 是令牌个数，突发能力 = `burst`。
    #[default]
    TokenBucket,
    /// 漏桶（nginx `limit_req` 的精确算法）：`burst` 是"允许超出速率的毫秒数"。
    LeakyBucket,
}

/// 限流结果。
struct Verdict {
    allowed: bool,
    remaining: u64,
    /// 距离下一个令牌的秒数（拒绝时用于 `Retry-After`）
    retry_after_secs: u64,
    /// 放行前需要等待的时间（nginx 非 nodelay 模式）
    delay: Duration,
}

/// 限流中间件。
pub struct RateLimit {
    capacity: f64,
    refill_per_sec: f64,
    buckets: ShardedMap<String, Bucket>,
    key_of: Arc<dyn Fn(&Request) -> String + Send + Sync>,
    /// 空闲多久后回收桶
    idle_ttl: Duration,
    /// 每多少次请求做一次桶回收扫描
    sweep_interval: u64,
    sweep_counter: std::sync::atomic::AtomicU64,
    /// 活跃键上限；0 = 不限制（仅显式设置时）。仅约束本进程，不跨 worker/进程共享。
    max_keys: usize,
    capacity_lock: Mutex<()>,
    /// `true` = 突发请求立即放行（当前默认，兼容旧行为）；`false` = nginx 漏桶式延迟排队。
    nodelay: bool,
    reject_status: StatusCode,
    /// 限流算法（`TokenBucket` 默认 / `LeakyBucket` = nginx 精确算法）。
    algorithm: LimitAlgorithm,
    /// 漏桶模式下允许延迟放行的**请求个数**（nginx `limit_req delay=N`）。
    ///
    /// nginx 的 `delay=N` 表示"超出速率不足 N 个请求的量"时**延迟**放行，
    /// 超过的直接拒绝。缺省 0 = 一律拒绝（不做延迟放行）。
    ///
    /// 注意单位：nginx 的 `burst` 与 `delay` 都是"请求个数"，不是毫秒——
    /// 内部记账用 1/1000 请求为单位，比较前要 ×1000。
    delay_requests: u32,
}

impl RateLimit {
    /// 每 IP：容量 `burst`，每秒补充 `refill_per_sec` 个令牌。
    pub fn per_ip<S: Clone + Send + Sync + 'static>(
        burst: u32,
        refill_per_sec: u32,
    ) -> Arc<dyn Middleware<S>> {
        Arc::new(RateLimit::new(
            burst as f64,
            refill_per_sec as f64,
            |req: &Request| {
                req.client_ip()
                    .map(|i| i.to_string())
                    .unwrap_or_else(|| "unknown".to_string())
            },
        ))
    }

    /// 按自定义键限流。
    pub fn per_key<S: Clone + Send + Sync + 'static>(
        burst: u32,
        refill_per_sec: u32,
        key_of: impl Fn(&Request) -> String + Send + Sync + 'static,
    ) -> Arc<dyn Middleware<S>> {
        Arc::new(RateLimit::new(burst as f64, refill_per_sec as f64, key_of))
    }

    /// 按路径分组限流（相同前缀共享一个桶）。
    pub fn per_path_prefix<S: Clone + Send + Sync + 'static>(
        burst: u32,
        refill_per_sec: u32,
        depth: usize,
    ) -> Arc<dyn Middleware<S>> {
        Arc::new(RateLimit::new(
            burst as f64,
            refill_per_sec as f64,
            move |req| {
                let decoded = req.uri().decoded_path();
                let segs: Vec<&str> = decoded
                    .split('/')
                    .filter(|s| !s.is_empty())
                    .take(depth)
                    .collect();
                format!("/{}", segs.join("/"))
            },
        ))
    }

    pub fn new(
        capacity: f64,
        refill_per_sec: f64,
        key_of: impl Fn(&Request) -> String + Send + Sync + 'static,
    ) -> RateLimit {
        RateLimit {
            capacity: capacity.max(1.0),
            refill_per_sec: refill_per_sec.max(0.01),
            buckets: ShardedMap::new(),
            key_of: Arc::new(key_of),
            idle_ttl: Duration::from_secs(600),
            sweep_interval: 4096,
            sweep_counter: std::sync::atomic::AtomicU64::new(0),
            // 默认给一个保守上限：`per_key` / `per_path_prefix` 的键基数由客户端
            // 决定（租户 ID / 请求头 / URI 段），默认"不限"意味着几万个不同键就能
            // 把桶表撑到 OOM。65536 对常见部署足够，需要更多请显式 `max_keys(n)`。
            max_keys: DEFAULT_MAX_KEYS,
            capacity_lock: Mutex::new(()),
            nodelay: true,
            reject_status: StatusCode::TOO_MANY_REQUESTS,
            algorithm: LimitAlgorithm::TokenBucket,
            delay_requests: 0,
        }
    }

    /// 用 nginx `limit_req` 的**漏桶**算法（默认是令牌桶）。
    ///
    /// 差别在 `burst` 的含义：令牌桶里它是"令牌个数"，漏桶里它是
    /// **允许超出速率的毫秒数**。nginx 的 `limit_req` 用的是后者。
    pub fn leaky_bucket(mut self) -> RateLimit {
        self.algorithm = LimitAlgorithm::LeakyBucket;
        self
    }

    /// 漏桶模式下允许延迟放行的毫秒数（nginx `limit_req delay=N`）。
    ///
    /// `excess <= delay` 的请求**延迟** `(excess - delay)` 对应的时长再放行；
    /// 超过 `delay` 的直接拒绝。
    pub fn delay_requests(mut self, requests: u32) -> RateLimit {
        self.delay_requests = requests;
        self
    }

    /// 空闲桶回收时间。
    pub fn with_idle_ttl(mut self, ttl: Duration) -> RateLimit {
        self.idle_ttl = ttl;
        self
    }

    /// 活跃键上限（近似 nginx `limit_req_zone` 的容量）。
    ///
    /// 默认 [`DEFAULT_MAX_KEYS`]（65536）；显式传 0 才表示不限制（自担内存风险）。
    /// 达到上限后按 `updated` 最旧优先淘汰。与 nginx 的跨 worker 共享 zone 不同，
    /// 该上限只作用于当前进程。
    pub fn max_keys(mut self, max: usize) -> RateLimit {
        self.max_keys = max;
        self
    }

    /// `nodelay(false)` 使用 nginx 的延迟队列语义；默认 `true` 保持突发立即放行。
    pub fn nodelay(mut self, enabled: bool) -> RateLimit {
        self.nodelay = enabled;
        self
    }

    /// 拒绝时的状态码；默认 429，nginx `limit_req_status` 常配 503。
    pub fn with_status(mut self, status: StatusCode) -> RateLimit {
        self.reject_status = status;
        self
    }

    pub fn layer<S: Clone + Send + Sync + 'static>(self) -> Arc<dyn Middleware<S>> {
        Arc::new(self)
    }

    /// 当前活跃桶数（观测用）。
    pub fn active_buckets(&self) -> usize {
        self.buckets.len()
    }

    /// 取令牌；不足则返回 `false`。
    fn take(&self, key: String) -> Verdict {
        let capacity = self.capacity;
        let rate = self.refill_per_sec;
        let capacity_guard = if self.max_keys > 0 && self.buckets.get(&key).is_none() {
            Some(self.capacity_lock.lock().unwrap_or_else(|e| e.into_inner()))
        } else {
            None
        };
        if capacity_guard.is_some()
            && self.buckets.get(&key).is_none()
            && self.buckets.len() >= self.max_keys
        {
            // 满表淘汰（13 C-181）：**分片内近似 LRU**。旧实现在全局锁内
            // `snapshot()` 克隆整表（65536 条 ≈ 8 MB）再线性找最旧，且每个新键
            // 都要付一次——高基数 key 洪水下等于每请求一次 8 MB 分配。
            // 现在从新键所属分片开始轮转，每轮只锁一个分片（≈ 全表 1/32），
            // 淘汰该分片内 last_seen 最旧者；分片空则转到下一个。
            // 被拒绝的桶同样刷 last_seen（见下方 f 闭包），所以"分片内最旧"
            // 不会系统性落在活跃受限桶上（回归测试
            // rejected_bucket_is_not_evicted_as_the_oldest 继续钉住该性质）。
            let shards = self.buckets.shard_count();
            let mut shard = self.buckets.shard_of(&key);
            let mut idle = 0;
            while self.buckets.len() >= self.max_keys && idle < shards {
                match self.buckets.evict_min_from_shard(shard, |_, b| b.last_seen) {
                    Some(_) => idle = 0,
                    None => idle += 1,
                }
                shard = (shard + 1) % shards;
            }
        }
        // nginx 的新建节点**不收费**：`excess` 保持 0（第一个请求总是放行）。
        //
        // ⚠️ 不能用"插入闭包是否被调用"来判定新建：`ShardedMap::get_or_insert_with`
        // 内部是 `entry().or_insert_with(ins)`，**`ins` 每次都会被调用**（值可能被丢弃），
        // 用它当"新建"标记会让每个请求都以为是新节点 —— 于是 excess 永远不累积，
        // 限流形同虚设。这里改用"条目此前是否存在"来判定。
        let existed = self.buckets.get(&key).is_some();
        let verdict = self.buckets.get_or_insert_with(
            key,
            || Bucket {
                tokens: capacity,
                queued: 0.0,
                excess: 0.0,
                updated: Instant::now(),
                last_seen: Instant::now(),
            },
            |b| {
                let now = Instant::now();
                // 每次访问都刷新（含被拒绝的请求）：拒绝不改 updated 是 nginx
                // 语义，但 last_seen 只用于淘汰，必须反映真实活跃度。
                b.last_seen = now;
                let elapsed = now.duration_since(b.updated).as_secs_f64().max(0.0);
                if self.algorithm == LimitAlgorithm::LeakyBucket {
                    // nginx 的漏桶记账（`ngx_http_limit_req_lookup`）：
                    //   excess -= rate * ms / 1000      （时间流逝消解）
                    //   excess += 1000                   （本次请求占 1 个请求）
                    //   excess > burst*1000 → 拒绝
                    //   excess > delay*1000 → 延迟 (excess-delay)/rate 毫秒后放行
                    //
                    // **单位**：nginx 的 `excess`、`burst`、`delay` 都以 1/1000 请求计
                    // （源码里 `limit->burst = burst * 1000`）。弄错这个单位会让
                    // `burst=5` 变成"允许 5 毫秒"，突发能力差 1000 倍。
                    //
                    // **新节点不收费**：nginx 里新建节点的 `excess` 是 0，
                    // 第一个请求永远放行——这与"桶里本来就有 0 的额度"是两回事。
                    let elapsed_ms = elapsed * 1000.0;
                    let decayed = (b.excess - rate * elapsed_ms).max(0.0);
                    let excess = if existed { decayed + 1000.0 } else { decayed };

                    let burst_limit = capacity * 1000.0;
                    if excess > burst_limit {
                        // 拒绝时**不改状态**（nginx 的 `NGX_BUSY` 早返回发生在
                        // `lr->excess = excess` 之前）：被拒的请求不推进时间基准，
                        // 否则"多拒几次"会让额度凭空回补。
                        let wait_ms = (excess - burst_limit) / rate;
                        return Verdict {
                            allowed: false,
                            remaining: 0,
                            retry_after_secs: (wait_ms / 1000.0).ceil().max(1.0) as u64,
                            delay: Duration::ZERO,
                        };
                    }
                    // 接受：提交记账并推进时间基准
                    b.excess = excess;
                    b.updated = now;
                    // nginx 的两档行为：
                    //   `nodelay` → excess ≤ burst 时**立即**放行，超过 burst 才拒绝；
                    //   默认（无 `nodelay`）→ excess ≤ burst 时**延迟**放行
                    //     （延迟时长 = (excess - delay) / rate），把突发摊平到速率上。
                    // Xorevia 的 `nodelay` 布尔与 nginx 的 `nodelay` 关键字同义：
                    // **默认 true = 立即放行**，要 nginx 的默认（延迟）需 `nodelay(false)`。
                    let delay_limit = self.delay_requests as f64 * 1000.0;
                    if !self.nodelay && excess > delay_limit {
                        // nginx: `delay = (excess - delay) * 1000 / rate`（毫秒）
                        let delay_ms = (excess - delay_limit) / rate;
                        return Verdict {
                            allowed: true,
                            remaining: 0,
                            retry_after_secs: (delay_ms / 1000.0).ceil().max(1.0) as u64,
                            delay: Duration::from_secs_f64(delay_ms / 1000.0),
                        };
                    }
                    return Verdict {
                        allowed: true,
                        remaining: 0,
                        retry_after_secs: 0,
                        delay: Duration::ZERO,
                    };
                }
                b.updated = now;
                if self.nodelay {
                    b.tokens = (b.tokens + elapsed * rate).min(capacity);
                    if b.tokens >= 1.0 {
                        b.tokens -= 1.0;
                        Verdict {
                            allowed: true,
                            remaining: b.tokens.floor() as u64,
                            retry_after_secs: 0,
                            delay: Duration::ZERO,
                        }
                    } else {
                        let need = 1.0 - b.tokens;
                        let secs = (need / rate).ceil().max(1.0) as u64;
                        Verdict {
                            allowed: false,
                            remaining: 0,
                            retry_after_secs: secs,
                            delay: Duration::ZERO,
                        }
                    }
                } else {
                    b.queued = (b.queued - elapsed * rate).max(0.0);
                    if b.queued > capacity {
                        let need = b.queued - capacity;
                        let secs = (need / rate).ceil().max(1.0) as u64;
                        Verdict {
                            allowed: false,
                            remaining: 0,
                            retry_after_secs: secs,
                            delay: Duration::ZERO,
                        }
                    } else {
                        let delay = if b.queued > 0.0 {
                            Duration::from_secs_f64(b.queued / rate)
                        } else {
                            Duration::ZERO
                        };
                        b.queued += 1.0;
                        Verdict {
                            allowed: true,
                            remaining: (capacity - b.queued).max(0.0).floor() as u64,
                            retry_after_secs: delay.as_secs_f64().ceil() as u64,
                            delay,
                        }
                    }
                }
            },
        );
        drop(capacity_guard);
        verdict
    }

    fn maybe_sweep(&self) {
        if self
            .sweep_counter
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            .is_multiple_of(self.sweep_interval)
        {
            self.sweep();
        }
    }

    /// 回收空闲桶（供定时任务或 `maybe_sweep` 调用）。
    pub fn sweep(&self) {
        let ttl = self.idle_ttl;
        self.buckets.retain(|_, b| b.last_seen.elapsed() < ttl);
    }
}

impl<S> Middleware<S> for RateLimit
where
    S: Clone + Send + Sync + 'static,
{
    fn handle<'a>(&'a self, req: Request, next: Next<'a, S>) -> BoxFuture<'a, Response> {
        std::boxed::Box::pin(async move {
            self.maybe_sweep();
            let key = (self.key_of)(&req);
            let verdict = self.take(key);
            if !verdict.allowed {
                metrics::note_rate_limited();
                let mut resp = if self.reject_status == StatusCode::TOO_MANY_REQUESTS {
                    AppError::TooManyRequests {
                        retry_after_secs: verdict.retry_after_secs,
                    }
                    .into_response()
                } else {
                    let mut resp = Response::builder().status(self.reject_status).finish();
                    resp.headers_mut().insert(
                        KnownHeader::RetryAfter,
                        verdict.retry_after_secs.max(1).to_string(),
                    );
                    resp
                };
                let h = resp.headers_mut();
                h.insert(
                    KnownHeader::XRateLimitLimit,
                    self.capacity.floor().to_string(),
                );
                h.insert(KnownHeader::XRateLimitRemaining, "0");
                return resp;
            }
            if !verdict.delay.is_zero() {
                tokio::time::sleep(verdict.delay).await;
            }
            let mut resp = next.run(req).await;
            let h = resp.headers_mut();
            h.insert(
                KnownHeader::XRateLimitLimit,
                self.capacity.floor().to_string(),
            );
            h.insert(
                KnownHeader::XRateLimitRemaining,
                verdict.remaining.to_string(),
            );
            h.insert(
                KnownHeader::XRateLimitReset,
                verdict.retry_after_secs.to_string(),
            );
            resp
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use xorevia_core::context::PeerInfo;
    use xorevia_core::http::{Body, HeaderMap, StatusCode};
    use xorevia_middleware::Endpoint;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};

    #[derive(Clone)]
    struct St;

    struct Ep;
    impl Endpoint<St> for Ep {
        fn call<'a>(&'a self, _req: Request, _state: &'a St) -> BoxFuture<'a, Response> {
            std::boxed::Box::pin(async { Response::ok() })
        }
    }

    fn req_from(ip: Ipv4Addr) -> Request {
        let addr: SocketAddr = SocketAddrV4::new(ip, 1234).into();
        let mut r = Request::build(Method::Get, "/x", HeaderMap::new(), Body::Empty).unwrap();
        r.set_remote_addr(addr);
        r.extensions_mut().insert(PeerInfo {
            addr,
            trust_proxy: false,
        });
        r
    }

    use xorevia_core::http::Method;

    fn headers_of(resp: &Response) -> Vec<(String, String)> {
        resp.headers()
            .iter()
            .map(|(n, v)| {
                (
                    n.as_str().to_lowercase(),
                    String::from_utf8_lossy(v).into_owned(),
                )
            })
            .collect()
    }

    #[tokio::test]
    async fn burst_then_reject() {
        let layer: Arc<dyn Middleware<St>> = RateLimit::per_key::<St>(3, 1, |_| "same".to_string());
        for i in 0..3 {
            let resp = Next::new(std::slice::from_ref(&layer), &St, &Ep)
                .run(req_from(Ipv4Addr::LOCALHOST))
                .await;
            assert_eq!(resp.status(), StatusCode::OK, "第 {} 次应放行", i + 1);
            let hs = headers_of(&resp);
            assert!(hs.iter().any(|(k, _)| k == "x-ratelimit-limit"));
        }
        let resp = Next::new(&[layer], &St, &Ep)
            .run(req_from(Ipv4Addr::LOCALHOST))
            .await;
        assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(headers_of(&resp).iter().any(|(k, _)| k == "retry-after"));
    }

    /// nginx 漏桶算法：`burst` 是**允许超出速率的请求个数**，不是令牌个数。
    ///
    /// nginx 的 `excess` 记账（`ngx_http_limit_req_lookup`）：
    /// `excess -= rate * ms`（时间消解）→ `excess += 1000`（本次请求占 1 个请求）
    /// → `excess > burst * 1000` 即拒绝。
    ///
    /// `nodelay`（默认）时超额之前的请求**立即**放行，便于观察记账本身。
    #[tokio::test]
    async fn leaky_bucket_rejects_when_excess_exceeds_burst() {
        // rate = 1000/s（消解极快，连续请求几乎不衰减），burst = 1 个请求
        let layer: Arc<dyn Middleware<St>> = RateLimit::new(1.0, 1000.0, |_| "same".to_string())
            .leaky_bucket()
            .layer();
        // 新节点不收费 → 第一个请求 excess=0
        let first = Next::new(std::slice::from_ref(&layer), &St, &Ep)
            .run(req_from(Ipv4Addr::LOCALHOST))
            .await;
        assert_eq!(first.status(), StatusCode::OK, "新节点第一个请求放行");

        // 第二个：excess = 0 + 1000，`excess > burst*1000` 为假（nginx 用严格大于）→ 放行
        let second = Next::new(std::slice::from_ref(&layer), &St, &Ep)
            .run(req_from(Ipv4Addr::LOCALHOST))
            .await;
        assert_eq!(
            second.status(),
            StatusCode::OK,
            "excess=1000 不大于 burst=1000 → 放行"
        );

        // 第三个：excess = 1000 + 1000 = 2000 > 1000 → 拒绝
        let third = Next::new(&[layer], &St, &Ep)
            .run(req_from(Ipv4Addr::LOCALHOST))
            .await;
        assert_eq!(
            third.status(),
            StatusCode::TOO_MANY_REQUESTS,
            "excess=2000 > burst=1000 → 拒绝"
        );
    }

    /// nginx 默认（无 `nodelay`）把突发**延迟**摊平：excess ≤ delay 时立即放行。
    #[tokio::test]
    async fn leaky_bucket_delay_mode_passes_through_when_excess_is_below_delay() {
        // rate = 1 req/s，burst = 5 个请求，delay = 2 个请求，nodelay=false
        let layer: Arc<dyn Middleware<St>> = RateLimit::new(5.0, 1.0, |_| "same".to_string())
            .leaky_bucket()
            .nodelay(false)
            .delay_requests(2)
            .layer();
        // 第一个请求 excess=0（新节点不收费）≤ delay*1000 → 立即放行
        let resp = Next::new(std::slice::from_ref(&layer), &St, &Ep)
            .run(req_from(Ipv4Addr::LOCALHOST))
            .await;
        assert_eq!(resp.status(), StatusCode::OK, "excess ≤ delay 时应放行");
    }

    /// 漏桶：时间流逝会消解 `excess`，所以隔一会儿又能过。
    #[tokio::test]
    async fn leaky_bucket_excess_decays_over_time() {
        let rl = Arc::new(RateLimit::new(1.0, 1000.0, |_| "same".to_string()).leaky_bucket());
        let layer: Arc<dyn Middleware<St>> = rl.clone();
        // 前两个请求放行（excess 0 → 1000）
        for _ in 0..2 {
            let resp = Next::new(std::slice::from_ref(&layer), &St, &Ep)
                .run(req_from(Ipv4Addr::LOCALHOST))
                .await;
            assert_eq!(resp.status(), StatusCode::OK);
        }
        // 第三个：excess = 2000 > 1000 → 拒绝
        let resp = Next::new(std::slice::from_ref(&layer), &St, &Ep)
            .run(req_from(Ipv4Addr::LOCALHOST))
            .await;
        assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
        // 等 excess 消解（rate=1000/s → 每毫秒消解 1000 单位）
        tokio::time::sleep(Duration::from_millis(50)).await;
        let resp = Next::new(&[layer], &St, &Ep)
            .run(req_from(Ipv4Addr::LOCALHOST))
            .await;
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "时间流逝后 excess 消解，应重新放行"
        );
    }

    #[tokio::test]
    async fn different_ips_have_independent_buckets() {
        let key_by_ip = |req: &Request| {
            req.peer_ip()
                .map(|i| i.to_string())
                .unwrap_or_else(|| "unknown".to_string())
        };
        let rl = Arc::new(RateLimit::new(1.0, 1.0, key_by_ip));
        let layer: Arc<dyn Middleware<St>> = rl.clone();
        let a = Next::new(std::slice::from_ref(&layer), &St, &Ep)
            .run(req_from(Ipv4Addr::new(10, 0, 0, 1)))
            .await;
        let b = Next::new(&[layer], &St, &Ep)
            .run(req_from(Ipv4Addr::new(10, 0, 0, 2)))
            .await;
        assert_eq!(a.status(), StatusCode::OK);
        assert_eq!(b.status(), StatusCode::OK, "不同 IP 应有独立桶");
        assert_eq!(rl.active_buckets(), 2);
    }

    #[tokio::test]
    async fn refill_restores_capacity() {
        let layer: Arc<dyn Middleware<St>> = RateLimit::per_key::<St>(1, 1000, |_| "k".to_string());
        let first = Next::new(std::slice::from_ref(&layer), &St, &Ep)
            .run(req_from(Ipv4Addr::LOCALHOST))
            .await;
        assert_eq!(first.status(), StatusCode::OK);
        let second = Next::new(std::slice::from_ref(&layer), &St, &Ep)
            .run(req_from(Ipv4Addr::LOCALHOST))
            .await;
        assert_eq!(second.status(), StatusCode::TOO_MANY_REQUESTS);
        // 1000 tokens/s：等待 20ms 足以补充 1 个令牌
        tokio::time::sleep(Duration::from_millis(20)).await;
        let third = Next::new(&[layer], &St, &Ep)
            .run(req_from(Ipv4Addr::LOCALHOST))
            .await;
        assert_eq!(third.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn per_path_prefix_groups_routes() {
        let layer: Arc<dyn Middleware<St>> = RateLimit::per_path_prefix::<St>(1, 1, 2);
        let mut r1 =
            Request::build(Method::Get, "/api/x/1", HeaderMap::new(), Body::Empty).unwrap();
        r1.set_remote_addr(SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::new(1, 1, 1, 1),
            1,
        )));
        let mut r2 =
            Request::build(Method::Get, "/api/x/2", HeaderMap::new(), Body::Empty).unwrap();
        r2.set_remote_addr(SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::new(2, 2, 2, 2),
            1,
        )));
        let a = Next::new(std::slice::from_ref(&layer), &St, &Ep)
            .run(r1)
            .await;
        let b = Next::new(&[layer], &St, &Ep).run(r2).await;
        assert_eq!(a.status(), StatusCode::OK);
        // 同一前缀 /api 共享桶，第二个请求被拒
        assert_eq!(b.status(), StatusCode::TOO_MANY_REQUESTS);
    }

    #[test]
    fn delayed_mode_queues_requests_and_rejects_overflow() {
        let rl = RateLimit::new(2.0, 200.0, |_| "same".to_string()).nodelay(false);
        let first = rl.take("same".to_string());
        assert!(first.allowed);
        assert!(first.delay.is_zero());
        let second = rl.take("same".to_string());
        assert!(second.allowed);
        assert!(second.delay >= Duration::from_millis(4));
        let third = rl.take("same".to_string());
        assert!(third.allowed);
        let fourth = rl.take("same".to_string());
        assert!(!fourth.allowed);
        assert!(fourth.retry_after_secs >= 1);
    }

    #[test]
    fn default_key_cardinality_is_finite() {
        // 旧实现的默认值是 0（不限）：`per_key` 的键来自客户端可控值时，
        // 几万个不同键就能把桶表撑到 OOM。默认必须有界，0 只能显式设置。
        let rl = RateLimit::new(1.0, 1.0, |_| String::new());
        assert_eq!(rl.max_keys, DEFAULT_MAX_KEYS);
        // 显式 0 仍表示"不限"（自担风险），但默认值必须有界
        let unlimited = RateLimit::new(1.0, 1.0, |_| String::new()).max_keys(0);
        assert_eq!(unlimited.max_keys, 0);
    }

    /// 选 n 个哈希到同一分片的键：淘汰是**分片内**的（13 C-181），同分片
    /// 才能让"分片内最旧 = 全表最旧"，断言不依赖键的分片布局。
    fn same_shard_keys(rl: &RateLimit, n: usize) -> Vec<String> {
        use std::collections::HashMap;
        let mut by_shard: HashMap<usize, Vec<String>> = HashMap::new();
        for i in 0..10000u32 {
            let k = format!("k{i}");
            let list = by_shard.entry(rl.buckets.shard_of(&k)).or_default();
            list.push(k);
            if list.len() == n {
                return list.clone();
            }
        }
        panic!("10000 个候选键里必然存在 {n} 个同分片键");
    }

    #[test]
    fn max_keys_evicts_the_oldest_bucket() {
        let rl = RateLimit::new(1.0, 1.0, |_| String::new()).max_keys(2);
        let [a, b, c] = same_shard_keys(&rl, 3).try_into().unwrap();
        rl.take(a.clone());
        std::thread::sleep(Duration::from_millis(1));
        rl.take(b.clone());
        std::thread::sleep(Duration::from_millis(1));
        rl.take(c.clone());
        assert_eq!(rl.active_buckets(), 2);
        assert!(rl.buckets.get(&a).is_none(), "分片内 last_seen 最旧者被淘汰");
        assert!(rl.buckets.get(&b).is_some());
        assert!(rl.buckets.get(&c).is_some());
    }

    #[test]
    fn rejected_bucket_is_not_evicted_as_the_oldest() {
        // 回归（性质不变，机制改成分片内淘汰，13 C-181）：LeakyBucket 拒绝时
        // 不刷 updated（nginx 语义）。若淘汰按 updated 挑"最旧"，被持续限流的
        // key 反而最"旧"，满表时被优先淘汰 → 重建 excess=0 → 限流被高基数
        // key 轮换绕过。淘汰按 last_seen（拒绝也刷），活跃受限桶应保留。
        let rl = RateLimit::new(0.001, 1.0, |_| String::new())
            .leaky_bucket()
            .max_keys(3);
        let [victim, filler1, filler2, filler3] =
            same_shard_keys(&rl, 4).try_into().unwrap();
        // "victim" 连打多次进入被拒状态（excess 累积、updated 冻结）
        for _ in 0..50 {
            rl.take(victim.clone());
        }
        let victim_bucket = rl.buckets.get(&victim).unwrap();
        assert!(victim_bucket.excess > 0.0, "victim 应处于被限流状态");
        let frozen_updated = victim_bucket.updated;

        // 先用 filler 灌满表（max_keys=3：victim + 2 filler）。
        // filler 的 last_seen 比 victim 旧（victim 最后再访问刷新一次）。
        rl.take(filler1.clone());
        std::thread::sleep(Duration::from_millis(2));
        rl.take(filler2.clone());
        // 最后访问 victim：last_seen 必须最新，此时插入 filler3 触发淘汰
        std::thread::sleep(Duration::from_millis(2));
        rl.take(victim.clone());
        std::thread::sleep(Duration::from_millis(2));
        rl.take(filler3.clone());

        assert!(
            rl.buckets.get(&victim).is_some(),
            "活跃受限桶（last_seen 最新）不应被淘汰（否则配额重置）"
        );
        // updated 保持不变证明拒绝本身没有推进 nginx 记账时间
        assert_eq!(rl.buckets.get(&victim).unwrap().updated, frozen_updated);
    }

    #[tokio::test]
    async fn custom_rejection_status_is_honored() {
        let rl = RateLimit::new(2.0, 200.0, |_| "same".to_string())
            .with_status(StatusCode::SERVICE_UNAVAILABLE);
        let layer = rl.layer::<St>();

        let first = Next::new(std::slice::from_ref(&layer), &St, &Ep)
            .run(req_from(Ipv4Addr::LOCALHOST))
            .await;
        assert_eq!(first.status(), StatusCode::OK);

        let second = Next::new(std::slice::from_ref(&layer), &St, &Ep)
            .run(req_from(Ipv4Addr::LOCALHOST))
            .await;
        assert_eq!(second.status(), StatusCode::OK);

        let third = Next::new(std::slice::from_ref(&layer), &St, &Ep)
            .run(req_from(Ipv4Addr::LOCALHOST))
            .await;
        assert_eq!(third.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(headers_of(&third).iter().any(|(k, _)| k == "retry-after"));

        let rejected = Next::new(&[layer], &St, &Ep)
            .run(req_from(Ipv4Addr::LOCALHOST))
            .await;
        assert_eq!(rejected.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(
            headers_of(&rejected)
                .iter()
                .any(|(k, _)| k == "retry-after")
        );
    }

    #[tokio::test]
    async fn idle_buckets_are_pruned() {
        let rl = RateLimit::new(5.0, 1.0, |_| "k".to_string());
        rl.take("k".to_string());
        // 注入一个已过空闲期的桶
        rl.buckets.insert(
            "idle".to_string(),
            Bucket {
                tokens: 1.0,
                queued: 0.0,
                excess: 0.0,
                updated: Instant::now() - rl.idle_ttl - Duration::from_secs(1),
                last_seen: Instant::now() - rl.idle_ttl - Duration::from_secs(1),
            },
        );
        assert_eq!(rl.active_buckets(), 2);
        rl.sweep();
        assert_eq!(rl.active_buckets(), 1, "空闲桶应被回收，活跃桶保留");
    }

    #[tokio::test]
    async fn maybe_sweep_fires_periodically() {
        let rl = RateLimit::new(5.0, 1.0, |_| "k".to_string());
        let before = rl.sweep_counter.load(std::sync::atomic::Ordering::Relaxed);
        for _ in 0..rl.sweep_interval {
            rl.maybe_sweep();
        }
        let after = rl.sweep_counter.load(std::sync::atomic::Ordering::Relaxed);
        assert_eq!(after - before, rl.sweep_interval);
    }

    #[test]
    fn ip_key_ignores_forwarded_for_without_trust() {
        let peer: SocketAddr = SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 1), 9).into();
        let mut r = Request::build(Method::Get, "/x", HeaderMap::new(), Body::Empty).unwrap();
        r.headers_mut()
            .insert(KnownHeader::XForwardedFor, "8.8.8.8");
        r.set_remote_addr(peer);
        r.extensions_mut().insert(PeerInfo {
            addr: peer,
            trust_proxy: false,
        });
        let key = {
            let l = RateLimit::new(1.0, 1.0, |req: &Request| {
                req.client_ip().map(|i| i.to_string()).unwrap_or_default()
            });
            (l.key_of)(&r)
        };
        assert_eq!(key, "127.0.0.1", "不可信代理时必须用对端 IP");
        let IpAddr::V4(_) = Ipv4Addr::new(127, 0, 0, 1).into() else {
            panic!()
        };
    }

    #[test]
    fn forwarded_for_used_when_trusted() {
        let peer: SocketAddr = SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 1), 9).into();
        let mut r = Request::build(Method::Get, "/x", HeaderMap::new(), Body::Empty).unwrap();
        r.headers_mut()
            .insert(KnownHeader::XForwardedFor, "8.8.8.8, 10.0.0.1");
        r.set_remote_addr(peer);
        r.extensions_mut().insert(PeerInfo {
            addr: peer,
            trust_proxy: true,
        });
        let l = RateLimit::new(1.0, 1.0, |req: &Request| {
            req.client_ip().map(|i| i.to_string()).unwrap_or_default()
        });
        // 最右段才是紧邻的可信代理看到的来源：客户端自带的 8.8.8.8 是伪造，
        // 10.0.0.1 才是代理追加的真实对端（第九轮 H-3/T-1）。
        assert_eq!((l.key_of)(&r), "10.0.0.1");
    }
}
