//! stream 级限连 / 限速：对齐 nginx `limit_conn` / `limit_req` 的计数口径。
//!
//! - **限连**：同一键（默认 `$binary_remote_addr`）的**在途会话数**，超过即拒；
//!   名额在会话对象 Drop 时归还（连接取消也不会泄漏）。
//! - **限速**：照抄 nginx `limit_req` 的漏桶记账（`excess += 1000`、按毫秒消解、
//!   `excess > burst * 1000` 即拒）。stream 版 nginx **不做延迟排队**，这里同样
//!   立即拒绝，避免把 TCP 会话挂在半空。
//!
//! 两者都是进程内计数，不跨 worker/进程共享 —— 与 http 侧 `limit_conn` 的边界一致。

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use xorevia_core::util::sharded::ShardedMap;

/// `StreamLimitReq` 的默认活跃键上限（`max_keys`）：高基数 IP 洪水不该把
/// 桶表撑到 OOM。需要更多请显式 `.max_keys(n)`。
const REQ_MAX_KEYS: usize = 65536;
/// 摊还扫描间隔：每 `REQ_SWEEP_INTERVAL` 次 `check` 全表回收一次空闲桶。
/// `sweep()` 虽然存在，但生产路径没有任何定时任务调用它——没有这个兜底，
/// 空闲桶只能靠满表淘汰（13 C-186）。
const REQ_SWEEP_INTERVAL: u64 = 4096;

/// 每个键允许的并发会话数。
#[derive(Debug)]
pub struct StreamLimitConn {
    limit: usize,
    counts: Arc<ShardedMap<String, usize>>,
}

impl StreamLimitConn {
    /// `limit_conn <key> N;`
    pub fn new(limit: usize) -> StreamLimitConn {
        StreamLimitConn {
            limit,
            counts: Arc::new(ShardedMap::new()),
        }
    }

    /// 每个客户端 IP 的并发会话上限（`limit_conn addr N` 的等价构造器）。
    pub fn per_ip(limit: usize) -> StreamLimitConn {
        StreamLimitConn::new(limit)
    }

    /// 尝试占用名额；`None` = 已达上限，调用方应拒绝该会话。
    pub fn acquire(&self, key: impl Into<String>) -> Option<ConnPermit> {
        let key = key.into();
        let limit = self.limit;
        let admitted = self.counts.get_or_insert_with(
            key.clone(),
            || 0,
            |v| {
                if *v >= limit {
                    false
                } else {
                    *v += 1;
                    true
                }
            },
        );
        if !admitted && limit == 0 {
            // limit=0 时每个新键会留下一个 0；不清理会让键表随流量无界增长
            self.counts.update_entry(&key, |v| ((), *v == 0));
        }
        admitted.then_some(ConnPermit {
            counts: self.counts.clone(),
            key,
        })
    }

    /// 当前仍在计数的键数量（观测用）。
    pub fn active_keys(&self) -> usize {
        self.counts.len()
    }

    pub fn limit(&self) -> usize {
        self.limit
    }
}

/// 一个已占用的并发名额；Drop 时归还。
pub struct ConnPermit {
    counts: Arc<ShardedMap<String, usize>>,
    key: String,
}

impl Drop for ConnPermit {
    fn drop(&mut self) {
        self.counts.update_entry(&self.key, |v| {
            *v = v.saturating_sub(1);
            ((), *v == 0)
        });
    }
}

#[derive(Clone, Debug)]
struct ReqBucket {
    /// nginx 的 `excess`：以 1/1000 个请求为单位
    excess: f64,
    updated: Instant,
}

/// stream 限速（nginx `limit_req` 漏桶）。
#[derive(Debug)]
pub struct StreamLimitReq {
    /// 每秒允许的请求数
    rate: f64,
    /// 允许瞬间超出的请求个数（nginx `burst`）
    burst: f64,
    buckets: ShardedMap<String, ReqBucket>,
    idle_ttl: Duration,
    /// 活跃键上限（0 = 无界）：满表时按分片内近似 LRU 淘汰（13 C-186）。
    max_keys: usize,
    /// 摊还扫描计数：每 `REQ_SWEEP_INTERVAL` 次 check 触发一次全表空闲回收。
    sweep_counter: AtomicU64,
}

impl StreamLimitReq {
    /// `limit_req_zone rate=<rate>r/s;` + `limit_req burst=<burst>;`
    pub fn new(rate_per_sec: f64, burst: u32) -> StreamLimitReq {
        StreamLimitReq {
            rate: rate_per_sec.max(0.001),
            burst: burst as f64,
            buckets: ShardedMap::new(),
            idle_ttl: Duration::from_secs(600),
            max_keys: REQ_MAX_KEYS,
            sweep_counter: AtomicU64::new(0),
        }
    }

    /// 活跃键上限（0 = 无界）：满表时从新键所属分片开始做分片内淘汰。
    pub fn max_keys(mut self, n: usize) -> StreamLimitReq {
        self.max_keys = n;
        self
    }

    /// 判定一次新会话是否放行。
    pub fn check(&self, key: impl Into<String>) -> bool {
        let key = key.into();
        let rate = self.rate;
        let burst_limit = self.burst * 1000.0;
        let existed = self.buckets.get(&key).is_some();
        // 满表淘汰（13 C-186）：与 xorevia-ratelimit 同款的分片内近似 LRU，
        // 从新键所属分片开始轮转，每轮只锁一个分片。不加全局守卫锁：
        // 并发下最坏多淘汰一个旧桶，对漏桶语义无害。
        if !existed && self.max_keys > 0 && self.buckets.len() >= self.max_keys {
            let shards = self.buckets.shard_count();
            let mut shard = self.buckets.shard_of(&key);
            let mut idle = 0;
            while self.buckets.len() >= self.max_keys && idle < shards {
                match self.buckets.evict_min_from_shard(shard, |_, b| b.updated) {
                    Some(_) => idle = 0,
                    None => idle += 1,
                }
                shard = (shard + 1) % shards;
            }
        }
        // 与 xorevia-ratelimit 的漏桶记账逐字一致；新建节点不收费（第一个请求必过）
        let admitted = self.buckets.get_or_insert_with(
            key,
            || ReqBucket {
                excess: 0.0,
                updated: Instant::now(),
            },
            |b| {
                let now = Instant::now();
                let elapsed_ms = now.duration_since(b.updated).as_secs_f64() * 1000.0;
                let decayed = (b.excess - rate * elapsed_ms).max(0.0);
                let excess = if existed { decayed + 1000.0 } else { decayed };
                if excess > burst_limit {
                    // 拒绝不改状态（nginx 的早返回发生在提交之前）
                    return false;
                }
                b.excess = excess;
                b.updated = now;
                true
            },
        );
        // 摊还扫描（13 C-186）：sweep() 虽存在但生产路径从不调用——
        // 这里按 check 计数兜底触发，空闲桶不会一直占着表。
        if self
            .sweep_counter
            .fetch_add(1, Ordering::Relaxed)
            .is_multiple_of(REQ_SWEEP_INTERVAL)
        {
            self.sweep();
        }
        admitted
    }

    /// 回收空闲桶（调用方可在定时任务里触发）。
    pub fn sweep(&self) {
        let ttl = self.idle_ttl;
        self.buckets.retain(|_, b| b.updated.elapsed() < ttl);
    }

    pub fn active_keys(&self) -> usize {
        self.buckets.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limit_conn_allows_up_to_limit_and_returns_on_drop() {
        let lc = StreamLimitConn::per_ip(2);
        let a = lc.acquire("203.0.113.7").expect("第一个名额");
        let b = lc.acquire("203.0.113.7").expect("第二个名额");
        assert!(lc.acquire("203.0.113.7").is_none(), "第三个必须被拒");
        assert_eq!(lc.active_keys(), 1);
        drop(a);
        assert!(lc.acquire("203.0.113.7").is_some(), "归还后应可再占");
        drop(b);
    }

    #[test]
    fn limit_conn_is_per_key() {
        let lc = StreamLimitConn::new(1);
        let _a = lc.acquire("10.0.0.1").expect("A");
        assert!(lc.acquire("10.0.0.2").is_some(), "不同键互不影响");
        assert!(lc.acquire("10.0.0.1").is_none());
    }

    #[test]
    fn zero_limit_leaves_no_lingering_keys() {
        let lc = StreamLimitConn::new(0);
        assert!(lc.acquire("1.2.3.4").is_none());
        assert_eq!(lc.active_keys(), 0, "被拒的空计数不得泄漏");
    }

    #[test]
    fn limit_req_matches_nginx_leaky_accounting() {
        // rate 极高 → 连续请求几乎不衰减：新节点不收费，第二个 excess=1000，
        // burst=1 时 `excess > 1000` 为假 → 放行；第三个 2000 > 1000 → 拒绝
        let lr = StreamLimitReq::new(1000.0, 1);
        assert!(lr.check("k"), "新节点第一个请求放行");
        assert!(lr.check("k"), "excess=1000，严格大于才拒");
        assert!(!lr.check("k"), "excess=2000 > burst*1000 → 拒绝");
    }

    #[test]
    fn limit_req_decays_with_time() {
        let lr = StreamLimitReq::new(1000.0, 1);
        for _ in 0..2 {
            assert!(lr.check("k"));
        }
        assert!(!lr.check("k"));
        std::thread::sleep(Duration::from_millis(10));
        assert!(lr.check("k"), "时间流逝后额度应恢复");
    }

    #[test]
    fn limit_req_keys_are_independent() {
        let lr = StreamLimitReq::new(0.1, 0);
        assert!(lr.check("a"));
        assert!(!lr.check("a"));
        assert!(lr.check("b"), "不同键有独立桶");
    }

    #[test]
    fn limit_req_max_keys_bounds_the_table() {
        // 满表淘汰（13 C-186）：第 3 个新键触发分片内淘汰，表不得越过上限
        let lr = StreamLimitReq::new(1000.0, 1).max_keys(2);
        assert!(lr.check("a"));
        assert!(lr.check("b"));
        assert!(lr.check("c"));
        assert!(
            lr.active_keys() <= 2,
            "桶表必须受 max_keys 约束，实际 {}",
            lr.active_keys()
        );
    }

    #[test]
    fn limit_req_amortized_sweep_prunes_idle_buckets() {
        // 摊还扫描（13 C-186）：生产路径从不调 sweep() 时，check 计数兜底触发
        let lr = StreamLimitReq::new(1000.0, 1);
        assert!(lr.check("hot"));
        lr.buckets.insert(
            "old".to_string(),
            ReqBucket {
                excess: 1.0,
                updated: Instant::now() - lr.idle_ttl - Duration::from_secs(1),
            },
        );
        assert_eq!(lr.active_keys(), 2);
        // 计数从 0 起：第一次 check 立即触发一次（表空无效果），
        // 之后每 REQ_SWEEP_INTERVAL 次触发一次——走满整个间隔才会轮到下一次
        for i in 0..=REQ_SWEEP_INTERVAL {
            assert!(lr.check(&format!("k{i}")), "高频键应当放行");
        }
        assert!(
            lr.buckets.get(&"old".to_string()).is_none(),
            "摊还扫描必须回收空闲桶"
        );
    }

    #[test]
    fn idle_buckets_are_pruned() {
        let lr = StreamLimitReq::new(1.0, 1);
        assert!(lr.check("k"));
        lr.sweep();
        assert_eq!(lr.active_keys(), 1);
        // 注入一个过期桶，sweep 后必须被回收
        lr.buckets.insert(
            "old".to_string(),
            ReqBucket {
                excess: 1.0,
                updated: Instant::now() - lr.idle_ttl - Duration::from_secs(1),
            },
        );
        lr.sweep();
        assert_eq!(lr.active_keys(), 1);
    }
}
