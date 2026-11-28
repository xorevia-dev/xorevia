//! keep-alive 连接池：按上游 authority 分组，后进先出复用。
//!
//! 三条规矩都是为了让"复用"不至于变成"复用到一条已经被上游关掉的连接"：
//!
//! - **LIFO**：最近用过的连接最可能还活着，优先取它；FIFO 会优先把最陈旧的使用掉。
//! - **空闲过期**：取的时候比对时间，超过 `idle_ttl` 的直接丢弃（上游的空闲超时通常比我们短）。
//! - **有上界**：每个上游最多攒 `max_idle_per_origin` 条，超出的连接当场关闭，
//!   否则长时间低频流量会把 fd 攒成泄漏。
//!
//! 复用失败的兜底在 `forward` 里：借来的连接可能在两次请求之间被上游关闭。
//! 由于我们**无法证明**写失败的字节有没有上线，这种情况按"可能已送达"上报，
//! 于是只有幂等方法（GET/HEAD/OPTIONS）会换新连接重来；非幂等请求宁可返回 502。

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::io::Conn;

/// 连接池策略。
#[derive(Clone, Copy, Debug)]
pub struct PoolPolicy {
    /// 每个上游最多攒几条空闲连接；`0` = 不复用。
    pub max_idle_per_origin: usize,
    /// 空闲连接的最长保留时间。
    pub idle_ttl: Duration,
    /// 单条连接最多承载多少请求（nginx `keepalive_requests`）；`0` = 不限。
    ///
    /// 达到上限的连接在归还时直接关闭，不再放回池里——与 nginx 一致，
    /// 避免上游按自己的 `keepalive_requests` 关连接后我们还在复用它。
    pub max_requests: u32,
}

impl Default for PoolPolicy {
    fn default() -> PoolPolicy {
        PoolPolicy {
            max_idle_per_origin: 8,
            idle_ttl: Duration::from_secs(30),
            max_requests: 1000,
        }
    }
}

struct Idle {
    sock: Conn,
    since: Instant,
    /// 这条连接已经承载过的请求数（含刚用完的那一次）。
    requests: u32,
}

/// 上游连接池。
#[derive(Default)]
pub struct Pool {
    idle: Mutex<HashMap<String, Vec<Idle>>>,
}

/// 连接本身不可打印（`dyn` 抽象没有 `Debug`），且把 socket 元数据倒进日志也没意义，
/// 因此这里只输出"哪个上游攒了几条空闲连接"这一项可诊断信息。
impl std::fmt::Debug for Pool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_map()
            .entries(self.lock().iter().map(|(k, v)| (k, v.len())))
            .finish()
    }
}

impl Pool {
    pub fn new() -> Pool {
        Pool {
            idle: Mutex::new(HashMap::new()),
        }
    }

    /// 借一条连接：优先取最新的，跳过已过期的（并当场丢弃）。
    ///
    /// 返回连接及**它已承载的请求数**，调用方在归还时累加后交给 [`Pool::give`]。
    pub fn take(&self, authority: &str, policy: &PoolPolicy, now: Instant) -> Option<(Conn, u32)> {
        if policy.max_idle_per_origin == 0 {
            return None;
        }
        let mut guard = self.lock();
        loop {
            let entry = guard.get_mut(authority)?.pop();
            let Some(entry) = entry else {
                Self::prune(&mut guard, authority);
                return None;
            };
            if now.duration_since(entry.since) <= policy.idle_ttl {
                // 取走后桶空了也顺手收掉键，免得废弃上游长期占位
                if guard.get(authority).is_some_and(|b| b.is_empty()) {
                    guard.remove(authority);
                }
                return Some((entry.sock, entry.requests));
            }
        }
    }

    fn prune(map: &mut HashMap<String, Vec<Idle>>, authority: &str) {
        if map.get(authority).is_some_and(|b| b.is_empty()) {
            map.remove(authority);
        }
    }

    /// 归还一条连接；超出上界或达到 `keepalive_requests` 上限时当场关闭。
    pub fn give(
        &self,
        authority: &str,
        sock: Conn,
        requests: u32,
        policy: &PoolPolicy,
        now: Instant,
    ) {
        if policy.max_idle_per_origin == 0 {
            return;
        }
        if policy.max_requests > 0 && requests >= policy.max_requests {
            return;
        }
        let mut guard = self.lock();
        let bucket = guard.entry(authority.to_string()).or_default();
        while bucket.len() >= policy.max_idle_per_origin {
            bucket.remove(0);
        }
        bucket.push(Idle {
            sock,
            since: now,
            requests,
        });
    }

    /// 某上游当前空闲连接数（诊断与管理面板用）。
    pub fn idle_count(&self, authority: &str) -> usize {
        self.lock().get(authority).map_or(0, |b| b.len())
    }

    pub fn idle_total(&self) -> usize {
        self.lock().values().map(|b| b.len()).sum()
    }

    pub fn authorities(&self) -> Vec<String> {
        let mut v: Vec<String> = self.lock().keys().cloned().collect();
        v.sort();
        v
    }

    /// 丢掉所有空闲连接（排空、上游变更、测试收尾）。
    pub fn clear(&self) {
        self.lock().clear();
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, Vec<Idle>>> {
        // 中毒不该让连接池永久不可用：内部只操作 Vec，没有跨字段不变量可破坏
        self.idle.lock().unwrap_or_else(|p| p.into_inner())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::io::conn;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    /// 造一对真实 socket：池里存的东西必须与运行时一致，不能用假类型糊弄。
    /// 返回的 `Conn` 是客户端侧连接，服务端已预先写入一枚 `marker` 字节；
    /// 借出后读回它即可证明"拿到的确实是这一条"，而不只是比对了地址。
    async fn connected_pair(marker: u8) -> (Conn, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(addr).await.unwrap();
        let (mut server, _) = listener.accept().await.unwrap();
        server.write_all(&[marker]).await.unwrap();
        (conn(client), server)
    }

    /// 从借出的连接上读回那枚标记字节。
    async fn take_marker(pool: &Pool, authority: &str, p: &PoolPolicy, now: Instant) -> u8 {
        let (mut sock, _served) = pool.take(authority, p, now).expect("池里应有连接");
        let mut one = [0u8; 1];
        sock.read_exact(&mut one).await.unwrap();
        one[0]
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn reuses_last_in_first_out() {
        let p = PoolPolicy::default();
        let (a, _keep_a) = connected_pair(b'a').await;
        let (b, _keep_b) = connected_pair(b'b').await;
        let pool = Pool::new();
        let now = Instant::now();
        pool.give("h:1", a, 1, &p, now);
        pool.give("h:1", b, 1, &p, now);
        assert_eq!(pool.idle_count("h:1"), 2);
        // LIFO：后归还的先借出，且借出的连接仍能正常读取
        assert_eq!(take_marker(&pool, "h:1", &p, now).await, b'b');
        assert_eq!(take_marker(&pool, "h:1", &p, now).await, b'a');
        assert!(pool.take("h:1", &p, now).is_none());
        assert!(pool.authorities().is_empty(), "借空后键必须收掉");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn idle_expires_and_bucket_is_pruned() {
        let p = PoolPolicy {
            max_idle_per_origin: 4,
            idle_ttl: Duration::from_millis(20),
            ..PoolPolicy::default()
        };
        let (s, _peer) = connected_pair(b'x').await;
        let pool = Pool::new();
        let now = Instant::now();
        pool.give("h:2", s, 1, &p, now);
        assert!(
            pool.take("h:2", &p, now + Duration::from_millis(50))
                .is_none()
        );
        assert_eq!(pool.idle_total(), 0);
        assert!(
            pool.authorities().is_empty(),
            "空桶必须收掉，否则上游列表会越积越长"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn bounded_per_origin() {
        let p = PoolPolicy {
            max_idle_per_origin: 2,
            idle_ttl: Duration::from_secs(60),
            ..PoolPolicy::default()
        };
        let pool = Pool::new();
        let mut peers = Vec::new();
        for _ in 0..5 {
            let (s, peer) = connected_pair(b'x').await;
            peers.push(peer);
            pool.give("h:3", s, 1, &p, Instant::now());
        }
        assert_eq!(pool.idle_count("h:3"), 2, "超出上界的旧连接必须被当场关闭");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn zero_means_no_pooling() {
        let p = PoolPolicy {
            max_idle_per_origin: 0,
            idle_ttl: Duration::from_secs(60),
            ..PoolPolicy::default()
        };
        let (s, _peer) = connected_pair(b'x').await;
        let pool = Pool::new();
        let now = Instant::now();
        pool.give("h:4", s, 1, &p, now);
        assert_eq!(pool.idle_total(), 0);
        assert!(pool.take("h:4", &p, now).is_none());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn separate_authorities_do_not_share_connections() {
        let p = PoolPolicy::default();
        let (s, _peer) = connected_pair(b'x').await;
        let now = Instant::now();
        let pool = Pool::new();
        pool.give("a:1", s, 1, &p, now);
        assert!(pool.take("b:1", &p, now).is_none());
        assert_eq!(pool.authorities(), vec!["a:1".to_string()]);
        pool.clear();
        assert_eq!(pool.idle_total(), 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn keepalive_requests_closes_connection_at_limit() {
        let p = PoolPolicy {
            max_requests: 2,
            ..PoolPolicy::default()
        };
        let pool = Pool::new();
        let now = Instant::now();
        // 已承载 1 次请求：还能回池。
        let (s, _peer) = connected_pair(b'x').await;
        pool.give("h:5", s, 1, &p, now);
        assert_eq!(pool.idle_count("h:5"), 1);
        let (mut sock, served) = pool.take("h:5", &p, now).expect("池里应有连接");
        assert_eq!(served, 1);
        let mut one = [0u8; 1];
        sock.read_exact(&mut one).await.unwrap();
        assert_eq!(one[0], b'x');
        // 已承载 2 次（达到上限）：归还即关闭，不再复用。
        pool.give("h:5", sock, 2, &p, now);
        assert_eq!(pool.idle_count("h:5"), 0);
        assert!(pool.take("h:5", &p, now).is_none());
    }
}
