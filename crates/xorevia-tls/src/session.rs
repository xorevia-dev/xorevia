//! 会话复用：服务端缓存（session id / 有状态 ticket）与无状态 ticket。
//!
//! 对应 nginx 指令：
//! - `ssl_session_cache off | none | builtin[:size] | shared:name:size`
//! - `ssl_session_timeout`（cache 条目与 ticket 的有效期）
//! - `ssl_session_tickets on | off`
//!
//! 映射到 rustls 的两个底层能力：
//! - `StoresServerSessions`：TLS1.2 session id 缓存；TLS1.3 在**未启用 ticketer** 时
//!   也走它做"一次性 ticket"存储（rustls 的 TLS1.3 ticket 必须落在存储里）。
//! - `ProducesTickets`：TLS1.2 / TLS1.3 的**无状态**加密 ticket。
//!
//! `ssl_session_timeout` 的落地方式：
//! - 服务端缓存：条目带插入时刻，读取时超过 TTL 即视为未命中（实现自管，不依赖 rustls
//!   内存缓存没有过期机制的默认行为）；
//! - 无状态 ticket：rustls 的 `Ticketer` 只做密钥轮换、ticket 本身不带过期时间。
//!   这里包一层，记录"发出时刻 → ticket 指纹"，解密时超时即拒绝，从而真正落实
//!   `ssl_session_timeout`。为此多了一张受容量上限约束的指纹表（不是把 ticket 变成有状态）。
//!
//! 已知偏差：rustls `Ticketer` 的密钥轮换粒度固定（约 6 小时轮换、旧钥再留 6 小时），
//! 因此 `ssl_session_timeout` 大于 12 小时时无法真正延长 ticket 寿命。

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rustls::server::{ProducesTickets, StoresServerSessions};

/// nginx `ssl_session_cache` 的四种取值。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SessionCache {
    /// `off`：严格禁止复用 —— 不缓存、不发 ticket，并让客户端知道不能复用。
    Off,
    /// `none`：不用服务端缓存，但允许通过 ticket 复用（nginx 默认，配合 `ssl_session_tickets on`）。
    None,
    /// `builtin[:size]`：进程内缓存，`size` 是会话条数（nginx 默认 2048 条）。
    Builtin {
        /// 会话条数上限
        capacity: usize,
    },
    /// `shared:name:size`：进程内共享缓存。本框架是多线程单进程，"共享"与 `builtin`
    /// 在语义上等价；保留 `name` 只为让 nginx 配置能原样迁移。
    Shared {
        /// 缓存名（诊断用）
        name: String,
        /// 会话条数上限
        capacity: usize,
    },
}

impl SessionCache {
    /// nginx `builtin` 的默认容量（条）。
    pub const DEFAULT_BUILTIN_CAPACITY: usize = 2048;

    /// `builtin`（不带 size）。
    pub fn builtin() -> SessionCache {
        SessionCache::Builtin {
            capacity: Self::DEFAULT_BUILTIN_CAPACITY,
        }
    }

    /// `shared:name:size`。`size_bytes` 按 nginx 文档给出的经验值换算：
    /// 1MB 约可存 4000 条会话（这里用 `bytes / 256`，即 1MiB ≈ 4096 条）。
    pub fn shared(name: impl Into<String>, size_bytes: usize) -> SessionCache {
        SessionCache::Shared {
            name: name.into(),
            capacity: (size_bytes / 256).max(1),
        }
    }

    pub(crate) fn capacity(&self) -> Option<usize> {
        match self {
            SessionCache::Off | SessionCache::None => None,
            SessionCache::Builtin { capacity } | SessionCache::Shared { capacity, .. } => {
                Some((*capacity).max(1))
            }
        }
    }

    /// `off` 是否要求"彻底禁止复用"。
    pub(crate) fn strictly_prohibits_reuse(&self) -> bool {
        matches!(self, SessionCache::Off)
    }
}

/// 带 TTL 的会话缓存（FIFO 逐出；查询时惰性过期）。
#[derive(Debug)]
pub(crate) struct TimeoutCache {
    state: Mutex<CacheState>,
    capacity: usize,
    ttl: Duration,
}

#[derive(Debug, Default)]
struct CacheState {
    map: HashMap<Vec<u8>, CachedSession>,
    /// 插入顺序，用于容量逐出
    fifo: VecDeque<Vec<u8>>,
}

#[derive(Debug)]
struct CachedSession {
    value: Vec<u8>,
    inserted: Instant,
}

impl TimeoutCache {
    pub(crate) fn new(capacity: usize, ttl: Duration) -> TimeoutCache {
        TimeoutCache {
            state: Mutex::new(CacheState::default()),
            capacity: capacity.max(1),
            ttl,
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, CacheState> {
        // 会话缓存不持有用户可观察的跨锁不变量，锁中毒后继续用旧数据比 panic 更合理
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn lookup(&self, key: &[u8], take: bool) -> Option<Vec<u8>> {
        let mut state = self.lock();
        let fresh = matches!(
            state.map.get(key),
            Some(entry) if entry.inserted.elapsed() < self.ttl
        );
        if !fresh {
            state.map.remove(key);
            return None;
        }
        if take {
            state.map.remove(key).map(|e| e.value)
        } else {
            state.map.get(key).map(|e| e.value.clone())
        }
    }

    fn insert(&self, key: Vec<u8>, value: Vec<u8>) {
        let mut state = self.lock();
        let is_new = state.map.is_empty() || !state.map.contains_key(&key);
        state.map.insert(
            key.clone(),
            CachedSession {
                value,
                inserted: Instant::now(),
            },
        );
        if is_new {
            state.fifo.push_back(key);
        }
        while state.map.len() > self.capacity {
            match state.fifo.pop_front() {
                Some(oldest) => {
                    state.map.remove(&oldest);
                }
                None => break,
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.lock().map.len()
    }
}

impl StoresServerSessions for TimeoutCache {
    fn put(&self, key: Vec<u8>, value: Vec<u8>) -> bool {
        self.insert(key, value);
        true
    }

    fn get(&self, key: &[u8]) -> Option<Vec<u8>> {
        self.lookup(key, false)
    }

    fn take(&self, key: &[u8]) -> Option<Vec<u8>> {
        self.lookup(key, true)
    }

    fn can_cache(&self) -> bool {
        self.capacity > 0
    }
}

/// 不产生任何 ticket 的实现（对应 `ssl_session_tickets off` / `ssl_session_cache off`）。
#[derive(Debug)]
pub(crate) struct NoTickets;

impl ProducesTickets for NoTickets {
    fn enabled(&self) -> bool {
        false
    }

    fn lifetime(&self) -> u32 {
        0
    }

    fn encrypt(&self, _plain: &[u8]) -> Option<Vec<u8>> {
        None
    }

    fn decrypt(&self, _cipher: &[u8]) -> Option<Vec<u8>> {
        None
    }
}

/// 给无状态 ticket 补上 `ssl_session_timeout` 语义。
#[derive(Debug)]
pub(crate) struct ExpiringTickets {
    inner: Arc<dyn ProducesTickets>,
    ttl: Duration,
    issued: Mutex<TicketAges>,
}

#[derive(Debug)]
struct TicketAges {
    map: HashMap<u64, Instant>,
    fifo: VecDeque<u64>,
}

impl ExpiringTickets {
    const MAX_TRACKED_TICKETS: usize = 4096;

    pub(crate) fn new(inner: Arc<dyn ProducesTickets>, ttl: Duration) -> ExpiringTickets {
        ExpiringTickets {
            inner,
            ttl,
            issued: Mutex::new(TicketAges {
                map: HashMap::new(),
                fifo: VecDeque::new(),
            }),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, TicketAges> {
        self.issued.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn record(&self, ticket: &[u8]) {
        let id = ticket_id(ticket);
        let mut ages = self.lock();
        let is_new = !ages.map.contains_key(&id);
        ages.map.insert(id, Instant::now());
        if is_new {
            ages.fifo.push_back(id);
        }
        while ages.map.len() > Self::MAX_TRACKED_TICKETS {
            match ages.fifo.pop_front() {
                Some(old) => {
                    ages.map.remove(&old);
                }
                None => break,
            }
        }
    }

    fn is_fresh(&self, ticket: &[u8]) -> bool {
        let id = ticket_id(ticket);
        let mut ages = self.lock();
        match ages.map.get(&id) {
            Some(at) if at.elapsed() < self.ttl => true,
            Some(_) => {
                ages.map.remove(&id);
                false
            }
            // 没有记录：可能是重启前发出/別实例发出的 ticket（无状态 ticket 本就可能如此）。
            // 此时交给内层密钥轮换决定有效期，不做额外拒绝 —— 拒绝会让滚动重启期间的合法复用失败。
            None => true,
        }
    }
}

impl ProducesTickets for ExpiringTickets {
    fn enabled(&self) -> bool {
        self.inner.enabled()
    }

    fn lifetime(&self) -> u32 {
        let inner = self.inner.lifetime();
        let ours = self.ttl.as_secs().min(u32::MAX as u64) as u32;
        inner.min(ours.max(1))
    }

    fn encrypt(&self, plain: &[u8]) -> Option<Vec<u8>> {
        let ticket = self.inner.encrypt(plain)?;
        self.record(&ticket);
        Some(ticket)
    }

    fn decrypt(&self, cipher: &[u8]) -> Option<Vec<u8>> {
        if !self.is_fresh(cipher) {
            return None;
        }
        self.inner.decrypt(cipher)
    }
}

/// FNV-1a：只用于"ticket 指纹 → 发出时刻"的索引，不做任何安全判断。
fn ticket_id(ticket: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in ticket {
        h ^= *b as u64;
        h = h.wrapping_mul(0x100_0000_01b3);
    }
    h
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cache_expires_by_ttl() {
        let cache = TimeoutCache::new(4, Duration::from_millis(30));
        cache.put(b"k".to_vec(), b"v".to_vec());
        assert_eq!(cache.get(b"k"), Some(b"v".to_vec()));
        std::thread::sleep(Duration::from_millis(60));
        assert_eq!(cache.get(b"k"), None, "超过 ssl_session_timeout 必须失效");
        assert_eq!(cache.len(), 0, "失效条目应被惰性清理");
    }

    #[test]
    fn cache_take_is_single_use() {
        let cache = TimeoutCache::new(4, Duration::from_secs(60));
        cache.put(b"k".to_vec(), b"v".to_vec());
        assert_eq!(cache.take(b"k"), Some(b"v".to_vec()));
        assert_eq!(cache.take(b"k"), None);
        assert_eq!(cache.get(b"k"), None);
    }

    #[test]
    fn cache_evicts_beyond_capacity() {
        let cache = TimeoutCache::new(2, Duration::from_secs(60));
        cache.put(b"a".to_vec(), b"1".to_vec());
        cache.put(b"b".to_vec(), b"2".to_vec());
        cache.put(b"c".to_vec(), b"3".to_vec());
        assert_eq!(cache.len(), 2, "容量上限必须生效");
        assert_eq!(cache.get(b"a"), None, "最旧条目被逐出");
        assert_eq!(cache.get(b"c"), Some(b"3".to_vec()));
    }

    #[test]
    fn cache_put_same_key_updates_without_growing() {
        let cache = TimeoutCache::new(2, Duration::from_secs(60));
        cache.put(b"a".to_vec(), b"1".to_vec());
        cache.put(b"a".to_vec(), b"2".to_vec());
        assert_eq!(cache.len(), 1);
        assert_eq!(cache.get(b"a"), Some(b"2".to_vec()));
    }

    #[test]
    fn session_cache_parsing_helpers() {
        assert_eq!(SessionCache::builtin().capacity(), Some(2048));
        assert_eq!(SessionCache::None.capacity(), None);
        assert_eq!(SessionCache::Off.capacity(), None);
        assert!(SessionCache::Off.strictly_prohibits_reuse());
        assert_eq!(
            SessionCache::shared("SSL", 1024 * 1024).capacity(),
            Some(4096)
        );
    }

    #[test]
    fn tickets_expire_and_delegate() {
        // 用可识别的假 ticket：加密即编码，解密即解码
        #[derive(Debug)]
        struct Fake;
        impl ProducesTickets for Fake {
            fn enabled(&self) -> bool {
                true
            }
            fn lifetime(&self) -> u32 {
                3600
            }
            fn encrypt(&self, plain: &[u8]) -> Option<Vec<u8>> {
                Some(plain.to_vec())
            }
            fn decrypt(&self, cipher: &[u8]) -> Option<Vec<u8>> {
                Some(cipher.to_vec())
            }
        }

        let t = ExpiringTickets::new(Arc::new(Fake), Duration::from_millis(30));
        let ticket = t.encrypt(b"session").unwrap();
        assert_eq!(t.decrypt(&ticket), Some(b"session".to_vec()));
        // lifetime 取内层与 TTL 的较小值；30ms 向上取整为 1 秒
        assert_eq!(t.lifetime(), 1);
        std::thread::sleep(Duration::from_millis(60));
        assert_eq!(t.decrypt(&ticket), None, "超时 ticket 必须被拒");
        // 未知 ticket 不因"没有记录"被误杀
        assert_eq!(t.decrypt(b"other"), Some(b"other".to_vec()));
    }

    #[test]
    fn no_tickets_is_disabled() {
        let n = NoTickets;
        assert!(!n.enabled());
        assert_eq!(n.encrypt(b"x"), None);
        assert_eq!(n.decrypt(b"x"), None);
    }
}
