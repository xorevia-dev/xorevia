//! 分片、按字节记账、读侧不加写锁的 LRU 表（键为字符串，值可为压缩变体）。
//!
//! 为什么不用原先的 `Mutex<Option<Lru>>` + `VecDeque` 访问序表：
//! - 单把全局锁把全部请求串起来（热点路径上每请求两次争用）；
//! - `VecDeque` 的"移到队首"是 O(条目数) 扫描 + `remove` 内存搬移 + 一次 `to_string()`；
//! - 命中返回的是**整个条目的克隆**（含报体字节）。
//!
//! 现在：按键哈希切成固定数量分片（争用面 `1/N`），每片一把 `RwLock`；读命中只需
//! **读锁**，新鲜度用一个 `AtomicU64` 时间戳刷新（O(1)，不搬移任何容器）；命中返回
//! `Arc<V>`（引用计数递增，不复制条目）。
//!
//! 字节预算是**全局**的（`AtomicUsize` 记账，硬上限就是 `capacity`），淘汰则在插入
//! 所在的分片内挑“最久未访问”的踢掉 —— 分片内近似 LRU。两条刻意接受的取舍：
//! - 热点全落在同一片时，那片会被反复清空（别的片仍占着预算）；清空整片仍然放不下时
//!   就**跳过缓存**（宁可多读一次盘，也不突破内存上限）；
//! - 淘汰扫描是 O(分片内条目数)，但插入只发生在未命中路径（读盘 / 建条目时），
//!   不在热点上。

use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::Instant;

/// 默认分片数（2 的幂，便于掩码取模）。
const SHARDS: usize = 32;

/// 进程内单调微秒。
///
/// 用微秒而不是毫秒：LRU 的观察序必须**严格递增**，否则同一毫秒内
/// 连续插入的条目时间戳相等，淘汰谁取决于 `HashMap` 的意外顺序（连续两次
/// `Instant::now()` 在本地时钟上总是不同的，取到微秒就足以把它们分开）。
fn now_us() -> u64 {
    static START: OnceLock<Instant> = OnceLock::new();
    START.get_or_init(Instant::now).elapsed().as_micros() as u64
}

/// 单调时钟零位："从未检查过"的时间戳。
pub const NEVER: u64 = 0;

/// 读侧可用的当前微秒（供上层做 TTL 判定）。
#[inline]
pub fn clock_us() -> u64 {
    now_us()
}

struct Node<V> {
    value: Arc<V>,
    bytes: usize,
    at: AtomicU64,
}

struct Shard<V> {
    map: HashMap<String, Arc<Node<V>>>,
}

/// 按字节记账的分片 LRU 缓存。
pub struct Lru<V> {
    shards: Vec<RwLock<Shard<V>>>,
    mask: usize,
    /// 总容量（字节）
    capacity: usize,
    /// 全局已用字节（所有写入都在某片写锁内变更，计数本身是原子的）
    used: AtomicUsize,
    /// 全局预算锁：原子计数只能防止记账回绕，无法让多个分片同时完成
    /// “检查 used + charge → 淘汰 → 插入”这段 check-then-act。写路径统一先拿
    /// 这把锁，读路径仍只拿分片读锁，热点命中不会因此串行。
    budget: Mutex<()>,
    hits: AtomicU64,
    misses: AtomicU64,
    /// 因超预算而未能入缓存的次数（指标用）
    skipped: AtomicU64,
}

impl<V> Lru<V> {
    pub fn new(capacity: usize) -> Lru<V> {
        Self::with_shards(capacity, SHARDS)
    }

    pub fn with_shards(capacity: usize, shards: usize) -> Lru<V> {
        let n = shards.next_power_of_two().max(1);
        Lru {
            shards: (0..n)
                .map(|_| {
                    RwLock::new(Shard {
                        map: HashMap::new(),
                    })
                })
                .collect(),
            mask: n - 1,
            capacity,
            used: AtomicUsize::new(0),
            budget: Mutex::new(()),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            skipped: AtomicU64::new(0),
        }
    }

    fn hash_of(key: &str) -> usize {
        // `DefaultHasher::new()` 是**固定键**（0,0）的 SipHash：分片号可以被
        // 离线预测，攻击者可定向把请求集中到单一分片（该分片的 oldest 扫描
        // 放大为 CPU 开销、热点条目被定向放逐）——抗碰撞洪泛的是 `RandomState`
        // 的随机键，注释不能再宣称后者。真正的防线在"表内命中仍做完整字符串
        // 比较"（预测分片号不等于能命中/伪造条目）+ 全局字节预算不受影响。
        let mut h = std::hash::DefaultHasher::new();
        key.hash(&mut h);
        h.finish() as usize
    }

    fn shard_for(&self, key: &str) -> usize {
        Self::hash_of(key) & self.mask
    }

    pub fn capacity(&self) -> usize {
        self.capacity
    }

    /// 已用字节（全局记账，原子读，不需要任何锁）。
    pub fn used(&self) -> usize {
        self.used.load(Ordering::Relaxed)
    }

    pub fn len(&self) -> usize {
        self.shards
            .iter()
            .filter_map(|s| s.read().ok())
            .map(|s| s.map.len())
            .sum()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn hits(&self) -> u64 {
        self.hits.load(Ordering::Relaxed)
    }

    pub fn misses(&self) -> u64 {
        self.misses.load(Ordering::Relaxed)
    }

    /// 未入缓存次数（单条超总容量，或清空本分片仍放不下）。
    pub fn skipped(&self) -> u64 {
        self.skipped.load(Ordering::Relaxed)
    }

    /// 命中率（0~1）。
    pub fn hit_ratio(&self) -> f64 {
        let total = self.hits() + self.misses();
        if total == 0 {
            0.0
        } else {
            self.hits() as f64 / total as f64
        }
    }

    /// 命中即返回条目的共享句柄（不复制值），并刷新新鲜度。
    pub fn get(&self, key: &str) -> Option<Arc<V>> {
        let i = self.shard_for(key);
        let shard = self.shards[i].read().ok()?;
        match shard.map.get(key) {
            Some(node) => {
                node.at.store(now_us(), Ordering::Relaxed);
                self.hits.fetch_add(1, Ordering::Relaxed);
                Some(Arc::clone(&node.value))
            }
            None => {
                self.misses.fetch_add(1, Ordering::Relaxed);
                None
            }
        }
    }

    pub fn contains(&self, key: &str) -> bool {
        let i = self.shard_for(key);
        self.shards[i]
            .read()
            .map(|s| s.map.contains_key(key))
            .unwrap_or(false)
    }

    /// 写入并返回共享句柄；`bytes` 为该值的内存占用估计。
    ///
    /// 超预算（单条目即超总容量、或清空本分片仍放不下）时**不入缓存**，
    /// 但仍把句柄交回调用方 —— 缓存缺失绝不能变成错误。
    pub fn insert(&self, key: String, value: V, bytes: usize) -> Arc<V> {
        let charge = bytes;
        let arc = Arc::new(value);
        if charge == 0 || charge > self.capacity {
            // 记账为 0，或整体预算为 0（= 关闭缓存）：一律不入表
            self.skipped.fetch_add(1, Ordering::Relaxed);
            return arc;
        }
        let i = self.shard_for(&key);
        let _budget = self.budget.lock().unwrap_or_else(|e| e.into_inner());
        let mut shard = match self.shards[i].write() {
            Ok(s) => s,
            Err(_) => {
                self.skipped.fetch_add(1, Ordering::Relaxed);
                return arc;
            }
        };
        if let Some(old) = shard.map.remove(&key) {
            self.used.fetch_sub(old.bytes, Ordering::Relaxed);
        }
        // 本分片内挑最久未访问的踢掉（插入只在未命中路径发生）
        while self.used.load(Ordering::Relaxed) + charge > self.capacity {
            match oldest(&shard.map) {
                Some(k) => {
                    if let Some(old) = shard.map.remove(&k) {
                        self.used.fetch_sub(old.bytes, Ordering::Relaxed);
                    }
                }
                None => break,
            }
        }
        if self.used.load(Ordering::Relaxed) + charge > self.capacity {
            // 整片已清空仍放不下：不缓存（硬上限优先于命中率）
            self.skipped.fetch_add(1, Ordering::Relaxed);
            return arc;
        }
        self.used.fetch_add(charge, Ordering::Relaxed);
        shard.map.insert(
            key,
            Arc::new(Node {
                value: Arc::clone(&arc),
                bytes: charge,
                at: AtomicU64::new(now_us()),
            }),
        );
        arc
    }

    pub fn remove(&self, key: &str) -> Option<Arc<V>> {
        let i = self.shard_for(key);
        let _budget = self.budget.lock().unwrap_or_else(|e| e.into_inner());
        let mut shard = self.shards[i].write().ok()?;
        let old = shard.map.remove(key)?;
        self.used.fetch_sub(old.bytes, Ordering::Relaxed);
        Some(Arc::clone(&old.value))
    }

    /// 给已入缓存条目**追加**记账（13 C-184：Target 的槽位后来填进了表示体，
    /// 钉住的 `Arc<Rep>` 必须计入预算，否则 32 MiB 预算实际可驻留数 GB）。
    ///
    /// 追加后超预算时在分片内淘汰最久未访问条目；连本分片清空仍装不下
    /// （极端：单条目自身超预算）就整体移除该条目——硬上限优先于命中率，
    /// 与 [`Self::insert`] 的口径一致。条目不存在（已被并发淘汰）返回
    /// `false`，调用方无从记账，但不影响其继续使用手里的句柄。
    pub fn recharge(&self, key: &str, add: usize) -> bool {
        if add == 0 {
            return true;
        }
        let i = self.shard_for(key);
        let _budget = self.budget.lock().unwrap_or_else(|e| e.into_inner());
        let mut shard = match self.shards[i].write() {
            Ok(s) => s,
            Err(_) => return false,
        };
        // 分片 map 存的是 Arc<Node>，不能就地改记账：取出旧节点（同时把旧
        // 字节从 used 里扣掉），按"旧字节 + 追加"重放（访问时间一并刷新——
        // 槽位填充本身就是访问）
        let Some(node) = shard.map.remove(key) else {
            return false;
        };
        self.used.fetch_sub(node.bytes, Ordering::Relaxed);
        let new_bytes = node.bytes + add;
        self.used.fetch_add(new_bytes, Ordering::Relaxed);
        shard.map.insert(
            key.to_string(),
            Arc::new(Node {
                value: Arc::clone(&node.value),
                bytes: new_bytes,
                at: AtomicU64::new(now_us()),
            }),
        );
        while self.used.load(Ordering::Relaxed) > self.capacity {
            // oldest() 可能选中本条目自身——移除它同样能把 used 压回预算内，
            // 与"装不下就整体移除"的语义天然一致
            match oldest(&shard.map) {
                Some(k) => {
                    if let Some(old) = shard.map.remove(&k) {
                        self.used.fetch_sub(old.bytes, Ordering::Relaxed);
                    }
                }
                None => break,
            }
        }
        true
    }

    /// 按谓词批量淘汰（文件变更/热重载时使缓存失效）。返回删除条目数。
    pub fn retain(&self, mut keep: impl FnMut(&str, &V) -> bool) -> usize {
        let _budget = self.budget.lock().unwrap_or_else(|e| e.into_inner());
        let mut removed = 0usize;
        for s in &self.shards {
            let Ok(mut shard) = s.write() else { continue };
            let before = shard.map.len();
            // 先收集要删的键：`HashMap::retain` 拿不到字节记账
            let doomed: Vec<String> = shard
                .map
                .iter()
                .filter(|(k, n)| !keep(k, &n.value))
                .map(|(k, _)| k.clone())
                .collect();
            for k in doomed {
                if let Some(old) = shard.map.remove(&k) {
                    self.used.fetch_sub(old.bytes, Ordering::Relaxed);
                }
            }
            removed += before - shard.map.len();
        }
        removed
    }

    pub fn clear(&self) {
        let _budget = self.budget.lock().unwrap_or_else(|e| e.into_inner());
        for s in &self.shards {
            if let Ok(mut shard) = s.write() {
                shard.map.clear();
            }
        }
        self.used.store(0, Ordering::Relaxed);
    }
}

/// 找分片内最久未访问的键（淘汰用）。
fn oldest<V>(map: &HashMap<String, Arc<Node<V>>>) -> Option<String> {
    let mut best: Option<(u64, &str)> = None;
    for (k, node) in map {
        let at = node.at.load(Ordering::Relaxed);
        if best.is_none_or(|(b, _)| at < b) {
            best = Some((at, k.as_str()));
        }
    }
    best.map(|(_, k)| k.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn insert_get_hit_miss_counters() {
        let c: Lru<Vec<u8>> = Lru::new(1000);
        assert_eq!(c.len(), 0);
        assert!(c.is_empty());
        assert!(c.get("a").is_none());
        assert_eq!(c.misses(), 1);
        c.insert("a".into(), vec![1u8; 10], 10);
        assert_eq!(c.get("a").map(|v| v.len()), Some(10));
        assert_eq!(c.hits(), 1);
        assert_eq!(c.used(), 10);
        assert_eq!(c.len(), 1);
        assert_eq!(c.capacity(), 1000);
    }

    #[test]
    fn recharge_counts_pinned_bodies_and_evicts_on_overflow() {
        let c: Lru<String> = Lru::new(100);
        c.insert("k".into(), "v".into(), 10);
        // 追加记账：used 应从 10 涨到 40，条目仍保留
        assert!(c.recharge("k", 30));
        assert_eq!(c.used(), 40);
        assert!(c.get(&"k".to_string()).is_some(), "预算内不能淘汰自己");
        // 再追加到远超预算：分片内没有其他受害者 → 移除自己（句柄仍可用的
        // 语义与 insert 的"硬上限优先"一致）
        assert!(c.recharge("k", 200));
        assert!(c.get(&"k".to_string()).is_none());
        assert!(c.used() <= 100, "超预算时必须淘汰以回到预算内");
        // 条目不存在时的追加：返回 false，记账不变
        assert!(!c.recharge("k", 1));
        assert!(c.used() <= 100);
    }

    #[test]
    fn evicts_least_recently_used() {
        // 单分片：淘汰序可直接断言
        let c: Lru<u32> = Lru::with_shards(25, 1);
        c.insert("a".into(), 1, 10);
        c.insert("b".into(), 2, 10);
        // 访问 a 使 b 成为最久未用
        let _ = c.get("a");
        // 时间戳必须是可分辨的：这里靠 get 刷新 + 再插一条触发淘汰
        std::thread::sleep(std::time::Duration::from_millis(2));
        let _ = c.get("a");
        c.insert("d".into(), 4, 10); // 触发淘汰 b
        assert_eq!(c.len(), 2);
        assert!(c.contains("a"));
        assert!(!c.contains("b"), "b 应被淘汰");
        assert!(c.contains("d"));
        assert_eq!(c.used(), 20);
    }

    #[test]
    fn oversized_entry_is_not_cached() {
        let c: Lru<u32> = Lru::with_shards(10, 1);
        let arc = c.insert("big".into(), 1, 50);
        assert_eq!(*arc, 1, "超容量也要把值交回调用方");
        assert!(!c.contains("big"));
        assert_eq!(c.used(), 0);
        assert_eq!(c.skipped(), 1);
    }

    #[test]
    fn zero_capacity_disables_caching() {
        // `memory_cache(0)` = 关闭：任何条目都不得入表，读一律算未命中
        let c: Lru<u32> = Lru::new(0);
        c.insert("k".into(), 1, 0);
        assert!(c.get("k").is_none());
        assert_eq!(c.used(), 0);
        assert!(c.is_empty());
    }

    #[test]
    fn replacing_key_updates_accounting() {
        let c: Lru<Vec<u8>> = Lru::with_shards(1000, 1);
        c.insert("k".into(), vec![0u8; 10], 10);
        c.insert("k".into(), vec![0u8; 40], 40);
        assert_eq!(c.len(), 1);
        assert_eq!(c.used(), 40);
    }

    #[test]
    fn remove_and_retain() {
        let c: Lru<u32> = Lru::new(10000);
        for i in 0..5 {
            c.insert(format!("/f{i}.js"), i, 10);
        }
        assert_eq!(c.used(), 50);
        assert_eq!(c.remove("/f2.js").map(|v| *v), Some(2));
        assert_eq!(c.used(), 40);
        let removed = c.retain(|k, _v| !(k.ends_with("f0.js") || k.ends_with("f1.js")));
        assert_eq!(removed, 2);
        assert_eq!(c.len(), 2);
        assert_eq!(c.used(), 20);
        c.clear();
        assert!(c.is_empty());
        assert_eq!(c.used(), 0);
    }

    #[test]
    fn hit_ratio_tracks() {
        let c: Lru<u32> = Lru::new(100);
        assert_eq!(c.hit_ratio(), 0.0);
        c.insert("a".into(), 1, 1);
        let _ = c.get("a");
        let _ = c.get("b");
        assert!((c.hit_ratio() - 0.5).abs() < 1e-9, "{}", c.hit_ratio());
    }

    #[test]
    fn evicts_until_fit() {
        let c: Lru<u32> = Lru::with_shards(25, 1);
        for i in 0..10 {
            c.insert(format!("k{i}"), i, 5);
        }
        assert!(c.used() <= 25, "{}", c.used());
        assert_eq!(c.len(), 5);
        // 最新的键仍在
        assert!(c.contains("k9"));
        assert!(!c.contains("k0"));
    }

    /// 分片后同一片内的键仍各自记账；跨片不会互相踢掉（键散布在 32 片上）。
    #[test]
    fn sharded_insert_is_stable_under_readers() {
        let c: Lru<u32> = Lru::new(64 * 1024);
        for i in 0..200 {
            c.insert(format!("/assets/mod{i}.js"), i, 32);
        }
        assert_eq!(c.len(), 200);
        assert_eq!(c.used(), 200 * 32);
        assert_eq!(c.get("/assets/mod7.js").map(|v| *v), Some(7));
        assert_eq!(c.get("/assets/mod199.js").map(|v| *v), Some(199));
        assert!(c.get("/assets/mod999.js").is_none());
    }

    /// 命中返回的是同一个 `Arc`（不复制报体），这是"热点路径零克隆"的前提。
    #[test]
    fn get_returns_shared_handle_without_copying() {
        let c: Lru<Vec<u8>> = Lru::new(1000);
        let arc = c.insert("k".into(), vec![7u8; 300], 300);
        let got = c.get("k").expect("命中");
        assert!(Arc::ptr_eq(&arc, &got));
    }

    #[test]
    fn concurrent_gets_never_take_a_write_lock() {
        // 多线程只读命中：不应死锁、不应丢计数
        let c: Lru<u32> = Lru::new(64 * 1024);
        for i in 0..64 {
            c.insert(format!("/p{i}"), i, 4);
        }
        let shared = Arc::new(c);
        let mut hs = Vec::new();
        for t in 0..8 {
            let s = Arc::clone(&shared);
            hs.push(std::thread::spawn(move || {
                for r in 0..500 {
                    let k = format!("/p{}", (r + t) % 64);
                    let _ = s.get(&k);
                }
            }));
        }
        for h in hs {
            h.join().expect("线程无 panic");
        }
        assert_eq!(shared.hits(), 8 * 500);
    }

    #[test]
    fn concurrent_inserts_never_exceed_global_capacity() {
        let c = Arc::new(Lru::<u32>::with_shards(1024, 8));
        let mut hs = Vec::new();
        for t in 0..16 {
            let s = Arc::clone(&c);
            hs.push(std::thread::spawn(move || {
                for i in 0..200 {
                    s.insert(format!("{t}-{i}"), i, 8);
                }
            }));
        }
        for h in hs {
            h.join().expect("线程无 panic");
        }
        assert!(c.used() <= c.capacity(), "并发插入不得突破全局预算");
        assert_eq!(c.len() * 8, c.used(), "字节记账必须与条目数一致");
    }

    #[test]
    fn clock_is_monotonic() {
        let a = clock_us();
        std::thread::sleep(std::time::Duration::from_millis(3));
        assert!(clock_us() >= a);
    }
}
