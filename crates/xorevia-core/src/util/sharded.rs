//! 分片并发表：以哈希取模把 `HashMap` 切成若干独立 `RwLock` 分片。
//!
//! 用途：限流令牌桶、WebSocket 房间订阅表、会话表等高写入共享状态。
//! 相比单把全局锁，写冲突面缩小到 `1/N`；相比 `DashMap` 之类外部实现，
//! 这里只需 100 余行且无额外依赖。

use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::sync::RwLock;

/// 默认分片数（2 的幂，便于掩码取模）。
pub const DEFAULT_SHARDS: usize = 32;

pub struct ShardedMap<K, V> {
    shards: Vec<RwLock<HashMap<K, V>>>,
    mask: usize,
}

impl<K: Eq + Hash + Clone, V> ShardedMap<K, V> {
    pub fn new() -> Self {
        Self::with_shards(DEFAULT_SHARDS)
    }

    pub fn with_shards(shards: usize) -> Self {
        let n = shards.next_power_of_two().max(2);
        Self {
            shards: (0..n).map(|_| RwLock::new(HashMap::new())).collect(),
            mask: n - 1,
        }
    }

    #[inline]
    fn hash_of(&self, key: &K) -> usize {
        // 使用默认 SipHash 已足够（键为 IP/字符串，非对抗性哈希场景可换 FxHash）
        let mut h = std::hash::DefaultHasher::new();
        key.hash(&mut h);
        (h.finish() as usize) & self.mask
    }

    /// 获取或插入后编辑，返回编辑结果。
    ///
    /// 限流器需要"取桶 + 补币 + 扣币"的原子序列，故在写锁内完成。
    ///
    /// ⚠️ **插入闭包每次都会被调用**：内部是 `entry().or_insert_with(ins)`，
    /// 而 `or_insert_with` 不判断条目是否已存在——`ins` 的返回值可能被丢弃。
    /// 所以**不能**用"`ins` 有没有被调用"来判断"这是不是新建的条目"；
    /// 要判断新建，请在调用**之前**查一次 `get(&key).is_some()`。
    /// （这个坑曾让漏桶限流的 `excess` 永远不累积——见 13 C-47。）
    pub fn get_or_insert_with<R>(
        &self,
        key: K,
        ins: impl FnOnce() -> V,
        f: impl FnOnce(&mut V) -> R,
    ) -> R {
        let mut shard = self.shards[self.hash_of(&key)]
            .write()
            .unwrap_or_else(|e| e.into_inner());
        let v = shard.entry(key).or_insert_with(ins);
        f(v)
    }

    /// 在分片写锁内读取并更新已有条目；`f` 返回 `(结果, 是否删除)`。
    ///
    /// 并发计数器需要"减到 0 就删除"与计数本身在**同一把锁**里完成：
    /// 先减后删若分成两次取锁，中间插入的递增会让删除抹掉一个活条目。
    /// 条目不存在时返回 `None`（不自动插入）。
    pub fn update_entry<R>(&self, key: &K, f: impl FnOnce(&mut V) -> (R, bool)) -> Option<R> {
        let mut shard = self.shards[self.hash_of(key)]
            .write()
            .unwrap_or_else(|e| e.into_inner());
        let v = shard.get_mut(key)?;
        let (out, remove) = f(v);
        if remove {
            shard.remove(key);
        }
        Some(out)
    }

    pub fn get(&self, key: &K) -> Option<V>
    where
        V: Clone,
    {
        self.shards[self.hash_of(key)]
            .read()
            .ok()
            .and_then(|s| s.get(key).cloned())
    }

    pub fn insert(&self, key: K, val: V) -> Option<V> {
        let mut shard = self.shards[self.hash_of(&key)]
            .write()
            .unwrap_or_else(|e| e.into_inner());
        shard.insert(key, val)
    }

    pub fn remove(&self, key: &K) -> Option<V> {
        let mut shard = self.shards[self.hash_of(key)]
            .write()
            .unwrap_or_else(|e| e.into_inner());
        shard.remove(key)
    }

    /// 键所属分片（供"分片内淘汰"从新键所在分片开始轮转）。
    pub fn shard_of(&self, key: &K) -> usize {
        self.hash_of(key)
    }

    /// 分片总数（分片内淘汰的轮转上界）。
    pub fn shard_count(&self) -> usize {
        self.shards.len()
    }

    /// 在**单个分片**内按 `rank` 最小者淘汰一个条目，返回被淘汰的键。
    ///
    /// 满表淘汰的定点修复（13 C-181，R-1/A-1/代理缓存同族）：旧做法
    /// `snapshot()` 会克隆**整表**（65536 条 ≈ 8 MB）且每个新键都付一次；
    /// 这里只取一把分片写锁、只遍历一个分片（≈ 全表 1/N），扫描与删除在
    /// 同一把锁内完成，不会淘汰到"扫描之后才被并发刷新"的条目。
    ///
    /// 语义是**分片内近似 LRU**：淘汰的是该分片里 `rank` 最小的条目，不是
    /// 全表最小——这正是"分片内淘汰"的本意（审计 §6.4 建议的口径）。
    /// 分片为空（或锁中毒拿不到）返回 `None`，由调用方轮转到下一个分片。
    pub fn evict_min_from_shard<B: Ord>(
        &self,
        shard: usize,
        rank: impl Fn(&K, &V) -> B,
    ) -> Option<K> {
        let mut guard = self.shards[shard & self.mask].write().ok()?;
        let mut victim: Option<K> = None;
        let mut victim_rank: Option<B> = None;
        for (k, v) in guard.iter() {
            let r = rank(k, v);
            if victim_rank.as_ref().map_or(true, |m| r < *m) {
                victim_rank = Some(r);
                victim = Some(k.clone());
            }
        }
        let k = victim?;
        guard.remove(&k);
        Some(k)
    }

    /// 遍历裁剪（如清理空闲桶）。返回删除条目数。
    pub fn retain(&self, mut keep: impl FnMut(&K, &mut V) -> bool) -> usize {
        let mut removed = 0;
        for s in &self.shards {
            if let Ok(mut shard) = s.write() {
                let before = shard.len();
                shard.retain(&mut keep);
                removed += before - shard.len();
            }
        }
        removed
    }

    pub fn len(&self) -> usize {
        self.shards
            .iter()
            .filter_map(|s| s.read().ok())
            .map(|s| s.len())
            .sum()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn clear(&self) {
        for s in &self.shards {
            if let Ok(mut shard) = s.write() {
                shard.clear();
            }
        }
    }

    /// 快照（仅用于指标输出，可能不一致）。
    pub fn snapshot(&self) -> Vec<(K, V)>
    where
        K: Clone,
        V: Clone,
    {
        let mut out = Vec::new();
        for s in &self.shards {
            if let Ok(shard) = s.read() {
                out.extend(shard.iter().map(|(k, v)| (k.clone(), v.clone())));
            }
        }
        out
    }
}

impl<K: Eq + Hash + Clone, V> Default for ShardedMap<K, V> {
    fn default() -> Self {
        Self::new()
    }
}

impl<K, V> std::fmt::Debug for ShardedMap<K, V> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ShardedMap")
            .field("shards", &self.shards.len())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[test]
    fn insert_get_remove() {
        let m: ShardedMap<String, i32> = ShardedMap::with_shards(4);
        m.insert("a".into(), 1);
        assert_eq!(m.get(&"a".to_string()), Some(1));
        assert_eq!(m.remove(&"a".to_string()), Some(1));
        assert!(m.is_empty());
    }

    #[test]
    fn entry_update_is_atomic_per_shard() {
        let m: ShardedMap<u64, u64> = ShardedMap::new();
        for i in 0..1000 {
            m.get_or_insert_with(i, || 0, |v| *v += 1);
        }
        assert_eq!(m.len(), 1000);
        assert_eq!(m.get(&500), Some(1));
    }

    #[test]
    fn concurrent_increment_loses_nothing() {
        let m: Arc<ShardedMap<u64, u64>> = Arc::new(ShardedMap::new());
        let mut handles = Vec::new();
        for t in 0..8u64 {
            let m = m.clone();
            handles.push(std::thread::spawn(move || {
                for i in 0..1000u64 {
                    m.get_or_insert_with(t, || 0, |v| *v += i % 7 + 1);
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        // 单线程预期增量：1000 次 (i%7+1) 之和
        let per_thread: u64 = (0..1000).map(|i| i % 7 + 1).sum();
        let total: u64 = m.snapshot().into_iter().map(|(_, v)| v).sum();
        assert_eq!(total, per_thread * 8);
        assert_eq!(m.len(), 8);
    }

    #[test]
    fn retain_prunes() {
        let m: ShardedMap<u64, u64> = ShardedMap::new();
        for i in 0..50 {
            m.insert(i, i);
        }
        let removed = m.retain(|_, v| *v > 40);
        assert_eq!(removed, 41);
        assert_eq!(m.len(), 9);
    }

    #[test]
    fn evict_min_from_shard_picks_the_rank_minimum_of_that_shard_only() {
        let m: ShardedMap<String, u64> = ShardedMap::with_shards(4);
        // 找两个同分片的键（淘汰只动这个分片）+ 一个其他分片的键（必须存活）
        let (a, b) = {
            let mut pair = None;
            for i in 0..1000u64 {
                let ka = format!("a{i}");
                let kb = format!("b{i}");
                if m.shard_of(&ka) == m.shard_of(&kb) {
                    pair = Some((ka, kb));
                    break;
                }
            }
            pair.expect("1000 个候选里必然存在同分片对")
        };
        let other = (0..1000u64)
            .map(|i| format!("o{i}"))
            .find(|k| m.shard_of(k) != m.shard_of(&a))
            .expect("必然存在异分片键");
        m.insert(a.clone(), 10);
        m.insert(b.clone(), 20);
        m.insert(other.clone(), 30);
        let shard = m.shard_of(&a);
        let shard_size = m
            .snapshot()
            .iter()
            .filter(|(k, _)| m.shard_of(k) == shard)
            .count();

        let evicted = m.evict_min_from_shard(shard, |_, v| *v).expect("分片非空");
        assert_eq!(evicted, a, "同分片内 rank(=值) 最小者被淘汰");
        assert!(m.get(&a).is_none());
        assert!(m.get(&b).is_some(), "同分片但 rank 更大者必须存活");
        assert!(m.get(&other).is_some(), "其他分片绝不能被动到");

        // 清空该分片后再淘汰：返回 None，不动其他分片
        m.evict_min_from_shard(shard, |_, v| *v);
        assert_eq!(shard_size, 2, "本测试前提：该分片恰有 2 个条目");
        assert!(m.get(&other).is_some());
        assert_eq!(m.evict_min_from_shard(shard, |_, v| *v), None);
        assert_eq!(m.len(), 1);
    }

    #[test]
    fn update_entry_updates_or_removes_atomically() {
        let m: ShardedMap<String, usize> = ShardedMap::new();
        assert_eq!(
            m.update_entry(&"missing".to_string(), |v| (*v, false)),
            None
        );

        m.insert("k".into(), 2);
        let seen = m.update_entry(&"k".to_string(), |v| {
            *v -= 1;
            (*v, false)
        });
        assert_eq!(seen, Some(1));
        assert_eq!(m.get(&"k".to_string()), Some(1));

        let seen = m.update_entry(&"k".to_string(), |v| {
            *v -= 1;
            (*v, *v == 0)
        });
        assert_eq!(seen, Some(0));
        assert!(m.is_empty(), "减到 0 必须在同一次加锁内删除");
    }
}
