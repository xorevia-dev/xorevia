//! 磁盘缓存后端（nginx `proxy_cache_path` 的持久化部分）。
//!
//! ## 与 nginx 的对应
//!
//! | nginx | 这里 |
//! |---|---|
//! | `proxy_cache_path <dir> levels=1:2` | 同样的目录分层（按内容哈希的前缀切段） |
//! | `max_size=` | 索引里按写入时间淘汰，直到总量回到上限 |
//! | `inactive=` | 读取时检查文件 mtime，超过即删除并当作未命中 |
//! | `keys_zone=name:size` | 单进程实现**不需要共享内存 zone**，接受但忽略（见 builder 文档） |
//!
//! 文件名是键的 128 位哈希（两个独立 FNV-1a 64 位值拼成 32 个十六进制字符），
//! 不是为了兼容 nginx 的 MD5 文件名——这是纯内部命名，`levels` 的**形状**与
//! nginx 一致即可。哈希碰撞用文件头里的第二段哈希校验，碰撞当作未命中。
//!
//! ## 落盘格式
//!
//! ```text
//! XOREVIA-CACHE 1
//! status: 200
//! ttl: 600
//! stored: <unix 毫秒>
//! uses: 3
//! verify: <16 位十六进制>
//! etag: <原样>            （可选）
//! last-modified: <原样>   （可选）
//! h <名字>: <值>          （每个响应头一行）
//!
//! <报体字节>
//! ```
//!
//! 写入用"临时文件 + 原子 rename"：读方永远看不到半个条目。

use std::collections::HashMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use xorevia_core::http::{HeaderMap, StatusCode};

use crate::Entry;

const MAGIC: &str = "XOREVIA-CACHE 1";

/// `proxy_cache_path` 的解析结果。
#[derive(Clone, Debug)]
pub(crate) struct DiskConfig {
    pub root: PathBuf,
    /// 每层取多少位十六进制（nginx `levels=1:2` → `[1, 2]`）。
    pub levels: Vec<usize>,
    pub max_size: u64,
    pub inactive: Duration,
}

impl DiskConfig {
    /// nginx 的默认：`levels` 不写即不分层；`max_size` 不限制；`inactive` 10 分钟。
    pub(crate) fn new(root: PathBuf) -> DiskConfig {
        DiskConfig {
            root,
            levels: Vec::new(),
            max_size: 0,
            inactive: Duration::from_secs(600),
        }
    }

    fn path_for(&self, key: &str) -> (PathBuf, String) {
        let (hex, verify) = key_hashes(key);
        let mut path = self.root.clone();
        let mut rest = hex.as_str();
        for width in &self.levels {
            let (head, tail) = rest.split_at((*width).min(rest.len()));
            path.push(head);
            rest = tail;
        }
        path.push(rest);
        (path, verify)
    }
}

/// 磁盘索引：相对路径 → (字节数, 写入时刻)。
pub(crate) struct DiskStore {
    cfg: DiskConfig,
    index: Mutex<HashMap<PathBuf, (u64, SystemTime)>>,
    bytes: AtomicU64,
    tmp_seq: AtomicU64,
}

impl DiskStore {
    /// 打开（必要时创建目录）并扫描已有条目，重建容量索引。
    pub(crate) fn open(cfg: DiskConfig) -> io::Result<DiskStore> {
        fs::create_dir_all(&cfg.root)?;
        let mut index = HashMap::new();
        let mut bytes = 0u64;
        scan_dir(&cfg.root, &cfg.root, &mut index, &mut bytes)?;
        Ok(DiskStore {
            cfg,
            index: Mutex::new(index),
            bytes: AtomicU64::new(bytes),
            tmp_seq: AtomicU64::new(0),
        })
    }

    /// 读取一个条目（不做过期判定；调用方按 `Entry::ttl` 决定）。
    ///
    /// `inactive` 在这里执行：文件 mtime 超过阈值即删除、返回 `None`。
    pub(crate) fn load(&self, key: &str) -> Option<Entry> {
        let (path, verify) = self.cfg.path_for(key);
        let meta = fs::metadata(&path).ok()?;
        let modified = meta.modified().ok()?;
        if !self.cfg.inactive.is_zero()
            && SystemTime::now()
                .duration_since(modified)
                .is_ok_and(|age| age > self.cfg.inactive)
        {
            let _ = fs::remove_file(&path);
            if let Ok(mut index) = self.index.lock()
                && let Some((size, _)) = index.remove(&path)
            {
                self.bytes.fetch_sub(size, Ordering::Relaxed);
            }
            return None;
        }
        let bytes = fs::read(&path).ok()?;
        let (entry, verify_in_file) = parse(&bytes)?;
        if verify_in_file != verify {
            // 128 位哈希碰撞：绝不把别人的报体当成本键的内容
            return None;
        }
        Some(entry)
    }

    /// 写入一个条目（临时文件 + rename），并做 `max_size` 淘汰。
    pub(crate) fn store(&self, key: &str, entry: &Entry) -> io::Result<()> {
        let payload = serialize(key, entry)?;
        let size = payload.len() as u64;
        if self.cfg.max_size > 0 && size > self.cfg.max_size {
            return Ok(());
        }
        let (path, _) = self.cfg.path_for(key);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let tmp = path.with_extension(format!(
            "tmp{}",
            self.tmp_seq.fetch_add(1, Ordering::Relaxed)
        ));
        fs::write(&tmp, &payload)?;
        fs::rename(&tmp, &path)?;

        let stored = SystemTime::now();
        if let Ok(mut index) = self.index.lock() {
            if let Some((old, _)) = index.insert(path, (size, stored)) {
                self.bytes.fetch_sub(old, Ordering::Relaxed);
            }
            self.bytes.fetch_add(size, Ordering::Relaxed);
            // 超出上限：按写入时刻从旧到新删，直到回到上限
            while self.cfg.max_size > 0 && self.bytes.load(Ordering::Relaxed) > self.cfg.max_size {
                let oldest = index
                    .iter()
                    .min_by_key(|(_, (_, when))| *when)
                    .map(|(p, _)| p.clone());
                let Some(oldest) = oldest else { break };
                if let Some((old, _)) = index.remove(&oldest) {
                    let _ = fs::remove_file(&oldest);
                    self.bytes.fetch_sub(old, Ordering::Relaxed);
                }
            }
        }
        Ok(())
    }

    /// 删除一个键对应的落盘条目（`proxy_cache_purge` 用）。
    pub(crate) fn remove(&self, key: &str) -> bool {
        let (path, _) = self.cfg.path_for(key);
        let mut removed = false;
        if let Ok(mut index) = self.index.lock()
            && let Some((size, _)) = index.remove(&path)
        {
            self.bytes.fetch_sub(size, Ordering::Relaxed);
            removed = true;
        }
        if fs::remove_file(&path).is_ok() {
            removed = true;
        }
        removed
    }

    #[cfg(test)]
    pub(crate) fn current_bytes(&self) -> u64 {
        self.bytes.load(Ordering::Relaxed)
    }
}

/// 键 → (32 位十六进制文件名, 16 位校验哈希)。
fn key_hashes(key: &str) -> (String, String) {
    let a = fnv1a(0xcbf2_9ce4_8422_2325, key.as_bytes());
    let b = fnv1a(0x9ce4_8422_cbf2_2325, key.as_bytes());
    (format!("{a:016x}{b:016x}"), format!("{b:016x}"))
}

fn fnv1a(seed: u64, bytes: &[u8]) -> u64 {
    let mut h = seed;
    for b in bytes {
        h ^= u64::from(*b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

fn serialize(key: &str, entry: &Entry) -> io::Result<Vec<u8>> {
    let (_, verify) = key_hashes(key);
    let stored = unix_millis_of(entry.stored_at);
    let mut out = String::new();
    out.push_str(MAGIC);
    out.push('\n');
    out.push_str(&format!("status: {}\n", entry.status.as_u16()));
    out.push_str(&format!("ttl: {}\n", entry.ttl.as_secs()));
    out.push_str(&format!("stored: {stored}\n"));
    out.push_str(&format!("uses: {}\n", entry.uses));
    out.push_str(&format!("verify: {verify}\n"));
    if let Some(etag) = &entry.etag {
        write_meta(&mut out, "etag", etag)?;
    }
    if let Some(last_modified) = &entry.last_modified {
        write_meta(&mut out, "last-modified", last_modified)?;
    }
    for (name, value) in entry.headers.iter() {
        let value = String::from_utf8_lossy(value);
        if value.contains('\n') || value.contains('\r') {
            // 响应头值里不该有裸换行（上游解析器也会拒绝）；真出现了就放弃落盘，
            // 不写一个读不回来的条目。
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "响应头含换行，拒绝落盘",
            ));
        }
        out.push_str(&format!("h {}: {}\n", name.as_str(), value));
    }
    out.push('\n');
    let mut bytes = out.into_bytes();
    bytes.extend_from_slice(&entry.body);
    Ok(bytes)
}

fn write_meta(out: &mut String, name: &str, value: &str) -> io::Result<()> {
    if value.contains('\n') || value.contains('\r') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "元数据含换行，拒绝落盘",
        ));
    }
    out.push_str(&format!("{name}: {value}\n"));
    Ok(())
}

fn parse(bytes: &[u8]) -> Option<(Entry, String)> {
    let split = bytes.windows(2).position(|w| w == b"\n\n").map(|i| i + 1)?;
    let head = std::str::from_utf8(&bytes[..split]).ok()?;
    let body = bytes[split + 1..].to_vec();
    let mut lines = head.lines();
    if lines.next()? != MAGIC {
        return None;
    }
    let mut status = None;
    let mut ttl = None;
    let mut stored = None;
    let mut uses = 1u32;
    let mut verify = None;
    let mut etag = None;
    let mut last_modified = None;
    let mut headers = HeaderMap::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if let Some(rest) = line.strip_prefix("h ") {
            let (name, value) = rest.split_once(": ")?;
            headers.insert(name, value);
            continue;
        }
        let (name, value) = line.split_once(": ")?;
        match name {
            "status" => status = Some(value.parse::<u16>().ok()?),
            "ttl" => ttl = Some(Duration::from_secs(value.parse().ok()?)),
            "stored" => stored = Some(value.parse::<u64>().ok()?),
            "uses" => uses = value.parse().ok()?,
            "verify" => verify = Some(value.to_string()),
            "etag" => etag = Some(value.to_string()),
            "last-modified" => last_modified = Some(value.to_string()),
            _ => return None,
        }
    }
    let status = StatusCode::from_u16(status?);
    let stored_wall = UNIX_EPOCH + Duration::from_millis(stored?);
    let age = SystemTime::now()
        .duration_since(stored_wall)
        .unwrap_or_default();
    let stored_instant = Instant::now().checked_sub(age).unwrap_or_else(Instant::now);
    Some((
        Entry {
            status,
            headers,
            body,
            stored: stored_instant,
            stored_at: stored_wall,
            ttl: ttl?,
            etag,
            last_modified,
            uses,
        },
        verify?,
    ))
}

fn unix_millis_of(when: SystemTime) -> u64 {
    when.duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

/// 递归扫描缓存目录，重建索引。
fn scan_dir(
    root: &Path,
    dir: &Path,
    index: &mut HashMap<PathBuf, (u64, SystemTime)>,
    bytes: &mut u64,
) -> io::Result<()> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Ok(());
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        if meta.is_dir() {
            scan_dir(root, &path, index, bytes)?;
            continue;
        }
        // 半成品临时文件不属于索引，重启时直接清掉
        if path
            .extension()
            .is_some_and(|ext| ext.to_string_lossy().starts_with("tmp"))
        {
            let _ = fs::remove_file(&path);
            continue;
        }
        if !path.starts_with(root) {
            continue;
        }
        let size = meta.len();
        let when = meta.modified().unwrap_or(UNIX_EPOCH);
        index.insert(path, (size, when));
        *bytes += size;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp_root(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "xorevia-cache-{tag}-{}-{}",
            std::process::id(),
            std::time::UNIX_EPOCH.elapsed().unwrap().as_nanos()
        ));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    fn entry(body: &[u8], ttl: Duration) -> Entry {
        let mut headers = HeaderMap::new();
        headers.insert("content-type", "text/plain");
        Entry {
            status: StatusCode::OK,
            headers,
            body: body.to_vec(),
            stored: Instant::now(),
            stored_at: SystemTime::now(),
            ttl,
            etag: Some("\"abc\"".to_string()),
            last_modified: None,
            uses: 2,
        }
    }

    #[test]
    fn roundtrip_survives_a_new_store_instance() {
        let root = tmp_root("roundtrip");
        let mut cfg = DiskConfig::new(root.clone());
        cfg.levels = vec![1, 2];
        let store = DiskStore::open(cfg.clone()).expect("打开");
        store
            .store("k1", &entry(b"hello", Duration::from_secs(60)))
            .expect("落盘");

        // 新的实例（模拟进程重启）：内存索引为空，必须从磁盘读回来
        let reopened = DiskStore::open(cfg).expect("重开");
        let hit = reopened.load("k1").expect("重启后仍可命中");
        assert_eq!(hit.body, b"hello");
        assert_eq!(hit.status, StatusCode::OK);
        assert_eq!(hit.etag.as_deref(), Some("\"abc\""));
        assert_eq!(hit.uses, 2);
        assert_eq!(
            hit.headers.get("content-type").map(|v| v.to_vec()),
            Some(b"text/plain".to_vec())
        );
    }

    #[test]
    fn levels_shape_matches_nginx() {
        let cfg = DiskConfig {
            root: PathBuf::from("/cache"),
            levels: vec![1, 2],
            max_size: 0,
            inactive: Duration::ZERO,
        };
        let (path, verify) = cfg.path_for("some-key");
        let rel: Vec<usize> = path
            .strip_prefix("/cache")
            .expect("必须在 root 之内")
            .components()
            .map(|c| c.as_os_str().len())
            .collect();
        // 1 位 + 2 位 + 剩余 29 位（128 位哈希共 32 个十六进制字符）
        assert_eq!(rel, vec![1, 2, 29]);
        assert_eq!(verify.len(), 16);
    }

    #[test]
    fn max_size_evicts_oldest_until_under_the_cap() {
        let root = tmp_root("maxsize");
        let mut cfg = DiskConfig::new(root);
        cfg.max_size = 150; // 每条目约 110 字节，只装得下一条
        let store = DiskStore::open(cfg.clone()).expect("打开");
        store
            .store("old", &entry(b"aaaa", Duration::from_secs(60)))
            .expect("写第一条");
        std::thread::sleep(Duration::from_millis(10));
        store
            .store("new", &entry(b"bbbb", Duration::from_secs(60)))
            .expect("写第二条");
        assert!(store.load("old").is_none(), "超限时最旧的条目要被淘汰");
        assert!(store.load("new").is_some());
        assert!(store.current_bytes() <= cfg.max_size);
    }

    #[test]
    fn inactive_entries_are_purged_on_access() {
        let root = tmp_root("inactive");
        let mut cfg = DiskConfig::new(root);
        cfg.inactive = Duration::from_millis(1);
        let store = DiskStore::open(cfg).expect("打开");
        store
            .store("k", &entry(b"x", Duration::from_secs(60)))
            .expect("落盘");
        std::thread::sleep(Duration::from_millis(20));
        assert!(
            store.load("k").is_none(),
            "超过 inactive 应删除并视为未命中"
        );
    }

    #[test]
    fn hash_collision_is_treated_as_a_miss() {
        // 直接改文件里的 verify，模拟"文件名撞了、内容不是本键的"
        let root = tmp_root("collision");
        let cfg = DiskConfig::new(root.clone());
        let store = DiskStore::open(cfg.clone()).expect("打开");
        store
            .store("k", &entry(b"x", Duration::from_secs(60)))
            .expect("落盘");
        let (path, _) = cfg.path_for("k");
        let bytes = fs::read(&path).expect("读回");
        let text = String::from_utf8_lossy(&bytes);
        let tampered = text.replace("verify: ", "verify: 0");
        fs::write(&path, tampered.as_bytes()).expect("改写");
        assert!(store.load("k").is_none(), "校验哈希不符必须当作未命中");
    }
}
