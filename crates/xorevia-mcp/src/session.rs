//! `Mcp-Session-Id` 会话表：每个 `Mcp` 实例独享、带 TTL 与硬容量上限。
//!
//! 会话 ID 用 OS CSPRNG（getrandom）生成 128 位，编码为 32 个小写 hex 字符。
//! 表属于单个 MCP 服务端而不是进程全局单例：不同宿主/不同令牌的服务互不占用
//! 会话名额，容量也能在实例构造时明确限定。TTL 到期必须失效而非续命。
//!
//! 端点本身回环-only + Host/Origin + Bearer（见 lib.rs 守卫），ID 不承担鉴权职责；
//! 不可预测性仍属于纵深防御，不能用"时间 + pid + 计数器"替代系统熵。

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// 单个 MCP 实例的默认会话上限。
pub const DEFAULT_MAX_SESSIONS: usize = 1024;
/// 容量配置的绝对上限，防止宿主误把上限写成近乎无穷大而重新引入内存耗尽。
pub const MAX_SESSIONS_LIMIT: usize = 65_536;

struct Session {
    last_seen: Instant,
    created: Instant,
}

struct Table {
    map: HashMap<String, Session>,
}

/// 会话绝对寿命：持续活动只能延长空闲 TTL，不能让泄露的 ID 永久有效。
const ABSOLUTE_TTL: Duration = Duration::from_secs(7 * 24 * 60 * 60);

/// 可克隆共享的会话表；克隆 `Mcp` 时仍指向同一张表。
#[derive(Clone)]
pub struct SessionTable {
    max_sessions: usize,
    inner: Arc<Mutex<Table>>,
}

impl SessionTable {
    /// 创建会话表；容量必须是 `1..=MAX_SESSIONS_LIMIT`。
    pub fn new(max_sessions: usize) -> SessionTable {
        assert!(
            (1..=MAX_SESSIONS_LIMIT).contains(&max_sessions),
            "MCP max_sessions must be in 1..={MAX_SESSIONS_LIMIT}"
        );
        SessionTable {
            max_sessions,
            inner: Arc::new(Mutex::new(Table {
                map: HashMap::new(),
            })),
        }
    }

    /// 颁发一个新会话 ID 并登记；顺手清理过期项。
    ///
    /// 返回 `None` 表示清理后仍达到容量上限，调用方应以 503 拒绝本次 initialize，
    /// 不能覆盖旧会话或无限扩张。拿不到系统熵直接 panic，绝不降级到可预测 ID。
    pub fn create(&self, ttl: Duration) -> Option<String> {
        let now = Instant::now();
        loop {
            let mut bytes = [0u8; 16];
            getrandom::fill(&mut bytes).expect("OS CSPRNG 不可用");
            let mut id = String::with_capacity(32);
            for b in bytes {
                push_hex_byte(b, &mut id);
            }
            let mut table = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            table.map.retain(|_, session| {
                now.duration_since(session.last_seen) < ttl
                    && now.duration_since(session.created) < ABSOLUTE_TTL
            });
            if table.map.len() >= self.max_sessions {
                return None;
            }
            // CSPRNG 碰撞概率极低，但真碰撞时不能覆盖已有会话。
            if table.map.contains_key(&id) {
                continue;
            }
            table.map.insert(
                id.clone(),
                Session {
                    last_seen: now,
                    created: now,
                },
            );
            return Some(id);
        }
    }

    /// 校验会话：存在且未过期则刷新最近访问时间并返回 true。
    pub fn validate(&self, id: &str, ttl: Duration) -> bool {
        let now = Instant::now();
        let mut table = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        match table.map.get_mut(id) {
            Some(session)
                if now.duration_since(session.last_seen) < ttl
                    && now.duration_since(session.created) < ABSOLUTE_TTL =>
            {
                session.last_seen = now;
                true
            }
            Some(_) => {
                table.map.remove(id);
                false
            }
            None => false,
        }
    }

    /// 客户端显式终止（DELETE）：存在则移除并返回 true。
    pub fn terminate(&self, id: &str) -> bool {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .map
            .remove(id)
            .is_some()
    }
}

/// 一个字节编码成两个小写 hex 字符（维持历史 32 字符会话头格式）。
fn push_hex_byte(b: u8, out: &mut String) {
    const ALPHABET: &[u8; 16] = b"0123456789abcdef";
    out.push(ALPHABET[(b >> 4) as usize] as char);
    out.push(ALPHABET[(b & 0x0f) as usize] as char);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn created_ids_are_unique_and_validate_within_ttl() {
        let table = SessionTable::new(4);
        let ttl = Duration::from_secs(60);
        let a = table.create(ttl).unwrap();
        let b = table.create(ttl).unwrap();
        assert_ne!(a, b);
        assert_eq!(a.len(), 32);
        assert!(table.validate(&a, ttl));
        assert!(table.validate(&b, ttl));
    }

    #[test]
    fn capacity_is_enforced_without_overwriting_sessions() {
        let table = SessionTable::new(2);
        let ttl = Duration::from_secs(60);
        let a = table.create(ttl).unwrap();
        let b = table.create(ttl).unwrap();
        assert!(table.create(ttl).is_none(), "满载后必须拒绝而非覆盖");
        assert!(table.validate(&a, ttl));
        assert!(table.validate(&b, ttl));
        assert!(table.terminate(&a));
        assert!(table.create(ttl).is_some(), "删除后应释放名额");
    }

    #[test]
    fn expired_sessions_fail_closed_and_are_dropped() {
        let table = SessionTable::new(1);
        let id = table.create(Duration::from_secs(60)).unwrap();
        // TTL=0：任何 elapsed >= 0 都视为过期 → 立即失效并从表里移除
        assert!(!table.validate(&id, Duration::ZERO));
        assert!(
            !table.validate(&id, Duration::from_secs(60)),
            "已移除的会话不得复活"
        );
        assert!(
            table.create(Duration::from_secs(60)).is_some(),
            "过期项应释放名额"
        );
    }

    #[test]
    fn absolute_ttl_cannot_be_extended_by_activity() {
        let table = SessionTable::new(1);
        let id = table.create(Duration::from_secs(60)).unwrap();
        {
            let mut inner = table.inner.lock().unwrap();
            let session = inner.map.get_mut(&id).unwrap();
            session.created = Instant::now() - ABSOLUTE_TTL - Duration::from_secs(1);
            session.last_seen = Instant::now();
        }
        assert!(
            !table.validate(&id, Duration::from_secs(60)),
            "持续活动不能越过绝对寿命"
        );
    }

    #[test]
    fn terminate_removes_the_session() {
        let table = SessionTable::new(1);
        let id = table.create(Duration::from_secs(60)).unwrap();
        assert!(table.terminate(&id));
        assert!(!table.terminate(&id));
        assert!(!table.validate(&id, Duration::from_secs(60)));
    }

    #[test]
    #[should_panic(expected = "max_sessions")]
    fn zero_capacity_is_a_configuration_error() {
        let _ = SessionTable::new(0);
    }

    #[test]
    fn excessive_capacity_is_a_configuration_error() {
        let result = std::panic::catch_unwind(|| {
            let _ = SessionTable::new(MAX_SESSIONS_LIMIT + 1);
        });
        assert!(result.is_err(), "会话上限不能被配置成近乎无穷大");
    }
}
