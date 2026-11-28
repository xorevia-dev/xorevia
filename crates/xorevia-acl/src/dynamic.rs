//! 运行时动态名单（feature `dynamic-list`）：带 TTL 的临时封禁与解禁。
//!
//! 与静态规则的分工要清楚：静态规则是"部署时定好的策略"，动态名单是"运行期攒出来的状态"
//! （被限流/熔断判定为异常的来源，或运维手工拉黑）。它必须**有上界**——
//! 一个攻击者能在几秒内打出成千上万个源地址，无界的动态名单会变成放大器而不是防护。

use std::net::IpAddr;
use std::sync::{Mutex, RwLock};
use std::time::{Duration, Instant};

use crate::net::Cidr;

#[derive(Debug)]
struct Entry {
    cidr: Cidr,
    until: Instant,
}

/// 带过期时间的封禁表。
#[derive(Debug)]
pub struct DynamicList {
    entries: RwLock<Vec<Entry>>,
    /// 条目上界：满了先清过期，仍然满则拒绝写入（宁可漏封，不可无界增长）。
    max: usize,
    /// 被容量挤掉的写入次数（观测用，说明上界设小了）。
    rejected: Mutex<u64>,
}

impl DynamicList {
    pub fn new(max: usize) -> DynamicList {
        DynamicList {
            entries: RwLock::new(Vec::new()),
            max: max.max(1),
            rejected: Mutex::new(0),
        }
    }

    /// 封禁一个段，`ttl` 后自动失效。同一地址段重复封禁是**续期**而不是叠加条目。
    ///
    /// 返回 `false` 表示容量已满（先清过期仍腾不出位置），调用方应当据此告警。
    pub fn ban(&self, cidr: Cidr, ttl: Duration) -> bool {
        let until = Instant::now() + ttl;
        let mut guard = self.write();
        if let Some(existing) = guard.iter_mut().find(|e| e.cidr == cidr) {
            existing.until = until.max(existing.until);
            return true;
        }
        if guard.len() >= self.max {
            let now = Instant::now();
            guard.retain(|e| e.until > now);
            if guard.len() >= self.max {
                *self.count_rejected() += 1;
                return false;
            }
        }
        guard.push(Entry { cidr, until });
        true
    }

    fn count_rejected(&self) -> std::sync::MutexGuard<'_, u64> {
        // 中毒（持锁期间 panic）不该让防护层整个失效：取回内部值继续用
        self.rejected.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// 手工解禁某个段。返回是否确实删掉了条目。
    pub fn pardon(&self, cidr: &Cidr) -> bool {
        let mut guard = self.write();
        let before = guard.len();
        guard.retain(|e| &e.cidr != cidr);
        guard.len() != before
    }

    /// 该地址当前是否被封禁（顺带清理过期条目）。
    pub fn is_banned(&self, ip: IpAddr) -> bool {
        self.banned_at(ip, Instant::now())
    }

    /// 判定"某时刻"是否处于封禁中（测试注入时钟用，避免靠 sleep 赌时序）。
    pub fn banned_at(&self, ip: IpAddr, now: Instant) -> bool {
        let guard = self.read();
        guard.iter().any(|e| e.until > now && e.cidr.contains(ip))
    }

    /// 未过期条目数。
    pub fn len(&self) -> usize {
        let now = Instant::now();
        self.read().iter().filter(|e| e.until > now).count()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// 因容量满而被拒绝的写入次数。
    pub fn rejected_writes(&self) -> u64 {
        *self.rejected.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub fn clear(&self) {
        self.write().clear();
    }

    /// 当前条目快照（诊断/管理面板用，已过期的一律不返回）。
    pub fn snapshot(&self) -> Vec<(Cidr, Duration)> {
        let now = Instant::now();
        self.read()
            .iter()
            .filter(|e| e.until > now)
            .map(|e| (e.cidr, e.until - now))
            .collect()
    }

    fn write(&self) -> std::sync::RwLockWriteGuard<'_, Vec<Entry>> {
        self.entries.write().unwrap_or_else(|p| p.into_inner())
    }

    fn read(&self) -> std::sync::RwLockReadGuard<'_, Vec<Entry>> {
        self.entries.read().unwrap_or_else(|p| p.into_inner())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn cidr(s: &str) -> Cidr {
        Cidr::parse(s).expect("测试里的段应当合法")
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn ban_matches_the_segment_and_expires() {
        let l = DynamicList::new(8);
        assert!(l.ban(cidr("203.0.113.0/24"), Duration::from_secs(60)));
        assert!(l.is_banned(ip("203.0.113.7")));
        assert!(!l.is_banned(ip("203.0.114.7")));
        assert_eq!(l.len(), 1, "按真实时钟算还没到期，就该计入");

        // 用注入时钟判定过期，不靠 sleep 赌时序
        let later = Instant::now() + Duration::from_secs(120);
        assert!(!l.banned_at(ip("203.0.113.7"), later));
        assert!(l.banned_at(ip("203.0.113.7"), Instant::now()));

        // 真实到期后条目不再计入
        l.ban(cidr("198.51.100.0/24"), Duration::from_millis(1));
        std::thread::sleep(Duration::from_millis(10));
        assert!(!l.is_banned(ip("198.51.100.9")), "TTL 到了必须自动失效");
        assert_eq!(l.len(), 1, "只剩那条 60 秒的");
    }

    #[test]
    fn rebanning_extends_instead_of_stacking() {
        let l = DynamicList::new(8);
        l.ban(cidr("10.0.0.1/32"), Duration::from_secs(5));
        l.ban(cidr("10.0.0.1/32"), Duration::from_secs(90));
        assert_eq!(l.len(), 1, "同一地址段重复封禁必须只留一条");
        assert!(l.banned_at(ip("10.0.0.1"), Instant::now() + Duration::from_secs(30)));
    }

    #[test]
    fn pardon_removes_only_that_segment() {
        let l = DynamicList::new(8);
        l.ban(cidr("10.0.0.0/8"), Duration::from_secs(60));
        l.ban(cidr("192.168.0.0/16"), Duration::from_secs(60));
        assert!(l.pardon(&cidr("10.0.0.0/8")));
        assert!(!l.is_banned(ip("10.9.9.9")));
        assert!(l.is_banned(ip("192.168.1.1")));
        assert!(
            !l.pardon(&cidr("172.16.0.0/12")),
            "没封过的段不该谎报已解禁"
        );
    }

    #[test]
    fn bounded_under_pressure() {
        // 攻击场景：往死里塞。必须拒绝而不是无界增长，且拒绝次数可观测
        let l = DynamicList::new(4);
        for i in 0..8u8 {
            l.ban(cidr(&format!("10.0.{i}.0/24")), Duration::from_secs(60));
        }
        assert_eq!(l.len(), 4);
        assert_eq!(l.rejected_writes(), 4);

        // 全部过期后腾出位置
        let l = DynamicList::new(2);
        l.ban(cidr("1.1.1.1/32"), Duration::from_millis(1));
        l.ban(cidr("2.2.2.2/32"), Duration::from_millis(1));
        std::thread::sleep(Duration::from_millis(5));
        assert!(
            l.ban(cidr("3.3.3.3/32"), Duration::from_secs(60)),
            "过期条目必须被回收"
        );
        assert_eq!(l.len(), 1);
    }

    #[test]
    fn snapshot_reports_remaining_lease() {
        let l = DynamicList::new(4);
        l.ban(cidr("10.1.2.3/32"), Duration::from_secs(30));
        let snap = l.snapshot();
        assert_eq!(snap.len(), 1);
        assert_eq!(snap[0].0.addr, IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3)));
        assert!(snap[0].1 > Duration::ZERO && snap[0].1 <= Duration::from_secs(30));
        l.clear();
        assert!(l.snapshot().is_empty());
    }
}
