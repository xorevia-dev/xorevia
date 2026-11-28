//! 连接数限制（对齐 nginx `limit_conn` 的语义，邮件侧先行实现）。
//!
//! nginx 的 `limit_conn` 属于 `stream` 模块，mail 模块本身没有等价指令；
//! 本仓 stream 组件尚未落地，所以先在 mail 内实现一套"按 IP / 全局在途连接数"
//! 的限制器，配置与计数口径按 stream 的 `limit_conn` 设计：
//!
//! - 计数单位是**在途会话**（连接建立即 +1，连接任务结束 -1）；
//! - 超限时**不静默断开**：先按协议回一条拒绝响应再关闭，便于客户端/运维定位；
//! - 计数在 `accept` 之后、协议对话之前判定，与 nginx stream 的 `limit_conn`
//!   （在 preread 前生效）一致，避免"先握手再拒绝"的资源浪费。
//!
//! 将来 stream 组件落地时，这里的 [`MailLimits`] + 计数结构可直接提取成共享模块；
//! 现在只做 mail 内闭环，不去改 http/stream 侧代码（本轮范围纪律）。

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

use crate::config::MailProtocol;

/// 限制配置。`None` 表示不限制。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MailLimits {
    /// 全局在途会话上限
    pub max_connections: Option<usize>,
    /// 单个客户端 IP 的在途会话上限
    pub max_connections_per_ip: Option<usize>,
}

impl MailLimits {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn max_connections(mut self, limit: usize) -> Self {
        self.max_connections = Some(limit);
        self
    }

    pub fn max_connections_per_ip(mut self, limit: usize) -> Self {
        self.max_connections_per_ip = Some(limit);
        self
    }
}

#[derive(Default)]
struct Counts {
    total: usize,
    per_ip: HashMap<IpAddr, usize>,
}

/// 运行期限制器（一个 `MailService` 共用一个）。
pub(crate) struct Limiter {
    limits: MailLimits,
    counts: Mutex<Counts>,
}

impl Limiter {
    pub(crate) fn new(limits: MailLimits) -> Arc<Self> {
        Arc::new(Limiter {
            limits,
            counts: Mutex::new(Counts::default()),
        })
    }

    /// 尝试占用一个名额；超限返回 `None`。
    pub(crate) fn acquire(self: &Arc<Self>, ip: IpAddr) -> Option<LimitGuard> {
        let mut counts = self.counts.lock().unwrap_or_else(|e| e.into_inner());

        if let Some(max) = self.limits.max_connections
            && counts.total >= max
        {
            return None;
        }
        let current = counts.per_ip.get(&ip).copied().unwrap_or(0);
        if let Some(max) = self.limits.max_connections_per_ip
            && current >= max
        {
            return None;
        }

        counts.total += 1;
        *counts.per_ip.entry(ip).or_insert(0) += 1;
        Some(LimitGuard {
            limiter: Arc::clone(self),
            ip,
        })
    }
}

/// RAII 名额：会话任务结束时自动归还。
pub(crate) struct LimitGuard {
    limiter: Arc<Limiter>,
    ip: IpAddr,
}

impl Drop for LimitGuard {
    fn drop(&mut self) {
        let mut counts = self
            .limiter
            .counts
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        counts.total = counts.total.saturating_sub(1);
        if let Some(n) = counts.per_ip.get_mut(&self.ip) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                counts.per_ip.remove(&self.ip);
            }
        }
    }
}

/// 超限时回给客户端的协议级拒绝行（不含换行以外内容，防注入）。
pub(crate) fn rejection_line(protocol: MailProtocol) -> &'static str {
    match protocol {
        MailProtocol::Smtp => "421 4.7.0 Too many connections\r\n",
        MailProtocol::Pop3 => "-ERR [SYS/PERM] Too many connections\r\n",
        MailProtocol::Imap => "* BYE Too many connections\r\n",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn per_ip_limit_counts_and_releases() {
        let limiter = Limiter::new(MailLimits::new().max_connections_per_ip(1));
        let ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let guard = limiter.acquire(ip);
        assert!(guard.is_some());
        assert!(limiter.acquire(ip).is_none(), "同 IP 第二个连接应被拒绝");
        assert!(
            limiter
                .acquire(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)))
                .is_some()
        );
        drop(guard);
        assert!(limiter.acquire(ip).is_some(), "归还后应能重新占用");
    }

    #[test]
    fn total_limit() {
        let limiter = Limiter::new(MailLimits::new().max_connections(2));
        let a = limiter.acquire(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let b = limiter.acquire(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)));
        assert!(a.is_some() && b.is_some());
        assert!(
            limiter
                .acquire(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3)))
                .is_none()
        );
    }
}
