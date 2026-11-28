//! stream 级 `allow` / `deny`：有序规则 + 默认放行。
//!
//! nginx 的语义是**先命中先生效**，没有"后写的覆盖前面"；`all` 是通配。
//! 这里复用 `xorevia-acl::net::Cidr` 的匹配口径（族隔离、v4-mapped 还原、前缀不钳位），
//! 只把"HTTP 中间件"那层换成四层连接的同步判定。

use std::net::IpAddr;

use xorevia_acl::net::Cidr;
use xorevia_core::error::{AppError, Result};

/// 规则动作。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccessAction {
    Allow,
    Deny,
}

/// 一条规则的匹配范围。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AccessScope {
    /// `all`
    All,
    /// 单个 CIDR / 单地址
    Cidr(Cidr),
}

impl AccessScope {
    fn parse(input: &str) -> Result<AccessScope> {
        if input.trim().eq_ignore_ascii_case("all") {
            return Ok(AccessScope::All);
        }
        Cidr::parse(input.trim())
            .map(AccessScope::Cidr)
            .map_err(|e| AppError::Internal(format!("allow/deny 规则非法（{input}）: {e}")))
    }

    fn matches(&self, ip: IpAddr) -> bool {
        match self {
            AccessScope::All => true,
            AccessScope::Cidr(c) => c.contains(ip),
        }
    }
}

/// 一条规则。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccessRule {
    pub action: AccessAction,
    pub scope: AccessScope,
}

/// 有序访问控制表。
#[derive(Clone, Debug)]
pub struct AccessList {
    rules: Vec<AccessRule>,
    /// 全部未命中时的结论（nginx 默认放行）
    default: AccessAction,
}

impl Default for AccessList {
    fn default() -> AccessList {
        AccessList {
            rules: Vec::new(),
            default: AccessAction::Allow,
        }
    }
}

impl AccessList {
    pub fn new() -> AccessList {
        AccessList::default()
    }

    /// `allow <cidr|all>;`
    pub fn allow(mut self, scope: &str) -> Result<AccessList> {
        self.rules.push(AccessRule {
            action: AccessAction::Allow,
            scope: AccessScope::parse(scope)?,
        });
        Ok(self)
    }

    /// `deny <cidr|all>;`
    pub fn deny(mut self, scope: &str) -> Result<AccessList> {
        self.rules.push(AccessRule {
            action: AccessAction::Deny,
            scope: AccessScope::parse(scope)?,
        });
        Ok(self)
    }

    /// 改默认结论（`deny` 未命中 / `satisfy` 场景用；nginx 默认 allow）。
    pub fn default_action(mut self, action: AccessAction) -> AccessList {
        self.default = action;
        self
    }

    /// 判定：第一条命中的规则决定结论。
    pub fn check(&self, ip: IpAddr) -> AccessAction {
        self.rules
            .iter()
            .find(|r| r.scope.matches(ip))
            .map(|r| r.action)
            .unwrap_or(self.default)
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    pub fn rules(&self) -> &[AccessRule] {
        &self.rules
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn first_match_wins_like_nginx() {
        let list = AccessList::new()
            .deny("10.0.0.0/8")
            .unwrap()
            .allow("10.1.0.0/16")
            .unwrap();
        // 先写的 deny 覆盖后面的 allow（与 nginx 顺序语义一致）
        assert_eq!(list.check(ip("10.1.2.3")), AccessAction::Deny);
        assert_eq!(list.check(ip("192.168.1.1")), AccessAction::Allow);
    }

    #[test]
    fn all_matches_both_families() {
        let list = AccessList::new().deny("all").unwrap();
        assert_eq!(list.check(ip("1.2.3.4")), AccessAction::Deny);
        assert_eq!(list.check(ip("2001:db8::1")), AccessAction::Deny);
    }

    #[test]
    fn default_action_is_allow_without_rules() {
        assert_eq!(AccessList::new().check(ip("8.8.8.8")), AccessAction::Allow);
    }

    #[test]
    fn deny_by_default_when_configured() {
        let list = AccessList::new().default_action(AccessAction::Deny);
        assert_eq!(list.check(ip("8.8.8.8")), AccessAction::Deny);

        let list = AccessList::new()
            .allow("192.0.2.0/24")
            .unwrap()
            .default_action(AccessAction::Deny);
        assert_eq!(list.check(ip("192.0.2.7")), AccessAction::Allow);
        assert_eq!(list.check(ip("198.51.100.7")), AccessAction::Deny);
    }

    #[test]
    fn malformed_rule_is_a_build_error() {
        // 前缀长度越界绝不能静默收敛成单地址
        assert!(AccessList::new().deny("10.0.0.0/777").is_err());
    }

    #[test]
    fn v4_mapped_is_normalized_by_the_shared_cidr() {
        let list = AccessList::new().deny("10.0.0.0/8").unwrap();
        assert_eq!(list.check(ip("::ffff:10.0.0.1")), AccessAction::Deny);
        assert_eq!(list.check(ip("2001:db8::1")), AccessAction::Allow);
    }

    #[test]
    fn ipv4_scope_never_matches_ipv6() {
        let list = AccessList::new().deny("0.0.0.0/0").unwrap();
        assert_eq!(list.check(ip("1.2.3.4")), AccessAction::Deny);
        assert_eq!(list.check(ip("2001:db8::1")), AccessAction::Allow);
        let _ = Ipv4Addr::new(0, 0, 0, 0);
    }
}
