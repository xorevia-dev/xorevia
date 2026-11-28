//! 地址与网段判定：IPv4 / IPv6 的 CIDR 匹配。
//!
//! 手写而非引入 `ipnetwork` 之类的 crate：CIDR 的语义就是"高位相同"，
//! 用 `u32`/`u128` 掩码比较即可，而且必须自己掌控两件事：
//!
//! - **族必须隔离**：v4 规则绝不匹配 v6 地址（反之亦然），否则会误放行；
//! - **v4-mapped 必须先还原**：双栈 socket 交上来的常是 `::ffff:10.0.0.1`，
//!   不还原就会让一条写给内网的 v4 规则形同虚设。还原之后前缀上限也要跟着按 v4 算，
//!   否则 `::ffff:0:0/96` 这类写法会留下一个 96 位的 v4 段，移位直接下溢。

use std::fmt;
use std::net::IpAddr;

use xorevia_core::util::addr::{bit_width, normalize_mapped, parse_ip_token};

use crate::error::{AclError, Result};

/// 一个地址段。`addr` 是用户写的地址（不必是网络号），匹配时只看高 `bits` 位。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cidr {
    pub addr: IpAddr,
    pub bits: u8,
}

impl Cidr {
    /// 单地址（v4 → `/32`，v6 → `/128`）。
    pub fn host(addr: IpAddr) -> Cidr {
        let addr = normalize_mapped(addr);
        let bits = bit_width(&addr);
        Cidr { addr, bits }
    }

    /// 解析 `10.0.0.0/8`、`::1`、`[2001:db8::1]/128`；省略前缀长度即单地址。
    ///
    /// 输入接受方括号写法与尾随 `%zone`（与全仓共用同一个地址解析器，见
    /// `xorevia_core::util::addr`），但**前缀长度绝不钳位**：`/77777` 必须是错误，
    /// 静默收敛成 `/128` 会让一条本意覆盖整段的黑名单只盖住一个地址。
    pub fn parse(input: &str) -> Result<Cidr> {
        let (ip_part, bits_part) = match input.split_once('/') {
            Some((a, b)) => (a, Some(b.trim())),
            None => (input, None),
        };
        let addr = match parse_ip_token(ip_part) {
            Some(a) => a,
            None => {
                return Err(AclError::format(
                    input,
                    "地址部分不是合法的 IPv4/IPv6 字面量（IPv6 需要整段地址，不能带端口）",
                ));
            }
        };
        let max = bit_width(&addr);
        let bits: u8 = match bits_part {
            None => max,
            Some(b) => {
                if b.is_empty() || !b.bytes().all(|c| c.is_ascii_digit()) {
                    return Err(AclError::format(input, "前缀长度必须是十进制数字"));
                }
                let v: u32 = b
                    .parse()
                    .map_err(|_| AclError::format(input, "前缀长度超出可表示范围"))?;
                if v > u32::from(max) {
                    return Err(AclError::format(
                        input,
                        &format!("前缀长度 {v} 超出该协议上限 {max}"),
                    ));
                }
                v as u8
            }
        };
        Ok(Cidr { addr, bits })
    }

    /// 该段能容纳的地址数上界（容量预算用；`/0` 给满值）。
    pub fn capacity(&self) -> u128 {
        let host_bits = u32::from(bit_width(&self.addr)) - u32::from(self.bits);
        if host_bits >= 128 {
            u128::MAX
        } else {
            1u128 << host_bits
        }
    }

    /// 判定 `ip` 是否落在段内。
    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = normalize_mapped(ip);
        if ip.is_ipv4() != self.addr.is_ipv4() {
            return false; // 族不同一律不匹配，`0.0.0.0/0` 也不许吃掉 v6
        }
        if self.bits == 0 {
            return true;
        }
        let shift = u32::from(bit_width(&self.addr)) - u32::from(self.bits);
        (to_bits(self.addr) >> shift) == (to_bits(ip) >> shift)
    }
}

impl fmt::Display for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // v6 必须带括号输出：`2001:db8::1/32` 里的冒号会让 `/` 前的主机边界含糊
        match self.addr {
            IpAddr::V4(v4) => write!(f, "{v4}/{}", self.bits),
            IpAddr::V6(v6) => write!(f, "[{v6}]/{}", self.bits),
        }
    }
}

fn to_bits(ip: IpAddr) -> u128 {
    match ip {
        IpAddr::V4(v4) => u128::from(u32::from(v4)),
        IpAddr::V6(v6) => v6
            .segments()
            .into_iter()
            .fold(0u128, |acc, s| (acc << 16) | u128::from(s)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn parses_hosts_and_networks() {
        let c = Cidr::parse("203.0.113.9").unwrap();
        assert_eq!(
            (c.addr, c.bits),
            (IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)), 32)
        );
        assert_eq!(Cidr::parse("10.0.0.0/8").unwrap().bits, 8);
        assert_eq!(Cidr::parse("::1").unwrap().bits, 128);
        let c = Cidr::parse("2001:db8::/32").unwrap();
        assert_eq!(c.bits, 32);
        assert_eq!(c.capacity(), 1u128 << 96);
        assert_eq!(Cidr::parse("1.2.3.4/0").unwrap().capacity(), 1u128 << 32);
    }

    #[test]
    fn rejects_malformed_and_out_of_range() {
        for bad in [
            "",
            "   ",
            "/8",
            "10.0.0.0/33",
            "::1/129",
            "10.0.0.0/x",
            "10.0.0.0/-1",
            "10.0.0.0/",
            "10.0.0.0/99999",
            "999.1.1.1",
        ] {
            assert!(Cidr::parse(bad).is_err(), "{bad} 应当被拒绝");
        }
    }

    #[test]
    fn prefix_contains_boundaries() {
        let net = Cidr::parse("10.20.0.0/16").unwrap();
        assert!(net.contains(IpAddr::V4(Ipv4Addr::new(10, 20, 0, 0))));
        assert!(net.contains(IpAddr::V4(Ipv4Addr::new(10, 20, 255, 255))));
        assert!(!net.contains(IpAddr::V4(Ipv4Addr::new(10, 21, 0, 0))));
        assert!(!net.contains(IpAddr::V4(Ipv4Addr::new(9, 20, 0, 0))));

        // 运维常直接写主机地址而不是网络号：10.20.30.40/16 必须按 /16 生效
        let sloppy = Cidr::parse("10.20.30.40/16").unwrap();
        assert!(sloppy.contains(IpAddr::V4(Ipv4Addr::new(10, 20, 7, 7))));
        assert!(!sloppy.contains(IpAddr::V4(Ipv4Addr::new(10, 21, 7, 7))));

        let v6 = Cidr::parse("2001:db8::/32").unwrap();
        assert!(v6.contains("2001:0db8:ffff::1".parse().unwrap()));
        assert!(!v6.contains("2001:dc00::1".parse().unwrap()));
    }

    #[test]
    fn catch_all_segments_match_only_their_family() {
        let any4 = Cidr::parse("0.0.0.0/0").unwrap();
        let any6 = Cidr::parse("::/0").unwrap();
        let v4: IpAddr = "1.2.3.4".parse().unwrap();
        let v6: IpAddr = "2001:db8::1".parse().unwrap();
        assert!(any4.contains(v4) && any6.contains(v6));
        assert!(
            !any4.contains(v6) && !any6.contains(v4),
            "v4 段绝不能匹配 v6 地址"
        );
    }

    #[test]
    fn v4_mapped_v6_is_normalized() {
        // 双栈 socket 常交出 ::ffff:10.1.2.3，不还原就会让内网 v4 规则形同虚设
        let net = Cidr::parse("10.0.0.0/8").unwrap();
        let mapped: IpAddr = "::ffff:10.1.2.3".parse().unwrap();
        assert_eq!(
            normalize_mapped(mapped),
            IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3))
        );
        assert!(net.contains(mapped));

        let host = Cidr::parse("::ffff:10.1.2.3").unwrap();
        assert_eq!(host.addr, IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3)));
        assert_eq!(host.bits, 32, "还原后按 v4 补满 /32");

        // 还原之后 96 位对 v4 是非法长度，必须拒绝而不是留下一个会下溢的段
        assert!(Cidr::parse("::ffff:0:0/96").is_err());
    }

    #[test]
    fn prefix_length_is_never_silently_clamped() {
        // /77777 若被钳成 /128，一条本意覆盖整段的黑名单就只盖住一个地址：
        // 这种"看起来配上了"的静默降级比报错危险得多
        let e = Cidr::parse("2001:db8::/77777").expect_err("必须报错");
        assert!(e.to_string().contains("77777"), "{e}");
        assert!(Cidr::parse("10.0.0.0/77777").is_err());
        assert!(Cidr::parse("10.0.0.0/32").is_ok());
        assert_eq!(Cidr::parse("::1/128").unwrap().bits, 128);
    }

    #[test]
    fn bracketed_ipv6_and_zone_are_accepted_in_rules() {
        // 运维在配置里写 `[2001:db8::1]/128` 是自然写法，过去会被拒
        assert_eq!(
            Cidr::parse("[2001:db8::1]/128").unwrap(),
            Cidr::parse("2001:db8::1/128").unwrap()
        );
        let link = Cidr::parse("fe80::1%eth0/128").unwrap();
        assert_eq!(link.addr, "fe80::1".parse::<IpAddr>().unwrap());
        assert!(link.contains("fe80::1".parse().unwrap()));
        // 带端口不是地址，必须拒绝
        assert!(Cidr::parse("[::1]:8080/128").is_err());
    }

    #[test]
    fn host_and_display_round_trip() {
        let c = Cidr::host("192.168.5.5".parse().unwrap());
        assert_eq!(c.to_string(), "192.168.5.5/32");
        assert_eq!(Cidr::parse(&c.to_string()).unwrap(), c);

        // v6 输出必须带括号，否则冒号会让主机与长度的边界含糊
        let c = Cidr::host("fe80::1".parse().unwrap());
        assert_eq!(c.to_string(), "[fe80::1]/128");
        assert_eq!(Cidr::parse(&c.to_string()).unwrap(), c);
    }
}
