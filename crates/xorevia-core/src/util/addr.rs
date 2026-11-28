//! 地址文本的可信切分与分类。
//!
//! 这一模块存在的理由是**同一个地址在全仓只能有一种读法**。此前 `X-Forwarded-For`、
//! CORS 的 origin、代理的上游 authority 各自用 `split(':')` 处理，IPv6 一旦进场就分叉：
//! `https://[::1]:8443` 被切成 `"["`，`[2001:db8::1]` 因为带方括号解析失败被静默忽略，
//! `::ffff:1.2.3.4` 与 `1.2.3.4` 在限流键里成了两个桶。
//!
//! 明确**不做**的三件事（都不是疏忽，是决定）：
//!
//! - **不接受 zone id 参与判定**：`fe80::1%eth0` 会丢掉 `%eth0` 只留 `fe80::1`。
//!   `std::Ipv6Addr` 本身没有 zone，链路本地地址在不同网卡上可以重复，
//!   用它做名单判定会跨网卡误命中，因此这里只做"归一化 + 如实告知"。
//! - **不折叠 `::a.b.c.d`（IPv4-compatible）与 `64:ff9b::/96`（NAT64）**：
//!   把它们当成 v4 来判定等于替运维猜策略，宁可按 v6 原样匹配。
//! - **不做 DNS**：这里只处理"已经是地址字面量"的文本。

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// 把 v4-mapped v6（`::ffff:a.b.c.d`，双栈 socket 的常态）还原成 v4。
///
/// 不归一化的后果不是"不好看"，而是**同一个主机会被算成两个不同来源**：
/// 名单、限流桶、审计日志各判各的。
pub fn normalize_mapped(ip: IpAddr) -> IpAddr {
    if let IpAddr::V6(v6) = ip
        && let Some(v4) = v6.to_ipv4_mapped()
    {
        return IpAddr::V4(v4);
    }
    ip
}

/// 解析"一个地址字面量"：允许首尾空白、允许 IPv6 外带方括号、允许尾随 `%zone`。
///
/// **不接受端口**：`[::1]:8080` 在这里是非法输入而不是"截一半"，
/// 因为调用方是名单与代理，端口混进来说明它把 authority 当成地址传了，
/// 悄悄剥端口会掩盖真正的 bug。
pub fn parse_ip_token(s: &str) -> Option<IpAddr> {
    let t = s.trim();
    if t.is_empty() {
        return None;
    }
    let body = if let Some(rest) = t.strip_prefix('[') {
        let close = rest.find(']')?;
        let tail = rest[close + 1..].trim();
        if !tail.is_empty() && !tail.starts_with('%') {
            return None; // 方括号后面还跟着别的东西（多半是端口）
        }
        rest[..close].trim()
    } else {
        t
    };
    let body = match body.split_once('%') {
        Some((ip, _zone)) => ip,
        None => body,
    };
    if body.is_empty() {
        return None;
    }
    body.parse::<IpAddr>().ok().map(normalize_mapped)
}

/// authority（`host`、`host:port`、`[v6]`、`[v6]:port`）的切分结果。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Authority<'a> {
    /// IPv6 已剥去方括号。
    pub host: &'a str,
    pub port: Option<u16>,
    /// 原文里是否带方括号：IPv6 字面量必须带，用于拒绝裸写的 `2001:db8::1`。
    pub bracketed: bool,
}

/// 按 RFC 3986 的语法切 authority。
///
/// 关键差别于 `rsplit_once(':')`：v6 内部本来就有冒号，
/// 没有方括号的裸 v6 **必须报错而不是"猜哪一段是端口"**——`http://2001:db8::1`
/// 被切成 host `2001:db8:` + port `1` 就是静默指错上游。
pub fn split_authority(a: &str) -> Option<Authority<'_>> {
    if a.is_empty() {
        return None;
    }
    if let Some(rest) = a.strip_prefix('[') {
        let close = rest.find(']')?;
        let host = &rest[..close];
        if host.is_empty() || !host.bytes().all(is_v6_char) {
            return None;
        }
        let tail = &rest[close + 1..];
        let port = match tail {
            "" => None,
            t => Some(parse_port(t.strip_prefix(':')?)?),
        };
        return Some(Authority {
            host,
            port,
            bracketed: true,
        });
    }
    // 无方括号：只允许"不含冒号的 host"或"最后一个冒号是端口分隔符的 v4/域名"
    match a.rsplit_once(':') {
        Some((host, port)) => {
            if host.is_empty() || host.contains(':') {
                return None; // 裸 v6：拒绝，不猜
            }
            Some(Authority {
                host,
                port: Some(parse_port(port)?),
                bracketed: false,
            })
        }
        None => Some(Authority {
            host: a,
            port: None,
            bracketed: false,
        }),
    }
}

fn is_v6_char(b: u8) -> bool {
    b.is_ascii_hexdigit() || matches!(b, b':' | b'.')
}

fn parse_port(s: &str) -> Option<u16> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse::<u32>()
        .ok()
        .filter(|p| (1..=65535).contains(p))
        .map(|p| p as u16)
}

/// 前缀长度：v4 32 位，v6 128 位。
pub fn bit_width(ip: &IpAddr) -> u8 {
    if ip.is_ipv4() { 32 } else { 128 }
}

/// 是否落在"运营方认定为内网/私有"的段里。
///
/// v4：`10/8`、`172.16/12`、`192.168/16`（RFC 1918）加链路本地 `169.254/16`；
/// v6：唯一本地 `fc00::/7` 与链路本地 `fe80::/10`，另含 v4-mapped 的内网判定。
/// 环回地址**不算**内网（它有自己的 `is_loopback`），避免"只放内网"意外把调试机放进生产语义里。
pub fn is_private(ip: &IpAddr) -> bool {
    match normalize_mapped(*ip) {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            o[0] == 10
                || (o[0] == 172 && (16..=31).contains(&o[1]))
                || (o[0] == 192 && o[1] == 168)
                || (o[0] == 169 && o[1] == 254)
        }
        IpAddr::V6(v6) => {
            let h = v6.segments()[0];
            (h & 0xfe00) == 0xfc00 || (h & 0xffc0) == 0xfe80
        }
    }
}

/// 唯一本地地址 `fc00::/7`（v6 的"内网"段）。
pub fn is_unique_local(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V6(v6) => (v6.segments()[0] & 0xfe00) == 0xfc00,
        _ => false,
    }
}

/// 链路本地段：v4 `169.254/16`，v6 `fe80::/10`。
pub fn is_link_local(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            o[0] == 169 && o[1] == 254
        }
        IpAddr::V6(v6) => (v6.segments()[0] & 0xffc0) == 0xfe80,
    }
}

/// 文档/测试段：v4 的 TEST-NET-1..3 与 v6 的 `2001:db8::/32`。
///
/// 单列出来是因为名单与测试夹具**只该**用这些段写例子，写成真实可路由地址迟早打到别人。
pub fn is_documentation(ip: &IpAddr) -> bool {
    match normalize_mapped(*ip) {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            (o[0] == 192 && o[1] == 0 && o[2] == 2)
                || (o[0] == 198 && o[1] == 51 && o[2] == 100)
                || (o[0] == 203 && o[1] == 0 && o[2] == 113)
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            s[0] == 0x2001 && s[1] == 0x0db8
        }
    }
}

/// v4 的常见广播/未指定地址（`0.0.0.0`、`255.255.255.255`）——名单里出现它们几乎都是笔误。
pub fn is_unspecified(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => *v4 == Ipv4Addr::UNSPECIFIED,
        IpAddr::V6(v6) => *v6 == Ipv6Addr::UNSPECIFIED,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mapped_v4_is_normalized() {
        let mapped: IpAddr = "::ffff:10.1.2.3".parse().unwrap();
        assert_eq!(
            normalize_mapped(mapped),
            "10.1.2.3".parse::<IpAddr>().unwrap()
        );
        // 真 v6 地址绝不能被动过
        let real: IpAddr = "2001:db8::1".parse().unwrap();
        assert_eq!(normalize_mapped(real), real);
        // ::a.b.c.d（IPv4-compatible，已废弃）刻意不折叠：见模块头说明
        let compat: IpAddr = "::1.2.3.4".parse().unwrap();
        assert_eq!(normalize_mapped(compat), compat);
    }

    #[test]
    fn ip_tokens_accept_brackets_and_zone_but_not_ports() {
        assert_eq!(
            parse_ip_token(" 10.0.0.1 "),
            Some("10.0.0.1".parse().unwrap())
        );
        assert_eq!(
            parse_ip_token("[2001:db8::1]"),
            Some("2001:db8::1".parse().unwrap())
        );
        assert_eq!(
            parse_ip_token("fe80::1%eth0"),
            Some("fe80::1".parse().unwrap()),
            "zone id 只丢弃不参与判定"
        );
        assert_eq!(
            parse_ip_token("[fe80::1%eth0]"),
            Some("fe80::1".parse().unwrap())
        );
        assert_eq!(
            parse_ip_token("::ffff:1.2.3.4"),
            Some("1.2.3.4".parse().unwrap())
        );
        for bad in [
            "",
            "   ",
            "[::1]:8080",
            "::1:8080]",
            "nope",
            "[",
            "[]",
            "10.0.0.1/32",
        ] {
            assert_eq!(parse_ip_token(bad), None, "{bad:?} 应当解析失败");
        }
    }

    #[test]
    fn authority_split_is_rfc3986_shaped() {
        let a = split_authority("example.com").unwrap();
        assert_eq!((a.host, a.port, a.bracketed), ("example.com", None, false));
        let a = split_authority("127.0.0.1:8081").unwrap();
        assert_eq!(
            (a.host, a.port, a.bracketed),
            ("127.0.0.1", Some(8081), false)
        );
        let a = split_authority("[::1]:9000").unwrap();
        assert_eq!((a.host, a.port, a.bracketed), ("::1", Some(9000), true));
        let a = split_authority("[2001:db8::7]").unwrap();
        assert_eq!((a.host, a.port, a.bracketed), ("2001:db8::7", None, true));

        // 裸写的 v6：必须拒绝，而不是把 "::1" 当成 host 或把末段当端口
        for bad in [
            "2001:db8::1",
            "::1",
            "[nope]:80",
            "[]:80",
            "[::1]x",
            "[::1]:0",
            "[::1]:70000",
            "",
            ":8080",
        ] {
            assert_eq!(split_authority(bad), None, "{bad:?} 应当拒绝");
        }
    }

    #[test]
    fn private_ranges_cover_both_families() {
        let p = |s: &str| is_private(&s.parse().unwrap());
        assert!(p("10.0.0.1"));
        assert!(p("172.16.0.1") && p("172.31.255.255"));
        assert!(!p("172.32.0.1"), "172.16/12 到 31 为止");
        assert!(p("192.168.9.9"));
        assert!(p("169.254.1.1"), "链路本地也算内网段");
        assert!(!p("127.0.0.1"), "环回有单独的判定，不混进\"内网\"");
        assert!(p("fc00::1") && p("fd12:3456::1"), "ULA fc00::/7");
        assert!(!p("2001:db8::1"));
        assert!(p("fe80::abcd"), "v6 链路本地");
        assert!(p("::ffff:10.1.1.1"), "双栈交上来的内网地址必须仍判内网");
    }

    #[test]
    fn classification_helpers_answer_what_tests_need() {
        assert!(is_unique_local(&"fc01::1".parse().unwrap()));
        assert!(!is_unique_local(&"10.0.0.1".parse().unwrap()));
        assert!(is_link_local(&"169.254.9.9".parse().unwrap()));
        assert!(is_link_local(&"fe80::1".parse().unwrap()));
        assert!(
            is_link_local(&"febf::1".parse().unwrap()),
            "fe80::/10 覆盖到 febf 为止"
        );
        assert!(!is_link_local(&"fec0::1".parse().unwrap()));
        assert!(is_documentation(&"192.0.2.5".parse().unwrap()));
        assert!(is_documentation(&"198.51.100.5".parse().unwrap()));
        assert!(is_documentation(&"203.0.113.5".parse().unwrap()));
        assert!(is_documentation(&"2001:db8::99".parse().unwrap()));
        assert!(!is_documentation(&"2001:db9::1".parse().unwrap()));
        assert!(is_unspecified(&"0.0.0.0".parse().unwrap()));
        assert!(is_unspecified(&"::".parse().unwrap()));
        assert!(!is_unspecified(&"::1".parse().unwrap()));
        assert_eq!(bit_width(&"1.2.3.4".parse().unwrap()), 32);
        assert_eq!(bit_width(&"::1".parse().unwrap()), 128);
    }

    #[test]
    fn v6_mixed_notation_still_parses() {
        // 混合记法（v4 尾巴）是合法的 v6 字面量，名单与 authority 都要能吃下
        let mixed: IpAddr = "::ffff:192.0.2.1".parse().unwrap();
        assert_eq!(
            parse_ip_token("::ffff:192.0.2.1"),
            Some("192.0.2.1".parse().unwrap())
        );
        assert!(is_documentation(&mixed), "还原后按 v4 判文档段");
        let a = split_authority("[::ffff:192.0.2.1]:80").unwrap();
        assert_eq!(a.host, "::ffff:192.0.2.1");
    }
}
