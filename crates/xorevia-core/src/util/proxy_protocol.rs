//! PROXY protocol（v1 文本 / v2 二进制）解析：nginx `listen ... proxy_protocol` 的等价物。
//!
//! 放在 `xorevia-core` 而不是 `xorevia-rt`，是因为它只是**字节解析**：把连接开头的
//! 一段协议头翻成 `src/dst` 两个地址。谁来读、读完把谁当成对端，属于连接层的决定。
//!
//! ## 为什么要这个
//!
//! 四层负载均衡（HAProxy/LVS/AWS NLB/Cloudflare）转发 TCP 时会丢掉源地址。它们用
//! PROXY protocol 在连接最前面补一段"真正的对端是谁"。没有它，`$remote_addr`、
//! ACL、限流、审计日志全都看到 LB 的地址——**基于源地址的所有策略一起失效**。
//!
//! ## 安全口径
//!
//! - 只有**显式开启**（`ServerConfig::proxy_protocol`）才解析。开启即意味着"我的入口
//!   一定能加上这一段"，因此**缺失或非法一律 400 并关闭**，绝不"猜一个地址继续跑"：
//!   放过一个没有头的连接，等于允许任何直连客户端伪装成任意源 IP。
//! - 解析结果只用于 `PeerInfo`，不改变 socket 本身；`trust_proxy` 由调用方一并置真。
//! - 头部长度按规范限死（v1 ≤ 107 字节、v2 总长 ≤ 536 字节），先判长度再解析。
//! - v2 里的 TLV（如 SSL/ALPN）**不解析**，只按声明的长度跳过：它们不影响对端地址，
//!   而解析未知 TLV 正是缓冲区越界的经典入口。

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

/// v1 头部的最长合法形式（`PROXY TCP6 <39 字节地址> <39 字节地址> <5> <5>\r\n`）。
pub const V1_MAX_LEN: usize = 107;
/// v2 头部的最大总长（16 字节固定头 + 声明长度；规范允许到 536）。
pub const V2_MAX_LEN: usize = 536;
/// v2 签名：`\r\n\r\n\0\r\nQUIT\n`。
const V2_SIGNATURE: [u8; 12] = [
    0x0d, 0x0a, 0x0d, 0x0a, 0x00, 0x0d, 0x0a, 0x51, 0x55, 0x49, 0x54, 0x0a,
];

/// 解析结果。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProxyProtocol<'a> {
    /// 头部完整：`consumed` 是它在缓冲区里占的字节数。
    Complete {
        /// 真实客户端地址（`PROXY UNKNOWN` 时为 `None`，此时保持 socket 对端）。
        src: Option<SocketAddr>,
        /// 目标地址（通常是 LB 看到的本站地址；仅作诊断）。
        dst: Option<SocketAddr>,
        consumed: usize,
    },
    /// 数据还不够，继续读。
    Incomplete,
    /// 明确非法（不是 PROXY 头，或长度/地址写法不合法）。
    Invalid(&'a str),
}

/// 解析缓冲区开头的 PROXY protocol 头。
///
/// 返回的 `consumed` 是**整段协议头**（含终止符）的字节数，调用方据此丢弃前缀。
pub fn parse(buf: &[u8]) -> ProxyProtocol<'_> {
    // v2 以 `\r\n\r\n\0\r\nQUIT\n` 开头，v1 以 `PROXY ` 开头。判断必须"前缀也认"：
    // 只收到 3 个字节时不能判非法，否则慢一点的 LB 会被误杀。
    if buf.len() < 12 && V2_SIGNATURE.starts_with(buf) {
        return ProxyProtocol::Incomplete;
    }
    if buf.len() >= 12 && buf[..12] == V2_SIGNATURE {
        return parse_v2(buf);
    }
    if buf.len() < 6 && b"PROXY ".starts_with(buf) {
        return ProxyProtocol::Incomplete;
    }
    if buf.starts_with(b"PROXY ") {
        return parse_v1(buf);
    }
    ProxyProtocol::Invalid("既不是 PROXY v1 也不是 v2 的签名")
}

/// v1：`PROXY TCP4|TCP6|UNKNOWN ...\r\n`。
fn parse_v1(buf: &[u8]) -> ProxyProtocol<'_> {
    let Some(end) = buf.windows(2).position(|w| w == b"\r\n") else {
        if buf.len() > V1_MAX_LEN {
            return ProxyProtocol::Invalid("v1 头部超出 107 字节上限");
        }
        return ProxyProtocol::Incomplete;
    };
    let line = &buf[..end];
    if end + 2 > V1_MAX_LEN {
        return ProxyProtocol::Invalid("v1 头部超出 107 字节上限");
    }
    // 只接受 ASCII：地址与端口都是数字/点/冒号，任何非 ASCII 都是伪造尝试
    let Ok(text) = std::str::from_utf8(line) else {
        return ProxyProtocol::Invalid("v1 头部含非 UTF-8 字节");
    };
    let mut parts = text.split(' ');
    if parts.next() != Some("PROXY") {
        return ProxyProtocol::Invalid("v1 头部不以 PROXY 开头");
    }
    let proto = parts.next().unwrap_or("");
    if proto == "UNKNOWN" {
        // 规范允许整行只有 `PROXY UNKNOWN`（可能带任意被忽略的尾部字段）
        return ProxyProtocol::Complete {
            src: None,
            dst: None,
            consumed: end + 2,
        };
    }
    if proto != "TCP4" && proto != "TCP6" {
        return ProxyProtocol::Invalid("v1 协议族只认 TCP4 / TCP6 / UNKNOWN");
    }
    let (Some(src), Some(dst), Some(sport), Some(dport), None) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) else {
        return ProxyProtocol::Invalid("v1 字段数量不是 4（src dst sport dport）");
    };
    let Ok(sport) = sport.parse::<u16>() else {
        return ProxyProtocol::Invalid("v1 源端口非法");
    };
    let Ok(dport) = dport.parse::<u16>() else {
        return ProxyProtocol::Invalid("v1 目标端口非法");
    };
    let (Ok(src_ip), Ok(dst_ip)) = (src.parse::<IpAddr>(), dst.parse::<IpAddr>()) else {
        return ProxyProtocol::Invalid("v1 地址非法");
    };
    // 协议族与地址族必须一致：TCP4 里塞 v6 地址是伪造/写错的典型形态
    let want_v4 = proto == "TCP4";
    if (src_ip.is_ipv4() != want_v4) || (dst_ip.is_ipv4() != want_v4) {
        return ProxyProtocol::Invalid("v1 协议族与地址族不一致");
    }
    ProxyProtocol::Complete {
        src: Some(SocketAddr::new(src_ip, sport)),
        dst: Some(SocketAddr::new(dst_ip, dport)),
        consumed: end + 2,
    }
}

/// v2：`签名 + ver/cmd + fam/proto + len + 地址 + [TLV]`。
fn parse_v2(buf: &[u8]) -> ProxyProtocol<'_> {
    if buf.len() < 16 {
        return ProxyProtocol::Incomplete;
    }
    let ver_cmd = buf[12];
    let fam = buf[13];
    let declared = u16::from_be_bytes([buf[14], buf[15]]) as usize;
    let total = 16 + declared;
    if total > V2_MAX_LEN {
        return ProxyProtocol::Invalid("v2 声明长度超出 536 字节上限");
    }
    if buf.len() < total {
        return ProxyProtocol::Incomplete;
    }
    // 版本必须是 2、命令必须是 PROXY(0x1) 或 LOCAL(0x0)
    if ver_cmd >> 4 != 0x2 {
        return ProxyProtocol::Invalid("v2 版本号不是 2");
    }
    let cmd = ver_cmd & 0x0f;
    if cmd > 0x1 {
        return ProxyProtocol::Invalid("v2 命令只认 PROXY(1) / LOCAL(0)");
    }
    let body = &buf[16..total];
    if cmd == 0x0 {
        // LOCAL：连接来自 LB 自己（健康检查等），地址保持 socket 对端
        return ProxyProtocol::Complete {
            src: None,
            dst: None,
            consumed: total,
        };
    }
    match fam {
        // TCP over IPv4
        0x11 => {
            if body.len() < 12 {
                return ProxyProtocol::Invalid("v2 TCP4 地址段不足 12 字节");
            }
            let src = Ipv4Addr::new(body[0], body[1], body[2], body[3]);
            let dst = Ipv4Addr::new(body[4], body[5], body[6], body[7]);
            let sport = u16::from_be_bytes([body[8], body[9]]);
            let dport = u16::from_be_bytes([body[10], body[11]]);
            ProxyProtocol::Complete {
                src: Some(SocketAddr::new(IpAddr::V4(src), sport)),
                dst: Some(SocketAddr::new(IpAddr::V4(dst), dport)),
                consumed: total,
            }
        }
        // TCP over IPv6
        0x21 => {
            if body.len() < 36 {
                return ProxyProtocol::Invalid("v2 TCP6 地址段不足 36 字节");
            }
            let mut s = [0u8; 16];
            let mut d = [0u8; 16];
            s.copy_from_slice(&body[0..16]);
            d.copy_from_slice(&body[16..32]);
            let sport = u16::from_be_bytes([body[32], body[33]]);
            let dport = u16::from_be_bytes([body[34], body[35]]);
            ProxyProtocol::Complete {
                src: Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(s)), sport)),
                dst: Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(d)), dport)),
                consumed: total,
            }
        }
        // UNSPEC / UNIX socket：地址不可用，保持 socket 对端（与 nginx 一样跳过）
        0x00 | 0x31 => ProxyProtocol::Complete {
            src: None,
            dst: None,
            consumed: total,
        },
        _ => ProxyProtocol::Invalid("v2 地址族只认 TCP4 / TCP6 / UNSPEC / UNIX"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v1_ipv4_and_ipv6_parse_to_the_advertised_addresses() {
        let v4 = b"PROXY TCP4 203.0.113.7 10.0.0.1 51234 443\r\n";
        assert_eq!(
            parse(v4),
            ProxyProtocol::Complete {
                src: Some("203.0.113.7:51234".parse().unwrap()),
                dst: Some("10.0.0.1:443".parse().unwrap()),
                consumed: v4.len(),
            }
        );

        let v6 = b"PROXY TCP6 2001:db8::7 2001:db8::1 51000 8443\r\n";
        match parse(v6) {
            ProxyProtocol::Complete {
                src: Some(src),
                consumed,
                ..
            } => {
                assert_eq!(src, "[2001:db8::7]:51000".parse::<SocketAddr>().unwrap());
                assert_eq!(consumed, v6.len());
            }
            other => panic!("v6 头必须解析成功: {other:?}"),
        }
    }

    #[test]
    fn v1_unknown_keeps_the_socket_peer() {
        let line = b"PROXY UNKNOWN\r\n";
        assert_eq!(
            parse(line),
            ProxyProtocol::Complete {
                src: None,
                dst: None,
                consumed: line.len()
            }
        );
    }

    #[test]
    fn v1_rejects_mismatched_family_and_overflow() {
        // TCP4 里塞 v6 地址
        assert!(matches!(
            parse(b"PROXY TCP4 ::1 10.0.0.1 1 2\r\n"),
            ProxyProtocol::Invalid(_)
        ));
        // 缺字段
        assert!(matches!(
            parse(b"PROXY TCP4 1.2.3.4 10.0.0.1 1\r\n"),
            ProxyProtocol::Invalid(_)
        ));
        // 超长（没有 CRLF 且超过 107 字节）
        let long = vec![b'x'; 200];
        let mut buf = b"PROXY TCP4 ".to_vec();
        buf.extend_from_slice(&long);
        assert!(matches!(parse(&buf), ProxyProtocol::Invalid(_)));
    }

    #[test]
    fn partial_v1_is_incomplete_not_invalid() {
        for cut in 1..24 {
            let head = b"PROXY TCP4 203.0.113.7 10.0.0.1 51234 443\r\n";
            assert_eq!(
                parse(&head[..cut]),
                ProxyProtocol::Incomplete,
                "前 {cut} 字节必须判为不完整"
            );
        }
    }

    #[test]
    fn v2_ipv4_and_ipv6_parse_with_tlv_padding() {
        let mut v4 = V2_SIGNATURE.to_vec();
        v4.push(0x21); // v2 + PROXY
        v4.push(0x11); // TCP4
        // 12 字节地址 + 4 字节 TLV（必须按声明长度跳过，不能当成地址）
        v4.extend_from_slice(&16u16.to_be_bytes());
        v4.extend_from_slice(&[203, 0, 113, 9, 10, 0, 0, 1]);
        v4.extend_from_slice(&4242u16.to_be_bytes());
        v4.extend_from_slice(&443u16.to_be_bytes());
        v4.extend_from_slice(&[0x04, 0x00, 0x01, 0x02]);
        assert_eq!(
            parse(&v4),
            ProxyProtocol::Complete {
                src: Some("203.0.113.9:4242".parse().unwrap()),
                dst: Some("10.0.0.1:443".parse().unwrap()),
                consumed: v4.len(),
            }
        );

        let mut v6 = V2_SIGNATURE.to_vec();
        v6.push(0x21);
        v6.push(0x21); // TCP6
        v6.extend_from_slice(&36u16.to_be_bytes());
        v6.extend_from_slice(&Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 7).octets());
        v6.extend_from_slice(&Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1).octets());
        v6.extend_from_slice(&51000u16.to_be_bytes());
        v6.extend_from_slice(&8443u16.to_be_bytes());
        match parse(&v6) {
            ProxyProtocol::Complete { src: Some(src), .. } => {
                assert_eq!(src.port(), 51000);
                assert!(src.is_ipv6());
            }
            other => panic!("v2 v6 头必须解析成功: {other:?}"),
        }
    }

    #[test]
    fn v2_local_and_oversized_are_handled_without_guessing() {
        let mut local = V2_SIGNATURE.to_vec();
        local.push(0x20); // v2 + LOCAL
        local.push(0x00);
        local.extend_from_slice(&0u16.to_be_bytes());
        assert_eq!(
            parse(&local),
            ProxyProtocol::Complete {
                src: None,
                dst: None,
                consumed: local.len()
            }
        );

        // 声明长度超过 536 → 直接拒绝，不继续读
        let mut big = V2_SIGNATURE.to_vec();
        big.push(0x21);
        big.push(0x11);
        big.extend_from_slice(&600u16.to_be_bytes());
        assert!(matches!(parse(&big), ProxyProtocol::Invalid(_)));
    }

    #[test]
    fn garbage_is_invalid_and_short_prefixes_are_incomplete() {
        assert!(matches!(
            parse(b"GET / HTTP/1.1\r\n"),
            ProxyProtocol::Invalid(_)
        ));
        // 首个字节就不可能长成 PROXY/v2 签名 → 立即判非法（不必等到读满）
        assert!(matches!(parse(b"G"), ProxyProtocol::Invalid(_)));
        // 仍是合法前缀 → 不完整
        assert!(matches!(parse(b"P"), ProxyProtocol::Incomplete));
        assert!(matches!(parse(b"PROXY"), ProxyProtocol::Incomplete));
        assert!(matches!(parse(b"\r\n\r\n\0"), ProxyProtocol::Incomplete));
    }
}
