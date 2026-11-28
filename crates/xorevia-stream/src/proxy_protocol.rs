//! PROXY protocol 的**出站**编码（把客户端地址告诉上游）。
//!
//! 入站解析复用 `xorevia_core::util::proxy_protocol`（连接层只读一段字节，语义同源）；
//! 这里补上 nginx `proxy_protocol on` 需要的那一半：v1 文本 / v2 二进制两种写法。
//! nginx 的 stream `proxy_protocol` 只发 v2，本 crate 允许显式选 v1（对接老设备的常见需求）。

use std::net::{IpAddr, SocketAddr};

use xorevia_core::util::addr::normalize_mapped;

/// 发往上游的 PROXY protocol 版本。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProxyProtocolVersion {
    /// `PROXY TCP4 ... \r\n` 文本行
    V1,
    /// 12 字节签名 + 二进制地址段
    V2,
}

/// 编码一段 PROXY 头。
///
/// `src` 是客户端地址，`dst` 是代理自己的监听地址（nginx 发的是"代理看到的本端"）。
/// 地址族不一致时按规范发 `UNKNOWN`/`LOCAL`：不猜一个地址，避免给上游喂错来源。
pub fn encode(version: ProxyProtocolVersion, src: SocketAddr, dst: SocketAddr) -> Vec<u8> {
    let src_ip = normalize_mapped(src.ip());
    let dst_ip = normalize_mapped(dst.ip());
    match version {
        ProxyProtocolVersion::V1 => encode_v1(src_ip, dst_ip, src.port(), dst.port()),
        ProxyProtocolVersion::V2 => encode_v2(src_ip, dst_ip, src.port(), dst.port()),
    }
}

fn encode_v1(src: IpAddr, dst: IpAddr, sport: u16, dport: u16) -> Vec<u8> {
    if src.is_ipv4() != dst.is_ipv4() {
        return b"PROXY UNKNOWN\r\n".to_vec();
    }
    let family = if src.is_ipv4() { "TCP4" } else { "TCP6" };
    format!("PROXY {family} {src} {dst} {sport} {dport}\r\n").into_bytes()
}

fn encode_v2(src: IpAddr, dst: IpAddr, sport: u16, dport: u16) -> Vec<u8> {
    const SIG: [u8; 12] = [
        0x0d, 0x0a, 0x0d, 0x0a, 0x00, 0x0d, 0x0a, 0x51, 0x55, 0x49, 0x54, 0x0a,
    ];
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(&SIG);
    if src.is_ipv4() != dst.is_ipv4() {
        // v2 + LOCAL：地址不可用，上游应保持 socket 对端
        out.push(0x20);
        out.push(0x00);
        out.extend_from_slice(&0u16.to_be_bytes());
        return out;
    }
    out.push(0x21); // 版本 2 + PROXY
    match (src, dst) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            out.push(0x11); // TCP over IPv4
            out.extend_from_slice(&12u16.to_be_bytes());
            out.extend_from_slice(&s.octets());
            out.extend_from_slice(&d.octets());
        }
        (IpAddr::V6(s), IpAddr::V6(d)) => {
            out.push(0x21); // TCP over IPv6
            out.extend_from_slice(&36u16.to_be_bytes());
            out.extend_from_slice(&s.octets());
            out.extend_from_slice(&d.octets());
        }
        _ => unreachable!("地址族已在上面判等"),
    }
    out.extend_from_slice(&sport.to_be_bytes());
    out.extend_from_slice(&dport.to_be_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use xorevia_core::util::proxy_protocol::{ProxyProtocol, parse};

    fn addr(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    #[test]
    fn v1_round_trips_through_the_inbound_parser() {
        let src = addr("203.0.113.7:51234");
        let dst = addr("10.0.0.1:443");
        let bytes = encode(ProxyProtocolVersion::V1, src, dst);
        assert_eq!(
            bytes,
            b"PROXY TCP4 203.0.113.7 10.0.0.1 51234 443\r\n".to_vec()
        );
        match parse(&bytes) {
            ProxyProtocol::Complete {
                src: Some(got_src),
                dst: Some(got_dst),
                consumed,
            } => {
                assert_eq!(got_src, src);
                assert_eq!(got_dst, dst);
                assert_eq!(consumed, bytes.len());
            }
            other => panic!("v1 头应可解析: {other:?}"),
        }
    }

    #[test]
    fn v1_ipv6_has_no_brackets() {
        let src = addr("[2001:db8::7]:51000");
        let dst = addr("[2001:db8::1]:8443");
        let bytes = encode(ProxyProtocolVersion::V1, src, dst);
        assert!(bytes.starts_with(b"PROXY TCP6 2001:db8::7 2001:db8::1 51000 8443"));
        assert!(matches!(
            parse(&bytes),
            ProxyProtocol::Complete { src: Some(_), .. }
        ));
    }

    #[test]
    fn v2_ipv4_and_ipv6_round_trip() {
        for (s, d) in [
            ("203.0.113.9:4242", "10.0.0.1:443"),
            ("[2001:db8::7]:51000", "[2001:db8::1]:8443"),
        ] {
            let src = addr(s);
            let dst = addr(d);
            let bytes = encode(ProxyProtocolVersion::V2, src, dst);
            match parse(&bytes) {
                ProxyProtocol::Complete {
                    src: Some(got_src),
                    dst: Some(got_dst),
                    consumed,
                } => {
                    assert_eq!(got_src, src);
                    assert_eq!(got_dst, dst);
                    assert_eq!(consumed, bytes.len());
                }
                other => panic!("v2 头应可解析: {other:?}"),
            }
        }
    }

    #[test]
    fn family_mismatch_is_unknown_not_a_guess() {
        let src = addr("[2001:db8::7]:1");
        let dst = addr("10.0.0.1:443");
        assert_eq!(
            encode(ProxyProtocolVersion::V1, src, dst),
            b"PROXY UNKNOWN\r\n".to_vec()
        );
        // v2 用 LOCAL（地址段为空）
        let v2 = encode(ProxyProtocolVersion::V2, src, dst);
        assert_eq!(
            &v2[..12],
            &[
                0x0d, 0x0a, 0x0d, 0x0a, 0x00, 0x0d, 0x0a, 0x51, 0x55, 0x49, 0x54, 0x0a
            ]
        );
        assert_eq!(v2[12], 0x20);
        assert_eq!(&v2[14..], &[0, 0]);
    }

    #[test]
    fn v4_mapped_source_is_normalized_to_v4() {
        let src = addr("[::ffff:203.0.113.7]:51234");
        let dst = addr("10.0.0.1:443");
        let bytes = encode(ProxyProtocolVersion::V1, src, dst);
        assert!(bytes.starts_with(b"PROXY TCP4 203.0.113.7 "));
    }
}
