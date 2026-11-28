//! QUIC 包格式（RFC 9000 §17）与包号编解码（§17.1 / 附录 A.3）。
//!
//! 服务端只需要处理三种入站包：`Initial`、`Handshake`、短包头（1-RTT）。
//! `0-RTT` 会被解析出来但按"首版不开放 early data"的策略拒绝；`Retry` 只解析不使用。
//!
//! 两条最容易写错的规则，这里按规范原文实现：
//!
//! 1. **长包头 Length 覆盖包号 + 载荷，不含头本身**。把 Length 当成整包长度会让
//!    第二个包的起点落在载荷中间，表现为"对端发的帧全是乱的"。
//! 2. **包号截断只在"最大已收包号 + 1"的窗口里还原**（附录 A.3），
//!    不能当成"最低位补零"——那会在丢包后把 0x1234 解成 0x0034。
//!
//! 包头保护（RFC 9001 §5.4）不在这里做：首字节低两位的包号长度、包号本身都被掩码覆盖，
//! 必须由 `quic::crypto` 先去保护，本模块只负责给出 `pn_offset`。

use std::fmt;

use crate::varint::{self, VarInt};

/// QUIC v1 的版本号（RFC 9000 §15.1）。
pub const VERSION_1: u32 = 0x0000_0001;
/// 一个连接 ID 的最大长度（RFC 9000 §17.2）。
pub const MAX_CONNECTION_ID_LEN: usize = 20;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PacketType {
    Initial,
    ZeroRtt,
    Handshake,
    Retry,
}

impl PacketType {
    pub fn code(self) -> u8 {
        match self {
            Self::Initial => 0x00,
            Self::ZeroRtt => 0x01,
            Self::Handshake => 0x02,
            Self::Retry => 0x03,
        }
    }

    fn from_code(c: u8) -> PacketType {
        match c {
            0x00 => PacketType::Initial,
            0x01 => PacketType::ZeroRtt,
            0x02 => PacketType::Handshake,
            _ => PacketType::Retry,
        }
    }

    /// 该类型是否用独立的包号空间（Initial/Handshake/1-RTT 各一套）。
    pub fn has_packet_numbers(self) -> bool {
        !matches!(self, PacketType::Retry)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PacketError {
    Truncated,
    /// 首字节与解析上下文不符（例如短包头却给了长包头位）。
    WrongForm,
    /// 固定位（QUIC bit）为 0：不是 QUIC，直接丢弃（§17.2）。
    FixedBitMissing,
    /// 版本不是本实现支持的 v1；调用方据此回 Version Negotiation。
    UnsupportedVersion(u32),
    /// 连接 ID 长度超过 20。
    BadConnectionIdLen(usize),
    /// Length 字段与实际载荷不一致。
    BadLength,
    /// 保留位非 0（去保护后检查，§17.2.1/§17.3.1）。
    ReservedBitsSet,
}

impl fmt::Display for PacketError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => write!(f, "包数据不完整"),
            Self::WrongForm => write!(f, "包头形式与上下文不符"),
            Self::FixedBitMissing => write!(f, "固定位为 0"),
            Self::UnsupportedVersion(v) => write!(f, "不支持的 QUIC 版本 {v:#010x}"),
            Self::BadConnectionIdLen(n) => {
                write!(f, "连接 ID 长度 {n} 超过 {MAX_CONNECTION_ID_LEN}")
            }
            Self::BadLength => write!(f, "Length 字段与载荷不一致"),
            Self::ReservedBitsSet => write!(f, "保留位非 0"),
        }
    }
}

impl std::error::Error for PacketError {}

type Result<T> = std::result::Result<T, PacketError>;

/// 解析出来的长包头。字段都是借用，避免每个包都拷贝连接 ID。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LongHeader<'a> {
    pub ty: PacketType,
    pub version: u32,
    pub dcid: &'a [u8],
    pub scid: &'a [u8],
    /// Initial 包的 token；其它类型为空。
    pub token: &'a [u8],
    /// 包号字段在整包输入里的偏移（去保护后从 `first` 的两位读包号长度）。
    pub pn_offset: usize,
    /// 该包在输入里的结束位置（不含）。
    pub end: usize,
}

/// 解析长包头。`at` 是包在 datagram 里的起点（一个 datagram 可以装多个包）。
///
/// 版本协商包（version=0）返回 [`PacketError::UnsupportedVersion(0)`]，由上层用
/// [`write_version_negotiation`] 回包；本实现只有服务端，不会主动收到 VN。
pub fn parse_long(buf: &[u8], at: usize) -> Result<LongHeader<'_>> {
    let first = *buf.get(at).ok_or(PacketError::Truncated)?;
    if first & 0x80 == 0 {
        return Err(PacketError::WrongForm);
    }
    if first & 0x40 == 0 {
        return Err(PacketError::FixedBitMissing);
    }
    let ty = PacketType::from_code((first >> 4) & 0x03);
    let version = read_u32(buf, at + 1)?;
    if version == 0 {
        return Err(PacketError::UnsupportedVersion(0));
    }

    let mut p = at + 5;
    let dcid_len = *buf.get(p).ok_or(PacketError::Truncated)? as usize;
    if dcid_len > MAX_CONNECTION_ID_LEN {
        return Err(PacketError::BadConnectionIdLen(dcid_len));
    }
    p += 1;
    let dcid = buf.get(p..p + dcid_len).ok_or(PacketError::Truncated)?;
    p += dcid_len;
    let scid_len = *buf.get(p).ok_or(PacketError::Truncated)? as usize;
    if scid_len > MAX_CONNECTION_ID_LEN {
        return Err(PacketError::BadConnectionIdLen(scid_len));
    }
    p += 1;
    let scid = buf.get(p..p + scid_len).ok_or(PacketError::Truncated)?;
    p += scid_len;

    if ty == PacketType::Retry {
        // Retry 没有 Length 也没有 Token Length（RFC 9000 §17.2.5）：
        // token 一直延伸到末尾的 16 字节完整性标签。（2026-11-14 修正：
        // 旧实现按 Initial 的形态多读了一个 Token Length varint，
        // 会把规范形态的 Retry 包判成 Truncated。）
        const TAG: usize = 16;
        if buf.len() < p + TAG {
            return Err(PacketError::Truncated);
        }
        let token = &buf[p..buf.len() - TAG];
        let end = buf.len();
        return Ok(LongHeader {
            ty,
            version,
            dcid,
            scid,
            token,
            pn_offset: buf.len() - TAG,
            end,
        });
    }

    let token = if ty == PacketType::Initial {
        let (token_len, used) = read_varint(buf, p)?;
        p += used;
        let token_len = token_len as usize;
        let token = buf.get(p..p + token_len).ok_or(PacketError::Truncated)?;
        p += token_len;
        token
    } else {
        &[]
    };

    let (length, used) = read_varint(buf, p)?;
    p += used;
    let end = p
        .checked_add(length as usize)
        .ok_or(PacketError::BadLength)?;
    if buf.len() < end || length == 0 {
        return Err(PacketError::BadLength);
    }
    Ok(LongHeader {
        ty,
        version,
        dcid,
        scid,
        token,
        pn_offset: p,
        end,
    })
}

/// 解析出来的短包头（1-RTT）。`dcid` 长度由连接上下文给出（短包头不带长度字段）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShortHeader<'a> {
    pub dcid: &'a [u8],
    /// 包号字段偏移。
    pub pn_offset: usize,
    /// 包结束位置 = datagram 末尾（短包头没有 Length 字段）。
    pub end: usize,
}

/// 解析短包头。`at` 是包起点，`dcid_len` 是本连接对端用的连接 ID 长度。
pub fn parse_short<'a>(buf: &'a [u8], at: usize, dcid_len: usize) -> Result<ShortHeader<'a>> {
    let first = *buf.get(at).ok_or(PacketError::Truncated)?;
    if first & 0x80 != 0 {
        return Err(PacketError::WrongForm);
    }
    if first & 0x40 == 0 {
        return Err(PacketError::FixedBitMissing);
    }
    let pn_offset = at + 1 + dcid_len;
    if dcid_len > MAX_CONNECTION_ID_LEN || buf.len() <= pn_offset {
        return Err(PacketError::Truncated);
    }
    Ok(ShortHeader {
        dcid: &buf[at + 1..pn_offset],
        pn_offset,
        end: buf.len(),
    })
}

/// 长包头里两个保留位（bit 0x0c）去保护后必须为 0；Retry 的这四位是"unused"，不受限。
pub fn check_long_reserved(first: u8, ty: PacketType) -> Result<()> {
    if ty != PacketType::Retry && first & 0x0c != 0 {
        return Err(PacketError::ReservedBitsSet);
    }
    Ok(())
}

/// 短包头保留位（bit 0x18）去保护后必须为 0。
pub fn check_short_reserved(first: u8) -> Result<()> {
    if first & 0x18 != 0 {
        return Err(PacketError::ReservedBitsSet);
    }
    Ok(())
}

// ---------------------------------------------------------------- 包号

/// 截断包号的编码长度：覆盖 `next` 与 `largest_acked` 之间的差所需的最少字节数（1..=4）。
///
/// 规范（§17.1）只要求"至少能表示两者差值"；这里再向前扩一个窗口，避免连续发包时
/// 每包都要重算到边界。
pub fn encode_pn_len(next: u64, largest_acked: Option<u64>) -> usize {
    let span = match largest_acked {
        Some(l) => next.saturating_sub(l),
        None => next.saturating_add(1),
    };
    if span < (1 << 7) {
        1
    } else if span < (1 << 15) {
        2
    } else if span < (1 << 23) {
        3
    } else {
        4
    }
}

/// 把完整包号截断成 `pn_len` 字节写进 `out`。
pub fn write_pn(out: &mut Vec<u8>, pn: u64, pn_len: usize) {
    let bytes = pn.to_be_bytes();
    out.extend_from_slice(&bytes[8 - pn_len..]);
}

/// 从截断值还原完整包号（RFC 9000 附录 A.3）。
///
/// `largest` 是本包号空间里已收到的最大包号；没有收到过时为 `None`。
pub fn decode_pn(largest: Option<u64>, truncated: u64, pn_len: usize) -> u64 {
    debug_assert!((1..=4).contains(&pn_len));
    let win = 1u64 << (pn_len * 8);
    let half = win / 2;
    let expected = largest.map_or(0, |l| l + 1);
    let candidate = (expected & !(win - 1)) | truncated;
    if candidate + half <= expected {
        candidate + win
    } else if candidate > expected + half && candidate >= win {
        candidate - win
    } else {
        candidate
    }
}

/// 读 `pn_len` 字节的截断包号。
pub fn read_pn(buf: &[u8], at: usize, pn_len: usize) -> Result<u64> {
    if !(1..=4).contains(&pn_len) || buf.len() < at + pn_len {
        return Err(PacketError::Truncated);
    }
    let mut v = 0u64;
    for b in &buf[at..at + pn_len] {
        v = (v << 8) | *b as u64;
    }
    Ok(v)
}

/// 头保护采样点：包号字段之后第 4 个字节起取 16 字节（RFC 9001 §5.4.2）。
pub fn sample_offset(pn_offset: usize) -> usize {
    pn_offset + 4
}

// ---------------------------------------------------------------- 写出

/// 写长包头。`pn_len` 写在首字节低两位；`payload_len` 是包号 + 载荷的总字节数。
pub fn write_long_header(
    out: &mut Vec<u8>,
    ty: PacketType,
    dcid: &[u8],
    scid: &[u8],
    token: &[u8],
    pn_len: usize,
    payload_len: usize,
) {
    let first = 0x80 | (ty.code() << 4) | 0x40 | (pn_len as u8 - 1);
    out.push(first);
    out.extend_from_slice(&VERSION_1.to_be_bytes());
    out.push(dcid.len() as u8);
    out.extend_from_slice(dcid);
    out.push(scid.len() as u8);
    out.extend_from_slice(scid);
    if ty == PacketType::Initial {
        let t = VarInt::new(token.len() as u64).expect("token 长度在范围内");
        t.write_to(out);
        out.extend_from_slice(token);
    }
    let l = VarInt::new(payload_len as u64).expect("载荷长度在范围内");
    l.write_to(out);
}

/// 写短包头。`dcid` 长度必须与连接登记的本地 CID 长度一致。
pub fn write_short_header(out: &mut Vec<u8>, dcid: &[u8], pn_len: usize, key_phase: bool) {
    let first = 0x40 | if key_phase { 0x04 } else { 0 } | (pn_len as u8 - 1);
    out.push(first);
    out.extend_from_slice(dcid);
}

/// 版本协商包（RFC 9000 §17.2.1）。版本字段为 0，随后列出本端支持的版本。
pub fn write_version_negotiation(out: &mut Vec<u8>, dcid: &[u8], scid: &[u8]) {
    // 首字节在 VN 包里没有包类型语义；取值只要 form=1、fixed=1 即可
    out.push(0xc0);
    out.extend_from_slice(&0u32.to_be_bytes());
    out.push(dcid.len() as u8);
    out.extend_from_slice(dcid);
    out.push(scid.len() as u8);
    out.extend_from_slice(scid);
    out.extend_from_slice(&VERSION_1.to_be_bytes());
}

// ---------------------------------------------------------------- 小工具

fn read_u32(buf: &[u8], at: usize) -> Result<u32> {
    let b = buf.get(at..at + 4).ok_or(PacketError::Truncated)?;
    Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
}

fn read_varint(buf: &[u8], at: usize) -> Result<(u64, usize)> {
    let (v, used) = varint::read(buf, at).map_err(|e| match e {
        varint::VarIntError::Truncated { .. } => PacketError::Truncated,
        _ => PacketError::BadLength,
    })?;
    Ok((v.get(), used))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn long_packet(
        ty: PacketType,
        dcid: &[u8],
        scid: &[u8],
        token: &[u8],
        pn: u64,
        body: &[u8],
    ) -> Vec<u8> {
        let pn_len = 2;
        let mut out = Vec::new();
        write_long_header(&mut out, ty, dcid, scid, token, pn_len, pn_len + body.len());
        write_pn(&mut out, pn, pn_len);
        out.extend_from_slice(body);
        out
    }

    #[test]
    fn initial_header_round_trips_with_token() {
        let pkt = long_packet(
            PacketType::Initial,
            b"cid-abc",
            b"cid-xyz",
            b"tok",
            0x1234,
            b"payload",
        );
        let h = parse_long(&pkt, 0).expect("Initial 必须可解析");
        assert_eq!(h.ty, PacketType::Initial);
        assert_eq!(h.version, VERSION_1);
        assert_eq!(h.dcid, b"cid-abc");
        assert_eq!(h.scid, b"cid-xyz");
        assert_eq!(h.token, b"tok");
        let pn_len = (pkt[0] & 0x03) as usize + 1;
        assert_eq!(read_pn(&pkt, h.pn_offset, pn_len).unwrap(), 0x1234);
        assert_eq!(h.end, pkt.len());
    }

    #[test]
    fn handshake_has_no_token() {
        let pkt = long_packet(PacketType::Handshake, b"d", b"s", b"", 7, b"body");
        let h = parse_long(&pkt, 0).expect("Handshake 必须可解析");
        assert_eq!(h.ty, PacketType::Handshake);
        assert!(h.token.is_empty());
        assert_eq!(h.end, pkt.len());
    }

    #[test]
    fn zero_length_field_is_rejected() {
        let mut pkt = long_packet(PacketType::Initial, b"d", b"s", b"", 1, b"abc");
        // 找到 Length 的位置：first(1)+version(4)+dcid(1+1)+scid(1+1)+tokenlen(1)
        let len_at = 1 + 4 + 2 + 2 + 1;
        let (_, used) = varint::read(&pkt, len_at).unwrap();
        assert_eq!(used, 1, "测试前提：Length 是单字节编码");
        pkt[len_at] = 0;
        assert_eq!(parse_long(&pkt, 0).unwrap_err(), PacketError::BadLength);
    }

    #[test]
    fn short_header_parses_with_known_dcid_len() {
        let mut pkt = Vec::new();
        write_short_header(&mut pkt, b"dcid1234", 2, false);
        write_pn(&mut pkt, 42, 2);
        pkt.extend_from_slice(b"body");
        let h = parse_short(&pkt, 0, 8).expect("短包头必须可解析");
        assert_eq!(h.dcid, b"dcid1234");
        assert_eq!(h.pn_offset, 9);
        assert_eq!(h.end, pkt.len());
        assert_eq!(read_pn(&pkt, h.pn_offset, 2).unwrap(), 42);
    }

    #[test]
    fn short_header_key_phase_bit_round_trips() {
        for phase in [false, true] {
            let mut pkt = Vec::new();
            write_short_header(&mut pkt, b"dcid1234", 1, phase);
            write_pn(&mut pkt, 7, 1);
            pkt.extend_from_slice(b"body");
            assert_eq!(pkt[0] & 0x04 != 0, phase, "Key Phase 位必须写入首字节");
            let h = parse_short(&pkt, 0, 8).expect("短包头必须可解析");
            assert_eq!(h.dcid, b"dcid1234");
        }
    }

    #[test]
    fn fixed_bit_missing_is_rejected() {
        let mut pkt = Vec::new();
        write_short_header(&mut pkt, b"d", 1, false);
        pkt[0] &= !0x40;
        assert_eq!(
            parse_short(&pkt, 0, 1).unwrap_err(),
            PacketError::FixedBitMissing
        );
    }

    #[test]
    fn version_negotiation_is_a_distinct_outcome() {
        let mut pkt = Vec::new();
        write_version_negotiation(&mut pkt, b"dcid", b"scid");
        assert_eq!(
            parse_long(&pkt, 0).unwrap_err(),
            PacketError::UnsupportedVersion(0)
        );
        // 回包必须把对端的 SCID 当 DCID（§17.2.1）；由调用方保证，这里钉住字节布局
        assert_eq!(pkt[0], 0xc0);
        assert_eq!(&pkt[1..5], &[0, 0, 0, 0]);
    }

    #[test]
    fn packet_number_decode_uses_the_expected_window() {
        // 已收到 0x1234，2 字节截断值 0x1235 → 期望 0x1235
        assert_eq!(decode_pn(Some(0x1234), 0x1235, 2), 0x1235);
        // 窗口回绕：最大 0xffff、截断 0x0000（2 字节）→ 期望 0x1_0000，而不是 0
        assert_eq!(decode_pn(Some(0xffff), 0x0000, 2), 0x10000);
        // 没有历史时就是截断值本身
        assert_eq!(decode_pn(None, 0x10, 1), 0x10);
    }

    #[test]
    fn encode_pn_len_grows_with_gap() {
        assert_eq!(encode_pn_len(0, None), 1);
        assert_eq!(encode_pn_len(128, Some(0)), 2);
        assert_eq!(encode_pn_len(0x8000, Some(0)), 3);
        assert_eq!(encode_pn_len(0x800000, Some(0)), 4);
    }

    #[test]
    fn reserved_bits_are_checked_after_unprotection() {
        assert!(check_long_reserved(0xc0, PacketType::Initial).is_ok());
        assert_eq!(
            check_long_reserved(0xc4, PacketType::Initial).unwrap_err(),
            PacketError::ReservedBitsSet
        );
        assert!(
            check_long_reserved(0xf4, PacketType::Retry).is_ok(),
            "Retry 的低四位是 unused"
        );
        assert!(check_short_reserved(0x40).is_ok());
        assert_eq!(
            check_short_reserved(0x58).unwrap_err(),
            PacketError::ReservedBitsSet
        );
    }
}
