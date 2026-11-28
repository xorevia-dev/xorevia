//! QUIC 传输帧（RFC 9000 §19）的解析与写出。
//!
//! 与 HTTP/3 的帧不同，QUIC 帧没有统一的 Length 字段：每种帧自己带长度。
//! 因此解析必须逐帧消费、直到载荷用尽；**STREAM/CRYPTO 缺 LEN 位时"吃到包尾"**，
//! 这意味着它必须是包里的最后一帧（后面再跟帧就是 `FRAME_ENCODING_ERROR`）。
//!
//! 三类必须报错的输入，不能"忽略未知帧"式地放过：
//! - 未登记的帧类型（`0x2f` 之类）→ `FRAME_ENCODING_ERROR`；
//! - 帧类型非最短变长编码（§12.4 明确要求最短）→ `FRAME_ENCODING_ERROR`；
//! - ACK 的 gap/length 把包号算成负数（`PROTOCOL_VIOLATION`，§19.3.1）。

use std::collections::BTreeSet;
use std::fmt;
use std::ops::RangeInclusive;

use crate::varint::{self, VarInt};

pub mod ty {
    pub const PADDING: u64 = 0x00;
    pub const PING: u64 = 0x01;
    pub const ACK: u64 = 0x02;
    pub const ACK_ECN: u64 = 0x03;
    pub const RESET_STREAM: u64 = 0x04;
    pub const STOP_SENDING: u64 = 0x05;
    pub const CRYPTO: u64 = 0x06;
    pub const NEW_TOKEN: u64 = 0x07;
    pub const MAX_DATA: u64 = 0x10;
    pub const MAX_STREAM_DATA: u64 = 0x11;
    pub const MAX_STREAMS_BIDI: u64 = 0x12;
    pub const MAX_STREAMS_UNI: u64 = 0x13;
    pub const DATA_BLOCKED: u64 = 0x14;
    pub const STREAM_DATA_BLOCKED: u64 = 0x15;
    pub const STREAMS_BLOCKED_BIDI: u64 = 0x16;
    pub const STREAMS_BLOCKED_UNI: u64 = 0x17;
    pub const NEW_CONNECTION_ID: u64 = 0x18;
    pub const RETIRE_CONNECTION_ID: u64 = 0x19;
    pub const PATH_CHALLENGE: u64 = 0x1a;
    pub const PATH_RESPONSE: u64 = 0x1b;
    pub const CONNECTION_CLOSE: u64 = 0x1c;
    pub const APPLICATION_CLOSE: u64 = 0x1d;
    pub const HANDSHAKE_DONE: u64 = 0x1e;
}

/// STREAM 帧的类型范围：低三位是 LEN/OFF/FIN 标志。
pub const STREAM_TY: RangeInclusive<u64> = 0x08..=0x0f;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EcnCounts {
    pub ect0: u64,
    pub ect1: u64,
    pub ce: u64,
}

/// 一个 ACK 帧。`ranges` 按"从高到低"排列，第一段的 `end` 必须等于 `largest`。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ack {
    pub largest: u64,
    /// 以 2 的 ACK 延迟指数为单位（发送方按 `delay * 2^ack_delay_exponent` 换算）。
    pub delay: u64,
    pub ranges: Vec<RangeInclusive<u64>>,
    pub ecn: Option<EcnCounts>,
}

/// ACK 帧最多携带的 range 数。ACK 必须塞进一个 1200B 数据报：每段 range 至少
/// 两个变长整数（≤4B），64 段 ≈ 256B，留足包号字段与头保护的空间。只保留
/// **最新的**（包号最大的）段；更早的段等对端重传后随新的 ACK 帧确认——
/// 接收方不重 ACK 已收旧包只是让发送方多重传一次，没有正确性问题。
/// 上界同时兜住 ACK_WINDOW（4096）内稀疏包号造成的段数爆炸。
const MAX_ACK_RANGES: usize = 64;

impl Ack {
    /// 从"已收包号集合"构造 ACK：连续包号压成一段，段间用 gap/length 表达。
    pub fn from_received(pns: &BTreeSet<u64>, delay: u64) -> Option<Ack> {
        let largest = *pns.iter().next_back()?;
        let mut ranges = Vec::new();
        let mut end = largest;
        let mut start = largest;
        for &pn in pns.iter().rev().skip(1) {
            if pn + 1 == start {
                start = pn;
            } else {
                ranges.push(start..=end);
                end = pn;
                start = pn;
            }
        }
        ranges.push(start..=end);
        // ranges 从高到低排列，截断即丢最旧的段（见 MAX_ACK_RANGES 的取舍说明）
        ranges.truncate(MAX_ACK_RANGES);
        Some(Ack {
            largest,
            delay,
            ranges,
            ecn: None,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Frame {
    Padding,
    Ping,
    Ack(Ack),
    ResetStream {
        id: u64,
        error_code: u64,
        final_size: u64,
    },
    StopSending {
        id: u64,
        error_code: u64,
    },
    Crypto {
        offset: u64,
        data: Vec<u8>,
    },
    NewToken(Vec<u8>),
    Stream {
        id: u64,
        offset: u64,
        fin: bool,
        data: Vec<u8>,
    },
    MaxData(u64),
    MaxStreamData {
        id: u64,
        max: u64,
    },
    MaxStreams {
        uni: bool,
        max: u64,
    },
    DataBlocked(u64),
    StreamDataBlocked {
        id: u64,
        limit: u64,
    },
    StreamsBlocked {
        uni: bool,
        limit: u64,
    },
    NewConnectionId {
        seq: u64,
        retire_prior_to: u64,
        cid: Vec<u8>,
        /// RFC 9000 §19.15：CID 之后固定 16 字节无状态重置令牌。
        stateless_reset_token: [u8; 16],
    },
    RetireConnectionId(u64),
    PathChallenge([u8; 8]),
    PathResponse([u8; 8]),
    ConnectionClose {
        error_code: u64,
        frame_type: Option<u64>,
        reason: Vec<u8>,
    },
    ApplicationClose {
        error_code: u64,
        reason: Vec<u8>,
    },
    HandshakeDone,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameError {
    Truncated,
    Encoding(&'static str),
    ProtocolViolation(&'static str),
}

impl fmt::Display for FrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => write!(f, "帧数据不完整"),
            Self::Encoding(m) => write!(f, "帧编码错误: {m}"),
            Self::ProtocolViolation(m) => write!(f, "协议违规: {m}"),
        }
    }
}

impl std::error::Error for FrameError {}

/// 解析一整段去保护后的载荷。包尾若只剩 PADDING 由解析自然吞掉。
pub fn parse(payload: &[u8]) -> Result<Vec<Frame>, FrameError> {
    let mut out = Vec::new();
    let mut at = 0usize;
    while at < payload.len() {
        let (ty, used) = read_varint(payload, at)?;
        if !varint::is_minimal(payload, at).unwrap_or(false) {
            return Err(FrameError::Encoding("帧类型必须用最短变长整数编码"));
        }
        let ty = ty.get();
        at += used;
        let frame = parse_one(payload, &mut at, ty)?;
        out.push(frame);
    }
    Ok(out)
}

fn parse_one(buf: &[u8], at: &mut usize, ty: u64) -> Result<Frame, FrameError> {
    Ok(match ty {
        ty::PADDING => {
            // 连续 PADDING 逐个收；空转一帧的成本无关紧要
            let mut p = *at;
            while p < buf.len() && buf[p] == 0 {
                p += 1;
            }
            *at = p;
            Frame::Padding
        }
        ty::PING => Frame::Ping,
        ty::ACK | ty::ACK_ECN => {
            let largest = take_var(buf, at)?;
            let delay = take_var(buf, at)?;
            let count = take_var(buf, at)?;
            // 每个 range 至少占 2 个字节的变长整数；用剩余长度给循环封顶，
            // 否则一个 `count = 2^60` 的 ACK 帧就能把服务端拖进长循环。
            if count > (buf.len() - *at) as u64 / 2 + 1 {
                return Err(FrameError::Encoding(
                    "ACK 的 Range Count 超出载荷可能容纳的数量",
                ));
            }
            let first = take_var(buf, at)?;
            let start = largest
                .checked_sub(first)
                .ok_or(FrameError::ProtocolViolation(
                    "ACK 的 First Range 超出最大包号",
                ))?;
            // 第一个 ACK range；用 Vec::new + push 而不是 `vec![range]`，避免
            // clippy 的 single_range_in_vec_init 误读成"想展开整个区间"。
            let mut ranges = Vec::new();
            ranges.push(start..=largest);
            let mut smallest = start;
            for _ in 0..count {
                let gap = take_var(buf, at)?;
                let len = take_var(buf, at)?;
                let end = smallest
                    .checked_sub(gap + 2)
                    .ok_or(FrameError::ProtocolViolation("ACK 的 Gap 使包号下溢"))?;
                let start = end
                    .checked_sub(len)
                    .ok_or(FrameError::ProtocolViolation("ACK 的 Length 使包号下溢"))?;
                ranges.push(start..=end);
                smallest = start;
            }
            let ecn = if ty == ty::ACK_ECN {
                Some(EcnCounts {
                    ect0: take_var(buf, at)?,
                    ect1: take_var(buf, at)?,
                    ce: take_var(buf, at)?,
                })
            } else {
                None
            };
            Frame::Ack(Ack {
                largest,
                delay,
                ranges,
                ecn,
            })
        }
        ty::RESET_STREAM => Frame::ResetStream {
            id: take_var(buf, at)?,
            error_code: take_var(buf, at)?,
            final_size: take_var(buf, at)?,
        },
        ty::STOP_SENDING => Frame::StopSending {
            id: take_var(buf, at)?,
            error_code: take_var(buf, at)?,
        },
        ty::CRYPTO => {
            let offset = take_var(buf, at)?;
            let len = take_var(buf, at)?;
            Frame::Crypto {
                offset,
                data: take_slice(buf, at, len)?,
            }
        }
        ty::NEW_TOKEN => {
            let len = take_var(buf, at)?;
            Frame::NewToken(take_slice(buf, at, len)?)
        }
        t if STREAM_TY.contains(&t) => {
            let flags = ty & 0x07;
            let id = take_var(buf, at)?;
            // OFF 位决定有没有显式偏移；没有就是 0（帧从流起点开始）
            let offset = if flags & 0x04 != 0 {
                take_var(buf, at)?
            } else {
                0
            };
            let len = if flags & 0x02 != 0 {
                Some(take_var(buf, at)?)
            } else {
                None
            };
            let data = match len {
                Some(n) => take_slice(buf, at, n)?,
                None => {
                    let rest = buf[*at..].to_vec();
                    *at = buf.len();
                    rest
                }
            };
            Frame::Stream {
                id,
                offset,
                fin: flags & 0x01 != 0,
                data,
            }
        }
        ty::MAX_DATA => Frame::MaxData(take_var(buf, at)?),
        ty::MAX_STREAM_DATA => Frame::MaxStreamData {
            id: take_var(buf, at)?,
            max: take_var(buf, at)?,
        },
        ty::MAX_STREAMS_BIDI => Frame::MaxStreams {
            uni: false,
            max: take_var(buf, at)?,
        },
        ty::MAX_STREAMS_UNI => Frame::MaxStreams {
            uni: true,
            max: take_var(buf, at)?,
        },
        ty::DATA_BLOCKED => Frame::DataBlocked(take_var(buf, at)?),
        ty::STREAM_DATA_BLOCKED => Frame::StreamDataBlocked {
            id: take_var(buf, at)?,
            limit: take_var(buf, at)?,
        },
        ty::STREAMS_BLOCKED_BIDI => Frame::StreamsBlocked {
            uni: false,
            limit: take_var(buf, at)?,
        },
        ty::STREAMS_BLOCKED_UNI => Frame::StreamsBlocked {
            uni: true,
            limit: take_var(buf, at)?,
        },
        ty::NEW_CONNECTION_ID => {
            let seq = take_var(buf, at)?;
            let retire_prior_to = take_var(buf, at)?;
            let len = take_var(buf, at)?;
            if !(1..=20).contains(&len) {
                return Err(FrameError::ProtocolViolation(
                    "NEW_CONNECTION_ID 的 CID 长度非法",
                ));
            }
            if retire_prior_to > seq {
                return Err(FrameError::ProtocolViolation(
                    "NEW_CONNECTION_ID 的 retire_prior_to 大于 sequence",
                ));
            }
            let cid = take_slice(buf, at, len)?;
            // 这一帧在 CID 之后还有 16 字节无状态重置令牌，漏读会让后续帧整体错位
            if *at + 16 > buf.len() {
                return Err(FrameError::Encoding("NEW_CONNECTION_ID 缺少无状态重置令牌"));
            }
            let mut stateless_reset_token = [0u8; 16];
            stateless_reset_token.copy_from_slice(&buf[*at..*at + 16]);
            *at += 16;
            Frame::NewConnectionId {
                seq,
                retire_prior_to,
                cid,
                stateless_reset_token,
            }
        }
        ty::RETIRE_CONNECTION_ID => Frame::RetireConnectionId(take_var(buf, at)?),
        ty::PATH_CHALLENGE => Frame::PathChallenge(take_fixed(buf, at)?),
        ty::PATH_RESPONSE => Frame::PathResponse(take_fixed(buf, at)?),
        ty::CONNECTION_CLOSE | ty::APPLICATION_CLOSE => {
            let error_code = take_var(buf, at)?;
            let frame_type = if ty == ty::CONNECTION_CLOSE {
                Some(take_var(buf, at)?)
            } else {
                None
            };
            let len = take_var(buf, at)?;
            let reason = take_slice(buf, at, len)?;
            if ty == ty::CONNECTION_CLOSE {
                Frame::ConnectionClose {
                    error_code,
                    frame_type,
                    reason,
                }
            } else {
                Frame::ApplicationClose { error_code, reason }
            }
        }
        ty::HANDSHAKE_DONE => Frame::HandshakeDone,
        _ => return Err(FrameError::Encoding("未登记的帧类型")),
    })
}

// ---------------------------------------------------------------- 写出

pub fn write_var(out: &mut Vec<u8>, v: u64) {
    VarInt::new(v)
        .expect("内部状态不会产生超过 62 位的值")
        .write_to(out);
}

pub fn write_padding(out: &mut Vec<u8>, n: usize) {
    out.resize(out.len() + n, 0);
}

pub fn write_ping(out: &mut Vec<u8>) {
    write_var(out, ty::PING);
}

pub fn write_ack(out: &mut Vec<u8>, ack: &Ack) {
    let ecn = ack.ecn.is_some();
    write_var(out, if ecn { ty::ACK_ECN } else { ty::ACK });
    write_var(out, ack.largest);
    write_var(out, ack.delay);
    write_var(out, ack.ranges.len().saturating_sub(1) as u64);
    let first = &ack.ranges[0];
    write_var(out, ack.largest - *first.start());
    let mut prev_smallest = *first.start();
    for r in &ack.ranges[1..] {
        let gap = prev_smallest - *r.end() - 2;
        write_var(out, gap);
        write_var(out, *r.end() - *r.start());
        prev_smallest = *r.start();
    }
    if let Some(e) = &ack.ecn {
        write_var(out, e.ect0);
        write_var(out, e.ect1);
        write_var(out, e.ce);
    }
}

pub fn write_crypto(out: &mut Vec<u8>, offset: u64, data: &[u8]) {
    write_var(out, ty::CRYPTO);
    write_var(out, offset);
    write_var(out, data.len() as u64);
    out.extend_from_slice(data);
}

pub fn write_stream(
    out: &mut Vec<u8>,
    id: u64,
    offset: u64,
    data: &[u8],
    fin: bool,
    explicit_len: bool,
) {
    let mut t = 0x08u64;
    if explicit_len {
        t |= 0x02;
    }
    if offset != 0 {
        t |= 0x04;
    }
    if fin {
        t |= 0x01;
    }
    write_var(out, t);
    write_var(out, id);
    if offset != 0 {
        write_var(out, offset);
    }
    if explicit_len {
        write_var(out, data.len() as u64);
    }
    out.extend_from_slice(data);
}

pub fn write_reset_stream(out: &mut Vec<u8>, id: u64, error_code: u64, final_size: u64) {
    write_var(out, ty::RESET_STREAM);
    write_var(out, id);
    write_var(out, error_code);
    write_var(out, final_size);
}

pub fn write_stop_sending(out: &mut Vec<u8>, id: u64, error_code: u64) {
    write_var(out, ty::STOP_SENDING);
    write_var(out, id);
    write_var(out, error_code);
}

pub fn write_max_data(out: &mut Vec<u8>, max: u64) {
    write_var(out, ty::MAX_DATA);
    write_var(out, max);
}

pub fn write_max_stream_data(out: &mut Vec<u8>, id: u64, max: u64) {
    write_var(out, ty::MAX_STREAM_DATA);
    write_var(out, id);
    write_var(out, max);
}

pub fn write_max_streams(out: &mut Vec<u8>, uni: bool, max: u64) {
    write_var(
        out,
        if uni {
            ty::MAX_STREAMS_UNI
        } else {
            ty::MAX_STREAMS_BIDI
        },
    );
    write_var(out, max);
}

pub fn write_connection_close(
    out: &mut Vec<u8>,
    error_code: u64,
    frame_type: Option<u64>,
    reason: &[u8],
) {
    match frame_type {
        Some(ft) => {
            write_var(out, ty::CONNECTION_CLOSE);
            write_var(out, error_code);
            write_var(out, ft);
        }
        None => {
            // 不指明触发帧：用 APPLICATION_CLOSE 表达应用层错误
            write_var(out, ty::APPLICATION_CLOSE);
            write_var(out, error_code);
        }
    }
    write_var(out, reason.len() as u64);
    out.extend_from_slice(reason);
}

// ---------------------------------------------------------------- 读取小工具

fn read_varint(buf: &[u8], at: usize) -> Result<(VarInt, usize), FrameError> {
    varint::read(buf, at).map_err(|e| match e {
        varint::VarIntError::Truncated { .. } => FrameError::Truncated,
        _ => FrameError::Encoding("变长整数非法"),
    })
}

fn take_var(buf: &[u8], at: &mut usize) -> Result<u64, FrameError> {
    let (v, used) = read_varint(buf, *at)?;
    *at += used;
    Ok(v.get())
}

fn take_slice(buf: &[u8], at: &mut usize, len: u64) -> Result<Vec<u8>, FrameError> {
    let len = usize::try_from(len).map_err(|_| FrameError::Encoding("长度超出 usize"))?;
    let s = buf
        .get(*at..*at + len)
        .ok_or(FrameError::Truncated)?
        .to_vec();
    *at += len;
    Ok(s)
}

fn take_fixed(buf: &[u8], at: &mut usize) -> Result<[u8; 8], FrameError> {
    let s = buf.get(*at..*at + 8).ok_or(FrameError::Truncated)?;
    *at += 8;
    Ok([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ping_crypto_and_stream_round_trip() {
        let mut b = Vec::new();
        write_ping(&mut b);
        write_crypto(&mut b, 0, b"CH");
        write_stream(&mut b, 4, 0, b"hello", true, true);
        let fs = parse(&b).expect("必须可解");
        assert_eq!(fs[0], Frame::Ping);
        assert_eq!(
            fs[1],
            Frame::Crypto {
                offset: 0,
                data: b"CH".to_vec()
            }
        );
        assert_eq!(
            fs[2],
            Frame::Stream {
                id: 4,
                offset: 0,
                fin: true,
                data: b"hello".to_vec()
            }
        );
    }

    #[test]
    fn stream_without_length_consumes_the_rest() {
        // STREAM 缺 LEN 位：吃掉剩余字节，不能再有后续帧
        let mut b = Vec::new();
        write_stream(&mut b, 4, 7, b"tail", false, false);
        let fs = parse(&b).unwrap();
        assert_eq!(
            fs,
            vec![Frame::Stream {
                id: 4,
                offset: 7,
                fin: false,
                data: b"tail".to_vec()
            }]
        );
    }

    #[test]
    fn ack_ranges_round_trip_from_pn_set() {
        let mut pns = BTreeSet::new();
        for p in [1u64, 2, 3, 5, 10, 11, 12, 13] {
            pns.insert(p);
        }
        let ack = Ack::from_received(&pns, 0).unwrap();
        assert_eq!(ack.largest, 13);
        assert_eq!(ack.ranges, vec![10..=13, 5..=5, 1..=3]);
        let mut b = Vec::new();
        write_ack(&mut b, &ack);
        assert_eq!(parse(&b).unwrap(), vec![Frame::Ack(ack)]);
    }

    #[test]
    fn ack_underflow_is_a_protocol_violation() {
        // largest=3、first_range=5 → 包号下溢，不是"解码失败"
        let mut b = Vec::new();
        write_var(&mut b, ty::ACK);
        write_var(&mut b, 3);
        write_var(&mut b, 0);
        write_var(&mut b, 0);
        write_var(&mut b, 5);
        assert_eq!(
            parse(&b).unwrap_err(),
            FrameError::ProtocolViolation("ACK 的 First Range 超出最大包号")
        );
    }

    #[test]
    fn unknown_and_non_minimal_frame_types_are_rejected() {
        assert!(matches!(
            parse(&[0x30]).unwrap_err(),
            FrameError::Encoding("未登记的帧类型")
        ));
        // 0x4025 是 PING 的非最短编码 → 必须拒绝
        assert!(matches!(
            parse(&[0x40, 0x25]).unwrap_err(),
            FrameError::Encoding(_)
        ));
    }

    #[test]
    fn padding_is_collapsed() {
        let fs = parse(&[0, 0, 0, 0x01]).unwrap();
        assert_eq!(fs, vec![Frame::Padding, Frame::Ping]);
    }

    #[test]
    fn new_connection_id_reads_the_stateless_reset_token() {
        // RFC 9000 §19.15：seq / retire_prior_to / CID 长度 / CID / 16 字节令牌。
        // 令牌漏读会让后续帧整体错位（真机互操作踩过，见 p11-h3-progress.md）。
        let token: [u8; 16] = [
            0xa1, 0xb2, 0xc3, 0xd4, 0xe5, 0xf6, 0x07, 0x18, 0x29, 0x3a, 0x4b, 0x5c, 0x6d, 0x7e,
            0x8f, 0x90,
        ];
        let cid = [0x01u8, 0x02, 0x03, 0x04];
        let mut payload = vec![0x18, 0x03, 0x01, 0x04];
        payload.extend_from_slice(&cid);
        payload.extend_from_slice(&token);
        // 令牌后面紧跟 PING，验证帧边界没有错位
        payload.push(0x01);
        assert_eq!(
            parse(&payload).unwrap(),
            vec![
                Frame::NewConnectionId {
                    seq: 3,
                    retire_prior_to: 1,
                    cid: cid.to_vec(),
                    stateless_reset_token: token,
                },
                Frame::Ping,
            ]
        );
    }

    #[test]
    fn new_connection_id_without_token_is_rejected() {
        let mut payload = vec![0x18, 0x00, 0x00, 0x01, 0xaa];
        payload.extend_from_slice(&[0u8; 8]); // 令牌只有 8 字节，不足 16
        assert_eq!(
            parse(&payload).unwrap_err(),
            FrameError::Encoding("NEW_CONNECTION_ID 缺少无状态重置令牌")
        );
    }

    #[test]
    fn close_frames_round_trip() {
        let mut b = Vec::new();
        write_connection_close(&mut b, 0x0a, Some(ty::MAX_DATA), b"bad settings");
        let fs = parse(&b).unwrap();
        assert_eq!(
            fs,
            vec![Frame::ConnectionClose {
                error_code: 0x0a,
                frame_type: Some(ty::MAX_DATA),
                reason: b"bad settings".to_vec()
            }]
        );

        let mut b = Vec::new();
        write_connection_close(&mut b, 0x0100, None, b"");
        assert_eq!(
            parse(&b).unwrap(),
            vec![Frame::ApplicationClose {
                error_code: 0x0100,
                reason: vec![]
            }]
        );
    }

    #[test]
    fn truncated_stream_len_is_not_partial_success() {
        let mut b = Vec::new();
        write_var(&mut b, 0x0a); // STREAM | LEN
        write_var(&mut b, 4);
        write_var(&mut b, 5); // 声称 5 字节，实际只有 2
        b.extend_from_slice(b"ab");
        assert_eq!(parse(&b).unwrap_err(), FrameError::Truncated);
    }
}
