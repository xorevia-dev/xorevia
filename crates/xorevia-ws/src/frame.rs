//! RFC 6455 帧编解码（WebSocket）。
//!
//! 位布局：
//! ```text
//!  0               1               2               3
//!  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
//! +-+-+-+-+-------+-+-------------+-------------------------------+
//! |F|R|R|R| opcode|M| Payload len |    Extended payload length    |
//! |I|S|S|S|  (4)  |A|     (7)     |             (16/64)           |
//! +-+-+-+-+-------+-+-------------+-------------------------------+
//! ```
//! 客户端 -> 服务端必须掩码；服务端 -> 客户端必须不掩码（违规即协议错误）。

use bytes::{Bytes, BytesMut};

/// 操作码。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum OpCode {
    Continuation = 0x0,
    Text = 0x1,
    Binary = 0x2,
    Close = 0x8,
    Ping = 0x9,
    Pong = 0xA,
}

impl OpCode {
    pub fn from_u8(v: u8) -> Option<OpCode> {
        Some(match v {
            0x0 => OpCode::Continuation,
            0x1 => OpCode::Text,
            0x2 => OpCode::Binary,
            0x8 => OpCode::Close,
            0x9 => OpCode::Ping,
            0xA => OpCode::Pong,
            _ => None?,
        })
    }

    pub fn is_data(self) -> bool {
        matches!(self, OpCode::Text | OpCode::Binary | OpCode::Continuation)
    }
}

/// 关闭状态码（RFC 6455 §7.4）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CloseCode(pub u16);

impl CloseCode {
    pub const NORMAL: CloseCode = CloseCode(1000);
    pub const GOING_AWAY: CloseCode = CloseCode(1001);
    pub const PROTOCOL_ERROR: CloseCode = CloseCode(1002);
    pub const UNSUPPORTED_DATA: CloseCode = CloseCode(1003);
    pub const NO_STATUS: CloseCode = CloseCode(1005);
    pub const ABNORMAL: CloseCode = CloseCode(1006);
    pub const INVALID_PAYLOAD: CloseCode = CloseCode(1007);
    pub const POLICY_VIOLATION: CloseCode = CloseCode(1008);
    pub const TOO_BIG: CloseCode = CloseCode(1009);
    pub const EXTENSION_MISSING: CloseCode = CloseCode(1010);
    pub const INTERNAL_ERROR: CloseCode = CloseCode(1011);
    pub const RETRY_LATER: CloseCode = CloseCode(1013);

    /// 允许在关闭帧中发送的码值范围。
    pub fn is_valid_outgoing(self) -> bool {
        matches!(
            self.0,
            1000 | 1001 | 1002 | 1003 | 1007 | 1008 | 1009 | 1010 | 1011 | 1012 | 1013
        ) || (3000..=4999).contains(&self.0)
    }
}

/// 解析出的帧头。
#[derive(Clone, Copy, Debug)]
pub struct FrameInfo {
    pub fin: bool,
    pub opcode: u8,
    pub masked: bool,
    pub payload_len: u64,
    /// 头部总长度（含掩码密钥）
    pub header_len: usize,
    pub mask_key: [u8; 4],
    pub rsv: u8,
}

impl FrameInfo {
    /// 帧总长度（头 + 负载）。
    pub fn total_len(&self) -> u64 {
        self.header_len as u64 + self.payload_len
    }

    pub fn op(&self) -> Option<OpCode> {
        OpCode::from_u8(self.opcode)
    }
}

/// 帧头解析结果：区分"字节不足"（继续读）与"协议非法"（立即关连接）。
///
/// 为什么必须区分：旧版把所有失败都返回 `None`，调用方一律当"字节还没到齐"
/// 无限填充缓冲。而 64 位长度最高位为 1 是**永久性协议错误**——前 10 字节
/// 不变就永远解析失败，与后续读到多少字节无关。攻击者持续发流即可让缓冲
/// 无界增长（远程内存耗尽）。把非法帧头映射成 `Err`，调用方才能及时断开。
pub enum HeaderParse {
    /// 缓冲区字节不足，需要继续读。
    NeedMore,
    /// 非法帧头（协议错误），应立即关闭连接。
    Invalid(&'static str),
    /// 解析成功。
    Ok(FrameInfo),
}

/// 严格帧头解析：返回 `HeaderParse` 以区分字节不足/协议非法/成功。
pub fn parse_header_strict(buf: &[u8]) -> HeaderParse {
    if buf.len() < 2 {
        return HeaderParse::NeedMore;
    }
    let b0 = buf[0];
    let b1 = buf[1];
    let fin = b0 & 0x80 != 0;
    let rsv = (b0 >> 4) & 0x7;
    let opcode = b0 & 0x0f;
    let masked = b1 & 0x80 != 0;
    let len_bits = b1 & 0x7f;

    let (payload_len, base) = match len_bits {
        0..=125 => (len_bits as u64, 2usize),
        126 => {
            if buf.len() < 4 {
                return HeaderParse::NeedMore;
            }
            (u16::from_be_bytes([buf[2], buf[3]]) as u64, 4)
        }
        _ => {
            if buf.len() < 10 {
                return HeaderParse::NeedMore;
            }
            let mut b = [0u8; 8];
            b.copy_from_slice(&buf[2..10]);
            // RFC 6455 §5.2：64 位长度最高位必须为 0。这是永久协议错误，
            // 不能返回 "NeedMore"（否则等待循环无界增长）——必须报错断连。
            if b[0] & 0x80 != 0 {
                return HeaderParse::Invalid("64 位负载长度最高位为 1");
            }
            (u64::from_be_bytes(b), 10)
        }
    };

    let mut mask_key = [0u8; 4];
    let header_len = if masked {
        if buf.len() < base + 4 {
            return HeaderParse::NeedMore;
        }
        mask_key.copy_from_slice(&buf[base..base + 4]);
        base + 4
    } else {
        base
    };

    HeaderParse::Ok(FrameInfo {
        fin,
        opcode,
        masked,
        payload_len,
        header_len,
        mask_key,
        rsv,
    })
}

/// 尝试从缓冲区解析一个帧头。返回 `None` 表示需要更多字节或帧头非法。
/// 保留给不需要区分错误原因的调用方；对安全敏感的输入路径请用
/// [`parse_header_strict`] 以便及时断开非法帧。
pub fn parse_header(buf: &[u8]) -> Option<FrameInfo> {
    match parse_header_strict(buf) {
        HeaderParse::Ok(info) => Some(info),
        _ => None,
    }
}

/// 就地解掩码（客户端帧）。
pub fn unmask(key: [u8; 4], data: &mut [u8]) {
    // 每 8 字节一组处理（密钥恰好两轮），尾部按绝对下标取模
    let aligned = data.len() - (data.len() % 8);
    let (head, tail) = data.split_at_mut(aligned);
    let key64 = u64::from_le_bytes([
        key[0], key[1], key[2], key[3], key[0], key[1], key[2], key[3],
    ]);
    for chunk in head.chunks_exact_mut(8) {
        let mut b = [0u8; 8];
        b.copy_from_slice(chunk);
        let out = u64::from_le_bytes(b) ^ key64;
        chunk.copy_from_slice(&out.to_le_bytes());
    }
    for (i, b) in tail.iter_mut().enumerate() {
        *b ^= key[i % 4];
    }
}

/// 写入服务端帧（不掩码）。
pub fn write_frame(out: &mut Vec<u8>, fin: bool, opcode: OpCode, payload: &[u8]) {
    let b0 = if fin { 0x80 } else { 0 } | (opcode as u8);
    out.push(b0);
    let len = payload.len();
    if len <= 125 {
        out.push(len as u8);
    } else if len <= u16::MAX as usize {
        out.push(126);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(127);
        out.extend_from_slice(&(len as u64).to_be_bytes());
    }
    out.extend_from_slice(payload);
}

/// 写入带掩码的客户端风格帧（测试与自检使用）。
pub fn write_masked_frame(
    out: &mut Vec<u8>,
    fin: bool,
    opcode: OpCode,
    payload: &[u8],
    key: [u8; 4],
) {
    let start = out.len();
    let b0 = if fin { 0x80 } else { 0 } | (opcode as u8);
    out.push(b0);
    let len = payload.len();
    if len <= 125 {
        out.push(0x80 | len as u8);
    } else if len <= u16::MAX as usize {
        out.push(0x80 | 126);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(0x80 | 127);
        out.extend_from_slice(&(len as u64).to_be_bytes());
    }
    out.extend_from_slice(&key);
    let body_start = out.len();
    out.extend_from_slice(payload);
    unmask(key, &mut out[body_start..]);
    let _ = start;
}

/// 组装关闭帧负载（状态码 + UTF-8 原因）。
pub fn close_payload(code: u16, reason: &str) -> Vec<u8> {
    let mut v = Vec::with_capacity(2 + reason.len());
    v.extend_from_slice(&code.to_be_bytes());
    v.extend_from_slice(reason.as_bytes());
    v
}

/// 解析关闭帧负载。
pub fn parse_close(payload: &[u8]) -> (u16, String) {
    if payload.is_empty() {
        return (CloseCode::NO_STATUS.0, String::new());
    }
    if payload.len() == 1 {
        return (CloseCode::PROTOCOL_ERROR.0, String::new());
    }
    let code = u16::from_be_bytes([payload[0], payload[1]]);
    let reason = String::from_utf8_lossy(&payload[2..]).into_owned();
    (code, reason)
}

/// 严格解析**线上**关闭帧：RFC 6455 §7.4.1 要求 reason 必须是合法 UTF-8
/// （非法 → 1007），状态码必须落在允许出现在线上的区间（否则 → 1002）。
/// `Err` 携带应当回给对端的状态码。1004 未定义、1005/1006 仅本地语义、
/// 1015 不得上线；3000-4999 是注册区间。
pub fn parse_close_checked(payload: &[u8]) -> Result<(u16, String), u16> {
    if payload.is_empty() {
        return Ok((CloseCode::NO_STATUS.0, String::new()));
    }
    if payload.len() == 1 {
        return Err(CloseCode::PROTOCOL_ERROR.0);
    }
    let code = u16::from_be_bytes([payload[0], payload[1]]);
    let online_ok = (1000..=1003).contains(&code)
        || (1007..=1014).contains(&code)
        || (3000..=4999).contains(&code);
    if !online_ok {
        return Err(CloseCode::PROTOCOL_ERROR.0);
    }
    let reason = std::str::from_utf8(&payload[2..])
        .map_err(|_| CloseCode::INVALID_PAYLOAD.0)?
        .to_owned();
    Ok((code, reason))
}

/// WebSocket 握手 `Sec-WebSocket-Accept` 计算。
pub fn accept_key(key: &[u8]) -> String {
    use base64::Engine;
    use sha1::Digest;
    const GUID: &[u8] = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    let mut hasher = sha1::Sha1::new();
    hasher.update(key.trim_ascii());
    hasher.update(GUID);
    let digest = hasher.finalize();
    let raw: &[u8] = digest.as_ref();
    base64::engine::general_purpose::STANDARD.encode(raw)
}

/// 从缓冲区取出一个完整帧的负载；`None` 表示数据不足。
pub fn take_payload(buf: &mut BytesMut, info: &FrameInfo) -> Option<Bytes> {
    let need = info.total_len() as usize;
    if buf.len() < need {
        return None;
    }
    let mut frame = buf.split_to(need);
    let mut payload = frame.split_off(info.header_len);
    if info.masked {
        unmask(info.mask_key, payload.as_mut());
    }
    Some(payload.freeze())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_len_by_payload_size() {
        for (len, expect_total) in [
            (0usize, 2usize),
            (125, 127),
            (126, 128 + 2),
            (65_535, 65_535 + 4),
            (65_536, 65_536 + 10),
        ] {
            let payload = vec![0u8; len];
            let mut out = Vec::new();
            write_frame(&mut out, true, OpCode::Binary, &payload);
            let info = parse_header(&out).unwrap();
            assert_eq!(
                out.len(),
                expect_total,
                "len={len} 期望总长 {expect_total}，实际 {}",
                out.len()
            );
            assert_eq!(info.payload_len as usize, len);
            assert!(!info.masked);
            assert!(info.fin);
        }
    }

    #[test]
    fn incomplete_header_returns_none() {
        assert!(parse_header(&[0x81]).is_none());
        assert!(parse_header(&[0x81, 126, 0x00]).is_none());
        assert!(parse_header(&[0x81, 0xFE, 0, 0, 0]).is_none());
        assert!(parse_header(&[0x81, 0xFF, 0, 0, 0, 0]).is_none());
    }

    #[test]
    fn masked_64bit_length_high_bit_rejected() {
        // 最高位为 1 的 64 位长度非法
        let mut buf = vec![0x82u8, 0xFF];
        buf.extend_from_slice(&[0x80, 0, 0, 0, 0, 0, 0, 1]);
        assert!(parse_header(&buf).is_none(), "64 位长度最高位必须为 0");
        let mut ok = vec![0x82u8, 127];
        ok.extend_from_slice(&[0x00, 0, 0, 0, 0, 0, 1, 0x22]);
        let info = parse_header(&ok).unwrap();
        assert_eq!(info.payload_len, 0x122);
        assert_eq!(info.header_len, 10);
    }

    #[test]
    fn strict_header_distinguishes_invalid_from_need_more() {
        // 64 位长度 MSB=1：必须报 Invalid（协议错误→断连），不能是 NeedMore
        // （否则等待循环会无限填充缓冲——远程内存耗尽 DoS）。
        let mut bad = vec![0x82u8, 0xFF];
        bad.extend_from_slice(&[0x80, 0, 0, 0, 0, 0, 0, 1]);
        assert!(matches!(
            parse_header_strict(&bad),
            HeaderParse::Invalid(_)
        ));
        // 真正的字节不足仍是 NeedMore
        assert!(matches!(
            parse_header_strict(&[0x81, 0xFF, 0, 0, 0]),
            HeaderParse::NeedMore
        ));
        // 合法帧头是 Ok（0x81=fin+text，0x7F=127 即 64 位长度，未掩码）
        let mut good = vec![0x81u8, 0x7F];
        good.extend_from_slice(&[0, 0, 0, 0, 0, 0, 1, 0]);
        assert!(matches!(parse_header_strict(&good), HeaderParse::Ok(_)));
    }

    #[test]
    fn mask_unmask_roundtrip() {
        let data = b"hello world, this is a longer payload!".to_vec();
        let key = [0x12, 0x34, 0x56, 0x78];
        for len in 1..=data.len() {
            let mut buf = Vec::new();
            write_masked_frame(&mut buf, true, OpCode::Text, &data[..len], key);
            let info = parse_header(&buf).unwrap();
            assert!(info.masked, "len {len}");
            let mut body = buf[info.header_len..].to_vec();
            unmask(info.mask_key, &mut body);
            assert_eq!(&body[..], &data[..len], "len {len} 往返不一致");
        }
    }

    #[test]
    fn unmask_odd_remainder() {
        let key = [1, 2, 3, 4];
        for len in [1usize, 3, 5, 7, 8, 9, 16, 17] {
            let original = vec![0xAAu8; len];
            let mut masked = original.clone();
            unmask(key, &mut masked);
            unmask(key, &mut masked);
            assert_eq!(masked, original, "len={len} 双重掩码应还原");
        }
    }

    #[test]
    fn take_payload_splits_buffer() {
        let mut raw = Vec::new();
        write_frame(&mut raw, true, OpCode::Text, b"abc");
        write_frame(&mut raw, true, OpCode::Text, b"def");
        let mut buf = BytesMut::from(raw.as_slice());
        let info = parse_header(&buf).unwrap();
        let first = take_payload(&mut buf, &info).unwrap();
        assert_eq!(&first[..], b"abc");
        assert_eq!(buf.len(), 5);
        let info2 = parse_header(&buf).unwrap();
        let second = take_payload(&mut buf, &info2).unwrap();
        assert_eq!(&second[..], b"def");
        assert!(buf.is_empty());
    }

    #[test]
    fn take_payload_needs_full_frame() {
        let mut buf = BytesMut::from(&[0x81u8, 125][..]);
        let info = parse_header(&buf).unwrap();
        assert!(take_payload(&mut buf, &info).is_none());
        assert_eq!(buf.len(), 2, "不足时不应消费缓冲区");
    }

    #[test]
    fn close_payload_roundtrip() {
        let p = close_payload(1000, "bye");
        let (code, reason) = parse_close(&p);
        assert_eq!(code, 1000);
        assert_eq!(reason, "bye");
        assert_eq!(parse_close(&[]), (1005, String::new()));
        assert_eq!(parse_close(&[0x03]).0, 1002);
    }

    #[test]
    fn close_code_validity() {
        assert!(CloseCode::NORMAL.is_valid_outgoing());
        assert!(CloseCode(3500).is_valid_outgoing());
        assert!(!CloseCode(1005).is_valid_outgoing());
        assert!(!CloseCode(2999).is_valid_outgoing());
        assert!(!CloseCode(5000).is_valid_outgoing());
    }

    #[test]
    fn accept_key_matches_rfc_example() {
        // RFC 6455 §1.3 示例：核对 RFC 公布的期望值
        let got = accept_key(b"dGhlIHNhbXBsZSBub25jZQ==");
        assert_eq!(got, "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
        // 前后空白应被容忍
        assert_eq!(
            accept_key(b"  dGhlIHNhbXBsZSBub25jZQ== "),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }

    #[test]
    fn opcode_mapping() {
        assert_eq!(OpCode::from_u8(0x1), Some(OpCode::Text));
        assert_eq!(OpCode::from_u8(0x8), Some(OpCode::Close));
        assert_eq!(OpCode::from_u8(0x3), None, "保留操作码非法");
        assert!(OpCode::Text.is_data());
        assert!(OpCode::Continuation.is_data());
        assert!(!OpCode::Ping.is_data());
    }

    #[test]
    fn continuation_and_rsv_bits_parsed() {
        let mut buf = Vec::new();
        write_frame(&mut buf, false, OpCode::Continuation, b"x");
        let info = parse_header(&buf).unwrap();
        assert!(!info.fin);
        assert_eq!(info.opcode, 0x0);
        assert_eq!(info.rsv, 0);
    }
}
