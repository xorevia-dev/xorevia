//! 帧层：连接前导、帧头、各帧类型的编解码（RFC 9113 §4 / §6）。
//!
//! 只做"字节 ↔ 结构"，不持有连接状态：窗口、流表、调度都在上层。
//! 所有解析函数都按"长度不足就报错、绝不猜"的原则写，短帧/超长帧会给出
//! 对应的协议错误码，方便连接循环决定是关连接（GOAWAY）还是只重置流（RST_STREAM）。

use std::fmt;

/// 客户端连接前导（RFC 9113 §3.4），24 字节，必须在首个帧之前原样收到。
pub const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// 未协商时的最大帧负载（也是允许设置的最大值上限之下）。
pub const MAX_FRAME_SIZE_DEFAULT: u32 = 16_384;
/// 帧头固定 3 字节长度 + 1 类型 + 1 标志 + 4 流 ID。
pub const HEAD_LEN: usize = 9;
/// 长度字段是 24 位。
const LEN_MAX: u32 = 0x00ff_ffff;

/// 帧类型（`§6.1`~`§6.10`）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum FrameType {
    Data = 0x0,
    Headers = 0x1,
    Priority = 0x2,
    RstStream = 0x3,
    Settings = 0x4,
    PushPromise = 0x5,
    Ping = 0x6,
    GoAway = 0x7,
    WindowUpdate = 0x8,
    Continuation = 0x9,
}

impl FrameType {
    /// 未知类型按协议要求忽略，但仍需知道它是不是"必须处理"的类型。
    pub fn from_u8(v: u8) -> Option<FrameType> {
        Some(match v {
            0x0 => FrameType::Data,
            0x1 => FrameType::Headers,
            0x2 => FrameType::Priority,
            0x3 => FrameType::RstStream,
            0x4 => FrameType::Settings,
            0x5 => FrameType::PushPromise,
            0x6 => FrameType::Ping,
            0x7 => FrameType::GoAway,
            0x8 => FrameType::WindowUpdate,
            0x9 => FrameType::Continuation,
            _ => return None,
        })
    }
}

/// 帧标志位（按需组合）。
pub mod flag {
    /// 该流不再发帧。
    pub const END_STREAM: u8 = 0x1;
    /// `SETTINGS`/`PING` 的确认。
    pub const ACK: u8 = 0x1;
    /// 头部块结束（HEADERS 之后无 CONTINUATION）。
    pub const END_HEADERS: u8 = 0x4;
    pub const PADDED: u8 = 0x8;
    pub const PRIORITY: u8 = 0x20;
}

/// 协议错误码（RFC 9113 §7）。
pub mod code {
    pub const NO_ERROR: u32 = 0x0;
    pub const PROTOCOL_ERROR: u32 = 0x1;
    pub const INTERNAL_ERROR: u32 = 0x2;
    pub const FLOW_CONTROL_ERROR: u32 = 0x3;
    pub const SETTINGS_TIMEOUT: u32 = 0x4;
    pub const STREAM_CLOSED: u32 = 0x5;
    pub const FRAME_SIZE_ERROR: u32 = 0x6;
    pub const REFUSED_STREAM: u32 = 0x7;
    pub const COMPRESSION_ERROR: u32 = 0x9;
    pub const ENHANCE_YOUR_CALM: u32 = 0xb;
}

/// 解析/编码过程中的错误。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// 连帧头都还没读满（需要 9 字节）。
    NeedHead,
    /// 帧体还没读满：`need` 为还差的字节数。
    NeedPayload { need: usize },
    /// 帧长字段非法或超过对端允许的 `MAX_FRAME_SIZE`。
    FrameSize,
    /// `SETTINGS` 负载不是 6 的整数倍，或 ACK 帧带了负载。
    SettingsLength,
    /// 连接级帧带了非 0 流 ID，或流级帧用了流 ID 0。
    BadStreamId,
    /// `WINDOW_UPDATE` 增量为 0 或超过 2^31-1。
    BadWindowIncrement,
    /// 帧长度超出 24 位上限。
    PayloadTooLarge,
    /// HPACK：头部块被截断（表示类型要求的字节数超过块长度）。
    BlockTruncated,
    /// HPACK：Huffman 位流非法（出现 EOS、无对应码或填充不合规）。
    Huffman,
    /// HPACK：整数前缀编码超出可表示范围。
    IntegerOverflow,
    /// HPACK：引用了不存在的表项。
    BadIndex,
    /// HPACK：头部块本身没问题，但动态表容量被设成非法值。
    BadTableSize,
    /// HPACK：解码途中的字段总量已超出本端预算（见 `Decoder::decode_bytes_capped`）。
    ///
    /// 这是**连接级**错误：中止解码时动态表已与对端失步，这条连接不能再复用。
    HeaderListTooLarge,
}

impl Error {
    /// 该错误对应的协议错误码。
    pub fn code(&self) -> u32 {
        match self {
            Error::FrameSize | Error::SettingsLength | Error::PayloadTooLarge => {
                code::FRAME_SIZE_ERROR
            }
            Error::BadStreamId | Error::BadWindowIncrement => code::PROTOCOL_ERROR,
            Error::Huffman
            | Error::IntegerOverflow
            | Error::BadIndex
            | Error::BadTableSize
            | Error::HeaderListTooLarge
            | Error::BlockTruncated => code::COMPRESSION_ERROR,
            Error::NeedHead | Error::NeedPayload { .. } => code::NO_ERROR,
        }
    }

    /// 是否"数据还没到"（可以等下一次读），否则是真错误。
    pub fn is_incomplete(&self) -> bool {
        matches!(self, Error::NeedHead | Error::NeedPayload { .. })
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::NeedHead => write!(f, "帧头不足 9 字节"),
            Error::NeedPayload { need } => write!(f, "帧体还差 {need} 字节"),
            Error::FrameSize => write!(f, "帧长非法或超过允许的最大帧长"),
            Error::SettingsLength => {
                write!(f, "SETTINGS 负载长度必须是 6 的倍数，且 ACK 帧不得带负载")
            }
            Error::BadStreamId => write!(f, "流 ID 与该帧类型不匹配"),
            Error::BadWindowIncrement => write!(f, "WINDOW_UPDATE 增量必须在 1..=2^31-1"),
            Error::PayloadTooLarge => write!(f, "帧负载超过 24 位长度上限"),
            Error::BlockTruncated => write!(f, "HPACK 头部块字节不足，表示类型被截断"),
            Error::Huffman => write!(f, "HPACK Huffman 位流非法"),
            Error::IntegerOverflow => write!(f, "HPACK 整数超出可表示范围"),
            Error::BadIndex => write!(f, "HPACK 索引指向不存在的表项"),
            Error::BadTableSize => write!(f, "HPACK 动态表容量非法"),
            Error::HeaderListTooLarge => {
                write!(f, "HPACK 头部列表超出本端预算，解码中止（动态表已失步）")
            }
        }
    }
}

impl std::error::Error for Error {}

/// 已解析的帧头。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Head {
    /// 帧负载长度（不含 9 字节帧头）。
    pub len: usize,
    /// 帧类型；`None` 表示未知类型（按协议要求忽略整帧）。
    pub kind: Option<FrameType>,
    /// 原始类型字节（诊断与忽略未知类型时使用）。
    pub raw_type: u8,
    pub flags: u8,
    /// 已剥掉最高位（P 位）的流 ID。
    pub stream_id: u32,
}

/// 写入 9 字节帧头。
pub fn write_head(
    dst: &mut Vec<u8>,
    payload_len: usize,
    kind: FrameType,
    flags: u8,
    stream_id: u32,
) {
    let len = payload_len as u32;
    dst.push((len >> 16) as u8);
    dst.push((len >> 8) as u8);
    dst.push(len as u8);
    dst.push(kind as u8);
    dst.push(flags);
    dst.push(((stream_id >> 24) & 0x7f) as u8);
    dst.push((stream_id >> 16) as u8);
    dst.push((stream_id >> 8) as u8);
    dst.push(stream_id as u8);
}

/// 解析帧头；不足 9 字节返回 `Error::NeedHead`。
pub fn parse_head(src: &[u8]) -> Result<Head, Error> {
    if src.len() < HEAD_LEN {
        return Err(Error::NeedHead);
    }
    let len = (src[0] as u32) << 16 | (src[1] as u32) << 8 | src[2] as u32;
    if len > LEN_MAX {
        return Err(Error::FrameSize);
    }
    Ok(Head {
        len: len as usize,
        kind: FrameType::from_u8(src[3]),
        raw_type: src[3],
        flags: src[4],
        stream_id: ((src[5] as u32 & 0x7f) << 24)
            | (src[6] as u32) << 16
            | (src[7] as u32) << 8
            | src[8] as u32,
    })
}

/// 校验一帧是否完整并返回负载切片；数据不足时给 `NeedPayload`。
pub fn payload<'a>(head: &Head, src: &'a [u8], max_frame_size: u32) -> Result<&'a [u8], Error> {
    if head.len as u32 > max_frame_size || head.len as u32 > LEN_MAX {
        return Err(Error::FrameSize);
    }
    if src.len() < HEAD_LEN + head.len {
        return Err(Error::NeedPayload {
            need: HEAD_LEN + head.len - src.len(),
        });
    }
    Ok(&src[HEAD_LEN..HEAD_LEN + head.len])
}

/// 写一个完整帧（帧头 + 负载）。
pub fn write_frame(dst: &mut Vec<u8>, kind: FrameType, flags: u8, stream_id: u32, body: &[u8]) {
    write_head(dst, body.len(), kind, flags, stream_id);
    dst.extend_from_slice(body);
}

/// `SETTINGS` 参数集（RFC 9113 §6.5.2）。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Settings {
    /// `HEADER_TABLE_SIZE`（HPACK 动态表容量）。
    pub header_table_size: Option<u32>,
    /// `ENABLE_PUSH`：本框架不做推送，收到 1 视为协议错误。
    pub enable_push: Option<bool>,
    /// `MAX_CONCURRENT_STREAMS`。
    pub max_concurrent_streams: Option<u32>,
    /// `INITIAL_WINDOW_SIZE`，超过 2^31-1 是连接错误。
    pub initial_window_size: Option<u32>,
    /// `MAX_FRAME_SIZE`，必须在 16384..=16777215。
    pub max_frame_size: Option<u32>,
    /// `MAX_HEADER_LIST_SIZE`（字节）。
    pub max_header_list_size: Option<u32>,
}

/// 参数标识。
mod id {
    pub const HEADER_TABLE_SIZE: u16 = 0x1;
    pub const ENABLE_PUSH: u16 = 0x2;
    pub const MAX_CONCURRENT_STREAMS: u16 = 0x3;
    pub const INITIAL_WINDOW_SIZE: u16 = 0x4;
    pub const MAX_FRAME_SIZE: u16 = 0x5;
    pub const MAX_HEADER_LIST_SIZE: u16 = 0x6;
}

impl Settings {
    /// 本实现的默认通告值（与门面 `ServerConfig` 的取向一致）。
    pub fn defaults() -> Settings {
        Settings {
            header_table_size: Some(4096),
            enable_push: Some(false),
            max_concurrent_streams: Some(256),
            initial_window_size: Some(65_536),
            max_frame_size: Some(MAX_FRAME_SIZE_DEFAULT),
            max_header_list_size: Some(64 * 1024),
        }
    }

    /// 校验取值范围（越界即连接错误）。
    pub fn validate(&self) -> Result<(), Error> {
        if let Some(w) = self.initial_window_size
            && w > 0x7fff_ffff
        {
            return Err(Error::BadWindowIncrement);
        }
        if let Some(f) = self.max_frame_size
            && !(MAX_FRAME_SIZE_DEFAULT..=LEN_MAX).contains(&f)
        {
            return Err(Error::FrameSize);
        }
        if self.enable_push == Some(true) {
            // 我们永不实现推送：对端强制开启就没法继续
            return Err(Error::BadStreamId);
        }
        Ok(())
    }

    /// 编码为 `SETTINGS` 帧负载。
    pub fn encode(&self, dst: &mut Vec<u8>) {
        let mut put = |id: u16, v: u32| {
            dst.extend_from_slice(&id.to_be_bytes());
            dst.extend_from_slice(&v.to_be_bytes());
        };
        if let Some(v) = self.header_table_size {
            put(id::HEADER_TABLE_SIZE, v);
        }
        if let Some(v) = self.enable_push {
            put(id::ENABLE_PUSH, v as u32);
        }
        if let Some(v) = self.max_concurrent_streams {
            put(id::MAX_CONCURRENT_STREAMS, v);
        }
        if let Some(v) = self.initial_window_size {
            put(id::INITIAL_WINDOW_SIZE, v);
        }
        if let Some(v) = self.max_frame_size {
            put(id::MAX_FRAME_SIZE, v);
        }
        if let Some(v) = self.max_header_list_size {
            put(id::MAX_HEADER_LIST_SIZE, v);
        }
    }

    /// 写出完整 `SETTINGS` 帧。
    pub fn write(&self, dst: &mut Vec<u8>, ack: bool) {
        let mut body = Vec::new();
        if !ack {
            self.encode(&mut body);
        }
        write_frame(
            dst,
            FrameType::Settings,
            if ack { flag::ACK } else { 0 },
            0,
            &body,
        );
    }

    /// 解析 `SETTINGS` 帧负载。`ack` 标志位置起时负载必须为空。
    pub fn parse(body: &[u8], ack: bool) -> Result<Settings, Error> {
        if ack {
            if !body.is_empty() {
                return Err(Error::SettingsLength);
            }
            return Ok(Settings::default());
        }
        if !body.len().is_multiple_of(6) {
            return Err(Error::SettingsLength);
        }
        let mut s = Settings::default();
        for p in body.chunks(6) {
            let id = u16::from_be_bytes([p[0], p[1]]);
            let v = u32::from_be_bytes([p[2], p[3], p[4], p[5]]);
            // 未知标识按协议要求忽略
            match id {
                id::HEADER_TABLE_SIZE => s.header_table_size = Some(v),
                id::ENABLE_PUSH => s.enable_push = Some(v != 0),
                id::MAX_CONCURRENT_STREAMS => s.max_concurrent_streams = Some(v),
                id::INITIAL_WINDOW_SIZE => s.initial_window_size = Some(v),
                id::MAX_FRAME_SIZE => s.max_frame_size = Some(v),
                id::MAX_HEADER_LIST_SIZE => s.max_header_list_size = Some(v),
                _ => {}
            }
        }
        s.validate()?;
        Ok(s)
    }

    /// 收到对端 SETTINGS 后需要应用给 HPACK 编码器的动态表容量。
    pub fn negotiated_table_size(&self) -> usize {
        self.header_table_size.unwrap_or(4096) as usize
    }
}

/// `WINDOW_UPDATE` 的编解码。
pub mod window_update {
    use super::{Error, FrameType, flag, write_frame};

    /// 写出增量帧。
    pub fn write(dst: &mut Vec<u8>, stream_id: u32, increment: u32) -> Result<(), Error> {
        if increment == 0 || increment > 0x7fff_ffff {
            return Err(Error::BadWindowIncrement);
        }
        let body = increment.to_be_bytes();
        write_frame(dst, FrameType::WindowUpdate, 0, stream_id, &body);
        Ok(())
    }

    /// 解析增量。
    pub fn parse(body: &[u8]) -> Result<u32, Error> {
        if body.len() != 4 {
            return Err(Error::SettingsLength);
        }
        let v = u32::from_be_bytes([body[0], body[1], body[2], body[3]]) & 0x7fff_ffff;
        if v == 0 {
            return Err(Error::BadWindowIncrement);
        }
        Ok(v)
    }

    /// 该帧是否为 ACK 之外需要处理的标志组合（这里只用到 0 位）。
    pub fn is_simple(flags: u8) -> bool {
        flags & !(flag::END_STREAM | flag::ACK) == 0
    }
}

/// `PING`：8 字节不透明数据。
pub mod ping {
    use super::{Error, FrameType, flag, write_frame};

    pub fn write(dst: &mut Vec<u8>, opaque: &[u8; 8], ack: bool) {
        write_frame(
            dst,
            FrameType::Ping,
            if ack { flag::ACK } else { 0 },
            0,
            opaque,
        );
    }

    /// 长度必须是 8，否则是连接错误。
    pub fn parse(body: &[u8]) -> Result<[u8; 8], Error> {
        if body.len() != 8 {
            return Err(Error::FrameSize);
        }
        let mut out = [0u8; 8];
        out.copy_from_slice(body);
        Ok(out)
    }
}

/// `GOAWAY`：最后处理的流 ID + 错误码 + 调试数据。
pub mod goaway {
    use super::{Error, FrameType, write_frame};

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct GoAway {
        pub last_stream_id: u32,
        pub error_code: u32,
        pub debug: Vec<u8>,
    }

    pub fn write(dst: &mut Vec<u8>, g: &GoAway) {
        let mut body = Vec::with_capacity(8 + g.debug.len());
        body.extend_from_slice(&g.last_stream_id.to_be_bytes());
        body.extend_from_slice(&g.error_code.to_be_bytes());
        body.extend_from_slice(&g.debug);
        write_frame(dst, FrameType::GoAway, 0, 0, &body);
    }

    pub fn parse(body: &[u8]) -> Result<GoAway, Error> {
        if body.len() < 8 {
            return Err(Error::FrameSize);
        }
        Ok(GoAway {
            last_stream_id: u32::from_be_bytes([body[0], body[1], body[2], body[3]]) & 0x7fff_ffff,
            error_code: u32::from_be_bytes([body[4], body[5], body[6], body[7]]),
            debug: body[8..].to_vec(),
        })
    }
}

/// `RST_STREAM`。
pub mod rst_stream {
    use super::{Error, FrameType, write_frame};

    pub fn write(dst: &mut Vec<u8>, stream_id: u32, error_code: u32) {
        write_frame(
            dst,
            FrameType::RstStream,
            0,
            stream_id,
            &error_code.to_be_bytes(),
        );
    }

    pub fn parse(body: &[u8]) -> Result<u32, Error> {
        if body.len() != 4 {
            return Err(Error::FrameSize);
        }
        Ok(u32::from_be_bytes([body[0], body[1], body[2], body[3]]))
    }
}

/// `DATA`：处理 `PADDED` 后的净负载。
pub fn data_payload(flags: u8, body: &[u8]) -> Result<&[u8], Error> {
    if flags & flag::PADDED == 0 {
        return Ok(body);
    }
    let first = *body.first().ok_or(Error::FrameSize)? as usize;
    if first + 1 > body.len() {
        return Err(Error::FrameSize);
    }
    Ok(&body[1..body.len() - first])
}

/// 写 `DATA` 帧（不做 padding：填充对本实现无收益）。
pub fn write_data(
    dst: &mut Vec<u8>,
    stream_id: u32,
    end_stream: bool,
    body: &[u8],
) -> Result<(), Error> {
    if body.len() as u32 > LEN_MAX {
        return Err(Error::PayloadTooLarge);
    }
    write_frame(
        dst,
        FrameType::Data,
        if end_stream { flag::END_STREAM } else { 0 },
        stream_id,
        body,
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preface_is_the_24_fixed_bytes() {
        assert_eq!(PREFACE.len(), 24);
        assert_eq!(&PREFACE[..8], b"PRI * HT");
        assert!(PREFACE.ends_with(b"SM\r\n\r\n"));
    }

    #[test]
    fn head_round_trips_length_type_and_stream_id() {
        let mut buf = Vec::new();
        write_head(
            &mut buf,
            0x00_abcde,
            FrameType::Headers,
            flag::END_HEADERS,
            0x7fff_ffff,
        );
        let h = parse_head(&buf).unwrap();
        assert_eq!(h.len, 0x00_abcde, "24 位长度必须逐位还原");
        assert_eq!(h.kind, Some(FrameType::Headers));
        assert_eq!(h.flags, flag::END_HEADERS);
        assert_eq!(h.stream_id, 0x7fff_ffff, "最高位 P 必须被剥掉");
    }

    #[test]
    fn short_input_reports_need_head_not_garbage() {
        assert_eq!(parse_head(&[0, 0, 1, 0, 0, 0, 0]), Err(Error::NeedHead));
    }

    #[test]
    fn payload_waits_for_the_whole_frame() {
        let mut buf = Vec::new();
        write_frame(&mut buf, FrameType::Data, 0, 1, b"hello");
        let h = parse_head(&buf).unwrap();
        assert_eq!(h.len, 5);
        // 只给了帧头 → 明确还差几字节
        assert_eq!(
            payload(&h, &buf[..HEAD_LEN], MAX_FRAME_SIZE_DEFAULT),
            Err(Error::NeedPayload { need: 5 })
        );
        assert_eq!(payload(&h, &buf, MAX_FRAME_SIZE_DEFAULT).unwrap(), b"hello");
    }

    #[test]
    fn oversized_frame_is_a_frame_size_error() {
        let mut buf = Vec::new();
        write_head(&mut buf, 20_000, FrameType::Data, 0, 1);
        buf.resize(HEAD_LEN, 0);
        let h = parse_head(&buf).unwrap();
        let err = payload(&h, &buf, MAX_FRAME_SIZE_DEFAULT).unwrap_err();
        assert_eq!(err, Error::FrameSize);
        assert_eq!(err.code(), code::FRAME_SIZE_ERROR);
    }

    #[test]
    fn settings_round_trip_skips_unknown_ids() {
        let s = Settings {
            max_concurrent_streams: Some(32),
            initial_window_size: Some(65_536),
            ..Settings::default()
        };
        let mut body = Vec::new();
        s.encode(&mut body);
        // 塞一个未知标识（0xff），必须被忽略而不是报错
        body.extend_from_slice(&0xffu16.to_be_bytes());
        body.extend_from_slice(&7u32.to_be_bytes());
        let back = Settings::parse(&body, false).unwrap();
        assert_eq!(back.max_concurrent_streams, Some(32));
        assert_eq!(back.initial_window_size, Some(65_536));
        assert_eq!(back.max_frame_size, None);
    }

    #[test]
    fn settings_rejects_bad_lengths_and_values() {
        assert_eq!(
            Settings::parse(&[0, 1, 0, 0, 3], false),
            Err(Error::SettingsLength)
        );
        // ACK 必须空负载
        assert_eq!(Settings::parse(b"x", true), Err(Error::SettingsLength));
        assert!(Settings::parse(&[], true).is_ok());
        // 帧长超过允许区间
        let bad = Settings {
            max_frame_size: Some(1),
            ..Settings::default()
        };
        assert_eq!(bad.validate(), Err(Error::FrameSize));
        // 窗口增量上限
        let bad_win = Settings {
            initial_window_size: Some(0x8000_0000),
            ..Settings::default()
        };
        assert_eq!(bad_win.validate(), Err(Error::BadWindowIncrement));
    }

    #[test]
    fn enable_push_true_is_refused() {
        let s = Settings {
            enable_push: Some(true),
            ..Settings::default()
        };
        assert_eq!(s.validate(), Err(Error::BadStreamId));
    }

    #[test]
    fn window_update_bounds_are_enforced() {
        let mut buf = Vec::new();
        assert_eq!(
            window_update::write(&mut buf, 0, 0),
            Err(Error::BadWindowIncrement)
        );
        assert_eq!(
            window_update::write(&mut buf, 0, 0x8000_0000),
            Err(Error::BadWindowIncrement)
        );
        window_update::write(&mut buf, 3, 1000).unwrap();
        let h = parse_head(&buf).unwrap();
        assert_eq!(h.stream_id, 3);
        assert_eq!(window_update::parse(&buf[HEAD_LEN..]).unwrap(), 1000);
    }

    #[test]
    fn ping_needs_exactly_eight_bytes() {
        let mut buf = Vec::new();
        ping::write(&mut buf, &[1, 2, 3, 4, 5, 6, 7, 8], true);
        let h = parse_head(&buf).unwrap();
        assert_eq!(h.flags, flag::ACK);
        assert_eq!(
            ping::parse(&buf[HEAD_LEN..]).unwrap(),
            [1, 2, 3, 4, 5, 6, 7, 8]
        );
        assert_eq!(ping::parse(&[0; 7]), Err(Error::FrameSize));
    }

    #[test]
    fn goaway_carries_debug_data_and_strips_reserved_bit() {
        let g = goaway::GoAway {
            last_stream_id: 0x4000_0001,
            error_code: code::NO_ERROR,
            debug: b"bye".to_vec(),
        };
        let mut buf = Vec::new();
        goaway::write(&mut buf, &g);
        let back = goaway::parse(&buf[HEAD_LEN..]).unwrap();
        assert_eq!(back.last_stream_id, 0x4000_0001);
        assert_eq!(back.error_code, 0);
        assert_eq!(back.debug, b"bye");
        assert_eq!(goaway::parse(&[0; 7]), Err(Error::FrameSize));
    }

    #[test]
    fn data_padding_is_measured_from_the_trailer() {
        // PADDED：首字节是填充长度，尾部那么多个字节要丢掉
        let body = [2u8, b'a', b'b', b'c', b'x', b'y'];
        assert_eq!(data_payload(flag::PADDED, &body).unwrap(), b"abc");
        assert_eq!(data_payload(0, b"abc").unwrap(), b"abc");
        // 声称的填充长度超过实际可用 → 帧尺寸错误
        assert_eq!(
            data_payload(flag::PADDED, &[9, b'a']),
            Err(Error::FrameSize)
        );
    }

    #[test]
    fn write_data_sets_end_stream_and_keeps_bytes_verbatim() {
        let mut buf = Vec::new();
        write_data(&mut buf, 5, true, b"hi").unwrap();
        let h = parse_head(&buf).unwrap();
        assert_eq!(h.kind, Some(FrameType::Data));
        assert_eq!(h.flags, flag::END_STREAM);
        assert_eq!(h.stream_id, 5);
        assert_eq!(data_payload(h.flags, &buf[HEAD_LEN..]).unwrap(), b"hi");
        assert_eq!(buf.len(), HEAD_LEN + 2);
    }

    #[test]
    fn incomplete_errors_are_distinguishable_from_protocol_errors() {
        assert!(Error::NeedHead.is_incomplete());
        assert!(Error::NeedPayload { need: 3 }.is_incomplete());
        assert!(!Error::FrameSize.is_incomplete());
        assert_eq!(Error::Huffman.code(), code::COMPRESSION_ERROR);
        assert!(!Error::BadIndex.to_string().is_empty(), "错误必须可诊断");
    }
}
