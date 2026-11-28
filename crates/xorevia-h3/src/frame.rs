//! HTTP/3 帧层（RFC 9114 §7）与单向流类型（§6.2）。
//!
//! 帧格式极简（Type / Length / Payload），但**边界规则才是内容**：
//!
//! - 载荷必须**正好**是那种帧声明的字段。多出字节或提前结束都是 `H3_FRAME_ERROR`（§7.1）——
//!   "多余字节先收下、下次再说"会把帧边界错位成后续帧的假数据。
//! - Type 与 Length 用**最短变长整数**。`§10.8` 明确要求冗余长度编码自洽；这里直接拒绝非最短，
//!   因为非最短的 Length 正是请求走私类问题的温床。
//! - 哪种帧允许出现在哪种流上是有规定的：SETTINGS 只许控制流且必须是首帧、
//!   PUSH_PROMISE 只许服务端在请求流上发、DATA/HEADERS 不许出现在控制流上。
//!   违反就是 `H3_FRAME_UNEXPECTED` / `H3_MISSING_SETTINGS`。
//! - 保留值不是"未定义就忽略"：`0x1f·N + 0x21` 形态**必须**忽略（专门用来测实现是否会因未知值崩掉），
//!   而 HTTP/2 里存在但 HTTP/3 没定义的帧类型/设置项**必须**报错，两者不能混为一谈。

use crate::error::ErrorCode;
use crate::varint::{self, VarInt};

/// 帧类型（RFC 9114 Table 2）。
pub mod frame_type {
    pub const DATA: u64 = 0x00;
    pub const HEADERS: u64 = 0x01;
    pub const CANCEL_PUSH: u64 = 0x03;
    pub const SETTINGS: u64 = 0x04;
    pub const PUSH_PROMISE: u64 = 0x05;
    pub const GOAWAY: u64 = 0x07;
    pub const MAX_PUSH_ID: u64 = 0x0d;
}

/// HTTP/2 里存在、HTTP/3 未定义的帧类型：MUST NOT 发送，收到即 `H3_FRAME_UNEXPECTED`（§7.2.8）。
pub const LEGACY_FRAME_TYPES: [u64; 4] = [0x02, 0x06, 0x08, 0x09];

/// 保留给"测试未知值是否被忽略"的形态：`0x1f * N + 0x21`。
pub fn is_reserved_pattern(v: u64) -> bool {
    v >= 0x21 && (v - 0x21).is_multiple_of(0x1f)
}

/// 单向流的类型前缀（§6.2 + RFC 9204 §4.2）。每条单向流第一个整数就是它。
pub mod stream_type {
    pub const CONTROL: u64 = 0x00;
    pub const PUSH: u64 = 0x01;
    pub const QPACK_ENCODER: u64 = 0x02;
    pub const QPACK_DECODER: u64 = 0x03;
}

/// 设置项标识符（RFC 9114 Table 3 + RFC 9204 Table 2）。
pub mod setting {
    pub const QPACK_MAX_TABLE_CAPACITY: u64 = 0x01;
    pub const MAX_FIELD_SECTION_SIZE: u64 = 0x06;
    pub const QPACK_BLOCKED_STREAMS: u64 = 0x07;
}

/// HTTP/2 里存在、HTTP/3 未定义的设置项：MUST NOT 发送，收到即 `H3_SETTINGS_ERROR`（§7.2.4.1）。
pub const LEGACY_SETTING_IDS: [u64; 5] = [0x00, 0x02, 0x03, 0x04, 0x05];

/// 一条已解析的帧。载荷以切片借用，避免每个 DATA 帧都拷一份 —— 帧层在热路径上。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Frame<'a> {
    Data(&'a [u8]),
    /// QPACK 编码后的字段段，语义交给 `crate::qpack`
    Headers(&'a [u8]),
    CancelPush(u64),
    Settings(&'a [u8]),
    PushPromise {
        push_id: u64,
        section: &'a [u8],
    },
    /// 服务端方向是流 ID，客户端方向是 push ID，二者同形（§7.2.6）
    Goaway(u64),
    MaxPushId(u64),
    /// `0x1f·N + 0x21` 形态：语义未定义，收下行数、按字节丢掉
    Reserved {
        ty: u64,
        payload: &'a [u8],
    },
    /// 帧类型不合法（HTTP/2 遗留类型）：调用方据此关连接
    IllegalLegacy {
        ty: u64,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameError {
    /// 缓冲还没读全。与"线上非法"分开：前者继续等字节，后者关连接。
    Truncated,
    /// 载荷与帧类型不符（多字节 / 少字节 / 分帧自相矛盾）→ `H3_FRAME_ERROR`
    BadFrame(&'static str),
    /// 已登记的保留值被当成合法值使用
    Legacy(ErrorCode),
}

impl FrameError {
    pub fn code(&self) -> ErrorCode {
        match self {
            FrameError::Truncated => ErrorCode::H3_FRAME_ERROR,
            FrameError::BadFrame(_) => ErrorCode::H3_FRAME_ERROR,
            FrameError::Legacy(c) => *c,
        }
    }
}

impl std::fmt::Display for FrameError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FrameError::Truncated => write!(f, "帧数据不完整"),
            FrameError::BadFrame(w) => write!(f, "帧不合法: {w}"),
            FrameError::Legacy(c) => write!(f, "保留值不得当作合法值: {c}"),
        }
    }
}

impl std::error::Error for FrameError {}

type Result<T> = std::result::Result<T, FrameError>;

/// 读最短变长整数。非最短直接拒绝：长度字段的冗余编码正是"两个实现对同一帧读出不同边界"的来源。
fn read_minimal(buf: &[u8], at: usize, what: &'static str) -> Result<(u64, usize)> {
    let (v, used) = varint::read(buf, at).map_err(|_| FrameError::Truncated)?;
    if !varint::is_minimal(buf, at).unwrap_or(false) {
        return Err(FrameError::BadFrame(what));
    }
    Ok((v.get(), used))
}

/// 只解析帧头（Type + Length），**不要求载荷到齐**。
///
/// 大 DATA 帧如果等整帧收齐再交给上层，缓冲会与报体大小成正比（一个 256KB 的
/// DATA 帧就能把"流式转发"退化成整段缓冲）。调用方据此提前进入分片消费。
/// 返回（类型, 载荷长度, 帧头字节数）。
pub fn read_head(buf: &[u8], at: usize) -> Result<(u64, u64, usize)> {
    let (ty, ty_used) = read_minimal(buf, at, "帧类型不是最短编码")?;
    let (len, len_used) = read_minimal(buf, at + ty_used, "帧长度不是最短编码")?;
    Ok((ty, len, ty_used + len_used))
}

/// 从 `buf[at..]` 读一帧，返回（帧, 该帧消耗的总字节数）。
///
/// 返回值里的字节数包含 Type 与 Length 自身，调用方据此推进读位置。
pub fn read<'a>(buf: &'a [u8], at: usize) -> Result<(Frame<'a>, usize)> {
    let (ty, ty_used) = read_minimal(buf, at, "帧类型不是最短编码")?;
    let (len, len_used) = read_minimal(buf, at + ty_used, "帧长度不是最短编码")?;
    let body_start = at + ty_used + len_used;
    let body_end = body_start
        + usize::try_from(len).map_err(|_| FrameError::BadFrame("帧长度超出可寻址范围"))?;
    let body = buf.get(body_start..body_end).ok_or(FrameError::Truncated)?;
    let total = body_end - at;

    if LEGACY_FRAME_TYPES.contains(&ty) {
        return Ok((Frame::IllegalLegacy { ty }, total));
    }
    if is_reserved_pattern(ty) {
        return Ok((Frame::Reserved { ty, payload: body }, total));
    }

    let frame = match ty {
        frame_type::DATA => Frame::Data(body),
        frame_type::HEADERS => Frame::Headers(body),
        frame_type::CANCEL_PUSH => Frame::CancelPush(one_int(body, "CANCEL_PUSH")?),
        frame_type::SETTINGS => Frame::Settings(body),
        frame_type::PUSH_PROMISE => {
            let (push_id, used) = one_int_len(body, "PUSH_PROMISE")?;
            Frame::PushPromise {
                push_id,
                section: &body[used..],
            }
        }
        frame_type::GOAWAY => Frame::Goaway(one_int(body, "GOAWAY")?),
        frame_type::MAX_PUSH_ID => Frame::MaxPushId(one_int(body, "MAX_PUSH_ID")?),
        other => {
            // 其他未知类型按 §9 忽略（只有登记过的才允许有语义）。
            // 注意：这里不报错——忽略未知帧是规范要求的互操作性测试点。
            return Ok((
                Frame::Reserved {
                    ty: other,
                    payload: body,
                },
                total,
            ));
        }
    };
    Ok((frame, total))
}

/// 载荷必须**正好**是一个整数：多一字节、少一字节都报错。
fn one_int(body: &[u8], what: &'static str) -> Result<u64> {
    let (v, used) = one_int_len(body, what)?;
    if used != body.len() {
        return Err(FrameError::BadFrame(what));
    }
    Ok(v)
}

fn one_int_len(body: &[u8], what: &'static str) -> Result<(u64, usize)> {
    if body.is_empty() {
        return Err(FrameError::BadFrame(what));
    }
    let (v, used) = varint::read(body, 0).map_err(|_| FrameError::BadFrame(what))?;
    Ok((v.get(), used))
}

// ---------------------------------------------------------------- 写出

fn write_head(out: &mut Vec<u8>, ty: u64, len: usize) {
    VarInt::new(ty).expect("帧类型在 62 位内").write_to(out);
    VarInt::new(len as u64)
        .expect("帧长度在 62 位内")
        .write_to(out);
}

pub fn write_data(out: &mut Vec<u8>, data: &[u8]) {
    write_head(out, frame_type::DATA, data.len());
    out.extend_from_slice(data);
}

pub fn write_headers(out: &mut Vec<u8>, section: &[u8]) {
    write_head(out, frame_type::HEADERS, section.len());
    out.extend_from_slice(section);
}

pub fn write_cancel_push(out: &mut Vec<u8>, push_id: u64) {
    let mut body = Vec::new();
    VarInt::new(push_id)
        .expect("push ID 在范围内")
        .write_to(&mut body);
    write_head(out, frame_type::CANCEL_PUSH, body.len());
    out.extend_from_slice(&body);
}

pub fn write_goaway(out: &mut Vec<u8>, id: u64) {
    let mut body = Vec::new();
    VarInt::new(id).expect("ID 在范围内").write_to(&mut body);
    write_head(out, frame_type::GOAWAY, body.len());
    out.extend_from_slice(&body);
}

pub fn write_max_push_id(out: &mut Vec<u8>, push_id: u64) {
    let mut body = Vec::new();
    VarInt::new(push_id)
        .expect("ID 在范围内")
        .write_to(&mut body);
    write_head(out, frame_type::MAX_PUSH_ID, body.len());
    out.extend_from_slice(&body);
}

pub fn write_push_promise(out: &mut Vec<u8>, push_id: u64, section: &[u8]) {
    let mut body = Vec::with_capacity(8 + section.len());
    VarInt::new(push_id)
        .expect("push ID 在范围内")
        .write_to(&mut body);
    body.extend_from_slice(section);
    write_head(out, frame_type::PUSH_PROMISE, body.len());
    out.extend_from_slice(&body);
}

/// SETTINGS 由调用方给出已经拼好的参数区（见 `SettingsWriter`），保证"标识符升序 + 不重复"可控。
pub fn write_settings(out: &mut Vec<u8>, params: &[u8]) {
    write_head(out, frame_type::SETTINGS, params.len());
    out.extend_from_slice(params);
}

/// 构造 SETTINGS 参数区。重复标识符直接拒绝（§7.2.4：同一标识符 MUST NOT 出现多次）。
#[derive(Debug, Default)]
pub struct SettingsWriter {
    items: Vec<(u64, u64)>,
}

impl SettingsWriter {
    pub fn new() -> SettingsWriter {
        SettingsWriter::default()
    }

    pub fn set(&mut self, id: u64, value: u64) -> Result<()> {
        if self.items.iter().any(|(i, _)| *i == id) {
            return Err(FrameError::Legacy(ErrorCode::H3_SETTINGS_ERROR));
        }
        if LEGACY_SETTING_IDS.contains(&id) {
            return Err(FrameError::Legacy(ErrorCode::H3_SETTINGS_ERROR));
        }
        self.items.push((id, value));
        self.items.sort_by_key(|(i, _)| *i);
        Ok(())
    }

    pub fn finish(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for (id, v) in &self.items {
            VarInt::new(*id).expect("标识符在范围内").write_to(&mut out);
            VarInt::new(*v).expect("设置值在范围内").write_to(&mut out);
        }
        out
    }
}

/// 已解析的对端设置。`None` 表示对方没发（用默认值）。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PeerSettings {
    pub max_field_section_size: Option<u64>,
    pub qpack_max_table_capacity: Option<u64>,
    pub qpack_blocked_streams: Option<u64>,
    /// 收到但本实现不认识（或按规范必须忽略）的标识符数量，诊断用
    pub ignored: usize,
}

/// 解析 SETTINGS 载荷。
pub fn parse_settings(body: &[u8]) -> std::result::Result<PeerSettings, ErrorCode> {
    let mut s = PeerSettings::default();
    let mut at = 0usize;
    let mut seen: Vec<u64> = Vec::new();
    while at < body.len() {
        let (id, id_used) = varint::read(body, at).map_err(|_| ErrorCode::H3_SETTINGS_ERROR)?;
        at += id_used;
        let (value, v_used) = varint::read(body, at).map_err(|_| ErrorCode::H3_SETTINGS_ERROR)?;
        at += v_used;
        if at > body.len() {
            return Err(ErrorCode::H3_SETTINGS_ERROR);
        }
        let id = id.get();
        if seen.contains(&id) {
            // §7.2.4：同一标识符出现两次是 MUST NOT，收到按错误处理（规范给的是 MAY，
            // 但"宽松收下"会让两份互相矛盾的值谁生效变成实现细节）
            return Err(ErrorCode::H3_SETTINGS_ERROR);
        }
        seen.push(id);
        if LEGACY_SETTING_IDS.contains(&id) {
            return Err(ErrorCode::H3_SETTINGS_ERROR);
        }
        if is_reserved_pattern(id) {
            s.ignored += 1;
            continue;
        }
        match id {
            setting::MAX_FIELD_SECTION_SIZE => s.max_field_section_size = Some(value.get()),
            setting::QPACK_MAX_TABLE_CAPACITY => s.qpack_max_table_capacity = Some(value.get()),
            setting::QPACK_BLOCKED_STREAMS => s.qpack_blocked_streams = Some(value.get()),
            _ => s.ignored += 1,
        }
    }
    if at != body.len() {
        return Err(ErrorCode::H3_SETTINGS_ERROR);
    }
    Ok(s)
}

// ---------------------------------------------------------------- 流上合法性

/// 控制流的状态机（§6.2.1 + §7.2.4）。
///
/// 首帧必须是 SETTINGS、SETTINGS 不得重复、DATA/HEADERS/PUSH_PROMISE 不许出现在控制流上。
#[derive(Debug, Default)]
pub struct ControlStream {
    settings_seen: bool,
}

/// 控制流上收到一帧后的事件。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ControlEvent {
    Settings(PeerSettings),
    CancelPush(u64),
    Goaway(u64),
    MaxPushId(u64),
    /// 保留帧：按 §7.2.8 忽略
    Ignored(u64),
}

impl ControlStream {
    pub fn new() -> ControlStream {
        ControlStream::default()
    }

    pub fn accept(&mut self, frame: &Frame<'_>) -> std::result::Result<ControlEvent, ErrorCode> {
        match frame {
            Frame::Settings(body) => {
                if self.settings_seen {
                    return Err(ErrorCode::H3_FRAME_UNEXPECTED);
                }
                let s = parse_settings(body)?;
                self.settings_seen = true;
                Ok(ControlEvent::Settings(s))
            }
            Frame::CancelPush(id) => Ok(ControlEvent::CancelPush(*id)),
            Frame::Goaway(id) => Ok(ControlEvent::Goaway(*id)),
            Frame::MaxPushId(id) => Ok(ControlEvent::MaxPushId(*id)),
            Frame::Reserved { ty, .. } => {
                if LEGACY_FRAME_TYPES.contains(ty) {
                    return Err(ErrorCode::H3_FRAME_UNEXPECTED);
                }
                Ok(ControlEvent::Ignored(*ty))
            }
            Frame::IllegalLegacy { .. } => Err(ErrorCode::H3_FRAME_UNEXPECTED),
            // 其他帧出现在控制流上：SETTINGS 未到位时先报缺 SETTINGS，之后报帧位置错误
            Frame::Data(_) | Frame::Headers(_) | Frame::PushPromise { .. } => {
                if !self.settings_seen {
                    Err(ErrorCode::H3_MISSING_SETTINGS)
                } else {
                    Err(ErrorCode::H3_FRAME_UNEXPECTED)
                }
            }
        }
    }

    /// 控制流上的第一帧就不是 SETTINGS → `H3_MISSING_SETTINGS`（§6.2.1）。
    pub fn first_frame_was_not_settings(&self, frame: &Frame<'_>) -> bool {
        !self.settings_seen && !matches!(frame, Frame::Settings(_))
    }
}

/// 请求流 / 推送流上的帧检查（§7.2.1~7.2.5）。
pub fn check_request_stream_frame(
    frame: &Frame<'_>,
    we_are_server: bool,
) -> std::result::Result<(), ErrorCode> {
    match frame {
        Frame::Data(_) | Frame::Headers(_) => Ok(()),
        Frame::PushPromise { .. } if we_are_server => Ok(()),
        // 保留形态（`0x1f·N + 0x21`）允许出现在任何能发帧的流上并被忽略；
        // 但 HTTP/2 遗留类型不适用这条，收到就是错误 —— 两者都落在 `Reserved`/`IllegalLegacy` 之外，
        // 所以这里显式判一次，不用匹配臂的守卫（守卫会让模式变得非穷尽）
        Frame::Reserved { ty, .. } => {
            if LEGACY_FRAME_TYPES.contains(ty) {
                Err(ErrorCode::H3_FRAME_UNEXPECTED)
            } else {
                Ok(())
            }
        }
        Frame::Settings(_)
        | Frame::CancelPush(_)
        | Frame::Goaway(_)
        | Frame::MaxPushId(_)
        | Frame::IllegalLegacy { .. }
        | Frame::PushPromise { .. } => Err(ErrorCode::H3_FRAME_UNEXPECTED),
    }
}

/// push ID 上界跟踪（§7.2.7：MAX_PUSH_ID 只能升，不能降）。
#[derive(Debug, Default)]
pub struct PushLimits {
    max_push_id: Option<u64>,
}

impl PushLimits {
    pub fn new() -> PushLimits {
        PushLimits::default()
    }

    /// 服务端能否使用该 push ID：未收到过 MAX_PUSH_ID 时**一律不许推送**。
    pub fn allows(&self, push_id: u64) -> bool {
        self.max_push_id.is_some_and(|m| push_id <= m)
    }

    /// 收到 MAX_PUSH_ID；试图下调上界 → `H3_ID_ERROR`。
    pub fn note_max(&mut self, push_id: u64) -> std::result::Result<(), ErrorCode> {
        if let Some(m) = self.max_push_id
            && push_id < m
        {
            return Err(ErrorCode::H3_ID_ERROR);
        }
        self.max_push_id = Some(push_id);
        Ok(())
    }
}

/// 写出单向流的类型前缀。
pub fn write_stream_type(out: &mut Vec<u8>, ty: u64) {
    VarInt::new(ty).expect("流类型在范围内").write_to(out);
}

/// 读出单向流的类型前缀，返回（类型, 消耗字节数）。
pub fn read_stream_type(buf: &[u8], at: usize) -> std::result::Result<(u64, usize), FrameError> {
    let (ty, used) = varint::read(buf, at).map_err(|_| FrameError::Truncated)?;
    Ok((ty.get(), used))
}

#[cfg(test)]
mod tests;
