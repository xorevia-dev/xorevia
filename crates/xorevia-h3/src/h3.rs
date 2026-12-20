//! HTTP/3 连接语义（RFC 9114）：控制流、QPACK 流、请求流与 `xorevia-core` 的请求/响应映射。
//!
//! 本模块是**同步协议引擎**，不碰 socket、不碰 async：QUIC 层把「某条流来了这些字节」
//! 递进来，这里返回「产生了哪些请求事件 / 该往哪条流写哪些字节」。真正的 IO
//! （UDP 收发、文件报体读取、业务调度）由 `xorevia-rt` 的 `http3` 接线完成。
//!
//! ## 与 HTTP/2 的同源语义（nginx 的取向）
//!
//! - 请求侧：`:authority` → `host`；多条 `cookie` 合并为 `"; "`；拒绝连接相关头；
//!   `te` 只允许 `trailers`；`Request` 复用 `xorevia-core` 模型，业务代码无需感知协议。
//! - 响应侧：复用 `xorevia-core::http::encoder::prepare`（`Date`/`Content-Length`/
//!   204·304 清空报体等规则与 HTTP/1.1 完全一致），再按 RFC 9114 §4.2 去掉
//!   连接相关头（HTTP/3 里这些头没有意义，转发只会让下游误判）。
//! - trailers：并入 `Request` 头部（与 h2 路径一致；框架的 `Request` 没有独立容器），
//!   响应 trailers 由 [`Connection::encode_trailers`] 单独给出（gRPC 依赖它）。
//!
//! ## 与 QUIC 的分工
//!
//! - QUIC 负责流方向、流数上限、流控、丢包重传；本模块只按流 ID 的低两位判断
//!   「这是客户端的单向流还是双向请求流」，不重复做传输层校验。
//! - 连接级错误（SETTINGS 缺失、帧位置非法等）由调用方用 `close_app` 关闭；
//!   流级错误（单个请求流违规）用 `reset_stream` 重置——两者都通过 [`H3Error`] 区分。
//!
//! ## 已知边界
//!
//! - 只做服务端；不支持服务端推送（PUSH_PROMISE 收到即 `H3_FRAME_UNEXPECTED`）。
//! - 通告 `QPACK_MAX_TABLE_CAPACITY = 0`，因此解码器只需静态表；对端若强行引用
//!   动态表会以 `QPACK_DECOMPRESSION_FAILED` 关闭连接（不静默丢弃头部）。
//! - 请求体**小包聚合、大包流式**：小于 64KB（且不超过 `max_body_bytes`）的报体
//!   仍在 FIN 前收齐并以 `Body::Fixed` 交给业务（与 h2 路径一致，`as_bytes()` 可用）；
//!   超过阈值后立刻转成 `Body::Stream` 并逐片转发，不再整段驻留。
//! - 进入流式后到达的请求 trailers 不再并入 `Request` 头部（请求已经派发出去）；
//!   小包路径仍与 h2 一样把 trailers 折进头部。
//! - 判定报体超限（413）的瞬间，本模块直接对该请求流发 STOP_SENDING +
//!   RESET_STREAM（均为 `H3_REQUEST_REJECTED`）：只丢 DATA 帧挡不住对端继续
//!   上传（流控窗口随交付自动扩展，"解密-丢弃"没有背压）。对端看到的是
//!   RFC 9114 §4.1.1 语义的请求拒绝，不再是完整的 413 响应——复位之后该流
//!   的发送半区已关闭，接线层原排队的 413 写出会被传输层静默丢弃。
//! - 每条流"等待中的帧字节"有 256KB 硬上限（`MAX_PENDING_FRAME_BYTES`）：
//!   帧长可声明到 2^62 而 QUIC 流控不产生背压，无上限就是单连接内存吸血。

use std::collections::BTreeMap;
use std::io;

use bytes::Bytes;

use xorevia_core::context::TlsEstablished;
use xorevia_core::http::headers::{HeaderMap, HeaderName};
use xorevia_core::http::parser::is_token_byte;
use xorevia_core::http::{Body, BodySender, Method, Request, Response, Version, encoder};

use crate::error::{ErrorCode, error_code_by_name};
use crate::frame::{
    self as h3frame, ControlEvent, ControlStream, Frame, FrameError, PeerSettings, SettingsWriter,
    stream_type,
};
use crate::qpack::{Field, Qpack, QpackError};
use crate::quic::streams::{Dir, Side, StreamId};
use crate::quic::{Connection as QuicConnection, Event as QuicEvent};

/// nginx 默认的 `Alt-Svc` 载荷：`h3=":443"`，缓存一天。
pub const ALT_SVC_H3: &str = "h3=\":443\"; ma=86400";

/// 请求体超过这个大小就切成流式转发（小请求仍聚合为 `Body::Fixed`，保持同步读取语义）。
const STREAM_BODY_THRESHOLD: usize = 64 * 1024;
/// 流式报体每次交给业务的分片大小。
const BODY_FLUSH: usize = 16 * 1024;
/// 每条流"等待中的帧字节"上限。`FrameError::Truncated` 会把已到的字节全部
/// 留在缓冲里，而帧长字段可以声明到 2^62——QUIC 流控窗口随交付自动扩展，
/// 不会产生背压，不设上限就是单连接内存线性吸血。取 256KB：请求 HEADERS 的
/// 合法上限由 `max_field_section_size` 约束且远小于此，控制/QPACK 流的合法
/// 帧更小；DATA 大帧不驻留（按 16KB 分片消费），不受此限。
const MAX_PENDING_FRAME_BYTES: usize = 256 * 1024;

/// 构造 `Alt-Svc` 值。`port` 是 UDP 监听端口，`max_age` 为 `ma`（秒）。
pub fn alt_svc_value(port: u16, max_age: u32) -> String {
    format!("h3=\":{port}\"; ma={max_age}")
}

/// `xorevia-rt` 需要实现的最小发送面。测试用一个记录型假实现即可覆盖协议逻辑。
pub trait Transport {
    fn open_uni(&mut self) -> Option<u64>;
    fn send(&mut self, id: u64, data: &[u8], fin: bool);
    fn reset(&mut self, id: u64, code: u64);
    /// 请求对端停止在本流上继续发送（QUIC 的 STOP_SENDING）：拒收请求时
    /// 掐断对端上传用，发送半区不受影响。
    fn stop(&mut self, id: u64, code: u64);
}

impl Transport for QuicConnection {
    fn open_uni(&mut self) -> Option<u64> {
        QuicConnection::open_uni(self)
    }

    fn send(&mut self, id: u64, data: &[u8], fin: bool) {
        self.send_stream_data(id, data, fin);
    }

    fn reset(&mut self, id: u64, code: u64) {
        self.reset_stream(id, code);
    }

    fn stop(&mut self, id: u64, code: u64) {
        self.stop_sending(id, code);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct H3Config {
    /// 对端头部段解出后的字段总数上限（`SETTINGS_MAX_FIELD_SECTION_SIZE`）。
    pub max_field_section_size: u64,
    /// 通告给对端的 QPACK 动态表容量。首版为 0（只用静态表）。
    pub qpack_max_table_capacity: u64,
    /// 通告给对端的 QPACK 阻塞流上限。首版为 0。
    pub qpack_blocked_streams: u64,
    /// 请求体上限，超过按 413 处理。
    pub max_body_bytes: usize,
}

impl Default for H3Config {
    fn default() -> Self {
        H3Config {
            max_field_section_size: 32 * 1024,
            qpack_max_table_capacity: 0,
            qpack_blocked_streams: 0,
            max_body_bytes: 8 * 1024 * 1024,
        }
    }
}

#[derive(Clone, Debug)]
pub enum H3Error {
    /// 连接级：调用方应 `close_app(code, msg)`。
    Connection { code: ErrorCode, msg: String },
    /// 流级：调用方应只重置该请求流。
    Stream {
        id: u64,
        code: ErrorCode,
        msg: String,
    },
}

impl H3Error {
    pub fn code(&self) -> ErrorCode {
        match self {
            H3Error::Connection { code, .. } | H3Error::Stream { code, .. } => *code,
        }
    }

    pub fn message(&self) -> &str {
        match self {
            H3Error::Connection { msg, .. } | H3Error::Stream { msg, .. } => msg,
        }
    }

    pub fn stream_id(&self) -> Option<u64> {
        match self {
            H3Error::Stream { id, .. } => Some(*id),
            H3Error::Connection { .. } => None,
        }
    }
}

impl std::fmt::Display for H3Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            H3Error::Connection { code, msg } => {
                write!(f, "HTTP/3 连接错误 {code}: {msg}")
            }
            H3Error::Stream { id, code, msg } => {
                write!(f, "请求流 {id} 错误 {code}: {msg}")
            }
        }
    }
}

impl std::error::Error for H3Error {}

/// 应用可见事件。
// 变体大小差异来自内嵌的 `Request`；事件要直接交给应用层，保持按值持有。
#[derive(Debug)]
#[allow(clippy::large_enum_variant)]
pub enum Event {
    /// 一个请求已经收齐（HEADERS + 可选 DATA/trailers + FIN）。
    Request {
        id: u64,
        request: Request,
        /// 报体超过上限；调用方应按 413 处理（与 h2 路径一致）。
        too_large: bool,
    },
    /// 对端重置了请求流。
    Cancelled { id: u64 },
    /// 对端发了 GOAWAY：`last_stream_id` 之后不会再开新请求。
    GoAway { last_stream_id: u64 },
    /// 对端 SETTINGS 已解析（诊断/指标用）。
    Settings(PeerSettings),
}

/// 一次响应编码的产物：头部帧 + 报体（由调用方决定怎么发）。
pub struct EncodedResponse {
    pub header_frame: Vec<u8>,
    pub body: Body,
    /// 头部即结束（HEAD/204/304/空报体）：调用方应把 FIN 附在头部帧上。
    pub end_on_head: bool,
}

/// 请求流上的累积状态。
#[derive(Debug)]
struct RequestState {
    buf: Vec<u8>,
    headers_seen: bool,
    trailers_seen: bool,
    /// 已接收字段段（首部 + trailers）的 RFC 9114 口径总字节数。
    field_section_bytes: usize,
    method: Method,
    path: String,
    scheme: Option<String>,
    authority: Option<String>,
    /// 请求首部声明的 Content-Length；流式投递后仍用于逐帧校验。
    declared_body: Option<usize>,
    headers: HeaderMap,
    cookies: Vec<Vec<u8>>,
    /// 尚未升级为流式时聚合的报体（≤ 阈值）。
    body: Vec<u8>,
    /// 流式模式：待冲刷到 `body_tx` 的分片。
    pending_body: Vec<u8>,
    /// 流式模式下交给业务的接收端；`Request` 构建时被取走。
    body_rx: Option<Body>,
    /// 流式模式下把分片推给业务；`None` 表示尚未进入流式或已结束（EOF）。
    body_tx: Option<BodySender>,
    /// 流式模式已接收的报体字节数（用于 `max_body_bytes` 上限）。
    body_received: usize,
    /// 已计入连接级聚合预算的字节数；拒绝/结束时必须原额释放。
    accounted_body: usize,
    accounted_headers: usize,
    /// 正在分片消费的 DATA 帧剩余载荷（帧头已读，载荷按 16KB 推进）。
    data_remaining: u64,
    /// 请求事件是否已投递给业务（流式/超限路径会在 FIN 之前投递）。
    emitted: bool,
    too_large: bool,
    done: bool,
}

/// 单向流的解析状态。类型前缀可能跨 QUIC 事件到达，所以要留住字节。
#[derive(Debug)]
enum UniState {
    Prefix { buf: Vec<u8> },
    Control { buf: Vec<u8> },
    QpackEncoder { buf: Vec<u8> },
    QpackDecoder { buf: Vec<u8> },
    Ignored,
}

/// HTTP/3 连接（服务端）。
pub struct Connection {
    cfg: H3Config,
    started: bool,
    qpack: Qpack,
    control: Option<u64>,
    qpack_encoder: Option<u64>,
    qpack_decoder: Option<u64>,
    /// 对端关键单向流的类型位图，与服务端自己打开的流分开记账。
    peer_critical: u8,
    control_stream: ControlStream,
    peer_settings: Option<PeerSettings>,
    goaway: Option<u64>,
    uni: BTreeMap<u64, UniState>,
    requests: BTreeMap<u64, RequestState>,
    /// 连接级接收预算；按实际收到的字节计费，流式交给业务后也不能提前释放。
    body_inflight: usize,
    field_section_inflight: usize,
    events: Vec<Event>,
}

impl Connection {
    pub fn new(cfg: H3Config) -> Connection {
        Connection {
            cfg,
            started: false,
            qpack: Qpack::new(cfg.qpack_max_table_capacity as usize),
            control: None,
            qpack_encoder: None,
            qpack_decoder: None,
            peer_critical: 0,
            control_stream: ControlStream::new(),
            peer_settings: None,
            goaway: None,
            uni: BTreeMap::new(),
            requests: BTreeMap::new(),
            body_inflight: 0,
            field_section_inflight: 0,
            events: Vec::new(),
        }
    }

    pub fn is_started(&self) -> bool {
        self.started
    }

    pub fn settings(&self) -> Option<PeerSettings> {
        self.peer_settings
    }

    /// 还没有收齐（或还没投递给业务）的请求流数量。
    ///
    /// 排空关闭时用它判断"是否还有在途请求"：GOAWAY 发出后继续服务已开的流，
    /// 直到这个计数归零再关连接（与 nginx 的 `worker_shutdown_timeout` 语义接近）。
    pub fn open_requests(&self) -> usize {
        self.requests.len()
    }

    /// 在控制流上发 GOAWAY（RFC 9114 §5.2）。
    ///
    /// `last_stream_id` 是"本端已承诺处理的最大请求流 ID"：大于它的流对端应视为被拒绝，
    /// 这比"直接关连接"更贴近客户端重试语义。握手尚未完成时静默忽略。
    pub fn send_goaway<T: Transport>(&mut self, t: &mut T, last_stream_id: u64) {
        let Some(control) = self.control else {
            return;
        };
        let mut frame = Vec::new();
        h3frame::write_goaway(&mut frame, last_stream_id);
        t.send(control, &frame, false);
    }

    /// 握手完成：开控制流 + 两条 QPACK 单向流，并发出 SETTINGS。
    ///
    /// 顺序与 RFC 9114 §6.2.1 一致：控制流第一个字节是流类型、第一帧是 SETTINGS。
    pub fn on_handshake<T: Transport>(&mut self, t: &mut T) -> Result<(), H3Error> {
        if self.started {
            return Ok(());
        }
        self.started = true;

        let control = t.open_uni().ok_or_else(|| H3Error::Connection {
            code: ErrorCode::H3_INTERNAL_ERROR,
            msg: "无法创建控制流（对端 uni 流额度为 0）".to_string(),
        })?;
        self.control = Some(control);
        let mut head = Vec::new();
        h3frame::write_stream_type(&mut head, stream_type::CONTROL);
        t.send(control, &head, false);

        let mut w = SettingsWriter::new();
        w.set(
            h3frame::setting::QPACK_MAX_TABLE_CAPACITY,
            self.cfg.qpack_max_table_capacity,
        )
        .map_err(settings_err)?;
        w.set(
            h3frame::setting::MAX_FIELD_SECTION_SIZE,
            self.cfg.max_field_section_size,
        )
        .map_err(settings_err)?;
        w.set(
            h3frame::setting::QPACK_BLOCKED_STREAMS,
            self.cfg.qpack_blocked_streams,
        )
        .map_err(settings_err)?;
        let mut settings_frame = Vec::new();
        h3frame::write_settings(&mut settings_frame, &w.finish());
        t.send(control, &settings_frame, false);

        let enc = t.open_uni().ok_or_else(|| H3Error::Connection {
            code: ErrorCode::H3_INTERNAL_ERROR,
            msg: "无法创建 QPACK 编码器流".to_string(),
        })?;
        self.qpack_encoder = Some(enc);
        let mut head = Vec::new();
        h3frame::write_stream_type(&mut head, stream_type::QPACK_ENCODER);
        t.send(enc, &head, false);

        let dec = t.open_uni().ok_or_else(|| H3Error::Connection {
            code: ErrorCode::H3_INTERNAL_ERROR,
            msg: "无法创建 QPACK 解码器流".to_string(),
        })?;
        self.qpack_decoder = Some(dec);
        let mut head = Vec::new();
        h3frame::write_stream_type(&mut head, stream_type::QPACK_DECODER);
        t.send(dec, &head, false);

        Ok(())
    }

    pub fn events(&mut self) -> Vec<Event> {
        std::mem::take(&mut self.events)
    }

    /// 处理 QUIC 层事件。`Cancelled` 之后该请求流不可再写。
    pub fn on_quic_event<T: Transport>(&mut self, t: &mut T, ev: QuicEvent) -> Result<(), H3Error> {
        match ev {
            QuicEvent::HandshakeDone => self.on_handshake(t),
            QuicEvent::Stream { id, data, fin } => {
                let events = self.on_stream(t, id, &data, fin)?;
                self.events.extend(events);
                Ok(())
            }
            QuicEvent::StreamReset { id, .. } => {
                if let Some(mut st) = self.requests.remove(&id) {
                    self.release_request_budget(&mut st);
                    self.events.push(Event::Cancelled { id });
                }
                if matches!(self.uni.get(&id), Some(UniState::Control { .. })) {
                    return Err(H3Error::Connection {
                        code: ErrorCode::H3_CLOSED_CRITICAL_STREAM,
                        msg: "控制流被对端复位".to_string(),
                    });
                }
                if matches!(
                    self.uni.get(&id),
                    Some(UniState::QpackEncoder { .. } | UniState::QpackDecoder { .. })
                ) {
                    return Err(H3Error::Connection {
                        code: ErrorCode::H3_CLOSED_CRITICAL_STREAM,
                        msg: "QPACK 关键流被对端复位".to_string(),
                    });
                }
                self.uni.remove(&id);
                Ok(())
            }
            QuicEvent::Closed { .. } => Ok(()),
        }
    }

    /// 一条流上来了新字节。
    pub fn on_stream<T: Transport>(
        &mut self,
        t: &mut T,
        id: u64,
        data: &[u8],
        fin: bool,
    ) -> Result<Vec<Event>, H3Error> {
        let sid = StreamId::from_raw(id);
        match (sid.initiator(), sid.dir()) {
            (Side::Client, Dir::Uni) => self.on_client_uni(t, id, data, fin),
            (Side::Client, Dir::Bidi) => self.on_request(t, id, data, fin),
            _ => Ok(Vec::new()),
        }
    }

    // ------------------------------------------------------------ 客户端单向流

    fn on_client_uni<T: Transport>(
        &mut self,
        t: &mut T,
        id: u64,
        data: &[u8],
        fin: bool,
    ) -> Result<Vec<Event>, H3Error> {
        let mut st = self
            .uni
            .remove(&id)
            .unwrap_or(UniState::Prefix { buf: Vec::new() });
        let mut events = Vec::new();
        let result = self.drive_uni(t, id, &mut st, data, fin, &mut events);
        // 已结束且没有待读字节的流直接从表里删掉，避免长连接上单向流状态堆积
        let keep = match &st {
            UniState::Prefix { buf } => !fin || !buf.is_empty(),
            UniState::Control { .. } => !fin,
            UniState::QpackEncoder { .. } => !fin,
            UniState::QpackDecoder { .. } => !fin,
            UniState::Ignored => !fin,
        };
        if keep {
            self.uni.insert(id, st);
        }
        result.map(|_| events)
    }

    fn drive_uni<T: Transport>(
        &mut self,
        _t: &mut T,
        _id: u64,
        st: &mut UniState,
        data: &[u8],
        fin: bool,
        events: &mut Vec<Event>,
    ) -> Result<(), H3Error> {
        let mut just_typed = false;
        if matches!(st, UniState::Prefix { .. }) {
            // 先把缓冲区取出来，避免 `buf` 与 `*st` 的借用重叠
            let mut buf = match st {
                UniState::Prefix { buf } => std::mem::take(buf),
                _ => unreachable!(),
            };
            buf.extend_from_slice(data);
            let (mut ty, used) = match h3frame::read_stream_type(&buf, 0) {
                Ok(v) => (Some(v.0), v.1),
                Err(FrameError::Truncated) => (None, 0),
                Err(e) => return Err(conn_err(e.code(), "单向流类型前缀非法")),
            };
            if ty.is_none() && fin {
                // 流类型必须至少一个变长整数；空流无法判定类型
                return Err(H3Error::Connection {
                    code: ErrorCode::H3_STREAM_CREATION_ERROR,
                    msg: "客户端单向流在写出类型前缀前就结束了".to_string(),
                });
            }
            if let Some(t) = ty.take() {
                buf.drain(..used);
                just_typed = true;
                let (bit, duplicate) = match t {
                    stream_type::CONTROL => (0b001, self.peer_critical & 0b001 != 0),
                    stream_type::QPACK_ENCODER => (0b010, self.peer_critical & 0b010 != 0),
                    stream_type::QPACK_DECODER => (0b100, self.peer_critical & 0b100 != 0),
                    _ => (0, false),
                };
                if duplicate {
                    return Err(conn_err(
                        ErrorCode::H3_STREAM_CREATION_ERROR,
                        "同类型关键单向流只能创建一次",
                    ));
                }
                self.peer_critical |= bit;
                match t {
                    stream_type::CONTROL => *st = UniState::Control { buf },
                    stream_type::QPACK_ENCODER => *st = UniState::QpackEncoder { buf },
                    stream_type::QPACK_DECODER => *st = UniState::QpackDecoder { buf },
                    _ => *st = UniState::Ignored,
                }
            } else {
                *st = UniState::Prefix { buf };
                return Ok(());
            }
        }

        match st {
            UniState::Prefix { .. } => Ok(()),
            UniState::Control { buf } => {
                // 刚识别出类型时，data 已经在 buf 里，不能重复追加
                if !just_typed {
                    buf.extend_from_slice(data);
                }
                // "等待中的帧字节"上限：Truncated 帧会整帧驻留缓冲，而帧长字段
                // 可以声明到 2^62——QUIC 流控不产生背压，必须有硬上限兜底
                //（见 MAX_PENDING_FRAME_BYTES）。控制流是连接级关键流，超限
                // 按 H3_EXCESSIVE_LOAD 关连接。
                if buf.len() > MAX_PENDING_FRAME_BYTES {
                    return Err(conn_err(
                        ErrorCode::H3_EXCESSIVE_LOAD,
                        "控制流等待中的帧字节超过上限",
                    ));
                }
                loop {
                    match h3frame::read(buf, 0) {
                        Ok((frame, used)) => {
                            if self.control_stream.first_frame_was_not_settings(&frame) {
                                return Err(conn_err(
                                    ErrorCode::H3_MISSING_SETTINGS,
                                    "控制流首帧不是 SETTINGS",
                                ));
                            }
                            match self.control_stream.accept(&frame) {
                                Ok(ControlEvent::Settings(s)) => {
                                    self.peer_settings = Some(s);
                                    events.push(Event::Settings(s));
                                }
                                Ok(ControlEvent::Goaway(last)) => {
                                    self.goaway = Some(last);
                                    events.push(Event::GoAway {
                                        last_stream_id: last,
                                    });
                                }
                                Ok(_) => {}
                                Err(code) => {
                                    return Err(conn_err(code, "控制流上的帧不合法"));
                                }
                            }
                            buf.drain(..used);
                        }
                        Err(FrameError::Truncated) => break,
                        Err(e) => return Err(conn_err(e.code(), "控制流帧不合法")),
                    }
                }
                if fin {
                    return Err(H3Error::Connection {
                        code: ErrorCode::H3_CLOSED_CRITICAL_STREAM,
                        msg: "控制流被对端关闭".to_string(),
                    });
                }
                Ok(())
            }
            UniState::QpackEncoder { buf } => {
                if fin {
                    return Err(conn_err(
                        ErrorCode::H3_CLOSED_CRITICAL_STREAM,
                        "QPACK 编码器流被对端关闭",
                    ));
                }
                if !just_typed {
                    buf.extend_from_slice(data);
                }
                // 与控制流同一上限口径：半条指令也会整体驻留缓冲（帧长/指令
                // 长度声明不受窗口约束），必须有硬上限
                if buf.len() > MAX_PENDING_FRAME_BYTES {
                    return Err(conn_err(
                        ErrorCode::H3_EXCESSIVE_LOAD,
                        "QPACK 编码器流等待中的指令字节超过上限",
                    ));
                }
                let n = scan_encoder_stream(buf);
                let complete = buf[..n].to_vec();
                buf.drain(..n);
                if !complete.is_empty()
                    && let Err(e) = self.qpack.apply_encoder_stream(&complete)
                {
                    return Err(conn_err(qpack_code(&e), "QPACK 编码器流指令不合法"));
                }
                Ok(())
            }
            UniState::QpackDecoder { buf } => {
                if fin {
                    return Err(conn_err(
                        ErrorCode::H3_CLOSED_CRITICAL_STREAM,
                        "QPACK 解码器流被对端关闭",
                    ));
                }
                if !just_typed {
                    buf.extend_from_slice(data);
                }
                // 与编码器流同一上限口径
                if buf.len() > MAX_PENDING_FRAME_BYTES {
                    return Err(conn_err(
                        ErrorCode::H3_EXCESSIVE_LOAD,
                        "QPACK 解码器流等待中的指令字节超过上限",
                    ));
                }
                let n = scan_decoder_stream(buf);
                let complete = buf[..n].to_vec();
                buf.drain(..n);
                if !complete.is_empty() {
                    // 本端容量为 0、从不发送插入指令，因此"已发插入数"恒为 0
                    if let Err(e) = self.qpack.apply_decoder_stream(&complete, 0) {
                        return Err(conn_err(qpack_code(&e), "QPACK 解码器流指令不合法"));
                    }
                }
                Ok(())
            }
            UniState::Ignored => Ok(()),
        }
    }

    // ------------------------------------------------------------ 请求流

    fn on_request<T: Transport>(
        &mut self,
        t: &mut T,
        id: u64,
        data: &[u8],
        fin: bool,
    ) -> Result<Vec<Event>, H3Error> {
        if let Some(last) = self.goaway
            && id >= last
        {
            // GOAWAY 之后新开的请求直接拒绝，不解析也不投递给业务
            t.reset(id, ErrorCode::H3_REQUEST_REJECTED.0);
            return Ok(Vec::new());
        }
        let mut st = self.requests.remove(&id).unwrap_or_else(new_request_state);
        let mut events = Vec::new();
        let result = self.drive_request(t, id, &mut st, data, fin, &mut events);
        if st.done || result.is_err() {
            self.release_request_budget(&mut st);
        }
        if !st.done {
            self.requests.insert(id, st);
        }
        result.map(|_| events)
    }

    fn drive_request<T: Transport>(
        &mut self,
        t: &mut T,
        id: u64,
        st: &mut RequestState,
        data: &[u8],
        fin: bool,
        events: &mut Vec<Event>,
    ) -> Result<(), H3Error> {
        // 帧借用缓冲区；先把缓冲区从 `st` 里摘出来，避免 `&mut st` 与 `&st.buf` 冲突
        let mut buf = std::mem::take(&mut st.buf);
        buf.extend_from_slice(data);
        // "等待中的帧字节"上限（MAX_PENDING_FRAME_BYTES）：Truncated 的帧整帧
        // 驻留缓冲且帧长可声明到 2^62，QUIC 流控不产生背压。请求流是流级错误
        // ——按 H3_EXCESSIVE_LOAD 重置该流，不影响连接上的其它请求。
        // DATA 大帧不受此限：那条路径按 16KB 分片消费，缓冲始终在片段量级。
        if buf.len() > MAX_PENDING_FRAME_BYTES {
            return Err(H3Error::Stream {
                id,
                code: ErrorCode::H3_EXCESSIVE_LOAD,
                msg: "请求流等待中的帧字节超过上限".to_string(),
            });
        }
        loop {
            // 大 DATA 帧按 16KB 分片消费：既不等整帧到齐（否则缓冲=报体大小），
            // 也不把帧头误当成新帧。`data_remaining` 只在两者之间传递。
            if st.data_remaining > 0 {
                let take = (st.data_remaining as usize).min(buf.len()).min(BODY_FLUSH);
                if take == 0 {
                    break;
                }
                {
                    let frame = Frame::Data(&buf[..take]);
                    self.handle_request_frame(t, id, st, &frame)?;
                }
                buf.drain(..take);
                st.data_remaining -= take as u64;
                self.maybe_emit_request(id, st, events)?;
                continue;
            }
            if let Ok((ty, len, head)) = h3frame::read_head(&buf, 0)
                && ty == h3frame::frame_type::DATA
                && len > BODY_FLUSH as u64
            {
                buf.drain(..head);
                st.data_remaining = len;
                continue;
            }
            match h3frame::read(&buf, 0) {
                Ok((frame, used)) => {
                    self.handle_request_frame(t, id, st, &frame)?;
                    buf.drain(..used);
                    self.maybe_emit_request(id, st, events)?;
                }
                Err(FrameError::Truncated) => break,
                Err(e) => {
                    return Err(H3Error::Stream {
                        id,
                        code: e.code(),
                        msg: "请求流帧不合法".to_string(),
                    });
                }
            }
        }
        st.buf = buf;

        if fin && st.data_remaining > 0 {
            return Err(H3Error::Stream {
                id,
                code: ErrorCode::H3_FRAME_ERROR,
                msg: "DATA 帧载荷不完整".to_string(),
            });
        }

        if fin {
            if !st.too_large
                && st
                    .declared_body
                    .is_some_and(|n| st.body_received != n)
            {
                return Err(H3Error::Stream {
                    id,
                    code: ErrorCode::H3_MESSAGE_ERROR,
                    msg: "DATA 总长度与 Content-Length 不一致".to_string(),
                });
            }
            if !st.headers_seen {
                return Err(H3Error::Stream {
                    id,
                    code: ErrorCode::H3_REQUEST_INCOMPLETE,
                    msg: "请求流在 HEADERS 之前结束".to_string(),
                });
            }
            if st.emitted {
                // 流式路径：冲刷剩余分片并关闭通道（接收端读完缓冲区后得到 EOF）
                flush_body(st);
                flush_body_tail(st);
                st.body_tx = None;
                st.done = true;
                return Ok(());
            }
            let body = if st.too_large || st.body.is_empty() {
                Body::Empty
            } else {
                Body::Fixed(Bytes::from(std::mem::take(&mut st.body)))
            };
            let req = match st.build_request(body) {
                Ok(r) => r,
                Err(()) => {
                    return Err(H3Error::Stream {
                        id,
                        code: ErrorCode::H3_MESSAGE_ERROR,
                        msg: "伪头部不完整或重复".to_string(),
                    });
                }
            };
            st.done = true;
            events.push(Event::Request {
                id,
                request: req,
                too_large: st.too_large,
            });
        }
        Ok(())
    }

    fn release_request_budget(&mut self, st: &mut RequestState) {
        self.body_inflight = self.body_inflight.saturating_sub(st.accounted_body);
        self.field_section_inflight = self
            .field_section_inflight
            .saturating_sub(st.accounted_headers);
        st.accounted_body = 0;
        st.accounted_headers = 0;
    }

    fn body_fits_budgets(&self, st: &RequestState, incoming: usize) -> bool {
        st.body_received
            .checked_add(incoming)
            .is_some_and(|n| n <= self.cfg.max_body_bytes)
            && self
                .body_inflight
                .checked_add(incoming)
                .is_some_and(|n| n <= self.cfg.max_body_bytes)
    }

    fn charge_body(&mut self, st: &mut RequestState, incoming: usize) {
        st.body_received = st.body_received.saturating_add(incoming);
        st.accounted_body = st.accounted_body.saturating_add(incoming);
        self.body_inflight = self.body_inflight.saturating_add(incoming);
    }

    /// 报体流式阈值：不超过 `max_body_bytes`，小请求继续聚合。
    fn body_threshold(&self) -> usize {
        self.cfg.max_body_bytes.clamp(1, STREAM_BODY_THRESHOLD)
    }

    /// 413 判定落定（只在 `too_large` 首次翻转时调用一次）：对请求流同时发出
    /// STOP_SENDING 与 RESET_STREAM，错误码都是 `H3_REQUEST_REJECTED`。
    ///
    /// 为什么两者都要：只丢 DATA 帧（旧行为）挡不住对端继续上传——流控窗口
    /// 随交付自动扩展，"解密-丢弃"没有背压；STOP_SENDING 让对端立刻停止发送，
    /// RESET_STREAM 以 RFC 9114 §4.1.1 的语义明确拒绝该请求。请求事件（413
    /// 投递）与复位各只发生一次，由 `too_large` 的翻转点保证。
    fn note_too_large<T: Transport>(&mut self, t: &mut T, id: u64, st: &mut RequestState) {
        if st.too_large {
            return;
        }
        st.too_large = true;
        self.body_inflight = self.body_inflight.saturating_sub(st.accounted_body);
        st.accounted_body = 0;
        t.stop(id, ErrorCode::H3_REQUEST_REJECTED.0);
        t.reset(id, ErrorCode::H3_REQUEST_REJECTED.0);
    }

    /// 流式/超限路径提前投递请求事件（不必等 FIN）。
    ///
    /// 小包路径仍等 FIN 收齐后一次性投递，保持 `Body::Fixed` 与 trailers 合并语义。
    fn maybe_emit_request(
        &self,
        id: u64,
        st: &mut RequestState,
        events: &mut Vec<Event>,
    ) -> Result<(), H3Error> {
        if st.emitted || !st.headers_seen || (st.body_tx.is_none() && !st.too_large) {
            return Ok(());
        }
        let body = if st.too_large {
            Body::Empty
        } else {
            st.body_rx.take().unwrap_or(Body::Empty)
        };
        let req = st.build_request(body).map_err(|()| H3Error::Stream {
            id,
            code: ErrorCode::H3_MESSAGE_ERROR,
            msg: "伪头部不完整或重复".to_string(),
        })?;
        st.emitted = true;
        events.push(Event::Request {
            id,
            request: req,
            too_large: st.too_large,
        });
        Ok(())
    }

    fn handle_request_frame<T: Transport>(
        &mut self,
        t: &mut T,
        id: u64,
        st: &mut RequestState,
        frame: &Frame<'_>,
    ) -> Result<(), H3Error> {
        // 入站方向：PUSH_PROMISE 只能由服务端发，客户端发来就是错误
        if let Err(code) = h3frame::check_request_stream_frame(frame, false) {
            return Err(H3Error::Stream {
                id,
                code,
                msg: "请求流上出现了不该出现的帧".to_string(),
            });
        }
        match frame {
            Frame::Headers(section) => {
                if st.trailers_seen {
                    return Err(H3Error::Stream {
                        id,
                        code: ErrorCode::H3_FRAME_UNEXPECTED,
                        msg: "trailers 之后又出现 HEADERS".to_string(),
                    });
                }
                let section_limit = self
                    .cfg
                    .max_field_section_size
                    .saturating_sub(st.field_section_bytes as u64)
                    .min(
                        (self.cfg.max_field_section_size as usize)
                            .saturating_sub(self.field_section_inflight) as u64,
                    ) as usize;
                let decoded =
                    self.qpack
                        .decode_section_capped(id, section, section_limit)
                        .map_err(|e| H3Error::Stream {
                            id,
                            code: if matches!(e, QpackError::FieldSectionTooLarge { .. }) {
                                ErrorCode::H3_EXCESSIVE_LOAD
                            } else {
                                qpack_code(&e)
                            },
                            msg: format!("QPACK 字段段解码失败: {e:?}"),
                        })?;
                // RFC 9114 §4.2：字段段预算按 name+value+32 累加，而不是只看
                // 单个字段名。首部与 trailers 共享同一条流预算；连接级总账
                // 同时限制多条慢请求的头部驻留，且 QPACK 已在循环内提前截断。
                let decoded_size = decoded.fields.iter().fold(0usize, |n, f| {
                    n.saturating_add(f.name.len())
                        .saturating_add(f.value.len())
                        .saturating_add(32)
                });
                st.field_section_bytes = st.field_section_bytes.saturating_add(decoded_size);
                self.field_section_inflight = self
                    .field_section_inflight
                    .saturating_add(decoded_size);
                st.accounted_headers = st.accounted_headers.saturating_add(decoded_size);
                if !st.headers_seen {
                    st.apply_request_headers(id, decoded.fields)?;
                    st.headers_seen = true;
                    // 声明长度已经超限：不必收报体，直接按 413 投递
                    if let Some(n) = st.declared_body
                        && n > self.cfg.max_body_bytes
                    {
                        self.note_too_large(t, id, st);
                    }
                } else {
                    st.apply_trailers(id, decoded.fields)?;
                    st.trailers_seen = true;
                }
                if let Some(ack) = decoded.ack {
                    self.send_on_decoder_stream(t, ack);
                }
                Ok(())
            }
            Frame::Data(payload) => {
                if !st.headers_seen {
                    return Err(H3Error::Stream {
                        id,
                        code: ErrorCode::H3_FRAME_UNEXPECTED,
                        msg: "DATA 出现在 HEADERS 之前".to_string(),
                    });
                }
                if st.trailers_seen {
                    return Err(H3Error::Stream {
                        id,
                        code: ErrorCode::H3_FRAME_UNEXPECTED,
                        msg: "trailers 之后又出现 DATA".to_string(),
                    });
                }
                if st.too_large {
                    return Ok(());
                }
                if st
                    .declared_body
                    .is_some_and(|n| st.body_received.saturating_add(payload.len()) > n)
                {
                    return Err(H3Error::Stream {
                        id,
                        code: ErrorCode::H3_MESSAGE_ERROR,
                        msg: "DATA 超过 Content-Length 声明".to_string(),
                    });
                }
                if !self.body_fits_budgets(st, payload.len()) {
                    self.note_too_large(t, id, st);
                    if let Some(tx) = st.body_tx.take() {
                        let _ = tx.try_send(Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "HTTP/3 请求体超出单流或连接级 max_body_bytes",
                        )));
                    }
                    st.pending_body.clear();
                    st.body.clear();
                    return Ok(());
                }
                self.charge_body(st, payload.len());
                if st.body_tx.is_some() {
                    // 已在流式模式：累计到分片阈值后推给业务，内存不随报体增长
                    st.pending_body.extend_from_slice(payload);
                    flush_body(st);
                    return Ok(());
                }
                // 小包聚合：超过阈值再切流式（典型的小 POST 仍得到 Body::Fixed）
                st.body.extend_from_slice(payload);
                if st.body.len() > self.body_threshold() {
                    let capacity = self.cfg.max_body_bytes / BODY_FLUSH + 8;
                    let (tx, body) = Body::channel(capacity);
                    st.body_tx = Some(tx);
                    st.body_rx = Some(body);
                    st.pending_body = std::mem::take(&mut st.body);
                    st.body_received = st.pending_body.len();
                    flush_body(st);
                }
                Ok(())
            }
            // 保留形态 / 未知类型：按 §9 忽略
            Frame::Reserved { .. } => Ok(()),
            _ => Err(H3Error::Stream {
                id,
                code: ErrorCode::H3_FRAME_UNEXPECTED,
                msg: "请求流上出现了控制类帧".to_string(),
            }),
        }
    }

    fn send_on_decoder_stream<T: Transport>(&mut self, t: &mut T, ack: Vec<u8>) {
        if let Some(dec) = self.qpack_decoder {
            t.send(dec, &ack, false);
        }
    }

    // ------------------------------------------------------------ 响应

    /// 把 `xorevia-core::Response` 编码成 HEADERS 帧，并把报体交回调用方。
    ///
    /// 这里不做 IO：文件/流式报体由 `xorevia-rt` 分片读取后走 [`write_data`]。
    pub fn encode_response(
        &mut self,
        _id: u64,
        head_only: bool,
        resp: &mut Response,
    ) -> Result<EncodedResponse, H3Error> {
        let ctx = encoder::EncodeCtx {
            req_version: Version::Http11,
            head_only,
            keep_alive: true,
        };
        let _prepared = encoder::prepare(resp, &ctx);

        let status = resp.status();
        let mut fields = vec![field(
            b":status".to_vec(),
            status.as_u16().to_string().into_bytes(),
        )];
        let mut connection_tokens: Vec<Vec<u8>> = Vec::new();
        if let Some(v) = resp.headers().get("connection") {
            for token in v.split(|b| *b == b',') {
                let t = token.trim_ascii().to_ascii_lowercase();
                if !t.is_empty() {
                    connection_tokens.push(t);
                }
            }
        }
        for (name, value) in resp.headers().iter() {
            let lower = name.as_bytes().to_ascii_lowercase();
            if is_hop_by_hop(&lower) || connection_tokens.iter().any(|t| t == &lower) {
                continue;
            }
            fields.push(field(lower, value.to_vec()));
        }

        let body = std::mem::take(resp.body_mut());
        let no_body = head_only || status.body_must_be_empty();
        let empty_body = matches!(body, Body::Empty) || body.content_length() == Some(0);
        // 空报体但带 trailers（gRPC 的 trailers-only 响应）不能把 FIN 标在头部帧上：
        // 否则末尾 HEADERS 无处安放。与 `xorevia-h2/src/session.rs` 同一口径。
        let end_on_head = no_body || (empty_body && resp.trailers().is_empty());

        let section = Qpack::encode_section(&fields);
        let mut header_frame = Vec::new();
        h3frame::write_headers(&mut header_frame, &section.bytes);

        Ok(EncodedResponse {
            header_frame,
            body,
            end_on_head,
        })
    }

    /// 响应 trailers（gRPC 的 `grpc-status`/`grpc-message` 走这里）。
    ///
    /// 不含伪头；调用方应把返回的 HEADERS 帧作为请求流的最后一帧（附 FIN）。
    pub fn encode_trailers(&mut self, fields: &[(Vec<u8>, Vec<u8>)]) -> Vec<u8> {
        let mut connection_tokens: Vec<Vec<u8>> = Vec::new();
        for (name, value) in fields {
            if name.eq_ignore_ascii_case(b"connection") {
                for token in value.split(|b| *b == b',') {
                    let token = token.trim_ascii().to_ascii_lowercase();
                    if !token.is_empty() {
                        connection_tokens.push(token);
                    }
                }
            }
        }
        let fs: Vec<Field> = fields
            .iter()
            .filter(|(n, _)| {
                let lower = n.to_ascii_lowercase();
                !lower.starts_with(b":")
                    && !is_connection_specific_header(&lower)
                    && !matches!(&lower[..], b"content-length" | b"host" | b"te")
                    && !connection_tokens.iter().any(|t| t == &lower)
            })
            .map(|(n, v)| field(n.to_ascii_lowercase(), v.clone()))
            .collect();
        let section = Qpack::encode_section(&fs);
        let mut frame = Vec::new();
        h3frame::write_headers(&mut frame, &section.bytes);
        frame
    }
}

fn new_request_state() -> RequestState {
    RequestState {
        buf: Vec::new(),
        headers_seen: false,
        trailers_seen: false,
        field_section_bytes: 0,
        method: Method::Get,
        path: String::new(),
        scheme: None,
        authority: None,
        declared_body: None,
        headers: HeaderMap::new(),
        cookies: Vec::new(),
        body: Vec::new(),
        pending_body: Vec::new(),
        body_rx: None,
        body_tx: None,
        body_received: 0,
        accounted_body: 0,
        accounted_headers: 0,
        data_remaining: 0,
        emitted: false,
        too_large: false,
        done: false,
    }
}

impl RequestState {
    fn apply_request_headers(&mut self, id: u64, fields: Vec<Field>) -> Result<(), H3Error> {
        let stream_err = |code: ErrorCode, msg: &str| H3Error::Stream {
            id,
            code,
            msg: msg.to_string(),
        };
        let message_err = |msg: &str| stream_err(ErrorCode::H3_MESSAGE_ERROR, msg);
        let mut method = None;
        let mut path = None;
        let mut regular_seen = false;
        let mut host_seen = false;
        for f in fields {
            if f.name.is_empty() {
                return Err(message_err("空字段名"));
            }
            let name = f
                .name
                .iter()
                .copied()
                .map(|b| b.to_ascii_lowercase())
                .collect::<Vec<u8>>();
            // RFC 9114 与 h1 解析器同口径：字段名必须是合法 token（伪头跳过
            // 引导':'）、字段值不得含控制字符。放走 CR/LF 会被代理的
            // encode_request_head 原样写给 HTTP/1.1 上游，构成请求走私。
            let token_span: &[u8] = if name[0] == b':' { &name[1..] } else { &name };
            if token_span.is_empty() || token_span.iter().any(|b| !is_token_byte(*b)) {
                return Err(message_err("字段名含非法字符"));
            }
            if f.value
                .iter()
                .any(|b| (*b < 0x20 && *b != b'\t') || *b == 0x7f)
            {
                return Err(message_err("字段值含控制字符"));
            }
            if name[0] == b':' {
                if regular_seen {
                    return Err(message_err("伪头部必须位于普通字段之前"));
                }
                let value =
                    String::from_utf8(f.value).map_err(|_| message_err("伪头部值不是 UTF-8"))?;
                match &name[1..] {
                    b"method" => {
                        if method.is_some() {
                            return Err(message_err("伪头部重复"));
                        }
                        // 与 h2 / HTTP-1.1 同口径：通用字段值检查放行空格，
                        // 但 :method 会被代理原样写进上游请求行，必须是完整 token。
                        if value.is_empty()
                            || value.as_bytes().iter().any(|b| !is_token_byte(*b))
                        {
                            return Err(message_err(":method 含非法字符"));
                        }
                        method = Some(Method::from_token(value.as_bytes()));
                    }
                    b"path" => {
                        if path.is_some() {
                            return Err(message_err("伪头部重复"));
                        }
                        if value.is_empty() {
                            return Err(message_err(":path 为空"));
                        }
                        path = Some(value);
                    }
                    b"scheme" => {
                        if self.scheme.is_some() {
                            return Err(message_err("伪头部重复"));
                        }
                        if !matches!(value.as_str(), "http" | "https") {
                            return Err(message_err(":scheme 只允许 http/https"));
                        }
                        self.scheme = Some(value);
                    }
                    b"authority" => {
                        if self.authority.is_some() {
                            return Err(message_err("伪头部重复"));
                        }
                        if value.is_empty() {
                            return Err(message_err(":authority 为空"));
                        }
                        self.authority = Some(value);
                    }
                    _ => return Err(message_err("未知伪头部")),
                }
                continue;
            }
            regular_seen = true;
            if f.name.iter().any(|b| b.is_ascii_uppercase()) {
                return Err(message_err("字段名含大写字母"));
            }
            if is_connection_specific_header(&name[..]) {
                return Err(message_err("请求带连接相关头"));
            }
            if &name[..] == b"te" && f.value != b"trailers" {
                return Err(message_err("te 只允许 trailers"));
            }
            if &name[..] == b"host" {
                if host_seen || f.value.iter().all(|b| *b == b' ' || *b == b'\t') {
                    return Err(message_err("Host 重复或为空"));
                }
                host_seen = true;
            }
            if &name[..] == b"content-length" {
                if self.declared_body.is_some()
                    || f.value.is_empty()
                    || !f.value.iter().all(u8::is_ascii_digit)
                {
                    return Err(message_err("Content-Length 非法或重复"));
                }
                let n = std::str::from_utf8(&f.value)
                    .ok()
                    .and_then(|s| s.parse::<usize>().ok())
                    .ok_or_else(|| message_err("Content-Length 超出可表示范围"))?;
                self.declared_body = Some(n);
            }
            if &name[..] == b"cookie" {
                self.cookies.push(f.value);
                continue;
            }
            self.headers
                .append(HeaderName::from_raw(Bytes::from(name)), f.value);
        }

        self.method = method.ok_or_else(|| message_err("缺少必需的伪头部"))?;
        self.path = path.ok_or_else(|| message_err("缺少必需的伪头部"))?;
        if self.scheme.is_none() {
            return Err(message_err("缺少必需的伪头部"));
        }
        if let Some(a) = self.authority.take() {
            if let Some(host) = self.headers.get("host") {
                let host = host.trim_ascii();
                if host != a.as_bytes() {
                    return Err(message_err(":authority 与 Host 不一致"));
                }
            } else {
                self.headers.insert(
                    HeaderName::from_raw(Bytes::from_static(b"host")),
                    Bytes::from(a),
                );
            }
        }
        if !self.headers.contains("host") {
            return Err(message_err("请求缺少 Host/:authority"));
        }
        if !self.cookies.is_empty() {
            let mut merged = Vec::new();
            for (i, c) in self.cookies.drain(..).enumerate() {
                if i > 0 {
                    merged.extend_from_slice(b"; ");
                }
                merged.extend_from_slice(&c);
            }
            self.headers.remove("cookie");
            self.headers.insert(
                HeaderName::from_raw(Bytes::from_static(b"cookie")),
                Bytes::from(merged),
            );
        }
        Ok(())
    }

    fn apply_trailers(&mut self, id: u64, fields: Vec<Field>) -> Result<(), H3Error> {
        // trailers 里出现伪头 = 消息结构错误（ RFC 9114 §4.1.2：伪头只允许在首个 HEADERS 里）
        for f in fields {
            if f.name.first() == Some(&b':') {
                return Err(H3Error::Stream {
                    id,
                    code: ErrorCode::H3_MESSAGE_ERROR,
                    msg: "trailers 中出现伪头部".to_string(),
                });
            }
            let name = f.name.iter().copied().map(|b| b.to_ascii_lowercase());
            // trailers 与首部同口径：token 名 + 值无控制字符（走私面相同）
            let name = name.collect::<Vec<u8>>();
            if name.is_empty() || name.iter().any(|b| !is_token_byte(*b)) {
                return Err(H3Error::Stream {
                    id,
                    code: ErrorCode::H3_MESSAGE_ERROR,
                    msg: "trailer 字段名含非法字符".to_string(),
                });
            }
            if f.value
                .iter()
                .any(|b| (*b < 0x20 && *b != b'\t') || *b == 0x7f)
            {
                return Err(H3Error::Stream {
                    id,
                    code: ErrorCode::H3_MESSAGE_ERROR,
                    msg: "trailer 字段值含控制字符".to_string(),
                });
            }
            if is_connection_specific_header(&name[..]) {
                return Err(H3Error::Stream {
                    id,
                    code: ErrorCode::H3_MESSAGE_ERROR,
                    msg: "trailer 带连接相关头".to_string(),
                });
            }
            if matches!(
                &name[..],
                b"content-length" | b"host" | b"te"
            ) {
                return Err(H3Error::Stream {
                    id,
                    code: ErrorCode::H3_MESSAGE_ERROR,
                    msg: "trailer 不允许 Content-Length/Host/TE".to_string(),
                });
            }
            self.headers
                .append(HeaderName::from_raw(Bytes::from(name)), f.value);
        }
        Ok(())
    }

    /// 用已解析的请求头构建 `Request`（body 由调用方决定：聚合后的 `Fixed` 或流式接收端）。
    fn build_request(&mut self, body: Body) -> Result<Request, ()> {
        let headers = std::mem::take(&mut self.headers);
        let mut req = Request::build(self.method.clone(), &self.path, headers, body).ok_or(())?;
        req.extensions_mut().insert(TlsEstablished(true));
        Ok(req)
    }
}

/// 连接级字段不允许出现在请求首部，也不允许藏在 trailers 里。
/// trailer 被折进业务可见的 `Request` 后若转发给 HTTP/1.1 上游，会造成分帧歧义。
fn is_connection_specific_header(name: &[u8]) -> bool {
    matches!(
        name,
        b"connection" | b"keep-alive" | b"proxy-connection" | b"transfer-encoding" | b"upgrade"
    )
}

fn field(name: Vec<u8>, value: Vec<u8>) -> Field {
    Field {
        name,
        value,
        never_indexed: false,
    }
}

/// 把待发分片按 [`BODY_FLUSH`] 冲刷到业务通道。容量不足时留在 `pending_body`
/// 等下一轮（绝不阻塞协议循环）。`tx.capacity()` 先探再发，`try_send` 不会因满丢数据。
fn flush_body(st: &mut RequestState) {
    let Some(tx) = st.body_tx.clone() else {
        return;
    };
    let mut at = 0usize;
    while st.pending_body.len() - at >= BODY_FLUSH {
        if tx.capacity() == 0 {
            break;
        }
        let part = st.pending_body[at..at + BODY_FLUSH].to_vec();
        if tx.try_send(Ok(Bytes::from(part))).is_err() {
            break;
        }
        at += BODY_FLUSH;
    }
    if at > 0 {
        st.pending_body.drain(..at);
    }
}

/// 流结束时把不足一片的尾巴也交出去（只在 FIN 调用，避免把小分片放大成多次消息）。
fn flush_body_tail(st: &mut RequestState) {
    let Some(tx) = st.body_tx.clone() else {
        return;
    };
    if st.pending_body.is_empty() || tx.capacity() == 0 {
        return;
    }
    let tail = std::mem::take(&mut st.pending_body);
    let _ = tx.try_send(Ok(Bytes::from(tail)));
}

fn conn_err(code: ErrorCode, msg: &str) -> H3Error {
    H3Error::Connection {
        code,
        msg: msg.to_string(),
    }
}

fn settings_err(e: FrameError) -> H3Error {
    conn_err(e.code(), "SETTINGS 构造失败")
}

fn qpack_code(e: &QpackError) -> ErrorCode {
    error_code_by_name(e.code()).unwrap_or(ErrorCode::QPACK_DECOMPRESSION_FAILED)
}

fn is_hop_by_hop(name: &[u8]) -> bool {
    matches!(
        name,
        b"connection"
            | b"keep-alive"
            | b"proxy-connection"
            | b"transfer-encoding"
            | b"upgrade"
            | b"te"
    )
}

/// 找出一条 QPACK 编码器流指令缓冲区里「最后一条完整指令」的结束位置。
///
/// 为什么要先扫描：`Qpack::apply_encoder_stream` 在半条指令处返回 `Truncated`
/// 时**已经应用了前面的完整指令**；直接对着整段重试会把同一条插入执行两次。
/// 扫描只判断边界，不解释语义，因此比"再写一套 QPACK"轻得多。
fn scan_encoder_stream(bytes: &[u8]) -> usize {
    let mut at = 0usize;
    loop {
        let start = at;
        match scan_encoder_instruction(bytes, at) {
            Some(next) => at = next,
            None => return start,
        }
        if at >= bytes.len() {
            return at;
        }
    }
}

fn scan_encoder_instruction(bytes: &[u8], at: usize) -> Option<usize> {
    let first = *bytes.get(at)?;
    let mut cur = at;
    if first & 0x80 != 0 {
        let (_, used) = read_int_ok(bytes, cur, 6)?;
        cur += used;
        let (len, used) = read_int_ok(bytes, cur, 7)?;
        cur += used;
        skip_string(bytes, cur, len)
    } else if first & 0xC0 == 0b0100_0000 {
        let (nlen, used) = read_int_ok(bytes, cur, 5)?;
        cur += used;
        cur = skip_string(bytes, cur, nlen)?;
        let (vlen, used) = read_int_ok(bytes, cur, 7)?;
        cur += used;
        skip_string(bytes, cur, vlen)
    } else {
        // `001xxxxx`（重复指令）与其余走 5 位前缀的指令读法一致，
        // 不再单独分支（否则两段代码完全相同）。
        let (_, used) = read_int_ok(bytes, cur, 5)?;
        Some(cur + used)
    }
}

fn scan_decoder_stream(bytes: &[u8]) -> usize {
    let mut at = 0usize;
    loop {
        let first = match bytes.get(at) {
            Some(b) => *b,
            None => return at,
        };
        let bits = if first & 0x80 != 0 {
            7
        } else if first & 0xC0 == 0b0100_0000 || first & 0xC0 == 0 {
            6
        } else {
            return at;
        };
        let Some((_, used)) = read_int_ok(bytes, at, bits) else {
            return at;
        };
        at += used;
    }
}

fn read_int_ok(bytes: &[u8], at: usize, prefix_bits: u32) -> Option<(u64, usize)> {
    crate::qpack::read_int(bytes, at, prefix_bits).ok()
}

fn skip_string(bytes: &[u8], at: usize, len: u64) -> Option<usize> {
    let end = at.checked_add(usize::try_from(len).ok()?)?;
    if end > bytes.len() {
        return None;
    }
    Some(end)
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod audit_tests {
    use super::*;
    use crate::quic::StreamId;

    #[derive(Default)]
    struct Fake {
        sent: Vec<(u64, Vec<u8>, bool)>,
        resets: Vec<(u64, u64)>,
        stops: Vec<(u64, u64)>,
        next_uni: u64,
    }
    impl Transport for Fake {
        fn open_uni(&mut self) -> Option<u64> {
            self.next_uni += 4;
            Some(self.next_uni)
        }
        fn send(&mut self, id: u64, data: &[u8], fin: bool) {
            self.sent.push((id, data.to_vec(), fin));
        }
        fn reset(&mut self, id: u64, code: u64) {
            self.resets.push((id, code));
        }
        fn stop(&mut self, id: u64, code: u64) {
            self.stops.push((id, code));
        }
    }
    fn fields(pairs: &[(&str, &str)]) -> Vec<Field> {
        pairs
            .iter()
            .map(|(n, v)| field(n.as_bytes().to_vec(), v.as_bytes().to_vec()))
            .collect()
    }
    fn raw_headers(pairs: &[(&str, &str)]) -> Vec<u8> {
        let section = Qpack::encode_section(&fields(pairs));
        let mut out = Vec::new();
        h3frame::write_headers(&mut out, &section.bytes);
        out
    }
    fn bidi(seq: u64) -> u64 {
        StreamId::new(Side::Client, Dir::Bidi, seq).get()
    }
    fn uni(seq: u64) -> u64 {
        StreamId::new(Side::Client, Dir::Uni, seq).get()
    }
    fn minimal() -> Vec<(&'static str, &'static str)> {
        vec![
            (":method", "POST"),
            (":path", "/"),
            (":scheme", "http"),
            (":authority", "example.com"),
        ]
    }

    #[test]
    fn duplicate_critical_streams_fail_closed_on_raw_type_prefixes() {
        for ty in [stream_type::CONTROL, stream_type::QPACK_ENCODER, stream_type::QPACK_DECODER] {
            let mut c = Connection::new(H3Config::default());
            let mut t = Fake::default();
            let mut prefix = Vec::new();
            h3frame::write_stream_type(&mut prefix, ty);
            c.on_stream(&mut t, uni(0), &prefix, false).unwrap();
            let err = c.on_stream(&mut t, uni(1), &prefix, false).unwrap_err();
            assert!(matches!(
                err,
                H3Error::Connection {
                    code: ErrorCode::H3_STREAM_CREATION_ERROR,
                    ..
                }
            ));
        }
    }

    #[test]
    fn connection_body_budget_rejects_second_slow_upload_and_releases_on_fin() {
        let cfg = H3Config {
            max_body_bytes: 10,
            ..H3Config::default()
        };
        let mut c = Connection::new(cfg);
        let mut t = Fake::default();
        for (seq, id) in [(0, 0), (1, 4)] {
            let frame = raw_headers(&minimal());
            c.on_stream(&mut t, bidi(seq), &frame, false).unwrap();
            let mut data = Vec::new();
            h3frame::write_data(&mut data, &[b'x'; 6]);
            c.on_stream(&mut t, bidi(seq), &data, false).unwrap();
            assert_eq!(id, bidi(seq));
        }
        assert!(!c.requests.get(&0).unwrap().too_large, "首个慢上传仍在预算内");
        assert!(c.requests.get(&4).unwrap().too_large, "第二个慢上传必须超限");
        assert_eq!(c.body_inflight, 6);
        assert_eq!(t.stops, vec![(4, ErrorCode::H3_REQUEST_REJECTED.0)]);
        let empty = c.on_stream(&mut t, 0, &[], true).unwrap();
        assert!(!empty.is_empty());
        assert_eq!(c.body_inflight, 0, "FIN 必须归还连接级预算");
    }

    #[test]
    fn connection_header_budget_is_shared_by_open_requests() {
        let cfg = H3Config {
            max_field_section_size: 180,
            ..H3Config::default()
        };
        let mut c = Connection::new(cfg);
        let mut t = Fake::default();
        let frame = raw_headers(&minimal());
        c.on_stream(&mut t, 0, &frame, false).unwrap();
        let used = c.field_section_inflight;
        assert!(used <= 180 && used > 0);
        let err = c.on_stream(&mut t, 4, &frame, false).unwrap_err();
        assert!(matches!(
            err,
            H3Error::Stream {
                code: ErrorCode::H3_EXCESSIVE_LOAD,
                ..
            }
        ));
        assert_eq!(c.field_section_inflight, used);
        c.on_stream(&mut t, 0, &[], true).unwrap();
        assert_eq!(c.field_section_inflight, 0);
    }

    #[test]
    fn raw_headers_validate_scheme_order_host_and_content_length() {
        for bad in [
            fields(&[
                (":method", "POST"),
                (":path", "/"),
                (":scheme", "ftp"),
                (":authority", "example.com"),
            ]),
            fields(&[
                (":method", "POST"),
                ("x", "v"),
                (":path", "/"),
                (":scheme", "http"),
                (":authority", "example.com"),
            ]),
            fields(&[
                (":method", "POST"),
                (":path", "/"),
                (":scheme", "http"),
                (":authority", "example.com"),
                ("host", "evil.example"),
            ]),
            fields(&[
                (":method", "POST"),
                (":path", "/"),
                (":scheme", "http"),
                (":authority", "example.com"),
                ("content-length", "1,1"),
            ]),
        ] {
            let section = Qpack::encode_section(&bad);
            let mut frame = Vec::new();
            h3frame::write_headers(&mut frame, &section.bytes);
            let mut c = Connection::new(H3Config::default());
            let mut t = Fake::default();
            assert!(matches!(
                c.on_stream(&mut t, 0, &frame, false),
                Err(H3Error::Stream {
                    code: ErrorCode::H3_MESSAGE_ERROR,
                    ..
                })
            ));
        }
    }

    #[test]
    fn raw_data_and_trailers_cannot_redefine_message_framing() {
        let mut c = Connection::new(H3Config::default());
        let mut t = Fake::default();
        let mut initial = minimal();
        initial.push(("content-length", "2"));
        c.on_stream(&mut t, 0, &raw_headers(&initial), false)
            .unwrap();
        let mut data = Vec::new();
        h3frame::write_data(&mut data, b"abc");
        assert!(matches!(
            c.on_stream(&mut t, 0, &data, false),
            Err(H3Error::Stream {
                code: ErrorCode::H3_MESSAGE_ERROR,
                ..
            })
        ));
        assert_eq!(c.body_inflight, 0, "流错误必须释放已计费字节");

        for (name, value) in [
            ("content-length", "0"),
            ("connection", "content-length"),
            ("te", "trailers"),
            ("host", "evil.example"),
        ] {
            let mut c = Connection::new(H3Config::default());
            let mut t = Fake::default();
            c.on_stream(&mut t, 0, &raw_headers(&minimal()), false)
                .unwrap();
            let trailer = raw_headers(&[("x-end", "yes"), (name, value)]);
            c.on_stream(&mut t, 0, &trailer, false).unwrap_err();
        }
    }
}
