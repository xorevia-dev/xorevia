//! WebSocket 服务端（RFC 6455）：握手、帧循环、心跳、关闭握手与房间广播。
//!
//! 用法：
//! ```ignore
//! async fn chat(mut ws: WebSocket) -> Response {
//!     let mut conn = match ws.accept().await { Ok(c) => c, Err(_) => return ws_reject() };
//!     while let Some(msg) = conn.next_message().await.unwrap_or(None) {
//!         match msg {
//!             Message::Text(t) => { let _ = conn.send_text(t); }
//!             Message::Close { code, .. } => { let _ = conn.close(code, "bye").await; break; }
//!             _ => {}
//!         }
//!     }
//!     Response::switching_protocols() // 通知服务端不再写响应
//! }
//! ```

pub mod frame;

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use bytes::{Bytes, BytesMut};
use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};

use frame::{CloseCode, FrameInfo, OpCode};

use xorevia_core::error::AppError;
use xorevia_core::http::headers::{HeaderMap, KnownHeader};
use xorevia_core::http::{IntoResponse, Request, Response, SocketHandoff};
use xorevia_handler::{BoxFuture, ErasedHandler, FromRequest, shared};
use xorevia_rt::{BoxedIo, UpgradeHandle};
use xorevia_telemetry::{self as telemetry, Level};

/// 应用层消息（分片已重组）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Message {
    Text(String),
    Binary(Vec<u8>),
    Ping(Vec<u8>),
    Pong(Vec<u8>),
    Close { code: u16, reason: String },
}

impl Message {
    pub fn text(s: impl Into<String>) -> Message {
        Message::Text(s.into())
    }

    pub fn binary(b: impl Into<Vec<u8>>) -> Message {
        Message::Binary(b.into())
    }

    pub fn is_text(&self) -> bool {
        matches!(self, Message::Text(_))
    }

    pub fn as_text(&self) -> Option<&str> {
        match self {
            Message::Text(s) => Some(s.as_str()),
            _ => None,
        }
    }
}

/// WebSocket 错误。
#[derive(Debug)]
pub enum WsError {
    Io(io::Error),
    /// 协议违规（掩码缺失、控制帧分片、非法操作码等）
    Protocol(&'static str),
    /// 帧或消息超出上限
    TooLarge,
    /// 连接已关闭
    Closed,
}

impl WsError {
    /// 对应关闭码。
    pub fn close_code(&self) -> u16 {
        match self {
            WsError::Protocol(_) => CloseCode::PROTOCOL_ERROR.0,
            WsError::TooLarge => CloseCode::TOO_BIG.0,
            WsError::Io(_) | WsError::Closed => CloseCode::ABNORMAL.0,
        }
    }
}

impl From<io::Error> for WsError {
    fn from(e: io::Error) -> WsError {
        WsError::Io(e)
    }
}

/// 握手参数（提取器视图）。
#[derive(Clone, Debug)]
pub struct HandshakeInfo {
    pub peer: SocketAddr,
    pub key: String,
    pub version: Option<u8>,
    pub protocols: Vec<String>,
    pub headers: HeaderMap,
}

/// 待升级连接（作为 Handler 参数提取）。
pub struct WebSocket {
    io: Option<BoxedIo>,
    leftover: BytesMut,
    info: HandshakeInfo,
}

impl WebSocket {
    /// 对端地址。
    pub fn peer(&self) -> SocketAddr {
        self.info.peer
    }

    /// 客户端提议的子协议列表。
    pub fn protocols(&self) -> &[String] {
        &self.info.protocols
    }

    /// 握手请求头。
    pub fn headers(&self) -> &HeaderMap {
        &self.info.headers
    }

    /// 指定头部值。
    pub fn header(&self, name: KnownHeader) -> Option<String> {
        self.info
            .headers
            .get(name)
            .map(|v| String::from_utf8_lossy(v).into_owned())
    }

    /// 完成握手并进入帧循环；`protocol` 为服务端选定的子协议。
    pub async fn accept(self) -> Result<WsConn, WsError> {
        self.accept_with(None).await
    }

    pub async fn accept_with(mut self, protocol: Option<&str>) -> Result<WsConn, WsError> {
        let io = self.io.take().ok_or(WsError::Closed)?;
        let accept = frame::accept_key(self.info.key.as_bytes());
        let mut head: Vec<u8> = Vec::with_capacity(256);
        head.extend_from_slice(b"HTTP/1.1 101 Switching Protocols\r\n");
        head.extend_from_slice(b"Upgrade: websocket\r\n");
        head.extend_from_slice(b"Connection: Upgrade\r\n");
        head.extend_from_slice(format!("Sec-WebSocket-Accept: {accept}\r\n").as_bytes());
        if let Some(p) = protocol {
            head.extend_from_slice(format!("Sec-WebSocket-Protocol: {p}\r\n").as_bytes());
        }
        head.extend_from_slice(b"\r\n");

        let mut conn = WsConn::new(io, std::mem::take(&mut self.leftover));
        conn.write_raw(&head).await?;
        xorevia_telemetry::metrics::note_upgrade();
        Ok(conn)
    }

    /// 拒绝升级：写出一个普通 HTTP 响应后关闭连接。
    pub async fn reject(mut self, resp: Response) -> io::Result<()> {
        let Some(io) = self.io.as_mut() else {
            return Ok(());
        };
        let mut resp = resp;
        let ctx = xorevia_core::http::encoder::EncodeCtx {
            req_version: xorevia_core::http::Version::Http11,
            head_only: false,
            keep_alive: false,
        };
        let prepared = xorevia_core::http::encoder::prepare(&mut resp, &ctx);
        let head = xorevia_core::http::encoder::build_head(&resp, xorevia_core::http::Version::Http11);
        let body = std::mem::replace(resp.body_mut(), xorevia_core::http::Body::Empty);
        xorevia_core::http::encoder::write(io, body, head, prepared.framing, false)
            .await
            .map(|_| ())
    }
}

impl<S> FromRequest<S> for WebSocket
where
    S: Clone + Send + Sync + 'static,
{
    type Error = AppError;

    async fn from_request(req: &mut Request, _state: &S) -> Result<Self, Self::Error> {
        if !req.is_upgrade() {
            return Err(AppError::BadRequest(
                "该接口需要 WebSocket 升级（Upgrade: websocket）".into(),
            ));
        }
        let version = req
            .headers()
            .get(KnownHeader::SecWebSocketVersion)
            .and_then(|v| std::str::from_utf8(v).ok())
            .and_then(|s| s.trim().parse::<u8>().ok())
            .ok_or_else(|| AppError::BadRequest("缺少或非法的 Sec-WebSocket-Version".into()))?;
        if version != 13 {
            return Err(AppError::custom(
                xorevia_core::http::StatusCode::UPGRADE_REQUIRED,
                format!("仅支持 WebSocket 协议版本 13，客户端请求 {version}"),
            )
            .with_header(
                xorevia_core::http::headers::KnownHeader::SecWebSocketVersion,
                "13",
            ));
        }
        let key = req
            .headers()
            .get(KnownHeader::SecWebSocketKey)
            .and_then(|v| std::str::from_utf8(v).ok())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| AppError::BadRequest("缺少 Sec-WebSocket-Key".into()))?;

        let protocols = req
            .headers()
            .get(KnownHeader::SecWebSocketProtocol)
            .map(|v| {
                String::from_utf8_lossy(v)
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect()
            })
            .unwrap_or_default();

        let handle = req
            .extensions_mut()
            .remove::<UpgradeHandle>()
            .ok_or_else(|| AppError::Internal("框架未提供升级通道（仅服务端派发时可用）".into()))?;
        let mut slot = handle.slot.lock().await;
        let io = slot
            .take()
            .ok_or_else(|| AppError::Internal("升级通道已被占用".into()))?;
        drop(slot);

        Ok(WebSocket {
            io: Some(io),
            leftover: BytesMut::from(handle.leftover.as_ref()),
            info: HandshakeInfo {
                peer: handle.peer,
                key,
                version: Some(version),
                protocols,
                headers: req.headers().clone(),
            },
        })
    }
}

/// 帧循环连接对象。
pub struct WsConn {
    reader: ReadHalf<BoxedIo>,
    writer: WriteHalf<BoxedIo>,
    buf: BytesMut,
    /// 分片消息累积
    pending: Option<PendingMsg>,
    pub max_frame_bytes: usize,
    pub max_message_bytes: usize,
    closed_sent: bool,
    closed_recv: bool,
}

struct PendingMsg {
    opcode: u8,
    data: Vec<u8>,
}

impl WsConn {
    fn new(io: BoxedIo, leftover: BytesMut) -> WsConn {
        let (reader, writer) = tokio::io::split(io);
        WsConn {
            reader,
            writer,
            buf: leftover,
            pending: None,
            max_frame_bytes: 1 << 20,
            max_message_bytes: 4 << 20,
            closed_sent: false,
            closed_recv: false,
        }
    }

    /// 读入数据；`Ok(false)` 表示对端已关闭 TCP。
    async fn fill(&mut self) -> io::Result<bool> {
        if self.buf.capacity() - self.buf.len() < 4096 {
            self.buf.reserve(8 * 1024);
        }
        let n = self.reader.read_buf(&mut self.buf).await?;
        Ok(n > 0)
    }

    /// 写原始字节（握手响应等）。
    async fn write_raw(&mut self, bytes: &[u8]) -> Result<(), WsError> {
        self.writer.write_all(bytes).await?;
        self.writer.flush().await?;
        Ok(())
    }

    /// 读取下一条消息（自动处理 ping/pong 与分片重组）。
    pub async fn next_message(&mut self) -> Result<Option<Message>, WsError> {
        loop {
            // 帧头解析用 strict 版本：非法帧头（如 64 位长度 MSB=1）立即断连，
            // 不能被误当"字节不足"无限填充缓冲导致内存耗尽。
            // 只有真正的 NeedMore 才继续读，且读之前必须受缓冲硬上限约束。
            let info = loop {
                match frame::parse_header_strict(&self.buf) {
                    frame::HeaderParse::Ok(info) => break info,
                    frame::HeaderParse::Invalid(msg) => return Err(WsError::Protocol(msg)),
                    frame::HeaderParse::NeedMore => {
                        // 帧头阶段也要封顶：即便攻击者只发帧头前缀，也不能无限增长。
                        if self.buf.len() >= self.max_frame_bytes {
                            return Err(WsError::TooLarge);
                        }
                        if !self.fill().await? {
                            return Ok(None);
                        }
                    }
                }
            };
            self.validate(&info)?;
            while (info.total_len() as usize) > self.buf.len() {
                if self.buf.len() >= self.max_frame_bytes {
                    return Err(WsError::TooLarge);
                }
                if !self.fill().await? {
                    return Ok(None);
                }
            }
            let payload = frame::take_payload(&mut self.buf, &info)
                .ok_or(WsError::Protocol("帧长度不一致"))?;

            match info.op() {
                Some(OpCode::Ping) => {
                    self.write_frame(OpCode::Pong, &payload).await?;
                    return Ok(Some(Message::Ping(payload.to_vec())));
                }
                Some(OpCode::Pong) => {
                    return Ok(Some(Message::Pong(payload.to_vec())));
                }
                Some(OpCode::Close) => {
                    // RFC 6455 §7.4：reason 非法 UTF-8 → 1007；状态码不在
                    // 线上合法区间 → 1002。两种都按语义回应对称关闭
                    let (code, reason) = match frame::parse_close_checked(&payload) {
                        Ok(cr) => cr,
                        Err(reply_code) => {
                            if !self.closed_sent {
                                let reply = frame::close_payload(reply_code, "");
                                let _ = self.write_frame(OpCode::Close, &reply).await;
                                self.closed_sent = true;
                            }
                            self.closed_recv = true;
                            return Ok(Some(Message::Close {
                                code: reply_code,
                                reason: String::new(),
                            }));
                        }
                    };
                    if !self.closed_sent {
                        // 回应对称关闭
                        let reply = frame::close_payload(code, "");
                        let _ = self.write_frame(OpCode::Close, &reply).await;
                        self.closed_sent = true;
                    }
                    self.closed_recv = true;
                    return Ok(Some(Message::Close { code, reason }));
                }
                Some(OpCode::Text) | Some(OpCode::Binary) => {
                    if payload.len() > self.max_message_bytes {
                        return Err(WsError::TooLarge);
                    }
                    // RFC 6455 §5.4：分片进行中不得插入新的数据帧——
                    // 静默覆盖会丢掉未重组完的上一个消息，按协议错误拒绝
                    if self.pending.is_some() {
                        return Err(WsError::Protocol("分片进行中收到新的数据帧"));
                    }
                    if info.fin {
                        return Ok(Some(decode_message(info.opcode, &payload)?));
                    }
                    self.pending = Some(PendingMsg {
                        opcode: info.opcode,
                        data: payload.to_vec(),
                    });
                }
                Some(OpCode::Continuation) => {
                    let Some(pending) = self.pending.as_mut() else {
                        return Err(WsError::Protocol("收到孤立的续帧"));
                    };
                    if pending.data.len() + payload.len() > self.max_message_bytes {
                        return Err(WsError::TooLarge);
                    }
                    pending.data.extend_from_slice(&payload);
                    if info.fin {
                        let done = self.pending.take().expect("pending 存在");
                        return Ok(Some(decode_message(done.opcode, &done.data)?));
                    }
                }
                None => return Err(WsError::Protocol("非法操作码")),
            }
        }
    }

    fn validate(&self, info: &FrameInfo) -> Result<(), WsError> {
        // 客户端帧必须掩码
        if !info.masked {
            return Err(WsError::Protocol("客户端帧未掩码"));
        }
        // RSV 位必须为 0（未协商扩展）
        if info.rsv != 0 {
            return Err(WsError::Protocol("RSV 位未协商即为非法"));
        }
        // 控制帧不得分片且长度受限
        if let Some(op) = info.op()
            && !op.is_data()
        {
            if !info.fin {
                return Err(WsError::Protocol("控制帧不得分片"));
            }
            if info.payload_len > 125 {
                return Err(WsError::Protocol("控制帧负载超过 125 字节"));
            }
        }
        if info.payload_len as usize > self.max_frame_bytes {
            return Err(WsError::TooLarge);
        }
        Ok(())
    }

    /// 发送一条消息。
    pub async fn send(&mut self, msg: &Message) -> Result<(), WsError> {
        match msg {
            Message::Text(t) => self.send_text(t).await,
            Message::Binary(b) => self.send_binary(b).await,
            Message::Ping(p) => self.write_frame(OpCode::Ping, p.as_slice()).await,
            Message::Pong(p) => self.write_frame(OpCode::Pong, p.as_slice()).await,
            Message::Close { code, reason } => self.close(*code, reason).await,
        }
    }

    pub async fn send_text(&mut self, text: impl AsRef<str>) -> Result<(), WsError> {
        self.write_frame(OpCode::Text, text.as_ref().as_bytes())
            .await
    }

    pub async fn send_binary(&mut self, data: impl AsRef<[u8]>) -> Result<(), WsError> {
        self.write_frame(OpCode::Binary, data.as_ref()).await
    }

    /// 主动发送 ping（心跳）。
    pub async fn ping(&mut self, payload: impl AsRef<[u8]>) -> Result<(), WsError> {
        self.write_frame(OpCode::Ping, payload.as_ref()).await
    }
    pub async fn pong(&mut self, payload: impl AsRef<[u8]>) -> Result<(), WsError> {
        self.write_frame(OpCode::Pong, payload.as_ref()).await
    }

    /// 发送关闭帧。
    pub async fn close(&mut self, code: u16, reason: &str) -> Result<(), WsError> {
        if self.closed_sent {
            return Ok(());
        }
        let payload = frame::close_payload(code, reason);
        self.write_frame(OpCode::Close, &payload).await?;
        self.closed_sent = true;
        let _ = self.writer.shutdown().await;
        Ok(())
    }

    async fn write_frame(&mut self, op: OpCode, payload: &[u8]) -> Result<(), WsError> {
        let mut out = Vec::with_capacity(payload.len() + 10);
        frame::write_frame(&mut out, true, op, payload);
        self.writer.write_all(&out).await?;
        self.writer.flush().await?;
        Ok(())
    }

    /// 是否已关闭（任一侧）。
    pub fn is_closed(&self) -> bool {
        self.closed_sent || self.closed_recv
    }

    /// 拆出读写两半，便于 `tokio::select!` 并发收发。
    pub fn parts(&mut self) -> (WsReader<'_>, WsWriter<'_>) {
        (
            WsReader {
                reader: &mut self.reader,
                buf: &mut self.buf,
            },
            WsWriter {
                writer: &mut self.writer,
            },
        )
    }
}

/// 只读半边（供并发读任务）。
pub struct WsReader<'a> {
    reader: &'a mut ReadHalf<BoxedIo>,
    buf: &'a mut BytesMut,
}

impl WsReader<'_> {
    /// 读取原始帧（不做控制帧自动回复），返回 `(fin, opcode, payload)`。
    pub async fn read_frame(
        &mut self,
        max_frame: usize,
    ) -> Result<Option<(bool, u8, Bytes)>, WsError> {
        loop {
            match frame::parse_header_strict(self.buf) {
                frame::HeaderParse::Invalid(msg) => return Err(WsError::Protocol(msg)),
                frame::HeaderParse::Ok(info) => {
                    if info.total_len() as usize <= self.buf.len() {
                        let payload = frame::take_payload(self.buf, &info)
                            .ok_or(WsError::Protocol("帧长度不一致"))?;
                        return Ok(Some((info.fin, info.opcode, payload)));
                    }
                }
                frame::HeaderParse::NeedMore => {}
            }
            // 上限对"等待帧头"与"等待负载"同样生效：卡在非法/超长帧头前缀时
            // 也必须封顶，否则非法帧头能绕过 max_frame 无限增长缓冲。
            if self.buf.len() >= max_frame {
                return Err(WsError::TooLarge);
            }
            if self.buf.capacity() - self.buf.len() < 4096 {
                self.buf.reserve(8 * 1024);
            }
            let n = self.reader.read_buf(self.buf).await?;
            if n == 0
                && matches!(
                    frame::parse_header_strict(self.buf),
                    frame::HeaderParse::NeedMore
                )
            {
                return Ok(None);
            }
        }
    }
}

/// 只写半边（供并发写任务）。
pub struct WsWriter<'a> {
    writer: &'a mut WriteHalf<BoxedIo>,
}

impl WsWriter<'_> {
    pub async fn send_text(&mut self, text: impl AsRef<str>) -> Result<(), WsError> {
        self.send(OpCode::Text, text.as_ref().as_bytes()).await
    }

    pub async fn send_binary(&mut self, data: impl AsRef<[u8]>) -> Result<(), WsError> {
        self.send(OpCode::Binary, data.as_ref()).await
    }

    pub async fn send(&mut self, op: OpCode, payload: &[u8]) -> Result<(), WsError> {
        let mut out = Vec::with_capacity(payload.len() + 10);
        frame::write_frame(&mut out, true, op, payload);
        self.writer.write_all(&out).await?;
        self.writer.flush().await?;
        Ok(())
    }

    pub async fn close(&mut self, code: u16, reason: &str) -> Result<(), WsError> {
        let payload = frame::close_payload(code, reason);
        self.send(OpCode::Close, &payload).await?;
        let _ = self.writer.shutdown().await;
        Ok(())
    }
}

fn decode_message(opcode: u8, payload: &[u8]) -> Result<Message, WsError> {
    match OpCode::from_u8(opcode) {
        Some(OpCode::Text) => String::from_utf8(payload.to_vec())
            .map(Message::Text)
            .map_err(|_| WsError::Protocol("文本帧非合法 UTF-8")),
        Some(OpCode::Binary) => Ok(Message::Binary(payload.to_vec())),
        _ => Err(WsError::Protocol("非数据帧类型不能组成消息")),
    }
}

// ---------------------------------------------------------------------------
// 房间广播
// ---------------------------------------------------------------------------

/// 广播事件（服务端 -> 客户端）。
#[derive(Clone, Debug)]
pub enum HubEvent {
    Text(String),
    Binary(Arc<[u8]>),
}

/// 广播中枢：按房间分发事件。
///
/// 使用 `tokio::sync::broadcast`，队列满时订阅者会收到 `Lagged`，
/// 此时该连接被判定为"消费过慢"并由服务端主动关闭，避免无界内存增长。
pub struct Hub {
    tx: tokio::sync::broadcast::Sender<(String, HubEvent)>,
}

impl Hub {
    pub fn new(capacity: usize) -> Hub {
        let (tx, _) = tokio::sync::broadcast::channel(capacity.clamp(8, 4096));
        Hub { tx }
    }

    /// 订阅全部房间事件（房间过滤在 [`Hub::attach`] 内完成）。
    pub fn subscribe(&self) -> tokio::sync::broadcast::Receiver<(String, HubEvent)> {
        self.tx.subscribe()
    }

    /// 广播到指定房间。返回收到的订阅者数量。
    pub fn send(&self, room: &str, event: HubEvent) -> usize {
        self.tx.send((room.to_string(), event)).unwrap_or(0)
    }

    /// 广播到所有房间（`None` 表示不过滤）。
    pub fn broadcast(&self, event: HubEvent) -> usize {
        self.tx.send((String::new(), event)).unwrap_or(0)
    }

    /// 当前订阅者数。
    pub fn subscribers(&self) -> usize {
        self.tx.receiver_count()
    }

    /// 把一个连接挂载到房间（后台任务泵送事件，滞后即关闭连接）。
    ///
    /// `room` 为空串表示接收所有事件；否则仅接收 `Hub::send` 到同名房间的事件。
    pub fn attach<W: Send + 'static>(
        &self,
        room: &str,
        mut writer: W,
        on_event: impl Fn(&mut W, &HubEvent) -> BoxFuture<'static, ()> + Send + Sync + 'static,
    ) -> tokio::task::JoinHandle<()> {
        let wanted = if room.is_empty() {
            None
        } else {
            Some(room.to_string())
        };
        let mut rx = self.subscribe();
        tokio::spawn(async move {
            loop {
                match rx.recv().await {
                    Ok((event_room, event)) => {
                        if let Some(w) = &wanted
                            && w != &event_room
                        {
                            continue;
                        }
                        on_event(&mut writer, &event).await;
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(n)) => {
                        telemetry::log(
                            Level::Warn,
                            "ws",
                            &format!("订阅者滞后 {n} 条事件，主动关闭该连接"),
                        );
                        return;
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => return,
                }
            }
        })
    }
}

/// 便捷：内置回显处理器（完成握手与消息循环）。
pub fn echo_handler<S>() -> ErasedHandler<S>
where
    S: Clone + Send + Sync + 'static,
{
    shared(|ws: WebSocket| async move {
        match ws.accept().await {
            Ok(mut conn) => {
                loop {
                    match conn.next_message().await {
                        Ok(Some(Message::Text(t))) => {
                            if conn.send_text(format!("echo: {t}")).await.is_err() {
                                break;
                            }
                        }
                        Ok(Some(Message::Binary(b))) => {
                            if conn.send_binary(b).await.is_err() {
                                break;
                            }
                        }
                        Ok(Some(Message::Close { code, .. })) => {
                            let _ = conn.close(code, "").await;
                            break;
                        }
                        Ok(Some(_)) | Ok(None) => break,
                        Err(e) => {
                            telemetry::log(Level::Debug, "ws", &format!("回显连接结束: {e:?}"));
                            break;
                        }
                    }
                }
                let mut resp = Response::ok();
                resp.extensions_mut().insert(SocketHandoff);
                resp
            }
            Err(e) => {
                telemetry::log(Level::Debug, "ws", &format!("握手失败: {e:?}"));
                AppError::BadRequest("WebSocket 握手失败".into()).into_response()
            }
        }
    })
}
