//! 上游 HTTP/2 客户端（`grpc_pass` 需要的相反半身）。
//!
//! 服务端方向见 [`crate::session`]：那边解析请求、序列化响应；这里编码请求、解析响应。
//! 复用同一份帧层（[`crate::frame`]）、HPACK（[`crate::hpack`]）与头部块重组
//! （[`crate::conn`]），不引入任何第三方 h2/hpack 实现。
//!
//! ## 与 nginx 的对应
//!
//! - **h2c prior knowledge**：连接建立后直接发连接前言 + `SETTINGS`（nginx 的
//!   `grpc_pass grpc://…` 同样按明文 HTTP/2 直连，不做 `Upgrade`）。
//! - **流控**：发送侧维护连接级/流级窗口，窗口不足时读取对端帧（`WINDOW_UPDATE`
//!   可能夹带响应帧）再继续；接收侧对每个 `DATA` 立即回补 `WINDOW_UPDATE`，
//!   与 nginx 的即时回补一致。
//! - **trailers**：响应末尾的 `HEADERS` 映射到 `xorevia_core::Response::trailers`，
//!   `grpc-status`/`grpc-message` 原样保留（**不改写**，与 nginx `grpc` 模块同口径）。
//! - **PING/SETTINGS/GOAWAY/RST_STREAM** 全部处理；`PUSH_PROMISE` 因为
//!   客户端 `SETTINGS` 里 `ENABLE_PUSH=0`，收到即协议错误。
//!
//! ## 首版限制（如实标注）
//!
//! - **一次一条请求**：客户端不做多流复用（顺序请求，流 ID 单调递增）。
//!   `grpc_pass` 的上游连接本来就是"一条连接一个请求"，与 nginx 的 upstream
//!   keepalive 取向一致；需要复用时由外层连接池决定。
//! - `Body::Stream`/`Body::File` 请求体会**先缓冲**（受 `max_request_body_bytes`
//!   约束）再发送；没有"边收边发"的零缓冲路径。
//! - 响应报体同样整体缓冲后交给下游（对应 nginx `proxy_buffering on` 的默认行为），
//!   没有流式下行；需要流式时由上层改造。

use std::collections::HashMap;
use std::fmt;
use std::io;
use std::time::Duration;

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use xorevia_core::http::headers::{HeaderMap, HeaderName};
use xorevia_core::http::{Body, Method, Response, StatusCode};

use crate::conn::HeaderBlockAssembler;
use crate::frame::{
    self, FrameType, Head, MAX_FRAME_SIZE_DEFAULT, PREFACE, Settings, code, flag, goaway, ping,
    rst_stream, window_update,
};
use crate::hpack::{Decoder, Encoder, Field, MAX_ENCODER_TABLE_SIZE};

/// 客户端配置。
#[derive(Clone, Debug)]
pub struct ClientConfig {
    /// 我方通告的 `SETTINGS_MAX_FRAME_SIZE`，同时是接收帧长的硬上限。
    pub max_frame_size: u32,
    /// 我方通告的 `SETTINGS_INITIAL_WINDOW_SIZE`（逐流接收窗口）。
    pub initial_window_size: u32,
    /// 我方通告的 `SETTINGS_MAX_HEADER_LIST_SIZE`。
    pub max_header_list_size: u32,
    /// 单个头部块的字节上限（超过只能关连接：半截块无法安全解码）。
    pub max_header_block_bytes: usize,
    /// 上游响应报体的字节上限。
    pub max_response_body_bytes: usize,
    /// 请求报体缓冲上限（`Body::Stream`/`Body::File` 先读入内存）。
    pub max_request_body_bytes: usize,
    /// 等待下一帧的空闲超时。
    pub idle_timeout: Duration,
    /// 是否对请求头启用 Huffman 打包。
    pub huffman: bool,
}

impl Default for ClientConfig {
    fn default() -> ClientConfig {
        ClientConfig {
            max_frame_size: MAX_FRAME_SIZE_DEFAULT,
            initial_window_size: 65_535,
            max_header_list_size: 64 * 1024,
            max_header_block_bytes: 64 * 1024,
            max_response_body_bytes: 16 * 1024 * 1024,
            max_request_body_bytes: 16 * 1024 * 1024,
            idle_timeout: Duration::from_secs(65),
            huffman: true,
        }
    }
}

/// 一条待发送的上游请求。
pub struct OutboundRequest {
    pub method: Method,
    /// path + query（例如 `/pkg.Svc/Method?x=1`）。
    pub path: String,
    pub scheme: String,
    pub authority: String,
    pub headers: HeaderMap,
    pub body: Body,
}

impl OutboundRequest {
    pub fn new(
        method: Method,
        path: impl Into<String>,
        scheme: impl Into<String>,
        authority: impl Into<String>,
        headers: HeaderMap,
        body: Body,
    ) -> OutboundRequest {
        OutboundRequest {
            method,
            path: path.into(),
            scheme: scheme.into(),
            authority: authority.into(),
            headers,
            body,
        }
    }
}

/// 上游 h2 客户端错误。
#[derive(Debug)]
pub enum ClientError {
    /// 底层 IO（连接被关闭、超时等）。
    Io(io::Error),
    /// 协议错误（帧序、伪头、SETTINGS 越界等）。
    Protocol(&'static str),
    /// HPACK 解码失败。
    Compression,
    /// 头部列表或报体超过上限。
    TooLarge(&'static str),
    /// 对端 `RST_STREAM`。
    RstStream(u32),
    /// 对端 `GOAWAY`。
    GoAway(u32),
    /// 连接已不可复用（对端关闭或我方判定不可继续）。
    Closed,
    /// 当前版本不支持该请求报体形态。
    UnsupportedBody,
}

impl fmt::Display for ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ClientError::Io(e) => write!(f, "上游 h2 IO 错误: {e}"),
            ClientError::Protocol(m) => write!(f, "上游 h2 协议错误: {m}"),
            ClientError::Compression => write!(f, "上游 h2 HPACK 解码失败"),
            ClientError::TooLarge(m) => write!(f, "上游 h2 数据超过上限: {m}"),
            ClientError::RstStream(c) => write!(f, "上游重置了流（错误码 {c:#x}）"),
            ClientError::GoAway(c) => write!(f, "上游发送 GOAWAY（错误码 {c:#x}）"),
            ClientError::Closed => write!(f, "上游 h2 连接已关闭"),
            ClientError::UnsupportedBody => write!(f, "不支持的请求报体形态"),
        }
    }
}

impl std::error::Error for ClientError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            ClientError::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<io::Error> for ClientError {
    fn from(e: io::Error) -> ClientError {
        ClientError::Io(e)
    }
}

/// 上游 HTTP/2 客户端连接。
///
/// 顺序处理请求：同一连接上可以连续发起多条请求（流 ID 递增），但同一时刻
/// 只有一个在途请求。连接不可复用时返回 [`ClientError::Closed`]。
pub struct Client<S> {
    io: S,
    cfg: ClientConfig,
    enc: Encoder,
    dec: Decoder,
    assembler: HeaderBlockAssembler,
    peer: crate::conn::PeerSettings,
    peer_frame: u32,
    conn_send: i64,
    stream_send: HashMap<u32, i64>,
    next_id: u32,
    streams: HashMap<u32, StreamState>,
    closed: bool,
    goaway_last: Option<u32>,
}

#[derive(Default)]
struct StreamState {
    status: Option<u16>,
    headers: Vec<(HeaderName, Bytes)>,
    trailers: Vec<(HeaderName, Bytes)>,
    body: Vec<u8>,
    end_stream: bool,
    reset: Option<u32>,
}

impl<S> Client<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    /// 建立 h2c（prior knowledge）连接：发连接前言与 `SETTINGS`，等对端 `SETTINGS`。
    ///
    /// TLS 由调用方负责（`grpc_pass grpcs://` 应先把 IO 包成 TLS 流再进来）。
    pub async fn connect(mut io: S, cfg: ClientConfig) -> Result<Client<S>, ClientError> {
        io.write_all(PREFACE).await?;
        let settings = Settings {
            header_table_size: Some(4096),
            enable_push: Some(false),
            max_concurrent_streams: None,
            initial_window_size: Some(cfg.initial_window_size),
            max_frame_size: Some(cfg.max_frame_size),
            max_header_list_size: Some(cfg.max_header_list_size),
        };
        let mut buf = Vec::new();
        settings.write(&mut buf, false);
        io.write_all(&buf).await?;
        io.flush().await?;

        let mut c = Client {
            io,
            cfg,
            enc: Encoder::new().with_huffman(true),
            dec: Decoder::new(),
            assembler: HeaderBlockAssembler::new(),
            peer: crate::conn::PeerSettings::default(),
            peer_frame: MAX_FRAME_SIZE_DEFAULT,
            conn_send: 65_535,
            stream_send: HashMap::new(),
            next_id: 1,
            streams: HashMap::new(),
            closed: false,
            goaway_last: None,
        };
        c.enc.set_huffman(c.cfg.huffman);
        c.await_server_settings().await?;
        Ok(c)
    }

    async fn await_server_settings(&mut self) -> Result<(), ClientError> {
        loop {
            let (head, body) = self.next_frame().await?;
            let is_settings = head.kind == Some(FrameType::Settings) && head.flags & flag::ACK == 0;
            self.process_frame(head, body).await?;
            if is_settings {
                return Ok(());
            }
        }
    }

    /// 发起一次请求并读完整个响应（含 trailers）。
    pub async fn request(&mut self, out: OutboundRequest) -> Result<Response, ClientError> {
        if self.closed {
            return Err(ClientError::Closed);
        }
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(2);
        self.stream_send
            .insert(id, self.peer.initial_window_size as i64);
        self.streams.insert(id, StreamState::default());

        let fields = outbound_fields(&out);
        let body = self.buffer_request_body(out.body).await?;
        let empty = body.is_empty();
        self.write_header_block(id, &fields, empty).await?;
        if !empty {
            self.send_body(id, body).await?;
        }

        loop {
            let done = match self.streams.get(&id) {
                Some(s) => {
                    if let Some(c) = s.reset {
                        return Err(ClientError::RstStream(c));
                    }
                    s.end_stream
                }
                None => true,
            };
            if done {
                break;
            }
            let (head, payload) = self.next_frame().await?;
            self.process_frame(head, payload).await?;
        }

        let state = self.streams.remove(&id).unwrap_or_default();
        self.stream_send.remove(&id);
        if let Some(c) = state.reset {
            return Err(ClientError::RstStream(c));
        }
        build_response(state)
    }

    /// 关闭连接（尽力发 `GOAWAY`，失败忽略）。
    pub async fn close(&mut self) {
        if self.closed {
            return;
        }
        self.closed = true;
        let mut buf = Vec::new();
        goaway::write(
            &mut buf,
            &goaway::GoAway {
                last_stream_id: self.next_id.saturating_sub(2),
                error_code: code::NO_ERROR,
                debug: Vec::new(),
            },
        );
        let _ = self.io.write_all(&buf).await;
        let _ = self.io.flush().await;
    }

    /// 是否可继续复用（对端未发 `GOAWAY`/未关闭）。
    pub fn is_usable(&self) -> bool {
        !self.closed
    }

    // ---------------------------------------------------------------- 发送

    async fn buffer_request_body(&mut self, body: Body) -> Result<Bytes, ClientError> {
        match body {
            Body::Empty => Ok(Bytes::new()),
            Body::Fixed(b) => {
                if b.len() > self.cfg.max_request_body_bytes {
                    return Err(ClientError::TooLarge("请求报体"));
                }
                Ok(b)
            }
            Body::File(file) => {
                use tokio::io::AsyncSeekExt;
                let mut f = tokio::fs::File::open(&*file.path).await?;
                if file.start > 0 {
                    f.seek(io::SeekFrom::Start(file.start)).await?;
                }
                let mut out = Vec::with_capacity(file.prefix.len() + file.len as usize);
                out.extend_from_slice(&file.prefix);
                let mut remaining = file.len;
                let mut chunk = vec![0u8; 64 * 1024];
                while remaining > 0 {
                    let want = (chunk.len() as u64).min(remaining) as usize;
                    let n = f.read(&mut chunk[..want]).await?;
                    if n == 0 {
                        break;
                    }
                    out.extend_from_slice(&chunk[..n]);
                    remaining -= n as u64;
                    if out.len() > self.cfg.max_request_body_bytes {
                        return Err(ClientError::TooLarge("请求报体"));
                    }
                }
                Ok(Bytes::from(out))
            }
            Body::Stream { mut rx } => {
                let mut out = Vec::new();
                while let Some(chunk) = rx.recv().await {
                    let chunk = chunk.map_err(|_| ClientError::Protocol("请求报体流中断"))?;
                    out.extend_from_slice(&chunk);
                    if out.len() > self.cfg.max_request_body_bytes {
                        return Err(ClientError::TooLarge("请求报体"));
                    }
                }
                Ok(Bytes::from(out))
            }
        }
    }

    async fn write_header_block(
        &mut self,
        id: u32,
        fields: &[Field],
        end_stream: bool,
    ) -> Result<(), ClientError> {
        let block = self.enc.encode(fields, true);
        let block = block.as_bytes();
        let max = self.peer_frame as usize;
        let mut buf = Vec::new();
        if block.len() <= max {
            let flags = flag::END_HEADERS | if end_stream { flag::END_STREAM } else { 0 };
            frame::write_frame(&mut buf, FrameType::Headers, flags, id, block);
            return self.write_buf(&buf).await;
        }
        let first_flags = if end_stream { flag::END_STREAM } else { 0 };
        frame::write_frame(&mut buf, FrameType::Headers, first_flags, id, &block[..max]);
        self.write_buf(&buf).await?;
        let mut rest = &block[max..];
        while !rest.is_empty() {
            let n = rest.len().min(max);
            let (part, tail) = rest.split_at(n);
            let mut b = Vec::new();
            let flags = if tail.is_empty() {
                flag::END_HEADERS
            } else {
                0
            };
            frame::write_frame(&mut b, FrameType::Continuation, flags, id, part);
            self.write_buf(&b).await?;
            rest = tail;
        }
        Ok(())
    }

    async fn send_body(&mut self, id: u32, mut body: Bytes) -> Result<(), ClientError> {
        while !body.is_empty() {
            if let Some(c) = self.stream_reset(id) {
                return Err(ClientError::RstStream(c));
            }
            let allow = self.send_allowance(id);
            if allow <= 0 {
                let (head, payload) = self.next_frame().await?;
                self.process_frame(head, payload).await?;
                continue;
            }
            let n = allow.min(self.peer_frame as i64).min(body.len() as i64) as usize;
            let last = n == body.len();
            self.write_data(id, last, &body[..n]).await?;
            self.spend(id, n);
            body = body.slice(n..);
        }
        Ok(())
    }

    async fn write_data(
        &mut self,
        id: u32,
        end_stream: bool,
        data: &[u8],
    ) -> Result<(), ClientError> {
        let mut buf = Vec::new();
        frame::write_data(&mut buf, id, end_stream, data)
            .map_err(|_| ClientError::Protocol("DATA 帧过大"))?;
        self.write_buf(&buf).await
    }

    async fn write_buf(&mut self, buf: &[u8]) -> Result<(), ClientError> {
        self.io.write_all(buf).await?;
        self.io.flush().await?;
        Ok(())
    }

    fn send_allowance(&self, id: u32) -> i64 {
        let stream = self.stream_send.get(&id).copied().unwrap_or(0);
        self.conn_send.min(stream).max(0)
    }

    fn spend(&mut self, id: u32, n: usize) {
        let n = n as i64;
        self.conn_send -= n;
        if let Some(w) = self.stream_send.get_mut(&id) {
            *w -= n;
        }
    }

    fn stream_reset(&self, id: u32) -> Option<u32> {
        self.streams.get(&id).and_then(|s| s.reset)
    }

    // ---------------------------------------------------------------- 接收

    async fn next_frame(&mut self) -> Result<(Head, Vec<u8>), ClientError> {
        let idle = self.cfg.idle_timeout;
        match tokio::time::timeout(idle, self.read_frame()).await {
            Ok(v) => v,
            Err(_) => Err(ClientError::Io(io::Error::new(
                io::ErrorKind::TimedOut,
                "等待上游 HTTP/2 帧超时",
            ))),
        }
    }

    async fn read_frame(&mut self) -> Result<(Head, Vec<u8>), ClientError> {
        let mut raw = [0u8; frame::HEAD_LEN];
        self.io.read_exact(&mut raw).await?;
        let head = frame::parse_head(&raw)
            .map_err(|_| ClientError::Protocol("帧头不完整或长度字段非法"))?;
        if head.len as u32 > self.cfg.max_frame_size {
            return Err(ClientError::Protocol(
                "帧长超过我方 SETTINGS_MAX_FRAME_SIZE",
            ));
        }
        let mut body = vec![0u8; head.len];
        if head.len > 0 {
            self.io.read_exact(&mut body).await?;
        }
        Ok((head, body))
    }

    async fn process_frame(&mut self, head: Head, body: Vec<u8>) -> Result<(), ClientError> {
        // RFC 9113 §4.3：头部块未完成时，除同流 CONTINUATION 外任何帧都是协议错误。
        if self.assembler.is_pending() && head.kind != Some(FrameType::Continuation) {
            return Err(ClientError::Protocol("头部块中间插入了其他帧"));
        }

        match head.kind {
            None => Ok(()),
            Some(FrameType::Settings) => self.on_settings(head, &body).await,
            Some(FrameType::Ping) => {
                if head.stream_id != 0 {
                    return Err(ClientError::Protocol("PING 的流 ID 必须为 0"));
                }
                let opaque = ping::parse(&body)
                    .map_err(|_| ClientError::Protocol("PING 负载不是 8 字节"))?;
                if head.flags & flag::ACK == 0 {
                    let mut buf = Vec::new();
                    ping::write(&mut buf, &opaque, true);
                    self.write_buf(&buf).await?;
                }
                Ok(())
            }
            Some(FrameType::WindowUpdate) => {
                let inc = window_update::parse(&body)
                    .map_err(|_| ClientError::Protocol("WINDOW_UPDATE 增量非法"))?;
                if head.stream_id == 0 {
                    self.conn_send = (self.conn_send + inc as i64).min(crate::streams::MAX_WINDOW);
                } else if let Some(w) = self.stream_send.get_mut(&head.stream_id) {
                    *w = (*w + inc as i64).min(crate::streams::MAX_WINDOW);
                }
                Ok(())
            }
            Some(FrameType::RstStream) => {
                let c = rst_stream::parse(&body)
                    .map_err(|_| ClientError::Protocol("RST_STREAM 负载不是 4 字节"))?;
                if let Some(s) = self.streams.get_mut(&head.stream_id) {
                    s.reset = Some(c);
                    s.end_stream = true;
                }
                Ok(())
            }
            Some(FrameType::GoAway) => {
                if head.stream_id != 0 {
                    return Err(ClientError::Protocol("GOAWAY 的流 ID 必须为 0"));
                }
                let g =
                    goaway::parse(&body).map_err(|_| ClientError::Protocol("GOAWAY 负载非法"))?;
                self.goaway_last = Some(g.last_stream_id);
                for (id, s) in self.streams.iter_mut() {
                    if *id > g.last_stream_id {
                        s.reset = Some(g.error_code);
                        s.end_stream = true;
                    }
                }
                self.closed = true;
                Ok(())
            }
            Some(FrameType::Priority) => {
                if head.stream_id == 0 || body.len() != 5 {
                    return Err(ClientError::Protocol("PRIORITY 帧格式非法"));
                }
                // 不实现优先级调度（与 nginx 一致），只校验格式
                Ok(())
            }
            Some(FrameType::PushPromise) => {
                // 我方 SETTINGS 已声明 ENABLE_PUSH=0，客户端不得收到推送
                Err(ClientError::Protocol("收到了 PUSH_PROMISE"))
            }
            Some(FrameType::Headers) => self.on_headers(head, &body).await,
            Some(FrameType::Continuation) => self.on_continuation(head, &body).await,
            Some(FrameType::Data) => self.on_data(head, &body).await,
        }
    }

    async fn on_settings(&mut self, head: Head, body: &[u8]) -> Result<(), ClientError> {
        if head.stream_id != 0 {
            return Err(ClientError::Protocol("SETTINGS 的流 ID 必须为 0"));
        }
        if head.flags & flag::ACK != 0 {
            Settings::parse(body, true)
                .map_err(|_| ClientError::Protocol("SETTINGS ACK 带负载"))?;
            return Ok(());
        }
        let s =
            Settings::parse(body, false).map_err(|_| ClientError::Protocol("SETTINGS 负载非法"))?;
        self.peer.apply(&s);
        // 夹到本地上限：对端只能缩小、不能放大我方的动态表。不夹的话，
        // `SETTINGS_HEADER_TABLE_SIZE = u32::MAX` 会让编码器动态表永不淘汰，
        // 每个请求的头都永久驻留（第七轮 M-3 在服务端修过，这里是同一半）。
        self.enc
            .set_max_size((self.peer.header_table_size as usize).min(MAX_ENCODER_TABLE_SIZE));
        self.peer_frame = self.peer.max_frame_size;
        let mut buf = Vec::new();
        Settings::default().write(&mut buf, true);
        self.write_buf(&buf).await
    }

    async fn on_headers(&mut self, head: Head, body: &[u8]) -> Result<(), ClientError> {
        if head.stream_id == 0 {
            return Err(ClientError::Protocol("HEADERS 的流 ID 不能为 0"));
        }
        let fragment = crate::conn::headers_fragment(head.flags, body)
            .map_err(|_| ClientError::Protocol("HEADERS 附加字节非法"))?;
        let end_headers = head.flags & flag::END_HEADERS != 0;
        let done = self
            .assembler
            .start(
                head.stream_id,
                head.flags & flag::END_STREAM != 0,
                fragment,
                end_headers,
                self.cfg.max_header_block_bytes,
            )
            .map_err(|_| ClientError::Protocol("头部块重组失败"))?;
        if let Some(done) = done {
            self.complete_headers(done.stream_id, done.end_stream, &done.bytes)
                .await?;
        }
        Ok(())
    }

    async fn on_continuation(&mut self, head: Head, body: &[u8]) -> Result<(), ClientError> {
        let done = self
            .assembler
            .continuation(
                head.stream_id,
                body,
                head.flags & flag::END_HEADERS != 0,
                self.cfg.max_header_block_bytes,
            )
            .map_err(|_| ClientError::Protocol("CONTINUATION 与待续块不匹配"))?;
        if let Some(done) = done {
            self.complete_headers(done.stream_id, done.end_stream, &done.bytes)
                .await?;
        }
        Ok(())
    }

    async fn complete_headers(
        &mut self,
        id: u32,
        end_stream: bool,
        block: &[u8],
    ) -> Result<(), ClientError> {
        // 不论流是否存在都要解完，否则 HPACK 动态表会和上游失步。
        // 但解的过程必须带预算：索引表示能把 1 字节放大成几 KB 的字段，
        // 先解完再量尺寸等于把分配放在校验之前（第八轮 E-1 的服务端同款修复）。
        let fields = self
            .dec
            .decode_bytes_capped(block, self.cfg.max_header_list_size as usize)
            .map_err(|_| ClientError::Compression)?;

        let state = self.streams.entry(id).or_default();
        if state.status.is_none() {
            let mut status = None;
            for f in fields {
                if f.name == b":status" {
                    status = Some(
                        String::from_utf8_lossy(&f.value)
                            .parse::<u16>()
                            .map_err(|_| ClientError::Protocol(":status 不是合法状态码"))?,
                    );
                } else if f.name.starts_with(b":") {
                    return Err(ClientError::Protocol("响应头出现未知伪头"));
                } else {
                    state.headers.push((
                        HeaderName::from_raw(Bytes::from(f.name)),
                        Bytes::from(f.value),
                    ));
                }
            }
            state.status = Some(status.ok_or(ClientError::Protocol("响应头缺少 :status"))?);
        } else {
            // 末尾 HEADERS = trailers；伪头非法
            for f in fields {
                if f.name.starts_with(b":") {
                    return Err(ClientError::Protocol("trailers 里出现伪头"));
                }
                state.trailers.push((
                    HeaderName::from_raw(Bytes::from(f.name)),
                    Bytes::from(f.value),
                ));
            }
        }
        if end_stream {
            state.end_stream = true;
        }
        Ok(())
    }

    async fn on_data(&mut self, head: Head, body: &[u8]) -> Result<(), ClientError> {
        if head.stream_id == 0 {
            return Err(ClientError::Protocol("DATA 的流 ID 不能为 0"));
        }
        let payload = frame::data_payload(head.flags, body)
            .map_err(|_| ClientError::Protocol("DATA 附加字节非法"))?;
        let end_stream = head.flags & flag::END_STREAM != 0;

        if let Some(s) = self.streams.get_mut(&head.stream_id)
            && !s.end_stream
        {
            s.body.extend_from_slice(payload);
            if s.body.len() > self.cfg.max_response_body_bytes {
                return Err(ClientError::TooLarge("响应报体"));
            }
            if end_stream {
                s.end_stream = true;
            }
        }

        // 立即回补接收窗口（含 padding 字节，按帧负载长度计）
        let inc = head.len as u32;
        if inc > 0 {
            let mut buf = Vec::new();
            if window_update::write(&mut buf, head.stream_id, inc).is_ok() {
                self.write_buf(&buf).await?;
            }
            let mut b2 = Vec::new();
            if window_update::write(&mut b2, 0, inc).is_ok() {
                self.write_buf(&b2).await?;
            }
        }
        Ok(())
    }
}

fn outbound_fields(out: &OutboundRequest) -> Vec<Field> {
    let mut fields = Vec::with_capacity(out.headers.iter().count() + 4);
    fields.push(Field::new(
        b":method".to_vec(),
        out.method.as_bytes().to_vec(),
    ));
    fields.push(Field::new(b":path".to_vec(), out.path.as_bytes().to_vec()));
    fields.push(Field::new(
        b":scheme".to_vec(),
        out.scheme.as_bytes().to_vec(),
    ));
    fields.push(Field::new(
        b":authority".to_vec(),
        out.authority.as_bytes().to_vec(),
    ));
    for (name, value) in out.headers.iter() {
        let lower = name.as_bytes().to_ascii_lowercase();
        if matches!(
            &lower[..],
            b"host"
                | b"connection"
                | b"keep-alive"
                | b"proxy-connection"
                | b"transfer-encoding"
                | b"upgrade"
        ) {
            continue;
        }
        fields.push(Field::new(lower, value.to_vec()));
    }
    fields
}

fn build_response(state: StreamState) -> Result<Response, ClientError> {
    let status = StatusCode::from_u16(
        state
            .status
            .ok_or(ClientError::Protocol("响应缺少 :status"))?,
    );
    let mut headers = HeaderMap::with_capacity(state.headers.len());
    for (name, value) in state.headers {
        headers.append(name, value);
    }
    let mut resp = Response::builder()
        .status(status)
        .body(if state.body.is_empty() {
            Body::Empty
        } else {
            Body::Fixed(Bytes::from(state.body))
        });
    *resp.headers_mut() = headers;
    for (name, value) in state.trailers {
        resp.append_trailer(name, value);
    }
    Ok(resp)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use xorevia_core::context::BoxFuture;
    use xorevia_core::http::Request;
    use xorevia_core::http::headers::{HeaderMap, KnownHeader};

    use crate::session::{self, H2Config, Service, Start};

    struct GrpcLike;

    impl Service for GrpcLike {
        fn call(&self, req: Request) -> BoxFuture<'static, Response> {
            Box::pin(async move {
                let body = match req.body() {
                    Body::Fixed(b) => b.clone(),
                    _ => Bytes::new(),
                };
                let mut resp = Response::builder()
                    .status(StatusCode::OK)
                    .header(KnownHeader::ContentType, "application/grpc")
                    .body(Body::Fixed(body));
                resp.append_trailer("grpc-status", "0");
                resp.append_trailer("grpc-message", "");
                resp
            })
        }
    }

    fn out(req: &Request, authority: &str) -> OutboundRequest {
        let mut headers = HeaderMap::new();
        for (n, v) in req.headers().iter() {
            headers.append(n.clone(), Bytes::copy_from_slice(v));
        }
        headers.append("te", "trailers");
        OutboundRequest::new(
            req.method().clone(),
            req.uri().path_and_query(),
            "http",
            authority,
            headers,
            match req.body() {
                Body::Fixed(b) => Body::Fixed(b.clone()),
                _ => Body::Empty,
            },
        )
    }

    #[tokio::test]
    async fn client_talks_to_our_own_server_and_sees_trailers() {
        let (client_io, server_io) = tokio::io::duplex(256 * 1024);
        let svc: Arc<dyn Service> = Arc::new(GrpcLike);
        let peer: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let server = tokio::spawn(session::serve(
            server_io,
            peer,
            false,
            svc,
            Arc::new(H2Config::default()),
            Start::Preface,
        ));

        let mut client = Client::connect(client_io, ClientConfig::default())
            .await
            .expect("握手应成功");

        let req = Request::build(
            Method::Post,
            "/pkg.Svc/Echo",
            HeaderMap::new(),
            Body::Fixed(Bytes::from_static(b"payload")),
        )
        .unwrap();

        let resp = client.request(out(&req, "127.0.0.1:50051")).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        match resp.body() {
            Body::Fixed(b) => assert_eq!(&b[..], b"payload", "请求报体必须原样往返"),
            other => panic!("响应报体形态不符: {other:?}"),
        }
        let trailers = resp.trailers();
        assert_eq!(trailers.len(), 2);
        assert_eq!(trailers[0].0.as_bytes(), b"grpc-status");
        assert_eq!(&trailers[0].1[..], b"0");
        assert_eq!(trailers[1].0.as_bytes(), b"grpc-message");

        client.close().await;
        drop(client);
        let _ = server.await;
    }

    #[tokio::test]
    async fn client_reuses_connection_for_sequential_requests() {
        let (client_io, server_io) = tokio::io::duplex(256 * 1024);
        let svc: Arc<dyn Service> = Arc::new(GrpcLike);
        let peer: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let server = tokio::spawn(session::serve(
            server_io,
            peer,
            false,
            svc,
            Arc::new(H2Config::default()),
            Start::Preface,
        ));

        let mut client = Client::connect(client_io, ClientConfig::default())
            .await
            .unwrap();
        for i in 0..3 {
            let req = Request::build(
                Method::Post,
                &format!("/pkg.Svc/Call{i}"),
                HeaderMap::new(),
                Body::Fixed(Bytes::from_static(b"x")),
            )
            .unwrap();
            let resp = client.request(out(&req, "127.0.0.1:50051")).await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK, "第 {i} 次请求失败");
        }
        client.close().await;
        drop(client);
        let _ = server.await;
    }

    #[tokio::test]
    async fn server_reset_is_reported() {
        // 用一条原始对端直接回 RST_STREAM，验证客户端不会把重置当成功
        let (mut client_io, server_io) = tokio::io::duplex(64 * 1024);
        let server = tokio::spawn(async move {
            let mut rd = server_io;
            let mut pre = [0u8; 24];
            rd.read_exact(&mut pre).await.unwrap();
            let mut buf = Vec::new();
            Settings::default().write(&mut buf, false);
            rd.write_all(&buf).await.unwrap();
            // 按帧读到客户端的 SETTINGS 与请求 HEADERS（不能一次 read 猜边界）
            for _ in 0..2 {
                let mut h = [0u8; 9];
                rd.read_exact(&mut h).await.unwrap();
                let len = u32::from_be_bytes([0, h[0], h[1], h[2]]) as usize;
                let mut body = vec![0u8; len];
                rd.read_exact(&mut body).await.unwrap();
            }
            let mut out = Vec::new();
            rst_stream::write(&mut out, 1, code::INTERNAL_ERROR);
            let _ = rd.write_all(&out).await;
            // 保持连接直到客户端关闭
            let mut keep = [0u8; 1024];
            let _ = rd.read(&mut keep).await;
        });

        let mut client = Client::connect(&mut client_io, ClientConfig::default())
            .await
            .unwrap();
        let req =
            Request::build(Method::Post, "/pkg.Svc/X", HeaderMap::new(), Body::Empty).unwrap();
        let err = client.request(out(&req, "up")).await.unwrap_err();
        assert!(matches!(err, ClientError::RstStream(_)), "实际错误: {err}");
        let _ = server.await;
    }
}
