//! SSE（Server-Sent Events）：`text/event-stream` 事件写出与背压控制。
//!
//! 事件序列化遵循 WHATWG SSE 规范：`id` / `event` / `data`（多行）/ `retry`。
//! 每条事件以空行结束；心跳以 `:` 注释行发出，浏览器忽略但能借此保活连接与代理。

use std::borrow::Cow;
use std::time::Duration;

use bytes::{Bytes, BytesMut};

use xorevia_core::Result as HttpResult;
use xorevia_core::error::AppError;
use xorevia_core::http::headers::KnownHeader;
use xorevia_core::http::{Body, Response};

/// 一条 SSE 事件。
#[derive(Clone, Debug, Default)]
pub struct Event {
    /// `id:` 字段（浏览器会作为 Last-Event-ID 回传）。
    pub id: Option<String>,
    /// `event:` 类型名（默认 `message`）。
    pub name: Option<String>,
    /// `data:` 负载（可多行）。
    pub data: String,
    /// `retry:` 重连间隔
    pub retry: Option<Duration>,
    /// 注释行（心跳/调试）。
    pub comment: Option<String>,
}

impl Event {
    pub fn message(data: impl Into<String>) -> Event {
        Event {
            data: data.into(),
            ..Default::default()
        }
    }

    pub fn named(name: impl Into<String>, data: impl Into<String>) -> Event {
        Event {
            name: Some(name.into()),
            data: data.into(),
            ..Default::default()
        }
    }

    pub fn with_id(mut self, id: impl Into<String>) -> Event {
        self.id = Some(id.into());
        self
    }

    pub fn with_retry(mut self, d: Duration) -> Event {
        self.retry = Some(d);
        self
    }

    pub fn heartbeat() -> Event {
        Event {
            comment: Some("hb".to_string()),
            ..Default::default()
        }
    }

    /// 渲染为线上字节。
    pub fn to_bytes(&self) -> Bytes {
        let mut out = BytesMut::with_capacity(64 + self.data.len());
        if let Some(c) = &self.comment {
            for line in sse_lines(c) {
                out.extend_from_slice(b": ");
                out.extend_from_slice(line.as_bytes());
                out.extend_from_slice(b"\r\n");
            }
        }
        // 仅注释（心跳）：不发 data 行，也不占用客户端 data 语义
        let comment_only = self.comment.is_some() && self.data.is_empty();
        if !comment_only {
            if let Some(id) = &self.id {
                out.extend_from_slice(b"id: ");
                out.extend_from_slice(first_line(id).as_bytes());
                out.extend_from_slice(b"\r\n");
            }
            if let Some(name) = &self.name {
                out.extend_from_slice(b"event: ");
                out.extend_from_slice(first_line(name).as_bytes());
                out.extend_from_slice(b"\r\n");
            }
            if let Some(retry) = &self.retry {
                out.extend_from_slice(format!("retry: {}\r\n", retry.as_millis()).as_bytes());
            }
            for line in sse_lines(&self.data) {
                out.extend_from_slice(b"data: ");
                out.extend_from_slice(line.as_bytes());
                out.extend_from_slice(b"\r\n");
            }
        }
        out.extend_from_slice(b"\r\n");
        out.freeze()
    }

    /// JSON 负载（内容语义由业务自行决定）。
    pub fn json<T: serde::Serialize>(value: &T) -> HttpResult<Event> {
        serde_json::to_string(value)
            .map(Event::message)
            .map_err(|e| AppError::Internal(format!("SSE 序列化失败: {e}")))
    }
}

/// 取首行并去掉尾部 `\r`：防止字段值注入额外 SSE 行。
fn first_line(value: &str) -> &str {
    let line = value.split(['\n', '\r']).next().unwrap_or("");
    line.trim_end_matches(['\r', '\n'])
}

/// WHATWG SSE 的行终止符是 CR、LF、CRLF 三种。data/comment 只按 `\n` 切分的话，
/// 值里一个裸 `\r` 就会在客户端被拆成一条独立字段行——`data: x\rid: 1` 会注入
/// `id:`（污染 Last-Event-ID）。id/name 已由 `first_line` 防护，data/comment 同口径。
fn sse_lines(value: &str) -> Vec<Cow<'_, str>> {
    if !value.contains('\r') {
        // 快路径：无 CR 时零拷贝借用
        return value.split('\n').map(Cow::Borrowed).collect();
    }
    value
        .replace("\r\n", "\n")
        .replace('\r', "\n")
        .split('\n')
        .map(|s| Cow::Owned(s.to_owned()))
        .collect()
}

/// SSE 发送端。
#[derive(Clone)]
pub struct SseSender {
    tx: tokio::sync::mpsc::Sender<xorevia_core::http::BodyChunk>,
}

impl SseSender {
    /// 发送一条事件；连接已断开时返回 `false`。
    pub async fn send(&self, event: &Event) -> bool {
        self.tx.send(Ok(event.to_bytes())).await.is_ok()
    }

    /// 非阻塞发送（队列满时返回 [`TrySend::Full`]）。
    pub fn try_send(&self, event: &Event) -> TrySend {
        match self.tx.try_send(Ok(event.to_bytes())) {
            Ok(()) => TrySend::Sent,
            Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => TrySend::Full,
            Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => TrySend::Closed,
        }
    }

    pub async fn send_text(&self, data: impl Into<String>) -> bool {
        self.send(&Event::message(data)).await
    }

    pub async fn send_json<T: serde::Serialize>(&self, value: &T) -> bool {
        match Event::json(value) {
            Ok(e) => self.send(&e).await,
            Err(_) => false,
        }
    }

    /// 心跳注释行。
    pub async fn heartbeat(&self) -> bool {
        self.send(&Event::heartbeat()).await
    }

    pub fn is_disconnected(&self) -> bool {
        self.tx.is_closed()
    }

    pub fn capacity(&self) -> usize {
        self.tx.capacity()
    }

    pub fn queued(&self) -> usize {
        self.tx.max_capacity() - self.tx.capacity()
    }
}

/// `try_send` 的结果。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrySend {
    Sent,
    /// 队列满：客户端消费过慢。
    Full,
    /// 连接已关闭。
    Closed,
}

/// 创建 SSE 响应：返回发送端与响应体。
///
/// `capacity` 为背压队列长度（事件条数）；队列满时 `send` 会自然背压（await 阻塞），
/// 避免无界内存增长；`try_send` 则用于“宁可丢心跳也不阻塞”的场景。
pub fn sse_response(capacity: usize) -> (SseSender, Response) {
    let (tx, body) = Body::channel(capacity.clamp(1, 4096));
    let resp = Response::builder()
        .header(KnownHeader::ContentType, "text/event-stream; charset=utf-8")
        .header(KnownHeader::CacheControl, "no-cache, no-transform")
        .header("Connection", "keep-alive")
        .header("X-Accel-Buffering", "no")
        .body(body);
    (SseSender { tx }, resp)
}

/// 便捷：从一个异步生产者构造 SSE 响应。
///
/// 生产者在后台任务中运行；任务结束即关闭事件流。
pub fn sse_from<F, Fut>(capacity: usize, producer: F) -> Response
where
    F: FnOnce(SseSender) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let (tx, resp) = sse_response(capacity);
    tokio::spawn(async move { producer(tx).await });
    resp
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn simple_message_wire_format() {
        let e = Event::message("hello");
        assert_eq!(e.to_bytes().as_ref(), b"data: hello\r\n\r\n");
    }

    #[test]
    fn multiline_data_splits() {
        let e = Event::message("a\nb\nc");
        assert_eq!(
            e.to_bytes().as_ref(),
            b"data: a\r\ndata: b\r\ndata: c\r\n\r\n"
        );
    }

    #[test]
    fn id_event_retry_fields() {
        let e = Event::named("tick", "1")
            .with_id("42")
            .with_retry(Duration::from_millis(2500));
        let text = String::from_utf8_lossy(&e.to_bytes()).into_owned();
        assert!(text.contains("event: tick\r\n"), "{text}");
        assert!(text.contains("id: 42\r\n"), "{text}");
        assert!(text.contains("retry: 2500\r\n"), "{text}");
        assert!(text.ends_with("data: 1\r\n\r\n"), "{text}");
    }

    #[test]
    fn newline_injected_into_id_is_stripped() {
        let e = Event::message("x").with_id("1\n2 event: evil");
        let text = String::from_utf8_lossy(&e.to_bytes()).into_owned();
        // 字段值只取首行：注入的换行不会新增 id/event 字段
        assert_eq!(text.matches("id: ").count(), 1, "{text}");
        assert!(!text.contains("event: evil"), "{text}");
    }

    #[test]
    fn bare_cr_in_data_or_comment_cannot_inject_field_lines() {
        // WHATWG SSE 的行终止符是 CR/LF/CRLF 三种：只按 \n 切分的话，
        // `data: x\rid: 1` 会被客户端拆出独立的 `id:` 字段行（污染 Last-Event-ID）
        let out = Event::message("x\rid: 1").to_bytes();
        assert_eq!(out.as_ref(), b"data: x\r\ndata: id: 1\r\n\r\n");

        // 注入的字段名只是数据的一部分：每个物理行都带 data: 前缀，
        // 不存在独立的 id:/retry: 字段行
        let text = String::from_utf8_lossy(
            &Event::message("a\r\nid: 9\rretry: 5\nb").to_bytes(),
        )
        .into_owned();
        let lines: Vec<&str> = text.trim_end_matches("\r\n").split("\r\n").collect();
        assert_eq!(
            lines,
            vec!["data: a", "data: id: 9", "data: retry: 5", "data: b"],
            "每个物理行都必须带 data: 前缀: {text}"
        );

        // comment 同口径
        let hb = Event {
            comment: Some("a\rb".into()),
            ..Event::heartbeat()
        };
        assert_eq!(hb.to_bytes().as_ref(), b": a\r\n: b\r\n\r\n");
    }

    #[test]
    fn heartbeat_is_comment_only() {
        let e = Event::heartbeat();
        assert_eq!(e.to_bytes().as_ref(), b": hb\r\n\r\n");
    }

    #[test]
    fn json_event() {
        let e = Event::json(&serde_json::json!({"a": 1})).unwrap();
        assert_eq!(e.data, "{\"a\":1}");
    }

    #[tokio::test]
    async fn sender_delivers_to_body_channel() {
        let (tx, _resp) = sse_response(8);
        assert!(!tx.is_disconnected());
        assert!(tx.send_text("hi").await);
        assert_eq!(tx.queued(), 1, "无人消费时事件留在队列里（背压）");
        assert_eq!(tx.capacity(), 7);
    }

    #[tokio::test]
    async fn try_send_reports_full_or_sent() {
        let (tx, _resp) = sse_response(2);
        let first = tx.try_send(&Event::message("a"));
        assert!(matches!(first, TrySend::Sent | TrySend::Full));
    }

    #[tokio::test]
    async fn capacity_reports() {
        let (tx, _resp) = sse_response(7);
        assert_eq!(tx.capacity(), 7);
    }

    #[tokio::test]
    async fn producer_driven_response_completes() {
        let resp = sse_from(4, |tx| async move {
            tx.send_text("one").await;
            tx.send_json(&vec![1, 2]).await;
        });
        assert_eq!(
            resp.headers().get(KnownHeader::ContentType),
            Some(b"text/event-stream; charset=utf-8".as_slice())
        );
        assert_eq!(
            resp.headers().get(KnownHeader::CacheControl),
            Some(b"no-cache, no-transform".as_slice())
        );
        assert!(resp.body().is_stream());
    }
}
