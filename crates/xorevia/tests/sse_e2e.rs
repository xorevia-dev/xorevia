//! SSE 端到端测试（feature `sse`）：真实 chunked 流 + 事件线格式。
//!
//! 这里必须自己解 chunked 框架：事件字段跨块是常态，直接对原始字节做 `contains`
//! 会因为分块边界而误判，因此先还原报体再断言语义。

#![cfg(feature = "sse")]

use std::net::SocketAddr;
use std::time::Duration;

use xorevia::prelude::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const DEADLINE: Duration = Duration::from_secs(8);

/// 端口交给内核分配（见 `server_e2e::free_addr` 的说明：占位端口会被抢）。
fn free_addr() -> SocketAddr {
    "127.0.0.1:0".parse().expect("监听地址")
}

struct Srv {
    addr: SocketAddr,
    shutdown: Shutdown,
}

impl Srv {
    async fn start(app: App<NoState>) -> Srv {
        set_level(Level::Error);
        let addr = free_addr();
        let app = app.listen(addr);
        let shutdown = app.shutdown();
        let probe = app.clone();
        tokio::spawn(app.run());
        for _ in 0..200 {
            if let Some(actual) = probe.bound_addresses().first()
                && TcpStream::connect(*actual).await.is_ok()
            {
                return Srv {
                    addr: *actual,
                    shutdown,
                };
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("服务器未在 {addr} 就绪");
    }
}

impl Drop for Srv {
    fn drop(&mut self) {
        self.shutdown.trigger();
    }
}

/// 生产者：两条事件 + 一次心跳，然后结束（结束即关流）。
async fn ticks() -> Response {
    xorevia::sse::sse_from(8, |tx: SseSender| async move {
        for i in 0..2u32 {
            let ev = SseEvent::named("tick", format!("{{\"seq\":{i}}}"))
                .with_id(i.to_string())
                .with_retry(Duration::from_millis(2000));
            if !tx.send(&ev).await {
                return;
            }
            if i == 0 {
                let _ = tx.heartbeat().await;
            }
        }
    })
}

fn find_crlf(hay: &[u8]) -> Option<usize> {
    hay.windows(2).position(|w| w == b"\r\n")
}

/// 读满一个 chunked 响应：返回 (原始头部, 还原后的报体)。
async fn read_chunked_response(stream: &mut TcpStream) -> (String, Vec<u8>) {
    let mut buf: Vec<u8> = Vec::new();
    let mut tmp = [0u8; 4096];

    // 1) 攒到头部结束
    let head_end = loop {
        if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break p + 4;
        }
        let n = tokio::time::timeout(DEADLINE, stream.read(&mut tmp))
            .await
            .expect("读头部超时")
            .expect("读头部 IO");
        assert!(n > 0, "头部未收齐就被关闭");
        buf.extend_from_slice(&tmp[..n]);
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
    buf.drain(..head_end);

    // 2) 逐块还原报体
    let is_chunked = head
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked");
    let mut body: Vec<u8> = Vec::new();
    if !is_chunked {
        // 定长：读满 Content-Length
        let want = head
            .to_ascii_lowercase()
            .lines()
            .find_map(|l| l.strip_prefix("content-length:"))
            .and_then(|v| v.trim().parse::<usize>().ok())
            .unwrap_or(0);
        while buf.len() < want {
            let n = tokio::time::timeout(DEADLINE, stream.read(&mut tmp))
                .await
                .expect("读报体超时")
                .expect("读报体 IO");
            assert!(n > 0);
            buf.extend_from_slice(&tmp[..n]);
        }
        body.extend_from_slice(&buf[..want]);
        return (head, body);
    }

    loop {
        let Some(idx) = find_crlf(&buf) else {
            let n = tokio::time::timeout(DEADLINE, stream.read(&mut tmp))
                .await
                .expect("读分块长度超时")
                .expect("读分块 IO");
            assert!(n > 0, "分块流被截断");
            buf.extend_from_slice(&tmp[..n]);
            continue;
        };
        let line = String::from_utf8_lossy(&buf[..idx]).into_owned();
        let size = usize::from_str_radix(line.split(';').next().unwrap_or("0").trim(), 16)
            .unwrap_or_else(|_| panic!("分块长度行非法: {line:?}"));
        if size == 0 {
            break; // 终止块
        }
        let need = idx + 2 + size + 2;
        if buf.len() < need {
            let n = tokio::time::timeout(DEADLINE, stream.read(&mut tmp))
                .await
                .expect("读分块超时")
                .expect("读分块 IO");
            assert!(n > 0, "分块报体被截断");
            buf.extend_from_slice(&tmp[..n]);
            continue;
        }
        body.extend_from_slice(&buf[idx + 2..idx + 2 + size]);
        buf.drain(..need);
    }
    (head, body)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sse_streams_events_over_chunked_body() {
    let app = App::new().get("/api/events", ticks);
    let srv = Srv::start(app).await;

    let mut c = TcpStream::connect(srv.addr).await.expect("connect");
    c.write_all(b"GET /api/events HTTP/1.1\r\nHost: t\r\nAccept: text/event-stream\r\n\r\n")
        .await
        .expect("写请求");
    c.flush().await.expect("flush");

    let (head, body) = read_chunked_response(&mut c).await;
    let lower = head.to_ascii_lowercase();
    assert!(
        lower.contains("content-type: text/event-stream"),
        "媒体类型应为 event-stream：{head}"
    );
    assert!(lower.contains("transfer-encoding: chunked"), "{head}");
    assert!(lower.contains("cache-control: no-cache"), "{head}");
    assert!(
        lower.contains("x-accel-buffering: no"),
        "应显式关闭代理缓冲：{head}"
    );
    assert!(
        !lower.contains("content-length"),
        "chunked 与 Content-Length 不得共存：{head}"
    );

    let text = String::from_utf8_lossy(&body).into_owned();
    // 字段齐备，事件以空行分隔
    assert!(text.contains("event: tick"), "{text}");
    assert!(text.contains("id: 0\r\n"), "{text}");
    assert!(text.contains("id: 1\r\n"), "{text}");
    assert!(text.contains("data: {\"seq\":0}"), "{text}");
    assert!(text.contains("data: {\"seq\":1}"), "{text}");
    assert!(text.contains("retry: 2000"), "{text}");
    assert!(text.contains("\r\n\r\n"), "事件必须以空行结束：{text}");
    // 心跳是 `:` 注释行，浏览器忽略但能保活
    assert!(text.contains(": hb\r\n"), "应含心跳注释：{text}");
    // 顺序：事件 0 -> 心跳 -> 事件 1
    let pos = |pat: &str| {
        text.find(pat)
            .unwrap_or_else(|| panic!("缺少 {pat}：{text}"))
    };
    assert!(pos("id: 0") < pos(": hb"));
    assert!(pos(": hb") < pos("id: 1"));
}
