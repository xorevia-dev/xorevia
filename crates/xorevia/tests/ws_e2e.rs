//! WebSocket 端到端测试（feature `ws`）：真实 socket 接管 + RFC6455 帧往返。
//!
//! 这里覆盖的是"握手之后"的路径：升级时 socket 所有权交给 Handler、连接循环不再写响应、
//! 客户端掩码帧解出、服务端帧不加掩码写出、关闭握手成对 —— 单元级的帧编解码测试无法验证这些。

#![cfg(feature = "ws")]

use std::net::SocketAddr;
use std::time::Duration;

use xorevia::prelude::*;
use xorevia::ws::{Message, WebSocket};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// RFC 6455 §1.3 的示例键与其期望的 accept 值。
const RFC_KEY: &str = "dGhlIHNhbXBsZSBub25jZQ==";
const RFC_ACCEPT: &str = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=";

const DEADLINE: Duration = Duration::from_secs(5);

// ---------------------------------------------------------------------------
// 夹具
// ---------------------------------------------------------------------------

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
        panic!("服务器未就绪");
    }
}

impl Drop for Srv {
    fn drop(&mut self) {
        // 测试结束即触发优雅关闭，不留残余 accept 任务
        self.shutdown.trigger();
    }
}

/// 回显处理器：文本原样回、二进制原样回、收到关闭即回关闭。
async fn echo(ws: WebSocket) -> Response {
    let mut conn = match ws.accept().await {
        Ok(c) => c,
        Err(e) => return AppError::BadRequest(format!("握手失败: {e:?}")).into_response(),
    };
    loop {
        match conn.next_message().await {
            Ok(Some(Message::Text(t))) => {
                if conn.send_text(t).await.is_err() {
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
            Ok(Some(_)) => continue,
            Ok(None) => break,
            Err(_) => break,
        }
    }
    let mut resp = Response::ok();
    resp.extensions_mut().insert(xorevia::SocketHandoff);
    resp
}

fn app() -> App<NoState> {
    App::new().get("/ws", echo)
}

async fn handshake(stream: &mut TcpStream) -> String {
    let raw = format!(
        "GET /ws HTTP/1.1\r\nHost: t\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
         Sec-WebSocket-Key: {}\r\nSec-WebSocket-Version: 13\r\n\r\n",
        RFC_KEY
    );
    stream.write_all(raw.as_bytes()).await.expect("写握手");
    stream.flush().await.expect("flush");
    let mut buf = vec![0u8; 0];
    let mut tmp = [0u8; 256];
    loop {
        let n = tokio::time::timeout(DEADLINE, stream.read(&mut tmp))
            .await
            .expect("握手超时")
            .expect("握手 IO");
        buf.extend_from_slice(&tmp[..n]);
        if buf.len() >= 4 && buf[buf.len() - 4..] == *b"\r\n\r\n" {
            break;
        }
        if buf.len() > 8192 {
            panic!("握手响应头部异常");
        }
    }
    String::from_utf8_lossy(&buf).into_owned()
}

/// 客户端帧：必须带掩码（RFC 6455 §5.1）。
fn client_frame(opcode: u8, payload: &[u8], fin: bool) -> Vec<u8> {
    let key = [0x12u8, 0x34, 0x56, 0x78];
    let first = if fin { 0x80 } else { 0x00 } | opcode;
    let mut out = vec![first];
    let len = payload.len();
    if len < 126 {
        out.push(0x80 | len as u8);
    } else if len < (1 << 16) {
        out.push(0x80 | 126);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(0x80 | 127);
        out.extend_from_slice(&(len as u64).to_be_bytes());
    }
    out.extend_from_slice(&key);
    for (i, b) in payload.iter().enumerate() {
        out.push(b ^ key[i % 4]);
    }
    out
}

/// 读取服务端的一帧：返回 (opcode, 明文)。服务端帧不得带掩码。
async fn read_frame(stream: &mut TcpStream) -> (u8, Vec<u8>) {
    let mut h = [0u8; 2];
    read_exact_timeout(stream, &mut h).await;
    let opcode = h[0] & 0x0f;
    assert_eq!(h[1] & 0x80, 0, "服务端帧不得掩码");
    let mut len = (h[1] & 0x7f) as usize;
    if len == 126 {
        let mut e = [0u8; 2];
        read_exact_timeout(stream, &mut e).await;
        len = u16::from_be_bytes(e) as usize;
    } else if len == 127 {
        let mut e = [0u8; 8];
        read_exact_timeout(stream, &mut e).await;
        len = u64::from_be_bytes(e) as usize;
    }
    let mut payload = vec![0u8; len];
    if len > 0 {
        read_exact_timeout(stream, &mut payload).await;
    }
    (opcode, payload)
}

async fn read_exact_timeout(stream: &mut TcpStream, dst: &mut [u8]) {
    tokio::time::timeout(DEADLINE, stream.read_exact(dst))
        .await
        .expect("读帧超时")
        .expect("读帧 IO");
}

// ---------------------------------------------------------------------------
// 用例
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn handshake_upgrades_with_correct_accept_key() {
    let srv = Srv::start(app()).await;
    let addr = srv.addr;
    let mut c = TcpStream::connect(addr).await.expect("connect");
    let head = handshake(&mut c).await;
    assert!(head.starts_with("HTTP/1.1 101"), "实际: {head}");
    let lower = head.to_ascii_lowercase();
    assert!(
        lower.contains("upgrade: websocket"),
        "应回显 Upgrade: websocket，实际 {head}"
    );
    // accept 值是 base64（大小写敏感）：只对头名做大小写不敏感匹配
    let accept = head
        .split("\r\n")
        .find(|l| {
            l.split(':')
                .next()
                .is_some_and(|n| n.eq_ignore_ascii_case("Sec-WebSocket-Accept"))
        })
        .and_then(|l| l.split_once(':'))
        .map(|(_, v)| v.trim().to_string());
    assert_eq!(accept.as_deref(), Some(RFC_ACCEPT), "握手响应：{head}");
    assert!(
        !lower.contains("content-length"),
        "101 不得携带报体声明：{head}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn text_frames_are_echoed_in_order() {
    let srv = Srv::start(app()).await;
    let addr = srv.addr;
    let mut c = TcpStream::connect(addr).await.expect("connect");
    handshake(&mut c).await;

    for msg in ["hi", "第二个消息", "0123456789".repeat(20).as_str()] {
        c.write_all(&client_frame(0x1, msg.as_bytes(), true))
            .await
            .expect("写帧");
        c.flush().await.expect("flush");
        let (opcode, payload) = read_frame(&mut c).await;
        assert_eq!(opcode, 0x1, "应回文本帧");
        assert_eq!(
            String::from_utf8_lossy(&payload).into_owned(),
            msg,
            "回显内容应一致"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ping_is_answered_with_pong() {
    let srv = Srv::start(app()).await;
    let addr = srv.addr;
    let mut c = TcpStream::connect(addr).await.expect("connect");
    handshake(&mut c).await;

    // 框架自动应答 ping：业务 Handler 不需要看到 ping
    c.write_all(&client_frame(0x9, b"hb", true))
        .await
        .expect("写 ping");
    c.flush().await.expect("flush");
    let (opcode, payload) = read_frame(&mut c).await;
    assert_eq!(opcode, 0xA, "ping 应由框架回 pong");
    assert_eq!(&payload, b"hb", "pong 应回显 ping 负载");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn close_handshake_is_mirrored() {
    let srv = Srv::start(app()).await;
    let addr = srv.addr;
    let mut c = TcpStream::connect(addr).await.expect("connect");
    handshake(&mut c).await;

    // 关闭帧负载：2 字节状态码
    let mut body = Vec::new();
    body.extend_from_slice(&1000u16.to_be_bytes());
    c.write_all(&client_frame(0x8, &body, true))
        .await
        .expect("写关闭帧");
    c.flush().await.expect("flush");

    let (opcode, payload) = read_frame(&mut c).await;
    assert_eq!(opcode, 0x8, "服务端应回关闭帧");
    assert!(payload.len() >= 2, "关闭帧应带状态码");
    assert_eq!(
        &payload[..2],
        &1000u16.to_be_bytes()[..],
        "状态码应回显 1000"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn plain_http_request_to_ws_endpoint_is_rejected() {
    let srv = Srv::start(app()).await;
    let addr = srv.addr;
    let mut c = TcpStream::connect(addr).await.expect("connect");
    c.write_all(b"GET /ws HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n")
        .await
        .expect("写请求");
    c.flush().await.expect("flush");
    let mut buf = String::new();
    tokio::time::timeout(DEADLINE, c.read_to_string(&mut buf))
        .await
        .expect("读取超时")
        .expect("读响应");
    assert!(buf.starts_with("HTTP/1.1 400"), "实际: {buf}");
    assert!(
        buf.contains("websocket") || buf.contains("升级"),
        "应说明需要升级：{buf}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fragmented_text_message_is_reassembled() {
    let srv = Srv::start(app()).await;
    let addr = srv.addr;
    let mut c = TcpStream::connect(addr).await.expect("connect");
    handshake(&mut c).await;

    // 分两帧发送：FIN=0 的文本帧 "ec" + FIN=1 的 continuation "ho"
    c.write_all(&client_frame(0x1, b"ec", false))
        .await
        .expect("写首帧");
    c.write_all(&client_frame(0x0, b"ho", true))
        .await
        .expect("写续帧");
    c.flush().await.expect("flush");

    let (opcode, payload) = read_frame(&mut c).await;
    assert_eq!(
        opcode,
        0x1,
        "重组后应作为一条文本消息回显，实际 opcode={opcode} payload={:?}",
        String::from_utf8_lossy(&payload)
    );
    assert_eq!(String::from_utf8_lossy(&payload).into_owned(), "echo");
}
