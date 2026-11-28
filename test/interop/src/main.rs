//! HTTP/3 互操作回归用的测试服务端（**仅供测试，不属于产物**）。
//!
//! 用法：`interop-server <port> <cert.pem> <key.pem> [quic_retry on|off]`
//!
//! 端点：
//! - `POST /echo`：读取报体（小包聚合或流式），原样回写，客户端据此逐字节校验；
//! - `GET /stream`：以 16KB DATA 分片持续产出 2MB，验证响应方向 `Body::Stream`；
//! - `GET /trailers`：回 `grpc-status` / `grpc-message` 响应 trailers；
//! - 其余路径同样回显报体（GET 时为空）。
//!
//! 开启证书文件轮询（200ms），供互操作脚本验证 QUIC 证书热更新不重建监听。
//!
//! 同时监听 TCP（HTTP/1.1 + h2）与同一端口的 UDP（h3），与生产配置一致。

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;

use xorevia_core::context::BoxFuture;
use xorevia_core::http::{Body, Request, Response, StatusCode};
use xorevia_rt::{Dispatcher, ListenSpec, Server, ServerConfig, Shutdown};
use xorevia_tls::{Alpn, TlsConfig};

const MAX_ECHO: usize = 16 << 20;
/// 流式响应的总字节数与单块大小（客户端按同样口径校验）。
const STREAM_TOTAL: usize = 2 << 20;
const STREAM_CHUNK: usize = 16 * 1024;

struct Echo;

impl Dispatcher for Echo {
    type State = ();

    fn dispatch(&self, req: Request, _state: ()) -> BoxFuture<'static, Response> {
        Box::pin(async move {
            if req.uri().path() == "/trailers" {
                let mut resp = Response::text("trailers-ok\n");
                resp.append_trailer("grpc-status", "0");
                resp.append_trailer("grpc-message", "ok");
                return resp;
            }

            if req.uri().path() == "/stream" {
                let (tx, body) = Body::channel(8);
                tokio::spawn(async move {
                    let pattern: Vec<u8> = (0u8..=255).collect();
                    let mut sent = 0usize;
                    while sent < STREAM_TOTAL {
                        let n = STREAM_CHUNK.min(STREAM_TOTAL - sent);
                        let start = sent % 256;
                        let mut chunk = Vec::with_capacity(n);
                        for i in 0..n {
                            chunk.push(pattern[(start + i) % 256]);
                        }
                        if tx.send(Ok(Bytes::from(chunk))).await.is_err() {
                            return; // 客户端断开，业务侧自然结束
                        }
                        sent += n;
                        tokio::time::sleep(Duration::from_millis(1)).await;
                    }
                });
                let mut resp = Response::with_status(StatusCode::OK).body(body);
                resp.headers_mut()
                    .insert("x-stream-bytes", STREAM_TOTAL.to_string());
                return resp;
            }

            // 关键点：大报体在 h3 上是 `Body::Stream`，必须异步读取，不能只看 `as_bytes()`。
            let mut req = req;
            match req.take_body().into_bytes_async(MAX_ECHO).await {
                Ok(payload) => {
                    let len = payload.len();
                    let mut resp = Response::bytes(payload);
                    resp.headers_mut().insert("x-echo-bytes", len.to_string());
                    resp
                }
                Err(err) => Response::with_status(StatusCode::PAYLOAD_TOO_LARGE)
                    .body(Body::Fixed(Bytes::from(format!("body rejected: {err}\n")))),
            }
        })
    }

    fn state(&self) {}
}

#[tokio::main]
async fn main() {
    let mut args = std::env::args().skip(1);
    let port: u16 = args.next().expect("port").parse().expect("port 必须是数字");
    let cert = args.next().expect("cert.pem");
    let key = args.next().expect("key.pem");
    // 可选第 4 参数：QUIC Retry 开关（默认 off = nginx `quic_retry` 默认值）。
    // 互操作脚本用它分别回归"无 Retry"与"有 Retry"两套建连路径。
    let quic_retry = match args.next().as_deref() {
        None | Some("off") => false,
        Some("on") => true,
        Some(other) => panic!("第 4 参数只接受 on|off，实际：{other}"),
    };

    let tls = TlsConfig::from_files(cert, key)
        .expect("读取证书/私钥失败")
        .alpn(Alpn::Http11AndH2)
        .watch_cert_files(Duration::from_millis(200))
        .into_acceptor()
        .expect("TLS acceptor 构建失败");

    let cfg = ServerConfig::default()
        .with_http3(true, port)
        .with_quic_retry(quic_retry)
        .with_service("interop");
    let addr: std::net::SocketAddr = format!("127.0.0.1:{port}").parse().expect("监听地址");
    let server = Server::new(
        vec![ListenSpec { addr, tls: true }],
        cfg,
        Arc::new(Echo),
        Shutdown::new(),
    )
    .with_tls(tls);

    // 客户端脚本据此判断“端口已就绪”，不要改成别的措辞。
    println!("READY {}", port);
    if let Err(e) = server.run().await {
        eprintln!("server 退出: {e}");
        std::process::exit(1);
    }
}
