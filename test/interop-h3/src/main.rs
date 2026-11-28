//! 仅用于 HTTP/3 外部客户端互操作验证的临时服务（不属于产物，位于 target 目录）。
//!
//! 用法：h3probe <port> <cert.pem> <key.pem>
//! 端点：TLS 上的 HTTP/1.1 + h2 + UDP/QUIC 上的 h3（Alt-Svc 由 with_http3 生成）。

use std::sync::Arc;

use xorevia_core::context::BoxFuture;
use xorevia_core::http::{Body, Request, Response};
use xorevia_rt::{Dispatcher, ListenSpec, Server, ServerConfig, Shutdown};
use xorevia_tls::{Alpn, TlsConfig};

struct Echo;

impl Dispatcher for Echo {
    type State = ();

    fn dispatch(&self, req: Request, _state: ()) -> BoxFuture<'static, Response> {
        Box::pin(async move {
            let payload = match req.body() {
                Body::Fixed(b) => b.clone(),
                _ => bytes::Bytes::new(),
            };
            let text = format!(
                "h3-probe ok path={} proto={:?} body={}\n",
                req.uri().path_and_query(),
                req.version(),
                payload.len()
            );
            let mut resp = Response::text(text);
            if req.uri().path() == "/trailers" {
                resp.append_trailer("grpc-status", "0");
                resp.append_trailer("grpc-message", "ok");
            }
            resp
        })
    }

    fn state(&self) -> () {}
}

#[tokio::main]
async fn main() {
    let mut args = std::env::args().skip(1);
    let port: u16 = args.next().expect("port").parse().expect("port 数字");
    let cert = args.next().expect("cert.pem");
    let key = args.next().expect("key.pem");

    let tls = TlsConfig::from_files(cert, key)
        .expect("读取证书失败")
        .alpn(Alpn::Http11AndH2)
        .into_acceptor()
        .expect("TLS acceptor 构建失败");

    let cfg = ServerConfig::default()
        .with_http3(true, port)
        .with_service("h3probe");
    let addr: std::net::SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    let server = Server::new(
        vec![ListenSpec { addr, tls: true }],
        cfg,
        Arc::new(Echo),
        Shutdown::new(),
    )
    .with_tls(tls);

    println!("h3probe listening on https://127.0.0.1:{port} (h3 over UDP/{port})");
    if let Err(e) = server.run().await {
        eprintln!("server 退出: {e}");
    }
}
