//! 裁剪侧端到端:本二进制**未编译** feature `mcp` 时,`/api/mcp` 必须不存在(404 JSON)。
#![cfg(not(feature = "mcp"))]

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

use xorevia::Shutdown;
use xorevia::prelude::*;

async fn start() -> (SocketAddr, Shutdown) {
    set_level(Level::Error);
    let app = xorevia_app_shared::build_with(
        xorevia_app_atlas::AppState::new(),
        xorevia_app_shared::StaticMode::Disabled,
        xorevia_app_atlas::SERVICE_NAME,
        &xorevia_app_shared::AssemblyConfig::default(),
    )
    .listen("127.0.0.1:0".parse::<SocketAddr>().expect("监听地址"));
    let shutdown = app.shutdown();
    let probe = app.clone();
    let join = tokio::spawn(app.run());
    for _ in 0..400 {
        if let Some(a) = probe.bound_addresses().first()
            && tokio::net::TcpStream::connect(a).await.is_ok()
        {
            return (*a, shutdown);
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    drop(join);
    panic!("裁剪版服务未就绪");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mcp_path_is_plain_404_without_the_feature() {
    let (addr, shutdown) = start().await;
    let mut s = TcpStream::connect(addr).expect("连接");
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let body = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#;
    write!(
        s,
        "POST /api/mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
    let mut buf = Vec::new();
    let _ = s.read_to_end(&mut buf);
    let head = String::from_utf8_lossy(&buf);
    let status: u16 = head
        .lines()
        .next()
        .unwrap()
        .split(' ')
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    assert_eq!(status, 404, "未编译 mcp 时 /api/mcp 必须 404");
    assert!(head.contains("json"), "404 必须是 JSON 错误体而不是壳页");
    shutdown.trigger();
}
