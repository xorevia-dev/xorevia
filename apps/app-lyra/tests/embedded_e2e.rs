//! 内嵌版「前端产物编进二进制」的端到端测试。
//!
//! 客户端是测试自写的裸 `TcpStream` HTTP/1.1 实现，不复用框架解析器（避免自证）。
//! 只在 `embed-frontend` feature 打开时运行：此时 `build.rs` 已把 `frontend/web/`
//! 烘进二进制，`embedded_app_with_addr` 从内存资源表服务前端。

#![cfg(all(feature = "embed-frontend", feature = "static-engine"))]

use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

use xorevia::Shutdown;
use xorevia::prelude::*;
use xorevia_app_lyra::embedded_app_with_addr;

struct Srv {
    addr: SocketAddr,
    shutdown: Shutdown,
    join: Option<tokio::task::JoinHandle<std::io::Result<()>>>,
}

impl Srv {
    async fn start() -> Srv {
        set_level(Level::Error);
        // 端口由内核分配（监听 :0 后回读），不"先占一个再放掉"。
        let addr: SocketAddr = "127.0.0.1:0".parse().expect("监听地址");
        let app = embedded_app_with_addr(&addr.to_string()).expect("内嵌版装配");
        let shutdown = app.shutdown();
        let probe = app.clone();
        let join = tokio::spawn(app.run());
        for _ in 0..400 {
            if let Some(actual) = probe.bound_addresses().first()
                && tokio::net::TcpStream::connect(actual).await.is_ok()
            {
                return Srv {
                    addr: *actual,
                    shutdown,
                    join: Some(join),
                };
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("内嵌版服务未就绪");
    }
}

impl Drop for Srv {
    fn drop(&mut self) {
        self.shutdown.trigger();
        if let Some(join) = self.join.take() {
            let _ = join.is_finished();
        }
    }
}

#[derive(Debug)]
struct Resp {
    status: u16,
    headers: Vec<(String, String)>,
    body: String,
}

impl Resp {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// 极简阻塞客户端：读完一个响应，按 `Content-Length` 收报体。
fn request(addr: SocketAddr, path: &str) -> Resp {
    let mut stream = TcpStream::connect(addr).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("read timeout");
    let raw = format!(
        "GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(raw.as_bytes()).expect("写请求");
    stream.flush().expect("flush");

    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        let n = stream.read(&mut byte).expect("读响应");
        if n == 0 {
            break;
        }
        head.push(byte[0]);
        if head.len() >= 4 && head[head.len() - 4..] == *b"\r\n\r\n" {
            break;
        }
        if head.len() > (1 << 20) {
            panic!("响应头部超大");
        }
    }
    let text = String::from_utf8_lossy(&head).into_owned();
    let mut lines = text.split("\r\n");
    let status = lines
        .next()
        .unwrap_or("")
        .split(' ')
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| panic!("状态行非法"));
    let headers: Vec<(String, String)> = lines
        .filter_map(|line| line.split_once(':').map(|(k, v)| (k.trim().into(), v.trim().into())))
        .collect();

    let mut body = Vec::new();
    if let Some(n) = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, v)| v.parse::<usize>().ok())
    {
        body.resize(n, 0);
        let mut read = 0;
        while read < n {
            match stream.read(&mut body[read..]) {
                Ok(0) => break,
                Ok(k) => read += k,
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(e) => panic!("读报体失败: {e}"),
            }
        }
        body.truncate(read);
    }
    Resp {
        status,
        headers,
        body: String::from_utf8_lossy(&body).into_owned(),
    }
}

/// 前端字节来自编译进二进制的表，API 仍由共享装配层提供，两者互不干扰。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn embedded_frontend_and_api_are_served_together() {
    let srv = Srv::start().await;

    let index = request(srv.addr, "/");
    assert_eq!(index.status, 200, "前端首页必须来自嵌入表");
    assert!(
        index
            .header("content-type")
            .is_some_and(|v| v.contains("text/html")),
        "首页 Content-Type 必须是 HTML"
    );
    assert!(!index.body.is_empty(), "首页不能是空壳");

    let health = request(srv.addr, "/api/health");
    assert_eq!(health.status, 200, "业务 API 不受静态后端影响");
    assert!(health.body.contains('{'));

    // 未命中的 API 路径是 404 JSON，带扩展名的缺失资源也是 404（不回 SPA 壳）。
    assert_eq!(request(srv.addr, "/api/nope").status, 404);
    assert_eq!(request(srv.addr, "/missing.js").status, 404);
}
