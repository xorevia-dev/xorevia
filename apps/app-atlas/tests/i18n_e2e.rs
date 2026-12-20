//! `[i18n].locale` 端到端：配置真的改变线上错误响应。
//!
//! 单独一个测试二进制是刻意的：`set_locale` 是进程级状态，和同一进程里的
//! 其它 e2e（默认断言英文错误体）并行跑会互相踩。这里独占进程，测完即退出。

#![cfg(feature = "i18n-zh")]

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

use xorevia::Shutdown;
use xorevia::prelude::*;
use xorevia_app_atlas::AppState;

async fn start() -> (SocketAddr, Shutdown) {
    set_level(Level::Error);
    let gov = xorevia_app_shared::AssemblyConfig::default();
    let app = xorevia_app_shared::build_with(
        AppState::new(),
        xorevia_app_shared::StaticMode::Disabled,
        xorevia_app_atlas::SERVICE_NAME,
        &gov,
    )
    .listen("127.0.0.1:0".parse::<SocketAddr>().expect("监听地址"));
    let shutdown = app.shutdown();
    let probe = app.clone();
    tokio::spawn(app.run());
    for _ in 0..400 {
        if let Some(addr) = probe.bound_addresses().first()
            && tokio::net::TcpStream::connect(addr).await.is_ok()
        {
            return (*addr, shutdown);
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("独立版未就绪");
}

/// 极简阻塞客户端：按 `Content-Length` 读满一个响应（不依赖对端一定先关连接）。
fn get(addr: SocketAddr, path: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("read timeout");
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
    )
    .expect("write request");

    let mut raw = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let n = stream.read(&mut chunk).expect("read response");
        if n == 0 {
            break;
        }
        raw.extend_from_slice(&chunk[..n]);
        let Some(head_end) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
            continue;
        };
        let head = String::from_utf8_lossy(&raw[..head_end]);
        let content_len = head.lines().find_map(|line| {
            let (name, value) = line.split_once(':')?;
            if !name.eq_ignore_ascii_case("content-length") {
                return None;
            }
            value.trim().parse::<usize>().ok()
        });
        if let Some(len) = content_len
            && raw.len() >= head_end + 4 + len
        {
            break;
        }
    }

    let raw = String::from_utf8_lossy(&raw);
    let (head, body) = raw.split_once("\r\n\r\n").expect("响应必须有头体分隔");
    let status = head
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .expect("状态行");
    (status, body.to_string())
}

// 阻塞客户端 + 同进程服务器：必须多线程运行时，否则读响应会把服务器任务饿死。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn configured_chinese_locale_changes_error_bodies() {
    let cfg: xorevia_app_atlas::StandaloneConfig =
        toml::from_str("[i18n]\nlocale = 'zh'\n").expect("解析 [i18n]");
    // 与 `--check` 同一条校验链：语言包缺失必须在这里就失败。
    cfg.validate(std::path::Path::new("config.toml"))
        .expect("i18n-zh 已编入");
    cfg.i18n.install().expect("安装中文包");
    assert_eq!(xorevia::i18n::locale().as_str(), "zh");

    let (addr, shutdown) = start().await;
    let (status, body) = get(addr, "/api/definitely-not-a-route");
    shutdown.trigger();

    assert_eq!(status, 404);
    assert!(
        body.contains("\"message\":\"未匹配路由：GET /api/definitely-not-a-route\""),
        "错误体应使用配置的中文语言包模板: {body}"
    );
}
