//! 裁剪侧端到端：本二进制**未编译** feature `panel` 时,`/api/panel/**` 必须不存在。
//!
//! 面板在 2026-11-11 抽成组件包 `xorevia-panel` 后,"编译期裁掉"才第一次成为真实的
//! 运行形态。诚实性纪律要求裁剪不是"路由挂了但返回 500",而是和其它未注册路径
//! 一样是 **404 JSON**——绝不能被 SPA 壳页吞成 200,也不能留下半条面板路由。
//!
//! 本文件在 default（含 `panel`）下是空测试集（`#![cfg(...)]` 整体禁用）；
//! 只有 `--no-default-features` 一类裁剪构建才跑。

#![cfg(not(feature = "panel"))]

use std::net::SocketAddr;
use std::time::Duration;

use xorevia::Shutdown;
use xorevia::prelude::*;

/// 内核分配端口起一个纯 API 应用（与 api_e2e 同口径：监听 `:0` 后回读真实地址）。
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

/// 裸 socket 客户端（不复用框架解析器,见 12 代码约定）。
fn request(addr: SocketAddr, path: &str) -> (u16, Vec<u8>) {
    let mut s = std::net::TcpStream::connect(addr).expect("连接");
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    use std::io::{Read, Write};
    write!(
        s,
        "GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let mut buf = Vec::new();
    let _ = s.read_to_end(&mut buf);
    let split = window_find(&buf, b"\r\n\r\n").expect("响应头完整");
    let status = std::str::from_utf8(&buf[..split])
        .unwrap()
        .lines()
        .next()
        .unwrap()
        .split(' ')
        .nth(1)
        .unwrap()
        .parse::<u16>()
        .unwrap();
    (status, buf[split + 4..].to_vec())
}

/// 手写子序列查找（避免引入 memchr 之外的东西；这里是测试,性能无所谓）。
fn window_find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    (0..hay.len().checked_sub(needle.len())? + 1).find(|&i| &hay[i..i + needle.len()] == needle)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn panel_paths_are_plain_404_json_without_the_feature() {
    let (addr, shutdown) = start().await;
    for path in [
        "/api/panel/system/overview",
        "/api/panel/system/hostname",
        "/api/panel/monitor/history",
        "/api/panel/sites",
        "/api/panel/files/list",
    ] {
        let (status, body) = request(addr, path);
        assert_eq!(status, 404, "{path} 在裁剪构建下必须 404");
        let body = String::from_utf8_lossy(&body);
        assert!(
            body.contains("\"error\"") || body.contains("error"),
            "{path} 的 404 必须是 JSON 错误体而不是 HTML 壳页: {body}"
        );
    }
    // 业务面不受裁剪影响:健康检查仍然可用。
    let (status, _) = request(addr, "/api/health");
    assert_eq!(status, 200, "裁掉 panel 不得影响 /api/health");
    shutdown.trigger();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn encoded_panel_prefix_still_404_without_the_feature() {
    // 与守卫侧的"解码路径"口径呼应:裁剪态没有路由可谈,%70anel 也只能 404
    let (addr, shutdown) = start().await;
    let (status, _) = request(addr, "/api/%70anel/system/overview");
    assert_eq!(status, 404);
    shutdown.trigger();
}
