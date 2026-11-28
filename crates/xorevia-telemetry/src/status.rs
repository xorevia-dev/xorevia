//! nginx `stub_status` 对齐的只读状态页。
//!
//! 输出与 nginx **逐字节同形**（三行、两处缩进、行尾的空格都一样），
//! 因为现成的采集器（`nginx-prometheus-exporter`、telegraf 的 nginx 输入、
//! 各家云监控的 nginx 模板）都是按这套文本做正则的——换个格式等于让它们全失灵。
//!
//! 挂载方式（路由由业务显式声明，本组件不替用户注册任何路径）：
//!
//! ```ignore
//! app.get("/status", xorevia::telemetry::stub_status);
//! ```
//!
//! ## 与 nginx 的差异
//!
//! - 没有 `server zones` / `upstream zones`：那两段要求 `stub_status_zone` 配置与
//!   共享内存区，本实现把计数放在进程级原子量里，多 worker 下每个进程各报各的。
//! - `active` 含 TLS 握手中的连接（nginx 在 accept 后才计入，握手期也算 active）。
//! - 计数器是**进程级累计**，`reset_for_tests` 之外不会清零；进程重启即归零，
//!   与 nginx worker 重启的行为一致。
//!
//! 安全性：本页不含任何路径/上游/客户端信息，只有数字，因此可以被公开抓取；
//! 需要限制时用 `xorevia_acl` 按来源 IP 放行（nginx 也是这么做的，`stub_status`
//! 自身没有鉴权）。

use xorevia_core::http::{KnownHeader, Response, StatusCode};

/// 返回 `stub_status` 文本（`text/plain`，不缓存）。
///
/// 可以直接当 handler 注册：`app.get("/status", xorevia::telemetry::stub_status)`。
pub async fn stub_status() -> Response {
    Response::builder()
        .status(StatusCode::OK)
        .header(KnownHeader::ContentType, "text/plain")
        .header(
            KnownHeader::CacheControl,
            "no-cache, no-store, must-revalidate",
        )
        .body(xorevia_core::stats::stub_status_text())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn body_is_the_nginx_text_and_not_buffered_by_caches() {
        let resp = stub_status().await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers()
                .get(KnownHeader::ContentType)
                .map(|v| v.to_vec()),
            Some(b"text/plain".to_vec())
        );
        assert_eq!(
            resp.headers()
                .get(KnownHeader::CacheControl)
                .map(|v| v.to_vec()),
            Some(b"no-cache, no-store, must-revalidate".to_vec())
        );
        let body = String::from_utf8_lossy(resp.body().as_bytes().unwrap()).into_owned();
        let lines: Vec<&str> = body.lines().collect();
        assert_eq!(lines.len(), 4, "必须是 nginx 的四行结构: {body}");
        assert!(lines[0].starts_with("Active connections: "), "{body}");
        assert_eq!(lines[1], "server accepts handled requests");
        assert!(
            lines[2].starts_with(' ') && lines[2].ends_with(' '),
            "{body}"
        );
        assert!(
            lines[3].starts_with("Reading: ") && lines[3].contains(" Writing: "),
            "{body}"
        );
    }
}
