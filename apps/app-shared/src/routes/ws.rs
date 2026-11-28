//! WebSocket 端点：`GET /api/ws`。
//!
//! 示范：握手 -> 收消息 -> 回显/广播 -> 关闭握手。
//! 框架把 socket 的所有权交给 Handler，服务端不再写常规响应。

use xorevia::prelude::*;
use xorevia::ws::{Message, WebSocket};

use crate::state::AppState;

/// WebSocket 握手的 Origin 闸。
///
/// 浏览器发 WS 握手时会自动带 `Origin`，且 WS 不走 CORS 预检——全局 CORS
/// 中间件对它没有约束力。没有这道闸，任意网页都能 `new WebSocket("ws://127.0.0.1:PORT/api/ws")`
/// 借浏览器已缓存的凭据连上本机服务（CSWSH / DNS rebinding）。
/// 无 Origin 的非浏览器客户端放行；有 Origin 时只接受本地字面量，解析失败
/// 或跨站一律拒绝（与 panel / MCP 的默认口径一致）。
fn ws_origin_allowed(headers: &xorevia::http::HeaderMap) -> bool {
    let Some(origin) = headers.get_str("origin").map(|v| v.into_owned()) else {
        return true;
    };
    let Some((scheme, authority)) = origin.split_once("://") else {
        return false; // 含 `null`
    };
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return false;
    }
    let hostport = authority.split('/').next().unwrap_or("");
    let Some(parsed) = xorevia::util::addr::split_authority(hostport) else {
        return false;
    };
    let host = parsed.host;
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    host.parse::<std::net::IpAddr>()
        .is_ok_and(|ip| xorevia::util::addr::normalize_mapped(ip).is_loopback())
}

/// 回显 + 计数。收到 `close` 文本可主动关闭。
pub async fn echo(ws: WebSocket, State(_st): State<AppState>) -> Response {
    if !ws_origin_allowed(ws.headers()) {
        return AppError::Forbidden("WebSocket 拒绝跨站 Origin（CSWSH 防护）".into())
            .into_response();
    }
    let mut conn = match ws.accept().await {
        Ok(c) => c,
        Err(e) => {
            return AppError::BadRequest(format!("WebSocket 握手失败: {e:?}")).into_response();
        }
    };

    let mut seq = 0u64;
    loop {
        match conn.next_message().await {
            Ok(Some(Message::Text(t))) => {
                seq += 1;
                if t.eq_ignore_ascii_case("close") {
                    let _ = conn.close(1000, "bye").await;
                    break;
                }
                let reply = format!("[{seq}] echo: {t}");
                if conn.send_text(reply).await.is_err() {
                    break;
                }
            }
            Ok(Some(Message::Binary(b))) => {
                seq += 1;
                if conn.send_binary(b).await.is_err() {
                    break;
                }
            }
            Ok(Some(Message::Close { code, .. })) => {
                let _ = conn.close(code, "").await;
                break;
            }
            Ok(Some(_)) => continue, // ping/pong 已由框架自动回应
            Ok(None) => break,       // 连接关闭
            Err(e) => {
                xorevia::telemetry::log(xorevia::Level::Debug, "ws", &format!("连接异常结束: {e:?}"));
                break;
            }
        }
    }

    // 标记 socket 已被接管：连接循环不再写响应
    let mut resp = Response::ok();
    resp.extensions_mut().insert(xorevia::SocketHandoff);
    resp
}

#[cfg(test)]
mod tests {
    use super::*;

    fn with_origin(value: Option<&str>) -> xorevia::http::HeaderMap {
        let mut headers = xorevia::http::HeaderMap::new();
        if let Some(v) = value {
            headers.insert("origin", v);
        }
        headers
    }

    #[test]
    fn ws_rejects_cross_site_origin_before_accept() {
        assert!(ws_origin_allowed(&with_origin(None)), "非浏览器客户端无 Origin");
        for ok in [
            "http://localhost:3000",
            "https://localhost",
            "http://127.0.0.1:8080",
            "http://[::1]:8080",
        ] {
            assert!(ws_origin_allowed(&with_origin(Some(ok))), "{ok} 应放行");
        }
        for bad in [
            "http://evil.example",
            "http://localhost.evil.example",
            "null",
            "ftp://localhost",
            "http://",
            "http://127.0.0.1@evil.example",
        ] {
            assert!(!ws_origin_allowed(&with_origin(Some(bad))), "{bad} 必须拒绝");
        }
    }
}
