//! h2c（明文 HTTP/2）：prior knowledge 探测 + HTTP/1.1 `Upgrade: h2c` 解析。
//!
//! 与 nginx 的对应关系：nginx 在 `listen ... http2`（1.25.1 起为 `http2 on`）
//! 打开的明文端点上同时接受两种入口 ——
//! 1. **prior knowledge**：客户端直接以连接前言开头（RFC 9113 §3.4）；
//! 2. **Upgrade**：普通 HTTP/1.1 请求带 `Upgrade: h2c` 与 `HTTP2-Settings`，
//!    服务端回 `101 Switching Protocols` 后流 1 就是那个请求（§3.2）。
//!
//! 这里只做"判定与解码"，不碰 IO：探测靠逐字节比对前言，判定一旦失败就立刻
//! 交回 HTTP/1.1 解析器，绝不为普通请求等待更多字节。

use xorevia_core::http::headers::{HeaderMap, KnownHeader};

use crate::frame::{PREFACE, Settings};
use crate::session::decode_http2_settings;

/// 连接前言探测结果。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PrefaceMatch {
    /// 已对齐完整前言：可以按 h2 接管。
    Complete,
    /// 前缀已不符：确定是 HTTP/1.1（或别的协议）。
    Mismatch,
    /// 当前字节仍是前言前缀，但还不够 24 字节。
    Incomplete,
}

/// 用已读到的字节判断对端是否以 HTTP/2 连接前言开头。
///
/// 逐字节前缀比对：`GET /` 在第二个字节就与 `PRI ` 不符，因此普通的
/// HTTP/1.1 请求不会被额外延迟。
pub fn preface_state(buf: &[u8]) -> PrefaceMatch {
    let n = buf.len().min(PREFACE.len());
    if buf[..n] != PREFACE[..n] {
        return PrefaceMatch::Mismatch;
    }
    if buf.len() >= PREFACE.len() {
        PrefaceMatch::Complete
    } else {
        PrefaceMatch::Incomplete
    }
}

/// `Upgrade: h2c` 请求的解析结果。
#[derive(Debug)]
pub enum Upgrade {
    /// 不是 h2c 升级请求，按普通 HTTP/1.1 处理。
    NotRequested,
    /// 合法的 h2c 升级：带上客户端声明的 SETTINGS。
    Requested(Settings),
    /// 声称要升级但报文不合规（缺 `Connection: Upgrade`/`HTTP2-Settings` 或后者非法）。
    /// 调用方应回 400，而不是"忽略升级继续按 1.1 服务"——那会让客户端拿到
    /// 一个它没准备的 200，而它已经在等 101。
    Invalid(&'static str),
}

/// 判断一个已解析的 HTTP/1.1 请求是否是 h2c 升级请求。
///
/// 严格按 RFC 9113 §3.2 校验三件套：`Upgrade: h2c`、
/// `Connection: Upgrade, HTTP2-Settings`、以及唯一的 `HTTP2-Settings` 值。
pub fn upgrade_request(headers: &HeaderMap) -> Upgrade {
    let Some(upgrade) = headers.get(KnownHeader::Upgrade) else {
        return Upgrade::NotRequested;
    };
    if !csv_has_token(upgrade, b"h2c") {
        return Upgrade::NotRequested;
    }
    if !headers.connection_has("upgrade") {
        return Upgrade::Invalid("Connection 未点名 Upgrade");
    }
    if !headers.connection_has("http2-settings") {
        return Upgrade::Invalid("Connection 未点名 HTTP2-Settings");
    }
    let Some(value) = headers.get("http2-settings") else {
        return Upgrade::Invalid("缺少 HTTP2-Settings");
    };
    match decode_http2_settings(value) {
        Ok(settings) => Upgrade::Requested(settings),
        Err(_) => Upgrade::Invalid("HTTP2-Settings 非法"),
    }
}

/// `101 Switching Protocols` 的完整响应头（逐字节固定，避免再走一遍编码器）。
///
/// 按 RFC 9110 §15.2，101 不携带报体；`Connection: Upgrade` 与回显的
/// `Upgrade: h2c` 是客户端继续发连接前言的依据。
pub const UPGRADE_RESPONSE: &[u8] =
    b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: h2c\r\n\r\n";

/// 逗号分隔 token 列表匹配（大小写不敏感、逐 token 精确比较）。
fn csv_has_token(value: &[u8], token: &[u8]) -> bool {
    value
        .split(|&b| b == b',')
        .any(|part| part.trim_ascii().eq_ignore_ascii_case(token))
}

#[cfg(test)]
mod tests {
    use super::*;
    use xorevia_core::http::headers::HeaderMap;

    #[test]
    fn preface_is_detected_incrementally() {
        assert_eq!(preface_state(b""), PrefaceMatch::Incomplete);
        assert_eq!(preface_state(b"PRI"), PrefaceMatch::Incomplete);
        assert_eq!(preface_state(b"PRI "), PrefaceMatch::Incomplete);
        assert_eq!(preface_state(PREFACE), PrefaceMatch::Complete);
        assert_eq!(
            preface_state(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\nEXTRA"),
            PrefaceMatch::Complete
        );
        // 普通请求在很短的字节内就被判定为非 h2，不会等满 24 字节
        assert_eq!(preface_state(b"GET / HTTP/1.1\r\n"), PrefaceMatch::Mismatch);
        assert_eq!(preface_state(b"POST /"), PrefaceMatch::Mismatch);
    }

    fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::with_capacity(pairs.len());
        for (k, v) in pairs {
            h.append(*k, *v);
        }
        h
    }

    #[test]
    fn regular_request_is_not_an_upgrade() {
        assert!(matches!(
            upgrade_request(&headers(&[("host", "a")])),
            Upgrade::NotRequested
        ));
        // Upgrade 头存在但不是 h2c（例如 websocket）→ 不归本模块管
        assert!(matches!(
            upgrade_request(&headers(&[
                ("connection", "Upgrade"),
                ("upgrade", "websocket"),
            ])),
            Upgrade::NotRequested
        ));
    }

    #[test]
    fn complete_upgrade_requires_all_three_headers() {
        // `AAMAAABkAAQAAP__` 是空 SETTINGS + 一个合法项的常见样例；
        // 这里只用空 SETTINGS（base64url 空串解出空负载）验证结构性校验。
        let h = headers(&[
            ("connection", "Upgrade, HTTP2-Settings"),
            ("upgrade", "h2c"),
            ("http2-settings", ""),
        ]);
        assert!(matches!(upgrade_request(&h), Upgrade::Requested(_)));

        let missing_settings = headers(&[
            ("connection", "Upgrade, HTTP2-Settings"),
            ("upgrade", "h2c"),
        ]);
        assert!(matches!(
            upgrade_request(&missing_settings),
            Upgrade::Invalid(_)
        ));

        let missing_connection = headers(&[("upgrade", "h2c"), ("http2-settings", "")]);
        assert!(matches!(
            upgrade_request(&missing_connection),
            Upgrade::Invalid(_)
        ));

        let bad_settings = headers(&[
            ("connection", "Upgrade, HTTP2-Settings"),
            ("upgrade", "h2c"),
            ("http2-settings", "!!!not-base64!!!"),
        ]);
        assert!(matches!(
            upgrade_request(&bad_settings),
            Upgrade::Invalid(_)
        ));
    }
}
