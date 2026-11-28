//! # xorevia-empty-gif — 1×1 透明 GIF（Nginx `empty_gif` 的等价物）
//!
//! 用于埋点/探针：返回一个固定 43 字节的透明 GIF，客户端不缓存、不占带宽。
//!
//! ```text
//! use xorevia::prelude::*;
//! let app = App::new().get("/pixel.gif", xorevia::empty_gif::handler);
//! ```
//!
//! 字节序列是 GIF89a 的最小合法 1×1 透明图；不要改成"看起来像 GIF"的伪造串——
//! 浏览器会按图片解码失败处理。响应不附带 `ETag`/`Last-Modified`，避免埋点被
//! 缓存成 304（那会让统计漏掉请求）。

use xorevia_core::http::headers::KnownHeader;
use xorevia_core::http::{Body, Response, StatusCode};

/// 43 字节的 1×1 透明 GIF（GIF89a）。
pub const EMPTY_GIF: &[u8] = b"GIF89a\x01\x00\x01\x00\x80\x00\x00\x00\x00\x00\xff\xff\xff!\xf9\x04\x01\x00\x00\x00\x00,\x00\x00\x00\x00\x01\x00\x01\x00\x00\x02\x02D\x01\x00;";

/// 直接构造响应（处理器里返回即可）。
pub fn response() -> Response {
    let mut resp = Response::builder().status(StatusCode::OK).finish();
    resp.headers_mut()
        .insert(KnownHeader::ContentType, "image/gif");
    // 埋点请求必须每次都到服务端：没有校验器，缓存也不该保存
    resp.headers_mut().insert(
        KnownHeader::CacheControl,
        "no-cache, no-store, must-revalidate",
    );
    *resp.body_mut() = Body::fixed(EMPTY_GIF);
    resp
}

/// 可直接注册的 handler：`app.get("/pixel.gif", handler)`。
pub async fn handler() -> Response {
    response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn payload_is_a_complete_gif89a() {
        assert_eq!(EMPTY_GIF.len(), 43);
        assert!(EMPTY_GIF.starts_with(b"GIF89a"));
        assert!(EMPTY_GIF.ends_with(b";"));
    }

    #[test]
    fn response_has_type_and_no_validators() {
        let resp = response();
        assert_eq!(
            resp.headers().get(KnownHeader::ContentType),
            Some(b"image/gif".as_slice())
        );
        assert!(resp.headers().get(KnownHeader::Etag).is_none());
        assert!(resp.headers().get(KnownHeader::LastModified).is_none());
        assert_eq!(resp.body().content_length(), Some(43));
    }

    #[tokio::test]
    async fn handler_returns_the_same_bytes() {
        let resp = handler().await;
        assert_eq!(resp.body().as_bytes(), Some(EMPTY_GIF));
    }
}
