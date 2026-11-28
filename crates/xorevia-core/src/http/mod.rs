//! HTTP/1.1 协议内核：报文类型 + 自研解析器 + 自研序列化器。
//!
//! 本模块不依赖任何第三方 HTTP 库（无 hyper/http/httparse），
//! 类型设计面向零拷贝：解析出的 URI 与头部值都是对头部原始字节的 `Bytes` 切片。

pub mod body;
pub mod encoder;
pub mod headers;
pub mod method;
pub mod parser;
pub mod request;
pub mod response;
pub mod status;
pub mod uri;

pub use body::{Body, BodyChunk, BodySender, FileBody};
pub use encoder::{EncodeCtx, Framing, Prepared};
pub use headers::{HeaderMap, HeaderName, HeaderValueIter, KnownHeader};
pub use method::Method;
pub use request::{Params, Request};
pub use response::{CloseConnection, IntoResponse, Response, ResponseBuilder, SocketHandoff};
pub use status::StatusCode;
pub use uri::Uri;

/// HTTP 版本。本框架实现 1.1（并兼容接收 1.0 / 0.9 请求）。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Version {
    /// HTTP/0.9（仅 GET，无头部）
    Http09,
    /// HTTP/1.0
    Http10,
    /// HTTP/1.1
    Http11,
    /// 未知/其它（按 1.1 语义处理，但响应回写原始版本串）
    Other,
}

impl Version {
    /// 由请求行中的版本 token 判定。
    pub fn from_token(token: &[u8]) -> Version {
        match token {
            b"HTTP/0.9" => Version::Http09,
            b"HTTP/1.0" => Version::Http10,
            b"HTTP/1.1" => Version::Http11,
            _ => Version::Other,
        }
    }

    /// 是否为 1.1 语义（默认 keep-alive、支持 chunked）。
    #[inline]
    pub fn is_http11(&self) -> bool {
        matches!(self, Version::Http11)
    }

    /// 序列化到响应状态行。
    pub fn as_bytes(&self) -> &'static [u8] {
        match self {
            Version::Http09 => b"HTTP/0.9",
            Version::Http10 => b"HTTP/1.0",
            Version::Http11 => b"HTTP/1.1",
            // Other 仅出现在响应内部（请求版本已校验），回写 1.1
            Version::Other => b"HTTP/1.1",
        }
    }
}

impl std::fmt::Display for Version {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Version::Http09 => "HTTP/0.9",
            Version::Http10 => "HTTP/1.0",
            Version::Http11 => "HTTP/1.1",
            Version::Other => "HTTP/1.1",
        })
    }
}
