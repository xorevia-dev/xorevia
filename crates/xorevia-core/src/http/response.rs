//! 响应类型、构造器与 `IntoResponse` trait。

use bytes::Bytes;

use super::Version;
use super::body::Body;
use super::headers::{HeaderMap, HeaderName, HeaderValueInput, KnownHeader};
use super::status::StatusCode;
use crate::error::AppError;
use crate::util::extensions::Extensions;

/// 标记：Handler 已接管底层 socket（WebSocket 升级后服务端不得再写响应）。
#[derive(Debug)]
pub struct SocketHandoff;

/// 标记：该响应写完必须关闭连接（如报体超限拦截后仍有未读字节、响应流中途出错）。
#[derive(Debug)]
pub struct CloseConnection;

/// 头部列表（`IntoResponse` 元组用）。
#[derive(Clone, Default, Debug)]
pub struct Headers(pub Vec<(HeaderName, Bytes)>);

impl Headers {
    pub fn new() -> Headers {
        Headers::default()
    }

    pub fn push(
        &mut self,
        name: impl Into<HeaderName>,
        value: impl HeaderValueInput,
    ) -> &mut Headers {
        self.0.push((name.into(), value.into_bytes()));
        self
    }

    pub fn into_map(self) -> HeaderMap {
        let mut map = HeaderMap::with_capacity(self.0.len());
        for (n, v) in self.0 {
            map.append(n, v);
        }
        map
    }
}

impl From<HeaderMap> for Headers {
    fn from(map: HeaderMap) -> Headers {
        Headers(
            map.iter()
                .map(|(n, v)| (n.clone(), Bytes::copy_from_slice(v)))
                .collect(),
        )
    }
}

/// 空响应体标记（`204`）。
pub struct Empty;

/// `text/html` 响应包装。
pub struct Html<T>(pub T);

/// `text/plain` 响应包装。
pub struct Text<T>(pub T);

/// 原始字节响应包装（不推断 Content-Type）。
pub struct RawBytes<T>(pub T);

/// HTTP 响应。
///
/// 不实现 `Clone`：流式报体的接收端不可复制。需要复用响应时请重新构造（静态引擎即为每次新建）。
pub struct Response {
    pub(crate) status: StatusCode,
    pub(crate) headers: HeaderMap,
    pub(crate) body: Body,
    /// 状态行版本，`None` 表示按请求版本回写
    pub(crate) version: Option<Version>,
    pub(crate) extensions: Extensions,
    /// 响应 trailers（HTTP/2/3 的末尾 HEADERS；gRPC 的 `grpc-status` 走这里）。
    ///
    /// HTTP/1.1 没有可移植的响应 trailer 表达（需要 chunked 且客户端支持度不一），
    /// 因此在 1.1 路径上该容器会被忽略。追加式字段：全部既有构造点默认空。
    pub(crate) trailers: Vec<(HeaderName, Bytes)>,
}

impl std::fmt::Debug for Response {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Response")
            .field("status", &self.status)
            .field("headers", &self.headers)
            .field("body_len", &self.body.content_length())
            .field("trailers", &self.trailers.len())
            .finish()
    }
}

impl Response {
    pub fn builder() -> ResponseBuilder {
        ResponseBuilder::new()
    }

    pub fn ok() -> Response {
        Response {
            status: StatusCode::OK,
            headers: HeaderMap::new(),
            body: Body::Empty,
            version: None,
            extensions: Extensions::new(),
            trailers: Vec::new(),
        }
    }

    pub fn with_status(status: StatusCode) -> ResponseBuilder {
        ResponseBuilder::new().status(status)
    }

    /// 纯文本（`text/plain; charset=utf-8`）。
    pub fn text(body: impl Into<Bytes>) -> Response {
        let b = body.into();
        Response::builder()
            // 常量 MIME 走 `from_static`：`&str` 入口会为每个响应复制一次这个小值
            .header(
                KnownHeader::ContentType,
                Bytes::from_static(b"text/plain; charset=utf-8"),
            )
            .body(Body::Fixed(b))
    }

    /// HTML。
    pub fn html(body: impl Into<Bytes>) -> Response {
        let b = body.into();
        Response::builder()
            .header(
                KnownHeader::ContentType,
                Bytes::from_static(b"text/html; charset=utf-8"),
            )
            .body(Body::Fixed(b))
    }

    /// JSON（已完成序列化的字节）。
    pub fn json_bytes(body: impl Into<Bytes>) -> Response {
        let b = body.into();
        Response::builder()
            .header(
                KnownHeader::ContentType,
                Bytes::from_static(b"application/json; charset=utf-8"),
            )
            .body(Body::Fixed(b))
    }

    /// 原始字节，`application/octet-stream`。
    pub fn bytes(body: impl Into<Bytes>) -> Response {
        let b = body.into();
        Response::builder()
            .header(
                KnownHeader::ContentType,
                Bytes::from_static(b"application/octet-stream"),
            )
            .body(Body::Fixed(b))
    }

    /// 空 body（`204 No Content`）。
    pub fn empty() -> Response {
        Response {
            status: StatusCode::NO_CONTENT,
            headers: HeaderMap::new(),
            body: Body::Empty,
            version: None,
            extensions: Extensions::new(),
            trailers: Vec::new(),
        }
    }

    pub fn not_found() -> Response {
        AppError::NotFound.into_response()
    }

    pub fn bad_request(msg: impl Into<String>) -> Response {
        AppError::BadRequest(msg.into()).into_response()
    }

    pub fn internal(msg: impl Into<String>) -> Response {
        AppError::Internal(msg.into()).into_response()
    }

    /// 301 永久重定向。
    pub fn moved_permanently(location: impl Into<Bytes>) -> Response {
        redirect(StatusCode::MOVED_PERMANENTLY, location.into())
    }

    /// 302 临时重定向。
    pub fn found(location: impl Into<Bytes>) -> Response {
        redirect(StatusCode::FOUND, location.into())
    }

    /// 303 See Other（POST 后跳转，浏览器改用 GET）。
    pub fn see_other(location: impl Into<Bytes>) -> Response {
        redirect(StatusCode::SEE_OTHER, location.into())
    }

    /// 307 临时重定向（保留方法与报体）。
    pub fn temporary_redirect(location: impl Into<Bytes>) -> Response {
        redirect(StatusCode::TEMPORARY_REDIRECT, location.into())
    }

    /// 304 Not Modified（条件请求命中）。
    pub fn not_modified() -> Response {
        Response {
            status: StatusCode::NOT_MODIFIED,
            headers: HeaderMap::new(),
            body: Body::Empty,
            version: None,
            extensions: Extensions::new(),
            trailers: Vec::new(),
        }
    }

    /// 101 Switching Protocols：带 `SocketHandoff` 标记，服务端不再序列化响应。
    pub fn switching_protocols() -> Response {
        let mut ext = Extensions::new();
        ext.insert(SocketHandoff);
        Response {
            status: StatusCode::SWITCHING_PROTOCOLS,
            headers: HeaderMap::new(),
            body: Body::Empty,
            version: Some(Version::Http11),
            extensions: ext,
            trailers: Vec::new(),
        }
    }

    /// 声明该响应写出后必须关闭连接。
    pub fn with_close_marker(mut self) -> Response {
        self.extensions.insert(CloseConnection);
        self
    }

    /// 是否要求关闭连接。
    #[inline]
    pub fn must_close_connection(&self) -> bool {
        self.extensions.contains::<CloseConnection>() || self.headers.connection_has("close")
    }

    #[inline]
    pub fn status(&self) -> StatusCode {
        self.status
    }

    #[inline]
    pub fn set_status(&mut self, status: StatusCode) {
        self.status = status;
    }

    #[inline]
    pub fn headers(&self) -> &HeaderMap {
        &self.headers
    }

    #[inline]
    pub fn headers_mut(&mut self) -> &mut HeaderMap {
        &mut self.headers
    }

    #[inline]
    pub fn body(&self) -> &Body {
        &self.body
    }

    #[inline]
    pub fn body_mut(&mut self) -> &mut Body {
        &mut self.body
    }

    #[inline]
    pub fn extensions(&self) -> &Extensions {
        &self.extensions
    }

    #[inline]
    pub fn extensions_mut(&mut self) -> &mut Extensions {
        &mut self.extensions
    }

    /// 响应 trailers（HTTP/2/3 的末尾 HEADERS）。
    #[inline]
    pub fn trailers(&self) -> &[(HeaderName, Bytes)] {
        &self.trailers
    }

    #[inline]
    pub fn trailers_mut(&mut self) -> &mut Vec<(HeaderName, Bytes)> {
        &mut self.trailers
    }

    /// 追加一个响应 trailer（HTTP/2/3 写出时按末尾 HEADERS 发送；HTTP/1.1 忽略）。
    pub fn append_trailer(&mut self, name: impl Into<HeaderName>, value: impl HeaderValueInput) {
        self.trailers.push((name.into(), value.into_bytes()));
    }

    /// 取走全部 trailers（编码器在写完报体后使用）。
    pub fn take_trailers(&mut self) -> Vec<(HeaderName, Bytes)> {
        std::mem::take(&mut self.trailers)
    }

    /// 设置 `Content-Type`。
    pub fn set_content_type(&mut self, value: impl HeaderValueInput) {
        self.headers.insert(KnownHeader::ContentType, value);
    }

    /// 取走报体。
    pub fn into_body(self) -> Body {
        self.body
    }

    pub fn into_parts(self) -> (StatusCode, HeaderMap, Body) {
        (self.status, self.headers, self.body)
    }

    /// 版本覆盖（升级响应需要 1.1）。
    pub fn version_override(&self) -> Option<Version> {
        self.version
    }
}

fn redirect(status: StatusCode, location: Bytes) -> Response {
    let mut headers = HeaderMap::with_capacity(1);
    headers.append(KnownHeader::Location, location);
    Response {
        status,
        headers,
        body: Body::Empty,
        version: None,
        extensions: Extensions::new(),
        trailers: Vec::new(),
    }
}

/// 响应构造器。
pub struct ResponseBuilder {
    status: StatusCode,
    headers: HeaderMap,
    version: Option<Version>,
    trailers: Vec<(HeaderName, Bytes)>,
}

impl ResponseBuilder {
    fn new() -> ResponseBuilder {
        ResponseBuilder {
            status: StatusCode::OK,
            headers: HeaderMap::new(),
            version: None,
            trailers: Vec::new(),
        }
    }

    pub fn status(mut self, status: StatusCode) -> ResponseBuilder {
        self.status = status;
        self
    }

    pub fn header(
        mut self,
        name: impl Into<HeaderName>,
        value: impl HeaderValueInput,
    ) -> ResponseBuilder {
        self.headers.append(name, value);
        self
    }

    pub fn version(mut self, version: Version) -> ResponseBuilder {
        self.version = Some(version);
        self
    }

    /// 追加一个响应 trailer（HTTP/2/3 的末尾 HEADERS）。
    pub fn trailer(
        mut self,
        name: impl Into<HeaderName>,
        value: impl HeaderValueInput,
    ) -> ResponseBuilder {
        self.trailers.push((name.into(), value.into_bytes()));
        self
    }

    pub fn body(self, body: impl Into<Body>) -> Response {
        Response {
            status: self.status,
            headers: self.headers,
            body: body.into(),
            version: self.version,
            extensions: Extensions::new(),
            trailers: self.trailers,
        }
    }

    /// 生成不带报体的响应。
    pub fn finish(self) -> Response {
        self.body(Body::Empty)
    }
}

/// 可被 Handler 返回并转换为 `Response` 的类型。
pub trait IntoResponse {
    fn into_response(self) -> Response;
}

impl IntoResponse for Response {
    fn into_response(self) -> Response {
        self
    }
}

impl IntoResponse for () {
    fn into_response(self) -> Response {
        Response::ok()
    }
}

impl IntoResponse for StatusCode {
    fn into_response(self) -> Response {
        Response::builder().status(self).finish()
    }
}

impl IntoResponse for Empty {
    fn into_response(self) -> Response {
        Response::builder().status(StatusCode::NO_CONTENT).finish()
    }
}

impl IntoResponse for &'static str {
    fn into_response(self) -> Response {
        Response::text(Bytes::from_static(self.as_bytes()))
    }
}

impl IntoResponse for String {
    fn into_response(self) -> Response {
        Response::text(Bytes::from(self))
    }
}

impl IntoResponse for Bytes {
    fn into_response(self) -> Response {
        Response::text(self)
    }
}

impl IntoResponse for Vec<u8> {
    fn into_response(self) -> Response {
        Response::bytes(Bytes::from(self))
    }
}

impl IntoResponse for Body {
    fn into_response(self) -> Response {
        Response::builder().body(self)
    }
}

impl<T: IntoResponse> IntoResponse for Option<T> {
    /// `None` 视为 404，便于 `map` 链式写法。
    fn into_response(self) -> Response {
        match self {
            Some(v) => v.into_response(),
            None => Response::not_found(),
        }
    }
}

impl<T: IntoResponse, E: Into<AppError>> IntoResponse for Result<T, E> {
    fn into_response(self) -> Response {
        match self {
            Ok(v) => v.into_response(),
            Err(e) => e.into().into_response(),
        }
    }
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        self.to_response()
    }
}

impl<R: IntoResponse> IntoResponse for (StatusCode, R) {
    fn into_response(self) -> Response {
        let mut resp = self.1.into_response();
        resp.status = self.0;
        resp
    }
}

impl<R: IntoResponse> IntoResponse for (Headers, R) {
    fn into_response(self) -> Response {
        let mut resp = self.1.into_response();
        for (n, v) in self.0.0 {
            resp.headers.append(n, v);
        }
        resp
    }
}

impl<R: IntoResponse> IntoResponse for (HeaderMap, R) {
    fn into_response(self) -> Response {
        let mut resp = self.1.into_response();
        for (n, v) in self.0.iter() {
            resp.headers.append(n.clone(), Bytes::copy_from_slice(v));
        }
        resp
    }
}

impl<T: Into<Bytes>> IntoResponse for Html<T> {
    fn into_response(self) -> Response {
        Response::html(self.0.into())
    }
}

impl<T: std::fmt::Display> IntoResponse for Text<T> {
    fn into_response(self) -> Response {
        Response::text(self.0.to_string())
    }
}

impl<T: Into<Bytes>> IntoResponse for RawBytes<T> {
    fn into_response(self) -> Response {
        Response::bytes(self.0.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builder_sets_headers_and_status() {
        let resp = Response::builder()
            .status(StatusCode::CREATED)
            .header(KnownHeader::ContentType, "application/json")
            .header("x-trace", "abc")
            .body(Body::fixed("{}"));
        assert_eq!(resp.status(), StatusCode::CREATED);
        assert_eq!(
            resp.headers().get(KnownHeader::ContentType),
            Some(b"application/json".as_slice())
        );
        assert_eq!(resp.headers().get("X-Trace"), Some(b"abc".as_slice()));
        assert_eq!(resp.body().content_length(), Some(2));
    }

    #[test]
    fn redirects_carry_location() {
        let r = Response::moved_permanently("/new");
        assert_eq!(r.status(), StatusCode::MOVED_PERMANENTLY);
        assert_eq!(
            r.headers().get(KnownHeader::Location),
            Some(b"/new".as_slice())
        );
        assert!(r.body().is_empty());
    }

    #[test]
    fn tuple_into_response_merges() {
        let mut h = Headers::new();
        h.push(KnownHeader::Etag, "\"v1\"");
        let resp = (StatusCode::ACCEPTED, (h, "hello")).into_response();
        assert_eq!(resp.status(), StatusCode::ACCEPTED);
        assert_eq!(
            resp.headers().get(KnownHeader::Etag),
            Some(b"\"v1\"".as_slice())
        );
        assert_eq!(resp.body().content_length(), Some(5));
    }

    #[test]
    fn switching_protocols_marks_handoff() {
        let r = Response::switching_protocols();
        assert_eq!(r.status(), StatusCode::SWITCHING_PROTOCOLS);
        assert!(r.extensions.contains::<SocketHandoff>());
        assert_eq!(r.version_override(), Some(Version::Http11));
    }

    #[test]
    fn option_none_is_not_found() {
        let r: Response = Option::<&'static str>::None.into_response();
        assert_eq!(r.status(), StatusCode::NOT_FOUND);
    }
}
