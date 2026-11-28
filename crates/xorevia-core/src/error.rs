//! 框架统一错误类型：状态码映射 + JSON 错误响应 + 日志级别。
//!
//! 设计取向：错误即数据。Handler 直接返回 `Result<T, AppError>`，
//! 由框架统一转成响应，避免每个业务点重复拼装错误体；5xx 自动进 WARN 日志。

use bytes::Bytes;
use std::fmt;
use std::io;

use crate::http::headers::{HeaderMap, HeaderName, KnownHeader};
use crate::http::response::Response;
use crate::http::status::StatusCode;

pub type Result<T, E = AppError> = std::result::Result<T, E>;

/// 框架错误。
#[derive(Debug, Clone)]
pub enum AppError {
    /// 400 请求语义/参数非法
    BadRequest(String),
    /// 401 未认证
    Unauthorized(String),
    /// 403 无权限
    Forbidden(String),
    /// 404 资源不存在
    NotFound,
    /// 404 带自定义说明
    NotFoundMsg(String),
    /// 405 方法不允许（`allow` 会写入 `Allow` 头）
    MethodNotAllowed { allow: Vec<&'static str> },
    /// 408 请求超时
    RequestTimeout,
    /// 409 资源状态冲突（如唯一键重复）
    Conflict(String),
    /// 413 报体超限
    PayloadTooLarge { limit: u64 },
    /// 414 URI 过长
    UriTooLong,
    /// 415 媒体类型不支持
    UnsupportedMediaType(String),
    /// 416 Range 不满足
    RangeNotSatisfiable { total: u64 },
    /// 429 触发限流
    TooManyRequests { retry_after_secs: u64 },
    /// 431 头部过大
    HeaderFieldsTooLarge,
    /// 422 语义校验失败
    Unprocessable(String),
    /// 501 预留接口未实现
    NotImplemented(String),
    /// 503 服务不可用（过载/排空）
    ServiceUnavailable(String),
    /// 500 内部错误（对外仅返回摘要，详情进日志）
    Internal(String),
    /// 自定义状态码 + 附加头部
    Custom {
        status: StatusCode,
        message: String,
        headers: Vec<(HeaderName, Bytes)>,
    },
}

impl AppError {
    #[inline]
    pub fn bad_request(msg: impl Into<String>) -> AppError {
        AppError::BadRequest(msg.into())
    }

    #[inline]
    pub fn internal(msg: impl Into<String>) -> AppError {
        AppError::Internal(msg.into())
    }

    #[inline]
    pub fn not_found() -> AppError {
        AppError::NotFound
    }

    /// 501：框架预留接口的默认返回，`hint` 指引开发者落地实现。
    #[inline]
    pub fn not_implemented(hint: impl Into<String>) -> AppError {
        AppError::NotImplemented(hint.into())
    }

    #[inline]
    pub fn unauthorized(msg: impl Into<String>) -> AppError {
        AppError::Unauthorized(msg.into())
    }

    #[inline]
    pub fn forbidden(msg: impl Into<String>) -> AppError {
        AppError::Forbidden(msg.into())
    }

    #[inline]
    pub fn conflict(msg: impl Into<String>) -> AppError {
        AppError::Conflict(msg.into())
    }

    #[inline]
    pub fn timeout() -> AppError {
        AppError::RequestTimeout
    }

    #[inline]
    pub fn too_many_requests(retry_after_secs: u64) -> AppError {
        AppError::TooManyRequests { retry_after_secs }
    }

    #[inline]
    pub fn unavailable(msg: impl Into<String>) -> AppError {
        AppError::ServiceUnavailable(msg.into())
    }

    #[inline]
    pub fn custom(status: StatusCode, message: impl Into<String>) -> AppError {
        AppError::Custom {
            status,
            message: message.into(),
            headers: Vec::new(),
        }
    }

    /// 自定义错误并附加响应头（如 `WWW-Authenticate`）。
    pub fn with_header(mut self, name: impl Into<HeaderName>, value: impl Into<Bytes>) -> AppError {
        if let AppError::Custom { headers, .. } = &mut self {
            headers.push((name.into(), value.into()));
        } else {
            // 其它变体统一升级为 Custom，保留原状态码与消息
            let status = self.status();
            let message = self.message().to_string();
            self = AppError::Custom {
                status,
                message,
                headers: Vec::new(),
            };
            if let AppError::Custom { headers, .. } = &mut self {
                headers.push((name.into(), value.into()));
            }
        }
        self
    }

    /// 错误对应的状态码。
    pub fn status(&self) -> StatusCode {
        match self {
            AppError::BadRequest(_) => StatusCode::BAD_REQUEST,
            AppError::Unauthorized(_) => StatusCode::UNAUTHORIZED,
            AppError::Forbidden(_) => StatusCode::FORBIDDEN,
            AppError::Conflict(_) => StatusCode::CONFLICT,
            AppError::NotFound | AppError::NotFoundMsg(_) => StatusCode::NOT_FOUND,
            AppError::MethodNotAllowed { .. } => StatusCode::METHOD_NOT_ALLOWED,
            AppError::RequestTimeout => StatusCode::REQUEST_TIMEOUT,
            AppError::PayloadTooLarge { .. } => StatusCode::PAYLOAD_TOO_LARGE,
            AppError::UriTooLong => StatusCode::URI_TOO_LONG,
            AppError::UnsupportedMediaType(_) => StatusCode::UNSUPPORTED_MEDIA_TYPE,
            AppError::RangeNotSatisfiable { .. } => StatusCode::RANGE_NOT_SATISFIABLE,
            AppError::TooManyRequests { .. } => StatusCode::TOO_MANY_REQUESTS,
            AppError::HeaderFieldsTooLarge => StatusCode::HEADER_FIELDS_TOO_LARGE,
            AppError::Unprocessable(_) => StatusCode::UNPROCESSABLE_ENTITY,
            AppError::NotImplemented(_) => StatusCode::NOT_IMPLEMENTED,
            AppError::ServiceUnavailable(_) => StatusCode::SERVICE_UNAVAILABLE,
            AppError::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
            AppError::Custom { status, .. } => *status,
        }
    }

    /// 机器可读错误码（蛇形），供前端分支处理。
    pub fn code(&self) -> &'static str {
        match self {
            AppError::BadRequest(_) => "bad_request",
            AppError::Unauthorized(_) => "unauthorized",
            AppError::Forbidden(_) => "forbidden",
            AppError::Conflict(_) => "conflict",
            AppError::NotFound | AppError::NotFoundMsg(_) => "not_found",
            AppError::MethodNotAllowed { .. } => "method_not_allowed",
            AppError::RequestTimeout => "request_timeout",
            AppError::PayloadTooLarge { .. } => "payload_too_large",
            AppError::UriTooLong => "uri_too_long",
            AppError::UnsupportedMediaType(_) => "unsupported_media_type",
            AppError::RangeNotSatisfiable { .. } => "range_not_satisfiable",
            AppError::TooManyRequests { .. } => "too_many_requests",
            AppError::HeaderFieldsTooLarge => "header_fields_too_large",
            AppError::Unprocessable(_) => "unprocessable",
            AppError::NotImplemented(_) => "not_implemented",
            AppError::ServiceUnavailable(_) => "service_unavailable",
            AppError::Internal(_) => "internal_error",
            AppError::Custom { .. } => "custom_error",
        }
    }

    /// 面向调用方的消息。`Internal` 不泄漏内部细节。
    pub fn message(&self) -> &str {
        match self {
            AppError::BadRequest(s)
            | AppError::Unauthorized(s)
            | AppError::Forbidden(s)
            | AppError::Conflict(s)
            | AppError::NotFoundMsg(s)
            | AppError::UnsupportedMediaType(s)
            | AppError::Unprocessable(s)
            | AppError::NotImplemented(s)
            | AppError::ServiceUnavailable(s)
            | AppError::Custom { message: s, .. } => s,
            AppError::NotFound => "Resource not found",
            AppError::MethodNotAllowed { .. } => "Method not allowed for this path",
            AppError::RequestTimeout => "Request timed out",
            AppError::PayloadTooLarge { .. } => "Request body too large",
            AppError::UriTooLong => "Request URI too long",
            AppError::RangeNotSatisfiable { .. } => "Range not satisfiable",
            AppError::TooManyRequests { .. } => "Too many requests",
            AppError::HeaderFieldsTooLarge => "Request header too large",
            AppError::Internal(_) => "Internal server error",
        }
    }

    /// 按进程当前语言返回对外消息。
    ///
    /// 对于框架自带的固定短语（404/405/408/413/…）查多语言注册表；
    /// 业务传入的动态消息原样返回——调用方自己决定要不要先翻译。
    pub fn message_localized(&self) -> String {
        match self {
            AppError::NotFound
            | AppError::MethodNotAllowed { .. }
            | AppError::RequestTimeout
            | AppError::PayloadTooLarge { .. }
            | AppError::UriTooLong
            | AppError::RangeNotSatisfiable { .. }
            | AppError::TooManyRequests { .. }
            | AppError::HeaderFieldsTooLarge => {
                crate::i18n::translate(&format!("error.{}", self.code()))
            }
            AppError::Internal(_) => crate::i18n::translate("error.internal"),
            other => other.message().to_string(),
        }
    }

    /// 是否应记入 WARN/ERROR 级日志。
    pub fn is_server_error(&self) -> bool {
        self.status().is_server_error()
    }

    /// 转换为 JSON 错误响应。
    pub fn to_response(&self) -> Response {
        let mut resp = Response::json_bytes(build_error_json(self));
        resp.set_status(self.status());
        match self {
            AppError::MethodNotAllowed { allow } => {
                resp.headers_mut()
                    .insert(KnownHeader::Allow, allow.join(", "));
            }
            AppError::TooManyRequests { retry_after_secs } => {
                resp.headers_mut()
                    .insert(KnownHeader::RetryAfter, retry_after_secs.to_string());
                resp.headers_mut()
                    .insert(KnownHeader::CacheControl, "no-store");
            }
            AppError::PayloadTooLarge { .. } => {
                // 状态码已表达含义，不写 Content-Length 限制值避免与实际报体混淆
            }
            AppError::RangeNotSatisfiable { total } => {
                resp.headers_mut()
                    .insert(KnownHeader::ContentRange, format!("bytes */{total}"));
            }
            AppError::Custom { headers, .. } => {
                merge_headers(resp.headers_mut(), headers);
            }
            _ => {}
        }
        // 错误响应一律不缓存
        resp.headers_mut()
            .insert_if_absent(KnownHeader::CacheControl, "no-store");
        resp
    }
}

fn build_error_json(err: &AppError) -> Bytes {
    #[derive(serde::Serialize)]
    struct ErrorBody<'a> {
        error: &'a str,
        message: String,
        status: u16,
    }
    let body = ErrorBody {
        error: err.code(),
        message: err.message_localized(),
        status: err.status().as_u16(),
    };
    match serde_json::to_vec(&body) {
        Ok(v) => Bytes::from(v),
        Err(_) => Bytes::from_static(
            br#"{"error":"internal_error","message":"serialize failed","status":500}"#,
        ),
    }
}

impl fmt::Display for AppError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({})", self.message(), self.status())
    }
}

impl std::error::Error for AppError {}

impl From<io::Error> for AppError {
    fn from(e: io::Error) -> AppError {
        // 连接类错误不当作 500，交由服务端循环处理
        AppError::Internal(e.to_string())
    }
}

impl From<serde_json::Error> for AppError {
    fn from(e: serde_json::Error) -> AppError {
        if e.is_data() {
            AppError::Unprocessable(format!("JSON 字段与结构不匹配: {e}"))
        } else {
            AppError::BadRequest(format!("JSON 格式错误: {e}"))
        }
    }
}

impl From<std::string::FromUtf8Error> for AppError {
    fn from(e: std::string::FromUtf8Error) -> AppError {
        AppError::BadRequest(format!("UTF-8 校验失败: {e}"))
    }
}

impl From<std::num::ParseIntError> for AppError {
    fn from(e: std::num::ParseIntError) -> AppError {
        AppError::BadRequest(format!("数值解析失败: {e}"))
    }
}

/// 头部写入辅助：错误响应需要合并的额外头部集合。
fn merge_headers(target: &mut HeaderMap, extra: &[(HeaderName, Bytes)]) {
    for (n, v) in extra {
        target.append(n.clone(), v.clone());
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_and_code_mapping() {
        assert_eq!(AppError::not_found().status(), StatusCode::NOT_FOUND);
        assert_eq!(AppError::not_found().code(), "not_found");
        assert_eq!(
            AppError::not_implemented("创建用户").status(),
            StatusCode::NOT_IMPLEMENTED
        );
        assert!(AppError::internal("x").is_server_error());
        assert!(!AppError::bad_request("x").is_server_error());
    }

    #[test]
    fn internal_message_not_leaked() {
        let err = AppError::internal("数据库连接串密码泄漏风险");
        let resp = err.to_response();
        assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let body = match resp.body() {
            crate::http::body::Body::Fixed(b) => String::from_utf8_lossy(b).into_owned(),
            _ => String::new(),
        };
        assert!(!body.contains("密码"));
        assert!(body.contains("Internal server error"));
    }

    #[test]
    fn method_not_allowed_sets_allow() {
        let err = AppError::MethodNotAllowed {
            allow: vec!["GET", "POST"],
        };
        let resp = err.to_response();
        assert_eq!(
            resp.headers().get(KnownHeader::Allow),
            Some(b"GET, POST".as_slice())
        );
    }

    #[test]
    fn too_many_requests_sets_retry_after() {
        let resp = AppError::too_many_requests(7).to_response();
        assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(
            resp.headers().get(KnownHeader::RetryAfter),
            Some(b"7".as_slice())
        );
        assert_eq!(
            resp.headers().get(KnownHeader::CacheControl),
            Some(b"no-store".as_slice())
        );
    }

    #[test]
    fn custom_error_upgrades_on_with_header() {
        let err = AppError::unauthorized("需要令牌")
            .with_header("WWW-Authenticate", "Bearer realm=\"api\"");
        let resp = err.to_response();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            resp.headers().get("WWW-Authenticate"),
            Some(b"Bearer realm=\"api\"".as_slice())
        );
    }

    #[test]
    fn serde_json_error_maps_to_bad_request() {
        let e = serde_json::from_str::<u32>("not-json").unwrap_err();
        let err: AppError = e.into();
        assert_eq!(err.status(), StatusCode::BAD_REQUEST);
    }
}
