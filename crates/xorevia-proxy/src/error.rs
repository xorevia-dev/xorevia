//! 代理侧错误：每种都要落到明确的网关状态码，绝不用 200 掩盖失败。

use std::fmt;

use xorevia_core::error::AppError;
use xorevia_core::http::StatusCode;
use xorevia_telemetry as telemetry;

/// 上游交互过程中的失败。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProxyError {
    /// 上游地址写法非法（缺 scheme、空主机、端口越界、带凭据）。属于配置错误。
    BadOrigin(String),
    /// 连不上上游：DNS 失败、拒绝连接、对端立刻关闭。→ 502
    Connect(String),
    /// 上游返回的报文不合法（状态行/头部行/分帧冲突/截断）。→ 502
    BadResponse(String),
    /// 上游报体超出允许体积。→ 502（不能伪装成 500，也不会退回半个响应）
    TooLarge(String),
    /// 与上游交互超时。→ 504
    Timeout(String),
    /// 上游返回了 `proxy_next_upstream` 点名要重试的状态码（内部重试信号；
    /// 对外仍以那次上游响应为准，绝不改写成 5xx）。
    UpstreamStatus(u16),
    /// 所有上游都被摘除（仅在 fail-closed 策略下走到这条）。→ 503
    NoUpstream(String),
    /// 本里程碑刻意未实现的能力（流式报体、`https` 上游、WS 隧道）。→ 501
    Unsupported(String),
    /// 客户端请求的目标不在策略允许范围内（CONNECT 白名单 / 内网目标）。→ 403
    ///
    /// 与 `BadOrigin`（配置写错，我方责任 → 500）分开：这是**对端越界**，
    /// 必须明确拒绝且不能把目标地址回显进响应体。
    Forbidden(String),
}

impl ProxyError {
    /// 对外状态码。
    pub fn status(&self) -> StatusCode {
        match self {
            ProxyError::BadOrigin(_) => StatusCode::INTERNAL_SERVER_ERROR,
            ProxyError::Connect(_) | ProxyError::BadResponse(_) | ProxyError::TooLarge(_) => {
                StatusCode::BAD_GATEWAY
            }
            ProxyError::Timeout(_) => StatusCode::GATEWAY_TIMEOUT,
            ProxyError::UpstreamStatus(code) => StatusCode::from_u16(*code),
            ProxyError::NoUpstream(_) => StatusCode::SERVICE_UNAVAILABLE,
            ProxyError::Unsupported(_) => StatusCode::NOT_IMPLEMENTED,
            ProxyError::Forbidden(_) => StatusCode::FORBIDDEN,
        }
    }

    /// 机器可读错误码（进日志与错误体）。
    pub fn code(&self) -> &'static str {
        match self {
            ProxyError::BadOrigin(_) => "PROXY_ORIGIN_INVALID",
            ProxyError::Connect(_) => "PROXY_CONNECT_FAILED",
            ProxyError::BadResponse(_) => "PROXY_UPSTREAM_MALFORMED",
            ProxyError::TooLarge(_) => "PROXY_UPSTREAM_TOO_LARGE",
            ProxyError::Timeout(_) => "PROXY_UPSTREAM_TIMEOUT",
            ProxyError::UpstreamStatus(_) => "PROXY_UPSTREAM_RETRY_STATUS",
            ProxyError::NoUpstream(_) => "PROXY_NO_HEALTHY_UPSTREAM",
            ProxyError::Unsupported(_) => "PROXY_UNSUPPORTED",
            ProxyError::Forbidden(_) => "PROXY_TARGET_FORBIDDEN",
        }
    }

    /// 附带说明文本。
    pub fn detail(&self) -> &str {
        match self {
            ProxyError::BadOrigin(s)
            | ProxyError::Connect(s)
            | ProxyError::BadResponse(s)
            | ProxyError::TooLarge(s)
            | ProxyError::Timeout(s)
            | ProxyError::NoUpstream(s)
            | ProxyError::Unsupported(s)
            | ProxyError::Forbidden(s) => s,
            ProxyError::UpstreamStatus(_) => "上游返回了配置为可重试的状态码",
        }
    }

    /// 对外安全摘要：只含固定短语，绝不含 detail——上游地址、内部拓扑、
    /// FastCGI stderr 都属于内部信息，放进客户端响应等于把内网地图写给探测者。
    pub fn summary(&self) -> &'static str {
        match self {
            ProxyError::BadOrigin(_) => "代理配置错误",
            ProxyError::Connect(_) => "上游不可达",
            ProxyError::BadResponse(_) => "上游响应不合法",
            ProxyError::TooLarge(_) => "上游报体超限",
            ProxyError::Timeout(_) => "上游超时",
            ProxyError::UpstreamStatus(_) => "上游返回了配置为可重试的状态码",
            ProxyError::NoUpstream(_) => "当前没有可用上游",
            ProxyError::Unsupported(_) => "能力未开启",
            ProxyError::Forbidden(_) => "目标不被允许",
        }
    }
}

impl fmt::Display for ProxyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code(), self.detail())
    }
}

impl std::error::Error for ProxyError {}

impl From<ProxyError> for AppError {
    /// 走 `AppError::Custom`：网关状态码必须带出（502/504/503/501 不可坍缩），
    /// 但 message 只给"错误码 + 固定短语"；detail 经日志通道输出。
    fn from(e: ProxyError) -> AppError {
        telemetry::log(
            if e.status().is_server_error() {
                telemetry::Level::Warn
            } else {
                telemetry::Level::Debug
            },
            "proxy",
            &e.to_string(),
        );
        AppError::Custom {
            status: e.status(),
            message: format!("{}: {}", e.code(), e.summary()),
            headers: Vec::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gateway_codes_are_not_collapsed_into_500() {
        // 上游问题必须是 502/504，运维要靠状态码区分"我的服务坏了"与"上游坏了"
        assert_eq!(
            ProxyError::Connect("x".into()).status(),
            StatusCode::BAD_GATEWAY
        );
        assert_eq!(
            ProxyError::BadResponse("x".into()).status(),
            StatusCode::BAD_GATEWAY
        );
        assert_eq!(
            ProxyError::TooLarge("x".into()).status(),
            StatusCode::BAD_GATEWAY
        );
        assert_eq!(
            ProxyError::Timeout("x".into()).status(),
            StatusCode::GATEWAY_TIMEOUT
        );
        assert_eq!(
            ProxyError::NoUpstream("x".into()).status(),
            StatusCode::SERVICE_UNAVAILABLE,
            "全部上游被摘除是「暂时没人能服务」，不是网关错误"
        );
        assert_eq!(
            ProxyError::Unsupported("x".into()).status(),
            StatusCode::NOT_IMPLEMENTED
        );
        assert_eq!(
            ProxyError::BadOrigin("x".into()).status(),
            StatusCode::INTERNAL_SERVER_ERROR
        );
        assert_eq!(
            ProxyError::Forbidden("CONNECT 目标未授权".into()).status(),
            StatusCode::FORBIDDEN,
            "客户端越界是 403，不能与配置错误(500)或未实现(501)混在一起"
        );
    }

    #[test]
    fn unimplemented_capability_says_so_instead_of_lying() {
        // 未实现的能力必须 501，绝不能"看起来成功"地返回半个响应
        let e = ProxyError::Unsupported("流式请求体上行未实现".into());
        assert_eq!(e.code(), "PROXY_UNSUPPORTED");
        assert!(e.detail().contains("流式"));
        let AppError::Custom {
            status, message, ..
        } = AppError::from(e.clone())
        else {
            panic!("代理错误必须映射为 Custom 才能带出网关状态码");
        };
        assert_eq!(status, StatusCode::NOT_IMPLEMENTED);
        assert!(message.contains("PROXY_UNSUPPORTED"));
    }

    #[test]
    fn error_details_stay_out_of_the_client_response() {
        telemetry::set_level(telemetry::Level::Error); // 静音本测试触发的日志
        let e = ProxyError::Connect("dial tcp 10.0.0.5:8080: connect refused".into());
        let AppError::Custom { message, .. } = AppError::from(e.clone()) else {
            panic!("代理错误必须映射为 Custom");
        };
        assert!(message.contains("PROXY_CONNECT_FAILED"));
        assert!(message.contains("上游不可达"));
        assert!(
            !message.contains("10.0.0.5"),
            "上游地址/内部拓扑不能进客户端响应体：{message}"
        );
        // detail 仍然可用——但只走日志通道
        assert!(e.detail().contains("10.0.0.5"));
    }
}
