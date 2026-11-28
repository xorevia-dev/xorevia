//! 中间件门面：链内核 + 各治理组件 crate，按历史路径 re-export。
//!
//! 切 crate 后，"有没有某个治理能力"仍然只在这一个地方决定：
//! 组件 crate 本身没有 feature，门面用可选依赖 + feature 把它们挂到调用点原来的路径上
//! （`xorevia::middleware::trace::TraceLog` 等一律不变）。

pub use xorevia_middleware::{
    Endpoint, Middleware, Middlewares, Next, RequestIdValue, map_request, map_response,
    middleware_fn,
};

#[cfg(feature = "access")]
pub mod access {
    //! 访问控制（`xorevia-acl`）：IP/CIDR 名单 + 可选的路径/头部规则与动态封禁
    pub use xorevia_acl::*;
}
pub mod body_limit {
    //! 请求体上限（`xorevia-guard`）
    pub use xorevia_guard::body_limit::*;
}
#[cfg(feature = "headers")]
pub mod headers {
    //! 响应头模块（`xorevia-headers`）：`add_header` / `expires` 的代码化等价物
    pub use xorevia_headers::*;
}
pub mod catch_panic {
    //! 请求级 panic 隔离（`xorevia-secure`）
    pub use xorevia_secure::catch_panic::*;
}
#[cfg(feature = "circuit-breaker")]
pub mod circuit_breaker {
    //! 熔断器（`xorevia-breaker`）
    pub use xorevia_breaker::*;
}
#[cfg(any(feature = "gzip", feature = "brotli-algo"))]
pub mod compression {
    //! 响应压缩与算法协商（`xorevia-compress`）
    pub use xorevia_compress::*;
}
#[cfg(feature = "cors")]
pub mod cors {
    //! 跨域（`xorevia-cors`）
    pub use xorevia_cors::*;
}
pub mod max_concurrency {
    //! 并发闸门（`xorevia-guard`）
    pub use xorevia_guard::max_concurrency::*;
}
#[cfg(feature = "limit-conn")]
pub mod limit_conn {
    //! 键级并发限制（`xorevia-guard`，Nginx `limit_conn`）
    pub use xorevia_guard::limit_conn::*;
}
#[cfg(feature = "realip")]
pub mod real_ip {
    //! 可信代理下的客户端真实 IP（`xorevia-realip`）
    pub use xorevia_realip::*;
}
#[cfg(feature = "rate-limit")]
pub mod rate_limit {
    //! 分片令牌桶限流（`xorevia-ratelimit`）
    pub use xorevia_ratelimit::*;
}
#[cfg(feature = "tls")]
pub mod redirect_https {
    //! HTTP → HTTPS 跳转（`xorevia-secure`；只在有 TLS 端点时才有意义）
    pub use xorevia_secure::redirect_https::*;
}
pub mod secure_headers {
    //! 安全响应头基线（`xorevia-secure`）
    pub use xorevia_secure::secure_headers::*;
}
pub mod timeout {
    //! 单请求超时（`xorevia-guard`）
    pub use xorevia_guard::timeout::*;
}
#[cfg(feature = "trace")]
pub mod trace {
    //! 请求 ID / 访问日志 / 慢请求告警（`xorevia-trace`）
    pub use xorevia_trace::*;
}
