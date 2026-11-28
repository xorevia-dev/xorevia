//! 安全基线组件：安全响应头、HTTP→HTTPS 跳转、请求级 panic 隔离。
//!
//! 共同点：都不信任上游写好的东西 —— `SecureHeaders` 用 `insert` 覆盖业务同名头，
//! `RedirectHttps` 只在确实非 TLS 时跳转，`CatchPanic` 把 Handler 的 panic 收敛成 500。

pub mod catch_panic;
pub mod redirect_https;
pub mod secure_headers;
