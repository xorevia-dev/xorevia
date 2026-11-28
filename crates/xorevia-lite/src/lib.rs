//! # xorevia-lite —— 整合包 · Lite
//!
//! **最小内核**：协议内核（`xorevia-core`）+ 运行时（`xorevia-rt`）+ 路由 + 处理器 + 中间件链。
//! 静态引擎、压缩、CORS、限流、指标、WebSocket、SSE、TLS、multipart 一律不进依赖树，
//! 需要时按下面的 feature 单独打开（逐个转发到门面 `xorevia`）：
//!
//! `static-engine` `cache-control` `range` `compress` `cors` `trace`
//! `metrics` `rate-limit` `circuit-breaker` `reuseport` `ws` `sse` `tls` `multipart` `full`
//!
//! 想只留内核就用 `default-features = false`（Cargo 的 feature 只能加不能减，
//! 所以没有 `--features minimal` 这种东西）。
//!
//! ```no_run
//! use xorevia_lite::prelude::*;
//!
//! async fn health() -> xorevia_lite::Response {
//!     xorevia_lite::Response::text("ok")
//! }
//!
//! fn main() {
//!     Runtime::new().worker_threads(4).run(async {
//!         App::new()
//!             .get("/api/health", health)
//!             .listen_str("127.0.0.1:8080")
//!             .unwrap()
//!             .run()
//!             .await
//!             .unwrap();
//!     });
//! }
//! ```

pub use xorevia::*;
