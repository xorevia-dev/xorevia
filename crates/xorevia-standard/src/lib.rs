//! # xorevia-standard —— 整合包 · Standard
//!
//! 生产常用的一整套：静态资源引擎（安全/MIME/条件请求/压缩变体/Range/SPA/内存缓存）、
//! 治理中间件（trace / CORS / 限流 / 并发闸门 / 超时 / 安全头 / 压缩）、
//! 实时（WebSocket、SSE）、TLS 与进程内指标。对应拆分前 `xorevia` 的 `default` 特性集。
//!
//! 还想再要：`circuit-breaker`（熔断）、`multipart`（上传解析），或直接 `full`。
//!
//! 门面上曾有 `tls-reload`（证书热更新）与 `hot-reload`（配置/目录热更新）两个开关，
//! 但工作区里没有一行实现，也没有可下发新配置的通路，故已删除；
//! 需要"改配置不重启"目前只能靠重启进程或自己换用 `Arc` 化的运行期配置。
//!
//! 想要更小的二进制/更少依赖，用 [`xorevia-lite`](https://example.invalid/xorevia-lite)；
//! 想全开，用 `xorevia-full`。

pub use xorevia_lite::*;
