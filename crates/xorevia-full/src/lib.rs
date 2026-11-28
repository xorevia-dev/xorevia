//! # xorevia-full —— 整合包 · Full
//!
//! Standard 的全部能力，外加：`circuit-breaker`（熔断）、`multipart`（`multipart/form-data` 解析）。
//!
//! 日常开发请用 `xorevia-standard`；本包的价值是"一行依赖拿到完整能力面"，
//! 代价是把 `multer` / 熔断组件都装进树。
//!
//! 以前这里还宣称包含 `tls-reload`（证书热更新）与 `hot-reload`（静态目录热更新）：
//! 两个 feature 全工作区没有一处实现，`notify` 也从未被调用，已连同依赖一起删除；
//! 热更新目前是**已知缺口**，不是本包的能力。

pub use xorevia_lite::*;
