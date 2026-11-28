//! 路由层：每个资源一个文件，只做"取参数 -> 调服务 -> 转响应"。
//!
//! `events`/`ws`/`upload` 分别依赖框架的 `sse`/`ws`/`multipart` feature，裁剪后自动不参与编译。
//! `panel`（服务器/站点管理）已于 2026-11-11 迁出为组件包 `xorevia-panel`（feature `panel`），
//! app-shared 不再持有面板代码；装配见 `lib.rs::build_with` 的 `cfg(feature = "panel")` 分支。

#[cfg(feature = "sse")]
pub mod events;
pub mod meta;
#[cfg(feature = "multipart")]
pub mod upload;
pub mod user;
#[cfg(feature = "ws")]
pub mod ws;
