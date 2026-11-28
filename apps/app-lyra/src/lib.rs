//! 内嵌版：把整套装配交给**宿主进程**。
//!
//! 与另外两个发行版的差别不在功能，而在**谁掌握进程**：
//!
//! | 发行版 | 谁建 Runtime | 谁 `block_on` | 谁处理信号 |
//! |--------|--------------|---------------|-----------|
//! | `app`（web 管理版） | 自己的 `main.rs` | 自己的 `main.rs` | 框架内部信号监听 |
//! | `app-atlas`（独立版） | 自己的 `main.rs` | 自己的 `main.rs` | 框架内部信号监听 |
//! | **本 crate（内嵌版）** | **宿主** | **宿主** | **宿主** |
//!
//! 因此本 crate 刻意**不提供** `main`、不提供 `Runtime`、不提供 `serve()` 阻塞循环：
//! 宿主可能已经在跑自己的 tokio runtime（桌面应用、Tauri、另一个 web 框架），
//! 我们再起一个就是白占一整套工作线程；宿主也可能根本不用 tokio 的 `block_on`，
//! 而是把 future 交给自己的执行器。
//!
//! ## 典型用法
//!
//! ```ignore
//! // 宿主已有 runtime（例如 #[tokio::main] 的另一个 crate）
//! let app = xorevia_app_lyra::app_with_addr("127.0.0.1:8080")
//!     .expect("监听地址可解析");
//! let shutdown = app.shutdown();          // 宿主自己决定何时优雅关闭
//! tokio::spawn(app.run());                // 或者交给自己的执行器
//! ```
//!
//! ## 为什么仍然值得单独一个 crate
//!
//! 如果让宿主直接依赖 `xorevia-app-shared` 也能跑，但那时"共享层"就不再只是
//! 共享业务逻辑，还兼职了发行版契约（比如要不要挂静态引擎）。分成三层之后：
//! 共享层只回答"业务长什么样"，每个发行版只回答"进程长什么样"。

pub use xorevia_app_shared::state::AppState;
// 宿主必须能关掉面板/MCP：内嵌方常把服务暴露到非回环地址，而 /api/panel/** 只有回环闸门、
// 没有令牌鉴权，默认开着等于把运维面交出去。
pub use xorevia_app_shared::{AssemblyConfig, LISTEN_ADDR, SERVICE_NAME, StaticMode, build, build_with};

#[cfg(feature = "embed-frontend")]
include!(concat!(env!("OUT_DIR"), "/embedded_frontend.rs"));

// 嵌入模式依赖静态引擎；只开 embed-frontend 而裁掉 static-engine 时
// 这组入口必须一起消失，否则会出现"配了却编译不过"的半成品开关。

/// 取出一个**已装配但未运行**的应用，交给宿主处置。
///
/// 不 `listen`、不 `run`：监听地址由宿主给（它可能要根据端口占用重试、可能要绑
/// 到 unix socket、可能只在内网跑），运行方式更不必说。
///
/// 返回的 `App` 自带 `shutdown()` 句柄，宿主应在自己的停机流程里触发它，
/// 否则在途请求会被直接 abort。
///
/// 服务名用共享层默认的 [`SERVICE_NAME`]（内嵌方通常希望与宿主进程同源，
/// 而不是另起一个 `Server:` 头）；要自定义就直接调 [`build`] 传自己的名字。
pub fn app() -> xorevia::App<AppState> {
    build(AppState::new(), StaticMode::enabled(), SERVICE_NAME)
}

/// 便捷形式：装配 + 一次 `listen`（字符串地址），仍然不运行。
///
/// 给"宿主想自己跑、但懒得手写地址解析"的场景。地址非法时返回错误而不是 panic，
/// 因为内嵌方常把地址当作用户输入。
pub fn app_with_addr(addr: &str) -> Result<xorevia::App<AppState>, xorevia::AppError> {
    build(AppState::new(), StaticMode::enabled(), SERVICE_NAME).listen_str(addr)
}

/// 只跑 API、不挂静态引擎的形态（微服务 / sidecar 内嵌）。
///
/// 与 [`app`] 的差别只有 `StaticMode::Disabled`：未命中路径一律 404 JSON，
/// 不会被 SPA 壳页吞成 200。宿主若要同时托管前端，直接用 [`app`]。
pub fn api_app(addr: &str) -> Result<xorevia::App<AppState>, xorevia::AppError> {
    build(AppState::new(), StaticMode::Disabled, SERVICE_NAME).listen_str(addr)
}

/// 构建期烘进二进制的前端资源表（单文件部署用）。
///
/// 表由 `build.rs` 从 `src/frontend/web/`（或 `XOREVIA_EMBED_WEB_DIR`）生成，
/// 只在 `embed-frontend` feature 打开时含真实字节。`Bytes::from_static` 只包一层
/// 引用计数，不为整棵前端产物做 memcpy。
#[cfg(all(feature = "embed-frontend", feature = "static-engine"))]
pub fn frontend_fs() -> std::sync::Arc<xorevia::static_files::EmbeddedFs> {
    std::sync::Arc::new(xorevia::static_files::EmbeddedFs::from_static(
        XOREVIA_FRONTEND_ASSETS,
    ))
}

/// 从**嵌入产物**装配应用（不监听、不运行，交给宿主处置）。
///
/// 与 [`app`] 的唯一差别：静态字节来自编译进本二进制的资源表，运行时机器上
/// 不必存在 `web/` 目录。其它语义（路由 / 中间件 / 面板 / SPA / 压缩）完全一致。
#[cfg(all(feature = "embed-frontend", feature = "static-engine"))]
pub fn embedded_app() -> xorevia::App<AppState> {
    build(
        AppState::new(),
        StaticMode::embedded(frontend_fs()),
        SERVICE_NAME,
    )
}

/// [`embedded_app`] + 一次 `listen`（字符串地址），仍然不运行。
#[cfg(all(feature = "embed-frontend", feature = "static-engine"))]
pub fn embedded_app_with_addr(addr: &str) -> Result<xorevia::App<AppState>, xorevia::AppError> {
    build(
        AppState::new(),
        StaticMode::embedded(frontend_fs()),
        SERVICE_NAME,
    )
    .listen_str(addr)
}
