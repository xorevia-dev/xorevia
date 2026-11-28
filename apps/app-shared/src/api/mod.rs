//! `/api` 总路由：框架与业务的唯一交界。
//!
//! 新增接口只需两步：在 `routes/` 写一个 `async fn`，在这里注册一行。

#[cfg(feature = "sse")]
use crate::routes::events;
#[cfg(feature = "multipart")]
use crate::routes::upload;
#[cfg(feature = "ws")]
use crate::routes::ws;
use crate::routes::{meta, user};
use crate::state::AppState;
use xorevia::Router;

/// 构建 `/api` 子路由（由 `App::mount("/api", api::router())` 挂载）。
pub fn router() -> Router<AppState> {
    router_with(true)
}

/// [`router`] 的可配置版本：`with_panel = false` 时不挂运维面板
/// （独立版 TOML 的 `[panel] enabled = false` 走这里——纯 API 服务器
/// 不该带着能读整台机器文件系统的接口组，哪怕只在回环上）。
pub fn router_with(with_panel: bool) -> Router<AppState> {
    let r = Router::new()
        // 元信息
        .get("/", meta::index)
        .get("/routes", meta::routes)
        // 用户资源
        .get("/users", user::list)
        .get("/user/{id}", user::get_one)
        .post("/user", user::create)
        .put("/user/{id}", user::update)
        .delete("/user/{id}", user::remove);

    // 实时能力：随 sse / ws feature 一同裁剪
    #[cfg(feature = "sse")]
    let r = r.get("/events", events::events);
    #[cfg(feature = "ws")]
    let r = r.get("/ws", ws::echo);

    // 文件上传：随 multipart feature 裁剪
    #[cfg(feature = "multipart")]
    let r = r.post("/upload", upload::upload);

    // 面板（服务器/站点管理，对标 1Panel/宝塔）：组件包 xorevia-panel，随 feature `panel` 编译。
    // 2026-11-11 发行版合并时从本层迁出；未编译 feature 时该路径组不存在——
    // 独立版配置校验会在启动期点名 feature，而不是静默吞掉开关。
    // 用 `scope` 而不是 `mount`：`mount` 是 `App` 的方法（它要同时挂中间件），
    // `Router` 上只有 `scope`（纯前缀嵌套）。在子路由上再挂中间件由 App 层负责。
    #[cfg(feature = "panel")]
    let r = if with_panel {
        r.scope("/panel", xorevia::panel::router())
    } else {
        r
    };
    #[cfg(not(feature = "panel"))]
    let _ = with_panel;

    // 预留接口（返回 501 + 提示信息）
    r.post("/users/batch", user::batch_import)
}
