//! 运维面板组件包:`/api/panel/**`(system / monitor / sites / files,对标 1Panel、宝塔)。
//!
//! ## 为什么在 2026-11-11 合并发行版时抽成组件包
//!
//! 面板原本住在 `apps/app-shared/src/routes/panel/`(业务装配层)。合并独立版与管理版后,
//! "管理面板"变成一个**可选能力**而不是某个发行版的身份:纯 API 形态裁掉它、
//! 内嵌宿主按需挂载它——这正是本仓库能力包的通用形态(一个能力 = 一个 crate + 一个 feature)。
//! 抽取可行的关键事实:面板端点**不读业务状态**(站点库是进程级 `OnceLock` 单例,
//! 系统指标直接读 `/proc` / 常驻 PowerShell 子进程),因此本包对 `S` 完全泛型,
//! 不依赖 app 装配层,也不依赖门面(依赖方向红线见 `AGENTS.md` §1)。
//!
//! ## 挂载方式(与内嵌版一致:宿主显式装配)
//!
//! ```ignore
//! // app 装配层(feature `panel` 编译进来时):
//! // 账号库要先就位（装不上就别挂面板：挂上了也谁都登不进）
//! // 面板挂在别处时，AuthSettings::cookie_path 要一起改成那个前缀
//! xorevia::panel::auth::install(xorevia::panel::auth::AuthSettings::with_db("panel.db"))?;
//! let app = app.use_middleware(xorevia::panel::PanelGuard::new());
//! let app = app.mount("/api", api_router.scope("/panel", xorevia::panel::router()));
//! xorevia::panel::monitor::spawn_sampler(); // 面板曲线的后台采样
//! ```
//!
//! ## 安全模型
//!
//! - [`guard::PanelGuard`]:`/api/panel/**` 只允许**直连对端为回环地址**的请求
//!   (不看 `X-Forwarded-For`,按**解码路径判前缀**——口径与路由树完全一致:按段、
//!   滤空段,字面前缀会被 `/api//panel/**` 绕过,见 13 C-55;拿不到对端一律拒绝)。
//!   回环之外**还要**有有效的登录会话(2026-11-28 取代装配期 Bearer 令牌):
//!   [`auth`] 负责"一次性初始化凭证 + 首次管理员创建 + 口令登录 + HttpOnly 会话 Cookie",
//!   账号与会话存在 SQLite 里;`/api/panel/auth/**` 自身免会话(那是唯一的入口)。
//!   **不要**经同机反向代理对公网开放;`proxy_protocol = true` 的监听会把 PROXY
//!   头声明的地址当成直连对端,与面板互斥。
//! - [`files::validate_abs`] / [`files::is_protected_root`]:文件接口的路径与根约束
//!   (`..` 一律 400;write/rename 与 delete 同受保护根检查)。
//!
//! ## 与 nginx 的关系
//!
//! nginx 没有对应模块(它是 Xorevia 超出 nginx OSS 的能力之一,见 14 卷 §7);
//! 能力面与管理语义见 `agent/15`(权威卷)。

mod audit;
pub mod auth;
pub mod files;
pub mod guard;
pub mod monitor;
pub mod sites;
pub mod system;
#[cfg(windows)]
pub mod win_collect;

#[cfg(test)]
mod tests;

use xorevia_router::Router;

/// 构建 `/api/panel` 子路由。
///
/// 由装配方 `scope("/panel", …)` 进 `/api` 总路由(或由内嵌宿主挂到任意前缀)。
/// 泛型 `S`:面板端点不取业务状态,任何满足 `Clone + Send + Sync` 的状态都能挂。
pub fn router<S: Clone + Send + Sync + 'static>() -> Router<S> {
    Router::new()
        // 认证:首次打开初始化管理员 + 口令登录(会话 Cookie)。这四条在闸门内
        // **免会话检查**——它们正是"还没有会话"时唯一能用的入口。
        .get("/auth/status", auth::status)
        .post("/auth/setup", auth::setup)
        .post("/auth/login", auth::login)
        .post("/auth/logout", auth::logout)
        // 系统总览:CPU / 内存 / 磁盘 / 网络 / 负载 / 进程
        .get("/system/overview", system::overview)
        // 注意注册的是 `hostname_ep` 而不是 `hostname`:后者是同步采集函数
        // (返回 Option<String>),不是 handler。同名注册会得到
        // "fn() -> Option<String> 不实现 Handler" 这种看不出原因的报错。
        .get("/system/hostname", system::hostname_ep)
        // 监控:历史采样(面板画折线图用)
        .get("/monitor/history", monitor::history)
        // 站点管理:虚拟主机 CRUD
        .get("/sites", sites::list)
        .get("/sites/{name}", sites::get_one)
        .post("/sites", sites::create)
        .delete("/sites/{name}", sites::remove)
        .post("/sites/{name}/toggle", sites::toggle)
        // 文件管理:浏览 / 读 / 写 / 删 / 重命名
        .get("/files/list", files::list)
        .get("/files/read", files::read)
        .post("/files/write", files::write)
        .post("/files/rename", files::rename)
        .post("/files/delete", files::delete)
}

pub use guard::{DEFAULT_PANEL_PREFIX, PanelGuard};
