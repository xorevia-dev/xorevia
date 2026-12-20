//! 应用状态：框架与业务的分界点。
//!
//! `App<S>` 的 `S` 会在每个请求上 `Clone` 一次，因此这里只放 `Arc`/廉价克隆的东西；
//! 重资源（连接池、缓存、线程池）都应藏在 `Arc` 后面。

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

#[cfg(feature = "multipart")]
use crate::routes::upload::UploadUsage;

use crate::services::user::UserStore;
use xorevia::RouteInfo;

/// 业务共享状态。
#[derive(Clone)]
pub struct AppState {
    /// 用户存储（当前为内存实现，替换为数据库只需换 `UserStore` 的实现）
    pub users: Arc<dyn UserStore>,
    /// 简单 KV 缓存示例（生产环境可换成 Redis）
    pub cache: Arc<Mutex<HashMap<String, String>>>,
    /// 启动时刻（毫秒时间戳）
    pub started_ms: u64,
    /// 已注册路由快照：`build()` 装配完成后回填，供 `/api/routes` 自省
    pub route_table: Arc<RwLock<Vec<RouteInfo>>>,
    /// 上传落盘目录（`multipart` 接口使用）
    ///
    /// 走状态字段而不是环境变量：框架的约定是"装配即配置"，
    /// 部署时改 `AppState` 的构造参数即可（默认落在 `target/uploads`，已被 gitignore）。
    pub upload_dir: PathBuf,
    /// 上传目录累计字节上限（默认 1 GiB）。
    pub upload_max_bytes: u64,
    /// 上传文件保留期（默认 24 小时）；到期后在下一次上传时清理。
    pub upload_ttl: Duration,
    /// 当前上传目录已占用字节数（进程内近似值，用于准入控制）。
    #[cfg(feature = "multipart")]
    pub upload_quota: Arc<tokio::sync::Mutex<UploadUsage>>,
}

impl Default for AppState {
    fn default() -> Self {
        Self::new()
    }
}

impl AppState {
    pub fn new() -> Self {
        Self {
            users: Arc::new(crate::services::user::InMemoryUserStore::seeded()),
            cache: Arc::new(Mutex::new(HashMap::new())),
            started_ms: xorevia::util::clock::now_millis(),
            route_table: Arc::new(RwLock::new(Vec::new())),
            upload_dir: crate::uploads_dir(),
            upload_max_bytes: 1024 * 1024 * 1024,
            upload_ttl: Duration::from_secs(24 * 60 * 60),
            #[cfg(feature = "multipart")]
            upload_quota: Arc::new(tokio::sync::Mutex::new(UploadUsage::default())),
        }
    }

    /// 已运行毫秒数。
    pub fn uptime_ms(&self) -> u64 {
        xorevia::util::clock::now_millis().saturating_sub(self.started_ms)
    }
}

/// 本进程实际生效的服务标识。
///
/// **为什么不直接用 `SERVICE_NAME` 常量**：两个发行版可以在运行期覆盖它，
/// 而覆盖发生在 `App::configure(|c| c.set_service(..))`。若 `/api/info` 读常量，
/// 它报的可能是**编译期那个名字**，而 `Server:` 头里已经是别的 —— 自述失实。
///
/// 实现用 `RwLock` 而不是 `OnceLock`：后者一旦写入就**再也不变**，而单元测试会在
/// 同一进程里多次装配不同发行版的应用（`api_e2e` 的用例共享一个测试进程），
/// `OnceLock` 会让后装配的那个读到先装配那个的名字。`RwLock` 每次装配都刷新，
/// 代价只是一次读锁，而 `build()` 一个进程只跑一次。
pub fn service_name() -> String {
    service_name_slot()
        .read()
        .ok()
        .and_then(|g| g.clone())
        .unwrap_or_else(|| crate::SERVICE_NAME.to_string())
}

fn service_name_slot() -> &'static RwLock<Option<String>> {
    static SLOT: std::sync::OnceLock<RwLock<Option<String>>> = std::sync::OnceLock::new();
    SLOT.get_or_init(|| RwLock::new(None))
}

/// 装配期登记实际生效的服务名（由 `build()` 调用；每次装配都刷新）。
pub fn set_service_name(name: &str) {
    if let Ok(mut g) = service_name_slot().write() {
        *g = Some(name.to_string());
    }
}
