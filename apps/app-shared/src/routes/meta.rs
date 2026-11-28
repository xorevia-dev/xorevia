//! 元信息接口：版本、路由清单、运行环境。

use xorevia::Json;
use xorevia::prelude::*;
use serde_json::json;

use crate::state::AppState;

/// `GET /api` —— 接口自述（前端可用它做能力探测）。
///
/// `features` 只报"打开后客户端能观察到差别"的能力；`extensions` 显式列出仓库里存在
/// 但**尚未接入服务链路**的能力包（`wired = false` + 原因）。前端做能力探测时最怕的
/// 是"接口没提 HTTP/2，于是假定有"——沉默不等于否定，所以这里必须正面否定。
pub async fn index(State(app): State<AppState>) -> Json<serde_json::Value> {
    let extensions: Vec<serde_json::Value> = xorevia::UNWIRED_EXTENSIONS
        .iter()
        .map(|e| {
            json!({
                "crate": e.crate_name,
                "capability": e.capability,
                "wired": e.wired,
                "reason": e.reason,
            })
        })
        .collect();

    // `endpoints[]` 直接由路由表快照生成：手写清单每加一个端点就会漏一次
    // （C-33 曾漏掉全部 13 个面板端点、`/api/upload`、`/api/routes`），
    // 自述接口反而成了最不可信的一份文档。`AppState.route_table` 由 `build()`
    // 末尾从 `App::routes()` 回填，是唯一权威来源；`/api/routes` 读的是同一份。
    let endpoints: Vec<String> = app
        .route_table
        .read()
        .map(|table| {
            table
                .iter()
                .flat_map(|r| r.methods.iter().map(move |m| format!("{m}  {}", r.pattern)))
                .collect()
        })
        .unwrap_or_default();
    Json(json!({
        // 服务标识从请求侧拿实际生效值，而不是编译期常量：三个发行版会覆盖它
        // （web 管理版叫 `xorevia-server`，另外两个用共享层默认的 `xorevia`）。
        // 写死常量会让 `/api/info` 报一个 `Server:` 头里并没有的名字 —— 自述失实。
        "service": crate::state::service_name(),
        "framework": { "name": "xorevia", "version": xorevia::VERSION },
        "features": xorevia::enabled_features(),
        "extensions": extensions,
        "uptime_ms": app.uptime_ms(),
        "users": app.users.count(),
        "endpoints": endpoints,
    }))
}

/// `GET /api/routes` —— 已注册路由清单（直接读框架路由表快照，不会与实际不一致）。
pub async fn routes(State(app): State<AppState>) -> Json<serde_json::Value> {
    let routes: Vec<serde_json::Value> = app
        .route_table
        .read()
        .map(|t| {
            t.iter()
                .map(|r| json!({ "pattern": r.pattern, "methods": r.methods }))
                .collect()
        })
        .unwrap_or_default();
    Json(json!({
        "count": routes.len(),
        "routes": routes,
    }))
}
