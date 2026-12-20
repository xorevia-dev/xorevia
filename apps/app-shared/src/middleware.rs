//! 项目自定义中间件。
//!
//! 两种写法：
//! 1. `map_response` / `on_response`：只改响应，闭包即可；
//! 2. `middleware_fn!`：需要短路或跨 `next` 逻辑时，写一个 `async fn(req, next)`。

use std::sync::Arc;

use xorevia::http::{Request, Response};
use xorevia::middleware::{Next, RequestIdValue};
use xorevia::prelude::*;

use crate::state::AppState;

/// 给每个响应加一个 `X-Powered-By` 头，便于前端/运维辨识后端服务。
///
/// 读**运行期**生效的服务名（`state::service_name()`）而不是编译期常量 `SERVICE_NAME`：
/// 两个发行版可以在运行期覆盖服务名，写死常量会让
/// `Server:` 头与 `X-Powered-By` 报两个不同的名字 —— 同一个进程里自相矛盾，
/// 运维按 `X-Powered-By` 找服务时会找错。
pub fn process_time() -> Arc<dyn Middleware<AppState>> {
    xorevia::middleware::map_response("process-time", |resp: &mut Response| {
        // 该头由 TraceLog 写入更准确，这里只补一个占位演示 map_response 的用法
        resp.headers_mut()
            .append("x-powered-by", crate::state::service_name());
    })
}

/// `/api/admin/**` 的令牌闸门（审计 M-3）。
///
/// **无令牌配置时 fail-closed**：`/api/admin/**` 一律 403，即使请求带着旧演示值
/// `X-Admin-Token: secret` 也不放行——旧实现把演示口令写死在源码里，等于"配置了
/// 一个所有人都读得到的令牌"。当前装配没有真实的 `/api/admin` 业务路由，
/// 恒 403 对诚实客户端零影响，而误挂的路由只会被挡住、不会裸奔。
/// 将来挂真实管理接口时用 [`AdminGuard::with_token`] 注入令牌，
/// 绝不能把口令写回源码。
pub struct AdminGuard {
    token: Option<Arc<str>>,
}

impl AdminGuard {
    /// 无令牌：`/api/admin/**` 全部拒绝（fail-closed，见类型文档）。
    #[allow(clippy::new_ret_no_self)] // builder 统一返回中间件层。
    pub fn new() -> Arc<dyn Middleware<AppState>> {
        Arc::new(AdminGuard { token: None })
    }

    /// 注入真实令牌（常量时间比较）；空白令牌是装配错误，直接 panic 暴露。
    #[allow(clippy::new_ret_no_self)] // builder 统一返回中间件层。
    pub fn with_token(token: impl Into<String>) -> Arc<dyn Middleware<AppState>> {
        let token: Arc<str> = token.into().into();
        assert!(!token.trim().is_empty(), "admin token must not be blank");
        Arc::new(AdminGuard { token: Some(token) })
    }
}

/// 路径是否落在 `prefix` 这个**段**之下（`/api/panelx` 不算 `/api/panel` 之下）。
///
/// 与路由树同一口径：按段、滤空段、逐段比较。字面前缀匹配会被空段绕过
/// （`/api//admin/**` 在字面上不落在前缀之下，路由树却照样命中）——
/// 与 `xorevia-panel::guard::is_under` 同一纪律。
fn is_under(path: &str, prefix: &str) -> bool {
    let mut want = prefix.split('/').filter(|s| !s.is_empty());
    let mut got = path.split('/').filter(|s| !s.is_empty());
    loop {
        match (want.next(), got.next()) {
            (None, _) => return true,
            (Some(_), None) => return false,
            (Some(w), Some(g)) if w == g => continue,
            (Some(_), Some(_)) => return false,
        }
    }
}

/// 常量时间字节比较（长度不同立即 false，等长 XOR 累加——与 PanelGuard 同一实现）。
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// 校验逻辑：前缀判定走**解码后**的路径（路由也按解码路径匹配，用原始
/// `req.path()` 会让 `/api/%61dmin/**` 直达 Handler 而绕过令牌校验）。
///
/// 手写 `Middleware` 而非 `middleware_fn!`：闸门要读 `self.token`（fail-closed
/// 的令牌状态在实例上，宏版自由函数拿不到 `&self`）。
impl Middleware<AppState> for AdminGuard {
    fn handle<'a>(
        &'a self,
        req: Request,
        next: Next<'a, AppState>,
    ) -> xorevia::context::BoxFuture<'a, Response> {
        std::boxed::Box::pin(async move {
            let decoded = req.uri().decoded_path();
            if is_under(decoded.as_ref(), "/api/admin") {
                // fail-closed：无令牌配置一律拒绝（审计 M-3）——旧演示值
                // `secret` 写死在源码里，等于公开口令。
                let ok = self.token.as_deref().is_some_and(|expected| {
                    req.headers()
                        .get("x-admin-token")
                        .and_then(|v| std::str::from_utf8(v).ok())
                        .is_some_and(|v| ct_eq(v.trim().as_bytes(), expected.as_bytes()))
                });
                if !ok {
                    let id = req
                        .extensions()
                        .get::<RequestIdValue>()
                        .map(|v| v.0.clone())
                        .unwrap_or_default();
                    xorevia::telemetry::log(
                        xorevia::Level::Info,
                        "admin-guard",
                        &format!("拒绝未授权访问 {} (rid={})", req.path(), id),
                    );
                    return AppError::Forbidden("需要管理员令牌".into()).into_response();
                }
            }
            next.run(req).await
        })
    }

    fn name(&self) -> &str {
        "AdminGuard"
    }
}

/// 用户业务 API 的访问闸门：`/api/users` 与 `/api/user` 全组。
///
/// 未配置令牌时只允许直连回环对端；配置令牌后所有请求都必须答对 Bearer，
/// 包括回环请求。与面板不同，业务 API 的令牌是远程访问凭据，不叠加回环限制。
pub struct UserApiGuard {
    token: Option<Arc<str>>,
}

impl UserApiGuard {
    #[allow(clippy::new_ret_no_self)] // builder 统一返回中间件层。
    pub fn new(token: Option<Arc<str>>) -> Arc<dyn Middleware<AppState>> {
        Arc::new(UserApiGuard { token })
    }
}

/// 路径是否落在用户业务 API 段下；口径与路由树一致（解码、滤空段）。
///
/// 必须覆盖 `api::router_with` 注册的**全部**业务路由：只护住两条用户路由会让
/// 非回环部署误以为 `[auth].token` 保护了整个 `/api`（上传/SSE/WS 反而裸奔）。
/// 健康检查、就绪探针与诊断端点不属于业务面，保持显式例外（它们有自己的守卫）。
fn is_user_api_path(path: &str) -> bool {
    is_under(path, "/api/users")
        || is_under(path, "/api/user")
        || is_under(path, "/api/upload")
        || is_under(path, "/api/events")
        || is_under(path, "/api/ws")
}

/// Bearer 校验与 PanelGuard/MCP 同口径：scheme 大小写不敏感，令牌常量时间比较。
fn bearer_matches(headers: &xorevia::http::HeaderMap, expected: &str) -> bool {
    let Some(value) = headers.get_str("authorization") else {
        return false;
    };
    let Some((scheme, rest)) = value.split_once(' ') else {
        return false;
    };
    scheme.eq_ignore_ascii_case("bearer") && ct_eq(rest.trim().as_bytes(), expected.as_bytes())
}

fn unauthorized_response() -> Response {
    Response::with_status(xorevia::http::StatusCode::UNAUTHORIZED)
        .header("www-authenticate", "Bearer")
        .header("content-type", "text/plain; charset=utf-8")
        .body(b"401 Unauthorized: user API token required\n".to_vec())
}

/// 用户 API 守卫逻辑。缺对端信息时按非回环处理，fail-closed。
impl Middleware<AppState> for UserApiGuard {
    fn handle<'a>(
        &'a self,
        req: Request,
        next: Next<'a, AppState>,
    ) -> xorevia::context::BoxFuture<'a, Response> {
        std::boxed::Box::pin(async move {
            let decoded = req.uri().decoded_path();
            if !is_user_api_path(decoded.as_ref()) {
                return next.run(req).await;
            }
            if let Some(expected) = &self.token {
                if !bearer_matches(req.headers(), expected) {
                    return unauthorized_response();
                }
            } else if !req.peer_ip().is_some_and(|ip| ip.is_loopback()) {
                return AppError::Forbidden("用户 API 未配置令牌时只允许本机回环地址访问".into())
                    .into_response();
            } else if !diagnostic_host_allowed(&req) {
                // 只认回环对端不够：DNS rebinding 让 evil.example 解析到
                // 127.0.0.1 后，浏览器请求的对端仍是回环，但 Host 是攻击者的
                // 域，跨站页面可直接读写 /api/users、/api/upload。
                // 这里只闸 Host：跨站 Origin 由 CORS 策略与可选 Bearer 令牌
                // 处理，面板/MCP 那种"无 CORS、无令牌"的面才需要额外 Origin 闸。
                return AppError::Forbidden(
                    "用户 API 未配置令牌时只接受本机 Host（DNS rebinding 防护）".into(),
                )
                .into_response();
            }
            next.run(req).await
        })
    }

    fn name(&self) -> &str {
        "UserApiGuard"
    }
}

/// 诊断端点守卫层（`middleware_fn!` 为其接上 `Middleware` trait，见文件末尾）。
pub struct DiagnosticGuard;

impl DiagnosticGuard {
    #[allow(clippy::new_ret_no_self)] // 与其它守卫的 builder 一致，统一返回中间件层。
    pub fn new() -> Arc<dyn Middleware<AppState>> {
        Arc::new(DiagnosticGuard)
    }
}

/// 诊断端点是否只暴露精确路径（不做子树匹配，避免误伤 `/api/health` 探针）。
///
/// `/api/info` 报精确版本/监听端点/完整路由，`/api/routes` 报路由表，
/// `/api/_metrics` 报运行指标——这些是"诚实自述"接口，但非回环对端不该白拿
/// 内网拓扑（AGENTS §5 只钉"诚实"未钉"最小暴露"，2026-11-17 补齐）。
/// `/api` 根（meta::index）同样列出 endpoints，一并纳入。
/// 用解码后路径的段匹配，口径与路由树一致（`/api/%69nfo` 也算命中）。
fn is_diagnostic_path(path: &str) -> bool {
    let segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    match segs.as_slice() {
        // GET /api —— meta::index（能力探测 + endpoints 清单）
        ["api"] => true,
        // /api/info、/api/routes、/api/_metrics（内建自述 + app-shared 的 meta::routes）
        ["api", "info" | "routes" | "_metrics"] => true,
        _ => false,
    }
}

/// Host / Origin 的本地主机判定，与 `xorevia-panel::PanelGuard` 同源：
/// localhost、任意 IPv4 回环、IPv6 回环及 v4-mapped 回环允许，其余拒绝。
fn is_local_authority_host(host: &str) -> bool {
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    host.parse::<std::net::IpAddr>()
        .is_ok_and(|ip| xorevia::util::addr::normalize_mapped(ip).is_loopback())
}

/// 诊断端点只接受本地 Host。缺 Host 的内部派发与 PanelGuard 一样放行；
/// 浏览器请求始终带 Host，DNS rebinding 时该值仍保留攻击域名。
fn diagnostic_host_allowed(req: &Request) -> bool {
    let Some(raw) = req.headers().get_str("host") else {
        return true;
    };
    xorevia::util::addr::split_authority(raw.trim())
        .is_some_and(|authority| is_local_authority_host(authority.host))
}

/// Origin 必须是无路径的 http(s) authority，且主机为本地字面量。
/// 使用 `split_authority` 而不是按冒号切分，`http://[::1]` 无端口也能正确放行。
fn diagnostic_origin_allowed(req: &Request) -> bool {
    let Some(origin) = req.headers().get_str("origin") else {
        return true;
    };
    let Some((scheme, rest)) = origin.split_once("://") else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return false;
    }
    if rest.contains(['/', '?', '#', '@']) {
        return false;
    }
    xorevia::util::addr::split_authority(rest)
        .is_some_and(|authority| is_local_authority_host(authority.host))
}

/// 诊断端点守卫：非回环对端、非本地 Host 或跨站 Origin 一律 403。
///
/// 存活/就绪探针 `/api/health`、`/api/ready` **不在**名单里——K8s/LB 探针
/// 常来自非回环地址，必须保持公开。运维需要远程看指标时走 SSH 隧道或反代
/// （与面板同一纪律），而不是把内网拓扑暴露给任意公网对端。
pub async fn diagnostic_guard<S: Clone + Send + Sync + 'static>(
    req: Request,
    next: Next<'_, S>,
) -> Response {
    let decoded = req.uri().decoded_path();
    if is_diagnostic_path(decoded.as_ref()) {
        if !req.peer_ip().is_some_and(|ip| ip.is_loopback()) {
            let id = req
                .extensions()
                .get::<RequestIdValue>()
                .map(|v| v.0.clone())
                .unwrap_or_default();
            xorevia::telemetry::log(
                xorevia::Level::Info,
                "diagnostic-guard",
                &format!("拒绝非回环访问诊断端点 {} (rid={})", req.path(), id),
            );
            return AppError::Forbidden("诊断端点只允许本机回环地址访问；远程请用 SSH 隧道".into())
                .into_response();
        }
        if !diagnostic_host_allowed(&req) || !diagnostic_origin_allowed(&req) {
            let id = req
                .extensions()
                .get::<RequestIdValue>()
                .map(|v| v.0.clone())
                .unwrap_or_default();
            xorevia::telemetry::log(
                xorevia::Level::Info,
                "diagnostic-guard",
                &format!(
                    "拒绝非本地 Host/Origin 访问诊断端点 {} (rid={})",
                    req.path(),
                    id
                ),
            );
            return AppError::Forbidden(
                "诊断端点只接受本机 Host 与 Origin（DNS rebinding / 跨站防护）".into(),
            )
            .into_response();
        }
    }
    next.run(req).await
}

xorevia::middleware_fn!(DiagnosticGuard, diagnostic_guard);

#[cfg(test)]
mod tests {
    use super::*;
    use xorevia::http::{Body, HeaderMap, StatusCode};
    use xorevia::server::Dispatcher;

    fn req(path: &str, token: Option<&str>) -> Request {
        let mut h = HeaderMap::new();
        if let Some(t) = token {
            h.insert("x-admin-token", t);
        }
        Request::build(xorevia::Method::Get, path, h, Body::Empty).unwrap()
    }

    /// 通过 `App` + `Dispatcher` 跑完整链路（中间件 -> 路由 -> Handler）。
    /// `guard` 为 None = 未配置令牌的默认装配（fail-closed）。
    async fn run_with(
        guard: Option<Arc<dyn Middleware<AppState>>>,
        path: &str,
        token: Option<&str>,
    ) -> Response {
        let st = AppState::new();
        let app = App::with_state(st.clone())
            .use_middleware(guard.unwrap_or_else(AdminGuard::new))
            .get("/api/users", || async { Response::text("users") })
            .get("/api/admin/users", || async { Response::text("admin") });
        Dispatcher::dispatch(&app, req(path, token), st).await
    }

    async fn run(path: &str, token: Option<&str>) -> Response {
        run_with(None, path, token).await
    }

    #[tokio::test]
    async fn blocks_without_token() {
        assert_eq!(
            run("/api/admin/users", None).await.status(),
            StatusCode::FORBIDDEN
        );
    }

    #[tokio::test]
    async fn allows_with_injected_token() {
        let guard = AdminGuard::with_token("injected-token");
        let resp = run_with(Some(guard), "/api/admin/users", Some("injected-token")).await;
        assert_eq!(resp.status(), StatusCode::OK);
        match resp.body() {
            Body::Fixed(b) => assert_eq!(&b[..], b"admin"),
            _ => panic!("预期固定报体"),
        }
        // 注入的闸门下，错误令牌仍拒绝
        assert_eq!(
            run_with(
                Some(AdminGuard::with_token("injected-token")),
                "/api/admin/users",
                Some("nope")
            )
            .await
            .status(),
            StatusCode::FORBIDDEN
        );
    }

    /// 审计 M-3：无令牌配置时是 **fail-closed**——旧演示值 `secret`（曾写死在
    /// 源码里）也必须被拒绝，否则"读过源码 = 拿到管理口令"。
    #[tokio::test]
    async fn unconfigured_guard_rejects_even_the_old_demo_value() {
        assert_eq!(
            run("/api/admin/users", Some("secret")).await.status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            run("/api/admin/users", Some("")).await.status(),
            StatusCode::FORBIDDEN
        );
    }

    /// 空白令牌是装配错误：必须启动期 panic，不能静默退化成"谁都不放行/谁都放行"。
    #[test]
    #[should_panic(expected = "admin token must not be blank")]
    fn blank_injected_token_is_a_configuration_error() {
        let _ = AdminGuard::with_token("   ");
    }

    #[tokio::test]
    async fn other_paths_unaffected() {
        assert_eq!(run("/api/users", None).await.status(), StatusCode::OK);
    }

    /// [auth].token 的覆盖面必须与 `api::router_with` 注册的业务路由一致：
    /// 上传 / SSE / WS 当初漏在守卫之外，非回环部署下会裸奔。
    #[test]
    fn user_api_guard_covers_every_business_route() {
        for path in [
            "/api/users",
            "/api/user/1",
            "/api/user",
            "/api/upload",
            "/api/events",
            "/api/ws",
            "/api//users", // 空段变体：与路由树同口径
        ] {
            assert!(is_user_api_path(path), "{path} 必须在令牌闸保护范围内");
        }
        // 探针与诊断端点有自己的守卫，保持显式例外
        for path in [
            "/api",
            "/api/health",
            "/api/ready",
            "/api/info",
            "/api/routes",
            "/api/_metrics",
            "/api/panel/system/overview",
            "/api/mcp",
        ] {
            assert!(!is_user_api_path(path), "{path} 不应被用户 API 守卫覆盖");
        }
    }

    #[tokio::test]
    async fn wrong_token_is_rejected() {
        assert_eq!(
            run("/api/admin/users", Some("nope")).await.status(),
            StatusCode::FORBIDDEN
        );
    }

    #[tokio::test]
    async fn admin_guard_uses_the_decoded_path() {
        // 路由按解码路径匹配；令牌校验若只看原始 path，%61 就能绕过
        assert_eq!(
            run("/api/%61dmin/users", None).await.status(),
            StatusCode::FORBIDDEN
        );
    }

    #[test]
    fn diagnostic_path_matches_exactly_those_endpoints() {
        // 命中诊断端点
        for p in [
            "/api",
            "/api/",
            "/api/info",
            "/api/routes",
            "/api/_metrics",
            "/api/%69nfo", // 解码后 = /api/info
            "/api//info",  // 空段归一化
        ] {
            let decoded = xorevia::http::Request::build(
                xorevia::Method::Get,
                p,
                HeaderMap::new(),
                Body::Empty,
            )
            .unwrap()
            .uri()
            .decoded_path()
            .into_owned();
            assert!(is_diagnostic_path(&decoded), "{p} 应判为诊断端点");
        }
        // 关键：探针与业务路由不能误伤
        for p in [
            "/api/health",
            "/api/ready",
            "/api/users",
            "/api/info/extra",
            "/api/panel/system",
            "/",
        ] {
            assert!(!is_diagnostic_path(p), "{p} 不应判为诊断端点");
        }
    }

    /// 带指定对端地址跑诊断守卫链路。
    async fn run_diag(path: &str, peer: Option<&str>) -> Response {
        run_diag_with_headers(path, peer, &[]).await
    }

    async fn run_diag_with_headers(
        path: &str,
        peer: Option<&str>,
        headers: &[(&str, &str)],
    ) -> Response {
        let mut r = req(path, None);
        for (name, value) in headers {
            r.headers_mut().append(*name, *value);
        }
        if let Some(addr) = peer {
            r.set_remote_addr(addr.parse().unwrap());
        }
        let st = AppState::new();
        let app = App::with_state(st.clone())
            .use_middleware(DiagnosticGuard::new())
            .get("/api/info", || async { Response::text("info") })
            .get("/api/health", || async { Response::text("ok") });
        Dispatcher::dispatch(&app, r, st).await
    }

    #[tokio::test]
    async fn diagnostic_endpoint_rejects_non_loopback_and_missing_peer() {
        for peer in [None, Some("203.0.113.7:1234"), Some("10.0.0.5:8080")] {
            assert_eq!(
                run_diag("/api/info", peer).await.status(),
                StatusCode::FORBIDDEN,
                "诊断端点对端 {peer:?} 必须 403"
            );
        }
    }

    #[tokio::test]
    async fn diagnostic_endpoint_allows_loopback_and_keeps_health_public() {
        // 回环可访问诊断端点
        assert_eq!(
            run_diag("/api/info", Some("127.0.0.1:5000")).await.status(),
            StatusCode::OK
        );
        assert_eq!(
            run_diag("/api/info", Some("[::1]:5000")).await.status(),
            StatusCode::OK
        );
        // 探针端点对任意对端保持公开（K8s/LB 探针常来自非回环）
        assert_eq!(
            run_diag("/api/health", Some("203.0.113.7:1234"))
                .await
                .status(),
            StatusCode::OK
        );
    }

    #[tokio::test]
    async fn diagnostic_endpoint_rejects_rebinding_host_and_cross_site_origin() {
        for headers in [
            vec![("host", "evil.example")],
            vec![("host", "127.0.0.1.evil.example")],
            vec![
                ("host", "evil.example"),
                ("origin", "http://127.0.0.1:8080"),
            ],
            vec![("host", "127.0.0.1"), ("origin", "http://evil.example")],
            vec![("origin", "null")],
            vec![("origin", "http://[::1].evil.example")],
        ] {
            assert_eq!(
                run_diag_with_headers("/api/info", Some("127.0.0.1:5000"), &headers)
                    .await
                    .status(),
                StatusCode::FORBIDDEN,
                "诊断端点必须拒绝 Host/Origin: {headers:?}"
            );
        }
        for headers in [
            vec![("host", "localhost:8080")],
            vec![("host", "[::1]:8080")],
            vec![("host", "127.0.0.1"), ("origin", "http://[::1]")],
            vec![("origin", "https://localhost:8443")],
        ] {
            assert_eq!(
                run_diag_with_headers("/api/info", Some("127.0.0.1:5000"), &headers)
                    .await
                    .status(),
                StatusCode::OK,
                "本地 Host/Origin 应放行: {headers:?}"
            );
        }
    }

    async fn run_user(
        path: &str,
        peer: Option<&str>,
        configured: Option<&str>,
        presented: Option<&str>,
    ) -> Response {
        let mut r =
            Request::build(xorevia::Method::Get, path, HeaderMap::new(), Body::Empty).unwrap();
        if let Some(addr) = peer {
            r.set_remote_addr(addr.parse().unwrap());
        }
        if let Some(value) = presented {
            r.headers_mut().insert("authorization", value);
        }
        let st = AppState::new();
        let app = App::with_state(st.clone())
            .use_middleware(UserApiGuard::new(configured.map(Arc::from)))
            .get("/api/users", || async { Response::text("users") })
            .get("/api/user/{id}", || async { Response::text("user") });
        Dispatcher::dispatch(&app, r, st).await
    }

    #[tokio::test]
    async fn user_api_without_token_is_loopback_only() {
        for path in ["/api/users", "/api/user/1", "/api/%75sers", "/api//user/1"] {
            assert_eq!(
                run_user(path, Some("127.0.0.1:5000"), None, None)
                    .await
                    .status(),
                StatusCode::OK,
                "回环用户请求应放行: {path}"
            );
            for peer in [None, Some("203.0.113.7:1234")] {
                assert_eq!(
                    run_user(path, peer, None, None).await.status(),
                    StatusCode::FORBIDDEN,
                    "无令牌时非回环/缺对端必须拒绝: {path} {peer:?}"
                );
            }
        }
        assert_eq!(
            run_user("/api/health", Some("203.0.113.7:1234"), None, None)
                .await
                .status(),
            StatusCode::NOT_FOUND,
            "用户守卫不能误伤其他路径"
        );
    }

    /// 无令牌模式下，回环对端不再是免检通行证：被重绑到 127.0.0.1 的
    /// 外部域名（Host/Origin 非本地）必须 403，本机浏览器正常请求放行。
    #[tokio::test]
    async fn user_api_rejects_dns_rebinding_from_loopback() {
        let app_req = |host: &str, origin: Option<&str>| {
            let mut h = HeaderMap::new();
            h.insert("host", host);
            if let Some(o) = origin {
                h.insert("origin", o);
            }
            let mut r =
                Request::build(xorevia::Method::Get, "/api/users", h, Body::Empty).unwrap();
            r.set_remote_addr("127.0.0.1:5000".parse().unwrap());
            r
        };
        for (host, origin) in [
            ("evil.example:8080", Some("http://evil.example:8080")),
            ("evil.example:8080", None),
            ("xorevia.example:8080", None),
        ] {
            let st = AppState::new();
            let app = App::with_state(st.clone())
                .use_middleware(UserApiGuard::new(None))
                .get("/api/users", || async { Response::text("users") });
            let resp = Dispatcher::dispatch(&app, app_req(host, origin), st).await;
            assert_eq!(
                resp.status(),
                StatusCode::FORBIDDEN,
                "重绑/跨站 Host={host} Origin={origin:?} 必须拒绝"
            );
        }
        for (host, origin) in [
            ("localhost:8080", None),
            ("127.0.0.1:8080", Some("http://127.0.0.1:8080")),
            ("[::1]:8080", Some("http://[::1]:8080")),
        ] {
            let st = AppState::new();
            let app = App::with_state(st.clone())
                .use_middleware(UserApiGuard::new(None))
                .get("/api/users", || async { Response::text("users") });
            let resp = Dispatcher::dispatch(&app, app_req(host, origin), st).await;
            assert_eq!(resp.status(), StatusCode::OK, "本地 Host={host} 应放行");
        }
    }

    #[tokio::test]
    async fn user_api_with_token_requires_bearer_for_every_peer() {
        for peer in [Some("127.0.0.1:5000"), Some("203.0.113.7:1234")] {
            for presented in [None, Some("Basic t0k3n"), Some("Bearer wrong")] {
                let resp = run_user("/api/users", peer, Some("t0k3n"), presented).await;
                assert_eq!(
                    resp.status(),
                    StatusCode::UNAUTHORIZED,
                    "{peer:?} {presented:?}"
                );
                assert_eq!(
                    resp.headers().get("www-authenticate"),
                    Some(b"Bearer".as_slice())
                );
            }
            assert_eq!(
                run_user("/api/users", peer, Some("t0k3n"), Some("bearer t0k3n"))
                    .await
                    .status(),
                StatusCode::OK,
                "正确 Bearer 应允许业务 API: {peer:?}"
            );
        }
    }
}
