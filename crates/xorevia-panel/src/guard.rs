//! 运维面板 `/api/panel/**` 的访问闸门：**回环对端 → Host → Origin → 登录会话**。
//!
//! 面板能读整个文件系统、进程表与服务进程（见 13 C-29）：只要非回环地址可达，
//! 就等于把整台机器交给任何能连上端口的人。默认监听虽然已是回环，但一旦有人
//! 把 `listen` 改成 `0.0.0.0`，面板会跟着一起暴露——所以判定放在面板入口，
//! 而不是指望部署者记得。
//!
//! 五道闸，顺序即语义：
//!
//! 1. **回环对端**（永不放行非回环，登录了也不行）：用**直连对端**（`peer_ip`），
//!    不用 `client_ip`——后者在 `trust_proxy` 下取自 `X-Forwarded-For`，一个客户端
//!    自带的请求头就能把自己伪造成 `127.0.0.1`；先归一化 v4-mapped，双栈 socket 上
//!    本机 v4 客户端表现为 `::ffff:127.0.0.1`，不归一化会被判成"非回环"。
//! 2. **Host 白名单**（DNS rebinding）：`evil.com` 重绑到 `127.0.0.1` 之后直连对端
//!    仍是回环，只有 Host 头还留着真实域名。
//! 3. **Origin 校验**（CSRF）：浏览器跨站 `fetch` 必带 Origin；本机页面打回环端口
//!    则是 `http://localhost:PORT`。
//! 4. **登录会话**（[`crate::auth`]）：`HttpOnly` 会话 Cookie 必须命中一条未过期会话。
//!    这是取代旧"静态 Bearer 令牌"的那一道闸——见 `auth` 模块文档的取舍。
//! 5. **认证端点自我豁免**：`/api/panel/auth/**` 是"还没有会话"时唯一能用的入口
//!    （查状态 / 初始化管理员 / 登录 / 注销），因此只过前四道里的前三道。
//!
//! 用**解码后**的路径判前缀：路由也按解码路径匹配，否则 `/api/%70anel/**`
//! 会绕过闸门直达面板；且口径必须与路由树**完全一致**（按段、滤空段）——
//! 字面前缀匹配挡不住 `/api//panel/**`（守卫看不见、路由够得着）。
//!
//! 拿不到对端地址时**拒绝**（fail-closed）：嵌入版宿主绕过连接层直接派发请求时，
//! 不应因为"没有地址"反而变成无条件放行。
//!
//! 2026-11-11 随发行版合并从 `app-shared::middleware` 迁入本组件包；对 `S` 泛型
//! （面板不读业务状态），app 层与内嵌宿主用同一份实现。2026-11-28 把"Bearer 令牌"
//! 换成"账号 + 会话 Cookie"（`auth` 模块），闸门改为持有前缀 + Host 白名单。

use std::sync::Arc;

use xorevia_core::context::{BoxFuture, RequestIdValue};
use xorevia_core::error::AppError;
use xorevia_core::http::{IntoResponse, KnownHeader, Request, Response};
use xorevia_middleware::{Middleware, Next};
use xorevia_telemetry::{Level, log};

use crate::auth;

/// 路径是否落在 `prefix` 这个**段**之下(`/api/panelx` 不算 `/api/panel` 之下)。
///
/// 与路由树**同一口径**：先按 `/` 切段、滤掉空段，再逐段比较。对解码字符串做
/// 字面前缀匹配会被空段绕过——`/api//panel/files/read` 的字面前缀不落在
/// `/api/panel` 之下，守卫看不见它；而路由树把空段整个丢掉后照样命中面板路由。
/// "守卫看不见、路由够得着"等于整组面板接口对任意公网对端裸奔(零分配:两个
/// 迭代器逐段推进，每个请求都要走一遍)。
pub(crate) fn is_under(path: &str, prefix: &str) -> bool {
    let mut want = prefix.split('/').filter(|s| !s.is_empty());
    let mut got = path.split('/').filter(|s| !s.is_empty());
    loop {
        match (want.next(), got.next()) {
            // prefix 的段全部按序命中 → path 在 prefix 之下(允许更长)
            (None, _) => return true,
            // path 比 prefix 短，或对应段不同
            (Some(_), None) => return false,
            (Some(w), Some(g)) if w == g => continue,
            (Some(_), Some(_)) => return false,
        }
    }
}

/// 默认保护前缀：装配层把面板路由挂在 `/api/panel/**`。
pub const DEFAULT_PANEL_PREFIX: &str = "/api/panel";

/// 认证端点在面板前缀下的子路径（免会话检查）。
const AUTH_SUBPATH: &str = "auth";

/// 运维面板闸门：回环 + Host + Origin + 会话。
///
/// 不派生 `Debug`：会话令牌与白名单是安全配置，任何 `{:?}` 输出（日志、panic
/// 信息）都不该带它们（与 `xorevia-secure-link` 的签名密钥同一纪律）。
pub struct PanelGuard {
    /// 保护前缀（13 C-190，第八轮）：闸门与**实际挂载点**必须一致——
    /// 宿主把面板挂到别处时，硬编码 `/api/panel` 的闸门等于零闸门。
    /// 前缀按段比较（`is_under`），与路由树同口径。
    prefix: Arc<str>,
    /// `prefix` + `/auth`：这是闸门里唯一免会话的子树。
    auth_prefix: Arc<str>,
    /// 除本地字面量外**额外**允许的 Host/Origin（大小写不敏感，不含端口/方括号）。
    allowed_hosts: Arc<[Arc<str>]>,
}

impl PanelGuard {
    /// 具体构造（测试要探前缀推导，泛型包装拿不回具体类型）。
    fn policy(prefix: &str, allowed_hosts: Vec<String>) -> PanelGuard {
        let hosts: Vec<Arc<str>> = allowed_hosts
            .into_iter()
            .map(|h| Arc::from(h.trim().trim_matches(['[', ']'])))
            .collect();
        let prefix = prefix.trim_end_matches('/');
        PanelGuard {
            prefix: Arc::from(prefix),
            auth_prefix: Arc::from(format!("{prefix}/{AUTH_SUBPATH}")),
            allowed_hosts: hosts.into(),
        }
    }

    fn build<S: Clone + Send + Sync + 'static>(
        prefix: &str,
        allowed_hosts: Vec<String>,
    ) -> Arc<dyn Middleware<S>> {
        Arc::new(Self::policy(prefix, allowed_hosts))
    }

    /// 默认前缀 + 无额外 Host（只认本地字面量）。
    #[allow(clippy::new_ret_no_self)] // builder 统一返回中间件层。
    pub fn new<S: Clone + Send + Sync + 'static>() -> Arc<dyn Middleware<S>> {
        Self::build(DEFAULT_PANEL_PREFIX, Vec::new())
    }

    /// 完整策略：保护前缀 + 额外 Host 白名单（装配层用这个）。
    ///
    /// `prefix` 必须与面板路由的**实际挂载点**一致（13 C-190）：宿主自行
    /// 组装、把面板挂到 `/api/panel` 之外时，闸门前缀要跟着挂载点走——
    /// 前缀写错（或沿用了默认值而挂载点变了）等于零闸门。
    ///
    /// `allowed_hosts` 是"本机字面量之外"的补充，用于通过域名/同机反代访问面板的
    /// 部署；`[::1]` 这类带方括号的写法在这里剥掉，比较时用 `split_authority`
    /// 归一后的裸主机名。
    #[allow(clippy::new_ret_no_self)] // builder 统一返回中间件层。
    pub fn with_policy<S: Clone + Send + Sync + 'static>(
        prefix: &str,
        allowed_hosts: Vec<String>,
    ) -> Arc<dyn Middleware<S>> {
        let prefix = if prefix.trim().is_empty() {
            DEFAULT_PANEL_PREFIX
        } else {
            prefix
        };
        Self::build(prefix, allowed_hosts)
    }

    /// 校验主体：回环未过 → 403；会话缺失/失效 → 401（认证端点除外）。
    async fn check<S: Clone + Send + Sync + 'static>(
        &self,
        mut req: Request,
        next: Next<'_, S>,
    ) -> Response {
        let decoded = req.uri().decoded_path();
        if !is_under(decoded.as_ref(), &self.prefix) {
            return next.run(req).await;
        }
        // 闸 1:回环(永不放行非回环,登录了也不行——见模块文档)
        let loopback = req.peer_ip().is_some_and(|ip| ip.is_loopback());
        if !loopback {
            let id = request_id(&req);
            log(
                Level::Info,
                "panel-guard",
                &format!(
                    "拒绝非回环访问 {}(peer={:?}, rid={})",
                    req.path(),
                    req.remote_addr(),
                    id
                ),
            );
            return AppError::Forbidden(
                "运维面板只允许本机回环地址访问;远程请用 SSH 隧道,不要经反向代理对公网开放".into(),
            )
            .into_response();
        }
        // 闸 1.5:权威对端来自 PROXY protocol 头 → 一律拒绝。独立版在配置层
        // 禁止 [panel] 与 proxy_protocol 同开,但内嵌宿主没有那层校验;即便
        // 连接层已拒绝"自称回环"的 PROXY 头,这里仍按运行时事实 fail-closed,
        // 避免反代把运维端点间接暴露出去。
        if req
            .extensions()
            .get::<xorevia_core::context::ProxyProtocolPeer>()
            .is_some_and(|m| m.0)
        {
            let id = request_id(&req);
            log(
                Level::Info,
                "panel-guard",
                &format!("拒绝 PROXY 头改写的对端 {}(rid={})", req.path(), id),
            );
            return AppError::Forbidden(
                "运维面板不接受经 PROXY protocol 改写的对端;请关闭 proxy_protocol 或走 SSH 隧道"
                    .into(),
            )
            .into_response();
        }
        // 闸 2:Host 白名单。DNS rebinding 让浏览器把 evil.com 解析到 127.0.0.1,
        // 此时直连对端仍是回环——**只有 Host 头还留着真实域名**。
        // 没有 Host(HTTP/1.0 / 嵌入宿主内部派发)不算浏览器跨站路径,放行。
        if !host_allowed(req.headers(), &self.allowed_hosts) {
            let id = request_id(&req);
            log(
                Level::Info,
                "panel-guard",
                &format!("拒绝非本地 Host {}(rid={})", req.path(), id),
            );
            return AppError::Forbidden(
                "运维面板只接受本机 Host;通过域名访问请配 [panel].allowed_hosts".into(),
            )
            .into_response();
        }
        // 闸 3:Origin 校验(浏览器跨站 fetch 必带;挡普通 CSRF,不只是 DNS rebinding)。
        // Host 白名单只挡"Host=evil.com 的 rebind 变体";普通跨站 fetch 直接打
        // http://localhost:PORT,浏览器把 Host 置成 localhost(闸 2 放行)、Origin 置成
        // evil.com——没有这道闸,任意网页即可对面板做 CSRF。
        // 与 MCP 的 origin_is_local 同口径:非本地来源与 `null` 一律 403;
        // 显式配置的 allowed_hosts 同时作为 Origin 白名单(允许受控跨域前端)。
        if let Some(origin) = req.headers().get_str("origin").map(|v| v.into_owned())
            && !origin_allowed(
                &origin,
                req.headers().get_str(KnownHeader::Host.as_str()).as_deref(),
                &self.allowed_hosts,
            )
        {
            let id = request_id(&req);
            log(
                Level::Info,
                "panel-guard",
                &format!("拒绝跨站 Origin {}(rid={})", req.path(), id),
            );
            return AppError::Forbidden(
                "运维面板拒绝跨站 Origin（CSRF / DNS rebinding 防护）".into(),
            )
            .into_response();
        }
        // 闸 4:登录会话。认证端点自身免检——它们是"还没有会话"时唯一能用的入口,
        // 由 `auth` 处理器自己判断该回什么(未初始化 / 口令错 / 限速)。
        if !is_under(decoded.as_ref(), &self.auth_prefix) {
            let Some(user) = auth::session_user(&req) else {
                let id = request_id(&req);
                log(
                    Level::Info,
                    "panel-guard",
                    &format!("未登录 {}(rid={})", req.path(), id),
                );
                return AppError::Unauthorized("运维面板需要先登录".into()).into_response();
            };
            // 同一条请求的审计与 Handler 直接复用这次验证结果，不再查库。
            auth::remember_session_user(&mut req, user);
        }
        next.run(req).await
    }
}

fn request_id(req: &Request) -> String {
    req.extensions()
        .get::<RequestIdValue>()
        .map(|v| v.0.clone())
        .unwrap_or_default()
}

/// Host 头是否命中允许集:本地字面量(localhost / 127.0.0.0/8 / ::1)或显式白名单。
///
/// 这是 DNS rebinding 的主防线:浏览器不能伪造 Host,把 `evil.com` 重绑到
/// `127.0.0.1` 之后,请求的 Host 仍是 `evil.com`,而回环对端本身看不出异常。
/// 解析一律走 `split_authority`(裸 v6 拒绝、方括号剥掉、端口丢弃),
/// 任何解析不了的形态 fail-closed。
fn host_allowed(headers: &xorevia_core::http::HeaderMap, extra: &[Arc<str>]) -> bool {
    let Some(raw) = headers.get_str(KnownHeader::Host.as_str()) else {
        return true;
    };
    let Some(authority) = xorevia_core::util::addr::split_authority(raw.trim()) else {
        return false;
    };
    host_in_allowlist(authority.host, extra)
}

/// Host / Origin 里的 authority 是否命中允许集:本地字面量或显式白名单。
/// `host_allowed` 与 `origin_allowed` 共用同一口径,避免两道闸判定不一致。
fn host_in_allowlist(host: &str, extra: &[Arc<str>]) -> bool {
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    if let Ok(ip) = host.parse::<std::net::IpAddr>()
        && xorevia_core::util::addr::normalize_mapped(ip).is_loopback()
    {
        return true;
    }
    extra.iter().any(|h| h.eq_ignore_ascii_case(host))
}

/// Origin 是否指向本机(或显式白名单)。浏览器跨站 fetch 的 Origin 形如
/// `http://evil.com` / `null`;本机页面打回环端口则是 `http://localhost:PORT`。
/// 解析不了 / 非 http(s) scheme / `null` 一律 fail-closed。
fn origin_allowed(origin: &str, host_header: Option<&str>, extra: &[Arc<str>]) -> bool {
    let Some((scheme, authority)) = origin.split_once("://") else {
        return false; // 含 `null`
    };
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return false;
    }
    let Some(host_header) = host_header else {
        return false;
    };
    let hostport = authority.split('/').next().unwrap_or("");
    let Some(origin_authority) = xorevia_core::util::addr::split_authority(hostport) else {
        return false;
    };
    let Some(host_authority) = xorevia_core::util::addr::split_authority(host_header.trim()) else {
        return false;
    };
    origin_authority
        .host
        .eq_ignore_ascii_case(host_authority.host)
        && origin_authority.port == host_authority.port
        && host_in_allowlist(origin_authority.host, extra)
}

impl<S: Clone + Send + Sync + 'static> Middleware<S> for PanelGuard {
    fn handle<'a>(&'a self, req: Request, next: Next<'a, S>) -> BoxFuture<'a, Response> {
        Box::pin(self.check(req, next))
    }

    fn name(&self) -> &str {
        "PanelGuard"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc as StdArc;
    use xorevia_core::http::{Body, HeaderMap, Method, StatusCode};
    use xorevia_middleware::Endpoint;

    use crate::auth::COOKIE_NAME;
    use crate::auth::testing as auth_testing;

    /// 测试用终点:闸门放行后固定返回 200 文本。
    ///
    /// 2026-11-11 迁入组件包时改用裸 `Next` 链:原实现经门面 `App` + `Dispatcher`
    /// 跑完整链路,但组件包不允许依赖门面;闸门语义(loopback 判定 / fail-closed /
    /// 解码路径 / 会话)在裸链上完全等价,"未命中路由 404" 属路由层,由 e2e 覆盖。
    struct TextEndpoint;

    impl<S: Clone + Send + Sync + 'static> Endpoint<S> for TextEndpoint {
        fn call<'a>(&'a self, _req: Request, _state: &'a S) -> BoxFuture<'a, Response> {
            Box::pin(async move { Response::text("panel") })
        }
    }

    fn req_from(path: &str, peer: Option<&str>) -> Request {
        let mut r = Request::build(Method::Get, path, HeaderMap::new(), Body::Empty).unwrap();
        if let Some(addr) = peer {
            r.set_remote_addr(addr.parse().expect("对端地址"));
        }
        r
    }

    /// 带登录会话 Cookie 的请求（回环对端）。
    fn req_logged_in(path: &str, peer: Option<&str>) -> Request {
        let mut r = req_from(path, peer);
        r.headers_mut().insert(
            KnownHeader::Cookie.as_str(),
            format!("{COOKIE_NAME}={}", auth_testing::session()),
        );
        r
    }

    fn req_with_cookie(path: &str, peer: Option<&str>, cookie: &str) -> Request {
        let mut r = req_from(path, peer);
        r.headers_mut()
            .insert(KnownHeader::Cookie.as_str(), cookie.to_string());
        r
    }

    async fn run_with(guard: StdArc<dyn Middleware<()>>, req: Request) -> Response {
        let layers: Vec<StdArc<dyn Middleware<()>>> = vec![guard];
        Next::new(&layers, &(), &TextEndpoint).run(req).await
    }

    async fn run_panel(path: &str, peer: Option<&str>) -> Response {
        run_with(PanelGuard::new(), req_from(path, peer)).await
    }

    async fn run_panel_logged_in(path: &str, peer: Option<&str>) -> Response {
        run_with(PanelGuard::new(), req_logged_in(path, peer)).await
    }

    /// 13 C-190：宿主把面板挂到 `/api/panel` 之外时，闸门前缀必须跟着挂载点走。
    /// 前缀写错（沿用默认值而挂载点变了）等于零闸门。
    #[tokio::test]
    async fn guard_prefix_follows_the_actual_mount_point() {
        let guard = PanelGuard::with_policy("/ops/panel", Vec::new());
        // 自定义挂载点：公网对端必须被闸住
        assert_eq!(
            run_with(
                guard,
                req_from("/ops/panel/files/read", Some("203.0.113.8:5000"))
            )
            .await
            .status(),
            StatusCode::FORBIDDEN,
            "自定义前缀下的面板路径必须受闸"
        );
        // 默认前缀此刻**不**受这个实例闸（面板根本没挂在那里）：
        // 守卫放行到下游，由路由决定 404——而不是误闸别的路径
        let guard = PanelGuard::with_policy("/ops/panel", Vec::new());
        assert_eq!(
            run_with(
                guard,
                req_from("/api/panel/files/read", Some("203.0.113.8:5000"))
            )
            .await
            .status(),
            StatusCode::OK,
            "前缀之外的路径由路由处理，闸门不越权"
        );
    }

    #[tokio::test]
    async fn panel_rejects_a_proxy_protocol_rewritten_peer() {
        // 内嵌宿主没有 atlas 配置层的 [panel]/proxy_protocol 互斥校验：
        // 连接层即使拒绝了"自称回环"的 PROXY 头，只要对端来自 PROXY 头，
        // 运维端点就必须按运行时事实拒绝。
        let mut req = req_logged_in("/api/panel/files/read", Some("127.0.0.1:5000"));
        req.extensions_mut()
            .insert(xorevia_core::context::ProxyProtocolPeer(true));
        assert_eq!(
            run_with(PanelGuard::new(), req).await.status(),
            StatusCode::FORBIDDEN,
            "PROXY 头改写的对端不得访问面板"
        );
    }

    #[tokio::test]
    async fn panel_allows_loopback_v4() {
        let resp = run_panel_logged_in("/api/panel/x", Some("127.0.0.1:5000")).await;
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn panel_allows_ipv6_and_mapped_loopback() {
        for peer in ["[::1]:5000", "[::ffff:127.0.0.1]:5000"] {
            assert_eq!(
                run_panel_logged_in("/api/panel/x", Some(peer))
                    .await
                    .status(),
                StatusCode::OK,
                "回环对端 {peer} 应放行"
            );
        }
    }

    #[tokio::test]
    async fn panel_rejects_public_peer() {
        for path in ["/api/panel/x", "/api/panel", "/api/panel/"] {
            assert_eq!(
                run_panel(path, Some("203.0.113.7:5000")).await.status(),
                StatusCode::FORBIDDEN,
                "非回环访问 {path} 必须拒绝"
            );
        }
    }

    #[tokio::test]
    async fn foreign_host_is_rejected_from_loopback() {
        // DNS rebinding:浏览器把 evil.example 解析到 127.0.0.1 后,直连对端是回环
        // ——只有 Host 头还带着真实域名,这是唯一还能看出来的信号。
        let mut req = req_logged_in("/api/panel/x", Some("127.0.0.1:5000"));
        req.headers_mut()
            .insert(KnownHeader::Host.as_str(), "evil.example");
        assert_eq!(
            run_with(PanelGuard::new(), req).await.status(),
            StatusCode::FORBIDDEN,
            "非本地 Host 必须拒绝"
        );

        // 本地 Host 的常见形态都要放行(带端口 / v6 / 裸 localhost)
        for host in [
            "127.0.0.1:8080",
            "localhost:8080",
            "[::1]:8080",
            "localhost",
        ] {
            let mut req = req_logged_in("/api/panel/x", Some("127.0.0.1:5000"));
            req.headers_mut().insert(KnownHeader::Host.as_str(), host);
            assert_eq!(
                run_with(PanelGuard::new(), req).await.status(),
                StatusCode::OK,
                "本地 Host {host} 应放行"
            );
        }

        // 没有 Host(HTTP/1.0 / 嵌入宿主内部派发)不是浏览器跨站路径,保持兼容
        assert_eq!(
            run_panel_logged_in("/api/panel/x", Some("127.0.0.1:5000"))
                .await
                .status(),
            StatusCode::OK
        );
    }

    #[tokio::test]
    async fn cross_site_origin_is_rejected_even_from_loopback() {
        // 普通跨站 fetch 不打 DNS rebinding:浏览器把 Host 置成 localhost(闸 2 放行),
        // 但 Origin 是 evil.example。只有回环 + Host 两道闸时,任意网页即可 CSRF
        // 面板文件读写(会话 Cookie 会随请求一起带上)。修前必红。
        for bad in [
            "http://evil.example",
            "https://evil.example:8443",
            "null",
            "http://127.0.0.1.evil.example",
            "http://2130706433",
        ] {
            let mut req = req_logged_in("/api/panel/files/write", Some("127.0.0.1:5000"));
            req.headers_mut()
                .insert(KnownHeader::Host.as_str(), "localhost:8080");
            req.headers_mut().insert("origin", bad);
            assert_eq!(
                run_with(PanelGuard::new(), req).await.status(),
                StatusCode::FORBIDDEN,
                "跨站 Origin {bad} 必须拒绝"
            );
        }

        // 本地来源必须与 Host 的 scheme 无关、host/port 完全一致。
        for (ok, host) in [
            ("http://localhost:8080", "localhost:8080"),
            ("http://127.0.0.1:8080", "127.0.0.1:8080"),
            ("http://[::1]:3000", "[::1]:3000"),
            ("https://localhost", "localhost"),
        ] {
            let mut req = req_logged_in("/api/panel/x", Some("127.0.0.1:5000"));
            req.headers_mut().insert(KnownHeader::Host.as_str(), host);
            req.headers_mut().insert("origin", ok);
            assert_eq!(
                run_with(PanelGuard::new(), req).await.status(),
                StatusCode::OK,
                "本地 Origin {ok} 应放行"
            );
        }

        // 同主机不同端口也是跨源：Strict Cookie 不按端口隔离，必须显式拒绝。
        let mut req = req_logged_in("/api/panel/files/write", Some("127.0.0.1:5000"));
        req.headers_mut()
            .insert(KnownHeader::Host.as_str(), "localhost:8080");
        req.headers_mut().insert("origin", "http://localhost:3000");
        assert_eq!(
            run_with(PanelGuard::new(), req).await.status(),
            StatusCode::FORBIDDEN
        );

        // 不带 Origin 的非浏览器客户端(SSH 隧道/curl)保持兼容
        assert_eq!(
            run_panel_logged_in("/api/panel/x", Some("127.0.0.1:5000"))
                .await
                .status(),
            StatusCode::OK
        );
    }

    #[tokio::test]
    async fn allowed_hosts_extends_origin_list_too() {
        // allowed_hosts 同时作为 Origin 白名单,允许受控跨域前端
        let guard = PanelGuard::with_policy(DEFAULT_PANEL_PREFIX, vec!["panel.example.com".into()]);
        let mut req = req_logged_in("/api/panel/x", Some("127.0.0.1:5000"));
        req.headers_mut()
            .insert(KnownHeader::Host.as_str(), "panel.example.com");
        req.headers_mut()
            .insert("origin", "https://panel.example.com");
        assert_eq!(
            run_with(guard, req).await.status(),
            StatusCode::OK,
            "白名单域名的 Origin 应放行"
        );
    }

    #[tokio::test]
    async fn allowed_hosts_extends_the_default_list() {
        // 通过域名/同机反代访问面板的部署必须显式放行,不能靠"猜"。
        let guard = PanelGuard::with_policy(
            DEFAULT_PANEL_PREFIX,
            vec!["panel.example.com".into(), "[::1]".into()],
        );
        let mut req = req_logged_in("/api/panel/x", Some("127.0.0.1:5000"));
        req.headers_mut()
            .insert(KnownHeader::Host.as_str(), "panel.example.com");
        assert_eq!(
            run_with(guard.clone(), req).await.status(),
            StatusCode::OK,
            "白名单内的域名应放行"
        );

        let mut req = req_logged_in("/api/panel/x", Some("127.0.0.1:5000"));
        req.headers_mut()
            .insert(KnownHeader::Host.as_str(), "other.example.com");
        assert_eq!(
            run_with(guard, req).await.status(),
            StatusCode::FORBIDDEN,
            "白名单外的域名仍拒绝"
        );
    }

    #[tokio::test]
    async fn empty_segment_cannot_bypass_the_guard() {
        // 守卫与路由树必须同口径：路由按段匹配(空段被丢弃)，
        // 字面前缀匹配会把这些形态判成"非面板路径"直接放行——
        // 而路由树照样命中面板路由，整组接口对公网裸奔
        for path in [
            "/api//panel/files/read",
            "/api//panel",
            "/api///panel/x",
            "/api/panel//files",
            "//api/panel/x",
        ] {
            assert_eq!(
                run_panel(path, Some("203.0.113.7:5000")).await.status(),
                StatusCode::FORBIDDEN,
                "空段变体 {path} 不能绕过闸门"
            );
        }
    }

    #[tokio::test]
    async fn panel_rejects_when_peer_is_unknown() {
        // 连接层没注入对端地址时必须 fail-closed,不能把"判不了"当成"放行"
        assert_eq!(
            run_panel("/api/panel/x", None).await.status(),
            StatusCode::FORBIDDEN
        );
    }

    #[tokio::test]
    async fn panel_guard_uses_the_decoded_path() {
        // 路由按解码路径匹配;闸门若只看原始 path,%70 就是一张通行证
        assert_eq!(
            run_panel("/api/%70anel/x", Some("203.0.113.7:5000"))
                .await
                .status(),
            StatusCode::FORBIDDEN
        );
    }

    #[tokio::test]
    async fn panel_guard_does_not_touch_other_paths() {
        assert_eq!(
            run_panel("/api/users", Some("203.0.113.7:5000"))
                .await
                .status(),
            StatusCode::OK
        );
        // 前缀相近但不是面板:闸门不能误伤(是否 404 由路由层决定,e2e 覆盖)
        assert_eq!(
            run_panel("/api/panelx", Some("203.0.113.7:5000"))
                .await
                .status(),
            StatusCode::OK
        );
    }

    // ---- 会话层(2026-11-28):回环之后的最后一道闸 ----

    #[tokio::test]
    async fn loopback_without_session_is_401() {
        let resp = run_panel("/api/panel/x", Some("127.0.0.1:5000")).await;
        assert_eq!(
            resp.status(),
            StatusCode::UNAUTHORIZED,
            "回环但没有会话必须 401（登录页据此弹出来）"
        );
    }

    #[tokio::test]
    async fn malformed_or_unknown_cookie_is_401() {
        for cookie in [
            "xorevia_session=".to_string(),
            "xorevia_session=deadbeef".to_string(),
            "other=1".to_string(),
            "xorevia_session".to_string(),
        ] {
            assert_eq!(
                run_with(
                    PanelGuard::new(),
                    req_with_cookie("/api/panel/x", Some("127.0.0.1:5000"), &cookie)
                )
                .await
                .status(),
                StatusCode::UNAUTHORIZED,
                "{cookie:?} 必须 401"
            );
        }
    }

    #[tokio::test]
    async fn valid_session_passes_loopback() {
        assert_eq!(
            run_panel_logged_in("/api/panel/x", Some("127.0.0.1:5000"))
                .await
                .status(),
            StatusCode::OK
        );
    }

    struct CachedUserEndpoint;

    impl Endpoint<()> for CachedUserEndpoint {
        fn call<'a>(&'a self, req: Request, _state: &'a ()) -> BoxFuture<'a, Response> {
            assert!(
                req.extensions()
                    .get::<auth::VerifiedPanelUser>()
                    .is_some(),
                "守卫必须把已验证用户传给下游，审计才能复用同一次查询"
            );
            Box::pin(async move { Response::text("ok") })
        }
    }

    #[tokio::test]
    async fn valid_session_is_memoized_for_downstream_audit() {
        let guard = PanelGuard::new();
        let layers: Vec<StdArc<dyn Middleware<()>>> = vec![guard];
        let req = req_logged_in("/api/panel/files/write", Some("127.0.0.1:5000"));
        let resp = Next::new(&layers, &(), &CachedUserEndpoint)
            .run(req)
            .await;
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn valid_session_on_public_peer_is_still_403() {
        // 会话是闸门不是"远程访问许可":先答对回环,再看会话
        assert_eq!(
            run_panel_logged_in("/api/panel/x", Some("203.0.113.7:5000"))
                .await
                .status(),
            StatusCode::FORBIDDEN
        );
    }

    #[tokio::test]
    async fn auth_endpoints_are_reachable_without_a_session() {
        // 这正是"首次打开"要能走通的那条路:没有会话,但状态/登录/初始化可用
        for path in [
            "/api/panel/auth/status",
            "/api/panel/auth/login",
            "/api/panel/auth/setup",
            "/api/panel/auth/logout",
        ] {
            assert_eq!(
                run_panel(path, Some("127.0.0.1:5000")).await.status(),
                StatusCode::OK,
                "{path} 不能要求会话"
            );
        }
    }

    #[tokio::test]
    async fn auth_endpoints_still_require_loopback() {
        // 免会话 ≠ 免回环:公网对端打认证端点照样 403
        assert_eq!(
            run_panel("/api/panel/auth/login", Some("203.0.113.7:5000"))
                .await
                .status(),
            StatusCode::FORBIDDEN
        );
    }

    #[tokio::test]
    async fn session_gate_uses_the_decoded_path_too() {
        // 解码路径进面板的请求同样要带会话
        assert_eq!(
            run_panel("/api/%70anel/x", Some("127.0.0.1:5000"))
                .await
                .status(),
            StatusCode::UNAUTHORIZED
        );
    }

    #[test]
    fn auth_prefix_is_derived_from_the_mount_point() {
        let g = PanelGuard::policy("/ops/panel/", Vec::new());
        assert_eq!(g.prefix.as_ref(), "/ops/panel");
        assert_eq!(g.auth_prefix.as_ref(), "/ops/panel/auth");
        assert!(is_under("/ops/panel/auth/login", &g.auth_prefix));
        assert!(!is_under("/ops/panel/files", &g.auth_prefix));
        // 默认前缀同样成立，且尾斜杠不会产出双斜杠
        let g = PanelGuard::policy(DEFAULT_PANEL_PREFIX, Vec::new());
        assert_eq!(g.auth_prefix.as_ref(), "/api/panel/auth");
        assert!(is_under("/api/panel/auth/status", &g.auth_prefix));
        assert!(!is_under("/api/panel/authz", &g.auth_prefix));
    }
}
