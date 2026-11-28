//! CORS 中间件：预检短路 + 响应头写入，`Vary` 处理正确以支持多源白名单。

use std::sync::Arc;

use xorevia_core::context::BoxFuture;
use xorevia_core::http::headers::{HeaderMap, KnownHeader};
use xorevia_core::http::{Method, Request, Response, StatusCode};
use xorevia_middleware::{Middleware, Next};
use xorevia_telemetry as telemetry;

/// 敏感/守卫面路径判定，口径与路由树 / PanelGuard 一致：按 `/` 切段、滤掉空段后逐段比较。
/// 诊断、面板与 MCP 不参与 CORS：访问控制由各自守卫负责，浏览器跨站读取由同源策略拦截。
fn is_admin_path(path: &str) -> bool {
    fn under(path: &str, prefix: &str) -> bool {
        let mut want = prefix.split('/').filter(|s| !s.is_empty());
        let mut got = path.split('/').filter(|s| !s.is_empty());
        loop {
            match (want.next(), got.next()) {
                (None, _) => return true,
                (Some(_), None) => return false,
                (Some(w), Some(g)) if w == g => continue,
                _ => return false,
            }
        }
    }
    let mut segments = path.split('/').filter(|s| !s.is_empty());
    let diagnostic = matches!(
        (segments.next(), segments.next(), segments.next()),
        (Some("api"), None, None) | (Some("api"), Some("info" | "routes" | "_metrics"), None)
    );
    under(path, "/api/panel") || under(path, "/api/mcp") || diagnostic
}

/// 允许来源策略。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AllowOrigin {
    /// 任意来源（`*`，与凭证互斥）
    Any,
    /// 精确白名单
    List(Vec<String>),
    /// 后缀匹配白名单（如 `.example.com`）
    Suffix(Vec<String>),
}

/// CORS 策略。
#[derive(Clone, Debug)]
pub struct Cors {
    origin: AllowOrigin,
    methods: Vec<&'static str>,
    headers: Vec<String>,
    expose: Vec<String>,
    max_age_secs: u32,
    credentials: bool,
}

impl Default for Cors {
    fn default() -> Cors {
        Cors {
            // 安全默认：不声明任何跨域来源。需要公开 API 时必须显式选择 Any，
            // 生产业务应使用 List；面板/MCP/诊断路径即使显式 Any 也不会写 CORS 头。
            origin: AllowOrigin::List(Vec::new()),
            methods: vec!["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
            headers: Vec::new(),
            expose: vec![],
            max_age_secs: 600,
            credentials: false,
        }
    }
}

impl Cors {
    /// 全放开（仅用于明确需要公开跨域的开发/公开 API；不允许携带凭证）。
    pub fn permissive<S: Clone + Send + Sync + 'static>() -> Arc<dyn Middleware<S>> {
        Arc::new(Cors::builder().origin(AllowOrigin::Any))
    }

    /// 指定白名单 + 凭证（生产环境推荐）。
    pub fn restricted<S: Clone + Send + Sync + 'static>(
        origins: &[&str],
    ) -> Arc<dyn Middleware<S>> {
        Arc::new(
            Cors::builder()
                .origin(AllowOrigin::List(
                    origins.iter().map(|s| s.to_string()).collect(),
                ))
                .credentials(true),
        )
    }

    pub fn builder() -> Cors {
        Cors::default()
    }

    pub fn origin(mut self, allow: AllowOrigin) -> Cors {
        self.origin = match allow {
            // 携带凭证时禁止通配，回退为"仅反射匹配源"
            AllowOrigin::Any if self.credentials => AllowOrigin::List(Vec::new()),
            other => other,
        };
        self
    }

    pub fn methods(mut self, methods: &[&'static str]) -> Cors {
        self.methods = methods.to_vec();
        self
    }

    pub fn headers(mut self, headers: &[&str]) -> Cors {
        self.headers = headers.iter().map(|s| s.to_string()).collect();
        self
    }

    pub fn expose_headers(mut self, headers: &[&str]) -> Cors {
        self.expose = headers.iter().map(|s| s.to_string()).collect();
        self
    }

    pub fn max_age(mut self, secs: u32) -> Cors {
        self.max_age_secs = secs;
        self
    }

    pub fn credentials(mut self, yes: bool) -> Cors {
        self.credentials = yes;
        self.enforce_credentials_invariant()
    }

    /// 不变量：`Access-Control-Allow-Origin: *` 与 `Allow-Credentials: true` 不得共存
    /// （浏览器会直接拒绝），因此开启凭证时若为通配则退化为空白名单（必须显式列出源）。
    fn enforce_credentials_invariant(mut self) -> Cors {
        if self.credentials && matches!(self.origin, AllowOrigin::Any) {
            self.origin = AllowOrigin::List(Vec::new());
        }
        self
    }

    /// 判断来源是否被允许，返回应当写入的 `Access-Control-Allow-Origin` 值。
    pub fn allow_for(&self, origin: &str) -> Option<String> {
        match &self.origin {
            AllowOrigin::Any if !self.credentials => Some("*".to_string()),
            AllowOrigin::Any => None,
            // 允许 "null"（file:// 或沙箱 iframe）需显式列出，故不特殊处理。
            AllowOrigin::List(list) => list.iter().find(|o| o.as_str() == origin).cloned(),
            AllowOrigin::Suffix(list) => list
                .iter()
                .find(|suf| {
                    origin_host(origin).is_some_and(|host| {
                        let suf = suf.trim_start_matches('.');
                        host == suf || host.ends_with(&format!(".{suf}"))
                    })
                })
                .map(|_| origin.to_string()),
        }
    }

    fn write_cors_headers(&self, origin: &str, allowed: &str, out: &mut HeaderMap) {
        out.insert(
            xorevia_core::http::headers::HeaderName::from("Access-Control-Allow-Origin"),
            allowed,
        );
        if allowed != "*" {
            // 反射具体源时必须声明 Vary: Origin
            out.append(KnownHeader::Vary, "Origin");
        }
        if self.credentials {
            out.insert(
                xorevia_core::http::headers::HeaderName::from("Access-Control-Allow-Credentials"),
                "true",
            );
        }
        let _ = origin;
    }

    /// 预检响应是否应携带凭证头（供测试与业务自定义）。
    pub fn allows_credentials(&self) -> bool {
        self.credentials
    }

    /// 转为已擦除的中间件（链式注册用）。
    pub fn into_layer<S: Clone + Send + Sync + 'static>(self) -> Arc<dyn Middleware<S>> {
        Arc::new(self)
    }
}

/// 从 origin（`scheme://host[:port]`，v6 为 `scheme://[::1]:port`）取出 host。
///
/// 不能再用 `split(':')`：那会把 `https://[::1]:8443` 切成 `"["`，
/// 于是所有 IPv6 来源的后缀白名单静默失效。IPv6 返回**带方括号**的形式，
/// 与浏览器发来的 `Origin` 字面一致，白名单里怎么写都能对上。
fn origin_host(origin: &str) -> Option<String> {
    let (scheme, rest) = origin.split_once("://")?;
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return None;
    }
    // 浏览器 Origin 只有 scheme + authority；路径、userinfo、query/fragment
    // 都不是合法 Origin，不能拿来做后缀白名单判定。
    if rest.contains(['/', '?', '#', '@']) {
        return None;
    }
    let a = xorevia_core::util::addr::split_authority(rest)?;
    Some(if a.bracketed {
        format!("[{}]", a.host)
    } else {
        a.host.to_string()
    })
}

impl<S> Middleware<S> for Cors
where
    S: Clone + Send + Sync + 'static,
{
    fn handle<'a>(&'a self, req: Request, next: Next<'a, S>) -> BoxFuture<'a, Response> {
        std::boxed::Box::pin(async move {
            // 管理面不参与 CORS（2026-11-17 审计残余项）：`/api/panel/**` 与
            // `/api/mcp` 是本机运维/AI 操作面，安全性由各自的回环 + Host + Origin
            // 闸负责，不靠 CORS。若给它们写 `Access-Control-Allow-Origin: *`，
            // 跨站页面就能读回 `files/read` 等敏感响应（写路径虽有 Origin 闸挡住，
            // 读路径此前只剩 Host 白名单这一道）。这里对管理面直接透传、不写任何
            // CORS 头：同源 curl / SSH 隧道照常工作，浏览器跨站读取会被同源策略拦下。
            // 用解码后的路径按段匹配，口径与路由树/PanelGuard 一致（`/api//panel` 也算命中）。
            let is_admin = is_admin_path(req.uri().decoded_path().as_ref());
            if is_admin {
                return next.run(req).await;
            }

            let origin = req
                .headers()
                .get(KnownHeader::Origin)
                .and_then(|v| std::str::from_utf8(v).ok())
                .map(|s| s.to_string());
            let Some(origin) = origin else {
                // 非 CORS 请求（同源、curl、服务端调用）：原样放行
                return next.run(req).await;
            };
            let allowed = self.allow_for(&origin);

            // 预检请求
            let is_preflight = *req.method() == Method::Options
                && req
                    .headers()
                    .contains(xorevia_core::http::headers::HeaderName::from(
                        "Access-Control-Request-Method",
                    ));
            if is_preflight {
                let mut resp = Response::builder().status(StatusCode::NO_CONTENT).finish();
                match allowed {
                    Some(a) => {
                        self.write_cors_headers(&origin, &a, resp.headers_mut());
                        resp.headers_mut().insert(
                            xorevia_core::http::headers::HeaderName::from(
                                "Access-Control-Allow-Methods",
                            ),
                            self.methods.join(", "),
                        );
                        if !self.headers.is_empty() {
                            let requested = req
                                .headers()
                                .get(xorevia_core::http::headers::HeaderName::from(
                                    "Access-Control-Request-Headers",
                                ))
                                .and_then(|v| std::str::from_utf8(v).ok())
                                .map(|s| s.to_string());
                            let value = match requested {
                                // 未配置白名单时反射请求头（宽松模式）
                                Some(r) if self.headers.is_empty() => r,
                                _ => self.headers.join(", "),
                            };
                            resp.headers_mut().insert(
                                xorevia_core::http::headers::HeaderName::from(
                                    "Access-Control-Allow-Headers",
                                ),
                                value,
                            );
                        } else if let Some(r) = req
                            .headers()
                            .get(xorevia_core::http::headers::HeaderName::from(
                                "Access-Control-Request-Headers",
                            ))
                            .and_then(|v| std::str::from_utf8(v).ok())
                        {
                            resp.headers_mut().insert(
                                xorevia_core::http::headers::HeaderName::from(
                                    "Access-Control-Allow-Headers",
                                ),
                                r,
                            );
                        }
                        resp.headers_mut().insert(
                            xorevia_core::http::headers::HeaderName::from("Access-Control-Max-Age"),
                            self.max_age_secs.to_string(),
                        );
                    }
                    None => {
                        // 源不在白名单：返回 204 但不带 CORS 头，由浏览器拦截
                        telemetry::debug("cors", &format!("拒绝预检来源 {origin}"));
                    }
                }
                return resp;
            }

            let mut resp = next.run(req).await;
            if let Some(a) = allowed {
                self.write_cors_headers(&origin, &a, resp.headers_mut());
                if !self.expose.is_empty() {
                    resp.headers_mut().insert(
                        xorevia_core::http::headers::HeaderName::from("Access-Control-Expose-Headers"),
                        self.expose.join(", "),
                    );
                }
            }
            resp
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use xorevia_middleware::Endpoint;
    #[derive(Clone)]
    struct St;

    struct Ep;
    impl Endpoint<St> for Ep {
        fn call<'a>(&'a self, _req: Request, _state: &'a St) -> BoxFuture<'a, Response> {
            std::boxed::Box::pin(async { Response::text("data") })
        }
    }

    const ACO: &str = "Access-Control-Allow-Origin";
    const ACAM: &str = "Access-Control-Allow-Methods";
    const ACAH: &str = "Access-Control-Allow-Headers";
    const ACC: &str = "Access-Control-Allow-Credentials";
    const ACMA: &str = "Access-Control-Max-Age";

    fn request(method: Method, headers: &[(&str, &str)]) -> Request {
        request_at(method, "/api/data", headers)
    }

    fn request_at(method: Method, path: &str, headers: &[(&str, &str)]) -> Request {
        let mut map = HeaderMap::new();
        for (k, v) in headers {
            map.append(*k, *v);
        }
        Request::build(method, path, map, xorevia_core::http::Body::Empty).unwrap()
    }

    async fn run(cors: Cors, req: Request) -> Response {
        let layer: Arc<dyn Middleware<St>> = Arc::new(cors);
        Next::new(&[layer], &St, &Ep).run(req).await
    }

    #[tokio::test]
    async fn non_cors_request_untouched() {
        let resp = run(Cors::default(), request(Method::Get, &[])).await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.headers().get(ACO), None);
    }

    #[tokio::test]
    async fn wildcard_origin_reflects_star_only_when_explicit() {
        let resp = run(
            Cors::builder().origin(AllowOrigin::Any),
            request(Method::Get, &[("Origin", "https://evil.example")]),
        )
        .await;
        assert_eq!(resp.headers().get(ACO), Some(b"*".as_slice()));
        // 通配无需 Vary
        assert_eq!(resp.headers().get(KnownHeader::Vary), None);

        let default = run(
            Cors::default(),
            request(Method::Get, &[("Origin", "https://evil.example")]),
        )
        .await;
        assert_eq!(default.headers().get(ACO), None, "默认不得开放跨域");
    }

    #[tokio::test]
    async fn listed_origin_reflected_with_vary() {
        let cors = Cors::builder().origin(AllowOrigin::List(vec!["https://app.local".to_string()]));
        let resp = run(
            cors,
            request(Method::Get, &[("Origin", "https://app.local")]),
        )
        .await;
        assert_eq!(
            resp.headers().get(ACO),
            Some(b"https://app.local".as_slice())
        );
        assert_eq!(
            resp.headers().get(KnownHeader::Vary),
            Some(b"Origin".as_slice())
        );
    }

    #[tokio::test]
    async fn unlisted_origin_gets_no_cors_headers() {
        let cors = Cors::builder().origin(AllowOrigin::List(vec!["https://app.local".to_string()]));
        let resp = run(cors, request(Method::Get, &[("Origin", "https://other")])).await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.headers().get(ACO), None);
    }

    #[tokio::test]
    async fn suffix_match_covers_subdomains() {
        let cors = Cors::builder().origin(AllowOrigin::Suffix(vec!["example.com".to_string()]));
        for origin in [
            "https://a.example.com",
            "https://deep.b.example.com",
            "https://example.com",
        ] {
            let resp = run(cors.clone(), request(Method::Get, &[("Origin", origin)])).await;
            assert_eq!(
                resp.headers().get(ACO),
                Some(origin.as_bytes()),
                "{origin} 应被允许"
            );
        }
        let resp = run(
            cors,
            request(Method::Get, &[("Origin", "https://evil-example.com")]),
        )
        .await;
        assert_eq!(resp.headers().get(ACO), None);
    }

    #[tokio::test]
    async fn ipv6_origin_is_not_cut_at_its_first_colon() {
        // 旧实现用 split(':') 取 host，`https://[::1]:8443` 会被切成 "["，
        // 于是任何 IPv6 来源都再也对不上白名单
        assert_eq!(origin_host("https://[::1]:8443").as_deref(), Some("[::1]"));
        assert_eq!(
            origin_host("http://[2001:db8::7]").as_deref(),
            Some("[2001:db8::7]")
        );
        assert_eq!(
            origin_host("https://a.example.com:8443").as_deref(),
            Some("a.example.com")
        );
        // 无 scheme 或带路径的怪值不是合法 Origin，后缀匹配必须 fail-closed
        assert_eq!(origin_host("weird-origin"), None);
        assert_eq!(origin_host("example.com/path"), None);
        assert_eq!(origin_host("https://user@example.com"), None);

        let cors =
            Cors::builder().origin(AllowOrigin::List(vec!["https://[::1]:8443".to_string()]));
        let resp = run(
            cors.clone(),
            request(Method::Get, &[("Origin", "https://[::1]:8443")]),
        )
        .await;
        assert_eq!(
            resp.headers().get(ACO),
            Some("https://[::1]:8443".as_bytes()),
            "精确白名单里的 IPv6 来源必须能命中"
        );

        let suffix = Cors::builder().origin(AllowOrigin::Suffix(vec!["[::1]".to_string()]));
        let resp = run(
            suffix,
            request(Method::Get, &[("Origin", "https://[::1]:9443")]),
        )
        .await;
        assert_eq!(
            resp.headers().get(ACO),
            Some("https://[::1]:9443".as_bytes()),
            "按方括号主机做后缀匹配时要无视端口"
        );
    }

    #[tokio::test]
    async fn preflight_short_circuits_with_allow_headers() {
        let cors = Cors::builder()
            .origin(AllowOrigin::List(vec!["https://app.local".to_string()]))
            .methods(&["GET", "POST"])
            .headers(&["content-type", "x-token"])
            .max_age(120);
        let req = request(
            Method::Options,
            &[
                ("Origin", "https://app.local"),
                ("Access-Control-Request-Method", "POST"),
                ("Access-Control-Request-Headers", "x-token"),
            ],
        );
        let resp = run(cors, req).await;
        assert_eq!(resp.status(), StatusCode::NO_CONTENT);
        assert_eq!(
            resp.headers().get(ACO),
            Some(b"https://app.local".as_slice())
        );
        assert_eq!(resp.headers().get(ACAM), Some(b"GET, POST".as_slice()));
        assert_eq!(
            resp.headers().get(ACAH),
            Some(b"content-type, x-token".as_slice())
        );
        assert_eq!(resp.headers().get(ACMA), Some(b"120".as_slice()));
    }

    #[tokio::test]
    async fn preflight_reflects_requested_headers_when_policy_empty() {
        let req = request(
            Method::Options,
            &[
                ("Origin", "https://app.local"),
                ("Access-Control-Request-Method", "PUT"),
                ("Access-Control-Request-Headers", "x-custom, x-other"),
            ],
        );
        let cors = Cors::builder().origin(AllowOrigin::List(vec!["https://app.local".to_string()]));
        let resp = run(cors, req).await;
        assert_eq!(
            resp.headers().get(ACAH),
            Some(b"x-custom, x-other".as_slice())
        );
    }

    #[tokio::test]
    async fn credentials_and_wildcard_are_mutually_exclusive() {
        // 先显式设通配再开凭证：origin 退化为空白名单，任何源都不被允许
        let cors = Cors::builder().origin(AllowOrigin::Any).credentials(true);
        assert_eq!(cors.allow_for("https://x"), None);
        let resp = run(cors, request(Method::Get, &[("Origin", "https://x")])).await;
        assert_eq!(resp.headers().get(ACO), None);
        // 显式白名单 + 凭证：写入 Allow-Credentials
        let cors2 = Cors::builder()
            .origin(AllowOrigin::List(vec!["https://x".to_string()]))
            .credentials(true);
        let resp = run(cors2, request(Method::Get, &[("Origin", "https://x")])).await;
        assert_eq!(resp.headers().get(ACC), Some(b"true".as_slice()));
        assert_eq!(resp.headers().get(ACO), Some(b"https://x".as_slice()));
    }

    #[tokio::test]
    async fn expose_headers_on_actual_response() {
        let cors = Cors::builder()
            .origin(AllowOrigin::List(vec!["https://a".to_string()]))
            .expose_headers(&["x-total-count"]);
        let resp = run(cors, request(Method::Get, &[("Origin", "https://a")])).await;
        assert_eq!(
            resp.headers().get("Access-Control-Expose-Headers"),
            Some(b"x-total-count".as_slice())
        );
    }

    #[test]
    fn origin_host_extraction() {
        assert_eq!(
            origin_host("https://a.example.com").as_deref(),
            Some("a.example.com")
        );
        assert_eq!(
            origin_host("http://localhost:3000").as_deref(),
            Some("localhost")
        );
        assert_eq!(origin_host("example.com/path"), None);
        // IPv6：旧的 split(':') 会把下面两个切成 "[" 与 "2001"
        assert_eq!(origin_host("https://[::1]:8443").as_deref(), Some("[::1]"));
        assert_eq!(
            origin_host("http://[2001:db8::7]:80").as_deref(),
            Some("[2001:db8::7]")
        );
        assert_eq!(origin_host("http://[2001:db8::7]:80/x"), None);
    }

    #[tokio::test]
    async fn plain_options_without_acrm_is_not_preflight() {
        // OPTIONS 但无 Access-Control-Request-Method：不是预检，走正常链路
        let resp = run(
            Cors::default(),
            request(Method::Options, &[("Origin", "https://a")]),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.headers().get(ACAM), None);
    }

    #[tokio::test]
    async fn admin_paths_never_get_cors_headers() {
        // 管理面路径无论有没有 Origin，都不该拿到 CORS 响应头（含通配 ACAO:*），
        // 否则跨站页面能读回 files/read 结果。空段归一化口径也要覆盖。
        for path in [
            "/api/panel/files/read",
            "/api//panel/sites",
            "/api/mcp",
            "/api/mcp/tools/call",
            "/api",
            "/api/info",
            "/api/routes",
            "/api/_metrics",
            "/api//info",
        ] {
            let resp = run(
                Cors::builder().origin(AllowOrigin::Any),
                request_at(Method::Get, path, &[("Origin", "https://evil.example")]),
            )
            .await;
            assert_eq!(resp.headers().get(ACO), None, "管理面 {path} 不应写 ACAO");
            assert_eq!(
                resp.headers().get(KnownHeader::Vary),
                None,
                "管理面 {path} 不应写 Vary"
            );
        }
    }

    #[tokio::test]
    async fn admin_path_preflight_is_not_short_circuited_by_cors() {
        // 管理面的 OPTIONS 也不由 CORS 生成 204 预检响应，交给内层守卫/路由处理。
        let resp = run(
            Cors::builder().origin(AllowOrigin::Any),
            request_at(
                Method::Options,
                "/api/panel/files/write",
                &[
                    ("Origin", "https://evil.example"),
                    ("Access-Control-Request-Method", "POST"),
                ],
            ),
        )
        .await;
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "管理面预检不应被 CORS 短路成 204"
        );
        assert_eq!(resp.headers().get(ACAM), None);
    }

    #[tokio::test]
    async fn non_admin_path_requires_an_explicit_origin_policy() {
        // 默认关闭：普通业务接口也不会意外得到 ACAO:*。
        let resp = run(
            Cors::default(),
            request_at(
                Method::Get,
                "/api/data",
                &[("Origin", "https://app.example")],
            ),
        )
        .await;
        assert_eq!(resp.headers().get(ACO), None);

        // 显式白名单只回显命中的具体来源。
        let resp = run(
            Cors::builder().origin(AllowOrigin::List(vec!["https://app.example".to_string()])),
            request_at(
                Method::Get,
                "/api/data",
                &[("Origin", "https://app.example")],
            ),
        )
        .await;
        assert_eq!(
            resp.headers().get(ACO),
            Some(b"https://app.example".as_slice())
        );
    }

    #[test]
    fn debug_helper_is_available() {
        // 保证 telemetry 门面在中间件内可用（不产生实际输出）
        telemetry::set_level(xorevia_telemetry::Level::Error);
        telemetry::debug("cors", "silent");
        telemetry::set_level(xorevia_telemetry::Level::Info);
    }
}
