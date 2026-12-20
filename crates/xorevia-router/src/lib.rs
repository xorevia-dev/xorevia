//! 路由表：`Router` 的注册、嵌套、分发与自省。
//!
//! 用法：
//! ```ignore
//! let api = Router::new()
//!     .get("/health", health)
//!     .get("/user/{id}", get_user)
//!     .post("/user", create_user)
//!     .scope("/v1", Router::new().get("/*rest", legacy));
//! let app = App::new().mount("/api", api).fallback(static_engine);
//! ```
//!
//! `fallback` 实现为挂在根节点上的最低优先级通配路由，嵌套 scope 内的路由总是先于它命中。
//! 好处：兜底（例如 `/assets` 下的静态托管）只会接管未被精确路由命中的路径，不污染其它路径。

mod tree;

use std::sync::Arc;

use tree::{Match, Node, PatternSeg};

use xorevia_core::error::AppError;
use xorevia_core::http::request::Params;
use xorevia_core::http::{IntoResponse, Method, Request, Response};
use xorevia_handler::{BoxFuture, ErasedHandler, Handler, shared};
use xorevia_middleware::{Endpoint, Middleware, Next};

pub(crate) use tree::split_path_segments;

/// 一条已注册路由的元信息（供 `/api/info` 之类的自省接口使用）。
#[derive(Clone, Debug)]
pub struct RouteInfo {
    pub pattern: String,
    pub methods: Vec<&'static str>,
}

struct Registration<S>
where
    S: Clone + Send + Sync + 'static,
{
    segs: Vec<PatternSeg>,
    method: Method,
    any: bool,
    handler: ErasedHandler<S>,
    pattern: String,
}

/// 路由表。
pub struct Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    tree: Node<S>,
    regs: Vec<Registration<S>>,
}

impl<S: Clone + Send + Sync + 'static> Default for Router<S> {
    fn default() -> Router<S> {
        Router::new()
    }
}

/// 分发结果。
pub enum Dispatch<'a, S>
where
    S: Clone + Send + Sync + 'static,
{
    Handler(&'a ErasedHandler<S>),
    /// 路径命中但方法不匹配。
    MethodNotAllowed {
        allow: Vec<&'static str>,
    },
    /// 完全未匹配。
    NoMatch,
}

impl<S: Clone + Send + Sync + 'static> Router<S> {
    pub fn new() -> Router<S> {
        Router {
            tree: Node::default(),
            regs: Vec::new(),
        }
    }

    /// 注册指定方法的路由。
    pub fn on<A, R, H>(self, method: Method, path: &str, handler: H) -> Router<S>
    where
        H: Handler<S, A, R> + 'static,
    {
        let segs = tree::parse_pattern(path);
        self.insert_owned(segs, method, false, shared(handler), path)
    }

    /// 注册不限方法的路由。
    pub fn any<A, R, H>(self, path: &str, handler: H) -> Router<S>
    where
        H: Handler<S, A, R> + 'static,
    {
        let segs = tree::parse_pattern(path);
        self.insert_owned(segs, Method::Get, true, shared(handler), path)
    }

    pub fn get<A, R, H>(self, path: &str, handler: H) -> Router<S>
    where
        H: Handler<S, A, R> + 'static,
    {
        self.on(Method::Get, path, handler)
    }

    pub fn post<A, R, H>(self, path: &str, handler: H) -> Router<S>
    where
        H: Handler<S, A, R> + 'static,
    {
        self.on(Method::Post, path, handler)
    }

    pub fn put<A, R, H>(self, path: &str, handler: H) -> Router<S>
    where
        H: Handler<S, A, R> + 'static,
    {
        self.on(Method::Put, path, handler)
    }

    pub fn delete<A, R, H>(self, path: &str, handler: H) -> Router<S>
    where
        H: Handler<S, A, R> + 'static,
    {
        self.on(Method::Delete, path, handler)
    }

    pub fn patch<A, R, H>(self, path: &str, handler: H) -> Router<S>
    where
        H: Handler<S, A, R> + 'static,
    {
        self.on(Method::Patch, path, handler)
    }

    pub fn head<A, R, H>(self, path: &str, handler: H) -> Router<S>
    where
        H: Handler<S, A, R> + 'static,
    {
        self.on(Method::Head, path, handler)
    }

    pub fn options<A, R, H>(self, path: &str, handler: H) -> Router<S>
    where
        H: Handler<S, A, R> + 'static,
    {
        self.on(Method::Options, path, handler)
    }

    /// 兜底处理器：实现为挂在根节点的通配路由，优先级最低。
    pub fn fallback<A, R, H>(self, handler: H) -> Router<S>
    where
        H: Handler<S, A, R> + 'static,
    {
        self.any("/*__fallback", handler)
    }

    /// 嵌套子路由：`scope("/v1", sub)` 把 `sub` 的全部路由挂到 `/v1` 前缀下。
    pub fn scope(mut self, prefix: &str, sub: Router<S>) -> Router<S> {
        let prefix_segs = tree::parse_pattern(prefix);
        for reg in sub.regs {
            let mut segs = prefix_segs.clone();
            segs.extend(reg.segs.iter().cloned());
            let pattern = join_pattern(prefix, &reg.pattern);
            self.insert(segs, reg.method, reg.any, reg.handler, &pattern);
        }
        self
    }
    /// 合并另一张路由表：路由模式按原样拼接，不加前缀。
    pub fn merge(self, other: Router<S>) -> Router<S> {
        self.scope("", other)
    }

    /// 给 `prefix` 下的**已注册路由**包一层中间件（Nginx `location` 级指令的落点）。
    ///
    /// 全局中间件包住整张路由表；本方法只影响调用时已经登记、且模式位于前缀内的路由，
    /// 之后新增的路由需要再次调用。`prefix` 按路径段匹配：`/api` 命中 `/api` 与
    /// `/api/**`，不会命中 `/apix`。多次对同一前缀调用时，后一次位于外层。
    pub fn layer(mut self, prefix: &str, mw: Arc<dyn Middleware<S>>) -> Router<S> {
        let regs = std::mem::take(&mut self.regs);
        self.tree = Node::default();
        for reg in regs {
            let handler = if under_prefix(&reg.pattern, prefix) {
                wrap_handler(reg.handler, mw.clone())
            } else {
                reg.handler
            };
            self.insert(reg.segs, reg.method, reg.any, handler, &reg.pattern);
        }
        self
    }

    fn insert_owned(
        mut self,
        segs: Vec<PatternSeg>,
        method: Method,
        any: bool,
        handler: ErasedHandler<S>,
        pattern: &str,
    ) -> Router<S> {
        self.insert(segs, method, any, handler, pattern);
        self
    }

    fn insert(
        &mut self,
        segs: Vec<PatternSeg>,
        method: Method,
        any: bool,
        handler: ErasedHandler<S>,
        pattern: &str,
    ) {
        self.tree
            .insert(&segs, method.clone(), any, handler.clone());
        self.regs.push(Registration {
            segs,
            method,
            any,
            handler,
            pattern: pattern.to_string(),
        });
    }

    /// 匹配请求；命中处理器时同时把路径参数写入 `params`。
    #[doc(hidden)]
    pub fn dispatch<'a>(
        &'a self,
        decoded: &str,
        method: &Method,
        params: &mut Params,
    ) -> Dispatch<'a, S> {
        let segs = split_path_segments(decoded);
        let mut out = Match::None;
        if self.tree.find(&segs, method, params, &mut out)
            && let Match::Handler(h) = out
        {
            return Dispatch::Handler(h);
        }
        match out {
            Match::MethodNotAllowed { allow } => Dispatch::MethodNotAllowed { allow },
            _ => Dispatch::NoMatch,
        }
    }

    /// 已注册路由清单：同 pattern 的方法做聚合，便于自省输出。
    pub fn routes(&self) -> Vec<RouteInfo> {
        let mut out: Vec<RouteInfo> = Vec::new();
        for reg in &self.regs {
            let name = if reg.any {
                "ANY".to_string()
            } else {
                reg.method.as_str().to_string()
            };
            if let Some(existing) = out.iter_mut().find(|r| r.pattern == reg.pattern) {
                if !existing.methods.contains(&name.as_str()) {
                    existing.methods.push(leak_method_name(&name));
                }
            } else {
                out.push(RouteInfo {
                    pattern: reg.pattern.clone(),
                    methods: vec![leak_method_name(&name)],
                });
            }
        }
        out.sort_by(|a, b| a.pattern.cmp(&b.pattern));
        out
    }

    /// 路由条目数（同一 pattern 的多个方法按多条计）。
    pub fn len(&self) -> usize {
        self.regs.len()
    }

    pub fn is_empty(&self) -> bool {
        self.regs.is_empty()
    }
}

/// `Router` 也可以直接当端点用：虚拟主机（`xorevia-vhost`）与错误页内部派发
/// 都需要"把一整张路由表交给别人调用"的形态。语义与 `App` 的内层路由一致：
/// 405 + `Allow`、未命中 404，不会掉到任何 fallback 之外。
impl<S: Clone + Send + Sync + 'static> Endpoint<S> for Router<S> {
    fn call<'a>(&'a self, mut req: Request, state: &'a S) -> BoxFuture<'a, Response> {
        let router = self.clone();
        std::boxed::Box::pin(async move {
            let decoded = req.uri().decoded_path().into_owned();
            let method = req.method().clone();
            let dispatch = router.dispatch(&decoded, &method, req.params_mut());
            match dispatch {
                Dispatch::Handler(h) => h.call(req, state.clone()).await,
                Dispatch::MethodNotAllowed { allow } => {
                    if method == Method::Options {
                        let mut resp = Response::builder()
                            .status(xorevia_core::http::StatusCode::NO_CONTENT)
                            .finish();
                        resp.headers_mut().insert(
                            xorevia_core::http::headers::KnownHeader::Allow,
                            allow.join(", "),
                        );
                        resp
                    } else {
                        method_not_allowed(&allow)
                    }
                }
                Dispatch::NoMatch => {
                    // 与门面派发器同口径：动态消息也走语言包模板，不写死中文。
                    let path = req.uri().path_and_query();
                    AppError::NotFoundMsg(xorevia_core::i18n::translate_with(
                        "error.route_not_found",
                        &[("method", method.as_str()), ("path", &path)],
                    ))
                    .into_response()
                }
            }
        })
    }
}

/// 路由表克隆：按注册记录重建树；处理器是 `Arc` 共享，克隆代价很低。
impl<S: Clone + Send + Sync + 'static> Clone for Router<S> {
    fn clone(&self) -> Router<S> {
        let mut copy = Router::new();
        for reg in &self.regs {
            copy.insert(
                reg.segs.clone(),
                reg.method.clone(),
                reg.any,
                reg.handler.clone(),
                &reg.pattern,
            );
        }
        copy
    }
}

/// 前缀是否覆盖某个路由模式（按路径段边界，`/api` 不吃 `/apix`）。
fn under_prefix(pattern: &str, prefix: &str) -> bool {
    let prefix = prefix.trim_end_matches('/');
    if prefix.is_empty() {
        return true;
    }
    pattern
        .strip_prefix(prefix)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

/// 把一条已擦除路由放进一层中间件链里。
///
/// 不直接改 `ErasedHandler` 的内部闭包（字段是私有的），而是实现一个只做转发的
/// `Handler`：路由表仍然只存 `ErasedHandler`，派发路径的分配次数不变。
#[derive(Clone)]
struct ScopedHandler<S>
where
    S: Clone + Send + Sync + 'static,
{
    inner: ErasedHandler<S>,
    layers: Arc<Vec<Arc<dyn Middleware<S>>>>,
}

struct InnerEndpoint<S>(ErasedHandler<S>)
where
    S: Clone + Send + Sync + 'static;

impl<S: Clone + Send + Sync + 'static> Endpoint<S> for InnerEndpoint<S> {
    fn call<'a>(&'a self, req: Request, state: &'a S) -> BoxFuture<'a, Response> {
        // 内层处理器产出 `'static` Future，可直接收缩到本次调用的生命周期
        self.0.call(req, state.clone())
    }
}

impl<S: Clone + Send + Sync + 'static> Handler<S> for ScopedHandler<S> {
    fn call(&self, req: Request, state: S) -> BoxFuture<'static, Response> {
        let layers = self.layers.clone();
        let endpoint = InnerEndpoint(self.inner.clone());
        Box::pin(async move {
            Next::new(layers.as_slice(), &state, &endpoint)
                .run(req)
                .await
        })
    }
}

fn wrap_handler<S>(handler: ErasedHandler<S>, mw: Arc<dyn Middleware<S>>) -> ErasedHandler<S>
where
    S: Clone + Send + Sync + 'static,
{
    ErasedHandler::new(ScopedHandler {
        inner: handler,
        layers: Arc::new(vec![mw]),
    })
}

fn leak_method_name(s: &str) -> &'static str {
    // 方法名集合有限（GET/POST/…/ANY），穷举即可返回静态串，避免字符串泄露。
    match s {
        "GET" => "GET",
        "POST" => "POST",
        "PUT" => "PUT",
        "DELETE" => "DELETE",
        "PATCH" => "PATCH",
        "HEAD" => "HEAD",
        "OPTIONS" => "OPTIONS",
        "ANY" => "ANY",
        _ => "OTHER",
    }
}

fn join_pattern(prefix: &str, path: &str) -> String {
    let prefix = prefix.trim_end_matches('/');
    if path.starts_with('/') {
        format!("{prefix}{path}")
    } else {
        format!("{prefix}/{path}")
    }
}

/// 405 默认响应：带上 Allow 头，便于客户端选择可用方法。
#[doc(hidden)]
pub fn method_not_allowed(allow: &[&'static str]) -> Response {
    AppError::MethodNotAllowed {
        allow: allow.to_vec(),
    }
    .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use xorevia_core::http::{Body, Request, StatusCode};

    fn text_resp(name: &'static str) -> impl Handler<()> {
        move || async move { Response::text(name) }
    }

    fn call(r: &Router<()>, path: &str, method: Method) -> (String, Vec<(String, String)>) {
        let mut req = match Request::build(
            method.clone(),
            path,
            xorevia_core::http::HeaderMap::new(),
            Body::Empty,
        ) {
            Some(r) => r,
            None => panic!("bad path {path}"),
        };
        req.headers_mut()
            .insert(xorevia_core::http::KnownHeader::ContentType, "text/plain");
        let mut params = Params::new();
        let d = r.dispatch(req.uri().decoded_path().as_ref(), req.method(), &mut params);
        let body = match d {
            Dispatch::Handler(h) => {
                let resp = block_on(h.call(req, ()));
                match resp.into_body() {
                    Body::Fixed(b) => String::from_utf8_lossy(&b).into_owned(),
                    _ => String::new(),
                }
            }
            Dispatch::MethodNotAllowed { allow } => format!("405:{}", allow.join("|")),
            Dispatch::NoMatch => "404".into(),
        };
        (
            body,
            params
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
        )
    }

    fn block_on<F: std::future::Future>(f: F) -> F::Output {
        let mut f = std::pin::pin!(f);
        let w = std::task::Waker::noop();
        let mut cx = std::task::Context::from_waker(w);
        loop {
            match f.as_mut().poll(&mut cx) {
                std::task::Poll::Ready(v) => return v,
                std::task::Poll::Pending => std::thread::sleep(std::time::Duration::from_millis(1)),
            }
        }
    }

    #[test]
    fn static_and_param_and_wildcard_priority() {
        let r = Router::new()
            .get("/api/health", text_resp("health"))
            .get("/api/user/{id}", text_resp("user"))
            .get("/api/user/me", text_resp("me"))
            .get("/static/*rest", text_resp("static"));

        assert_eq!(call(&r, "/api/health", Method::Get).0, "health");
        assert_eq!(call(&r, "/api/user/me", Method::Get).0, "me");
        let (b, p) = call(&r, "/api/user/99", Method::Get);
        assert_eq!(
            (b.as_str(), p.as_slice()),
            ("user", &[("id".to_string(), "99".to_string())][..])
        );
        let (b2, p2) = call(&r, "/static/js/app.js", Method::Get);
        assert_eq!(
            (b2.as_str(), p2.as_slice()),
            (
                "static",
                &[("rest".to_string(), "js/app.js".to_string())][..]
            )
        );
    }

    #[test]
    fn percent_encoded_path_matches_decoded() {
        let r = Router::new().get("/a b", text_resp("space"));
        assert_eq!(call(&r, "/a%20b", Method::Get).0, "space");
    }

    #[test]
    fn method_mismatch_yields_allow() {
        let r = Router::new().get("/only", text_resp("g"));
        let (b, _) = call(&r, "/only", Method::Post);
        assert!(b.starts_with("405:"), "{b}");
        assert!(b.contains("GET"), "{b}");
        assert!(b.contains("OPTIONS"), "{b}");
    }

    #[test]
    fn head_uses_get_route() {
        let r = Router::new().get("/only", text_resp("g"));
        assert_eq!(call(&r, "/only", Method::Head).0, "g");
    }

    #[test]
    fn unmatched_is_404() {
        let r = Router::new().get("/x", text_resp("x"));
        assert_eq!(call(&r, "/y/z", Method::Get).0, "404");
    }

    #[test]
    fn scope_nests_paths() {
        let sub = Router::new()
            .get("/ping", text_resp("pong"))
            .any("/*rest", text_resp("sub-any"));
        let r: Router<()> = Router::new()
            .scope("/api/v1", sub)
            .get("/api/other", text_resp("other"));
        assert_eq!(call(&r, "/api/v1/ping", Method::Get).0, "pong");
        assert_eq!(call(&r, "/api/v1/deep/path", Method::Post).0, "sub-any");
        assert_eq!(call(&r, "/api/other", Method::Get).0, "other");
    }

    #[test]
    fn fallback_takes_lowest_priority() {
        let r = Router::new()
            .get("/api/x", text_resp("x"))
            .fallback(text_resp("fallback"));
        assert_eq!(call(&r, "/api/x", Method::Get).0, "x");
        assert_eq!(call(&r, "/anything/else", Method::Get).0, "fallback");
    }

    #[test]
    fn scoped_fallback_does_not_escape_prefix() {
        let r: Router<()> = Router::new()
            .scope(
                "/assets",
                Router::new().fallback(text_resp("assets-engine")),
            )
            .get("/api/y", text_resp("y"));
        assert_eq!(call(&r, "/assets/a.css", Method::Get).0, "assets-engine");
        assert_eq!(call(&r, "/api/y", Method::Get).0, "y");
        assert_eq!(call(&r, "/elsewhere", Method::Get).0, "404");
    }

    #[test]
    fn merge_combines_tables() {
        let a = Router::new().get("/a", text_resp("a"));
        let b = Router::new().post("/b", text_resp("b"));
        let m = a.merge(b);
        assert_eq!(call(&m, "/a", Method::Get).0, "a");
        assert_eq!(call(&m, "/b", Method::Post).0, "b");
        assert_eq!(m.len(), 2);
    }

    #[test]
    fn routes_listing_is_sorted_and_deduped() {
        let r = Router::new()
            .get("/z", text_resp("z"))
            .post("/z", text_resp("z2"))
            .get("/a", text_resp("a"));
        let list = r.routes();
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].pattern, "/a");
        assert_eq!(list[1].pattern, "/z");
        assert_eq!(list[1].methods, vec!["GET", "POST"]);
    }

    #[test]
    fn same_method_reregistration_replaces_handler() {
        let r = Router::new()
            .get("/dup", text_resp("first"))
            .get("/dup", text_resp("second"));
        assert_eq!(call(&r, "/dup", Method::Get).0, "second");
    }

    #[test]
    fn trailing_and_double_slashes_are_normalized() {
        let r = Router::new().get("/api/list", text_resp("list"));
        assert_eq!(call(&r, "/api/list/", Method::Get).0, "list");
        assert_eq!(call(&r, "//api//list", Method::Get).0, "list");
    }

    #[test]
    fn join_pattern_handles_empty_prefix() {
        assert_eq!(join_pattern("", "/a"), "/a");
        assert_eq!(join_pattern("/api", "/a"), "/api/a");
        assert_eq!(join_pattern("/api/", "/a"), "/api/a");
        assert_eq!(join_pattern("/api", "a"), "/api/a");
    }

    #[test]
    fn method_not_allowed_response_has_allow_header() {
        let resp = method_not_allowed(&["GET", "HEAD"]);
        assert_eq!(resp.status(), StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(
            resp.headers().get(xorevia_core::http::KnownHeader::Allow),
            Some(b"GET, HEAD".as_slice())
        );
    }

    fn call_resp(r: &Router<()>, path: &str, method: Method) -> Response {
        let mut params = Params::new();
        match r.dispatch(path, &method, &mut params) {
            Dispatch::Handler(h) => block_on(h.call(Request::get(path), ())),
            other => panic!(
                "期望命中处理器，实际 {:?}",
                matches!(other, Dispatch::NoMatch)
            ),
        }
    }

    #[test]
    fn prefix_layer_wraps_only_matching_routes() {
        let mw = xorevia_middleware::map_response::<(), _>("api-scope", |resp| {
            resp.headers_mut().append("x-scope", "api");
        });
        let r = Router::new()
            .get("/api/secret", text_resp("secret"))
            .get("/apix", text_resp("apix"))
            .get("/public", text_resp("public"))
            .layer("/api", mw);

        let scoped = call_resp(&r, "/api/secret", Method::Get);
        assert_eq!(scoped.headers().get("x-scope"), Some(b"api".as_slice()));
        for path in ["/apix", "/public"] {
            let plain = call_resp(&r, path, Method::Get);
            assert!(
                plain.headers().get("x-scope").is_none(),
                "{path} 不在 /api 的路径段边界内，不该被包裹"
            );
        }
    }

    #[test]
    fn prefix_layer_keeps_later_registrations_unwrapped() {
        let mw = xorevia_middleware::map_response::<(), _>("api-scope", |resp| {
            resp.headers_mut().append("x-scope", "api");
        });
        let r = Router::new()
            .get("/api/old", text_resp("old"))
            .layer("/api", mw)
            .get("/api/new", text_resp("new"));
        assert!(
            call_resp(&r, "/api/old", Method::Get)
                .headers()
                .get("x-scope")
                .is_some()
        );
        assert!(
            call_resp(&r, "/api/new", Method::Get)
                .headers()
                .get("x-scope")
                .is_none(),
            "layer 只作用于调用时已登记的路由"
        );
    }

    #[test]
    fn nested_layers_run_outermost_last_registered() {
        let outer = xorevia_middleware::map_response::<(), _>("outer", |resp| {
            resp.headers_mut().append("x-order", "outer");
        });
        let inner = xorevia_middleware::map_response::<(), _>("inner", |resp| {
            resp.headers_mut().append("x-order", "inner");
        });
        let r = Router::new()
            .get("/api/x", text_resp("x"))
            .layer("/", inner)
            .layer("/api", outer);
        let resp = call_resp(&r, "/api/x", Method::Get);
        let values = resp.headers().get_all("x-order");
        // 内层先追加，外层后追加：后注册的 layer 位于外层
        assert_eq!(values.len(), 2);
        assert_eq!(values[0], b"inner".as_slice());
        assert_eq!(values[1], b"outer".as_slice());
    }
}
