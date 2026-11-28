//! 中间件链：洋葱模型，全局层 + 内置治理组件。
//!
//! 设计取舍：
//! - 链用 `&[Arc<dyn Middleware<S>]]` 动态递归（每层一次虚调用 + 一个装箱 Future），
//!   换取"业务代码可增删中间件而不改变函数签名"的开发体验；
//! - 高频轻量的改写用 [`map_response`] / [`map_request`]，只写闭包即可；
//! - 复杂逻辑用 `middleware_fn!` 宏把 `async fn(req, next)` 变成中间件。

use std::fmt;
use std::marker::PhantomData;
use std::sync::Arc;

// 公开 re-export：`middleware_fn!` 用 `$crate::` 生成代码，调用方不需要直接依赖 xorevia-core
pub use xorevia_core::context::BoxFuture;
pub use xorevia_core::http::{Request, Response};

/// 请求 ID：定义在 `context`（`handler` 的 `RequestId` 提取器要读它，
/// 而 `trace` 中间件写它 —— 放在本模块会让 `handler` 反向依赖 `middleware`）。
pub use xorevia_core::context::RequestIdValue;

/// 请求处理入口（由 `App` 实现：解析路由并调用 Handler）。
pub trait Endpoint<S>: Send + Sync
where
    S: Clone + Send + Sync + 'static,
{
    fn call<'a>(&'a self, req: Request, state: &'a S) -> BoxFuture<'a, Response>;
}

/// 中间件约束。
pub trait Middleware<S>: Send + Sync + 'static
where
    S: Clone + Send + Sync + 'static,
{
    /// 处理请求：可直接返回响应短路，或调用 `next.run(req)` 继续向内。
    fn handle<'a>(&'a self, req: Request, next: Next<'a, S>) -> BoxFuture<'a, Response>;

    /// 日志与错误信息里的标识。
    fn name(&self) -> &str {
        std::any::type_name::<Self>()
            .split('<')
            .next()
            .unwrap_or("middleware")
            .rsplit("::")
            .next()
            .unwrap_or("middleware")
    }
}

/// 链条下一跳。
///
/// 可 [`Clone`]：三个字段都是指向链/状态/端点的引用或切片，复制 `Next` 只是复制
/// 这些引用，不复制请求。这样 `slice` 这类中间件能 `next.clone().run(..)` **多次回源**
/// 而不必重建整条链；`run` 消费的仍是 `self`，语义与克隆前完全一致。
pub struct Next<'a, S>
where
    S: Clone + Send + Sync + 'static,
{
    chain: &'a [Arc<dyn Middleware<S>>],
    state: &'a S,
    endpoint: &'a dyn Endpoint<S>,
}

// 手写而非 derive：derive 会给 `dyn Middleware<S>` / `S` 附加多余的 `Clone` 约束，
// 而这里只需要复制三个引用；显式写出可保证边界与 `Next` 本身一致。
impl<'a, S: Clone + Send + Sync + 'static> Clone for Next<'a, S> {
    fn clone(&self) -> Self {
        Next {
            chain: self.chain,
            state: self.state,
            endpoint: self.endpoint,
        }
    }
}

impl<'a, S: Clone + Send + Sync + 'static> Next<'a, S> {
    pub fn new(
        chain: &'a [Arc<dyn Middleware<S>>],
        state: &'a S,
        endpoint: &'a dyn Endpoint<S>,
    ) -> Next<'a, S> {
        Next {
            chain,
            state,
            endpoint,
        }
    }

    /// 继续向内执行。
    pub fn run(self, req: Request) -> BoxFuture<'a, Response> {
        match self.chain.split_first() {
            Some((head, rest)) => {
                let next = Next {
                    chain: rest,
                    state: self.state,
                    endpoint: self.endpoint,
                };
                (**head).handle(req, next)
            }
            None => self.endpoint.call(req, self.state),
        }
    }

    /// 剩余层数。
    pub fn remaining(&self) -> usize {
        self.chain.len()
    }

    /// 共享状态引用（无需取出整个 state）。
    pub fn state(&self) -> &'a S {
        self.state
    }
}

impl<S: Clone + Send + Sync + 'static> fmt::Debug for Next<'_, S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Next")
            .field("remaining", &self.chain.len())
            .finish()
    }
}

/// 只改写响应的轻量中间件。
struct MapResponse<S, F> {
    f: F,
    label: &'static str,
    _p: PhantomData<S>,
}

impl<S, F> Middleware<S> for MapResponse<S, F>
where
    S: Clone + Send + Sync + 'static,
    F: Fn(&mut Response) + Send + Sync + 'static,
{
    fn handle<'a>(&'a self, req: Request, next: Next<'a, S>) -> BoxFuture<'a, Response> {
        std::boxed::Box::pin(async move {
            let mut resp = next.run(req).await;
            (self.f)(&mut resp);
            resp
        })
    }
}

impl<S, F> fmt::Debug for MapResponse<S, F> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "MapResponse({})", self.label)
    }
}

/// 只改写请求的轻量中间件（如注入头、归一化路径）。
struct MapRequest<S, F> {
    f: F,
    label: &'static str,
    _p: PhantomData<S>,
}

impl<S, F> Middleware<S> for MapRequest<S, F>
where
    S: Clone + Send + Sync + 'static,
    F: Fn(&mut Request) + Send + Sync + 'static,
{
    fn handle<'a>(&'a self, req: Request, next: Next<'a, S>) -> BoxFuture<'a, Response> {
        std::boxed::Box::pin(async move {
            let mut req = req;
            (self.f)(&mut req);
            next.run(req).await
        })
    }
}

impl<S, F> fmt::Debug for MapRequest<S, F> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "MapRequest({})", self.label)
    }
}

/// 把闭包变成响应改写中间件。
///
/// ```ignore
/// app.use_middleware(xorevia::middleware::map_response("no-sniff", |resp| {
///     resp.headers_mut().insert(xorevia::KnownHeader::XContentTypeOptions, "nosniff");
/// }));
/// ```
pub fn map_response<S, F>(label: &'static str, f: F) -> Arc<dyn Middleware<S>>
where
    S: Clone + Send + Sync + 'static,
    F: Fn(&mut Response) + Send + Sync + 'static,
{
    Arc::new(MapResponse {
        f,
        label,
        _p: PhantomData,
    })
}

/// 把闭包变成请求改写中间件。
pub fn map_request<S, F>(label: &'static str, f: F) -> Arc<dyn Middleware<S>>
where
    S: Clone + Send + Sync + 'static,
    F: Fn(&mut Request) + Send + Sync + 'static,
{
    Arc::new(MapRequest {
        f,
        label,
        _p: PhantomData,
    })
}

/// 把 `async fn(req, next)` 变成中间件实现。
///
/// ```ignore
/// async fn auth<S: Clone + Send + Sync + 'static>(
///     req: xorevia::http::Request,
///     next: xorevia::middleware::Next<'_, S>,
/// ) -> xorevia::http::Response {
///     if req.headers().get(xorevia::KnownHeader::Authorization).is_none() {
///         return xorevia::AppError::unauthorized("缺少凭证").into_response();
///     }
///     next.run(req).await
/// }
/// xorevia::middleware_fn!(AuthLayer, auth);
/// ```
#[macro_export]
macro_rules! middleware_fn {
    ($ty:ty, $f:path) => {
        impl<S> $crate::Middleware<S> for $ty
        where
            S: Clone + Send + Sync + 'static,
        {
            fn handle<'a>(
                &'a self,
                req: $crate::Request,
                next: $crate::Next<'a, S>,
            ) -> $crate::BoxFuture<'a, $crate::Response> {
                ::std::boxed::Box::pin($f(req, next))
            }
        }
    };
}

/// 中间件集合（`App` 持有，顺序即执行顺序）。
#[derive(Clone)]
pub struct Middlewares<S: Clone + Send + Sync + 'static>(pub(crate) Vec<Arc<dyn Middleware<S>>>);

impl<S: Clone + Send + Sync + 'static> Default for Middlewares<S> {
    fn default() -> Middlewares<S> {
        Middlewares(Vec::new())
    }
}

impl<S: Clone + Send + Sync + 'static> Middlewares<S> {
    pub fn new() -> Middlewares<S> {
        Middlewares::default()
    }

    pub fn push(&mut self, mw: Arc<dyn Middleware<S>>) {
        self.0.push(mw);
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn names(&self) -> Vec<String> {
        self.0.iter().map(|m| m.name().to_string()).collect()
    }

    pub fn slice(&self) -> &[Arc<dyn Middleware<S>>] {
        &self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use xorevia_core::http::{KnownHeader, Response, StatusCode};
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[derive(Clone)]
    struct St;

    struct EndpointCounter(AtomicUsize);
    impl Endpoint<St> for EndpointCounter {
        fn call<'a>(&'a self, _req: Request, _state: &'a St) -> BoxFuture<'a, Response> {
            self.0.fetch_add(1, Ordering::SeqCst);
            std::boxed::Box::pin(async { Response::text("endpoint") })
        }
    }

    struct Marker(&'static str, Arc<AtomicUsize>);
    impl Middleware<St> for Marker {
        fn handle<'a>(&'a self, req: Request, next: Next<'a, St>) -> BoxFuture<'a, Response> {
            let m = self.1.clone();
            let label = self.0;
            std::boxed::Box::pin(async move {
                m.fetch_add(1, Ordering::SeqCst);
                let mut resp = next.run(req).await;
                resp.headers_mut().append("x-order", label);
                resp
            })
        }
    }

    fn poll_ok<F: std::future::Future>(f: F) -> F::Output {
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
    fn chain_runs_in_registration_order_outermost_first() {
        let counter = Arc::new(AtomicUsize::new(0));
        let chain: Vec<Arc<dyn Middleware<St>>> = vec![
            Arc::new(Marker("first", counter.clone())),
            Arc::new(Marker("second", counter.clone())),
        ];
        let ep = EndpointCounter(AtomicUsize::new(0));
        let resp = {
            let next = Next::new(&chain, &St, &ep);
            poll_ok(next.run(Request::get("/")))
        };
        assert_eq!(counter.load(Ordering::SeqCst), 2);
        assert_eq!(ep.0.load(Ordering::SeqCst), 1);
        // 内层先写 header，外层再追加：顺序可预测
        let all = resp.headers().get_all("x-order");
        assert_eq!(all.len(), 2);
        assert_eq!(all[0], b"second".as_slice());
        assert_eq!(all[1], b"first".as_slice());
    }

    #[test]
    fn empty_chain_goes_straight_to_endpoint() {
        let ep = EndpointCounter(AtomicUsize::new(0));
        let chain: Vec<Arc<dyn Middleware<St>>> = Vec::new();
        let resp = poll_ok(Next::new(&chain, &St, &ep).run(Request::get("/")));
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(ep.0.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn map_response_wraps_endpoint_output() {
        let mw = map_response::<St, _>("add-header", |resp| {
            resp.headers_mut()
                .insert(KnownHeader::XContentTypeOptions, "nosniff");
        });
        let chain: Vec<Arc<dyn Middleware<St>>> = vec![mw];
        let ep = EndpointCounter(AtomicUsize::new(0));
        let resp = poll_ok(Next::new(&chain, &St, &ep).run(Request::get("/")));
        assert_eq!(
            resp.headers().get(KnownHeader::XContentTypeOptions),
            Some(b"nosniff".as_slice())
        );
    }

    #[test]
    fn map_request_mutates_before_endpoint() {
        let mw = map_request::<St, _>("tag", |req| {
            req.params_mut().push("injected", "1");
        });
        let chain: Vec<Arc<dyn Middleware<St>>> = vec![mw];

        struct ReadsParam;
        impl Endpoint<St> for ReadsParam {
            fn call<'a>(&'a self, req: Request, _state: &'a St) -> BoxFuture<'a, Response> {
                let v = req
                    .params()
                    .get("injected")
                    .unwrap_or("missing")
                    .to_string();
                std::boxed::Box::pin(async move { Response::text(v) })
            }
        }
        let resp = poll_ok(Next::new(&chain, &St, &ReadsParam).run(Request::get("/")));
        assert_eq!(
            match resp.body() {
                xorevia_core::http::Body::Fixed(b) => String::from_utf8_lossy(b).into_owned(),
                _ => String::new(),
            },
            "1"
        );
    }

    #[test]
    fn short_circuit_middleware_skips_endpoint() {
        struct Blocker;
        impl Middleware<St> for Blocker {
            fn handle<'a>(&'a self, _req: Request, _next: Next<'a, St>) -> BoxFuture<'a, Response> {
                std::boxed::Box::pin(async { Response::bad_request("blocked") })
            }
        }
        let chain: Vec<Arc<dyn Middleware<St>>> = vec![Arc::new(Blocker)];
        let ep = EndpointCounter(AtomicUsize::new(0));
        let resp = poll_ok(Next::new(&chain, &St, &ep).run(Request::get("/")));
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        assert_eq!(ep.0.load(Ordering::SeqCst), 0, "短路后不应调用 endpoint");
    }

    #[test]
    fn remaining_and_state_accessor() {
        let chain: Vec<Arc<dyn Middleware<St>>> =
            vec![Arc::new(Marker("x", Arc::new(AtomicUsize::new(0))))];
        let ep = EndpointCounter(AtomicUsize::new(0));
        let next = Next::new(&chain, &St, &ep);
        assert_eq!(next.remaining(), 1);
        let _ = next.state();
    }

    #[test]
    fn middleware_name_is_short_type_name() {
        struct MyLayer;
        impl Middleware<St> for MyLayer {
            fn handle<'a>(&'a self, req: Request, next: Next<'a, St>) -> BoxFuture<'a, Response> {
                next.run(req)
            }
        }
        let l = MyLayer;
        assert!(l.name().contains("MyLayer"), "{}", l.name());
    }

    #[test]
    fn middlewares_registry_lists_names() {
        let mut m = Middlewares::<St>::new();
        assert!(m.is_empty());
        m.push(map_response("a", |_| {}));
        m.push(map_request("b", |_| {}));
        assert_eq!(m.len(), 2);
        assert_eq!(m.names().len(), 2);
    }

    #[test]
    fn middleware_fn_macro_builds_layer() {
        async fn add_header<S: Clone + Send + Sync + 'static>(
            req: Request,
            next: Next<'_, S>,
        ) -> Response {
            let mut resp = next.run(req).await;
            resp.headers_mut().append("x-from-macro", "yes");
            resp
        }
        struct Layer;
        middleware_fn!(Layer, add_header);

        let chain: Vec<Arc<dyn Middleware<St>>> = vec![Arc::new(Layer)];
        let ep = EndpointCounter(AtomicUsize::new(0));
        let resp = poll_ok(Next::new(&chain, &St, &ep).run(Request::get("/")));
        assert_eq!(resp.headers().get("x-from-macro"), Some(b"yes".as_slice()));
    }

    /// `Next: Clone`：切片等中间件要拿同一条链多次回源，克隆后每次 `run` 都要
    /// 独立、完整地走到 endpoint，且不能影响原 `Next`。
    #[test]
    fn next_clone_allows_multiple_independent_runs() {
        let chain: Vec<Arc<dyn Middleware<St>>> = Vec::new();
        let ep = EndpointCounter(AtomicUsize::new(0));
        let next = Next::new(&chain, &St, &ep);
        let first = poll_ok(next.clone().run(Request::get("/a")));
        let second = poll_ok(next.clone().run(Request::get("/b")));
        let third = poll_ok(next.run(Request::get("/c")));
        assert_eq!(first.status(), StatusCode::OK);
        assert_eq!(second.status(), StatusCode::OK);
        assert_eq!(third.status(), StatusCode::OK);
        assert_eq!(
            ep.0.load(Ordering::SeqCst),
            3,
            "三次 run 都应各自抵达 endpoint，克隆不共享一次性状态"
        );
    }
}
