//! Handler trait、提取器机制与类型擦除。
//!
//! 设计要点（为什么 `Handler` 带 `Args`/`Res` 两个额外参数）：
//! Rust 的 `Handler<S> for Func where Func: Fn(A1)` 与 `Fn(A2, A3)` 两种 blanket impl
//! 会被判为重叠（E0119）。把"提取器元组类型"提升为 trait 的泛型参数后，
//! 每个元数对应不同的 trait 实例化，互不冲突，同时 `Args` 默认值让 trait 保持可读。
//!
//! 路由表实际存储 [`ErasedHandler`]：由 `ErasedHandler::new` 在注册期完成类型擦除，
//! 派发期只有一层 `Arc` 间接调用，无额外分配。

pub mod extract;

use std::future::Future;
use std::sync::Arc;

use xorevia_core::error::AppError;
use xorevia_core::http::{IntoResponse, Request, Response};

pub use extract::{
    ClientIp, Cookies, HeaderPairs, Json, Path, Payload, Query, RawRequest, RemoteAddr, RequestId,
    State, UrlForm,
};

/// 框架统一的装箱 Future（定义在 `context`，此处按原路径 re-export）。
pub use xorevia_core::context::BoxFuture;

/// 请求处理器。
///
/// `Args` 为该函数参数的元组类型（由宏填充），`Res` 为返回类型；
/// 业务代码只写 `.get(path, async_fn)` 即可，元组与返回类型由编译器推断。
/// 默认参数 `(), Response` 对应“无参数且直接返回 `Response`”的最简形式。
pub trait Handler<S, Args = (), Res = Response>: Send + Sync + 'static
where
    S: Clone + Send + Sync + 'static,
{
    /// 处理请求。
    fn call(&self, req: Request, state: S) -> BoxFuture<'static, Response>;
}

/// 从请求中提取参数。
///
/// 实现者必须拥有自身数据（`'static` + `Send`），因为 Handler 的 Future 需要 `'static`；
/// 需要借用请求字节的场景请提取 [`Payload`]（`Bytes`）后自行处理。
pub trait FromRequest<S>: Sized + Send + 'static
where
    S: Clone + Send + Sync + 'static,
{
    type Error: IntoResponse + Send;

    fn from_request(
        req: &mut Request,
        state: &S,
    ) -> impl Future<Output = Result<Self, Self::Error>> + Send;
}

macro_rules! impl_handler {
    ($($A:ident),* $(,)?) => {
        #[allow(non_snake_case, unused_variables, unused_mut)]
        impl<Func, Fut, T, S, $($A,)*> Handler<S, ($($A,)*), T> for Func
        where
            Func: Fn($($A,)*) -> Fut + Clone + Send + Sync + 'static,
            Fut: Future<Output = T> + Send + 'static,
            T: IntoResponse,
            S: Clone + Send + Sync + 'static,
            $($A: FromRequest<S>,)*
        {
            #[inline]
            fn call(&self, mut req: Request, state: S) -> BoxFuture<'static, Response> {
                // 克隆函数本身以得判 `'static` Future（&self 借用不能活过返回值的 'static 要求）
                let f = self.clone();
                Box::pin(async move {
                    $(
                        let $A = match <$A as FromRequest<S>>::from_request(&mut req, &state).await {
                            Ok(v) => v,
                            Err(e) => return e.into_response(),
                        };
                    )*
                    f($($A,)*).await.into_response()
                })
            }
        }
    };
}

impl_handler!();
impl_handler!(A1);
impl_handler!(A1, A2);
impl_handler!(A1, A2, A3);
impl_handler!(A1, A2, A3, A4);
impl_handler!(A1, A2, A3, A4, A5);
impl_handler!(A1, A2, A3, A4, A5, A6);
impl_handler!(A1, A2, A3, A4, A5, A6, A7);
impl_handler!(A1, A2, A3, A4, A5, A6, A7, A8);

/// 类型擦除后的处理器（路由表存储形态）。
#[derive(Clone)]
pub struct ErasedHandler<S>
where
    S: Clone + Send + Sync + 'static,
{
    f: Arc<dyn Fn(Request, S) -> BoxFuture<'static, Response> + Send + Sync + 'static>,
}

impl<S: Clone + Send + Sync + 'static> ErasedHandler<S> {
    /// 擦除一个具体 Handler（注册期调用一次）。
    pub fn new<A, R, H>(handler: H) -> ErasedHandler<S>
    where
        H: Handler<S, A, R> + 'static,
    {
        let arc = Arc::new(handler);
        ErasedHandler {
            f: Arc::new(move |req, state| {
                let arc = arc.clone();
                arc.call(req, state)
            }),
        }
    }

    #[inline]
    pub fn call(&self, req: Request, state: S) -> BoxFuture<'static, Response> {
        (self.f)(req, state)
    }
}

impl<S: Clone + Send + Sync + 'static> std::fmt::Debug for ErasedHandler<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ErasedHandler")
    }
}

/// 便捷：把 Handler 擦除（等价于 `ErasedHandler::new`）。
pub fn shared<S, A, R, H>(h: H) -> ErasedHandler<S>
where
    S: Clone + Send + Sync + 'static,
    H: Handler<S, A, R> + 'static,
{
    ErasedHandler::new(h)
}

/// 组合工具：忽略请求返回固定响应的处理器（占位/健康检查用）。
pub fn fixed<S, F>(make_response: F) -> ErasedHandler<S>
where
    S: Clone + Send + Sync + 'static,
    F: Fn() -> Response + Clone + Send + Sync + 'static,
{
    ErasedHandler::new(move || {
        let r = make_response();
        async move { r }
    })
}

/// 把 `AppError` 直接变成处理器（内建兜底用）。
pub fn error_handler<S>(err: fn() -> AppError) -> ErasedHandler<S>
where
    S: Clone + Send + Sync + 'static,
{
    ErasedHandler::new(move || {
        let e = err();
        async move {
            use xorevia_core::http::IntoResponse;
            e.into_response()
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use xorevia_core::http::StatusCode;
    use serde::Deserialize;

    #[derive(Clone)]
    struct Cfg {
        name: &'static str,
    }

    fn block_on<F: Future>(f: F) -> F::Output {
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

    fn body(resp: &Response) -> String {
        match resp.body() {
            xorevia_core::http::Body::Fixed(b) => String::from_utf8_lossy(b).into_owned(),
            _ => String::new(),
        }
    }

    #[test]
    fn zero_arg_handler() {
        async fn h() -> &'static str {
            "ok"
        }
        let resp = block_on(Handler::call(&h, Request::get("/"), Cfg { name: "x" }));
        assert_eq!(body(&resp), "ok");
    }

    #[test]
    fn one_arg_handler() {
        async fn h(State(c): State<Cfg>) -> String {
            c.name.to_string()
        }
        let resp = block_on(Handler::call(&h, Request::get("/"), Cfg { name: "app" }));
        assert_eq!(body(&resp), "app");
    }

    #[test]
    fn two_arg_handler() {
        #[derive(Deserialize)]
        struct Q {
            n: u32,
        }
        async fn h(State(c): State<Cfg>, Query(q): Query<Q>) -> String {
            format!("{}:{}", c.name, q.n)
        }
        let resp = block_on(Handler::call(
            &h,
            Request::get("/x?n=7"),
            Cfg { name: "app" },
        ));
        assert_eq!(body(&resp), "app:7");
    }

    #[test]
    fn extractor_failure_short_circuits() {
        #[derive(Deserialize)]
        struct Q {
            #[allow(dead_code)]
            n: u32,
        }
        async fn h(_: Query<Q>) -> &'static str {
            "unreachable"
        }
        let resp = block_on(Handler::call(
            &h,
            Request::get("/x?n=zz"),
            Cfg { name: "a" },
        ));
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    #[test]
    fn result_handler_maps_error() {
        async fn h() -> Result<&'static str, AppError> {
            Err(AppError::not_found())
        }
        let resp = block_on(Handler::call(&h, Request::get("/"), Cfg { name: "a" }));
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    #[test]
    fn erased_handler_preserves_behavior() {
        async fn h(Path(id): Path<u64>) -> String {
            format!("id={id}")
        }
        let mut req = Request::get("/u/9");
        req.params_mut().push("id", "9");
        let erased = shared(h);
        let resp = block_on(erased.call(req, Cfg { name: "a" }));
        assert_eq!(body(&resp), "id=9");
    }

    #[test]
    fn erased_handler_is_clonable_and_send() {
        async fn h() -> Response {
            Response::text("x")
        }
        let e = shared(h);
        let e2 = e.clone();
        let handle =
            std::thread::spawn(move || block_on(e2.call(Request::get("/"), Cfg { name: "n" })));
        let resp = handle.join().unwrap();
        assert_eq!(body(&resp), "x");
    }

    #[test]
    fn fixed_and_error_helpers() {
        let e = fixed::<Cfg, _>(|| Response::text("static"));
        assert_eq!(
            body(&block_on(e.call(Request::get("/"), Cfg { name: "c" }))),
            "static"
        );

        let e2 = error_handler::<Cfg>(AppError::not_found);
        assert_eq!(
            block_on(e2.call(Request::get("/"), Cfg { name: "c" })).status(),
            StatusCode::NOT_FOUND
        );
    }

    #[test]
    fn eight_arg_handler_compiles() {
        #[derive(Deserialize)]
        struct QN {
            #[allow(dead_code)]
            n: u32,
        }
        #[allow(clippy::too_many_arguments)] // 专测 8 元 extractor 宏展开。
        async fn h(
            _st: State<Cfg>,
            _q: Query<QN>,
            _p: Path<String>,
            _b: Payload,
            _m: xorevia_core::http::Method,
            _r: RequestId,
            _c: Cookies,
            _hp: HeaderPairs,
        ) -> Response {
            Response::ok()
        }
        // 8 元宏展开可用（能擦除即说明 impl 已生成）
        let e = shared(h);
        assert!(format!("{e:?}") == "ErasedHandler");
    }

    #[test]
    fn sync_style_handler_via_async_fn() {
        // Handler 要求返回 Future：非 async 的 `fn h() -> Response` 不能直接注册
        async fn h() -> Response {
            Response::text("sync")
        }
        let resp = block_on(Handler::call(&h, Request::get("/"), Cfg { name: "c" }));
        assert_eq!(body(&resp), "sync");
    }
}
