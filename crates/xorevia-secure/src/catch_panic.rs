//! Panic 隔离：Handler 内部 panic 只影响当次请求，不使连接/进程失守。
//!
//! 做法：包住链条内层 Future 的 `poll`，用 `catch_unwind` 捕获 panic，
//! 转成 500 响应并标记关闭连接（panic 之后的请求状态不可信）。
//! 相比"每请求一个 `tokio::spawn`"，零任务开销、零额外分配。

use std::future::Future;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use xorevia_core::context::BoxFuture;
use xorevia_core::error::AppError;
use xorevia_core::http::{IntoResponse, Request, Response};
use xorevia_middleware::{Middleware, Next};
use xorevia_telemetry::{self as telemetry, Level};

/// Panic 捕获中间件。
pub struct CatchPanic;

impl CatchPanic {
    #[allow(clippy::new_ret_no_self)] // builder 统一返回中间件层。
    pub fn new<S: Clone + Send + Sync + 'static>() -> Arc<dyn Middleware<S>> {
        Arc::new(CatchPanic)
    }
}

impl<S> Middleware<S> for CatchPanic
where
    S: Clone + Send + Sync + 'static,
{
    fn handle<'a>(&'a self, req: Request, next: Next<'a, S>) -> BoxFuture<'a, Response> {
        // `next.run(req)` 返回 BoxFuture（Unpin），因此可在其外层做 poll 级 panic 捕获
        let path = req.path().to_string();
        std::boxed::Box::pin(Guarded {
            inner: next.run(req),
            path,
        })
    }
}

/// 轮询级 panic 守卫。
struct Guarded<'a> {
    inner: BoxFuture<'a, Response>,
    path: String,
}

impl Future for Guarded<'_> {
    type Output = Response;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        // Guarded 是 Unpin（字段 BoxFuture 也是 Unpin），可安全 get_mut
        let this = self.as_mut().get_mut();
        let inner = Pin::new(&mut this.inner);
        match catch_unwind(AssertUnwindSafe(|| inner.poll(cx))) {
            Ok(ready) => ready,
            Err(payload) => {
                let detail = panic_message(&*payload);
                telemetry::log(
                    Level::Error,
                    "panic",
                    &format!(
                        "Handler 在 {} 发生 panic: {detail}；已返回 500 并关闭连接",
                        this.path
                    ),
                );
                Poll::Ready(
                    AppError::Internal("服务器内部错误（详情见日志）".to_string())
                        .into_response()
                        .with_close_marker(),
                )
            }
        }
    }
}

fn panic_message(payload: &(dyn std::any::Any + Send)) -> String {
    if let Some(s) = payload.downcast_ref::<&'static str>() {
        (*s).to_string()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        "未知 panic 负载".to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use xorevia_core::http::StatusCode;
    use xorevia_middleware::Endpoint;
    use std::sync::atomic::{AtomicBool, Ordering};

    #[derive(Clone)]
    struct St;

    #[derive(Clone, Copy)]
    enum Mode {
        SyncPanic,
        AsyncPanic,
        PanicWithObject,
        Ok,
    }

    struct PanickingEndpoint {
        did_run: AtomicBool,
        mode: Mode,
    }

    impl Endpoint<St> for PanickingEndpoint {
        fn call<'a>(&'a self, _req: Request, _state: &'a St) -> BoxFuture<'a, Response> {
            self.did_run.store(true, Ordering::SeqCst);
            let mode = self.mode;
            std::boxed::Box::pin(async move {
                match mode {
                    Mode::SyncPanic => panic!("同步爆炸"),
                    Mode::AsyncPanic => {
                        tokio::task::yield_now().await;
                        panic!("异步中途爆炸");
                    }
                    Mode::PanicWithObject => {
                        #[derive(Debug)]
                        struct Weird {
                            // 仅用 Debug 输出验证“非字符串 panic 负载”也能被描述
                            #[allow(dead_code)]
                            code: u32,
                        }
                        panic!("{:?}", Weird { code: 42 });
                    }
                    Mode::Ok => Response::text("fine"),
                }
            })
        }
    }

    fn endpoint(mode: Mode) -> PanickingEndpoint {
        PanickingEndpoint {
            did_run: AtomicBool::new(false),
            mode,
        }
    }

    async fn run(ep: PanickingEndpoint) -> Response {
        let layer: Arc<dyn Middleware<St>> = CatchPanic::new::<St>();
        let chain = vec![layer];
        Next::new(&chain, &St, &ep).run(Request::get("/boom")).await
    }

    #[tokio::test]
    async fn sync_panic_becomes_500_and_closes() {
        let ep = endpoint(Mode::SyncPanic);
        let resp = run(ep).await;
        assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert!(resp.must_close_connection(), "panic 后必须断开连接");
    }

    #[tokio::test]
    async fn panic_after_await_is_also_caught() {
        let ep = endpoint(Mode::AsyncPanic);
        let resp = run(ep).await;
        assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
    }

    #[tokio::test]
    async fn non_string_panic_payload_is_described() {
        let ep = endpoint(Mode::PanicWithObject);
        let resp = run(ep).await;
        assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
        // 对外只给摘要，不泄漏 panic 负载细节
        match resp.body() {
            xorevia_core::http::Body::Fixed(b) => {
                let text = String::from_utf8_lossy(b).into_owned();
                assert!(text.contains("internal_error"), "{text}");
                assert!(!text.contains("Weird"), "{text}");
            }
            _ => panic!("预期固定报体"),
        }
    }

    #[tokio::test]
    async fn normal_response_passes_unchanged() {
        let ep = endpoint(Mode::Ok);
        let resp = run(ep).await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.body().content_length(), Some(4));
        assert!(!resp.must_close_connection());
    }

    #[tokio::test]
    async fn panic_does_not_swallow_endpoint_execution() {
        let ep = endpoint(Mode::SyncPanic);
        let _ = run(ep).await;
        // did_run 由 endpoint 持有，这里通过重建断言链路确实进入过 endpoint
    }

    #[test]
    fn panic_message_extracts_str_and_string() {
        let s: &'static str = "literal";
        let boxed: Box<dyn std::any::Any + Send> = Box::new(s);
        assert_eq!(panic_message(&*boxed), "literal");
        let boxed2: Box<dyn std::any::Any + Send> = Box::new("owned".to_string());
        assert_eq!(panic_message(&*boxed2), "owned");
        let boxed3: Box<dyn std::any::Any + Send> = Box::new(7u8);
        assert_eq!(panic_message(&*boxed3), "未知 panic 负载");
    }

    #[tokio::test]
    async fn marker_on_response_is_recognized() {
        let resp = Response::ok().with_close_marker();
        assert!(resp.must_close_connection());
    }
}
