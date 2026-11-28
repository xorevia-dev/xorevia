//! 请求追踪中间件：请求 ID、耗时、状态码、字节数，并写入指标。

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use xorevia_core::context::BoxFuture;
use xorevia_core::http::headers::KnownHeader;
use xorevia_core::http::{Request, Response};
use xorevia_core::util::clock::now_millis;
use xorevia_middleware::{Middleware, Next, RequestIdValue};
use xorevia_telemetry::{self as telemetry, Level, metrics};

/// 每进程递增的种子，混入时间后做 splitmix 混淆，避免请求 ID 可预测。
static SEQ: AtomicU64 = AtomicU64::new(0);

/// 生成 16 位十六进制请求 ID（无外部依赖）。
pub fn gen_request_id() -> String {
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let seed = now_millis() ^ (seq << 20) ^ (std::process::id() as u64) << 7;
    // splitmix64 finalizer
    let mut z = seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^= z >> 31;
    format!("{z:016x}")
}

/// 追踪层。
pub struct TraceLog {
    /// 超过该耗时升级为 WARN 日志。
    pub slow_threshold: Duration,
    /// 是否记录每个请求（关闭后仅记录慢请求与 4xx/5xx）。
    pub verbose: bool,
}

impl TraceLog {
    #[allow(clippy::new_ret_no_self)] // builder 统一返回中间件层。
    pub fn new<S: Clone + Send + Sync + 'static>() -> Arc<dyn Middleware<S>> {
        Arc::new(TraceLog {
            slow_threshold: Duration::from_millis(500),
            verbose: true,
        })
    }

    pub fn builder() -> TraceLog {
        TraceLog {
            slow_threshold: Duration::from_millis(500),
            verbose: true,
        }
    }

    pub fn slow_after(mut self, d: Duration) -> TraceLog {
        self.slow_threshold = d;
        self
    }

    pub fn quiet(mut self) -> TraceLog {
        self.verbose = false;
        self
    }

    /// 转为已擦除的中间件（链式注册用）。
    pub fn into_layer<S: Clone + Send + Sync + 'static>(self) -> Arc<dyn Middleware<S>> {
        Arc::new(self)
    }
}

impl<S> Middleware<S> for TraceLog
where
    S: Clone + Send + Sync + 'static,
{
    fn handle<'a>(&'a self, mut req: Request, next: Next<'a, S>) -> BoxFuture<'a, Response> {
        std::boxed::Box::pin(async move {
            // 复用上游传入的合法 request id（仅接受可见 ASCII 且长度 <= 64）
            let incoming = req
                .headers()
                .get(KnownHeader::XRequestId)
                .and_then(|v| std::str::from_utf8(v).ok())
                .filter(|s| {
                    !s.is_empty()
                        && s.len() <= 64
                        && s.bytes().all(|b| b.is_ascii_graphic() || b == b' ')
                });
            let id = match incoming {
                Some(s) => s.to_string(),
                None => {
                    let generated = gen_request_id();
                    req.headers_mut()
                        .insert(KnownHeader::XRequestId, generated.as_str());
                    generated
                }
            };
            let body_in = req.body().content_length().unwrap_or(0);
            req.extensions_mut().insert(RequestIdValue(id.clone()));

            let method = req.method().clone();
            let path = req.uri().path_and_query();
            let started = Instant::now();

            let mut resp = next.run(req).await;
            let elapsed = started.elapsed();
            let us = elapsed.as_micros().min(u64::MAX as u128) as u64;
            let bytes_out = resp.body().content_length().unwrap_or(0);

            // 响应回写 request id，便于前端与日志对齐
            if !resp.headers().contains(KnownHeader::XRequestId) {
                resp.headers_mut()
                    .append(KnownHeader::XRequestId, id.as_str());
            }

            metrics::record_status(resp.status(), us, body_in, bytes_out);

            let status = resp.status();
            let is_slow = elapsed >= self.slow_threshold;
            let is_problem = status.is_client_error() || status.is_server_error();
            if self.verbose || is_slow || is_problem {
                let level = if status.is_server_error() || is_slow {
                    Level::Warn
                } else if status.is_client_error() {
                    Level::Info
                } else {
                    Level::Debug
                };
                telemetry::log(
                    level,
                    "req",
                    &format!(
                        "{method} {path} -> {status} {}ms id={id} in={body_in} out={bytes_out}",
                        elapsed.as_secs_f64() * 1000.0
                    ),
                );
            }
            resp
        })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::await_holding_lock)] // test_guard serializes process-global metrics on purpose.
    use super::*;
    use xorevia_core::http::{Body, HeaderMap, StatusCode};
    use xorevia_middleware::Endpoint;

    #[derive(Clone)]
    struct St;

    struct Ep(Framing);
    // 关掉 `metrics` 时只有 `Fixed` 会被构造（另两个测试由 cfg 挡住），避免 dead_code 告警
    #[allow(dead_code)]
    #[derive(Clone, Copy)]
    enum Framing {
        Fixed,
        Stream,
        Error,
    }

    impl Endpoint<St> for Ep {
        fn call<'a>(&'a self, _req: Request, _state: &'a St) -> BoxFuture<'a, Response> {
            std::boxed::Box::pin(async move {
                match self.0 {
                    Framing::Fixed => {
                        tokio::time::sleep(Duration::from_millis(2)).await;
                        Response::text("hello-world")
                    }
                    Framing::Stream => {
                        let (_tx, body) = Body::channel(1);
                        Response::builder().body(body)
                    }
                    Framing::Error => Response::bad_request("nope"),
                }
            })
        }
    }

    fn request_with(headers: HeaderMap) -> Request {
        let mut r = Request::build(Method::Get, "/", headers, Body::Empty).expect("ok");
        r.set_body(Body::fixed("12345"));
        r
    }

    use xorevia_core::http::Method;

    /// `metrics` 打开时 `TraceLog` 会写**进程级全局**计数器，因此任何跑链的用例都必须互斥。
    ///
    /// 只有两个用例原本持锁：另外几个同样会累加 `bytes_out`，于是
    /// `streaming_body_reports_unknown_size` 的"增量 < 11"这种**负向断言**会被并发写入打翻
    /// （`--all-features` / workspace 统一效应下必现随机红）。增量断言救不了负向断言，只能全覆盖。
    #[cfg(feature = "metrics")]
    fn metrics_guard() -> std::sync::MutexGuard<'static, ()> {
        xorevia_telemetry::metrics::test_guard()
    }

    /// 关掉 `metrics` 时没有全局态要保护，返回 `()` 让调用点写法保持一致。
    #[cfg(not(feature = "metrics"))]
    fn metrics_guard() {}

    #[tokio::test]
    async fn generates_id_and_echoes_it() {
        let _g = metrics_guard();
        let layer: Arc<dyn Middleware<St>> = TraceLog::new::<St>();
        let chain = vec![layer];
        let resp = Next::new(&chain, &St, &Ep(Framing::Fixed))
            .run(request_with(HeaderMap::new()))
            .await;
        let id = resp
            .headers()
            .get(KnownHeader::XRequestId)
            .expect("响应应带 request id");
        assert_eq!(id.len(), 16, "{}", String::from_utf8_lossy(id));
        assert!(id.iter().all(|b| b.is_ascii_hexdigit()));
    }

    #[tokio::test]
    async fn reuses_trusted_upstream_id() {
        let _g = metrics_guard();
        let mut h = HeaderMap::new();
        h.insert(KnownHeader::XRequestId, "upstream-42");
        let layer: Arc<dyn Middleware<St>> = TraceLog::new::<St>();
        let resp = Next::new(&[layer], &St, &Ep(Framing::Fixed))
            .run(request_with(h))
            .await;
        assert_eq!(
            resp.headers().get(KnownHeader::XRequestId),
            Some(b"upstream-42".as_slice())
        );
    }

    #[tokio::test]
    async fn rejects_illegal_upstream_id() {
        let _g = metrics_guard();
        let mut h = HeaderMap::new();
        // 含控制字符/超长均应被替换
        h.insert(KnownHeader::XRequestId, "bad id with \t tab");
        let layer: Arc<dyn Middleware<St>> = TraceLog::new::<St>();
        let resp = Next::new(&[layer], &St, &Ep(Framing::Fixed))
            .run(request_with(h))
            .await;
        assert_ne!(
            resp.headers().get(KnownHeader::XRequestId),
            Some(b"bad id with \t tab".as_slice())
        );
    }

    #[cfg(feature = "metrics")]
    #[tokio::test]
    async fn records_status_and_latency() {
        // 指标为进程全局状态，串行化后按增量断言
        let _g = metrics_guard();
        let before = metrics::snapshot();
        let layer: Arc<dyn Middleware<St>> = TraceLog::new::<St>();
        let _ = Next::new(std::slice::from_ref(&layer), &St, &Ep(Framing::Fixed))
            .run(request_with(HeaderMap::new()))
            .await;
        let _ = Next::new(&[layer], &St, &Ep(Framing::Error))
            .run(request_with(HeaderMap::new()))
            .await;
        let after = metrics::snapshot();
        // 其它 trace 测试也会写入全局指标，因此只断言下界与增量方向
        assert!(after.total - before.total >= 2, "total delta");
        assert!(after.class_2xx - before.class_2xx >= 1);
        assert!(after.class_4xx - before.class_4xx >= 1);
        assert!(after.latency_sum_us > before.latency_sum_us);
        assert!(after.bytes_in - before.bytes_in >= 10);
        assert!(after.bytes_out - before.bytes_out >= 11);
    }

    #[cfg(feature = "metrics")]
    #[tokio::test]
    async fn streaming_body_reports_unknown_size() {
        let _g = metrics_guard();
        let before = metrics::snapshot();
        let layer: Arc<dyn Middleware<St>> = TraceLog::new::<St>();
        let resp = Next::new(&[layer], &St, &Ep(Framing::Stream))
            .run(request_with(HeaderMap::new()))
            .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let after = metrics::snapshot();
        assert!(
            after.bytes_out - before.bytes_out < 11,
            "流式报体长度未知，不应计入报体字节"
        );
    }

    #[test]
    fn ids_are_unique_and_unpredictable() {
        let a = gen_request_id();
        let b = gen_request_id();
        assert_ne!(a, b);
        assert_eq!(a.len(), 16);
    }

    #[tokio::test]
    async fn quiet_mode_still_runs_chain() {
        let _g = metrics_guard();
        let layer: Arc<dyn Middleware<St>> = Arc::new(TraceLog::builder().quiet());
        let resp = Next::new(&[layer], &St, &Ep(Framing::Fixed))
            .run(request_with(HeaderMap::new()))
            .await;
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn slow_threshold_marks_warn_path_only() {
        // 仅验证阈值配置生效路径不 panic（日志级别由全局控制）
        let _g = metrics_guard();
        let layer: Arc<dyn Middleware<St>> =
            Arc::new(TraceLog::builder().slow_after(Duration::from_nanos(1)));
        let resp = Next::new(&[layer], &St, &Ep(Framing::Fixed))
            .run(request_with(HeaderMap::new()))
            .await;
        assert_eq!(resp.status(), StatusCode::OK);
    }
}
