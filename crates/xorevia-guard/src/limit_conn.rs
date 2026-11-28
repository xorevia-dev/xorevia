//! 键级并发限制：对应 Nginx `limit_conn_zone` + `limit_conn`。
//!
//! 与全局 [`crate::max_concurrency`] 的分工：全局闸门保护的是**进程**，
//! 这里保护的是**某个维度**（单 IP、单 API key、单路径）——同一维度内超过上限立刻拒绝，
//! 不同维度互不影响。计数键为空（例如没带配置的头）时**不限制**，与 Nginx 的
//! “变量为空则跳过”一致，避免把一批匿名请求误并成一个巨大的桶。
//!
//! 计数器在响应**生成完毕**时归还（与 [`crate::max_concurrency`] 同一口径）。
//! 长连接协议（SSE / WebSocket）在响应头产出后就不再计入，这一边界见
//! `agent/13`，不要据此做“限制同时在线的流式连接数”的承诺。

use std::sync::Arc;

use xorevia_core::context::BoxFuture;
use xorevia_core::error::AppError;
use xorevia_core::http::headers::KnownHeader;
use xorevia_core::http::{IntoResponse, Request, Response, StatusCode};
use xorevia_core::util::sharded::ShardedMap;
use xorevia_middleware::{Middleware, Next};

/// 并发计数的分组键（对应 `limit_conn_zone` 里的变量）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConnKey {
    /// 客户端 IP（`$binary_remote_addr`；经 `RealIp` 还原后取还原值）
    Ip,
    /// 某个请求头（`$http_<name>`）；缺失或为空 → 不限制
    Header(String),
    /// 解码后的请求路径（同一路径全局共享一个计数）
    Path,
}

impl ConnKey {
    /// `$http_x_api_key` 之类的写法 → 头名。
    pub fn header(name: impl Into<String>) -> ConnKey {
        ConnKey::Header(name.into())
    }

    fn key_of(&self, req: &Request) -> Option<String> {
        match self {
            ConnKey::Ip => {
                // 取法只有一份：`Request::client_ip`（`trust_proxy` 为假用 TCP 对端，
                // 为真取 XFF **最右**段）。拿不到地址时归入同一桶：
                // 宁可保守限流，也不放行一批无地址请求。
                Some(
                    req.client_ip()
                        .map(|ip| ip.to_string())
                        .unwrap_or_else(|| "unknown".to_string()),
                )
            }
            ConnKey::Header(name) => req
                .headers()
                .get(name.as_str())
                .and_then(|v| std::str::from_utf8(v).ok())
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .map(str::to_string),
            ConnKey::Path => Some(req.uri().decoded_path().into_owned()),
        }
    }
}

/// 键级并发限制中间件。
pub struct LimitConn {
    limit: usize,
    key: ConnKey,
    status: StatusCode,
    counts: Arc<ShardedMap<String, usize>>,
}

impl LimitConn {
    /// 每个客户端 IP 最多 `limit` 个并发请求（`limit_conn addr N`）。
    pub fn per_ip<S: Clone + Send + Sync + 'static>(limit: usize) -> Arc<dyn Middleware<S>> {
        Arc::new(LimitConn::new(limit, ConnKey::Ip))
    }

    /// 每个请求头值最多 `limit` 个并发请求；头缺失/为空时放行。
    pub fn per_header<S: Clone + Send + Sync + 'static>(
        limit: usize,
        header: &str,
    ) -> Arc<dyn Middleware<S>> {
        Arc::new(LimitConn::new(limit, ConnKey::header(header)))
    }

    pub fn new(limit: usize, key: ConnKey) -> LimitConn {
        LimitConn {
            limit,
            key,
            status: StatusCode::SERVICE_UNAVAILABLE,
            counts: Arc::new(ShardedMap::new()),
        }
    }

    /// `limit_conn_status <code>;`（默认 503）。
    pub fn with_status(mut self, status: StatusCode) -> LimitConn {
        self.status = status;
        self
    }

    /// 当前仍有并发计数的键数量（观测用；全部归还后应为 0）。
    pub fn active_keys(&self) -> usize {
        self.counts.len()
    }

    /// 尝试占用一个名额；`limit == 0` 时顺手清掉刚插入的空条目。
    fn acquire(&self, key: &str) -> bool {
        let limit = self.limit;
        let admitted = self.counts.get_or_insert_with(
            key.to_string(),
            || 0,
            |v| {
                if *v >= limit {
                    false
                } else {
                    *v += 1;
                    true
                }
            },
        );
        if !admitted && limit == 0 {
            // 没有这一段，limit=0 会让每个新键留下一个 0：键表随流量无界增长
            self.counts
                .update_entry(&key.to_string(), |v| ((), *v == 0));
        }
        admitted
    }

    fn reject(&self) -> Response {
        let msg = "当前键的并发请求数已达上限，请稍后重试";
        let err = if self.status == StatusCode::SERVICE_UNAVAILABLE {
            AppError::ServiceUnavailable(msg.to_string())
        } else {
            AppError::custom(self.status, msg)
        };
        err.with_header(KnownHeader::RetryAfter, "1")
            .into_response()
    }
}

/// 名额归还器：无论处理链正常返回还是 panic 展开，都递减计数。
struct ConnGuard {
    counts: Arc<ShardedMap<String, usize>>,
    key: String,
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.counts.update_entry(&self.key, |v| {
            *v = v.saturating_sub(1);
            ((), *v == 0)
        });
    }
}

impl<S> Middleware<S> for LimitConn
where
    S: Clone + Send + Sync + 'static,
{
    fn handle<'a>(&'a self, req: Request, next: Next<'a, S>) -> BoxFuture<'a, Response> {
        let Some(key) = self.key.key_of(&req) else {
            return next.run(req);
        };
        if !self.acquire(&key) {
            return std::boxed::Box::pin(async move { self.reject() });
        }
        let guard = ConnGuard {
            counts: self.counts.clone(),
            key,
        };
        std::boxed::Box::pin(async move {
            let resp = next.run(req).await;
            drop(guard);
            resp
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use xorevia_core::http::{Body, HeaderMap, Method};
    use xorevia_middleware::Endpoint;
    use std::sync::Arc;
    use tokio::sync::{Notify, Semaphore};

    #[derive(Clone)]
    struct St;

    /// 请求进入后挂起，直到测试放出许可；用于制造真实并发。
    struct Gate {
        started: Arc<Notify>,
        release: Arc<Semaphore>,
    }

    impl Gate {
        fn new() -> Gate {
            Gate {
                started: Arc::new(Notify::new()),
                release: Arc::new(Semaphore::new(0)),
            }
        }

        /// 不需要挂起的处理器：预放行足够多的许可。
        fn free() -> Gate {
            let g = Gate::new();
            g.release.add_permits(16);
            g
        }
    }

    impl Endpoint<St> for Gate {
        fn call<'a>(&'a self, _req: Request, _state: &'a St) -> BoxFuture<'a, Response> {
            let started = self.started.clone();
            let release = self.release.clone();
            std::boxed::Box::pin(async move {
                started.notify_one();
                let _permit = release.acquire().await.expect("放行");
                Response::text("ok")
            })
        }
    }

    fn req(path: &str, headers: &[(&str, &str)], peer: &str) -> Request {
        let mut r = Request::build(Method::Get, path, HeaderMap::new(), Body::Empty).expect("请求");
        for (k, v) in headers {
            r.headers_mut().insert(*k, *v);
        }
        r.set_remote_addr(peer.parse().expect("对端"));
        r
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn per_ip_allows_up_to_limit_and_rejects_extra() {
        let layer = Arc::new(LimitConn::new(1, ConnKey::Ip));
        let held = Gate::new();
        let started = held.started.clone();
        let release = held.release.clone();

        let task = {
            let layer = layer.clone();
            tokio::spawn(async move {
                let chain: Vec<Arc<dyn Middleware<St>>> = vec![layer];
                Next::new(&chain, &St, &held)
                    .run(req("/x", &[], "203.0.113.7:4000"))
                    .await
            })
        };
        started.notified().await;

        // 同一 IP 的第二个请求被拒，且不进入处理器
        let busy = Gate::free();
        let second = Next::new(&[layer.clone() as Arc<dyn Middleware<St>>], &St, &busy)
            .run(req("/x", &[], "203.0.113.7:5000"))
            .await;
        assert_eq!(second.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            second.headers().get(KnownHeader::RetryAfter),
            Some(b"1".as_slice())
        );

        // 不同 IP 不受影响
        let other = Next::new(&[layer as Arc<dyn Middleware<St>>], &St, &busy)
            .run(req("/x", &[], "198.51.100.8:4000"))
            .await;
        assert_eq!(other.status(), StatusCode::OK, "不同 IP 应各有名额");

        release.add_permits(1);
        assert_eq!(task.await.unwrap().status(), StatusCode::OK);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn header_key_scopes_by_value_and_ignores_missing() {
        let layer = Arc::new(LimitConn::new(1, ConnKey::header("x-api-key")));
        let held = Gate::new();
        let started = held.started.clone();
        let release = held.release.clone();

        let task = {
            let layer = layer.clone();
            tokio::spawn(async move {
                let chain: Vec<Arc<dyn Middleware<St>>> = vec![layer];
                Next::new(&chain, &St, &held)
                    .run(req("/x", &[("x-api-key", "a")], "1.1.1.1:1"))
                    .await
            })
        };
        started.notified().await;

        let free = Gate::free();
        // 相同 key：拒绝
        let same = Next::new(&[layer.clone() as Arc<dyn Middleware<St>>], &St, &free)
            .run(req("/x", &[("x-api-key", "a")], "1.1.1.1:2"))
            .await;
        assert_eq!(same.status(), StatusCode::SERVICE_UNAVAILABLE);

        // 不同 key：放行
        let other = Next::new(&[layer.clone() as Arc<dyn Middleware<St>>], &St, &free)
            .run(req("/x", &[("x-api-key", "b")], "1.1.1.1:3"))
            .await;
        assert_eq!(other.status(), StatusCode::OK);

        // 头缺失 / 空值：不计数，哪怕 limit=1
        for r in [
            req("/x", &[], "1.1.1.1:4"),
            req("/x", &[("x-api-key", "  ")], "1.1.1.1:5"),
        ] {
            let resp = Next::new(&[layer.clone() as Arc<dyn Middleware<St>>], &St, &free)
                .run(r)
                .await;
            assert_eq!(resp.status(), StatusCode::OK);
        }

        release.add_permits(1);
        assert_eq!(task.await.unwrap().status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn zero_limit_rejects_and_leaves_no_keys() {
        let layer = Arc::new(LimitConn::new(0, ConnKey::Ip));
        let chain: Vec<Arc<dyn Middleware<St>>> = vec![layer.clone()];
        let resp = Next::new(&chain, &St, &Gate::free())
            .run(req("/x", &[], "203.0.113.7:4000"))
            .await;
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(layer.active_keys(), 0, "被拒的空计数不得泄漏");
    }

    #[tokio::test]
    async fn custom_status_is_respected() {
        let layer =
            Arc::new(LimitConn::new(0, ConnKey::Ip).with_status(StatusCode::TOO_MANY_REQUESTS));
        let chain: Vec<Arc<dyn Middleware<St>>> = vec![layer];
        let resp = Next::new(&chain, &St, &Gate::free())
            .run(req("/x", &[], "203.0.113.7:4000"))
            .await;
        assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(resp.headers().get(KnownHeader::RetryAfter).is_some());
    }

    #[tokio::test]
    async fn counter_is_returned_after_completion() {
        let layer = Arc::new(LimitConn::new(2, ConnKey::Ip));
        let chain: Vec<Arc<dyn Middleware<St>>> = vec![layer.clone()];
        let resp = Next::new(&chain, &St, &Gate::free())
            .run(req("/x", &[], "203.0.113.7:4000"))
            .await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(layer.active_keys(), 0, "响应生成后计数必须归还并删除空键");
    }

    #[tokio::test]
    async fn path_key_limits_the_same_path_across_clients() {
        let layer = Arc::new(LimitConn::new(1, ConnKey::Path));
        let held = Gate::new();
        let started = held.started.clone();
        let release = held.release.clone();

        let task = {
            let layer = layer.clone();
            tokio::spawn(async move {
                let chain: Vec<Arc<dyn Middleware<St>>> = vec![layer];
                Next::new(&chain, &St, &held)
                    .run(req("/shared", &[], "1.1.1.1:1"))
                    .await
            })
        };
        started.notified().await;

        let free = Gate::free();
        let same_path = Next::new(&[layer.clone() as Arc<dyn Middleware<St>>], &St, &free)
            .run(req("/shared", &[], "2.2.2.2:1"))
            .await;
        assert_eq!(same_path.status(), StatusCode::SERVICE_UNAVAILABLE);

        let other_path = Next::new(&[layer as Arc<dyn Middleware<St>>], &St, &free)
            .run(req("/other", &[], "2.2.2.2:2"))
            .await;
        assert_eq!(other_path.status(), StatusCode::OK);

        release.add_permits(1);
        assert_eq!(task.await.unwrap().status(), StatusCode::OK);
    }
}
