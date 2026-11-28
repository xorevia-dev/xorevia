//! # xorevia-addition — 响应报体前后追加（Nginx `addition` 模块的等价物）
//!
//! Nginx 的 `add_before_body` / `add_after_body` 是**子请求**过滤器：把另一个
//! location 的内容插到原响应前后。本 crate 保留"前后追加"这一客户端可观察行为，
//! 但把来源收窄为**调用方给定的字节**（子请求版本已经在 `xorevia-errors` / 内部派发
//! 里证明代价不小——每次都要重跑一张路由表）。需要动态页脚时，在 handler 里拼好
//! 再返回，或用 `map_response`。
//!
//! ## 边界
//!
//! - 只处理 `Body::Fixed`；文件/流式响应不为了追加而整包缓冲（与静态引擎的取向一致）。
//! - 默认只作用于 `text/html`（与 nginx `addition_types` 默认一致），可用 [`Addition::types`] 覆盖。
//! - 有 `Content-Encoding` 时跳过：在 gzip/deflate 字节前后拼明文会直接破坏表示。
//! - 1xx/204/304 不改（没有报体）。
//! - 长度由编码器按新 `Body` 重算，不手写 `Content-Length`。

use std::sync::Arc;

use xorevia_core::context::BoxFuture;
use xorevia_core::http::headers::KnownHeader;
use xorevia_core::http::{Body, Request, Response};
use xorevia_middleware::{Middleware, Next};

/// 响应报体前后追加中间件。
#[derive(Clone, Debug, Default)]
pub struct Addition {
    before: Vec<u8>,
    after: Vec<u8>,
    types: Option<Vec<String>>,
}

impl Addition {
    pub fn new() -> Addition {
        Addition::default()
    }

    /// `add_before_body`：插到报体之前。
    pub fn before(mut self, bytes: impl Into<Vec<u8>>) -> Addition {
        self.before = bytes.into();
        self
    }

    /// `add_after_body`：插到报体之后。
    pub fn after(mut self, bytes: impl Into<Vec<u8>>) -> Addition {
        self.after = bytes.into();
        self
    }

    /// `addition_types`：覆盖默认的 `text/html`。
    pub fn types(mut self, types: &[&str]) -> Addition {
        self.types = Some(
            types
                .iter()
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .collect(),
        );
        self
    }

    pub fn layer<S: Clone + Send + Sync + 'static>(self) -> Arc<dyn Middleware<S>> {
        Arc::new(self)
    }

    fn applies_to(&self, resp: &Response) -> bool {
        if resp.headers().get(KnownHeader::ContentEncoding).is_some() {
            return false;
        }
        let Some(ct) = resp.headers().get(KnownHeader::ContentType) else {
            return false;
        };
        let Ok(ct) = std::str::from_utf8(ct) else {
            return false;
        };
        let mime = ct
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        match &self.types {
            Some(types) => types.iter().any(|t| t == &mime),
            None => mime == "text/html",
        }
    }
}

impl<S: Clone + Send + Sync + 'static> Middleware<S> for Addition {
    fn handle<'a>(&'a self, req: Request, next: Next<'a, S>) -> BoxFuture<'a, Response> {
        let before = self.before.clone();
        let after = self.after.clone();
        let applies = self.clone();
        std::boxed::Box::pin(async move {
            let mut resp = next.run(req).await;
            let status = resp.status().as_u16();
            if status < 200 || status == 204 || status == 304 {
                return resp;
            }
            if !applies.applies_to(&resp) {
                return resp;
            }
            let Some(body) = resp.body().as_bytes() else {
                // 文件/流式：不为了追加而整包缓冲
                return resp;
            };
            if before.is_empty() && after.is_empty() {
                return resp;
            }
            let mut out = Vec::with_capacity(before.len() + body.len() + after.len());
            out.extend_from_slice(&before);
            out.extend_from_slice(body);
            out.extend_from_slice(&after);
            *resp.body_mut() = Body::fixed(out);
            resp
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use xorevia_core::http::{HeaderMap, Method, StatusCode};
    use xorevia_middleware::Endpoint;

    #[derive(Clone)]
    struct St;
    struct Fixed(
        StatusCode,
        Option<&'static str>,
        Vec<u8>,
        Option<&'static str>,
    );

    impl Endpoint<St> for Fixed {
        fn call<'a>(&'a self, _req: Request, _state: &'a St) -> BoxFuture<'a, Response> {
            let mut resp = Response::builder().status(self.0).finish();
            if let Some(ct) = self.1 {
                resp.headers_mut().insert(KnownHeader::ContentType, ct);
            }
            if let Some(ce) = self.3 {
                resp.headers_mut().insert(KnownHeader::ContentEncoding, ce);
            }
            *resp.body_mut() = Body::fixed(self.2.clone());
            std::boxed::Box::pin(async move { resp })
        }
    }

    async fn run(
        layer: Addition,
        status: StatusCode,
        ct: Option<&'static str>,
        body: &[u8],
    ) -> Response {
        run_with_ce(layer, status, ct, None, body).await
    }

    async fn run_with_ce(
        layer: Addition,
        status: StatusCode,
        ct: Option<&'static str>,
        ce: Option<&'static str>,
        body: &[u8],
    ) -> Response {
        let layers: Vec<Arc<dyn Middleware<St>>> = vec![Arc::new(layer)];
        Next::new(&layers, &St, &Fixed(status, ct, body.to_vec(), ce))
            .run(Request::build(Method::Get, "/", HeaderMap::new(), Body::Empty).unwrap())
            .await
    }

    #[tokio::test]
    async fn prepends_and_appends_html() {
        let layer = Addition::new().before("<header>").after("</footer>");
        let resp = run(layer, StatusCode::OK, Some("text/html"), b"<main>").await;
        assert_eq!(
            resp.body().as_bytes(),
            Some(b"<header><main></footer>".as_slice())
        );
    }

    #[tokio::test]
    async fn skips_non_html_by_default() {
        let layer = Addition::new().before("x");
        let resp = run(layer, StatusCode::OK, Some("application/json"), b"{}").await;
        assert_eq!(resp.body().as_bytes(), Some(b"{}".as_slice()));
    }

    #[tokio::test]
    async fn custom_types_are_honoured() {
        let layer = Addition::new().after(";").types(&["application/json"]);
        let resp = run(layer, StatusCode::OK, Some("application/json"), b"{}").await;
        assert_eq!(resp.body().as_bytes(), Some(b"{};".as_slice()));
    }

    #[tokio::test]
    async fn skips_encoded_bodies_and_bodiless_statuses() {
        let layer = Addition::new().before("x");
        let resp = run_with_ce(
            layer.clone(),
            StatusCode::OK,
            Some("text/html"),
            Some("gzip"),
            b"gz",
        )
        .await;
        assert_eq!(resp.body().as_bytes(), Some(b"gz".as_slice()));
        let resp = run(layer, StatusCode::NO_CONTENT, Some("text/html"), b"").await;
        assert_eq!(resp.body().content_length(), Some(0));
    }
}
