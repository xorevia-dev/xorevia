//! # xorevia-sub-filter — 响应报体字符串替换（Nginx `sub_filter` 的等价物）
//!
//! 典型用途：把上游 HTML 里的 `http://` 改成 `https://`、替换品牌名、给静态页
//! 注入占位内容。Nginx 的 `sub_filter` 默认**大小写不敏感**且**只替换一次**
//! （`sub_filter_once on`），本 crate 保持这两个默认。
//!
//! ## 与 Nginx 的边界
//!
//! - 只处理 `Body::Fixed` 的文本响应（默认 `text/html`）；文件/流式不为了替换而
//!   整包缓冲，保持原样。
//! - 匹配串与替换串都允许含变量（与 nginx 一致）：不含 `$` 的规则走字节快路径，
//!   含变量的规则在**每个请求**上按 `Facts` 求值后再替换。未知变量在构造期报错
//!   （`Template::compile` 的编译期白名单），不存在运行期静默空值。
//! - 报体被改写后默认**移除 `Last-Modified`**（nginx `sub_filter_last_modified off` 的
//!   默认口径：改过的字节不再对应原文件的修改时间）；`last_modified(true)` 对应
//!   指令的 `on`，保留原头。
//! - 替换在压缩前发生（装配顺序：压缩在外层），并且跳过已带 `Content-Encoding` 的
//!   响应——在 gzip 字节里替换明文只会破坏表示。
//! - `Content-Length` 由编码器按新报体重算，不手写。

use std::sync::Arc;

use xorevia_core::context::{BoxFuture, PeerInfo, RequestIdValue, TlsEstablished};
use xorevia_core::http::headers::KnownHeader;
use xorevia_core::http::{Body, Request, Response};
use xorevia_core::util::addr::normalize_mapped;
use xorevia_core::util::clock;
use xorevia_middleware::{Middleware, Next};
use xorevia_vars::{Facts, Template};

/// 构造期错误。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubFilterError(pub String);

impl std::fmt::Display for SubFilterError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "非法 sub_filter 规则: {}", self.0)
    }
}

impl std::error::Error for SubFilterError {}

/// 响应报体字符串替换中间件。
#[derive(Clone, Debug)]
pub struct SubFilter {
    rules: Vec<Rule>,
    once: bool,
    ignore_case: bool,
    types: Option<Vec<String>>,
    last_modified: bool,
}

/// 一条 `sub_filter <from> <to>;`。
#[derive(Clone, Debug)]
struct Rule {
    from: Pattern,
    to: Pattern,
}

/// 规则里的一个字符串：不含变量时保留字节原样，含变量时编译成模板。
#[derive(Clone, Debug)]
enum Pattern {
    Literal(Vec<u8>),
    Var(Template),
}

impl Pattern {
    fn compile(raw: &[u8]) -> Result<Pattern, SubFilterError> {
        match std::str::from_utf8(raw) {
            Ok(s) if s.contains('$') => Template::compile(s)
                .map(Pattern::Var)
                .map_err(|e| SubFilterError(format!("{e}"))),
            _ => Ok(Pattern::Literal(raw.to_vec())),
        }
    }

    fn resolve(&self, facts: &Facts) -> Vec<u8> {
        match self {
            Pattern::Literal(b) => b.clone(),
            // 头部变量从 `facts.headers` / `facts.sent_headers` 直接取，无需外部 lookup。
            Pattern::Var(t) => t.render(facts, &|_| None).into_bytes(),
        }
    }
}

impl Default for SubFilter {
    fn default() -> Self {
        SubFilter::new()
    }
}

impl SubFilter {
    pub fn new() -> SubFilter {
        SubFilter {
            rules: Vec::new(),
            once: true,
            ignore_case: true,
            types: None,
            last_modified: false,
        }
    }

    /// `sub_filter <from> <to>;`
    ///
    /// 两个字符串都可以含变量；含 `$` 的规则在请求期按 `Facts` 求值。未知变量
    /// 在构造期通过 `Template::compile` 的白名单直接拒绝。
    pub fn replace(
        mut self,
        from: impl AsRef<[u8]>,
        to: impl AsRef<[u8]>,
    ) -> Result<SubFilter, SubFilterError> {
        let from = from.as_ref();
        if from.is_empty() {
            return Err(SubFilterError("匹配串不能为空".into()));
        }
        self.rules.push(Rule {
            from: Pattern::compile(from)?,
            to: Pattern::compile(to.as_ref())?,
        });
        Ok(self)
    }

    /// `sub_filter_once on|off;`（默认 on）。
    pub fn once(mut self, on: bool) -> SubFilter {
        self.once = on;
        self
    }

    /// `sub_filter_types ...;`（默认只处理 `text/html`）。
    pub fn types(mut self, types: &[&str]) -> SubFilter {
        self.types = Some(
            types
                .iter()
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .collect(),
        );
        self
    }

    /// 是否大小写不敏感（默认 true，与 Nginx 一致）。
    pub fn ignore_case(mut self, on: bool) -> SubFilter {
        self.ignore_case = on;
        self
    }

    /// `sub_filter_last_modified on|off;`（默认 off：报体被改写后移除 `Last-Modified`）。
    pub fn last_modified(mut self, on: bool) -> SubFilter {
        self.last_modified = on;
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

    fn rewrite(&self, body: &[u8], facts: &Facts) -> Vec<u8> {
        let mut out = body.to_vec();
        for rule in &self.rules {
            let from = rule.from.resolve(facts);
            // 变量求值后为空（例如缺失的头）时不匹配，避免把整个报体都替换掉。
            if from.is_empty() {
                continue;
            }
            let to = rule.to.resolve(facts);
            out = replace(&out, &from, &to, self.once, self.ignore_case);
        }
        out
    }
}

impl<S: Clone + Send + Sync + 'static> Middleware<S> for SubFilter {
    fn handle<'a>(&'a self, req: Request, next: Next<'a, S>) -> BoxFuture<'a, Response> {
        let this = self.clone();
        std::boxed::Box::pin(async move {
            // 变量求值事实必须在 `next.run` 前快照（请求会被消费）；响应侧字段后补。
            let mut facts = facts_of(&req);
            let mut resp = next.run(req).await;
            let status = resp.status().as_u16();
            if status < 200 || status == 204 || status == 304 {
                return resp;
            }
            if !this.applies_to(&resp) || this.rules.is_empty() {
                return resp;
            }
            let Some(body) = resp.body().as_bytes() else {
                return resp;
            };
            facts.status = status;
            facts.sent_headers = resp.headers().clone();
            let bytes = this.rewrite(body, &facts);
            if bytes.len() == body.len() && bytes == body {
                return resp;
            }
            *resp.body_mut() = Body::fixed(bytes);
            // 改写后的字节不再对应原文件的修改时间：默认按 nginx
            // `sub_filter_last_modified off` 移除该头。
            if !this.last_modified {
                resp.headers_mut().remove(KnownHeader::LastModified);
            }
            resp
        })
    }
}

/// 单条规则替换：`once` 为 true 时只替换第一处；`ignore_case` 只对 ASCII 生效。
fn replace(hay: &[u8], from: &[u8], to: &[u8], once: bool, ignore_case: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(hay.len());
    let mut i = 0;
    while i < hay.len() {
        if i + from.len() <= hay.len() && eq(&hay[i..i + from.len()], from, ignore_case) {
            out.extend_from_slice(to);
            i += from.len();
            if once {
                out.extend_from_slice(&hay[i..]);
                return out;
            }
        } else {
            out.push(hay[i]);
            i += 1;
        }
    }
    out
}

fn facts_of(req: &Request) -> Facts {
    let peer = req.extensions().get::<PeerInfo>();
    let secure = req
        .extensions()
        .get::<TlsEstablished>()
        .is_some_and(|v| v.0);
    Facts {
        remote_addr: peer
            .map(|p| normalize_mapped(p.addr.ip()).to_string())
            .unwrap_or_default(),
        remote_port: peer.map(|p| p.addr.port()).unwrap_or(0),
        request_id: req
            .extensions()
            .get::<RequestIdValue>()
            .map(|v| v.0.clone())
            .unwrap_or_default(),
        host: req.host().unwrap_or("").to_string(),
        uri: req.uri().decoded_path().into_owned(),
        request_uri: req.uri().path_and_query(),
        query_string: req.uri().query().unwrap_or("").to_string(),
        scheme: if secure { "https" } else { "http" }.to_string(),
        method: req.method().as_str().to_string(),
        protocol: format!("{:?}", req.version()),
        headers: req.headers().clone(),
        now_secs: clock::now_secs(),
        ..Facts::default()
    }
}

fn eq(a: &[u8], b: &[u8], ignore_case: bool) -> bool {
    a.len() == b.len()
        && a.iter().zip(b).all(|(x, y)| {
            if ignore_case {
                x.eq_ignore_ascii_case(y)
            } else {
                x == y
            }
        })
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
        &'static str,
        Option<&'static str>,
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
            if let Some(lm) = self.4 {
                resp.headers_mut().insert(KnownHeader::LastModified, lm);
            }
            *resp.body_mut() = Body::fixed(self.2);
            std::boxed::Box::pin(async move { resp })
        }
    }

    async fn run(layer: SubFilter, ct: Option<&'static str>, body: &'static str) -> Response {
        run_ce(layer, ct, body, None).await
    }

    async fn run_ce(
        layer: SubFilter,
        ct: Option<&'static str>,
        body: &'static str,
        ce: Option<&'static str>,
    ) -> Response {
        let layers: Vec<Arc<dyn Middleware<St>>> = vec![Arc::new(layer)];
        Next::new(&layers, &St, &Fixed(StatusCode::OK, ct, body, ce, None))
            .run(Request::build(Method::Get, "/", HeaderMap::new(), Body::Empty).unwrap())
            .await
    }

    async fn run_lm(layer: SubFilter, body: &'static str, lm: &'static str) -> Response {
        let layers: Vec<Arc<dyn Middleware<St>>> = vec![Arc::new(layer)];
        Next::new(
            &layers,
            &St,
            &Fixed(StatusCode::OK, Some("text/html"), body, None, Some(lm)),
        )
        .run(Request::build(Method::Get, "/", HeaderMap::new(), Body::Empty).unwrap())
        .await
    }

    fn text(resp: &Response) -> String {
        String::from_utf8_lossy(resp.body().as_bytes().unwrap_or(&[])).into_owned()
    }

    #[tokio::test]
    async fn replaces_case_insensitively_once_by_default() {
        let layer = SubFilter::new().replace("http://", "https://").unwrap();
        let resp = run(layer, Some("text/html"), "HTTP://a http://b").await;
        assert_eq!(text(&resp), "https://a http://b");
    }

    #[tokio::test]
    async fn once_off_replaces_all() {
        let layer = SubFilter::new().replace("foo", "bar").unwrap().once(false);
        let resp = run(layer, Some("text/html"), "foo foo FOO").await;
        assert_eq!(text(&resp), "bar bar bar");
    }

    #[tokio::test]
    async fn honors_types_and_skips_encoded() {
        let layer = SubFilter::new().replace("a", "b").unwrap();
        let resp = run(layer.clone(), Some("application/json"), "a").await;
        assert_eq!(text(&resp), "a");
        let resp = run_ce(layer, Some("text/html"), "a", Some("gzip")).await;
        assert_eq!(text(&resp), "a");
    }

    #[tokio::test]
    async fn empty_needle_is_rejected() {
        assert!(SubFilter::new().replace("", "x").is_err());
    }

    #[tokio::test]
    async fn modified_body_drops_last_modified_unless_keep_is_on() {
        let layer = SubFilter::new().replace("hello", "world").unwrap();
        let resp = run_lm(layer.clone(), "hello", "Wed, 21 Oct 2015 07:28:00 GMT").await;
        assert_eq!(text(&resp), "world");
        assert!(
            resp.headers().get(KnownHeader::LastModified).is_none(),
            "默认（sub_filter_last_modified off）必须移除 Last-Modified"
        );

        let resp = run_lm(
            layer.last_modified(true),
            "hello",
            "Wed, 21 Oct 2015 07:28:00 GMT",
        )
        .await;
        assert_eq!(text(&resp), "world");
        assert!(
            resp.headers().get(KnownHeader::LastModified).is_some(),
            "last_modified(true) 对应指令的 on，应保留原头"
        );

        // 没有实际改写就什么都不动
        let resp = run_lm(
            SubFilter::new().replace("nope", "x").unwrap(),
            "hello",
            "Wed, 21 Oct 2015 07:28:00 GMT",
        )
        .await;
        assert!(resp.headers().get(KnownHeader::LastModified).is_some());
    }

    async fn run_req(
        layer: SubFilter,
        ct: &'static str,
        body: &'static str,
        req: Request,
    ) -> Response {
        let layers: Vec<Arc<dyn Middleware<St>>> = vec![Arc::new(layer)];
        Next::new(
            &layers,
            &St,
            &Fixed(StatusCode::OK, Some(ct), body, None, None),
        )
        .run(req)
        .await
    }

    #[tokio::test]
    async fn replacement_can_reference_request_variables() {
        let mut headers = HeaderMap::new();
        headers.insert("host", "example.com");
        let req = Request::build(Method::Get, "/page", headers, Body::Empty).unwrap();
        let layer = SubFilter::new().replace("APP", "$host").unwrap();
        let resp = run_req(layer, "text/html", "APP", req).await;
        assert_eq!(text(&resp), "example.com");
    }

    #[tokio::test]
    async fn match_string_can_reference_request_variables() {
        let req = Request::build(Method::Get, "/page", HeaderMap::new(), Body::Empty).unwrap();
        let layer = SubFilter::new().replace("$uri", "rewritten").unwrap();
        let resp = run_req(layer, "text/html", "/page", req).await;
        assert_eq!(text(&resp), "rewritten");
    }

    #[tokio::test]
    async fn empty_resolved_needle_is_skipped() {
        // `$http_x_absent` 求值为空：不能把"空串"当成匹配（否则整个报体都会被替换）。
        let req = Request::build(Method::Get, "/page", HeaderMap::new(), Body::Empty).unwrap();
        let layer = SubFilter::new().replace("$http_x_absent", "X").unwrap();
        let resp = run_req(layer, "text/html", "abc", req).await;
        assert_eq!(text(&resp), "abc");
    }

    #[test]
    fn unknown_variable_is_rejected_at_build() {
        assert!(SubFilter::new().replace("a", "$nope").is_err());
    }

    #[test]
    fn byte_safe_replacement() {
        assert_eq!(
            replace(b"a\xffa", b"a", b"b", false, false),
            b"b\xffb".to_vec()
        );
    }
}
