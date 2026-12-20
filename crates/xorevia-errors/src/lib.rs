//! # xorevia-errors —— 错误页定制（Nginx `error_page` / `recursive_error_pages` 的等价物）
//!
//! ## 解决的是什么问题
//!
//! 框架默认把每个 `AppError` 渲染成 JSON 错误体（`{error, message, status}`）。这对
//! `/api/**` 是对的，但对"浏览器直接打开的页面"是错的：用户看到一个 JSON 片段，
//! 而运维希望看到一张带品牌、带指引的错误页。
//!
//! Nginx 用 `error_page 404 /404.html;` 解决：指定状态码 → 换成一张页面。
//! 本 crate 做同一件事，但有三处按本项目口径收窄：
//!
//! 1. **目标必须是本进程内的一条路由或一个文件，不能是绝对 URL**。
//!    Nginx 允许 `error_page 502 /50x.html` 也允许跳到外站；跳外站会把
//!    "出错的 URL"泄漏给第三方，且用户看到的不是同一个站点，因此这里只接受
//!    进程内路径。
//! 2. **替换只改报体与 `Content-Type`，不改状态码**（除非显式要求）。
//!    Nginx 的 `error_page 404 =200 /ok.html` 用 `=` 改状态码，那是"把 404 伪装成
//!    200"的手段——会让客户端与缓存都误判。本 crate 提供该能力但默认关闭，
//!    且开启时必须逐条显式声明，不给全局开关。
//! 3. **默认递归一层即停**（`recursive_error_pages off` 的口径）：错误页自己再出错时
//!    回落到框架默认的 JSON 错误体，绝不循环。Nginx 默认也是这个行为，
//!    但"开着递归"的人常在错误页里再写错一个路径而打成 500 循环 —— 我们让默认安全。
//!
//! ## 与静态引擎的关系
//!
//! 错误页通常就是静态文件。本 crate **不自己读盘**：它把"错误码 → 内部路径"的
//! 映射交给调用方，调用方用 `xorevia-static` 或任意 handler 去服务那张页面。
//! 这样"错误页走压缩 / 缓存 / Range"与其它静态资源完全同路，不需要第二套实现。

use std::collections::HashMap;
use std::sync::Arc;

use xorevia_core::context::BoxFuture;
use xorevia_core::context::InternalRedirect;
use xorevia_core::context::UpstreamErrorResponse;
use xorevia_core::http::headers::KnownHeader;
use xorevia_core::http::{Request, Response, StatusCode};
use xorevia_middleware::Endpoint;
use xorevia_rt::Dispatcher;
use xorevia_vars::Template;

/// 一条错误页规则。
#[derive(Clone, Debug)]
pub struct Rule {
    /// 命中的状态码
    pub status: StatusCode,
    /// 内部目标路径（`/50x.html`）；必须是进程内路径，不接受绝对 URL
    pub target: String,
    /// 是否把状态码也换成目标的状态（Nginx 的 `=200` 写法）。默认 false。
    pub rewrite_status: Option<StatusCode>,
}

/// 构造期错误。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ErrorPageError {
    /// 目标不是进程内路径
    NotInternalPath(String),
    /// 模板变量不可识别
    BadTemplate(xorevia_vars::VarError),
}

impl std::fmt::Display for ErrorPageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ErrorPageError::NotInternalPath(p) => write!(
                f,
                "错误页目标必须是进程内路径（以 / 开头）或命名 location（以 @ 开头），不接受 {p:?}；跳到外站会泄漏出错 URL 且脱离本站"
            ),
            ErrorPageError::BadTemplate(e) => write!(f, "错误页模板变量错误: {e}"),
        }
    }
}

impl std::error::Error for ErrorPageError {}

/// 构造结果。
pub type Result<T> = std::result::Result<T, ErrorPageError>;

/// 错误页定制器。
///
/// 作为中间件挂在**尽可能外层**（`CatchPanic` 之内即可）：它要能改到由内层
/// 中间件与 handler 产生的错误响应。
#[derive(Clone, Debug, Default)]
pub struct ErrorPages {
    rules: HashMap<u16, Rule>,
    /// 未显式列出时的回落页（Nginx 的 `error_page 500 502 503 504 /50x.html` 是逐条列出，
    /// 这里额外允许一个"其它错误的统一页"）
    fallback: Option<Rule>,
    /// 是否允许错误页自己再套一层错误页（默认 false，防循环）
    recursive: bool,
}

impl ErrorPages {
    pub fn new() -> ErrorPages {
        ErrorPages::default()
    }

    /// `error_page <code> <path>;`
    pub fn on(mut self, status: StatusCode, target: &str) -> Result<ErrorPages> {
        let rule = self.make_rule(status, target, None)?;
        self.rules.insert(status.as_u16(), rule);
        Ok(self)
    }

    /// `error_page <code> =<new> <path>;`（把状态码也换掉；需逐条显式声明）
    pub fn on_with_status(
        mut self,
        status: StatusCode,
        new_status: StatusCode,
        target: &str,
    ) -> Result<ErrorPages> {
        let rule = self.make_rule(status, target, Some(new_status))?;
        self.rules.insert(status.as_u16(), rule);
        Ok(self)
    }

    /// 一条规则覆盖多个状态码（Nginx 的多码写法）。
    pub fn on_many(mut self, statuses: &[StatusCode], target: &str) -> Result<ErrorPages> {
        for s in statuses {
            let rule = self.make_rule(*s, target, None)?;
            self.rules.insert(s.as_u16(), rule);
        }
        Ok(self)
    }

    /// 未列出状态码的统一回落页。
    pub fn fallback(mut self, target: &str) -> Result<ErrorPages> {
        self.fallback = Some(self.make_rule(StatusCode::from_u16(0), target, None)?);
        Ok(self)
    }

    /// `recursive_error_pages on|off;`（默认 off）
    pub fn recursive(mut self, on: bool) -> ErrorPages {
        self.recursive = on;
        self
    }

    fn make_rule(
        &self,
        status: StatusCode,
        target: &str,
        rewrite_status: Option<StatusCode>,
    ) -> Result<Rule> {
        // 进程内目标才接受：`/path` 或 `@named`（nginx `error_page 404 @fallback`），
        // 且不含 scheme 分隔符。命名目标由调用方的 `fetch` 解析到具体端点。
        let is_path = target.starts_with('/');
        let is_named = target.starts_with('@') && target.len() > 1;
        if !(is_path || is_named) || target.contains("://") {
            return Err(ErrorPageError::NotInternalPath(target.to_string()));
        }
        // 模板变量在这里就校验：错误页写错变量名，启动期就要知道
        if target.contains('$') {
            Template::compile(target).map_err(ErrorPageError::BadTemplate)?;
        }
        Ok(Rule {
            status,
            target: target.to_string(),
            rewrite_status,
        })
    }

    /// 规则条数（观测用）。
    pub fn len(&self) -> usize {
        self.rules.len()
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// 取某状态码对应的规则。
    pub fn rule_for(&self, status: StatusCode) -> Option<&Rule> {
        self.rules.get(&status.as_u16()).or(self.fallback.as_ref())
    }

    /// 把一条**已被内层判定为错误**的响应换成错误页。
    ///
    /// 这不是中间件：中间件版本见 [`ErrorPages::layer`]，而这里是纯函数形式，
    /// 供连接层/静态引擎这类"不经过洋葱链"的出错路径复用同一个映射
    /// （协议错误的 400/413/431 由 `xorevia-rt` 直接产出，压根不进中间件链）。
    ///
    /// `fetch` 负责把内部路径服务成实际页面（通常是静态引擎或某个 handler）；
    /// 返回 `None` 表示取不到页面，此时保留原错误响应——**绝不**因为
    /// "错误页自身失败"就把一个 404 变成 200 或空响应。
    pub fn rewrite<F>(&self, resp: Response, fetch: F) -> Response
    where
        F: FnOnce(&str) -> Option<Response>,
    {
        let status = resp.status();
        if !status.is_client_error() && !status.is_server_error() {
            return resp;
        }
        // `proxy_intercept_errors off`（默认）：上游原样返回的错误不套本站错误页。
        if resp.extensions().contains::<UpstreamErrorResponse>() {
            return resp;
        }
        let Some(rule) = self.rule_for(status) else {
            return resp;
        };
        if !self.recursive && resp.extensions().contains::<ErrorPageMarker>() {
            // 错误页自己又出错了：保留原样，不循环
            return resp;
        }
        let Some(mut page) = fetch(&rule.target) else {
            return resp;
        };
        if let Some(new) = rule.rewrite_status {
            page.set_status(new);
        } else {
            // 状态码保持：客户端与缓存看到的事实不变，只换报体
            page.set_status(status);
        }
        page.extensions_mut().insert(ErrorPageMarker);
        page
    }

    /// 端点形态：包住应用的真实派发器，把错误状态的目标路径当成一次内部
    /// `GET` 重新派发（`App::error_pages` 用的就是这个入口）。
    ///
    /// 为什么没有"纯中间件"版本：中间件的 `Next` 走到 endpoint 就消费完请求，
    /// 无法从头再派发；塞一个永远返回 `None` 的 fetch 只会得到假开关。
    pub fn wrap<S>(
        self,
        middlewares: Arc<xorevia_middleware::Middlewares<S>>,
        inner: Arc<dyn Endpoint<S>>,
    ) -> Arc<dyn Endpoint<S>>
    where
        S: Clone + Send + Sync + 'static,
    {
        Arc::new(ErrorPageEndpoint {
            pages: self,
            middlewares,
            inner,
        })
    }
}

/// 标记：这个响应已经是错误页（防止递归）。
#[derive(Debug)]
pub struct ErrorPageMarker;

/// 内部错误页请求标记：防止重新进入错误页改写形成递归。
#[derive(Clone, Copy, Debug)]
pub struct ErrorPageDispatch;

struct ErrorPageEndpoint<S>
where
    S: Clone + Send + Sync + 'static,
{
    pages: ErrorPages,
    middlewares: Arc<xorevia_middleware::Middlewares<S>>,
    inner: Arc<dyn Endpoint<S>>,
}

impl<S: Clone + Send + Sync + 'static> Endpoint<S> for ErrorPageEndpoint<S> {
    fn call<'a>(&'a self, req: Request, state: &'a S) -> BoxFuture<'a, Response> {
        let pages = self.pages.clone();
        let inner = Arc::clone(&self.inner);
        let middlewares = Arc::clone(&self.middlewares);
        // 请求会被 inner 消费，派发错误页所需的少量事实先取走。
        // 连接事实必须在此时快照，不能等 `inner.call(req)` 之后再读。
        let host = req.host().map(|h| h.to_string());
        let connection = req.connection_facts();
        let access_headers = req.headers().clone();
        std::boxed::Box::pin(async move {
            let original_dispatch = req.extensions().contains::<ErrorPageDispatch>();
            let resp = inner.call(req, state).await;
            let status = resp.status();
            if !status.is_client_error() && !status.is_server_error() {
                return resp;
            }
            // 上游原样返回的错误：尊重 `proxy_intercept_errors off`（默认）。
            if resp.extensions().contains::<UpstreamErrorResponse>() {
                return resp;
            }
            let Some(rule) = pages.rule_for(status) else {
                return resp;
            };
            if original_dispatch
                || (!pages.recursive && resp.extensions().contains::<ErrorPageMarker>())
            {
                return resp;
            }
            let mut page_req = Request::get(&rule.target);
            // 内部跳转标记：让 `location ... internal` / `@named` 的守卫放行
            //（与 nginx 的 `error_page` 内部重定向同一语义）。
            page_req.extensions_mut().insert(InternalRedirect);
            page_req.extensions_mut().insert(ErrorPageDispatch);
            page_req.apply_connection_facts(&connection);
            page_req.copy_access_headers(&access_headers);
            if let Some(host) = &host {
                page_req
                    .headers_mut()
                    .insert(KnownHeader::Host, host.as_str());
            }
            // 从完整中间件链入口重跑 access 阶段：错误页目标不能成为
            // BasicAuth / ACL / SecureLink / PanelGuard 的免检通道。
            let mut page = xorevia_middleware::Next::new(
                middlewares.slice(),
                state,
                inner.as_ref(),
            )
            .run(page_req)
            .await;
            if page.status().is_client_error() || page.status().is_server_error() {
                // 错误页自身也失败：保留原始错误，绝不循环或把它升级成 200
                return resp;
            }
            page.set_status(rule.rewrite_status.unwrap_or(status));
            page.extensions_mut().insert(ErrorPageMarker);
            page
        })
    }
}

/// 带内部派发的改写：把错误页目标当成一次内部 GET 请求重新过一遍应用。
///
/// 单独一个函数而不是塞进中间件：中间件只有 `Next`，而 `Next` 到 endpoint 就断了，
/// 拿不到"从头再派发一次"的能力。提供 `Dispatcher` 的调用方（`App` 的持有者）
/// 才能安全地做这件事。
pub async fn rewrite_with_dispatcher<D>(
    pages: &ErrorPages,
    dispatcher: &D,
    original: &Request,
    resp: Response,
) -> Response
where
    D: Dispatcher,
{
    let status = resp.status();
    if !status.is_client_error() && !status.is_server_error() {
        return resp;
    }
    if resp.extensions().contains::<UpstreamErrorResponse>() {
        return resp;
    }
    let Some(rule) = pages.rule_for(status) else {
        return resp;
    };
    if !pages.recursive && resp.extensions().contains::<ErrorPageMarker>() {
        return resp;
    }
    // 内部请求：方法固定 GET，但保留原请求的访问上下文（凭证/身份头/可信
    // 代理链）；报体与逐跳头由 `copy_access_headers_from` 剔除。
    let mut inner = Request::get(&rule.target);
    // 同 `ErrorPageEndpoint`：错误页是内部跳转，`internal` / `@named` 守卫应放行。
    inner.extensions_mut().insert(InternalRedirect);
    inner.inherit_connection_facts_from(original);
    inner.copy_access_headers_from(original);
    if inner.remote_addr().is_none() {
        // 内部派发没有真实对端：用一个不可路由的占位而不是伪造客户端地址
        inner.set_remote_addr("0.0.0.0:0".parse().expect("字面量地址"));
    }
    if let Some(host) = original.host() {
        inner.headers_mut().insert(KnownHeader::Host, host);
    }
    let page = dispatcher.dispatch(inner, dispatcher.state()).await;
    if page.status().is_client_error() || page.status().is_server_error() {
        // 错误页自己也失败了：保留原始错误响应，绝不循环或升级
        return resp;
    }
    let mut page = page;
    page.set_status(status);
    page.extensions_mut().insert(ErrorPageMarker);
    page
}

/// 便捷：一个最常见的组合——把 4xx/5xx 统一换成一张静态页。
///
/// 页面本体由调用方用 `ServeDir` 服务（`/50x.html` 之类的路径），本函数只给映射。
pub fn static_page(target: &str) -> Result<ErrorPages> {
    ErrorPages::new().fallback(target)
}

#[cfg(test)]
mod tests {
    use super::*;
    use xorevia_core::http::Body;

    fn err(status: StatusCode) -> Response {
        Response::builder().status(status).finish()
    }

    #[test]
    fn rejects_remote_target() {
        let e = ErrorPages::new().on(StatusCode::NOT_FOUND, "https://cdn.example/404.html");
        assert!(matches!(e, Err(ErrorPageError::NotInternalPath(_))));
    }

    /// nginx `error_page 404 @fallback`：命名 location 也是合法目标，
    /// 由调用方的 `fetch` 把它解析到具体端点。
    #[test]
    fn accepts_named_location_target() {
        let p = ErrorPages::new()
            .on(StatusCode::NOT_FOUND, "@fallback")
            .expect("命名 location 应被接受");
        let out = p.rewrite(err(StatusCode::NOT_FOUND), |t| {
            assert_eq!(t, "@fallback");
            Some(Response::html("fallback"))
        });
        assert_eq!(out.status(), StatusCode::NOT_FOUND);
        assert_eq!(out.body().as_bytes(), Some(&b"fallback"[..]));
    }

    #[test]
    fn rejects_bad_template_var() {
        let e = ErrorPages::new().on(StatusCode::NOT_FOUND, "/err/$nope.html");
        assert!(matches!(e, Err(ErrorPageError::BadTemplate(_))));
    }

    #[test]
    fn rewrites_only_error_statuses() {
        let p = ErrorPages::new()
            .on(StatusCode::NOT_FOUND, "/404.html")
            .unwrap();
        // 成功响应不动
        let ok = Response::builder().status(StatusCode::OK).finish();
        let out = p.rewrite(ok, |t| {
            assert_eq!(t, "/404.html");
            Some(Response::html("<h1>404</h1>"))
        });
        assert_eq!(out.status(), StatusCode::OK);

        let out = p.rewrite(err(StatusCode::NOT_FOUND), |_| {
            Some(Response::html("<h1>gone</h1>"))
        });
        assert_eq!(out.status(), StatusCode::NOT_FOUND, "状态码不得被悄悄改掉");
    }

    /// `proxy_intercept_errors off`（默认）：上游原样返回的 404 不被本站错误页替换。
    #[test]
    fn upstream_error_responses_are_not_replaced_by_default() {
        let p = ErrorPages::new()
            .on(StatusCode::NOT_FOUND, "/404.html")
            .unwrap();
        let mut resp = err(StatusCode::NOT_FOUND);
        resp.extensions_mut().insert(UpstreamErrorResponse);
        let out = p.rewrite(resp, |_| panic!("intercept off: 不得取错误页替换上游响应"));
        assert_eq!(out.status(), StatusCode::NOT_FOUND);
        assert!(!out.extensions().contains::<ErrorPageMarker>());
    }

    #[test]
    fn missing_page_keeps_original_error() {
        let p = ErrorPages::new()
            .on(StatusCode::NOT_FOUND, "/404.html")
            .unwrap();
        let out = p.rewrite(err(StatusCode::NOT_FOUND), |_| None);
        assert_eq!(out.status(), StatusCode::NOT_FOUND);
    }

    #[test]
    fn recursion_is_blocked_by_default() {
        let p = ErrorPages::new().fallback("/50x.html").unwrap();
        let mut first = err(StatusCode::NOT_FOUND);
        first.extensions_mut().insert(ErrorPageMarker);
        // 已是错误页：不再套一层
        let out = p.rewrite(first, |_| panic!("不得再取一次页面"));
        assert_eq!(out.status(), StatusCode::NOT_FOUND);
        assert!(out.extensions().contains::<ErrorPageMarker>());
    }

    #[test]
    fn status_rewrite_requires_explicit_rule() {
        let p = ErrorPages::new()
            .on_with_status(StatusCode::NOT_FOUND, StatusCode::OK, "/ok.html")
            .unwrap();
        let out = p.rewrite(err(StatusCode::NOT_FOUND), |_| Some(Response::html("ok")));
        assert_eq!(out.status(), StatusCode::OK);
    }

    struct Router;
    impl Endpoint<()> for Router {
        fn call<'a>(&'a self, req: Request, _state: &'a ()) -> BoxFuture<'a, Response> {
            let path = req.uri().decoded_path().into_owned();
            let resp = if path == "/404.html" {
                Response::html("<h1>missing</h1>")
            } else {
                Response::builder().status(StatusCode::NOT_FOUND).finish()
            };
            std::boxed::Box::pin(async move { resp })
        }
    }

    #[tokio::test]
    async fn endpoint_wrap_really_serves_the_page() {
        let pages = ErrorPages::new()
            .on(StatusCode::NOT_FOUND, "/404.html")
            .unwrap();
        let ep = pages.wrap(
            Arc::new(xorevia_middleware::Middlewares::<()>::new()),
            Arc::new(Router),
        );
        let resp = ep.call(Request::get("/nope"), &()).await;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
        match resp.body() {
            Body::Fixed(b) => assert_eq!(&b[..], b"<h1>missing</h1>"),
            _ => panic!("错误页报体应当是 Fixed"),
        }
        assert!(resp.extensions().contains::<ErrorPageMarker>());
    }

    #[test]
    fn body_of_page_is_preserved() {
        let p = ErrorPages::new()
            .on(StatusCode::INTERNAL_SERVER_ERROR, "/50x.html")
            .unwrap();
        let out = p.rewrite(err(StatusCode::INTERNAL_SERVER_ERROR), |_| {
            Some(Response::html("maintenance"))
        });
        match out.body() {
            Body::Fixed(b) => assert_eq!(&b[..], b"maintenance"),
            _ => panic!("错误页报体应是 Fixed"),
        }
    }
}
