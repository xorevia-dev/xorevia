//! `App`：框架面向开发者的唯一装配入口。
//!
//! 关键设计：`App` 内部把 `Router` 与中间件链放在 `Arc` 后，
//! 因此 `Dispatcher::dispatch(&self, ...) -> BoxFuture<'static, _>` 可以把
//! `Arc` 克隆移入返回的 Future —— 请求处理不借用 `&self`，
//! 可在任意 tokio 工作线程上被调度、可跨 `.await` 存活。

use std::net::SocketAddr;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Instant;

use crate::error::AppError;
use crate::handler::{BoxFuture, Handler, Json, RawRequest};
use crate::http::headers::KnownHeader;
use crate::http::{Body, IntoResponse, Method, Request, Response, StatusCode};
use crate::middleware::{Endpoint, Middleware, Middlewares, Next};
use crate::router::{Dispatch, Router};
use crate::server::{Dispatcher, ListenSpec, Server, ServerConfig, Shutdown};
use crate::telemetry::{self, Level};

use crate::telemetry::metrics;

/// 无业务状态时的占位状态（`App::new()`）。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NoState;

/// 应用装配器。
pub struct App<S = NoState>
where
    S: Clone + Send + Sync + 'static,
{
    pub(crate) state: S,
    router: Arc<Router<S>>,
    middlewares: Arc<Middlewares<S>>,
    pub(crate) cfg: ServerConfig,
    listens: Vec<ListenSpec>,
    shutdown: Shutdown,
    started: Instant,
    #[cfg(feature = "tls")]
    tls: Option<crate::tls::TlsConfig>,
    /// 按监听地址登记的独立 TLS 策略（`tls_for`）。
    ///
    /// 用 `Vec` 保留登记顺序而非 `HashMap`：重复登记必须能在启动期被
    /// `validate_tls_addrs` 查出来并报错，HashMap 的覆盖语义会把错误吞掉
    /// （违反"不造假开关"）。登记数量很小，线性查重足够。
    #[cfg(feature = "tls")]
    tls_for: Vec<(SocketAddr, crate::tls::TlsConfig)>,
    /// 错误页改写（`error-page`）：包在路由端点外层，不是全局中间件
    #[cfg(feature = "error-page")]
    error_pages: Option<Arc<crate::error_page::ErrorPages>>,
    /// 按 `Host` 分发（`vhost`）：存在时替代路由表成为最内层派发器
    #[cfg(feature = "vhost")]
    vhosts: Option<Arc<crate::vhost::VhostEndpoint<S>>>,
    /// 真正绑上的监听地址（与 `xorevia-rt` 的 `Server` 共享同一把锁）
    bound: Arc<std::sync::Mutex<Vec<SocketAddr>>>,
}

impl<S: Clone + Send + Sync + 'static> Clone for App<S> {
    fn clone(&self) -> App<S> {
        App {
            state: self.state.clone(),
            router: self.router.clone(),
            middlewares: self.middlewares.clone(),
            cfg: self.cfg.clone(),
            listens: self.listens.clone(),
            shutdown: self.shutdown.clone(),
            started: self.started,
            #[cfg(feature = "tls")]
            tls: self.tls.clone(),
            #[cfg(feature = "tls")]
            tls_for: self.tls_for.clone(),
            #[cfg(feature = "error-page")]
            error_pages: self.error_pages.clone(),
            #[cfg(feature = "vhost")]
            vhosts: self.vhosts.clone(),
            bound: Arc::clone(&self.bound),
        }
    }
}

impl App<NoState> {
    /// 无状态应用。
    pub fn new() -> App<NoState> {
        App::with_state(NoState)
    }
}

impl Default for App<NoState> {
    fn default() -> App<NoState> {
        App::new()
    }
}

impl<S: Clone + Send + Sync + 'static> App<S> {
    /// 以给定状态创建应用。状态需 `Clone`，推荐用 `Arc<...>` 承载重资源。
    pub fn with_state(state: S) -> App<S> {
        App {
            state,
            router: Arc::new(Router::new()),
            middlewares: Arc::new(Middlewares::new()),
            cfg: ServerConfig::default(),
            listens: Vec::new(),
            shutdown: Shutdown::new(),
            started: Instant::now(),
            #[cfg(feature = "tls")]
            tls: None,
            #[cfg(feature = "tls")]
            tls_for: Vec::new(),
            #[cfg(feature = "error-page")]
            error_pages: None,
            #[cfg(feature = "vhost")]
            vhosts: None,
            bound: Arc::new(std::sync::Mutex::new(Vec::new())),
        }
    }

    // ---------------------------------------------------------------------
    // 路由注册
    // ---------------------------------------------------------------------

    fn with_router<F>(mut self, f: F) -> App<S>
    where
        F: FnOnce(Router<S>) -> Router<S>,
    {
        let base = (*self.router).clone();
        self.router = Arc::new(f(base));
        self
    }

    /// 注册一条指定方法的路由。
    pub fn route<A, R, H>(self, method: Method, path: &str, handler: H) -> App<S>
    where
        H: Handler<S, A, R> + 'static,
    {
        let path = path.to_string();
        self.with_router(|r| r.on(method, &path, handler))
    }

    pub fn get<A, R, H>(self, path: &str, handler: H) -> App<S>
    where
        H: Handler<S, A, R> + 'static,
    {
        let path = path.to_string();
        self.with_router(|r| r.get(&path, handler))
    }

    pub fn post<A, R, H>(self, path: &str, handler: H) -> App<S>
    where
        H: Handler<S, A, R> + 'static,
    {
        let path = path.to_string();
        self.with_router(|r| r.post(&path, handler))
    }

    pub fn put<A, R, H>(self, path: &str, handler: H) -> App<S>
    where
        H: Handler<S, A, R> + 'static,
    {
        let path = path.to_string();
        self.with_router(|r| r.put(&path, handler))
    }

    pub fn delete<A, R, H>(self, path: &str, handler: H) -> App<S>
    where
        H: Handler<S, A, R> + 'static,
    {
        let path = path.to_string();
        self.with_router(|r| r.delete(&path, handler))
    }

    pub fn patch<A, R, H>(self, path: &str, handler: H) -> App<S>
    where
        H: Handler<S, A, R> + 'static,
    {
        let path = path.to_string();
        self.with_router(|r| r.patch(&path, handler))
    }

    pub fn head<A, R, H>(self, path: &str, handler: H) -> App<S>
    where
        H: Handler<S, A, R> + 'static,
    {
        let path = path.to_string();
        self.with_router(|r| r.head(&path, handler))
    }

    /// 任意方法。
    pub fn any<A, R, H>(self, path: &str, handler: H) -> App<S>
    where
        H: Handler<S, A, R> + 'static,
    {
        let path = path.to_string();
        self.with_router(|r| r.any(&path, handler))
    }

    /// 挂载子路由表到前缀下（业务侧 `/api` 聚合点）。
    pub fn mount(self, prefix: &str, router: Router<S>) -> App<S> {
        let prefix = prefix.to_string();
        self.with_router(|r| r.scope(&prefix, router))
    }

    /// 合并路由表到根。
    pub fn merge(self, router: Router<S>) -> App<S> {
        self.with_router(|r| r.merge(router))
    }

    /// 未命中任何路由时的兜底（前端静态引擎即挂此处）。
    pub fn fallback<A, R, H>(self, handler: H) -> App<S>
    where
        H: Handler<S, A, R> + 'static,
    {
        self.with_router(|r| r.fallback(handler))
    }

    /// 只读访问已注册路由。
    pub fn routes(&self) -> Vec<crate::router::RouteInfo> {
        self.router.routes()
    }

    /// 错误页定制（`error-page`）：状态码命中时把目标路径当成一次内部 `GET`
    /// 重新交给路由表派发。
    ///
    /// 为什么是 App 级而不是中间件：内部派发需要整张路由表，中间件的 `Next`
    /// 没有这个能力。目标页同样经过路由（以及静态引擎），但不重跑整条中间件链
    /// ——否则错误页自己出错会递归，也容易把压缩协商套两层。
    #[cfg(feature = "error-page")]
    pub fn error_pages(mut self, pages: crate::error_page::ErrorPages) -> App<S> {
        self.error_pages = Some(Arc::new(pages));
        self
    }

    /// 按 `Host` 分发的虚拟主机表（`vhost`，Nginx `server_name` 的等价物）。
    ///
    /// 设置后**替代**路由表成为最内层派发器：每个站点自己的端点是独立路由表，
    /// 与 Nginx 的 `server` 块语义一致。全局中间件与 `listen` 仍共享；
    /// 内建观测路由与静态兜底若要保留，需要注册进每个站点的端点。
    #[cfg(feature = "vhost")]
    pub fn vhosts(mut self, table: crate::vhost::VhostTable<S>) -> App<S> {
        self.vhosts = Some(Arc::new(crate::vhost::VhostEndpoint::new(table)));
        self
    }

    /// 挂载 nginx `location` 匹配表（`location` feature）。
    ///
    /// 表本身实现的是 nginx `ngx_http_core_find_location` 的优先级算法：
    /// `= /exact` → 最长前缀（`^~` 命中即止）→ 按书写顺序的首个正则 → 最长前缀。
    /// 未命中任何子句时返回 404。
    ///
    /// 定位是**路由表的兜底**：`App` 上已注册的 `/api/**` 等路由仍然优先命中——
    /// 这与 nginx "location 是唯一派发器" 不同，但符合本框架"业务路由先于静态兜底"的
    /// 装配顺序。要把整站交给 location 表，把 API 路由也写成子句里的端点即可。
    /// 需要按 `Host` 分站点时，把 `Locations` 作为对应 `Vhost` 的端点（两者可组合）。
    #[cfg(feature = "location")]
    pub fn locations(self, table: crate::location::Locations<S>) -> App<S> {
        let table = Arc::new(table);
        // `Locations` 是 `Endpoint`，而 `Router::fallback` 接受 `Handler`；
        // 这里用一层薄闭包完成适配，顺带把 state 以值传入（Endpoint 只要 `&S`）。
        self.fallback(
            move |crate::handler::State(state): crate::handler::State<S>,
                  crate::handler::RawRequest(req): crate::handler::RawRequest| {
                let table = Arc::clone(&table);
                async move { table.call(req, &state).await }
            },
        )
    }

    // ---------------------------------------------------------------------
    // 中间件
    // ---------------------------------------------------------------------

    /// 追加全局中间件（最先注册的处于最外层）。
    pub fn use_middleware(mut self, mw: Arc<dyn Middleware<S>>) -> App<S> {
        let base = (*self.middlewares).clone();
        let mut mws = base;
        mws.push(mw);
        self.middlewares = Arc::new(mws);
        self
    }

    /// 只给某个路径前缀下的**已注册路由**追加中间件（Nginx `location` 级指令的落点）。
    ///
    /// 与 [`App::use_middleware`] 的区别：全局层包住整张路由表，本方法只包裹调用时
    /// 已登记且模式位于前缀内的路由（`/api` 命中 `/api/**`，不命中 `/apix`）。
    /// 同一前缀多次调用时，后一次位于外层。
    pub fn use_middleware_at(mut self, prefix: &str, mw: Arc<dyn Middleware<S>>) -> App<S> {
        let base = (*self.router).clone();
        self.router = Arc::new(base.layer(prefix, mw));
        self
    }

    /// 便捷入口：只改写响应。
    pub fn on_response(
        self,
        label: &'static str,
        f: impl Fn(&mut Response) + Send + Sync + 'static,
    ) -> App<S> {
        self.use_middleware(crate::middleware::map_response(label, f))
    }

    /// 便捷入口：只改写请求。
    pub fn on_request(
        self,
        label: &'static str,
        f: impl Fn(&mut Request) + Send + Sync + 'static,
    ) -> App<S> {
        self.use_middleware(crate::middleware::map_request(label, f))
    }

    /// 已挂载中间件名称。
    pub fn middleware_names(&self) -> Vec<String> {
        self.middlewares.names()
    }

    // ---------------------------------------------------------------------
    // 前端静态资源（feature static-engine）
    // ---------------------------------------------------------------------

    /// 把目录挂到 URL 前缀。`"/"` 作为兜底（先匹配 API 路由），
    /// 其它前缀作为子路由（如 `"/docs"`）。
    #[cfg(feature = "static-engine")]
    pub fn serve_dir(self, dir: impl AsRef<std::path::Path>, url_prefix: &str) -> App<S> {
        let engine = crate::static_files::ServeDir::new().dir(url_prefix, dir);
        self.serve_engine(engine, url_prefix)
    }

    /// 挂载已配置好的静态引擎（可定制 SPA 回退、缓存策略等）。
    #[cfg(feature = "static-engine")]
    pub fn serve_engine(self, engine: crate::static_files::ServeDir, url_prefix: &str) -> App<S> {
        let prefix = if url_prefix.trim_matches('/').is_empty() {
            String::new()
        } else {
            format!("/{}", url_prefix.trim_matches('/'))
        };
        if prefix.is_empty() {
            self.fallback(engine)
        } else {
            self.mount(&prefix, Router::new().any("/*rest", engine))
        }
    }

    /// 挂载 `web/` 目录到根（含 SPA 回退）。
    #[cfg(feature = "static-engine")]
    pub fn serve_web_default(self) -> App<S> {
        self.serve_dir("web", "/")
    }

    // ---------------------------------------------------------------------
    // 反向代理（feature proxy）
    // ---------------------------------------------------------------------

    /// 把 `prefix` 下的全部请求反向代理到给定上游（Nginx `location + proxy_pass` 的等价物）。
    ///
    /// 上游看到的路径与客户端请求一致（不做前缀剥离）；需要改写路径时用
    /// [`App::use_middleware_at`] 在代理路由外层包一个请求改写层。
    /// 代理失败按 `ProxyError` 映射为 502/503/504/501，绝不返回半个成功响应。
    #[cfg(feature = "proxy")]
    pub fn proxy(self, prefix: &str, proxy: crate::proxy::Proxy) -> App<S> {
        let handler = move |RawRequest(mut req): RawRequest| {
            let proxy = proxy.clone();
            async move {
                match proxy.send(&mut req).await {
                    Ok(resp) => resp,
                    Err(e) => {
                        telemetry::log(Level::Error, "proxy", &format!("{e}"));
                        AppError::from(e).into_response()
                    }
                }
            }
        };
        let router = Router::<S>::new()
            .any("/*rest", handler.clone())
            .any("/", handler);
        self.mount(prefix, router)
    }

    /// 把 `prefix` 下的 gRPC 调用反向代理到上游（Nginx `location + grpc_pass` 的等价物）。
    ///
    /// 只接受 POST；`content-type` 不校验，`grpc-status`/`grpc-message` 原样透传。
    /// 上游协议由 `GrpcProxy::to("grpc://…")` / `"grpcs://…"` 决定。
    #[cfg(feature = "grpc")]
    pub fn grpc(self, prefix: &str, grpc: crate::proxy::GrpcProxy) -> App<S> {
        let handler = move |RawRequest(mut req): RawRequest| {
            let grpc = grpc.clone();
            async move {
                match grpc.forward(&mut req).await {
                    Ok(resp) => resp,
                    Err(e) => {
                        telemetry::log(Level::Error, "grpc", &format!("{e}"));
                        AppError::from(e).into_response()
                    }
                }
            }
        };
        let router = Router::<S>::new()
            .any("/*rest", handler.clone())
            .any("/", handler);
        self.mount(prefix, router)
    }

    // ---------------------------------------------------------------------
    // 配置与端点
    // ---------------------------------------------------------------------

    /// 修改服务器配置（框架无配置文件，全部代码化）。
    pub fn configure(mut self, f: impl FnOnce(&mut ServerConfig)) -> App<S> {
        f(&mut self.cfg);
        self
    }

    /// 设置服务标识：一处定义，下发到 `Server` 响应头与 `/api/info` 的 `service` 字段
    /// （业务侧还可以用它填 `X-Powered-By` 与自有报文字段）。
    ///
    /// 线程名前缀要一起改的话，在 `main` 里给运行时设：
    /// `Runtime::new().thread_prefix(SERVICE_NAME)` —— 运行时在 `App` 之外构造，管不到。
    pub fn service_name(self, name: impl Into<String>) -> App<S> {
        self.configure(|c| c.set_service(name))
    }

    /// 监听明文 HTTP 端点。
    pub fn listen(mut self, addr: impl Into<SocketAddr>) -> App<S> {
        self.listens.push(ListenSpec::plain(addr.into()));
        self
    }

    /// 监听明文 HTTP 端点（字符串形式 `"0.0.0.0:8080"`）。
    pub fn listen_str(self, addr: &str) -> Result<App<S>, AppError> {
        let socket = SocketAddr::from_str(addr)
            .map_err(|e| AppError::BadRequest(format!("监听地址非法 {addr}: {e}")))?;
        Ok(self.listen(socket))
    }

    /// 监听 HTTPS 端点（需先 `tls(...)` 配置证书）。
    #[cfg(feature = "tls")]
    pub fn listen_tls(mut self, addr: impl Into<SocketAddr>) -> App<S> {
        self.listens.push(ListenSpec::secure(addr.into()));
        self
    }

    /// 配置 TLS 证书。
    #[cfg(feature = "tls")]
    pub fn tls(mut self, config: crate::tls::TlsConfig) -> App<S> {
        self.tls = Some(config);
        self
    }

    /// 为某个监听端点登记独立的 TLS 策略（`vhost` 独立 listen 的落点）。
    ///
    /// 为什么需要它：rustls 的 `ServerConfig` 在握手前选定，同一端口无法按 SNI
    /// 切换协议/套件/会话策略；等价做法是给每个需要独立策略的 vhost 单独的
    /// `listen` 端点，accept 时按 `ListenSpec.addr` 选 acceptor。
    /// 全局 [`App::tls`] 仍作为未登记地址的默认 acceptor。
    ///
    /// 登记的 `addr` 必须是 `listen_tls` 登记的 TLS 端点且不得重复——
    /// 重复 / 未知 addr / 明文端点都会在 [`App::build_server`] 与
    /// [`App::build_reloadable_server`] 启动期报错，绝不静默忽略（不造假开关）。
    #[cfg(feature = "tls")]
    pub fn tls_for(mut self, addr: SocketAddr, config: crate::tls::TlsConfig) -> App<S> {
        self.tls_for.push((addr, config));
        self
    }

    /// 监听端点清单。
    pub fn listens(&self) -> &[ListenSpec] {
        &self.listens
    }

    pub fn config(&self) -> &ServerConfig {
        &self.cfg
    }

    pub fn config_mut(&mut self) -> &mut ServerConfig {
        &mut self.cfg
    }

    /// 关闭协调器（嵌入测试/服务包装器可主动触发优雅停机）。
    pub fn shutdown(&self) -> Shutdown {
        self.shutdown.clone()
    }

    pub fn state_ref(&self) -> &S {
        &self.state
    }

    // ---------------------------------------------------------------------
    // 内建观测端点
    // ---------------------------------------------------------------------

    /// 注册 `/api/health`（存活）、`/api/ready`（就绪）、`/api/info`（自述）、`/api/_metrics`（指标）。
    pub fn with_builtin_routes(self) -> App<S> {
        let started = self.started;
        let sd_health = self.shutdown.clone();
        let sd_ready = self.shutdown.clone();
        let sd_metrics = self.shutdown.clone();

        let info_routes = self.router.routes();
        let info_middleware = self.middlewares.names();
        let info_listens = self.listens.clone();
        let info_cfg = self.cfg.clone();

        self.get("/api/health", move || {
            let sd = sd_health.clone();
            async move { builtin_health(sd, started, false) }
        })
        .get("/api/ready", move || {
            let sd = sd_ready.clone();
            async move { builtin_health(sd, started, true) }
        })
        .get("/api/info", move || {
            let routes = info_routes.clone();
            let mws = info_middleware.clone();
            let listens = info_listens.clone();
            let cfg = info_cfg.clone();
            async move { builtin_info(routes, mws, listens, cfg, started) }
        })
        .get("/api/_metrics", move |RawRequest(req): RawRequest| {
            let sd = sd_metrics.clone();
            async move {
                // 默认 JSON；`?format=prometheus` 或 `Accept: text/plain` 时给抓取器文本格式
                let text = wants_prometheus(&req);
                builtin_metrics(&sd, text)
            }
        })
    }

    // ---------------------------------------------------------------------
    // 运行
    // ---------------------------------------------------------------------

    /// 构建服务器（不启动）。
    pub fn build_server(self) -> crate::Result<Server<App<S>>> {
        if self.listens.is_empty() {
            return Err(AppError::Internal("未调用 listen() 绑定任何端点".into()));
        }
        #[cfg(feature = "tls")]
        let tls_cfg = self.tls.clone();
        // 按地址登记的独立策略：先校验、再克隆（self 稍后被 Arc::new 消费）。
        // 重复登记 / 未知 addr / 明文端点都在这里拦下，绝不静默忽略。
        #[cfg(feature = "tls")]
        let tls_for = {
            let addrs: Vec<SocketAddr> = self.tls_for.iter().map(|(a, _)| *a).collect();
            validate_tls_addrs(&addrs, &self.listens).map_err(AppError::Internal)?;
            self.tls_for.clone()
        };
        let listens = self.listens.clone();
        let cfg = self.cfg.clone();
        let shutdown = self.shutdown.clone();
        // 启用 tls 时才需要重新绑定 server，故关闭该 feature 时 mut 是多余的
        #[allow(unused_mut)]
        // 与 `App::bound_addresses` 共享同一把锁：调用方在 run 之后能回读真实地址
        let bound = Arc::clone(&self.bound);
        let mut server = Server::new(listens, cfg, Arc::new(self), shutdown);
        server.share_bound_addresses(bound);
        #[cfg(feature = "tls")]
        {
            // 全局 tls() 仍是未登记地址的默认 acceptor（保持原有语义：
            // 构造失败只记日志、不阻断启动）。
            if let Some(config) = tls_cfg {
                server = match config.into_acceptor() {
                    Ok(acceptor) => server.with_tls(acceptor),
                    Err(e) => {
                        // 用 Debug：`Internal` 的 Display 只有摘要，而启动期失败必须看到原因
                        telemetry::log(Level::Error, "tls", &format!("TLS 配置无效: {e:?}"));
                        server
                    }
                };
            }
            // 每个登记地址各建一份 acceptor：显式登记的策略若构造失败不能
            // 静默降级成"没挂"，否则就是配置看似生效实则无效的假开关。
            for (addr, config) in tls_for {
                server = match config.into_acceptor() {
                    Ok(acceptor) => server.with_tls_for(addr, acceptor),
                    Err(e) => {
                        return Err(AppError::Internal(format!(
                            "监听地址 {addr} 的独立 TLS 配置无效: {e:?}"
                        )));
                    }
                };
            }
        }
        Ok(server)
    }

    /// 单进程热重载版 [`App::build_server`]。
    ///
    /// 返回 `(服务器, 可替换槽位)`：监听套接字与 `ServerConfig` 保持不变，
    /// 调用方在完成新应用的装配后用 `槽位.replace(Arc::new(new_app))` 热替换。
    /// 在途请求继续跑旧应用（连接任务持有旧 `Arc`），新请求看到新应用。
    ///
    /// 这不是 nginx 的 master/worker：没有进程重载，也没有监听套接字重建。
    // 返回值的两个分量是同一泛型形状的服务端与槽位；拆类型别名反而更难读。
    #[allow(clippy::type_complexity)]
    pub fn build_reloadable_server(
        self,
    ) -> crate::Result<(
        Server<xorevia_rt::Reloadable<App<S>>>,
        Arc<xorevia_rt::Reloadable<App<S>>>,
    )> {
        if self.listens.is_empty() {
            return Err(AppError::Internal("未调用 listen() 绑定任何端点".into()));
        }
        #[cfg(feature = "tls")]
        let tls_cfg = self.tls.clone();
        // 与 build_server 同一套启动期校验，避免热重载路径绕过约束。
        #[cfg(feature = "tls")]
        let tls_for = {
            let addrs: Vec<SocketAddr> = self.tls_for.iter().map(|(a, _)| *a).collect();
            validate_tls_addrs(&addrs, &self.listens).map_err(AppError::Internal)?;
            self.tls_for.clone()
        };
        let listens = self.listens.clone();
        let cfg = self.cfg.clone();
        let shutdown = self.shutdown.clone();
        #[allow(unused_mut)]
        let bound = Arc::clone(&self.bound);
        let slot = xorevia_rt::Reloadable::new(Arc::new(self));
        let mut server = Server::new(listens, cfg, Arc::clone(&slot), shutdown);
        server.share_bound_addresses(bound);
        #[cfg(feature = "tls")]
        {
            // 全局默认 acceptor 语义与 build_server 保持一致。
            if let Some(config) = tls_cfg {
                server = match config.into_acceptor() {
                    Ok(acceptor) => server.with_tls(acceptor),
                    Err(e) => {
                        telemetry::log(Level::Error, "tls", &format!("TLS 配置无效: {e:?}"));
                        server
                    }
                };
            }
            for (addr, config) in tls_for {
                server = match config.into_acceptor() {
                    Ok(acceptor) => server.with_tls_for(addr, acceptor),
                    Err(e) => {
                        return Err(AppError::Internal(format!(
                            "监听地址 {addr} 的独立 TLS 配置无效: {e:?}"
                        )));
                    }
                };
            }
        }
        Ok((server, slot))
    }

    /// 启动服务并阻塞至关闭完成（`Ctrl+C` / `SIGTERM` / `shutdown().trigger()`）。
    pub async fn run(self) -> std::io::Result<()> {
        telemetry::log(
            Level::Debug,
            "app",
            &format!(
                "装配完成：路由 {} 条，中间件 {} 层",
                self.router.len(),
                self.middlewares.len()
            ),
        );
        let server = self
            .build_server()
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e.to_string()))?;
        server.run().await
    }

    /// 真正绑上的监听地址（监听端口写 `0` 时由内核分配）。
    ///
    /// 监听端口写 `0` 时，调用方应当**启动服务后回读这个地址**，
    /// 而不是自己"占一个端口再放掉"——后者存在被别的进程抢走的窗口，
    /// 在 Windows 上表现为偶发的 `ConnectionAborted`（os error 10053）。
    pub fn bound_addresses(&self) -> Vec<SocketAddr> {
        self.bound.lock().map(|b| b.clone()).unwrap_or_default()
    }
}

/// 启动期校验按地址登记的独立 TLS 策略：地址必须互不重复、都在 listen
/// 列表里、且对应 TLS 端点（`ListenSpec::tls == true`）。
///
/// 只吃地址集合而非 `TlsConfig` / `TlsAcceptor`，是为了让单测能覆盖选路前的
/// 校验面而不必构造真实证书或绑定端口，也不依赖 `tls` feature 之外的东西。
#[cfg(feature = "tls")]
fn validate_tls_addrs(addrs: &[SocketAddr], listens: &[ListenSpec]) -> Result<(), String> {
    // 返回 String 而不是 AppError::Internal：Internal 的 Display 只有摘要
    // （"服务器内部错误 (500)"），启动期校验失败的原因会被吞掉，运维看不到
    // 到底是哪个地址重复/没登记。调用方统一用 map_err(AppError::Internal) 收口。
    let mut seen: Vec<SocketAddr> = Vec::with_capacity(addrs.len());
    for addr in addrs {
        if seen.contains(addr) {
            return Err(format!(
                "为同一监听地址 {addr} 重复登记了独立 TLS 策略；同一 addr 只允许一个策略（同端口无法按 SNI 切换，请给该 vhost 单独 listen）"
            ));
        }
        seen.push(*addr);
        match listens.iter().find(|s| s.addr == *addr) {
            None => {
                return Err(format!(
                    "为 {addr} 登记了独立 TLS 策略，但它不在 listen 列表里；请先用 listen_tls({addr}) 登记该端点"
                ));
            }
            // 明文端点的 accept 走非 TLS 分支，挂上去的 acceptor 永远不会被
            // 选中——配置看似生效实则无效，必须拦下而不是静默忽略。
            Some(spec) if !spec.tls => {
                return Err(format!(
                    "为 {addr} 登记了独立 TLS 策略，但它是明文 listen 端点；独立策略只在 listen_tls 端点上生效"
                ));
            }
            Some(_) => {}
        }
    }
    Ok(())
}

/// 端点实现：路由解析 + Handler 调用。
struct RouteEndpoint<S: Clone + Send + Sync + 'static> {
    router: Arc<Router<S>>,
}

impl<S: Clone + Send + Sync + 'static> Endpoint<S> for RouteEndpoint<S> {
    fn call<'a>(&'a self, mut req: Request, state: &'a S) -> BoxFuture<'a, Response> {
        let decoded = req.uri().decoded_path().into_owned();
        let method = req.method().clone();
        match self.router.dispatch(&decoded, &method, req.params_mut()) {
            Dispatch::Handler(h) => h.call(req, state.clone()),
            Dispatch::MethodNotAllowed { allow } => {
                if method == Method::Options {
                    std::boxed::Box::pin(async move {
                        let mut resp = Response::builder().status(StatusCode::NO_CONTENT).finish();
                        resp.headers_mut()
                            .insert(KnownHeader::Allow, allow.join(", "));
                        resp
                    })
                } else {
                    let resp = crate::router::method_not_allowed(&allow);
                    std::boxed::Box::pin(async move { resp })
                }
            }
            Dispatch::NoMatch => {
                // 未匹配：业务可用 fallback（静态引擎）接管，此处仅处理真正无兜底的情况。
                // 消息走语言包模板：源码里写死中文会让默认英文构建返回中文 404。
                let path = req.uri().path_and_query();
                let resp = AppError::NotFoundMsg(crate::i18n::translate_with(
                    "error.route_not_found",
                    &[("method", method.as_str()), ("path", &path)],
                ))
                .into_response();
                std::boxed::Box::pin(async move { resp })
            }
        }
    }
}

/// `App` 的派发核心（被移入 `'static` Future）。
struct Core<S: Clone + Send + Sync + 'static> {
    router: Arc<Router<S>>,
    middlewares: Arc<Middlewares<S>>,
    state: S,
}

impl<S: Clone + Send + Sync + 'static> Dispatcher for App<S> {
    type State = S;

    fn dispatch(&self, req: Request, state: S) -> BoxFuture<'static, Response> {
        #[cfg(feature = "vhost")]
        let vhosts = self.vhosts.clone();
        #[cfg(feature = "error-page")]
        let error_pages = self.error_pages.clone();
        let core = Arc::new(Core {
            router: self.router.clone(),
            middlewares: self.middlewares.clone(),
            state,
        });
        std::boxed::Box::pin(async move {
            // 最内层：Host 路由（若有）优先于普通路由表
            #[allow(unused_mut)]
            let mut ep: Arc<dyn Endpoint<S>> = Arc::new(RouteEndpoint {
                router: core.router.clone(),
            });
            #[cfg(feature = "vhost")]
            if let Some(v) = vhosts {
                ep = v;
            }
            // `try_files` 末项动态 URI：静态引擎返回带 `TryFilesRedirect` 的 404，
            // 这里重建一次内部 GET 重新派发（与 `error_page` 同一套做法，最多 10 跳）。
            // 位置在错误页**内层**：内部跳转的最终结果仍会经过错误页处理。
            // 内部跳转携带**完整中间件链**（13 C-187）：每一跳都重新过闸。
            #[cfg(feature = "static-engine")]
            {
                ep = Arc::new(TryFilesFallbackEndpoint {
                    middlewares: core.middlewares.clone(),
                    inner: ep,
                });
            }
            // 错误页包住最终派发器：错误页目标走同一个 Host/路由语义
            #[cfg(feature = "error-page")]
            if let Some(pages) = error_pages {
                ep = (*pages)
                    .clone()
                    .wrap(core.middlewares.clone(), ep);
            }
            Next::new(core.middlewares.slice(), &core.state, ep.as_ref())
                .run(req)
                .await
        })
    }

    fn state(&self) -> S {
        self.state.clone()
    }
}

/// `try_files` 已执行的内部跳转次数（循环保护，与 nginx 的 10 跳上限同口径）。
#[cfg(feature = "static-engine")]
#[derive(Clone, Copy, Debug)]
struct TryFilesHops(u8);

/// `try_files` 末项动态 URI 的重派发层。
///
/// 静态引擎看不到路由表，`try_files` 的末项按 nginx 语义应能落到正则 location /
/// 反向代理 / `@named` 端点。因此静态引擎只负责表达"我要跳到这个 URI"
/// （返回带 [`crate::static_files::TryFilesRedirect`] 的 404），由持有完整路由表的
/// `App` 把它重建成一次内部 `GET` 重新派发——与 `error_page` 的 `InternalRedirect`
/// 同一套做法（`location ... internal` / `@named` 的守卫因此放行），最多 10 跳。
///
/// 每一跳都从**中间件链入口**重新进入（13 C-187，第八轮）：旧实现 `inner.call`
/// 直达路由器，BasicAuth / PanelGuard / SecureLink / RateLimit / ACL 全部被绕过，
/// `try_files` 的末项因此成了"免检通道"。nginx 的内部重定向会重跑 access 阶段，
/// 各闸门按 [`crate::context::InternalRedirect`] 标记自决放行与否——本实现同口径。
#[cfg(feature = "static-engine")]
struct TryFilesFallbackEndpoint<S: Clone + Send + Sync + 'static> {
    middlewares: Arc<Middlewares<S>>,
    inner: Arc<dyn Endpoint<S>>,
}

#[cfg(feature = "static-engine")]
impl<S: Clone + Send + Sync + 'static> Endpoint<S> for TryFilesFallbackEndpoint<S> {
    fn call<'a>(&'a self, req: Request, state: &'a S) -> BoxFuture<'a, Response> {
        // 请求会被 `inner` 消费，内部跳转需要的少量事实先取走。
        // 连接事实在此时快照；后续每一跳都从同一份原始事实恢复。
        let host = req.host().map(|h| h.to_string());
        let connection = req.connection_facts();
        let access_headers = req.headers().clone();
        let mut hops = req.extensions().get::<TryFilesHops>().map_or(0, |h| h.0);
        let inner = Arc::clone(&self.inner);
        let middlewares = Arc::clone(&self.middlewares);
        std::boxed::Box::pin(async move {
            let mut resp = inner.call(req, state).await;
            loop {
                let target = resp
                    .extensions()
                    .get::<crate::static_files::TryFilesRedirect>()
                    .map(|r| r.0.clone());
                let Some(target) = target else {
                    return resp;
                };
                // 超过跳数上限：把静态引擎的 404 原样返回，绝不无限重派发
                if hops >= 10 {
                    return resp;
                }
                hops += 1;
                let mut next = Request::get(&target);
                // 内部跳转标记：`location ... internal` / `@named` 的守卫据此放行
                next.extensions_mut()
                    .insert(crate::context::InternalRedirect);
                next.extensions_mut().insert(TryFilesHops(hops));
                next.apply_connection_facts(&connection);
                next.copy_access_headers(&access_headers);
                if let Some(host) = host.as_deref() {
                    next.headers_mut().insert(KnownHeader::Host, host);
                }
                // 从链入口重新过闸（13 C-187）：BasicAuth / ACL / SecureLink /
                // RateLimit / PanelGuard 对新 URI 重新判定
                resp = Next::new(middlewares.slice(), state, inner.as_ref())
                    .run(next)
                    .await;
            }
        })
    }
}

// ---------------------------------------------------------------------------
// 内建端点实现
// ---------------------------------------------------------------------------

fn builtin_health(sd: Shutdown, started: Instant, readiness: bool) -> Response {
    let draining = sd.is_draining();
    let status = if draining {
        StatusCode::SERVICE_UNAVAILABLE
    } else {
        StatusCode::OK
    };
    let body = serde_json::json!({
        "status": if draining { "draining" } else { "ok" },
        "probe": if readiness { "readiness" } else { "liveness" },
        "uptime_ms": started.elapsed().as_millis() as u64,
        "active_connections": sd.active_conns(),
        "in_flight": sd.in_flight(),
        "served": sd.served(),
    });
    (status, Json(body)).into_response()
}

fn builtin_info(
    routes: Vec<crate::router::RouteInfo>,
    middlewares: Vec<String>,
    listens: Vec<ListenSpec>,
    cfg: ServerConfig,
    started: Instant,
) -> Response {
    let route_values: Vec<serde_json::Value> = routes
        .into_iter()
        .map(|r| {
            serde_json::json!({
                "pattern": r.pattern,
                "methods": r.methods,
            })
        })
        .collect();
    // 能力包的接线状态逐个摊平成 JSON：`wired: false` 必须原样吐给调用方，
    // 否则"features 里没有 h2"这种反向证据不足以让人判断 HTTP/2 其实不可用。
    let extension_values: Vec<serde_json::Value> = crate::UNWIRED_EXTENSIONS
        .iter()
        .map(|e| {
            serde_json::json!({
                "crate": e.crate_name,
                "capability": e.capability,
                "wired": e.wired,
                "reason": e.reason,
            })
        })
        .collect();
    Json(serde_json::json!({
        "service": cfg.service_name,
        "framework": {
            "name": "xorevia",
            "version": env!("CARGO_PKG_VERSION"),
        },
        "server": {
            "worker_threads": cfg.worker_threads,
            "sockets_per_endpoint": cfg.listeners,
            "max_connections": cfg.max_connections,
            "max_body_bytes": cfg.max_body_bytes,
            "max_head_bytes": cfg.max_head_bytes,
            "read_timeout_ms": cfg.read_timeout.as_millis() as u64,
            "write_timeout_ms": cfg.write_timeout.as_millis() as u64,
            "keepalive_idle_ms": cfg.keepalive_idle.as_millis() as u64,
            // 单连接请求数上限：达到后最后一条响应带 `Connection: close`，
            // 长连接客户端（含压测工具）必须能从自述里读到它才能正确重连
            "max_keepalive_requests": cfg.max_keepalive_requests,
            "shutdown_timeout_ms": cfg.shutdown_timeout.as_millis() as u64,
            "trust_proxy": cfg.trust_proxy,
            // PROXY protocol 只影响连接层对端的认定，但它是"入口是否被 LB 前置"的
            // 关键事实，必须出现在自述里（否则排查源 IP 时只能靠猜）
            "proxy_protocol": cfg.proxy_protocol,
            "endpoints": listens
                .iter()
                .map(|s| format!("{}{}", s.addr, if s.tls { " (tls)" } else { "" }))
                .collect::<Vec<_>>(),
        },
        "middlewares": middlewares,
        "routes": route_values,
        // 已编译进二进制且真正影响对外行为的能力清单（与 Cargo feature 一一对应）
        "features": crate::enabled_features(),
        // 存在但尚未接线的的能力包：明确 `wired = false`，不做沉默处理
        "extensions": extension_values,
        "uptime_ms": started.elapsed().as_millis() as u64,
    }))
    .into_response()
}

/// `?format=prometheus` / `?prometheus` 或 `Accept: text/plain` 要求 Prometheus 文本。
fn wants_prometheus(req: &Request) -> bool {
    const ALIASES: [&str; 4] = [
        "format=prometheus",
        "fmt=prometheus",
        "prometheus",
        "prometheus=1",
    ];
    let q = req.uri().query().unwrap_or("");
    if q.split('&').any(|kv| ALIASES.contains(&kv)) {
        return true;
    }
    req.headers()
        .get(KnownHeader::Accept)
        .map(|v| String::from_utf8_lossy(v).into_owned())
        .is_some_and(|a| a.contains("text/plain") && !a.contains("application/json"))
}

fn builtin_metrics(sd: &Shutdown, as_text: bool) -> Response {
    if as_text {
        // metrics feature 关掉时 telemetry::metrics 提供占位实现，这里无需分叉
        return Response::builder()
            .header(
                KnownHeader::ContentType,
                "text/plain; version=0.0.4; charset=utf-8",
            )
            .body(Body::fixed(crate::telemetry::metrics::render_text()));
    }
    let json = metrics::render_json(sd.uptime().as_millis(), sd.active_conns(), sd.in_flight());
    Response::builder()
        .header(KnownHeader::ContentType, "application/json; charset=utf-8")
        .body(Body::fixed(json.to_string()))
}

/// 按地址 TLS 策略的启动期校验用例：只验证纯校验函数，不构造真实
/// `TlsConfig` / `TlsAcceptor`、不绑定端口。整个模块随 `tls` feature 门控，
/// 未编译该能力时这些 API 本就不存在。
#[cfg(all(test, feature = "tls"))]
mod tests {
    use super::*;

    fn addr(port: u16) -> SocketAddr {
        format!("127.0.0.1:{port}").parse().unwrap()
    }

    fn secure_listens(ports: &[u16]) -> Vec<ListenSpec> {
        ports.iter().map(|p| ListenSpec::secure(addr(*p))).collect()
    }

    /// 重复登记同一 addr 必须在启动期报错，不能靠 HashMap 覆盖把它吞掉。
    #[test]
    fn tls_for_rejects_duplicate_addr() {
        let err = validate_tls_addrs(&[addr(8443), addr(8443)], &secure_listens(&[8443]))
            .expect_err("同一 addr 重复登记必须报错");
        assert!(err.to_string().contains("重复"), "actual: {err}");
    }

    /// addr 不在 listen 列表里必须报错（挂了 acceptor 却永远不会被选中）。
    #[test]
    fn tls_for_rejects_addr_not_in_listens() {
        let err = validate_tls_addrs(&[addr(9443)], &secure_listens(&[8443]))
            .expect_err("未知 addr 必须报错");
        assert!(err.to_string().contains("listen"), "actual: {err}");
    }

    /// 明文端点上挂独立 TLS 策略同样要拦：accept 循环走明文分支，acceptor
    /// 永远不会被使用，等于配置看似生效实则无效。
    #[test]
    fn tls_for_rejects_plain_listen() {
        let err = validate_tls_addrs(&[addr(8080)], &[ListenSpec::plain(addr(8080))])
            .expect_err("明文端点不能挂独立 TLS 策略");
        assert!(err.to_string().contains("listen"), "actual: {err}");
    }

    /// 互不重复、都是 TLS 端点、都在列表里：放行。
    #[test]
    fn tls_for_accepts_distinct_tls_endpoints() {
        validate_tls_addrs(
            &[addr(8443), addr(8444)],
            &secure_listens(&[8080, 8443, 8444]),
        )
        .expect("互不重复且都在 listen 列表里应放行");
    }
}
