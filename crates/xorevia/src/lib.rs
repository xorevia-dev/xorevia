//! # xorevia
//!
//! 自研 HTTP/1.1 内核的高性能 Rust Web 开发框架。
//!
//! - `/` 可托管 `frontend/web/` 前端静态资源（Vue / Vite / Next.js export / 纯静态产物均可）
//! - `/api` 为后端路由，框架与业务代码物理分离（`crates/xorevia` 与 `apps/`）
//! - 多线程 tokio 运行时 + 每连接任务 + 线程本地缓冲池 + 段前缀树路由
//! - 全部能力按 Cargo feature 代码分离，`default-features = false` 可裁剪到最小内核
//!
//! ## 30 秒上手
//!
//! ```no_run
//! use xorevia::prelude::*;
//! use xorevia::middleware::trace::TraceLog;
//!
//! async fn health() -> Json<serde_json::Value> {
//!     Json(serde_json::json!({ "status": "ok" }))
//! }
//!
//! fn main() {
//!     Runtime::new().worker_threads(8).run(async {
//!         App::new()
//!             .configure(|c| c.max_body_bytes = 4 * 1024 * 1024)
//!             .use_middleware(TraceLog::new())
//!             .get("/api/health", health)
//!             .serve_dir("web", "/")
//!             .listen_str("127.0.0.1:8080")
//!             .unwrap()
//!             .run()
//!             .await
//!             .unwrap();
//!     });
//! }
//! ```
//!
//! ## 分层
//!
//! | 模块 | 职责 |
//! |------|------|
//! | [`http`] | 自研报文解析 / 序列化（零第三方 HTTP 依赖） |
//! | [`router`] | 段前缀树路由、方法表、405/Allow |
//! | [`handler`] | `Handler` / `FromRequest` / 内置提取器 |
//! | [`middleware`] | 中间件链与高可用治理组件 |
//! | [`server`] | 运行时、accept、连接循环、优雅关闭 |
//! | [`static_files`] | 静态资源引擎（缓存/压缩/Range/SPA） |
//! | [`ws`] [`sse`] [`tls`] | 实时与传输安全（各自 feature） |
//! | [`telemetry`] | 日志与进程内指标 |

pub mod app;
pub mod handler;
pub mod locale;
pub mod middleware;
pub use xorevia_router as router;
pub use xorevia_rt as server;
pub use xorevia_rt::runtime;

// 已切出的组件 crate：按原路径 re-export，调用点与对外 API 一律不变
// （`crate::http::…`、`crate::telemetry::…` 在门面内部继续可用）。
pub use xorevia_core::{context, error, http, i18n, util};

/// 自研 ACME 客户端（feature `acme`）。
#[cfg(feature = "acme")]
pub use xorevia_acme as acme;

/// 中文语言包（feature `i18n-zh`）：静态表可直接 `xorevia::i18n::register_pack`。
#[cfg(feature = "i18n-zh")]
pub use xorevia_i18n_zh;
// `#[macro_export]` 的宏挂在定义 crate 根：门面也需在根路径暴露，`xorevia::middleware_fn!` 才可用
pub use xorevia_middleware::middleware_fn;
pub use xorevia_telemetry as telemetry;

#[cfg(feature = "static-engine")]
pub use xorevia_static as static_files;

#[cfg(feature = "image-filter")]
pub use xorevia_image_filter as image_filter;

#[cfg(feature = "ws")]
pub use xorevia_ws as ws;

#[cfg(feature = "sse")]
pub use xorevia_sse as sse;

#[cfg(feature = "tls")]
pub use xorevia_tls as tls;

#[cfg(feature = "access")]
pub use xorevia_acl as acl;

#[cfg(feature = "proxy")]
pub use xorevia_proxy as proxy;

#[cfg(feature = "mail")]
pub use xorevia_mail as mail;

#[cfg(feature = "stream")]
pub use xorevia_stream as stream;

// ---- 运维面板(超出 nginx OSS 的自研能力,2026-11-11 抽成组件包)----
#[cfg(feature = "panel")]
pub use xorevia_panel as panel;

// ---- AI MCP 服务端(超出 nginx OSS 的自研能力,2026-11-12 新增)----
#[cfg(feature = "mcp")]
pub use xorevia_mcp as mcp;

#[cfg(feature = "headers")]
pub use xorevia_headers as headers;

#[cfg(feature = "rewrite")]
pub use xorevia_rewrite as rewrite;

#[cfg(feature = "realip")]
pub use xorevia_realip as realip;

// ---- 2026-10-23 nginx 对齐批次：变量体系与其四个消费方 ----
pub use xorevia_vars as vars;

#[cfg(feature = "geo")]
pub use xorevia_geo as geo;

#[cfg(feature = "error-page")]
pub use xorevia_errors as error_page;

#[cfg(feature = "access-log")]
pub use xorevia_accesslog as access_log;

#[cfg(feature = "vhost")]
pub use xorevia_vhost as vhost;

#[cfg(feature = "basic-auth")]
pub use xorevia_basic_auth as basic_auth;

#[cfg(feature = "gunzip")]
pub use xorevia_gunzip as gunzip;

#[cfg(feature = "charset")]
pub use xorevia_charset as charset;

#[cfg(feature = "split-clients")]
pub use xorevia_split_clients as split_clients;

#[cfg(feature = "empty-gif")]
pub use xorevia_empty_gif as empty_gif;

#[cfg(feature = "addition")]
pub use xorevia_addition as addition;

#[cfg(feature = "sub-filter")]
pub use xorevia_sub_filter as sub_filter;

#[cfg(feature = "mirror")]
pub use xorevia_mirror as mirror;

#[cfg(feature = "auth-request")]
pub use xorevia_auth_request as auth_request;

#[cfg(feature = "browser")]
pub use xorevia_browser as browser;

#[cfg(feature = "secure-link")]
pub use xorevia_secure_link as secure_link;

#[cfg(any(
    feature = "scgi",
    feature = "uwsgi",
    feature = "fastcgi",
    feature = "memcached"
))]
pub use xorevia_gateway as gateway;

#[cfg(feature = "userid")]
pub use xorevia_userid as userid;

#[cfg(feature = "referer")]
pub use xorevia_referer as referer;

#[cfg(feature = "location")]
pub use xorevia_location as location;

/// 零依赖的正则引擎：`rewrite` / `server_name ~` / `map ~` / `location ~` 共用。
/// 常开（无 cfg），因为它没有任何第三方依赖，关掉只会让上面几项的能力悄悄缺失。
pub use xorevia_regex as regex_engine;

#[cfg(feature = "ssi")]
pub use xorevia_ssi as ssi;

#[cfg(feature = "proxy-cache")]
pub use xorevia_proxy_cache as proxy_cache;

#[cfg(feature = "geoip")]
pub use xorevia_geoip as geoip;

#[cfg(feature = "dav")]
pub use xorevia_dav as dav;

pub use app::{App, NoState};
pub use error::{AppError, Result};
pub use handler::{
    BoxFuture, ClientIp, Cookies, FromRequest, Handler, HeaderPairs, Json, Path, Payload, Query,
    RawRequest, RemoteAddr, RequestId, State, UrlForm,
};

#[cfg(feature = "multipart")]
pub use handler::{Multipart, MultipartField};
pub use http::{
    Body, BodyChunk, BodySender, CloseConnection, EncodeCtx, FileBody, Framing, HeaderMap,
    HeaderName, KnownHeader, Method, Prepared, Request, Response, SocketHandoff, StatusCode, Uri,
    Version,
};
pub use middleware::{Endpoint, Middleware, Next, RequestIdValue};
pub use router::{RouteInfo, Router};
pub use runtime::Runtime;
pub use server::{
    Connection, ListenSpec, PeerInfo, Server, ServerConfig, Shutdown, TlsEstablished,
};
pub use telemetry::{Level, set_level};

#[cfg(feature = "static-engine")]
pub use static_files::{SpaMode, mime_db};

#[cfg(feature = "ws")]
pub use ws::{Hub, HubEvent, Message as WsMessage, WebSocket, WsConn, WsError};

#[cfg(feature = "sse")]
pub use sse::{Event as SseEvent, SseSender, sse_from, sse_response};

#[cfg(feature = "tls")]
pub use tls::{Alpn as TlsAlpn, TlsAcceptor, TlsConfig};

/// 框架版本（与 `Cargo.toml` 同步）。
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// 已编译进二进制、且**真正会影响对外行为**的能力清单（`/api/info` 与 `/api` 自述用）。
///
/// 登记标准只有一条：这个开关打开后，客户端能观察到差别。因此
/// - `hot-reload` / `tls-reload` 已随 feature 一起移除（没有任何实现，宣告出去就是撒谎）；
/// - `precompress` 也移除：预压缩变体是 `ServeDir::precompressed` 的运行时开关（默认开），
///   编译期根本没有这个维度；
/// - `reuseport` 在 Windows 上打开也不会生效（没有 `SO_REUSEPORT` 这个套接字选项），
///   所以只在 Unix 上登记，避免非 Unix 部署自述一个平台根本没有的能力。
///
/// 能力包（`xorevia-h2` / `xorevia-h3` / `xorevia-mail` / `xorevia-stream`）的接线状态见 [`UNWIRED_EXTENSIONS`]。
pub const FEATURES_ENABLED: &[&str] = &[
    cfg_flag("static-engine", cfg!(feature = "static-engine")),
    cfg_flag("watch", cfg!(feature = "watch")),
    cfg_flag("i18n-zh", cfg!(feature = "i18n-zh")),
    cfg_flag("cache-control", cfg!(feature = "cache-control")),
    cfg_flag("range", cfg!(feature = "range")),
    cfg_flag("compress", cfg!(feature = "compress")),
    cfg_flag("gzip", cfg!(feature = "gzip")),
    cfg_flag("brotli-algo", cfg!(feature = "brotli-algo")),
    cfg_flag("rate-limit", cfg!(feature = "rate-limit")),
    cfg_flag("circuit-breaker", cfg!(feature = "circuit-breaker")),
    cfg_flag("cors", cfg!(feature = "cors")),
    cfg_flag("trace", cfg!(feature = "trace")),
    cfg_flag("metrics", cfg!(feature = "metrics")),
    cfg_flag("reuseport", cfg!(all(unix, feature = "reuseport"))),
    cfg_flag("ws", cfg!(feature = "ws")),
    cfg_flag("sse", cfg!(feature = "sse")),
    cfg_flag("tls", cfg!(feature = "tls")),
    cfg_flag("http2", cfg!(feature = "http2")),
    cfg_flag("http3", cfg!(feature = "http3")),
    cfg_flag("multipart", cfg!(feature = "multipart")),
    cfg_flag("access", cfg!(feature = "access")),
    cfg_flag("access-path", cfg!(feature = "access-path")),
    cfg_flag("access-dynamic", cfg!(feature = "access-dynamic")),
    cfg_flag("proxy", cfg!(feature = "proxy")),
    cfg_flag("proxy-tls-upstream", cfg!(feature = "proxy-tls-upstream")),
    cfg_flag("grpc", cfg!(feature = "grpc")),
    cfg_flag("grpc-tls-upstream", cfg!(feature = "grpc-tls-upstream")),
    cfg_flag("mail", cfg!(feature = "mail")),
    cfg_flag("mail-tls", cfg!(feature = "mail-tls")),
    cfg_flag("stream", cfg!(feature = "stream")),
    cfg_flag("stream-tls", cfg!(feature = "stream-tls")),
    cfg_flag("headers", cfg!(feature = "headers")),
    cfg_flag("realip", cfg!(feature = "realip")),
    cfg_flag("limit-conn", cfg!(feature = "limit-conn")),
    cfg_flag("geo", cfg!(feature = "geo")),
    cfg_flag("error-page", cfg!(feature = "error-page")),
    cfg_flag("access-log", cfg!(feature = "access-log")),
    cfg_flag("vhost", cfg!(feature = "vhost")),
    cfg_flag("basic-auth", cfg!(feature = "basic-auth")),
    cfg_flag("gunzip", cfg!(feature = "gunzip")),
    cfg_flag("charset", cfg!(feature = "charset")),
    cfg_flag("split-clients", cfg!(feature = "split-clients")),
    cfg_flag("empty-gif", cfg!(feature = "empty-gif")),
    cfg_flag("addition", cfg!(feature = "addition")),
    cfg_flag("sub-filter", cfg!(feature = "sub-filter")),
    cfg_flag("mirror", cfg!(feature = "mirror")),
    cfg_flag("auth-request", cfg!(feature = "auth-request")),
    cfg_flag("browser", cfg!(feature = "browser")),
    cfg_flag("secure-link", cfg!(feature = "secure-link")),
    cfg_flag("scgi", cfg!(feature = "scgi")),
    cfg_flag("uwsgi", cfg!(feature = "uwsgi")),
    cfg_flag("fastcgi", cfg!(feature = "fastcgi")),
    cfg_flag("userid", cfg!(feature = "userid")),
    cfg_flag("referer", cfg!(feature = "referer")),
    cfg_flag("location", cfg!(feature = "location")),
    cfg_flag("memcached", cfg!(feature = "memcached")),
    cfg_flag("ssi", cfg!(feature = "ssi")),
    cfg_flag("proxy-cache", cfg!(feature = "proxy-cache")),
    cfg_flag("rewrite", cfg!(feature = "rewrite")),
    cfg_flag("geoip", cfg!(feature = "geoip")),
    cfg_flag("dav", cfg!(feature = "dav")),
    cfg_flag("panel", cfg!(feature = "panel")),
    cfg_flag("mcp", cfg!(feature = "mcp")),
];

/// 一个能力包的接线状态。
pub struct ExtensionInfo {
    /// crate 名（工作区里确实存在、确实被编译）
    pub crate_name: &'static str,
    /// 对外承诺的能力（供人读的一句话）
    pub capability: &'static str,
    /// 是否已接进服务链路：`false` 表示"存在但对客户端零影响"
    pub wired: bool,
    /// 为什么算 false / 接上后会带来什么
    pub reason: &'static str,
}

/// 能力包（协议栈 / 独立服务）的接线状态清单：`wired = true` 表示已编译进二进制且
/// 可通过门面 API 使用，`false` 表示"存在但对客户端零影响"。
/// 之所以要显式吐给 `/api/info`：`cargo test --workspace` 会编译它们、README 会介绍它们，
/// 只按"features 里没有"来暗示是不够的——读接口的人必须能看出"HTTP/3 现在不可用"。
pub const UNWIRED_EXTENSIONS: &[ExtensionInfo] = &[
    ExtensionInfo {
        crate_name: "xorevia-h2",
        capability: "HTTP/2（HPACK/Huffman、流状态机、流控、ALPN 分派、h2c）",
        // 已接入 xorevia-rt；未编译 feature `http2` 时 h2 不在二进制里
        wired: cfg!(feature = "http2"),
        reason: if cfg!(feature = "http2") {
            "已接入：编译期经 xorevia-rt 挂入；运行时仍需 ServerConfig::http2 = true（TLS 端点还需 TlsConfig::alpn 宣告 h2）"
        } else {
            "本构建未启 feature `http2`：h2 协议层不在二进制里，客户端无法协商出 h2"
        },
    },
    ExtensionInfo {
        crate_name: "xorevia-h3",
        capability: "HTTP/3 + QUIC",
        // 已接入 xorevia-rt（TLS 监听端口同端口 UDP + Alt-Svc）；未编译 feature `http3` 时 QUIC 栈不在二进制里
        wired: cfg!(feature = "http3"),
        reason: if cfg!(feature = "http3") {
            "已接线：xorevia-rt 在 TLS 监听端口同端口开 UDP 并下发 Alt-Svc；运行时仍需 ServerConfig::with_http3(true, port) 与 TLS 证书（QUIC 强制 TLS 1.3）"
        } else {
            "本构建未启 feature `http3`：QUIC/HTTP/3 不在二进制里，客户端拿不到 Alt-Svc 升级"
        },
    },
    ExtensionInfo {
        crate_name: "xorevia-mail",
        capability: "mail（POP3 / IMAP / SMTP 代理）",
        wired: cfg!(feature = "mail"),
        reason: if cfg!(feature = "mail") {
            "已挂入门面（`xorevia::mail`）：独立监听器，需要显式构造 MailServer 才会对外提供服务"
        } else {
            "本构建未启 feature `mail`：邮件协议栈不在二进制里"
        },
    },
    ExtensionInfo {
        crate_name: "xorevia-stream",
        capability: "stream（TCP / UDP 四层代理、upstream 均衡、ssl_preread）",
        wired: cfg!(feature = "stream"),
        reason: if cfg!(feature = "stream") {
            "已挂入门面（`xorevia::stream`）：独立监听器，需要显式构造 Stream 才会对外提供服务"
        } else {
            "本构建未启 feature `stream`：四层代理不在二进制里"
        },
    },
];

/// `cfg!` 结果转标记串（const 上下文可用）。
const fn cfg_flag(name: &'static str, on: bool) -> &'static str {
    if on {
        // 已启用：返回原名（&'static str）
        // 未启用：不出现于列表
        name
    } else {
        ""
    }
}

/// 已启用特性列表。
pub fn enabled_features() -> Vec<&'static str> {
    FEATURES_ENABLED
        .iter()
        .copied()
        .filter(|f| !f.is_empty())
        .collect()
}

/// 面向业务的常用导入集合。
pub mod prelude {
    pub use crate::app::{App, NoState};
    pub use crate::error::{AppError, Result};
    #[cfg(feature = "multipart")]
    pub use crate::handler::Multipart;
    pub use crate::handler::{
        self, ClientIp, Cookies, FromRequest, HeaderPairs, Json, Path, Payload, Query, RawRequest,
        RemoteAddr, RequestId, State, UrlForm,
    };
    pub use crate::http::response::IntoResponse;
    pub use crate::http::{
        Body, HeaderMap, HeaderName, KnownHeader, Method, Request, Response, StatusCode, Uri,
        Version,
    };
    pub use crate::i18n;
    pub use crate::locale;
    pub use crate::middleware::middleware_fn;
    pub use crate::middleware::{self, Middleware, Next};
    pub use crate::router::Router;
    pub use crate::runtime::Runtime;
    pub use crate::server::{ListenSpec, PeerInfo, ServerConfig, Shutdown};
    #[cfg(feature = "sse")]
    pub use crate::sse::{Event as SseEvent, SseSender};
    #[cfg(feature = "static-engine")]
    pub use crate::static_files::{EmbeddedAsset, EmbeddedFs, ServeDir, SpaMode};
    pub use crate::stub;
    pub use crate::telemetry::{Level, set_level};
    #[cfg(feature = "ws")]
    pub use crate::ws::{WebSocket, WsConn};
}

/// 预留接口占位处理器：统一返回 501 + 提示，让前端先联调、路由先打通。
///
/// ```ignore
/// app.get("/api/user", xorevia::stub("POST /api/user 待实现：写入 services/user.rs"));
/// ```
pub fn stub<S>(hint: impl Into<String>) -> handler::ErasedHandler<S>
where
    S: Clone + Send + Sync + 'static,
{
    let hint: String = hint.into();
    handler::ErasedHandler::new(move || {
        use crate::http::IntoResponse;
        let h = hint.clone();
        async move { AppError::NotImplemented(h).into_response() }
    })
}
