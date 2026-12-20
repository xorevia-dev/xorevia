//! 两个发行版共享的装配层（库形态）。
//!
//! 为什么单独抽这一层：本项目现在有两个发行形态，差异只在启动方式——
//!
//! | 发行版 | 过程形态 | 谁持有 `main` |
//! |--------|----------|--------------|
//! | `app-atlas`（独立版） | 单二进制、像 nginx 一样命令行起服务 | 独立版自己的 `main.rs` |
//! | `app-lyra`（内嵌版） | 被宿主程序链接进来，无进程控制权 | 宿主进程 |
//!
//! 而**业务路由、状态、中间件顺序、静态挂载规则、观测端点必须只有一份**：
//! 否则同一套 `/api` 语义在两个二进制里各自漂移，改一个接口要改两处。
//! 因此两个发行版都通过 [`build`] 拿到同一个 `App`，只在监听/运行方式上分叉。
//!
//! 配置约定：框架不读配置文件，所有可调项都写在这里，改代码即改配置。
//! 能力裁剪：`default-features = false` 得到纯内核，关掉的功能对应的装配代码会被
//! `cfg` 自动剔除，不需要手工删代码。
//!
//! 路由约定：`/api/**` 走后端，其余全部交给前端静态资源（若启用 static-engine）。
//! 独立版默认不挂静态引擎（它只做 API 服务），由 `[static] enabled = true` 显式开启；
//! 内嵌版默认挂载静态引擎，也可选择 `StaticMode::Disabled`。

// 共享层的框架依赖键为 xorevia-lite（继承工作区依赖），在 crate 根把外部名
// 还原成 xorevia，业务代码里的 `use xorevia::prelude::*` 无需逐文件改写。
extern crate xorevia_lite as xorevia;

pub mod api;
#[cfg(feature = "mcp")]
pub mod mcp_bridge;
pub mod middleware;
pub mod models;
pub mod routes;
pub mod services;
pub mod state;

use std::time::Duration;

use state::{AppState, set_service_name};
use xorevia::prelude::*;

/// 默认监听地址（独立版/内嵌版都用它；框架不读环境变量）。
pub const LISTEN_ADDR: &str = "127.0.0.1:8080";

/// 服务标识（共享层默认值，供没有自定义需求的发行版直接复用）。
///
/// 两个发行版各自可以覆盖它：独立版/内嵌版默认用这个值，覆盖通过 [`build`] 的
/// `service_name` 参数完成，因此 `Server:` 头与 `/api/info` 的 service 始终同源。
pub const SERVICE_NAME: &str = "xorevia";

/// 宿主安全头基线：Next 静态产物需要内联 bootstrap 脚本与 style 属性，因此保留
/// `'unsafe-inline'`，但不再允许 `'unsafe-eval'` 或隐式放开的外部脚本来源。
/// `connect-src 'self'` 确保前端 fetch/SSE/WebSocket 只能回同源 API。
const CONTENT_SECURITY_POLICY: &str = "default-src 'self'; connect-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; frame-ancestors 'self'; object-src 'none'; base-uri 'self'; form-action 'self'";

/// 静态引擎是否随装配一起挂上，以及挂在哪个根目录。
///
/// 两个发行版的取向不同：内嵌版默认托管前端产物，独立版是纯 API 服务
/// （挂了静态引擎反而多一条兜底分支要维护）。做成构造参数而不是两个 crate，
/// 是为了让"同一套装配"这件事在类型层面成立。
#[derive(Clone, Debug)]
pub enum StaticMode {
    /// 托管静态资源（`/` 给前端产物，含 SPA 回退）。
    /// `root` 为磁盘根目录；`None` 用默认 [`web_dir`]（源码树里的 `frontend/web`）。
    Enabled { root: Option<std::path::PathBuf> },
    /// 托管**编译期嵌入**的前端产物：二进制自带全部字节，运行时不需要 `web/` 目录。
    /// 响应语义（SPA / 压缩 / 校验器 / Range / 安全策略）与 [`StaticMode::Enabled`] 完全相同。
    #[cfg(feature = "static-engine")]
    Embedded { fs: std::sync::Arc<EmbeddedFs> },
    /// 不挂静态引擎：未命中路径一律 404 JSON。
    Disabled,
}

impl StaticMode {
    /// 托管默认 `web/`（源码树内）。
    pub fn enabled() -> StaticMode {
        StaticMode::Enabled { root: None }
    }

    /// 托管编译期嵌入的前端资源表（内嵌版单文件形态）。
    #[cfg(feature = "static-engine")]
    pub fn embedded(fs: std::sync::Arc<EmbeddedFs>) -> StaticMode {
        StaticMode::Embedded { fs }
    }
}

/// 反代路由的 `location` 匹配方式（与 `xorevia-location` 的构造器一一对应）。
///
/// nginx 的匹配顺序：`= 精确` → 最长前缀（`^~` 命中即止）→ 书写顺序首个正则 →
/// 最长前缀兜底；`@name` 不参与 URI 匹配，只由内部跳转命中。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ProxyLocationMatch {
    /// `location /prefix`
    #[default]
    Prefix,
    /// `location = /path`
    Exact,
    /// `location ^~ /prefix`
    PrefixNoRegex,
    /// `location ~ 正则` / `location ~* 正则`
    Regex { case_insensitive: bool },
    /// `location @name`（只接受 `error_page` 等内部跳转）
    Named,
}

/// `proxy_pass` 带 URI 时的路径改写口径。
///
/// nginx 语义：`proxy_pass http://up/base/` 会把"命中 location 的那段 URI"
/// 替换成 `/base/`；URI 里含变量时则**整体按变量展开结果**发送（不再拼剩余路径）。
// `Matched` / `PreDispatch` 来自可选 feature `location`（只在 proxy/grpc 装配里用），
// 所以整个改写口径必须跟着 `proxy` 一起裁剪：否则单独编译本 crate（不带 proxy）
// 会引用一个门面里根本不存在的模块 —— C-50。
#[cfg(feature = "proxy")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProxyPathRewrite {
    /// `proxy_pass` 的 URI 部分（如 `/base/`、`/v1/$1`）。
    pub target: String,
    /// 是否剥离命中的 location 前缀（精确/前缀 location 为 `true`，
    /// 正则与命名 location 为 `false`——它们没有可剥离的静态前缀）。
    pub strip_prefix: bool,
}

#[cfg(feature = "proxy")]
impl ProxyPathRewrite {
    /// 按 nginx 口径改写请求 URI（无变量时 = `target + 剩余路径`；
    /// 有变量时 = 展开后的 `target`）。
    pub fn apply(&self, req: &mut Request) {
        let path = req.uri().decoded_path().into_owned();
        let query = req.uri().query().unwrap_or_default().to_string();
        let matched = req
            .extensions()
            .get::<xorevia::location::Matched>()
            .cloned();
        let remainder = if self.strip_prefix {
            matched
                .as_ref()
                .and_then(|m| m.path.as_deref())
                .and_then(|prefix| path.strip_prefix(prefix))
                .unwrap_or("")
                .to_string()
        } else {
            String::new()
        };
        let mut out = if self.target.contains('$') {
            expand_target(&self.target, &path, &query, matched.as_ref())
        } else {
            format!("{}{}", self.target, remainder)
        };
        if !out.starts_with('/') {
            out.insert(0, '/');
        }
        // 查询串：目标里自带 `?` 时用目标的，否则沿用客户端原始查询串。
        if !out.contains('?') && !query.is_empty() {
            out.push('?');
            out.push_str(&query);
        }
        req.set_uri(xorevia::Uri::from_path_and_query(&out));
    }
}

/// 展开 `proxy_pass` URI 里的变量：`$uri` / `$args` / `$is_args` / `$1`..`$9`。
#[cfg(feature = "proxy")]
fn expand_target(
    target: &str,
    uri: &str,
    args: &str,
    matched: Option<&xorevia::location::Matched>,
) -> String {
    let mut out = String::with_capacity(target.len() + uri.len());
    let mut chars = target.char_indices();
    while let Some((i, c)) = chars.next() {
        if c != '$' {
            out.push(c);
            continue;
        }
        // `$` 后读一个 nginx 变量名：一位数字，或 `[A-Za-z_][A-Za-z0-9_]*`。
        let rest = &target[i + 1..];
        let end = rest
            .char_indices()
            .find(|(_, ch)| !(ch.is_ascii_alphanumeric() || *ch == '_'))
            .map(|(p, _)| p)
            .unwrap_or(rest.len());
        let name = &rest[..end];
        let value = match name {
            "uri" => uri.to_string(),
            "args" => args.to_string(),
            "is_args" => {
                if args.is_empty() {
                    String::new()
                } else {
                    "?".to_string()
                }
            }
            n if n.len() == 1 && n.as_bytes()[0].is_ascii_digit() => {
                let digit = (n.as_bytes()[0] - b'0') as usize;
                matched
                    .and_then(|m| m.captures.get(digit))
                    .cloned()
                    .unwrap_or_default()
            }
            // 未识别的变量在配置期已被拒绝；这里原样保留，避免吞掉字符。
            _ => {
                out.push('$');
                continue;
            }
        };
        out.push_str(&value);
        // 跳过变量名剩余部分（`chars` 已消费 `$` 与首字符之外的部分需对齐）。
        for _ in 0..end.saturating_sub(1) {
            chars.next();
        }
    }
    out
}

/// 一条独立版反代路由（HTTP 反代或 gRPC 反代的装配描述）。
///
/// `layers` 是路由级中间件（缓存子系统用它挂 `ProxyCache::layer()`）；
/// 端点本身负责路径改写与转发。
#[cfg(feature = "proxy")]
#[derive(Clone)]
pub struct ProxyRouteSpec {
    /// 匹配模式（`/prefix`、`/path`、正则、`@name`）。
    pub pattern: String,
    pub matcher: ProxyLocationMatch,
    pub proxy: xorevia::proxy::Proxy,
    /// `proxy_pass` 带 URI 时的改写口径（`None` = 原样转发）。
    pub rewrite: Option<ProxyPathRewrite>,
    /// 分发前钩子（`rewrite` 指令链，实现 `last` 再匹配与 `break`）。
    pub pre: Option<std::sync::Arc<dyn xorevia::location::PreDispatch>>,
    /// 包在转发端点外层的路由级中间件（先注册者在外层）。
    pub layers: Vec<std::sync::Arc<dyn xorevia::middleware::Middleware<AppState>>>,
}

#[cfg(feature = "proxy")]
impl std::fmt::Debug for ProxyRouteSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProxyRouteSpec")
            .field("pattern", &self.pattern)
            .field("matcher", &self.matcher)
            .field("rewrite", &self.rewrite)
            .field("pre", &self.pre.is_some())
            .field("layers", &self.layers.len())
            .finish_non_exhaustive()
    }
}

/// 一条 gRPC 反代路由（`grpc_pass` 的装配描述）。
#[cfg(feature = "grpc")]
#[derive(Clone)]
pub struct GrpcRouteSpec {
    pub pattern: String,
    pub matcher: ProxyLocationMatch,
    pub proxy: xorevia::proxy::GrpcProxy,
}

#[cfg(feature = "grpc")]
impl std::fmt::Debug for GrpcRouteSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GrpcRouteSpec")
            .field("pattern", &self.pattern)
            .field("matcher", &self.matcher)
            .finish_non_exhaustive()
    }
}

/// HTTP 反代终点：可选的路径改写 + 转发。命中信息由 `Locations` 写进请求扩展。
#[cfg(feature = "proxy")]
struct ProxyEndpoint {
    proxy: xorevia::proxy::Proxy,
    rewrite: Option<ProxyPathRewrite>,
}

#[cfg(feature = "proxy")]
impl xorevia::middleware::Endpoint<AppState> for ProxyEndpoint {
    fn call<'a>(
        &'a self,
        mut req: Request,
        _state: &'a AppState,
    ) -> xorevia::context::BoxFuture<'a, Response> {
        std::boxed::Box::pin(async move {
            if let Some(rw) = &self.rewrite {
                rw.apply(&mut req);
            }
            match self.proxy.send(&mut req).await {
                Ok(resp) => resp,
                Err(e) => {
                    xorevia::telemetry::log(Level::Error, "proxy", &format!("{e}"));
                    AppError::from(e).into_response()
                }
            }
        })
    }
}

/// gRPC 反代终点。
#[cfg(feature = "grpc")]
struct GrpcEndpoint {
    proxy: xorevia::proxy::GrpcProxy,
}

#[cfg(feature = "grpc")]
impl xorevia::middleware::Endpoint<AppState> for GrpcEndpoint {
    fn call<'a>(
        &'a self,
        mut req: Request,
        _state: &'a AppState,
    ) -> xorevia::context::BoxFuture<'a, Response> {
        std::boxed::Box::pin(async move {
            match self.proxy.forward(&mut req).await {
                Ok(resp) => resp,
                Err(e) => {
                    xorevia::telemetry::log(Level::Error, "grpc", &format!("{e}"));
                    AppError::from(e).into_response()
                }
            }
        })
    }
}

/// 路由级中间件包在终点外层（缓存子系统用）。
#[cfg(feature = "proxy")]
struct LayeredEndpoint {
    layers: Vec<std::sync::Arc<dyn xorevia::middleware::Middleware<AppState>>>,
    inner: std::sync::Arc<dyn xorevia::middleware::Endpoint<AppState>>,
}

#[cfg(feature = "proxy")]
impl xorevia::middleware::Endpoint<AppState> for LayeredEndpoint {
    fn call<'a>(
        &'a self,
        req: Request,
        state: &'a AppState,
    ) -> xorevia::context::BoxFuture<'a, Response> {
        std::boxed::Box::pin(
            async move { Next::new(&self.layers, state, &*self.inner).run(req).await },
        )
    }
}

/// 把反代/静态路由装配进同一张 `Locations` 表。
///
/// 只有一张表才能保住 nginx 的匹配顺序（精确 → 最长前缀 → 书写顺序正则 →
/// 命名不参与匹配）。拆成多个 `Router` 子挂载会让精确/正则语义失真。
#[cfg(any(feature = "proxy", feature = "grpc"))]
fn register_location(
    table: xorevia::location::Locations<AppState>,
    pattern: &str,
    matcher: ProxyLocationMatch,
    endpoint: std::sync::Arc<dyn xorevia::middleware::Endpoint<AppState>>,
    pre: Option<std::sync::Arc<dyn xorevia::location::PreDispatch>>,
) -> xorevia::location::Locations<AppState> {
    let result = match matcher {
        ProxyLocationMatch::Prefix => table.prefix_pre(pattern, endpoint, pre),
        ProxyLocationMatch::Exact => table.exact_pre(pattern, endpoint, pre),
        ProxyLocationMatch::PrefixNoRegex => table.prefix_no_regex_pre(pattern, endpoint, pre),
        ProxyLocationMatch::Regex { case_insensitive } => {
            table.regex_pre(pattern, case_insensitive, endpoint, pre)
        }
        ProxyLocationMatch::Named => table.named_pre(pattern, endpoint, pre),
    };
    result.unwrap_or_else(|e| panic!("反代 location {pattern:?} 注册失败: {e}"))
}

/// Bearer 令牌（业务 API 的 `[auth].token`、MCP 的 `[mcp].token`）的不透明包装。
///
/// 面板不再持有令牌：它用"首次打开初始化管理员 + 会话 Cookie"（见
/// `xorevia::panel::auth`），凭据在 SQLite 库里而不是配置里。
///
/// `Debug` 只输出占位符：字段文档承诺"令牌不出现在任何日志与 `Debug` 输出"，
/// 而持有它的结构体都派生了 `Debug`——排障时一行 `{gov:?}` 就会把令牌写进日志。
/// 与 `SecureLinkSection::secret` 的手写脱敏同一纪律，这里用类型把承诺焊死：
/// 新增/删改 `AssemblyConfig` 字段不需要同步维护 `Debug` 实现。
#[derive(Clone, Default)]
pub struct SecretToken(Option<String>);

impl SecretToken {
    /// 包装配置读入的令牌（`None` = 未配置；用户 API 仅回环，管理面必须显式开启才可用）。
    pub fn new(inner: Option<String>) -> SecretToken {
        SecretToken(inner)
    }

    /// `None` = 未配置令牌。
    pub fn as_deref(&self) -> Option<&str> {
        self.0.as_deref()
    }
}

impl std::fmt::Debug for SecretToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.0 {
            Some(_) => f.write_str("Some(\"<redacted>\")"),
            None => f.write_str("None"),
        }
    }
}

/// `build()` 采用的治理默认值（历史口径，未配置时与旧装配逐项一致）。
///
/// 这些值过去硬编码在 [`build`] 里；抽出成结构体是为了让独立版能通过 TOML
/// 覆盖它们（见 `apps/app-atlas/src/config.rs`）。**所有字段可选**：
/// `None` = 沿用默认，这样配置文件只写想改的行，行为与 nginx"指令缺省即默认"一致。
#[derive(Clone, Debug, Default)]
pub struct AssemblyConfig {
    /// 压缩门槛（字节）：小于该值的响应不压（feature `compress`）。
    pub compress_min_size: Option<usize>,
    /// 压缩质量 0-11（brotli 口径；gzip 内部换算）。
    pub compress_quality: Option<u32>,
    /// 慢请求阈值：超过则告警日志（feature `trace`）。
    pub trace_slow_after: Option<Duration>,
    /// 限流桶容量（突发额度）与每秒补充速率（feature `rate-limit`）。
    pub rate_limit_burst: Option<u32>,
    /// 每秒补充的令牌数。
    pub rate_limit_refill: Option<u32>,
    /// 并发闸门许可数（快速 503）。
    pub max_concurrency: Option<usize>,
    /// 单请求处理预算（超时 408）。
    pub request_timeout: Option<Duration>,
    /// 用户业务 API 的 Bearer 令牌（`[auth] token`）。
    ///
    /// `None`（默认）= `/api/users` 与 `/api/user` 只允许直连回环对端；
    /// `Some(t)` 后所有请求都必须答对 `Authorization: Bearer <t>`，包括回环。
    /// 非回环监听时独立版强制要求此令牌。空白令牌在装配期拒绝，
    /// [`SecretToken`] 保证它不会出现在 `Debug` 输出中。
    pub auth_token: SecretToken,
    /// 业务 API 的显式 CORS Origin 白名单；`None`/空 = 关闭跨域。
    /// 诊断、面板与 MCP 路径不参与 CORS，即使这里显式配置也不会输出允许头。
    pub cors_allowed_origins: Option<Vec<String>>,
    /// 是否挂运维面板 `/api/panel/**`（默认 false）。
    ///
    /// 面板**没有装配期登录口令**：首次打开时需用 `panel_setup_token` 换取创建管理员的
    /// 资格，之后用管理员用户名/口令登录换取 `HttpOnly` 会话 Cookie。
    /// 回环对端那道闸照旧存在（`PanelGuard`），远程访问请走 SSH 隧道。
    /// **不要**用同机反向代理对公网开放：代理的直连对端也是回环。
    pub panel_enabled: Option<bool>,
    /// 面板账号/会话的 SQLite 库文件（默认 [`xorevia::panel::auth::DEFAULT_DB_FILE`]，
    /// 即相对进程工作目录的 `xorevia-panel.db`）。
    ///
    /// 口令哈希（bcrypt）与会话摘要都只在这个文件里；Unix 上权限收到 0600。
    /// 忘记口令的唯一重置方式是停服务删掉它（回到首次初始化）——面板能读整个
    /// 文件系统，能删这个文件的人本来就已经拥有这台机器。
    pub panel_db: Option<std::path::PathBuf>,
    /// 首次初始化管理员的一次性 Bearer 凭证；已有账号时不需要。
    ///
    /// 空库启动时若未配置，装配直接失败，避免同机任意用户抢先创建管理员。
    /// 令牌不出现在 `Debug` 输出（[`SecretToken`]）。
    pub panel_setup_token: SecretToken,
    /// 面板接受的非本地 Host 白名单（DNS rebinding 防护，2026-11-16）。
    ///
    /// `None`/空 = 只接受 `localhost`、`127.0.0.0/8`、`::1`。通过域名或同机反代
    /// 访问 `/api/panel/**` 的部署必须把域名列在这里：浏览器不能伪造 Host，
    /// 把任意域名解析到 `127.0.0.1`（DNS rebinding）之后，Host 是唯一还带着
    /// 真实域名的地方，而回环对端（以及"带了合法会话"）都看不出异常。
    pub panel_allowed_hosts: Option<Vec<String>>,
    /// 是否挂 AI MCP 端点 `/api/mcp`（默认 false；显式开启必须配 `mcp_token`）。
    /// MCP 是面板的 AI 操作面，回环 + Host/Origin 守卫在 `xorevia_mcp::Mcp::handle` 内部。
    pub mcp_enabled: Option<bool>,
    /// MCP 端点的 Bearer 令牌（`[mcp].token`，与面板的账号体系**无关**）。
    ///
    /// MCP 客户端（AI 助手）没法走浏览器会话，所以它保留自己的令牌；面板改用
    /// 用户名口令后不再共用。MCP 显式开启时**必须**提供非空白令牌，回环判定
    /// 之外还要答对 `Authorization: Bearer <t>`（常量时间比较），否则 401。
    /// 令牌是第二道闸不是替代品：非回环对端答对令牌也照样 403。
    /// 令牌不出现在任何日志与 `Debug` 输出（[`SecretToken`] 在类型层面兑现）。
    pub mcp_token: SecretToken,
    /// 静态引擎内存缓存字节上限（默认 32 MiB；feature `static-engine`）。
    pub static_memory_cache: Option<u64>,
    /// 单文件进内存缓存的上限（默认 512 KiB；超过则每次读盘）。
    pub static_max_memory_file: Option<u64>,
    /// `try_files` 候选链（feature `static-engine`；None = 不启用，仍走 `spa_mode`）。
    /// 在启动期解析（[`xorevia::static_files::TryFiles::parse`]），写错的名字不会走到这里。
    #[cfg(feature = "static-engine")]
    pub static_try_files: Option<xorevia::static_files::TryFiles>,
    /// `random_index on`（feature `static-engine`）：目录请求随机挑一个文件，
    /// 与 nginx 一致，先于 index 模块生效。
    #[cfg(feature = "static-engine")]
    pub static_random_index: Option<bool>,
    /// 目录列表开关（nginx `autoindex on|off`，feature `static-engine`；默认关）。
    /// 与 `static_dir_format` 的关系等同 nginx 的 `autoindex` 与 `autoindex_format`：
    /// 开关决定"有没有列表"，格式决定"列表长什么样"。
    #[cfg(feature = "static-engine")]
    pub static_dir_listing: Option<bool>,
    /// 目录列表格式（`autoindex_format html|xml|json|jsonp`，feature `static-engine`）。
    #[cfg(feature = "static-engine")]
    pub static_dir_format: Option<xorevia::static_files::DirFormat>,
    /// 单次请求最多服务多少个 Range 区间（`max_ranges`；0 = 忽略 Range）。
    #[cfg(feature = "static-engine")]
    pub static_max_ranges: Option<usize>,
    /// `flv;`（feature `static-engine`）：`.flv` 伪流式（`?start=<字节偏移>`）。
    #[cfg(feature = "static-engine")]
    pub static_flv: Option<bool>,
    /// `mp4;`（feature `static-engine`）：`.mp4` faststart 重排（`?start=0`）。
    #[cfg(feature = "static-engine")]
    pub static_mp4: Option<bool>,
    /// 访问日志格式（feature `access-log`；None = 用内置机器可读格式）。
    pub access_log_format: Option<String>,
    /// 访问日志落盘路径（feature `access-log`；None = 写 stdout）。
    pub access_log_path: Option<std::path::PathBuf>,
    /// `auth_basic_user_file`：htpasswd 路径（feature `basic-auth`）。
    /// `None` = 不启用 Basic 认证。
    pub basic_auth_user_file: Option<std::path::PathBuf>,
    /// `auth_basic` 的 realm（出现在 `WWW-Authenticate` 里）。默认 "Restricted"。
    pub basic_auth_realm: Option<String>,
    /// 错误页映射（feature `error-page`）：状态码 → 进程内路径。
    #[cfg(feature = "error-page")]
    pub error_pages: Option<xorevia::error_page::ErrorPages>,
    /// `geo` / `map` 命名变量（feature `geo`）：访问日志格式与响应头共用。
    #[cfg(feature = "geo")]
    pub geo: Option<std::sync::Arc<xorevia::geo::Geo>>,
    /// `gunzip on`（feature `gunzip`）：客户端不接受 gzip 时解压响应表示。
    pub gunzip: Option<bool>,
    /// `charset <name>`（feature `charset`）：给文本响应补 `charset=` 声明。
    pub charset: Option<String>,
    /// `charset_types`（feature `charset`）：覆盖默认文本类型集合。
    pub charset_types: Option<Vec<String>>,
    /// `X-Frame-Options` 取值。`None` = 默认 SAMEORIGIN。
    ///
    /// 需要被第三方页面嵌入的站点（广告平台的效果预览、可嵌入小工具等）
    /// 必须设为 `Disabled`，同时用 `security_csp` 把 `frame-ancestors`
    /// 放开到对应来源——否则 CSP 仍然会拦住嵌框。
    pub security_frame: Option<xorevia::middleware::secure_headers::FrameOptions>,
    /// 覆盖安全头中间件下发的 CSP。`None` = 内置基线
    /// （只允许同源脚本/样式、`frame-ancestors 'self'`）。
    ///
    /// 站点需要加载第三方脚本（广告、统计）或允许被嵌框时在这里给出完整策略；
    /// 其中 `frame-ancestors` 必须与 [`AssemblyConfig::security_frame`] 口径一致。
    pub security_csp: Option<String>,
    /// `secure_link` / `secure_link_md5`（feature `secure-link`）。
    /// `None` = 不启用；作用前缀由 [`xorevia::secure_link::SecureLink::prefix`] 固化。
    #[cfg(feature = "secure-link")]
    pub secure_link: Option<xorevia::secure_link::SecureLink>,
    /// HTTP 反向代理路由（feature `proxy`）。
    /// 由独立版 TOML / nginx.conf 翻译后填入；其余发行版默认空。
    #[cfg(feature = "proxy")]
    pub proxy_routes: Vec<ProxyRouteSpec>,
    /// gRPC 反代路由（feature `grpc`）。
    #[cfg(feature = "grpc")]
    pub grpc_routes: Vec<GrpcRouteSpec>,
    /// `image_filter` 操作链（feature `image-filter`）：按出现顺序作用于图片响应。
    /// 空链 = 不挂该中间件，默认构建的中间件链与历史版本逐字节一致。
    #[cfg(feature = "image-filter")]
    pub image_filter_ops: Vec<xorevia::image_filter::Op>,
    /// `image_filter_buffer`：允许解码的图片字节上限（None = 组件默认 1 MiB）。
    #[cfg(feature = "image-filter")]
    pub image_filter_buffer_limit: Option<usize>,
    /// `image_filter_jpeg_quality`：JPEG 编码质量（None = 组件默认 75）。
    #[cfg(feature = "image-filter")]
    pub image_filter_jpeg_quality: Option<u8>,
}

/// 组装应用（不含监听端点：由调用方决定 `listen` 到哪、以及要不要自己持有 main）。
///
/// 形态：先建 `App`，再逐段 `let app = ...` 叠加中间件/路由；每段都用
/// `cfg(feature = ...)` 标注，功能开关与装配代码一一对应。
///
/// # 参数
/// - `state`：业务状态（全 Arc，每请求 Clone 廉价）。
/// - `static_mode`：是否挂静态引擎；见 [`StaticMode`]。
/// - `service_name`：本发行版对外宣告的服务名。**必须由调用方给**，而不是读共享层的
///   [`SERVICE_NAME`] 常量 —— 两个发行版要叫不同的名字（`xorevia-server` / `xorevia`），
///   而 `Server:` 头、`/api/info` 的 `service`、`X-Powered-By`、线程名前缀都必须
///   跟着它走。放在参数里而不是事后 `configure`，是为了让 `/api/info` 在装配末尾
///   登记时拿到的已经是最终值（事后改会慢半步，自述就与 `Server:` 头不一致）。
pub fn build(state: AppState, static_mode: StaticMode, service_name: &str) -> App<AppState> {
    build_with(state, static_mode, service_name, &AssemblyConfig::default())
}

/// [`build`] 的可配置版本：治理中间件的参数来自 [`AssemblyConfig`]，
/// 未给的字段沿用历史默认。独立版的 TOML 在解析并校验后喂到这里；
/// 其余发行版继续走 [`build`]（默认值），行为不变。
pub fn build_with(
    state: AppState,
    static_mode: StaticMode,
    service_name: &str,
    gov: &AssemblyConfig,
) -> App<AppState> {
    // 装配完成后还要回填路由快照，先拿一份共享句柄（内部全是 Arc）
    let state_for_report = state.clone();

    // 安全默认在装配入口统一兑现，独立版与内嵌宿主都不能绕过。
    let panel_enabled = gov.panel_enabled.unwrap_or(false);
    let mcp_enabled = gov.mcp_enabled.unwrap_or(false);
    if gov
        .auth_token
        .as_deref()
        .is_some_and(|t| t.trim().is_empty())
    {
        panic!("auth_token 配置为空/纯空白：要么不设（None = 用户 API 仅回环），要么给非空白令牌");
    }
    if gov
        .mcp_token
        .as_deref()
        .is_some_and(|t| t.trim().is_empty())
    {
        panic!("mcp_token 配置为空/纯空白：要么不设，要么给非空白令牌");
    }
    if panel_enabled
        && gov
            .panel_setup_token
            .as_deref()
            .is_some_and(|t| t.trim().is_empty())
    {
        panic!("panel_setup_token 配置为空/纯空白：要么不设，要么给非空白令牌");
    }
    if mcp_enabled && gov.mcp_token.as_deref().is_none() {
        panic!("MCP 显式开启时必须配置非空白 [mcp].token（面板的账号体系不覆盖 MCP）");
    }
    #[cfg(not(feature = "panel"))]
    if panel_enabled {
        panic!("panel_enabled=true 但本二进制未编译 feature 'panel'");
    }
    #[cfg(not(feature = "mcp"))]
    if mcp_enabled {
        panic!("mcp_enabled=true 但本二进制未编译 feature 'mcp'");
    }
    #[cfg(not(feature = "cors"))]
    if gov
        .cors_allowed_origins
        .as_ref()
        .is_some_and(|origins| !origins.is_empty())
    {
        panic!("cors_allowed_origins 非空但本二进制未编译 feature 'cors'");
    }
    let auth_token = gov.auth_token.as_deref().map(std::sync::Arc::from);
    #[cfg(feature = "mcp")]
    let mcp_token = gov.mcp_token.as_deref().map(std::sync::Arc::from);

    // 面板账号库必须在挂路由之前就绪：装不上就启动失败，而不是"面板起来了但
    // 谁都登不进"（或更糟——被当成免登录）。`install` 对同一路径是幂等的，
    // 装配多次（测试里常见）不会报错。
    #[cfg(feature = "panel")]
    if panel_enabled {
        let db = gov
            .panel_db
            .clone()
            .unwrap_or_else(|| std::path::PathBuf::from(xorevia::panel::auth::DEFAULT_DB_FILE));
        let settings = xorevia::panel::auth::AuthSettings {
            db_path: db.clone(),
            setup_token: gov.panel_setup_token.as_deref().map(str::to_owned),
            ..Default::default()
        };
        if let Err(e) = xorevia::panel::auth::install(settings) {
            panic!("面板账号库初始化失败({}): {e}", db.display());
        }
        let store = xorevia::panel::auth::store().expect("面板账号库刚安装");
        if !store.initialized().expect("检查面板账号库") && !store.has_setup_token() {
            panic!("面板为空库时必须配置 [panel].setup_token，禁止无凭证初始化管理员");
        }
    }

    let app = App::with_state(state)
        // ---- 无 feature 依赖的基础防护（内核自带中间件）----
        // 先注册者在最外层
        .use_middleware(xorevia::middleware::catch_panic::CatchPanic::new())
        .use_middleware(
            xorevia::middleware::secure_headers::SecureHeaders::builder()
                // 宿主可按站点需要放宽嵌框（`security_frame`）与第三方脚本源
                // （`security_csp`）；两者口径必须一致，否则 CSP 会覆盖前者的放行。
                .frame(
                    gov.security_frame
                        .unwrap_or(xorevia::middleware::secure_headers::FrameOptions::SameOrigin),
                )
                // Next 静态产物保留内联 bootstrap 脚本/style，但不允许 unsafe-eval
                // 或隐式外部脚本源；connect-src 明确收口到同源 API。
                .content_security_policy(
                    gov.security_csp
                        .as_deref()
                        .unwrap_or(CONTENT_SECURITY_POLICY),
                )
                // HSTS 基线（2026-11-17，审计残余项）：只在 HTTPS 请求上下发
                // （`SecureHeaders::handle` 用 `req.is_secure()` 把关），明文部署不受影响。
                // 用 1 年 max-age 但不带 includeSubDomains——避免强制子域带来不可逆回退
                // （子域若仍有明文服务会被浏览器拒绝访问）。需要 preload/includeSubDomains
                // 的站点仍可在反代层或 `SecureHeaders::strict()` 显式加码。
                .hsts("max-age=31536000")
                .into_layer(),
        )
        // ---- 服务端参数 ----
        .configure(|c| {
            c.max_body_bytes = 2 * 1024 * 1024;
            c.max_connections = 50_000;
            c.read_timeout = Duration::from_secs(30);
            c.write_timeout = Duration::from_secs(30);
            c.keepalive_idle = Duration::from_secs(65);
            c.shutdown_timeout = Duration::from_secs(10);
            // 服务名一处定义：同时决定 `Server:` 头与 /api/info 的 service 字段。
            // 由调用方给定（两个发行版各不相同），共享层不再有自己的"默认服务名"。
            c.set_service(service_name);
            // 只有站在可信反向代理（Nginx/ALB）之后才打开：
            // 打开后 client_ip 取 X-Forwarded-For **最右**段（代理追加的真实来源）
            c.trust_proxy = false;
        });

    // ---- 可观测性：请求 ID + 访问日志 + 慢请求告警 ----
    #[cfg(feature = "trace")]
    let app = {
        let mut b = xorevia::middleware::trace::TraceLog::builder();
        if let Some(d) = gov.trace_slow_after {
            b = b.slow_after(d);
        } else {
            b = b.slow_after(Duration::from_millis(500));
        }
        app.use_middleware(b.into_layer())
    };

    // ---- 响应压缩（gzip / brotli）----
    #[cfg(any(feature = "gzip", feature = "brotli-algo"))]
    let app = {
        let mut b = xorevia::middleware::compression::Compression::builder();
        if let Some(n) = gov.compress_min_size {
            b = b.min_size(n);
        } else {
            b = b.min_size(1024);
        }
        if let Some(q) = gov.compress_quality {
            b = b.quality(q);
        } else {
            b = b.quality(5);
        }
        app.use_middleware(b.into_layer())
    };

    // ---- 响应图片变换（image_filter）：必须在压缩层**内侧** ----
    // 压缩层在上面注册（"先注册者在最外层"），本层随后注册、更靠近 handler，
    // 因而先看到原始图片字节；若放到压缩层外侧，会读到 gzip/br 之后的压缩
    // 字节、被当成解码失败误报 415（与 xorevia-sub-filter 同口径）。
    #[cfg(feature = "image-filter")]
    let app = {
        let mut filter = xorevia::image_filter::ImageFilter::new();
        for op in &gov.image_filter_ops {
            filter = filter.with_op(op.clone());
        }
        if let Some(n) = gov.image_filter_buffer_limit {
            filter = filter.buffer_limit(n);
        }
        if let Some(q) = gov.image_filter_jpeg_quality {
            filter = filter.jpeg_quality(q);
        }
        // 没配任何 image_filter 旋钮时不挂层：默认构建的中间件链一字未改。
        if gov.image_filter_ops.is_empty()
            && gov.image_filter_buffer_limit.is_none()
            && gov.image_filter_jpeg_quality.is_none()
        {
            app
        } else {
            app.use_middleware(filter.into_layer::<AppState>())
        }
    };

    // ---- 响应解压（gunzip）：只在客户端不接受 gzip 时生效 ----
    #[cfg(feature = "gunzip")]
    let app = if gov.gunzip.unwrap_or(false) {
        app.use_middleware(xorevia::gunzip::Gunzip::new().layer())
    } else {
        app
    };

    // ---- 响应字符集声明（charset）：只声明，不重编码 ----
    #[cfg(feature = "charset")]
    let app = match gov.charset.as_deref() {
        Some(cs) => {
            let mut b =
                xorevia::charset::Charset::new(cs).unwrap_or_else(|e| panic!("charset 无效: {e}"));
            if let Some(types) = &gov.charset_types {
                let refs: Vec<&str> = types.iter().map(|s| s.as_str()).collect();
                b = b.types(&refs);
            }
            app.use_middleware(b.layer())
        }
        None => app,
    };

    let app = app
        // ---- 容量保护：并发闸门 + 单请求超时 ----
        .use_middleware(xorevia::middleware::max_concurrency::MaxConcurrency::new::<
            AppState,
        >(gov.max_concurrency.unwrap_or(2048)))
        .use_middleware(xorevia::middleware::timeout::TimeoutLayer::new::<AppState>(
            gov.request_timeout.unwrap_or(Duration::from_secs(15)),
        ));

    // ---- 跨域：默认关闭，只有显式 Origin 白名单才挂中间件 ----
    #[cfg(feature = "cors")]
    let app = match gov.cors_allowed_origins.as_deref() {
        Some(origins) if !origins.is_empty() => app.use_middleware(
            xorevia::middleware::cors::Cors::builder()
                .origin(xorevia::middleware::cors::AllowOrigin::List(
                    origins.to_vec(),
                ))
                .max_age(600)
                .into_layer(),
        ),
        _ => app,
    };

    // ---- 限流（分片令牌桶）----
    #[cfg(feature = "rate-limit")]
    let app = app.use_middleware(
        xorevia::middleware::rate_limit::RateLimit::per_ip::<AppState>(
            gov.rate_limit_burst.unwrap_or(120),
            gov.rate_limit_refill.unwrap_or(40),
        ),
    );

    // ---- 可配置访问日志（feature access-log）----
    // 挂在治理层之后、路由之前：要能记录到"最终状态码与耗时"，
    // 而这两件事只有内链跑完才知道。放最外层会漏掉被短路的请求。
    #[cfg(feature = "access-log")]
    let app = {
        // 默认写 stdout：容器部署里 stdout 就是日志（`docker logs` / journald 直接收），
        // 不需要额外配路径。要落文件时换 `AccessLog::file`，见 11 Recipe 12。
        #[cfg(feature = "geo")]
        let named = gov.geo.clone();
        #[cfg(not(feature = "geo"))]
        let named = None;
        let format = match (gov.access_log_format.as_deref(), named.as_deref()) {
            (Some(f), Some(src)) => xorevia::access_log::Format::compile_with(f, src)
                .unwrap_or_else(|e| panic!("access_log_format 无效: {e}")),
            (Some(f), None) => xorevia::access_log::Format::compile(f)
                .unwrap_or_else(|e| panic!("access_log_format 无效: {e}")),
            (None, _) => xorevia::access_log::Format::machine().expect("内置格式"),
        };
        let mut log = match gov.access_log_path.as_deref() {
            Some(path) => xorevia::access_log::AccessLog::file(format, path)
                .unwrap_or_else(|e| panic!("access_log 打不开 {}: {e}", path.display())),
            None => xorevia::access_log::AccessLog::stdout(format),
        };
        if let Some(src) = named {
            log = log.with_source(src);
        }
        app.use_middleware(log.layer())
    };

    // ---- HTTP Basic 认证（feature basic-auth）----
    // 只在显式配了 htpasswd 路径时挂载：默认不开，否则所有发行版会突然要求登录。
    // 放在路由之前、AdminGuard 之外：认证失败必须在业务闸门看到请求之前就短路。
    #[cfg(feature = "basic-auth")]
    let app = match gov.basic_auth_user_file.as_deref() {
        Some(path) => {
            let auth = xorevia::basic_auth::BasicAuth::from_file(path)
                .unwrap_or_else(|e| panic!("auth_basic_user_file 加载失败: {e}"));
            let auth = match gov.basic_auth_realm.as_deref() {
                Some(realm) => auth.realm(realm),
                None => auth,
            };
            app.use_middleware(auth.layer())
        }
        None => app,
    };

    // ---- 带过期时间的签名链接（feature secure-link）----
    // 放在 Basic 认证之后、路由之前：链接校验失败时业务端点完全不可达。
    // 前缀判断在中间件内部完成，因此后挂载的业务路由与静态 fallback 同样受保护。
    #[cfg(feature = "secure-link")]
    let app = match &gov.secure_link {
        Some(link) => app.use_middleware(link.clone().layer()),
        None => app,
    };

    // ---- 错误页（feature error-page）----
    // 必须在路由表建好之后交给 App：内部派发要用最终路由（含静态兜底）
    #[cfg(feature = "error-page")]
    let app = match &gov.error_pages {
        Some(pages) => app.error_pages(pages.clone()),
        None => app,
    };

    let app = app
        // ---- 业务自定义中间件 ----
        // 用户 API 的无令牌回环边界 / 有令牌 Bearer 闸门必须先于路由命中。
        .use_middleware(middleware::UserApiGuard::new(auth_token))
        // 顺序不能挪：业务闸门必须在路由之前（先注册者在外层，它们在治理层
        // 之后、路由之前），才能让"未命中业务路由"的请求也先过闸门——
        // AdminGuard 管 /api/admin 的令牌。
        .use_middleware(middleware::AdminGuard::new())
        // 诊断端点守卫（2026-11-17）：/api/info|/api/routes|/api/_metrics|/api
        // 只回环暴露，挡住非回环对端白拿版本/监听/路由拓扑；health/ready 保持公开。
        .use_middleware(middleware::DiagnosticGuard::new());
    // ---- 运维面板闸门：组件包 xorevia-panel 的回环 + 会话闸门，随 feature `panel` 编译 ----
    // 2026-11-11 发行版合并时从本层迁出；未编译 feature 时面板路由组也不存在。
    // 2026-11-28：装配期令牌换成账号体系——回环对端之外还要带着有效会话 Cookie
    // （`/api/panel/auth/**` 自身免会话，那是还没有会话时唯一的入口）。
    #[cfg(feature = "panel")]
    let app = if panel_enabled {
        // Host 白名单（DNS rebinding）：默认只认本地字面量；
        // 通过域名访问的部署在 `[panel].allowed_hosts` 显式列出。
        let guard: std::sync::Arc<dyn xorevia::middleware::Middleware<AppState>> =
            xorevia::panel::PanelGuard::with_policy(
                // 前缀必须与下面的实际挂载点一致（13 C-190）：闸门写死
                // /api/panel 而挂载点变了 = 零闸门。装配层两者同源常量。
                xorevia::panel::DEFAULT_PANEL_PREFIX,
                gov.panel_allowed_hosts.clone().unwrap_or_default(),
            );
        app.use_middleware(guard)
    } else {
        app
    };
    let app = app
        .use_middleware(middleware::process_time())
        .mount("/api", api::router_with(panel_enabled))
        // 框架内建：/api/health、/api/ready、/api/info、/api/_metrics
        .with_builtin_routes();

    // ---- AI MCP 服务端：默认关闭；令牌自有（`[mcp].token`），Host 白名单同面板 ----
    // 面板改成账号 + 会话 Cookie 之后，MCP 没法跟着用（AI 客户端不跑浏览器），
    // 因此它有独立的一道 Bearer：显式开启时必须配，否则装配期 panic。
    #[cfg(feature = "mcp")]
    let app = if mcp_enabled {
        let server = mcp_bridge::server_with_hosts(
            mcp_token.as_deref(),
            panel_enabled,
            gov.panel_allowed_hosts.as_deref().unwrap_or(&[]),
        );
        app.mount(
            "/api/mcp",
            Router::<AppState>::new()
                .any("/", server.clone())
                .any("/*rest", server),
        )
    } else {
        app
    };

    // ---- 独立版的 HTTP 反代 / gRPC 反代（TOML / nginx.conf 翻译结果）----
    // 全部注册进**同一张** `Locations` 表：精确 / 前缀 / `^~` / 正则 / `@name`
    // 的匹配顺序只有一份实现（`xorevia-location`），与 nginx 对齐。
    // 业务路由（`/api` 等）由上面的 Router 先注册，优先级始终更高。
    #[cfg(any(feature = "proxy", feature = "grpc"))]
    let mut location_table: Option<xorevia::location::Locations<AppState>> = None;
    #[cfg(any(feature = "proxy", feature = "grpc"))]
    {
        let mut table = xorevia::location::Locations::new();
        let mut any = false;
        #[cfg(feature = "proxy")]
        for spec in &gov.proxy_routes {
            let inner: std::sync::Arc<dyn xorevia::middleware::Endpoint<AppState>> =
                std::sync::Arc::new(ProxyEndpoint {
                    proxy: spec.proxy.clone(),
                    rewrite: spec.rewrite.clone(),
                });
            let endpoint: std::sync::Arc<dyn xorevia::middleware::Endpoint<AppState>> =
                if spec.layers.is_empty() {
                    inner
                } else {
                    std::sync::Arc::new(LayeredEndpoint {
                        layers: spec.layers.clone(),
                        inner,
                    })
                };
            table = register_location(
                table,
                &spec.pattern,
                spec.matcher,
                endpoint,
                spec.pre.clone(),
            );
            any = true;
        }
        #[cfg(feature = "grpc")]
        for route in &gov.grpc_routes {
            let endpoint: std::sync::Arc<dyn xorevia::middleware::Endpoint<AppState>> =
                std::sync::Arc::new(GrpcEndpoint {
                    proxy: route.proxy.clone(),
                });
            table = register_location(table, &route.pattern, route.matcher, endpoint, None);
            any = true;
        }
        if any {
            location_table = Some(table);
        }
    }
    // 登记实际生效的服务名，供 /api/info 如实自述。
    // 必须在 configure 之后读：发行版可能已经覆盖过 service_name，
    // 读到的必须是"最终值"，而不是共享层的默认值。
    // 若不登记，/api/info 就只能报编译期常量 —— 那会和 `Server:` 头不一致。
    set_service_name(app.config().service_name.as_str());

    // 只有面板显式开启时才启动监控采样；安全默认关闭时不产生后台任务。
    #[cfg(feature = "panel")]
    if panel_enabled {
        xorevia::panel::monitor::spawn_sampler();
    }

    // ---- 前端静态资源（含 SPA history 回退）；独立版显式关掉 ----
    let app = match static_mode {
        #[cfg(feature = "static-engine")]
        StaticMode::Enabled { root } => {
            let mut sd = xorevia::static_files::ServeDir::new()
                // 参数顺序：(url 前缀, 磁盘目录)
                .dir("/", root.unwrap_or_else(web_dir))
                // /api 下未命中的请求返回 404 JSON，而不是被 SPA 壳页吞成 200
                .exclude_prefix("/api")
                .spa_mode(xorevia::SpaMode::Index)
                .max_memory_file(gov.static_max_memory_file.unwrap_or(512 * 1024))
                .precompressed(true)
                // nginx `autoindex on|off`（默认 off）。以前这里硬编码 false，
                // 使 [static].autoindex_format 永久空转（第九轮 5-4）。
                .dir_listing(gov.static_dir_listing.unwrap_or(false));
            // `memory_cache` 收 usize、`max_memory_file` 收 u64（builder 签名各异），
            // 在映射处各自转换，不为了整齐去改底层非负语义
            let cache = gov
                .static_memory_cache
                .map(|b| b as usize)
                .unwrap_or(32 * 1024 * 1024);
            sd = sd.memory_cache(cache);
            // try_files / random_index：只在启动期配置（见 AssemblyConfig），
            // 两者都直接映射到 ServeDir 的真实判定分支，没有"配了不生效"的中间态。
            if let Some(list) = gov.static_try_files.clone() {
                sd = sd.try_files_list(list);
            }
            if let Some(on) = gov.static_random_index {
                sd = sd.random_index(on);
            }
            if let Some(format) = gov.static_dir_format {
                sd = sd.dir_format(format);
            }
            if let Some(max) = gov.static_max_ranges {
                sd = sd.max_ranges(max);
            }
            // nginx `flv` / `mp4`：媒体伪流式（字节级重排，无解码器依赖）
            if let Some(on) = gov.static_flv {
                sd = sd.flv(on);
            }
            if let Some(on) = gov.static_mp4 {
                sd = sd.mp4(on);
            }
            // 静态资源热更新：`watch` feature 开启时监听磁盘根，文件变更精准失效缓存。
            // 失败只告警、不阻断装配——watch 是增强，退化为手动 invalidate 仍正确。
            #[cfg(feature = "watch")]
            if let Err(e) = sd.watch() {
                xorevia::telemetry::log(
                    xorevia::Level::Warn,
                    "static-watch",
                    &format!("静态目录监听启动失败（退化为手动缓存失效）: {e}"),
                );
            }
            // 有反代路由时，静态资源同样进 location 表（`/` 前缀兜底）：
            // 两条 fallback 只能有一条，否则后注册的会静默盖掉前一条。
            #[cfg(any(feature = "proxy", feature = "grpc"))]
            if let Some(table) = location_table.take() {
                let engine = Router::<AppState>::new()
                    .any("/*rest", sd.clone())
                    .any("/", sd);
                let table = table
                    .prefix("/", std::sync::Arc::new(engine))
                    .unwrap_or_else(|e| panic!("静态根 / 注册失败: {e}"));
                app.locations(table)
            } else {
                app.serve_engine(sd, "/")
            }
            #[cfg(not(any(feature = "proxy", feature = "grpc")))]
            {
                app.serve_engine(sd, "/")
            }
        }
        #[cfg(feature = "static-engine")]
        StaticMode::Embedded { fs } => {
            // 只配置嵌入后端真正实现的项，避免"配了不生效"的假开关。
            // try_files / random_index / dir_listing / flv / mp4 依赖运行时文件系统枚举，
            // 编译期资源表做不到，故不在这里设置（边界登记在 agent/07）。
            let mut sd = xorevia::static_files::ServeDir::new()
                .embedded_dir("/", fs)
                .exclude_prefix("/api")
                .spa_mode(xorevia::SpaMode::Index)
                .max_memory_file(gov.static_max_memory_file.unwrap_or(512 * 1024));
            let cache = gov
                .static_memory_cache
                .map(|b| b as usize)
                .unwrap_or(32 * 1024 * 1024);
            sd = sd.memory_cache(cache);
            if let Some(max) = gov.static_max_ranges {
                sd = sd.max_ranges(max);
            }
            #[cfg(any(feature = "proxy", feature = "grpc"))]
            if let Some(table) = location_table.take() {
                let engine = Router::<AppState>::new()
                    .any("/*rest", sd.clone())
                    .any("/", sd);
                let table = table
                    .prefix("/", std::sync::Arc::new(engine))
                    .unwrap_or_else(|e| panic!("静态根 / 注册失败: {e}"));
                app.locations(table)
            } else {
                app.serve_engine(sd, "/")
            }
            #[cfg(not(any(feature = "proxy", feature = "grpc")))]
            {
                app.serve_engine(sd, "/")
            }
        }
        _ => app,
    };

    // 静态引擎关闭时，反代 location 表直接作为 fallback。
    #[cfg(any(feature = "proxy", feature = "grpc"))]
    let app = match location_table.take() {
        Some(table) => app.locations(table),
        None => app,
    };

    // 路由表快照回填：让 /api/routes 报的是真正生效的路由，而不是手抄清单
    let snapshot = app.routes();
    if let Ok(mut table) = state_for_report.route_table.write() {
        *table = snapshot;
    }

    app
}

/// 前端静态目录（任意框架构建产物拷进来即可）。
///
/// 以清单目录为基准拼绝对路径：`cargo run`（工作目录 = 包目录）与
/// `cargo test`（工作目录可能不同）都会命中仓库根的 `frontend/web/`。
///
/// 本 crate 位于 `apps/app-shared/`，仓库根在前两层——路径是
/// `../../frontend/web`。少写一层会静默指向错误的目录，表现为"静态全 404"
/// 但 `/api` 一切正常——正是 AGENTS.md §8 陷阱 1 的翻版。
#[cfg(feature = "static-engine")]
pub fn web_dir() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../frontend/web")
}

/// 上传落盘目录（`multipart` 接口用）。
///
/// 落在 workspace 的 `target/uploads`：属于运行产物，天生被 gitignore，
/// 不需要配置文件也不会污染源码树；生产部署直接给 `AppState.upload_dir` 换值。
///
/// 深度同理：本 crate 与仓库根的 `target/` 隔两层（`../../target`）。
pub fn uploads_dir() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/uploads")
}

#[cfg(test)]
mod security_tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::{SocketAddr, TcpStream};

    struct TestServer {
        addr: SocketAddr,
        shutdown: xorevia::Shutdown,
        join: tokio::task::JoinHandle<std::io::Result<()>>,
    }

    impl TestServer {
        async fn start(gov: &AssemblyConfig) -> TestServer {
            xorevia::telemetry::set_level(xorevia::Level::Error);
            let app = build_with(AppState::new(), StaticMode::Disabled, "security-test", gov)
                .listen("127.0.0.1:0".parse::<SocketAddr>().expect("回环监听地址"));
            let probe = app.clone();
            let shutdown = app.shutdown();
            let join = tokio::spawn(app.run());
            for _ in 0..400 {
                if let Some(addr) = probe.bound_addresses().first().copied() {
                    return TestServer {
                        addr,
                        shutdown,
                        join,
                    };
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            panic!("安全测试服务器未就绪");
        }
    }

    impl Drop for TestServer {
        fn drop(&mut self) {
            self.shutdown.trigger();
            self.join.abort();
        }
    }

    struct RawResponse {
        status: u16,
        headers: Vec<(String, String)>,
    }

    impl RawResponse {
        fn header(&self, name: &str) -> Option<&str> {
            self.headers
                .iter()
                .find(|(key, _)| key.eq_ignore_ascii_case(name))
                .map(|(_, value)| value.as_str())
        }
    }

    fn request(
        addr: SocketAddr,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: &str,
    ) -> RawResponse {
        let mut stream = TcpStream::connect(addr).expect("连接测试服务器");
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("设置读超时");
        let mut wire = format!("{method} {path} HTTP/1.1\r\nConnection: close\r\n");
        if !headers
            .iter()
            .any(|(name, _)| name.eq_ignore_ascii_case("host"))
        {
            wire.push_str("Host: 127.0.0.1\r\n");
        }
        for (name, value) in headers {
            wire.push_str(&format!("{name}: {value}\r\n"));
        }
        if !body.is_empty() {
            wire.push_str(&format!("Content-Length: {}\r\n", body.len()));
        }
        wire.push_str("\r\n");
        wire.push_str(body);
        stream.write_all(wire.as_bytes()).expect("发送裸 HTTP 请求");
        let mut bytes = Vec::new();
        stream.read_to_end(&mut bytes).expect("读取完整响应");
        let text = String::from_utf8(bytes).expect("响应为 UTF-8");
        let (head, _body) = text.split_once("\r\n\r\n").expect("完整响应头");
        let mut lines = head.split("\r\n");
        let status = lines
            .next()
            .and_then(|line| line.split_whitespace().nth(1))
            .and_then(|status| status.parse::<u16>().ok())
            .expect("HTTP 状态码");
        let headers = lines
            .filter_map(|line| line.split_once(':'))
            .map(|(name, value)| (name.to_string(), value.trim().to_string()))
            .collect();
        RawResponse { status, headers }
    }

    #[test]
    fn assembly_defaults_keep_admin_surfaces_and_cors_off() {
        let gov = AssemblyConfig::default();
        assert!(!gov.panel_enabled.unwrap_or(false));
        assert!(!gov.mcp_enabled.unwrap_or(false));
        assert_eq!(gov.auth_token.as_deref(), None);
        assert_eq!(gov.cors_allowed_origins, None);
    }

    #[test]
    fn enabling_mcp_without_its_token_is_a_configuration_error() {
        // 面板不再有这个约束：它的"令牌"就是用户首次打开时自己设的口令。
        // MCP 仍要独立令牌（AI 客户端用不了浏览器会话）。
        let gov = AssemblyConfig {
            mcp_enabled: Some(true),
            ..AssemblyConfig::default()
        };
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = build_with(AppState::new(), StaticMode::Disabled, "test", &gov);
        }));
        assert!(result.is_err(), "MCP 显式开启必须拒绝空令牌");
    }

    #[test]
    fn csp_allows_same_origin_connections_without_unsafe_eval() {
        assert!(CONTENT_SECURITY_POLICY.contains("connect-src 'self'"));
        assert!(CONTENT_SECURITY_POLICY.contains("script-src 'self' 'unsafe-inline'"));
        assert!(!CONTENT_SECURITY_POLICY.contains("unsafe-eval"));
        assert!(!CONTENT_SECURITY_POLICY.contains("script-src *"));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn secure_defaults_are_visible_over_raw_http() {
        let srv = TestServer::start(&AssemblyConfig::default()).await;
        let users = request(
            srv.addr,
            "GET",
            "/api/users",
            &[("Origin", "https://evil.example")],
            "",
        );
        assert_eq!(users.status, 200, "回环业务 API 零配置可用");
        assert_eq!(users.header("access-control-allow-origin"), None);

        let bad_host = request(
            srv.addr,
            "GET",
            "/api/info",
            &[("Host", "evil.example")],
            "",
        );
        assert_eq!(bad_host.status, 403, "诊断端点必须拒绝 rebinding Host");
        let info = request(srv.addr, "GET", "/api/info", &[], "");
        assert_eq!(info.status, 200);
        let csp = info.header("content-security-policy").expect("CSP 头");
        assert!(csp.contains("connect-src 'self'"), "{csp}");

        assert_eq!(
            request(srv.addr, "GET", "/api/panel/system/hostname", &[], "").status,
            404,
            "面板默认关闭"
        );
        assert_eq!(
            request(srv.addr, "POST", "/api/mcp", &[], "{}").status,
            404,
            "MCP 默认关闭"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn configured_user_token_is_required_over_raw_http() {
        let gov = AssemblyConfig {
            auth_token: SecretToken::new(Some("user-secret".into())),
            ..AssemblyConfig::default()
        };
        let srv = TestServer::start(&gov).await;
        for auth in [None, Some("Bearer wrong"), Some("Basic user-secret")] {
            let headers = auth
                .map(|value| vec![("Authorization", value)])
                .unwrap_or_default();
            let resp = request(srv.addr, "GET", "/api/users", &headers, "");
            assert_eq!(resp.status, 401, "{auth:?} 必须 401");
            assert_eq!(resp.header("www-authenticate"), Some("Bearer"));
        }
        let ok = request(
            srv.addr,
            "GET",
            "/api/users",
            &[("Authorization", "Bearer user-secret")],
            "",
        );
        assert_eq!(ok.status, 200);
    }

    #[cfg(feature = "cors")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn cors_whitelist_is_explicit_and_never_covers_diagnostics() {
        let gov = AssemblyConfig {
            cors_allowed_origins: Some(vec!["https://app.example".into()]),
            ..AssemblyConfig::default()
        };
        let srv = TestServer::start(&gov).await;
        let allowed = request(
            srv.addr,
            "GET",
            "/api/users",
            &[("Origin", "https://app.example")],
            "",
        );
        assert_eq!(
            allowed.header("access-control-allow-origin"),
            Some("https://app.example")
        );
        let denied = request(
            srv.addr,
            "GET",
            "/api/users",
            &[("Origin", "https://evil.example")],
            "",
        );
        assert_eq!(denied.header("access-control-allow-origin"), None);
        let diagnostic = request(
            srv.addr,
            "GET",
            "/api/info",
            &[("Origin", "https://app.example")],
            "",
        );
        assert_eq!(
            diagnostic.status, 403,
            "诊断端点不因 CORS 白名单放行跨站 Origin"
        );
        assert_eq!(diagnostic.header("access-control-allow-origin"), None);
    }

    /// 面板的端到端认证流程：首次打开初始化管理员 → 登录 → 注销。
    ///
    /// 这个用例是本文件里**唯一**开启 panel 的（账号库是进程级单例），
    /// 库文件放临时目录，避免在仓库里留 `xorevia-panel.db`。
    #[cfg(feature = "panel")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn panel_first_run_sets_admin_then_requires_login() {
        let db = std::env::temp_dir().join(format!("xorevia-panel-e2e-{}.db", std::process::id()));
        let _ = std::fs::remove_file(&db);
        let gov = AssemblyConfig {
            panel_enabled: Some(true),
            panel_db: Some(db),
            panel_setup_token: SecretToken::new(Some("panel-setup-token".into())),
            ..AssemblyConfig::default()
        };
        let srv = TestServer::start(&gov).await;
        let json = [
            ("Content-Type", "application/json"),
            ("Authorization", "Bearer panel-setup-token"),
        ];

        // 没有会话：业务端点 401；认证端点可用（那是唯一的入口）
        assert_eq!(
            request(srv.addr, "GET", "/api/panel/system/hostname", &[], "").status,
            401
        );
        assert_eq!(
            request(srv.addr, "GET", "/api/panel/auth/status", &[], "").status,
            200
        );

        let setup_body = r#"{"username":"admin","password":"s3cret-passphrase"}"#;
        // 首次初始化缺少一次性凭证必须 401，不能仅凭回环抢先建管理员。
        assert_eq!(
            request(
                srv.addr,
                "POST",
                "/api/panel/auth/setup",
                &[("Content-Type", "application/json")],
                setup_body,
            )
            .status,
            401
        );

        // 首次初始化：建管理员并直接拿到会话
        let setup = request(srv.addr, "POST", "/api/panel/auth/setup", &json, setup_body);
        assert_eq!(setup.status, 200, "首次初始化应成功");
        let cookie = setup
            .header("set-cookie")
            .expect("初始化后必须下发会话 Cookie")
            .to_string();
        assert!(cookie.contains("HttpOnly"), "{cookie}");
        assert!(cookie.contains("SameSite=Strict"), "{cookie}");
        let session = cookie.split(';').next().unwrap_or_default().to_string();

        // 带会话能进面板
        assert_eq!(
            request(
                srv.addr,
                "GET",
                "/api/panel/system/hostname",
                &[("Cookie", session.as_str())],
                ""
            )
            .status,
            200
        );

        // 再次初始化必须 409（首次只允许一次）
        assert_eq!(
            request(srv.addr, "POST", "/api/panel/auth/setup", &json, setup_body).status,
            409
        );
        // 错口令 401，对的口令换新会话
        assert_eq!(
            request(
                srv.addr,
                "POST",
                "/api/panel/auth/login",
                &json,
                r#"{"username":"admin","password":"wrong-pass"}"#
            )
            .status,
            401
        );
        let login = request(srv.addr, "POST", "/api/panel/auth/login", &json, setup_body);
        assert_eq!(login.status, 200);
        assert!(login.header("set-cookie").is_some());

        // 注销让旧会话立刻失效
        assert_eq!(
            request(
                srv.addr,
                "POST",
                "/api/panel/auth/logout",
                &[("Cookie", session.as_str())],
                ""
            )
            .status,
            200
        );
        assert_eq!(
            request(
                srv.addr,
                "GET",
                "/api/panel/system/hostname",
                &[("Cookie", session.as_str())],
                ""
            )
            .status,
            401
        );
    }

    #[cfg(feature = "mcp")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn explicitly_enabled_mcp_requires_its_token() {
        let gov = AssemblyConfig {
            mcp_enabled: Some(true),
            mcp_token: SecretToken::new(Some("admin-secret".into())),
            ..AssemblyConfig::default()
        };
        let srv = TestServer::start(&gov).await;
        let body = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#;
        assert_eq!(request(srv.addr, "POST", "/api/mcp", &[], body).status, 401);
        let ok = request(
            srv.addr,
            "POST",
            "/api/mcp",
            &[("Authorization", "Bearer admin-secret")],
            body,
        );
        assert_eq!(ok.status, 200);
        assert!(ok.header("mcp-session-id").is_some());
    }
}
