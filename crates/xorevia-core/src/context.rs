//! 跨层共享的上下文类型 —— 拆包时的"最低层"。
//!
//! 这里放的都是**由下层写入、由上层读取**的薄类型，本身不依赖框架任何其他模块：
//! `handler` 需要它们（`BoxFuture`、`PeerInfo`、`RequestIdValue`），
//! `middleware` 与 `server` 也需要它们。留在原处会形成
//! `handler ↔ middleware`、`handler/middleware ↔ server` 两组循环依赖，
//! 而那正是按组件切 crate 的唯一硬阻塞 —— crate 之间不允许成环。
//!
//! 因此本模块即未来的 `xorevia-core` 内容物：切分时整体下沉，各处按原路径 re-export，
//! 对外 API 与调用点都不变。

use std::collections::BTreeMap;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Mutex;

/// 框架统一的装箱 Future。
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// 对端信息（由连接层写入 `Request::extensions`，供提取器与中间件读取）。
#[derive(Clone, Copy, Debug)]
pub struct PeerInfo {
    pub addr: SocketAddr,
    pub trust_proxy: bool,
}

/// 标记：当前连接的权威对端地址来自 PROXY protocol 头，而非 socket 直连对端。
///
/// 面板/MCP 这类只认回环直连的运维端点必须拒绝该标记：PROXY 头由客户端
/// 自行声明，即使只在可信网段解析，也足以让同机反代把公网请求伪装成回环。
/// 独立版在配置层禁止 `[panel]` 与 `proxy_protocol` 同开；内嵌版没有配置
/// 解析层，靠这道运行时闸门兜底。
#[derive(Clone, Copy, Debug)]
pub struct ProxyProtocolPeer(pub bool);

/// 连接级事实：`$server_addr` / `$server_port` / `$connection` / `$connection_requests`。
///
/// 由连接层（HTTP/1.1、HTTP/2、HTTP/3）逐请求写入。`serial` 是进程内单调递增的
/// 连接序号（nginx `$connection` 的同口径）；`requests` 是**包含本请求**的、
/// 该连接已处理的请求数（与 `$connection_requests` 一致）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConnectionInfo {
    /// 本连接本地侧的地址（`$server_addr` / `$server_port`）。
    pub local_addr: SocketAddr,
    /// 连接序号（`$connection`）。
    pub serial: u64,
    /// 该连接上已处理的请求数（`$connection_requests`）。
    pub requests: u64,
}

/// 服务块名（`$server_name`）：连接层按配置注入的只读字符串。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ServerName(pub String);

/// 标记：当前请求确实经 TLS 会话进入（直连 https 端点）。
///
/// 与 `X-Forwarded-Proto` 区分：后者可被客户端伪造，仅 `trust_proxy` 时才可信。
#[derive(Clone, Copy, Debug)]
pub struct TlsEstablished(pub bool);

/// 真实来源已由可信代理链还原（`xorevia-realip` 写入）。
///
/// 把两件被 `PeerInfo::trust_proxy` 一锅炖的事分开：RealIp 还原来源后必须把
/// 信任位冻结成 `false`（禁止下游按头二次解析客户端 IP），但 `X-Forwarded-Proto`
/// 的信任来自"入口对端是可信代理"这一**连接级**事实，不该被顺带抹掉——
/// 否则 TLS 终止型 LB + RealIp 的部署里 `is_secure()` 恒 false，外层
/// `RedirectHttps` 对 https 客户端无限跳转（第九轮 T-4）。
/// 本标记只补 XFP 的信任资格，不参与任何客户端 IP 判定。
pub struct TrustedProxyHop;

/// 可跨内部重派发保留的连接事实快照（13 C-233）。
///
/// `Request` 被内层消费后，错误页 / `try_files` 无法再从原请求读取扩展，
/// 因此在派发前先复制这份全 `Copy` 的快照。不要把请求 ID、登录用户、
/// 路由参数或上游 trace 放进这里：它们属于某一次请求，不应被内部 GET 继承。
#[derive(Clone, Copy, Debug, Default)]
pub struct ConnectionFacts {
    pub remote_addr: Option<SocketAddr>,
    pub peer: Option<PeerInfo>,
    pub proxy_protocol_peer: Option<ProxyProtocolPeer>,
    pub tls: Option<TlsEstablished>,
    pub trusted_proxy_hop: bool,
}

impl ConnectionFacts {
    /// 从请求扩展提取快照；只读取，不消费请求。
    pub fn from_request(req: &crate::http::Request) -> Self {
        Self {
            remote_addr: req.remote_addr(),
            peer: req.extensions().get::<PeerInfo>().copied(),
            proxy_protocol_peer: req.extensions().get::<ProxyProtocolPeer>().copied(),
            tls: req.extensions().get::<TlsEstablished>().copied(),
            trusted_proxy_hop: req.extensions().contains::<TrustedProxyHop>(),
        }
    }
}

/// 请求 ID（由 `trace` 组件写入 `Request::extensions`，由 `RequestId` 提取器读取）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RequestIdValue(pub String);

/// 请求级命名变量：由中间件写入，供 `NamedSource` 消费。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RequestVars(pub BTreeMap<String, String>);

impl RequestVars {
    pub fn set(&mut self, name: impl Into<String>, value: impl Into<String>) {
        self.0.insert(name.into(), value.into());
    }

    pub fn get(&self, name: &str) -> Option<&str> {
        self.0.get(name).map(String::as_str)
    }
}

/// 内部重定向标记（共享类型，2026-11-08 P2 追加）。
///
/// nginx 的 `internal` location 只允许由 `rewrite ... last`、`error_page`、
/// `X-Accel-Redirect` 等内部跳转进入。产生方在发起内部跳转时把本标记插入
/// 请求扩展，`xorevia-location::internal` 守卫据此放行；外部直连没有标记即 404。
#[derive(Debug, Clone, Copy, Default)]
pub struct InternalRedirect;

/// `$request_filename` 的来源（共享类型，2026-11-08 P1 追加）。
///
/// 静态引擎把**实际服务的磁盘文件**写进**响应扩展**：变量值只有内容阶段结束后
/// 才确定，而消费方（SSI / 访问日志 / `add_header` 展开）都在 `next.run` 之后求值。
/// 未命中任何文件（404 / 目录列表 / 纯动态路由）时没有该扩展，变量取空串。
///
/// 追加式改动，不影响现有 `Request` / `Response` API。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestFilename(pub String);

/// 标记：这个 4xx/5xx 是**上游原样返回**的响应，不是本进程生成的错误。
///
/// nginx 的 `proxy_intercept_errors` 默认 `off`：上游说 404，客户端就该看到
/// 上游的 404 与上游的报体，而不是本站的错误页。代理在 `intercept_errors off`
/// 时给这类响应打本标记，`xorevia-errors` 见到它就不再套错误页。
#[derive(Debug, Clone, Copy, Default)]
pub struct UpstreamErrorResponse;

/// 一次请求尝试过的上游记录（共享类型，2026-11-08 P1 追加）。
///
/// 为什么放在 `xorevia-core`：代理在 `&mut Request` 上逐次重试，而访问日志在
/// `next.run(req)` **之前**只能取走请求侧事实——两边需要一个请求级、可从
/// 外层克隆的通道。写入方是 `xorevia-proxy`（`Arc<UpstreamTrace>` 作为请求扩展），
/// 读取方是 `xorevia-accesslog`；语义对应 nginx 的 `$upstream_addr` /
/// `$upstream_status`（多次尝试按逗号分隔）。
///
/// 追加式改动，不影响现有 `Request`/`Response` API。
#[derive(Debug)]
struct UpstreamAttempt {
    addr: String,
    status: u16,
    /// 该次尝试的耗时（毫秒）；未知时渲染成 `-`（nginx 口径）。
    response_millis: Option<u64>,
}

#[derive(Debug, Default)]
pub struct UpstreamTrace {
    attempts: Mutex<Vec<UpstreamAttempt>>,
}

impl UpstreamTrace {
    /// 记录一次尝试：`addr` 为上游 authority，`status` 为响应码或网关错误码。
    pub fn record(&self, addr: impl Into<String>, status: u16) {
        self.record_timed(addr, status, None);
    }

    /// 记录一次尝试并带上耗时（毫秒），用于 `$upstream_response_time`。
    pub fn record_timed(&self, addr: impl Into<String>, status: u16, response_millis: Option<u64>) {
        let mut attempts = match self.attempts.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        attempts.push(UpstreamAttempt {
            addr: addr.into(),
            status,
            response_millis,
        });
    }

    /// 渲染成 nginx 口径的 `(upstream_addr, upstream_status)`；无尝试时均为空串。
    pub fn render(&self) -> (String, String) {
        let attempts = match self.attempts.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        let addrs = attempts
            .iter()
            .map(|a| a.addr.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        let statuses = attempts
            .iter()
            .map(|a| a.status.to_string())
            .collect::<Vec<_>>()
            .join(", ");
        (addrs, statuses)
    }

    /// `$upstream_response_time`：秒+毫秒，`-` 表示该次尝试没有可测量的响应。
    pub fn render_time(&self) -> String {
        let attempts = match self.attempts.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        attempts
            .iter()
            .map(|a| match a.response_millis {
                Some(ms) => format!("{}.{:03}", ms / 1000, ms % 1000),
                None => "-".to_string(),
            })
            .collect::<Vec<_>>()
            .join(", ")
    }

    /// 是否还没有任何尝试记录。
    pub fn is_empty(&self) -> bool {
        match self.attempts.lock() {
            Ok(g) => g.is_empty(),
            Err(poisoned) => poisoned.into_inner().is_empty(),
        }
    }
}
