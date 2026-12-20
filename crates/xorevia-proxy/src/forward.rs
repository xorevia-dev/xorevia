//! 转发流程：选上游、复用连接、把上游响应变成我方的 `Response`。
//!
//! M1/M2 的边界要清楚：**报体整体读进内存**（流式与 WS 隧道是 M3），
//! 连接按 `keep-alive` 复用，失败按策略换上游重试。
//! 没实现的路径一律**显式失败**（501/502/503/504），绝不"尽力而为"地返回半个响应 ——
//! 半个响应在代理场景里比错误更危险，客户端会以为上游真的这么答。

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use bytes::Bytes;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::task::JoinHandle;
use xorevia_core::context::{PeerInfo, UpstreamTrace};
use xorevia_core::http::headers::KnownHeader;
use xorevia_core::http::parser::{ParserLimits, Scan, scan_head};
use xorevia_core::http::{Body, BodySender, HeaderMap, Method, Request, Response, Version};

use crate::balance::{Algorithm, BalancePolicy, Balancer, Exhaustion, HashKey};
use crate::codec::{
    BodyFraming, ChunkProgress, ResponseHead, encode_chunk, encode_request_head,
    parse_response_head, plan_response_body, read_chunked,
};
use crate::error::ProxyError;
use crate::headers::{ForwardContext, prepare_outbound, sanitize_upstream_response};
use crate::io::{Conn, conn};
use crate::next::NextUpstream;
use crate::origin::{Origin, Scheme};
use crate::pool::{Pool, PoolPolicy};
use crate::rewrite::{CookieRewrite, RedirectRewrite};

#[cfg(feature = "tls-upstream")]
use crate::tls::UpstreamTls;

/// 池化连接失效能否「还额度」并忽略 `sent` 重试。
///
/// 只有连接阶段失败（`sent == false`）才确定请求没送达；写阶段失败虽也归类为
/// `Connect`，但字节可能已进入上游内核缓冲，POST 之类非幂等请求重发会造成
/// 重复下单。nginx 的 `peer.cached` 豁免只针对前者。
fn may_reuse_stale_pool_slot(
    from_pool: bool,
    sent: bool,
    may_repeat: bool,
    err: &ProxyError,
    give_back_left: usize,
) -> bool {
    // 连接阶段失败（sent=false）确定没送达；写阶段失败可能已送达，只有
    // 方法本身可重放才允许借池化连接的额度重试（与 safe_to_retry 同一口径）。
    from_pool
        && (!sent || may_repeat)
        && matches!(err, ProxyError::Connect(_))
        && give_back_left > 0
}

/// 陈旧的池化连接"还回额度"之后，是否还允许真的再换一次。
///
/// 额度返还只是 nginx 的 `peer.cached → tries++` 记账规则，不等于绕过
/// `proxy_next_upstream off` / timeout / 非幂等闸门。
fn retry_after_pooled_failure(
    reused: bool,
    retries_error: bool,
    sent: bool,
    may_repeat: bool,
    replayable: bool,
    within_budget: bool,
) -> bool {
    reused && retries_error && (!sent || may_repeat) && replayable && within_budget
}

/// 流式搬运任务需要的连接归属信息（聚合参数，避免入口越过 clippy 参数上限）。
struct PumpMeta {
    /// 归还池用的键：必须与 `attempt` 里 `take` 的借出键（`scheme://authority`）
    /// 完全一致。池按这个键分桶，两边不一致的话连接落进 `take` 永远查不到的
    /// 桶——既不会被复用，还要滞留到 `idle_ttl` 才被丢弃，等于每次流式请求
    /// 都白建一条上游连接。
    pool_key: String,
    reusable_now: bool,
    requests_so_far: u32,
    /// 流式路径与原缓冲路径共用的总量上限。漏传的话 `Streaming::Always`
    /// 会让恶意上游用 1TB 的 Content-Length 无限滴灌，连接和下游都被钉住。
    max_response_bytes: usize,
}

/// 上游 `Content-Length` 必须先按 `u64` 校验，再收缩到平台 `usize`。
/// 32 位发布目标上直接 `as usize` 会把 4 GiB 截成 0，进而污染连接池。
fn checked_content_length(n: u64, max: usize) -> Result<usize, ProxyError> {
    if n > max as u64 {
        return Err(ProxyError::TooLarge(format!(
            "上游声明报体 {n} 字节，超出上限 {max}"
        )));
    }
    usize::try_from(n)
        .map_err(|_| ProxyError::TooLarge(format!("上游声明报体 {n} 字节超出平台长度")))
}

/// 流式报体累计字节计数（`max_response_bytes` 的最后一道闸）。
struct BodyBudget {
    sent: usize,
    max: usize,
}

impl BodyBudget {
    fn charge(&mut self, n: usize) -> Result<(), ProxyError> {
        if n == 0 {
            return Ok(());
        }
        self.sent = self.sent.saturating_add(n);
        if self.sent > self.max {
            return Err(ProxyError::TooLarge(format!(
                "上游流式报体已发送 {} 字节，超出上限 {}",
                self.sent, self.max
            )));
        }
        Ok(())
    }
}

/// CONNECT 目标白名单里的一条规则：允许拨号的 `(CIDR, 端口)` 对。
///
/// 把端口一起绑进规则、而不是"网段集合 + 端口集合"两个独立列表，是为了避免
/// 组合出授权之外的笛卡尔积（网段 A 与端口 B 各自被允许 ⇒ A:B 之外也放行）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConnectRule {
    pub cidr: ConnectCidr,
    pub port: u16,
}

/// 极简 CIDR（零第三方依赖）：只判定地址是否落在网段内，不做地址族转换。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConnectCidr {
    net: IpAddr,
    prefix: u8,
}

impl ConnectCidr {
    pub fn parse(s: &str) -> Option<ConnectCidr> {
        let (addr, prefix) = s.split_once('/')?;
        let net: IpAddr = addr.parse().ok()?;
        let prefix: u8 = prefix.parse().ok()?;
        if prefix > if net.is_ipv4() { 32 } else { 128 } {
            return None;
        }
        Some(ConnectCidr { net, prefix })
    }

    fn contains(&self, ip: IpAddr) -> bool {
        match (self.net, ip) {
            (IpAddr::V4(a), IpAddr::V4(b)) => cidr_matches(&a.octets(), &b.octets(), self.prefix),
            (IpAddr::V6(a), IpAddr::V6(b)) => cidr_matches(&a.octets(), &b.octets(), self.prefix),
            _ => false,
        }
    }
}

fn cidr_matches(net: &[u8], ip: &[u8], prefix: u8) -> bool {
    let full = (prefix / 8) as usize;
    if net[..full] != ip[..full] {
        return false;
    }
    let rem = prefix % 8;
    rem == 0 || (net[full] ^ ip[full]) >> (8 - rem) == 0
}

/// 内网 / 环回 / 链路本地（含云元数据）/ CGNAT / 文档与基准 / 组播保留地址。
///
/// 这些地址默认绝不能作为 CONNECT 目标：转发代理一旦对它们放行，客户端就能借
/// 本进程的源地址读到云元数据凭证、未鉴权的内网服务。v4-mapped v6 按 v4 再判一次。
fn is_internal_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => {
            let o = v.octets();
            o[0] == 0
                || o[0] == 10
                || o[0] == 127
                || (o[0] == 169 && o[1] == 254)
                || (o[0] == 172 && (16..=31).contains(&o[1]))
                || (o[0] == 192 && o[1] == 168)
                || (o[0] == 100 && (64..=127).contains(&o[1]))
                || (o[0] == 192 && o[1] == 0 && (o[2] == 0 || o[2] == 2))
                || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
                || (o[0] == 198 && o[1] == 51 && o[2] == 100)
                || (o[0] == 203 && o[1] == 0 && o[2] == 113)
                || o[0] >= 224
        }
        IpAddr::V6(v) => {
            let s = v.segments();
            v.is_unspecified()
                || v.is_loopback()
                || (s[0] & 0xfe00) == 0xfc00
                || (s[0] & 0xffc0) == 0xfe80
                || (s[0] == 0x2001 && s[1] == 0x0db8)
                || (s[0] == 0
                    && s[1] == 0
                    && s[2] == 0
                    && s[3] == 0
                    && s[4] == 0
                    && s[5] == 0xffff
                    && v4_embedded_is_internal(s[6], s[7]))
                // 过渡技术把 IPv4 嵌进 IPv6：只认字面私有段会漏掉
                // NAT64/6to4/Teredo 编码的云元数据地址（内核会真的转成 169.254.*）。
                || (s[0] == 0x0064
                    && s[1] == 0xff9b
                    && s[2] == 0
                    && s[3] == 0
                    && s[4] == 0
                    && s[5] == 0
                    && v4_embedded_is_internal(s[6], s[7])) // 64:ff9b::/96
                || (s[0] == 0x0064
                    && s[1] == 0xff9b
                    && s[2] == 1
                    && s[5] == 0
                    && s[6] == 0
                    && s[7] == 0
                    && v4_embedded_is_internal(s[3], s[4])) // 64:ff9b:1::/48
                || (s[0] == 0x2002 && v4_embedded_is_internal(s[1], s[2])) // 6to4
                || (s[0] == 0x2001
                    && s[1] == 0
                    && v4_embedded_is_internal(s[6] ^ 0xffff, s[7] ^ 0xffff)) // Teredo
                // IPv4-compatible ::a.b.c.d：s[0..=4] 全 0 且 s[5]==0（区别于上面的
                // v4-mapped 0xffff）。部分协议栈仍会把 ::a9fe:a9fe 路由到
                // 169.254.169.254 云元数据，与 v4-mapped 同等危险。
                || (s[0] == 0
                    && s[1] == 0
                    && s[2] == 0
                    && s[3] == 0
                    && s[4] == 0
                    && s[5] == 0
                    && (s[6] != 0 || s[7] != 0) // 排除 :: 本身(已由 is_unspecified 覆盖)
                    && v4_embedded_is_internal(s[6], s[7]))
                || (s[0] & 0xffc0) == 0xfec0 // site-local fec0::/10（历史遗留内网段）
                || (s[0] & 0xff00) == 0xff00 // 组播 ff00::/8，对齐 v4 的 o[0]>=224
        }
    }
}

/// 从两个 IPv6 段还原内嵌 IPv4 后再走同一套内网判定。
fn v4_embedded_is_internal(hi: u16, lo: u16) -> bool {
    is_internal_ip(IpAddr::V4(Ipv4Addr::new(
        (hi >> 8) as u8,
        hi as u8,
        (lo >> 8) as u8,
        lo as u8,
    )))
}

/// 发给上游的请求行版本（nginx `proxy_http_version 1.0|1.1`）。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum UpstreamVersion {
    /// `HTTP/1.0`：老上游/极简上游（有些 CGI 只认 1.0）。
    V10,
    /// `HTTP/1.1`（默认，nginx 默认值是 1.0，这里取 1.1 是因为本代理始终发送 `Content-Length`，
    /// 1.1 才允许连接复用；要 nginx 默认口径就显式写 `UpstreamVersion::V10`）。
    #[default]
    V11,
}

impl UpstreamVersion {
    pub fn as_str(self) -> &'static str {
        match self {
            UpstreamVersion::V10 => "HTTP/1.0",
            UpstreamVersion::V11 => "HTTP/1.1",
        }
    }
}

/// 响应报体的搬运方式。
///
/// 默认整体缓冲（与 Nginx `proxy_buffering on` 一致：上游可以尽快收尾、连接可复用）。
/// 但 SSE / 长轮询 / 大文件流式导出必须逐块下行，否则客户端要等我们把整个报体读完。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Streaming {
    /// 全部读完再交给客户端（可复用连接）。
    Buffer,
    /// 上游是 chunked 就逐块下行。
    ChunkedOnly,
    /// 一律逐块下行（CL 定界的也逐块）。
    Always,
}

/// 代理策略。全部代码化配置（本仓库不允许读配置文件）。
#[derive(Clone)]
pub struct ProxyPolicy {
    pub connect_timeout: Duration,
    pub read_timeout: Duration,
    pub write_timeout: Duration,
    /// 单个响应报体的字节上限（CL 与 chunked 两条路径都受它约束）。
    pub max_response_bytes: usize,
    /// 虚拟主机型上游需要保留客户端 `Host`。
    pub preserve_host: bool,
    /// `Via` 追加值；默认 `None`（与 Nginx 默认一致）。
    pub via: Option<String>,
    /// 上游响应头部的解析上限（复用内核默认值）。
    pub head_limits: ParserLimits,
    /// 连接复用策略。
    pub pool: PoolPolicy,
    /// 上游选择与摘除策略。
    pub balance: BalancePolicy,
    /// 单次请求最多尝试几次（**含第一次**，对应 nginx `proxy_next_upstream_tries`）。
    ///
    /// nginx 的口径（`ngx_http_upstream_init_request`）：
    /// `u->peer.tries` 初值是**上游台数**，`proxy_next_upstream_tries N` 只是
    /// 把这个初值**压小**（`min(N, 台数)`）；`0`（默认）= 不压，即"每台各试一次"。
    ///
    /// 所以本字段也是同一套语义：
    /// - `0` = 每台上游各试一次（默认，与 nginx 一致）；
    /// - `N > 0` = 最多 N 次，但**不超过上游台数**。
    ///
    /// 这条上限很重要：一台上游时 nginx **不会**对同一台重试
    /// （重发等于把一个请求打两遍），旧实现没有这层钳制。
    pub max_attempts: usize,
    /// 重试阶段的**总时长预算**（nginx `proxy_next_upstream_timeout`）。
    ///
    /// nginx 的口径（`ngx_http_upstream_next`）：从**第一次尝试开始**计时，
    /// 超过后即使还有次数预算也不再换台，直接把上一次的错误返回。
    /// `Duration::ZERO` = 不限时（nginx 的默认 `0` 同义）。
    pub next_upstream_timeout: Duration,
    /// 哪些失败值得换一台上游（`proxy_next_upstream`）。默认 `error timeout`。
    pub next_upstream: NextUpstream,
    /// `proxy_redirect`：`Location` 里上游 origin 的处理。默认 `Off`（见模块文档）。
    pub redirect_rewrite: RedirectRewrite,
    /// `proxy_cookie_domain`：`Set-Cookie` 的 Domain 属性替换。默认 `Off`。
    pub cookie_domain: CookieRewrite,
    /// `proxy_cookie_path`：`Set-Cookie` 的 Path 属性替换。默认 `Off`。
    pub cookie_path: CookieRewrite,
    /// 发给上游的请求行版本（`proxy_http_version`，默认 1.1）。
    pub http_version: UpstreamVersion,
    /// 会话亲和（nginx `sticky cookie`）；`None` = 不启用。
    pub sticky: Option<crate::sticky::StickyCookie>,
    /// 上游响应头的可见性（nginx `proxy_hide_header` / `proxy_pass_header` /
    /// `proxy_ignore_headers`）。
    pub visibility: crate::visibility::HeaderVisibility,
    /// 上游请求头的改写规则（nginx `proxy_set_header`）。
    pub set_headers: crate::set_header::SetHeaders,
    /// 每个上游的并发连接数上限（nginx `max_conns`；`0` = 不限）。
    ///
    /// 达到上限的上游会被跳过；全部上游都满了 → 503。
    /// nginx 的**等待队列**（`queue`）是 nginx Plus 的功能，开源版没有——
    /// 这里不假装有：要么换台，要么明确报 503。
    pub max_conns: u32,
    /// 是否把 `Upgrade` 请求（WebSocket）做成双向隧道（默认开）。
    ///
    /// nginx 没有这条开关：`proxy_http_version 1.1` + 透传 `Upgrade`/`Connection`
    /// 就足够。这里保留开关是为了让"关掉隧道"成为一个显式的、可测的决定
    /// （关掉时按 501 处理，而不是静默降级成普通请求）。
    pub websocket: bool,
    /// 是否接受 `CONNECT`（authority-form，转发代理隧道；默认**关**）。
    ///
    /// nginx 本体不支持 CONNECT（它不是转发代理）；这里是超出 nginx 的能力面
    /// （14 卷"超出 nginx OSS 能力"一族），所以默认必须显式打开。开启后
    /// `CONNECT host:port` 直连该 authority（不经过配置的上游/前缀路由），
    /// 回 `200 Connection Established` 后双向对拷。
    ///
    /// ⚠️ 这是转发代理能力：等于把本进程变成一个对目标 authority 开放的
    /// TCP 隧道出口，**必须在 ACL 之后暴露**，不要对公网裸开。
    ///
    /// 开启只是第一步：目标还必须命中 [`ProxyPolicy::connect_rules`] 的
    /// `(CIDR, 端口)` 规则，且默认禁止解析到内网/环回/链路本地地址。
    /// 白名单为空时所有 CONNECT 一律 403 —— 不允许存在"开了开关就全放行"的形态。
    pub connect: bool,
    /// CONNECT 目标白名单。空 = 拒绝所有目标（fail-closed）。
    pub connect_rules: Vec<ConnectRule>,
    /// 是否允许 CONNECT 目标落在内网/环回/链路本地地址（默认 **false**）。
    /// 仅用于受控测试环境；生产打开等于把隧道出口对准本机与内网。
    pub connect_allow_internal: bool,
    /// 响应报体怎么搬给客户端。
    pub streaming: Streaming,
    /// 逐块下行时单块缓冲上限（不是总大小上限——流式的意义就在于不攒总大小）。
    pub max_chunk_bytes: usize,
    /// 连 `https` 上游所需的信任配置。未提供时 `https` 上游明确报 501/502，不静默降级成明文。
    #[cfg(feature = "tls-upstream")]
    pub tls: Option<std::sync::Arc<UpstreamTls>>,
    /// `proxy_method`：改写发往上游的方法（`None` = 透传客户端方法）。
    pub method: Option<Method>,
    /// `proxy_pass_request_body`：是否把客户端请求体转发给上游（默认开）。
    pub pass_request_body: bool,
    /// `proxy_pass_request_headers`：是否透传客户端请求头（默认开）。
    ///
    /// 关闭后仍会由 [`prepare_outbound`] 生成必需的 `Host`/`Connection`，
    /// 与 nginx 的默认 `proxy_set_header` 口径一致。
    pub pass_request_headers: bool,
    /// `proxy_intercept_errors`：上游 4xx/5xx 是否交给本进程的错误页（默认关）。
    pub intercept_errors: bool,
    /// `server ... backup` 的上游下标。
    pub backup_servers: Vec<usize>,
    /// `server ... down` 的上游下标。
    pub down_servers: Vec<usize>,
    /// 逐台健康参数 `(下标, max_conns, max_fails, fail_timeout)`（nginx `server` 块里逐台配置）。
    ///
    /// 不在列表里的上游沿用 `balance` 的组级 `max_failures` / `fail_timeout` 与
    /// `max_conns`。
    pub server_health: Vec<(usize, Option<u32>, u32, Duration)>,
    /// nginx `resolver`：显式 DNS 解析器；`None` = 拨号时走系统解析器。
    ///
    /// 只影响**域名形式的上游地址**；IP 字面量直接连接，不查 DNS。
    pub resolver: Option<std::sync::Arc<crate::dns::Resolver>>,
}

impl std::fmt::Debug for ProxyPolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut binding = f.debug_struct("ProxyPolicy");
        let debug = binding
            .field("connect_timeout", &self.connect_timeout)
            .field("read_timeout", &self.read_timeout)
            .field("write_timeout", &self.write_timeout)
            .field("max_response_bytes", &self.max_response_bytes)
            .field("preserve_host", &self.preserve_host)
            .field("via", &self.via)
            .field("head_limits", &self.head_limits)
            .field("pool", &self.pool)
            .field("balance", &self.balance)
            .field("max_attempts", &self.max_attempts)
            .field("next_upstream_timeout", &self.next_upstream_timeout)
            .field("next_upstream", &self.next_upstream)
            .field("redirect_rewrite", &self.redirect_rewrite)
            .field("cookie_domain", &self.cookie_domain)
            .field("cookie_path", &self.cookie_path)
            .field("http_version", &self.http_version)
            .field("sticky", &self.sticky)
            .field("visibility", &self.visibility)
            // proxy_set_header 可含 Authorization/Cookie/API key；只输出规则数。
            .field("set_headers_len", &self.set_headers.len())
            .field("max_conns", &self.max_conns)
            .field("websocket", &self.websocket)
            .field("connect", &self.connect)
            .field("connect_rules", &self.connect_rules)
            .field("connect_allow_internal", &self.connect_allow_internal)
            .field("streaming", &self.streaming)
            .field("max_chunk_bytes", &self.max_chunk_bytes)
            .field("method", &self.method)
            .field("pass_request_body", &self.pass_request_body)
            .field("pass_request_headers", &self.pass_request_headers)
            .field("intercept_errors", &self.intercept_errors)
            .field("backup_servers", &self.backup_servers)
            .field("down_servers", &self.down_servers)
            .field("server_health", &self.server_health)
            .field("resolver", &self.resolver);
        #[cfg(feature = "tls-upstream")]
        let debug = debug.field("tls", &self.tls);
        debug.finish_non_exhaustive()
    }
}

impl Default for ProxyPolicy {
    fn default() -> ProxyPolicy {
        ProxyPolicy {
            connect_timeout: Duration::from_millis(800),
            read_timeout: Duration::from_secs(10),
            write_timeout: Duration::from_secs(10),
            max_response_bytes: 8 * 1024 * 1024,
            preserve_host: false,
            via: None,
            head_limits: ParserLimits::default(),
            pool: PoolPolicy::default(),
            balance: BalancePolicy::default(),
            max_attempts: 0,
            next_upstream_timeout: Duration::ZERO,
            next_upstream: NextUpstream::default(),
            redirect_rewrite: RedirectRewrite::default(),
            cookie_domain: CookieRewrite::default(),
            cookie_path: CookieRewrite::default(),
            http_version: UpstreamVersion::V11,
            websocket: true,
            connect: false,
            connect_rules: Vec::new(),
            connect_allow_internal: false,
            max_conns: 0,
            sticky: None,
            visibility: crate::visibility::HeaderVisibility::new(),
            set_headers: crate::set_header::SetHeaders::new(),
            streaming: Streaming::Buffer,
            max_chunk_bytes: 64 * 1024,
            #[cfg(feature = "tls-upstream")]
            tls: None,
            method: None,
            pass_request_body: true,
            pass_request_headers: true,
            intercept_errors: false,
            backup_servers: Vec::new(),
            down_servers: Vec::new(),
            server_health: Vec::new(),
            resolver: None,
        }
    }
}

impl ProxyPolicy {
    /// `proxy_method`：发往上游时改写方法（例如统一改成 `GET` 做只读探测）。
    pub fn method_override(mut self, method: Method) -> ProxyPolicy {
        self.method = Some(method);
        self
    }

    /// `proxy_pass_request_body off`：不把客户端请求体转发给上游。
    pub fn pass_request_body(mut self, yes: bool) -> ProxyPolicy {
        self.pass_request_body = yes;
        self
    }

    /// `proxy_pass_request_headers off`：只发必需头与 `proxy_set_header` 结果。
    pub fn pass_request_headers(mut self, yes: bool) -> ProxyPolicy {
        self.pass_request_headers = yes;
        self
    }

    /// `proxy_intercept_errors on`：把上游返回的 4xx/5xx 交给本进程的错误页。
    ///
    /// 默认 `off`（与 nginx 一致）：上游的 404 就是上游的 404。
    pub fn intercept_errors(mut self, yes: bool) -> ProxyPolicy {
        self.intercept_errors = yes;
        self
    }

    /// `server ... backup`：把这些下标的上游标成备用组（主组全不可用时才用）。
    pub fn backup_servers(mut self, indexes: &[usize]) -> ProxyPolicy {
        self.backup_servers = indexes.to_vec();
        self
    }

    /// `server ... down`：把这些下标的上游配置级永久停用。
    pub fn down_servers(mut self, indexes: &[usize]) -> ProxyPolicy {
        self.down_servers = indexes.to_vec();
        self
    }

    /// 平滑加权轮询（默认算法）。
    pub fn round_robin(mut self) -> ProxyPolicy {
        self.balance.algorithm = Algorithm::RoundRobin;
        self
    }

    /// 最少连接（nginx `least_conn`）：按每个上游的在途请求数分配。
    pub fn least_conn(mut self) -> ProxyPolicy {
        self.balance.algorithm = Algorithm::LeastConn;
        self
    }

    /// 键哈希（nginx `ip_hash` 用 `HashKey::ClientIp`，`hash $key` 用另两种）。
    pub fn hash_on(mut self, key: HashKey) -> ProxyPolicy {
        self.balance.algorithm = Algorithm::Hash;
        self.balance.hash_key = key;
        self
    }

    /// `hash $key consistent`：一致性哈希（ketama 口径）。
    ///
    /// 与 [`ProxyPolicy::hash_on`] 的区别：后者是"权重取模"，上游列表一变，
    /// **几乎所有键**都会改投；本方法加/减一台上游时只有少量键改投
    /// （nginx 的 `consistent` 语义）。哈希函数与点分配都照抄 nginx 的 ketama，
    /// 因此同一个上游列表在两边落到同一台机器。
    pub fn hash_consistent(mut self, key: HashKey) -> ProxyPolicy {
        self.balance.algorithm = Algorithm::ConsistentHash;
        self.balance.hash_key = key;
        self
    }

    /// `proxy_next_upstream`：哪些失败值得换一台上游重试（默认 `error timeout`）。
    pub fn next_upstream(mut self, tokens: NextUpstream) -> ProxyPolicy {
        self.next_upstream = tokens;
        self
    }

    /// 单次请求最多尝试几次（含第一次；nginx `proxy_next_upstream_tries`）。
    ///
    /// `0` = 每台上游各试一次（默认，nginx 同义）；`N` = 最多 N 次，
    /// 但不超过上游台数（nginx 也是 `min(N, 台数)`）。
    pub fn max_attempts(mut self, attempts: usize) -> ProxyPolicy {
        self.max_attempts = attempts;
        self
    }

    /// 重试阶段的总时长预算（nginx `proxy_next_upstream_timeout`）。
    ///
    /// 从第一次尝试开始计时；超时后即使还有次数预算也不再换台。
    /// `Duration::ZERO` = 不限时（nginx 默认）。
    pub fn next_upstream_timeout(mut self, timeout: Duration) -> ProxyPolicy {
        self.next_upstream_timeout = timeout;
        self
    }

    /// `proxy_redirect`：`Location` 里上游 origin 的处理（默认原样透传）。
    pub fn proxy_redirect(mut self, rewrite: RedirectRewrite) -> ProxyPolicy {
        self.redirect_rewrite = rewrite;
        self
    }

    /// `proxy_cookie_domain`：`Set-Cookie` 的 Domain 属性替换（默认不改）。
    pub fn cookie_domain(mut self, rewrite: CookieRewrite) -> ProxyPolicy {
        self.cookie_domain = rewrite;
        self
    }

    /// `proxy_cookie_path`：`Set-Cookie` 的 Path 属性替换（默认不改）。
    pub fn cookie_path(mut self, rewrite: CookieRewrite) -> ProxyPolicy {
        self.cookie_path = rewrite;
        self
    }

    /// `proxy_http_version`：发给上游的请求行版本（默认 `1.1`）。
    ///
    /// 选 `V10` 时连接复用必须显式写 `Connection: keep-alive`（1.0 默认关闭），
    /// 由 `headers` 模块按同一份策略补齐；报体分帧仍只用 `Content-Length`
    /// （本代理从不用 chunked 上行），因此 1.0 上游不会被喂到它不认识的编码。
    pub fn http_version(mut self, version: UpstreamVersion) -> ProxyPolicy {
        self.http_version = version;
        self
    }

    /// 是否启用 `Upgrade` 双向隧道（默认 `true`）。
    pub fn websocket(mut self, yes: bool) -> ProxyPolicy {
        self.websocket = yes;
        self
    }

    /// 是否接受 `CONNECT`（转发代理隧道；默认关）。
    ///
    /// 语义与安全定位见 [`ProxyPolicy::connect`] 字段文档：这是超出 nginx
    /// OSS 能力的显式扩展，必须在 ACL 之后暴露。
    pub fn connect(mut self, yes: bool) -> ProxyPolicy {
        self.connect = yes;
        self
    }

    /// 追加一条 CONNECT 允许规则（CIDR + 端口），可多次调用。
    ///
    /// 配置期解析失败直接 panic：白名单写错却静默忽略 = 目标全被拒绝或全被放行，
    /// 两者都比启动期报错更贵。
    pub fn connect_allow(mut self, cidr: &str, port: u16) -> ProxyPolicy {
        let c =
            ConnectCidr::parse(cidr).unwrap_or_else(|| panic!("CONNECT 白名单 CIDR 非法: {cidr}"));
        self.connect_rules.push(ConnectRule { cidr: c, port });
        self
    }

    /// 是否允许 CONNECT 目标落在内网/环回/链路本地地址（默认禁止）。
    pub fn connect_allow_internal(mut self, yes: bool) -> ProxyPolicy {
        self.connect_allow_internal = yes;
        self
    }

    /// 上游请求头的改写规则（nginx `proxy_set_header`）。
    pub fn set_headers(mut self, set_headers: crate::set_header::SetHeaders) -> ProxyPolicy {
        self.set_headers = set_headers;
        self
    }

    /// 上游响应头的可见性配置（nginx `proxy_hide_header` / `proxy_pass_header` /
    /// `proxy_ignore_headers`）。
    pub fn visibility(mut self, visibility: crate::visibility::HeaderVisibility) -> ProxyPolicy {
        self.visibility = visibility;
        self
    }

    /// 开启会话亲和（nginx `sticky cookie`）。
    ///
    /// 选中的上游 ID 写进 Cookie，客户端下次带上它就回到同一台；
    /// 那台不可用时**回退到正常选路**（并清掉陈旧 Cookie）。
    pub fn sticky(mut self, sticky: crate::sticky::StickyCookie) -> ProxyPolicy {
        self.sticky = Some(sticky);
        self
    }

    /// 每个上游的并发连接数上限（nginx `max_conns`；默认 `0` = 不限）。
    pub fn max_conns(mut self, n: u32) -> ProxyPolicy {
        self.max_conns = n;
        self.balance.max_conns = n;
        self
    }
}

/// 反向代理实例：一组上游 + 连接池 + 策略。可克隆（共享池与健康状态）。
#[derive(Clone, Debug)]
pub struct Proxy {
    balancer: Arc<Balancer>,
    pool: Arc<Pool>,
    policy: Arc<ProxyPolicy>,
}

impl Proxy {
    /// 单上游。
    pub fn to(url: &str) -> Result<Proxy, ProxyError> {
        Self::upstreams(&[(url, 1)])
    }

    /// 多上游：`(地址, 权重)`，权重至少为 1。
    pub fn upstreams(list: &[(&str, u32)]) -> Result<Proxy, ProxyError> {
        let mut parsed = Vec::with_capacity(list.len());
        for (url, weight) in list {
            parsed.push((Origin::parse(url)?, *weight));
        }
        Proxy::built(parsed, ProxyPolicy::default())
    }

    /// 用现成的上游列表与策略构造。
    pub fn built(origins: Vec<(Origin, u32)>, policy: ProxyPolicy) -> Result<Proxy, ProxyError> {
        let policy = Arc::new(policy);
        let mut balancer = Balancer::new(origins, policy.balance.clone())?;
        if !policy.backup_servers.is_empty() || !policy.down_servers.is_empty() {
            balancer = balancer.with_server_flags(&policy.backup_servers, &policy.down_servers);
        }
        if !policy.server_health.is_empty() {
            balancer = balancer.with_server_health(&policy.server_health);
        }
        if let Some(sticky) = &policy.sticky {
            balancer = balancer.with_sticky(sticky.clone());
        }
        Ok(Proxy {
            balancer: Arc::new(balancer),
            pool: Arc::new(Pool::new()),
            policy,
        })
    }

    pub fn with(origin: Origin, policy: ProxyPolicy) -> Proxy {
        Proxy::built(vec![(origin, 1)], policy).expect("单个上游不会失败")
    }

    pub fn origin(&self) -> Origin {
        self.balancer.origin(0).expect("构造时保证至少一个上游")
    }

    pub fn policy(&self) -> &ProxyPolicy {
        &self.policy
    }

    /// **策略只在构造时给定，之后不可改。**
    ///
    /// 刻意不提供 `policy_mut`：`Balancer` 按 `balance` 建好、连接池按 `pool` 行为，
    /// 允许中途改字段就会出现"改了但只生效一半"的假开关——那是比缺功能更糟的状态。
    /// 要换策略就用 `upstreams_with` 重新构造一个（池与状态是新的，语义也干净）。
    pub fn upstreams_with(list: &[(&str, u32)], policy: ProxyPolicy) -> Result<Proxy, ProxyError> {
        let mut parsed = Vec::with_capacity(list.len());
        for (url, weight) in list {
            parsed.push((Origin::parse(url)?, *weight));
        }
        Proxy::built(parsed, policy)
    }

    pub fn origins(&self) -> Vec<String> {
        self.balancer.urls()
    }

    /// 上游健康快照（管理面板与测试用）。
    pub fn status(&self) -> Vec<crate::balance::ServerStatus> {
        self.balancer.snapshot(std::time::Instant::now())
    }

    /// 当前空闲连接总数。
    pub fn idle_connections(&self) -> usize {
        self.pool.idle_total()
    }

    /// 丢弃所有空闲连接（上游变更、排空时用）。
    pub fn clear_idle(&self) {
        self.pool.clear();
    }

    /// `Algorithm::Hash` 的键：口径与 nginx 同名指令一致（`$remote_addr` / `$uri` / `$http_*`）。
    ///
    /// 只在该算法下计算，避免轮询路径为每个请求多做一次地址格式化。
    fn routing_key(&self, req: &Request) -> Option<String> {
        if !self.policy.balance.algorithm.needs_key() {
            return None;
        }
        Some(match &self.policy.balance.hash_key {
            HashKey::ClientIp => client_hash_key(req),
            HashKey::Uri => req.uri().decoded_path().into_owned(),
            HashKey::Header(name) => req
                .headers()
                .get(name.as_str())
                .map(|value| String::from_utf8_lossy(value).into_owned())
                .unwrap_or_default(),
        })
    }

    /// 转发一次请求。
    pub async fn send(&self, req: &mut Request) -> Result<Response, ProxyError> {
        // `$upstream_addr` / `$upstream_status` 的数据通道：外层（访问日志）在
        // `next.run(req)` 之前就把这个句柄克隆走了，所以这里必须写进请求扩展，
        // 而不是响应头。已存在则复用（例如嵌套代理）。
        let trace = req
            .extensions()
            .get::<Arc<UpstreamTrace>>()
            .cloned()
            .unwrap_or_else(|| {
                let t = Arc::new(UpstreamTrace::default());
                req.extensions_mut().insert(Arc::clone(&t));
                t
            });
        // 报体分类：整块 / 流式 / 文件。流式与文件走增量上行（chunked），
        // 不会在代理这里攒成完整一块。
        let mut upload = classify_upload(req)?;
        // `proxy_method HEAD` / `proxy_pass_request_body off`：不发报体。
        // HEAD 的响应仍按"同一次 GET 的 Content-Length"处理（见 `is_head`）。
        if self.policy.method.as_ref() == Some(&Method::Head) || !self.policy.pass_request_body {
            upload = Upload::None;
        }
        // nginx 的判定（`ngx_http_upstream_next`）：只有 **POST / LOCK / PATCH**
        // 会被标成 `NON_IDEMPOTENT`；GET/HEAD/OPTIONS/PUT/DELETE 都是幂等的，
        // 允许换上游重试。
        //
        // ⚠️ 这与旧实现不同：旧实现只让 GET/HEAD/OPTIONS 重试，把幂等的
        // PUT/DELETE 也挡掉了 —— 那是比 nginx **更保守**的行为，会让
        // "上游返回 502，换一台重试" 这种常见配置对写请求不生效。
        // 现在按 nginx 口径：幂等方法默认可重试，
        // 非幂等方法（POST/PATCH）需要显式打开 `non_idempotent` token。
        let upstream_method = self.policy.method.as_ref().unwrap_or_else(|| req.method());
        let non_idempotent_method = matches!(
            upstream_method,
            Method::Post | Method::Patch | Method::Extension(_)
        );
        let may_repeat = !non_idempotent_method || self.policy.next_upstream.non_idempotent;
        // nginx：`tries` 初值是上游台数，`next_upstream_tries` 只能压小。
        // 于是"一台上游"就只有一个预算 —— 绝不把同一个请求重发给同一台。
        let upstreams = self.balancer.len().max(1);
        let attempts = match self.policy.max_attempts {
            0 => upstreams,
            n => n.min(upstreams).max(1),
        };
        // `proxy_next_upstream_timeout`：从第一次尝试开始计时的总预算。
        let retry_deadline = if self.policy.next_upstream_timeout.is_zero() {
            None
        } else {
            Some(tokio::time::Instant::now() + self.policy.next_upstream_timeout)
        };
        let mut last_error: Option<ProxyError> = None;
        let routing_key = self.routing_key(req);

        // 升级请求（WebSocket）走双向隧道：它没有"响应报体"可解析，也不能重试
        // （一旦 101 就换台等于把半条连接丢给另一台上游）。
        // 策略关闭 WebSocket 时必须明确 501——剥掉 Upgrade 头按普通请求转发
        // 的话，真实上游只会回 400/426，"关了就是 501"的口径不成立。
        if !self.policy.websocket && req.is_upgrade() {
            return Err(ProxyError::Unsupported(
                "WebSocket 隧道被策略关闭（默认关；请在 ACL 之后显式开启）".into(),
            ));
        }
        if self.policy.websocket && req.is_upgrade() {
            return self.tunnel(req, routing_key.as_deref()).await;
        }

        // CONNECT（authority-form）：目标在请求 URI 里，与配置的上游/前缀路由
        // 无关——这是转发代理隧道，不是反代路径。默认关：关着就明确 501，
        // 绝不"看起来接受了CONNECT然后发普通转发"。
        if req.method() == &Method::Connect {
            if !self.policy.connect {
                return Err(ProxyError::Unsupported(
                    "CONNECT 被策略关闭（默认关；这是转发代理能力，请在 ACL 之后显式开启）".into(),
                ));
            }
            return self.connect_tunnel(req).await;
        }

        // 会话亲和（nginx `sticky cookie`）：客户端带来的 ID 指向哪台就选哪台。
        // 认不出来（ID 不存在 / 那台已被摘除）→ 回退正常选路。
        let sticky_id = self
            .policy
            .sticky
            .as_ref()
            .and_then(|sticky| sticky.read(req.headers().get(KnownHeader::Cookie)));

        // 用**可变预算**而不是 `for 1..=attempts`：
        // nginx 的"池化连接失效不扣额度"意味着预算会被**还回来**，
        // 固定次数的 for 循环表达不了这种语义。
        // `give_back` 有上界（池里最多 `max_idle_per_origin` 条陈旧连接），
        // 所以循环必然终止。
        let mut budget = attempts;
        let mut give_back_left = self.policy.pool.max_idle_per_origin.max(1);
        while budget > 0 {
            budget -= 1;
            // 先按会话 ID 选；没有 sticky 或 ID 不认识时才走正常算法
            let picked_by_sticky = sticky_id
                .as_ref()
                .and_then(|id| self.balancer.pick_sticky(id, std::time::Instant::now()));
            let Some(pick) = picked_by_sticky.or_else(|| {
                self.balancer
                    .pick(std::time::Instant::now(), routing_key.as_deref())
            }) else {
                return Err(self.no_upstream_error());
            };
            // `pick` 是 RAII 占位：它在本轮结束时（成功、失败、提前 return 都算）
            // 自动把 least_conn 的在途计数还回去
            let index = pick.index();
            let attempt_addr = self
                .balancer
                .origin(index)
                .map(|o| o.authority())
                .unwrap_or_default();
            let attempt_started = std::time::Instant::now();
            let outcome = self.attempt(index, req, &mut upload).await;
            // 每次尝试都记一行（含被 `next_upstream` 换掉的），与 nginx
            // `$upstream_addr` 的逗号分隔口径一致；错误尝试记网关码（502/504）。
            // 耗时口径：Buffered 模式下 `attempt` 已读完报体，等价于 nginx 的
            // "到最后一个字节"；流式模式只测到响应头，这一点在协作文档里注明。
            trace.record_timed(
                attempt_addr,
                match &outcome {
                    Ok(resp) => resp.status().as_u16(),
                    Err((err, _, _)) => err.status().as_u16(),
                },
                Some(attempt_started.elapsed().as_millis() as u64),
            );
            match outcome {
                Ok(resp) => {
                    // 状态码级重试（`http_502` 等）：命中 token、还有预算、方法允许时才换一台。
                    // nginx 同样把这次尝试记为一次失败（被动摘除要能看见持续 5xx 的上游）。
                    let status = resp.status().as_u16();
                    let within_budget =
                        retry_deadline.is_none_or(|d| tokio::time::Instant::now() < d);
                    if self.policy.next_upstream.retries_status(status)
                        && budget > 0
                        && within_budget
                        && may_repeat
                        // 与 Err 分支同口径：报体已被消费的流式/文件上传不能换台重发。
                        // 重发等于凭空造半个请求——第二次尝试只写得出
                        // `Transfer-Encoding: chunked` 头却没有一个块（上行通道
                        // 在首次尝试里已被取走），上游会悬等报体直到超时。
                        && upload.replayable()
                    {
                        // nginx：`http_403` / `http_404` 用 `NGX_PEER_NEXT`——
                        // 那台上游是好的（只是没这个资源），**不计入失败**，
                        // 不参与被动摘除；其它状态码才 `NGX_PEER_FAILED`。
                        if self.policy.next_upstream.counts_as_failure(status) {
                            self.balancer.note_failure(index, std::time::Instant::now());
                        }
                        last_error = Some(ProxyError::UpstreamStatus(status));
                        continue;
                    }
                    // 上游不知道自己被代理：Location / Set-Cookie 的本地化在出库前一次做完
                    // （缓冲与流式两条路径共用同一份响应头）。
                    let mut resp = resp;
                    if let Some(origin) = self.balancer.origin(index) {
                        crate::rewrite::apply(
                            &self.policy.redirect_rewrite,
                            &self.policy.cookie_domain,
                            &self.policy.cookie_path,
                            &origin,
                            &mut resp,
                        );
                    }
                    self.balancer.note_success(index);
                    // 会话亲和：把选中的上游 ID 写进 Cookie（nginx `sticky cookie`）
                    if let Some(sticky) = &self.policy.sticky
                        && let Some(sid) = self.balancer.server_id(index)
                    {
                        crate::sticky::attach(&mut resp, &sticky.cookie_value(&sid));
                    }
                    // `proxy_intercept_errors off`（默认）：上游的 4xx/5xx 原样交给
                    // 客户端，错误页不得替换它。标记放在响应扩展上，`xorevia-errors`
                    // 见到即跳过；`proxy_intercept_errors on` 时不打标记，照常套错误页。
                    if !self.policy.intercept_errors
                        && (resp.status().is_client_error() || resp.status().is_server_error())
                    {
                        resp.extensions_mut()
                            .insert(xorevia_core::context::UpstreamErrorResponse);
                    }
                    return Ok(resp);
                }
                Err((err, sent, from_pool)) => {
                    self.balancer.note_failure(index, std::time::Instant::now());
                    // 两道闸门必须同时通过：
                    // ① token 命中（`proxy_next_upstream off` 就是"一次都不换"，
                    //    连连接阶段的失败也不换——这是它与默认策略的唯一差别所在）；
                    // ② `sent` 为 false（确定没送达）时方法不设限；一旦可能送达，
                    //    只有方法本身可重放（幂等或显式 non_idempotent）才换台。
                    // 报体已被消费掉的流式/文件上传**不能换台**：重发等于凭空造半个请求
                    let within_budget =
                        retry_deadline.is_none_or(|d| tokio::time::Instant::now() < d);
                    let safe_to_retry = self.policy.next_upstream.retries_error(&err)
                        && (!sent || may_repeat)
                        && upload.replayable()
                        && within_budget;
                    // nginx：**池化连接失效不消耗 try 额度**。
                    // `ngx_http_upstream_next` 里有一条专门规则：
                    // `if (u->peer.cached && ft_type == NGX_HTTP_UPSTREAM_FT_ERROR)
                    //      u->peer.tries++;`
                    // —— 池里那条连接早就被上游关了，请求根本没真正到达，
                    // 把额度扣掉等于让"连接池没清干净"变成客户端的 502。
                    // 这里按同一口径把额度**还回去**，并保证还的次数有上界
                    // （池里最多 `max_idle_per_origin` 条陈旧连接）。
                    let reused = may_reuse_stale_pool_slot(
                        from_pool,
                        sent,
                        may_repeat,
                        &err,
                        give_back_left,
                    );
                    if reused {
                        // 把这次额度还回去（nginx 的 `u->peer.tries++`）
                        budget += 1;
                        give_back_left -= 1;
                    }
                    // 还回来的额度只够"再来一次"，但仍要过与首次重试相同的所有闸门：
                    // 旧实现只判断 `reused`，于是 `proxy_next_upstream off` 与
                    // `proxy_next_upstream_timeout` 用尽后，陈旧的池化连接仍会再换一次。
                    let pooled_retry = retry_after_pooled_failure(
                        reused,
                        self.policy.next_upstream.retries_error(&err),
                        sent,
                        may_repeat,
                        upload.replayable(),
                        within_budget,
                    );
                    if !safe_to_retry && !pooled_retry {
                        return Err(err);
                    }
                    if budget == 0 {
                        return Err(err);
                    }
                    last_error = Some(err);
                }
            }
        }
        Err(last_error.unwrap_or_else(|| ProxyError::Connect("所有上游尝试均未产生响应".into())))
    }

    /// 选不出上游时的错误（区分"全被摘除"与"全达到 `max_conns`"）。
    fn no_upstream_error(&self) -> ProxyError {
        let now = std::time::Instant::now();
        match self.balancer.exhaustion(now) {
            Some(Exhaustion::AllSaturated) => ProxyError::NoUpstream(format!(
                "{} 个上游都达到了 max_conns 上限（{}）",
                self.balancer.len(),
                self.policy.max_conns
            )),
            _ => ProxyError::NoUpstream(format!("{} 个上游全部在冷却中", self.balancer.len())),
        }
    }

    /// 一次上游交互。返回错误时附带"是否已经发出过字节"，供重试判定。
    async fn attempt(
        &self,
        index: usize,
        req: &mut Request,
        upload: &mut Upload,
    ) -> Result<Response, (ProxyError, bool, bool)> {
        let origin = self
            .balancer
            .origin(index)
            .ok_or_else(|| (ProxyError::BadOrigin("上游不存在".into()), false, false))?;

        let target = if req.uri().is_star() {
            "*".to_string()
        } else {
            origin.target_for(&req.uri().path_and_query())
        };
        let authority = origin.authority();
        // 池键必须包含 scheme：同 host:port 的 http 与 https 上游共用一个桶的话，
        // https 请求可能借到明文池化连接——请求头（含凭据）以明文写出等于静默降级
        let pool_key = format!("{}://{}", origin.scheme, authority);
        let ctx = ForwardContext {
            peer: req.extensions().get::<PeerInfo>(),
            // XFP 必须和 $scheme / is_secure() 同源：经 RealIp 还原的可信代理链
            // 会清掉 trust_proxy 并写 TrustedProxyHop，只看 TlsEstablished 会把
            // TLS 终止型 LB 的 https 客户端降级成 http（M-2）。
            secure: req.is_secure(),
            origin_authority: &authority,
            preserve_host: self.policy.preserve_host,
            via: self.policy.via.as_deref(),
            keepalive: self.policy.pool.max_idle_per_origin > 0,
            http11: self.policy.http_version == UpstreamVersion::V11,
        };
        // `proxy_pass_request_headers off`：从空头表开始，只保留必要头与 set_header 结果。
        let empty;
        let base = if self.policy.pass_request_headers {
            req.headers()
        } else {
            empty = HeaderMap::new();
            &empty
        };
        let headers = prepare_outbound(base, &ctx);
        // `proxy_set_header`：改写/删除发给上游的请求头。
        let headers = if self.policy.set_headers.is_empty() {
            headers
        } else {
            let facts = crate::set_header::facts_of(req);
            self.policy.set_headers.apply(&headers, &facts)
        };

        // 固定长度的报体写 `Content-Length`；流式/文件长度未知，写 chunked。
        // 两个声明**绝不同时出现**（那是请求走私的入口）——由 `chunked` 唯一决定。
        let chunked = !matches!(upload, Upload::None | Upload::Fixed(_));
        let fixed_len = match upload {
            Upload::Fixed(b) => Some(b.len()),
            _ => None,
        };
        let mut out = Vec::with_capacity(1024 + fixed_len.unwrap_or(0));
        encode_request_head(
            &mut out,
            self.policy.method.as_ref().unwrap_or_else(|| req.method()),
            &target,
            &headers,
            fixed_len,
            self.policy.http_version.as_str(),
            chunked,
        );
        if let Upload::Fixed(b) = upload {
            out.extend_from_slice(b);
        }

        // `from_pool`：这条连接是从池里捡的还是新建的。
        // nginx 对"池化连接失效"有专门规则（`u->peer.cached && ERROR → tries++`），
        // 见 `send()` 里的 give-back 逻辑。
        let mut from_pool = false;
        let mut requests_so_far = 0u32;
        let mut sock: Conn =
            match self
                .pool
                .take(&pool_key, &self.policy.pool, std::time::Instant::now())
            {
                Some((s, served)) => {
                    from_pool = true;
                    requests_so_far = served;
                    s
                }
                None => self
                    .connect_any(&origin)
                    .await
                    .map_err(|e| (e, false, false))?,
            };

        let w = sock.write_all(&out);
        let sent = match tokio::time::timeout(self.policy.write_timeout, w).await {
            Ok(Ok(())) => true,
            Ok(Err(e)) => {
                // 写失败按"可能已送达"上报：字节多半已经交给内核了。
                // 只有连接阶段失败才是真没上线，那种重试才与幂等性无关
                return Err((
                    ProxyError::Connect(format!("写上游失败: {e}")),
                    true,
                    from_pool,
                ));
            }
            Err(_) => return Err((ProxyError::Timeout("写上游超时".into()), true, from_pool)),
        };

        // 流式 / 文件报体：边收边转（nginx `proxy_request_buffering off`）。
        // 这一段必须在**读上游响应之前**完成：上游可能在收到完整请求体之前就回
        // 响应（`Expect: 100-continue` 场景），顺序反了会死锁。
        match upload {
            Upload::None | Upload::Fixed(_) => {}
            Upload::Stream(rx) => {
                // 通道只能消费一次：这里把它从 upload 里"取走"，重试判定靠 replayable()
                if let Some(rx) = rx.take()
                    && let Err(e) = self.pump_upload_stream(&mut sock, rx).await
                {
                    return Err((e, true, from_pool));
                }
            }
            Upload::File {
                path,
                start,
                len,
                prefix,
            } => {
                let (path, start, len) = (path.clone(), *start, *len);
                let prefix = prefix.clone();
                if let Err(e) = self
                    .pump_upload_file(&mut sock, path, start, len, prefix)
                    .await
                {
                    return Err((e, true, from_pool));
                }
            }
        }

        let mut buf: Vec<u8> = Vec::with_capacity(8 * 1024);
        let head = loop {
            self.read_head(&mut sock, &mut buf)
                .await
                .map_err(|e| (e, sent, from_pool))?;
            let head = parse_response_head(&buf, &self.policy.head_limits)
                .map_err(|e| (e, sent, from_pool))?;
            if head.code == 101 {
                // 走到这里说明请求本身没带升级头，上游却回了 101：协议不一致，不能当普通响应
                return Err((
                    ProxyError::Unsupported("上游对非升级请求返回了 101".into()),
                    sent,
                    from_pool,
                ));
            }
            if head.code < 200 {
                // 1xx 是最终响应之前的临时响应：跳过，继续读下一条
                buf.drain(..head.head_len);
                continue;
            }
            break head;
        };

        // 以**实际发往上游的方法**为准：`proxy_method HEAD` 时同样按 HEAD 语义收尾。
        let is_head = self
            .policy
            .method
            .as_ref()
            .unwrap_or_else(|| req.method())
            .eq(&Method::Head);
        let max = self.policy.max_response_bytes;
        // 分帧在读取前先定一次，"要不要流式"与"能不能复用连接"都必须依据同一个判断
        let framing = plan_response_body(&head, is_head).map_err(|e| (e, sent, from_pool))?;

        let wants_stream = match self.policy.streaming {
            Streaming::Buffer => false,
            Streaming::Always => !matches!(framing, BodyFraming::None),
            Streaming::ChunkedOnly => matches!(framing, BodyFraming::Chunked),
        };
        if wants_stream {
            // 逐块下行：这条连接的归属（留池 / 关闭）由搬运任务在读完后决定
            let reusable_now = !matches!(framing, BodyFraming::CloseDelimited)
                && head.version == Version::Http11
                && !head.headers.connection_has("close");
            buf.drain(..head.head_len);
            return Ok(self.spawn_pump(
                framing,
                sock,
                buf,
                head,
                PumpMeta {
                    pool_key,
                    reusable_now,
                    requests_so_far,
                    max_response_bytes: max,
                },
            ));
        }

        let data = self
            .read_body(&mut sock, &mut buf, framing, head.head_len, max)
            .await
            .map_err(|e| (e, sent, from_pool))?;

        // 归还前必须确认没有残留未消费的响应字节：声明之外的管道化响应/
        // 走私载荷流进池里就是下一个请求的"响应头"；give 只交接 socket、
        // 丢弃 buf，所以 buf 里只要还有未消费字节就必须弃连
        let leftover = buf.len().saturating_sub(head.head_len + data.len());
        // 复用条件：报体能被精确定界读完（CloseDelimited 说明上游已经关了）、
        // 上游是 1.1 且没点名要关、且策略允许攒连接
        let reusable = leftover == 0
            && !matches!(framing, BodyFraming::CloseDelimited)
            && head.version == Version::Http11
            && !head.headers.connection_has("close")
            && self.policy.pool.max_idle_per_origin > 0;
        if reusable {
            self.pool.give(
                &pool_key,
                sock,
                requests_so_far.saturating_add(1),
                &self.policy.pool,
                std::time::Instant::now(),
            );
        }
        Ok(into_response(head, data, is_head, &self.policy.visibility))
    }

    /// 建立上游连接：`https` 先按协议族拒绝再连，避免白建一次 TCP。
    async fn connect_any(&self, origin: &Origin) -> Result<Conn, ProxyError> {
        if origin.scheme == Scheme::Https {
            #[cfg(not(feature = "tls-upstream"))]
            return Err(ProxyError::Unsupported(format!(
                "本构建未开启 tls-upstream，不能连 {origin}"
            )));
            #[cfg(feature = "tls-upstream")]
            {
                let tls = self.policy.tls.as_ref().ok_or_else(|| {
                    ProxyError::Unsupported(format!("https 上游需要先配置信任根证书（{origin}）"))
                })?;
                let tcp = self.connect_tcp(origin).await?;
                return tls.connect(&origin.host, tcp).await;
            }
        }
        Ok(conn(self.connect_tcp(origin).await?))
    }

    async fn connect_tcp(&self, origin: &Origin) -> Result<TcpStream, ProxyError> {
        // IPv6 字面量在 Host 头里要带方括号，连接时不能带
        let host = origin.host.trim_start_matches('[').trim_end_matches(']');
        if let Some(resolver) = &self.policy.resolver {
            // 显式 resolver：IP 字面量直接连；域名先解析再逐地址尝试。
            if host.parse::<std::net::IpAddr>().is_err() {
                let addrs = resolver
                    .resolve(host, origin.port)
                    .await
                    .map_err(|e| ProxyError::Connect(format!("解析 {origin} 失败: {e}")))?;
                let mut last = None;
                for addr in addrs {
                    match tokio::time::timeout(
                        self.policy.connect_timeout,
                        TcpStream::connect(addr),
                    )
                    .await
                    {
                        Ok(Ok(tcp)) => return Ok(tcp),
                        Ok(Err(e)) => last = Some(e.to_string()),
                        Err(_) => {
                            return Err(ProxyError::Timeout(format!("连接 {origin} 超时")));
                        }
                    }
                }
                return Err(ProxyError::Connect(format!(
                    "连接 {origin} 失败: {}",
                    last.as_deref().unwrap_or("无可用地址")
                )));
            }
        }
        let f = TcpStream::connect((host, origin.port));
        tokio::time::timeout(self.policy.connect_timeout, f)
            .await
            .map_err(|_| ProxyError::Timeout(format!("连接 {origin} 超时")))?
            .map_err(|e| ProxyError::Connect(format!("连接 {origin} 失败: {e}")))
    }

    /// 读到头部完整为止。
    /// `Upgrade` 双向隧道（WebSocket）。
    ///
    /// 流程与 nginx 等价：把带 `Connection: upgrade` + `Upgrade: <proto>` 的请求原样
    /// 送到上游 → 拿上游的 101 → **把 101 原样写回客户端**（`Sec-WebSocket-Accept`
    /// 必须逐字节来自上游，自己算等于替上游背锅）→ 两条 socket 直接对拷。
    ///
    /// 关键决定：
    /// - 不进连接池：升级后的连接不再是 HTTP 连接，回池等于把隧道交给下一个请求；
    /// - 不重试：101 之后无法回滚，且 WebSocket 不是幂等语义；
    /// - 客户端在握手包里夹带的首帧（`UpgradeHandle::leftover`）先转给上游，
    ///   否则那些字节会在服务端缓冲区里被丢掉，表现为"连上就少一条消息"；
    /// - 上游拒绝升级（非 101）时把升级通道**放回**扩展，让服务端按普通响应写回。
    async fn tunnel(&self, req: &mut Request, key: Option<&str>) -> Result<Response, ProxyError> {
        let Some(handle) = req.extensions_mut().remove::<xorevia_rt::UpgradeHandle>() else {
            return Err(ProxyError::Unsupported(
                "升级请求缺少连接通道（只能由服务端派发时使用）".into(),
            ));
        };
        let Some(pick) = self.balancer.pick(std::time::Instant::now(), key) else {
            return Err(ProxyError::NoUpstream(format!(
                "{} 个上游全部在冷却中",
                self.balancer.len()
            )));
        };
        let index = pick.index();
        let origin = self
            .balancer
            .origin(index)
            .ok_or_else(|| ProxyError::NoUpstream("上游下标失效".into()))?;
        let authority = origin.authority();
        let target = origin.target_for(&req.uri().path_and_query());

        let ctx = ForwardContext {
            peer: req.extensions().get::<PeerInfo>(),
            secure: req.is_secure(),
            origin_authority: &authority,
            preserve_host: self.policy.preserve_host,
            via: self.policy.via.as_deref(),
            keepalive: false,
            http11: true,
        };
        // prepare_outbound 会按逐跳头规则删掉 Connection/Upgrade；隧道必须把它们加回来，
        // 否则上游看到的是"普通 GET + 一个孤零零的 Sec-WebSocket-Key"，永远不回 101。
        let mut headers = prepare_outbound(req.headers(), &ctx);
        // `proxy_set_header` 同样作用于升级请求
        if !self.policy.set_headers.is_empty() {
            let facts = crate::set_header::facts_of(req);
            headers = self.policy.set_headers.apply(&headers, &facts);
        }
        headers.insert("connection", "upgrade");
        if let Some(proto) = req.headers().get(KnownHeader::Upgrade) {
            headers.insert(KnownHeader::Upgrade, proto.to_vec());
        }

        let mut out = Vec::with_capacity(1024);
        encode_request_head(
            &mut out,
            req.method(),
            &target,
            &headers,
            None,
            UpstreamVersion::V11.as_str(),
            false,
        );

        let mut sock = self.connect_any(&origin).await?;
        sock.write_all(&out)
            .await
            .map_err(|e| ProxyError::Connect(format!("写上游失败: {e}")))?;
        if !handle.leftover.is_empty() {
            sock.write_all(&handle.leftover)
                .await
                .map_err(|e| ProxyError::Connect(format!("转发首帧失败: {e}")))?;
        }
        sock.flush()
            .await
            .map_err(|e| ProxyError::Connect(format!("刷新上游失败: {e}")))?;

        let mut buf: Vec<u8> = Vec::with_capacity(8 * 1024);
        let head = loop {
            self.read_head(&mut sock, &mut buf).await?;
            let head = parse_response_head(&buf, &self.policy.head_limits)?;
            // 101 是**最终**响应（不是 1xx 临时响应），必须在这里停下：
            // 按 `code < 200` 跳过会把握手响应当噪声丢掉，然后一直等下一个响应头
            if head.code != 101 && head.code < 200 {
                // 1xx 临时响应：跳过后继续等真正的结果
                buf.drain(..head.head_len);
                continue;
            }
            break head;
        };
        if head.code != 101 {
            // 上游不升级：这条连接与池无关，直接丢弃；把通道放回去让服务端正常写响应
            self.balancer.note_failure(index, std::time::Instant::now());
            req.extensions_mut().insert(handle);
            return Err(ProxyError::UpstreamStatus(head.code));
        }
        self.balancer.note_success(index);

        let mut slot = handle.slot.lock().await;
        let Some(mut client) = slot.take() else {
            return Err(ProxyError::Unsupported("升级通道已被占用".into()));
        };
        drop(slot);

        // 101 的头部逐字节回给客户端（含 Sec-WebSocket-Accept / Protocol / Extensions）
        if let Err(e) = client.write_all(&buf[..head.head_len]).await {
            return Err(ProxyError::Connect(format!("回写 101 失败: {e}")));
        }
        // 上游可能已经紧跟着发了首帧（同一个包），这部分字节属于隧道
        if buf.len() > head.head_len
            && let Err(e) = client.write_all(&buf[head.head_len..]).await
        {
            return Err(ProxyError::Connect(format!("回写首帧失败: {e}")));
        }
        let _ = client.flush().await;

        tokio::spawn(async move {
            // 任一方向 EOF 就整体收尾：WS 没有"半关闭"语义，留着另一方向只会挂死任务
            let _ = tokio::io::copy_bidirectional(&mut client, &mut sock).await;
        });

        // 交给服务端的只是一个"别再写 socket"的标记
        Ok(Response::switching_protocols())
    }

    /// `CONNECT host:port`（authority-form）→ 直连该 authority 的双向隧道。
    ///
    /// 与 WS 隧道的三点不同：
    /// - 目标不是配置的上游，而是请求 URI 里的 authority（转发代理语义）；
    /// - 握手由**本进程**完成（回 `200 Connection Established`，没有上游的
    ///   101 可透传——隧道里的 TLS 属于客户端与目标之间的端到端字节）；
    /// - 不进连接池、不重试：隧道是字节管道，"换台"没有意义。
    ///
    /// 安全定位见 [`ProxyPolicy::connect`]：必须在 ACL 之后暴露。
    async fn connect_tunnel(&self, req: &mut Request) -> Result<Response, ProxyError> {
        // 先校验目标再碰通道：目标写错是客户端/配置错误（400 档），
        // 通道缺失是派发形态错误（501 档），两者不要混。
        let target = req.uri().path().to_owned();
        let auth = xorevia_core::util::addr::split_authority(&target).ok_or_else(|| {
            ProxyError::BadOrigin(format!("CONNECT 目标 {target:?} 不是合法的 host:port"))
        })?;
        // 端口缺失不猜默认值：CONNECT 到"默认端口"从来都是客户端写错的形态。
        let port = auth
            .port
            .ok_or_else(|| ProxyError::BadOrigin(format!("CONNECT 目标 {target:?} 缺少端口")))?;
        if auth.host.is_empty() || port == 0 {
            return Err(ProxyError::BadOrigin(format!(
                "CONNECT 目标 {target:?} 非法（空主机或端口 0）"
            )));
        }
        let host = auth.host.to_owned();

        // ---- 目标授权（先于任何拨号与通道接管）----
        // 开启 `connect` 不等于开放代理：白名单为空一律拒绝，避免本进程被当成
        // 打云元数据 / 内网任意端口的跳板。
        if self.policy.connect_rules.is_empty() {
            return Err(ProxyError::Forbidden(
                "CONNECT 未配置目标白名单（默认拒绝所有目标）".into(),
            ));
        }
        if !self.policy.connect_rules.iter().any(|r| r.port == port) {
            return Err(ProxyError::Forbidden(format!(
                "CONNECT 端口 {port} 不在白名单内"
            )));
        }
        // 解析后逐个校验再 pin 住 SocketAddr 拨号。把域名直接交给 TcpStream::connect
        // 会在校验之后发生第二次解析，DNS rebinding 能把已放行的域名换成内网地址。
        let addrs = tokio::net::lookup_host((host.as_str(), port))
            .await
            .map_err(|e| ProxyError::Forbidden(format!("CONNECT 目标解析失败: {e}")))?;
        let mut pinned: Option<std::net::SocketAddr> = None;
        for a in addrs {
            if !self.policy.connect_allow_internal && is_internal_ip(a.ip()) {
                return Err(ProxyError::Forbidden(format!(
                    "CONNECT 目标解析到内网/保留地址 {}",
                    a.ip()
                )));
            }
            if !self
                .policy
                .connect_rules
                .iter()
                .any(|r| r.port == port && r.cidr.contains(a.ip()))
            {
                return Err(ProxyError::Forbidden(format!(
                    "CONNECT 目标 {} 不在白名单内",
                    a.ip()
                )));
            }
            if pinned.is_none() {
                pinned = Some(a);
            }
        }
        let addr = pinned.ok_or_else(|| {
            ProxyError::Forbidden(format!("CONNECT 目标 {host}:{port} 无可用地址"))
        })?;

        let Some(handle) = req.extensions_mut().remove::<xorevia_rt::UpgradeHandle>() else {
            return Err(ProxyError::Unsupported(
                "CONNECT 缺少连接通道（只能由服务端派发时使用）".into(),
            ));
        };

        // 直连已校验并 pin 住的目标：CONNECT 的上游就是目标本身，与 balancer/pool 无关
        let dial = tokio::net::TcpStream::connect(addr);
        let sock = tokio::time::timeout(self.policy.connect_timeout, dial)
            .await
            .map_err(|_| ProxyError::Timeout(format!("连接 {host}:{port} 超时")))?
            .map_err(|e| ProxyError::Connect(format!("连接 {host}:{port} 失败: {e}")))?;
        let mut sock = crate::io::conn(sock);

        // 先把客户端在握手包里夹带的字节转给目标（与 WS 隧道的 leftover 同理）
        if !handle.leftover.is_empty() {
            sock.write_all(&handle.leftover)
                .await
                .map_err(|e| ProxyError::Connect(format!("转发首帧失败: {e}")))?;
            sock.flush()
                .await
                .map_err(|e| ProxyError::Connect(format!("刷新目标失败: {e}")))?;
        }

        let mut slot = handle.slot.lock().await;
        let Some(mut client) = slot.take() else {
            return Err(ProxyError::Unsupported("连接通道已被占用".into()));
        };
        drop(slot);

        // 200 行由本进程生成：RFC 7231 要求任意原因行，客户端只认状态码
        if let Err(e) = client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
        {
            return Err(ProxyError::Connect(format!("回写 200 失败: {e}")));
        }
        let _ = client.flush().await;

        tokio::spawn(async move {
            // 任一方向 EOF 就整体收尾（与 WS 隧道同一口径）
            let _ = tokio::io::copy_bidirectional(&mut client, &mut sock).await;
        });

        // 带上 SocketHandoff 标记：服务端不再序列化任何响应
        Ok(Response::switching_protocols())
    }

    async fn read_head(&self, sock: &mut Conn, buf: &mut Vec<u8>) -> Result<(), ProxyError> {
        loop {
            match scan_head(buf, &self.policy.head_limits) {
                Scan::Found { .. } => return Ok(()),
                Scan::Malformed => {
                    return Err(ProxyError::BadResponse("上游头部行结束非法".into()));
                }
                Scan::TooLarge => {
                    return Err(ProxyError::TooLarge("上游头部超出上限".into()));
                }
                Scan::Incomplete => {}
            }
            if !self.fill(sock, buf).await? {
                return Err(if buf.is_empty() {
                    ProxyError::Connect("上游未返回任何字节就关闭".into())
                } else {
                    ProxyError::BadResponse("上游头部在连接关闭前没写完".into())
                });
            }
        }
    }

    /// 读一次 socket 追加进 `buf`；返回 `false` 表示上游已关闭。
    async fn fill(&self, sock: &mut Conn, buf: &mut Vec<u8>) -> Result<bool, ProxyError> {
        read_into(sock, buf, self.policy.read_timeout).await
    }

    async fn read_body(
        &self,
        sock: &mut Conn,
        buf: &mut Vec<u8>,
        framing: BodyFraming,
        head_len: usize,
        max: usize,
    ) -> Result<Vec<u8>, ProxyError> {
        match framing {
            BodyFraming::None => Ok(Vec::new()),
            BodyFraming::Length(n) => {
                let n = checked_content_length(n, max)?;
                let need = head_len
                    .checked_add(n)
                    .ok_or_else(|| ProxyError::TooLarge("上游响应头与报体长度溢出".into()))?;
                while buf.len() < need {
                    if !self.fill(sock, buf).await? {
                        return Err(ProxyError::BadResponse(format!(
                            "上游报体被截断：需要 {n} 字节，只收到 {}",
                            buf.len().saturating_sub(head_len)
                        )));
                    }
                }
                Ok(buf[head_len..need].to_vec())
            }
            BodyFraming::Chunked => {
                let mut at = head_len;
                let mut out = Vec::new();
                loop {
                    match read_chunked(buf, &mut at, &mut out, max)? {
                        ChunkProgress::Done => return Ok(out),
                        ChunkProgress::Need => {
                            if !self.fill(sock, buf).await? {
                                return Err(ProxyError::BadResponse(
                                    "上游 chunked 报体在终止块之前关闭".into(),
                                ));
                            }
                        }
                    }
                }
            }
            BodyFraming::CloseDelimited => loop {
                if buf.len() - head_len > max {
                    return Err(ProxyError::TooLarge(format!(
                        "上游短连接报体超过上限 {max} 字节"
                    )));
                }
                if !self.fill(sock, buf).await? {
                    return Ok(buf[head_len..].to_vec());
                }
            },
        }
    }

    /// 起一个后台搬运任务：把上游报体逐块推给下游 `Body::Stream`。
    ///
    /// 为什么必须 spawn 而不是在 `send()` 里 await：调用方拿到流之后可能过很久才读，
    /// 代理不能在那期间占着这条连接和这个任务不放。
    /// 把流式请求体逐块转给上游（chunked 编码）。
    ///
    /// 每个分片单独写一个 chunk；下游断开或上游报错都立刻停手——
    /// 上行已经发出去一半时，继续写只会把错误放大。
    async fn pump_upload_stream(
        &self,
        sock: &mut Conn,
        mut rx: tokio::sync::mpsc::Receiver<xorevia_core::http::body::BodyChunk>,
    ) -> Result<(), ProxyError> {
        let max_chunk = self.policy.max_chunk_bytes.max(1024);
        loop {
            let chunk = tokio::time::timeout(self.policy.read_timeout, rx.recv())
                .await
                .map_err(|_| ProxyError::Timeout("等客户端请求体超时".into()))?;
            let Some(chunk) = chunk else {
                // 客户端通道关闭 = 请求体结束
                break;
            };
            let bytes =
                chunk.map_err(|e| ProxyError::Connect(format!("读客户端请求体失败: {e}")))?;
            if bytes.is_empty() {
                continue;
            }
            let mut buf = Vec::with_capacity(bytes.len() + 16);
            for part in bytes.chunks(max_chunk) {
                encode_chunk(&mut buf, part);
            }
            let w = sock.write_all(&buf);
            tokio::time::timeout(self.policy.write_timeout, w)
                .await
                .map_err(|_| ProxyError::Timeout("写上游请求体超时".into()))?
                .map_err(|e| ProxyError::Connect(format!("写上游请求体失败: {e}")))?;
        }
        let w = sock.write_all(b"0\r\n\r\n");
        tokio::time::timeout(self.policy.write_timeout, w)
            .await
            .map_err(|_| ProxyError::Timeout("写上游请求体结束块超时".into()))?
            .map_err(|e| ProxyError::Connect(format!("写上游请求体结束块失败: {e}")))?;
        Ok(())
    }

    /// 把文件请求体按块转给上游（chunked 编码）。
    ///
    /// 走 chunked 而不是 `Content-Length`：文件长度虽然已知，但代理并不知道
    /// 这个文件在上一次请求里是不是已经变了；而且长度已知也没必要——chunked
    /// 让"边读边转"成立，不需要先量一遍。
    async fn pump_upload_file(
        &self,
        sock: &mut Conn,
        path: std::sync::Arc<std::path::PathBuf>,
        start: u64,
        len: u64,
        prefix: bytes::Bytes,
    ) -> Result<(), ProxyError> {
        use tokio::io::{AsyncReadExt, AsyncSeekExt};
        if !prefix.is_empty() {
            let mut out = Vec::with_capacity(prefix.len() + 16);
            encode_chunk(&mut out, &prefix);
            let w = sock.write_all(&out);
            tokio::time::timeout(self.policy.write_timeout, w)
                .await
                .map_err(|_| ProxyError::Timeout("写上游请求体超时".into()))?
                .map_err(|e| ProxyError::Connect(format!("写上游请求体失败: {e}")))?;
        }
        let mut file = tokio::fs::File::open(path.as_ref())
            .await
            .map_err(|e| ProxyError::Connect(format!("打开上传文件失败: {e}")))?;
        if start > 0 {
            file.seek(std::io::SeekFrom::Start(start))
                .await
                .map_err(|e| ProxyError::Connect(format!("定位上传文件失败: {e}")))?;
        }
        let max_chunk = self.policy.max_chunk_bytes.max(1024);
        let mut left = len;
        let mut buf = vec![0u8; max_chunk];
        while left > 0 {
            let want = max_chunk.min(left as usize);
            let n = tokio::time::timeout(self.policy.read_timeout, file.read(&mut buf[..want]))
                .await
                .map_err(|_| ProxyError::Timeout("读上传文件超时".into()))?
                .map_err(|e| ProxyError::Connect(format!("读上传文件失败: {e}")))?;
            if n == 0 {
                // 文件比声明的长度短：截断的上行必须报错，不能静默补零
                return Err(ProxyError::Connect(
                    "上传文件比声明长度短，上行已截断".into(),
                ));
            }
            left -= n as u64;
            let mut out = Vec::with_capacity(n + 16);
            encode_chunk(&mut out, &buf[..n]);
            let w = sock.write_all(&out);
            tokio::time::timeout(self.policy.write_timeout, w)
                .await
                .map_err(|_| ProxyError::Timeout("写上游请求体超时".into()))?
                .map_err(|e| ProxyError::Connect(format!("写上游请求体失败: {e}")))?;
        }
        let w = sock.write_all(b"0\r\n\r\n");
        tokio::time::timeout(self.policy.write_timeout, w)
            .await
            .map_err(|_| ProxyError::Timeout("写上游请求体结束块超时".into()))?
            .map_err(|e| ProxyError::Connect(format!("写上游请求体结束块失败: {e}")))?;
        Ok(())
    }

    fn spawn_pump(
        &self,
        framing: BodyFraming,
        mut sock: Conn,
        mut carry: Vec<u8>,
        head: ResponseHead,
        meta: PumpMeta,
    ) -> Response {
        let PumpMeta {
            pool_key,
            reusable_now,
            requests_so_far,
            max_response_bytes,
        } = meta;
        let mut budget = BodyBudget {
            sent: 0,
            max: max_response_bytes,
        };
        let (tx, body) = Body::channel(16);
        let read_timeout = self.policy.read_timeout;
        let max_chunk = self.policy.max_chunk_bytes.max(1024);
        let pool = Arc::clone(&self.pool);
        let pool_policy = self.policy.pool;
        let visibility = self.policy.visibility.clone();
        tokio::spawn(async move {
            let outcome = match framing {
                BodyFraming::None => Ok(()),
                BodyFraming::Chunked => {
                    pump_chunked(
                        &mut sock,
                        &mut carry,
                        &tx,
                        read_timeout,
                        max_chunk,
                        &mut budget,
                    )
                    .await
                }
                BodyFraming::Length(n) => {
                    pump_length(&mut sock, &mut carry, &tx, n, read_timeout, &mut budget).await
                }
                BodyFraming::CloseDelimited => {
                    pump_until_eof(&mut sock, &mut carry, &tx, read_timeout, &mut budget).await
                }
            };
            // 搬运是否干净必须在消费 outcome 之前记下：上游声明 100 字节只发
            // 10 字节就关闭时，半关闭的 socket 绝不能回池，否则下一个复用者
            // 会读到残缺响应甚至把残留字节当成新响应头（跨请求响应错配）。
            let clean = outcome.is_ok();
            if let Err(e) = outcome {
                // 上游出问题时给下游一个错误块：编码器会中止该响应，
                // 下游绝不会拿到"看起来完整"的半截报体
                let _ = tx.send(Err(std::io::Error::other(e.to_string()))).await;
            }
            drop(tx);
            // 只有"报体读干净且可复用"的连接才值得留下；`carry` 里剩的字节不能带进下一次。
            // 归还键必须就是借出键（`scheme://authority`）：缓冲路径在 `attempt` 里
            // 用同一个 `pool_key` 借还，这里若换成裸 `host:port`，连接会落进
            // `take` 永远查不到的桶（见 `PumpMeta::pool_key` 的说明）。
            if reusable_now && clean && carry.is_empty() {
                pool.give(
                    &pool_key,
                    sock,
                    requests_so_far.saturating_add(1),
                    &pool_policy,
                    std::time::Instant::now(),
                );
            }
        });
        streaming_response(head, body, &visibility)
    }

    /// 起一个主动探活任务：定期按 `path` 打一次请求，把结论写回健康状态。
    ///
    /// 与"真实流量失败"共用同一个 `down_until` 状态位，避免出现两套互相打架的判定。
    /// 返回的句柄 `drop` 即停；后台任务在下一个 tick 退出。
    pub fn spawn_prober(&self, path: &str, interval: Duration, timeout: Duration) -> ProberHandle {
        let proxy = self.clone();
        let path = path.to_string();
        let stop = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&stop);
        let join = tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval.max(Duration::from_millis(10)));
            loop {
                ticker.tick().await;
                if flag.load(Ordering::Acquire) {
                    return;
                }
                let count = proxy.origins().len();
                for index in 0..count {
                    // 探活只支持明文通道：对 https 上游跳过而不是判死——
                    // 否则每个 tick 都会把 https 上游打回冷却期（健康位交给被动失败检测）
                    if proxy
                        .balancer
                        .origin(index)
                        .is_some_and(|o| o.scheme == Scheme::Https)
                    {
                        continue;
                    }
                    let healthy = proxy.probe_once(index, &path, timeout).await;
                    proxy
                        .balancer
                        .set_healthy(index, healthy, std::time::Instant::now());
                }
            }
        });
        ProberHandle {
            stop,
            join: Some(join),
        }
    }

    /// 单次探活：`2xx`/`3xx` 算活着，其余（含连不上）算不健康。
    async fn probe_once(&self, index: usize, path: &str, timeout: Duration) -> bool {
        let Some(origin) = self.balancer.origin(index) else {
            return false;
        };
        if origin.scheme == Scheme::Https {
            return false;
        }
        let mut headers = HeaderMap::new();
        headers.insert(KnownHeader::Host, origin.authority());
        headers.insert(KnownHeader::UserAgent, "xorevia-proxy-probe");
        headers.insert(KnownHeader::Connection, "close");
        let mut out = Vec::new();
        encode_request_head(
            &mut out,
            &Method::Get,
            &origin.target_for(path),
            &headers,
            None,
            self.policy.http_version.as_str(),
            false,
        );

        let f = self.connect_any(&origin);
        let Ok(Ok(mut sock)) = tokio::time::timeout(timeout, f).await else {
            return false;
        };
        let Ok(Ok(())) = tokio::time::timeout(timeout, sock.write_all(&out)).await else {
            return false;
        };
        let mut buf = Vec::with_capacity(1024);
        let mut tmp = [0u8; 512];
        loop {
            if let Scan::Found { .. } = scan_head(&buf, &ParserLimits::default()) {
                break;
            }
            match tokio::time::timeout(timeout, sock.read(&mut tmp)).await {
                Ok(Ok(0)) | Err(_) => return false,
                Ok(Ok(n)) => buf.extend_from_slice(&tmp[..n]),
                Ok(Err(_)) => return false,
            }
        }
        match parse_response_head(&buf, &ParserLimits::default()) {
            Ok(head) => head.code < 400,
            Err(_) => false,
        }
    }
}

/// 探活任务句柄：`drop` 时请求停止。
#[derive(Debug)]
pub struct ProberHandle {
    stop: Arc<AtomicBool>,
    join: Option<JoinHandle<()>>,
}

impl ProberHandle {
    /// 立即停止后台任务（不等待退出）。
    pub fn stop(&self) {
        self.stop.store(true, Ordering::Release);
    }

    /// 是否已请求停止。
    pub fn stopped(&self) -> bool {
        self.stop.load(Ordering::Acquire)
    }
}

impl Drop for ProberHandle {
    fn drop(&mut self) {
        self.stop();
        if let Some(join) = self.join.take() {
            join.abort();
        }
    }
}

/// 把请求报体物化成字节。流式/文件式在 M3 之前必须显式失败。
/// 请求报体的**来源**（决定上行方式）。
enum Upload {
    /// 无报体。
    None,
    /// 已在内存里的完整字节（可重放：换上游时再送一遍）。
    Fixed(Vec<u8>),
    /// 流式（`Body::Stream`）：边收边转，上行用 chunked。
    /// 通道是**一次性**的（消费过就空了），所以用 `Option` 包住以便 `take` 走。
    Stream(Option<tokio::sync::mpsc::Receiver<xorevia_core::http::body::BodyChunk>>),
    /// 文件（`Body::File`）：按块读文件边读边转，上行用 chunked。
    File {
        path: std::sync::Arc<std::path::PathBuf>,
        start: u64,
        len: u64,
        /// `FileBody::prefix`（FLV 等合成头）：先于文件字节上行。
        prefix: bytes::Bytes,
    },
}

impl Upload {
    /// 是否**可重放**：失败后能不能换一台上游再送一遍。
    ///
    /// 无报体与固定字节都可以（再发一遍同样的内容）；流式与文件**不可以**——
    /// 报体已经被消费掉了，凭空造一份等于把"半个请求"发给上游。
    /// 所以这两种情况下不换台，直接报错。
    fn replayable(&self) -> bool {
        matches!(self, Upload::None | Upload::Fixed(_))
    }
}

/// 把请求报体分类：能整块拿就整块，不能就按流/文件走增量上行。
///
/// **不能**在这里把流或文件读成完整字节——那就是把 nginx 的
/// `proxy_request_buffering off` 悄悄改成 `on`，大上传会先把内存吃光。
fn classify_upload(req: &mut Request) -> Result<Upload, ProxyError> {
    match req.take_body() {
        Body::Empty => Ok(Upload::None),
        Body::Fixed(b) => Ok(Upload::Fixed(b.to_vec())),
        Body::Stream { rx } => Ok(Upload::Stream(Some(rx))),
        Body::File(f) => Ok(Upload::File {
            path: f.path.clone(),
            start: f.start,
            len: f.len,
            prefix: f.prefix.clone(),
        }),
    }
}

/// 上游响应 → 我方响应（整体缓冲版）。
///
/// 版本一律按 1.1 对外（1.0 上游的语义差异由分帧处理抹平），
/// 分帧声明由内核编码器按实际字节重新产出。
fn into_response(
    head: ResponseHead,
    data: Vec<u8>,
    is_head: bool,
    visibility: &crate::visibility::HeaderVisibility,
) -> Response {
    let mut headers = sanitize_upstream_response(&head.headers);
    // `proxy_hide_header` / `proxy_pass_header`：藏掉不该交给客户端的上游头
    headers = visibility.apply(&headers);
    if is_head {
        // HEAD 必须带回"同一次 GET 会有的 Content-Length"（框架的硬不变量）
        if let Some(n) = head.headers.content_length() {
            headers.insert("content-length", n);
        }
    }
    response_with(head, headers, Body::fixed(data))
}

/// 上游响应 → 我方响应（逐块下行版）。
///
/// 注意 `HEAD` 不会走到这里：无报体的响应没有可流的东西，`wants_stream` 已排除。
fn streaming_response(
    head: ResponseHead,
    body: Body,
    visibility: &crate::visibility::HeaderVisibility,
) -> Response {
    let headers = sanitize_upstream_response(&head.headers);
    let headers = visibility.apply(&headers);
    response_with(head, headers, body)
}

fn response_with(head: ResponseHead, headers: HeaderMap, body: Body) -> Response {
    let mut builder = Response::builder()
        .status(head.status())
        .version(Version::Http11);
    for (name, value) in headers.iter() {
        builder = builder.header(name.clone(), value.to_vec());
    }
    builder.body(body)
}

/// 客户端地址的哈希键：IPv4 取前三段（nginx `ip_hash` 的 "class C" 口径，同 /24
/// 的客户端落到同一台上游），IPv6 取整个地址。
///
/// `::ffff:a.b.c.d` 先归一成 v4 —— 双栈监听下同一个客户端会以两种形态出现，
/// 不归一会让"同一来源"分到两台上游（与限流/审计里的同名缺陷同理）。
/// 没有对端信息时返回空串：按 `hash` 的既有语义落点固定，而不是随机重新分配。
fn client_hash_key(req: &Request) -> String {
    use std::net::IpAddr;

    let Some(peer) = req.extensions().get::<PeerInfo>() else {
        return String::new();
    };
    match xorevia_core::util::addr::normalize_mapped(peer.addr.ip()) {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            format!("{}.{}.{}", o[0], o[1], o[2])
        }
        IpAddr::V6(v6) => v6.to_string(),
    }
}

/// 读一次 socket 追加进 `buf`；返回 `false` 表示上游已关闭。
async fn read_into(
    sock: &mut Conn,
    buf: &mut Vec<u8>,
    timeout: Duration,
) -> Result<bool, ProxyError> {
    let mut tmp = [0u8; 8 * 1024];
    let read = tokio::time::timeout(timeout, sock.read(&mut tmp))
        .await
        .map_err(|_| ProxyError::Timeout("读上游超时".into()))?
        .map_err(|e| ProxyError::Connect(format!("读上游失败: {e}")))?;
    if read == 0 {
        return Ok(false);
    }
    buf.extend_from_slice(&tmp[..read]);
    Ok(true)
}

/// 把一段报体推给下游；下游断开时返回错误（搬运任务据此收工）。
async fn send_chunk(
    tx: &BodySender,
    bytes: Vec<u8>,
    budget: &mut BodyBudget,
) -> Result<(), ProxyError> {
    if bytes.is_empty() {
        return Ok(());
    }
    budget.charge(bytes.len())?;
    tx.send(Ok(Bytes::from(bytes)))
        .await
        .map_err(|_| ProxyError::Connect("下游已断开，停止搬运".into()))
}

/// chunked 逐块下行。
///
/// 复用解码器 `read_chunked`，靠"每轮之后把已消费前缀 drain 掉"把内存压在
/// 单块量级 —— 这正是流式的目的：不攒整个报体。
async fn pump_chunked(
    sock: &mut Conn,
    carry: &mut Vec<u8>,
    tx: &BodySender,
    timeout: Duration,
    max_chunk: usize,
    budget: &mut BodyBudget,
) -> Result<(), ProxyError> {
    let mut at = 0usize;
    let mut acc: Vec<u8> = Vec::new();
    loop {
        match read_chunked(carry, &mut at, &mut acc, max_chunk)? {
            ChunkProgress::Done => {
                let pending = std::mem::take(&mut acc);
                send_chunk(tx, pending, budget).await?;
                // 终止块之后还留着字节就说明上游多发了东西（成串的第二响应之类）：
                // 本任务不替它保管，`carry` 非空会让这条连接被丢弃而不是回池
                carry.drain(..at);
                return Ok(());
            }
            ChunkProgress::Need => {
                let ready = std::mem::take(&mut acc);
                send_chunk(tx, ready, budget).await?;
                if at > 0 {
                    carry.drain(..at);
                    at = 0;
                }
                if !read_into(sock, carry, timeout).await? {
                    return Err(ProxyError::BadResponse(
                        "上游 chunked 报体在终止块之前关闭".into(),
                    ));
                }
            }
        }
    }
}

/// `Content-Length` 定界的逐块下行。
async fn pump_length(
    sock: &mut Conn,
    carry: &mut Vec<u8>,
    tx: &BodySender,
    total: u64,
    timeout: Duration,
    budget: &mut BodyBudget,
) -> Result<(), ProxyError> {
    // 声明长度超限就不必再读一个字节，避免 1TB 的 CL 把任务钉在滴灌上。
    let total = checked_content_length(total, budget.max)?;
    let mut left = total;
    while left > 0 {
        let take = carry.len().min(left);
        if take > 0 {
            let part: Vec<u8> = carry.drain(..take).collect();
            send_chunk(tx, part, budget).await?;
            left -= take;
        }
        if left == 0 {
            break;
        }
        if !read_into(sock, carry, timeout).await? {
            return Err(ProxyError::BadResponse(format!(
                "上游报体被截断：还差 {left} 字节"
            )));
        }
    }
    Ok(())
}

/// 以连接关闭收尾的报体：读完为止（这种连接本来也不可能复用）。
async fn pump_until_eof(
    sock: &mut Conn,
    carry: &mut Vec<u8>,
    tx: &BodySender,
    timeout: Duration,
    budget: &mut BodyBudget,
) -> Result<(), ProxyError> {
    if !carry.is_empty() {
        let part = std::mem::take(carry);
        send_chunk(tx, part, budget).await?;
    }
    loop {
        if !read_into(sock, carry, timeout).await? {
            return Ok(());
        }
        let part = std::mem::take(carry);
        send_chunk(tx, part, budget).await?;
    }
}

#[cfg(test)]
mod audit_tests {
    use super::*;

    #[test]
    fn content_length_is_checked_before_platform_narrowing() {
        assert_eq!(checked_content_length(7, 16).expect("合法长度"), 7);
        assert!(matches!(
            checked_content_length(4_294_967_296, 16),
            Err(ProxyError::TooLarge(_))
        ));
        assert!(matches!(
            checked_content_length(u64::MAX, 16),
            Err(ProxyError::TooLarge(_))
        ));
    }

    #[test]
    fn pooled_connection_does_not_bypass_next_upstream_policy() {
        // 陈旧池化连接只返还 try 额度，不能绕过 off / timeout / 幂等闸门。
        assert!(!retry_after_pooled_failure(true, false, false, true, true, true));
        assert!(!retry_after_pooled_failure(true, true, false, true, true, false));
        assert!(!retry_after_pooled_failure(true, true, true, false, true, true));
        assert!(!retry_after_pooled_failure(true, true, false, true, false, true));
        assert!(retry_after_pooled_failure(true, true, false, true, true, true));
    }

    #[test]
    fn proxy_debug_redacts_sensitive_set_headers() {
        let headers = crate::set_header::SetHeaders::new()
            .set("authorization", "Bearer proxy-secret")
            .expect("合法头")
            .set("x-api-key", "api-secret")
            .expect("合法头");
        let policy = ProxyPolicy {
            set_headers: headers,
            ..ProxyPolicy::default()
        };
        let policy_debug = format!("{policy:?}");
        let proxy = Proxy::with(
            Origin::parse("http://127.0.0.1:9000").expect("合法上游"),
            policy,
        );
        for debug in [policy_debug, format!("{proxy:?}")] {
            assert!(!debug.contains("proxy-secret"), "Debug 泄露令牌: {debug}");
            assert!(!debug.contains("api-secret"), "Debug 泄露 API key: {debug}");
        }
    }
}

#[cfg(test)]
mod tests;
