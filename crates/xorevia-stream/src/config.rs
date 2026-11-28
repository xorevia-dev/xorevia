//! stream 配置模型（"代码即配置"）：一个 `StreamServer` 对应一个 `listen` 块。
//!
//! 不解析 nginx.conf：每个指令都是构建器方法，启动前 `validate()` 把非法组合
//! （UDP + TLS、SNI 路由未开 ssl_preread、空 upstream 等）一次性拒掉。
//!
//! 指令映射：
//!
//! | nginx | 这里 |
//! |---|---|
//! | `listen 127.0.0.1:12345` / `udp` | `StreamServer::new(addr)` / `.udp()` |
//! | `proxy_pass` | `.proxy_pass("host:port")` |
//! | `proxy_timeout` / `proxy_connect_timeout` / `proxy_buffer_size` | 同名方法 |
//! | `listen ... proxy_protocol` | `.proxy_protocol_in(true)` + `.proxy_protocol_trusted("...")?`（必须配可信段） |
//! | `proxy_protocol on`（上游） | `.proxy_protocol_out(ProxyProtocolVersion::V1/V2)` |
//! | `ssl_preread on` | `.ssl_preread(true)` |
//! | `map $ssl_preread_server_name ...` | `.sni_route("api.example.com", up)` / `"*.example.com"` |
//! | `ssl` + `ssl_certificate` | `.tls_terminate(StreamTlsConfig)` |
//! | `allow` / `deny` | `.allow("10.0.0.0/8")?` / `.deny("all")?` |
//! | `limit_conn` / `limit_req` | `.limit_conn(Arc::new(...))` / `.limit_req(Arc::new(...))` |
//! | `access_log` / `log_format` | `.access_log(StreamLog)` |

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use xorevia_acl::net::Cidr;
use xorevia_core::error::{AppError, Result};

use crate::access::AccessList;
use crate::limits::{StreamLimitConn, StreamLimitReq};
use crate::log::StreamLog;
use crate::proxy_protocol::ProxyProtocolVersion;
#[cfg(feature = "tls")]
use crate::tls::StreamTlsConfig;
use crate::upstream::Upstream;

/// SNI 匹配器。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SniMatcher {
    /// 精确主机名（比较时统一小写）
    Exact(String),
    /// `*.example.com`：匹配 `example.com` 本身及其子域
    WildcardSuffix(String),
}

impl SniMatcher {
    fn parse(pattern: &str) -> Result<SniMatcher> {
        let p = pattern.trim().to_ascii_lowercase();
        if p.is_empty() {
            return Err(AppError::Internal("SNI 路由模式为空".into()));
        }
        if let Some(suffix) = p.strip_prefix('*') {
            if !suffix.starts_with('.') || suffix.len() < 2 {
                return Err(AppError::Internal(format!(
                    "SNI 通配模式必须以 *. 开头（{pattern}）"
                )));
            }
            if suffix[1..].contains('*') {
                return Err(AppError::Internal(format!(
                    "SNI 模式只允许一个前导通配符（{pattern}）"
                )));
            }
            return Ok(SniMatcher::WildcardSuffix(suffix.to_string()));
        }
        if p.contains('*') {
            return Err(AppError::Internal(format!(
                "SNI 模式只允许一个前导通配符（{pattern}）"
            )));
        }
        Ok(SniMatcher::Exact(p))
    }

    pub fn matches(&self, sni: &str) -> bool {
        let name = sni.trim().to_ascii_lowercase();
        match self {
            SniMatcher::Exact(expected) => name.as_str() == expected.as_str(),
            SniMatcher::WildcardSuffix(suffix) => {
                // *.example.com 命中 example.com 本身与任意一级/多级子域
                name.ends_with(suffix.as_str()) || name.as_str() == &suffix[1..]
            }
        }
    }
}

/// 一条 SNI → upstream 路由。
#[derive(Clone, Debug)]
pub struct SniRoute {
    matcher: SniMatcher,
    upstream: Arc<Upstream>,
}

impl SniRoute {
    pub fn new(pattern: &str, upstream: Upstream) -> Result<SniRoute> {
        Ok(SniRoute {
            matcher: SniMatcher::parse(pattern)?,
            upstream: Arc::new(upstream),
        })
    }

    pub fn matcher(&self) -> &SniMatcher {
        &self.matcher
    }

    pub fn upstream(&self) -> &Arc<Upstream> {
        &self.upstream
    }
}

/// 一个 stream server（对应 nginx 的一个 `server { listen ...; }`）。
#[derive(Clone)]
pub struct StreamServer {
    pub(crate) listen: SocketAddr,
    pub(crate) udp: bool,
    pub(crate) proxy: Arc<Upstream>,
    pub(crate) sni_routes: Vec<SniRoute>,
    pub(crate) sni_default: Option<Arc<Upstream>>,
    pub(crate) proxy_timeout: Duration,
    pub(crate) proxy_connect_timeout: Duration,
    pub(crate) proxy_buffer_size: usize,
    /// 单监听 UDP 会话表上限（每会话 = 任务 + channel + 上游 socket + 64KB 级
    /// 缓冲，存活至 `proxy_timeout`）。默认 1024：约等于 1024 个 fd、数十 MB
    /// 缓冲的最坏占用——超过进程常规 fd 预算前先被这里截断。
    pub(crate) udp_max_sessions: usize,
    pub(crate) proxy_protocol_in: bool,
    /// 允许声明 PROXY 头的直连对端网段（nginx `set_real_ip_from` 同职责）。
    /// 只有 TCP 对端落在此列表才采信 PROXY 头里的源地址；缺省为空 = 不采信任何。
    pub(crate) proxy_protocol_trusted: Vec<Cidr>,
    pub(crate) proxy_protocol_out: Option<ProxyProtocolVersion>,
    pub(crate) ssl_preread: bool,
    pub(crate) ssl_handshake_timeout: Duration,
    pub(crate) preread_buffer_size: usize,
    pub(crate) preread_timeout: Duration,
    /// 入站 PROXY 头从首字节到完整解析的累计上限。
    pub(crate) proxy_protocol_timeout: Duration,
    #[cfg(feature = "tls")]
    pub(crate) tls: Option<Arc<StreamTlsConfig>>,
    pub(crate) access: AccessList,
    pub(crate) limit_conn: Option<Arc<StreamLimitConn>>,
    pub(crate) limit_req: Option<Arc<StreamLimitReq>>,
    pub(crate) access_log: Option<Arc<StreamLog>>,
    pub(crate) tz_offset_secs: i32,
}

impl StreamServer {
    /// `listen <addr>;`
    pub fn new(listen: SocketAddr) -> StreamServer {
        StreamServer {
            listen,
            udp: false,
            // 未显式 proxy_pass 时是空分组；validate 会报错，不会静默直连
            proxy: Arc::new(Upstream::new("proxy_pass")),
            sni_routes: Vec::new(),
            sni_default: None,
            proxy_timeout: Duration::from_secs(600),
            proxy_connect_timeout: Duration::from_secs(60),
            proxy_buffer_size: 16 * 1024,
            udp_max_sessions: 1024,
            proxy_protocol_in: false,
            proxy_protocol_trusted: Vec::new(),
            proxy_protocol_out: None,
            ssl_preread: false,
            ssl_handshake_timeout: Duration::from_secs(60),
            preread_buffer_size: 16 * 1024,
            preread_timeout: Duration::from_secs(30),
            proxy_protocol_timeout: Duration::from_secs(10),
            #[cfg(feature = "tls")]
            tls: None,
            access: AccessList::new(),
            limit_conn: None,
            limit_req: None,
            access_log: None,
            tz_offset_secs: 0,
        }
    }

    /// `listen ... udp;`
    pub fn udp(mut self) -> StreamServer {
        self.udp = true;
        self
    }

    /// `proxy_pass 127.0.0.1:9000;`
    pub fn proxy_pass(mut self, addr: impl Into<String>) -> StreamServer {
        self.proxy = Arc::new(Upstream::single(addr));
        self
    }

    /// `proxy_pass <上游分组>;`
    pub fn proxy_pass_upstream(mut self, upstream: Upstream) -> StreamServer {
        self.proxy = Arc::new(upstream);
        self
    }

    /// `proxy_timeout 10m;`（默认 600s，与 nginx 一致）
    pub fn proxy_timeout(mut self, timeout: Duration) -> StreamServer {
        self.proxy_timeout = timeout;
        self
    }

    /// `proxy_connect_timeout 60s;`
    pub fn proxy_connect_timeout(mut self, timeout: Duration) -> StreamServer {
        self.proxy_connect_timeout = timeout;
        self
    }

    /// `proxy_buffer_size 16k;`
    pub fn proxy_buffer_size(mut self, bytes: usize) -> StreamServer {
        self.proxy_buffer_size = bytes;
        self
    }

    /// UDP 会话表上限（每监听，默认 1024）。
    ///
    /// nginx 无对应指令——nginx 的 UDP 会话同样无显式上限，靠进程 fd 配额兜底；
    /// 这里做成显式护栏：UDP 源地址可伪造，每个伪造源都会创建一个会话
    /// （任务 + channel + 上游 socket，存活至 `proxy_timeout`），不封顶时
    /// 伪造源流量就能把 fd 与内存耗尽。表满后新源的包直接丢弃（记 503 日志行），
    /// 既有会话不受影响。
    pub fn udp_max_sessions(mut self, max: usize) -> StreamServer {
        self.udp_max_sessions = max;
        self
    }

    /// `listen ... proxy_protocol;` —— 入站先读 PROXY 头。
    pub fn proxy_protocol_in(mut self, enabled: bool) -> StreamServer {
        self.proxy_protocol_in = enabled;
        self
    }

    /// 声明哪些直连对端允许发送 PROXY 头（可多次调用，累加网段）。
    ///
    /// 对应 nginx `set_real_ip_from`：只有 TCP 对端 IP 落在这些网段内，
    /// PROXY 头里的源地址才被采信；其余来源即使发了合法 PROXY 头也不采信
    /// （按普通连接处理，源仍是直连对端）。开启 `proxy_protocol_in` 而未配
    /// 任何可信段时，`validate()` 会报启动期错误——不允许"谁都能声明源 IP"。
    pub fn proxy_protocol_trusted(mut self, cidr: &str) -> Result<StreamServer> {
        let parsed = Cidr::parse(cidr.trim()).map_err(|e| {
            AppError::Internal(format!("非法 proxy_protocol 可信网段 {cidr:?}: {e}"))
        })?;
        self.proxy_protocol_trusted.push(parsed);
        Ok(self)
    }

    /// `proxy_protocol on;` —— 出站给上游发 PROXY 头。
    pub fn proxy_protocol_out(mut self, version: ProxyProtocolVersion) -> StreamServer {
        self.proxy_protocol_out = Some(version);
        self
    }

    /// `ssl_preread on;`
    pub fn ssl_preread(mut self, enabled: bool) -> StreamServer {
        self.ssl_preread = enabled;
        self
    }

    /// `ssl_handshake_timeout 60s;`（TLS 终结握手上限）
    pub fn ssl_handshake_timeout(mut self, timeout: Duration) -> StreamServer {
        self.ssl_handshake_timeout = timeout;
        self
    }

    /// `preread_buffer_size 16k;`（ssl_preread 最多缓存多少字节）
    pub fn preread_buffer_size(mut self, bytes: usize) -> StreamServer {
        self.preread_buffer_size = bytes;
        self
    }

    /// `preread_timeout 30s;`（ClientHello 解析的累计上限）
    pub fn preread_timeout(mut self, timeout: Duration) -> StreamServer {
        self.preread_timeout = timeout;
        self
    }

    /// 入站 PROXY 头解析的累计超时（默认 10s）。
    pub fn proxy_protocol_timeout(mut self, timeout: Duration) -> StreamServer {
        self.proxy_protocol_timeout = timeout;
        self
    }

    /// SNI 分流：`map $ssl_preread_server_name $backend` 的代码化。
    pub fn sni_route(mut self, pattern: &str, upstream: Upstream) -> Result<StreamServer> {
        self.sni_routes.push(SniRoute::new(pattern, upstream)?);
        Ok(self)
    }

    /// 没有任何 SNI 路由命中时的默认 upstream。
    pub fn sni_default(mut self, upstream: Upstream) -> StreamServer {
        self.sni_default = Some(Arc::new(upstream));
        self
    }

    /// `ssl on; ssl_certificate ...;`（需要 `tls` feature）。
    #[cfg(feature = "tls")]
    pub fn tls_terminate(mut self, config: StreamTlsConfig) -> StreamServer {
        self.tls = Some(Arc::new(config));
        self
    }

    /// `allow <cidr|all>;`
    pub fn allow(mut self, scope: &str) -> Result<StreamServer> {
        self.access = self.access.allow(scope)?;
        Ok(self)
    }

    /// `deny <cidr|all>;`
    pub fn deny(mut self, scope: &str) -> Result<StreamServer> {
        self.access = self.access.deny(scope)?;
        Ok(self)
    }

    /// 直接给一张已拼好的访问表。
    pub fn access_list(mut self, list: AccessList) -> StreamServer {
        self.access = list;
        self
    }

    /// `limit_conn addr N;`（共享同一个计数区）
    pub fn limit_conn(mut self, limit: Arc<StreamLimitConn>) -> StreamServer {
        self.limit_conn = Some(limit);
        self
    }

    /// 便捷写法：新开一个每 IP 限连。
    pub fn limit_conn_per_ip(self, limit: usize) -> StreamServer {
        self.limit_conn(Arc::new(StreamLimitConn::per_ip(limit)))
    }

    /// `limit_req zone=... burst=...;`（共享同一个漏桶区）
    pub fn limit_req(mut self, limit: Arc<StreamLimitReq>) -> StreamServer {
        self.limit_req = Some(limit);
        self
    }

    /// 便捷写法：新开一个每 IP 限速。
    pub fn limit_req_rate(self, rate_per_sec: f64, burst: u32) -> StreamServer {
        self.limit_req(Arc::new(StreamLimitReq::new(rate_per_sec, burst)))
    }

    /// `access_log <path> <format>;`（由调用方先编译格式/打开文件）
    pub fn access_log(mut self, log: StreamLog) -> StreamServer {
        self.access_log = Some(Arc::new(log));
        self
    }

    /// `$time_local` 的时区偏移（秒）；默认 UTC。
    pub fn timezone_offset(mut self, seconds: i32) -> StreamServer {
        self.tz_offset_secs = seconds;
        self
    }

    pub fn listen(&self) -> SocketAddr {
        self.listen
    }

    pub fn is_udp(&self) -> bool {
        self.udp
    }

    /// 按 SNI 选上游；未命中走默认。
    pub fn upstream_for(&self, sni: Option<&str>) -> Arc<Upstream> {
        if let Some(sni) = sni
            && let Some(route) = self.sni_routes.iter().find(|r| r.matcher.matches(sni))
        {
            return route.upstream.clone();
        }
        self.sni_default
            .clone()
            .unwrap_or_else(|| self.proxy.clone())
    }

    pub fn access(&self) -> &AccessList {
        &self.access
    }

    /// 启动前校验；把所有能静态发现的非法组合一次性报出来。
    pub fn validate(&self) -> Result<()> {
        if self.proxy_timeout.is_zero() {
            return Err(AppError::Internal("proxy_timeout 不能为 0".into()));
        }
        if self.proxy_connect_timeout.is_zero() {
            return Err(AppError::Internal("proxy_connect_timeout 不能为 0".into()));
        }
        if self.proxy_buffer_size < 1024 {
            return Err(AppError::Internal(
                "proxy_buffer_size 不得小于 1k（与 nginx 的缓冲下限对齐）".into(),
            ));
        }
        if self.preread_buffer_size < 1024 {
            return Err(AppError::Internal("preread_buffer_size 不得小于 1k".into()));
        }
        if self.ssl_handshake_timeout.is_zero() {
            return Err(AppError::Internal("ssl_handshake_timeout 不能为 0".into()));
        }
        if self.preread_timeout.is_zero() {
            return Err(AppError::Internal("preread_timeout 不能为 0".into()));
        }
        if self.proxy_protocol_timeout.is_zero() {
            return Err(AppError::Internal("proxy_protocol_timeout 不能为 0".into()));
        }
        // 安全边界：开启 PROXY 入站却没配可信段 = 任何人都能声明源 IP，
        // 可绕过 access / limit_conn / limit_req。启动期直接拒绝。
        if self.proxy_protocol_in && self.proxy_protocol_trusted.is_empty() {
            return Err(AppError::Internal(
                "proxy_protocol_in 已开启但无 proxy_protocol_trusted 可信网段：\
                  refuse to start（必须显式声明允许谁发送 PROXY 头）"
                    .into(),
            ));
        }
        self.proxy.validation()?;
        for route in &self.sni_routes {
            route.upstream.validation()?;
        }
        if let Some(default) = &self.sni_default {
            default.validation()?;
        }
        if !self.sni_routes.is_empty() && !self.ssl_preread {
            return Err(AppError::Internal(
                "配置了 SNI 路由但没有 ssl_preread：SNI 根本读不到".into(),
            ));
        }
        if self.udp {
            if self.ssl_preread {
                return Err(AppError::Internal(
                    "UDP 不支持 ssl_preread（stream 不支持 DTLS）".into(),
                ));
            }
            if self.proxy_protocol_in {
                return Err(AppError::Internal(
                    "UDP 不支持 listen proxy_protocol".into(),
                ));
            }
            if self.proxy_protocol_out.is_some() {
                return Err(AppError::Internal("UDP 不支持出站 proxy_protocol".into()));
            }
            #[cfg(feature = "tls")]
            if self.tls.is_some() {
                return Err(AppError::Internal("UDP 不支持 TLS 终结".into()));
            }
            if !self.sni_routes.is_empty() {
                return Err(AppError::Internal("UDP 不支持 SNI 路由".into()));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn server() -> StreamServer {
        let listen: SocketAddr = "127.0.0.1:12345".parse().unwrap();
        StreamServer::new(listen).proxy_pass("127.0.0.1:9000")
    }

    #[test]
    fn defaults_match_nginx() {
        let s = server();
        assert_eq!(s.proxy_timeout, Duration::from_secs(600));
        assert_eq!(s.proxy_connect_timeout, Duration::from_secs(60));
        assert_eq!(s.proxy_buffer_size, 16 * 1024);
        // nginx 无对应指令（靠进程 fd 配额兜底），默认值是本 crate 的护栏口径
        assert_eq!(s.udp_max_sessions, 1024);
        assert!(s.validate().is_ok());
        assert_eq!(server().udp_max_sessions(8).udp_max_sessions, 8);
    }

    #[test]
    fn missing_proxy_pass_is_rejected() {
        let listen: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let s = StreamServer::new(listen);
        assert!(s.validate().is_err());
    }

    #[test]
    fn proxy_protocol_in_requires_trusted_cidrs() {
        // 开启 PROXY 入站但没配可信段：启动期拒绝（谁都能声明源 IP）
        let s = server().proxy_protocol_in(true);
        assert!(s.validate().is_err(), "无 trusted 必须 refuse to start");
        // 配了可信段就可用
        let s = server()
            .proxy_protocol_in(true)
            .proxy_protocol_trusted("10.0.0.0/8")
            .unwrap();
        assert!(s.validate().is_ok());
        // 非法 CIDR 在 builder 阶段拒绝
        assert!(server().proxy_protocol_trusted("not-a-cidr").is_err());
    }

    #[test]
    fn udp_rejects_tls_only_features() {
        let s = server().udp().ssl_preread(true);
        assert!(s.validate().is_err());
        let s = server().udp().proxy_protocol_in(true);
        assert!(s.validate().is_err());
    }

    #[test]
    fn sni_route_requires_ssl_preread() {
        let s = server()
            .sni_route("api.example.com", Upstream::single("127.0.0.1:1"))
            .unwrap();
        assert!(s.validate().is_err(), "没开 ssl_preread 必须报错");
        let s = s.ssl_preread(true);
        assert!(s.validate().is_ok());
    }

    #[test]
    fn sni_exact_and_wildcard_matching() {
        let exact = server()
            .ssl_preread(true)
            .sni_route("API.example.com", Upstream::single("10.0.0.1:1"))
            .unwrap()
            .sni_route("*.corp.example", Upstream::single("10.0.0.2:1"))
            .unwrap()
            .sni_default(Upstream::single("10.0.0.3:1"));
        assert_eq!(
            exact.upstream_for(Some("api.example.com")).servers()[0].address(),
            "10.0.0.1:1",
            "精确匹配必须大小写不敏感"
        );
        assert_eq!(
            exact.upstream_for(Some("a.corp.example")).servers()[0].address(),
            "10.0.0.2:1"
        );
        assert_eq!(
            exact.upstream_for(Some("corp.example")).servers()[0].address(),
            "10.0.0.2:1",
            "*.corp.example 也命中 apex"
        );
        assert_eq!(
            exact.upstream_for(Some("other.example")).servers()[0].address(),
            "10.0.0.3:1"
        );
        assert_eq!(
            exact.upstream_for(None).servers()[0].address(),
            "10.0.0.3:1"
        );
    }

    #[test]
    fn bad_sni_patterns_are_rejected() {
        let s = server();
        assert!(
            s.clone()
                .sni_route("api.*.example", Upstream::single("127.0.0.1:1"))
                .is_err()
        );
        assert!(
            s.sni_route("*.example.*", Upstream::single("127.0.0.1:1"))
                .is_err()
        );
    }

    #[test]
    fn zero_timeouts_and_tiny_buffers_are_rejected() {
        assert!(server().proxy_timeout(Duration::ZERO).validate().is_err());
        assert!(
            server()
                .proxy_connect_timeout(Duration::ZERO)
                .validate()
                .is_err()
        );
        assert!(server().proxy_buffer_size(512).validate().is_err());
    }

    #[test]
    fn access_rules_are_ordered() {
        let s = server()
            .deny("10.0.0.0/8")
            .unwrap()
            .allow("10.1.0.0/16")
            .unwrap();
        assert_eq!(
            s.access().check("10.1.2.3".parse().unwrap()),
            crate::access::AccessAction::Deny
        );
    }
}
