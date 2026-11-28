//! 服务端配置：全部字段代码化（框架不提供配置文件）。

use std::time::Duration;

use xorevia_acl::net::Cidr;

/// 默认读缓冲容量（同时也是头部+小报体的预读量）。
pub const DEFAULT_READ_BUF: usize = 8 * 1024;

/// 单连接默认最多服务 1000 个请求（与 nginx `keepalive_requests` 默认值对齐）。
pub const DEFAULT_MAX_KEEPALIVE_REQUESTS: usize = 1000;

/// 服务器配置。
///
/// 通过 `Server::config()` 或 `App::configure(|c| ...)` 在 `main.rs` 中修改，
/// 所有字段都有保守默认值，压测场景通常只需要调 `worker_threads` 与 `backlog`。
#[derive(Clone, Debug)]
pub struct ServerConfig {
    /// tokio 工作线程数。默认 `available_parallelism`。
    pub worker_threads: usize,
    /// 监听套接字数量（仅 Unix 且启用 `reuseport` feature 时可用）。
    ///
    /// 大于 1 而平台/编译不支持时会在**绑定阶段直接报错**：静默绑一个套接字
    /// 等于让调用方以为 accept 并行度已经扩上去了。
    pub listeners: usize,
    /// `listen` backlog。
    ///
    /// 每条绑定路径都会真正下发（`socket2::Socket::listen`，Windows/Unix 同一套代码）；
    /// 实际队列长度还会被内核 `somaxconn` 再截一次，那不是本字段没生效。
    pub backlog: u32,
    /// IPv6 监听是否同时接受 IPv4（nginx `listen [::]:80 ipv6only=off`）。
    ///
    /// 默认 **关**（nginx `ipv6only=on` 的默认）：绑 `IPv6` 地址时显式下发
    /// `IPV6_V6ONLY = 1`。显式下发而不是"跟随内核默认"，是因为能否同收 v4
    /// 原本取决于各系统的 `net.ipv6.bindv6only` / 等价开关（Linux 默认可、
    /// Windows 默认不可）——同一份配置在两个平台上行为不同，就是假配置。
    /// 设为 `true` 时下发 `IPV6_V6ONLY = 0`，v4 客户端表现为 `::ffff:a.b.c.d`
    /// （对端还原归一化由内核/消费方统一处理）。
    pub dual_stack: bool,
    /// 单连接读缓冲初始容量。
    pub read_buf_capacity: usize,
    /// 请求头部总字节上限（超出 431）。
    pub max_head_bytes: usize,
    /// 请求头部行数上限（超出 431）。
    pub max_headers: usize,
    /// 单行头部字节上限。
    pub max_line_bytes: usize,
    /// 请求 URI 字节上限（超出 414）。
    pub max_uri_bytes: usize,
    /// 请求报体字节上限（超出 413）。
    pub max_body_bytes: usize,
    /// 单次读超时：**只约束"已经开始收的那个请求"**（头部未收齐、报体读取），
    /// keep-alive 空闲期不算在内，见 [`ServerConfig::keepalive_idle`]。
    pub read_timeout: Duration,
    /// 整个**请求头部阶段**的累计上限（从本轮头部开始收起算，单位秒）。
    ///
    /// `read_timeout` 是"每次 read 的窗口"，每收到一个字节就重新计时：客户端
    /// 每隔 `read_timeout/2` 发 1 字节、永远不发 `\r\n\r\n`，就能把一条连接
    /// 钉住 `max_head_bytes × read_timeout`（默认口径下约 11 天），而
    /// `max_concurrency` 在头部解析完成前根本不生效。本字段给头部阶段一个
    /// 不随单字节刷新的总 deadline，超时与半截请求一样回 408 并关闭。
    /// 空闲 keep-alive 不受它约束，仍只由 `keepalive_idle` 决定。
    pub header_timeout: Duration,
    /// 单次写超时。
    pub write_timeout: Duration,
    /// keep-alive 空闲超时（等待下一个请求**首字节**的最长时间，无新请求则静默关闭）。
    ///
    /// 与 `read_timeout` 各管一段、互不钳制：空闲期由本字段单独决定（首字节一到就换回
    /// `read_timeout` 预算），因此调大它不再需要同时把 `read_timeout` 也抬高。
    pub keepalive_idle: Duration,
    /// 单连接最多服务多少个请求，达到后**最后一条响应带 `Connection: close` 并干净收尾**。
    ///
    /// 默认 `1000`（与 nginx 的 `keepalive_requests` 默认值一致）：足够让长连接客户端
    /// 跑完一整轮页面/会话而几乎不重连，又能周期性回收 tokio 任务与读缓冲——
    /// 没有上限就等于允许单个客户端把一条任务永久钉死。
    pub max_keepalive_requests: usize,
    /// 并发连接上限，超出直接拒绝（保护 fd 与内存）。
    pub max_connections: usize,
    /// 优雅关闭时等待在途请求完成的最长时间。
    pub shutdown_timeout: Duration,
    /// 是否信任 `X-Forwarded-For`/`X-Forwarded-Proto`（仅在可信反代之后开启）。
    pub trust_proxy: bool,
    /// 连接开头是否有 PROXY protocol 头（nginx `listen ... proxy_protocol`）。
    ///
    /// 开启即表示"入口一定会加这一段"：**来自可信网段**的对端缺失或发了非法头，
    /// 一律 **400 并关闭**，绝不退回 socket 对端——否则任何直连客户端都能伪装成
    /// 任意源 IP，基于源地址的 ACL / 限流 / 审计会一起失效。
    ///
    /// 谁会得到"必须带 PROXY 头"的待遇由 [`ServerConfig::proxy_protocol_trusted`]
    /// 决定：不在名单里的直连对端**不读**这段头，按普通连接处理（源 = socket 对端）。
    /// 开启本项却一个可信段都没配，会在**绑定阶段直接报错**——缺省即拒绝，
    /// 与 `xorevia-stream` 的 `proxy_protocol_in` 同一口径。
    ///
    /// 限制：只在**明文**监听上生效。TLS 监听要在握手**之前**剥掉这段头，
    /// 而握手发生在 accept 路径（`xorevia-tls`）里，目前没有接上（见 agent/13）。
    pub proxy_protocol: bool,
    /// 允许发送 PROXY 头的直连对端网段（nginx `set_real_ip_from` 的同职责开关）。
    ///
    /// 空 = 谁也不信（此时 `proxy_protocol` 开启即启动报错）。填法见
    /// [`ServerConfig::with_proxy_protocol_trusted`]：`"10.0.0.0/8"`、`"192.0.2.7"`。
    /// 判定对象是**socket 对端**，不是头里自称的地址。
    pub proxy_protocol_trusted: Vec<Cidr>,
    /// `Server` 响应头，`None` 表示不写。
    pub server_header: Option<String>,
    /// nginx `server_name`（服务块名，首个名字）：`$server_name` 的取值。
    /// `None` 表示未配置（变量渲染为空串）。
    pub server_name: Option<String>,
    /// 是否接受 HTTP/2（默认 **关闭**，与 nginx 需要显式 `http2 on` / `listen ... http2` 一致）。
    ///
    /// 打开后：
    /// - 明文端点接受 **h2c**：连接前言（prior knowledge）与 `Upgrade: h2c` 两种入口；
    /// - TLS 端点在 ALPN 协商到 `h2` 时交给 `xorevia-h2`（需 `TlsConfig::alpn(Alpn::Http11AndH2)`
    ///   或 `Alpn::H2` 宣告 h2，二者缺一客户端不会谈成 h2）。
    ///
    /// 编译期还需 `h2` feature；未编译时握手谈成 h2 的连接会被明确关闭并记日志，
    /// 不会用 HTTP/1.1 报文去答复 h2 客户端。
    pub http2: bool,
    /// 是否在该端点的 UDP 端口上接受 HTTP/3（QUIC）。
    ///
    /// 与 [`ServerConfig::http2`] 的取向一致：默认关闭，必须显式打开。打开后：
    /// - 每个 TLS 监听端点会在**同一端口**上额外绑定一个 UDP 套接字（QUIC 的惯例，
    ///   对应 nginx `listen ... quic`）；
    /// - 明文端点不会绑定 UDP：QUIC 强制 TLS 1.3，没有 h3c 这种形态；
    /// - 编译期需 `h3` feature（它蕴含 `tls`），且 [`ServerConfig::alt_svc`] 已设置，
    ///   否则客户端不知道 UDP 端口的存在。
    ///
    /// 证书/ALPN 来自 [`xorevia_tls::TlsAcceptor::quic_config`]（ALPN 收窄为 `h3`），
    /// 因此 ALPN 上同时宣告 h2 与 h3 不会串台。
    pub http3: bool,
    /// `Alt-Svc` 响应头值（`None` = 不注入）。
    ///
    /// 只在 TLS 连接上注入：明文上宣告 `h3` 既不会被浏览器采用，也会让中间设备
    /// 误以为该源站支持 UDP。值形如 `h3=":443"; ma=86400`，由
    /// [`ServerConfig::with_http3`] 按端口生成。
    pub alt_svc: Option<String>,
    /// 对新建 QUIC 连接的 Initial 回 Retry 包（nginx `quic_retry`，默认 **关**）。
    ///
    /// Retry 用一次性 HMAC 令牌把"验证发起方地址"的成本挪给客户端，抗源地址
    /// 伪造的放大攻击（RFC 9000 §8.1.2）。默认与 nginx 一致关闭：多一次往返
    /// 换来的保护只在公网 QUIC 端点上才值得。编译期需 `h3` feature；
    /// 未编译时开启它没有宿主实现——`http3::listen` 不存在，等于假开关。
    pub quic_retry: bool,
    /// 服务标识（统一的服务名）：`Server` 头的名字部分、`/api/info` 的 `service` 字段、
    /// 业务侧 `X-Powered-By` 都读它；线程名用 [`Runtime::thread_prefix`](crate::Runtime::thread_prefix) 单独设。
    ///
    /// 默认 `"xorevia"`。改它请用 [`ServerConfig::set_service`] / [`ServerConfig::with_service`]，
    /// 它们会同步刷新已开启的 `server_header`，避免"服务名与 Server 头不一致"。
    pub service_name: String,
}

impl Default for ServerConfig {
    fn default() -> ServerConfig {
        ServerConfig {
            worker_threads: default_worker_threads(),
            listeners: 1,
            backlog: 1024,
            dual_stack: false,
            read_buf_capacity: DEFAULT_READ_BUF,
            max_head_bytes: 32 * 1024,
            max_headers: 128,
            max_line_bytes: 16 * 1024,
            max_uri_bytes: 12 * 1024,
            max_body_bytes: 2 * 1024 * 1024,
            read_timeout: Duration::from_secs(30),
            header_timeout: Duration::from_secs(30),
            write_timeout: Duration::from_secs(30),
            keepalive_idle: Duration::from_secs(65),
            max_keepalive_requests: DEFAULT_MAX_KEEPALIVE_REQUESTS,
            max_connections: 100_000,
            shutdown_timeout: Duration::from_secs(15),
            trust_proxy: false,
            proxy_protocol: false,
            proxy_protocol_trusted: Vec::new(),
            service_name: "xorevia".into(),
            server_header: Some(format!("xorevia/{}", env!("CARGO_PKG_VERSION"))),
            server_name: None,
            http2: false,
            http3: false,
            alt_svc: None,
            quic_retry: false,
        }
    }
}

impl ServerConfig {
    /// 解析器上限视图。
    pub(crate) fn parser_limits(&self) -> xorevia_core::http::parser::ParserLimits {
        xorevia_core::http::parser::ParserLimits {
            max_head_bytes: self.max_head_bytes,
            max_headers: self.max_headers,
            max_line_bytes: self.max_line_bytes,
            max_uri_bytes: self.max_uri_bytes,
        }
    }

    /// 依据 CPU 数给出合理的工作线程数（至少 2，保证 accept 不被饿死）。
    pub fn with_workers(mut self, n: usize) -> ServerConfig {
        self.worker_threads = n.max(2);
        self
    }

    /// 链式设置监听数量。
    pub fn with_listeners(mut self, n: usize) -> ServerConfig {
        self.listeners = n.max(1);
        self
    }

    /// 链式设置 IPv6 监听是否同收 IPv4（nginx `ipv6only=off`）。
    ///
    /// 只影响绑到 IPv6 地址的监听；默认关 = 显式 `IPV6_V6ONLY = 1`。
    /// 语义与取值见 [`ServerConfig::dual_stack`]。
    pub fn with_dual_stack(mut self, yes: bool) -> ServerConfig {
        self.dual_stack = yes;
        self
    }

    /// 设置单连接请求数上限。
    ///
    /// 钳到最小 1：设成 0 的语义是"每个响应都关连接"，那属于把 keep-alive 整个关掉，
    /// 不该由这个字段悄悄承担（调用方想要这个效果请直接下发 `Connection: close`）。
    /// 开启 PROXY protocol 解析（nginx `listen ... proxy_protocol`，默认关）。
    pub fn with_proxy_protocol(mut self, yes: bool) -> ServerConfig {
        self.proxy_protocol = yes;
        self
    }

    /// 声明"允许哪个对端发送 PROXY 头"（nginx `set_real_ip_from`，可重复调用累加）。
    ///
    /// 不配任何可信段就打开 [`ServerConfig::proxy_protocol`]，启动会直接报错：
    /// 一个都不信是安全的默认值，但"开了却不配"意味着配置意图不完整，宁可吵。
    pub fn add_proxy_protocol_trusted(&mut self, cidr: &str) -> Result<(), String> {
        let parsed = Cidr::parse(cidr.trim())
            .map_err(|e| format!("proxy_protocol_trusted = {cidr:?} 不是合法网段：{e}"))?;
        self.proxy_protocol_trusted.push(parsed);
        Ok(())
    }

    /// [`ServerConfig::add_proxy_protocol_trusted`] 的链式形态（`ServerConfig::new()` 之后用）。
    pub fn with_proxy_protocol_trusted(mut self, cidr: &str) -> Result<ServerConfig, String> {
        self.add_proxy_protocol_trusted(cidr)?;
        Ok(self)
    }

    /// 启动期自检：与 `listen` / `reuseport` 那几项同一条原则——配置说的和实际做的
    /// 不一致就在这里失败，绝不静默降级。目前只挡一件事：
    /// 开了 `proxy_protocol` 却没声明可信网段（= 任何人都能自称任意源 IP）。
    pub fn validate(&self) -> Result<(), String> {
        if self.proxy_protocol && self.proxy_protocol_trusted.is_empty() {
            return Err(
                "proxy_protocol 已开启但 proxy_protocol_trusted 为空：\
                 任何直连客户端都能用一行 `PROXY TCP4 <任意地址> ...` 声明源 IP，\
                 从而绕过 ACL / 限流 / 审计。请显式声明允许谁发送 PROXY 头\
                 （例如 with_proxy_protocol_trusted(\"10.0.0.0/8\")）"
                    .into(),
            );
        }
        Ok(())
    }

    pub fn with_max_keepalive_requests(mut self, n: usize) -> ServerConfig {
        self.max_keepalive_requests = n.max(1);
        self
    }

    /// 设置服务标识（就地版本）：空串按默认 `xorevia` 处理，
    /// 并把已开启的 `server_header` 同步刷成 `<name>/<版本>`；`server_header` 为 `None` 时保持不发。
    pub fn set_service(&mut self, name: impl Into<String>) {
        let raw = name.into();
        let clean: String = raw
            .chars()
            // 头部值不允许空格与控制字符，其它字符原样保留
            .filter(|c| !c.is_whitespace() && !c.is_control())
            .collect();
        self.service_name = if clean.is_empty() {
            "xorevia".into()
        } else {
            clean
        };
        if self.server_header.is_some() {
            self.server_header = Some(format!(
                "{}/{}",
                self.service_name,
                env!("CARGO_PKG_VERSION")
            ));
        }
    }

    /// 链式设置服务标识，语义同 [`ServerConfig::set_service`]。
    pub fn with_service(mut self, name: impl Into<String>) -> ServerConfig {
        self.set_service(name);
        self
    }

    /// 设置报体上限。
    pub fn with_max_body(mut self, bytes: usize) -> ServerConfig {
        self.max_body_bytes = bytes;
        self
    }

    /// 开启代理头信任。
    pub fn trusting_proxy(mut self) -> ServerConfig {
        self.trust_proxy = true;
        self
    }

    /// 开启/关闭 HTTP/2（见 [`ServerConfig::http2`]）。
    pub fn with_http2(mut self, on: bool) -> ServerConfig {
        self.http2 = on;
        self
    }

    /// 开启/关闭 HTTP/3（见 [`ServerConfig::http3`]）。
    ///
    /// 打开时同步生成 `Alt-Svc`（`h3=":<udp_port>"; ma=86400`）；关闭时清掉它，
    /// 避免把一个并不存在的 UDP 端点继续宣告给客户端。
    pub fn with_http3(mut self, on: bool, udp_port: u16) -> ServerConfig {
        self.http3 = on;
        self.alt_svc = on.then(|| format!("h3=\":{udp_port}\"; ma=86400"));
        self
    }

    /// 只设置 `Alt-Svc` 值（例如端口由前置负载均衡终结时自定义）。
    pub fn with_alt_svc(mut self, value: Option<String>) -> ServerConfig {
        self.alt_svc = value;
        self
    }

    /// 链式设置是否对新建 QUIC 连接回 Retry（nginx `quic_retry`，默认关）。
    ///
    /// 语义与限制见 [`ServerConfig::quic_retry`]；只在 `http3` 已开启的端点上生效。
    pub fn with_quic_retry(mut self, yes: bool) -> ServerConfig {
        self.quic_retry = yes;
        self
    }
}

fn default_worker_threads() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(2)
        .max(2)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_conservative() {
        let c = ServerConfig::default();
        assert!(c.worker_threads >= 2);
        assert!(c.max_body_bytes >= 1024);
        // 空闲期与半截请求各管一段：默认值必须让 `keepalive_idle` 大于 `read_timeout`，
        // 否则"上游 LB 60s 空闲"这类场景仍需把 read_timeout 一起抬高（历史 bug 的根因）
        assert!(c.keepalive_idle > c.read_timeout);
        assert!(c.server_header.unwrap().starts_with("xorevia/"));
        // 监听参数有可接受的保守默认：backlog 与单连接请求上限都必须是非零真实值
        assert!(c.backlog >= 128, "backlog 默认必须高于系统裸绑定量级");
        assert_eq!(c.max_keepalive_requests, DEFAULT_MAX_KEEPALIVE_REQUESTS);
        assert!(
            c.max_keepalive_requests >= 100,
            "上限太小会让长连接反复重连"
        );
    }

    #[test]
    fn builders_floor_at_safe_values() {
        let c = ServerConfig::default()
            .with_workers(0)
            .with_listeners(0)
            .with_max_keepalive_requests(0);
        assert_eq!(c.worker_threads, 2);
        assert_eq!(c.listeners, 1);
        // 0 会被解释成"关掉 keep-alive"，不是本字段的语义，必须钳到 1
        assert_eq!(c.max_keepalive_requests, 1);

        let cap = ServerConfig::default().with_max_keepalive_requests(7);
        assert_eq!(cap.max_keepalive_requests, 7);
    }

    /// 第九轮 T-3：开了 PROXY 头却一个可信网段都没配 = 任何人自称任意源 IP。
    /// 这条在绑定阶段直接失败（与 `listeners > 1` 同一原则），绝不记 warning 后照跑。
    #[test]
    fn proxy_protocol_requires_a_trusted_network() {
        let mut c = ServerConfig::default().with_proxy_protocol(true);
        let err = c.validate().expect_err("没有可信段必须拒绝启动");
        assert!(err.contains("proxy_protocol_trusted"), "{err}");

        // 配上之后通过，且判定对象是"谁发头"这张表本身
        c.add_proxy_protocol_trusted("10.0.0.0/8").unwrap();
        assert!(c.validate().is_ok());
        assert!(c.proxy_protocol_trusted.iter().any(|n| n.contains("10.1.2.3".parse().unwrap())));
        assert!(!c.proxy_protocol_trusted.iter().any(|n| n.contains("198.51.100.7".parse().unwrap())));

        // 关掉总开关就不需要名单（默认配置不能因为这条自检而绑不上）
        assert!(ServerConfig::default().validate().is_ok());
    }

    #[test]
    fn proxy_protocol_trusted_rejects_malformed_cidr() {
        let mut c = ServerConfig::default();
        assert!(c.add_proxy_protocol_trusted("not-a-cidr").is_err());
        assert!(c.add_proxy_protocol_trusted("10.0.0.0/33").is_err());
        assert!(c.proxy_protocol_trusted.is_empty(), "失败的解析不得留下半个网段");
        // v4-mapped 写法按 v4 归一：双栈 socket 交上来的地址要能命中写给 v4 的网段
        c.add_proxy_protocol_trusted("::ffff:10.0.0.0/104").expect_err("96 位对 v4 非法");
        c.add_proxy_protocol_trusted("[2001:db8::]/32").unwrap();
        assert!(c.validate().is_ok());
    }

    /// 服务名是"一处定义"：改了它，`Server` 头必须跟着变，关掉的不能擅自打开。
    #[test]
    fn set_service_keeps_server_header_in_sync() {
        let c = ServerConfig::default().with_service("bill-api");
        assert_eq!(c.service_name, "bill-api");
        let head = c.server_header.clone().unwrap();
        assert!(head.starts_with("bill-api/"), "实际 {head}");

        // 显式关掉 Server 头的，改名不应把它偷偷打开
        let mut off = ServerConfig::default().with_service("bill-api");
        off.server_header = None;
        off.set_service("other");
        assert_eq!(off.service_name, "other");
        assert!(off.server_header.is_none());
    }

    #[test]
    fn set_service_sanitizes_and_falls_back() {
        // 头部值不能含空白/控制字符，否则会被用来注入额外响应头
        let c = ServerConfig::default().with_service("we ird\tsvc");
        assert_eq!(c.service_name, "weirdsvc");
        assert!(!c.server_header.unwrap().contains(' '));

        let blank = ServerConfig::default().with_service("   ");
        assert_eq!(
            blank.service_name, "xorevia",
            "空名回落默认，避免发出 `Server: /1.0`"
        );
    }

    #[test]
    fn parser_limits_are_derived_from_config() {
        let c = ServerConfig {
            max_head_bytes: 4096,
            max_headers: 8,
            ..ServerConfig::default()
        };
        let l = c.parser_limits();
        assert_eq!(l.max_head_bytes, 4096);
        assert_eq!(l.max_headers, 8);
    }
}
