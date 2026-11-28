//! # xorevia-realip —— 可信代理下还原客户端真实 IP
//!
//! 对应 Nginx 的 `set_real_ip_from` / `real_ip_header` / `real_ip_recursive`。
//! 与 `Request::client_ip()` 的"可信代理下取 XFF **最右**段"不同，这里做的是
//! **有前提的改写**（可以沿可信网段逐跳往左走）：
//!
//! 1. 只有**直连对端**落在可信 CIDR 里才看代理头。公网客户端自带
//!    `X-Forwarded-For: 1.2.3.4` 不会改变任何东西——否则限流、审计、名单全可绕过。
//! 2. 改写是**一次性**的：把 `Request::remote_addr` 与 `PeerInfo.addr` 一起换成还原值，
//!    并强制 `PeerInfo.trust_proxy = false`。后续提取器与中间件读到的都是还原后的地址，
//!    不会再回头解析一遍请求头（那会把伪造值重新捡回来）。
//! 3. 解析不出来就**保持原样**，绝不"取下一个"：链里剩下的都是代理或伪造项，
//!    猜一个只会让审计记录变得不可信。
//! 4. 解析出**回环地址**同样保持原样：还原成回环没有任何合法部署意义
//!    （回环客户端只会直连），而误还原会把面板/MCP 的回环闸架空——
//!    攻击者自带 `X-Real-IP: 127.0.0.1` 即可伪装成回环直连对端。
//!
//! `recursive` 的两种口径与 Nginx 一致：
//! - 关闭（默认）：取 `X-Forwarded-For` 的**最后一项**（直连代理刚追加的那个）；
//! - 开启：从右往左跳过可信代理，第一个不可信的地址才是客户端。
//!   链上全是可信地址时取最左项（此时它就是链路能看到的源头）。

use std::fmt;
use std::net::{IpAddr, SocketAddr};

use xorevia_acl::net::Cidr;
use xorevia_core::context::{BoxFuture, PeerInfo, TrustedProxyHop};
use xorevia_core::http::headers::KnownHeader;
use xorevia_core::http::{Request, Response};
use xorevia_core::util::addr::{normalize_mapped, parse_ip_token};
use xorevia_middleware::{Middleware, Next};

/// 从哪个请求头读取真实地址（对应 `real_ip_header`）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RealIpHeader {
    /// 单个地址（默认，与 Nginx 一致）
    XRealIp,
    /// 逗号分隔的转发链
    XForwardedFor,
}

impl RealIpHeader {
    /// 配置字符串 → 枚举；只接受两个 Nginx 支持的取值。
    pub fn parse(name: &str) -> Option<RealIpHeader> {
        match name.trim().to_ascii_lowercase().as_str() {
            "x-real-ip" => Some(RealIpHeader::XRealIp),
            "x-forwarded-for" => Some(RealIpHeader::XForwardedFor),
            _ => None,
        }
    }
}

/// 构造期错误：可信网段写错必须启动即失败。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RealIpError {
    pub value: String,
    pub reason: String,
}

impl fmt::Display for RealIpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "非法可信网段 {:?}: {}", self.value, self.reason)
    }
}

impl std::error::Error for RealIpError {}

/// 客户端地址还原中间件。
#[derive(Clone, Debug)]
pub struct RealIp {
    trusted: Vec<Cidr>,
    header: RealIpHeader,
    recursive: bool,
}

impl Default for RealIp {
    fn default() -> RealIp {
        RealIp::new()
    }
}

impl RealIp {
    /// 默认值对齐 Nginx：`X-Real-IP`、非递归、无可信网段（等于什么也不做）。
    pub fn new() -> RealIp {
        RealIp {
            trusted: Vec::new(),
            header: RealIpHeader::XRealIp,
            recursive: false,
        }
    }

    /// `set_real_ip_from <CIDR>;`，可调用多次。
    pub fn trust(mut self, cidr: &str) -> Result<RealIp, RealIpError> {
        let parsed = Cidr::parse(cidr).map_err(|e| RealIpError {
            value: cidr.to_string(),
            reason: e.to_string(),
        })?;
        self.trusted.push(parsed);
        Ok(self)
    }

    /// `real_ip_header <name>;`。
    pub fn header(mut self, header: RealIpHeader) -> RealIp {
        self.header = header;
        self
    }

    /// `real_ip_recursive on|off;`。
    pub fn recursive(mut self, on: bool) -> RealIp {
        self.recursive = on;
        self
    }

    pub fn trusted_len(&self) -> usize {
        self.trusted.len()
    }

    fn is_trusted(&self, ip: IpAddr) -> bool {
        self.trusted.iter().any(|net| net.contains(ip))
    }

    /// 直连对端：`PeerInfo` 是连接层写入的权威值，缺失时退回请求自带地址。
    fn peer_ip(req: &Request) -> Option<IpAddr> {
        req.extensions()
            .get::<PeerInfo>()
            .map(|p| normalize_mapped(p.addr.ip()))
            .or_else(|| {
                req.remote_addr()
                    .map(|a: SocketAddr| normalize_mapped(a.ip()))
            })
    }

    /// 依据配置从请求头解析出真实客户端；任何一步不成立都返回 `None`。
    fn resolve(&self, req: &Request) -> Option<IpAddr> {
        let peer = Self::peer_ip(req)?;
        if !self.is_trusted(peer) {
            return None;
        }
        // nginx 的 `$http_x_forwarded_for` 把多条同名头 join 成一行再处理；
        // 只读第一条的话，以"追加独立头行"方式转发的代理链，其追加的
        // 真实来源永远不可见——整条还原结果都可被第一行（客户端可伪造）spoof。
        // `x-real-ip` 同一口径（第九轮 T-5）：它同样会被逐行追加，单读第一条
        // 等于把客户端自带的那行当成权威值。
        let joined;
        let raw: &[u8] = {
            let all = match self.header {
                RealIpHeader::XRealIp => req.headers().get_all("x-real-ip"),
                RealIpHeader::XForwardedFor => req.headers().get_all(KnownHeader::XForwardedFor),
            };
            match all.as_slice() {
                [] => return None,
                [one] => *one,
                many => {
                    joined = many
                        .iter()
                        .map(|v| String::from_utf8_lossy(v).into_owned())
                        .collect::<Vec<_>>()
                        .join(", ");
                    joined.as_bytes()
                }
            }
        };
        let value = std::str::from_utf8(raw).ok()?;
        // 两种头都按链语义取值：最右段是最近一跳可信代理追加的权威声明，
        // 单值形态（多数部署）下"链"只有一个 token，与旧的逐字解析等价。
        self.pick_from_chain(value)
    }

    fn pick_from_chain(&self, value: &str) -> Option<IpAddr> {
        let tokens: Vec<&str> = value
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        if tokens.is_empty() {
            return None;
        }
        if !self.recursive {
            // 直连代理把真实来源追加在最右端；左侧都是客户端可伪造的内容
            return parse_ip_token(tokens.last()?);
        }
        for token in tokens.iter().rev() {
            let ip = parse_ip_token(token)?;
            if !self.is_trusted(ip) {
                return Some(ip);
            }
        }
        // 整条链都是可信代理：最左项即链路能看到的源头
        parse_ip_token(tokens[0])
    }
}

impl<S> Middleware<S> for RealIp
where
    S: Clone + Send + Sync + 'static,
{
    fn handle<'a>(&'a self, mut req: Request, next: Next<'a, S>) -> BoxFuture<'a, Response> {
        if let Some(ip) = self.resolve(&req) {
            // parse_ip_token 已把 v4-mapped 归一成 v4，is_loopback() 因此同时
            // 覆盖 127.0.0.0/8、::1 与 ::ffff:127.0.0.1 三种写法。
            // 可信代理声称"客户端是回环地址"时**不还原**、保持直连对端：
            // 还原成回环没有任何合法部署意义（回环客户端只会直连，不存在
            // "代理转来一个回环客户端"的拓扑），而误还原有真实的放大效应——
            // 嵌入宿主若把 RealIp 挂在 PanelGuard 外层且代理未清洗客户端
            // 自带头，攻击者自带 `X-Real-IP: 127.0.0.1` 就能被误当成回环
            // 直连对端，/api/panel/** 与 /api/mcp 的回环闸整个被架空。
            // 保守方向：宁可少还原一次（该值保持直连对端），不放行任何
            // 把对端变成回环的改写。
            let ip = normalize_mapped(ip);
            if ip.is_loopback() {
                return next.run(req);
            }
            // 端口属于最后一跳，不随 IP 一起改写；下游只需要 IP 的权威值。
            let port = req.remote_addr().map(|a| a.port()).unwrap_or(0);
            let addr = SocketAddr::new(ip, port);
            req.set_remote_addr(addr);
            req.extensions_mut().insert(PeerInfo {
                addr,
                // 已经还原过：禁止后续再按“信任代理头”重复解析
                trust_proxy: false,
            });
            // XFP 的信任来自"入口对端是可信代理"这一连接级事实（只有
            // is_trusted(peer) 通过才会走到这里）——还原来源不该顺带抹掉它：
            // 否则 TLS 终止型 LB + RealIp 的部署里 is_secure() 恒 false，
            // RedirectHttps 对 https 客户端无限跳转（第九轮 T-4）。
            req.extensions_mut().insert(TrustedProxyHop);
        }
        next.run(req)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use xorevia_core::http::{Body, HeaderMap, Method, StatusCode};
    use xorevia_middleware::Endpoint;
    use std::sync::Arc;

    #[derive(Clone)]
    struct St;

    struct Echo;

    impl Endpoint<St> for Echo {
        fn call<'a>(&'a self, req: Request, _state: &'a St) -> BoxFuture<'a, Response> {
            let ip = req
                .remote_addr()
                .map(|a| a.ip().to_string())
                .unwrap_or_default();
            let mut resp = Response::builder().status(StatusCode::OK).finish();
            resp.headers_mut().insert("x-seen-ip", ip);
            std::boxed::Box::pin(async move { resp })
        }
    }

    /// 和真实连接层一样，同时写入 `remote_addr` 与 `PeerInfo`。
    fn req_with_peer(peer: &str, headers: &[(&str, &str)]) -> Request {
        let addr: SocketAddr = peer.parse().expect("对端地址");
        let mut req =
            Request::build(Method::Get, "/", HeaderMap::new(), Body::Empty).expect("请求");
        req.set_remote_addr(addr);
        req.extensions_mut().insert(PeerInfo {
            addr,
            trust_proxy: false,
        });
        for (k, v) in headers {
            req.headers_mut().insert(*k, *v);
        }
        req
    }

    fn client_of(resp: &Response) -> String {
        String::from_utf8_lossy(resp.headers().get("x-seen-ip").unwrap()).into_owned()
    }

    #[tokio::test]
    async fn untrusted_peer_cannot_spoof_forwarded_for() {
        let layer = RealIp::new()
            .trust("10.0.0.0/8")
            .unwrap()
            .header(RealIpHeader::XForwardedFor)
            .recursive(true);
        let req = req_with_peer("203.0.113.7:5555", &[("x-forwarded-for", "1.2.3.4")]);
        // 中间件不报错，但也绝不改写
        let resp = run(layer, req).await;
        assert_eq!(client_of(&resp), "203.0.113.7");
    }

    async fn run(layer: RealIp, req: Request) -> Response {
        let chain: Vec<Arc<dyn Middleware<St>>> = vec![Arc::new(layer)];
        Next::new(&chain, &St, &Echo).run(req).await
    }

    #[tokio::test]
    async fn trusted_proxy_restores_x_real_ip() {
        let layer = RealIp::new().trust("127.0.0.1").unwrap();
        let req = req_with_peer("127.0.0.1:4000", &[("x-real-ip", "198.51.100.9")]);
        let resp = run(layer, req).await;
        assert_eq!(client_of(&resp), "198.51.100.9");
    }

    /// 第九轮 T-5：`x-real-ip` 同样会被逐行追加——只读第一条等于把客户端
    /// 自带的那行当成权威。多行必须与 XFF 同口径 join 后取最右（最近一跳
    /// 可信代理的声明）。
    #[tokio::test]
    async fn multiple_real_ip_lines_take_the_rightmost_not_the_first() {
        let layer = RealIp::new().trust("127.0.0.1").unwrap();
        let mut req = req_with_peer("127.0.0.1:4000", &[("x-real-ip", "1.2.3.4")]);
        // 代理以"追加独立头行"的方式转发：第二行才是它亲眼看到的来源
        req.headers_mut().append("x-real-ip", "198.51.100.9");
        let resp = run(layer, req).await;
        assert_eq!(
            client_of(&resp),
            "198.51.100.9",
            "客户端伪造的第一行不能赢"
        );
    }

    #[tokio::test]
    async fn recursive_skips_internal_proxies() {
        let layer = RealIp::new()
            .trust("10.0.0.0/8")
            .unwrap()
            .header(RealIpHeader::XForwardedFor)
            .recursive(true);
        let req = req_with_peer(
            "10.0.0.5:4000",
            &[("x-forwarded-for", "203.0.113.50, 10.0.0.9, 10.0.0.10")],
        );
        let resp = run(layer, req).await;
        assert_eq!(client_of(&resp), "203.0.113.50");
    }

    #[tokio::test]
    async fn non_recursive_takes_the_rightmost_hop() {
        let layer = RealIp::new()
            .trust("10.0.0.0/8")
            .unwrap()
            .header(RealIpHeader::XForwardedFor);
        let req = req_with_peer(
            "10.0.0.5:4000",
            &[("x-forwarded-for", "1.2.3.4, 198.51.100.7")],
        );
        let resp = run(layer, req).await;
        assert_eq!(
            client_of(&resp),
            "198.51.100.7",
            "非递归只信最后一跳追加的值，左侧是客户端可伪造的"
        );
    }

    #[tokio::test]
    async fn unparsable_chain_keeps_the_direct_peer() {
        let layer = RealIp::new()
            .trust("10.0.0.0/8")
            .unwrap()
            .header(RealIpHeader::XForwardedFor);
        let req = req_with_peer("10.0.0.5:4000", &[("x-forwarded-for", "1.2.3.4, unknown")]);
        let resp = run(layer.clone(), req).await;
        assert_eq!(client_of(&resp), "10.0.0.5", "解析失败时保持原样");

        let req = req_with_peer("10.0.0.5:4000", &[("x-forwarded-for", "garbage")]);
        let resp = run(layer, req).await;
        assert_eq!(client_of(&resp), "10.0.0.5");
    }

    #[tokio::test]
    async fn no_trusted_network_means_no_rewrite() {
        let layer = RealIp::new().header(RealIpHeader::XForwardedFor);
        let req = req_with_peer("127.0.0.1:4000", &[("x-forwarded-for", "198.51.100.9")]);
        let resp = run(layer, req).await;
        assert_eq!(client_of(&resp), "127.0.0.1");
    }

    /// 还原成回环地址没有任何合法部署意义，却有真实的放大效应：嵌入宿主若把
    /// RealIp 挂在 PanelGuard 外层，`X-Real-IP: 127.0.0.1` 就能把面板/MCP 的
    /// 回环闸整个架空。必须拒绝改写、保持直连对端（宁可少还原）。
    #[tokio::test]
    async fn loopback_restoration_is_refused_and_keeps_the_direct_peer() {
        let layer = RealIp::new().trust("10.0.0.0/8").unwrap();
        // v4 回环
        let req = req_with_peer("10.0.0.5:4000", &[("x-real-ip", "127.0.0.1")]);
        let resp = run(layer.clone(), req).await;
        assert_eq!(client_of(&resp), "10.0.0.5", "回环值不得替换直连对端");
        // v6 回环
        let req = req_with_peer("10.0.0.5:4000", &[("x-real-ip", "::1")]);
        let resp = run(layer.clone(), req).await;
        assert_eq!(client_of(&resp), "10.0.0.5");
        // v4-mapped 写法：parse_ip_token 归一成 v4 后仍是回环，同样拒绝
        let req = req_with_peer("10.0.0.5:4000", &[("x-real-ip", "::ffff:127.0.0.1")]);
        let resp = run(layer.clone(), req).await;
        assert_eq!(client_of(&resp), "10.0.0.5");
        // 非回环值照常还原：证明拒绝分支没有误伤正常路径
        // （注意 127.0.0.0/8 整段都是回环，不能用 127.0.0.2 当"非回环"样本）
        let req = req_with_peer("10.0.0.5:4000", &[("x-real-ip", "198.51.100.9")]);
        let resp = run(layer, req).await;
        assert_eq!(client_of(&resp), "198.51.100.9", "非回环值照常还原");
    }

    #[tokio::test]
    async fn peer_info_is_rewritten_and_trust_proxy_disabled() {
        let layer = RealIp::new().trust("127.0.0.1").unwrap();
        let mut req = req_with_peer("127.0.0.1:4000", &[("x-real-ip", "198.51.100.9")]);
        req.extensions_mut().insert(PeerInfo {
            addr: "127.0.0.1:4000".parse().unwrap(),
            trust_proxy: true,
        });
        let seen = req;
        let chain: Vec<Arc<dyn Middleware<St>>> = vec![Arc::new(layer)];

        // 在终点处检查被改写后的请求，而不是事后读不到
        struct Inspect;
        impl Endpoint<St> for Inspect {
            fn call<'a>(&'a self, req: Request, _state: &'a St) -> BoxFuture<'a, Response> {
                let addr = req.remote_addr().unwrap();
                let peer = *req.extensions().get::<PeerInfo>().unwrap();
                std::boxed::Box::pin(async move {
                    let mut resp = Response::builder().status(StatusCode::OK).finish();
                    resp.headers_mut().insert(
                        "x-peer",
                        format!("{addr}|{}|{}", peer.addr, peer.trust_proxy),
                    );
                    resp
                })
            }
        }
        let resp = Next::new(&chain, &St, &Inspect).run(seen).await;
        assert_eq!(
            String::from_utf8_lossy(resp.headers().get("x-peer").unwrap()),
            "198.51.100.9:4000|198.51.100.9:4000|false",
            "端口属于最后一跳，IP 与 PeerInfo 必须一起改写，且关闭 trust_proxy"
        );
    }

    /// 第九轮 T-4：还原来源把 `trust_proxy` 冻结成 false（防二次解析）的
    /// 同时，XFP 的信任资格不能被顺带抹掉——TLS 终止型 LB 之后
    /// `RedirectHttps` 全靠 `is_secure()`，抹掉就是对 https 客户端无限跳转。
    #[tokio::test]
    async fn restored_source_keeps_forwarded_proto_trust() {
        let layer = RealIp::new().trust("127.0.0.1").unwrap();
        let mut req = req_with_peer("127.0.0.1:4000", &[("x-real-ip", "198.51.100.9")]);
        // LB 终结 TLS 后转发明文 + XFP: https 的常见形态
        req.headers_mut().insert("x-forwarded-proto", "https");

        struct InspectSecure;
        impl Endpoint<St> for InspectSecure {
            fn call<'a>(&self, req: Request, _state: &'a St) -> BoxFuture<'a, Response> {
                let secure = req.is_secure();
                let frozen = !req.extensions().get::<PeerInfo>().unwrap().trust_proxy;
                std::boxed::Box::pin(async move {
                    let mut resp = Response::builder().status(StatusCode::OK).finish();
                    resp.headers_mut()
                        .insert("x-secure", if secure { "1" } else { "0" });
                    resp.headers_mut()
                        .insert("x-frozen", if frozen { "1" } else { "0" });
                    resp
                })
            }
        }
        let chain: Vec<Arc<dyn Middleware<St>>> = vec![Arc::new(layer)];
        let resp = Next::new(&chain, &St, &InspectSecure).run(req).await;
        assert_eq!(
            String::from_utf8_lossy(resp.headers().get("x-frozen").unwrap()),
            "1",
            "客户端 IP 判定必须仍然冻结（trust_proxy=false）"
        );
        assert_eq!(
            String::from_utf8_lossy(resp.headers().get("x-secure").unwrap()),
            "1",
            "可信链还原后 XFP: https 必须继续生效，否则 RedirectHttps 无限跳转"
        );

        // 没有可信声明时仍按 http 处理（不放宽）
        let req = req_with_peer("127.0.0.1:4000", &[("x-real-ip", "198.51.100.9")]);
        let resp = Next::new(&chain, &St, &InspectSecure).run(req).await;
        assert_eq!(
            String::from_utf8_lossy(resp.headers().get("x-secure").unwrap()),
            "0"
        );
    }

    #[tokio::test]
    async fn mapped_v4_peer_and_bracketed_v6_value_are_normalized() {
        let layer = RealIp::new().trust("10.0.0.0/8").unwrap();
        // 双栈 socket 的 v4-mapped 对端要能命中 v4 可信段
        let req = req_with_peer("[::ffff:10.1.2.3]:4000", &[("x-real-ip", "[2001:db8::1]")]);
        let resp = run(layer, req).await;
        assert_eq!(client_of(&resp), "2001:db8::1");
    }

    #[test]
    fn invalid_trusted_networks_fail_at_build_time() {
        let bad = RealIp::new().trust("10.0.0.0/33").expect_err("必须报错");
        assert!(bad.to_string().contains("33"), "{bad}");
        assert!(RealIp::new().trust("not-a-net").is_err());
    }

    #[test]
    fn header_names_parse_like_nginx_values() {
        assert_eq!(
            RealIpHeader::parse("X-Real-IP"),
            Some(RealIpHeader::XRealIp)
        );
        assert_eq!(
            RealIpHeader::parse("x-forwarded-for"),
            Some(RealIpHeader::XForwardedFor)
        );
        assert_eq!(RealIpHeader::parse("forwarded"), None);
    }
}
