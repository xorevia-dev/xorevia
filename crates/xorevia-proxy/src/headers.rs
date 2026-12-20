//! 代理的头改写：逐跳头清理 + `X-Forwarded-*` 族。
//!
//! 两条最容易出事的地方都在这里，改之前请先读测试：
//!
//! 1. **未信任代理时，客户端自带的 `X-Forwarded-For` 必须整条丢弃**。
//!    保留它等于允许客户端自称来自任意内网地址，上游的鉴权、限流、审计全都被绕开。
//! 2. **逐跳头绝不透传**。除固定名单外，`Connection` 里列出的 token 同样是逐跳头
//!    （RFC 9110 §7.6.1），漏一个就会让上游看到本该只属于这一跳的指令。

use xorevia_core::context::{PeerInfo, TlsEstablished};
use xorevia_core::http::HeaderMap;
use xorevia_core::util::addr::normalize_mapped;

/// 固定逐跳头名单（RFC 9110 §7.6.1，另加事实标准的 `Proxy-Connection`）。
const HOP_BY_HOP: [&str; 9] = [
    "connection",
    "proxy-connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

fn is_hop_by_hop(name: &str) -> bool {
    HOP_BY_HOP.iter().any(|h| name.eq_ignore_ascii_case(h))
}

/// `Connection` 点名的头同样按 ASCII 大小写不敏感比较。
/// 头名在解析期已限定为 token；这里不再为每个头分配一份小写 `String`。
fn is_nominated(name: &str, listed: &[String]) -> bool {
    listed.iter().any(|token| name.eq_ignore_ascii_case(token))
}

/// 把 `Connection: a, b` 里的 token 摊平出来（这些也要按逐跳头处理）。
fn connection_tokens(headers: &HeaderMap) -> Vec<String> {
    let mut out = Vec::new();
    for raw in headers.get_all("connection") {
        let v = String::from_utf8_lossy(raw);
        for token in v.split(',') {
            let t = token.trim().to_ascii_lowercase();
            if !t.is_empty() {
                out.push(t);
            }
        }
    }
    out
}

/// 丢掉逐跳头与 `Connection` 列出的项。
fn drop_hops(headers: &mut HeaderMap) {
    let listed = connection_tokens(headers);
    headers.retain(|name, _| {
        let n = name.as_str();
        !is_hop_by_hop(n) && !is_nominated(n, &listed)
    });
    for name in ["connection", "proxy-connection"] {
        headers.remove_all(name);
    }
}

/// 转发请求时的头改写上下文。
#[derive(Clone, Copy, Debug)]
pub struct ForwardContext<'a> {
    /// 客户端地址与"我们是否站在可信反代之后"（由连接层注入）。
    pub peer: Option<&'a PeerInfo>,
    /// 客户端这一跳对端是否**安全**：由 `Request::is_secure()` 得出，含
    /// 本机 TLS 终结与"可信代理链（含 RealIp 还原后的 TrustedProxyHop）+ XFP: https"。
    /// 绝不能只取 `TlsEstablished` 或只取 `PeerInfo::trust_proxy`——那两条都会漏掉
    /// TLS 终止型 LB + RealIp 这一最常见部署（M-2）。
    pub secure: bool,
    /// 上游 authority，用于改写 `Host`。
    pub origin_authority: &'a str,
    /// `true` = 把客户端的 `Host` 原样送给上游（虚拟主机上游需要）；
    /// `false` = 改写成上游 authority（Nginx 默认 `proxy_set_header Host $proxy_host`）。
    pub preserve_host: bool,
    /// `Via` 追加值；默认 `None`（Nginx 也默认不加）。
    pub via: Option<&'a str>,
    /// 是否允许复用这条连接：`true` 时不写 `Connection`（1.1 默认 keep-alive），
    /// `false` 时显式写 `close`，让上游可以随手收尾。
    pub keepalive: bool,
    /// 请求行版本是否为 1.1。1.0 上游**默认关闭**连接，复用必须显式 `Connection: keep-alive`。
    pub http11: bool,
}

/// 产出发给上游的头部集合。
pub fn prepare_outbound(inbound: &HeaderMap, ctx: &ForwardContext) -> HeaderMap {
    let mut out = inbound.clone();
    drop_hops(&mut out);

    // 客户端 Host 留作 X-Forwarded-Host，然后按需改写 Host
    let inbound_host = inbound
        .get("host")
        .map(|v| String::from_utf8_lossy(v).into_owned());
    if let Some(host) = inbound_host.as_deref() {
        out.insert("x-forwarded-host", host);
    }

    match ctx.peer.map(|p| normalize_mapped(p.addr.ip()).to_string()) {
        Some(ip) => {
            if ctx.peer.is_some_and(|p| p.trust_proxy) {
                // 可信：保留既有链，再追加对端地址。多行同名头必须全部 join——
                // `get` 只取第一行而 `insert` 替换全部旧值，逐行追加的代理链
                // （每跳一行）会从第二行起被截断，链路审计与 request.rs 的
                // forwarded_client_ip（get_all 全行 join，C-81 口径）不一致。
                let mut chain = out
                    .get_all("x-forwarded-for")
                    .into_iter()
                    .map(|v| String::from_utf8_lossy(v).into_owned())
                    .filter(|s| !s.is_empty())
                    .collect::<Vec<_>>()
                    .join(", ");
                if chain.is_empty() {
                    out.insert("x-forwarded-for", ip.as_str());
                } else {
                    chain.push_str(", ");
                    chain.push_str(&ip);
                    out.insert("x-forwarded-for", chain.as_str());
                }
            } else {
                // 不可信：整条丢弃后只写实际对端地址
                out.remove_all("x-forwarded-for");
                out.insert("x-forwarded-for", ip.as_str());
            }
            out.insert("x-real-ip", ip.as_str());
        }
        // 没有连接层信息（例如单测里直接调用）：不编造来源地址，
        // 也不能把入站自称的身份头漏给上游（第九轮 T-6：只洗 XFF 不洗
        // X-Real-IP 等于留了一条伪造身份的旁路）
        None => {
            if !ctx.peer.is_some_and(|p| p.trust_proxy) {
                out.remove_all("x-forwarded-for");
                out.remove_all("x-real-ip");
            }
        }
    }

    // XFP 与 `$scheme` 共用同一个事实来源：`Request::is_secure()`（由调用方填进
    // `ctx.secure`）。它同时涵盖本机 TLS 终结、可信代理声明的 XFP: https，以及
    // RealIp 还原来源后留下的 TrustedProxyHop——后者会把 `PeerInfo::trust_proxy`
    // 清成 false，旧代码在这里只看它，于是 TLS 终止型 LB + RealIp 的链路被降级
    // 成 http，上游错发 http 链接/非 Secure cookie（M-2）。头表里的 XFP 本身不可
    // 信，绝不能在这里自行判定；信任已在 is_secure() 里按连接级事实判定过了。
    let proto = if ctx.secure { "https" } else { "http" };
    out.insert("x-forwarded-proto", proto);

    if !ctx.preserve_host {
        out.remove_all("host");
        out.insert("host", ctx.origin_authority);
    }
    if let Some(v) = ctx.via {
        out.append("via", v);
    }
    // 不复用连接时才显式收尾：留连接时 1.1 默认就是 keep-alive，
    // 多写一个 `Connection: close` 反而让上游每次都关档。
    // 1.0 恰好相反——默认关闭，想复用就必须点名。
    if !ctx.keepalive {
        out.insert("connection", "close");
    } else if !ctx.http11 {
        out.insert("connection", "keep-alive");
    }
    out
}

/// 上游响应头 → 交给客户端的头部集合。
///
/// 分帧声明（`Content-Length` / `Transfer-Encoding`）一并丢掉：报体已被读全，
/// 最终长度由本服务的编码器按实际字节重新产出，透传上游声明只会造成数目错位。
pub fn sanitize_upstream_response(upstream: &HeaderMap) -> HeaderMap {
    let mut out = upstream.clone();
    drop_hops(&mut out);
    out.remove_all("content-length");
    out
}

/// 从连接层扩展里读"这一跳是否 TLS"。
pub fn tls_established(ext: Option<&TlsEstablished>) -> bool {
    ext.is_some_and(|t| t.0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    fn peer(ip: &str, trust: bool) -> PeerInfo {
        PeerInfo {
            addr: SocketAddr::new(IpAddr::V4(ip.parse::<Ipv4Addr>().unwrap()), 51234),
            trust_proxy: trust,
        }
    }

    fn ctx<'a>(
        p: Option<&'a PeerInfo>,
        secure: bool,
        preserve: bool,
        via: Option<&'a str>,
    ) -> ForwardContext<'a> {
        ForwardContext {
            peer: p,
            secure,
            origin_authority: "127.0.0.1:8081",
            preserve_host: preserve,
            via,
            keepalive: true,
            http11: true,
        }
    }

    #[test]
    fn hop_by_hop_headers_never_cross_the_proxy() {
        let mut inbound = HeaderMap::new();
        inbound.insert("connection", "keep-alive, X-Secret-Thing");
        inbound.insert("keep-alive", "timeout=5");
        inbound.insert("te", "trailers");
        inbound.insert("transfer-encoding", "chunked");
        inbound.insert("upgrade", "websocket");
        inbound.insert("proxy-authorization", "Basic aa");
        inbound.insert("x-secret-thing", "leak"); // Connection 里点名过 → 也是逐跳头
        inbound.insert("content-type", "application/json");

        let out = prepare_outbound(&inbound, &ctx(None, false, false, None));
        for name in [
            "keep-alive",
            "te",
            "transfer-encoding",
            "upgrade",
            "proxy-authorization",
            "x-secret-thing",
        ] {
            assert!(!out.contains(name), "{name} 不该越过代理");
        }
        assert_eq!(
            out.get("content-type"),
            Some(&b"application/json"[..]),
            "端到端头必须保留"
        );
        assert_eq!(out.get("connection"), None, "留连接时不该多写一个 close");
    }

    #[test]
    fn http_10_upstream_is_told_to_keep_alive_explicitly() {
        // 1.0 的默认是关闭连接：想复用就必须写出来，否则"池里留着一条上游已关的 socket"
        let mut inbound = HeaderMap::new();
        inbound.insert("host", "h");
        let out = prepare_outbound(
            &inbound,
            &ForwardContext {
                peer: None,
                secure: false,
                origin_authority: "127.0.0.1:8081",
                preserve_host: false,
                via: None,
                keepalive: true,
                http11: false,
            },
        );
        assert_eq!(out.get("connection"), Some(&b"keep-alive"[..]));
    }

    #[test]
    fn closing_mode_declares_connection_close() {
        // 关掉复用时必须让上游知道这条可以随时收尾，否则上游会等下一个请求
        let mut inbound = HeaderMap::new();
        inbound.insert("host", "h");
        let out = prepare_outbound(
            &inbound,
            &ForwardContext {
                peer: None,
                secure: false,
                origin_authority: "127.0.0.1:8081",
                preserve_host: false,
                via: None,
                keepalive: false,
                http11: true,
            },
        );
        assert_eq!(out.get("connection"), Some(&b"close"[..]));
    }

    #[test]
    fn untrusted_client_xff_is_discarded_whole() {
        // 这是安全不变量：客户端不能伪造自己在内网
        let mut inbound = HeaderMap::new();
        inbound.insert("x-forwarded-for", "10.0.0.1, 6.6.6.6");
        let p = peer("203.0.113.9", false);
        let out = prepare_outbound(&inbound, &ctx(Some(&p), false, false, None));
        let v = String::from_utf8_lossy(out.get("x-forwarded-for").unwrap()).into_owned();
        assert_eq!(v, "203.0.113.9", "不可信时必须只剩实际对端地址");
        assert!(!v.contains("10.0.0.1") && !v.contains("6.6.6.6"));
        assert_eq!(
            out.get("x-real-ip"),
            Some(&b"203.0.113.9"[..]),
            "X-Real-IP 只给地址不给端口"
        );
    }

    #[test]
    fn v6_and_mapped_peers_are_written_the_way_proxies_expect() {
        // XFF 里写裸地址不加方括号；v4-mapped 必须先还原，
        // 否则上游日志里会出现 "::ffff:203.0.113.7" 这种自家名单对不上的形状
        let mut inbound = HeaderMap::new();
        inbound.insert("host", "h");

        let mapped = PeerInfo {
            addr: "[::ffff:203.0.113.7]:443".parse().unwrap(),
            trust_proxy: false,
        };
        let out = prepare_outbound(&inbound, &ctx(Some(&mapped), false, false, None));
        assert_eq!(out.get("x-forwarded-for"), Some(&b"203.0.113.7"[..]));
        assert_eq!(out.get("x-real-ip"), Some(&b"203.0.113.7"[..]));

        let v6 = PeerInfo {
            addr: "[2001:db8::9]:443".parse().unwrap(),
            trust_proxy: false,
        };
        let out = prepare_outbound(&inbound, &ctx(Some(&v6), false, false, None));
        assert_eq!(out.get("x-forwarded-for"), Some(&b"2001:db8::9"[..]));
        assert_eq!(out.get("x-real-ip"), Some(&b"2001:db8::9"[..]));
    }

    #[test]
    fn trusted_proxy_chain_is_extended_not_replaced() {
        let mut inbound = HeaderMap::new();
        inbound.insert("x-forwarded-for", "10.0.0.1, 6.6.6.6");
        let p = peer("192.0.2.5", true);
        let out = prepare_outbound(&inbound, &ctx(Some(&p), false, false, None));
        assert_eq!(
            String::from_utf8_lossy(out.get("x-forwarded-for").unwrap()),
            "10.0.0.1, 6.6.6.6, 192.0.2.5"
        );
    }

    #[test]
    fn multi_line_trusted_chain_keeps_every_line() {
        // 每跳代理各写一行 XFF（而非行内追加）：`get` 只取第一行、`insert`
        // 替换全部旧值的历史实现会把第二行起整行丢掉——链路从
        // "10.0.0.1, 6.6.6.6, 192.0.2.5" 退化成 "10.0.0.1, 192.0.2.5"。
        let mut inbound = HeaderMap::new();
        inbound.append("x-forwarded-for", "10.0.0.1");
        inbound.append("x-forwarded-for", "6.6.6.6");
        let p = peer("192.0.2.5", true);
        let out = prepare_outbound(&inbound, &ctx(Some(&p), false, false, None));
        assert_eq!(
            String::from_utf8_lossy(out.get("x-forwarded-for").unwrap()),
            "10.0.0.1, 6.6.6.6, 192.0.2.5"
        );
        assert_eq!(
            out.get_all("x-forwarded-for").len(),
            1,
            "join 后只应剩一行（insert 替换全部旧值）"
        );
    }

    #[test]
    fn host_rewritten_by_default_and_preserved_on_request() {
        let mut inbound = HeaderMap::new();
        inbound.insert("host", "www.example.com");
        let p = peer("203.0.113.9", false);

        let out = prepare_outbound(&inbound, &ctx(Some(&p), false, false, None));
        assert_eq!(out.get("host"), Some(&b"127.0.0.1:8081"[..]));
        assert_eq!(
            out.get("x-forwarded-host"),
            Some(&b"www.example.com"[..]),
            "原始 Host 必须留在 X-Forwarded-Host 里"
        );

        let out = prepare_outbound(&inbound, &ctx(Some(&p), false, true, None));
        assert_eq!(
            out.get("host"),
            Some(&b"www.example.com"[..]),
            "开了 preserve_host 就原样送"
        );
    }

    #[test]
    fn proto_and_via_follow_context() {
        let mut inbound = HeaderMap::new();
        inbound.insert("via", "1.1 edge");
        let p = peer("203.0.113.9", true);

        let out = prepare_outbound(&inbound, &ctx(Some(&p), true, false, None));
        assert_eq!(out.get("x-forwarded-proto"), Some(&b"https"[..]));
        assert_eq!(out.get_all("via").len(), 1, "默认不加 Via");

        let out = prepare_outbound(&inbound, &ctx(Some(&p), false, false, Some("1.1 xorevia")));
        assert_eq!(out.get("x-forwarded-proto"), Some(&b"http"[..]));
        assert_eq!(out.get_all("via").len(), 2, "显式配置才追加 Via");
    }

    /// TLS 终止型 LB + RealIp：调用方把 `Request::is_secure()` 填进 `ctx.secure`，
    /// 即使本机是明文腿、`PeerInfo::trust_proxy` 已被 RealIp 冻结为 false，
    /// 出站 XFP 仍必须是 https（M-2）。
    #[test]
    fn trusted_inbound_forwarded_proto_survives_a_plaintext_leg() {
        let mut inbound = HeaderMap::new();
        inbound.insert("x-forwarded-proto", "https");
        // RealIp 还原来源后的对端：trust_proxy 已被刻意清掉。
        let p = peer("203.0.113.9", false);

        let out = prepare_outbound(&inbound, &ctx(Some(&p), true, false, None));
        assert_eq!(
            out.get("x-forwarded-proto"),
            Some(&b"https"[..]),
            "可信链的 https 不能被改写成 http"
        );

        // 不可信对端自称 https 时 is_secure() 算 false，出站必须仍是 http
        let out = prepare_outbound(&inbound, &ctx(Some(&p), false, false, None));
        assert_eq!(out.get("x-forwarded-proto"), Some(&b"http"[..]));

        // 没有声明时维持 http
        let empty = HeaderMap::new();
        let out = prepare_outbound(&empty, &ctx(Some(&p), false, false, None));
        assert_eq!(out.get("x-forwarded-proto"), Some(&b"http"[..]));
    }

    #[test]
    fn no_peer_info_means_no_fabricated_source() {
        let mut inbound = HeaderMap::new();
        inbound.insert("x-forwarded-for", "6.6.6.6");
        // X-Real-IP 同样是自称身份头：来历不明时必须一起抹掉（第九轮 T-6，
        // 只洗 XFF 不洗 X-Real-IP 等于留了伪造身份的旁路）
        inbound.insert("x-real-ip", "6.6.6.6");
        let out = prepare_outbound(&inbound, &ctx(None, false, false, None));
        assert!(
            !out.contains("x-forwarded-for"),
            "来历不明时必须抹掉而不是照送"
        );
        assert!(!out.contains("x-real-ip"));
    }

    #[test]
    fn upstream_response_keeps_cookies_and_drops_framing_claims() {
        let mut up = HeaderMap::new();
        up.insert("connection", "keep-alive");
        up.insert("content-length", "1234");
        up.insert("transfer-encoding", "chunked");
        up.append("set-cookie", "a=1");
        up.append("set-cookie", "b=2");
        up.insert("content-encoding", "gzip"); // 我们不做转码，必须原样带给客户端
        up.insert("cache-control", "no-store");

        let out = sanitize_upstream_response(&up);
        assert!(
            !out.contains("content-length"),
            "长度由本服务按实际字节重新声明"
        );
        assert!(!out.contains("transfer-encoding"));
        assert!(!out.contains("connection"));
        assert_eq!(
            out.get_all("set-cookie").len(),
            2,
            "多值 Set-Cookie 不得被压成一个"
        );
        assert_eq!(out.get("content-encoding"), Some(&b"gzip"[..]));
        assert_eq!(out.get("cache-control"), Some(&b"no-store"[..]));
    }

    #[test]
    fn tls_marker_reads_the_extension() {
        assert!(tls_established(Some(&TlsEstablished(true))));
        assert!(!tls_established(Some(&TlsEstablished(false))));
        assert!(
            !tls_established(None),
            "拿不到标记就按明文算，不能假设已加密"
        );
    }
}
