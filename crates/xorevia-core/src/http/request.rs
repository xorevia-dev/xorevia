//! 请求类型与路由参数容器。

use bytes::Bytes;
use std::borrow::Cow;
use std::net::{IpAddr, SocketAddr};

use super::Version;
use super::body::Body;
use super::headers::{HeaderMap, KnownHeader};
use super::method::Method;
use super::uri::Uri;
use crate::util::extensions::Extensions;

/// 路由捕获参数（`{id}` / `:id` / `*rest`）。
///
/// 名字来自路由定义（通常 `'static`），值为解码后的路径片段（多数情况可借用路由串）。
#[derive(Clone, Debug, Default)]
pub struct Params {
    entries: Vec<(Cow<'static, str>, Cow<'static, str>)>,
}

impl Params {
    pub fn new() -> Params {
        Params {
            entries: Vec::new(),
        }
    }

    pub fn with_capacity(n: usize) -> Params {
        Params {
            entries: Vec::with_capacity(n),
        }
    }

    pub fn push(
        &mut self,
        name: impl Into<Cow<'static, str>>,
        value: impl Into<Cow<'static, str>>,
    ) {
        self.entries.push((name.into(), value.into()));
    }

    pub fn get(&self, name: &str) -> Option<&str> {
        self.entries
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_ref())
    }

    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        self.entries.iter().map(|(n, v)| (n.as_ref(), v.as_ref()))
    }

    /// 回溯时丢弃多余参数（路由多分支尝试用）。
    pub fn truncate(&mut self, len: usize) {
        self.entries.truncate(len);
    }

    pub fn as_slice(&self) -> &[(Cow<'static, str>, Cow<'static, str>)] {
        &self.entries
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn clear(&mut self) {
        self.entries.clear();
    }
}

/// HTTP 请求。
pub struct Request {
    pub(crate) method: Method,
    pub(crate) uri: Uri,
    pub(crate) version: Version,
    pub(crate) headers: HeaderMap,
    pub(crate) body: Body,
    pub(crate) remote_addr: Option<SocketAddr>,
    pub(crate) params: Params,
    pub(crate) extensions: Extensions,
}

impl std::fmt::Debug for Request {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Request")
            .field("method", &self.method)
            .field("uri", &self.uri.full())
            .field("version", &self.version)
            .field("headers", &self.headers)
            .field("remote_addr", &self.remote_addr)
            .field("params", &self.params)
            .finish()
    }
}

impl Default for Request {
    /// 供 `std::mem::take` 使用的占位请求（`GET /`）。
    fn default() -> Request {
        Request {
            method: Method::Get,
            uri: Uri::from_path("/"),
            version: Version::Http11,
            headers: HeaderMap::new(),
            body: Body::Empty,
            remote_addr: None,
            params: Params::new(),
            extensions: Extensions::new(),
        }
    }
}

/// 客户端 IP 的**唯一**判定口径。
///
/// 所有需要"客户端来源"的组件（ACL / 限流 / 限连 / `ClientIp` 提取器 / 管理端日志）
/// 都必须走这里，不允许各自再写一份——历史上 ACL 的 `resolve_ip` 与
/// `Request::client_ip` 就是两套实现，取法还不一样（第七轮 H-3、第九轮 T-1）。
///
/// 规则：
/// 1. 没有 [`crate::context::PeerInfo`] → `None`。本函数只拿到扩展、看不到 `remote_addr`，
///    所以没法自己回落：[`Request::client_ip`] 在这种情况下另行回落到 `remote_addr`，
///    ACL 拿 `None` 走默认策略（fail-closed）；
/// 2. `trust_proxy == false` → TCP 对端（默认不信任任何头）；
/// 3. `trust_proxy == true` → 多条 `X-Forwarded-For` 按 nginx 的
///    `$http_x_forwarded_for` 口径先 join 成一行，再取**最右**一个可解析地址；
///    解析不出来回落对端，**绝不往更左边找**——左边的段更不可信。
///
/// 为什么是**最右**：代理按惯例用 `$proxy_add_x_forwarded_for` **追加**，
/// 最右段是紧邻我们的那台可信代理亲眼看到的来源，最左段是客户端自己写的，
/// 可以随便伪造成内网地址（`allow 10.0.0.0/8` 被一行头整段绕过）。
/// 需要"多级可信代理逐跳还原"时用 `xorevia-realip` 的 `set_realip_from` + 递归模式。
pub fn client_ip_from(ext: &Extensions, headers: &HeaderMap) -> Option<IpAddr> {
    let peer = ext.get::<crate::context::PeerInfo>()?;
    if !peer.trust_proxy {
        return Some(crate::util::addr::normalize_mapped(peer.addr.ip()));
    }
    // 只读第一条同名头会让"每跳追加一行"的代理链丢掉后面的段（C-81 的口径）。
    let joined = {
        let all = headers.get_all(KnownHeader::XForwardedFor);
        match all.as_slice() {
            [] => None,
            [one] => Some(String::from_utf8_lossy(one).into_owned()),
            many => Some(
                many.iter()
                    .map(|v| String::from_utf8_lossy(v).into_owned())
                    .collect::<Vec<_>>()
                    .join(", "),
            ),
        }
    };
    let rightmost = joined
        .as_deref()
        .and_then(|s| s.rsplit(',').next())
        .and_then(crate::util::addr::parse_ip_token);
    Some(rightmost.unwrap_or_else(|| crate::util::addr::normalize_mapped(peer.addr.ip())))
}

impl Request {
    /// 由已解析组件构造（解析器与测试共用）。
    pub fn build(method: Method, target: &str, headers: HeaderMap, body: Body) -> Option<Request> {
        let uri = Uri::parse(Bytes::copy_from_slice(target.as_bytes()))?;
        Some(Request {
            method,
            uri,
            version: Version::Http11,
            headers,
            body,
            remote_addr: None,
            params: Params::new(),
            extensions: Extensions::new(),
        })
    }

    /// 便捷构造：`GET path`（测试与内部调用用）。
    pub fn get(path: &str) -> Request {
        Request {
            uri: Uri::parse(Bytes::copy_from_slice(path.as_bytes()))
                .unwrap_or_else(|| Uri::from_path("/")),
            ..Request::default()
        }
    }

    /// 便捷构造：`POST path` + JSON 体（测试用）。
    pub fn post_json(path: &str, json: impl Into<Bytes>) -> Request {
        let mut r = Request::get(path);
        r.method = Method::Post;
        let b = json.into();
        r.headers
            .insert(KnownHeader::ContentType, "application/json");
        r.headers.insert(KnownHeader::ContentLength, b.len() as u64);
        r.body = Body::Fixed(b);
        r
    }

    #[inline]
    pub fn method(&self) -> &Method {
        &self.method
    }

    #[inline]
    pub fn version(&self) -> Version {
        self.version
    }

    #[inline]
    pub fn uri(&self) -> &Uri {
        &self.uri
    }

    /// 替换请求的 URI（nginx `rewrite ... last|break` 的内部重定向靠它）。
    ///
    /// 调用方必须自己保证新 URI 合法：这里不做解析，是因为重写链
    /// 已经在上游拼好字符串、重新解析只会把错误推后到更远的地方。
    /// 需要校验时用 [`Uri::parse`] 自己解析后再传进来。
    #[inline]
    pub fn set_uri(&mut self, uri: Uri) {
        self.uri = uri;
    }

    #[inline]
    pub fn path(&self) -> &str {
        self.uri.path()
    }

    #[inline]
    pub fn query(&self) -> Option<&str> {
        self.uri.query()
    }

    #[inline]
    pub fn headers(&self) -> &HeaderMap {
        &self.headers
    }

    #[inline]
    pub fn headers_mut(&mut self) -> &mut HeaderMap {
        &mut self.headers
    }

    #[inline]
    pub fn body(&self) -> &Body {
        &self.body
    }

    /// 取走报体（后续访问得到 `Body::Empty`）。
    #[inline]
    pub fn take_body(&mut self) -> Body {
        std::mem::replace(&mut self.body, Body::Empty)
    }

    #[inline]
    pub fn set_body(&mut self, body: Body) {
        self.body = body;
    }

    #[inline]
    pub fn params(&self) -> &Params {
        &self.params
    }

    #[inline]
    pub fn params_mut(&mut self) -> &mut Params {
        &mut self.params
    }

    #[inline]
    pub fn remote_addr(&self) -> Option<SocketAddr> {
        self.remote_addr
    }

    #[inline]
    pub fn set_remote_addr(&mut self, addr: SocketAddr) {
        self.remote_addr = Some(addr);
    }

    /// 复制内部重派发所需的**连接事实**（13 C-233）。
    ///
    /// [`Extensions`] 的 `Clone` 刻意是空实现（大部分请求扩展不可克隆），所以
    /// `Request::get` 重建的内部请求不能靠 `extensions().clone()` 继承上下文。
    /// 这里只复制由连接层/可信代理链写入、且会被后续鉴权与缓存键消费的薄标记；
    /// 请求 ID、路由变量、上游 trace、面板登录用户等**请求级状态**不复制，
    /// 避免一次内部跳转沿用原请求的结果或把旧 trace 串到新请求上。
    ///
    /// 特别注意：不能只复制 `remote_addr`。ACL 只认 `PeerInfo`，而 TLS 协议
    /// 维度只认 `TlsEstablished`；漏掉它们会让内部请求丢失来源判定，并让
    /// HTTPS 与明文请求落入同一个缓存键。
    pub fn inherit_connection_facts_from(&mut self, original: &Request) {
        self.apply_connection_facts(&crate::context::ConnectionFacts::from_request(original));
    }

    /// 应用事先保存的连接事实快照。内部重派发必须在原请求被消费前取快照，
    /// 不能等 `inner.call(req)` 之后再读原请求。
    pub fn apply_connection_facts(&mut self, facts: &crate::context::ConnectionFacts) {
        self.remote_addr = facts.remote_addr;
        if let Some(peer) = facts.peer {
            self.extensions_mut().insert(peer);
        }
        if let Some(proxy) = facts.proxy_protocol_peer {
            self.extensions_mut().insert(proxy);
        }
        if let Some(tls) = facts.tls {
            self.extensions_mut().insert(tls);
        }
        if facts.trusted_proxy_hop {
            self.extensions_mut()
                .insert(crate::context::TrustedProxyHop);
        }
    }

    /// 当前请求的连接事实快照。
    pub fn connection_facts(&self) -> crate::context::ConnectionFacts {
        crate::context::ConnectionFacts::from_request(self)
    }

    /// 为内部 GET 复制访问控制所需的请求头（13 C-233）。
    ///
    /// 内部重定向是同一条客户端请求的继续，不是一次全新的匿名请求：ACL 的
    /// header 条件、BasicAuth 之后的凭证链、SecureLink 的签名参数（在 query，
    /// 由 target 保留）、可信代理链与自定义身份头都必须仍可判定。旧实现只带
    /// `Host`，导致 `deny` 规则带 header 条件时因谓词不匹配而落到默认 allow。
    ///
    /// 只剔除与"方法变为 GET、报体清空"不相容的逐跳/报体/条件头；`Cookie`、
    /// `Authorization`、`X-Forwarded-For` 等**端到端访问上下文原样保留**。
    /// 调用方随后可覆盖 `Host`，并自行插入内部跳转标记。
    pub fn copy_access_headers_from(&mut self, original: &Request) {
        self.copy_access_headers(original.headers());
    }

    /// 同 [`Request::copy_access_headers_from`]，但适用于原请求已被消费、
    /// 只来得及保存头部快照的内部重派发。
    pub fn copy_access_headers(&mut self, original: &HeaderMap) {
        self.headers = original.clone();
        // `Connection: X-Hop` 的名单会随 Connection 一起被删，必须先把 token
        // 收集出来，否则内部目标再次代理时无法知道 X-Hop 也是逐跳头。
        // 先拥有这些名字，避免持有对旧 HeaderMap 内部字节的借用再做删除。
        let mut nominated = Vec::new();
        for field in ["connection", "proxy-connection"] {
            for value in self.headers.get_all(field) {
                for token in value.split(|b| *b == b',') {
                    let token = token.trim_ascii();
                    if !token.is_empty()
                        && let Ok(name) = std::str::from_utf8(token)
                    {
                        nominated.push(name.to_ascii_lowercase());
                    }
                }
            }
        }
        for name in nominated {
            self.headers.remove_all(name.as_str());
        }
        for name in [
            KnownHeader::ContentLength,
            KnownHeader::ContentType,
            KnownHeader::TransferEncoding,
            KnownHeader::Expect,
            KnownHeader::Upgrade,
            KnownHeader::Connection,
            KnownHeader::Trailer,
            KnownHeader::Range,
            KnownHeader::IfRange,
            KnownHeader::IfMatch,
            KnownHeader::IfUnmodifiedSince,
        ] {
            // 同名多行也必须全部删除；只删首个会留下错误的分帧/条件语义。
            self.headers.remove_all(name);
        }
        for name in [
            "proxy-connection",
            "keep-alive",
            "proxy-authenticate",
            "proxy-authorization",
            "te",
        ] {
            self.headers.remove_all(name);
        }
    }

    #[inline]
    pub fn extensions(&self) -> &Extensions {
        &self.extensions
    }

    #[inline]
    pub fn extensions_mut(&mut self) -> &mut Extensions {
        &mut self.extensions
    }

    /// `Host` 头（HTTP/1.1 必需，解析器不强制，交由业务判断）。
    pub fn host(&self) -> Option<&str> {
        self.uri.authority_str().or_else(|| {
            self.headers
                .get(KnownHeader::Host)
                .and_then(|v| std::str::from_utf8(v).ok())
        })
    }

    /// 直连对端 IP（不信任代理头）。双栈 socket 交上来的 `::ffff:a.b.c.d` 会还原成 v4。
    pub fn peer_ip(&self) -> Option<IpAddr> {
        self.remote_addr
            .map(|a| crate::util::addr::normalize_mapped(a.ip()))
    }

    /// 客户端 IP。判定规则见 [`client_ip_from`]——这里是它的方法形态。
    ///
    /// 不接受 `trust_proxy` 参数：信任位只认连接层写进 `PeerInfo` 的那一份，
    /// 让调用方"自己传一个 bool"正是历史上口径分叉的来源。
    pub fn client_ip(&self) -> Option<IpAddr> {
        if self.extensions().get::<crate::context::PeerInfo>().is_some() {
            return client_ip_from(self.extensions(), self.headers());
        }
        // 没有 `PeerInfo`（内部重派发、宿主自己构造的请求）：按"不可信"处理，
        // 有 `remote_addr` 就用它。注意这与 ACL 的语义不同——ACL 拿不到
        // `PeerInfo` 时返回 `None` 并走默认策略（fail-closed），那是名单判定的要求。
        self.peer_ip()
    }

    /// 是否为 HTTPS 请求。
    ///
    /// 两个来源：本机 TLS 终结（`TlsEstablished`），或对端是**可信代理**
    /// （`PeerInfo::trust_proxy`，或 RealIp 已按可信链还原过的
    /// `TrustedProxyHop`）时它声明的 `X-Forwarded-Proto: https`。
    /// XFP 头本身可被客户端伪造——明文客户端自带这个头就能让
    /// `RedirectHttps` 认为"已安全"而跳过强制跳转，"全站必须 HTTPS"
    /// 的保证被无声打穿；因此必须先看信任位再看头。
    pub fn is_secure(&self) -> bool {
        if self
            .extensions
            .get::<crate::context::TlsEstablished>()
            .is_some_and(|t| t.0)
        {
            return true;
        }
        let proxy_trusted = self
            .extensions
            .get::<crate::context::PeerInfo>()
            .is_some_and(|p| p.trust_proxy)
            || self
                .extensions
                .get::<crate::context::TrustedProxyHop>()
                .is_some();
        proxy_trusted
            && self
                .headers
                .get(KnownHeader::XForwardedProto)
                .and_then(|v| std::str::from_utf8(v).ok())
                .is_some_and(|s| s.trim().eq_ignore_ascii_case("https"))
    }

    /// 是否请求保持连接（HTTP/1.1 默认开启，1.0 需显式 `Keep-Alive`）。
    pub fn keep_alive(&self) -> bool {
        if self.version.is_http11() {
            !self.headers.connection_has("close")
        } else {
            self.headers.connection_has("keep-alive")
        }
    }

    /// 是否为协议升级请求（WebSocket 等）。
    pub fn is_upgrade(&self) -> bool {
        self.headers.connection_has("upgrade")
            && self
                .headers
                .get(KnownHeader::Upgrade)
                .and_then(|v| std::str::from_utf8(v).ok())
                .is_some_and(|s| {
                    // token 列表按 HTTP OWS 去边；`str::trim()` 会连 Unicode
                    // 空白一起吞掉，产生与严格解析对端不一致的升级判定。
                    s.split(',').any(|p| {
                        crate::util::str::trim_ows(p.as_bytes())
                            .eq_ignore_ascii_case(b"websocket")
                    })
                })
    }

    /// `Expect: 100-continue`。
    pub fn expects_continue(&self) -> bool {
        self.headers
            .get(KnownHeader::Expect)
            .is_some_and(|v| {
                crate::util::str::trim_ows(v).eq_ignore_ascii_case(b"100-continue")
            })
    }

    /// 拆分为 `(方法, URI, 头部, 报体)`，用于自定义中间件重组请求。
    pub fn into_parts(self) -> (Method, Uri, HeaderMap, Body) {
        (self.method, self.uri, self.headers, self.body)
    }

    /// 用新的报体替换（保持其它字段）。
    pub fn with_body(mut self, body: Body) -> Request {
        self.body = body;
        self
    }

    /// 请求的目标路径是否以给定前缀开头（按路径段边界匹配）。
    pub fn path_starts_with_segment(&self, prefix: &str) -> bool {
        let path = self.uri.path();
        path == prefix
            || path
                .strip_prefix(prefix)
                .is_some_and(|rest| rest.starts_with('/'))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::{PeerInfo, ProxyProtocolPeer, TlsEstablished, TrustedProxyHop};

    #[test]
    fn internal_copy_drops_headers_named_by_connection() {
        let mut original = Request::get("/original");
        let headers = original.headers_mut();
        headers.insert(KnownHeader::Connection, "X-Hop, X-Second-Hop");
        headers.append("X-Hop", b"one".to_vec());
        headers.append("X-Second-Hop", b"two".to_vec());
        headers.append("X-End-To-End", b"keep".to_vec());
        headers.insert(KnownHeader::Authorization, "Bearer keep");

        let mut internal = Request::get("/internal");
        internal.copy_access_headers_from(&original);

        assert!(!internal.headers().contains(KnownHeader::Connection));
        assert!(!internal.headers().contains("X-Hop"));
        assert!(!internal.headers().contains("X-Second-Hop"));
        assert_eq!(
            internal.headers().get_str("X-End-To-End").as_deref(),
            Some("keep")
        );
        assert!(internal.headers().contains(KnownHeader::Authorization));
    }

    #[test]
    fn connection_facts_survive_an_internal_request_rebuild() {
        let peer: SocketAddr = "203.0.113.9:41000".parse().unwrap();
        let mut original = Request::get("/original");
        original.set_remote_addr(peer);
        original.extensions_mut().insert(PeerInfo {
            addr: peer,
            trust_proxy: false,
        });
        original.extensions_mut().insert(ProxyProtocolPeer(true));
        original.extensions_mut().insert(TlsEstablished(true));
        original.extensions_mut().insert(TrustedProxyHop);

        let facts = original.connection_facts();
        let mut internal = Request::get("/internal");
        internal.apply_connection_facts(&facts);

        assert_eq!(internal.remote_addr(), Some(peer));
        assert_eq!(internal.peer_ip(), Some(peer.ip()));
        assert_eq!(
            internal.extensions().get::<PeerInfo>().map(|p| p.addr),
            Some(peer)
        );
        assert!(internal.extensions().contains::<ProxyProtocolPeer>());
        assert!(internal.is_secure(), "TLS 事实必须参与缓存键/安全判定");
        assert!(internal.extensions().contains::<TrustedProxyHop>());
    }
}
