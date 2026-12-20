//! # xorevia-acl —— 白名单 / 黑名单访问控制
//!
//! 对齐 Nginx 的 `allow` / `deny` + `geo` 用法，但按本仓库的取向做了三处收束：
//!
//! - **规则是"有序列表 + 默认策略"**，先命中先生效（与 Nginx 的 location 序一致），
//!   不存在"最后写的覆盖前面"这种靠记忆才能判断的行为。
//! - **不引入正则**：`std` 没有正则引擎，也不为此加第三方 crate。路径匹配只提供
//!   精确 / 前缀 / 后缀三种，头部匹配提供 存在 / 相等 / 前缀三种 ——
//!   表达力换来的确定性是：规则能被人读明白，且不会被"看起来匹配"的写法骗过。
//! - **判定不了来源地址时绝不擅自放行**：拿不到 `PeerInfo`（连接层没注入）就走默认策略，
//!   `deny-by-default` 下表现为全拒，这是运维能预期的行为，而不是悄悄敞开。
//!
//! ## 三档能力（feature 递进）
//!
//! | feature | 增加什么 |
//! |---------|---------|
//! | 仅本 crate（默认关闭其余两项） | IP / CIDR 名单 + 默认策略 |
//! | `path-rules` | 路径（精确/前缀/后缀）与头部（UA/Referer/任意头）规则 |
//! | `dynamic-list` | 运行时带 TTL 的封禁与解禁（有容量上界） |
//!
//! ## 两条绕不过去的安全口径
//!
//! 1. **只有可信代理链才允许采信 `X-Forwarded-For`**。`PeerInfo::trust_proxy` 为假时，
//!    判定一律用实际对端地址 —— 否则任何人加一个头就能扮成内网。
//! 2. **路径规则必须同时比对原始路径与百分号解码后的路径**。只比原始串的话
//!    `/admin` 规则会被 `/%61dmin` 绕开。

pub mod error;
pub mod net;

#[cfg(feature = "dynamic-list")]
pub mod dynamic;

pub use error::{AclError, Result};
pub use net::Cidr;

#[cfg(feature = "dynamic-list")]
pub use dynamic::DynamicList;

use std::net::IpAddr;

#[cfg(feature = "dynamic-list")]
use std::time::Duration;

use xorevia_core::context::BoxFuture;
use xorevia_core::http::headers::KnownHeader;
use xorevia_core::http::{HeaderMap, Request, Response, StatusCode};
use xorevia_core::util::extensions::Extensions;
use xorevia_middleware::{Middleware, Next};
use xorevia_telemetry as telemetry;

/// 判定结论。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    Allow,
    Deny,
}

/// 常用地址类别：一次追加一整类，避免手写多条 CIDR 时漏段。
///
/// 列的是"运维说这句话时指的全体段"，v4 与 v6 都要齐 ——
/// 只写 `fc00::/7` 会漏掉链路本地 `fe80::/10`，只写 `127.0.0.0/8` 会漏掉 `::1`。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IpRange {
    /// v4：`10/8`、`172.16/12`、`192.168/16`、`169.254/16`；
    /// v6：唯一本地 `fc00::/7`、链路本地 `fe80::/10`
    Private,
    /// v4：`127/8`；v6：`::1/128`
    Loopback,
    /// v4：TEST-NET-1..3；v6：`2001:db8::/32`（写文档与测试夹具该用的段）
    Documentation,
}

impl IpRange {
    /// 该类别覆盖的所有段。
    pub fn cidrs(self) -> Vec<Cidr> {
        let literals: &[&str] = match self {
            IpRange::Private => &[
                "10.0.0.0/8",
                "172.16.0.0/12",
                "192.168.0.0/16",
                "169.254.0.0/16",
                "fc00::/7",
                "fe80::/10",
            ],
            IpRange::Loopback => &["127.0.0.0/8", "::1/128"],
            IpRange::Documentation => &[
                "192.0.2.0/24",
                "198.51.100.0/24",
                "203.0.113.0/24",
                "2001:db8::/32",
            ],
        };
        literals
            .iter()
            .map(|s| Cidr::parse(s).unwrap_or_else(|e| panic!("内置地址段 {s} 竟然非法：{e}")))
            .collect()
    }
}

/// 路径匹配方式。
#[cfg(feature = "path-rules")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PathMatch {
    /// 完全相等
    Exact(String),
    /// 前缀（Nginx `location /prefix` 的常用语义）
    Prefix(String),
    /// 后缀（用来挡 `*.php`、`*.env` 这类）
    Suffix(String),
}

/// 路径规则匹配的平台折叠（13 C-188，第八轮"ACL 口径"）。
///
/// 静态引擎按**文件系统**解析请求路径：Windows 上大小写不敏感——`/Admin`
/// 与 `/admin` 指向同一份文件，按字节比较的 ACL 会被改写大小绕过。这里把
/// **规则与请求两侧**都折叠到平台口径：
/// - Windows：ASCII 大小写折叠（与 NTFS 的不敏感语义对齐）；
/// - 其他平台：文件系统大小写敏感，保持字节原样。
///
/// 8.3 短名（`GIT~1`）的完整展开需要文件系统，ACL 没有挂载根的上下文：
/// 动态路由按解码路径**字节匹配**，短名别名永远到不了路由，不受影响；
/// 由 ACL 保护静态文件的 Windows 部署，应以 ServeDir 的
/// `canonical_path_denied`（canonical 之后逐段复查）为准——余量登记在
/// 13 的缺陷条目里。
#[cfg(feature = "path-rules")]
fn fold_path(path: &str) -> String {
    #[cfg(target_os = "windows")]
    {
        path.to_ascii_lowercase()
    }
    #[cfg(not(target_os = "windows"))]
    {
        path.to_string()
    }
}

/// 按路由树同口径比较路径段（丢弃空段），避免 `//admin/x`、`/api//admin/x`
/// 因字面前缀不匹配而绕过 `/admin` 规则。规则尾部的 `/` 不改变段语义。
#[cfg(feature = "path-rules")]
fn path_prefix_matches(path: &str, prefix: &str) -> bool {
    let mut actual = path.split('/').filter(|s| !s.is_empty());
    let mut expected = prefix.split('/').filter(|s| !s.is_empty());
    loop {
        match (expected.next(), actual.next()) {
            (None, _) => return true,
            (Some(_), None) => return false,
            (Some(want), Some(got)) if want == got => continue,
            (Some(_), Some(_)) => return false,
        }
    }
}

#[cfg(feature = "path-rules")]
fn path_segments_equal(path: &str, expected: &str) -> bool {
    let actual: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    let want: Vec<&str> = expected.split('/').filter(|s| !s.is_empty()).collect();
    actual == want
}

#[cfg(feature = "path-rules")]
impl PathMatch {
    fn matches(&self, path: &str) -> bool {
        let p = fold_path(path);
        match self {
            PathMatch::Exact(s) => path_segments_equal(&p, &fold_path(s)),
            PathMatch::Prefix(s) => path_prefix_matches(&p, &fold_path(s)),
            PathMatch::Suffix(s) => p.ends_with(&fold_path(s)),
        }
    }
}

/// 头部值匹配方式。
#[cfg(feature = "path-rules")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ValueMatch {
    /// 头存在即可（不关心值）
    Present,
    /// 相等（ASCII 大小写不敏感比较值里的 token 意义不大，这里按整值比较）
    Equals(String),
    /// 前缀（`curl/`、`python-requests/` 这类指纹）
    Prefix(String),
}

#[cfg(feature = "path-rules")]
impl ValueMatch {
    fn matches(&self, value: &[u8]) -> bool {
        let v = String::from_utf8_lossy(value);
        match self {
            ValueMatch::Present => true,
            ValueMatch::Equals(s) => v.eq_ignore_ascii_case(s),
            ValueMatch::Prefix(s) => v.to_ascii_lowercase().starts_with(&s.to_ascii_lowercase()),
        }
    }
}

/// 头部规则：名字按 ASCII 大小写不敏感。
#[cfg(feature = "path-rules")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeaderRule {
    pub name: String,
    pub value: ValueMatch,
}

/// 一条规则。谓词组之间的关系是：**组内"或"，组间"与"**。
///
/// 即：`ips` 里任一段命中 且 `paths` 里任一模式命中 且 `headers` 全部满足 → 整条命中。
/// 某个组为空表示该维度不设限。全空就是兜底规则。
#[derive(Clone, Debug)]
pub struct Rule {
    pub decision: Decision,
    pub ips: Vec<Cidr>,
    #[cfg(feature = "path-rules")]
    pub paths: Vec<PathMatch>,
    #[cfg(feature = "path-rules")]
    pub headers: Vec<HeaderRule>,
}

impl Rule {
    pub fn deny() -> RuleBuilder {
        RuleBuilder::new(Decision::Deny)
    }

    pub fn allow() -> RuleBuilder {
        RuleBuilder::new(Decision::Allow)
    }
}

/// 规则构造器。写错的输入不会"被跳过"，而是在 [`RuleBuilder::build`] 处统一报错。
#[derive(Clone, Debug)]
pub struct RuleBuilder {
    decision: Decision,
    ips: Vec<Cidr>,
    #[cfg(feature = "path-rules")]
    paths: Vec<PathMatch>,
    #[cfg(feature = "path-rules")]
    headers: Vec<HeaderRule>,
    errors: Vec<AclError>,
}

impl RuleBuilder {
    fn new(decision: Decision) -> RuleBuilder {
        RuleBuilder {
            decision,
            ips: Vec::new(),
            #[cfg(feature = "path-rules")]
            paths: Vec::new(),
            #[cfg(feature = "path-rules")]
            headers: Vec::new(),
            errors: Vec::new(),
        }
    }

    /// 追加一个 CIDR（或单地址）。写法非法只记错，不改变已有效的其它谓词。
    pub fn ip(mut self, cidr: &str) -> RuleBuilder {
        match Cidr::parse(cidr) {
            Ok(c) => self.ips.push(c),
            Err(e) => self.errors.push(e),
        }
        self
    }

    pub fn cidr(mut self, c: Cidr) -> RuleBuilder {
        self.ips.push(c);
        self
    }

    /// 追加一整类常用地址段，省掉手写 8 条 CIDR 的出错机会。
    ///
    /// 特别是 IPv6：`只放内网` 若只写 `fc00::/7` 会漏掉链路本地 `fe80::/10`，
    /// 而 `127.0.0.1` 与 `::1` 的差别在双栈机上会直接决定放不放行。
    pub fn range(mut self, r: IpRange) -> RuleBuilder {
        self.ips.extend(r.cidrs());
        self
    }

    #[cfg(feature = "path-rules")]
    pub fn path_exact(mut self, path: &str) -> RuleBuilder {
        self.paths.push(PathMatch::Exact(path.to_string()));
        self
    }

    #[cfg(feature = "path-rules")]
    pub fn path_prefix(mut self, path: &str) -> RuleBuilder {
        self.paths.push(PathMatch::Prefix(path.to_string()));
        self
    }

    #[cfg(feature = "path-rules")]
    pub fn path_suffix(mut self, suffix: &str) -> RuleBuilder {
        self.paths.push(PathMatch::Suffix(suffix.to_string()));
        self
    }

    /// 匹配任意请求头。UA 与 Referer 只是它的常用特例，值都属不可信输入：
    /// 用来筛掉脚本流量可以，**绝不可当作身份凭据**。
    #[cfg(feature = "path-rules")]
    pub fn header(mut self, name: &str, value: ValueMatch) -> RuleBuilder {
        self.headers.push(HeaderRule {
            name: name.to_ascii_lowercase(),
            value,
        });
        self
    }

    #[cfg(feature = "path-rules")]
    pub fn user_agent_prefix(self, prefix: &str) -> RuleBuilder {
        self.header("user-agent", ValueMatch::Prefix(prefix.to_string()))
    }

    #[cfg(feature = "path-rules")]
    pub fn referer_equals(self, referer: &str) -> RuleBuilder {
        self.header("referer", ValueMatch::Equals(referer.to_string()))
    }

    /// 结束构造；有任何非法输入都报错，绝不返回一条"少了一部分条件"的规则。
    pub fn build(self) -> Result<Rule> {
        if let Some(e) = self.errors.into_iter().next() {
            return Err(e);
        }
        Ok(Rule {
            decision: self.decision,
            ips: self.ips,
            #[cfg(feature = "path-rules")]
            paths: self.paths,
            #[cfg(feature = "path-rules")]
            headers: self.headers,
        })
    }
}

/// 名单集合：有序规则 + 默认策略（+ 可选动态名单）。
#[derive(Clone, Debug)]
pub struct Acl {
    rules: Vec<Rule>,
    default: Decision,
    deny_status: StatusCode,
    deny_message: String,
    #[cfg(feature = "dynamic-list")]
    dynamic: std::sync::Arc<DynamicList>,
}

impl Default for Acl {
    fn default() -> Acl {
        Acl::new()
    }
}

impl Acl {
    pub fn new() -> Acl {
        Acl {
            rules: Vec::new(),
            default: Decision::Allow,
            deny_status: StatusCode::FORBIDDEN,
            deny_message: "forbidden".to_string(),
            #[cfg(feature = "dynamic-list")]
            dynamic: std::sync::Arc::new(DynamicList::new(4096)),
        }
    }

    pub fn default_allow(mut self) -> Acl {
        self.default = Decision::Allow;
        self
    }

    /// 默认拒绝：白名单模式。此时"拿不到来源地址"也会被判拒，这是有意的。
    pub fn default_deny(mut self) -> Acl {
        self.default = Decision::Deny;
        self
    }

    /// 追加一条已构造好的规则。
    pub fn push(mut self, rule: Rule) -> Acl {
        self.rules.push(rule);
        self
    }

    /// 追加一条构造器产出的规则；规则非法则整个 `Acl` 构造失败。
    #[allow(clippy::should_implement_trait)] // builder 语义，返回 Result 而非 std::ops::Add。
    pub fn add(self, b: RuleBuilder) -> Result<Acl> {
        Ok(self.push(b.build()?))
    }

    /// 便捷：封一个段（等价于 `Rule::deny().ip(s)` 追加到末尾）。
    pub fn deny_ip(self, cidr: &str) -> Result<Acl> {
        self.add(Rule::deny().ip(cidr))
    }

    /// 便捷：放一个段。
    pub fn allow_ip(self, cidr: &str) -> Result<Acl> {
        self.add(Rule::allow().ip(cidr))
    }

    /// 改拒绝时的状态码（有人偏好 404 以免暴露端点存在）。
    pub fn deny_status(mut self, status: StatusCode) -> Acl {
        self.deny_status = status;
        self
    }

    pub fn deny_message(mut self, msg: impl Into<String>) -> Acl {
        self.deny_message = msg.into();
        self
    }

    pub fn rules_len(&self) -> usize {
        self.rules.len()
    }

    #[cfg(feature = "dynamic-list")]
    pub fn with_dynamic_capacity(mut self, max: usize) -> Acl {
        self.dynamic = std::sync::Arc::new(DynamicList::new(max));
        self
    }

    /// 动态名单句柄（供管理端封禁/解禁）。
    #[cfg(feature = "dynamic-list")]
    pub fn dynamic(&self) -> &DynamicList {
        &self.dynamic
    }

    /// 按"请求已知的三要素"判定。`decoded` 是百分号解码后的路径，两者都要比。
    pub fn judge(
        &self,
        ip: Option<IpAddr>,
        path: &str,
        decoded: &str,
        headers: &HeaderMap,
    ) -> Decision {
        #[cfg(feature = "dynamic-list")]
        if let Some(addr) = ip
            && self.dynamic.is_banned(addr)
        {
            return Decision::Deny;
        }
        for rule in &self.rules {
            if matches(rule, ip, path, decoded, headers) {
                return rule.decision;
            }
        }
        self.default
    }

    /// 从请求本身判定（连接层注入的 `PeerInfo` 决定信任边界）。
    pub fn check_request(&self, req: &Request) -> Decision {
        let ext = req.extensions();
        let ip = resolve_ip(ext, req.headers());
        let raw = req.path().to_string();
        let decoded = req.uri().decoded_path().into_owned();
        self.judge(ip, &raw, &decoded, req.headers())
    }

    fn deny_response(&self) -> Response {
        let body = serde_json::json!({
            "error": self.deny_message,
            "code": "ACL_DENIED",
        });
        Response::builder()
            .status(self.deny_status)
            .header(KnownHeader::ContentType, "application/json; charset=utf-8")
            .body(xorevia_core::http::Body::fixed(body.to_string()))
    }
}

/// 逐条规则的谓词匹配：组内"或"，组间"与"，空组不设限。
fn matches(
    rule: &Rule,
    ip: Option<IpAddr>,
    path: &str,
    decoded: &str,
    headers: &HeaderMap,
) -> bool {
    if !rule.ips.is_empty() {
        // 段非空却没有地址：无法证实来源，视为不匹配（绝不"猜测命中"）
        let Some(addr) = ip else { return false };
        if !rule.ips.iter().any(|c| c.contains(addr)) {
            return false;
        }
    }
    paths_match(rule, path, decoded) && headers_match(rule, headers)
}

#[cfg(feature = "path-rules")]
fn paths_match(rule: &Rule, path: &str, decoded: &str) -> bool {
    rule.paths.is_empty()
        || rule
            .paths
            .iter()
            .any(|p| p.matches(path) || p.matches(decoded))
}

#[cfg(not(feature = "path-rules"))]
fn paths_match(_rule: &Rule, _path: &str, _decoded: &str) -> bool {
    true
}

#[cfg(feature = "path-rules")]
fn headers_match(rule: &Rule, headers: &HeaderMap) -> bool {
    rule.headers.iter().all(|h| {
        headers
            .get(h.name.as_str())
            .is_some_and(|v| h.value.matches(v))
    })
}

#[cfg(not(feature = "path-rules"))]
fn headers_match(_rule: &Rule, _headers: &HeaderMap) -> bool {
    true
}

/// 判定用的来源地址：直接复用 `xorevia-core` 的**唯一**口径。
///
/// 这里曾经有一份自己的实现，取 `X-Forwarded-For` **最左**值；而
/// `Request::client_ip` 是另一套。两份口径并存，且 ACL 那份比框架那份更宽松——
/// 客户端带一行 `X-Forwarded-For: 10.0.0.1` 就能过掉 `allow 10.0.0.0/8`
/// （第七轮 H-3）。现在全部归到 [`xorevia_core::http::request::client_ip_from`]：
/// `trust_proxy` 为假用 TCP 对端，为真取**最右**段。
fn resolve_ip(ext: &Extensions, headers: &HeaderMap) -> Option<IpAddr> {
    xorevia_core::http::request::client_ip_from(ext, headers)
}

/// 客户端 IP 的对外视图（管理端与日志用）。
pub fn client_ip(req: &Request) -> Option<IpAddr> {
    resolve_ip(req.extensions(), req.headers())
}

impl<S> Middleware<S> for Acl
where
    S: Clone + Send + Sync + 'static,
{
    fn handle<'a>(&'a self, req: Request, next: Next<'a, S>) -> BoxFuture<'a, Response> {
        std::boxed::Box::pin(async move {
            if self.check_request(&req) == Decision::Deny {
                telemetry::info(
                    "acl",
                    &format!(
                        "拒绝 {} {}（来源 {:?}）",
                        String::from_utf8_lossy(req.method().as_bytes()),
                        req.path(),
                        client_ip(&req)
                    ),
                );
                return self.deny_response();
            }
            next.run(req).await
        })
    }
}

/// 动态封禁的便捷封装：把"限流判定异常"这类事件落成一条有 TTL 的封禁。
///
/// 返回 `Ok(false)` 表示动态名单已满而没写进去 —— 必须让调用方看得见，
/// 不能"调用成功但其实什么都没发生"。
#[cfg(feature = "dynamic-list")]
pub fn ban(acl: &Acl, cidr: &str, ttl: Duration) -> Result<bool> {
    let c = Cidr::parse(cidr)?;
    Ok(acl.dynamic().ban(c, ttl))
}

#[cfg(test)]
mod tests {
    use super::*;
    use xorevia_core::context::PeerInfo;
    use xorevia_core::http::Body;
    use xorevia_middleware::Endpoint;
    use std::sync::Arc;

    #[derive(Clone)]
    struct St;

    /// 内层是否被调用，用来证明"拒绝必须短路"。
    #[derive(Clone)]
    struct Spy(Arc<std::sync::atomic::AtomicBool>);

    impl Endpoint<St> for Spy {
        fn call<'a>(&'a self, _req: Request, _state: &'a St) -> BoxFuture<'a, Response> {
            self.0.store(true, std::sync::atomic::Ordering::SeqCst);
            std::boxed::Box::pin(async { Response::text("inner") })
        }
    }

    fn req_with(path: &str, headers: &[(&str, &str)], peer: Option<(IpAddr, bool)>) -> Request {
        use xorevia_core::http::Method;
        let mut map = HeaderMap::new();
        for (k, v) in headers {
            map.append(*k, *v);
        }
        let mut r = Request::build(Method::Get, path, map, Body::Empty).expect("构造应当成功");
        if let Some((addr, trust)) = peer {
            r.extensions_mut().insert(PeerInfo {
                addr: std::net::SocketAddr::new(addr, 40000),
                trust_proxy: trust,
            });
        }
        r
    }

    async fn run(acl: Acl, req: Request) -> (Response, bool) {
        let hit = Spy(Arc::new(std::sync::atomic::AtomicBool::new(false)));
        let layer: Arc<dyn Middleware<St>> = Arc::new(acl);
        let resp = Next::new(&[layer], &St, &hit).run(req).await;
        (resp, hit.0.load(std::sync::atomic::Ordering::SeqCst))
    }

    #[test]
    fn default_policy_decides_when_no_rule_matches() {
        let acl = Acl::new();
        let ip: IpAddr = "1.2.3.4".parse().unwrap();
        assert_eq!(
            acl.judge(Some(ip), "/x", "/x", &HeaderMap::new()),
            Decision::Allow
        );

        let acl = Acl::new().default_deny();
        assert_eq!(
            acl.judge(Some(ip), "/x", "/x", &HeaderMap::new()),
            Decision::Deny
        );
    }

    #[test]
    fn rules_are_ordered_first_match_wins() {
        // 先放内网再封全部：顺序颠倒结果就颠倒，这是 Nginx allow/deny 的读法
        let acl = Acl::new()
            .allow_ip("10.0.0.0/8")
            .unwrap()
            .deny_ip("0.0.0.0/0")
            .unwrap();
        let inside: IpAddr = "10.9.9.9".parse().unwrap();
        let outside: IpAddr = "66.66.66.66".parse().unwrap();
        assert_eq!(
            acl.judge(Some(inside), "/", "/", &HeaderMap::new()),
            Decision::Allow
        );
        assert_eq!(
            acl.judge(Some(outside), "/", "/", &HeaderMap::new()),
            Decision::Deny
        );

        let reversed = Acl::new()
            .deny_ip("0.0.0.0/0")
            .unwrap()
            .allow_ip("10.0.0.0/8")
            .unwrap();
        assert_eq!(
            reversed.judge(Some(inside), "/", "/", &HeaderMap::new()),
            Decision::Deny,
            "兜底在前时后面的白名单不该生效"
        );
    }

    #[test]
    fn cidr_boundary_is_enforced_exactly() {
        let acl = Acl::new().deny_ip("10.20.0.0/16").unwrap();
        let f = |s: &str| acl.judge(Some(s.parse().unwrap()), "/", "/", &HeaderMap::new());
        assert_eq!(f("10.20.0.0"), Decision::Deny);
        assert_eq!(f("10.20.255.255"), Decision::Deny);
        assert_eq!(f("10.21.0.1"), Decision::Allow);
        assert_eq!(f("9.20.0.1"), Decision::Allow);

        // 反过来的白名单模式：段外的必须落回默认拒绝
        let wl = Acl::new().default_deny().allow_ip("10.20.0.0/16").unwrap();
        let g = |s: &str| wl.judge(Some(s.parse().unwrap()), "/", "/", &HeaderMap::new());
        assert_eq!(g("10.20.7.7"), Decision::Allow);
        assert_eq!(g("10.21.7.7"), Decision::Deny);
    }

    #[test]
    fn untrusted_forwarded_header_cannot_spoof_the_source() {
        // 白名单只放内网；外部攻击者在头里写自己是内网必须没用
        let acl = Acl::new().default_deny().allow_ip("10.0.0.0/8").unwrap();
        let attacker: IpAddr = "203.0.113.7".parse().unwrap();
        // ① 不可信代理：头根本不看
        let req = req_with(
            "/admin",
            &[("x-forwarded-for", "10.0.0.1")],
            Some((attacker, false)),
        );
        assert_eq!(acl.check_request(&req), Decision::Deny);
        assert_eq!(client_ip(&req), Some(attacker));

        // ② 可信代理 + 客户端自带 `10.0.0.1`：代理按惯例**追加**真实对端，
        //    所以链的最右段才是真来源。修复前这里取最左（10.0.0.1）会放行，
        //    等于一行请求头绕过整段白名单（第七轮 H-3）。
        let req = req_with(
            "/admin",
            &[("x-forwarded-for", "10.0.0.1, 203.0.113.7")],
            Some((attacker, true)),
        );
        assert_eq!(
            client_ip(&req).map(|s| s.to_string()).as_deref(),
            Some("203.0.113.7"),
            "必须取最右段（代理追加的真实来源），不是客户端自称的最左段"
        );
        assert_eq!(acl.check_request(&req), Decision::Deny);

        // ③ 真实的内网客户端经可信代理：代理只写它看到的地址 → 命中白名单
        let req = req_with(
            "/admin",
            &[("x-forwarded-for", "10.1.2.3")],
            Some(("192.0.2.10".parse().unwrap(), true)),
        );
        assert_eq!(
            client_ip(&req).map(|s| s.to_string()).as_deref(),
            Some("10.1.2.3")
        );
        assert_eq!(acl.check_request(&req), Decision::Allow);
    }

    #[test]
    fn mapped_v6_in_forwarded_header_is_normalized() {
        let acl = Acl::new().default_deny().allow_ip("10.0.0.0/8").unwrap();
        let peer: IpAddr = "203.0.113.7".parse().unwrap();
        let req = req_with(
            "/x",
            &[("x-forwarded-for", "::ffff:10.1.1.1")],
            Some((peer, true)),
        );
        assert_eq!(acl.check_request(&req), Decision::Allow);
    }

    #[test]
    fn garbage_forwarded_header_falls_back_to_the_real_peer() {
        let peer: IpAddr = "192.0.2.5".parse().unwrap();
        let req = req_with(
            "/x",
            &[("x-forwarded-for", "not-an-ip")],
            Some((peer, true)),
        );
        assert_eq!(
            client_ip(&req),
            Some(peer),
            "解不出来就退回实际对端，绝不猜"
        );
    }

    #[test]
    fn missing_peer_info_uses_the_default_policy() {
        let req = req_with("/x", &[("x-forwarded-for", "10.0.0.1")], None);
        assert_eq!(client_ip(&req), None);
        assert_eq!(
            Acl::new().default_deny().check_request(&req),
            Decision::Deny,
            "证实不了来源时 deny-by-default 必须拒，而不是放行"
        );
        // 有 IP 段限定的规则也不能被"未知来源"命中
        let acl = Acl::new().allow_ip("10.0.0.0/8").unwrap();
        assert_eq!(
            acl.judge(None, "/", "/", &HeaderMap::new()),
            Decision::Allow,
            "无规则命中→默认放行"
        );
    }

    #[test]
    fn builder_rejects_a_malformed_cidr_instead_of_dropping_it() {
        let e = Rule::deny()
            .ip("10.0.0.0/33")
            .build()
            .expect_err("应当失败");
        assert!(e.to_string().contains("10.0.0.0/33"), "{e}");
        let e = Acl::new().deny_ip("garbage").expect_err("Acl 层也必须报错");
        assert!(!e.why.is_empty());
        // 混合写错：只要有一条非法就整体失败，绝不留下"少了一半条件"的规则
        let e = Rule::deny()
            .ip("10.0.0.0/8")
            .ip("oops")
            .build()
            .unwrap_err();
        assert!(e.input.contains("oops"));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn deny_short_circuits_and_returns_json() {
        let acl = Acl::new().default_deny().deny_ip("0.0.0.0/0").unwrap();
        let req = req_with("/x", &[], Some(("1.2.3.4".parse().unwrap(), false)));
        let (resp, called) = run(acl, req).await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        assert!(!called, "被拒的请求绝不能进到内层");
        let body = String::from_utf8_lossy(resp.body().as_bytes().unwrap_or_default()).into_owned();
        assert!(body.contains("ACL_DENIED"), "{body}");
        assert!(
            resp.headers()
                .get(KnownHeader::ContentType)
                .is_some_and(|v| v.starts_with(b"application/json")),
            "拒绝响应也要有正确的内容类型"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn allow_reaches_the_inner_endpoint() {
        let acl = Acl::new().deny_ip("233.0.0.0/8").unwrap();
        let req = req_with("/x", &[], Some(("1.2.3.4".parse().unwrap(), false)));
        let (resp, called) = run(acl, req).await;
        assert!(called);
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn deny_status_can_be_masqueraded_as_not_found() {
        let acl = Acl::new()
            .default_deny()
            .deny_status(StatusCode::NOT_FOUND)
            .deny_message("hidden");
        let req = req_with("/secret", &[], Some(("1.2.3.4".parse().unwrap(), false)));
        let (resp, called) = run(acl, req).await;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
        assert!(!called);
        assert!(
            String::from_utf8_lossy(resp.body().as_bytes().unwrap_or_default()).contains("hidden")
        );
    }

    #[cfg(feature = "path-rules")]
    #[test]
    fn percent_encoded_path_cannot_dodge_a_prefix_rule() {
        // 只比原始串的话，`/%61dmin` 就绕开了 `/admin`
        let acl = Acl::new()
            .default_allow()
            .add(Rule::deny().path_prefix("/admin"))
            .unwrap();
        let peer: IpAddr = "1.2.3.4".parse().unwrap();
        assert_eq!(
            acl.check_request(&req_with("/admin", &[], Some((peer, false)))),
            Decision::Deny
        );
        let enc = req_with("/%61dmin", &[], Some((peer, false)));
        assert_eq!(enc.uri().decoded_path(), "/admin", "夹具本身要先成立");
        assert_eq!(
            acl.check_request(&enc),
            Decision::Deny,
            "解码后的路径必须一起参与判定"
        );

        let exact = Acl::new()
            .default_allow()
            .add(Rule::deny().path_exact("/internal"))
            .unwrap();
        assert_eq!(
            exact.judge(Some(peer), "/internal", "/internal", &HeaderMap::new()),
            Decision::Deny
        );
        assert_eq!(
            exact.judge(Some(peer), "/internal/2", "/internal/2", &HeaderMap::new()),
            Decision::Allow,
            "精确匹配不该吃掉子路径"
        );

        let suffix = Acl::new()
            .default_allow()
            .add(Rule::deny().path_suffix(".env"))
            .unwrap();
        assert_eq!(
            suffix.judge(Some(peer), "/.env", "/.env", &HeaderMap::new()),
            Decision::Deny
        );
    }

    #[cfg(feature = "path-rules")]
    #[test]
    fn empty_segments_cannot_bypass_exact_or_prefix_rules() {
        let peer: IpAddr = "1.2.3.4".parse().unwrap();
        let prefix = Acl::new()
            .default_allow()
            .add(Rule::deny().path_prefix("/admin"))
            .unwrap();
        for path in ["//admin/x", "/admin//x", "///admin/x"] {
            assert_eq!(
                prefix.judge(Some(peer), path, path, &HeaderMap::new()),
                Decision::Deny,
                "前缀规则必须与路由树一样忽略空段: {path}"
            );
        }
        assert_eq!(
            prefix.judge(Some(peer), "/administrator", "/administrator", &HeaderMap::new()),
            Decision::Allow,
            "段边界不能退化成字符串 starts_with"
        );

        let exact = Acl::new()
            .default_allow()
            .add(Rule::deny().path_exact("/admin"))
            .unwrap();
        let nested = Acl::new()
            .default_allow()
            .add(Rule::deny().path_prefix("/api/admin"))
            .unwrap();
        assert_eq!(
            nested.judge(Some(peer), "/api//admin/x", "/api//admin/x", &HeaderMap::new()),
            Decision::Deny,
            "前缀中间的空段也必须与路由分段一致"
        );
        assert_eq!(
            exact.judge(Some(peer), "//admin", "//admin", &HeaderMap::new()),
            Decision::Deny
        );
        assert_eq!(
            exact.judge(Some(peer), "/admin/x", "/admin/x", &HeaderMap::new()),
            Decision::Allow
        );
    }

    /// 13 C-188：静态引擎按文件系统解析路径，Windows 大小写不敏感——
    /// 按字节比较的规则会被改写大小绕过。规则与请求两侧都要折叠。
    #[cfg(all(feature = "path-rules", target_os = "windows"))]
    #[test]
    fn path_rules_fold_case_like_the_windows_filesystem() {
        let peer: IpAddr = "203.0.113.9".parse().unwrap();
        let acl = Acl::new()
            .default_allow()
            .add(Rule::deny().path_exact("/admin"))
            .unwrap();
        assert_eq!(
            acl.judge(Some(peer), "/ADMIN", "/ADMIN", &HeaderMap::new()),
            Decision::Deny,
            "大小写改写不得绕过精确规则"
        );
        let prefix = Acl::new()
            .default_allow()
            .add(Rule::deny().path_prefix("/internal/api"))
            .unwrap();
        assert_eq!(
            prefix.judge(
                Some(peer),
                "/Internal/API/keys",
                "/Internal/API/keys",
                &HeaderMap::new()
            ),
            Decision::Deny,
            "大小写改写不得绕过前缀规则"
        );
        let exact = Acl::new()
            .default_allow()
            .add(Rule::deny().path_exact("/admin"))
            .unwrap();
        assert_eq!(
            exact.judge(
                Some(peer),
                "/administrator",
                "/administrator",
                &HeaderMap::new()
            ),
            Decision::Allow,
            "折叠后的精确口径不变（administrator 不是 admin）"
        );
    }

    /// 大小写敏感文件系统上保持字节口径（13 C-188 的另一侧）。
    #[cfg(all(feature = "path-rules", not(target_os = "windows")))]
    #[test]
    fn path_rules_stay_byte_exact_where_the_filesystem_is_case_sensitive() {
        let peer: IpAddr = "203.0.113.9".parse().unwrap();
        let acl = Acl::new()
            .default_allow()
            .add(Rule::deny().path_exact("/admin"))
            .unwrap();
        assert_eq!(
            acl.judge(Some(peer), "/ADMIN", "/ADMIN", &HeaderMap::new()),
            Decision::Allow,
            "大小写敏感平台上字节口径不变"
        );
    }

    #[cfg(feature = "path-rules")]
    #[test]
    fn header_rules_are_conjunctive_and_case_insensitive_on_names() {
        let acl = Acl::new()
            .default_allow()
            .add(
                Rule::deny()
                    .path_prefix("/download")
                    .user_agent_prefix("curl/")
                    .referer_equals("https://evil.example"),
            )
            .unwrap();
        let peer: IpAddr = "1.2.3.4".parse().unwrap();

        let both = req_with(
            "/download",
            &[
                ("User-Agent", "curl/8.0"),
                ("referer", "https://evil.example"),
            ],
            Some((peer, false)),
        );
        assert_eq!(acl.check_request(&both), Decision::Deny);

        let only_ua = req_with(
            "/download",
            &[("user-agent", "curl/8.0")],
            Some((peer, false)),
        );
        assert_eq!(
            acl.check_request(&only_ua),
            Decision::Allow,
            "多个头部条件是\"与\"，缺一个就不该命中"
        );

        let browser = req_with(
            "/download",
            &[
                ("user-agent", "Mozilla/5.0"),
                ("referer", "https://evil.example"),
            ],
            Some((peer, false)),
        );
        assert_eq!(acl.check_request(&browser), Decision::Allow);
    }

    #[cfg(feature = "path-rules")]
    #[test]
    fn present_match_needs_only_the_header_to_exist() {
        let acl = Acl::new()
            .default_allow()
            .add(Rule::deny().header("x-internal-probe", ValueMatch::Present))
            .unwrap();
        let peer: IpAddr = "1.2.3.4".parse().unwrap();
        assert_eq!(
            acl.judge(
                Some(peer),
                "/",
                "/",
                &req_with("/", &[("X-Internal-Probe", "1")], Some((peer, false)))
                    .headers()
                    .clone()
            ),
            Decision::Deny
        );
        assert_eq!(
            acl.judge(Some(peer), "/", "/", &HeaderMap::new()),
            Decision::Allow
        );
    }

    #[test]
    fn range_covers_both_families() {
        let acl = Acl::new()
            .default_deny()
            .add(Rule::allow().range(IpRange::Private))
            .unwrap();
        let j = |s: &str| acl.judge(Some(s.parse().unwrap()), "/", "/", &HeaderMap::new());
        for ok in [
            "10.1.1.1",
            "172.16.5.5",
            "192.168.1.1",
            "169.254.9.9",
            "fd12::1",
            "fe80::42",
        ] {
            assert_eq!(j(ok), Decision::Allow, "{ok} 应算内网");
        }
        for no in ["8.8.8.8", "172.32.0.1", "2001:db8::1"] {
            assert_eq!(j(no), Decision::Deny, "{no} 不该被算进内网");
        }
        assert_eq!(
            j("::ffff:10.1.1.1"),
            Decision::Allow,
            "双栈交上来的 v4-mapped 必须走同一条判定"
        );

        let lb = Acl::new()
            .default_deny()
            .add(Rule::allow().range(IpRange::Loopback))
            .unwrap();
        let g = |s: &str| lb.judge(Some(s.parse().unwrap()), "/", "/", &HeaderMap::new());
        assert_eq!(g("127.0.0.1"), Decision::Allow);
        assert_eq!(
            g("::1"),
            Decision::Allow,
            "只写 127/8 就会在 v6 机器上漏放本机"
        );
        assert_eq!(g("10.0.0.1"), Decision::Deny);
        assert_eq!(IpRange::Documentation.cidrs().len(), 4);
    }

    #[test]
    fn cidr_can_be_written_with_brackets() {
        // 运维自然写法：`[2001:db8::1]/128`
        let acl = Acl::new()
            .default_deny()
            .allow_ip("[2001:db8::1]/128")
            .unwrap();
        assert_eq!(
            acl.judge(
                Some("2001:db8::1".parse().unwrap()),
                "/",
                "/",
                &HeaderMap::new()
            ),
            Decision::Allow
        );
    }

    #[test]
    fn forwarded_header_accepts_bracketed_and_zoned_v6() {
        let peer: IpAddr = "203.0.113.7".parse().unwrap();
        let acl = Acl::new().default_deny().allow_ip("2001:db8::/32").unwrap();
        let req = req_with(
            "/x",
            &[("x-forwarded-for", "[2001:db8::9]")],
            Some((peer, true)),
        );
        assert_eq!(client_ip(&req), Some("2001:db8::9".parse().unwrap()));
        assert_eq!(acl.check_request(&req), Decision::Allow);

        let ula = Acl::new().default_deny().allow_ip("fc00::/7").unwrap();
        let req = req_with(
            "/x",
            &[("x-forwarded-for", "fd00::7%eth0")],
            Some((peer, true)),
        );
        assert_eq!(
            ula.check_request(&req),
            Decision::Allow,
            "链路本地的 zone 只是网卡限定，不该让名单失配"
        );
    }

    #[cfg(feature = "dynamic-list")]
    #[test]
    fn dynamic_ban_blocks_even_an_allowlisted_network() {
        // 动态名单优先于静态规则：运维拉黑一个内网主机不该被白名单救回去
        let acl = Acl::new().default_deny().allow_ip("10.0.0.0/8").unwrap();
        let inside: IpAddr = "10.1.1.1".parse().unwrap();
        assert_eq!(
            acl.judge(Some(inside), "/", "/", &HeaderMap::new()),
            Decision::Allow
        );

        assert!(ban(&acl, "10.1.1.0/28", Duration::from_secs(60)).unwrap());
        assert_eq!(
            acl.judge(Some(inside), "/", "/", &HeaderMap::new()),
            Decision::Deny
        );
        assert_eq!(
            acl.judge(
                Some("10.2.2.2".parse().unwrap()),
                "/",
                "/",
                &HeaderMap::new()
            ),
            Decision::Allow,
            "封的只是那个段"
        );

        let snap = acl.dynamic().snapshot();
        assert_eq!(snap.len(), 1);
        assert!(acl.dynamic().pardon(&Cidr::parse("10.1.1.0/28").unwrap()));
        assert_eq!(
            acl.judge(Some(inside), "/", "/", &HeaderMap::new()),
            Decision::Allow
        );
    }

    #[cfg(feature = "dynamic-list")]
    #[test]
    fn dynamic_capacity_is_bounded_and_visible() {
        let acl = Acl::new()
            .with_dynamic_capacity(2)
            .default_deny()
            .allow_ip("10.0.0.0/8")
            .unwrap();
        assert!(ban(&acl, "1.1.1.1/32", Duration::from_secs(60)).unwrap());
        assert!(ban(&acl, "2.2.2.2/32", Duration::from_secs(60)).unwrap());
        assert!(
            !ban(&acl, "3.3.3.3/32", Duration::from_secs(60)).unwrap(),
            "满了必须报 false，而不是悄悄丢掉一条封禁"
        );
        assert_eq!(acl.dynamic().rejected_writes(), 1);
        assert_eq!(
            ban(&acl, "not-a-cidr", Duration::from_secs(1))
                .unwrap_err()
                .input,
            "not-a-cidr"
        );
    }
}
