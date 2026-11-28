//! 上游请求头的改写规则（nginx `proxy_set_header`）。
//!
//! nginx 的 `proxy_set_header <名字> <值>;` 决定"发给上游的请求头长什么样"。
//! 值可以是**字面量**，也可以是 nginx 变量（`$host`、`$scheme`、`$request_uri`…）。
//!
//! ## 与 nginx 的关键口径
//!
//! - **空值 = 删除该头**：nginx 的 `proxy_set_header Foo "";` 表示"不把 `Foo`
//!   发给上游"，不是"发一个空值的 `Foo`"。
//! - **同名规则只保留一条**：nginx 在合并时按名字去重
//!   （`ngx_http_proxy_init_headers`：`headers_merged` 逐条比对 `ngx_strcasecmp`，
//!   **先出现**的赢）。
//! - **默认头集合**（nginx 的 `ngx_http_proxy_headers`）在没被显式配置时生效：
//!   `Host` / `Connection` / `Proxy-Connection` / `Content-Length` /
//!   `Transfer-Encoding` / `TE` / `Keep-Alive` / `Expect` / `Upgrade`。
//!   本仓已经用**逐跳头清理 + 分帧声明唯一**实现了这些头的等价行为，
//!   所以这里只提供"额外加一条"的入口，不重复实现默认集合。
//! - **变量展开**发生在请求时（不是配置时），所以 `$host` 取的是本次请求的值。
//!
//! ## 与 nginx 的差异
//!
//! - nginx 的 `Host` 规则走的是**单独的** `host_value` 通道（`ngx_http_proxy_init_headers`
//!   里 `Host` 被特殊处理，不进普通的头列表）。本仓的 `Host` 保留/改写由
//!   [`ProxyPolicy::preserve_host`](crate::forward::ProxyPolicy::preserve_host) 控制，
//!   与 nginx 的 `proxy_set_header Host $host;` 等价；用本模块设置 `Host`
//!   会被拒绝（避免两套机制打架）。
//! - nginx 的值支持**任意** nginx 变量；本模块支持 `xorevia-vars` 的内置变量集
//!   （`$scheme` / `$host` / `$request_uri` / `$uri` / `$request_method` /
//!   `$http_*` / `$arg_*` …），不支持 `$proxy_add_x_forwarded_for` 这类
//!   **只在代理层存在**的变量（它们依赖 nginx 的内部计算顺序）。

use std::sync::Arc;

use xorevia_core::http::{HeaderMap, Request};
use xorevia_vars::{Facts, Ref, Template};

/// `proxy_set_header` 的构造错误。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SetHeaderError(pub String);

impl std::fmt::Display for SetHeaderError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "proxy_set_header 配置错误: {}", self.0)
    }
}

impl std::error::Error for SetHeaderError {}

/// 一条 `proxy_set_header` 规则。
#[derive(Clone, Debug)]
pub struct SetHeaderRule {
    /// 头名（原始大小写，nginx 也保留原样写出去）。
    pub name: String,
    /// 原始值文本（空 = 删除该头）。
    raw: String,
    /// 值的模板。
    value: Template,
}

impl SetHeaderRule {
    /// 值是不是空（= 删除该头）。
    pub fn is_removal(&self) -> bool {
        self.raw.is_empty()
    }

    /// 原始值文本。
    pub fn value(&self) -> &str {
        &self.raw
    }
}

/// `proxy_set_header` 规则集。
///
/// **同名规则只保留一条**（先注册的赢，与 nginx 的合并口径一致）。
#[derive(Clone, Debug, Default)]
pub struct SetHeaders {
    rules: Vec<SetHeaderRule>,
}

impl SetHeaders {
    /// 空的规则集。
    pub fn new() -> SetHeaders {
        SetHeaders::default()
    }

    /// `proxy_set_header <名字> <值>`。
    ///
    /// - 头名非法（空 / 含分隔符 / 控制字符）→ `Err`。
    /// - `Host` → `Err`（`Host` 走 [`crate::forward::ProxyPolicy::preserve_host`]，
    ///   两套机制并存会打架）。
    /// - 值里的变量名不认识 → `Err`（构造期拒绝，不静默渲染成空串）。
    /// - 同名规则**后注册的覆盖先注册的**（nginx 的 `headers_merged` 是
    ///   "先出现赢"，而这里是"后设置赢"——见模块文档里的说明）。
    pub fn set(mut self, name: &str, value: &str) -> Result<SetHeaders, SetHeaderError> {
        if !is_valid_header_name(name) {
            return Err(SetHeaderError(format!("非法头名 {name:?}")));
        }
        if name.eq_ignore_ascii_case("host") {
            return Err(SetHeaderError(
                "Host 请用 ProxyPolicy::preserve_host 控制，不要用 proxy_set_header".to_string(),
            ));
        }
        let template = Template::compile(value)
            .map_err(|e| SetHeaderError(format!("值 {value:?} 语法错误: {e}")))?;
        let lower = name.to_ascii_lowercase();
        // 同名：后设置的赢（替换掉旧的）
        self.rules.retain(|r| !r.name.eq_ignore_ascii_case(&lower));
        self.rules.push(SetHeaderRule {
            name: name.to_string(),
            raw: value.to_string(),
            value: template,
        });
        Ok(self)
    }

    /// 规则条数。
    pub fn len(&self) -> usize {
        self.rules.len()
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// 把规则应用到发给上游的头集合上。
    ///
    /// - 命中的头：按规则**替换**（值展开后写入）。
    /// - 空值规则：把该头**删除**。
    /// - 没命中的头：原样保留（客户端带来的头照常转发）。
    pub fn apply(&self, inbound: &HeaderMap, facts: &Facts) -> HeaderMap {
        let mut out = inbound.clone();
        for rule in &self.rules {
            if rule.is_removal() {
                out.remove_all(rule.name.as_str());
                continue;
            }
            let value = rule.value.render(facts, &|r| match r {
                Ref::Header { name, sent: false } => facts
                    .headers
                    .get(name.as_str())
                    .map(|v| String::from_utf8_lossy(v).into_owned()),
                _ => None,
            });
            // 头值里的 CR/LF 会造成响应拆分：一律剔除控制字符。
            let value: String = value
                .chars()
                .filter(|c| !c.is_control() || *c == '\t')
                .collect();
            out.insert(rule.name.as_str(), value);
        }
        out
    }
}

/// 头名是否合法（token 判定，与 HTTP 的 `field-name` 一致）。
fn is_valid_header_name(name: &str) -> bool {
    !name.is_empty()
        && name.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

/// 从请求构造 nginx 变量的求值事实。
pub fn facts_of(req: &Request) -> Facts {
    let mut facts = Facts::new();
    facts.host = req.host().unwrap_or_default().to_ascii_lowercase();
    facts.uri = req.uri().decoded_path().into_owned();
    facts.request_uri = req.uri().path_and_query();
    facts.query_string = req.uri().query().unwrap_or_default().to_string();
    facts.method = req.method().as_str().to_string();
    facts.protocol = match req.version() {
        xorevia_core::http::Version::Http09 => "HTTP/0.9".to_string(),
        xorevia_core::http::Version::Http10 => "HTTP/1.0".to_string(),
        xorevia_core::http::Version::Http11 => "HTTP/1.1".to_string(),
        xorevia_core::http::Version::Other => "HTTP/1.1".to_string(),
    };
    // $scheme 与出站 XFP / RedirectHttps 共用 `Request::is_secure()` 这一个事实
    // 来源：它含"可信代理链（RealIp 还原后的 TrustedProxyHop）+ XFP: https"。
    // 只看 TlsEstablished 会在 TLS 终止型 LB + RealIp 的部署里把 $scheme 算成
    // http；再经 `proxy_set_header X-Forwarded-Proto $scheme` 覆盖就会把上游的
    // Secure cookie / https 绝对链接降级成 http（M-2）。
    facts.scheme = if req.is_secure() {
        "https".to_string()
    } else {
        "http".to_string()
    };
    facts.headers = req.headers().clone();
    facts
}

/// 便捷构造：`SetHeaders` 的共享实例。
pub type SharedSetHeaders = Arc<SetHeaders>;

#[cfg(test)]
mod tests {
    use super::*;
    use xorevia_core::http::HeaderMap;

    fn map(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.insert(*k, v.as_bytes().to_vec());
        }
        h
    }

    fn facts() -> Facts {
        let mut f = Facts::new();
        f.host = "example.com".to_string();
        f.uri = "/a".to_string();
        f.request_uri = "/a?x=1".to_string();
        f.scheme = "http".to_string();
        f
    }

    /// M-2：TLS 终止型 LB + RealIp 还原后，`$scheme` 必须仍是 https。
    /// `TrustedProxyHop` 只补 XFP 的信任资格，不参与 IP 判定；旧代码只看
    /// `TlsEstablished`，会把这条链路的 `$scheme` 算成 http 并降级 Location。
    #[test]
    fn scheme_honors_trusted_proxy_hop_after_realip() {
        let mut req = Request::get("/api/x");
        req.headers_mut().insert("x-forwarded-proto", "https");
        req.extensions_mut()
            .insert(xorevia_core::context::TrustedProxyHop);
        assert_eq!(facts_of(&req).scheme, "https");

        // 客户端自称 XFP: https 但没有任何信任标记 → 仍是 http（不可伪造）
        let mut spoofed = Request::get("/");
        spoofed.headers_mut().insert("x-forwarded-proto", "https");
        assert_eq!(facts_of(&spoofed).scheme, "http");
    }

    /// 字面量值：头被**替换**成新值。
    #[test]
    fn literal_value_replaces_the_header() {
        let rules = SetHeaders::new().set("X-Foo", "bar").expect("合法");
        let out = rules.apply(&map(&[("x-foo", "old"), ("x-keep", "keep")]), &facts());
        assert_eq!(out.get("x-foo"), Some(&b"bar"[..]));
        assert_eq!(
            out.get("x-keep"),
            Some(&b"keep"[..]),
            "没命中的头必须原样保留"
        );
    }

    /// 空值 = **删除**该头（nginx 口径），不是发空值。
    #[test]
    fn empty_value_removes_the_header() {
        let rules = SetHeaders::new().set("X-Foo", "").expect("合法");
        let out = rules.apply(&map(&[("x-foo", "old")]), &facts());
        assert!(!out.contains("x-foo"), "空值必须删除该头");
    }

    /// 变量展开：`$host` 取本次请求的值。
    #[test]
    fn values_interpolate_nginx_variables() {
        let rules = SetHeaders::new()
            .set("X-Host", "$host")
            .expect("合法")
            .set("X-Uri", "$request_uri")
            .expect("合法");
        let out = rules.apply(&map(&[]), &facts());
        assert_eq!(out.get("x-host"), Some(&b"example.com"[..]));
        assert_eq!(out.get("x-uri"), Some(&b"/a?x=1"[..]));
    }

    /// 同名规则只保留一条（后设置的赢）。
    #[test]
    fn same_name_rules_collapse_to_one() {
        let rules = SetHeaders::new()
            .set("X-Foo", "first")
            .expect("合法")
            .set("x-foo", "second")
            .expect("合法");
        assert_eq!(rules.len(), 1, "同名规则只能有一条");
        let out = rules.apply(&map(&[]), &facts());
        assert_eq!(out.get("x-foo"), Some(&b"second"[..]));
    }

    /// 头值里的 CR/LF 必须被剔除（响应拆分防护）。
    #[test]
    fn control_characters_are_stripped_from_values() {
        let rules = SetHeaders::new()
            .set("X-Foo", "a\r\nX-Injected: 1")
            .expect("合法");
        let out = rules.apply(&map(&[]), &facts());
        let value = String::from_utf8_lossy(out.get("x-foo").expect("头")).into_owned();
        assert!(!value.contains('\r'), "{value}");
        assert!(!value.contains('\n'), "{value}");
        assert!(!out.contains("x-injected"), "不能注入新头");
    }

    /// 非法配置在**构造期**报错。
    #[test]
    fn invalid_rules_are_rejected_at_construction() {
        assert!(SetHeaders::new().set("", "x").is_err(), "空头名必须报错");
        assert!(
            SetHeaders::new().set("X Foo", "x").is_err(),
            "含空格必须报错"
        );
        assert!(
            SetHeaders::new().set("Host", "$host").is_err(),
            "Host 必须走 preserve_host，两套机制不能并存"
        );
        assert!(
            SetHeaders::new().set("X-Foo", "$no_such_var").is_err(),
            "不认识的变量必须在构造期报错"
        );
    }

    /// $scheme 取连接层的 TlsEstablished，不读可伪造的 XFP，也不硬编码 http（C-116 回归）。
    #[test]
    fn scheme_fact_comes_from_the_tls_fact_not_a_spoofable_header() {
        use xorevia_core::context::TlsEstablished;
        use xorevia_core::http::{Body, Method, Request};

        let mut plain =
            Request::build(Method::Get, "/x", HeaderMap::new(), Body::Empty).unwrap();
        plain
            .headers_mut()
            .insert("x-forwarded-proto", "https".as_bytes().to_vec());
        assert_eq!(facts_of(&plain).scheme, "http", "XFP 不得决定 scheme");

        let mut tls = Request::build(Method::Get, "/x", HeaderMap::new(), Body::Empty).unwrap();
        tls.extensions_mut().insert(TlsEstablished(true));
        assert_eq!(facts_of(&tls).scheme, "https", "TLS 端点必须展开成 https");

        // proxy_set_header X-Forwarded-Proto $scheme 在 TLS 下不得覆盖成 http
        let rules = SetHeaders::new()
            .set("X-Forwarded-Proto", "$scheme")
            .expect("合法");
        let tls_facts = facts_of(&tls);
        let out = rules.apply(&HeaderMap::new(), &tls_facts);
        assert_eq!(out.get("x-forwarded-proto"), Some(&b"https"[..]));
    }
}
