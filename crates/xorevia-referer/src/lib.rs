//! # xorevia-referer —— Referer 防盗链（nginx `valid_referers` 的可审计子集）
//!
//! nginx 的写法是"先算变量、再用 `if` 判决"：
//!
//! ```nginx
//! valid_referers none blocked server_names *.example.com example.com;
//! if ($invalid_referer) { return 403; }
//! ```
//!
//! Xorevia 没有 `if` 配置语言，所以这里把它收成一个中间件 + 一个请求变量：
//!
//! - 每次请求写 `$invalid_referer`：非法为 `"1"`，合法为**空串**（与 nginx 同口径），
//!   可直接用于 `Headers::named` / `log_format` / SSI；
//! - 默认**拒绝**非法 Referer（403），`enforce(false)` 退回 nginx 的"只设变量"形态。
//!
//! ```
//! use xorevia_referer::Referer;
//!
//! let guard = Referer::new()
//!     .none()                                        // 允许没有 Referer（地址栏直接访问）
//!     .blocked()                                     // 允许被代理/防火墙抹掉的形态
//!     .server_names(&["example.com", "*.example.com"]) // 精确 + 子域通配
//!     .expect("名单合法");
//! # let _ = guard;
//! ```
//!
//! ## 判定口径（与 nginx 的差异都写在这里）
//!
//! | Referer | 判定 | 放行条件 |
//! |---------|------|----------|
//! | 缺失 | [`Verdict::Missing`] | 声明了 [`Referer::none`] |
//! | 存在但不是 `http(s)://host/...` | [`Verdict::Blocked`] | 声明了 [`Referer::blocked`] |
//! | 主机名命中名单 | [`Verdict::Valid`] | 恒放行 |
//! | 主机名不在名单 | [`Verdict::Invalid`] | 恒拒绝（`$invalid_referer = "1"`） |
//!
//! 明确不支持 / 有取舍的部分：
//!
//! - **`server_names` 关键字**：Xorevia 的中间件在装配期构造，拿不到虚拟主机表；
//!   要按本站域名放行就显式列出（`xorevia-vhost` 的站点名可以复用同一份字符串常量）；
//! - **正则名字**（`~\.google\.` / `~*`）已支持，按书写顺序在字面/通配名之后匹配；
//!   正则写坏在构造期报错，不会留到请求路径上变成"永不命中"；
//! - **`*.example.com` 只匹配子域，不匹配裸域**（nginx 文档给出的示例即此语义）；
//!   裸域请单独列 `example.com`；
//! - Referer 是**客户端可伪造**的，它只挡"顺手盗链"，不能当访问控制；真正的
//!   授权请用 `xorevia-acl` / `xorevia-basic-auth` / `xorevia-secure-link`。

use std::fmt;
use std::sync::Arc;

use xorevia_core::context::{BoxFuture, RequestVars};
use xorevia_core::error::AppError;
use xorevia_core::http::headers::KnownHeader;
use xorevia_core::http::{IntoResponse, Request, Response, StatusCode};
use xorevia_core::util::addr::split_authority;
use xorevia_middleware::{Middleware, Next};
use xorevia_vars::{Facts, NamedSource};

/// 构造期错误：写错的名字必须启动即报错，绝不静默变成"永不命中"的规则。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RefererError {
    /// 空名字 / 非法字符 / 位置不对的通配符 / 编译不过的正则
    BadName(String),
}

impl fmt::Display for RefererError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RefererError::BadName(name) => {
                write!(
                    f,
                    "非法 valid_referers 名字: {name:?}（支持 host / *.host / host.* / ~正则 / ~*正则）"
                )
            }
        }
    }
}

impl std::error::Error for RefererError {}

/// 一条名单规则。
///
/// `PartialEq` 手工实现：`Regex` 变体按"模式 + 大小写敏感"比较。
#[derive(Clone, Debug)]
enum Name {
    /// 精确主机名（小写、已去尾点）
    Exact(String),
    /// `*.example.com`：匹配 `x.example.com` / `x.y.example.com`，**不**匹配裸域
    SubdomainOf(String),
    /// `example.*`：匹配 `example.` 后接任意后缀
    TopLevelOf(String),
    /// `~正则` / `~*正则`：nginx 的 `valid_referers ~\.example\.com;`
    ///
    /// 正则匹配的是 **referer 的主机名**（不是整个 URL），与 nginx 一致。
    Regex(xorevia_regex::Regex),
}

impl PartialEq for Name {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Name::Exact(a), Name::Exact(b)) => a == b,
            (Name::SubdomainOf(a), Name::SubdomainOf(b)) => a == b,
            (Name::TopLevelOf(a), Name::TopLevelOf(b)) => a == b,
            (Name::Regex(a), Name::Regex(b)) => {
                a.pattern() == b.pattern() && a.is_case_insensitive() == b.is_case_insensitive()
            }
            _ => false,
        }
    }
}

impl Eq for Name {}

impl Name {
    fn matches(&self, host: &str) -> bool {
        match self {
            Name::Exact(name) => host == name,
            Name::SubdomainOf(base) => {
                host.len() > base.len()
                    && host.ends_with(base.as_str())
                    && host.as_bytes()[host.len() - base.len() - 1] == b'.'
            }
            Name::TopLevelOf(prefix) => {
                host.len() > prefix.len()
                    && host.starts_with(prefix.as_str())
                    && host.as_bytes()[prefix.len()] == b'.'
            }
            Name::Regex(regex) => regex.is_match(host),
        }
    }

    fn parse(raw: &str) -> std::result::Result<Name, RefererError> {
        let trimmed = raw.trim();
        // nginx 的正则形态：`~` 敏感 / `~*` 不敏感
        if let Some(pattern) = trimmed.strip_prefix("~*") {
            if pattern.is_empty() {
                return Err(RefererError::BadName(raw.to_string()));
            }
            return xorevia_regex::Regex::new_ci(pattern)
                .map(Name::Regex)
                .map_err(|_| RefererError::BadName(raw.to_string()));
        }
        if let Some(pattern) = trimmed.strip_prefix('~') {
            if pattern.is_empty() {
                return Err(RefererError::BadName(raw.to_string()));
            }
            return xorevia_regex::Regex::new(pattern)
                .map(Name::Regex)
                .map_err(|_| RefererError::BadName(raw.to_string()));
        }
        let lowered = trimmed.trim_end_matches('.').to_ascii_lowercase();
        if let Some(rest) = lowered.strip_prefix("*.") {
            return host_ok(rest)
                .then_some(Name::SubdomainOf(rest.to_string()))
                .ok_or_else(|| RefererError::BadName(raw.to_string()));
        }
        if let Some(rest) = lowered.strip_suffix(".*") {
            return host_ok(rest)
                .then_some(Name::TopLevelOf(rest.to_string()))
                .ok_or_else(|| RefererError::BadName(raw.to_string()));
        }
        // 其余任何形态（含把 `*` 放中间的、正则 `~`）一律拒绝：宁可启动失败，
        // 也不要留一条看起来配了、实际永不命中的规则。
        host_ok(&lowered)
            .then_some(Name::Exact(lowered))
            .ok_or_else(|| RefererError::BadName(raw.to_string()))
    }
}

/// 主机名字面量的合法性：只允许字母数字、`-`、`.`、`_`，且不出现空标签。
fn host_ok(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && !host.starts_with('.')
        && !host.ends_with('.')
        && !host.contains("..")
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'))
}

/// 单次请求的 Referer 判定结论。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// 没有 Referer 头
    Missing,
    /// 有，但不是可解析的 `http(s)://host/...`（代理/防火墙抹掉、或隐私策略写的伪值）
    Blocked,
    /// 主机名命中名单
    Valid,
    /// 主机名不在名单内 → `$invalid_referer = "1"`
    Invalid,
}

impl Verdict {
    /// 该结论在 `allow_none` / `allow_blocked` 下是否放行。
    fn allowed(self, allow_none: bool, allow_blocked: bool) -> bool {
        match self {
            Verdict::Missing => allow_none,
            Verdict::Blocked => allow_blocked,
            Verdict::Valid => true,
            Verdict::Invalid => false,
        }
    }
}

/// Referer 防盗链中间件 + `$invalid_referer` 变量源。
#[derive(Clone, Debug)]
pub struct Referer {
    allow_none: bool,
    allow_blocked: bool,
    names: Vec<Name>,
    status: StatusCode,
    enforce: bool,
}

impl Default for Referer {
    fn default() -> Referer {
        Referer::new()
    }
}

impl Referer {
    /// 默认口径：不放行缺失、不放行 blocked、无名单、非法即 403。
    pub fn new() -> Referer {
        Referer {
            allow_none: false,
            allow_blocked: false,
            names: Vec::new(),
            status: StatusCode::FORBIDDEN,
            enforce: true,
        }
    }

    /// 允许**没有** Referer 的请求（nginx `none`）。
    ///
    /// 关掉它意味着"地址栏直接打开/书签访问"也会被拒——多数防盗链场景都要开。
    pub fn none(mut self) -> Referer {
        self.allow_none = true;
        self
    }

    /// 允许**有 Referer 但解析不出主机**的请求（nginx `blocked`）。
    ///
    /// 典型来源：隐私代理把 Referer 改写成占位串、旧客户端只发相对路径。
    /// 打开它就等于放行"说不清来源"的流量，是否可接受应由业务决定。
    pub fn blocked(mut self) -> Referer {
        self.allow_blocked = true;
        self
    }

    /// 设定主机名名单：`example.com`（精确）、`*.example.com`（子域）、`example.*`（任意后缀）。
    pub fn server_names(mut self, names: &[&str]) -> std::result::Result<Referer, RefererError> {
        for raw in names {
            self.names.push(Name::parse(raw)?);
        }
        Ok(self)
    }

    /// 非法时的响应状态（默认 403）。
    pub fn status(mut self, status: StatusCode) -> Referer {
        self.status = status;
        self
    }

    /// `false` = 只写 `$invalid_referer`、不拒绝（nginx 的"只设变量"形态）。
    pub fn enforce(mut self, yes: bool) -> Referer {
        self.enforce = yes;
        self
    }

    /// 判定一个 Referer 头值。
    ///
    /// 只有**头不存在**才算 `Missing`；存在但为空/纯空白按 `Blocked` 处理
    /// （与 nginx 一致：值解析不出主机就归 blocked，而不是当作"没有 Referer"）。
    pub fn check(&self, value: Option<&str>) -> Verdict {
        let Some(raw) = value else {
            return Verdict::Missing;
        };
        if raw.trim().is_empty() {
            return Verdict::Blocked;
        }
        let Some(host) = referer_host(raw) else {
            return Verdict::Blocked;
        };
        if self.names.iter().any(|name| name.matches(&host)) {
            Verdict::Valid
        } else {
            Verdict::Invalid
        }
    }

    /// 该结论是否放行（含 `none` / `blocked` 的开关）。
    pub fn allows(&self, verdict: Verdict) -> bool {
        verdict.allowed(self.allow_none, self.allow_blocked)
    }

    pub fn layer<S>(self) -> Arc<dyn Middleware<S>>
    where
        S: Clone + Send + Sync + 'static,
    {
        Arc::new(self)
    }
}

/// 从 Referer 头里抠出小写主机名。
///
/// 只认 `http://` / `https://`（大小写不敏感）与协议相对的 `//host/...`；
/// 其余（`ftp://`、裸 `xyz`、`/relative`）算"blocked"，与 nginx 一致。
fn referer_host(raw: &str) -> Option<String> {
    let value = raw.trim();
    let rest = strip_scheme(value)?;
    // authority 到第一个 `/`、`?`、`#` 为止
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let mut authority = &rest[..end];
    // userinfo 不属于主机名
    if let Some((_, host)) = authority.rsplit_once('@') {
        authority = host;
    }
    let parsed = split_authority(authority)?;
    let host = parsed.host.trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() { None } else { Some(host) }
}

/// 去掉 `http://` / `https://`（大小写不敏感）或协议相对的 `//`；其余形态返回 `None`。
fn strip_scheme(value: &str) -> Option<&str> {
    if value.len() >= 7 && value.as_bytes()[..7].eq_ignore_ascii_case(b"http://") {
        Some(&value[7..])
    } else if value.len() >= 8 && value.as_bytes()[..8].eq_ignore_ascii_case(b"https://") {
        Some(&value[8..])
    } else {
        value.strip_prefix("//")
    }
}

impl NamedSource for Referer {
    fn names(&self) -> Vec<String> {
        vec!["invalid_referer".to_string()]
    }

    fn value(&self, name: &str, facts: &Facts) -> Option<String> {
        facts.request_vars.get(name).map(str::to_string)
    }
}

impl<S> Middleware<S> for Referer
where
    S: Clone + Send + Sync + 'static,
{
    fn handle<'a>(&'a self, mut req: Request, next: Next<'a, S>) -> BoxFuture<'a, Response> {
        Box::pin(async move {
            let raw = req
                .headers()
                .get(KnownHeader::Referer)
                .map(|value| String::from_utf8_lossy(value).into_owned());
            let verdict = self.check(raw.as_deref());
            let invalid = matches!(verdict, Verdict::Invalid);
            let mut vars = req
                .extensions()
                .get::<RequestVars>()
                .cloned()
                .unwrap_or_default();
            // nginx 口径：非法是 "1"，合法是空串（不是 "0"）
            vars.set("invalid_referer", if invalid { "1" } else { "" });
            req.extensions_mut().insert(vars);

            if !self.allows(verdict) && self.enforce {
                return AppError::custom(
                    self.status,
                    format!(
                        "Referer 不在允许名单内（{}）",
                        match verdict {
                            Verdict::Missing => "缺少 Referer",
                            Verdict::Blocked => "Referer 无法解析",
                            Verdict::Invalid => "来源站点未授权",
                            Verdict::Valid => unreachable!("合法结论不会走到拒绝分支"),
                        }
                    ),
                )
                .into_response();
            }
            next.run(req).await
        })
    }

    fn name(&self) -> &str {
        "Referer"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use xorevia_core::http::{Body, HeaderMap, Method};
    use xorevia_middleware::Endpoint;

    fn guard() -> Referer {
        Referer::new()
            .none()
            .blocked()
            .server_names(&["example.com", "*.example.com", "example.*", "cdn.test"])
            .expect("名单合法")
    }

    #[test]
    fn missing_and_blocked_follow_their_switches() {
        assert_eq!(guard().check(None), Verdict::Missing);
        // 头存在但为空：nginx 归 blocked（不是"没有 Referer"）
        assert_eq!(guard().check(Some("   ")), Verdict::Blocked);
        assert_eq!(guard().check(Some("xyz")), Verdict::Blocked);
        assert_eq!(guard().check(Some("ftp://example.com/a")), Verdict::Blocked);
        assert_eq!(guard().check(Some("/relative/page")), Verdict::Blocked);

        let strict = Referer::new();
        assert!(!strict.allows(Verdict::Missing));
        assert!(!strict.allows(Verdict::Blocked));
        assert!(guard().allows(Verdict::Missing));
        assert!(guard().allows(Verdict::Blocked));
        assert!(!guard().allows(Verdict::Invalid));
    }

    #[test]
    fn hosts_are_extracted_case_insensitively_and_port_is_ignored() {
        assert_eq!(
            guard().check(Some("https://WWW.Example.COM:8443/x?y=1")),
            Verdict::Valid
        );
        assert_eq!(
            guard().check(Some("http://user:pw@cdn.test/a")),
            Verdict::Valid
        );
        assert_eq!(guard().check(Some("//cdn.test/a")), Verdict::Valid);
        assert_eq!(guard().check(Some("https://[::1]:8443/")), Verdict::Invalid);
    }

    #[test]
    fn wildcard_semantics_are_documented_ones() {
        // *.example.com：只匹配子域
        assert_eq!(
            guard().check(Some("https://a.example.com/")),
            Verdict::Valid
        );
        assert_eq!(
            guard().check(Some("https://a.b.example.com/")),
            Verdict::Valid
        );
        // 裸域靠单独列出的 example.com 命中
        assert_eq!(guard().check(Some("https://example.com/")), Verdict::Valid);
        // example.*：顶层后缀通配
        assert_eq!(guard().check(Some("https://example.org/")), Verdict::Valid);
        assert_eq!(
            guard().check(Some("https://example.co.uk/")),
            Verdict::Valid
        );
        // 不是子域、也没有显式列出 → 拒绝
        assert_eq!(
            guard().check(Some("https://notexample.com/")),
            Verdict::Invalid
        );
        // 后缀相同但标签边界不同：`xexample.com` 不是 `*.example.com` 的子域
        let sub_only = Referer::new()
            .none()
            .server_names(&["*.example.com"])
            .unwrap();
        assert_eq!(
            sub_only.check(Some("https://xexample.com/")),
            Verdict::Invalid
        );
        assert_eq!(
            sub_only.check(Some("https://example.com/")),
            Verdict::Invalid
        );
    }

    #[test]
    fn bad_names_fail_at_construction() {
        // `~` / `~*` 现在是**支持**的写法，所以不在这个名单里；
        // 但空正则、括号不闭合的正则仍然必须构造期报错。
        for bad in [
            "",
            "  ",
            "*",
            "~",           // 空正则
            "~*",          // 空 ~*
            "~^(unclosed", // 括号不闭合
            "a..b",
            "*.",
            ".*",
            "exa mple.com",
            "http://x",
        ] {
            assert!(
                Referer::new().server_names(&[bad]).is_err(),
                "{bad:?} 必须被拒绝"
            );
        }
    }

    /// `valid_referers ~\.example\.com;`：正则对**主机名**生效。
    #[test]
    fn regex_referer_rules_match_the_host() {
        let r = Referer::new()
            .server_names(&[r"~\.example\.com$"])
            .expect("合法");
        assert_eq!(r.check(Some("https://a.example.com/x")), Verdict::Valid);
        assert_eq!(r.check(Some("https://example.com/x")), Verdict::Invalid);
        assert_eq!(
            r.check(Some("https://evil.com/?u=.example.com")),
            Verdict::Invalid,
            "正则匹配的是主机名，不能被查询串糊弄"
        );
    }

    /// `~*` 折叠大小写。
    #[test]
    fn case_insensitive_regex_referer_rule() {
        // 模式本身写大写：只有 `~*` 才可能命中（`~` 会因大小写不符而落空）
        let r = Referer::new()
            .server_names(&[r"~*EXAMPLE\.COM$"])
            .expect("合法");
        assert_eq!(r.check(Some("https://a.example.com/x")), Verdict::Valid);
        let r = Referer::new()
            .server_names(&[r"~EXAMPLE\.COM$"])
            .expect("合法");
        assert_eq!(
            r.check(Some("https://a.example.com/x")),
            Verdict::Invalid,
            "`~` 是敏感模式，大写模式配小写主机名不该命中"
        );
    }

    struct EchoVars;
    impl Endpoint<()> for EchoVars {
        fn call<'a>(&'a self, req: Request, _state: &'a ()) -> BoxFuture<'a, Response> {
            std::boxed::Box::pin(async move {
                let vars = req
                    .extensions()
                    .get::<RequestVars>()
                    .cloned()
                    .unwrap_or_default();
                Response::text(vars.get("invalid_referer").unwrap_or("<unset>").to_string())
            })
        }
    }

    fn req(referer: Option<&str>) -> Request {
        let mut r = Request::build(Method::Get, "/", HeaderMap::new(), Body::Empty).unwrap();
        if let Some(value) = referer {
            r.headers_mut().insert(KnownHeader::Referer, value);
        }
        r
    }

    async fn run(referer: Referer, request: Request) -> Response {
        let chain = vec![referer.layer::<()>()];
        Next::new(&chain, &(), &EchoVars).run(request).await
    }

    #[tokio::test]
    async fn middleware_sets_the_variable_and_refuses_hotlinks() {
        let ok = run(guard(), req(Some("https://a.example.com/page"))).await;
        assert_eq!(ok.status(), StatusCode::OK);
        assert_eq!(ok.body().as_bytes().unwrap(), b"");

        let missing = run(guard(), req(None)).await;
        assert_eq!(missing.status(), StatusCode::OK, "none 打开后缺失必须放行");

        let hot = run(guard(), req(Some("https://evil.test/page"))).await;
        assert_eq!(hot.status(), StatusCode::FORBIDDEN);
        assert!(String::from_utf8_lossy(hot.body().as_bytes().unwrap()).contains("来源站点未授权"));
    }

    #[tokio::test]
    async fn enforce_off_only_sets_the_variable() {
        let watch = guard().enforce(false);
        let resp = run(watch, req(Some("https://evil.test/page"))).await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.body().as_bytes().unwrap(), b"1");
    }

    #[tokio::test]
    async fn custom_status_is_honoured() {
        let resp = run(
            guard().status(StatusCode::NOT_FOUND),
            req(Some("https://evil.test/")),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    #[test]
    fn named_source_exposes_the_request_var() {
        let mut facts = Facts::new();
        let mut vars = RequestVars::default();
        vars.set("invalid_referer", "1");
        facts.request_vars = vars;
        let source = guard();
        assert_eq!(source.names(), vec!["invalid_referer".to_string()]);
        assert_eq!(source.value("invalid_referer", &facts), Some("1".into()));
        assert_eq!(source.value("other", &facts), None);
    }
}
