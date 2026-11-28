//! Xorevia 组件：nginx `location` 的匹配器与分发器。
//!
//! nginx 的 `location` 不是一个正则/前缀的散列表，而是**一套有优先级的算法**
//! （`ngx_http_core_find_location`）。本组件照抄那套算法：
//!
//! 1. **`= /exact`**：精确匹配置顶，命中即结束（不再看任何前缀或正则）。
//! 2. **最长前缀**：在前缀集合里取最长的那个。
//!    - 若该前缀带 `^~`，**立即采用它并停止**（不再尝试正则）。
//!    - 否则把它记为"候选"，继续第 3 步。
//! 3. **正则**：按**书写顺序**逐个试，首个命中即采用（正则可含 `~` / `~*`）。
//! 4. 正则全部落空 → 采用第 2 步的最长前缀候选。
//! 5. 都没有 → 走 `fallback`（本组件之外的路由/静态引擎/404）。
//!
//! 这套顺序的两个常见误判，本组件特意按 nginx 的口径做对：
//!
//! - **`^~` 只对"最长前缀"生效**：`location ^~ /a/` 与 `location /a/b/` 同时存在时，
//!   请求 `/a/b/x` 的最长前缀是 `/a/b/`（不带 `^~`），所以**正则仍会被尝试**。
//! - **正则之间不比长短**：`~ \.php$` 写在 `~ ^/admin` 前面时，`/admin/x.php`
//!   命中前者。写法顺序就是优先级。
//!
//! 与 nginx 的差异：`location @named`（命名 location，只供 `error_page` /
//! `try_files` 内部跳转）没有实现——本仓没有内部重定向栈，登记在
//! [`agent/14-Nginx功能对齐.md`](../../../../agent/14-Nginx功能对齐.md)。

use std::sync::Arc;

use xorevia_core::context::BoxFuture;
use xorevia_core::http::{Request, Response};
use xorevia_middleware::Endpoint;
use xorevia_regex::Regex;

/// `location` 构造错误。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LocationError {
    /// 前缀必须 `/` 开头。
    BadPrefix(String),
    /// 精确匹配必须 `/` 开头。
    BadExact(String),
    /// 正则非法。
    BadRegex { pattern: String, reason: String },
    /// 同一前缀重复注册（nginx 是启动期 `duplicate location` 报错）。
    Duplicate(String),
    /// 命名 location 必须 `@` 开头且名字非空。
    BadNamed(String),
}

impl std::fmt::Display for LocationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LocationError::BadPrefix(prefix) => {
                write!(f, "location 前缀 {prefix:?} 必须以 `/` 开头")
            }
            LocationError::BadExact(path) => {
                write!(f, "location = {path:?} 必须以 `/` 开头")
            }
            LocationError::BadRegex { pattern, reason } => {
                write!(f, "location 正则 {pattern:?} 非法: {reason}")
            }
            LocationError::Duplicate(prefix) => {
                write!(f, "location {prefix:?} 重复定义")
            }
            LocationError::BadNamed(name) => {
                write!(f, "location {name:?} 必须是 `@` 开头的命名 location")
            }
        }
    }
}

impl std::error::Error for LocationError {}

/// 分发前的钩子结果（`rewrite` 链据此驱动 `last` / `break`）。
#[derive(Debug)]
pub enum PreOutcome {
    /// 按当前 location 继续分发。
    Continue,
    /// 停止改写链，留在当前 location（nginx `break`）。
    Break,
    /// 停止改写链，按新 URI 重新匹配 location（nginx `last`）。
    Last,
    /// 直接返回响应（`return` / 外部跳转）。
    Respond(Box<Response>),
}

/// 分发前钩子：在命中 location 之后、进入终点之前运行。
///
/// 典型实现是 `rewrite` 指令链（由 `app-shared` 适配），本组件不依赖具体实现，
/// 只按 [`PreOutcome`] 决定是否重新匹配。
pub trait PreDispatch: Send + Sync + std::fmt::Debug {
    fn pre(&self, req: &mut Request) -> PreOutcome;
}

/// 一条 `location` 子句。
struct Clause<S> {
    kind: Kind,
    endpoint: Arc<dyn Endpoint<S>>,
    /// 分发前钩子（改写链）；`None` = 无改写。
    pre: Option<Arc<dyn PreDispatch>>,
}

/// 匹配方式。
enum Kind {
    /// `location = /path`
    Exact(String),
    /// `location /prefix`（普通前缀）
    Prefix(String),
    /// `location ^~ /prefix`（命中后停止正则尝试）
    PrefixNoRegex(String),
    /// `location ~ 正则` / `location ~* 正则`
    Regex { regex: Regex, source: String },
    /// `location @name`（命名 location，只能由内部重定向命中）
    Named(String),
}

impl Kind {
    fn label(&self) -> String {
        match self {
            Kind::Exact(path) => format!("= {path}"),
            Kind::Prefix(prefix) => prefix.clone(),
            Kind::PrefixNoRegex(prefix) => format!("^~ {prefix}"),
            Kind::Regex { source, .. } => format!("~ {source}"),
            Kind::Named(name) => name.clone(),
        }
    }
}

/// 一次命中的描述（供 `Debug`、观测与代理路径改写）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Matched {
    /// 命中的子句标签：`= /x`、`/p`、`^~ /p`、`~ 正则`。
    pub label: String,
    /// 正则命中时的捕获组（`$1`..`$9`，第 0 组是整体）。
    pub captures: Vec<String>,
    /// 精确/前缀子句的路径（正则与命名 location 为 `None`）。
    ///
    /// 反代端点用它做 `proxy_pass` 的前缀剥离（nginx 带 URI 时的改写口径）。
    pub path: Option<String>,
}

/// nginx `location` 表（分发器）。
pub struct Locations<S>
where
    S: Clone + Send + Sync + 'static,
{
    clauses: Vec<Clause<S>>,
}

impl<S> std::fmt::Debug for Locations<S>
where
    S: Clone + Send + Sync + 'static,
{
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Locations")
            .field(
                "clauses",
                &self
                    .clauses
                    .iter()
                    .map(|c| c.kind.label())
                    .collect::<Vec<_>>(),
            )
            .finish()
    }
}

impl<S> Default for Locations<S>
where
    S: Clone + Send + Sync + 'static,
{
    fn default() -> Self {
        Locations::new()
    }
}

impl<S> Locations<S>
where
    S: Clone + Send + Sync + 'static,
{
    /// 空表。
    pub fn new() -> Locations<S> {
        Locations {
            clauses: Vec::new(),
        }
    }

    /// `location = /exact`。
    #[allow(clippy::should_implement_trait)] // builder 语义，返回 Result 而非 std::ops::Add。
    pub fn exact(
        self,
        path: &str,
        endpoint: Arc<dyn Endpoint<S>>,
    ) -> Result<Locations<S>, LocationError> {
        self.exact_pre(path, endpoint, None)
    }

    /// 同 [`Locations::exact`]，额外挂一个分发前钩子（`rewrite` 链）。
    pub fn exact_pre(
        mut self,
        path: &str,
        endpoint: Arc<dyn Endpoint<S>>,
        pre: Option<Arc<dyn PreDispatch>>,
    ) -> Result<Locations<S>, LocationError> {
        if !path.starts_with('/') {
            return Err(LocationError::BadExact(path.to_string()));
        }
        self.clauses.push(Clause {
            kind: Kind::Exact(path.to_string()),
            endpoint,
            pre,
        });
        Ok(self)
    }

    /// `location /prefix`（普通前缀；如果正则命中，正则会盖过它）。
    pub fn prefix(
        self,
        prefix: &str,
        endpoint: Arc<dyn Endpoint<S>>,
    ) -> Result<Locations<S>, LocationError> {
        self.prefix_pre(prefix, endpoint, None)
    }

    /// 同 [`Locations::prefix`]，额外挂一个分发前钩子。
    pub fn prefix_pre(
        mut self,
        prefix: &str,
        endpoint: Arc<dyn Endpoint<S>>,
        pre: Option<Arc<dyn PreDispatch>>,
    ) -> Result<Locations<S>, LocationError> {
        if !prefix.starts_with('/') {
            return Err(LocationError::BadPrefix(prefix.to_string()));
        }
        self.clauses.push(Clause {
            kind: Kind::Prefix(prefix.to_string()),
            endpoint,
            pre,
        });
        Ok(self)
    }

    /// `location ^~ /prefix`（最长前缀命中后不再尝试正则）。
    pub fn prefix_no_regex(
        self,
        prefix: &str,
        endpoint: Arc<dyn Endpoint<S>>,
    ) -> Result<Locations<S>, LocationError> {
        self.prefix_no_regex_pre(prefix, endpoint, None)
    }

    /// 同 [`Locations::prefix_no_regex`]，额外挂一个分发前钩子。
    pub fn prefix_no_regex_pre(
        mut self,
        prefix: &str,
        endpoint: Arc<dyn Endpoint<S>>,
        pre: Option<Arc<dyn PreDispatch>>,
    ) -> Result<Locations<S>, LocationError> {
        if !prefix.starts_with('/') {
            return Err(LocationError::BadPrefix(prefix.to_string()));
        }
        self.clauses.push(Clause {
            kind: Kind::PrefixNoRegex(prefix.to_string()),
            endpoint,
            pre,
        });
        Ok(self)
    }

    /// `location ~ 正则`（`case_insensitive` 对应 `~*`）。
    ///
    /// nginx 里正则 location 匹配的是 **URI（已解码后的路径 + 可选查询串）**，
    /// 本组件用解码后的路径（不含查询串）——这与 `location` 的语义一致：
    /// nginx 的 location 从不匹配查询串。
    pub fn regex(
        self,
        pattern: &str,
        case_insensitive: bool,
        endpoint: Arc<dyn Endpoint<S>>,
    ) -> Result<Locations<S>, LocationError> {
        self.regex_pre(pattern, case_insensitive, endpoint, None)
    }

    /// 同 [`Locations::regex`]，额外挂一个分发前钩子。
    pub fn regex_pre(
        mut self,
        pattern: &str,
        case_insensitive: bool,
        endpoint: Arc<dyn Endpoint<S>>,
        pre: Option<Arc<dyn PreDispatch>>,
    ) -> Result<Locations<S>, LocationError> {
        let regex = if case_insensitive {
            Regex::new_ci(pattern)
        } else {
            Regex::new(pattern)
        }
        .map_err(|e| LocationError::BadRegex {
            pattern: pattern.to_string(),
            reason: e.to_string(),
        })?;
        self.clauses.push(Clause {
            kind: Kind::Regex {
                regex,
                source: pattern.to_string(),
            },
            endpoint,
            pre,
        });
        Ok(self)
    }

    /// 子句数量。
    pub fn len(&self) -> usize {
        self.clauses.len()
    }

    /// `location @name`：命名 location。
    ///
    /// 与 nginx 一致：**不参与 URI 匹配**，只能由 `error_page` / `rewrite ... last` /
    /// `X-Accel-Redirect` 等内部跳转按名字取用。
    pub fn named(
        self,
        name: &str,
        endpoint: Arc<dyn Endpoint<S>>,
    ) -> Result<Locations<S>, LocationError> {
        self.named_pre(name, endpoint, None)
    }

    /// 同 [`Locations::named`]，额外挂一个分发前钩子。
    pub fn named_pre(
        mut self,
        name: &str,
        endpoint: Arc<dyn Endpoint<S>>,
        pre: Option<Arc<dyn PreDispatch>>,
    ) -> Result<Locations<S>, LocationError> {
        if !name.starts_with('@') || name.len() == 1 {
            return Err(LocationError::BadNamed(name.to_string()));
        }
        self.clauses.push(Clause {
            kind: Kind::Named(name.to_string()),
            endpoint,
            pre,
        });
        Ok(self)
    }

    /// 按名字取命名 location；不存在或不是命名 location 时返回 `None`。
    pub fn resolve_named(&self, name: &str) -> Option<Arc<dyn Endpoint<S>>> {
        self.clauses.iter().find_map(|c| match &c.kind {
            Kind::Named(n) if n == name => Some(Arc::clone(&c.endpoint)),
            _ => None,
        })
    }

    pub fn is_empty(&self) -> bool {
        self.clauses.is_empty()
    }

    /// 全部子句标签（按注册顺序）。
    pub fn labels(&self) -> Vec<String> {
        self.clauses.iter().map(|c| c.kind.label()).collect()
    }

    /// 按 nginx 的算法挑出命中的子句下标。
    ///
    /// 返回 `(下标, 正则捕获组)`；正则之外的命中捕获组为空。
    fn pick(&self, path: &str) -> Option<(usize, Vec<String>)> {
        // 与 router 的 segment 语义一致：重复空段不构成另一个 location。
        // 点段仍由协议层统一拒绝，这里不做 dot-segment 归一化。
        let path = normalize_empty_segments(path);
        let path = path.as_ref();
        // 1) 精确匹配
        for (i, clause) in self.clauses.iter().enumerate() {
            if let Kind::Exact(exact) = &clause.kind
                && exact == path
            {
                return Some((i, Vec::new()));
            }
        }
        // 2) 最长前缀（`^~` 与普通前缀一起比长度，`^~` 只在"它自己就是最长"时才截断正则）
        let mut best: Option<(usize, usize)> = None; // (下标, 前缀长度)
        for (i, clause) in self.clauses.iter().enumerate() {
            let prefix = match &clause.kind {
                Kind::Prefix(p) | Kind::PrefixNoRegex(p) => p,
                _ => continue,
            };
            if path.starts_with(prefix.as_str()) && best.is_none_or(|(_, len)| prefix.len() > len) {
                best = Some((i, prefix.len()));
            }
        }
        // 2b) 最长前缀带 `^~` → 立即采用，跳过正则
        if let Some((i, _)) = best
            && matches!(self.clauses[i].kind, Kind::PrefixNoRegex(_))
        {
            return Some((i, Vec::new()));
        }
        // 3) 正则：书写顺序首个命中
        for (i, clause) in self.clauses.iter().enumerate() {
            if let Kind::Regex { regex, .. } = &clause.kind
                && let Some(caps) = regex.find(path)
            {
                let mut groups = Vec::with_capacity(caps.len());
                for g in 0..caps.len() {
                    groups.push(caps.get(g).unwrap_or_default().to_string());
                }
                return Some((i, groups));
            }
        }
        // 4) 回到最长前缀候选
        best.map(|(i, _)| (i, Vec::new()))
    }

    /// 只做匹配、不执行（观测 / 测试 / 诊断用）。
    pub fn resolve(&self, path: &str) -> Option<Matched> {
        let (i, captures) = self.pick(path)?;
        Some(Matched {
            label: self.clauses[i].kind.label(),
            captures,
            path: self.clause_path(i),
        })
    }

    /// 命中子句对应的精确/前缀路径（正则与命名 location 返回 `None`）。
    fn clause_path(&self, i: usize) -> Option<String> {
        match &self.clauses[i].kind {
            Kind::Exact(p) | Kind::Prefix(p) | Kind::PrefixNoRegex(p) => Some(p.clone()),
            Kind::Regex { .. } | Kind::Named(_) => None,
        }
    }
}

/// 合并重复空段并保留尾斜杠；没有重复段时零分配。
fn normalize_empty_segments(path: &str) -> std::borrow::Cow<'_, str> {
    if !path.contains("//") {
        return std::borrow::Cow::Borrowed(path);
    }
    let mut normalized = String::with_capacity(path.len());
    for segment in path.split('/') {
        if !segment.is_empty() {
            normalized.push('/');
            normalized.push_str(segment);
        }
    }
    if path.ends_with('/') || normalized.is_empty() {
        normalized.push('/');
    }
    std::borrow::Cow::Owned(normalized)
}

/// `internal` 守卫：把普通终点包成"仅内部可达"。
///
/// 外部直连没有 [`xorevia_core::context::InternalRedirect`] 标记，一律 404；
/// 内部跳转产生方（`error_page` / `rewrite ... last` / `X-Accel-Redirect`）
/// 在发起跳转时插入标记即可放行。
pub fn internal<S: Clone + Send + Sync + 'static>(
    inner: Arc<dyn Endpoint<S>>,
) -> Arc<dyn Endpoint<S>> {
    Arc::new(InternalEndpoint { inner })
}

struct InternalEndpoint<S> {
    inner: Arc<dyn Endpoint<S>>,
}

/// 判断当前请求是否来自内部跳转（`internal` 守卫的唯一判据）。
fn internal_allowed(req: &Request) -> bool {
    req.extensions()
        .contains::<xorevia_core::context::InternalRedirect>()
}

impl<S> Endpoint<S> for InternalEndpoint<S>
where
    S: Clone + Send + Sync + 'static,
{
    fn call<'a>(&'a self, req: Request, state: &'a S) -> BoxFuture<'a, Response> {
        let allowed = internal_allowed(&req);
        if !allowed {
            return std::boxed::Box::pin(async move {
                Response::builder()
                    .status(xorevia_core::http::StatusCode::NOT_FOUND)
                    .finish()
            });
        }
        self.inner.call(req, state)
    }
}

impl<S> Endpoint<S> for Locations<S>
where
    S: Clone + Send + Sync + 'static,
{
    fn call<'a>(&'a self, req: Request, state: &'a S) -> BoxFuture<'a, Response> {
        std::boxed::Box::pin(async move {
            let mut req = req;
            // nginx 的 rewrite/last 内部重定向上限是 10 次；超过即
            // `rewrite or internal redirection cycle` → 500。
            for _ in 0..10 {
                let path = req.uri().decoded_path().into_owned();
                // `@name`：命名 location 只接受内部跳转（error_page / X-Accel-Redirect 等），
                // 没有 `InternalRedirect` 标记的外部请求一律 404 —— 与 nginx 一致，
                // 命名 location 不参与 URI 匹配，外部也无法用 `@name` 直连。
                let (index, captures) = if path.starts_with('@') {
                    if !internal_allowed(&req) {
                        return not_found();
                    }
                    match self
                        .clauses
                        .iter()
                        .position(|c| matches!(&c.kind, Kind::Named(n) if n == &path))
                    {
                        Some(i) => (i, Vec::new()),
                        None => return not_found(),
                    }
                } else {
                    match self.pick(&path) {
                        Some(hit) => hit,
                        // 没有命中：交给外层的 fallback（本组件不自己造 404，
                        // 否则会把"没配 location"和"配错了"混成一个不可区分的状态）
                        None => return not_found(),
                    }
                };
                let clause = &self.clauses[index];
                // 命中信息放进请求扩展：终点（反代路径改写、观测）要拿捕获组与前缀。
                req.extensions_mut().insert(Matched {
                    label: clause.kind.label(),
                    captures,
                    path: self.clause_path(index),
                });
                if let Some(pre) = &clause.pre {
                    match pre.pre(&mut req) {
                        PreOutcome::Respond(response) => return *response,
                        PreOutcome::Last => {
                            // 按改写后的新 URI 重新走一遍完整匹配。
                            req.extensions_mut().remove::<Matched>();
                            continue;
                        }
                        PreOutcome::Continue | PreOutcome::Break => {}
                    }
                }
                return clause.endpoint.call(req, state).await;
            }
            Response::builder()
                .status(xorevia_core::http::StatusCode::INTERNAL_SERVER_ERROR)
                .finish()
        })
    }
}

fn not_found() -> Response {
    Response::builder()
        .status(xorevia_core::http::StatusCode::NOT_FOUND)
        .finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use xorevia_core::http::StatusCode;

    /// 回显自己名字的终点。
    struct Named(&'static str);
    impl Endpoint<()> for Named {
        fn call<'a>(&'a self, _req: Request, _state: &'a ()) -> BoxFuture<'a, Response> {
            std::boxed::Box::pin(async move {
                Response::builder()
                    .status(StatusCode::OK)
                    .body(xorevia_core::http::Body::fixed(self.0))
            })
        }
    }

    fn ep(name: &'static str) -> Arc<dyn Endpoint<()>> {
        Arc::new(Named(name))
    }

    fn build() -> Locations<()> {
        // 一份"像真配置"的表：精确、^~、普通前缀、两条正则
        Locations::new()
            .exact("/health", ep("exact"))
            .unwrap()
            .prefix_no_regex("/static/", ep("static"))
            .unwrap()
            .prefix("/", ep("root"))
            .unwrap()
            .regex(r"\.php$", false, ep("php"))
            .unwrap()
            .regex(r"^/admin", false, ep("admin"))
            .unwrap()
    }

    #[test]
    fn repeated_empty_segments_cannot_bypass_location_matching() {
        let table = Locations::new()
            .exact("/admin", ep("admin-exact"))
            .unwrap()
            .regex(r"^/admin(?:/|$)", false, ep("admin-regex"))
            .unwrap()
            .prefix("/private/", ep("private"))
            .unwrap();
        for path in ["/admin", "//admin", "///admin"] {
            assert_eq!(table.resolve(path).unwrap().label, "= /admin", "{path}");
        }
        for path in ["/admin/panel", "//admin//panel", "///admin///panel"] {
            assert_eq!(
                table.resolve(path).unwrap().label,
                r"~ ^/admin(?:/|$)",
                "{path}"
            );
        }
        assert_eq!(table.resolve("//private//x").unwrap().label, "/private/");
        assert!(table.resolve("///").is_none(), "根路径仍须显式配置");

        let exact = Locations::new().exact("/admin", ep("admin")).unwrap();
        let response = block_on(exact.call(Request::get("//admin"), &()));
        assert_eq!(
            response.status(),
            StatusCode::OK,
            "重复空段必须命中同一终点"
        );
    }

    #[test]
    fn exact_beats_everything() {
        assert_eq!(build().resolve("/health").unwrap().label, "= /health");
    }

    #[test]
    fn caret_tilde_prefix_stops_regex_trying() {
        // `/static/x.php` 的最长前缀是 `^~ /static/`，所以**不**会落到 php 正则
        assert_eq!(
            build().resolve("/static/x.php").unwrap().label,
            "^~ /static/"
        );
    }

    #[test]
    fn regex_wins_over_a_plain_prefix_candidate() {
        // 最长前缀是 `/`（普通），于是正则有机会，`\.php$` 命中
        assert_eq!(build().resolve("/app/x.php").unwrap().label, r"~ \.php$");
    }

    #[test]
    fn regex_order_is_priority_not_length() {
        // `/admin/x` 同时能被两条正则命中，先写的 `\.php$` 不该赢（它不匹配），
        // 但 `/admin/x.php` 两条都匹配 —— 先写的 `\.php$` 胜出
        let table = build();
        assert_eq!(table.resolve("/admin/x.php").unwrap().label, r"~ \.php$");
        assert_eq!(table.resolve("/admin/x").unwrap().label, r"~ ^/admin");
    }

    #[test]
    fn longest_prefix_wins_among_plain_prefixes() {
        let table = Locations::new()
            .prefix("/a/", ep("a"))
            .unwrap()
            .prefix("/a/b/", ep("a-b"))
            .unwrap()
            .prefix("/", ep("root"))
            .unwrap();
        assert_eq!(table.resolve("/a/b/c").unwrap().label, "/a/b/");
        assert_eq!(table.resolve("/a/c").unwrap().label, "/a/");
        assert_eq!(table.resolve("/z").unwrap().label, "/");
    }

    /// nginx 的坑：`^~` 只对"最长前缀"生效。`/a/b/` 比 `^~ /a/` 长且不带 `^~` 时，
    /// 正则仍会被尝试。
    #[test]
    fn caret_tilde_only_applies_when_it_is_the_longest_prefix() {
        let table = Locations::new()
            .prefix_no_regex("/a/", ep("a"))
            .unwrap()
            .prefix("/a/b/", ep("a-b"))
            .unwrap()
            .regex(r"\.php$", false, ep("php"))
            .unwrap();
        // 最长前缀是 `/a/b/`（不带 ^~）→ 正则有机会 → php 命中
        assert_eq!(table.resolve("/a/b/x.php").unwrap().label, r"~ \.php$");
        // 非 .php 时回到最长前缀
        assert_eq!(table.resolve("/a/b/x").unwrap().label, "/a/b/");
        // `/a/c.php` 的最长前缀是 `^~ /a/` → 截断正则
        assert_eq!(table.resolve("/a/c.php").unwrap().label, "^~ /a/");
    }

    #[test]
    fn regex_captures_are_exposed() {
        let table = Locations::new()
            .regex(r"^/user/(\d+)$", false, ep("user"))
            .unwrap();
        let matched = table.resolve("/user/42").unwrap();
        assert_eq!(matched.label, r"~ ^/user/(\d+)$");
        assert_eq!(matched.captures, vec!["/user/42", "42"]);
    }

    #[test]
    fn case_insensitive_regex_location() {
        let table = Locations::new().regex(r"\.PHP$", true, ep("php")).unwrap();
        assert!(table.resolve("/x.php").is_some());
        let sensitive = Locations::new().regex(r"\.PHP$", false, ep("php")).unwrap();
        assert!(sensitive.resolve("/x.php").is_none(), "敏感模式不该命中");
    }

    #[test]
    fn no_match_yields_none() {
        let table = Locations::new()
            .exact("/x", ep("x"))
            .unwrap()
            .regex(r"^/y", false, ep("y"))
            .unwrap();
        assert!(table.resolve("/z").is_none());
    }

    #[test]
    fn named_location_is_resolvable_but_never_uri_matched() {
        let table = Locations::new()
            .prefix("/", ep("root"))
            .unwrap()
            .named("@fallback", ep("fallback"))
            .unwrap();
        assert_eq!(table.len(), 2);
        // `@fallback` 是一个 URI，而不是命名 location 的入口。
        assert_eq!(table.resolve("/@fallback").unwrap().label, "/");
        assert!(table.resolve_named("@fallback").is_some());
        assert!(table.resolve_named("@missing").is_none());
        assert!(matches!(
            Locations::new().named("fallback", ep("x")),
            Err(LocationError::BadNamed(_))
        ));
        assert!(matches!(
            Locations::new().named("@", ep("x")),
            Err(LocationError::BadNamed(_))
        ));
    }

    #[test]
    fn internal_guard_requires_the_internal_redirect_marker() {
        let mut external = Request::get("/secret");
        assert!(!internal_allowed(&external), "外部直连必须被拒");
        external
            .extensions_mut()
            .insert(xorevia_core::context::InternalRedirect);
        assert!(internal_allowed(&external), "内部跳转必须放行");
    }

    #[test]
    fn malformed_configuration_fails_at_construction() {
        assert_eq!(
            Locations::<()>::new().prefix("no-slash", ep("x")).err(),
            Some(LocationError::BadPrefix("no-slash".into()))
        );
        assert_eq!(
            Locations::<()>::new().exact("no-slash", ep("x")).err(),
            Some(LocationError::BadExact("no-slash".into()))
        );
        assert!(matches!(
            Locations::<()>::new()
                .regex("^(unclosed", false, ep("x"))
                .err(),
            Some(LocationError::BadRegex { .. })
        ));
    }

    /// `error_page 404 @fallback` 的端到端语义：命名 location 只能内部跳转进入。
    #[test]
    fn named_location_is_reachable_only_via_internal_redirect() {
        let table = Locations::new().named("@fallback", ep("fallback")).unwrap();

        // 外部直连 `@name`：命名 location 不参与 URI 匹配 → 404
        let r = block_on(table.call(Request::get("@fallback"), &()));
        assert_eq!(r.status(), StatusCode::NOT_FOUND);

        // 错误页 / X-Accel-Redirect 的内部跳转：带标记才派发
        let mut req = Request::get("@fallback");
        req.extensions_mut()
            .insert(xorevia_core::context::InternalRedirect);
        let r = block_on(table.call(req, &()));
        assert_eq!(r.status(), StatusCode::OK);
        match r.body() {
            xorevia_core::http::Body::Fixed(b) => assert_eq!(&b[..], b"fallback"),
            other => panic!("应为命名终点报体，实际 {other:?}"),
        }
    }

    /// 同步跑一个立即就绪的 future（本模块的终点都是同步返回，不需要 tokio 运行时）。
    fn block_on<F: std::future::Future>(f: F) -> F::Output {
        let mut f = std::pin::pin!(f);
        let waker = std::task::Waker::noop();
        let mut cx = std::task::Context::from_waker(waker);
        loop {
            if let std::task::Poll::Ready(v) = f.as_mut().poll(&mut cx) {
                return v;
            }
            std::thread::yield_now();
        }
    }
}
