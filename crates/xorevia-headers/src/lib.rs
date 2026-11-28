//! # xorevia-headers —— 响应头模块（Nginx `add_header` / `expires` 的代码化等价物）
//!
//! 两条口径与 Nginx 保持一致：
//!
//! 1. **默认只作用于“可缓存/成功”状态码**（200/201/204/206/301/302/303/304/307/308）。
//!    错误响应不带这些头，避免把 `Strict-Transport-Security` 之类的头加到 500 上；
//!    确实需要覆盖所有状态时用 [`Headers::add_always`]。
//! 2. **`expires` 同时写 `Expires` 与 `Cache-Control`**：只写前者会被现代客户端忽略，
//!    只写后者会让 HTTP/1.0 代理失去依据。
//!
//! ## 变量
//!
//! 头值里可使用一小撮 Nginx 风格变量（没有变量引擎的 `add_header` 迁移不了真实配置）：
//! `$remote_addr`、`$request_id`、`$host`、`$uri`、`$status`、
//! `$http_<name>`（请求头）、`$sent_http_<name>`（响应头）。变量名里的下划线对应
//! 头部名里的连字符，例如 `$http_user_agent`。未知变量在构造期报错，不做“留空”猜测。
//!
//! 注入防线：头名必须是 RFC 9110 token；字面值里的 CR/LF/NUL 在构造期拒绝；
//! 变量展开后的控制字符会被剥掉——头值来源可能是外部请求头，不能让它改写响应分帧。

use std::fmt;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use xorevia_core::context::{BoxFuture, PeerInfo, RequestIdValue, RequestVars};
use xorevia_core::http::headers::KnownHeader;
use xorevia_core::http::{HeaderMap, Request, Response, StatusCode};
use xorevia_core::util::addr::normalize_mapped;
use xorevia_core::util::clock;
use xorevia_middleware::{Middleware, Next};

/// `expires` 的取值（对应 Nginx 的同名写法）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Expiry {
    /// `expires off;`：不改写现有缓存头
    Off,
    /// `expires epoch;`：`Expires: 1970-01-01 00:00:01 GMT` + `Cache-Control: no-cache`
    Epoch,
    /// `expires max;`：远期过期 + `Cache-Control: max-age=315360000`
    Max,
    /// `expires <time>;`：从现在起算
    Access(Duration),
    /// `expires modified <time>;`：从 `Last-Modified` 起算（缺失时退回现在）
    Modified(Duration),
}

/// 构造期错误：配置写错必须在启动时失败，而不是每个请求静默少一个头。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HeaderConfigError {
    InvalidName(String),
    InvalidValue(String),
    UnknownVariable(String),
}

impl fmt::Display for HeaderConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HeaderConfigError::InvalidName(s) => write!(f, "非法响应头名: {s:?}"),
            HeaderConfigError::InvalidValue(s) => write!(f, "非法响应头值: {s:?}"),
            HeaderConfigError::UnknownVariable(s) => write!(f, "未知变量: ${s}"),
        }
    }
}

impl std::error::Error for HeaderConfigError {}

/// 构造结果。
pub type Result<T> = std::result::Result<T, HeaderConfigError>;

#[derive(Clone, Debug)]
enum Var {
    RemoteAddr,
    RequestId,
    Host,
    Uri,
    Status,
    Arg(String),
    Http(String),
    SentHttp(String),
    /// `geo` / `map` 定义的命名变量
    Named(String),
}

#[derive(Clone, Debug)]
enum Segment {
    Lit(String),
    Var(Var),
}

#[derive(Clone, Debug)]
struct Rule {
    name: String,
    segments: Vec<Segment>,
    always: bool,
}

/// 响应头模块（可克隆，注册到全局层或某个路径前缀下）。
#[derive(Clone, Default)]
pub struct Headers {
    rules: Vec<Rule>,
    expires: Option<Expiry>,
    /// `geo` / `map` 命名变量来源；`add` 之前设置才会被模板编译接受
    named: Option<Arc<dyn xorevia_vars::NamedSource>>,
}

impl fmt::Debug for Headers {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Headers")
            .field("rules", &self.rules.len())
            .field("expires", &self.expires)
            .field("named", &self.named.as_ref().map(|s| s.names()))
            .finish()
    }
}

impl Headers {
    pub fn new() -> Headers {
        Headers::default()
    }

    /// 挂上命名变量来源（`geo` / `map`）。
    ///
    /// 必须在 `add` / `add_always` **之前**调用：模板在构造期校验变量名，
    /// 后挂的来源无法让已经编译失败的规则复活。
    pub fn named(mut self, source: Arc<dyn xorevia_vars::NamedSource>) -> Headers {
        self.named = Some(source);
        self
    }

    /// `add_header name value;`：只对可缓存/成功状态码生效。
    pub fn add(self, name: &str, value: &str) -> Result<Headers> {
        self.push_rule(name, value, false)
    }

    /// `add_header name value always;`：所有状态码都追加（含 4xx/5xx）。
    pub fn add_always(self, name: &str, value: &str) -> Result<Headers> {
        self.push_rule(name, value, true)
    }

    /// `expires ...;`。
    pub fn expires(mut self, expiry: Expiry) -> Headers {
        self.expires = Some(expiry);
        self
    }

    pub fn rules_len(&self) -> usize {
        self.rules.len()
    }

    fn push_rule(mut self, name: &str, value: &str, always: bool) -> Result<Headers> {
        if !is_token(name) {
            return Err(HeaderConfigError::InvalidName(name.to_string()));
        }
        let segments = parse_template(value, self.named.as_deref())?;
        self.rules.push(Rule {
            name: name.to_string(),
            segments,
            always,
        });
        Ok(self)
    }

    fn apply(&self, snap: &Snapshot, resp: &mut Response) {
        let eligible = add_header_allowed(resp.status());
        let facts = snap.facts(resp);
        for rule in &self.rules {
            if !rule.always && !eligible {
                continue;
            }
            let value = expand(&rule.segments, snap, resp, self.named.as_deref(), &facts);
            if value.is_empty() {
                // Nginx 允许变量展开为空并写入空值；这里保留该行为（空值是合法的头值）。
            }
            resp.headers_mut().append(rule.name.as_str(), value);
        }
        if let Some(expiry) = self.expires
            && eligible
        {
            apply_expiry(expiry, resp);
        }
    }
}

/// 与 Nginx `add_header` / `expires` 相同的默认状态码集合。
fn add_header_allowed(status: StatusCode) -> bool {
    matches!(
        status.as_u16(),
        200 | 201 | 204 | 206 | 301 | 302 | 303 | 304 | 307 | 308
    )
}

fn apply_expiry(expiry: Expiry, resp: &mut Response) {
    let now = clock::now_secs();
    let (expires_secs, cache_control) = match expiry {
        Expiry::Off => return,
        Expiry::Epoch => (1, "no-cache".to_string()),
        Expiry::Max => (2_145_916_555, "max-age=315360000".to_string()),
        Expiry::Access(d) => {
            let secs = d.as_secs().min(i64::MAX as u64) as i64;
            let at = now.saturating_add(secs);
            let cc = if secs <= 0 {
                "no-cache".to_string()
            } else {
                format!("max-age={secs}")
            };
            (at, cc)
        }
        Expiry::Modified(d) => {
            let base = resp
                .headers()
                .get(KnownHeader::LastModified)
                .and_then(clock::parse_http_date)
                .unwrap_or(now);
            let secs = d.as_secs().min(i64::MAX as u64) as i64;
            let at = base.saturating_add(secs);
            let delta = at.saturating_sub(now);
            let cc = if delta <= 0 {
                "no-cache".to_string()
            } else {
                format!("max-age={delta}")
            };
            (at, cc)
        }
    };
    resp.headers_mut()
        .insert("expires", clock::format_http_date(expires_secs));
    resp.headers_mut()
        .insert(KnownHeader::CacheControl, cache_control);
}

/// 构造期解析变量模板；不认识的变量直接报错。
fn parse_template(raw: &str, named: Option<&dyn xorevia_vars::NamedSource>) -> Result<Vec<Segment>> {
    let mut out = Vec::new();
    let mut lit = String::new();
    let mut it = raw.chars().peekable();
    while let Some(c) = it.next() {
        if c != '$' {
            lit.push(c);
            continue;
        }
        if it.peek() == Some(&'$') {
            it.next();
            lit.push('$');
            continue;
        }
        let mut name = String::new();
        while let Some(&n) = it.peek() {
            if n.is_ascii_alphanumeric() || n == '_' {
                name.push(n);
                it.next();
            } else {
                break;
            }
        }
        if name.is_empty() {
            lit.push('$');
            continue;
        }
        let var = parse_var(&name, named)?;
        if !lit.is_empty() {
            validate_literal(&lit)?;
            out.push(Segment::Lit(std::mem::take(&mut lit)));
        }
        out.push(Segment::Var(var));
    }
    if !lit.is_empty() {
        validate_literal(&lit)?;
        out.push(Segment::Lit(lit));
    }
    Ok(out)
}

fn parse_var(name: &str, named: Option<&dyn xorevia_vars::NamedSource>) -> Result<Var> {
    let lower = name.to_ascii_lowercase();
    let var = match lower.as_str() {
        "remote_addr" => Var::RemoteAddr,
        "request_id" => Var::RequestId,
        "host" => Var::Host,
        "uri" => Var::Uri,
        "status" => Var::Status,
        _ => {
            if let Some(rest) = lower.strip_prefix("arg_") {
                if rest.is_empty() {
                    return Err(HeaderConfigError::UnknownVariable(name.to_string()));
                }
                Var::Arg(rest.to_string())
            } else if let Some(rest) = lower.strip_prefix("sent_http_") {
                Var::SentHttp(header_var_name(rest)?)
            } else if let Some(rest) = lower.strip_prefix("http_") {
                Var::Http(header_var_name(rest)?)
            } else if named.is_some_and(|s| s.is_defined(name)) {
                // 命名变量大小写敏感：先按原样查，再退回小写（内置变量是小写口径）
                Var::Named(name.to_string())
            } else if named.is_some_and(|s| s.is_defined(&lower)) {
                Var::Named(lower)
            } else {
                return Err(HeaderConfigError::UnknownVariable(name.to_string()));
            }
        }
    };
    Ok(var)
}

fn header_var_name(rest: &str) -> Result<String> {
    if rest.is_empty() {
        return Err(HeaderConfigError::UnknownVariable(rest.to_string()));
    }
    let name = rest.replace('_', "-");
    if !is_token(&name) {
        return Err(HeaderConfigError::InvalidName(name));
    }
    Ok(name)
}

fn validate_literal(s: &str) -> Result<()> {
    if s.bytes()
        .any(|b| b == b'\r' || b == b'\n' || b == 0 || (b < 0x20 && b != b'\t') || b == 0x7f)
    {
        return Err(HeaderConfigError::InvalidValue(s.to_string()));
    }
    Ok(())
}

/// 请求侧变量的快照：`next.run` 会消费请求，头值展开必须在它之前取好。
struct Snapshot {
    remote_addr: Option<std::net::IpAddr>,
    request_id: Option<String>,
    host: Option<String>,
    uri: String,
    request_uri: String,
    query_string: String,
    method: String,
    protocol: String,
    headers: HeaderMap,
    request_vars: RequestVars,
}

impl Snapshot {
    fn capture(req: &Request) -> Snapshot {
        Snapshot {
            remote_addr: direct_ip(req),
            request_id: req
                .extensions()
                .get::<RequestIdValue>()
                .map(|v| v.0.clone()),
            host: req.host().map(|s| s.to_string()),
            uri: req.uri().decoded_path().into_owned(),
            request_uri: req.uri().path_and_query(),
            query_string: req.uri().query().unwrap_or("").to_string(),
            method: req.method().as_str().to_string(),
            protocol: format!("{:?}", req.version()),
            headers: req.headers().clone(),
            request_vars: req
                .extensions()
                .get::<RequestVars>()
                .cloned()
                .unwrap_or_default(),
        }
    }

    /// 命名变量求值所需的快照：与 `xorevia-vars` 的口径一致，避免同一个变量
    /// 在 `add_header` 与访问日志里取到不同值。
    fn facts(&self, resp: &Response) -> xorevia_vars::Facts {
        xorevia_vars::Facts {
            remote_addr: self
                .remote_addr
                .map(|ip| ip.to_string())
                .unwrap_or_default(),
            request_id: self.request_id.clone().unwrap_or_default(),
            host: self.host.clone().unwrap_or_default(),
            uri: self.uri.clone(),
            request_uri: self.request_uri.clone(),
            query_string: self.query_string.clone(),
            scheme: String::new(),
            method: self.method.clone(),
            protocol: self.protocol.clone(),
            status: resp.status().as_u16(),
            headers: self.headers.clone(),
            sent_headers: resp.headers().clone(),
            request_vars: self.request_vars.clone(),
            ..Default::default()
        }
    }
}

/// 真实对端地址：`PeerInfo` 是连接层写入的权威值，缺失时退回请求自带的地址。
/// `realip` 模块会把二者一起改写，所以这里读到的就是“还原后的客户端地址”。
fn direct_ip(req: &Request) -> Option<std::net::IpAddr> {
    req.extensions()
        .get::<PeerInfo>()
        .map(|p| normalize_mapped(p.addr.ip()))
        .or_else(|| {
            req.remote_addr()
                .map(|a: SocketAddr| normalize_mapped(a.ip()))
        })
}

fn expand(
    segments: &[Segment],
    snap: &Snapshot,
    resp: &Response,
    named: Option<&dyn xorevia_vars::NamedSource>,
    facts: &xorevia_vars::Facts,
) -> String {
    let mut out = String::new();
    for seg in segments {
        match seg {
            Segment::Lit(s) => out.push_str(s),
            Segment::Var(v) => {
                let raw = match v {
                    Var::RemoteAddr => snap
                        .remote_addr
                        .map(|ip| ip.to_string())
                        .unwrap_or_default(),
                    Var::RequestId => snap.request_id.clone().unwrap_or_default(),
                    Var::Host => snap.host.clone().unwrap_or_default(),
                    Var::Uri => snap.uri.clone(),
                    Var::Status => resp.status().as_u16().to_string(),
                    Var::Arg(name) => facts.value_of(&xorevia_vars::Ref::Arg(name.clone())),
                    Var::Http(name) => snap
                        .headers
                        .get(name.as_str())
                        .map(|v| String::from_utf8_lossy(v).into_owned())
                        .unwrap_or_default(),
                    Var::SentHttp(name) => resp
                        .headers()
                        .get(name.as_str())
                        .map(|v| String::from_utf8_lossy(v).into_owned())
                        .unwrap_or_default(),
                    Var::Named(name) => {
                        named.and_then(|s| s.value(name, facts)).unwrap_or_default()
                    }
                };
                out.push_str(&raw);
            }
        }
    }
    sanitize_header_value(&out)
}

/// 变量值可能来自外部请求头：只保留可打印字符，杜绝 CR/LF 注入。
fn sanitize_header_value(s: &str) -> String {
    s.chars()
        .filter(|c| !c.is_control() || *c == '\t')
        .collect()
}

fn is_token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes().all(|b| {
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

impl<S> Middleware<S> for Headers
where
    S: Clone + Send + Sync + 'static,
{
    fn handle<'a>(&'a self, req: Request, next: Next<'a, S>) -> BoxFuture<'a, Response> {
        std::boxed::Box::pin(async move {
            let snap = Snapshot::capture(&req);
            let mut resp = next.run(req).await;
            self.apply(&snap, &mut resp);
            resp
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use xorevia_core::http::{Body, Method};
    use xorevia_middleware::Endpoint;
    use std::sync::Arc;

    #[derive(Clone)]
    struct St;

    struct Fixed {
        status: StatusCode,
        headers: HeaderMap,
    }

    impl Endpoint<St> for Fixed {
        fn call<'a>(&'a self, _req: Request, _state: &'a St) -> BoxFuture<'a, Response> {
            let mut resp = Response::builder().status(self.status).finish();
            *resp.headers_mut() = self.headers.clone();
            std::boxed::Box::pin(async move { resp })
        }
    }

    impl Fixed {
        fn new(status: StatusCode) -> Fixed {
            Fixed {
                status,
                headers: HeaderMap::new(),
            }
        }

        fn with_headers(mut self, headers: HeaderMap) -> Fixed {
            self.headers = headers;
            self
        }
    }

    async fn run(layer: Headers, req: Request, endpoint: Fixed) -> Response {
        let chain: Vec<Arc<dyn Middleware<St>>> = vec![Arc::new(layer)];
        Next::new(&chain, &St, &endpoint).run(req).await
    }

    fn req(path: &str) -> Request {
        Request::build(Method::Get, path, HeaderMap::new(), Body::Empty).expect("请求")
    }

    #[tokio::test]
    async fn add_header_applies_only_to_cacheable_statuses() {
        let layer = Headers::new().add("x-frame-options", "DENY").unwrap();
        let ok = run(layer.clone(), req("/"), Fixed::new(StatusCode::OK)).await;
        assert_eq!(
            ok.headers().get("x-frame-options"),
            Some(b"DENY".as_slice())
        );

        let missing = run(layer, req("/"), Fixed::new(StatusCode::NOT_FOUND)).await;
        assert!(
            missing.headers().get("x-frame-options").is_none(),
            "默认集合不含 404，错误页不该带这些头"
        );
    }

    #[tokio::test]
    async fn add_always_covers_error_responses() {
        let layer = Headers::new().add_always("x-error", "yes").unwrap();
        let resp = run(
            layer,
            req("/"),
            Fixed::new(StatusCode::INTERNAL_SERVER_ERROR),
        )
        .await;
        assert_eq!(resp.headers().get("x-error"), Some(b"yes".as_slice()));
    }

    #[tokio::test]
    async fn variables_expand_from_request_and_response() {
        let layer = Headers::new()
            .add_always(
                "x-meta",
                "$remote_addr|$host|$uri|$status|$arg_q|$http_x_tag|$sent_http_content_type",
            )
            .unwrap();
        let mut r =
            Request::build(Method::Get, "/a%20b?q=1", HeaderMap::new(), Body::Empty).unwrap();
        r.headers_mut().insert("host", "example.test");
        r.headers_mut().insert("x-tag", "abc");
        r.set_remote_addr("203.0.113.9:4321".parse().unwrap());
        r.extensions_mut().insert(PeerInfo {
            addr: "203.0.113.9:4321".parse().unwrap(),
            trust_proxy: false,
        });
        let mut headers = HeaderMap::new();
        headers.insert(KnownHeader::ContentType, "text/plain");
        let resp = run(layer, r, Fixed::new(StatusCode::OK).with_headers(headers)).await;
        assert_eq!(
            resp.headers().get("x-meta"),
            Some(b"203.0.113.9|example.test|/a b|200|1|abc|text/plain".as_slice())
        );
    }

    struct Region;
    impl xorevia_vars::NamedSource for Region {
        fn names(&self) -> Vec<String> {
            vec!["region".to_string()]
        }
        fn value(&self, name: &str, facts: &xorevia_vars::Facts) -> Option<String> {
            (name == "region").then(|| format!("r-{}", facts.remote_addr))
        }
    }

    #[tokio::test]
    async fn named_variables_come_from_geo_or_map() {
        let src = Arc::new(Region);
        // 未挂来源时构造期就报错；挂上之后按 Facts 求值
        assert!(Headers::new().add("x-region", "$region").is_err());
        let layer = Headers::new()
            .named(src)
            .add_always("x-region", "$region")
            .unwrap();
        let mut r = req("/");
        r.set_remote_addr("203.0.113.9:4321".parse().unwrap());
        r.extensions_mut().insert(PeerInfo {
            addr: "203.0.113.9:4321".parse().unwrap(),
            trust_proxy: false,
        });
        let resp = run(layer, r, Fixed::new(StatusCode::OK)).await;
        assert_eq!(
            resp.headers().get("x-region"),
            Some(b"r-203.0.113.9".as_slice())
        );
    }

    #[tokio::test]
    async fn request_id_variable_is_empty_without_trace() {
        let layer = Headers::new().add("x-req", "$request_id").unwrap();
        let resp = run(layer, req("/"), Fixed::new(StatusCode::OK)).await;
        assert_eq!(resp.headers().get("x-req"), Some(b"".as_slice()));

        let layer = Headers::new().add("x-req", "$request_id").unwrap();
        let mut r = req("/");
        r.extensions_mut()
            .insert(RequestIdValue("rid-1".to_string()));
        let resp = run(layer, r, Fixed::new(StatusCode::OK)).await;
        assert_eq!(resp.headers().get("x-req"), Some(b"rid-1".as_slice()));
    }

    #[test]
    fn invalid_names_values_and_variables_fail_at_build_time() {
        assert!(matches!(
            Headers::new().add("bad name", "v"),
            Err(HeaderConfigError::InvalidName(_))
        ));
        assert!(matches!(
            Headers::new().add("x-a", "line1\r\nline2"),
            Err(HeaderConfigError::InvalidValue(_))
        ));
        assert!(matches!(
            Headers::new().add("x-a", "$unknown_var"),
            Err(HeaderConfigError::UnknownVariable(_))
        ));
        // 未知变量不能留成字面量（那会让运维以为变量生效了）
        assert!(Headers::new().add("x-a", "$server_name").is_err());
        // $$ 是字面量 $
        let layer = Headers::new().add("x-a", "cost=$$5").unwrap();
        assert_eq!(layer.rules_len(), 1);
    }

    #[tokio::test]
    async fn variable_values_cannot_inject_new_headers() {
        // 直接构造一个含 CR/LF 的请求头值（解析器会拒绝，但内部调用方也可能塞进来）
        let layer = Headers::new().add_always("x-echo", "$http_x_evil").unwrap();
        let mut r = req("/");
        r.headers_mut().insert("x-evil", "ok\r\nx-injected: yes");
        let resp = run(layer, r, Fixed::new(StatusCode::OK)).await;
        let value = resp.headers().get("x-echo").unwrap();
        assert!(!value.windows(2).any(|w| w == b"\r\n"), "展开值不得含 CRLF");
        assert!(resp.headers().get("x-injected").is_none());
    }

    #[tokio::test]
    async fn expires_writes_both_headers() {
        let layer = Headers::new().expires(Expiry::Access(Duration::from_secs(60)));
        let resp = run(layer, req("/"), Fixed::new(StatusCode::OK)).await;
        assert!(resp.headers().get("expires").is_some());
        assert_eq!(
            resp.headers().get(KnownHeader::CacheControl),
            Some(b"max-age=60".as_slice())
        );

        let layer = Headers::new().expires(Expiry::Epoch);
        let resp = run(layer, req("/"), Fixed::new(StatusCode::OK)).await;
        assert_eq!(
            resp.headers().get(KnownHeader::CacheControl),
            Some(b"no-cache".as_slice())
        );
        assert!(resp.headers().get("expires").is_some());

        let layer = Headers::new().expires(Expiry::Max);
        let resp = run(layer, req("/"), Fixed::new(StatusCode::OK)).await;
        assert_eq!(
            resp.headers().get(KnownHeader::CacheControl),
            Some(b"max-age=315360000".as_slice())
        );
    }

    #[tokio::test]
    async fn expires_modified_uses_last_modified() {
        let mut headers = HeaderMap::new();
        let lm = clock::format_http_date(1_700_000_000);
        headers.insert(KnownHeader::LastModified, lm);
        let layer = Headers::new().expires(Expiry::Modified(Duration::from_secs(10)));
        let resp = run(
            layer,
            req("/"),
            Fixed::new(StatusCode::OK).with_headers(headers),
        )
        .await;
        assert_eq!(
            resp.headers().get("expires"),
            Some(clock::format_http_date(1_700_000_010).as_bytes())
        );
        // 过期时刻早于现在 → 只能 no-cache，不能写成负的 max-age
        assert_eq!(
            resp.headers().get(KnownHeader::CacheControl),
            Some(b"no-cache".as_slice())
        );
    }
}
