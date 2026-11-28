//! # xorevia-userid —— 持久化客户端 Cookie 标识
//!
//! 对应 nginx `userid` 模块的可审计子集：
//!
//! - 从配置 Cookie 读取客户端 ID，写入请求变量 `$uid_got`；
//! - 缺失或非法时生成 128-bit 密码学随机 ID，写入 `$uid_set` 并下发 Cookie；
//! - 支持 Domain / Path / Max-Age / Expires / Secure / HttpOnly / SameSite / P3P。
//!
//! 不实现 nginx 的 `userid_service` 编码与 `userid_reset` 条件；ID 只是随机标识，
//! **不是认证凭证**，不应单独用于授权。
//!
//! 下发的 ID 附带进程内密钥的 HMAC-SHA256 签名（`id.mac` 格式），读取时验签：
//! 客户端伪造或篡改的 ID 一律视为缺失并重新下发。签名密钥在进程启动时由
//! OS CSPRNG 生成——不落盘、不进 Debug；多实例部署若需共享 uid，请让各实例
//! 共用同一密钥（未来可通过配置注入），否则各实例会各自重新下发。

mod mac;

use std::fmt;
use std::time::Duration;

use xorevia_core::context::{BoxFuture, RequestVars};
use xorevia_core::http::headers::KnownHeader;
use xorevia_core::http::{Request, Response};
use xorevia_core::util::clock;
use xorevia_middleware::{Middleware, Next};
use xorevia_vars::{Facts, NamedSource};

/// Cookie 构造错误。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UserIdError {
    BadName(String),
    BadAttribute(String),
    /// 进程签名密钥的 CSPRNG 生成失败（fail-loud，不降级为无签名 cookie）。
    Entropy(String),
}

impl fmt::Display for UserIdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            UserIdError::BadName(v) => write!(f, "非法 Cookie 名: {v:?}"),
            UserIdError::BadAttribute(v) => write!(f, "非法 Cookie 属性: {v:?}"),
            UserIdError::Entropy(v) => write!(f, "生成 userid 签名密钥失败: {v}"),
        }
    }
}

impl std::error::Error for UserIdError {}

/// SameSite 属性。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SameSite {
    Strict,
    Lax,
    None,
}

impl SameSite {
    fn as_str(self) -> &'static str {
        match self {
            SameSite::Strict => "Strict",
            SameSite::Lax => "Lax",
            SameSite::None => "None",
        }
    }
}

/// 客户端 ID 中间件与变量源。
#[derive(Clone)]
pub struct UserId {
    name: String,
    domain: Option<String>,
    path: String,
    max_age: Option<Duration>,
    secure: bool,
    http_only: bool,
    same_site: Option<SameSite>,
    p3p: Option<String>,
    /// 进程内签名密钥：给下发的 id 加 HMAC，防客户端伪造。不进 Debug。
    signing_key: [u8; 32],
}

impl fmt::Debug for UserId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UserId")
            .field("name", &self.name)
            .field("domain", &self.domain)
            .field("path", &self.path)
            .field("max_age", &self.max_age)
            .field("secure", &self.secure)
            .field("http_only", &self.http_only)
            .field("same_site", &self.same_site)
            .field("p3p", &self.p3p)
            .field("signing_key", &"<redacted>")
            .finish()
    }
}

impl UserId {
    pub fn new(name: &str) -> Result<UserId, UserIdError> {
        if !is_token(name) {
            return Err(UserIdError::BadName(name.to_string()));
        }
        // 进程启动即取 OS CSPRNG 密钥；拿不到就 fail-loud（不降级为无签名）。
        let mut signing_key = [0u8; 32];
        getrandom::fill(&mut signing_key).map_err(|e| UserIdError::Entropy(e.to_string()))?;
        Ok(UserId {
            name: name.to_string(),
            domain: None,
            path: "/".to_string(),
            max_age: None,
            secure: false,
            http_only: true, // 安全默认：JS 无需读取 uid，HttpOnly 防 XSS 窃取
            same_site: Some(SameSite::Lax), // 防跨站携带
            p3p: None,
            signing_key,
        })
    }

    pub fn domain(mut self, domain: &str) -> Result<UserId, UserIdError> {
        validate_attr(domain)?;
        self.domain = Some(domain.to_string());
        Ok(self)
    }

    pub fn path(mut self, path: &str) -> Result<UserId, UserIdError> {
        validate_attr(path)?;
        if !path.starts_with('/') {
            return Err(UserIdError::BadAttribute(path.to_string()));
        }
        self.path = path.to_string();
        Ok(self)
    }

    pub fn max_age(mut self, age: Duration) -> UserId {
        self.max_age = Some(age);
        self
    }

    pub fn secure(mut self, on: bool) -> UserId {
        self.secure = on;
        self
    }

    pub fn http_only(mut self, on: bool) -> UserId {
        self.http_only = on;
        self
    }

    pub fn same_site(mut self, value: SameSite) -> UserId {
        self.same_site = Some(value);
        self
    }

    pub fn p3p(mut self, value: &str) -> Result<UserId, UserIdError> {
        validate_attr(value)?;
        self.p3p = Some(value.to_string());
        Ok(self)
    }

    pub fn cookie_name(&self) -> &str {
        &self.name
    }

    pub fn layer<S>(self) -> std::sync::Arc<dyn Middleware<S>>
    where
        S: Clone + Send + Sync + 'static,
    {
        std::sync::Arc::new(self)
    }

    fn cookie_header(&self, value: &str, now: i64) -> String {
        let mut out = format!("{}={value}; Path={}", self.name, self.path);
        if let Some(domain) = &self.domain {
            out.push_str("; Domain=");
            out.push_str(domain);
        }
        if let Some(age) = self.max_age {
            let secs = age.as_secs().min(i64::MAX as u64) as i64;
            out.push_str("; Max-Age=");
            out.push_str(&secs.to_string());
            out.push_str("; Expires=");
            out.push_str(&clock::format_http_date(now.saturating_add(secs)));
        }
        if self.secure {
            out.push_str("; Secure");
        }
        if self.http_only {
            out.push_str("; HttpOnly");
        }
        if let Some(same_site) = self.same_site {
            out.push_str("; SameSite=");
            out.push_str(same_site.as_str());
        }
        out
    }
}

impl NamedSource for UserId {
    fn names(&self) -> Vec<String> {
        vec!["uid_got".to_string(), "uid_set".to_string()]
    }

    fn value(&self, name: &str, facts: &Facts) -> Option<String> {
        facts.request_vars.get(name).map(str::to_string)
    }
}

impl<S> Middleware<S> for UserId
where
    S: Clone + Send + Sync + 'static,
{
    fn handle<'a>(&'a self, mut req: Request, next: Next<'a, S>) -> BoxFuture<'a, Response> {
        std::boxed::Box::pin(async move {
            // 读 cookie 后立即验签：伪造/篡改的 uid 视为缺失，重新下发。
            // 变量里始终是纯 id（32 hex），不含签名段——下游看到的格式不变。
            let got = self
                .read_cookie(&req)
                .and_then(|value| verify_id(&self.signing_key, &value));
            let mut vars = req
                .extensions()
                .get::<RequestVars>()
                .cloned()
                .unwrap_or_default();
            vars.set("uid_got", got.clone().unwrap_or_default());
            vars.set("uid_set", "");

            let generated = if got.is_none() {
                match random_id() {
                    Ok(id) => {
                        vars.set("uid_set", id.clone());
                        // 下发的是签名后的 id.mac，防止客户端伪造/轮换绕过限速。
                        Some(sign_id(&self.signing_key, &id))
                    }
                    Err(e) => {
                        return xorevia_core::http::response::IntoResponse::into_response(
                            xorevia_core::error::AppError::Internal(e),
                        );
                    }
                }
            } else {
                None
            };
            req.extensions_mut().insert(vars);
            let mut resp = next.run(req).await;
            if let Some(signed) = generated {
                resp.headers_mut().append(
                    KnownHeader::SetCookie,
                    self.cookie_header(&signed, clock::now_secs()),
                );
            }
            if let Some(p3p) = &self.p3p {
                resp.headers_mut().insert("p3p", p3p.as_str());
            }
            resp
        })
    }

    fn name(&self) -> &str {
        "UserId"
    }
}

impl UserId {
    fn read_cookie(&self, req: &Request) -> Option<String> {
        let raw = req.headers().get(KnownHeader::Cookie)?;
        let raw = String::from_utf8_lossy(raw);
        for part in raw.split(';') {
            let part = part.trim();
            let Some((name, value)) = part.split_once('=') else {
                continue;
            };
            if name.trim() == self.name {
                return Some(value.trim().to_string());
            }
        }
        None
    }
}

fn random_id() -> Result<String, String> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|e| format!("生成 userid 随机数失败: {e}"))?;
    let mut out = String::with_capacity(32);
    for byte in bytes {
        out.push(hex(byte >> 4));
        out.push(hex(byte & 0x0f));
    }
    Ok(out)
}

fn hex(nibble: u8) -> char {
    match nibble {
        0..=9 => (b'0' + nibble) as char,
        _ => (b'a' + nibble - 10) as char,
    }
}

/// 给随机 id 附 HMAC 签名：`id.mac`（mac 为 32 字节摘要的 64 位 hex）。
/// 格式只含 hex 与 `.`，落在 `valid_value` 允许字符集内。
fn sign_id(key: &[u8; 32], id: &str) -> String {
    let digest = mac::hmac_sha256(key, id.as_bytes());
    let mut out = String::with_capacity(id.len() + 1 + 64);
    out.push_str(id);
    out.push('.');
    for byte in digest {
        out.push(hex(byte >> 4));
        out.push(hex(byte & 0x0f));
    }
    out
}

/// 校验 cookie 值：`id.mac` 且 mac 与本机密钥重算一致（常量时间比对）。
/// 任何格式不对/签名不符都返回 None（视为缺失，重新下发）。
fn verify_id(key: &[u8; 32], value: &str) -> Option<String> {
    let (id, mac_hex) = value.split_once('.')?;
    // id 必须是本实现下发的 32 hex 形态；长度用固定值，避免伪造超长 id 浪费 CPU。
    if id.len() != 32 || mac_hex.len() != 64 {
        return None;
    }
    if !id.bytes().all(|b| b.is_ascii_hexdigit())
        || !mac_hex.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return None;
    }
    let mut presented = [0u8; mac::MAC_LEN];
    for (i, byte) in presented.iter_mut().enumerate() {
        let hi = hex_val(mac_hex.as_bytes()[i * 2])?;
        let lo = hex_val(mac_hex.as_bytes()[i * 2 + 1])?;
        *byte = (hi << 4) | lo;
    }
    let expected = mac::hmac_sha256(key, id.as_bytes());
    // 常量时间比对，逐字节 XOR 累加，不短路。
    let mut diff = 0u8;
    for (a, b) in presented.iter().zip(expected.iter()) {
        diff |= a ^ b;
    }
    if diff == 0 { Some(id.to_string()) } else { None }
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn is_token(value: &str) -> bool {
    !value.is_empty()
        && value.bytes().all(|b| {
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

fn validate_attr(value: &str) -> Result<(), UserIdError> {
    if value.is_empty()
        || value
            .bytes()
            .any(|b| b == b'\r' || b == b'\n' || b == 0 || b == b';')
    {
        return Err(UserIdError::BadAttribute(value.to_string()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use xorevia_core::http::{Body, HeaderMap, Method};
    use xorevia_middleware::Endpoint;

    struct Vars;
    impl Endpoint<()> for Vars {
        fn call<'a>(&'a self, req: Request, _state: &'a ()) -> BoxFuture<'a, Response> {
            std::boxed::Box::pin(async move {
                let vars = req
                    .extensions()
                    .get::<RequestVars>()
                    .cloned()
                    .unwrap_or_default();
                Response::text(format!(
                    "{}|{}",
                    vars.get("uid_got").unwrap_or(""),
                    vars.get("uid_set").unwrap_or("")
                ))
            })
        }
    }

    fn req(cookie: Option<&str>) -> Request {
        let mut r = Request::build(Method::Get, "/", HeaderMap::new(), Body::Empty).unwrap();
        if let Some(cookie) = cookie {
            r.headers_mut().insert(KnownHeader::Cookie, cookie);
        }
        r
    }

    async fn run(user: UserId, request: Request) -> Response {
        let chain = vec![user.layer::<()>()];
        Next::new(&chain, &(), &Vars).run(request).await
    }

    #[tokio::test]
    async fn absent_cookie_generates_signed_id_and_sets_cookie() {
        let user = UserId::new("uid").unwrap();
        let resp = run(user, req(None)).await;
        let cookie = resp.headers().get(KnownHeader::SetCookie).unwrap();
        let text = String::from_utf8_lossy(cookie);
        assert!(text.starts_with("uid="));
        assert!(text.contains("Path=/"));
        assert!(text.contains("HttpOnly"), "默认应带 HttpOnly");
        assert!(text.contains("SameSite=Lax"), "默认应带 SameSite=Lax");
        // uid= + 32hex(id) + '.' + 64hex(mac) = 4 + 32 + 1 + 64 = 101
        let value = text.split(';').next().unwrap();
        assert_eq!(value.len(), 101);
        let signed = &value[4..];
        let id = signed.split('.').next().unwrap();
        assert_eq!(id.len(), 32);
    }

    #[tokio::test]
    async fn signed_cookie_is_exposed_as_uid_got() {
        let user = UserId::new("uid").unwrap();
        let signed = sign_id(&user.signing_key, "0123456789abcdef0123456789abcdef");
        let cookie = format!("uid={signed}; other=x");
        let resp = run(user, req(Some(&cookie))).await;
        // uid_got(32) + '|' + uid_set(0) = 33 字节
        assert_eq!(resp.body().content_length(), Some(33));
        assert!(resp.headers().get(KnownHeader::SetCookie).is_none(), "有效签名不应重新下发");
    }

    #[tokio::test]
    async fn forged_or_tampered_cookie_is_rejected_and_respawned() {
        let user = UserId::new("uid").unwrap();
        // 伪造：裸 id 无签名
        let resp = run(user.clone(), req(Some("uid=0123456789abcdef0123456789abcdef"))).await;
        assert!(resp.headers().get(KnownHeader::SetCookie).is_some(), "无签名必须重新下发");
        // 篡改：合法签名但改了 id 的最后一个字符
        let signed = sign_id(&user.signing_key, "0123456789abcdef0123456789abcdef");
        let mut tampered = signed.into_bytes();
        *tampered.last_mut().unwrap() = if *tampered.last().unwrap() == b'0' { b'1' } else { b'0' };
        let cookie = format!("uid={}", String::from_utf8(tampered).unwrap());
        let resp = run(user, req(Some(&cookie))).await;
        assert!(resp.headers().get(KnownHeader::SetCookie).is_some(), "篡改签名必须重新下发");
    }

    #[test]
    fn mac_detects_tampering() {
        let key = [7u8; 32];
        let signed = sign_id(&key, "0123456789abcdef0123456789abcdef");
        assert!(verify_id(&key, &signed).is_some());
        assert!(verify_id(&[8u8; 32], &signed).is_none(), "换密钥应验签失败");
        let broken = format!("{}x", &signed[..signed.len() - 1]);
        assert!(verify_id(&key, &broken).is_none());
    }

    #[test]
    fn cookie_attributes_reject_injection() {
        let user = UserId::new("uid").unwrap();
        assert!(user.clone().domain("a\r\nb").is_err());
        assert!(user.clone().path("relative").is_err());
        assert!(user.p3p("x;\r\n").is_err());
    }
}
