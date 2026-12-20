//! # xorevia-secure-link —— 带签名与过期时间的安全下载链接
//!
//! 默认实现是 HMAC-SHA256 签名；同时保留 Nginx
//! `secure_link` + `secure_link_md5` 的显式兼容构造器：
//!
//! ```nginx
//! secure_link $arg_md5,$arg_expires;
//! secure_link_md5 "$secure_link_expires$uri$remote_addr secret";
//! ```
//!
//! Xorevia 形态：
//!
//! ```ignore
//! use xorevia::secure_link::SecureLink;
//!
//! let link = SecureLink::new(
//!     "$arg_sig,$arg_expires",
//!     "$secure_link_expires$uri$remote_addr",
//!     "long-random-secret",
//! )
//! .unwrap();
//! ```
//!
//! 合法时 `$secure_link = "1"`，过期时 `"0"`，签名格式错误或校验失败时为空串；
//! `$secure_link_expires` 保留请求里解析出的十进制时间戳。中间件默认对
//! 无效签名返回 403、对过期链接返回 410，均可在 Builder 上覆盖。
//!
//! ## 安全口径
//!
//! - 默认 HMAC-SHA256（FIPS 180-4 / RFC 2104），密钥不进模板、不参与 `Debug`；
//! - nginx 兼容模式使用 RFC 1321 MD5（22 字符摘要），仅由 [`SecureLink::nginx_md5`] 显式启用；
//! - 签名使用 base64url 无填充（SHA-256 为 43 字符），比较走常量时间；
//! - 先校验签名再判断过期，避免攻击者靠 410/403 区分"猜中的过期链接"；
//! - 过期时间为绝对 Unix 秒，服务器时钟是唯一依据；
//! - 明确不支持旧式 `secure_link_secret`（URL 路径内嵌摘要）。该形态需要另一套
//!   路径改写语义，不能伪装成同一个开关；需要时在业务层自行生成临时 URL。

use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use xorevia_core::context::{BoxFuture, PeerInfo, RequestIdValue, TlsEstablished};
use xorevia_core::http::{Request, Response, StatusCode};
use xorevia_core::util::{addr::normalize_mapped, clock};
use xorevia_middleware::{Middleware, Next};
use xorevia_vars::{Facts, NamedSource, Ref, Template};

/// 构造期错误。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SecureLinkError {
    BadExpression(xorevia_vars::VarError),
    BadSigningTemplate(xorevia_vars::VarError),
    EmptySigningTemplate,
    EmptySecret,
    BadPrefix(String),
}

impl fmt::Display for SecureLinkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SecureLinkError::BadExpression(e) => write!(f, "secure_link 表达式错误: {e}"),
            SecureLinkError::BadSigningTemplate(e) => write!(f, "secure_link 签名模板错误: {e}"),
            SecureLinkError::EmptySigningTemplate => {
                write!(f, "secure_link 签名模板不能为空")
            }
            SecureLinkError::EmptySecret => write!(f, "secure_link HMAC 密钥不能为空"),
            SecureLinkError::BadPrefix(prefix) => {
                write!(f, "secure_link 作用前缀非法: {prefix:?}")
            }
        }
    }
}

impl std::error::Error for SecureLinkError {}

/// 链接校验结果。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkState {
    /// 签名正确且未过期，变量值为 `"1"`。
    Valid,
    /// 签名正确但已过期，变量值为 `"0"`。
    Expired,
    /// 参数缺失、格式错误或签名不匹配，变量值为空串。
    Invalid,
}

impl LinkState {
    /// nginx `$secure_link` 的文本值。
    pub fn as_str(self) -> &'static str {
        match self {
            LinkState::Valid => "1",
            LinkState::Expired => "0",
            LinkState::Invalid => "",
        }
    }
}

/// 一次求值的完整结果。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkEvaluation {
    pub state: LinkState,
    pub expires: Option<String>,
}

/// 只用于构造期声明 `$secure_link*` 名字的窄来源。
struct SecureNames;

impl NamedSource for SecureNames {
    fn names(&self) -> Vec<String> {
        vec!["secure_link".to_string(), "secure_link_expires".to_string()]
    }

    fn value(&self, _name: &str, _facts: &Facts) -> Option<String> {
        None
    }
}

/// 编译好的安全链接校验器；同时实现 [`NamedSource`]。
#[derive(Clone)]
pub struct SecureLink {
    expression: Template,
    signing_template: Template,
    algorithm: Algorithm,
    secret: Option<Vec<u8>>,
    prefix: Option<String>,
    invalid_status: StatusCode,
    expired_status: StatusCode,
    /// 本次进程见过的最大 `now`（秒）。中间件取时间时 clamp 到该峰值——
    /// 时钟回拨不能让已过期的链接"复活"（审计 L-5：过期判断依赖绝对 Unix 秒，
    /// NTP 校正/手动改 clock 都可能把时间往回拨，回拨多少秒就多放行多少秒）。
    /// `Arc` 共享：`SecureLink` 克隆出的层与变量来源共用同一峰值。
    peak_now_secs: Arc<AtomicI64>,
}

impl fmt::Debug for SecureLink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecureLink")
            .field("expression", &self.expression)
            .field("signing_template", &self.signing_template)
            .field("algorithm", &self.algorithm)
            .field("secret", &self.secret.as_ref().map(|_| "<redacted>"))
            .field("prefix", &self.prefix)
            .field("invalid_status", &self.invalid_status)
            .field("expired_status", &self.expired_status)
            .finish()
    }
}

impl SecureLink {
    /// 现代安全默认：HMAC-SHA256。
    ///
    /// `message_template` 可使用 `$secure_link_expires` / `$uri` / `$remote_addr`
    /// / `$arg_*` / `$http_*`；密钥独立传入，不进入模板，也不会被 `Debug` 输出。
    pub fn new(
        expression: &str,
        message_template: &str,
        secret: impl AsRef<[u8]>,
    ) -> Result<SecureLink, SecureLinkError> {
        let secret = secret.as_ref();
        if secret.is_empty() {
            return Err(SecureLinkError::EmptySecret);
        }
        let (expression, signing_template) = Self::compile_templates(expression, message_template)?;
        Ok(SecureLink {
            expression,
            signing_template,
            algorithm: Algorithm::HmacSha256,
            secret: Some(secret.to_vec()),
            prefix: None,
            invalid_status: StatusCode::FORBIDDEN,
            expired_status: StatusCode::GONE,
            peak_now_secs: Arc::new(AtomicI64::new(0)),
        })
    }

    /// nginx `secure_link` + `secure_link_md5` 的显式兼容路径。
    ///
    /// MD5 已不适合新的授权设计；只有迁移既有 nginx 配置时才应调用本方法。
    pub fn nginx_md5(expression: &str, md5_template: &str) -> Result<SecureLink, SecureLinkError> {
        let (expression, signing_template) = Self::compile_templates(expression, md5_template)?;
        Ok(SecureLink {
            expression,
            signing_template,
            algorithm: Algorithm::NginxMd5,
            secret: None,
            prefix: None,
            invalid_status: StatusCode::FORBIDDEN,
            expired_status: StatusCode::GONE,
            peak_now_secs: Arc::new(AtomicI64::new(0)),
        })
    }

    fn compile_templates(
        expression: &str,
        signing_template: &str,
    ) -> Result<(Template, Template), SecureLinkError> {
        if signing_template.trim().is_empty() {
            return Err(SecureLinkError::EmptySigningTemplate);
        }
        let names = SecureNames;
        let expression = Template::compile_with(expression, Some(&names))
            .map_err(SecureLinkError::BadExpression)?;
        let signing_template = Template::compile_with(signing_template, Some(&names))
            .map_err(SecureLinkError::BadSigningTemplate)?;
        Ok((expression, signing_template))
    }

    /// 只保护指定路径前缀（按解码后的路径段匹配）。
    ///
    /// 前缀判断发生在中间件内部而不是路由注册期，因此后挂载的业务路由、
    /// 内建路由和根静态 fallback 都会被同一规则覆盖。
    pub fn prefix(mut self, prefix: &str) -> Result<SecureLink, SecureLinkError> {
        if !prefix.starts_with('/') || prefix.contains('?') || prefix.contains('#') {
            return Err(SecureLinkError::BadPrefix(prefix.to_string()));
        }
        self.prefix = Some(prefix.trim_end_matches('/').to_string());
        Ok(self)
    }

    /// 覆盖无效签名状态码（默认 403）。
    pub fn invalid_status(mut self, status: StatusCode) -> SecureLink {
        self.invalid_status = status;
        self
    }

    /// 覆盖过期状态码（默认 410）。
    pub fn expired_status(mut self, status: StatusCode) -> SecureLink {
        self.expired_status = status;
        self
    }

    /// 中间件形态。
    pub fn layer<S>(self) -> std::sync::Arc<dyn Middleware<S>>
    where
        S: Clone + Send + Sync + 'static,
    {
        std::sync::Arc::new(self)
    }

    /// 按请求事实校验一次。
    pub fn evaluate(&self, facts: &Facts) -> LinkEvaluation {
        self.evaluate_at(facts, None)
    }

    /// `now_override` 供变量入口传入已经单调化的时间；公开 `evaluate` 仍保持
    /// 原有的"直接使用 Facts / 当前时钟"语义，不在单次校验里改全局峰值。
    fn evaluate_at(&self, facts: &Facts, now_override: Option<u64>) -> LinkEvaluation {
        let raw = self.expression.render(facts, &|_| None);
        let Some((token, expires_text)) = split_expression(&raw) else {
            return LinkEvaluation {
                state: LinkState::Invalid,
                expires: None,
            };
        };
        let Ok(expires) = expires_text.parse::<u64>() else {
            return LinkEvaluation {
                state: LinkState::Invalid,
                expires: None,
            };
        };

        let signed = self.signing_template.render(facts, &|r| match r {
            Ref::Named(name) if name == "secure_link_expires" => Some(expires_text.to_string()),
            _ => None,
        });
        let expected = match self.algorithm {
            Algorithm::HmacSha256 => hmac_sha256_base64url(
                self.secret.as_deref().unwrap_or_default(),
                signed.as_bytes(),
            ),
            Algorithm::NginxMd5 => md5_base64url(signed.as_bytes()),
        };
        if !valid_token(token, expected.len())
            || !constant_time_eq(token.as_bytes(), expected.as_bytes())
        {
            return LinkEvaluation {
                state: LinkState::Invalid,
                expires: Some(expires_text.to_string()),
            };
        }

        let now = now_override.unwrap_or_else(|| {
            if facts.now_secs > 0 {
                facts.now_secs as u64
            } else {
                clock::now_secs().max(0) as u64
            }
        });
        LinkEvaluation {
            state: if expires < now {
                LinkState::Expired
            } else {
                LinkState::Valid
            },
            expires: Some(expires_text.to_string()),
        }
    }
}

impl NamedSource for SecureLink {
    fn names(&self) -> Vec<String> {
        vec!["secure_link".to_string(), "secure_link_expires".to_string()]
    }

    fn value(&self, name: &str, facts: &Facts) -> Option<String> {
        // 变量可能由下游 header/access-log 直接求值，不能只在前置中间件里 clamp；
        // 否则时钟回拨后 `$secure_link` 仍可能把已过期链接写成有效。
        let observed = if facts.now_secs > 0 {
            facts.now_secs
        } else {
            clock::now_secs()
        };
        let now = self.clamp_now(observed).max(0) as u64;
        let eval = self.evaluate_at(facts, Some(now));
        match name {
            "secure_link" => Some(eval.state.as_str().to_string()),
            "secure_link_expires" => Some(eval.expires.unwrap_or_default()),
            _ => None,
        }
    }
}

impl<S> Middleware<S> for SecureLink
where
    S: Clone + Send + Sync + 'static,
{
    fn handle<'a>(&'a self, req: Request, next: Next<'a, S>) -> BoxFuture<'a, Response> {
        std::boxed::Box::pin(async move {
            if let Some(prefix) = self.prefix.as_deref() {
                let path = req.uri().decoded_path();
                if !path_matches_prefix(&path, prefix) {
                    return next.run(req).await;
                }
            }
            let mut facts = facts_of(&req);
            // 时钟回拨保护（审计 L-5）：now 只增不减，已过期的链接不会因
            // NTP 校正/手动改表而"复活"。单测直接注入 Facts 走 evaluate，
            // 不经过这里——只有真实请求路径吃 clamp。
            facts.now_secs = self.clamp_now(facts.now_secs);
            match self.evaluate(&facts).state {
                LinkState::Valid => next.run(req).await,
                LinkState::Expired => Response::builder().status(self.expired_status).finish(),
                LinkState::Invalid => Response::builder().status(self.invalid_status).finish(),
            }
        })
    }

    fn name(&self) -> &str {
        "SecureLink"
    }
}

impl SecureLink {
    /// 把 `now` clamp 到本进程见过的峰值（单调化）。
    ///
    /// 峰值用 `fetch_max` 原子抬升：并发请求下不会互相回退。回拨后第一次
    /// 请求仍用旧峰值判定——宁可把"回拨期间本该过期的链接"继续判过期
    /// （保守方向），也绝不放行已过期的链接。
    fn clamp_now(&self, now: i64) -> i64 {
        let peak = self.peak_now_secs.fetch_max(now, Ordering::Relaxed);
        now.max(peak)
    }
}

fn path_matches_prefix(path: &str, prefix: &str) -> bool {
    if prefix.is_empty() || prefix == "/" {
        return true;
    }
    // 与路由树同口径：按 `/` 分段并丢弃空段。否则 `//download/file` 或
    // `/api//download/file` 在字面上不以前缀开头，路由却会命中受保护资源。
    // 同时保留 ASCII 大小写折叠，覆盖大小写不敏感文件系统。
    let mut actual = path.split('/').filter(|s| !s.is_empty());
    let mut expected = prefix.split('/').filter(|s| !s.is_empty());
    loop {
        match (expected.next(), actual.next()) {
            (None, _) => return true,
            (Some(_), None) => return false,
            (Some(want), Some(got)) if got.eq_ignore_ascii_case(want) => continue,
            (Some(_), Some(_)) => return false,
        }
    }
}

fn split_expression(raw: &str) -> Option<(&str, &str)> {
    let (token, expires) = raw.split_once(',')?;
    (!token.is_empty() && !expires.is_empty() && !expires.contains(',')).then_some((token, expires))
}

fn valid_token(token: &str, expected_len: usize) -> bool {
    token.len() == expected_len
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Algorithm {
    HmacSha256,
    NginxMd5,
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b) {
        diff |= x ^ y;
    }
    diff == 0
}

fn facts_of(req: &Request) -> Facts {
    let peer = req.extensions().get::<PeerInfo>();
    let secure = req
        .extensions()
        .get::<TlsEstablished>()
        .is_some_and(|t| t.0);
    Facts {
        remote_addr: peer
            .map(|p| normalize_mapped(p.addr.ip()).to_string())
            .or_else(|| {
                req.remote_addr()
                    .map(|a| normalize_mapped(a.ip()).to_string())
            })
            .unwrap_or_default(),
        remote_port: peer
            .map(|p| p.addr.port())
            .or_else(|| req.remote_addr().map(|a| a.port()))
            .unwrap_or(0),
        request_id: req
            .extensions()
            .get::<RequestIdValue>()
            .map(|v| v.0.clone())
            .unwrap_or_default(),
        host: req.host().unwrap_or("").to_string(),
        uri: req.uri().decoded_path().into_owned(),
        request_uri: req.uri().path_and_query(),
        query_string: req.uri().query().unwrap_or("").to_string(),
        scheme: if secure { "https" } else { "http" }.to_string(),
        method: req.method().as_str().to_string(),
        protocol: format!("{:?}", req.version()),
        headers: req.headers().clone(),
        now_secs: clock::now_secs(),
        ..Facts::default()
    }
}

// ---------------------------------------------------------------------------
// MD5 / base64url（自研，避免为单个模块引入依赖）
// ---------------------------------------------------------------------------

const MD5_SHIFT: [u32; 64] = [
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9,
    14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10, 15,
    21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
];

const MD5_K: [u32; 64] = [
    0xd76a_a478,
    0xe8c7_b756,
    0x2420_70db,
    0xc1bd_ceee,
    0xf57c_0faf,
    0x4787_c62a,
    0xa830_4613,
    0xfd46_9501,
    0x6980_98d8,
    0x8b44_f7af,
    0xffff_5bb1,
    0x895c_d7be,
    0x6b90_1122,
    0xfd98_7193,
    0xa679_438e,
    0x49b4_0821,
    0xf61e_2562,
    0xc040_b340,
    0x265e_5a51,
    0xe9b6_c7aa,
    0xd62f_105d,
    0x0244_1453,
    0xd8a1_e681,
    0xe7d3_fbc8,
    0x21e1_cde6,
    0xc337_07d6,
    0xf4d5_0d87,
    0x455a_14ed,
    0xa9e3_e905,
    0xfcef_a3f8,
    0x676f_02d9,
    0x8d2a_4c8a,
    0xfffa_3942,
    0x8771_f681,
    0x6d9d_6122,
    0xfde5_380c,
    0xa4be_ea44,
    0x4bde_cfa9,
    0xf6bb_4b60,
    0xbebf_bc70,
    0x289b_7ec6,
    0xeaa1_27fa,
    0xd4ef_3085,
    0x0488_1d05,
    0xd9d4_d039,
    0xe6db_99e5,
    0x1fa2_7cf8,
    0xc4ac_5665,
    0xf429_2244,
    0x432a_ff97,
    0xab94_23a7,
    0xfc93_a039,
    0x655b_59c3,
    0x8f0c_cc92,
    0xffef_f47d,
    0x8584_5dd1,
    0x6fa8_7e4f,
    0xfe2c_e6e0,
    0xa301_4314,
    0x4e08_11a1,
    0xf753_7e82,
    0xbd3a_f235,
    0x2ad7_d2bb,
    0xeb86_d391,
];

/// RFC 1321 MD5 摘要。
pub fn md5(input: &[u8]) -> [u8; 16] {
    let mut data = Vec::with_capacity(input.len() + 72);
    data.extend_from_slice(input);
    data.push(0x80);
    while data.len() % 64 != 56 {
        data.push(0);
    }
    data.extend_from_slice(&((input.len() as u64).wrapping_mul(8)).to_le_bytes());

    let mut a0 = 0x6745_2301u32;
    let mut b0 = 0xefcd_ab89u32;
    let mut c0 = 0x98ba_dcfeu32;
    let mut d0 = 0x1032_5476u32;

    for chunk in data.as_chunks::<64>().0 {
        let mut words = [0u32; 16];
        for (i, word) in words.iter_mut().enumerate() {
            *word = u32::from_le_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }

        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = if i < 16 {
                ((b & c) | ((!b) & d), i)
            } else if i < 32 {
                ((d & b) | ((!d) & c), (5 * i + 1) % 16)
            } else if i < 48 {
                (b ^ c ^ d, (3 * i + 5) % 16)
            } else {
                (c ^ (b | (!d)), (7 * i) % 16)
            };
            let next = d;
            d = c;
            c = b;
            b = b.wrapping_add(
                a.wrapping_add(f)
                    .wrapping_add(MD5_K[i])
                    .wrapping_add(words[g])
                    .rotate_left(MD5_SHIFT[i]),
            );
            a = next;
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }

    let mut out = [0u8; 16];
    out[..4].copy_from_slice(&a0.to_le_bytes());
    out[4..8].copy_from_slice(&b0.to_le_bytes());
    out[8..12].copy_from_slice(&c0.to_le_bytes());
    out[12..].copy_from_slice(&d0.to_le_bytes());
    out
}

/// 小写十六进制摘要。
pub fn md5_hex(input: &[u8]) -> String {
    hex_bytes(&md5(input))
}

/// nginx secure_link 使用的 base64url（无 `=` 填充）。
pub fn md5_base64url(input: &[u8]) -> String {
    digest_base64url(&md5(input))
}

/// HMAC-SHA256 后做 base64url 无填充编码（43 字符）。
pub fn hmac_sha256_base64url(secret: &[u8], message: &[u8]) -> String {
    digest_base64url(&hmac_sha256(secret, message))
}

/// SHA-256（FIPS 180-4）。
pub fn sha256(input: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a_2f98,
        0x7137_4491,
        0xb5c0_fbcf,
        0xe9b5_dba5,
        0x3956_c25b,
        0x59f1_11f1,
        0x923f_82a4,
        0xab1c_5ed5,
        0xd807_aa98,
        0x1283_5b01,
        0x2431_85be,
        0x550c_7dc3,
        0x72be_5d74,
        0x80de_b1fe,
        0x9bdc_06a7,
        0xc19b_f174,
        0xe49b_69c1,
        0xefbe_4786,
        0x0fc1_9dc6,
        0x240c_a1cc,
        0x2de9_2c6f,
        0x4a74_84aa,
        0x5cb0_a9dc,
        0x76f9_88da,
        0x983e_5152,
        0xa831_c66d,
        0xb003_27c8,
        0xbf59_7fc7,
        0xc6e0_0bf3,
        0xd5a7_9147,
        0x06ca_6351,
        0x1429_2967,
        0x27b7_0a85,
        0x2e1b_2138,
        0x4d2c_6dfc,
        0x5338_0d13,
        0x650a_7354,
        0x766a_0abb,
        0x81c2_c92e,
        0x9272_2c85,
        0xa2bf_e8a1,
        0xa81a_664b,
        0xc24b_8b70,
        0xc76c_51a3,
        0xd192_e819,
        0xd699_0624,
        0xf40e_3585,
        0x106a_a070,
        0x19a4_c116,
        0x1e37_6c08,
        0x2748_774c,
        0x34b0_bcb5,
        0x391c_0cb3,
        0x4ed8_aa4a,
        0x5b9c_ca4f,
        0x682e_6ff3,
        0x748f_82ee,
        0x78a5_636f,
        0x84c8_7814,
        0x8cc7_0208,
        0x90be_fffa,
        0xa450_6ceb,
        0xbef9_a3f7,
        0xc671_78f2,
    ];
    let mut data = Vec::with_capacity(input.len() + 72);
    data.extend_from_slice(input);
    data.push(0x80);
    while data.len() % 64 != 56 {
        data.push(0);
    }
    data.extend_from_slice(&((input.len() as u64).wrapping_mul(8)).to_be_bytes());

    let mut h = [
        0x6a09_e667u32,
        0xbb67_ae85,
        0x3c6e_f372,
        0xa54f_f53a,
        0x510e_527f,
        0x9b05_688c,
        0x1f83_d9ab,
        0x5be0_cd19,
    ];
    for chunk in data.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for (i, word) in w.iter_mut().take(16).enumerate() {
            *word = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0u8; 32];
    for (chunk, word) in out.as_chunks_mut::<4>().0.iter_mut().zip(h) {
        chunk.copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// HMAC-SHA256（RFC 2104）。
pub fn hmac_sha256(secret: &[u8], message: &[u8]) -> [u8; 32] {
    let mut key = [0u8; 64];
    if secret.len() > 64 {
        key[..32].copy_from_slice(&sha256(secret));
    } else {
        key[..secret.len()].copy_from_slice(secret);
    }
    let mut inner = Vec::with_capacity(64 + message.len());
    for byte in key {
        inner.push(byte ^ 0x36);
    }
    inner.extend_from_slice(message);
    let inner_hash = sha256(&inner);

    let mut outer = Vec::with_capacity(96);
    for byte in key {
        outer.push(byte ^ 0x5c);
    }
    outer.extend_from_slice(&inner_hash);
    sha256(&outer)
}

/// 小写十六进制 SHA-256 摘要。
pub fn sha256_hex(input: &[u8]) -> String {
    hex_bytes(&sha256(input))
}

fn digest_base64url(digest: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(digest.len().div_ceil(3) * 4);
    for chunk in digest.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = u32::from(*chunk.get(1).unwrap_or(&0));
        let b2 = u32::from(*chunk.get(2).unwrap_or(&0));
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[(n >> 18) as usize & 63] as char);
        out.push(TABLE[(n >> 12) as usize & 63] as char);
        if chunk.len() > 1 {
            out.push(TABLE[(n >> 6) as usize & 63] as char);
        }
        if chunk.len() > 2 {
            out.push(TABLE[n as usize & 63] as char);
        }
    }
    out
}

fn hex(nibble: u8) -> char {
    match nibble {
        0..=9 => (b'0' + nibble) as char,
        _ => (b'a' + (nibble - 10)) as char,
    }
}

fn hex_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(hex(byte >> 4));
        out.push(hex(byte & 0x0f));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use xorevia_core::http::{Body, HeaderMap, Method};
    use xorevia_middleware::Endpoint;

    fn facts(path_and_query: &str, now: i64) -> Facts {
        let req =
            Request::build(Method::Get, path_and_query, HeaderMap::new(), Body::Empty).unwrap();
        Facts {
            uri: req.uri().decoded_path().into_owned(),
            request_uri: req.uri().path_and_query(),
            query_string: req.uri().query().unwrap_or("").to_string(),
            now_secs: now,
            ..Facts::default()
        }
    }

    #[test]
    fn md5_matches_rfc1321_vectors() {
        let vectors = [
            ("", "d41d8cd98f00b204e9800998ecf8427e"),
            ("a", "0cc175b9c0f1b6a831c399e269772661"),
            ("abc", "900150983cd24fb0d6963f7d28e17f72"),
            ("message digest", "f96b697d7cb7938d525a2f31aaf161d0"),
            (
                "abcdefghijklmnopqrstuvwxyz",
                "c3fcd3d76192e4007dfb496cca67e13b",
            ),
            (
                "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
                "d174ab98d277d9f5a5611c2c9f419d9f",
            ),
            (
                "12345678901234567890123456789012345678901234567890123456789012345678901234567890",
                "57edf4a22be3c955ac49da2e2107b67a",
            ),
        ];
        for (input, expected) in vectors {
            assert_eq!(md5_hex(input.as_bytes()), expected, "{input:?}");
        }
    }

    #[test]
    fn base64url_has_no_padding() {
        assert_eq!(md5_base64url(b"abc").len(), 22);
        assert_eq!(hmac_sha256_base64url(b"key", b"message").len(), 43);
        assert!(!md5_base64url(b"abc").contains('='));
        assert!(!hmac_sha256_base64url(b"key", b"message").contains('='));
        assert!(
            md5_base64url(b"abc")
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        );
    }

    #[test]
    fn sha256_and_hmac_match_fips_and_rfc_vectors() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hex_bytes(&hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn hmac_valid_expired_and_invalid_states() {
        let link = SecureLink::new(
            "$arg_sig,$arg_expires",
            "$secure_link_expires$uri",
            "secret",
        )
        .unwrap();
        let token = hmac_sha256_base64url(b"secret", b"1700000000/download");
        let ok = facts(
            &format!("/download?sig={token}&expires=1700000000"),
            1_699_999_999,
        );
        assert_eq!(link.evaluate(&ok).state, LinkState::Valid);
        assert_eq!(link.value("secure_link", &ok).as_deref(), Some("1"));

        let expired = facts(
            &format!("/download?sig={token}&expires=1700000000"),
            1_700_000_001,
        );
        assert_eq!(link.evaluate(&expired).state, LinkState::Expired);
        assert_eq!(link.value("secure_link", &expired).as_deref(), Some("0"));

        let bad = facts(
            "/download?sig=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&expires=1700000000",
            1,
        );
        assert_eq!(link.evaluate(&bad).state, LinkState::Invalid);
        assert_eq!(link.value("secure_link", &bad).as_deref(), Some(""));
        assert_eq!(
            link.value("secure_link_expires", &bad).as_deref(),
            Some("1700000000")
        );
    }

    #[test]
    fn legacy_nginx_md5_is_opt_in_only() {
        let link =
            SecureLink::nginx_md5("$arg_sig,$arg_expires", "$secure_link_expires$uri secret")
                .unwrap();
        let token = md5_base64url(b"1700000000/download secret");
        let f = facts(
            &format!("/download?sig={token}&expires=1700000000"),
            1_699_999_999,
        );
        assert_eq!(link.evaluate(&f).state, LinkState::Valid);
    }

    #[test]
    fn bad_templates_and_empty_secret_fail_at_construction() {
        assert!(matches!(
            SecureLink::new("$arg_sig,$typo", "$uri", "secret"),
            Err(SecureLinkError::BadExpression(_))
        ));
        assert!(matches!(
            SecureLink::new("$arg_sig,$arg_expires", "$typo", "secret"),
            Err(SecureLinkError::BadSigningTemplate(_))
        ));
        assert!(matches!(
            SecureLink::new("$arg_sig,$arg_expires", "$uri", ""),
            Err(SecureLinkError::EmptySecret)
        ));
        assert!(matches!(
            SecureLink::new("$arg_sig,$arg_expires", "", "secret"),
            Err(SecureLinkError::EmptySigningTemplate)
        ));
        assert!(matches!(
            SecureLink::nginx_md5("$arg_sig,$arg_expires", ""),
            Err(SecureLinkError::EmptySigningTemplate)
        ));
        let link = SecureLink::new("$arg_sig,$arg_expires", "$uri", "secret").unwrap();
        assert!(matches!(
            link.clone().prefix("download"),
            Err(SecureLinkError::BadPrefix(_))
        ));
        assert!(matches!(
            link.prefix("/download?x=1"),
            Err(SecureLinkError::BadPrefix(_))
        ));
    }

    #[test]
    fn debug_never_prints_the_signing_secret() {
        let link = SecureLink::new(
            "$arg_sig,$arg_expires",
            "$secure_link_expires$uri",
            "top-secret",
        )
        .unwrap();
        let text = format!("{link:?}");
        assert!(!text.contains("top-secret"), "actual: {text}");
        assert!(text.contains("<redacted>"));
    }

    struct OkEndpoint;

    impl Endpoint<()> for OkEndpoint {
        fn call<'a>(&'a self, _req: Request, _state: &'a ()) -> BoxFuture<'a, Response> {
            std::boxed::Box::pin(async { Response::text("ok") })
        }
    }

    async fn run(link: SecureLink, req: Request) -> Response {
        let chain: Vec<std::sync::Arc<dyn Middleware<()>>> = vec![link.layer()];
        Next::new(&chain, &(), &OkEndpoint).run(req).await
    }

    #[tokio::test]
    async fn middleware_short_circuits_invalid_and_expired() {
        let link = SecureLink::new(
            "$arg_sig,$arg_expires",
            "$secure_link_expires$uri",
            "secret",
        )
        .unwrap();
        let expired_at = (clock::now_secs() - 1).max(0) as u64;
        let token = hmac_sha256_base64url(b"secret", format!("{expired_at}/download").as_bytes());
        let req = Request::get(&format!("/download?sig={token}&expires={expired_at}"));
        assert_eq!(run(link, req).await.status(), StatusCode::GONE);

        let invalid = SecureLink::new("$arg_sig,$arg_expires", "$uri", "secret").unwrap();
        let resp = run(invalid, Request::get("/download?sig=bad&expires=1")).await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn middleware_passes_a_valid_link() {
        let link = SecureLink::new("$arg_sig,$arg_expires", "$uri", "secret").unwrap();
        let expires = (clock::now_secs() + 60) as u64;
        let token = hmac_sha256_base64url(b"secret", b"/download");
        let req = Request::get(&format!("/download?sig={token}&expires={expires}"));
        let resp = run(link, req).await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.body().content_length(), Some(2));
    }

    #[tokio::test]
    async fn prefix_is_enforced_before_the_inner_chain() {
        let link = SecureLink::new("$arg_sig,$arg_expires", "$uri", "secret")
            .unwrap()
            .prefix("/download")
            .unwrap();

        let open = run(link.clone(), Request::get("/downloads")).await;
        assert_eq!(open.status(), StatusCode::OK, "/downloads 不属于 /download");
        let open = run(link.clone(), Request::get("/open")).await;
        assert_eq!(open.status(), StatusCode::OK);
        let protected = run(link, Request::get("/download/file")).await;
        assert_eq!(protected.status(), StatusCode::FORBIDDEN);
    }

    #[test]
    fn prefix_matching_ignores_empty_segments_like_the_router() {
        for path in [
            "/download/file",
            "//download/file",
            "/download//file",
            "///download/file",
            "/DOWNLOAD/file",
        ] {
            assert!(
                path_matches_prefix(path, "/download"),
                "{path} 必须落入受保护前缀"
            );
        }
        assert!(path_matches_prefix(
            "/api//download/file",
            "/api/download"
        ));
        assert!(!path_matches_prefix("/downloads/file", "/download"));
        assert!(!path_matches_prefix("/open", "/download"));
    }

    /// 审计 L-5：时钟回拨不得让判定时间倒退（回拨多少秒 = 已过期链接多活多少秒）。
    /// `clamp_now` 单调抬升峰值：回拨后的请求仍按见过的最大时间判定。
    #[test]
    fn clock_rollback_never_rewinds_the_expiry_check() {
        let link = SecureLink::new("$arg_sig,$arg_expires", "$uri", "secret").unwrap();
        // 正常前进
        assert_eq!(link.clamp_now(1_000), 1_000);
        // 回拨 500 秒：必须仍按峰值 1000 判定
        assert_eq!(link.clamp_now(500), 1_000, "回拨不得把判定时间拉回去");
        // 再次回拨到更早
        assert_eq!(link.clamp_now(10), 1_000);
        // 恢复前进：超过峰值后用新时间，并抬升峰值
        assert_eq!(link.clamp_now(1_200), 1_200);
        assert_eq!(link.clamp_now(1_100), 1_200);

        // 克隆共享同一峰值（同一进程内所有层一个口径）
        let clone = link.clone();
        assert_eq!(clone.clamp_now(0), 1_200);
    }

    #[test]
    fn named_variable_uses_the_same_monotonic_clock_as_middleware() {
        let link = SecureLink::new(
            "$arg_sig,$arg_expires",
            "$secure_link_expires$uri",
            "secret",
        )
        .unwrap();
        let expires = 900u64;
        let token = hmac_sha256_base64url(b"secret", format!("{expires}/download").as_bytes());
        let uri = format!("/download?sig={token}&expires={expires}");

        let valid = facts(&uri, 800);
        assert_eq!(link.value("secure_link", &valid).as_deref(), Some("1"));
        let expired = facts(&uri, 1_000);
        assert_eq!(link.value("secure_link", &expired).as_deref(), Some("0"));
        // 即使没有经过中间件，下游变量求值也不能让过期链接因回拨复活。
        let rolled_back = facts(&uri, 500);
        assert_eq!(
            link.value("secure_link", &rolled_back).as_deref(),
            Some("0")
        );
    }
}
