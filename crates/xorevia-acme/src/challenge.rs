//! ACME 验证方式的统一抽象：HTTP-01、DNS-01、TLS-ALPN-01、自定义响应头。
//!
//! 这里只负责"把验证材料交给服务器/宿主"，真正的监听与路由由 App 决定；
//! 这样 ACME 客户端不需要拿到进程控制权，也能被内嵌版宿主使用。

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, RwLock};

use serde::{Deserialize, Serialize};

/// 四种验证类型。RFC 名称与厂商扩展名统一在这里映射。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ChallengeKind {
    Http01,
    Dns01,
    TlsAlpn01,
    /// 非标准扩展：在 HTTP-01 响应上附加指定头（部分厂商要求）。
    HttpHeader,
}

impl ChallengeKind {
    /// ACME 目录里的类型字符串。
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Http01 => "http-01",
            Self::Dns01 => "dns-01",
            Self::TlsAlpn01 => "tls-alpn-01",
            Self::HttpHeader => "http-01",
        }
    }

    /// 用户侧展示名。
    pub fn label(self) -> &'static str {
        match self {
            Self::Http01 => "HTTP file",
            Self::Dns01 => "DNS TXT",
            Self::TlsAlpn01 => "TLS-ALPN",
            Self::HttpHeader => "HTTP header",
        }
    }

    /// 是否由 HTTP 服务器直接应答。
    pub fn served_over_http(self) -> bool {
        matches!(self, Self::Http01 | Self::HttpHeader)
    }
}

/// 异步回调类型（避免引入 async-trait 依赖）。
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// DNS-01 提供者：宿主实现 TXT 记录的增删。
pub struct DnsProvider {
    /// 厂商标识（日志/配置）。
    pub name: &'static str,
    /// 添加 `_acme-challenge.<domain>` 的 TXT 值。
    pub present: Arc<dyn Fn(String, String) -> BoxFuture<'static, Result<(), String>> + Send + Sync>,
    /// 清理同一条记录。
    pub cleanup: Arc<dyn Fn(String, String) -> BoxFuture<'static, Result<(), String>> + Send + Sync>,
}

impl DnsProvider {
    /// 手动模式：只打印需要用户添加的 TXT 值，不调用任何 API。
    pub fn manual() -> Self {
        Self {
            name: "manual",
            present: Arc::new(|domain, value| {
                Box::pin(async move {
                    eprintln!("[acme] 请为 {domain} 添加 TXT 记录 _acme-challenge.{domain} = {value}");
                    Ok(())
                })
            }),
            cleanup: Arc::new(|domain, value| {
                Box::pin(async move {
                    eprintln!("[acme] 请删除 {domain} 的 TXT 记录值 {value}");
                    Ok(())
                })
            }),
        }
    }
}

/// HTTP-01 / 自定义头验证材料，供静态引擎或 Handler 读取。
#[derive(Debug, Default, Clone)]
pub struct HttpResponder {
    inner: Arc<RwLock<HttpState>>,
}

#[derive(Debug, Default)]
struct HttpState {
    tokens: HashMap<String, String>,
    headers: HashMap<String, Vec<(String, String)>>,
}

impl HttpResponder {
    /// 登记 `/.well-known/acme-challenge/<token>` 的响应体。
    pub fn put_token(&self, token: impl Into<String>, body: impl Into<String>) {
        let mut s = self.inner.write().unwrap_or_else(|p| p.into_inner());
        s.tokens.insert(token.into(), body.into());
    }

    /// 登记自定义响应头（键为完整 URL 路径）。
    pub fn put_headers(&self, path: impl Into<String>, headers: Vec<(String, String)>) {
        let mut s = self.inner.write().unwrap_or_else(|p| p.into_inner());
        s.headers.insert(path.into(), headers);
    }

    /// 取 HTTP-01 响应体。
    pub fn token_body(&self, token: &str) -> Option<String> {
        self.inner
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .tokens
            .get(token)
            .cloned()
    }

    /// 取自定义头。
    pub fn headers_for(&self, path: &str) -> Vec<(String, String)> {
        self.inner
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .headers
            .get(path)
            .cloned()
            .unwrap_or_default()
    }

    /// 删除一条验证材料。
    pub fn remove(&self, token: &str) {
        let mut s = self.inner.write().unwrap_or_else(|p| p.into_inner());
        s.tokens.remove(token);
        s.headers.remove(token);
    }
}

/// TLS-ALPN-01 验证证书注册表（DER 由宿主生成，框架不碰密码学细节）。
#[derive(Debug, Default, Clone)]
pub struct AlpnResponder {
    inner: Arc<RwLock<HashMap<String, Vec<u8>>>>,
}

impl AlpnResponder {
    /// 登记域名对应的验证证书 DER。
    pub fn put(&self, domain: impl Into<String>, der: Vec<u8>) {
        self.inner
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .insert(domain.into(), der);
    }

    /// 取验证证书 DER。
    pub fn get(&self, domain: &str) -> Option<Vec<u8>> {
        self.inner
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .get(domain)
            .cloned()
    }

    /// 删除验证证书。
    pub fn remove(&self, domain: &str) {
        self.inner.write().unwrap_or_else(|p| p.into_inner()).remove(domain);
    }
}

/// 一次验证任务所需的材料。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChallengeMaterial {
    pub kind: ChallengeKind,
    pub domain: String,
    /// HTTP-01 / DNS-01 的 token 或 TXT 值。
    pub value: String,
    /// `/.well-known/acme-challenge/<token>` 路径。
    pub path: String,
}

impl ChallengeMaterial {
    /// 构造 HTTP-01 材料。
    pub fn http01(domain: impl Into<String>, token: impl Into<String>, body: impl Into<String>) -> Self {
        let token = token.into();
        Self {
            kind: ChallengeKind::Http01,
            domain: domain.into(),
            path: format!("/.well-known/acme-challenge/{token}"),
            value: format!("{token}.{}", body.into()),
        }
    }

    /// 构造 DNS-01 材料（keyAuthorization 的 SHA-256 摘要由调用方算好）。
    pub fn dns01(domain: impl Into<String>, txt_value: impl Into<String>) -> Self {
        Self {
            kind: ChallengeKind::Dns01,
            domain: domain.into(),
            path: String::new(),
            value: txt_value.into(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn challenge_names_match_rfc() {
        assert_eq!(ChallengeKind::Http01.as_str(), "http-01");
        assert_eq!(ChallengeKind::Dns01.as_str(), "dns-01");
        assert_eq!(ChallengeKind::TlsAlpn01.as_str(), "tls-alpn-01");
    }

    #[test]
    fn http_responder_round_trip() {
        let r = HttpResponder::default();
        r.put_token("abc", "abc.thumbsprint");
        r.put_headers("/p", vec![("X-Test".into(), "1".into())]);
        assert_eq!(r.token_body("abc").as_deref(), Some("abc.thumbsprint"));
        assert_eq!(r.headers_for("/p").len(), 1);
        r.remove("abc");
        assert!(r.token_body("abc").is_none());
    }
}
