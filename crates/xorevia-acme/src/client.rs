//! ACME 协议客户端（RFC 8555）核心流程。
//!
//! 传输层用 [`Transport`] 抽象注入，客户端本身不依赖任何第三方 HTTP 实现；
//! 宿主可以提供 tokio + rustls 的 HTTPS 传输，也可以在测试里注入假传输。

use ring::digest;
use serde_json::{Value, json};

use crate::error::AcmeError;
use crate::jws::AccountKey;
use crate::provider::AcmeProvider;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

/// 最小 HTTP 响应（只保留 ACME 需要的字段）。
#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: String,
}

impl HttpResponse {
    /// 取 `Replay-Nonce` 头。
    pub fn nonce(&self) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("replay-nonce"))
            .map(|(_, v)| v.as_str())
    }

    /// 取 `Location` 头。
    pub fn location(&self) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("location"))
            .map(|(_, v)| v.as_str())
    }
}

/// ACME 传输抽象：返回带 nonce 的 HTTP 响应。
pub trait Transport {
    /// 发送一次 HTTP 请求（GET 时 body 为空串）。
    fn request(
        &self,
        url: &str,
        method: &str,
        body: &str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<HttpResponse, AcmeError>> + Send + '_>>;
}

/// ACME directory 中的端点。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Directory {
    pub new_nonce: String,
    pub new_account: String,
    pub new_order: String,
    pub revoke_cert: Option<String>,
}

impl Directory {
    /// 从 directory JSON 解析；缺必需端点时报错。
    pub fn parse(value: &Value) -> Result<Self, AcmeError> {
        let get = |key: &str| -> Result<String, AcmeError> {
            value
                .get(key)
                .and_then(Value::as_str)
                .map(str::to_string)
                .ok_or_else(|| AcmeError::Protocol(format!("directory missing {key}")))
        };
        Ok(Self {
            new_nonce: get("newNonce")?,
            new_account: get("newAccount")?,
            new_order: get("newOrder")?,
            revoke_cert: value
                .get("revokeCert")
                .and_then(Value::as_str)
                .map(str::to_string),
        })
    }
}

/// ACME 客户端（持有账户密钥与厂商，可被多个订单复用）。
pub struct AcmeClient<'a, T: Transport> {
    provider: &'a AcmeProvider,
    transport: &'a T,
    key: &'a AccountKey,
    kid: Option<String>,
}

impl<'a, T: Transport> AcmeClient<'a, T> {
    /// 新建客户端；`kid` 为 `None` 时首次请求会走 newAccount。
    pub fn new(provider: &'a AcmeProvider, transport: &'a T, key: &'a AccountKey, kid: Option<String>) -> Self {
        Self { provider, transport, key, kid }
    }

    /// 当前厂商。
    pub fn provider(&self) -> &AcmeProvider {
        self.provider
    }

    /// 读取 directory。
    pub async fn directory(&self) -> Result<Directory, AcmeError> {
        let resp = self.transport.request(self.provider.directory, "GET", "").await?;
        if !(200..300).contains(&resp.status) {
            return Err(AcmeError::HttpStatus(resp.status));
        }
        let value: Value = serde_json::from_str(&resp.body)
            .map_err(|e| AcmeError::Protocol(format!("directory JSON: {e}")))?;
        Directory::parse(&value)
    }

    /// 获取一个 nonce。
    pub async fn nonce(&self, dir: &Directory) -> Result<String, AcmeError> {
        let resp = self.transport.request(&dir.new_nonce, "GET", "").await?;
        resp.nonce()
            .map(str::to_string)
            .ok_or_else(|| AcmeError::Protocol("missing Replay-Nonce".into()))
    }

    /// 注册账户（或读取已有账户），返回 kid。
    pub async fn new_account(&mut self, dir: &Directory, eab: Option<(String, String)>) -> Result<String, AcmeError> {
        let nonce = self.nonce(dir).await?;
        let mut payload = json!({ "termsOfServiceAgreed": true });
        if let Some((kid, key)) = eab {
            payload["externalAccountBinding"] = self.eab_jws(&dir.new_account, &nonce, &kid, &key)?;
        }
        let body = self
            .key
            .sign(&dir.new_account, &nonce, None, &payload)
            .map_err(|_| AcmeError::Signing)?;
        let resp = self.transport.request(&dir.new_account, "POST", &body).await?;
        if !(200..300).contains(&resp.status) {
            return Err(AcmeError::HttpStatus(resp.status));
        }
        let kid = resp
            .location()
            .map(str::to_string)
            .ok_or_else(|| AcmeError::Protocol("newAccount missing Location".into()))?;
        self.kid = Some(kid.clone());
        Ok(kid)
    }

    /// 创建订单，返回订单 URL（Location 头）。
    pub async fn new_order(&self, dir: &Directory, domains: &[String]) -> Result<String, AcmeError> {
        let nonce = self.nonce(dir).await?;
        let identifiers: Vec<Value> = domains
            .iter()
            .map(|d| json!({ "type": "dns", "value": d }))
            .collect();
        let payload = json!({ "identifiers": identifiers });
        let body = self.signed(&dir.new_order, &nonce, &payload)?;
        let resp = self.transport.request(&dir.new_order, "POST", &body).await?;
        if !(200..300).contains(&resp.status) {
            return Err(AcmeError::HttpStatus(resp.status));
        }
        resp.location()
            .map(str::to_string)
            .ok_or_else(|| AcmeError::Protocol("newOrder missing Location".into()))
    }

    /// 从订单 JSON 里取授权 URL 列表。
    pub fn authorizations(order: &Value) -> Vec<String> {
        order
            .get("authorizations")
            .and_then(Value::as_array)
            .map(|v| v.iter().filter_map(|x| x.as_str().map(str::to_string)).collect())
            .unwrap_or_default()
    }

    /// 从授权 JSON 里取指定类型挑战的 URL 与 token。
    pub fn challenge(authorization: &Value, kind: &str) -> Option<(String, String)> {
        let challenges = authorization.get("challenges")?.as_array()?;
        challenges.iter().find_map(|c| {
            if c.get("type")?.as_str()? != kind {
                return None;
            }
            Some((c.get("url")?.as_str()?.to_string(), c.get("token")?.as_str()?.to_string()))
        })
    }

    /// 触发挑战（POST 空 JSON）。
    pub async fn trigger_challenge(&self, url: &str) -> Result<(), AcmeError> {
        let nonce = self.nonce_from_any(&url).await?;
        let body = self.signed(url, &nonce, &json!({}))?;
        let resp = self.transport.request(url, "POST", &body).await?;
        if !(200..300).contains(&resp.status) {
            return Err(AcmeError::HttpStatus(resp.status));
        }
        Ok(())
    }

    /// 读取授权状态（`pending` / `valid` / `invalid`）。
    pub async fn authorization(&self, url: &str) -> Result<Value, AcmeError> {
        let resp = self.transport.request(url, "GET", "").await?;
        if !(200..300).contains(&resp.status) {
            return Err(AcmeError::HttpStatus(resp.status));
        }
        serde_json::from_str(&resp.body).map_err(|e| AcmeError::Protocol(format!("authorization JSON: {e}")))
    }

    /// 用 CSR（DER）完成订单。
    pub async fn finalize(&self, url: &str, csr_der: &[u8]) -> Result<Value, AcmeError> {
        let nonce = self.nonce_from_any(url).await?;
        let payload = json!({ "csr": URL_SAFE_NO_PAD.encode(csr_der) });
        let body = self.signed(url, &nonce, &payload)?;
        let resp = self.transport.request(url, "POST", &body).await?;
        if !(200..300).contains(&resp.status) {
            return Err(AcmeError::HttpStatus(resp.status));
        }
        serde_json::from_str(&resp.body).map_err(|e| AcmeError::Protocol(format!("finalize JSON: {e}")))
    }

    /// 下载证书 PEM 链。
    pub async fn certificate(&self, url: &str) -> Result<String, AcmeError> {
        let resp = self.transport.request(url, "GET", "").await?;
        if !(200..300).contains(&resp.status) {
            return Err(AcmeError::HttpStatus(resp.status));
        }
        Ok(resp.body)
    }

    /// keyAuthorization = token + "." + JWK thumbprint。
    pub fn key_authorization(&self, token: &str) -> String {
        format!("{token}.{}", self.key.thumbprint())
    }

    /// DNS-01 的 TXT 值是 keyAuthorization 的 SHA-256（base64url）。
    pub fn dns_txt_value(&self, token: &str) -> String {
        let digest = digest::digest(&digest::SHA256, self.key_authorization(token).as_bytes());
        URL_SAFE_NO_PAD.encode(digest.as_ref())
    }

    fn signed(&self, url: &str, nonce: &str, payload: &Value) -> Result<String, AcmeError> {
        let kid = self.kid.as_deref().ok_or_else(|| AcmeError::NoAccount)?;
        self.key
            .sign(url, nonce, Some(kid), payload)
            .map_err(|_| AcmeError::Signing)
    }

    async fn nonce_from_any(&self, url: &str) -> Result<String, AcmeError> {
        let resp = self.transport.request(url, "GET", "").await?;
        resp.nonce()
            .map(str::to_string)
            .ok_or_else(|| AcmeError::Protocol("missing Replay-Nonce".into()))
    }

    /// 生成 EAB 的 JWS（同一把账户公钥对 externalAccountKey 签名）。
    fn eab_jws(&self, url: &str, nonce: &str, kid: &str, key: &str) -> Result<Value, AcmeError> {
        let decoded = URL_SAFE_NO_PAD
            .decode(key)
            .map_err(|_| AcmeError::Protocol("invalid EAB key".into()))?;
        // EAB 用 HMAC-SHA256，ring 的 hmac 接口；这里以外部注入的 base64url key 为准。
        use ring::hmac;
        let signing_key = hmac::Key::new(hmac::HMAC_SHA256, &decoded);
        let protected = json!({ "alg": "HS256", "kid": kid, "url": url, "nonce": nonce });
        let payload = self.key.jwk();
        let header_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&protected).unwrap_or_default());
        let payload_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).unwrap_or_default());
        let input = format!("{header_b64}.{payload_b64}");
        let tag = hmac::sign(&signing_key, input.as_bytes());
        Ok(json!({
            "protected": header_b64,
            "payload": payload_b64,
            "signature": URL_SAFE_NO_PAD.encode(tag.as_ref()),
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn directory_parses_required_endpoints() {
        let d = Directory::parse(&json!({
            "newNonce": "https://ca/nonce",
            "newAccount": "https://ca/account",
            "newOrder": "https://ca/order",
        }))
        .unwrap();
        assert_eq!(d.new_order, "https://ca/order");
        assert!(d.revoke_cert.is_none());
    }

    #[test]
    fn directory_rejects_missing_endpoint() {
        assert!(Directory::parse(&json!({"newNonce": "x"})).is_err());
    }

    #[test]
    fn challenge_extraction_finds_type_and_token() {
        let authz = json!({
            "challenges": [
                {"type": "dns-01", "url": "https://ca/c/1", "token": "dns-token"},
                {"type": "http-01", "url": "https://ca/c/2", "token": "http-token"}
            ]
        });
        assert_eq!(
            AcmeClient::<FakeTransport>::challenge(&authz, "http-01"),
            Some(("https://ca/c/2".into(), "http-token".into()))
        );
    }

    /// 仅用于上面静态方法的类型参数，不实际发请求。
    struct FakeTransport;
    impl Transport for FakeTransport {
        fn request(
            &self,
            _url: &str,
            _method: &str,
            _body: &str,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<HttpResponse, AcmeError>> + Send + '_>> {
            Box::pin(async { Err(AcmeError::Protocol("fake".into())) })
        }
    }
}
