//! ACME JWS（RFC 7515 / RFC 8555）：ES256 签名，零第三方 HTTP 依赖。
//!
//! 为什么自签而不引第三方 ACME 库：协议层硬约束禁止引入 HTTP 实现，而 JWS
//! 只用到 ring（已随 rustls 进依赖树）与 serde_json，可以完全自己拼。

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::digest;
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
use serde_json::{Value, json};

/// ACME 账户密钥（ECDSA P-256）。
pub struct AccountKey {
    pair: EcdsaKeyPair,
    rng: SystemRandom,
}

impl AccountKey {
    /// 生成新密钥。
    pub fn generate() -> Result<Self, ring::error::Unspecified> {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)?;
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng)?;
        Ok(Self { pair, rng })
    }

    /// 从 PKCS#8 DER 恢复密钥（持久化账户用）。
    pub fn from_pkcs8(der: &[u8]) -> Result<Self, ring::error::Unspecified> {
        let rng = SystemRandom::new();
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, der, &rng)?;
        Ok(Self { pair, rng })
    }

    /// JWK 形式（newAccount 首次注册时放在 protected header）。
    pub fn jwk(&self) -> Value {
        // 非压缩点：04 || X(32) || Y(32)
        let public = self.pair.public_key().as_ref();
        let (x, y) = (&public[1..33], &public[33..65]);
        json!({
            "kty": "EC",
            "crv": "P-256",
            "x": URL_SAFE_NO_PAD.encode(x),
            "y": URL_SAFE_NO_PAD.encode(y),
        })
    }

    /// RFC 7638 JWK thumbprint：keyAuthorization 与 DNS-01 都要用。
    pub fn thumbprint(&self) -> String {
        let jwk = self.jwk();
        let canonical = format!(
            "{{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"{}\",\"y\":\"{}\"}}",
            jwk["x"].as_str().unwrap_or_default(),
            jwk["y"].as_str().unwrap_or_default()
        );
        let hash = digest::digest(&digest::SHA256, canonical.as_bytes());
        URL_SAFE_NO_PAD.encode(hash.as_ref())
    }

    /// 对 ACME 请求做 JWS 签名。
    ///
    /// `kid` 为 `None` 时带 `jwk`（注册账户），为 `Some` 时带 `kid`（后续请求）。
    pub fn sign(
        &self,
        url: &str,
        nonce: &str,
        kid: Option<&str>,
        payload: &Value,
    ) -> Result<String, ring::error::Unspecified> {
        let mut protected = json!({
            "alg": "ES256",
            "nonce": nonce,
            "url": url,
        });
        if let Some(kid) = kid {
            protected["kid"] = Value::from(kid);
        } else {
            protected["jwk"] = self.jwk();
        }
        let protected_b64 = URL_SAFE_NO_PAD.encode(serialized(&protected));
        let payload_b64 = URL_SAFE_NO_PAD.encode(serialized(payload));
        let signing_input = format!("{protected_b64}.{payload_b64}");
        let sig = self.pair.sign(&self.rng, signing_input.as_bytes())?;
        Ok(format!(
            "{protected_b64}.{payload_b64}.{}",
            URL_SAFE_NO_PAD.encode(sig.as_ref())
        ))
    }
}

fn serialized(value: &Value) -> Vec<u8> {
    serde_json::to_vec(value).unwrap_or_default()
}

/// 裸 JWS 签名输入（用于外部工具生成的签名）。
pub fn encode_signing_input(header: &Value, payload: &Value) -> String {
    format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(serialized(header)),
        URL_SAFE_NO_PAD.encode(serialized(payload))
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_key_has_valid_jwk() {
        let key = AccountKey::generate().unwrap();
        let jwk = key.jwk();
        assert_eq!(jwk["kty"], "EC");
        assert_eq!(jwk["crv"], "P-256");
        assert_eq!(jwk["x"].as_str().unwrap().len(), 43);
        assert_eq!(jwk["y"].as_str().unwrap().len(), 43);
    }

    #[test]
    fn jws_has_three_url_safe_segments() {
        let key = AccountKey::generate().unwrap();
        let jws = key
            .sign("https://example.test/new-order", "nonce-1", None, &json!({}))
            .unwrap();
        let parts: Vec<&str> = jws.split('.').collect();
        assert_eq!(parts.len(), 3);
        assert!(parts.iter().all(|p| !p.contains('+') && !p.contains('/') && !p.contains('=')));
    }

    #[test]
    fn kid_and_jwk_variants_differ() {
        let key = AccountKey::generate().unwrap();
        let with_kid = key
            .sign("https://example.test", "n", Some("kid-1"), &json!({"a": 1}))
            .unwrap();
        let with_jwk = key
            .sign("https://example.test", "n", None, &json!({"a": 1}))
            .unwrap();
        assert_ne!(with_kid, with_jwk);
    }
}
