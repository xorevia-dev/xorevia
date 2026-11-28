//! 客户端证书校验模式（nginx `ssl_verify_client` / `ssl_verify_depth`）。
//!
//! 三档语义与 nginx 对齐：
//! - `off` —— 不请求客户端证书；
//! - `optional` —— 请求并**校验**证书，但客户端可以不出示（`WebPkiClientVerifier`
//!   + `allow_unauthenticated()`）；
//! - `optional_no_ca` —— 请求证书但**不做链校验**，把它交给业务层自行判断
//!   （nginx 文档明确该模式"证书不被校验"，这里显式实现成"接受任意客户端证书"，
//!   并在 API 注释里写清楚用途与风险）；
//! - `Required` —— 必须出示且必须通过链校验（等价于旧的 `with_client_ca()` 行为）。
//!
//! `ssl_verify_depth` 在 rustls 的 WebPKI 校验器上没有对应参数，因此在**外层**做
//! 链长度检查：客户端送来的中间证书数量 + 1 超过 depth 直接拒绝。
//! 这比"证书链构建深度"更严格（客户端无法用填充证书绕过），语义上是 nginx
//! `ssl_verify_depth` 的合理近似；`0` 按 OpenSSL 语义视为不限。

use std::sync::Arc;

use rustls::client::danger::HandshakeSignatureValid;
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms};
use rustls::pki_types::{CertificateDer, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{DigitallySignedStruct, DistinguishedName, Error, SignatureScheme};

/// 客户端证书校验模式（nginx `ssl_verify_client`）。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum ClientVerify {
    /// `off`：不请求客户端证书
    #[default]
    Off,
    /// `optional`：请求证书；出示了就必须过链校验，不出示也放行
    Optional,
    /// `optional_no_ca`：请求证书但不校验；业务层自行决定是否信任
    OptionalNoCa,
    /// `required`：必须出示且必须过链校验
    Required,
}

impl ClientVerify {
    /// nginx 指令取值解析（`off` / `on` / `optional` / `optional_no_ca`）。
    ///
    /// `on` 映射为 `Required`（nginx 的 `on` 就是 required 的别名）。
    pub fn parse(name: &str) -> Option<ClientVerify> {
        match name.trim().to_ascii_lowercase().as_str() {
            "off" | "none" => Some(ClientVerify::Off),
            "on" | "required" | "yes" => Some(ClientVerify::Required),
            "optional" => Some(ClientVerify::Optional),
            "optional_no_ca" => Some(ClientVerify::OptionalNoCa),
            _ => None,
        }
    }

    #[cfg(test)]
    pub(crate) fn requests_certificate(self) -> bool {
        !matches!(self, ClientVerify::Off)
    }
}

/// 接受任意客户端证书的校验器（`optional_no_ca`）。
///
/// 仍然校验**握手签名**（证明对方持有私钥），只是不做 x509 链校验 ——
/// 这就是 nginx `optional_no_ca` 的语义，不是"关掉 TLS 安全性"的开关。
#[derive(Debug)]
pub(crate) struct AnyClientVerifier {
    provider: Arc<CryptoProvider>,
}

impl AnyClientVerifier {
    pub(crate) fn new(provider: Arc<CryptoProvider>) -> AnyClientVerifier {
        AnyClientVerifier { provider }
    }

    fn algorithms(&self) -> &WebPkiSupportedAlgorithms {
        &self.provider.signature_verification_algorithms
    }
}

impl ClientCertVerifier for AnyClientVerifier {
    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        false
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        // 不给 CA 提示：客户端应当出示它认为合适的证书（nginx 在未配
        // `ssl_client_certificate` 时同样不发 CA 列表）
        &[]
    }

    fn verify_client_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, self.algorithms())
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, self.algorithms())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms().supported_schemes()
    }
}

/// 在已有校验器外面加一层 `ssl_verify_depth` 上限。
#[derive(Debug)]
pub(crate) struct DepthLimitedVerifier {
    inner: Arc<dyn ClientCertVerifier>,
    max_depth: usize,
}

impl DepthLimitedVerifier {
    /// `max_depth == 0` 表示不限（OpenSSL `X509_VERIFY_PARAM_set_depth(0)` 语义）。
    pub(crate) fn new(
        inner: Arc<dyn ClientCertVerifier>,
        max_depth: usize,
    ) -> DepthLimitedVerifier {
        DepthLimitedVerifier { inner, max_depth }
    }
}

impl ClientCertVerifier for DepthLimitedVerifier {
    fn offer_client_auth(&self) -> bool {
        self.inner.offer_client_auth()
    }

    fn client_auth_mandatory(&self) -> bool {
        self.inner.client_auth_mandatory()
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        self.inner.root_hint_subjects()
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        if self.max_depth > 0 && intermediates.len() + 1 > self.max_depth {
            return Err(Error::General(format!(
                "客户端证书链深度 {} 超过 ssl_verify_depth {}",
                intermediates.len() + 1,
                self.max_depth
            )));
        }
        self.inner
            .verify_client_cert(end_entity, intermediates, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nginx_modes_parse() {
        assert_eq!(ClientVerify::parse("off"), Some(ClientVerify::Off));
        assert_eq!(ClientVerify::parse("on"), Some(ClientVerify::Required));
        assert_eq!(
            ClientVerify::parse("optional_no_ca"),
            Some(ClientVerify::OptionalNoCa)
        );
        assert_eq!(
            ClientVerify::parse("OPTIONAL"),
            Some(ClientVerify::Optional)
        );
        assert_eq!(ClientVerify::parse("bogus"), None);
    }

    #[test]
    fn certificate_request_gate() {
        assert!(!ClientVerify::Off.requests_certificate());
        assert!(ClientVerify::Optional.requests_certificate());
        assert!(ClientVerify::Required.requests_certificate());
        assert!(ClientVerify::OptionalNoCa.requests_certificate());
    }

    #[test]
    fn depth_limit_rejects_oversized_chain() {
        // 用 optional_no_ca 作为内层（不依赖真实 CA），只验证深度闸门
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let inner: Arc<dyn ClientCertVerifier> = Arc::new(AnyClientVerifier::new(provider));
        let v = DepthLimitedVerifier::new(inner, 2);

        let leaf = CertificateDer::from(vec![0u8; 4]);
        let one = [CertificateDer::from(vec![1u8; 4])];
        let two = [
            CertificateDer::from(vec![1u8; 4]),
            CertificateDer::from(vec![2u8; 4]),
        ];
        let now = UnixTime::now();

        assert!(
            v.verify_client_cert(&leaf, &[], now).is_ok(),
            "depth 2：leaf 直接签发可以通过"
        );
        assert!(
            v.verify_client_cert(&leaf, &one, now).is_ok(),
            "depth 2：leaf + 1 中间证书可以通过"
        );
        let e = v
            .verify_client_cert(&leaf, &two, now)
            .expect_err("depth 2：leaf + 2 中间证书必须被拒");
        assert!(format!("{e}").contains("ssl_verify_depth"), "{e}");
    }

    #[test]
    fn depth_zero_means_unlimited() {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let inner: Arc<dyn ClientCertVerifier> = Arc::new(AnyClientVerifier::new(provider));
        let v = DepthLimitedVerifier::new(inner, 0);
        let leaf = CertificateDer::from(vec![0u8; 4]);
        let many: Vec<CertificateDer<'static>> = (0..10)
            .map(|i| CertificateDer::from(vec![i as u8; 4]))
            .collect();
        assert!(v.verify_client_cert(&leaf, &many, UnixTime::now()).is_ok());
    }

    #[test]
    fn no_ca_verifier_accepts_any_leaf() {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let v = AnyClientVerifier::new(provider);
        assert!(v.offer_client_auth());
        assert!(!v.client_auth_mandatory(), "optional_no_ca 不得强制");
        assert!(v.root_hint_subjects().is_empty());
        let leaf = CertificateDer::from(vec![9u8; 8]);
        assert!(v.verify_client_cert(&leaf, &[], UnixTime::now()).is_ok());
        assert!(!v.supported_verify_schemes().is_empty());
    }
}
