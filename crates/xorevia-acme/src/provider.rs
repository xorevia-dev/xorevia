//! ACME CA 厂商预设。
//!
//! 所有厂商都走标准 ACME（RFC 8555）目录；差别只在目录 URL、账户注册要求
//! 与是否提供 staging。这里只登记**经过公开文档确认**的入口，不猜测 API。

use serde::{Deserialize, Serialize};

/// 一家 CA 的 ACME 接入参数。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcmeProvider {
    /// 稳定标识（配置与日志里使用）。
    pub id: &'static str,
    /// 展示名。
    pub name: &'static str,
    /// ACME directory URL。
    pub directory: &'static str,
    /// 是否为测试环境（证书不被浏览器信任）。
    pub staging: bool,
    /// 注册账户时是否需要外部账户绑定（EAB）。
    pub requires_eab: bool,
    /// 是否支持 TLS-ALPN-01（不支持时客户端必须回退到 HTTP-01/DNS-01）。
    pub tls_alpn: bool,
}

impl AcmeProvider {
    /// Let's Encrypt 生产环境。
    pub const LETS_ENCRYPT: Self = Self {
        id: "letsencrypt",
        name: "Let's Encrypt",
        directory: "https://acme-v02.api.letsencrypt.org/directory",
        staging: false,
        requires_eab: false,
        tls_alpn: true,
    };

    /// Let's Encrypt staging（限速宽松，签发的证书不受信任）。
    pub const LETS_ENCRYPT_STAGING: Self = Self {
        id: "letsencrypt-staging",
        name: "Let's Encrypt Staging",
        directory: "https://acme-staging-v02.api.letsencrypt.org/directory",
        staging: true,
        requires_eab: false,
        tls_alpn: true,
    };

    /// ZeroSSL 生产环境（账户注册通常需要 EAB）。
    pub const ZEROSSL: Self = Self {
        id: "zerossl",
        name: "ZeroSSL",
        directory: "https://acme.zerossl.com/v2/DV90",
        staging: false,
        requires_eab: true,
        tls_alpn: true,
    };

    /// SSL.com 免费 DV 证书的 ACME 入口。
    pub const SSL_COM: Self = Self {
        id: "sslcom",
        name: "SSL.com Free DV",
        directory: "https://acme.ssl.com/sslcom-dv-rsa",
        staging: false,
        requires_eab: true,
        tls_alpn: true,
    };

    /// SSL.com ECDSA 证书入口。
    pub const SSL_COM_ECDSA: Self = Self {
        id: "sslcom-ecdsa",
        name: "SSL.com Free DV (ECDSA)",
        directory: "https://acme.ssl.com/sslcom-dv-ecc",
        staging: false,
        requires_eab: true,
        tls_alpn: true,
    };

    /// Google Trust Services（公开 ACME，需要 EAB）。
    pub const GOOGLE_TRUST: Self = Self {
        id: "google-trust",
        name: "Google Trust Services",
        directory: "https://dv.acme-v02.api.pki.goog/directory",
        staging: false,
        requires_eab: true,
        tls_alpn: true,
    };

    /// Buypass 生产环境。
    pub const BYPASS: Self = Self {
        id: "buypass",
        name: "Buypass Go SSL",
        directory: "https://api.buypass.com/acme/directory",
        staging: false,
        requires_eab: false,
        tls_alpn: false,
    };

    /// 全部内置厂商（按推荐顺序）。
    pub const ALL: &'static [Self] = &[
        Self::LETS_ENCRYPT,
        Self::LETS_ENCRYPT_STAGING,
        Self::ZEROSSL,
        Self::SSL_COM,
        Self::SSL_COM_ECDSA,
        Self::GOOGLE_TRUST,
        Self::BYPASS,
    ];

    /// 按 id 查找内置厂商。
    pub fn by_id(id: &str) -> Option<&'static Self> {
        Self::ALL.iter().find(|p| p.id == id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_providers_are_unique_and_resolvable() {
        for p in AcmeProvider::ALL {
            assert_eq!(AcmeProvider::by_id(p.id), Some(p));
        }
        assert!(AcmeProvider::by_id("unknown").is_none());
    }

    #[test]
    fn directory_urls_use_https() {
        for p in AcmeProvider::ALL {
            assert!(p.directory.starts_with("https://"), "{}", p.id);
        }
    }
}
