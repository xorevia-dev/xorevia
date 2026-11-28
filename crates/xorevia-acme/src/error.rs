//! ACME 客户端错误类型：不泄漏账户密钥，只保留可诊断信息。

use std::fmt;

/// ACME 流程错误。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AcmeError {
    /// 传输层失败（DNS/TLS/连接中断）。
    Transport(String),
    /// CA 返回非 2xx。
    HttpStatus(u16),
    /// 协议字段缺失/格式错误。
    Protocol(String),
    /// 账户尚未注册 kid。
    NoAccount,
    /// JWS 签名失败。
    Signing,
    /// 授权长时间未通过（调用方轮询超时）。
    ChallengePending,
    /// 证书未就绪。
    CertificateNotReady,
}

impl fmt::Display for AcmeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Transport(msg) => write!(f, "ACME transport error: {msg}"),
            Self::HttpStatus(code) => write!(f, "ACME server returned HTTP {code}"),
            Self::Protocol(msg) => write!(f, "ACME protocol error: {msg}"),
            Self::NoAccount => f.write_str("ACME account has not been registered"),
            Self::Signing => f.write_str("ACME JWS signing failed"),
            Self::ChallengePending => f.write_str("ACME challenge is still pending"),
            Self::CertificateNotReady => f.write_str("ACME certificate is not ready"),
        }
    }
}

impl std::error::Error for AcmeError {}
