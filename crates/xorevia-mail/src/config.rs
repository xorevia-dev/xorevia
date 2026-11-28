//! 代码即配置：nginx mail 指令与本 crate Builder 方法一一对应。
//!
//! | nginx | 本 crate |
//! |-------|---------|
//! | `mail { listen 110; protocol pop3; }` | `MailServer::listen("0.0.0.0:110", MailProtocol::Pop3)` |
//! | `starttls off\|on\|only`（server 级） | `MailServer::listen_starttls(.., Starttls)` |
//! | `auth_http host:port/path` | `MailServer::auth_http("http://host:port/path")` |
//! | `auth_http_header name value` | `MailServer::auth_http_header(name, value)` |
//! | `auth_http_timeout` | `MailServer::auth_http_timeout(Duration)` |
//! | `timeout` | `MailServer::timeout(Duration)` |
//! | `proxy_pass_error_message on` | `MailServer::proxy_pass_error_message(true)` |
//! | `xclient on`（仅 SMTP 生效） | `MailServer::xclient(true)` |
//! | `server_name` | `MailServer::server_name("mail.example.com")` |
//!
//! nginx 里 `timeout` 是一个"会话空闲超时"，不是总时长；本 crate 保持该语义
//! （见 [`crate::server`] 的转发循环）。`connect_timeout` 是本 crate 额外暴露的
//! 上游建连超时（nginx mail 用同一个 `timeout` 覆盖建连，本仓拆开是为了让
//! 上游不可达时能更快失败——这是**有意的行为差异**，默认值与 nginx 一致）。

use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::time::Duration;

use xorevia_core::error::AppError;

use crate::limits::MailLimits;

/// 代理协议。枚举本身不随 feature 变化，构造函数会拒绝"未编译的协议"。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MailProtocol {
    Pop3,
    Imap,
    Smtp,
}

impl MailProtocol {
    /// auth_http 回调里 `Auth-Protocol` 的取值。
    pub fn as_str(self) -> &'static str {
        match self {
            MailProtocol::Pop3 => "pop3",
            MailProtocol::Imap => "imap",
            MailProtocol::Smtp => "smtp",
        }
    }
}

impl fmt::Display for MailProtocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// nginx `starttls off|on|only`。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Starttls {
    /// 不宣告 STARTTLS；客户端发 STARTTLS/STLS 直接拒绝
    #[default]
    Off,
    /// 宣告并允许 STARTTLS，但不强制；明文仍可认证（与 nginx 一致）
    On,
    /// 强制：TLS 建立前只允许 STARTTLS/能力/退出类命令
    Only,
}

impl Starttls {
    pub fn as_str(self) -> &'static str {
        match self {
            Starttls::Off => "off",
            Starttls::On => "on",
            Starttls::Only => "only",
        }
    }

    pub fn is_enabled(self) -> bool {
        !matches!(self, Starttls::Off)
    }

    pub fn is_only(self) -> bool {
        matches!(self, Starttls::Only)
    }
}

/// 上游凭据链路的 TLS 策略。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum MailUpstreamTls {
    /// 回环上游允许明文；非回环上游必须 STARTTLS 并校验证书与主机名。
    #[default]
    LoopbackPlaintext,
    /// 所有上游都必须 STARTTLS。
    RequireTls,
    /// 显式兼容策略：允许任何上游明文认证。仅用于隔离网络或受信任 VPN。
    AllowPlaintext,
}

impl MailUpstreamTls {
    pub fn requires_tls(self, peer: IpAddr) -> bool {
        match self {
            Self::RequireTls => true,
            Self::LoopbackPlaintext => !peer.is_loopback(),
            Self::AllowPlaintext => false,
        }
    }
}

/// STARTTLS 用的证书/私钥（PEM）。
///
/// 刻意不复用 `xorevia-tls`：HTTP 侧把 ALPN 固定成 `http/1.1`，邮件协议没有 ALPN，
/// 复用会让客户端在 STARTTLS 后按 HTTP 语义判断。这里构造的 rustls 配置
/// **不设置任何 ALPN 协议**，并把 TLS1.2/1.3 都打开（邮件客户端的老版本
/// 比 HTTP 客户端多）。
#[derive(Clone)]
pub struct MailTls {
    // 未启用 tls feature 时只做 PEM 解析校验，字段本身不会被读取
    #[cfg_attr(not(feature = "tls"), allow(dead_code))]
    cert_pem: Vec<u8>,
    #[cfg_attr(not(feature = "tls"), allow(dead_code))]
    key_pem: Vec<u8>,
}

impl MailTls {
    /// 从 PEM 内容构造；证书链与私钥在这里就完成解析，配置错误在启动期暴露。
    pub fn from_pem(cert_pem: &[u8], key_pem: &[u8]) -> Result<Self, AppError> {
        let tls = MailTls {
            cert_pem: cert_pem.to_vec(),
            key_pem: key_pem.to_vec(),
        };
        // 仅做解析校验；真正的 rustls 配置在 bind 阶段构建（feature 未开时也能
        // 让 PEM 错误立刻暴露）。
        xorevia_core::util::pem::certificates(cert_pem)
            .map_err(|e| AppError::Internal(format!("mail TLS 证书解析失败: {e}")))?;
        xorevia_core::util::pem::private_key(key_pem)
            .map_err(|e| AppError::Internal(format!("mail TLS 私钥解析失败: {e}")))?;
        Ok(tls)
    }

    pub fn from_files(
        cert_path: impl AsRef<Path>,
        key_path: impl AsRef<Path>,
    ) -> Result<Self, AppError> {
        let cert = std::fs::read(cert_path.as_ref()).map_err(|e| {
            AppError::Internal(format!(
                "读取 mail TLS 证书 {} 失败: {e}",
                cert_path.as_ref().display()
            ))
        })?;
        let key = std::fs::read(key_path.as_ref()).map_err(|e| {
            AppError::Internal(format!(
                "读取 mail TLS 私钥 {} 失败: {e}",
                key_path.as_ref().display()
            ))
        })?;
        Self::from_pem(&cert, &key)
    }

    /// 构建 STARTTLS acceptor（ALPN 为空）。
    #[cfg(feature = "tls")]
    pub(crate) fn acceptor(&self) -> Result<tokio_rustls::TlsAcceptor, AppError> {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer};
        use std::sync::Arc;

        let certs: Vec<CertificateDer<'static>> =
            xorevia_core::util::pem::certificates(&self.cert_pem)
                .map_err(|e| AppError::Internal(format!("mail TLS 证书解析失败: {e}")))?
                .into_iter()
                .map(CertificateDer::from)
                .collect();
        let key: PrivateKeyDer<'static> = match xorevia_core::util::pem::private_key(&self.key_pem)
            .map_err(|e| AppError::Internal(format!("mail TLS 私钥解析失败: {e}")))?
        {
            xorevia_core::util::pem::PrivateKeyPem::Pkcs1(der) => PrivateKeyDer::Pkcs1(der.into()),
            xorevia_core::util::pem::PrivateKeyPem::Pkcs8(der) => PrivateKeyDer::Pkcs8(der.into()),
            xorevia_core::util::pem::PrivateKeyPem::Sec1(der) => PrivateKeyDer::Sec1(der.into()),
        };

        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
            .map_err(|e| AppError::Internal(format!("mail TLS 协议版本配置失败: {e}")))?
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .map_err(|e| AppError::Internal(format!("mail TLS 证书装载失败: {e}")))?;
        // 不设置 ALPN：邮件协议不协商应用层协议。
        Ok(tokio_rustls::TlsAcceptor::from(Arc::new(config)))
    }
}

impl fmt::Debug for MailTls {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // 不打印证书/私钥内容
        f.debug_struct("MailTls").finish_non_exhaustive()
    }
}

/// 全局设置（nginx `mail {}` 上下文）。
#[derive(Clone, Debug)]
pub struct MailSettings {
    /// 会话空闲超时：任意方向有数据就重置（nginx `timeout`）
    pub timeout: Duration,
    /// 上游建连超时。默认等于 `timeout` 的量级（10s），失败即结束会话
    pub connect_timeout: Duration,
    /// 问候语里的服务名，也是 auth_http 的 `Host` 缺失时的兜底（nginx `server_name`）
    pub server_name: String,
    /// 上游认证失败时把上游原文回给客户端（nginx `proxy_pass_error_message`）
    pub proxy_pass_error_message: bool,
    /// 上游握手阶段发送 XCLIENT（仅 SMTP 生效，nginx `xclient`）
    pub xclient: bool,
    /// 是否接受 AUTH（SMTP）；false 时 EHLO 不宣告 AUTH 且 AUTH 命令被拒
    pub smtp_auth: bool,
    /// 会话内允许的协议错误次数，超过即断开（nginx `max_errors` 的简化）
    pub max_errors: usize,
    /// 单行长度上限，防止慢速长行耗尽内存（[`crate::line`]）
    pub max_line_bytes: usize,
    /// 连接数限制（语义见 [`crate::limits`]）
    pub limits: MailLimits,
    /// 上游凭据链路策略（默认只允许回环上游明文）。
    pub upstream_tls: MailUpstreamTls,
    /// 上游 STARTTLS 的信任锚（PEM）；非回环/强制 TLS 时非空。
    pub upstream_ca_pem: Vec<Vec<u8>>,
}

impl Default for MailSettings {
    fn default() -> Self {
        MailSettings {
            timeout: Duration::from_secs(60),
            connect_timeout: Duration::from_secs(10),
            server_name: "localhost".to_string(),
            proxy_pass_error_message: false,
            xclient: false,
            smtp_auth: true,
            max_errors: 1,
            max_line_bytes: 8 * 1024,
            limits: MailLimits::default(),
            upstream_tls: MailUpstreamTls::LoopbackPlaintext,
            upstream_ca_pem: Vec::new(),
        }
    }
}

/// 一个监听端（nginx 的一个 `server {}`）。
#[derive(Clone, Debug)]
pub struct ListenerSpec {
    pub addr: SocketAddr,
    pub protocol: MailProtocol,
    pub starttls: Starttls,
    pub tls: Option<MailTls>,
}
