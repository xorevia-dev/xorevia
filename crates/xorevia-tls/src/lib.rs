//! TLS（rustls）：证书加载、ALPN、SNI 多证书与 mTLS。
//!
//! 与明文路径共用同一套连接循环：握手结果统一装箱为 `BoxedIo`，
//! `conn.rs` 不需要任何 TLS 特定分支。
//!
//! **证书热更新**：`ServerConfig` 冻结后仍可通过 [`TlsAcceptor::reload_certificates`]
//! 换默认证书/私钥（新连接看到新证书，在途连接不受影响，加载失败保留旧证书）；
//! 详见 `reload` 模块。协议/套件/mTLS 根等结构性配置仍不接受运行期变更。
//!
//! ALPN 默认只宣告 `http/1.1`：`xorevia-rt` 现在已按协商结果分派（`h2` →
//! `xorevia-h2`，其余 → HTTP/1.1 连接循环），因此 [`Alpn::Http11AndH2`] 与
//! [`Alpn::H2`] 是可用的**显式**选项；默认值保持 `http/1.1`，避免未开
//! `ServerConfig::http2` 的部署被客户端谈成 h2 后拿不到响应。
//! 打开 h2 需要两件事同时成立：本配置宣告 `h2`，且 `xorevia-rt` 编译时带 `h2`
//! feature、运行时 `ServerConfig::http2 = true`。

mod cipher;
mod client_verify;
mod ocsp;
mod ocsp_verify;
mod reload;
mod session;

pub use cipher::{Curve, TlsVersion};
pub use client_verify::ClientVerify;
pub use ocsp::{OcspFetcher, OcspRefresh};
pub use session::SessionCache;

use std::io;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::ResolvesServerCert;
use rustls::server::danger::ClientCertVerifier;
use rustls::{RootCertStore, ServerConfig};
use tokio::net::TcpStream;

use xorevia_core::error::AppError;
use xorevia_core::util::pem::{self, PrivateKeyPem};

use cipher::CipherSelection;
use client_verify::{AnyClientVerifier, DepthLimitedVerifier};
use ocsp::StaplingResolver;
use reload::{ReloadState, RotatingResolver, WatchTarget};
use session::{ExpiringTickets, NoTickets, TimeoutCache};

/// ALPN 宣告策略。
///
/// 每个取值都必须对应宿主**真实具备**的能力：`xorevia-rt` 已按协商结果分派，
/// 因此宣告 `h2` 不再是空头承诺；但默认仍是 [`Alpn::Http11`]，因为 h2 还要求
/// 运行时打开 `ServerConfig::http2`（否则协商成功也会被主动关闭）。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Alpn {
    /// 仅 HTTP/1.1（默认，行为与历史版本一致）。
    #[default]
    Http11,
    /// 仅 HTTP/2（不接受 1.1 客户端，用于纯 h2 端点）。
    H2,
    /// 同时宣告 `http/1.1` 与 `h2`，服务端偏好 h2（nginx 在同一端口上同时
    /// 支持两者的取向）。
    Http11AndH2,
}

impl Alpn {
    /// 写入 `ServerConfig.alpn_protocols` 的协议列表，**按服务端偏好排序**。
    pub fn protocols(self) -> Vec<Vec<u8>> {
        match self {
            Alpn::Http11 => vec![b"http/1.1".to_vec()],
            Alpn::H2 => vec![b"h2".to_vec()],
            Alpn::Http11AndH2 => vec![b"h2".to_vec(), b"http/1.1".to_vec()],
        }
    }
}

/// 一次握手实际协商出的应用层协议。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NegotiatedProtocol {
    Http11,
    H2,
}

impl NegotiatedProtocol {
    /// 由 rustls 的 `alpn_protocol()` 字节映射；未知/未协商返回 `None`。
    pub fn from_alpn(bytes: Option<&[u8]>) -> Option<NegotiatedProtocol> {
        match bytes {
            Some(b"h2") => Some(NegotiatedProtocol::H2),
            Some(b"http/1.1") => Some(NegotiatedProtocol::Http11),
            _ => None,
        }
    }
}

/// TLS 配置。
#[derive(Clone)]
pub struct TlsConfig {
    certs: Vec<Vec<u8>>,
    key: Vec<u8>,
    alpn: Alpn,
    /// 兼容旧的 `allow_tls12()`；显式 `protocols()` 优先。
    min_tls12: bool,
    /// `ssl_protocols`：显式协议版本列表（None = 由 `min_tls12` 推导）。
    versions: Option<Vec<TlsVersion>>,
    client_ca: Option<Vec<Vec<u8>>>,
    /// `ssl_verify_client`：None = 由 `client_ca` 是否存在推导（向后兼容）。
    client_verify: Option<ClientVerify>,
    /// `ssl_verify_depth`：None = 不限制（历史行为；nginx 默认是 1）。
    verify_depth: Option<usize>,
    sni: Vec<(String, SniPair)>,
    /// `ssl_reject_handshake` 的**按 SNI** 版本（nginx 该指令按 server 块生效，
    /// 而本门面按监听端点生效，所以用 SNI 名单表达"某些 vhost 拒绝握手"）。
    reject_sni: Vec<String>,
    cipher: CipherSelection,
    session_cache: SessionCache,
    session_timeout: Duration,
    session_tickets: bool,
    /// OCSP staple 共享槽；`None` 表示没有配置 stapling。
    staple: Option<ocsp::StapleStore>,
    ocsp_refresh: Option<OcspRefresh>,
    /// `ssl_stapling_verify`：是否为 staple 做签名/链/新鲜度校验（默认关，同 nginx）。
    ocsp_verify: bool,
    /// `ssl_trusted_certificate`：验签信任锚（DER）。只在 `ocsp_verify` 打开时使用。
    ocsp_trusted: Vec<Vec<u8>>,
    reject_handshake: bool,
    /// 证书文件轮询间隔（`watch_cert_files`）；`None` = 不轮询。
    watch_interval: Option<Duration>,
    /// 可轮询的证书来源（只在 `from_files` / `add_sni_files` 时登记）。
    watch_targets: Vec<WatchTarget>,
}

#[derive(Clone, Debug)]
struct SniPair {
    certs: Vec<Vec<u8>>,
    key: Vec<u8>,
}

impl TlsConfig {
    /// 从 PEM 文件加载（证书链 + 私钥）。
    ///
    /// 会登记这两个路径，配合 [`TlsConfig::watch_cert_files`] 做文件轮询重载。
    pub fn from_files(
        cert_path: impl AsRef<Path>,
        key_path: impl AsRef<Path>,
    ) -> xorevia_core::Result<TlsConfig> {
        let cert_path = cert_path.as_ref().to_path_buf();
        let key_path = key_path.as_ref().to_path_buf();
        let certs = std::fs::read(&cert_path)
            .map_err(|e| AppError::Internal(format!("读取证书失败: {e}")))?;
        let key = std::fs::read(&key_path)
            .map_err(|e| AppError::Internal(format!("读取私钥失败: {e}")))?;
        let mut cfg = TlsConfig::from_pem(&certs, &key)?;
        cfg.watch_targets.push(WatchTarget {
            name: None,
            cert: cert_path,
            key: key_path,
        });
        Ok(cfg)
    }

    /// 从 PEM 字节加载。
    pub fn from_pem(cert_pem: &[u8], key_pem: &[u8]) -> xorevia_core::Result<TlsConfig> {
        Ok(TlsConfig {
            certs: split_pem_certs(cert_pem)?,
            key: key_pem.to_vec(),
            alpn: Alpn::Http11,
            min_tls12: false,
            versions: None,
            client_ca: None,
            client_verify: None,
            verify_depth: None,
            sni: Vec::new(),
            reject_sni: Vec::new(),
            cipher: CipherSelection::default(),
            // nginx 默认：ssl_session_cache none + ssl_session_tickets on + 5m
            session_cache: SessionCache::None,
            session_timeout: Duration::from_secs(300),
            session_tickets: true,
            staple: None,
            ocsp_refresh: None,
            ocsp_verify: false,
            ocsp_trusted: Vec::new(),
            reject_handshake: false,
            watch_interval: None,
            watch_targets: Vec::new(),
        })
    }

    /// ALPN 宣告策略。
    ///
    /// 选 [`Alpn::Http11AndH2`] / [`Alpn::H2`] 时，必须同时在 `xorevia-rt` 打开
    /// `ServerConfig::http2`（且编译时带 `h2` feature），否则协商到 h2 的连接会被
    /// 主动关闭——宁可不服务，也不能用 1.1 报文去答复 h2 客户端。
    pub fn alpn(mut self, alpn: Alpn) -> TlsConfig {
        self.alpn = alpn;
        self
    }

    /// 允许 TLS 1.2（默认仅 1.3，兼容性优先时打开）。
    ///
    /// 等价于 `protocols(&[TlsVersion::Tls13, TlsVersion::Tls12])`；若已调用
    /// [`TlsConfig::protocols`]，以后者为准。
    pub fn allow_tls12(mut self) -> TlsConfig {
        self.min_tls12 = true;
        self
    }

    /// `ssl_protocols`：显式协议版本列表。
    ///
    /// 只接受 TLS1.2 / TLS1.3（rustls 不支持 TLS1.0/1.1，写了也只能报错）；
    /// 顺序即服务端偏好。空列表报错。
    pub fn protocols(mut self, versions: &[TlsVersion]) -> xorevia_core::Result<TlsConfig> {
        if versions.is_empty() {
            return Err(AppError::Internal(
                "ssl_protocols 不能为空（至少给 TLSv1.2 或 TLSv1.3）".to_string(),
            ));
        }
        let mut deduped = Vec::new();
        for v in versions {
            if !deduped.contains(v) {
                deduped.push(*v);
            }
        }
        self.versions = Some(deduped);
        Ok(self)
    }

    /// `ssl_ciphers`：TLS1.2 及以下套件（OpenSSL 名称 / 常见别名 / `!` 排除）。
    ///
    /// 未知名称一律报错，不静默忽略。详见 `cipher` 模块文档。
    pub fn ciphers(mut self, spec: &str) -> xorevia_core::Result<TlsConfig> {
        self.cipher.tls12 = Some(cipher::parse_tls12(spec)?);
        Ok(self)
    }

    /// `ssl_conf_command Ciphersuites ...`：TLS1.3 套件。
    pub fn tls13_ciphersuites(mut self, spec: &str) -> xorevia_core::Result<TlsConfig> {
        self.cipher.tls13 = Some(cipher::parse_tls13(spec)?);
        Ok(self)
    }

    /// `ssl_ecdh_curve` / `ssl_conf_command Groups ...`：密钥交换曲线顺序。
    ///
    /// 支持 `auto`（默认三元组）与 `X25519` / `P-256` / `P-384`。
    pub fn ecdh_curves(mut self, spec: &str) -> xorevia_core::Result<TlsConfig> {
        self.cipher.curves = Some(cipher::parse_groups(spec)?);
        Ok(self)
    }

    /// `ssl_conf_command <name> <value>`：目前只认 `Ciphersuites` 与 `Groups`。
    ///
    /// 其它 OpenSSL 命令（如 `Options`）会报错并说明未支持 ——
    /// 静默接受会让配置看起来生效。
    pub fn conf_command(self, name: &str, value: &str) -> xorevia_core::Result<TlsConfig> {
        match name.trim().to_ascii_lowercase().as_str() {
            "ciphersuites" => self.tls13_ciphersuites(value),
            "groups" | "curves" => self.ecdh_curves(value),
            other => Err(AppError::Internal(format!(
                "ssl_conf_command {other} 未支持（目前只支持 Ciphersuites / Groups）"
            ))),
        }
    }

    /// `ssl_verify_client`：客户端证书校验模式（off / optional / optional_no_ca / required）。
    ///
    /// `optional` 与 `required` 需要先用 [`TlsConfig::with_client_ca`] 提供校验根
    /// （即 nginx 的 `ssl_client_certificate`）。
    pub fn verify_client(mut self, mode: ClientVerify) -> TlsConfig {
        self.client_verify = Some(mode);
        self
    }

    /// `ssl_verify_depth`：客户端证书链长度上限（`0` = 不限）。
    ///
    /// 不设置时保持历史行为（不限制）；nginx 默认是 1。
    pub fn verify_depth(mut self, depth: usize) -> TlsConfig {
        self.verify_depth = Some(depth);
        self
    }

    /// `ssl_session_cache`：会话缓存策略。
    pub fn session_cache(mut self, cache: SessionCache) -> TlsConfig {
        self.session_cache = cache;
        self
    }

    /// `ssl_session_timeout`：缓存条目与 ticket 的有效期（默认 5m）。
    pub fn session_timeout(mut self, ttl: Duration) -> xorevia_core::Result<TlsConfig> {
        if ttl.is_zero() {
            return Err(AppError::Internal(
                "ssl_session_timeout 必须大于 0".to_string(),
            ));
        }
        self.session_timeout = ttl;
        Ok(self)
    }

    /// `ssl_session_tickets`：是否使用无状态 ticket（默认开）。
    pub fn session_tickets(mut self, on: bool) -> TlsConfig {
        self.session_tickets = on;
        self
    }

    /// `ssl_stapling`：为默认证书挂一份 OCSP 响应（DER）。
    ///
    /// 默认不验签（同 nginx：`ssl_stapling_verify` 默认 off）。要校验签名/证书链/
    /// 新鲜度，配 [`TlsConfig::ocsp_verify`] + [`TlsConfig::ocsp_trusted_certificate`]。
    pub fn ocsp_stapling(mut self, response_der: impl Into<Vec<u8>>) -> TlsConfig {
        self.staple_store().set_default(response_der.into());
        self
    }

    /// `ssl_stapling`：从文件读取 OCSP 响应（DER）。
    pub fn ocsp_stapling_file(mut self, path: impl AsRef<Path>) -> xorevia_core::Result<TlsConfig> {
        let der = std::fs::read(path.as_ref())
            .map_err(|e| AppError::Internal(format!("读取 OCSP 响应失败: {e}")))?;
        self.staple_store().set_default(der);
        Ok(self)
    }

    /// 为指定 SNI 证书单独挂 OCSP 响应（多证书同端口场景）。
    pub fn ocsp_stapling_for(
        mut self,
        sni_name: &str,
        response_der: impl Into<Vec<u8>>,
    ) -> TlsConfig {
        self.staple_store().set_named(sni_name, response_der.into());
        self
    }

    /// 后台刷新 OCSP staple。
    ///
    /// 首次拉取在 acceptor 创建后立即执行；失败保留旧 staple。
    /// 需要当前处于 Tokio 运行时中（`App::run` 内满足）。
    pub fn ocsp_refresh(mut self, refresh: OcspRefresh) -> TlsConfig {
        self.staple_store();
        self.ocsp_refresh = Some(refresh);
        self
    }

    /// `ssl_stapling_verify on | off`：是否校验 OCSP 响应（默认 off，同 nginx）。
    ///
    /// 打开后校验三件事：响应签名、签名者证书链（委托 responder 需带
    /// `id-kp-OCSPSigning`）、`thisUpdate` / `nextUpdate` 新鲜度。
    /// **这不是空开关**：必须同时提供 [`TlsConfig::ocsp_trusted_certificate`]，
    /// 否则 `into_acceptor()` 直接报错。
    ///
    /// 与 nginx 的已知差异：`CertID` 与本地证书的绑定未校验（缺摘要原语），
    /// 详见 `ocsp_verify` 模块文档。
    pub fn ocsp_verify(mut self, verify: bool) -> TlsConfig {
        self.ocsp_verify = verify;
        self
    }

    /// `ssl_trusted_certificate`：OCSP 验签的信任锚（PEM 列表，可含链）。
    ///
    /// 在 `into_acceptor()` 时统一解析成 DER 并逐个确认可作为信任锚：
    /// 坏证书在启动期报错，不会拖到第一次握手/刷新。
    pub fn ocsp_trusted_certificate(
        mut self,
        ca_pem_list: &[Vec<u8>],
    ) -> xorevia_core::Result<TlsConfig> {
        let mut anchors = Vec::new();
        for pem_bytes in ca_pem_list {
            anchors.extend(split_pem_certs(pem_bytes)?);
        }
        if anchors.is_empty() {
            return Err(AppError::Internal(
                "ssl_trusted_certificate 不含任何证书".to_string(),
            ));
        }
        self.ocsp_trusted = anchors;
        Ok(self)
    }

    /// `ssl_reject_handshake on`：拒绝本监听上的所有 TLS 握手。
    ///
    /// nginx 里该指令按 server 块生效；本框架的 `TlsConfig` 对应**一个监听端点**，
    /// 因此这里是"整个监听拒绝"。按虚拟主机拒绝用 [`TlsConfig::reject_sni`]。
    pub fn reject_handshake(mut self, reject: bool) -> TlsConfig {
        self.reject_handshake = reject;
        self
    }

    /// `ssl_reject_handshake on` 的**按 SNI** 版本：列出的主机名在握手期直接失败，
    /// 其它名字照常握手。
    ///
    /// 这就是 per-vhost TLS 的拒绝能力：nginx 在某个 `server` 块写
    /// `ssl_reject_handshake on;` 时，只有命中该块 `server_name` 的连接被拒；
    /// 本门面用 SNI 名单表达同一语义。名字支持 nginx 写法：
    /// 精确（`a.example.com`）与一级通配（`*.example.com`）。
    ///
    /// 与 [`TlsConfig::reject_handshake`] 互斥：后者为真时整个监听都拒绝，名单不再有意义。
    pub fn reject_sni(mut self, name: impl Into<String>) -> TlsConfig {
        self.reject_sni.push(normalize_sni(&name.into()));
        self
    }

    fn staple_store(&mut self) -> &ocsp::StapleStore {
        self.staple.get_or_insert_with(ocsp::StapleStore::new)
    }

    /// 启用客户端证书校验（mTLS）。
    ///
    /// 与 `add_sni()` **可以同时使用**：校验器在配置装配时只判定一次，
    /// 明文与 SNI 两条路径都吃同一个结果（不存在"配了 SNI 就悄悄不校验"）。
    pub fn with_client_ca(mut self, ca_pem_list: &[Vec<u8>]) -> TlsConfig {
        self.client_ca = Some(ca_pem_list.to_vec());
        self
    }

    /// 追加一组 SNI 证书（多域名同端口）。
    ///
    /// 只改变"按 SNI 选哪张服务器证书"，不影响 `with_client_ca()` 建立的客户端证书校验。
    pub fn add_sni(
        mut self,
        name: impl Into<String>,
        cert_pem: &[u8],
        key_pem: &[u8],
    ) -> xorevia_core::Result<TlsConfig> {
        self.sni.push((
            name.into(),
            SniPair {
                certs: split_pem_certs(cert_pem)?,
                key: key_pem.to_vec(),
            },
        ));
        Ok(self)
    }

    /// 从文件追加一组 SNI 证书，并登记路径供文件轮询重载。
    pub fn add_sni_files(
        mut self,
        name: impl Into<String>,
        cert_path: impl AsRef<Path>,
        key_path: impl AsRef<Path>,
    ) -> xorevia_core::Result<TlsConfig> {
        let cert_path = cert_path.as_ref().to_path_buf();
        let key_path = key_path.as_ref().to_path_buf();
        let cert_pem = std::fs::read(&cert_path)
            .map_err(|e| AppError::Internal(format!("读取证书失败: {e}")))?;
        let key_pem = std::fs::read(&key_path)
            .map_err(|e| AppError::Internal(format!("读取私钥失败: {e}")))?;
        let name = name.into();
        self.sni.push((
            normalize_sni(&name),
            SniPair {
                certs: split_pem_certs(&cert_pem)?,
                key: key_pem.to_vec(),
            },
        ));
        self.watch_targets.push(WatchTarget {
            name: Some(normalize_sni(&name)),
            cert: cert_path,
            key: key_path,
        });
        Ok(self)
    }

    /// 按文件 mtime + 长度轮询证书变化并自动重载。
    ///
    /// 这是本仓的便利项（**不是** nginx 行为：nginx 只在 `-s reload` 时重读）。
    /// 只对经 [`TlsConfig::from_files`] / [`TlsConfig::add_sni_files`] 登记的路径生效；
    /// 用 PEM 字节配置的证书没有路径可轮询，只能用 [`TlsAcceptor::reload_certificates`]。
    ///
    /// 重载失败（半写文件、私钥不匹配）保留旧证书，并在下个周期重试。
    pub fn watch_cert_files(mut self, interval: Duration) -> TlsConfig {
        self.watch_interval = Some(interval);
        self
    }

    /// 构建接受器。
    pub fn into_acceptor(self) -> xorevia_core::Result<TlsAcceptor> {
        // `ssl_stapling_verify`：先把每份 staple 与它要服务的本地证书绑定起来，
        // 再装验签器（装验签器会把已有 staple 全部重验，含 CertID 绑定）。
        // 缺信任锚、缺绑定材料或已有 staple 不合法都在启动期报错。
        if let Some(store) = &self.staple {
            store.set_default_binding(binding_from_certs(&self.certs)?);
            for name in store.named_names() {
                // named staple 若没有对应的 SNI 证书，握手期也会落回默认证书，
                // 所以它的绑定材料同样取默认证书。
                let binding = match self.sni_pair_for(&name) {
                    Some(pair) => binding_from_certs(&pair.certs)?,
                    None => binding_from_certs(&self.certs)?,
                };
                store.set_named_binding(&name, binding);
            }
            let verifier = if self.ocsp_verify {
                if self.ocsp_trusted.is_empty() {
                    return Err(AppError::Internal(
                        "ssl_stapling_verify 开启时必须配置 ssl_trusted_certificate".to_string(),
                    ));
                }
                Some(Arc::new(
                    ocsp_verify::Verifier::new(&self.ocsp_trusted).map_err(|e| {
                        AppError::Internal(format!("ssl_trusted_certificate 不可用: {e}"))
                    })?,
                ))
            } else {
                None
            };
            store
                .set_verifier(verifier)
                .map_err(|e| AppError::Internal(format!("OCSP staple 验签失败: {e}")))?;
        }
        // 证书快照先建好，`ServerConfig` 里的解析器只拿 `Arc` 引用它
        let provider = Arc::new(self.cipher.provider()?);
        let state = ReloadState::new(
            provider.clone(),
            reload::pair_from_parts(&self.certs, &self.key),
            &self.sni,
            self.reject_handshake,
        )?;
        let cfg = self.build_config(provider, Some(&state))?;
        if let Some(refresh) = self.ocsp_refresh.clone() {
            let store = self.staple.clone().unwrap_or_else(ocsp::StapleStore::new);
            ocsp::spawn_refresh(store, refresh)?;
        }
        if let (Some(interval), false) = (self.watch_interval, self.watch_targets.is_empty()) {
            reload::spawn_cert_watch(state.clone(), self.watch_targets.clone(), interval)?;
        }
        let config = Arc::new(cfg);
        Ok(TlsAcceptor {
            inner: tokio_rustls::TlsAcceptor::from(config.clone()),
            reload: Some(state),
            config,
            staple: self.staple.clone(),
        })
    }

    /// 装配 `ServerConfig`。
    ///
    /// 客户端证书校验器**只在这里判定一次**，明文与 SNI 两条路径共用同一个 builder 状态，
    /// 差别仅在"怎么给出服务器证书"（单证书 / 解析器）。
    /// 之所以强调这点：曾经两条路径各自 `ServerConfig::builder()`，SNI 分支重建配置时以
    /// `with_no_client_auth()` 收尾，把 `with_client_ca()` 静默关掉 —— 调用者以为开了 mTLS，
    /// 实际任何证书（甚至不带证书）都能通过。这类"两条路径漂移"必须靠单一入口杜绝。
    #[cfg(test)]
    fn server_config(&self) -> xorevia_core::Result<ServerConfig> {
        // 套件 / 曲线筛选统一走这里，避免出现"配置生效但 provider 还是默认"的漂移
        let provider = Arc::new(self.cipher.provider()?);
        self.build_config(provider, None)
    }

    /// 装入证书解析器与 provider 的公共路径。
    ///
    /// `reload = Some(..)` 时解析器是 [`RotatingResolver`]（握手期读快照，
    /// 支持热更新）；否则按一次性快照装配（`from_config` 等价路径）。
    fn build_config(
        &self,
        provider: Arc<rustls::crypto::CryptoProvider>,
        reload: Option<&Arc<ReloadState>>,
    ) -> xorevia_core::Result<ServerConfig> {
        let versions_owned = match &self.versions {
            Some(v) => cipher::protocol_slice(v),
            None if self.min_tls12 => {
                cipher::protocol_slice(&[TlsVersion::Tls13, TlsVersion::Tls12])
            }
            None => cipher::protocol_slice(&[TlsVersion::Tls13]),
        };
        let versions: &[&rustls::SupportedProtocolVersion] = &versions_owned;

        let builder = ServerConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(versions)
            .map_err(|e| AppError::Internal(format!("TLS 协议版本配置失败: {e}")))?;

        // 唯一的鉴权决策点：显式模式优先；未显式设置时回退到"有 CA 就 required"的历史行为
        let mode = self.client_verify.unwrap_or(if self.client_ca.is_some() {
            ClientVerify::Required
        } else {
            ClientVerify::Off
        });
        let builder = match mode {
            ClientVerify::Off => builder.with_no_client_auth(),
            ClientVerify::Required | ClientVerify::Optional => {
                let cas = self.client_ca.as_ref().ok_or_else(|| {
                    AppError::Internal(format!(
                        "ssl_verify_client {} 需要 ssl_client_certificate（with_client_ca）",
                        if mode == ClientVerify::Required {
                            "on/required"
                        } else {
                            "optional"
                        }
                    ))
                })?;
                let verifier =
                    client_ca_verifier(cas, provider.clone(), mode == ClientVerify::Optional)?;
                let verifier: Arc<dyn ClientCertVerifier> = match self.verify_depth {
                    Some(depth) => Arc::new(DepthLimitedVerifier::new(verifier, depth)),
                    None => verifier,
                };
                builder.with_client_cert_verifier(verifier)
            }
            ClientVerify::OptionalNoCa => {
                let inner: Arc<dyn ClientCertVerifier> =
                    Arc::new(AnyClientVerifier::new(provider.clone()));
                let verifier: Arc<dyn ClientCertVerifier> = match self.verify_depth {
                    Some(depth) => Arc::new(DepthLimitedVerifier::new(inner, depth)),
                    None => inner,
                };
                builder.with_client_cert_verifier(verifier)
            }
        };

        // 证书解析器：有 reload 快照时用可轮转包装；否则按一次性快照装配。
        // `ssl_reject_handshake` 两种路径都由解析器恒返回 None，rustls 直接以 fatal alert 终止。
        let resolver: Arc<dyn ResolvesServerCert> = match reload {
            Some(state) => Arc::new(RotatingResolver::new(state.clone())),
            None => {
                let base_key = certified_key(provider.as_ref(), &self.certs, &self.key)?;
                if self.reject_handshake {
                    Arc::new(RejectResolver)
                } else if self.sni.is_empty() {
                    Arc::new(SingleCertResolver { key: base_key })
                } else {
                    // 无 SNI / 未命中时回退默认证书，仍然走上面同一个校验器
                    Arc::new(SniResolver::new(
                        &self.sni,
                        provider.clone(),
                        Some(base_key),
                    )?)
                }
            }
        };
        // 按 SNI 拒绝：包在基础解析器外面，reload 路径同样生效
        // （`reject_handshake` 为真时基础解析器已是 RejectResolver，名单不再需要）。
        let resolver: Arc<dyn ResolvesServerCert> =
            if !self.reject_sni.is_empty() && !self.reject_handshake {
                Arc::new(RejectSniResolver::new(resolver, &self.reject_sni))
            } else {
                resolver
            };
        // OCSP staple 包在最外层：握手期读取共享槽里的最新响应，刷新无需重建配置
        let resolver: Arc<dyn ResolvesServerCert> = match &self.staple {
            Some(store) => Arc::new(StaplingResolver::new(resolver, store.clone())),
            None => resolver,
        };

        let mut cfg = builder.with_cert_resolver(resolver);

        // 两条路径共用的收尾：协议列表由 `Alpn` 单一来源给出
        cfg.alpn_protocols = self.alpn.protocols();
        // 服务端偏好生效：客户端把 `http/1.1` 排在 `h2` 前面时仍谈成 h2，
        // 与 nginx"同端口同时支持两者、优先 h2"的行为一致
        cfg.ignore_client_order = true;
        // 不显式开启 early data（需 resumption 配置才会生效）
        cfg.max_fragment_size = Some(16 * 1024);
        self.apply_session_config(&mut cfg)?;
        Ok(cfg)
    }

    /// 会话复用（`ssl_session_cache` / `ssl_session_timeout` / `ssl_session_tickets`）。
    ///
    /// - cache 有容量 → 服务端缓存（TLS1.2 session id；TLS1.3 在无 ticketer 时也走它）；
    /// - tickets 开 → 无状态 ticket（TLS1.2 / TLS1.3 都可用）；
    /// - `ssl_session_cache off` → 两者都不发，客户端拿不到可复用的会话。
    fn apply_session_config(&self, cfg: &mut ServerConfig) -> xorevia_core::Result<()> {
        let cache = &self.session_cache;
        let storage: Arc<dyn rustls::server::StoresServerSessions> = match cache.capacity() {
            Some(capacity) => Arc::new(TimeoutCache::new(capacity, self.session_timeout)),
            None => Arc::new(rustls::server::NoServerSessionStorage {}),
        };
        let tickets_on = self.session_tickets && !cache.strictly_prohibits_reuse();
        let ticketer: Arc<dyn rustls::server::ProducesTickets> = if tickets_on {
            let inner = rustls::crypto::ring::Ticketer::new()
                .map_err(|e| AppError::Internal(format!("TLS ticket 生成器初始化失败: {e}")))?;
            Arc::new(ExpiringTickets::new(inner, self.session_timeout))
        } else {
            Arc::new(NoTickets)
        };

        cfg.session_storage = storage;
        cfg.ticketer = ticketer;
        // 0 张 TLS1.3 ticket = 不复用；有 cache 或 ticket 才有可复用的会话
        cfg.send_tls13_tickets = if cache.strictly_prohibits_reuse() {
            0
        } else if tickets_on || cache.capacity().is_some() {
            2
        } else {
            0
        };
        Ok(())
    }

    /// 按 SNI 选择规则找一张证书：精确名优先，其次后缀最长的一级通配。
    fn sni_pair_for(&self, name: &str) -> Option<&SniPair> {
        if let Some((_, pair)) = self.sni.iter().find(|(n, _)| normalize_sni(n) == name) {
            return Some(pair);
        }
        self.sni
            .iter()
            .filter_map(|(pattern, pair)| {
                wildcard_suffix(&normalize_sni(pattern)).map(|s| (s, pair))
            })
            .filter(|(suffix, _)| wildcard_matches(name, suffix))
            .max_by_key(|(suffix, _)| suffix.len())
            .map(|(_, pair)| pair)
    }

    /// 派生一个"只服务某个 vhost"的**独立监听端点**配置。
    ///
    /// nginx 的 `ssl_protocols` / `ssl_ciphers` / `ssl_session_cache` 属于每个
    /// `server {}` 块的 SSL_CTX，可以按 vhost 不同；rustls 把它们放在
    /// `ServerConfig` 级，一次监听只有一份。要表达"不同 vhost 不同协议/套件/
    /// 会话策略"，等价做法是 nginx 的另一条路径：**每个 vhost 一个 listen 端点**
    /// （独立端口/IP），每个端点一份 `TlsConfig`。本方法把当前配置里该 vhost 的
    /// 证书提升为端点默认证书，返回的新配置可继续链式调用 `protocols()` /
    /// `ciphers()` / `session_cache()` 等。
    ///
    /// 为免与父配置串台，派生时会清掉：
    /// - `sni` 列表：端点只有这一张证书，不再按 SNI 切换；
    /// - 证书文件轮询登记：父配置的默认证书路径会把端点默认证书覆盖回去；
    /// - `ocsp_refresh`：fetcher 通常绑定父配置的默认证书，端点需要自己重新配置。
    ///
    /// 保留 ALPN、mTLS、`reject_sni` / `reject_handshake`。若该名字单独配过
    /// `ocsp_stapling_for`，那份 staple 会成为端点的默认 staple（绑定到这张证书）；
    /// 否则端点不带 staple。
    pub fn for_vhost(&self, name: impl AsRef<str>) -> xorevia_core::Result<TlsConfig> {
        let name = normalize_sni(name.as_ref());
        let pair = self.sni_pair_for(&name).ok_or_else(|| {
            AppError::Internal(format!(
                "TLS 配置里没有 {name} 的证书（需先用 add_sni / add_sni_files 登记）"
            ))
        })?;
        let mut cfg = self.clone();
        cfg.certs = pair.certs.clone();
        cfg.key = pair.key.clone();
        cfg.sni.clear();
        cfg.watch_targets.clear();
        cfg.watch_interval = None;
        cfg.ocsp_refresh = None;
        cfg.staple = match self.staple.as_ref().and_then(|s| s.named_staple(&name)) {
            Some(der) => {
                let store = ocsp::StapleStore::new();
                store.set_default(der);
                store.set_default_binding(binding_from_certs(&cfg.certs)?);
                Some(store)
            }
            None => None,
        };
        Ok(cfg)
    }

    /// 监听端点数量提示（供日志）。
    pub fn sni_count(&self) -> usize {
        self.sni.len()
    }
}

/// rustls 接受器包装（与 `TcpStream` 同构的使用方式）。
pub struct TlsAcceptor {
    inner: tokio_rustls::TlsAcceptor,
    /// 可热更新的证书快照；`from_config` 构造的实例没有（`None`）。
    reload: Option<Arc<ReloadState>>,
    /// TCP 连接使用的原始配置。QUIC 需要克隆一份只带 `h3` ALPN 的变体，
    /// 而 `rustls::ServerConfig` 本身就是 `Clone`，共享证书解析器等 `Arc` 内部状态。
    config: Arc<ServerConfig>,
    /// OCSP staple 共享槽（证书热更新时同步更新 `CertID` 绑定材料）。
    staple: Option<ocsp::StapleStore>,
}

impl Clone for TlsAcceptor {
    fn clone(&self) -> TlsAcceptor {
        // tokio_rustls::TlsAcceptor 内部是 Arc<ServerConfig>，可安全共享；
        // reload 快照同为 Arc，克隆后**共享**同一份证书状态
        TlsAcceptor {
            inner: self.inner.clone(),
            reload: self.reload.clone(),
            config: self.config.clone(),
            staple: self.staple.clone(),
        }
    }
}

impl TlsAcceptor {
    /// 完成一次 TLS 握手。
    pub async fn accept(
        &self,
        tcp: TcpStream,
    ) -> io::Result<tokio_rustls::server::TlsStream<TcpStream>> {
        self.inner.accept(tcp).await
    }

    /// 从已有 `Acceptor` 恢复（异步接受首个 hello 的场景）。
    pub fn from_config(config: ServerConfig) -> TlsAcceptor {
        let config = Arc::new(config);
        TlsAcceptor {
            inner: tokio_rustls::TlsAcceptor::from(config.clone()),
            reload: None,
            config,
            staple: None,
        }
    }

    /// QUIC 用的 TLS 配置：克隆当前快照并把 ALPN 收窄为 `h3`。
    ///
    /// 为什么不能在 TCP 配置里直接加 `h3`：ALPN 是"这条传输上真实支持的协议"，
    /// TCP 上永远跑不了 HTTP/3，宣告它只会让客户端误判。QUIC 连接必须使用
    /// TLS 1.3；若配置里禁用了 1.3，`ServerConnection::new` 会明确报错。
    ///
    /// 返回的配置与 TCP 侧共享同一个证书解析器（`RotatingResolver`），所以
    /// [`TlsAcceptor::reload_certificates`] 之后，**新建立的 QUIC 连接**立刻使用
    /// 新证书；调用方不需要重建 UDP 监听。建议每条新连接都重新调用本方法取最新配置。
    pub fn quic_config(&self) -> Arc<ServerConfig> {
        let mut cfg = (*self.config).clone();
        cfg.alpn_protocols = vec![b"h3".to_vec()];
        Arc::new(cfg)
    }

    /// 是否支持证书热更新（`from_config` 构造的实例返回 `false`）。
    pub fn supports_reload(&self) -> bool {
        self.reload.is_some()
    }

    /// 取出一个可在别处长期持有的热更新句柄。
    ///
    /// `TlsAcceptor` 交给派发器后就拿不到了；主干（配置加载器 / signal 处理）
    /// 应该在构造 `Server` 时先把句柄取出来，`nginx -s reload` 等价动作里调用
    /// [`TlsReloadHandle`] 的方法即可。`from_config` 构造的实例返回 `Err`。
    pub fn reload_handle(&self) -> xorevia_core::Result<TlsReloadHandle> {
        let state = self.reload.clone().ok_or_else(no_reload)?;
        Ok(TlsReloadHandle {
            state,
            staple: self.staple.clone(),
        })
    }

    /// 热更新默认证书与私钥（nginx reload 的 TLS 部分）。
    ///
    /// 新连接立刻看到新证书；在途连接不受影响；装配失败返回 `Err` 且**保留旧证书**。
    pub fn reload_certificates(&self, cert_pem: &[u8], key_pem: &[u8]) -> xorevia_core::Result<()> {
        self.reload_handle()?.reload_certificates(cert_pem, key_pem)
    }

    /// 从文件热更新默认证书与私钥。
    pub fn reload_certificates_from_files(
        &self,
        cert_path: impl AsRef<Path>,
        key_path: impl AsRef<Path>,
    ) -> xorevia_core::Result<()> {
        self.reload_handle()?
            .reload_certificates_from_files(cert_path, key_path)
    }

    /// 热更新（或新增）某个 SNI 名字对应的证书。
    pub fn reload_sni_certificate(
        &self,
        name: &str,
        cert_pem: &[u8],
        key_pem: &[u8],
    ) -> xorevia_core::Result<()> {
        self.reload_handle()?
            .reload_sni_certificate(name, cert_pem, key_pem)
    }

    /// 当前登记的可轮询证书名字（`None` 项为默认证书），诊断用。
    pub fn reload_sni_names(&self) -> Vec<String> {
        self.reload
            .as_ref()
            .map(|s| s.sni_names())
            .unwrap_or_default()
    }
}

/// 主干可直接调用的 TLS 热更新句柄。
///
/// 与 `TlsAcceptor` 共享同一份证书快照和 OCSP staple 槽（`Clone` 是 `Arc` 语义），
/// 所以句柄里换掉的证书就是下一次握手看到的证书，不需要重建 `ServerConfig`。
/// 每次成功重载都会同步更新对应 staple 的 `CertID` 绑定材料，刷新期验签才不会
/// 拿旧证书去比。
#[derive(Clone)]
pub struct TlsReloadHandle {
    state: Arc<ReloadState>,
    staple: Option<ocsp::StapleStore>,
}

impl TlsReloadHandle {
    /// 热更新默认证书与私钥（PEM 字节）。
    pub fn reload_certificates(&self, cert_pem: &[u8], key_pem: &[u8]) -> xorevia_core::Result<()> {
        // 先解析证书再改快照：坏 PEM / 空链不会留下"证书已换、绑定没换"的中间态。
        let certs = split_pem_certs(cert_pem)?;
        self.state.reload_default(cert_pem, key_pem)?;
        if let Some(store) = &self.staple {
            store.set_default_binding(binding_from_certs(&certs)?);
        }
        Ok(())
    }

    /// 从文件热更新默认证书与私钥。
    pub fn reload_certificates_from_files(
        &self,
        cert_path: impl AsRef<Path>,
        key_path: impl AsRef<Path>,
    ) -> xorevia_core::Result<()> {
        let cert = std::fs::read(cert_path.as_ref())
            .map_err(|e| AppError::Internal(format!("读取证书失败: {e}")))?;
        let key = std::fs::read(key_path.as_ref())
            .map_err(|e| AppError::Internal(format!("读取私钥失败: {e}")))?;
        self.reload_certificates(&cert, &key)
    }

    /// 热更新（或新增）某个 SNI 名字对应的证书。
    pub fn reload_sni_certificate(
        &self,
        name: &str,
        cert_pem: &[u8],
        key_pem: &[u8],
    ) -> xorevia_core::Result<()> {
        let certs = split_pem_certs(cert_pem)?;
        self.state.reload_sni(name, cert_pem, key_pem)?;
        if let Some(store) = &self.staple {
            store.set_named_binding(name, binding_from_certs(&certs)?);
        }
        Ok(())
    }

    /// 当前登记的可轮询证书名字（`None` 项为默认证书），诊断用。
    pub fn sni_names(&self) -> Vec<String> {
        self.state.sni_names()
    }
}

fn no_reload() -> AppError {
    AppError::Internal("该 TlsAcceptor 由 from_config 构造，没有证书快照，不支持热更新".to_string())
}

/// 单证书解析器（默认证书路径也统一走解析器，好让 OCSP stapling 能包在外层）。
#[derive(Debug)]
struct SingleCertResolver {
    key: Arc<rustls::sign::CertifiedKey>,
}

impl ResolvesServerCert for SingleCertResolver {
    fn resolve(
        &self,
        _client_hello: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        Some(self.key.clone())
    }
}

/// `ssl_reject_handshake on`：任何握手都拿不到证书，rustls 直接以 fatal alert 终止。
#[derive(Debug)]
struct RejectResolver;

impl ResolvesServerCert for RejectResolver {
    fn resolve(
        &self,
        _client_hello: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        None
    }
}

/// 多域名证书解析器。
///
/// 匹配顺序与 nginx 的 `server_name` 一致：**精确名 → 通配名 → 默认证书**。
/// 通配按 nginx 规则只覆盖一级标签（`*.example.com` 匹配 `a.example.com`，
/// 不匹配 `a.b.example.com`），多张通配命中时取后缀最长的那张。
pub struct SniResolver {
    map: std::collections::HashMap<String, Arc<rustls::sign::CertifiedKey>>,
    /// `(去掉 "*." 后的后缀, 证书)`，按后缀长度从长到短。
    wildcards: Vec<(String, Arc<rustls::sign::CertifiedKey>)>,
    fallback: Option<Arc<rustls::sign::CertifiedKey>>,
}

impl std::fmt::Debug for SniResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SniResolver")
            .field("sni_names", &self.map.keys().collect::<Vec<_>>())
            .field(
                "sni_wildcards",
                &self.wildcards.iter().map(|(s, _)| s).collect::<Vec<_>>(),
            )
            .field("has_fallback", &self.fallback.is_some())
            .finish()
    }
}

impl SniResolver {
    fn new(
        entries: &[(String, SniPair)],
        provider: Arc<rustls::crypto::CryptoProvider>,
        default: Option<Arc<rustls::sign::CertifiedKey>>,
    ) -> xorevia_core::Result<SniResolver> {
        let mut map = std::collections::HashMap::new();
        let mut wildcards = Vec::new();
        for (name, pair) in entries {
            let certs: Vec<CertificateDer<'static>> = pair
                .certs
                .iter()
                .map(|d| CertificateDer::from(d.clone()))
                .collect();
            let key = provider
                .key_provider
                .load_private_key(decode_private_key(&pair.key)?)
                .map_err(|e| AppError::Internal(format!("私钥不可用于签名: {e}")))?;
            let key = Arc::new(rustls::sign::CertifiedKey::new(certs, key));
            let name = normalize_sni(name);
            match wildcard_suffix(&name) {
                Some(suffix) => wildcards.push((suffix, key)),
                None => {
                    map.insert(name, key);
                }
            }
        }
        // 最长后缀优先，避免 `*.a.example.com` 被 `*.example.com` 抢先命中
        wildcards.sort_by_key(|b| std::cmp::Reverse(b.0.len()));
        Ok(SniResolver {
            map,
            wildcards,
            fallback: default,
        })
    }

    fn select(&self, host: &str) -> Option<&Arc<rustls::sign::CertifiedKey>> {
        if let Some(key) = self.map.get(host) {
            return Some(key);
        }
        self.wildcards
            .iter()
            .find(|(suffix, _)| wildcard_matches(host, suffix))
            .map(|(_, key)| key)
    }
}

/// `*.example.com` → `example.com`；非通配名返回 `None`。
///
/// 只接受**一级**通配（与 nginx 一致）：`*` 必须单独占第一个标签，
/// `a.*.example.com` / `**` 之类一律按精确名处理（不会被误当成通配）。
fn wildcard_suffix(pattern: &str) -> Option<String> {
    let rest = pattern.strip_prefix("*.")?;
    if rest.is_empty() || rest.contains('*') || rest.starts_with('.') || rest.ends_with('.') {
        return None;
    }
    Some(rest.to_string())
}

/// host 是否被 `*.suffix` 覆盖：`*` 恰好替换**一个**标签。
fn wildcard_matches(host: &str, suffix: &str) -> bool {
    let Some(head) = host.strip_suffix(suffix) else {
        return false;
    };
    let Some(label) = head.strip_suffix('.') else {
        return false;
    };
    !label.is_empty() && !label.contains('.')
}

/// 按 SNI 拒绝握手的包装器。
///
/// 命中名单就返回 `None`：rustls 找不到服务器证书，握手以 fatal alert 结束
/// （与 `RejectResolver` 同一机制）。名单同样支持精确名与一级通配。
struct RejectSniResolver {
    inner: Arc<dyn ResolvesServerCert>,
    patterns: Vec<String>,
}

impl std::fmt::Debug for RejectSniResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RejectSniResolver")
            .field("patterns", &self.patterns)
            .finish()
    }
}

impl RejectSniResolver {
    fn new(inner: Arc<dyn ResolvesServerCert>, patterns: &[String]) -> RejectSniResolver {
        RejectSniResolver {
            inner,
            patterns: patterns.to_vec(),
        }
    }

    fn rejects(&self, host: &str) -> bool {
        self.patterns
            .iter()
            .any(|pattern| match wildcard_suffix(pattern) {
                Some(suffix) => wildcard_matches(host, &suffix),
                None => pattern == host,
            })
    }
}

impl ResolvesServerCert for RejectSniResolver {
    fn resolve(
        &self,
        client_hello: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        if let Some(host) = client_hello.server_name().map(normalize_sni)
            && self.rejects(&host)
        {
            return None;
        }
        // 没有 SNI 的连接不在"按名字拒绝"的范围内：与 nginx 一致，
        // 无 SNI 的请求落到 default server，除非该 default server 自己拒绝。
        self.inner.resolve(client_hello)
    }
}

fn normalize_sni(name: &str) -> String {
    name.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// 由客户端 CA 列表构造 WebPKI 校验器。
///
/// `allow_unauthenticated = false` 对应 `ssl_verify_client on/required`（必须出示并通过链校验）；
/// `true` 对应 `optional`（出示则校验，不出示放行）。两者都不提供"跳过校验"的口子。
fn client_ca_verifier(
    ca_pem_list: &[Vec<u8>],
    provider: Arc<rustls::crypto::CryptoProvider>,
    allow_unauthenticated: bool,
) -> xorevia_core::Result<Arc<dyn ClientCertVerifier>> {
    let mut store = RootCertStore::empty();
    for pem in ca_pem_list {
        for cert in split_pem_certs(pem)? {
            store
                .add(CertificateDer::from(cert))
                .map_err(|e| AppError::Internal(format!("CA 证书无效: {e}")))?;
        }
    }
    let builder =
        rustls::server::WebPkiClientVerifier::builder_with_provider(Arc::new(store), provider);
    let builder = if allow_unauthenticated {
        builder.allow_unauthenticated()
    } else {
        builder
    };
    builder
        .build()
        .map_err(|e| AppError::Internal(format!("mTLS 校验器构建失败: {e}")))
}

impl ResolvesServerCert for SniResolver {
    fn resolve(
        &self,
        client_hello: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        let name = client_hello.server_name().map(normalize_sni);
        match name.as_deref().and_then(|n| self.select(n)) {
            Some(k) => Some(k.clone()),
            // 无 SNI（IP 直连/古老客户端）或名单未命中：回退默认证书
            None => self.fallback.clone(),
        }
    }
}

/// 把一条证书链拆成 `CertID` 绑定材料（叶子 + 其余证书）。
fn binding_from_certs(certs: &[Vec<u8>]) -> xorevia_core::Result<ocsp_verify::LeafBinding> {
    let (leaf, chain) = certs
        .split_first()
        .ok_or_else(|| AppError::Internal("证书链为空，无法做 OCSP CertID 绑定".to_string()))?;
    Ok(ocsp_verify::LeafBinding {
        leaf: leaf.clone(),
        chain: chain.to_vec(),
    })
}

/// 由 DER 证书链 + PEM 私钥装配一份 `CertifiedKey`。
///
/// 私钥加载失败在这里返回错误，调用方据此保留旧证书。
pub(crate) fn certified_key(
    provider: &rustls::crypto::CryptoProvider,
    certs: &[Vec<u8>],
    key_pem: &[u8],
) -> xorevia_core::Result<Arc<rustls::sign::CertifiedKey>> {
    let certs: Vec<CertificateDer<'static>> = certs
        .iter()
        .map(|d| CertificateDer::from(d.clone()))
        .collect();
    let key = provider
        .key_provider
        .load_private_key(decode_private_key(key_pem)?)
        .map_err(|e| AppError::Internal(format!("私钥不可用于签名: {e}")))?;
    Ok(Arc::new(rustls::sign::CertifiedKey::new(certs, key)))
}

/// 拆分 PEM 中的多张证书。
fn split_pem_certs(pem: &[u8]) -> xorevia_core::Result<Vec<Vec<u8>>> {
    // 自研 PEM 解码：这里产出的是 **DER**，不是 PEM 文本。
    // 下游一律 `CertificateDer::from(..)`，塞文本进去会让握手期报"证书链无效"。
    pem::certificates(pem).map_err(|e| AppError::Internal(format!("证书 PEM 解析失败: {e}")))
}

fn decode_private_key(pem: &[u8]) -> xorevia_core::Result<PrivateKeyDer<'static>> {
    match pem::private_key(pem).map_err(|e| AppError::Internal(format!("私钥解析失败: {e}")))?
    {
        PrivateKeyPem::Pkcs1(k) => Ok(PrivateKeyDer::Pkcs1(k.into())),
        PrivateKeyPem::Pkcs8(k) => Ok(PrivateKeyDer::Pkcs8(k.into())),
        PrivateKeyPem::Sec1(k) => Ok(PrivateKeyDer::Sec1(k.into())),
    }
}

/// 证书摘要（部署自检用）：不引入 x509 解析库，仅给出长度与 FNV 指纹，
/// 足以核对线上证书与磁盘证书是否一致。
pub fn cert_summary(cert_der: &[u8]) -> String {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in cert_der {
        h ^= *b as u64;
        h = h.wrapping_mul(0x100_0000_01b3);
    }
    format!("len={} fp={:016x}", cert_der.len(), h)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pem_splitter_decodes_chain_to_der() {
        // 产出必须是解码后的 DER 字节：曾返回 PEM 文本，导致握手期才报"证书链无效"
        let pem = b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n\
                     -----BEGIN CERTIFICATE-----\nAAAB\n-----END CERTIFICATE-----\n";
        let parts = split_pem_certs(pem).unwrap();
        assert_eq!(parts.len(), 2);
        assert_eq!(parts[0], vec![0x00, 0x00, 0x00], "应是 DER 而不是 PEM 文本");
        assert_eq!(parts[1], vec![0x00, 0x00, 0x01]);
        assert!(split_pem_certs(b"no certs here").is_err());
    }

    #[test]
    fn alpn_protocol_lists_put_h2_first() {
        assert_eq!(Alpn::Http11.protocols(), vec![b"http/1.1".to_vec()]);
        assert_eq!(Alpn::H2.protocols(), vec![b"h2".to_vec()]);
        assert_eq!(
            Alpn::Http11AndH2.protocols(),
            vec![b"h2".to_vec(), b"http/1.1".to_vec()],
            "双协议时服务端偏好 h2"
        );
        assert_eq!(Alpn::default(), Alpn::Http11, "默认行为不得改变");
    }

    #[test]
    fn negotiated_protocol_maps_only_known_alpn_bytes() {
        assert_eq!(
            NegotiatedProtocol::from_alpn(Some(b"h2")),
            Some(NegotiatedProtocol::H2)
        );
        assert_eq!(
            NegotiatedProtocol::from_alpn(Some(b"http/1.1")),
            Some(NegotiatedProtocol::Http11)
        );
        // 未协商 / 未知协议：调用方应回落 HTTP/1.1 连接循环，而不是猜
        assert_eq!(NegotiatedProtocol::from_alpn(None), None);
        assert_eq!(NegotiatedProtocol::from_alpn(Some(b"acme")), None);
    }

    #[test]
    fn sni_names_normalized() {
        assert_eq!(normalize_sni(" API.Example.COM. "), "api.example.com");
    }

    #[test]
    fn wildcard_patterns_follow_nginx_one_label_rule() {
        assert_eq!(
            wildcard_suffix("*.example.com"),
            Some("example.com".to_string())
        );
        assert_eq!(
            wildcard_suffix("*.a.example.com"),
            Some("a.example.com".to_string())
        );
        assert_eq!(wildcard_suffix("example.com"), None);
        assert_eq!(wildcard_suffix("*"), None);
        assert_eq!(wildcard_suffix("*."), None);
        assert_eq!(wildcard_suffix("*.example.*"), None);
        assert_eq!(
            wildcard_suffix("a.*.example.com"),
            None,
            "中间的 * 不是通配"
        );

        assert!(wildcard_matches("a.example.com", "example.com"));
        assert!(
            !wildcard_matches("a.b.example.com", "example.com"),
            "只覆盖一级"
        );
        assert!(
            !wildcard_matches("example.com", "example.com"),
            "裸后缀不算命中"
        );
        assert!(
            !wildcard_matches("aexample.com", "example.com"),
            "需有分隔点"
        );
        assert!(wildcard_matches("x.a.example.com", "a.example.com"));
    }

    #[test]
    fn reject_list_matches_exact_and_wildcard() {
        let r = RejectSniResolver::new(
            Arc::new(RejectResolver),
            &[
                normalize_sni("Blocked.Example.COM"),
                normalize_sni("*.evil.test"),
            ],
        );
        assert!(r.rejects("blocked.example.com"), "精确名（大小写归一后）");
        assert!(r.rejects("a.evil.test"), "通配命中");
        assert!(!r.rejects("a.b.evil.test"), "通配只覆盖一级");
        assert!(!r.rejects("ok.example.com"));
    }

    #[test]
    fn cert_summary_is_deterministic() {
        assert_eq!(
            cert_summary(b"abc"),
            cert_summary(b"abc"),
            "同一证书摘要应一致"
        );
        assert_ne!(cert_summary(b"abc"), cert_summary(b"abd"));
        assert!(cert_summary(b"abc").starts_with("len=3 fp="));
    }

    #[test]
    fn private_key_without_pem_fails_cleanly() {
        let e = decode_private_key(b"garbage").unwrap_err();
        assert!(matches!(e, AppError::Internal(_)), "{e:?}");
    }

    #[test]
    fn resolver_debug_and_sni_count() {
        let r = SniResolver {
            map: std::collections::HashMap::new(),
            wildcards: Vec::new(),
            fallback: None,
        };
        let text = format!("{r:?}");
        assert!(text.contains("SniResolver"), "{text}");
        assert!(text.contains("has_fallback: false"), "{text}");
    }

    fn fake_pem(tag: &str) -> Vec<u8> {
        format!("-----BEGIN CERTIFICATE-----\n{tag}\n-----END CERTIFICATE-----\n").into_bytes()
    }

    #[test]
    fn for_vhost_promotes_certificate_and_drops_sni() {
        let default = fake_pem("AAAA");
        let api = fake_pem("AAAB");
        let edge = fake_pem("AAAC");
        let cfg = TlsConfig::from_pem(&default, b"key")
            .expect("默认证书")
            .add_sni("API.Example.COM", &api, b"key")
            .expect("SNI 证书")
            .add_sni("*.edge.test", &edge, b"key")
            .expect("通配证书");

        let vhost = cfg.for_vhost("api.example.com").expect("精确名派生");
        assert_eq!(vhost.sni_count(), 0, "端点只有一张证书");
        assert_eq!(vhost.certs, split_pem_certs(&api).unwrap());
        assert!(vhost.watch_targets.is_empty(), "不得继承父配置的文件轮询");
        assert!(vhost.watch_interval.is_none());
        assert!(
            vhost.ocsp_refresh.is_none(),
            "刷新任务绑定父默认证书，不继承"
        );

        let wildcard = cfg.for_vhost("a.edge.test").expect("一级通配派生");
        assert_eq!(wildcard.certs, split_pem_certs(&edge).unwrap());
        assert!(
            cfg.for_vhost("missing.test").is_err(),
            "未登记的名字必须报错"
        );
    }

    #[test]
    fn for_vhost_takes_only_its_own_staple() {
        let default = fake_pem("AAAA");
        let api = fake_pem("AAAB");
        let cfg = TlsConfig::from_pem(&default, b"key")
            .expect("默认证书")
            .ocsp_stapling(vec![0x30, 0x00])
            .ocsp_stapling_for("api.example.com", vec![0x30, 0x01])
            .add_sni("api.example.com", &api, b"key")
            .expect("SNI 证书");

        let with_staple = cfg.for_vhost("api.example.com").expect("派生");
        let store = with_staple.staple.as_ref().expect("应带走该名字的 staple");
        assert_eq!(
            store.get(None),
            Some(vec![0x30, 0x01]),
            "只能带该 vhost 自己的 staple，不能把默认证书的挂上来"
        );

        let other = TlsConfig::from_pem(&default, b"key")
            .expect("默认证书")
            .ocsp_stapling(vec![0x30, 0x00])
            .add_sni("api.example.com", &api, b"key")
            .expect("SNI 证书")
            .for_vhost("api.example.com")
            .expect("派生");
        assert!(other.staple.is_none(), "没有专属 staple 时端点不带 staple");
    }
}

#[cfg(test)]
mod mtls_tests {
    //! 真握手下的鉴权矩阵：`with_client_ca()` 必须在**明文路径与 SNI 路径**上效果一致。
    //!
    //! 历史缺陷就是两条路径各自装配 `ServerConfig`，SNI 那条以 `with_no_client_auth()`
    //! 收尾，于是"同时配了客户端 CA 与 SNI"时 mTLS 被静默关掉 —— 只有真握手才暴露，
    //! 纯函数断言看不见。这里同时钉住 ALPN：客户端提供 `h2` 也只能谈成 `http/1.1`。
    //!
    //! 断言口径：**以服务端侧结论为准**。TLS1.3 客户端不等服务端确认自己的证书，
    //! `connect()` 可能照样返回成功，被拒的表现是"拿不到任何应用数据"，
    //! 因此 `assert_no_application_data` 只作辅助观察，`server_verdict` 才是硬断言。
    //!
    //! 证书由本机 openssl 现签（CA + 服务端叶子 + 客户端叶子），产物落 `target/tls-mtls/`
    //! （gitignore 内）；没有 openssl 时**干净跳过**而不是失败 —— 环境缺失不该变成红灯。

    use std::net::SocketAddr;
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::sync::Arc;
    use std::time::Duration;

    use rustls::RootCertStore;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
    use tokio::net::TcpStream;
    use tokio::sync::oneshot;

    use super::{TlsConfig, decode_private_key, split_pem_certs};

    const DEADLINE: Duration = Duration::from_secs(10);
    /// SNI 表里的名字与叶子证书的 SAN 同名（`localhost`），
    /// 这样握手时**命中映射表**而不是走"未命中回退默认证书"的分支。
    const SNI_NAME: &str = "localhost";

    struct Fixtures {
        ca_pem: Vec<u8>,
        server_chain_pem: Vec<u8>,
        server_key_pem: Vec<u8>,
        client_chain_pem: Vec<u8>,
        client_key_pem: Vec<u8>,
    }

    fn run(cmd: &mut Command, what: &str) -> Result<(), String> {
        let out = cmd.output().map_err(|e| format!("{what} 启动失败: {e}"))?;
        if out.status.success() {
            Ok(())
        } else {
            Err(format!(
                "{what} 失败: {}",
                String::from_utf8_lossy(&out.stderr)
            ))
        }
    }

    fn new_key_and_csr(dir: &Path, name: &str, cn: &str) -> Result<(), String> {
        run(
            Command::new("openssl")
                .arg("req")
                .args(["-newkey", "ec"])
                .args(["-pkeyopt", "ec_paramgen_curve:prime256v1"])
                .arg("-nodes")
                .arg("-keyout")
                .arg(dir.join(format!("{name}.key")))
                .arg("-out")
                .arg(dir.join(format!("{name}.csr")))
                .arg("-subj")
                .arg(format!("/CN={cn}")),
            &format!("生成 {name} CSR"),
        )
    }

    /// 用 CA 签发叶子：`x509 -req` 不接受 `-addext`，扩展只能写进文件。
    fn sign(dir: &Path, name: &str, ext: &str) -> Result<(), String> {
        std::fs::write(dir.join(format!("{name}.ext")), ext)
            .map_err(|e| format!("写 {name} 扩展失败: {e}"))?;
        run(
            Command::new("openssl")
                .arg("x509")
                .arg("-req")
                .arg("-in")
                .arg(dir.join(format!("{name}.csr")))
                .arg("-CA")
                .arg(dir.join("ca.crt"))
                .arg("-CAkey")
                .arg(dir.join("ca.key"))
                .arg("-CAcreateserial")
                .arg("-out")
                .arg(dir.join(format!("{name}.crt")))
                .args(["-days", "2", "-sha256"])
                .arg("-extfile")
                .arg(dir.join(format!("{name}.ext"))),
            &format!("签发 {name} 证书"),
        )
    }

    /// openssl 不在场时返回 `None` → 调用方跳过。
    fn fixtures(tag: &str) -> Option<Result<Fixtures, String>> {
        let dir: PathBuf = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/tls-mtls")
            .join(format!("{}-{tag}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let openssl = Command::new("openssl").arg("version").output().ok()?;
        if !openssl.status.success() {
            return None;
        }

        let r = (|| -> Result<Fixtures, String> {
            run(
                Command::new("openssl")
                    .arg("req")
                    .args(["-x509", "-newkey", "ec"])
                    .args(["-pkeyopt", "ec_paramgen_curve:prime256v1"])
                    .arg("-nodes")
                    .arg("-keyout")
                    .arg(dir.join("ca.key"))
                    .arg("-out")
                    .arg(dir.join("ca.crt"))
                    .args(["-days", "2"])
                    .arg("-subj")
                    .arg("/CN=xorevia-tls-test-ca")
                    .args(["-addext", "basicConstraints=critical,CA:TRUE"]),
                "生成 CA",
            )?;
            new_key_and_csr(&dir, "server", "localhost")?;
            sign(
                &dir,
                "server",
                "subjectAltName=DNS:localhost\nbasicConstraints=CA:FALSE\n\
                 keyUsage=digitalSignature\nextendedKeyUsage=serverAuth\n",
            )?;
            // rustls 的客户端校验器按 clientAuth 用途验证，叶子必须带这个 EKU
            new_key_and_csr(&dir, "client", "xorevia-test-client")?;
            sign(
                &dir,
                "client",
                "subjectAltName=DNS:xorevia-test-client\nbasicConstraints=CA:FALSE\n\
                 keyUsage=digitalSignature\nextendedKeyUsage=clientAuth\n",
            )?;

            let read =
                |n: &str| std::fs::read(dir.join(n)).map_err(|e| format!("读 {n} 失败: {e}"));
            let ca_pem = read("ca.crt")?;
            let mut server_chain_pem = read("server.crt")?;
            server_chain_pem.extend_from_slice(&ca_pem);
            let mut client_chain_pem = read("client.crt")?;
            client_chain_pem.extend_from_slice(&ca_pem);
            Ok(Fixtures {
                ca_pem,
                server_chain_pem,
                server_key_pem: read("server.key")?,
                client_chain_pem,
                client_key_pem: read("client.key")?,
            })
        })();

        Some(r)
    }

    /// 组配置：两个开关正交，才能证明"两条路径没有漂移"。
    fn config(fx: &Fixtures, with_client_ca: bool, with_sni: bool) -> TlsConfig {
        let cfg = TlsConfig::from_pem(&fx.server_chain_pem, &fx.server_key_pem)
            .expect("测试里的服务端证书应当可用");
        let cfg = if with_client_ca {
            cfg.with_client_ca(std::slice::from_ref(&fx.ca_pem))
        } else {
            cfg
        };
        if with_sni {
            cfg.add_sni(SNI_NAME, &fx.server_chain_pem, &fx.server_key_pem)
                .expect("测试里的 SNI 证书应当可用")
        } else {
            cfg
        }
    }

    /// 只做一次握手的最小服务端：成功时给出协商到的 ALPN，失败时给出原因。
    async fn serve_once(
        cfg: TlsConfig,
    ) -> (SocketAddr, oneshot::Receiver<Result<Vec<u8>, String>>) {
        let acceptor = cfg.into_acceptor().expect("TLS 配置应当可用");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind 空闲端口");
        let addr = listener.local_addr().expect("local_addr");
        let (tx, rx) = oneshot::channel();
        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.expect("接受连接");
            let out = match acceptor.accept(tcp).await {
                Ok(stream) => Ok(alpn_of(stream.get_ref().1.alpn_protocol())),
                Err(e) => Err(format!("服务端拒绝握手: {e}")),
            };
            let _ = tx.send(out);
        });
        (addr, rx)
    }

    fn alpn_of(bytes: Option<&[u8]>) -> Vec<u8> {
        bytes.map(|b| b.to_vec()).unwrap_or_default()
    }

    /// 客户端握手：`with_client_cert` 决定是否出示合法客户端证书。
    async fn connect(
        addr: SocketAddr,
        fx: &Fixtures,
        with_client_cert: bool,
        offered: &[&str],
    ) -> Result<tokio_rustls::client::TlsStream<TcpStream>, String> {
        let mut roots = RootCertStore::empty();
        for der in split_pem_certs(&fx.ca_pem).map_err(|e| format!("{e}"))? {
            roots
                .add(CertificateDer::from(der))
                .map_err(|e| format!("CA 入信任库失败: {e}"))?;
        }
        let builder = rustls::ClientConfig::builder().with_root_certificates(roots);
        let mut cfg = if with_client_cert {
            let certs: Vec<CertificateDer<'static>> = split_pem_certs(&fx.client_chain_pem)
                .map_err(|e| format!("{e}"))?
                .into_iter()
                .map(CertificateDer::from)
                .collect();
            let key: PrivateKeyDer<'static> =
                decode_private_key(&fx.client_key_pem).map_err(|e| format!("{e}"))?;
            builder
                .with_client_auth_cert(certs, key)
                .map_err(|e| format!("装配客户端证书失败: {e:?}"))?
        } else {
            builder.with_no_client_auth()
        };
        cfg.alpn_protocols = offered.iter().map(|p| p.as_bytes().to_vec()).collect();

        let tcp = TcpStream::connect(addr)
            .await
            .map_err(|e| format!("connect: {e}"))?;
        let name = ServerName::try_from(SNI_NAME).map_err(|e| format!("{e:?}"))?;
        tokio_rustls::TlsConnector::from(Arc::new(cfg))
            .connect(name, tcp)
            .await
            .map_err(|e| format!("客户端握手失败: {e}"))
    }

    /// 成功握手的便捷封装：给出协商到的 ALPN。
    async fn dial(
        addr: SocketAddr,
        fx: &Fixtures,
        with_client_cert: bool,
        offered: &[&str],
    ) -> Result<Vec<u8>, String> {
        let stream = connect(addr, fx, with_client_cert, offered).await?;
        Ok(alpn_of(stream.get_ref().1.alpn_protocol()))
    }

    /// 无证书客户端的观察面断言。
    ///
    /// TLS1.3 客户端不等服务端确认，`connect()` 可能"成功返回"，
    /// 所以真正的拒绝体现在**拿不到任何应用数据**（读到 0 字节或直接报错），
    /// 握手期就报错同样算被拒。
    async fn assert_no_application_data(addr: SocketAddr, fx: &Fixtures) {
        let mut stream = match connect(addr, fx, false, &["http/1.1"]).await {
            Ok(stream) => stream,
            Err(e) => {
                eprintln!("无证书客户端在握手期即被拒：{e}");
                return;
            }
        };
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let probe = async {
            stream
                .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                .await?;
            stream.flush().await?;
            let mut buf = [0u8; 64];
            stream.read(&mut buf).await
        };
        let got = tokio::time::timeout(DEADLINE, probe)
            .await
            .expect("读应用数据超时")
            .unwrap_or(0);
        assert_eq!(got, 0, "无证书客户端不得读到任何字节");
    }

    /// 等服务端给出结论；超时即失败，不留悬挂。
    async fn server_verdict(
        rx: oneshot::Receiver<Result<Vec<u8>, String>>,
    ) -> Result<Vec<u8>, String> {
        tokio::time::timeout(DEADLINE, rx)
            .await
            .expect("服务端应给出握手结论")
            .expect("服务端任务不应被取消")
    }

    /// 核心回归：`with_client_ca()` + `add_sni()` 时 mTLS 必须仍然生效。
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn client_ca_is_enforced_on_sni_path() {
        let Some(fx) = fixtures("sni-required") else {
            eprintln!("跳过：本机没有 openssl");
            return;
        };
        let fx = fx.expect("证书生成失败");

        // 不带证书 → 服务端必须拒绝，客户端也拿不到任何应用数据（旧实现在这里会双双放行）
        let (addr, rx) = serve_once(config(&fx, true, true)).await;
        assert_no_application_data(addr, &fx).await;
        let rejected = server_verdict(rx)
            .await
            .expect_err("服务端也不应接受无证书客户端");
        assert!(!rejected.is_empty(), "服务端应给出拒绝原因：{rejected}");

        // 带合法证书 → 两侧都成功，且 ALPN 只谈成 http/1.1
        let (addr, rx) = serve_once(config(&fx, true, true)).await;
        let client_alpn = dial(addr, &fx, true, &["h2", "http/1.1"])
            .await
            .expect("带合法客户端证书的握手应成功");
        let server_alpn = server_verdict(rx).await.expect("服务端握手应成功");
        assert_eq!(
            client_alpn,
            b"http/1.1".to_vec(),
            "客户端提供 h2 也只能谈成 1.1"
        );
        assert_eq!(server_alpn, b"http/1.1".to_vec(), "两侧协商结果必须一致");
    }

    /// 明文路径（无 SNI）保持同样的鉴权语义 —— 两条路径不许漂移。
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn client_ca_is_enforced_on_plain_path() {
        let Some(fx) = fixtures("plain-required") else {
            eprintln!("跳过：本机没有 openssl");
            return;
        };
        let fx = fx.expect("证书生成失败");

        let (addr, rx) = serve_once(config(&fx, true, false)).await;
        assert_no_application_data(addr, &fx).await;
        server_verdict(rx)
            .await
            .expect_err("服务端应拒绝无证书客户端");

        let (addr, rx) = serve_once(config(&fx, true, false)).await;
        let alpn = dial(addr, &fx, true, &["h2", "http/1.1"])
            .await
            .expect("带合法证书的握手应成功");
        let server_alpn = server_verdict(rx).await.expect("服务端握手应成功");
        assert_eq!(alpn, b"http/1.1".to_vec());
        assert_eq!(server_alpn, b"http/1.1".to_vec());
    }

    /// 反向保险：没配 `with_client_ca()` 时不能"顺手"要求证书（否则是另一个假开关）。
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn sni_without_client_ca_still_accepts_anonymous_client() {
        let Some(fx) = fixtures("sni-anon") else {
            eprintln!("跳过：本机没有 openssl");
            return;
        };
        let fx = fx.expect("证书生成失败");

        let (addr, rx) = serve_once(config(&fx, false, true)).await;
        let alpn = dial(addr, &fx, false, &["h2", "http/1.1"])
            .await
            .expect("未开 mTLS 时匿名客户端应能握手");
        assert_eq!(alpn, b"http/1.1".to_vec(), "绝不宣告 h2");
        server_verdict(rx).await.expect("服务端握手应成功");
    }

    /// 两条路径的 ALPN 列表必须只有 `http/1.1`（`h2` 是假宣告，已从枚举中删除）。
    #[test]
    fn alpn_list_is_http11_only_on_both_paths() {
        let Some(fx) = fixtures("alpn-list") else {
            eprintln!("跳过：本机没有 openssl");
            return;
        };
        let fx = fx.expect("证书生成失败");

        for with_sni in [false, true] {
            let cfg = config(&fx, true, with_sni)
                .server_config()
                .expect("ServerConfig 装配应成功");
            assert_eq!(
                cfg.alpn_protocols,
                vec![b"http/1.1".to_vec()],
                "SNI 分支={with_sni}：ALPN 只能是 http/1.1"
            );
            assert!(
                !cfg.alpn_protocols.iter().any(|p| p == b"h2"),
                "SNI 分支={with_sni}：不得宣告尚未接线的 h2"
            );
            assert_eq!(
                cfg.max_fragment_size,
                Some(16 * 1024),
                "SNI 分支={with_sni}：分片上限两条路径要一致"
            );
        }
    }
}
