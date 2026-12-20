//! stream TLS 终结（`ssl` + `ssl_certificate` + `ssl_certificate_key`）。
//!
//! 默认是**透传**：不配置本模块就原样转发密文；配置后才在代理前完成握手。
//! 与 http 侧 `xorevia-tls` 的差异：
//! - ALPN 由调用方显式给出（stream 承载的协议可能是 mysql/pgsql，不是 h1/h2）；
//! - 不做 mTLS（stream 侧 `ssl_verify_client` 不在本轮范围）；
//! - 证书仍按 SNI 选择，未命中回退默认证书。
//!
//! 只借用 rustls 做 TLS 实现（仓库既有依赖），不引入其它协议栈；零 unsafe。

use std::io;
use std::path::Path;
use std::sync::{Arc, Mutex};

use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::ResolvesServerCert;
use rustls::{ServerConfig, SupportedProtocolVersion};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::TlsAcceptor;

use xorevia_core::error::{AppError, Result};
use xorevia_core::util::pem::{self, PrivateKeyPem};

#[derive(Clone)]
struct SniPair {
    certs: Vec<Vec<u8>>,
    key: Vec<u8>,
}

struct TlsInner {
    certs: Vec<Vec<u8>>,
    key: Vec<u8>,
    sni: Vec<(String, SniPair)>,
    alpn: Vec<Vec<u8>>,
    allow_tls12: bool,
    /// 构建一次后复用；rustls 的 `ServerConfig` 本身是 Arc 共享的
    acceptor: Mutex<Option<TlsAcceptor>>,
}

impl Clone for TlsInner {
    fn clone(&self) -> TlsInner {
        TlsInner {
            certs: self.certs.clone(),
            key: self.key.clone(),
            sni: self.sni.clone(),
            alpn: self.alpn.clone(),
            allow_tls12: self.allow_tls12,
            acceptor: Mutex::new(
                self.acceptor
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .clone(),
            ),
        }
    }
}

impl TlsInner {
    fn clear_acceptor(&self) {
        self.acceptor
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take();
    }
}

/// stream 侧 TLS 终结配置。
#[derive(Clone)]
pub struct StreamTlsConfig {
    inner: Arc<TlsInner>,
}

impl StreamTlsConfig {
    /// `ssl_certificate <cert.pem>; ssl_certificate_key <key.pem>;`
    pub fn from_files(
        cert_path: impl AsRef<Path>,
        key_path: impl AsRef<Path>,
    ) -> Result<StreamTlsConfig> {
        let cert = std::fs::read(cert_path.as_ref())
            .map_err(|e| AppError::Internal(format!("读取 stream 证书失败: {e}")))?;
        let key = std::fs::read(key_path.as_ref())
            .map_err(|e| AppError::Internal(format!("读取 stream 私钥失败: {e}")))?;
        StreamTlsConfig::from_pem(&cert, &key)
    }

    /// 从 PEM 字节构建。
    pub fn from_pem(cert_pem: &[u8], key_pem: &[u8]) -> Result<StreamTlsConfig> {
        let config = StreamTlsConfig {
            inner: Arc::new(TlsInner {
                certs: split_pem_certs(cert_pem)?,
                key: key_pem.to_vec(),
                sni: Vec::new(),
                alpn: Vec::new(),
                allow_tls12: true,
                acceptor: Mutex::new(None),
            }),
        };
        // 立即装配一次，证书/私钥不匹配在启动期就失败（而不是首个连接才炸）
        config.acceptor()?;
        Ok(config)
    }

    /// 追加一组 SNI 证书（`ssl_certificate` 的多域名等价物）。
    pub fn add_sni(
        mut self,
        name: impl Into<String>,
        cert_pem: &[u8],
        key_pem: &[u8],
    ) -> Result<StreamTlsConfig> {
        let inner = Arc::make_mut(&mut self.inner);
        inner.sni.push((
            normalize_sni(&name.into()),
            SniPair {
                certs: split_pem_certs(cert_pem)?,
                key: key_pem.to_vec(),
            },
        ));
        inner
            .acceptor
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take();
        self.acceptor()?;
        Ok(self)
    }

    /// 宣告 ALPN（空 = 不宣告，交给承载协议自己协商）。
    pub fn alpn(
        mut self,
        protocols: impl IntoIterator<Item = impl Into<Vec<u8>>>,
    ) -> StreamTlsConfig {
        let inner = Arc::make_mut(&mut self.inner);
        inner.alpn = protocols.into_iter().map(Into::into).collect();
        inner.clear_acceptor();
        self
    }

    /// 是否允许 TLS 1.2（默认允许，兼容老客户端）。
    pub fn allow_tls12(mut self, allow: bool) -> StreamTlsConfig {
        let inner = Arc::make_mut(&mut self.inner);
        inner.allow_tls12 = allow;
        inner.clear_acceptor();
        self
    }

    pub fn sni_count(&self) -> usize {
        self.inner.sni.len()
    }

    /// 装配/复用 `TlsAcceptor`。
    pub fn acceptor(&self) -> Result<TlsAcceptor> {
        let mut slot = self
            .inner
            .acceptor
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if let Some(a) = slot.as_ref() {
            return Ok(a.clone());
        }
        let built = TlsAcceptor::from(Arc::new(self.server_config()?));
        *slot = Some(built.clone());
        Ok(built)
    }

    fn server_config(&self) -> Result<ServerConfig> {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let versions: &[&SupportedProtocolVersion] = if self.inner.allow_tls12 {
            &[&rustls::version::TLS13, &rustls::version::TLS12]
        } else {
            &[&rustls::version::TLS13]
        };
        let builder = ServerConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(versions)
            .map_err(|e| AppError::Internal(format!("stream TLS 协议版本配置失败: {e}")))?;
        let builder = builder.with_no_client_auth();

        let base_certs: Vec<CertificateDer<'static>> = self
            .inner
            .certs
            .iter()
            .map(|d| CertificateDer::from(d.clone()))
            .collect();

        let mut cfg = if self.inner.sni.is_empty() {
            builder
                .with_single_cert(base_certs, decode_private_key(&self.inner.key)?)
                .map_err(|e| AppError::Internal(format!("stream 证书链无效: {e}")))?
        } else {
            let default_key = Arc::new(rustls::sign::CertifiedKey::new(
                base_certs,
                provider
                    .key_provider
                    .load_private_key(decode_private_key(&self.inner.key)?)
                    .map_err(|e| AppError::Internal(format!("stream 私钥不可用: {e}")))?,
            ));
            let resolver = SniResolver::new(&self.inner.sni, provider, Some(default_key))?;
            builder.with_cert_resolver(Arc::new(resolver))
        };
        cfg.alpn_protocols = self.inner.alpn.clone();
        cfg.max_fragment_size = Some(16 * 1024);
        Ok(cfg)
    }

    /// 在任意已建好的四层连接上完成握手。
    pub async fn accept<IO>(&self, io: IO) -> io::Result<tokio_rustls::server::TlsStream<IO>>
    where
        IO: AsyncRead + AsyncWrite + Unpin,
    {
        self.acceptor()
            .map_err(|e| io::Error::other(e.to_string()))?
            .accept(io)
            .await
    }
}

struct SniResolver {
    map: std::collections::HashMap<String, Arc<rustls::sign::CertifiedKey>>,
    fallback: Option<Arc<rustls::sign::CertifiedKey>>,
}

impl std::fmt::Debug for SniResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StreamSniResolver")
            .field("names", &self.map.keys().collect::<Vec<_>>())
            .finish()
    }
}

impl SniResolver {
    fn new(
        entries: &[(String, SniPair)],
        provider: Arc<rustls::crypto::CryptoProvider>,
        default: Option<Arc<rustls::sign::CertifiedKey>>,
    ) -> Result<SniResolver> {
        let mut map = std::collections::HashMap::new();
        for (name, pair) in entries {
            let certs: Vec<CertificateDer<'static>> = pair
                .certs
                .iter()
                .map(|d| CertificateDer::from(d.clone()))
                .collect();
            let key = provider
                .key_provider
                .load_private_key(decode_private_key(&pair.key)?)
                .map_err(|e| AppError::Internal(format!("stream SNI 私钥不可用: {e}")))?;
            map.insert(
                normalize_sni(name),
                Arc::new(rustls::sign::CertifiedKey::new(certs, key)),
            );
        }
        Ok(SniResolver {
            map,
            fallback: default,
        })
    }
}

impl ResolvesServerCert for SniResolver {
    fn resolve(
        &self,
        client_hello: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        client_hello
            .server_name()
            .map(normalize_sni)
            .and_then(|n| self.map.get(&n).cloned())
            .or_else(|| self.fallback.clone())
    }
}

fn normalize_sni(name: &str) -> String {
    name.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn split_pem_certs(pem_bytes: &[u8]) -> Result<Vec<Vec<u8>>> {
    pem::certificates(pem_bytes).map_err(|e| AppError::Internal(format!("证书 PEM 解析失败: {e}")))
}

fn decode_private_key(pem_bytes: &[u8]) -> Result<PrivateKeyDer<'static>> {
    match pem::private_key(pem_bytes)
        .map_err(|e| AppError::Internal(format!("私钥 PEM 解析失败: {e}")))?
    {
        PrivateKeyPem::Pkcs1(k) => Ok(PrivateKeyDer::Pkcs1(k.into())),
        PrivateKeyPem::Pkcs8(k) => Ok(PrivateKeyDer::Pkcs8(k.into())),
        PrivateKeyPem::Sec1(k) => Ok(PrivateKeyDer::Sec1(k.into())),
    }
}

/// 把 rustls 的版本枚举映射成 nginx 的写法，供 `$ssl_protocol` 使用。
pub fn protocol_label(version: rustls::ProtocolVersion) -> &'static str {
    match version {
        rustls::ProtocolVersion::TLSv1_3 => "TLSv1.3",
        rustls::ProtocolVersion::TLSv1_2 => "TLSv1.2",
        rustls::ProtocolVersion::TLSv1_1 => "TLSv1.1",
        rustls::ProtocolVersion::TLSv1_0 => "TLSv1",
        _ => "UNKNOWN",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::process::Command;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Duration;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::sync::oneshot;

    const BAD_CERT: &[u8] = b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
    const BAD_KEY: &[u8] = b"-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n";

    static NEXT_FIXTURE: AtomicU64 = AtomicU64::new(0);

    /// 测试运行时现签自签名证书；私钥只存在于临时目录，测试结束即删除。
    struct Fixture {
        cert: Vec<u8>,
        key: Vec<u8>,
        dir: PathBuf,
    }

    impl Fixture {
        /// 没有 openssl 的机器返回 None：与仓库其它 TLS e2e 一样跳过而不是
        /// panic，否则"开发机上没装现签工具"会被误报成服务端回归。
        fn generate(tag: &str, san: &str) -> Option<Self> {
            if Command::new("openssl")
                .arg("version")
                .output()
                .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
            {
                return None;
            }
            let id = NEXT_FIXTURE.fetch_add(1, Ordering::Relaxed);
            let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../target/stream-tls")
                .join(format!("{}-{tag}-{id}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            let cert_path = dir.join("cert.pem");
            let key_path = dir.join("key.pem");
            let output = Command::new("openssl")
                .arg("req")
                .args(["-x509", "-newkey", "ec"])
                .args(["-pkeyopt", "ec_paramgen_curve:prime256v1"])
                .arg("-nodes")
                .arg("-keyout")
                .arg(&key_path)
                .arg("-out")
                .arg(&cert_path)
                .args(["-days", "1"])
                .arg("-subj")
                .arg("/CN=xorevia-stream-test")
                .arg("-addext")
                .arg(format!("subjectAltName={san}"))
                .args(["-addext", "basicConstraints=critical,CA:FALSE"])
                .args(["-addext", "keyUsage=critical,digitalSignature"])
                .args(["-addext", "extendedKeyUsage=serverAuth"])
                .output()
                .expect("测试需要 openssl 现签证书");
            assert!(
                output.status.success(),
                "openssl 现签失败: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            Some(Self {
                cert: std::fs::read(cert_path).unwrap(),
                key: std::fs::read(key_path).unwrap(),
                dir,
            })
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn listen() -> std::net::SocketAddr {
        "127.0.0.1:0".parse().unwrap()
    }

    async fn spawn_tcp_echo() -> std::net::SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    return;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    loop {
                        match socket.read(&mut buf).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => {
                                if socket.write_all(&buf[..n]).await.is_err() {
                                    return;
                                }
                            }
                        }
                    }
                });
            }
        });
        addr
    }

    fn client_config(certs: &[Vec<u8>]) -> Arc<rustls::ClientConfig> {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let mut roots = rustls::RootCertStore::empty();
        for pem_bytes in certs {
            for der in pem::certificates(pem_bytes).unwrap() {
                roots
                    .add(CertificateDer::from(der))
                    .expect("测试根证书应可加入");
            }
        }
        Arc::new(
            rustls::ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        )
    }

    #[test]
    fn fixture_builds_acceptor() {
        let Some(fixture) = Fixture::generate("build", "DNS:localhost") else {
            eprintln!("跳过：本机没有 openssl");
            return;
        };
        let config = StreamTlsConfig::from_pem(&fixture.cert, &fixture.key).unwrap();
        assert!(config.acceptor().is_ok());
        assert_eq!(config.sni_count(), 0);
    }

    #[test]
    fn adding_sni_keeps_config_valid() {
        let (Some(base), Some(api)) = (
            Fixture::generate("base", "DNS:localhost"),
            Fixture::generate("api", "DNS:api.example.com"),
        ) else {
            eprintln!("跳过：本机没有 openssl");
            return;
        };
        let config = StreamTlsConfig::from_pem(&base.cert, &base.key)
            .unwrap()
            .add_sni("API.Example.com", &api.cert, &api.key)
            .unwrap();
        assert_eq!(config.sni_count(), 1);
        assert!(config.acceptor().is_ok());
    }

    #[tokio::test]
    async fn tls_termination_proxies_and_selects_sni_certificate() {
        let (Some(base), Some(api)) = (
            Fixture::generate("terminate-base", "DNS:localhost"),
            Fixture::generate("terminate-api", "DNS:api.example.com"),
        ) else {
            eprintln!("跳过：本机没有 openssl");
            return;
        };
        let echo = spawn_tcp_echo().await;
        let dir = std::env::temp_dir().join(format!("xorevia-stream-tls-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let log_path = dir.join("access.log");
        let _ = std::fs::remove_file(&log_path);

        let tls = StreamTlsConfig::from_pem(&base.cert, &base.key)
            .unwrap()
            .add_sni("api.example.com", &api.cert, &api.key)
            .unwrap();
        let log = crate::StreamLog::file(
            &log_path,
            crate::StreamLogFormat::compile("$ssl_server_name $ssl_protocol $status").unwrap(),
        )
        .unwrap();
        let server = crate::StreamServer::new(listen())
            .proxy_pass(echo.to_string())
            .tls_terminate(tls)
            .access_log(log);
        let bound = crate::Stream::new().server(server).bind().await.unwrap();
        let addr = bound.local_addrs()[0];
        let (tx, rx) = oneshot::channel::<()>();
        let handle = tokio::spawn(async move {
            bound
                .serve_until(async move {
                    let _ = rx.await;
                })
                .await
        });

        let tcp = TcpStream::connect(addr).await.unwrap();
        let connector =
            tokio_rustls::TlsConnector::from(client_config(&[base.cert.clone(), api.cert.clone()]));
        let name = rustls::pki_types::ServerName::try_from("api.example.com".to_string()).unwrap();
        let mut client = tokio::time::timeout(Duration::from_secs(5), connector.connect(name, tcp))
            .await
            .expect("TLS 握手超时")
            .expect("TLS 握手失败");

        // SNI 命中的证书必须是被选中的那张
        let peer = client
            .get_ref()
            .1
            .peer_certificates()
            .expect("应拿到对端证书");
        let api_der = pem::certificates(&api.cert).unwrap();
        assert_eq!(peer[0].as_ref(), api_der[0].as_slice());

        client.write_all(b"ping").await.unwrap();
        let mut buf = [0u8; 64];
        let n = tokio::time::timeout(Duration::from_secs(2), client.read(&mut buf))
            .await
            .expect("读超时")
            .unwrap();
        assert_eq!(&buf[..n], b"ping");

        // 规范客户端行为：先发 close_notify 再断开
        let _ = client.shutdown().await;
        drop(client);
        tokio::time::sleep(Duration::from_millis(120)).await;
        let content = std::fs::read_to_string(&log_path).unwrap_or_default();
        assert!(
            content.contains("api.example.com") && content.contains("200"),
            "日志应记录 TLS SNI 与状态: {content}"
        );
        let _ = tx.send(());
        let _ = handle.await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn alpn_and_tls12_mutations_rebuild_the_cached_acceptor_in_real_handshakes() {
        let Some(fixture) = Fixture::generate("cache", "DNS:localhost") else {
            eprintln!("跳过：本机没有 openssl");
            return;
        };
        let config = StreamTlsConfig::from_pem(&fixture.cert, &fixture.key).unwrap();
        let warmed = config.acceptor().unwrap();
        let config = config.alpn(["xorevia-test"]).allow_tls12(false);
        let rebuilt = config.acceptor().unwrap();
        assert!(
            !Arc::ptr_eq(warmed.config(), rebuilt.config()),
            "修改后必须丢弃旧 acceptor"
        );
        assert_eq!(rebuilt.config().alpn_protocols, vec![b"xorevia-test".to_vec()]);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            for _ in 0..2 {
                let (tcp, _) = listener.accept().await.unwrap();
                let _ = rebuilt.accept(tcp).await;
            }
        });
        let mut roots = rustls::RootCertStore::empty();
        for der in pem::certificates(&fixture.cert).unwrap() {
            roots.add(CertificateDer::from(der)).unwrap();
        }
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let client = rustls::ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots.clone())
            .with_no_client_auth();
        let mut client = Arc::new(client);
        Arc::make_mut(&mut client).alpn_protocols = vec![b"xorevia-test".to_vec()];
        let connector = tokio_rustls::TlsConnector::from(client);
        let tcp = TcpStream::connect(addr).await.unwrap();
        let tls = connector
            .connect(
                rustls::pki_types::ServerName::try_from("localhost").unwrap(),
                tcp,
            )
            .await
            .expect("TLS 1.3 + 新 ALPN 握手应成功");
        assert_eq!(
            tls.get_ref().1.alpn_protocol(),
            Some(b"xorevia-test".as_slice())
        );
        drop(tls);

        let tls12_only = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS12])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let connector = tokio_rustls::TlsConnector::from(Arc::new(tls12_only));
        let tcp = TcpStream::connect(addr).await.unwrap();
        assert!(
            connector
                .connect(
                    rustls::pki_types::ServerName::try_from("localhost").unwrap(),
                    tcp
                )
                .await
                .is_err(),
            "allow_tls12(false) 后真实 TLS 1.2 握手必须失败"
        );
        server.await.unwrap();
    }

    #[test]
    fn malformed_pem_fails_at_build_time() {
        assert!(StreamTlsConfig::from_pem(BAD_CERT, BAD_KEY).is_err());
    }

    #[test]
    fn sni_names_are_normalized() {
        assert_eq!(normalize_sni("  API.Example.COM. "), "api.example.com");
    }

    #[test]
    fn protocol_labels_match_nginx() {
        assert_eq!(protocol_label(rustls::ProtocolVersion::TLSv1_3), "TLSv1.3");
        assert_eq!(protocol_label(rustls::ProtocolVersion::TLSv1_2), "TLSv1.2");
    }
}
