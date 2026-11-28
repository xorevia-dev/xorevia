//! 上游方向的 TLS（feature `tls-upstream`）。
//!
//! 两条刻意的取向：
//!
//! - **永远验证证书链与主机名**。不提供"跳过校验"开关：代理位上的 `insecure` 会被
//!   长期留在配置里，等于把上游流量交给任意中间人；要自签上游就把根证书交进来（本模块
//!   正是为此提供 `from_root_pem`）。写一个自定义 verifier 绕过校验属于"看起来能用其实危险"，
//!   这里不做。
//! - **不内置公共根证书**。仓内已有 rustls 与自研 PEM 解码，但没有根证书包，
//!   为此引入 `webpki-roots` 之类是新增第三方依赖，得单独走批准流程。

use std::sync::Arc;

use crate::error::ProxyError;
use crate::io::{Conn, conn};

/// 上游 TLS 信任配置。
#[derive(Clone)]
pub struct UpstreamTls {
    config: Arc<rustls::ClientConfig>,
}

impl std::fmt::Debug for UpstreamTls {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("UpstreamTls(已验证根证书)")
    }
}

/// 由上游主机名构造 SNI 与主机名校验目标。
///
/// IP 字面量与域名各自有各自的合法规则（v6 要去掉方括号才成字面量，域名不许出现
/// 括号/端口残留），把字面量交给字符串解析去猜会漏判，因此先判字面量再走域名分支。
/// 返回值必须是 `'static`：握手接口只收拥有所有权的目标。
fn server_name(host: &str) -> Result<rustls::pki_types::ServerName<'static>, ProxyError> {
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    let name = match bare.parse::<std::net::IpAddr>() {
        Ok(ip) => Some(rustls::pki_types::ServerName::from(ip)),
        Err(_) => rustls::pki_types::ServerName::try_from(bare.to_string()).ok(),
    }
    .ok_or_else(|| ProxyError::BadOrigin(format!("{bare} 不能做 SNI/主机名验证目标")))?;
    Ok(name)
}

impl UpstreamTls {
    /// 用 PEM 根证书建立信任锚；一段 PEM 里可以放多张证书（企业 CA 链常见）。
    pub fn from_root_pem(pem: &[u8]) -> Result<UpstreamTls, ProxyError> {
        let mut roots = rustls::RootCertStore::empty();
        let certs = xorevia_core::util::pem::certificates(pem)
            .map_err(|e| ProxyError::BadOrigin(format!("根证书 PEM 解析失败: {e}")))?;
        let loaded = certs.len();
        for der in certs {
            roots
                .add(der.into())
                .map_err(|e| ProxyError::BadOrigin(format!("根证书加入信任库失败: {e}")))?;
        }
        if loaded == 0 {
            return Err(ProxyError::BadOrigin(
                "根证书 PEM 里一张证书都没有（需要 BEGIN CERTIFICATE 段）".into(),
            ));
        }
        Ok(UpstreamTls {
            config: Arc::new(
                rustls::ClientConfig::builder()
                    .with_root_certificates(roots)
                    .with_no_client_auth(),
            ),
        })
    }

    /// 在已经连上的 TCP 上做 TLS 握手。`host` 是上游主机名（可带 IPv6 方括号）。
    pub(crate) async fn connect(
        &self,
        host: &str,
        tcp: tokio::net::TcpStream,
    ) -> Result<Conn, ProxyError> {
        let name = server_name(host)?;
        let tls = tokio_rustls::TlsConnector::from(Arc::clone(&self.config))
            .connect(name, tcp)
            .await
            .map_err(|e| ProxyError::Connect(format!("与 {host} 的 TLS 握手失败: {e}")))?;
        Ok(conn(tls))
    }
}

#[cfg(test)]
mod tests {
    //! 上游 TLS 的线上行为：真握手、真校验。
    //!
    //! 证书由本机 openssl 现签，产物落 `target/tls-upstream/`（gitignore 内）；
    //! 没有 openssl 时**干净跳过**而不是失败 —— 环境缺失不该变成红灯。
    //!
    //! 上游一律用**字面量 IP** 连接：`localhost` 的解析顺序与本机名称服务有关，
    //! 在这台机器上解析一次就能吃掉整个 `connect_timeout`，用它做端到端等于把测试结果
    //! 交给环境。域名分支由 `server_name` 的单测覆盖，两条分支在握手处汇合。
    //!
    //! 最有价值的是三条**拒绝**路径：不受信任、主机名不匹配、没配信任根。
    //! 三种情况都必须失败到底，绝不降级成明文继续发（那等于把上游流量裸奔出去）。

    use super::*;
    use crate::forward::{Proxy, ProxyPolicy, Streaming};
    use crate::origin::Origin;
    use xorevia_core::http::Body;
    use xorevia_core::http::Request;
    use std::net::SocketAddr;
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::sync::oneshot;

    struct Certs {
        chain_pem: Vec<u8>,
        key_pem: Vec<u8>,
        ca_pem: Vec<u8>,
    }

    fn work_dir(tag: &str) -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/tls-upstream")
            .join(format!("{}-{tag}", std::process::id()))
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

    /// 现签 CA + 叶子，`san` 直接写进 `subjectAltName`。
    /// openssl 不在场时返回 `None` → 调用方跳过。
    fn self_signed(tag: &str, san: &str) -> Option<Result<Certs, String>> {
        let dir = work_dir(tag);
        let _ = std::fs::create_dir_all(&dir);
        let p = |name: &str| dir.join(name);

        let openssl = Command::new("openssl").arg("version").output().ok()?;
        if !openssl.status.success() {
            return None;
        }

        let r = (|| -> Result<Certs, String> {
            run(
                Command::new("openssl")
                    .arg("req")
                    .args(["-x509", "-newkey", "ec"])
                    .args(["-pkeyopt", "ec_paramgen_curve:prime256v1"])
                    .arg("-nodes")
                    .arg("-keyout")
                    .arg(p("ca.key"))
                    .arg("-out")
                    .arg(p("ca.crt"))
                    .args(["-days", "2"])
                    .arg("-subj")
                    .arg("/CN=xorevia-proxy-test-ca")
                    .args(["-addext", "basicConstraints=critical,CA:TRUE"]),
                "生成 CA",
            )?;
            run(
                Command::new("openssl")
                    .arg("req")
                    .args(["-newkey", "ec"])
                    .args(["-pkeyopt", "ec_paramgen_curve:prime256v1"])
                    .arg("-nodes")
                    .arg("-keyout")
                    .arg(p("server.key"))
                    .arg("-out")
                    .arg(p("server.csr"))
                    .arg("-subj")
                    .arg("/CN=xorevia-proxy-test-leaf"),
                "生成 CSR",
            )?;
            // x509 -req 不接受 -addext，扩展只能写进文件
            std::fs::write(
                p("server.ext"),
                format!(
                    "subjectAltName={san}\nbasicConstraints=CA:FALSE\n\
                     keyUsage=digitalSignature\nextendedKeyUsage=serverAuth\n"
                ),
            )
            .map_err(|e| format!("写扩展文件失败: {e}"))?;
            run(
                Command::new("openssl")
                    .arg("x509")
                    .arg("-req")
                    .arg("-in")
                    .arg(p("server.csr"))
                    .arg("-CA")
                    .arg(p("ca.crt"))
                    .arg("-CAkey")
                    .arg(p("ca.key"))
                    .arg("-CAcreateserial")
                    .arg("-out")
                    .arg(p("server.crt"))
                    .args(["-days", "2", "-sha256"])
                    .arg("-extfile")
                    .arg(p("server.ext")),
                "签发叶子证书",
            )?;

            let read = |n: &str| std::fs::read(p(n)).map_err(|e| format!("读 {n} 失败: {e}"));
            let mut chain_pem = read("server.crt")?;
            let ca_pem = read("ca.crt")?;
            chain_pem.extend_from_slice(&ca_pem);
            Ok(Certs {
                chain_pem,
                key_pem: read("server.key")?,
                ca_pem,
            })
        })();

        Some(r)
    }

    /// 私钥可能是 PKCS#1 / PKCS#8 / SEC1 三种 PEM 之一，取哪种取决于 openssl 与曲线，
    /// 因此三种都要接住（与 `xorevia-tls` 的加载逻辑一致）。
    fn decode_private_key(pem: &[u8]) -> Result<rustls::pki_types::PrivateKeyDer<'static>, String> {
        match xorevia_core::util::pem::private_key(pem).map_err(|e| e.to_string())? {
            xorevia_core::util::pem::PrivateKeyPem::Pkcs1(k) => {
                Ok(rustls::pki_types::PrivateKeyDer::Pkcs1(k.into()))
            }
            xorevia_core::util::pem::PrivateKeyPem::Pkcs8(k) => {
                Ok(rustls::pki_types::PrivateKeyDer::Pkcs8(k.into()))
            }
            xorevia_core::util::pem::PrivateKeyPem::Sec1(k) => {
                Ok(rustls::pki_types::PrivateKeyDer::Sec1(k.into()))
            }
        }
    }

    fn server_config(certs: &Certs) -> Result<rustls::ServerConfig, String> {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let chain = xorevia_core::util::pem::certificates(&certs.chain_pem)
            .map_err(|e| e.to_string())?
            .into_iter()
            .map(Into::into)
            .collect::<Vec<_>>();
        let key = decode_private_key(&certs.key_pem)?;
        rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| e.to_string())?
            .with_no_client_auth()
            .with_single_cert(chain, key)
            .map_err(|e| e.to_string())
    }

    /// 假 TLS 上游：握手成功后持续应答，`keep_alive` 决定一条连接服务几个请求。
    /// 连接数与请求数分开计数，才能证明"复用"真的发生在 TLS 上；
    /// 握手失败时上游直接收尾，客户端只会看到连接错误。
    async fn tls_service(
        certs: &Certs,
        keep_alive: bool,
    ) -> (SocketAddr, Arc<AtomicUsize>, Arc<AtomicUsize>) {
        let cfg = Arc::new(server_config(certs).expect("测试里的证书应当可用"));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let conns = Arc::new(AtomicUsize::new(0));
        let (task_hits, task_conns) = (Arc::clone(&hits), Arc::clone(&conns));
        let resp = if keep_alive {
            b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok".to_vec()
        } else {
            b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok".to_vec()
        };
        tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    return;
                };
                task_conns.fetch_add(1, Ordering::SeqCst);
                let acceptor = tokio_rustls::TlsAcceptor::from(Arc::clone(&cfg));
                let hits = Arc::clone(&task_hits);
                let resp = resp.clone();
                tokio::spawn(async move {
                    let Ok(mut sock) = acceptor.accept(tcp).await else {
                        return;
                    };
                    loop {
                        // GET 没有报体：读到头部结束就够，keep-alive 下继续等下一个请求
                        let mut buf: Vec<u8> = Vec::new();
                        let mut tmp = [0u8; 1024];
                        loop {
                            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                                break;
                            }
                            match sock.read(&mut tmp).await {
                                Ok(0) => return,
                                Ok(n) => buf.extend_from_slice(&tmp[..n]),
                                Err(_) => return,
                            }
                        }
                        hits.fetch_add(1, Ordering::SeqCst);
                        if sock.write_all(&resp).await.is_err() {
                            return;
                        }
                        let _ = sock.flush().await;
                        if !keep_alive {
                            let _ = sock.shutdown().await;
                            return;
                        }
                    }
                });
            }
        });
        (addr, hits, conns)
    }

    fn get() -> Request {
        Request::get("/x")
    }

    /// `trust_ca = None` 模拟"忘了配信任根"，与另两条拒绝路径共用同一套断言。
    fn proxy_to(url: &str, trust_ca: Option<&[u8]>) -> Proxy {
        let mut policy = ProxyPolicy::default();
        if let Some(ca) = trust_ca {
            policy.tls = Some(Arc::new(
                UpstreamTls::from_root_pem(ca).expect("测试里的根证书应当可用"),
            ));
        }
        Proxy::with(
            Origin::parse(url).expect("测试里的上游地址应当合法"),
            policy,
        )
    }

    /// 叶子证书同时给 DNS 与 IP 名字，测试用字面量地址连就不会依赖本机名称解析。
    const SAN_OK: &str = "DNS:localhost,IP:127.0.0.1";

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn https_upstream_round_trip() {
        let Some(certs) = self_signed("roundtrip", SAN_OK) else {
            eprintln!("跳过：本机没有 openssl");
            return;
        };
        let certs = certs.expect("证书生成失败");
        let (addr, hits, conns) = tls_service(&certs, false).await;
        let p = proxy_to(
            &format!("https://127.0.0.1:{}", addr.port()),
            Some(&certs.ca_pem),
        );

        let mut req = get();
        let resp = p
            .send(&mut req)
            .await
            .expect("受信任的 https 上游应当转发成功");
        assert_eq!(resp.status().as_u16(), 200);
        assert_eq!(resp.body().as_bytes().unwrap_or_default(), b"ok");
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        assert_eq!(conns.load(Ordering::SeqCst), 1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn tls_connection_is_pooled_and_reused() {
        let Some(certs) = self_signed("pooling", SAN_OK) else {
            eprintln!("跳过：本机没有 openssl");
            return;
        };
        let certs = certs.expect("证书生成失败");
        let (addr, hits, conns) = tls_service(&certs, true).await;
        let p = proxy_to(
            &format!("https://127.0.0.1:{}", addr.port()),
            Some(&certs.ca_pem),
        );

        let mut r1 = get();
        p.send(&mut r1).await.expect("首个请求应当建立 TLS 连接");
        assert_eq!(p.idle_connections(), 1, "TLS 连接也要能进池");
        let mut r2 = get();
        p.send(&mut r2).await.expect("第二个请求应当复用");
        assert_eq!(hits.load(Ordering::SeqCst), 2, "两个请求都要被服务");
        assert_eq!(
            conns.load(Ordering::SeqCst),
            1,
            "两条请求落在同一条 TLS 连接上才叫复用"
        );
    }

    /// 流式 TLS 上游：头部与第一块立刻发出，其余等测试放行 —— 用来证明下行没有被缓冲。
    async fn tls_streaming_upstream(certs: &Certs) -> (SocketAddr, oneshot::Sender<()>) {
        let cfg = Arc::new(server_config(certs).expect("测试里的证书应当可用"));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (go_tx, go_rx) = oneshot::channel::<()>();
        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.expect("上游应当被连接");
            let acceptor = tokio_rustls::TlsAcceptor::from(Arc::clone(&cfg));
            let Ok(mut sock) = acceptor.accept(tcp).await else {
                return;
            };
            let mut buf: Vec<u8> = Vec::new();
            let mut tmp = [0u8; 1024];
            loop {
                if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
                match sock.read(&mut tmp).await {
                    Ok(0) => return,
                    Ok(n) => buf.extend_from_slice(&tmp[..n]),
                    Err(_) => return,
                }
            }
            let first = b"HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\n\
                          transfer-encoding: chunked\r\n\r\n7\r\ndata: 1\r\n";
            if sock.write_all(first).await.is_err() {
                return;
            }
            let _ = sock.flush().await;
            // 测试 drop 掉发送端即放行（recv 返回 Err）
            let _ = go_rx.await;
            let _ = sock.write_all(b"7\r\ndata: 2\r\n0\r\n\r\n").await;
            let _ = sock.shutdown().await;
        });
        (addr, go_tx)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn streamed_body_over_tls_is_not_buffered() {
        // 逐块下行读的是同一条 `Conn` 抽象，这条用例把它在 TLS 上真跑一遍：
        // 只靠类型系统"应该没问题"不算完成
        let Some(certs) = self_signed("stream", SAN_OK) else {
            eprintln!("跳过：本机没有 openssl");
            return;
        };
        let certs = certs.expect("证书生成失败");
        let (addr, go) = tls_streaming_upstream(&certs).await;
        let policy = ProxyPolicy {
            tls: Some(Arc::new(
                UpstreamTls::from_root_pem(&certs.ca_pem).expect("根证书应当可用"),
            )),
            streaming: Streaming::ChunkedOnly,
            ..ProxyPolicy::default()
        };
        let url = format!("https://127.0.0.1:{}", addr.port());
        let p = Proxy::with(Origin::parse(&url).expect("地址应当合法"), policy);

        let mut req = get();
        let resp = p.send(&mut req).await.expect("流式 https 上游应当转发");
        assert!(
            resp.body().is_stream(),
            "chunked 的 TLS 响应也应以下行流交出"
        );
        let mut rx = match resp.into_body() {
            Body::Stream { rx } => rx,
            other => panic!("期望流式报体，实际 {other:?}"),
        };
        let first = tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .expect("第一块不该等上游收尾")
            .expect("流不该提前结束")
            .expect("第一块不该是错误");
        assert_eq!(first.as_ref(), b"data: 1".as_slice());
        drop(go);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn untrusted_upstream_is_refused_not_degraded() {
        let Some(other) = self_signed("untrusted-server", SAN_OK) else {
            eprintln!("跳过：本机没有 openssl");
            return;
        };
        let other = other.expect("证书生成失败");
        let mine = self_signed("untrusted-root", SAN_OK)
            .expect("同上")
            .expect("证书生成失败");
        let (addr, hits, _) = tls_service(&other, false).await;
        // 上游用 A 的证书，我方只信任 B 的 CA → 必须握手失败
        let p = proxy_to(
            &format!("https://127.0.0.1:{}", addr.port()),
            Some(&mine.ca_pem),
        );

        let mut req = get();
        let e = p
            .send(&mut req)
            .await
            .expect_err("不受信任的上游必须被拒绝");
        assert_eq!(
            e.status().as_u16(),
            502,
            "不受信任应报 502，而不是降级明文：{e}"
        );
        assert_eq!(e.code(), "PROXY_CONNECT_FAILED");
        assert_eq!(hits.load(Ordering::SeqCst), 0, "握手没成就不可能有请求上线");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn hostname_mismatch_is_refused() {
        // 证书只有 DNS:localhost，没有 iPAddress SAN → 用 127.0.0.1 直连必须被名字校验拦下
        let Some(certs) = self_signed("name", "DNS:localhost") else {
            eprintln!("跳过：本机没有 openssl");
            return;
        };
        let certs = certs.expect("证书生成失败");
        let (addr, hits, _) = tls_service(&certs, false).await;
        let p = proxy_to(
            &format!("https://127.0.0.1:{}", addr.port()),
            Some(&certs.ca_pem),
        );

        let mut req = get();
        let e = p.send(&mut req).await.expect_err("主机名不匹配必须被拒绝");
        assert_eq!(e.status().as_u16(), 502, "名字不匹配是握手失败：{e}");
        assert_eq!(hits.load(Ordering::SeqCst), 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn without_trust_config_it_fails_before_dialing() {
        let Some(certs) = self_signed("noconfig", SAN_OK) else {
            eprintln!("跳过：本机没有 openssl");
            return;
        };
        let certs = certs.expect("证书生成失败");
        let (addr, hits, conns) = tls_service(&certs, false).await;
        let p = proxy_to(&format!("https://127.0.0.1:{}", addr.port()), None);

        let mut req = get();
        let e = p
            .send(&mut req)
            .await
            .expect_err("没配信任根就不能连 https");
        assert_eq!(
            e.status().as_u16(),
            501,
            "配置缺失是能力问题，不是上游故障：{e}"
        );
        assert_eq!(e.code(), "PROXY_UNSUPPORTED");
        assert_eq!(conns.load(Ordering::SeqCst), 0, "拒绝必须发生在拨号之前");
        assert_eq!(hits.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn sni_target_sees_ip_and_domain_shapes() {
        // 域名分支与 IP 分支规则不同，两条都要能构造出目标
        assert!(server_name("example.com").is_ok());
        assert!(server_name("127.0.0.1").is_ok());
        // IPv6 在 Host 里带方括号、在校验目标里必须是裸地址
        assert!(server_name("[::1]").is_ok());
        assert!(server_name("::1").is_ok());
        assert!(server_name("").is_err(), "空主机名不能当成合法 SNI");
        let e = server_name("not a host!").expect_err("非法域名必须报错而不是猜");
        assert_eq!(e.code(), "PROXY_ORIGIN_INVALID");
    }

    #[test]
    fn a_pem_without_certificates_is_rejected() {
        // 信任库里一张证书都没有时，握手只会"莫名其妙地失败"，排查成本极高 → 当场报清楚
        let e = UpstreamTls::from_root_pem(
            b"-----BEGIN PRIVATE KEY-----\nZm9v\n-----END PRIVATE KEY-----\n",
        )
        .expect_err("没有证书就该失败");
        assert_eq!(e.code(), "PROXY_ORIGIN_INVALID");
        let e2 = UpstreamTls::from_root_pem(b"not pem at all").expect_err("乱码不该被当成空库通过");
        assert_eq!(e2.status().as_u16(), 500);
    }
}
