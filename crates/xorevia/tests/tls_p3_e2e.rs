//! P3 TLS 完整性端到端测试（真实握手）。
//!
//! 覆盖本次新增的 nginx 对齐项：
//! - `ssl_verify_client` 的 optional / optional_no_ca / required，`ssl_verify_depth`
//! - `ssl_session_cache` / `ssl_session_tickets` / `ssl_session_timeout`（TLS1.3 ticket、TLS1.2 session id）
//! - `ssl_ciphers` / `ssl_ecdh_curve` / `ssl_protocols`
//! - `ssl_stapling` 与后台刷新（用 `openssl s_client -status` 观察真实下发）
//! - `ssl_reject_handshake`
//!
//! 与 `tls_e2e.rs` 同样的环境策略：本机没有 `openssl` 就干净跳过，不把环境依赖变成红灯。
//! 之所以单独成文件：这些用例的证书需求（两套客户端证书、OCSP 观察）与既有用例差别较大。

#![cfg(feature = "tls")]

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use xorevia::prelude::*;
use xorevia::tls::{Alpn, ClientVerify, OcspRefresh, SessionCache, TlsAcceptor};
use xorevia::{Shutdown, TlsConfig};
use rustls::crypto::SupportedKxGroup;
use rustls::pki_types::ServerName;
use rustls::{CipherSuite, HandshakeKind, SupportedProtocolVersion};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const DEADLINE: Duration = Duration::from_secs(10);

struct Certs {
    chain_pem: Vec<u8>,
    key_pem: Vec<u8>,
    ca_pem: Vec<u8>,
    client_chain_pem: Vec<u8>,
    client_key_pem: Vec<u8>,
    /// 由另一套 CA 签发的客户端证书（用于 optional / optional_no_ca 的负例）
    untrusted_chain_pem: Vec<u8>,
    untrusted_key_pem: Vec<u8>,
}

fn work_dir(tag: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/tls-e2e")
        .join(format!("p3-{}-{tag}", std::process::id()))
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

fn has_openssl() -> bool {
    Command::new("openssl")
        .arg("version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

/// 生成 CA + 服务端叶子 + 受信客户端叶子 + 另一 CA 签发的客户端叶子。
fn certs(tag: &str) -> Option<Result<Certs, String>> {
    if !has_openssl() {
        return None;
    }
    let dir = work_dir(tag);
    let _ = std::fs::create_dir_all(&dir);
    let p = |name: &str| dir.join(name);
    let read = |n: &str| std::fs::read(p(n)).map_err(|e| format!("读 {n} 失败: {e}"));

    let r = (|| -> Result<Certs, String> {
        for (ca, subj, prefix) in [
            ("ca", "/CN=xorevia-p3-ca", "ca"),
            ("rogue-ca", "/CN=xorevia-p3-rogue-ca", "rogue-ca"),
        ] {
            run(
                Command::new("openssl")
                    .arg("req")
                    .args(["-x509", "-newkey", "ec"])
                    .args(["-pkeyopt", "ec_paramgen_curve:prime256v1"])
                    .arg("-nodes")
                    .arg("-keyout")
                    .arg(p(&format!("{prefix}.key")))
                    .arg("-out")
                    .arg(p(&format!("{prefix}.crt")))
                    .args(["-days", "2"])
                    .arg("-subj")
                    .arg(subj)
                    .args(["-addext", "basicConstraints=critical,CA:TRUE"]),
                ca,
            )?;
        }

        // 服务端证书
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
                .arg("/CN=localhost"),
            "生成服务端 CSR",
        )?;
        std::fs::write(
            p("server.ext"),
            "subjectAltName=DNS:localhost\nbasicConstraints=CA:FALSE\n\
             keyUsage=digitalSignature\nextendedKeyUsage=serverAuth\n",
        )
        .map_err(|e| format!("写服务端扩展失败: {e}"))?;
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
            "签发服务端证书",
        )?;

        // 受信客户端证书
        for (prefix, ca_prefix, cn, what) in [
            ("client", "ca", "/CN=xorevia-p3-client", "受信客户端"),
            (
                "untrusted",
                "rogue-ca",
                "/CN=xorevia-p3-untrusted",
                "不受信客户端",
            ),
        ] {
            run(
                Command::new("openssl")
                    .arg("req")
                    .args(["-newkey", "ec"])
                    .args(["-pkeyopt", "ec_paramgen_curve:prime256v1"])
                    .arg("-nodes")
                    .arg("-keyout")
                    .arg(p(&format!("{prefix}.key")))
                    .arg("-out")
                    .arg(p(&format!("{prefix}.csr")))
                    .arg("-subj")
                    .arg(cn),
                &format!("生成{what} CSR"),
            )?;
            std::fs::write(
                p(&format!("{prefix}.ext")),
                "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\n\
                 extendedKeyUsage=clientAuth\n",
            )
            .map_err(|e| format!("写{what}扩展失败: {e}"))?;
            run(
                Command::new("openssl")
                    .arg("x509")
                    .arg("-req")
                    .arg("-in")
                    .arg(p(&format!("{prefix}.csr")))
                    .arg("-CA")
                    .arg(p(&format!("{ca_prefix}.crt")))
                    .arg("-CAkey")
                    .arg(p(&format!("{ca_prefix}.key")))
                    .arg("-CAcreateserial")
                    .arg("-out")
                    .arg(p(&format!("{prefix}.crt")))
                    .args(["-days", "2", "-sha256"])
                    .arg("-extfile")
                    .arg(p(&format!("{prefix}.ext"))),
                &format!("签发{what}证书"),
            )?;
        }

        let ca_pem = read("ca.crt")?;
        let rogue_pem = read("rogue-ca.crt")?;
        let mut chain_pem = read("server.crt")?;
        chain_pem.extend_from_slice(&ca_pem);
        let mut client_chain_pem = read("client.crt")?;
        client_chain_pem.extend_from_slice(&ca_pem);
        let mut untrusted_chain_pem = read("untrusted.crt")?;
        untrusted_chain_pem.extend_from_slice(&rogue_pem);

        Ok(Certs {
            chain_pem,
            key_pem: read("server.key")?,
            ca_pem,
            client_chain_pem,
            client_key_pem: read("client.key")?,
            untrusted_chain_pem,
            untrusted_key_pem: read("untrusted.key")?,
        })
    })();

    Some(r)
}

async fn spawn(
    cfg: TlsConfig,
    app: App<NoState>,
) -> (
    SocketAddr,
    Shutdown,
    tokio::task::JoinHandle<std::io::Result<()>>,
) {
    set_level(Level::Error);
    let bind: SocketAddr = "127.0.0.1:0".parse().expect("监听地址");
    let app = app.tls(cfg).listen_tls(bind);
    let shutdown = app.shutdown();
    let probe = app.clone();
    let join = tokio::spawn(app.run());
    for _ in 0..300 {
        if let Some(actual) = probe.bound_addresses().first()
            && TcpStream::connect(*actual).await.is_ok()
        {
            return (*actual, shutdown, join);
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("TLS 服务器未就绪");
}

#[derive(Default, Clone)]
struct ClientOpts {
    alpn: Option<Vec<Vec<u8>>>,
    tls12_only: bool,
    tls13_only: bool,
    suites: Option<Vec<CipherSuite>>,
    groups: Option<Vec<&'static dyn SupportedKxGroup>>,
    client_cert: Option<(Vec<u8>, Vec<u8>)>,
}

fn client_config(ca_pem: &[u8], opts: &ClientOpts) -> Arc<rustls::ClientConfig> {
    let mut provider = rustls::crypto::ring::default_provider();
    if let Some(suites) = &opts.suites {
        provider
            .cipher_suites
            .retain(|s| suites.contains(&s.suite()));
    }
    if let Some(groups) = &opts.groups {
        provider.kx_groups = groups.clone();
    }
    let versions: Vec<&'static SupportedProtocolVersion> = if opts.tls12_only {
        vec![&rustls::version::TLS12]
    } else if opts.tls13_only {
        vec![&rustls::version::TLS13]
    } else {
        vec![&rustls::version::TLS13, &rustls::version::TLS12]
    };

    let mut roots = rustls::RootCertStore::empty();
    for c in xorevia::util::pem::certificates(ca_pem).expect("解析 CA") {
        roots.add(c.into()).expect("CA 加入信任库");
    }
    let builder = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&versions)
        .expect("客户端协议版本")
        .with_root_certificates(roots);
    let builder = match &opts.client_cert {
        None => builder.with_no_client_auth(),
        Some((chain_pem, key_pem)) => {
            let certs = xorevia::util::pem::certificates(chain_pem)
                .expect("解析客户端证书")
                .into_iter()
                .map(Into::into)
                .collect::<Vec<_>>();
            let key = key_der(key_pem);
            builder
                .with_client_auth_cert(certs, key)
                .expect("装配客户端证书")
        }
    };
    let mut cfg = builder;
    if let Some(alpn) = &opts.alpn {
        cfg.alpn_protocols = alpn.clone();
    }
    Arc::new(cfg)
}

fn key_der(pem_bytes: &[u8]) -> rustls::pki_types::PrivateKeyDer<'static> {
    match xorevia::util::pem::private_key(pem_bytes).expect("解析私钥") {
        xorevia::util::pem::PrivateKeyPem::Pkcs1(k) => {
            rustls::pki_types::PrivateKeyDer::Pkcs1(k.into())
        }
        xorevia::util::pem::PrivateKeyPem::Pkcs8(k) => {
            rustls::pki_types::PrivateKeyDer::Pkcs8(k.into())
        }
        xorevia::util::pem::PrivateKeyPem::Sec1(k) => rustls::pki_types::PrivateKeyDer::Sec1(k.into()),
    }
}

async fn connect(
    addr: SocketAddr,
    cfg: Arc<rustls::ClientConfig>,
) -> Result<tokio_rustls::client::TlsStream<TcpStream>, String> {
    let tcp = TcpStream::connect(addr)
        .await
        .map_err(|e| format!("connect: {e}"))?;
    let name = ServerName::try_from("localhost").expect("localhost 是合法 SNI");
    tokio_rustls::TlsConnector::from(cfg)
        .connect(name, tcp)
        .await
        .map_err(|e| format!("握手失败: {e}"))
}

async fn send_recv<C: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    conn: &mut C,
    req: &[u8],
) -> String {
    conn.write_all(req).await.expect("写请求");
    conn.flush().await.expect("flush");
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        let n = tokio::time::timeout(DEADLINE, conn.read(&mut byte))
            .await
            .expect("读响应超时")
            .expect("读响应");
        if n == 0 {
            break;
        }
        buf.push(byte[0]);
        if buf.len() >= 4 && buf[buf.len() - 4..] == *b"\r\n\r\n" {
            break;
        }
    }
    let head = String::from_utf8_lossy(&buf).into_owned();
    if let Some(cl) = head
        .lines()
        .find(|l| l.to_ascii_lowercase().starts_with("content-length:"))
        .and_then(|l| {
            l.split_once(':')
                .map(|(_, v)| v.trim().parse::<usize>().unwrap_or(0))
        })
    {
        let mut got = 0usize;
        while got < cl {
            let n = conn.read(&mut byte).await.expect("读报体");
            if n == 0 {
                break;
            }
            buf.push(byte[0]);
            got += 1;
        }
    }
    String::from_utf8_lossy(&buf).into_owned()
}

const GET: &[u8] = b"GET /api/health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";

async fn health() -> &'static str {
    "ok"
}

/// 被拒的观察面：一个响应字节都拿不到（TLS1.3 下客户端可能先"握手成功"）。
async fn assert_no_response(mut conn: tokio_rustls::client::TlsStream<TcpStream>) {
    if conn.write_all(GET).await.is_err() {
        return;
    }
    let _ = conn.flush().await;
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        match tokio::time::timeout(DEADLINE, conn.read(&mut byte)).await {
            Ok(Ok(0)) | Err(_) | Ok(Err(_)) => break,
            Ok(Ok(_)) => buf.push(byte[0]),
        }
    }
    assert!(
        buf.is_empty(),
        "不该拿到响应，实际：{:?}",
        String::from_utf8_lossy(&buf)
    );
}

// ---------------------------------------------------------------- ssl_verify_client

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verify_client_optional_allows_anonymous_but_checks_presented_cert() {
    let Some(certs) = certs("optional") else {
        eprintln!("跳过：本机没有 openssl");
        return;
    };
    let certs = certs.expect("证书生成失败");
    let cfg = TlsConfig::from_pem(&certs.chain_pem, &certs.key_pem)
        .expect("TLS 配置")
        .with_client_ca(std::slice::from_ref(&certs.ca_pem))
        .verify_client(ClientVerify::Optional);
    let (addr, sd, join) = spawn(cfg, App::new().get("/api/health", health)).await;

    // 1) 不出示证书 → 放行（optional 的语义）
    let mut conn = connect(addr, client_config(&certs.ca_pem, &ClientOpts::default()))
        .await
        .expect("不带客户端证书也应握手成功");
    let r = send_recv(&mut conn, GET).await;
    assert!(
        r.starts_with("HTTP/1.1 200"),
        "optional 匿名请求应成功：{r}"
    );
    drop(conn);

    // 2) 出示不受信证书 → 拒绝（optional 仍然校验）
    match connect(
        addr,
        client_config(
            &certs.ca_pem,
            &ClientOpts {
                client_cert: Some((
                    certs.untrusted_chain_pem.clone(),
                    certs.untrusted_key_pem.clone(),
                )),
                ..Default::default()
            },
        ),
    )
    .await
    {
        Err(_) => {}
        Ok(c) => assert_no_response(c).await,
    }

    // 3) 出示受信证书 → 放行
    let mut conn = connect(
        addr,
        client_config(
            &certs.ca_pem,
            &ClientOpts {
                client_cert: Some((certs.client_chain_pem.clone(), certs.client_key_pem.clone())),
                ..Default::default()
            },
        ),
    )
    .await
    .expect("受信客户端证书应通过");
    let r = send_recv(&mut conn, GET).await;
    assert!(r.starts_with("HTTP/1.1 200"), "受信客户端证书应成功：{r}");

    drop(conn);
    sd.trigger();
    join.await.expect("join").expect("服务器退出无 IO 错误");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verify_client_optional_no_ca_accepts_any_certificate() {
    let Some(certs) = certs("no-ca") else {
        eprintln!("跳过：本机没有 openssl");
        return;
    };
    let certs = certs.expect("证书生成失败");
    // 注意：完全不配置客户端 CA —— optional_no_ca 就是不校验链
    let cfg = TlsConfig::from_pem(&certs.chain_pem, &certs.key_pem)
        .expect("TLS 配置")
        .verify_client(ClientVerify::OptionalNoCa);
    let (addr, sd, join) = spawn(cfg, App::new().get("/api/health", health)).await;

    let mut conn = connect(
        addr,
        client_config(
            &certs.ca_pem,
            &ClientOpts {
                client_cert: Some((
                    certs.untrusted_chain_pem.clone(),
                    certs.untrusted_key_pem.clone(),
                )),
                ..Default::default()
            },
        ),
    )
    .await
    .expect("optional_no_ca 不校验链，任意客户端证书都应通过");
    let r = send_recv(&mut conn, GET).await;
    assert!(r.starts_with("HTTP/1.1 200"), "optional_no_ca 响应：{r}");
    drop(conn);

    // 不出示证书同样放行
    let mut conn = connect(addr, client_config(&certs.ca_pem, &ClientOpts::default()))
        .await
        .expect("optional_no_ca 不强制");
    let r = send_recv(&mut conn, GET).await;
    assert!(r.starts_with("HTTP/1.1 200"), "optional_no_ca 匿名：{r}");

    drop(conn);
    sd.trigger();
    join.await.expect("join").expect("服务器退出无 IO 错误");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verify_client_required_rejects_anonymous() {
    let Some(certs) = certs("required") else {
        eprintln!("跳过：本机没有 openssl");
        return;
    };
    let certs = certs.expect("证书生成失败");
    let cfg = TlsConfig::from_pem(&certs.chain_pem, &certs.key_pem)
        .expect("TLS 配置")
        .with_client_ca(std::slice::from_ref(&certs.ca_pem))
        .verify_client(ClientVerify::Required);
    let (addr, sd, join) = spawn(cfg, App::new().get("/api/health", health)).await;

    match connect(addr, client_config(&certs.ca_pem, &ClientOpts::default())).await {
        Err(_) => {}
        Ok(c) => assert_no_response(c).await,
    }

    let mut conn = connect(
        addr,
        client_config(
            &certs.ca_pem,
            &ClientOpts {
                client_cert: Some((certs.client_chain_pem.clone(), certs.client_key_pem.clone())),
                ..Default::default()
            },
        ),
    )
    .await
    .expect("合法客户端证书应通过");
    let r = send_recv(&mut conn, GET).await;
    assert!(r.starts_with("HTTP/1.1 200"), "required 合法证书：{r}");

    drop(conn);
    sd.trigger();
    join.await.expect("join").expect("服务器退出无 IO 错误");
}

// ---------------------------------------------------------------- 会话复用

/// TLS1.3：默认 tickets 路径；同一客户端配置第二次连接必须是 Resumed。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tls13_ticket_resumption() {
    let Some(certs) = certs("resume-ticket") else {
        eprintln!("跳过：本机没有 openssl");
        return;
    };
    let certs = certs.expect("证书生成失败");
    let cfg = TlsConfig::from_pem(&certs.chain_pem, &certs.key_pem).expect("TLS 配置");
    let (addr, sd, join) = spawn(cfg, App::new().get("/api/health", health)).await;

    let client = client_config(&certs.ca_pem, &ClientOpts::default());
    let mut first = connect(addr, client.clone()).await.expect("首次握手");
    assert_eq!(
        first.get_ref().1.handshake_kind(),
        Some(HandshakeKind::Full),
        "首次必须是完整握手"
    );
    // 读回响应，确保 TLS1.3 NewSessionTicket 已被客户端处理
    let r = send_recv(&mut first, GET).await;
    assert!(r.starts_with("HTTP/1.1 200"), "{r}");
    drop(first);

    let second = connect(addr, client).await.expect("第二次握手");
    assert_eq!(
        second.get_ref().1.handshake_kind(),
        Some(HandshakeKind::Resumed),
        "第二次应复用会话（ssl_session_tickets 默认开）"
    );
    drop(second);

    sd.trigger();
    join.await.expect("join").expect("服务器退出无 IO 错误");
}

/// `ssl_session_timeout` 必须对无状态 ticket 生效。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tls13_ticket_expires_after_session_timeout() {
    let Some(certs) = certs("resume-timeout") else {
        eprintln!("跳过：本机没有 openssl");
        return;
    };
    let certs = certs.expect("证书生成失败");
    let cfg = TlsConfig::from_pem(&certs.chain_pem, &certs.key_pem)
        .expect("TLS 配置")
        .session_timeout(Duration::from_millis(80))
        .expect("非零超时");
    let (addr, sd, join) = spawn(cfg, App::new().get("/api/health", health)).await;

    let client = client_config(&certs.ca_pem, &ClientOpts::default());
    let mut first = connect(addr, client.clone()).await.expect("首次握手");
    let _ = send_recv(&mut first, GET).await;
    drop(first);

    tokio::time::sleep(Duration::from_millis(200)).await;
    let second = connect(addr, client).await.expect("第二次握手");
    assert_eq!(
        second.get_ref().1.handshake_kind(),
        Some(HandshakeKind::Full),
        "超过 ssl_session_timeout 后客户端仍持有 ticket，服务端必须拒绝复用"
    );

    drop(second);
    sd.trigger();
    join.await.expect("join").expect("服务器退出无 IO 错误");
}

/// TLS1.2 + builtin 缓存 + tickets off：复用只能走 session id。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tls12_session_id_resumption_uses_cache() {
    let Some(certs) = certs("resume-sid") else {
        eprintln!("跳过：本机没有 openssl");
        return;
    };
    let certs = certs.expect("证书生成失败");
    let cfg = TlsConfig::from_pem(&certs.chain_pem, &certs.key_pem)
        .expect("TLS 配置")
        .allow_tls12()
        .session_cache(SessionCache::Builtin { capacity: 16 })
        .session_tickets(false);
    let (addr, sd, join) = spawn(cfg, App::new().get("/api/health", health)).await;

    let client = client_config(
        &certs.ca_pem,
        &ClientOpts {
            tls12_only: true,
            ..Default::default()
        },
    );
    let mut first = connect(addr, client.clone()).await.expect("首次握手");
    assert_eq!(
        first.get_ref().1.handshake_kind(),
        Some(HandshakeKind::Full)
    );
    let r = send_recv(&mut first, GET).await;
    assert!(r.starts_with("HTTP/1.1 200"), "{r}");
    drop(first);

    let second = connect(addr, client).await.expect("第二次握手");
    assert_eq!(
        second.get_ref().1.handshake_kind(),
        Some(HandshakeKind::Resumed),
        "TLS1.2 应通过 session id 缓存复用"
    );
    drop(second);

    sd.trigger();
    join.await.expect("join").expect("服务器退出无 IO 错误");
}

/// `ssl_session_cache off` 必须真正禁止复用。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn session_cache_off_disables_resumption() {
    let Some(certs) = certs("resume-off") else {
        eprintln!("跳过：本机没有 openssl");
        return;
    };
    let certs = certs.expect("证书生成失败");
    let cfg = TlsConfig::from_pem(&certs.chain_pem, &certs.key_pem)
        .expect("TLS 配置")
        .session_cache(SessionCache::Off);
    let (addr, sd, join) = spawn(cfg, App::new().get("/api/health", health)).await;

    let client = client_config(&certs.ca_pem, &ClientOpts::default());
    let mut first = connect(addr, client.clone()).await.expect("首次握手");
    let _ = send_recv(&mut first, GET).await;
    drop(first);

    let second = connect(addr, client).await.expect("第二次握手");
    assert_eq!(
        second.get_ref().1.handshake_kind(),
        Some(HandshakeKind::Full),
        "ssl_session_cache off 不得复用"
    );
    drop(second);

    sd.trigger();
    join.await.expect("join").expect("服务器退出无 IO 错误");
}

// ---------------------------------------------------------------- 套件 / 曲线 / 协议

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cipher_and_curve_selection_is_enforced() {
    let Some(certs) = certs("cipher") else {
        eprintln!("跳过：本机没有 openssl");
        return;
    };
    let certs = certs.expect("证书生成失败");
    let cfg = TlsConfig::from_pem(&certs.chain_pem, &certs.key_pem)
        .expect("TLS 配置")
        .allow_tls12()
        .ciphers("ECDHE-ECDSA-AES256-GCM-SHA384")
        .expect("OpenSSL 名称应可用")
        .ecdh_curves("P-256")
        .expect("P-256 可用");
    let (addr, sd, join) = spawn(cfg, App::new().get("/api/health", health)).await;

    // 客户端只提供另一套 TLS1.2 套件 → 谈不成
    let only_aes128 = client_config(
        &certs.ca_pem,
        &ClientOpts {
            tls12_only: true,
            suites: Some(vec![CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256]),
            ..Default::default()
        },
    );
    assert!(
        connect(addr, only_aes128).await.is_err(),
        "服务端只留 AES256 套件，客户端只有 AES128 时必须握手失败"
    );

    // 客户端使用配置内的套件 + P-256 → 成功
    let matching = client_config(
        &certs.ca_pem,
        &ClientOpts {
            tls12_only: true,
            suites: Some(vec![CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384]),
            groups: Some(vec![rustls::crypto::ring::kx_group::SECP256R1]),
            ..Default::default()
        },
    );
    let mut conn = connect(addr, matching)
        .await
        .expect("匹配套件/曲线应握手成功");
    let r = send_recv(&mut conn, GET).await;
    assert!(r.starts_with("HTTP/1.1 200"), "{r}");
    drop(conn);

    // 只给 X25519（服务端只要 P-256）→ TLS1.3 下无共同曲线，必须失败
    let wrong_curve = client_config(
        &certs.ca_pem,
        &ClientOpts {
            tls13_only: true,
            groups: Some(vec![rustls::crypto::ring::kx_group::X25519]),
            ..Default::default()
        },
    );
    assert!(
        connect(addr, wrong_curve).await.is_err(),
        "服务端只允许 P-256 时，客户端只用 X25519 必须失败"
    );

    sd.trigger();
    join.await.expect("join").expect("服务器退出无 IO 错误");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn protocols_policy_is_enforced() {
    let Some(certs) = certs("protocols") else {
        eprintln!("跳过：本机没有 openssl");
        return;
    };
    let certs = certs.expect("证书生成失败");
    let cfg = TlsConfig::from_pem(&certs.chain_pem, &certs.key_pem)
        .expect("TLS 配置")
        .protocols(&[xorevia::tls::TlsVersion::Tls12])
        .expect("只开 TLS1.2");
    let (addr, sd, join) = spawn(cfg, App::new().get("/api/health", health)).await;

    // TLS1.3-only 客户端 → 失败
    let tls13_only = client_config(
        &certs.ca_pem,
        &ClientOpts {
            tls13_only: true,
            ..Default::default()
        },
    );
    assert!(
        connect(addr, tls13_only).await.is_err(),
        "服务端禁用 TLS1.3 后，1.3-only 客户端必须失败"
    );

    // TLS1.2-only 客户端 → 成功
    let tls12_only = client_config(
        &certs.ca_pem,
        &ClientOpts {
            tls12_only: true,
            ..Default::default()
        },
    );
    let mut conn = connect(addr, tls12_only).await.expect("TLS1.2 应可用");
    let r = send_recv(&mut conn, GET).await;
    assert!(r.starts_with("HTTP/1.1 200"), "{r}");
    drop(conn);

    sd.trigger();
    join.await.expect("join").expect("服务器退出无 IO 错误");
}

// ---------------------------------------------------------------- reject / stapling

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reject_handshake_blocks_every_client() {
    let Some(certs) = certs("reject") else {
        eprintln!("跳过：本机没有 openssl");
        return;
    };
    let certs = certs.expect("证书生成失败");
    let cfg = TlsConfig::from_pem(&certs.chain_pem, &certs.key_pem)
        .expect("TLS 配置")
        .reject_handshake(true);
    let (addr, sd, join) = spawn(cfg, App::new().get("/api/health", health)).await;

    assert!(
        connect(addr, client_config(&certs.ca_pem, &ClientOpts::default()))
            .await
            .is_err(),
        "ssl_reject_handshake on 必须拒绝所有握手"
    );

    sd.trigger();
    join.await.expect("join").expect("服务器退出无 IO 错误");
}

/// 用 `openssl s_client -status` 观察 staple 是否真的下发。
fn ocsp_status(addr: SocketAddr, ca_pem: &[u8]) -> Option<String> {
    if !has_openssl() {
        return None;
    }
    let dir = work_dir("ocsp-ca");
    let _ = std::fs::create_dir_all(&dir);
    let ca_path = dir.join("ca.crt");
    std::fs::write(&ca_path, ca_pem).expect("写 CA");
    let out = Command::new("openssl")
        .args(["s_client", "-connect", &addr.to_string()])
        .arg("-servername")
        .arg("localhost")
        .arg("-CAfile")
        .arg(&ca_path)
        .args(["-status", "-tls1_3"])
        .stdin(Stdio::null())
        .output()
        .ok()?;
    Some(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// 极简合法 OCSPResponse：`SEQUENCE { ENUMERATED 0 }`（responseStatus = successful）。
const OCSP_SUCCESS: [u8; 5] = [0x30, 0x03, 0x0a, 0x01, 0x00];
/// 同上但 status = 1（malformedRequest），用于验证后台刷新真的换了字节。
const OCSP_REFRESHED: [u8; 5] = [0x30, 0x03, 0x0a, 0x01, 0x01];

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ocsp_stapling_is_served_and_refreshed() {
    let Some(certs) = certs("ocsp") else {
        eprintln!("跳过：本机没有 openssl");
        return;
    };
    let certs = certs.expect("证书生成失败");

    // 1) 静态 staple
    let cfg = TlsConfig::from_pem(&certs.chain_pem, &certs.key_pem)
        .expect("TLS 配置")
        .ocsp_stapling(OCSP_SUCCESS.to_vec());
    let (addr, sd, join) = spawn(cfg, App::new().get("/api/health", health)).await;
    let Some(out) = ocsp_status(addr, &certs.ca_pem) else {
        sd.trigger();
        let _ = join.await;
        eprintln!("跳过：本机没有 openssl（s_client）");
        return;
    };
    assert!(
        out.contains("OCSP Response Status: successful"),
        "客户端应收到 status_request 响应（successful），实际输出：\n{out}"
    );
    sd.trigger();
    join.await.expect("join").expect("服务器退出无 IO 错误");

    // 2) 后台刷新：provider 每 20ms 返回 status=1，观察面必须随之改变
    let cfg = TlsConfig::from_pem(&certs.chain_pem, &certs.key_pem)
        .expect("TLS 配置")
        .ocsp_stapling(OCSP_SUCCESS.to_vec())
        .ocsp_refresh(OcspRefresh::new(Duration::from_millis(20), || async {
            Ok(OCSP_REFRESHED.to_vec())
        }));
    let (addr, sd, join) = spawn(cfg, App::new().get("/api/health", health)).await;
    tokio::time::sleep(Duration::from_millis(80)).await;
    let out = ocsp_status(addr, &certs.ca_pem).expect("openssl 可用");
    // OpenSSL 把状态文本输出成全小写 `malformedrequest (0x1)`；旧断言写成驼峰
    // `malformedRequest` 因而恒假（刷新其实是成功的）。用大小写无关的匹配。
    assert!(
        out.to_ascii_lowercase()
            .contains("ocsp response status: malformedrequest"),
        "后台刷新应把新 OCSP 字节挂到握手期，实际输出：\n{out}"
    );
    sd.trigger();
    join.await.expect("join").expect("服务器退出无 IO 错误");
}

// ---------------------------------------------------------------- 证书热更新 / ALPN

/// 轮换用的第二套证书（另一 CA 签发，SAN 仍是 localhost）。
struct RotationCerts {
    chain_pem: Vec<u8>,
    key_pem: Vec<u8>,
    ca_pem: Vec<u8>,
}

fn rotation_certs(tag: &str, ca_cn: &str) -> Option<Result<RotationCerts, String>> {
    if !has_openssl() {
        return None;
    }
    let dir = work_dir(tag);
    let _ = std::fs::create_dir_all(&dir);
    let p = |name: &str| dir.join(name);
    let read = |n: &str| std::fs::read(p(n)).map_err(|e| format!("读 {n} 失败: {e}"));

    let r = (|| -> Result<RotationCerts, String> {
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
                .arg(ca_cn)
                .args(["-addext", "basicConstraints=critical,CA:TRUE"]),
            "生成轮换 CA",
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
                .arg("/CN=localhost"),
            "生成轮换服务端 CSR",
        )?;
        std::fs::write(
            p("server.ext"),
            "subjectAltName=DNS:localhost\nbasicConstraints=CA:FALSE\n\
             keyUsage=digitalSignature\nextendedKeyUsage=serverAuth\n",
        )
        .map_err(|e| format!("写扩展失败: {e}"))?;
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
            "签发轮换服务端证书",
        )?;

        let ca_pem = read("ca.crt")?;
        let mut chain_pem = read("server.crt")?;
        chain_pem.extend_from_slice(&ca_pem);
        Ok(RotationCerts {
            chain_pem,
            key_pem: read("server.key")?,
            ca_pem,
        })
    })();

    Some(r)
}

/// 最小的裸 TLS 端点：握手成功就保持 30ms 再断开（本组用例只关心握手用哪张证书）。
async fn start_raw_tls(acceptor: TlsAcceptor) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    let join = tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                return;
            };
            let acc = acceptor.clone();
            tokio::spawn(async move {
                if let Ok(mut s) = acc.accept(tcp).await {
                    let _ = s.write_all(b"").await;
                    tokio::time::sleep(Duration::from_millis(30)).await;
                    let _ = s.shutdown().await;
                }
            });
        }
    });
    (addr, join)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn certificate_reload_swaps_default_certificate() {
    let Some(original) = certs("reload-default") else {
        eprintln!("跳过：本机没有 openssl");
        return;
    };
    let original = original.expect("证书生成失败");
    let Some(next) = rotation_certs("reload-default-next", "/CN=xorevia-p3-ca-next") else {
        eprintln!("跳过：本机没有 openssl");
        return;
    };
    let next = next.expect("轮换证书生成失败");

    let acceptor = TlsConfig::from_pem(&original.chain_pem, &original.key_pem)
        .expect("TLS 配置")
        .into_acceptor()
        .expect("acceptor");
    assert!(acceptor.supports_reload(), "into_acceptor 必须支持热更新");
    let (addr, join) = start_raw_tls(acceptor.clone()).await;

    // 1) 原 CA 能握手
    connect(
        addr,
        client_config(&original.ca_pem, &ClientOpts::default()),
    )
    .await
    .expect("初始证书应能通过原 CA 校验");

    // 2) 换证书：新连接必须看到新证书（旧 CA 不再受信，新 CA 受信）
    acceptor
        .reload_certificates(&next.chain_pem, &next.key_pem)
        .expect("合法证书应热更新成功");
    connect(addr, client_config(&next.ca_pem, &ClientOpts::default()))
        .await
        .expect("热更新后新 CA 应能校验");
    assert!(
        connect(
            addr,
            client_config(&original.ca_pem, &ClientOpts::default())
        )
        .await
        .is_err(),
        "热更新后旧证书不应再生效"
    );

    // 3) 坏证书不允许上线，旧（现在是第二套）证书继续服务
    let bad = b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
    assert!(
        acceptor.reload_certificates(bad, b"junk").is_err(),
        "非法证书必须报错"
    );
    connect(addr, client_config(&next.ca_pem, &ClientOpts::default()))
        .await
        .expect("热更新失败后应保留旧证书");

    join.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn certificate_reload_from_files_and_watch() {
    let Some(original) = certs("reload-files") else {
        eprintln!("跳过：本机没有 openssl");
        return;
    };
    let original = original.expect("证书生成失败");
    let Some(next) = rotation_certs("reload-files-next", "/CN=xorevia-p3-ca-watch") else {
        eprintln!("跳过：本机没有 openssl");
        return;
    };
    let next = next.expect("轮换证书生成失败");

    let dir = work_dir("reload-files-live");
    let _ = std::fs::create_dir_all(&dir);
    let cert_path = dir.join("server.crt");
    let key_path = dir.join("server.key");
    std::fs::write(&cert_path, &original.chain_pem).expect("写初始证书");
    std::fs::write(&key_path, &original.key_pem).expect("写初始私钥");

    // 文件轮询：改文件后不需要任何显式调用就能生效
    let acceptor = TlsConfig::from_files(&cert_path, &key_path)
        .expect("TLS 配置")
        .watch_cert_files(Duration::from_millis(50))
        .into_acceptor()
        .expect("acceptor");
    let (addr, join) = start_raw_tls(acceptor.clone()).await;

    connect(
        addr,
        client_config(&original.ca_pem, &ClientOpts::default()),
    )
    .await
    .expect("初始证书应能握手");

    std::fs::write(&cert_path, &next.chain_pem).expect("覆盖证书");
    std::fs::write(&key_path, &next.key_pem).expect("覆盖私钥");

    let mut ok = false;
    for _ in 0..60 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        if connect(addr, client_config(&next.ca_pem, &ClientOpts::default()))
            .await
            .is_ok()
        {
            ok = true;
            break;
        }
    }
    assert!(ok, "文件变化应被轮询发现并自动重载");

    // 显式按路径重载（SIGHUP 路径）同样可用
    acceptor
        .reload_certificates_from_files(&cert_path, &key_path)
        .expect("按路径重载应成功");

    join.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn alpn_advertises_h2_with_server_preference() {
    let Some(certs) = certs("alpn-h2") else {
        eprintln!("跳过：本机没有 openssl");
        return;
    };
    let certs = certs.expect("证书生成失败");

    // 同时宣告 h2 与 http/1.1：客户端两个都给时按服务端偏好选 h2
    let acceptor = TlsConfig::from_pem(&certs.chain_pem, &certs.key_pem)
        .expect("TLS 配置")
        .alpn(Alpn::Http11AndH2)
        .into_acceptor()
        .expect("acceptor");
    let (addr, join) = start_raw_tls(acceptor).await;

    let opts = ClientOpts {
        alpn: Some(vec![b"http/1.1".to_vec(), b"h2".to_vec()]),
        ..ClientOpts::default()
    };
    let conn = connect(addr, client_config(&certs.ca_pem, &opts))
        .await
        .expect("双协议客户端应能握手");
    assert_eq!(
        conn.get_ref().1.alpn_protocol(),
        Some(&b"h2"[..]),
        "服务端偏好 h2（ignore_client_order）"
    );
    drop(conn);

    // 只给 http/1.1 的客户端仍按 1.1 谈成
    let opts = ClientOpts {
        alpn: Some(vec![b"http/1.1".to_vec()]),
        ..ClientOpts::default()
    };
    let conn = connect(addr, client_config(&certs.ca_pem, &opts))
        .await
        .expect("1.1 客户端应能握手");
    assert_eq!(
        conn.get_ref().1.alpn_protocol(),
        Some(&b"http/1.1"[..]),
        "只提供 http/1.1 时不应强行 h2"
    );

    join.abort();
}

/// 用指定 SNI 建连（`connect` 固定用 `localhost`）。
async fn connect_sni(
    addr: SocketAddr,
    cfg: Arc<rustls::ClientConfig>,
    name: &str,
) -> Result<tokio_rustls::client::TlsStream<TcpStream>, String> {
    let tcp = TcpStream::connect(addr)
        .await
        .map_err(|e| format!("connect: {e}"))?;
    let sni = ServerName::try_from(name.to_string()).map_err(|_| format!("非法 SNI {name}"))?;
    tokio_rustls::TlsConnector::from(cfg)
        .connect(sni, tcp)
        .await
        .map_err(|e| format!("握手失败: {e}"))
}

fn peer_leaf(conn: &tokio_rustls::client::TlsStream<TcpStream>) -> Vec<u8> {
    conn.get_ref()
        .1
        .peer_certificates()
        .and_then(|chain| chain.first())
        .map(|cert| cert.to_vec())
        .unwrap_or_default()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn per_sni_wildcard_selection_and_reject() {
    let Some(certs) = certs("sni-vhost") else {
        eprintln!("跳过：本机没有 openssl");
        return;
    };
    let certs = certs.expect("证书生成失败");
    let dir = work_dir("sni-vhost");
    // 再签一张同 CA 的证书，只覆盖 `*.example.test`（用来区分"通配命中"与"回退默认"）
    let p = |name: &str| dir.join(name);
    run(
        Command::new("openssl")
            .arg("req")
            .args(["-newkey", "ec"])
            .args(["-pkeyopt", "ec_paramgen_curve:prime256v1"])
            .arg("-nodes")
            .arg("-keyout")
            .arg(p("edge.key"))
            .arg("-out")
            .arg(p("edge.csr"))
            .arg("-subj")
            .arg("/CN=xorevia-p3-edge"),
        "生成通配证书 CSR",
    )
    .expect("通配 CSR");
    std::fs::write(
        p("edge.ext"),
        "subjectAltName=DNS:*.example.test\nbasicConstraints=CA:FALSE\n\
         keyUsage=digitalSignature\nextendedKeyUsage=serverAuth\n",
    )
    .expect("写通配扩展");
    run(
        Command::new("openssl")
            .arg("x509")
            .arg("-req")
            .arg("-in")
            .arg(p("edge.csr"))
            .arg("-CA")
            .arg(p("ca.crt"))
            .arg("-CAkey")
            .arg(p("ca.key"))
            .arg("-CAcreateserial")
            .arg("-out")
            .arg(p("edge.crt"))
            .args(["-days", "2", "-sha256"])
            .arg("-extfile")
            .arg(p("edge.ext")),
        "签发通配证书",
    )
    .expect("签发通配证书");

    let edge_cert_pem = std::fs::read(p("edge.crt")).expect("读通配证书");
    let edge_key_pem = std::fs::read(p("edge.key")).expect("读通配私钥");
    let edge_leaf_der = xorevia::util::pem::certificates(&edge_cert_pem)
        .expect("解析通配证书")
        .into_iter()
        .next()
        .expect("通配证书非空");
    let default_leaf_der = xorevia::util::pem::certificates(&certs.chain_pem)
        .expect("解析默认证书")
        .into_iter()
        .next()
        .expect("默认证书非空");

    let acceptor = TlsConfig::from_pem(&certs.chain_pem, &certs.key_pem)
        .expect("默认证书")
        .add_sni("*.example.test", &edge_cert_pem, &edge_key_pem)
        .expect("通配证书可用")
        .reject_sni("blocked.example.test")
        .into_acceptor()
        .expect("acceptor");
    let (addr, join) = start_raw_tls(acceptor).await;
    let client = client_config(&certs.ca_pem, &ClientOpts::default());

    // 1) 通配名命中：出示 edge 证书（而不是回退默认）
    let conn = connect_sni(addr, client.clone(), "a.example.test")
        .await
        .expect("通配名应能握手");
    assert_eq!(
        peer_leaf(&conn),
        edge_leaf_der,
        "`*.example.test` 应命中通配证书"
    );
    drop(conn);

    // 2) 默认回退：localhost 仍用默认证书
    let conn = connect_sni(addr, client.clone(), "localhost")
        .await
        .expect("默认名应能握手");
    assert_eq!(peer_leaf(&conn), default_leaf_der, "未命中时回退默认证书");
    drop(conn);

    // 3) 按 SNI 拒绝：命中名单的握手直接失败
    let err = connect_sni(addr, client, "blocked.example.test")
        .await
        .expect_err("被拒绝的 SNI 不得完成握手");
    assert!(err.contains("握手失败"), "{err}");

    join.abort();
}

/// 为指定 CN/SAN 再签一张同 CA 的叶子证书（返回 cert/key PEM）。
fn issue_leaf(dir: &Path, cn: &str, san: &str) -> (Vec<u8>, Vec<u8>) {
    let p = |name: &str| dir.join(name);
    run(
        Command::new("openssl")
            .arg("req")
            .args(["-newkey", "ec"])
            .args(["-pkeyopt", "ec_paramgen_curve:prime256v1"])
            .arg("-nodes")
            .arg("-keyout")
            .arg(p("vhost.key"))
            .arg("-out")
            .arg(p("vhost.csr"))
            .arg("-subj")
            .arg(cn),
        "生成 vhost 证书 CSR",
    )
    .expect("vhost CSR");
    std::fs::write(
        p("vhost.ext"),
        format!(
            "subjectAltName=DNS:{san}\nbasicConstraints=CA:FALSE\n\
             keyUsage=digitalSignature\nextendedKeyUsage=serverAuth\n"
        ),
    )
    .expect("写 vhost 扩展");
    run(
        Command::new("openssl")
            .arg("x509")
            .arg("-req")
            .arg("-in")
            .arg(p("vhost.csr"))
            .arg("-CA")
            .arg(p("ca.crt"))
            .arg("-CAkey")
            .arg(p("ca.key"))
            .arg("-CAcreateserial")
            .arg("-out")
            .arg(p("vhost.crt"))
            .args(["-days", "2", "-sha256"])
            .arg("-extfile")
            .arg(p("vhost.ext")),
        "签发 vhost 证书",
    )
    .expect("签发 vhost 证书");
    (
        std::fs::read(p("vhost.crt")).expect("读 vhost 证书"),
        std::fs::read(p("vhost.key")).expect("读 vhost 私钥"),
    )
}

/// 按 vhost 切 `ssl_protocols` 的落地方式：每个 vhost 一个独立监听端点，
/// 各自一份 `TlsConfig`（rustls 的协议/套件/会话都在 `ServerConfig` 级）。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn per_vhost_endpoint_can_have_its_own_protocol_policy() {
    let Some(certs) = certs("vhost-endpoint") else {
        eprintln!("跳过：本机没有 openssl");
        return;
    };
    let certs = certs.expect("证书生成失败");
    let (api_cert_pem, api_key_pem) =
        issue_leaf(&work_dir("vhost-endpoint"), "/CN=api", "api.example.test");
    let api_leaf_der = xorevia::util::pem::certificates(&api_cert_pem)
        .expect("解析 api 证书")
        .into_iter()
        .next()
        .expect("api 证书非空");

    let base = TlsConfig::from_pem(&certs.chain_pem, &certs.key_pem)
        .expect("默认证书")
        .add_sni("api.example.test", &api_cert_pem, &api_key_pem)
        .expect("vhost 证书可用");

    // 主端点：显式开放 TLS1.2 + 1.3。框架默认**只 TLS1.3**（`allow_tls12()` 默认关，
    // 见 08 卷）；旧注释误写成"默认支持 1.2"，让 TLS1.2-only 客户端的断言恒失败。
    let main_cfg = base.clone().allow_tls12();
    let (main_addr, main_sd, main_join) =
        spawn(main_cfg, App::new().get("/api/health", health)).await;
    // 独立端点：派生后只开 TLS1.3
    let vhost = base
        .for_vhost("api.example.test")
        .expect("派生 vhost 端点")
        .protocols(&[xorevia::tls::TlsVersion::Tls13])
        .expect("只开 TLS1.3");
    let (vhost_addr, vhost_sd, vhost_join) =
        spawn(vhost, App::new().get("/api/health", health)).await;

    // 同一个 TLS1.2-only 客户端：主端点通过，vhost 端点失败 —— 证明协议策略是按端点生效的
    let tls12_only = client_config(
        &certs.ca_pem,
        &ClientOpts {
            tls12_only: true,
            ..Default::default()
        },
    );
    connect(main_addr, tls12_only.clone())
        .await
        .expect("主端点沿用默认策略，TLS1.2 可用");
    assert!(
        connect(vhost_addr, tls12_only).await.is_err(),
        "vhost 端点只开 TLS1.3，TLS1.2-only 客户端必须失败"
    );

    // TLS1.3 客户端在 vhost 端点成功，且出示的是该 vhost 的证书
    let tls13_only = client_config(
        &certs.ca_pem,
        &ClientOpts {
            tls13_only: true,
            ..Default::default()
        },
    );
    let conn = connect_sni(vhost_addr, tls13_only, "api.example.test")
        .await
        .expect("vhost 端点应完成 TLS1.3 握手");
    assert_eq!(
        peer_leaf(&conn),
        api_leaf_der,
        "端点默认证书必须是该 vhost 的"
    );
    drop(conn);

    main_sd.trigger();
    main_join.await.expect("join").expect("主端点退出");
    vhost_sd.trigger();
    vhost_join.await.expect("join").expect("vhost 端点退出");
}

/// `TlsAcceptor` 交给派发器后，主干仍能通过 `reload_handle` 换证书。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reload_handle_updates_running_server() {
    let Some(original) = certs("reload-handle") else {
        eprintln!("跳过：本机没有 openssl");
        return;
    };
    let original = original.expect("证书生成失败");
    let Some(next) = rotation_certs("reload-handle-next", "/CN=xorevia-p3-ca-handle") else {
        eprintln!("跳过：本机没有 openssl");
        return;
    };
    let next = next.expect("轮换证书生成失败");

    let acceptor = TlsConfig::from_pem(&original.chain_pem, &original.key_pem)
        .expect("TLS 配置")
        .into_acceptor()
        .expect("acceptor");
    // 先取出句柄，再把 acceptor 移交给服务循环 —— 这正是主干的接线方式
    let handle = acceptor.reload_handle().expect("热更新句柄");
    let (addr, join) = start_raw_tls(acceptor).await;

    connect(
        addr,
        client_config(&original.ca_pem, &ClientOpts::default()),
    )
    .await
    .expect("初始证书应能握手");

    handle
        .reload_certificates(&next.chain_pem, &next.key_pem)
        .expect("句柄应能热更新证书");
    connect(addr, client_config(&next.ca_pem, &ClientOpts::default()))
        .await
        .expect("句柄热更新后新 CA 应能校验");
    assert!(
        connect(
            addr,
            client_config(&original.ca_pem, &ClientOpts::default())
        )
        .await
        .is_err(),
        "旧证书不应再生效"
    );

    // 非法证书经句柄同样被拒，且不影响当前证书
    let bad = b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
    assert!(
        handle.reload_certificates(bad, b"junk").is_err(),
        "非法证书必须报错"
    );
    connect(addr, client_config(&next.ca_pem, &ClientOpts::default()))
        .await
        .expect("失败后应保留当前证书");

    join.abort();
}
