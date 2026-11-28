//! 端到端 HTTPS 测试（feature = `tls`）：真实 TLS 握手 + 原始报文往返。
//!
//! 与 `tls/mod.rs` 里的单测的分工：单测只验证 PEM 切分、SNI 规范化这类纯函数，
//! 这里验证"证书能握手、ALPN 只谈成 http/1.1、明文打到 TLS 口会被拒、mTLS 与 SNI
//! 同时配置时仍然要求客户端证书"这类只有真握手才能看到的行为。
//!
//! 证书：本机若有 `openssl` 就现签一套（CA + 服务端叶子 + 客户端叶子）临时用，
//! 产物落在 `target/tls-e2e/`（gitignore 内，不入库）；本机没有 openssl 时**干净跳过**
//! 而不是失败，以免把环境依赖变成 CI 红灯。

#![cfg(feature = "tls")]

use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use xorevia::prelude::*;
use xorevia::{Shutdown, TlsEstablished};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const DEADLINE: Duration = Duration::from_secs(10);

/// 一套现签证书：服务端用（叶子 + CA 链）、私钥、以及客户端要信任的 CA。
/// 客户端证书一对用于 mTLS（rustls 的客户端校验器按 `clientAuth` 用途验证）。
struct Certs {
    chain_pem: Vec<u8>,
    key_pem: Vec<u8>,
    ca_pem: Vec<u8>,
    client_chain_pem: Vec<u8>,
    client_key_pem: Vec<u8>,
}

/// 每个测试独立目录：避免并行用例互相覆盖，也避免读到上一轮的旧证书。
fn work_dir(tag: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/tls-e2e")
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

/// 现签 CA + 服务器证书（SAN=localhost）。openssl 不在场时返回 `None` → 调用方跳过。
fn self_signed(tag: &str) -> Option<Result<Certs, String>> {
    let dir = work_dir(tag);
    let _ = std::fs::create_dir_all(&dir);
    let p = |name: &str| dir.join(name);

    let openssl = Command::new("openssl").arg("version").output().ok()?;
    if !openssl.status.success() {
        return None;
    }

    let r = (|| -> Result<Certs, String> {
        // 1) 自签 CA（rustls 的根存储需要一个 CA:TRUE 的信任锚）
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
                .arg("/CN=xorevia-test-ca")
                .args(["-addext", "basicConstraints=critical,CA:TRUE"]),
            "生成 CA",
        )?;
        // 2) 服务器证书请求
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
            "生成 CSR",
        )?;
        // 3) 由 CA 签发，扩展写进文件（x509 -req 不接受 -addext）
        std::fs::write(
            p("server.ext"),
            "subjectAltName=DNS:localhost\nbasicConstraints=CA:FALSE\n\
             keyUsage=digitalSignature\nextendedKeyUsage=serverAuth\n",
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
            "签发服务器证书",
        )?;

        let read = |n: &str| std::fs::read(p(n)).map_err(|e| format!("读 {n} 失败: {e}"));
        let mut chain_pem = read("server.crt")?;
        let ca_pem = read("ca.crt")?;
        chain_pem.extend_from_slice(&ca_pem);

        // 4) 客户端叶子：mTLS 用例要出示带 clientAuth 的证书
        run(
            Command::new("openssl")
                .arg("req")
                .args(["-newkey", "ec"])
                .args(["-pkeyopt", "ec_paramgen_curve:prime256v1"])
                .arg("-nodes")
                .arg("-keyout")
                .arg(p("client.key"))
                .arg("-out")
                .arg(p("client.csr"))
                .arg("-subj")
                .arg("/CN=xorevia-test-client"),
            "生成客户端 CSR",
        )?;
        std::fs::write(
            p("client.ext"),
            "subjectAltName=DNS:xorevia-test-client\nbasicConstraints=CA:FALSE\n\
             keyUsage=digitalSignature\nextendedKeyUsage=clientAuth\n",
        )
        .map_err(|e| format!("写客户端扩展文件失败: {e}"))?;
        run(
            Command::new("openssl")
                .arg("x509")
                .arg("-req")
                .arg("-in")
                .arg(p("client.csr"))
                .arg("-CA")
                .arg(p("ca.crt"))
                .arg("-CAkey")
                .arg(p("ca.key"))
                .arg("-CAcreateserial")
                .arg("-out")
                .arg(p("client.crt"))
                .args(["-days", "2", "-sha256"])
                .arg("-extfile")
                .arg(p("client.ext")),
            "签发客户端证书",
        )?;
        let mut client_chain_pem = read("client.crt")?;
        client_chain_pem.extend_from_slice(&ca_pem);

        Ok(Certs {
            chain_pem,
            key_pem: read("server.key")?,
            ca_pem,
            client_chain_pem,
            client_key_pem: read("client.key")?,
        })
    })();

    Some(r)
}

/// 抢占空闲端口。
/// 端口交给**内核**分配（监听 `127.0.0.1:0`）。
///
/// 过去这里"先绑一个占位端口再放掉"，与服务器真正 bind 之间存在窗口，
/// 别的进程可能抢走同一个端口——Windows 上表现为偶发的
/// `ConnectionAborted`（os error 10053），而且只偶发：这类失败最难查。
/// 真正的地址在服务起来之后由 `App::bound_addresses()` 回读。
fn free_addr() -> SocketAddr {
    "127.0.0.1:0".parse().expect("监听地址")
}

/// 起一个 HTTPS 端点，返回地址与关闭句柄。
async fn spawn_tls(
    certs: &Certs,
    app: App<NoState>,
) -> (
    SocketAddr,
    Shutdown,
    tokio::task::JoinHandle<std::io::Result<()>>,
) {
    let cfg = xorevia::TlsConfig::from_pem(&certs.chain_pem, &certs.key_pem).expect("装配 TLS 配置");
    spawn_tls_cfg(cfg, app).await
}

/// 用调用者自己装配好的 `TlsConfig`（mTLS / SNI 等组合）起 HTTPS 端点。
async fn spawn_tls_cfg(
    cfg: xorevia::TlsConfig,
    app: App<NoState>,
) -> (
    SocketAddr,
    Shutdown,
    tokio::task::JoinHandle<std::io::Result<()>>,
) {
    set_level(Level::Error);
    let addr = free_addr();
    let app = app.tls(cfg).listen_tls(addr);
    let shutdown = app.shutdown();
    let probe = app.clone();
    let join = tokio::spawn(app.run());
    for _ in 0..200 {
        if let Some(actual) = probe.bound_addresses().first()
            && TcpStream::connect(*actual).await.is_ok()
        {
            return (*actual, shutdown, join);
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("TLS 服务器未就绪");
}

/// 用现签 CA 作为唯一信任锚连接过去。
async fn tls_connect(
    addr: SocketAddr,
    ca_pem: &[u8],
    alpn: Option<Vec<Vec<u8>>>,
) -> Result<tokio_rustls::client::TlsStream<TcpStream>, String> {
    tls_connect_with(addr, ca_pem, None, alpn).await
}

/// 同上，可选出示**客户端证书**（mTLS）。
async fn tls_connect_with(
    addr: SocketAddr,
    ca_pem: &[u8],
    client: Option<(&[u8], &[u8])>,
    alpn: Option<Vec<Vec<u8>>>,
) -> Result<tokio_rustls::client::TlsStream<TcpStream>, String> {
    let tcp = TcpStream::connect(addr)
        .await
        .map_err(|e| format!("connect: {e}"))?;
    let mut roots = rustls::RootCertStore::empty();
    for c in xorevia::util::pem::certificates(ca_pem).map_err(|e| format!("解析 CA: {e}"))? {
        roots
            .add(c.into())
            .map_err(|e| format!("CA 加入信任库失败: {e}"))?;
    }
    let builder = rustls::ClientConfig::builder().with_root_certificates(roots);
    let mut builder = match client {
        None => builder.with_no_client_auth(),
        Some((chain, key)) => {
            let certs = xorevia::util::pem::certificates(chain)
                .map_err(|e| format!("解析客户端证书: {e}"))?
                .into_iter()
                .map(Into::into)
                .collect::<Vec<_>>();
            let key = match xorevia::util::pem::private_key(key)
                .map_err(|e| format!("解析客户端私钥: {e}"))?
            {
                xorevia::util::pem::PrivateKeyPem::Pkcs1(k) => {
                    rustls::pki_types::PrivateKeyDer::Pkcs1(k.into())
                }
                xorevia::util::pem::PrivateKeyPem::Pkcs8(k) => {
                    rustls::pki_types::PrivateKeyDer::Pkcs8(k.into())
                }
                xorevia::util::pem::PrivateKeyPem::Sec1(k) => {
                    rustls::pki_types::PrivateKeyDer::Sec1(k.into())
                }
            };
            builder
                .with_client_auth_cert(certs, key)
                .map_err(|e| format!("装配客户端证书失败: {e:?}"))?
        }
    };
    if let Some(p) = alpn {
        builder.alpn_protocols = p;
    }
    let name = rustls::pki_types::ServerName::try_from("localhost").expect("localhost 是合法 SNI");
    tokio_rustls::TlsConnector::from(Arc::new(builder))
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
    let head_end = loop {
        let n = tokio::time::timeout(DEADLINE, conn.read(&mut byte))
            .await
            .expect("读响应超时")
            .expect("读响应");
        if n == 0 {
            break buf.len();
        }
        buf.push(byte[0]);
        if buf.len() >= 4 && buf[buf.len() - 4..] == *b"\r\n\r\n" {
            break buf.len();
        }
    };
    // 按 Content-Length 读报体
    let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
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

/// 让处理器报告"这条连接真的是 TLS 进来的吗"。
async fn secure_flag(req: RawRequest) -> Response {
    let secure = req
        .0
        .extensions()
        .get::<TlsEstablished>()
        .is_some_and(|t| t.0);
    Response::text(format!("secure={secure}"))
}

/// 只用于验证报体语义在 TLS 下一致。
async fn health() -> Json<serde_json::Value> {
    Json(serde_json::json!({ "status": "ok" }))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn https_round_trip_and_tls_marker() {
    let Some(certs) = self_signed("roundtrip") else {
        eprintln!("跳过：本机没有 openssl");
        return;
    };
    let certs = certs.expect("证书生成失败");
    let app = App::new()
        .get("/api/health", health)
        .get("/secure", secure_flag);
    let (addr, sd, join) = spawn_tls(&certs, app).await;

    let mut conn = tls_connect(addr, &certs.ca_pem, None)
        .await
        .expect("HTTPS 握手");
    let r1 = send_recv(
        &mut conn,
        b"GET /api/health HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n",
    )
    .await;
    assert!(r1.starts_with("HTTP/1.1 200"), "首个响应：{r1}");
    assert!(r1.contains("\"status\":\"ok\""));
    assert!(
        !r1.to_ascii_lowercase()
            .contains("transfer-encoding: chunked"),
        "定长 JSON 不应走 chunked：{r1}"
    );

    // keep-alive：同一 TLS 会话上第二个请求
    let r2 = send_recv(
        &mut conn,
        b"GET /secure HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(r2.starts_with("HTTP/1.1 200"), "第二个响应：{r2}");
    assert!(
        r2.contains("secure=true"),
        "TlsEstablished 必须是 true，实际：{r2}"
    );

    drop(conn);
    sd.trigger();
    join.await.expect("join").expect("服务器退出无 IO 错误");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn alpn_offers_only_http11() {
    let Some(certs) = self_signed("alpn") else {
        eprintln!("跳过：本机没有 openssl");
        return;
    };
    let certs = certs.expect("证书生成失败");
    let app = App::new().get("/api/health", health);
    let (addr, sd, join) = spawn_tls(&certs, app).await;

    // 客户端同时提供 h2 与 http/1.1：框架不宣告 h2（见 agent/13 §A），必须谈成 http/1.1
    let mut conn = tls_connect(
        addr,
        &certs.ca_pem,
        Some(vec![b"h2".to_vec(), b"http/1.1".to_vec()]),
    )
    .await
    .expect("HTTPS 握手");

    let negotiated = conn.get_ref().1.alpn_protocol().map(|p| p.to_vec());
    assert_eq!(
        negotiated.as_deref(),
        Some(&b"http/1.1"[..]),
        "ALPN 只能是 http/1.1，不应谈成 h2"
    );

    let r = send_recv(
        &mut conn,
        b"GET /api/health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(r.starts_with("HTTP/1.1 200"), "响应：{r}");

    drop(conn);
    sd.trigger();
    join.await.expect("join").expect("服务器退出无 IO 错误");
}

/// 0-RTT 明确拒绝（2026-11-14）：QUIC 的 TLS 配置绝不能开 early data——
/// `quic_config()` 只收窄 ALPN，`max_early_data_size` 必须保持 0（rustls
/// 语义：0 = 拒绝 early data）。断言打在真实证书装配出的 acceptor 上。
#[test]
fn quic_tls_config_never_enables_early_data() {
    let Some(certs) = self_signed("earlydata") else {
        eprintln!("跳过：本机没有 openssl");
        return;
    };
    let certs = certs.expect("证书生成失败");
    let cfg = xorevia::TlsConfig::from_pem(&certs.chain_pem, &certs.key_pem).expect("装配 TLS 配置");
    let acceptor = cfg.into_acceptor().expect("装配 acceptor");
    let quic_cfg = acceptor.quic_config();
    assert_eq!(
        quic_cfg.alpn_protocols,
        vec![b"h3".to_vec()],
        "QUIC 配置的 ALPN 必须收窄为 h3"
    );
    assert_eq!(
        quic_cfg.max_early_data_size, 0,
        "early data 必须保持关闭（0-RTT 明确拒绝，见 agent/13 A）"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn plaintext_on_tls_port_is_not_answered() {
    let Some(certs) = self_signed("plain") else {
        eprintln!("跳过：本机没有 openssl");
        return;
    };
    let certs = certs.expect("证书生成失败");
    let app = App::new().get("/api/health", health);
    let (addr, sd, join) = spawn_tls(&certs, app).await;

    // 明文 HTTP 打到 HTTPS 端口：握手必须失败，不能被当成合法请求
    let mut plain = TcpStream::connect(addr).await.expect("connect");
    plain
        .write_all(b"GET /api/health HTTP/1.1\r\nHost: x\r\n\r\n")
        .await
        .expect("写请求");
    plain.flush().await.expect("flush");
    let mut buf = [0u8; 64];
    let got = tokio::time::timeout(DEADLINE, plain.read(&mut buf))
        .await
        .map(|r| r.unwrap_or(0))
        .unwrap_or(0);
    let text = String::from_utf8_lossy(&buf[..got]).into_owned();
    assert!(
        !text.starts_with("HTTP/1.1 200"),
        "明文请求不该拿到 200，实际读到：{text:?}"
    );

    drop(plain);
    sd.trigger();
    join.await.expect("join").expect("服务器退出无 IO 错误");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sni_outside_cert_names_is_rejected() {
    let Some(certs) = self_signed("sni") else {
        eprintln!("跳过：本机没有 openssl");
        return;
    };
    let certs = certs.expect("证书生成失败");
    let app = App::new().get("/api/health", health);
    let (addr, sd, join) = spawn_tls(&certs, app).await;

    // 证书只签了 DNS:localhost，用 IP 形式的服务器名（127.0.0.1）必须被客户端拒绝
    let tcp = TcpStream::connect(addr).await.expect("connect");
    let mut roots = rustls::RootCertStore::empty();
    for c in xorevia::util::pem::certificates(&certs.ca_pem).expect("解析 CA") {
        roots.add(c.into()).expect("自签 CA 应能加入信任库");
    }
    let cfg = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let ip_name = rustls::pki_types::ServerName::from(IpAddr::from([127, 0, 0, 1]));
    let r = tokio_rustls::TlsConnector::from(Arc::new(cfg))
        .connect(ip_name, tcp)
        .await;
    assert!(r.is_err(), "证书里没有 IP SAN，握手必须失败");

    sd.trigger();
    join.await.expect("join").expect("服务器退出无 IO 错误");
}

/// 无证书客户端的**观察面**断言。
///
/// TLS1.3 客户端不等服务端确认自己的证书，`connect()` 可能照样返回成功；
/// 被拒的真正表现是"一个响应字节都拿不到"。写失败（服务端已关闭）同样算被拒。
async fn assert_no_response(mut conn: tokio_rustls::client::TlsStream<TcpStream>) {
    let req = b"GET /api/health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    if conn.write_all(req).await.is_err() {
        return;
    }
    let _ = conn.flush().await;
    let mut buf: Vec<u8> = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        match tokio::time::timeout(DEADLINE, conn.read(&mut byte)).await {
            Err(_) => break,
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => {
                if n > 0 {
                    buf.push(byte[0]);
                }
            }
            // 读到 TLS alert 也属于"没有响应"
            Ok(Err(_)) => break,
        }
    }
    assert!(
        buf.is_empty(),
        "无客户端证书的连接不该拿到任何响应字节，实际：{:?}",
        String::from_utf8_lossy(&buf)
    );
}

/// mTLS 与 SNI 必须**同时**生效：历史上 SNI 分支重建 `ServerConfig` 时以
/// `with_no_client_auth()` 收尾，两个开关一起配就等于悄悄关掉了客户端证书校验。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mtls_is_enforced_when_sni_is_configured() {
    let Some(certs) = self_signed("mtls-sni") else {
        eprintln!("跳过：本机没有 openssl");
        return;
    };
    let certs = certs.expect("证书生成失败");
    let app = App::new().get("/api/health", health);
    let cfg = xorevia::TlsConfig::from_pem(&certs.chain_pem, &certs.key_pem)
        .expect("装配 TLS 配置")
        .with_client_ca(std::slice::from_ref(&certs.ca_pem))
        // SNI 名与叶子 SAN 同名，确保命中映射表而不是走回退分支
        .add_sni("localhost", &certs.chain_pem, &certs.key_pem)
        .expect("装配 SNI 证书");
    let (addr, sd, join) = spawn_tls_cfg(cfg, app).await;

    // 1) 不出示客户端证书 → 必须被拒
    match tls_connect_with(
        addr,
        &certs.ca_pem,
        None,
        Some(vec![b"h2".to_vec(), b"http/1.1".to_vec()]),
    )
    .await
    {
        Err(_) => {} // 握手期即被拒，符合预期
        Ok(conn) => assert_no_response(conn).await,
    }

    // 2) 出示合法客户端证书 → 正常服务；同一条连接还要钉住"绝不宣告 h2"
    let mut conn = tls_connect_with(
        addr,
        &certs.ca_pem,
        Some((&certs.client_chain_pem, &certs.client_key_pem)),
        Some(vec![b"h2".to_vec(), b"http/1.1".to_vec()]),
    )
    .await
    .expect("带合法客户端证书的 mTLS 握手应成功");

    let negotiated = conn.get_ref().1.alpn_protocol().map(|p| p.to_vec());
    assert_eq!(
        negotiated.as_deref(),
        Some(&b"http/1.1"[..]),
        "mTLS + SNI 分支也只能谈成 http/1.1"
    );

    let r = send_recv(
        &mut conn,
        b"GET /api/health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(r.starts_with("HTTP/1.1 200"), "mTLS 客户端的响应：{r}");
    assert!(r.contains("\"status\":\"ok\""));

    drop(conn);
    sd.trigger();
    join.await.expect("join").expect("服务器退出无 IO 错误");
}
