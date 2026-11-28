//! 端到端测试：真实 TCP 客户端 ↔ xorevia-mail ↔ 脚本化假上游 / 假 auth_http。
//!
//! 刻意不使用任何现成邮件客户端或协议库：客户端与上游都是裸 TCP 逐行脚本，
//! 避免"用同一个解析器自证正确"。

#![cfg(any(feature = "smtp", feature = "pop3", feature = "imap"))]

use std::future::Future;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine;
use xorevia_mail::{MailProtocol, MailServer};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

const IO_TIMEOUT: Duration = Duration::from_secs(5);

type Recorded = Arc<Mutex<Vec<String>>>;

fn recorded() -> Recorded {
    Arc::new(Mutex::new(Vec::new()))
}

/// 顺序 accept 的假服务端：足以模拟"一个上游/一个认证服务"。
async fn spawn_tcp<F, Fut>(mut handler: F) -> (SocketAddr, JoinHandle<()>)
where
    F: FnMut(TcpStream) -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            handler(stream).await;
        }
    });
    (addr, task)
}

async fn spawn_auth(response: String, rec: Recorded) -> (SocketAddr, JoinHandle<()>) {
    spawn_tcp(move |stream| {
        let response = response.clone();
        let rec = rec.clone();
        async move {
            let mut reader = BufReader::new(stream);
            let mut head = String::new();
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                    break;
                }
                head.push_str(&line);
                if line == "\r\n" {
                    break;
                }
            }
            rec.lock().unwrap().push(head);
            let _ = reader.get_mut().write_all(response.as_bytes()).await;
            let _ = reader.get_mut().shutdown().await;
        }
    })
    .await
}

fn auth_ok(upstream: SocketAddr) -> String {
    format!(
        "HTTP/1.0 200 OK\r\nAuth-Status: OK\r\nAuth-Server: {}\r\nAuth-Port: {}\r\n\r\n",
        upstream.ip(),
        upstream.port()
    )
}

#[cfg(feature = "smtp")]
async fn spawn_smtp_upstream(reply: &'static str, rec: Recorded) -> (SocketAddr, JoinHandle<()>) {
    spawn_tcp(move |stream| {
        let rec = rec.clone();
        async move {
            let mut reader = BufReader::new(stream);
            reader
                .get_mut()
                .write_all(b"220 upstream ESMTP\r\n")
                .await
                .unwrap();

            // EHLO
            let mut line = String::new();
            if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                return;
            }
            rec.lock().unwrap().push(line.trim_end().to_string());
            reader
                .get_mut()
                .write_all(b"250-upstream\r\n250-XCLIENT\r\n250 OK\r\n")
                .await
                .unwrap();

            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                    break;
                }
                let trimmed = line.trim_end().to_string();
                rec.lock().unwrap().push(trimmed.clone());
                let upper = trimmed.to_ascii_uppercase();
                let reply = if upper.starts_with("AUTH ") {
                    reply
                } else if upper.starts_with("XCLIENT ") {
                    "220 upstream XCLIENT OK\r\n"
                } else if upper == "QUIT" {
                    reader.get_mut().write_all(b"221 Bye\r\n").await.unwrap();
                    break;
                } else {
                    "250 2.0.0 relaying\r\n"
                };
                reader.get_mut().write_all(reply.as_bytes()).await.unwrap();
            }
        }
    })
    .await
}

#[cfg(feature = "pop3")]
async fn spawn_pop3_upstream(rec: Recorded) -> (SocketAddr, JoinHandle<()>) {
    spawn_tcp(move |stream| {
        let rec = rec.clone();
        async move {
            let mut reader = BufReader::new(stream);
            reader
                .get_mut()
                .write_all(b"+OK upstream POP3 ready\r\n")
                .await
                .unwrap();
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                    break;
                }
                let trimmed = line.trim_end().to_string();
                rec.lock().unwrap().push(trimmed.clone());
                let upper = trimmed.to_ascii_uppercase();
                let reply = if upper.starts_with("USER ") {
                    "+OK".to_string()
                } else if upper.starts_with("PASS ") {
                    "+OK mailbox ready".to_string()
                } else if upper.starts_with("QUIT") {
                    "+OK Bye".to_string()
                } else {
                    "+OK 1 message".to_string()
                };
                reader
                    .get_mut()
                    .write_all(format!("{reply}\r\n").as_bytes())
                    .await
                    .unwrap();
                if upper.starts_with("QUIT") {
                    break;
                }
            }
        }
    })
    .await
}

#[cfg(feature = "imap")]
async fn spawn_imap_upstream(rec: Recorded) -> (SocketAddr, JoinHandle<()>) {
    spawn_tcp(move |stream| {
        let rec = rec.clone();
        async move {
            let mut reader = BufReader::new(stream);
            reader
                .get_mut()
                .write_all(b"* OK upstream IMAP4rev1 ready\r\n")
                .await
                .unwrap();

            // 代理的登录命令固定 tag a1
            let mut line = String::new();
            if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                return;
            }
            rec.lock().unwrap().push(line.trim_end().to_string());
            reader
                .get_mut()
                .write_all(b"a1 OK logged in\r\n")
                .await
                .unwrap();

            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                    break;
                }
                let trimmed = line.trim_end().to_string();
                rec.lock().unwrap().push(trimmed.clone());
                let tag = trimmed.split(' ').next().unwrap_or("").to_string();
                let verb = trimmed
                    .split_whitespace()
                    .nth(1)
                    .unwrap_or("")
                    .to_ascii_uppercase();
                let reply = if verb == "LOGOUT" {
                    format!("* BYE logging out\r\n{tag} OK LOGOUT completed\r\n")
                } else if verb == "SELECT" {
                    format!("* 1 EXISTS\r\n{tag} OK done\r\n")
                } else {
                    format!("{tag} OK done\r\n")
                };
                reader.get_mut().write_all(reply.as_bytes()).await.unwrap();
                if verb == "LOGOUT" {
                    break;
                }
            }
        }
    })
    .await
}

/// 裸 TCP 客户端：写一行 / 读一行，全部带超时。
struct Client<S> {
    reader: BufReader<S>,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Client<S> {
    fn new(stream: S) -> Self {
        Client {
            reader: BufReader::new(stream),
        }
    }

    async fn line(&mut self) -> String {
        let mut buf = String::new();
        let n = tokio::time::timeout(IO_TIMEOUT, self.reader.read_line(&mut buf))
            .await
            .expect("客户端读超时")
            .expect("客户端读失败");
        if n == 0 {
            return String::new();
        }
        buf.trim_end_matches(['\r', '\n']).to_string()
    }

    async fn send(&mut self, line: &str) {
        let mut data = line.as_bytes().to_vec();
        data.extend_from_slice(b"\r\n");
        tokio::time::timeout(IO_TIMEOUT, self.reader.get_mut().write_all(&data))
            .await
            .expect("客户端写超时")
            .expect("客户端写失败");
    }

    /// 等待连接关闭；返回是否在超时前读到 EOF。
    async fn expect_eof(&mut self, wait: Duration) -> bool {
        let mut buf = [0u8; 64];
        let result = tokio::time::timeout(wait, self.reader.read(&mut buf)).await;
        matches!(result, Ok(Ok(0)))
    }
}

async fn start(server: MailServer) -> (SocketAddr, oneshot::Sender<()>, JoinHandle<()>) {
    let service = server.bind().await.expect("bind 失败");
    let addr = service.addresses()[0];
    let (tx, rx) = oneshot::channel::<()>();
    let task = tokio::spawn(async move {
        service
            .run_until(async move {
                let _ = rx.await;
            })
            .await
            .expect("服务运行失败");
    });
    (addr, tx, task)
}

fn b64_plain(user: &str, pass: &str) -> String {
    base64::engine::general_purpose::STANDARD.encode(format!("{user}\0{user}\0{pass}").as_bytes())
}

#[cfg(feature = "smtp")]
#[tokio::test]
async fn smtp_plain_proxy_with_xclient() {
    let up_rec = recorded();
    let (up_addr, up_task) =
        spawn_smtp_upstream("235 2.7.0 authenticated\r\n", up_rec.clone()).await;
    let auth_rec = recorded();
    let (auth_addr, auth_task) = spawn_auth(auth_ok(up_addr), auth_rec.clone()).await;

    let (addr, shutdown, service_task) = start(
        MailServer::new()
            .auth_http(&format!("http://{auth_addr}/auth"))
            .unwrap()
            .auth_http_header("X-Auth-Key", "secret")
            .unwrap()
            .server_name("mail.example.com")
            .xclient(true)
            .timeout(Duration::from_secs(5))
            .listen("127.0.0.1:0", MailProtocol::Smtp)
            .unwrap(),
    )
    .await;

    let mut client = Client::new(TcpStream::connect(addr).await.unwrap());
    assert_eq!(client.line().await, "220 mail.example.com ESMTP");

    client.send("EHLO client.example.com").await;
    let mut caps = Vec::new();
    loop {
        let line = client.line().await;
        let last = !line.starts_with("250-");
        caps.push(line);
        if last {
            break;
        }
    }
    assert!(caps.iter().any(|c| c.contains("AUTH PLAIN LOGIN")));
    assert!(
        !caps.iter().any(|c| c.contains("STARTTLS")),
        "starttls=off 不应宣告 STARTTLS"
    );

    client
        .send(&format!("AUTH PLAIN {}", b64_plain("alice", "s3cret")))
        .await;
    assert_eq!(client.line().await, "235 2.7.0 Authentication successful");

    client.send("MAIL FROM:<alice@example.com>").await;
    assert_eq!(client.line().await, "250 2.0.0 relaying");
    client.send("QUIT").await;
    assert_eq!(client.line().await, "221 Bye");

    let auth_head = auth_rec.lock().unwrap()[0].clone();
    assert!(auth_head.contains("Auth-User: alice"), "{auth_head}");
    assert!(auth_head.contains("Auth-Protocol: smtp"), "{auth_head}");
    assert!(auth_head.contains("Auth-SSL: off"), "{auth_head}");
    assert!(auth_head.contains("X-Auth-Key: secret"), "{auth_head}");
    assert!(auth_head.contains("Auth-Login-Attempt: 1"), "{auth_head}");

    let upstream = up_rec.lock().unwrap().clone();
    assert!(
        upstream
            .iter()
            .any(|l| l.starts_with("XCLIENT ADDR=127.0.0.1 LOGIN=alice")),
        "{upstream:?}"
    );
    assert!(
        upstream
            .iter()
            .any(|l| l == &format!("AUTH PLAIN {}", b64_plain("alice", "s3cret"))),
        "{upstream:?}"
    );

    drop(shutdown);
    service_task.await.unwrap();
    up_task.abort();
    auth_task.abort();
}

#[cfg(feature = "smtp")]
#[tokio::test]
async fn smtp_auth_rejected_keeps_session_alive() {
    let up_rec = recorded();
    let (_up_addr, up_task) = spawn_smtp_upstream("235 2.7.0 ok\r\n", up_rec).await;
    let (auth_addr, auth_task) = spawn_auth(
        "HTTP/1.0 200 OK\r\nAuth-Status: Bad mailbox\r\n\r\n".to_string(),
        recorded(),
    )
    .await;

    let (addr, shutdown, service_task) = start(
        MailServer::new()
            .auth_http(&format!("http://{auth_addr}/auth"))
            .unwrap()
            .listen("127.0.0.1:0", MailProtocol::Smtp)
            .unwrap(),
    )
    .await;

    let mut client = Client::new(TcpStream::connect(addr).await.unwrap());
    assert_eq!(client.line().await, "220 localhost ESMTP");
    client.send("EHLO client").await;
    while client.line().await.starts_with("250-") {}

    client
        .send(&format!("AUTH PLAIN {}", b64_plain("alice", "bad")))
        .await;
    assert_eq!(client.line().await, "535 5.7.8 Bad mailbox");

    // 认证失败不应立刻断连接（max_errors 默认 1）
    client.send("NOOP").await;
    assert_eq!(client.line().await, "250 2.0.0 OK");
    client.send("QUIT").await;
    assert_eq!(client.line().await, "221 2.0.0 Bye");

    drop(shutdown);
    service_task.await.unwrap();
    up_task.abort();
    auth_task.abort();
}

#[cfg(feature = "smtp")]
#[tokio::test]
async fn smtp_upstream_failure_can_pass_error_message() {
    let up_rec = recorded();
    let (up_addr, up_task) = spawn_smtp_upstream("535 5.7.8 upstream says no\r\n", up_rec).await;
    let (auth_addr, auth_task) = spawn_auth(auth_ok(up_addr), recorded()).await;

    let (addr, shutdown, service_task) = start(
        MailServer::new()
            .auth_http(&format!("http://{auth_addr}/auth"))
            .unwrap()
            .proxy_pass_error_message(true)
            .listen("127.0.0.1:0", MailProtocol::Smtp)
            .unwrap(),
    )
    .await;

    let mut client = Client::new(TcpStream::connect(addr).await.unwrap());
    assert_eq!(client.line().await, "220 localhost ESMTP");
    client.send("EHLO client").await;
    while client.line().await.starts_with("250-") {}

    client
        .send(&format!("AUTH PLAIN {}", b64_plain("alice", "s3cret")))
        .await;
    assert_eq!(client.line().await, "535 5.7.8 upstream says no");

    drop(shutdown);
    service_task.await.unwrap();
    up_task.abort();
    auth_task.abort();
}

#[cfg(feature = "pop3")]
#[tokio::test]
async fn pop3_user_pass_proxy() {
    let up_rec = recorded();
    let (up_addr, up_task) = spawn_pop3_upstream(up_rec.clone()).await;
    let auth_rec = recorded();
    let (auth_addr, auth_task) = spawn_auth(auth_ok(up_addr), auth_rec.clone()).await;

    let (addr, shutdown, service_task) = start(
        MailServer::new()
            .auth_http(&format!("http://{auth_addr}/auth"))
            .unwrap()
            .server_name("mail.example.com")
            .listen("127.0.0.1:0", MailProtocol::Pop3)
            .unwrap(),
    )
    .await;

    let mut client = Client::new(TcpStream::connect(addr).await.unwrap());
    assert_eq!(client.line().await, "+OK mail.example.com POP3 ready");

    client.send("CAPA").await;
    assert_eq!(client.line().await, "+OK Capability list follows");
    let mut caps = Vec::new();
    loop {
        let line = client.line().await;
        if line == "." {
            break;
        }
        caps.push(line);
    }
    assert!(caps.contains(&"USER".to_string()));
    assert!(caps.contains(&"PASS".to_string()));

    client.send("USER alice").await;
    assert_eq!(client.line().await, "+OK");
    client.send("PASS s3cret").await;
    assert_eq!(client.line().await, "+OK mailbox ready");

    client.send("RETR 1").await;
    assert_eq!(client.line().await, "+OK 1 message");
    client.send("QUIT").await;
    assert_eq!(client.line().await, "+OK Bye");

    let auth_head = auth_rec.lock().unwrap()[0].clone();
    assert!(auth_head.contains("Auth-Protocol: pop3"), "{auth_head}");
    let upstream = up_rec.lock().unwrap().clone();
    assert!(upstream.iter().any(|l| l == "USER alice"), "{upstream:?}");
    assert!(upstream.iter().any(|l| l == "PASS s3cret"), "{upstream:?}");

    drop(shutdown);
    service_task.await.unwrap();
    up_task.abort();
    auth_task.abort();
}

#[cfg(feature = "imap")]
#[tokio::test]
async fn imap_login_proxy() {
    let up_rec = recorded();
    let (up_addr, up_task) = spawn_imap_upstream(up_rec.clone()).await;
    let auth_rec = recorded();
    let (auth_addr, auth_task) = spawn_auth(auth_ok(up_addr), auth_rec.clone()).await;

    let (addr, shutdown, service_task) = start(
        MailServer::new()
            .auth_http(&format!("http://{auth_addr}/auth"))
            .unwrap()
            .server_name("mail.example.com")
            .listen("127.0.0.1:0", MailProtocol::Imap)
            .unwrap(),
    )
    .await;

    let mut client = Client::new(TcpStream::connect(addr).await.unwrap());
    assert_eq!(client.line().await, "* OK IMAP4rev1 mail.example.com ready");

    client.send("a1 CAPABILITY").await;
    let untagged = client.line().await;
    assert!(untagged.starts_with("* CAPABILITY IMAP4rev1"), "{untagged}");
    assert!(untagged.contains("AUTH=PLAIN"));
    assert_eq!(client.line().await, "a1 OK CAPABILITY completed");

    client.send("a2 LOGIN alice s3cret").await;
    assert_eq!(client.line().await, "a2 OK LOGIN completed");

    client.send("b1 SELECT INBOX").await;
    assert_eq!(client.line().await, "* 1 EXISTS");
    assert_eq!(client.line().await, "b1 OK done");

    client.send("c1 LOGOUT").await;
    assert_eq!(client.line().await, "* BYE logging out");
    assert_eq!(client.line().await, "c1 OK LOGOUT completed");

    let auth_head = auth_rec.lock().unwrap()[0].clone();
    assert!(auth_head.contains("Auth-Protocol: imap"), "{auth_head}");
    let upstream = up_rec.lock().unwrap().clone();
    assert!(
        upstream
            .iter()
            .any(|l| l == "a1 LOGIN \"alice\" \"s3cret\""),
        "{upstream:?}"
    );

    drop(shutdown);
    service_task.await.unwrap();
    up_task.abort();
    auth_task.abort();
}

#[cfg(feature = "smtp")]
#[tokio::test]
async fn smtp_session_timeout_closes_idle_connection() {
    let up_rec = recorded();
    let (up_addr, up_task) = spawn_smtp_upstream("235 2.7.0 ok\r\n", up_rec).await;
    let (auth_addr, auth_task) = spawn_auth(auth_ok(up_addr), recorded()).await;

    let (addr, shutdown, service_task) = start(
        MailServer::new()
            .auth_http(&format!("http://{auth_addr}/auth"))
            .unwrap()
            .timeout(Duration::from_millis(300))
            .listen("127.0.0.1:0", MailProtocol::Smtp)
            .unwrap(),
    )
    .await;

    let mut client = Client::new(TcpStream::connect(addr).await.unwrap());
    assert_eq!(client.line().await, "220 localhost ESMTP");
    assert!(
        client.expect_eof(Duration::from_secs(3)).await,
        "空闲超时后代理应关闭连接"
    );

    drop(shutdown);
    service_task.await.unwrap();
    up_task.abort();
    auth_task.abort();
}

#[cfg(feature = "smtp")]
#[tokio::test]
async fn smtp_per_ip_connection_limit_rejects_second_client() {
    let up_rec = recorded();
    let (up_addr, up_task) = spawn_smtp_upstream("235 2.7.0 ok\r\n", up_rec).await;
    let (auth_addr, auth_task) = spawn_auth(auth_ok(up_addr), recorded()).await;

    let (addr, shutdown, service_task) = start(
        MailServer::new()
            .auth_http(&format!("http://{auth_addr}/auth"))
            .unwrap()
            .limits(xorevia_mail::MailLimits::new().max_connections_per_ip(1))
            .listen("127.0.0.1:0", MailProtocol::Smtp)
            .unwrap(),
    )
    .await;

    let mut first = Client::new(TcpStream::connect(addr).await.unwrap());
    assert_eq!(first.line().await, "220 localhost ESMTP");

    let mut second = Client::new(TcpStream::connect(addr).await.unwrap());
    assert_eq!(second.line().await, "421 4.7.0 Too many connections");

    // 关掉第一条后名额归还（事件驱动，给任务一点时间）
    drop(first);
    tokio::time::sleep(Duration::from_millis(200)).await;
    let mut third = Client::new(TcpStream::connect(addr).await.unwrap());
    assert_eq!(third.line().await, "220 localhost ESMTP");

    drop(third);
    drop(shutdown);
    service_task.await.unwrap();
    up_task.abort();
    auth_task.abort();
}

#[cfg(all(feature = "smtp", feature = "tls"))]
mod tls_e2e {
    use super::*;

    struct TlsFixtures {
        dir: std::path::PathBuf,
        cert_pem: String,
        key_pem: String,
    }

    impl Drop for TlsFixtures {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn fixtures() -> Option<TlsFixtures> {
        use std::process::Command;
        use std::time::{SystemTime, UNIX_EPOCH};

        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_nanos();
        let dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../target")
            .join(format!("mail-tls-{}-{nanos}", std::process::id()));
        std::fs::create_dir_all(&dir).ok()?;
        let cert = dir.join("cert.pem");
        let key = dir.join("key.pem");
        let status = Command::new("openssl")
            .args([
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-days",
                "1",
                "-subj",
                "/CN=localhost",
                // openssl 3.x 的 `req -x509` 默认给自签证书打 basicConstraints
                // CA:TRUE——rustls 的 webpki 验证器会以 CaUsedAsEndEntity 拒绝
                // "CA 当叶子"。显式声明叶子语义 + SAN + 用途位，与客户端
                // `client_connector` 的标准验证链对齐。
                "-addext",
                "basicConstraints=critical,CA:FALSE",
                "-addext",
                "keyUsage=critical,digitalSignature,keyEncipherment",
                "-addext",
                "subjectAltName=DNS:localhost,IP:127.0.0.1",
                "-keyout",
            ])
            .arg(&key)
            .arg("-out")
            .arg(&cert)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .ok()?;
        if !status.success() {
            let _ = std::fs::remove_dir_all(&dir);
            return None;
        }
        Some(TlsFixtures {
            cert_pem: std::fs::read_to_string(cert).ok()?,
            key_pem: std::fs::read_to_string(key).ok()?,
            dir,
        })
    }

    fn pem_der(pem: &str) -> Vec<u8> {
        let body: String = pem.lines().filter(|line| !line.contains("-----")).collect();
        base64::engine::general_purpose::STANDARD
            .decode(body.as_bytes())
            .unwrap()
    }

    fn client_connector(cert_pem: &str) -> tokio_rustls::TlsConnector {
        use std::sync::Arc;

        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(rustls::pki_types::CertificateDer::from(pem_der(cert_pem)))
            .unwrap();
        let config = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
        tokio_rustls::TlsConnector::from(Arc::new(config))
    }

    fn server_tls(fixtures: &TlsFixtures) -> xorevia_mail::MailTls {
        xorevia_mail::MailTls::from_pem(
            fixtures.cert_pem.as_bytes(),
            fixtures.key_pem.as_bytes(),
        )
        .unwrap()
    }

    #[tokio::test]
    async fn smtp_starttls_only_blocks_plaintext_auth() {
        let Some(fixtures) = fixtures() else {
            eprintln!("openssl unavailable; skipping SMTP STARTTLS e2e");
            return;
        };
        let up_rec = recorded();
        let (up_addr, up_task) = spawn_smtp_upstream("235 2.7.0 ok\r\n", up_rec.clone()).await;
        let auth_rec = recorded();
        let (auth_addr, auth_task) = spawn_auth(auth_ok(up_addr), auth_rec.clone()).await;

        let (addr, shutdown, service_task) = start(
            MailServer::new()
                .auth_http(&format!("http://{auth_addr}/auth"))
                .unwrap()
                .timeout(Duration::from_secs(5))
                .listen_tls(
                    "127.0.0.1:0",
                    MailProtocol::Smtp,
                    xorevia_mail::Starttls::Only,
                    server_tls(&fixtures),
                )
                .unwrap(),
        )
        .await;

        let tcp = TcpStream::connect(addr).await.unwrap();
        let mut client = Client::new(tcp);
        assert_eq!(client.line().await, "220 localhost ESMTP");

        client.send("EHLO client").await;
        let mut caps = Vec::new();
        loop {
            let line = client.line().await;
            let last = !line.starts_with("250-");
            caps.push(line);
            if last {
                break;
            }
        }
        assert!(caps.iter().any(|c| c.contains("STARTTLS")), "{caps:?}");
        assert!(
            !caps.iter().any(|c| c.contains("AUTH")),
            "starttls only 明文阶段不应宣告 AUTH: {caps:?}"
        );

        client
            .send(&format!("AUTH PLAIN {}", b64_plain("alice", "s3cret")))
            .await;
        assert_eq!(
            client.line().await,
            "530 5.7.0 Must issue a STARTTLS command first"
        );

        client.send("STARTTLS").await;
        assert_eq!(client.line().await, "220 2.0.0 Ready to start TLS");

        let tcp = client.reader.into_inner();
        let connector = client_connector(&fixtures.cert_pem);
        let tls = connector
            .connect(
                rustls::pki_types::ServerName::try_from("localhost").unwrap(),
                tcp,
            )
            .await
            .expect("STARTTLS 握手失败");
        let mut client = Client::new(tls);

        client.send("EHLO client").await;
        let mut caps = Vec::new();
        loop {
            let line = client.line().await;
            let last = !line.starts_with("250-");
            caps.push(line);
            if last {
                break;
            }
        }
        assert!(
            caps.iter().any(|c| c.contains("AUTH PLAIN LOGIN")),
            "TLS 建立后应宣告 AUTH: {caps:?}"
        );
        assert!(!caps.iter().any(|c| c.contains("STARTTLS")), "{caps:?}");

        client
            .send(&format!("AUTH PLAIN {}", b64_plain("alice", "s3cret")))
            .await;
        assert_eq!(client.line().await, "235 2.7.0 Authentication successful");
        client.send("QUIT").await;
        assert_eq!(client.line().await, "221 Bye");

        let auth_head = auth_rec.lock().unwrap()[0].clone();
        assert!(auth_head.contains("Auth-SSL: on"), "{auth_head}");
        let upstream = up_rec.lock().unwrap().clone();
        assert!(
            upstream
                .iter()
                .any(|l| l == &format!("AUTH PLAIN {}", b64_plain("alice", "s3cret"))),
            "{upstream:?}"
        );

        drop(shutdown);
        service_task.await.unwrap();
        up_task.abort();
        auth_task.abort();
    }

    #[cfg(feature = "pop3")]
    #[tokio::test]
    async fn pop3_stls_upgrades_connection() {
        let Some(fixtures) = fixtures() else {
            eprintln!("openssl unavailable; skipping POP3 STLS e2e");
            return;
        };
        let up_rec = recorded();
        let (up_addr, up_task) = spawn_pop3_upstream(up_rec).await;
        let auth_rec = recorded();
        let (auth_addr, auth_task) = spawn_auth(auth_ok(up_addr), auth_rec.clone()).await;

        let (addr, shutdown, service_task) = start(
            MailServer::new()
                .auth_http(&format!("http://{auth_addr}/auth"))
                .unwrap()
                .timeout(Duration::from_secs(5))
                .listen_tls(
                    "127.0.0.1:0",
                    MailProtocol::Pop3,
                    xorevia_mail::Starttls::On,
                    server_tls(&fixtures),
                )
                .unwrap(),
        )
        .await;

        let tcp = TcpStream::connect(addr).await.unwrap();
        let mut client = Client::new(tcp);
        assert_eq!(client.line().await, "+OK localhost POP3 ready");

        client.send("STLS").await;
        assert_eq!(client.line().await, "+OK Begin TLS negotiation now");

        let tcp = client.reader.into_inner();
        let connector = client_connector(&fixtures.cert_pem);
        let tls = connector
            .connect(
                rustls::pki_types::ServerName::try_from("localhost").unwrap(),
                tcp,
            )
            .await
            .expect("STLS 握手失败");
        let mut client = Client::new(tls);

        client.send("USER alice").await;
        assert_eq!(client.line().await, "+OK");
        client.send("PASS s3cret").await;
        assert_eq!(client.line().await, "+OK mailbox ready");
        client.send("QUIT").await;
        assert_eq!(client.line().await, "+OK Bye");

        let auth_head = auth_rec.lock().unwrap()[0].clone();
        assert!(auth_head.contains("Auth-SSL: on"), "{auth_head}");

        drop(shutdown);
        service_task.await.unwrap();
        up_task.abort();
        auth_task.abort();
    }
}
