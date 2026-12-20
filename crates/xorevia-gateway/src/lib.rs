//! # xorevia-gateway —— SCGI / uWSGI 协议网关
//!
//! 两个协议共享同一套连接、CGI 变量、HTTP 响应解析与体积上限；差异只在
//! 请求编码：
//!
//! - `scgi`：`<len>:name\0value\0...,<body>`
//! - `uwsgi`：`modifier1/modifier2/u16-len` + NUL 分隔变量 + 报体
//!
//! 安全边界与 `xorevia-proxy` 一致：逐跳头不进入 CGI 环境，客户端伪造的
//! `X-Forwarded-For` 在不可信链路上被覆盖，响应同时声明 CL 与 TE 直接 502。
//! 当前只支持 `Body::{Empty, Fixed}` 上行；文件/流式请求体明确 501，绝不截断后假装成功。

#![cfg(any(
    feature = "scgi",
    feature = "uwsgi",
    feature = "fastcgi",
    feature = "memcached"
))]
#![cfg_attr(
    all(
        feature = "memcached",
        not(any(feature = "scgi", feature = "uwsgi", feature = "fastcgi"))
    ),
    allow(dead_code, unused_variables)
)]

use std::collections::HashSet;
use std::fmt;
use std::time::Duration;

use xorevia_core::context::PeerInfo;
use xorevia_core::http::headers::KnownHeader;
use xorevia_core::http::parser::ParserLimits;
#[cfg(any(feature = "scgi", feature = "uwsgi", feature = "fastcgi"))]
use xorevia_core::http::parser::{Scan, scan_head};
use xorevia_core::http::{Body, Request, Response, Version};
use xorevia_core::util::addr::split_authority;
use xorevia_middleware::Next;
use xorevia_proxy::ProxyError;
use xorevia_proxy::codec::parse_response_head;
#[cfg(any(feature = "scgi", feature = "uwsgi", feature = "fastcgi"))]
use xorevia_proxy::codec::{
    BodyFraming, ChunkProgress, plan_response_body, read_chunked,
};
use xorevia_proxy::headers::{ForwardContext, prepare_outbound, sanitize_upstream_response};
use tokio::io::AsyncWriteExt;
#[cfg(any(feature = "scgi", feature = "uwsgi", feature = "fastcgi"))]
use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;

#[cfg(feature = "fastcgi")]
pub mod fastcgi;
#[cfg(feature = "memcached")]
pub mod memcached;
#[cfg(feature = "scgi")]
pub mod scgi;
#[cfg(feature = "uwsgi")]
pub mod uwsgi;

/// 网关策略。
#[derive(Clone, Debug)]
pub struct GatewayPolicy {
    pub connect_timeout: Duration,
    pub read_timeout: Duration,
    pub write_timeout: Duration,
    pub max_response_bytes: usize,
    pub head_limits: ParserLimits,
    /// 传给 CGI 的稳定服务器名；不默认采信客户端 Host（防 Host 头注入）。
    pub server_name: Option<String>,
    /// 传给 CGI 的稳定服务器端口。
    pub server_port: Option<u16>,
}

impl Default for GatewayPolicy {
    fn default() -> GatewayPolicy {
        GatewayPolicy {
            connect_timeout: Duration::from_millis(800),
            read_timeout: Duration::from_secs(10),
            write_timeout: Duration::from_secs(10),
            max_response_bytes: 8 * 1024 * 1024,
            head_limits: ParserLimits::default(),
            server_name: None,
            server_port: None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Protocol {
    #[cfg(feature = "scgi")]
    Scgi,
    #[cfg(feature = "uwsgi")]
    Uwsgi,
    #[cfg(feature = "fastcgi")]
    Fastcgi,
    #[cfg(feature = "memcached")]
    #[allow(dead_code)]
    Memcached,
}

#[derive(Clone)]
struct Gateway {
    host: String,
    port: u16,
    display: String,
    prefix: Option<String>,
    policy: GatewayPolicy,
}

impl fmt::Debug for Gateway {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Gateway")
            .field("display", &self.display)
            .field("prefix", &self.prefix)
            .field("policy", &self.policy)
            .finish()
    }
}

impl Gateway {
    fn new(target: &str) -> Result<Gateway, ProxyError> {
        let authority = split_authority(target).ok_or_else(|| {
            ProxyError::BadOrigin(format!("网关地址 {target:?} 非法，需要 host:port"))
        })?;
        let port = authority
            .port
            .ok_or_else(|| ProxyError::BadOrigin(format!("网关地址 {target:?} 缺少端口")))?;
        Ok(Gateway {
            host: authority.host.to_string(),
            port,
            display: target.to_string(),
            prefix: None,
            policy: GatewayPolicy::default(),
        })
    }

    fn prefix(mut self, prefix: &str) -> Result<Gateway, ProxyError> {
        if !prefix.starts_with('/') || prefix.contains('?') || prefix.contains('#') {
            return Err(ProxyError::BadOrigin(format!("网关前缀 {prefix:?} 非法")));
        }
        self.prefix = Some(prefix.trim_end_matches('/').to_string());
        Ok(self)
    }

    fn policy(mut self, policy: GatewayPolicy) -> Gateway {
        self.policy = policy;
        self
    }

    async fn forward(&self, protocol: Protocol, req: Request) -> Result<Response, ProxyError> {
        #[cfg(feature = "memcached")]
        if matches!(protocol, Protocol::Memcached) {
            return Err(ProxyError::Unsupported(
                "memcached 不走 CGI 响应通道".into(),
            ));
        }
        let body = match req.body() {
            Body::Empty => Vec::new(),
            Body::Fixed(bytes) => bytes.to_vec(),
            Body::File(_) | Body::Stream { .. } => {
                return Err(ProxyError::Unsupported(
                    "SCGI/uWSGI 的文件/流式请求体上行尚未实现".into(),
                ));
            }
        };
        let vars = cgi_vars(&req, body.len(), &self.policy)?;
        let packet = match protocol {
            #[cfg(feature = "scgi")]
            Protocol::Scgi => encode_scgi(&vars, &body),
            #[cfg(feature = "uwsgi")]
            Protocol::Uwsgi => encode_uwsgi(&vars, &body)?,
            #[cfg(feature = "fastcgi")]
            Protocol::Fastcgi => encode_fastcgi(&vars, &body),
            #[cfg(feature = "memcached")]
            Protocol::Memcached => Vec::new(),
        };

        let future = TcpStream::connect((self.host.as_str(), self.port));
        let mut sock = tokio::time::timeout(self.policy.connect_timeout, future)
            .await
            .map_err(|_| ProxyError::Timeout(format!("连接网关 {} 超时", self.display)))?
            .map_err(|e| ProxyError::Connect(format!("连接网关 {} 失败: {e}", self.display)))?;

        tokio::time::timeout(self.policy.write_timeout, sock.write_all(&packet))
            .await
            .map_err(|_| ProxyError::Timeout(format!("写入网关 {} 超时", self.display)))?
            .map_err(|e| ProxyError::Connect(format!("写入网关 {} 失败: {e}", self.display)))?;

        match protocol {
            #[cfg(feature = "fastcgi")]
            Protocol::Fastcgi => {
                let stdout = read_fastcgi_stdout(&mut sock, &self.policy).await?;
                response_from_bytes(
                    stdout,
                    &self.policy,
                    req.method() == &xorevia_core::http::Method::Head,
                )
            }
            #[cfg(feature = "memcached")]
            Protocol::Memcached => Ok(Response::builder()
                .status(xorevia_core::http::StatusCode::INTERNAL_SERVER_ERROR)
                .finish()),
            #[cfg(any(feature = "scgi", feature = "uwsgi"))]
            #[cfg(not(feature = "fastcgi"))]
            _ => {
                read_http_response(
                    &mut sock,
                    &self.policy,
                    req.method() == &xorevia_core::http::Method::Head,
                )
                .await
            }
            #[cfg(all(feature = "fastcgi", any(feature = "scgi", feature = "uwsgi")))]
            _ => {
                read_http_response(
                    &mut sock,
                    &self.policy,
                    req.method() == &xorevia_core::http::Method::Head,
                )
                .await
            }
        }
    }
}

fn cgi_vars(
    req: &Request,
    body_len: usize,
    policy: &GatewayPolicy,
) -> Result<Vec<(String, Vec<u8>)>, ProxyError> {
    let peer = req.extensions().get::<PeerInfo>();
    // CGI 的 HTTPS / SERVER_PORT 必须与出站 XFP 同源：TLS 终止型 LB + RealIp 的
    // 链路上本机是明文，但 is_secure() 仍认可信代理声明的 XFP: https。只看
    // TlsEstablished 会让 PHP/WSGI 拿不到 HTTPS=on、拿到 SERVER_PORT=80，
    // 继续生成 http:// 链接和非 Secure cookie（C-171 在 gateway 路径的残留）。
    let secure = req.is_secure();
    let host = req.host().unwrap_or_default();
    let server_name = policy.server_name.as_deref().unwrap_or("localhost");
    let server_port = policy.server_port.unwrap_or(if secure { 443 } else { 80 });
    let cleaned = prepare_outbound(
        req.headers(),
        &ForwardContext {
            peer,
            // CGI 变量 $scheme 与出站 XFP 同源：含可信代理链的 XFP: https
            // （RealIp 还原后 TrustedProxyHop 仍在），不能只看本机 TLS。
            secure: req.is_secure(),
            origin_authority: host,
            preserve_host: true,
            via: None,
            keepalive: true,
            // CGI 网关只走 HTTP/1.x 语义的头清理；它自己的 packet 与请求行与此无关
            http11: true,
        },
    );

    let mut vars = vec![
        (
            "REQUEST_METHOD".into(),
            req.method().as_str().as_bytes().to_vec(),
        ),
        (
            "REQUEST_URI".into(),
            req.uri().path_and_query().into_bytes(),
        ),
        (
            "QUERY_STRING".into(),
            req.uri().query().unwrap_or("").as_bytes().to_vec(),
        ),
        (
            "SERVER_PROTOCOL".into(),
            format!("{:?}", req.version()).into_bytes(),
        ),
        ("SERVER_NAME".into(), server_name.as_bytes().to_vec()),
        ("SERVER_PORT".into(), server_port.to_string().into_bytes()),
        (
            "PATH_INFO".into(),
            req.uri().decoded_path().as_bytes().to_vec(),
        ),
        ("CONTENT_LENGTH".into(), body_len.to_string().into_bytes()),
        ("SCGI".into(), b"1".to_vec()),
    ];
    if let Some(peer) = peer {
        vars.push((
            "REMOTE_ADDR".into(),
            xorevia_core::util::addr::normalize_mapped(peer.addr.ip())
                .to_string()
                .into_bytes(),
        ));
        vars.push((
            "REMOTE_PORT".into(),
            peer.addr.port().to_string().into_bytes(),
        ));
    }
    if secure {
        vars.push(("HTTPS".into(), b"on".to_vec()));
    }
    let mut seen = HashSet::new();
    for (name, value) in cleaned.iter() {
        let lower = name.as_str().to_ascii_lowercase();
        // httpoxy：`Proxy:` 头绝不能被映射成 CGI 的 `HTTP_PROXY`。
        if lower == "proxy" || lower == "http_proxy" {
            continue;
        }
        if lower == "content-length" || lower == "content-type" {
            continue;
        }
        // CGI 用下划线替换连字符。若输入头本身带下划线，X_Forwarded_For 与
        // X-Forwarded-For 会落到同一个 HTTP_X_FORWARDED_FOR，形成代理身份碰撞。
        if lower.contains('_') {
            return Err(ProxyError::BadResponse(format!(
                "CGI 请求头 {lower} 含下划线，拒绝编码"
            )));
        }
        let key = format!("HTTP_{}", lower.replace('-', "_").to_ascii_uppercase());
        // 重复头与规范化碰撞统一 first-wins：后出现的同名头不得覆盖前面
        // 已经建立的 CGI 变量，避免不同代理层对重复头取值顺序产生分歧。
        if !seen.insert(key.clone()) {
            continue;
        }
        vars.push((key, value.to_vec()));
    }
    if let Some(value) = cleaned.get(KnownHeader::ContentType) {
        vars.push(("CONTENT_TYPE".into(), value.to_vec()));
    }
    if vars
        .iter()
        .any(|(name, value)| name.as_bytes().contains(&0) || value.contains(&0))
    {
        return Err(ProxyError::BadResponse(
            "CGI 环境变量含 NUL，拒绝编码".into(),
        ));
    }
    Ok(vars)
}

#[cfg(feature = "scgi")]
fn encode_scgi(vars: &[(String, Vec<u8>)], body: &[u8]) -> Vec<u8> {
    let mut env = Vec::new();
    for (name, value) in vars {
        env.extend_from_slice(name.as_bytes());
        env.push(0);
        env.extend_from_slice(value);
        env.push(0);
    }
    let mut out = env.len().to_string().into_bytes();
    out.push(b':');
    out.extend_from_slice(&env);
    out.push(b',');
    out.extend_from_slice(body);
    out
}

#[cfg(feature = "uwsgi")]
fn encode_uwsgi(vars: &[(String, Vec<u8>)], body: &[u8]) -> Result<Vec<u8>, ProxyError> {
    let mut env = Vec::new();
    for (name, value) in vars {
        env.extend_from_slice(name.as_bytes());
        env.push(0);
        env.extend_from_slice(value);
        env.push(0);
    }
    // 包头长度字段是 u16：超出必须明确报错——`unwrap_or(u16::MAX)` 的截断
    // 会把 env 尾部连同报体一起变成 uWSGI 端的"新协议内容"（变量可被覆盖）
    let len = u16::try_from(env.len()).map_err(|_| {
        ProxyError::BadOrigin("uWSGI env 编码总长超过 65535 字节（u16 包头上限）".into())
    })?;
    let mut out = Vec::with_capacity(4 + env.len() + body.len());
    out.extend_from_slice(&[0, 0]); // modifier1=0 (WSGI request), modifier2=0
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&env);
    out.extend_from_slice(body);
    Ok(out)
}

#[cfg(feature = "fastcgi")]
fn encode_fastcgi(vars: &[(String, Vec<u8>)], body: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&fastcgi_record(1, &[1, 0, 0, 0, 0, 0, 0, 0]));

    let mut params = Vec::new();
    for (name, value) in vars {
        fastcgi_len(&mut params, name.len());
        fastcgi_len(&mut params, value.len());
        params.extend_from_slice(name.as_bytes());
        params.extend_from_slice(value);
    }
    for chunk in params.chunks(0xffff) {
        out.extend_from_slice(&fastcgi_record(4, chunk));
    }
    out.extend_from_slice(&fastcgi_record(4, &[]));

    for chunk in body.chunks(0xffff) {
        out.extend_from_slice(&fastcgi_record(5, chunk));
    }
    out.extend_from_slice(&fastcgi_record(5, &[]));
    out
}

#[cfg(feature = "fastcgi")]
fn fastcgi_len(dst: &mut Vec<u8>, len: usize) {
    if len < 128 {
        dst.push(len as u8);
    } else {
        dst.extend_from_slice(&(0x8000_0000u32 | len as u32).to_be_bytes());
    }
}

#[cfg(feature = "fastcgi")]
fn fastcgi_record(kind: u8, content: &[u8]) -> Vec<u8> {
    let padding = (8 - content.len() % 8) % 8;
    let mut out = Vec::with_capacity(8 + content.len() + padding);
    out.push(1);
    out.push(kind);
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&(content.len() as u16).to_be_bytes());
    out.push(padding as u8);
    out.push(0);
    out.extend_from_slice(content);
    out.resize(out.len() + padding, 0);
    out
}

#[cfg(any(feature = "scgi", feature = "uwsgi"))]
async fn read_http_response(
    sock: &mut TcpStream,
    policy: &GatewayPolicy,
    is_head: bool,
) -> Result<Response, ProxyError> {
    let mut buf = Vec::with_capacity(8 * 1024);
    let head_len = loop {
        match scan_head(&buf, &policy.head_limits) {
            Scan::Found { head_len } => break head_len,
            Scan::Malformed => {
                return Err(ProxyError::BadResponse("网关响应头部行结束非法".into()));
            }
            Scan::TooLarge => {
                return Err(ProxyError::TooLarge("网关响应头部超出上限".into()));
            }
            Scan::Incomplete => {}
        }
        if !fill(sock, &mut buf, policy.read_timeout).await? {
            return Err(ProxyError::BadResponse("网关在响应头完成前关闭连接".into()));
        }
    };
    let head = parse_gateway_head(&buf[..head_len], &policy.head_limits, head_len)?;
    let framing = plan_response_body(&head, is_head)?;
    let data = read_body(sock, &mut buf, framing, head.head_len, policy).await?;
    Ok(build_response(head, data, is_head))
}

fn build_response(head: xorevia_proxy::codec::ResponseHead, data: Vec<u8>, is_head: bool) -> Response {
    let mut headers = sanitize_upstream_response(&head.headers);
    if is_head && let Some(n) = head.headers.content_length() {
        headers.insert(KnownHeader::ContentLength, n);
    }
    let mut builder = Response::builder()
        .status(head.status())
        .version(Version::Http11);
    for (name, value) in headers.iter() {
        builder = builder.header(name.clone(), value.to_vec());
    }
    builder.body(Body::fixed(data))
}

/// FastCGI stdout → `Response`：只有 fastcgi 分支调用（其余协议不走报体解码），
/// 不加 cfg 门的话 `scgi,uwsgi` 组合会报 dead_code
#[cfg(feature = "fastcgi")]
fn response_from_bytes(
    bytes: Vec<u8>,
    policy: &GatewayPolicy,
    is_head: bool,
) -> Result<Response, ProxyError> {
    let head_len = match scan_head(&bytes, &policy.head_limits) {
        Scan::Found { head_len } => head_len,
        Scan::Malformed => {
            return Err(ProxyError::BadResponse(
                "FastCGI stdout 头部行结束非法".into(),
            ));
        }
        Scan::TooLarge => {
            return Err(ProxyError::TooLarge("FastCGI stdout 头部超出上限".into()));
        }
        Scan::Incomplete => {
            return Err(ProxyError::BadResponse(
                "FastCGI stdout 在响应头完成前结束".into(),
            ));
        }
    };
    let head = parse_gateway_head(&bytes[..head_len], &policy.head_limits, head_len)?;
    let data = match plan_response_body(&head, is_head)? {
        BodyFraming::None => Vec::new(),
        BodyFraming::Length(n) => {
            let n = n as usize;
            if n > policy.max_response_bytes {
                return Err(ProxyError::TooLarge("FastCGI 报体超过上限".into()));
            }
            bytes
                .get(head_len..head_len + n)
                .ok_or_else(|| ProxyError::BadResponse("FastCGI 报体被截断".into()))?
                .to_vec()
        }
        BodyFraming::Chunked => {
            let mut at = head_len;
            let mut out = Vec::new();
            match read_chunked(&bytes, &mut at, &mut out, policy.max_response_bytes)? {
                ChunkProgress::Done => out,
                ChunkProgress::Need => {
                    return Err(ProxyError::BadResponse("FastCGI chunked 报体未终止".into()));
                }
            }
        }
        BodyFraming::CloseDelimited => {
            let body = bytes.get(head_len..).unwrap_or_default();
            if body.len() > policy.max_response_bytes {
                return Err(ProxyError::TooLarge("FastCGI 报体超过上限".into()));
            }
            body.to_vec()
        }
    };
    Ok(build_response(head, data, is_head))
}

#[cfg(feature = "fastcgi")]
async fn read_fastcgi_stdout(
    sock: &mut TcpStream,
    policy: &GatewayPolicy,
) -> Result<Vec<u8>, ProxyError> {
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    // 恶意/异常上游可一直发"未知 kind、len=0"的记录：stdout/stderr 都不增长
    // （绕开字节上限）、又无 END_REQUEST（不退循环）、且持续有数据到达使
    // 逐次 read_timeout 永不触发。记录条数只是第二道闸；主闸必须是覆盖
    // 整段读取的累计 deadline，否则 4096 × read_timeout 可把请求钉住数小时。
    // 正常请求记录数远小于此（stdout 按 8MB / 单记录 64KB 算约 128 条）。
    const MAX_FASTCGI_RECORDS: usize = 4096;
    let deadline = tokio::time::Instant::now() + policy.read_timeout;
    let mut records = 0usize;
    loop {
        if records >= MAX_FASTCGI_RECORDS {
            return Err(ProxyError::BadResponse("FastCGI 响应记录数超过上限".into()));
        }
        records += 1;
        let mut header = [0u8; 8];
        read_exact_timeout(sock, &mut header, deadline).await?;
        if header[0] != 1 {
            return Err(ProxyError::BadResponse("FastCGI 版本不是 1".into()));
        }
        let kind = header[1];
        let request_id = u16::from_be_bytes([header[2], header[3]]);
        let len = u16::from_be_bytes([header[4], header[5]]) as usize;
        let padding = header[6] as usize;
        if request_id != 1 {
            return Err(ProxyError::BadResponse(format!(
                "FastCGI 响应 request id {request_id} 与请求 1 不匹配"
            )));
        }
        let mut content = vec![0u8; len];
        read_exact_timeout(sock, &mut content, deadline).await?;
        if padding > 0 {
            let mut skip = vec![0u8; padding];
            read_exact_timeout(sock, &mut skip, deadline).await?;
        }
        match kind {
            6 => {
                if stdout.len() + len > policy.max_response_bytes {
                    return Err(ProxyError::TooLarge("FastCGI stdout 超过上限".into()));
                }
                stdout.extend_from_slice(&content);
            }
            7 => {
                if stderr.len() < 64 * 1024 {
                    stderr.extend_from_slice(&content);
                }
            }
            3 => {
                if content.len() < 8 {
                    return Err(ProxyError::BadResponse(
                        "FastCGI END_REQUEST 记录过短".into(),
                    ));
                }
                let protocol_status = content[4];
                if protocol_status != 0 {
                    return Err(ProxyError::BadResponse(format!(
                        "FastCGI protocol_status={protocol_status}, stderr={:?}",
                        String::from_utf8_lossy(&stderr)
                    )));
                }
                return Ok(stdout);
            }
            _ => {}
        }
    }
}

#[cfg(feature = "fastcgi")]
async fn read_exact_timeout(
    sock: &mut TcpStream,
    buf: &mut [u8],
    deadline: tokio::time::Instant,
) -> Result<(), ProxyError> {
    tokio::time::timeout_at(deadline, sock.read_exact(buf))
        .await
        .map_err(|_| ProxyError::Timeout("读取 FastCGI 响应超时".into()))?
        .map(|_| ())
        .map_err(|e| ProxyError::BadResponse(format!("FastCGI 响应被截断: {e}")))
}

fn parse_gateway_head(
    raw: &[u8],
    limits: &ParserLimits,
    original_head_len: usize,
) -> Result<xorevia_proxy::codec::ResponseHead, ProxyError> {
    if raw.starts_with(b"HTTP/") {
        return parse_response_head(raw, limits);
    }

    let mut status = "200 OK".to_string();
    let mut headers = Vec::new();
    for line in raw.split(|b| *b == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.is_empty() {
            break;
        }
        if line.len() >= 7 && line[..7].eq_ignore_ascii_case(b"status:") {
            status = String::from_utf8_lossy(&line[7..]).trim().to_string();
            if status.len() < 3 || !status.as_bytes()[..3].iter().all(|b| b.is_ascii_digit()) {
                return Err(ProxyError::BadResponse(format!(
                    "网关 Status 头非法: {status:?}"
                )));
            }
            continue;
        }
        headers.push(line);
    }
    let mut synthetic = format!("HTTP/1.1 {status}\r\n").into_bytes();
    for line in headers {
        synthetic.extend_from_slice(line);
        synthetic.extend_from_slice(b"\r\n");
    }
    synthetic.extend_from_slice(b"\r\n");
    let mut parsed = parse_response_head(&synthetic, limits)?;
    parsed.head_len = original_head_len;
    Ok(parsed)
}

#[cfg(any(feature = "scgi", feature = "uwsgi"))]
async fn read_body(
    sock: &mut TcpStream,
    buf: &mut Vec<u8>,
    framing: BodyFraming,
    head_len: usize,
    policy: &GatewayPolicy,
) -> Result<Vec<u8>, ProxyError> {
    let max = policy.max_response_bytes;
    match framing {
        BodyFraming::None => Ok(Vec::new()),
        BodyFraming::Length(n) => {
            let n = n as usize;
            if n > max {
                return Err(ProxyError::TooLarge(format!(
                    "网关声明报体 {n} 字节，超过上限 {max}"
                )));
            }
            while buf.len() < head_len + n {
                if !fill(sock, buf, policy.read_timeout).await? {
                    return Err(ProxyError::BadResponse("网关报体被截断".into()));
                }
            }
            Ok(buf[head_len..head_len + n].to_vec())
        }
        BodyFraming::Chunked => {
            let mut at = head_len;
            let mut out = Vec::new();
            loop {
                match read_chunked(buf, &mut at, &mut out, max)? {
                    ChunkProgress::Done => return Ok(out),
                    ChunkProgress::Need => {
                        if !fill(sock, buf, policy.read_timeout).await? {
                            return Err(ProxyError::BadResponse(
                                "网关 chunked 报体在终止块前关闭".into(),
                            ));
                        }
                    }
                }
            }
        }
        BodyFraming::CloseDelimited => loop {
            if buf.len().saturating_sub(head_len) > max {
                return Err(ProxyError::TooLarge("网关短连接报体超过上限".into()));
            }
            if !fill(sock, buf, policy.read_timeout).await? {
                return Ok(buf[head_len..].to_vec());
            }
        },
    }
}

#[cfg(any(feature = "scgi", feature = "uwsgi"))]
async fn fill(
    sock: &mut TcpStream,
    buf: &mut Vec<u8>,
    timeout: Duration,
) -> Result<bool, ProxyError> {
    let mut chunk = [0u8; 16 * 1024];
    let n = tokio::time::timeout(timeout, sock.read(&mut chunk))
        .await
        .map_err(|_| ProxyError::Timeout("读取网关响应超时".into()))?
        .map_err(|e| ProxyError::Connect(format!("读取网关响应失败: {e}")))?;
    if n == 0 {
        return Ok(false);
    }
    buf.extend_from_slice(&chunk[..n]);
    Ok(true)
}

fn path_matches_prefix(path: &str, prefix: &str) -> bool {
    if prefix.is_empty() || prefix == "/" {
        return true;
    }
    path.strip_prefix(prefix)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

async fn dispatch<S>(
    gateway: &Gateway,
    protocol: Protocol,
    req: Request,
    next: Next<'_, S>,
) -> Response
where
    S: Clone + Send + Sync + 'static,
{
    if let Some(prefix) = gateway.prefix.as_deref() {
        let path = req.uri().decoded_path();
        if !path_matches_prefix(&path, prefix) {
            return next.run(req).await;
        }
    }
    match gateway.forward(protocol, req).await {
        Ok(resp) => resp,
        Err(e) => xorevia_core::http::response::IntoResponse::into_response(
            xorevia_core::error::AppError::from(e),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "scgi")]
    #[test]
    fn scgi_wire_shape_has_netstring_and_body() {
        let vars = vec![("SCGI".into(), b"1".to_vec())];
        let wire = encode_scgi(&vars, b"body");
        let mut expected = b"7:SCGI\0".to_vec();
        expected.extend_from_slice(b"1\0,body");
        assert_eq!(wire, expected);
    }

    #[cfg(feature = "uwsgi")]
    #[test]
    fn uwsgi_header_is_modifier_and_little_endian_length() {
        let wire =
            encode_uwsgi(&[("A".into(), b"B".to_vec())], b"x").expect("正常 env 应当编码成功");
        assert_eq!(&wire[..2], &[0, 0]);
        assert_eq!(u16::from_le_bytes([wire[2], wire[3]]) as usize, 4);
        assert_eq!(&wire[4..8], b"A\0B\0");
        assert_eq!(&wire[8..], b"x");
    }

    #[cfg(feature = "uwsgi")]
    #[test]
    fn oversized_uwsgi_env_errors_instead_of_truncating() {
        // 长度字段只有 u16：截断会把 env 尾部连同报体变成 uWSGI 端的"协议内容"
        let big = ("BIG".to_string(), vec![b'x'; 70_000]);
        assert!(
            encode_uwsgi(&[big], b"").is_err(),
            "env 超 u16 必须报错而不是声明 65535 后继续写"
        );
    }

    #[cfg(feature = "fastcgi")]
    #[test]
    fn fastcgi_wire_starts_with_begin_params_and_stdin() {
        let wire = encode_fastcgi(&[("REQUEST_METHOD".into(), b"GET".to_vec())], b"body");
        assert_eq!(wire[0], 1, "version");
        assert_eq!(wire[1], 1, "BEGIN_REQUEST");
        assert!(wire.windows(8).any(|w| w[0] == 1 && w[1] == 4));
        assert!(wire.windows(8).any(|w| w[0] == 1 && w[1] == 5));
    }

    #[test]
    fn prefix_matching_is_segment_bounded() {
        assert!(path_matches_prefix("/app", "/app"));
        assert!(path_matches_prefix("/app/x", "/app"));
        assert!(!path_matches_prefix("/application", "/app"));
    }

    #[test]
    fn proxy_header_never_becomes_http_proxy() {
        let mut req = Request::get("/app");
        req.headers_mut().insert("proxy", "http://attacker.invalid");
        let vars = cgi_vars(&req, 0, &GatewayPolicy::default()).expect("CGI vars");
        assert!(
            vars.iter().all(|(name, _)| name != "HTTP_PROXY"),
            "httpoxy 防护：Proxy 头不得映射为 HTTP_PROXY"
        );
    }

    #[test]
    fn nul_in_header_is_rejected_before_wire_encoding() {
        let mut req = Request::get("/app");
        req.headers_mut().insert("x-bad", &b"a\0b"[..]);
        assert!(matches!(
            cgi_vars(&req, 0, &GatewayPolicy::default()),
            Err(ProxyError::BadResponse(_))
        ));
    }

    #[test]
    fn host_header_does_not_become_server_name() {
        let mut req = Request::get("/app");
        req.headers_mut().insert("host", "attacker.invalid:9999");
        let vars = cgi_vars(&req, 0, &GatewayPolicy::default()).expect("CGI vars");
        let value = |key: &str| {
            vars.iter()
                .find(|(name, _)| name == key)
                .map(|(_, value)| String::from_utf8_lossy(value).into_owned())
                .unwrap()
        };
        assert_eq!(value("SERVER_NAME"), "localhost");
        assert_eq!(value("SERVER_PORT"), "80");
        assert_eq!(value("HTTP_HOST"), "attacker.invalid:9999");
    }

    /// C-171 在 gateway 路径的残留：TLS 终止型 LB + RealIp 场景下本机是明文，
    /// 但可信代理声明 XFP: https，CGI 的 HTTPS/SERVER_PORT 必须与出站 XFP 同源。
    #[test]
    fn trusted_proxy_https_declaration_sets_cgi_https_and_port() {
        use xorevia_core::context::TrustedProxyHop;
        let mut req = Request::get("/app");
        req.headers_mut().insert("x-forwarded-proto", "https");
        req.extensions_mut().insert(TrustedProxyHop);
        let vars = cgi_vars(&req, 0, &GatewayPolicy::default()).expect("CGI vars");
        let value = |key: &str| {
            vars.iter()
                .find(|(name, _)| name == key)
                .map(|(_, v)| String::from_utf8_lossy(v).into_owned())
        };
        assert_eq!(value("HTTPS").as_deref(), Some("on"), "可信 XFP:https 必须下发 HTTPS=on");
        assert_eq!(value("SERVER_PORT").as_deref(), Some("443"));
        assert_eq!(value("HTTP_X_FORWARDED_PROTO").as_deref(), Some("https"));

        // 客户端自称 XFP: https 但没有任何信任标记 → 不算数
        let mut spoofed = Request::get("/app");
        spoofed.headers_mut().insert("x-forwarded-proto", "https");
        let vars = cgi_vars(&spoofed, 0, &GatewayPolicy::default()).expect("CGI vars");
        assert!(
            vars.iter().all(|(name, _)| name != "HTTPS"),
            "不可信的 XFP 不得变成 HTTPS=on"
        );
        assert_eq!(
            vars.iter()
                .find(|(name, _)| name == "SERVER_PORT")
                .map(|(_, v)| String::from_utf8_lossy(v).into_owned())
                .as_deref(),
            Some("80")
        );
    }

    #[test]
    fn underscored_header_is_rejected_before_cgi_normalization() {
        let mut req = Request::get("/app");
        req.headers_mut().insert("X_Forwarded_For", "10.0.0.1");
        assert!(matches!(
            cgi_vars(&req, 0, &GatewayPolicy::default()),
            Err(ProxyError::BadResponse(msg)) if msg.contains("下划线")
        ));
    }

    #[test]
    fn duplicate_normalized_cgi_key_is_first_wins() {
        let mut req = Request::get("/app");
        req.headers_mut().append("x-audit", "first");
        req.headers_mut().append("x-audit", "second");
        let vars = cgi_vars(&req, 0, &GatewayPolicy::default()).expect("CGI vars");
        let values: Vec<_> = vars
            .iter()
            .filter(|(name, _)| name == "HTTP_X_AUDIT")
            .map(|(_, value)| value.as_slice())
            .collect();
        assert_eq!(values, vec![b"first".as_slice()], "重复 CGI 键必须保留首值");
    }

    #[test]
    fn cgi_style_response_head_maps_status_header() {
        let raw = b"Status: 201 Created\r\nContent-Type: text/plain\r\n\r\n";
        let head = parse_gateway_head(raw, &ParserLimits::default(), raw.len()).unwrap();
        assert_eq!(head.code, 201);
        assert_eq!(
            head.headers.get("content-type"),
            Some(b"text/plain".as_slice())
        );
        assert_eq!(head.head_len, raw.len());
    }
}

#[cfg(test)]
mod gateway_tests {
    use super::*;
    #[cfg(feature = "scgi")]
    use std::sync::Arc;
    #[cfg(any(feature = "scgi", feature = "uwsgi", feature = "fastcgi"))]
    use xorevia_core::http::StatusCode;
    use xorevia_middleware::Endpoint;

    struct Reached;

    impl Endpoint<()> for Reached {
        fn call<'a>(
            &'a self,
            _req: Request,
            _state: &'a (),
        ) -> xorevia_core::context::BoxFuture<'a, Response> {
            std::boxed::Box::pin(async { Response::text("inner") })
        }
    }

    #[cfg(any(feature = "scgi", feature = "uwsgi"))]
    async fn fake_upstream(
        expected: &'static [u8],
        response: &'static [u8],
    ) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind fake upstream");
        let addr = listener.local_addr().expect("addr");
        let join = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.expect("accept");
            let mut buf = [0u8; 8192];
            let n = sock.read(&mut buf).await.expect("read request");
            assert!(
                buf[..n]
                    .windows(expected.len())
                    .any(|window| window == expected),
                "请求里缺少协议标记: {:?}",
                String::from_utf8_lossy(&buf[..n])
            );
            sock.write_all(response).await.expect("write response");
        });
        (addr, join)
    }

    #[cfg(feature = "scgi")]
    #[tokio::test]
    async fn scgi_forwards_and_returns_upstream_response() {
        let (addr, join) =
            fake_upstream(b"REQUEST_METHOD\0GET\0", b"Content-Length: 2\r\n\r\nok").await;
        let layer = crate::scgi::Scgi::new(&addr.to_string())
            .unwrap()
            .prefix("/app")
            .unwrap()
            .layer::<()>();
        let chain = vec![layer];
        let resp = Next::new(&chain, &(), &Reached)
            .run(Request::get("/app/index"))
            .await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.body().content_length(), Some(2));
        join.await.unwrap();
    }

    #[cfg(feature = "uwsgi")]
    #[tokio::test]
    async fn uwsgi_forwards_and_returns_upstream_response() {
        let (addr, join) = fake_upstream(
            b"REQUEST_METHOD\0GET\0",
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
        )
        .await;
        let layer = crate::uwsgi::Uwsgi::new(&addr.to_string())
            .unwrap()
            .prefix("/app")
            .unwrap()
            .layer::<()>();
        let chain = vec![layer];
        let resp = Next::new(&chain, &(), &Reached)
            .run(Request::get("/app/index"))
            .await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.body().content_length(), Some(2));
        join.await.unwrap();
    }

    #[cfg(feature = "fastcgi")]
    #[tokio::test]
    async fn fastcgi_forwards_and_returns_upstream_response() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind fastcgi");
        let addr = listener.local_addr().expect("addr");
        let join = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.expect("accept");
            loop {
                let mut header = [0u8; 8];
                sock.read_exact(&mut header).await.expect("record head");
                let len = u16::from_be_bytes([header[4], header[5]]) as usize;
                let padding = header[6] as usize;
                let mut content = vec![0u8; len + padding];
                sock.read_exact(&mut content).await.expect("record body");
                if header[1] == 5 && len == 0 {
                    break;
                }
            }
            let mut response = fastcgi_record(6, b"Content-Length: 2\r\n\r\nok");
            response.extend_from_slice(&fastcgi_record(3, &[0, 0, 0, 0, 0, 0, 0, 0]));
            sock.write_all(&response).await.expect("response");
        });

        let layer = crate::fastcgi::Fastcgi::new(&addr.to_string())
            .unwrap()
            .prefix("/app")
            .unwrap()
            .layer::<()>();
        let chain = vec![layer];
        let resp = Next::new(&chain, &(), &Reached)
            .run(Request::get("/app/index"))
            .await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.body().content_length(), Some(2));
        join.await.unwrap();
    }

    #[cfg(feature = "scgi")]
    #[tokio::test]
    async fn scgi_upstream_sees_only_the_first_duplicate_header_value() {
        let wire = Arc::new(std::sync::Mutex::new(Vec::new()));
        let captured = wire.clone();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind fake upstream");
        let addr = listener.local_addr().unwrap();
        let join = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = Vec::new();
            let mut chunk = [0u8; 4096];
            loop {
                let n = sock.read(&mut chunk).await.unwrap();
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&chunk[..n]);
                if buf.windows(6).any(|w| w == b"HTTP_X") && buf.contains(&b',') {
                    break;
                }
            }
            captured.lock().unwrap().extend_from_slice(&buf);
            sock.write_all(b"Content-Length: 2\r\n\r\nok")
                .await
                .unwrap();
        });
        let mut req = Request::get("/app/index");
        req.headers_mut().append("x-audit", "first");
        req.headers_mut().append("x-audit", "second");
        let layer = crate::scgi::Scgi::new(&addr.to_string())
            .unwrap()
            .layer::<()>();
        let chain = vec![layer];
        let resp = Next::new(&chain, &(), &Reached).run(req).await;
        assert_eq!(resp.status(), StatusCode::OK);
        join.await.unwrap();

        let wire = wire.lock().unwrap();
        let colon = wire.iter().position(|b| *b == b':').unwrap();
        let declared: usize = std::str::from_utf8(&wire[..colon])
            .unwrap()
            .parse()
            .unwrap();
        let env = &wire[colon + 1..colon + 1 + declared];
        let fields: Vec<_> = env.split(|b| *b == 0).collect();
        let values: Vec<_> = fields
            .windows(2)
            .filter(|pair| pair[0] == b"HTTP_X_AUDIT")
            .map(|pair| pair[1])
            .collect();
        assert_eq!(values, vec![b"first".as_slice()], "线缆上只能出现一个首值");
    }

    #[cfg(feature = "scgi")]
    #[tokio::test]
    async fn gateway_prefix_miss_continues_inner_chain_without_dialing() {
        let layer = crate::scgi::Scgi::new("127.0.0.1:1")
            .unwrap()
            .prefix("/app")
            .unwrap()
            .layer::<()>();
        let chain = vec![layer];
        let resp = Next::new(&chain, &(), &Reached)
            .run(Request::get("/other"))
            .await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.body().content_length(), Some(5));
    }
}
