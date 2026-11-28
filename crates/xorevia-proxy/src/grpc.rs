//! `grpc_pass`：gRPC 反向代理（feature `grpc`）。
//!
//! nginx 的 `grpc_pass` 本质是"用 HTTP/2 客户端把请求打到上游"，与 `proxy_pass`
//! 共用连接、超时、错误映射这套骨架；本模块按同一口径实现：
//!
//! - **上游协议**：`grpc://host:port` → 明文 HTTP/2（h2c prior knowledge），
//!   `grpcs://host:port` → TLS 上的 HTTP/2（要求 feature `tls-upstream`，
//!   并且必须提供信任根，绝不跳过校验）。
//! - **只代理 POST**：与 nginx `grpc` 模块一致；其它方法回 `405` 并带 `Allow: POST`。
//! - **`te: trailers` 必须存在**：下游没带就补上，带了但不是 `trailers` 就归一化——
//!   gRPC 依赖 trailers 传递 `grpc-status`，而 HTTP/2 只允许 `TE: trailers`。
//! - **trailers 原样透传**：上游末尾 `HEADERS` 里的 `grpc-status`/`grpc-message`
//!   **不改写、不伪造**；上游没给就不替它编一个"成功"。
//! - **`content-type` 不校验**：与 nginx 一致，网关不做 gRPC 语义检查，只做传输。
//!
//! ## 多上游与失败切换
//!
//! `GrpcProxy::upstreams` 接受一组上游，复用 `xorevia-proxy` 的 [`Balancer`]：
//! 平滑加权轮询 / `least_conn`、`backup`、`down`、逐台 `max_conns` / `max_fails`
//! / `fail_timeout` 与 HTTP 反代同源。一次调用的尝试上限是**上游台数**
//! （每台最多一次）——与 nginx `u->peer.tries` 的初值口径一致。
//! 传输类失败（`Connect` / `Timeout` / `BadResponse`）换下一台；`Unsupported`
//! 这类配置级错误不重试，直接返回。
//!
//! ## 首版限制（如实标注）
//!
//! - 上游连接**不复用**（一次尝试一条连接）。nginx 也需要显式
//!   `keepalive` 配置才复用；这里留待连接池里程碑。
//! - 响应**整体缓冲**后返回（对应 nginx `proxy_buffering on` 的默认行为），
//!   因此服务端流式 gRPC 会等上游结束后才下行；受 `max_response_body_bytes` 约束。
//! - 请求报体先缓冲成一块再发（失败切换需要复用同一份报体），受
//!   `max_request_body_bytes` 约束；客户端流式 gRPC 因此不被支持。
//! - gRPC 分组只接 `round_robin` / `least_conn`：`ip_hash` / `hash` 需要请求侧
//!   键，而 gRPC 调用没有可供配置的键来源，启动期明确拒绝而不是悄悄退回轮询。

use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use xorevia_core::context::UpstreamTrace;
use xorevia_core::http::headers::HeaderMap;
use xorevia_core::http::{Body, Method, Request, Response, StatusCode};
use xorevia_h2::client::{Client, ClientConfig, ClientError, OutboundRequest};
use tokio::net::TcpStream;

use crate::balance::{BalancePolicy, Balancer};
use crate::error::ProxyError;
use crate::origin::{Origin, Scheme};

/// gRPC 代理策略。
#[derive(Clone, Debug)]
pub struct GrpcPolicy {
    /// 建立 TCP/TLS 与 h2 握手的超时。
    pub connect_timeout: Duration,
    /// 单次请求（含读取完整响应）的超时。
    pub request_timeout: Duration,
    /// 上游响应报体上限。
    pub max_response_body_bytes: usize,
    /// 请求报体缓冲上限（流式/文件报体会先读入内存）。
    pub max_request_body_bytes: usize,
    /// 上游选择与摘除策略（与 HTTP 反代共用 [`BalancePolicy`]）。
    pub balance: BalancePolicy,
    /// `server ... backup` 的上游下标。
    pub backup_servers: Vec<usize>,
    /// `server ... down` 的上游下标。
    pub down_servers: Vec<usize>,
    /// 逐台健康参数 `(下标, max_conns, max_fails, fail_timeout)`。
    pub server_health: Vec<(usize, Option<u32>, u32, Duration)>,
    /// nginx `resolver`：显式 DNS 解析器；`None` = 拨号时走系统解析器。
    pub resolver: Option<Arc<crate::dns::Resolver>>,
}

impl Default for GrpcPolicy {
    fn default() -> GrpcPolicy {
        GrpcPolicy {
            connect_timeout: Duration::from_secs(10),
            request_timeout: Duration::from_secs(60),
            max_response_body_bytes: 16 * 1024 * 1024,
            max_request_body_bytes: 16 * 1024 * 1024,
            balance: BalancePolicy::default(),
            backup_servers: Vec::new(),
            down_servers: Vec::new(),
            server_health: Vec::new(),
            resolver: None,
        }
    }
}

/// 一组 gRPC 上游。
#[derive(Clone)]
pub struct GrpcProxy {
    /// 原始上游列表：`policy()` 换策略时按它重建 [`Balancer`]。
    origins: Vec<(Origin, u32)>,
    balancer: Arc<Balancer>,
    policy: GrpcPolicy,
    #[cfg(feature = "tls-upstream")]
    tls: Option<crate::UpstreamTls>,
}

impl GrpcProxy {
    pub fn new(origin: Origin) -> GrpcProxy {
        GrpcProxy::upstreams(vec![(origin, 1)], GrpcPolicy::default())
            .expect("单个上游不会构造失败")
    }

    /// 解析 `grpc://` / `grpcs://` 地址（也接受等价的 `http://` / `https://`）。
    pub fn to(target: &str) -> Result<GrpcProxy, ProxyError> {
        GrpcProxy::upstreams(vec![(parse_target(target)?, 1)], GrpcPolicy::default())
    }

    /// 多上游构造：`(origin, weight)`，权重至少为 1。
    pub fn upstreams(
        origins: Vec<(Origin, u32)>,
        policy: GrpcPolicy,
    ) -> Result<GrpcProxy, ProxyError> {
        let balancer = Self::build_balancer(&origins, &policy)?;
        Ok(GrpcProxy {
            origins,
            balancer: Arc::new(balancer),
            policy,
            #[cfg(feature = "tls-upstream")]
            tls: None,
        })
    }

    fn build_balancer(
        origins: &[(Origin, u32)],
        policy: &GrpcPolicy,
    ) -> Result<Balancer, ProxyError> {
        let mut balancer = Balancer::new(origins.to_vec(), policy.balance.clone())?;
        if !policy.backup_servers.is_empty() || !policy.down_servers.is_empty() {
            balancer = balancer.with_server_flags(&policy.backup_servers, &policy.down_servers);
        }
        if !policy.server_health.is_empty() {
            balancer = balancer.with_server_health(&policy.server_health);
        }
        Ok(balancer)
    }

    pub fn policy(mut self, policy: GrpcPolicy) -> GrpcProxy {
        self.balancer =
            Arc::new(Self::build_balancer(&self.origins, &policy).expect("构造时保证至少一个上游"));
        self.policy = policy;
        self
    }

    /// 为 `grpcs://` 上游提供信任根（明文上游不需要）。
    #[cfg(feature = "tls-upstream")]
    pub fn with_tls(mut self, tls: crate::UpstreamTls) -> GrpcProxy {
        self.tls = Some(tls);
        self
    }

    /// 第一台上游（诊断与兼容用途）。
    pub fn origin(&self) -> &Origin {
        &self.origins[0].0
    }

    /// 上游地址（顺序与下标一致）。
    pub fn origins(&self) -> Vec<String> {
        self.balancer.urls()
    }

    /// 上游健康快照（管理面板与测试用）。
    pub fn status(&self) -> Vec<crate::balance::ServerStatus> {
        self.balancer.snapshot(Instant::now())
    }

    /// 转发一次 gRPC 调用，失败时按上游台数逐台切换。
    pub async fn forward(&self, req: &mut Request) -> Result<Response, ProxyError> {
        if *req.method() != Method::Post {
            return Ok(Response::builder()
                .status(StatusCode::METHOD_NOT_ALLOWED)
                .header("allow", "POST")
                .finish());
        }

        // 失败切换要复用同一份报体：先缓冲成一块（受 `max_request_body_bytes` 约束）。
        let body = req
            .take_body()
            .into_bytes_async(self.policy.max_request_body_bytes)
            .await
            .map_err(|e| ProxyError::BadResponse(format!("读取 gRPC 请求报体失败: {e}")))?;

        // `$upstream_addr` / `$upstream_status` 的数据通道，与 HTTP 反代同源。
        let trace = req
            .extensions()
            .get::<Arc<UpstreamTrace>>()
            .cloned()
            .unwrap_or_else(|| {
                let t = Arc::new(UpstreamTrace::default());
                req.extensions_mut().insert(Arc::clone(&t));
                t
            });

        // nginx：`u->peer.tries` 初值是上游台数，每台最多试一次。
        let attempts = self.balancer.len().max(1);
        let mut last_error = None;
        for _ in 0..attempts {
            let Some(pick) = self.balancer.pick(Instant::now(), None) else {
                return Err(self.no_upstream_error());
            };
            let index = pick.index();
            let Some(origin) = self.balancer.origin(index) else {
                return Err(self.no_upstream_error());
            };
            let addr = origin.authority();
            let started = Instant::now();
            let out = self.build_outbound(req, &origin, body.clone());
            let result = self.attempt(&origin, out).await;
            trace.record_timed(
                addr,
                match &result {
                    Ok(resp) => resp.status().as_u16(),
                    Err(err) => err.status().as_u16(),
                },
                Some(started.elapsed().as_millis() as u64),
            );
            match result {
                Ok(resp) => {
                    self.balancer.note_success(index);
                    return Ok(resp);
                }
                Err(err) => {
                    self.balancer.note_failure(index, Instant::now());
                    // 只有传输类错误值得换台；配置级错误重试也不会有别的结果。
                    let retryable = matches!(
                        err,
                        ProxyError::Connect(_)
                            | ProxyError::Timeout(_)
                            | ProxyError::BadResponse(_)
                    );
                    last_error = Some(err);
                    if !retryable {
                        break;
                    }
                }
            }
        }
        Err(last_error.unwrap_or_else(|| self.no_upstream_error()))
    }

    fn no_upstream_error(&self) -> ProxyError {
        match self.balancer.exhaustion(Instant::now()) {
            Some(crate::balance::Exhaustion::AllSaturated) => ProxyError::NoUpstream(format!(
                "{} 个 gRPC 上游都达到 max_conns 上限",
                self.balancer.len()
            )),
            _ => ProxyError::NoUpstream(format!("{} 个 gRPC 上游全部不可用", self.balancer.len())),
        }
    }

    /// 对一台上游完成一次调用（连接 + h2 握手 + 请求）。
    async fn attempt(&self, origin: &Origin, out: OutboundRequest) -> Result<Response, ProxyError> {
        let conn = self.connect(origin).await?;
        let cfg = ClientConfig {
            max_response_body_bytes: self.policy.max_response_body_bytes,
            max_request_body_bytes: self.policy.max_request_body_bytes,
            idle_timeout: self.policy.request_timeout,
            ..ClientConfig::default()
        };
        let mut client =
            match tokio::time::timeout(self.policy.connect_timeout, Client::connect(conn, cfg))
                .await
            {
                Ok(Ok(c)) => c,
                Ok(Err(e)) => return Err(map_client_error(e)),
                Err(_) => {
                    return Err(ProxyError::Timeout(format!(
                        "与 {origin} 的 HTTP/2 握手超时"
                    )));
                }
            };

        let result =
            match tokio::time::timeout(self.policy.request_timeout, client.request(out)).await {
                Ok(Ok(r)) => Ok(r),
                Ok(Err(e)) => Err(map_client_error(e)),
                Err(_) => Err(ProxyError::Timeout(format!(
                    "等待 {origin} 的 gRPC 响应超时"
                ))),
            };
        client.close().await;
        result
    }

    async fn connect(&self, origin: &Origin) -> Result<crate::io::Conn, ProxyError> {
        let tcp = self.connect_tcp(origin).await?;
        if origin.scheme == Scheme::Http {
            return Ok(crate::io::conn(tcp));
        }
        #[cfg(feature = "tls-upstream")]
        {
            let tls = self.tls.as_ref().ok_or_else(|| {
                ProxyError::Unsupported(format!(
                    "{} 需要 TLS 但未配置信任根（UpstreamTls）",
                    origin
                ))
            })?;
            Ok(crate::io::conn(tls.connect(&origin.host, tcp).await?))
        }
        #[cfg(not(feature = "tls-upstream"))]
        {
            Err(ProxyError::Unsupported(format!(
                "{} 是 TLS 上游，但本二进制未开启 feature tls-upstream",
                origin
            )))
        }
    }

    async fn connect_tcp(&self, origin: &Origin) -> Result<TcpStream, ProxyError> {
        // `resolver` 只影响域名形式的上游；IP 字面量直接连。
        if let Some(resolver) = &self.policy.resolver
            && origin.host.parse::<std::net::IpAddr>().is_err()
        {
            let addrs = match tokio::time::timeout(
                self.policy.connect_timeout,
                resolver.resolve(&origin.host, origin.port),
            )
            .await
            {
                Ok(Ok(addrs)) => addrs,
                Ok(Err(e)) => {
                    return Err(ProxyError::Connect(format!(
                        "解析 {} 失败: {e}",
                        origin.host
                    )));
                }
                Err(_) => {
                    return Err(ProxyError::Timeout(format!("解析 {} 超时", origin.host)));
                }
            };
            let mut last = None;
            for addr in addrs {
                match tokio::time::timeout(self.policy.connect_timeout, TcpStream::connect(addr))
                    .await
                {
                    Ok(Ok(sock)) => return Ok(sock),
                    Ok(Err(e)) => last = Some(e.to_string()),
                    Err(_) => last = Some("连接超时".to_string()),
                }
            }
            return Err(ProxyError::Connect(format!(
                "连接 {origin} 失败: {}",
                last.unwrap_or_else(|| "解析结果为空".to_string())
            )));
        }
        let addr = format!("{}:{}", origin.host, origin.port);
        match tokio::time::timeout(
            self.policy.connect_timeout,
            TcpStream::connect(addr.as_str()),
        )
        .await
        {
            Ok(Ok(s)) => Ok(s),
            Ok(Err(e)) => Err(ProxyError::Connect(format!("连接 {origin} 失败: {e}"))),
            Err(_) => Err(ProxyError::Timeout(format!("连接 {origin} 超时"))),
        }
    }

    fn build_outbound(&self, req: &Request, origin: &Origin, body: Bytes) -> OutboundRequest {
        let path = origin.target_for(&req.uri().path_and_query());
        let scheme = match origin.scheme {
            Scheme::Http => "http",
            Scheme::Https => "https",
        };
        let authority = origin.authority();

        let mut headers = HeaderMap::with_capacity(req.headers().len() + 1);
        for (name, value) in req.headers().iter() {
            let lower = name.as_bytes().to_ascii_lowercase();
            if is_connection_specific(&lower) || lower == b"host" {
                continue;
            }
            if lower == b"te" {
                // HTTP/2 只允许 TE: trailers；下游给的其它值不能原样带上去
                headers.append(name.clone(), Bytes::from_static(b"trailers"));
                continue;
            }
            headers.append(name.clone(), Bytes::copy_from_slice(value));
        }
        if !headers.contains("te") {
            headers.append("te", "trailers");
        }

        OutboundRequest::new(
            req.method().clone(),
            path,
            scheme,
            authority,
            headers,
            Body::fixed(body),
        )
    }
}

fn is_connection_specific(lower: &[u8]) -> bool {
    matches!(
        lower,
        b"connection"
            | b"keep-alive"
            | b"proxy-connection"
            | b"transfer-encoding"
            | b"upgrade"
            | b"proxy-authenticate"
            | b"proxy-authorization"
            | b"trailer"
    )
}

fn parse_target(input: &str) -> Result<Origin, ProxyError> {
    let (scheme, rest) = input
        .split_once("://")
        .ok_or_else(|| ProxyError::BadOrigin(format!("{input}: 缺少 scheme://")))?;
    let normalized = match scheme.to_ascii_lowercase().as_str() {
        "grpc" => format!("http://{rest}"),
        "grpcs" => format!("https://{rest}"),
        "http" | "https" => input.to_string(),
        other => {
            return Err(ProxyError::BadOrigin(format!(
                "{input}: grpc_pass 只接受 grpc:// 或 grpcs://（收到 {other}）"
            )));
        }
    };
    Origin::parse(&normalized)
}

fn map_client_error(e: ClientError) -> ProxyError {
    match e {
        ClientError::Io(e) => {
            if e.kind() == std::io::ErrorKind::TimedOut {
                ProxyError::Timeout(format!("上游 h2 交互超时: {e}"))
            } else {
                ProxyError::BadResponse(format!("上游 h2 连接中断: {e}"))
            }
        }
        ClientError::TooLarge(m) => ProxyError::TooLarge(format!("{m} 超过配置上限")),
        ClientError::UnsupportedBody => {
            ProxyError::Unsupported("该请求报体形态不支持 gRPC 转发".into())
        }
        other => ProxyError::BadResponse(other.to_string()),
    }
}

/// 从上游响应头/响应 trailer 里找出 gRPC 状态（供日志/诊断使用；不做任何改写）。
pub fn grpc_status(resp: &Response) -> Option<&[u8]> {
    resp.trailers()
        .iter()
        .find(|(n, _)| n.as_bytes() == b"grpc-status")
        .map(|(_, v)| &v[..])
        .or_else(|| resp.headers().get("grpc-status"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;
    use std::sync::Arc;

    use xorevia_core::context::BoxFuture;
    use xorevia_core::http::Body;
    use xorevia_core::http::headers::KnownHeader;
    use xorevia_h2::session::{self, H2Config, Service, Start};
    use tokio::net::TcpListener;

    struct Echo;

    impl Service for Echo {
        fn call(&self, req: Request) -> BoxFuture<'static, Response> {
            Box::pin(async move {
                let echo = match req.body() {
                    Body::Fixed(b) => b.clone(),
                    _ => Bytes::new(),
                };
                let mut resp = Response::builder()
                    .status(StatusCode::OK)
                    .header(KnownHeader::ContentType, "application/grpc")
                    .header("grpc-encoding", "identity")
                    .body(Body::Fixed(echo));
                resp.append_trailer("grpc-status", "0");
                resp.append_trailer("grpc-message", "");
                resp
            })
        }
    }

    async fn spawn_upstream() -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((sock, peer)) = listener.accept().await {
                let _ = session::serve(
                    sock,
                    peer,
                    false,
                    Arc::new(Echo),
                    Arc::new(H2Config::default()),
                    Start::Preface,
                )
                .await;
            }
        });
        addr
    }

    fn grpc_request() -> Request {
        let mut headers = HeaderMap::new();
        headers.append(KnownHeader::ContentType, "application/grpc");
        headers.append("te", "trailers");
        Request::build(
            Method::Post,
            "/pkg.Svc/Echo",
            headers,
            Body::Fixed(Bytes::from_static(b"\x00\x00\x00\x00\x05hello")),
        )
        .unwrap()
    }

    #[tokio::test]
    async fn forwards_unary_call_and_passes_trailers_through() {
        let addr = spawn_upstream().await;
        let proxy = GrpcProxy::to(&format!("grpc://{addr}")).unwrap();
        let mut req = grpc_request();
        let resp = proxy.forward(&mut req).await.unwrap();

        assert_eq!(resp.status(), StatusCode::OK);
        match resp.body() {
            Body::Fixed(b) => assert_eq!(&b[..], b"\x00\x00\x00\x00\x05hello"),
            other => panic!("报体形态不对: {other:?}"),
        }
        assert_eq!(grpc_status(&resp), Some(&b"0"[..]));
        let trailers = resp.trailers();
        assert_eq!(trailers[0].0.as_bytes(), b"grpc-status");
        assert_eq!(trailers[1].0.as_bytes(), b"grpc-message");
    }

    #[tokio::test]
    async fn non_post_is_refused_without_contacting_upstream() {
        let proxy = GrpcProxy::to("grpc://127.0.0.1:1").unwrap();
        let mut req =
            Request::build(Method::Get, "/pkg.Svc/Echo", HeaderMap::new(), Body::Empty).unwrap();
        let resp = proxy.forward(&mut req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(resp.headers().get("allow"), Some(&b"POST"[..]));
    }

    #[tokio::test]
    async fn unreachable_upstream_maps_to_502() {
        let proxy = GrpcProxy::to("grpc://127.0.0.1:1").unwrap();
        let mut req = grpc_request();
        let err = proxy.forward(&mut req).await.unwrap_err();
        assert_eq!(err.status(), StatusCode::BAD_GATEWAY, "实际: {err}");
    }

    #[test]
    fn target_parsing_accepts_grpc_schemes() {
        let o = parse_target("grpc://127.0.0.1:50051").unwrap();
        assert_eq!(o.scheme, Scheme::Http);
        assert_eq!(o.port, 50051);
        let o = parse_target("grpcs://backend:443").unwrap();
        assert_eq!(o.scheme, Scheme::Https);
        assert!(parse_target("ftp://x").is_err());
        assert!(parse_target("grpc://user:pw@x").is_err());
    }

    #[test]
    fn te_is_normalized_to_trailers() {
        let proxy = GrpcProxy::to("grpc://127.0.0.1:50051").unwrap();
        let mut headers = HeaderMap::new();
        headers.append("te", "gzip");
        let req = Request::build(Method::Post, "/x", headers, Body::Empty).unwrap();
        let out = proxy.build_outbound(&req, proxy.origin(), Bytes::new());
        assert_eq!(out.headers.get("te"), Some(&b"trailers"[..]));
    }

    #[tokio::test]
    async fn fails_over_to_the_next_upstream() {
        let addr = spawn_upstream().await;
        let bad = parse_target("grpc://127.0.0.1:1").unwrap();
        let good = parse_target(&format!("grpc://{addr}")).unwrap();
        let proxy = GrpcProxy::upstreams(vec![(bad, 1), (good, 1)], GrpcPolicy::default()).unwrap();
        let mut req = grpc_request();
        let resp = proxy.forward(&mut req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        // 第一次打到坏上游（502 记录），第二次成功：`$upstream_addr` 两行
        let trace = req
            .extensions()
            .get::<Arc<UpstreamTrace>>()
            .cloned()
            .expect("forward 必须写入 UpstreamTrace");
        let (addrs, statuses) = trace.render();
        assert_eq!(addrs.split(", ").count(), 2, "{addrs}");
        assert_eq!(statuses, "502, 200", "{statuses}");
    }

    #[test]
    fn weighted_upstreams_round_robin() {
        let proxy = GrpcProxy::upstreams(
            vec![
                (parse_target("grpc://127.0.0.1:1").unwrap(), 2),
                (parse_target("grpc://127.0.0.1:2").unwrap(), 1),
            ],
            GrpcPolicy::default(),
        )
        .unwrap();
        assert_eq!(
            proxy.origins(),
            vec!["http://127.0.0.1:1", "http://127.0.0.1:2"]
        );
        assert_eq!(proxy.status().len(), 2);
    }
}
