//! memcached 响应网关（nginx `memcached_pass` 的安全化子集）。

use std::sync::Arc;

use xorevia_core::context::{BoxFuture, PeerInfo, RequestIdValue, TlsEstablished};
use xorevia_core::http::{Body, Request, Response, StatusCode};
use xorevia_core::util::addr::normalize_mapped;
use xorevia_core::util::clock;
use xorevia_middleware::{Middleware, Next};
use xorevia_proxy::ProxyError;
use xorevia_vars::{Facts, NamedSource, Template};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::{Gateway, GatewayPolicy, path_matches_prefix};

/// memcached 网关。
#[derive(Clone, Debug)]
pub struct Memcached {
    inner: Gateway,
    key: Template,
    content_type: String,
    miss_status: StatusCode,
}

impl Memcached {
    pub fn new(target: &str, key_template: &str) -> Result<Memcached, ProxyError> {
        let key = Template::compile(key_template)
            .map_err(|e| ProxyError::BadOrigin(format!("memcached key 模板错误: {e}")))?;
        Ok(Memcached {
            inner: Gateway::new(target)?,
            key,
            content_type: "text/html".to_string(),
            miss_status: StatusCode::NOT_FOUND,
        })
    }

    pub fn prefix(self, prefix: &str) -> Result<Memcached, ProxyError> {
        Ok(Memcached {
            inner: self.inner.prefix(prefix)?,
            ..self
        })
    }

    pub fn policy(self, policy: GatewayPolicy) -> Memcached {
        Memcached {
            inner: self.inner.policy(policy),
            ..self
        }
    }

    pub fn content_type(mut self, content_type: &str) -> Memcached {
        self.content_type = content_type.to_string();
        self
    }

    pub fn miss_status(mut self, status: StatusCode) -> Memcached {
        self.miss_status = status;
        self
    }

    pub fn layer<S>(self) -> Arc<dyn Middleware<S>>
    where
        S: Clone + Send + Sync + 'static,
    {
        Arc::new(self)
    }

    fn key_for(&self, facts: &Facts) -> Option<String> {
        let key = self.key.render(facts, &|_| None);
        valid_key(&key).then_some(key)
    }
}

impl NamedSource for Memcached {
    fn names(&self) -> Vec<String> {
        vec!["memcached_key".to_string()]
    }

    fn value(&self, name: &str, facts: &Facts) -> Option<String> {
        (name == "memcached_key")
            .then(|| self.key_for(facts))
            .flatten()
    }
}

impl<S> Middleware<S> for Memcached
where
    S: Clone + Send + Sync + 'static,
{
    fn handle<'a>(&'a self, req: Request, next: Next<'a, S>) -> BoxFuture<'a, Response> {
        std::boxed::Box::pin(async move {
            if let Some(prefix) = self.inner.prefix.as_deref() {
                let path = req.uri().decoded_path();
                if !path_matches_prefix(&path, prefix) {
                    return next.run(req).await;
                }
            }
            let facts = facts_of(&req);
            let Some(key) = self.key_for(&facts) else {
                return xorevia_core::http::response::IntoResponse::into_response(
                    xorevia_core::error::AppError::BadRequest(
                        "memcached key 非法（空、超过 250 字节或含空白/控制字符）".into(),
                    ),
                );
            };
            match fetch(&self.inner, &key).await {
                Ok(Some(bytes)) => {
                    let mut resp = Response::builder().status(StatusCode::OK).finish();
                    resp.headers_mut().insert(
                        xorevia_core::http::KnownHeader::ContentType,
                        self.content_type.as_str(),
                    );
                    *resp.body_mut() = Body::fixed(bytes);
                    resp
                }
                Ok(None) => Response::builder().status(self.miss_status).finish(),
                Err(e) => xorevia_core::http::response::IntoResponse::into_response(
                    xorevia_core::error::AppError::from(e),
                ),
            }
        })
    }

    fn name(&self) -> &str {
        "Memcached"
    }
}

fn facts_of(req: &Request) -> Facts {
    let peer = req.extensions().get::<PeerInfo>();
    let secure = req
        .extensions()
        .get::<TlsEstablished>()
        .is_some_and(|v| v.0);
    Facts {
        remote_addr: peer
            .map(|p| normalize_mapped(p.addr.ip()).to_string())
            .unwrap_or_default(),
        remote_port: peer.map(|p| p.addr.port()).unwrap_or(0),
        request_id: req
            .extensions()
            .get::<RequestIdValue>()
            .map(|v| v.0.clone())
            .unwrap_or_default(),
        host: req.host().unwrap_or("").to_string(),
        uri: req.uri().decoded_path().into_owned(),
        request_uri: req.uri().path_and_query(),
        query_string: req.uri().query().unwrap_or("").to_string(),
        scheme: if secure { "https" } else { "http" }.to_string(),
        method: req.method().as_str().to_string(),
        protocol: format!("{:?}", req.version()),
        headers: req.headers().clone(),
        now_secs: clock::now_secs(),
        ..Facts::default()
    }
}

fn valid_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= 250
        && !key
            .bytes()
            .any(|b| b <= b' ' || b == 0x7f || b == b'\r' || b == b'\n')
}

async fn fetch(gateway: &Gateway, key: &str) -> Result<Option<Vec<u8>>, ProxyError> {
    let future = TcpStream::connect((gateway.host.as_str(), gateway.port));
    let mut sock = tokio::time::timeout(gateway.policy.connect_timeout, future)
        .await
        .map_err(|_| ProxyError::Timeout(format!("连接 memcached {} 超时", gateway.display)))?
        .map_err(|e| {
            ProxyError::Connect(format!("连接 memcached {} 失败: {e}", gateway.display))
        })?;
    let request = format!("get {key}\r\n");
    tokio::time::timeout(
        gateway.policy.write_timeout,
        sock.write_all(request.as_bytes()),
    )
    .await
    .map_err(|_| ProxyError::Timeout("写入 memcached 超时".into()))?
    .map_err(|e| ProxyError::Connect(format!("写入 memcached 失败: {e}")))?;

    let line = read_line(&mut sock, gateway.policy.read_timeout).await?;
    if line == b"END\r\n" {
        return Ok(None);
    }
    if !line.starts_with(b"VALUE ") {
        return Err(ProxyError::BadResponse(format!(
            "memcached 返回非法行: {:?}",
            String::from_utf8_lossy(&line)
        )));
    }
    let text = std::str::from_utf8(&line)
        .map_err(|_| ProxyError::BadResponse("memcached VALUE 行不是 UTF-8".into()))?;
    let mut fields = text.split_whitespace();
    let _ = fields.next();
    let _ = fields.next();
    let _flags = fields.next();
    let bytes = fields
        .next()
        .and_then(|v| v.parse::<usize>().ok())
        .ok_or_else(|| ProxyError::BadResponse("memcached VALUE 缺少长度".into()))?;
    if bytes > gateway.policy.max_response_bytes {
        return Err(ProxyError::TooLarge("memcached 值超过响应上限".into()));
    }
    let mut data = vec![0u8; bytes];
    read_exact(&mut sock, &mut data, gateway.policy.read_timeout).await?;
    let mut crlf = [0u8; 2];
    read_exact(&mut sock, &mut crlf, gateway.policy.read_timeout).await?;
    if crlf != *b"\r\n" {
        return Err(ProxyError::BadResponse("memcached 值缺少 CRLF".into()));
    }
    let end = read_line(&mut sock, gateway.policy.read_timeout).await?;
    if end != b"END\r\n" {
        return Err(ProxyError::BadResponse("memcached 响应缺少 END".into()));
    }
    Ok(Some(data))
}

async fn read_line(
    sock: &mut TcpStream,
    timeout: std::time::Duration,
) -> Result<Vec<u8>, ProxyError> {
    let mut out = Vec::new();
    loop {
        let mut byte = [0u8; 1];
        read_exact(sock, &mut byte, timeout).await?;
        out.push(byte[0]);
        if byte[0] == b'\n' {
            return Ok(out);
        }
        if out.len() > 1024 {
            return Err(ProxyError::BadResponse("memcached 响应行过长".into()));
        }
    }
}

async fn read_exact(
    sock: &mut TcpStream,
    buf: &mut [u8],
    timeout: std::time::Duration,
) -> Result<(), ProxyError> {
    tokio::time::timeout(timeout, sock.read_exact(buf))
        .await
        .map_err(|_| ProxyError::Timeout("读取 memcached 超时".into()))?
        .map(|_| ())
        .map_err(|e| ProxyError::BadResponse(format!("memcached 响应被截断: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_reject_whitespace_and_over_limit() {
        assert!(valid_key("abc"));
        assert!(!valid_key(""));
        assert!(!valid_key("a b"));
        assert!(!valid_key(&"x".repeat(251)));
    }

    #[test]
    fn key_variable_renders_from_template() {
        let cache = Memcached::new("127.0.0.1:1", "$uri").unwrap();
        let facts = Facts {
            uri: "/page".into(),
            ..Facts::default()
        };
        assert_eq!(
            cache.value("memcached_key", &facts).as_deref(),
            Some("/page")
        );
    }
}
