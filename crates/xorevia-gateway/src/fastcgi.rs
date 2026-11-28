//! FastCGI 协议入口。

use std::sync::Arc;

use xorevia_core::context::BoxFuture;
use xorevia_core::http::{Request, Response};
use xorevia_middleware::{Middleware, Next};
use xorevia_proxy::ProxyError;

use crate::{Gateway, GatewayPolicy, Protocol, dispatch};

/// FastCGI 网关中间件。
#[derive(Clone, Debug)]
pub struct Fastcgi {
    inner: Gateway,
}

impl Fastcgi {
    /// 指向 `host:port` 形式的 FastCGI 上游。
    pub fn new(target: &str) -> Result<Fastcgi, ProxyError> {
        Ok(Fastcgi {
            inner: Gateway::new(target)?,
        })
    }

    /// 只处理该路径前缀；未命中时继续内链。
    pub fn prefix(self, prefix: &str) -> Result<Fastcgi, ProxyError> {
        Ok(Fastcgi {
            inner: self.inner.prefix(prefix)?,
        })
    }

    /// 覆盖超时与响应体上限。
    pub fn policy(self, policy: GatewayPolicy) -> Fastcgi {
        Fastcgi {
            inner: self.inner.policy(policy),
        }
    }

    pub fn layer<S>(self) -> Arc<dyn Middleware<S>>
    where
        S: Clone + Send + Sync + 'static,
    {
        Arc::new(self)
    }
}

impl<S> Middleware<S> for Fastcgi
where
    S: Clone + Send + Sync + 'static,
{
    fn handle<'a>(&'a self, req: Request, next: Next<'a, S>) -> BoxFuture<'a, Response> {
        std::boxed::Box::pin(dispatch(&self.inner, Protocol::Fastcgi, req, next))
    }

    fn name(&self) -> &str {
        "Fastcgi"
    }
}
