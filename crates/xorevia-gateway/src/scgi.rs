//! SCGI 协议入口。

use std::sync::Arc;

use xorevia_core::context::BoxFuture;
use xorevia_core::http::{Request, Response};
use xorevia_middleware::{Middleware, Next};
use xorevia_proxy::ProxyError;

use crate::{Gateway, GatewayPolicy, Protocol, dispatch};

/// SCGI 网关中间件。
#[derive(Clone, Debug)]
pub struct Scgi {
    inner: Gateway,
}

impl Scgi {
    /// 指向 `host:port` 形式的 SCGI 上游。
    pub fn new(target: &str) -> Result<Scgi, ProxyError> {
        Ok(Scgi {
            inner: Gateway::new(target)?,
        })
    }

    /// 只处理该路径前缀；未命中时继续内链。
    pub fn prefix(self, prefix: &str) -> Result<Scgi, ProxyError> {
        Ok(Scgi {
            inner: self.inner.prefix(prefix)?,
        })
    }

    /// 覆盖超时与响应体上限。
    pub fn policy(self, policy: GatewayPolicy) -> Scgi {
        Scgi {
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

impl<S> Middleware<S> for Scgi
where
    S: Clone + Send + Sync + 'static,
{
    fn handle<'a>(&'a self, req: Request, next: Next<'a, S>) -> BoxFuture<'a, Response> {
        std::boxed::Box::pin(dispatch(&self.inner, Protocol::Scgi, req, next))
    }

    fn name(&self) -> &str {
        "Scgi"
    }
}
