//! 一条 TCP 连接的两种形态：明文 / 已升级为 TLS。
//!
//! STARTTLS 的对象是**已经建立的明文连接**（先收发几轮协议再就地握手），
//! 这与 `xorevia-tls` 的 `TlsAcceptor::accept(TcpStream)` 语义相同，但**不能**
//! 复用 `xorevia-tls` 的 acceptor：那边把 ALPN 固定成 `http/1.1`（HTTP 专属），
//! 邮件协议不协商 ALPN，宣告 http/1.1 会让部分客户端做出错误判断。
//! 因此 TLS 配置在本 crate 内单独构建（见 [`crate::config::MailTls`]）。

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

/// 客户端或上游侧的连接 IO。
pub(crate) enum StreamIo {
    Plain(TcpStream),
    #[cfg(feature = "tls")]
    Tls(Box<tokio_rustls::server::TlsStream<TcpStream>>),
    #[cfg(feature = "tls")]
    ClientTls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
}

impl StreamIo {
    pub(crate) fn plain(tcp: TcpStream) -> Self {
        StreamIo::Plain(tcp)
    }

    /// 在明文连接上完成 TLS 服务端握手（STARTTLS）。
    ///
    /// 只接受 `Plain`：对已经是 TLS 的连接再升级属于协议错误，直接报错，
    /// 不静默返回自身。
    #[cfg(feature = "tls")]
    pub(crate) async fn into_tls(
        self,
        acceptor: &tokio_rustls::TlsAcceptor,
    ) -> io::Result<StreamIo> {
        match self {
            StreamIo::Plain(tcp) => {
                let tls = acceptor.accept(tcp).await?;
                Ok(StreamIo::Tls(Box::new(tls)))
            }
            StreamIo::Tls(_) | StreamIo::ClientTls(_) => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "连接已处于 TLS，不能重复升级",
            )),
        }
    }

    /// 在明文连接上完成 TLS 客户端握手（auth_http HTTPS / 上游 STARTTLS）。
    #[cfg(feature = "tls")]
    pub(crate) async fn into_client_tls(
        self,
        connector: &tokio_rustls::TlsConnector,
        name: rustls::pki_types::ServerName<'static>,
    ) -> io::Result<StreamIo> {
        match self {
            StreamIo::Plain(tcp) => {
                let tls = connector.connect(name, tcp).await?;
                Ok(StreamIo::ClientTls(Box::new(tls)))
            }
            StreamIo::Tls(_) | StreamIo::ClientTls(_) => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "连接已处于 TLS，不能重复升级",
            )),
        }
    }
}

// TLS 变体的内部类型都是 Unpin（TcpStream 与 Box<TlsStream>），
// 因此 `self.get_mut()` 不需要 unsafe 的 pin 投影。
impl AsyncRead for StreamIo {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this {
            StreamIo::Plain(stream) => Pin::new(stream).poll_read(cx, buf),
            #[cfg(feature = "tls")]
            StreamIo::Tls(stream) => Pin::new(stream.as_mut()).poll_read(cx, buf),
            #[cfg(feature = "tls")]
            StreamIo::ClientTls(stream) => Pin::new(stream.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for StreamIo {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        match this {
            StreamIo::Plain(stream) => Pin::new(stream).poll_write(cx, buf),
            #[cfg(feature = "tls")]
            StreamIo::Tls(stream) => Pin::new(stream.as_mut()).poll_write(cx, buf),
            #[cfg(feature = "tls")]
            StreamIo::ClientTls(stream) => Pin::new(stream.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this {
            StreamIo::Plain(stream) => Pin::new(stream).poll_flush(cx),
            #[cfg(feature = "tls")]
            StreamIo::Tls(stream) => Pin::new(stream.as_mut()).poll_flush(cx),
            #[cfg(feature = "tls")]
            StreamIo::ClientTls(stream) => Pin::new(stream.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this {
            StreamIo::Plain(stream) => Pin::new(stream).poll_shutdown(cx),
            #[cfg(feature = "tls")]
            StreamIo::Tls(stream) => Pin::new(stream.as_mut()).poll_shutdown(cx),
            #[cfg(feature = "tls")]
            StreamIo::ClientTls(stream) => Pin::new(stream.as_mut()).poll_shutdown(cx),
        }
    }
}
