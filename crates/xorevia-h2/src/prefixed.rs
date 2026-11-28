//! 已读字节回填包装：h2c 探测 / 升级把连接交给 HTTP/2 时，客户端可能在
//! 同一个包里已经把连接前言（甚至更多帧）发来了。
//!
//! 直接把原始 socket 交给 `session::serve` 会丢掉这些字节，因此这里用一个
//! "先吐前缀、再读底层"的适配器把它们重新接回流首部。零拷贝：`Bytes` 只是
//! 引用计数克隆，内部用游标推进。

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::{Buf, Bytes};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// 把 `prefix` 字节排在流首位的 IO 包装。
pub struct PrefixedIo<S> {
    prefix: Bytes,
    inner: S,
}

impl<S> PrefixedIo<S> {
    pub fn new(prefix: Bytes, inner: S) -> PrefixedIo<S> {
        PrefixedIo { prefix, inner }
    }

    /// 取得底层流（例如需要读协商信息时）。
    pub fn inner(&self) -> &S {
        &self.inner
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedIo<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.prefix.is_empty() {
            let n = buf.remaining().min(this.prefix.len());
            buf.put_slice(&this.prefix[..n]);
            this.prefix.advance(n);
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedIo<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn prefix_is_served_before_the_inner_stream() {
        let (a, mut b) = tokio::io::duplex(64);
        let mut io = PrefixedIo::new(Bytes::from_static(b"PRI "), a);
        b.write_all(b"* HTTP/2.0").await.unwrap();
        // 先吐 4 字节前缀，其余 10 字节必须来自底层流
        let mut out = [0u8; 14];
        io.read_exact(&mut out).await.unwrap();
        assert_eq!(&out, b"PRI * HTTP/2.0");

        // 空前缀等价于直接透传底层流
        let (c, mut d) = tokio::io::duplex(64);
        let mut io = PrefixedIo::new(Bytes::new(), c);
        d.write_all(b"xyz").await.unwrap();
        let mut out = [0u8; 3];
        io.read_exact(&mut out).await.unwrap();
        assert_eq!(&out, b"xyz");
    }
}
