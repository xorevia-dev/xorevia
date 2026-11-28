//! IO 抽象：明文 TCP 与 TLS 连接共用同一套连接循环代码。
//!
//! 快路径（明文 HTTP）以 `TcpStream` 单态化，零装箱开销；
//! 只有需要类型擦除的场景（TLS 握手结果、协议升级后交给 WebSocket）才装箱为 `BoxedIo`。
//! `Pin<Box<dyn ...>>` 本身是 `Unpin`，因此 `BoxedIo` 可直接用于 `AsyncRead/AsyncWrite` 委托。

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// "可读、可写、可跨线程转移"的连接约束。
pub trait AsyncReadWrite: AsyncRead + AsyncWrite + Send + 'static {}

impl<T: AsyncRead + AsyncWrite + Send + 'static> AsyncReadWrite for T {}

/// 类型擦除后的连接对象。
pub struct BoxedIo(Pin<Box<dyn AsyncReadWrite>>);

impl BoxedIo {
    /// 装箱任意连接类型（不使用 unsafe：`Box::pin` 的 unsizing  coercion 由语言保证）。
    pub fn new<S: AsyncReadWrite>(io: S) -> BoxedIo {
        BoxedIo(Box::pin(io))
    }
}

impl AsyncRead for BoxedIo {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.get_mut().0.as_mut().poll_read(cx, buf)
    }
}

impl AsyncWrite for BoxedIo {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.get_mut().0.as_mut().poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().0.as_mut().poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().0.as_mut().poll_shutdown(cx)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        self.get_mut().0.as_mut().poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        true
    }
}

/// 把具体连接类型擦除为 `BoxedIo`（协议升级/TLS 路径使用）。
pub trait IntoBoxed: AsyncReadWrite {
    fn into_boxed(self) -> BoxedIo;
}

impl<S: AsyncReadWrite> IntoBoxed for S {
    fn into_boxed(self) -> BoxedIo {
        BoxedIo::new(self)
    }
}

/// 连接循环的泛型约束。
pub trait Connection: AsyncReadWrite + Unpin {}

impl<T: AsyncReadWrite + Unpin> Connection for T {}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    fn assert_connection<T: Connection>() {}

    #[test]
    fn tcp_stream_and_boxed_io_are_connections() {
        assert_connection::<TcpStream>();
        assert_connection::<BoxedIo>();
    }

    #[tokio::test]
    async fn boxed_io_roundtrips() {
        let (a, b) = tokio::io::duplex(64);
        let mut boxed = BoxedIo::new(a);
        let task = tokio::spawn(async move {
            let mut b = b;
            let mut buf = [0u8; 5];
            b.read_exact(&mut buf).await.unwrap();
            buf
        });
        boxed.write_all(b"hello").await.unwrap();
        boxed.flush().await.unwrap();
        assert_eq!(&task.await.unwrap()[..], b"hello");

        // 反向：装箱体也能读
        let (mut c, d) = tokio::io::duplex(64);
        let mut boxed2 = BoxedIo::new(d);
        c.write_all(b"world").await.unwrap();
        let mut out = [0u8; 5];
        boxed2.read_exact(&mut out).await.unwrap();
        assert_eq!(&out[..], b"world");
    }

    #[tokio::test]
    async fn boxed_io_shutdown_does_not_hang() {
        let (a, _b) = tokio::io::duplex(16);
        let mut boxed = BoxedIo::new(a);
        boxed.shutdown().await.unwrap();
    }
}
