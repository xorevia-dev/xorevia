//! 上游连接的统一形态。
//!
//! 为什么要这层抽象：代理的三条路径（借还连接池、整体缓冲、逐块下行）都只做
//! `read`/`write_all`。如果明文与 TLS 各写一套，池与泵逻辑就要复制两份，
//! 而"复制的第二份"从来都是先写错的那一份。
//!
//! 因此这里只定义一个能力约定，让 `Box<dyn UpstreamIo>` 同时满足
//! `AsyncRead + AsyncWrite + Unpin`（tokio 对 `Box<T: ?Sized>` 有相应实现，
//! 动态分发本身已由 vtable 承担，不需要任何 `unsafe`）。

use tokio::io::{AsyncRead, AsyncWrite};

/// 上游连接必须满足的能力约定。
pub trait UpstreamIo: AsyncRead + AsyncWrite + Unpin + Send {}

impl<T: AsyncRead + AsyncWrite + Unpin + Send> UpstreamIo for T {}

/// 一条到上游的连接（明文或 TLS 走同一个类型，池与泵因此只需一份实现）。
pub type Conn = Box<dyn UpstreamIo>;

/// 把具体连接装进统一形态。
pub fn conn<S: UpstreamIo + 'static>(s: S) -> Conn {
    Box::new(s)
}
