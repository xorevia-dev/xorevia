//! QUIC 传输层（RFC 9000/9002）与 HTTP/3 的协议基础。
//!
//! 分层与依赖方向：
//!
//! ```text
//! packet ── 包格式 / 包号（无状态）
//! frame  ── 传输帧（无状态）
//! streams ─ 流 ID、按偏移重组、流级流控
//! recovery ─ RTT / 丢包 / NewReno
//! transport_params ─ 传输参数编解码
//! conn   ── 把上面四块接成"一台只跑 QUIC 的服务器"（TLS 在 crypto/rustls 之后接入）
//! ```
//!
//! 首版约束（与 nginx 对齐，见 `agent/p11-h3-progress.md`）：
//! 只支持 QUIC v1；不开放 0-RTT（收到即丢弃并计数）；Retry 于 2026-11-14 落地
//! （`retry`，含自建 AES-128-GCM 完整性标签与无状态令牌）；连接迁移与
//! DATAGRAM 扩展仍不实现（登记边界）。

pub mod conn;
pub mod crypto;
pub mod frame;
pub mod packet;
pub mod recovery;
pub mod retry;
pub mod streams;
pub mod transport_params;

pub use conn::{Connection, Event, QuicConfig, QuicError, error_code};
pub use frame::{Ack, Frame as TransportFrame, FrameError};
pub use packet::{PacketError, PacketType, VERSION_1};
pub use retry::{RetryGuard, RetryTokenError};
pub use streams::{Dir, RecvStream, SendStream, Side, StreamError, StreamId};
pub use transport_params::TransportParams;
