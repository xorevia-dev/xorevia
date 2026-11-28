//! # xorevia-h2 —— HTTP/2 协议层
//!
//! 与框架其余部分的关系：本 crate 只做**协议编解码与状态机**，不碰监听与线程模型；
//! 接入由 `xorevia-rt` 的连接循环负责：TLS 按 ALPN 分流（`h2` → 本 crate），
//! 明文端点按 h2c（prior knowledge / `Upgrade: h2c`）分流。
//!
//! 完成度（如实标注）：
//!
//! | 部分 | 状态 |
//! |------|------|
//! | 连接前导、帧头与帧类型、`SETTINGS`/`PING`/`GOAWAY`/`RST_STREAM`/`WINDOW_UPDATE`/`DATA` 编解码 | ✅ |
//! | HPACK：整数前缀码、静态表、动态表（含逐出与容量更新）、字面量编解码 | ✅ |
//! | HPACK：Huffman 码表与打包编解码、动态表 | ✅ |
//! | 流状态机、逐流/连接流控窗口、`RST_STREAM`/`GOAWAY`、`PRIORITY` 忽略 | ✅ `streams` |
//! | `CONTINUATION` 与跨帧头部块重组 | ✅ `conn::HeaderBlockAssembler` |
//! | 连接驱动（请求/响应映射、trailers、错误码） | ✅ `session` |
//! | ALPN 分派、h2c（prior knowledge / Upgrade） | ✅ `xorevia-rt` + `h2c` + `prefixed` |
//! | 服务端推送（`PUSH_PROMISE`） | ❌ 对端发来按协议错误处理（nginx 默认也不推送） |

pub mod client;
pub mod conn;
pub mod frame;
pub mod h2c;
pub mod hpack;
pub mod prefixed;
pub mod session;
pub mod streams;

mod huffman;
mod huffman_table;

pub use client::{Client, ClientConfig, ClientError, OutboundRequest};
pub use conn::{AssemblyError, CompleteBlock, HeaderBlockAssembler, PeerSettings};
pub use frame::{Error, FrameType, Head, MAX_FRAME_SIZE_DEFAULT, PREFACE, Settings};
pub use h2c::{PrefaceMatch, UPGRADE_RESPONSE, Upgrade, preface_state, upgrade_request};
pub use hpack::{Decoder, Encoder, Field, HeaderBlock};
pub use prefixed::PrefixedIo;
pub use session::{H2Config, Service, Start, decode_http2_settings, serve};
pub use streams::{State, Stream, Streams, Violation};

/// 本 crate的协议版本标识（诊断用）。
pub const H2_VERSION: &str = "HTTP/2.0";
