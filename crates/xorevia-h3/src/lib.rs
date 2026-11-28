//! # xorevia-h3 —— HTTP/3 与 QUIC 协议层
//!
//! 本 crate 与 `xorevia-h2` 同属"协议层先行"：**不引入 quinn/h3 等任何第三方协议实现**，
//! 传输层（QUIC 包与帧）、头部压缩（QPACK）与应用语义（HTTP/3 帧）都自己写。
//! 唯一的例外是 TLS 1.3：按 [P11 决策](../../../../agent/p11-h3-progress.md) 使用
//! rustls 的 QUIC API（与 nginx 在既有 TLS 库之上做 QUIC 的取向一致），不做自研密码学。
//!
//! ## 完成度（必须如实标注）
//!
//! | 部分 | 状态 |
//! |------|------|
//! | QUIC 变长整数（RFC 9000 §16） | ✅ |
//! | QPACK（RFC 9204）：静态表 99 条、前缀整数、五种表示、动态表与编码器/解码器流指令 | ✅（解码器做全；编码器只用静态表） |
//! | 字符串字面量的 Huffman 编解码（RFC 7541 附录 B，QPACK §4.1.2 直接复用） | ✅ |
//! | HTTP/3 帧（RFC 9114 §7）：DATA/HEADERS/SETTINGS/GOAWAY/MAX_PUSH_ID… | ✅ |
//! | 流类型前缀、控制流状态机（SETTINGS 必须首帧且只一次）、请求流帧检查、push ID 上界单调 | ✅ |
//! | 请求/响应与 `xorevia-core` `Request`/`Response` 的映射、伪头部校验、连接状态机 | ✅ |
//! | QUIC 包格式、分组与帧（RFC 9000 §12/§17）、流状态机、丢包恢复与 NewReno | ✅（每个包号空间一套 Recovery，见 `quic/conn.rs`） |
//! | TLS 1.3 for QUIC（RFC 9001）：Initial 密钥、包保护、头保护、握手驱动 | ✅（rustls quic API；Key Update 已实现） |
//! | Retry（RFC 9000 §17.2.5/§8.1.2 + RFC 9001 §5.8）：自建 AES-128-GCM 完整性标签、无状态 HMAC 令牌、ISCID 校验 | ✅（2026-11-14；`quic/retry.rs`，RFC 9001 A.4 黄金向量钉死） |
//! | 0-RTT | ✅ 明确拒绝（TLS 层 early data 关闭 + 包层丢弃并计数，`early_data_dropped()`） |
//! | 与 `xorevia-rt` 接线（UDP 监听、`Alt-Svc`、与 HTTP/1.1/h2 并行） | ✅（`xorevia-rt` 的 `h3` feature） |
//!
//! ## 三条硬口径
//!
//! 1. **常量只认规范原文**。帧类型、错误码、设置项、流类型都按 RFC 9114 §11.2 与
//!    RFC 9204 §8 的登记表逐条抄录：`MAX_PUSH_ID = 0x0d`、`MAX_FIELD_SECTION_SIZE = 0x06`
//!    这类值凭记忆必错（HPACK 静态表那轮就是这么发现错的）。每条都在测试里钉住锚点。
//! 2. **不猜**。Huffman 位、非法前缀整数、超出动态表容量的指令一律返回类型化错误，
//!    绝不"尽力而为"解出一个看起来合理的头部。
//! 3. **注册表保留值不许出现**。0x1f·N + 0x21 形态的值（0x21、0x40…）按规范不得分配，
//!    收到即视为协议错误。

pub mod error;
pub mod frame;
pub mod h3;
pub mod huffman;
pub mod qpack;
pub mod quic;
pub mod sha256;
pub mod varint;

mod huffman_table;

pub use error::{ErrorCode, error_code_by_name};
pub use frame::{
    ControlEvent, ControlStream, Frame, FrameError, PeerSettings, PushLimits, read as read_frame,
};
pub use qpack::{
    DynamicEntry, DynamicTable, Qpack, QpackError, STATIC_TABLE, StaticEntry, entry_size, read_int,
    write_int,
};
pub use varint::{VarInt, VarIntError};

/// 组件版本标识（诊断用）。
pub const H3_VERSION: &str = concat!("xorevia-h3/", env!("CARGO_PKG_VERSION"));
