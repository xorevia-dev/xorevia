//! 内部通用工具：时间缓存、类型映射、分片表、缓冲池、字符串辅助、地址切分。
//!
//! 这些工具不对外暴露框架 API 语义，但被 HTTP 内核、静态引擎、限流器等复用。

pub mod addr;
pub mod buf;
pub mod clock;
pub mod extensions;
pub mod pem;
pub mod proxy_protocol;
pub mod query_de;
pub mod release;
pub mod sharded;
pub mod str;
