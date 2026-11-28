//! 处理器门面：`xorevia-handler` + 可选 `xorevia-multipart`，按历史路径 re-export。

pub use xorevia_handler::*;

#[cfg(feature = "multipart")]
pub use xorevia_multipart::{Multipart, MultipartField};

#[cfg(feature = "multipart")]
pub mod multipart {
    //! multipart 提取器（来自 `xorevia-multipart`）
    pub use xorevia_multipart::*;
}
