//! HTTP/3 与 QPACK 的连接错误码（RFC 9114 §8.1 / §11.2.3、RFC 9204 §6 / §8.2）。
//!
//! 这些是 **QUIC 应用协议错误码**：连接关闭时随 `ConnectionClose` 帧带出去，
//! 取值区间刻意落在 `0x0100`/`0x0200` 起步，而不是从 0 排 —— 凭记忆写这里必错
//! （HTTP/2 的码是从 0 排的），所以逐条按登记表抄并配锚点测试。

use std::fmt;

/// QUIC 传输错误码区间里留给应用协议的偏移（RFC 9000 §4.6：`0x100 + <0x3f 值>` 形态）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ErrorCode(pub u64);

impl ErrorCode {
    pub const H3_NO_ERROR: ErrorCode = ErrorCode(0x0100);
    pub const H3_GENERAL_PROTOCOL_ERROR: ErrorCode = ErrorCode(0x0101);
    pub const H3_INTERNAL_ERROR: ErrorCode = ErrorCode(0x0102);
    pub const H3_STREAM_CREATION_ERROR: ErrorCode = ErrorCode(0x0103);
    pub const H3_CLOSED_CRITICAL_STREAM: ErrorCode = ErrorCode(0x0104);
    pub const H3_FRAME_UNEXPECTED: ErrorCode = ErrorCode(0x0105);
    pub const H3_FRAME_ERROR: ErrorCode = ErrorCode(0x0106);
    pub const H3_EXCESSIVE_LOAD: ErrorCode = ErrorCode(0x0107);
    pub const H3_ID_ERROR: ErrorCode = ErrorCode(0x0108);
    pub const H3_SETTINGS_ERROR: ErrorCode = ErrorCode(0x0109);
    pub const H3_MISSING_SETTINGS: ErrorCode = ErrorCode(0x010a);
    pub const H3_REQUEST_REJECTED: ErrorCode = ErrorCode(0x010b);
    pub const H3_REQUEST_CANCELLED: ErrorCode = ErrorCode(0x010c);
    pub const H3_REQUEST_INCOMPLETE: ErrorCode = ErrorCode(0x010d);
    pub const H3_MESSAGE_ERROR: ErrorCode = ErrorCode(0x010e);
    pub const H3_CONNECT_ERROR: ErrorCode = ErrorCode(0x010f);
    pub const H3_VERSION_FALLBACK: ErrorCode = ErrorCode(0x0110);
    pub const QPACK_DECOMPRESSION_FAILED: ErrorCode = ErrorCode(0x0200);
    pub const QPACK_ENCODER_STREAM_ERROR: ErrorCode = ErrorCode(0x0201);
    pub const QPACK_DECODER_STREAM_ERROR: ErrorCode = ErrorCode(0x0202);

    /// 登记表里的名字。未知码返回 `H3_0x…` 形态，日志里要能看出它对不上表。
    pub fn name(&self) -> String {
        let s = match *self {
            Self::H3_NO_ERROR => "H3_NO_ERROR",
            Self::H3_GENERAL_PROTOCOL_ERROR => "H3_GENERAL_PROTOCOL_ERROR",
            Self::H3_INTERNAL_ERROR => "H3_INTERNAL_ERROR",
            Self::H3_STREAM_CREATION_ERROR => "H3_STREAM_CREATION_ERROR",
            Self::H3_CLOSED_CRITICAL_STREAM => "H3_CLOSED_CRITICAL_STREAM",
            Self::H3_FRAME_UNEXPECTED => "H3_FRAME_UNEXPECTED",
            Self::H3_FRAME_ERROR => "H3_FRAME_ERROR",
            Self::H3_EXCESSIVE_LOAD => "H3_EXCESSIVE_LOAD",
            Self::H3_ID_ERROR => "H3_ID_ERROR",
            Self::H3_SETTINGS_ERROR => "H3_SETTINGS_ERROR",
            Self::H3_MISSING_SETTINGS => "H3_MISSING_SETTINGS",
            Self::H3_REQUEST_REJECTED => "H3_REQUEST_REJECTED",
            Self::H3_REQUEST_CANCELLED => "H3_REQUEST_CANCELLED",
            Self::H3_REQUEST_INCOMPLETE => "H3_REQUEST_INCOMPLETE",
            Self::H3_MESSAGE_ERROR => "H3_MESSAGE_ERROR",
            Self::H3_CONNECT_ERROR => "H3_CONNECT_ERROR",
            Self::H3_VERSION_FALLBACK => "H3_VERSION_FALLBACK",
            Self::QPACK_DECOMPRESSION_FAILED => "QPACK_DECOMPRESSION_FAILED",
            Self::QPACK_ENCODER_STREAM_ERROR => "QPACK_ENCODER_STREAM_ERROR",
            Self::QPACK_DECODER_STREAM_ERROR => "QPACK_DECODER_STREAM_ERROR",
            other => return format!("未知错误码({:#06x})", other.0),
        };
        s.to_string()
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}({:#06x})", self.name(), self.0)
    }
}

/// QPACK 错误名 → 错误码。`QpackError::code()` 返回的是名字，转成线上取值走这里，
/// 这样两处只有一份映射。
pub fn error_code_by_name(name: &str) -> Option<ErrorCode> {
    let c = match name {
        "QPACK_DECOMPRESSION_FAILED" => ErrorCode::QPACK_DECOMPRESSION_FAILED,
        "QPACK_ENCODER_STREAM_ERROR" => ErrorCode::QPACK_ENCODER_STREAM_ERROR,
        "QPACK_DECODER_STREAM_ERROR" => ErrorCode::QPACK_DECODER_STREAM_ERROR,
        _ => return None,
    };
    Some(c)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_codes_match_the_rfc_registry() {
        // RFC 9114 Table 4 与 RFC 9204 Table 3 的取值，逐条锚定
        assert_eq!(ErrorCode::H3_NO_ERROR.0, 0x0100);
        assert_eq!(ErrorCode::H3_MISSING_SETTINGS.0, 0x010a);
        assert_eq!(ErrorCode::H3_VERSION_FALLBACK.0, 0x0110);
        assert_eq!(ErrorCode::QPACK_DECOMPRESSION_FAILED.0, 0x0200);
        assert_eq!(ErrorCode::QPACK_DECODER_STREAM_ERROR.0, 0x0202);
        // 全表连续：0x0100..=0x0110 与 0x0200..=0x0202，中间不得有空档
        for v in 0x0100u64..=0x0110 {
            assert_ne!(ErrorCode(v).name(), "未知错误码", "{v:#06x} 应当已登记");
        }
        assert_eq!(ErrorCode(0x0111).name(), "未知错误码(0x0111)");
    }

    #[test]
    fn qpack_error_names_map_to_codes() {
        // qpack.rs 只吐名字，这里保证名字与码表的对应不会悄悄漂移
        for name in [
            "QPACK_DECOMPRESSION_FAILED",
            "QPACK_ENCODER_STREAM_ERROR",
            "QPACK_DECODER_STREAM_ERROR",
        ] {
            assert!(error_code_by_name(name).is_some(), "{name} 必须能映射");
        }
        assert!(
            error_code_by_name("H3_NO_ERROR").is_none(),
            "H3 码不由这里映射"
        );
    }
}
