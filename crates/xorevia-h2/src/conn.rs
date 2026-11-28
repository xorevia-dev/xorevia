//! 连接级状态：对端 `SETTINGS` 的生效值、`CONTINUATION` 跨帧头部块重组。
//!
//! 头部块重组是 HTTP/2 里少数**必须全局串行**的部分（RFC 9113 §4.3）：
//! `HEADERS` 没带 `END_HEADERS` 时，帧序列里只允许同流的 `CONTINUATION`；
//! 插入任何其它帧（哪怕 `PING`）都是 `PROTOCOL_ERROR`，而且此时 HPACK 动态表
//! 处于"解了一半"的状态，必须关连接而不是重试。nginx 同样在这里直接关连接。

use crate::frame::{Settings, code, flag};
use crate::streams::Violation;

/// 对端 `SETTINGS` 的生效值（RFC 9113 §6.5.2 的默认值）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerSettings {
    /// 我方 **编码器** 可用的动态表上限。
    pub header_table_size: u32,
    /// 对端允许的并发流上限；`u32::MAX` 表示未限制。
    pub max_concurrent_streams: u32,
    /// 对端流初始发送窗口（影响我方 `DATA` 的流级窗口）。
    pub initial_window_size: u32,
    /// 对端能接收的最大帧长（我方发送时不得越界）。
    pub max_frame_size: u32,
    /// 对端声明的头部列表上限（仅用于诊断/主动收敛，不作为硬拒绝）。
    pub max_header_list_size: Option<u32>,
}

impl Default for PeerSettings {
    fn default() -> PeerSettings {
        PeerSettings {
            header_table_size: 4096,
            max_concurrent_streams: u32::MAX,
            initial_window_size: 65_535,
            max_frame_size: crate::frame::MAX_FRAME_SIZE_DEFAULT,
            max_header_list_size: None,
        }
    }
}

impl PeerSettings {
    /// 应用一帧 `SETTINGS`（只覆盖帧里出现的项，其余保持上次值）。
    pub fn apply(&mut self, s: &Settings) {
        if let Some(v) = s.header_table_size {
            self.header_table_size = v;
        }
        if let Some(v) = s.max_concurrent_streams {
            self.max_concurrent_streams = v;
        }
        if let Some(v) = s.initial_window_size {
            self.initial_window_size = v;
        }
        if let Some(v) = s.max_frame_size {
            self.max_frame_size = v;
        }
        if let Some(v) = s.max_header_list_size {
            self.max_header_list_size = Some(v);
        }
    }
}

/// 一个已经拼好的头部块。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompleteBlock {
    pub stream_id: u32,
    pub end_stream: bool,
    /// 完整 HPACK 块（未经解码）。
    pub bytes: Vec<u8>,
}

/// 头部块重组错误。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AssemblyError {
    /// 头部块未完时插入了别的帧（或另一个流的 `CONTINUATION`）。
    Interleaved { expected: u32, got: u32 },
    /// 没有待续块却收到 `CONTINUATION`。
    UnexpectedContinuation,
    /// 头部块超过配置上限。
    TooLarge { stream_id: u32 },
}

impl AssemblyError {
    /// 连接循环应采取的处置。
    ///
    /// 块超限也必须是连接错误：我们在解码前就丢弃了半截块，HPACK 动态表已经和
    /// 对端失步，继续复用连接只会把后续块解错。调用方应在硬上限之外单独做
    /// "解出后的头部列表大小"检查，那种情况才能只重置一条流。
    pub fn violation(self) -> Violation {
        match self {
            AssemblyError::TooLarge { .. } => Violation::Connection(code::ENHANCE_YOUR_CALM),
            AssemblyError::Interleaved { .. } => Violation::Connection(code::PROTOCOL_ERROR),
            AssemblyError::UnexpectedContinuation => Violation::Connection(code::PROTOCOL_ERROR),
        }
    }
}

#[derive(Debug)]
struct Pending {
    stream_id: u32,
    end_stream: bool,
    bytes: Vec<u8>,
}

/// `CONTINUATION` 跨帧重组器。
#[derive(Debug, Default)]
pub struct HeaderBlockAssembler {
    pending: Option<Pending>,
}

impl HeaderBlockAssembler {
    pub fn new() -> HeaderBlockAssembler {
        HeaderBlockAssembler::default()
    }

    /// 是否正处在一个未完成的头部块中（此时除 `CONTINUATION` 外任何帧都非法）。
    pub fn is_pending(&self) -> bool {
        self.pending.is_some()
    }

    pub fn pending_stream(&self) -> Option<u32> {
        self.pending.as_ref().map(|p| p.stream_id)
    }

    /// 收到 `HEADERS`：`fragment` 必须已经剥掉 `PADDED`/`PRIORITY` 附加字节。
    pub fn start(
        &mut self,
        stream_id: u32,
        end_stream: bool,
        fragment: &[u8],
        end_headers: bool,
        max_bytes: usize,
    ) -> Result<Option<CompleteBlock>, AssemblyError> {
        if let Some(p) = &self.pending {
            return Err(AssemblyError::Interleaved {
                expected: p.stream_id,
                got: stream_id,
            });
        }
        if fragment.len() > max_bytes {
            return Err(AssemblyError::TooLarge { stream_id });
        }
        if end_headers {
            return Ok(Some(CompleteBlock {
                stream_id,
                end_stream,
                bytes: fragment.to_vec(),
            }));
        }
        self.pending = Some(Pending {
            stream_id,
            end_stream,
            bytes: fragment.to_vec(),
        });
        Ok(None)
    }

    /// 收到 `CONTINUATION`。
    pub fn continuation(
        &mut self,
        stream_id: u32,
        fragment: &[u8],
        end_headers: bool,
        max_bytes: usize,
    ) -> Result<Option<CompleteBlock>, AssemblyError> {
        let Some(p) = self.pending.as_mut() else {
            return Err(AssemblyError::UnexpectedContinuation);
        };
        if p.stream_id != stream_id {
            return Err(AssemblyError::Interleaved {
                expected: p.stream_id,
                got: stream_id,
            });
        }
        p.bytes.extend_from_slice(fragment);
        if p.bytes.len() > max_bytes {
            let id = p.stream_id;
            self.pending = None;
            return Err(AssemblyError::TooLarge { stream_id: id });
        }
        if !end_headers {
            return Ok(None);
        }
        let done = self.pending.take().expect("刚检查过 pending");
        Ok(Some(CompleteBlock {
            stream_id: done.stream_id,
            end_stream: done.end_stream,
            bytes: done.bytes,
        }))
    }

    /// 流被重置或连接关闭时丢弃半截块（HPACK 状态已不可恢复，调用方通常直接关连接）。
    pub fn abort(&mut self) {
        self.pending = None;
    }
}

/// 剥掉 `HEADERS` 帧的 `PADDED`/`PRIORITY` 附加字节，只留下 HPACK 块片段。
pub fn headers_fragment(flags: u8, body: &[u8]) -> Result<&[u8], crate::frame::Error> {
    let mut start = 0usize;
    let mut end = body.len();
    if flags & flag::PADDED != 0 {
        let pad = *body.first().ok_or(crate::frame::Error::FrameSize)? as usize;
        if pad + 1 > body.len() {
            return Err(crate::frame::Error::FrameSize);
        }
        start += 1;
        end -= pad;
    }
    if flags & flag::PRIORITY != 0 {
        if start + 5 > end {
            return Err(crate::frame::Error::FrameSize);
        }
        start += 5;
    }
    if start > end {
        return Err(crate::frame::Error::FrameSize);
    }
    Ok(&body[start..end])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn begin(a: &mut HeaderBlockAssembler) {
        assert_eq!(
            a.start(1, false, b"abc", false, 1024).unwrap(),
            None,
            "END_HEADERS=0 时必须等待 CONTINUATION"
        );
        assert!(a.is_pending());
    }

    #[test]
    fn headers_with_end_headers_complete_immediately() {
        let mut a = HeaderBlockAssembler::new();
        let done = a.start(3, true, b"xyz", true, 1024).unwrap().unwrap();
        assert_eq!(done.stream_id, 3);
        assert!(done.end_stream);
        assert_eq!(done.bytes, b"xyz");
        assert!(!a.is_pending());
    }

    #[test]
    fn continuation_pieces_are_reassembled_in_order() {
        let mut a = HeaderBlockAssembler::new();
        begin(&mut a);
        assert_eq!(a.continuation(1, b"def", false, 1024).unwrap(), None);
        let done = a.continuation(1, b"ghi", true, 1024).unwrap().unwrap();
        assert_eq!(done.bytes, b"abcdefghi");
        assert!(!done.end_stream);
        assert!(!a.is_pending());
    }

    #[test]
    fn interleaved_frame_in_the_middle_of_a_block_is_connection_error() {
        let mut a = HeaderBlockAssembler::new();
        begin(&mut a);
        assert_eq!(
            a.continuation(3, b"x", true, 1024),
            Err(AssemblyError::Interleaved {
                expected: 1,
                got: 3
            })
        );
        assert_eq!(
            a.start(5, false, b"x", true, 1024),
            Err(AssemblyError::Interleaved {
                expected: 1,
                got: 5
            })
        );
        assert_eq!(
            a.continuation(3, b"x", true, 1024).unwrap_err().violation(),
            Violation::Connection(code::PROTOCOL_ERROR)
        );
    }

    #[test]
    fn continuation_without_headers_is_connection_error() {
        let mut a = HeaderBlockAssembler::new();
        assert_eq!(
            a.continuation(1, b"x", true, 1024),
            Err(AssemblyError::UnexpectedContinuation)
        );
        assert_eq!(
            AssemblyError::UnexpectedContinuation.violation().code(),
            code::PROTOCOL_ERROR
        );
    }

    #[test]
    fn oversized_blocks_are_refused_at_the_stream_level() {
        let mut a = HeaderBlockAssembler::new();
        let err = a.start(1, false, &[0u8; 2048], false, 1024).unwrap_err();
        assert_eq!(err, AssemblyError::TooLarge { stream_id: 1 });
        assert_eq!(
            err.violation(),
            Violation::Connection(code::ENHANCE_YOUR_CALM),
            "块字节超限时无法安全解码，必须关连接"
        );

        let mut b = HeaderBlockAssembler::new();
        begin(&mut b);
        assert_eq!(
            b.continuation(1, &[0u8; 2048], true, 1024),
            Err(AssemblyError::TooLarge { stream_id: 1 })
        );
        assert!(!b.is_pending(), "报错后必须清空半截块");
    }

    #[test]
    fn peer_settings_apply_only_the_present_fields() {
        let mut p = PeerSettings::default();
        assert_eq!(p.max_frame_size, crate::frame::MAX_FRAME_SIZE_DEFAULT);
        assert_eq!(p.max_concurrent_streams, u32::MAX);
        p.apply(&Settings {
            max_concurrent_streams: Some(16),
            initial_window_size: Some(16_384),
            ..Settings::default()
        });
        assert_eq!(p.max_concurrent_streams, 16);
        assert_eq!(p.initial_window_size, 16_384);
        assert_eq!(
            p.max_frame_size,
            crate::frame::MAX_FRAME_SIZE_DEFAULT,
            "未出现的项必须保持原值"
        );
        p.apply(&Settings {
            max_frame_size: Some(32_768),
            ..Settings::default()
        });
        assert_eq!(p.max_frame_size, 32_768);
        assert_eq!(p.initial_window_size, 16_384);
    }

    #[test]
    fn headers_fragment_strips_padding_and_priority() {
        // PADDED(2 字节填充) + PRIORITY(5 字节) + 块 "hi"
        let body = [2u8, 0, 1, 1, 2, 3, b'h', b'i', 0xaa, 0xbb];
        assert_eq!(
            headers_fragment(flag::PADDED | flag::PRIORITY, &body).unwrap(),
            b"hi"
        );
        assert_eq!(headers_fragment(0, b"raw").unwrap(), b"raw");
        assert!(headers_fragment(flag::PADDED, &[9, b'a']).is_err());
        assert!(headers_fragment(flag::PRIORITY, &[0, 1, 2]).is_err());
    }
}
