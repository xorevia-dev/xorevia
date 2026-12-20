//! QUIC 流标识与收发缓冲（RFC 9000 §2.1、§3、§4）。
//!
//! 三件容易混淆的事，这里用类型而不是注释来区分：
//!
//! - **流 ID 的低两位不是"编号"**：bit0 是发起方（0 客户端 / 1 服务端），
//!   bit1 是方向（0 双向 / 1 单向），序号在 bit2 以上。把 ID 直接当数组下标是错的。
//! - **接收要按偏移重组**：QUIC 允许同一流上的 STREAM 帧乱序到达；不能假设顺序，
//!   否则丢一个包就把后半段当成前半段。
//! - **流控按"已接收字节数"而不是"最大偏移"**：重传的同一段字节只计一次，
//!   否则对端重传就能把自己的窗口算爆。

use std::collections::BTreeMap;
use std::fmt;

/// 发起方。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Side {
    Client,
    Server,
}

impl Side {
    fn bit(self) -> u64 {
        match self {
            Side::Client => 0,
            Side::Server => 1,
        }
    }
}

/// 流方向。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dir {
    Bidi,
    Uni,
}

impl Dir {
    fn bit(self) -> u64 {
        match self {
            Dir::Bidi => 0,
            Dir::Uni => 1,
        }
    }
}

/// 一个合法的流 ID（构造时校验低两位的组合）。
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StreamId(u64);

impl StreamId {
    pub fn new(initiator: Side, dir: Dir, seq: u64) -> StreamId {
        debug_assert!(seq < (1 << 60), "序号超出 62 位能表达的范围");
        StreamId((seq << 2) | (dir.bit() << 1) | initiator.bit())
    }

    pub fn get(self) -> u64 {
        self.0
    }

    /// 从线上收到的原始 ID 还原。低两位的语义由 [`Self::initiator`]/[`Self::dir`] 解释，
    /// 因此不需要（也无法）在这里校验"构造是否合法"。
    pub fn from_raw(id: u64) -> StreamId {
        StreamId(id)
    }

    pub fn initiator(self) -> Side {
        if self.0 & 1 == 0 {
            Side::Client
        } else {
            Side::Server
        }
    }

    pub fn dir(self) -> Dir {
        if self.0 & 2 == 0 { Dir::Bidi } else { Dir::Uni }
    }

    pub fn seq(self) -> u64 {
        self.0 >> 2
    }

    /// 本端作为服务端时，这个流是不是"我们可以写"的方向。
    pub fn writable_by_server(self) -> bool {
        match (self.initiator(), self.dir()) {
            // 客户端发起的双向流：服务端可以写响应
            (Side::Client, Dir::Bidi) => true,
            // 服务端自己发起的单向流：服务端可以写
            (Side::Server, Dir::Uni) => true,
            _ => false,
        }
    }

    /// 本端作为服务端时，这个流是不是"我们可以读"的方向。
    pub fn readable_by_server(self) -> bool {
        matches!(
            (self.initiator(), self.dir()),
            (Side::Client, Dir::Bidi) | (Side::Client, Dir::Uni) | (Side::Server, Dir::Bidi)
        )
    }
}

impl fmt::Display for StreamId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// 发送流：保存**尚未被 ACK 完整覆盖**的数据，按偏移切片交给包组装器。
///
/// 重传需要能按偏移重新取到同一段字节，因此数据不能"发出去就丢"；但对端 ACK
/// 覆盖到的连续前缀已经不再需要，可以从缓冲里裁掉（见 [`SendStream::trim_to`]），
/// 否则一个大文件响应的内存占用会与文件大小成正比。
///
/// `data` 是绝对偏移 `[base, base + data.len())` 的窗口，两个偏移都保持绝对值语义，
/// 这样 ACK/重传/流控记账不需要因为裁剪而整体平移。
#[derive(Debug)]
pub struct SendStream {
    pub id: StreamId,
    /// 尚未被 ACK 覆盖的数据，首字节对应绝对偏移 `base`。
    data: Vec<u8>,
    /// `data[0]` 的绝对偏移（已从缓冲区裁掉的前缀长度）。
    pub base: u64,
    /// 已经排入待发包的偏移。
    pub next_offset: u64,
    /// 对端确认过的连续偏移（用于回收/统计）。
    pub acked_offset: u64,
    /// 对端允许的最大偏移（初始值来自传输参数，之后由 MAX_STREAM_DATA 抬高）。
    pub max_data: u64,
    /// 流是否已由本端宣告结束（FIN 已排入）。
    pub fin_sent: bool,
    /// 本端是否被对端 STOP_SENDING 或主动 RST。
    pub reset: bool,
}

impl SendStream {
    pub fn new(id: StreamId, max_data: u64) -> SendStream {
        SendStream {
            id,
            data: Vec::new(),
            base: 0,
            next_offset: 0,
            acked_offset: 0,
            max_data,
            fin_sent: false,
            reset: false,
        }
    }

    /// 追加数据（HTTP/3 响应体与 CRYPTO 之外的流都用这条路径）。
    pub fn push(&mut self, bytes: &[u8]) {
        self.data.extend_from_slice(bytes);
    }

    /// 数据末尾的绝对偏移（含已被裁掉的前缀）。
    pub fn len(&self) -> u64 {
        self.base + self.data.len() as u64
    }

    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    /// 裁掉 `[base, safe)` 的已确认前缀。`safe` 必须不超过 `next_offset`，
    /// 且覆盖所有仍在途（已发未 ACK / 待重传）片段的下界——由连接层保证。
    pub fn trim_to(&mut self, safe: u64) {
        let drop = safe.saturating_sub(self.base);
        if drop == 0 {
            return;
        }
        let n = (drop as usize).min(self.data.len());
        self.data.drain(..n);
        self.base += n as u64;
        self.acked_offset = self.acked_offset.max(self.base);
    }

    /// 可发的连续区间：`[next_offset, min(max_data, 数据末尾))`。
    pub fn writable(&self, wanted: u64) -> Option<(u64, u64)> {
        if self.reset {
            return None;
        }
        let end = self.len().min(self.max_data);
        if self.next_offset >= end {
            // 数据已经全部排完但还差 FIN：让调用方发一个零长 FIN 帧
            if self.fin_sent || self.next_offset != self.len() {
                return None;
            }
            return Some((self.next_offset, end));
        }
        let stop = end.min(self.next_offset.saturating_add(wanted.max(1)));
        Some((self.next_offset, stop))
    }

    pub fn data_between(&self, start: u64, end: u64) -> &[u8] {
        let s = start.saturating_sub(self.base) as usize;
        let e = end.saturating_sub(self.base) as usize;
        if s >= e {
            return &[];
        }
        &self.data[s..e.min(self.data.len())]
    }
}

/// 单条接收流暂存乱序段的条目上限。1 字节的稀疏 STREAM 帧可以在 offset
/// 1,2,3,… 上堆出数万个条目而流控窗口从不推进（偏移 0 始终没到）；
/// 与 CRYPTO 的 pending 表同口径封顶，超限按 FLOW_CONTROL_ERROR 关连接。
const MAX_PENDING_ENTRIES: usize = 4096;

/// 接收流：按偏移重组，并用"已确认字节数"驱动连接级/流级流控。
#[derive(Debug)]
pub struct RecvStream {
    pub id: StreamId,
    /// 按偏移暂存的乱序数据（段之间可能重叠，`advance` 会裁掉重复部分）。
    pending: BTreeMap<u64, Vec<u8>>,
    /// 已连续收到的字节（从偏移 0 起），也等于下一个期望偏移。
    delivered: Vec<u8>,
    pub next_offset: u64,
    /// 对端宣告的最终大小（FIN 帧的 offset + len）。
    pub final_size: Option<u64>,
    /// 本端通告的最大偏移（流控上限）。
    pub max_data: u64,
    /// 单次增量窗口大小（MAX_STREAM_DATA 抬高时按它前进）。
    pub window: u64,
    /// 已交付给应用层的字节数（= 流控里的"已消费"）。
    pub consumed: u64,
    /// 本端是否已发 RST_STREAM（此后不再把数据交给应用层）。
    pub reset: bool,
}

impl RecvStream {
    pub fn new(id: StreamId, max_data: u64) -> RecvStream {
        RecvStream {
            id,
            pending: BTreeMap::new(),
            delivered: Vec::new(),
            next_offset: 0,
            final_size: None,
            max_data,
            window: max_data,
            consumed: 0,
            reset: false,
        }
    }

    /// 收一段数据。返回本次**新**收到的字节数（用于连接级流控计数）。
    ///
    /// 超出 `max_data` 是 `FLOW_CONTROL_ERROR`；与 FIN 宣告的最终大小冲突是
    /// `FINAL_SIZE_ERROR`。这里返回类型化错误，由连接层映射成 CONNECTION_CLOSE。
    pub fn receive(&mut self, offset: u64, data: &[u8], fin: bool) -> Result<usize, StreamError> {
        let end = offset
            .checked_add(data.len() as u64)
            .ok_or(StreamError::FinalSize)?;
        if end > self.max_data {
            return Err(StreamError::FlowControl);
        }
        if let Some(fs) = self.final_size
            && end > fs
        {
            return Err(StreamError::FinalSize);
        }
        if fin {
            match self.final_size {
                Some(fs) if fs != end => return Err(StreamError::FinalSize),
                _ => self.final_size = Some(end),
            }
        }

        // 已经交付的区段直接丢掉（重传最多整段重复）
        let mut start = offset;
        let mut bytes = data;
        if start < self.next_offset {
            let skip = (self.next_offset - start) as usize;
            if skip >= bytes.len() {
                return Ok(0);
            }
            bytes = &bytes[skip..];
            start = self.next_offset;
        }
        if bytes.is_empty() {
            return Ok(0);
        }
        // 同一偏移已有更长或等长的段：说明是重传，直接忽略，别覆盖掉更完整的数据
        if let Some(existing) = self.pending.get(&start)
            && existing.len() >= bytes.len()
        {
            return Ok(0);
        }
        // 上限是为了防止永不填补的空洞堆条目；同偏移重传和恰好接上连续区的段
        // 不会增加永久空洞，必须放行。尤其 offset 0 到达时会连带推进整段 pending，
        // 若在满表时误杀它，合法的乱序数据反而会导致连接关闭。
        if !self.pending.contains_key(&start)
            && start != self.next_offset
            && self.pending.len() >= MAX_PENDING_ENTRIES
        {
            return Err(StreamError::FlowControl);
        }
        let before = self.pending_len();
        let old_total = self.next_offset + before as u64;
        self.pending.insert(start, bytes.to_vec());
        self.advance();
        // "新收到"按唯一字节统计：连续区 + 暂存区的总量增量，而不是本次调用碰到的字节数。
        // 用后者会把此前已暂存的字节重复计入连接级流控。
        let new_total = self.next_offset + self.pending_len() as u64;
        Ok(new_total.saturating_sub(old_total) as usize)
    }

    /// 把 pending 里能与连续区接上的段并进 `delivered`。
    fn advance(&mut self) {
        loop {
            if let Some(mut chunk) = self.pending.remove(&self.next_offset) {
                self.next_offset += chunk.len() as u64;
                self.delivered.append(&mut chunk);
                continue;
            }
            // 有段从连续区之前开始、跨过连续区：只取越过的那部分
            let overlapping = self
                .pending
                .range(..self.next_offset)
                .next_back()
                .map(|(&k, v)| (k, v.len() as u64));
            match overlapping {
                Some((k, len)) if k + len > self.next_offset => {
                    let mut chunk = self.pending.remove(&k).expect("刚查到");
                    let skip = (self.next_offset - k) as usize;
                    let tail = chunk.split_off(skip);
                    self.next_offset += tail.len() as u64;
                    self.delivered.extend_from_slice(&tail);
                    continue;
                }
                _ => break,
            }
        }
        // 连续区之后不可能再出现更小的键；清掉它们避免内存滞留
        let next = self.next_offset;
        self.pending.retain(|&k, _| k >= next);
    }

    fn pending_len(&self) -> usize {
        self.pending.values().map(Vec::len).sum()
    }

    /// 本端是否已完整收到（连续偏移到达最终大小）。
    pub fn is_complete(&self) -> bool {
        matches!(self.final_size, Some(fs) if self.next_offset >= fs)
    }

    /// 取走连续区里还没交付给应用层的数据。
    pub fn take(&mut self) -> Vec<u8> {
        if self.delivered.is_empty() {
            return Vec::new();
        }
        self.consumed += self.delivered.len() as u64;
        std::mem::take(&mut self.delivered)
    }

    /// 是否需要抬高 `MAX_STREAM_DATA`：剩余可收额度不足半个窗口。
    ///
    /// 不能用"未消费字节"判断：连接层每次收到 STREAM 帧就 `take()` 交付给应用层，
    /// `consumed` 立即追平 `next_offset`，按未消费量算会永远为 0、窗口停在初始值
    /// （大报体超过 64KB 后就再也进不来）。按剩余额度推进才能持续接收；
    /// 应用层缓冲由 h3 的 `max_body_bytes` 自行兜底。
    pub fn should_extend_window(&self) -> bool {
        self.max_data.saturating_sub(self.next_offset) * 2 <= self.window
    }

    /// 抬高流控窗口，返回新的绝对上限（供连接层发 MAX_STREAM_DATA）。
    pub fn extend_window(&mut self) -> u64 {
        self.max_data = self.next_offset.saturating_add(self.window);
        self.max_data
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StreamError {
    FlowControl,
    FinalSize,
}

impl fmt::Display for StreamError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FlowControl => write!(f, "流级流控超限"),
            Self::FinalSize => write!(f, "与 FIN 宣告的最终大小冲突"),
        }
    }
}

impl std::error::Error for StreamError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sparse_out_of_order_segments_are_bounded() {
        let mut s = RecvStream::new(StreamId::new(Side::Client, Dir::Bidi, 0), 1_000_000);
        // offset 0 始终不到达：窗口不会推进，但 1 字节的稀疏段仍会建条目。
        for offset in 1..=MAX_PENDING_ENTRIES as u64 {
            s.receive(offset, b"x", false).expect("上限内应接受");
        }
        assert!(matches!(
            s.receive(MAX_PENDING_ENTRIES as u64 + 1, b"x", false),
            Err(StreamError::FlowControl)
        ));
    }

    #[test]
    fn full_pending_table_still_accepts_the_gap_filling_offset_zero() {
        let mut s = RecvStream::new(StreamId::new(Side::Client, Dir::Bidi, 0), 1_000_000);
        for offset in 1..=MAX_PENDING_ENTRIES as u64 {
            s.receive(offset, b"x", false).expect("先填满空洞表");
        }
        // 这一段会把全部连续空洞接上；满表不能成为拒绝它的理由。
        s.receive(0, b"x", false)
            .expect("补洞段即使到达时表已满也必须接受");
        assert_eq!(s.next_offset, MAX_PENDING_ENTRIES as u64 + 1);
        assert!(s.pending.is_empty());
        assert_eq!(s.take().len(), MAX_PENDING_ENTRIES + 1);
    }

    #[test]
    fn stream_id_bit_layout() {
        // 客户端双向第 0 条 = 0x00；服务端双向 = 0x01；客户端单向 = 0x02；服务端单向 = 0x03
        assert_eq!(StreamId::new(Side::Client, Dir::Bidi, 0).get(), 0);
        assert_eq!(StreamId::new(Side::Server, Dir::Bidi, 0).get(), 1);
        assert_eq!(StreamId::new(Side::Client, Dir::Uni, 0).get(), 2);
        assert_eq!(StreamId::new(Side::Server, Dir::Uni, 0).get(), 3);
        assert_eq!(StreamId::new(Side::Client, Dir::Bidi, 5).get(), 20);
    }

    #[test]
    fn id_accessors_round_trip() {
        for (side, dir, seq) in [
            (Side::Client, Dir::Bidi, 0u64),
            (Side::Server, Dir::Uni, 7),
            (Side::Client, Dir::Uni, 19),
            (Side::Server, Dir::Bidi, 3),
        ] {
            let id = StreamId::new(side, dir, seq);
            assert_eq!(id.initiator(), side);
            assert_eq!(id.dir(), dir);
            assert_eq!(id.seq(), seq);
        }
    }

    #[test]
    fn server_read_write_capabilities_match_direction() {
        let client_bidi = StreamId::new(Side::Client, Dir::Bidi, 0);
        assert!(client_bidi.writable_by_server() && client_bidi.readable_by_server());

        let client_uni = StreamId::new(Side::Client, Dir::Uni, 2);
        assert!(!client_uni.writable_by_server() && client_uni.readable_by_server());

        let server_uni = StreamId::new(Side::Server, Dir::Uni, 5);
        assert!(server_uni.writable_by_server() && !server_uni.readable_by_server());
    }

    #[test]
    fn recv_reassembles_out_of_order_bytes() {
        let id = StreamId::new(Side::Client, Dir::Bidi, 0);
        let mut r = RecvStream::new(id, 100);
        // 先收后半段，再收前半段
        assert_eq!(r.receive(5, b"world", false).unwrap(), 5);
        assert_eq!(r.next_offset, 0);
        assert_eq!(r.receive(0, b"hello", false).unwrap(), 5);
        assert_eq!(r.next_offset, 10);
        assert!(!r.is_complete(), "没有 FIN 时不能算完整");
        assert_eq!(r.receive(10, b"", true).unwrap(), 0);
        assert!(r.is_complete());
        assert_eq!(r.final_size, Some(10));
    }

    #[test]
    fn duplicate_bytes_are_not_double_counted() {
        let mut r = RecvStream::new(StreamId::new(Side::Client, Dir::Bidi, 1), 100);
        assert_eq!(r.receive(0, b"abc", false).unwrap(), 3);
        // 完全重复的一段：新增 0
        assert_eq!(r.receive(0, b"abc", false).unwrap(), 0);
        // 部分重叠：只有 2 字节是新的
        assert_eq!(r.receive(2, b"cde", false).unwrap(), 2);
        assert_eq!(r.next_offset, 5);
    }

    #[test]
    fn flow_control_and_final_size_violations_are_distinct() {
        let mut r = RecvStream::new(StreamId::new(Side::Client, Dir::Bidi, 2), 10);
        assert_eq!(
            r.receive(0, b"01234567890", false),
            Err(StreamError::FlowControl)
        );

        let mut r = RecvStream::new(StreamId::new(Side::Client, Dir::Bidi, 3), 100);
        r.receive(0, b"abc", true).unwrap();
        assert_eq!(
            r.receive(3, b"d", false),
            Err(StreamError::FinalSize),
            "越过 FIN 之后不能再发"
        );
    }

    #[test]
    fn send_stream_respects_max_data() {
        let mut s = SendStream::new(StreamId::new(Side::Client, Dir::Bidi, 0), 4);
        s.push(b"abcdef");
        assert_eq!(s.writable(100), Some((0, 4)), "只能发到 MAX_STREAM_DATA");
        s.next_offset = 4;
        assert_eq!(s.writable(100), None);
        s.max_data = 6;
        assert_eq!(s.writable(100), Some((4, 6)));
    }

    #[test]
    fn send_stream_trims_acked_prefix_but_keeps_absolute_offsets() {
        let mut s = SendStream::new(StreamId::new(Side::Client, Dir::Bidi, 0), 1000);
        s.push(b"0123456789");
        s.next_offset = 6;
        s.trim_to(6);
        assert_eq!(s.base, 6);
        assert_eq!(s.acked_offset, 6);
        // 逻辑长度不变，后续偏移仍然是绝对的
        assert_eq!(s.len(), 10);
        assert_eq!(s.data_between(6, 10), b"6789");
        assert_eq!(s.writable(100), Some((6, 10)));
        s.push(b"ab");
        assert_eq!(s.len(), 12);
        assert_eq!(s.data_between(10, 12), b"ab");
    }

    #[test]
    fn window_advances_as_data_is_consumed() {
        let mut r = RecvStream::new(StreamId::new(Side::Client, Dir::Bidi, 0), 100);
        assert!(!r.should_extend_window(), "初始窗口还满着");
        // 收 51 字节后只剩 49 的可收额度，不足半个窗口 → 需要抬窗口
        r.receive(0, &[0u8; 51], false).unwrap();
        assert!(r.should_extend_window());
        assert_eq!(r.extend_window(), 151, "新上限 = 已收 + 一个窗口");
        assert!(!r.should_extend_window(), "抬完窗口后可以继续收");
    }
}
