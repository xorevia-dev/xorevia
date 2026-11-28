//! QUIC 连接驱动（服务端）：把包/帧/流/恢复/流控与 TLS 1.3 接成一台可用的传输。
//!
//! ## 状态机（RFC 9000 §7）
//!
//! ```text
//! 收首个 Initial ──► 建 TLS、派生 Initial 密钥、回 ACK
//!        │
//!        ├─ 收 ClientHello ──► 发 ServerHello（Initial 空间）
//!        ├─ 密钥切换        ──► 证书/Finished（Handshake 空间）
//!        ├─ 收 Finished     ──► 1-RTT 密钥、HANDSHAKE_DONE、HandshakeDone 事件
//!        └─ 之后：STREAM 帧 ↔ 应用层事件/发送队列
//! ```
//!
//! ## 与 nginx 对齐的三个选择
//!
//! 1. **不做 Retry、不做 0-RTT**：nginx 默认也不强制 Retry、`ssl_early_data` 默认关闭；
//!    首版把"拒绝 early data"写死，避免重放防护缺口。
//! 2. **不实现连接迁移**：`PATH_CHALLENGE` 只回 `PATH_RESPONSE`，不换路径。
//! 3. **ACK 随包即时带出**，不做延迟 ACK 定时器；代价是上行小包多时 ACK 偏多。
//!
//! ## 已知首版简化（记录在 `agent/p11-h3-progress.md`）
//!
//! - 每个包号空间各有一套 `Recovery`（拥塞窗口因此不是连接级全局，而是按空间独立）；
//! - Key Update 已支持：消费对端相位翻转，并按 `KEY_UPDATE_PACKETS` 周期主动发起；
//! - 不做 datagram 级 pacing。

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::quic::{DirectionalKeys, KeyChange, Keys};

use crate::quic::crypto;
use crate::quic::frame::{self, Ack, Frame, ty};
use crate::quic::packet::{self, PacketError, PacketType, VERSION_1};
use crate::quic::recovery::Recovery;
use crate::quic::streams::{Dir, RecvStream, SendStream, Side, StreamError, StreamId};
use crate::quic::transport_params::TransportParams;
use crate::varint::VarInt;

/// QUIC 传输错误码（RFC 9000 §20.1）。数值必须与规范一致。
pub mod error_code {
    pub const NO_ERROR: u64 = 0x00;
    pub const INTERNAL_ERROR: u64 = 0x01;
    pub const CONNECTION_REFUSED: u64 = 0x02;
    pub const FLOW_CONTROL_ERROR: u64 = 0x03;
    pub const STREAM_LIMIT_ERROR: u64 = 0x04;
    pub const STREAM_STATE_ERROR: u64 = 0x05;
    pub const FINAL_SIZE_ERROR: u64 = 0x06;
    pub const FRAME_ENCODING_ERROR: u64 = 0x07;
    pub const TRANSPORT_PARAMETER_ERROR: u64 = 0x08;
    pub const PROTOCOL_VIOLATION: u64 = 0x0a;
    pub const CRYPTO_BUFFER_EXCEEDED: u64 = 0x0d;
}

const SPACES: usize = 3;
const TAG_LEN: usize = 16;
/// 单包明文预算（1200 的 UDP 载荷减去头/包号/tag 的余量）。
const FRAME_BUDGET: usize = 1100;
/// CONNECTION_CLOSE 里的 reason 上限：长度不受控会把整包撑爆。
const MAX_CLOSE_REASON: usize = 256;
/// 1-RTT 空间每成功发送这么多包就主动发起一次 Key Update（定期 rekey）。
const KEY_UPDATE_PACKETS: u64 = 1024;
/// ACK 窗口：`recv_pns` 只保留最近的这么多包号（修复"每包插入从不清理"的
/// 无界增长——攻击者握手后灌海量 1 字节 PING 就能把集合撑到数 GB）。
/// 与真实实现（quinn/aioquic 的活动 ACK 窗口）同量级。被裁掉的旧包号不再
/// 出现在 ACK range 里：对端若尚未确认会伪重传，本端重新去重/重新 ACK，
/// 没有正确性问题，只是多一轮报文。
const ACK_WINDOW: u64 = 4096;
/// 单个包号空间的 CRYPTO 重组缓冲上限（乱序片段的 pending 总量）。
/// 真实握手数据 < 4KB，64KB 已经是 16 倍余量；超限按 RFC 9000 §20.1 的
/// `CRYPTO_BUFFER_EXCEEDED` 关连接——攻击者用高偏移碎片就能让无上限的
/// BTreeMap 线性吸血。
const CRYPTO_PENDING_MAX: usize = 64 * 1024;
/// CRYPTO 重组缓冲的条目数上限：防"每片 1 字节"的变体——字节总量不超限但
/// BTreeMap 条目数爆炸，会让每次插入都退化成大遍历。
const CRYPTO_PENDING_ENTRIES_MAX: usize = 4096;
/// 待发控制帧队列（extra）的条目上限。extra 只在收到对应 ACK 时出队（见
/// `Frame::Ack` 分支），PTO 只清 `sent` 不移除条目；对端不 ACK 并持续灌
/// STOP_SENDING / 触发流控窗口更新，队列就会无界增长，最终把内存吃光。
/// 这是入站驱动的队列，必须封顶：触顶按 INTERNAL_ERROR 关连接，把"可控的
/// 关连接"留在"不可控的 OOM"之前。
const EXTRA_QUEUE_MAX: usize = 4096;

/// 控制帧入队的唯一封顶实现。抽成自由函数是为了能在不构造完整 `Connection`
/// 的前提下，直接钉住"队列不会无界增长"这条性质（Connection 需要 TLS 配置）。
fn enqueue_capped<T>(q: &mut VecDeque<T>, item: T, cap: usize) -> bool {
    if q.len() >= cap {
        return false;
    }
    q.push_back(item);
    true
}

/// STOP_SENDING 只对"本端确在发送、且尚未 reset"的流回 RESET_STREAM。
/// 返回 `final_size`；`None` = 这一帧必须被忽略。旧实现无条件返回 `Some(0)`，
/// 于是任意伪造/重复的流 ID 都能往 `extra` 队列塞一帧。
fn stop_sending_final_size(entry: Option<&mut StreamEntry>) -> Option<u64> {
    match entry {
        Some(e) => match e.send.as_mut() {
            Some(send) if !send.reset => {
                send.reset = true;
                Some(send.next_offset)
            }
            _ => None,
        },
        None => None,
    }
}

/// 跳过 0-RTT 包后，同一 UDP 数据报里下一个包的起始偏移。
/// `None` 表示 end 没有前进：继续处理会原地死循环，必须终止本数据报。
fn next_packet_at(at: usize, end: usize) -> Option<usize> {
    (end > at).then_some(end)
}

/// 反放大闸门的"下一个数据报"预估长度。build_packet 产出的数据报上界约为
/// ACK（≤64 段 × ≤4B ≈ 264B）+ FRAME_BUDGET(1100) + 头部（≤~50B）≈ 1.4KB；
/// 取 1500 留余量。闸门必须按"最坏情况下一个包"预估——发送闸门放在
/// build_packet 之前，绝不允许"先建包再丢弃"（那样包号/恢复状态已经被推进）。
const AMPLIFICATION_ESTIMATE: u64 = 1500;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Space {
    Initial,
    Handshake,
    Data,
}

impl Space {
    fn idx(self) -> usize {
        match self {
            Space::Initial => 0,
            Space::Handshake => 1,
            Space::Data => 2,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum QuicError {
    /// 包头/帧本身不合法（对端违反协议）。
    Protocol(&'static str, u64),
    /// TLS 握手失败（证书、ALPN、版本等）。
    Tls(String),
    /// AEAD 解密失败：丢包（不关连接）或密钥错误。
    Decrypt,
    /// 连接已被本端或对端关闭。
    Closed { code: u64, reason: String },
}

impl std::fmt::Display for QuicError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            QuicError::Protocol(m, c) => write!(f, "QUIC 协议错误 {m}（码 {c:#x}）"),
            QuicError::Tls(m) => write!(f, "TLS 握手失败: {m}"),
            QuicError::Decrypt => write!(f, "AEAD 解密失败"),
            QuicError::Closed { code, reason } => write!(f, "连接已关闭（{code:#x}）: {reason}"),
        }
    }
}

impl std::error::Error for QuicError {}

/// 应用可见的连接事件。HTTP/3 层据此把 STREAM 字节喂给自己的帧解析器。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// TLS 握手完成、1-RTT 密钥可用（HTTP/3 此时才能开控制流）。
    HandshakeDone,
    /// 某个流上有新数据（已按偏移重组、连续）。
    Stream { id: u64, data: Vec<u8>, fin: bool },
    /// 对端发了 RST_STREAM。
    StreamReset { id: u64, code: u64 },
    /// 连接关闭（本端或对端）。
    Closed { code: u64, reason: String },
}

#[derive(Clone, Copy, Debug)]
pub struct QuicConfig {
    pub initial_max_data: u64,
    pub initial_stream_window: u64,
    pub max_streams: u64,
}

impl Default for QuicConfig {
    fn default() -> Self {
        QuicConfig {
            initial_max_data: 16 << 20,
            initial_stream_window: 64 << 10,
            max_streams: 100,
        }
    }
}

/// CRYPTO 帧的接收重组：按偏移接续，返回本次新增的连续字节。
#[derive(Default, Debug)]
struct CryptoIn {
    next: u64,
    pending: BTreeMap<u64, Vec<u8>>,
}

impl CryptoIn {
    /// pending（尚未拼成连续段）的唯一字节总量——反放大配额与缓冲上限的口径。
    fn pending_bytes(&self) -> usize {
        self.pending.values().map(Vec::len).sum()
    }

    /// pending 的条目数（BTreeMap 大小）：防"每片 1 字节"把条目数撑爆。
    fn pending_entries(&self) -> usize {
        self.pending.len()
    }

    fn receive(&mut self, offset: u64, data: &[u8]) -> Vec<u8> {
        let mut start = offset;
        let mut bytes = data;
        if start < self.next {
            let skip = (self.next - start) as usize;
            if skip >= bytes.len() {
                return Vec::new();
            }
            bytes = &bytes[skip..];
            start = self.next;
        }
        if bytes.is_empty() {
            return Vec::new();
        }
        if let Some(existing) = self.pending.get(&start)
            && existing.len() >= bytes.len()
        {
            return Vec::new();
        }
        self.pending.insert(start, bytes.to_vec());
        let mut out = Vec::new();
        loop {
            if let Some(mut chunk) = self.pending.remove(&self.next) {
                self.next += chunk.len() as u64;
                out.append(&mut chunk);
                continue;
            }
            let overlapping = self
                .pending
                .range(..self.next)
                .next_back()
                .map(|(&k, v)| (k, v.len() as u64));
            match overlapping {
                Some((k, len)) if k + len > self.next => {
                    let mut chunk = self.pending.remove(&k).expect("刚查到");
                    let skip = (self.next - k) as usize;
                    let tail = chunk.split_off(skip);
                    self.next += tail.len() as u64;
                    out.extend_from_slice(&tail);
                    continue;
                }
                _ => break,
            }
        }
        let next = self.next;
        self.pending.retain(|&k, _| k >= next);
        out
    }
}

/// 待发的 CRYPTO 片段。`sent` 是"最近一次承载它的包号"，用于 ACK/丢包重排。
#[derive(Debug)]
struct CryptoChunk {
    offset: u64,
    data: Vec<u8>,
    sent: Option<u64>,
    acked: bool,
}

#[derive(Debug)]
struct StreamEntry {
    send: Option<SendStream>,
    recv: Option<RecvStream>,
    /// FIN 已经交给发送队列（数据全部排完后附在最后一个 STREAM 帧上）。
    fin_queued: bool,
}

#[derive(Clone, Copy, Debug)]
struct StreamChunk {
    id: u64,
    offset: u64,
    len: u64,
    fin: bool,
}

/// 与加密空间无关的控制帧（RESET_STREAM / MAX_DATA / MAX_STREAM_DATA 等）。
///
/// 这些帧不是幂等的“顺手再发一次就行”吗？流量控制帧恰恰必须可重传：丢一次
/// `MAX_STREAM_DATA`，对端发送窗口就永久停在旧值，业务侧看起来就是“某条流莫名卡死”。
/// `sent` 记录最近承载它的包号；ACK 到达即移出队列，丢包判定后清空重发。
#[derive(Debug)]
struct ExtraFrame {
    space: Space,
    data: Vec<u8>,
    sent: Option<u64>,
}

impl ExtraFrame {
    fn new(space: Space, data: Vec<u8>) -> ExtraFrame {
        ExtraFrame {
            space,
            data,
            sent: None,
        }
    }
}

/// 一台服务端 QUIC 连接。
pub struct Connection {
    tls_config: Arc<rustls::ServerConfig>,
    tls: Option<rustls::quic::ServerConnection>,
    cfg: QuicConfig,

    scid: Vec<u8>,
    odcid: Vec<u8>,
    /// Retry 用的本端新 CID（`with_retry_handshake` 注入）：有值时作为
    /// `retry_source_connection_id` 传输参数下发给客户端（RFC 9000 §7.3）。
    retry_scid: Option<Vec<u8>>,
    /// Retry 建连时令牌里恢复的**原始** ODCID：带 Retry 的 Initial 其 DCID 已是
    /// retry SCID，但 Initial 密钥与 `original_destination_connection_id` 参数
    /// 必须用原始 ODCID（RFC 9001 §5.2）。
    retry_odcid: Option<Vec<u8>>,
    /// 收到后丢弃的 0-RTT 包计数（明确拒绝 early data 的可观测面）。
    early_data_dropped: u64,
    peer_cid: Vec<u8>,

    /// 已发出的数据报总字节数（线上字节，含头/tag/填充）。
    /// 地址验证完成前与 `bytes_received` 一起构成 RFC 9000 §8.1 的反放大闸门。
    bytes_sent: u64,
    /// 已收到的数据报总字节数（线上字节，无论后续是否解密成功都计入——
    /// 规范的 3× 配额以"该地址发来的全部字节"为口径，伪造包不豁免也不额外扣费）。
    bytes_received: u64,
    /// 对端地址是否已完成验证（RFC 9000 §8.1）：完成前发送受 3× 反放大闸门约束。
    /// 翻转时机只有两个：握手完成（对端用握手密钥证明了往返收包能力），
    /// 或建连时带了已验证的 Retry token（`with_address_validated`）。
    address_validated: bool,

    keys: [Option<Keys>; SPACES],
    next_key_update: Option<rustls::quic::Secrets>,
    /// 当前 1-RTT 密钥相位（短包头的 Key Phase 位）。
    key_phase: bool,
    /// 上一代接收密钥：只用于解密乱序/重传的旧相位包。
    prev_remote: Option<Box<dyn rustls::quic::PacketKey>>,
    /// Data 空间已成功发送的包数，用于周期性发起 Key Update。
    data_packets_sent: u64,
    /// 新相位确认探针：`Some(u64::MAX)` 表示已发起更新但还没发出可 ACK 的包；
    /// `Some(pn)` 表示等待对端 ACK 该包。`None` 表示上一代已确认/未更新。
    key_update_probe: Option<u64>,
    next_pn: [u64; SPACES],
    largest_pn: [Option<u64>; SPACES],
    recv_pns: [BTreeSet<u64>; SPACES],
    ack_pending: [bool; SPACES],
    recovery: [Recovery; SPACES],

    crypto_in: [CryptoIn; SPACES],
    crypto_out: [VecDeque<CryptoChunk>; SPACES],
    crypto_next_out: [u64; SPACES],

    streams: BTreeMap<u64, StreamEntry>,
    inflight_stream: Vec<(u64, StreamChunk)>,
    retransmit: VecDeque<StreamChunk>,

    /// 对端通告的连接级发送上限与已用字节。
    conn_send_max: u64,
    conn_send_used: u64,
    /// 本端通告的连接级接收上限与已收唯一字节。
    conn_recv_max: u64,
    conn_recv_used: u64,

    peer_max_streams_uni: u64,
    peer_max_streams_bidi: u64,
    /// 对端通告的**每流发送**上限（本端写、对端读）：bidi 用 `bidi_local`，
    /// 服务端单向流用 `uni`。新建发送流时必须按它们初始化，否则会被 64KB 默认窗口卡死。
    peer_bidi_window: u64,
    peer_uni_window: u64,
    next_uni_seq: u64,
    peer_ack_delay_exp: u32,
    peer_params_seen: bool,

    handshake_announced: bool,
    handshake_done_queued: bool,
    path_response: Option<[u8; 8]>,

    /// 与加密空间无关的待发帧（RESET_STREAM / MAX_DATA / CONNECTION_CLOSE 等）。
    extra: VecDeque<ExtraFrame>,

    events: VecDeque<Event>,
    outgoing: VecDeque<Vec<u8>>,
    closed: Option<QuicError>,
}

impl std::fmt::Debug for Connection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Connection")
            .field("scid", &self.scid)
            .field("peer_cid", &self.peer_cid)
            .field("handshake", &self.handshake_announced)
            .finish()
    }
}

impl Connection {
    pub fn new(tls_config: Arc<rustls::ServerConfig>, cfg: QuicConfig) -> Connection {
        Connection {
            tls_config,
            tls: None,
            cfg,
            scid: generate_cid(),
            odcid: Vec::new(),
            retry_scid: None,
            retry_odcid: None,
            early_data_dropped: 0,
            peer_cid: Vec::new(),
            bytes_sent: 0,
            bytes_received: 0,
            address_validated: false,
            keys: [None, None, None],
            next_key_update: None,
            key_phase: false,
            prev_remote: None,
            data_packets_sent: 0,
            key_update_probe: None,
            next_pn: [0; SPACES],
            largest_pn: [None; SPACES],
            recv_pns: [BTreeSet::new(), BTreeSet::new(), BTreeSet::new()],
            ack_pending: [false; SPACES],
            recovery: [
                Recovery::default(),
                Recovery::default(),
                Recovery::default(),
            ],
            crypto_in: [
                CryptoIn::default(),
                CryptoIn::default(),
                CryptoIn::default(),
            ],
            crypto_out: [VecDeque::new(), VecDeque::new(), VecDeque::new()],
            crypto_next_out: [0; SPACES],
            streams: BTreeMap::new(),
            inflight_stream: Vec::new(),
            retransmit: VecDeque::new(),
            conn_send_max: 0,
            conn_send_used: 0,
            conn_recv_max: cfg.initial_max_data,
            conn_recv_used: 0,
            peer_max_streams_uni: 0,
            peer_max_streams_bidi: 0,
            peer_bidi_window: 0,
            peer_uni_window: 0,
            next_uni_seq: 0,
            peer_ack_delay_exp: 3,
            peer_params_seen: false,
            handshake_announced: false,
            handshake_done_queued: false,
            path_response: None,
            extra: VecDeque::new(),
            events: VecDeque::new(),
            outgoing: VecDeque::new(),
            closed: None,
        }
    }

    /// 注入 Retry 握手承诺的两端 CID。
    ///
    /// 服务端先回 Retry（包头 DCID = 客户端 SCID，包头 SCID = `retry_scid`），
    /// 客户端的下一个 Initial 以 `retry_scid` 为 DCID；连接对象在令牌校验通过后
    /// 创建，必须沿用**同一个** CID——否则客户端后续的短包头 DCID 全部找不到
    /// 主人。`odcid` 是令牌里恢复的原始 ODCID（密钥派生与 ODID 参数用）。
    pub fn with_retry_handshake(mut self, retry_scid: Vec<u8>, odcid: Vec<u8>) -> Connection {
        self.retry_scid = Some(retry_scid);
        self.retry_odcid = Some(odcid);
        self
    }

    /// 声明"建连时已带已验证的地址验证凭据"（RFC 9000 §8.1.1：客户端的 Initial
    /// 带回了本端签发的有效 Retry token，即完成了一次地址验证）。
    /// 接线层在 Retry 闸门放行时调用；不调用则默认 `false`，反放大闸门在
    /// 握手完成前始终生效（保守方向，绝不放大）。RFC 9000 §8.1.1 明确：
    /// 完成 Retry 验证的服务端可以立即使用完整的连接预算。
    pub fn with_address_validated(mut self, validated: bool) -> Connection {
        self.address_validated = validated;
        self
    }

    /// 对端地址是否已完成验证（诊断用）。
    pub fn is_address_validated(&self) -> bool {
        self.address_validated
    }

    /// 收到后丢弃的 0-RTT 包计数：0-RTT 被明确拒绝（TLS 层未开 early data，
    /// 包层丢弃），这个计数把"拒绝"变成可观测的行为。
    pub fn early_data_dropped(&self) -> u64 {
        self.early_data_dropped
    }

    /// 生一个新的本端连接 ID（Retry 回包与常规建连共用同一熵源）。
    pub fn new_connection_id() -> Vec<u8> {
        generate_cid()
    }

    /// 本端连接 ID（长头里的 SCID）。用于诊断与协议帧；接线层目前按对端地址路由，
    /// 因此不依赖它（连接迁移已禁用）。
    pub fn local_cid(&self) -> &[u8] {
        &self.scid
    }

    /// 对端连接 ID 的长度（发短包头时作为 DCID 长度）。
    pub fn peer_cid_len(&self) -> usize {
        self.peer_cid.len()
    }

    pub fn is_established(&self) -> bool {
        self.handshake_announced
    }

    pub fn is_closed(&self) -> bool {
        self.closed.is_some()
    }

    pub fn events(&mut self) -> Vec<Event> {
        self.events.drain(..).collect()
    }

    /// 打开一条服务端单向流（HTTP/3 的控制流/QPACK 流用它）。
    pub fn open_uni(&mut self) -> Option<u64> {
        if self.next_uni_seq >= self.peer_max_streams_uni {
            return None;
        }
        let seq = self.next_uni_seq;
        self.next_uni_seq += 1;
        let id = StreamId::new(Side::Server, Dir::Uni, seq);
        let window = if self.peer_params_seen {
            self.peer_uni_window
        } else {
            self.cfg.initial_stream_window
        };
        self.streams.insert(
            id.get(),
            StreamEntry {
                send: Some(SendStream::new(id, window)),
                recv: None,
                fin_queued: false,
            },
        );
        Some(id.get())
    }

    /// 在指定的可写流上追加数据；`fin` 表示这是本端最后一段。
    pub fn send_stream_data(&mut self, id: u64, data: &[u8], fin: bool) {
        let Some(entry) = self.streams.get_mut(&id) else {
            return;
        };
        let Some(send) = entry.send.as_mut() else {
            return;
        };
        if send.reset {
            return;
        }
        send.push(data);
        if fin {
            entry.fin_queued = true;
        }
    }

    /// 指定流上尚未排入发送包的字节数（接线层据此做背压，避免一次性把整段报体塞进内存）。
    pub fn send_backlog(&self, id: u64) -> u64 {
        self.streams
            .get(&id)
            .and_then(|e| e.send.as_ref())
            .map(|s| s.len().saturating_sub(s.next_offset))
            .unwrap_or(0)
    }

    /// 主动取消一条流（HTTP/3 请求取消）：双向流同时发 RESET_STREAM 与停止接收。
    pub fn reset_stream(&mut self, id: u64, code: u64) {
        let final_size = {
            let Some(entry) = self.streams.get_mut(&id) else {
                return;
            };
            if let Some(send) = entry.send.as_mut() {
                send.reset = true;
            }
            match entry.recv.as_mut() {
                Some(recv) => {
                    recv.reset = true;
                    recv.next_offset
                }
                None => 0,
            }
        };
        let mut buf = Vec::new();
        frame::write_reset_stream(&mut buf, id, code, final_size);
        self.queue_extra(Space::Data, buf);
    }

    /// 关闭连接（传输层错误）：`CONNECTION_CLOSE`，带"无触发帧"标记（帧类型 0）。
    pub fn close(&mut self, code: u64, reason: &str) {
        if self.closed.is_some() {
            return;
        }
        self.closed = Some(QuicError::Closed {
            code,
            reason: reason.to_string(),
        });
        let reason = truncate(reason, MAX_CLOSE_REASON);
        let space = self.crypto_level();
        let mut payload = Vec::new();
        frame::write_connection_close(&mut payload, code, Some(0), reason.as_bytes());
        self.queue_extra(space, payload);
    }

    /// 关闭连接（应用层错误，HTTP/3 用它）：`APPLICATION_CLOSE`。
    pub fn close_app(&mut self, code: u64, reason: &str) {
        if self.closed.is_some() {
            return;
        }
        self.closed = Some(QuicError::Closed {
            code,
            reason: reason.to_string(),
        });
        let reason = truncate(reason, MAX_CLOSE_REASON);
        let space = self.crypto_level();
        let mut payload = Vec::new();
        frame::write_connection_close(&mut payload, code, None, reason.as_bytes());
        self.queue_extra(space, payload);
    }

    /// 发送 STOP_SENDING（RFC 9000 §3.5）：请求对端停止在本流上继续发送。
    ///
    /// 只对"本端在读"的流合法（对端发起的双向流）；发送半区不受影响——本端
    /// 仍可在该流上排队响应数据。H3 层在拒收请求（413）时用它立刻掐断对端
    /// 的无界上传（流控窗口随交付自动扩展，不掐断就没有背压）。
    pub fn stop_sending(&mut self, id: u64, code: u64) {
        let readable = self
            .streams
            .get(&id)
            .map(|e| e.recv.is_some())
            .unwrap_or(false);
        if !readable {
            return;
        }
        let mut buf = Vec::new();
        frame::write_stop_sending(&mut buf, id, code);
        self.queue_extra(Space::Data, buf);
    }

    /// 所有待发控制帧（RESET_STREAM / MAX_DATA / CONNECTION_CLOSE / PING …）
    /// 的唯一入队口。分散的 `push_back` 一旦漏掉上限检查，就能被入站包驱动成
    /// 无界队列（见 `EXTRA_QUEUE_MAX` 的注释）：这里集中封顶，触顶即按
    /// INTERNAL_ERROR 关连接并丢弃新帧——关连接比内存耗尽更可控。
    fn queue_extra(&mut self, space: Space, data: Vec<u8>) {
        if !enqueue_capped(&mut self.extra, ExtraFrame::new(space, data), EXTRA_QUEUE_MAX) {
            self.closed = Some(QuicError::Closed {
                code: error_code::INTERNAL_ERROR,
                reason: "control frame queue exhausted".into(),
            });
        }
    }

    // ------------------------------------------------------------ 入站

    /// 处理一个 UDP 数据报（可能含多个 QUIC 包）。
    pub fn on_datagram(&mut self, datagram: &[u8], now: Instant) -> Result<(), QuicError> {
        if self.closed.is_some() {
            return Ok(());
        }
        // RFC 9000 §8.1 反放大记账：按"该地址发来的线上字节"累计，解密是否
        // 成功不影响配额——配额保护的是"我们愿意为这个地址回多少字节"。
        self.bytes_received += datagram.len() as u64;
        let mut at = 0usize;
        while at < datagram.len() {
            let first = datagram[at];
            if first & 0x80 != 0 {
                let header = match packet::parse_long(datagram, at) {
                    Ok(h) => h,
                    Err(PacketError::UnsupportedVersion(_)) => return Ok(()),
                    Err(_) => return Ok(()),
                };
                if header.version != VERSION_1 {
                    self.send_version_negotiation(&header);
                    return Ok(());
                }
                if matches!(header.ty, PacketType::ZeroRtt) {
                    // 明确拒绝 early data：TLS 层未开 early data（max_early_data_size = 0），
                    // 包层丢弃并计数——"拒绝"必须可观测，不能只是无声吞掉。
                    //
                    // 关键修正：这里只能"跳过该 0-RTT 包、继续解析同一数据报后续的包"，
                    // 绝不能 `return Ok(())`。RFC 9000 §12.2 允许把 0-RTT 与 Initial/
                    // Handshake 合并进同一个 UDP 数据报（客户端为凑满 1200 字节的
                    // Initial 常常这么做）；旧实现一遇 0-RTT 就整体跳出 while，会把后面
                    // 真正推动握手的 Initial/Handshake 一起丢掉，连接直接卡死。
                    self.early_data_dropped += 1;
                    // parse_long 对 0-RTT 长头已把 Length 计入 end（end = 头之后的
                    // p + Length，且强制 Length != 0），header.end 就是该包的包尾：
                    // 直接跳到它即可精准落到下一个包，不会吞掉后续包。
                    // while 循环的正确性依赖 at 严格前进：防御性地拒绝"end 没比 at 大"
                    // 的异常形态（畸形包 / 未来解析器改动），否则 at 原地不动会死循环打满 CPU。
                    let Some(at_next) = next_packet_at(at, header.end) else {
                        return Ok(());
                    };
                    at = at_next;
                    continue;
                }
                if matches!(header.ty, PacketType::Retry) {
                    return Ok(());
                }
                if self.peer_cid.is_empty() {
                    self.start(header.dcid, header.scid)?;
                }
                let space = match header.ty {
                    PacketType::Initial => Space::Initial,
                    PacketType::Handshake => Space::Handshake,
                    _ => return Ok(()),
                };
                self.process_packet(space, datagram, at, header.pn_offset, header.end, now)?;
                at = header.end;
            } else {
                if self.peer_cid.is_empty() {
                    return Ok(());
                }
                // 入站短包头的 DCID 是"本端的 CID"，长度按 scid 走
                let header = match packet::parse_short(datagram, at, self.scid.len()) {
                    Ok(h) => h,
                    Err(_) => return Ok(()),
                };
                self.process_packet(Space::Data, datagram, at, header.pn_offset, header.end, now)?;
                at = header.end;
            }
        }
        Ok(())
    }

    fn start(&mut self, odcid: &[u8], peer_scid: &[u8]) -> Result<(), QuicError> {
        // retry_odcid **只**喂 original_destination_connection_id 传输参数；
        // Initial 密钥按 RFC 9001 §5.2："服务端发 Retry 后，后续 Initial 包的
        // 密钥改用服务端选定的 CID"——即本包 DCID（= retry SCID），形参就是对的。
        self.odcid = self
            .retry_odcid
            .clone()
            .unwrap_or_else(|| odcid.to_vec());
        // 本端必须继续用 Retry 包里承诺的那个 SCID：客户端按"首个有效服务器
        // 包的 SCID"钉住对端身份（RFC 9000 §7.2），Connection::new() 随机生成
        // 的 CID 会让我们后续所有包被客户端整包丢弃。
        if let Some(rcid) = self.retry_scid.clone() {
            self.scid = rcid;
        }
        self.peer_cid = peer_scid.to_vec();
        let mut tp = TransportParams::server_defaults(
            self.cfg.initial_max_data,
            self.cfg.initial_stream_window,
            self.cfg.max_streams,
            self.scid.clone(),
        );
        tp.original_destination_connection_id = Some(self.odcid.clone());
        // RFC 9000 §7.3：服务端要声明不支持主动迁移
        tp.disable_active_migration = true;
        // Retry 建连：把"Retry 包里承诺的 SCID"作为 retry_source_connection_id
        // 下发（§7.3 必填项，客户端用它校验令牌流程的连贯性）
        if let Some(rcid) = &self.retry_scid {
            tp.retry_source_connection_id = Some(rcid.clone());
        }
        let tls = rustls::quic::ServerConnection::new(
            self.tls_config.clone(),
            crypto::version(),
            tp.to_bytes(),
        )
        .map_err(|e| QuicError::Tls(e.to_string()))?;
        self.tls = Some(tls);
        // 密钥用本包 DCID（形参）：Retry 后是 rcid，常规建连是客户端的 ODCID
        self.keys[Space::Initial.idx()] = Some(crypto::initial_keys(odcid, rustls::Side::Server));
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn process_packet(
        &mut self,
        space: Space,
        datagram: &[u8],
        start: usize,
        pn_offset: usize,
        end: usize,
        now: Instant,
    ) -> Result<(), QuicError> {
        let sample_at = pn_offset + 4;
        // 头保护采样要求包尾至少有 16 字节，且样本必须落在包内
        if end < sample_at + 16 || datagram.len() < sample_at + 16 {
            return Ok(());
        }
        let sample = datagram[sample_at..sample_at + 16].to_vec();

        let mut packet = datagram[start..end].to_vec();
        let rel_pn = pn_offset - start;
        let mut first = packet[0];
        let mut pn_field = [0u8; 4];
        {
            let Some(keys) = self.keys[space.idx()].as_ref() else {
                return Ok(());
            };
            pn_field.copy_from_slice(&packet[rel_pn..rel_pn + 4]);
            keys.remote
                .header
                .decrypt_in_place(&sample, &mut first, &mut pn_field)
                .map_err(|_| QuicError::Decrypt)?;
        }
        let pn_len = (first & 0x03) as usize + 1;
        let truncated = packet::read_pn(&pn_field, 0, pn_len).map_err(|_| QuicError::Decrypt)?;
        let pn = packet::decode_pn(self.largest_pn[space.idx()], truncated, pn_len);

        // 去保护后的保留位检查（§17.2.1 / §17.3.1）
        let is_long = first & 0x80 != 0;
        if is_long {
            let ty = match space {
                Space::Initial => PacketType::Initial,
                Space::Handshake => PacketType::Handshake,
                Space::Data => PacketType::Handshake,
            };
            packet::check_long_reserved(first, ty).map_err(|_| {
                QuicError::Protocol("长包头保留位非 0", error_code::PROTOCOL_VIOLATION)
            })?;
        } else {
            packet::check_short_reserved(first).map_err(|_| {
                QuicError::Protocol("短包头保留位非 0", error_code::PROTOCOL_VIOLATION)
            })?;
        }

        // 1-RTT 短包头的 Key Phase 位在去头保护后可读（§6.1）。
        let phase = !is_long && (first & 0x04 != 0);

        // AAD = 去保护后的头（含包号）
        packet[0] = first;
        packet[rel_pn..rel_pn + pn_len].copy_from_slice(&pn_field[..pn_len]);
        let aad = packet[..rel_pn + pn_len].to_vec();
        let payload = &mut packet[rel_pn + pn_len..];
        let plain = self.decrypt_payload(space, phase, pn, &aad, payload)?;

        if self.recv_pns[space.idx()].contains(&pn) {
            return Ok(()); // 重复包：直接忽略
        }
        self.recv_pns[space.idx()].insert(pn);
        if self.largest_pn[space.idx()].is_none_or(|l| pn > l) {
            self.largest_pn[space.idx()] = Some(pn);
        }
        // ACK 滑窗裁剪：recv_pns 只增不减会让攻击者用海量小包把集合撑到数 GB，
        // 同时 Ack::from_received 的全集合遍历退化为 O(n²)。裁剪保持 ACK 合法。
        self.trim_recv_pns(space.idx());
        self.ack_pending[space.idx()] = true;

        let frames = frame::parse(&plain).map_err(|e| match e {
            // 包被截断是"这个包不能信"，丢包等重传；其余是真正的编码/语义错误
            frame::FrameError::Truncated => {
                QuicError::Protocol("帧被截断", error_code::FRAME_ENCODING_ERROR)
            }
            // 把具体原因带进 CONNECTION_CLOSE 的 reason，便于互操作定位
            frame::FrameError::Encoding(m) => {
                QuicError::Protocol(m, error_code::FRAME_ENCODING_ERROR)
            }
            frame::FrameError::ProtocolViolation(m) => {
                QuicError::Protocol(m, error_code::PROTOCOL_VIOLATION)
            }
        })?;
        for f in frames {
            self.handle_frame(space, f, now)?;
        }
        Ok(())
    }

    /// 解密载荷：1-RTT 包按 Key Phase 选择当前/上一代/下一代价密。
    ///
    /// 对端主动发起 Key Update 时，只有**候选密钥解密成功**才提交新密钥；
    /// 失败时丢弃候选（`next_key_update` 是从克隆推进的），伪造包无法推动相位。
    fn decrypt_payload(
        &mut self,
        space: Space,
        phase: bool,
        pn: u64,
        aad: &[u8],
        payload: &mut [u8],
    ) -> Result<Vec<u8>, QuicError> {
        let idx = space.idx();
        let is_data = space == Space::Data;
        if !is_data || phase == self.key_phase {
            let keys = self.keys[idx].as_ref().ok_or(QuicError::Decrypt)?;
            return keys
                .remote
                .packet
                .decrypt_in_place(pn, aad, payload)
                .map(|b| b.to_vec())
                .map_err(|_| QuicError::Decrypt);
        }

        // 1) 先试上一代：对端尚未跟上我们发起的更新，或旧包乱序到达
        if let Some(prev) = self.prev_remote.as_ref() {
            let mut buf = payload.to_vec();
            if let Ok(b) = prev.decrypt_in_place(pn, aad, &mut buf) {
                return Ok(b.to_vec());
            }
        }

        // 2) 尝试推进下一代（克隆 secrets，成功后整体提交）
        let Some(mut secrets) = self.next_key_update.clone() else {
            return Err(QuicError::Decrypt);
        };
        let next = secrets.next_packet_keys();
        let mut buf = payload.to_vec();
        let plain = next
            .remote
            .decrypt_in_place(pn, aad, &mut buf)
            .map(|b| b.to_vec())
            .map_err(|_| QuicError::Decrypt)?;

        let Some(keys) = self.keys[idx].take() else {
            return Err(QuicError::Decrypt);
        };
        let Keys { local, remote } = keys;
        self.prev_remote = Some(remote.packet);
        self.keys[idx] = Some(Keys {
            local: DirectionalKeys {
                header: local.header,
                packet: next.local,
            },
            remote: DirectionalKeys {
                header: remote.header,
                packet: next.remote,
            },
        });
        self.key_phase = phase;
        self.next_key_update = Some(secrets);
        Ok(plain)
    }

    /// 主动发起一次 1-RTT Key Update（RFC 9001 §6.1）。
    ///
    /// 握手完成前、或 1-RTT 密钥尚未就绪时返回 `false`。发起后旧接收密钥保留在
    /// `prev_remote`，用于解密对端尚未跟上或乱序到达的旧相位包。
    pub fn initiate_key_update(&mut self) -> bool {
        if !self.handshake_announced || self.next_key_update.is_none() {
            return false;
        }
        // RFC 9001 §6.1：上一代更新必须已被 ACK 确认，才能再发起下一次；
        // 否则对端可能错过相位通告，之后永远无法解密新相位的包。
        if self.key_update_probe.is_some() {
            return false;
        }
        let Some(mut secrets) = self.next_key_update.take() else {
            return false;
        };
        let next = secrets.next_packet_keys();
        let Some(keys) = self.keys[Space::Data.idx()].take() else {
            self.next_key_update = Some(secrets);
            return false;
        };
        let Keys { local, remote } = keys;
        self.prev_remote = Some(remote.packet);
        self.keys[Space::Data.idx()] = Some(Keys {
            local: DirectionalKeys {
                header: local.header,
                packet: next.local,
            },
            remote: DirectionalKeys {
                header: remote.header,
                packet: next.remote,
            },
        });
        self.key_phase = !self.key_phase;
        self.next_key_update = Some(secrets);
        // 等下一入站 ACK 覆盖新相位下第一个可 ACK 的包后，才允许再次换钥。
        self.key_update_probe = Some(u64::MAX);
        self.data_packets_sent = 0;
        true
    }

    /// 1-RTT 发包计数达到阈值时周期性 rekey；等待上一代确认期间不推进。
    fn note_data_packet_sent(&mut self, pn: u64, ack_eliciting: bool) {
        match self.key_update_probe {
            Some(u64::MAX) if ack_eliciting => {
                // 该包已是新相位发出的第一个可 ACK 包，记作确认探针
                self.key_update_probe = Some(pn);
                return;
            }
            Some(_) => return,
            None => {}
        }
        if !ack_eliciting {
            return;
        }
        self.data_packets_sent += 1;
        if self.data_packets_sent >= KEY_UPDATE_PACKETS {
            self.initiate_key_update();
        }
    }

    fn handle_frame(&mut self, space: Space, f: Frame, now: Instant) -> Result<(), QuicError> {
        match f {
            Frame::Padding | Frame::Ping | Frame::NewToken(_) | Frame::DataBlocked(_) => {}
            Frame::Ack(ack) => {
                let ranges: Vec<(u64, u64)> =
                    ack.ranges.iter().map(|r| (*r.start(), *r.end())).collect();
                let delay = Duration::from_millis(
                    ack.delay
                        .saturating_mul(1u64 << self.peer_ack_delay_exp.min(20)),
                );
                let lost = self.recovery[space.idx()].on_ack(now, delay, &ranges);
                for p in &lost {
                    self.retransmit_packet(space, p.pn);
                }
                // 已确认的 CRYPTO 片段可以丢掉；已确认的 STREAM 片段从在途表移除
                self.crypto_out[space.idx()].retain(
                    |c| !matches!(c.sent, Some(pn) if ack.ranges.iter().any(|r| r.contains(&pn))),
                );
                self.inflight_stream
                    .retain(|(pn, _)| !ack.ranges.iter().any(|r| r.contains(pn)));
                // 已确认的连续前缀可以从发送缓冲裁掉（大文件响应不再等量驻留内存）
                self.trim_acked_streams();
                // 已确认的控制帧不必再留：丢包重传由 retransmit_packet 置回待发。
                self.extra.retain(
                    |f| !matches!(f.sent, Some(p) if ack.ranges.iter().any(|r| r.contains(&p))),
                );
                // 新相位下第一个可 ACK 包被确认后，才允许下一次 Key Update。
                if space == Space::Data
                    && let Some(probe) = self.key_update_probe
                    && probe != u64::MAX
                    && ack.ranges.iter().any(|r| r.contains(&probe))
                {
                    self.key_update_probe = None;
                }
            }
            Frame::Crypto { offset, data } => {
                self.feed_crypto(space, offset, &data)?;
            }
            Frame::Stream {
                id,
                offset,
                fin,
                data,
            } => {
                self.on_stream_frame(id, offset, &data, fin)?;
            }
            Frame::ResetStream {
                id,
                error_code,
                final_size,
            } => {
                if let Some(entry) = self.streams.get_mut(&id)
                    && let Some(recv) = entry.recv.as_mut()
                {
                    recv.receive(final_size, b"", true).map_err(|e| match e {
                        StreamError::FlowControl => QuicError::Protocol(
                            "RESET_STREAM 的最终大小超过流控上限",
                            error_code::FLOW_CONTROL_ERROR,
                        ),
                        StreamError::FinalSize => QuicError::Protocol(
                            "RESET_STREAM 的最终大小与已收数据冲突",
                            error_code::FINAL_SIZE_ERROR,
                        ),
                    })?;
                    recv.reset = true;
                }
                self.events.push_back(Event::StreamReset {
                    id,
                    code: error_code,
                });
            }
            Frame::StopSending { id, error_code } => {
                // RFC 9000 §3.5：STOP_SENDING 只作用于本端"在发送"的流；对不存在、
                // 没有发送半区、或已被 reset 的流必须直接忽略。旧实现无条件往
                // extra 塞一个 RESET_STREAM，而 extra 只在收到对应 ACK 时出队
                // （见 Frame::Ack 分支）、PTO 只清 sent 不移除——对端不 ACK 并
                // 持续灌伪造/重复的 STOP_SENDING，就能把队列撑到无界（内存耗尽 DoS）。
                // handle_frame 逐帧调用，这里的 return Ok(()) 只忽略当前这一帧，
                // 不会漏掉同一包里的后续帧。
                //
                // 判定与 final_size 在块内算完、返回拥有的 Option<u64>：让
                // self.streams 的可变借用先结束，再调用 queue_extra(&mut self)。
                let final_size = stop_sending_final_size(self.streams.get_mut(&id));
                let Some(final_size) = final_size else {
                    return Ok(());
                };
                let mut buf = Vec::new();
                frame::write_reset_stream(&mut buf, id, error_code, final_size);
                self.queue_extra(Space::Data, buf);
            }
            Frame::MaxData(max) => {
                self.conn_send_max = self.conn_send_max.max(max);
            }
            Frame::MaxStreamData { id, max } => {
                if let Some(send) = self.streams.get_mut(&id).and_then(|e| e.send.as_mut()) {
                    send.max_data = send.max_data.max(max);
                }
            }
            Frame::MaxStreams { uni, max } => {
                if uni {
                    self.peer_max_streams_uni = self.peer_max_streams_uni.max(max);
                } else {
                    self.peer_max_streams_bidi = self.peer_max_streams_bidi.max(max);
                }
            }
            Frame::StreamDataBlocked { .. }
            | Frame::StreamsBlocked { .. }
            | Frame::NewConnectionId { .. }
            | Frame::RetireConnectionId(_) => {}
            Frame::PathChallenge(challenge) => {
                self.path_response = Some(challenge);
            }
            Frame::PathResponse(_) => {}
            Frame::ConnectionClose {
                error_code, reason, ..
            }
            | Frame::ApplicationClose { error_code, reason } => {
                let reason = String::from_utf8_lossy(&reason).into_owned();
                self.closed = Some(QuicError::Closed {
                    code: error_code,
                    reason: reason.clone(),
                });
                self.events.push_back(Event::Closed {
                    code: error_code,
                    reason,
                });
            }
            Frame::HandshakeDone => {}
        }
        Ok(())
    }

    fn feed_crypto(&mut self, space: Space, offset: u64, data: &[u8]) -> Result<(), QuicError> {
        let idx = space.idx();
        let new = self.crypto_in[idx].receive(offset, data);
        // 上限检查必须放在"交付判空"之前：乱序碎片永远拼不出连续段、永远不
        // 交付，无上限的 BTreeMap 就是在这条路径上被灌爆的。重复/重传片段
        // 不计入配额（按去重后的 pending 总量算，重传风暴不会误伤合法连接）。
        if self.crypto_in[idx].pending_bytes() > CRYPTO_PENDING_MAX
            || self.crypto_in[idx].pending_entries() > CRYPTO_PENDING_ENTRIES_MAX
        {
            return Err(QuicError::Protocol(
                "CRYPTO 重组缓冲超过上限",
                error_code::CRYPTO_BUFFER_EXCEEDED,
            ));
        }
        if new.is_empty() {
            return Ok(());
        }
        let Some(tls) = self.tls.as_mut() else {
            return Ok(());
        };
        tls.read_hs(&new)
            .map_err(|e| QuicError::Tls(e.to_string()))?;
        self.pump_tls()
    }

    /// ACK 窗口裁剪：`recv_pns` 只保留最近 `ACK_WINDOW` 个包号。
    ///
    /// 按 `largest_pn` 滑窗（不是按集合大小）：包号连续时集合天然有界，稀疏
    /// 包号（重传、乱序）才是膨胀源。裁剪是 O(log n)/次、摊还 O(被删数)。
    /// 被裁掉的旧包号不再出现在 ACK range 里——对端若尚未确认这些包会伪重传，
    /// 本端重新去重后重新 ACK，无正确性问题（见 ACK_WINDOW 的注释）。
    fn trim_recv_pns(&mut self, idx: usize) {
        let Some(largest) = self.largest_pn[idx] else {
            return;
        };
        let set = &mut self.recv_pns[idx];
        while let Some(&oldest) = set.iter().next() {
            if largest.saturating_sub(oldest) >= ACK_WINDOW {
                set.remove(&oldest);
            } else {
                break;
            }
        }
    }

    // ------------------------------------------------------------ TLS 驱动

    /// 当前出站握手字节应落在哪个加密空间（1-RTT 密钥就绪后就是 Data）。
    fn crypto_level(&self) -> Space {
        if self.keys[Space::Data.idx()].is_some() {
            Space::Data
        } else if self.keys[Space::Handshake.idx()].is_some() {
            Space::Handshake
        } else {
            Space::Initial
        }
    }

    fn pump_tls(&mut self) -> Result<(), QuicError> {
        // rustls 每次 `write_hs` 可能只吐一段并在末尾给出密钥切换；
        // 必须把"切换前"的字节发在旧空间、"切换后"的字节发在新空间。
        for _ in 0..16 {
            let mut hs = Vec::new();
            let (change, params, handshaking) = {
                let Some(tls) = self.tls.as_mut() else {
                    return Ok(());
                };
                let change = tls.write_hs(&mut hs);
                let params = tls.quic_transport_parameters().map(|p| p.to_vec());
                let handshaking = tls.is_handshaking();
                (change, params, handshaking)
            };
            if !hs.is_empty() {
                let space = self.crypto_level();
                self.queue_crypto(space, hs);
            }
            match change {
                Some(KeyChange::Handshake { keys }) => {
                    self.keys[Space::Handshake.idx()] = Some(keys);
                    continue;
                }
                Some(KeyChange::OneRtt { keys, next }) => {
                    self.keys[Space::Data.idx()] = Some(keys);
                    self.next_key_update = Some(next);
                    continue;
                }
                None => {
                    self.adopt_peer_params(params)?;
                    if !handshaking && !self.handshake_announced {
                        self.handshake_announced = true;
                        self.handshake_done_queued = true;
                        // RFC 9000 §8.1：握手完成即地址验证完成——对端已发来
                        // 用握手密钥保护的 Finished，而该密钥派生自本端的
                        // ServerHello，对端借此证明了"能从声明地址收到本端的
                        // 字节"。反放大闸门就此解除（本端发出 HANDSHAKE_DONE
                        // 也是规范意义上的 handshake confirmed，§4.1.2）。
                        self.address_validated = true;
                        self.events.push_back(Event::HandshakeDone);
                    }
                    break;
                }
            }
        }
        Ok(())
    }

    /// 采纳对端传输参数，并执行 RFC 9000 §7.3 的强制校验：客户端的
    /// `initial_source_connection_id` 必须与首个 Initial 的 SCID 一致
    /// （缺失或不一致都是 TRANSPORT_PARAMETER_ERROR——这条校验是 Retry
    /// 语义成立的前提：ISCID 钉住"参数属于哪次握手"）。
    fn adopt_peer_params(&mut self, params: Option<Vec<u8>>) -> Result<(), QuicError> {
        if self.peer_params_seen {
            return Ok(());
        }
        let Some(p) = params else {
            return Ok(());
        };
        let Ok(tp) = TransportParams::parse(&p) else {
            return Ok(());
        };
        // 客户端必须发送 initial_source_connection_id 且等于其首个 Initial 的 SCID
        match tp.initial_source_connection_id.as_deref() {
            Some(iscid) if iscid == self.peer_cid => {}
            Some(_) => {
                return Err(QuicError::Protocol(
                    "initial_source_connection_id 与首个 Initial 的 SCID 不一致",
                    error_code::TRANSPORT_PARAMETER_ERROR,
                ));
            }
            None => {
                return Err(QuicError::Protocol(
                    "客户端传输参数缺少 initial_source_connection_id（RFC 9000 §7.3）",
                    error_code::TRANSPORT_PARAMETER_ERROR,
                ));
            }
        }
        self.peer_params_seen = true;
        self.peer_ack_delay_exp = tp.ack_delay_exponent as u32;
        self.conn_send_max = tp.initial_max_data;
        self.peer_max_streams_uni = tp.initial_max_streams_uni;
        self.peer_max_streams_bidi = tp.initial_max_streams_bidi;
        self.peer_bidi_window = tp.initial_max_stream_data_bidi_local;
        self.peer_uni_window = tp.initial_max_stream_data_uni;
        for entry in self.streams.values_mut() {
            let Some(send) = entry.send.as_mut() else {
                continue;
            };
            // 服务端在"客户端发起的双向流"上写：受对端 bidi_local 限制；
            // 在"服务端发起的单向流"上写：受对端 uni 限制。
            let limit = match (send.id.initiator(), send.id.dir()) {
                (Side::Client, Dir::Bidi) => tp.initial_max_stream_data_bidi_local,
                (Side::Server, Dir::Uni) => tp.initial_max_stream_data_uni,
                _ => continue,
            };
            send.max_data = send.max_data.max(limit);
        }
        Ok(())
    }

    fn queue_crypto(&mut self, space: Space, data: Vec<u8>) {
        let mut offset = self.crypto_next_out[space.idx()];
        for chunk in data.chunks(FRAME_BUDGET) {
            let len = chunk.len();
            self.crypto_out[space.idx()].push_back(CryptoChunk {
                offset,
                data: chunk.to_vec(),
                sent: None,
                acked: false,
            });
            offset += len as u64;
        }
        self.crypto_next_out[space.idx()] = offset;
    }

    fn retransmit_packet(&mut self, space: Space, pn: u64) {
        for c in self.crypto_out[space.idx()].iter_mut() {
            if c.sent == Some(pn) {
                c.sent = None;
                c.acked = false;
            }
        }
        // 控制帧随承载它的包一起丢失：清掉 sent 让下一轮重新发出。
        for f in self.extra.iter_mut() {
            if f.sent == Some(pn) {
                f.sent = None;
            }
        }
        let chunks: Vec<StreamChunk> = self
            .inflight_stream
            .iter()
            .filter(|(p, _)| *p == pn)
            .map(|(_, c)| *c)
            .collect();
        self.inflight_stream.retain(|(p, _)| *p != pn);
        for c in chunks {
            self.retransmit.push_back(c);
        }
    }

    /// ACK 之后回收发送缓冲：把每条流"已连续确认、且不再需要重传"的前缀裁掉。
    ///
    /// 安全边界取所有仍在途片段（已发未 ACK + 待重传）的最小偏移：低于它的字节
    /// 要么已被 ACK 覆盖，要么还没有发送；后者由 `next_offset` 兜底。零长 FIN 片段
    /// 不携带字节，不参与下界计算（否则尾部的 FIN 会挡住整段回收）。
    fn trim_acked_streams(&mut self) {
        let mut lower: BTreeMap<u64, u64> = BTreeMap::new();
        for (_, chunk) in &self.inflight_stream {
            if chunk.len == 0 {
                continue;
            }
            match lower.get_mut(&chunk.id) {
                Some(v) => *v = (*v).min(chunk.offset),
                None => {
                    lower.insert(chunk.id, chunk.offset);
                }
            }
        }
        for chunk in &self.retransmit {
            if chunk.len == 0 {
                continue;
            }
            match lower.get_mut(&chunk.id) {
                Some(v) => *v = (*v).min(chunk.offset),
                None => {
                    lower.insert(chunk.id, chunk.offset);
                }
            }
        }
        for (id, entry) in self.streams.iter_mut() {
            let Some(send) = entry.send.as_mut() else {
                continue;
            };
            let safe = lower
                .get(id)
                .copied()
                .unwrap_or(u64::MAX)
                .min(send.next_offset);
            send.trim_to(safe);
        }
    }

    fn send_version_negotiation(&mut self, h: &packet::LongHeader<'_>) {
        let mut out = Vec::new();
        packet::write_version_negotiation(&mut out, h.scid, h.dcid);
        self.outgoing.push_back(out);
    }

    // ------------------------------------------------------------ 出站

    /// 取走一个待发数据报（一个包），无内容时返回 `None`。
    pub fn poll_transmit(&mut self, now: Instant) -> Option<Vec<u8>> {
        if let Some(d) = self.outgoing.pop_front() {
            // 版本协商是"收到垃圾包的一对一应答"（~40B），不属于握手放大路径，
            // 但同样按线上字节记账。
            self.bytes_sent += d.len() as u64;
            return Some(d);
        }
        // RFC 9000 §8.1 反放大闸门：地址验证完成前，累计发送不得超过
        // 3 × 累计接收。闸门放在 PTO/组包之前——被挡下时恢复状态完全不动，
        // 同时天然掐断验证前的 PTO 重传（否则 Recovery 会按 PTO 反复重发
        // CRYPTO，放大倍数远超 3×，且构成对第三方的 UDP 反射放大）。
        // 预估口径见 AMPLIFICATION_ESTIMATE。
        if !self.address_validated
            && self.bytes_sent.saturating_add(AMPLIFICATION_ESTIMATE)
                > self.bytes_received.saturating_mul(3)
        {
            return None;
        }
        for space in [Space::Initial, Space::Handshake, Space::Data] {
            if self.keys[space.idx()].is_none() {
                continue;
            }
            // PTO：对端已经停等（比如 MAX_STREAM_DATA 丢失后窗口关死）时，
            // ACK 驱动的丢包判定不会再发生，必须由定时器把在途帧重新排队。
            if let Some(probe) = self.recovery[space.idx()].on_pto(now) {
                if probe.is_empty() {
                    // 没有可重传的帧时发一个 PING 探测，只为催回 ACK
                    let mut ping = Vec::new();
                    frame::write_ping(&mut ping);
                    self.queue_extra(space, ping);
                } else {
                    for p in probe {
                        self.retransmit_packet(space, p.pn);
                    }
                }
            }
            if let Some(d) = self.build_packet(space, now) {
                return Some(d);
            }
        }
        None
    }

    fn build_packet(&mut self, space: Space, now: Instant) -> Option<Vec<u8>> {
        let pn = self.next_pn[space.idx()];
        let pn_len = packet::encode_pn_len(pn, self.recovery[space.idx()].largest_acked);

        let mut payload = Vec::new();
        let mut ack_eliciting = false;
        let mut anywhere = false;
        let open = self.closed.is_none();

        // ACK
        if self.ack_pending[space.idx()]
            && let Some(ack) = Ack::from_received(&self.recv_pns[space.idx()], 0)
        {
            frame::write_ack(&mut payload, &ack);
            self.ack_pending[space.idx()] = false;
            anywhere = true;
        }

        // 额外帧（RESET_STREAM / MAX_DATA / CONNECTION_CLOSE 等）
        // 在途帧（`sent.is_some()`）跳过但不移除：等 ACK 或丢包判定后再处理。
        let mut extra_left = VecDeque::new();
        while let Some(mut f) = self.extra.pop_front() {
            if f.sent.is_none()
                && f.space == space
                && (payload.is_empty() || payload.len() + f.data.len() <= FRAME_BUDGET)
            {
                payload.extend_from_slice(&f.data);
                f.sent = Some(pn);
                ack_eliciting = true;
                anywhere = true;
            }
            extra_left.push_back(f);
        }
        self.extra = extra_left;

        if open {
            // CRYPTO：所有空间都可能有（Initial 的 ServerHello、Handshake 的证书、
            // 1-RTT 的 NewSessionTicket）
            let mut included: Vec<usize> = Vec::new();
            for (i, chunk) in self.crypto_out[space.idx()].iter().enumerate() {
                if chunk.acked || chunk.sent.is_some() {
                    continue;
                }
                if !payload.is_empty() && payload.len() + chunk.data.len() + 8 > FRAME_BUDGET {
                    break;
                }
                frame::write_crypto(&mut payload, chunk.offset, &chunk.data);
                included.push(i);
                ack_eliciting = true;
                anywhere = true;
            }
            for i in included {
                self.crypto_out[space.idx()][i].sent = Some(pn);
                self.crypto_out[space.idx()][i].acked = false;
            }
        }

        if space == Space::Data && open {
            if self.handshake_done_queued {
                frame::write_var(&mut payload, ty::HANDSHAKE_DONE);
                self.handshake_done_queued = false;
                ack_eliciting = true;
                anywhere = true;
            }
            if let Some(challenge) = self.path_response.take() {
                frame::write_var(&mut payload, ty::PATH_RESPONSE);
                payload.extend_from_slice(&challenge);
                ack_eliciting = true;
                anywhere = true;
            }
            // 先重传，再发新数据
            let mut used_retransmit = Vec::new();
            while let Some(chunk) = self.retransmit.pop_front() {
                let available = FRAME_BUDGET.saturating_sub(payload.len());
                let Some(send) = self.streams.get(&chunk.id).and_then(|e| e.send.as_ref()) else {
                    continue;
                };
                let end = chunk.offset + chunk.len;
                let bytes = send.data_between(chunk.offset, end);
                if bytes.is_empty() {
                    continue;
                }
                if bytes.len() > available {
                    self.retransmit.push_front(chunk);
                    break;
                }
                frame::write_stream(&mut payload, chunk.id, chunk.offset, bytes, chunk.fin, true);
                used_retransmit.push(chunk);
                ack_eliciting = true;
                anywhere = true;
            }
            self.inflight_stream
                .extend(used_retransmit.into_iter().map(|c| (pn, c)));

            // 新数据：按流轮转，单包内尽量填满
            let stream_ids: Vec<u64> = self.streams.keys().copied().collect();
            let mut sent_new = Vec::new();
            for id in stream_ids {
                if payload.len() >= FRAME_BUDGET {
                    break;
                }
                // 拥塞窗口只剩不到一个 MSS 时不再塞新数据
                if !self.recovery[Space::Data.idx()].can_send(200) {
                    break;
                }
                let available = FRAME_BUDGET.saturating_sub(payload.len());
                let conn_room = self.conn_send_max.saturating_sub(self.conn_send_used);
                let Some(entry) = self.streams.get_mut(&id) else {
                    continue;
                };
                let fin_queued = entry.fin_queued;
                let Some(send) = entry.send.as_mut() else {
                    continue;
                };
                let budget = available.min(conn_room as usize);
                if budget == 0 {
                    break;
                }
                let Some((start, end)) = send.writable(budget as u64) else {
                    continue;
                };
                if end == start {
                    // 只有"数据已发完但 FIN 还没发"才发零长帧；否则会空转
                    if fin_queued && send.next_offset == send.len() && !send.fin_sent {
                        frame::write_stream(&mut payload, id, start, &[], true, true);
                        send.fin_sent = true;
                        sent_new.push(StreamChunk {
                            id,
                            offset: start,
                            len: 0,
                            fin: true,
                        });
                        ack_eliciting = true;
                        anywhere = true;
                    }
                    continue;
                }
                let bytes = send.data_between(start, end).to_vec();
                let fin = fin_queued && end == send.len();
                frame::write_stream(&mut payload, id, start, &bytes, fin, true);
                send.next_offset = end;
                if fin {
                    send.fin_sent = true;
                }
                self.conn_send_used += bytes.len() as u64;
                sent_new.push(StreamChunk {
                    id,
                    offset: start,
                    len: bytes.len() as u64,
                    fin,
                });
                ack_eliciting = true;
                anywhere = true;
            }
            self.inflight_stream
                .extend(sent_new.into_iter().map(|c| (pn, c)));
        }

        if !anywhere {
            return None;
        }

        // 保证头保护采样点有 16 字节可读（RFC 9001 §5.4.2）
        while pn_len + payload.len() < 4 {
            payload.push(0);
        }
        if space == Space::Initial {
            // 含 Initial 的数据报必须至少 1200 字节（RFC 9000 §14.1）
            let base = 1 + 4 + 1 + self.peer_cid.len() + 1 + self.scid.len() + 1;
            loop {
                let total = pn_len + payload.len() + TAG_LEN;
                let len_bytes = VarInt::new(total as u64).expect("长度").encoded_len();
                if base + len_bytes + total >= 1200 {
                    break;
                }
                payload.push(0);
            }
        }

        let mut header = Vec::new();
        let payload_total = pn_len + payload.len() + TAG_LEN;
        match space {
            Space::Initial => packet::write_long_header(
                &mut header,
                PacketType::Initial,
                &self.peer_cid,
                &self.scid,
                &[],
                pn_len,
                payload_total,
            ),
            Space::Handshake => packet::write_long_header(
                &mut header,
                PacketType::Handshake,
                &self.peer_cid,
                &self.scid,
                &[],
                pn_len,
                payload_total,
            ),
            Space::Data => {
                packet::write_short_header(&mut header, &self.peer_cid, pn_len, self.key_phase)
            }
        }
        let pn_offset = header.len();
        packet::write_pn(&mut header, pn, pn_len);
        let aad = header.clone();

        // `Keys` 不可克隆：先摘出来，加密完再放回（任何提前返回都保证归还）
        let keys = self.keys[space.idx()].take()?;
        let tag = match keys.local.packet.encrypt_in_place(pn, &aad, &mut payload) {
            Ok(t) => t,
            Err(_) => {
                self.keys[space.idx()] = Some(keys);
                return None;
            }
        };
        let mut out = header;
        out.extend_from_slice(&payload);
        out.extend_from_slice(tag.as_ref());

        // 头保护：采样必须在加密后的数据上取
        let sample = out[pn_offset + 4..pn_offset + 20].to_vec();
        let protect_ok = {
            let (prefix, tail) = out.split_at_mut(pn_offset);
            keys.local
                .header
                .encrypt_in_place(&sample, &mut prefix[0], &mut tail[..pn_len])
                .is_ok()
        };
        self.keys[space.idx()] = Some(keys);
        if !protect_ok {
            return None;
        }

        self.next_pn[space.idx()] = pn + 1;
        self.recovery[space.idx()].on_sent(pn, now, ack_eliciting, out.len() as u64);
        if space == Space::Data {
            self.note_data_packet_sent(pn, ack_eliciting);
        }
        // 反放大记账：数据报真正离开本端的唯一咽喉（除版本协商外）
        self.bytes_sent += out.len() as u64;
        Some(out)
    }

    fn on_stream_frame(
        &mut self,
        id: u64,
        offset: u64,
        data: &[u8],
        fin: bool,
    ) -> Result<(), QuicError> {
        let sid = StreamId::from_raw(id);
        if !sid.readable_by_server() {
            return Err(QuicError::Protocol(
                "在不可读的流上收到 STREAM",
                error_code::STREAM_STATE_ERROR,
            ));
        }
        if sid.initiator() == Side::Client && sid.seq() >= self.cfg.max_streams {
            return Err(QuicError::Protocol(
                "流数超过本端通告的上限",
                error_code::STREAM_LIMIT_ERROR,
            ));
        }
        // 接收窗口是**本端**通告的；发送窗口必须用**对端**通告的每流上限，
        // 不能拿本端的初始值充数（对端可能通告 1MB，用 64KB 会把响应卡在窗口边界）。
        let recv_window = self.cfg.initial_stream_window;
        let send_window = if self.peer_params_seen {
            self.peer_bidi_window
        } else {
            self.cfg.initial_stream_window
        };
        let entry = self.streams.entry(id).or_insert_with(|| StreamEntry {
            send: sid
                .writable_by_server()
                .then(|| SendStream::new(sid, send_window)),
            recv: Some(RecvStream::new(sid, recv_window)),
            fin_queued: false,
        });
        let Some(recv) = entry.recv.as_mut() else {
            return Err(QuicError::Protocol(
                "在单向发送流上收到 STREAM",
                error_code::STREAM_STATE_ERROR,
            ));
        };
        let newly = recv.receive(offset, data, fin).map_err(|e| match e {
            StreamError::FlowControl => {
                QuicError::Protocol("流级流控超限", error_code::FLOW_CONTROL_ERROR)
            }
            StreamError::FinalSize => {
                QuicError::Protocol("最终大小不一致", error_code::FINAL_SIZE_ERROR)
            }
        })?;
        self.conn_recv_used += newly as u64;
        if self.conn_recv_used > self.conn_recv_max {
            return Err(QuicError::Protocol(
                "连接级流控超限",
                error_code::FLOW_CONTROL_ERROR,
            ));
        }
        let out = recv.take();
        let complete = recv.is_complete();
        if recv.should_extend_window() {
            let new_max = recv.extend_window();
            let mut buf = Vec::new();
            frame::write_max_stream_data(&mut buf, id, new_max);
            self.queue_extra(Space::Data, buf);
        }
        if self.conn_recv_used * 2 >= self.conn_recv_max {
            self.conn_recv_max = self.conn_recv_used + self.cfg.initial_max_data;
            let mut buf = Vec::new();
            frame::write_max_data(&mut buf, self.conn_recv_max);
            self.queue_extra(Space::Data, buf);
        }
        if !out.is_empty() || complete {
            self.events.push_back(Event::Stream {
                id,
                data: out,
                fin: complete,
            });
        }
        Ok(())
    }
}

fn truncate(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

fn generate_cid() -> Vec<u8> {
    // CID 必须不可预测：旧实现是"纳秒时间 ‖ 原子计数器"，零 OS 熵、可枚举，
    // 攻击者据此能预测/碰撞本端 SCID，绕过基于 CID 的路由与地址验证绑定。
    // 改用操作系统 CSPRNG（getrandom 0.4 的 fill 返回 Result）直接填满 16 字节；
    // 拿不到系统熵还继续签发可预测的 CID 等于把连接交给攻击者，宁可 panic 拒绝。
    let mut cid = vec![0u8; 16];
    getrandom::fill(&mut cid).expect("OS CSPRNG 不可用");
    cid
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crypto_reassembly_waits_for_the_gap_to_fill() {
        let mut c = CryptoIn::default();
        assert!(c.receive(3, b"def").is_empty(), "缺 0..3，不能交付");
        assert_eq!(c.receive(0, b"abc"), b"abcdef".to_vec());
        assert!(c.receive(6, b"").is_empty());
    }

    #[test]
    fn crypto_reassembly_drops_duplicates() {
        let mut c = CryptoIn::default();
        assert_eq!(c.receive(0, b"abc"), b"abc".to_vec());
        assert!(c.receive(0, b"abc").is_empty(), "重复段不重复交付");
        assert_eq!(c.receive(1, b"bcde"), b"de".to_vec(), "只有尾部是新字节");
    }

    #[test]
    fn close_reason_is_bounded() {
        let long = "x".repeat(MAX_CLOSE_REASON + 10);
        assert_eq!(truncate(&long, MAX_CLOSE_REASON).len(), MAX_CLOSE_REASON);
    }

    #[test]
    fn control_frame_queue_is_capped_even_without_acks() {
        // 旧实现每个 STOP_SENDING 都无条件 push_back，且只有 ACK 才出队：
        // 对端刻意不 ACK 就能把 extra 撑到 OOM。
        let mut q: VecDeque<u8> = VecDeque::new();
        for _ in 0..EXTRA_QUEUE_MAX * 2 {
            enqueue_capped(&mut q, 1u8, EXTRA_QUEUE_MAX);
        }
        assert_eq!(q.len(), EXTRA_QUEUE_MAX, "对端不 ACK 也不能让队列无界增长");
        assert!(!enqueue_capped(&mut q, 2u8, EXTRA_QUEUE_MAX));
    }

    #[test]
    fn stop_sending_for_unknown_stream_never_queues_a_reset() {
        assert_eq!(
            stop_sending_final_size(None),
            None,
            "旧实现对不存在的流也返回 Some(0) 并写入一帧 RESET_STREAM"
        );
    }

    #[test]
    fn generated_cids_come_from_os_entropy_not_a_counter() {
        let mut seen = std::collections::HashSet::new();
        let mut escaped_timestamp_high_byte = false;
        for _ in 0..64 {
            let c = generate_cid();
            assert_eq!(c.len(), 16);
            assert!(seen.insert(c.clone()), "CID 不允许重复");
            // 旧实现前 8 字节是纳秒时间戳（当前 < 2^61，首字节高位长期为 0），
            // 后 8 字节是递增计数器；CSPRNG 下 64 次里必然出现 >= 0x20 的首字节。
            if c[0] >= 0x20 {
                escaped_timestamp_high_byte = true;
            }
        }
        assert!(
            escaped_timestamp_high_byte,
            "CID 首字节仍落在纳秒时间戳的高零区"
        );
    }

    #[test]
    fn zero_rtt_skip_advances_to_the_following_packet() {
        assert_eq!(next_packet_at(0, 1200), Some(1200));
        assert_eq!(next_packet_at(1200, 2400), Some(2400));
        assert_eq!(
            next_packet_at(10, 10),
            None,
            "end 不前进必须终止，否则 at 原地不动会死循环"
        );
        assert_eq!(next_packet_at(10, 5), None);
    }
}
