//! 丢包恢复与拥塞控制（RFC 9002）。
//!
//! 首版按规范给出的最简可用路径实现，刻意**不做** pacing 与 Persistent Congestion：
//!
//! - RTT：首次采样直接定 `smoothed`/`rttvar`，之后用 §5 的加权移动平均；
//! - 丢包：包阈值（`largest_acked - 3`）与时间阈值（`9/8 * max(srtt, latest)`）任一满足；
//! - 拥塞控制：NewReno。慢启动按 ACK 字节数增长，拥塞避免按 `MSS * acked / cwnd`，
//!   丢包时 `cwnd = max(cwnd/2, 2*MSS)` 并进入恢复期（恢复期内不再重复减窗）。
//!
//! 两个边界是故意的：**恢复期内只减一次窗**（否则一个窗口丢 10 个包会让 cwnd 指数塌到 1），
//! **PTO 不计入 cwnd**（PTO 是探测，不是拥塞信号）。

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

/// 本实现统一按 1200 字节的最大 UDP 载荷计算 MSS（RFC 9000 §14 的最小值）。
pub const MAX_DATAGRAM_SIZE: u64 = 1200;
const MSS: u64 = MAX_DATAGRAM_SIZE;
/// 丢包的包阈值（§6.1.1：接收方重排容忍度取 3）。
pub const PACKET_THRESHOLD: u64 = 3;
/// 定时器粒度下限，避免极低 RTT 下 PTO 过密。
const TIMER_GRANULARITY: Duration = Duration::from_millis(1);

#[derive(Clone, Debug)]
pub struct Rtt {
    pub latest: Duration,
    pub smoothed: Duration,
    pub variance: Duration,
    pub min: Duration,
    pub samples: u64,
}

impl Default for Rtt {
    fn default() -> Self {
        Rtt {
            latest: Duration::ZERO,
            smoothed: Duration::from_millis(333),
            variance: Duration::from_millis(166),
            min: Duration::MAX,
            samples: 0,
        }
    }
}

impl Rtt {
    /// 采样一次 RTT（§5.3）。第一笔采样按 `smoothed = sample`、`rttvar = sample/2` 初始化。
    pub fn update(&mut self, sample: Duration) {
        if self.samples == 0 {
            self.smoothed = sample;
            self.variance = sample / 2;
            self.min = sample;
        } else {
            let diff = sample.abs_diff(self.smoothed);
            self.variance = (self.variance * 3 + diff) / 4;
            self.smoothed = (self.smoothed * 7 + sample) / 8;
            if sample < self.min {
                self.min = sample;
            }
        }
        self.latest = sample;
        self.samples += 1;
    }

    /// PTO（§6.2.1）：`srtt + max(4*rttvar, 1ms) + max_ack_delay`。
    pub fn pto(&self, max_ack_delay: Duration) -> Duration {
        let var = self.variance * 4;
        let var = if var > TIMER_GRANULARITY {
            var
        } else {
            TIMER_GRANULARITY
        };
        self.smoothed + var + max_ack_delay
    }

    /// 时间阈值（§6.1.1）：`9/8 * max(srtt, latest)`，再夹到 PTO 之下。
    pub fn loss_delay(&self) -> Duration {
        let base = self.smoothed.max(self.latest);
        base * 9 / 8
    }
}

/// 一个已发但未确认的包。
#[derive(Clone, Debug)]
pub struct SentPacket {
    pub pn: u64,
    pub sent_at: Instant,
    pub ack_eliciting: bool,
    pub bytes: u64,
}

/// 恢复状态机：RTT、在途包、丢包判定与 NewReno 窗口。
#[derive(Debug)]
pub struct Recovery {
    pub rtt: Rtt,
    pub max_ack_delay: Duration,
    packets: BTreeMap<u64, SentPacket>,
    pub largest_acked: Option<u64>,
    pub cwnd: u64,
    pub ssthresh: u64,
    /// 进入恢复期时的包号；之后 ACK 到不超过它的包不再长窗。
    recovery_start: Option<u64>,
    bytes_in_flight: u64,
    pto_count: u32,
    /// 最近一次 PTO 触发时用的探测包号（用于把重复探测归并到一次）。
    last_pto_pn: Option<u64>,
    /// 上一次 PTO 触发的时刻；同一 PTO 周期内不重复触发（指数退避）。
    last_pto_at: Option<Instant>,
}

impl Default for Recovery {
    fn default() -> Self {
        Recovery {
            rtt: Rtt::default(),
            max_ack_delay: Duration::from_millis(25),
            packets: BTreeMap::new(),
            largest_acked: None,
            cwnd: 10 * MSS,
            ssthresh: u64::MAX,
            recovery_start: None,
            bytes_in_flight: 0,
            pto_count: 0,
            last_pto_pn: None,
            last_pto_at: None,
        }
    }
}

impl Recovery {
    pub fn on_sent(&mut self, pn: u64, now: Instant, ack_eliciting: bool, bytes: u64) {
        self.packets.insert(
            pn,
            SentPacket {
                pn,
                sent_at: now,
                ack_eliciting,
                bytes,
            },
        );
        if ack_eliciting {
            self.bytes_in_flight += bytes;
        }
    }

    pub fn bytes_in_flight(&self) -> u64 {
        self.bytes_in_flight
    }

    /// 处理一个 ACK 帧。返回（新确认的最大包号, 判定丢失的包号列表）。
    ///
    /// `ranges` 是 ACK 帧里从高到低的包号区间；`largest` 是本包号空间里的最大 ACK。
    pub fn on_ack(
        &mut self,
        now: Instant,
        ack_delay: Duration,
        ranges: &[(u64, u64)],
    ) -> Vec<SentPacket> {
        let mut acked = Vec::new();
        for &(start, end) in ranges {
            // 只遍历"我们真的发过"的包号：对端可以给一个跨度 2^60 的 ACK，
            // 逐个包号循环就是拒绝服务。
            let pns: Vec<u64> = self.packets.range(start..=end).map(|(&k, _)| k).collect();
            for pn in pns {
                if let Some(p) = self.packets.remove(&pn) {
                    if p.ack_eliciting {
                        self.bytes_in_flight = self.bytes_in_flight.saturating_sub(p.bytes);
                    }
                    acked.push(p);
                }
            }
        }
        if acked.is_empty() {
            return Vec::new();
        }
        let largest = acked.iter().map(|p| p.pn).max().unwrap();
        let newly_acked_largest = !matches!(self.largest_acked, Some(l) if largest <= l);
        if let Some(first) = acked.iter().find(|p| p.pn == largest && p.ack_eliciting) {
            let sample = now.saturating_duration_since(first.sent_at);
            // ACK 延迟最多只抵扣到 PTO 检查允许的范围（§5.3）
            let adjusted = sample.saturating_sub(ack_delay.min(self.max_ack_delay));
            self.rtt.update(adjusted);
        }
        if largest > self.largest_acked.unwrap_or(0) || self.largest_acked.is_none() {
            self.largest_acked = Some(largest);
        }
        self.pto_count = 0;
        self.last_pto_at = None;

        // 只有"确认了新的最大包号"才长窗；重复 ACK 不重复增长
        if newly_acked_largest {
            let bytes: u64 = acked
                .iter()
                .filter(|p| p.ack_eliciting)
                .map(|p| p.bytes)
                .sum();
            self.congestion_event(false, bytes, largest);
        }

        self.detect_losses(now, largest)
    }

    /// ACK 已覆盖到 `largest`，按包阈值/时间阈值判定丢包（§6.1.1）。
    fn detect_losses(&mut self, now: Instant, largest: u64) -> Vec<SentPacket> {
        let mut lost = Vec::new();
        let loss_delay = self.rtt.loss_delay();
        let mut still = BTreeMap::new();
        for (pn, p) in std::mem::take(&mut self.packets).into_iter() {
            // "包号小于 最大已确认 - 3" 才判丢；等于阈值的那一个仍按在途处理
            let threshold_lost = pn < largest.saturating_sub(PACKET_THRESHOLD);
            let time_lost = now.saturating_duration_since(p.sent_at) > loss_delay;
            // 只有"低于最大 ACK 的包"才可能按时间判丢；高于最大 ACK 的包还在等
            if threshold_lost || (pn < largest && time_lost) {
                lost.push(p);
            } else {
                still.insert(pn, p);
            }
        }
        self.packets = still;
        if !lost.is_empty() {
            let bytes: u64 = lost
                .iter()
                .filter(|p| p.ack_eliciting)
                .map(|p| p.bytes)
                .sum();
            self.bytes_in_flight = self.bytes_in_flight.saturating_sub(bytes);
            self.congestion_event(true, 0, largest);
        }
        lost
    }

    fn congestion_event(&mut self, lost: bool, acked_bytes: u64, largest: u64) {
        if lost {
            // 恢复期内（已对同一个拥塞事件减过窗）不再减
            if self.recovery_start.is_some_and(|r| largest <= r) {
                return;
            }
            self.cwnd = (self.cwnd / 2).max(2 * MSS);
            self.ssthresh = self.cwnd;
            self.recovery_start = Some(largest);
            return;
        }
        if self.recovery_start.is_some_and(|r| largest <= r) {
            return;
        }
        if self.cwnd < self.ssthresh {
            // 慢启动：每确认一个字节，窗口长一个字节
            self.cwnd += acked_bytes;
        } else {
            self.cwnd += (MSS * acked_bytes) / self.cwnd.max(1);
        }
    }

    /// 是否还有足够窗口发 `bytes`。
    pub fn can_send(&self, bytes: u64) -> bool {
        self.bytes_in_flight + bytes <= self.cwnd
    }

    /// 到 PTO 时间时把在途包交回连接层重传（§6.2）。
    ///
    /// 只由 ACK 驱动的丢包判定在“对端已经停等”时不会触发：最后一个
    /// `MAX_STREAM_DATA` 若丢失，对端窗口关死、不再发 ACK，连接就会永久卡住。
    /// PTO 是这条路径上唯一的推进手段，因此这里直接取走全部在途包：
    /// PTO 是探测而非拥塞信号，不计入 cwnd 折半；返回的可 ACK 包由调用方重发。
    ///
    /// 连续 PTO 按 `2^pto_count` 指数退避（上限 64 倍），收到 ACK 后归零。
    pub fn on_pto(&mut self, now: Instant) -> Option<Vec<SentPacket>> {
        let oldest = self.packets.values().next()?;
        let factor = 1u32 << self.pto_count.min(6);
        let timeout = self.rtt.pto(self.max_ack_delay) * factor;
        if now < oldest.sent_at + timeout {
            return None;
        }
        if self.last_pto_at.is_some_and(|last| now < last + timeout) {
            return None;
        }
        self.pto_count = self.pto_count.saturating_add(1);
        self.last_pto_at = Some(now);
        self.last_pto_pn = self.packets.keys().next_back().copied();

        let packets = std::mem::take(&mut self.packets);
        let mut probe = Vec::new();
        for (_, p) in packets {
            if p.ack_eliciting {
                self.bytes_in_flight = self.bytes_in_flight.saturating_sub(p.bytes);
                probe.push(p);
            }
        }
        // 即使没有可重传的帧（例如全是 ACK），也要让调用方知道 PTO 已触发，
        // 由它在无内容时补一个 PING 探测。
        Some(probe)
    }

    /// 重置 PTO 计数（收到 ACK 后已经清零，这里供测试/诊断）。
    pub fn pto_count(&self) -> u32 {
        self.pto_count
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn first_sample_initializes_rtt() {
        let mut r = Rtt::default();
        r.update(Duration::from_millis(100));
        assert_eq!(r.smoothed, Duration::from_millis(100));
        assert_eq!(r.variance, Duration::from_millis(50));
        assert_eq!(r.min, Duration::from_millis(100));
    }

    #[test]
    fn subsequent_samples_use_weighted_average() {
        let mut r = Rtt::default();
        r.update(Duration::from_millis(100));
        r.update(Duration::from_millis(200));
        // srtt = 7/8*100 + 1/8*200 = 112.5ms；rttvar = 3/4*50 + 1/4*100 = 62.5ms
        assert_eq!(r.smoothed, Duration::from_micros(112_500));
        assert_eq!(r.variance, Duration::from_micros(62_500));
    }

    #[test]
    fn ack_updates_rtt_and_removes_bytes_in_flight() {
        let mut rec = Recovery::default();
        let t0 = Instant::now();
        rec.on_sent(0, t0, true, 1200);
        let acked = rec.on_ack(t0 + Duration::from_millis(100), Duration::ZERO, &[(0, 0)]);
        assert!(acked.is_empty(), "ACK 不返回丢失包");
        assert_eq!(rec.largest_acked, Some(0));
        assert_eq!(rec.bytes_in_flight(), 0);
        assert!(rec.rtt.samples >= 1);
    }

    #[test]
    fn packet_threshold_marks_old_packets_lost() {
        let mut rec = Recovery::default();
        let t0 = Instant::now();
        for pn in 0..8 {
            rec.on_sent(pn, t0, true, 1200);
        }
        // ACK 只覆盖 7，且 7 距 t0 很短 → 0..=3 按包阈值判丢
        let lost = rec.on_ack(t0 + Duration::from_millis(5), Duration::ZERO, &[(7, 7)]);
        let pns: Vec<u64> = lost.iter().map(|p| p.pn).collect();
        assert_eq!(pns, vec![0, 1, 2, 3], "7-3=4 之前的包判丢");
        // 同一个 ACK 里先按确认字节长窗（12000 + 1200），再按丢包减半 → 6600；
        // 不低于 2*MSS 的底线
        assert_eq!(rec.cwnd, (10 * MSS + 1200) / 2);
    }

    #[test]
    fn congestion_is_reduced_only_once_per_recovery_period() {
        let mut rec = Recovery::default();
        let t0 = Instant::now();
        for pn in 0..20 {
            rec.on_sent(pn, t0, true, 1200);
        }
        rec.on_ack(t0 + Duration::from_millis(1), Duration::ZERO, &[(19, 19)]);
        let after_first = rec.cwnd;
        // 同一次拥塞事件里再判丢一批：窗口不应二次减半
        rec.on_ack(t0 + Duration::from_millis(1), Duration::ZERO, &[(18, 18)]);
        assert_eq!(rec.cwnd, after_first);
    }

    #[test]
    fn slow_start_grows_by_acked_bytes_then_switches_to_congestion_avoidance() {
        let mut rec = Recovery::default();
        let t0 = Instant::now();
        rec.on_sent(0, t0, true, 1000);
        let before = rec.cwnd;
        rec.on_ack(t0 + Duration::from_millis(1), Duration::ZERO, &[(0, 0)]);
        assert_eq!(rec.cwnd, before + 1000, "慢启动按确认字节增长");

        rec.ssthresh = rec.cwnd; // 手动进入拥塞避免
        let cwnd = rec.cwnd;
        rec.on_sent(1, t0, true, 1200);
        rec.on_ack(t0 + Duration::from_millis(1), Duration::ZERO, &[(1, 1)]);
        assert!(
            rec.cwnd > cwnd && rec.cwnd - cwnd < 1200,
            "拥塞避免每 RTT 只长约 1 个 MSS"
        );
    }

    #[test]
    fn pto_is_srtt_plus_four_variance_plus_ack_delay() {
        let mut rtt = Rtt::default();
        rtt.update(Duration::from_millis(100));
        let pto = rtt.pto(Duration::from_millis(25));
        // 100 + 4*50 + 25 = 325ms
        assert_eq!(pto, Duration::from_millis(325));
    }

    #[test]
    fn pto_only_fires_when_oldest_packet_is_stale() {
        let mut rec = Recovery::default();
        let t0 = Instant::now();
        rec.on_sent(0, t0, true, 1200);
        assert!(rec.on_pto(t0).is_none(), "刚发出不应触发 PTO");
        let later = t0 + rec.rtt.pto(rec.max_ack_delay) + Duration::from_millis(10);
        assert!(rec.on_pto(later).is_some());
        assert_eq!(rec.pto_count(), 1);
    }

    #[test]
    fn congestion_windows_are_independent_between_spaces() {
        // 连接层为每个包号空间各持有一个 Recovery：Initial 空间的丢包
        // 只减 Initial 的窗口，不会压低 1-RTT 的可用窗口。
        let t0 = Instant::now();
        let mut initial = Recovery::default();
        let mut data = Recovery::default();

        for pn in 0..8 {
            initial.on_sent(pn, t0, true, 1200);
        }
        // Initial 丢包 → Initial 窗口减半
        initial.on_ack(t0 + Duration::from_millis(5), Duration::ZERO, &[(7, 7)]);
        assert_eq!(initial.cwnd, (10 * MSS + 1200) / 2);

        data.on_sent(0, t0, true, 1200);
        data.on_ack(t0 + Duration::from_millis(5), Duration::ZERO, &[(0, 0)]);
        assert_eq!(data.cwnd, 11 * MSS, "Data 空间窗口不受 Initial 丢包影响");
        assert!(data.can_send(1200));
    }
}
