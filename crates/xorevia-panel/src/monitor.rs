//! 监控历史采样：面板折线图的数据源。
//!
//! ## 为什么服务端保存历史而不是前端保存
//!
//! 前端保存的问题很直接：用户刷新页面、切换标签页、换设备，曲线就断了；
//! 而面板的典型用法正是"打开看一眼、过一会再看一眼"。所以采样由服务端的一个
//! 后台任务持续做，前端只负责"拉最近 N 个点"。
//!
//! ## 采样策略
//!
//! 每 `SAMPLE_INTERVAL` 采一次，保留 `RING_CAPACITY` 个点（环形缓冲，旧点被覆盖）。
//! 只采"两次快照之差"型指标（CPU 利用率、网络速率），绝对值型指标
//! （内存、磁盘）每次直接读当前值。
//!
//! ## 为什么用 tokio 的 `spawn` 而不是独立线程
//!
//! 采样本身是阻塞式系统调用（`GetSystemTimes` / 读 `/proc`），但它**极短**
//! （微秒级），且间隔是秒级 —— 用一个专门的 OS 线程反而要多管一份生命周期。
//! 真正的阻塞 IO（读大文件、执行命令）仍然走 `spawn_blocking`，不混在一起。

use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use serde_json::json;

use xorevia_core::error::Result;
use xorevia_handler::{Json, RawRequest};

// `cpu_percent` / `sample_cpu` / `CpuSample` 只在 Linux 用（Windows 走
// `win_collect` 直接给百分比，不做两次采样差分）。cfg 门控 import 以避免
// Windows 构建出现 unused_imports 告警（AGENTS.md §4-6 零告警）。
#[cfg(not(windows))]
use super::system::{CpuSample, cpu_percent, sample_cpu};
use super::system::{sample_mem, sample_net};

/// 采样间隔：1 秒。与 1Panel/宝塔的默认刷新节奏一致（够画曲线，又不至于
/// 让"最近 5 分钟"这张图需要 300 个点）。
const SAMPLE_INTERVAL: Duration = Duration::from_secs(1);

/// 环形缓冲容量：3600 点 = 1 小时。
const RING_CAPACITY: usize = 3600;

/// 一个采样点。
#[derive(Clone, Debug, Default)]
pub struct Sample {
    /// 单调递增序号（前端可用来判断是否丢点/重复）
    pub seq: u64,
    /// CPU 利用率百分比（0-100）；算不出来时为 `None`
    pub cpu_pct: Option<f64>,
    /// 内存已用字节
    pub mem_used: u64,
    /// 内存总量字节
    pub mem_total: u64,
    /// 网络：本间隔的接收字节数（速率）
    pub net_rx_bps: u64,
    /// 网络：本间隔的发送字节数（速率）
    pub net_tx_bps: u64,
}

/// 采样器的全局状态。
struct Sampler {
    /// 环形缓冲（固定容量，push 时覆盖最旧的）
    ring: Vec<Sample>,
    /// 下一次写入的位置
    head: usize,
    /// 已产出的点数（可能大于容量）
    produced: u64,
    /// 上一次的 CPU 快照（算利用率用）。只在 Linux 用：
    /// Windows 的采集器直接给百分比，不需要差分。
    #[cfg(not(windows))]
    last_cpu: Option<CpuSample>,
    /// 上一次的网络快照（算速率用）
    last_net_rx: u64,
    last_net_tx: u64,
}

fn sampler() -> &'static Mutex<Sampler> {
    static S: OnceLock<Mutex<Sampler>> = OnceLock::new();
    S.get_or_init(|| {
        Mutex::new(Sampler {
            ring: Vec::with_capacity(RING_CAPACITY),
            head: 0,
            produced: 0,
            #[cfg(not(windows))]
            last_cpu: None,
            last_net_rx: 0,
            last_net_tx: 0,
        })
    })
}

/// 启动后台采样任务。
///
/// 幂等：重复调用只会刷新"首次调用"的静态量，不会起第二个任务
/// （`OnceLock` 保证 sampler 本身唯一，但任务起几次就会有几个循环，
///  所以这里用一个独立的 `OnceLock` 做"只起一次"的门闩）。
pub fn spawn_sampler() {
    static STARTED: OnceLock<()> = OnceLock::new();
    if STARTED.set(()).is_err() {
        return;
    }
    // Windows 的 CPU/内存/磁盘来自一个常驻采集子进程（纯 std，无 unsafe）；
    // 在采样任务启动前把它拉起来，让第一个采样点就有数据可用。
    #[cfg(windows)]
    super::win_collect::spawn_collector();

    tokio::spawn(async move {
        loop {
            tokio::time::sleep(SAMPLE_INTERVAL).await;
            collect_one();
        }
    });
}

/// 采集一个点。
fn collect_one() {
    let Ok(mut s) = sampler().lock() else { return };

    // CPU 利用率：两个平台的数据来源不同，在这一层吸收差异，
    // 使 `Sample` 只有一个 `cpu_pct` 字段（前端不需要知道数据怎么来的）。
    //
    // - Linux：读 /proc/stat 两次快照做差分（那里的计数器是累计值）；
    // - Windows：常驻采集子进程直接给百分比（WMI `LoadPercentage` 本身
    //   就是"最近一秒的平均负载"），不需要差分。
    #[cfg(not(windows))]
    let cpu_pct = match (s.last_cpu, sample_cpu()) {
        (Some(prev), Some(now)) => {
            s.last_cpu = Some(now);
            cpu_percent(prev, now)
        }
        (None, Some(now)) => {
            // 第一个点没有"上一次"，先记住快照、不产出点
            s.last_cpu = Some(now);
            return;
        }
        _ => None,
    };

    #[cfg(windows)]
    let cpu_pct = super::win_collect::current().and_then(|v| v.cpu_pct);

    // 网络速率：取所有接口的累计差值 / 间隔秒数
    let net = sample_net();
    let rx_total: u64 = net.iter().map(|n| n.rx_bytes).sum();
    let tx_total: u64 = net.iter().map(|n| n.tx_bytes).sum();
    let (rx_bps, tx_bps) = if s.last_net_rx == 0 && s.last_net_tx == 0 {
        (0, 0)
    } else {
        (
            rx_total.saturating_sub(s.last_net_rx) / SAMPLE_INTERVAL.as_secs().max(1),
            tx_total.saturating_sub(s.last_net_tx) / SAMPLE_INTERVAL.as_secs().max(1),
        )
    };
    s.last_net_rx = rx_total;
    s.last_net_tx = tx_total;

    let mem = sample_mem().unwrap_or_default();
    s.produced += 1;
    let point = Sample {
        seq: s.produced,
        cpu_pct,
        mem_used: mem.used,
        mem_total: mem.total,
        net_rx_bps: rx_bps,
        net_tx_bps: tx_bps,
    };

    if s.ring.len() < RING_CAPACITY {
        s.ring.push(point);
    } else {
        // 先取出下标再写入：`s.ring[s.head] = point` 这种写法会同时借用
        // `s` 的可变与不可变部分，借用检查器直接拒。
        let idx = s.head;
        s.ring[idx] = point;
        s.head = (s.head + 1) % RING_CAPACITY;
    }
}

/// `GET /api/panel/monitor/history?points=N` —— 最近 N 个采样点。
///
/// `points` 上限 `RING_CAPACITY`；缺省 60（正好覆盖最近一分钟，首屏够用）。
/// 返回按时间正序（最旧在前），前端直接喂给折线图组件。
pub async fn history(RawRequest(req): RawRequest) -> Result<Json<serde_json::Value>> {
    // 上限钳在这里而不是信任查询串：查询串是不可信输入，
    // 放开发会造成"一次请求让服务端序列化几万个点"的放大。
    let want: usize = req
        .uri()
        .query_pairs()
        .find(|(k, _)| k == "points")
        .and_then(|(_, v)| v.parse::<usize>().ok())
        .unwrap_or(60)
        .clamp(1, RING_CAPACITY);

    let points = {
        let Ok(s) = sampler().lock() else {
            return Ok(Json(
                json!({ "points": [], "interval_ms": SAMPLE_INTERVAL.as_millis() }),
            ));
        };
        let len = s.ring.len();
        let take = want.min(len);
        // 环形缓冲的"最新"在 head 前一个位置
        let start = if len < RING_CAPACITY { 0 } else { s.head };
        let mut out = Vec::with_capacity(take);
        for i in 0..take {
            let idx = (start + len - take + i) % len.max(1);
            let p = &s.ring[idx];
            out.push(json!({
                "seq": p.seq,
                "cpu_pct": p.cpu_pct,
                "mem_used": p.mem_used,
                "mem_total": p.mem_total,
                "net_rx_bps": p.net_rx_bps,
                "net_tx_bps": p.net_tx_bps,
            }));
        }
        out
    };

    Ok(Json(json!({
        "points": points,
        "interval_ms": SAMPLE_INTERVAL.as_millis(),
        "capacity": RING_CAPACITY,
    })))
}

/// 当前已产出的点数（测试与诊断用）。
pub fn produced_count() -> u64 {
    sampler().lock().map(|s| s.produced).unwrap_or(0)
}
