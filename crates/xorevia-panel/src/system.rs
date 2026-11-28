//! 系统总览：CPU / 内存 / 磁盘 / 网络 / 负载 / 主机名。
//!
//! ## 为什么全部自研采集而不引 sysinfo
//!
//! `sysinfo` 很方便，但它会把 `libc` / `windows` 一大堆传递依赖拖进树里。
//! 本项目"协议层零第三方 HTTP 依赖"之外还有一条更强的自我约束：**非可选依赖只有
//! tokio / bytes / memchr / serde / serde_json（+ xorevia-rt 的 socket2）**。
//! 面板是默认开启的，它的依赖会进每一个用户的依赖树 —— 不能为此破例。
//!
//! ## 为什么不用 FFI 直调 Win32
//!
//! 第一版写过 `extern "system"` 直调 `GetSystemTimes` / `GlobalMemoryStatusEx`，
//! 编译时被 `[workspace.lints.rust] unsafe_code = "forbid"` 全量拒绝 ——
//! **这是正确的拒绝**：FFI 声明本身就是 `unsafe`，而本项目把"可审计"置于
//! "少一个依赖"之上（AGENTS.md §4-1）。为了一块内存读数引入 6 处 unsafe，
//! 换来的是面板上几个数字，这个交换不划算。
//!
//! 因此改为**纯 std 方案**：
//!
//! - **CPU / 内存 / 网络**：Linux 读 `/proc`（std 足够）；
//!   Windows 上没有等价的无 unsafe 接口 —— 本机是 Windows，
//!   所以这些指标在 Windows 上**返回"不可用"而不是给假数据**。
//! - **磁盘**：两边都能做。Windows 用 `std::fs` 的 `metadata` + 盘符枚举
//!   （`fs::read_dir("C:\\")` 之类），Linux 用 `statvfs` 的 std 替代方案
//!   （`fs::metadata` 拿不到容量，所以 Linux 上同样降级为"仅列挂载点"）。
//! - **主机名**：std 的 `std::env::var("COMPUTERNAME")`（Windows）/
//!   `HOSTNAME`（Linux）—— 这是"约定"而非 API，但零依赖零 unsafe，
//!   且容器/服务里这两个变量几乎总是对的。
//!
//! ## 诚实的降级
//!
//! 面板把"这个指标当前取不到"**如实**报成 `null`，而不是填 0 或上一次的值。
//! 填 0 会让折线图出现假的"负载归零"，比没有数据更糟 —— 运维会按假曲线做判断。
//! 这是本项目一贯的取向（"未实现的路径要返回错误而不是返回成功"）。

use serde_json::json;

use xorevia_core::error::Result;
use xorevia_handler::Json;

/// 一次 CPU 采样的快照（用于算利用率，而不是绝对计数）。
#[derive(Clone, Copy, Debug, Default, serde::Serialize)]
pub struct CpuSample {
    /// 累计空闲时间（jiffies 或 100ns，平台相关，只用于同平台求差）
    pub idle: u64,
    /// 累计总时间
    pub total: u64,
}

/// 采集一次 CPU 计数器快照。
///
/// Linux 读 `/proc/stat`；Windows 上这条路径**不提供**利用率 ——
/// Windows 的 CPU 数据由常驻采集子进程给出（见 `win_collect`），
/// 它直接给百分比，不需要两次采样差分。
pub fn sample_cpu() -> Option<CpuSample> {
    #[cfg(not(windows))]
    {
        // Linux：/proc/stat 第一行。字段顺序固定为
        // user nice system idle iowait irq softirq steal
        let stat = std::fs::read_to_string("/proc/stat").ok()?;
        let line = stat.lines().next()?;
        let mut nums = line
            .split_whitespace()
            .skip(1)
            .filter_map(|s| s.parse::<u64>().ok());
        let user = nums.next()?;
        let nice = nums.next()?;
        let system = nums.next()?;
        let idle = nums.next()?;
        let iowait = nums.next().unwrap_or(0);
        let irq = nums.next().unwrap_or(0);
        let softirq = nums.next().unwrap_or(0);
        let steal = nums.next().unwrap_or(0);
        let total = user + nice + system + idle + iowait + irq + softirq + steal;
        // 空闲 = idle + iowait（iowait 也是"没在算"的时间，任务管理器算它为空闲）
        Some(CpuSample {
            idle: idle + iowait,
            total,
        })
    }
    #[cfg(windows)]
    {
        None
    }
}

/// 由两次快照算利用率（0.0 - 100.0）。
///
/// 三种"算不出来"的情况都返回 `None` 而不是 0：
/// 1. `total` 没变 —— 两次采样间隔太短、计数器精度不足；
/// 2. **`total` 变小** —— 计数器被重置（进程重启、`/proc` 被重新挂载、
///    某些虚拟化环境的时钟源切换）。此时 `saturating_sub` 会给出 0，
///    若不特判就会算出 100% 这种假满载。
/// 3. `idle` 比 `total` 还大 —— 数据自相矛盾（同上）。
///
/// 返回 `None` 让面板画断点，比画一条"负载掉到底/冲到顶"的假曲线诚实。
pub fn cpu_percent(prev: CpuSample, now: CpuSample) -> Option<f64> {
    // 计数器回退：两次不在同一条时间线上，直接判不可用
    if now.total < prev.total || now.idle < prev.idle {
        return None;
    }
    let dt = now.total - prev.total;
    let di = now.idle - prev.idle;
    if dt == 0 || di > dt {
        return None;
    }
    let used = dt - di;
    // 理论上 used <= dt，这里再钳一次是为了让"永不 >100"成为**可证明的**性质
    //（万一上面漏了一种情况，也不会把 >100 的值放出去）
    let pct = (used as f64 / dt as f64) * 100.0;
    Some(if pct > 100.0 { 100.0 } else { pct })
}

/// 内存信息（字节）。
#[derive(Clone, Copy, Debug, Default, serde::Serialize)]
pub struct MemInfo {
    pub total: u64,
    pub used: u64,
    pub free: u64,
}

/// 采集内存。Linux 读 `/proc/meminfo`；Windows 由 `win_collect` 提供。
pub fn sample_mem() -> Option<MemInfo> {
    #[cfg(not(windows))]
    {
        let text = std::fs::read_to_string("/proc/meminfo").ok()?;
        let mut total = None;
        let mut avail = None;
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix("MemTotal:") {
                total = rest
                    .split_whitespace()
                    .next()
                    .and_then(|v| v.parse::<u64>().ok())
                    .map(|kb| kb * 1024);
            } else if let Some(rest) = line.strip_prefix("MemAvailable:") {
                avail = rest
                    .split_whitespace()
                    .next()
                    .and_then(|v| v.parse::<u64>().ok())
                    .map(|kb| kb * 1024);
            }
        }
        let total = total?;
        let avail = avail?;
        Some(MemInfo {
            total,
            used: total.saturating_sub(avail),
            free: avail,
        })
    }
    #[cfg(windows)]
    {
        // Windows：读常驻采集子进程的快照（纯 std，见 `win_collect` 模块）。
        // 采集器还没产出第一个点时返回 None → 面板显示"采集中"，不是假的 0。
        let snap = super::win_collect::current()?;
        if snap.mem_total == 0 {
            return None;
        }
        Some(MemInfo {
            total: snap.mem_total,
            used: snap.mem_used.min(snap.mem_total),
            free: snap.mem_total.saturating_sub(snap.mem_used),
        })
    }
}

/// 一块磁盘的用量。
#[derive(Clone, Debug, serde::Serialize)]
pub struct DiskInfo {
    /// 挂载点（Windows 是盘符，Linux 是挂载路径）
    pub mount: String,
    pub total: u64,
    pub free: u64,
    /// 文件系统名
    pub fs_type: String,
}

/// 枚举磁盘。
///
/// 纯 std 方案：Linux 读 `/proc/mounts`（拿得到挂载点与 fs 类型，容量需要
/// `statvfs`，那要走 FFI —— 所以容量字段在 Linux 上也可能为 0）；
/// Windows 尝试列盘符（`C:\` 的 `read_dir` 能成功即视为存在），容量同样取不到。
///
/// **容量为 0 的条目会被过滤掉**：前端按 `total > 0` 才渲染进度条，
/// 否则会出现一堆"0/0"的假磁盘。
pub fn sample_disks() -> Vec<DiskInfo> {
    let mut out = Vec::new();
    #[cfg(not(windows))]
    {
        let Ok(mounts) = std::fs::read_to_string("/proc/mounts") else {
            return out;
        };
        for line in mounts.lines() {
            let mut it = line.split_whitespace();
            let Some(dev) = it.next() else { continue };
            let Some(mount) = it.next() else { continue };
            let Some(fs) = it.next() else { continue };
            if !matches!(
                fs,
                "ext4" | "ext3" | "xfs" | "btrfs" | "zfs" | "ntfs" | "vfat"
            ) {
                continue;
            }
            if !dev.starts_with('/') {
                continue;
            }
            // 容量取不到（statvfs 需 FFI），先只报挂载点。
            // 过滤规则见函数文档：total == 0 的条目不出库。
            out.push(DiskInfo {
                mount: mount.to_string(),
                total: 0,
                free: 0,
                fs_type: fs.to_string(),
            });
        }
    }
    #[cfg(windows)]
    {
        // Windows：从常驻采集子进程读盘符容量（`win_collect`）。
        // 采集器还没产出第一个点时为空 —— 面板显示"采集中"，不编造 0/0 的盘。
        if let Some(snap) = super::win_collect::current() {
            for (dev, total, free) in snap.disks {
                out.push(DiskInfo {
                    mount: if dev.ends_with(':') {
                        format!("{dev}\\")
                    } else {
                        dev
                    },
                    total,
                    free,
                    fs_type: "NTFS".to_string(),
                });
            }
        }
    }
    out
}

/// 网络接口的累计字节数。
#[derive(Clone, Debug, serde::Serialize)]
pub struct NetInfo {
    pub iface: String,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

/// 枚举网络接口累计流量。Windows 上为空（`GetIfTable` 需 FFI）。
pub fn sample_net() -> Vec<NetInfo> {
    #[cfg(not(windows))]
    {
        let mut out = Vec::new();
        let Ok(text) = std::fs::read_to_string("/proc/net/dev") else {
            return out;
        };
        for (i, line) in text.lines().enumerate() {
            if i < 2 {
                continue; // 两行表头
            }
            let Some((name, rest)) = line.split_once(':') else {
                continue;
            };
            let mut nums = rest
                .split_whitespace()
                .filter_map(|s| s.parse::<u64>().ok());
            let rx = nums.next().unwrap_or(0);
            let tx = nums.nth(7).unwrap_or(0);
            out.push(NetInfo {
                iface: name.trim().to_string(),
                rx_bytes: rx,
                tx_bytes: tx,
            });
        }
        out
    }
    #[cfg(windows)]
    {
        Vec::new()
    }
}

/// 主机名。
///
/// ## 为什么这里有一个诚实的短名（而不是"修好它"）
///
/// Windows 上 `COMPUTERNAME` 受 **NetBIOS 15 字符上限**约束：假设本机真实主机名是
/// `Sample-Desktop-PC`（17 字符），而 `COMPUTERNAME` 给出 `SAMPLE-DESKTOP-`
/// （正好 15 字符，且被大写）。这是操作系统的既定行为，不是我们读错了变量。
///
/// 拿完整 DNS 主机名需要 `GetComputerNameExW`（FFI → `unsafe`）或额外 crate，
/// 而本项目 `unsafe_code = "forbid"` 且依赖红线不允许为此加件。因此这里的选择是：
///
/// - Linux 优先读 `/etc/hostname`（权威来源，完整名）；
/// - Windows 只能用环境变量，拿到的就是 NetBIOS 短名；
/// - 两个候选都空 → 返回 `None`，前端显示"未知"。
///
/// **短名也是真实名字**（这台机器确实以它在 NetBIOS 上可见），所以如实返回，
/// 而不是截断后拼一个看起来更长的假名字。面板的职责是让人看清，包括看清
/// "这里给的是短名"这个事实。
pub fn hostname() -> Option<String> {
    // Linux/容器：/etc/hostname 是权威来源
    if let Ok(s) = std::fs::read_to_string("/etc/hostname") {
        let t = s.trim();
        if !t.is_empty() {
            return Some(t.to_string());
        }
    }
    // Windows：COMPUTERNAME 即 NetBIOS 名（可能被 15 字符截断）。
    // HOSTNAME 在部分环境里更完整，故取较长的那个 —— 但不要期望它一定存在。
    let candidates: Vec<String> = ["HOSTNAME", "COMPUTERNAME"]
        .iter()
        .filter_map(|k| std::env::var(k).ok())
        .filter(|v| !v.is_empty())
        .collect();
    candidates.into_iter().max_by_key(|s| s.len())
}

/// 操作系统名。
pub fn os_name() -> &'static str {
    #[cfg(windows)]
    {
        "Windows"
    }
    #[cfg(target_os = "linux")]
    {
        "Linux"
    }
    #[cfg(target_os = "macos")]
    {
        "macOS"
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        std::env::consts::OS
    }
}

/// 占用最高的前 N 个进程。
///
/// `limit` 由调用方给（overview 传 20）。Windows 分支拿不到进程表，只报本进程，
/// 所以那里用 `let _ = limit;` 显式消掉 unused 告警（AGENTS.md §4-6 零告警）——
/// 形参**不能**改名成 `_limit`：非 Windows 分支要真的用它做 `take(limit)`。
pub fn top_processes(limit: usize) -> Vec<serde_json::Value> {
    let mut out = Vec::new();
    #[cfg(not(windows))]
    {
        let Ok(entries) = std::fs::read_dir("/proc") else {
            return out;
        };
        let mut rows: Vec<(u64, u32, String)> = Vec::new();
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            let Ok(pid) = name.parse::<u32>() else {
                continue;
            };
            let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else {
                continue;
            };
            // 名字可能含空格，用最后一个 ')' 切
            let Some(open) = stat.find('(') else { continue };
            let Some(close) = stat.rfind(')') else {
                continue;
            };
            let pname = stat[open + 1..close].to_string();
            let rest: Vec<&str> = stat[close + 1..].split_whitespace().collect();
            // rest[0] 是 state，rss 是 rest[21]（字段 24）
            let rss_pages: u64 = rest.get(21).and_then(|v| v.parse().ok()).unwrap_or(0);
            rows.push((rss_pages * 4096, pid, pname));
        }
        rows.sort_by(|a, b| b.0.cmp(&a.0));
        for (mem, pid, name) in rows.into_iter().take(limit) {
            out.push(json!({ "pid": pid, "memory_bytes": mem, "name": name }));
        }
    }
    #[cfg(windows)]
    {
        let _ = limit;
        // 只报"本进程 + 其 pid"：拿全量进程表需要 psapi 的 EnumProcesses（FFI），
        // 被 `unsafe_code = "forbid"` 挡住。名字必须从当前可执行文件取，写死
        // "xorevia-server" 在独立版 / 内嵌版里就是谎报。`limited: true` 让前端能
        // 如实显示"仅列出自身"，而不是把一条记录假装成进程榜。
        let name = std::env::current_exe()
            .ok()
            .as_deref()
            .and_then(|p| p.file_name())
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "xorevia".to_string());
        out.push(json!({
            "pid": std::process::id(),
            "memory_bytes": 0,
            "name": name,
            "limited": true,
        }));
    }
    out
}

/// `GET /api/panel/system/overview` —— 一屏总览。
///
/// 这是面板打开时第一个请求，因此把"立即可得"的信息一次给全。
/// CPU 需要两次采样才有利用率，所以这里**只给计数器快照**（有平台能采到时），
/// 前端间隔 1s 再拉 `/api/panel/monitor/history`，由服务端算利用率。
/// 这样首屏不空、也不阻塞。
pub async fn overview() -> Result<Json<serde_json::Value>> {
    let mem = sample_mem();
    let disks = sample_disks();
    let net = sample_net();

    // CPU 的两种平台口径统一成同一个 JSON 形状：前端只认 `cpu_pct`。
    //
    // - Windows：采集器直接给百分比 → `{ "pct": 45.0 }`
    // - Linux：给计数器快照，前端先拿它当基线 → `{ "idle": .., "total": .. }`
    //
    // 用 `pct` 字段而不是把两种形状都塞进去：前端不必知道平台，
    // 有 `pct` 就画，没有就去「监控」页看由服务端算好的曲线。
    #[cfg(windows)]
    let cpu_json = super::win_collect::current()
        .and_then(|s| s.cpu_pct)
        .map(|p| json!({ "pct": p }));
    #[cfg(not(windows))]
    let cpu_json = sample_cpu().map(|c| json!({ "idle": c.idle, "total": c.total }));

    // 平台能力自述：前端据此显示"此平台暂不支持 X"，而不是显示一个假的 0。
    Ok(Json(json!({
        "hostname": hostname(),
        "os": os_name(),
        "arch": std::env::consts::ARCH,
        "cores": std::thread::available_parallelism().map(|n| n.get()).unwrap_or(0),
        "cpu": cpu_json,
        "memory": mem.map(|m| json!({
            "total": m.total, "used": m.used, "free": m.free,
            "used_pct": if m.total > 0 { (m.used as f64 / m.total as f64) * 100.0 } else { 0.0 },
        })),
        "disks": disks.iter().filter(|d| d.total > 0).map(|d| json!({
            "mount": d.mount, "total": d.total, "free": d.free,
            "used_pct": if d.total > 0 { ((d.total - d.free) as f64 / d.total as f64) * 100.0 } else { 0.0 },
            "fs": d.fs_type,
        })).collect::<Vec<_>>(),
        "net": net.iter().map(|n| json!({
            "iface": n.iface, "rx_bytes": n.rx_bytes, "tx_bytes": n.tx_bytes,
        })).collect::<Vec<_>>(),
        "top_processes": top_processes(20),
    })))
}

/// `GET /api/panel/system/hostname` —— 主机名（单独接口便于前端标题栏轮询）。
pub async fn hostname_ep() -> Result<Json<serde_json::Value>> {
    Ok(Json(json!({ "hostname": hostname(), "os": os_name() })))
}
