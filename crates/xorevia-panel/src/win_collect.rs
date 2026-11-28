//! Windows 指标采集器：用**一个常驻子进程**换取零 unsafe 的真实数据。
//!
//! ## 为什么要有这个模块
//!
//! 面板要显示 CPU / 内存 / 磁盘。Linux 上读 `/proc` 就够了（纯 std）。
//! Windows 上这些数据的权威来源全是 Win32 API（`GetSystemTimes` /
//! `GlobalMemoryStatusEx` / `GetDiskFreeSpaceExW`），而调用它们**必须写
//! `extern "system"`**，也就是必须 `unsafe` —— 而本项目
//! `[workspace.lints.rust] unsafe_code = "forbid"` 是硬约束（AGENTS.md §4-1）。
//!
//! 第一版为此放弃了 Windows 采集，结果是面板在开发机上几乎全是
//! "本平台暂不支持"。那不是一个可用的管理面板 —— 所以换一条路：
//!
//! ## 方案：常驻 PowerShell 采集子进程
//!
//! 起**一个** `powershell.exe`，让它每秒打印一行自定义格式的指标，
//! 父进程用 `std::process` + `BufReader` 逐行读、解析进全局快照。
//!
//! 为什么这条路面好：
//!
//! | 维度 | 评估 |
//! |------|------|
//! | `unsafe` | **零**。`std::process::Command` / `Stdio` / `BufReader` 全是安全 API |
//! | 依赖 | **零**。不引 `sysinfo` / `windows-sys`，依赖树不变 |
//! | 每请求开销 | **零**。采集在后台线程，HTTP handler 只读一个 `Mutex` 快照 |
//! | 子进程数 | **1 个**，进程生命周期与主进程一致 |
//! | 可测试 | 解析函数是纯函数，可以用固定输入单测 |
//!
//! 代价（如实登记）：
//! - 依赖 `powershell.exe` 存在（Windows 10/11 默认有；Server Core 可能没有，
//!   此时采集器启动失败 → 面板如实显示"不可用"而不是崩溃）；
//! - 每秒一次脚本循环本身有约 1–2% 单核开销（脚本很轻，不是每帧起进程）；
//! - 首次启动有约 300 ms 的 PowerShell 冷启动，期间面板显示"采集中"。
//!
//! ## 明确不做的事
//!
//! - **不在每次请求里起进程**：那会让每个面板请求多 300 ms 且把 CPU 打满。
//! - **不解析本地化文本**：脚本输出我们自己定义的 `|` 分隔数字格式，
//!   不受系统语言影响（`Get-Counter` 的原始输出是本地化的，不能用）。
//! - **不因采集失败而 panic**：任何解析失败都当作"本秒无数据"，保留上一份快照。

use std::sync::{Mutex, OnceLock};

/// 一次采集的快照（字段单位统一为字节 / 百分比）。
#[derive(Clone, Debug, Default)]
pub struct WinSnapshot {
    /// CPU 利用率 0-100；采不到为 `None`
    pub cpu_pct: Option<f64>,
    pub mem_total: u64,
    pub mem_used: u64,
    /// `(盘符, 总量, 可用)`
    pub disks: Vec<(String, u64, u64)>,
}

fn slot() -> &'static Mutex<Option<WinSnapshot>> {
    static S: OnceLock<Mutex<Option<WinSnapshot>>> = OnceLock::new();
    S.get_or_init(|| Mutex::new(None))
}

/// 读最近一次快照（HTTP handler 用这个，永不阻塞在采集上）。
pub fn current() -> Option<WinSnapshot> {
    slot().lock().ok().and_then(|g| g.clone())
}

/// 采集脚本。
///
/// 为什么要 `-NoProfile`：用户 profile 里可能有任意慢操作（conda 初始化、
/// 一堆 Write-Host），会让每轮循环从几十 ms 变成几秒。面板不需要 profile。
///
/// 为什么用 `Get-CimInstance` 而不是 `Get-Counter`：后者的计数器名是
/// **本地化**的（中文系统上叫"处理器时间"），硬编码英文路径会直接失败。
/// Win32_OperatingSystem / Win32_LogicalDisk 的属性名是固定的英文标识符。
///
/// CPU 用 WMI 的 `LoadPercentage`（语义是"最近一秒的平均负载"，正好够用），
/// 省掉自己算两次采样差分的复杂度。
///
/// **不要用 `-f` 格式运算符拼盘符**：`-Command` 把整段脚本当一个字符串参数
/// 传过去，双引号会被外层 shell 先吃掉一轮（实测报
/// `Unexpected token ':'`）。改成字符串拼接 + `[string]::Join`，
/// 全程不依赖内层双引号。
#[cfg(windows)]
const SCRIPT: &str = r#"
$ErrorActionPreference = 'SilentlyContinue'
while ($true) {
  $os = Get-CimInstance Win32_OperatingSystem
  $cpu = (Get-CimInstance Win32_Processor | Measure-Object -Property LoadPercentage -Average).Average
  $total = [uint64]$os.TotalVisibleMemorySize * 1024
  $free  = [uint64]$os.FreePhysicalMemory * 1024
  $used  = if ($total -gt $free) { $total - $free } else { 0 }
  $parts = @()
  foreach ($d in (Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3')) {
    $parts += ($d.DeviceID + ':' + $d.Size + ':' + $d.FreeSpace)
  }
  $disks = [string]::Join(',', $parts)
  if ($null -eq $cpu) { $cpu = '' }
  [string]::Join('|', @([string]$cpu, [string]$total, [string]$used, $disks))
  Start-Sleep -Milliseconds 1000
}
"#;

/// 采集子进程的启动命令（13 C-189，第八轮 win_collect 项）。
///
/// **必须用绝对路径**：`Command::new("powershell.exe")` 走 CreateProcess 的
/// 搜索序（应用目录 → 当前目录 → 系统目录 → PATH），进程当前目录或早期
/// PATH 项里放一个同名可执行文件，面板就会把攻击者的代码当采集进程拉起
/// ——而这个子进程跑在服务自身的权限与工作目录里。`SystemRoot` / `WINDIR`
/// 由操作系统自己设置，是定位系统二进制的唯一 std 途径
/// （`GetSystemDirectory` 需要 FFI → `unsafe` 禁用）；这两处 env 读取登记在
/// agent/12 §10。路径不存在（精简部署）时返回 `None` 保持"不可用"，
/// **绝不退回 PATH 搜索**——退回等于把修复打开一个口子。
#[cfg(windows)]
fn collector_command() -> Option<std::process::Command> {
    const RELATIVE: &str = r"System32\WindowsPowerShell\v1.0\powershell.exe";
    let root = std::env::var_os("SystemRoot").or_else(|| std::env::var_os("WINDIR"))?;
    let exe = std::path::PathBuf::from(root).join(RELATIVE);
    if !exe.is_file() {
        return None;
    }
    let mut cmd = std::process::Command::new(exe);
    cmd.args([
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-Command",
        SCRIPT,
    ]);
    use std::process::Stdio;
    cmd.stdout(Stdio::piped())
        .stderr(Stdio::null())
        .stdin(Stdio::null());
    Some(cmd)
}

/// 启动采集子进程（幂等）。
///
/// 采集循环写在 PowerShell 里，每秒输出一行：
/// ```text
/// <cpu_pct>|<mem_total_bytes>|<mem_used_bytes>|<disk1:total:free>,<disk2:...>
/// ```
/// 任何一项取不到就输出空字段（例如 `|1234|5678|`），解析方据此判定 `None`。
pub fn spawn_collector() {
    static STARTED: OnceLock<()> = OnceLock::new();
    if STARTED.set(()).is_err() {
        return;
    }

    // 采集脚本见模块级 `SCRIPT` 常量；启动命令见 `collector_command`
    //（13 C-189：绝对路径，绝不走 CreateProcess 的 PATH 搜索序）。
    std::thread::spawn(move || {
        use std::io::{BufRead, BufReader};

        let Some(mut cmd) = collector_command() else {
            // 找不到系统 PowerShell（精简部署等）：保持"不可用"状态，
            // 不 panic —— 面板的其他部分（文件管理、站点管理）仍然可用。
            return;
        };
        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(_) => return,
        };

        let Some(stdout) = child.stdout.take() else {
            return;
        };
        let reader = BufReader::new(stdout);
        for line in reader.lines() {
            let Ok(line) = line else { break };
            if let Some(snap) = parse_line(&line)
                && let Ok(mut g) = slot().lock()
            {
                *g = Some(snap);
            }
            // 解析失败（脚本报错、空行、PS 的欢迎语）直接跳过，
            // 保留上一份快照而不是把面板清空。
        }
        // 子进程退出：父进程还活着的话，下次 build() 会再拉起（STARTED 已置位，
        // 所以这里只在进程级重启后才会重新执行 —— 可接受：采集是"尽力而为"）。
        let _ = child.wait();
    });
}

/// 解析一行采集输出。
///
/// 格式：`<cpu>|<mem_total>|<mem_used>|<disk:total:free>,<disk:total:free>`
///
/// 抽成独立纯函数是为了能单测：采集器本身依赖 PowerShell 存在，
/// 而解析逻辑可以用固定字符串验证，两者不该绑在一起测。
pub fn parse_line(line: &str) -> Option<WinSnapshot> {
    let line = line.trim();
    if line.is_empty() {
        return None;
    }
    let mut parts = line.split('|');
    let cpu_s = parts.next()?.trim();
    let total_s = parts.next()?.trim();
    let used_s = parts.next()?.trim();
    let disks_s = parts.next().unwrap_or("").trim();

    // CPU 可能是空串（WMI 偶发取不到）→ None，而不是 0
    let cpu_pct = if cpu_s.is_empty() {
        None
    } else {
        cpu_s.parse::<f64>().ok().map(|v| v.clamp(0.0, 100.0))
    };

    let mem_total = total_s.parse::<u64>().unwrap_or(0);
    let mem_used = used_s.parse::<u64>().unwrap_or(0);

    let mut disks = Vec::new();
    for d in disks_s.split(',').filter(|s| !s.is_empty()) {
        // 盘符本身**带冒号**（`C:`），所以第一段不能按 ':' 硬切：
        // `C::320894955520:17998561280` 的第一段是 `C`、第二段是空串。
        // 用 `splitn(3, ':')` 把"盘符"与"后两个数字"分开，再单独处理
        // 盘符尾部的那个冒号 —— 这是这段解析最容易写错的地方，
        // 写错的表象是"磁盘永远空"，而不是报错。
        let mut f = d.split(':');
        let Some(dev_raw) = f.next() else { continue };
        // 紧接着的是一个空串（因为 `C:` 的冒号已经吃掉了）
        let rest: Vec<&str> = f.collect();
        // 正常形态是 ["", "<size>", "<free>"]
        let (total_s, free_s) = match rest.as_slice() {
            ["", t, fr, ..] => (*t, *fr),
            [t, fr, ..] => (*t, *fr), // 容忍盘符后没有第二个冒号的形态
            _ => continue,
        };
        let (Ok(t), Ok(fr)) = (total_s.parse::<u64>(), free_s.parse::<u64>()) else {
            continue;
        };
        // 总量为 0 的条目（比如刚挂载的虚拟盘）不报：前端会渲染成 0/0 的假磁盘
        if t == 0 {
            continue;
        }
        disks.push((format!("{dev_raw}:"), t, fr));
    }

    Some(WinSnapshot {
        cpu_pct,
        mem_total,
        mem_used,
        disks,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 13 C-189：采集子进程必须用**绝对路径**拉起，且找不到系统 PowerShell
    /// 时宁可"不可用"，也不退回 PATH 搜索。
    #[cfg(windows)]
    #[test]
    fn collector_command_is_absolute_or_unavailable() {
        match collector_command() {
            Some(cmd) => {
                let exe = cmd.get_program();
                assert!(
                    std::path::Path::new(exe).is_absolute(),
                    "采集进程必须是绝对路径，实际 {:?}",
                    exe
                );
                assert_eq!(
                    std::path::Path::new(exe).file_name().and_then(|n| n.to_str()),
                    Some("powershell.exe")
                );
            }
            None => {
                // 本机没有 WindowsPowerShell 目录（精简部署）：允许不可用，
                // 但绝不允许"相对名 + PATH 搜索"的形态存在
                assert!(
                    std::env::var_os("SystemRoot").is_none()
                        && std::env::var_os("WINDIR").is_none()
                        || !std::path::Path::new(
                            std::env::var_os("SystemRoot")
                                .or_else(|| std::env::var_os("WINDIR"))
                                .unwrap_or_default()
                                .to_string_lossy()
                                .as_ref(),
                        )
                        .join(r"System32\WindowsPowerShell\v1.0\powershell.exe")
                        .exists(),
                    "None 分支只在根缺失或目标不存在时合法"
                );
            }
        }
    }

    #[test]
    fn parses_a_normal_line() {
        // 真实输出形态：盘符自带冒号，所以是 `C::<size>:<free>`
        let s = parse_line("37.5|16777216000|8388608000|C::500000000000:200000000000").unwrap();
        assert_eq!(s.cpu_pct, Some(37.5));
        assert_eq!(s.mem_total, 16777216000);
        assert_eq!(s.mem_used, 8388608000);
        assert_eq!(
            s.disks.len(),
            1,
            "磁盘必须被解析出来（曾因 split(':') 错位而永远为空）"
        );
        assert_eq!(s.disks[0].0, "C:");
        assert_eq!(s.disks[0].1, 500000000000);
        assert_eq!(s.disks[0].2, 200000000000);
    }

    #[test]
    fn missing_cpu_is_none_not_zero() {
        // WMI 偶发取不到 CPU：必须是 None（前端显示"—"），不能是 0（显示"闲置"）
        let s = parse_line("|1000|500|").unwrap();
        assert_eq!(s.cpu_pct, None);
        assert_eq!(s.mem_total, 1000);
    }

    #[test]
    fn garbage_lines_are_ignored() {
        assert!(parse_line("").is_none());
        assert!(parse_line("   ").is_none());
        // PowerShell 的欢迎语/报错：字段数不够 → None
        assert!(parse_line("Copyright (C) Microsoft Corporation").is_none());
    }

    #[test]
    fn zero_size_disk_is_dropped() {
        let s = parse_line("10|100|50|C::0:0,D::100:40").unwrap();
        assert_eq!(s.disks.len(), 1, "总量为 0 的盘不应出现");
        assert_eq!(s.disks[0].0, "D:");
    }

    #[test]
    fn multiple_disks_parse() {
        let s = parse_line("5|100|50|C::100:40,D::200:60").unwrap();
        assert_eq!(s.disks.len(), 2);
    }

    #[test]
    fn cpu_is_clamped() {
        // 异常值不能把前端进度条撑爆
        assert_eq!(parse_line("999|1|1|").unwrap().cpu_pct, Some(100.0));
        assert_eq!(parse_line("-5|1|1|").unwrap().cpu_pct, Some(0.0));
    }
}
