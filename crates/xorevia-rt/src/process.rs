//! 进程模型基础件：pid 文件、回环控制通道、`-s` 命令下发、master/worker 编排。
//!
//! 设计红线（与 `agent/交接-2026-11-09.md` §3 一致）：
//! - **零 unsafe**：不调用 `libc::kill` / `execve`，跨进程通知一律走回环 TCP 控制通道；
//! - **不引新依赖**：pid / 控制通道只用 `std` + 已启用的 `tokio`（net/io/signal/process）；
//! - **Windows 边界**：Windows 没有 fork 与等价的 `SO_REUSEPORT`，真 master/worker 明确
//!   返回 [`std::io::ErrorKind::Unsupported`]；但 `PidFile` / `ControlServer` /
//!   [`send_control`] 全平台可用，因此 `-s reload/reopen/stop/quit` 在 Windows 仍生效。
//!
//! 控制协议刻意做成"单行文本 + 一行应答"：`-s` 是短命令、调用方是人或脚本，
//! 文本协议便于 `nc` / `curl` 排障，也无需引入序列化依赖。

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[cfg(unix)]
use tokio::process::{Child, ChildStdin, Command as ProcessCommand};
#[cfg(unix)]
use tokio::signal::unix::{Signal, SignalKind, signal};
#[cfg(unix)]
use tokio::sync::mpsc;

/// 单行命令的最大长度。命令都是几个字节的 ASCII 大写单词，超长一律按未知命令拒绝，
/// 避免本地误连（或恶意本地进程）把无界数据读进内存。
const MAX_COMMAND_BYTES: usize = 256;

/// 单条控制交互（读命令 + 写应答）的时间预算。命令只有几字节、对端固定是回环，
/// 一去一回毫秒级完成，5s 已经宽裕；封顶是为了防"连上只发一个字节就停"的连接
/// 把顺序处理的控制循环占死（第九轮 W-1）。
const CONTROL_IO_TIMEOUT: Duration = Duration::from_secs(5);

/// 控制通道端口文件的后缀：`<pidfile>.ctl`。
fn ctl_path(pid_file: &Path) -> PathBuf {
    // 用 OsString 追加而不是 set_extension：`xorevia.pid` 加后缀应得 `xorevia.pid.ctl`，
    // 而不是把 `.pid` 换成 `.ctl`。
    let mut os = pid_file.as_os_str().to_os_string();
    os.push(".ctl");
    PathBuf::from(os)
}

/// USR2 热升级时旧 pid 文件的归档名：`pid` → `pid.oldbin`。
#[cfg(unix)]
fn oldbin_path(pid_file: &Path) -> PathBuf {
    let mut os = pid_file.as_os_str().to_os_string();
    os.push(".oldbin");
    PathBuf::from(os)
}

fn temp_path(path: &Path) -> PathBuf {
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut os = path.as_os_str().to_os_string();
    // 同目录 + pid + 纳秒 + 自增序号：并发写不撞车，崩溃残留也不会与下次写冲突。
    os.push(format!(".tmp.{}.{nanos}.{seq}", std::process::id()));
    PathBuf::from(os)
}

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// 原子替换文件内容：临时文件写好后 `rename` 覆盖目标。
///
/// 为什么坚持 rename：直接 `File::create(path)` 会先截断再写，`-s` 恰好在中间读到
/// 空文件就会拿到"端口不存在"。rename 在同一文件系统内是原子的，读到的要么是
/// 旧内容、要么是新内容，不会是半个。
fn atomic_write(path: &Path, content: &[u8]) -> std::io::Result<()> {
    if let Some(dir) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        // pid/ctl 允许落在尚未创建的目录里（如 logs/xorevia.pid）
        std::fs::create_dir_all(dir)?;
    }
    let tmp = temp_path(path);
    let written = (|| -> std::io::Result<()> {
        // pid 与 ctl 文件里是"控制通道端口/认证线索"：常规 umask 022 下
        // File::create 会留下 0644，同机低权用户可直接接管 -s reload/stop。
        // create_new 同时挡住预建 symlink 的写入竞争。
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp)?;
        f.write_all(content)?;
        f.flush()?;
        f.sync_all()?; // 先落盘再 rename，避免"文件换了但内容还没刷"
        Ok(())
    })();
    if let Err(e) = written {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    if let Err(e) = atomic_replace(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(())
}

fn atomic_replace(tmp: &Path, dest: &Path) -> std::io::Result<()> {
    // Unix 与 Windows（Rust 的 MoveFileEx 带 REPLACE_EXISTING）走一步到位的原子覆盖；
    // 只有目标被别的句柄占用、rename 拒绝覆盖时才退化为"删旧 + rename"。
    match std::fs::rename(tmp, dest) {
        Ok(()) => Ok(()),
        Err(_) if dest.exists() => {
            std::fs::remove_file(dest)?;
            std::fs::rename(tmp, dest)
        }
        Err(e) => Err(e),
    }
}

/// 一行命令读取：分片累加到换行或上限，得到第一行并去掉首尾空白。
async fn read_command(stream: &mut tokio::net::TcpStream) -> std::io::Result<String> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 64];
    loop {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.contains(&b'\n') || buf.len() >= MAX_COMMAND_BYTES {
            break;
        }
    }
    Ok(String::from_utf8_lossy(&buf)
        .split('\n')
        .next()
        .unwrap_or("")
        .trim()
        .to_string())
}

/// pid 文件句柄。
///
/// 写入走 [`atomic_write`]；删除**只删内容等于自身 pid 的那一份**。这个守卫很重要：
/// USR2 升级时旧 master 把 `pid` 改名为 `pid.oldbin`，新 master 会写一个新的 `pid`，
/// 此时旧 master 的 [`Drop`] 若无条件 `remove_file(pid)` 就会把新 master 的 pid 删掉，
/// 后续所有 `-s` 都找不到目标。
pub struct PidFile {
    path: PathBuf,
    /// 构造时记录的自身 pid，作为"这份文件是不是我的"的判据。
    pid: u32,
}

impl PidFile {
    /// 只建立句柄、不写文件（用于读取 / 守卫删除既有 pid 文件）。
    pub fn new(path: impl Into<PathBuf>) -> PidFile {
        PidFile {
            path: path.into(),
            pid: std::process::id(),
        }
    }

    /// 建立句柄并立即原子写入自身 pid。
    pub fn create(path: impl Into<PathBuf>) -> std::io::Result<PidFile> {
        let pf = PidFile::new(path);
        pf.write()?;
        Ok(pf)
    }

    /// pid 文件路径。
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// 原子写入自身 pid。
    pub fn write(&self) -> std::io::Result<()> {
        atomic_write(&self.path, self.pid.to_string().as_bytes())
    }

    /// 读取 pid 文件中的数值（缺失 / 内容非法都返回错误）。
    pub fn read(&self) -> std::io::Result<u32> {
        let raw = std::fs::read_to_string(&self.path)?;
        raw.trim().parse::<u32>().map_err(|e| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("{} 中的 pid 非法: {e}", self.path.display()),
            )
        })
    }

    /// 仅当文件内容等于自身 pid 时删除，返回是否真的删除了。
    ///
    /// 别人的 pid（含新 master 覆写后的 pid）一律不动，也不视为错误：
    /// "不是我的就不碰"是正常的并发结果，不该让调用方误以为删除失败。
    pub fn remove_if_own(&self) -> std::io::Result<bool> {
        match self.read() {
            Ok(p) if p == self.pid => {
                std::fs::remove_file(&self.path)?;
                Ok(true)
            }
            Ok(_) => Ok(false),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e),
        }
    }
}

impl Drop for PidFile {
    fn drop(&mut self) {
        // 走守卫删除：绝不静默删掉别人的 pid。错误在此吞掉——Drop 不能 panic。
        let _ = self.remove_if_own();
    }
}

/// 控制通道上的单行命令（`-s` 与 [`ControlServer`] 之间的线上协议）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ControlSignal {
    /// 快速停（TERM / `-s stop`）。
    Stop,
    /// 优雅停（QUIT / `-s quit`）。
    Quit,
    /// 配置/应用热重载。
    Reload,
    /// 重新打开日志文件（USR1 / `-s reopen`）。
    Reopen,
    /// 探测控制通道是否存活。
    Ping,
}

impl ControlSignal {
    /// 解析线上命令，大小写不敏感（`-s` 传入的是小写单词）。
    pub fn parse(raw: &str) -> Option<ControlSignal> {
        match raw.trim().to_ascii_uppercase().as_str() {
            "STOP" => Some(ControlSignal::Stop),
            "QUIT" => Some(ControlSignal::Quit),
            "RELOAD" => Some(ControlSignal::Reload),
            "REOPEN" => Some(ControlSignal::Reopen),
            "PING" => Some(ControlSignal::Ping),
            _ => None,
        }
    }

    /// 规范化命令名（大写），用于 `OK <NAME>` 应答与写回控制通道。
    pub fn as_str(&self) -> &'static str {
        match self {
            ControlSignal::Stop => "STOP",
            ControlSignal::Quit => "QUIT",
            ControlSignal::Reload => "RELOAD",
            ControlSignal::Reopen => "REOPEN",
            ControlSignal::Ping => "PING",
        }
    }
}

/// 回环控制通道服务端：绑定 `127.0.0.1:0`，把内核分配的端口写入 `<pidfile>.ctl`。
///
/// 只绑回环地址是安全边界：控制命令（stop/quit/reload）绝不能被网段内其它机器触发。
pub struct ControlServer {
    listener: TcpListener,
    ctl_path: PathBuf,
}

impl ControlServer {
    /// 绑定回环端口并原子写下端口文件。
    pub async fn bind(pid_file: impl AsRef<Path>) -> std::io::Result<ControlServer> {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
        let port = listener.local_addr()?.port();
        let ctl_path = ctl_path(pid_file.as_ref());
        atomic_write(&ctl_path, port.to_string().as_bytes())?;
        Ok(ControlServer { listener, ctl_path })
    }

    /// 内核实际分配的控制端口。
    pub fn port(&self) -> u16 {
        self.listener.local_addr().map(|a| a.port()).unwrap_or(0)
    }

    /// 端口文件路径（`<pidfile>.ctl`）。
    pub fn ctl_path(&self) -> &Path {
        &self.ctl_path
    }

    /// 接受一个连接、读一行命令、回一行 `OK <NAME>`，并把命令交给调用方分发。
    ///
    /// 一次只服务一个连接：控制通道 QPS 极低，顺序处理足以，且让"收到命令"与
    /// "已应答"严格绑定。未知命令回 `ERR` 并返回 `InvalidInput`，连接随即关闭。
    /// 读写全程套 [`CONTROL_IO_TIMEOUT`]：连上后不发/发一半的对端不能占死控制循环
    /// （调用方把 `Err` 当坏连接继续跑）。
    pub async fn recv(&self) -> std::io::Result<ControlSignal> {
        let (mut stream, _peer) = self.listener.accept().await?;
        let exchange = async {
            let command = read_command(&mut stream).await?;
            let parsed = ControlSignal::parse(&command);
            let reply = match parsed {
                Some(sig) => format!("OK {}\n", sig.as_str()),
                None => "ERR unknown command\n".to_string(),
            };
            stream.write_all(reply.as_bytes()).await?;
            stream.flush().await?;
            std::io::Result::Ok((command, parsed))
        };
        let (command, parsed) = tokio::time::timeout(CONTROL_IO_TIMEOUT, exchange)
            .await
            .map_err(|_| {
                std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "控制通道交互超时（对端连上后未在预算内完成一行命令）",
                )
            })??;
        parsed.ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("未知控制命令: {command}"),
            )
        })
    }
}

impl Drop for ControlServer {
    fn drop(&mut self) {
        // 只删自己写的端口文件：USR2 升级后新 master 会覆写同一个 .ctl，端口不同就
        // 不动它，避免把新 master 的控制入口删掉（与 PidFile 同一套"只删自己"口径）。
        if let Ok(raw) = std::fs::read_to_string(&self.ctl_path)
            && raw.trim().parse::<u16>().ok() == Some(self.port())
        {
            let _ = std::fs::remove_file(&self.ctl_path);
        }
    }
}

/// 向已在运行的实例下发一条控制命令（`-s` 的实现），返回服务端应答行。
///
/// 用同步 `std::net` 而不是 tokio：命令行入口是同步 `fn main`，一次连接不需要
/// 异步运行时；`connect_timeout` + 读写超时保证控制端不会挂死。
pub fn send_control(pid_file: impl AsRef<Path>, signal: &str) -> std::io::Result<String> {
    let cmd = ControlSignal::parse(signal).ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("未知 -s 命令: {signal}（可用 stop/quit/reload/reopen/ping）"),
        )
    })?;
    let ctl = ctl_path(pid_file.as_ref());
    let raw = std::fs::read_to_string(&ctl).map_err(|e| {
        std::io::Error::new(
            e.kind(),
            format!("读取控制端口文件 {} 失败: {e}", ctl.display()),
        )
    })?;
    let port: u16 = raw.trim().parse().map_err(|e| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("{} 端口非法: {e}", ctl.display()),
        )
    })?;

    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
    let mut stream = std::net::TcpStream::connect_timeout(&addr, Duration::from_secs(2))?;
    stream.set_read_timeout(Some(Duration::from_secs(2)))?;
    stream.set_write_timeout(Some(Duration::from_secs(2)))?;
    stream.write_all(format!("{}\n", cmd.as_str()).as_bytes())?;
    stream.flush()?;

    let mut buf = Vec::new();
    let mut chunk = [0u8; 64];
    loop {
        let n = stream.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.contains(&b'\n') || buf.len() >= MAX_COMMAND_BYTES {
            break;
        }
    }
    let reply = String::from_utf8_lossy(&buf)
        .split('\n')
        .next()
        .unwrap_or("")
        .trim()
        .to_string();
    if reply.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "控制通道无响应",
        ));
    }
    Ok(reply)
}

/// master/worker 编排参数。
pub struct MasterConfig {
    /// worker 数量（内部会 clamp 到至少 1，避免"配了 0 个却报告成功"的假开关）。
    pub workers: usize,
    /// pid 文件路径；`<pidfile>.ctl` 为控制端口文件。
    pub pid_file: PathBuf,
    /// 传给 worker 与 USR2 重执行进程的参数（通常就是原始 argv）。
    pub args: Vec<String>,
    /// worker 可执行文件；默认取 [`std::env::current_exe`]。
    pub exe: PathBuf,
}

impl MasterConfig {
    /// 以当前可执行文件为 `exe` 构造，`workers` 至少为 1。
    pub fn new(
        workers: usize,
        pid_file: impl Into<PathBuf>,
        args: Vec<String>,
    ) -> std::io::Result<MasterConfig> {
        Ok(MasterConfig {
            workers: workers.max(1),
            pid_file: pid_file.into(),
            args,
            exe: std::env::current_exe()?,
        })
    }
}

/// 非 Unix 平台：真 master/worker 明确不支持，但控制通道 / pid / `-s` 仍可用。
///
/// 文案给出等价路径，避免用户以为功能"静默缺失"——与 `docs/18` 的"不造假开关"口径一致。
#[cfg(not(unix))]
pub async fn run_master(_cfg: MasterConfig) -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "master/worker 多进程依赖 fork 与 Unix 信号，Windows 不支持；\
         请使用「单进程多线程」模式，并以「重启 / -s reload / -s reopen」作为等价路径",
    ))
}

#[cfg(unix)]
type ExitMsg = (usize, std::io::Result<std::process::ExitStatus>);
#[cfg(unix)]
type WaitHandles = Vec<Option<tokio::task::JoinHandle<()>>>;

#[cfg(unix)]
#[derive(Clone, Copy, Debug)]
enum Action {
    Ping,
    Reload,
    Reopen,
    FastStop,
    GracefulStop,
    Winch,
    Upgrade,
    WorkerExit { idx: usize },
}

/// 两次 worker 重启的最小间隔：崩溃-重启循环若不减速，会在二进制损坏时把 CPU 打满。
#[cfg(unix)]
const MIN_RESTART: Duration = Duration::from_millis(500);
/// 快速停给 worker 自行退出的短暂宽限，之后强制终止。
#[cfg(unix)]
const FAST_STOP_GRACE: Duration = Duration::from_millis(300);
/// 优雅停等待 worker 自然排空的上限。
#[cfg(unix)]
const STOP_TIMEOUT: Duration = Duration::from_secs(10);

#[cfg(unix)]
fn unix_sig(kind: SignalKind) -> Option<Signal> {
    // 信号注册失败不该让整个 master 起不来：对应分支会被禁用，其余能力照常。
    signal(kind).ok()
}

#[cfg(unix)]
async fn recv_signal(sig: &mut Option<Signal>) -> Option<()> {
    match sig {
        Some(s) => {
            if s.recv().await.is_some() {
                Some(())
            } else {
                // 信号流已关闭：永久禁用这条分支，否则 select 会被立即就绪的
                // None 刷成忙循环。其余信号 / 控制通道 / hub 仍照常工作。
                std::future::pending().await
            }
        }
        // 该信号注册失败：永不就绪，等价于把这条 select 分支禁用。
        None => std::future::pending().await,
    }
}

#[cfg(unix)]
fn spawn_worker(cfg: &MasterConfig, master_pid: u32) -> std::io::Result<(ChildStdin, Child)> {
    let mut cmd = ProcessCommand::new(&cfg.exe);
    cmd.args(&cfg.args)
        .env("XOREVIA_WORKER", "1") // worker 侧据此启用 stdin 控制线程
        .env("XOREVIA_MASTER_PID", master_pid.to_string())
        .stdin(std::process::Stdio::piped()) // master 通过 stdin 下发 reload/reopen/quit
        .kill_on_drop(true); // master 退出 / 任务被取消时不留孤儿 worker
    let mut child = cmd.spawn()?;
    let stdin = child.stdin.take().ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::BrokenPipe, "worker stdin 管道未建立")
    })?;
    Ok((stdin, child))
}

#[cfg(unix)]
fn spawn_wait(
    idx: usize,
    mut child: Child,
    tx: mpsc::Sender<ExitMsg>,
    waits: &mut [Option<tokio::task::JoinHandle<()>>],
) {
    waits[idx] = Some(tokio::spawn(async move {
        let status = child.wait().await; // 异步回收，不阻塞 master 的 accept/信号循环
        let _ = tx.send((idx, status)).await;
    }));
}

/// 向所有仍在运行的 worker 的 stdin 写一行命令。
#[cfg(unix)]
async fn broadcast(stdins: &mut [Option<ChildStdin>], cmd: &str) {
    for s in stdins.iter_mut().flatten() {
        // 单个 worker 的 stdin 已断开不该阻断其它 worker；忽略写错误由退出监控兜底。
        let _ = s.write_all(format!("{cmd}\n").as_bytes()).await;
    }
}

#[cfg(unix)]
fn respawn_into(
    cfg: &MasterConfig,
    master_pid: u32,
    idx: usize,
    stdins: &mut [Option<ChildStdin>],
    waits: &mut [Option<tokio::task::JoinHandle<()>>],
    tx: &mpsc::Sender<ExitMsg>,
) {
    if let Ok((stdin, child)) = spawn_worker(cfg, master_pid) {
        stdins[idx] = Some(stdin);
        spawn_wait(idx, child, tx.clone(), waits);
    }
}

/// 等待 worker 排空退出；超时后 abort wait 任务，`kill_on_drop` 会杀掉残留子进程。
#[cfg(unix)]
async fn drain_workers(
    stdins: &mut [Option<ChildStdin>],
    waits: &mut [Option<tokio::task::JoinHandle<()>>],
    exit_rx: &mut mpsc::Receiver<ExitMsg>,
    timeout: Duration,
) {
    let mut remaining = stdins.iter().filter(|s| s.is_some()).count();
    let deadline = tokio::time::Instant::now() + timeout;
    while remaining > 0 {
        match tokio::time::timeout_at(deadline, exit_rx.recv()).await {
            Ok(Some((idx, _))) => {
                if stdins.get_mut(idx).and_then(|s| s.take()).is_some() {
                    remaining -= 1;
                }
            }
            _ => break,
        }
    }
    for h in waits.iter_mut().flatten() {
        h.abort();
    }
}

/// Unix master：写 pid、起控制通道、起 N 个 worker、分发信号与控制命令。
///
/// worker 通过 `XOREVIA_WORKER=1` 进入 worker 模式并读 stdin 命令（装配侧接线）；
/// master 自身不承载连接，只做进程编排。USR2 采用"起一个全新 master 进程"实现
/// 重执行（无 unsafe 的 exec 等价物）：先让出 pid 文件名，新 master 写新 pid，
/// 旧 worker 优雅退出，旧 master 继续等 QUIT 以便回滚。
#[cfg(unix)]
pub async fn run_master(cfg: MasterConfig) -> std::io::Result<()> {
    let master_pid = std::process::id();
    let pidfile = PidFile::create(&cfg.pid_file)?;
    let ctl = ControlServer::bind(&cfg.pid_file).await?;

    let mut hup = unix_sig(SignalKind::hangup());
    let mut term = unix_sig(SignalKind::terminate());
    let mut quit = unix_sig(SignalKind::quit());
    let mut usr1 = unix_sig(SignalKind::user_defined1());
    let mut usr2 = unix_sig(SignalKind::user_defined2());
    let mut winch = unix_sig(SignalKind::window_change());

    // keepalive sender 保证 `exit_rx.recv()` 永不返回 None：否则所有 worker 都退出时
    // select 会被一条"立即就绪的空消息"刷成忙循环。
    let (exit_tx, mut exit_rx) = mpsc::channel::<ExitMsg>(cfg.workers.max(1) + 1);
    let _keepalive = exit_tx.clone();

    let workers = cfg.workers.max(1);
    let mut stdins: Vec<Option<ChildStdin>> = (0..workers).map(|_| None).collect();
    let mut waits: WaitHandles = (0..workers).map(|_| None).collect();
    for idx in 0..workers {
        let (stdin, child) = spawn_worker(&cfg, master_pid)?;
        stdins[idx] = Some(stdin);
        spawn_wait(idx, child, exit_tx.clone(), &mut waits);
    }

    let mut winch_mode = false;
    let mut upgraded = false;
    let mut next_restart: Option<tokio::time::Instant> = None;

    'master: loop {
        let action = tokio::select! {
            res = ctl.recv() => match res {
                Ok(ControlSignal::Stop) => Action::FastStop,
                Ok(ControlSignal::Quit) => Action::GracefulStop,
                Ok(ControlSignal::Reload) => Action::Reload,
                Ok(ControlSignal::Reopen) => Action::Reopen,
                Ok(ControlSignal::Ping) => Action::Ping,
                // 未知命令已回 ERR，单条坏连接不该终止 master
                Err(_) => Action::Ping,
            },
            _ = recv_signal(&mut hup) => Action::Reload,
            _ = recv_signal(&mut term) => Action::FastStop,
            _ = recv_signal(&mut quit) => Action::GracefulStop,
            _ = recv_signal(&mut usr1) => Action::Reopen,
            _ = recv_signal(&mut usr2) => Action::Upgrade,
            _ = recv_signal(&mut winch) => Action::Winch,
            msg = exit_rx.recv() => match msg {
                Some((idx, _status)) => Action::WorkerExit { idx },
                None => Action::Ping,
            },
        };

        match action {
            Action::Ping => {}
            Action::Reload | Action::Reopen => {
                // WINCH 之后没有 worker：nginx 的语义是再来一次 HUP 把它们拉回来。
                if winch_mode {
                    winch_mode = false;
                    for idx in 0..stdins.len() {
                        if stdins[idx].is_none() {
                            respawn_into(&cfg, master_pid, idx, &mut stdins, &mut waits, &exit_tx);
                        }
                    }
                }
                let cmd = if matches!(action, Action::Reload) {
                    "RELOAD"
                } else {
                    "REOPEN"
                };
                broadcast(&mut stdins, cmd).await;
            }
            Action::WorkerExit { idx } => {
                stdins[idx] = None;
                // 停机 / WINCH / 升级阶段不重启；其余情况任何 worker 消失都视为异常。
                if !winch_mode && !upgraded {
                    if let Some(at) = next_restart.take() {
                        tokio::time::sleep_until(at).await;
                    }
                    next_restart = Some(tokio::time::Instant::now() + MIN_RESTART);
                    respawn_into(&cfg, master_pid, idx, &mut stdins, &mut waits, &exit_tx);
                }
            }
            Action::Winch => {
                // 只停 worker，master 继续存活（等下一次 HUP 再拉起）。
                winch_mode = true;
                broadcast(&mut stdins, "QUIT").await;
                drain_workers(&mut stdins, &mut waits, &mut exit_rx, STOP_TIMEOUT).await;
            }
            Action::Upgrade => {
                let oldbin = oldbin_path(&cfg.pid_file);
                let _ = std::fs::rename(&cfg.pid_file, &oldbin);
                // 起全新 master：清掉 worker 标记，让它以主进程身份重新装配。
                let exe = std::env::current_exe().unwrap_or_else(|_| cfg.exe.clone());
                let mut cmd = ProcessCommand::new(exe);
                cmd.args(&cfg.args)
                    .env_remove("XOREVIA_WORKER")
                    .env_remove("XOREVIA_MASTER_PID");
                let _ = cmd.spawn();
                broadcast(&mut stdins, "QUIT").await;
                drain_workers(&mut stdins, &mut waits, &mut exit_rx, STOP_TIMEOUT).await;
                upgraded = true;
            }
            Action::FastStop | Action::GracefulStop => {
                let fast = matches!(action, Action::FastStop);
                let cmd = if fast { "STOP" } else { "QUIT" };
                broadcast(&mut stdins, cmd).await;
                if fast {
                    // 快速停不等优雅排空：短宽限后由下面统一 abort 强制终止。
                    tokio::time::sleep(FAST_STOP_GRACE).await;
                } else {
                    drain_workers(&mut stdins, &mut waits, &mut exit_rx, STOP_TIMEOUT).await;
                }
                for h in waits.iter_mut().flatten() {
                    h.abort();
                }
                break 'master;
            }
        }
    }

    // 清理：pid 与 .ctl 由各自的 Drop"仅删自己"处理；升级后 pid 文件名已让给新
    // master，旧 master 只需清掉归档的 pid.oldbin。
    drop(ctl);
    if upgraded {
        let _ = std::fs::remove_file(oldbin_path(&cfg.pid_file));
    }
    drop(pidfile);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 唯一路径：只用 `std::env::temp_dir()` + pid + 纳秒 + 自增序号，
    /// 不依赖仓库资源，并行测试互不冲突。
    fn unique_path(tag: &str) -> PathBuf {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        std::env::temp_dir().join(format!(
            "xorevia-rt-{tag}-{}-{nanos}-{seq}.tmp",
            std::process::id()
        ))
    }

    fn cleanup(path: &Path) {
        let _ = std::fs::remove_file(path);
        let _ = std::fs::remove_file(ctl_path(path));
    }

    #[test]
    fn pidfile_read_write_and_drop_never_deletes_foreign_pid() {
        let path = unique_path("pid");
        cleanup(&path);
        let pf = PidFile::create(&path).expect("create");
        assert_eq!(pf.path(), path.as_path());
        assert_eq!(pf.read().unwrap(), std::process::id());

        // 覆写成"别人的 pid"：显式删除与 Drop 都必须拒绝。
        let other = std::process::id().wrapping_add(1).max(1);
        atomic_write(&path, other.to_string().as_bytes()).unwrap();
        assert!(!pf.remove_if_own().unwrap(), "别人的 pid 不应被删");
        assert!(path.exists());
        drop(pf);
        assert!(path.exists(), "Drop 绝不能静默删别人的 pid");

        // 改回自己的 pid：这一份才归 Drop 清理。
        atomic_write(&path, std::process::id().to_string().as_bytes()).unwrap();
        drop(PidFile::new(&path));
        assert!(!path.exists(), "自己的 pid 由 Drop 清理");
        cleanup(&path);
    }

    #[test]
    fn pidfile_atomic_write_can_replace_existing_file() {
        let path = unique_path("replace");
        cleanup(&path);
        let pf = PidFile::create(&path).unwrap();
        pf.write().unwrap(); // 再写一次应原子覆盖，而不是残留半截内容
        assert_eq!(pf.read().unwrap(), std::process::id());
        drop(pf);
        cleanup(&path);
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn pidfile_and_ctl_file_are_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let path = unique_path("perms");
        cleanup(&path);
        let pf = PidFile::create(&path).unwrap();
        pf.write().unwrap();
        let server = ControlServer::bind(&path).await.unwrap();
        for p in [path.clone(), ctl_path(&path)] {
            assert_eq!(
                std::fs::metadata(&p).unwrap().permissions().mode() & 0o777,
                0o600,
                "{} 必须只有所有者可读写",
                p.display()
            );
        }
        drop(server);
        drop(pf);
        cleanup(&path);
    }

    #[test]
    fn control_signal_parses_case_insensitively() {
        assert_eq!(
            ControlSignal::parse(" reload "),
            Some(ControlSignal::Reload)
        );
        assert_eq!(ControlSignal::parse("STOP"), Some(ControlSignal::Stop));
        assert_eq!(ControlSignal::parse("nope"), None);
        assert_eq!(ControlSignal::Reload.as_str(), "RELOAD");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn control_server_replies_ok_for_every_command() {
        let path = unique_path("all");
        cleanup(&path);
        let server = ControlServer::bind(&path).await.unwrap();
        assert_eq!(server.ctl_path(), ctl_path(&path).as_path());
        let port = server.port();
        let commands = ["STOP", "QUIT", "RELOAD", "REOPEN", "PING"];
        let want = [
            ControlSignal::Stop,
            ControlSignal::Quit,
            ControlSignal::Reload,
            ControlSignal::Reopen,
            ControlSignal::Ping,
        ];

        let client = tokio::spawn(async move {
            let mut replies = Vec::new();
            for cmd in commands {
                let mut s = tokio::net::TcpStream::connect(("127.0.0.1", port))
                    .await
                    .unwrap();
                s.write_all(format!("{cmd}\n").as_bytes()).await.unwrap();
                let mut buf = [0u8; 64];
                let n = s.read(&mut buf).await.unwrap();
                replies.push(String::from_utf8_lossy(&buf[..n]).trim().to_string());
            }
            replies
        });
        let mut got = Vec::new();
        for _ in 0..commands.len() {
            got.push(server.recv().await.unwrap());
        }
        let replies = client.await.unwrap();
        assert_eq!(got, want);
        for (cmd, reply) in commands.iter().zip(&replies) {
            assert_eq!(reply, &format!("OK {cmd}"), "命令 {cmd} 的应答");
        }
        drop(server);
        cleanup(&path);
    }

    #[tokio::test]
    async fn send_control_roundtrips_over_loopback() {
        let path = unique_path("send");
        cleanup(&path);
        let server = ControlServer::bind(&path).await.unwrap();
        let recv = tokio::spawn(async move { server.recv().await.unwrap() });
        // send_control 是同步阻塞的，放到 blocking 线程，避免占住 async worker。
        let p = path.clone();
        let reply = tokio::task::spawn_blocking(move || send_control(&p, "reload").unwrap())
            .await
            .unwrap();
        assert_eq!(reply, "OK RELOAD");
        assert_eq!(recv.await.unwrap(), ControlSignal::Reload);
        cleanup(&path);
    }

    /// 第九轮 W-1：连上控制端口、只发一个不带换行的字节就停——旧行为会把
    /// 顺序处理的控制循环无限占死；现在必须在预算内超时返回（时钟暂停下
    /// 5s 预算瞬时走完，测试不真等）。
    #[tokio::test(start_paused = true)]
    async fn hung_control_connection_times_out_instead_of_blocking_the_loop() {
        let path = unique_path("hang");
        cleanup(&path);
        let server = ControlServer::bind(&path).await.unwrap();
        let port = server.port();
        let client = tokio::spawn(async move {
            let mut s = tokio::net::TcpStream::connect(("127.0.0.1", port))
                .await
                .expect("connect");
            s.write_all(b"X").await.expect("write 1 byte");
            // 永不发换行、也不关连接
            tokio::time::sleep(std::time::Duration::from_secs(3600)).await;
        });
        let err = server
            .recv()
            .await
            .expect_err("挂死连接必须超时返回，不能占死控制循环");
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut, "actual: {err}");
        client.abort();
        drop(server);
        cleanup(&path);
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn run_master_returns_unsupported_on_windows() {
        let cfg = MasterConfig {
            workers: 2,
            pid_file: unique_path("master"),
            args: Vec::new(),
            exe: PathBuf::from("xorevia"),
        };
        let err = run_master(cfg)
            .await
            .expect_err("Windows 必须返回 Unsupported");
        assert_eq!(err.kind(), std::io::ErrorKind::Unsupported);
        assert!(
            err.to_string().contains("reload") || err.to_string().contains("重启"),
            "错误文案要给出等价路径，实际：{err}"
        );
    }
}
