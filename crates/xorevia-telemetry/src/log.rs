//! 日志子系统：级别过滤、线程/模块前缀、可选异步批量落盘。
//!
//! 自研而非引入 `tracing`/`log`：框架内核保持依赖最小，
//! 同时提供高并发场景必需的两点能力：
//! - 级别在运行期可调（`set_level`），关闭的级别零开销返回；
//! - 异步模式（`init_async`）把日志行交给单个后台任务批量写，
//!   通道满时丢弃并计数，绝不阻塞请求路径。

use std::io::{self, LineWriter, Stderr, Stdout, Write};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use tokio::sync::mpsc;

/// 日志级别（数值越小越严重）。
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum Level {
    Error = 0,
    Warn = 1,
    Info = 2,
    Debug = 3,
    Trace = 4,
}

impl Level {
    pub fn as_str(&self) -> &'static str {
        match self {
            Level::Error => "ERROR",
            Level::Warn => "WARN ",
            Level::Info => "INFO ",
            Level::Debug => "DEBUG",
            Level::Trace => "TRACE",
        }
    }

    pub fn parse(s: &str) -> Option<Level> {
        Some(match s.to_ascii_lowercase().as_str() {
            "error" => Level::Error,
            "warn" | "warning" => Level::Warn,
            "info" => Level::Info,
            "debug" => Level::Debug,
            "trace" => Level::Trace,
            _ => None?,
        })
    }
}

static LEVEL: AtomicU8 = AtomicU8::new(Level::Info as u8);
static ASYNC_ON: AtomicBool = AtomicBool::new(false);
static START: Mutex<Option<Instant>> = Mutex::new(None);
/// 通道满时被丢弃的异步日志行数
static DROPPED: AtomicUsize = AtomicUsize::new(0);
static QUEUE: Mutex<Option<mpsc::Sender<String>>> = Mutex::new(None);

thread_local! {
    /// 紧凑线程标识（去掉当前生效的前缀，前缀由 `Runtime::build()` 写入）
    static THREAD_TAG: String = {
        let name = std::thread::current()
            .name()
            .map(|s| s.to_string())
            .unwrap_or_else(|| "main".into());
        let prefix = THREAD_PREFIX_TAG
            .lock()
            .ok()
            .and_then(|g| g.clone())
            .unwrap_or_else(|| "xorevia".to_string());
        name.strip_prefix(&format!("{prefix}-"))
            .map(|s| s.to_string())
            .unwrap_or(name)
    };
}

/// 当前进程用来命名工作线程的前缀（`None` 表示默认 `xorevia`）。
static THREAD_PREFIX_TAG: Mutex<Option<String>> = Mutex::new(None);

/// 设置线程名前缀，使日志的紧凑标签与实际线程名一致。
///
/// 由 `xorevia-rt::Runtime::build()` 在 spawning 之前调用；服务改名时两边才不会分叉
/// （否则日志会退回显示全名，如 `mySvc-3`）。传空串恢复默认 `xorevia`。
pub fn set_thread_prefix(prefix: &str) {
    if let Ok(mut g) = THREAD_PREFIX_TAG.lock() {
        *g = if prefix.is_empty() {
            None
        } else {
            Some(prefix.to_string())
        };
    }
}

/// 设置全局日志级别（同时锚定启动时间）。
pub fn set_level(level: Level) {
    LEVEL.store(level as u8, Ordering::Relaxed);
    if let Ok(mut g) = START.lock() {
        g.get_or_insert(Instant::now());
    }
}

/// 当前日志级别。
pub fn level() -> Level {
    match LEVEL.load(Ordering::Relaxed) {
        0 => Level::Error,
        1 => Level::Warn,
        2 => Level::Info,
        3 => Level::Debug,
        _ => Level::Trace,
    }
}

/// 某级别是否输出。
pub fn enabled(target: Level) -> bool {
    (target as u8) <= LEVEL.load(Ordering::Relaxed)
}

/// 自启动以来的毫秒数。
pub fn elapsed_ms() -> u128 {
    START
        .lock()
        .ok()
        .and_then(|g| g.as_ref().map(|i| i.elapsed().as_millis()))
        .unwrap_or(0)
}

/// 输出一条日志。
pub fn log(target: Level, module: &str, msg: &str) {
    if !enabled(target) {
        return;
    }
    let line = format_line(target, module, msg);
    // 异步模式仅接管低severity行；WARN/ERROR 始终同步落盘保证可见性
    if ASYNC_ON.load(Ordering::Acquire)
        && matches!(target, Level::Info | Level::Debug | Level::Trace)
        && async_write(line.clone())
    {
        return;
    }
    sync_write(target, &line);
}

/// 渲染一行日志文本。
pub fn format_line(target: Level, module: &str, msg: &str) -> String {
    let ms = elapsed_ms();
    let thread = THREAD_TAG.with(|t| t.clone());
    format!(
        "[{ms:>9}ms] {} {thread:<12} {module:<14} | {msg}",
        target.as_str()
    )
}

fn sync_write(target: Level, line: &str) {
    match target {
        Level::Error | Level::Warn => {
            let mut out: Stderr = io::stderr();
            let _ = writeln!(out, "{line}");
        }
        _ => {
            let mut out: Stdout = io::stdout();
            let _ = writeln!(out, "{line}");
        }
    }
}

/// 启动异步批量日志。`batch` 为每次落盘的最大行数。需在 tokio 运行时内调用。
pub fn init_async(batch: usize) -> WorkerHandle {
    let (tx, mut rx) = mpsc::channel::<String>(8192);
    if let Ok(mut q) = QUEUE.lock() {
        *q = Some(tx.clone());
    }
    ASYNC_ON.store(true, Ordering::Release);
    if let Ok(mut g) = START.lock() {
        g.get_or_insert(Instant::now());
    }
    let batch = batch.clamp(1, 512);
    let task = tokio::spawn(async move {
        let mut buf: Vec<String> = Vec::with_capacity(batch);
        let mut flushed = 0u64;
        loop {
            tokio::select! {
                msg = rx.recv() => match msg {
                    Some(m) => {
                        buf.push(m);
                        if buf.len() >= batch {
                            flush_batch(&mut buf);
                            flushed += 1;
                        }
                    }
                    None => break,
                },
                _ = tokio::time::sleep(Duration::from_millis(50)) => {
                    if !buf.is_empty() {
                        flush_batch(&mut buf);
                        flushed += 1;
                    }
                }
            }
        }
        flush_batch(&mut buf);
        flushed
    });
    WorkerHandle { task }
}

fn flush_batch(buf: &mut Vec<String>) {
    if buf.is_empty() {
        return;
    }
    let mut out = LineWriter::new(io::stdout());
    for line in buf.drain(..) {
        let _ = writeln!(out, "{line}");
    }
    let _ = out.flush();
}

fn async_write(line: String) -> bool {
    if let Ok(g) = QUEUE.lock()
        && let Some(q) = g.as_ref()
    {
        return match q.try_send(line) {
            Ok(()) => true,
            Err(mpsc::error::TrySendError::Full(_)) => {
                DROPPED.fetch_add(1, Ordering::Relaxed);
                false
            }
            Err(mpsc::error::TrySendError::Closed(_)) => false,
        };
    }
    false
}

/// 异步日志被丢弃的行数。
pub fn dropped_lines() -> usize {
    DROPPED.load(Ordering::Relaxed)
}

/// 异步日志后台任务句柄。
pub struct WorkerHandle {
    task: tokio::task::JoinHandle<u64>,
}

impl WorkerHandle {
    /// 停止并刷新，返回批量写次数。
    pub async fn shutdown(self) -> u64 {
        ASYNC_ON.store(false, Ordering::Release);
        if let Ok(mut q) = QUEUE.lock() {
            *q = None;
        }
        match tokio::time::timeout(Duration::from_secs(2), self.task).await {
            Ok(Ok(batches)) => batches,
            _ => 0,
        }
    }
}

#[inline]
pub fn error(module: &str, msg: &str) {
    log(Level::Error, module, msg);
}

#[inline]
pub fn warn(module: &str, msg: &str) {
    log(Level::Warn, module, msg);
}

#[inline]
pub fn info(module: &str, msg: &str) {
    log(Level::Info, module, msg);
}

#[inline]
pub fn debug(module: &str, msg: &str) {
    log(Level::Debug, module, msg);
}

#[inline]
pub fn trace(module: &str, msg: &str) {
    log(Level::Trace, module, msg);
}

#[cfg(test)]
mod tests {
    #![allow(clippy::await_holding_lock)] // log_guard serializes process-global logging state on purpose.
    use super::*;

    /// 日志级别、异步开关与丢行计数都是**进程级全局态**，测试默认并行跑，
    /// 一个用例 `set_level(Error)` 会让另一个用例的"这条应该被写出来"随机翻红
    /// （与 `xorevia-trace` 的指标串行之争同类，见 [13 §F-11](../../../../agent/13-已知缺陷与边界.md)）。
    /// 只要动了这些全局态就必须持锁；`parse_levels` 那种纯函数用例不需要。
    /// 持锁失败只可能是别的用例 panic 留下的中毒状态，全局态本身可重置，故直接取回。
    static LOG_GUARD: Mutex<()> = Mutex::new(());

    fn log_guard() -> std::sync::MutexGuard<'static, ()> {
        LOG_GUARD.lock().unwrap_or_else(|e| e.into_inner())
    }

    #[test]
    fn level_filter_gates_output() {
        let _g = log_guard();
        set_level(Level::Error);
        assert!(!enabled(Level::Info));
        assert!(enabled(Level::Error));
        set_level(Level::Trace);
        assert!(enabled(Level::Trace));
        assert!(enabled(Level::Info));
        set_level(Level::Info);
    }

    #[test]
    fn parse_levels() {
        assert_eq!(Level::parse("WARN"), Some(Level::Warn));
        assert_eq!(Level::parse("trace"), Some(Level::Trace));
        assert_eq!(Level::parse("nope"), None);
    }

    #[test]
    fn format_line_contains_parts() {
        let _g = log_guard();
        set_level(Level::Trace);
        let line = format_line(Level::Info, "http", "hello");
        assert!(line.contains("INFO"), "{line}");
        assert!(line.contains("http"), "{line}");
        assert!(line.contains("hello"), "{line}");
        assert!(line.contains("ms]"), "{line}");
        set_level(Level::Info);
    }

    #[test]
    fn elapsed_advances() {
        let _g = log_guard();
        set_level(Level::Info);
        let a = elapsed_ms();
        std::thread::sleep(Duration::from_millis(2));
        assert!(elapsed_ms() >= a);
    }

    #[tokio::test]
    async fn async_mode_sends_and_drops_nothing_when_drained() {
        let _g = log_guard();
        set_level(Level::Trace);
        let worker = init_async(4);
        for i in 0..12 {
            log(Level::Info, "t", &format!("line-{i}"));
        }
        assert_eq!(dropped_lines(), 0, "队列未满不应丢日志");
        let batches = worker.shutdown().await;
        assert!(batches >= 1, "至少发生一次批量落盘");
        // 关闭异步后仍走同步路径
        log(Level::Info, "t", "after-shutdown");
        assert!(!ASYNC_ON.load(Ordering::Acquire));
    }

    #[test]
    fn log_is_silent_below_threshold() {
        let _g = log_guard();
        set_level(Level::Error);
        // 不应 panic，且直接返回
        log(Level::Debug, "x", "ignored");
        set_level(Level::Info);
    }
}
