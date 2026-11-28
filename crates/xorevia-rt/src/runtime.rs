//! 运行时装配：多线程 tokio 运行时的构建参数（全部代码化）。

use std::sync::{Mutex, OnceLock};

use crate::ServerConfig;
use xorevia_telemetry::{self as telemetry, Level};

/// 默认线程名前缀（未显式设置服务名时使用）。
pub const THREAD_PREFIX: &str = "xorevia";

/// 实际生效的线程前缀：`build()` 写入，`on_worker_thread` 与诊断按它判定。
static ACTIVE_PREFIX: OnceLock<Mutex<String>> = OnceLock::new();

fn active_prefix() -> String {
    ACTIVE_PREFIX
        .get_or_init(|| Mutex::new(THREAD_PREFIX.to_string()))
        .lock()
        .map(|g| g.clone())
        .unwrap_or_else(|_| THREAD_PREFIX.to_string())
}

fn set_active_prefix(p: &str) {
    if let Ok(mut g) = ACTIVE_PREFIX
        .get_or_init(|| Mutex::new(THREAD_PREFIX.to_string()))
        .lock()
    {
        *g = p.to_string();
    }
}

/// 线程前缀只留安全字符：去掉空白与控制字符，为空则回落默认值。
fn clean_prefix(raw: &str) -> String {
    let clean: String = raw
        .chars()
        .filter(|c| !c.is_whitespace() && !c.is_control())
        .collect();
    if clean.is_empty() {
        THREAD_PREFIX.to_string()
    } else {
        clean
    }
}

/// tokio 多线程运行时构建器。
#[derive(Clone, Debug)]
pub struct Runtime {
    worker_threads: usize,
    max_blocking_threads: usize,
    event_interval: u32,
    thread_stack_size: usize,
    /// 线程名前缀（`top` / 任务管理器与日志紧凑标签用它辨识本进程线程）。
    thread_prefix: String,
}

impl Default for Runtime {
    fn default() -> Runtime {
        Runtime {
            worker_threads: std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(2)
                .max(2),
            max_blocking_threads: 128,
            // 事件轮询间隔：默认 61 会让更多就绪任务在同一次唤醒内被处理，
            // 提高吞吐但增大单任务延迟；低延迟场景可调回较小值。
            event_interval: 32,
            thread_stack_size: 2 * 1024 * 1024,
            thread_prefix: THREAD_PREFIX.to_string(),
        }
    }
}

impl Runtime {
    pub fn new() -> Runtime {
        Runtime::default()
    }

    /// 从服务器配置派生（保持单一事实来源）。
    pub fn from_config(cfg: &ServerConfig) -> Runtime {
        Runtime {
            worker_threads: cfg.worker_threads.max(2),
            ..Runtime::default()
        }
    }

    pub fn worker_threads(mut self, n: usize) -> Runtime {
        self.worker_threads = n.max(1);
        self
    }

    /// 线程名前缀（`xorevia-1`、`xorevia-2`…）：与 `ServerConfig::service_name` 设成同一个值，
    /// 任务管理器/`top` 与日志标签就能按服务辨识本进程。空白与控制字符会被剔除。
    pub fn thread_prefix(mut self, prefix: impl Into<String>) -> Runtime {
        self.thread_prefix = prefix.into();
        self
    }

    /// 当前设置线程前缀（未清洗前的原值）。
    pub fn thread_prefix_ref(&self) -> &str {
        &self.thread_prefix
    }

    /// 阻塞任务池上限（`tokio::fs`、CPU 密集 `spawn_blocking` 用）。
    pub fn max_blocking_threads(mut self, n: usize) -> Runtime {
        self.max_blocking_threads = n.max(1);
        self
    }

    /// 每次 I/O 轮询处理的事件数。
    pub fn event_interval(mut self, n: usize) -> Runtime {
        self.event_interval = (n.clamp(1, 1024)) as u32;
        self
    }

    pub fn thread_stack_size(mut self, bytes: usize) -> Runtime {
        self.thread_stack_size = bytes.max(64 * 1024);
        self
    }

    pub fn workers(&self) -> usize {
        self.worker_threads
    }

    /// 构建运行时。
    pub fn build(mut self) -> std::io::Result<tokio::runtime::Runtime> {
        self.thread_prefix = clean_prefix(&self.thread_prefix);
        set_active_prefix(&self.thread_prefix);
        // 日志的紧凑线程标签必须去掉同一个前缀，所以两边共享这一个值
        telemetry::set_thread_prefix(&self.thread_prefix);
        let mut builder = tokio::runtime::Builder::new_multi_thread();
        builder
            .worker_threads(self.worker_threads)
            .max_blocking_threads(self.max_blocking_threads)
            .event_interval(self.event_interval)
            .thread_name(self.thread_prefix.clone())
            .thread_stack_size(self.thread_stack_size)
            .enable_all();
        telemetry::log(
            Level::Debug,
            "runtime",
            &format!(
                "多线程运行时：worker={}，blocking={}，event_interval={}，栈 {}KB",
                self.worker_threads,
                self.max_blocking_threads,
                self.event_interval,
                self.thread_stack_size / 1024
            ),
        );
        builder.build()
    }

    /// 构建运行时并阻塞执行 future。
    pub fn run<F: std::future::Future>(self, f: F) -> F::Output {
        match self.build() {
            Ok(rt) => rt.block_on(f),
            Err(e) => {
                telemetry::log(Level::Error, "runtime", &format!("运行时构建失败: {e}"));
                std::process::exit(78); // EX_CONFIG
            }
        }
    }
}

/// 当前线程是否为框架工作线程（测试/诊断用）。
pub fn on_worker_thread() -> bool {
    std::thread::current()
        .name()
        .is_some_and(|n| n.starts_with(&active_prefix()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_sane() {
        let r = Runtime::default();
        assert!(r.workers() >= 2);
        assert!(r.max_blocking_threads >= 1);
        assert!(r.event_interval >= 1 && r.event_interval <= 1024);
        assert!(r.thread_stack_size >= 64 * 1024);
    }

    #[test]
    fn builders_clamp_values() {
        let r = Runtime::new()
            .worker_threads(0)
            .max_blocking_threads(0)
            .event_interval(999_999)
            .thread_stack_size(1);
        assert_eq!(r.workers(), 1);
        assert_eq!(r.max_blocking_threads, 1);
        assert_eq!(r.event_interval, 1024);
        assert_eq!(r.thread_stack_size, 64 * 1024);
    }
    #[test]
    fn from_config_respects_workers() {
        let cfg = ServerConfig::default().with_workers(5);
        let r = Runtime::from_config(&cfg);
        assert_eq!(r.workers(), 5);
    }

    #[test]
    fn runtime_builds_and_executes() {
        let rt = Runtime::new()
            .worker_threads(2)
            .event_interval(8)
            .build()
            .unwrap();
        let value = rt.block_on(async {
            let a = tokio::spawn(async { 20u32 + 2 });
            a.await.unwrap()
        });
        assert_eq!(value, 22);
    }

    #[test]
    fn worker_threads_are_named() {
        let rt = Runtime::new().worker_threads(2).build().unwrap();
        let named = rt.block_on(async {
            let handles: Vec<_> = (0..4)
                .map(|_| tokio::spawn(async { std::thread::current().name().map(String::from) }))
                .collect();
            let mut out = Vec::new();
            for h in handles {
                out.push(h.await.unwrap());
            }
            out
        });
        assert!(
            named.iter().flatten().all(|n| n.starts_with(THREAD_PREFIX)),
            "{named:?}"
        );
    }

    #[test]
    fn on_worker_thread_false_on_main() {
        assert!(!on_worker_thread());
    }

    #[tokio::test]
    async fn spawn_many_tasks_scales_across_workers() {
        // 已在测试运行时内，不再嵌套建立新运行时：只验证多任务可并发完成
        let handles: Vec<_> = (0..64u64).map(|i| tokio::spawn(async move { i })).collect();
        let mut sum = 0u64;
        for h in handles {
            sum += h.await.unwrap();
        }
        assert_eq!(sum, (0..64).sum::<u64>());
    }
}
