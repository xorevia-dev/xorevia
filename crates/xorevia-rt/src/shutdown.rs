//! 优雅关闭状态机与连接/请求计数。
//!
//! 状态迁移：`Running -> Draining -> Closed`
//! - `Draining`：停止 accept；`/api/health`、`/api/ready` 返回 503；keep-alive 连接处理完
//!   当前请求后关闭（不再接受该连接上的下一个请求）；
//! - 等待在途连接归零（轮询计数，仅关闭期启用，成本可忽略）；超时后由 `JoinSet` drop 强制终止。

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use tokio::sync::Notify;

/// 运行状态。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Phase {
    Running = 0,
    Draining = 1,
    Closed = 2,
}

/// 关闭协调器（可克隆，内部共享状态）。
#[derive(Clone)]
pub struct Shutdown {
    phase: Arc<AtomicU8>,
    /// 活跃连接数
    active_conns: Arc<AtomicU64>,
    /// 在途请求数
    in_flight: Arc<AtomicU64>,
    /// 累计处理请求数（关闭日志用）
    served: Arc<AtomicU64>,
    /// 是否请求了"快速停"（`-s stop` / SIGTERM）：关闭分支据此跳过优雅排空。
    fast: Arc<AtomicBool>,
    notify: Arc<Notify>,
    started: Arc<Instant>,
}

impl Default for Shutdown {
    fn default() -> Shutdown {
        Shutdown::new()
    }
}

impl Shutdown {
    pub fn new() -> Shutdown {
        Shutdown {
            phase: Arc::new(AtomicU8::new(Phase::Running as u8)),
            active_conns: Arc::new(AtomicU64::new(0)),
            in_flight: Arc::new(AtomicU64::new(0)),
            served: Arc::new(AtomicU64::new(0)),
            fast: Arc::new(AtomicBool::new(false)),
            notify: Arc::new(Notify::new()),
            started: Arc::new(Instant::now()),
        }
    }

    #[inline]
    pub fn phase(&self) -> Phase {
        match self.phase.load(Ordering::Acquire) {
            0 => Phase::Running,
            1 => Phase::Draining,
            _ => Phase::Closed,
        }
    }

    /// 是否已进入排空（含已关闭）。
    #[inline]
    pub fn is_draining(&self) -> bool {
        !matches!(self.phase(), Phase::Running)
    }

    #[inline]
    pub fn active_conns(&self) -> u64 {
        self.active_conns.load(Ordering::Acquire)
    }

    #[inline]
    pub fn in_flight(&self) -> u64 {
        self.in_flight.load(Ordering::Acquire)
    }

    #[inline]
    pub fn served(&self) -> u64 {
        self.served.load(Ordering::Acquire)
    }

    #[inline]
    pub fn uptime(&self) -> Duration {
        self.started.elapsed()
    }

    /// 进入排空状态并唤醒所有等待者。
    pub fn drain(&self) {
        if self
            .phase
            .compare_exchange(
                Phase::Running as u8,
                Phase::Draining as u8,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
        {
            self.notify.notify_waiters();
        }
    }

    /// 标记为已关闭。
    pub fn mark_closed(&self) {
        self.phase.store(Phase::Closed as u8, Ordering::Release);
    }

    /// 连接计数 RAII。drop 时递减并唤醒 `wait_until_idle`。
    pub fn conn_guard(&self) -> ConnGuard {
        self.active_conns.fetch_add(1, Ordering::AcqRel);
        ConnGuard {
            conns: self.active_conns.clone(),
        }
    }

    /// 原子地占用一个连接额度：检查与自增落在同一次 CAS 里。
    ///
    /// UDP/QUIC 的监听循环会连续处理一批数据报；若先读 `active_conns()` 判断，
    /// 再在被 `spawn` 的连接任务内部 `conn_guard()` 自增，两个动作之间隔着
    /// 调度窗口，一批积压的 Initial 包会全部通过检查，`max_connections` 形同虚设。
    /// 额度满返回 `None`（fail-closed），永不超发。
    pub fn try_conn_guard(&self, max: u64) -> Option<ConnGuard> {
        self.active_conns
            .try_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (n < max).then_some(n + 1)
            })
            .ok()
            .map(|_| ConnGuard {
                conns: self.active_conns.clone(),
            })
    }

    /// 请求计数 RAII（用于"在途请求"统计与限流/并发控制）。
    pub fn request_guard(&self) -> RequestGuard {
        self.in_flight.fetch_add(1, Ordering::AcqRel);
        self.served.fetch_add(1, Ordering::AcqRel);
        RequestGuard {
            in_flight: self.in_flight.clone(),
        }
    }

    /// 等待在途连接清零，返回是否在超时前完成。
    pub async fn wait_until_idle(&self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        loop {
            let idle = self.active_conns.load(Ordering::Acquire) == 0;
            if idle {
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            // 关闭期轮询，间隔小以保证快速收敛
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// 等待关闭信号：`Ctrl+C`（全平台）+ `SIGTERM`（Unix）。
    pub async fn wait_signal(&self) {
        let ctrl = tokio::signal::ctrl_c();
        #[cfg(unix)]
        {
            let term = async {
                match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
                    Ok(mut s) => {
                        s.recv().await;
                    }
                    Err(_) => std::future::pending::<()>().await,
                }
            };
            tokio::select! {
                _ = ctrl => {}
                _ = term => {}
                _ = self.notify.notified() => {}
            }
        }
        #[cfg(not(unix))]
        {
            tokio::select! {
                _ = ctrl => {}
                _ = self.notify.notified() => {}
            }
        }
    }

    /// 快速停：标记 `fast` 后立即进入排空并唤醒等待者，**不等待优雅排空**。
    ///
    /// 与 [`Shutdown::trigger`] 的区别只在 `fast` 标记：`trigger` 是 `-s quit` /
    /// SIGQUIT 的"优雅停"，调用方（`Server::run` 的关闭分支）会走完整的
    /// `wait_until_idle` 宽限期；`fast_stop` 是 `-s stop` / SIGTERM，调用方读到
    /// [`Shutdown::is_fast_stop`] 后跳过该等待，直接终止连接任务。
    /// 把"跳过等待"做成标记而不是在这里直接 kill，是因为连接任务的终止权在
    /// `Server::run`（它持有 `JoinSet`），本协调器只负责如实传递意图。
    pub fn fast_stop(&self) {
        self.fast.store(true, Ordering::Release);
        // 复用 trigger 的排空 + 唤醒语义，保证现有 trigger() 行为一字未改。
        self.trigger();
    }

    /// 是否已请求快速停（供关闭分支决定是否跳过优雅排空）。
    #[inline]
    pub fn is_fast_stop(&self) -> bool {
        self.fast.load(Ordering::Acquire)
    }

    /// 主动触发关闭（供宿主程序/测试调用）。
    pub fn trigger(&self) {
        self.drain();
        self.notify.notify_waiters();
    }
}

impl std::fmt::Debug for Shutdown {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Shutdown")
            .field("phase", &self.phase())
            .field("active_conns", &self.active_conns())
            .field("in_flight", &self.in_flight())
            .field("served", &self.served())
            .field("fast", &self.is_fast_stop())
            .finish()
    }
}

/// 活跃连接计数守卫。
pub struct ConnGuard {
    conns: Arc<AtomicU64>,
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.conns.fetch_sub(1, Ordering::AcqRel);
    }
}

/// 在途请求计数守卫。
pub struct RequestGuard {
    in_flight: Arc<AtomicU64>,
}

impl RequestGuard {
    pub fn current(&self) -> u64 {
        self.in_flight.load(Ordering::Acquire)
    }
}

impl Drop for RequestGuard {
    fn drop(&mut self) {
        self.in_flight.fetch_sub(1, Ordering::AcqRel);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn phase_transitions_are_idempotent() {
        let s = Shutdown::new();
        assert_eq!(s.phase(), Phase::Running);
        assert!(!s.is_draining());
        s.drain();
        assert_eq!(s.phase(), Phase::Draining);
        s.drain(); // 重复调用不改变状态
        assert_eq!(s.phase(), Phase::Draining);
        s.mark_closed();
        assert_eq!(s.phase(), Phase::Closed);
        assert!(s.is_draining());
    }

    #[test]
    fn guards_count_up_and_down() {
        let s = Shutdown::new();
        {
            let _c = s.conn_guard();
            let _r = s.request_guard();
            assert_eq!(s.active_conns(), 1);
            assert_eq!(s.in_flight(), 1);
            assert_eq!(s.served(), 1);
        }
        assert_eq!(s.active_conns(), 0);
        assert_eq!(s.in_flight(), 0);
    }

    #[test]
    fn try_conn_guard_never_oversubscribes_the_cap() {
        let s = Shutdown::new();
        // 额度为 1：第二个申请必须与第一个共用同一原子判定，不能靠
        // "先读 active_conns 再 +1"——那正是 UDP 监听循环的 TOCTOU 窗口。
        let first = s.try_conn_guard(1).expect("第一个额度应拿到");
        assert_eq!(s.active_conns(), 1);
        assert!(s.try_conn_guard(1).is_none(), "额度已满必须 fail-closed");
        assert_eq!(s.active_conns(), 1, "失败的申请不得自增");
        drop(first);
        assert_eq!(s.active_conns(), 0);
        assert!(s.try_conn_guard(1).is_some(), "归还后可再次申请");

        // max = 0 一律拒绝，绝不退化成"不限"
        let empty = Shutdown::new();
        assert!(empty.try_conn_guard(0).is_none());
        assert_eq!(empty.active_conns(), 0);
    }

    #[tokio::test]
    async fn wait_until_idle_returns_true_when_empty() {
        let s = Shutdown::new();
        assert!(s.wait_until_idle(Duration::from_millis(50)).await);
    }

    #[tokio::test]
    async fn wait_until_idle_times_out_when_busy() {
        let s = Shutdown::new();
        let _g = s.conn_guard();
        assert!(!s.wait_until_idle(Duration::from_millis(30)).await);
    }

    #[tokio::test]
    async fn wait_until_idle_wakes_when_guard_drops() {
        let s = Shutdown::new();
        let g = s.conn_guard();
        let s2 = s.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(30)).await;
            drop(g);
        });
        assert!(s2.wait_until_idle(Duration::from_secs(1)).await);
    }

    #[tokio::test]
    async fn trigger_wakes_waiters() {
        let s = Shutdown::new();
        let s2 = s.clone();
        let h = tokio::spawn(async move {
            s2.wait_signal().await;
            s2.is_draining()
        });
        tokio::time::sleep(Duration::from_millis(10)).await;
        s.trigger();
        assert!(h.await.unwrap());
    }

    #[test]
    fn fast_stop_marks_fast_and_drains() {
        let s = Shutdown::new();
        assert!(!s.is_fast_stop());
        s.fast_stop();
        assert!(s.is_fast_stop(), "快速停应置位 fast 标记");
        assert!(s.is_draining(), "快速停同样要停止 accept");
    }

    #[test]
    fn trigger_keeps_graceful_semantics() {
        let s = Shutdown::new();
        s.trigger();
        assert!(s.is_draining());
        assert!(
            !s.is_fast_stop(),
            "trigger() 语义不变：绝不置位 fast，关闭分支仍走优雅排空"
        );
    }
}
