//! 连接级运行统计：`accepts` / `handled` / `requests` 与三种连接状态。
//!
//! 这是 nginx `stub_status` 的**数据源**：三行计数 + 三个状态计数全部是进程级原子量，
//! 由 `xorevia-rt` 的连接循环维护，由 `xorevia-telemetry::stub_status` 渲染。
//!
//! ## 口径（与 nginx 的差异写在这里，不要靠猜）
//!
//! | 指标 | nginx | 这里 |
//! |------|-------|------|
//! | `accepts` | accept 到的连接总数 | 同（每次进入连接循环 +1） |
//! | `handled` | 成功交给 worker 处理的连接数 | 恒等于 `accepts`：本实现没有"accept 后丢弃"的路径 |
//! | `requests` | 已处理的请求总数 | 同（每解析出一个请求 +1，keep-alive 上每请求都算） |
//! | `active` | 当前打开的连接数 | 同 |
//! | `reading` | 正在读请求头/体的连接 | 同（从收到首字节到请求头与报体都读完） |
//! | `writing` | 正在写响应的连接 | 同 |
//! | `waiting` | **空闲** keep-alive 连接 | `active - reading - writing - handling`（handler 处理期单列） |
//!
//! `handling` 是 nginx 没有的中间态：本实现在洋葱链里可能跑很久（上游 I/O、业务查询），
//! 把它算进 `waiting` 会让"空闲连接数"虚高。四个计数各自独立、都由 RAII 守卫归还，
//! 所以连接被取消/panic 隔离时也不会永久漂移。

use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};

static ACCEPTS: AtomicU64 = AtomicU64::new(0);
static HANDLED: AtomicU64 = AtomicU64::new(0);
static REQUESTS: AtomicU64 = AtomicU64::new(0);
static ACTIVE: AtomicI64 = AtomicI64::new(0);
static READING: AtomicI64 = AtomicI64::new(0);
static WRITING: AtomicI64 = AtomicI64::new(0);
static HANDLING: AtomicI64 = AtomicI64::new(0);
/// 连接序号（nginx `$connection`）：每条新连接取一次，进程内单调递增。
static CONNECTION_SERIAL: AtomicU64 = AtomicU64::new(0);

/// 分配一个新的连接序号（`$connection`）。
pub fn next_connection_serial() -> u64 {
    CONNECTION_SERIAL.fetch_add(1, Ordering::Relaxed) + 1
}

/// 某一时刻的连接与请求快照。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ConnStats {
    pub accepts: u64,
    pub handled: u64,
    pub requests: u64,
    pub active: i64,
    pub reading: i64,
    pub writing: i64,
    pub waiting: i64,
}

/// 当前快照（所有数字同源于一次读，不保证跨字段的严格一致——监控不需要那么强）。
pub fn snapshot() -> ConnStats {
    let active = ACTIVE.load(Ordering::Relaxed).max(0);
    let reading = READING.load(Ordering::Relaxed).max(0);
    let writing = WRITING.load(Ordering::Relaxed).max(0);
    let handling = HANDLING.load(Ordering::Relaxed).max(0);
    ConnStats {
        accepts: ACCEPTS.load(Ordering::Relaxed),
        handled: HANDLED.load(Ordering::Relaxed),
        requests: REQUESTS.load(Ordering::Relaxed),
        active,
        reading,
        writing,
        // 四项之和不得大于 active（并发快照下可能短暂越界，这里钳到 0）
        waiting: (active - reading - writing - handling).max(0),
    }
}

/// 一条连接进入处理循环：`accepts`/`handled` 各 +1，`active` +1。
///
/// 返回的守卫在 Drop 时把 `active` 减回去（RAII：连接被取消也不会漂移）。
pub fn connection_opened() -> ConnectionGuard {
    ACCEPTS.fetch_add(1, Ordering::Relaxed);
    HANDLED.fetch_add(1, Ordering::Relaxed);
    ACTIVE.fetch_add(1, Ordering::Relaxed);
    ConnectionGuard { released: false }
}

/// 连接计数守卫（见 [`connection_opened`]）。
#[derive(Debug)]
pub struct ConnectionGuard {
    released: bool,
}

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        if !self.released {
            ACTIVE.fetch_sub(1, Ordering::Relaxed);
            self.released = true;
        }
    }
}

/// 已解析出一个请求（keep-alive 上每请求一次）。
pub fn note_request() {
    REQUESTS.fetch_add(1, Ordering::Relaxed);
}

/// 读取阶段守卫：`reading` +1，Drop 时 -1。
#[derive(Debug)]
pub struct ReadingGuard(());

impl Drop for ReadingGuard {
    fn drop(&mut self) {
        READING.fetch_sub(1, Ordering::Relaxed);
    }
}

/// 开始读请求（首字节已到，或缓冲里已有流水线请求）。
pub fn begin_reading() -> ReadingGuard {
    READING.fetch_add(1, Ordering::Relaxed);
    ReadingGuard(())
}

/// 写出阶段守卫：`writing` +1，Drop 时 -1。
#[derive(Debug)]
pub struct WritingGuard(());

impl Drop for WritingGuard {
    fn drop(&mut self) {
        WRITING.fetch_sub(1, Ordering::Relaxed);
    }
}

/// 开始写响应。
pub fn begin_writing() -> WritingGuard {
    WRITING.fetch_add(1, Ordering::Relaxed);
    WritingGuard(())
}

/// 处理阶段守卫：`handling` +1，Drop 时 -1。
#[derive(Debug)]
pub struct HandlingGuard(());

impl Drop for HandlingGuard {
    fn drop(&mut self) {
        HANDLING.fetch_sub(1, Ordering::Relaxed);
    }
}

/// 进入中间件/handler 派发。
pub fn begin_handling() -> HandlingGuard {
    HANDLING.fetch_add(1, Ordering::Relaxed);
    HandlingGuard(())
}

/// 进程级累计值的只读访问（测试用；生产走 [`snapshot`]）。
pub fn totals() -> (u64, u64, u64) {
    (
        ACCEPTS.load(Ordering::Relaxed),
        HANDLED.load(Ordering::Relaxed),
        REQUESTS.load(Ordering::Relaxed),
    )
}

/// 把计数器归零（**只给测试用**：进程级状态，多测试并行时会互相干扰）。
#[doc(hidden)]
pub fn reset_for_tests() {
    ACCEPTS.store(0, Ordering::Relaxed);
    HANDLED.store(0, Ordering::Relaxed);
    REQUESTS.store(0, Ordering::Relaxed);
    ACTIVE.store(0, Ordering::Relaxed);
    READING.store(0, Ordering::Relaxed);
    WRITING.store(0, Ordering::Relaxed);
    HANDLING.store(0, Ordering::Relaxed);
}

/// nginx `stub_status` 的**精确文本格式**（缩进与空行都一样）。
///
/// ```text
/// Active connections: 291
/// server accepts handled requests
///  16630948 16630948 31070465
/// Reading: 6 Writing: 179 Waiting: 256
/// ```
pub fn stub_status_text() -> String {
    let s = snapshot();
    format!(
        "Active connections: {}\nserver accepts handled requests\n {} {} {} \nReading: {} Writing: {} Waiting: {}\n",
        s.active, s.accepts, s.handled, s.requests, s.reading, s.writing, s.waiting
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 这些计数器是进程级的：本文件的用例彼此串行（`TEST_LOCK`），
    /// 不参与其它 crate 的并发断言。
    static TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn guard() -> std::sync::MutexGuard<'static, ()> {
        TEST_LOCK.lock().unwrap_or_else(|p| p.into_inner())
    }

    #[test]
    fn guards_keep_the_gauges_balanced() {
        let _g = guard();
        reset_for_tests();
        let conn = connection_opened();
        assert_eq!(snapshot().active, 1);
        {
            let _r = begin_reading();
            assert_eq!(snapshot().reading, 1);
            {
                let _h = begin_handling();
                assert_eq!(snapshot().waiting, 0, "处理期不算空闲");
            }
            let _w = begin_writing();
            assert_eq!(snapshot().writing, 1);
        }
        // 读/写/处理都归还后，连接本身仍是 active，且被算作 waiting（空闲 keep-alive）
        let s = snapshot();
        assert_eq!((s.reading, s.writing, s.waiting), (0, 0, 1));
        drop(conn);
        assert_eq!(snapshot().active, 0);
    }

    #[test]
    fn text_matches_nginx_shape_exactly() {
        let _g = guard();
        reset_for_tests();
        let conn = connection_opened();
        note_request();
        let text = stub_status_text();
        assert_eq!(
            text,
            "Active connections: 1\nserver accepts handled requests\n 1 1 1 \nReading: 0 Writing: 0 Waiting: 1\n"
        );
        drop(conn);
        let text = stub_status_text();
        assert!(text.starts_with("Active connections: 0\n"));
        reset_for_tests();
    }
}
