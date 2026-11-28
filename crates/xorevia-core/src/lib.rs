//! # xorevia-core
//!
//! Xorevia 的**最低层**：只依赖 `tokio` / `bytes` / `memchr` / `serde`，
//! 不引用任何上层模块（router / handler / middleware / server / static_files / ws / sse / tls）。
//! 上层可以依赖它，它谁都不依赖 —— 这条单向边界是"按组件切 crate"能成立的前提。
//!
//! | 模块 | 职责 |
//! |------|------|
//! | [`http`] | 自研 HTTP/1.1 报文模型：method / status / uri / headers / body / request / response / parser / encoder |
//! | [`error`] | 统一错误 `AppError` 与 `Result<T>`；状态码、错误码、对外消息三张映射表 |
//! | [`i18n`] | 进程级多语言注册表：默认英文、语言包可插拔、按语言回退 |
//! | [`util`] | 内部工具：query_de（手写 serde Deserializer）/ str / sharded / clock / buf / extensions |
//! | [`context`] | 跨层共享的连接与请求上下文类型（`BoxFuture` / `PeerInfo` / `TlsEstablished` / `RequestIdValue`） |
//!
//! 协议层零第三方 HTTP 依赖是硬约束：这里没有 `hyper` / `http` / `httparse` / `tower`，
//! 报文行为完全由本 crate 决定（含严格 CRLF、报体框架歧义拒绝、防请求走私）。

pub mod context;
pub mod error;
pub mod http;
pub mod i18n;
pub mod stats;
pub mod util;

pub use error::{AppError, Result};

use std::sync::{Arc, Mutex, OnceLock};

/// 进程级 reopen 回调（对应 nginx `USR1` / `nginx -s reopen`）。
///
/// 为什么放在 `xorevia-core`：它是唯一被所有上层依赖、又谁都不依赖的最低层。
/// 日志、静态文件缓存等分散在各 crate 的"按原路径重开文件"动作，需要一个
/// 不引入新依赖、也不会形成循环依赖的汇聚点。用 `OnceLock<Mutex<Vec<_>>>`
/// 保证进程内唯一一份，且注册/触发都只用 `std`（零第三方依赖）。
type ReopenHook = Arc<dyn Fn() + Send + Sync>;

static REOPEN_HOOKS: OnceLock<Mutex<Vec<ReopenHook>>> = OnceLock::new();

fn reopen_hooks() -> &'static Mutex<Vec<ReopenHook>> {
    REOPEN_HOOKS.get_or_init(|| Mutex::new(Vec::new()))
}

/// 注册一个 reopen 回调：收到 `-s reopen`（USR1）时按原路径重新打开文件。
///
/// 回调在进程生命周期内持久保留（可重复触发），因此要求 `'static + Send + Sync`。
/// 多个实例各自注册；用 `Arc` 存储以便 [`trigger_reopen`] 在**释放锁之后**再调用，
/// 避免回调里再次注册/触发时与全局锁互锁。
pub fn register_reopen(hook: Box<dyn Fn() + Send + Sync>) {
    // `Box<dyn Fn>` → `Arc<dyn Fn>` 走标准库的 `From`（支持 ?Sized），
    // 不需要再包一层闭包——包了会被 clippy 判 redundant_closure。
    let cb: ReopenHook = Arc::from(hook);
    let mut guards = reopen_hooks().lock().unwrap_or_else(|p| p.into_inner());
    guards.push(cb);
}

/// 触发所有已注册的 reopen 回调（`-s reopen` 的落点）。
///
/// 逐个调用；单个回调 panic 会向外冒泡（reopen 失败属于运维可见故障，不该静默吞掉）。
/// 先克隆 `Arc` 列表再释放锁，正是为了让回调内部可以自由注册/触发而不死锁。
pub fn trigger_reopen() {
    let hooks: Vec<ReopenHook> = {
        let guards = reopen_hooks().lock().unwrap_or_else(|p| p.into_inner());
        (*guards).clone()
    };
    for hook in &hooks {
        // 显式双层解引用：不依赖 `&Arc<dyn Fn>` 的自动 Fn 解析，调用 dyn Fn 本体。
        (**hook)();
    }
}

#[cfg(test)]
mod reopen_tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn reopen_hub_invokes_every_registered_hook_and_persists() {
        let count = Arc::new(AtomicUsize::new(0));
        let c = Arc::clone(&count);
        register_reopen(Box::new(move || {
            c.fetch_add(1, Ordering::SeqCst);
        }));
        trigger_reopen();
        assert_eq!(count.load(Ordering::SeqCst), 1);
        // 回调必须持久保留：重复 `-s reopen` 继续生效，而不是触发一次就消失。
        trigger_reopen();
        assert_eq!(count.load(Ordering::SeqCst), 2);
    }
}
