//! 单进程热重载（nginx `nginx -s reload` 的语义子集）。
//!
//! nginx 的 reload 是"新 worker 起来、老 worker 排空"；本仓按已批准的口径
//! **不做真 master/worker**，所以这里做的是同一目标的单进程版本：
//! 监听套接字**保持不动**，把"请求派发入口"换成一个可原子替换的槽位。
//!
//! - 已在处理的请求继续用**旧**应用跑完（`Arc` 由连接任务持有）；
//! - 新连接看到的是**新**应用；
//! - 失败回滚：调用方在 `replace` 之前完成全部校验与装配，装不出来就不换。
//!
//! 这也是实现的边界：`ServerConfig`（连接层超时/上限）与 TLS acceptor 在
//! 启动时被冻结，reload **不会**改变它们（nginx 改这两类参数需要重启，
//! 我们与它一致）。TLS 的**证书**热更新是例外：见 [`reload_tls`]，它只换
//! acceptor 内部的证书快照，不重建监听套接字或 TLS 参数。

use std::sync::{Arc, OnceLock, RwLock};

use xorevia_core::context::BoxFuture;
use xorevia_core::http::{Request, Response};
use tokio::sync::Notify;

use crate::{Dispatcher, ServerConfig};

#[cfg(feature = "tls")]
use std::path::{Path, PathBuf};

#[cfg(feature = "tls")]
use xorevia_telemetry::{self as telemetry, Level};

/// 可替换的派发器。`Server<Reloadable<D>>` 的监听循环每连接取一次当前值。
pub struct Reloadable<D: Dispatcher> {
    current: RwLock<Arc<D>>,
    /// 已成功替换的次数（观测/测试用）。
    swaps: std::sync::atomic::AtomicU64,
}

impl<D: Dispatcher> Reloadable<D> {
    /// 用初始应用构造（返回 `Arc`，因为 `Server` 需要与外部共享同一槽位）。
    pub fn new(initial: Arc<D>) -> Arc<Reloadable<D>> {
        Arc::new(Reloadable {
            current: RwLock::new(initial),
            swaps: std::sync::atomic::AtomicU64::new(0),
        })
    }

    /// 当前生效的应用快照。
    pub fn current(&self) -> Arc<D> {
        self.current
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    /// 换上新应用。**调用方必须先完成全部装配/校验**，这里不做回滚。
    pub fn replace(&self, next: Arc<D>) {
        let mut slot = self.current.write().unwrap_or_else(|p| p.into_inner());
        *slot = next;
        drop(slot);
        self.swaps
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    /// 已成功替换的次数。
    pub fn swaps(&self) -> u64 {
        self.swaps.load(std::sync::atomic::Ordering::Relaxed)
    }
}

impl<D: Dispatcher> Dispatcher for Reloadable<D> {
    type State = D::State;

    fn dispatch(&self, req: Request, state: Self::State) -> BoxFuture<'static, Response> {
        // 先取快照再派发：替换发生在取快照之后也不会把同一个请求劈成两半
        self.current().dispatch(req, state)
    }

    fn state(&self) -> Self::State {
        self.current().state()
    }
}

/// 可原子替换的 `ServerConfig` 槽位（配置热重载的落点）。
///
/// 与 [`Reloadable<D>`] 同构：accept 循环每接受一条连接读一次快照，替换发生在
/// 取快照之后不会把同一条连接劈成两半。连接层 (`conn::serve`) 本身就按
/// `&ServerConfig` 驱动，因此换槽即让**下一条连接**用上新配置；已在途的连接
/// 继续用旧快照跑完（与 nginx "老 worker 排空" 同语义）。
///
/// 计数用途：reload 成功后 `swaps` 加一，观测/`--check` 之外的诊断可读。
pub struct ConfigSlot {
    current: RwLock<Arc<ServerConfig>>,
    swaps: std::sync::atomic::AtomicU64,
}

impl ConfigSlot {
    pub fn new(initial: ServerConfig) -> Arc<ConfigSlot> {
        Arc::new(ConfigSlot {
            current: RwLock::new(Arc::new(initial)),
            swaps: std::sync::atomic::AtomicU64::new(0),
        })
    }

    /// 当前生效的配置快照（每连接 accept 时读一次）。
    pub fn current(&self) -> Arc<ServerConfig> {
        self.current
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    /// 换上新配置。调用方**必须先完成校验**（语义 / feature / 装配），
    /// 这里不校验、不回滚——坏配置会在 reload 回调里被挡在替换之前。
    pub fn replace(&self, next: ServerConfig) {
        *self.current.write().unwrap_or_else(|p| p.into_inner()) = Arc::new(next);
        self.swaps
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    /// 已成功替换的次数。
    pub fn swaps(&self) -> u64 {
        self.swaps.load(std::sync::atomic::Ordering::Relaxed)
    }
}

/// 本平台是否支持 **OS 级** `SIGHUP`（Windows 没有这个信号）。
///
/// 注意：这个常量只回答"有没有信号"，**不等于** reload 能否用。Windows 靠下面的
/// [`ReloadHub`] 把 `-s reload`（控制通道命令）转成进程内通知，reload 同样可用。
/// 调用方不要再拿它来决定"reload 是否可用"。
pub const SIGHUP_SUPPORTED: bool = cfg!(unix);

/// 进程级 reload 信号枢纽：把 `-s reload`（控制通道命令）与 OS 的 SIGHUP 汇聚到
/// 同一个 [`Notify`]，让 reload 在**没有 SIGHUP 的 Windows 上**也能触发。
///
/// 为什么不能只靠 `spawn_sighup` 的 JoinHandle：`-s` 的命令来自**另一个进程**，
/// 需要进程内任意位置都能"按一下"的落点。`notify_waiters` 唤醒当前所有订阅者，
/// 且不存储许可——服务尚未进入等待时触发会丢，这与 nginx "没在跑的实例发信号无效"
/// 一致，而 `-s` 之前实例必然已启动。
pub struct ReloadHub {
    notify: Notify,
}

static GLOBAL_HUB: OnceLock<ReloadHub> = OnceLock::new();

impl ReloadHub {
    /// 进程级唯一实例。
    pub fn global() -> &'static ReloadHub {
        GLOBAL_HUB.get_or_init(|| ReloadHub {
            notify: Notify::new(),
        })
    }

    /// 触发一次 reload，唤醒当前所有订阅者。
    pub fn trigger_reload(&self) {
        self.notify.notify_waiters();
    }

    /// 订阅 reload，返回可 `await` 的通知 future。
    ///
    /// 在循环里等待时，订阅方应先对返回的 `Notified` 调用 `enable()` 再进入
    /// `select!`，否则"上次 reload 结束到本次登记"之间存在丢失窗口（见
    /// [`spawn_sighup`] 的实现）。
    pub fn subscribe(&self) -> tokio::sync::futures::Notified<'_> {
        self.notify.notified()
    }
}

/// 触发进程级 reload（单进程模式下 `-s reload` 命令的落点，全平台可用）。
pub fn trigger_reload() {
    ReloadHub::global().trigger_reload();
}

/// 执行一次外部配置回调，并把意外 panic 限制在本次通知内。
///
/// 装配层仍有少量“配置错误 → panic”的历史路径；若让 panic 穿出回调，唯一的
/// reload 任务会终止，旧应用虽继续服务，后续 SIGHUP / `-s reload` 却全部失效。
/// 这里必须捕获后继续等待下一次通知；启动路径不经过这里，仍然快速失败。
fn run_reload_callback<F>(reload: &mut F)
where
    F: FnMut(),
{
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(&mut *reload));
    if let Err(payload) = result {
        let reason = payload
            .downcast_ref::<&str>()
            .copied()
            .or_else(|| payload.downcast_ref::<String>().map(String::as_str))
            .unwrap_or("未知 panic");
        xorevia_telemetry::error(
            "reload",
            &format!(
                "本次重载回调发生 panic，已中止该次回调并继续监听后续重载（提交前失败时旧应用继续服务）: {reason}"
            ),
        );
    }
}

/// 注册 reload 回调：Unix 同时监听 SIGHUP 与进程级 hub；Windows 只监听 hub。
///
/// 两个平台都返回 `Some`——hub 让 `-s reload` 不再依赖 OS 信号。每来一次通知就
/// 调用一次 `reload`。Unix 上 SIGHUP 注册失败仍返回 `None`（与既有行为一致）。
#[cfg(unix)]
pub fn spawn_sighup<F>(mut reload: F) -> Option<tokio::task::JoinHandle<()>>
where
    F: FnMut() + Send + 'static,
{
    use tokio::signal::unix::{SignalKind, signal};
    let mut sig = signal(SignalKind::hangup()).ok()?;
    Some(tokio::spawn(async move {
        let hub = ReloadHub::global();
        // 带标签的循环：select! 内部有轮询循环，带标签 break 才能确保退出的是本循环。
        'wait: loop {
            let notified = hub.subscribe();
            tokio::pin!(notified);
            // 先登记等待者再进 select，关闭"通知已发但等待者还没注册"的竞态窗口。
            let _ = notified.as_mut().enable();
            tokio::select! {
                got = sig.recv() => {
                    if got.is_none() {
                        break 'wait;
                    }
                    run_reload_callback(&mut reload);
                }
                _ = notified.as_mut() => run_reload_callback(&mut reload),
            }
        }
    }))
}

#[cfg(not(unix))]
pub fn spawn_sighup<F>(mut reload: F) -> Option<tokio::task::JoinHandle<()>>
where
    F: FnMut() + Send + 'static,
{
    // Windows 没有 SIGHUP，但 hub 把 `-s reload` 转成同一个回调，因此返回 Some
    // 而不是 None：reload 在全平台可用，不再"如实报告不支持"。
    Some(tokio::spawn(async move {
        let hub = ReloadHub::global();
        loop {
            let notified = hub.subscribe();
            tokio::pin!(notified);
            let _ = notified.as_mut().enable();
            notified.await;
            run_reload_callback(&mut reload);
        }
    }))
}

/// SIGHUP 时要读取的 TLS 证书文件清单。
#[cfg(feature = "tls")]
pub struct TlsCertFiles<'a> {
    /// 默认证书（`listen ... ssl` 的主证书）。
    pub default_cert: &'a Path,
    pub default_key: &'a Path,
    /// SNI 条目：`(域名, 证书文件, 私钥文件)`；同名条目按调用方顺序覆盖。
    pub sni: &'a [(String, PathBuf, PathBuf)],
}

/// 把 `xorevia-tls` 的证书热更新入口接进 reload 循环：默认证书 + 每条 SNI。
///
/// 对应 nginx `nginx -s reload` 的证书部分：监听套接字、acceptor 与其 TLS
/// 参数（协议/套件/mTLS 策略）都不重建，只换内部证书快照；在途连接继续用
/// 握手时那本证书对应的会话，直到连接结束。
///
/// 返回 `(成功项数, 失败项数)`。单项失败不回滚已成功的项，也不影响应用层
/// 热重载（调用方据此打日志）；失败项的旧证书继续生效，不会出现"全站 TLS
/// 因一本证书写错而中断"。
#[cfg(feature = "tls")]
pub fn reload_tls(acceptor: &xorevia_tls::TlsAcceptor, files: &TlsCertFiles<'_>) -> (usize, usize) {
    if !acceptor.supports_reload() {
        telemetry::log(
            Level::Warn,
            "reload",
            "该 TLS acceptor 不支持证书热更新（由 from_config 构造），保留旧证书",
        );
        return (0, 1);
    }

    let (mut ok, mut failed) = (0usize, 0usize);
    match acceptor.reload_certificates_from_files(files.default_cert, files.default_key) {
        Ok(()) => ok += 1,
        Err(e) => {
            failed += 1;
            telemetry::log(
                Level::Error,
                "reload",
                &format!("默认 TLS 证书刷新失败（保留旧证书）: {e}"),
            );
        }
    }

    for (name, cert, key) in files.sni {
        let (cert_pem, key_pem) = match (std::fs::read(cert), std::fs::read(key)) {
            (Ok(c), Ok(k)) => (c, k),
            (Err(e), _) | (_, Err(e)) => {
                failed += 1;
                telemetry::log(
                    Level::Error,
                    "reload",
                    &format!("SNI {name} 证书读取失败（保留旧证书）: {e}"),
                );
                continue;
            }
        };
        match acceptor.reload_sni_certificate(name, &cert_pem, &key_pem) {
            Ok(()) => ok += 1,
            Err(e) => {
                failed += 1;
                telemetry::log(
                    Level::Error,
                    "reload",
                    &format!("SNI {name} 证书刷新失败（保留旧证书）: {e}"),
                );
            }
        }
    }

    (ok, failed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use xorevia_core::http::{Request, Response};

    #[derive(Debug)]
    struct Tag(&'static str);

    impl Dispatcher for Tag {
        type State = ();

        fn dispatch(&self, _req: Request, _state: ()) -> BoxFuture<'static, Response> {
            let tag = self.0.to_string();
            std::boxed::Box::pin(async move { Response::text(tag) })
        }

        fn state(&self) {}
    }

    async fn body_of(d: &Reloadable<Tag>) -> String {
        let resp = d.dispatch(Request::get("/"), ()).await;
        let body = resp.into_body();
        String::from_utf8_lossy(body.as_bytes().unwrap_or_default()).into_owned()
    }

    #[tokio::test]
    async fn swap_affects_new_dispatches_only() {
        let cell = Reloadable::new(Arc::new(Tag("v1")));
        assert_eq!(body_of(&cell).await, "v1");
        let before = cell.current();
        cell.replace(Arc::new(Tag("v2")));
        assert_eq!(cell.swaps(), 1);
        assert_eq!(body_of(&cell).await, "v2");
        // 替换前取到的旧快照仍然可用（在途请求跑完旧应用）
        let old = before.dispatch(Request::get("/"), ()).await.into_body();
        assert_eq!(old.as_bytes().map(|b| b.to_vec()), Some(b"v1".to_vec()));
    }

    #[test]
    fn sighup_support_matches_the_platform() {
        // 常量只描述"OS 是否有 SIGHUP 信号"，与 reload 能否用是两件事。
        assert_eq!(SIGHUP_SUPPORTED, cfg!(unix));
    }

    #[tokio::test]
    async fn spawn_sighup_returns_some_on_every_platform() {
        // hub 让 Windows 也有 reload 入口：spawn_sighup 不再返回 None。
        let h = spawn_sighup(|| {}).expect("全平台都应返回 Some");
        h.abort();
    }

    #[test]
    fn callback_panic_does_not_escape_or_stop_later_reloads() {
        let mut calls = 0;
        let mut reload = || {
            calls += 1;
            if calls == 1 {
                panic!("模拟一次坏配置装配");
            }
        };
        run_reload_callback(&mut reload);
        run_reload_callback(&mut reload);
        assert_eq!(calls, 2, "第一次 panic 后必须仍能处理下一次通知");
    }

    #[test]
    fn config_slot_snapshot_is_stable_after_replace() {
        let first = ServerConfig {
            server_name: Some("v1".into()),
            ..ServerConfig::default()
        };
        let slot = ConfigSlot::new(first);

        let before = slot.current();
        assert_eq!(before.server_name.as_deref(), Some("v1"));

        let next = ServerConfig {
            server_name: Some("v2".into()),
            max_body_bytes: 12345,
            ..ServerConfig::default()
        };
        slot.replace(next);

        assert_eq!(slot.swaps(), 1);
        // 替换前取到的快照仍是旧值：在途连接用它跑完（nginx 老 worker 排空语义）
        assert_eq!(before.server_name.as_deref(), Some("v1"));
        // 新连接取当前快照，看到新值
        let after = slot.current();
        assert_eq!(after.server_name.as_deref(), Some("v2"));
        assert_eq!(after.max_body_bytes, 12345);
    }

    #[tokio::test]
    async fn reload_hub_wakes_every_registered_subscriber() {
        let hub = ReloadHub::global();
        let n1 = hub.subscribe();
        let n2 = hub.subscribe();
        tokio::pin!(n1);
        tokio::pin!(n2);
        // 先 enable 登记，再触发：两个订阅者都应被 notify_waiters 唤醒。
        let _ = n1.as_mut().enable();
        let _ = n2.as_mut().enable();
        trigger_reload();
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(200), n1)
                .await
                .is_ok()
        );
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(200), n2)
                .await
                .is_ok()
        );
    }
}
