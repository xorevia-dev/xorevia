//! 服务器编排：监听绑定、accept 循环、连接预算、优雅关闭。
//!
//! `Dispatcher` 是框架内部唯一的"请求入口"抽象：`App` 实现它，
//! 连接循环只依赖 `Request -> Future<Response>`，从而与路由/中间件解耦。
//!
//! 绑定一律走 socket2，好让 `backlog` 在每条路径上都真实下发；`listeners > 1` 只在
//! Unix 且启用 `reuseport` feature 时允许，否则在绑定阶段直接失败——
//! "绑一个套接字却报告绑了 n 个"会让运维误判水平扩展已经生效。

pub mod config;
pub mod conn;
#[cfg(feature = "h2")]
mod h2;
#[cfg(feature = "h3")]
mod http3;
pub mod io;
pub mod process;
pub mod reload;
pub mod runtime;
pub mod shutdown;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;

use bytes::Bytes;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio::task::JoinSet;

pub use config::ServerConfig;
pub use io::{AsyncReadWrite, BoxedIo, Connection, IntoBoxed};
pub use process::{ControlServer, ControlSignal, MasterConfig, PidFile, run_master, send_control};
pub use reload::{ReloadHub, Reloadable, trigger_reload};
pub use shutdown::{Phase, Shutdown};

use xorevia_core::context::BoxFuture;
use xorevia_core::http::{Request, Response};
use xorevia_telemetry::{self as telemetry, Level};

#[cfg(feature = "tls")]
use xorevia_tls::TlsAcceptor;

/// TLS 句柄类型：未启用 `tls` feature 时退化为 `()`，保持代码路径统一。
#[cfg(feature = "tls")]
pub type TlsHandle = Arc<TlsAcceptor>;
#[cfg(not(feature = "tls"))]
pub type TlsHandle = ();

/// 复制 TLS 句柄的 Option：`tls` feature 下内层是 `Arc`（需 clone 增加引用
/// 计数），未启用时是 `()`（整个 `Option<()>` 是 `Copy`，直接解引用）。
/// 统一走此函数，避免两种 feature 组合下分别触发 clippy::clone_on_copy
/// 或编译失败。
fn clone_tls_handle(handle: &Option<TlsHandle>) -> Option<TlsHandle> {
    #[cfg(feature = "tls")]
    {
        handle.clone()
    }
    #[cfg(not(feature = "tls"))]
    {
        *handle
    }
}

/// 请求派发入口（由 `App` 实现）。
pub trait Dispatcher: Send + Sync + 'static {
    /// 共享应用状态类型。
    type State: Clone + Send + Sync + 'static;

    /// 处理一个请求。
    fn dispatch(&self, req: Request, state: Self::State) -> BoxFuture<'static, Response>;

    /// 取得状态快照（每连接一次，通常为 `Arc` 克隆）。
    fn state(&self) -> Self::State;
}

/// 对端信息与 TLS 标记：定义在 `context`（`handler`/`middleware` 也要读它们），
/// 这里按原路径 re-export，调用点与对外 API 不变。
pub use xorevia_core::context::{PeerInfo, TlsEstablished};

/// 协议升级凭据：Handler 通过它接管 socket。
///
/// `slot` 被取走（`None`）表示 Handler 已接管；连接循环据此决定是否写出响应并关闭。
pub struct UpgradeHandle {
    pub slot: Arc<tokio::sync::Mutex<Option<BoxedIo>>>,
    /// 握手前已读到但尚未解析的字节（客户端常在同一个包里带上首帧）
    pub leftover: Bytes,
    pub peer: SocketAddr,
}

/// 一个监听端点。
#[derive(Clone, Debug)]
pub struct ListenSpec {
    pub addr: SocketAddr,
    /// 是否在该端点上启用 TLS
    pub tls: bool,
}

impl ListenSpec {
    pub fn plain(addr: SocketAddr) -> ListenSpec {
        ListenSpec { addr, tls: false }
    }

    pub fn secure(addr: SocketAddr) -> ListenSpec {
        ListenSpec { addr, tls: true }
    }
}

/// socket 级热重载请求：换监听套接字/QUIC 端点。
///
/// `resp` 让发起方（reload 回调）能同步等到绑定结果，决定"是否承认这次 reload 成功"：
/// 绑定失败（端口被占等）时旧监听继续服务，回调据此保留旧配置。
pub struct RebindRequest {
    pub cfg: ServerConfig,
    /// 新的监听端点（socket 级变更的核心）。空 = 沿用当前监听，仅换 cfg。
    pub listens: Vec<ListenSpec>,
    pub resp: tokio::sync::oneshot::Sender<Result<(), String>>,
}

/// 服务器。
pub struct Server<D: Dispatcher> {
    cfg: Arc<ServerConfig>,
    /// 可原子替换的配置槽：accept 循环每连接读一次快照，reload 时换槽即可
    /// 让连接级参数（超时/上限/头部/server_name 等）不重启生效。
    /// `cfg` 是启动期用于绑定与日志的初始快照；运行期以本槽为准。
    cfg_slot: Arc<crate::reload::ConfigSlot>,
    /// socket 级热重载请求通道：`run` 在等待关闭信号时 select 处理。
    /// 只有 socket 级字段（监听地址/backlog/listeners/dual_stack/http3）变更才发消息；
    /// 连接级变更直接走 cfg_slot，不占这个通道。
    rebind_tx: mpsc::UnboundedSender<RebindRequest>,
    rebind_rx: Option<mpsc::UnboundedReceiver<RebindRequest>>,
    disp: Arc<D>,
    shutdown: Shutdown,
    listens: Vec<ListenSpec>,
    tls: Option<TlsHandle>,
    /// 按监听地址挂载的独立 TLS acceptor（`with_tls_for`）。
    ///
    /// 用 `HashMap<SocketAddr, TlsHandle>` 而非直接存 `TlsAcceptor`，是为了与
    /// 全局 `tls` 共用句柄类型：跨 feature 统一（未编译 `tls` 时退化为 `()`），
    /// 且 accept 任务只需 `Arc` 克隆，不必复制整份 rustls 配置。
    /// 未登记的地址在 accept 时回退 `tls`，不传时行为零变化。
    tls_for: HashMap<SocketAddr, TlsHandle>,
    /// 真正绑上的地址（监听端口写 `0` 时由内核分配）。
    ///
    /// 为什么要暴露它：调用方若自己"绑一个占位端口再放掉"，中间存在窗口，
    /// 别的进程可能抢走同一个端口——Windows 上表现为偶发的
    /// `ConnectionAborted`（os error 10053）。让内核分配端口、再回读真实地址，
    /// 就没有这个窗口了。
    ///
    /// 用 `Arc` 是因为 [`Server::run`] 消费 `self`：调用方要能在 run 之前
    /// 拿到这个句柄，才能在服务起来之后回读实际地址。
    bound: Arc<std::sync::Mutex<Vec<SocketAddr>>>,
}

/// accept 轮询周期：周期性检查排空状态；取消 accept 不会丢连接（连接留在 backlog）。
const ACCEPT_POLL: std::time::Duration = std::time::Duration::from_millis(100);

impl<D: Dispatcher> Server<D> {
    pub fn new(
        listens: Vec<ListenSpec>,
        cfg: ServerConfig,
        disp: Arc<D>,
        shutdown: Shutdown,
    ) -> Server<D> {
        let cfg_slot = crate::reload::ConfigSlot::new(cfg.clone());
        let (rebind_tx, rebind_rx) = mpsc::unbounded_channel();
        Server {
            cfg: Arc::new(cfg),
            cfg_slot,
            rebind_tx,
            rebind_rx: Some(rebind_rx),
            disp,
            shutdown,
            listens,
            tls: None,
            tls_for: HashMap::new(),
            bound: Arc::new(std::sync::Mutex::new(Vec::new())),
        }
    }

    /// 挂载 TLS 接受器（需 `tls` feature）。
    #[cfg(feature = "tls")]
    pub fn with_tls(mut self, acceptor: TlsAcceptor) -> Server<D> {
        self.tls = Some(Arc::new(acceptor));
        self
    }

    /// 为某个监听地址挂载独立的 TLS acceptor（需 `tls` feature）。
    ///
    /// 为什么需要它：rustls 的 `ServerConfig` 在握手前选定，同一端口无法按 SNI
    /// 切换协议/套件/会话策略；等价做法是给每个需要独立策略的 vhost 单独的
    /// `listen` 端点，accept 时按 [`ListenSpec::addr`] 选 acceptor。
    /// 未登记的地址一律回退 [`Server::with_tls`] 的全局 acceptor，
    /// 因此不调用本方法时行为与旧版完全一致。
    ///
    /// 重复登记同一 `addr` 时后者覆盖前者：本层不重复校验，由 `App::tls_for`
    /// 在启动期拒绝重复（避免低层静默吞掉配置错误）。
    #[cfg(feature = "tls")]
    pub fn with_tls_for(mut self, addr: SocketAddr, acceptor: TlsAcceptor) -> Server<D> {
        self.tls_for.insert(addr, Arc::new(acceptor));
        self
    }

    /// TLS 接受器句柄（未配置 TLS 或未编译 `tls` feature 时为 `None`）。
    ///
    /// 用于 SIGHUP 热重载：监听套接字与 acceptor 本身不重建，只通过
    /// [`xorevia_tls::TlsAcceptor::reload_certificates_from_files`] 换内部证书快照。
    #[cfg(feature = "tls")]
    pub fn tls_acceptor(&self) -> Option<TlsHandle> {
        self.tls.clone()
    }

    /// 关闭协调器（宿主程序可主动触发关闭）。
    pub fn shutdown(&self) -> &Shutdown {
        &self.shutdown
    }

    /// 与外部共享"已绑定地址"的句柄（`App` 用它把地址回传给调用方）。
    pub fn share_bound_addresses(&mut self, handle: Arc<std::sync::Mutex<Vec<SocketAddr>>>) {
        self.bound = handle;
    }

    /// 真正绑上的监听地址（内核分配的端口在监听端口写 `0` 时才准）。
    ///
    /// 监听端口写 `0` 时这里返回内核挑的那个端口；调用方应当**先启动服务、
    /// 再回读这个地址**，而不是自己"占一个端口再放掉"——后者有被抢走的窗口。
    pub fn bound_addresses(&self) -> Vec<SocketAddr> {
        self.bound.lock().map(|b| b.clone()).unwrap_or_default()
    }

    pub fn config(&self) -> &ServerConfig {
        &self.cfg
    }

    /// 可替换的配置槽：reload 回调在此换入新配置，让连接级参数不重启生效。
    pub fn config_slot(&self) -> Arc<crate::reload::ConfigSlot> {
        Arc::clone(&self.cfg_slot)
    }

    /// socket 级热重载的发送端：reload 回调检测到监听地址/backlog/QUIC 端点变化时，
    /// 用本通道请求 `run` 重新绑定。连接级变更请用 `config_slot()`，不要走这里。
    pub fn rebind_sender(&self) -> mpsc::UnboundedSender<RebindRequest> {
        self.rebind_tx.clone()
    }

    /// 启动服务：绑定 -> accept -> 等待关闭信号 -> 排空。
    pub async fn run(mut self) -> std::io::Result<()> {
        let bound = self.listens.clone();
        let cfg = self.cfg.clone();
        let cfg_slot = Arc::clone(&self.cfg_slot);
        let disp = self.disp.clone();
        let shutdown = self.shutdown.clone();
        let tls = clone_tls_handle(&self.tls);
        let tls_for = self.tls_for.clone();
        let bound_addrs = Arc::clone(&self.bound);

        let mut tasks: JoinSet<()> = JoinSet::new();
        let endpoints = bind_endpoints(
            &bound,
            &cfg,
            &cfg_slot,
            &disp,
            &shutdown,
            &tls,
            &tls_for,
            &bound_addrs,
            &mut tasks,
        )?;

        telemetry::log(
            Level::Info,
            "server",
            &format!(
                "已启动 {}（工作线程 {}，每端点套接字 {}，backlog {}，报体上限 {}B，头部上限 {}B，连接上限 {}，单连接请求上限 {}，空闲 {}）",
                endpoints.join(" + "),
                cfg.worker_threads,
                cfg.listeners,
                cfg.backlog,
                cfg.max_body_bytes,
                cfg.max_head_bytes,
                cfg.max_connections,
                cfg.max_keepalive_requests,
                fmt_dur(cfg.keepalive_idle)
            ),
        );

        let mut rebind_rx = self.rebind_rx.take();
        let mut current_cfg = cfg.clone();
        let mut current_listens = bound.clone();

        // 关闭信号的 future 必须在循环外 pin：rebind 处理期间不能 cancel 它，
        // 否则"rebind 时正好收到 SIGTERM/Ctrl+C"会被吞掉，服务无法退出。
        // 同时避免每轮重新注册 signal handler。
        let signal = shutdown.wait_signal();
        tokio::pin!(signal);

        // 等待关闭信号，期间处理 socket 级热重载请求。
        loop {
            let got_signal = match rebind_rx.as_mut() {
                Some(rx) => {
                    tokio::select! {
                        _ = &mut signal => true,
                        req = rx.recv() => {
                            match req {
                                Some(RebindRequest { cfg: new_cfg, listens: new_listens, resp }) => {
                                    let outcome = perform_rebind(
                                        new_cfg,
                                        new_listens,
                                        &cfg_slot,
                                        &disp,
                                        &shutdown,
                                        &tls,
                                        &tls_for,
                                        &bound_addrs,
                                        &mut current_cfg,
                                        &mut current_listens,
                                        &mut tasks,
                                    ).await;
                                    let _ = resp.send(outcome);
                                    false
                                }
                                // 所有发送端已释放：不会再有 reload，退化为纯等信号
                                None => {
                                    rebind_rx = None;
                                    (&mut signal).await;
                                    true
                                }
                            }
                        }
                    }
                }
                None => {
                    (&mut signal).await;
                    true
                }
            };
            if got_signal {
                break;
            }
        }

        telemetry::log(
            Level::Info,
            "server",
            &format!(
                "收到关闭信号，进入排空（活跃连接 {}，在途请求 {}）",
                shutdown.active_conns(),
                shutdown.in_flight()
            ),
        );
        shutdown.drain();

        if !shutdown.wait_until_idle(current_cfg.shutdown_timeout).await {
            telemetry::log(
                Level::Warn,
                "server",
                &format!(
                    "排空超时（{}），强制终止剩余 {} 个连接",
                    fmt_dur(current_cfg.shutdown_timeout),
                    shutdown.active_conns()
                ),
            );
        }
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
        shutdown.mark_closed();
        telemetry::log(
            Level::Info,
            "server",
            &format!(
                "已关闭，累计处理 {} 个请求，运行 {}",
                shutdown.served(),
                fmt_dur(shutdown.uptime())
            ),
        );
        Ok(())
    }
}

/// 执行一次 socket 级热重载：换监听套接字 + QUIC 端点，不重建 Server/disp/在途连接。
///
/// 顺序：先 abort 上一代 listener 任务（drop 监听套接字）→ 用新配置绑定 →
/// 成功则换配置槽；绑定失败则用旧配置重新绑定恢复监听，并返回错误让调用方
/// 保留旧配置。在途连接是独立 tokio 任务，全程不受影响。
#[allow(clippy::too_many_arguments)] // 与 bind_endpoints 共用同一组重载上下文，拆开只会增加借用与搬运。
async fn perform_rebind<D: Dispatcher>(
    cfg: ServerConfig,
    listens: Vec<ListenSpec>,
    cfg_slot: &Arc<crate::reload::ConfigSlot>,
    disp: &Arc<D>,
    shutdown: &Shutdown,
    tls: &Option<TlsHandle>,
    tls_for: &HashMap<SocketAddr, TlsHandle>,
    bound_addrs: &Arc<std::sync::Mutex<Vec<SocketAddr>>>,
    current_cfg: &mut Arc<ServerConfig>,
    current_listens: &mut Vec<ListenSpec>,
    tasks: &mut JoinSet<()>,
) -> Result<(), String> {
    // 1. 停掉上一代 listener 任务（不含在途连接——那些是独立 spawn 的）。
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
    if let Ok(mut b) = bound_addrs.lock() {
        b.clear();
    }

    // 2. 用新配置绑定。
    let endpoints = bind_endpoints(
        &listens,
        &cfg,
        cfg_slot,
        disp,
        shutdown,
        tls,
        tls_for,
        bound_addrs,
        tasks,
    );

    match endpoints {
        Ok(eps) => {
            cfg_slot.replace(cfg.clone());
            *current_cfg = Arc::new(cfg);
            *current_listens = listens;
            telemetry::log(
                Level::Info,
                "reload",
                &format!("socket 级热重载成功，新监听端点：{}", eps.join(" + ")),
            );
            Ok(())
        }
        Err(e) => {
            // 3. 新配置绑定失败：用旧配置恢复监听，避免服务彻底失去监听套接字。
            telemetry::log(
                Level::Error,
                "reload",
                &format!("socket 级热重载绑定失败（{e}），尝试恢复旧监听"),
            );
            tasks.abort_all();
            while tasks.join_next().await.is_some() {}
            if let Ok(mut b) = bound_addrs.lock() {
                b.clear();
            }
            match bind_endpoints(
                current_listens,
                current_cfg.as_ref(),
                cfg_slot,
                disp,
                shutdown,
                tls,
                tls_for,
                bound_addrs,
                tasks,
            ) {
                Ok(_) => Err(format!("新配置绑定失败，已恢复旧监听：{e}")),
                Err(restore) => Err(format!(
                    "新配置绑定失败（{e}），且恢复旧监听也失败（{restore}）；服务监听已中断"
                )),
            }
        }
    }
}

/// 绑定所有监听端点并把它们的 accept 任务塞进 `tasks`。
///
/// 抽成函数是 socket 级热重载的关键：reload 时用新配置重新调用它即可换掉
/// 整组监听套接字，而不重建 Server / disp / 在途连接（那些都是 tokio::spawn
/// 独立存活）。调用前由调用方负责 abort 上一代 listener 任务并清空 bound_addrs。
#[allow(clippy::too_many_arguments)]
fn bind_endpoints<D: Dispatcher>(
    bound: &[ListenSpec],
    cfg: &ServerConfig,
    cfg_slot: &Arc<crate::reload::ConfigSlot>,
    disp: &Arc<D>,
    shutdown: &Shutdown,
    tls: &Option<TlsHandle>,
    tls_for: &HashMap<SocketAddr, TlsHandle>,
    bound_addrs: &Arc<std::sync::Mutex<Vec<SocketAddr>>>,
    tasks: &mut JoinSet<()>,
) -> std::io::Result<Vec<String>> {
    let mut endpoints = Vec::with_capacity(bound.len());
    for spec in bound {
        let sockets = bind_sockets(spec, cfg)?;
        endpoints.push(if spec.tls {
            format!("https://{}", spec.addr)
        } else {
            format!("http://{}", spec.addr)
        });
        // 端口写 0 时，HTTP/3 的 UDP 必须跟随 TCP 实际分配的端口，
        // 否则 `Alt-Svc` 宣告的端口与真正监听的端口对不上。
        #[cfg(feature = "h3")]
        let mut actual_addr = spec.addr;
        for listener in sockets {
            if let Ok(actual) = listener.local_addr() {
                #[cfg(feature = "h3")]
                {
                    actual_addr = actual;
                }
                if let Ok(mut b) = bound_addrs.lock() {
                    b.push(actual);
                }
            }
            let slot2 = Arc::clone(cfg_slot);
            let disp2 = disp.clone();
            let sd = shutdown.clone();
            let tls2 = clone_tls_handle(tls);
            let tls_for2 = tls_for.clone();
            let spec2 = spec.clone();
            tasks.spawn(async move {
                accept_loop(listener, spec2, slot2, disp2, sd, tls2, tls_for2).await;
            });
        }

        // HTTP/3：同一端口的 UDP 监听（QUIC 强制 TLS 1.3，明文端点不绑）
        #[cfg(feature = "h3")]
        if spec.tls && cfg.http3 {
            let Some(acceptor) = clone_tls_handle(tls) else {
                telemetry::log(
                    Level::Error,
                    "http3",
                    "ServerConfig::http3 已开启，但该端点没有 TLS 证书；UDP 端点不会监听",
                );
                continue;
            };
            let udp = bind_udp(actual_addr, cfg)?;
            if let Ok(local) = udp.local_addr() {
                telemetry::log(
                    Level::Info,
                    "http3",
                    &format!("HTTP/3（QUIC）已监听 udp://{local}"),
                );
            }
            let slot2 = Arc::clone(cfg_slot);
            let disp2 = disp.clone();
            let sd = shutdown.clone();
            tasks.spawn(async move {
                http3::listen(udp, slot2, disp2, sd, acceptor).await;
            });
        }
        #[cfg(not(feature = "h3"))]
        if spec.tls && cfg.http3 {
            telemetry::log(
                Level::Error,
                "http3",
                "ServerConfig::http3 已开启，但编译期未启用 `h3` feature；UDP 端点不会监听",
            );
        }
    }
    Ok(endpoints)
}

fn fmt_dur(d: std::time::Duration) -> String {
    if d.as_secs() >= 60 {
        format!("{}m{}s", d.as_secs() / 60, d.as_secs() % 60)
    } else if d.as_millis() >= 1000 {
        format!("{:.1}s", d.as_secs_f64())
    } else {
        format!("{}ms", d.as_millis())
    }
}

/// 按监听地址挑选 acceptor：命中按地址表，否则回退全局表，都没有则 `None`。
///
/// 抽成泛型纯函数是为了让单测能用占位类型验证选路，不必构造真实
/// `TlsAcceptor` 或绑定端口；`T: Clone` 对应 [`TlsHandle`]（`Arc<TlsAcceptor>`，
/// 未编译 `tls` 时为 `()`）。调用点放在 accept 循环里且不受 feature 门控，
/// 保证两种 feature 组合下都不是死代码。
fn select_for_addr<T: Clone>(
    addr: SocketAddr,
    per_addr: &HashMap<SocketAddr, T>,
    global: &Option<T>,
) -> Option<T> {
    per_addr.get(&addr).cloned().or_else(|| global.clone())
}

/// 单个监听套接字的 accept 循环。
async fn accept_loop<D: Dispatcher>(
    listener: TcpListener,
    spec: ListenSpec,
    cfg_slot: Arc<crate::reload::ConfigSlot>,
    disp: Arc<D>,
    shutdown: Shutdown,
    tls: Option<TlsHandle>,
    tls_for: HashMap<SocketAddr, TlsHandle>,
) {
    loop {
        if shutdown.is_draining() {
            return;
        }
        // 每轮读一次当前配置快照：reload 换槽后，下一条连接即见新配置。
        let cfg = cfg_slot.current();
        let accepted = match tokio::time::timeout(ACCEPT_POLL, listener.accept()).await {
            Ok(res) => res,
            Err(_) => continue,
        };
        let (tcp, peer) = match accepted {
            Ok(v) => v,
            Err(e) => {
                telemetry::log(Level::Warn, "accept", &format!("accept 失败: {e}"));
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                continue;
            }
        };

        // 连接预算：检查与自增必须是同一个 CAS（try_conn_guard），与 h3 同口径。
        // 旧的先 active_conns() 判断、后 conn_guard() 自增在多 accept 任务并发时
        // 会超发（都读到 max-1 再各自自增）。guard move 进连接任务，drop 时减一。
        let Some(guard) = shutdown.try_conn_guard(cfg.max_connections as u64) else {
            telemetry::log(
                Level::Warn,
                "accept",
                &format!("连接数已达上限 {}，拒绝 {peer}", cfg.max_connections),
            );
            xorevia_telemetry::metrics::note_rejected_connection();
            drop(tcp);
            continue;
        };

        let _ = tcp.set_nodelay(true);
        // `$server_addr` / `$server_port`：accept 套接字的本地侧。TLS 包装后拿不到
        // 原套接字，所以必须在 accept 处取下来传进连接层。
        let local = tcp.local_addr().unwrap_or(peer);
        let cfg2 = cfg.clone();
        let disp2 = disp.clone();
        let sd = shutdown.clone();

        if spec.tls {
            // 按 `ListenSpec.addr` 选 acceptor：命中按地址表，否则沿用全局；
            // 都没有时保持旧行为（下面日志报错并关闭连接）。放在 cfg 块之外，
            // 让非 `tls` 编译也调用选路函数，避免它成为死代码。
            let acceptor = select_for_addr(spec.addr, &tls_for, &tls);
            #[cfg(feature = "tls")]
            {
                tokio::spawn(async move {
                    let _guard = guard;
                    let Some(acceptor) = acceptor else {
                        telemetry::log(
                            Level::Error,
                            "tls",
                            "该端点声明 TLS 但未配置证书，关闭连接",
                        );
                        return;
                    };
                    match tokio::time::timeout(cfg2.read_timeout, acceptor.accept(tcp)).await {
                        Ok(Ok(stream)) => {
                            // ALPN 分派：谈成 h2 才交给 xorevia-h2；其余（含未协商）走 HTTP/1.1。
                            // 谈成 h2 但运行时没开 http2 / 编译期没带 h2 feature 时**关闭连接**，
                            // 绝不用 1.1 报文去答复 h2 客户端。
                            if let Some(xorevia_tls::NegotiatedProtocol::H2) =
                                xorevia_tls::NegotiatedProtocol::from_alpn(
                                    stream.get_ref().1.alpn_protocol(),
                                )
                            {
                                #[cfg(feature = "h2")]
                                {
                                    if cfg2.http2 {
                                        let _stats = xorevia_core::stats::connection_opened();
                                        let _ = h2::serve(
                                            BoxedIo::new(stream),
                                            h2::Connection {
                                                peer,
                                                local,
                                                serial: xorevia_core::stats::next_connection_serial(),
                                                secure: true,
                                                // TLS 端点上 PROXY 头在加密层之前无意义，恒为直连。
                                                proxy_rewritten: false,
                                            },
                                            disp2,
                                            &cfg2,
                                            &sd,
                                            xorevia_h2::Start::Preface,
                                        )
                                        .await;
                                        return;
                                    }
                                }
                                telemetry::log(
                                    Level::Warn,
                                    "http2",
                                    &format!(
                                        "{peer} 协商到 h2，但 HTTP/2 未启用（需编译 feature `h2` 且 ServerConfig::http2 = true），关闭连接"
                                    ),
                                );
                                return;
                            }
                            conn::serve(BoxedIo::new(stream), peer, local, cfg2, disp2, sd, true)
                                .await;
                        }
                        Ok(Err(e)) => telemetry::log(
                            Level::Debug,
                            "tls",
                            &format!("握手失败 from {peer}: {e}"),
                        ),
                        Err(_) => {
                            telemetry::log(Level::Debug, "tls", &format!("握手超时 from {peer}"))
                        }
                    }
                });
            }
            #[cfg(not(feature = "tls"))]
            {
                // 选出的句柄与按地址表在这条路径上用不到，但必须显式消费：
                // 未编译 `tls` 时这些绑定否则会被判为未使用。
                let _ = (tcp, peer, tls, tls_for, acceptor, guard, cfg2, disp2, sd);
                telemetry::log(
                    Level::Error,
                    "server",
                    "端点声明 TLS 但框架未启用 tls feature，请开启后重新编译",
                );
                return;
            }
        } else {
            tokio::spawn(async move {
                let _guard = guard;
                conn::serve(tcp, peer, local, cfg2, disp2, sd, false).await;
            });
        }
    }
}

/// 绑定一个端点：`listeners > 1` 时按 `SO_REUSEPORT` 绑出同样数量的套接字。
///
/// 数量必须与配置一致：要么给满 n 个，要么在启动阶段失败（平台/feature 不支持、
/// 或内核拒绝复用端口），绝不"绑一个当 n 个用"。
fn bind_sockets(spec: &ListenSpec, cfg: &ServerConfig) -> std::io::Result<Vec<TcpListener>> {
    // 配置自检先跑：开了 PROXY 头却没有任何可信网段，等于把源地址判定交给对端自称。
    // 与 `listeners > 1` 那条一样，在绑定阶段失败而不是记一条 warning 后照跑。
    if let Err(msg) = cfg.validate() {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, msg));
    }
    let want = cfg.listeners.max(1);
    if want > 1 {
        // 用户明确要了多监听：平台/编译不支持就在启动阶段失败，绝不"绑一个当 n 个用"
        support_multi_listener(want)?;
    }
    let mut out = Vec::with_capacity(want);
    for idx in 0..want {
        match bind_one(spec, cfg) {
            Ok(l) => out.push(l),
            Err(e) if idx == 0 => return Err(e),
            Err(e) => {
                // 额外套接字绑不上（例如内核拒绝 REUSEPORT）也不能降级运行：
                // accept 并行度与 `listeners` 不符时，配置就成了假数字，宁可启动失败
                return Err(std::io::Error::new(
                    e.kind(),
                    format!("第 {} 个监听套接字绑定失败（{e}）", idx + 1),
                ));
            }
        }
    }
    Ok(out)
}

/// `listeners > 1` 的支持性检查（Unix + feature `reuseport`）。
///
/// 只在用户真的要求多监听时才说话：默认 `listeners == 1` 的部署在任何平台都正常启动。
/// 这里返回错误而不是 warning，是因为静默降级会让运维以为水平扩展已经生效。
#[cfg(unix)]
fn support_multi_listener(want: usize) -> std::io::Result<()> {
    if cfg!(feature = "reuseport") {
        return Ok(());
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        format!("listeners = {want} 依赖 SO_REUSEPORT，请启用 `reuseport` feature 后重新编译"),
    ))
}

/// 非 Unix 没有 SO_REUSEPORT：同一地址绑不出多个各自 accept 的套接字。
#[cfg(not(unix))]
fn support_multi_listener(want: usize) -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        format!(
            "SO_REUSEPORT 需要 Unix，当前平台不支持多监听套接字（listeners = {want}，请改回 1）"
        ),
    ))
}

/// 绑定单个监听套接字。
///
/// 所有平台与 feature 组合都走 socket2：`backlog` 是对外承诺的参数，
/// 而 `std::net::TcpListener::bind` 无法指定 backlog（只能用系统默认队列长度），
/// 只让一半路径生效等于把它变成假开关。
fn bind_one(spec: &ListenSpec, cfg: &ServerConfig) -> std::io::Result<TcpListener> {
    let domain = if spec.addr.is_ipv4() {
        socket2::Domain::IPV4
    } else {
        socket2::Domain::IPV6
    };
    let socket = socket2::Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP))?;
    if spec.addr.is_ipv6() {
        // v6 监听的 v4 兼容性必须由我们决定，不能跟随内核默认（两平台相反）：
        // 默认关 = IPV6_V6ONLY 1（nginx ipv6only=on）；dual_stack = 0（同收 v4）。
        // `set_only_v6` 对 IPv4 domain 套接字没有意义，也从未有人这么调。
        socket.set_only_v6(!cfg.dual_stack)?;
    }
    // Windows 上 SO_REUSEADDR 语义允许地址劫持，仅在 Unix 设置
    #[cfg(unix)]
    socket.set_reuse_address(true)?;
    #[cfg(unix)]
    if cfg.listeners > 1 {
        // 由内核按四元组哈希把连接分给多个套接字；开不成必须报错，不能"没开成也照跑"
        socket.set_reuse_port(true)?;
    }
    socket.set_nonblocking(true)?;
    socket.bind(&spec.addr.into())?;
    socket.listen(listen_backlog(cfg))?;
    let std_listener: std::net::TcpListener = socket.into();
    TcpListener::from_std(std_listener)
}

/// 绑定 HTTP/3（QUIC）的 UDP 监听套接字。
///
/// QUIC 的“连接”全在用户态，UDP 套接字只需要足够大的收发缓冲来吸收突发；
/// 返回值是已进入 tokio reactor 的 `UdpSocket`。
#[cfg(feature = "h3")]
fn bind_udp(addr: SocketAddr, cfg: &ServerConfig) -> std::io::Result<tokio::net::UdpSocket> {
    let domain = if addr.is_ipv4() {
        socket2::Domain::IPV4
    } else {
        socket2::Domain::IPV6
    };
    let socket = socket2::Socket::new(domain, socket2::Type::DGRAM, Some(socket2::Protocol::UDP))?;
    if addr.is_ipv6() {
        // 与 TCP 同一语义（`dual_stack`）：QUIC 的 v4 客户端在双栈监听上
        // 同样表现为 v4-mapped，不能跟随内核默认。
        socket.set_only_v6(!cfg.dual_stack)?;
    }
    #[cfg(unix)]
    socket.set_reuse_address(true)?;
    #[cfg(unix)]
    if cfg.listeners > 1 {
        socket.set_reuse_port(true)?;
    }
    socket.set_nonblocking(true)?;
    // 默认内核缓冲在突发下容易丢包；QUIC 会重传，但没必要让它重传
    let _ = socket.set_recv_buffer_size(1 << 20);
    let _ = socket.set_send_buffer_size(1 << 20);
    socket.bind(&addr.into())?;
    let std_socket: std::net::UdpSocket = socket.into();
    tokio::net::UdpSocket::from_std(std_socket)
}

/// 把 `backlog`（u32）换算成 `listen()` 的平台参数。
///
/// 字段是 u32、`listen()` 收平台 int：越界取 `i32::MAX` 而不是让它绕成负数
/// （负 backlog 在某些平台上直接报错，另一些平台会当成"未设置"）。
/// 内核还会按 `somaxconn` 再截一次，那是平台行为，不是我们把值改小了。
fn listen_backlog(cfg: &ServerConfig) -> i32 {
    i32::try_from(cfg.backlog).unwrap_or(i32::MAX)
}

/// 把一个已建立的 TCP 连接接入服务循环（测试与嵌入式启动用）。
pub async fn serve_existing<D: Dispatcher>(
    tcp: TcpStream,
    cfg: Arc<ServerConfig>,
    disp: Arc<D>,
    shutdown: Shutdown,
) {
    // 取不到对端地址时，占位地址要跟着本地侧的协议族走：
    // 过去恒填 `127.0.0.1:0`，会让一条 v6 连接被写成 v4 环回，名单与限流都跟着错
    let peer = tcp.peer_addr().unwrap_or_else(|_| {
        let v6 = matches!(tcp.local_addr(), Ok(l) if l.is_ipv6());
        if v6 {
            SocketAddr::new(std::net::IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED), 0)
        } else {
            SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 0)
        }
    });
    let local = tcp.local_addr().unwrap_or(peer);
    conn::serve(tcp, peer, local, cfg, disp, shutdown, false).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 抢占一个空闲端口（绑定后立即释放，交给被测绑定路径）。
    fn free_addr() -> SocketAddr {
        let l = std::net::TcpListener::bind("127.0.0.1:0").expect("bind 0");
        l.local_addr().expect("local_addr")
    }

    /// `backlog` 必须真的走到 `listen()`：本用例验证所有 feature 组合下都能绑定成功，
    /// 且不同取值都不会因为绕成负数而失败（队列长度本身不可移植观测，故不断言具体值）。
    /// 用 tokio 测试是因为 `TcpListener::from_std` 需要 reactor 上下文。
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn bind_honours_backlog_on_every_path() {
        for backlog in [0u32, 8, 1024, u32::MAX] {
            let addr = free_addr();
            let cfg = ServerConfig {
                backlog,
                ..ServerConfig::default()
            };
            let listener = bind_one(&ListenSpec::plain(addr), &cfg)
                .unwrap_or_else(|e| panic!("backlog={backlog} 绑定失败: {e}"));
            assert_eq!(listener.local_addr().expect("local_addr"), addr);
            assert_eq!(
                listen_backlog(&cfg),
                i32::try_from(backlog).unwrap_or(i32::MAX)
            );
        }
    }

    /// 抢占一个空闲 IPv6 端口（绑定后立即释放，交给被测绑定路径）。
    fn free_v6_port() -> u16 {
        let l = std::net::TcpListener::bind("[::1]:0").expect("bind v6 0");
        l.local_addr().expect("local_addr").port()
    }

    /// 默认（`dual_stack = false`）= 显式 `IPV6_V6ONLY = 1`（nginx `ipv6only=on`）：
    /// v6 客户端正常，v4 客户端必须连不上。这一行为不再跟随内核默认
    /// （Linux 与 Windows 的默认相反），两个平台钉成同一份确定性。
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn ipv6_listener_defaults_to_v6_only() {
        let port = free_v6_port();
        let cfg = ServerConfig::default();
        let listener =
            bind_one(&ListenSpec::plain(format!("[::]:{port}").parse().unwrap()), &cfg)
                .expect("v6 绑定必须成功");
        let port = listener.local_addr().unwrap().port();
        let v6 = std::net::TcpStream::connect_timeout(
            &format!("[::1]:{port}").parse().unwrap(),
            std::time::Duration::from_secs(2),
        );
        assert!(v6.is_ok(), "v6 客户端必须能连上 [::] 监听");
        let v4 = std::net::TcpStream::connect_timeout(
            &format!("127.0.0.1:{port}").parse().unwrap(),
            std::time::Duration::from_secs(2),
        );
        assert!(v4.is_err(), "默认 ipv6only=on：v4 客户端不得连上 [::] 监听");
    }

    /// `dual_stack = true`（nginx `ipv6only=off`）：同一端口上 v4 与 v6 客户端都连得上。
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn dual_stack_listener_accepts_v4_and_v6() {
        let port = free_v6_port();
        let cfg = ServerConfig {
            dual_stack: true,
            ..ServerConfig::default()
        };
        let listener =
            bind_one(&ListenSpec::plain(format!("[::]:{port}").parse().unwrap()), &cfg)
                .expect("dual_stack 绑定必须成功");
        let port = listener.local_addr().unwrap().port();
        for host in ["127.0.0.1", "[::1]"] {
            let stream = std::net::TcpStream::connect_timeout(
                &format!("{host}:{port}").parse().unwrap(),
                std::time::Duration::from_secs(2),
            );
            assert!(stream.is_ok(), "dual_stack=true：{host} 必须能连上同一端口");
        }
    }

    /// `backlog` 是 u32 而 `listen()` 收平台 int：越界必须饱和取值，不能绕成负数。
    #[test]
    fn oversized_backlog_saturates_instead_of_wrapping() {
        let cfg = ServerConfig {
            backlog: u32::MAX,
            ..ServerConfig::default()
        };
        assert_eq!(listen_backlog(&cfg), i32::MAX);
    }

    /// 多监听的支持性检查只在用户真的要求 `listeners > 1` 时说话，
    /// 且必须**返回错误**而不是 warning（静默降级会让 `listeners` 变成假开关）。
    #[test]
    fn multi_listener_support_is_reported_not_silently_ignored() {
        #[cfg(unix)]
        {
            // Unix + feature：允许；Unix 无 feature：必须失败
            assert_eq!(
                support_multi_listener(2).is_ok(),
                cfg!(feature = "reuseport")
            );
        }
        #[cfg(not(unix))]
        {
            let err = support_multi_listener(2).expect_err("非 Unix 绑不出多个监听套接字");
            assert_eq!(err.kind(), std::io::ErrorKind::Unsupported);
            assert!(
                err.to_string().contains("SO_REUSEPORT"),
                "错误信息要说明原因，实际：{err}"
            );
        }
    }

    /// 默认配置（`listeners == 1`）在任何平台都应正常绑定；
    /// 要求多监听时 `bind_sockets` 要么给满 n 个套接字，要么失败——绝不返回 1 个。
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn bind_sockets_never_returns_fewer_sockets_than_asked() {
        let addr = free_addr();
        let one = ServerConfig::default();
        let got = bind_sockets(&ListenSpec::plain(addr), &one).expect("默认配置必须能绑定");
        assert_eq!(got.len(), 1);
        drop(got);

        let spec = ListenSpec::plain(free_addr());
        let multi = ServerConfig {
            listeners: 2,
            ..ServerConfig::default()
        };
        if let Ok(listeners) = bind_sockets(&spec, &multi) {
            assert_eq!(
                listeners.len(),
                2,
                "少一个套接字就等于 accept 并行度对不上配置"
            );
        }
        // 平台/feature 不支持：绑定阶段就失败（错误内容另有用例断言）
    }

    /// 选路：命中按地址挂载的 acceptor，查不到回退全局，都没有则 `None`。
    /// 用 `u32` 占位类型验证纯函数，不必构造真实 `TlsAcceptor` / 起监听器。
    #[test]
    fn select_for_addr_prefers_per_addr_then_falls_back_to_global() {
        let a: SocketAddr = "127.0.0.1:8443".parse().unwrap();
        let b: SocketAddr = "127.0.0.1:8444".parse().unwrap();
        let c: SocketAddr = "127.0.0.1:9443".parse().unwrap();
        let mut per_addr = HashMap::new();
        per_addr.insert(a, 1u32);
        per_addr.insert(b, 2u32);
        let global = Some(9u32);
        assert_eq!(select_for_addr(a, &per_addr, &global), Some(1));
        assert_eq!(select_for_addr(b, &per_addr, &global), Some(2));
        // 未登记的地址：回退全局
        assert_eq!(select_for_addr(c, &per_addr, &global), Some(9));
        // 全局也没配：None（端点声明 TLS 却无证书，旧行为关闭连接）
        let no_global: Option<u32> = None;
        assert_eq!(select_for_addr(c, &per_addr, &no_global), None);
    }

    /// 不传 `with_tls_for`（按地址表为空）时，选路完全沿用全局 acceptor，
    /// 保证"行为零变化"这条约束成立。
    #[test]
    fn empty_per_addr_table_keeps_global_behaviour_unchanged() {
        let a: SocketAddr = "127.0.0.1:8443".parse().unwrap();
        let per_addr: HashMap<SocketAddr, u32> = HashMap::new();
        assert_eq!(select_for_addr(a, &per_addr, &Some(7)), Some(7));
        let no_global: Option<u32> = None;
        assert_eq!(select_for_addr(a, &per_addr, &no_global), None);
    }
}
