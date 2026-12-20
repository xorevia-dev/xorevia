//! 独立版（默认发行版，库形态）：把共享装配暴露成一个"进程级"入口。
//!
//! 本 crate 是仓库的**默认发行版**（根 `Cargo.toml` 的 `default-members`），
//! 仓库根裸跑 `cargo run` 启动的就是它；Lyra 内嵌版是另一种进程形态。
//!
//! 与 [`xorevia_app_shared`] 的关系：所有路由/中间件/静态规则都在共享层，
//! 本 crate 只决定**进程怎么起**。之所以还要一个 lib 而不是只有 bin：
//! 集成测试需要复用同一套 `serve()`，否则"测试跑的是 A、生产跑的是 B"。
//!
//! 定位：像 nginx 一样，一条命令起一个纯 API 服务，**默认不托管前端产物**
//! （`[static] enabled = true` 可打开，见 [`config`]）。
//!
//! ## 配置文件（本 crate 是全仓唯一允许读配置文件的地方）
//!
//! 默认读取工作目录的 [`DEFAULT_CONFIG_PATH`]（存在才读，不存在 = 全默认，
//! 行为与历史版本完全一致）；`--config <path>` 指定其它路径，`--check` 只校验
//! 不启动。选项丰富度对标 nginx（listen / worker / backlog / 各类超时 /
//! keepalive / TLS / SNI / mTLS / 限流 / 压缩 / 静态托管 / 面板开关），
//! 逐项映射到既有真实旋钮，schema 与校验见 [`config`] 模块。

use xorevia::prelude::*;

#[cfg(feature = "apache-conf")]
pub mod apache_conf;
#[cfg(feature = "caddy-conf")]
pub mod caddy_conf;
pub mod config;
#[cfg(feature = "nginx-conf")]
pub mod nginx_conf;

pub use config::{DEFAULT_CONFIG_PATH, StandaloneConfig};
pub use xorevia_app_shared::state::AppState;
pub use xorevia_app_shared::{LISTEN_ADDR, SERVICE_NAME, StaticMode, build_with};

/// 配置来源（SIGHUP 重载要按**同一种语法**重新读取）。
#[derive(Clone, Debug)]
pub enum ConfigSource {
    Toml(std::path::PathBuf),
    #[cfg(feature = "nginx-conf")]
    Nginx(std::path::PathBuf),
    #[cfg(feature = "caddy-conf")]
    Caddy(std::path::PathBuf),
    #[cfg(feature = "apache-conf")]
    Apache(std::path::PathBuf),
}

impl ConfigSource {
    fn load(&self) -> Result<StandaloneConfig, String> {
        match self {
            ConfigSource::Toml(path) => StandaloneConfig::load(path),
            #[cfg(feature = "nginx-conf")]
            ConfigSource::Nginx(path) => {
                // SIGHUP / `-s reload` 走这条路径：语法翻译本身不判部署形态，
                // 所以必须在这里补上 TOML `load()` 同款的第二道闸，否则
                // "先起一份合规配置，再热重载成公网监听无令牌"就绕过去了。
                let cfg = crate::nginx_conf::load_nginx_conf(path)?;
                cfg.check_exposed_admin_surface()
                    .map_err(|e| format!("config {}: {e}", path.display()))?;
                Ok(cfg)
            }
            #[cfg(feature = "caddy-conf")]
            ConfigSource::Caddy(path) => {
                let cfg = crate::caddy_conf::load_caddyfile(path)?;
                cfg.check_exposed_admin_surface()
                    .map_err(|e| format!("config {}: {e}", path.display()))?;
                Ok(cfg)
            }
            #[cfg(feature = "apache-conf")]
            ConfigSource::Apache(path) => {
                let cfg = crate::apache_conf::load_apache_conf(path)?;
                cfg.check_exposed_admin_surface()
                    .map_err(|e| format!("config {}: {e}", path.display()))?;
                Ok(cfg)
            }
        }
    }
}

/// 配置里"启动时冻结"的字段签名。
///
/// 这些字段决定监听套接字/worker/QUIC 端点的形态，运行中改变需要重新绑定与
/// 重建任务组；reload 回调发现签名变化时拒绝换入，避免出现"配置写了新端口、
/// 服务却还在旧端口"的假重载（与既有 `[stream]`、`[mail]` 变更拒绝同口径）。
type SocketSignature = (
    Vec<String>,
    Option<usize>,
    Option<u32>,
    Option<bool>,
    Option<bool>,
    Vec<String>,
    Vec<String>,
);

/// 从配置生成 socket 级热重载用的监听端点列表。
/// 与 `assemble()` 的明/TLS 端点构造保持同一口径：明文来自 `server.listen`，
/// TLS 端点来自 `[tls].listen` 与 `[[tls.sni]].listen`，均带 `secure` 标记。
/// SNI 端点必须原样保留在重绑列表中；其地址集合若变化会在提交前被拒绝，
/// 因为运行时仍持有启动期的 per-address acceptor 映射。
fn build_listens(cfg: &StandaloneConfig) -> Result<Vec<xorevia::ListenSpec>, String> {
    let mut out = Vec::new();
    for addr in cfg.listen_addrs() {
        let socket = addr
            .parse::<std::net::SocketAddr>()
            .map_err(|e| format!("监听地址无效 {addr}: {e}"))?;
        out.push(xorevia::ListenSpec::plain(socket));
    }
    #[cfg(feature = "tls")]
    if let Some(t) = &cfg.tls {
        for addr in &t.listen {
            let socket = addr
                .parse::<std::net::SocketAddr>()
                .map_err(|e| format!("TLS 监听地址无效 {addr}: {e}"))?;
            out.push(xorevia::ListenSpec::secure(socket));
        }
        for addr in t.sni.iter().filter_map(|v| v.listen.as_deref()) {
            let socket = addr
                .parse::<std::net::SocketAddr>()
                .map_err(|e| format!("TLS SNI 监听地址无效 {addr}: {e}"))?;
            out.push(xorevia::ListenSpec::secure(socket));
        }
    }
    Ok(out)
}

/// reload 装配成功后的统一落点：换派发器、换配置槽、刷证书。
/// socket 级变更时先等 rebind 成功再提交，避免"派发器换了但监听没换"的半截状态。
#[allow(clippy::too_many_arguments)]
fn apply_reload_success(
    cfg: &StandaloneConfig,
    next: App<AppState>,
    sc: xorevia::ServerConfig,
    slot: &std::sync::Arc<xorevia::server::Reloadable<App<AppState>>>,
    cfg_slot: &std::sync::Arc<xorevia::server::reload::ConfigSlot>,
    #[cfg(feature = "tls")] tls_handle: Option<std::sync::Arc<xorevia::TlsAcceptor>>,
) {
    // SIGHUP 重载也应用 `[i18n]`：换配置成功后，新请求的错误消息跟随新语言。
    // 校验已在 reload 入口做过；这里失败只告警，不把已完成的配置切换回滚。
    if let Err(e) = cfg.i18n.install() {
        eprintln!("reload: 语言配置未生效: {e}");
    }
    slot.replace(std::sync::Arc::new(next));
    cfg_slot.replace(sc);
    #[cfg(feature = "tls")]
    if let Some(handle) = tls_handle.clone()
        && let Some(t) = cfg.tls.as_ref()
    {
        let sni: Vec<(String, std::path::PathBuf, std::path::PathBuf)> = t
            .sni
            .iter()
            .flat_map(|e| {
                e.domains
                    .iter()
                    .map(|d| (d.clone(), e.cert.clone(), e.key.clone()))
            })
            .collect();
        let files = xorevia::server::reload::TlsCertFiles {
            default_cert: &t.cert,
            default_key: &t.key,
            sni: &sni,
        };
        let (ok, failed) = xorevia::server::reload::reload_tls(&handle, &files);
        if failed == 0 {
            println!("reload: TLS 证书已刷新（{ok} 项）");
        } else {
            eprintln!("reload: TLS 证书部分刷新失败（成功 {ok}，失败 {failed}），失败项保留旧证书");
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn commit_reload(
    cfg: StandaloneConfig,
    next: App<AppState>,
    slot: std::sync::Arc<xorevia::server::Reloadable<App<AppState>>>,
    cfg_slot: std::sync::Arc<xorevia::server::reload::ConfigSlot>,
    current_socket: std::sync::Arc<tokio::sync::Mutex<SocketSignature>>,
    generation: std::sync::Arc<std::sync::atomic::AtomicU64>,
    rebind_tx: tokio::sync::mpsc::UnboundedSender<xorevia::server::RebindRequest>,
    #[cfg(feature = "tls")] tls_handle: Option<std::sync::Arc<xorevia::TlsAcceptor>>,
) {
    use std::sync::atomic::Ordering;

    let mut sc = xorevia::ServerConfig::default();
    cfg.apply_server(&mut sc);
    let target_signature = socket_signature(&cfg);
    let revision = generation.fetch_add(1, Ordering::AcqRel) + 1;

    // 回调是同步的：spawn 一个任务串行提交。锁内重新比较实际监听签名，
    // 防止连续 reload 的 A→B→A 被启动基线误判，也防止多个异步 rebind 交叉提交。
    tokio::spawn(async move {
        let mut current = current_socket.lock().await;
        // 新通知已经进入提交队列时，旧任务即使先拿到锁也不能覆盖新配置。
        if revision != generation.load(Ordering::Acquire) {
            return;
        }
        let needs_rebind = target_signature != *current;
        if needs_rebind {
            #[cfg(feature = "tls")]
            if (!target_signature.5.is_empty() || !target_signature.6.is_empty())
                && tls_handle.is_none()
            {
                eprintln!(
                    "reload: 新增/变更 TLS 监听需要启动期 acceptor，当前进程没有；保留旧配置与旧监听"
                );
                return;
            }
            if let Err(e) = ensure_sni_listen_unchanged(&current.6, &target_signature.6) {
                eprintln!("reload: {e}；保留旧配置与旧监听");
                return;
            }
            // 等锁期间当前监听可能已被前一次提交改变，因此端点必须在锁内生成；
            // 地址非法时保留旧配置，且不推进签名。
            let listens = match build_listens(&cfg) {
                Ok(listens) => listens,
                Err(e) => {
                    eprintln!("reload: 监听地址无效，保留旧配置: {e}");
                    return;
                }
            };
            let (resp_tx, resp_rx) = tokio::sync::oneshot::channel();
            if rebind_tx
                .send(xorevia::server::RebindRequest {
                    cfg: sc.clone(),
                    listens,
                    resp: resp_tx,
                })
                .is_err()
            {
                eprintln!("reload: rebind 通道已关闭，服务正在退出，保留旧配置");
                return;
            }
            match resp_rx.await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    eprintln!("reload: {e}；保留旧配置");
                    return;
                }
                Err(_) => {
                    eprintln!("reload: rebind 响应丢失，保留旧配置");
                    return;
                }
            }
            // rebind 已成功：即使本任务随后因通知过期而放弃应用配置，
            // 实际监听也已经变成 target，必须如实推进签名。否则新目标若等于
            // 启动时的旧地址，会被误判为无需重绑而继续监听错误端口。
            *current = target_signature.clone();
            if revision != generation.load(Ordering::Acquire) {
                return;
            }
        }

        apply_reload_success(
            &cfg,
            next,
            sc,
            &slot,
            &cfg_slot,
            #[cfg(feature = "tls")]
            tls_handle,
        );
        *current = target_signature;
        if needs_rebind {
            println!("reload: 已换上新配置（含 socket 级重绑，连接级即时生效）");
        } else {
            println!("reload: 已换上新配置（连接级参数即时生效，监听套接字不变）");
        }
    });
}

/// per-vhost SNI acceptor 只在启动时构造；重绑可以复用它，但不能改变其地址集合。
/// 顺序不影响实际选路，因此先排序再比较，避免仅调整配置数组顺序就触发拒绝。
fn ensure_sni_listen_unchanged(current: &[String], target: &[String]) -> Result<(), String> {
    let mut current = current.to_vec();
    let mut target = target.to_vec();
    current.sort();
    target.sort();
    if current == target {
        Ok(())
    } else {
        Err("[[tls.sni]].listen 的新增、删除或迁移需要重启进程（运行时 acceptor 映射尚未支持重建）".into())
    }
}

fn socket_signature(cfg: &StandaloneConfig) -> SocketSignature {
    let s = &cfg.server;
    let tls_listen = cfg
        .tls
        .as_ref()
        .map(|t| t.listen.clone())
        .unwrap_or_default();
    let sni_listen = cfg
        .tls
        .as_ref()
        .map(|t| {
            t.sni
                .iter()
                .filter_map(|v| v.listen.clone())
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    (
        s.listen.clone(),
        s.listeners,
        s.backlog,
        s.dual_stack,
        s.http3,
        tls_listen,
        sni_listen,
    )
}

pub fn serve() -> std::io::Result<()> {
    let cfg = match StandaloneConfig::load_default_path() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("配置文件无效: {e}");
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, e));
        }
    };
    // 默认路径存在时把路径带进来：SIGHUP 才能重新读文件（否则只能重放内存里的旧值）
    let path = std::path::PathBuf::from(DEFAULT_CONFIG_PATH);
    if path.exists() {
        serve_with_source(cfg, Some(ConfigSource::Toml(path)))
    } else {
        serve_with(cfg)
    }
}

/// 按给定配置起服务（`--config` 的入口；测试也走这里保证同一条路径）。
///
/// 不知道配置来源路径 → 没有 SIGHUP 热重载（只能重放同一份内存配置，没有意义）。
pub fn serve_with(cfg: StandaloneConfig) -> std::io::Result<()> {
    serve_with_source(cfg, None)
}

/// 单进程热重载版入口：登记 `SIGHUP` 后重新读 `source` 指向的文件。
///
/// 语义按已批准的口径收窄（不是 nginx master/worker）：
/// - 监听签名变化时按需重绑主明文/TLS 套接字；`ServerConfig` 随新配置生效，
///   TLS acceptor 本身不重建（证书另行热加载），per-vhost SNI 地址/参数变更需重启；
/// - 新配置解析/装配失败 → 打日志并**保留旧应用**，绝不让进程退出；
/// - 已在处理的请求跑完旧应用，新连接看到新应用（见 `xorevia_rt::reload`）。
/// - Windows 没有 `SIGHUP`，但 `ReloadHub` 把 `-s reload` 转成同一个回调，
///   `spawn_sighup` 在两个平台都返回 `Some`（reload 全平台可用，不再有
///   "本平台不支持 SIGHUP"这回事）。
pub fn serve_with_source(
    cfg: StandaloneConfig,
    source: Option<ConfigSource>,
) -> std::io::Result<()> {
    // 所有启动路径的唯一汇合点（--config / --nginx-conf / 默认 / 嵌入宿主
    // 直接传内存配置）。配置读取入口各自校验容易漏掉一条，这里再兜一次：
    // 只要这份配置会把管理面挂到公网且没有令牌，就不许起服务。
    if let Err(e) = cfg.check_exposed_admin_surface() {
        eprintln!("配置部署形态校验失败: {e}");
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, e));
    }
    // 语言包必须在起服务前注册：错误响应在连接层就会构造，晚一步就会先吐英文。
    // `--check` 走 `validate`，这里覆盖直接调用 `serve_with` 的宿主/测试。
    if let Err(e) = cfg.i18n.install() {
        eprintln!("语言配置无效: {e}");
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, e));
    }
    let level = cfg.log_level();
    let service = cfg
        .server
        .service_name
        .clone()
        .unwrap_or_else(|| SERVICE_NAME.to_string());

    Runtime::new()
        .worker_threads(worker_count(&cfg))
        .thread_prefix(service.clone())
        .run(async move {
            set_level(level);
            let gov = match cfg.assembly_config() {
                Ok(g) => g,
                Err(e) => {
                    eprintln!("配置装配失败: {e}");
                    std::process::exit(2);
                }
            };
            let state = AppState::new();

            let app = match assemble(&cfg, &service, &gov, state.clone()) {
                Ok(a) => a,
                Err(e) => {
                    eprintln!("启动装配失败: {e}");
                    std::process::exit(1);
                }
            };

            let tls_note = if cfg.tls.is_some() { " + TLS" } else { "" };
            println!(
                "xorevia 监听 {}{tls_note}（service={service}，面板={}，静态={}）",
                cfg.listen_addrs().join(", "),
                cfg.panel_enabled(),
                matches!(cfg.static_mode(), StaticMode::Enabled { .. }),
            );

            let (server, slot) = app.build_reloadable_server().map_err(|e| {
                std::io::Error::new(std::io::ErrorKind::InvalidInput, e.to_string())
            })?;
            // 配置槽：SIGHUP 校验通过后换入新 ServerConfig，让连接级参数
            // （超时/上限/头部/server_name 等）不重启生效。
            let cfg_slot = server.config_slot();
            // socket 级热重载通道：监听地址/backlog/QUIC 端点变化时请求 run 重新绑定。
            let rebind_tx = server.rebind_sender();

            // 邮件代理：独立监听器，与本进程的 HTTP 服务共享同一个 tokio 运行时。
            // 与 HTTP 监听端一样，SIGHUP 只重载应用层配置，**不重建 mail 监听器**
            // （改 `[mail]` 需重启进程），避免热重载时静默换掉在途会话的上游语义。
            #[cfg(feature = "mail")]
            let mail_task = if cfg.mail.is_some() {
                let mail_server = match cfg.mail_server() {
                    Ok(Some(s)) => s,
                    Ok(None) => unreachable!("[mail] presence checked above"),
                    Err(e) => {
                        eprintln!("mail 配置无效: {e}");
                        std::process::exit(2);
                    }
                };
                let mail_service = match mail_server.bind().await {
                    Ok(s) => s,
                    Err(e) => {
                        eprintln!("mail 监听失败: {e}");
                        std::process::exit(1);
                    }
                };
                let listeners = mail_service
                    .listeners()
                    .iter()
                    .map(|(addr, protocol, starttls)| {
                        format!("{addr}({protocol},{})", starttls.as_str())
                    })
                    .collect::<Vec<_>>()
                    .join(", ");
                println!("xorevia mail 监听 {listeners}（SIGHUP 不重建邮件监听器）");
                Some(tokio::spawn(async move {
                    if let Err(e) = mail_service.run().await {
                        xorevia::telemetry::error("mail", &format!("mail 服务退出: {e}"));
                    }
                }))
            } else {
                None
            };

            // 四层代理：与 HTTP / mail 共用同一个 tokio 运行时。与 mail 同口径，
            // SIGHUP 只重载应用层配置，**不重建 stream 监听器**；下面还会显式拦截
            // `[stream]` 变更，避免"看着重载成功了、实际还在跑旧四层配置"。
            #[cfg(feature = "stream")]
            let stream_task = if cfg.stream.is_some() {
                let stream = match cfg.build_stream() {
                    Ok(Some(s)) => s,
                    Ok(None) => unreachable!("[stream] presence checked above"),
                    Err(e) => {
                        eprintln!("stream 配置无效: {e}");
                        std::process::exit(2);
                    }
                };
                let bound = match stream.bind().await {
                    Ok(s) => s,
                    Err(e) => {
                        eprintln!("stream 监听失败: {e}");
                        std::process::exit(1);
                    }
                };
                let listeners = bound
                    .local_addrs()
                    .iter()
                    .map(|addr| addr.to_string())
                    .collect::<Vec<_>>()
                    .join(", ");
                println!("xorevia stream 监听 {listeners}（SIGHUP 不重建四层监听器）");
                Some(tokio::spawn(async move {
                    if let Err(e) = bound.serve().await {
                        xorevia::telemetry::error("stream", &format!("stream 服务退出: {e}"));
                    }
                }))
            } else {
                None
            };

            // TLS 证书热更新句柄：监听套接字与 acceptor 不重建，SIGHUP 时只换
            // acceptor 内部的证书快照。未配置 TLS / 未编译 `tls` 时为 None。
            #[cfg(feature = "tls")]
            let tls_handle = server.tls_acceptor();

            // SIGHUP 热重载：只在有配置来源路径时登记；失败只打日志、保留旧应用。
            let baseline_stream = cfg.stream.clone();
            // 当前实际监听签名：重绑成功后才随串行提交前移；提交任务在锁内
            // 重新比较，避免连续 reload 使用启动时的旧地址或交叉提交。
            let current_socket =
                std::sync::Arc::new(tokio::sync::Mutex::new(socket_signature(&cfg)));
            let reload_generation = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
            let baseline_worker = cfg.server.worker_threads;
            let _reload = source.and_then(|src| {
                let state = state.clone();
                let service = service.clone();
                let cfg_slot = cfg_slot.clone();
                let rebind_tx = rebind_tx.clone();
                let baseline_stream = baseline_stream.clone();
                let current_socket = current_socket.clone();
                let reload_generation = reload_generation.clone();
                xorevia::server::reload::spawn_sighup(move || {
                    let cfg = match src.load() {
                        Ok(c) => c,
                        Err(e) => {
                            eprintln!("reload: 配置文件无效，继续使用旧配置: {e}");
                            return;
                        }
                    };
                    if cfg.stream != baseline_stream {
                        eprintln!(
                            "reload: [stream] 变更需要重启进程（四层监听器不随 SIGHUP 重建），继续使用旧配置"
                        );
                        return;
                    }
                    if cfg.server.worker_threads != baseline_worker {
                        eprintln!(
                            "reload: worker_threads 变更需要重建 tokio runtime（运行中无法改变），保留旧配置（请重启进程）"
                        );
                        return;
                    }
                    if let Err(e) = cfg.check_feature_compatibility(&xorevia::enabled_features()) {
                        eprintln!("reload: 配置与编译特性不兼容，继续使用旧配置: {e}");
                        return;
                    }
                    let gov = match cfg.assembly_config() {
                        Ok(g) => g,
                        Err(e) => {
                            eprintln!("reload: 配置装配失败，继续使用旧配置: {e}");
                            return;
                        }
                    };
                    match assemble(&cfg, &service, &gov, state.clone()) {
                        Ok(next) => {
                            commit_reload(
                                cfg,
                                next,
                                slot.clone(),
                                cfg_slot.clone(),
                                current_socket.clone(),
                                reload_generation.clone(),
                                rebind_tx.clone(),
                                #[cfg(feature = "tls")]
                                tls_handle.clone(),
                            );
                        }
                        Err(e) => {
                            eprintln!("reload: 装配失败，继续使用旧配置: {e}");
                        }
                    }
                })
            });
            if _reload.is_none() {
                // hub 全平台可用：这里只因"没有配置来源路径"而缺席，
                // 不再有"本平台不支持 SIGHUP"这回事。
                println!("热重载未启用（无配置来源路径；-s reload 仍可触发已登记的回调）");
            }

            // 单进程 + 配置了 pid → 起回环控制通道，把 `-s` 的命令分发到本进程
            // 的真实落点。worker 模式（XOREVIA_WORKER=1）由 master 统一控制，这里
            // 不能再绑同一个 .ctl 端口，否则多个 worker 会抢控制入口。
            let shutdown = server.shutdown().clone();
            if let Some(pid_path) = cfg.server.pid.clone()
                && std::env::var_os("XOREVIA_WORKER").is_none()
            {
                match xorevia::server::ControlServer::bind(&pid_path).await {
                    Ok(ctl) => {
                        // pid 文件与 .ctl 端口文件都由各自的 Drop "仅删自己"清理；
                        // PidFile 移进循环保活，服务退出时才随 task 一起 drop。
                        let pid_file = xorevia::server::PidFile::new(pid_path.clone());
                        if let Err(e) = pid_file.write() {
                            eprintln!("写 pid 文件 {} 失败: {e}", pid_path.display());
                        }
                        println!(
                            "xorevia 控制通道已就绪（pid={}，ctl={}）",
                            pid_path.display(),
                            ctl.ctl_path().display()
                        );
                        tokio::spawn(async move {
                            let _pid_file = pid_file; // 保活到循环结束
                            loop {
                                match ctl.recv().await {
                                    Ok(xorevia::server::ControlSignal::Reload) => {
                                        xorevia::server::reload::trigger_reload();
                                    }
                                    Ok(xorevia::server::ControlSignal::Reopen) => {
                                        xorevia_core::trigger_reopen();
                                    }
                                    Ok(xorevia::server::ControlSignal::Stop) => {
                                        shutdown.fast_stop();
                                    }
                                    Ok(xorevia::server::ControlSignal::Quit) => {
                                        shutdown.trigger();
                                    }
                                    Ok(xorevia::server::ControlSignal::Ping) => {}
                                    Err(e) => {
                                        // 单条坏连接（未知命令 / 读超时）不该终止控制循环。
                                        eprintln!("控制通道命令无效: {e}");
                                    }
                                }
                            }
                        });
                    }
                    Err(e) => {
                        eprintln!("控制通道绑定失败（{}）: {e}", pid_path.display());
                    }
                }
            }

            // worker 模式：master 通过 stdin 广播同一组命令。没有这个落点，
            // `-s reload/reopen` 只会到 master、worker 侧永远不生效（假开关）。
            if std::env::var_os("XOREVIA_WORKER").is_some() {
                let shutdown = server.shutdown().clone();
                std::thread::spawn(move || {
                    use std::io::BufRead;
                    for line in std::io::stdin().lock().lines() {
                        let Ok(line) = line else { break };
                        match line.trim().to_ascii_uppercase().as_str() {
                            "RELOAD" => xorevia::server::reload::trigger_reload(),
                            "REOPEN" => xorevia_core::trigger_reopen(),
                            "STOP" => shutdown.fast_stop(),
                            "QUIT" => shutdown.trigger(),
                            _ => {}
                        }
                    }
                });
            }

            let result = server.run().await;
            // HTTP 服务已停止（信号或错误），后台代理任务不再有用；运行时随后收尾。
            #[cfg(feature = "mail")]
            if let Some(task) = mail_task {
                task.abort();
            }
            #[cfg(feature = "stream")]
            if let Some(task) = stream_task {
                task.abort();
            }
            result
        })
}

/// 把一份已校验的配置装配成应用（启动与 SIGHUP 重载共用同一份逻辑）。
///
/// 监听地址/TLS 的失败返回 `Err`，由调用方决定"启动期退出"还是"重载期保留旧应用"。
fn assemble(
    cfg: &StandaloneConfig,
    service: &str,
    gov: &xorevia_app_shared::AssemblyConfig,
    state: AppState,
) -> Result<App<AppState>, String> {
    let mut app = build_with(state, cfg.static_mode(), service, gov);

    // 服务端参数：在共享层默认值之上**增量覆盖**配置给过的字段
    // （不能整体替换 `*c = …`——共享层装配里已设置 service_name 等值，
    // 整体替换会把未配置的字段悄悄重置回框架默认）
    app = app.configure(|c| cfg.apply_server(c));

    // 明文端点（空 = 默认 127.0.0.1:8080）
    for addr in cfg.listen_addrs() {
        app = app
            .listen_str(&addr)
            .map_err(|e| format!("监听地址无效 {addr}: {e}"))?;
    }

    // TLS 端点：`[tls]` 存在且 feature 编译进来才走这里；
    // 未编译时配置校验已在上游报错，这里不会静默跳过
    #[cfg(feature = "tls")]
    if let Some(t) = &cfg.tls {
        let tls = cfg.tls_config().map_err(|e| format!("TLS 配置无效: {e}"))?;
        app = app.tls(tls);
        for addr in &t.listen {
            // 必须用 `listen_tls`：`listen_str` 建的是**明文**端点，
            // 而 `[tls].listen` 的地址必须带 `secure` 标记，否则 acceptor
            // 不会生效（`Alt-Svc` 与 QUIC 也依赖该标记）。
            let socket = addr
                .parse::<std::net::SocketAddr>()
                .map_err(|e| format!("TLS 监听地址无效 {addr}: {e}"))?;
            app = app.listen_tls(socket);
        }
        // per-vhost TLS：同端口按 SNI 切协议/套件是 rustls 结构做不到的，
        // 等价路径是给该 vhost 一个独立 listen 端点 + 一份独立 acceptor。
        for (addr, vcfg) in cfg.per_vhost_tls_configs()? {
            app = app.listen_tls(addr).tls_for(addr, vcfg);
        }
    }

    Ok(app)
}

/// worker 数：配置给了就用（钳到 ≥2，与 `ServerConfig::with_workers` 同口径）；
/// 没给就回落 `available_parallelism`（与 `Runtime`/`ServerConfig` 的默认一致）。
fn worker_count(cfg: &StandaloneConfig) -> usize {
    cfg.server
        .worker_threads
        .unwrap_or_else(|| {
            std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(2)
        })
        .max(2)
}

#[cfg(test)]
mod reload_commit_tests {
    use std::sync::Arc;
    use std::time::Duration;

    use super::*;

    fn config_at(port: u16) -> StandaloneConfig {
        let mut cfg = StandaloneConfig::default();
        cfg.server.listen = vec![format!("127.0.0.1:{port}")];
        cfg
    }

    #[test]
    fn sni_listen_changes_require_restart_but_reordering_is_harmless() {
        let current = vec!["127.0.0.1:9443".to_string()];
        assert!(ensure_sni_listen_unchanged(&current, &current).is_ok());
        assert!(
            ensure_sni_listen_unchanged(
                &["a:1".to_string(), "b:2".to_string()],
                &["b:2".to_string(), "a:1".to_string()],
            )
            .is_ok()
        );
        assert!(ensure_sni_listen_unchanged(&current, &[]).is_err());
        assert!(ensure_sni_listen_unchanged(&current, &["127.0.0.1:9444".to_string()]).is_err());
    }

    #[cfg(feature = "tls")]
    #[tokio::test]
    async fn tls_target_without_startup_acceptor_is_rejected_before_rebind() {
        let a = config_at(19091);
        let mut b = config_at(19092);
        b.tls = Some(crate::config::TlsSection {
            listen: vec!["127.0.0.1:19445".to_string()],
            ..Default::default()
        });
        let current = Arc::new(tokio::sync::Mutex::new(socket_signature(&a)));
        let generation = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let cfg_slot = xorevia::server::reload::ConfigSlot::new(xorevia::ServerConfig::default());
        let app = || App::with_state(AppState::new());
        let slot = xorevia::server::Reloadable::new(Arc::new(app()));
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        commit_reload(
            b,
            app(),
            slot.clone(),
            cfg_slot.clone(),
            current.clone(),
            generation,
            tx,
            None,
        );
        assert!(rx.recv().await.is_none(), "不能发出无 acceptor 的 TLS rebind");
        assert_eq!(cfg_slot.swaps(), 0);
        assert_eq!(slot.swaps(), 0);
        assert_eq!(*current.lock().await, socket_signature(&a));
    }

    #[cfg(feature = "tls")]
    #[test]
    fn rebind_list_includes_existing_sni_endpoints() {
        let mut cfg = config_at(19090);
        cfg.tls = Some(crate::config::TlsSection {
            listen: vec!["127.0.0.1:19443".to_string()],
            sni: vec![crate::config::SniEntry {
                domains: vec!["example.test".to_string()],
                cert: "cert.pem".into(),
                key: "key.pem".into(),
                listen: Some("127.0.0.1:19444".to_string()),
                ..Default::default()
            }],
            ..Default::default()
        });
        let listens = build_listens(&cfg).expect("地址可解析");
        let addrs = listens.iter().map(|l| l.addr.to_string()).collect::<Vec<_>>();
        assert_eq!(
            addrs,
            vec!["127.0.0.1:19090", "127.0.0.1:19443", "127.0.0.1:19444"]
        );
        assert!(listens.iter().skip(1).all(|l| l.tls));
    }

    async fn wait_for_swaps(slot: &xorevia::server::reload::ConfigSlot, expected: u64) {
        for _ in 0..200 {
            if slot.swaps() == expected {
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        panic!("配置提交次数未达到 {expected}，实际 {}", slot.swaps());
    }

    #[tokio::test]
    async fn socket_signature_tracks_only_successful_serialized_rebinds() {
        let a = config_at(19081);
        let b = config_at(19082);
        let initial = socket_signature(&a);
        let current = Arc::new(tokio::sync::Mutex::new(initial.clone()));
        let generation = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let cfg_slot = xorevia::server::reload::ConfigSlot::new(xorevia::ServerConfig::default());
        let app = || App::with_state(AppState::new());
        let slot = xorevia::server::Reloadable::new(Arc::new(app()));
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();

        // A→B 必须重绑；确认成功响应后才提交并前移签名。
        commit_reload(
            b.clone(),
            app(),
            slot.clone(),
            cfg_slot.clone(),
            current.clone(),
            generation.clone(),
            tx.clone(),
            #[cfg(feature = "tls")]
            None,
        );
        let request = rx.recv().await.expect("A→B rebind");
        assert_eq!(request.listens.len(), 1);
        assert_eq!(cfg_slot.swaps(), 0);
        request.resp.send(Ok(())).unwrap();
        wait_for_swaps(&cfg_slot, 1).await;
        assert_eq!(*current.lock().await, socket_signature(&b));

        // B→A 不能与启动时的 A 比较而跳过；必须再次重绑。
        commit_reload(
            a.clone(),
            app(),
            slot.clone(),
            cfg_slot.clone(),
            current.clone(),
            generation.clone(),
            tx.clone(),
            #[cfg(feature = "tls")]
            None,
        );
        let request = rx.recv().await.expect("B→A rebind");
        request.resp.send(Ok(())).unwrap();
        wait_for_swaps(&cfg_slot, 2).await;
        assert_eq!(*current.lock().await, initial);

        // 失败保留实际签名，也不替换应用/配置；同一目标下次仍会请求重绑。
        commit_reload(
            b.clone(),
            app(),
            slot.clone(),
            cfg_slot.clone(),
            current.clone(),
            generation.clone(),
            tx.clone(),
            #[cfg(feature = "tls")]
            None,
        );
        let request = rx.recv().await.expect("A→B 失败尝试");
        request
            .resp
            .send(Err("injected bind failure".into()))
            .unwrap();
        for _ in 0..20 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(cfg_slot.swaps(), 2);
        assert_eq!(slot.swaps(), 2);
        assert_eq!(*current.lock().await, initial);

        commit_reload(
            b,
            app(),
            slot,
            cfg_slot.clone(),
            current,
            generation,
            tx,
            #[cfg(feature = "tls")]
            None,
        );
        let request = rx.recv().await.expect("失败后应重试 rebind");
        request.resp.send(Ok(())).unwrap();
        wait_for_swaps(&cfg_slot, 3).await;
    }

    #[tokio::test]
    async fn stale_reload_cannot_commit_after_a_newer_notification() {
        let a = config_at(19083);
        let b = config_at(19084);
        let initial = socket_signature(&a);
        let current = Arc::new(tokio::sync::Mutex::new(initial.clone()));
        let generation = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let cfg_slot = xorevia::server::reload::ConfigSlot::new(xorevia::ServerConfig::default());
        let app = || App::with_state(AppState::new());
        let slot = xorevia::server::Reloadable::new(Arc::new(app()));
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();

        commit_reload(
            b,
            app(),
            slot.clone(),
            cfg_slot.clone(),
            current.clone(),
            generation.clone(),
            tx.clone(),
            #[cfg(feature = "tls")]
            None,
        );
        let stale = rx.recv().await.expect("旧目标先发起 rebind");

        // 旧 rebind 尚未返回时收到更新的 A；旧响应随后成功也不能提交 B。
        commit_reload(
            a.clone(),
            app(),
            slot.clone(),
            cfg_slot.clone(),
            current.clone(),
            generation,
            tx,
            #[cfg(feature = "tls")]
            None,
        );
        stale.resp.send(Ok(())).unwrap();
        for _ in 0..20 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(cfg_slot.swaps(), 0);
        assert_eq!(slot.swaps(), 0);
        // 此刻新任务可能已持有锁等待 rebind，测试不能再取锁；后续必须出现
        // B→A 重绑，才能证明旧任务既没有提交 B，也没有丢失实际监听签名。

        // 新任务仍在等提交锁；旧任务的 B 已实际生效，它必须请求 B→A 重绑，
        // 不能因为 A 等于启动基线就错误地跳过。
        let newest = rx.recv().await.expect("新目标应针对实际 B 请求 B→A 重绑");
        newest.resp.send(Ok(())).unwrap();
        wait_for_swaps(&cfg_slot, 1).await;
        assert_eq!(*current.lock().await, initial);
    }
}
