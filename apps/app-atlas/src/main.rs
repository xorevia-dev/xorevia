//! 独立版（默认发行版）入口：进程参数解析 + 起服务。
//!
//! 装配（配置 / 中间件 / 路由）都在 `xorevia-app-shared` 与本 crate 的
//! [`config`](lib@crate::config) 模块里，本文件只保留"进程怎么被叫起来"这一件事：
//!
//! ```text
//! xorevia                      # 读工作目录的 config.toml（可不存在）
//! xorevia --config /path.toml  # 指定配置文件（必须存在）
//! xorevia --check [--config …] # 只解析校验配置，不启动（CI/预检用）
//! xorevia --pid /run/k.pid -s reload  # 向运行实例发控制命令
//! xorevia --help
//! ```
//!
//! 参数解析刻意不引入第三方 CLI 库（依赖红线）：手写开关足够。
//! `-s` 与 `--pid` 走 `xorevia_rt` 的回环控制通道，不启动服务、不读运行时装配。

fn main() {
    let mut config_path: Option<std::path::PathBuf> = None;
    // 未开 `nginx-conf` 时该变量不会被赋值，`mut` 只在有该 feature 时必要
    #[cfg_attr(not(feature = "nginx-conf"), allow(unused_mut))]
    let mut nginx_conf_path: Option<std::path::PathBuf> = None;
    #[cfg_attr(not(feature = "caddy-conf"), allow(unused_mut))]
    let mut caddyfile_path: Option<std::path::PathBuf> = None;
    #[cfg_attr(not(feature = "apache-conf"), allow(unused_mut))]
    let mut apache_conf_path: Option<std::path::PathBuf> = None;
    let mut check_only = false;
    // `--pid` 覆盖 [server].pid；`-s` 走 send_control 后立即返回（不启动服务）。
    let mut pid_path: Option<std::path::PathBuf> = None;
    let mut control: Option<String> = None;
    // 原样 argv 传给 master/worker：worker 用同一组参数重新装配，由 run_master
    // 注入 XOREVIA_WORKER=1 让 worker 跳过 master 分支（否则会无限 fork）。
    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    let mut args = raw_args.clone().into_iter();

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--config" => {
                let Some(next) = args.next() else {
                    eprintln!("--config 需要一个路径参数");
                    std::process::exit(2);
                };
                config_path = Some(std::path::PathBuf::from(next));
            }
            "--nginx-conf" => {
                #[cfg(not(feature = "nginx-conf"))]
                {
                    eprintln!("--nginx-conf 需要以 `--features nginx-conf` 编译");
                    std::process::exit(2);
                }
                #[cfg(feature = "nginx-conf")]
                {
                    let Some(next) = args.next() else {
                        eprintln!("--nginx-conf 需要一个路径参数");
                        std::process::exit(2);
                    };
                    nginx_conf_path = Some(std::path::PathBuf::from(next));
                }
            }
            "--caddyfile" => {
                #[cfg(not(feature = "caddy-conf"))]
                {
                    eprintln!("--caddyfile 需要以 `--features caddy-conf` 编译");
                    std::process::exit(2);
                }
                #[cfg(feature = "caddy-conf")]
                {
                    let Some(next) = args.next() else {
                        eprintln!("--caddyfile 需要一个路径参数");
                        std::process::exit(2);
                    };
                    caddyfile_path = Some(std::path::PathBuf::from(next));
                }
            }
            "--apache-conf" => {
                #[cfg(not(feature = "apache-conf"))]
                {
                    eprintln!("--apache-conf 需要以 `--features apache-conf` 编译");
                    std::process::exit(2);
                }
                #[cfg(feature = "apache-conf")]
                {
                    let Some(next) = args.next() else {
                        eprintln!("--apache-conf 需要一个路径参数");
                        std::process::exit(2);
                    };
                    apache_conf_path = Some(std::path::PathBuf::from(next));
                }
            }
            "--pid" => {
                let Some(next) = args.next() else {
                    eprintln!("--pid 需要一个路径参数");
                    std::process::exit(2);
                };
                pid_path = Some(std::path::PathBuf::from(next));
            }
            "-s" => {
                let Some(next) = args.next() else {
                    eprintln!("-s 需要一个命令参数（stop|quit|reload|reopen）");
                    std::process::exit(2);
                };
                control = Some(next);
            }
            "--check" => check_only = true,
            "--help" | "-h" => {
                println!(
                    "xorevia —— 纯 API 单二进制服务\n\n\
                     用法:\n  \
                     xorevia [--config <path> | --nginx-conf <path> | --caddyfile <path> | --apache-conf <path>] [--check]\n  \
                     xorevia --pid <path> -s stop|quit|reload|reopen\n\n\
                     选项:\n  \
                     --config <path>       TOML 配置路径（默认读取工作目录的 {}；\n  \
                     \x20                    不存在则全部使用内置默认值）\n  \
                     --nginx-conf <path>   nginx.conf 子集（需 feature nginx-conf；\n  \
                     \x20                    只翻译能落到真实旋钮的指令）\n  \
                      --caddyfile <path>    Caddyfile 子集（需 feature caddy-conf）\n  \
                      --apache-conf <path>  httpd.conf 子集（需 feature apache-conf）\n  \
                     --pid <path>          pid 文件路径（覆盖 [server].pid；-s 与\n  \
                     \x20                    master/worker 都用它定位实例）\n  \
                     -s <command>          向运行中的实例发控制命令后立即返回\n  \
                     \x20                    （stop|quit|reload|reopen）\n  \
                     --check               只解析并校验配置，不启动服务\n  \
                     -h, --help            显示本帮助",
                    xorevia_app_atlas::DEFAULT_CONFIG_PATH,
                );
                std::process::exit(0);
            }
            other => {
                eprintln!("未知参数: {other}（--help 查看用法）");
                std::process::exit(2);
            }
        }
    }

    let sources = [
        config_path.is_some(),
        nginx_conf_path.is_some(),
        caddyfile_path.is_some(),
        apache_conf_path.is_some(),
    ];
    if sources.iter().filter(|s| **s).count() > 1 {
        eprintln!("--config / --nginx-conf / --caddyfile / --apache-conf 只能选一个");
        std::process::exit(2);
    }

    // 加载：显式给出的路径必须存在；默认路径不存在则是合法状态（全默认运行）
    let (mut cfg, source) = if let Some(p) = nginx_conf_path {
        #[cfg(feature = "nginx-conf")]
        {
            match xorevia_app_atlas::nginx_conf::load_nginx_conf(&p) {
                Ok(c) => (c, Some(xorevia_app_atlas::ConfigSource::Nginx(p))),
                Err(e) => {
                    eprintln!("nginx 配置无效: {e}");
                    std::process::exit(2);
                }
            }
        }
        #[cfg(not(feature = "nginx-conf"))]
        {
            // 上面已经 exit；这一支只为类型收窄
            let _ = p;
            std::process::exit(2)
        }
    } else if let Some(p) = caddyfile_path {
        #[cfg(feature = "caddy-conf")]
        {
            match xorevia_app_atlas::caddy_conf::load_caddyfile(&p) {
                Ok(c) => (c, Some(xorevia_app_atlas::ConfigSource::Caddy(p))),
                Err(e) => {
                    eprintln!("Caddyfile 无效: {e}");
                    std::process::exit(2);
                }
            }
        }
        #[cfg(not(feature = "caddy-conf"))]
        {
            let _ = p;
            std::process::exit(2)
        }
    } else if let Some(p) = apache_conf_path {
        #[cfg(feature = "apache-conf")]
        {
            match xorevia_app_atlas::apache_conf::load_apache_conf(&p) {
                Ok(c) => (c, Some(xorevia_app_atlas::ConfigSource::Apache(p))),
                Err(e) => {
                    eprintln!("Apache 配置无效: {e}");
                    std::process::exit(2);
                }
            }
        }
        #[cfg(not(feature = "apache-conf"))]
        {
            let _ = p;
            std::process::exit(2)
        }
    } else if let Some(ref p) = config_path {
        match xorevia_app_atlas::StandaloneConfig::load(p) {
            Ok(c) => (c, Some(xorevia_app_atlas::ConfigSource::Toml(p.clone()))),
            Err(e) => {
                eprintln!("配置文件无效: {e}");
                std::process::exit(2);
            }
        }
    } else {
        match xorevia_app_atlas::StandaloneConfig::load_default_path() {
            Ok(c) => {
                let path = std::path::PathBuf::from(xorevia_app_atlas::DEFAULT_CONFIG_PATH);
                let source = path
                    .exists()
                    .then_some(xorevia_app_atlas::ConfigSource::Toml(path));
                (c, source)
            }
            Err(e) => {
                eprintln!("配置文件无效: {e}");
                std::process::exit(2);
            }
        }
    };

    // `--pid` 覆盖 [server].pid：让 -s / master / 单进程控制通道三处共用
    // 同一份路径，避免"命令行给一份、配置里又写一份"的双源头。
    if let Some(p) = pid_path.clone() {
        cfg.server.pid = Some(p);
    }

    // `-s`：只发控制命令，随后立即返回，绝不进入装配/监听（nginx -s 同义）。
    if let Some(signal) = control {
        let sig = match control_signal(&signal) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("{e}");
                std::process::exit(2);
            }
        };
        let pid = match cfg.server.pid.clone() {
            Some(p) => p,
            None => {
                eprintln!("-s 需要 --pid <path> 或配置里的 [server].pid 才能定位实例");
                std::process::exit(2);
            }
        };
        match xorevia::server::send_control(&pid, sig) {
            Ok(reply) => {
                print!("{reply}");
                return;
            }
            Err(e) => {
                eprintln!("-s {sig} 失败: {e}");
                std::process::exit(1);
            }
        }
    }

    // feature 兼容：未编译的能力在配置里出现 → 明确报错退出（静默忽略 = 假开关）
    if let Err(e) = cfg.check_feature_compatibility(&xorevia::enabled_features()) {
        eprintln!("配置与编译特性不兼容: {e}");
        std::process::exit(2);
    }

    if check_only {
        // `--check` 不进 serve_with_source，必须自己过一次部署形态闸：
        // 否则运维预检显示"配置有效"，真实启动却在公网监听无令牌处失败。
        if let Err(e) = cfg.check_exposed_admin_surface() {
            eprintln!("配置部署形态校验失败: {e}");
            std::process::exit(2);
        }
        println!("配置有效（--check 通过，未启动服务）");
        return;
    }

    // master/worker：worker_processes > 1 且本进程不是 worker 时进入。
    // Windows 的 run_master 返回 Unsupported，这里如实打印并退出，绝不静默
    // 退回单进程（"看着配了多进程、实际只有一个"是假开关）。
    let workers = cfg.server.worker_processes.unwrap_or(1);
    let is_worker = std::env::var_os("XOREVIA_WORKER").is_some();
    if workers > 1 && !is_worker {
        let pid = match cfg.server.pid.clone() {
            Some(p) => p,
            None => {
                eprintln!(
                    "worker_processes > 1 需要 --pid <path> 或 [server].pid（master 要写 pid 文件）"
                );
                std::process::exit(2);
            }
        };
        let master = match xorevia::server::MasterConfig::new(workers, pid, raw_args.clone()) {
            Ok(m) => m,
            Err(e) => {
                eprintln!("master 配置无效: {e}");
                std::process::exit(2);
            }
        };
        let code = xorevia::Runtime::new().run(async move {
            match xorevia::server::run_master(master).await {
                Ok(()) => 0,
                Err(e) => {
                    // Windows 的 Unsupported 与其它失败都在这里如实打印。
                    eprintln!("master/worker 启动失败: {e}");
                    1
                }
            }
        });
        if code != 0 {
            std::process::exit(code);
        }
        return;
    }

    if let Err(e) = xorevia_app_atlas::serve_with_source(cfg, source) {
        eprintln!("服务器异常退出: {e}");
        std::process::exit(1);
    }
}

/// `-s` 的单词 → 控制通道命令；只放行 nginx 口径的四个命令，非法值启动前报错。
///
/// 与 `xorevia_rt::ControlSignal::parse` 的差别：这里刻意只认小写四个运维命令，
/// 不接受 `ping`（那是内部探测），也不接受大写/带空格的写法——命令拼错必须
/// 在启动前看见，而不是连上了才被服务端回 ERR。
fn control_signal(raw: &str) -> Result<&str, String> {
    match raw {
        "stop" | "quit" | "reload" | "reopen" => Ok(raw),
        other => Err(format!(
            "未知 -s 命令 {other:?}（可用 stop/quit/reload/reopen）"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::control_signal;

    #[test]
    fn control_signal_maps_only_supported_commands() {
        for cmd in ["stop", "quit", "reload", "reopen"] {
            assert_eq!(control_signal(cmd).unwrap(), cmd);
        }
        for bad in ["", "STOP", "reload ", "ping", "start", "kill"] {
            assert!(control_signal(bad).is_err(), "'{bad}' 必须被拒绝");
        }
        assert!(
            control_signal("bad")
                .unwrap_err()
                .contains("stop/quit/reload/reopen")
        );
    }
}
