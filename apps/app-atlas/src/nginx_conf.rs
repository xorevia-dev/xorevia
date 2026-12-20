//! `nginx.conf` 子集翻译（feature `nginx-conf`）。
//!
//! ## 定位
//!
//! 独立版本质上仍是"代码化装配"，本模块只是把 nginx 的**配置语法**翻译成同一份
//! `StandaloneConfig`，让已经熟悉 nginx 的运维能少写一份 TOML。它**不是**
//! nginx 兼容层：只有能落到真实旋钮的指令才会被翻译，落不到的一律在启动期报错
//! （与 nginx 对未知指令的直接拒绝同一纪律），绝不"解析了但不生效"。
//!
//! ## 支持面（逐条对应真实旋钮）
//!
//! | nginx.conf | 落点 |
//! |---|---|
//! | `worker_processes N` | `server.worker_threads` |
//! | `events { worker_connections N; }` | `server.max_connections` |
//! | `http { keepalive_timeout …; client_header_timeout …; client_body_timeout …; send_timeout …; client_max_body_size …; server_tokens off; }` | `server.*` 同名字段 |
//! | `error_page 404 405 /404.html;`、`error_page 500 502 =200 /ok.html;` | `[error_page]` |
//! | `server { listen …; root …; try_files …; }` | `server.listen` / `[static]` |
//! | `listen 443 ssl; ssl_certificate …; ssl_certificate_key …;` | `[tls]` |
//! | `mail { auth_http …; server { listen …; protocol …; } }` | `[mail]` / `[[mail.listeners]]` |
//! | `stream { upstream …; server { listen … udp; proxy_pass …; } }` | `[stream]` / `[[stream.server]]` |
//! | `http { upstream NAME { server …; least_conn/ip_hash/hash; keepalive N; keepalive_timeout T; zone NAME SIZE; } }` | `[[proxy.upstream]]`（`zone` 只校验语法） |
//! | `location = /x` / `/prefix` / `^~ /prefix` / `~ re` / `~* re` / `@name`，支持任意层级嵌套 | `[[proxy.route]]`（`match` 键 + 子句继承父块默认值；嵌套正则无法表达树内作用域，启动期报错并提示顶层锚定写法） |
//! | `location /prefix { proxy_pass URL; }` / `grpc_pass URL`，URL 可带 URI（`$uri` / `$1..$9`） | `[[proxy.route]]`（URI = 路径改写口径） |
//! | `server { proxy_pass URL; }`（nginx 不允许，本翻译器接受为隐式 `location /`） | `[[proxy.route]]`（`location = "/"`） |
//! | `server … weight=/backup/down/max_conns=/max_fails=/fail_timeout=` | `[[proxy.upstream.server]]` 逐台旋钮 |
//! | `proxy_set_header` / `proxy_connect_timeout` / `proxy_read_timeout` / `proxy_send_timeout` / `proxy_buffering` / `proxy_http_version` | `[proxy]` / `[[proxy.route]]` 同名旋钮 |
//! | `proxy_buffer_size` / `proxy_buffers` / `proxy_busy_buffers_size` | 响应头上限与流式读块大小（接到转发路径，数量 N 无池化语义） |
//! | `proxy_next_upstream` / `_tries` / `_timeout` / `proxy_redirect` | `[[proxy.route]]` 同名字段 → `ProxyPolicy` |
//! | `proxy_cache_path` / `proxy_cache` / `proxy_cache_key` / `proxy_cache_valid` / `proxy_cache_bypass` / `proxy_no_cache` / `proxy_cache_methods` / `proxy_cache_min_uses` / `proxy_cache_lock` / `proxy_cache_revalidate` | `[proxy.cache]` + `[[proxy.route]]`（磁盘落盘与清理） |
//! | `error_page 404 @fallback;` | `[error_page]`，目标必须是已声明的命名 location |
//! | `proxy_ssl_trusted_certificate` / `proxy_ssl_verify on` / `proxy_ssl_server_name on` | `[[proxy.route.tls]] trust_root`（恒校验） |
//! | `rewrite` / `return` / `set` / `break` / `if`（location 内） | `[[proxy.route]]` 改写链 → `xorevia::rewrite`（`last` 重匹配、`break` 留在本 location） |
//! | `worker_shutdown_timeout` | `server.shutdown_timeout` |
//! | upstream `resolver` / `resolver_timeout` / `keepalive_requests` | `[[proxy.upstream]]` 同名旋钮（自研最小 DNS 客户端 / 连接池逐连接请求数） |
//! | `image_filter resize/crop/rotate/scale`、`image_filter_buffer`、`image_filter_jpeg_quality` | `[static].image_filter*` → 装配层 `ImageFilter` 操作链（挂在压缩层内侧） |
//! | `slice <size>` / `slice_start_arg <name>`（location 内） | `[[proxy.route]]` → `ProxyCache` 切片级缓存 |
//!
//! ## 明确拒绝（报错而不是忽略）
//!
//! **HTTP 上下文**里的 `fastcgi_pass`、`limit_req*`、`access_log`、
//! `types`、`gzip`、多 `server` 块、`proxy_temp_path`/`proxy_max_temp_file_size`/
//! `proxy_temp_file_write_size`（本实现不落临时文件）、`proxy_ssl_verify off`、
//! 与 `sticky`/`queue`/`random`/`least_time`（无对应旋钮）——
//! 这些在独立版的 TOML 配置面里**没有对应旋钮**，宁可拒绝启动也不制造
//! "配置看着生效"的假象。gRPC 分组的 `ip_hash` / `hash` 同样拒绝：gRPC 调用
//! 没有可配置的哈希键来源。
//!
//! `mail {}` 同理：只翻译 `[mail]` / `[[mail.listeners]]` 真实存在的键，
//! `ssl`（隐式 TLS）、`resolver`、`relay`、`proxy_protocol`、`auth_http_pass_client_cert`、
//! `pop3_auth` / `imap_auth` 机制细分、`cram-md5` 一律启动期报错。
//!
//! `stream {}` 只翻译 `[stream]` 里的键：`upstream` 组（rr/least_conn/ip_hash/hash）、
//! `proxy_pass` / `upstream` 引用、`listen … udp`、`ssl_preread`、`allow`/`deny`、
//! `limit_conn`/`limit_req`、`access_log`/`log_format`、SNI 路由（`map $ssl_preread_server_name`）
//! 与 TLS 终结（`listen … ssl` + 证书）。共享内存 zone、上游连接池、`resolver`、
//! stream TLS 细项（套件/会话/`ssl_protocols`）等一律启动期报错。
//!
//! `include` 已支持（与 nginx 同口径：相对路径按**主配置所在目录**解析，
//! 支持 `*` / `?` 通配，目录路径包含其中全部文件并按文件名排序，支持嵌套 include，
//! 循环 include 直接报错）。被包含文件里的指令与内联书写完全等价。
//!
//! 单 `server` 块是刻意的：独立版是单站点进程，`server_name` 只作为标注接受，
//! **不参与任何路由判定**。

use std::path::PathBuf;

use crate::config::proxy::{
    ByteSize, LocationMatch, ProxyCacheSection, ProxyRoute, ProxySection, ProxyServer, ProxyTls,
    ProxyUpstream, parse_byte_size,
};
use crate::config::stream::{
    StreamAccessLogSection, StreamLimitReqSection, StreamSection, StreamServerSection,
    StreamSniRouteSection, StreamTlsSection, StreamUpstreamSection, StreamUpstreamServer,
};
use crate::config::{
    ErrorPageRule, ErrorPageSection, Humantime, MailListener, MailSection, StandaloneConfig,
    StaticSection, TlsSection, parse_duration, read_config_capped,
};

/// 一条指令（块指令带 `block`）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Directive {
    pub name: String,
    pub args: Vec<String>,
    pub block: Option<Vec<Directive>>,
    pub line: usize,
}

/// 从文件加载并翻译（`include` 相对主配置所在目录展开）。
pub fn load_nginx_conf(path: &std::path::Path) -> Result<StandaloneConfig, String> {
    let base = path.parent().unwrap_or_else(|| std::path::Path::new("."));
    let mut seen = Vec::new();
    let tree = load_tree(path, base, &mut seen)?;
    let cfg = translate_tree(&tree)?;
    // 语义校验复用 TOML 入口那一套（`MailSection::validate` 的证书可读性等），
    // 翻译层不再自带第二套规则。`--check` 因此与 TOML 配置同样严格。
    cfg.validate(path)?;
    Ok(cfg)
}

/// 解析 + 翻译（`nginx -t` 的语法/语义校验等价物，但不做端口探测）。
///
/// 纯文本入口不展开 `include`（没有目录上下文），文件入口请用 [`load_nginx_conf`]。
pub fn translate(text: &str) -> Result<StandaloneConfig, String> {
    let cfg = translate_tree(&parse(text)?)?;
    // 与文件入口同口径做语义校验（见 `load_nginx_conf`）。
    cfg.validate(std::path::Path::new("<nginx.conf>"))?;
    Ok(cfg)
}

/// 把已解析的指令树翻译成 `StandaloneConfig`。
pub fn translate_tree(tree: &[Directive]) -> Result<StandaloneConfig, String> {
    let mut cfg = StandaloneConfig::default();
    let mut saw_http = false;
    let mut saw_mail = false;
    let mut saw_stream = false;
    for d in tree {
        match d.name.as_str() {
            "worker_processes" => {
                cfg.server.worker_threads = Some(number(d, 0)?);
            }
            "worker_shutdown_timeout" => {
                cfg.server.shutdown_timeout = Some(duration(d)?);
            }
            "events" => {
                for e in block(d)? {
                    match e.name.as_str() {
                        "worker_connections" => {
                            cfg.server.max_connections = Some(number(e, 0)?);
                        }
                        other => return Err(unsupported(other, e.line)),
                    }
                }
            }
            "http" => {
                if saw_http {
                    return Err(format!("第 {} 行: 只支持一个 http 块", d.line));
                }
                saw_http = true;
                map_http(&mut cfg, block(d)?)?;
            }
            "mail" => {
                if saw_mail {
                    return Err(format!("第 {} 行: 只支持一个 mail 块", d.line));
                }
                saw_mail = true;
                map_mail(&mut cfg, d)?;
            }
            "stream" => {
                if saw_stream {
                    return Err(format!("第 {} 行: 只支持一个 stream 块", d.line));
                }
                saw_stream = true;
                map_stream(&mut cfg, d)?;
            }
            // 进程级指令：能映射的映射到真实旋钮，映射不了的一律报错——
            // 静默吞掉就是"配置说开了其实没开"（第九轮 5-2：pid 直接丢进黑洞，
            // user 让 root 启动的进程以为自己已降权）。
            "pid" => {
                // 真实旋钮：[server].pid（pid 文件 + `-s` 控制通道端口前缀）。
                if cfg.server.pid.is_some() {
                    return Err(format!("第 {} 行: pid 指令重复", d.line));
                }
                let raw = single_arg(d)?;
                if raw.is_empty() {
                    return Err(format!("第 {} 行: pid 不能是空路径", d.line));
                }
                cfg.server.pid = Some(PathBuf::from(raw));
            }
            // 独立版没有降权语义（进程以启动者身份运行）。静默接受 `user www-data`
            // 等于让 root 启动的进程以为自己已经降权——请以目标用户启动（如 systemd User=）。
            "user" => {
                return Err(format!(
                    "第 {} 行: user 指令无法兑现——独立版没有降权语义（进程以启动者身份运行）；\
                     请以目标用户启动进程（如 systemd User=）并删除此指令",
                    d.line
                ));
            }
            // 独立版始终前台运行，语义等价 `daemon off`；只有 `daemon on` 是落差。
            "daemon" => {
                if switch(d)? {
                    return Err(format!(
                        "第 {} 行: daemon on 无法兑现——独立版始终前台运行（等价 daemon off）",
                        d.line
                    ));
                }
            }
            // 独立版是单进程，语义等价 `master_process off`；只有 `on` 是落差。
            "master_process" => {
                if switch(d)? {
                    return Err(format!(
                        "第 {} 行: master_process on 无法兑现——独立版是单进程（等价 master_process off）",
                        d.line
                    ));
                }
            }
            // 文件描述符上限是 OS 资源策略，独立版没有对应配置面；不假装它生效。
            "worker_rlimit_nofile" => {
                return Err(format!(
                    "第 {} 行: worker_rlimit_nofile 没有对应旋钮——\
                     文件描述符上限请在服务管理器/ulimit 配置",
                    d.line
                ));
            }
            other => return Err(unsupported(other, d.line)),
        }
    }
    check_named_error_targets(&cfg)?;
    check_static_proxy_conflict(&cfg)?;
    Ok(cfg)
}

/// 静态引擎本身占用兜底 `/`；再注册 `/` 或 `^~ /` 的反代路由会形成两个兜底，
/// 组配时 `Locations` 会报重复——提前在翻译期给出可读的原因。
fn check_static_proxy_conflict(cfg: &StandaloneConfig) -> Result<(), String> {
    if cfg.r#static.is_none() {
        return Ok(());
    }
    let Some(proxy) = &cfg.proxy else {
        return Ok(());
    };
    for route in &proxy.routes {
        let catch_all = matches!(
            route.matcher,
            LocationMatch::Prefix | LocationMatch::PrefixNoRegex
        ) && route.location == "/";
        if catch_all {
            return Err(format!(
                "location {} / 的反代与静态 root/try_files 冲突（两者都是兜底路由）",
                if matches!(route.matcher, LocationMatch::PrefixNoRegex) {
                    "^~"
                } else {
                    ""
                }
            ));
        }
    }
    Ok(())
}

/// `error_page … @name` 必须指向已声明的命名 location，否则内部跳转无处落地。
///
/// nginx 在配置解析期就会发现这个悬空引用（`could not find named location`），
/// 翻译层同样在启动期报出来，而不是等到真出错页时才 500。
fn check_named_error_targets(cfg: &StandaloneConfig) -> Result<(), String> {
    let Some(pages) = &cfg.error_page else {
        return Ok(());
    };
    let named: Vec<&str> = cfg
        .proxy
        .as_ref()
        .map(|p| {
            p.routes
                .iter()
                .filter(|r| r.matcher == LocationMatch::Named)
                .map(|r| r.location.as_str())
                .collect()
        })
        .unwrap_or_default();
    let mut targets: Vec<(String, String)> = pages
        .rules
        .iter()
        .map(|r| (format!("error_page {}", r.status), r.path.clone()))
        .collect();
    if let Some(fallback) = &pages.fallback {
        targets.push(("error_page fallback".to_string(), fallback.clone()));
    }
    for (what, path) in targets {
        let Some(name) = path.strip_prefix('@') else {
            continue;
        };
        if named.iter().all(|n| n.trim_start_matches('@') != name) {
            return Err(format!(
                "{what} 指向的命名 location {path:?} 未声明（需要 `location @{name} {{ … }}`）"
            ));
        }
    }
    Ok(())
}

/// 读取一个配置文件并递归展开其中的 `include`。
fn load_tree(
    path: &std::path::Path,
    base: &std::path::Path,
    seen: &mut Vec<PathBuf>,
) -> Result<Vec<Directive>, String> {
    // 与 TOML 入口同口径：读前量长度，超上限直接报"配置文件过大"（include 展开
    // 的每个被包含文件同样受限，否则上限只挡主文件、挡不住侧门）。
    let text = read_config_capped(path, |e| {
        format!("无法读取 nginx 配置 {}: {e}", path.display())
    })?;
    let tree = parse(&text).map_err(|e| format!("{}: {e}", path.display()))?;
    // 循环检测用规范化路径（大小写/符号链接差异都归一）。
    let canon = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    if seen.contains(&canon) {
        return Err(format!("include 循环：{} 已被包含过", path.display()));
    }
    // seen 长度即 include 嵌套深度：循环检测挡的是环，这里挡的是无环长链
    // （A→B→C→…每层一次递归，可耗尽栈）。
    if seen.len() >= MAX_NEST_DEPTH {
        return Err(format!(
            "include 嵌套深度超过上限 {MAX_NEST_DEPTH}：{}",
            path.display()
        ));
    }
    seen.push(canon);
    let out = expand_includes(tree, base, seen);
    seen.pop();
    out
}

/// 把指令树里的 `include` 节点替换为被包含文件的内容（与 nginx 同语义：
/// 被包含的指令序列在原位置展开，所在的块上下文不变）。
fn expand_includes(
    dirs: Vec<Directive>,
    base: &std::path::Path,
    seen: &mut Vec<PathBuf>,
) -> Result<Vec<Directive>, String> {
    let mut out = Vec::with_capacity(dirs.len());
    for mut d in dirs {
        if d.name == "include" && d.block.is_none() {
            let pattern = arg(&d, 0)?;
            for file in include_files(base, pattern)
                .map_err(|e| format!("第 {} 行: include {pattern:?} 无法展开: {e}", d.line))?
            {
                out.extend(load_tree(&file, base, seen)?);
            }
            continue;
        }
        if let Some(inner) = d.block.take() {
            d.block = Some(expand_includes(inner, base, seen)?);
        }
        out.push(d);
    }
    Ok(out)
}

/// 解析 `include` 的目标：无通配且是目录 → 目录内全部文件（按名排序）；
/// 有 `*` / `?` → 按通配匹配并按名排序；无通配的普通文件 → 原样（是否存在由读取报错）。
fn include_files(base: &std::path::Path, pattern: &str) -> Result<Vec<PathBuf>, String> {
    let raw = std::path::Path::new(pattern);
    let path = if raw.is_absolute() {
        raw.to_path_buf()
    } else {
        base.join(raw)
    };
    if path.is_dir() {
        return list_dir(&path);
    }
    if !pattern.contains('*') && !pattern.contains('?') {
        return Ok(vec![path]);
    }
    let dir = path
        .parent()
        .ok_or_else(|| format!("通配路径 {pattern:?} 没有目录部分"))?;
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| format!("通配路径 {pattern:?} 没有文件名部分"))?;
    let mut files: Vec<PathBuf> = std::fs::read_dir(dir)
        .map_err(|e| format!("无法读取目录 {}: {e}", dir.display()))?
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| p.is_file())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| wildcard_match(name, n))
        })
        .collect();
    files.sort();
    Ok(files)
}

fn list_dir(dir: &std::path::Path) -> Result<Vec<PathBuf>, String> {
    let mut files: Vec<PathBuf> = std::fs::read_dir(dir)
        .map_err(|e| format!("无法读取目录 {}: {e}", dir.display()))?
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| p.is_file())
        .collect();
    files.sort();
    Ok(files)
}

/// 简单的 `*` / `?` 通配（nginx 的 include 也只支持这两种），按字符比较。
fn wildcard_match(pattern: &str, name: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let n: Vec<char> = name.chars().collect();
    let (mut pi, mut ni) = (0usize, 0usize);
    let (mut star, mut mark) = (None, 0usize);
    while ni < n.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == n[ni]) {
            pi += 1;
            ni += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            mark = ni;
            pi += 1;
        } else if let Some(s) = star {
            pi = s + 1;
            mark += 1;
            ni = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

fn map_http(cfg: &mut StandaloneConfig, dirs: &[Directive]) -> Result<(), String> {
    let mut servers = 0usize;
    for d in dirs {
        match d.name.as_str() {
            "keepalive_timeout" => cfg.server.keepalive_idle = Some(duration(d)?),
            "client_header_timeout" | "client_body_timeout" => {
                // 我们只有一个合并口径的读超时；取两处里更严格的（先写的保留）
                if cfg.server.read_timeout.is_none() {
                    cfg.server.read_timeout = Some(duration(d)?);
                }
            }
            "send_timeout" => cfg.server.write_timeout = Some(duration(d)?),
            "client_max_body_size" => {
                cfg.server.max_body_bytes = Some(size(d, 0)? as usize);
            }
            "server_tokens" => {
                // 口径：server_tokens on = 发 Server 头，off = 全关（xorevia 只有开关，没有版本粒度）
                let on = switch(d)?;
                cfg.server.server_header = Some(on);
            }
            "charset" => cfg.server.charset = Some(arg(d, 0)?.to_string()),
            // `flv;` / `mp4;`：无参数开关（nginx 位置在 http/server/location 均可）
            "flv" | "mp4" => map_media_flag(cfg, d)?,
            // `image_filter` 系列：只翻能落到真实旋钮的指令，其余带行号拒绝
            "image_filter"
            | "image_filter_buffer"
            | "image_filter_jpeg_quality"
            | "image_filter_sharpen"
            | "image_filter_transparency"
            | "image_filter_interlace"
            | "image_filter_webp_quality" => map_image_filter_directive(cfg, d)?,
            "error_page" => {
                let page = cfg.error_page.get_or_insert_with(ErrorPageSection::default);
                map_error_page(page, d)?;
            }
            "upstream" => map_upstream(cfg, d)?,
            "proxy_set_header"
            | "proxy_connect_timeout"
            | "proxy_read_timeout"
            | "proxy_send_timeout"
            | "proxy_buffering"
            | "proxy_http_version"
            | "proxy_buffer_size"
            | "proxy_buffers"
            | "proxy_busy_buffers_size"
            | "proxy_next_upstream"
            | "proxy_next_upstream_tries"
            | "proxy_next_upstream_timeout"
            | "proxy_redirect"
            | "proxy_cache"
            | "proxy_cache_key"
            | "proxy_cache_valid"
            | "proxy_cache_bypass"
            | "proxy_no_cache"
            | "proxy_cache_methods"
            | "proxy_cache_min_uses"
            | "proxy_cache_lock"
            | "proxy_cache_revalidate"
            | "proxy_ssl_trusted_certificate"
            | "proxy_ssl_verify"
            | "proxy_ssl_server_name"
            | "slice"
            | "slice_start_arg" => {
                let section = proxy_section(cfg);
                map_proxy_section_directive(section, d)?;
            }
            "proxy_cache_path" => {
                let section = proxy_section(cfg);
                if section.cache.is_some() {
                    return Err(format!(
                        "第 {} 行: 只支持一个 proxy_cache_path（本实现只有一块缓存）",
                        d.line
                    ));
                }
                section.cache = Some(parse_cache_path(d)?);
            }
            "proxy_temp_path" | "proxy_max_temp_file_size" | "proxy_temp_file_write_size" => {
                return Err(format!(
                    "第 {} 行: {} 不适用：本实现不落临时文件（响应全程在内存/流式转发）",
                    d.line, d.name
                ));
            }
            "server" => {
                servers += 1;
                if servers > 1 {
                    return Err(format!(
                        "第 {} 行: 只支持一个 server 块（独立版是单站点进程）",
                        d.line
                    ));
                }
                map_server(cfg, block(d)?)?;
            }
            other => return Err(unsupported(other, d.line)),
        }
    }
    Ok(())
}

fn map_server(cfg: &mut StandaloneConfig, dirs: &[Directive]) -> Result<(), String> {
    for d in dirs {
        match d.name.as_str() {
            "listen" => map_listen(cfg, d)?,
            "root" => {
                let static_cfg = cfg.r#static.get_or_insert_with(StaticSection::default);
                static_cfg.enabled = true;
                static_cfg.root = Some(PathBuf::from(arg(d, 0)?));
            }
            "try_files" => {
                let static_cfg = cfg.r#static.get_or_insert_with(StaticSection::default);
                static_cfg.enabled = true;
                static_cfg.try_files = Some(d.args.clone());
            }
            "error_page" => {
                let page = cfg.error_page.get_or_insert_with(ErrorPageSection::default);
                map_error_page(page, d)?;
            }
            "client_max_body_size" => {
                cfg.server.max_body_bytes = Some(size(d, 0)? as usize);
            }
            "flv" | "mp4" => map_media_flag(cfg, d)?,
            // `image_filter` 系列：与 http 级同一套翻译/拒绝口径
            "image_filter"
            | "image_filter_buffer"
            | "image_filter_jpeg_quality"
            | "image_filter_sharpen"
            | "image_filter_transparency"
            | "image_filter_interlace"
            | "image_filter_webp_quality" => map_image_filter_directive(cfg, d)?,
            "server_name" => {
                // 单站点：取首个名字供 `$server_name` 使用，不参与路由（文档已写明边界）
                let first = d
                    .args
                    .first()
                    .ok_or_else(|| format!("第 {} 行: server_name 缺少名字", d.line))?;
                cfg.server.server_name = Some(first.clone());
            }
            "proxy_set_header"
            | "proxy_connect_timeout"
            | "proxy_read_timeout"
            | "proxy_send_timeout"
            | "proxy_buffering"
            | "proxy_http_version"
            | "proxy_buffer_size"
            | "proxy_buffers"
            | "proxy_busy_buffers_size"
            | "proxy_next_upstream"
            | "proxy_next_upstream_tries"
            | "proxy_next_upstream_timeout"
            | "proxy_redirect"
            | "proxy_cache"
            | "proxy_cache_key"
            | "proxy_cache_valid"
            | "proxy_cache_bypass"
            | "proxy_no_cache"
            | "proxy_cache_methods"
            | "proxy_cache_min_uses"
            | "proxy_cache_lock"
            | "proxy_cache_revalidate"
            | "proxy_ssl_trusted_certificate"
            | "proxy_ssl_verify"
            | "proxy_ssl_server_name"
            | "slice"
            | "slice_start_arg" => {
                // 单站点进程里 server 级代理默认值与 http 级等价。
                let section = proxy_section(cfg);
                map_proxy_section_directive(section, d)?;
            }
            "proxy_cache_path" => {
                return Err(format!(
                    "第 {} 行: proxy_cache_path 只能写在 http 块内（nginx 同义）",
                    d.line
                ));
            }
            "proxy_pass" | "grpc_pass" => {
                // nginx 不允许 server 级 proxy_pass；本翻译器把它当作隐式
                // `location /`（对没有命中的 location 生效），并在注册前检查冲突。
                let section = proxy_section(cfg);
                if section
                    .routes
                    .iter()
                    .any(|r| r.location == "/" && r.matcher == LocationMatch::Prefix)
                {
                    return Err(format!(
                        "第 {} 行: server 级 {} 与已有的 location / 冲突（只能留一个兜底路由）",
                        d.line, d.name
                    ));
                }
                let mut route = ProxyRoute {
                    location: "/".to_string(),
                    matcher: LocationMatch::Prefix,
                    ..ProxyRoute::default()
                };
                map_proxy_route_directive(&mut route, d)?;
                section.routes.push(route);
            }
            "proxy_temp_path" | "proxy_max_temp_file_size" | "proxy_temp_file_write_size" => {
                return Err(format!(
                    "第 {} 行: {} 不适用：本实现不落临时文件（响应全程在内存/流式转发）",
                    d.line, d.name
                ));
            }
            "upstream" => {
                return Err(format!(
                    "第 {} 行: upstream 只能写在 http 块内（nginx 同义）",
                    d.line
                ));
            }
            "location" => map_location(cfg, d)?,
            "ssl_certificate" => {
                let tls = cfg.tls.as_mut().ok_or_else(|| {
                    format!(
                        "第 {} 行: ssl_certificate 之前必须有一条 `listen … ssl`",
                        d.line
                    )
                })?;
                tls.cert = PathBuf::from(arg(d, 0)?);
            }
            "ssl_certificate_key" => {
                let tls = cfg.tls.as_mut().ok_or_else(|| {
                    format!(
                        "第 {} 行: ssl_certificate_key 之前必须有一条 `listen … ssl`",
                        d.line
                    )
                })?;
                tls.key = PathBuf::from(arg(d, 0)?);
            }
            other => return Err(unsupported(other, d.line)),
        }
    }
    Ok(())
}

fn map_listen(cfg: &mut StandaloneConfig, d: &Directive) -> Result<(), String> {
    let raw = arg(d, 0)?;
    let mut addr = normalize_listen(raw);
    let mut ssl = false;
    let mut quic = false;
    for token in d.args.iter().skip(1) {
        match token.as_str() {
            "ssl" => ssl = true,
            // `listen ... http2` / `listen ... quic` 映射到 `[server]` 的全局开关。
            // QUIC 强制 TLS 1.3，因此 `quic` 同时把端点登记为 TLS（nginx 同义）。
            "http2" => cfg.server.http2 = Some(true),
            "quic" => quic = true,
            // 与 `user` / `daemon on` 同口径拒绝：多端点时 nginx 的
            // default_server 决定"未匹配 Host 落到哪个监听"，本框架没有
            // 可竞争的 server 块，静默接受会让运维误以为已生效（B-19）。
            "default_server" => {
                return Err(unsupported("listen ... default_server", d.line));
            }
            other if other.starts_with("backlog=") => {
                cfg.server.backlog = Some(
                    other[8..]
                        .parse()
                        .map_err(|_| format!("第 {} 行: 非法的 backlog {other:?}", d.line))?,
                );
            }
            other => return Err(format!("第 {} 行: listen 参数 {other:?} 尚未映射", d.line)),
        }
    }
    if quic {
        cfg.server.http3 = Some(true);
        ssl = true;
    }
    if ssl {
        // TLS 端点必须同时有证书/私钥；证书指令在同一 server 块里随后出现，
        // 这里先登记监听地址，由后续 ssl_certificate 填充。
        let tls = cfg.tls.get_or_insert_with(TlsSection::default);
        tls.listen.push(std::mem::take(&mut addr));
    } else {
        cfg.server.listen.push(addr);
    }
    Ok(())
}

/// `listen 8080` → `0.0.0.0:8080`；`listen 127.0.0.1:8080` 原样；`listen [::]:80` 原样。
fn normalize_listen(raw: &str) -> String {
    let raw = raw.trim();
    if raw.parse::<u16>().is_ok() {
        return format!("0.0.0.0:{raw}");
    }
    raw.to_string()
}

fn map_error_page(page: &mut ErrorPageSection, d: &Directive) -> Result<(), String> {
    let mut statuses = Vec::new();
    let mut target = None;
    let mut rewrite_status = None;
    for arg in &d.args {
        if let Some(code) = arg.strip_prefix('=') {
            rewrite_status = Some(
                code.parse()
                    .map_err(|_| format!("第 {} 行: 非法的 error_page 状态码 {arg:?}", d.line))?,
            );
        } else if arg.parse::<u16>().is_ok() {
            statuses.push(
                arg.parse::<u16>()
                    .map_err(|_| format!("第 {} 行: 非法的状态码 {arg:?}", d.line))?,
            );
        } else {
            target = Some(arg.clone());
        }
    }
    let target = target.ok_or_else(|| format!("第 {} 行: error_page 缺少目标", d.line))?;
    let is_named = target.starts_with('@') && target.len() > 1;
    if target.contains("://") {
        return Err(format!(
            "第 {} 行: error_page 目标 {target:?} 不在独立版支持面（不接受跳转外站）",
            d.line
        ));
    }
    if !target.starts_with('/') && !is_named {
        return Err(format!(
            "第 {} 行: error_page 目标 {target:?} 必须是 /path 或 @named（命名 location）",
            d.line
        ));
    }
    for status in statuses {
        page.rules.push(ErrorPageRule {
            status,
            path: target.clone(),
            rewrite_status,
        });
    }
    Ok(())
}

/// 解析 `location` 头的匹配模式：`= /x`、`/p`、`^~ /p`、`~ re`、`~* re`、`@name`。
fn parse_location_header(d: &Directive) -> Result<(LocationMatch, String), String> {
    let Some(first) = d.args.first() else {
        return Err(format!("第 {} 行: location 缺少匹配模式", d.line));
    };
    let (matcher, rest) = match first.as_str() {
        "=" => (LocationMatch::Exact, &d.args[1..]),
        "^~" => (LocationMatch::PrefixNoRegex, &d.args[1..]),
        "~" => (LocationMatch::Regex, &d.args[1..]),
        "~*" => (LocationMatch::RegexCi, &d.args[1..]),
        other if other.starts_with('@') => {
            if d.args.len() != 1 {
                return Err(format!(
                    "第 {} 行: 命名 location {other:?} 不接受额外参数",
                    d.line
                ));
            }
            (LocationMatch::Named, &d.args[..])
        }
        _ => (LocationMatch::Prefix, &d.args[..]),
    };
    if rest.is_empty() {
        return Err(format!("第 {} 行: location 缺少路径或正则", d.line));
    }
    // 正则可能被解析器按空白切成多段（`location ~ ^/a b$`），拼回原样；
    // 路径/命名 location 只接受一个 token。
    let pattern = if matches!(matcher, LocationMatch::Regex | LocationMatch::RegexCi) {
        rest.join(" ")
    } else {
        if rest.len() != 1 {
            return Err(format!(
                "第 {} 行: location {matcher:?} 只接受一个路径参数",
                d.line
            ));
        }
        rest[0].clone()
    };
    Ok((matcher, pattern))
}

fn map_location(cfg: &mut StandaloneConfig, d: &Directive) -> Result<(), String> {
    let (matcher, pattern) = parse_location_header(d)?;
    let inner = block(d)?;
    let has_proxy = inner
        .iter()
        .any(|i| matches!(i.name.as_str(), "proxy_pass" | "grpc_pass"))
        || inner.iter().any(|i| i.name == "location");
    if has_proxy {
        if inner
            .iter()
            .any(|i| matches!(i.name.as_str(), "root" | "try_files" | "flv" | "mp4"))
        {
            return Err(format!(
                "第 {} 行: location {pattern:?} 同时出现反代与静态指令（语义互斥，请拆成两个 location）",
                d.line
            ));
        }
        emit_proxy_location(cfg, d, matcher, pattern, None, None)?;
        return Ok(());
    }
    if !matcher.is_uri() || pattern != "/" {
        return Err(format!(
            "第 {} 行: location {pattern:?} 没有 proxy_pass / grpc_pass，且不是静态根 /；\
             静态子句在独立版没有对应表达能力",
            d.line
        ));
    }
    for directive in inner {
        match directive.name.as_str() {
            "root" => {
                let static_cfg = cfg.r#static.get_or_insert_with(StaticSection::default);
                static_cfg.enabled = true;
                static_cfg.root = Some(PathBuf::from(arg(directive, 0)?));
            }
            "try_files" => {
                let static_cfg = cfg.r#static.get_or_insert_with(StaticSection::default);
                static_cfg.enabled = true;
                static_cfg.try_files = Some(directive.args.clone());
            }
            "flv" | "mp4" => map_media_flag(cfg, directive)?,
            // `image_filter` 系列：静态根 location 内与 http/server 级同一套口径
            "image_filter"
            | "image_filter_buffer"
            | "image_filter_jpeg_quality"
            | "image_filter_sharpen"
            | "image_filter_transparency"
            | "image_filter_interlace"
            | "image_filter_webp_quality" => map_image_filter_directive(cfg, directive)?,
            "location" => {
                return Err(format!(
                    "第 {} 行: 静态根下的嵌套 location 在独立版无对应表达能力（单站点只有一个静态根）；\
                     请在代码即配置里用 `App::locations` 为每个子句显式构造端点",
                    directive.line
                ));
            }
            other => return Err(unsupported(other, directive.line)),
        }
    }
    Ok(())
}

/// 递归构建 location 子树（任意层级）。
///
/// 继承口径与 nginx 一致：子块**继承父块的全部代理指令**，显式写了则覆盖；
/// `proxy_set_header` 是整组覆盖（子块一旦写了一条，继承来的整组作废）。
/// 没有内容处理器的 location 只是分组节点（不注册路由），请求落到更外层的处理器。
///
/// nginx 的嵌套约束逐条保留：子路径必须落在最近的前缀祖先内；精确 location
/// 没有子树语义；嵌套正则 / `@name` 见模块文档的「不适用」说明。
fn emit_proxy_location(
    cfg: &mut StandaloneConfig,
    d: &Directive,
    matcher: LocationMatch,
    pattern: String,
    inherited: Option<&ProxyRoute>,
    ancestor: Option<(&LocationMatch, &str)>,
) -> Result<(), String> {
    if inherited.is_some() {
        match matcher {
            LocationMatch::Regex | LocationMatch::RegexCi => {
                return Err(format!(
                    "第 {} 行: 嵌套正则 location {pattern:?} 无对应表达能力（本实现用单张扁平 location 表，\
                     无法表达「仅在父前缀命中时才尝试」的树内正则顺序）；\
                     请写成顶层锚定正则 `location ~ ^{}/…`",
                    d.line,
                    ancestor
                        .map(|(_, p)| p.trim_end_matches('/').to_string())
                        .unwrap_or_default()
                ));
            }
            LocationMatch::Named => {
                // 命名 location 不属于 URI 层级，按顶层锚点注册（只由内部跳转命中）。
            }
            _ => match ancestor {
                None => {
                    return Err(format!(
                        "第 {} 行: 嵌套 location {pattern:?} 只能出现在前缀 location 内",
                        d.line
                    ));
                }
                Some((LocationMatch::Exact, parent_path)) => {
                    return Err(format!(
                        "第 {} 行: 精确 location {parent_path:?} 内不允许嵌套 location（nginx 同样拒绝，\
                         精确 location 没有子树语义）",
                        d.line
                    ));
                }
                Some((_, parent_path)) => {
                    let base = parent_path.trim_end_matches('/');
                    if !pattern.starts_with('/') || !pattern.starts_with(base) {
                        return Err(format!(
                            "第 {} 行: 嵌套 location {pattern:?} 不在父 location {parent_path:?} 内",
                            d.line
                        ));
                    }
                }
            },
        }
    }

    let inner = block(d)?;
    #[cfg(all(feature = "rewrite", any(feature = "proxy", feature = "grpc")))]
    let rewrite_chain = build_rewrite_chain(inner)?;
    let mut route = inherited.cloned().unwrap_or_default();
    let has_inherited_handler = route.proxy_pass.is_some() || route.grpc_pass.is_some();
    // 反代与静态指令互斥：继承来的处理器同样算「有反代」。
    let declares_handler = inner
        .iter()
        .any(|i| matches!(i.name.as_str(), "proxy_pass" | "grpc_pass"));
    if (has_inherited_handler || declares_handler)
        && inner
            .iter()
            .any(|i| matches!(i.name.as_str(), "root" | "try_files" | "flv" | "mp4"))
    {
        return Err(format!(
            "第 {} 行: location {pattern:?} 同时出现反代与静态指令（语义互斥，请拆成两个 location）",
            d.line
        ));
    }
    route.location = pattern.clone();
    route.matcher = matcher;

    let mut nested = Vec::new();
    let mut headers_declared = false;
    for directive in inner {
        if directive.name == "location" {
            nested.push(directive.clone());
            continue;
        }
        #[cfg(all(feature = "rewrite", any(feature = "proxy", feature = "grpc")))]
        if is_rewrite_directive(&directive.name) {
            continue;
        }
        if directive.name == "proxy_set_header" && !headers_declared {
            // nginx 的整组覆盖：子块写过任何一条 header，就不再继承父块的整组。
            route.proxy_set_header.clear();
            headers_declared = true;
        }
        map_proxy_route_directive(&mut route, directive)?;
    }

    let has_handler = route.proxy_pass.is_some() || route.grpc_pass.is_some();
    // rewrite 指令**不随 location 继承**（nginx 的 rewrite 只在命中的那个 location 里跑），
    // 因此这里按本块自己的链覆盖，而不是沿用父链。
    #[cfg(all(feature = "rewrite", any(feature = "proxy", feature = "grpc")))]
    {
        route.rewrites = rewrite_chain.map(|chain| {
            std::sync::Arc::new(RewritePre { chain })
                as std::sync::Arc<dyn xorevia::location::PreDispatch>
        });
        if route.rewrites.is_some() && !has_handler {
            return Err(format!(
                "第 {} 行: location {pattern:?} 只有 rewrite 而没有 proxy_pass / grpc_pass；\
                 本实现只把 rewrite 链挂在实际转发的路由上，分组 location 的改写不会被执行，\
                 请把它写进有处理器的 location",
                d.line
            ));
        }
    }
    if !has_handler && nested.is_empty() {
        return Err(format!(
            "第 {} 行: location {pattern:?} 声明了空的反代块（缺少 proxy_pass / grpc_pass）",
            d.line
        ));
    }
    if has_handler {
        proxy_section(cfg).routes.push(route.clone());
    }

    // 最近的前缀祖先：当前是前缀就换成本层，否则沿用外层（精确/命名不构成新的作用域边界）。
    let next_ancestor = match matcher {
        LocationMatch::Prefix | LocationMatch::PrefixNoRegex => Some((&matcher, pattern.as_str())),
        _ => ancestor,
    };
    // 借用拆分：`route` 需要作为父链传给递归，而 `next_ancestor` 借用 `pattern`/`matcher`。
    let ancestor_owned = next_ancestor.map(|(m, p)| (*m, p.to_string()));
    for child in &nested {
        let (cm, cp) = parse_location_header(child)?;
        emit_proxy_location(
            cfg,
            child,
            cm,
            cp,
            Some(&route),
            ancestor_owned.as_ref().map(|(m, p)| (m, p.as_str())),
        )?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// HTTP 反代 / gRPC 反代：nginx.conf → ProxySection
// ---------------------------------------------------------------------------

fn proxy_section(cfg: &mut StandaloneConfig) -> &mut ProxySection {
    cfg.proxy.get_or_insert_with(ProxySection::default)
}

/// rewrite 模块的指令名（由 `build_rewrite_chain` 统一处理，不再走单值旋钮映射）。
#[cfg(all(feature = "rewrite", any(feature = "proxy", feature = "grpc")))]
fn is_rewrite_directive(name: &str) -> bool {
    matches!(name, "rewrite" | "return" | "set" | "break" | "if")
}

/// 把 nginx 的 rewrite 指令链装成 `xorevia-location` 的预分发钩子。
///
/// 为什么挂在预分发钩子而不是普通中间件：`last` 要求**重新匹配 location**，
/// 中间件在路由之下运行、看不到路由表；钩子由 `Locations::call` 在命中之后调用，
/// 能按新 URI 回到匹配循环（上限 10 次，与 nginx 一致）。
#[cfg(all(feature = "rewrite", any(feature = "proxy", feature = "grpc")))]
#[derive(Debug)]
struct RewritePre {
    chain: xorevia::rewrite::Rewrite,
}

#[cfg(all(feature = "rewrite", any(feature = "proxy", feature = "grpc")))]
impl xorevia::location::PreDispatch for RewritePre {
    fn pre(&self, req: &mut xorevia::http::Request) -> xorevia::location::PreOutcome {
        match self.chain.apply(req) {
            xorevia::rewrite::RewriteOutcome::Continue => xorevia::location::PreOutcome::Continue,
            xorevia::rewrite::RewriteOutcome::Break => xorevia::location::PreOutcome::Break,
            xorevia::rewrite::RewriteOutcome::Last => xorevia::location::PreOutcome::Last,
            xorevia::rewrite::RewriteOutcome::Respond(response) => {
                xorevia::location::PreOutcome::Respond(response)
            }
        }
    }
}

/// 若块内有 rewrite 类指令，编译成一条链；否则 `None`。
#[cfg(all(feature = "rewrite", any(feature = "proxy", feature = "grpc")))]
fn build_rewrite_chain(directives: &[Directive]) -> Result<Option<xorevia::rewrite::Rewrite>, String> {
    if !directives.iter().any(|d| is_rewrite_directive(&d.name)) {
        return Ok(None);
    }
    let chain = fill_rewrite_chain(xorevia::rewrite::Rewrite::new(), directives, false)?;
    Ok(Some(chain))
}

/// 顺序把指令追加到链上；`if` 块递归（语义等价于「条件成立才执行这些指令」）。
///
/// `inside_if = false`（location 顶层）：只挑改写类指令，其余（`proxy_pass`、
/// `proxy_set_header` 等）交给下层逐条映射，不能在这里当未知指令报错；
/// `inside_if = true`：`if` 块里出现改写类以外的指令是配置错误（nginx 同样不允许
/// 把 `proxy_pass` 放进 `if`），报错而不是悄悄丢掉。
#[cfg(all(feature = "rewrite", any(feature = "proxy", feature = "grpc")))]
fn fill_rewrite_chain(
    mut chain: xorevia::rewrite::Rewrite,
    directives: &[Directive],
    inside_if: bool,
) -> Result<xorevia::rewrite::Rewrite, String> {
    for d in directives {
        if !is_rewrite_directive(&d.name) {
            if inside_if {
                return Err(format!(
                    "第 {} 行: if 块里不允许 {} 指令（只接受 rewrite/return/set/break/if）",
                    d.line, d.name
                ));
            }
            continue;
        }
        chain = match d.name.as_str() {
            "rewrite" => {
                if !(2..=3).contains(&d.args.len()) {
                    return Err(format!(
                        "第 {} 行: rewrite 需要 `rewrite <正则> <替换> [last|break|redirect|permanent]`",
                        d.line
                    ));
                }
                let flag = match d.args.get(2).map(String::as_str) {
                    None => xorevia::rewrite::Flag::None,
                    Some("last") => xorevia::rewrite::Flag::Last,
                    Some("break") => xorevia::rewrite::Flag::Break,
                    Some("redirect") => xorevia::rewrite::Flag::Redirect,
                    Some("permanent") => xorevia::rewrite::Flag::Permanent,
                    Some(other) => {
                        return Err(format!(
                            "第 {} 行: rewrite 的 flag {other:?} 不支持（只接受 last/break/redirect/permanent）",
                            d.line
                        ));
                    }
                };
                chain
                    .rewrite(&d.args[0], &d.args[1], flag)
                    .map_err(|e| format!("第 {} 行: rewrite 指令非法: {e}", d.line))?
            }
            "return" => match d.args.as_slice() {
                [value] => {
                    if let Ok(status) = value.parse::<u16>() {
                        chain
                            .status(status)
                            .map_err(|e| format!("第 {} 行: return {status} 非法: {e}", d.line))?
                    } else if is_url_target(value) {
                        chain
                            .redirect_to_url(value)
                            .map_err(|e| format!("第 {} 行: return 跳转非法: {e}", d.line))?
                    } else {
                        return Err(format!(
                            "第 {} 行: return 的参数 {value:?} 既不是状态码也不是 http(s) URL",
                            d.line
                        ));
                    }
                }
                [status, value] => {
                    let Ok(status) = status.parse::<u16>() else {
                        return Err(format!("第 {} 行: return 的第一个参数必须是状态码", d.line));
                    };
                    // nginx 口径：3xx 时第二个参数是跳转 URL，其余是响应体。
                    if matches!(status, 301 | 302 | 303 | 307 | 308) {
                        chain.redirect(status, value).map_err(|e| {
                            format!("第 {} 行: return {status} 跳转非法: {e}", d.line)
                        })?
                    } else {
                        chain.response(status, value).map_err(|e| {
                            format!("第 {} 行: return {status} 响应非法: {e}", d.line)
                        })?
                    }
                }
                _ => {
                    return Err(format!(
                        "第 {} 行: return 只接受 `return <状态码> [文本|URL]`",
                        d.line
                    ));
                }
            },
            "set" => {
                if d.args.len() != 2 {
                    return Err(format!("第 {} 行: set 需要 `set $变量 值`", d.line));
                }
                chain
                    .set(&d.args[0], &d.args[1])
                    .map_err(|e| format!("第 {} 行: set 指令非法: {e}", d.line))?
            }
            "break" => {
                if !d.args.is_empty() {
                    return Err(format!("第 {} 行: break 不接受参数", d.line));
                }
                chain.break_()
            }
            "if" => {
                let condition = parse_if_condition(d)?;
                let inner = block(d)?;
                chain
                    .if_block(condition, move |inner_chain| {
                        fill_rewrite_chain(inner_chain, inner, true)
                            .map_err(xorevia::rewrite::RewriteError)
                    })
                    .map_err(|e| format!("第 {} 行: if 块非法: {e}", d.line))?
            }
            other => return Err(unsupported(other, d.line)),
        };
    }
    Ok(chain)
}

/// `if (<变量> <运算符> <值>)`：nginx 的括号可能被词法层拆成独立 token。
#[cfg(all(feature = "rewrite", any(feature = "proxy", feature = "grpc")))]
fn parse_if_condition(d: &Directive) -> Result<xorevia::rewrite::Condition, String> {
    let mut text = d.args.join(" ");
    if let Some(rest) = text.strip_prefix('(') {
        text = rest.to_string();
    }
    if let Some(rest) = text.strip_suffix(')') {
        text = rest.to_string();
    }
    let text = text.trim();
    if text.is_empty() {
        return Err(format!("第 {} 行: if 条件为空", d.line));
    }
    let ops = ["!~*", "!~", "~*", "~", "!=", "="];
    let mut found = None;
    'scan: for (idx, _) in text.char_indices() {
        for op in ops {
            if text[idx..].starts_with(op) {
                found = Some((idx, op));
                break 'scan;
            }
        }
    }
    let Some((idx, op)) = found else {
        return Err(format!(
            "第 {} 行: if 条件 {text:?} 缺少运算符（支持 = != ~ ~* !~ !~*）",
            d.line
        ));
    };
    let left = text[..idx].trim();
    let right = text[idx + op.len()..].trim();
    if left.is_empty() || right.is_empty() {
        return Err(format!("第 {} 行: if 条件 {text:?} 的操作数缺失", d.line));
    }
    let condition = match op {
        "=" => xorevia::rewrite::Condition::equals(left, right),
        "!=" => xorevia::rewrite::Condition::not_equals(left, right),
        "~" => xorevia::rewrite::Condition::matches(left, right, false),
        "~*" => xorevia::rewrite::Condition::matches(left, right, true),
        "!~" => xorevia::rewrite::Condition::not_matches(left, right, false),
        "!~*" => xorevia::rewrite::Condition::not_matches(left, right, true),
        _ => unreachable!("运算符来自固定清单"),
    };
    condition.map_err(|e| format!("第 {} 行: if 条件非法: {e}", d.line))
}

#[cfg(all(feature = "rewrite", any(feature = "proxy", feature = "grpc")))]
fn is_url_target(value: &str) -> bool {
    value.starts_with("http://") || value.starts_with("https://")
}

/// `http {}` / `server {}` 级的代理默认值（单站点下两者等价）。
fn map_proxy_section_directive(section: &mut ProxySection, d: &Directive) -> Result<(), String> {
    match d.name.as_str() {
        "proxy_set_header" => {
            let name = arg(d, 0)?;
            let value = d
                .args
                .get(1)
                .ok_or_else(|| format!("第 {} 行: proxy_set_header 缺少值", d.line))?;
            section
                .proxy_set_header
                .insert(name.to_string(), value.clone());
        }
        "proxy_connect_timeout" => section.connect_timeout = Some(duration(d)?),
        "proxy_read_timeout" => section.read_timeout = Some(duration(d)?),
        "proxy_send_timeout" => section.write_timeout = Some(duration(d)?),
        "proxy_buffering" => section.buffering = Some(switch(d)?),
        "proxy_http_version" => {
            let v = arg(d, 0)?.to_string();
            if !matches!(v.as_str(), "1.0" | "1.1") {
                return Err(format!(
                    "第 {} 行: proxy_http_version {v:?} 只接受 1.0 / 1.1",
                    d.line
                ));
            }
            section.http_version = Some(v);
        }
        "proxy_buffer_size" => section.proxy_buffer_size = Some(byte_size(d, 0)?),
        "proxy_buffers" => section.proxy_buffers = Some(buffer_spec(d)?),
        "proxy_busy_buffers_size" => section.proxy_busy_buffers_size = Some(byte_size(d, 0)?),
        "proxy_next_upstream" => {
            if d.args.is_empty() {
                return Err(format!("第 {} 行: proxy_next_upstream 缺少参数", d.line));
            }
            section.proxy_next_upstream.extend(d.args.iter().cloned());
        }
        "proxy_next_upstream_tries" => {
            section.proxy_next_upstream_tries = Some(parse_u32(arg(d, 0)?, "tries", d.line)?);
        }
        "proxy_next_upstream_timeout" => {
            section.proxy_next_upstream_timeout = Some(duration(d)?);
        }
        "proxy_redirect" => section.proxy_redirect = Some(redirect_spec(d)?),
        "proxy_cache" => {
            let zone = arg(d, 0)?;
            if zone == "off" {
                section.cache_enabled = Some(false);
            } else {
                if section
                    .cache
                    .as_ref()
                    .and_then(|c| c.path.as_ref())
                    .is_none()
                {
                    return Err(format!(
                        "第 {} 行: proxy_cache {zone:?} 之前必须有 proxy_cache_path（本实现只有一块缓存）",
                        d.line
                    ));
                }
                if let Some(keys) = section.cache.as_ref().and_then(|c| c.keys_zone.as_deref())
                    && let Some((name, _)) = keys.split_once(':')
                    && name != zone
                {
                    return Err(format!(
                        "第 {} 行: proxy_cache {zone:?} 与 keys_zone 名 {name:?} 不一致",
                        d.line
                    ));
                }
                section.cache_enabled = Some(true);
            }
        }
        "proxy_cache_key" => section.cache_key = Some(single_arg(d)?.to_string()),
        "proxy_cache_valid" => {
            if d.args.len() < 2 {
                return Err(format!(
                    "第 {} 行: proxy_cache_valid 期望 `[状态码…] 时长`",
                    d.line
                ));
            }
            section.cache_valid.push(d.args.join(" "));
        }
        "proxy_cache_bypass" => {
            if d.args.is_empty() {
                return Err(format!("第 {} 行: proxy_cache_bypass 缺少参数", d.line));
            }
            section.cache_bypass.extend(d.args.iter().cloned());
        }
        "proxy_no_cache" => {
            if d.args.is_empty() {
                return Err(format!("第 {} 行: proxy_no_cache 缺少参数", d.line));
            }
            section.no_cache.extend(d.args.iter().cloned());
        }
        "proxy_cache_methods" => {
            if d.args.is_empty() {
                return Err(format!("第 {} 行: proxy_cache_methods 缺少参数", d.line));
            }
            section
                .cache_methods
                .get_or_insert_with(Vec::new)
                .extend(d.args.iter().cloned());
        }
        "proxy_cache_min_uses" => {
            section.cache_min_uses = Some(parse_u32(arg(d, 0)?, "min_uses", d.line)?);
        }
        "proxy_cache_lock" => section.cache_lock = Some(switch(d)?),
        "proxy_cache_revalidate" => section.cache_revalidate = Some(switch(d)?),
        "proxy_ssl_trusted_certificate" => {
            section.tls.get_or_insert_with(ProxyTls::default).trust_root =
                PathBuf::from(arg(d, 0)?);
        }
        "proxy_ssl_verify" => {
            if !switch(d)? {
                return Err(format!(
                    "第 {} 行: proxy_ssl_verify off 不受支持（本实现恒校验证书链与主机名）",
                    d.line
                ));
            }
        }
        "proxy_ssl_server_name" => {
            // 本实现始终按上游主机名发 SNI：on 是事实陈述，off 无法做到。
            if !switch(d)? {
                return Err(format!(
                    "第 {} 行: proxy_ssl_server_name off 不受支持（本实现始终发送 SNI）",
                    d.line
                ));
            }
        }
        "slice" | "slice_start_arg" => {
            // 切片配置只落在 [[proxy.route]]，没有节级默认值的落点；
            // 在 http/server 级出现时明确报错，避免"解析了但不生效"。
            return Err(format!(
                "第 {} 行: {} 只能写在 location 内（本实现只有路由级切片配置）",
                d.line, d.name
            ));
        }
        other => return Err(unsupported(other, d.line)),
    }
    Ok(())
}

/// `location {}` 内的反代指令。
fn map_proxy_route_directive(route: &mut ProxyRoute, d: &Directive) -> Result<(), String> {
    match d.name.as_str() {
        "proxy_pass" => {
            if d.args.len() != 1 {
                return Err(format!(
                    "第 {} 行: proxy_pass 只接受一个目标（形如 http://backend/base/）",
                    d.line
                ));
            }
            route.proxy_pass = Some(arg(d, 0)?.to_string());
        }
        "grpc_pass" => {
            if d.args.len() != 1 {
                return Err(format!(
                    "第 {} 行: grpc_pass 只接受一个目标（形如 grpc://backend/svc）",
                    d.line
                ));
            }
            route.grpc_pass = Some(arg(d, 0)?.to_string());
        }
        "proxy_set_header" => {
            let name = arg(d, 0)?;
            let value = d
                .args
                .get(1)
                .ok_or_else(|| format!("第 {} 行: proxy_set_header 缺少值", d.line))?;
            route
                .proxy_set_header
                .insert(name.to_string(), value.clone());
        }
        "proxy_connect_timeout" => route.connect_timeout = Some(duration(d)?),
        "proxy_read_timeout" => route.read_timeout = Some(duration(d)?),
        "proxy_send_timeout" => route.write_timeout = Some(duration(d)?),
        "proxy_buffering" => route.buffering = Some(switch(d)?),
        "proxy_http_version" => {
            let v = arg(d, 0)?.to_string();
            if !matches!(v.as_str(), "1.0" | "1.1") {
                return Err(format!(
                    "第 {} 行: proxy_http_version {v:?} 只接受 1.0 / 1.1",
                    d.line
                ));
            }
            route.http_version = Some(v);
        }
        "proxy_buffer_size" => route.proxy_buffer_size = Some(byte_size(d, 0)?),
        "proxy_buffers" => route.proxy_buffers = Some(buffer_spec(d)?),
        "proxy_busy_buffers_size" => route.proxy_busy_buffers_size = Some(byte_size(d, 0)?),
        "proxy_next_upstream" => {
            if d.args.is_empty() {
                return Err(format!("第 {} 行: proxy_next_upstream 缺少参数", d.line));
            }
            route.proxy_next_upstream.extend(d.args.iter().cloned());
        }
        "proxy_next_upstream_tries" => {
            route.proxy_next_upstream_tries = Some(parse_u32(arg(d, 0)?, "tries", d.line)?);
        }
        "proxy_next_upstream_timeout" => {
            route.proxy_next_upstream_timeout = Some(duration(d)?);
        }
        "proxy_redirect" => route.proxy_redirect = Some(redirect_spec(d)?),
        "proxy_cache" => {
            route.cache = Some(!matches!(arg(d, 0)?, "off"));
        }
        "proxy_cache_key" => route.cache_key = Some(single_arg(d)?.to_string()),
        "proxy_cache_valid" => {
            if d.args.len() < 2 {
                return Err(format!(
                    "第 {} 行: proxy_cache_valid 期望 `[状态码…] 时长`",
                    d.line
                ));
            }
            route.cache_valid.push(d.args.join(" "));
        }
        "proxy_cache_bypass" => {
            if d.args.is_empty() {
                return Err(format!("第 {} 行: proxy_cache_bypass 缺少参数", d.line));
            }
            route.cache_bypass.extend(d.args.iter().cloned());
        }
        "proxy_no_cache" => {
            if d.args.is_empty() {
                return Err(format!("第 {} 行: proxy_no_cache 缺少参数", d.line));
            }
            route.no_cache.extend(d.args.iter().cloned());
        }
        "proxy_cache_methods" => {
            if d.args.is_empty() {
                return Err(format!("第 {} 行: proxy_cache_methods 缺少参数", d.line));
            }
            route
                .cache_methods
                .get_or_insert_with(Vec::new)
                .extend(d.args.iter().cloned());
        }
        "proxy_cache_min_uses" => {
            route.cache_min_uses = Some(parse_u32(arg(d, 0)?, "min_uses", d.line)?);
        }
        "proxy_cache_lock" => route.cache_lock = Some(switch(d)?),
        "proxy_cache_revalidate" => route.cache_revalidate = Some(switch(d)?),
        "proxy_cache_purge" => {
            // 第三方模块 ngx_cache_purge 的常见写法 `proxy_cache_purge PURGE from $cond`
            // 与简写 `proxy_cache_purge $cond` 都接受；本实现固定方法为 PURGE。
            let cond = match d.args.as_slice() {
                [cond] => cond.clone(),
                [method, from, cond] if method.eq_ignore_ascii_case("PURGE") && from == "from" => {
                    cond.clone()
                }
                _ => {
                    return Err(format!(
                        "第 {} 行: proxy_cache_purge 需要 `proxy_cache_purge [PURGE from] <条件变量>`",
                        d.line
                    ));
                }
            };
            route.cache_purge = Some(cond);
        }
        "slice" => {
            let raw = single_arg(d)?;
            // 与 config::proxy::ProxyRoute::validate 同口径：尺寸必须是正数。
            // 翻译期先拦一道，避免非法值流到装配层才报错。
            parse_byte_size(raw).filter(|n| *n > 0).ok_or_else(|| {
                format!(
                    "第 {} 行: slice {raw:?} 非法（期望 1m / 512k / 正数字节）",
                    d.line
                )
            })?;
            route.slice = Some(raw.to_string());
        }
        "slice_start_arg" => {
            let name = single_arg(d)?;
            if name.trim().is_empty() || name.chars().any(|c| matches!(c, '=' | '&' | '?' | '#')) {
                return Err(format!(
                    "第 {} 行: slice_start_arg {name:?} 非法（不能为空或含 = & ? #）",
                    d.line
                ));
            }
            route.slice_start_arg = Some(name.to_string());
        }
        "proxy_ssl_trusted_certificate" => {
            route.tls.get_or_insert_with(ProxyTls::default).trust_root = PathBuf::from(arg(d, 0)?);
        }
        "proxy_ssl_verify" => {
            if !switch(d)? {
                return Err(format!(
                    "第 {} 行: proxy_ssl_verify off 不受支持（本实现恒校验证书链与主机名）",
                    d.line
                ));
            }
        }
        "proxy_ssl_server_name" => {
            if !switch(d)? {
                return Err(format!(
                    "第 {} 行: proxy_ssl_server_name off 不受支持（本实现始终发送 SNI）",
                    d.line
                ));
            }
        }
        "proxy_cache_path" => {
            return Err(format!(
                "第 {} 行: proxy_cache_path 只能写在 http 块内（nginx 同义）",
                d.line
            ));
        }
        // 这些指令没有对应旋钮：启动期如实拒绝，避免"配了但没生效"。
        "proxy_max_temp_file_size" | "proxy_temp_path" | "proxy_temp_file_write_size" => {
            return Err(format!(
                "第 {} 行: {} 不适用：本实现不落临时文件（响应全程在内存/流式转发）",
                d.line, d.name
            ));
        }
        "proxy_intercept_errors"
        | "proxy_pass_request_body"
        | "proxy_pass_request_headers"
        | "proxy_hide_header"
        | "proxy_pass_header"
        | "proxy_set_body"
        | "proxy_method"
        | "proxy_ssl_protocols"
        | "proxy_ssl_ciphers"
        | "proxy_ssl_session_reuse"
        | "proxy_ssl_certificate"
        | "proxy_ssl_certificate_key" => {
            return Err(format!(
                "第 {} 行: {} 在独立版没有对应旋钮（不静默忽略）",
                d.line, d.name
            ));
        }
        other => return Err(unsupported(other, d.line)),
    }
    Ok(())
}

/// `upstream NAME { … }`：分组名 + 轮询算法 + 上游 server 列表。
fn map_upstream(cfg: &mut StandaloneConfig, d: &Directive) -> Result<(), String> {
    let name = arg(d, 0)?.to_string();
    if cfg
        .proxy
        .as_ref()
        .is_some_and(|p| p.upstreams.iter().any(|u| u.name == name))
    {
        return Err(format!("第 {} 行: upstream {name:?} 重复定义", d.line));
    }
    let mut up = ProxyUpstream {
        name: name.clone(),
        ..ProxyUpstream::default()
    };
    let mut algorithm_seen = false;
    for inner in block(d)? {
        match inner.name.as_str() {
            "server" => up.servers.push(upstream_server(inner)?),
            "least_conn" => {
                set_algorithm(&mut up, "least_conn", &mut algorithm_seen, inner)?;
            }
            "ip_hash" => {
                set_algorithm(&mut up, "ip_hash", &mut algorithm_seen, inner)?;
            }
            "round_robin" => {
                set_algorithm(&mut up, "round_robin", &mut algorithm_seen, inner)?;
            }
            "hash" => {
                set_algorithm(&mut up, "hash", &mut algorithm_seen, inner)?;
                up.hash_key = Some(arg(inner, 0)?.to_string());
                if inner.args.len() > 1 {
                    return Err(format!(
                        "第 {} 行: hash 的 consistent 参数无可映射的实现（本实现是普通取模哈希）",
                        inner.line
                    ));
                }
            }
            // 连接池与分组状态：落到 `ProxyUpstream` 的真实旋钮。
            "keepalive" => {
                let n = parse_u32(arg(inner, 0)?, "keepalive", inner.line)?;
                if n == 0 {
                    return Err(format!(
                        "第 {} 行: upstream keepalive = 0 非法（写正数表示每台上游的空闲连接上限）",
                        inner.line
                    ));
                }
                up.keepalive = Some(n);
            }
            "keepalive_timeout" => up.keepalive_timeout = Some(duration(inner)?),
            "zone" => {
                if inner.args.is_empty() || inner.args.len() > 2 {
                    return Err(format!(
                        "第 {} 行: upstream zone 期望 `name [size]`",
                        inner.line
                    ));
                }
                up.zone = Some(inner.args.join(" "));
            }
            "resolver" => {
                if inner.args.is_empty() {
                    return Err(format!(
                        "第 {} 行: resolver 至少需要一个 DNS 地址",
                        inner.line
                    ));
                }
                up.resolver = Some(inner.args.join(" "));
            }
            "resolver_timeout" => up.resolver_timeout = Some(duration(inner)?),
            "keepalive_requests" => {
                if inner.args.is_empty() {
                    return Err(format!(
                        "第 {} 行: keepalive_requests 缺少请求数",
                        inner.line
                    ));
                }
                up.keepalive_requests = Some(number(inner, 0)? as u32);
            }
            "sticky" | "state" | "queue" | "random" | "least_time" => {
                return Err(format!(
                    "第 {} 行: upstream 内 {} 在独立版没有对应旋钮",
                    inner.line, inner.name
                ));
            }
            other => return Err(unsupported(other, inner.line)),
        }
    }
    if up.servers.is_empty() {
        return Err(format!(
            "第 {} 行: upstream {name:?} 没有任何 server",
            d.line
        ));
    }
    proxy_section(cfg).upstreams.push(up);
    Ok(())
}

fn set_algorithm(
    up: &mut ProxyUpstream,
    value: &str,
    seen: &mut bool,
    d: &Directive,
) -> Result<(), String> {
    if *seen {
        return Err(format!("第 {} 行: upstream 里重复声明负载均衡算法", d.line));
    }
    *seen = true;
    up.algorithm = Some(value.to_string());
    Ok(())
}

/// `server host:port [weight=N] [backup] [down];`
fn upstream_server(d: &Directive) -> Result<ProxyServer, String> {
    let address = arg(d, 0)?.to_string();
    let mut server = ProxyServer {
        address,
        ..ProxyServer::default()
    };
    for token in d.args.iter().skip(1) {
        if let Some(v) = token.strip_prefix("weight=") {
            server.weight = Some(
                v.parse()
                    .map_err(|_| format!("第 {} 行: 非法的 weight {v:?}", d.line))?,
            );
        } else if let Some(v) = token.strip_prefix("max_conns=") {
            server.max_conns = Some(parse_u32(v, "max_conns", d.line)?);
        } else if let Some(v) = token.strip_prefix("max_fails=") {
            let n = parse_u32(v, "max_fails", d.line)?;
            if n == 0 {
                return Err(format!(
                    "第 {} 行: max_fails = 0 无对应旋钮（0 在 nginx 里表示不摘除，本实现必须给正数）",
                    d.line
                ));
            }
            server.max_fails = Some(n);
        } else if let Some(v) = token.strip_prefix("fail_timeout=") {
            let parsed = parse_duration(v)
                .ok_or_else(|| format!("第 {} 行: 无法解析的 fail_timeout {v:?}", d.line))?;
            server.fail_timeout = Some(Humantime(parsed));
        } else if token == "backup" {
            server.backup = Some(true);
        } else if token == "down" {
            server.down = Some(true);
        } else if token.starts_with("slow_start=") {
            return Err(format!(
                "第 {} 行: slow_start 未实现（nginx Plus 才有）",
                d.line
            ));
        } else if token == "resolve" {
            return Err(format!(
                "第 {} 行: upstream server 的 resolve 不适用：DNS 由系统解析器在拨号时完成",
                d.line
            ));
        } else {
            return Err(format!(
                "第 {} 行: upstream server 参数 {token:?} 尚未映射",
                d.line
            ));
        }
    }
    Ok(server)
}

/// `flv;` / `mp4;`：nginx 的无参数开关，打开对应媒体伪流式并隐含静态托管。
fn map_media_flag(cfg: &mut StandaloneConfig, d: &Directive) -> Result<(), String> {
    if !d.args.is_empty() {
        return Err(format!("第 {} 行: {} 不接受参数", d.line, d.name));
    }
    let static_cfg = cfg.r#static.get_or_insert_with(StaticSection::default);
    static_cfg.enabled = true;
    match d.name.as_str() {
        "flv" => static_cfg.flv = Some(true),
        "mp4" => static_cfg.mp4 = Some(true),
        _ => unreachable!("只由 flv/mp4 调用"),
    }
    Ok(())
}

/// `image_filter` 系列：只把能落到真实旋钮的指令翻成 `[static]` 字段。
///
/// nginx 的 `sharpen` / `transparency` / `interlace` / `webp_quality` 以及
/// `image_filter off/size/test` 没有对应实现，一律启动期报错并带行号——
/// 与模块文档"不造假开关"同口径，绝不静默忽略。
fn map_image_filter_directive(cfg: &mut StandaloneConfig, d: &Directive) -> Result<(), String> {
    // 独立指令形态（`image_filter_sharpen` 等）：给点名原因，而不是通用"未映射"。
    if matches!(
        d.name.as_str(),
        "image_filter_sharpen"
            | "image_filter_transparency"
            | "image_filter_interlace"
            | "image_filter_webp_quality"
    ) {
        return Err(format!(
            "第 {} 行: {} 不受支持：本实现只支持 image_filter resize/crop/rotate/scale \
             与 image_filter_buffer / image_filter_jpeg_quality（不静默忽略）",
            d.line, d.name
        ));
    }
    let static_cfg = cfg.r#static.get_or_insert_with(StaticSection::default);
    static_cfg.enabled = true;
    match d.name.as_str() {
        "image_filter" => {
            // 先转成 &str 切片再用字面量模式：String 元素不能用 "resize" 直接匹配。
            let parts: Vec<&str> = d.args.iter().map(String::as_str).collect();
            let spec = match parts.as_slice() {
                ["resize", w, h] => {
                    format!("resize {} {}", image_px(w, d)?, image_px(h, d)?)
                }
                ["crop", w, h] => format!("crop {} {}", image_px(w, d)?, image_px(h, d)?),
                ["rotate", deg] => {
                    let n = image_px(deg, d)?;
                    if !matches!(n, 90 | 180 | 270) {
                        return Err(format!(
                            "第 {} 行: image_filter rotate {deg:?} 不受支持（只接受 90 / 180 / 270）",
                            d.line
                        ));
                    }
                    format!("rotate {n}")
                }
                ["scale", pct] => format!("scale {}", image_px(pct, d)?),
                _ => {
                    return Err(format!(
                        "第 {} 行: image_filter 参数 {:?} 不受支持：只支持 \
                         resize W H / crop W H / rotate 90|180|270 / scale PCT \
                         （sharpen / transparency / off / size / test 等不静默忽略）",
                        d.line, d.args
                    ));
                }
            };
            static_cfg.image_filter.push(spec);
        }
        "image_filter_buffer" => {
            let _ = single_arg(d)?; // 恰好一个参数，多余参数不静默丢弃
            static_cfg.image_filter_buffer = Some(byte_size(d, 0)?);
        }
        "image_filter_jpeg_quality" => {
            let q = single_arg(d)?.parse::<u8>().map_err(|_| {
                format!(
                    "第 {} 行: image_filter_jpeg_quality 需要 1..=100 的整数",
                    d.line
                )
            })?;
            if !(1..=100).contains(&q) {
                return Err(format!(
                    "第 {} 行: image_filter_jpeg_quality = {q} 越界（只接受 1..=100）",
                    d.line
                ));
            }
            static_cfg.image_filter_jpeg_quality = Some(q);
        }
        _ => unreachable!("只由 image_filter 系列调用"),
    }
    Ok(())
}

/// image_filter 的数值参数：正整数（像素 / 百分比 / 角度）。
fn image_px(raw: &str, d: &Directive) -> Result<u32, String> {
    raw.parse::<u32>()
        .ok()
        .filter(|n| *n > 0)
        .ok_or_else(|| format!("第 {} 行: {} 的参数 {raw:?} 不是正整数", d.line, d.name))
}

/// stream 顶层声明：server 块里可能引用，故先收集再翻译。
#[derive(Default)]
struct StreamCtx {
    /// 已定义的 upstream 分组名（校验 `proxy_pass <name>` 与 SNI 路由落点）
    upstreams: Vec<String>,
    /// `map $ssl_preread_server_name $name { … }`
    maps: Vec<StreamMap>,
    /// 按客户端地址声明的 `limit_conn_zone`
    conn_zones: Vec<String>,
    /// `limit_req_zone`：(zone 名, 速率 r/s)
    req_zones: Vec<(String, f64)>,
    /// `log_format`：(名字, 格式串)
    log_formats: Vec<(String, String)>,
}

struct StreamMap {
    /// 变量名（`$name` 去掉 `$`）
    name: String,
    /// `default <upstream>`；省略时，`proxy_pass $name` 没有落点，翻译期报错
    default: Option<String>,
    /// (主机名, upstream, 行号)；主机名支持精确与一级通配
    entries: Vec<(String, String, usize)>,
}

/// nginx `stream {}` → `[stream]`。
///
/// 两遍：先收 `upstream` / `map` / `limit_*_zone` / `log_format`，再翻 `server`，
/// 这样声明顺序与 nginx 一致地"先声明后引用"不被强制（引用错仍报错）。
fn map_stream(cfg: &mut StandaloneConfig, d: &Directive) -> Result<(), String> {
    let dirs = block(d)?;
    let mut section = StreamSection::default();
    let mut ctx = StreamCtx::default();
    for item in dirs {
        match item.name.as_str() {
            "upstream" => {
                let (upstream, name) = map_stream_upstream(item)?;
                if ctx.upstreams.contains(&name) {
                    return Err(format!("第 {} 行: upstream {name:?} 重复定义", item.line));
                }
                ctx.upstreams.push(name);
                section.upstream.push(upstream);
            }
            "map" => ctx.maps.push(map_stream_map(item)?),
            "limit_conn_zone" => ctx.conn_zones.push(map_conn_zone(item)?),
            "limit_req_zone" => ctx.req_zones.push(map_req_zone(item)?),
            "log_format" => {
                if item.args.len() != 2 {
                    return Err(format!(
                        "第 {} 行: log_format 只支持 <name> <格式串>（escape=… 未实现）",
                        item.line
                    ));
                }
                let name = item.args[0].clone();
                if ctx.log_formats.iter().any(|(n, _)| *n == name) {
                    return Err(format!("第 {} 行: log_format {name:?} 重复定义", item.line));
                }
                ctx.log_formats.push((name, item.args[1].clone()));
            }
            "access_log" => {
                return Err(format!(
                    "第 {} 行: stream 顶层 access_log 未实现（TOML 只有 \
                     [[stream.server]].access_log）",
                    item.line
                ));
            }
            "server" => {}
            other => return Err(unsupported_stream(other, item.line)),
        }
    }
    for item in dirs.iter().filter(|i| i.name == "server") {
        section.server.push(map_stream_server(item, &ctx)?);
    }
    if section.server.is_empty() {
        return Err(format!(
            "第 {} 行: stream 块没有任何 server {{ }}（至少需要一个监听端）",
            d.line
        ));
    }
    cfg.stream = Some(section);
    Ok(())
}

fn map_stream_upstream(d: &Directive) -> Result<(StreamUpstreamSection, String), String> {
    let name = single_arg(d)?.to_string();
    let mut upstream = StreamUpstreamSection {
        name: name.clone(),
        ..StreamUpstreamSection::default()
    };
    for item in block(d)? {
        match item.name.as_str() {
            "server" => upstream.server.push(map_stream_upstream_server(item)?),
            "least_conn" => upstream.algorithm = Some("least_conn".to_string()),
            "ip_hash" => upstream.algorithm = Some("ip_hash".to_string()),
            "hash" => {
                if item.args.len() > 1 {
                    let extra = &item.args[1];
                    return Err(if extra == "consistent" {
                        format!(
                            "第 {} 行: `hash … consistent` 未实现（[stream.upstream] 只有 \
                             algorithm/hash_key）",
                            item.line
                        )
                    } else {
                        format!(
                            "第 {} 行: hash 只接受一个键参数，实际多出 {extra:?}",
                            item.line
                        )
                    });
                }
                upstream.algorithm = Some("hash".to_string());
                upstream.hash_key = Some(single_arg(item)?.to_string());
            }
            "max_fails" => upstream.max_fails = Some(number(item, 0)? as u32),
            "fail_timeout" => upstream.fail_timeout = Some(duration(item)?),
            other => return Err(unsupported_stream(other, item.line)),
        }
    }
    Ok((upstream, name))
}

fn map_stream_upstream_server(d: &Directive) -> Result<StreamUpstreamServer, String> {
    let address = arg(d, 0)?.to_string();
    if address.starts_with("unix:") {
        return Err(format!(
            "第 {} 行: unix socket 上游未实现（只支持 host:port）",
            d.line
        ));
    }
    let mut server = StreamUpstreamServer {
        address,
        ..StreamUpstreamServer::default()
    };
    for raw in d.args.iter().skip(1) {
        if let Some(value) = raw.strip_prefix("weight=") {
            server.weight = Some(parse_u32(value, "weight", d.line)?);
        } else if let Some(value) = raw.strip_prefix("max_conns=") {
            server.max_conns = Some(parse_u32(value, "max_conns", d.line)? as usize);
        } else if let Some(value) = raw.strip_prefix("max_fails=") {
            server.max_fails = Some(parse_u32(value, "max_fails", d.line)?);
        } else if let Some(value) = raw.strip_prefix("fail_timeout=") {
            let parsed = parse_duration(value)
                .ok_or_else(|| format!("第 {} 行: 无法解析的 fail_timeout {value:?}", d.line))?;
            server.fail_timeout = Some(Humantime(parsed));
        } else if raw == "backup" {
            server.backup = true;
        } else if raw == "down" {
            server.down = true;
        } else if raw.starts_with("slow_start=") {
            return Err(format!(
                "第 {} 行: slow_start 未实现（nginx Plus 才有）",
                d.line
            ));
        } else {
            return Err(format!(
                "第 {} 行: upstream server 不认识参数 {raw:?}",
                d.line
            ));
        }
    }
    Ok(server)
}

fn map_stream_map(d: &Directive) -> Result<StreamMap, String> {
    if d.args.len() != 2 {
        return Err(format!(
            "第 {} 行: map 只支持 `map $ssl_preread_server_name $name {{ … }}`",
            d.line
        ));
    }
    if d.args[0] != "$ssl_preread_server_name" {
        return Err(format!(
            "第 {} 行: stream 的 map 只支持源变量 $ssl_preread_server_name，实际 {:?}",
            d.line, d.args[0]
        ));
    }
    let name = d.args[1]
        .strip_prefix('$')
        .ok_or_else(|| format!("第 {} 行: map 的目标必须是变量（如 $backend）", d.line))?;
    let mut map = StreamMap {
        name: name.to_string(),
        default: None,
        entries: Vec::new(),
    };
    for item in block(d)? {
        if item.name.starts_with('~') {
            return Err(format!(
                "第 {} 行: map 的键 {:?} 用了正则，未实现（只支持精确主机名与一级通配）",
                item.line, item.name
            ));
        }
        if item.name == "default" {
            map.default = Some(single_arg(item)?.to_string());
            continue;
        }
        let target = single_arg(item)?;
        map.entries
            .push((item.name.clone(), target.to_string(), item.line));
    }
    Ok(map)
}

fn map_conn_zone(d: &Directive) -> Result<String, String> {
    let key = arg(d, 0)?;
    if !matches!(key, "$binary_remote_addr" | "$remote_addr") {
        return Err(format!(
            "第 {} 行: limit_conn_zone 只支持按客户端地址（$binary_remote_addr/$remote_addr），\
             实际 {key:?}",
            d.line
        ));
    }
    let zone = d
        .args
        .get(1)
        .ok_or_else(|| format!("第 {} 行: limit_conn_zone 缺少 zone=NAME:SIZE", d.line))?;
    let spec = zone
        .strip_prefix("zone=")
        .ok_or_else(|| format!("第 {} 行: limit_conn_zone 缺少 zone=NAME:SIZE", d.line))?;
    let name = spec.split(':').next().unwrap_or_default();
    if name.is_empty() {
        return Err(format!("第 {} 行: limit_conn_zone 的 zone 名为空", d.line));
    }
    // 尺寸（共享内存配额）在单进程里没有落点：只有序号语义，忽略大小并不改变行为。
    Ok(name.to_string())
}

fn map_req_zone(d: &Directive) -> Result<(String, f64), String> {
    let key = arg(d, 0)?;
    if !matches!(key, "$binary_remote_addr" | "$remote_addr") {
        return Err(format!(
            "第 {} 行: limit_req_zone 只支持按客户端地址（$binary_remote_addr/$remote_addr），\
             实际 {key:?}",
            d.line
        ));
    }
    let mut name = None;
    let mut rate = None;
    for raw in d.args.iter().skip(1) {
        if let Some(rest) = raw.strip_prefix("zone=") {
            name = Some(rest.split(':').next().unwrap_or_default().to_string());
        } else if let Some(rest) = raw.strip_prefix("rate=") {
            rate = Some(parse_stream_rate(rest, d.line)?);
        } else {
            return Err(format!(
                "第 {} 行: limit_req_zone 不认识参数 {raw:?}",
                d.line
            ));
        }
    }
    let name =
        name.ok_or_else(|| format!("第 {} 行: limit_req_zone 缺少 zone=NAME:SIZE", d.line))?;
    let rate = rate.ok_or_else(|| format!("第 {} 行: limit_req_zone 缺少 rate=", d.line))?;
    if name.is_empty() {
        return Err(format!("第 {} 行: limit_req_zone 的 zone 名为空", d.line));
    }
    Ok((name, rate))
}

fn parse_stream_rate(raw: &str, line: usize) -> Result<f64, String> {
    let (digits, per_second) = if let Some(v) = raw.strip_suffix("r/s") {
        (v, true)
    } else if let Some(v) = raw.strip_suffix("r/m") {
        (v, false)
    } else {
        return Err(format!(
            "第 {line} 行: limit_req_zone 的 rate 需要 `Nr/s` 或 `Nr/m`，实际 {raw:?}"
        ));
    };
    let value: f64 = digits
        .parse()
        .map_err(|_| format!("第 {line} 行: 无法解析的速率 {raw:?}"))?;
    if !value.is_finite() || value <= 0.0 {
        return Err(format!("第 {line} 行: 速率必须 > 0，实际 {raw:?}"));
    }
    Ok(if per_second { value } else { value / 60.0 })
}

fn map_stream_server(d: &Directive, ctx: &StreamCtx) -> Result<StreamServerSection, String> {
    let dirs = block(d)?;
    let mut server = StreamServerSection::default();
    let mut listen_seen = false;
    let mut listen_line = d.line;
    let mut ssl = false;
    let mut cert = None;
    let mut key = None;
    let mut proxy_pass: Option<(String, usize)> = None;
    for item in dirs {
        match item.name.as_str() {
            "listen" => {
                if listen_seen {
                    return Err(format!(
                        "第 {} 行: 一个 stream server 只支持一个 listen（每条 \
                         [[stream.server]] 对应一个监听）",
                        item.line
                    ));
                }
                let raw = arg(item, 0)?;
                server.listen = crate::config::normalize_mail_listen(raw)
                    .map_err(|e| format!("第 {} 行: listen {e}", item.line))?;
                listen_seen = true;
                listen_line = item.line;
                for flag in item.args.iter().skip(1) {
                    match flag.as_str() {
                        "udp" => server.udp = true,
                        "proxy_protocol" => server.proxy_protocol = true,
                        "ssl" => ssl = true,
                        other => {
                            return Err(format!(
                                "第 {} 行: stream listen 不认识参数 {other:?}（只支持 \
                                 udp / proxy_protocol / ssl）",
                                item.line
                            ));
                        }
                    }
                }
            }
            "proxy_pass" => proxy_pass = Some((single_arg(item)?.to_string(), item.line)),
            "proxy_timeout" => server.proxy_timeout = Some(duration(item)?),
            "proxy_connect_timeout" => server.proxy_connect_timeout = Some(duration(item)?),
            "proxy_buffer_size" => {
                server.proxy_buffer_size = Some(size(item, 0)? as usize);
            }
            "proxy_protocol" => {
                // nginx `proxy_protocol on` 发出的是 v1 头；v2 需要 TOML 的显式写法。
                if switch(item)? {
                    server.proxy_protocol_out = Some("v1".to_string());
                } else {
                    server.proxy_protocol_out = None;
                }
            }
            "ssl_preread" => server.ssl_preread = switch(item)?,
            "ssl_handshake_timeout" => server.ssl_handshake_timeout = Some(duration(item)?),
            "preread_buffer_size" => server.preread_buffer_size = Some(size(item, 0)? as usize),
            "preread_timeout" => server.preread_timeout = Some(duration(item)?),
            "allow" | "deny" => {
                server
                    .access
                    .push(format!("{} {}", item.name, single_arg(item)?));
            }
            "limit_conn" => {
                if item.args.len() != 2 {
                    return Err(format!(
                        "第 {} 行: limit_conn 需要 `<zone> <数量>` 两个参数",
                        item.line
                    ));
                }
                let zone = &item.args[0];
                if !ctx.conn_zones.iter().any(|z| z == zone) {
                    return Err(format!(
                        "第 {} 行: limit_conn 引用了未声明的 limit_conn_zone {zone:?}",
                        item.line
                    ));
                }
                let n = parse_u32(&item.args[1], "limit_conn", item.line)? as usize;
                if n == 0 {
                    return Err(format!(
                        "第 {} 行: limit_conn 必须 >= 1（0 等于禁止所有连接）",
                        item.line
                    ));
                }
                server.limit_conn = Some(n);
            }
            "limit_req" => {
                let mut zone = None;
                let mut burst = 0u32;
                let mut nodelay = false;
                for raw in &item.args {
                    if let Some(v) = raw.strip_prefix("zone=") {
                        zone = Some(v.to_string());
                    } else if let Some(v) = raw.strip_prefix("burst=") {
                        burst = parse_u32(v, "burst", item.line)?;
                    } else if raw == "nodelay" {
                        nodelay = true;
                    } else {
                        return Err(format!(
                            "第 {} 行: limit_req 不认识参数 {raw:?}（只支持 zone= / burst= / nodelay）",
                            item.line
                        ));
                    }
                }
                let zone =
                    zone.ok_or_else(|| format!("第 {} 行: limit_req 缺少 zone=", item.line))?;
                let rate = ctx
                    .req_zones
                    .iter()
                    .find(|(name, _)| *name == zone)
                    .map(|(_, rate)| *rate)
                    .ok_or_else(|| {
                        format!(
                            "第 {} 行: limit_req 引用了未声明的 limit_req_zone {zone:?}",
                            item.line
                        )
                    })?;
                if !nodelay {
                    return Err(format!(
                        "第 {} 行: 本仓 limit_req 只有立即拒绝语义（等价 nginx `nodelay`）；\
                         请显式写 nodelay",
                        item.line
                    ));
                }
                server.limit_req = Some(StreamLimitReqSection { rate, burst });
            }
            "access_log" => match item.args.as_slice() {
                [flag] if flag == "off" => server.access_log = None,
                [path] => {
                    server.access_log = Some(StreamAccessLogSection {
                        path: Some(PathBuf::from(path)),
                        format: None,
                    });
                }
                [path, format] => {
                    let resolved = ctx
                        .log_formats
                        .iter()
                        .find(|(name, _)| name == format)
                        .map(|(_, f)| f.clone())
                        .ok_or_else(|| {
                            format!(
                                "第 {} 行: access_log 引用了未定义的 log_format {format:?}",
                                item.line
                            )
                        })?;
                    server.access_log = Some(StreamAccessLogSection {
                        path: Some(PathBuf::from(path)),
                        format: Some(resolved),
                    });
                }
                _ => {
                    return Err(format!(
                        "第 {} 行: access_log 只支持 off、<path> 或 <path> <log_format>",
                        item.line
                    ));
                }
            },
            "ssl_certificate" => {
                if cert.is_some() {
                    return Err(format!(
                        "第 {} 行: 一个 stream server 只支持一对证书（多证书 SNI 未实现）",
                        item.line
                    ));
                }
                cert = Some(PathBuf::from(single_arg(item)?));
            }
            "ssl_certificate_key" => {
                if key.is_some() {
                    return Err(format!(
                        "第 {} 行: 一个 stream server 只支持一对证书（多证书 SNI 未实现）",
                        item.line
                    ));
                }
                key = Some(PathBuf::from(single_arg(item)?));
            }
            other => return Err(unsupported_stream(other, item.line)),
        }
    }
    if !listen_seen {
        return Err(format!("第 {} 行: stream server 块缺少 listen", d.line));
    }
    let (target, line) =
        proxy_pass.ok_or_else(|| format!("第 {} 行: stream server 块缺少 proxy_pass", d.line))?;
    if let Some(variable) = target.strip_prefix('$') {
        let map = ctx
            .maps
            .iter()
            .find(|m| m.name == variable)
            .ok_or_else(|| {
                format!(
                    "第 {line} 行: proxy_pass ${variable} 没有对应的 \
                     `map $ssl_preread_server_name ${variable}`"
                )
            })?;
        let default = map.default.clone().ok_or_else(|| {
            format!(
                "第 {line} 行: proxy_pass ${variable} 的 map 缺少 default\
                 （未命中 SNI 时没有落点）"
            )
        })?;
        ensure_upstream(ctx, &default, line)?;
        for (host, upstream, entry_line) in &map.entries {
            ensure_upstream(ctx, upstream, *entry_line)?;
            server.sni_route.push(StreamSniRouteSection {
                server_name: host.clone(),
                upstream: upstream.clone(),
            });
        }
        server.upstream = Some(default.clone());
        server.sni_default = Some(default);
    } else if ctx.upstreams.contains(&target) {
        server.upstream = Some(target);
    } else if looks_like_host_port(&target) {
        server.proxy_pass = Some(target);
    } else {
        return Err(format!(
            "第 {line} 行: proxy_pass {target:?} 既不是已定义的 upstream 分组，\
             也不是 host:port 地址"
        ));
    }
    if ssl {
        let cert = cert.ok_or_else(|| {
            format!("第 {listen_line} 行: listen 上的 ssl 标志需要 ssl_certificate")
        })?;
        let key = key.ok_or_else(|| {
            format!("第 {listen_line} 行: listen 上的 ssl 标志需要 ssl_certificate_key")
        })?;
        server.tls = Some(StreamTlsSection {
            cert,
            key,
            allow_tls12: None,
            alpn: Vec::new(),
            sni: Vec::new(),
        });
    } else if cert.is_some() || key.is_some() {
        return Err(format!(
            "第 {listen_line} 行: ssl_certificate / ssl_certificate_key 只能在带 ssl 标志的 \
             listen 上使用"
        ));
    }
    Ok(server)
}

fn ensure_upstream(ctx: &StreamCtx, name: &str, line: usize) -> Result<(), String> {
    if ctx.upstreams.iter().any(|n| n == name) {
        Ok(())
    } else {
        Err(format!(
            "第 {line} 行: 引用了未定义的 upstream 分组 {name:?}"
        ))
    }
}

fn looks_like_host_port(raw: &str) -> bool {
    match raw.rsplit_once(':') {
        Some((host, port)) => !host.trim().is_empty() && port.parse::<u16>().is_ok(),
        None => false,
    }
}

fn parse_u32(raw: &str, what: &str, line: usize) -> Result<u32, String> {
    raw.parse()
        .map_err(|_| format!("第 {line} 行: {what} 需要 0..=4294967295 的整数，实际 {raw:?}"))
}

/// stream 上下文里**明确不做**的指令：给出原因，而不是笼统的"未映射"。
fn unsupported_stream(name: &str, line: usize) -> String {
    let reason = match name {
        "zone" => "共享内存 zone 未实现（单进程只有进程内计数）",
        "keepalive" => "上游连接池未实现（每连接直连上游）",
        "resolver" => "运行期 DNS 解析未实现（上游必须写 host:port）",
        "geo" => "stream 的 geo 未实现",
        "geoip" => "stream 的 geoip 未实现",
        "real_ip" => "stream 的 realip 未实现",
        "split_clients" => "stream 的 split_clients 未实现",
        "set" => "stream 变量赋值未实现",
        "proxy_protocol_version" => "PROXY 头版本只由 [stream.server].proxy_protocol_out 决定",
        "ssl_protocols"
        | "ssl_ciphers"
        | "ssl_prefer_server_ciphers"
        | "ssl_session_cache"
        | "ssl_session_timeout"
        | "ssl_session_tickets"
        | "ssl_ecdh_curve"
        | "ssl_conf_command"
        | "ssl_alpn" => {
            "stream TLS 的细项未实现（[stream.server.tls] 只有 cert/key/allow_tls12/alpn/sni）"
        }
        _ => return unsupported(name, line),
    };
    format!("第 {line} 行: stream 指令 {name:?} 未实现：{reason}")
}

/// nginx `mail {}` → `[mail]`。
///
/// 一个 `server {}` 子块 = 一个 `[[mail.listeners]]`；上游地址同样来自 `auth_http`
/// 的 `Auth-Server` / `Auth-Port` 响应，nginx mail 没有 `proxy_pass`。
fn map_mail(cfg: &mut StandaloneConfig, d: &Directive) -> Result<(), String> {
    let dirs = block(d)?;
    let mut mail = MailSection::default();
    let mut log_formats: Vec<(String, String)> = Vec::new();
    for item in dirs {
        match item.name.as_str() {
            "auth_http" => {
                let raw = single_arg(item)?;
                // nginx 的 `auth_http` 不带 scheme（`auth.example.com:9000/auth`）；
                // 本 crate 只支持 http://，这里补上。写 https:// 由 validate 明确拒绝。
                let url = if raw.contains("://") {
                    raw.to_string()
                } else {
                    format!("http://{raw}")
                };
                mail.auth_http = Some(url);
            }
            "auth_http_header" => {
                if item.args.len() != 2 {
                    return Err(format!(
                        "第 {} 行: auth_http_header 需要 <name> <value> 两个参数",
                        item.line
                    ));
                }
                mail.auth_http_headers
                    .insert(item.args[0].clone(), item.args[1].clone());
            }
            "auth_http_timeout" => mail.auth_http_timeout = Some(duration(item)?),
            "timeout" => mail.timeout = Some(duration(item)?),
            "server_name" => mail.server_name = Some(single_arg(item)?.to_string()),
            "xclient" => mail.xclient = Some(switch(item)?),
            "proxy_pass_error_message" => mail.proxy_pass_error_message = Some(switch(item)?),
            "max_errors" => mail.max_errors = Some(number(item, 0)?),
            "smtp_auth" => mail.smtp_auth = Some(map_smtp_auth(item)?),
            // xorevia 扩展指令（nginx mail 没有对应物）：非回环明文监听的显式
            // 逃生口，与 TOML `[mail].allow_plaintext_listeners` 同名同义——
            // MailSection::validate 的报错信息点名的就是它，翻译层必须给
            // nginx 导入用户同样能兑现的写法，否则报错变成死路。
            "allow_plaintext_listeners" => {
                mail.allow_plaintext_listeners = Some(switch(item)?)
            }
            "log_format" => {
                // nginx 允许 `log_format name [escape=…] "fmt"`；escape 变体与多段拼接
                // 在 MailSection 里没有落点，直接拒绝。
                if item.args.len() != 2 {
                    return Err(format!(
                        "第 {} 行: log_format 只支持 <name> <格式串>（escape=… 未实现）",
                        item.line
                    ));
                }
                let name = item.args[0].clone();
                if log_formats.iter().any(|(n, _)| *n == name) {
                    return Err(format!("第 {} 行: log_format {name:?} 重复定义", item.line));
                }
                log_formats.push((name, item.args[1].clone()));
            }
            "access_log" => {
                // 只支持 mail 顶层；`[[mail.listeners]]` 里没有 per-server 日志槽位。
                match item.args.as_slice() {
                    [flag] if flag == "off" => mail.access_log = Some(false),
                    [path] => mail.access_log_path = Some(PathBuf::from(path)),
                    [path, format] => {
                        let fmt = log_formats
                            .iter()
                            .find(|(n, _)| n == format)
                            .map(|(_, f)| f.clone())
                            .ok_or_else(|| {
                                format!(
                                    "第 {} 行: access_log 引用了未定义的 log_format {format:?}",
                                    item.line
                                )
                            })?;
                        mail.access_log_path = Some(PathBuf::from(path));
                        mail.access_log_format = Some(fmt);
                    }
                    _ => {
                        return Err(format!(
                            "第 {} 行: access_log 只支持 off、<path> 或 <path> <log_format>\
                             （buffer= 等参数未实现）",
                            item.line
                        ));
                    }
                }
            }
            "server" => mail.listeners.push(map_mail_server(item)?),
            other => return Err(unsupported_mail(other, item.line)),
        }
    }
    if mail.listeners.is_empty() {
        return Err(format!(
            "第 {} 行: mail 块没有任何 server {{ }}（至少需要一个监听端）",
            d.line
        ));
    }
    cfg.mail = Some(mail);
    Ok(())
}

/// nginx mail `server {}` → `[[mail.listeners]]`。
fn map_mail_server(d: &Directive) -> Result<MailListener, String> {
    let dirs = block(d)?;
    let mut listen = None;
    let mut protocol = None;
    let mut starttls = None;
    let mut cert = None;
    let mut key = None;
    for item in dirs {
        match item.name.as_str() {
            "listen" => {
                let raw = arg(item, 0)?;
                // nginx `listen 465 ssl;` 是隐式 TLS；本 crate 只有 STARTTLS。
                if let Some(flag) = item.args.get(1) {
                    return Err(if flag == "ssl" {
                        format!(
                            "第 {} 行: mail listen 的 ssl 标志（隐式 TLS）未实现；\
                             本 crate 只支持 starttls on|only",
                            item.line
                        )
                    } else {
                        format!("第 {} 行: mail listen 不认识参数 {flag:?}", item.line)
                    });
                }
                let normalized = crate::config::normalize_mail_listen(raw)
                    .map_err(|e| format!("第 {} 行: listen {e}", item.line))?;
                listen = Some(normalized);
            }
            "protocol" => protocol = Some(single_arg(item)?.to_string()),
            "starttls" => {
                let value = single_arg(item)?;
                if !matches!(value, "off" | "on" | "only") {
                    return Err(format!(
                        "第 {} 行: starttls 只接受 off/on/only，实际 {value:?}",
                        item.line
                    ));
                }
                starttls = Some(value.to_string());
            }
            "ssl_certificate" => cert = Some(PathBuf::from(single_arg(item)?)),
            "ssl_certificate_key" => key = Some(PathBuf::from(single_arg(item)?)),
            "access_log" | "log_format" => {
                return Err(format!(
                    "第 {} 行: mail server 级的 {} 未实现（MailSection 只有全局一项）",
                    item.line, item.name
                ));
            }
            other => return Err(unsupported_mail(other, item.line)),
        }
    }
    let listen = listen.ok_or_else(|| format!("第 {} 行: mail server 块缺少 listen", d.line))?;
    let protocol =
        protocol.ok_or_else(|| format!("第 {} 行: mail server 块缺少 protocol", d.line))?;
    Ok(MailListener {
        listen,
        protocol,
        starttls,
        cert,
        key,
    })
}

/// `smtp_auth <机制…>`：`none` = 关闭 AUTH，`plain` / `login` = 打开。
///
/// 本 crate 只有"接不接受 AUTH"一个布尔位，不区分机制；`cram-md5` 与未知机制
/// 必须报错，不能悄悄当成 plain/login（那会让 EHLO 宣告一个未实现的机制）。
fn map_smtp_auth(d: &Directive) -> Result<bool, String> {
    if d.args.is_empty() {
        return Err(format!("第 {} 行: smtp_auth 需要至少一个机制", d.line));
    }
    let mut enabled = false;
    let mut none = false;
    for mechanism in &d.args {
        match mechanism.as_str() {
            "none" => none = true,
            "plain" | "login" => enabled = true,
            "cram-md5" => {
                return Err(format!(
                    "第 {} 行: smtp_auth cram-md5 未实现（本仓只支持 plain/login 与 none）",
                    d.line
                ));
            }
            other => {
                return Err(format!(
                    "第 {} 行: smtp_auth 机制 {other:?} 未支持（本仓只支持 plain/login 与 none）",
                    d.line
                ));
            }
        }
    }
    if none && enabled {
        return Err(format!(
            "第 {} 行: smtp_auth none 不能与其它机制并列",
            d.line
        ));
    }
    Ok(enabled)
}

/// mail 上下文里**明确不做**的指令：给出原因，而不是笼统的"未映射"。
fn unsupported_mail(name: &str, line: usize) -> String {
    let reason = match name {
        "ssl" => "mail 上下文只有 STARTTLS（starttls on|only），没有隐式 TLS 监听",
        "auth_http_pass_client_cert" => "客户端证书透传未实现",
        "relay" => "relay 模式未实现（上游只由 auth_http 的 Auth-Server/Auth-Port 决定）",
        "resolver" => "运行期 DNS 解析未实现（auth_http 必须写 host:port）",
        "proxy_protocol" => "mail 的 PROXY protocol 未实现",
        "pop3_auth" | "imap_auth" => "机制细分未实现（本 crate 只区分是否接受 AUTH）",
        _ => return unsupported(name, line),
    };
    format!("第 {line} 行: mail 指令 {name:?} 未实现：{reason}")
}

fn unsupported(name: &str, line: usize) -> String {
    format!(
        "第 {line} 行: nginx 指令 {name:?} 尚未映射到独立版的真实旋钮；\
         本翻译器不做\"解析了但不生效\"的假开关（完整支持面见 agent 的 P9 记录）"
    )
}

fn arg(d: &Directive, index: usize) -> Result<&str, String> {
    d.args
        .get(index)
        .map(|s| s.as_str())
        .ok_or_else(|| format!("第 {} 行: {} 缺少参数", d.line, d.name))
}

/// 只接受恰好一个参数（nginx 对多余参数同样报错）。
fn single_arg(d: &Directive) -> Result<&str, String> {
    if d.args.len() != 1 {
        return Err(format!(
            "第 {} 行: {} 需要恰好一个参数，实际 {} 个",
            d.line,
            d.name,
            d.args.len()
        ));
    }
    Ok(d.args[0].as_str())
}

fn block(d: &Directive) -> Result<&[Directive], String> {
    d.block
        .as_deref()
        .ok_or_else(|| format!("第 {} 行: {} 必须以 {{ }} 块出现", d.line, d.name))
}

fn number(d: &Directive, index: usize) -> Result<usize, String> {
    arg(d, index)?
        .parse()
        .map_err(|_| format!("第 {} 行: {} 需要整数", d.line, d.name))
}

fn duration(d: &Directive) -> Result<Humantime, String> {
    let raw = arg(d, 0)?;
    parse_duration(raw)
        .map(Humantime)
        .ok_or_else(|| format!("第 {} 行: 无法解析的时长 {raw:?}", d.line))
}

fn switch(d: &Directive) -> Result<bool, String> {
    match arg(d, 0)? {
        "on" => Ok(true),
        "off" => Ok(false),
        other => Err(format!(
            "第 {} 行: {} 只接受 on/off，实际 {other:?}",
            d.line, d.name
        )),
    }
}

/// nginx 容量写法：`2m` / `10k` / `512`（裸数字是字节），落到 `ByteSize`。
fn byte_size(d: &Directive, index: usize) -> Result<ByteSize, String> {
    let raw = arg(d, index)?;
    parse_byte_size(raw)
        .filter(|n| *n > 0)
        .map(ByteSize)
        .ok_or_else(|| {
            format!(
                "第 {} 行: {} 的容量 {raw:?} 非法（如 4k / 1m）",
                d.line, d.name
            )
        })
}

/// `proxy_buffers N SIZE`：只取 SIZE（数量 N 没有对应的池化语义），原样存 `"N SIZE"`。
fn buffer_spec(d: &Directive) -> Result<String, String> {
    if d.args.len() != 2 {
        return Err(format!(
            "第 {} 行: proxy_buffers 期望 `N SIZE` 两个参数，实际 {} 个",
            d.line,
            d.args.len()
        ));
    }
    if !d.args[0].bytes().all(|b| b.is_ascii_digit()) || d.args[0].parse::<u32>().is_err() {
        return Err(format!(
            "第 {} 行: proxy_buffers 的 buffer 数量 {:?} 不是正整数",
            d.line, d.args[0]
        ));
    }
    parse_byte_size(&d.args[1])
        .filter(|n| *n > 0)
        .ok_or_else(|| {
            format!(
                "第 {} 行: proxy_buffers 的 buffer 尺寸 {:?} 非法（如 4k / 8k）",
                d.line, d.args[1]
            )
        })?;
    Ok(format!("{} {}", d.args[0], d.args[1]))
}

/// `proxy_redirect off | default | from to`。
fn redirect_spec(d: &Directive) -> Result<String, String> {
    match d.args.len() {
        1 => {
            let v = &d.args[0];
            if !(v.eq_ignore_ascii_case("off") || v.eq_ignore_ascii_case("default")) {
                return Err(format!(
                    "第 {} 行: proxy_redirect 单参数只接受 off / default，实际 {v:?}",
                    d.line
                ));
            }
            Ok(v.clone())
        }
        2 => Ok(d.args.join(" ")),
        _ => Err(format!(
            "第 {} 行: proxy_redirect 期望 `off` / `default` / `from to`，实际 {} 个参数",
            d.line,
            d.args.len()
        )),
    }
}

/// `proxy_cache_path <path> [levels=…] [keys_zone=…] [inactive=…] [max_size=…] [min_free=…] [use_temp_path=…]`
fn parse_cache_path(d: &Directive) -> Result<ProxyCacheSection, String> {
    let path = PathBuf::from(arg(d, 0)?);
    let mut cache = ProxyCacheSection {
        path: Some(path),
        ..ProxyCacheSection::default()
    };
    for token in d.args.iter().skip(1) {
        let (key, value) = token.split_once('=').ok_or_else(|| {
            format!(
                "第 {} 行: proxy_cache_path 参数 {token:?} 缺少 =value",
                d.line
            )
        })?;
        match key {
            "levels" => cache.levels = Some(value.to_string()),
            "keys_zone" => cache.keys_zone = Some(value.to_string()),
            "inactive" => {
                cache.inactive =
                    Some(Humantime(parse_duration(value).ok_or_else(|| {
                        format!("第 {} 行: 无法解析的 inactive {value:?}", d.line)
                    })?));
            }
            "max_size" => cache.max_size = Some(byte_size_at(value, "max_size", d.line)?),
            "min_free" => cache.min_free = Some(byte_size_at(value, "min_free", d.line)?),
            "use_temp_path" => {
                cache.use_temp_path = Some(match value {
                    "off" => false,
                    "on" => true,
                    other => {
                        return Err(format!(
                            "第 {} 行: use_temp_path 只接受 on/off，实际 {other:?}",
                            d.line
                        ));
                    }
                });
            }
            // nginx 1.7.3+ 的缓存管理器/加载器调优没有对应实现。
            "manager_files" | "manager_sleep" | "manager_threshold" | "loader_files"
            | "loader_sleep" | "loader_threshold" | "purger" => {
                return Err(format!(
                    "第 {} 行: proxy_cache_path 参数 {key} 不适用：本实现的清理由固定策略完成",
                    d.line
                ));
            }
            other => {
                return Err(format!(
                    "第 {} 行: proxy_cache_path 不认识参数 {other:?}",
                    d.line
                ));
            }
        }
    }
    Ok(cache)
}

fn byte_size_at(raw: &str, what: &str, line: usize) -> Result<ByteSize, String> {
    parse_byte_size(raw)
        .filter(|n| *n > 0)
        .map(ByteSize)
        .ok_or_else(|| format!("第 {line} 行: {what} 的容量 {raw:?} 非法（如 1g）"))
}

/// nginx 容量写法：`2m` / `10k` / `512`（裸数字是字节）。
fn size(d: &Directive, index: usize) -> Result<u64, String> {
    let raw = arg(d, index)?;
    let (digits, mult) = match raw.as_bytes().last() {
        Some(b'k' | b'K') => (&raw[..raw.len() - 1], 1024u64),
        Some(b'm' | b'M') => (&raw[..raw.len() - 1], 1024 * 1024),
        Some(b'g' | b'G') => (&raw[..raw.len() - 1], 1024 * 1024 * 1024),
        _ => (raw, 1),
    };
    let value: u64 = digits
        .parse()
        .map_err(|_| format!("第 {} 行: 无法解析的容量 {raw:?}", d.line))?;
    value
        .checked_mul(mult)
        .ok_or_else(|| format!("第 {} 行: 容量 {raw:?} 溢出", d.line))
}

/// 配置/块嵌套的硬上限。解析递归无上限时，畸形配置（深嵌套 `a{a{…}}`、
/// 长 include 链、深 `if` 块）会耗尽线程栈导致 SIGSEGV——`catch_unwind`
/// 捕获不了栈溢出，进程在启动/重载时直接崩。nginx 自身也限制嵌套深度，
/// 128 层远超任何真实配置的合理深度。
const MAX_NEST_DEPTH: usize = 128;

/// 解析 nginx 配置语法（注释、单双引号、`\` 转义、`;` 与 `{}`）。
pub fn parse(text: &str) -> Result<Vec<Directive>, String> {
    let mut p = Parser {
        bytes: text.as_bytes(),
        pos: 0,
        line: 1,
    };
    let tree = p.parse_block(None, false, 0)?;
    Ok(tree)
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
    line: usize,
}

impl<'a> Parser<'a> {
    fn parse_block(
        &mut self,
        _parent: Option<&str>,
        need_close: bool,
        depth: usize,
    ) -> Result<Vec<Directive>, String> {
        if depth > MAX_NEST_DEPTH {
            return Err(format!(
                "第 {} 行: 配置嵌套深度超过上限 {MAX_NEST_DEPTH}（疑似畸形/恶意配置）",
                self.line
            ));
        }
        let mut out = Vec::new();
        loop {
            self.skip_trivia();
            if self.pos >= self.bytes.len() {
                if need_close {
                    return Err(format!("第 {} 行: 块缺少 }}", self.line));
                }
                return Ok(out);
            }
            if self.bytes[self.pos] == b'}' {
                return Ok(out);
            }
            let line = self.line;
            let name = self
                .word()
                .ok_or_else(|| format!("第 {line} 行: 期待指令名"))?;
            let mut args = Vec::new();
            loop {
                self.skip_trivia();
                match self.bytes.get(self.pos) {
                    Some(b';') => {
                        self.pos += 1;
                        out.push(Directive {
                            name,
                            args,
                            block: None,
                            line,
                        });
                        break;
                    }
                    Some(b'{') => {
                        self.pos += 1;
                        let mut inner = self.parse_block(Some(&name), true, depth + 1)?;
                        self.skip_trivia();
                        if self.bytes.get(self.pos) != Some(&b'}') {
                            return Err(format!("第 {line} 行: {name} 块缺少 }}"));
                        }
                        self.pos += 1;
                        out.push(Directive {
                            name,
                            args,
                            block: Some(std::mem::take(&mut inner)),
                            line,
                        });
                        break;
                    }
                    Some(b'}') => return Err(format!("第 {line} 行: {name} 指令缺少 ;")),
                    Some(_) => {
                        let arg = self
                            .word()
                            .ok_or_else(|| format!("第 {line} 行: 参数无法解析"))?;
                        args.push(arg);
                    }
                    None => return Err(format!("第 {line} 行: 文件在 {name} 指令中途结束")),
                }
            }
        }
    }

    fn skip_trivia(&mut self) {
        while self.pos < self.bytes.len() {
            match self.bytes[self.pos] {
                b' ' | b'\t' | b'\r' => self.pos += 1,
                b'\n' => {
                    self.line += 1;
                    self.pos += 1;
                }
                b'#' => {
                    while self.pos < self.bytes.len() && self.bytes[self.pos] != b'\n' {
                        self.pos += 1;
                    }
                }
                _ => break,
            }
        }
    }

    fn word(&mut self) -> Option<String> {
        if self.pos >= self.bytes.len() {
            return None;
        }
        let quote = match self.bytes[self.pos] {
            b'"' | b'\'' => {
                let q = self.bytes[self.pos];
                self.pos += 1;
                Some(q)
            }
            _ => None,
        };
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            match quote {
                Some(q) if b == q => {
                    self.pos += 1;
                    return Some(out);
                }
                Some(q) => {
                    if b == b'\\' {
                        self.pos += 1;
                        if let Some(next) = self.bytes.get(self.pos) {
                            let next = *next;
                            // 只把"语法层"的转义（引号/反斜杠）折掉；`\.` 这类
                            // 正则转义必须保留，否则 `~ \.php$` 会退化成正面的通配。
                            if next != q && next != b'\\' {
                                out.push('\\');
                            }
                            out.push(char::from(next));
                            self.pos += 1;
                        } else {
                            out.push('\\');
                        }
                    } else {
                        if b == b'\n' {
                            self.line += 1;
                        }
                        out.push(char::from(b));
                        self.pos += 1;
                    }
                }
                None => {
                    if b.is_ascii_whitespace() || b == b';' || b == b'{' || b == b'}' {
                        break;
                    }
                    if b == b'\\' {
                        self.pos += 1;
                        if let Some(next) = self.bytes.get(self.pos) {
                            let next = *next;
                            // 反斜杠后是语法字符时是"字面化"（`\;` / `\ `），折掉；
                            // 其余（正则的 `\.` / `\$` 等）保留转义。
                            if next != b'\\'
                                && !next.is_ascii_whitespace()
                                && !matches!(next, b';' | b'{' | b'}')
                            {
                                out.push('\\');
                            }
                            out.push(char::from(next));
                            self.pos += 1;
                        } else {
                            out.push('\\');
                        }
                        continue;
                    }
                    out.push(char::from(b));
                    self.pos += 1;
                }
            }
        }
        if quote.is_some() {
            return None; // 引号未闭合
        }
        if out.is_empty() { None } else { Some(out) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 每个用例独占一个临时目录（不用第三方 tempdir 依赖）。
    fn temp_dir(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("xorevia-nginx-conf-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("创建临时目录");
        dir
    }

    fn write(path: &std::path::Path, text: &str) {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).expect("创建父目录");
        }
        std::fs::write(path, text).expect("写文件");
    }

    #[test]
    fn parses_blocks_args_and_comments() {
        let tree = parse(
            r#"
            # 顶部注释
            worker_processes 4;
            events { worker_connections 1024; }
            http {
                server {
                    listen 8080;
                    location / { root /var/www; }
                }
            }
        "#,
        )
        .expect("语法应通过");
        assert_eq!(tree.len(), 3);
        assert_eq!(tree[1].name, "events");
        let http = &tree[2];
        let server = &http.block.as_ref().unwrap()[0];
        assert_eq!(server.name, "server");
        let loc = &server.block.as_ref().unwrap()[1];
        assert_eq!(loc.args, vec!["/"]);
    }

    #[test]
    fn quoted_arguments_and_escapes_survive() {
        let tree = parse(r#"error_page 404 "/404 page.html";"#).expect("引号参数");
        assert_eq!(tree[0].args, vec!["404", "/404 page.html"]);
    }

    #[test]
    fn missing_semicolon_is_rejected_with_line() {
        let err = parse("worker_processes 4\n").expect_err("缺少分号必须拒绝");
        assert!(err.contains("第 1 行"), "{err}");
    }

    #[test]
    fn deep_nesting_is_rejected_without_stack_overflow() {
        // 超过 MAX_NEST_DEPTH 的嵌套必须以错误返回，不能递归到栈溢出（SIGSEGV）。
        let mut deep = String::new();
        for _ in 0..(MAX_NEST_DEPTH + 8) {
            deep.push_str("a{");
        }
        deep.push('}');
        for _ in 0..(MAX_NEST_DEPTH + 8) {
            deep.push('}');
        }
        let err = parse(&deep).expect_err("深嵌套必须被拒");
        assert!(err.contains("嵌套深度超过上限"), "{err}");
    }

    #[test]
    fn moderate_nesting_still_parses() {
        // 合理深度不受影响（防止上限误伤）。
        let mut ok = String::new();
        for _ in 0..8 {
            ok.push_str("a{");
        }
        ok.push_str("x 1;");
        for _ in 0..8 {
            ok.push('}');
        }
        assert!(parse(&ok).is_ok());
    }

    #[test]
    fn translates_the_supported_subset() {
        let cfg = translate(
            r#"
            worker_processes 2;
            events { worker_connections 4096; }
            http {
                keepalive_timeout 65;
                client_max_body_size 2m;
                server_tokens off;
                error_page 404 405 /404.html;
                error_page 502 =200 /ok.html;
                server {
                    listen 8080;
                    root /var/www;
                    try_files $uri $uri/ /index.html;
                }
            }
        "#,
        )
        .expect("支持面内应翻译成功");
        assert_eq!(cfg.server.worker_threads, Some(2));
        assert_eq!(cfg.server.max_connections, Some(4096));
        assert_eq!(cfg.server.keepalive_idle.map(|h| h.0.as_secs()), Some(65));
        assert_eq!(cfg.server.max_body_bytes, Some(2 * 1024 * 1024));
        assert_eq!(cfg.server.server_header, Some(false));
        let static_cfg = cfg.r#static.expect("应打开静态");
        assert!(static_cfg.enabled);
        assert_eq!(static_cfg.root.unwrap(), PathBuf::from("/var/www"));
        assert_eq!(
            static_cfg.try_files.unwrap(),
            vec!["$uri", "$uri/", "/index.html"]
        );
        let pages = cfg.error_page.expect("错误页");
        assert_eq!(pages.rules.len(), 3);
        assert_eq!(pages.rules[2].status, 502);
        assert_eq!(pages.rules[2].rewrite_status, Some(200));
    }

    #[test]
    fn flv_and_mp4_flags_enable_media_modules() {
        let cfg = translate(
            r#"
            http {
                server {
                    listen 8080;
                    root /var/www;
                    location / {
                        flv;
                        mp4;
                    }
                }
            }
        "#,
        )
        .expect("flv/mp4 是支持面内的无参数开关");
        let static_cfg = cfg.r#static.expect("应打开静态");
        assert!(static_cfg.enabled);
        assert_eq!(static_cfg.flv, Some(true));
        assert_eq!(static_cfg.mp4, Some(true));

        // nginx 的这两个指令不接受参数，写错要启动期拒绝
        let bad = translate(
            r#"
            http { server { location / { flv on; } } }
        "#,
        )
        .unwrap_err();
        assert!(bad.contains("不接受参数"), "{bad}");
    }

    #[test]
    fn tls_listen_fills_the_tls_section() {
        let cfg = translate(
            r#"
            events { worker_connections 64; }
            http { server { listen 443 ssl; root /srv; } }
        "#,
        )
        .expect("ssl 监听");
        let tls = cfg.tls.expect("应产生 TLS 节");
        assert_eq!(tls.listen, vec!["0.0.0.0:443"]);
        // 证书没有出现在配置里：后续 [tls] 校验会拒绝空路径，这里不伪造证书
        assert!(tls.cert.as_os_str().is_empty());
    }

    /// 第九轮 5-2：进程级指令要么映射到真实旋钮，要么报错——不静默吞。
    #[test]
    fn process_level_directives_map_or_refuse() {
        // pid 映射到 [server].pid（pid 文件 + `-s` 控制通道）；以前被整条丢弃
        let cfg = translate("pid /run/xorevia.pid;\n").expect("pid 应映射到 [server].pid");
        assert_eq!(
            cfg.server.pid.as_deref(),
            Some(std::path::Path::new("/run/xorevia.pid"))
        );
        // 重复 pid 指令报错（nginx 同样拒绝重复）
        let err = translate("pid /a.pid;\npid /b.pid;\n").expect_err("重复 pid 必须报错");
        assert!(err.contains("重复"), "actual: {err}");

        // 无法兑现的指令一律报错，并给出可执行的替代做法
        for (src, needle) in [
            ("user www-data;\n", "user"),
            ("worker_rlimit_nofile 65535;\n", "worker_rlimit_nofile"),
            ("daemon on;\n", "daemon on"),
            ("master_process on;\n", "master_process on"),
            ("pid;\n", "pid"),
        ] {
            let err = translate(src).expect_err("必须报错而不是静默吞");
            assert!(err.contains(needle), "needle {needle:?} actual: {err}");
        }

        // daemon off / master_process off 与独立版的实际行为一致（前台、单进程）→ 放行
        translate("daemon off;\nmaster_process off;\n").expect("off 与独立版语义一致");
    }

    #[test]
    fn nested_proxy_location_inherits_parent_and_registers_child() {
        let cfg = translate_without_validation(
            r#"
            http {
                server {
                    location /api/ {
                        proxy_pass http://127.0.0.1:9000;
                        proxy_set_header X-Outer 1;
                        location = /api/ping { proxy_pass http://127.0.0.1:9000; }
                        location /api/v2/ { proxy_read_timeout 10s; }
                    }
                }
            }
            "#,
        )
        .expect("嵌套 location 应翻译成功");
        let routes = cfg.proxy.expect("[proxy] 应被创建").routes;
        // 父块自身有目标 → 独立注册；两个子句各自注册，共 3 条。
        assert_eq!(routes.len(), 3);
        let ping = routes
            .iter()
            .find(|r| r.location == "/api/ping")
            .expect("精确子句应注册");
        assert_eq!(ping.matcher, LocationMatch::Exact);
        assert_eq!(
            ping.proxy_set_header.get("X-Outer").map(String::as_str),
            Some("1")
        );
        let v2 = routes
            .iter()
            .find(|r| r.location == "/api/v2/")
            .expect("前缀子句应注册");
        assert_eq!(v2.matcher, LocationMatch::Prefix);
        assert!(v2.proxy_pass.is_some(), "父块 proxy_pass 应被子块继承");
        assert_eq!(v2.read_timeout.unwrap().0.as_secs(), 10);
    }

    #[test]
    fn three_level_nesting_inherits_and_overrides_header_group() {
        let cfg = translate_without_validation(
            r#"
            http {
                server {
                    location /a/ {
                        proxy_pass http://127.0.0.1:9000;
                        proxy_set_header X-Outer 1;
                        location /a/b/ {
                            proxy_set_header X-Mid 2;
                            location /a/b/c/ {
                                proxy_read_timeout 5s;
                            }
                        }
                    }
                }
            }
            "#,
        )
        .expect("三层嵌套应翻译成功");
        let routes = cfg.proxy.expect("[proxy] 应被创建").routes;
        assert_eq!(routes.len(), 3);
        let c = routes
            .iter()
            .find(|r| r.location == "/a/b/c/")
            .expect("最内层应注册");
        // 父链继承：最近一次出现的整组覆盖生效（`X-Outer` 不再传导）
        assert_eq!(
            c.proxy_set_header.get("X-Mid").map(String::as_str),
            Some("2")
        );
        assert!(!c.proxy_set_header.contains_key("X-Outer"));
        assert!(c.proxy_pass.is_some(), "顶层 proxy_pass 沿父链继承");
        assert_eq!(c.read_timeout.unwrap().0.as_secs(), 5);
    }

    #[test]
    fn nested_regex_location_is_rejected_with_hint() {
        let err = translate_without_validation(
            r#"
            http { server { location /a/ { proxy_pass http://127.0.0.1:9000;
                location ~ /a/x { proxy_pass http://127.0.0.1:9000; } } } }
            "#,
        )
        .unwrap_err();
        assert!(err.contains("嵌套正则 location"), "{err}");
        assert!(err.contains("顶层"), "{err}");
    }

    // `ProxyRoute::rewrites` 与 `xorevia::location` 只在 rewrite + proxy/grpc 组合下存在；
    // 只开 `nginx-conf` 时该字段整段被 cfg 掉，测试必须跟着 gate，否则
    // `cargo test --features nginx-conf` 会编译失败（既有 feature 矩阵破损）。
    #[cfg(all(feature = "rewrite", any(feature = "proxy", feature = "grpc")))]
    #[test]
    fn location_rewrite_chain_drives_break_last_and_redirect() {
        use xorevia::http::{Body, HeaderMap, Method, Request};
        use xorevia::location::PreOutcome;

        let cfg = translate_without_validation(
            r#"
            http {
                server {
                    location /b/ {
                        rewrite ^/b/(.*)$ /$1 break;
                        proxy_pass http://127.0.0.1:9000;
                    }
                    location /l/ {
                        rewrite ^/l/(.*)$ /b/$1 last;
                        proxy_pass http://127.0.0.1:9000;
                    }
                    location /r/ {
                        rewrite ^/r/(.*)$ https://example.test/$1 permanent;
                        proxy_pass http://127.0.0.1:9000;
                    }
                    location = /ret {
                        return 204;
                        proxy_pass http://127.0.0.1:9000;
                    }
                }
            }
            "#,
        )
        .expect("改写链配置应翻译成功");
        let routes = cfg.proxy.expect("[proxy] 应被创建").routes;
        let route = |loc: &str| {
            routes
                .iter()
                .find(|r| r.location == loc)
                .unwrap_or_else(|| panic!("缺少 location {loc}"))
                .rewrites
                .clone()
                .expect("应有改写链")
        };

        let mut req = Request::build(Method::Get, "/b/x", HeaderMap::new(), Body::Empty).unwrap();
        assert!(matches!(route("/b/").pre(&mut req), PreOutcome::Break));
        assert_eq!(req.uri().path_and_query(), "/x");

        let mut req = Request::build(Method::Get, "/l/x", HeaderMap::new(), Body::Empty).unwrap();
        assert!(matches!(route("/l/").pre(&mut req), PreOutcome::Last));

        let mut req = Request::build(Method::Get, "/r/x", HeaderMap::new(), Body::Empty).unwrap();
        let PreOutcome::Respond(resp) = route("/r/").pre(&mut req) else {
            panic!("permanent 应直接产生响应");
        };
        assert_eq!(resp.status().as_u16(), 301);
        assert_eq!(
            resp.headers().get("location"),
            Some(&b"https://example.test/x"[..])
        );

        let mut req = Request::build(Method::Get, "/ret", HeaderMap::new(), Body::Empty).unwrap();
        let PreOutcome::Respond(resp) = route("/ret").pre(&mut req) else {
            panic!("return 204 应直接产生响应");
        };
        assert_eq!(resp.status().as_u16(), 204);
    }

    #[test]
    fn upstream_resolver_and_keepalive_requests_map_to_fields() {
        let cfg = translate(
            r#"
            http {
                upstream backend {
                    server 127.0.0.1:9000;
                    resolver 127.0.0.1:5353;
                    resolver_timeout 3s;
                    keepalive_requests 500;
                }
                server { location / { proxy_pass http://backend; } }
            }
            "#,
        )
        .expect("resolver/keepalive_requests 属于支持面");
        let up = &cfg.proxy.expect("[proxy] 应被创建").upstreams[0];
        assert_eq!(up.resolver.as_deref(), Some("127.0.0.1:5353"));
        assert_eq!(up.resolver_timeout.unwrap().0.as_secs(), 3);
        assert_eq!(up.keepalive_requests, Some(500));
    }

    #[test]
    fn static_nested_location_is_rejected() {
        let err = translate(
            r#"http { server { location / { root /srv; location /sub/ { root /sub; } } } }"#,
        )
        .unwrap_err();
        assert!(err.contains("同时出现反代与静态指令"), "{err}");
    }

    #[test]
    fn include_expands_snippets_globs_and_directories() {
        let dir = temp_dir("include");
        write(
            &dir.join("main.conf"),
            r#"
            include snippets/proc.conf;
            http {
                include snippets/http/*.conf;
            }
        "#,
        );
        write(&dir.join("snippets/proc.conf"), "worker_processes 8;");
        // 按文件名排序：a.conf 先于 b.conf
        write(
            &dir.join("snippets/http/a.conf"),
            "server { listen 8080; root /srv/a; }",
        );
        write(&dir.join("snippets/http/b.conf"), "keepalive_timeout 10;");

        let cfg = load_nginx_conf(&dir.join("main.conf")).expect("include 应展开");
        assert_eq!(cfg.server.worker_threads, Some(8));
        assert_eq!(cfg.server.keepalive_idle.map(|h| h.0.as_secs()), Some(10));
        let static_cfg = cfg.r#static.expect("应打开静态");
        assert_eq!(static_cfg.root.unwrap(), PathBuf::from("/srv/a"));

        // 目录形式：include 一个目录 = 目录内全部文件（按名排序）
        let dir2 = temp_dir("include-dir");
        write(&dir2.join("main.conf"), "include conf.d;");
        write(&dir2.join("conf.d/01.conf"), "worker_processes 3;");
        let cfg = load_nginx_conf(&dir2.join("main.conf")).expect("目录 include");
        assert_eq!(cfg.server.worker_threads, Some(3));
    }

    #[test]
    fn include_cycle_and_missing_file_are_rejected() {
        let dir = temp_dir("include-cycle");
        write(&dir.join("main.conf"), "include a.conf;");
        write(&dir.join("a.conf"), "include main.conf;");
        let err = load_nginx_conf(&dir.join("main.conf")).unwrap_err();
        assert!(err.contains("include 循环"), "{err}");

        let dir2 = temp_dir("include-missing");
        write(&dir2.join("main.conf"), "include nope.conf;");
        let err = load_nginx_conf(&dir2.join("main.conf")).unwrap_err();
        assert!(err.contains("无法读取 nginx 配置"), "{err}");
    }

    #[test]
    fn include_cycle_in_text_entry_is_rejected_as_unsupported() {
        // 纯文本入口没有目录上下文，include 仍按"未映射指令"拒绝，不做半吊子展开
        assert!(translate("include a.conf;").is_err());
    }

    #[test]
    fn oversized_nginx_conf_is_rejected_with_a_size_error() {
        let dir = temp_dir("too-large");
        let path = dir.join("main.conf");
        // 恰好压过上限一个字节：read_to_string 全量载入没有天然上限，
        // 超大配置会在启动期一次性吃满内存，必须在读之前就拒绝
        std::fs::write(&path, vec![b'#'; crate::config::MAX_CONFIG_BYTES as usize + 1])
            .expect("写超大配置");
        let err = load_nginx_conf(&path).unwrap_err();
        assert!(err.contains("配置文件过大"), "actual: {err}");
        // 错误只报路径与字节数，绝不把文件内容回显出来
        assert!(!err.contains("########"), "错误信息不得包含文件内容: {err}");
        let _ = std::fs::remove_dir_all(&dir);
        // 正常小文件仍可读（正向路径与 include 用例共用同一道闸，已覆盖）
    }

    #[test]
    fn mail_block_translates_to_the_mail_section() {
        let cfg = translate(
            r#"
            mail {
                auth_http auth.example.com:9000/auth;
                auth_http_header X-Auth-Key secret;
                auth_http_timeout 30s;
                timeout 1h;
                server_name mail.example.com;
                xclient off;
                proxy_pass_error_message on;
                max_errors 3;
                smtp_auth plain login;
                allow_plaintext_listeners on;
                server {
                    listen 25;
                    protocol smtp;
                }
                server {
                    listen 127.0.0.1:110;
                    protocol pop3;
                    starttls off;
                }
            }
        "#,
        )
        .expect("mail 支持面内应翻译成功");
        let mail = cfg.mail.expect("应生成 [mail]");
        // nginx 的 auth_http 不带 scheme，翻译层补 http://
        assert_eq!(
            mail.auth_http.as_deref(),
            Some("http://auth.example.com:9000/auth")
        );
        assert_eq!(
            mail.auth_http_headers.get("X-Auth-Key").map(String::as_str),
            Some("secret")
        );
        assert_eq!(mail.auth_http_timeout.map(|d| d.0.as_secs()), Some(30));
        assert_eq!(mail.timeout.map(|d| d.0.as_secs()), Some(3600));
        assert_eq!(mail.server_name.as_deref(), Some("mail.example.com"));
        assert_eq!(mail.xclient, Some(false));
        assert_eq!(mail.proxy_pass_error_message, Some(true));
        assert_eq!(mail.max_errors, Some(3));
        assert_eq!(mail.smtp_auth, Some(true));
        assert_eq!(
            mail.allow_plaintext_listeners,
            Some(true),
            "xorevia 扩展指令 allow_plaintext_listeners 必须映射到同名 TOML 字段"
        );
        assert_eq!(mail.listeners.len(), 2);
        // 裸端口归一化（与 MailSection::validate 同口径）
        assert_eq!(mail.listeners[0].listen, "0.0.0.0:25");
        assert_eq!(mail.listeners[0].protocol, "smtp");
        assert_eq!(mail.listeners[1].listen, "127.0.0.1:110");
        assert_eq!(mail.listeners[1].starttls.as_deref(), Some("off"));
    }

    #[test]
    fn mail_smtp_auth_none_disables_auth() {
        let cfg = translate(
            r#"
            mail {
                auth_http 127.0.0.1:9000/auth;
                smtp_auth none;
                allow_plaintext_listeners on;
                server { listen 25; protocol smtp; }
            }
        "#,
        )
        .expect("smtp_auth none 应翻译成 false");
        assert_eq!(cfg.mail.unwrap().smtp_auth, Some(false));
    }

    #[test]
    fn mail_unsupported_directives_are_rejected_with_line_numbers() {
        // 隐式 TLS（mail 级 ssl 与 listen 上的 ssl 标志）
        let err = translate("mail {\n  ssl on;\n  server { listen 25; protocol smtp; }\n}\n")
            .unwrap_err();
        assert!(err.contains("第 2 行") && err.contains("隐式 TLS"), "{err}");

        let err = translate(
            "mail {\n  auth_http 127.0.0.1:9000/auth;\n  server { listen 465 ssl; protocol smtp; }\n}\n",
        )
        .unwrap_err();
        assert!(err.contains("第 3 行") && err.contains("隐式 TLS"), "{err}");

        // 不支持的 SMTP 机制必须报错，不能悄悄当作 plain/login
        let err = translate(
            "mail {\n  auth_http 127.0.0.1:9000/auth;\n  smtp_auth plain cram-md5;\n  server { listen 25; protocol smtp; }\n}\n",
        )
        .unwrap_err();
        assert!(err.contains("第 3 行") && err.contains("cram-md5"), "{err}");

        // 未实现的上游解析
        let err = translate(
            "mail {\n  resolver 8.8.8.8;\n  auth_http 127.0.0.1:9000/auth;\n  server { listen 25; protocol smtp; }\n}\n",
        )
        .unwrap_err();
        assert!(err.contains("第 2 行") && err.contains("resolver"), "{err}");
    }

    #[test]
    fn mail_server_requires_listen_and_protocol() {
        let err =
            translate("mail {\n  auth_http 127.0.0.1:9000/auth;\n  server { listen 25; }\n}\n")
                .unwrap_err();
        assert!(err.contains("缺少 protocol"), "{err}");

        let err =
            translate("mail {\n  auth_http 127.0.0.1:9000/auth;\n  server { protocol smtp; }\n}\n")
                .unwrap_err();
        assert!(err.contains("缺少 listen"), "{err}");

        // 空 mail 块同样拒绝（validate 会给出同样的结论，这里由翻译层带行号先说）
        let err = translate("mail {\n  auth_http 127.0.0.1:9000/auth;\n}\n").unwrap_err();
        assert!(err.contains("没有任何 server"), "{err}");
    }

    #[test]
    fn mail_access_log_maps_path_and_named_format() {
        let cfg = translate(
            r#"
            mail {
                auth_http 127.0.0.1:9000/auth;
                log_format mailfmt '$mail_protocol $mail_auth_user';
                access_log /var/log/mail.log mailfmt;
                allow_plaintext_listeners on;
                server { listen 25; protocol smtp; }
            }
        "#,
        )
        .expect("access_log + log_format 应翻译成功");
        let mail = cfg.mail.expect("应生成 [mail]");
        assert_eq!(
            mail.access_log_path.as_deref(),
            Some(std::path::Path::new("/var/log/mail.log"))
        );
        assert_eq!(
            mail.access_log_format.as_deref(),
            Some("$mail_protocol $mail_auth_user")
        );
    }

    /// stream 的语义校验依赖 `stream` feature（默认构建下 `[stream]` 会整体被拒），
    /// 因此映射测试只跑「解析 + 翻译」这一段（校验在 `translate` / `load_nginx_conf` 里）。
    fn translate_without_validation(text: &str) -> Result<StandaloneConfig, String> {
        translate_tree(&parse(text)?)
    }

    #[test]
    fn stream_block_translates_upstreams_and_servers() {
        let cfg = translate_without_validation(
            r#"
            stream {
                upstream app {
                    server 10.0.0.1:8080 weight=5 max_conns=20;
                    server 10.0.0.2:8080 backup down;
                    max_fails 2;
                    fail_timeout 5s;
                }
                upstream app2 {
                    least_conn;
                    server 10.0.0.3:8080;
                }
                server {
                    listen 0.0.0.0:9000;
                    proxy_pass app;
                    proxy_timeout 10m;
                    proxy_connect_timeout 3s;
                    proxy_buffer_size 16k;
                    proxy_protocol on;
                }
                server {
                    listen 9001 udp;
                    proxy_pass 127.0.0.1:53;
                }
            }
        "#,
        )
        .expect("stream 支持面内应翻译成功");
        let stream = cfg.stream.expect("应生成 [stream]");
        assert_eq!(stream.upstream.len(), 2);
        assert_eq!(stream.upstream[0].name, "app");
        assert_eq!(stream.upstream[0].max_fails, Some(2));
        assert_eq!(
            stream.upstream[0].fail_timeout.map(|d| d.0.as_secs()),
            Some(5)
        );
        assert_eq!(stream.upstream[0].server[0].weight, Some(5));
        assert_eq!(stream.upstream[0].server[0].max_conns, Some(20));
        assert!(stream.upstream[0].server[1].backup);
        assert!(stream.upstream[0].server[1].down);
        assert_eq!(stream.upstream[1].algorithm.as_deref(), Some("least_conn"));

        assert_eq!(stream.server.len(), 2);
        assert_eq!(stream.server[0].listen, "0.0.0.0:9000");
        assert_eq!(stream.server[0].upstream.as_deref(), Some("app"));
        assert_eq!(stream.server[0].proxy_pass, None);
        assert_eq!(
            stream.server[0].proxy_timeout.map(|d| d.0.as_secs()),
            Some(600)
        );
        assert_eq!(
            stream.server[0]
                .proxy_connect_timeout
                .map(|d| d.0.as_secs()),
            Some(3)
        );
        assert_eq!(stream.server[0].proxy_buffer_size, Some(16 * 1024));
        assert_eq!(stream.server[0].proxy_protocol_out.as_deref(), Some("v1"));

        // 裸端口补 0.0.0.0，UDP 标志与直接地址代理
        assert_eq!(stream.server[1].listen, "0.0.0.0:9001");
        assert!(stream.server[1].udp);
        assert_eq!(stream.server[1].proxy_pass.as_deref(), Some("127.0.0.1:53"));
    }

    #[test]
    fn stream_sni_map_becomes_routes_with_a_default() {
        let cfg = translate_without_validation(
            r#"
            stream {
                map $ssl_preread_server_name $backend {
                    a.example.com web;
                    *.b.example.com api;
                    default web;
                }
                upstream web { server 10.0.0.1:443; }
                upstream api { server 10.0.0.2:443; }
                server {
                    listen 443;
                    ssl_preread on;
                    proxy_pass $backend;
                }
            }
        "#,
        )
        .expect("SNI map 应翻译成 sni_route + sni_default");
        let stream = cfg.stream.expect("应生成 [stream]");
        let server = &stream.server[0];
        assert!(server.ssl_preread);
        assert_eq!(server.upstream.as_deref(), Some("web"));
        assert_eq!(server.sni_default.as_deref(), Some("web"));
        assert_eq!(server.sni_route.len(), 2);
        assert_eq!(server.sni_route[0].server_name, "a.example.com");
        assert_eq!(server.sni_route[0].upstream, "web");
        assert_eq!(server.sni_route[1].server_name, "*.b.example.com");
        assert_eq!(server.sni_route[1].upstream, "api");
    }

    #[test]
    fn stream_tls_termination_maps_certificate_pair() {
        let cfg = translate_without_validation(
            r#"
            stream {
                upstream web { server 10.0.0.1:443; }
                server {
                    listen 443 ssl;
                    ssl_certificate /etc/xorevia/fullchain.pem;
                    ssl_certificate_key /etc/xorevia/key.pem;
                    proxy_pass web;
                }
            }
        "#,
        )
        .expect("listen ssl + 证书应翻译成 [stream.server.tls]");
        let tls = cfg.stream.expect("应生成 [stream]").server[0]
            .tls
            .clone()
            .expect("应生成 tls 节");
        assert_eq!(
            tls.cert,
            std::path::PathBuf::from("/etc/xorevia/fullchain.pem")
        );
        assert_eq!(tls.key, std::path::PathBuf::from("/etc/xorevia/key.pem"));

        let err = translate_without_validation(
            "stream {\n  server { listen 443 ssl; proxy_pass 10.0.0.1:443; }\n}\n",
        )
        .unwrap_err();
        assert!(err.contains("需要 ssl_certificate"), "{err}");
    }

    #[test]
    fn stream_limits_access_and_log_are_mapped() {
        let cfg = translate_without_validation(
            r#"
            stream {
                limit_conn_zone $binary_remote_addr zone=addr:10m;
                limit_req_zone $binary_remote_addr zone=req:10m rate=10r/m;
                log_format sm '$remote_addr $time_local';
                server {
                    listen 9000;
                    proxy_pass 10.0.0.1:9000;
                    allow 10.0.0.0/8;
                    deny all;
                    limit_conn addr 5;
                    limit_req zone=req burst=10 nodelay;
                    access_log /var/log/stream.log sm;
                }
            }
        "#,
        )
        .expect("limit/access/log 应翻译成功");
        let server = &cfg.stream.expect("应生成 [stream]").server[0];
        assert_eq!(
            server.access,
            vec!["allow 10.0.0.0/8".to_string(), "deny all".to_string()]
        );
        assert_eq!(server.limit_conn, Some(5));
        let req = server.limit_req.as_ref().expect("应生成 limit_req");
        assert!((req.rate - (10.0 / 60.0)).abs() < 1e-9);
        assert_eq!(req.burst, 10);
        let log = server.access_log.as_ref().expect("应生成 access_log");
        assert_eq!(
            log.path.as_deref(),
            Some(std::path::Path::new("/var/log/stream.log"))
        );
        assert_eq!(log.format.as_deref(), Some("$remote_addr $time_local"));

        // nginx 默认的延迟放行没有对应语义，必须显式 nodelay 才接受
        let err = translate_without_validation(
            "stream {\n  limit_req_zone $binary_remote_addr zone=req:10m rate=10r/s;\n  server { listen 9000; proxy_pass 10.0.0.1:9000; limit_req zone=req burst=5; }\n}\n",
        )
        .unwrap_err();
        assert!(err.contains("nodelay"), "{err}");
    }

    #[test]
    fn stream_unsupported_directives_fail_with_line_numbers() {
        let err = translate_without_validation(
            "stream {\n  resolver 8.8.8.8;\n  server { listen 9000; proxy_pass 10.0.0.1:9000; }\n}\n",
        )
        .unwrap_err();
        assert!(err.contains("第 2 行") && err.contains("resolver"), "{err}");

        // upstream 里的共享内存 zone / 一致性哈希 / 连接池
        let err = translate_without_validation(
            "stream {\n  upstream app {\n    zone app 64k;\n    server 10.0.0.1:8080;\n  }\n  server { listen 9000; proxy_pass app; }\n}\n",
        )
        .unwrap_err();
        assert!(err.contains("第 3 行") && err.contains("共享内存"), "{err}");

        let err = translate_without_validation(
            "stream {\n  upstream app { hash $remote_addr consistent; server 10.0.0.1:8080; }\n  server { listen 9000; proxy_pass app; }\n}\n",
        )
        .unwrap_err();
        assert!(err.contains("consistent"), "{err}");

        // listen 上不认识的口令
        let err = translate_without_validation(
            "stream {\n  server { listen 9000 quic; proxy_pass 10.0.0.1:9000; }\n}\n",
        )
        .unwrap_err();
        assert!(err.contains("第 2 行") && err.contains("quic"), "{err}");

        // 引用了不存在的 map / upstream
        let err = translate_without_validation(
            "stream {\n  server { listen 9000; proxy_pass $missing; }\n}\n",
        )
        .unwrap_err();
        assert!(
            err.contains("map $ssl_preread_server_name $missing"),
            "{err}"
        );

        let err = translate_without_validation(
            "stream {\n  server { listen 9000; proxy_pass unknown_group; }\n}\n",
        )
        .unwrap_err();
        assert!(err.contains("既不是已定义的 upstream"), "{err}");
    }

    /// 开了 `stream` feature 后，`translate` 会走 `StreamSection` 的真实校验
    /// （upstream 解析、SNI 路由落点），确认翻译产物不是"看着对"的中间态。
    #[cfg(feature = "stream")]
    #[test]
    fn stream_translation_passes_semantic_validation() {
        let cfg = translate(
            r#"
            stream {
                upstream web { server 127.0.0.1:8080; }
                map $ssl_preread_server_name $backend {
                    a.example.com web;
                    default web;
                }
                server {
                    listen 127.0.0.1:9443;
                    ssl_preread on;
                    proxy_pass $backend;
                }
            }
        "#,
        )
        .expect("翻译产物应通过 StreamSection::validate");
        assert!(cfg.stream.is_some());
    }

    #[test]
    fn http_proxy_translates_upstreams_routes_and_defaults() {
        let cfg = translate_without_validation(
            r#"
            http {
                upstream backend {
                    least_conn;
                    server 127.0.0.1:9000 weight=3;
                    server 127.0.0.1:9001 backup down;
                }
                proxy_connect_timeout 500ms;
                proxy_read_timeout 5s;
                proxy_buffering off;
                proxy_set_header X-Edge xorevia;
                server {
                    listen 8080;
                    location /v2/ {
                        proxy_pass http://backend;
                        proxy_set_header Host $host;
                        proxy_set_header X-Real-IP $remote_addr;
                        proxy_send_timeout 2s;
                    }
                }
            }
            "#,
        )
        .expect("反代支持面内应翻译成功");
        let proxy = cfg.proxy.expect("[proxy] 应被创建");
        assert_eq!(proxy.upstreams.len(), 1);
        let up = &proxy.upstreams[0];
        assert_eq!(up.name, "backend");
        assert_eq!(up.algorithm.as_deref(), Some("least_conn"));
        assert_eq!(up.servers[1].weight, None);
        assert_eq!(up.servers[1].backup, Some(true));
        assert_eq!(up.servers[1].down, Some(true));
        assert_eq!(proxy.connect_timeout.unwrap().0.as_millis(), 500);
        assert_eq!(proxy.buffering, Some(false));
        assert_eq!(
            proxy.proxy_set_header.get("X-Edge").map(String::as_str),
            Some("xorevia")
        );
        let route = &proxy.routes[0];
        assert_eq!(route.location, "/v2/");
        assert_eq!(route.proxy_pass.as_deref(), Some("http://backend"));
        assert_eq!(
            route.proxy_set_header.get("Host").map(String::as_str),
            Some("$host")
        );
        assert_eq!(route.write_timeout.unwrap().0.as_secs(), 2);
    }

    #[test]
    fn grpc_pass_translates_to_grpc_route() {
        let cfg = translate_without_validation(
            r#"
            http {
                server {
                    listen 8080;
                    location /grpc/ {
                        grpc_pass grpc://127.0.0.1:50051;
                    }
                }
            }
            "#,
        )
        .expect("grpc_pass 应翻译成功");
        let route = &cfg.proxy.expect("[proxy] 应被创建").routes[0];
        assert_eq!(route.grpc_pass.as_deref(), Some("grpc://127.0.0.1:50051"));
        assert!(route.proxy_pass.is_none());
    }

    #[test]
    fn proxy_buffer_and_retry_directives_translate_to_route_fields() {
        let cfg = translate_without_validation(
            "http {\n  server {\n    location / {\n      proxy_pass http://127.0.0.1:9000;\n      proxy_buffers 8 4k;\n      proxy_buffer_size 8k;\n      proxy_busy_buffers_size 16k;\n      proxy_next_upstream error timeout http_502;\n      proxy_next_upstream_tries 2;\n      proxy_next_upstream_timeout 3s;\n      proxy_redirect off;\n    }\n  }\n}\n",
        )
        .expect("缓冲/重试/重定向指令应翻译成功");
        let route = &cfg.proxy.expect("[proxy] 应被创建").routes[0];
        assert_eq!(route.proxy_buffers.as_deref(), Some("8 4k"));
        assert_eq!(route.proxy_buffer_size.unwrap().0, 8 * 1024);
        assert_eq!(route.proxy_busy_buffers_size.unwrap().0, 16 * 1024);
        assert_eq!(
            route.proxy_next_upstream,
            vec!["error", "timeout", "http_502"]
        );
        assert_eq!(route.proxy_next_upstream_tries, Some(2));
        assert_eq!(route.proxy_next_upstream_timeout.unwrap().0.as_secs(), 3);
        assert_eq!(route.proxy_redirect.as_deref(), Some("off"));
    }

    #[test]
    fn proxy_temp_file_directives_are_rejected_as_not_applicable() {
        let err = translate_without_validation(
            "http {\n  server {\n    location / {\n      proxy_pass http://127.0.0.1:9000;\n      proxy_temp_path /tmp;\n    }\n  }\n}\n",
        )
        .unwrap_err();
        assert!(err.contains("第 5 行"), "{err}");
        assert!(err.contains("不适用"), "{err}");
    }

    #[test]
    fn exact_prefix_and_regex_locations_translate() {
        let cfg = translate_without_validation(
            "http {\n  server {\n    location = /health { proxy_pass http://127.0.0.1:9000/health; }\n    location ^~ /static/ { proxy_pass http://127.0.0.1:9000; }\n    location ~ ^/api/ { proxy_pass http://127.0.0.1:9000; }\n    location ~* \\.(png|jpg)$ { proxy_pass http://127.0.0.1:9000; }\n    location @fallback { proxy_pass http://127.0.0.1:9000/fallback; }\n  }\n}\n",
        )
        .expect("所有 location 匹配方式都应翻译");
        let routes = cfg.proxy.expect("[proxy] 应被创建").routes;
        assert_eq!(routes[0].matcher, LocationMatch::Exact);
        assert_eq!(routes[0].location, "/health");
        assert_eq!(routes[1].matcher, LocationMatch::PrefixNoRegex);
        assert_eq!(routes[1].location, "/static/");
        assert_eq!(routes[2].matcher, LocationMatch::Regex);
        assert_eq!(routes[2].location, "^/api/");
        assert_eq!(routes[3].matcher, LocationMatch::RegexCi);
        assert_eq!(routes[3].location, "\\.(png|jpg)$");
        assert_eq!(routes[4].matcher, LocationMatch::Named);
        assert_eq!(routes[4].location, "@fallback");
    }

    #[test]
    fn per_server_health_and_pool_directives_translate() {
        let cfg = translate_without_validation(
            "http {\n  upstream backend {\n    keepalive 32;\n    keepalive_timeout 60s;\n    zone backend 64k;\n    server 127.0.0.1:9000 weight=2 max_conns=16 max_fails=3 fail_timeout=10s backup;\n  }\n}\n",
        )
        .expect("上游连接策略应翻译成功");
        let up = &cfg.proxy.expect("[proxy] 应被创建").upstreams[0];
        assert_eq!(up.keepalive, Some(32));
        assert_eq!(up.keepalive_timeout.unwrap().0.as_secs(), 60);
        assert_eq!(up.zone.as_deref(), Some("backend 64k"));
        let s = &up.servers[0];
        assert_eq!(s.weight, Some(2));
        assert_eq!(s.max_conns, Some(16));
        assert_eq!(s.max_fails, Some(3));
        assert_eq!(s.fail_timeout.unwrap().0.as_secs(), 10);
        assert_eq!(s.backup, Some(true));
    }

    #[test]
    fn upstream_max_fails_zero_is_rejected() {
        let err = translate_without_validation(
            "http {\n  upstream backend {\n    server 127.0.0.1:9000 max_fails=0;\n  }\n}\n",
        )
        .unwrap_err();
        assert!(err.contains("第 3 行"), "{err}");
        assert!(err.contains("max_fails = 0"), "{err}");
    }

    #[test]
    fn server_level_proxy_pass_becomes_catch_all_route() {
        let cfg = translate_without_validation(
            "http {\n  server {\n    listen 8080;\n    proxy_pass http://127.0.0.1:9000;\n  }\n}\n",
        )
        .expect("server 级 proxy_pass 应成为兜底路由");
        let route = &cfg.proxy.expect("[proxy] 应被创建").routes[0];
        assert_eq!(route.location, "/");
        assert_eq!(route.matcher, LocationMatch::Prefix);
        assert_eq!(route.proxy_pass.as_deref(), Some("http://127.0.0.1:9000"));
    }

    #[test]
    fn error_page_named_location_links_to_declared_named_route() {
        let cfg = translate_without_validation(
            "http {\n  server {\n    error_page 502 @fallback;\n    location @fallback { proxy_pass http://127.0.0.1:9000/fallback; }\n  }\n}\n",
        )
        .expect("error_page @name 应联动");
        assert_eq!(cfg.error_page.as_ref().unwrap().rules[0].path, "@fallback");
        assert_eq!(cfg.proxy.unwrap().routes[0].matcher, LocationMatch::Named);
    }

    #[test]
    fn dangling_error_page_named_target_is_rejected() {
        let err = translate_without_validation(
            "http {\n  server {\n    error_page 502 @missing;\n  }\n}\n",
        )
        .unwrap_err();
        assert!(err.contains("@missing"), "{err}");
        assert!(err.contains("未声明"), "{err}");
    }

    #[test]
    fn proxy_cache_directives_translate_from_http_and_location() {
        let cfg = translate_without_validation(
            "http {\n  proxy_cache_path /tmp/xorevia-cache levels=1:2 keys_zone=z:10m inactive=10m max_size=1g use_temp_path=off;\n  proxy_cache z;\n  proxy_cache_key $scheme$host$uri;\n  proxy_cache_valid 200 302 10m;\n  server {\n    location / {\n      proxy_pass http://127.0.0.1:9000;\n      proxy_cache_valid 404 1m;\n      proxy_cache_bypass $cookie_nocache;\n      proxy_no_cache $http_pragma;\n      proxy_cache_methods GET HEAD;\n      proxy_cache_min_uses 2;\n      proxy_cache_lock on;\n    }\n  }\n}\n",
        )
        .expect("缓存指令应翻译成功");
        let p = cfg.proxy.expect("[proxy] 应被创建");
        let c = p.cache.as_ref().expect("[proxy.cache] 应被创建");
        assert_eq!(
            c.path.as_deref(),
            Some(std::path::Path::new("/tmp/xorevia-cache"))
        );
        assert_eq!(c.levels.as_deref(), Some("1:2"));
        assert_eq!(c.keys_zone.as_deref(), Some("z:10m"));
        assert_eq!(c.max_size.unwrap().0, 1024 * 1024 * 1024);
        assert_eq!(c.use_temp_path, Some(false));
        assert_eq!(p.cache_enabled, Some(true));
        assert_eq!(p.cache_key.as_deref(), Some("$scheme$host$uri"));
        assert_eq!(p.cache_valid, vec!["200 302 10m"]);
        let r = &p.routes[0];
        assert_eq!(r.cache_valid, vec!["404 1m"]);
        assert_eq!(r.cache_bypass, vec!["$cookie_nocache"]);
        assert_eq!(r.no_cache, vec!["$http_pragma"]);
        assert_eq!(
            r.cache_methods.as_deref(),
            Some(&["GET".to_string(), "HEAD".to_string()][..])
        );
        assert_eq!(r.cache_min_uses, Some(2));
        assert_eq!(r.cache_lock, Some(true));
    }

    // ---- image_filter / slice（本批新增指令）----

    #[test]
    fn image_filter_directives_translate_and_reject_unsupported() {
        let cfg = translate_without_validation(
            r#"
            http {
                server {
                    location / {
                        root /srv;
                        image_filter resize 100 50;
                        image_filter crop 40 40;
                        image_filter rotate 90;
                        image_filter scale 150;
                        image_filter_buffer 2m;
                        image_filter_jpeg_quality 80;
                    }
                }
            }
        "#,
        )
        .expect("image_filter 支持面内应翻译成功");
        let st = cfg.r#static.expect("应打开静态");
        assert_eq!(
            st.image_filter,
            vec![
                "resize 100 50".to_string(),
                "crop 40 40".to_string(),
                "rotate 90".to_string(),
                "scale 150".to_string(),
            ]
        );
        assert_eq!(st.image_filter_buffer.unwrap().0, 2 * 1024 * 1024);
        assert_eq!(st.image_filter_jpeg_quality, Some(80));

        // 不支持的参数 / 指令、非法数值：启动期报错且带行号
        for (text, needle) in [
            ("http { server { image_filter sharpen 50; } }\n", "不受支持"),
            ("http { server { image_filter off; } }\n", "不受支持"),
            (
                "http { server { image_filter_transparency on; } }\n",
                "不受支持",
            ),
            ("http { server { image_filter_sharpen 50; } }\n", "不受支持"),
            ("http { server { image_filter rotate 45; } }\n", "rotate"),
            (
                "http { server { image_filter resize x 10; } }\n",
                "image_filter",
            ),
            ("http { server { image_filter_jpeg_quality 0; } }\n", "越界"),
        ] {
            let err = translate_without_validation(text).unwrap_err();
            assert!(err.contains("第 1 行"), "{text}\nactual: {err}");
            assert!(err.contains(needle), "{text}\nactual: {err}");
        }
    }

    #[test]
    fn slice_directives_translate_into_route_fields() {
        let cfg = translate_without_validation(
            "http {\n  server {\n    location / {\n      proxy_pass http://127.0.0.1:9000;\n      slice 1m;\n      slice_start_arg start;\n    }\n  }\n}\n",
        )
        .expect("slice 支持面内应翻译成功");
        let r = &cfg.proxy.expect("[proxy] 应被创建").routes[0];
        assert_eq!(r.slice.as_deref(), Some("1m"));
        assert_eq!(r.slice_start_arg.as_deref(), Some("start"));

        // 非法值、写到 http 级都必须在启动期带行号拒绝
        for (text, needle) in [
            (
                "http { server { location / { proxy_pass http://127.0.0.1:9000; slice 0; } } }\n",
                "slice",
            ),
            (
                "http { server { location / { proxy_pass http://127.0.0.1:9000; slice_start_arg a=b; } } }\n",
                "slice_start_arg",
            ),
            ("http { slice 1m; }\n", "location"),
        ] {
            let err = translate_without_validation(text).unwrap_err();
            assert!(err.contains("第 1 行"), "{text}\nactual: {err}");
            assert!(err.contains(needle), "{text}\nactual: {err}");
        }
    }
}
