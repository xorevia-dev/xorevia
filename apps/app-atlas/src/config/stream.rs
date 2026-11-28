//! `[stream]` 配置：nginx `stream` 模块的 TOML 投影。
//!
//! 与仓库其它组件一致，这里只把 TOML 字段翻译到 `xorevia-stream` 的既有构建器，
//! 不新增"解析了但不生效"的假开关。所有能静态发现的非法值都在这里报错——
//! `--check` 与启动走同一条校验路径。
//!
//! 指令映射：
//!
//! | nginx stream | TOML |
//! |---|---|
//! | `upstream NAME { ... }` | `[[stream.upstream]] name = "NAME"` |
//! | `server HOST:PORT [weight=] [backup] [down] [max_conns=]` | `[[stream.upstream.server]]` |
//! | `least_conn;` / `ip_hash;` / `hash $var;` | `algorithm = "least_conn" / "ip_hash" / "hash"` + `hash_key` |
//! | `listen ADDR [udp] [proxy_protocol];` | `listen` / `udp` / `proxy_protocol` |
//! | `proxy_pass HOST:PORT;` / `proxy_pass NAME;` | `proxy_pass` / `upstream`（二选一） |
//! | `proxy_timeout` / `proxy_connect_timeout` / `proxy_buffer_size` | 同名键（时长支持 nginx 后缀） |
//! | `proxy_protocol on;`（出站） | `proxy_protocol_out = "v1" / "v2"` |
//! | `ssl_preread on;` | `ssl_preread = true` |
//! | `ssl_handshake_timeout` / `preread_buffer_size` / `preread_timeout` | 同名键 |
//! | `map $ssl_preread_server_name ...` | `[[stream.server.sni_route]]` + `sni_default` |
//! | `allow` / `deny` | `access = ["allow 10.0.0.0/8", "deny all"]`（顺序生效） |
//! | `limit_conn addr N;` | `limit_conn = N`（每 IP 在途连接） |
//! | `limit_req zone=... burst=N;` | `[stream.server.limit_req] rate / burst` |
//! | `access_log` / `log_format` | `[stream.server.access_log] path / format` |
//! | `ssl` + `ssl_certificate` | `[stream.server.tls]`（需 feature `stream-tls`） |
//!
//! 与 nginx 的边界：
//! - 限连/限速是进程内计数，不跨 worker/进程共享（与 http 侧同边界）；
//! - 没有主动健康检查（nginx 开源版也只有被动检查）、没有 `zone` 共享内存；
//! - `limit_req` 的超出行为是**立即拒绝**（等价 nginx `nodelay`），不做排队延迟；
//! - `proxy_buffer_size` 以**字节整数**填写（nginx 的 `16k` 后缀请换算成 16384）。
//! - UDP 不支持 PROXY protocol / TLS / `ssl_preread`，构建期即报错。

#[cfg(feature = "stream")]
use std::collections::{HashMap, HashSet};
#[cfg(feature = "stream")]
use std::net::SocketAddr;
use std::path::PathBuf;

use serde::Deserialize;

use super::Humantime;

/// `AppError` 的 `Display` 会把 `Internal` 脱敏成"服务器内部错误 (500)"；
/// 配置期需要原文（哪个地址/哪条规则），因此从 `Debug` 里取内部串。
#[cfg(feature = "stream")]
fn plain_error(error: &impl std::fmt::Debug) -> String {
    let raw = format!("{error:?}");
    let inner = raw
        .strip_prefix("Internal(\"")
        .and_then(|rest| rest.strip_suffix("\")"))
        .map(str::to_string);
    match inner.as_deref() {
        Some(inner) => inner.to_string(),
        None => raw,
    }
}

/// `[stream]`：四层代理的完整配置。空节没有意义，校验期会拒绝。
#[derive(Clone, Debug, Default, Deserialize, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct StreamSection {
    /// `[[stream.upstream]]`：命名上游分组（可被 `proxy_pass` / SNI 路由引用）。
    pub upstream: Vec<StreamUpstreamSection>,
    /// `[[stream.server]]`：一个 listen 块。
    pub server: Vec<StreamServerSection>,
}

/// `stream { upstream NAME { ... } }`
#[derive(Clone, Debug, Default, Deserialize, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct StreamUpstreamSection {
    /// 上游分组名（`proxy_pass NAME;` 引用）。
    pub name: String,
    /// `round_robin`（默认）/ `least_conn` / `ip_hash` / `hash`。
    pub algorithm: Option<String>,
    /// `algorithm = "hash"` 的键：`$remote_addr` / `$ssl_preread_server_name` / 字面常量。
    pub hash_key: Option<String>,
    /// `max_fails=N;`（upstream 级默认，缺省 1）。
    pub max_fails: Option<u32>,
    /// `fail_timeout=10s;`（缺省 10s）。
    pub fail_timeout: Option<Humantime>,
    /// `server HOST:PORT ...;` 列表。
    pub server: Vec<StreamUpstreamServer>,
}

/// `upstream { server ...; }`
#[derive(Clone, Debug, Default, Deserialize, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct StreamUpstreamServer {
    /// 上游地址 `host:port`（主机名在连接时解析）。
    pub address: String,
    /// `weight=N;`（1..=1000，缺省 1）。
    pub weight: Option<u32>,
    /// `backup;`
    pub backup: bool,
    /// `down;`
    pub down: bool,
    /// `max_conns=N;`（0 = 不限）。
    pub max_conns: Option<usize>,
    /// 覆盖 upstream 级的 `max_fails`。
    pub max_fails: Option<u32>,
    /// 覆盖 upstream 级的 `fail_timeout`。
    pub fail_timeout: Option<Humantime>,
}

/// `stream { server { listen ...; } }`
#[derive(Clone, Debug, Default, Deserialize, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct StreamServerSection {
    /// `listen ADDR;` —— 必须是 `SocketAddr`（`0.0.0.0:12345` / `[::]:12345`）。
    pub listen: String,
    /// `listen ADDR udp;`
    pub udp: bool,
    /// `proxy_pass HOST:PORT;`（与 `upstream` 二选一，必填其一）。
    pub proxy_pass: Option<String>,
    /// `proxy_pass NAME;`（引用 `[[stream.upstream]]`）。
    pub upstream: Option<String>,
    /// `proxy_timeout 10m;`（默认 600s）。
    pub proxy_timeout: Option<Humantime>,
    /// `proxy_connect_timeout 60s;`（默认 60s）。
    pub proxy_connect_timeout: Option<Humantime>,
    /// `proxy_buffer_size 16k;`（字节整数，默认 16384，下限 1024）。
    pub proxy_buffer_size: Option<usize>,
    /// `listen ... proxy_protocol;`（入站先读 PROXY 头）。
    pub proxy_protocol: bool,
    /// 允许声明 PROXY 头的直连对端网段（`proxy_protocol_trusted = ["10.0.0.0/8"]`）。
    /// 开启 proxy_protocol 时必须至少配一段，否则启动期报错。
    pub proxy_protocol_trusted: Vec<String>,
    /// `proxy_protocol on;`（出站发 PROXY 头）：`off`（默认）/ `v1` / `v2`。
    pub proxy_protocol_out: Option<String>,
    /// `ssl_preread on;`
    pub ssl_preread: bool,
    /// `ssl_handshake_timeout 60s;`
    pub ssl_handshake_timeout: Option<Humantime>,
    /// `preread_buffer_size 16k;`（字节整数，默认 16384）。
    pub preread_buffer_size: Option<usize>,
    /// `preread_timeout 30s;`
    pub preread_timeout: Option<Humantime>,
    /// `allow` / `deny`，顺序生效：`["allow 10.0.0.0/8", "deny all"]`。
    pub access: Vec<String>,
    /// `limit_conn addr N;` 的简化映射：每 IP 在途连接上限。
    pub limit_conn: Option<usize>,
    /// `limit_req zone=... burst=...;`
    pub limit_req: Option<StreamLimitReqSection>,
    /// `access_log` / `log_format`。
    pub access_log: Option<StreamAccessLogSection>,
    /// `$time_local` 的时区秒数；也接受 `"+08:00"` 写法（默认 UTC）。
    pub timezone_offset: Option<String>,
    /// 无 SNI 路由命中时的默认 upstream 名；省略则用 `proxy_pass`。
    pub sni_default: Option<String>,
    /// `map $ssl_preread_server_name $backend` 的逐条映射。
    pub sni_route: Vec<StreamSniRouteSection>,
    /// `ssl` + `ssl_certificate` 终结（需要 feature `stream-tls`）。
    pub tls: Option<StreamTlsSection>,
}

/// `limit_req zone=NAME burst=N;`（速率取自这里的 rate）。
#[derive(Clone, Debug, Default, Deserialize, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct StreamLimitReqSection {
    /// 每秒许可（r/s），必须 > 0 且有限。
    pub rate: f64,
    /// 突发额度（桶容量）。
    pub burst: u32,
}

/// `access_log /path format;`
#[derive(Clone, Debug, Default, Deserialize, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct StreamAccessLogSection {
    /// 落盘路径；省略 = stdout。
    pub path: Option<PathBuf>,
    /// 格式串（`$remote_addr ...`）；省略 = `combined` 预设。
    pub format: Option<String>,
}

/// `map $ssl_preread_server_name` 的一条路由。
#[derive(Clone, Debug, Default, Deserialize, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct StreamSniRouteSection {
    /// 精确主机名或一级通配 `*.example.com`。
    pub server_name: String,
    /// 目标上游分组名。
    pub upstream: String,
}

/// `ssl` 终结配置。
#[derive(Clone, Debug, Default, Deserialize, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct StreamTlsSection {
    /// `ssl_certificate`（PEM）。
    pub cert: PathBuf,
    /// `ssl_certificate_key`（PEM）。
    pub key: PathBuf,
    /// 是否允许 TLS 1.2（缺省沿用组件的 true，与 nginx 默认协议一致）。
    pub allow_tls12: Option<bool>,
    /// `ssl_alpn` 宣告列表（如 `["h2"]`）。
    pub alpn: Vec<String>,
    /// 按 SNI 的多证书（`server_name` + 证书对）。
    pub sni: Vec<StreamTlsSniEntry>,
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct StreamTlsSniEntry {
    /// 覆盖的域名（支持一级通配）。
    pub domains: Vec<String>,
    pub cert: PathBuf,
    pub key: PathBuf,
}

impl StreamSection {
    /// 启动期语义校验：构造一遍所有 `StreamServer`/`Upstream` 并交给组件自身校验。
    /// 只读证书与日志格式，**不绑定端口**（`--check` 可以安全调用）。
    pub fn validate(&self) -> Result<(), String> {
        self.build().map(|_| ())
    }

    #[cfg(feature = "stream")]
    pub fn build(&self) -> Result<xorevia::stream::Stream, String> {
        let mut upstreams = HashMap::new();
        for spec in &self.upstream {
            if spec.name.trim().is_empty() {
                return Err("[stream] 上游分组名不能为空".into());
            }
            if upstreams.contains_key(&spec.name) {
                return Err(format!("[stream] 上游分组重名: {}", spec.name));
            }
            let upstream =
                build_upstream(spec).map_err(|e| format!("stream.upstream {}: {e}", spec.name))?;
            upstreams.insert(spec.name.clone(), upstream);
        }

        if self.server.is_empty() {
            return Err("[stream] 至少需要一个 [[stream.server]]".into());
        }

        let mut seen = HashSet::new();
        let mut stream = xorevia::stream::Stream::new();
        for (index, spec) in self.server.iter().enumerate() {
            let listen: SocketAddr = spec.listen.trim().parse().map_err(|e| {
                format!(
                    "stream.server #{} listen = {:?} 非法（需要 ip:port）: {e}",
                    index + 1,
                    spec.listen
                )
            })?;
            if !seen.insert((listen, spec.udp)) {
                return Err(format!(
                    "stream.server #{} listen {} 重复（同一地址/协议只能有一个 server）",
                    index + 1,
                    listen
                ));
            }
            let server = build_server(spec, &upstreams)
                .map_err(|e| format!("stream.server #{} ({}): {e}", index + 1, spec.listen))?;
            server.validate().map_err(|e| {
                format!(
                    "stream.server #{} ({}): {}",
                    index + 1,
                    spec.listen,
                    plain_error(&e)
                )
            })?;
            stream = stream.server(server);
        }
        Ok(stream)
    }

    /// 未编译 `stream` feature：节出现即拒绝（与 `check_feature_compatibility` 同口径）。
    #[cfg(not(feature = "stream"))]
    pub fn build(&self) -> Result<(), String> {
        Err("[stream] 节需要以 `--features stream` 编译".into())
    }
}

#[cfg(feature = "stream")]
fn build_upstream(spec: &StreamUpstreamSection) -> Result<xorevia::stream::Upstream, String> {
    let mut upstream = xorevia::stream::Upstream::new(spec.name.clone());
    if let Some(n) = spec.max_fails {
        upstream = upstream.max_fails(n);
    }
    if let Some(d) = spec.fail_timeout {
        upstream = upstream.fail_timeout(d.0);
    }
    let mut servers = Vec::with_capacity(spec.server.len());
    for server in &spec.server {
        if server.address.trim().is_empty() {
            return Err("server 地址为空".into());
        }
        let mut entry = xorevia::stream::ServerSpec::new(server.address.trim());
        if let Some(weight) = server.weight {
            entry = entry.weight(weight);
        }
        if server.backup {
            entry = entry.backup();
        }
        if server.down {
            entry = entry.down();
        }
        if let Some(n) = server.max_conns {
            entry = entry.max_conns(n);
        }
        if let Some(n) = server.max_fails {
            entry = entry.max_fails(n);
        }
        if let Some(d) = server.fail_timeout {
            entry = entry.fail_timeout(d.0);
        }
        servers.push(entry);
    }
    upstream = upstream.with_servers(servers);
    upstream = upstream.algorithm(parse_algorithm(spec)?);
    upstream.validation().map_err(|e| plain_error(&e))?;
    Ok(upstream)
}

#[cfg(feature = "stream")]
fn parse_algorithm(spec: &StreamUpstreamSection) -> Result<xorevia::stream::Algorithm, String> {
    let name = spec.algorithm.as_deref().unwrap_or("round_robin");
    let algorithm = match name {
        "round_robin" | "round-robin" | "rr" => xorevia::stream::Algorithm::RoundRobin,
        "least_conn" | "least-conn" => xorevia::stream::Algorithm::LeastConn,
        "ip_hash" | "ip-hash" => xorevia::stream::Algorithm::IpHash,
        "hash" => {
            let raw = spec
                .hash_key
                .as_deref()
                .ok_or("algorithm = \"hash\" 时必须给 hash_key")?;
            xorevia::stream::Algorithm::Hash(parse_hash_key(raw)?)
        }
        other => {
            return Err(format!(
                "algorithm = {other:?} 不支持（round_robin|least_conn|ip_hash|hash）"
            ));
        }
    };
    Ok(algorithm)
}

#[cfg(feature = "stream")]
fn parse_hash_key(raw: &str) -> Result<xorevia::stream::HashKey, String> {
    match raw.trim() {
        "$remote_addr" | "remote_addr" => Ok(xorevia::stream::HashKey::RemoteAddr),
        "$ssl_preread_server_name" | "ssl_preread_server_name" | "sni" => {
            Ok(xorevia::stream::HashKey::Sni)
        }
        value if value.starts_with('$') => Err(format!(
            "hash_key = {value:?} 不支持（只认 $remote_addr / $ssl_preread_server_name / 字面常量）"
        )),
        "" => Err("hash_key 不能为空".into()),
        value => Ok(xorevia::stream::HashKey::Value(value.to_string())),
    }
}

#[cfg(feature = "stream")]
fn build_server(
    spec: &StreamServerSection,
    upstreams: &HashMap<String, xorevia::stream::Upstream>,
) -> Result<xorevia::stream::StreamServer, String> {
    let listen: SocketAddr = spec
        .listen
        .trim()
        .parse()
        .map_err(|e| format!("listen 非法: {e}"))?;
    let mut server = xorevia::stream::StreamServer::new(listen);
    if spec.udp {
        server = server.udp();
    }

    server = match (spec.proxy_pass.as_deref(), spec.upstream.as_deref()) {
        (Some(addr), None) => server.proxy_pass(addr),
        (None, Some(name)) => {
            server.proxy_pass_upstream(resolve_upstream(name, upstreams)?.clone())
        }
        (Some(_), Some(_)) => {
            return Err(
                "proxy_pass 与 upstream 只能二选一（proxy_pass 写地址，upstream 写分组名）".into(),
            );
        }
        (None, None) => return Err("必须配置 proxy_pass（地址）或 upstream（分组名）".into()),
    };

    if let Some(d) = spec.proxy_timeout {
        server = server.proxy_timeout(d.0);
    }
    if let Some(d) = spec.proxy_connect_timeout {
        server = server.proxy_connect_timeout(d.0);
    }
    if let Some(n) = spec.proxy_buffer_size {
        server = server.proxy_buffer_size(n);
    }
    server = server.proxy_protocol_in(spec.proxy_protocol);
    for cidr in &spec.proxy_protocol_trusted {
        server = server.proxy_protocol_trusted(cidr).map_err(|e| e.to_string())?;
    }
    if let Some(raw) = spec.proxy_protocol_out.as_deref() {
        match raw.trim().to_ascii_lowercase().as_str() {
            "off" | "" => {}
            "v1" => server = server.proxy_protocol_out(xorevia::stream::ProxyProtocolVersion::V1),
            "v2" => server = server.proxy_protocol_out(xorevia::stream::ProxyProtocolVersion::V2),
            other => {
                return Err(format!(
                    "proxy_protocol_out = {other:?} 不支持（off|v1|v2）"
                ));
            }
        }
    }
    server = server.ssl_preread(spec.ssl_preread);
    if let Some(d) = spec.ssl_handshake_timeout {
        server = server.ssl_handshake_timeout(d.0);
    }
    if let Some(n) = spec.preread_buffer_size {
        server = server.preread_buffer_size(n);
    }
    if let Some(d) = spec.preread_timeout {
        server = server.preread_timeout(d.0);
    }

    for rule in &spec.access {
        let (action, scope) = rule.trim().split_once(char::is_whitespace).ok_or_else(|| {
            format!("access 规则 {rule:?} 需要写成 \"allow <cidr|all>\" 或 \"deny <cidr|all>\" ")
        })?;
        server = match action {
            "allow" => server.allow(scope.trim()).map_err(|e| plain_error(&e))?,
            "deny" => server.deny(scope.trim()).map_err(|e| plain_error(&e))?,
            other => {
                return Err(format!("access 规则动作 {other:?} 不支持（allow|deny）"));
            }
        };
    }

    if let Some(n) = spec.limit_conn {
        if n == 0 {
            return Err("limit_conn 必须 >= 1（0 等于禁止所有连接，请直接不要配）".into());
        }
        server = server.limit_conn_per_ip(n);
    }
    if let Some(req) = &spec.limit_req {
        if !req.rate.is_finite() || req.rate <= 0.0 {
            return Err(format!(
                "limit_req.rate = {} 必须是 > 0 的有限数值（r/s）",
                req.rate
            ));
        }
        server = server.limit_req_rate(req.rate, req.burst);
    }

    if let Some(log) = &spec.access_log {
        let format = match log.format.as_deref() {
            Some(raw) => xorevia::stream::StreamLogFormat::compile(raw)
                .map_err(|e| format!("access_log.format: {}", plain_error(&e)))?,
            None => xorevia::stream::StreamLogFormat::combined(),
        };
        let sink = match &log.path {
            Some(path) => xorevia::stream::StreamLog::file(path, format)
                .map_err(|e| format!("access_log.path {}: {}", path.display(), plain_error(&e)))?,
            None => xorevia::stream::StreamLog::stdout(format),
        };
        server = server.access_log(sink);
    }

    if let Some(raw) = spec.timezone_offset.as_deref() {
        let offset = parse_timezone_offset(raw)
            .ok_or_else(|| format!("timezone_offset = {raw:?} 非法（写秒数或 \"+08:00\"）"))?;
        server = server.timezone_offset(offset);
    }

    for route in &spec.sni_route {
        let target = resolve_upstream(&route.upstream, upstreams)?.clone();
        server = server
            .sni_route(&route.server_name, target)
            .map_err(|e| format!("sni_route {:?}: {}", route.server_name, plain_error(&e)))?;
    }
    if let Some(name) = spec.sni_default.as_deref() {
        server = server.sni_default(resolve_upstream(name, upstreams)?.clone());
    }

    #[cfg(feature = "stream-tls")]
    if let Some(tls) = &spec.tls {
        server = server.tls_terminate(build_tls(tls)?);
    }
    #[cfg(not(feature = "stream-tls"))]
    if spec.tls.is_some() {
        return Err("[stream.server.tls] 需要以 `--features stream-tls` 编译".into());
    }

    Ok(server)
}

#[cfg(feature = "stream")]
fn resolve_upstream<'a>(
    name: &str,
    upstreams: &'a HashMap<String, xorevia::stream::Upstream>,
) -> Result<&'a xorevia::stream::Upstream, String> {
    upstreams
        .get(name)
        .ok_or_else(|| format!("引用的上游分组 {name:?} 不存在（先写 [[stream.upstream]]）"))
}

#[cfg(feature = "stream-tls")]
fn build_tls(tls: &StreamTlsSection) -> Result<xorevia::stream::tls::StreamTlsConfig, String> {
    let mut config = xorevia::stream::tls::StreamTlsConfig::from_files(&tls.cert, &tls.key)
        .map_err(|e| format!("tls 证书/私钥无效: {}", plain_error(&e)))?;
    if let Some(allow) = tls.allow_tls12 {
        config = config.allow_tls12(allow);
    }
    if !tls.alpn.is_empty() {
        config = config.alpn(tls.alpn.clone());
    }
    for entry in &tls.sni {
        let cert = std::fs::read(&entry.cert)
            .map_err(|e| format!("读取 SNI 证书 {} 失败: {e}", entry.cert.display()))?;
        let key = std::fs::read(&entry.key)
            .map_err(|e| format!("读取 SNI 私钥 {} 失败: {e}", entry.key.display()))?;
        for name in &entry.domains {
            config = config
                .add_sni(name.clone(), &cert, &key)
                .map_err(|e| format!("SNI {name}: {}", plain_error(&e)))?;
        }
    }
    Ok(config)
}

/// `timezone_offset`：纯秒数，或 `"+08:00"` / `"-05:30"`。
#[cfg(feature = "stream")]
fn parse_timezone_offset(raw: &str) -> Option<i32> {
    let text = raw.trim();
    if let Ok(seconds) = text.parse::<i32>() {
        return Some(seconds);
    }
    let (sign, rest) = match text.as_bytes().first()? {
        b'+' => (1, &text[1..]),
        b'-' => (-1, &text[1..]),
        _ => return None,
    };
    let (hours, minutes) = rest.split_once(':')?;
    if hours.len() != 2 || !hours.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if minutes.len() != 2 || !minutes.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let hours: i32 = hours.parse().ok()?;
    let minutes: i32 = minutes.parse().ok()?;
    if hours > 23 || minutes > 59 {
        return None;
    }
    Some(sign * (hours * 3600 + minutes * 60))
}

#[cfg(all(test, feature = "stream"))]
mod tests {
    use std::path::Path;

    use super::super::StandaloneConfig;

    fn load(text: &str) -> Result<StandaloneConfig, String> {
        let cfg: StandaloneConfig = toml::from_str(text).map_err(|e| e.to_string())?;
        cfg.validate(Path::new("test.toml"))?;
        Ok(cfg)
    }

    fn failure(text: &str) -> String {
        match load(text) {
            Ok(_) => panic!("配置本应被拒绝却通过了"),
            Err(e) => {
                eprintln!("实际错误: {e}");
                e
            }
        }
    }

    #[test]
    fn minimal_server_builds() {
        let cfg = load(
            r#"
            [stream]
            [[stream.server]]
            listen = "127.0.0.1:0"
            proxy_pass = "127.0.0.1:9000"
            "#,
        )
        .expect("最小 [stream] 应通过");
        assert!(cfg.stream.is_some());
    }

    #[test]
    fn upstream_balancing_sni_limits_log_all_build() {
        let cfg = load(
            r#"
            [stream]
            [[stream.upstream]]
            name = "backend"
            algorithm = "least_conn"
            max_fails = 2
            fail_timeout = "5s"
            [[stream.upstream.server]]
            address = "127.0.0.1:9001"
            weight = 2
            [[stream.upstream.server]]
            address = "127.0.0.1:9002"
            backup = true

            [[stream.server]]
            listen = "127.0.0.1:0"
            upstream = "backend"
            ssl_preread = true
            proxy_timeout = "10m"
            proxy_connect_timeout = "5s"
            proxy_buffer_size = 32768
            proxy_protocol = true
            proxy_protocol_trusted = ["10.0.0.0/8"]
            proxy_protocol_out = "v2"
            ssl_handshake_timeout = "10s"
            preread_buffer_size = 8192
            preread_timeout = "5s"
            access = ["allow 10.0.0.0/8", "deny all"]
            limit_conn = 5
            timezone_offset = "+08:00"
            sni_default = "backend"

            [stream.server.limit_req]
            rate = 50.0
            burst = 100

            [stream.server.access_log]
            format = "$remote_addr $status $bytes_sent $ssl_preread_server_name"

            [[stream.server.sni_route]]
            server_name = "*.example.com"
            upstream = "backend"
            "#,
        )
        .expect("完整 [stream] 应通过");
        assert!(cfg.stream.is_some());
    }

    #[test]
    fn empty_section_is_rejected() {
        assert!(failure("[stream]\n").contains("至少需要一个 [[stream.server]]"));
    }

    #[tokio::test]
    async fn built_stream_binds_a_real_socket() {
        let cfg = load(
            r#"
            [stream]
            [[stream.server]]
            listen = "127.0.0.1:0"
            proxy_pass = "127.0.0.1:9000"
            "#,
        )
        .unwrap();
        let stream = cfg.stream.as_ref().unwrap().build().unwrap();
        let bound = stream.bind().await.unwrap();
        assert_eq!(bound.local_addrs().len(), 1);
    }

    #[test]
    fn invalid_listen_is_rejected() {
        assert!(
            failure(
                r#"
            [stream]
            [[stream.server]]
            listen = "127.0.0.1"
            proxy_pass = "127.0.0.1:9000"
            "#,
            )
            .contains("listen")
        );
    }

    #[test]
    fn duplicate_listen_is_rejected() {
        assert!(
            failure(
                r#"
            [stream]
            [[stream.server]]
            listen = "127.0.0.1:0"
            proxy_pass = "127.0.0.1:9000"
            [[stream.server]]
            listen = "127.0.0.1:0"
            proxy_pass = "127.0.0.1:9001"
            "#,
            )
            .contains("重复")
        );
    }

    #[test]
    fn proxy_pass_and_upstream_are_exclusive() {
        assert!(
            failure(
                r#"
            [stream]
            [[stream.upstream]]
            name = "backend"
            [[stream.upstream.server]]
            address = "127.0.0.1:9001"
            [[stream.server]]
            listen = "127.0.0.1:0"
            proxy_pass = "127.0.0.1:9000"
            upstream = "backend"
            "#,
            )
            .contains("二选一")
        );
    }

    #[test]
    fn proxy_target_is_required() {
        assert!(
            failure(
                r#"
            [stream]
            [[stream.server]]
            listen = "127.0.0.1:0"
            "#,
            )
            .contains("必须配置")
        );
    }

    #[test]
    fn unknown_upstream_is_rejected() {
        assert!(
            failure(
                r#"
            [stream]
            [[stream.server]]
            listen = "127.0.0.1:0"
            upstream = "nope"
            "#,
            )
            .contains("不存在")
        );
    }

    #[test]
    fn invalid_algorithm_and_hash_key_are_rejected() {
        assert!(
            failure(
                r#"
            [stream]
            [[stream.upstream]]
            name = "backend"
            algorithm = "magic"
            [[stream.upstream.server]]
            address = "127.0.0.1:9001"
            "#,
            )
            .contains("algorithm")
        );
        assert!(
            failure(
                r#"
            [stream]
            [[stream.upstream]]
            name = "backend"
            algorithm = "hash"
            [[stream.upstream.server]]
            address = "127.0.0.1:9001"
            "#,
            )
            .contains("hash_key")
        );
        assert!(
            failure(
                r#"
            [stream]
            [[stream.upstream]]
            name = "backend"
            algorithm = "hash"
            hash_key = "$http_host"
            [[stream.upstream.server]]
            address = "127.0.0.1:9001"
            "#,
            )
            .contains("不支持")
        );
    }

    #[test]
    fn weight_out_of_range_is_rejected() {
        assert!(
            failure(
                r#"
            [stream]
            [[stream.upstream]]
            name = "backend"
            [[stream.upstream.server]]
            address = "127.0.0.1:9001"
            weight = 0
            "#,
            )
            .contains("weight")
        );
    }

    #[test]
    fn zero_limits_are_rejected() {
        assert!(
            failure(
                r#"
            [stream]
            [[stream.server]]
            listen = "127.0.0.1:0"
            proxy_pass = "127.0.0.1:9000"
            limit_conn = 0
            "#,
            )
            .contains("limit_conn")
        );
        assert!(
            failure(
                r#"
            [stream]
            [[stream.server]]
            listen = "127.0.0.1:0"
            proxy_pass = "127.0.0.1:9000"
            [stream.server.limit_req]
            rate = 0.0
            burst = 1
            "#,
            )
            .contains("limit_req.rate")
        );
    }

    #[test]
    fn malformed_access_rule_is_rejected() {
        assert!(
            failure(
                r#"
            [stream]
            [[stream.server]]
            listen = "127.0.0.1:0"
            proxy_pass = "127.0.0.1:9000"
            access = ["allow"]
            "#,
            )
            .contains("access")
        );
    }

    #[test]
    fn unknown_log_variable_is_rejected() {
        assert!(
            failure(
                r#"
            [stream]
            [[stream.server]]
            listen = "127.0.0.1:0"
            proxy_pass = "127.0.0.1:9000"
            [stream.server.access_log]
            format = "$remote_addr $no_such_var"
            "#,
            )
            .contains("access_log.format")
        );
    }

    #[test]
    fn sni_route_requires_ssl_preread() {
        assert!(
            failure(
                r#"
            [stream]
            [[stream.upstream]]
            name = "backend"
            [[stream.upstream.server]]
            address = "127.0.0.1:9001"
            [[stream.server]]
            listen = "127.0.0.1:0"
            upstream = "backend"
            [[stream.server.sni_route]]
            server_name = "api.example.com"
            upstream = "backend"
            "#,
            )
            .contains("ssl_preread")
        );
    }

    #[test]
    fn udp_with_preread_is_rejected() {
        assert!(
            failure(
                r#"
            [stream]
            [[stream.server]]
            listen = "127.0.0.1:0"
            udp = true
            proxy_pass = "127.0.0.1:9000"
            ssl_preread = true
            "#,
            )
            .contains("UDP")
        );
    }

    #[test]
    fn invalid_proxy_protocol_out_is_rejected() {
        assert!(
            failure(
                r#"
            [stream]
            [[stream.server]]
            listen = "127.0.0.1:0"
            proxy_pass = "127.0.0.1:9000"
            proxy_protocol_out = "v3"
            "#,
            )
            .contains("proxy_protocol_out")
        );
    }

    #[test]
    fn timezone_offsets_parse() {
        assert_eq!(super::parse_timezone_offset("0"), Some(0));
        assert_eq!(super::parse_timezone_offset("+08:00"), Some(8 * 3600));
        assert_eq!(
            super::parse_timezone_offset("-05:30"),
            Some(-(5 * 3600 + 1800))
        );
        assert_eq!(super::parse_timezone_offset("+8:00"), None);
        assert_eq!(super::parse_timezone_offset("+08:99"), None);
        assert_eq!(super::parse_timezone_offset("utc"), None);
    }

    #[test]
    fn feature_check_requires_stream() {
        let cfg = load(
            r#"
            [stream]
            [[stream.server]]
            listen = "127.0.0.1:0"
            proxy_pass = "127.0.0.1:9000"
            "#,
        )
        .unwrap();
        assert!(cfg.check_feature_compatibility(&["stream", "panel", "mcp"]).is_ok());
        let err = cfg.check_feature_compatibility(&["panel", "mcp"]).unwrap_err();
        assert!(err.contains("[stream]"), "{err}");
    }

    #[test]
    fn stream_section_equality_drives_reload_guard() {
        let a = load(
            r#"
            [stream]
            [[stream.server]]
            listen = "127.0.0.1:0"
            proxy_pass = "127.0.0.1:9000"
            proxy_timeout = "10m"
            "#,
        )
        .unwrap();
        let b = load(
            r#"
            [stream]
            [[stream.server]]
            listen = "127.0.0.1:0"
            proxy_pass = "127.0.0.1:9000"
            proxy_timeout = "11m"
            "#,
        )
        .unwrap();
        assert_eq!(a.stream, a.stream);
        assert_ne!(a.stream, b.stream);
    }
}
