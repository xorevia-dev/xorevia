//! `[proxy]` / `[http]`：独立版的 HTTP 反向代理与 gRPC 反代配置面。
//!
//! 这是 nginx `http { upstream …; }` + `location { proxy_pass …; }` 的 TOML 形态。
//! 每个字段都落到 `xorevia-proxy` 的**真实旋钮**（`ProxyPolicy` / `GrpcPolicy`），
//! 没有对应实现的指令在启动期报错，绝不"解析了但不生效"。
//!
//! ## 两种目标写法
//!
//! - `proxy_pass = "http://backend"`：引用 `[[proxy.upstream]]` 分组；
//! - `proxy_pass = "http://127.0.0.1:9000"`：单台直连。
//!
//! 目标可以带 URI（`http://backend/base/`、`http://backend/v1/$1`），按 nginx 口径
//! 做路径改写：URI 以字面量给出时 = `URI + 命中 location 之外的剩余路径`；
//! 含变量时整体按展开结果发送（`$uri` / `$args` / `$is_args` / `$1..$9`）。
//!
//! gRPC 的 `grpc_pass` 同理，scheme 只接受 `grpc://` / `grpcs://`。
//!
//! ## location 匹配
//!
//! `match` 支持 `prefix`（缺省）、`exact`（`= /path`）、`prefix_no_regex`（`^~`）、
//! `regex` / `regex_ci`（`~` / `~*`）、`named`（`@name`，只接受 `error_page` 等
//! 内部跳转）。匹配顺序由 `xorevia-location` 统一实现，与 nginx 一致。
//!
//! ## 已知受控偏差（文档同步）
//!
//! - `proxy_temp_path` / `proxy_max_temp_file_size` / `proxy_temp_file_write_size`
//!   没有对应旋钮（本实现无临时文件落盘），启动期报错；
//! - upstream `zone` 接受并校验语法，但单进程没有共享内存，状态本就是进程级唯一；
//! - gRPC 分组不支持 `ip_hash` / `hash`（没有可配置的哈希键来源），启动期报错；
//!   其它均衡/摘除/`backup`/`down`/`resolver` 与 HTTP 反代同源。

use std::collections::BTreeMap;
use std::path::PathBuf;

use serde::Deserialize;

use crate::config::Humantime;

/// 业务与内建观测路由占用的前缀：反代路由不允许落在这里。
const RESERVED_PREFIX: &str = "/api";

/// nginx 尺寸（`512k` / `10m` / `1g` / 裸字节）。只接受非负整数。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(try_from = "String")]
pub struct ByteSize(pub usize);

impl TryFrom<String> for ByteSize {
    type Error = String;

    fn try_from(raw: String) -> Result<Self, Self::Error> {
        parse_byte_size(&raw)
            .map(ByteSize)
            .ok_or_else(|| format!("invalid size '{raw}': expected e.g. '512k', '10m', '1g'"))
    }
}

/// 解析 nginx 尺寸；语法非法（空串、负数、未知单位、溢出）返回 `None`，不猜。
pub fn parse_byte_size(raw: &str) -> Option<usize> {
    let t = raw.trim().to_ascii_lowercase();
    let (num, mult) = if let Some(n) = t.strip_suffix('k') {
        (n, 1024usize)
    } else if let Some(n) = t.strip_suffix('m') {
        (n, 1024 * 1024)
    } else if let Some(n) = t.strip_suffix('g') {
        (n, 1024 * 1024 * 1024)
    } else {
        (t.as_str(), 1)
    };
    if num.is_empty() || !num.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    num.parse::<usize>().ok()?.checked_mul(mult)
}

/// `location` 匹配方式（TOML 里的 `match` 键）。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LocationMatch {
    /// `location /prefix`
    #[default]
    Prefix,
    /// `location = /path`
    Exact,
    /// `location ^~ /prefix`
    PrefixNoRegex,
    /// `location ~ 正则`
    Regex,
    /// `location ~* 正则`
    RegexCi,
    /// `location @name`
    Named,
}

impl LocationMatch {
    /// 是否是能匹配普通 URI 的 location（`@name` 不参与 URI 匹配）。
    pub fn is_uri(self) -> bool {
        !matches!(self, LocationMatch::Named)
    }
}

/// `proxy_cache_path` / `[proxy.cache]`：一块磁盘缓存。
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ProxyCacheSection {
    /// 缓存目录（必填）。
    pub path: Option<PathBuf>,
    /// `levels=1:2` 目录分级（只接受 `n[:n[:n]]`，每级 1..=2）。
    pub levels: Option<String>,
    /// `inactive=10m`：超过该时长未访问的条目可被清理。
    pub inactive: Option<Humantime>,
    /// `max_size=1g`：磁盘占用上限。
    pub max_size: Option<ByteSize>,
    /// `min_free=…`：磁盘保留空间（低于该值停止写入）。
    pub min_free: Option<ByteSize>,
    /// `keys_zone=name:size`：接受并校验语法；单进程无共享内存，不参与实现。
    pub keys_zone: Option<String>,
    /// `use_temp_path=off`：本实现无临时文件，接受 `off`（`on` 启动期报错）。
    pub use_temp_path: Option<bool>,
}

/// `[proxy]` 或 `[http]`（两者由 serde alias 映射到同一结构）。
#[derive(Clone, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ProxySection {
    /// 节级默认建连超时（nginx `proxy_connect_timeout`）。
    pub connect_timeout: Option<Humantime>,
    /// 节级默认读超时（nginx `proxy_read_timeout`）。
    pub read_timeout: Option<Humantime>,
    /// 节级默认写超时（nginx `proxy_send_timeout`）。
    pub write_timeout: Option<Humantime>,
    /// 节级默认缓冲开关（nginx `proxy_buffering`）。
    pub buffering: Option<bool>,
    /// 节级默认响应体上限（字节）。
    pub max_response_bytes: Option<usize>,
    /// 节级默认版本（`1.0` / `1.1`）。
    pub http_version: Option<String>,
    /// 节级默认 `proxy_set_header`（location 级整组覆盖，口径同 nginx）。
    pub proxy_set_header: BTreeMap<String, String>,
    /// 节级默认上游信任根（`proxy_ssl_trusted_certificate`）。
    pub tls: Option<ProxyTls>,
    /// 节级默认 `proxy_buffer_size`（响应头缓冲区上限，字节）。
    pub proxy_buffer_size: Option<ByteSize>,
    /// 节级默认 `proxy_buffers N SIZE`（只取 SIZE，见模块文档）。
    pub proxy_buffers: Option<String>,
    /// 节级默认 `proxy_busy_buffers_size`（字节）。
    pub proxy_busy_buffers_size: Option<ByteSize>,
    /// `proxy_next_upstream` 节级默认（多指令累加）。
    pub proxy_next_upstream: Vec<String>,
    /// `proxy_next_upstream_tries`。
    pub proxy_next_upstream_tries: Option<u32>,
    /// `proxy_next_upstream_timeout`。
    pub proxy_next_upstream_timeout: Option<Humantime>,
    /// `proxy_redirect`（`off` / `default` / `"from to"`）。
    pub proxy_redirect: Option<String>,
    /// `proxy_cache_path` 的 TOML 形态。
    pub cache: Option<ProxyCacheSection>,
    /// 节级默认缓存开关（nginx `proxy_cache zone|off`）；缺省 = 配了 `cache` 就开。
    pub cache_enabled: Option<bool>,
    /// 节级默认 `proxy_cache_key`。
    pub cache_key: Option<String>,
    /// 节级默认 `proxy_cache_valid`（多指令累加）。
    pub cache_valid: Vec<String>,
    /// 节级默认 `proxy_cache_bypass`。
    pub cache_bypass: Vec<String>,
    /// 节级默认 `proxy_no_cache`。
    pub no_cache: Vec<String>,
    /// 节级默认 `proxy_cache_methods`。
    pub cache_methods: Option<Vec<String>>,
    /// 节级默认 `proxy_cache_min_uses`。
    pub cache_min_uses: Option<u32>,
    /// 节级默认 `proxy_cache_lock`。
    pub cache_lock: Option<bool>,
    /// 节级默认 `proxy_cache_revalidate`。
    pub cache_revalidate: Option<bool>,
    /// `[[proxy.upstream]]` 上游分组。
    #[serde(rename = "upstream")]
    pub upstreams: Vec<ProxyUpstream>,
    /// `[[proxy.route]]` 反代路由。
    #[serde(rename = "route")]
    pub routes: Vec<ProxyRoute>,
}

/// 一个上游分组（nginx `upstream NAME { … }`）。
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ProxyUpstream {
    /// 分组名（route 里的 `http://<name>` 引用它）。
    pub name: String,
    /// `round_robin` / `least_conn` / `ip_hash` / `hash`。
    pub algorithm: Option<String>,
    /// `hash` 的键（`$remote_addr` / `$uri` / `$http_<name>`）。
    pub hash_key: Option<String>,
    /// 全组统一的最大并发（`max_conns`；0 = 不限）。
    pub max_conns: Option<u32>,
    /// 全组统一的连续失败阈值（受控偏差：nginx 为逐台）。
    pub max_fails: Option<u32>,
    /// 全组统一的摘除冷却（组级缺省；逐台可覆盖）。
    pub fail_timeout: Option<Humantime>,
    /// `keepalive N`：连接池里**每个上游地址**最多缓存的空闲连接数。
    pub keepalive: Option<u32>,
    /// `keepalive_timeout T`：空闲连接在池里的最长存活时间。
    pub keepalive_timeout: Option<Humantime>,
    /// `keepalive_requests N`：单条连接承载的请求数上限（达到即关闭，不再复用）。
    pub keepalive_requests: Option<u32>,
    /// `zone NAME SIZE`：接受并校验语法；单进程无共享内存，状态本就是进程级唯一。
    pub zone: Option<String>,
    /// nginx `resolver`：显式 DNS 服务器（`ip[:port]`，空格分隔；缺省端口 53）。
    /// 缺省 = 拨号时走系统解析器。
    pub resolver: Option<String>,
    /// `resolver_timeout`：单次 DNS 查询时长（缺省 5s，与 nginx 一致）。
    pub resolver_timeout: Option<Humantime>,
    /// `[[proxy.upstream.server]]`。
    #[serde(rename = "server")]
    pub servers: Vec<ProxyServer>,
}

/// 上游分组里的一台（nginx `server host:port …;`）。
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ProxyServer {
    /// `host:port`（IPv6 写 `[::1]:9000`）；不带 scheme。
    pub address: String,
    /// 权重（≥1；省略 = 1）。
    pub weight: Option<u32>,
    /// nginx `backup`：主组全不可用时才启用。
    pub backup: Option<bool>,
    /// nginx `down`：永久停用。
    pub down: Option<bool>,
    /// 逐台 `max_conns`（0 = 不限；缺省回落组级）。
    pub max_conns: Option<u32>,
    /// 逐台 `max_fails`（缺省回落组级）。
    pub max_fails: Option<u32>,
    /// 逐台 `fail_timeout`（缺省回落组级）。
    pub fail_timeout: Option<Humantime>,
}

/// 一条反代路由（nginx `location /prefix { proxy_pass …; }`）。
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ProxyRoute {
    /// 匹配模式（`prefix` / `exact` / `prefix_no_regex` / `regex` / `regex_ci` / `named`）。
    pub location: String,
    /// location 匹配方式（nginx `= ` / `^~ ` / `~ ` / `~* ` / `@name`）。
    #[serde(rename = "match")]
    pub matcher: LocationMatch,
    /// HTTP 反代目标。
    pub proxy_pass: Option<String>,
    /// gRPC 反代目标。
    pub grpc_pass: Option<String>,
    /// 覆盖节级默认的 `proxy_set_header`（非空即整组覆盖）。
    pub proxy_set_header: BTreeMap<String, String>,
    pub connect_timeout: Option<Humantime>,
    pub read_timeout: Option<Humantime>,
    pub write_timeout: Option<Humantime>,
    pub buffering: Option<bool>,
    pub max_response_bytes: Option<usize>,
    /// 仅 gRPC：请求体上限。
    pub max_request_body_bytes: Option<usize>,
    pub http_version: Option<String>,
    /// 上游信任根（https / grpcs 必填）。
    pub tls: Option<ProxyTls>,
    /// `proxy_buffer_size`：响应头缓冲区上限（字节）。
    pub proxy_buffer_size: Option<ByteSize>,
    /// `proxy_buffers N SIZE`：只取 SIZE（N 无对应池化，见模块文档）。
    pub proxy_buffers: Option<String>,
    /// `proxy_busy_buffers_size`：字节；与 `proxy_buffers` 同时出现时优先。
    pub proxy_busy_buffers_size: Option<ByteSize>,
    /// `proxy_next_upstream`（多指令累加）。
    pub proxy_next_upstream: Vec<String>,
    pub proxy_next_upstream_tries: Option<u32>,
    pub proxy_next_upstream_timeout: Option<Humantime>,
    /// `proxy_redirect`（`off` / `default` / `"from to"`）。
    pub proxy_redirect: Option<String>,
    /// `proxy_cache on|off`（缺省 = `[proxy.cache]` 存在时默认开启）。
    pub cache: Option<bool>,
    /// `proxy_cache_key`。
    pub cache_key: Option<String>,
    /// `proxy_cache_valid`（多指令累加，形如 `"200 302 10m"`）。
    pub cache_valid: Vec<String>,
    /// `proxy_cache_bypass`（变量非空即绕过）。
    pub cache_bypass: Vec<String>,
    /// `proxy_no_cache`（变量非空即不缓存）。
    pub no_cache: Vec<String>,
    /// `proxy_cache_methods`（`GET HEAD POST`）。
    pub cache_methods: Option<Vec<String>>,
    /// `proxy_cache_min_uses`。
    pub cache_min_uses: Option<u32>,
    /// `proxy_cache_lock`。
    pub cache_lock: Option<bool>,
    /// `proxy_cache_revalidate`。
    pub cache_revalidate: Option<bool>,
    /// `proxy_cache_purge`：`PURGE` 请求命中该条件（变量非空）时删除本键条目。
    pub cache_purge: Option<String>,
    /// nginx `slice <size>`：切片级缓存的每片字节数（如 `"1m"` / `"512k"`）。
    /// 只对可缓存的 GET/HEAD 单段 Range（或 `slice_start_arg`）生效；非法值在
    /// 构造 `ProxyCache` 时返回 Err，绝不静默忽略（见 `cache_layer`）。
    #[serde(default)]
    pub slice: Option<String>,
    /// `slice_start_arg <name>`：无 `Range` 头时把 `?<name>=N` 当作 Range 起点。
    /// 空名或含 `=` / `&` / `?` / `#` 在启动期报错。
    #[serde(default)]
    pub slice_start_arg: Option<String>,
    /// location 级 `rewrite` / `return` / `set` / `break` / `if` 指令链
    /// （在命中该 location 之后、进入反代之前执行）。
    #[cfg(all(feature = "rewrite", any(feature = "proxy", feature = "grpc")))]
    #[serde(skip)]
    pub rewrites: Option<std::sync::Arc<dyn xorevia::location::PreDispatch>>,
}

impl Default for ProxyRoute {
    fn default() -> Self {
        ProxyRoute {
            location: "/".to_string(),
            matcher: LocationMatch::Prefix,
            proxy_pass: None,
            grpc_pass: None,
            proxy_set_header: BTreeMap::new(),
            connect_timeout: None,
            read_timeout: None,
            write_timeout: None,
            buffering: None,
            max_response_bytes: None,
            max_request_body_bytes: None,
            http_version: None,
            tls: None,
            proxy_buffer_size: None,
            proxy_buffers: None,
            proxy_busy_buffers_size: None,
            proxy_next_upstream: Vec::new(),
            proxy_next_upstream_tries: None,
            proxy_next_upstream_timeout: None,
            proxy_redirect: None,
            cache: None,
            cache_key: None,
            cache_valid: Vec::new(),
            cache_bypass: Vec::new(),
            no_cache: Vec::new(),
            cache_methods: None,
            cache_min_uses: None,
            cache_lock: None,
            cache_revalidate: None,
            cache_purge: None,
            slice: None,
            slice_start_arg: None,
            #[cfg(all(feature = "rewrite", any(feature = "proxy", feature = "grpc")))]
            rewrites: None,
        }
    }
}

/// 上游 TLS 信任配置（只支持显式信任根：本实现恒校验证书链与主机名）。
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ProxyTls {
    /// PEM 根证书路径。
    pub trust_root: PathBuf,
}

/// 路由目标解析结果。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PassTarget {
    pub scheme: String,
    /// 分组名或 `host:port`。
    pub host: String,
    /// `proxy_pass` 的 URI 部分（不带前导 `/` 以外的语义处理，原样使用）。
    pub uri: Option<String>,
}

/// `Debug` 只保留 header 名：Authorization、Cookie、API key 等值可能都是凭据。
struct RedactedHeaders<'a>(&'a BTreeMap<String, String>);

impl std::fmt::Debug for RedactedHeaders<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_map()
            .entries(self.0.keys().map(|name| (name, "<redacted>")))
            .finish()
    }
}

impl std::fmt::Debug for ProxySection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProxySection")
            .field("connect_timeout", &self.connect_timeout)
            .field("read_timeout", &self.read_timeout)
            .field("write_timeout", &self.write_timeout)
            .field("buffering", &self.buffering)
            .field("max_response_bytes", &self.max_response_bytes)
            .field("http_version", &self.http_version)
            .field("proxy_set_header", &RedactedHeaders(&self.proxy_set_header))
            .field("tls", &self.tls)
            .field("proxy_buffer_size", &self.proxy_buffer_size)
            .field("proxy_buffers", &self.proxy_buffers)
            .field("proxy_busy_buffers_size", &self.proxy_busy_buffers_size)
            .field("proxy_next_upstream", &self.proxy_next_upstream)
            .field("proxy_next_upstream_tries", &self.proxy_next_upstream_tries)
            .field(
                "proxy_next_upstream_timeout",
                &self.proxy_next_upstream_timeout,
            )
            .field("proxy_redirect", &self.proxy_redirect)
            .field("cache", &self.cache)
            .field("cache_enabled", &self.cache_enabled)
            .field("cache_key", &self.cache_key)
            .field("cache_valid", &self.cache_valid)
            .field("cache_bypass", &self.cache_bypass)
            .field("no_cache", &self.no_cache)
            .field("cache_methods", &self.cache_methods)
            .field("cache_min_uses", &self.cache_min_uses)
            .field("cache_lock", &self.cache_lock)
            .field("cache_revalidate", &self.cache_revalidate)
            .field("upstreams", &self.upstreams)
            .field("routes", &self.routes)
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for ProxyRoute {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut binding = f.debug_struct("ProxyRoute");
        let debug = binding
            .field("location", &self.location)
            .field("matcher", &self.matcher)
            .field(
                "proxy_pass",
                &self.proxy_pass.as_deref().map(redact_pass_label),
            )
            .field(
                "grpc_pass",
                &self.grpc_pass.as_deref().map(redact_pass_label),
            )
            .field("proxy_set_header", &RedactedHeaders(&self.proxy_set_header))
            .field("connect_timeout", &self.connect_timeout)
            .field("read_timeout", &self.read_timeout)
            .field("write_timeout", &self.write_timeout)
            .field("buffering", &self.buffering)
            .field("max_response_bytes", &self.max_response_bytes)
            .field("max_request_body_bytes", &self.max_request_body_bytes)
            .field("http_version", &self.http_version)
            .field("tls", &self.tls)
            .field("proxy_buffer_size", &self.proxy_buffer_size)
            .field("proxy_buffers", &self.proxy_buffers)
            .field("proxy_busy_buffers_size", &self.proxy_busy_buffers_size)
            .field("proxy_next_upstream", &self.proxy_next_upstream)
            .field("proxy_next_upstream_tries", &self.proxy_next_upstream_tries)
            .field(
                "proxy_next_upstream_timeout",
                &self.proxy_next_upstream_timeout,
            )
            .field("proxy_redirect", &self.proxy_redirect)
            .field("cache", &self.cache)
            .field("cache_key", &self.cache_key)
            .field("cache_valid", &self.cache_valid)
            .field("cache_bypass", &self.cache_bypass)
            .field("no_cache", &self.no_cache)
            .field("cache_methods", &self.cache_methods)
            .field("cache_min_uses", &self.cache_min_uses)
            .field("cache_lock", &self.cache_lock)
            .field("cache_revalidate", &self.cache_revalidate)
            .field("cache_purge", &self.cache_purge)
            .field("slice", &self.slice)
            .field("slice_start_arg", &self.slice_start_arg);
        #[cfg(all(feature = "rewrite", any(feature = "proxy", feature = "grpc")))]
        let debug = debug.field("rewrites", &self.rewrites);
        debug.finish_non_exhaustive()
    }
}

impl ProxySection {
    /// 纯结构校验（不依赖 feature，`--check` 与测试都能走到）。
    pub fn validate(&self) -> Result<(), String> {
        for (field, value) in [
            ("connect_timeout", self.connect_timeout),
            ("read_timeout", self.read_timeout),
            ("write_timeout", self.write_timeout),
        ] {
            if let Some(d) = value
                && d.0.is_zero()
            {
                return Err(format!("{field} = 0 is not a valid timeout"));
            }
        }
        if let Some(n) = self.max_response_bytes
            && n == 0
        {
            return Err("max_response_bytes = 0 拒绝所有响应；请给它一个正数上限".into());
        }
        check_headers(&self.proxy_set_header, "proxy_set_header")?;
        if let Some(t) = &self.tls {
            check_trust_root(t, "proxy.tls")?;
        }
        if let Some(v) = self.http_version.as_deref() {
            check_http_version(v, "http_version")?;
        }
        check_byte_size("proxy_buffer_size", self.proxy_buffer_size)?;
        check_byte_size("proxy_busy_buffers_size", self.proxy_busy_buffers_size)?;
        if let Some(raw) = &self.proxy_buffers {
            parse_buffers(raw, "proxy_buffers")?;
        }
        check_next_upstream(&self.proxy_next_upstream, "proxy_next_upstream")?;
        check_redirect(self.proxy_redirect.as_deref(), "proxy_redirect")?;
        if let Some(c) = &self.cache {
            c.validate()?;
        }
        if let Some(key) = &self.cache_key {
            check_plain_variables(key, "proxy_cache_key")?;
        }
        for valid in &self.cache_valid {
            check_cache_valid(valid)?;
        }
        for rule in self.cache_bypass.iter().chain(self.no_cache.iter()) {
            check_cache_rule(rule)?;
        }
        if let Some(methods) = &self.cache_methods {
            check_cache_methods(methods)?;
        }

        let mut names = Vec::new();
        for up in &self.upstreams {
            up.validate()?;
            if names.contains(&up.name) {
                return Err(format!("upstream 名称 {:?} 重复", up.name));
            }
            names.push(up.name.clone());
        }

        let mut locations: Vec<(LocationMatch, String)> = Vec::new();
        for route in &self.routes {
            route.validate(&self.upstreams)?;
            let key = (route.matcher, route.location.clone());
            if locations.contains(&key) {
                return Err(format!(
                    "route location {:?}（match = {:?}）重复",
                    route.location, route.matcher
                ));
            }
            // `/api` 保留前缀只对能匹配到它的 URI location 有意义；
            // `@name` 不参与 URI 匹配，不受该规则约束。
            if route.matcher.is_uri()
                && (route.location == RESERVED_PREFIX
                    || route.location.starts_with("/api/")
                    || route.location.starts_with("^/api/"))
            {
                return Err(format!(
                    "route location {:?} 落在保留前缀 {RESERVED_PREFIX} 下（业务与观测端点占用）",
                    route.location
                ));
            }
            locations.push(key);
        }
        Ok(())
    }
}

impl ProxyCacheSection {
    fn validate(&self) -> Result<(), String> {
        if self.path.is_none() {
            return Err("proxy.cache 缺少 path（nginx proxy_cache_path 的第一个参数）".into());
        }
        if let Some(levels) = &self.levels
            && !levels.split(':').all(|p| matches!(p, "1" | "2"))
        {
            return Err(format!(
                "proxy.cache.levels = {levels:?} 非法：只接受 1:2 / 1 / 2:1 这类 1~2 的层级"
            ));
        }
        if let Some(keys) = &self.keys_zone {
            // 语法对齐 `name:size`；单进程无共享内存，size 只做合法性校验。
            let (name, size) = keys
                .split_once(':')
                .ok_or_else(|| format!("proxy.cache.keys_zone = {keys:?} 缺少 size"))?;
            if name.is_empty() || parse_byte_size(size).is_none() {
                return Err(format!(
                    "proxy.cache.keys_zone = {keys:?} 非法：期望 name:size（size 如 8m）"
                ));
            }
        }
        if self.use_temp_path == Some(true) {
            return Err(
                "proxy.cache.use_temp_path = true 无对应实现（本实现不落临时文件，请写 false）"
                    .into(),
            );
        }
        Ok(())
    }
}

fn check_byte_size(field: &str, value: Option<ByteSize>) -> Result<(), String> {
    if let Some(ByteSize(0)) = value {
        return Err(format!("{field} = 0 非法（缓冲区不能为 0）"));
    }
    Ok(())
}

/// 解析 `proxy_buffers N SIZE` 的 SIZE 部分。
pub fn parse_buffers(raw: &str, context: &str) -> Result<usize, String> {
    let mut parts = raw.split_whitespace();
    let count = parts
        .next()
        .ok_or_else(|| format!("{context} = {raw:?} 缺少 buffer 数量"))?;
    if !count.bytes().all(|b| b.is_ascii_digit()) || count.parse::<u32>().is_err() {
        return Err(format!("{context} = {raw:?} 的 buffer 数量不是正整数"));
    }
    let size = parts
        .next()
        .ok_or_else(|| format!("{context} = {raw:?} 缺少 buffer 尺寸"))?;
    if parts.next().is_some() {
        return Err(format!(
            "{context} = {raw:?} 参数过多：只接受 `N SIZE` 两个参数"
        ));
    }
    parse_byte_size(size)
        .filter(|n| *n > 0)
        .ok_or_else(|| format!("{context} = {raw:?} 的 buffer 尺寸非法（如 4k / 8k）"))
}

/// `proxy_next_upstream` 的 token 合法性（映射到 `xorevia-proxy` 的 `NextUpstream`）。
fn check_next_upstream(tokens: &[String], context: &str) -> Result<(), String> {
    for token in tokens {
        let ok = matches!(
            token.as_str(),
            "error"
                | "timeout"
                | "http_500"
                | "http_502"
                | "http_503"
                | "http_504"
                | "http_403"
                | "http_404"
                | "http_429"
                | "non_idempotent"
                | "off"
        );
        if !ok {
            return Err(format!(
                "{context} token {token:?} 无对应旋钮（只接受 error/timeout/http_500/http_502/http_503/http_504/http_403/http_404/http_429/non_idempotent/off；invalid_header/updating 产生不了对应失败类型）"
            ));
        }
    }
    Ok(())
}

/// `proxy_redirect`：`off` / `default` / `from to`。
fn check_redirect(value: Option<&str>, context: &str) -> Result<(), String> {
    let Some(raw) = value else {
        return Ok(());
    };
    let t = raw.trim();
    if t.eq_ignore_ascii_case("off") || t.eq_ignore_ascii_case("default") {
        return Ok(());
    }
    let parts: Vec<&str> = t.split_whitespace().collect();
    if parts.len() != 2 {
        return Err(format!(
            "{context} = {raw:?} 非法：只接受 off / default / `from to` 两个参数"
        ));
    }
    Ok(())
}

/// 扫出字符串里的 `$name`（nginx 变量语法，按最长标识符切分）。
fn collect_variables(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = raw;
    while let Some(i) = rest.find('$') {
        let after = &rest[i + 1..];
        let end = after
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .unwrap_or(after.len());
        if end > 0 {
            out.push(after[..end].to_string());
            rest = &after[end..];
        } else {
            rest = after;
        }
    }
    out
}

/// `proxy_cache_key` 等模板里允许的变量（缓存层有内置实现）。
fn check_plain_variables(raw: &str, context: &str) -> Result<(), String> {
    for name in collect_variables(raw) {
        let ok = matches!(
            name.as_str(),
            "scheme" | "host" | "request_method" | "request_uri" | "uri" | "query_string" | "args"
        ) || name.starts_with("http_")
            || name.starts_with("arg_")
            || name.starts_with("cookie_");
        if !ok {
            return Err(format!(
                "{context} 变量 ${name} 无对应旋钮（只接受 $scheme/$host/$request_method/$request_uri/$uri/$query_string/$args/$http_*/$arg_*/$cookie_*）"
            ));
        }
    }
    Ok(())
}

/// `proxy_cache_methods` 只接受缓存层真正会处理的三种方法。
fn check_cache_methods(methods: &[String]) -> Result<(), String> {
    for m in methods {
        if !matches!(m.as_str(), "GET" | "HEAD" | "POST") {
            return Err(format!(
                "proxy_cache_methods 只接受 GET / HEAD / POST，收到 {m:?}"
            ));
        }
    }
    Ok(())
}

/// `proxy_cache_bypass` / `proxy_no_cache`：只支持 `$cookie_<name>` 与 `$http_<name>`
/// 的"非空"判定（缓存层的 `CacheRule` 口径）。
fn check_cache_rule(raw: &str) -> Result<(), String> {
    let names = collect_variables(raw);
    if names.len() != 1 {
        return Err(format!(
            "proxy_cache_bypass/no_cache = {raw:?} 只支持单个变量（$cookie_<name> 或 $http_<name>）"
        ));
    }
    let name = &names[0];
    if !(name.starts_with("cookie_") || name.starts_with("http_")) {
        return Err(format!(
            "proxy_cache_bypass/no_cache 变量 ${name} 无对应旋钮：只接受 $cookie_<name> / $http_<name>"
        ));
    }
    Ok(())
}

/// `proxy_cache_valid [code…] time`。
fn check_cache_valid(raw: &str) -> Result<(), String> {
    let parts: Vec<&str> = raw.split_whitespace().collect();
    if parts.len() < 2 {
        return Err(format!(
            "proxy_cache_valid = {raw:?} 非法：期望 `[状态码…] 时长`（如 `200 302 10m`）"
        ));
    }
    let (codes, time) = parts.split_at(parts.len() - 1);
    for code in codes {
        let ok = *code == "any"
            || code
                .parse::<u16>()
                .map(|n| (100..=599).contains(&n))
                .unwrap_or(false);
        if !ok {
            return Err(format!(
                "proxy_cache_valid = {raw:?} 的状态码 {code:?} 非法（100..=599 或 any）"
            ));
        }
    }
    Humantime::try_from(time[0].to_string())
        .map_err(|e| format!("proxy_cache_valid = {raw:?} 的时长非法: {e}"))?;
    Ok(())
}

/// `proxy_pass` 的 URI 部分允许的变量：`$uri` / `$args` / `$is_args` / `$1..$9`。
fn check_pass_uri(uri: &str, context: &str) -> Result<(), String> {
    for name in collect_variables(uri) {
        let ok = matches!(name.as_str(), "uri" | "args" | "is_args")
            || (name.len() == 1 && name.as_bytes()[0].is_ascii_digit());
        if !ok {
            return Err(format!(
                "{context} 的 URI 变量 ${name} 无对应旋钮（只接受 $uri / $args / $is_args / $1..$9）"
            ));
        }
    }
    Ok(())
}

fn check_headers(headers: &BTreeMap<String, String>, context: &str) -> Result<(), String> {
    for (name, value) in headers {
        if name.trim().is_empty()
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(format!("{context} 头名 {name:?} 不是合法的 HTTP token"));
        }
        if value.chars().any(|c| c == '\r' || c == '\n' || c == '\0') {
            return Err(format!(
                "{context}[{name:?}] 含 CR/LF/NUL（头注入），已拒绝"
            ));
        }
        if name.eq_ignore_ascii_case("host") {
            // Host 只能表达三种语义：保留客户端 Host、用上游 Host、或明确拒绝。
            let v = value.trim();
            if !(v.eq_ignore_ascii_case("$host")
                || v.eq_ignore_ascii_case("$http_host")
                || v.eq_ignore_ascii_case("$proxy_host"))
            {
                return Err(format!(
                    "{context} Host = {value:?} 无对应旋钮；只接受 $host / $http_host / $proxy_host"
                ));
            }
        }
    }
    Ok(())
}

impl ProxySection {
    /// 节级/路由级超时按字段回落（nginx 的逐项继承口径）。
    pub fn connect_timeout_of(&self, route: &ProxyRoute) -> Option<Humantime> {
        route.connect_timeout.or(self.connect_timeout)
    }

    pub fn read_timeout_of(&self, route: &ProxyRoute) -> Option<Humantime> {
        route.read_timeout.or(self.read_timeout)
    }

    pub fn write_timeout_of(&self, route: &ProxyRoute) -> Option<Humantime> {
        route.write_timeout.or(self.write_timeout)
    }

    pub fn buffering_of(&self, route: &ProxyRoute) -> Option<bool> {
        route.buffering.or(self.buffering)
    }

    pub fn max_response_bytes_of(&self, route: &ProxyRoute) -> Option<usize> {
        route.max_response_bytes.or(self.max_response_bytes)
    }

    pub fn http_version_of<'a>(&'a self, route: &'a ProxyRoute) -> Option<&'a str> {
        route
            .http_version
            .as_deref()
            .or(self.http_version.as_deref())
    }

    pub fn tls_of<'a>(&'a self, route: &'a ProxyRoute) -> Option<&'a ProxyTls> {
        route.tls.as_ref().or(self.tls.as_ref())
    }

    /// `proxy_set_header` 合并：location 级非空即整组覆盖（nginx 口径）。
    pub fn headers_of<'a>(&'a self, route: &'a ProxyRoute) -> &'a BTreeMap<String, String> {
        if route.proxy_set_header.is_empty() {
            &self.proxy_set_header
        } else {
            &route.proxy_set_header
        }
    }
}

impl ProxyUpstream {
    fn validate(&self) -> Result<(), String> {
        if self.name.trim().is_empty() {
            return Err("upstream.name 不能为空".into());
        }
        if !self
            .name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(format!(
                "upstream.name {:?} 只允许字母、数字、- 和 _",
                self.name
            ));
        }
        let algorithm = self.algorithm.as_deref().unwrap_or("round_robin");
        match algorithm {
            "round_robin" | "least_conn" | "ip_hash" | "hash" => {}
            other => {
                return Err(format!(
                    "upstream[{}].algorithm = {other:?} 不支持：只接受 round_robin / least_conn / ip_hash / hash",
                    self.name
                ));
            }
        }
        if algorithm == "hash" {
            let key = self
                .hash_key
                .as_deref()
                .ok_or_else(|| format!("upstream[{}] 用 hash 算法但缺少 hash_key", self.name))?;
            validate_hash_key(key)?;
        } else if self.hash_key.is_some() {
            return Err(format!(
                "upstream[{}].hash_key 只在 algorithm = \"hash\" 时生效（显式拒绝，避免假开关）",
                self.name
            ));
        }
        if self.servers.is_empty() {
            return Err(format!("upstream[{}] 至少需要一台 server", self.name));
        }
        if let Some(raw) = &self.resolver {
            let tokens: Vec<&str> = raw.split_whitespace().collect();
            if tokens.is_empty() {
                return Err(format!("upstream[{}].resolver 不能为空", self.name));
            }
            for token in tokens {
                parse_resolver_addr(token)
                    .map_err(|e| format!("upstream[{}].resolver = {raw:?}: {e}", self.name))?;
            }
        }
        if self.resolver_timeout.is_some() && self.resolver.is_none() {
            return Err(format!(
                "upstream[{}].resolver_timeout 只在配了 resolver 时生效（显式拒绝假开关）",
                self.name
            ));
        }
        if let Some(0) = self.keepalive {
            return Err(format!(
                "upstream[{}].keepalive = 0 非法（写正数表示每台上游的空闲连接上限）",
                self.name
            ));
        }
        if let Some(0) = self.keepalive_requests {
            return Err(format!(
                "upstream[{}].keepalive_requests = 0 非法（写正数表示单连接承载的请求数上限）",
                self.name
            ));
        }
        if let Some(zone) = &self.zone {
            // 语法对齐 nginx `zone name [size];`；单进程无共享内存，size 只做合法性校验。
            let mut parts = zone.split_whitespace();
            let name = parts.next().unwrap_or_default();
            if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
                return Err(format!(
                    "upstream[{}].zone = {zone:?} 非法：期望 `name [size]`",
                    self.name
                ));
            }
            if let Some(size) = parts.next()
                && parse_byte_size(size).is_none()
            {
                return Err(format!(
                    "upstream[{}].zone = {zone:?} 的 size 非法（如 64k / 1m）",
                    self.name
                ));
            }
            if parts.next().is_some() {
                return Err(format!(
                    "upstream[{}].zone = {zone:?} 参数过多：期望 `name [size]`",
                    self.name
                ));
            }
        }
        let mut addresses = Vec::new();
        for server in &self.servers {
            check_address(&server.address, &format!("upstream[{}].server", self.name))?;
            if let Some(0) = server.max_fails {
                return Err(format!(
                    "upstream[{}].server[{}].max_fails = 0 无对应旋钮（0 在 nginx 里表示不摘除，本实现必须给正数）",
                    self.name, server.address
                ));
            }
            if let Some(t) = server.fail_timeout
                && t.0.is_zero()
            {
                return Err(format!(
                    "upstream[{}].server[{}].fail_timeout = 0 非法",
                    self.name, server.address
                ));
            }
            if addresses.contains(&server.address) {
                return Err(format!(
                    "upstream[{}] 的 server 地址 {:?} 重复",
                    self.name, server.address
                ));
            }
            addresses.push(server.address.clone());
            if server.weight == Some(0) {
                return Err(format!(
                    "upstream[{}].server[{}].weight = 0 非法（权重至少为 1）",
                    self.name, server.address
                ));
            }
        }
        Ok(())
    }
}

impl ProxyRoute {
    fn validate(&self, upstreams: &[ProxyUpstream]) -> Result<(), String> {
        match self.matcher {
            LocationMatch::Named => {
                if !self.location.starts_with('@') || self.location.len() < 2 {
                    return Err(format!(
                        "route.location {:?}（match = named）必须写成 @name",
                        self.location
                    ));
                }
            }
            _ => {
                if !self.location.starts_with('/') {
                    return Err(format!("route.location {:?} 必须以 / 开头", self.location));
                }
            }
        }
        if self.location.contains('?') || self.location.chars().any(char::is_whitespace) {
            return Err(format!(
                "route.location {:?} 含空白或查询串，不是合法匹配模式",
                self.location
            ));
        }
        if matches!(self.matcher, LocationMatch::Regex | LocationMatch::RegexCi) {
            // 正则的编译期校验在装配阶段（依赖 xorevia-location）；这里只做空值检查。
            if self.location.is_empty() {
                return Err("route.location（match = regex）不能为空".into());
            }
        }
        check_byte_size("proxy_buffer_size", self.proxy_buffer_size)?;
        check_byte_size("proxy_busy_buffers_size", self.proxy_busy_buffers_size)?;
        if let Some(raw) = &self.proxy_buffers {
            parse_buffers(raw, "proxy_buffers")?;
        }
        check_next_upstream(&self.proxy_next_upstream, "proxy_next_upstream")?;
        check_redirect(self.proxy_redirect.as_deref(), "proxy_redirect")?;
        if let Some(methods) = &self.cache_methods {
            check_cache_methods(methods)?;
        }
        if let Some(key) = &self.cache_key {
            check_plain_variables(key, "proxy_cache_key")?;
        }
        for rule in self.cache_bypass.iter().chain(self.no_cache.iter()) {
            check_cache_rule(rule)?;
        }
        for valid in &self.cache_valid {
            check_cache_valid(valid)?;
        }
        match (&self.proxy_pass, &self.grpc_pass) {
            (Some(_), Some(_)) => {
                return Err(format!(
                    "route {} 同时写了 proxy_pass 与 grpc_pass；只能二选一",
                    self.location
                ));
            }
            (None, None) => {
                return Err(format!(
                    "route {} 缺少 proxy_pass 或 grpc_pass",
                    self.location
                ));
            }
            _ => {}
        }
        if let Some(raw) = &self.proxy_pass {
            let t = parse_pass(raw, "proxy_pass")?;
            if !matches!(t.scheme.as_str(), "http" | "https") {
                return Err(format!(
                    "proxy_pass = {raw:?} 的 scheme 必须是 http:// 或 https://"
                ));
            }
            resolve_target(&t, upstreams)?;
            if self.max_request_body_bytes.is_some() {
                return Err("max_request_body_bytes 只对 grpc_pass 生效".into());
            }
            if self.tls.is_some() && t.scheme == "http" {
                return Err(format!(
                    "route {} 是明文 http 上游，不能配 [proxy.route.tls]（显式拒绝假开关）",
                    self.location
                ));
            }
            if t.scheme == "https" && self.tls.is_none() {
                return Err(format!(
                    "route {} 的 https 上游必须给 [proxy.route.tls] trust_root（本实现恒校验，没有跳过校验开关）",
                    self.location
                ));
            }
        }
        if let Some(raw) = &self.grpc_pass {
            let t = parse_pass(raw, "grpc_pass")?;
            if !matches!(t.scheme.as_str(), "grpc" | "grpcs") {
                return Err(format!(
                    "grpc_pass = {raw:?} 的 scheme 必须是 grpc:// 或 grpcs://"
                ));
            }
            resolve_target(&t, upstreams)?;
            if t.scheme == "grpc" && self.tls.is_some() {
                return Err(format!(
                    "route {} 是明文 grpc 上游，不能配 [proxy.route.tls]",
                    self.location
                ));
            }
            if t.scheme == "grpcs" && self.tls.is_none() {
                return Err(format!(
                    "route {} 的 grpcs 上游必须给 [proxy.route.tls] trust_root",
                    self.location
                ));
            }
            if self.buffering == Some(false) {
                return Err(format!(
                    "route {} 的 gRPC 响应始终整段缓冲（`proxy_buffering off` 无对应旋钮）",
                    self.location
                ));
            }
        }
        check_headers(&self.proxy_set_header, "proxy_set_header")?;
        for (field, value) in [
            ("connect_timeout", self.connect_timeout),
            ("read_timeout", self.read_timeout),
            ("write_timeout", self.write_timeout),
        ] {
            if let Some(d) = value
                && d.0.is_zero()
            {
                return Err(format!("route {}: {field} = 0 非法", self.location));
            }
        }
        if let Some(t) = &self.tls {
            check_trust_root(t, &format!("route {}", self.location))?;
        }
        if let Some(v) = self.http_version.as_deref() {
            check_http_version(v, &format!("route {}", self.location))?;
        }
        // slice / slice_start_arg：纯语法校验，与 `ProxyCache` 的构造期校验同口径。
        // 放在这里（不依赖 proxy-cache feature）让 `--check` 与单测都能拦住非法值；
        // `cache_layer` 里再调一次 builder，作为"绝不在运行期静默忽略"的兜底。
        if let Some(raw) = &self.slice
            && !matches!(parse_byte_size(raw), Some(n) if n > 0)
        {
            return Err(format!(
                "route {} 的 slice = {raw:?} 非法（期望 1m / 512k / 正数字节）",
                self.location
            ));
        }
        if let Some(name) = &self.slice_start_arg {
            let t = name.trim();
            if t.is_empty() || t.chars().any(|c| matches!(c, '=' | '&' | '?' | '#')) {
                return Err(format!(
                    "route {} 的 slice_start_arg = {name:?} 非法（不能为空或含 = & ? #）",
                    self.location
                ));
            }
        }
        Ok(())
    }
}

fn check_trust_root(t: &ProxyTls, context: &str) -> Result<(), String> {
    if t.trust_root.as_os_str().is_empty() {
        return Err(format!("{context}: trust_root 不能为空"));
    }
    Ok(())
}

fn check_http_version(raw: &str, context: &str) -> Result<(), String> {
    if !matches!(raw, "1.0" | "1.1") {
        return Err(format!(
            "{context}: http_version = {raw:?} 只接受 \"1.0\" 或 \"1.1\""
        ));
    }
    Ok(())
}

fn validate_hash_key(raw: &str) -> Result<(), String> {
    if raw.is_empty()
        || raw.chars().any(char::is_whitespace)
        || raw.contains('\r')
        || raw.contains('\n')
    {
        return Err(format!("hash_key {raw:?} 不是合法的变量名"));
    }
    if !matches!(raw, "$remote_addr" | "$binary_remote_addr" | "$uri") && !raw.starts_with("$http_")
    {
        return Err(format!(
            "hash_key {raw:?} 无对应旋钮：只接受 $remote_addr / $binary_remote_addr / $uri / $http_<name>"
        ));
    }
    Ok(())
}

/// nginx 变量 → `HashKey`（只映射有精确对应关系的三种）。
#[cfg(feature = "proxy")]
pub fn map_hash_key(raw: &str) -> Result<xorevia::proxy::HashKey, String> {
    validate_hash_key(raw)?;
    match raw {
        "$remote_addr" | "$binary_remote_addr" => Ok(xorevia::proxy::HashKey::ClientIp),
        "$uri" => Ok(xorevia::proxy::HashKey::Uri),
        other => {
            let name = other[6..].replace('_', "-");
            Ok(xorevia::proxy::HashKey::Header(name))
        }
    }
}

/// `resolver` 的单个地址（只接受 IP；DNS 服务器自己不能用域名解析）。
fn parse_resolver_addr(raw: &str) -> Result<std::net::SocketAddr, String> {
    use std::net::{IpAddr, SocketAddr};
    let (host, port) = if let Some(rest) = raw.strip_prefix('[') {
        let (host, tail) = rest
            .split_once(']')
            .ok_or_else(|| format!("{raw:?} 缺少 IPv6 的右方括号"))?;
        let port = match tail.strip_prefix(':') {
            Some(p) => p
                .parse::<u16>()
                .map_err(|_| format!("{raw:?} 的端口不是合法数字"))?,
            None => 53,
        };
        (host, port)
    } else if let Some((host, port)) = raw.rsplit_once(':') {
        if host.contains(':') {
            return Err(format!("{raw:?} 是 IPv6 地址时请写成 [addr]:port"));
        }
        (
            host,
            port.parse::<u16>()
                .map_err(|_| format!("{raw:?} 的端口不是合法数字"))?,
        )
    } else {
        (raw, 53)
    };
    let ip: IpAddr = host.parse().map_err(|_| {
        format!("{raw:?} 不是 IP 地址（resolver 只接受 IP，不能再用域名解析 DNS 服务器）")
    })?;
    Ok(SocketAddr::new(ip, port))
}

/// 地址必须是裸 `host:port`（不带 scheme、路径、查询）。
fn check_address(raw: &str, context: &str) -> Result<(), String> {
    let addr = raw.trim();
    if addr.is_empty()
        || addr.chars().any(char::is_whitespace)
        || addr.contains('/')
        || addr.contains('?')
        || addr.contains('#')
        || addr.contains('@')
    {
        return Err(format!(
            "{context} 地址 {raw:?} 必须是裸 host:port（不带 scheme / 路径 / 凭据）"
        ));
    }
    if addr.ends_with(':') {
        return Err(format!("{context} 地址 {raw:?} 缺少端口"));
    }
    let port = addr
        .rsplit_once(':')
        .map(|(_, p)| p)
        .ok_or_else(|| format!("{context} 地址 {raw:?} 缺少端口"))?;
    let port: u16 = port
        .parse()
        .map_err(|_| format!("{context} 地址 {raw:?} 的端口不是合法数字"))?;
    if port == 0 {
        return Err(format!("{context} 地址 {raw:?} 的端口不能为 0"));
    }
    Ok(())
}

/// 含 `@` 的目标可能是 userinfo；错误与 Debug 一律只显示脱敏标签。
fn redact_pass_label(raw: &str) -> String {
    if raw.contains('@') {
        "<redacted-target>".to_string()
    } else {
        raw.to_string()
    }
}

/// `http://backend/base/` → (`http`, `backend`, `Some("/base/")`)。
///
/// 允许带 URI（路径改写），但拒绝凭据、fragment 与查询串（查询串应由 `$args` 表达）。
pub fn parse_pass(raw: &str, field: &str) -> Result<PassTarget, String> {
    let label = redact_pass_label(raw);
    let (scheme, rest) = raw.split_once("://").ok_or_else(|| {
        format!("{field} = {label:?} 缺少 scheme（写 http:// / https:// / grpc:// / grpcs://）")
    })?;
    if rest.is_empty() {
        return Err(format!("{field} = {label:?} 缺少目标"));
    }
    let (host, uri) = match rest.find('/') {
        Some(i) => (&rest[..i], Some(rest[i..].to_string())),
        None => (rest, None),
    };
    if host.is_empty() {
        return Err(format!("{field} = {label:?} 缺少主机/分组名"));
    }
    if host.contains('@') {
        return Err(format!(
            "{field} = {label:?} 含凭据（user:pass@host），独立版不支持上游 Basic 凭据"
        ));
    }
    if rest.contains('#') || rest.contains('?') {
        return Err(format!(
            "{field} = {label:?} 含 fragment 或查询串：查询串请用 $args / $is_args 表达"
        ));
    }
    if let Some(u) = &uri {
        check_pass_uri(u, field)?;
    }
    Ok(PassTarget {
        scheme: scheme.to_ascii_lowercase(),
        host: host.to_string(),
        uri,
    })
}

/// 目标要么命中分组名，要么是合法的 `host:port`。
fn resolve_target(t: &PassTarget, upstreams: &[ProxyUpstream]) -> Result<(), String> {
    if upstreams.iter().any(|u| u.name == t.host) {
        return Ok(());
    }
    check_address(&t.host, "proxy_pass/grpc_pass").map_err(|_| {
        format!(
            "反代目标 {:?} 既不是已定义的分组名，也不是合法的 host:port",
            t.host
        )
    })
}

// ---------------------------------------------------------------------------
// 装配：结构校验通过后构造真实的 Proxy / GrpcProxy
// ---------------------------------------------------------------------------

#[cfg(feature = "proxy")]
impl ProxySection {
    /// 把 HTTP 反代路由填进共享层装配配置。
    pub fn apply_http(&self, out: &mut xorevia_app_shared::AssemblyConfig) -> Result<(), String> {
        out.proxy_routes = self.build_http()?;
        Ok(())
    }

    fn build_http(&self) -> Result<Vec<xorevia_app_shared::ProxyRouteSpec>, String> {
        let mut out = Vec::new();
        for route in &self.routes {
            let Some(raw) = &route.proxy_pass else {
                continue;
            };
            let target = parse_pass(raw, "proxy_pass")?;
            let servers = self.resolve_servers(&target)?;
            let scheme = target.scheme.as_str();
            let origins = servers
                .iter()
                .map(|(addr, weight)| {
                    xorevia::proxy::Origin::parse(&format!("{scheme}://{addr}"))
                        .map(|o| (o, *weight))
                        .map_err(|e| format!("route {} 上游 {addr}: {e}", route.location))
                })
                .collect::<Result<Vec<_>, _>>()?;

            let mut policy = xorevia::proxy::ProxyPolicy::default();
            if let Some(d) = self.connect_timeout_of(route) {
                policy.connect_timeout = d.0;
            }
            if let Some(d) = self.read_timeout_of(route) {
                policy.read_timeout = d.0;
            }
            if let Some(d) = self.write_timeout_of(route) {
                policy.write_timeout = d.0;
            }
            if let Some(n) = self.max_response_bytes_of(route) {
                policy.max_response_bytes = n;
            }
            if self.buffering_of(route) == Some(false) {
                policy.streaming = xorevia::proxy::Streaming::Always;
            }
            if let Some(v) = self.http_version_of(route) {
                policy.http_version = if v == "1.0" {
                    xorevia::proxy::UpstreamVersion::V10
                } else {
                    xorevia::proxy::UpstreamVersion::V11
                };
            }
            self.apply_headers(route, &mut policy)?;
            self.apply_balance(&target, &mut policy)?;
            if let Some(up) = self.upstreams.iter().find(|u| u.name == target.host)
                && let Some(raw) = &up.resolver
            {
                let servers = raw
                    .split_whitespace()
                    .map(parse_resolver_addr)
                    .collect::<Result<Vec<_>, _>>()?;
                let timeout = up
                    .resolver_timeout
                    .map(|t| t.0)
                    .unwrap_or_else(|| std::time::Duration::from_secs(5));
                policy.resolver = Some(std::sync::Arc::new(xorevia::proxy::Resolver::new(
                    servers, timeout,
                )));
            }
            self.apply_next_upstream(route, &mut policy)?;
            self.apply_redirect(route, &mut policy)?;

            // 缓冲细分接进真实转发路径：
            // - `proxy_buffer_size` → 响应头解析上限（超限 502）；
            // - `proxy_buffers SIZE` / `proxy_busy_buffers_size` → 流式读块大小
            //   （`busy` 优先；`proxy_buffers` 的数量 N 无对应池化）。
            if let Some(size) = self.buffer_size_of(route) {
                policy.head_limits.max_head_bytes = size.0;
            }
            if let Some(size) = self.chunk_bytes_of(route)? {
                policy.max_chunk_bytes = size;
            }

            #[cfg(not(feature = "proxy-tls-upstream"))]
            if scheme == "https" {
                return Err(format!(
                    "route {} 的 https 上游需要 'proxy-tls-upstream' feature（当前二进制未编译）",
                    route.location
                ));
            }

            #[cfg(feature = "proxy-tls-upstream")]
            if scheme == "https" {
                let tls = self.tls_of(route).ok_or_else(|| {
                    format!("route {} 的 https 上游缺少 trust_root", route.location)
                })?;
                let pem = std::fs::read(&tls.trust_root).map_err(|e| {
                    format!(
                        "route {} 信任根 {} 读取失败: {e}",
                        route.location,
                        tls.trust_root.display()
                    )
                })?;
                policy.tls = Some(std::sync::Arc::new(
                    xorevia::proxy::UpstreamTls::from_root_pem(&pem)
                        .map_err(|e| format!("route {} 信任根无效: {e}", route.location))?,
                ));
            }

            let proxy = xorevia::proxy::Proxy::built(origins, policy)
                .map_err(|e| format!("route {} 构造代理失败: {e}", route.location))?;
            let rewrite = target
                .uri
                .as_ref()
                .map(|uri| xorevia_app_shared::ProxyPathRewrite {
                    target: uri.clone(),
                    strip_prefix: !matches!(
                        route.matcher,
                        LocationMatch::Regex | LocationMatch::RegexCi | LocationMatch::Named
                    ),
                });
            let layers = self.cache_layer(route)?;
            #[cfg(all(feature = "rewrite", any(feature = "proxy", feature = "grpc")))]
            let pre = route.rewrites.clone();
            #[cfg(not(all(feature = "rewrite", any(feature = "proxy", feature = "grpc"))))]
            let pre = None;
            out.push(xorevia_app_shared::ProxyRouteSpec {
                pattern: route.location.clone(),
                matcher: map_matcher(route.matcher),
                proxy,
                rewrite,
                pre,
                layers,
            });
        }
        Ok(out)
    }

    /// `proxy_buffer_size` 的节级/路由级回落（字节）。
    fn buffer_size_of(&self, route: &ProxyRoute) -> Option<ByteSize> {
        route.proxy_buffer_size.or(self.proxy_buffer_size)
    }

    /// 流式读块大小：`proxy_busy_buffers_size` 优先于 `proxy_buffers` 的 SIZE。
    fn chunk_bytes_of(&self, route: &ProxyRoute) -> Result<Option<usize>, String> {
        if let Some(size) = route
            .proxy_busy_buffers_size
            .or(self.proxy_busy_buffers_size)
        {
            return Ok(Some(size.0));
        }
        match route
            .proxy_buffers
            .as_deref()
            .or(self.proxy_buffers.as_deref())
        {
            Some(raw) => Ok(Some(parse_buffers(raw, "proxy_buffers")?)),
            None => Ok(None),
        }
    }

    /// `proxy_next_upstream` 与状态码/次数/预算：路由级非空即整组覆盖（nginx 口径）。
    fn apply_next_upstream(
        &self,
        route: &ProxyRoute,
        policy: &mut xorevia::proxy::ProxyPolicy,
    ) -> Result<(), String> {
        let tokens = if route.proxy_next_upstream.is_empty() {
            &self.proxy_next_upstream
        } else {
            &route.proxy_next_upstream
        };
        if !tokens.is_empty() {
            let refs: Vec<&str> = tokens.iter().map(String::as_str).collect();
            policy.next_upstream = xorevia::proxy::NextUpstream::parse(&refs)
                .map_err(|e| format!("route {} proxy_next_upstream: {e}", route.location))?;
        }
        if let Some(n) = route
            .proxy_next_upstream_tries
            .or(self.proxy_next_upstream_tries)
        {
            policy.max_attempts = n as usize;
        }
        if let Some(d) = route
            .proxy_next_upstream_timeout
            .or(self.proxy_next_upstream_timeout)
        {
            policy.next_upstream_timeout = d.0;
        }
        Ok(())
    }

    /// `proxy_redirect`：`off` / `default` / `from to`。
    fn apply_redirect(
        &self,
        route: &ProxyRoute,
        policy: &mut xorevia::proxy::ProxyPolicy,
    ) -> Result<(), String> {
        let Some(raw) = route
            .proxy_redirect
            .as_deref()
            .or(self.proxy_redirect.as_deref())
        else {
            return Ok(());
        };
        let t = raw.trim();
        if t.eq_ignore_ascii_case("off") {
            policy.redirect_rewrite = xorevia::proxy::RedirectRewrite::off();
        } else if t.eq_ignore_ascii_case("default") {
            policy.redirect_rewrite = xorevia::proxy::RedirectRewrite::origin_relative();
        } else {
            let parts: Vec<&str> = t.split_whitespace().collect();
            if parts.len() != 2 {
                return Err(format!(
                    "route {} proxy_redirect = {raw:?} 非法",
                    route.location
                ));
            }
            policy.redirect_rewrite = xorevia::proxy::RedirectRewrite::map(parts[0], parts[1]);
        }
        Ok(())
    }

    /// 构造路由级缓存层（`[proxy.cache]` + 路由级 `cache*` 键）。
    #[allow(unused_variables)]
    fn cache_layer(
        &self,
        route: &ProxyRoute,
    ) -> Result<
        Vec<std::sync::Arc<dyn xorevia::middleware::Middleware<xorevia_app_shared::state::AppState>>>,
        String,
    > {
        // 路由级显式开关 > 节级默认（`proxy_cache zone|off`）> "配了 cache 路径就开"。
        let enabled = route
            .cache
            .or(self.cache_enabled)
            .unwrap_or(self.cache.is_some());
        #[cfg(not(feature = "proxy-cache"))]
        {
            // 诚实性纪律（B-19）：只要写了任何 proxy_cache* 配置就必须在
            // 启动期报错。旧实现只在 `enabled` 为真时报错，于是
            // `--features proxy` 下配了 cache_key / cache_valid / slice 等
            // 一片指令仍"启动成功但零缓存"——典型的假开关。
            let has_any_cache_config = enabled
                || self.cache_key.is_some()
                || !self.cache_valid.is_empty()
                || !self.cache_bypass.is_empty()
                || !self.no_cache.is_empty()
                || self.cache_methods.is_some()
                || self.cache_min_uses.is_some()
                || self.cache_lock.is_some()
                || self.cache_revalidate.is_some()
                || route.cache_key.is_some()
                || !route.cache_valid.is_empty()
                || !route.cache_bypass.is_empty()
                || !route.no_cache.is_empty()
                || route.cache_methods.is_some()
                || route.cache_min_uses.is_some()
                || route.cache_lock.is_some()
                || route.cache_revalidate.is_some()
                || route.cache_purge.is_some()
                || route.slice.is_some();
            if has_any_cache_config {
                return Err(format!(
                    "route {} 配置了 proxy_cache*，但当前二进制未编译 'proxy-cache' feature",
                    route.location
                ));
            }
            Ok(Vec::new())
        }
        #[cfg(feature = "proxy-cache")]
        {
            let has_route_cache_opts = route.cache_key.is_some()
                || !route.cache_valid.is_empty()
                || !route.cache_bypass.is_empty()
                || !route.no_cache.is_empty()
                || route.cache_methods.is_some()
                || route.cache_purge.is_some();
            if !enabled {
                if has_route_cache_opts {
                    return Err(format!(
                        "route {} 配置了 proxy_cache_* 但没有代理缓存路径（缺 proxy_cache_path / proxy_cache on）",
                        route.location
                    ));
                }
                return Ok(Vec::new());
            }
            let Some(cfg) = &self.cache else {
                return Err(format!(
                    "route {} 启用了 proxy_cache 但缺少 [proxy.cache] 的 path",
                    route.location
                ));
            };
            let path = cfg
                .path
                .as_ref()
                .ok_or_else(|| "proxy.cache 缺少 path".to_string())?;
            let mut spec = path.display().to_string();
            if let Some(levels) = &cfg.levels {
                spec.push_str(&format!(" levels={levels}"));
            }
            if let Some(inactive) = &cfg.inactive {
                spec.push_str(&format!(" inactive={}s", inactive.0.as_secs()));
            }
            if let Some(size) = &cfg.max_size {
                spec.push_str(&format!(" max_size={}", size.0));
            }
            // 内存索引上限：无 keys_zone 时用磁盘上限（缺省 64 MiB）。
            let memory = cfg.max_size.map(|s| s.0).unwrap_or(64 * 1024 * 1024);
            let mut cache = xorevia::proxy_cache::ProxyCache::new(memory)
                .cache_path(&spec)
                .map_err(|e| format!("route {} proxy_cache_path {spec:?}: {e}", route.location))?;
            // nginx 的默认键是 `$scheme$proxy_host$request_uri`；本实现单上游，
            // 用 `$scheme$host$request_uri` 等价（不把请求头掺进默认键）。
            let key = route
                .cache_key
                .as_deref()
                .or(self.cache_key.as_deref())
                .unwrap_or("$scheme$host$request_uri");
            cache = cache
                .cache_key(key)
                .map_err(|e| format!("route {} proxy_cache_key: {e}", route.location))?;
            // 路由级非空即整组覆盖节级默认（与 `proxy_set_header` 同口径）。
            let valid = if route.cache_valid.is_empty() {
                &self.cache_valid
            } else {
                &route.cache_valid
            };
            if !valid.is_empty() {
                cache = cache
                    .cache_valid_many(valid)
                    .map_err(|e| format!("route {} proxy_cache_valid: {e}", route.location))?;
            }
            let bypass = if route.cache_bypass.is_empty() {
                &self.cache_bypass
            } else {
                &route.cache_bypass
            };
            for rule in bypass {
                cache = cache.bypass(cache_rule(rule)?);
            }
            let no_cache = if route.no_cache.is_empty() {
                &self.no_cache
            } else {
                &route.no_cache
            };
            for rule in no_cache {
                cache = cache.no_cache(cache_rule(rule)?);
            }
            if let Some(rule) = &route.cache_purge {
                cache = cache.purge_rule(cache_rule(rule)?);
            }
            if let Some(methods) = route.cache_methods.as_ref().or(self.cache_methods.as_ref()) {
                cache = cache
                    .cache_methods(&methods.join(" "))
                    .map_err(|e| format!("route {} proxy_cache_methods: {e}", route.location))?;
            }
            if let Some(n) = route.cache_min_uses.or(self.cache_min_uses) {
                cache = cache.min_uses(n);
            }
            cache = cache
                .lock(route.cache_lock.or(self.cache_lock).unwrap_or(false))
                .revalidate(
                    route
                        .cache_revalidate
                        .or(self.cache_revalidate)
                        .unwrap_or(false),
                );
            // slice / slice_start_arg：builder 的 Err（非法尺寸 / 非法参数名）一律
            // 转成启动期配置错误，绝不静默忽略；validate() 已先拦一道，这里是
            // 真正构造 ProxyCache 时的兜底（同一口径的两道防线）。
            if let Some(raw) = &route.slice {
                cache = cache
                    .slice(raw)
                    .map_err(|e| format!("route {} slice: {e}", route.location))?;
            }
            if let Some(name) = &route.slice_start_arg {
                cache = cache
                    .slice_start_arg(name)
                    .map_err(|e| format!("route {} slice_start_arg: {e}", route.location))?;
            }
            Ok(vec![cache.layer()])
        }
    }

    fn apply_headers(
        &self,
        route: &ProxyRoute,
        policy: &mut xorevia::proxy::ProxyPolicy,
    ) -> Result<(), String> {
        let headers = self.headers_of(route);
        let mut set = xorevia::proxy::SetHeaders::new();
        for (name, value) in headers {
            if name.eq_ignore_ascii_case("host") {
                let v = value.trim();
                policy.preserve_host =
                    v.eq_ignore_ascii_case("$host") || v.eq_ignore_ascii_case("$http_host");
                continue;
            }
            set = set
                .set(name, value)
                .map_err(|e| format!("route {} proxy_set_header: {e}", route.location))?;
        }
        policy.set_headers = set;
        Ok(())
    }

    fn apply_balance(
        &self,
        target: &PassTarget,
        policy: &mut xorevia::proxy::ProxyPolicy,
    ) -> Result<(), String> {
        let Some(up) = self.upstreams.iter().find(|u| u.name == target.host) else {
            return Ok(());
        };
        if let Some(n) = up.max_conns {
            policy.max_conns = n;
            policy.balance.max_conns = n;
        }
        if let Some(n) = up.max_fails {
            policy.balance.max_failures = n;
        }
        if let Some(d) = up.fail_timeout {
            policy.balance.fail_timeout = d.0;
        }
        // `keepalive N` → 每个上游地址的空闲连接上限；`keepalive_timeout` → 空闲存活。
        if let Some(n) = up.keepalive {
            policy.pool.max_idle_per_origin = n as usize;
        }
        if let Some(d) = up.keepalive_timeout {
            policy.pool.idle_ttl = d.0;
        }
        if let Some(n) = up.keepalive_requests {
            policy.pool.max_requests = n;
        }
        // 逐台 `max_conns` / `max_fails` / `fail_timeout`：未写的项回落组级值。
        let group_fails = policy.balance.max_failures;
        let group_timeout = policy.balance.fail_timeout;
        policy.server_health = up
            .servers
            .iter()
            .enumerate()
            .filter(|(_, s)| {
                s.max_conns.is_some() || s.max_fails.is_some() || s.fail_timeout.is_some()
            })
            .map(|(i, s)| {
                (
                    i,
                    s.max_conns,
                    s.max_fails.unwrap_or(group_fails),
                    s.fail_timeout.map(|d| d.0).unwrap_or(group_timeout),
                )
            })
            .collect();
        let algorithm = up.algorithm.as_deref().unwrap_or("round_robin");
        policy.balance.algorithm = match algorithm {
            "least_conn" => xorevia::proxy::Algorithm::LeastConn,
            "ip_hash" => xorevia::proxy::Algorithm::Hash,
            "hash" => {
                let key = up
                    .hash_key
                    .as_deref()
                    .ok_or_else(|| format!("upstream[{}] 缺少 hash_key", up.name))?;
                policy.balance.hash_key =
                    map_hash_key(key).map_err(|e| format!("upstream[{}]: {e}", up.name))?;
                xorevia::proxy::Algorithm::Hash
            }
            _ => xorevia::proxy::Algorithm::RoundRobin,
        };
        Ok(())
    }

    fn resolve_servers(&self, target: &PassTarget) -> Result<Vec<(String, u32)>, String> {
        if let Some(up) = self.upstreams.iter().find(|u| u.name == target.host) {
            return Ok(up
                .servers
                .iter()
                .map(|s| (s.address.clone(), s.weight.unwrap_or(1)))
                .collect());
        }
        Ok(vec![(target.host.clone(), 1)])
    }
}

/// `LocationMatch`（配置面）→ `ProxyLocationMatch`（装配层）。
#[cfg(any(feature = "proxy", feature = "grpc"))]
fn map_matcher(m: LocationMatch) -> xorevia_app_shared::ProxyLocationMatch {
    match m {
        LocationMatch::Prefix => xorevia_app_shared::ProxyLocationMatch::Prefix,
        LocationMatch::Exact => xorevia_app_shared::ProxyLocationMatch::Exact,
        LocationMatch::PrefixNoRegex => xorevia_app_shared::ProxyLocationMatch::PrefixNoRegex,
        LocationMatch::Regex => xorevia_app_shared::ProxyLocationMatch::Regex {
            case_insensitive: false,
        },
        LocationMatch::RegexCi => xorevia_app_shared::ProxyLocationMatch::Regex {
            case_insensitive: true,
        },
        LocationMatch::Named => xorevia_app_shared::ProxyLocationMatch::Named,
    }
}

/// `$cookie_<name>` / `$http_<name>` → 缓存层的"非空"规则。
#[cfg(feature = "proxy-cache")]
fn cache_rule(raw: &str) -> Result<xorevia::proxy_cache::CacheRule, String> {
    let name = raw.trim().trim_start_matches('$');
    if let Some(cookie) = name.strip_prefix("cookie_") {
        return Ok(xorevia::proxy_cache::CacheRule::cookie_non_empty(cookie));
    }
    if let Some(header) = name.strip_prefix("http_") {
        let header = header.replace('_', "-");
        return Ok(xorevia::proxy_cache::CacheRule::header_non_empty(header));
    }
    Err(format!(
        "缓存规则 {raw:?} 无对应旋钮：只接受 $cookie_<name> / $http_<name>"
    ))
}

#[cfg(feature = "grpc")]
impl ProxySection {
    /// 把 gRPC 反代路由填进共享层装配配置。
    pub fn apply_grpc(&self, out: &mut xorevia_app_shared::AssemblyConfig) -> Result<(), String> {
        out.grpc_routes = self.build_grpc()?;
        Ok(())
    }

    fn build_grpc(&self) -> Result<Vec<xorevia_app_shared::GrpcRouteSpec>, String> {
        let mut out = Vec::new();
        for route in &self.routes {
            let Some(raw) = &route.grpc_pass else {
                continue;
            };
            let target = parse_pass(raw, "grpc_pass")?;
            // 分组的多台上游按 nginx 口径全部纳入；单台直连就是一台上游。
            let servers = self.resolve_servers(&target)?;
            let origin_scheme = if target.scheme == "grpcs" {
                "https"
            } else {
                "http"
            };
            let origins = servers
                .iter()
                .map(|(addr, weight)| {
                    xorevia::proxy::Origin::parse(&format!("{origin_scheme}://{addr}"))
                        .map(|o| (o, *weight))
                        .map_err(|e| format!("route {} gRPC 上游 {addr}: {e}", route.location))
                })
                .collect::<Result<Vec<_>, _>>()?;
            let mut policy = xorevia::proxy::GrpcPolicy::default();
            if let Some(d) = self.connect_timeout_of(route) {
                policy.connect_timeout = d.0;
            }
            if let Some(d) = self.read_timeout_of(route) {
                policy.request_timeout = d.0;
            }
            if let Some(n) = self.max_response_bytes_of(route) {
                policy.max_response_body_bytes = n;
            }
            if let Some(n) = route.max_request_body_bytes {
                policy.max_request_body_bytes = n;
            }
            if route.write_timeout.is_some() {
                return Err(format!(
                    "route {}: gRPC 没有独立写超时（请用 read_timeout 表达请求总预算）",
                    route.location
                ));
            }
            self.apply_grpc_balance(&target, &mut policy)?;
            let mut grpc = xorevia::proxy::GrpcProxy::upstreams(origins, policy)
                .map_err(|e| format!("route {} 构造 gRPC 代理失败: {e}", route.location))?;
            #[cfg(not(feature = "grpc-tls-upstream"))]
            if target.scheme == "grpcs" {
                return Err(format!(
                    "route {} 的 grpcs 上游需要 'grpc-tls-upstream' feature（当前二进制未编译）",
                    route.location
                ));
            }
            #[cfg(feature = "grpc-tls-upstream")]
            if target.scheme == "grpcs" {
                let tls = self.tls_of(route).ok_or_else(|| {
                    format!("route {} 的 grpcs 上游缺少 trust_root", route.location)
                })?;
                let pem = std::fs::read(&tls.trust_root).map_err(|e| {
                    format!(
                        "route {} 信任根 {} 读取失败: {e}",
                        route.location,
                        tls.trust_root.display()
                    )
                })?;
                grpc = grpc.with_tls(
                    xorevia::proxy::UpstreamTls::from_root_pem(&pem)
                        .map_err(|e| format!("route {} 信任根无效: {e}", route.location))?,
                );
            }
            out.push(xorevia_app_shared::GrpcRouteSpec {
                pattern: route.location.clone(),
                matcher: map_matcher(route.matcher),
                proxy: grpc,
            });
        }
        Ok(out)
    }

    /// gRPC 分组的均衡与摘除策略：与 HTTP 反代共用 `BalancePolicy` 的同一套旋钮。
    fn apply_grpc_balance(
        &self,
        target: &PassTarget,
        policy: &mut xorevia::proxy::GrpcPolicy,
    ) -> Result<(), String> {
        let Some(up) = self.upstreams.iter().find(|u| u.name == target.host) else {
            return Ok(());
        };
        if let Some(n) = up.max_conns {
            policy.balance.max_conns = n;
        }
        if let Some(n) = up.max_fails {
            policy.balance.max_failures = n;
        }
        if let Some(d) = up.fail_timeout {
            policy.balance.fail_timeout = d.0;
        }
        // 逐台 `max_conns` / `max_fails` / `fail_timeout`：未写的项回落组级值。
        let group_fails = policy.balance.max_failures;
        let group_timeout = policy.balance.fail_timeout;
        policy.server_health = up
            .servers
            .iter()
            .enumerate()
            .filter(|(_, s)| {
                s.max_conns.is_some() || s.max_fails.is_some() || s.fail_timeout.is_some()
            })
            .map(|(i, s)| {
                (
                    i,
                    s.max_conns,
                    s.max_fails.unwrap_or(group_fails),
                    s.fail_timeout.map(|d| d.0).unwrap_or(group_timeout),
                )
            })
            .collect();
        policy.backup_servers = up
            .servers
            .iter()
            .enumerate()
            .filter(|(_, s)| s.backup.unwrap_or(false))
            .map(|(i, _)| i)
            .collect();
        policy.down_servers = up
            .servers
            .iter()
            .enumerate()
            .filter(|(_, s)| s.down.unwrap_or(false))
            .map(|(i, _)| i)
            .collect();
        // gRPC 调用没有可配置的哈希键来源；`ip_hash` / `hash` 明确拒绝。
        policy.balance.algorithm = match up.algorithm.as_deref().unwrap_or("round_robin") {
            "round_robin" => xorevia::proxy::Algorithm::RoundRobin,
            "least_conn" => xorevia::proxy::Algorithm::LeastConn,
            other => {
                return Err(format!(
                    "upstream[{}]: gRPC 分组不支持 {other}（只接受 round_robin / least_conn）",
                    up.name
                ));
            }
        };
        if let Some(raw) = &up.resolver {
            let servers = raw
                .split_whitespace()
                .map(parse_resolver_addr)
                .collect::<Result<Vec<_>, _>>()?;
            let timeout = up
                .resolver_timeout
                .map(|t| t.0)
                .unwrap_or_else(|| std::time::Duration::from_secs(5));
            policy.resolver = Some(std::sync::Arc::new(xorevia::proxy::Resolver::new(
                servers, timeout,
            )));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn section(toml: &str) -> ProxySection {
        toml::from_str(toml).expect("TOML 应能解析")
    }

    #[test]
    fn proxy_config_debug_redacts_sensitive_headers() {
        let s = section(
            r#"
            proxy_set_header = { Authorization = "Bearer section-secret", Cookie = "session=section-cookie", X-Api-Key = "section-key" }
            [[route]]
            location = "/private"
            proxy_pass = "http://127.0.0.1:9000"
            proxy_set_header = { Proxy-Authorization = "Basic route-secret", X-Api-Key = "route-key" }
            "#,
        );
        let debug = format!("{s:?}\n{:?}", s.routes[0]);
        for secret in [
            "section-secret",
            "section-cookie",
            "section-key",
            "route-secret",
            "route-key",
        ] {
            assert!(
                !debug.contains(secret),
                "配置 Debug 泄露敏感 header: {debug}"
            );
        }
        assert!(debug.contains("Authorization"), "应保留头名以便诊断");
        assert!(debug.contains("<redacted>"), "敏感值应明确标记为已脱敏");
    }

    #[test]
    fn parses_upstream_and_routes() {
        let s = section(
            r#"
            connect_timeout = "1s"
            [[upstream]]
            name = "backend"
            algorithm = "least_conn"
            [[upstream.server]]
            address = "127.0.0.1:9000"
            weight = 2
            [[route]]
            location = "/v2/"
            proxy_pass = "http://backend"
            proxy_set_header = { "X-From" = "xorevia" }
            "#,
        );
        assert_eq!(s.upstreams.len(), 1);
        assert_eq!(s.routes.len(), 1);
        assert_eq!(s.routes[0].location, "/v2/");
        s.validate().expect("合法配置应通过");
    }

    #[test]
    fn rejects_grpcs_without_trust_root() {
        let s = section(
            r#"
            [[route]]
            location = "/grpc/"
            grpc_pass = "grpcs://127.0.0.1:9000"
            "#,
        );
        let e = s.validate().unwrap_err();
        assert!(e.contains("trust_root"), "{e}");
    }

    #[cfg(feature = "proxy")]
    #[test]
    fn buffer_directives_are_wired_into_the_proxy_policy() {
        let s = section(
            r#"
            [[route]]
            location = "/"
            proxy_pass = "http://127.0.0.1:9000"
            proxy_buffer_size = "8k"
            proxy_buffers = "8 4k"
            proxy_busy_buffers_size = "16k"
            read_timeout = "9s"
            "#,
        );
        let specs = s.build_http().expect("装配应成功");
        let policy = specs[0].proxy.policy();
        // proxy_buffer_size → 上游响应头解析上限
        assert_eq!(policy.head_limits.max_head_bytes, 8 * 1024);
        // proxy_busy_buffers_size 优先于 proxy_buffers 的 SIZE → 流式读块
        assert_eq!(policy.max_chunk_bytes, 16 * 1024);
        assert_eq!(policy.read_timeout, std::time::Duration::from_secs(9));
    }

    #[test]
    fn accepts_path_rewrite_in_proxy_pass() {
        let s = section(
            r#"
            [[route]]
            location = "/api-v2/"
            proxy_pass = "http://127.0.0.1:9000/base/"
            "#,
        );
        s.validate().expect("带 URI 的 proxy_pass 应通过校验");
        let t = parse_pass("http://127.0.0.1:9000/base/", "proxy_pass").unwrap();
        assert_eq!(t.host, "127.0.0.1:9000");
        assert_eq!(t.uri.as_deref(), Some("/base/"));

        // 查询串/fragment/凭据仍按"无法表达"拒绝
        assert!(parse_pass("http://u:p@127.0.0.1:9000/", "proxy_pass").is_err());
        assert!(parse_pass("http://127.0.0.1:9000/base/?x=1", "proxy_pass").is_err());
        // URI 变量只接受 $uri / $args / $is_args / $1..$9
        assert!(parse_pass("http://127.0.0.1:9000/$remote_addr", "proxy_pass").is_err());
    }

    #[test]
    fn pass_target_errors_redact_userinfo() {
        for raw in [
            "http://alice:s3cret@127.0.0.1:9000/",
            "alice:s3cret@127.0.0.1:9000",
            "http://alice:s3cret@127.0.0.1:9000/base?x=1",
        ] {
            let error = parse_pass(raw, "proxy_pass").unwrap_err();
            assert!(!error.contains("alice"), "错误泄露用户名: {error}");
            assert!(!error.contains("s3cret"), "错误泄露口令: {error}");
        }
    }

    #[test]
    fn rejects_reserved_api_prefix() {
        let s = section(
            r#"
            [[route]]
            location = "/api/"
            proxy_pass = "http://127.0.0.1:9000"
            "#,
        );
        let e = s.validate().unwrap_err();
        assert!(e.contains("保留前缀"), "{e}");
    }

    #[cfg(feature = "proxy")]
    #[test]
    fn hash_key_is_mapped() {
        assert_eq!(
            map_hash_key("$remote_addr").unwrap(),
            xorevia::proxy::HashKey::ClientIp
        );
        assert_eq!(map_hash_key("$uri").unwrap(), xorevia::proxy::HashKey::Uri);
        assert_eq!(
            map_hash_key("$http_x_key").unwrap(),
            xorevia::proxy::HashKey::Header("x-key".into())
        );
        assert!(map_hash_key("$request_uri").is_err());
    }

    // ---- slice / slice_start_arg（本批新增）----

    #[test]
    fn slice_values_are_validated_at_startup() {
        let route = |extra: &str| {
            format!("[[route]]\nlocation = '/'\nproxy_pass = 'http://127.0.0.1:9000'\n{extra}\n")
        };
        // 合法尺寸与参数名
        for raw in ["1m", "512k", "1024", "2M"] {
            let s = section(&route(&format!("slice = '{raw}'")));
            s.validate()
                .unwrap_or_else(|e| panic!("'{raw}' 应合法: {e}"));
        }
        let s = section(&route("slice_start_arg = 'start'"));
        s.validate().expect("合法 slice_start_arg 应通过");

        // 非法尺寸：启动期报错，不静默回退默认值
        for raw in ["0", "abc", "", "1x", "-1"] {
            let s = section(&route(&format!("slice = '{raw}'")));
            let err = s.validate().unwrap_err();
            assert!(err.contains("slice"), "'{raw}' 应报错: {err}");
        }
        // 非法参数名
        for raw in ["", "a=b", "a&b", "a?b", "a#b"] {
            let s = section(&route(&format!("slice_start_arg = '{raw}'")));
            let err = s.validate().unwrap_err();
            assert!(err.contains("slice_start_arg"), "'{raw}' 应报错: {err}");
        }
    }

    #[test]
    fn slice_route_rejects_unknown_keys() {
        for key in ["slic", "slice_start_argg", "image_filter"] {
            let text = format!(
                "[[route]]\nlocation = '/'\nproxy_pass = 'http://127.0.0.1:9000'\n{key} = '1m'\n"
            );
            let err = toml::from_str::<ProxySection>(&text).unwrap_err();
            assert!(
                err.to_string().contains("unknown field"),
                "{key} 应被拒绝: {err}"
            );
        }
    }
}
