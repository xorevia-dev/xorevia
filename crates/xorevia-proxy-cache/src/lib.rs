//! # xorevia-proxy-cache —— 进程内 HTTP 响应缓存
//!
//! 实现 nginx `proxy_cache` 的可观察核心子集：遵循
//! `Cache-Control: no-store/private/no-cache`、`Set-Cookie`、`Vary` 与固定 TTL；
//! 命中时补 `X-Cache: HIT` 和 `Age`。容量按字节上限做最旧条目淘汰。
//!
//! ## 已实现的 nginx 指令
//!
//! | nginx | Xorevia |
//! |-------|------|
//! | `proxy_cache_valid` | `cache_valid("200 302 10m")`：配了表就**只**缓存表里的状态码；不写状态码时用 nginx 的默认集合 **{200, 301, 302}**；`any` 表示全部状态码 |
//! | `proxy_cache_methods` | `cache_methods("GET HEAD")`：默认 `GET HEAD`；不认识的���法名在**构造期**报错。HEAD 只有"可读"语义：能命中（GET 写入的）条目，但 HEAD 自身的回源结果**一律不入缓存**（避免同键的空报体条目毒化后续 GET，见 `handle` 的 `head_only` 注释） |
//! | `proxy_cache_bypass` | `bypass(CacheRule::cookie_equals(…))`：命中就**不读**缓存（仍写入） |
//! | `proxy_no_cache` | `no_cache(CacheRule::cookie_equals(…))`：命中的响应**不写入**缓存 |
//! | `proxy_cache_use_stale` | `use_stale("error")`：上游 5xx 时返回**陈旧内容**（`X-Cache: STALE`）；取值不合法在构造期报错 |
//! | `proxy_cache_revalidate` | `revalidate(true)`：条目过期时带 `If-None-Match` / `If-Modified-Since` 回源；上游回 304 就复用陈旧报体（`X-Cache: REVALIDATED`） |
//! | `proxy_cache_key` | `cache_key("$scheme$host$uri")`：自定义缓存键（nginx 变量语法）；变量名写错在构造期报错；响应带 `Vary` 时**不再写入**（默认键已把全部请求头编进键、变体天然分键；自定义键无法保证，宁可不缓存也不冒变体串包的风险） |
//! | `proxy_cache_min_uses` | `min_uses(n)`：条目被访问够次数才可命中——**首次命中在第 `n+1` 次请求**（"恰好达标"的那次仍回源写入，nginx 同口径）；达标前条目不可见（nginx 的 SCARCE / cacheable=0） |
//! | `proxy_cache_lock` | `lock(true)`：同一个键只回源一次，其余并发请求等它（请求合并） |
//! | `proxy_cache_lock_timeout` | `lock_timeout(Duration)`：等不到就自己回源（nginx 默认 5s） |
//! | `proxy_cache_path` | `cache_path("<dir> levels=1:2 inactive=10m max_size=1g")`：磁盘持久化，重启后缓存可复用；`max_size` 淘汰、`inactive` 清理见 `disk` 模块 |
//! | `slice` | `slice("1m")`：按 size 边界对齐逐片缓存 206 分片；单请求最多 16 片，超出透传 |
//! | `slice_start_arg` | `slice_start_arg("start")`：无 Range 头时把 `?start=N` 当作 Range 起点 |
//!
//! `slice` 只对可缓存的 GET/HEAD 且**单段 Range**（或 `slice_start_arg` 指定的
//! 查询参数）生效：基础键剔除 `Range` 头与 start 参数，逐片键为
//! `base + "\0slice=start-end"`；全命中组装 206，缺片用 `Next::clone()` 逐片回源
//! 并强制缓存 206，上游忽略 Range 回 200 时整条目按普通路径缓存后再按 Range 切片返回。
//!
//! ## 明确不做
//!
//! 跨进程/共享 zone（`keys_zone` 接受但忽略）、按 location 分文件。
//! `proxy_cache_bypass` / `proxy_no_cache` 只接受**变量非空**条件（nginx 的正则
//! 条件不在本实现的配置面里，写正则会在启动期报错，绝不静默忽略）。
//!
//! `proxy_cache_purge`（第三方模块指令）只实现**精确键删除**
//! （[`ProxyCache::purge`]）：请求方法为 `PURGE` 且路由配置了非空条件时执行。

use std::collections::HashMap;
use std::fmt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};
use tokio::sync::Notify;

mod disk;

use xorevia_core::context::{BoxFuture, ConnectionFacts};
use xorevia_core::http::headers::KnownHeader;
use xorevia_core::http::{Body, HeaderMap, Method, Request, Response, StatusCode, Version};
use xorevia_middleware::{Middleware, Next};

/// `proxy_cache_valid` 的解析结果：哪些状态码可以缓存、各缓存多久。
///
/// 口径与 nginx 的 `ngx_http_file_cache_valid_set_slot` 一致：
///
/// - `proxy_cache_valid 200 302 10m;` → 只有 200 与 302 可缓存，各 10 分钟；
/// - `proxy_cache_valid any 1h;` → 任何状态码都可缓存 1 小时；
/// - `proxy_cache_valid 10m;`（不写状态码）→ nginx 的默认集合
///   **{200, 301, 302}** 各 10 分钟。
///
/// nginx **没有**默认的 `cache_valid` 表（默认什么都不缓存，靠上游的
/// `Cache-Control` / `Expires` 决定）；但本仓的缓存默认 TTL 是 60 秒，
/// 等价于"无 `cache_valid` 时按上游头算、没有上游头就用默认 TTL"。
#[derive(Clone, Debug, Default)]
pub struct CacheValid {
    /// 状态码 → 有效期（秒）。
    entries: Vec<(u16, u64)>,
}

impl CacheValid {
    /// 空的 `cache_valid` 表（不额外限制状态码）。
    pub fn new() -> CacheValid {
        CacheValid::default()
    }

    /// 解析一行 `proxy_cache_valid`。
    ///
    /// 形如 `200 302 10m` / `any 1h` / `10m`。
    ///
    /// - 非法状态码（不在 100..=599）→ `Err`（nginx 在**启动期**报错，不猜）。
    /// - 非法时长 → `Err`。
    /// - 只给时长不给状态码 → nginx 的默认集合 {200, 301, 302}。
    pub fn parse(spec: &str) -> Result<CacheValid, CacheError> {
        let parts: Vec<&str> = spec.split_whitespace().collect();
        if parts.is_empty() {
            return Err(CacheError("proxy_cache_valid 缺少参数".to_string()));
        }
        // 末尾是时长
        let last = parts[parts.len() - 1];
        let secs = parse_duration_secs(last)
            .ok_or_else(|| CacheError(format!("无法解析的时长 {last:?}")))?;
        let statuses = &parts[..parts.len() - 1];
        let mut entries = Vec::new();
        if statuses.is_empty() {
            // nginx 的默认集合
            for status in [200u16, 301, 302] {
                entries.push((status, secs));
            }
        } else {
            for token in statuses {
                if *token == "any" {
                    entries.push((0, secs));
                } else {
                    let status: u16 = token.parse().map_err(|_| {
                        CacheError(format!("非法状态码 {token:?}（应为 100..=599 或 any）"))
                    })?;
                    if !(100..=599).contains(&status) {
                        return Err(CacheError(format!(
                            "非法状态码 {status}（应为 100..=599 或 any）"
                        )));
                    }
                    entries.push((status, secs));
                }
            }
        }
        Ok(CacheValid { entries })
    }

    /// 合并另一张表（nginx 允许多条 `proxy_cache_valid` 累加）。
    pub fn merge(&mut self, other: CacheValid) {
        self.entries.extend(other.entries);
    }

    /// 该状态码是否可缓存，以及缓存多久。
    ///
    /// `None` = 按 nginx 语义**不可缓存**（返回 `None` 表示不写条目）。
    pub fn validity(&self, status: u16) -> Option<Duration> {
        if self.entries.is_empty() {
            return None; // 没有 `cache_valid` 表 → 不额外限制
        }
        // `any`（status == 0）优先
        if let Some((_, secs)) = self.entries.iter().find(|(s, _)| *s == 0) {
            return Some(Duration::from_secs(*secs));
        }
        self.entries
            .iter()
            .find(|(s, _)| *s == status)
            .map(|(_, secs)| Duration::from_secs(*secs))
    }

    /// 表里的条目数（供测试与调试）。
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// nginx 的时长解析（`ngx_parse_time` 的常用子集）。
///
/// 支持 `s` / `m` / `h` / `d` / `w` / `M` / `y`，可组合（`1h30m`）；
/// 裸数字按**秒**。
pub fn parse_duration_secs(text: &str) -> Option<u64> {
    let text = text.trim();
    if text.is_empty() {
        return None;
    }
    if let Ok(v) = text.parse::<u64>() {
        return Some(v);
    }
    let bytes = text.as_bytes();
    let mut idx = 0usize;
    let mut total: u64 = 0;
    let mut any = false;
    while idx < bytes.len() {
        let start = idx;
        while idx < bytes.len() && bytes[idx].is_ascii_digit() {
            idx += 1;
        }
        if start == idx {
            return None;
        }
        let value: u64 = text[start..idx].parse().ok()?;
        let unit = bytes.get(idx).copied()?;
        idx += 1;
        let mult = match unit {
            b's' => 1,
            b'm' => 60,
            b'h' => 3600,
            b'd' => 86_400,
            b'w' => 604_800,
            b'M' => 2_630_016,
            b'y' => 31_536_000,
            _ => return None,
        };
        total = total.checked_add(value.checked_mul(mult)?)?;
        any = true;
    }
    if any { Some(total) } else { None }
}

/// `proxy_cache_methods`：哪些请求方法允许被缓存。
///
/// nginx 默认 `GET HEAD`（且 `HEAD` 永远跟随 `GET`）。
/// nginx 的 `proxy_cache_methods` 只接受 `GET` / `HEAD` / `POST` / `PUT` / `DELETE` / `PATCH`。
///
/// 本仓对 `Head` 的口径：**只读**——`CacheMethod::Head` 只赋予"可读"语义（HEAD
/// 请求可以命中 GET 写入的条目），不产生缓存写入：HEAD 与 GET 共用同一个缓存键
/// （键里不含方法名），若把 HEAD 的回源结果（空报体 + 上游声明的
/// `Content-Length`）写进缓存，同键的后续 GET 会全部命中这条空条目，形成内容
/// 清空型缓存投毒，详见 `handle` 的 `head_only` 注释。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CacheMethod {
    Get,
    Head,
    Post,
    Put,
    Delete,
    Patch,
}

impl CacheMethod {
    /// 解析 nginx 的方法名；不认识 → `None`（启动期报错，不猜）。
    pub fn parse(name: &str) -> Option<CacheMethod> {
        match name.trim().to_ascii_uppercase().as_str() {
            "GET" => Some(CacheMethod::Get),
            "HEAD" => Some(CacheMethod::Head),
            "POST" => Some(CacheMethod::Post),
            "PUT" => Some(CacheMethod::Put),
            "DELETE" => Some(CacheMethod::Delete),
            "PATCH" => Some(CacheMethod::Patch),
            _ => None,
        }
    }
}

/// `proxy_cache_use_stale` 的取值（nginx 的 bitmask）。
///
/// nginx 的语义：**上游出错/不可用时**，是否仍然返回缓存里的陈旧内容。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UseStale {
    /// `off`（默认）：上游出错就返回错误。
    Off,
    /// `error`：上游返回错误时用陈旧内容。
    Error,
    /// `timeout`：上游超时时用陈旧内容。
    Timeout,
    /// `invalid_header`：上游响应头无效时用陈旧内容。
    InvalidHeader,
    /// `updating`：有条目正在后台更新时也返回旧的。
    Updating,
}

impl UseStale {
    fn parse(name: &str) -> Option<UseStale> {
        match name.trim().to_ascii_lowercase().as_str() {
            "off" => Some(UseStale::Off),
            "error" => Some(UseStale::Error),
            "timeout" => Some(UseStale::Timeout),
            "invalid_header" => Some(UseStale::InvalidHeader),
            "updating" => Some(UseStale::Updating),
            _ => None,
        }
    }
}

/// `proxy_cache_bypass` / `proxy_no_cache` 的匹配条件。
///
/// nginx 这两条指令用**字符串匹配**（`$cookie_name` / `$http_header` 这类变量展开后
/// 与字符串比较；`proxy_cache_bypass` 还支持正则）。
/// 本仓没有正则引擎，所以只支持**精确匹配**与**前缀匹配**两种口径：
///
/// - `BypassRule::Exact("cookie_theme")` —— 展开后的值完全相等才命中；
/// - `BypassRule::Prefix("/special")` —— 展开后的值以此前缀开头就命中。
///
/// nginx 的 `proxy_cache_bypass` 里写 `$cookie_name` 是在**请求头里找同名 cookie**，
/// `$http_<name>` 是找同名请求头；本仓用 `RuleSource` 指明去哪里取值。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RuleSource {
    /// `$cookie_<name>`：从 `Cookie` 头里取名为 `<name>` 的 cookie。
    Cookie,
    /// `$http_<name>`：取名为 `<name>` 的请求头。
    Header,
}

/// 一条 `proxy_cache_bypass` / `proxy_no_cache` 规则。
#[derive(Clone, Debug)]
pub struct CacheRule {
    pub source: RuleSource,
    /// 变量名（cookie 名 / 头名，小写比较）。
    pub name: String,
    /// 匹配的值。
    pub value: MatchValue,
}

/// 匹配方式。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MatchValue {
    /// 完全相等。
    Exact(String),
    /// 前缀匹配。
    Prefix(String),
    /// 变量存在且非空（也不是 `"0"`，对齐 nginx 的 "非空且非 0" 口径）。
    NonEmpty,
}

impl CacheRule {
    /// 构造一条"cookie 精确等于 `value`"的规则（nginx `$cookie_x` 的常见写法）。
    pub fn cookie_equals(name: impl Into<String>, value: impl Into<String>) -> CacheRule {
        CacheRule {
            source: RuleSource::Cookie,
            name: name.into().to_ascii_lowercase(),
            value: MatchValue::Exact(value.into()),
        }
    }

    /// 构造一条"请求头等于 `value`"的规则（nginx `$http_x` 的常见写法）。
    pub fn header_equals(name: impl Into<String>, value: impl Into<String>) -> CacheRule {
        CacheRule {
            source: RuleSource::Header,
            name: name.into().to_ascii_lowercase(),
            value: MatchValue::Exact(value.into()),
        }
    }

    /// `$cookie_<name>`：cookie 非空即命中（nginx `proxy_cache_bypass $cookie_x` 口径）。
    pub fn cookie_non_empty(name: impl Into<String>) -> CacheRule {
        CacheRule {
            source: RuleSource::Cookie,
            name: name.into().to_ascii_lowercase(),
            value: MatchValue::NonEmpty,
        }
    }

    /// `$http_<name>`：请求头非空即命中。
    pub fn header_non_empty(name: impl Into<String>) -> CacheRule {
        CacheRule {
            source: RuleSource::Header,
            name: name.into().to_ascii_lowercase(),
            value: MatchValue::NonEmpty,
        }
    }

    /// 从请求里取变量的值（`None` = 该变量不存在）。
    fn value_of(&self, req: &Request) -> Option<String> {
        match self.source {
            RuleSource::Cookie => {
                let raw = std::str::from_utf8(req.headers().get(KnownHeader::Cookie)?).ok()?;
                for part in raw.split(';') {
                    let part = part.trim();
                    let Some((name, value)) = part.split_once('=') else {
                        continue;
                    };
                    if name.trim().eq_ignore_ascii_case(&self.name) {
                        return Some(value.trim().to_string());
                    }
                }
                None
            }
            RuleSource::Header => {
                let value = req.headers().get(self.name.as_str())?;
                Some(String::from_utf8_lossy(value).into_owned())
            }
        }
    }

    /// 这条规则是否命中这个请求。
    pub fn matches(&self, req: &Request) -> bool {
        let Some(actual) = self.value_of(req) else {
            return false;
        };
        match &self.value {
            MatchValue::Exact(expected) => actual == *expected,
            MatchValue::Prefix(prefix) => actual.starts_with(prefix.as_str()),
            MatchValue::NonEmpty => !actual.trim().is_empty() && actual.trim() != "0",
        }
    }
}

/// 单请求最多回源/组装的分片数；超出直接透传（不走切片路径）。
///
/// nginx 对此没有硬上限，这里设 16 是保护上游：一个客户端 Range 若跨越几十片，
/// 逐片回源会把一次请求放大成 N 个上游请求，得不偿失。
const MAX_SLICE_PIECES: u64 = 16;

/// nginx `slice` / `slice_start_arg` 的切片级缓存配置。
///
/// - `size`：每片字节数（>0），由 [`ProxyCache::slice`] 解析；
/// - `start_arg`：可选的查询参数名，用来在无 `Range` 头时
///   提供 Range 起点（nginx `slice_start_arg`）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SliceConfig {
    /// 每片字节数（>0）。
    pub size: u64,
    /// 从该查询参数读取 Range 起点；`None` = 不启用该参数。
    pub start_arg: Option<String>,
}

/// 一次切片请求的预备信息（只读推导，不持有请求）。
struct SlicePlan {
    size: u64,
    /// 对齐后的第一片起点。
    first: u64,
    /// 逐片 `[start, end]`（含端点，end = start + size - 1）。
    pieces: Vec<(u64, u64)>,
    /// 客户端请求的 Range 起点（未对齐）。
    client_start: u64,
    /// 客户端请求的 Range 终点（含）；`None` = open-ended / start 参数。
    client_end: Option<u64>,
    /// 剔除 `Range` 头与 start 参数后的基础键。
    base: String,
    /// 逐片回源用的 target（已剔除 start 参数）。
    sub_target: String,
    /// 逐片回源用的请求头模板（已剔除 `Range` 头）。
    sub_headers: HeaderMap,
    /// 原请求的连接事实：逐片重建请求时必须保留，否则 TLS 缓存键会退回 http，
    /// 下游 ACL / RealIp / 代理转发也会丢失客户端身份（13 C-233）。
    connection: ConnectionFacts,
    /// 是否 open-ended（用于"16 片全满 → 透传"判定）。
    open_ended: bool,
}

/// 解析单段 `Range`；多段 / 后缀 / 非法格式 → `None`（透传，不切片）。
fn parse_single_range(raw: &[u8]) -> Option<(u64, Option<u64>)> {
    let text = std::str::from_utf8(raw).ok()?.trim();
    let rest = text.strip_prefix("bytes=")?;
    if rest.contains(',') {
        return None; // 多段 Range 不做切片
    }
    let (a, b) = rest.split_once('-')?;
    if a.trim().is_empty() {
        return None; // `bytes=-500` 后缀段：起点未知，无法按 size 对齐
    }
    let start: u64 = a.trim().parse().ok()?;
    let end = if b.trim().is_empty() {
        None // `bytes=N-` open-ended
    } else {
        Some(b.trim().parse::<u64>().ok()?)
    };
    if let Some(e) = end
        && e < start
    {
        return None;
    }
    Some((start, end))
}

/// 从 `slice_start_arg` 指定的查询参数里读 Range 起点。
fn start_arg_value(req: &Request, arg: &str) -> Option<u64> {
    for (k, v) in req.uri().query_pairs() {
        if &*k == arg {
            return v.parse::<u64>().ok();
        }
    }
    None
}

/// 从 target 里剔除 start 参数（其它参数原样保留），供基础键与回源共用。
fn strip_query_arg(path: &str, query: Option<&str>, arg: &str) -> String {
    let Some(q) = query else {
        return path.to_string();
    };
    let kept: Vec<&str> = q
        .split('&')
        .filter(|seg| seg.split('=').next().unwrap_or("") != arg)
        .collect();
    if kept.is_empty() {
        path.to_string()
    } else {
        format!("{path}?{}", kept.join("&"))
    }
}

/// 逐片缓存键：基础键 + `\0slice=start-end`。
fn slice_piece_key(base: &str, start: u64, end: u64) -> String {
    format!("{base}\0slice={start}-{end}")
}

/// 从 `Content-Range: bytes 0-3/18` 取总长；`*` / 格式不符 → `None`。
fn content_range_total(headers: &HeaderMap) -> Option<u64> {
    let raw = headers.get(KnownHeader::ContentRange)?;
    let text = std::str::from_utf8(raw).ok()?;
    text.rsplit_once('/')?.1.trim().parse::<u64>().ok()
}

/// 构造一片的回源请求：在头模板上写入对齐后的 `Range`，target 已剔除 start 参数。
///
/// 子请求固定用 GET：nginx 的 slice 子请求也是 GET，这样即便客户端发 HEAD，
/// 上游仍返回带报体的分片，缓存与组装才有数据。
fn slice_sub_request(plan: &SlicePlan, start: u64, end: u64) -> Request {
    let mut headers = plan.sub_headers.clone();
    headers.insert(KnownHeader::Range, format!("bytes={start}-{end}"));
    let mut req = Request::build(Method::Get, &plan.sub_target, headers, Body::Empty)
        .unwrap_or_else(|| Request::get(&plan.sub_target));
    // 重建请求会得到空扩展；连接事实必须显式恢复。
    req.apply_connection_facts(&plan.connection);
    req
}

/// `ProxyCache` 的可配置项（内部用；builder 逐项设置）。
#[derive(Clone, Debug)]
struct Config {
    prefix: Option<String>,
    ttl: Duration,
    max_entry: usize,
    cache_authorized: bool,
    cache_cookies: bool,
    lock_on: bool,
    lock_timeout: Duration,
    cache_valid: CacheValid,
    /// `proxy_cache_methods`：允许缓存的请求方法（默认 `{Get, Head}`）。
    methods: Vec<CacheMethod>,
    /// `proxy_cache_revalidate`：条目过期时带条件头回源。
    revalidate: bool,
    /// `proxy_cache_use_stale`：上游出错时是否仍返回陈旧内容。
    use_stale: UseStale,
    /// `proxy_cache_bypass`：命中就不读缓存。
    bypass: Vec<CacheRule>,
    /// `proxy_no_cache`：命中的响应不写入缓存。
    no_cache: Vec<CacheRule>,
    /// `proxy_cache_key`：自定义缓存键（`None` = 用默认键）。
    cache_key: Option<CacheKey>,
    /// `proxy_cache_min_uses`：条目至少被用 N 次才对外可见（默认 1 = 立刻可见）。
    min_uses: u32,
    /// `proxy_cache_path`：磁盘持久化配置（`None` = 纯内存）。
    disk: Option<disk::DiskConfig>,
    /// `proxy_cache_purge`：请求方法为 `PURGE` 且该条件非空时删除缓存键。
    purge: Option<CacheRule>,
    /// `slice`：每片字节数（`None` = 未启用切片）。
    slice_size: Option<u64>,
    /// `slice_start_arg`：无 `Range` 头时作为 Range 起点的查询参数名。
    slice_start_arg: Option<String>,
}

impl Default for Config {
    fn default() -> Config {
        Config {
            prefix: None,
            ttl: Duration::from_secs(60),
            max_entry: 1024 * 1024,
            cache_authorized: false,
            cache_cookies: false,
            lock_on: false,
            lock_timeout: Duration::from_secs(5),
            cache_valid: CacheValid::new(),
            methods: vec![CacheMethod::Get, CacheMethod::Head],
            revalidate: false,
            use_stale: UseStale::Off,
            bypass: Vec::new(),
            no_cache: Vec::new(),
            cache_key: None,
            min_uses: 1,
            disk: None,
            purge: None,
            slice_size: None,
            slice_start_arg: None,
        }
    }
}

/// `proxy_cache_key`：自定义缓存键。
///
/// nginx 的 `proxy_cache_key` 决定"哪些请求共用一个缓存条目"。
/// **默认键**是 `$scheme$proxy_host$request_uri`（即协议 + 上游主机 + 完整请求目标），
/// 所以不同的 `Host` 会分开缓存。
///
/// 本仓的实现用 nginx 的变量语法（`xorevia-vars` 的 `Template`），支持
/// `$scheme` / `$host` / `$request_method` / `$request_uri` / `$uri` /
/// `$query_string` / `$http_<name>` / `$arg_<name>` 等内置变量。
///
/// ⚠️ nginx 的默认键里含 **`$proxy_host`**（上游主机名）。本仓的缓存是
/// **代理层**的缓存，一个 `ProxyCache` 实例通常只服务一个上游，所以默认键用
/// `$scheme$host$request_uri`（`$host` 是**客户端**请求的 Host 头）——
/// 这与 nginx 的默认键在"单上游 + 同一 Host"的常见场景下等价，
/// 但**不等价于** nginx 对多上游/多 Host 的完整语义。要完全对齐请显式配置
/// `cache_key()`。
///
/// 变量模板在**构造期**编译：写错的变量名立刻报错（不猜）。
#[derive(Clone)]
pub struct CacheKey {
    template: xorevia_vars::Template,
    raw: String,
}

impl std::fmt::Debug for CacheKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CacheKey").field("raw", &self.raw).finish()
    }
}

impl CacheKey {
    /// 编译一条缓存键表达式。
    ///
    /// 变量名写错 → `Err`（构造期拒绝，不静默渲染成空串）。
    pub fn new(spec: &str) -> Result<CacheKey, CacheError> {
        if spec.trim().is_empty() {
            return Err(CacheError("proxy_cache_key 不能为空".to_string()));
        }
        let template = xorevia_vars::Template::compile(spec)
            .map_err(|e| CacheError(format!("proxy_cache_key 语法错误: {e}")))?;
        Ok(CacheKey {
            template,
            raw: spec.to_string(),
        })
    }

    /// 原始表达式。
    pub fn as_str(&self) -> &str {
        &self.raw
    }

    /// 对一个请求求值。
    ///
    /// 取不到的变量渲染成空串（nginx 同口径）。
    pub fn render(&self, req: &Request) -> String {
        self.render_with_method_override(req, None)
    }

    /// PURGE 推导 GET 条目时，连模板里显式使用的 `$request_method` 也要按
    /// GET 渲染；`None` 表示完全保留真实请求方法（包括 HEAD）。
    fn render_with_method_override(&self, req: &Request, method: Option<&str>) -> String {
        let mut facts = facts_of(req);
        if let Some(method) = method {
            facts.method = method.to_string();
        }
        // 头部变量（`$http_*`）从请求头快照里取，其余走内置变量。
        self.template.render(&facts, &|r| match r {
            xorevia_vars::Ref::Header { name, sent: false } => facts
                .headers
                .get(name.as_str())
                .map(|v| String::from_utf8_lossy(v).into_owned()),
            _ => None,
        })
    }
}

/// 请求的真实 scheme。
///
/// 只认连接层写入的 `TlsEstablished`：`X-Forwarded-Proto` 是客户端可伪造的头，
/// 拿它当缓存键的维度等于让攻击者决定命中哪个协议变体。TLS 由前置层终止时，
/// 本进程看到的是明文请求（scheme=http），不存在"同一进程内两个协议共键"；
/// 若前置层同时把 http 与 https 转发到本代理，应由前置层做缓存分离，或用
/// 自定义 `proxy_cache_key` 显式带上协议。
fn scheme_of(req: &Request) -> &'static str {
    if req
        .extensions()
        .get::<xorevia_core::context::TlsEstablished>()
        .is_some_and(|t| t.0)
    {
        "https"
    } else {
        "http"
    }
}

/// 从请求构造 nginx 变量求值所需的 `Facts`。
fn facts_of(req: &Request) -> xorevia_vars::Facts {
    let mut facts = xorevia_vars::Facts::new();
    facts.host = req.host().unwrap_or_default().to_ascii_lowercase();
    facts.uri = req.uri().decoded_path().into_owned();
    facts.request_uri = req.uri().path_and_query();
    facts.query_string = req.uri().query().unwrap_or_default().to_string();
    facts.method = req.method().as_str().to_string();
    facts.protocol = match req.version() {
        xorevia_core::http::Version::Http09 => "HTTP/0.9".to_string(),
        xorevia_core::http::Version::Http10 => "HTTP/1.0".to_string(),
        xorevia_core::http::Version::Http11 => "HTTP/1.1".to_string(),
        xorevia_core::http::Version::Other => "HTTP/1.1".to_string(),
    };
    // 真实协议来自连接层写入的 `TlsEstablished`，不是 `X-Forwarded-Proto`
    // （那是客户端可伪造的头，让它参与缓存键等于让攻击者选协议变体）。
    facts.scheme = scheme_of(req).to_string();
    facts.headers = req.headers().clone();
    facts
}

/// 缓存构造错误。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CacheError(pub String);

impl fmt::Display for CacheError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "proxy_cache 配置错误: {}", self.0)
    }
}

impl std::error::Error for CacheError {}

#[derive(Clone)]
struct Entry {
    status: StatusCode,
    headers: HeaderMap,
    body: Vec<u8>,
    /// 条目写入内存的时刻（`Instant`，用于过期判定）。
    stored: Instant,
    /// 条目写入的**墙钟时刻**（落盘后重启仍能算出 `Age` 与 `inactive`）。
    stored_at: SystemTime,
    ttl: Duration,
    /// `ETag`（`proxy_cache_revalidate` 用作 `If-None-Match`）。
    etag: Option<String>,
    /// `Last-Modified`（`proxy_cache_revalidate` 用作 `If-Modified-Since`）。
    last_modified: Option<String>,
    /// 被访问过多少次（nginx 的 `fcn->uses`）：`proxy_cache_min_uses` 用它决定
    /// "这条够不够格被命中"。
    uses: u32,
}

/// 惰性清扫每次写入最多扫描的条目数（游标轮转，摊还覆盖全表）。
const LAZY_SWEEP_SCAN: usize = 128;
/// 预算淘汰的抽样宽度：HashMap 迭代序随机，从中挑 `stored` 最旧者即近似 LRU。
const EVICT_SAMPLE: usize = 16;
/// 过期条目的保留宽限：给 `use_stale` / `revalidate` 的错误兜底留一个短窗口，
/// 窗口过后即可被惰性清扫回收。
const SWEEP_GRACE: Duration = Duration::from_secs(60);

struct Store {
    entries: HashMap<String, Entry>,
    bytes: usize,
    max_bytes: usize,
    /// 惰性清扫的轮转游标（每次写入前推一格，摊还覆盖全表）。
    sweep_cursor: usize,
}

impl Store {
    /// 惰性清扫（13 C-185）：旧实现只在单键 lookup 时惰性删除过期条目，
    /// 无人再访问的过期条目永远占着预算。现在借每次写入顺带扫一段，
    /// 回收"过期且超过 `SWEEP_GRACE`"的条目。
    fn lazy_sweep(&mut self) {
        let n = self.entries.len();
        if n == 0 {
            return;
        }
        // 小表（≤ 窗宽）一次全覆盖：HashMap 迭代序随机，"游标跳一条"的窗口
        // 会稳定漏掉某个条目（哪条被漏随进程的哈希种子随机，测试跨进程翻红）。
        // 大表才按游标轮转窗口摊还。
        let doomed: Vec<String> = if n <= LAZY_SWEEP_SCAN {
            self.entries
                .iter()
                .filter(|(_, e)| e.stored.elapsed() >= e.ttl + SWEEP_GRACE)
                .map(|(k, _)| k.clone())
                .collect()
        } else {
            self.sweep_cursor = self.sweep_cursor.wrapping_add(1) % n;
            let start = self.sweep_cursor;
            self.entries
                .iter()
                .skip(start)
                .take(LAZY_SWEEP_SCAN)
                .filter(|(_, e)| e.stored.elapsed() >= e.ttl + SWEEP_GRACE)
                .map(|(k, _)| k.clone())
                .collect()
        };
        for k in doomed {
            if let Some(old) = self.entries.remove(&k) {
                self.bytes = self.bytes.saturating_sub(entry_size(&k, &old));
            }
        }
    }

    /// 预算淘汰（13 C-185）：旧实现每淘汰一个条目就全表 O(n) 找最旧，且全程
    /// 持全局锁——洪峰下每次写入都付一次。改为在 `EVICT_SAMPLE` 个抽样里
    /// 挑 `stored` 最旧者逐个移出，直到预算内（HashMap 迭代序随机，
    /// 抽样即近似 LRU）。
    fn evict_into_budget(&mut self) {
        while self.bytes > self.max_bytes {
            let victim = self
                .entries
                .iter()
                .take(EVICT_SAMPLE)
                .min_by_key(|(_, e)| e.stored)
                .map(|(k, _)| k.clone());
            let Some(victim) = victim else { break };
            if let Some(old) = self.entries.remove(&victim) {
                self.bytes = self.bytes.saturating_sub(entry_size(&victim, &old));
            }
        }
    }
}

#[derive(Clone)]
/// `proxy_cache_lock` 的 leader 权（RAII；审计 R-2 / 13 C-182）。
///
/// 回源 future 被取消（TimeoutLayer 超时、panic 展开、客户端断开都会 drop
/// future）时，写在 `.await` 之后的 `release()` 永远不会执行——`inflight`
/// 条目就永久驻留：键含全部请求头，等于无上界的内存泄漏，且该键从此每个
/// 请求都白等一次 `lock_timeout`。改为 Drop 里 release：**取消即 drop，
/// drop 即释放**。正常路径用显式 `drop(guard)` 放在 `insert` 之后，
/// 保住"leader 先写缓存、再唤醒等待者"的顺序。
struct LeaderGuard {
    inner: Arc<Inner>,
    key: String,
    notify: Arc<Notify>,
}

impl Drop for LeaderGuard {
    fn drop(&mut self) {
        if let Ok(mut map) = self.inner.inflight.lock() {
            map.remove(&self.key);
        }
        self.notify.notify_waiters();
    }
}

#[derive(Clone)]
pub struct ProxyCache {
    inner: Arc<Inner>,
}

struct Inner {
    /// 全部可配置项（builder 逐项设置；`rebuild` 保留 store / 计数）。
    cfg: Config,
    store: Mutex<Store>,
    /// `proxy_cache_path` 的磁盘后端；`None` 时就是纯内存缓存。
    disk: Option<Arc<disk::DiskStore>>,
    hits: AtomicU64,
    misses: AtomicU64,
    /// 正在回源填充的键 → 完成通知（`Notify` + 结果是否可用）。
    inflight: Mutex<HashMap<String, Arc<Notify>>>,
}

impl fmt::Debug for ProxyCache {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProxyCache")
            .field("prefix", &self.inner.cfg.prefix)
            .field("ttl", &self.inner.cfg.ttl)
            .field("max_entry", &self.inner.cfg.max_entry)
            .field(
                "max_bytes",
                &self.inner.store.lock().map(|s| s.max_bytes).unwrap_or(0),
            )
            .finish()
    }
}

impl ProxyCache {
    pub fn new(max_bytes: usize) -> ProxyCache {
        ProxyCache {
            inner: Arc::new(Inner {
                cfg: Config::default(),
                disk: None,
                inflight: Mutex::new(HashMap::new()),
                store: Mutex::new(Store {
                    entries: HashMap::new(),
                    bytes: 0,
                    max_bytes,
                    sweep_cursor: 0,
                }),
                hits: AtomicU64::new(0),
                misses: AtomicU64::new(0),
            }),
        }
    }

    /// 改一项配置并重建（保持 store / 计数不变）。
    fn rebuild(&self, f: impl FnOnce(&mut Config)) -> ProxyCache {
        let mut cfg = self.inner.cfg.clone();
        f(&mut cfg);
        let max_bytes = self.inner.store.lock().map(|s| s.max_bytes).unwrap_or(0);
        ProxyCache {
            inner: Arc::new(Inner {
                cfg,
                disk: self.inner.disk.clone(),
                inflight: Mutex::new(HashMap::new()),
                store: Mutex::new(Store {
                    entries: HashMap::new(),
                    bytes: 0,
                    max_bytes,
                    sweep_cursor: 0,
                }),
                hits: AtomicU64::new(0),
                misses: AtomicU64::new(0),
            }),
        }
    }

    pub fn prefix(self, prefix: &str) -> Result<ProxyCache, CacheError> {
        if !prefix.starts_with('/') || prefix.contains('?') || prefix.contains('#') {
            return Err(CacheError(format!("非法缓存前缀 {prefix:?}")));
        }
        let prefix = prefix.trim_end_matches('/').to_string();
        Ok(self.rebuild(|cfg| cfg.prefix = Some(prefix)))
    }

    pub fn ttl(self, ttl: Duration) -> ProxyCache {
        self.rebuild(|cfg| cfg.ttl = ttl)
    }

    pub fn max_entry(self, bytes: usize) -> ProxyCache {
        self.rebuild(|cfg| cfg.max_entry = bytes)
    }

    /// `proxy_cache_methods`：允许缓存的请求方法。
    ///
    /// nginx 默认 `GET HEAD`。只接受 nginx 认可的方法名，
    /// 不认识的方法名 → `Err`（启动期拒绝，不猜）。
    pub fn cache_methods(self, methods: &str) -> Result<ProxyCache, CacheError> {
        let mut list = Vec::new();
        for token in methods.split_whitespace() {
            let method = CacheMethod::parse(token).ok_or_else(|| {
                CacheError(format!(
                    "无法识别的缓存方法 {token:?}（nginx 只接受 GET/HEAD/POST/PUT/DELETE/PATCH）"
                ))
            })?;
            list.push(method);
        }
        if list.is_empty() {
            return Err(CacheError("proxy_cache_methods 至少要一个方法".to_string()));
        }
        Ok(self.rebuild(|cfg| cfg.methods = list))
    }

    /// `proxy_cache_revalidate`：条目过期时带 `If-None-Match` / `If-Modified-Since`
    /// 回源做条件请求（nginx 默认 off）。
    pub fn revalidate(self, on: bool) -> ProxyCache {
        self.rebuild(|cfg| cfg.revalidate = on)
    }

    /// `proxy_cache_use_stale`：上游出错时是否仍返回陈旧内容。
    ///
    /// nginx 的取值：`off` / `error` / `timeout` / `invalid_header` / `updating`。
    /// 不认识的取值 → `Err`（启动期拒绝）。
    pub fn use_stale(self, value: &str) -> Result<ProxyCache, CacheError> {
        let mode = UseStale::parse(value)
            .ok_or_else(|| CacheError(format!("无法识别的 use_stale 取值 {value:?}")))?;
        Ok(self.rebuild(|cfg| cfg.use_stale = mode))
    }

    /// `proxy_cache_bypass`：命中这些条件就**不读缓存**（直接回源）。
    pub fn bypass(self, rule: CacheRule) -> ProxyCache {
        self.rebuild(|cfg| cfg.bypass.push(rule))
    }

    /// `proxy_no_cache`：命中这些条件的响应**不写入**缓存。
    pub fn no_cache(self, rule: CacheRule) -> ProxyCache {
        self.rebuild(|cfg| cfg.no_cache.push(rule))
    }

    /// `proxy_cache_purge`：`PURGE` 请求命中该条件时删除本请求对应键的条目。
    ///
    /// 语义对照第三方模块 `ngx_cache_purge`：它也是"按缓存键精确删除"，
    /// 不提供按 URL 前缀通配的能力；本实现同样只删精确键，并在响应里回
    /// `X-Cache: PURGED` / `PURGE-MISS` 便于验证。
    pub fn purge_rule(self, rule: CacheRule) -> ProxyCache {
        self.rebuild(|cfg| cfg.purge = Some(rule))
    }

    /// `proxy_cache_min_uses`：条目至少被用 N 次才对外可见。
    ///
    /// nginx 的口径（`ngx_http_file_cache_open`）：
    /// - `min_uses == 1`（默认）→ 第一次回源写出的条目**立刻**能被命中；
    /// - `min_uses > 1` → 条目要**被访问 N 次**才可命中；没达到时
    ///   nginx 回 `NGX_HTTP_CACHE_SCARCE`（**不缓存**这次响应，但会继续数次数）。
    ///
    /// 用途：防"缓存击穿"——只有被反复请求的热点才会真正进缓存。
    pub fn min_uses(mut self, n: u32) -> ProxyCache {
        self.inner = Arc::new(Inner {
            cfg: {
                let mut cfg = self.inner.cfg.clone();
                cfg.min_uses = n.max(1);
                cfg
            },
            disk: self.inner.disk.clone(),
            inflight: Mutex::new(HashMap::new()),
            store: Mutex::new(Store {
                entries: HashMap::new(),
                bytes: 0,
                max_bytes: self.inner.store.lock().map(|s| s.max_bytes).unwrap_or(0),
                sweep_cursor: 0,
            }),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
        });
        self
    }

    /// `proxy_cache_key`：自定义缓存键（nginx 变量语法）。
    ///
    /// 形如 `"$scheme$host$request_uri"`。变量名写错 → `Err`（构造期拒绝）。
    pub fn cache_key(self, spec: &str) -> Result<ProxyCache, CacheError> {
        let key = CacheKey::new(spec)?;
        Ok(self.rebuild(|cfg| cfg.cache_key = Some(key)))
    }

    /// `proxy_cache_path <dir> levels=1:2 inactive=... max_size=...`：磁盘持久化。
    ///
    /// 与 nginx 的差异（刻意记录）：
    /// - `keys_zone=name:size` **接受但忽略**：本实现是单进程，没有共享内存 zone，
    ///   容量仍由内存上限与 `max_size` 决定；
    /// - `use_temp_path` / `cleanup` / `min_free` / `manager_*` / `loader_*` 同样接受并忽略
    ///   （本实现用原子 rename 与同步淘汰，不需要独立的 manager/loader 进程）；
    /// - 文件名用**内容哈希**（128 位 FNV-1a）而不是 nginx 的 MD5，
    ///   `levels` 的目录形状保持一致。碰撞用文件头里的第二段哈希校验，撞了按未命中。
    ///
    /// 目录打不开或参数非法 → `Err`（启动期失败，不猜）。
    pub fn cache_path(self, spec: &str) -> Result<ProxyCache, CacheError> {
        let mut tokens = spec.split_whitespace();
        let dir = tokens
            .next()
            .ok_or_else(|| CacheError("proxy_cache_path 缺少缓存目录".to_string()))?;
        let mut dcfg = disk::DiskConfig::new(PathBuf::from(dir));
        for token in tokens {
            if let Some(v) = token.strip_prefix("levels=") {
                dcfg.levels = parse_levels(v)?;
            } else if let Some(v) = token.strip_prefix("max_size=") {
                dcfg.max_size = parse_size(v)?;
            } else if let Some(v) = token.strip_prefix("inactive=") {
                let secs = parse_duration_secs(v)
                    .ok_or_else(|| CacheError(format!("无法解析的 inactive 时长 {v:?}")))?;
                dcfg.inactive = Duration::from_secs(secs);
            } else if token.starts_with("keys_zone=")
                || token.starts_with("use_temp_path=")
                || token.starts_with("cleanup=")
                || token.starts_with("min_free=")
                || token.starts_with("manager_sleep=")
                || token.starts_with("manager_files=")
                || token.starts_with("manager_threshold=")
                || token.starts_with("loader_sleep=")
                || token.starts_with("loader_files=")
                || token.starts_with("loader_threshold=")
            {
                // 单进程实现没有对应的 manager/loader/zone 行为，显式接受并忽略。
            } else {
                return Err(CacheError(format!(
                    "无法识别的 proxy_cache_path 参数 {token:?}"
                )));
            }
        }
        let store = disk::DiskStore::open(dcfg.clone())
            .map_err(|e| CacheError(format!("缓存目录 {dir:?} 无法打开: {e}")))?;
        let mut cfg = self.inner.cfg.clone();
        cfg.disk = Some(dcfg);
        let max_bytes = self.inner.store.lock().map(|s| s.max_bytes).unwrap_or(0);
        Ok(ProxyCache {
            inner: Arc::new(Inner {
                cfg,
                disk: Some(Arc::new(store)),
                inflight: Mutex::new(HashMap::new()),
                store: Mutex::new(Store {
                    entries: HashMap::new(),
                    bytes: 0,
                    max_bytes,
                    sweep_cursor: 0,
                }),
                hits: AtomicU64::new(0),
                misses: AtomicU64::new(0),
            }),
        })
    }

    /// `proxy_cache_valid`：配置哪些状态码可缓存、各缓存多久。
    ///
    /// 形如 `"200 302 10m"` / `"any 1h"` / `"10m"`（nginx 默认集合 {200,301,302}）。
    /// 解析失败（非法状态码 / 非法时长）→ `Err`，**启动期**拒绝，不猜。
    pub fn cache_valid(self, spec: &str) -> Result<ProxyCache, CacheError> {
        let valid = CacheValid::parse(spec)?;
        Ok(self.rebuild(|cfg| cfg.cache_valid = valid))
    }

    /// 多条 `proxy_cache_valid` 累加（nginx 的数组型指令口径）。
    pub fn cache_valid_many(self, specs: &[String]) -> Result<ProxyCache, CacheError> {
        let mut merged = CacheValid::new();
        for spec in specs {
            merged.merge(CacheValid::parse(spec)?);
        }
        Ok(self.rebuild(|cfg| cfg.cache_valid = merged))
    }

    pub fn cache_authorized(self, on: bool) -> ProxyCache {
        self.rebuild(|cfg| cfg.cache_authorized = on)
    }

    /// `proxy_cache_lock on`：同一个键只允许**一个**请求回源填充，
    /// 其余并发请求等待它完成（nginx 的 request coalescing）。
    ///
    /// 为什么要有它：缓存击穿时 N 个并发请求会**同时**回源，
    /// 上游被打 N 倍；coalescing 把它们合成一次。
    /// 默认**关闭**（nginx 也是默认关）。
    pub fn lock(self, on: bool) -> ProxyCache {
        self.rebuild(|cfg| cfg.lock_on = on)
    }

    /// `proxy_cache_lock_timeout`：等待别人回源的最长时间（nginx 默认 5s）。
    ///
    /// 超时后**自己回源**——不能让一个卡住的上游把等待者全拖死。
    pub fn lock_timeout(self, timeout: Duration) -> ProxyCache {
        self.rebuild(|cfg| cfg.lock_timeout = timeout)
    }

    pub fn cache_cookies(self, on: bool) -> ProxyCache {
        self.rebuild(|cfg| cfg.cache_cookies = on)
    }

    /// nginx `slice <size>`：设置切片级缓存的每片字节数（如 `"1m"` / `"512k"`）。
    ///
    /// 复用 `parse_size`（支持 `k` / `m` / `g`，纯数字按字节）；`0` 或非法值在
    /// **构造期**报错（nginx 口径：不支持的参数一律拒绝，绝不静默忽略）。
    /// 设置后，可缓存的 GET/HEAD 单段 Range（或 [`ProxyCache::slice_start_arg`]）
    /// 才进入切片路径。
    pub fn slice(self, spec: &str) -> Result<ProxyCache, CacheError> {
        let size = parse_size(spec)?;
        if size == 0 {
            return Err(CacheError("slice 大小必须大于 0".to_string()));
        }
        Ok(self.rebuild(|cfg| cfg.slice_size = Some(size)))
    }

    /// `slice_start_arg <name>`：无 `Range` 头时，把查询参数 `?<name>=N` 当作
    /// Range 起点（等价 `Range: bytes=N-`）。
    ///
    /// 空名或含 `=` / `&` / `?` / `#` 等分隔符在构造期报错，避免拼出歧义 target。
    /// 与 [`ProxyCache::slice`] 相互独立，可任意顺序调用。
    pub fn slice_start_arg(self, name: &str) -> Result<ProxyCache, CacheError> {
        let name = name.trim();
        if name.is_empty() || name.chars().any(|c| matches!(c, '=' | '&' | '?' | '#')) {
            return Err(CacheError(format!(
                "非法的 slice_start_arg 参数名 {name:?}"
            )));
        }
        let name = name.to_string();
        Ok(self.rebuild(|cfg| cfg.slice_start_arg = Some(name)))
    }

    /// 当前切片配置（供配置层 / 测试观察）；未调用 [`ProxyCache::slice`] 时返回 `None`。
    pub fn slice_config(&self) -> Option<SliceConfig> {
        self.inner.cfg.slice_size.map(|size| SliceConfig {
            size,
            start_arg: self.inner.cfg.slice_start_arg.clone(),
        })
    }

    /// 装成中间件层（`&self` —— 不消耗缓存实例，便于测试里复用同一个缓存）。
    pub fn layer<S: Clone + Send + Sync + 'static>(&self) -> Arc<dyn Middleware<S>> {
        Arc::new(self.clone())
    }

    pub fn hits(&self) -> u64 {
        self.inner.hits.load(Ordering::Relaxed)
    }

    pub fn misses(&self) -> u64 {
        self.inner.misses.load(Ordering::Relaxed)
    }

    /// 缓存里当前的条目数（供测试与运维观察）。
    pub fn entry_count(&self) -> usize {
        self.inner
            .store
            .lock()
            .map(|s| s.entries.len())
            .unwrap_or(0)
    }

    pub fn clear(&self) {
        if let Ok(mut store) = self.inner.store.lock() {
            store.entries.clear();
            store.bytes = 0;
        }
    }

    /// 删除一个缓存键（`proxy_cache_purge` 的核心语义）。
    ///
    /// 同时清内存索引与磁盘落盘；返回是否真的删掉过条目。键的算法必须与
    /// 读写路径完全一致（`proxy_cache_key` 渲染结果），否则会出现
    /// "purge 成功但下一次仍然 HIT"的假象。
    ///
    /// 启用 `slice` 后还删除 `key + "\0slice="` 前缀的**全部分片键**：
    /// 切片基础键本身通常就是这里的 `key`，只删它会让已缓存的 206 分片残留。
    pub fn purge(&self, key: &str) -> bool {
        let mut removed = false;
        let slice_prefix = format!("{key}\0slice=");
        let mut slice_keys: Vec<String> = Vec::new();
        if let Ok(mut store) = self.inner.store.lock() {
            slice_keys = store
                .entries
                .keys()
                .filter(|k| k.starts_with(slice_prefix.as_str()))
                .cloned()
                .collect();
            if let Some(entry) = store.entries.remove(key) {
                store.bytes = store.bytes.saturating_sub(entry_size(key, &entry));
                removed = true;
            }
            for k in &slice_keys {
                if let Some(entry) = store.entries.remove(k) {
                    store.bytes = store.bytes.saturating_sub(entry_size(k, &entry));
                    removed = true;
                }
            }
        }
        if let Some(disk) = &self.inner.disk {
            if disk.remove(key) {
                removed = true;
            }
            // 分片正常只落内存；仍逐键尝试删除，清掉可能存在的历史落盘分片。
            for k in &slice_keys {
                if disk.remove(k) {
                    removed = true;
                }
            }
        }
        removed
    }

    /// 认领这个键的回源权。
    ///
    /// 返回 `(通知器, 是否是第一个)`：第一个拿到 `true`（它去回源），
    /// 其余拿到 `false`（等通知）。
    fn claim(&self, key: &str) -> (Arc<Notify>, bool) {
        let Ok(mut map) = self.inner.inflight.lock() else {
            // 锁坏了：退化成"没人认领"（自己回源），别把请求卡住
            return (Arc::new(Notify::new()), true);
        };
        if let Some(existing) = map.get(key) {
            return (Arc::clone(existing), false);
        }
        let notify = Arc::new(Notify::new());
        map.insert(key.to_string(), Arc::clone(&notify));
        (notify, true)
    }

    /// 从磁盘把条目拉进内存（不存在或已过期于 `inactive` 时什么也不做）。
    ///
    /// 磁盘是持久层，内存是热路径；两次请求之间进程重启后，第一次 miss 会走
    /// 这里把条目捡回来，后续请求继续走内存。
    fn hydrate_from_disk(&self, key: &str) {
        let Some(disk) = &self.inner.disk else {
            return;
        };
        let Some(entry) = disk.load(key) else {
            return;
        };
        let size = entry_size(key, &entry);
        let Ok(mut store) = self.inner.store.lock() else {
            return;
        };
        if store.entries.contains_key(key) || size > store.max_bytes {
            return;
        }
        store.bytes += size;
        store.entries.insert(key.to_string(), entry);
    }

    fn scope_matches(&self, req: &Request) -> bool {
        self.inner.cfg.prefix.as_deref().is_none_or(|prefix| {
            let path = req.uri().decoded_path();
            path.strip_prefix(prefix)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
        })
    }

    fn base_key(&self, req: &Request) -> String {
        // `proxy_cache_key`：自定义键优先。写方法的请求体维度仍必须附加，
        // 否则 `$scheme$host$uri` 这类常见配置会让不同 POST 共用同一响应。
        if self.inner.cfg.cache_key.is_some() {
            return self.render_custom_key(req, None);
        }
        // 默认键（nginx 的 `$scheme$proxy_host$request_uri` 在单上游场景下的等价物）：
        // 协议 + Host + 完整请求目标，再按排序后的请求头做变体区分。
        let headers: Vec<(String, String)> = req
            .headers()
            .iter()
            .map(|(name, value)| {
                (
                    name.as_str().to_ascii_lowercase(),
                    String::from_utf8_lossy(value).into_owned(),
                )
            })
            .collect();
        self.assemble_key(req, headers, None)
    }

    /// 自定义模板与安全后缀的唯一拼接入口，保证读写和 PURGE 不各算一套。
    /// `method_override` 仅用于把 PURGE 还原成它要清除的 GET 条目。
    fn render_custom_key(&self, req: &Request, method_override: Option<&str>) -> String {
        let custom = self
            .inner
            .cfg
            .cache_key
            .as_ref()
            .expect("调用前已确认自定义键存在");
        let mut key = custom.render_with_method_override(req, method_override);
        if self
            .inner
            .cfg
            .methods
            .iter()
            .any(|m| !matches!(m, CacheMethod::Get | CacheMethod::Head))
        {
            let method = method_override.unwrap_or_else(|| {
                if *req.method() == Method::Head {
                    "GET"
                } else {
                    req.method().as_str()
                }
            });
            // GET/HEAD 沿用历史键，避免仅因开启写缓存就把全部热条目判为冷；
            // 只有非只读方法需要新增隔离维度。
            if !matches!(method, "GET" | "HEAD") {
                key.push_str("\0method=");
                key.push_str(method);
            }
        }
        // PURGE 没有原请求体，只能定位 GET 条目；写方法条目的清除仍由各自
        // 方法名精确区分，不能用 PURGE 的空 body 摘要去猜测。
        if method_override.is_none() && self.body_participates_in_key(req) {
            append_body_fingerprint(&mut key, req);
        }
        key
    }

    /// `PURGE` 的键推导：默认键含请求头，而触发用的 cookie/头本身会改变键。
    ///
    /// nginx 的 `proxy_cache_purge` 用**与 GET 相同**的 `proxy_cache_key`；按默认键
    /// （本项目把请求头纳入变体区分）直接算 PURGE 请求会因触发变量自己而错位。
    /// 因此这里剔除触发用的那一个 cookie（保留同一 Cookie 头里的其它 cookie），
    /// 或剔除触发用的那一个请求头，其余完全按默认键口径。自定义 `proxy_cache_key`
    /// 仍按模板原样渲染——那是配置作者显式声明的事实，不做猜测性改写。
    fn purge_key(&self, req: &Request, rule: &CacheRule) -> String {
        if self.inner.cfg.cache_key.is_some() {
            // PURGE 推导 GET 键；自定义模板也必须经过与写入相同的方法后缀，
            // 否则启用写方法后 purge 会算出一个永远不存在的键。
            return self.render_custom_key(req, Some("GET"));
        }
        let mut headers: Vec<(String, String)> = Vec::new();
        for (name, value) in req.headers().iter() {
            let lower = name.as_str().to_ascii_lowercase();
            let raw = String::from_utf8_lossy(value).into_owned();
            match rule.source {
                RuleSource::Header if lower == rule.name => continue,
                RuleSource::Cookie if lower == "cookie" => {
                    // 只摘掉触发用 cookie；其它 cookie 仍参与键，避免误删别的变体
                    let kept: Vec<&str> = raw
                        .split(';')
                        .map(str::trim)
                        .filter(|part| {
                            part.split_once('=')
                                .map(|(k, _)| k.trim() != rule.name)
                                .unwrap_or(true)
                        })
                        .collect();
                    if kept.is_empty() {
                        continue;
                    }
                    headers.push((lower, kept.join("; ")));
                    continue;
                }
                _ => {}
            }
            headers.push((lower, raw));
        }
        // PURGE 与 nginx 同口径：推导 GET 的键，而不是带 PURGE 方法名的新键。
        self.assemble_key(req, headers, Some("GET"))
    }

    fn assemble_key(
        &self,
        req: &Request,
        mut headers: Vec<(String, String)>,
        method_override: Option<&str>,
    ) -> String {
        // 首段是真实协议（`TlsEstablished`），不是硬编码的 http：
        // 否则同一个 ProxyCache 同时服务 TLS 与明文端点时，https 的响应会命中
        // http 的条目（绝对 Location、HSTS/Secure Cookie、按协议渲染的正文都会串）。
        let mut key = format!(
            "{}\0{}\0{}",
            scheme_of(req),
            req.host().unwrap_or(""),
            req.uri().path_and_query()
        );
        // 默认键的 GET/HEAD 共键是刻意的（HEAD 只读不写）。但运维一旦通过
        // `cache_methods` 启用写方法，方法必须进键：否则 DELETE 的响应能命中
        // GET 的条目，或 GET 命中 DELETE 的条目导致"删除成功但没真删"。
        let writes_cacheable = self.inner.cfg.methods.iter().any(|m| {
            !matches!(m, CacheMethod::Get | CacheMethod::Head)
        });
        if writes_cacheable {
            let method = method_override.unwrap_or_else(|| {
                if *req.method() == Method::Head {
                    "GET"
                } else {
                    req.method().as_str()
                }
            });
            key.push_str("\0method=");
            key.push_str(method);
            // 方法进键还不够：POST/PUT/PATCH 的语义通常由 body 决定。
            // 只对非只读方法附加，避免改变既有 GET 条目/磁盘键。
            if method_override.is_none() && !matches!(req.method(), Method::Get | Method::Head) {
                append_body_fingerprint(&mut key, req);
            }
        }
        headers.sort();
        for (name, value) in headers {
            key.push('\0');
            key.push_str(&name);
            key.push('=');
            key.push_str(&value);
        }
        key
    }

    /// 当前配置是否要求把请求体纳入键。
    fn body_participates_in_key(&self, req: &Request) -> bool {
        self.inner
            .cfg
            .methods
            .iter()
            .any(|m| !matches!(m, CacheMethod::Get | CacheMethod::Head))
            && !matches!(req.method(), Method::Get | Method::Head)
    }

    /// 构造"剔除 `Range` 头与 start 参数"的请求副本。
    ///
    /// 切片基础键（`base_key`）与逐片回源 target 都基于它，才能做到"不同 Range /
    /// 不同 start 值共用同一组分片"，又不把 `Range` 头或 start 参数编进键里造成碎片化。
    fn canonical_slice_request(&self, req: &Request) -> Request {
        let mut headers = req.headers().clone();
        // 重复 Range 也必须全部剔除；否则首行删掉后另一行仍参与上游回源，
        // 同一个切片基础键可能对应不同的实体字节范围。
        headers.remove_all(KnownHeader::Range);
        let target = match &self.inner.cfg.slice_start_arg {
            Some(arg) => strip_query_arg(req.uri().path(), req.uri().query(), arg),
            None => req.uri().path_and_query(),
        };
        // 保留已物化的请求体（Bytes clone 只增加引用计数）：POST 分片键也
        // 必须含 body 摘要。流式/文件体不会进入分片缓存（入口已绕过）。
        let body = match req.body() {
            Body::Fixed(bytes) => Body::Fixed(bytes.clone()),
            _ => Body::Empty,
        };
        let mut canonical = Request::build(req.method().clone(), &target, headers, body)
            .unwrap_or_else(|| Request::get(&target));
        // 规范化副本参与 `base_key` 与回源；若丢掉 TLS 事实，HTTPS 分片会
        // 按 http 计算缓存键，和同 Host/URI 的明文分片串味。
        canonical.inherit_connection_facts_from(req);
        canonical
    }

    /// 判定本次请求是否走切片路径，并推导分片计划；`None` = 透传到普通缓存路径。
    ///
    /// 生效条件：`slice` 已配置 + GET/HEAD + 单段 Range（或 start 参数）+
    /// 片数不超过 `MAX_SLICE_PIECES`。方法可缓存性与 scope 由 `handle` 先行保证。
    fn slice_plan(&self, req: &Request) -> Option<SlicePlan> {
        let size = self.inner.cfg.slice_size?;
        if !matches!(req.method(), Method::Get | Method::Head) {
            return None;
        }
        let (client_start, client_end) = match req.headers().get(KnownHeader::Range) {
            // 有 Range 但多段 / 非法 → 透传，不切片。
            Some(range) => parse_single_range(range)?,
            None => {
                let arg = self.inner.cfg.slice_start_arg.as_deref()?;
                (start_arg_value(req, arg)?, None)
            }
        };
        let first = (client_start / size) * size;
        let pieces: Vec<(u64, u64)> = match client_end {
            Some(end) => {
                if end < client_start {
                    return None;
                }
                // `end >= first`，除法不会溢出；`+1` 仍用 saturating 兜住 `end` 取
                // u64::MAX 且 size==1 这类极端输入。
                let count = ((end - first) / size).saturating_add(1);
                if count > MAX_SLICE_PIECES {
                    return None; // 超出上限 → 透传
                }
                (0..count)
                    .map(|i| {
                        let s = first.saturating_add(i.saturating_mul(size));
                        (s, s.saturating_add(size - 1))
                    })
                    .collect()
            }
            None => {
                // open-ended：预生成上限片数，靠"短片 / 416 / 200"提前收尾；
                // 若全满仍未收尾，由 `handle_slice` 透传。
                (0..MAX_SLICE_PIECES)
                    .map(|i| {
                        let s = first.saturating_add(i.saturating_mul(size));
                        (s, s.saturating_add(size - 1))
                    })
                    .collect()
            }
        };
        let canonical = self.canonical_slice_request(req);
        let base = self.base_key(&canonical);
        Some(SlicePlan {
            size,
            first,
            pieces,
            client_start,
            client_end,
            base,
            sub_target: canonical.uri().path_and_query(),
            sub_headers: canonical.headers().clone(),
            connection: req.connection_facts(),
            open_ended: client_end.is_none(),
        })
    }

    /// 强制缓存一片 206 响应。
    ///
    /// 为什么不用 `insert`：`insert` 的状态码白名单不含 206
    /// （nginx 默认不缓存 206），而 slice 恰恰要把 206 分片当作缓存单元，
    /// 所以这里绕过状态码过滤，只保留"报体可缓存"的基本检查。
    /// 分片只落内存：`disk` 后端没有按键前缀枚举的 API（不改 `disk.rs`），
    /// 让分片常驻内存才能让 `purge` 可靠地删掉"基础键 + 同前缀切片键"。
    /// 调用点保证 HEAD 请求不会走到这里（HEAD 只读不写，见 `handle_slice`）。
    fn insert_slice_piece(&self, key: &str, resp: &Response) {
        // 与 insert() 同口径：自定义 key 模板没有把全部请求头编进键，
        // 带 Vary 的分片必须放弃写入。否则同 URI/Range 但不同
        // Accept-Encoding 的请求会共用一条记录，而 build_partial 还会
        // 丢掉 Content-Encoding —— 静默的变体串包。
        if self.inner.cfg.cache_key.is_some() && resp.headers().get(KnownHeader::Vary).is_some() {
            return;
        }
        if resp.headers().get(KnownHeader::SetCookie).is_some() {
            return;
        }
        if response_forbids_caching(resp) || response_vary_star(resp) {
            return;
        }
        let Some(body) = resp.body().as_bytes() else {
            return;
        };
        if body.len() > self.inner.cfg.max_entry {
            return;
        }
        let mut headers = resp.headers().clone();
        for name in [
            KnownHeader::Connection,
            KnownHeader::KeepAlive,
            KnownHeader::TransferEncoding,
            KnownHeader::Upgrade,
            KnownHeader::Trailer,
        ] {
            headers.remove(name);
        }
        let entry = Entry {
            status: resp.status(),
            headers,
            body: body.to_vec(),
            stored: Instant::now(),
            stored_at: SystemTime::now(),
            ttl: self.inner.cfg.ttl,
            etag: None,
            last_modified: None,
            uses: 1,
        };
        let size = entry_size(key, &entry);
        let Ok(mut store) = self.inner.store.lock() else {
            return;
        };
        if size > store.max_bytes {
            return;
        }
        if let Some(old) = store.entries.insert(key.to_string(), entry) {
            store.bytes = store.bytes.saturating_sub(entry_size(key, &old));
        }
        store.bytes += size;
        // 惰性清扫 + 抽样淘汰（13 C-185）：借本次写入回收过期条目，
        // 再把预算压回上限内——两条路径都不再做全表 O(n) 扫描。
        store.lazy_sweep();
        store.evict_into_budget();
    }

    /// 用已取到的分片字节组装客户端要的 206 响应。
    fn build_partial(
        plan: &SlicePlan,
        data: Vec<u8>,
        total: Option<u64>,
        final_end: u64,
        cache_status: &str,
        src_headers: Option<HeaderMap>,
    ) -> Response {
        let total = total
            .map(|t| t.to_string())
            .unwrap_or_else(|| "*".to_string());
        let cr = format!("bytes {}-{}/{}", plan.client_start, final_end, total);
        let mut builder = Response::builder()
            .status(StatusCode::PARTIAL_CONTENT)
            .version(Version::Http11)
            .header(KnownHeader::ContentRange, cr)
            .header(KnownHeader::ContentLength, data.len() as u64)
            .header(KnownHeader::AcceptRanges, "bytes")
            .header("x-cache", cache_status);
        // 保留上游第一片的 Content-Type 之类的实体头（有则用）。
        if let Some(h) = src_headers
            && let Some(ct) = h.get(KnownHeader::ContentType)
        {
            builder = builder.header(KnownHeader::ContentType, ct.to_vec());
        }
        builder.body(Body::fixed(data))
    }

    /// 切片路径：逐片查缓存 / 回源，再组装 206。
    async fn handle_slice<S>(
        &self,
        req: Request,
        next: Next<'_, S>,
        plan: SlicePlan,
        bypassed: bool,
        skip_store: bool,
    ) -> Response
    where
        S: Clone + Send + Sync + 'static,
    {
        // HEAD 只读不写：与 `handle` 的普通路径同一口径——HEAD 与 GET 共用同一个
        // 缓存键（键里不含方法名），HEAD 触发的回源结果一律不入缓存，避免同键的
        // 空报体条目毒化后续 GET。分片的回源子请求虽然是 GET（`slice_sub_request`
        // 固定用 GET，字节本身是真实的），但这里仍统一"HEAD 不写"，让"客户端方法
        // 决定写不写缓存"只有一条规则；HEAD + Range 的客户端罕见，代价可忽略。
        // HEAD 仍可命中 GET 先前写入的分片/条目（读取路径不受影响）。
        let head_only = req.method() == &Method::Head;
        let mut bodies: Vec<Vec<u8>> = Vec::new();
        let mut total: Option<u64> = None;
        let mut first_headers: Option<HeaderMap> = None;
        let mut all_hit = true;
        let mut ended_early = false;

        for &(s, e) in &plan.pieces {
            let key = slice_piece_key(&plan.base, s, e);
            // 命中分片：直接用缓存里的整片字节（当初存的就是 206 响应）。
            let cached = if bypassed { None } else { self.lookup(&key) };
            if let Some(hit) = cached {
                if total.is_none() {
                    total = content_range_total(hit.headers());
                }
                if first_headers.is_none() {
                    first_headers = Some(hit.headers().clone());
                }
                let body = hit.body().as_bytes().unwrap_or(&[]).to_vec();
                let short = (body.len() as u64) < plan.size;
                bodies.push(body);
                if short {
                    ended_early = true; // 短片 = 文件末尾（open-ended 收尾）
                    break;
                }
                continue;
            }

            all_hit = false;
            let resp = next.clone().run(slice_sub_request(&plan, s, e)).await;
            match resp.status().as_u16() {
                206 => {
                    if total.is_none() {
                        total = content_range_total(resp.headers());
                    }
                    if first_headers.is_none() {
                        first_headers = Some(resp.headers().clone());
                    }
                    let body = resp.body().as_bytes().unwrap_or(&[]).to_vec();
                    let short = (body.len() as u64) < plan.size;
                    // 强制缓存 206 分片（不受状态码白名单限制；仍尊重 no_cache
                    // 与 head_only——HEAD 只读不写，见函数开头的注释）。
                    if !skip_store && !head_only {
                        self.insert_slice_piece(&key, &resp);
                    }
                    bodies.push(body);
                    if short {
                        ended_early = true;
                        break;
                    }
                }
                200 => {
                    // 上游忽略 Range：整条目按普通路径缓存，再按客户端 Range 切片返回。
                    if first_headers.is_none() {
                        first_headers = Some(resp.headers().clone());
                    }
                    // 整条目按普通路径写入同样受 head_only 约束：条目键与 GET
                    // 共用，HEAD 触发的回源结果一律不入缓存。
                    if !skip_store && !head_only {
                        self.insert(&plan.base, &resp);
                    }
                    let full = resp.body().as_bytes().unwrap_or(&[]);
                    let from = (plan.client_start as usize).min(full.len());
                    let to = match plan.client_end {
                        Some(end) => (end.saturating_add(1) as usize).min(full.len()),
                        None => full.len(),
                    };
                    let data = if from < to {
                        full[from..to].to_vec()
                    } else {
                        Vec::new()
                    };
                    let final_end = if data.is_empty() {
                        plan.client_start
                    } else {
                        plan.client_start
                            .saturating_add(data.len() as u64)
                            .saturating_sub(1)
                    };
                    self.inner.misses.fetch_add(1, Ordering::Relaxed);
                    return Self::build_partial(
                        &plan,
                        data,
                        Some(full.len() as u64),
                        final_end,
                        "MISS",
                        first_headers,
                    );
                }
                416 => {
                    // 越界：已取到的片就是全部，停止回源。
                    ended_early = true;
                    break;
                }
                _ => {
                    // 上游异常：放弃组装，原样返回，避免写出半套不一致的分片。
                    return resp;
                }
            }
        }

        // open-ended 且用满上限片仍未自然收尾 → 超出保护上限，透传原请求。
        if plan.open_ended && !ended_early && bodies.len() == plan.pieces.len() {
            return next.clone().run(req).await;
        }

        let mut assembled = Vec::new();
        for b in &bodies {
            assembled.extend_from_slice(b);
        }
        // 裁掉对齐产生的多余前缀（client_start - first）。
        let off = (plan.client_start - plan.first) as usize;
        let mut data = if off < assembled.len() {
            assembled[off..].to_vec()
        } else {
            Vec::new()
        };
        if let Some(end) = plan.client_end {
            let want = (end - plan.client_start).saturating_add(1) as usize;
            data.truncate(want);
        }
        let final_end = if data.is_empty() {
            plan.client_start
        } else {
            plan.client_start
                .saturating_add(data.len() as u64)
                .saturating_sub(1)
        };
        if all_hit {
            self.inner.hits.fetch_add(1, Ordering::Relaxed);
        } else {
            self.inner.misses.fetch_add(1, Ordering::Relaxed);
        }
        let cache_status = if all_hit { "HIT" } else { "MISS" };
        Self::build_partial(&plan, data, total, final_end, cache_status, first_headers)
    }

    /// 取一个**已过期**的条目（`proxy_cache_use_stale` 用）。
    ///
    /// nginx 的语义是"上游出错时仍返回陈旧内容"；过期条目平时不会被 `lookup` 返回，
    /// 只有走 stale 分支时才用。
    /// 取陈旧条目里的校验器（`proxy_cache_revalidate` 用）。
    fn stale_validators(&self, key: &str) -> Option<(Option<String>, Option<String>)> {
        self.hydrate_from_disk(key);
        let store = self.inner.store.lock().ok()?;
        let entry = store.entries.get(key)?;
        Some((entry.etag.clone(), entry.last_modified.clone()))
    }

    fn lookup_stale(&self, key: &str) -> Option<Response> {
        self.hydrate_from_disk(key);
        let store = self.inner.store.lock().ok()?;
        let entry = store.entries.get(key)?;
        let mut headers = entry.headers.clone();
        headers.insert("x-cache", "STALE");
        headers.insert("age", entry.stored.elapsed().as_secs());
        let mut builder = Response::builder()
            .status(entry.status)
            .version(Version::Http11);
        for (name, value) in headers.iter() {
            builder = builder.header(name.clone(), value.to_vec());
        }
        Some(builder.body(Body::fixed(entry.body.clone())))
    }

    fn lookup(&self, key: &str) -> Option<Response> {
        self.hydrate_from_disk(key);
        let mut store = self.inner.store.lock().ok()?;
        let entry = store.entries.get_mut(key)?;
        // `proxy_cache_min_uses`：条目得被访问够次数才可命中。
        //
        // nginx 的完整流程（`ngx_http_file_cache_exists` + `_open`）：
        // 计数在**查找**时递增；`uses >= min_uses` 让 `exists()` 返回 NGX_OK，
        // 但那次请求走的是"文件不存在 → DECLINED → 回源并写入"——
        // **首次命中发生在第 `min_uses + 1` 次请求**（`uses` 严格大于门槛）。
        // 达到门槛之前响应**不被缓存**（nginx 的 SCARCE / cacheable=0）。
        let min_uses = self.inner.cfg.min_uses.max(1);
        entry.uses = entry.uses.saturating_add(1);
        if entry.uses <= min_uses {
            return None;
        }
        if entry.stored.elapsed() >= entry.ttl {
            // 过期了。
            //
            // `proxy_cache_use_stale` 开着时**保留**这条陈旧条目（上游一挂就靠它顶上）；
            // `proxy_cache_revalidate` 也要留着（要拿它的 ETag / Last-Modified 做条件请求）。
            // 两者都没开则直接删掉，不占容量。
            let keep_stale = self.inner.cfg.use_stale != UseStale::Off || self.inner.cfg.revalidate;
            if !keep_stale && let Some(expired) = store.entries.remove(key) {
                store.bytes = store.bytes.saturating_sub(entry_size(key, &expired));
            }
            return None;
        }
        let mut headers = entry.headers.clone();
        headers.insert("x-cache", "HIT");
        headers.insert("age", entry.stored.elapsed().as_secs());
        let mut builder = Response::builder()
            .status(entry.status)
            .version(Version::Http11);
        for (name, value) in headers.iter() {
            builder = builder.header(name.clone(), value.to_vec());
        }
        Some(builder.body(Body::fixed(entry.body.clone())))
    }

    /// `proxy_no_cache`：命中这些条件的响应不写入缓存。
    ///
    /// nginx 的 `proxy_no_cache` 按**响应**判定（`$cookie_xxx` 之类看的是请求里的变量，
    /// 但 `$upstream_http_xxx` 看的是响应头）。本仓只支持请求侧的规则，
    /// 响应侧的变量需要上游响应头，暂不支持（见 14 §4）。
    fn no_cache_hit(&self, req: &Request) -> bool {
        self.inner.cfg.no_cache.iter().any(|rule| rule.matches(req))
    }

    fn insert(&self, key: &str, resp: &Response) {
        let status = resp.status();
        // `proxy_cache_valid`：配了表就**只**按表里的状态码缓存；
        // 没配表才走 nginx 的默认可缓存集合。
        let ttl = match self.inner.cfg.cache_valid.validity(status.as_u16()) {
            Some(ttl) => ttl,
            None => {
                if !self.inner.cfg.cache_valid.is_empty() {
                    return; // 表里没有这个状态码 → 不缓存
                }
                if !matches!(
                    status.as_u16(),
                    200 | 203 | 204 | 300 | 301 | 302 | 404 | 410
                ) {
                    return;
                }
                // 走上游的 `Cache-Control: max-age` / `Expires`，没有就用默认 TTL
                cache_ttl(resp).unwrap_or(self.inner.cfg.ttl)
            }
        };
        if ttl.is_zero() {
            return;
        }
        if resp.headers().get(KnownHeader::SetCookie).is_some() {
            return;
        }
        if response_forbids_caching(resp) || response_vary_star(resp) {
            return;
        }
        // 自定义 `proxy_cache_key` 下的 Vary 盲区：默认键（`assemble_key`）已把
        // **全部请求头**编进键里，Vary 声明的变体维度天然分键；自定义键只按模板
        // 渲染，无法保证 Vary 涉及的请求头进了键——不同变体（如 gzip / identity
        // 的 `Accept-Encoding`）会共用一个条目，变体串包。nginx 是按 Vary 逐变体
        // 分文件存储，完整的变体管理是另一个量级；这里宁可不满足存也不冒串包的
        // 风险：自定义键 + 任何 Vary → 跳过写入（`Vary: *` 已在上面统一拒绝）。
        // 默认键路径行为不变（仍只拒绝 `Vary: *`）。
        if self.inner.cfg.cache_key.is_some() && resp.headers().get(KnownHeader::Vary).is_some() {
            return;
        }
        let Some(body) = resp.body().as_bytes() else {
            return;
        };
        if body.len() > self.inner.cfg.max_entry {
            return;
        }
        let mut headers = resp.headers().clone();
        for name in [
            KnownHeader::Connection,
            KnownHeader::KeepAlive,
            KnownHeader::TransferEncoding,
            KnownHeader::Upgrade,
            KnownHeader::Trailer,
        ] {
            headers.remove(name);
        }
        let etag = headers
            .get(KnownHeader::Etag)
            .map(|v| String::from_utf8_lossy(v).into_owned());
        let last_modified = headers
            .get(KnownHeader::LastModified)
            .map(|v| String::from_utf8_lossy(v).into_owned());
        // nginx 的口径：新条目的 `uses` 从 1 开始（`fcn->uses = 1`）；
        // **覆盖已有条目时计数不重置** —— 否则 `min_uses` 的门槛永远达不到
        // （每次回源都把计数打回 1，条目永远"不够格"）。
        let uses = self
            .inner
            .store
            .lock()
            .ok()
            .and_then(|store| store.entries.get(key).map(|old| old.uses))
            .unwrap_or(1);
        let entry = Entry {
            status,
            headers,
            body: body.to_vec(),
            stored: Instant::now(),
            stored_at: SystemTime::now(),
            ttl,
            etag,
            last_modified,
            uses,
        };
        let size = entry_size(key, &entry);
        // 先落盘再进内存：磁盘写失败不影响本次响应，但下一次重启就少一条。
        if let Some(disk) = &self.inner.disk {
            let _ = disk.store(key, &entry);
        }
        let Ok(mut store) = self.inner.store.lock() else {
            return;
        };
        if size > store.max_bytes {
            return;
        }
        if let Some(old) = store.entries.insert(key.to_string(), entry) {
            store.bytes = store.bytes.saturating_sub(entry_size(key, &old));
        }
        store.bytes += size;
        // 惰性清扫 + 抽样淘汰（13 C-185）：借本次写入回收过期条目，
        // 再把预算压回上限内——两条路径都不再做全表 O(n) 扫描。
        store.lazy_sweep();
        store.evict_into_budget();
    }
}

/// 条目内存记账：键 + 报体 + 头部 + 表节点开销估计（13 C-185）。
///
/// **键必须计入**：默认键（`assemble_key`）把全部请求头编进键里，键本身可能
/// 比响应头部还长；漏掉它会让 bytes 系统性低估。
fn entry_size(key: &str, entry: &Entry) -> usize {
    key.len()
        + 64
        + entry.body.len()
        + entry
            .headers
            .iter()
            .map(|(n, v)| n.as_str().len() + v.len())
            .sum::<usize>()
}

/// `levels=1:2`：每层取 1 或 2 位十六进制，最多 3 层（与 nginx 一致）。
fn parse_levels(spec: &str) -> Result<Vec<usize>, CacheError> {
    let mut out = Vec::new();
    for token in spec.split(':') {
        let width: usize = token
            .parse()
            .map_err(|_| CacheError(format!("非法的 levels 分段 {token:?}（应为 1 或 2）")))?;
        if !(1..=2).contains(&width) {
            return Err(CacheError(format!(
                "非法的 levels 分段 {token:?}（nginx 只接受 1 或 2）"
            )));
        }
        out.push(width);
    }
    if out.is_empty() || out.len() > 3 || out.iter().sum::<usize>() >= 32 {
        return Err(CacheError(format!("非法的 levels {spec:?}")));
    }
    Ok(out)
}

/// `max_size=10m` 这类容量写法（支持 k/m/g，大小写不敏感）。
fn parse_size(spec: &str) -> Result<u64, CacheError> {
    let spec = spec.trim();
    let (digits, mult) = match spec.as_bytes().last() {
        Some(b'k' | b'K') => (&spec[..spec.len() - 1], 1024u64),
        Some(b'm' | b'M') => (&spec[..spec.len() - 1], 1024 * 1024),
        Some(b'g' | b'G') => (&spec[..spec.len() - 1], 1024 * 1024 * 1024),
        _ => (spec, 1),
    };
    let value: u64 = digits
        .parse()
        .map_err(|_| CacheError(format!("非法的容量 {spec:?}")))?;
    value
        .checked_mul(mult)
        .ok_or_else(|| CacheError(format!("容量 {spec:?} 溢出")))
}

/// 把请求体摘要追加到缓存键。框架入口通常已把请求体物化为 `Body::Fixed`；
/// 流式/文件体无法安全地在不消费请求的情况下重放，用明确的不可缓存标记，
/// 由调用方绕过缓存，绝不能把它们当成空 body 造成跨请求串味。
fn append_body_fingerprint(key: &mut String, req: &Request) {
    use std::fmt::Write as _;
    key.push_str("\0body-sha256=");
    match req.body().as_bytes() {
        Some(bytes) => {
            let digest = xorevia_basic_auth::sha256(bytes);
            for b in digest {
                let _ = write!(key, "{b:02x}");
            }
        }
        None => key.push_str("unavailable-not-cacheable"),
    }
}

/// 任一同名 `Cache-Control` 行禁止缓存，都必须跳过存储；不能只看第一行。
fn response_forbids_caching(resp: &Response) -> bool {
    resp.headers()
        .get_all(KnownHeader::CacheControl)
        .iter()
        .any(|value| {
            let cc = String::from_utf8_lossy(value).to_ascii_lowercase();
            cc.contains("no-store") || cc.contains("private") || cc.contains("no-cache")
        })
}

/// 任一 `Vary` 字段中的 `*` 都禁止缓存；它可以与其它值以逗号共存。
fn response_vary_star(resp: &Response) -> bool {
    resp.headers().get_all(KnownHeader::Vary).iter().any(|v| {
        String::from_utf8_lossy(v)
            .split(',')
            .any(|token| token.trim() == "*")
    })
}

fn cache_ttl(resp: &Response) -> Option<Duration> {
    let cc_values: Vec<&[u8]> = resp.headers().get_all(KnownHeader::CacheControl);
    if cc_values.is_empty() {
        return None;
    }
    // 同名多行是彼此独立的指令字段；任何一行给出 max-age 都参与 TTL 判定，
    // 而安全判定在 `insert` 中对全部值执行。
    let cc = cc_values
        .iter()
        .map(|v| String::from_utf8_lossy(v).to_ascii_lowercase())
        .collect::<Vec<_>>()
        .join(", ");
    for token in cc.split(',') {
        if let Some(v) = token.trim().strip_prefix("max-age=")
            && let Ok(secs) = v.trim().parse::<u64>()
        {
            return Some(Duration::from_secs(secs));
        }
    }
    None
}

impl<S> Middleware<S> for ProxyCache
where
    S: Clone + Send + Sync + 'static,
{
    fn handle<'a>(&'a self, req: Request, next: Next<'a, S>) -> BoxFuture<'a, Response> {
        let this = self.clone();
        std::boxed::Box::pin(async move {
            // `proxy_cache_purge`：PURGE 是自定义方法（`Method::Extension`），
            // 不参与普通缓存读写；命中条件时按同一键模板算键并删除。
            if let Some(rule) = &this.inner.cfg.purge
                && req.method().as_bytes() == b"PURGE"
                && rule.matches(&req)
            {
                let key = this.purge_key(&req, rule);
                let removed = this.purge(&key);
                let mut resp = Response::builder().status(StatusCode::NO_CONTENT).finish();
                resp.headers_mut()
                    .insert("x-cache", if removed { "PURGED" } else { "PURGE-MISS" });
                return resp;
            }
            // `proxy_cache_methods`：默认只缓存 GET / HEAD。
            // 注意：Head 只赋予"可读"语义（能命中条目），不产生缓存写入——见下方 head_only。
            let method_allowed = match req.method() {
                Method::Get => this.inner.cfg.methods.contains(&CacheMethod::Get),
                Method::Head => this.inner.cfg.methods.contains(&CacheMethod::Head),
                Method::Post => this.inner.cfg.methods.contains(&CacheMethod::Post),
                Method::Put => this.inner.cfg.methods.contains(&CacheMethod::Put),
                Method::Delete => this.inner.cfg.methods.contains(&CacheMethod::Delete),
                Method::Patch => this.inner.cfg.methods.contains(&CacheMethod::Patch),
                _ => false,
            };
            if !method_allowed || !this.scope_matches(&req) {
                return next.run(req).await;
            }
            // 写方法的请求体必须能物化进键；流式/文件体无法在不消费请求的
            // 情况下安全重放，直接透传，不能用 "unavailable" 合并不同请求。
            if this.body_participates_in_key(&req) && req.body().as_bytes().is_none() {
                return next.run(req).await;
            }
            // HEAD 只读不写：HEAD 与 GET 在默认（仅读方法可缓存）配置下共键；若把
            // HEAD 的回源结果（空报体 + 上游声明的 `Content-Length`）写进缓存，
            // 同键的后续 GET 会全部命中这条空条目——内核编码器按实际报体把
            // `Content-Length` 覆写成 0——形成内容清空型缓存投毒，默认配置
            // （`cache_methods` 含 Head）即受影响。nginx 默认
            // `proxy_cache_convert_head on`，把 HEAD 转成 GET 回源来规避；本实现
            // 采用"HEAD 只读不写"的保守口径近似它：HEAD 仍然**可以命中** GET 写入
            // 的条目（头部照常交付，报体由内核 head_only 丢弃，存储条目的
            // `Content-Length` 头就是 GET 实体的长度，与 RFC 9110 §10.2.3 一致），
            // 只是 HEAD 自身的回源结果不入缓存（HEAD 请求罕见，代价可忽略）。
            // 此口径对普通路径与 slice 切片路径的**所有**写入点生效。
            let head_only = req.method() == &Method::Head;
            // `proxy_cache_bypass`：命中就不读缓存（直接回源），但**仍然写入**缓存。
            let bypassed = this.inner.cfg.bypass.iter().any(|rule| rule.matches(&req));
            // `proxy_no_cache`：命中的响应不写入缓存（判定必须在 `req` 被移走之前算好）。
            let skip_store = this.no_cache_hit(&req);

            if req
                .headers()
                .get_all(KnownHeader::CacheControl)
                .iter()
                .any(|value| {
                    let value = String::from_utf8_lossy(value).to_ascii_lowercase();
                    value.contains("no-cache") || value.contains("no-store")
                })
            {
                let mut resp = next.run(req).await;
                resp.headers_mut().insert("x-cache", "BYPASS");
                return resp;
            }
            if (!this.inner.cfg.cache_authorized
                && req.headers().get(KnownHeader::Authorization).is_some())
                || (!this.inner.cfg.cache_cookies
                    && req.headers().get(KnownHeader::Cookie).is_some())
            {
                let mut resp = next.run(req).await;
                resp.headers_mut().insert("x-cache", "BYPASS");
                return resp;
            }

            // `slice` / `slice_start_arg`：单段 Range（或 start 参数）走切片级缓存。
            // 放在所有"不缓存"判定之后：BYPASS / 授权 / Cookie / 请求 Cache-Control
            // 仍然优先生效；`Next: Clone` 让这里可以安全地多次回源。
            if let Some(plan) = this.slice_plan(&req) {
                return this
                    .handle_slice(req, next.clone(), plan, bypassed, skip_store)
                    .await;
            }

            let base = this.base_key(&req);
            if !bypassed && let Some(hit) = this.lookup(&base) {
                this.inner.hits.fetch_add(1, Ordering::Relaxed);
                return hit;
            }
            this.inner.misses.fetch_add(1, Ordering::Relaxed);

            // `proxy_cache_revalidate`：条目过期时带 `If-None-Match` /
            // `If-Modified-Since` 回源做条件请求；上游回 304 就复用陈旧的报体。
            let validators = if this.inner.cfg.revalidate && !bypassed {
                this.stale_validators(&base)
            } else {
                None
            };
            let mut req = req;
            if let Some((etag, last_modified)) = &validators {
                if let Some(etag) = etag {
                    req.headers_mut()
                        .insert(KnownHeader::IfNoneMatch, etag.clone());
                }
                if let Some(lm) = last_modified {
                    req.headers_mut()
                        .insert(KnownHeader::IfModifiedSince, lm.clone());
                }
            }

            // 回源。`proxy_cache_lock` 时第一个请求负责回源，其余并发请求等它。
            // 没有这个闸门，缓存击穿时 N 个并发请求会**同时**回源。
            //
            // leader 必须**先写入缓存再唤醒等待者**（顺序反了，等待者醒来时
            // 缓存里还没有条目，就会各自回源，请求合并就失效了）。
            let mut stored_by_leader = false;
            let fetched: Response = async {
                if this.inner.cfg.lock_on {
                    let (notify, leader) = this.claim(&base);
                    if leader {
                        // 本请求负责回源。释放权交给 RAII guard（13 C-182）：
                        // 回源 future 被取消时 Drop 链自动 release，等待者
                        // 醒来后查缓存 miss → 各自回源（不会卡到超时）。
                        // 正常路径显式 drop 在 insert 之后，维持
                        // "先写缓存、再唤醒等待者"的合并不变量。
                        let guard = LeaderGuard {
                            inner: Arc::clone(&this.inner),
                            key: base.clone(),
                            notify,
                        };
                        let resp = next.run(req).await;
                        if !skip_store && !head_only {
                            this.insert(&base, &resp);
                            stored_by_leader = true;
                        }
                        drop(guard);
                        return resp;
                    }
                    // 等别人回源：等到了就直接吃缓存（它已经把条目写好了）
                    let waited =
                        tokio::time::timeout(this.inner.cfg.lock_timeout, notify.notified()).await;
                    if waited.is_ok()
                        && let Some(hit) = this.lookup(&base)
                    {
                        this.inner.hits.fetch_add(1, Ordering::Relaxed);
                        return hit;
                    }
                    // 等不到（超时）或对方没写成条目 → 自己回源
                    // （不能被一个卡住的上游拖死）
                    next.run(req).await
                } else {
                    next.run(req).await
                }
            }
            .await;

            // `proxy_cache_revalidate`：上游回 304（内容没变）→ 复用陈旧报体，
            // 但用上游这次给的校验器刷新条目。
            let mut resp = fetched;
            if resp.status().as_u16() == 304
                && let Some(stale) = this.lookup_stale(&base)
            {
                let mut resp = stale;
                resp.headers_mut().insert("x-cache", "REVALIDATED");
                return resp;
            }

            // `proxy_cache_use_stale`：上游出错时仍返回陈旧内容。
            // nginx 的 error/timeout/invalid_header 分支；`off` 时不保留陈旧内容。
            let upstream_failed = resp.status().as_u16() >= 500;
            let stale_allowed = matches!(
                this.inner.cfg.use_stale,
                UseStale::Error | UseStale::Timeout | UseStale::InvalidHeader
            );
            if !bypassed
                && upstream_failed
                && stale_allowed
                && let Some(stale) = this.lookup_stale(&base)
            {
                return stale;
            }
            if !skip_store && !head_only && !stored_by_leader {
                this.insert(&base, &resp);
            }
            resp.headers_mut().insert("x-cache", "MISS");
            resp
        })
    }

    fn name(&self) -> &str {
        "ProxyCache"
    }
}

#[cfg(test)]
mod tests {
    /// 缓存键的协议维度必须来自连接层事实，不能被客户端头决定。
    #[test]
    fn scheme_comes_from_the_tls_fact_not_from_a_spoofable_header() {
        use xorevia_core::http::{Body, HeaderMap, Method, Request};

        let mut plain = Request::build(Method::Get, "/x", HeaderMap::new(), Body::Empty).unwrap();
        // 伪造 XFP 不得改变 scheme：旧实现恒为 http，但也不能改成"读 XFP"，
        // 否则攻击者能决定自己命中哪个协议变体（跨协议缓存投毒）。
        plain.headers_mut().insert("x-forwarded-proto", "https");
        assert_eq!(super::facts_of(&plain).scheme, "http", "XFP 不得决定 scheme");

        let mut tls = Request::build(Method::Get, "/x", HeaderMap::new(), Body::Empty).unwrap();
        tls.extensions_mut()
            .insert(xorevia_core::context::TlsEstablished(true));
        assert_eq!(super::facts_of(&tls).scheme, "https", "TLS 端点必须是 https");
        assert_eq!(super::scheme_of(&plain), "http");
        assert_eq!(super::scheme_of(&tls), "https");
    }

    /// 13 C-233：slice 规范化与逐片重建请求不能丢掉连接事实。
    /// 否则 HTTPS 分片按 http 键存储，且回源链看不到真实 PeerInfo。
    #[tokio::test]
    async fn slice_rebuild_preserves_tls_and_peer_facts() {
        use xorevia_core::context::{PeerInfo, TlsEstablished};
        use xorevia_core::http::Method;

        let peer: std::net::SocketAddr = "203.0.113.9:41000".parse().unwrap();
        let mut req = Request::build(
            Method::Get,
            "/movie?start=0",
            HeaderMap::new(),
            Body::Empty,
        )
        .unwrap();
        req.headers_mut()
            .insert(KnownHeader::Range, "bytes=0-7");
        req.set_remote_addr(peer);
        req.extensions_mut().insert(PeerInfo {
            addr: peer,
            trust_proxy: false,
        });
        req.extensions_mut().insert(TlsEstablished(true));

        let cache = ProxyCache::new(1024 * 1024)
            .slice("4")
            .expect("slice 大小");
        let plan = cache.slice_plan(&req).expect("单段 Range 必须进入切片");
        assert!(
            plan.base.starts_with("https\0"),
            "切片基础键必须保留 TLS 协议维度: {:?}",
            plan.base.split('\0').take(2).collect::<Vec<_>>()
        );

        let sub = slice_sub_request(&plan, 0, 3);
        assert!(sub.is_secure(), "逐片回源请求必须保留 TLS 事实");
        assert_eq!(
            sub.extensions().get::<PeerInfo>().map(|p| p.addr),
            Some(peer),
            "逐片回源请求必须保留 PeerInfo，供下游 ACL/代理使用"
        );
        assert_eq!(sub.headers().get(KnownHeader::Range), Some(&b"bytes=0-3"[..]));
    }

    /// 13 C-185：条目记账必须包含**键**的长度——默认键把全部请求头编进去，
    /// 键本身可能比头部还长。
    #[test]
    fn entry_size_charges_the_key_length() {
        let entry = Entry {
            status: StatusCode::OK,
            headers: HeaderMap::new(),
            body: vec![b'x'; 100],
            stored: Instant::now(),
            stored_at: SystemTime::now(),
            ttl: Duration::from_secs(60),
            etag: None,
            last_modified: None,
            uses: 1,
        };
        let short = entry_size("k", &entry);
        let long = entry_size(&"k".repeat(500), &entry);
        assert_eq!(long - short, 499, "键长差必须全额计入记账");
        assert!(short > 100, "固定开销（节点 + 键基线）也要计入");
    }

    /// 13 C-185：惰性清扫回收"过期且超过宽限"的条目；宽限内的不动。
    #[test]
    fn lazy_sweep_removes_expired_entries_beyond_the_grace() {
        let mut store = Store {
            entries: HashMap::new(),
            bytes: 0,
            max_bytes: usize::MAX,
            sweep_cursor: 0,
        };
        let mut garbage = sample_entry();
        garbage.stored = Instant::now() - Duration::from_secs(120); // ttl 10s + 宽限 60s 已过
        let mut fresh_expired = sample_entry();
        fresh_expired.stored = Instant::now() - Duration::from_secs(15); // 过期但宽限内
        let mut alive = sample_entry();
        alive.ttl = Duration::from_secs(3600);
        for (k, e) in [("garbage", &garbage), ("grace", &fresh_expired), ("alive", &alive)] {
            store.bytes += entry_size(k, e);
            store.entries.insert(k.to_string(), e.clone());
        }
        store.lazy_sweep();
        assert!(!store.entries.contains_key("garbage"), "过期且超宽限的必须被回收");
        assert!(store.entries.contains_key("grace"), "过期但在宽限内的不动（留给 use_stale）");
        assert!(store.entries.contains_key("alive"), "未过期的不动");
        assert_eq!(
            store.bytes,
            entry_size("grace", &fresh_expired) + entry_size("alive", &alive),
            "bytes 记账必须与条目同步"
        );
    }

    /// 13 C-185：预算淘汰走抽样，不再全表 O(n)；结果上 bytes 必须回到预算内。
    #[test]
    fn evict_into_budget_stops_at_max_bytes() {
        let mut store = Store {
            entries: HashMap::new(),
            bytes: 0,
            max_bytes: 1000,
            sweep_cursor: 0,
        };
        for i in 0..20 {
            let e = sample_entry(); // 每条约 100+ 字节
            store.bytes += entry_size(&format!("k{i}"), &e);
            store.entries.insert(format!("k{i}"), e);
        }
        assert!(store.bytes > store.max_bytes);
        store.evict_into_budget();
        assert!(
            store.bytes <= store.max_bytes,
            "抽样淘汰必须把预算压回上限内，实际 {}",
            store.bytes
        );
        assert!(!store.entries.is_empty(), "不能把表清空（抽样应当够用）");
    }

    fn sample_entry() -> Entry {
        Entry {
            status: StatusCode::OK,
            headers: HeaderMap::new(),
            body: vec![b'x'; 100],
            stored: Instant::now(),
            stored_at: SystemTime::now(),
            ttl: Duration::from_secs(10),
            etag: None,
            last_modified: None,
            uses: 1,
        }
    }

    /// nginx 的 `proxy_cache_valid` 解析口径。
    #[test]
    fn cache_valid_parses_like_nginx() {
        // 不写状态码 → nginx 默认集合 {200, 301, 302}
        let v = CacheValid::parse("10m").expect("应当解析");
        assert_eq!(v.len(), 3);
        assert_eq!(v.validity(200), Some(Duration::from_secs(600)));
        assert_eq!(v.validity(301), Some(Duration::from_secs(600)));
        assert_eq!(v.validity(302), Some(Duration::from_secs(600)));
        assert_eq!(v.validity(404), None, "默认集合不含 404");

        // 指定状态码
        let v = CacheValid::parse("200 302 1h").expect("应当解析");
        assert_eq!(v.validity(200), Some(Duration::from_secs(3600)));
        assert_eq!(v.validity(302), Some(Duration::from_secs(3600)));
        assert_eq!(v.validity(301), None);

        // `any` → 所有状态码
        let v = CacheValid::parse("any 30s").expect("应当解析");
        assert_eq!(v.validity(200), Some(Duration::from_secs(30)));
        assert_eq!(v.validity(500), Some(Duration::from_secs(30)));
    }

    /// 非法输入必须**报错**，不能猜（nginx 在启动期报错）。
    #[test]
    fn cache_valid_rejects_garbage() {
        assert!(CacheValid::parse("999 10m").is_err(), "非法状态码必须报错");
        assert!(CacheValid::parse("abc 10m").is_err(), "非法状态码必须报错");
        assert!(CacheValid::parse("200 10x").is_err(), "非法时长必须报错");
        assert!(CacheValid::parse("").is_err(), "空配置必须报错");
    }

    /// nginx 的时长解析（`ngx_parse_time` 子集）。
    #[test]
    fn durations_parse_like_nginx() {
        assert_eq!(parse_duration_secs("10s"), Some(10));
        assert_eq!(parse_duration_secs("10m"), Some(600));
        assert_eq!(parse_duration_secs("2h"), Some(7200));
        assert_eq!(parse_duration_secs("1d"), Some(86_400));
        assert_eq!(parse_duration_secs("1h30m"), Some(5400));
        assert_eq!(parse_duration_secs("30"), Some(30));
        assert_eq!(parse_duration_secs("abc"), None);
        assert_eq!(parse_duration_secs("10x"), None);
    }

    use super::*;
    use xorevia_core::http::{EncodeCtx, Framing};
    use xorevia_middleware::Endpoint;

    struct Fixed(Response);
    impl Endpoint<()> for Fixed {
        fn call<'a>(&'a self, _req: Request, _state: &'a ()) -> BoxFuture<'a, Response> {
            let status = self.0.status();
            let headers = self.0.headers().clone();
            let body = self.0.body().as_bytes().unwrap_or(&[]).to_vec();
            std::boxed::Box::pin(async move {
                let mut resp = Response::builder().status(status).finish();
                *resp.headers_mut() = headers;
                *resp.body_mut() = Body::fixed(body);
                resp
            })
        }
    }

    fn response(body: &'static str) -> Response {
        let mut resp = Response::builder().status(StatusCode::OK).finish();
        resp.headers_mut()
            .insert(KnownHeader::ContentType, "text/plain");
        *resp.body_mut() = Body::fixed(body);
        resp
    }

    fn post_request(path: &str) -> Request {
        Request::build(
            Method::Post,
            path,
            HeaderMap::new(),
            Body::fixed(Vec::new()),
        )
        .expect("POST 请求应当能构造")
    }

    async fn run(cache: ProxyCache, path: &str) -> Response {
        let chain = vec![cache.layer::<()>()];
        Next::new(&chain, &(), &Fixed(response("hello")))
            .run(Request::get(path))
            .await
    }

    /// `proxy_cache_path`：重启后（新实例、空内存）仍能从磁盘命中。
    #[tokio::test]
    async fn disk_cache_survives_a_restart() {
        let root = std::env::temp_dir().join(format!(
            "xorevia-proxy-cache-restart-{}-{}",
            std::process::id(),
            std::time::UNIX_EPOCH.elapsed().unwrap().as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let spec = format!("{} levels=1:2 max_size=10m inactive=1h", root.display());
        let first = ProxyCache::new(1024 * 1024)
            .cache_path(&spec)
            .expect("磁盘缓存应能打开");
        let resp = run(first.clone(), "/cached").await;
        assert_eq!(resp.headers().get("x-cache"), Some(b"MISS".as_slice()));
        drop(first);

        // 模拟进程重启：新实例内存为空，命中只能来自磁盘
        let second = ProxyCache::new(1024 * 1024)
            .cache_path(&spec)
            .expect("重开磁盘缓存");
        let resp = run(second.clone(), "/cached").await;
        assert_eq!(
            resp.headers().get("x-cache"),
            Some(b"HIT".as_slice()),
            "落盘条目必须在新实例里命中"
        );
        assert_eq!(second.hits(), 1);
        let _ = std::fs::remove_dir_all(&root);
    }

    /// `proxy_cache_purge`：`PURGE` 命中规则时删掉同键条目，下一次请求回到 MISS。
    #[tokio::test]
    async fn purge_removes_the_exact_key_and_next_request_misses() {
        let cache = ProxyCache::new(64 * 1024)
            .cache_cookies(true)
            .purge_rule(CacheRule::cookie_non_empty("purge"));
        let chain = vec![cache.layer::<()>()];
        // 先按正常 GET 填充（带一个与触发无关的 cookie，验证只摘触发用 cookie）
        let mut get_headers = HeaderMap::new();
        get_headers.append("cookie", "theme=dark");
        let get = Request::build(Method::Get, "/p", get_headers.clone(), Body::Empty).unwrap();
        let resp = Next::new(&chain, &(), &Fixed(response("hello")))
            .run(get)
            .await;
        assert_eq!(resp.headers().get("x-cache"), Some(b"MISS".as_slice()));
        let get = Request::build(Method::Get, "/p", get_headers, Body::Empty).unwrap();
        let resp = Next::new(&chain, &(), &Fixed(response("hello")))
            .run(get)
            .await;
        assert_eq!(resp.headers().get("x-cache"), Some(b"HIT".as_slice()));

        let mut headers = HeaderMap::new();
        headers.append("cookie", "theme=dark; purge=1");
        let purge = Request::build(
            Method::Extension("PURGE".into()),
            "/p",
            headers,
            Body::Empty,
        )
        .expect("PURGE 请求应能构造");
        let resp = Next::new(&chain, &(), &Fixed(response("hello")))
            .run(purge)
            .await;
        assert_eq!(resp.status().as_u16(), 204);
        assert_eq!(resp.headers().get("x-cache"), Some(b"PURGED".as_slice()));

        // 同键下一次必须重新回源（用与填充时相同的 cookie）
        let mut get_headers = HeaderMap::new();
        get_headers.append("cookie", "theme=dark");
        let get = Request::build(Method::Get, "/p", get_headers, Body::Empty).unwrap();
        let resp = Next::new(&chain, &(), &Fixed(response("hello")))
            .run(get)
            .await;
        assert_eq!(resp.headers().get("x-cache"), Some(b"MISS".as_slice()));
        // 不命中的键：204 + PURGE-MISS（不误删别的条目）
        let mut headers = HeaderMap::new();
        headers.append("cookie", "purge=1");
        let missing = Request::build(
            Method::Extension("PURGE".into()),
            "/other",
            headers,
            Body::Empty,
        )
        .unwrap();
        let resp = Next::new(&chain, &(), &Fixed(response("hello")))
            .run(missing)
            .await;
        assert_eq!(resp.status().as_u16(), 204);
        assert_eq!(
            resp.headers().get("x-cache"),
            Some(b"PURGE-MISS".as_slice())
        );
    }

    /// `proxy_cache_path` 的参数解析：合法值接受，非法值在构造期报错。
    #[test]
    fn cache_path_parses_and_rejects() {
        let root =
            std::env::temp_dir().join(format!("xorevia-proxy-cache-parse-{}", std::process::id()));
        let spec = format!(
            "{} keys_zone=z:10m levels=1:2 inactive=5m max_size=2g use_temp_path=off",
            root.display()
        );
        let cache = ProxyCache::new(1024 * 1024)
            .cache_path(&spec)
            .expect("nginx 口径的参数都应接受");
        assert_eq!(cache.inner.cfg.disk.as_ref().unwrap().levels, vec![1, 2]);
        assert_eq!(
            cache.inner.cfg.disk.as_ref().unwrap().max_size,
            2 * 1024 * 1024 * 1024
        );
        assert!(
            ProxyCache::new(1024)
                .cache_path("/tmp/x levels=3:1")
                .is_err()
        );
        assert!(
            ProxyCache::new(1024)
                .cache_path("/tmp/x max_size=oops")
                .is_err()
        );
        assert!(
            ProxyCache::new(1024)
                .cache_path("/tmp/x mystery=1")
                .is_err()
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn miss_then_hit() {
        let cache = ProxyCache::new(1024 * 1024);
        let first = run(cache.clone(), "/x").await;
        assert_eq!(first.headers().get("x-cache"), Some(b"MISS".as_slice()));
        let second = run(cache.clone(), "/x").await;
        assert_eq!(second.headers().get("x-cache"), Some(b"HIT".as_slice()));
        assert_eq!(cache.hits(), 1);
        assert_eq!(cache.misses(), 1);
    }

    /// R-2 回归（13 C-182）：leader 的回源 future 被取消（超时层 / panic /
    /// 客户端断开都会 drop future）时，`release` 必须仍会发生。
    /// 旧实现把 release 放在 `.await` 之后，取消即永久泄漏 inflight 条目。
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn cancelled_leader_releases_the_inflight_entry() {
        struct Hang;
        impl Endpoint<()> for Hang {
            fn call<'a>(&'a self, _req: Request, _state: &'a ()) -> BoxFuture<'a, Response> {
                std::boxed::Box::pin(async {
                    tokio::time::sleep(Duration::from_secs(30)).await;
                    unreachable!("该 future 必然在回源完成之前被取消")
                })
            }
        }

        let cache = ProxyCache::new(1024 * 1024).lock(true);
        // 共享同一 Inner 的探针（ProxyCache 不 Clone；在 crate 内直接构造）
        let probe = ProxyCache {
            inner: Arc::clone(&cache.inner),
        };
        let chain = Arc::new(vec![cache.layer::<()>()]);
        let endpoint = Arc::new(Hang);

        // leader 进入回源（挂起）后把整个请求 future 丢弃——模拟
        // TimeoutLayer 取消 / panic 展开 / 客户端断开的共同路径
        let fut = Next::new(&chain, &(), endpoint.as_ref()).run(Request::get("/hot"));
        let _ = tokio::time::timeout(Duration::from_millis(120), fut).await;

        // Drop 链必须已经把 inflight 条目摘掉
        assert!(
            probe.inner.inflight.lock().unwrap().is_empty(),
            "取消的 leader 必须释放 inflight 登记（否则该键从此永久等待超时）"
        );
        // 且同键能立刻重新认领回源权
        let (notify, leader) = probe.claim("/hot");
        assert!(leader, "释放之后同键应能重新认领回源权");
        drop(notify);
    }

    /// `proxy_cache_lock`：N 个并发请求只回源**一次**（请求合并）。
    ///
    /// 没有这个闸门时，缓存击穿会让 N 个请求同时打到上游。
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn lock_coalesces_concurrent_misses_into_one_origin_fetch() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let calls = Arc::new(AtomicUsize::new(0));
        let calls2 = Arc::clone(&calls);

        struct Slow {
            calls: Arc<AtomicUsize>,
        }
        impl Endpoint<()> for Slow {
            fn call<'a>(&'a self, _req: Request, _state: &'a ()) -> BoxFuture<'a, Response> {
                let calls = Arc::clone(&self.calls);
                std::boxed::Box::pin(async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    // 回源要一会儿：让并发请求真的重叠
                    tokio::time::sleep(Duration::from_millis(80)).await;
                    let mut resp = Response::builder().status(StatusCode::OK).finish();
                    *resp.body_mut() = Body::fixed("origin");
                    resp
                })
            }
        }

        let cache = ProxyCache::new(1024 * 1024).lock(true);
        let chain = Arc::new(vec![cache.layer::<()>()]);
        let endpoint = Arc::new(Slow { calls: calls2 });

        // 8 个并发请求打同一个键
        let mut tasks = Vec::new();
        for _ in 0..8 {
            let chain = Arc::clone(&chain);
            let endpoint = Arc::clone(&endpoint);
            tasks.push(tokio::spawn(async move {
                Next::new(&chain, &(), endpoint.as_ref())
                    .run(Request::get("/hot"))
                    .await
            }));
        }
        for t in tasks {
            let resp = t.await.expect("任务完成");
            assert_eq!(resp.status(), StatusCode::OK);
        }
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "开启 lock 后并发未命中只应回源一次"
        );
    }

    /// 关掉 lock 时，并发未命中**各自**回源（原行为不变）。
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn without_lock_each_miss_fetches_on_its_own() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let calls = Arc::new(AtomicUsize::new(0));
        let calls2 = Arc::clone(&calls);

        struct Slow {
            calls: Arc<AtomicUsize>,
        }
        impl Endpoint<()> for Slow {
            fn call<'a>(&'a self, _req: Request, _state: &'a ()) -> BoxFuture<'a, Response> {
                let calls = Arc::clone(&self.calls);
                std::boxed::Box::pin(async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(60)).await;
                    let mut resp = Response::builder().status(StatusCode::OK).finish();
                    *resp.body_mut() = Body::fixed("origin");
                    resp
                })
            }
        }

        let cache = ProxyCache::new(1024 * 1024);
        let chain = Arc::new(vec![cache.layer::<()>()]);
        let endpoint = Arc::new(Slow { calls: calls2 });
        let mut tasks = Vec::new();
        for _ in 0..4 {
            let chain = Arc::clone(&chain);
            let endpoint = Arc::clone(&endpoint);
            tasks.push(tokio::spawn(async move {
                Next::new(&chain, &(), endpoint.as_ref())
                    .run(Request::get("/hot"))
                    .await
            }));
        }
        for t in tasks {
            let _ = t.await.expect("任务完成");
        }
        assert!(
            calls.load(Ordering::SeqCst) > 1,
            "默认（lock off）并发未命中各自回源，实际 {}",
            calls.load(Ordering::SeqCst)
        );
    }

    #[tokio::test]
    async fn no_store_and_vary_are_respected() {
        let cache = ProxyCache::new(1024);
        let mut req = Request::get("/x");
        req.headers_mut()
            .insert(KnownHeader::Authorization, "Bearer x");
        let resp = Next::new(
            &[cache.clone().layer::<()>()],
            &(),
            &Fixed(response("hello")),
        )
        .run(req)
        .await;
        assert_eq!(resp.headers().get("x-cache"), Some(b"BYPASS".as_slice()));

        let mut req = Request::get("/x");
        req.headers_mut()
            .insert(KnownHeader::CacheControl, "no-cache");
        let resp = Next::new(
            &[cache.clone().layer::<()>()],
            &(),
            &Fixed(response("hello")),
        )
        .run(req)
        .await;
        assert_eq!(resp.headers().get("x-cache"), Some(b"BYPASS".as_slice()));

        let mut vary_star = response("hello");
        vary_star.headers_mut().insert(KnownHeader::Vary, "*");
        let first = Next::new(&[cache.clone().layer::<()>()], &(), &Fixed(vary_star))
            .run(Request::get("/vary"))
            .await;
        assert_eq!(first.headers().get("x-cache"), Some(b"MISS".as_slice()));
        let second = Next::new(&[cache.layer::<()>()], &(), &Fixed(response("hello")))
            .run(Request::get("/vary"))
            .await;
        assert_eq!(second.headers().get("x-cache"), Some(b"MISS".as_slice()));
    }

    /// 分片写入必须和普通写入共用"自定义键 + Vary 不写"的闸门，
    /// 否则按 `$request_uri` 建键时不同 Accept-Encoding 的分片会串包。
    #[test]
    fn slice_piece_with_custom_key_and_vary_is_not_stored() {
        use xorevia_core::http::{Response, StatusCode};
        let vary = |status: StatusCode| {
            let mut resp = Response::builder().status(status).body("payload");
            resp.headers_mut().insert(
                xorevia_core::http::headers::KnownHeader::Vary,
                "Accept-Encoding",
            );
            resp
        };
        let cache = ProxyCache::new(1024 * 1024)
            .cache_key("$scheme$host$uri")
            .expect("应当解析");
        cache.insert_slice_piece("key", &vary(StatusCode::PARTIAL_CONTENT));
        assert_eq!(cache.entry_count(), 0, "自定义键 + Vary 的分片不得入缓存");

        let default_cache = ProxyCache::new(1024 * 1024);
        default_cache.insert_slice_piece("key", &vary(StatusCode::PARTIAL_CONTENT));
        assert_eq!(default_cache.entry_count(), 1, "默认键的分片行为不变");
    }

    /// 带 `Vary: Accept-Encoding` 的响应（每次新建——`Response` 不可 Clone）。
    fn vary_response() -> Response {
        let mut resp = response("hello");
        resp.headers_mut()
            .insert(KnownHeader::Vary, "Accept-Encoding");
        resp
    }

    /// 自定义 `proxy_cache_key` 下的 Vary 盲区：自定义键只按模板渲染、不含请求头，
    /// 不同变体（如 gzip / identity 的 Accept-Encoding）会共用一个条目造成变体
    /// 串包 → 响应带任何 Vary 时跳过写入（宁可不满足存）。对照：默认键已把全部
    /// 请求头编进键里，变体维度天然分键，同一响应照常缓存（行为不变）。
    #[tokio::test]
    async fn custom_cache_key_with_vary_skips_the_write_but_default_key_still_caches() {
        // 自定义键 + Vary → 不写入：两次都 MISS，缓存为空
        let cache = ProxyCache::new(1024 * 1024)
            .cache_key("$scheme$host$uri")
            .expect("应当解析");
        let chain = vec![cache.layer::<()>()];
        let endpoint = Fixed(vary_response());
        let first = Next::new(&chain, &(), &endpoint)
            .run(Request::get("/x"))
            .await;
        assert_eq!(first.headers().get("x-cache"), Some(b"MISS".as_slice()));
        let second = Next::new(&chain, &(), &endpoint)
            .run(Request::get("/x"))
            .await;
        assert_eq!(
            second.headers().get("x-cache"),
            Some(b"MISS".as_slice()),
            "自定义键 + Vary → 跳过写入，不得命中"
        );
        assert_eq!(cache.entry_count(), 0, "带 Vary 的响应没有进缓存");

        // 对照：默认键 + 同一响应 → 正常缓存
        let default_cache = ProxyCache::new(1024 * 1024);
        let chain = vec![default_cache.layer::<()>()];
        let endpoint = Fixed(vary_response());
        let first = Next::new(&chain, &(), &endpoint)
            .run(Request::get("/x"))
            .await;
        assert_eq!(first.headers().get("x-cache"), Some(b"MISS".as_slice()));
        let second = Next::new(&chain, &(), &endpoint)
            .run(Request::get("/x"))
            .await;
        assert_eq!(
            second.headers().get("x-cache"),
            Some(b"HIT".as_slice()),
            "默认键已把全部请求头编进键，变体天然分键 → 照常缓存"
        );
        assert_eq!(default_cache.entry_count(), 1);
    }

    /// `proxy_cache_valid` 的端到端行为：表外的状态码**不缓存**。
    #[tokio::test]
    async fn cache_valid_decides_which_status_codes_are_stored() {
        // 只缓存 200 → 404 不进缓存
        let cache = ProxyCache::new(1024 * 1024)
            .cache_valid("200 10m")
            .expect("应当解析");
        let first = run(cache.clone(), "/x").await;
        assert_eq!(first.headers().get("x-cache"), Some(b"MISS".as_slice()));
        let second = run(cache.clone(), "/x").await;
        assert_eq!(
            second.headers().get("x-cache"),
            Some(b"HIT".as_slice()),
            "200 在表里 → 应当命中"
        );

        // 表里只有 404 → 200 不进缓存（每次都是 MISS）
        let cache = ProxyCache::new(1024 * 1024)
            .cache_valid("404 10m")
            .expect("应当解析");
        let first = run(cache.clone(), "/y").await;
        assert_eq!(first.headers().get("x-cache"), Some(b"MISS".as_slice()));
        let second = run(cache.clone(), "/y").await;
        assert_eq!(
            second.headers().get("x-cache"),
            Some(b"MISS".as_slice()),
            "200 不在表里 → 每次都回源"
        );
    }

    /// `proxy_cache_methods`：默认只缓存 GET；POST 不进缓存。
    #[tokio::test]
    async fn cache_methods_controls_which_requests_are_cached() {
        // 默认：POST 不缓存
        let cache = ProxyCache::new(1024 * 1024);
        let layer = cache.layer::<()>();
        let chain = vec![layer];
        let post = Next::new(&chain, &(), &Fixed(response("hello")))
            .run(post_request("/x"))
            .await;
        assert_eq!(post.status(), StatusCode::OK);
        // GET 仍正常缓存
        let first = run(cache.clone(), "/x").await;
        assert_eq!(first.headers().get("x-cache"), Some(b"MISS".as_slice()));
        let second = run(cache.clone(), "/x").await;
        assert_eq!(second.headers().get("x-cache"), Some(b"HIT".as_slice()));
    }

    #[test]
    fn write_cache_key_distinguishes_request_bodies_without_storing_plaintext() {
        let cache = ProxyCache::new(1024)
            .cache_methods("GET POST")
            .expect("合法方法集合");
        let make = |body: &[u8]| {
            Request::build(
                Method::Post,
                "/item",
                HeaderMap::new(),
                Body::fixed(body.to_vec()),
            )
            .expect("POST 请求")
        };
        let a = make(b"user=alice&amount=1");
        let b = make(b"user=bob&amount=1");
        let ka = cache.base_key(&a);
        let kb = cache.base_key(&b);
        assert_ne!(ka, kb, "不同请求体绝不能共用缓存条目");
        assert!(!ka.contains("alice") && !ka.contains("amount=1"));
        assert_eq!(ka, cache.base_key(&make(b"user=alice&amount=1")));

        let slice_a = cache.canonical_slice_request(&a);
        let slice_b = cache.canonical_slice_request(&b);
        assert_ne!(
            cache.base_key(&slice_a),
            cache.base_key(&slice_b),
            "分片规范化不得丢掉 POST body 维度"
        );

        let custom = cache
            .cache_key("$scheme$host$uri")
            .expect("自定义键应有效");
        assert_ne!(custom.base_key(&a), custom.base_key(&b));
    }

    #[test]
    fn custom_key_keeps_method_isolation_and_purge_targets_get() {
        let cache = ProxyCache::new(1024)
            .cache_methods("GET HEAD DELETE")
            .expect("合法方法集合")
            .cache_key("$scheme$host$uri")
            .expect("自定义键应有效");
        let request = |method: Method| {
            Request::build(method, "/item", HeaderMap::new(), Body::Empty).expect("请求")
        };
        let get = request(Method::Get);
        let delete = request(Method::Delete);
        let get_key = cache.base_key(&get);
        assert_ne!(get_key, cache.base_key(&delete));
        let purge = request(Method::Extension("PURGE".into()));
        assert_eq!(
            cache.purge_key(&purge, &CacheRule::header_non_empty("x-purge")),
            get_key
        );

        // 模板显式读取 `$request_method` 时，PURGE 也必须还原成 GET。
        let with_method = ProxyCache::new(1024)
            .cache_methods("GET HEAD DELETE")
            .expect("合法方法集合")
            .cache_key("$request_method$uri")
            .expect("自定义键应有效");
        let get_key = with_method.base_key(&get);
        assert!(get_key.starts_with("GET/item"));
        assert_eq!(
            with_method.purge_key(&purge, &CacheRule::header_non_empty("x-purge")),
            get_key
        );
    }

    #[tokio::test]
    async fn second_request_cache_control_line_still_bypasses_and_revalidates() {
        for forbidden in ["no-store", "no-cache"] {
            let cache = ProxyCache::new(1024 * 1024);
            let chain = vec![cache.layer::<()>()];
            let first = Next::new(&chain, &(), &Fixed(response("hello")))
                .run(Request::get("/cc"))
                .await;
            assert_eq!(first.headers().get("x-cache"), Some(b"MISS".as_slice()));

            let mut headers = HeaderMap::new();
            headers.append(KnownHeader::CacheControl, "max-age=60");
            headers.append(KnownHeader::CacheControl, forbidden);
            let req = Request::build(Method::Get, "/cc", headers, Body::Empty).unwrap();
            let resp = Next::new(&chain, &(), &Fixed(response("hello")))
                .run(req)
                .await;
            assert_eq!(resp.headers().get("x-cache"), Some(b"BYPASS".as_slice()));
        }
    }

    #[test]
    fn response_max_age_directive_name_is_ascii_case_insensitive() {
        let mut resp = response("x");
        resp.headers_mut()
            .append(KnownHeader::CacheControl, "MAX-AGE=0");
        assert_eq!(cache_ttl(&resp), Some(Duration::ZERO));
    }

    #[test]
    fn duplicate_cache_control_and_vary_values_are_fail_closed() {
        let mut forbidden = response("x");
        forbidden
            .headers_mut()
            .append(KnownHeader::CacheControl, "max-age=60");
        forbidden
            .headers_mut()
            .append(KnownHeader::CacheControl, "private");
        assert!(response_forbids_caching(&forbidden));

        let mut vary = response("x");
        vary.headers_mut().append(KnownHeader::Vary, "accept-encoding");
        vary.headers_mut().append(KnownHeader::Vary, "cookie, *");
        assert!(response_vary_star(&vary));
    }

    #[test]
    fn cache_key_includes_method_when_non_read_methods_are_cacheable() {
        let get = Request::build(
            Method::Get,
            "/item",
            HeaderMap::new(),
            Body::fixed(Vec::new()),
        )
        .expect("GET 请求");
        let delete = Request::build(
            Method::Delete,
            "/item",
            HeaderMap::new(),
            Body::fixed(Vec::new()),
        )
        .expect("DELETE 请求");

        let read_only = ProxyCache::new(1024);
        assert_eq!(
            read_only.base_key(&get),
            read_only.base_key(&delete),
            "默认只有读方法可缓存时，方法名不进键"
        );

        let with_writes = ProxyCache::new(1024)
            .cache_methods("GET HEAD DELETE")
            .expect("合法方法集合");
        assert_ne!(
            with_writes.base_key(&get),
            with_writes.base_key(&delete),
            "启用写方法缓存后，不同方法必须分键，避免 DELETE 响应串给 GET"
        );
    }

    /// `proxy_cache_methods` 里的非法方法名必须在**构造期**报错。
    #[test]
    fn cache_methods_rejects_unknown_methods() {
        assert!(
            ProxyCache::new(1024).cache_methods("GET FLY").is_err(),
            "不认识的方法名必须报错"
        );
        assert!(
            ProxyCache::new(1024).cache_methods("GET POST").is_ok(),
            "nginx 认可的方法名应当通过"
        );
    }

    /// 按方法区分应答的上游：模拟真实代理的回源形态——HEAD 得到"空报体 +
    /// Content-Length 声明 GET 实体长度"（正是投毒条目的形状），GET 得到完整报体。
    struct HeadAware(Response);

    impl Endpoint<()> for HeadAware {
        fn call<'a>(&'a self, req: Request, _state: &'a ()) -> BoxFuture<'a, Response> {
            let is_head = req.method() == &Method::Head;
            let status = self.0.status();
            let mut headers = self.0.headers().clone();
            let body = self.0.body().as_bytes().unwrap_or(&[]).to_vec();
            headers.insert(KnownHeader::ContentLength, body.len() as u64);
            std::boxed::Box::pin(async move {
                let payload = if is_head { Vec::new() } else { body };
                let mut resp = Response::builder().status(status).finish();
                *resp.headers_mut() = headers;
                *resp.body_mut() = Body::fixed(payload);
                resp
            })
        }
    }

    /// HEAD 投毒回归钉：HEAD 与 GET 共用同一个缓存键（键里不含方法名），若把
    /// HEAD 的回源结果（空报体 + 上游声明的 Content-Length）写进缓存，同键的
    /// 后续 GET 会全部命中这条空条目——内核编码器按实际报体把 Content-Length
    /// 覆写成 0——内容被清空。修复口径"HEAD 只读不写"：HEAD 的回源结果一律
    /// 不入缓存，后续 GET 仍回源拿到真实报体。
    #[tokio::test]
    async fn head_origin_response_is_never_stored_into_the_cache() {
        let cache = ProxyCache::new(1024 * 1024);
        let chain = vec![cache.layer::<()>()];
        let endpoint = HeadAware(response("hello"));

        // HEAD 先行：未命中回源；它的响应（空报体 + CL=5）不得进缓存。
        let head = Request::build(Method::Head, "/x", HeaderMap::new(), Body::Empty).unwrap();
        let resp = Next::new(&chain, &(), &endpoint).run(head).await;
        assert_eq!(resp.headers().get("x-cache"), Some(b"MISS".as_slice()));
        assert_eq!(cache.entry_count(), 0, "HEAD 的回源结果一律不入缓存");

        // 同键 GET：修复前会命中 HEAD 写入的空条目（拿到空 200）；
        // 现在必须回源拿到真实报体。
        let get = Next::new(&chain, &(), &endpoint)
            .run(Request::get("/x"))
            .await;
        assert_eq!(get.headers().get("x-cache"), Some(b"MISS".as_slice()));
        assert_eq!(
            get.body().as_bytes(),
            Some(&b"hello"[..]),
            "GET 不得命中 HEAD 的空报体条目"
        );

        // GET 自己写入后，第三次 GET 正常命中。
        let third = Next::new(&chain, &(), &endpoint)
            .run(Request::get("/x"))
            .await;
        assert_eq!(third.headers().get("x-cache"), Some(b"HIT".as_slice()));
        assert_eq!(third.body().as_bytes(), Some(&b"hello"[..]));
        assert_eq!(cache.entry_count(), 1, "缓存里只有 GET 写入的那一条");
    }

    /// "只读"的那一半：GET 先行写入条目后，HEAD 命中它——状态行/头一致、
    /// `Content-Length` 就是 GET 实体的长度（RFC 9110 §10.2.3），报体由内核
    /// head_only 在编码期丢弃（用内核编码器验证框架确为定长、不写报体）。
    #[tokio::test]
    async fn head_hits_the_entry_a_get_has_written() {
        let cache = ProxyCache::new(1024 * 1024);
        let chain = vec![cache.layer::<()>()];
        let endpoint = HeadAware(response("hello"));

        let get = Next::new(&chain, &(), &endpoint)
            .run(Request::get("/x"))
            .await;
        assert_eq!(get.headers().get("x-cache"), Some(b"MISS".as_slice()));
        assert_eq!(
            get.headers().get(KnownHeader::ContentLength),
            Some(b"5".as_slice())
        );

        let head = Request::build(Method::Head, "/x", HeaderMap::new(), Body::Empty).unwrap();
        let mut resp = Next::new(&chain, &(), &endpoint).run(head).await;
        assert_eq!(
            resp.headers().get("x-cache"),
            Some(b"HIT".as_slice()),
            "HEAD 可以命中 GET 写入的条目"
        );
        assert_eq!(resp.status(), get.status(), "状态行与 GET 一致");
        assert_eq!(
            resp.headers().get(KnownHeader::ContentType),
            get.headers().get(KnownHeader::ContentType),
            "实体头与 GET 一致"
        );
        assert_eq!(
            resp.headers().get(KnownHeader::ContentLength),
            Some(b"5".as_slice()),
            "Content-Length = GET 实体长度，不是 0"
        );
        // 线上行为（内核编码期）：HEAD 的报体不写出，框架保留定长声明。
        let prepared = xorevia_core::http::encoder::prepare(
            &mut resp,
            &EncodeCtx::new(&Method::Head, Version::Http11, true),
        );
        assert_eq!(prepared.framing, Framing::Length(5), "线上=头有 CL、无报体");
    }

    /// `proxy_cache_bypass`：命中条件就**不读**缓存（但仍写）。
    #[tokio::test]
    async fn cache_bypass_skips_the_read_but_still_stores() {
        let cache = ProxyCache::new(1024 * 1024)
            // 带 Cookie 的请求默认不缓存（nginx 的 `Set-Cookie` 语义），
            // 这里显式放行，才能测到 bypass 本身。
            .cache_cookies(true)
            .bypass(CacheRule::cookie_equals("theme", "dark"));
        let layer = cache.layer::<()>();
        let chain = vec![layer];
        let endpoint = Fixed(response("hello"));

        // 带 cookie 的请求：bypass 命中 → 不读缓存（第一次 MISS）
        let mut req = Request::get("/x");
        req.headers_mut().insert(KnownHeader::Cookie, "theme=dark");
        let first = Next::new(&chain, &(), &endpoint).run(req).await;
        assert_eq!(first.headers().get("x-cache"), Some(b"MISS".as_slice()));

        // 第二次仍 MISS（如果读了缓存就该是 HIT）→ 证明 bypass 真的跳过了读
        let mut req = Request::get("/x");
        req.headers_mut().insert(KnownHeader::Cookie, "theme=dark");
        let second = Next::new(&chain, &(), &endpoint).run(req).await;
        assert_eq!(
            second.headers().get("x-cache"),
            Some(b"MISS".as_slice()),
            "bypass 命中 → 不读缓存"
        );
        assert_eq!(cache.hits(), 0, "bypass 命中时不该有命中计数");

        // 但**写入照常**：条目确实落到缓存里了
        assert_eq!(
            cache.entry_count(),
            1,
            "bypass 只影响读取，写入照常（nginx 同口径）"
        );
    }

    /// `proxy_no_cache`：命中的响应**不写入**缓存。
    #[tokio::test]
    async fn no_cache_rule_prevents_storing() {
        let cache = ProxyCache::new(1024 * 1024)
            .cache_cookies(true)
            .no_cache(CacheRule::cookie_equals("nocache", "1"));
        let chain = vec![cache.layer::<()>()];
        let endpoint = Fixed(response("hello"));

        let mut req = Request::get("/x");
        req.headers_mut().insert(KnownHeader::Cookie, "nocache=1");
        let first = Next::new(&chain, &(), &endpoint).run(req).await;
        assert_eq!(first.headers().get("x-cache"), Some(b"MISS".as_slice()));

        let mut req = Request::get("/x");
        req.headers_mut().insert(KnownHeader::Cookie, "nocache=1");
        let second = Next::new(&chain, &(), &endpoint).run(req).await;
        assert_eq!(
            second.headers().get("x-cache"),
            Some(b"MISS".as_slice()),
            "no_cache 命中 → 不写入缓存"
        );
        assert_eq!(cache.entry_count(), 0, "no_cache 命中的响应不该进缓存");
    }

    /// `proxy_cache_use_stale` 的取值必须合法（启动期拒绝）。
    #[test]
    fn use_stale_rejects_unknown_values() {
        assert!(ProxyCache::new(1024).use_stale("off").is_ok());
        assert!(ProxyCache::new(1024).use_stale("error").is_ok());
        assert!(ProxyCache::new(1024).use_stale("timeout").is_ok());
        assert!(
            ProxyCache::new(1024).use_stale("forever").is_err(),
            "不认识的 use_stale 取值必须报错"
        );
    }

    /// `proxy_cache_use_stale error`：上游 5xx 时返回**陈旧内容**。
    #[tokio::test]
    async fn use_stale_serves_stale_content_when_the_upstream_fails() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        let failing = Arc::new(AtomicBool::new(false));
        let calls = Arc::new(AtomicUsize::new(0));

        struct Flaky {
            failing: Arc<AtomicBool>,
            calls: Arc<AtomicUsize>,
        }
        impl Endpoint<()> for Flaky {
            fn call<'a>(&'a self, _req: Request, _state: &'a ()) -> BoxFuture<'a, Response> {
                let failing = Arc::clone(&self.failing);
                let calls = Arc::clone(&self.calls);
                std::boxed::Box::pin(async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    if failing.load(Ordering::SeqCst) {
                        Response::builder().status(StatusCode::BAD_GATEWAY).finish()
                    } else {
                        let mut resp = Response::builder().status(StatusCode::OK).finish();
                        *resp.body_mut() = Body::fixed("origin");
                        resp
                    }
                })
            }
        }

        let cache = ProxyCache::new(1024 * 1024)
            .ttl(Duration::from_millis(1))
            .use_stale("error")
            .expect("取值合法");
        let layer = cache.layer::<()>();
        let chain = vec![layer];
        let endpoint = Flaky {
            failing: Arc::clone(&failing),
            calls: Arc::clone(&calls),
        };

        // 第一次：回源成功 → 写入缓存
        let first = Next::new(&chain, &(), &endpoint)
            .run(Request::get("/x"))
            .await;
        assert_eq!(first.status(), StatusCode::OK);

        // 等条目过期
        tokio::time::sleep(Duration::from_millis(20)).await;

        // 上游开始失败
        failing.store(true, Ordering::SeqCst);

        // 第二个：条目已过期 → 回源失败 → 返回陈旧内容
        let second = Next::new(&chain, &(), &endpoint)
            .run(Request::get("/x"))
            .await;
        assert_eq!(
            second.status(),
            StatusCode::OK,
            "use_stale error → 上游 5xx 时应返回陈旧的 200"
        );
        assert_eq!(
            second.headers().get("x-cache"),
            Some(b"STALE".as_slice()),
            "应当标记为 STALE"
        );
        assert_eq!(second.body().as_bytes(), Some(&b"origin"[..]));
    }

    /// `use_stale off`（默认）：上游 5xx 时**不**返回陈旧内容。
    #[tokio::test]
    async fn without_use_stale_a_failing_upstream_is_not_masked_by_stale_content() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let failing = Arc::new(AtomicBool::new(false));
        struct Flaky {
            failing: Arc<AtomicBool>,
        }
        impl Endpoint<()> for Flaky {
            fn call<'a>(&'a self, _req: Request, _state: &'a ()) -> BoxFuture<'a, Response> {
                let failing = Arc::clone(&self.failing);
                std::boxed::Box::pin(async move {
                    if failing.load(Ordering::SeqCst) {
                        Response::builder().status(StatusCode::BAD_GATEWAY).finish()
                    } else {
                        let mut resp = Response::builder().status(StatusCode::OK).finish();
                        *resp.body_mut() = Body::fixed("origin");
                        resp
                    }
                })
            }
        }

        let cache = ProxyCache::new(1024 * 1024).ttl(Duration::from_millis(1));
        let layer = cache.layer::<()>();
        let chain = vec![layer];
        let endpoint = Flaky {
            failing: Arc::clone(&failing),
        };

        let first = Next::new(&chain, &(), &endpoint)
            .run(Request::get("/x"))
            .await;
        assert_eq!(first.status(), StatusCode::OK);
        tokio::time::sleep(Duration::from_millis(20)).await;
        failing.store(true, Ordering::SeqCst);

        let second = Next::new(&chain, &(), &endpoint)
            .run(Request::get("/x"))
            .await;
        assert_eq!(
            second.status(),
            StatusCode::BAD_GATEWAY,
            "默认（use_stale off）→ 上游的错误必须原样透出"
        );
    }

    /// `proxy_cache_revalidate`：条目过期后带 `If-None-Match` 回源，
    /// 上游回 304 → 复用陈旧报体（不重新传整份内容）。
    #[tokio::test]
    async fn revalidate_sends_conditional_headers_and_reuses_stale_body_on_304() {
        use std::sync::Mutex;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let seen = Arc::new(Mutex::new(Vec::<Option<String>>::new()));
        let calls = Arc::new(AtomicUsize::new(0));

        struct Origin {
            seen: Arc<Mutex<Vec<Option<String>>>>,
            calls: Arc<AtomicUsize>,
        }
        impl Endpoint<()> for Origin {
            fn call<'a>(&'a self, req: Request, _state: &'a ()) -> BoxFuture<'a, Response> {
                let seen = Arc::clone(&self.seen);
                let calls = Arc::clone(&self.calls);
                std::boxed::Box::pin(async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    let inm = req
                        .headers()
                        .get(KnownHeader::IfNoneMatch)
                        .map(|v| String::from_utf8_lossy(v).into_owned());
                    seen.lock().unwrap().push(inm.clone());
                    if inm.is_some() {
                        // 内容没变 → 304
                        Response::builder()
                            .status(StatusCode::NOT_MODIFIED)
                            .finish()
                    } else {
                        let mut resp = Response::builder().status(StatusCode::OK).finish();
                        resp.headers_mut().insert(KnownHeader::Etag, "\"v1\"");
                        *resp.body_mut() = Body::fixed("origin");
                        resp
                    }
                })
            }
        }

        let cache = ProxyCache::new(1024 * 1024)
            .ttl(Duration::from_millis(1))
            .revalidate(true);
        let layer = cache.layer::<()>();
        let chain = vec![layer];
        let endpoint = Origin {
            seen: Arc::clone(&seen),
            calls: Arc::clone(&calls),
        };

        let first = Next::new(&chain, &(), &endpoint)
            .run(Request::get("/x"))
            .await;
        assert_eq!(first.status(), StatusCode::OK);
        assert_eq!(first.body().as_bytes(), Some(&b"origin"[..]));

        tokio::time::sleep(Duration::from_millis(20)).await;

        let second = Next::new(&chain, &(), &endpoint)
            .run(Request::get("/x"))
            .await;
        assert_eq!(
            second.status(),
            StatusCode::OK,
            "上游回 304 → 应当返回陈旧内容的 200"
        );
        assert_eq!(second.body().as_bytes(), Some(&b"origin"[..]));
        assert_eq!(
            second.headers().get("x-cache"),
            Some(b"REVALIDATED".as_slice())
        );

        // 第二次回源必须带上了 If-None-Match
        let log = seen.lock().unwrap();
        assert_eq!(log.len(), 2);
        assert_eq!(log[0], None, "第一次不该带条件头");
        assert_eq!(
            log[1].as_deref(),
            Some("\"v1\""),
            "第二次必须带 If-None-Match"
        );
    }

    /// `proxy_cache_key`：自定义键决定"哪些请求共用一个条目"。
    ///
    /// 用 `$request_uri`（不含 query）做键 → 不同 query 的请求**共用**一个条目；
    /// 用 `$request_uri$query_string`（等价于默认键）→ 分开。
    #[tokio::test]
    async fn custom_cache_key_controls_which_requests_share_an_entry() {
        // 键里不含 query → `/x?a=1` 与 `/x?a=2` 应当共用一个条目
        let cache = ProxyCache::new(1024 * 1024)
            .cache_key("$scheme$host$uri")
            .expect("应当解析");
        let layer = cache.layer::<()>();
        let chain = vec![layer];
        let endpoint = Fixed(response("hello"));

        let first = Next::new(&chain, &(), &endpoint)
            .run(Request::get("/x?a=1"))
            .await;
        assert_eq!(first.headers().get("x-cache"), Some(b"MISS".as_slice()));

        let second = Next::new(&chain, &(), &endpoint)
            .run(Request::get("/x?a=2"))
            .await;
        assert_eq!(
            second.headers().get("x-cache"),
            Some(b"HIT".as_slice()),
            "自定义键不含 query → 两个请求共用一个条目"
        );
    }

    /// `proxy_cache_key` 的变量名写错必须在**构造期**报错。
    #[test]
    fn custom_cache_key_rejects_unknown_variables() {
        assert!(
            ProxyCache::new(1024)
                .cache_key("$no_such_variable")
                .is_err(),
            "不认识的变量必须在构造期报错"
        );
        assert!(
            ProxyCache::new(1024).cache_key("$scheme$host$uri").is_ok(),
            "内置变量应当通过"
        );
        assert!(ProxyCache::new(1024).cache_key("").is_err(), "空键必须报错");
    }

    /// `proxy_cache_min_uses`：条目得被访问够次数才可命中。
    ///
    /// nginx 的口径：新条目 `uses = 1`；每次**查找**递增；`uses >= min_uses` 才命中。
    /// 所以 `min_uses = 2` 时：第一次回源（写条目，uses=1）→ 第二次查找（uses=2）
    /// 命中 → 之后都命中。
    #[tokio::test]
    async fn min_uses_delays_when_an_entry_becomes_visible() {
        let cache = ProxyCache::new(1024 * 1024).min_uses(2);
        let layer = cache.layer::<()>();
        let chain = vec![layer];
        let endpoint = Fixed(response("hello"));

        // 第一次：回源并写入条目（uses = 1，还不够 2 次）
        let first = Next::new(&chain, &(), &endpoint)
            .run(Request::get("/x"))
            .await;
        assert_eq!(first.headers().get("x-cache"), Some(b"MISS".as_slice()));

        // 第二次：uses 递增到 2，恰好达标 → nginx 这次仍回源写入（DECLINED），
        // 所以还是 MISS
        let second = Next::new(&chain, &(), &endpoint)
            .run(Request::get("/x"))
            .await;
        assert_eq!(
            second.headers().get("x-cache"),
            Some(b"MISS".as_slice()),
            "uses 恰好达标的那次仍回源（nginx 的 DECLINED 口径）"
        );

        // 第三次：uses = 3 > 2 → 首次命中
        let third = Next::new(&chain, &(), &endpoint)
            .run(Request::get("/x"))
            .await;
        assert_eq!(
            third.headers().get("x-cache"),
            Some(b"HIT".as_slice()),
            "首次命中在第 min_uses+1 次请求"
        );
    }

    /// `min_uses` 更大时，要多访问几次才命中。
    #[tokio::test]
    async fn min_uses_requires_exactly_that_many_lookups() {
        let cache = ProxyCache::new(1024 * 1024).min_uses(3);
        let layer = cache.layer::<()>();
        let chain = vec![layer];
        let endpoint = Fixed(response("hello"));

        // 第一次：回源（uses = 1）
        let first = Next::new(&chain, &(), &endpoint)
            .run(Request::get("/x"))
            .await;
        assert_eq!(first.headers().get("x-cache"), Some(b"MISS".as_slice()));

        // 第二次：uses = 2 < 3 → 不命中
        let second = Next::new(&chain, &(), &endpoint)
            .run(Request::get("/x"))
            .await;
        assert_eq!(
            second.headers().get("x-cache"),
            Some(b"MISS".as_slice()),
            "uses=2 < 3 → 不该命中"
        );

        // 第三次：uses = 3，恰好达标 → nginx 这次仍回源（DECLINED）
        let third = Next::new(&chain, &(), &endpoint)
            .run(Request::get("/x"))
            .await;
        assert_eq!(
            third.headers().get("x-cache"),
            Some(b"MISS".as_slice()),
            "uses=3 恰好达标 → 仍回源写入（nginx 口径）"
        );

        // 第四次：uses = 4 > 3 → 首次命中
        let fourth = Next::new(&chain, &(), &endpoint)
            .run(Request::get("/x"))
            .await;
        assert_eq!(
            fourth.headers().get("x-cache"),
            Some(b"HIT".as_slice()),
            "首次命中在第 min_uses+1 次请求"
        );
    }

    /// 默认 `min_uses = 1`：第一次查找就该命中（不引入额外延迟）。
    #[tokio::test]
    async fn default_min_uses_keeps_the_first_lookup_a_hit() {
        let cache = ProxyCache::new(1024 * 1024);
        let layer = cache.layer::<()>();
        let chain = vec![layer];
        let endpoint = Fixed(response("hello"));
        let first = Next::new(&chain, &(), &endpoint)
            .run(Request::get("/x"))
            .await;
        assert_eq!(first.headers().get("x-cache"), Some(b"MISS".as_slice()));
        let second = Next::new(&chain, &(), &endpoint)
            .run(Request::get("/x"))
            .await;
        assert_eq!(
            second.headers().get("x-cache"),
            Some(b"HIT".as_slice()),
            "默认 min_uses=1 不该多一次延迟"
        );
    }

    /// `min_uses` 的 SCARCE 口径：没达到门槛之前，条目**已经在缓存里**
    /// （nginx 会写入报体，好让 `uses` 能累积），但**不会被命中**。
    ///
    /// nginx 的两个标志位分工：`fcn->exists`（报体已落盘）与 `fcn->uses`
    /// （被访问过几次）；命中条件是 `fcn->exists || fcn->uses >= min_uses`
    /// —— 可见性只看 `uses`，而 `uses` 的累积靠的就是"第一次就把报体写进去"。
    #[tokio::test]
    async fn min_uses_keeps_the_entry_in_the_cache_while_hiding_it() {
        let cache = ProxyCache::new(1024 * 1024).min_uses(3);
        let layer = cache.layer::<()>();
        let chain = vec![layer];
        let endpoint = Fixed(response("hello"));

        // 第一次：回源并写入条目
        let first = Next::new(&chain, &(), &endpoint)
            .run(Request::get("/x"))
            .await;
        assert_eq!(first.headers().get("x-cache"), Some(b"MISS".as_slice()));
        assert_eq!(
            cache.entry_count(),
            1,
            "第一次回源就要把条目写进去（否则 uses 永远攒不起来）"
        );

        // 第二次：条目在，但 uses 不够 → 不命中
        let second = Next::new(&chain, &(), &endpoint)
            .run(Request::get("/x"))
            .await;
        assert_eq!(second.headers().get("x-cache"), Some(b"MISS".as_slice()));
        assert_eq!(cache.entry_count(), 1, "SCARCE 时条目保留（只是不可见）");

        // 第三次（uses=3 恰好达标）→ 回源写入；第四次才命中
        let third = Next::new(&chain, &(), &endpoint)
            .run(Request::get("/x"))
            .await;
        assert_eq!(third.headers().get("x-cache"), Some(b"MISS".as_slice()));
        let fourth = Next::new(&chain, &(), &endpoint)
            .run(Request::get("/x"))
            .await;
        assert_eq!(
            fourth.headers().get("x-cache"),
            Some(b"HIT".as_slice()),
            "首次命中在第 min_uses+1 次请求"
        );
    }

    // ======================= slice / slice_start_arg =======================

    use std::sync::atomic::{AtomicUsize, Ordering};

    /// 认 `Range` 的上游：固定 18 字节数据按 Range 返回 206 + `Content-Range`；
    /// 起点越界回 416；没有合法 Range 时回 200 整条目（验证上游忽略 Range）。
    const SLICE_DATA: &[u8] = b"0123456789ABCDEFGH";

    struct SliceOrigin {
        calls: Arc<AtomicUsize>,
    }

    impl Endpoint<()> for SliceOrigin {
        fn call<'a>(&'a self, req: Request, _state: &'a ()) -> BoxFuture<'a, Response> {
            let calls = Arc::clone(&self.calls);
            std::boxed::Box::pin(async move {
                calls.fetch_add(1, Ordering::SeqCst);
                let parsed = req
                    .headers()
                    .get(KnownHeader::Range)
                    .and_then(|v| std::str::from_utf8(v).ok())
                    .and_then(|s| s.strip_prefix("bytes="))
                    .and_then(|s| s.split_once('-'))
                    .and_then(|(a, b)| {
                        let start: usize = a.parse().ok()?;
                        let end: usize = b.parse().ok()?;
                        Some((start, end))
                    });
                let Some((start, end)) = parsed else {
                    let mut resp = Response::builder().status(StatusCode::OK).finish();
                    *resp.body_mut() = Body::fixed(SLICE_DATA);
                    return resp;
                };
                if start >= SLICE_DATA.len() {
                    return Response::builder()
                        .status(StatusCode::from_u16(416))
                        .finish();
                }
                let hi = (end + 1).min(SLICE_DATA.len());
                let body = if start < hi {
                    SLICE_DATA[start..hi].to_vec()
                } else {
                    Vec::new()
                };
                let mut resp = Response::builder()
                    .status(StatusCode::PARTIAL_CONTENT)
                    .finish();
                resp.headers_mut().insert(
                    KnownHeader::ContentRange,
                    format!("bytes {}-{}/{}", start, hi - 1, SLICE_DATA.len()),
                );
                resp.headers_mut()
                    .insert(KnownHeader::ContentType, "application/octet-stream");
                *resp.body_mut() = Body::fixed(body);
                resp
            })
        }
    }

    /// 带单段 `Range` 的 GET 请求。
    fn range_get(path: &str, start: u64, end: u64) -> Request {
        let mut req = Request::get(path);
        req.headers_mut()
            .insert(KnownHeader::Range, format!("bytes={start}-{end}"));
        req
    }

    /// 全命中：所有分片已在缓存 → 组装 206，不再回源。
    #[tokio::test]
    async fn slice_all_pieces_hit_assembles_206_without_origin() {
        let cache = ProxyCache::new(64 * 1024).slice("4").expect("4 字节");
        let chain = vec![cache.layer::<()>()];
        let calls = Arc::new(AtomicUsize::new(0));
        let origin = SliceOrigin {
            calls: Arc::clone(&calls),
        };

        // 第一次：逐片回源（[0-3] [4-7]），写入分片
        let first = Next::new(&chain, &(), &origin)
            .run(range_get("/v", 0, 7))
            .await;
        assert_eq!(first.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(first.body().as_bytes(), Some(&b"01234567"[..]));
        assert_eq!(first.headers().get("x-cache"), Some(b"MISS".as_slice()));
        assert_eq!(cache.entry_count(), 2, "两片各一个条目");
        assert_eq!(calls.load(Ordering::SeqCst), 2, "回源两片");

        // 第二次：全命中，不回源，206 + Content-Range + Content-Length 正确
        let second = Next::new(&chain, &(), &origin)
            .run(range_get("/v", 0, 7))
            .await;
        assert_eq!(second.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(second.body().as_bytes(), Some(&b"01234567"[..]));
        assert_eq!(second.headers().get("x-cache"), Some(b"HIT".as_slice()));
        assert_eq!(calls.load(Ordering::SeqCst), 2, "全命中不该再回源");
        assert_eq!(
            second.headers().get(KnownHeader::ContentRange),
            Some(b"bytes 0-7/18".as_slice())
        );
        assert_eq!(
            second.headers().get(KnownHeader::ContentLength),
            Some(b"8".as_slice())
        );
    }

    /// 部分命中：只回源缺失的分片。
    #[tokio::test]
    async fn slice_partial_hit_fetches_only_the_missing_pieces() {
        let cache = ProxyCache::new(64 * 1024).slice("4").unwrap();
        let chain = vec![cache.layer::<()>()];
        let calls = Arc::new(AtomicUsize::new(0));
        let origin = SliceOrigin {
            calls: Arc::clone(&calls),
        };

        // 只缓存 [0-3] 一片
        let warm = Next::new(&chain, &(), &origin)
            .run(range_get("/v", 0, 3))
            .await;
        assert_eq!(warm.body().as_bytes(), Some(&b"0123"[..]));
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // 请求 [0-7]：命中 [0-3]，只补回源 [4-7]
        let resp = Next::new(&chain, &(), &origin)
            .run(range_get("/v", 0, 7))
            .await;
        assert_eq!(resp.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(resp.body().as_bytes(), Some(&b"01234567"[..]));
        assert_eq!(calls.load(Ordering::SeqCst), 2, "只补了缺失的一片");
        assert_eq!(cache.entry_count(), 2);
    }

    /// 超过 16 片：透传到普通路径，不写任何分片键。
    #[tokio::test]
    async fn slice_more_than_16_pieces_falls_back_to_the_normal_path() {
        let cache = ProxyCache::new(64 * 1024).slice("4").unwrap();
        let chain = vec![cache.layer::<()>()];
        let calls = Arc::new(AtomicUsize::new(0));
        let origin = SliceOrigin {
            calls: Arc::clone(&calls),
        };

        // (99 - 0) / 4 + 1 = 25 片 > 16
        let resp = Next::new(&chain, &(), &origin)
            .run(range_get("/v", 0, 99))
            .await;
        assert_eq!(
            resp.headers().get("x-cache"),
            Some(b"MISS".as_slice()),
            "透传走普通路径"
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1, "只透传一次，不逐片回源");
        assert_eq!(cache.entry_count(), 0, "206 不缓存，且没写分片键");
    }

    /// 上游忽略 Range 回 200：整条目按普通路径缓存，再按 Range 切片返回 206。
    #[tokio::test]
    async fn slice_upstream_200_is_cached_whole_and_served_as_a_206_slice() {
        let cache = ProxyCache::new(64 * 1024).slice("4").unwrap();
        let chain = vec![cache.layer::<()>()];
        // Fixed 不认 Range，恒回 200 整条目
        let origin = Fixed(response("0123456789"));

        let resp = Next::new(&chain, &(), &origin)
            .run(range_get("/v", 2, 5))
            .await;
        assert_eq!(resp.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(resp.body().as_bytes(), Some(&b"2345"[..]));
        assert_eq!(
            resp.headers().get(KnownHeader::ContentRange),
            Some(b"bytes 2-5/10".as_slice())
        );
        assert_eq!(
            resp.headers().get(KnownHeader::ContentLength),
            Some(b"4".as_slice())
        );
        assert_eq!(cache.entry_count(), 1, "整条目按普通路径缓存（200）");
    }

    /// HEAD + Range 走切片路径同样"只读不写"：分片键与 GET 共用，HEAD 触发的
    /// 回源结果一律不入缓存（即便回源子请求固定是 GET、字节本身真实，也统一
    /// 口径不写）；GET 随后仍正常逐片写入并可命中。
    #[tokio::test]
    async fn head_with_range_writes_no_slice_pieces() {
        let cache = ProxyCache::new(64 * 1024).slice("4").expect("4 字节");
        let chain = vec![cache.layer::<()>()];
        let calls = Arc::new(AtomicUsize::new(0));
        let origin = SliceOrigin {
            calls: Arc::clone(&calls),
        };

        let mut head = Request::build(Method::Head, "/v", HeaderMap::new(), Body::Empty).unwrap();
        head.headers_mut().insert(KnownHeader::Range, "bytes=0-7");
        let resp = Next::new(&chain, &(), &origin).run(head).await;
        assert_eq!(resp.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(
            calls.load(Ordering::SeqCst),
            2,
            "HEAD 仍逐片回源（只读，读取路径不受影响）"
        );
        assert_eq!(cache.entry_count(), 0, "HEAD 不写任何分片/条目");

        // GET 同 Range：正常逐片回源并写入
        let get = Next::new(&chain, &(), &origin)
            .run(range_get("/v", 0, 7))
            .await;
        assert_eq!(get.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(get.body().as_bytes(), Some(&b"01234567"[..]));
        assert_eq!(cache.entry_count(), 2, "GET 正常写入两片");
    }

    /// `slice_start_arg` 解析与 `?start=N` 作为 Range 起点。
    #[tokio::test]
    async fn slice_start_arg_parses_and_uses_query_param_as_range_start() {
        let cache = ProxyCache::new(64 * 1024)
            .slice("1m")
            .unwrap()
            .slice_start_arg("start")
            .unwrap();
        assert_eq!(
            cache.slice_config(),
            Some(SliceConfig {
                size: 1024 * 1024,
                start_arg: Some("start".to_string()),
            })
        );
        // 0 / 非法 size / 非法参数名都在构造期报错
        assert!(ProxyCache::new(1024).slice("0").is_err());
        assert!(ProxyCache::new(1024).slice("oops").is_err());
        assert!(ProxyCache::new(1024).slice_start_arg("").is_err());
        assert!(ProxyCache::new(1024).slice_start_arg("a=b").is_err());

        // 行为：无 Range 头，用 ?start=4 指定起点（open-ended，到文件末尾收尾）
        let cache = ProxyCache::new(64 * 1024)
            .slice("4")
            .unwrap()
            .slice_start_arg("start")
            .unwrap();
        let chain = vec![cache.layer::<()>()];
        let calls = Arc::new(AtomicUsize::new(0));
        let origin = SliceOrigin {
            calls: Arc::clone(&calls),
        };

        let resp = Next::new(&chain, &(), &origin)
            .run(Request::get("/v?start=4"))
            .await;
        assert_eq!(resp.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(resp.body().as_bytes(), Some(&b"456789ABCDEFGH"[..]));
        assert_eq!(
            resp.headers().get(KnownHeader::ContentRange),
            Some(b"bytes 4-17/18".as_slice())
        );
        assert_eq!(resp.headers().get("x-cache"), Some(b"MISS".as_slice()));
    }

    /// `purge` 同时删基础键与同前缀的所有切片键。
    #[tokio::test]
    async fn slice_purge_removes_the_base_key_and_all_slice_piece_keys() {
        let cache = ProxyCache::new(64 * 1024)
            .slice("4")
            .unwrap()
            .purge_rule(CacheRule::header_non_empty("x-purge"));
        let chain = vec![cache.layer::<()>()];
        let calls = Arc::new(AtomicUsize::new(0));
        let origin = SliceOrigin {
            calls: Arc::clone(&calls),
        };

        let first = Next::new(&chain, &(), &origin)
            .run(range_get("/v", 0, 7))
            .await;
        assert_eq!(first.headers().get("x-cache"), Some(b"MISS".as_slice()));
        assert_eq!(cache.entry_count(), 2, "两片已缓存");

        // PURGE 命中规则 → 删基础键 + 同前缀切片键
        let mut purge_headers = HeaderMap::new();
        purge_headers.insert("x-purge", "1");
        let purge = Request::build(
            Method::Extension("PURGE".into()),
            "/v",
            purge_headers,
            Body::Empty,
        )
        .unwrap();
        let purged = Next::new(&chain, &(), &origin).run(purge).await;
        assert_eq!(purged.status().as_u16(), 204);
        assert_eq!(purged.headers().get("x-cache"), Some(b"PURGED".as_slice()));
        assert_eq!(cache.entry_count(), 0, "基础键与切片键都被删掉");

        // 下一次同 Range：分片已被清 → 重新逐片回源
        let after = Next::new(&chain, &(), &origin)
            .run(range_get("/v", 0, 7))
            .await;
        assert_eq!(after.headers().get("x-cache"), Some(b"MISS".as_slice()));
        assert_eq!(calls.load(Ordering::SeqCst), 4, "两轮各回源两片");
    }
}
