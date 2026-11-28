//! # xorevia-vars —— Nginx 风格的请求变量求值
//!
//! 为什么单独一个 crate：Nginx 的配置里几乎所有指令的值都能写 `$var`，
//! 而 `$var` 的取值来源是**当次请求**（`$uri`、`$status`、`$http_user_agent`...）。
//! 框架侧已经有三个消费方各自手写过一小截变量展开（`xorevia-headers` 的
//! `$remote_addr/$request_id/$host/$uri/$status/$http_*`、日志格式、`error_page`），
//! 再各自演进必然漂移——同一个变量在三处有三种读法是最难查的一类 bug。
//! 因此把"变量名 → 取值"这件事收成一处，消费方只声明自己关心哪些变量。
//!
//! ## 与 Nginx 的口径差异（有意收窄）
//!
//! | 维度 | Nginx | 本 crate |
//! |------|-------|---------|
//! | 变量集合 | 上百个（含 `$request_body`、各 upstream 专用变量） | 只做**能从 `Request`/`Response`/连接事实直接读出**的那批；缺的一律在构造期报错 |
//! | 脚本语言 | 无（只有 `if`/`set`/`map`/`geo` 几个求值原语） | 同样不做图灵完备的表达式 |
//! | 未定义变量 | 空串（不报错） | **构造期报错**：拼错变量名静默得到空值，是比编译失败更贵的运维事故 |
//!
//! 最后一条是本 crate 与 Nginx 最大的行为差异，也是刻意为之：
//! 本项目把"配置写错要立刻看见"置于"宽容"之上（与 `app-atlas` 的 TOML
//! `deny_unknown_fields` 同一条纪律）。
//!
//! ## 安全口径
//!
//! 展开结果会进入响应头值与日志，而其中若干变量的来源是**不可信输入**
//! （`$http_*` 是客户端请求头）。因此：
//! - 展开函数统一剥离 CR / LF / NUL —— 这三个字符能改写 HTTP 报文分帧或日志行；
//! - 只做剥离，不编码：调用方若要把值写进 HTML（目录列表）自己转义，
//!   因为"该按 HTML 转义还是 URL 编码"取决于落地位置，这里猜必错。

use std::fmt;

use xorevia_core::context::RequestVars;
use xorevia_core::http::HeaderMap;

/// 可求值的变量名集合。
///
/// 只收录**能从请求与响应事实里直接读出**的变量。每条都标注了它的 Nginx 对应物，
/// 便于迁移时逐条核对（`agent/17` 的指令表引用的就是这些名字）。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Var {
    /// `$remote_addr`：直连对端 IP（不采信 `X-Forwarded-For`）
    RemoteAddr,
    /// `$remote_port`
    RemotePort,
    /// `$request_id`：本服务生成的请求 ID
    RequestId,
    /// `$host`：`Host` 头
    Host,
    /// `$uri`：**解码后**的路径（Nginx 的 `$uri` 同样是归一化后的）
    Uri,
    /// `$request_uri`：客户端发来的原始请求目标（含查询串，未解码）
    RequestUri,
    /// `$query_string`
    QueryString,
    /// `$scheme`：`http` / `https`（看这一跳是否 TLS，不信 `X-Forwarded-Proto`）
    Scheme,
    /// `$request_method`
    Method,
    /// `$server_protocol`：如 `HTTP/1.1`
    Protocol,
    /// `$status`：响应状态码
    Status,
    /// `$body_bytes_sent`：本响应报体字节数
    BodyBytesSent,
    /// `$request_length`：请求行 + 头部的字节数
    RequestLength,
    /// `$request_time`：请求处理耗时（毫秒）
    RequestTimeMs,
    /// ``：Apache CLF 形态（`10/Oct/2000:13:55:36 +0800`）
    TimeLocal,
    /// ``：RFC 3339 形态（`2000-10-10T13:55:36+08:00`），便于机器解析
    TimeIso8601,
    /// ``：认证用户名（无认证层时为空串）
    RemoteUser,
    /// `$request`：整个请求行（`GET /a?b=1 HTTP/1.1`），Nginx combined 格式的核心字段
    Request,
    /// `$upstream_addr`：本次实际命中的上游地址（未接代理时为空串）
    UpstreamAddr,
    /// `$upstream_status`：上游响应状态码（未接代理时为空串）
    UpstreamStatus,
    /// `$upstream_response_time`：每次上游尝试的耗时（秒+毫秒，逗号分隔）
    UpstreamResponseTime,
    /// `$upstream_cache_status`：缓存命中状态（HIT/MISS/BYPASS/STALE/REVALIDATED…）
    UpstreamCacheStatus,
    /// `$binary_remote_addr`：对端地址的二进制形态。
    ///
    /// 与 nginx 的差异：nginx 返回原始字节，本 crate 的求值结果是字符串，
    /// 因此用**小写十六进制**表示打包后的地址（IPv4 8 位、IPv6 32 位）。
    /// 用于日志/键值比对结果一致，但不能按"原始字节"喂给只认 nginx 二进制的工具。
    BinaryRemoteAddr,
    /// `$hostname`：本机主机名（启动后首次读取环境变量并缓存）。
    Hostname,
    /// `$msec`：当前时间（Unix 秒 + 毫秒，`1234567890.123`）。
    Msec,
    /// `$request_body`：已完整读入内存的请求体；流式/文件体为空串。
    RequestBody,
    /// `$request_filename`：静态引擎实际服务的磁盘文件路径（`root` + `uri` 的落盘结果）
    RequestFilename,
    /// `$server_addr`：本连接本地侧地址（accept 的套接字地址，不看 `Host`）
    ServerAddr,
    /// `$server_port`：本连接本地侧端口
    ServerPort,
    /// `$server_name`：配置里的服务块名（`server_name`，单站点进程取首个）
    ServerName,
    /// `$connection`：连接序号（进程内单调递增，nginx 的 per-worker 口径）
    Connection,
    /// `$connection_requests`：该连接上已处理的请求数（含本请求）
    ConnectionRequests,
}

impl Var {
    /// Nginx 里的写法（不含 `$`），仅用于错误信息与文档对照。
    pub fn nginx_name(self) -> &'static str {
        match self {
            Var::RemoteAddr => "remote_addr",
            Var::RemotePort => "remote_port",
            Var::RequestId => "request_id",
            Var::Host => "host",
            Var::Uri => "uri",
            Var::RequestUri => "request_uri",
            Var::QueryString => "query_string",
            Var::Scheme => "scheme",
            Var::Method => "request_method",
            Var::Protocol => "server_protocol",
            Var::Status => "status",
            Var::BodyBytesSent => "body_bytes_sent",
            Var::RequestLength => "request_length",
            Var::RequestTimeMs => "request_time",
            Var::TimeLocal => "time_local",
            Var::TimeIso8601 => "time_iso8601",
            Var::RemoteUser => "remote_user",
            Var::Request => "request",
            Var::UpstreamAddr => "upstream_addr",
            Var::UpstreamStatus => "upstream_status",
            Var::UpstreamResponseTime => "upstream_response_time",
            Var::UpstreamCacheStatus => "upstream_cache_status",
            Var::BinaryRemoteAddr => "binary_remote_addr",
            Var::Hostname => "hostname",
            Var::Msec => "msec",
            Var::RequestBody => "request_body",
            Var::RequestFilename => "request_filename",
            Var::ServerAddr => "server_addr",
            Var::ServerPort => "server_port",
            Var::ServerName => "server_name",
            Var::Connection => "connection",
            Var::ConnectionRequests => "connection_requests",
        }
    }
}

/// 变量解析错误：名字不认识、或前缀写法不合法。
///
/// 全部在**构造期**抛出——本 crate 的所有入口（模板编译、日志格式、`map`/`geo` 源）
/// 都先解析再使用，不会把错误留到请求路径上。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VarError {
    /// 变量名为空（`$` 后面直接跟非名字字符）
    EmptyName,
    /// 前缀对了但缺头部名（`$http_` / `$sent_http_`）
    MissingHeaderName,
    /// `$arg_` 后缺少查询参数名
    MissingArgName,
    /// `$cookie_` 后缺少 Cookie 名
    MissingCookieName,
    /// 名字不在支持集合里
    Unknown(String),
    /// `${name` 缺少右花括号
    UnclosedBrace,
}

impl fmt::Display for VarError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            VarError::EmptyName => write!(f, "变量名为空（$ 后面必须是字母/数字/下划线）"),
            VarError::MissingHeaderName => write!(f, "头部名前缀缺少头部名（$http_<name>）"),
            VarError::MissingArgName => write!(f, "查询参数前缀缺少参数名（$arg_<name>）"),
            VarError::MissingCookieName => write!(f, "Cookie 变量前缀缺少名字（$cookie_<name>）"),
            VarError::Unknown(n) => write!(f, "未知变量 ${n}"),
            VarError::UnclosedBrace => write!(f, "变量引用缺少右花括号（${{name}}）"),
        }
    }
}

impl std::error::Error for VarError {}

/// 解析结果。
pub type Result<T> = std::result::Result<T, VarError>;

/// 一个已解析的变量引用：内置变量、头部变量，或 `geo`/`map` 定义的命名变量。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Ref {
    /// 内置变量
    Builtin(Var),
    /// 查询参数 `$arg_<name>`（如 `$arg_expires`）
    Arg(String),
    /// Cookie `$cookie_<name>`（名字大小写敏感，与 nginx 一致）
    Cookie(String),
    /// 请求头 `$http_<name>` / 响应头 `$sent_http_<name>`（`sent = true` 为响应侧）
    Header { name: String, sent: bool },
    /// `geo` / `map` 表定义的变量（名字由 [`NamedSource`] 在构造期声明）
    Named(String),
}

/// 命名变量的定义与求值入口（`geo` / `map` 的宿主实现）。
///
/// 为什么要 trait 而不是让消费方直接依赖 `xorevia-geo`：`xorevia-headers` /
/// `xorevia-accesslog` 只关心"给我一个按名字取值的函数"，不该把查表实现
/// （CIDR、最长前缀、计数器）拖进自己的依赖树。`xorevia-geo::Geo` 实现它，
/// 但消费方只看到这个窄接口。
pub trait NamedSource: Send + Sync {
    /// 已定义的变量名（构造模板时用来校验 `$name` 是否拼错）。
    fn names(&self) -> Vec<String>;

    /// 变量名是否已定义。
    fn is_defined(&self, name: &str) -> bool {
        self.names().iter().any(|n| n == name)
    }

    /// 求值；`None` 表示该变量本次取不到值（按空串渲染）。
    fn value(&self, name: &str, facts: &Facts) -> Option<String>;
}

/// 把 `$name` 里的 `name` 解析成变量引用。
///
/// 头部名的下划线按 Nginx 口径对应连字符：`$http_user_agent` → `user-agent`。
/// 这是 Nginx 自己的约定（头部名不能含下划线的写法更早固化），照抄而不是"改进"——
/// 迁移时运维照记忆写的就是这一套。
pub fn parse_ref(name: &str) -> Result<Ref> {
    parse_ref_with(name, None)
}

/// 与 [`parse_ref`] 相同，但允许 `source` 里已定义的命名变量。
pub fn parse_ref_with(name: &str, source: Option<&dyn NamedSource>) -> Result<Ref> {
    if name.is_empty() {
        return Err(VarError::EmptyName);
    }
    if let Some(rest) = name.strip_prefix("http_") {
        if rest.is_empty() {
            return Err(VarError::MissingHeaderName);
        }
        return Ok(Ref::Header {
            name: rest.replace('_', "-").to_ascii_lowercase(),
            sent: false,
        });
    }
    if let Some(rest) = name.strip_prefix("sent_http_") {
        if rest.is_empty() {
            return Err(VarError::MissingHeaderName);
        }
        return Ok(Ref::Header {
            name: rest.replace('_', "-").to_ascii_lowercase(),
            sent: true,
        });
    }
    if let Some(rest) = name.strip_prefix("arg_") {
        if rest.is_empty() {
            return Err(VarError::MissingArgName);
        }
        return Ok(Ref::Arg(rest.to_ascii_lowercase()));
    }
    if let Some(rest) = name.strip_prefix("cookie_") {
        if rest.is_empty() {
            return Err(VarError::MissingCookieName);
        }
        // nginx 的 `$cookie_name` 名字大小写敏感，且下划线**不**转连字符。
        return Ok(Ref::Cookie(rest.to_string()));
    }
    let v = match name {
        "remote_addr" => Var::RemoteAddr,
        "remote_port" => Var::RemotePort,
        "request_id" => Var::RequestId,
        "host" => Var::Host,
        "uri" => Var::Uri,
        "request_uri" => Var::RequestUri,
        "query_string" => Var::QueryString,
        "scheme" => Var::Scheme,
        "request_method" => Var::Method,
        "server_protocol" => Var::Protocol,
        "status" => Var::Status,
        "body_bytes_sent" => Var::BodyBytesSent,
        "request_length" => Var::RequestLength,
        "request_time" => Var::RequestTimeMs,
        "time_local" => Var::TimeLocal,
        "time_iso8601" => Var::TimeIso8601,
        "remote_user" => Var::RemoteUser,
        "request" => Var::Request,
        "upstream_addr" => Var::UpstreamAddr,
        "upstream_status" => Var::UpstreamStatus,
        "upstream_response_time" => Var::UpstreamResponseTime,
        "upstream_cache_status" => Var::UpstreamCacheStatus,
        "binary_remote_addr" => Var::BinaryRemoteAddr,
        "hostname" => Var::Hostname,
        "msec" => Var::Msec,
        "request_body" => Var::RequestBody,
        "request_filename" => Var::RequestFilename,
        "server_addr" => Var::ServerAddr,
        "server_port" => Var::ServerPort,
        "server_name" => Var::ServerName,
        "connection" => Var::Connection,
        "connection_requests" => Var::ConnectionRequests,
        other => {
            if source.is_some_and(|s| s.is_defined(other)) {
                return Ok(Ref::Named(other.to_string()));
            }
            return Err(VarError::Unknown(other.to_string()));
        }
    };
    Ok(Ref::Builtin(v))
}

/// 求值所需的全部事实。
///
/// 传结构体而不是传 `&Request` + `&Response` 两个引用：消费方（中间件、日志、代理）
/// 手里的数据形态各不相同，有的只有响应没有请求（`error_page` 在响应阶段补头部），
/// 有的两者都有。统一成一份快照，也让"变量取值只依赖这里列出的字段"变成可审查的。
#[derive(Clone, Debug, Default)]
pub struct Facts {
    pub remote_addr: String,
    pub remote_port: u16,
    pub request_id: String,
    pub host: String,
    /// 解码后的路径
    pub uri: String,
    /// 原始请求目标（未解码）
    pub request_uri: String,
    pub query_string: String,
    pub scheme: String,
    pub method: String,
    pub protocol: String,
    pub status: u16,
    pub body_bytes_sent: u64,
    pub request_length: u64,
    pub request_time_ms: u64,
    /// 本次请求的墙上时钟（Unix 秒）；`0` 表示未提供（时间变量取空串）
    pub now_secs: i64,
    /// 本地时区偏移（秒）；与 `now_secs` 一起渲染时间变量
    pub tz_offset_secs: i32,
    /// 认证用户名（无认证层时为空）
    pub remote_user: String,
    /// 整个请求行（METHOD target PROTO）；空表示未提供
    pub request_line: String,
    pub upstream_addr: String,
    pub upstream_status: String,
    /// `$upstream_response_time`：每次尝试的耗时，逗号分隔；`-` 表示不可测。
    pub upstream_response_time: String,
    /// `$upstream_cache_status`：命中状态；空表示本请求没经过缓存。
    pub upstream_cache_status: String,
    /// 本机主机名（`$hostname`）；空表示未提供。
    pub hostname: String,
    /// 当前 Unix 毫秒（`$msec`）；`0` 表示未提供。
    pub now_millis: u64,
    /// 已完整读入内存的请求体（`$request_body`）；流式/文件体为空。
    pub request_body: String,
    /// `$request_filename`：静态引擎实际服务的磁盘路径；未命中文件时为空。
    pub request_filename: String,
    /// 中间件写入的请求级命名变量（如 `$uid_got` / `$uid_set`）。
    pub request_vars: RequestVars,
    /// 请求头快照：`map` 的键（如 `$http_user_agent`）需要它，日志与头部展开也共用。
    /// 默认空表 —— 只填真正会影响本次求值的头，避免每个消费方复制两份。
    pub headers: HeaderMap,
    /// 响应头快照：`$sent_http_*` 的来源。
    pub sent_headers: HeaderMap,
    /// `$server_addr`：本连接本地侧地址；空表示连接层未提供。
    pub server_addr: String,
    /// `$server_port`：本连接本地侧端口；`0` 表示未提供。
    pub server_port: u16,
    /// `$server_name`：配置的服务块名；空表示未配置。
    pub server_name: String,
    /// `$connection`：连接序号；`0` 表示未提供。
    pub connection: u64,
    /// `$connection_requests`：该连接已处理的请求数（含本请求）；`0` 表示未提供。
    pub connection_requests: u64,
}

impl Facts {
    pub fn new() -> Facts {
        Facts::default()
    }

    /// 单个**内置**变量的取值。头部变量不在这里（本结构体不持有两份 HeaderMap 拷贝），
    /// 由调用方的 lookup 提供。
    pub fn value_of(&self, r: &Ref) -> String {
        match r {
            Ref::Builtin(Var::RemoteAddr) => self.remote_addr.clone(),
            Ref::Builtin(Var::RemotePort) => self.remote_port.to_string(),
            Ref::Builtin(Var::RequestId) => self.request_id.clone(),
            Ref::Builtin(Var::Host) => self.host.clone(),
            Ref::Builtin(Var::Uri) => self.uri.clone(),
            Ref::Builtin(Var::RequestUri) => self.request_uri.clone(),
            Ref::Builtin(Var::QueryString) => self.query_string.clone(),
            Ref::Builtin(Var::Scheme) => self.scheme.clone(),
            Ref::Builtin(Var::Method) => self.method.clone(),
            Ref::Builtin(Var::Protocol) => self.protocol.clone(),
            Ref::Builtin(Var::Status) => self.status.to_string(),
            Ref::Builtin(Var::BodyBytesSent) => self.body_bytes_sent.to_string(),
            Ref::Builtin(Var::RequestLength) => self.request_length.to_string(),
            Ref::Builtin(Var::RequestTimeMs) => self.request_time_ms.to_string(),
            Ref::Builtin(Var::TimeLocal) => format_time_local(self.now_secs, self.tz_offset_secs),
            Ref::Builtin(Var::TimeIso8601) => {
                format_time_iso8601(self.now_secs, self.tz_offset_secs)
            }
            Ref::Builtin(Var::RemoteUser) => self.remote_user.clone(),
            Ref::Builtin(Var::Request) => self.request_line.clone(),
            Ref::Builtin(Var::UpstreamAddr) => self.upstream_addr.clone(),
            Ref::Builtin(Var::UpstreamStatus) => self.upstream_status.clone(),
            Ref::Builtin(Var::UpstreamResponseTime) => self.upstream_response_time.clone(),
            Ref::Builtin(Var::UpstreamCacheStatus) => self.upstream_cache_status.clone(),
            Ref::Builtin(Var::BinaryRemoteAddr) => binary_addr(&self.remote_addr),
            Ref::Builtin(Var::Hostname) => self.hostname.clone(),
            Ref::Builtin(Var::Msec) => {
                if self.now_millis == 0 {
                    String::new()
                } else {
                    format!("{}.{:03}", self.now_millis / 1000, self.now_millis % 1000)
                }
            }
            Ref::Builtin(Var::RequestBody) => self.request_body.clone(),
            Ref::Builtin(Var::RequestFilename) => self.request_filename.clone(),
            Ref::Builtin(Var::ServerAddr) => self.server_addr.clone(),
            Ref::Builtin(Var::ServerPort) => {
                if self.server_port == 0 {
                    String::new()
                } else {
                    self.server_port.to_string()
                }
            }
            Ref::Builtin(Var::ServerName) => self.server_name.clone(),
            Ref::Builtin(Var::Connection) => {
                if self.connection == 0 {
                    String::new()
                } else {
                    self.connection.to_string()
                }
            }
            Ref::Builtin(Var::ConnectionRequests) => {
                if self.connection_requests == 0 {
                    String::new()
                } else {
                    self.connection_requests.to_string()
                }
            }
            Ref::Arg(name) => query_arg(&self.query_string, name).unwrap_or_default(),
            Ref::Cookie(name) => cookie_value(&self.headers, name).unwrap_or_default(),
            Ref::Header { name, sent } => {
                let map = if *sent {
                    &self.sent_headers
                } else {
                    &self.headers
                };
                map.get(name.as_str())
                    .map(|v| String::from_utf8_lossy(v).into_owned())
                    .unwrap_or_default()
            }
            Ref::Named(_) => String::new(),
        }
    }
}

// ---------------------------------------------------------------------------
// 时间格式化（自研，不引 chrono）
// ---------------------------------------------------------------------------

/// 民用历换算：Unix 秒 -> `(年, 月[1-12], 日, 时, 分, 秒)`。
///
/// 用 Howard Hinnant 的 `civil_from_days` 算法：纯整数、无表、无循环，
/// 且对负时间戳（1970 之前）同样正确。`chrono` 会把时区数据库拖进依赖树，
/// 而日志只需要"把秒数写成人看的格式"这一件事。
pub fn civil_from_unix(secs: i64) -> (i64, u32, u32, u32, u32, u32) {
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let year = if m <= 2 { y + 1 } else { y };
    (
        year,
        m,
        d,
        (rem / 3600) as u32,
        ((rem % 3600) / 60) as u32,
        (rem % 60) as u32,
    )
}

/// 英文月份缩写（CLF 固定用这三个字母）。
const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// `$time_local`：`10/Oct/2000:13:55:36 +0800`。
pub fn format_time_local(secs: i64, tz_offset_secs: i32) -> String {
    if secs <= 0 {
        return String::new();
    }
    let (y, m, d, hh, mm, ss) = civil_from_unix(secs + i64::from(tz_offset_secs));
    let (sign, off) = split_offset(tz_offset_secs);
    format!(
        "{d:02}/{mon}/{y:04}:{hh:02}:{mm:02}:{ss:02} {sign}{oh:02}{om:02}",
        mon = MONTHS[(m - 1) as usize],
        oh = off / 60,
        om = off % 60,
    )
}

/// `$time_iso8601`：`2000-10-10T13:55:36+08:00`。
pub fn format_time_iso8601(secs: i64, tz_offset_secs: i32) -> String {
    if secs <= 0 {
        return String::new();
    }
    let (y, m, d, hh, mm, ss) = civil_from_unix(secs + i64::from(tz_offset_secs));
    let (sign, off) = split_offset(tz_offset_secs);
    format!(
        "{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}{sign}{oh:02}:{om:02}",
        oh = off / 60,
        om = off % 60,
    )
}

/// 偏移量拆成 `(符号, 绝对分钟数)`。
fn split_offset(tz_offset_secs: i32) -> (&'static str, i32) {
    if tz_offset_secs < 0 {
        ("-", -tz_offset_secs / 60)
    } else {
        ("+", tz_offset_secs / 60)
    }
}

/// 剥掉会改写分帧/换行的字符。
///
/// 头部值、路径、查询串都可能含 CR/LF（客户端发的原始字节），而展开结果要进
/// 响应头或日志行——不剥就等于让客户端用一行日志注掉后面的内容，或更糟，
/// 让一个请求头给响应塞进第二个头（响应头注入）。
pub fn sanitize(value: &str) -> String {
    if !value
        .bytes()
        .any(|b| b == b'\r' || b == b'\n' || b == b'\0')
    {
        return value.to_string();
    }
    value
        .chars()
        .filter(|c| !matches!(c, '\r' | '\n' | '\0'))
        .collect()
}

/// 一段编译后的模板：字面量与变量交替。
#[derive(Clone, Debug, PartialEq, Eq)]
enum Piece {
    Lit(String),
    Ref(Ref),
}

/// 编译后的变量模板。
///
/// 构造期就把变量名解析完并校验，请求路径上只做拼接 ——
/// "配置写错启动即失败"这条纪律靠的就是把解析提前到这里。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Template {
    pieces: Vec<Piece>,
}

impl Template {
    /// 编译一个含 `$var` 的模板。`$$` 表示字面 `$`。
    pub fn compile(raw: &str) -> Result<Template> {
        Self::compile_with(raw, None)
    }

    /// 编译模板，同时接受 `source` 里已定义的命名变量（`geo` / `map`）。
    ///
    /// 未定义的变量仍在构造期报错：拼错变量名静默得到空串是比启动失败更贵的
    /// 运维事故（与 `deny_unknown_fields` 同一条纪律）。
    pub fn compile_with(raw: &str, source: Option<&dyn NamedSource>) -> Result<Template> {
        let mut pieces: Vec<Piece> = Vec::new();
        let mut lit = String::new();
        let mut chars = raw.chars().peekable();
        while let Some(c) = chars.next() {
            if c != '$' {
                lit.push(c);
                continue;
            }
            if chars.peek() == Some(&'$') {
                chars.next();
                lit.push('$');
                continue;
            }
            let mut name = String::new();
            let braced = chars.peek() == Some(&'{');
            if braced {
                // `${name}`：与 nginx 一样支持花括号定界，避免 `$varAAA` 被读成一个名字
                chars.next();
                loop {
                    match chars.next() {
                        Some('}') => break,
                        Some(n) if n.is_ascii_alphanumeric() || n == '_' => name.push(n),
                        Some(_) => return Err(VarError::Unknown(name)),
                        None => return Err(VarError::UnclosedBrace),
                    }
                }
            } else {
                while let Some(&n) = chars.peek() {
                    if n.is_ascii_alphanumeric() || n == '_' {
                        name.push(n);
                        chars.next();
                    } else {
                        break;
                    }
                }
            }
            if name.is_empty() {
                if braced {
                    return Err(VarError::EmptyName);
                }
                // `$` 后面不是名字：按字面量处理（与 Nginx 一致，`$` 本身合法）
                lit.push('$');
                continue;
            }
            let r = parse_ref_with(&name, source)?;
            if !lit.is_empty() {
                pieces.push(Piece::Lit(std::mem::take(&mut lit)));
            }
            pieces.push(Piece::Ref(r));
        }
        if !lit.is_empty() {
            pieces.push(Piece::Lit(lit));
        }
        Ok(Template { pieces })
    }

    /// 模板里引用了哪些变量（供调用方声明依赖，也便于测试断言）。
    pub fn refs(&self) -> Vec<Ref> {
        self.pieces
            .iter()
            .filter_map(|p| match p {
                Piece::Ref(r) => Some(r.clone()),
                Piece::Lit(_) => None,
            })
            .collect()
    }

    /// 是否含任何变量（纯字面量模板可让调用方跳过求值）。
    pub fn has_vars(&self) -> bool {
        self.pieces.iter().any(|p| matches!(p, Piece::Ref(_)))
    }

    /// 求值。`lookup` 提供头部/命名变量的取值；返回 `None` 时回落到
    /// [`Facts`] 里已经携带的头部快照（再没有就是空串）。
    pub fn render(&self, facts: &Facts, lookup: &dyn Fn(&Ref) -> Option<String>) -> String {
        self.render_with_values(facts, lookup, &|v: &str| v.to_string())
    }

    /// 与 [`render`](Self::render) 相同，但对每个**变量替换出的值**先套一层
    /// `post` 再拼接；模板字面量不经过它。
    ///
    /// 为什么要有这个钩子：`sanitize`（剥 CR/LF/NUL）是所有消费者共享的底线，
    /// 不能为单个消费者加重；而访问日志需要"值里剩下的控制字节转义成 `\xHH`、
    /// 字面量原样保留"——这是值级后处理。挂在这里（而不是让调用方自己拼）
    /// 才能覆盖 `$arg_*` / `$cookie_*` 这类在本 crate 内部求值的变量。
    pub fn render_with_values(
        &self,
        facts: &Facts,
        lookup: &dyn Fn(&Ref) -> Option<String>,
        post: &dyn Fn(&str) -> String,
    ) -> String {
        let mut out = String::new();
        for p in &self.pieces {
            match p {
                Piece::Lit(s) => out.push_str(s),
                Piece::Ref(r) => match r {
                    Ref::Builtin(_) | Ref::Arg(_) | Ref::Cookie(_) => {
                        out.push_str(&post(&sanitize(&facts.value_of(r))))
                    }
                    Ref::Header { .. } | Ref::Named(_) => {
                        if let Some(v) = lookup(r) {
                            out.push_str(&post(&sanitize(&v)));
                        } else {
                            out.push_str(&post(&sanitize(&facts.value_of(r))));
                        }
                    }
                },
            }
        }
        out
    }
}

/// 便捷：编译并立即用内置变量求值（不含头部变量）。
pub fn render_builtins(raw: &str, facts: &Facts) -> Result<String> {
    let t = Template::compile(raw)?;
    Ok(t.render(facts, &|_| None))
}

// ---------------------------------------------------------------------------
// geo / map 的公共判定形状
// ---------------------------------------------------------------------------

/// `geo` / `map` 的取值来源。
///
/// 两者的差别只在"用什么当键"：`geo` 的键是对端地址（`$remote_addr`），
/// `map` 的键可以是任意变量的值。共用一个 trait 之后，两边的查找、
/// 默认值、未命中语义只有一份实现。
pub trait KeySource {
    /// 本次请求的键（`None` = 取不到键，按未命中处理）。
    fn key(&self, facts: &Facts) -> Option<String>;
}

/// 以对端地址为键（Nginx `geo $remote_addr $var { ... }`）。
#[derive(Clone, Copy, Debug, Default)]
pub struct RemoteAddrKey;

impl KeySource for RemoteAddrKey {
    fn key(&self, facts: &Facts) -> Option<String> {
        if facts.remote_addr.is_empty() {
            None
        } else {
            Some(facts.remote_addr.clone())
        }
    }
}

/// 以某个变量的值为键（Nginx `map $http_user_agent $var { ... }`）。
#[derive(Clone, Debug)]
pub struct VarKey {
    r: Ref,
}

impl VarKey {
    /// 用一个变量当键；变量名不合法时构造期报错。
    pub fn new(name: &str) -> Result<VarKey> {
        Ok(VarKey {
            r: parse_ref(name)?,
        })
    }

    pub fn r#ref(&self) -> &Ref {
        &self.r
    }

    /// 这个键在 Nginx 里的写法（不含 $），供日志与错误信息使用。
    pub fn r#ref_nginx_name(&self) -> String {
        match &self.r {
            Ref::Builtin(v) => v.nginx_name().to_string(),
            Ref::Arg(name) => format!("arg_{name}"),
            Ref::Cookie(name) => format!("cookie_{name}"),
            Ref::Header { name, sent } => {
                if *sent {
                    format!("sent_http_{}", name.replace('-', "_"))
                } else {
                    format!("http_{}", name.replace('-', "_"))
                }
            }
            Ref::Named(name) => name.clone(),
        }
    }
}

/// 从原始 query 串中取一个参数（`+` 按表单/URI query 惯例视为空格）。
///
/// 只按第一次出现取值，与 nginx 的 `$arg_*` 一致；键名比较不区分 ASCII 大小写，
/// 值做 percent 解码。非法 `%` 序列按字面保留，绝不让解析失败变成错误响应。
fn query_arg(query: &str, wanted: &str) -> Option<String> {
    for pair in query.split('&') {
        let (raw_key, raw_value) = pair.split_once('=').unwrap_or((pair, ""));
        let key = decode_query_part(raw_key);
        if key.eq_ignore_ascii_case(wanted) {
            return Some(decode_query_part(raw_value));
        }
    }
    None
}

fn decode_query_part(raw: &str) -> String {
    let mut out = Vec::with_capacity(raw.len());
    xorevia_core::util::str::percent_decode_bytes_into(raw.as_bytes(), true, &mut out);
    String::from_utf8_lossy(&out).into_owned()
}

/// `$cookie_<name>`：从 `Cookie` 头里取第一个同名值。
///
/// 名字大小写敏感（RFC 6265 与 nginx 均如此）；值不做百分号解码——
/// nginx 同样原样返回 Cookie 里的字节，要不要解码由使用方决定。
fn cookie_value(headers: &HeaderMap, wanted: &str) -> Option<String> {
    let raw = headers.get_str("cookie")?;
    for part in raw.split(';') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let (name, value) = part.split_once('=').unwrap_or((part, ""));
        if name.trim() == wanted {
            return Some(value.trim().to_string());
        }
    }
    None
}

/// `$binary_remote_addr`：把文本地址打包成 nginx 的二进制口径，再以十六进制呈现。
fn binary_addr(addr: &str) -> String {
    use std::net::IpAddr;
    let ip: IpAddr = match addr.parse() {
        Ok(ip) => ip,
        Err(_) => return String::new(),
    };
    let octets: Vec<u8> = match ip {
        IpAddr::V4(v4) => v4.octets().to_vec(),
        IpAddr::V6(v6) => v6.octets().to_vec(),
    };
    let mut out = String::with_capacity(octets.len() * 2);
    for b in octets {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// `$hostname`：进程主机名。std 没有 gethostname，用环境变量并按需缓存一次。
pub fn hostname() -> String {
    use std::sync::OnceLock;
    static HOSTNAME: OnceLock<String> = OnceLock::new();
    HOSTNAME
        .get_or_init(|| {
            std::env::var("COMPUTERNAME")
                .or_else(|_| std::env::var("HOSTNAME"))
                .unwrap_or_default()
        })
        .clone()
}

impl KeySource for VarKey {
    fn key(&self, facts: &Facts) -> Option<String> {
        let v = facts.value_of(&self.r);
        if v.is_empty() { None } else { Some(v) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_builtin_names() {
        for name in [
            "remote_addr",
            "uri",
            "status",
            "request_method",
            "body_bytes_sent",
            "upstream_addr",
        ] {
            assert!(parse_ref(name).is_ok(), "{name} should parse");
        }
        assert!(matches!(parse_ref("nope"), Err(VarError::Unknown(_))));
        assert!(matches!(
            parse_ref("http_"),
            Err(VarError::MissingHeaderName)
        ));
        assert!(matches!(parse_ref(""), Err(VarError::EmptyName)));
    }

    #[test]
    fn connection_variables_render_from_facts() {
        let t = Template::compile(
            "$server_addr:$server_port|$server_name|$connection|$connection_requests",
        )
        .expect("compile");
        let f = Facts {
            server_addr: "192.0.2.10".into(),
            server_port: 8080,
            server_name: "example.test".into(),
            connection: 42,
            connection_requests: 3,
            ..Default::default()
        };
        assert_eq!(t.render(&f, &|_| None), "192.0.2.10:8080|example.test|42|3");
        // 连接层未提供时渲染为空串（而不是 `0`，与 nginx 的"未设置"区分）
        let empty = t.render(&Facts::default(), &|_| None);
        assert_eq!(empty, ":|||");
    }

    #[test]
    fn header_underscores_become_hyphens() {
        let r = parse_ref("http_user_agent").expect("ua");
        assert_eq!(
            r,
            Ref::Header {
                name: "user-agent".to_string(),
                sent: false
            }
        );
        let s = parse_ref("sent_http_x_cache").expect("sent");
        assert_eq!(
            s,
            Ref::Header {
                name: "x-cache".to_string(),
                sent: true
            }
        );
    }

    #[test]
    fn query_args_are_decoded_and_available_to_templates() {
        let t = Template::compile("$arg_st|$arg_expires|$arg_missing").expect("compile");
        let f = Facts {
            query_string: "ST=a%2Bb&EXPIRES=1700000000&st=ignored".into(),
            ..Default::default()
        };
        assert_eq!(
            t.render(&f, &|_| None),
            "a+b|1700000000|",
            "第一次出现的参数生效，percent 解码后再进模板"
        );
        assert!(matches!(parse_ref("arg_"), Err(VarError::MissingArgName)));
        assert!(matches!(
            parse_ref("arg_name"),
            Ok(Ref::Arg(ref name)) if name == "name"
        ));
    }

    #[test]
    fn renders_mixed_template() {
        let t =
            Template::compile("$remote_addr - $request_method $uri -> $status").expect("compile");
        let f = Facts {
            remote_addr: "10.0.0.7".into(),
            method: "GET".into(),
            uri: "/a/b".into(),
            status: 200,
            ..Default::default()
        };
        assert_eq!(t.render(&f, &|_| None), "10.0.0.7 - GET /a/b -> 200");
        assert!(t.has_vars());
        assert_eq!(t.refs().len(), 4);
    }

    #[test]
    fn header_vars_come_from_lookup() {
        let t = Template::compile("$http_x_tenant").expect("compile");
        let f = Facts::default();
        let hit = t.render(&f, &|r| match r {
            Ref::Header { name, .. } if name == "x-tenant" => Some("acme".into()),
            _ => None,
        });
        assert_eq!(hit, "acme");
        let miss = t.render(&f, &|_| None);
        assert_eq!(miss, "");
    }

    #[test]
    fn braced_variable_names_are_supported() {
        let t = Template::compile("${remote_addr}AAA $uri").expect("compile");
        let f = Facts {
            remote_addr: "10.0.0.7".into(),
            uri: "/a".into(),
            ..Default::default()
        };
        assert_eq!(t.render(&f, &|_| None), "10.0.0.7AAA /a");
        assert!(matches!(Template::compile("${}"), Err(VarError::EmptyName)));
        assert!(matches!(
            Template::compile("${remote_addr"),
            Err(VarError::UnclosedBrace)
        ));
    }

    #[test]
    fn dollar_escape_and_trailing_dollar() {
        let t = Template::compile("cost $$5 $").expect("compile");
        let f = Facts::default();
        assert_eq!(t.render(&f, &|_| None), "cost $5 $");
        assert!(!t.has_vars());
    }

    #[test]
    fn sanitize_strips_framing_chars() {
        assert_eq!(sanitize("a\r\nX-Evil: 1"), "aX-Evil: 1");
        assert_eq!(sanitize("a\0b"), "ab");
        // 无CRLF/NUL 时零分配路径仍返回同样内容
        assert_eq!(sanitize("plain"), "plain");
    }

    #[test]
    fn civil_from_unix_matches_known_dates() {
        // 2000-10-10T13:55:36Z（Nginx 文档里的例子）
        let (y, m, d, hh, mm, ss) = civil_from_unix(971_186_136);
        assert_eq!((y, m, d, hh, mm, ss), (2000, 10, 10, 13, 55, 36));
        // 1970-01-01T00:00:00Z 与次日
        assert_eq!(civil_from_unix(0), (1970, 1, 1, 0, 0, 0));
        assert_eq!(civil_from_unix(86_400), (1970, 1, 2, 0, 0, 0));
        // 闰日：2000-02-29 存在，1900-02-29 不存在
        assert_eq!(civil_from_unix(951_782_400), (2000, 2, 29, 0, 0, 0));
    }

    #[test]
    fn time_local_and_iso8601_render() {
        // +0800 下 971117736 秒 = 2000-10-10 21:55:36
        assert_eq!(
            format_time_local(971_186_136, 8 * 3600),
            "10/Oct/2000:21:55:36 +0800"
        );
        assert_eq!(
            format_time_iso8601(971_186_136, 8 * 3600),
            "2000-10-10T21:55:36+08:00"
        );
        // 负偏移
        assert_eq!(
            format_time_iso8601(971_186_136, -5 * 3600),
            "2000-10-10T08:55:36-05:00"
        );
        // 没有时钟事实时给空串而不是编一个时间
        assert_eq!(format_time_local(0, 0), "");
    }

    #[test]
    fn time_and_user_vars_render_from_facts() {
        let t = Template::compile("$time_iso8601 $remote_user $status").expect("compile");
        let f = Facts {
            now_secs: 971_186_136,
            tz_offset_secs: 0,
            remote_user: "alice".into(),
            status: 200,
            ..Default::default()
        };
        assert_eq!(
            t.render(&f, &|_| None),
            "2000-10-10T13:55:36+00:00 alice 200"
        );
    }

    #[test]
    fn unknown_var_fails_at_compile_not_at_render() {
        let err = Template::compile("$remote_addr $typo").unwrap_err();
        assert!(matches!(err, VarError::Unknown(ref n) if n == "typo"));
    }

    struct Fx;

    impl NamedSource for Fx {
        fn names(&self) -> Vec<String> {
            vec!["region".to_string()]
        }

        fn value(&self, name: &str, facts: &Facts) -> Option<String> {
            (name == "region").then(|| format!("r-{}", facts.remote_addr))
        }
    }

    #[test]
    fn named_source_is_validated_at_compile_and_rendered() {
        let src = Fx;
        // 未声明命名变量时，未知名字仍在构造期报错
        assert!(Template::compile("$region").is_err());
        let t = Template::compile_with("$region/$uri", Some(&src)).expect("compile");
        let f = Facts {
            remote_addr: "10.0.0.7".into(),
            uri: "/a".into(),
            ..Default::default()
        };
        assert_eq!(
            t.render(&f, &|r| match r {
                Ref::Named(n) => src.value(n, &f),
                _ => None,
            }),
            "r-10.0.0.7//a"
        );
        assert_eq!(t.refs()[0], Ref::Named("region".into()));
    }

    #[test]
    fn header_facts_are_available_without_a_lookup() {
        let t = Template::compile("$http_user_agent|$sent_http_x_cache").expect("compile");
        let mut f = Facts::default();
        f.headers.insert("user-agent", "curl/8");
        f.sent_headers.insert("x-cache", "HIT");
        assert_eq!(t.render(&f, &|_| None), "curl/8|HIT");
    }

    #[test]
    fn cookie_vars_are_case_sensitive_and_first_value_wins() {
        let t = Template::compile("$cookie_session|$cookie_MISSING").expect("compile");
        let mut f = Facts::default();
        // 同名 Cookie 只取第一个；`Session` 与 `session` 不是同一个名字。
        f.headers.insert(
            "cookie",
            "session=abc; theme=dark; session=zzz; Session=upper",
        );
        assert_eq!(t.render(&f, &|_| None), "abc|");
        assert!(matches!(
            parse_ref("cookie_"),
            Err(VarError::MissingCookieName)
        ));
        assert!(matches!(
            parse_ref("cookie_session"),
            Ok(Ref::Cookie(ref n)) if n == "session"
        ));
    }

    #[test]
    fn binary_remote_addr_is_hex_packed() {
        let t = Template::compile("$binary_remote_addr").expect("compile");
        let v4 = Facts {
            remote_addr: "127.0.0.1".into(),
            ..Default::default()
        };
        assert_eq!(t.render(&v4, &|_| None), "7f000001");
        let v6 = Facts {
            remote_addr: "::1".into(),
            ..Default::default()
        };
        assert_eq!(t.render(&v6, &|_| None), "00000000000000000000000000000001");
        let bad = Facts {
            remote_addr: "not-an-ip".into(),
            ..Default::default()
        };
        assert_eq!(t.render(&bad, &|_| None), "", "不可解析时给空串");
    }

    #[test]
    fn msec_hostname_and_request_body_render() {
        let t = Template::compile("$msec|$hostname|$request_body").expect("compile");
        let f = Facts {
            now_millis: 1_234_567,
            hostname: "edge-1".into(),
            request_body: "a=1".into(),
            ..Default::default()
        };
        assert_eq!(t.render(&f, &|_| None), "1234.567|edge-1|a=1");
        // 没有事实时是空串，而不是编造 0 / 空主机名占位。
        let d = Facts::default();
        assert_eq!(t.render(&d, &|_| None), "||");
    }

    #[test]
    fn request_filename_is_a_builtin_variable() {
        assert_eq!(
            parse_ref("request_filename").expect("已知变量"),
            Ref::Builtin(Var::RequestFilename)
        );
        let t = Template::compile("file=$request_filename").expect("compile");
        let f = Facts {
            request_filename: "/srv/www/index.html".into(),
            ..Default::default()
        };
        assert_eq!(t.render(&f, &|_| None), "file=/srv/www/index.html");
        // 未命中文档时为空串
        assert_eq!(t.render(&Facts::default(), &|_| None), "file=");
    }
}
