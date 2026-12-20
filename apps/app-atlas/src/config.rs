//! 独立版的 TOML 配置文件：**整个仓库唯一允许读配置文件的地方**。
//!
//! ## 为什么例外发生在独立版
//!
//! 框架与共享层的"无配置文件"约束（AGENTS.md §4-3）针对的是**库形态**：库不该替
//! 宿主决定配置从哪来。而独立版是"像 nginx 一样一条命令起服务"的**进程形态**——
//! 进程级参数（监听地址、worker 数、超时、TLS 证书路径）没有配置文件就只能改代码
//! 重编译，这与它自己的定位矛盾。因此：配置文件只住在本 crate，映射到的全部是
//! `xorevia-app-shared` / `xorevia-rt` / `xorevia-tls` 的**既有真实旋钮**，不新增任何
//! "解析了但不生效"的假开关。
//!
//! ## 诚实性纪律（与假开关清零同一口径）
//!
//! - TOML 里出现**未编译能力**的节（如关掉 `tls` feature 后写 `[tls]`）→ 启动期
//!   报错并指明该功能未编译，而不是静默忽略——静默忽略就是"配置看似生效"的假开关。
//! - **未知键一律报错**（serde `deny_unknown_fields`）：拼错键名静默通过是最贵的
//!   运维事故（nginx 对未知指令也是直接拒绝启动）。
//! - 时长接受 `15s` / `500ms` / `90s` 这类 nginx 风格后缀，也接受纯秒数；
//!   非法单位启动期报错。
//!
//! ## 优先级
//!
//! 配置文件 > 内置默认。命令行只提供 `--config` 与 `--check`，没有覆盖单个字段的
//! 开关（避免"文件里写了一份、命令行又改一份"的双源头）。

use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::Deserialize;
use xorevia::prelude::*;

use xorevia_app_shared::{AssemblyConfig, SecretToken, StaticMode};

// `image_filter_buffer` 复用反代配置面的 nginx 尺寸解析（"1m" / "512k" / 裸字节），
// 避免静态节与代理节各写一份"看着一样、边界不同"的容量解析。
use crate::config::proxy::ByteSize;

pub mod proxy;
pub mod stream;

/// 从默认路径加载：存在则解析，不存在返回 `None`（无配置 = 全默认，行为与
/// 不带 `--config` 的旧版完全一致）。其它 IO 错误（权限/编码）如实上抛。
pub const DEFAULT_CONFIG_PATH: &str = "config.toml";

/// 配置文件大小上限（8 MiB）：`read_to_string` 全量载入没有天然上限，超大文件
/// 会在启动期一次性吃满内存（OOM 是 abort，击穿整个进程）。正常手写配置远到
/// 不了这个量级，超过它几乎必然是误把数据文件/日志当配置喂进来——读前先
/// `metadata` 量长度直接拒绝，既不把上限之外的字节拉进内存，也不读进来再赌。
pub const MAX_CONFIG_BYTES: u64 = 8 * 1024 * 1024;

/// 读入配置文件，超过 [`MAX_CONFIG_BYTES`] 直接报"配置文件过大"。
///
/// TOML（[`StandaloneConfig::load`]）与 nginx.conf（`load_tree`）两个入口共用
/// 这一道闸，保证上限与超限口径只有一份；`read_err` 用于构造读取失败的文案——
/// 两个入口的既有错误风格不同（英文 `cannot read config` / 中文 `无法读取
/// nginx 配置`），由各自闭包保持原口径。错误信息只含路径与字节数，绝不回显
/// 文件内容（配置里可能有密钥）。
pub(crate) fn read_config_capped(
    path: &Path,
    read_err: impl Fn(std::io::Error) -> String,
) -> Result<String, String> {
    // `map_err` 按值收参，两处都要用同一闭包 → 传借用（`&F: Fn` 仍是 `Fn`）
    let len = std::fs::metadata(path).map_err(&read_err)?.len();
    if len > MAX_CONFIG_BYTES {
        return Err(format!(
            "配置文件过大: {} 共 {len} 字节, 超过上限 {MAX_CONFIG_BYTES} 字节",
            path.display()
        ));
    }
    std::fs::read_to_string(path).map_err(&read_err)
}

/// 完整配置（TOML 的直接投影）。所有节可选；所有字段可选。
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct StandaloneConfig {
    /// `[server]`：进程与连接层（对应 `ServerConfig` + `Runtime` builder）。
    pub server: ServerSection,
    /// `[tls]`：HTTPS 端点（feature `tls` 未编译时该节必须缺失）。
    pub tls: Option<TlsSection>,
    /// `[governance]`：治理中间件参数（对应 `AssemblyConfig`）。
    pub governance: GovernanceSection,
    /// `[static]`：静态托管（独立版默认关；打开即挂 `ServeDir`）。
    pub r#static: Option<StaticSection>,
    /// `[panel]`：运维面板开关（默认 false；首次打开时由页面初始化管理员）。
    pub panel: PanelSection,
    /// AI MCP 端点开关（默认 false；显式开启必须配置非空 `[mcp].token`）。
    pub mcp: McpSection,
    /// `[auth]`：用户业务 API 的 Bearer 令牌。
    pub auth: AuthSection,
    /// `[log]`：日志级别（`error|warn|info|debug|trace`，默认 `info`）。
    pub log: LogSection,
    /// `[i18n]`：进程默认语言。语言包是编译期能力（如 feature `i18n-zh`），
    /// 配置里只选择已编入的那一个；缺省英文。
    pub i18n: I18nSection,
    /// `[auth_basic]`：HTTP Basic 认证（feature `basic-auth` 未编译时该节必须缺失）。
    pub auth_basic: Option<AuthBasicSection>,
    /// `[error_page]`：状态码 → 页面（feature `error-page`）。
    pub error_page: Option<ErrorPageSection>,
    /// `[geo]`：geo / map 命名变量（feature `geo`）。
    pub geo: Option<GeoSection>,
    /// `[secure_link]`：MD5 安全链接（feature `secure-link`）。
    pub secure_link: Option<SecureLinkSection>,
    /// `[mail]`：邮件代理（feature `mail` 未编译时该节必须缺失）。
    pub mail: Option<MailSection>,
    /// `[stream]`：四层代理（feature `stream` 未编译时该节出现即启动报错）。
    pub stream: Option<stream::StreamSection>,
    /// `[proxy]` / `[http]`：HTTP 反向代理与 gRPC 反代（feature `proxy` / `grpc`）。
    #[serde(alias = "http")]
    pub proxy: Option<proxy::ProxySection>,
}

/// `[error_page]`：`error_page 404 /404.html;` 的 TOML 形态。
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ErrorPageSection {
    /// `[[error_page.rules]]` 列表。
    pub rules: Vec<ErrorPageRule>,
    /// 未列出状态码的统一回落页。
    pub fallback: Option<String>,
    /// `recursive_error_pages on|off`（默认 false）。
    pub recursive: Option<bool>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ErrorPageRule {
    /// 命中的状态码（100-599）。
    pub status: u16,
    /// 进程内路径（`/path`）或命名 location（`@name`），不能用外站 URL。
    pub path: String,
    /// `error_page 404 =200 /ok.html` 的 `=200`；不写则保留原状态码。
    pub rewrite_status: Option<u16>,
}

/// `[geo]`：一组 `geo` / `map` 表。值是纯字符串，不再做变量展开。
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct GeoSection {
    pub tables: Vec<GeoTable>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GeoTable {
    /// 变量名（模板里写 `$name`）。
    pub name: String,
    /// 键来源：`$remote_addr`（geo）或任意内置变量（map，如 `$http_user_agent`）。
    pub key: String,
    /// 未命中时的值（必填：省略 default 拿到空串是经典事故源）。
    pub default: String,
    #[serde(default)]
    pub entries: Vec<GeoEntry>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GeoEntry {
    /// 地址段（含 `/`）或精确字符串。
    pub key: String,
    pub value: String,
}

/// `[auth_basic]`：对应 nginx 的 `auth_basic` / `auth_basic_user_file`。
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthBasicSection {
    /// htpasswd 文件路径（**必填**：没有它这一节没有意义）。
    pub user_file: PathBuf,
    /// realm，默认 `Restricted`。
    pub realm: Option<String>,
}

/// `[auth]`：用户业务 API（`/api/users`、`/api/user`）的 Bearer 令牌。
#[derive(Clone, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct AuthSection {
    /// 非回环监听时必填；配置后回环请求也必须携带相同 Bearer 令牌。
    pub token: Option<String>,
}

impl std::fmt::Debug for AuthSection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthSection")
            .field("token", &self.token.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

/// `[secure_link]`：`secure_link` + `secure_link_md5` 的 TOML 形态。
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecureLinkSection {
    /// `hmac-sha256`（默认）或显式兼容值 `nginx-md5`。
    pub algorithm: Option<String>,
    /// `secure_link $arg_sig,$arg_expires;` 的表达式。
    pub expression: String,
    /// HMAC-SHA256 的待签名消息模板。
    pub message: Option<String>,
    /// HMAC-SHA256 密钥；不会出现在 `Debug` 输出里。
    pub secret: Option<String>,
    /// 旧式 nginx `secure_link_md5` 模板（仅 `algorithm = "nginx-md5"`）。
    pub md5: Option<String>,
    /// 只保护该路径前缀；省略 = 全站。
    pub prefix: Option<String>,
    /// 签名无效时的状态码，默认 403。
    pub invalid_status: Option<u16>,
    /// 签名有效但已过期时的状态码，默认 410。
    pub expired_status: Option<u16>,
}

impl std::fmt::Debug for SecureLinkSection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecureLinkSection")
            .field("algorithm", &self.algorithm)
            .field("expression", &self.expression)
            .field("message", &self.message)
            .field("secret", &self.secret.as_ref().map(|_| "<redacted>"))
            .field("md5", &"<redacted>")
            .field("prefix", &self.prefix)
            .field("invalid_status", &self.invalid_status)
            .field("expired_status", &self.expired_status)
            .finish()
    }
}

/// `[mail]`：nginx `mail {}` 上下文的 TOML 形态。
///
/// nginx 里一个 `mail {}` 可含多个 `server { listen …; protocol …; }`，这里用
/// `[[mail.listeners]]` 表达同样的"一端一块"结构；其余键是 `mail {}` 级共享项。
/// 上游地址不来自配置：nginx（与本 crate）都从 `auth_http` 的
/// `Auth-Server` / `Auth-Port` 响应头拿。nginx mail 没有 `proxy_pass` 指令。
#[derive(Clone, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct MailSection {
    /// `auth_http host:port/path`（**必填**；支持 http/https）。
    pub auth_http: Option<String>,
    /// `auth_http_header name value`（多对；写成 `[mail.auth_http_headers]` 表）。
    pub auth_http_headers: std::collections::BTreeMap<String, String>,
    /// HTTPS auth_http 的信任锚 PEM；可多次配置。
    pub auth_http_ca: Vec<PathBuf>,
    /// 显式允许非回环 HTTP auth_http；默认拒绝明文凭据链路。
    pub allow_plaintext_auth_http: Option<bool>,
    /// 上游凭据链路策略：loopback-plaintext / require-tls / allow-plaintext。
    pub upstream_tls: Option<String>,
    /// 上游 STARTTLS 的信任锚 PEM；require-tls 时必填。
    pub upstream_tls_ca: Vec<PathBuf>,
    /// 显式允许公网监听端在 STARTTLS 前接收明文认证；默认要求 only。
    pub allow_plaintext_listeners: Option<bool>,
    /// `auth_http_timeout`（默认 60s）。
    pub auth_http_timeout: Option<Humantime>,
    /// 会话空闲超时（nginx `timeout`，默认 60s）。
    pub timeout: Option<Humantime>,
    /// 上游建连超时（本 crate 拓宽项，默认 10s；nginx 复用 `timeout`）。
    pub connect_timeout: Option<Humantime>,
    /// 问候语服务名（nginx `server_name`，默认 `localhost`）。
    pub server_name: Option<String>,
    /// 上游认证失败时把上游原文回给客户端
    /// （nginx `proxy_pass_error_message`，默认 false）。
    pub proxy_pass_error_message: Option<bool>,
    /// SMTP 上游握手阶段发送 `XCLIENT`（nginx `xclient`，默认 false）。
    pub xclient: Option<bool>,
    /// SMTP 是否接受 `AUTH`（默认 true；false 时 EHLO 不宣告 AUTH）。
    pub smtp_auth: Option<bool>,
    /// 会话内允许的协议错误次数（默认 1）。
    pub max_errors: Option<usize>,
    /// 单行长度上限（默认 8 KiB）。
    pub max_line_bytes: Option<usize>,
    /// 全局在途会话上限（默认不限；nginx `limit_conn` 属 stream，语义不同）。
    pub max_connections: Option<usize>,
    /// 单 IP 在途会话上限（默认不限）。
    pub max_connections_per_ip: Option<usize>,
    /// 是否记会话日志（默认 true，对齐 nginx access_log 默认开启）。
    pub access_log: Option<bool>,
    /// 会话日志格式（`$mail_*` 变量；默认 nginx mail 预设）。
    pub access_log_format: Option<String>,
    /// 会话日志落盘路径（None = stdout）。
    pub access_log_path: Option<PathBuf>,
    /// 监听端（`[[mail.listeners]]`）。
    pub listeners: Vec<MailListener>,
}

/// 错误消息 / Debug 里的 `auth_http` 不能带 userinfo：运维常把 auth 服务
/// 的口令写进 URL，一行启动失败日志就足以泄露它。
fn redact_auth_http(raw: &str) -> String {
    // 无 scheme 的坏输入也要脱敏：启动期错误恰恰最常出现在这类拼错的配置上。
    let (prefix, rest) = match raw.find("://") {
        Some(pos) => (&raw[..pos + 3], &raw[pos + 3..]),
        None => ("", raw),
    };
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if let Some(at) = authority.find('@') {
        return format!(
            "{prefix}***@{}{}",
            &authority[at + 1..],
            &rest[authority_end..]
        );
    }
    raw.to_string()
}

impl std::fmt::Debug for MailSection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MailSection")
            .field(
                "auth_http",
                &self.auth_http.as_deref().map(redact_auth_http),
            )
            .field(
                "auth_http_header_names",
                &self.auth_http_headers.keys().collect::<Vec<_>>(),
            )
            .field("auth_http_ca", &self.auth_http_ca)
            .field("allow_plaintext_auth_http", &self.allow_plaintext_auth_http)
            .field("upstream_tls", &self.upstream_tls)
            .field("upstream_tls_ca", &self.upstream_tls_ca)
            .field("allow_plaintext_listeners", &self.allow_plaintext_listeners)
            .field("auth_http_timeout", &self.auth_http_timeout)
            .field("timeout", &self.timeout)
            .field("connect_timeout", &self.connect_timeout)
            .field("server_name", &self.server_name)
            .field("proxy_pass_error_message", &self.proxy_pass_error_message)
            .field("xclient", &self.xclient)
            .field("smtp_auth", &self.smtp_auth)
            .field("max_errors", &self.max_errors)
            .field("max_line_bytes", &self.max_line_bytes)
            .field("max_connections", &self.max_connections)
            .field("max_connections_per_ip", &self.max_connections_per_ip)
            .field("access_log", &self.access_log)
            .field("access_log_format", &self.access_log_format)
            .field("access_log_path", &self.access_log_path)
            .field("listeners", &self.listeners)
            .finish()
    }
}

/// `[[mail.listeners]]`：等价于 nginx 的一个 `server {}` 块。
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MailListener {
    /// `IP:端口`；只写端口（如 `110`）= `0.0.0.0:110`。
    pub listen: String,
    /// `pop3` / `imap` / `smtp`（**必填**）。
    pub protocol: String,
    /// `off` / `on` / `only`（默认 `off`，nginx `starttls`）。
    pub starttls: Option<String>,
    /// STARTTLS 证书（`starttls` 非 `off` 时必填）。
    pub cert: Option<PathBuf>,
    /// STARTTLS 私钥（`starttls` 非 `off` 时必填）。
    pub key: Option<PathBuf>,
}

impl MailSection {
    /// 纯结构校验（不依赖 `mail` feature，`--check` 与测试都能走到）。
    pub fn validate(&self) -> Result<(), String> {
        let url = self
            .auth_http
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                "auth_http is required (mail proxy takes upstream from the auth service)"
                    .to_string()
            })?;
        let (is_tls, rest) = if let Some(rest) = url.strip_prefix("https://") {
            (true, rest)
        } else if let Some(rest) = url.strip_prefix("http://") {
            (false, rest)
        } else {
            return Err(format!(
                "auth_http = {:?} must start with http:// or https://",
                redact_auth_http(url)
            ));
        };
        if rest.is_empty() || rest.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(format!(
                "auth_http = {:?} has an empty or illegal authority",
                redact_auth_http(url)
            ));
        }
        if is_tls && self.auth_http_ca.is_empty() {
            return Err("https auth_http requires [mail].auth_http_ca".into());
        }
        if let Some(policy) = self.upstream_tls.as_deref() {
            let policy = policy.trim().to_ascii_lowercase();
            if !matches!(
                policy.as_str(),
                "loopback-plaintext" | "require-tls" | "allow-plaintext"
            ) {
                return Err(format!(
                    "mail.upstream_tls = {policy:?} is invalid (expected loopback-plaintext | require-tls | allow-plaintext)"
                ));
            }
            if policy == "require-tls" && self.upstream_tls_ca.is_empty() {
                return Err("mail.upstream_tls = require-tls requires upstream_tls_ca".into());
            }
        }
        for (name, value) in &self.auth_http_headers {
            if name.trim().is_empty()
                || !name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            {
                return Err(format!(
                    "auth_http_headers name {name:?} is not a valid header token"
                ));
            }
            if value.chars().any(|c| c == '\r' || c == '\n' || c == '\0') {
                return Err(format!(
                    "auth_http_headers[{name:?}] contains CR/LF/NUL (header injection)"
                ));
            }
        }
        for (field, value) in [
            ("timeout", self.timeout),
            ("connect_timeout", self.connect_timeout),
            ("auth_http_timeout", self.auth_http_timeout),
        ] {
            if let Some(d) = value
                && d.0.is_zero()
            {
                return Err(format!("{field} = 0 is not a valid timeout"));
            }
        }
        if let Some(name) = &self.server_name
            && (name.trim().is_empty() || name.chars().any(char::is_control))
        {
            return Err("server_name must be non-empty and free of control characters".into());
        }
        for (field, value) in [
            ("max_line_bytes", self.max_line_bytes),
            ("max_connections", self.max_connections),
            ("max_connections_per_ip", self.max_connections_per_ip),
        ] {
            if value == Some(0) {
                return Err(format!("{field} = 0 would reject every session"));
            }
        }
        if self.access_log == Some(false)
            && (self.access_log_format.is_some() || self.access_log_path.is_some())
        {
            return Err(
                "access_log = false contradicts access_log_format / access_log_path".into(),
            );
        }
        if self.listeners.is_empty() {
            return Err("[mail] has no [[mail.listeners]] entry".into());
        }
        let mut seen: Vec<String> = Vec::new();
        for (i, l) in self.listeners.iter().enumerate() {
            let addr = normalize_mail_listen(&l.listen)
                .map_err(|e| format!("listeners[{i}].listen: {e}"))?;
            if seen.contains(&addr) {
                return Err(format!("listeners[{i}].listen {addr} is duplicated"));
            }
            seen.push(addr.clone());
            mail_protocol_token(&l.protocol)
                .map_err(|e| format!("listeners[{i}].protocol: {e}"))?;
            let starttls = mail_starttls_token(l.starttls.as_deref())
                .map_err(|e| format!("listeners[{i}].starttls: {e}"))?;
            let socket: std::net::SocketAddr = addr
                .parse()
                .map_err(|e| format!("listeners[{i}].listen: {e}"))?;
            if !socket.ip().is_loopback()
                && starttls != "only"
                && self.allow_plaintext_listeners != Some(true)
            {
                return Err(format!(
                    "listeners[{i}]: 非回环监听必须 starttls = \"only\"，或显式 allow_plaintext_listeners = true"
                ));
            }
            let has_cert = l.cert.is_some() || l.key.is_some();
            if starttls == "off" && has_cert {
                return Err(format!(
                    "listeners[{i}]: cert/key given but starttls = \"off\"; \
                     set starttls = \"on\"/\"only\" or drop the certificate"
                ));
            }
            if starttls != "off" && !has_cert {
                return Err(format!(
                    "listeners[{i}]: starttls = \"{starttls}\" requires both cert and key"
                ));
            }
            if (l.cert.is_some() && l.key.is_none()) || (l.key.is_some() && l.cert.is_none()) {
                return Err(format!(
                    "listeners[{i}]: cert and key must be provided together"
                ));
            }
        }
        #[cfg(feature = "mail")]
        if let Some(fmt) = self.access_log_format.as_deref()
            && self.access_log != Some(false)
        {
            xorevia::mail::MailLogFormat::compile(fmt)
                .map_err(|e| format!("access_log_format: {e}"))?;
        }
        Ok(())
    }
}

/// `listen` 归一化：`[::]:25` / `127.0.0.1:110` 原样接受；
/// 裸端口（nginx `listen 110;` 的常见写法）补成 `0.0.0.0:端口`。
pub fn normalize_mail_listen(raw: &str) -> Result<String, String> {
    let t = raw.trim();
    if let Ok(addr) = t.parse::<std::net::SocketAddr>() {
        return Ok(addr.to_string());
    }
    if !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit()) {
        let port: u16 = t
            .parse()
            .map_err(|_| format!("port {t:?} out of range 0-65535"))?;
        return Ok(format!("0.0.0.0:{port}"));
    }
    Err(format!(
        "{t:?} is not `IP:port` or a bare port (e.g. 0.0.0.0:110, [::]:143, 25)"
    ))
}

/// `protocol` 只认三个协议，大小写不敏感。
pub fn mail_protocol_token(raw: &str) -> Result<&'static str, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "pop3" => Ok("pop3"),
        "imap" => Ok("imap"),
        "smtp" => Ok("smtp"),
        other => Err(format!(
            "{other:?} is not a mail protocol (expected pop3 | imap | smtp)"
        )),
    }
}

/// `starttls` 只认 nginx 的三个取值；省略 = `off`。
pub fn mail_starttls_token(raw: Option<&str>) -> Result<&'static str, String> {
    match raw.map(|s| s.trim().to_ascii_lowercase()) {
        None => Ok("off"),
        Some(v) if v == "off" => Ok("off"),
        Some(v) if v == "on" => Ok("on"),
        Some(v) if v == "only" => Ok("only"),
        Some(v) => Err(format!(
            "{v:?} is not a starttls mode (expected off | on | only)"
        )),
    }
}

/// `[server]`：HTTP 监听与运行期参数（nginx `http {}` 级）。
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ServerSection {
    /// 监听地址列表（nginx `listen` 的多行形态）。空 = `127.0.0.1:8080`。
    pub listen: Vec<String>,
    /// tokio 工作线程数（nginx `worker_processes`）。缺省 = CPU 数。
    pub worker_threads: Option<usize>,
    /// 每端点 accept 套接字数（nginx `worker_processes` + reuseport 的组合；
    /// 仅 Unix 且开启 `reuseport` feature 时 >1 可用，否则启动期报错）。
    pub listeners: Option<usize>,
    /// listen backlog（nginx `listen backlog=`）。
    pub backlog: Option<u32>,
    /// 单请求读超时（nginx `client_body_timeout` / `client_header_timeout` 的合并口径）。
    pub read_timeout: Option<Humantime>,
    /// 单响应写超时（nginx `send_timeout`）。
    pub write_timeout: Option<Humantime>,
    /// keep-alive 空闲超时（nginx `keepalive_timeout`）。
    pub keepalive_idle: Option<Humantime>,
    /// 单连接最大请求数（nginx `keepalive_requests`）。
    pub max_keepalive_requests: Option<usize>,
    /// 头部总字节上限（431）。
    pub max_head_bytes: Option<usize>,
    /// 头部行数上限（431）。
    pub max_headers: Option<usize>,
    /// 单行上限（431）。
    pub max_line_bytes: Option<usize>,
    /// URI 上限（414）。
    pub max_uri_bytes: Option<usize>,
    /// 报体上限（413，nginx `client_max_body_size`）。
    pub max_body_bytes: Option<usize>,
    /// 并发连接上限（超出拒连，nginx `worker_connections` 的连接预算语义）。
    pub max_connections: Option<usize>,
    /// 优雅关闭等待（systemd `TimeoutStopSec` 应配得比它大）。
    pub shutdown_timeout: Option<Humantime>,
    /// 信任 `X-Forwarded-For`（nginx `set_real_ip_from` + `real_ip_header`
    /// 的简化布尔；只在可信反代之后开）。
    pub trust_proxy: Option<bool>,
    /// 连接开头是否有 PROXY protocol 头（nginx `listen ... proxy_protocol`）。
    /// 开启后**来自可信网段**的对端缺失/非法一律 400；只在明文监听上生效（TLS 监听见 agent/13）。
    pub proxy_protocol: Option<bool>,
    /// 允许发送 PROXY 头的直连对端网段（nginx `set_real_ip_from`）。
    /// 开了 `proxy_protocol` 却留空 → 启动期报错（缺省即拒绝）。
    #[serde(default)]
    pub proxy_protocol_trusted: Vec<String>,
    /// IPv6 监听是否同收 IPv4（nginx `listen [::]:80 ipv6only=off`；默认 off）。
    /// 显式下发 `IPV6_V6ONLY`，不再跟随内核默认（两平台默认相反）。
    pub dual_stack: Option<bool>,
    /// 服务标识：`Server:` 头 / `/api/info` 的 service / 线程名前缀。
    pub service_name: Option<String>,
    /// nginx `server_name`（单站点进程只取首个名字）：`$server_name` 的取值。
    pub server_name: Option<String>,
    /// 是否发 `Server:` 头（nginx `server_tokens off` 只隐藏版本，这里是全关）。
    pub server_header: Option<bool>,
    /// `charset utf-8;`（feature `charset`）：只给文本响应补声明，不重编码。
    pub charset: Option<String>,
    /// `charset_types`（feature `charset`）：覆盖默认文本类型集合。
    pub charset_types: Option<Vec<String>>,
    /// `gunzip on`（feature `gunzip`）：客户端不接受 gzip 时解压上游表示。
    pub gunzip: Option<bool>,
    /// `listen ... http2`（feature `http2`）：TLS 端点协商 h2。
    pub http2: Option<bool>,
    /// `listen ... quic`（feature `http3`）：在**每个 TLS 端点**的同端口开 UDP，
    /// 并下发 `Alt-Svc`。QUIC 强制 TLS 1.3，因此必须有 `[tls]` 节。
    pub http3: Option<bool>,
    /// 自定义 `Alt-Svc` 值（覆盖 http3 自动生成的 `h3=":<port>"; ma=86400`）。
    /// 典型场景：QUIC 端口由前置 LB 终结，或 TLS 监听端口写 `0`（内核分配）。
    pub alt_svc: Option<String>,
    /// `quic_retry on`（feature `http3`；nginx `quic_retry`，默认 off）：对新建
    /// QUIC 连接的 Initial 回 Retry 包（HMAC 令牌 + 完整性标签），把地址验证
    /// 的成本从服务端挪给客户端，抗源地址伪造的放大攻击。开启会增加一次往返。
    pub quic_retry: Option<bool>,
    /// nginx `pid <path>`：主进程 pid 文件。单进程模式下它同时是 `-s` 回环控制
    /// 通道端口文件的前缀（`<pid>.ctl`）；不写就不启动控制通道，也不会凭空造一个
    /// pid 文件（静默缺失 = 假开关）。命令行 `--pid` 覆盖本字段。
    #[serde(default)]
    pub pid: Option<PathBuf>,
    /// nginx `worker_processes N`：进程数（缺省 = 1，即单进程多线程的历史口径）。
    /// `>1` 且 Unix 时进入 `run_master`；Windows 没有 fork 语义，该组合会明确报
    /// `Unsupported` 退出，绝不静默退回单进程。
    #[serde(default)]
    pub worker_processes: Option<usize>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct TlsSection {
    /// 证书链 PEM（nginx `ssl_certificate`）。
    pub cert: PathBuf,
    /// 私钥 PEM（nginx `ssl_certificate_key`）。
    pub key: PathBuf,
    /// 额外 HTTPS 监听地址；`[tls]` 节必须产出至少一个 HTTPS 端点——
    /// 本列表为空时必须有带 `listen` 的 `[[tls.sni]]`，否则启动期报错
    /// （没有"复用 server.listen"的隐式回退：那些地址是明文端点）。
    /// 为简化第一版：TLS 端点写在这里，明文端点写在 `server.listen`。
    pub listen: Vec<String>,
    /// 允许 TLS 1.2（默认仅 1.3；nginx `ssl_protocols` 的收窄口径）。
    ///
    /// 与 `protocols` 同时出现时以 `protocols` 为准（后者更完整）。
    pub allow_tls12: Option<bool>,
    /// mTLS：客户端 CA 的 PEM 列表（nginx `ssl_client_certificate`）。
    pub client_ca: Option<Vec<PathBuf>>,
    /// `ssl_protocols`：`["TLSv1.2", "TLSv1.3"]`（大小写不敏感；TLS1.0/1.1 报错）。
    pub protocols: Option<Vec<String>>,
    /// `ssl_ciphers`：TLS1.2 套件的 OpenSSL cipher string（`HIGH:!aNULL:!MD5`）。
    pub ciphers: Option<String>,
    /// `ssl_conf_command Ciphersuites ...`：TLS1.3 套件列表。
    pub tls13_ciphersuites: Option<String>,
    /// `ssl_ecdh_curve` / `ssl_conf_command Groups ...`：`X25519:P-256:P-384`。
    pub ecdh_curves: Option<String>,
    /// `ssl_conf_command` 原生写法：每项 `"<Name> <Value>"`（只支持 `Ciphersuites` / `Groups`）。
    pub conf_commands: Vec<String>,
    /// `ssl_verify_client`：`off` / `on` / `optional` / `optional_no_ca`。
    ///
    /// ⚠️ `optional_no_ca` 只请求客户端证书、**不校验证书链**（任意证书都过），
    /// 不是 mTLS；启动期会打 WARN（审计 L-4）。
    pub verify_client: Option<String>,
    /// `ssl_verify_depth`：`0` = 不限；缺省不限（nginx 默认 1，见 agent/14 §6.13）。
    pub verify_depth: Option<usize>,
    /// `ssl_session_cache`：`off` / `none` / `builtin[:n]` / `shared:name:size`。
    pub session_cache: Option<String>,
    /// `ssl_session_timeout`（默认 5m）。
    pub session_timeout: Option<Humantime>,
    /// `ssl_session_tickets`（默认 on）。
    pub session_tickets: Option<bool>,
    /// `ssl_stapling`：预生成的 OCSP 响应 DER 文件。
    pub stapling: Option<PathBuf>,
    /// staple 后台刷新间隔：重新读取 `stapling` 文件（不发起网络请求）。
    pub stapling_refresh: Option<Humantime>,
    /// `ssl_stapling_verify`：为 staple 做签名/证书链/新鲜度校验（默认 off）。
    /// 打开时必须同时配置 `trusted_certificate`，否则启动期报错。
    pub stapling_verify: Option<bool>,
    /// `ssl_trusted_certificate`：OCSP 验签的信任锚 PEM 文件（可含链）。
    pub trusted_certificate: Option<PathBuf>,
    /// `ssl_reject_handshake`：拒绝所有 TLS 握手（配合 SNI 路由做"黑洞"端点）。
    pub reject_handshake: Option<bool>,
    /// 证书文件轮询重载间隔（本仓便利项，非 nginx 行为）。
    pub cert_reload_interval: Option<Humantime>,
    /// SNI 多证书：`[[tls.sni]]` 数组，每项 `domains` + `cert` + `key`
    /// （nginx `server_name` + 证书对）。名字支持一级通配 `*.example.com`。
    pub sni: Vec<SniEntry>,
    /// `ssl_reject_handshake` 的按 SNI 版本：列出的名字握手期直接失败
    /// （精确名或 `*.example.com`）。`reject_handshake = true` 时整监听拒绝，名单失效。
    pub reject_sni: Vec<String>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct SniEntry {
    /// 覆盖的域名（支持一个证书对多个名）。
    pub domains: Vec<String>,
    /// 该证书链 PEM。
    pub cert: PathBuf,
    /// 该私钥 PEM。
    pub key: PathBuf,
    /// 该 vhost 的**独立** TLS 监听端点（`IP:port`）。rustls 的 `ServerConfig` 在
    /// 握手前选定，SNI 解析器只能换证书，无法按 vhost 切协议/套件/会话策略；
    /// 因此只要写了下面任一 per-vhost 参数，就必须给这个 vhost 单独的 listen
    /// （启动期校验见 `TlsSection::validate_per_vhost`）。
    #[serde(default)]
    pub listen: Option<String>,
    /// per-vhost `ssl_protocols`（`["TLSv1.2","TLSv1.3"]`）。
    #[serde(default)]
    pub protocols: Option<Vec<String>>,
    /// per-vhost `ssl_ciphers`（TLS1.2 套件串）。
    #[serde(default)]
    pub ciphers: Option<String>,
    /// per-vhost `ssl_conf_command Ciphersuites ...`（TLS1.3 套件串）。
    #[serde(default)]
    pub tls13_ciphersuites: Option<String>,
    /// per-vhost `ssl_session_cache`（`off` / `none` / `builtin[:n]` / `shared:name:size`）。
    #[serde(default)]
    pub session_cache: Option<String>,
    /// per-vhost `ssl_session_timeout`。
    #[serde(default)]
    pub session_timeout: Option<Humantime>,
}

impl TlsSection {
    /// per-vhost TLS 参数的启动期校验（不依赖 `tls` feature，`--check` 也能走到）。
    ///
    /// 两条硬约束都源于 rustls 的限制：同一端口无法按 SNI 切换握手参数。
    /// ① 任一 per-vhost 参数出现时必须给该 vhost 单独 `listen`；
    /// ② 同一 `listen` 上不能出现两套配置（多个 vhost 共用，或与 `[tls].listen`
    ///    的全局端点重合），否则后写的会悄悄覆盖先写的。
    pub fn validate_per_vhost(&self) -> Result<(), String> {
        const HINT: &str = "同端口无法按 SNI 切换，请给该 vhost 单独 listen";
        let mut seen: Vec<&str> = Vec::new();
        for (i, e) in self.sni.iter().enumerate() {
            let has_param = e.protocols.is_some()
                || e.ciphers.is_some()
                || e.tls13_ciphersuites.is_some()
                || e.session_cache.is_some()
                || e.session_timeout.is_some();
            let listen = e.listen.as_deref().map(str::trim).filter(|s| !s.is_empty());
            if has_param && listen.is_none() {
                return Err(format!(
                    "[[tls.sni]][{i}] 声明了 per-vhost TLS 参数但缺少 listen：{HINT}"
                ));
            }
            if let Some(addr) = listen {
                if self.listen.iter().any(|g| g.trim() == addr) {
                    return Err(format!(
                        "[[tls.sni]][{i}].listen {addr:?} 与 [tls].listen 的全局端点重合：{HINT}"
                    ));
                }
                if seen.contains(&addr) {
                    return Err(format!(
                        "多个 [[tls.sni]] 共用 listen {addr:?}，握手参数会互相覆盖：{HINT}"
                    ));
                }
                seen.push(addr);
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct GovernanceSection {
    /// 并发闸门许可数（超出 503）。
    pub max_concurrency: Option<usize>,
    /// 单请求处理预算（超时 408）。
    pub request_timeout: Option<Humantime>,
    /// 限流桶容量（突发）。
    pub rate_limit_burst: Option<u32>,
    /// 限流每秒补充。
    pub rate_limit_refill: Option<u32>,
    /// 压缩门槛字节（feature `compress`）。
    pub compress_min_size: Option<usize>,
    /// 压缩质量 0-11。
    pub compress_quality: Option<u32>,
    /// 慢请求告警阈值（feature `trace`）。
    pub trace_slow_after: Option<Humantime>,
    /// 业务 API 的显式 CORS Origin 白名单；缺省/空 = 关闭跨域。
    /// 诊断、面板与 MCP 路径不参与 CORS。
    pub cors_allowed_origins: Option<Vec<String>>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct StaticSection {
    /// 是否挂静态引擎（独立版默认 false）。
    pub enabled: bool,
    /// 磁盘根目录；缺省用源码树 `web/`。
    pub root: Option<PathBuf>,
    /// 内存缓存字节上限。
    pub memory_cache: Option<u64>,
    /// 单文件进缓存的上限。
    pub max_memory_file: Option<u64>,
    /// `try_files` 候选链（nginx `try_files`）：`$uri` / `$uri/` / `$uri.html` /
    /// 字面 `/path` / 末尾 `=code`。写错的候选在启动期报错。
    pub try_files: Option<Vec<String>>,
    /// `random_index on`：目录请求随机挑一个文件（先于 index 模块）。
    pub random_index: Option<bool>,
    /// `autoindex on|off`：目录列表开关（默认 off，与 nginx 一致）。
    /// 以前没有这个开关键，`autoindex_format` 永久空转（第九轮 5-4）。
    pub autoindex: Option<bool>,
    /// 目录列表格式（nginx `autoindex_format`）：`html` / `xml` / `json` / `jsonp`。
    /// 与 `autoindex = true` 同用：开关决定"有没有列表"，格式决定"列表长什么样"。
    pub autoindex_format: Option<String>,
    /// 单次请求最多服务多少个 Range 区间（nginx `max_ranges`；`0` = 完全忽略 Range）。
    pub max_ranges: Option<usize>,
    /// `flv;`：`.flv` 伪流式（`?start=<字节偏移>` 补 13 字节 FLV 头）。
    pub flv: Option<bool>,
    /// `mp4;`：`.mp4` faststart 重排（`?start=0` 把 moov 挪到 mdat 前）。
    pub mp4: Option<bool>,
    /// `image_filter` 操作链：每项是一条 nginx 指令串
    /// （`resize W H` / `crop W H` / `rotate 90|180|270` / `scale PCT`），按出现顺序作用。
    /// 解析与数值合法性在启动期校验（`parse_image_filter`），写错不静默忽略。
    #[serde(default)]
    pub image_filter: Vec<String>,
    /// `image_filter_buffer <size>`：允许解码的图片字节上限（缺省 1 MiB），超限 415。
    #[serde(default)]
    pub image_filter_buffer: Option<ByteSize>,
    /// `image_filter_jpeg_quality <1..100>`：JPEG 编码质量，只对 JPEG 响应生效。
    #[serde(default)]
    pub image_filter_jpeg_quality: Option<u8>,
}

/// `image_filter` 指令的中间表示（不依赖 `image-filter` feature，纯语法层）。
///
/// 配置校验与装配共用这一个解析出口，避免 TOML 面与 nginx.conf 翻译面各写一套
/// "看着一样、报错口径不同"的解析。装配层再把它映射成 `xorevia::image_filter::Op`。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImageFilterOp {
    Resize(u32, u32),
    Crop(u32, u32),
    Rotate(u16),
    Scale(u32),
}

/// 解析 `[static].image_filter` 的字符串链；非法指令 / 参数 / 角度一律报错。
///
/// 只认 `resize` / `crop` / `rotate` / `scale` 四种：nginx 的 `sharpen` /
/// `transparency` / `interlace` / `off` / `size` / `test` 没有对应实现，
/// 落到 `_` 分支直接拒绝（不造假开关）。旋转角度只认 90/180/270。
pub fn parse_image_filter(items: &[String]) -> Result<Vec<ImageFilterOp>, String> {
    let mut out = Vec::with_capacity(items.len());
    for (i, raw) in items.iter().enumerate() {
        let parts: Vec<&str> = raw.split_whitespace().collect();
        let bad = |m: String| format!("[static].image_filter[{i}] ({raw:?}): {m}");
        let px = |v: &str| -> Result<u32, String> {
            v.parse::<u32>()
                .ok()
                .filter(|n| *n > 0)
                .ok_or_else(|| bad(format!("{v:?} 不是正整数像素/百分比")))
        };
        match parts.as_slice() {
            ["resize", w, h] => out.push(ImageFilterOp::Resize(px(w)?, px(h)?)),
            ["crop", w, h] => out.push(ImageFilterOp::Crop(px(w)?, px(h)?)),
            ["rotate", deg] => {
                let d = px(deg)?;
                if !matches!(d, 90 | 180 | 270) {
                    return Err(bad("rotate 只接受 90 / 180 / 270".into()));
                }
                out.push(ImageFilterOp::Rotate(d as u16));
            }
            ["scale", pct] => out.push(ImageFilterOp::Scale(px(pct)?)),
            _ => {
                return Err(bad(
                    "只支持 `resize W H` / `crop W H` / `rotate 90|180|270` / `scale PCT` \
                     （sharpen / transparency 等未实现，不静默忽略）"
                        .into(),
                ));
            }
        }
    }
    Ok(out)
}

/// 把 `autoindex_format` 的字面量翻成枚举；只认 nginx 的四个值。
///
/// 不做"猜一个最接近的"：拼错（`jsonp2`、`JSON ` 带尾空格之后仍可 trim，但
/// `xml5` 不行）一律报错，免得进程起来了却按默认 html 出报体。
#[cfg(feature = "static-engine")]
pub fn parse_dir_format(token: &str) -> Result<xorevia::static_files::DirFormat, String> {
    match token.trim().to_ascii_lowercase().as_str() {
        "html" => Ok(xorevia::static_files::DirFormat::Html),
        "xml" => Ok(xorevia::static_files::DirFormat::Xml),
        "json" => Ok(xorevia::static_files::DirFormat::Json),
        "jsonp" => Ok(xorevia::static_files::DirFormat::Jsonp),
        other => Err(format!(
            "未知格式 {other:?}（只认 html / xml / json / jsonp）"
        )),
    }
}

/// 校验并原样传递显式 CORS Origin；空列表表示关闭跨域。
fn normalize_cors_origins(raw: Option<&Vec<String>>) -> Result<Option<Vec<String>>, String> {
    let Some(origins) = raw else {
        return Ok(None);
    };
    let mut normalized = Vec::with_capacity(origins.len());
    for origin in origins {
        if origin.len() > 2048 {
            return Err("governance.cors_allowed_origins: origin 过长".into());
        }
        let Some((scheme, rest)) = origin.split_once("://") else {
            return Err(format!(
                "governance.cors_allowed_origins: invalid origin {origin:?}"
            ));
        };
        if (!scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https"))
            || rest.contains(['/', '?', '#', '@'])
        {
            return Err(format!(
                "governance.cors_allowed_origins: invalid origin {origin:?}"
            ));
        }
        let Some(authority) = xorevia::util::addr::split_authority(rest) else {
            return Err(format!(
                "governance.cors_allowed_origins: invalid authority in {origin:?}"
            ));
        };
        let valid_host = if authority.bracketed {
            authority.host.parse::<std::net::Ipv6Addr>().is_ok()
        } else if authority.host.parse::<std::net::IpAddr>().is_ok() {
            true
        } else {
            authority.host.split('.').all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
        };
        if !valid_host {
            return Err(format!(
                "governance.cors_allowed_origins: invalid host in {origin:?}"
            ));
        }
        normalized.push(origin.clone());
    }
    Ok(Some(normalized))
}

#[derive(Clone, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct PanelSection {
    /// 是否挂 `/api/panel/**`（默认 false）。
    ///
    /// 面板**没有配置期登录口令**：首次打开时需用 `setup_token` 换取创建管理员的
    /// 资格，之后用它登录换 `HttpOnly` 会话 Cookie。面板只允许回环对端可达
    /// （`PanelGuard`），远程访问请走 SSH 隧道。
    pub enabled: Option<bool>,
    /// 账号与会话的 SQLite 库文件（默认相对工作目录的 `xorevia-panel.db`）。
    ///
    /// 口令哈希（bcrypt）与会话摘要都在这个文件里，Unix 上权限收到 0600。
    /// 忘记口令 = 停服务删掉它，下次打开重新初始化。
    pub db: Option<PathBuf>,
    /// 首次初始化管理员的一次性 Bearer 凭证；已有账号时不需要。
    ///
    /// 空库启动时必填，避免同机任意用户抢先创建管理员。令牌不进日志与 Debug。
    #[serde(default)]
    pub setup_token: Option<String>,
    /// 面板接受的非本地 Host 白名单（DNS rebinding 防护，2026-11-16）。
    ///
    /// 不写 = 只接受 `localhost` / `127.0.0.0/8` / `::1`。通过域名或同机反代
    /// 访问 `/api/panel/**` 时必须把域名列在这里（如 `["panel.example.com"]`），
    /// 否则浏览器用 DNS rebinding 把任意域名指向 127.0.0.1 后即可读面板。
    #[serde(default)]
    pub allowed_hosts: Option<Vec<String>>,
}

impl std::fmt::Debug for PanelSection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // 手写 Debug：库路径与白名单值得看，其余保持显式字段
        f.debug_struct("PanelSection")
            .field("enabled", &self.enabled)
            .field("db", &self.db)
            .field("allowed_hosts", &self.allowed_hosts)
            .finish()
    }
}

/// `[mcp]`：AI MCP 端点（`/api/mcp`，Streamable HTTP）。默认 false。
#[derive(Clone, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct McpSection {
    /// 是否挂 `/api/mcp`（默认 false）。显式开启必须配置非空 `token`。
    /// 端点内建回环 + Host/Origin 守卫（fail-closed），远程使用请走 SSH 隧道。
    pub enabled: Option<bool>,
    /// MCP 自己的 Bearer 令牌（`Authorization: Bearer <token>`）。
    ///
    /// AI 客户端不跑浏览器，用不了面板的会话 Cookie，所以 MCP 保留独立令牌；
    /// 显式开启时必填，空白值在启动期报错。回环判定之上再加常量时间校验，
    /// 令牌答对的非回环请求**仍然 403**。
    pub token: Option<String>,
}

impl std::fmt::Debug for McpSection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // 手写 Debug：token 是秘密（与 PanelSection / SecureLinkSection 同一纪律）
        f.debug_struct("McpSection")
            .field("enabled", &self.enabled)
            .field("token", &self.token.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct LogSection {
    /// `error|warn|info|debug|trace`，默认 `info`。
    pub level: Option<String>,
    /// 访问日志格式（feature `access-log`；None = 内置机器可读格式）。
    pub access_log_format: Option<String>,
    /// 访问日志落盘路径（nginx `access_log /path`；None = stdout）。
    pub access_log_path: Option<PathBuf>,
}

/// `[i18n]`：进程默认语言（编译期语言包的选择，不是运行时加载）。
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct I18nSection {
    /// 语言标签（如 `zh` / `zh-CN`）。缺省英文；非英语语言必须已经编入
    /// 对应 feature（如 `i18n-zh`），否则启动期报错而不是静默退回英文。
    pub locale: Option<String>,
}

impl I18nSection {
    /// 纯结构 + 编译期能力校验；`--check` 与测试都能走到。
    pub fn validate(&self) -> Result<(), String> {
        let Some(raw) = self.locale.as_deref() else {
            return Ok(());
        };
        let tag = raw.trim();
        if tag.is_empty() {
            return Err("[i18n].locale 不能是空白字符串".into());
        }
        if tag.chars().any(char::is_control) {
            return Err("[i18n].locale 不能包含控制字符".into());
        }
        if !xorevia::locale::supports(tag) {
            let available = xorevia::locale::available()
                .iter()
                .map(|l| l.as_str().to_string())
                .collect::<Vec<_>>()
                .join(", ");
            return Err(format!(
                "[i18n].locale = {tag:?} 没有编入当前二进制（可用: {available}）；\
                 请用对应 feature 重新编译（如 --features i18n-zh）或改用英文"
            ));
        }
        Ok(())
    }

    /// 注册并切换语言包；启动与 SIGHUP 重载共用。
    ///
    /// 校验通过后仍可能因为语言包缺失失败——两条路径都必须显式失败，
    /// 不能把"配置写了 zh、实际仍返回英文"变成静默行为。
    pub fn install(&self) -> Result<(), String> {
        let Some(raw) = self.locale.as_deref() else {
            // 启动时进程默认就是英文；但热重载可能刚从非英语配置切回来，
            // 缺省节必须显式复位，否则删除 `[i18n]` 后旧语言会继续生效。
            xorevia::locale::install(xorevia::i18n::DEFAULT_LOCALE)
                .map(|_| ())
                .map_err(|e| format!("[i18n] 恢复默认英文失败: {e}"))?;
            return Ok(());
        };
        let tag = raw.trim();
        xorevia::locale::install(tag)
            .map(|_| ())
            .map_err(|e| format!("[i18n].locale = {tag:?}: {e}"))
    }
}

/// nginx 风格时长：`30s` / `500ms` / `2m` / 裸数字（秒）。
/// 解析失败在 serde 阶段就报错（带原始串，方便定位到行）。
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(try_from = "String")]
pub struct Humantime(pub Duration);

impl TryFrom<String> for Humantime {
    type Error = String;

    fn try_from(raw: String) -> Result<Self, Self::Error> {
        parse_duration(&raw).map(Humantime).ok_or_else(|| {
            format!(
                "invalid duration '{raw}': expected forms like '30s', '500ms', '2m', or bare seconds"
            )
        })
    }
}

/// 解析 nginx 风格时长。裸数字按秒；支持 `ms`/`s`/`m`/`h`（大小写不敏感）。
/// 返回 `None` 表示语法非法——**不猜**（负数、空串、未知单位、溢出都算非法）。
pub fn parse_duration(raw: &str) -> Option<Duration> {
    let t = raw.trim();
    if t.is_empty() {
        return None;
    }
    let (num_part, unit): (&str, u64) = if let Some(stripped) = t.strip_suffix("ms") {
        (stripped, 1)
    } else if let Some(stripped) = t.strip_suffix("MS") {
        (stripped, 1)
    } else if let Some(stripped) = t.strip_suffix('s').or_else(|| t.strip_suffix('S')) {
        (stripped, 1_000)
    } else if let Some(stripped) = t.strip_suffix('m').or_else(|| t.strip_suffix('M')) {
        (stripped, 60_000)
    } else if let Some(stripped) = t.strip_suffix('h').or_else(|| t.strip_suffix('H')) {
        (stripped, 3_600_000)
    } else {
        // 裸数字 = 秒（nginx `keepalive_timeout 65;` 的无单位形态）
        (t, 1_000)
    };
    // 只接受非负整数（毫秒类配置用小数没有意义，反而引入浮点误差）
    if num_part.is_empty() || !num_part.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let n: u64 = num_part.parse().ok()?;
    unit.checked_mul(n).map(Duration::from_millis)
}

/// 监听串里的端口：`0.0.0.0:443` / `[::]:443` 走 `SocketAddr`，
/// 主机名（`localhost:443`）退化为最后一段；端口写 `0` 时保留 0 让上层判断。
fn port_of_listen(listen: &str) -> Option<u16> {
    let raw = listen.trim();
    if let Ok(addr) = raw.parse::<std::net::SocketAddr>() {
        return Some(addr.port());
    }
    raw.rsplit_once(':')?.1.parse().ok()
}

/// 监听串是否只绑回环地址（`127.0.0.1` / `::1` / `localhost`）。
/// 裸端口按项目约定补成 `0.0.0.0:端口`，与 `0.0.0.0` / `[::]` 一样算非回环。
fn listen_is_loopback(listen: &str) -> bool {
    let raw = listen.trim();
    if let Ok(addr) = raw.parse::<std::net::SocketAddr>() {
        return addr.ip().is_loopback();
    }
    let host = raw.rsplit_once(':').map_or(raw, |(h, _)| h);
    let host = host.trim_matches(['[', ']']);
    host.eq_ignore_ascii_case("localhost") || host == "::1"
}

/// 解析日志级别串。
fn parse_level(s: &str) -> Option<Level> {
    match s.to_ascii_lowercase().as_str() {
        "error" => Some(Level::Error),
        "warn" => Some(Level::Warn),
        "info" => Some(Level::Info),
        "debug" => Some(Level::Debug),
        "trace" => Some(Level::Trace),
        _ => None,
    }
}

#[cfg(feature = "secure-link")]
fn valid_error_status(field: &str, raw: u16) -> Result<StatusCode, String> {
    if (400..=599).contains(&raw) {
        Ok(StatusCode::from_u16(raw))
    } else {
        Err(format!("{field} = {raw} 必须是 400-599 的错误状态码"))
    }
}

impl StandaloneConfig {
    /// 从文件读取并解析（含未知键拒绝）。
    pub fn load(path: &Path) -> Result<Self, String> {
        let text = read_config_capped(path, |e| {
            format!("cannot read config {}: {e}", path.display())
        })?;
        let cfg: StandaloneConfig =
            toml::from_str(&text).map_err(|e| format!("invalid config {}: {e}", path.display()))?;
        cfg.validate(path)?;
        // 部署形态校验独立于"配置本身是否合法"：绑到非回环网卡时，
        // 面板/MCP 的回环闸不再是安全边界，必须显式配令牌或关掉这两个端点。
        cfg.check_exposed_admin_surface()
            .map_err(|e| format!("config {}: {e}", path.display()))?;
        Ok(cfg)
    }

    /// 加载默认路径（不存在 = 全默认，返回默认实例而不是报错——
    /// "没写配置"是合法状态，与 nginx 无 conf 就用编译默认不同、与
    /// 我们的"代码即配置"传统一致）。
    pub fn load_default_path() -> Result<Self, String> {
        let p = Path::new(DEFAULT_CONFIG_PATH);
        if p.exists() {
            Self::load(p)
        } else {
            Ok(Self::default())
        }
    }

    /// 部署安全校验：MCP 显式开启必须带令牌；业务 API 非回环监听必须带
    /// `[auth].token`。panel/MCP 默认关闭，不能再靠"缺省开启但只回环"作为边界。
    ///
    /// 面板没有配置期登录口令：首次初始化需用 `[panel].setup_token` 换取建号资格，
    /// 之后靠 SQLite 里的管理员口令 + 会话 Cookie（`xorevia::panel::auth`）。
    ///
    /// 单独放在 `validate()` 之外：那里校验配置本身，这里校验"配置绑到哪张网卡"。
    /// 所有启动与 SIGHUP 重载路径都必须经过本函数。
    pub fn check_exposed_admin_surface(&self) -> Result<(), String> {
        if self
            .mcp
            .token
            .as_ref()
            .is_some_and(|token| token.trim().is_empty())
        {
            return Err("[mcp].token is empty/whitespace".into());
        }
        if self
            .auth
            .token
            .as_ref()
            .is_some_and(|token| token.trim().is_empty())
        {
            return Err("[auth].token is empty/whitespace".into());
        }
        let has_mcp_token = self
            .mcp
            .token
            .as_deref()
            .is_some_and(|token| !token.trim().is_empty());
        if self.mcp_enabled() && !has_mcp_token {
            return Err("[mcp].token 必须配置非空白令牌：[mcp] 显式 enabled=true 时\
                 不能只依赖回环闸（面板的账号体系只管面板）"
                .into());
        }
        if self.panel_enabled() && self.server.proxy_protocol.unwrap_or(false) {
            return Err(
                "[panel] 与 proxy_protocol 不能同时开启：PROXY 头可伪造回环直连对端，\
                 面板初始化与登录接口不得依赖可被伪造的 peer_ip"
                    .into(),
            );
        }

        // 用户业务 API 始终挂载；非回环监听或 PROXY protocol 下不能只靠回环判定。
        let exposed = self
            .server
            .listen
            .iter()
            .map(String::as_str)
            .chain(
                self.tls
                    .iter()
                    .flat_map(|t| t.listen.iter().map(String::as_str)),
            )
            .chain(
                self.tls
                    .iter()
                    .flat_map(|t| t.sni.iter().filter_map(|s| s.listen.as_deref())),
            )
            .any(|listen| !listen_is_loopback(listen));
        let auth_required = exposed || self.server.proxy_protocol.unwrap_or(false);
        let has_auth_token = self
            .auth
            .token
            .as_deref()
            .is_some_and(|token| !token.trim().is_empty());
        if auth_required && !has_auth_token {
            return Err(
                "[auth].token 必须配置非空白令牌：检测到非回环监听或 proxy_protocol=true，\
                 全部业务 API（/api/users、/api/user、/api/upload、/api/events、/api/ws）\
                 不能只依赖回环闸"
                    .into(),
            );
        }
        Ok(())
    }

    /// 语义校验：能被 serde 接受但仍不该启动的组合在这里拦下。
    pub fn validate(&self, path: &Path) -> Result<(), String> {
        let ctx = |msg: String| format!("config {}: {msg}", path.display());
        // 时长语义与 xorevia-rt 的保守默认同向：空闲期必须长于读超时，
        // 否则"上游 LB 60s 空闲"这类场景仍需把 read_timeout 一起抬高（C-22 的教训）
        if let (Some(idle), Some(read)) = (self.server.keepalive_idle, self.server.read_timeout)
            && idle.0 <= read.0
        {
            return Err(ctx(format!(
                "server.keepalive_idle ({:?}) must be greater than server.read_timeout ({:?})",
                idle.0, read.0
            )));
        }
        // 数值下限：与 ServerConfig builder 的钳制语义一致，但配置里直接报错
        // 而不是静默钳位——配置是给人写的，写错就该看见。
        if let Some(n) = self.server.max_keepalive_requests
            && n == 0
        {
            return Err(ctx(
                "server.max_keepalive_requests = 0 means 'close after every response'; \
                 that is not this field's job — set Connection: close in your \
                 reverse proxy instead"
                    .into(),
            ));
        }
        if let Some(q) = self.governance.compress_quality
            && q > 11
        {
            return Err(ctx(format!(
                "governance.compress_quality = {q} out of range 0-11"
            )));
        }
        if let Some(l) = self.log.level.as_deref()
            && parse_level(l).is_none()
        {
            return Err(ctx(format!(
                "log.level = '{l}' invalid: expected error|warn|info|debug|trace"
            )));
        }
        // 错误页 / geo 表在装配期才构造，但写错必须在这里就看见（--check 也要能拦）
        #[cfg(feature = "error-page")]
        self.build_error_pages()
            .map_err(|e| ctx(format!("error_page: {e}")))?;
        #[cfg(feature = "geo")]
        self.build_geo().map_err(|e| ctx(format!("geo: {e}")))?;
        #[cfg(feature = "secure-link")]
        self.build_secure_link()
            .map_err(|e| ctx(format!("secure_link: {e}")))?;
        // 审计 L-9：坏的 access_log_format 原本要到装配期才 panic（app-shared
        // 装配点 `panic!("access_log_format 无效")`），`--check` 查不出来、进程
        // 直接崩。预编译与装配**同一口径**（有 geo 命名变量时 compile_with），
        // 把它变成干净的启动期配置错误。
        #[cfg(feature = "access-log")]
        if let Some(fmt) = self.log.access_log_format.as_deref() {
            #[cfg(feature = "geo")]
            if let Some(named) = self.build_geo().map_err(|e| ctx(format!("geo: {e}")))? {
                xorevia::access_log::Format::compile_with(fmt, named.as_ref())
                    .map_err(|e| ctx(format!("log.access_log_format: {e}")))?;
            } else {
                xorevia::access_log::Format::compile(fmt)
                    .map_err(|e| ctx(format!("log.access_log_format: {e}")))?;
            }
            #[cfg(not(feature = "geo"))]
            xorevia::access_log::Format::compile(fmt)
                .map_err(|e| ctx(format!("log.access_log_format: {e}")))?;
        }
        self.i18n
            .validate()
            .map_err(|e| ctx(format!("i18n: {e}")))?;
        if let Some(m) = self.mail.as_ref() {
            m.validate().map_err(|e| ctx(format!("mail: {e}")))?;
            #[cfg(feature = "mail")]
            self.build_mail_server()
                .map_err(|e| ctx(format!("mail: {e}")))?;
        }
        if let Some(s) = self.stream.as_ref() {
            s.validate().map_err(|e| ctx(format!("stream: {e}")))?;
        }
        if let Some(p) = self.proxy.as_ref() {
            p.validate().map_err(|e| ctx(format!("proxy: {e}")))?;
            // 装配期构造把坏 Origin、坏信任根文件在 `--check` 阶段拦住。
            #[cfg(feature = "proxy")]
            p.apply_http(&mut AssemblyConfig::default())
                .map_err(|e| ctx(format!("proxy: {e}")))?;
            #[cfg(feature = "grpc")]
            p.apply_grpc(&mut AssemblyConfig::default())
                .map_err(|e| ctx(format!("grpc: {e}")))?;
        }
        #[cfg(feature = "charset")]
        if let Some(cs) = self.server.charset.as_deref() {
            xorevia::charset::Charset::new(cs).map_err(|e| ctx(format!("server.charset: {e}")))?;
        }
        // `try_files` 的候选写法同样要在 `--check` 阶段拦住：拼错的候选等于
        // "这条规则永不命中"，等到第一个 404 才发现是最贵的运维事故。
        #[cfg(feature = "static-engine")]
        if let Some(st) = self.r#static.as_ref().filter(|s| s.enabled)
            && let Some(items) = st.try_files.as_ref()
        {
            let refs: Vec<&str> = items.iter().map(String::as_str).collect();
            xorevia::static_files::TryFiles::parse(&refs)
                .map_err(|e| ctx(format!("[static].try_files: {e}")))?;
        }
        #[cfg(feature = "static-engine")]
        if let Some(st) = self.r#static.as_ref().filter(|s| s.enabled)
            && let Some(token) = st.autoindex_format.as_deref()
        {
            parse_dir_format(token).map_err(|e| ctx(format!("[static].autoindex_format: {e}")))?;
        }
        // 监听地址在 serve 阶段逐一 `SocketAddr::parse`（lib.rs 的
        // listen / listen_tls 分支）；预检必须跑**同一件事**，否则
        // `localhost:8080` 这类写法 --check 通过、真实启动 exit(1)
        //（第九轮 5-3：预检面必须覆盖真实启动会失败的全部路径）。
        for raw in &self.server.listen {
            raw.trim()
                .parse::<std::net::SocketAddr>()
                .map_err(|e| ctx(format!("server.listen {raw:?} 无效: {e}")))?;
        }
        #[cfg(feature = "tls")]
        if let Some(t) = self.tls.as_ref() {
            for raw in &t.listen {
                raw.trim()
                    .parse::<std::net::SocketAddr>()
                    .map_err(|e| ctx(format!("tls.listen {raw:?} 无效: {e}")))?;
            }
            // per-vhost 端点只预检**地址解析**（与 serve 阶段同一解析）；
            // 证书派生（for_vhost）留在装配期——它要求证书文件实际存在，
            // 预检环境未必持有同一份证书目录。
            for entry in &t.sni {
                let Some(raw) = entry.listen.as_deref() else {
                    continue;
                };
                raw.trim()
                    .parse::<std::net::SocketAddr>()
                    .map_err(|e| ctx(format!("tls.sni.listen {raw:?} 无效: {e}")))?;
            }
        }
        // htpasswd 文件可读性：装配期 BasicAuth 构造会读它，读不了 = 启动失败；
        // 预检阶段就要拦住（第九轮 5-3）。目录在部分平台 File::open 也能成功，
        // 所以先验"是普通文件"再验"打得开"。
        if let Some(ab) = self.auth_basic.as_ref() {
            let md = std::fs::metadata(&ab.user_file).map_err(|e| {
                ctx(format!(
                    "auth_basic.user_file {} 不可读: {e}",
                    ab.user_file.display()
                ))
            })?;
            if !md.is_file() {
                return Err(ctx(format!(
                    "auth_basic.user_file {} 不是普通文件",
                    ab.user_file.display()
                )));
            }
        }
        // 进程模型旋钮：写错要在启动 / --check 阶段看见，而不是 fork 或 -s 时才发现。
        if self.server.worker_processes == Some(0) {
            return Err(ctx(
                "server.worker_processes = 0 非法（至少 1；单进程多线程请写 1 或省略）".into(),
            ));
        }
        // 每个 worker 都会执行同一套监听绑定。`listeners = 1` 且没有继承套接字时，
        // 第二个进程必然在同一地址上 EADDRINUSE；必须在预检期要求真正的端口复用，
        // 不能等到 master 已拉起部分 worker 后才以子进程退出暴露问题。
        if cfg!(unix) && self.server.worker_processes.is_some_and(|n| n > 1) {
            if self.server.listeners.unwrap_or(1) <= 1 {
                return Err(ctx(
                    "worker_processes > 1 需要设置 server.listeners > 1（SO_REUSEPORT）；\
                     否则各 worker 会重复绑定同一监听地址"
                        .into(),
                ));
            }
            if !cfg!(feature = "reuseport") {
                return Err(ctx(
                    "worker_processes > 1 需要启用 reuseport feature 后重新编译".into(),
                ));
            }
        }
        if self
            .server
            .pid
            .as_ref()
            .is_some_and(|p| p.as_os_str().is_empty())
        {
            return Err(ctx("server.pid 不能是空路径".into()));
        }
        // image_filter：指令链 / 缓冲上限 / JPEG 质量都在启动期校验；写错的指令
        // 等于"这条变换永不生效"，等第一个图片请求才 415 是最贵的运维事故。
        if let Some(st) = self.r#static.as_ref() {
            parse_image_filter(&st.image_filter)
                .map_err(|e| ctx(format!("[static].image_filter: {e}")))?;
            if st.image_filter_buffer.is_some_and(|b| b.0 == 0) {
                return Err(ctx(
                    "[static].image_filter_buffer = 0 非法（必须为正数）".into()
                ));
            }
            if let Some(q) = st.image_filter_jpeg_quality
                && !(1..=100).contains(&q)
            {
                return Err(ctx(format!(
                    "[static].image_filter_jpeg_quality = {q} 越界（只接受 1..=100）"
                )));
            }
        }
        // per-vhost TLS：rustls 在握手前选定 ServerConfig，同端口无法按 SNI 切换
        // 协议/套件/会话策略；冲突组合必须在启动期拒绝，不能到 bind 才失败。
        if let Some(t) = self.tls.as_ref() {
            t.validate_per_vhost()
                .map_err(|e| ctx(format!("[tls]: {e}")))?;
            // 开关 = 行为（第九轮 5-1）：`[tls]` 存在就必须产出至少一个 HTTPS 端点。
            // `listen` 为空且没有带 listen 的 [[tls.sni]] 时，一个 TLS 端点都不会绑，
            // 启动横幅却会打 "+ TLS"、明文端点照常服务——配置说开了其实没开。
            let global = t.listen.iter().any(|s| !s.trim().is_empty());
            let per_vhost = t
                .sni
                .iter()
                .any(|e| e.listen.as_deref().is_some_and(|s| !s.trim().is_empty()));
            if !global && !per_vhost {
                return Err(ctx(
                    "[tls] 没有任何监听端点（listen 为空且 [[tls.sni]] 未提供 listen）——\
                     不会绑定任何 HTTPS 端点。请在 [tls].listen 写明 HTTPS 监听地址、\
                     或给 [[tls.sni]] 配 listen，或删除 [tls] 节"
                        .into(),
                ));
            }
        }
        // QUIC 只跑在 TLS 1.3 上：没有证书就没有 UDP 端点可绑，也没有 Alt-Svc
        // 可宣告。端口写 0（内核分配）时无法提前生成正确的 Alt-Svc，必须显式覆盖。
        if self.server.http3 == Some(true) {
            if self.tls.is_none() {
                return Err(ctx(
                    "server.http3 = true requires a [tls] section (QUIC runs over TLS 1.3)".into(),
                ));
            }
            match self.tls_udp_port() {
                None => {
                    return Err(ctx(
                        "server.http3 = true requires a parsable [tls].listen (host:port)".into(),
                    ));
                }
                Some(0) if self.server.alt_svc.is_none() => {
                    return Err(ctx(
                        "server.http3 = true with [tls].listen port 0 cannot generate Alt-Svc; \
                         set server.alt_svc explicitly"
                            .into(),
                    ));
                }
                _ => {}
            }
        }
        // quic_retry 没有独立于 QUIC 的存在意义：http3 关着还配 retry = 假开关。
        if self.server.quic_retry == Some(true) && self.server.http3 != Some(true) {
            return Err(ctx(
                "server.quic_retry = true requires server.http3 = true (Retry is a QUIC-only path)"
                    .into(),
            ));
        }
        // PROXY 头没有完整性保护：谁能发就等于谁能自称任意源 IP。这里既校验网段写法，
        // 也校验"开了却没配"——连接层在绑定期还会再挡一次（`ServerConfig::validate`），
        // 提前到配置加载期是为了给出带键名的原因，而不是一句 bind failed。
        // 解析复用 `ServerConfig` 上的同一个解析器，不在这里另写一份 CIDR 口径。
        let mut probe = ServerConfig::default();
        for cidr in &self.server.proxy_protocol_trusted {
            probe
                .add_proxy_protocol_trusted(cidr)
                .map_err(|e| ctx(format!("[server] {e}")))?;
        }
        if self.server.proxy_protocol == Some(true) && self.server.proxy_protocol_trusted.is_empty()
        {
            return Err(ctx(
                "[server] proxy_protocol = true 但没有 proxy_protocol_trusted：\
                 任何直连客户端都能用一行 `PROXY TCP4 <任意地址> ...` 声明源 IP，\
                 从而绕过 ACL / 限流 / 审计。请列出允许发 PROXY 头的入口网段\
                 （例如 proxy_protocol_trusted = [\"10.0.0.0/8\"]）"
                    .into(),
            ));
        }
        Ok(())
    }

    /// 未编译能力的节在配置里出现 → 报错（假开关防线：静默忽略 = 配置看似生效）。
    /// `enabled_features` 来自 `xorevia::enabled_features()`。
    pub fn check_feature_compatibility(&self, enabled: &[&str]) -> Result<(), String> {
        let has = |name: &str| enabled.contains(&name);
        // 面板/MCP 默认关闭；只有显式 enabled=true 才要求编译对应 feature。
        if self.panel_enabled() && !has("panel") {
            return Err(
                "[panel] enabled=true but this binary was compiled without the \
                 'panel' feature — rebuild with --features panel or set [panel] enabled = false"
                    .into(),
            );
        }
        if self.mcp_enabled() && !has("mcp") {
            return Err(
                "[mcp] enabled=true but this binary was compiled without the \
                 'mcp' feature — rebuild with --features mcp or set [mcp] enabled = false"
                    .into(),
            );
        }
        if self.tls.is_some() && !has("tls") {
            return Err(
                "[tls] section present but this binary was compiled without the \
                 'tls' feature — rebuild with --features tls or remove the section"
                    .into(),
            );
        }
        if let Some(tag) = self.i18n.locale.as_deref()
            && !xorevia::locale::supports(tag)
        {
            return Err(format!(
                "[i18n].locale = {tag:?} but no language pack for it is compiled into \
                 this binary — rebuild with the matching i18n-* feature (e.g. i18n-zh) \
                 or remove the section"
            ));
        }
        if let Some(st) = self.r#static.as_ref().filter(|s| s.enabled)
            && !has("static-engine")
        {
            return Err(format!(
                "[static] enabled with root {:?} but this binary was compiled \
                 without the 'static-engine' feature",
                st.root
            ));
        }
        // image_filter 字段出现但二进制没编译该能力 → 报错（静默忽略 = 配置看似生效）。
        if let Some(st) = self.r#static.as_ref()
            && (!st.image_filter.is_empty()
                || st.image_filter_buffer.is_some()
                || st.image_filter_jpeg_quality.is_some())
            && !has("image-filter")
        {
            return Err(
                "[static].image_filter* set but this binary was compiled without the \
                 'image-filter' feature — rebuild with --features image-filter or remove it"
                    .into(),
            );
        }
        // `try_files` 的候选写法在启动期就要判定：拼错的候选等于"这条规则永不命中"，
        // 等第一个 404 才发现是最贵的运维事故。没编译静态引擎时上面那条 enabled 检查
        // 已经拒绝启动，这里不必重复。
        #[cfg(feature = "static-engine")]
        if let Some(st) = self.r#static.as_ref().filter(|s| s.enabled)
            && let Some(items) = st.try_files.as_ref()
        {
            let refs: Vec<&str> = items.iter().map(String::as_str).collect();
            xorevia::static_files::TryFiles::parse(&refs)
                .map_err(|e| format!("[static].try_files: {e}"))?;
        }
        // `autoindex_format` 认不出的写法同罪：默认 html 会让人以为"配了 xml"
        #[cfg(feature = "static-engine")]
        if let Some(st) = self.r#static.as_ref().filter(|s| s.enabled)
            && let Some(token) = st.autoindex_format.as_deref()
        {
            parse_dir_format(token).map_err(|e| format!("[static].autoindex_format: {e}"))?;
        }
        let g = &self.governance;
        if (g.compress_min_size.is_some() || g.compress_quality.is_some()) && !has("compress") {
            return Err(
                "governance.compress_* set but this binary was compiled without the \
                 'compress' feature"
                    .into(),
            );
        }
        if g.trace_slow_after.is_some() && !has("trace") {
            return Err(
                "governance.trace_slow_after set but this binary was compiled without \
                 the 'trace' feature"
                    .into(),
            );
        }
        if g.cors_allowed_origins
            .as_ref()
            .is_some_and(|origins| !origins.is_empty())
            && !has("cors")
        {
            return Err(
                "governance.cors_allowed_origins is non-empty but this binary was compiled \
                 without the 'cors' feature"
                    .into(),
            );
        }
        if (g.rate_limit_burst.is_some() || g.rate_limit_refill.is_some()) && !has("rate-limit") {
            return Err(
                "governance.rate_limit_* set but this binary was compiled without the \
                 'rate-limit' feature"
                    .into(),
            );
        }
        if self.auth_basic.is_some() && !has("basic-auth") {
            return Err(
                "[auth_basic] section present but this binary was compiled without the \
                 'basic-auth' feature — rebuild with --features basic-auth or remove it"
                    .into(),
            );
        }
        if self.error_page.is_some() && !has("error-page") {
            return Err(
                "[error_page] section present but this binary was compiled without the \
                 'error-page' feature — rebuild with --features error-page or remove it"
                    .into(),
            );
        }
        if self.geo.is_some() && !has("geo") {
            return Err(
                "[geo] section present but this binary was compiled without the \
                 'geo' feature — rebuild with --features geo or remove it"
                    .into(),
            );
        }
        if self.secure_link.is_some() && !has("secure-link") {
            return Err(
                "[secure_link] section present but this binary was compiled without the \
                 'secure-link' feature — rebuild with --features secure-link or remove it"
                    .into(),
            );
        }
        if let Some(m) = self.mail.as_ref() {
            if !has("mail") {
                return Err(
                    "[mail] section present but this binary was compiled without the \
                     'mail' feature — rebuild with --features mail-tls (or --features mail) \
                     or remove the section"
                        .into(),
                );
            }
            // STARTTLS 需要证书与 TLS 栈；只开 `mail` 的二进制必须在这里拒绝，
            // 否则要到 bind 阶段才失败（`--check` 就应当拦住）。
            let needs_tls = m
                .auth_http
                .as_deref()
                .is_some_and(|url| url.starts_with("https://"))
                || !m.auth_http_ca.is_empty()
                || !m.upstream_tls_ca.is_empty()
                || m.upstream_tls
                    .as_deref()
                    .is_some_and(|policy| policy.trim().eq_ignore_ascii_case("require-tls"))
                || m.listeners.iter().any(|l| {
                    mail_starttls_token(l.starttls.as_deref()).unwrap_or("off") != "off"
                        || l.cert.is_some()
                        || l.key.is_some()
                });
            if needs_tls && !has("mail-tls") {
                return Err(
                    "[mail] uses starttls but this binary was compiled without the \
                     'mail-tls' feature — rebuild with --features mail-tls"
                        .into(),
                );
            }
        }
        if let Some(s) = self.stream.as_ref() {
            if !has("stream") {
                return Err(
                    "[stream] section present but this binary was compiled without the \
                     'stream' feature — rebuild with --features stream or remove the section"
                        .into(),
                );
            }
            // TLS 终结与 [stream] 共用一个节：只开 stream 时必须在启动期拦住，
            // 而不是等到 bind/握手才发现 rustls 不存在。
            if s.server.iter().any(|s| s.tls.is_some()) && !has("stream-tls") {
                return Err(
                    "[stream] uses [stream.server.tls] but this binary was compiled \
                     without the 'stream-tls' feature — rebuild with --features stream-tls"
                        .into(),
                );
            }
        }
        if let Some(p) = self.proxy.as_ref() {
            if !has("proxy") {
                return Err(
                    "[proxy] section present but this binary was compiled without the \
                     'proxy' feature — rebuild with --features proxy or remove the section"
                        .into(),
                );
            }
            // slice 是缓存层的切片能力，没编译 proxy-cache 时写了它就是假开关。
            if p.routes
                .iter()
                .any(|r| r.slice.is_some() || r.slice_start_arg.is_some())
                && !has("proxy-cache")
            {
                return Err(
                    "[proxy] uses slice/slice_start_arg but this binary was compiled without \
                     the 'proxy-cache' feature — rebuild with --features proxy-cache"
                        .into(),
                );
            }
            if p.routes.iter().any(|r| r.grpc_pass.is_some()) && !has("grpc") {
                return Err(
                    "[proxy] uses grpc_pass but this binary was compiled without the \
                     'grpc' feature — rebuild with --features grpc"
                        .into(),
                );
            }
            if p.routes.iter().any(|r| {
                r.proxy_pass
                    .as_deref()
                    .is_some_and(|v| v.starts_with("https://"))
            }) && !has("proxy-tls-upstream")
            {
                return Err(
                    "[proxy] uses https upstream but this binary was compiled without the \
                     'proxy-tls-upstream' feature — rebuild with --features proxy-tls-upstream"
                        .into(),
                );
            }
            if p.routes.iter().any(|r| {
                r.grpc_pass
                    .as_deref()
                    .is_some_and(|v| v.starts_with("grpcs://"))
            }) && !has("grpc-tls-upstream")
            {
                return Err(
                    "[proxy] uses grpcs upstream but this binary was compiled without the \
                     'grpc-tls-upstream' feature — rebuild with --features grpc-tls-upstream"
                        .into(),
                );
            }
        }
        if (self.log.access_log_format.is_some() || self.log.access_log_path.is_some())
            && !has("access-log")
        {
            return Err(
                "log.access_log_* set but this binary was compiled without the \
                 'access-log' feature"
                    .into(),
            );
        }
        if self.server.gunzip == Some(true) && !has("gunzip") {
            return Err(
                "server.gunzip = true but this binary was compiled without the \
                 'gunzip' feature"
                    .into(),
            );
        }
        if (self.server.charset.is_some() || self.server.charset_types.is_some()) && !has("charset")
        {
            return Err(
                "server.charset* set but this binary was compiled without the \
                 'charset' feature"
                    .into(),
            );
        }
        if self.server.http2 == Some(true) && !has("http2") {
            return Err(
                "server.http2 = true but this binary was compiled without the \
                 'http2' feature — rebuild with --features http2"
                    .into(),
            );
        }
        if self.server.http3 == Some(true) && !has("http3") {
            return Err(
                "server.http3 = true but this binary was compiled without the \
                 'http3' feature — rebuild with --features http3"
                    .into(),
            );
        }
        Ok(())
    }

    /// 映射到 `ServerConfig` 的补丁：返回"应用于 `&mut ServerConfig` 的闭包列表"
    /// 不如直接给结构——独立版自己装配，这里给逐字段 apply。
    pub fn apply_server(&self, c: &mut ServerConfig) {
        let s = &self.server;
        if let Some(n) = s.worker_threads {
            c.worker_threads = n.max(2);
        }
        if let Some(n) = s.listeners {
            c.listeners = n.max(1);
        }
        if let Some(n) = s.backlog {
            c.backlog = n;
        }
        if let Some(d) = s.read_timeout {
            c.read_timeout = d.0;
        }
        if let Some(d) = s.write_timeout {
            c.write_timeout = d.0;
        }
        if let Some(d) = s.keepalive_idle {
            c.keepalive_idle = d.0;
        }
        if let Some(n) = s.max_keepalive_requests {
            c.max_keepalive_requests = n.max(1);
        }
        if let Some(n) = s.max_head_bytes {
            c.max_head_bytes = n;
        }
        if let Some(n) = s.max_headers {
            c.max_headers = n;
        }
        if let Some(n) = s.max_line_bytes {
            c.max_line_bytes = n;
        }
        if let Some(n) = s.max_uri_bytes {
            c.max_uri_bytes = n;
        }
        if let Some(n) = s.max_body_bytes {
            c.max_body_bytes = n;
        }
        if let Some(n) = s.max_connections {
            c.max_connections = n;
        }
        if let Some(d) = s.shutdown_timeout {
            c.shutdown_timeout = d.0;
        }
        if let Some(t) = s.trust_proxy {
            c.trust_proxy = t;
        }
        if let Some(on) = s.proxy_protocol {
            c.proxy_protocol = on;
        }
        // 每条网段独立解析。这里只 push 解析成功的：`validate()` 已经在加载期
        // 把非法写法挡下（并给出带键名的报错），本函数也可能被测试/宿主直接调用，
        // 所以宁可少一条网段也不要 panic——少一条只会让我们信任**更少**的对端
        // （fail-closed），不会放宽。
        for cidr in &s.proxy_protocol_trusted {
            let _ = c.add_proxy_protocol_trusted(cidr);
        }
        if let Some(on) = s.dual_stack {
            c.dual_stack = on;
        }
        if let Some(name) = s.service_name.as_deref() {
            c.set_service(name);
        }
        if let Some(name) = s.server_name.as_deref() {
            c.server_name = Some(name.to_string());
        }
        if Some(false) == s.server_header {
            c.server_header = None;
        }
        if let Some(on) = s.http2 {
            c.http2 = on;
        }
        if let Some(on) = s.http3 {
            // Alt-Svc 端口取第一个 TLS 监听；`validate` 已保证 http3 开启时
            // TLS 节存在且端口可解析（端口写 0 时必须显式给 `alt_svc`）。
            let udp = self.tls_udp_port().unwrap_or(0);
            *c = c.clone().with_http3(on, udp);
        }
        // 显式 `alt_svc` 最后应用：它优先级高于自动生成的默认值。
        if let Some(value) = s.alt_svc.as_deref() {
            c.alt_svc = Some(value.to_string());
        }
        // quic_retry 与 http3 一样作用于每个 TLS 端点（feature `http3`）。
        // 未编译 h3 时该键被静默忽略？不——`check_feature_compatibility` 会对
        // "配置出现但二进制没有能力"的键报错（见下）。
        if let Some(on) = s.quic_retry {
            *c = c.clone().with_quic_retry(on);
        }
    }

    /// `[tls].listen` 第一个端口的 UDP 端口：QUIC 与 TCP 共用端口号。
    fn tls_udp_port(&self) -> Option<u16> {
        let first = self.tls.as_ref()?.listen.first()?;
        port_of_listen(first)
    }

    /// 治理节 → 共享层的 `AssemblyConfig`。
    ///
    /// 返回 `Result`：`[error_page]` / `[geo]` 的构造会失败（非法 CIDR、坏状态码、
    /// 未知变量名），这些必须在启动期报出来，不能静默跳过一个写错的映射。
    // 字段是否全部显式写出来取决于这套 feature（static-engine 等）；全开时
    // `..AssemblyConfig::default()` 确实多余，但 feature 收窄时它是必需的。
    #[allow(clippy::needless_update)]
    pub fn assembly_config(&self) -> Result<AssemblyConfig, String> {
        let g = &self.governance;
        #[allow(unused_mut)]
        let mut out = AssemblyConfig {
            compress_min_size: g.compress_min_size,
            compress_quality: g.compress_quality,
            trace_slow_after: g.trace_slow_after.map(|d| d.0),
            rate_limit_burst: g.rate_limit_burst,
            rate_limit_refill: g.rate_limit_refill,
            max_concurrency: g.max_concurrency,
            request_timeout: g.request_timeout.map(|d| d.0),
            auth_token: SecretToken::new(match self.auth.token.as_deref() {
                Some(token) if token.trim().is_empty() => {
                    return Err(
                        "[auth].token is empty/whitespace: set a non-blank token or remove the key"
                            .into(),
                    );
                }
                other => other.map(str::to_owned),
            }),
            cors_allowed_origins: normalize_cors_origins(g.cors_allowed_origins.as_ref())?,
            panel_enabled: self.panel.enabled,
            panel_db: self.panel.db.clone(),
            panel_setup_token: SecretToken::new(match self.panel.setup_token.as_deref() {
                // 与 auth.rs 的 setup_token_matches(presented.trim()) 同口径：
                // 配置里的首尾空白不能成为令牌的一部分，否则永远匹配不上。
                Some(token) if self.panel_enabled() && token.trim().is_empty() => {
                    return Err("[panel].setup_token is empty/whitespace".into());
                }
                Some(token) if token.trim().is_empty() => None,
                other => other.map(|t| t.trim().to_owned()),
            }),
            // DNS rebinding 的配置出口：启动期就把非法项拦下（空串/带斜杠/带空白
            // 的主机名不可能出现在 Host 头里，写错等于给了一个永远打不开的后门）
            panel_allowed_hosts: match &self.panel.allowed_hosts {
                Some(list) => {
                    let mut hosts = Vec::with_capacity(list.len());
                    for raw in list {
                        let host = raw.trim().trim_matches(['[', ']']);
                        if host.is_empty()
                            || host.contains('/')
                            || host.contains('@')
                            || host.chars().any(char::is_whitespace)
                        {
                            return Err(format!(
                                "[panel].allowed_hosts: invalid host name {raw:?}"
                            ));
                        }
                        hosts.push(host.to_owned());
                    }
                    Some(hosts)
                }
                None => None,
            },
            mcp_enabled: self.mcp.enabled,
            // 空/纯空白令牌启动期报错：静默当成"没配令牌"会把防护降级成假开关
            // （配了等于没配）；带空白的令牌原样传递——密钥不替运维 trim。
            mcp_token: SecretToken::new(match self.mcp.token.as_deref() {
                Some(t) if t.trim().is_empty() => {
                    return Err(
                        "[mcp].token is empty/whitespace: set a non-blank token or remove the key"
                            .into(),
                    );
                }
                other => other.map(str::to_owned),
            }),
            access_log_format: self.log.access_log_format.clone(),
            access_log_path: self.log.access_log_path.clone(),
            basic_auth_user_file: self.auth_basic.as_ref().map(|a| a.user_file.clone()),
            basic_auth_realm: self.auth_basic.as_ref().and_then(|a| a.realm.clone()),
            gunzip: self.server.gunzip,
            charset: self.server.charset.clone(),
            charset_types: self.server.charset_types.clone(),
            // [static] 的两个内存旋钮：只有真的开了静态引擎才把它们送下去，
            // 否则配置里写了也是空转（静默不生效 = 假开关）
            static_memory_cache: self
                .r#static
                .as_ref()
                .filter(|s| s.enabled)
                .and_then(|s| s.memory_cache),
            static_max_memory_file: self
                .r#static
                .as_ref()
                .filter(|s| s.enabled)
                .and_then(|s| s.max_memory_file),
            #[cfg(feature = "static-engine")]
            static_try_files: match self
                .r#static
                .as_ref()
                .filter(|s| s.enabled)
                .and_then(|s| s.try_files.as_ref())
            {
                Some(items) => {
                    let refs: Vec<&str> = items.iter().map(String::as_str).collect();
                    Some(
                        xorevia::static_files::TryFiles::parse(&refs)
                            .map_err(|e| format!("[static].try_files: {e}"))?,
                    )
                }
                None => None,
            },
            #[cfg(feature = "static-engine")]
            static_random_index: self
                .r#static
                .as_ref()
                .filter(|s| s.enabled)
                .and_then(|s| s.random_index),
            #[cfg(feature = "static-engine")]
            static_dir_listing: self
                .r#static
                .as_ref()
                .filter(|s| s.enabled)
                .and_then(|s| s.autoindex),
            #[cfg(feature = "static-engine")]
            static_dir_format: match self
                .r#static
                .as_ref()
                .filter(|s| s.enabled)
                .and_then(|s| s.autoindex_format.as_deref())
            {
                // 认不出的写法必须在启动期拒绝：默认 html 会让人以为"配了 xml"
                Some(token) => Some(
                    parse_dir_format(token)
                        .map_err(|e| format!("[static].autoindex_format: {e}"))?,
                ),
                None => None,
            },
            #[cfg(feature = "static-engine")]
            static_max_ranges: self
                .r#static
                .as_ref()
                .filter(|s| s.enabled)
                .and_then(|s| s.max_ranges),
            #[cfg(feature = "static-engine")]
            static_flv: self
                .r#static
                .as_ref()
                .filter(|s| s.enabled)
                .and_then(|s| s.flv),
            #[cfg(feature = "static-engine")]
            static_mp4: self
                .r#static
                .as_ref()
                .filter(|s| s.enabled)
                .and_then(|s| s.mp4),
            ..AssemblyConfig::default()
        };
        #[cfg(feature = "error-page")]
        {
            out.error_pages = self.build_error_pages()?;
        }
        #[cfg(feature = "geo")]
        {
            out.geo = self.build_geo()?;
        }
        #[cfg(feature = "secure-link")]
        {
            let link = self.build_secure_link()?;
            if let Some(link) = link {
                out.secure_link = Some(link);
            }
        }
        // image_filter 操作链下送共享装配层（feature 未编译时字段不存在，整块跳过）。
        // 与 [static] 其它旋钮同口径：只有真的开了静态引擎才下送，否则写了也是空转。
        #[cfg(feature = "image-filter")]
        {
            if let Some(st) = self.r#static.as_ref().filter(|s| s.enabled) {
                out.image_filter_ops = parse_image_filter(&st.image_filter)?
                    .into_iter()
                    .map(|op| match op {
                        ImageFilterOp::Resize(w, h) => xorevia::image_filter::Op::Resize { w, h },
                        ImageFilterOp::Crop(w, h) => xorevia::image_filter::Op::Crop { w, h },
                        ImageFilterOp::Rotate(d) => xorevia::image_filter::Op::Rotate(
                            // validate() 已把角度收窄到 90/180/270，这里不会是 None。
                            xorevia::image_filter::Rotation::from_degrees(d)
                                .expect("rotate 角度已在 validate 校验"),
                        ),
                        ImageFilterOp::Scale(pct) => xorevia::image_filter::Op::Scale { pct },
                    })
                    .collect();
                out.image_filter_buffer_limit = st.image_filter_buffer.map(|b| b.0);
                out.image_filter_jpeg_quality = st.image_filter_jpeg_quality;
            }
        }
        if let Some(p) = self.proxy.as_ref() {
            // 先 validate 再做真实构造：坏 Origin / 缺失信任根都在 `--check` 阶段拦住。
            p.validate().map_err(|e| format!("[proxy]: {e}"))?;
            #[cfg(feature = "proxy")]
            p.apply_http(&mut out)
                .map_err(|e| format!("[proxy]: {e}"))?;
            #[cfg(feature = "grpc")]
            p.apply_grpc(&mut out).map_err(|e| format!("[grpc]: {e}"))?;
        }
        Ok(out)
    }

    /// 构造 `error_page` 映射；未知状态码/非法路径在构造期报错。
    #[cfg(feature = "error-page")]
    fn build_error_pages(&self) -> Result<Option<xorevia::error_page::ErrorPages>, String> {
        let Some(section) = &self.error_page else {
            return Ok(None);
        };
        let mut pages = xorevia::error_page::ErrorPages::new();
        for rule in &section.rules {
            if !(100..=599).contains(&rule.status) {
                return Err(format!("status {} is not a valid HTTP status", rule.status));
            }
            let status = xorevia::StatusCode::from_u16(rule.status);
            pages = match rule.rewrite_status {
                Some(raw) => {
                    if !(100..=599).contains(&raw) {
                        return Err(format!("rewrite_status {raw} is not a valid HTTP status"));
                    }
                    let new = xorevia::StatusCode::from_u16(raw);
                    pages
                        .on_with_status(status, new, &rule.path)
                        .map_err(|e| e.to_string())?
                }
                None => pages.on(status, &rule.path).map_err(|e| e.to_string())?,
            };
        }
        if let Some(fallback) = &section.fallback {
            pages = pages.fallback(fallback).map_err(|e| e.to_string())?;
        }
        if let Some(on) = section.recursive {
            pages = pages.recursive(on);
        }
        Ok(Some(pages))
    }

    /// 构造 geo / map 表；非法 CIDR、越界前缀、重复变量名都在构造期报错。
    #[cfg(feature = "geo")]
    fn build_geo(&self) -> Result<Option<std::sync::Arc<xorevia::geo::Geo>>, String> {
        let Some(section) = &self.geo else {
            return Ok(None);
        };
        let mut registry = xorevia::geo::Geo::new();
        for spec in &section.tables {
            let key_name = spec.key.trim_start_matches('$');
            let addr_key = key_name == "remote_addr";
            let key = if addr_key {
                xorevia::geo::Key::remote_addr()
            } else {
                xorevia::geo::Key::var(key_name).map_err(|e| e.to_string())?
            };
            let mut table = xorevia::geo::Table::new(key, spec.default.clone());
            for entry in &spec.entries {
                table = if addr_key && entry.key.contains('/') {
                    table
                        .cidr(&entry.key, entry.value.clone())
                        .map_err(|e| e.to_string())?
                } else {
                    table.exact(&entry.key, entry.value.clone())
                };
            }
            registry = registry
                .define(&spec.name, table)
                .map_err(|e| e.to_string())?;
        }
        Ok(Some(std::sync::Arc::new(registry)))
    }

    /// 构造安全链接中间件；任何表达式/状态码错误都在启动期报出。
    #[cfg(feature = "secure-link")]
    fn build_secure_link(&self) -> Result<Option<xorevia::secure_link::SecureLink>, String> {
        let Some(section) = &self.secure_link else {
            return Ok(None);
        };
        let algorithm = section.algorithm.as_deref().unwrap_or("hmac-sha256");
        let mut link = match algorithm {
            "hmac-sha256" => {
                let message = section
                    .message
                    .as_deref()
                    .ok_or("secure_link.message is required for hmac-sha256")?;
                let secret = section
                    .secret
                    .as_deref()
                    .ok_or("secure_link.secret is required for hmac-sha256")?;
                xorevia::secure_link::SecureLink::new(&section.expression, message, secret)
            }
            "nginx-md5" => {
                let md5 = section
                    .md5
                    .as_deref()
                    .ok_or("secure_link.md5 is required for nginx-md5")?;
                xorevia::secure_link::SecureLink::nginx_md5(&section.expression, md5)
            }
            other => {
                return Err(format!(
                    "secure_link.algorithm = {other:?} 不支持（hmac-sha256|nginx-md5）"
                ));
            }
        }
        .map_err(|e| e.to_string())?;
        if let Some(prefix) = section.prefix.as_deref() {
            link = link.prefix(prefix).map_err(|e| e.to_string())?;
        }
        if let Some(raw) = section.invalid_status {
            link = link.invalid_status(valid_error_status("invalid_status", raw)?);
        }
        if let Some(raw) = section.expired_status {
            link = link.expired_status(valid_error_status("expired_status", raw)?);
        }
        Ok(Some(link))
    }

    /// 日志级别（缺省 info）。
    pub fn log_level(&self) -> Level {
        self.log
            .level
            .as_deref()
            .and_then(parse_level)
            .unwrap_or(Level::Info)
    }

    /// 静态模式（独立版默认 Disabled；`[static] enabled = true` 时挂载）。
    /// `memory_cache` / `max_memory_file` 经 [`StandaloneConfig::assembly_config`]
    /// 送进共享层的 `AssemblyConfig`，在 `build_with` 里接进 `ServeDir` 链
    /// （2026-10-19 由 C-35 补齐，不再是"解析了不生效"）。
    pub fn static_mode(&self) -> StaticMode {
        match &self.r#static {
            Some(st) if st.enabled => StaticMode::Enabled {
                root: st.root.clone(),
            },
            _ => StaticMode::Disabled,
        }
    }

    /// 按 `[stream]` 构造四层代理（读证书、编译日志格式；**不绑定端口**）。
    /// 只有 feature `stream` 编译时存在；未编译时 `validate` 已经拒绝该节。
    #[cfg(feature = "stream")]
    pub fn build_stream(&self) -> Result<Option<xorevia::stream::Stream>, String> {
        match &self.stream {
            Some(section) => section.build().map(Some),
            None => Ok(None),
        }
    }

    /// 面板是否挂载（默认 false；账号在首次打开时由页面初始化）。
    pub fn panel_enabled(&self) -> bool {
        self.panel.enabled.unwrap_or(false)
    }

    /// 是否挂 `/api/mcp`（默认 false；显式开启必须配非空 `[mcp].token`）。
    pub fn mcp_enabled(&self) -> bool {
        self.mcp.enabled.unwrap_or(false)
    }

    /// 明文监听地址（空 = 默认 `127.0.0.1:8080`）。
    pub fn listen_addrs(&self) -> Vec<String> {
        if self.server.listen.is_empty() {
            vec![xorevia_app_shared::LISTEN_ADDR.to_string()]
        } else {
            self.server.listen.clone()
        }
    }

    /// 按 `[mail]` 构造 `MailServer`（读证书、校验 auth_http 头；**不绑定端口**）。
    #[cfg(feature = "mail")]
    fn build_mail_server(&self) -> Result<xorevia::mail::MailServer, String> {
        use xorevia::mail::{
            MailLimits, MailProtocol, MailServer, MailTls, MailUpstreamTls, Starttls,
        };

        let m = self.mail.as_ref().ok_or("missing [mail] section")?;
        let url = m.auth_http.as_deref().ok_or("auth_http is required")?;
        let mut server = MailServer::new()
            .auth_http(url)
            .map_err(|e| e.to_string())?;
        for (name, value) in &m.auth_http_headers {
            server = server
                .auth_http_header(name, value)
                .map_err(|e| format!("auth_http_header {name:?}: {e}"))?;
        }
        for path in &m.auth_http_ca {
            let pem =
                std::fs::read(path).map_err(|e| format!("auth_http_ca {}: {e}", path.display()))?;
            server = server.auth_http_ca(&pem);
        }
        if let Some(allow) = m.allow_plaintext_auth_http {
            server = server.allow_plaintext_auth_http(allow);
        }
        if let Some(allow) = m.allow_plaintext_listeners {
            server = server.allow_plaintext_listeners(allow);
        }
        let upstream_tls = match m.upstream_tls.as_deref().map(str::trim) {
            None => MailUpstreamTls::LoopbackPlaintext,
            Some(policy) if policy.eq_ignore_ascii_case("loopback-plaintext") => {
                MailUpstreamTls::LoopbackPlaintext
            }
            Some(policy) if policy.eq_ignore_ascii_case("require-tls") => {
                MailUpstreamTls::RequireTls
            }
            Some(policy) if policy.eq_ignore_ascii_case("allow-plaintext") => {
                MailUpstreamTls::AllowPlaintext
            }
            Some(other) => return Err(format!("mail.upstream_tls is invalid: {other}")),
        };
        server = server.upstream_tls(upstream_tls);
        for path in &m.upstream_tls_ca {
            let pem = std::fs::read(path)
                .map_err(|e| format!("upstream_tls_ca {}: {e}", path.display()))?;
            server = server.upstream_tls_ca(&pem);
        }
        if let Some(d) = m.auth_http_timeout {
            server = server.auth_http_timeout(d.0);
        }
        if let Some(d) = m.timeout {
            server = server.timeout(d.0);
        }
        if let Some(d) = m.connect_timeout {
            server = server.connect_timeout(d.0);
        }
        if let Some(name) = m.server_name.as_deref() {
            server = server.server_name(name);
        }
        if let Some(v) = m.proxy_pass_error_message {
            server = server.proxy_pass_error_message(v);
        }
        if let Some(v) = m.xclient {
            server = server.xclient(v);
        }
        if let Some(v) = m.smtp_auth {
            server = server.smtp_auth(v);
        }
        if let Some(v) = m.max_errors {
            server = server.max_errors(v);
        }
        if let Some(v) = m.max_line_bytes {
            server = server.max_line_bytes(v);
        }
        let mut limits = MailLimits::new();
        if let Some(v) = m.max_connections {
            limits = limits.max_connections(v);
        }
        if let Some(v) = m.max_connections_per_ip {
            limits = limits.max_connections_per_ip(v);
        }
        server = server.limits(limits);

        for (i, l) in m.listeners.iter().enumerate() {
            let addr = normalize_mail_listen(&l.listen)
                .map_err(|e| format!("listeners[{i}].listen: {e}"))?;
            let protocol = match mail_protocol_token(&l.protocol)? {
                "pop3" => MailProtocol::Pop3,
                "imap" => MailProtocol::Imap,
                _ => MailProtocol::Smtp,
            };
            let starttls = match mail_starttls_token(l.starttls.as_deref())? {
                "on" => Starttls::On,
                "only" => Starttls::Only,
                _ => Starttls::Off,
            };
            server = if starttls.is_enabled() {
                let cert = l
                    .cert
                    .as_deref()
                    .ok_or_else(|| format!("listeners[{i}]: starttls needs cert"))?;
                let key = l
                    .key
                    .as_deref()
                    .ok_or_else(|| format!("listeners[{i}]: starttls needs key"))?;
                let tls =
                    MailTls::from_files(cert, key).map_err(|e| format!("listeners[{i}]: {e}"))?;
                server
                    .listen_tls(&addr, protocol, starttls, tls)
                    .map_err(|e| format!("listeners[{i}]: {e}"))?
            } else {
                server
                    .listen_starttls(&addr, protocol, starttls)
                    .map_err(|e| format!("listeners[{i}]: {e}"))?
            };
        }
        Ok(server)
    }

    /// `[mail]` 的会话日志：默认 `nginx_mail` 预设 + stdout，`access_log = false` 关闭。
    #[cfg(feature = "mail")]
    fn mail_log(&self) -> Result<Option<xorevia::mail::MailLog>, String> {
        use xorevia::mail::{MailLog, MailLogFormat, MailLogSink};

        let m = self.mail.as_ref().ok_or("missing [mail] section")?;
        if m.access_log == Some(false) {
            return Ok(None);
        }
        let format = match m.access_log_format.as_deref() {
            Some(fmt) => MailLogFormat::compile(fmt),
            None => MailLogFormat::nginx_mail(),
        }
        .map_err(|e| format!("access_log_format: {e}"))?;
        let sink = match m.access_log_path.as_deref() {
            Some(path) => MailLogSink::File(path.to_path_buf()),
            None => MailLogSink::Stdout,
        };
        Ok(Some(MailLog::new(format, sink).map_err(|e| e.to_string())?))
    }

    /// 对外入口：`[mail]` 存在时返回可直接 `bind()` 的 `MailServer`。
    ///
    /// 会话日志在这里挂上（`--check` 走 [`Self::validate`] 时不打开日志文件，
    /// 避免"只检查配置却创建了日志文件"的副作用）。
    #[cfg(feature = "mail")]
    pub fn mail_server(&self) -> Result<Option<xorevia::mail::MailServer>, String> {
        let Some(_) = self.mail.as_ref() else {
            return Ok(None);
        };
        let mut server = self.build_mail_server()?;
        if let Some(log) = self.mail_log()? {
            server = server.access_log(log);
        }
        Ok(Some(server))
    }

    /// TLS 配置（`[tls]` 存在时构造 `TlsConfig`，读证书文件）。
    ///
    /// 所有本批新增键都在这里**启动期校验**：非法值直接报错（而不是运行期才失效），
    /// 与 `parse_duration` 的 serde 期校验同一口径。
    /// 为每个「有独立 listen 的 SNI vhost」派生一份独立 TLS 配置。
    ///
    /// rustls 的 `ServerConfig` 在握手前选定，SNI 解析器只能换证书，所以按
    /// vhost 切协议/套件/会话策略的唯一诚实路径是**独立监听端点**——同端口
    /// 切换不是"还没做"，而是结构上做不到（14 §7 / 交接 §6.2）。
    /// 这里只构造配置；`assemble` 负责 `listen_tls` + `tls_for` 登记。
    #[cfg(feature = "tls")]
    pub fn per_vhost_tls_configs(
        &self,
    ) -> Result<Vec<(std::net::SocketAddr, xorevia::TlsConfig)>, String> {
        let Some(t) = &self.tls else {
            return Ok(Vec::new());
        };
        let base = self.tls_config().map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for entry in &t.sni {
            let Some(listen) = entry.listen.as_deref() else {
                continue;
            };
            let addr: std::net::SocketAddr = listen
                .parse()
                .map_err(|e| format!("per-vhost TLS listen 无效 {listen}: {e}"))?;
            let name = entry.domains.first().ok_or_else(|| {
                format!("per-vhost TLS {listen} 缺少 domains（无法确定 SNI 证书）")
            })?;
            let mut cfg = base
                .for_vhost(name)
                .map_err(|e| format!("派生 vhost {name} 的 TLS 配置失败: {e}"))?;

            if let Some(list) = &entry.protocols {
                let mut versions = Vec::with_capacity(list.len());
                for raw in list {
                    let v = xorevia::tls::TlsVersion::parse(raw)
                        .ok_or_else(|| format!("vhost {name} 的 ssl_protocols 项非法: {raw}"))?;
                    versions.push(v);
                }
                if versions.is_empty() {
                    return Err(format!("vhost {name} 的 ssl_protocols 不能为空"));
                }
                cfg = cfg.protocols(&versions).map_err(|e| e.to_string())?;
            }
            if let Some(spec) = &entry.ciphers {
                cfg = cfg.ciphers(spec).map_err(|e| e.to_string())?;
            }
            if let Some(spec) = &entry.tls13_ciphersuites {
                cfg = cfg.tls13_ciphersuites(spec).map_err(|e| e.to_string())?;
            }
            if let Some(raw) = &entry.session_cache {
                cfg = cfg.session_cache(parse_session_cache(raw).map_err(|e| e.to_string())?);
            }
            if let Some(ttl) = entry.session_timeout {
                cfg = cfg.session_timeout(ttl.0).map_err(|e| e.to_string())?;
            }
            out.push((addr, cfg));
        }
        Ok(out)
    }

    #[cfg(feature = "tls")]
    pub fn tls_config(&self) -> xorevia::Result<xorevia::TlsConfig> {
        let t = self.tls.as_ref().expect("[tls] checked by feature gate");
        let mut cfg = xorevia::TlsConfig::from_files(&t.cert, &t.key)?;

        // `ssl_protocols` 优先于旧的 `allow_tls12` 开关
        if let Some(list) = &t.protocols {
            let mut versions = Vec::with_capacity(list.len());
            for name in list {
                let v = xorevia::tls::TlsVersion::parse(name).ok_or_else(|| {
                    xorevia::AppError::Internal(format!(
                        "invalid ssl_protocols entry '{name}': only TLSv1.2 / TLSv1.3 are supported"
                    ))
                })?;
                versions.push(v);
            }
            if versions.is_empty() {
                return Err(xorevia::AppError::Internal(
                    "ssl_protocols must not be empty".to_string(),
                ));
            }
            cfg = cfg.protocols(&versions)?;
        } else if t.allow_tls12 == Some(true) {
            cfg = cfg.allow_tls12();
        }

        if let Some(spec) = &t.ciphers {
            cfg = cfg.ciphers(spec)?;
        }
        if let Some(spec) = &t.tls13_ciphersuites {
            cfg = cfg.tls13_ciphersuites(spec)?;
        }
        if let Some(spec) = &t.ecdh_curves {
            cfg = cfg.ecdh_curves(spec)?;
        }
        for raw in &t.conf_commands {
            let (name, value) = raw.split_once(char::is_whitespace).ok_or_else(|| {
                xorevia::AppError::Internal(format!(
                    "invalid conf_commands entry '{raw}': expected '<Name> <Value>'"
                ))
            })?;
            cfg = cfg.conf_command(name.trim(), value.trim())?;
        }

        if let Some(mode) = &t.verify_client {
            let parsed = xorevia::tls::ClientVerify::parse(mode).ok_or_else(|| {
                xorevia::AppError::Internal(format!(
                    "invalid ssl_verify_client '{mode}': expected off / on / optional / optional_no_ca"
                ))
            })?;
            // 审计 L-4：optional_no_ca 只是"请求客户端证书但不校验链"，运维
            // 常误以为开了 mTLS。启动期留痕，避免"配置了却没生效"静默发生。
            if matches!(parsed, xorevia::tls::ClientVerify::OptionalNoCa) {
                xorevia::telemetry::warn(
                    "atlas-config",
                    "ssl_verify_client=optional_no_ca：请求客户端证书但**不校验证书链**，\
                     任意客户端证书都会被接受——这不是 mTLS；需要真实校验请用 on/optional \
                     并配置 client_ca",
                );
            }
            cfg = cfg.verify_client(parsed);
        }
        if let Some(depth) = t.verify_depth {
            // 0 与缺省都表示"不限"：nginx 的 0 语义就是不设上限
            if depth > 0 {
                cfg = cfg.verify_depth(depth);
            }
        }
        if let Some(cas) = &t.client_ca {
            let mut pems = Vec::new();
            for ca in cas {
                let pem = std::fs::read(ca).map_err(|e| {
                    xorevia::AppError::Internal(format!("read client CA {}: {e}", ca.display()))
                })?;
                pems.push(pem);
            }
            if !pems.is_empty() {
                cfg = cfg.with_client_ca(&pems);
            }
        }

        if let Some(raw) = &t.session_cache {
            cfg = cfg.session_cache(parse_session_cache(raw)?);
        }
        if let Some(ttl) = t.session_timeout {
            cfg = cfg.session_timeout(ttl.0)?;
        }
        if let Some(on) = t.session_tickets {
            cfg = cfg.session_tickets(on);
        }

        if let Some(path) = &t.stapling {
            cfg = cfg.ocsp_stapling_file(path)?;
        }
        if let Some(interval) = t.stapling_refresh {
            let path = t.stapling.clone().ok_or_else(|| {
                xorevia::AppError::Internal(
                    "stapling_refresh requires stapling (OCSP response DER file)".to_string(),
                )
            })?;
            // 本仓 standalone 不内置 OCSP 网络客户端：刷新动作就是"重读那个 DER 文件"，
            // 部署流水线负责把新响应原子替换到该路径。失败保留旧 staple。
            cfg = cfg.ocsp_refresh(xorevia::tls::OcspRefresh::new(interval.0, move || {
                let path = path.clone();
                async move {
                    std::fs::read(&path)
                        .map_err(|e| format!("read OCSP staple {}: {e}", path.display()))
                }
            }));
        }

        if let Some(path) = &t.trusted_certificate {
            let pem = std::fs::read(path).map_err(|e| {
                xorevia::AppError::Internal(format!(
                    "read ssl_trusted_certificate {}: {e}",
                    path.display()
                ))
            })?;
            cfg = cfg.ocsp_trusted_certificate(&[pem])?;
        }
        if t.stapling_verify == Some(true) {
            cfg = cfg.ocsp_verify(true);
        }

        if t.reject_handshake == Some(true) {
            cfg = cfg.reject_handshake(true);
        }
        if let Some(interval) = t.cert_reload_interval {
            cfg = cfg.watch_cert_files(interval.0);
        }

        for name in &t.reject_sni {
            cfg = cfg.reject_sni(name.clone());
        }
        for sni in &t.sni {
            // add_sni_files 一次收一个名（内部读文件并登记轮询路径）；
            // 一条 `[[tls.sni]]` 声明多个域名时逐个登记，它们共享同一对证书
            // （nginx `server_name a b c;` 的语义）
            for name in &sni.domains {
                cfg = cfg.add_sni_files(name.clone(), &sni.cert, &sni.key)?;
            }
        }
        Ok(cfg)
    }
}

/// 解析 nginx `ssl_session_cache`：`off` / `none` / `builtin[:n]` / `shared:name:size`。
#[cfg(feature = "tls")]
fn parse_session_cache(raw: &str) -> xorevia::Result<xorevia::tls::SessionCache> {
    use xorevia::tls::SessionCache;
    let raw = raw.trim();
    let lower = raw.to_ascii_lowercase();
    match lower.as_str() {
        "off" => return Ok(SessionCache::Off),
        "none" => return Ok(SessionCache::None),
        "builtin" => return Ok(SessionCache::builtin()),
        _ => {}
    }
    if let Some(rest) = lower.strip_prefix("builtin:") {
        let capacity: usize = rest.parse().map_err(|_| invalid_session_cache(raw))?;
        if capacity == 0 {
            return Err(invalid_session_cache(raw));
        }
        return Ok(SessionCache::Builtin { capacity });
    }
    if let Some(rest) = lower.strip_prefix("shared:") {
        let (name, size) = rest
            .split_once(':')
            .ok_or_else(|| invalid_session_cache(raw))?;
        if name.is_empty() {
            return Err(invalid_session_cache(raw));
        }
        let bytes = parse_size_bytes(size).ok_or_else(|| invalid_session_cache(raw))?;
        if bytes == 0 {
            return Err(invalid_session_cache(raw));
        }
        return Ok(SessionCache::shared(name, bytes));
    }
    Err(invalid_session_cache(raw))
}

#[cfg(feature = "tls")]
fn invalid_session_cache(raw: &str) -> xorevia::AppError {
    xorevia::AppError::Internal(format!(
        "invalid ssl_session_cache '{raw}': expected off / none / builtin[:count] / shared:name:size"
    ))
}

/// nginx 缓存尺寸（`512k` / `10m` / `1g` / 裸字节）。只接受非负整数。
#[cfg(feature = "tls")]
fn parse_size_bytes(raw: &str) -> Option<usize> {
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

#[cfg(test)]
mod tests {
    use std::sync::{Mutex, MutexGuard};

    use super::*;

    // `I18nSection::install` 修改进程级 locale；相关用例不能并行切换语言。
    static I18N_TEST_LOCK: Mutex<()> = Mutex::new(());

    fn i18n_test_guard() -> MutexGuard<'static, ()> {
        I18N_TEST_LOCK.lock().unwrap_or_else(|p| p.into_inner())
    }

    #[test]
    fn auth_http_userinfo_never_appears_in_errors_or_debug() {
        let raw = "http://admin:top-secret@127.0.0.1:8080/auth";
        let redacted = redact_auth_http(raw);
        assert!(!redacted.contains("top-secret"), "{redacted}");
        assert!(redacted.contains("127.0.0.1:8080/auth"), "{redacted}");
        let mut section = MailSection {
            auth_http: Some(raw.to_string()),
            ..MailSection::default()
        };
        assert!(!format!("{section:?}").contains("top-secret"));
        // 缺 scheme 的错误也不能回显口令
        section.auth_http = Some("admin:top-secret@host/auth".to_string());
        let err = section.validate().expect_err("非 http 前缀必须报错");
        assert!(!err.contains("top-secret"), "{err}");
    }

    // ---- duration 解析（nginx 风格）----

    #[test]
    fn durations_accept_nginx_suffixes_and_bare_seconds() {
        assert_eq!(parse_duration("30s"), Some(Duration::from_secs(30)));
        assert_eq!(parse_duration("65"), Some(Duration::from_secs(65)));
        assert_eq!(parse_duration("500ms"), Some(Duration::from_millis(500)));
        assert_eq!(parse_duration("2m"), Some(Duration::from_secs(120)));
        assert_eq!(parse_duration("1h"), Some(Duration::from_secs(3600)));
        assert_eq!(parse_duration("30S"), Some(Duration::from_secs(30)));
        // 前后空白容忍（人写的配置）
        assert_eq!(parse_duration(" 30s "), Some(Duration::from_secs(30)));
    }

    #[test]
    fn durations_reject_garbage_instead_of_guessing() {
        for bad in ["", " ", "s", "-1s", "1.5s", "1x", "1 sec", "ms", "∞s"] {
            assert!(parse_duration(bad).is_none(), "'{bad}' should be rejected");
        }
    }

    // ---- P3 TLS 键的取值解析（nginx 口径）----

    #[cfg(feature = "tls")]
    #[test]
    fn session_cache_parses_nginx_forms() {
        use xorevia::tls::SessionCache;
        assert_eq!(parse_session_cache("off").unwrap(), SessionCache::Off);
        assert_eq!(parse_session_cache("none").unwrap(), SessionCache::None);
        assert_eq!(
            parse_session_cache("builtin").unwrap(),
            SessionCache::builtin()
        );
        assert_eq!(
            parse_session_cache("builtin:128").unwrap(),
            SessionCache::Builtin { capacity: 128 }
        );
        // 1MiB ≈ 4096 条（SessionCache::shared 的换算口径）
        assert_eq!(
            parse_session_cache("shared:xorevia:1m").unwrap(),
            SessionCache::shared("xorevia", 1024 * 1024)
        );
        for bad in [
            "",
            "off:x",
            "builtin:0",
            "builtin:-1",
            "shared:xorevia",
            "shared::1m",
            "shared:xorevia:0",
            "shared:xorevia:1mb",
        ] {
            assert!(
                parse_session_cache(bad).is_err(),
                "'{bad}' 必须报错而不是静默回退默认值"
            );
        }
    }

    #[cfg(feature = "tls")]
    #[test]
    fn cache_sizes_use_binary_suffixes() {
        assert_eq!(parse_size_bytes("1024"), Some(1024));
        assert_eq!(parse_size_bytes("512k"), Some(512 * 1024));
        assert_eq!(parse_size_bytes("10M"), Some(10 * 1024 * 1024));
        assert_eq!(parse_size_bytes("1g"), Some(1024 * 1024 * 1024));
        for bad in ["", "k", "-1k", "1.5m", "1mib", "1 m"] {
            assert!(parse_size_bytes(bad).is_none(), "'{bad}' 应被拒绝");
        }
    }

    // ---- TOML 解析与拒绝面 ----

    fn parse(text: &str) -> Result<StandaloneConfig, String> {
        let cfg: StandaloneConfig = toml::from_str(text).map_err(|e| e.to_string())?;
        cfg.validate(Path::new("test.toml"))?;
        Ok(cfg)
    }

    #[test]
    fn minimal_file_parses_with_defaults() {
        let cfg = parse("").unwrap();
        assert!(cfg.listen_addrs()[0].contains("8080"));
        assert_eq!(cfg.log_level(), Level::Info);
        assert!(!cfg.panel_enabled());
        assert!(!cfg.mcp_enabled());
        assert!(matches!(cfg.static_mode(), StaticMode::Disabled));
    }

    /// 第九轮 5-3：`--check`（= validate）必须与真实启动走同一套监听地址解析，
    /// `localhost:8080` 这类写法不能预检通过、启动才炸。
    #[test]
    fn listen_entries_must_parse_as_socket_addrs() {
        let err = parse("[server]\nlisten = ['localhost:8080']\n").unwrap_err();
        assert!(err.contains("server.listen"), "实际错误: {err}");
        // 合法形态照常通过
        parse("[server]\nlisten = ['127.0.0.1:8080', '[::1]:8080']\n").unwrap();
    }

    /// 第九轮 5-3：`[auth_basic].user_file` 指向不存在/非普通文件时预检必须拦住。
    #[test]
    fn auth_basic_user_file_must_be_a_readable_regular_file() {
        let err = parse("[auth_basic]\nuser_file = 'definitely-missing-htpasswd-x'\n").unwrap_err();
        assert!(err.contains("auth_basic.user_file"), "实际错误: {err}");
    }

    #[test]
    fn unknown_keys_are_rejected_like_nginx() {
        let err = parse("listen = \"0.0.0.0:9000\"\n").unwrap_err();
        assert!(err.contains("unknown field"), "actual: {err}");
        let err = parse("[server]\nlistn = 1\n").unwrap_err();
        assert!(err.contains("unknown field"), "actual: {err}");
    }

    // ---- HTTP/3（QUIC）配置面 ----

    #[cfg(feature = "tls")]
    #[test]
    fn http3_requires_tls_and_a_usable_port() {
        // 没有 [tls]：QUIC 只跑在 TLS 1.3 上，没证书就没端点可绑
        let err = parse("[server]\nhttp3 = true\n").unwrap_err();
        assert!(err.contains("requires a [tls]"), "actual: {err}");
        // 端口 0（内核分配）无法提前生成正确的 Alt-Svc，必须显式覆盖
        let err = parse(
            "[server]\nhttp3 = true\n\n[tls]\nlisten = [\"0.0.0.0:0\"]\ncert = \"c\"\nkey = \"k\"\n",
        )
        .unwrap_err();
        assert!(err.contains("port 0"), "actual: {err}");
        // 给了 alt_svc 就放行（前置 LB 终结 QUIC 的常见写法）
        parse(
            "[server]\nhttp3 = true\nalt_svc = 'h3=\":443\"; ma=2592000'\n\n[tls]\n\
             listen = [\"0.0.0.0:0\"]\ncert = \"c\"\nkey = \"k\"\n",
        )
        .expect("显式 alt_svc 时端口 0 合法");
    }

    #[cfg(feature = "tls")]
    #[test]
    fn http3_generates_alt_svc_from_the_tls_listen_port() {
        let cfg = parse(
            "[server]\nhttp3 = true\n\n[tls]\nlisten = [\"0.0.0.0:443\"]\ncert = \"c\"\nkey = \"k\"\n",
        )
        .expect("配置合法");
        let mut sc = ServerConfig::default();
        cfg.apply_server(&mut sc);
        assert!(sc.http3, "http3 必须落到 ServerConfig");
        assert_eq!(
            sc.alt_svc.as_deref(),
            Some("h3=\":443\"; ma=86400"),
            "Alt-Svc 端口必须与 TLS 监听一致"
        );

        // 显式 alt_svc 覆盖自动生成值
        let cfg = parse(
            "[server]\nhttp3 = true\nalt_svc = 'h3=\":8443\"; ma=86400'\n\n[tls]\n\
             listen = [\"0.0.0.0:443\"]\ncert = \"c\"\nkey = \"k\"\n",
        )
        .expect("配置合法");
        let mut sc = ServerConfig::default();
        cfg.apply_server(&mut sc);
        assert_eq!(sc.alt_svc.as_deref(), Some("h3=\":8443\"; ma=86400"));
    }

    /// 第九轮 5-1：开关 = 行为——`[tls]` 存在就必须产出至少一个 HTTPS 端点，
    /// 否则横幅打 "+ TLS" 而实际一个 TLS 端点都没绑（明文照常服务）。
    /// 校验在 validate() 里，不依赖 tls feature，任何构建形态都生效。
    #[test]
    fn tls_section_without_any_endpoint_is_rejected() {
        let err = parse("[tls]\ncert = 'c.pem'\nkey = 'k.pem'\n")
            .expect_err("listen 为空且无 [[tls.sni]] 端点必须报错");
        assert!(err.contains("没有任何监听端点"), "actual: {err}");

        // 带 listen 的 [[tls.sni]] 是真实端点，放行
        parse(
            "[tls]\ncert = 'c.pem'\nkey = 'k.pem'\n\
             [[tls.sni]]\ndomains = ['a.example']\ncert = 'c2.pem'\nkey = 'k2.pem'\n\
             listen = '127.0.0.1:8443'\n",
        )
        .expect("per-vhost listen 是真实 TLS 端点");

        // 全局 listen 非空，放行
        parse("[tls]\ncert = 'c.pem'\nkey = 'k.pem'\nlisten = ['127.0.0.1:8443']\n")
            .expect("全局 listen 合法");
    }

    #[test]
    fn port_of_listen_handles_hostnames_and_ipv6() {
        assert_eq!(port_of_listen("0.0.0.0:443"), Some(443));
        assert_eq!(port_of_listen("[::]:443"), Some(443));
        assert_eq!(port_of_listen("localhost:8443"), Some(8443));
        assert_eq!(port_of_listen("0.0.0.0:0"), Some(0));
        assert_eq!(port_of_listen("garbage"), None);
    }

    #[test]
    fn bad_duration_fails_at_parse_with_the_raw_string() {
        let err = parse("[server]\nread_timeout = \"1x\"\n").unwrap_err();
        assert!(err.contains("1x"), "actual: {err}");
        assert!(err.contains("duration"), "actual: {err}");
    }

    #[test]
    fn semantic_checks_reject_bad_combinations() {
        // C-22 的教训：空闲必须长于读超时
        let err =
            parse("[server]\nread_timeout = \"70s\"\nkeepalive_idle = \"60s\"\n").unwrap_err();
        assert!(err.contains("keepalive_idle"), "actual: {err}");
        // 0 = "每响应都关连接"，不是本字段的活
        let err = parse("[server]\nmax_keepalive_requests = 0\n").unwrap_err();
        assert!(err.contains("max_keepalive_requests"), "actual: {err}");
        // 质量越界
        let err = parse("[governance]\ncompress_quality = 12\n").unwrap_err();
        assert!(err.contains("0-11"), "actual: {err}");
        // 日志级别拼写
        let err = parse("[log]\nlevel = \"verbose\"\n").unwrap_err();
        assert!(err.contains("debug"), "actual: {err}");
    }

    #[test]
    fn full_shape_parses_and_maps() {
        let cfg = parse(
            r#"
[server]
listen = ["0.0.0.0:8080", "0.0.0.0:8081"]
worker_threads = 8
backlog = 2048
read_timeout = "30s"
keepalive_idle = "75s"
max_keepalive_requests = 2000
max_body_bytes = 4194304
trust_proxy = true
proxy_protocol = true
proxy_protocol_trusted = ["10.0.0.0/8", "192.0.2.7"]
service_name = "xorevia-edge"
server_header = false

[governance]
max_concurrency = 4096
request_timeout = "20s"
rate_limit_burst = 200
rate_limit_refill = 50
compress_min_size = 2048
compress_quality = 7
trace_slow_after = "1s"

[static]
enabled = true
root = "/var/www/xorevia"

[panel]
enabled = false

[log]
level = "warn"
"#,
        )
        .unwrap();

        let mut sc = ServerConfig::default();
        cfg.apply_server(&mut sc);
        assert_eq!(sc.worker_threads, 8);
        assert_eq!(sc.backlog, 2048);
        assert_eq!(sc.keepalive_idle, Duration::from_secs(75));
        assert_eq!(sc.max_keepalive_requests, 2000);
        assert_eq!(sc.max_body_bytes, 4 * 1024 * 1024);
        assert!(sc.trust_proxy);
        assert!(sc.proxy_protocol, "[server] proxy_protocol 必须送到连接层");
        assert_eq!(
            sc.proxy_protocol_trusted.len(),
            2,
            "[server] proxy_protocol_trusted 必须送到连接层（缺省即拒绝）"
        );
        assert_eq!(sc.service_name, "xorevia-edge");
        assert!(
            sc.server_header.is_none(),
            "server_header = false must suppress it"
        );

        let gov = cfg.assembly_config().unwrap();
        assert_eq!(gov.max_concurrency, Some(4096));
        assert_eq!(gov.request_timeout, Some(Duration::from_secs(20)));
        assert_eq!(gov.compress_quality, Some(7));

        assert!(matches!(cfg.static_mode(), StaticMode::Enabled { .. }));
        assert!(!cfg.panel_enabled());
        // [static] 的两个内存旋钮必须真的映射到装配层（C-35 已修）
        assert_eq!(
            gov.static_memory_cache, None,
            "test config sets no memory_cache"
        );
        assert_eq!(gov.static_max_memory_file, None);
        assert_eq!(cfg.log_level(), Level::Warn);
        assert_eq!(cfg.listen_addrs().len(), 2);
    }

    /// 第九轮 T-3：开了 `proxy_protocol` 却没声明可信入口网段 = 任何人自称任意源 IP。
    /// 配置加载期就报错（连接层绑定期也会挡一次，这里要给出带键名的原因）。
    #[test]
    fn proxy_protocol_without_trusted_networks_is_rejected() {
        let err = parse("[server]\nproxy_protocol = true\n").unwrap_err();
        assert!(err.contains("proxy_protocol_trusted"), "actual: {err}");

        // 网段写法非法：报错必须指出是哪个键
        let err =
            parse("[server]\nproxy_protocol = true\nproxy_protocol_trusted = [\"not-a-cidr\"]\n")
                .unwrap_err();
        assert!(err.contains("proxy_protocol_trusted"), "actual: {err}");

        // 配好之后放行，并且真的进了 ServerConfig
        let cfg =
            parse("[server]\nproxy_protocol = true\nproxy_protocol_trusted = [\"127.0.0.1/32\"]\n")
                .unwrap();
        let mut sc = ServerConfig::default();
        cfg.apply_server(&mut sc);
        assert!(sc.validate().is_ok(), "配置层校验通过 = 连接层绑得起来");
        assert_eq!(sc.proxy_protocol_trusted.len(), 1);

        // 不开 proxy_protocol 时，空名单是合法默认（零配置可起）
        let cfg = parse("[server]\nlisten = ['127.0.0.1:8080']\n").unwrap();
        let mut sc = ServerConfig::default();
        cfg.apply_server(&mut sc);
        assert!(sc.proxy_protocol_trusted.is_empty());
        assert!(sc.validate().is_ok());
    }

    // ---- 非回环业务 API 与显式管理面的令牌闸 ----
    #[test]
    fn exposed_business_api_requires_auth_token() {
        let exposed: StandaloneConfig =
            toml::from_str("[server]\nlisten = ['0.0.0.0:8080']\n").unwrap();
        let err = exposed.check_exposed_admin_surface().unwrap_err();
        assert!(err.contains("[auth].token"), "actual: {err}");

        // 回环零配置仍可启动本地开发服务。
        for src in [
            "[server]\nlisten = ['127.0.0.1:8080']\n",
            "[server]\nlisten = ['localhost:8080']\n",
            "[server]\nlisten = ['[::1]:8080']\n",
            "",
        ] {
            let cfg: StandaloneConfig = toml::from_str(src).unwrap();
            cfg.check_exposed_admin_surface()
                .unwrap_or_else(|e| panic!("回环配置不该被拦: {src:?} → {e}"));
        }

        // 裸端口按 0.0.0.0 处理；关闭 panel/MCP 不能绕过业务 API 鉴权。
        let bare: StandaloneConfig = toml::from_str("[server]\nlisten = ['8080']\n").unwrap();
        assert!(
            bare.check_exposed_admin_surface()
                .unwrap_err()
                .contains("[auth].token")
        );
        let off: StandaloneConfig = toml::from_str(
            "[server]\nlisten = ['0.0.0.0:8080']\n[panel]\nenabled = false\n[mcp]\nenabled = false\n",
        )
        .unwrap();
        assert!(
            off.check_exposed_admin_surface()
                .unwrap_err()
                .contains("[auth].token")
        );

        // 配了非空 [auth].token 才允许非回环业务 API。
        let with_token: StandaloneConfig =
            toml::from_str("[server]\nlisten = ['0.0.0.0:8080']\n[auth]\ntoken = 'user-secret'\n")
                .unwrap();
        with_token.check_exposed_admin_surface().unwrap();

        let tls_exposed: StandaloneConfig =
            toml::from_str("[tls]\ncert = 'c'\nkey = 'k'\nlisten = ['0.0.0.0:443']\n").unwrap();
        assert!(
            tls_exposed
                .check_exposed_admin_surface()
                .unwrap_err()
                .contains("[auth].token")
        );
    }

    #[test]
    fn mcp_requires_its_own_token_even_on_loopback() {
        let cfg: StandaloneConfig = toml::from_str("[mcp]\nenabled = true\n").unwrap();
        let err = cfg.check_exposed_admin_surface().unwrap_err();
        assert!(err.contains("[mcp].token"), "actual: {err}");

        // 面板相反：它没有配置期令牌，首次打开由页面初始化管理员。
        let panel: StandaloneConfig = toml::from_str("[panel]\nenabled = true\n").unwrap();
        panel.check_exposed_admin_surface().unwrap();

        let both: StandaloneConfig = toml::from_str(
            "[panel]\nenabled = true\n[mcp]\nenabled = true\ntoken = 'admin-secret'\n",
        )
        .unwrap();
        both.check_exposed_admin_surface().unwrap();

        // MCP 令牌不能替代业务 API 令牌。
        let public: StandaloneConfig = toml::from_str(
            "[server]\nlisten = ['0.0.0.0:8080']\n[mcp]\nenabled = true\ntoken = 'admin-secret'\n",
        )
        .unwrap();
        assert!(
            public
                .check_exposed_admin_surface()
                .unwrap_err()
                .contains("[auth].token")
        );
    }

    #[test]
    fn proxy_protocol_requires_auth_token_for_business_api() {
        let cfg: StandaloneConfig = toml::from_str(
            "[server]\nlisten = ['127.0.0.1:8080']\nproxy_protocol = true\nproxy_protocol_trusted = ['127.0.0.1/32']\n",
        )
        .unwrap();
        let err = cfg.check_exposed_admin_surface().unwrap_err();
        assert!(err.contains("[auth].token"), "actual: {err}");

        let ok: StandaloneConfig = toml::from_str(
            "[server]\nlisten = ['127.0.0.1:8080']\nproxy_protocol = true\nproxy_protocol_trusted = ['127.0.0.1/32']\n[auth]\ntoken = 'user-secret'\n",
        )
        .unwrap();
        ok.check_exposed_admin_surface().unwrap();
    }

    #[test]
    fn sni_vhost_listen_is_part_of_the_exposed_business_surface() {
        let cfg: StandaloneConfig = toml::from_str(
            r#"
[tls]
cert = "c"
key = "k"
listen = ["127.0.0.1:443"]
[[tls.sni]]
domains = ["a"]
cert = "c"
key = "k"
listen = "0.0.0.0:8443"
"#,
        )
        .unwrap();
        let err = cfg.check_exposed_admin_surface().unwrap_err();
        assert!(err.contains("[auth].token"), "actual: {err}");

        let mut safe = cfg.clone();
        safe.tls.as_mut().unwrap().sni[0].listen = Some("127.0.0.1:8443".into());
        safe.check_exposed_admin_surface().unwrap();
    }

    #[test]
    fn config_file_load_enforces_the_business_auth_gate() {
        let path = temp_config_path("toml-exposed");
        std::fs::write(&path, "[server]\nlisten = ['0.0.0.0:8080']\n").unwrap();
        let err = StandaloneConfig::load(&path).unwrap_err();
        assert!(err.contains("[auth].token"), "actual: {err}");
        let _ = std::fs::remove_file(&path);
    }

    #[cfg(feature = "nginx-conf")]
    #[test]
    fn nginx_conf_source_is_checked_for_exposed_business_surface() {
        // nginx.conf 翻译层当前没有 [auth] token 映射，因此公网 listen 会 fail-closed；
        // 需要远程业务 API 的部署使用 TOML 配置令牌。
        let path = temp_config_path("nginx-exposed.conf");
        std::fs::write(&path, "http { server { listen 8080; } }").unwrap();
        let err = crate::ConfigSource::Nginx(path.clone()).load().unwrap_err();
        assert!(err.contains("[auth].token"), "actual: {err}");
        let _ = std::fs::remove_file(&path);
    }

    fn temp_config_path(tag: &str) -> std::path::PathBuf {
        // 直接用系统临时目录下的单文件，不在仓库里留任何目录/产物
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "xorevia-admin-gate-{}-{nanos}-{tag}",
            std::process::id()
        ))
    }

    // ---- [panel].db（2026-11-28 账号体系）----

    #[test]
    fn panel_db_maps_to_assembly() {
        let cfg: StandaloneConfig =
            toml::from_str("[panel]\ndb = '/var/lib/xorevia/panel.db'\n").unwrap();
        let gov = cfg.assembly_config().unwrap();
        assert_eq!(
            gov.panel_db.as_deref(),
            Some(std::path::Path::new("/var/lib/xorevia/panel.db"))
        );

        // 不写 = None，装配层回落到进程工作目录下的默认文件名
        let cfg: StandaloneConfig = toml::from_str("[panel]\nenabled = true\n").unwrap();
        assert_eq!(cfg.assembly_config().unwrap().panel_db, None);

        // 旧配置里的 token 现在是未知键：启动期报错，而不是"配了不生效"
        let err = toml::from_str::<StandaloneConfig>("[panel]\ntoken = 's3cret'\n")
            .expect_err("未知键必须拒绝");
        assert!(err.to_string().contains("token"), "actual: {err}");
    }

    #[test]
    fn panel_setup_token_maps_and_is_redacted() {
        let cfg: StandaloneConfig =
            toml::from_str("[panel]\nsetup_token = 'setup-secret'\n").unwrap();
        let gov = cfg.assembly_config().unwrap();
        assert_eq!(gov.panel_setup_token.as_deref(), Some("setup-secret"));
        assert!(!format!("{gov:?}").contains("setup-secret"));
        // 首尾空白不能变成令牌的一部分（比较端会对 presented 做 trim）
        let spaced: StandaloneConfig =
            toml::from_str("[panel]\nsetup_token = '  spaced-secret  '\n").unwrap();
        let gov = spaced.assembly_config().unwrap();
        assert_eq!(gov.panel_setup_token.as_deref(), Some("spaced-secret"));
    }

    #[test]
    fn panel_and_proxy_protocol_are_mutually_exclusive() {
        let cfg: StandaloneConfig =
            toml::from_str("[server]\nproxy_protocol = true\n[panel]\nenabled = true\n").unwrap();
        let err = cfg.check_exposed_admin_surface().unwrap_err();
        assert!(err.contains("proxy_protocol"), "actual: {err}");
    }

    #[test]
    fn auth_token_maps_to_assembly_and_is_redacted() {
        let cfg: StandaloneConfig = toml::from_str("[auth]\ntoken = 'user-secret'\n").unwrap();
        let gov = cfg.assembly_config().unwrap();
        assert_eq!(gov.auth_token.as_deref(), Some("user-secret"));
        assert!(!format!("{cfg:?}").contains("user-secret"));
        assert!(!format!("{gov:?}").contains("user-secret"));

        for src in ["[auth]\ntoken = ''\n", "[auth]\ntoken = '   '\n"] {
            let cfg: StandaloneConfig = toml::from_str(src).unwrap();
            assert!(cfg.assembly_config().unwrap_err().contains("[auth].token"));
            assert!(
                cfg.check_exposed_admin_surface()
                    .unwrap_err()
                    .contains("[auth].token")
            );
        }
    }

    #[test]
    fn cors_origins_are_explicit_validated_and_feature_gated() {
        let cfg: StandaloneConfig = toml::from_str(
            "[governance]\ncors_allowed_origins = ['https://app.example.com', 'http://[::1]:8080']\n",
        )
        .unwrap();
        let gov = cfg.assembly_config().unwrap();
        assert_eq!(
            gov.cors_allowed_origins.as_deref(),
            Some(
                [
                    "https://app.example.com".to_string(),
                    "http://[::1]:8080".to_string()
                ]
                .as_slice()
            )
        );
        for bad in [
            "*",
            "null",
            "app.example.com",
            "https://app.example.com/path",
            "https://user@app.example.com",
            "https://[::::]",
            "https://-bad.example.com",
        ] {
            let src = format!("[governance]\ncors_allowed_origins = ['{bad}']\n");
            let cfg: StandaloneConfig = toml::from_str(&src).unwrap();
            assert!(
                cfg.assembly_config().is_err(),
                "非法 Origin 必须拒绝: {bad:?}"
            );
        }
        let cfg: StandaloneConfig =
            toml::from_str("[governance]\ncors_allowed_origins = ['https://app.example.com']\n")
                .unwrap();
        assert!(
            cfg.check_feature_compatibility(&[])
                .unwrap_err()
                .contains("'cors' feature")
        );
    }

    #[test]
    fn panel_allowed_hosts_map_to_assembly_and_are_validated() {
        // 通过域名访问面板的部署必须显式列 Host；方括号在入口处剥掉，
        // 与 guard 里 `split_authority` 归一后的裸主机名对齐。
        let cfg: StandaloneConfig =
            toml::from_str("[panel]\nallowed_hosts = ['panel.example.com', '[::1]']\n").unwrap();
        let gov = cfg.assembly_config().unwrap();
        assert_eq!(
            gov.panel_allowed_hosts.as_deref(),
            Some(["panel.example.com".to_string(), "::1".to_string()].as_slice())
        );

        // 空串/带斜杠/带空白/带 @ 的主体不可能出现在 Host 头里：启动期报错，
        // 而不是留一个永远打不开的白名单项（假开关）
        for bad in ["", " ", "a/b", "a b", "a@b"] {
            let src = format!("[panel]\nallowed_hosts = ['{bad}']\n");
            let cfg: StandaloneConfig = toml::from_str(&src).unwrap();
            assert!(
                cfg.assembly_config().is_err(),
                "非法 allowed_hosts 必须拒绝: {bad:?}"
            );
        }
    }

    #[test]
    fn mcp_token_is_passed_verbatim() {
        // 密钥不替运维 trim：带空白边界照样逐字节传递（只有"整段空白"才报错）。
        let cfg: StandaloneConfig = toml::from_str("[mcp]\ntoken = '  s3cret  '\n").unwrap();
        let gov = cfg.assembly_config().unwrap();
        assert_eq!(gov.mcp_token.as_deref(), Some("  s3cret  "));
    }

    #[test]
    fn blank_mcp_token_is_rejected_at_startup() {
        for src in ["[mcp]\ntoken = ''\n", "[mcp]\ntoken = '   '\n"] {
            let cfg: StandaloneConfig = toml::from_str(src).unwrap();
            let err = cfg.assembly_config().expect_err("空白令牌必须启动期报错");
            assert!(err.contains("[mcp].token"), "错误要指明字段，实际：{err}");
        }
    }

    #[test]
    fn no_mcp_token_means_none() {
        let cfg: StandaloneConfig = toml::from_str("[mcp]\nenabled = false\n").unwrap();
        let gov = cfg.assembly_config().unwrap();
        assert_eq!(gov.mcp_token.as_deref(), None, "未配置令牌时 MCP 保持关闭");
    }

    #[test]
    fn mcp_token_never_appears_in_debug_output() {
        // 字段承诺"令牌不出现在任何 Debug 输出"：类型层面兑现（SecretToken），
        // 这里钉住两层——[mcp] 节自己的手写 Debug 与整份装配配置
        let cfg: StandaloneConfig = toml::from_str("[mcp]\ntoken = 's3cret'\n").unwrap();
        let gov = cfg.assembly_config().unwrap();
        let dbg_mcp = format!("{:?}", cfg.mcp);
        assert!(!dbg_mcp.contains("s3cret"), "{dbg_mcp}");
        assert!(dbg_mcp.contains("<redacted>"), "{dbg_mcp}");
        let dbg_gov = format!("{gov:?}");
        assert!(
            !dbg_gov.contains("s3cret"),
            "AssemblyConfig 的 Debug 泄漏了令牌"
        );
    }

    // ---- [server].dual_stack / quic_retry（2026-11-14）----

    #[test]
    fn server_dual_stack_and_quic_retry_map_to_knobs() {
        let cfg: StandaloneConfig = toml::from_str(
            "[server]\ndual_stack = true\nhttp3 = true\nquic_retry = true\n\
             [tls]\ncert = 'c.pem'\nkey = 'k.pem'\nlisten = ['0.0.0.0:443']\n",
        )
        .unwrap();
        let mut sc = ServerConfig::default();
        cfg.apply_server(&mut sc);
        assert!(sc.dual_stack, "[server].dual_stack 必须送到连接层");
        assert!(sc.quic_retry, "[server].quic_retry 必须送到 h3 路径");
        assert!(sc.http3);
    }

    #[test]
    fn quic_retry_without_http3_is_rejected() {
        // http3 关着还配 retry = 没有作用对象的假开关，启动期点名
        let cfg: StandaloneConfig = toml::from_str("[server]\nquic_retry = true\n").unwrap();
        let err = cfg
            .validate(Path::new("test.toml"))
            .expect_err("quic_retry 单独出现必须报错");
        assert!(err.contains("quic_retry"), "actual: {err}");
    }

    // ---- feature 兼容校验 ----

    #[test]
    fn tls_section_without_tls_feature_is_rejected() {
        let cfg: StandaloneConfig =
            toml::from_str("[tls]\ncert = 'a.pem'\nkey = 'b.pem'\n").unwrap();
        let err = cfg
            .check_feature_compatibility(&["panel", "mcp"])
            .expect_err("must fail without the tls feature");
        assert!(err.contains("'tls' feature"), "actual: {err}");
    }

    #[test]
    fn static_enabled_without_static_engine_feature_is_rejected() {
        let cfg: StandaloneConfig =
            toml::from_str("[static]\nenabled = true\nroot = '/w'\n").unwrap();
        let err = cfg
            .check_feature_compatibility(&["panel", "mcp"])
            .expect_err("must fail without static-engine");
        assert!(err.contains("static-engine"), "actual: {err}");
    }

    #[test]
    fn governance_knobs_check_their_own_features() {
        let cfg: StandaloneConfig = toml::from_str("[governance]\ncompress_quality = 5\n").unwrap();
        let err = cfg
            .check_feature_compatibility(&["tls", "panel", "mcp"])
            .expect_err("compress knob must require the compress feature");
        assert!(err.contains("'compress' feature"), "actual: {err}");
    }

    #[test]
    fn compatible_config_passes_silently() {
        let cfg: StandaloneConfig = toml::from_str("[server]\nbacklog = 512\n").unwrap();
        assert!(cfg.check_feature_compatibility(&["panel", "mcp"]).is_ok());
    }

    /// 面板默认关：裁剪二进制零配置可起；只有显式开启才要求 panel feature。
    #[test]
    fn panel_feature_is_required_only_when_explicitly_enabled() {
        let cfg: StandaloneConfig = toml::from_str("[server]\nbacklog = 512\n").unwrap();
        assert!(cfg.check_feature_compatibility(&[]).is_ok());
        let on: StandaloneConfig =
            toml::from_str("[server]\nbacklog = 512\n\n[panel]\nenabled = true\n").unwrap();
        let err = on
            .check_feature_compatibility(&["mcp"])
            .expect_err("显式开启 panel 时必须要求 feature");
        assert!(err.contains("'panel' feature"), "actual: {err}");
    }

    /// MCP 默认关：裁剪二进制零配置可起；只有显式开启才要求 mcp feature。
    #[test]
    fn mcp_feature_is_required_only_when_explicitly_enabled() {
        let cfg: StandaloneConfig = toml::from_str("[server]\nbacklog = 512\n").unwrap();
        assert!(cfg.check_feature_compatibility(&[]).is_ok());
        let on: StandaloneConfig =
            toml::from_str("[server]\nbacklog = 512\n\n[mcp]\nenabled = true\n").unwrap();
        let err = on
            .check_feature_compatibility(&["panel"])
            .expect_err("显式开启 mcp 时必须要求 feature");
        assert!(err.contains("'mcp' feature"), "actual: {err}");
    }

    /// `[static]` 的内存旋钮：开了静态引擎才下送；没开（或写了但 enabled=false）
    /// 时不进装配层——否则就是"配置看着生效、实际空转"的假开关（C-35 的教训）。
    #[test]
    fn static_memory_knobs_only_flow_when_static_is_enabled() {
        // enabled = true + 两个旋钮 → 原样下送
        let on: StandaloneConfig = toml::from_str(
            "[static]
enabled = true
root = '/w'
memory_cache = 1048576
max_memory_file = 65536
",
        )
        .unwrap();
        let g = on.assembly_config().unwrap();
        assert_eq!(g.static_memory_cache, Some(1_048_576));
        assert_eq!(g.static_max_memory_file, Some(65_536));

        // 写了旋钮但 enabled = false（独立版默认）→ 不下送
        let off: StandaloneConfig = toml::from_str(
            "[static]
enabled = false
memory_cache = 1048576
",
        )
        .unwrap();
        let g = off.assembly_config().unwrap();
        assert_eq!(
            g.static_memory_cache, None,
            "disabled static must not carry cache knobs"
        );
        assert_eq!(g.static_max_memory_file, None);
    }

    /// 仓库里的 `config.example.toml` 必须**永远可解析**且等于全默认：
    /// 它是文档的一部分，示例坏了 = 文档在撒谎。所有选项都注释掉是刻意的——
    /// 直接拷去生产只会得到"全默认"，不会因示例值改变行为。
    #[test]
    fn shipped_example_parses_and_equals_defaults() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/config.example.toml");
        let text = std::fs::read_to_string(path)
            .unwrap_or_else(|e| panic!("example config missing at {path}: {e}"));
        let cfg: StandaloneConfig = toml::from_str(&text)
            .unwrap_or_else(|e| panic!("example config no longer parses: {e}"));
        // 空节存在但无字段 → 与 Default 逐项一致
        assert_eq!(cfg.listen_addrs(), vec![xorevia_app_shared::LISTEN_ADDR]);
        assert_eq!(cfg.log_level(), Level::Info);
        assert!(!cfg.panel_enabled());
        assert!(!cfg.mcp_enabled());
        assert!(matches!(cfg.static_mode(), StaticMode::Disabled));
        assert!(cfg.tls.is_none());
        assert!(cfg.check_feature_compatibility(&["panel", "mcp"]).is_ok());
    }

    #[test]
    fn i18n_defaults_to_english_and_rejects_blank_locale() {
        let cfg: StandaloneConfig = toml::from_str("[i18n]\n").unwrap();
        assert!(cfg.i18n.locale.is_none());
        cfg.validate(Path::new("test.toml"))
            .expect("缺省英文不需要任何 feature");

        let cfg: StandaloneConfig = toml::from_str("[i18n]\nlocale = '   '\n").unwrap();
        let err = cfg
            .validate(Path::new("test.toml"))
            .expect_err("空白 locale 必须在启动期报错");
        assert!(err.contains("i18n"), "actual: {err}");
        assert!(err.contains("空白"), "actual: {err}");
    }

    #[test]
    fn i18n_absent_section_resets_a_previous_reload_language() {
        use xorevia::i18n::{LanguagePack, set_locale};

        let _guard = i18n_test_guard();
        xorevia::i18n::register_pack(LanguagePack::new("qz").with("error.not_found", "临时语言"))
            .unwrap();
        set_locale("qz").unwrap();

        // 模拟从 `locale = "qz"` 的旧配置重载到没有 `[i18n]` 的新配置。
        I18nSection::default()
            .install()
            .expect("缺省配置应恢复英文基线");
        let installed = xorevia::i18n::locale().as_str().to_string();
        let message = xorevia::i18n::translate("error.not_found");
        set_locale("en").unwrap();

        assert_eq!(installed, "en");
        assert_eq!(message, "Resource not found");
    }

    #[test]
    fn i18n_english_regional_variants_validate_without_a_pack() {
        for tag in ["en-US", "en-GB"] {
            let cfg: StandaloneConfig =
                toml::from_str(&format!("[i18n]\nlocale = '{tag}'\n")).unwrap();
            cfg.validate(Path::new("test.toml"))
                .expect("英语地区变体应回退到始终可用的英文基线");
            cfg.check_feature_compatibility(&xorevia::enabled_features())
                .expect("英文基线不依赖 i18n-* feature");
        }
    }

    #[cfg(feature = "i18n-zh")]
    #[test]
    fn i18n_zh_is_accepted_when_the_pack_is_compiled() {
        let _guard = i18n_test_guard();
        let cfg: StandaloneConfig = toml::from_str("[i18n]\nlocale = 'zh-CN'\n").unwrap();
        cfg.validate(Path::new("test.toml"))
            .expect("i18n-zh 已编入，zh-CN 走基础语言回退");
        cfg.check_feature_compatibility(&xorevia::enabled_features())
            .expect("i18n-zh 必须出现在 enabled_features");
        assert!(xorevia::locale::supports("zh"));
    }

    #[cfg(not(feature = "i18n-zh"))]
    #[test]
    fn i18n_zh_is_rejected_without_the_pack() {
        let cfg: StandaloneConfig = toml::from_str("[i18n]\nlocale = 'zh'\n").unwrap();
        let err = cfg
            .validate(Path::new("test.toml"))
            .expect_err("未编入中文包必须报错");
        assert!(err.contains("i18n-zh"), "actual: {err}");
        let err = cfg
            .check_feature_compatibility(&xorevia::enabled_features())
            .expect_err("feature 兼容检查也必须拦下");
        assert!(err.contains("i18n-zh"), "actual: {err}");
    }

    #[test]
    fn error_page_section_is_rejected_without_the_feature() {
        let cfg: StandaloneConfig =
            toml::from_str("[error_page]\nfallback = '/50x.html'\n").unwrap();
        let err = cfg
            .check_feature_compatibility(&["panel", "mcp"])
            .expect_err("must require error-page");
        assert!(err.contains("'error-page' feature"), "actual: {err}");
    }

    #[cfg(feature = "charset")]
    #[test]
    fn invalid_charset_is_rejected_at_validate() {
        let cfg: StandaloneConfig = toml::from_str("[server]\ncharset = 'utf 8'\n").unwrap();
        let err = cfg.validate(Path::new("test.toml")).unwrap_err();
        assert!(err.contains("server.charset"), "actual: {err}");
    }

    #[test]
    fn charset_and_gunzip_require_their_features() {
        let cfg: StandaloneConfig = toml::from_str("[server]\ncharset = 'utf-8'\n").unwrap();
        assert!(
            cfg.check_feature_compatibility(&["panel", "mcp"])
                .unwrap_err()
                .contains("'charset' feature")
        );
        let cfg: StandaloneConfig = toml::from_str("[server]\ngunzip = true\n").unwrap();
        assert!(
            cfg.check_feature_compatibility(&["panel", "mcp"])
                .unwrap_err()
                .contains("'gunzip' feature")
        );
    }

    #[test]
    fn access_log_knobs_require_the_access_log_feature() {
        let cfg: StandaloneConfig =
            toml::from_str("[log]\naccess_log_path = '/tmp/a.log'\n").unwrap();
        let err = cfg
            .check_feature_compatibility(&["panel", "mcp"])
            .expect_err("must require access-log");
        assert!(err.contains("'access-log' feature"), "actual: {err}");
    }

    /// 审计 L-9：坏的 access_log_format 必须在 `--check`/启动期报成干净的
    /// 配置错误，而不是装配期 panic（旧行为：`--check` 通过、真实启动进程崩）。
    #[test]
    #[cfg(feature = "access-log")]
    fn bad_access_log_format_is_rejected_at_validate() {
        let cfg: StandaloneConfig =
            toml::from_str("[log]\naccess_log_format = '$not_a_real_var'\n").unwrap();
        let err = cfg
            .validate(Path::new("test.toml"))
            .expect_err("未知日志变量必须在 validate 阶段被拒绝");
        assert!(err.contains("access_log_format"), "actual: {err}");

        // 合法格式照常通过
        let ok: StandaloneConfig =
            toml::from_str("[log]\naccess_log_format = '$remote_addr $status'\n").unwrap();
        ok.validate(Path::new("test.toml")).expect("合法格式应通过");
    }

    #[test]
    fn geo_section_is_rejected_without_the_feature() {
        let cfg: StandaloneConfig = toml::from_str("[geo]\ntables = []\n").unwrap();
        let err = cfg
            .check_feature_compatibility(&["panel", "mcp"])
            .expect_err("must require geo");
        assert!(err.contains("'geo' feature"), "actual: {err}");
    }

    #[test]
    fn secure_link_section_is_rejected_without_the_feature() {
        let cfg: StandaloneConfig = toml::from_str(
            "[secure_link]\nexpression = '$arg_sig,$arg_expires'\nmessage = '$uri'\nsecret = 'secret'\n",
        )
        .unwrap();
        let err = cfg
            .check_feature_compatibility(&["panel", "mcp"])
            .expect_err("must require secure-link");
        assert!(err.contains("'secure-link' feature"), "actual: {err}");
    }

    #[cfg(feature = "secure-link")]
    #[test]
    fn secure_link_section_maps_and_rejects_bad_prefix_or_status() {
        let cfg: StandaloneConfig = toml::from_str(
            "[secure_link]
expression = '$arg_sig,$arg_expires'
message = '$secure_link_expires$uri'
secret = 'top-secret'
prefix = '/download'
invalid_status = 404
expired_status = 410
",
        )
        .unwrap();
        let gov = cfg.assembly_config().unwrap();
        let link = gov.secure_link.expect("mapped");
        assert!(format!("{link:?}").contains("<redacted>"));
        assert!(!format!("{link:?}").contains("top-secret"));
        assert!(!format!("{cfg:?}").contains("top-secret"));

        let bad_prefix: StandaloneConfig = toml::from_str(
            "[secure_link]
expression = '$arg_sig,$arg_expires'
message = '$uri'
secret = 'secret'
prefix = 'download'
",
        )
        .unwrap();
        let err = bad_prefix.validate(Path::new("test.toml")).unwrap_err();
        assert!(err.contains("前缀"), "actual: {err}");

        let bad_status: StandaloneConfig = toml::from_str(
            "[secure_link]
expression = '$arg_sig,$arg_expires'
message = '$uri'
secret = 'secret'
invalid_status = 200
",
        )
        .unwrap();
        let err = bad_status.validate(Path::new("test.toml")).unwrap_err();
        assert!(err.contains("400-599"), "actual: {err}");

        let bad_alg: StandaloneConfig = toml::from_str(
            "[secure_link]
algorithm = 'md5'
expression = '$arg_sig,$arg_expires'
message = '$uri'
secret = 'secret'
",
        )
        .unwrap();
        let err = bad_alg.validate(Path::new("test.toml")).unwrap_err();
        assert!(err.contains("hmac-sha256|nginx-md5"), "actual: {err}");

        let legacy: StandaloneConfig = toml::from_str(
            "[secure_link]
algorithm = 'nginx-md5'
expression = '$arg_sig,$arg_expires'
md5 = '$secure_link_expires$uri secret'
",
        )
        .unwrap();
        let gov = legacy.assembly_config().unwrap();
        assert!(gov.secure_link.is_some());
    }

    #[cfg(feature = "error-page")]
    #[test]
    fn error_page_section_maps_to_rules() {
        let cfg: StandaloneConfig = toml::from_str(
            "[error_page]
fallback = '/50x.html'
recursive = true
[[error_page.rules]]
status = 404
path = '/404.html'
[[error_page.rules]]
status = 502
rewrite_status = 200
path = '/ok.html'
",
        )
        .unwrap();
        cfg.validate(Path::new("test.toml")).unwrap();
        let gov = cfg.assembly_config().unwrap();
        let pages = gov.error_pages.expect("mapped");
        assert_eq!(pages.len(), 2);
        assert_eq!(
            pages
                .rule_for(xorevia::StatusCode::from_u16(404))
                .unwrap()
                .target,
            "/404.html"
        );
        let rule = pages.rule_for(xorevia::StatusCode::from_u16(502)).unwrap();
        assert_eq!(
            rule.rewrite_status,
            Some(xorevia::StatusCode::from_u16(200))
        );
    }

    #[cfg(feature = "geo")]
    #[test]
    fn geo_section_maps_and_rejects_bad_cidr() {
        let cfg: StandaloneConfig = toml::from_str(
            "[[geo.tables]]
name = 'region'
key = '$remote_addr'
default = 'wan'
[[geo.tables.entries]]
key = '10.0.0.0/8'
value = 'lan'
[[geo.tables]]
name = 'tier'
key = '$http_x_tenant'
default = 'free'
[[geo.tables.entries]]
key = 'acme'
value = 'pro'
",
        )
        .unwrap();
        cfg.validate(Path::new("test.toml")).unwrap();
        let gov = cfg.assembly_config().unwrap();
        let geo = gov.geo.expect("mapped");
        assert_eq!(geo.len(), 2);
        assert!(geo.is_defined("region"));
        assert!(geo.is_defined("tier"));

        let bad: StandaloneConfig = toml::from_str(
            "[[geo.tables]]
name = 'region'
key = '$remote_addr'
default = 'x'
[[geo.tables.entries]]
key = '10.0.0.0/777'
value = 'lan'
",
        )
        .unwrap();
        let err = bad.validate(Path::new("test.toml")).unwrap_err();
        assert!(err.contains("geo"), "actual: {err}");
    }

    // ---- try_files / random_index -------------------------------------------

    #[cfg(feature = "static-engine")]
    #[cfg(feature = "static-engine")]
    #[test]
    fn static_autoindex_format_and_max_ranges_reach_the_assembly_layer() {
        let cfg: StandaloneConfig = toml::from_str(
            "[static]\nenabled = true\nroot = '/w'\nautoindex = true\n\
             autoindex_format = 'json'\nmax_ranges = 4\nflv = true\nmp4 = true\n",
        )
        .unwrap();
        cfg.validate(Path::new("test.toml")).unwrap();
        let gov = cfg.assembly_config().unwrap();
        assert_eq!(
            gov.static_dir_listing,
            Some(true),
            "autoindex 必须送到装配层"
        );
        assert_eq!(
            gov.static_dir_format,
            Some(xorevia::static_files::DirFormat::Json)
        );
        assert_eq!(gov.static_max_ranges, Some(4));
        assert_eq!(gov.static_flv, Some(true));
        assert_eq!(gov.static_mp4, Some(true));

        // autoindex 缺省 = 关（与 nginx 默认一致）：不开列表时格式只是待命的样式
        let cfg: StandaloneConfig =
            toml::from_str("[static]\nenabled = true\nroot = '/w'\nautoindex_format = 'xml'\n")
                .unwrap();
        let gov = cfg.assembly_config().unwrap();
        assert_eq!(gov.static_dir_listing, None, "缺省不开目录列表");
        assert_eq!(
            gov.static_dir_format,
            Some(xorevia::static_files::DirFormat::Xml)
        );

        // 认不出的格式必须在启动期被拦住（默认 html 会让人以为"配了 xml"）
        let bad: StandaloneConfig =
            toml::from_str("[static]\nenabled = true\nroot = '/w'\nautoindex_format = 'json5'\n")
                .unwrap();
        let err = bad.validate(Path::new("test.toml")).unwrap_err();
        assert!(err.contains("autoindex_format"), "{err}");
        assert!(bad.assembly_config().is_err(), "装配期也必须拒绝");
    }

    #[cfg(feature = "static-engine")]
    #[test]
    fn static_try_files_and_random_index_reach_the_assembly_layer() {
        let cfg: StandaloneConfig = toml::from_str(
            "[static]\nenabled = true\nroot = '/w'\ntry_files = ['$uri', '$uri/', '/index.html', '=404']\nrandom_index = true\n",
        )
        .unwrap();
        cfg.validate(Path::new("test.toml")).unwrap();
        let gov = cfg.assembly_config().unwrap();
        let list = gov.static_try_files.expect("try_files 必须送下去");
        assert_eq!(list.len(), 4);
        assert_eq!(gov.static_random_index, Some(true));

        // 未开启 [static] 时两个旋钮都不生效（不静默变成全局默认）
        let off: StandaloneConfig =
            toml::from_str("[static]\nenabled = false\ntry_files = ['$uri']\n").unwrap();
        let gov = off.assembly_config().unwrap();
        assert!(gov.static_try_files.is_none());
    }

    #[cfg(feature = "static-engine")]
    #[test]
    fn bad_try_files_fail_at_startup_not_at_the_first_404() {
        for bad in [
            "[static]\nenabled = true\nroot = '/w'\ntry_files = ['relative.html']\n",
            "[static]\nenabled = true\nroot = '/w'\ntry_files = ['$arg_x']\n",
            "[static]\nenabled = true\nroot = '/w'\ntry_files = ['=700']\n",
            "[static]\nenabled = true\nroot = '/w'\ntry_files = ['=404', '$uri']\n",
        ] {
            let cfg: StandaloneConfig = toml::from_str(bad).unwrap();
            let err = cfg
                .validate(Path::new("test.toml"))
                .expect_err("非法 try_files 必须在启动期报错");
            assert!(err.contains("try_files"), "actual: {err}");
        }
    }

    // ---- [mail]（P8 邮件代理的独立版装配面）----

    fn mail_toml(extra: &str) -> String {
        format!(
            "[mail]\nauth_http = 'http://127.0.0.1:9000/auth'\n{extra}\n\
             [[mail.listeners]]\nlisten = '110'\nprotocol = 'pop3'\n"
        )
    }

    #[test]
    fn mail_section_defaults_and_bare_port() {
        // 裸端口补成 0.0.0.0:110（非回环）：明文监听默认被拒，必须显式放行——
        // 这是部署形态闸（第九轮同族），也是本测试要钉的默认行为。
        let rejected: StandaloneConfig = toml::from_str(&mail_toml("")).unwrap();
        let err = rejected.validate(Path::new("test.toml")).unwrap_err();
        assert!(err.contains("allow_plaintext_listeners"), "actual: {err}");

        let cfg: StandaloneConfig =
            toml::from_str(&mail_toml("allow_plaintext_listeners = true")).unwrap();
        cfg.validate(Path::new("test.toml"))
            .expect("显式放行后合法");
        let m = cfg.mail.as_ref().expect("节存在");
        assert_eq!(
            normalize_mail_listen(&m.listeners[0].listen).unwrap(),
            "0.0.0.0:110"
        );
        assert_eq!(mail_starttls_token(None).unwrap(), "off");
        assert!(m.timeout.is_none(), "省略时交出 crate 默认 60s");
    }

    /// 非回环明文监听的四条判定：默认拒、显式放行、starttls only、回环豁免。
    #[test]
    fn non_loopback_plaintext_listener_requires_explicit_opt_in() {
        // 显式放行
        let cfg: StandaloneConfig =
            toml::from_str(&mail_toml("allow_plaintext_listeners = true")).unwrap();
        assert!(cfg.mail.as_ref().expect("mail section").validate().is_ok());
        // starttls = only：凭据不走明文，不需要放行（注意不用 mail_toml——
        // 它会追加一个裸端口明文监听，把"本例只测 starttls only"污染掉）
        let cfg: StandaloneConfig = toml::from_str(
            "[mail]\nauth_http = 'http://127.0.0.1:9000/auth'\n\
             [[mail.listeners]]\nlisten = '143'\nprotocol = 'imap'\n\
             starttls = 'only'\ncert = 'c.pem'\nkey = 'k.pem'\n",
        )
        .unwrap();
        assert!(cfg.mail.as_ref().expect("mail section").validate().is_ok());
        // 回环监听：不出网卡，明文可接受
        let cfg: StandaloneConfig = toml::from_str(
            "[mail]\nauth_http = 'http://127.0.0.1:9000/auth'\n\
             [[mail.listeners]]\nlisten = '127.0.0.1:110'\nprotocol = 'pop3'\n",
        )
        .unwrap();
        assert!(cfg.mail.as_ref().expect("mail section").validate().is_ok());
    }

    #[test]
    fn mail_section_requires_auth_http_and_listeners() {
        let cfg: StandaloneConfig =
            toml::from_str("[[mail.listeners]]\nlisten = '110'\nprotocol = 'pop3'\n").unwrap();
        let err = cfg.validate(Path::new("test.toml")).unwrap_err();
        assert!(err.contains("auth_http"), "actual: {err}");

        let cfg: StandaloneConfig =
            toml::from_str("[mail]\nauth_http = 'http://127.0.0.1:9000/auth'\n").unwrap();
        let err = cfg.validate(Path::new("test.toml")).unwrap_err();
        assert!(err.contains("listeners"), "actual: {err}");
    }

    #[test]
    fn mail_section_accepts_https_with_ca_and_rejects_bad_tokens() {
        // 夹具统一显式放行非回环明文：本测试钉的是 auth_http TLS 与 token 语义，
        // 不是监听暴露面（后者由 non_loopback_plaintext_listener_requires_explicit_opt_in 钉）。
        let https: StandaloneConfig = toml::from_str(
            "[mail]\nauth_http = 'https://127.0.0.1/auth'\n\
             allow_plaintext_listeners = true\n\
             [[mail.listeners]]\nlisten = '110'\nprotocol = 'pop3'\n",
        )
        .unwrap();
        let err = https
            .mail
            .as_ref()
            .expect("mail section")
            .validate()
            .unwrap_err();
        assert!(err.contains("auth_http_ca"), "actual: {err}");

        let https: StandaloneConfig = toml::from_str(
            "[mail]\nauth_http = 'https://127.0.0.1/auth'\n\
             auth_http_ca = ['ca.pem']\n\
             allow_plaintext_listeners = true\n\
             [[mail.listeners]]\nlisten = '110'\nprotocol = 'pop3'\n",
        )
        .unwrap();
        https
            .mail
            .as_ref()
            .expect("mail section")
            .validate()
            .expect("HTTPS + CA 应合法");

        for (text, needle) in [
            (
                "[mail]\nauth_http = 'http://127.0.0.1:9000/auth'\n\
                 allow_plaintext_listeners = true\n\
                 [[mail.listeners]]\nlisten = '110'\nprotocol = 'http'\n",
                "protocol",
            ),
            (
                "[mail]\nauth_http = 'http://127.0.0.1:9000/auth'\n\
                 allow_plaintext_listeners = true\n\
                 [[mail.listeners]]\nlisten = '110'\nprotocol = 'pop3'\nstarttls = 'maybe'\n",
                "starttls",
            ),
            (
                "[mail]\nauth_http = 'http://127.0.0.1:9000/auth'\n\
                 allow_plaintext_listeners = true\n\
                 [[mail.listeners]]\nlisten = 'not-an-addr'\nprotocol = 'pop3'\n",
                "listen",
            ),
            (
                "[mail]\nauth_http = 'http://127.0.0.1:9000/auth'\n\
                 allow_plaintext_listeners = true\n\
                 [[mail.listeners]]\nlisten = '110'\nprotocol = 'pop3'\n\
                 [[mail.listeners]]\nlisten = '110'\nprotocol = 'imap'\n",
                "duplicated",
            ),
        ] {
            let cfg: StandaloneConfig = toml::from_str(text).unwrap();
            let err = cfg.validate(Path::new("t.toml")).unwrap_err();
            assert!(err.contains(needle), "{text}\nactual: {err}");
        }
    }

    #[test]
    fn mail_starttls_requires_cert_and_key_together() {
        let cfg: StandaloneConfig = toml::from_str(&mail_toml(
            "[[mail.listeners]]\nlisten = '143'\nprotocol = 'imap'\nstarttls = 'only'\n",
        ))
        .unwrap();
        let err = cfg.validate(Path::new("t.toml")).unwrap_err();
        assert!(err.contains("cert"), "actual: {err}");

        let cfg: StandaloneConfig = toml::from_str(&mail_toml(
            "[[mail.listeners]]\nlisten = '143'\nprotocol = 'imap'\n\
             starttls = 'only'\ncert = 'c.pem'\n",
        ))
        .unwrap();
        let err = cfg.validate(Path::new("t.toml")).unwrap_err();
        assert!(err.contains("cert and key"), "actual: {err}");

        // starttls = off 却给了证书 = 配置自相矛盾
        let cfg: StandaloneConfig = toml::from_str(&mail_toml(
            "allow_plaintext_listeners = true\n\
             [[mail.listeners]]\nlisten = '143'\nprotocol = 'imap'\ncert = 'c.pem'\nkey = 'k.pem'\n",
        ))
        .unwrap();
        let err = cfg.validate(Path::new("t.toml")).unwrap_err();
        // 断言必须命中"证书与 starttls 矛盾"这条，而不是任何含 starttls 字样的
        // 报错（非回环明文闸的文案里也有 starttls，曾让本例意外通过）
        assert!(err.contains("cert/key given"), "actual: {err}");
    }

    #[test]
    fn mail_zero_limits_are_rejected_at_startup() {
        let cfg: StandaloneConfig = toml::from_str(&mail_toml("timeout = '0s'\n")).unwrap();
        let err = cfg.validate(Path::new("t.toml")).unwrap_err();
        assert!(err.contains("timeout"), "actual: {err}");

        let cfg: StandaloneConfig = toml::from_str(&mail_toml("max_connections = 0\n")).unwrap();
        let err = cfg.validate(Path::new("t.toml")).unwrap_err();
        assert!(err.contains("max_connections"), "actual: {err}");
    }

    #[test]
    fn mail_section_is_rejected_without_the_feature() {
        let cfg: StandaloneConfig = toml::from_str(&mail_toml("")).unwrap();
        let err = cfg
            .check_feature_compatibility(&["panel", "mcp"])
            .expect_err("必须要求 mail feature");
        assert!(err.contains("'mail' feature"), "actual: {err}");
        assert!(
            cfg.check_feature_compatibility(&["mail", "panel", "mcp"])
                .is_ok()
        );
    }

    #[test]
    fn mail_starttls_requires_the_mail_tls_feature() {
        let cfg: StandaloneConfig = toml::from_str(
            "[mail]\nauth_http = 'http://127.0.0.1:9000/auth'\n\
             [[mail.listeners]]\nlisten = '993'\nprotocol = 'imap'\nstarttls = 'only'\n\
             cert = 'c.pem'\nkey = 'k.pem'\n",
        )
        .unwrap();
        let err = cfg
            .check_feature_compatibility(&["mail", "panel", "mcp"])
            .expect_err("必须要求 mail-tls");
        assert!(err.contains("'mail-tls' feature"), "actual: {err}");
        assert!(
            cfg.check_feature_compatibility(&["mail", "mail-tls", "panel", "mcp"])
                .is_ok()
        );
    }

    #[cfg(feature = "mail")]
    #[test]
    fn mail_log_format_is_checked_at_validate() {
        let cfg: StandaloneConfig = toml::from_str(&mail_toml(
            "allow_plaintext_listeners = true\naccess_log_format = '$mail_nope'\n",
        ))
        .unwrap();
        let err = cfg.validate(Path::new("t.toml")).unwrap_err();
        assert!(err.contains("access_log_format"), "actual: {err}");

        // 默认（不写格式）必须能构造出 nginx mail 预设
        let cfg: StandaloneConfig =
            toml::from_str(&mail_toml("allow_plaintext_listeners = true\n")).unwrap();
        assert!(cfg.mail_server().unwrap().is_some());
    }

    // ---- 本批新增键：未知键拒绝 / 启动期校验 / feature 兼容 ----

    #[test]
    fn new_keys_reject_unknown_fields_like_nginx() {
        for text in [
            "[server]\npidd = 'x'\n",
            "[server]\nworker_processs = 2\n",
            "[static]\nimage_filterr = ['resize 1 1']\n",
            "[static]\nimage_filter_buffe = '2m'\n",
            "[[tls.sni]]\ndomains = ['a']\ncert = 'c'\nkey = 'k'\nlistn = 'x'\n",
        ] {
            let err = parse(text).unwrap_err();
            assert!(err.contains("unknown field"), "{text}\nactual: {err}");
        }
        // 合法的新键必须能解析（不是被 deny_unknown_fields 误伤）。
        // 多进程配置同时给足监听套接字；未编译 reuseport 的 Unix 组合按 C-274
        // 在 validate 阶段拒绝，但字段本身仍应按原值反序列化。
        let new_keys = "[server]\npid = '/tmp/xorevia.pid'\nworker_processes = 4\nlisteners = 4\n\n\
                        [static]\nenabled = true\nimage_filter_buffer = '2m'\nimage_filter_jpeg_quality = 80\n";
        if cfg!(all(unix, not(feature = "reuseport"))) {
            let err = parse(new_keys).expect_err("无 reuseport 时必须拒绝多进程配置");
            assert!(err.contains("reuseport"), "actual: {err}");
        } else {
            parse(new_keys).expect("新键应在支持面内");
        }
        let cfg: StandaloneConfig = toml::from_str(new_keys).expect("新键应能反序列化");
        assert_eq!(cfg.server.worker_processes, Some(4));
        assert_eq!(
            cfg.server.pid.as_deref(),
            Some(std::path::Path::new("/tmp/xorevia.pid"))
        );
        assert_eq!(
            cfg.r#static
                .as_ref()
                .unwrap()
                .image_filter_buffer
                .unwrap()
                .0,
            2 * 1024 * 1024
        );
        assert_eq!(
            cfg.r#static.as_ref().unwrap().image_filter_jpeg_quality,
            Some(80)
        );
    }

    #[test]
    fn image_filter_keys_are_validated_at_startup() {
        let cfg: StandaloneConfig = toml::from_str(
            "[static]\nenabled = true\n\
             image_filter = ['resize 100 50', 'crop 40 40', 'rotate 90', 'scale 150']\n\
             image_filter_buffer = '2m'\nimage_filter_jpeg_quality = 80\n",
        )
        .unwrap();
        cfg.validate(Path::new("t.toml")).unwrap();
        let ops = parse_image_filter(&cfg.r#static.as_ref().unwrap().image_filter).unwrap();
        assert_eq!(ops.len(), 4);
        assert_eq!(ops[0], ImageFilterOp::Resize(100, 50));
        assert_eq!(ops[2], ImageFilterOp::Rotate(90));
        assert_eq!(ops[3], ImageFilterOp::Scale(150));

        // 非法指令 / 角度 / 0 缓冲 / 越界质量都必须在启动期报错，不能静默忽略
        for (text, needle) in [
            (
                "[static]\nenabled = true\nimage_filter = ['sharpen 50']\n",
                "image_filter",
            ),
            (
                "[static]\nenabled = true\nimage_filter = ['rotate 45']\n",
                "rotate",
            ),
            (
                "[static]\nenabled = true\nimage_filter = ['resize x 10']\n",
                "image_filter",
            ),
            (
                "[static]\nenabled = true\nimage_filter_buffer = '0'\n",
                "image_filter_buffer",
            ),
            (
                "[static]\nenabled = true\nimage_filter_jpeg_quality = 0\n",
                "image_filter_jpeg_quality",
            ),
            (
                "[static]\nenabled = true\nimage_filter_jpeg_quality = 101\n",
                "image_filter_jpeg_quality",
            ),
        ] {
            let cfg: StandaloneConfig = toml::from_str(text).unwrap();
            let err = cfg.validate(Path::new("t.toml")).unwrap_err();
            assert!(err.contains(needle), "{text}\nactual: {err}");
        }
    }

    #[test]
    fn sni_per_vhost_tls_requires_own_listen_and_rejects_conflicts() {
        const HINT: &str = "同端口无法按 SNI 切换，请给该 vhost 单独 listen";
        // ① 写了 per-vhost 参数却没给独立 listen
        let cfg: StandaloneConfig = toml::from_str(
            "[tls]\ncert = 'c'\nkey = 'k'\n\n\
             [[tls.sni]]\ndomains = ['a']\ncert = 'c'\nkey = 'k'\nprotocols = ['TLSv1.3']\n",
        )
        .unwrap();
        let err = cfg.validate(Path::new("t.toml")).unwrap_err();
        assert!(err.contains(HINT), "actual: {err}");

        // ② 两个 vhost 共用同一 listen，握手参数会互相覆盖
        let cfg: StandaloneConfig = toml::from_str(
            "[tls]\ncert = 'c'\nkey = 'k'\n\n\
             [[tls.sni]]\ndomains = ['a']\ncert = 'c'\nkey = 'k'\nlisten = '0.0.0.0:8443'\nprotocols = ['TLSv1.3']\n\
             [[tls.sni]]\ndomains = ['b']\ncert = 'c'\nkey = 'k'\nlisten = '0.0.0.0:8443'\nprotocols = ['TLSv1.2']\n",
        )
        .unwrap();
        let err = cfg.validate(Path::new("t.toml")).unwrap_err();
        assert!(err.contains(HINT), "actual: {err}");

        // ③ per-vhost listen 与 [tls].listen 全局端点重合
        let cfg: StandaloneConfig = toml::from_str(
            "[tls]\ncert = 'c'\nkey = 'k'\nlisten = ['0.0.0.0:8443']\n\n\
             [[tls.sni]]\ndomains = ['a']\ncert = 'c'\nkey = 'k'\nlisten = '0.0.0.0:8443'\nprotocols = ['TLSv1.3']\n",
        )
        .unwrap();
        let err = cfg.validate(Path::new("t.toml")).unwrap_err();
        assert!(err.contains(HINT), "actual: {err}");

        // ④ 各自独立 listen → 合法
        let cfg: StandaloneConfig = toml::from_str(
            "[tls]\ncert = 'c'\nkey = 'k'\n\n\
             [[tls.sni]]\ndomains = ['a']\ncert = 'c'\nkey = 'k'\nlisten = '0.0.0.0:8443'\nprotocols = ['TLSv1.3']\n\
             [[tls.sni]]\ndomains = ['b']\ncert = 'c'\nkey = 'k'\nlisten = '0.0.0.0:9443'\nprotocols = ['TLSv1.2']\n",
        )
        .unwrap();
        cfg.validate(Path::new("t.toml")).unwrap();
    }

    #[test]
    fn pid_and_worker_processes_are_validated() {
        let err = parse("[server]\nworker_processes = 0\n").unwrap_err();
        assert!(err.contains("worker_processes"), "actual: {err}");
        let err = parse("[server]\npid = ''\n").unwrap_err();
        assert!(err.contains("server.pid"), "actual: {err}");

        let configured =
            "[server]\nworker_processes = 4\nlisteners = 4\npid = '/run/xorevia.pid'\n";
        if cfg!(all(unix, not(feature = "reuseport"))) {
            let err = parse(configured).expect_err("无 reuseport 时必须在预检期拒绝");
            assert!(err.contains("reuseport"), "actual: {err}");
        } else {
            let cfg = parse(configured).unwrap();
            assert_eq!(cfg.server.worker_processes, Some(4));
            assert_eq!(cfg.server.listeners, Some(4));
        }
        let cfg = parse("").unwrap();
        assert_eq!(cfg.server.worker_processes, None);
        assert!(cfg.server.pid.is_none());
    }

    #[cfg(unix)]
    #[test]
    fn multiple_workers_require_multiple_reuseport_sockets() {
        let err = parse("[server]\nworker_processes = 2\n").unwrap_err();
        assert!(err.contains("listeners > 1"), "actual: {err}");
        // 单进程多线程不需要 reuseport，默认配置必须继续可用。
        parse("[server]\nworker_processes = 1\n").unwrap();
    }

    #[test]
    fn image_filter_requires_the_image_filter_feature() {
        let cfg: StandaloneConfig =
            toml::from_str("[static]\nenabled = true\nimage_filter = ['resize 10 10']\n").unwrap();
        // 先满足 static-engine（该检查在 image-filter 之前），才能走到本批的新分支
        let err = cfg
            .check_feature_compatibility(&["static-engine", "panel", "mcp"])
            .unwrap_err();
        assert!(err.contains("'image-filter' feature"), "actual: {err}");
        assert!(
            cfg.check_feature_compatibility(&["static-engine", "image-filter", "panel", "mcp"])
                .is_ok()
        );
    }

    // ---- 配置文件大小上限（read_config_capped）----

    /// 测试夹具目录：落在工作区 `target/` 下（gitignored，不污染工作树），
    /// 按用例名 + 进程号隔离，并行互不干扰。
    fn config_fixture_dir(tag: &str) -> PathBuf {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/test-tmp/config-size")
            .join(format!("{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("创建临时目录");
        dir
    }

    #[test]
    fn oversized_config_file_is_rejected_with_a_size_error() {
        let dir = config_fixture_dir("too-large");
        let path = dir.join("huge.toml");
        // 恰好压过上限一个字节：拒绝口径必须是"超过上限"而不是"碰巧很大"
        std::fs::write(&path, vec![b'#'; MAX_CONFIG_BYTES as usize + 1]).expect("写超大配置");
        let err = StandaloneConfig::load(&path).unwrap_err();
        assert!(err.contains("配置文件过大"), "actual: {err}");
        // 错误只报路径与字节数，绝不把文件内容回显出来（配置里可能有密钥）
        assert!(!err.contains("########"), "错误信息不得包含文件内容: {err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn config_file_at_the_limit_still_loads() {
        let dir = config_fixture_dir("at-limit");
        let path = dir.join("boundary.toml");
        // 恰好等于上限（全注释）必须仍可读：口径是"超过才拒绝"，不是"≥ 就拒绝"
        std::fs::write(&path, vec![b'#'; MAX_CONFIG_BYTES as usize]).expect("写边界配置");
        let cfg = StandaloneConfig::load(&path).expect("恰好等于上限的文件必须仍可读");
        assert_eq!(cfg.server.worker_processes, None, "全注释文件应得到全默认");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn normal_small_config_file_still_loads() {
        let dir = config_fixture_dir("small");
        let path = dir.join("ok.toml");
        std::fs::write(&path, "[server]\nworker_processes = 4\nlisteners = 4\n").expect("写小配置");
        let loaded = StandaloneConfig::load(&path);
        if cfg!(all(unix, not(feature = "reuseport"))) {
            let err = loaded.expect_err("无 reuseport 时必须在预检期拒绝");
            assert!(err.contains("reuseport"), "actual: {err}");
        } else {
            let cfg = loaded.expect("正常小文件必须仍可读");
            assert_eq!(cfg.server.worker_processes, Some(4));
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
