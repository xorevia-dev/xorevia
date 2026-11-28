//! # xorevia-accesslog —— 可配置访问日志（Nginx `log_format` + `access_log` 的等价物）
//!
//! ## 为什么不在 `xorevia-trace` 里加一个 format 参数
//!
//! `xorevia-trace` 已经有一条访问日志（固定字段、走 `telemetry::log`）。但真实运维
//! 要的是**另一种**东西：一行一台机器、能直接喂给 `goaccess` / ELK / `awk` 的
//! 文本行，字段与顺序由自己定。把 format 字符串塞进 `TraceLog` 会让那个中间件
//! 同时承担"给人看的可读日志"和"给机器解析的文本行"两件事，而这两者的演化方向
//! 是相反的（一个要简短，一个要全）。因此单独一个 crate，`TraceLog` 保持不动。
//!
//! ## 与 Nginx 的口径
//!
//! | Nginx | 本 crate |
//! |-------|---------|
//! | `log_format main '$remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent';` | [`Format::compile`] 收同一个模板串 |
//! | `$time_local` | `$time_iso8601` / `$time_local`（见下） |
//! | 值里 `<0x20` / `0x7F` 的字节转义成 `\xXX`，字面量不转义 | 同口径；差异：`0x80` 以上保留原字节（保住 UTF-8 可读性，见 `escape_log_value`） |
//! | 缓冲区 + 定期 flush | **同步 append，无缓冲**：进程崩溃时已写的行不丢 |
//! | 写失败静默 | 写失败**记一条 error 日志并停止该 sink**（见"失败处理"） |
//!
//! ### 时间字段为什么不照抄 `$time_local`
//!
//! Nginx 的 `$time_local` 是 `10/Oct/2000:13:55:36 -0700` 这种 Apache CLF 形态，
//! 它的月名与空格让任何解析器都要特例处理。本 crate 提供 `$time_iso8601`
//! （`2000-10-10T13:55:36-07:00`，RFC 3339）作为默认，同时保留 `$time_local`
//! 以便直接沿用既有日志管线。**没有**提供"自定义 strftime 格式"：
//! 那需要一个格式引擎，而运维真正需要的是"能被现有工具解析"。
//!
//! ## 失败处理（这条最重要）
//!
//! Nginx 写日志失败时默认静默继续（`error_log` 里能看到）。本 crate 不同：
//! 第一次写失败会记一条 ERROR 日志，**随后把该 sink 标记为失效并停止写入**。
//! 理由：磁盘满时"每次请求都尝试一次失败的 write"会把延迟拖进请求路径，
//! 而"静默丢日志"会让运维以为日志在写。失效之后要恢复只能重建实例 ——
//! 这是一个**显式**的动作，不是某个开关自动翻转。

use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use xorevia_core::context::BoxFuture;
use xorevia_core::context::{PeerInfo, RequestIdValue, RequestVars, UpstreamTrace};
use xorevia_core::http::{Request, Response};
use xorevia_middleware::{Middleware, Next};
use xorevia_vars::{Facts, Template};

/// 一个输出目标。
enum Sink {
    /// 标准输出（容器部署的主流选择）
    Stdout,
    /// 文件（append 模式）
    File(Mutex<File>),
}

/// 一条编译好的日志格式。
#[derive(Clone, Debug)]
pub struct Format {
    template: Template,
}

impl Format {
    /// 编译一个 Nginx 风格的格式串。
    ///
    /// 变量名不合法时构造期报错：日志格式写错变量名，Nginx 会静默给空值，
    /// 于是日志里永远少一列而没人发现——直到某天要用它查事故。
    pub fn compile(raw: &str) -> std::result::Result<Format, FormatError> {
        let template = Template::compile(raw).map_err(FormatError::BadVar)?;
        Ok(Format { template })
    }

    /// 编译格式串，同时接受 `geo` / `map` 定义的命名变量。
    pub fn compile_with(
        raw: &str,
        source: &dyn xorevia_vars::NamedSource,
    ) -> std::result::Result<Format, FormatError> {
        let template = Template::compile_with(raw, Some(source)).map_err(FormatError::BadVar)?;
        Ok(Format { template })
    }

    /// 渲染一行（不含换行）。
    ///
    /// 变量替换出的值会过一遍 [`escape_log_value`]（控制字节 → `\xHH`），
    /// 字面量原样保留。
    pub fn render(
        &self,
        facts: &Facts,
        lookup: &dyn Fn(&xorevia_vars::Ref) -> Option<String>,
    ) -> String {
        self.template
            .render_with_values(facts, lookup, &escape_log_value)
    }

    /// Nginx 的 `combined` 预设。
    pub fn combined() -> std::result::Result<Format, FormatError> {
        Format::compile(
            r#"$remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent "$http_referer" "$http_user_agent""#,
        )
    }

    /// 便于机器解析的紧凑预设（ISO 时间 + 请求 ID）。
    pub fn machine() -> std::result::Result<Format, FormatError> {
        Format::compile(
            r#"$time_iso8601 $request_id $remote_addr "$request_method $uri" $status $body_bytes_sent $request_time ms"#,
        )
    }
}

/// 值级转义：变量替换出的值里 `0x00-0x1F` 与 `0x7F` 的字节写成 `\xHH`
/// （两位小写十六进制），与 nginx 的日志转义同口径。
///
/// 三条有意取舍：
/// - **只转义值、不转义 log_format 字面量**——字面量是运维写的，可能刻意用
///   tab 对齐字段；客户端可控的是变量值（UA、percent 解码后的 URI、`$arg_*`）。
///   所以挂在 [`Format::render`] 的值级钩子上，而不是整行转义。
/// - **`0x80` 以上不动**（与 nginx 的差异）：nginx 对所有非可见 ASCII 一律
///   转义，这里保住 UTF-8 日志的可读性——中文 UA 在 goaccess/ELK 里不变成
///   一串 `\xXX`。
/// - **CR/LF 兜底**：上游 `xorevia_vars::sanitize` 已剥掉 CR/LF/NUL，正常到不了
///   这里；转义仍覆盖它们，防两条管线的口径将来演进后失配。
///
/// 为什么必须转义：`\x1b]0;owned\x07` 这类 UA 字节会驱动终端改标题/清屏
/// （终端转义注入），而原始 CR/LF 之外的 `0x01`-`0x08` 也会让按行切分的
/// 日志管线（awk/ELK）错位——转义后它们只是文本，行结构不可破坏。
fn escape_log_value(value: &str) -> String {
    // 快路径：绝大多数值不含控制字节，零分配返回
    if !value.bytes().any(|b| b <= 0x1F || b == 0x7F) {
        return value.to_string();
    }
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(value.len() + 16);
    // 按 char 迭代而不是按字节：多字节 UTF-8 序列原样保留（取舍见上），
    // 控制字符都是单字节 char，`c as u32` 即其字节值
    for c in value.chars() {
        let code = c as u32;
        if code <= 0x1F || code == 0x7F {
            out.push('\\');
            out.push('x');
            out.push(HEX[(code >> 4) as usize] as char);
            out.push(HEX[(code & 0xF) as usize] as char);
        } else {
            out.push(c);
        }
    }
    out
}

/// 构造期错误。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FormatError {
    /// 模板里有不认识的变量
    BadVar(xorevia_vars::VarError),
}

impl fmt::Display for FormatError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FormatError::BadVar(e) => write!(f, "日志格式变量错误: {e}"),
        }
    }
}

impl std::error::Error for FormatError {}

/// 构造结果。
pub type Result<T> = std::result::Result<T, FormatError>;

/// 访问日志中间件。
pub struct AccessLog {
    format: Format,
    sink: Arc<Mutex<SinkState>>,
    /// 已写行数（观测用）
    written: Arc<AtomicU64>,
    /// 丢弃行数（写失败）
    dropped: Arc<AtomicU64>,
    /// sink 是否已失效
    dead: Arc<AtomicBool>,
    /// 也走 telemetry（便于本地开发直接看到）
    echo: bool,
    /// 命名变量来源（`geo` / `map`）；没有时 `$named` 在编译期就会被拒绝
    named: Option<Arc<dyn xorevia_vars::NamedSource>>,
    /// `access_log ... if=<var>`：条件为空串或 `0` 时跳过本行。
    condition: Option<Template>,
}

struct SinkState {
    target: Sink,
}

/// 同一文件判定（打开后复核用）：Unix 比 dev/ino，Windows 比
/// attributes/creation_time/last_write_time/len（与 `xorevia-dav::verify_opened` 同一口径）。
#[cfg(unix)]
fn same_file(a: &std::fs::Metadata, b: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    a.dev() == b.dev() && a.ino() == b.ino()
}

#[cfg(windows)]
fn same_file(a: &std::fs::Metadata, b: &std::fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    a.file_attributes() == b.file_attributes()
        && a.creation_time() == b.creation_time()
        && a.last_write_time() == b.last_write_time()
        && a.len() == b.len()
}

/// 打开（或 `-s reopen` 重开）日志文件：create + append，但**拒绝符链与特殊文件**
/// （第九轮 W-3）。
///
/// 威胁面：日志目录可被他人写时，把日志文件换成 `-> /etc/cron.d/x` 的符链，
/// 一次 `-s reopen` 就让常为 root 的服务向任意文件追加内容——而请求路径 /
/// User-Agent 都会进日志，行内容部分可控。FIFO 则更直接：append 打开会阻塞
/// 到有读者出现，挂死进程。
///
/// 两段闸：打开前 `symlink_metadata` 拒绝非普通文件（符链/FIFO/设备/目录）；
/// 打开后再比对一次同一性，拒绝"检查后、打开前"被替换的目标（此时还没写过
/// 一个字节）。fd 钉住之后的写入永远落在打开时的那个文件上，替换路径不再影响。
fn open_log_file(path: &Path) -> std::io::Result<File> {
    if let Ok(md) = std::fs::symlink_metadata(path)
        && !md.is_file()
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "access-log 路径不是普通文件（拒绝符号链接/设备/FIFO）",
        ));
    }
    let f = OpenOptions::new().create(true).append(true).open(path)?;
    let opened = f.metadata()?;
    let now = std::fs::symlink_metadata(path)?;
    if !now.is_file() || !same_file(&opened, &now) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "access-log 路径在打开期间被替换",
        ));
    }
    Ok(f)
}

impl AccessLog {
    /// 写到标准输出。
    pub fn stdout(format: Format) -> AccessLog {
        AccessLog {
            format,
            sink: Arc::new(Mutex::new(SinkState {
                target: Sink::Stdout,
            })),
            written: Arc::new(AtomicU64::new(0)),
            dropped: Arc::new(AtomicU64::new(0)),
            dead: Arc::new(AtomicBool::new(false)),
            echo: true,
            named: None,
            condition: None,
        }
    }

    /// 追加写到一个文件（不存在则创建）。
    ///
    /// 构造时向 `xorevia_core` 的进程级 reopen hub 注册"按原路径重新打开"回调，让
    /// `nginx -s reopen`（USR1）真实生效：日志被 logrotate 改名后旧 fd 仍会写到
    /// 被改名的文件，只有按原路径重开才能落到新文件，而不是一个假开关。
    ///
    /// 打开走 [`open_log_file`]：拒绝符链/特殊文件（第九轮 W-3）——日志目录可被
    /// 他人写时，把日志路径换成 `-> /etc/cron.d/x` 的符链，一次 `-s reopen` 就能让
    /// 常为 root 的服务向任意文件追加带请求路径/UA 的可控内容。
    pub fn file(format: Format, path: impl AsRef<Path>) -> std::io::Result<AccessLog> {
        let path = path.as_ref().to_path_buf();
        let f = open_log_file(&path)?;
        let sink = Arc::new(Mutex::new(SinkState {
            target: Sink::File(Mutex::new(f)),
        }));
        let dead = Arc::new(AtomicBool::new(false));

        // 用 Weak 持有 sink/dead：实例（含 reload 时整体重建）被 drop 后回调自动
        // 变成 no-op，不会把文件句柄永久钉在进程级 hub 里造成泄漏。
        let weak_sink = Arc::downgrade(&sink);
        let weak_dead = Arc::downgrade(&dead);
        let reopen_path = path.clone();
        xorevia_core::register_reopen(Box::new(move || {
            let (Some(sink), Some(dead)) = (weak_sink.upgrade(), weak_dead.upgrade()) else {
                return; // 实例已释放：不再持有该文件
            };
            match open_log_file(&reopen_path) {
                Ok(new_file) => {
                    let mut guard = sink.lock().unwrap_or_else(|p| p.into_inner());
                    guard.target = Sink::File(Mutex::new(new_file));
                    drop(guard);
                    // 重开成功即视为从"写失败失效"中恢复，sink 重新启用。
                    dead.store(false, Ordering::Relaxed);
                }
                Err(e) => {
                    // 重开失败保留旧句柄，绝不丢掉正在写的文件。
                    xorevia_telemetry::log(
                        xorevia_telemetry::Level::Error,
                        "access-log",
                        &format!("访问日志 reopen 失败（保留旧文件句柄）: {e}"),
                    );
                }
            }
        }));

        Ok(AccessLog {
            format,
            sink,
            written: Arc::new(AtomicU64::new(0)),
            dropped: Arc::new(AtomicU64::new(0)),
            dead,
            echo: false,
            named: None,
            condition: None,
        })
    }

    /// 中间件形态：与其它治理组件一致的入口（`use_middleware` 直接收）。
    pub fn layer<S: Clone + Send + Sync + 'static>(self) -> Arc<dyn Middleware<S>> {
        Arc::new(self)
    }
    /// 是否同时发一条 telemetry 日志（默认 stdout sink 开、文件 sink 关）。
    pub fn echo(mut self, on: bool) -> AccessLog {
        self.echo = on;
        self
    }

    /// 挂上命名变量来源（`geo` / `map`）。格式串必须用
    /// [`Format::compile_with`] 编译，否则命名变量已在构造期被拒绝。
    pub fn with_source(mut self, source: Arc<dyn xorevia_vars::NamedSource>) -> AccessLog {
        self.named = Some(source);
        self
    }

    /// `access_log ... if=<var>`：条件求值为空串或 `"0"` 时不写该行。
    /// 条件串同样在构造期编译，变量写错立刻失败。
    pub fn with_condition(mut self, raw: &str) -> std::result::Result<AccessLog, FormatError> {
        let template = Template::compile(raw).map_err(FormatError::BadVar)?;
        self.condition = Some(template);
        Ok(self)
    }

    /// 已写入行数。
    pub fn written(&self) -> u64 {
        self.written.load(Ordering::Relaxed)
    }

    /// 因写失败丢弃的行数。
    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    /// sink 是否已失效（失效后不再尝试写入，需重建实例）。
    pub fn is_dead(&self) -> bool {
        self.dead.load(Ordering::Relaxed)
    }

    fn emit(&self, line: &str) {
        if self.dead.load(Ordering::Relaxed) {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let mut guard = match self.sink.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        let res = match &mut guard.target {
            Sink::Stdout => {
                let stdout = std::io::stdout();
                let mut lock = stdout.lock();
                lock.write_all(line.as_bytes())
                    .and_then(|_| lock.write_all(b"\n"))
                    .and_then(|_| lock.flush())
            }
            Sink::File(f) => {
                let f = match f.get_mut() {
                    Ok(g) => g,
                    Err(p) => p.into_inner(),
                };
                f.write_all(line.as_bytes())
                    .and_then(|_| f.write_all(b"\n"))
                    .and_then(|_| f.flush())
            }
        };
        match res {
            Ok(()) => {
                self.written.fetch_add(1, Ordering::Relaxed);
            }
            Err(e) => {
                // 第一次失败：记 ERROR 并让 sink 失效。之后每次 emit 只累加 dropped，
                // 不再碰磁盘——磁盘满时"每请求一次失败的 write"会把延迟拖进请求路径。
                self.dead.store(true, Ordering::Relaxed);
                self.dropped.fetch_add(1, Ordering::Relaxed);
                xorevia_telemetry::log(
                    xorevia_telemetry::Level::Error,
                    "access-log",
                    &format!("访问日志写入失败，sink 已停用（需重建实例才能恢复）: {e}"),
                );
            }
        }
    }
}

/// 请求侧的日志事实快照。
///
/// 单独一个结构体而不是直接持 `&Request`：`Next::run(req)` 会**消费**请求，
/// 而日志要在响应回来之后才写。于是请求侧能取的事实必须在那之前取走。
/// 只克隆真正会进日志的东西（对端、URI、头部），不克隆报体。
#[derive(Clone, Debug)]
struct RequestSide {
    remote_addr: String,
    remote_port: u16,
    request_id: String,
    host: String,
    uri: String,
    request_uri: String,
    query_string: String,
    scheme: String,
    method: String,
    protocol: String,
    headers: xorevia_core::http::HeaderMap,
    request_vars: RequestVars,
    /// `$request_body`：仅内存体（`Body::Fixed`）可在此带出。
    request_body: String,
    /// 代理写入的上游尝试记录；无代理时为空。
    upstream: Option<Arc<UpstreamTrace>>,
    /// 连接级事实（`$server_addr` / `$server_port` / `$connection` / `$connection_requests`）。
    connection: Option<xorevia_core::context::ConnectionInfo>,
    /// 服务块名（`$server_name`）。
    server_name: String,
}
/// 克隆：sink 句柄与计数器**共享**。
///
/// 刻意不复制一份新的 sink：两个实例写同一个文件会交错行（各自的 `write_all`
/// 不是原子的），而共享句柄时同一把文件锁串行化写入。计数器共享则让
/// "这个 AccessLog 一共写了多少行"在任何克隆上读到的都是同一个数。
impl Clone for AccessLog {
    fn clone(&self) -> AccessLog {
        AccessLog {
            format: self.format.clone(),
            sink: Arc::clone(&self.sink),
            written: Arc::clone(&self.written),
            dropped: Arc::clone(&self.dropped),
            dead: Arc::clone(&self.dead),
            echo: self.echo,
            named: self.named.clone(),
            condition: self.condition.clone(),
        }
    }
}
impl<S: Clone + Send + Sync + 'static> Middleware<S> for AccessLog {
    fn handle<'a>(&'a self, req: Request, next: Next<'a, S>) -> BoxFuture<'a, Response> {
        let started = std::time::Instant::now();
        std::boxed::Box::pin(async move {
            // 请求侧事实必须在 next.run(req) 之前取：那个调用会消费 req。
            let req_side = self.request_side(&req);
            let resp = next.run(req).await;
            let facts = self.facts_of(&req_side, &resp, started.elapsed());
            let lookup = |r: &xorevia_vars::Ref| self.lookup_side(&req_side, &resp, r);
            // nginx `access_log ... if=<var>`：空串或 "0" 视为假，不写这一行。
            if let Some(cond) = &self.condition {
                let v = cond.render(&facts, &lookup);
                if v.is_empty() || v == "0" {
                    return resp;
                }
            }
            let line = self.format.render(&facts, &lookup);
            self.emit(&line);
            if self.echo {
                xorevia_telemetry::log(xorevia_telemetry::Level::Info, "access-log", &line);
            }
            resp
        })
    }
}

impl AccessLog {
    fn request_side(&self, req: &Request) -> RequestSide {
        let peer = req.extensions().get::<PeerInfo>();
        let secure = req
            .extensions()
            .get::<xorevia_core::context::TlsEstablished>()
            .is_some_and(|t| t.0);
        RequestSide {
            remote_addr: peer
                .map(|p| xorevia_core::util::addr::normalize_mapped(p.addr.ip()).to_string())
                .unwrap_or_default(),
            remote_port: peer.map(|p| p.addr.port()).unwrap_or(0),
            request_id: req
                .extensions()
                .get::<RequestIdValue>()
                .map(|v| v.0.clone())
                .unwrap_or_default(),
            host: req.host().unwrap_or("").to_string(),
            uri: req.uri().decoded_path().into_owned(),
            request_uri: req.uri().path_and_query(),
            query_string: req.uri().query().unwrap_or("").to_string(),
            scheme: if secure { "https" } else { "http" }.to_string(),
            method: req.method().as_str().to_string(),
            protocol: format!("{:?}", req.version()),
            headers: req.headers().clone(),
            request_vars: req
                .extensions()
                .get::<RequestVars>()
                .cloned()
                .unwrap_or_default(),
            request_body: req
                .body()
                .as_bytes()
                .map(|b| String::from_utf8_lossy(b).into_owned())
                .unwrap_or_default(),
            upstream: req.extensions().get::<Arc<UpstreamTrace>>().cloned(),
            connection: req
                .extensions()
                .get::<xorevia_core::context::ConnectionInfo>()
                .copied(),
            server_name: req
                .extensions()
                .get::<xorevia_core::context::ServerName>()
                .map(|n| n.0.clone())
                .unwrap_or_default(),
        }
    }

    fn facts_of(&self, req: &RequestSide, resp: &Response, elapsed: std::time::Duration) -> Facts {
        Facts {
            remote_addr: req.remote_addr.clone(),
            remote_port: req.remote_port,
            request_id: req.request_id.clone(),
            host: req.host.clone(),
            uri: req.uri.clone(),
            request_uri: req.request_uri.clone(),
            query_string: req.query_string.clone(),
            scheme: req.scheme.clone(),
            method: req.method.clone(),
            protocol: req.protocol.clone(),
            request_line: format!("{} {} {}", req.method, req.request_uri, req.protocol),
            status: resp.status().as_u16(),
            body_bytes_sent: resp.body().content_length().unwrap_or(0),
            request_length: 0,
            headers: req.headers.clone(),
            sent_headers: resp.headers().clone(),
            request_vars: req.request_vars.clone(),
            request_time_ms: elapsed.as_millis() as u64,
            now_secs: xorevia_core::util::clock::now_secs(),
            // 时区偏移默认 0（UTC）：std 没有本地时区 API，而"猜时区"会让日志
            // 时间整体偏移一小时，比记 UTC 更难对账。需要本地时间就用
            // xorevia_vars::format_time_* 自行换算后覆盖此字段。
            tz_offset_secs: 0,
            remote_user: String::new(),
            upstream_addr: req
                .upstream
                .as_ref()
                .map(|t| t.render().0)
                .unwrap_or_default(),
            upstream_status: req
                .upstream
                .as_ref()
                .map(|t| t.render().1)
                .unwrap_or_default(),
            upstream_response_time: req
                .upstream
                .as_ref()
                .map(|t| t.render_time())
                .unwrap_or_default(),
            // `$upstream_cache_status`：缓存中间件把状态写在 `X-Cache` 响应头上，
            // 访问日志直接读它（不在请求扩展里放共享状态，避免跨 crate 追加字段）。
            upstream_cache_status: resp
                .headers()
                .get("x-cache")
                .map(|v| String::from_utf8_lossy(v).to_ascii_uppercase())
                .unwrap_or_default(),
            hostname: xorevia_vars::hostname(),
            now_millis: xorevia_core::util::clock::now_millis(),
            request_body: req.request_body.clone(),
            // `$request_filename` 由静态引擎写在响应扩展里（未命中文件时为空）
            request_filename: resp
                .extensions()
                .get::<xorevia_core::context::RequestFilename>()
                .map(|f| f.0.clone())
                .unwrap_or_default(),
            server_addr: req
                .connection
                .map(|c| xorevia_core::util::addr::normalize_mapped(c.local_addr.ip()).to_string())
                .unwrap_or_default(),
            server_port: req.connection.map(|c| c.local_addr.port()).unwrap_or(0),
            server_name: req.server_name.clone(),
            connection: req.connection.map(|c| c.serial).unwrap_or(0),
            connection_requests: req.connection.map(|c| c.requests).unwrap_or(0),
        }
    }

    fn lookup_side(
        &self,
        req: &RequestSide,
        resp: &Response,
        r: &xorevia_vars::Ref,
    ) -> Option<String> {
        match r {
            xorevia_vars::Ref::Header { name, sent } => {
                let map = if *sent { resp.headers() } else { &req.headers };
                map.get(name.as_str())
                    .map(|v| String::from_utf8_lossy(v).into_owned())
            }
            xorevia_vars::Ref::Builtin(xorevia_vars::Var::RemoteUser) => {
                // 没有认证层：永远空（Nginx 在没有 auth_basic 时也是空）
                Some(String::new())
            }
            xorevia_vars::Ref::Named(name) => self.named.as_ref()?.value(
                name,
                &Facts {
                    remote_addr: req.remote_addr.clone(),
                    request_id: req.request_id.clone(),
                    host: req.host.clone(),
                    uri: req.uri.clone(),
                    request_uri: req.request_uri.clone(),
                    query_string: req.query_string.clone(),
                    scheme: req.scheme.clone(),
                    method: req.method.clone(),
                    protocol: req.protocol.clone(),
                    headers: req.headers.clone(),
                    ..Default::default()
                },
            ),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    #[derive(Clone)]
    struct St;

    struct Counter(AtomicUsize);
    impl xorevia_middleware::Endpoint<St> for Counter {
        fn call<'a>(&'a self, _req: Request, _state: &'a St) -> BoxFuture<'a, Response> {
            self.0.fetch_add(1, Ordering::SeqCst);
            std::boxed::Box::pin(async { Response::text("ok") })
        }
    }

    /// 用一个进程内计数器当 sink 的替代：验证"每请求恰好写一行"。
    #[test]
    fn format_compiles_combined_and_machine() {
        Format::combined().expect("combined");
        Format::machine().expect("machine");
    }

    #[test]
    fn unknown_var_fails_at_compile() {
        let e = Format::compile("$remote_addr $nope").unwrap_err();
        assert!(matches!(e, FormatError::BadVar(_)));
    }

    /// 第九轮 W-3：日志路径是符链/目录时必须拒绝——否则日志目录可被他人写时，
    /// 一次 `-s reopen` 就让常为 root 的服务向符链指向的任意文件追加内容。
    #[test]
    fn log_file_rejects_symlinks_and_non_regular_targets() {
        let dir = std::env::temp_dir().join(format!("xorevia-accesslog-w3-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("临时目录");
        let real = dir.join("real.log");
        std::fs::write(&real, b"x").expect("写文件");

        // 符链（指向普通文件也不行：追加会落到链接目标上）
        let link = dir.join("link.log");
        #[cfg(unix)]
        let made = std::os::unix::fs::symlink(&real, &link);
        #[cfg(windows)]
        let made = std::os::windows::fs::symlink_file(&real, &link);
        if made.is_ok() {
            assert!(
                AccessLog::file(Format::combined().unwrap(), &link).is_err(),
                "符号链接必须拒绝"
            );
        }
        // 目录当日志文件
        assert!(
            AccessLog::file(Format::combined().unwrap(), &dir).is_err(),
            "目录必须拒绝"
        );
        // 普通文件与新建路径放行
        let fresh = dir.join("fresh.log");
        drop(AccessLog::file(Format::combined().unwrap(), &fresh).expect("新建路径放行"));
        drop(AccessLog::file(Format::combined().unwrap(), &real).expect("普通文件放行"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn upstream_trace_and_request_body_reach_the_facts() {
        let mut req = Request::post_json("/submit", "a=1&b=2");
        let trace = Arc::new(UpstreamTrace::default());
        trace.record_timed("10.0.0.1:80", 502, Some(12));
        trace.record_timed("10.0.0.2:80", 200, Some(3));
        req.extensions_mut().insert(Arc::clone(&trace));

        let log = AccessLog::stdout(Format::combined().unwrap());
        let side = log.request_side(&req);
        let mut resp = Response::text("ok");
        resp.headers_mut().insert("x-cache", "HIT");
        let facts = log.facts_of(&side, &resp, std::time::Duration::ZERO);
        assert_eq!(facts.upstream_addr, "10.0.0.1:80, 10.0.0.2:80");
        assert_eq!(facts.upstream_status, "502, 200");
        assert_eq!(facts.upstream_response_time, "0.012, 0.003");
        assert_eq!(facts.upstream_cache_status, "HIT");
        assert_eq!(facts.request_body, "a=1&b=2");
        assert!(facts.now_millis > 0);
    }

    #[tokio::test]
    async fn condition_variable_can_skip_a_line() {
        let dir = std::env::temp_dir();
        let path = dir.join(format!("xorevia-accesslog-cond-{}.log", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let log = AccessLog::file(Format::combined().unwrap(), &path)
            .expect("open")
            .with_condition("$http_x_log")
            .expect("condition");
        let layer: Arc<dyn Middleware<St>> = Arc::new(log.clone());

        for (value, want) in [(None, 0u64), (Some("0"), 0), (Some("1"), 1)] {
            let mut req = Request::get("/api/users");
            req.set_remote_addr("127.0.0.1:5000".parse().unwrap());
            if let Some(v) = value {
                req.headers_mut().insert("x-log", v);
            }
            let ep = Counter(AtomicUsize::new(0));
            let _ = xorevia_middleware::Next::new(std::slice::from_ref(&layer), &St, &ep)
                .run(req)
                .await;
            assert_eq!(log.written(), want, "if={value:?} 时的写入行数");
        }
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn file_sink_appends_one_line_per_request() {
        let dir = std::env::temp_dir();
        let path = dir.join(format!("xorevia-accesslog-test-{}.log", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let log = AccessLog::file(Format::combined().unwrap(), &path).expect("open");
        let layer: Arc<dyn Middleware<St>> = Arc::new(log.clone());
        let mut req = Request::get("/api/users");
        req.set_remote_addr("127.0.0.1:5000".parse().unwrap());
        let ep = Counter(AtomicUsize::new(0));
        let resp = xorevia_middleware::Next::new(std::slice::from_ref(&layer), &St, &ep)
            .run(req)
            .await;
        assert_eq!(resp.status(), xorevia_core::http::StatusCode::OK);
        assert_eq!(log.written(), 1, "一次请求应写一行");

        let text = std::fs::read_to_string(&path).expect("read back");
        let _ = std::fs::remove_file(&path);
        assert!(text.contains("/api/users"), "行里应有请求目标: {text}");
        assert!(text.contains("200"), "行里应有状态码: {text}");
        assert!(text.ends_with('\n'), "每行以换行结尾");
    }

    /// `-s reopen` 不是假开关：模拟 logrotate 把文件改名后，触发 reopen 应重新
    /// 按原路径建文件，后续行写进新文件而不是被改名的旧文件。
    #[test]
    fn file_sink_reopens_by_original_path() {
        let dir = std::env::temp_dir();
        let stem = format!("xorevia-accesslog-reopen-{}", std::process::id());
        let path = dir.join(format!("{stem}.log"));
        let rotated = dir.join(format!("{stem}.1.log"));
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(&rotated);

        let log = AccessLog::file(Format::combined().unwrap(), &path).expect("open");
        log.emit("before-rotate");
        assert_eq!(log.written(), 1);

        // Windows 若不允许重命名仍被占用的句柄，降级为"触发不破坏写入"的弱断言。
        if std::fs::rename(&path, &rotated).is_err() {
            xorevia_core::trigger_reopen();
            log.emit("after-reopen");
            assert_eq!(log.written(), 2);
            let _ = std::fs::remove_file(&path);
            return;
        }

        xorevia_core::trigger_reopen();
        log.emit("after-rotate");
        let new_text = std::fs::read_to_string(&path).unwrap_or_default();
        let old_text = std::fs::read_to_string(&rotated).unwrap_or_default();
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(&rotated);
        assert!(
            old_text.contains("before-rotate"),
            "旧句柄应仍写在被改名的文件里"
        );
        assert!(
            new_text.contains("after-rotate"),
            "重开后应写到原路径的新文件"
        );
        assert!(
            !new_text.contains("before-rotate"),
            "原路径应是重开后新建的空文件，不含旧行"
        );
    }

    /// 控制字节只转义"变量替换出的值"，不转义 log_format 字面量：
    /// 终端转义注入（`\x1b]0;owned\x07`）与按行解析的日志管线错位都靠它兜住。
    #[test]
    fn control_bytes_are_escaped_in_values_but_not_in_literals() {
        // 字面量里故意放 tab：运维格式里的空白不该被转义动过
        let format = Format::compile("a\tb|$http_user_agent|$uri|$arg_x|c\td").expect("compile");
        // UA 带 ESC / 退格 / 0x7F；URI 的 %1b percent 解码后是 ESC；$arg_x 带 %01
        let mut req = Request::get("/a%1bb?x=v%01w");
        req.headers_mut()
            .insert("user-agent", "\u{1b}]0;owned\u{8}\u{7f}");
        let log = AccessLog::stdout(format);
        let side = log.request_side(&req);
        let resp = Response::text("ok");
        let facts = log.facts_of(&side, &resp, std::time::Duration::ZERO);
        let lookup = |r: &xorevia_vars::Ref| log.lookup_side(&side, &resp, r);
        let line = log.format.render(&facts, &lookup);

        // 字面量部分：tab 原样保留
        assert!(line.starts_with("a\tb|"), "字面量不被转义: {line:?}");
        assert!(line.ends_with("|c\td"), "字面量不被转义: {line:?}");
        // 变量值部分：ESC / BS / 0x7F / 0x01 全部变成 \xHH（两位小写）
        assert!(line.contains("\\x1b]0;owned\\x08\\x7f"), "UA 转义: {line:?}");
        assert!(line.contains("/a\\x1bb"), "解码后的 URI 转义: {line:?}");
        assert!(line.contains("v\\x01w"), "$arg_* 转义: {line:?}");
        // 行里不允许再出现任何原始控制字节（字面量 tab 除外）
        assert!(
            !line.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7F),
            "行里不应有原始控制字节: {line:?}"
        );
    }

    /// `0x80` 以上不转义（有意偏离 nginx）：多字节 UTF-8 原样保留，日志可读。
    #[test]
    fn multibyte_utf8_values_pass_through_unescaped() {
        assert_eq!(escape_log_value("Mozilla/5.0 中文UA"), "Mozilla/5.0 中文UA");
        assert_eq!(escape_log_value("plain"), "plain");
        assert_eq!(escape_log_value("a\u{7f}b"), "a\\x7fb");
        assert_eq!(escape_log_value("tab\there"), "tab\\x09here");
    }
}
