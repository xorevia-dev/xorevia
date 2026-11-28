//! 邮件会话日志：变量模板 + 同步落盘。
//!
//! nginx mail 模块自身没有 `access_log` 模块（只有 error_log），运维想按会话
//! 统计时通常借助 `log_format` 里的 mail 变量。本 crate 提供一个最小但有明确
//! 变量集的会话日志，变量命名贴近 nginx mail core 的 `$mail_*` 风格：
//!
//! | 变量 | 含义 |
//! |------|------|
//! | `$mail_client_addr` / `$mail_client_port` | 客户端地址 / 端口 |
//! | `$mail_server_addr` / `$mail_server_port` | 本端监听地址 / 端口 |
//! | `$mail_protocol` | `pop3` / `imap` / `smtp` |
//! | `$mail_starttls` | 会话结束时是否已处于 TLS（`on` / `off`） |
//! | `$mail_auth_user` | 认证通过的用户名，未通过为 `-` |
//! | `$mail_upstream_addr` | 上游 `host:port`，未建连为 `-` |
//! | `$mail_status` | 会话终态（见 [`crate::session::SessionEnd::status`]） |
//! | `$mail_session_time` | 会话时长（秒，3 位小数） |
//! | `$mail_client_bytes_in` / `$mail_client_bytes_out` | 客户端方向收 / 发字节 |
//! | `$mail_upstream_bytes_in` / `$mail_upstream_bytes_out` | 上游方向收 / 发字节 |
//! | `$time_iso8601` | UTC ISO8601（复用 `xorevia-core` 的时间分解，不猜本地时区） |
//!
//! 时间字段与 `xorevia-accesslog` 保持同一取舍：只用 UTC，避免"猜时区导致整体偏移"。
//!
//! 写失败策略与 `xorevia-accesslog` 一致：第一次失败记 ERROR 并**停用该 sink**，
//! 不在每个会话上重复尝试失败的 IO。

use std::fmt;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use xorevia_core::error::AppError;
use xorevia_core::util::clock;

/// 会话结束时交给日志的事实集合。
#[derive(Clone, Debug)]
pub struct MailSessionRecord {
    pub protocol: &'static str,
    pub client: std::net::SocketAddr,
    pub server: std::net::SocketAddr,
    pub starttls: bool,
    pub upstream: Option<std::net::SocketAddr>,
    pub auth_user: Option<String>,
    pub status: &'static str,
    pub duration: Duration,
    pub client_bytes_in: u64,
    pub client_bytes_out: u64,
    pub upstream_bytes_in: u64,
    pub upstream_bytes_out: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Var {
    ClientAddr,
    ClientPort,
    ServerAddr,
    ServerPort,
    Protocol,
    Starttls,
    AuthUser,
    UpstreamAddr,
    Status,
    SessionTime,
    ClientBytesIn,
    ClientBytesOut,
    UpstreamBytesIn,
    UpstreamBytesOut,
    TimeIso8601,
}

#[derive(Clone, Debug)]
enum Segment {
    Literal(String),
    Var(Var),
}

/// 模板编译结果。
#[derive(Clone, Debug)]
pub struct MailLogFormat {
    segments: Vec<Segment>,
    raw: String,
}

impl MailLogFormat {
    /// nginx mail 风格的默认模板。
    pub fn nginx_mail() -> Result<Self, AppError> {
        Self::compile(
            r#"$mail_client_addr:$mail_client_port [$time_iso8601] $mail_protocol starttls=$mail_starttls status=$mail_status user=$mail_auth_user upstream=$mail_upstream_addr time=$mail_session_time client=$mail_client_bytes_in/$mail_client_bytes_out upstream_bytes=$mail_upstream_bytes_in/$mail_upstream_bytes_out"#,
        )
    }

    /// 编译模板；未知变量在构造期报错（不做"运行时打印空串"的静默兜底）。
    pub fn compile(template: &str) -> Result<Self, AppError> {
        let mut segments = Vec::new();
        let mut literal = String::new();
        let mut chars = template.chars().peekable();

        while let Some(ch) = chars.next() {
            if ch != '$' {
                literal.push(ch);
                continue;
            }
            if chars.peek() == Some(&'$') {
                chars.next();
                literal.push('$');
                continue;
            }
            let mut name = String::new();
            while let Some(&c) = chars.peek() {
                if c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' {
                    name.push(c);
                    chars.next();
                } else {
                    break;
                }
            }
            if name.is_empty() {
                return Err(AppError::Internal(
                    "mail 日志模板里出现孤立的 `$`；字面 `$` 请写 `$$`".into(),
                ));
            }
            let var = match name.as_str() {
                "mail_client_addr" => Var::ClientAddr,
                "mail_client_port" => Var::ClientPort,
                "mail_server_addr" => Var::ServerAddr,
                "mail_server_port" => Var::ServerPort,
                "mail_protocol" => Var::Protocol,
                "mail_starttls" => Var::Starttls,
                "mail_auth_user" => Var::AuthUser,
                "mail_upstream_addr" => Var::UpstreamAddr,
                "mail_status" => Var::Status,
                "mail_session_time" => Var::SessionTime,
                "mail_client_bytes_in" => Var::ClientBytesIn,
                "mail_client_bytes_out" => Var::ClientBytesOut,
                "mail_upstream_bytes_in" => Var::UpstreamBytesIn,
                "mail_upstream_bytes_out" => Var::UpstreamBytesOut,
                "time_iso8601" => Var::TimeIso8601,
                _ => {
                    return Err(AppError::Internal(format!(
                        "mail 日志模板里未知变量 `${name}`"
                    )));
                }
            };
            if !literal.is_empty() {
                segments.push(Segment::Literal(std::mem::take(&mut literal)));
            }
            segments.push(Segment::Var(var));
        }
        if !literal.is_empty() {
            segments.push(Segment::Literal(literal));
        }

        Ok(MailLogFormat {
            segments,
            raw: template.to_string(),
        })
    }

    pub fn render(&self, rec: &MailSessionRecord) -> String {
        let mut out = String::with_capacity(self.raw.len() + 64);
        for segment in &self.segments {
            match segment {
                Segment::Literal(text) => out.push_str(text),
                Segment::Var(var) => out.push_str(&render_var(var, rec)),
            }
        }
        out
    }
}

fn render_var(var: &Var, rec: &MailSessionRecord) -> String {
    match var {
        Var::ClientAddr => rec.client.ip().to_string(),
        Var::ClientPort => rec.client.port().to_string(),
        Var::ServerAddr => rec.server.ip().to_string(),
        Var::ServerPort => rec.server.port().to_string(),
        Var::Protocol => rec.protocol.to_string(),
        Var::Starttls => if rec.starttls { "on" } else { "off" }.to_string(),
        Var::AuthUser => rec
            .auth_user
            .as_deref()
            .map(sanitize_field)
            .unwrap_or_else(|| "-".into()),
        Var::UpstreamAddr => rec
            .upstream
            .map(|a| format!("{}:{}", a.ip(), a.port()))
            .unwrap_or_else(|| "-".into()),
        Var::Status => rec.status.to_string(),
        Var::SessionTime => format!("{:.3}", rec.duration.as_secs_f64()),
        Var::ClientBytesIn => rec.client_bytes_in.to_string(),
        Var::ClientBytesOut => rec.client_bytes_out.to_string(),
        Var::UpstreamBytesIn => rec.upstream_bytes_in.to_string(),
        Var::UpstreamBytesOut => rec.upstream_bytes_out.to_string(),
        Var::TimeIso8601 => time_iso8601(),
    }
}

/// 会话字段来自网络，控制字符会破坏"一行一会话"的日志格式，这里统一替换。
fn sanitize_field(value: &str) -> String {
    if value.is_empty() {
        return "-".to_string();
    }
    value
        .chars()
        .map(|c| if c.is_control() { '_' } else { c })
        .collect()
}

fn time_iso8601() -> String {
    let (year, month, day, hour, minute, second, _wday) = clock::breakdown(clock::now_secs());
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// 日志落点。
#[derive(Clone, Debug)]
pub enum MailLogSink {
    Stdout,
    /// append 打开；构造期打不开直接报错，避免"以为在记日志其实没记"
    File(PathBuf),
}

impl MailLogSink {
    pub fn file(path: impl AsRef<Path>) -> Self {
        MailLogSink::File(path.as_ref().to_path_buf())
    }
}

/// 会话日志实例，可被所有连接共享（内部 `Arc`）。
pub struct MailLog {
    format: MailLogFormat,
    writer: Mutex<Option<Box<dyn Write + Send>>>,
    disabled: AtomicBool,
    dropped: AtomicU64,
}

impl fmt::Debug for MailLog {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MailLog")
            .field("format", &self.format.raw)
            .field("disabled", &self.disabled.load(Ordering::Relaxed))
            .finish()
    }
}

impl MailLog {
    pub fn new(format: MailLogFormat, sink: MailLogSink) -> Result<Self, AppError> {
        let writer: Box<dyn Write + Send> = match sink {
            MailLogSink::Stdout => Box::new(std::io::stdout()),
            MailLogSink::File(path) => {
                let file = OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(&path)
                    .map_err(|e| {
                        AppError::Internal(format!("打开 mail 日志 {} 失败: {e}", path.display()))
                    })?;
                Box::new(file)
            }
        };
        Ok(MailLog {
            format,
            writer: Mutex::new(Some(writer)),
            disabled: AtomicBool::new(false),
            dropped: AtomicU64::new(0),
        })
    }

    pub fn stdout(format: MailLogFormat) -> Result<Self, AppError> {
        Self::new(format, MailLogSink::Stdout)
    }

    pub fn write(&self, rec: &MailSessionRecord) {
        if self.disabled.load(Ordering::Relaxed) {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let mut line = self.format.render(rec);
        line.push('\n');

        let mut guard = self.writer.lock().unwrap_or_else(|e| e.into_inner());
        let Some(writer) = guard.as_mut() else {
            return;
        };
        if let Err(e) = writer.write_all(line.as_bytes()) {
            // 第一次失败即停用，并记一条 ERROR（不把失败 IO 拖进每个会话）
            self.disabled.store(true, Ordering::Relaxed);
            *guard = None;
            xorevia_telemetry::error(
                "mail-log",
                &format!("mail 日志写入失败，已停用该 sink: {e}"),
            );
        }
    }

    pub fn is_disabled(&self) -> bool {
        self.disabled.load(Ordering::Relaxed)
    }

    /// 停用后未写入的会话数（用于自检）。
    pub fn dropped_lines(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record() -> MailSessionRecord {
        MailSessionRecord {
            protocol: "smtp",
            client: "10.0.0.2:5555".parse().unwrap(),
            server: "127.0.0.1:25".parse().unwrap(),
            starttls: true,
            upstream: Some("10.0.0.9:2525".parse().unwrap()),
            auth_user: Some("alice".into()),
            status: "ok",
            duration: Duration::from_millis(1234),
            client_bytes_in: 40,
            client_bytes_out: 120,
            upstream_bytes_in: 80,
            upstream_bytes_out: 30,
        }
    }

    #[test]
    fn renders_known_vars() {
        let f = MailLogFormat::compile(
            "$mail_protocol $mail_client_addr:$mail_client_port $mail_status $mail_auth_user $mail_upstream_addr $mail_session_time",
        )
        .unwrap();
        assert_eq!(
            f.render(&record()),
            "smtp 10.0.0.2:5555 ok alice 10.0.0.9:2525 1.234"
        );
    }

    #[test]
    fn rejects_unknown_var() {
        assert!(MailLogFormat::compile("$nope").is_err());
        assert!(MailLogFormat::compile("$").is_err());
    }

    #[test]
    fn double_dollar_is_literal() {
        let f = MailLogFormat::compile("price:$$ $mail_status").unwrap();
        assert_eq!(f.render(&record()), "price:$ ok");
    }

    #[test]
    fn absent_values_use_dash() {
        let mut rec = record();
        rec.auth_user = None;
        rec.upstream = None;
        let f = MailLogFormat::compile("$mail_auth_user $mail_upstream_addr").unwrap();
        assert_eq!(f.render(&rec), "- -");
    }
}
