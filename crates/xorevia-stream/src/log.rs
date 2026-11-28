//! stream 访问日志：`log_format` 的代码化版本 + 变量表。
//!
//! 只实现 stream 语义需要的变量（`$remote_addr`、`$status`、`$bytes_sent`、
//! `$session_time`、`$ssl_preread_*` …），未知变量在**编译期**报错 —— 与
//! `xorevia-vars::Template` 的严格口径一致，避免日志里出现字面 `$unknown`。
//!
//! 时间格式化复用 `xorevia-vars`（`$time_local` / `$time_iso8601`），不另写日期库。

use std::fs::File;
use std::io::Write;
use std::path::Path;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use xorevia_core::error::{AppError, Result};
use xorevia_vars::{format_time_iso8601, format_time_local, sanitize};

/// stream 日志事实（一次会话结束时的快照）。
#[derive(Clone, Debug)]
pub struct StreamLogFacts {
    pub remote_addr: String,
    pub remote_port: u16,
    pub server_addr: String,
    pub server_port: u16,
    /// `TCP` / `UDP`
    pub protocol: &'static str,
    /// nginx stream `$status`：200/400/403/500/502/503
    pub status: u16,
    pub bytes_sent: u64,
    pub bytes_received: u64,
    pub session_time_ms: u64,
    pub upstream_addr: String,
    pub ssl_preread_server_name: String,
    pub ssl_preread_protocol: String,
    pub ssl_preread_alpn_protocols: String,
    pub ssl_server_name: String,
    pub ssl_protocol: String,
    pub now_secs: i64,
    pub now_millis: u32,
    pub tz_offset_secs: i32,
    pub connection: u64,
    pub connection_requests: u64,
}

impl Default for StreamLogFacts {
    fn default() -> StreamLogFacts {
        let (now_secs, now_millis) = now_parts();
        StreamLogFacts {
            remote_addr: String::new(),
            remote_port: 0,
            server_addr: String::new(),
            server_port: 0,
            protocol: "TCP",
            status: 200,
            bytes_sent: 0,
            bytes_received: 0,
            session_time_ms: 0,
            upstream_addr: String::new(),
            ssl_preread_server_name: String::new(),
            ssl_preread_protocol: String::new(),
            ssl_preread_alpn_protocols: String::new(),
            ssl_server_name: String::new(),
            ssl_protocol: String::new(),
            now_secs,
            now_millis,
            tz_offset_secs: 0,
            connection: 0,
            connection_requests: 0,
        }
    }
}

fn now_parts() -> (i64, u32) {
    match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
        Ok(d) => (d.as_secs() as i64, d.subsec_millis()),
        Err(_) => (0, 0),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Var {
    RemoteAddr,
    RemotePort,
    ServerAddr,
    ServerPort,
    Protocol,
    Status,
    BytesSent,
    BytesReceived,
    SessionTime,
    UpstreamAddr,
    SslPrereadServerName,
    SslPrereadProtocol,
    SslPrereadAlpnProtocols,
    SslServerName,
    SslProtocol,
    TimeLocal,
    TimeIso8601,
    Msec,
    Connection,
    ConnectionRequests,
}

impl Var {
    fn parse(name: &str) -> Option<Var> {
        Some(match name {
            "remote_addr" => Var::RemoteAddr,
            "remote_port" => Var::RemotePort,
            "server_addr" => Var::ServerAddr,
            "server_port" => Var::ServerPort,
            "protocol" => Var::Protocol,
            "status" => Var::Status,
            "bytes_sent" => Var::BytesSent,
            "bytes_received" => Var::BytesReceived,
            "session_time" => Var::SessionTime,
            "upstream_addr" => Var::UpstreamAddr,
            "ssl_preread_server_name" => Var::SslPrereadServerName,
            "ssl_preread_protocol" => Var::SslPrereadProtocol,
            "ssl_preread_alpn_protocols" => Var::SslPrereadAlpnProtocols,
            "ssl_server_name" => Var::SslServerName,
            "ssl_protocol" => Var::SslProtocol,
            "time_local" => Var::TimeLocal,
            "time_iso8601" => Var::TimeIso8601,
            "msec" => Var::Msec,
            "connection" => Var::Connection,
            "connection_requests" => Var::ConnectionRequests,
            _ => return None,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Piece {
    Literal(String),
    Var(Var),
}

/// 编译后的日志格式。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StreamLogFormat {
    pieces: Vec<Piece>,
}

impl StreamLogFormat {
    /// 编译 `log_format` 字符串；未知变量立即报错。
    pub fn compile(raw: &str) -> Result<StreamLogFormat> {
        let bytes = raw.as_bytes();
        let mut pieces = Vec::new();
        let mut literal = String::with_capacity(raw.len());
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] != b'$' {
                // 按字节推进，但整段切片拷贝，避免把 UTF-8 多字节拆坏
                let start = i;
                while i < bytes.len() && bytes[i] != b'$' {
                    i += 1;
                }
                literal.push_str(&raw[start..i]);
                continue;
            }
            i += 1;
            if i < bytes.len() && bytes[i] == b'$' {
                literal.push('$');
                i += 1;
                continue;
            }
            let (name, next) = if i < bytes.len() && bytes[i] == b'{' {
                let close = raw[i + 1..]
                    .find('}')
                    .ok_or_else(|| AppError::Internal("log_format 缺少 '}'".into()))?;
                (&raw[i + 1..i + 1 + close], i + 1 + close + 1)
            } else {
                let start = i;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                (&raw[start..i], i)
            };
            match Var::parse(name) {
                Some(var) => {
                    if !literal.is_empty() {
                        pieces.push(Piece::Literal(std::mem::take(&mut literal)));
                    }
                    pieces.push(Piece::Var(var));
                }
                None => {
                    return Err(AppError::Internal(format!(
                        "log_format 中的变量 ${name} 不是 stream 变量"
                    )));
                }
            }
            i = next;
        }
        if !literal.is_empty() {
            pieces.push(Piece::Literal(literal));
        }
        Ok(StreamLogFormat { pieces })
    }

    /// nginx 默认 combined 的 stream 等价预设。
    pub fn combined() -> StreamLogFormat {
        StreamLogFormat::compile(
            "$remote_addr [$time_local] $protocol $status $bytes_sent $bytes_received \
             $session_time \"$ssl_preread_server_name\" \"$upstream_addr\"",
        )
        .expect("内置格式必须可编译")
    }

    pub fn render(&self, facts: &StreamLogFacts) -> String {
        let mut out = String::with_capacity(64);
        for piece in &self.pieces {
            match piece {
                Piece::Literal(s) => out.push_str(s),
                Piece::Var(v) => out.push_str(&render_var(*v, facts)),
            }
        }
        out
    }

    pub fn has_vars(&self) -> bool {
        !self.pieces.is_empty()
    }
}

fn render_var(var: Var, facts: &StreamLogFacts) -> String {
    match var {
        Var::RemoteAddr => sanitize(&facts.remote_addr),
        Var::RemotePort => facts.remote_port.to_string(),
        Var::ServerAddr => sanitize(&facts.server_addr),
        Var::ServerPort => facts.server_port.to_string(),
        Var::Protocol => facts.protocol.to_string(),
        Var::Status => facts.status.to_string(),
        Var::BytesSent => facts.bytes_sent.to_string(),
        Var::BytesReceived => facts.bytes_received.to_string(),
        Var::SessionTime => format!("{:.3}", facts.session_time_ms as f64 / 1000.0),
        Var::UpstreamAddr => sanitize(&facts.upstream_addr),
        Var::SslPrereadServerName => sanitize(&facts.ssl_preread_server_name),
        Var::SslPrereadProtocol => sanitize(&facts.ssl_preread_protocol),
        Var::SslPrereadAlpnProtocols => sanitize(&facts.ssl_preread_alpn_protocols),
        Var::SslServerName => sanitize(&facts.ssl_server_name),
        Var::SslProtocol => sanitize(&facts.ssl_protocol),
        Var::TimeLocal => format_time_local(facts.now_secs, facts.tz_offset_secs),
        Var::TimeIso8601 => format_time_iso8601(facts.now_secs, facts.tz_offset_secs),
        Var::Msec => format!("{}.{:03}", facts.now_secs, facts.now_millis),
        Var::Connection => facts.connection.to_string(),
        Var::ConnectionRequests => facts.connection_requests.to_string(),
    }
}

enum SinkKind {
    Stdout,
    File(File),
}

struct SinkState {
    kind: SinkKind,
    failed: bool,
}

/// 访问日志出口（构建期打开文件；写失败后熔断，不 panic）。
pub struct StreamLog {
    format: StreamLogFormat,
    sink: Mutex<SinkState>,
    written: AtomicU64,
    errors: AtomicU64,
}

impl StreamLog {
    pub fn stdout(format: StreamLogFormat) -> StreamLog {
        StreamLog {
            format,
            sink: Mutex::new(SinkState {
                kind: SinkKind::Stdout,
                failed: false,
            }),
            written: AtomicU64::new(0),
            errors: AtomicU64::new(0),
        }
    }

    pub fn file(path: impl AsRef<Path>, format: StreamLogFormat) -> Result<StreamLog> {
        let file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path.as_ref())
            .map_err(|e| AppError::Internal(format!("打开 stream 日志文件失败: {e}")))?;
        Ok(StreamLog {
            format,
            sink: Mutex::new(SinkState {
                kind: SinkKind::File(file),
                failed: false,
            }),
            written: AtomicU64::new(0),
            errors: AtomicU64::new(0),
        })
    }

    pub fn write(&self, facts: &StreamLogFacts) {
        let line = self.format.render(facts);
        let mut sink = self
            .sink
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if sink.failed {
            self.errors.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let result = match &mut sink.kind {
            SinkKind::Stdout => {
                let mut out = std::io::stdout().lock();
                out.write_all(line.as_bytes())
                    .and_then(|_| out.write_all(b"\n"))
            }
            SinkKind::File(file) => {
                let mut buf = Vec::with_capacity(line.len() + 1);
                buf.extend_from_slice(line.as_bytes());
                buf.push(b'\n');
                file.write_all(&buf)
            }
        };
        match result {
            Ok(()) => {
                self.written.fetch_add(1, Ordering::Relaxed);
            }
            Err(_) => {
                sink.failed = true;
                self.errors.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    pub fn written(&self) -> u64 {
        self.written.load(Ordering::Relaxed)
    }

    pub fn errors(&self) -> u64 {
        self.errors.load(Ordering::Relaxed)
    }

    pub fn format(&self) -> &StreamLogFormat {
        &self.format
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    fn facts() -> StreamLogFacts {
        StreamLogFacts {
            remote_addr: "203.0.113.7".into(),
            remote_port: 51234,
            server_addr: "10.0.0.1".into(),
            server_port: 443,
            protocol: "TCP",
            status: 200,
            bytes_sent: 42,
            bytes_received: 17,
            session_time_ms: 1250,
            upstream_addr: "10.0.0.2:8443".into(),
            ssl_preread_server_name: "api.example.com".into(),
            ssl_preread_protocol: "TLSv1.3".into(),
            ssl_preread_alpn_protocols: "h2,http/1.1".into(),
            ssl_server_name: "api.example.com".into(),
            ssl_protocol: "TLSv1.3".into(),
            now_secs: 1_700_000_000,
            now_millis: 123,
            tz_offset_secs: 0,
            connection: 7,
            connection_requests: 3,
        }
    }

    #[test]
    fn renders_all_documented_variables() {
        let fmt = StreamLogFormat::compile(
            "$remote_addr:$remote_port $server_addr:$server_port $protocol $status \
             $bytes_sent $bytes_received $session_time $upstream_addr \
             $ssl_preread_server_name $ssl_preread_protocol $ssl_preread_alpn_protocols \
             $ssl_server_name $ssl_protocol $connection $connection_requests",
        )
        .unwrap();
        let line = fmt.render(&facts());
        assert!(line.contains("203.0.113.7:51234 10.0.0.1:443 TCP 200 42 17 1.250 10.0.0.2:8443"));
        assert!(line.contains("api.example.com TLSv1.3 h2,http/1.1"));
    }

    #[test]
    fn braced_variables_work() {
        let fmt = StreamLogFormat::compile("${remote_addr}-${status}").unwrap();
        assert_eq!(fmt.render(&facts()), "203.0.113.7-200");
    }

    #[test]
    fn dollar_escape_is_literal() {
        let fmt = StreamLogFormat::compile("cost $$5 $status").unwrap();
        assert_eq!(fmt.render(&facts()), "cost $5 200");
    }

    #[test]
    fn unknown_variable_is_compile_error() {
        assert!(StreamLogFormat::compile("$http_host").is_err());
        assert!(StreamLogFormat::compile("$name").is_err());
    }

    #[test]
    fn malformed_brace_is_error() {
        assert!(StreamLogFormat::compile("${remote_addr").is_err());
    }

    #[test]
    fn newline_injection_is_stripped() {
        let mut f = facts();
        f.ssl_preread_server_name = "evil\r\nINJECTED".into();
        let fmt = StreamLogFormat::compile("$ssl_preread_server_name").unwrap();
        let line = fmt.render(&f);
        assert!(!line.contains('\n') && !line.contains('\r'));
    }

    #[test]
    fn file_sink_appends_one_line_per_session() {
        let dir = std::env::temp_dir().join(format!("xorevia-stream-log-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("access.log");
        let _ = std::fs::remove_file(&path);
        let log = StreamLog::file(&path, StreamLogFormat::combined()).unwrap();
        log.write(&facts());
        log.write(&facts());
        assert_eq!(log.written(), 2);
        let mut content = String::new();
        File::open(&path)
            .unwrap()
            .read_to_string(&mut content)
            .unwrap();
        assert_eq!(content.lines().count(), 2);
        assert!(content.contains("TCP 200"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn combined_preset_compiles() {
        assert!(StreamLogFormat::combined().has_vars());
    }
}
