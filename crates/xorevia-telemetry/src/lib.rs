//! 遥测：日志 + 进程内指标。

pub mod log;
pub mod status;

#[cfg(feature = "metrics")]
pub mod metrics;

pub use log::{Level, debug, enabled, error, info, log, set_level, set_thread_prefix, trace, warn};
pub use status::stub_status;

/// 未启用 `metrics` 时提供同名空实现，保持调用点无需 `cfg` 分支。
#[cfg(not(feature = "metrics"))]
pub mod metrics {
    use xorevia_core::http::{Response, StatusCode};

    pub fn record(_resp: &Response, _latency_us: u64) {}
    pub fn record_status(_status: StatusCode, _latency_us: u64, _bytes_in: u64, _bytes_out: u64) {}
    pub fn note_static_hit(_in_memory: bool) {}
    pub fn note_not_modified() {}
    pub fn note_rejected_connection() {}
    pub fn note_rate_limited() {}
    pub fn note_upgrade() {}
    pub fn render_text() -> String {
        "# metrics feature 未启用\n".to_string()
    }
    pub fn render_json(_uptime_ms: u128, _active_conns: u64, _in_flight: u64) -> serde_json::Value {
        serde_json::json!({ "metrics": "disabled" })
    }
}
