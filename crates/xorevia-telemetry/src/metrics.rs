//! 进程内指标：计数器 + 对数分布延迟直方图，零依赖、无锁（原子桶）。
//!
//! 输出两种形式：
//! - [`render_text`]：Prometheus 文本 Exposition 格式，便于被抓取；
//! - [`render_json`]：给 `/api/_metrics` 直接返回。
//!
//! 文本形式对抓取器的合规口径有两条，都有单测钉住：
//! 1. **每个族自带一行 `# HELP` + 一行 `# TYPE`，且排在该族第一条样本之前**。
//!    只给一部分族声明类型是不够的：没声明的样本会被按"类型未声明"处理，那批计数器在
//!    抓取端直接消失——与历史上直方图 `# TYPE` 写错族名是同一种失效模式；
//! 2. 类型按**取值行为**判定而非按名字后缀：只被 `fetch_add` 推进的量是 `counter`，
//!    延迟分布是 `histogram`。会上下波动的量（活动连接数、在途请求数、uptime）目前
//!    只在 [`render_json`] 里，没有进文本，所以文本里**没有** `gauge`。
//!
//! 两种形式共用同一份换算（[`Snapshot::cumulative_buckets`]）：内部桶是**互斥**计数
//! （热路径只做一次原子加），而 Prometheus 直方图要求 `le` 序列**累积**且单调不减，
//! 并要有 `_count`/`_sum` 与 `le="+Inf"` 收尾；换算只有一处，文本与 JSON 不会各说一套。
//!
//! 分位数由桶边界插值近似（[`Snapshot::percentile_ms`]），压测调优足够；
//! 不做 HDR 全量记录以换取零分配的热路径。抓取器侧则用 `histogram_quantile()`
//! 读累积桶，两条路径近似程度不同，属预期。

use std::sync::atomic::{AtomicU64, Ordering};
// `test_guard()` 是给下游客件测试用的 `pub` API（见其文档），不再随 cfg(test) 消失
use std::sync::{Mutex, MutexGuard};

use xorevia_core::http::{Response, StatusCode};

/// 延迟桶上界（微秒）。数组之外另有一个无上界的 `+Inf` 桶。
pub const LATENCY_BOUNDS_US: [u64; 14] = [
    50, 100, 250, 500, 1_000, 2_500, 5_000, 10_000, 25_000, 50_000, 100_000, 250_000, 500_000,
    1_000_000,
];
const BUCKET_COUNT: usize = LATENCY_BOUNDS_US.len() + 1;

/// 第 `i` 个延迟桶的 `le` 标签值。
///
/// 最后一个桶没有上界，Prometheus 规定写成字面量 `+Inf`（不是 `inf`/`Infinity`），
/// 否则抓取端会把整族判成无效样本。边界用 `u64` 十进制原样输出：转成 f64 再格式化
/// 可能得到 `1e6` 之类的科学计数法，虽然能解析，但与 `# TYPE` 家族的其余标签不一致。
fn bucket_le(i: usize) -> String {
    match LATENCY_BOUNDS_US.get(i) {
        Some(b) => b.to_string(),
        None => "+Inf".to_string(),
    }
}

/// 延迟直方图的 Prometheus 族**基名**。
///
/// 合规输出必须是 `# TYPE <基名> histogram` + 样本 `<基名>_bucket{le=…}` /
/// `<基名>_count` / `<基名>_sum`。把 `# TYPE` 写成 `…_bucket`（历史上的做法）会让
/// 抓取器找不到族，整族样本被按"未声明类型的样本"拒收。
const DURATION_FAMILY: &str = "xorevia_request_duration";

/// 其余各族的**族名**（`counter` 族的样本名与族名逐字相同，只有标签后缀差别）。
///
/// 集中成常量是为了堵住这次缺陷的成因：`# HELP`、`# TYPE`、样本行三处必须写**同一个**族名，
/// 散落的字符串字面量最容易漂成"`# TYPE` 声明了 `xorevia_static_total`，样本却出了
/// `xorevia_static_memory_total`"——两个名字各自都合法，抓取器只认前者那个族。
///
/// 两个名字带误导但**不许改**（改名等于砸既有看板，见 HANDOVER §5 对外可见变更口径）：
/// - [`DURATION_SUM_FAMILY`] 是耗时**累加**（该族没有 `_total` 后缀，看着像瞬时值）；
/// - `xorevia_static_memory_total` 看着像内存缓存的**字节数**，实际是命中**次数**。
const REQUESTS_FAMILY: &str = "xorevia_requests_total";
const RESPONSES_FAMILY: &str = "xorevia_responses_total";
const DURATION_SUM_FAMILY: &str = "xorevia_request_duration_us";
const BYTES_FAMILY: &str = "xorevia_bytes_total";
const STATIC_FAMILY: &str = "xorevia_static_total";
const STATIC_MEMORY_FAMILY: &str = "xorevia_static_memory_total";
const NOT_MODIFIED_FAMILY: &str = "xorevia_not_modified_total";
const REJECTED_FAMILY: &str = "xorevia_rejected_connections_total";
const RATE_LIMITED_FAMILY: &str = "xorevia_rate_limited_total";
const UPGRADES_FAMILY: &str = "xorevia_upgrades_total";

static TOTAL: AtomicU64 = AtomicU64::new(0);
static ERRORS_4XX: AtomicU64 = AtomicU64::new(0);
static ERRORS_5XX: AtomicU64 = AtomicU64::new(0);
static BY_CLASS: [AtomicU64; 6] = [
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
];
static LATENCY_BUCKETS: [AtomicU64; BUCKET_COUNT] = [
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
];
static LATENCY_SUM_US: AtomicU64 = AtomicU64::new(0);
static BYTES_IN: AtomicU64 = AtomicU64::new(0);
static BYTES_OUT: AtomicU64 = AtomicU64::new(0);
static STATIC_HITS: AtomicU64 = AtomicU64::new(0);
static STATIC_MEMORY_HITS: AtomicU64 = AtomicU64::new(0);
static NOT_MODIFIED: AtomicU64 = AtomicU64::new(0);
static REJECTED_CONNS: AtomicU64 = AtomicU64::new(0);
static RATE_LIMITED: AtomicU64 = AtomicU64::new(0);
static UPGRADES: AtomicU64 = AtomicU64::new(0);

/// 记录一个已完成的请求（`latency_us` 为端到端处理耗时）。
pub fn record(resp: &Response, latency_us: u64) {
    record_status(
        resp.status(),
        latency_us,
        0,
        resp.body().content_length().unwrap_or(0),
    );
}

/// 记录状态码、耗时与字节数。
///
/// `TOTAL`（观测数）与 `LATENCY_SUM_US`（耗时累加）在这里与分桶**同批**更新：
/// 直方图的 `_count`/`_sum` 两条序列直接取这两个真实计数器，不做任何推算。
pub fn record_status(status: StatusCode, latency_us: u64, bytes_in: u64, bytes_out: u64) {
    TOTAL.fetch_add(1, Ordering::Relaxed);
    BY_CLASS[(status.class() as usize).min(5)].fetch_add(1, Ordering::Relaxed);
    if status.is_client_error() {
        ERRORS_4XX.fetch_add(1, Ordering::Relaxed);
    } else if status.is_server_error() {
        ERRORS_5XX.fetch_add(1, Ordering::Relaxed);
    }
    LATENCY_SUM_US.fetch_add(latency_us, Ordering::Relaxed);
    let idx = match LATENCY_BOUNDS_US.binary_search(&latency_us) {
        Ok(i) => i,
        Err(insert) => insert,
    };
    LATENCY_BUCKETS[idx.min(BUCKET_COUNT - 1)].fetch_add(1, Ordering::Relaxed);
    if bytes_in > 0 {
        BYTES_IN.fetch_add(bytes_in, Ordering::Relaxed);
    }
    if bytes_out > 0 {
        BYTES_OUT.fetch_add(bytes_out, Ordering::Relaxed);
    }
}

/// 静态资源命中（`in_memory` 表示命中内存缓存，未读盘）。
pub fn note_static_hit(in_memory: bool) {
    STATIC_HITS.fetch_add(1, Ordering::Relaxed);
    if in_memory {
        STATIC_MEMORY_HITS.fetch_add(1, Ordering::Relaxed);
    }
}

/// 304 Not Modified 命中。
pub fn note_not_modified() {
    NOT_MODIFIED.fetch_add(1, Ordering::Relaxed);
}

/// 连接被预算拒绝。
pub fn note_rejected_connection() {
    REJECTED_CONNS.fetch_add(1, Ordering::Relaxed);
}

/// 限流拦截。
pub fn note_rate_limited() {
    RATE_LIMITED.fetch_add(1, Ordering::Relaxed);
}

/// 协议升级成功。
pub fn note_upgrade() {
    UPGRADES.fetch_add(1, Ordering::Relaxed);
}

/// 指标快照。
#[derive(Clone, Debug, Default)]
pub struct Snapshot {
    /// 已记录请求数（`record_status` 每调用一次加一），是直方图 `_count` 的唯一来源。
    pub total: u64,
    pub class_1xx: u64,
    pub class_2xx: u64,
    pub class_3xx: u64,
    pub class_4xx: u64,
    pub class_5xx: u64,
    pub errors_4xx: u64,
    pub errors_5xx: u64,
    /// 全部观测耗时的真实累加（微秒），是直方图 `_sum` 的唯一来源；
    /// **不是**由桶中值拼出来的近似值。
    pub latency_sum_us: u64,
    /// 互斥分桶计数（非累积）；输出成 Prometheus 前需过 [`Snapshot::cumulative_buckets`]。
    pub buckets: [u64; BUCKET_COUNT],
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub static_hits: u64,
    pub static_memory_hits: u64,
    pub not_modified: u64,
    pub rejected_connections: u64,
    pub rate_limited: u64,
    pub upgrades: u64,
}

/// 抓取当前快照。
pub fn snapshot() -> Snapshot {
    Snapshot {
        total: TOTAL.load(Ordering::Relaxed),
        class_1xx: BY_CLASS[1].load(Ordering::Relaxed),
        class_2xx: BY_CLASS[2].load(Ordering::Relaxed),
        class_3xx: BY_CLASS[3].load(Ordering::Relaxed),
        class_4xx: BY_CLASS[4].load(Ordering::Relaxed),
        class_5xx: BY_CLASS[5].load(Ordering::Relaxed),
        errors_4xx: ERRORS_4XX.load(Ordering::Relaxed),
        errors_5xx: ERRORS_5XX.load(Ordering::Relaxed),
        latency_sum_us: LATENCY_SUM_US.load(Ordering::Relaxed),
        buckets: std::array::from_fn(|i| LATENCY_BUCKETS[i].load(Ordering::Relaxed)),
        bytes_in: BYTES_IN.load(Ordering::Relaxed),
        bytes_out: BYTES_OUT.load(Ordering::Relaxed),
        static_hits: STATIC_HITS.load(Ordering::Relaxed),
        static_memory_hits: STATIC_MEMORY_HITS.load(Ordering::Relaxed),
        not_modified: NOT_MODIFIED.load(Ordering::Relaxed),
        rejected_connections: REJECTED_CONNS.load(Ordering::Relaxed),
        rate_limited: RATE_LIMITED.load(Ordering::Relaxed),
        upgrades: UPGRADES.load(Ordering::Relaxed),
    }
}

impl Snapshot {
    /// 累积桶计数：`cumulative[i]` = 耗时 `<= 第 i 个边界`的观测数（末位为全部观测）。
    ///
    /// Prometheus 的 `histogram` 族要求 `le` 序列单调不减，`histogram_quantile()` 与
    /// `rate()` 都建立在这个前提上；直接输出互斥桶会让抓取器算出倒退的分布而整体丢弃
    /// 该族。饱和加是为了"桶值绝不因溢出而变小"——一旦倒退，合规性就又被破坏了。
    pub fn cumulative_buckets(&self) -> [u64; BUCKET_COUNT] {
        let mut cum = [0u64; BUCKET_COUNT];
        let mut running = 0u64;
        for (i, c) in self.buckets.iter().enumerate() {
            running = running.saturating_add(*c);
            cum[i] = running;
        }
        cum
    }

    /// 平均延迟（毫秒）。
    pub fn avg_latency_ms(&self) -> f64 {
        if self.total == 0 {
            0.0
        } else {
            self.latency_sum_us as f64 / self.total as f64 / 1000.0
        }
    }

    /// 分位数延迟（毫秒），桶内线性插值近似。
    pub fn percentile_ms(&self, q: f64) -> f64 {
        let q = q.clamp(0.0, 1.0);
        if self.total == 0 {
            return 0.0;
        }
        let target = (self.total as f64 * q).ceil().max(1.0) as u64;
        let mut cum = 0u64;
        let mut prev_bound = 0u64;
        for (i, c) in self.buckets.iter().enumerate() {
            let upper = match LATENCY_BOUNDS_US.get(i) {
                Some(b) => *b,
                None => prev_bound.saturating_mul(2), // +inf 桶按上一边界两倍估算
            };
            if cum + c >= target {
                let inside = target - cum;
                let frac = if *c > 0 {
                    inside as f64 / *c as f64
                } else {
                    1.0
                };
                let us = prev_bound as f64 + (upper - prev_bound) as f64 * frac;
                return us / 1000.0;
            }
            cum += c;
            prev_bound = upper;
        }
        prev_bound as f64 / 1000.0
    }

    /// 错误率（4xx + 5xx 占比）。
    pub fn error_rate(&self) -> f64 {
        if self.total == 0 {
            0.0
        } else {
            (self.errors_4xx + self.errors_5xx) as f64 / self.total as f64
        }
    }
}

/// 追加一个族的 `# HELP` + `# TYPE` 两行，调用点必须紧接着输出该族的样本。
///
/// 成对出而不是只出 `# TYPE`：文本格式 0.0.4 只认这两种注释行（`# UNIT`、OpenMetrics 的
/// `# EOF` 都不写，本响应声明的是 `version=0.0.4`），而 `# HELP` 缺了以后抓取器虽然能收样本，
/// 看板上只剩一个读不出单位的名字。HELP 在 TYPE 之前是惯例，单测按这个顺序钉住，
/// 免得两个族的两行交错到一起——那会让"谁声明了谁"要靠人眼分辨。
fn push_family(out: &mut String, family: &str, ty: &str, help: &str) {
    out.push_str("# HELP ");
    out.push_str(family);
    out.push(' ');
    out.push_str(help);
    out.push('\n');
    out.push_str("# TYPE ");
    out.push_str(family);
    out.push(' ');
    out.push_str(ty);
    out.push('\n');
}

/// Prometheus 文本 Exposition。
///
/// 合规口径见模块头与 [`push_family`]：**这里发出的每一个族都自带一行 `# TYPE`（外加
/// `# HELP`），且排在自己的样本之前**。类型按取值行为选——本模块的所有计数器只被
/// `fetch_add` 推进（`reset()` 除外），单调不减 ⟹ `counter`；延迟分布 ⟹ `histogram`。
/// 没有 `gauge` 是因为会涨也会落的量（活动连接数、在途请求数、uptime）只走
/// [`render_json`]：它们由 `xorevia/src/app.rs` 从 `Shutdown` 现场取，尚未接线进文本渲染。
pub fn render_text() -> String {
    let s = snapshot();
    // 11 个族 × 2 行声明 + 25 条样本 ≈ 2 KB，一次分配到位（这是每 15 s 一次的抓取路径，
    // 但也是同一份字符串要被整块写进响应的地方，不值得留一次 realloc）。
    let mut out = String::with_capacity(2048);
    push_family(&mut out, REQUESTS_FAMILY, "counter", "Total HTTP requests");
    out.push_str(&format!("{REQUESTS_FAMILY} {}\n", s.total));
    push_family(
        &mut out,
        RESPONSES_FAMILY,
        "counter",
        "Responses by status class",
    );
    for (class, v) in [
        ("1", s.class_1xx),
        ("2", s.class_2xx),
        ("3", s.class_3xx),
        ("4", s.class_4xx),
        ("5", s.class_5xx),
    ] {
        out.push_str(&format!("{RESPONSES_FAMILY}{{class=\"{class}xx\"}} {v}\n"));
    }
    // 与下面直方图的 `_sum` 同源（同一个 LATENCY_SUM_US），保留是因为 05 §14 已把它写成
    // 对外契约、既有看板按这个名字告警；两份值必然一致，不做二次累加。
    push_family(
        &mut out,
        DURATION_SUM_FAMILY,
        "counter",
        "Cumulative latency",
    );
    out.push_str(&format!("{DURATION_SUM_FAMILY} {}\n", s.latency_sum_us));
    // 直方图：`le` 必须累积、必须以 `+Inf` 收尾，并另出 `_count`/`_sum`，
    // 否则 `histogram_quantile()` / `rate()` 无从计算（见 DURATION_FAMILY 注释）。
    // 它的 `_bucket`/`_count`/`_sum` 三种样本名都**不是**族名，族名只有这一个基名。
    push_family(
        &mut out,
        DURATION_FAMILY,
        "histogram",
        "Request latency histogram, microseconds",
    );
    let cum = s.cumulative_buckets();
    for (i, c) in cum.iter().enumerate() {
        let le = bucket_le(i);
        out.push_str(&format!("{DURATION_FAMILY}_bucket{{le=\"{le}\"}} {c}\n"));
    }
    // `_count` 取真实请求计数器、`_sum` 取真实耗时累加器；`+Inf` 取桶数组自身的累积和。
    // 三者只有在快照正好落在两次原子加之间时才可能差 1，而 `histogram_quantile()` 只读桶，
    // 不受影响——不去用桶和伪造 `_count`，是因为那样计数器字段就没有意义了。
    out.push_str(&format!("{DURATION_FAMILY}_count {}\n", s.total));
    out.push_str(&format!("{DURATION_FAMILY}_sum {}\n", s.latency_sum_us));
    push_family(&mut out, BYTES_FAMILY, "counter", "Total bytes transferred");
    out.push_str(&format!("{BYTES_FAMILY}{{dir=\"in\"}} {}\n", s.bytes_in));
    out.push_str(&format!("{BYTES_FAMILY}{{dir=\"out\"}} {}\n", s.bytes_out));
    push_family(
        &mut out,
        STATIC_FAMILY,
        "counter",
        "Static responses served",
    );
    out.push_str(&format!("{STATIC_FAMILY} {}\n", s.static_hits));
    // 名字像"内存里的字节数"，值其实是命中次数（只增 ⟹ counter），不许改名，只能靠 HELP 说清楚。
    push_family(
        &mut out,
        STATIC_MEMORY_FAMILY,
        "counter",
        "Static responses served from the memory cache",
    );
    out.push_str(&format!(
        "{STATIC_MEMORY_FAMILY} {}\n",
        s.static_memory_hits
    ));
    push_family(
        &mut out,
        NOT_MODIFIED_FAMILY,
        "counter",
        "Not modified responses",
    );
    out.push_str(&format!("{NOT_MODIFIED_FAMILY} {}\n", s.not_modified));
    push_family(
        &mut out,
        REJECTED_FAMILY,
        "counter",
        "Connections rejected by the connection budget",
    );
    out.push_str(&format!("{REJECTED_FAMILY} {}\n", s.rejected_connections));
    push_family(
        &mut out,
        RATE_LIMITED_FAMILY,
        "counter",
        "Requests rejected by the rate limiter",
    );
    out.push_str(&format!("{RATE_LIMITED_FAMILY} {}\n", s.rate_limited));
    push_family(&mut out, UPGRADES_FAMILY, "counter", "Protocol upgrades");
    out.push_str(&format!("{UPGRADES_FAMILY} {}\n", s.upgrades));
    out
}

/// JSON 形式（`/api/_metrics`）。
///
/// `latency_ms` 下的分位数是**本模块自己的桶内插值近似**；`histogram` 字段则把与
/// Prometheus 文本逐字对应的累积桶 + `count` + `sum_us` 原样给出，两者同源同换算，
/// 抓取器与看板看到的是同一份分布。
pub fn render_json(uptime_ms: u128, active_conns: u64, in_flight: u64) -> serde_json::Value {
    let s = snapshot();
    let round = |v: f64| (v * 1000.0).round() / 1000.0;
    let cum = s.cumulative_buckets();
    serde_json::json!({
        "requests": {
            "total": s.total,
            "active": in_flight,
            "connections": {
                "active": active_conns,
                "rejected": s.rejected_connections,
            },
            "by_class": {
                "1xx": s.class_1xx, "2xx": s.class_2xx, "3xx": s.class_3xx,
                "4xx": s.class_4xx, "5xx": s.class_5xx
            },
            "error_rate": round(s.error_rate()),
        },
        "latency_ms": {
            "avg": round(s.avg_latency_ms()),
            "p50": round(s.percentile_ms(0.50)),
            "p95": round(s.percentile_ms(0.95)),
            "p99": round(s.percentile_ms(0.99)),
        },
        "histogram": {
            "metric": DURATION_FAMILY,
            "unit": "microseconds",
            "count": s.total,
            "sum_us": s.latency_sum_us,
            "buckets": cum
                .iter()
                .enumerate()
                .map(|(i, c)| serde_json::json!({ "le": bucket_le(i), "cumulative": c }))
                .collect::<Vec<serde_json::Value>>(),
        },
        "bytes": { "in": s.bytes_in, "out": s.bytes_out },
        "static": {
            "served": s.static_hits,
            "from_memory": s.static_memory_hits,
            "not_modified": s.not_modified,
        },
        "rate_limited": s.rate_limited,
        "upgrades": s.upgrades,
        "uptime_ms": uptime_ms as u64,
    })
}

/// 复位全部指标（压测分段统计、单测隔离用）。
pub fn reset() {
    TOTAL.store(0, Ordering::Relaxed);
    ERRORS_4XX.store(0, Ordering::Relaxed);
    ERRORS_5XX.store(0, Ordering::Relaxed);
    for b in BY_CLASS.iter() {
        b.store(0, Ordering::Relaxed);
    }
    for b in LATENCY_BUCKETS.iter() {
        b.store(0, Ordering::Relaxed);
    }
    LATENCY_SUM_US.store(0, Ordering::Relaxed);
    BYTES_IN.store(0, Ordering::Relaxed);
    BYTES_OUT.store(0, Ordering::Relaxed);
    STATIC_HITS.store(0, Ordering::Relaxed);
    STATIC_MEMORY_HITS.store(0, Ordering::Relaxed);
    NOT_MODIFIED.store(0, Ordering::Relaxed);
    REJECTED_CONNS.store(0, Ordering::Relaxed);
    RATE_LIMITED.store(0, Ordering::Relaxed);
    UPGRADES.store(0, Ordering::Relaxed);
}

static TEST_LOCK: Mutex<()> = Mutex::new(());

/// 指标是进程全局状态：需要 `reset()` + 精确断言的测试必须串行化。
///
/// 拆成独立 crate 后它不再是 `#[cfg(test)]` 私有项：`xorevia`/`xorevia-static` 等
/// 下游客件的测试也要用同一把锁，所以作为常规 `pub` 测试辅助 API 暴露
/// （与同样 `pub` 的 `reset()` 成对，不参与请求路径，无运行时开销）。
pub fn test_guard() -> MutexGuard<'static, ()> {
    TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;
    use xorevia_core::http::IntoResponse;

    fn resp(status: StatusCode) -> Response {
        (status, "body-body-body").into_response()
    }

    /// 按出现顺序抽出文本里的延迟直方图 `_bucket` 样本。
    ///
    /// 断言必须打在**客户端可见的那份文本**上，而不是内存里的快照：抓取器只会看到文本。
    fn parse_buckets(text: &str) -> Vec<(String, u64)> {
        let prefix = format!("{DURATION_FAMILY}_bucket{{le=\"");
        text.lines()
            .filter_map(|line| line.strip_prefix(prefix.as_str()))
            .map(|rest| {
                let (le, value) = rest
                    .split_once("\"} ")
                    .expect("桶样本行必须形如 `...{le=\"x\"} n`");
                (
                    le.to_string(),
                    value.parse().expect("桶样本值必须是有限十进制数"),
                )
            })
            .collect()
    }

    /// 读文本里一条无标签序列的值（`_count` / `_sum`）。
    fn parse_series(text: &str, name: &str) -> u64 {
        let needle = format!("{name} ");
        let line = text
            .lines()
            .find(|l| l.starts_with(needle.as_str()))
            .unwrap_or_else(|| panic!("缺少 {name} 序列：\n{text}"));
        line[name.len() + 1..]
            .parse()
            .expect("序列值必须是有限十进制数")
    }

    /// 文本里**应当**出现的族与类型，逐字写死（不用族名常量）：
    /// 族名是对外契约，渲染侧改名必须让这里红，而不是跟着常量一起改掉而自证。
    ///
    /// 类型按取值行为判定，不看后缀：11 个族里除直方图外全部只被 `fetch_add` 推进，
    /// 单调不减 ⟹ `counter`。**没有 `gauge`** 是刻意的——会涨也会落的量（活动连接数、
    /// 在途请求数、uptime）只在 JSON 里，还没接线到文本（13 登记的残留）。
    const EXPECTED_FAMILIES: &[(&str, &str)] = &[
        ("xorevia_requests_total", "counter"),
        ("xorevia_responses_total", "counter"),
        ("xorevia_request_duration_us", "counter"),
        ("xorevia_request_duration", "histogram"),
        ("xorevia_bytes_total", "counter"),
        ("xorevia_static_total", "counter"),
        ("xorevia_static_memory_total", "counter"),
        ("xorevia_not_modified_total", "counter"),
        ("xorevia_rejected_connections_total", "counter"),
        ("xorevia_rate_limited_total", "counter"),
        ("xorevia_upgrades_total", "counter"),
    ];

    /// 样本是否归属某个已声明的族——**抓取器用的就是这条规则**，不是"名字在文本里出现过"。
    ///
    /// counter 族要求样本名与族名逐字相同（标签不参与判断）；histogram 族额外接受
    /// `_bucket`/`_count`/`_sum` 三种成员后缀。历史缺陷正是"`# TYPE xorevia_static_total`
    /// 之后紧跟一条 `xorevia_static_memory_total`"：按"名字出现过"断言会照样通过，
    /// 只有按族归属才抓得住，所以这条判定必须写成通用规则而不是逐条 `contains`。
    fn belongs(sample: &str, family: &str, ty: &str) -> bool {
        let base = sample.split('{').next().unwrap_or(sample);
        if base == family {
            return true;
        }
        ty == "histogram"
            && ["_bucket", "_count", "_sum"]
                .iter()
                .any(|s| base.strip_suffix(s) == Some(family))
    }

    /// 取注释行里第 `n` 个空格分隔字段（族名 / 类型 token）。
    fn word(rest: &str, n: usize) -> &str {
        rest.split(' ').nth(n).unwrap_or_default()
    }

    /// 一份 Exposition 的结构审计，返回违规说明（空 ⟹ 合规）。
    ///
    /// 检查的是**整份文本的自洽性**：注释行只允许 `# HELP`/`# TYPE` 两种；每个被样本用到的族
    /// 必须恰好有一行 `# TYPE` 与一行 `# HELP`，顺序是 HELP → TYPE → 样本；声明了类型却一条
    /// 样本都没有也算违规（那说明族名写错了，声明挂在别的族上）。
    fn audit(text: &str) -> Vec<String> {
        let mut problems: Vec<String> = Vec::new();
        let mut helps: Vec<(&str, usize)> = Vec::new();
        let mut types: Vec<(&str, &str, usize)> = Vec::new();
        let mut samples: Vec<(&str, usize)> = Vec::new();

        for (i, line) in text.lines().enumerate() {
            if line.is_empty() {
                problems.push(format!("第 {i} 行是空行（文本形式不许用空行分段）"));
            } else if let Some(rest) = line.strip_prefix("# HELP ") {
                helps.push((word(rest, 0), i));
            } else if let Some(rest) = line.strip_prefix("# TYPE ") {
                types.push((word(rest, 0), word(rest, 1), i));
            } else if line.starts_with('#') {
                problems.push(format!("第 {i} 行是 version=0.0.4 不接受的注释：{line}"));
            } else {
                match line.split_once(' ') {
                    Some((name, value)) if value.parse::<f64>().is_ok() => {
                        samples.push((name, i));
                    }
                    Some(_) => problems.push(format!("第 {i} 行样本值不是十进制数：{line}")),
                    None => problems.push(format!("第 {i} 行样本缺少取值：{line}")),
                }
            }
        }

        for (family, ty, ty_line) in &types {
            let dup_type = types.iter().filter(|(f, _, _)| f == family).count();
            if dup_type != 1 {
                problems.push(format!("族 {family} 有 {dup_type} 行 # TYPE，必须恰好一行"));
            }
            let own_helps: Vec<usize> = helps
                .iter()
                .filter(|(f, _)| f == family)
                .map(|(_, l)| *l)
                .collect();
            if own_helps.len() != 1 {
                problems.push(format!(
                    "族 {family} 的 # HELP 有 {} 行，必须恰好一行",
                    own_helps.len()
                ));
            }
            if let Some(h) = own_helps.first()
                && h > ty_line
            {
                problems.push(format!("族 {family} 的 # HELP 必须排在 # TYPE 之前"));
            }
            let members: Vec<usize> = samples
                .iter()
                .filter(|(name, _)| belongs(name, family, ty))
                .map(|(_, l)| *l)
                .collect();
            if members.is_empty() {
                problems.push(format!("族 {family} 声明了 # TYPE {ty} 却没有任何样本"));
            } else if let Some(first) = members.iter().min()
                && first < ty_line
            {
                problems.push(format!(
                    "族 {family} 的 # TYPE（第 {ty_line} 行）排在该族样本（第 {first} 行）之后"
                ));
            }
        }

        // 每条样本都必须归属于某个声明了类型的族
        for (name, line) in &samples {
            if !types.iter().any(|(f, ty, _)| belongs(name, f, ty)) {
                problems.push(format!(
                    "样本 `{name}`（第 {line} 行）所在的族没有 # TYPE 声明"
                ));
            }
        }
        problems
    }

    #[test]
    fn counts_status_classes() {
        let _g = test_guard();
        reset();
        record(&resp(StatusCode::OK), 100);
        record(&resp(StatusCode::NOT_FOUND), 200);
        record(&resp(StatusCode::INTERNAL_SERVER_ERROR), 300);
        let s = snapshot();
        assert_eq!(s.total, 3);
        assert_eq!(s.class_2xx, 1);
        assert_eq!(s.class_4xx, 1);
        assert_eq!(s.class_5xx, 1);
        assert_eq!(s.errors_4xx, 1);
        assert_eq!(s.errors_5xx, 1);
        assert_eq!(s.latency_sum_us, 600);
        assert!(
            (s.avg_latency_ms() - 0.2).abs() < 1e-6,
            "{:?}",
            s.avg_latency_ms()
        );
    }

    #[test]
    fn histogram_bucket_placement() {
        let _g = test_guard();
        reset();
        record(&resp(StatusCode::OK), 40); // <=50 -> 桶 0
        record(&resp(StatusCode::OK), 3_000); // <=5000 -> 桶 6
        record(&resp(StatusCode::OK), 5_000_000); // 超所有边界 -> 最后桶
        let s = snapshot();
        assert_eq!(s.buckets[0], 1);
        assert_eq!(s.buckets[6], 1);
        assert_eq!(s.buckets[BUCKET_COUNT - 1], 1);
    }

    #[test]
    fn percentile_is_monotonic() {
        let _g = test_guard();
        reset();
        for i in 1..=1000u64 {
            record(&resp(StatusCode::OK), i * 100);
        }
        let s = snapshot();
        let p50 = s.percentile_ms(0.5);
        let p95 = s.percentile_ms(0.95);
        let p99 = s.percentile_ms(0.99);
        assert!(p50 < p95, "{p50} {p95}");
        assert!(p95 <= p99, "{p95} {p99}");
        // 1..1000 * 100us 的中位数应约 50ms
        assert!(p50 > 30.0 && p50 < 80.0, "p50={p50}");
    }

    #[test]
    fn render_text_has_expected_lines() {
        let _g = test_guard();
        reset();
        record(&resp(StatusCode::OK), 10);
        let text = render_text();
        assert!(text.contains("xorevia_requests_total 1"), "{text}");
        assert!(text.contains("class=\"2xx\""));
        assert!(text.contains("le=\"+Inf\""));
        // `# TYPE` 必须打在族基名上：打在 `…_bucket` 上（历史缺陷）会让抓取器认不出这个族，
        // 于是整族被按"类型未声明的样本"拒收——所以这里同时钉住"错的那行不许回来"。
        assert!(
            text.contains(&format!("# TYPE {DURATION_FAMILY} histogram\n")),
            "{text}"
        );
        assert!(
            !text.contains("# TYPE xorevia_request_duration_bucket histogram"),
            "直方图的 TYPE 行不许写在 `_bucket` 上：{text}"
        );
        assert!(text.contains(&format!("{DURATION_FAMILY}_count 1")));
        assert!(text.contains(&format!("{DURATION_FAMILY}_sum 10")));
    }

    /// 零值状态也必须过审计：计数器全为 0 时样本照样要整族输出，声明一行都不能少。
    ///
    /// 只断言"有记录时合规"是不够的——一旦有人加了"值为 0 就跳过该族"的优化，抓取端在
    /// 进程刚启动 / `reset()` 之后会看到一个族凭空消失，`rate()` 的区间直接断档。
    #[test]
    fn exposition_passes_the_format_audit_when_empty() {
        let _g = test_guard();
        reset();
        let text = render_text();
        assert!(
            audit(&text).is_empty(),
            "零值状态就缺声明的话，抓取端整块看板是空的：\n{text}"
        );
    }

    /// 每个族都要有**自己**的类型声明，且类型按取值行为选对。
    ///
    /// 这是本轮修的缺陷本身：`xorevia_static_memory_total` / `xorevia_not_modified_total` /
    /// `xorevia_rejected_connections_total` / `xorevia_rate_limited_total` / `xorevia_upgrades_total`
    /// 以前只借了 `# TYPE xorevia_static_total counter` 那一行，抓取器按"类型未声明"处理。
    /// 断言打在"族 ↔ 类型"这张表上，而不是逐条 `contains`：新增族忘记声明时这里必然红。
    #[test]
    fn every_family_declares_its_own_type() {
        let _g = test_guard();
        reset();
        record_status(StatusCode::OK, 10, 7, 11);
        note_static_hit(true);
        let text = render_text();

        // 逐族声明齐全（审计里已经把"恰好一行 + HELP/TYPE 顺序 + 排在样本之前"都查了）
        let problems = audit(&text);
        assert!(problems.is_empty(), "{problems:#?}\n实际文本：\n{text}");

        // 类型 token 与族名逐个对上；顺带钉住"不许出现 gauge"（波动量尚未接线到文本）
        let mut declared: Vec<(&str, &str)> = text
            .lines()
            .filter_map(|l| l.strip_prefix("# TYPE "))
            .map(|rest| {
                let mut it = rest.splitn(2, ' ');
                (it.next().unwrap_or_default(), it.next().unwrap_or_default())
            })
            .collect();
        declared.sort_unstable();
        let mut expected: Vec<(&str, &str)> = EXPECTED_FAMILIES.to_vec();
        expected.sort_unstable();
        assert_eq!(
            declared, expected,
            "# TYPE 声明的族集合与类型必须与对外契约逐字一致：\n{text}"
        );
        assert!(
            !text.contains(" gauge\n"),
            "文本里出现了未接线的 gauge 族（活动连接数/在途请求数只应在 JSON 里）：\n{text}"
        );
    }

    /// 整份文本的逐字断言：11 个族的 HELP/TYPE/样本三行一个不多一个不少，顺序也不许变。
    ///
    /// 精确到整块文本是因为"每个族各自合规"还不够——抓取器按声明行的**先后**归属样本，
    /// 声明行漂到别的族后面就又是一次整族拒收。延迟直方图那 15 行同时被这条用例兜住。
    #[test]
    fn full_exposition_text_is_exact() {
        let _g = test_guard();
        reset();
        // 五个状态类各来一次，把 by_class 出满；延迟覆盖边界值 50、溢出桶与中间格
        record_status(StatusCode::CONTINUE, 40, 0, 0);
        record_status(StatusCode::OK, 50, 7, 11);
        record_status(StatusCode::MOVED_PERMANENTLY, 200, 0, 0);
        record_status(StatusCode::NOT_FOUND, 3_000, 0, 0);
        record_status(StatusCode::INTERNAL_SERVER_ERROR, 5_000_000, 0, 0);
        note_static_hit(true);
        note_not_modified();
        note_rejected_connection();
        note_rate_limited();
        note_upgrade();

        // 桶：40 与 50 落在 le=50，200 落 le=250，3000 落 le=5000，5_000_000 落溢出桶
        // ⟹ 累积 2/2/3/3/3/3/4/4/4/4/4/4/4/4/5；sum = 40+50+200+3000+5000000
        let expected = r#"# HELP xorevia_requests_total Total HTTP requests
# TYPE xorevia_requests_total counter
xorevia_requests_total 5
# HELP xorevia_responses_total Responses by status class
# TYPE xorevia_responses_total counter
xorevia_responses_total{class="1xx"} 1
xorevia_responses_total{class="2xx"} 1
xorevia_responses_total{class="3xx"} 1
xorevia_responses_total{class="4xx"} 1
xorevia_responses_total{class="5xx"} 1
# HELP xorevia_request_duration_us Cumulative latency
# TYPE xorevia_request_duration_us counter
xorevia_request_duration_us 5003290
# HELP xorevia_request_duration Request latency histogram, microseconds
# TYPE xorevia_request_duration histogram
xorevia_request_duration_bucket{le="50"} 2
xorevia_request_duration_bucket{le="100"} 2
xorevia_request_duration_bucket{le="250"} 3
xorevia_request_duration_bucket{le="500"} 3
xorevia_request_duration_bucket{le="1000"} 3
xorevia_request_duration_bucket{le="2500"} 3
xorevia_request_duration_bucket{le="5000"} 4
xorevia_request_duration_bucket{le="10000"} 4
xorevia_request_duration_bucket{le="25000"} 4
xorevia_request_duration_bucket{le="50000"} 4
xorevia_request_duration_bucket{le="100000"} 4
xorevia_request_duration_bucket{le="250000"} 4
xorevia_request_duration_bucket{le="500000"} 4
xorevia_request_duration_bucket{le="1000000"} 4
xorevia_request_duration_bucket{le="+Inf"} 5
xorevia_request_duration_count 5
xorevia_request_duration_sum 5003290
# HELP xorevia_bytes_total Total bytes transferred
# TYPE xorevia_bytes_total counter
xorevia_bytes_total{dir="in"} 7
xorevia_bytes_total{dir="out"} 11
# HELP xorevia_static_total Static responses served
# TYPE xorevia_static_total counter
xorevia_static_total 1
# HELP xorevia_static_memory_total Static responses served from the memory cache
# TYPE xorevia_static_memory_total counter
xorevia_static_memory_total 1
# HELP xorevia_not_modified_total Not modified responses
# TYPE xorevia_not_modified_total counter
xorevia_not_modified_total 1
# HELP xorevia_rejected_connections_total Connections rejected by the connection budget
# TYPE xorevia_rejected_connections_total counter
xorevia_rejected_connections_total 1
# HELP xorevia_rate_limited_total Requests rejected by the rate limiter
# TYPE xorevia_rate_limited_total counter
xorevia_rate_limited_total 1
# HELP xorevia_upgrades_total Protocol upgrades
# TYPE xorevia_upgrades_total counter
xorevia_upgrades_total 1
"#;
        let text = render_text();
        assert_eq!(text, expected, "整份 Exposition 与契约不一致");
        assert!(audit(&text).is_empty(), "{text}");
    }

    /// 上面那些断言的有效性由本用例负责：把历史缺陷复原成文本喂给 [`audit`]，必须被抓出来。
    ///
    /// 不加这条，"审计器写成恒返回空"和"断言器根本不检查族归属"都会一路假绿。
    /// 持锁是因为这里也调 `render_text()`（正例那一半要读真实渲染结果）。
    #[test]
    fn audit_itself_catches_a_family_without_its_own_type() {
        let _g = test_guard();
        // 反例 1：`xorevia_static_memory_total` 借用了上一族的 TYPE 行（本轮修掉的缺陷原样）
        let broken = "\
# HELP xorevia_static_total Static responses served
# TYPE xorevia_static_total counter
xorevia_static_total 1
xorevia_static_memory_total 1
";
        let problems = audit(broken);
        assert_eq!(
            problems.len(),
            1,
            "只该报一条，多报说明审计器在乱猜：{problems:?}"
        );
        assert!(
            problems[0].contains("xorevia_static_memory_total"),
            "违规说明要点名缺声明的样本：{problems:?}"
        );

        // 反例 2：同一个族声明两行 TYPE，且 HELP 跑到 TYPE 之后
        // （类型 token 对不对归 [`EXPECTED_FAMILIES`] 那张表管，审计器只看结构）
        let messy = "\
# TYPE xorevia_requests_total counter
# TYPE xorevia_requests_total counter
# HELP xorevia_requests_total Total HTTP requests
xorevia_requests_total 1
";
        let problems = audit(messy);
        assert!(
            problems.iter().any(|p| p.contains("2 行 # TYPE")),
            "同族重复声明要报：{problems:?}"
        );
        assert!(
            problems
                .iter()
                .any(|p| p.contains("HELP 必须排在 # TYPE 之前")),
            "HELP 跑到 TYPE 之后也要报：{problems:?}"
        );

        // 反例 3：声明了族但一条样本都没有（族名写错时的表现）
        let dangling = "\
# HELP xorevia_upgrade_total Protocol upgrades
# TYPE xorevia_upgrade_total counter
";
        let problems = audit(dangling);
        assert!(
            problems.iter().any(|p| p.contains("没有任何样本")),
            "{problems:?}"
        );

        // 正例：真实渲染结果必须一条违规都没有（防止审计器改成"永远报错"）
        reset();
        assert!(
            audit(&render_text()).is_empty(),
            "审计器把合规文本也判成违规了"
        );
    }

    #[test]
    fn histogram_exposition_text_is_exact() {
        let _g = test_guard();
        reset();
        // 40→le=50、120→le=250、2500→le=2500、3_000_000→溢出桶（le=+Inf）
        for us in [40u64, 120, 2_500, 3_000_000] {
            record_status(StatusCode::OK, us, 0, 0);
        }
        let expected = "\
# HELP xorevia_request_duration Request latency histogram, microseconds
# TYPE xorevia_request_duration histogram
xorevia_request_duration_bucket{le=\"50\"} 1
xorevia_request_duration_bucket{le=\"100\"} 1
xorevia_request_duration_bucket{le=\"250\"} 2
xorevia_request_duration_bucket{le=\"500\"} 2
xorevia_request_duration_bucket{le=\"1000\"} 2
xorevia_request_duration_bucket{le=\"2500\"} 3
xorevia_request_duration_bucket{le=\"5000\"} 3
xorevia_request_duration_bucket{le=\"10000\"} 3
xorevia_request_duration_bucket{le=\"25000\"} 3
xorevia_request_duration_bucket{le=\"50000\"} 3
xorevia_request_duration_bucket{le=\"100000\"} 3
xorevia_request_duration_bucket{le=\"250000\"} 3
xorevia_request_duration_bucket{le=\"500000\"} 3
xorevia_request_duration_bucket{le=\"1000000\"} 3
xorevia_request_duration_bucket{le=\"+Inf\"} 4
xorevia_request_duration_count 4
xorevia_request_duration_sum 3002660
";
        let text = render_text();
        assert!(
            text.contains(expected),
            "实际：\n{text}\n期望包含：\n{expected}"
        );
        // `_sum` 必须是 40+120+2500+3000000 的真实累加，`_count` 必须是真实请求计数器
        assert_eq!(parse_series(&text, "xorevia_request_duration_sum"), 3_002_660);
        assert_eq!(parse_series(&text, "xorevia_request_duration_count"), 4);
        assert_eq!(parse_series(&text, "xorevia_requests_total"), 4);
    }

    #[test]
    fn le_labels_are_inclusive_upper_bounds() {
        let _g = test_guard();
        reset();
        // 边界值本身要算进自己的桶（`le` 是"小于等于"），否则累积序列会整体偏移一格
        for us in [250u64, 251, 2_499] {
            record_status(StatusCode::OK, us, 0, 0);
        }
        let cum = snapshot().cumulative_buckets();
        assert_eq!(cum[0], 0, "le=50 不该有观测");
        assert_eq!(cum[2], 1, "250 必须算进 le=250");
        assert_eq!(cum[3], 2, "251 必须落到 le=500");
        assert_eq!(cum[5], 3, "2499 必须落到 le=2500");
    }

    #[test]
    fn cumulative_buckets_never_go_backwards_for_arbitrary_input() {
        let _g = test_guard();
        reset();
        // 可复现的 splitmix64：覆盖 0、边界附近、远超上界三类极端，
        // 累积性（histogram_quantile 的前提）必须在任意输入下成立。
        let mut state = 0x2545_F491_4F6C_DD1Du64;
        for _ in 0..5_000 {
            state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^= z >> 31;
            record_status(StatusCode::OK, z % 4_000_000, 0, 0);
        }
        let s = snapshot();
        let cum = s.cumulative_buckets();
        for w in cum.windows(2) {
            assert!(w[0] <= w[1], "累积序列倒退：{cum:?}");
        }
        assert_eq!(
            cum[BUCKET_COUNT - 1],
            s.total,
            "溢出桶之前的累积和必须等于观测总数"
        );
        assert_eq!(s.buckets.iter().sum::<u64>(), s.total, "分桶必须守恒");

        // 文本侧同样要能被 histogram_quantile 直接消费
        let text = render_text();
        let buckets = parse_buckets(&text);
        assert_eq!(buckets.len(), BUCKET_COUNT, "15 个桶一个都不能少");
        assert_eq!(buckets[0].0, "50");
        assert_eq!(buckets.last().unwrap().0, "+Inf", "必须以 +Inf 收尾");
        for pair in buckets.windows(2) {
            assert!(
                pair[0].1 <= pair[1].1,
                "文本里 le={} 的 {} 比 le={} 的 {} 还小",
                pair[0].0,
                pair[0].1,
                pair[1].0,
                pair[1].1
            );
        }
        assert_eq!(
            buckets.last().unwrap().1,
            parse_series(&text, "xorevia_request_duration_count"),
            "le=\"+Inf\" 桶必须等于 _count"
        );
    }

    #[test]
    fn json_histogram_and_prometheus_text_agree() {
        let _g = test_guard();
        reset();
        for us in [10u64, 60, 700, 5_000_000] {
            record_status(StatusCode::OK, us, 0, 0);
        }
        let text = render_text();
        let v = render_json(1, 0, 0);
        let buckets = parse_buckets(&text);
        let items = v["histogram"]["buckets"]
            .as_array()
            .expect("JSON 必须给出直方图桶");
        assert_eq!(items.len(), buckets.len(), "两种形态的桶数必须一致");
        for (i, (le, cumulative)) in buckets.iter().enumerate() {
            assert_eq!(
                items[i]["le"].as_str(),
                Some(le.as_str()),
                "第 {i} 个桶标签"
            );
            assert_eq!(
                items[i]["cumulative"].as_u64(),
                Some(*cumulative),
                "第 {i} 个桶（le={le}）的累积值必须与文本一致"
            );
        }
        assert_eq!(
            v["histogram"]["count"].as_u64(),
            Some(parse_series(&text, "xorevia_request_duration_count"))
        );
        assert_eq!(
            v["histogram"]["sum_us"].as_u64(),
            Some(parse_series(&text, "xorevia_request_duration_sum"))
        );
        assert_eq!(v["histogram"]["metric"].as_str(), Some(DURATION_FAMILY));
        assert_eq!(v["histogram"]["unit"].as_str(), Some("microseconds"));
    }

    #[test]
    fn render_json_shape() {
        let _g = test_guard();
        reset();
        record(&resp(StatusCode::OK), 10);
        note_static_hit(true);
        note_not_modified();
        note_rate_limited();
        note_rejected_connection();
        note_upgrade();
        let v = render_json(1234, 2, 1);
        assert_eq!(v["requests"]["total"], 1);
        assert_eq!(v["static"]["from_memory"], 1);
        assert_eq!(v["static"]["not_modified"], 1);
        assert_eq!(v["rate_limited"], 1);
        assert_eq!(v["requests"]["connections"]["rejected"], 1);
        assert_eq!(v["upgrades"], 1);
        assert_eq!(v["uptime_ms"], 1234);
        assert!(v["latency_ms"]["p95"].is_number());
    }

    #[test]
    fn error_rate_and_empty_snapshot() {
        let _g = test_guard();
        reset();
        let s = snapshot();
        assert_eq!(s.total, 0);
        assert_eq!(s.avg_latency_ms(), 0.0);
        assert_eq!(s.percentile_ms(0.99), 0.0);
        assert_eq!(s.error_rate(), 0.0);
        record(&resp(StatusCode::BAD_REQUEST), 1);
        record(&resp(StatusCode::OK), 1);
        assert!((snapshot().error_rate() - 0.5).abs() < 1e-9);
    }

    #[test]
    fn status_class_index_is_bounded() {
        // 非法状态码也不应越界
        let _g = test_guard();
        reset();
        record(&resp(StatusCode::from_u16(700)), 5);
        assert_eq!(snapshot().total, 1);
        assert_eq!(snapshot().class_5xx, 1);
    }
}
