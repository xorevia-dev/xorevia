//! 时间工具：HTTP 日期格式化/解析 + 秒级缓存日期（避免每请求重复格式化）。

use std::cell::RefCell;
use std::time::{SystemTime, UNIX_EPOCH};

use bytes::Bytes;

const SECS_PER_DAY: i64 = 86_400;
/// 1970-01-01 到 civil 算法纪元（0000-03-01）的天数偏移。
const DAYS_TO_EPOCH: i64 = 719_468;
const DAYS_PER_ERA: i64 = 146_097;

const WDAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// 当前 UNIX 秒（外部输入无关，仅内部使用，溢出时回退 0）。
#[inline]
pub fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// 当前毫秒时间戳，用于日志与耗时统计。
#[inline]
pub fn now_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// 由 UNIX 秒计算 (年, 月, 日, 时, 分, 秒, 星期索引)。
///
/// 采用 Howard Hinnant 的 civil_from_days 算法（无第三方日期库）。
pub fn breakdown(secs: i64) -> (i64, u32, u32, u32, u32, u32, usize) {
    let days = secs.div_euclid(SECS_PER_DAY);
    let tod = secs.rem_euclid(SECS_PER_DAY);

    let z = days + DAYS_TO_EPOCH;
    let era = if z >= 0 { z } else { z - (DAYS_PER_ERA - 1) } / DAYS_PER_ERA;
    let doe = (z - era * DAYS_PER_ERA) as u64; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y0 = yoe + (era as u64) * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    let y = if m <= 2 { y0 + 1 } else { y0 };

    let weekday = (days + 4).rem_euclid(7) as usize; // 0 = Sunday
    (
        y as i64,
        m as u32,
        d as u32,
        (tod / 3600) as u32,
        (tod / 60 % 60) as u32,
        (tod % 60) as u32,
        weekday,
    )
}

/// 由 (年, 月, 日) 反推 UNIX 日序号（用于日期解析）。
pub fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64; // [0, 399]
    let mp = if m > 2 { m - 3 } else { m + 9 } as u64; // [0, 11]
    let doy = (153 * mp + 2) / 5 + d as u64 - 1; // [0, 365]
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy; // [0, 146096]
    era * DAYS_PER_ERA + doe as i64 - DAYS_TO_EPOCH
}

/// 格式化为 IMF-fixdate：`Sun, 11 Oct 2026 12:34:56 GMT`。
pub fn format_http_date(secs: i64) -> String {
    let (y, m, d, hh, mm, ss, wd) = breakdown(secs);
    format!(
        "{}, {:02} {} {:04} {:02}:{:02}:{:02} GMT",
        WDAYS[wd],
        d,
        MONTHS[(m - 1) as usize],
        y,
        hh,
        mm,
        ss
    )
}

/// 把当前秒对应的日期字节追加到 `dst`，使用线程本地缓存，1 秒内不重复格式化。
pub fn write_date_now(dst: &mut Vec<u8>) {
    dst.extend_from_slice(cached_date_now().as_ref());
}

thread_local! {
    /// `(秒, 该秒的日期串)`，按秒失效。
    ///
    /// 存 `Bytes` 而不是 `String`：`Date` 每个响应都要写一次，若每次返回 `String`
    /// 就是每请求一次堆分配 + memcpy；`Bytes` 的 `clone` 只是引用计数递增。
    /// 又因为调用方拿的是同一块缓冲的共享所有权，这里**不能**再借用池化的头部缓冲
    /// （早先 `encoder::prepare` 把 256 字节的池缓冲 `Bytes::from` 走，池子每请求被
    /// 抽干一格，下一个 `take_head_buf` 只能 malloc）。
    static DATE_CACHE: RefCell<(i64, Bytes)> =
        const { RefCell::new((i64::MIN, Bytes::new())) };
}

/// 当前秒的缓存日期。克隆代价为一次原子引用计数递增。
pub fn cached_date_now() -> Bytes {
    let secs = now_secs();
    DATE_CACHE.with(|c| {
        let mut c = c.borrow_mut();
        if c.0 != secs {
            // 每秒一次：`format_http_date` 的 `String` 缓冲被 `Bytes` 直接接管，不复制
            c.1 = Bytes::from(format_http_date(secs));
            c.0 = secs;
        }
        c.1.clone()
    })
}

/// 解析 HTTP 日期（IMF-fixdate 为主，兼容无星期前缀形式）。
pub fn parse_http_date(input: &[u8]) -> Option<i64> {
    let s = std::str::from_utf8(input).ok()?.trim();
    // 去掉可能的星期前缀 "Sun, "
    let body = match s.find(", ") {
        Some(i) if i <= 4 => &s[i + 2..],
        _ => s,
    };
    let mut it = body.split_whitespace();
    let d: u32 = it.next()?.parse().ok()?;
    let m_name: &str = it.next()?;
    let m = MONTHS.iter().position(|x| x.eq_ignore_ascii_case(m_name))? as u32 + 1;
    let y: i64 = it.next()?.parse().ok()?;
    let time = it.next()?;
    let mut th = time.split(':');
    let hh: u32 = th.next()?.parse().ok()?;
    let mm: u32 = th.next()?.parse().ok()?;
    let ss: u32 = th.next().unwrap_or("0").parse().ok().unwrap_or(0);
    let days = days_from_civil(y, m, d);
    Some(days * SECS_PER_DAY + (hh as i64) * 3600 + (mm as i64) * 60 + ss as i64)
}

/// 把 `secs` 渲染成日志用的本地可读时间 `YYYY-MM-DD HH:MM:SS.mmm`。
pub fn format_log_time(secs: i64, millis: u32) -> String {
    let (y, m, d, hh, mm, ss, _) = breakdown(secs);
    format!("{y:04}-{m:02}-{d:02} {hh:02}:{mm:02}:{ss:02}.{millis:03}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_unix_epoch() {
        assert_eq!(format_http_date(0), "Thu, 01 Jan 1970 00:00:00 GMT");
    }

    #[test]
    fn formats_known_date() {
        // 2026-10-11 12:34:56 UTC
        let secs = days_from_civil(2026, 10, 11) * SECS_PER_DAY + 12 * 3600 + 34 * 60 + 56;
        assert_eq!(format_http_date(secs), "Sun, 11 Oct 2026 12:34:56 GMT");
    }

    #[test]
    fn leap_year_boundary() {
        // 2024-02-29 是合法日期，+1 天应为 03-01
        let secs = days_from_civil(2024, 2, 29) * SECS_PER_DAY + SECS_PER_DAY;
        let (y, m, d, ..) = breakdown(secs);
        assert_eq!((y, m, d), (2024, 3, 1));
    }

    #[test]
    fn roundtrip_parse() {
        let secs = days_from_civil(2026, 10, 11) * SECS_PER_DAY + 8 * 3600;
        let text = format_http_date(secs);
        assert_eq!(parse_http_date(text.as_bytes()), Some(secs));
        // 无星期前缀
        let no_wd = text.split_once(", ").unwrap().1;
        assert_eq!(parse_http_date(no_wd.as_bytes()), Some(secs));
    }

    #[test]
    fn known_historic_dates() {
        // 这些是广泛引用的 epoch 换算值，可验证 civil 算法偏移
        assert_eq!(
            format_http_date(1_000_000_000),
            "Sun, 09 Sep 2001 01:46:40 GMT"
        );
        assert_eq!(
            format_http_date(1_234_567_890),
            "Fri, 13 Feb 2009 23:31:30 GMT"
        );
        assert_eq!(
            format_http_date(2_000_000_000),
            "Wed, 18 May 2033 03:33:20 GMT"
        );
        // 1970 之前
        assert_eq!(format_http_date(-1), "Wed, 31 Dec 1969 23:59:59 GMT");
    }

    #[test]
    fn rejects_bad_dates() {
        assert!(parse_http_date(b"not a date").is_none());
        assert!(parse_http_date(b"Mon, 32 Xxx 2026 00:00:00 GMT").is_none());
    }

    #[test]
    fn cached_date_is_stable_within_second() {
        let mut buf = Vec::new();
        write_date_now(&mut buf);
        let a = String::from_utf8(buf.clone()).unwrap();
        write_date_now(&mut buf);
        assert!(buf.starts_with(a.as_bytes()));
    }

    /// 缓存的值必须是 `Bytes`（克隆只是引用计数），且与当场格式化的结果逐字节一致 ——
    /// `Date` 头的输出不允许因缓存而改变大小写、空格或星期前缀。
    #[test]
    fn cached_date_is_shared_bytes_and_byte_identical() {
        // 读秒与缓存刷新之间可能刚好跨秒，重试几次把这种偶然排除掉，保证断言是确定性的
        let mut settled = false;
        for _ in 0..4 {
            let before = now_secs();
            let a = cached_date_now();
            let b = cached_date_now();
            let after = now_secs();
            if before != after {
                continue; // 跨秒，重来
            }
            assert_eq!(a.as_ref(), format_http_date(before).as_bytes());
            assert_eq!(b.as_ref(), format_http_date(before).as_bytes());
            // 同一秒内两次取用必须共享同一块缓冲：这才叫"每请求只多一次引用计数"。
            // （比数据指针即可：两者等长且内容相同，指针相同就说明没有重新分配。）
            assert!(
                std::ptr::eq(a.as_ptr(), b.as_ptr()),
                "同秒内不该重新格式化/重新分配"
            );
            settled = true;
            break;
        }
        assert!(settled, "始终落不进同一秒（时钟异常）");

        // 追加写法与直接取用等价（`write_date_now` 只多一次 memcpy）
        let mut dst = Vec::new();
        write_date_now(&mut dst);
        assert_eq!(dst, format_http_date(now_secs()).as_bytes());
    }
}
