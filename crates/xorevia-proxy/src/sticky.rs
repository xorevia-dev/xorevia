//! 上游会话亲和（nginx `sticky cookie`）。
//!
//! nginx 的 `sticky cookie srv_id expires=1h domain=.example.com path=/;` 让同一个
//! 客户端**总是**回到同一台上游：选中的上游 ID 写进一个 Cookie，客户端下次带上它，
//! 代理就按这个 ID 直接选那一台。
//!
//! ## 与 nginx 的口径一致处
//!
//! - **上游 ID** = `md5(上游的 socket 地址)` 的十六进制（nginx 的
//!   `ngx_http_upstream_init_round_robin_sid`：MD5 摘要 → `ngx_hex_dump` → 32 位十六进制）。
//!   ID **不含端口以外的信息**，也不含权重，所以**换端口就换 ID**（与 nginx 一致）。
//! - Cookie 名默认 `route`（nginx 的 `sticky cookie` 默认名就是 `route`）。
//! - 写出的 Cookie 属性顺序与 nginx 一致：
//!   `name=sid; expires=…; max-age=…; domain=…; secure; httponly; samesite=…; path=…`
//! - **目标不可用时回退到正常选路**（nginx 找不到对应上游就按原算法选），
//!   并**清掉**那个陈旧的 Cookie（否则客户端会一直带着一个无效 ID）。
//!
//! ## 与 nginx 的差异
//!
//! - nginx 的 `sticky route $var`（按请求变量而非 Cookie 选路）与 `sticky learn`
//!   （从上游响应里学习会话）**未实现**：前者需要 nginx 的变量插值体系，
//!   后者要解析上游 `Set-Cookie` 并做关联学习，两者都不是本仓的当前目标。
//! - nginx 的会话 ID 也可以来自上游响应的 `Set-Cookie`（`learn` 模式），这里不学。

use xorevia_core::http::Response;
use xorevia_core::http::headers::KnownHeader;

/// 上游的会话 ID（nginx 的 `sid`）。
///
/// = `md5(上游地址)` 的十六进制表示（32 个小写十六进制字符）。
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ServerId(String);

impl ServerId {
    /// 由上游的 socket 地址计算 ID（nginx 的口径：MD5 + hex）。
    pub fn of_address(address: &str) -> ServerId {
        ServerId(crate::md5::hex_digest(address.as_bytes()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for ServerId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// `sticky cookie` 的配置。
#[derive(Clone, Debug)]
pub struct StickyCookie {
    /// Cookie 名（nginx 默认 `route`）。
    pub name: String,
    /// `expires`（秒）；`None` = 不写过期属性（会话 Cookie）。
    pub expires: Option<u64>,
    /// `domain`；`None` = 不写。
    pub domain: Option<String>,
    /// `path`；默认 `/`。
    pub path: String,
    /// `secure` 属性。
    pub secure: bool,
    /// `httponly` 属性。
    pub httponly: bool,
    /// `samesite`（`strict` / `lax` / `none`）；`None` = 不写。
    pub samesite: Option<String>,
}

impl Default for StickyCookie {
    fn default() -> StickyCookie {
        StickyCookie {
            name: "route".to_string(),
            expires: None,
            domain: None,
            path: "/".to_string(),
            secure: false,
            httponly: false,
            samesite: None,
        }
    }
}

impl StickyCookie {
    pub fn new() -> StickyCookie {
        StickyCookie::default()
    }

    /// Cookie 名（nginx 默认 `route`）。
    pub fn name(mut self, name: impl Into<String>) -> StickyCookie {
        self.name = name.into();
        self
    }

    /// `expires=N`（秒）；`None` = 会话 Cookie。
    pub fn expires(mut self, seconds: u64) -> StickyCookie {
        self.expires = Some(seconds);
        self
    }

    pub fn domain(mut self, domain: impl Into<String>) -> StickyCookie {
        self.domain = Some(domain.into());
        self
    }

    pub fn path(mut self, path: impl Into<String>) -> StickyCookie {
        self.path = path.into();
        self
    }

    pub fn secure(mut self, yes: bool) -> StickyCookie {
        self.secure = yes;
        self
    }

    pub fn httponly(mut self, yes: bool) -> StickyCookie {
        self.httponly = yes;
        self
    }

    pub fn samesite(mut self, value: impl Into<String>) -> StickyCookie {
        self.samesite = Some(value.into());
        self
    }

    /// 构造 `Set-Cookie` 的值。
    ///
    /// 属性顺序与 nginx 的 `ngx_http_upstream_sticky_cookie_insert` 一致：
    /// `name=sid` → `expires` → `max-age` → `domain` → `secure` → `httponly`
    /// → `samesite` → `path`。
    pub fn cookie_value(&self, id: &ServerId) -> String {
        let mut out = String::with_capacity(64);
        out.push_str(&self.name);
        out.push('=');
        out.push_str(id.as_str());
        if let Some(expires) = self.expires {
            out.push_str("; expires=");
            out.push_str(&http_date(now_secs() + expires));
            out.push_str("; max-age=");
            out.push_str(&expires.to_string());
        }
        if let Some(domain) = &self.domain {
            out.push_str("; domain=");
            out.push_str(domain);
        }
        if self.secure {
            out.push_str("; secure");
        }
        if self.httponly {
            out.push_str("; httponly");
        }
        if let Some(samesite) = &self.samesite {
            out.push_str("; samesite=");
            out.push_str(samesite);
        }
        out.push_str("; path=");
        out.push_str(&self.path);
        out
    }

    /// 从请求的 `Cookie` 头里取出本 Cookie 的值。
    pub fn read(&self, cookie_header: Option<&[u8]>) -> Option<String> {
        let raw = std::str::from_utf8(cookie_header?).ok()?;
        for part in raw.split(';') {
            let part = part.trim();
            let Some((name, value)) = part.split_once('=') else {
                continue;
            };
            if name.trim() == self.name {
                let value = value.trim();
                // 去掉可能的引号（`name="value"`）
                let value = value
                    .strip_prefix('"')
                    .and_then(|v| v.strip_suffix('"'))
                    .unwrap_or(value);
                if value.is_empty() {
                    return None;
                }
                return Some(value.to_string());
            }
        }
        None
    }
}

/// 把 `Set-Cookie` 追加到响应上（多值头用 `append`，不能 `insert` 覆盖别的 Cookie）。
pub fn attach(resp: &mut Response, value: &str) {
    resp.headers_mut()
        .append(KnownHeader::SetCookie, value.to_string());
}

/// 当前 Unix 秒（`std::time` 够用，不引第三方）。
fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// HTTP-date（`Thu, 31-Dec-37 23:55:55 GMT` 格式）。
fn http_date(secs: u64) -> String {
    const DAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let days = secs / 86_400;
    let rem = secs % 86_400;
    let (h, m, s) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    // 1970-01-01 是周四
    let weekday = (days + 4) % 7;
    let (year, month, day) = civil_from_days(days as i64);
    format!(
        "{}, {:02}-{}-{:04} {:02}:{:02}:{:02} GMT",
        DAYS[weekday as usize],
        day,
        MONTHS[(month - 1) as usize],
        year,
        h,
        m,
        s
    )
}

/// Unix 天数 → 公历年月日（Howard Hinnant 的算法）。
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_id_is_the_md5_hex_of_the_address() {
        // MD5("127.0.0.1:8080") 的十六进制
        let id = ServerId::of_address("127.0.0.1:8080");
        assert_eq!(id.as_str().len(), 32, "MD5 → 32 个十六进制字符");
        assert!(id.as_str().chars().all(|c| c.is_ascii_hexdigit()));
        // 稳定：同样的地址永远同一个 ID
        assert_eq!(id, ServerId::of_address("127.0.0.1:8080"));
        // 不同地址不同 ID
        assert_ne!(id, ServerId::of_address("127.0.0.1:8081"));
    }

    #[test]
    fn cookie_value_has_nginx_attribute_order() {
        let sticky = StickyCookie::new()
            .name("srv_id")
            .expires(3600)
            .domain(".example.com")
            .secure(true)
            .httponly(true)
            .samesite("lax");
        let id = ServerId::of_address("10.0.0.1:80");
        let value = sticky.cookie_value(&id);
        assert!(
            value.starts_with(&format!("srv_id={}", id.as_str())),
            "{value}"
        );
        assert!(value.contains("; expires="), "{value}");
        assert!(value.contains("; max-age=3600"), "{value}");
        assert!(value.contains("; domain=.example.com"), "{value}");
        assert!(value.contains("; secure"), "{value}");
        assert!(value.contains("; httponly"), "{value}");
        assert!(value.contains("; samesite=lax"), "{value}");
        assert!(value.ends_with("; path=/"), "{value}");
    }

    #[test]
    fn reads_the_cookie_back_out_of_the_header() {
        let sticky = StickyCookie::new().name("srv_id");
        assert_eq!(
            sticky.read(Some(b"a=1; srv_id=abc123; b=2")).as_deref(),
            Some("abc123")
        );
        assert_eq!(
            sticky.read(Some(b"srv_id=\"quoted\"")).as_deref(),
            Some("quoted")
        );
        assert_eq!(sticky.read(Some(b"other=1")), None);
        assert_eq!(sticky.read(None), None);
    }

    #[test]
    fn http_date_formats_like_nginx() {
        // 2038-01-19 03:14:07 GMT（nginx 的 expires 上限）
        assert_eq!(http_date(2_147_483_647), "Tue, 19-Jan-2038 03:14:07 GMT");
        assert_eq!(http_date(0), "Thu, 01-Jan-1970 00:00:00 GMT");
    }
}
