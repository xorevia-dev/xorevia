//! # xorevia-browser —— User-Agent 浏览器分类变量
//!
//! 对应 Nginx 的 `ngx_http_browser_module`。它不解析完整的 UA 数据库，
//! 只提供配置阈值所需的三类结果：
//!
//! - `$modern_browser`：命中 `modern` 规则且版本足够新时取配置值；
//! - `$ancient_browser`：命中 `ancient` 规则且版本足够旧时取配置值；
//! - `$msie`：UA 被判定为 Internet Explorer 时为 `"1"`，否则为空串。
//!
//! 结果实现 [`NamedSource`]，可直接交给 `Headers::named` 或
//! `AccessLog::with_source`，与 `geo` / `map` / `split_clients` 共用同一个消费接口。
//!
//! ## 判定范围
//!
//! 只识别 nginx 传统浏览器模块覆盖的五族：`msie` / `gecko` / `opera` /
//! `safari` / `chrome`。Chromium 内核的 Edge（`Edg/`）归入 `chrome`，但
//! 不承诺与任何第三方 UA 数据库逐条一致。UA 是客户端可任意伪造的文本，
//! 这里的结果只能用于展示/兼容策略，**不能作为权限判断**。

use std::cmp::Ordering;
use std::fmt;
use std::sync::Arc;

use xorevia_vars::{Facts, NamedSource};

/// nginx `modern_browser` / `ancient_browser` 支持的浏览器族。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Family {
    Msie,
    Gecko,
    Opera,
    Safari,
    Chrome,
}

impl Family {
    /// 解析 nginx 指令里的族名。
    pub fn parse(name: &str) -> Result<Family, BrowserError> {
        match name.to_ascii_lowercase().as_str() {
            "msie" => Ok(Family::Msie),
            "gecko" => Ok(Family::Gecko),
            "opera" => Ok(Family::Opera),
            "safari" => Ok(Family::Safari),
            "chrome" => Ok(Family::Chrome),
            other => Err(BrowserError::UnknownFamily(other.to_string())),
        }
    }

    /// nginx 指令里的族名。
    pub fn as_str(self) -> &'static str {
        match self {
            Family::Msie => "msie",
            Family::Gecko => "gecko",
            Family::Opera => "opera",
            Family::Safari => "safari",
            Family::Chrome => "chrome",
        }
    }
}

/// 构造期错误。配置写错在启动期失败，不把空串留到请求路径。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BrowserError {
    UnknownFamily(String),
    BadVersion(String),
    DuplicateRule(Family),
}

impl fmt::Display for BrowserError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BrowserError::UnknownFamily(name) => {
                write!(
                    f,
                    "未知浏览器族 {name:?}（支持 msie/gecko/opera/safari/chrome）"
                )
            }
            BrowserError::BadVersion(version) => {
                write!(f, "非法浏览器版本 {version:?}（只允许数字与点）")
            }
            BrowserError::DuplicateRule(family) => {
                write!(f, "浏览器族 {} 重复配置", family.as_str())
            }
        }
    }
}

impl std::error::Error for BrowserError {}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Version(Vec<u32>);

impl Version {
    fn parse(raw: &str) -> Result<Version, BrowserError> {
        let raw = raw.trim();
        if raw.is_empty()
            || raw.starts_with('.')
            || raw.ends_with('.')
            || raw
                .split('.')
                .any(|part| part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()))
        {
            return Err(BrowserError::BadVersion(raw.to_string()));
        }
        let parts = raw
            .split('.')
            .map(str::parse::<u32>)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| BrowserError::BadVersion(raw.to_string()))?;
        Ok(Version(parts))
    }

    fn cmp(&self, other: &Version) -> Ordering {
        let len = self.0.len().max(other.0.len());
        for i in 0..len {
            let a = self.0.get(i).copied().unwrap_or(0);
            let b = other.0.get(i).copied().unwrap_or(0);
            match a.cmp(&b) {
                Ordering::Equal => {}
                order => return order,
            }
        }
        Ordering::Equal
    }
}

#[derive(Clone, Debug)]
struct Rule {
    family: Family,
    version: Version,
}

/// 浏览器变量构造器。
#[derive(Clone, Debug)]
pub struct Browser {
    modern: Vec<Rule>,
    ancient: Vec<Rule>,
    modern_value: String,
    ancient_value: String,
}

impl Default for Browser {
    fn default() -> Browser {
        Browser::new()
    }
}

impl Browser {
    /// 空规则表：`$modern_browser` / `$ancient_browser` 均为空，`$msie` 仍可用。
    pub fn new() -> Browser {
        Browser {
            modern: Vec::new(),
            ancient: Vec::new(),
            modern_value: "1".to_string(),
            ancient_value: "1".to_string(),
        }
    }

    /// `modern_browser <family> <version>;`
    pub fn modern(mut self, family: Family, version: &str) -> Result<Browser, BrowserError> {
        push_rule(&mut self.modern, family, version)?;
        Ok(self)
    }

    /// `ancient_browser <family> <version>;`
    pub fn ancient(mut self, family: Family, version: &str) -> Result<Browser, BrowserError> {
        push_rule(&mut self.ancient, family, version)?;
        Ok(self)
    }

    /// `modern_browser_value <value>;`
    pub fn modern_value(mut self, value: &str) -> Browser {
        self.modern_value = value.to_string();
        self
    }

    /// `ancient_browser_value <value>;`
    pub fn ancient_value(mut self, value: &str) -> Browser {
        self.ancient_value = value.to_string();
        self
    }

    /// 完成构造。
    pub fn build(self) -> BrowserTable {
        BrowserTable {
            modern: self.modern,
            ancient: self.ancient,
            modern_value: self.modern_value,
            ancient_value: self.ancient_value,
        }
    }
}

fn push_rule(rules: &mut Vec<Rule>, family: Family, version: &str) -> Result<(), BrowserError> {
    if rules.iter().any(|r| r.family == family) {
        return Err(BrowserError::DuplicateRule(family));
    }
    rules.push(Rule {
        family,
        version: Version::parse(version)?,
    });
    Ok(())
}

/// 编译好的浏览器变量源。
#[derive(Clone, Debug)]
pub struct BrowserTable {
    modern: Vec<Rule>,
    ancient: Vec<Rule>,
    modern_value: String,
    ancient_value: String,
}

impl BrowserTable {
    /// 按变量名求值。
    pub fn value(&self, name: &str, facts: &Facts) -> Option<String> {
        let detected = detect(facts);
        match name {
            "modern_browser" => Some(
                if detected.as_ref().is_some_and(|(family, version)| {
                    self.modern
                        .iter()
                        .any(|r| r.family == *family && version.cmp(&r.version) != Ordering::Less)
                }) {
                    self.modern_value.clone()
                } else {
                    String::new()
                },
            ),
            "ancient_browser" => Some(
                if detected.as_ref().is_some_and(|(family, version)| {
                    self.ancient
                        .iter()
                        .any(|r| r.family == *family && version.cmp(&r.version) == Ordering::Less)
                }) {
                    self.ancient_value.clone()
                } else {
                    String::new()
                },
            ),
            "msie" => Some(
                if detected.is_some_and(|(family, _)| family == Family::Msie) {
                    "1".to_string()
                } else {
                    String::new()
                },
            ),
            _ => None,
        }
    }
}

impl NamedSource for BrowserTable {
    fn names(&self) -> Vec<String> {
        vec![
            "modern_browser".to_string(),
            "ancient_browser".to_string(),
            "msie".to_string(),
        ]
    }

    fn value(&self, name: &str, facts: &Facts) -> Option<String> {
        BrowserTable::value(self, name, facts)
    }
}

/// 共享句柄，交给 `Headers::named` / `AccessLog::with_source`。
pub fn shared(table: BrowserTable) -> Arc<dyn NamedSource> {
    Arc::new(table)
}

fn detect(facts: &Facts) -> Option<(Family, Version)> {
    let ua = facts
        .headers
        .get("user-agent")
        .map(|v| String::from_utf8_lossy(v))
        .unwrap_or_default()
        .into_owned();
    let ua = ua.as_str();

    if contains_ci(ua, "msie ")
        && let Some(v) = version_after(ua, "msie ")
    {
        return Some((Family::Msie, v));
    }
    if contains_ci(ua, "trident/")
        && let Some(v) = version_after(ua, "rv:")
    {
        return Some((Family::Msie, v));
    }
    if let Some(v) = version_after_any(ua, &["opr/", "opera/"]) {
        return Some((Family::Opera, v));
    }
    if let Some(v) = version_after_any(ua, &["chrome/", "crios/", "edg/"]) {
        return Some((Family::Chrome, v));
    }
    if contains_ci(ua, "safari/")
        && let Some(v) = version_after(ua, "version/")
    {
        return Some((Family::Safari, v));
    }
    if let Some(v) = version_after_any(ua, &["firefox/", "gecko/"])
        && !contains_ci(ua, "chrome/")
    {
        return Some((Family::Gecko, v));
    }
    None
}

fn contains_ci(haystack: &str, needle: &str) -> bool {
    find_ci(haystack, needle).is_some()
}

fn find_ci(haystack: &str, needle: &str) -> Option<usize> {
    let h = haystack.as_bytes();
    let n = needle.as_bytes();
    if n.is_empty() || h.len() < n.len() {
        return None;
    }
    h.windows(n.len()).position(|w| w.eq_ignore_ascii_case(n))
}

fn version_after_any(ua: &str, needles: &[&str]) -> Option<Version> {
    needles.iter().find_map(|needle| version_after(ua, needle))
}

fn version_after(ua: &str, needle: &str) -> Option<Version> {
    let start = find_ci(ua, needle)? + needle.len();
    let tail = &ua[start..];
    let end = tail
        .bytes()
        .position(|b| !(b.is_ascii_digit() || b == b'.'))
        .unwrap_or(tail.len());
    Version::parse(&tail[..end]).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn facts(ua: &str) -> Facts {
        let mut f = Facts::default();
        f.headers.insert("user-agent", ua);
        f
    }

    #[test]
    fn modern_and_ancient_thresholds_are_inclusive_and_exclusive() {
        let table = Browser::new()
            .modern(Family::Chrome, "100")
            .unwrap()
            .ancient(Family::Msie, "9")
            .unwrap()
            .modern_value("new")
            .ancient_value("old")
            .build();

        let chrome_100 = facts("Mozilla/5.0 Chrome/100.0.4896.60 Safari/537.36");
        assert_eq!(
            table.value("modern_browser", &chrome_100).as_deref(),
            Some("new")
        );
        let chrome_99 = facts("Mozilla/5.0 Chrome/99.0 Safari/537.36");
        assert_eq!(
            table.value("modern_browser", &chrome_99).as_deref(),
            Some("")
        );

        let ie8 = facts("Mozilla/5.0 (compatible; MSIE 8.0; Windows NT 6.1)");
        assert_eq!(table.value("ancient_browser", &ie8).as_deref(), Some("old"));
        assert_eq!(table.value("msie", &ie8).as_deref(), Some("1"));
        assert_eq!(table.value("msie", &chrome_100).as_deref(), Some(""));
    }

    #[test]
    fn recognizes_ie11_opera_safari_and_firefox() {
        let cases = [
            (
                "Mozilla/5.0 (Windows NT 6.3; Trident/7.0; rv:11.0) like Gecko",
                Family::Msie,
            ),
            ("Mozilla/5.0 OPR/95.0.0.0 Safari/537.36", Family::Opera),
            (
                "Mozilla/5.0 (Macintosh) Version/16.4 Safari/605.1.15",
                Family::Safari,
            ),
            (
                "Mozilla/5.0 (X11; Linux) Gecko/20100101 Firefox/118.0",
                Family::Gecko,
            ),
        ];
        for (ua, family) in cases {
            assert_eq!(detect(&facts(ua)).map(|x| x.0), Some(family), "{ua}");
        }
    }

    #[test]
    fn invalid_versions_and_duplicates_fail_at_construction() {
        assert!(matches!(
            Browser::new().modern(Family::Chrome, "10..1"),
            Err(BrowserError::BadVersion(_))
        ));
        let b = Browser::new().modern(Family::Chrome, "1").unwrap();
        assert!(matches!(
            b.clone().modern(Family::Chrome, "2"),
            Err(BrowserError::DuplicateRule(Family::Chrome))
        ));
        assert!(matches!(
            Family::parse("netscape"),
            Err(BrowserError::UnknownFamily(_))
        ));
        assert!(matches!(
            b.ancient(Family::Gecko, "x"),
            Err(BrowserError::BadVersion(_))
        ));
    }

    #[test]
    fn version_compare_pads_missing_components_with_zero() {
        assert_eq!(
            Version::parse("10")
                .unwrap()
                .cmp(&Version::parse("10.0.0").unwrap()),
            Ordering::Equal
        );
        assert_eq!(
            Version::parse("10.1")
                .unwrap()
                .cmp(&Version::parse("10.0.9").unwrap()),
            Ordering::Greater
        );
    }
}
