//! 版本与发布分支线的判定（Nginx 的分支模型）。
//!
//! 为什么要有这个模块：版本号原先只写在各 crate 的 `Cargo.toml` 里（构建清单内嵌），
//! 门面再 `env!("CARGO_PKG_VERSION")` 取一次。那样**没有"哪条分支线在发布"这个概念** ——
//! 而 Nginx 的做法是两处正交的信息：
//!
//! 1. **一个版本文件**做唯一定义（Nginx 是 `src/core/nginx.h`，本仓库是 `src/VERSION`），
//!    二进制里的版本串由它编译期注入，不在代码里写死；
//! 2. **分支线由次版本号的奇偶决定**：奇数 = mainline（收新功能），偶数 = stable（只修 bug）。
//!    这条规则写在代码里而不是靠人记，是为了让"我在 mainline 上只该做 bugfix"这种约束可被检查。
//!
//! 预发布后缀走另一条正交轴（`dev`/`beta`），因为"分支线"讲的是维护承诺，
//! "预发布"讲的是同一版本序号的不同成熟度，两者混在一个字段里必然出现
//! `stable`  yet `1.26.0-beta.3` 这种自相矛盾的读法。
//!
//! 明确**不做**的两件事：
//!
//! - **不猜也不钳位**：`0.1`、`1.2.3.4`、`v1.2.3`、`0.1.0-beta` 之外的畸形串一律报错，
//!   而不是"尽力解析出看起来对的数"。版本串错了就该让构建/启动失败，悄悄修正会把
//!   发布产物标成它其实不是的那个版本。
//! - **不做版本比较/排序语义**：这里只需要"线 + 成熟度"两个分类，比较留给人和工具链。

use std::fmt;

/// 维护分支线（Nginx：mainline 收新功能，stable 只收 bugfix）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Line {
    /// 次版本号为奇数：新功能在这里演进。
    Mainline,
    /// 次版本号为偶数：只接受缺陷修复与安全更新。
    Stable,
}

impl Line {
    /// 次版本号的奇偶决定分支线（Nginx 的规则）。
    pub fn from_minor(minor: u16) -> Line {
        if minor % 2 == 1 {
            Line::Mainline
        } else {
            Line::Stable
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Line::Mainline => "mainline",
            Line::Stable => "stable",
        }
    }
}

/// 成熟度（与分支线正交）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stage {
    /// `-dev.N`：开发快照，不做兼容承诺。
    Dev,
    /// `-beta.N`：候选，接口可能仍变。
    Beta,
    /// 无预发布后缀：正式发布。
    Released,
    /// 带预发布后缀但不是已知标记（如 `-rc.1`）：如实保留原文，不归类成上面三种。
    Other,
}

/// 一个解析后的版本。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Release<'a> {
    pub major: u16,
    pub minor: u16,
    pub patch: u16,
    /// 预发布后缀原文（不含前导 `-`），正式发布为 `None`
    pub pre: Option<&'a str>,
    pub line: Line,
    pub stage: Stage,
    /// 系列名（`major.minor`），Nginx 的 `stable-1.26` 分支即按它命名
    pub series: String,
}

impl fmt::Display for Release<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)?;
        if let Some(p) = self.pre {
            write!(f, "-{p}")?;
        }
        write!(f, " ({}/{})", self.line.as_str(), stage_str(self.stage))
    }
}

fn stage_str(s: Stage) -> &'static str {
    match s {
        Stage::Dev => "dev",
        Stage::Beta => "beta",
        Stage::Released => "released",
        Stage::Other => "prerelease",
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReleaseError {
    /// 空串
    Empty,
    /// 不是 `MAJOR.MINOR.PATCH[-PRE]` 的四段形态
    BadShape,
    /// 某一段不是纯十进制数字（拒绝 `01`、`1x`、`+1` 这类写法）
    BadNumber(&'static str),
    /// 数字超出 u16
    OutOfRange(&'static str),
    /// 预发布后缀为空或含非法字符
    BadPrerelease,
}

impl fmt::Display for ReleaseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ReleaseError::Empty => write!(f, "版本串为空"),
            ReleaseError::BadShape => {
                write!(
                    f,
                    "版本串必须是 MAJOR.MINOR.PATCH[-PRE] 形态（不猜、不钳位）"
                )
            }
            ReleaseError::BadNumber(w) => write!(f, "{w} 段不是纯十进制数字"),
            ReleaseError::OutOfRange(w) => write!(f, "{w} 段超出 u16 范围"),
            ReleaseError::BadPrerelease => write!(f, "预发布后缀为空或含非法字符"),
        }
    }
}

impl std::error::Error for ReleaseError {}

/// 解析 `MAJOR.MINOR.PATCH[-PRE]`。
///
/// 只接受这一个形态：`0.1` 会失败（缺补丁段），`v0.1.0` 会失败（带前缀），
/// `0.1.0+build` 会失败（`+` 是构建元数据，发布产物不该靠它区分版本）。
pub fn parse(version: &str) -> Result<Release<'_>, ReleaseError> {
    let s = version.trim_ascii();
    if s.is_empty() {
        return Err(ReleaseError::Empty);
    }
    let (core, pre) = match s.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (s, None),
    };
    let parts: Vec<&str> = core.split('.').collect();
    let [ma, mi, pa] = parts.as_slice() else {
        return Err(ReleaseError::BadShape);
    };
    let major = num(ma, "MAJOR")?;
    let minor = num(mi, "MINOR")?;
    let patch = num(pa, "PATCH")?;
    let stage = match pre {
        None => Stage::Released,
        Some(p) => {
            if p.is_empty() || !p.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.') {
                return Err(ReleaseError::BadPrerelease);
            }
            // 取后缀的第一段做归类：`beta.3` 与 `beta3` 都算 beta
            let head = p.split('.').next().unwrap_or(p).to_ascii_lowercase();
            if head.starts_with("dev") {
                Stage::Dev
            } else if head.starts_with("beta") {
                Stage::Beta
            } else {
                Stage::Other
            }
        }
    };
    Ok(Release {
        major,
        minor,
        patch,
        pre,
        line: Line::from_minor(minor),
        stage,
        series: format!("{major}.{minor}"),
    })
}

/// 一段必须是纯 ASCII 十进制，且能用 u16 表示。
fn num(seg: &str, what: &'static str) -> Result<u16, ReleaseError> {
    if seg.is_empty() || !seg.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ReleaseError::BadNumber(what));
    }
    // 前导零不拒绝会掩盖手误（`0.01.0` 与 `0.1.0` 是两个不同的次版本号奇偶）
    if seg.len() > 1 && seg.starts_with('0') {
        return Err(ReleaseError::BadNumber(what));
    }
    seg.parse::<u16>()
        .map_err(|_| ReleaseError::OutOfRange(what))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn minor_parity_selects_the_line_like_nginx() {
        // 奇数 mainline、偶数 stable
        assert_eq!(Line::from_minor(1), Line::Mainline);
        assert_eq!(Line::from_minor(27), Line::Mainline);
        assert_eq!(Line::from_minor(0), Line::Stable);
        assert_eq!(Line::from_minor(26), Line::Stable);
        let m = parse("0.1.0").expect("合法");
        assert_eq!(
            (m.line, m.stage, m.series.as_str()),
            (Line::Mainline, Stage::Released, "0.1")
        );
        let s = parse("1.26.3").expect("合法");
        assert_eq!(
            (s.line, s.patch, s.series.as_str()),
            (Line::Stable, 3, "1.26")
        );
    }

    #[test]
    fn prerelease_is_a_separate_axis_from_the_line() {
        let b = parse("0.2.0-beta.3").expect("合法");
        assert_eq!(
            b.line,
            Line::Stable,
            "偶数次版本仍是 stable 线，与成熟度无关"
        );
        assert_eq!(b.stage, Stage::Beta);
        assert_eq!(b.pre, Some("beta.3"));
        let d = parse("0.1.0-dev.7").expect("合法");
        assert_eq!((d.line, d.stage), (Line::Mainline, Stage::Dev));
        // 未知后缀如实归类为 Other，而不是硬塞成 dev/beta
        assert_eq!(parse("0.1.0-rc.1").expect("合法").stage, Stage::Other);
        // 大小写不敏感
        assert_eq!(parse("0.1.0-BETA.2").expect("合法").stage, Stage::Beta);
    }

    #[test]
    fn display_carries_both_axes() {
        assert_eq!(
            parse("0.1.0").expect("合法").to_string(),
            "0.1.0 (mainline/released)"
        );
        assert_eq!(
            parse("1.26.0-beta.1").expect("合法").to_string(),
            "1.26.0-beta.1 (stable/beta)"
        );
    }

    #[test]
    fn malformed_input_errors_instead_of_guessing() {
        // 缺段、带前缀、多余段、构建元数据都不接受
        for bad in [
            "",
            "0.1",
            "1",
            "v0.1.0",
            "0.1.0.2",
            "0.1.0+build9",
            "0.1.0-",
        ] {
            assert!(parse(bad).is_err(), "{bad:?} 应当失败");
        }
        assert_eq!(parse(""), Err(ReleaseError::Empty));
        assert_eq!(parse("0.1"), Err(ReleaseError::BadShape));
        assert_eq!(parse("0.1.0-"), Err(ReleaseError::BadPrerelease));
        // 非十进制与前导零
        assert_eq!(parse("0.1x.0"), Err(ReleaseError::BadNumber("MINOR")));
        assert_eq!(
            parse("0.01.0"),
            Err(ReleaseError::BadNumber("MINOR")),
            "前导零会改变奇偶判读"
        );
        assert_eq!(parse("0.-1.0"), Err(ReleaseError::BadShape));
        // 超 u16
        assert_eq!(parse("0.70000.0"), Err(ReleaseError::OutOfRange("MINOR")));
    }

    #[test]
    fn surrounding_whitespace_is_tolerated_only_at_the_edges() {
        // 版本文件末尾几乎必然带换行；但内部空白仍是畸形
        assert_eq!(parse("  0.1.0\n").expect("应当可解").patch, 0);
        assert!(parse("0.1 .0").is_err());
    }
}
