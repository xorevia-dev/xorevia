//! Range 请求解析（`Range: bytes=...`）与 206/416 决策。
//!
//! 支持形式：`0-499`、`500-`、`-300`（后缀长度）。多区间按 RFC 9110 §14.2
//! 返回 `multipart/byteranges`；区间数超过 [`MAX_RANGES`] 时按规范允许的方式
//! **忽略 Range 返回 200**——上限用来挡住“一个请求制造上千段读”的放大攻击。

/// 单次请求最多服务多少个区间（超过则忽略 Range，回退 200）。
pub const MAX_RANGES: usize = 16;

/// 一个闭区间 `[start, end]`（含端点，均已相对总长度归一化）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ByteRange {
    pub start: u64,
    pub end: u64,
}

impl ByteRange {
    pub fn len(&self) -> u64 {
        self.end.saturating_sub(self.start) + 1
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// 解析结果。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RangeSpec {
    /// 无 Range 头
    None,
    /// 单个区间（原始值，未与总长度比对）
    Single(ByteRange),
    /// 多个区间（逐个与总长度比对后决定 206 单段还是 multipart）
    Multiple(Vec<ByteRange>),
    /// 语法非法（忽略 Range，返回 200）
    Invalid,
}

/// 最终判定。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Decision {
    /// 返回 200 全量
    Full,
    /// 返回 206，单个区间（已归一化）
    Partial(ByteRange),
    /// 返回 206，`multipart/byteranges`（已归一化，至少两段）
    Multipart(Vec<ByteRange>),
    /// 返回 416（区间越界）
    Unsatisfiable,
}

/// 解析 `Range` 头部值。
pub fn parse(header: &str) -> RangeSpec {
    let Some(unit) = header.split_once('=') else {
        return RangeSpec::Invalid;
    };
    let (unit_name, spec) = unit;
    if !unit_name.trim().eq_ignore_ascii_case("bytes") {
        // 仅支持 bytes 单位，其它单位按规范忽略
        return RangeSpec::Invalid;
    }
    let mut out = Vec::new();
    for part in spec.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        match parse_single(part) {
            Some(r) => out.push(r),
            None => return RangeSpec::Invalid,
        }
    }
    match out.len() {
        0 => RangeSpec::Invalid,
        1 => RangeSpec::Single(out[0]),
        _ => RangeSpec::Multiple(out),
    }
}

/// `0-499` / `500-` / `-300`。
fn parse_single(part: &str) -> Option<ByteRange> {
    let (a, b) = part.split_once('-')?;
    let a = a.trim();
    let b = b.trim();
    if a.is_empty() {
        // 后缀长度：-N
        let suffix: u64 = b.parse().ok()?;
        if suffix == 0 {
            return None;
        }
        return Some(ByteRange {
            start: u64::MAX, // 哨兵：由 resolve 依总长度换算
            end: suffix - 1,
        });
    }
    let start: u64 = a.parse().ok()?;
    if b.is_empty() {
        return Some(ByteRange {
            start,
            end: u64::MAX - 1, // 哨兵：开区间到末尾
        });
    }
    let end: u64 = b.parse().ok()?;
    if end < start {
        return None;
    }
    Some(ByteRange { start, end })
}

/// 与文件总长度比对，得出响应决策。
pub fn resolve(spec: &RangeSpec, total: u64) -> Decision {
    resolve_with(spec, total, MAX_RANGES)
}

/// 与 [`resolve`] 相同，但上限由调用方给定（门面暴露为 `ServeDir::max_ranges`，
/// 对应 nginx 的 `max_ranges` 指令）。`max_ranges == 0` 表示**完全忽略 Range**。
pub fn resolve_with(spec: &RangeSpec, total: u64, max_ranges: usize) -> Decision {
    if max_ranges == 0 {
        return Decision::Full;
    }
    let pick = |r: ByteRange| -> Option<ByteRange> {
        if total == 0 {
            return None;
        }
        // 后缀区间
        if r.start == u64::MAX {
            let len = (r.end + 1).min(total);
            return Some(ByteRange {
                start: total - len,
                end: total - 1,
            });
        }
        // 开区间到末尾
        if r.end >= u64::MAX - 1 {
            if r.start >= total {
                return None;
            }
            return Some(ByteRange {
                start: r.start,
                end: total - 1,
            });
        }
        if r.start >= total || r.start > r.end {
            return None;
        }
        Some(ByteRange {
            start: r.start,
            end: r.end.min(total - 1),
        })
    };

    match spec {
        RangeSpec::None => Decision::Full,
        RangeSpec::Invalid => Decision::Full,
        RangeSpec::Single(r) => match pick(*r) {
            Some(resolved) => {
                if resolved.len() == total {
                    Decision::Full
                } else {
                    Decision::Partial(resolved)
                }
            }
            None => Decision::Unsatisfiable,
        },
        RangeSpec::Multiple(list) => {
            if list.len() > max_ranges {
                // RFC 允许服务器忽略 Range；这里避免“一个请求 × 上千段读”的放大
                return Decision::Full;
            }
            let resolved: Vec<ByteRange> = list.iter().filter_map(|r| pick(*r)).collect();
            let merged = coalesce(resolved);
            match merged.len() {
                0 => Decision::Unsatisfiable,
                1 if merged[0].len() == total => Decision::Full,
                1 => Decision::Partial(merged[0]),
                _ => {
                    // 合并后的区间两两不重叠且不相邻，因此总字节恒不超过文件本身。
                    // 这里仍做一次 checked 求和：既明确“总响应字节预算”，也让未来
                    // 若放宽合并规则时不会悄悄制造 N×文件大小的放大响应。
                    let bytes = merged.iter().try_fold(0u64, |acc, r| acc.checked_add(r.len()));
                    match bytes {
                        Some(n) if n <= total => Decision::Multipart(merged),
                        _ => Decision::Full,
                    }
                }
            }
        }
    }
}

/// 合并重叠或首尾相邻的区间，消除重复读取与多段边界放大。
fn coalesce(mut ranges: Vec<ByteRange>) -> Vec<ByteRange> {
    ranges.sort_by_key(|r| (r.start, r.end));
    let mut out: Vec<ByteRange> = Vec::with_capacity(ranges.len());
    for r in ranges {
        match out.last_mut() {
            Some(last) if r.start <= last.end.saturating_add(1) => {
                last.end = last.end.max(r.end);
            }
            _ => out.push(r),
        }
    }
    out
}

/// 渲染 `Content-Range: bytes 0-499/1234`。
pub fn content_range(range: &ByteRange, total: u64) -> String {
    format!("bytes {}-{}/{total}", range.start, range.end)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_and_invalid_headers() {
        assert_eq!(parse(""), RangeSpec::Invalid);
        assert_eq!(parse("bytes"), RangeSpec::Invalid);
        assert_eq!(parse("seconds=1-2"), RangeSpec::Invalid);
        assert_eq!(parse("bytes=abc"), RangeSpec::Invalid);
        assert_eq!(parse("bytes=10-5"), RangeSpec::Invalid);
        let spec = parse("bytes=0-1");
        assert_eq!(spec, RangeSpec::Single(ByteRange { start: 0, end: 1 }));
        assert_eq!(
            resolve(&RangeSpec::Invalid, 100),
            Decision::Full,
            "非法 Range 应忽略而非报错"
        );
        assert_eq!(resolve(&RangeSpec::None, 100), Decision::Full);
    }

    #[test]
    fn closed_range() {
        let s = parse("bytes=0-499");
        assert_eq!(
            resolve(&s, 1000),
            Decision::Partial(ByteRange { start: 0, end: 499 })
        );
        // 越界端点被夹断
        assert_eq!(
            resolve(&parse("bytes=900-2000"), 1000),
            Decision::Partial(ByteRange {
                start: 900,
                end: 999
            })
        );
        // 完全越界
        assert_eq!(
            resolve(&parse("bytes=1000-1200"), 1000),
            Decision::Unsatisfiable
        );
    }

    #[test]
    fn open_ended_range() {
        assert_eq!(
            resolve(&parse("bytes=500-"), 1000),
            Decision::Partial(ByteRange {
                start: 500,
                end: 999
            })
        );
        assert_eq!(
            resolve(&parse("bytes=1000-"), 1000),
            Decision::Unsatisfiable
        );
    }

    #[test]
    fn suffix_range() {
        assert_eq!(
            resolve(&parse("bytes=-300"), 1000),
            Decision::Partial(ByteRange {
                start: 700,
                end: 999
            })
        );
        // 后缀超过总长度：等价于整个文件，降级为 200
        assert_eq!(resolve(&parse("bytes=-5000"), 1000), Decision::Full);
    }

    #[test]
    fn full_coverage_degrades_to_200() {
        assert_eq!(resolve(&parse("bytes=0-999"), 1000), Decision::Full);
        assert_eq!(resolve(&parse("bytes=0-"), 1000), Decision::Full);
        assert_eq!(resolve(&parse("bytes=-1000"), 1000), Decision::Full);
    }

    #[test]
    fn multiple_ranges_become_multipart() {
        let s = parse("bytes=0-99, 200-299");
        match &s {
            RangeSpec::Multiple(v) => assert_eq!(v.len(), 2),
            other => panic!("期望多区间，实际 {other:?}"),
        }
        assert_eq!(
            resolve(&s, 1000),
            Decision::Multipart(vec![
                ByteRange { start: 0, end: 99 },
                ByteRange {
                    start: 200,
                    end: 299
                },
            ])
        );
        // 首个越界时跳过它
        let s2 = parse("bytes=5000-6000, 10-20");
        assert_eq!(
            resolve(&s2, 1000),
            Decision::Partial(ByteRange { start: 10, end: 20 }),
            "只剩一段可满足时按普通 206 返回"
        );
        let s3 = parse("bytes=5000-6000, 9000-9999");
        assert_eq!(resolve(&s3, 1000), Decision::Unsatisfiable);

        // 重复/相邻区间必须合并，不能按原样放大成 multipart
        let s4 = parse("bytes=0-0, 0-0");
        assert_eq!(resolve(&s4, 1000), Decision::Partial(ByteRange { start: 0, end: 0 }));
        let s5 = parse("bytes=0-, 0-");
        assert_eq!(resolve(&s5, 1000), Decision::Full);
        let s6 = parse("bytes=0-9, 10-19, 18-29");
        assert_eq!(
            resolve(&s6, 1000),
            Decision::Partial(ByteRange { start: 0, end: 29 }),
            "重叠与相邻区间应合成一段"
        );
    }

    #[test]
    fn too_many_ranges_are_ignored_not_amplified() {
        let list = (0..MAX_RANGES + 1)
            .map(|i| format!("{i}-{i}"))
            .collect::<Vec<_>>()
            .join(",");
        let s = parse(&format!("bytes={list}"));
        assert_eq!(
            resolve(&s, 1000),
            Decision::Full,
            "超过上限的多区间必须整体忽略，回退 200"
        );
    }

    #[test]
    fn sixteen_overlapping_full_file_ranges_collapse_to_full_response() {
        let header = format!("bytes={}", vec!["0-999"; MAX_RANGES].join(","));
        assert_eq!(
            resolve(&parse(&header), 1000),
            Decision::Full,
            "16 份全文件区间只能服务一次完整表示，不能放大成 16 倍读取"
        );
    }

    #[test]
    fn content_range_header() {
        assert_eq!(
            content_range(&ByteRange { start: 0, end: 499 }, 1234),
            "bytes 0-499/1234"
        );
    }

    #[test]
    fn length_math() {
        let r = ByteRange { start: 10, end: 19 };
        assert_eq!(r.len(), 10);
        assert!(!r.is_empty());
        assert_eq!(ByteRange { start: 5, end: 5 }.len(), 1);
    }

    #[test]
    fn zero_length_file_is_unsatisfiable_for_any_range() {
        assert_eq!(resolve(&parse("bytes=0-10"), 0), Decision::Unsatisfiable);
    }

    #[test]
    fn tolerant_whitespace_forms() {
        // 宽松容忍空白（包含区间内部），但不允许非数字
        assert_eq!(
            parse(" bytes = 10 - 20 "),
            RangeSpec::Single(ByteRange { start: 10, end: 20 })
        );
        assert_eq!(
            parse("bytes= 10-20 "),
            RangeSpec::Single(ByteRange { start: 10, end: 20 })
        );
        assert_eq!(parse("bytes= 1 0 - 2 0 "), RangeSpec::Invalid);
    }
}
