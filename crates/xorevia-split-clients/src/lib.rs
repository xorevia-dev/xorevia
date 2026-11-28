//! # xorevia-split-clients — 确定性客户端分流（Nginx `split_clients` 的等价物）
//!
//! ```nginx
//! split_clients "${remote_addr}AAA" $variant {
//!     50%     .one;
//!     50%     .two;
//! }
//! ```
//!
//! 同一个键永远落进同一个桶：这是 A/B 实验、灰度发布、租户分片的基础。
//! 本 crate 用与 nginx 同一个哈希口径（MurmurHash2，32 位、seed 0，然后 `% 10000`）
//! 和同样的"累加百分比"语义，因此**迁移前后的分流结果一致**（优点：不用重新分桶；
//! 缺点：也继承了它不是一个密码学哈希）。
//!
//! ## 与 nginx 的边界
//!
//! - 百分比以 0.01% 为最小单位（`50.25%` 可写），总和超过 100% 在**构造期**报错；
//! - 总和小于 100% 时，剩余比例映射到空串（与 nginx 的"没有命中任何 part"一致）；
//! - 键支持任意 `xorevia-vars` 模板（`$remote_addr`、`$http_x_tenant`、`"${uri}AAA"`），
//!   变量名/模板在构造期校验，拼错不会在请求路径上变成空串；
//! - 结果以 [`NamedSource`] 形式暴露，可直接给 `Headers::named` / `AccessLog` 使用。
//!
//! 明确不做：`geoip` 式的国家/地区库（需要外部数据文件），以及运行期动态改桶
//! （配置在启动期冻结，与整个框架一致）。

use std::fmt;
use std::sync::Arc;

use xorevia_vars::{Facts, NamedSource, Template};

/// 一个分桶：从 `cumulative_from`（不含）到 `cumulative_to`（含）之间落到 `value`。
#[derive(Clone, Debug, PartialEq, Eq)]
struct Part {
    cumulative_to: u32,
    value: String,
}

/// 构造期错误。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SplitError {
    /// 变量/模板非法
    BadKey(xorevia_vars::VarError),
    /// 变量名重复或非法
    BadName(String),
    /// 百分比不是有限数，或不在 0..=100
    BadPercent(String),
    /// 所有分桶加起来超过 100%
    OverHundred(u32),
    /// 没有定义任何分桶
    Empty,
}

impl fmt::Display for SplitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SplitError::BadKey(e) => write!(f, "split_clients 键模板错误: {e}"),
            SplitError::BadName(n) => write!(f, "split_clients 变量名非法或重复: {n:?}"),
            SplitError::BadPercent(p) => write!(f, "split_clients 百分比非法: {p}"),
            SplitError::OverHundred(n) => {
                write!(
                    f,
                    "split_clients 百分比总和超过 100%（{:.2}%）",
                    *n as f64 / 100.0
                )
            }
            SplitError::Empty => write!(f, "split_clients 没有定义任何分桶"),
        }
    }
}

impl std::error::Error for SplitError {}

/// 分流表构造器。
#[derive(Clone, Debug)]
pub struct SplitClients {
    name: String,
    key: Template,
    parts: Vec<Part>,
    cumulative: u32,
}

impl SplitClients {
    /// `split_clients "<key template>" $name { ... }` 的前半段。
    pub fn new(name: &str, key_template: &str) -> Result<SplitClients, SplitError> {
        if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            return Err(SplitError::BadName(name.to_string()));
        }
        let key = Template::compile(key_template).map_err(SplitError::BadKey)?;
        Ok(SplitClients {
            name: name.to_string(),
            key,
            parts: Vec::new(),
            cumulative: 0,
        })
    }

    /// 追加一个分桶：`percent` 取 0..=100，精度 0.01%。
    pub fn part(mut self, percent: f32, value: &str) -> Result<SplitClients, SplitError> {
        if !percent.is_finite() || !(0.0..=100.0).contains(&percent) {
            return Err(SplitError::BadPercent(percent.to_string()));
        }
        // 以 0.01% 为单位（与 nginx 的 10000 分桶一致）；四舍五入到 basis point
        let bp = (f64::from(percent) * 100.0).round() as u32;
        let next = self.cumulative.saturating_add(bp);
        if next > 10_000 {
            return Err(SplitError::OverHundred(next));
        }
        self.cumulative = next;
        self.parts.push(Part {
            cumulative_to: next,
            value: value.to_string(),
        });
        Ok(self)
    }

    /// 完成构造；没有任何桶直接报错（空表会让每个请求都拿到空串）。
    pub fn build(self) -> Result<SplitTable, SplitError> {
        if self.parts.is_empty() {
            return Err(SplitError::Empty);
        }
        Ok(SplitTable {
            name: self.name,
            key: self.key,
            parts: self.parts,
        })
    }
}

/// 编译好的分流表；实现 [`NamedSource`]，可在模板里写 `$name`。
#[derive(Clone, Debug)]
pub struct SplitTable {
    name: String,
    key: Template,
    parts: Vec<Part>,
}

impl SplitTable {
    /// 变量名（即 `split_clients ... $name` 里的 `name`）。
    pub fn name(&self) -> &str {
        &self.name
    }

    /// 给定请求事实，算出命中的桶值。键取不到时按空串哈希（nginx 同样会哈希空值）。
    pub fn pick(&self, facts: &Facts) -> &str {
        let key = self.key.render(facts, &|_| None);
        let bucket = murmur2(key.as_bytes()) % 10_000;
        self.parts
            .iter()
            .find(|p| bucket < p.cumulative_to)
            .map(|p| p.value.as_str())
            .unwrap_or("")
    }
}

impl NamedSource for SplitTable {
    fn names(&self) -> Vec<String> {
        vec![self.name.clone()]
    }

    fn is_defined(&self, name: &str) -> bool {
        name == self.name
    }

    fn value(&self, name: &str, facts: &Facts) -> Option<String> {
        (name == self.name).then(|| self.pick(facts).to_string())
    }
}

/// Nginx 的 `ngx_murmur_hash2`：32 位 MurmurHash2，seed 固定 0。
///
/// 这里按公开算法自行实现（不是从 nginx 源码拷贝）；空输入返回 0，非空输入的
/// 4 字节小组按小端读取，尾部 1..3 字节单独吸收。它只用于稳定分流，**不是**
/// 密码学哈希，不能用在校验/签名上。
pub fn murmur2(data: &[u8]) -> u32 {
    const M: u32 = 0x5bd1_e995;
    let mut h: u32 = data.len() as u32;
    let mut chunks = data.chunks_exact(4);
    for chunk in &mut chunks {
        let mut k = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        k = k.wrapping_mul(M);
        k ^= k >> 24;
        k = k.wrapping_mul(M);
        h = h.wrapping_mul(M);
        h ^= k;
    }
    let tail = chunks.remainder();
    match tail.len() {
        3 => {
            h ^= u32::from(tail[2]) << 16;
            h ^= u32::from(tail[1]) << 8;
            h ^= u32::from(tail[0]);
            h = h.wrapping_mul(M);
        }
        2 => {
            h ^= u32::from(tail[1]) << 8;
            h ^= u32::from(tail[0]);
            h = h.wrapping_mul(M);
        }
        1 => {
            h ^= u32::from(tail[0]);
            h = h.wrapping_mul(M);
        }
        _ => {}
    }
    h ^= h >> 13;
    h = h.wrapping_mul(M);
    h ^= h >> 15;
    h
}

/// 便捷：把一张表包成共享句柄（消费方只需要 `Arc<dyn NamedSource>`）。
pub fn shared(table: SplitTable) -> Arc<dyn NamedSource> {
    Arc::new(table)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn facts(addr: &str) -> Facts {
        Facts {
            remote_addr: addr.to_string(),
            ..Default::default()
        }
    }

    #[test]
    fn murmur2_anchors() {
        // 空输入：h = 0 ^ 0，尾部无字节，返回 0
        assert_eq!(murmur2(b""), 0);
        // 非空输入必须稳定且雪崩（相邻键不能拿到同一个结果）
        assert_eq!(murmur2(b"nginx"), murmur2(b"nginx"));
        assert_ne!(murmur2(b"nginx"), murmur2(b"nginX"));
        // 1/2/3 字节尾部都参与计算，且与补齐 0 的 4 字节结果不同
        for n in 1..=3 {
            let s = &b"abc"[..n];
            assert_ne!(murmur2(s), murmur2(&[s, &[0u8][..]].concat()), "{n}");
        }
    }

    #[test]
    fn buckets_are_deterministic_and_cover_the_range() {
        let t = SplitClients::new("variant", "$remote_addr")
            .unwrap()
            .part(50.0, "a")
            .unwrap()
            .part(50.0, "b")
            .unwrap()
            .build()
            .unwrap();
        let a1 = t.pick(&facts("10.0.0.1")).to_string();
        let a2 = t.pick(&facts("10.0.0.1")).to_string();
        assert_eq!(a1, a2, "同一个键必须稳定");
        assert!(a1 == "a" || a1 == "b");

        // 大样本必须两个桶都出现（不是"全落一个桶"的假实现）
        let mut seen_a = false;
        let mut seen_b = false;
        for i in 0..2000 {
            match t.pick(&facts(&format!("10.1.{}.{}", i / 250, i % 250))) {
                "a" => seen_a = true,
                "b" => seen_b = true,
                other => panic!("未知桶 {other}"),
            }
        }
        assert!(seen_a && seen_b);
    }

    #[test]
    fn remainder_maps_to_empty_string() {
        let t = SplitClients::new("v", "$remote_addr")
            .unwrap()
            .part(30.0, "only")
            .unwrap()
            .build()
            .unwrap();
        let mut empties = 0;
        for i in 0..1000 {
            if t.pick(&facts(&format!("192.0.2.{i}"))).is_empty() {
                empties += 1;
            }
        }
        assert!(empties > 0, "总和 30% 时必须有未命中的空值");
    }

    #[test]
    fn template_keys_and_headers_work() {
        let t = SplitClients::new("v", "$http_x_tenant")
            .unwrap()
            .part(100.0, "tenant")
            .unwrap()
            .build()
            .unwrap();
        let mut f = Facts::default();
        f.headers.insert("x-tenant", "acme");
        assert_eq!(t.value("v", &f).as_deref(), Some("tenant"));
        assert_eq!(t.value("other", &f), None);
    }

    #[test]
    fn invalid_percentages_and_names_are_rejected() {
        assert!(matches!(
            SplitClients::new("bad-name", "$uri"),
            Err(SplitError::BadName(_))
        ));
        let b = SplitClients::new("v", "$uri").unwrap();
        assert!(matches!(
            b.clone().part(101.0, "x"),
            Err(SplitError::BadPercent(_))
        ));
        assert!(matches!(
            b.part(60.0, "a").unwrap().part(50.0, "b"),
            Err(SplitError::OverHundred(_))
        ));
        assert!(matches!(
            SplitClients::new("v", "$typo"),
            Err(SplitError::BadKey(_))
        ));
        assert!(matches!(
            SplitClients::new("v", "$uri").unwrap().build(),
            Err(SplitError::Empty)
        ));
    }

    #[test]
    fn rounding_to_basis_points() {
        let t = SplitClients::new("v", "$uri")
            .unwrap()
            .part(0.25, "tiny")
            .unwrap()
            .build()
            .unwrap();
        // 0.25% = 25 bp；直接检查内部累计边界（同一 crate 的测试）
        assert_eq!(t.parts[0].cumulative_to, 25);
    }
}
