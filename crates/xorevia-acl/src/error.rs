//! 名单配置错误：全部是**装配期**错误（规则写错必须当场失败，而不是悄悄少一条规则）。

use std::fmt;

/// 名单/规则解析失败。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AclError {
    /// 出错时正在解析的原始输入。
    pub input: String,
    /// 为什么不行。
    pub why: String,
}

impl AclError {
    pub fn format(input: &str, why: &str) -> AclError {
        AclError {
            input: input.to_string(),
            why: why.to_string(),
        }
    }
}

impl fmt::Display for AclError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "名单配置非法 {:?}：{}", self.input, self.why)
    }
}

impl std::error::Error for AclError {}

/// 结果的别名。
pub type Result<T, E = AclError> = std::result::Result<T, E>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_text_points_at_the_offending_input() {
        let e = AclError::format("10.0.0.0/33", "前缀长度 33 超出该协议上限 32");
        let s = e.to_string();
        assert!(s.contains("10.0.0.0/33"), "{s}");
        assert!(s.contains("33"), "{s}");
    }
}
