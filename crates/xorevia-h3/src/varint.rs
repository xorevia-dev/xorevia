//! QUIC 变长整数（RFC 9000 §16）。
//!
//! 规则很窄，但每一处都是坑：
//!
//! - 首字节最高两位是"长度的以 2 为底的对数"：`00`/`01`/`10`/`11` → 1/2/4/8 字节，
//!   可用位相应为 6/14/30/62，上界 `4611686018427387903 = 2^62-1`。
//! - **不要求最小编码**（附录 A.1 明确 `0x25` 与 `0x4025` 都等于 37），
//!   唯一例外是 QUIC 帧的 Frame Type（§12.4 要求最短编码）——那是 M3 的事，这里如实放行。
//! - 长度位与数值位都是网络字节序（大端）。
//!
//! 这个编码被 QUIC 包/帧、传输参数、HTTP/3 帧与 QPACK 的多个字段共用，
//! 所以它独立成一个模块，而不是散在各处手写位移。

use std::fmt;

/// 可变长整数的最大可表示值：`2^62 - 1`（RFC 9000 §16 Table 4）。
pub const MAX: u64 = (1 << 62) - 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VarIntError {
    /// 输入不足：`需要 N 字节，只有 M 字节`。截断不是错误码，是"还没读完"，
    /// 上层据此继续读 —— 与"读出来就不合法"必须分开。
    Truncated { need: usize, have: usize },
    /// 值超出 62 位可用范围。
    OutOfRange(u64),
    /// 首字节声明了 0 个剩余字节之外的非法组合（不可能出现，留作显式分支）。
    BadLength(u8),
}

impl fmt::Display for VarIntError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            VarIntError::Truncated { need, have } => {
                write!(f, "变长整数需要 {need} 字节，只有 {have} 字节")
            }
            VarIntError::OutOfRange(v) => {
                write!(f, "值 {v} 超出 62 位范围（上限 {MAX}）")
            }
            VarIntError::BadLength(b) => write!(f, "首字节 {b:#04x} 的长度位不合法"),
        }
    }
}

impl std::error::Error for VarIntError {}

/// 已解码的变长整数（构造即保证 `<= MAX`，因此可以安全地按位取用）。
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct VarInt(u64);

impl VarInt {
    /// 从 `u64` 构造；超界返回 [`VarIntError::OutOfRange`]。
    pub fn new(v: u64) -> Result<VarInt, VarIntError> {
        if v > MAX {
            return Err(VarIntError::OutOfRange(v));
        }
        Ok(VarInt(v))
    }

    /// 编码所需字节数（1/2/4/8）。
    pub fn encoded_len(&self) -> usize {
        match self.0 {
            v if v < (1 << 6) => 1,
            v if v < (1 << 14) => 2,
            v if v < (1 << 30) => 4,
            _ => 8,
        }
    }

    pub fn get(&self) -> u64 {
        self.0
    }

    /// 追加编码到 `out`。选最短表示（规范允许非最短，但发出去没有理由不省字节）。
    pub fn write_to(&self, out: &mut Vec<u8>) {
        let v = self.0;
        match self.encoded_len() {
            1 => out.push(v as u8),
            2 => {
                let b = ((v as u16) | (0b01 << 14)).to_be_bytes();
                out.extend_from_slice(&b);
            }
            4 => {
                let b = ((v as u32) | (0b10 << 30)).to_be_bytes();
                out.extend_from_slice(&b);
            }
            _ => {
                let b = (v | (0b11 << 62)).to_be_bytes();
                out.extend_from_slice(&b);
            }
        }
    }

    /// 编码成一个独立 `Vec`（测试与诊断用）。
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(self.encoded_len());
        self.write_to(&mut v);
        v
    }
}

impl From<VarInt> for u64 {
    fn from(v: VarInt) -> u64 {
        v.0
    }
}

/// 从 `buf[at..]` 读一个变长整数，返回（值, 消耗字节数）。
///
/// 字节不够时返回 [`VarIntError::Truncated`]：调用方据此继续读，不当作协议错误。
pub fn read(buf: &[u8], at: usize) -> Result<(VarInt, usize), VarIntError> {
    let first = *buf
        .get(at)
        .ok_or(VarIntError::Truncated { need: 1, have: 0 })?;
    let len = 1usize << (first >> 6);
    let have = buf.len() - at;
    if have < len {
        return Err(VarIntError::Truncated { need: len, have });
    }
    let mut v: u64 = (first & 0x3f) as u64;
    for b in &buf[at + 1..at + len] {
        v = (v << 8) | *b as u64;
    }
    Ok((VarInt(v), len))
}

/// 是否用了最短编码。QUIC 的 Frame Type（RFC 9000 §12.4）要求最短，
/// 其余字段允许非最短，因此这个判定只在需要时调用，不在 `read` 里默认报错。
pub fn is_minimal(buf: &[u8], at: usize) -> Result<bool, VarIntError> {
    let (v, len) = read(buf, at)?;
    Ok(len == v.encoded_len())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 附录 A.1 的原文样例：这四组是规范给的，不是我们自己编的。
    #[test]
    fn rfc_appendix_a1_examples_decode() {
        let cases: &[(&[u8], u64)] = &[
            (
                &[0xc2, 0x19, 0x7c, 0x5e, 0xff, 0x14, 0xe8, 0x8c],
                151_288_809_941_952_652,
            ),
            (&[0x9d, 0x7f, 0x3e, 0x7d], 494_878_333),
            (&[0x7b, 0xbd], 15_293),
            (&[0x25], 37),
            // 规范明确：非最短编码合法，`0x4025` 同样是 37
            (&[0x40, 0x25], 37),
        ];
        for (bytes, want) in cases {
            let (v, used) = read(bytes, 0).expect("应当能解码");
            assert_eq!(v.get(), *want, "{bytes:x?}");
            assert_eq!(used, bytes.len(), "消耗字节数应当等于输入长度");
        }
    }

    #[test]
    fn table4_boundaries() {
        // 00→6 位、01→14 位、10→30 位、11→62 位；边界值两侧各测一次
        for (v, len) in [
            (0u64, 1),
            (63, 1),
            (64, 2),
            (16383, 2),
            (16384, 4),
            (1_073_741_823, 4),
            (1_073_741_824, 8),
            (MAX, 8),
        ] {
            let n = VarInt::new(v).expect("范围内");
            assert_eq!(n.encoded_len(), len, "{v} 应当编码成 {len} 字节");
            let bytes = n.to_bytes();
            let (back, used) = read(&bytes, 0).expect("回读");
            assert_eq!(back.get(), v);
            assert_eq!(used, bytes.len());
            assert!(is_minimal(&bytes, 0).expect("长度可判定"));
        }
    }

    #[test]
    fn over_sixty_two_bits_is_rejected_not_wrapped() {
        // 静默截断高位 = 把 2^62 变成 0，比报错危险得多
        assert_eq!(VarInt::new(MAX + 1), Err(VarIntError::OutOfRange(MAX + 1)));
        assert_eq!(
            VarInt::new(u64::MAX),
            Err(VarIntError::OutOfRange(u64::MAX))
        );
    }

    #[test]
    fn truncated_input_is_distinguishable_from_bad_input() {
        // 长包头里读到半个整数是"还没读完"，不是"对端违规"
        let e = read(&[0xc2, 0x19], 0).unwrap_err();
        assert_eq!(e, VarIntError::Truncated { need: 8, have: 2 });
        assert_eq!(
            read(&[], 0).unwrap_err(),
            VarIntError::Truncated { need: 1, have: 0 }
        );
    }

    #[test]
    fn offset_reading_skips_preceding_bytes() {
        let buf = [0xff, 0xff, 0x7b, 0xbd];
        let (v, used) = read(&buf, 2).expect("应当从偏移 2 读到");
        assert_eq!(v.get(), 15_293);
        assert_eq!(used, 2);
    }

    #[test]
    fn non_minimal_is_accepted_by_read_but_detectable() {
        assert!(read(&[0x40, 0x25], 0).is_ok(), "非最短编码合法");
        assert!(
            !is_minimal(&[0x40, 0x25], 0).expect("可判定"),
            "但能被识别出来"
        );
    }
}
