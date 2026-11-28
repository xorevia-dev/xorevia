//! QPACK 字符串的 Huffman 打包（RFC 9204 §4.1.2 直接复用 RFC 7541 附录 B 的码表）。
//!
//! 码表在 [`huffman_table`]，本文件只做"码表 ↔ 位流"的转换，与 `xorevia-h2` 的 HPACK
//! Huffman 是同一套算法。**这里刻意保留独立实现而不是让 `xorevia-h3` 依赖 `xorevia-h2`**：
//! h3 是零第三方依赖的协议层，而 h2 会带进 tokio/bytes/`xorevia-core`；同一份 257 条目码表
//! 是由 RFC 文本生成的常量，两处都用锚点测试钉住，改动时必须同步（见 `xorevia-h2` 同名文件）。
//!
//! RFC 7541 §5.2 的两条硬性规则在解码端强制：
//! - EOS（256 号符号）**不得**出现在字符串里，出现即 `QPACK_DECOMPRESSION_FAILED`；
//! - 末尾填充必须是 **1 位**、最多 7 个，且全部为 `1`（EOS 码的前缀）。
//!   其它填充（含 0 位、超过 7 位）一律按非法位流拒绝。

use std::fmt;
use std::sync::OnceLock;

use crate::huffman_table::{CODES, LENGTHS};

/// EOS 符号编号（码表最后一个）。
const EOS: usize = 256;
/// 树节点里表示"没有这个分支"。
const NONE: u16 = u16::MAX;
/// 非叶子节点在 `sym` 集合里的取值。
const LEAF_NONE: u16 = u16::MAX;

/// Huffman 位流非法。与"还没读完"无关：输入已经完整，是对端违反了编码规则。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HuffmanError {
    /// 位流里出现了码表没有的前缀（不可能由合法编码器产生）。
    InvalidCode,
    /// 出现了 EOS 符号（30 个 1），RFC 7541 §5.2 明确禁止。
    Eos,
    /// 末尾填充不是 1 或超过 7 位。
    BadPadding,
}

impl fmt::Display for HuffmanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HuffmanError::InvalidCode => write!(f, "Huffman 位流含无对应码的前缀"),
            HuffmanError::Eos => write!(f, "Huffman 位流含 EOS 符号（禁止）"),
            HuffmanError::BadPadding => write!(f, "Huffman 末尾填充不合规"),
        }
    }
}

impl std::error::Error for HuffmanError {}

struct Trie {
    /// 每个节点的两个子节点下标；`NONE` 表示该分支不存在。
    kids: Vec<[u16; 2]>,
    /// 叶子节点对应的符号；非叶子为 `LEAF_NONE`。
    sym: Vec<u16>,
}

impl Trie {
    fn build() -> Trie {
        let mut kids = vec![[NONE, NONE]];
        let mut sym = vec![LEAF_NONE];
        for symbol in 0..=EOS {
            let len = LENGTHS[symbol];
            let code = CODES[symbol];
            let mut node = 0usize;
            for shift in (0..len).rev() {
                let bit = ((code >> shift) & 1) as usize;
                let next = kids[node][bit];
                node = if next == NONE {
                    kids.push([NONE, NONE]);
                    sym.push(LEAF_NONE);
                    let idx = kids.len() - 1;
                    kids[node][bit] = idx as u16;
                    idx
                } else {
                    next as usize
                };
            }
            // 前缀码保证每个叶子只被一条码占用；仍做一次防御性检查
            debug_assert_eq!(sym[node], LEAF_NONE);
            sym[node] = symbol as u16;
        }
        Trie { kids, sym }
    }
}

fn trie() -> &'static Trie {
    static TRIE: OnceLock<Trie> = OnceLock::new();
    TRIE.get_or_init(Trie::build)
}

/// 解码一个 Huffman 字符串。
///
/// 路径不存在 → [`HuffmanError::InvalidCode`]；走到 EOS → [`HuffmanError::Eos`]；
/// 剩余位数/取值不合规 → [`HuffmanError::BadPadding`]。绝不"尽力而为"解出半截数据。
pub fn decode(src: &[u8]) -> Result<Vec<u8>, HuffmanError> {
    let trie = trie();
    let mut out = Vec::with_capacity(src.len() * 2);
    let mut node = 0usize;
    // 当前"半个符号"里已经消费的位数，以及这些位是否全为 1（用于校验填充）
    let mut partial = 0u32;
    let mut partial_all_ones = true;
    for &byte in src {
        for shift in (0..8).rev() {
            let bit = ((byte >> shift) & 1) as usize;
            if bit == 0 {
                partial_all_ones = false;
            }
            let next = trie.kids[node][bit];
            if next == NONE {
                return Err(HuffmanError::InvalidCode);
            }
            node = next as usize;
            partial += 1;
            let symbol = trie.sym[node];
            if symbol != LEAF_NONE {
                if symbol as usize == EOS {
                    return Err(HuffmanError::Eos);
                }
                out.push(symbol as u8);
                node = 0;
                partial = 0;
                partial_all_ones = true;
            }
        }
    }
    if partial > 0 {
        // 只剩填充：必须全是 1，且最多 7 位（8 位及以上只能是 EOS 或非法码）
        if !partial_all_ones || partial > 7 {
            return Err(HuffmanError::BadPadding);
        }
    }
    Ok(out)
}

/// 编码为 Huffman 位流（末尾按 RFC 7541 §5.2 用 `1` 填充到字节边界）。
pub fn encode(src: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(encoded_len(src));
    let mut cur: u32 = 0;
    let mut used: u8 = 0;
    for &byte in src {
        let len = LENGTHS[byte as usize];
        let code = CODES[byte as usize];
        for shift in (0..len).rev() {
            cur = (cur << 1) | ((code >> shift) & 1);
            used += 1;
            if used == 8 {
                out.push(cur as u8);
                cur = 0;
                used = 0;
            }
        }
    }
    if used > 0 {
        // 用 1 补满最后一个字节
        let pad = 8 - used;
        cur = (cur << pad) | ((1u32 << pad) - 1);
        out.push(cur as u8);
    }
    out
}

/// 给定字节串按 Huffman 编码后的字节数（用于判断"打包是否更短"）。
pub fn encoded_len(src: &[u8]) -> usize {
    let bits: usize = src.iter().map(|&b| LENGTHS[b as usize] as usize).sum();
    bits.div_ceil(8)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_anchors_match_the_rfc() {
        assert_eq!((CODES[0], LENGTHS[0]), (0x1ff8, 13));
        assert_eq!((CODES[b'a' as usize], LENGTHS[b'a' as usize]), (0x3, 5));
        assert_eq!((CODES[EOS], LENGTHS[EOS]), (0x3fff_ffff, 30));
        assert_eq!(
            (CODES[b'/' as usize], LENGTHS[b'/' as usize]),
            (0x18, 6),
            "RFC Appendix B 的示例：'/' 是 011000"
        );
    }

    #[test]
    fn rfc_example_www_example_com_round_trips_byte_exactly() {
        // RFC 7541 Appendix C.4.1 的 Huffman 编码结果（QPACK 复用同一码表）
        let plain = b"www.example.com";
        let want = [
            0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff,
        ];
        assert_eq!(encode(plain), want);
        assert_eq!(decode(&want).unwrap(), plain);
        assert_eq!(encoded_len(plain), want.len());
    }

    #[test]
    fn all_byte_values_round_trip() {
        let src: Vec<u8> = (0..=255u8).collect();
        let packed = encode(&src);
        assert_eq!(
            decode(&packed).unwrap(),
            src,
            "每个字节符号都必须可编码/解码"
        );
    }

    #[test]
    fn mixed_text_round_trips() {
        for text in [
            &b""[..],
            b"custom-key",
            b"custom-value",
            b"no-cache",
            b"application/json",
            b"accept-encoding: gzip, deflate",
            b"\xe4\xb8\xad\xe6\x96\x87 UTF-8",
        ] {
            let packed = encode(text);
            assert_eq!(decode(&packed).unwrap(), text, "文本 {text:?} 未能还原");
        }
    }

    #[test]
    fn eos_symbol_is_rejected() {
        // EOS 是 30 个 1：0xff 0xff 0xff 0xfc
        assert_eq!(decode(&[0xff, 0xff, 0xff, 0xfc]), Err(HuffmanError::Eos));
    }

    #[test]
    fn bad_padding_is_rejected() {
        // 'a' 的码是 00011（5 位），补 3 个 0 而不是 1 → 非法
        assert_eq!(decode(&[0x18]), Err(HuffmanError::BadPadding));
    }

    #[test]
    fn padding_longer_than_seven_bits_is_rejected() {
        // 8 个 1 已超过允许的 7 位填充（只能是 EOS 前缀）
        assert_eq!(decode(&[0xff]), Err(HuffmanError::BadPadding));
        assert_eq!(decode(&[0xff, 0xff]), Err(HuffmanError::BadPadding));
    }
}
