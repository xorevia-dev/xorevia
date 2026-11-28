//! SHA-256 与 HMAC-SHA256（FIPS 180-4 / RFC 2104），Retry 令牌的防伪原语。
//!
//! 自建而不引依赖：xorevia-h3 的身份是"纯零外部依赖的 QUIC 栈"，仓库已有
//! xorevia-basic-auth / xorevia-secure-link 各自持有 SHA-2 的先例（组件隔离，
//! 重复实现是既定模式）。正确性不靠"抄表没错"的自觉：`tests` 里把任意
//! 输入的摘要与 **xorevia-secure-link 的独立实现**逐一交叉验证（dev 依赖），
//! K/H 常量表抄错任何一位都会在交叉验证里现形。

/// SHA-256 摘要长度。
pub const SHA256_LEN: usize = 32;

/// 消息调度用的 K 常量：前 64 个素数的立方根小数部分（FIPS 180-4 §4.2.3）。
const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
    0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
    0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
    0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
    0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
    0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
    0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
    0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
    0xc67178f2,
];

/// 压缩函数初始哈希值：前 8 个素数的平方根小数部分（FIPS 180-4 §5.3.3）。
const H0: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
    0x5be0cd19,
];

/// SHA-256：任意输入 → 32 字节摘要。
pub fn sha256(data: &[u8]) -> [u8; SHA256_LEN] {
    let mut h = H0;
    // 填充：消息 + 0x80 + 零填充 + 64 位大端位长（FIPS 180-4 §5.1）
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut at = 0usize;
    while data.len() - at >= 64 {
        let mut chunk = [0u8; 64];
        chunk.copy_from_slice(&data[at..at + 64]);
        compress(&mut h, &chunk);
        at += 64;
    }
    // 尾块：剩余字节 + 0x80 + 零填充 + 长度；剩余 ≥ 56 字节时长度放不下，
    // 先压出当前块再补一个纯长度块。
    let mut chunk = [0u8; 64];
    let rem = data.len() - at;
    chunk[..rem].copy_from_slice(&data[at..]);
    chunk[rem] = 0x80;
    if rem >= 56 {
        compress(&mut h, &chunk);
        chunk = [0u8; 64];
    }
    chunk[56..64].copy_from_slice(&bit_len.to_be_bytes());
    compress(&mut h, &chunk);
    let mut out = [0u8; SHA256_LEN];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// 压缩一个 64 字节块（FIPS 180-4 §6.2.2）。
fn compress(h: &mut [u32; 8], block: &[u8; 64]) {
    let mut w = [0u32; 64];
    for (i, slot) in w.iter_mut().take(16).enumerate() {
        *slot = u32::from_be_bytes([
            block[i * 4],
            block[i * 4 + 1],
            block[i * 4 + 2],
            block[i * 4 + 3],
        ]);
    }
    for t in 16..64 {
        let s0 = w[t - 15].rotate_right(7) ^ w[t - 15].rotate_right(18) ^ (w[t - 15] >> 3);
        let s1 = w[t - 2].rotate_right(17) ^ w[t - 2].rotate_right(19) ^ (w[t - 2] >> 10);
        w[t] = w[t - 16]
            .wrapping_add(s0)
            .wrapping_add(w[t - 7])
            .wrapping_add(s1);
    }
    let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) =
        (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);
    for t in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let t1 = hh
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(K[t])
            .wrapping_add(w[t]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let t2 = s0.wrapping_add(maj);
        hh = g;
        g = f;
        f = e;
        e = d.wrapping_add(t1);
        d = c;
        c = b;
        b = a;
        a = t1.wrapping_add(t2);
    }
    h[0] = h[0].wrapping_add(a);
    h[1] = h[1].wrapping_add(b);
    h[2] = h[2].wrapping_add(c);
    h[3] = h[3].wrapping_add(d);
    h[4] = h[4].wrapping_add(e);
    h[5] = h[5].wrapping_add(f);
    h[6] = h[6].wrapping_add(g);
    h[7] = h[7].wrapping_add(hh);
}

/// HMAC-SHA256（RFC 2104）：`H(opad || H(ipad || msg))`。
pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; SHA256_LEN] {
    const BLOCK: usize = 64;
    let mut ipad = [0x36u8; BLOCK];
    let mut opad = [0x5cu8; BLOCK];
    // 密钥长于块长时先用 H 压缩（RFC 2104 §2）
    let mut key = key.to_vec();
    if key.len() > BLOCK {
        let digest = sha256(&key);
        key = digest.to_vec();
    }
    for i in 0..BLOCK {
        let kb = key.get(i).copied().unwrap_or(0);
        ipad[i] ^= kb;
        opad[i] ^= kb;
    }
    let mut inner = Vec::with_capacity(BLOCK + msg.len());
    inner.extend_from_slice(&ipad);
    inner.extend_from_slice(msg);
    let inner_digest = sha256(&inner);
    let mut outer = Vec::with_capacity(BLOCK + SHA256_LEN);
    outer.extend_from_slice(&opad);
    outer.extend_from_slice(&inner_digest);
    sha256(&outer)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// FIPS 180-4 的标准向量（"abc"）。
    #[test]
    fn sha256_of_abc_matches_fips_vector() {
        assert_eq!(
            hex(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    /// 空输入（哈希函数最常见的退化用例）。
    #[test]
    fn sha256_of_empty_input() {
        assert_eq!(
            hex(&sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    /// 与 xorevia-secure-link 的**独立实现**交叉验证：覆盖空/短/恰一块/
    /// 跨块/长输入与各种密钥长度（含长于块长的密钥）。任何一处 K/H 表、
    /// 轮函数或填充错误都会在这里现形。
    #[test]
    fn digests_agree_with_the_independent_secure_link_implementation() {
        let inputs: &[&[u8]] = &[
            b"",
            b"a",
            b"abc",
            b"0123456789abcdef0123456789abcdef",          // 恰 32 字节
            &[0x00u8; 55],                               // 尾块放得下填充
            &[0x41u8; 56],                               // 尾块放不下填充 → 补长度块
            &[0x42u8; 64],                               // 恰一块
            &[0x43u8; 65],                               // 一块 + 一字节
            &[0x7eu8; 1000],                             // 多块
        ];
        for input in inputs {
            assert_eq!(
                sha256(input),
                xorevia_secure_link::sha256(input),
                "SHA-256 与独立实现不一致（input len = {}）",
                input.len()
            );
        }
        let keys: &[&[u8]] = &[b"", b"k", &[0x11u8; 63], &[0x22u8; 64], &[0x33u8; 200]];
        for key in keys {
            for input in inputs {
                assert_eq!(
                    hmac_sha256(key, input),
                    xorevia_secure_link::hmac_sha256(key, input),
                    "HMAC 与独立实现不一致（key len = {}, input len = {}）",
                    key.len(),
                    input.len()
                );
            }
        }
    }

    /// 结构自检：HMAC 必须等于 `H(opad || H(ipad || msg))`（RFC 2104 §2 的定义）。
    #[test]
    fn hmac_matches_its_own_definition() {
        let key = b"retry-secret";
        let msg = b"a token payload";
        let mut ipad = [0x36u8; 64];
        let mut opad = [0x5cu8; 64];
        for i in 0..key.len() {
            ipad[i] ^= key[i];
            opad[i] ^= key[i];
        }
        let mut inner = ipad.to_vec();
        inner.extend_from_slice(msg);
        let mut outer = opad.to_vec();
        outer.extend_from_slice(&sha256(&inner));
        assert_eq!(hmac_sha256(key, msg), sha256(&outer));
    }
}
