//! QUIC Retry（RFC 9000 §17.2.5 + RFC 9001 §5.8）与地址验证令牌。
//!
//! Retry 的用途（RFC 9000 §8.1.2）：服务端对新建连接的 Initial 回一个带一次性
//! 令牌的 Retry 包，客户端必须原样带回令牌重发 Initial——把"验证发起方真的
//! 能从该地址收包"的成本挪给客户端，抗源地址伪造的放大攻击。默认关
//! （nginx `quic_retry off`），由 `ServerConfig::with_quic_retry` 打开。
//!
//! 三块内容：
//! 1. **完整性标签**（§5.8）：`AES-128-GCM`（明文为空，AAD = 伪包）的 16 字节
//!    输出。密钥/nonce 是 RFC 派生好的常量，不需要现场 HKDF。AES-128 与
//!    GHASH 自建（零新依赖； xorevia-basic-auth 自建 SHA-2 的同一先例），
//!    由 RFC 9001 附录 A.4 的黄金向量逐字节钉死。
//! 2. [`write_retry`]：Retry 长头 + 令牌 + 完整性标签。注意 Retry **没有**
//!    Length、没有 Token Length——token 一直延伸到标签（§17.2.5）。
//! 3. [`RetryGuard`]：本端签发/校验令牌。令牌对客户端不透明（原样带回），
//!    布局由我们定义：HMAC-SHA256（防伪）+ 明文时间戳（新鲜度）+ odcid +
//!    retry SCID（把"这个令牌属于哪个连接"钉进令牌，服务端无需记状态）。
//!    不做重放缓存：Initial 重传合法复用同一令牌，新鲜度窗口（30s）内的
//!    重复是规范允许的（RFC 9000 §8.1.2 的服务端可以不记已用令牌）。
//!
//! 熵源定位：HMAC 密钥由操作系统 CSPRNG（getrandom）直接生成 32 字节。它防的是
//! "离线伪造令牌"（需要拿到 ≥1 个令牌样本逆推密钥），不是密码学鉴权——Retry
//! 令牌从来不是身份凭证，RFC 也只把它当地址验证。旧实现拿 RandomState 种子 ×
//! 纳秒时钟 × 计数器做哈希混合，全是可枚举/可复现的量，不能当 CSPRNG 用。

use std::net::SocketAddr;
use std::time::{SystemTime, UNIX_EPOCH};

use super::packet::VERSION_1;
use crate::sha256::hmac_sha256;

/// Retry 完整性标签长度（RFC 9000 §17.2.5.2）。
pub const RETRY_TAG_LEN: usize = 16;
/// 令牌新鲜度窗口（秒）：与 aioquic 的默认一致（30s）。
const TOKEN_LIFETIME_SECS: u64 = 30;

// ---------------------------------------------------------------- AES-128

/// AES S-box：`GF(2^8)` 乘法逆元 + 仿射变换（FIPS-197 §5.3.2）。
/// 编译期按定义算出来，不手抄 256 个常量（抄错一位就是无声的弱密码）。
const fn sbox(x: u8) -> u8 {
    // GF(2^8) 乘法（模 x^8+x^4+x^3+x+1）。
    // 用 u16 承载中间值：u8 的 `<< 1` 会静默丢掉溢出位，而这里必须
    // "先记下最高位、清掉它、再异或 0x1b"（u16 的移位保留 bit8，必须显式清）。
    const fn gf_mul(a: u8, b: u8) -> u8 {
        let mut a = a as u16;
        let mut b = b;
        let mut p = 0u16;
        while b != 0 {
            if b & 1 != 0 {
                p ^= a;
            }
            let hi = a & 0x80;
            a = (a << 1) & 0xff;
            if hi != 0 {
                a ^= 0x1b;
            }
            b >>= 1;
        }
        (p & 0xff) as u8
    }
    let mut inv = 0u8;
    if x != 0 {
        // 暴力求逆元：群恰有 255 个非零元，逆元可能就是 255 本身
        let mut y: u16 = 1;
        while y < 256 {
            if gf_mul(x, y as u8) == 1 {
                inv = y as u8;
                break;
            }
            y += 1;
        }
    }
    // 仿射变换：b'_i = b_i ^ b_{i+4} ^ b_{i+5} ^ b_{i+6} ^ b_{i+7} ^ c_i（c = 0x63）
    let mut s = 0u8;
    let mut i = 0;
    while i < 8 {
        let bit = ((inv >> i)
            ^ (inv >> ((i + 4) % 8))
            ^ (inv >> ((i + 5) % 8))
            ^ (inv >> ((i + 6) % 8))
            ^ (inv >> ((i + 7) % 8))
            ^ (0x63u8 >> i))
            & 1;
        s |= bit << i;
        i += 1;
    }
    s
}

/// 逆 S-box：解密方向不用，仅测试里用来交叉验证 S-box 的正确性。
#[cfg(test)]
const fn sbox_inverse(s: u8) -> u8 {
    let mut x = 0u8;
    loop {
        if sbox(x) == s {
            return x;
        }
        x += 1;
    }
}

/// AES-128 的轮密钥（11 × 16 字节）。
struct Aes128 {
    round_keys: [[u8; 16]; 11],
}

impl Aes128 {
    fn new(key: &[u8; 16]) -> Aes128 {
        // FIPS-197 §5.2：Rcon[j] = xtime 的 j-1 次幂
        const fn rcon(j: usize) -> u8 {
            let mut v = 1u8;
            let mut i = 1;
            while i < j {
                // 与 sbox 内同一套 xtime
                let hi = v & 0x80;
                v <<= 1;
                if hi != 0 {
                    v ^= 0x1b;
                }
                i += 1;
            }
            v
        }
        let mut round_keys = [[0u8; 16]; 11];
        round_keys[0].copy_from_slice(key);
        for round in 1..=10 {
            // 词级递推（FIPS-197 §5.2）：w[i] = w[i-4] ^ (i%4==0 ? g(w[i-1]) : w[i-1])。
            // 列 c 对应词 w[4*round + c]；g 变换**只作用于第 0 列**，
            // 其余列链式异或本列前一轮的词——逐列重复 g 是错的。
            // RotWord + SubWord + Rcon
            let mut t = [0u8; 4];
            t.copy_from_slice(&round_keys[round - 1][12..16]);
            t.rotate_left(1);
            for b in t.iter_mut() {
                *b = sbox(*b);
            }
            t[0] ^= rcon(round);
            for c in 0..4 {
                for r in 0..4 {
                    let prev = if c == 0 {
                        t[r]
                    } else {
                        round_keys[round][4 * (c - 1) + r]
                    };
                    round_keys[round][4 * c + r] = round_keys[round - 1][4 * c + r] ^ prev;
                }
            }
        }
        Aes128 { round_keys }
    }

    /// 加密一个块（列主序：`b[4c + r]` = state[r][c]）。
    fn encrypt_block(&self, block: &mut [u8; 16]) {
        // AddRoundKey(0)
        for i in 0..16 {
            block[i] ^= self.round_keys[0][i];
        }
        // 中间 9 轮（round key 1..=9）：直接迭代子密钥，别用下标循环
        for key in self.round_keys.iter().take(10).skip(1) {
            // SubBytes
            for b in block.iter_mut() {
                *b = sbox(*b);
            }
            // ShiftRows：行 r 左移 r（s[r][c] = b[4c + r]）
            let mut shifted = [0u8; 16];
            for c in 0..4 {
                for r in 0..4 {
                    shifted[4 * c + r] = block[4 * ((c + r) % 4) + r];
                }
            }
            // MixColumns（最后一轮没有）
            for c in 0..4 {
                let a = &shifted[4 * c..4 * c + 4];
                let xtime = |v: u8| (v << 1) ^ (((v >> 7) & 1) * 0x1b);
                let mul3 = |v: u8| xtime(v) ^ v;
                let t0 = xtime(a[0]) ^ mul3(a[1]) ^ a[2] ^ a[3];
                let t1 = a[0] ^ xtime(a[1]) ^ mul3(a[2]) ^ a[3];
                let t2 = a[0] ^ a[1] ^ xtime(a[2]) ^ mul3(a[3]);
                let t3 = mul3(a[0]) ^ a[1] ^ a[2] ^ xtime(a[3]);
                block[4 * c..4 * c + 4].copy_from_slice(&[t0, t1, t2, t3]);
            }
            // AddRoundKey
            for i in 0..16 {
                block[i] ^= key[i];
            }
        }
        // 最后一轮：SubBytes + ShiftRows + AddRoundKey（无 MixColumns）。
        // 注意 AddRoundKey 必须异或在**移位后**的状态上——异或进移位前的
        // block 再整体赋值会把它整个丢掉（第一轮实现踩过的坑）。
        for b in block.iter_mut() {
            *b = sbox(*b);
        }
        let mut shifted = [0u8; 16];
        for c in 0..4 {
            for r in 0..4 {
                shifted[4 * c + r] = block[4 * ((c + r) % 4) + r];
            }
        }
        for i in 0..16 {
            shifted[i] ^= self.round_keys[10][i];
        }
        *block = shifted;
    }
}

// ---------------------------------------------------------------- GHASH

/// `GF(2^128)` 乘法（NIST SP 800-38D 算法 1）：X 为乘数（按位从 MSB 扫）。
fn gf128_mul(x: u128, y: u128) -> u128 {
    // R = 0xe1 << 120
    const R: u128 = 0xe100_0000_0000_0000_0000_0000_0000_0000;
    let mut z = 0u128;
    let mut v = y;
    for i in 0..128 {
        if (x >> (127 - i)) & 1 == 1 {
            z ^= v;
        }
        // V 右移一位；LSB 为 1 时先异或 R（R 的最低有效位对应多项式的 x^128 项）
        let lsb = v & 1;
        v >>= 1;
        if lsb == 1 {
            v ^= R;
        }
    }
    z
}

/// AES-128-GCM 的 GHASH：只算 AAD（本模块的明文恒为空）。
fn ghash_aad(h: u128, aad: &[u8]) -> u128 {
    let mut y = 0u128;
    for chunk in aad.chunks(16) {
        let mut block = [0u8; 16];
        block[..chunk.len()].copy_from_slice(chunk);
        let v = u128::from_be_bytes(block);
        y = gf128_mul(y ^ v, h);
    }
    // len(A) || len(C)：C 为空，A 的位长放高 64 位
    let len_block = ((aad.len() as u64 * 8) as u128) << 64;
    gf128_mul(y ^ len_block, h)
}

/// Retry 完整性标签：`AES-128-GCM(K, N, plaintext="", AAD=pseudo)` 的 16 字节
/// 认证标签（RFC 9001 §5.8）。K/N 是 RFC 派生好的常量（§5.1 的
/// `HKDF-Expand-Label` 已在规范文本里算完，这里只做 AEAD）。
fn retry_integrity_tag(pseudo: &[u8]) -> [u8; 16] {
    const KEY: [u8; 16] = [
        0xbe, 0x0c, 0x69, 0x0b, 0x9f, 0x66, 0x57, 0x5a, 0x1d, 0x76, 0x6b, 0x54, 0xe3, 0x68,
        0xc8, 0x4e,
    ];
    const NONCE: [u8; 12] = [
        0x46, 0x15, 0x99, 0xd3, 0x5d, 0x63, 0x2b, 0xf2, 0x23, 0x98, 0x25, 0xbb,
    ];
    let aes = Aes128::new(&KEY);

    // H = E(K, 0^128)
    let mut zero = [0u8; 16];
    aes.encrypt_block(&mut zero);
    let h = u128::from_be_bytes(zero);

    // 12 字节 IV 时 J0 = IV || 0x00000001
    let mut j0 = [0u8; 16];
    j0[..12].copy_from_slice(&NONCE);
    j0[15] = 1;

    // S = GHASH_H(AAD || len(A)||0)
    let s = ghash_aad(h, pseudo);

    // tag = E(K, J0) ⊕ S——J0 **原值**（计数器 = 1），不递增。
    // 明文为空时 GCTR 退化为单块 E(K, J0)：递增后的 E(K, IV||…||2) 会得到
    // "看起来像标签的另一个值"（NIST GCM TC1：J0 版 = 58e2fcce…，递增版 =
    // 0388dace…，官方向量取前者；RFC 9001 A.4 的 Retry 标签同样实证）。
    aes.encrypt_block(&mut j0);
    let s_bytes = s.to_be_bytes();
    for i in 0..16 {
        j0[i] ^= s_bytes[i];
    }
    j0
}

// ---------------------------------------------------------------- 写 Retry 包

/// 写一个完整的 Retry 包：长头 + 令牌 + 16 字节完整性标签。
///
/// - `odcid` = 客户端 Initial 的 DCID（**只进伪包**参与完整性计算，不出现在
///   包头里——这正是标签把 Retry 绑定到"观察到的那条 Initial"的机制）；
/// - `dcid` = 包头的 DCID = 客户端的 SCID（Retry 以它寻址客户端）；
/// - `scid` = 服务端为本连接新选的 CID（客户端随令牌把它当新 DCID 用）；
/// - `unused` 是首字节低 4 位（规范不限定，RFC 9001 A.4 的示例取 0xF）。
pub fn write_retry(
    out: &mut Vec<u8>,
    odcid: &[u8],
    dcid: &[u8],
    scid: &[u8],
    token: &[u8],
    unused: u8,
) {
    let first = 0x80u8 | 0x40 | (3 << 4) | (unused & 0x0f);
    out.push(first);
    out.extend_from_slice(&VERSION_1.to_be_bytes());
    out.push(dcid.len() as u8);
    out.extend_from_slice(dcid);
    out.push(scid.len() as u8);
    out.extend_from_slice(scid);
    out.extend_from_slice(token);
    // 伪包 = ODCID 长度(1B) || ODCID || 上面这段包（RFC 9000 §17.2.5.2）
    let mut pseudo = Vec::with_capacity(1 + odcid.len() + out.len());
    pseudo.push(odcid.len() as u8);
    pseudo.extend_from_slice(odcid);
    pseudo.extend_from_slice(out);
    out.extend_from_slice(&retry_integrity_tag(&pseudo));
}

// ---------------------------------------------------------------- 令牌

/// Retry 令牌的签发/校验（服务端无状态：一切必要信息都在令牌里）。
///
const TOKEN_DOMAIN: &[u8] = b"xorevia-quic-retry-v1";
const MAX_CID_LEN: usize = 20;

/// 令牌布局（对客户端不透明，显式长度/地址字段消除切分歧义）：
/// `[domain][8B 时间戳（秒，BE）][16B HMAC-SHA256 截断][1B odcid_len][odcid]
///  [1B rcid_len][rcid][16B 对端地址][2B 对端端口（BE）]`
/// MAC 覆盖 `domain || 时间戳 || odcid_len || odcid || rcid_len || rcid ||
/// 对端地址 || 端口`——版本/用途与每个字段边界都钉进 MAC，持有合法令牌也
/// 不能通过重分区 CID 长度改写语义。对端地址同时明文携带（地址不是秘密），
/// 校验时先比对它再验 MAC，从而把"令牌被搬到别的连接上用"报成明确的
/// [`RetryTokenError::PeerMismatch`] 而不是笼统的 MAC 失败。
pub struct RetryGuard {
    secret: [u8; 32],
}

impl std::fmt::Debug for RetryGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // 密钥不进 Debug（与 xorevia-secure-link 的签名密钥同一纪律）
        f.debug_struct("RetryGuard").finish_non_exhaustive()
    }
}

/// 令牌校验失败的原因（拒绝时日志可用，不回给客户端——客户端只会重试）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RetryTokenError {
    /// 长度/形态不对（不是本实现发出的）。
    Malformed,
    /// MAC 不对（伪造或异端签发）。
    BadMac,
    /// 超出新鲜度窗口。
    Expired,
    /// 对端地址与签发时不一致（令牌被搬到别的连接上用）。
    PeerMismatch,
    /// 令牌里的 retry SCID 与新 Initial 的 DCID 不一致。
    CidMismatch,
}

impl RetryGuard {
    /// 用操作系统 CSPRNG 生成 32 字节 HMAC 密钥。
    ///
    /// 为什么不能用"时钟 + 计数器 + 哈希"混合：这些量全是可枚举/可复现的，
    /// 拿到少量令牌样本即可离线逆推密钥、伪造地址验证令牌，等于 Retry 闸门
    /// 形同虚设。getrandom 0.4 的 `fill` 直接向 OS 要 CSPRNG 字节；失败时
    /// panic——拿不到系统熵还继续签发令牌，比拒绝启动更危险。
    pub fn new_random() -> RetryGuard {
        let mut secret = [0u8; 32];
        getrandom::fill(&mut secret).expect("OS CSPRNG 不可用");
        RetryGuard { secret }
    }

    /// MAC 覆盖的内容（签发与校验必须走同一份拼接，字段顺序即协议）。
    fn mac_over(&self, ts: &[u8; 8], odcid: &[u8], rcid: &[u8], peer: &SocketAddr) -> [u8; 16] {
        let mut msg = Vec::with_capacity(TOKEN_DOMAIN.len() + 10 + odcid.len() + rcid.len() + 18);
        msg.extend_from_slice(TOKEN_DOMAIN);
        msg.extend_from_slice(ts);
        msg.push(odcid.len() as u8);
        msg.extend_from_slice(odcid);
        msg.push(rcid.len() as u8);
        msg.extend_from_slice(rcid);
        msg.extend_from_slice(&peer_addr_bytes(peer));
        msg.extend_from_slice(&peer.port().to_be_bytes());
        // HMAC-SHA256 输出 32 字节，令牌里取前 16 字节（截断到 128 位配合
        // 30s 窗口，在线枚举成本足够高；这是标准做法）
        let mac = hmac_sha256(&self.secret, &msg);
        let mut out = [0u8; 16];
        out.copy_from_slice(&mac[..16]);
        out
    }

    /// 当前 UNIX 秒（暴露给接线层做令牌新鲜度校验的时钟口径）。
    pub fn now_secs() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }

    /// 为一次 Retry 签发令牌：`odcid` = 客户端 Initial 的 DCID，
    /// `rcid` = 我们在 Retry 包里给的新 SCID，`peer` = 收到 Initial 的对端。
    pub fn mint(
        &self,
        odcid: &[u8],
        rcid: &[u8],
        peer: &SocketAddr,
    ) -> Result<Vec<u8>, RetryTokenError> {
        if odcid.is_empty() || odcid.len() > MAX_CID_LEN || rcid.is_empty() || rcid.len() > MAX_CID_LEN {
            return Err(RetryTokenError::Malformed);
        }
        let ts = Self::now_secs();
        let mac = self.mac_over(&ts.to_be_bytes(), odcid, rcid, peer);
        let mut token = Vec::with_capacity(TOKEN_DOMAIN.len() + 8 + 16 + 2 + odcid.len() + rcid.len() + 18);
        token.extend_from_slice(TOKEN_DOMAIN);
        token.extend_from_slice(&ts.to_be_bytes());
        token.extend_from_slice(&mac);
        token.push(odcid.len() as u8);
        token.extend_from_slice(odcid);
        token.push(rcid.len() as u8);
        token.extend_from_slice(rcid);
        token.extend_from_slice(&peer_addr_bytes(peer));
        token.extend_from_slice(&peer.port().to_be_bytes());
        Ok(token)
    }

    /// 校验客户端带回的令牌：`dcid` = 新 Initial 的 DCID（必须是签发时
    /// 给的 retry SCID）。成功时返回原始 odcid（供 `initial_keys` 与
    /// `original_destination_connection_id` 使用——带 Retry 的 Initial 用
    /// **原始** ODCID 派生密钥，不是 Retry 后的 DCID，RFC 9001 §5.2）。
    pub fn validate(
        &self,
        token: &[u8],
        peer: &SocketAddr,
        dcid: &[u8],
        now: u64,
    ) -> Result<Vec<u8>, RetryTokenError> {
        // 最短：domain + ts(8) + mac(16) + 两个非空 CID 及长度 + 对端地址(16) + 端口(2)
        if token.len() < TOKEN_DOMAIN.len() + 8 + 16 + 1 + 1 + 1 + 1 + 16 + 2 {
            return Err(RetryTokenError::Malformed);
        }
        let Some(payload) = token.strip_prefix(TOKEN_DOMAIN) else {
            return Err(RetryTokenError::Malformed);
        };
        // 顺序读取器：每次取走前 n 字节（带显式长度字段，无切分歧义）
        fn read<'a>(cur: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
            if cur.len() < n {
                return None;
            }
            let (head, rest) = cur.split_at(n);
            *cur = rest;
            Some(head)
        }
        let mut cur = payload;
        let Some(ts_bytes) = read(&mut cur, 8) else {
            return Err(RetryTokenError::Malformed);
        };
        let ts = u64::from_be_bytes(ts_bytes.try_into().expect("8 字节切片"));
        let Some(mac) = read(&mut cur, 16) else {
            return Err(RetryTokenError::Malformed);
        };
        let Some(odcid_len) = read(&mut cur, 1) else {
            return Err(RetryTokenError::Malformed);
        };
        let odcid_len = odcid_len[0] as usize;
        if odcid_len == 0 || odcid_len > MAX_CID_LEN {
            return Err(RetryTokenError::Malformed);
        }
        let Some(odcid) = read(&mut cur, odcid_len) else {
            return Err(RetryTokenError::Malformed);
        };
        let Some(rcid_len) = read(&mut cur, 1) else {
            return Err(RetryTokenError::Malformed);
        };
        let rcid_len = rcid_len[0] as usize;
        if rcid_len == 0 || rcid_len > MAX_CID_LEN {
            return Err(RetryTokenError::Malformed);
        }
        let Some(rcid) = read(&mut cur, rcid_len) else {
            return Err(RetryTokenError::Malformed);
        };
        let Some(peer_bytes) = read(&mut cur, 16) else {
            return Err(RetryTokenError::Malformed);
        };
        let Some(port_bytes) = read(&mut cur, 2) else {
            return Err(RetryTokenError::Malformed);
        };
        // 令牌必须恰好吃完（尾部多余字节 = 非本实现形态）
        if !cur.is_empty() {
            return Err(RetryTokenError::Malformed);
        }
        if rcid != dcid {
            return Err(RetryTokenError::CidMismatch);
        }
        // 对端比对：地址明文携带（不是秘密），不一致是明确可诊断的拒绝
        let mut token_peer = [0u8; 16];
        token_peer.copy_from_slice(peer_bytes);
        let token_port = u16::from_be_bytes([port_bytes[0], port_bytes[1]]);
        if token_peer != peer_addr_bytes(peer) || token_port != peer.port() {
            return Err(RetryTokenError::PeerMismatch);
        }
        // 常量时间比对 MAC（逐字节 XOR 累加，不短路——不给计时侧信道留口子）
        let expected = self.mac_over(&ts.to_be_bytes(), odcid, rcid, peer);
        let mut diff = 0u8;
        for (a, b) in mac.iter().zip(expected.iter()) {
            diff |= a ^ b;
        }
        if diff != 0 {
            return Err(RetryTokenError::BadMac);
        }
        // 新鲜度：签发时刻落在 [now-30, now+5]（允许时钟轻微回拨）
        if now.saturating_sub(ts) > TOKEN_LIFETIME_SECS || ts > now + 5 {
            return Err(RetryTokenError::Expired);
        }
        Ok(odcid.to_vec())
    }
}

/// 对端地址 → 稳定字节（v4 展开成 v4-mapped，令牌校验对两种形态一致）。
fn peer_addr_bytes(peer: &SocketAddr) -> [u8; 16] {
    use std::net::IpAddr;
    let mut out = [0u8; 16];
    match peer.ip() {
        IpAddr::V4(v4) => {
            out[10] = 0xff;
            out[11] = 0xff;
            out[12..16].copy_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            out.copy_from_slice(&v6.octets());
        }
    }
    out
}

// ---------------------------------------------------------------- 测试

#[cfg(test)]
mod tests {
    use super::*;
    use crate::quic::packet::{parse_long, PacketType};

    /// S-box 的三个锚点（FIPS-197 的定义性数值；0x53→0xED 是规范文档
    /// 常用的示例，0xCA 是它的乘法逆元——两者恰好互证）。
    #[test]
    fn sbox_matches_fips197_anchors() {
        assert_eq!(sbox(0x00), 0x63);
        assert_eq!(sbox(0x01), 0x7c);
        assert_eq!(sbox(0x53), 0xed);
        // 逆元与仿射互相印证：0x53 × 0xCA == 1（GF(2^8)）
        assert_eq!(sbox_inverse(0xed), 0x53);
        // 逆 S-box 互为反函数（逐字节全量校验）
        for x in 0..=255u8 {
            assert_eq!(sbox_inverse(sbox(x)), x, "S-box 必须是双射：{x:#04x}");
        }
    }


    /// 密钥扩展第一轮词（FIPS-197 附录 A.1 发布的 w4 = a0fafe17）。
    #[test]
    fn key_schedule_first_expansion_matches_fips197() {
        let key = [
            0x2bu8, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09,
            0xcf, 0x4f, 0x3c,
        ];
        let aes = Aes128::new(&key);
        assert_eq!(
            &aes.round_keys[1][0..4],
            &[0xa0u8, 0xfa, 0xfe, 0x17],
            "w4 = w0 ^ SubWord(RotWord(w3)) ^ Rcon(1)"
        );
    }

    /// AES-128 单块加密的 FIPS-197 C.1 向量。
    #[test]
    fn aes128_encrypt_block_matches_fips197() {
        let key = [
            0x00u8, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c,
            0x0d, 0x0e, 0x0f,
        ];
        let mut block = [
            0x00u8, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc,
            0xdd, 0xee, 0xff,
        ];
        Aes128::new(&key).encrypt_block(&mut block);
        assert_eq!(
            block,
            [
                0x69u8, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30, 0xd8, 0xcd, 0xb7, 0x80, 0x70,
                0xb4, 0xc5, 0x5a
            ]
        );
    }

    /// RFC 9001 附录 A.4 的黄金向量：完整的 36 字节 Retry 包逐字节复现。
    /// 这是端到端锚点——S-box、密钥扩展、GHASH、GCM 计数器任何一处出错，
    /// 标签都不会等于规范给出的 04a265ba…2496ba。
    #[test]
    fn retry_packet_matches_rfc9001_a4() {
        // A.4 的形态：Retry 的 DCID = 客户端 Original 的 SCID（本例为空）。
        // odcid（8394c8f03e515708）只进伪包参与完整性计算，不出现在包头里；
        // 它的绑定关系由 integrity_tag_binds_the_original_destination_cid 验证。
        let odcid = [0x83u8, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
        let scid = [0xf0u8, 0x67, 0xa5, 0x50, 0x2a, 0x42, 0x62, 0xb5];
        let token = b"token";

        let mut out = Vec::new();
        write_retry(&mut out, &odcid, &[], &scid, token, 0xf);
        // 伪包口径的完整性由标签本身钉死：odcid 进 pseudo（8 || 8394… || 包），
        // 若 write_retry 漏拼/拼错 pseudo，下面的标签字节不会成立。
        assert_eq!(
            out,
            [
                // 头 + 版本 + DCID(空) + SCID + token
                0xffu8, 0x00, 0x00, 0x00, 0x01, 0x00, 0x08, 0xf0, 0x67, 0xa5, 0x50, 0x2a, 0x42,
                0x62, 0xb5, 0x74, 0x6f, 0x6b, 0x65, 0x6e,
                // 完整性标签（RFC 9001 A.4）
                0x04u8, 0xa2, 0x65, 0xba, 0x2e, 0xff, 0x4d, 0x82, 0x90, 0x58, 0xfb, 0x3f, 0x0f,
                0x24, 0x96, 0xba,
            ]
        );
    }

    /// 伪包确实包含 ODCID：换一个 odcid，标签必须随之改变（否则完整性
    /// 保护就形同虚设——观察到的 Retry 能被原样重放给别的连接）。
    #[test]
    fn integrity_tag_binds_the_original_destination_cid() {
        let scid = [0xf0u8, 0x67, 0xa5, 0x50, 0x2a, 0x42, 0x62, 0xb5];
        let odcid = [0x83u8, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
        let mut out = Vec::new();
        write_retry(&mut out, &odcid, &[], &scid, b"token", 0xf);
        let tag = &out[out.len() - RETRY_TAG_LEN..];

        // 同一包体换一个 odcid 重签，标签必须不同——否则观察到的 Retry
        // 可以原样重放给别的连接，完整性保护形同虚设。
        let mut other = Vec::new();
        write_retry(
            &mut other,
            &[0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07],
            &[],
            &scid,
            b"token",
            0xf,
        );
        assert_ne!(
            &other[out.len() - RETRY_TAG_LEN..],
            tag,
            "不同 odcid 必须得出不同标签"
        );
        // 包头部分（不含标签）应当逐字节相同——odcid 只进伪包
        assert_eq!(
            &out[..out.len() - RETRY_TAG_LEN],
            &other[..other.len() - RETRY_TAG_LEN]
        );
    }

    /// 写出来的 Retry 必须能被自己的解析分支读回来（token = 标签之前的全部）。
    #[test]
    fn retry_packet_round_trips_through_our_parser() {
        let mut out = Vec::new();
        write_retry(
            &mut out,
            b"orig-odcid-00000000",  // 伪包里绑定的 ODCID
            b"odcid-00000000",       // 包头 DCID = 客户端的 SCID
            b"retry-scid-000000000", // 20 字节（CID 长度上限）
            b"tok-1234",
            0xf,
        );
        let h = parse_long(&out, 0).expect("Retry 必须可解析");
        assert_eq!(h.ty, PacketType::Retry);
        assert_eq!(h.dcid, b"odcid-00000000");
        assert_eq!(h.scid, b"retry-scid-000000000");
        assert_eq!(h.token, b"tok-1234");
        assert_eq!(h.end, out.len());
    }

    /// 令牌全生命周期：签发 → 校验通过（返回 odcid）→ 过期/换地址/换 DCID/
    /// 篡改/异端密钥全部拒绝。
    #[test]
    fn retry_token_lifecycle() {
        let guard = RetryGuard::new_random();
        let peer: SocketAddr = "203.0.113.7:4444".parse().unwrap();
        let odcid = b"client-odcid-1234".to_vec();
        let rcid = b"server-retry-cid-000".to_vec();

        let token = guard.mint(&odcid, &rcid, &peer).unwrap();
        let now = RetryGuard::now_secs();
        assert_eq!(
            guard.validate(&token, &peer, &rcid, now).unwrap(),
            odcid,
            "合法令牌必须原样交回 odcid"
        );

        // 窗口末端（30s）仍有效，31s 过期
        assert!(guard.validate(&token, &peer, &rcid, now + 30).is_ok());
        assert_eq!(
            guard.validate(&token, &peer, &rcid, now + 31),
            Err(RetryTokenError::Expired)
        );

        // 换地址：令牌被搬到别的连接上用
        let other: SocketAddr = "203.0.113.8:4444".parse().unwrap();
        assert_eq!(
            guard.validate(&token, &other, &rcid, now),
            Err(RetryTokenError::PeerMismatch)
        );

        // DCID 与令牌里的 retry SCID 不一致（客户端抄错了地址）
        assert_eq!(
            guard.validate(&token, &peer, b"other-cid", now),
            Err(RetryTokenError::CidMismatch)
        );

        // 篡改 MAC 字节：常量时间比对必须拒掉
        let mut tampered = token.clone();
        let mac_last = TOKEN_DOMAIN.len() + 8 + 15; // MAC 紧跟 domain 与时间戳
        tampered[mac_last] ^= 0x01;
        assert_eq!(
            guard.validate(&tampered, &peer, &rcid, now),
            Err(RetryTokenError::BadMac)
        );

        // 篡改对端端口明文：地址比对先于 MAC，报明确的 PeerMismatch
        let mut tampered = token.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert_eq!(
            guard.validate(&tampered, &peer, &rcid, now),
            Err(RetryTokenError::PeerMismatch)
        );

        // 异端密钥签发的令牌（重放别的服务端的令牌）
        let other_guard = RetryGuard::new_random();
        let foreign = other_guard.mint(&odcid, &rcid, &peer).unwrap();
        assert!(matches!(
            guard.validate(&foreign, &peer, &rcid, now),
            Err(RetryTokenError::BadMac) | Err(RetryTokenError::CidMismatch)
        ));

        // 截断/空令牌
        assert_eq!(
            guard.validate(&token[..20], &peer, &rcid, now),
            Err(RetryTokenError::Malformed)
        );
        assert_eq!(
            guard.validate(&[], &peer, &rcid, now),
            Err(RetryTokenError::Malformed)
        );
    }

    #[test]
    fn retry_token_binds_cid_lengths_and_rejects_invalid_cids() {
        let guard = RetryGuard::new_random();
        let peer: SocketAddr = "203.0.113.7:4444".parse().unwrap();
        assert!(matches!(
            guard.mint(b"", b"rcid", &peer),
            Err(RetryTokenError::Malformed)
        ));
        assert!(matches!(
            guard.mint(b"odcid", &[0u8; MAX_CID_LEN + 1], &peer),
            Err(RetryTokenError::Malformed)
        ));

        let token = guard.mint(b"abcd", b"efgh", &peer).unwrap();
        let now = RetryGuard::now_secs();
        let payload = token.strip_prefix(TOKEN_DOMAIN).unwrap();
        let mut forged = Vec::new();
        forged.extend_from_slice(TOKEN_DOMAIN);
        forged.extend_from_slice(&payload[..8]); // ts
        forged.extend_from_slice(&payload[8..24]); // 原 MAC
        forged.push(3);
        forged.extend_from_slice(b"abc");
        forged.push(5);
        forged.extend_from_slice(b"defgh");
        forged.extend_from_slice(&peer_addr_bytes(&peer));
        forged.extend_from_slice(&peer.port().to_be_bytes());
        assert_eq!(
            guard.validate(&forged, &peer, b"defgh", now),
            Err(RetryTokenError::BadMac),
            "重分区后的 odcid||rcid 即使相同，长度边界也必须通过 MAC 认证"
        );
    }

    /// Debug 不泄漏密钥（格式化输出进日志/panic 信息是令牌密钥最常见的泄露面）。
    #[test]
    fn debug_does_not_leak_the_secret() {
        let guard = RetryGuard::new_random();
        let rendered = format!("{guard:?}");
        assert!(!rendered.contains("secret"), "{rendered}");
        // finish_non_exhaustive 只输出结构体名与 " .. "，不带任何字段值
        assert_eq!(rendered.matches(&format!("{:?}", &guard.secret)).count(), 0);
    }

    /// 两个独立实例的令牌互不通用（异端拒绝依赖这一点）。
    #[test]
    fn two_guards_do_not_share_tokens() {
        let a = RetryGuard::new_random();
        let b = RetryGuard::new_random();
        let peer: SocketAddr = "203.0.113.7:4444".parse().unwrap();
        let odcid = b"odcid-1".to_vec();
        let rcid = b"rcid-000000000000000".to_vec();
        let now = RetryGuard::now_secs();
        let token = a.mint(&odcid, &rcid, &peer).unwrap();
        // b 校验 a 的令牌：MAC 不对（或布局巧合下切分不同）——总之不能过
        assert!(matches!(
            b.validate(&token, &peer, &rcid, now),
            Err(RetryTokenError::BadMac) | Err(RetryTokenError::Malformed)
        ));
    }
}
