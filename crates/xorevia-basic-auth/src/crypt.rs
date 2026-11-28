//! `crypt(3)` 的自研实现：MD5-crypt（`$1$`）与 SHA-crypt（`$5$` / `$6$`）。
//!
//! 声明见 nginx/Apache 的 htpasswd 生态：`htpasswd -m` 产 `$apr1$`（见 [`super::md5`]），
//! `htpasswd -2` 产 `$2y$`（bcrypt，见 [`super::bcrypt`]），而 `crypt(3)` 本体产
//! `$1$` / `$5$` / `$6$`。这三者**都不需要平台 libc**：算法是公开规格，
//! 这里各自实现一份，避免 `crypt_r` 在 Windows 上根本不存在的问题。
//!
//! 三个算法的共同形状：
//! 1. 首轮摘要把 `password + salt + password` 与 salt 搅在一起；
//! 2. 一个成本循环（MD5-crypt 1000 轮、SHA-crypt 5000 轮或 `rounds=N`）；
//! 3. 摘要按 **crypt 字母表**（`./0-9A-Za-z`，注意与 bcrypt 的 `./A-Za-z0-9` 不同）
//!    以特定的 24 位分组顺序输出。
//!
//! 参考实现：FreeBSD `lib/libcrypt/crypt-md5.c`（Poul-Henning Kamp）、
//! Ulrich Drepper 的 SHA-crypt 规格（`sha256-crypt.c` / `sha512-crypt.c`）。
//! 测试向量全部由 `openssl passwd -1 / -5 / -6` 生成，逐条对拍。

use super::md5::md5;
use super::sha2::{sha256, sha512};

/// crypt 字母表：`./0-9A-Za-z`。
///
/// **不是** bcrypt 的 `./A-Za-z0-9`，也**不是**标准 base64 —— 认错字母表会得到
/// 长度正确但内容全错的摘要。
pub const CRYPT_ALPHABET: &[u8; 64] =
    b"./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

/// `b64_from_24bit`：把 `b2<<16 | b1<<8 | b0` 的低 `n` 个 6 位组按低位优先输出。
fn b64_from_24bit(b2: u8, b1: u8, b0: u8, n: usize, out: &mut String) {
    let mut w = (u32::from(b2) << 16) | (u32::from(b1) << 8) | u32::from(b0);
    for _ in 0..n {
        out.push(CRYPT_ALPHABET[(w & 0x3f) as usize] as char);
        w >>= 6;
    }
}

// ---------------------------------------------------------------------------
// MD5-crypt（`$1$`）
// ---------------------------------------------------------------------------

/// MD5-crypt：`$1$<salt>$<22 字符摘要>`。salt 最多 8 字符，超出部分被忽略。
///
/// 算法（FreeBSD `crypt-md5.c`）：
/// 1. `A = MD5(pw + "$1$" + salt)`；
/// 2. `B = MD5(pw + salt + pw)`，然后把 `B` 按 `len(pw)` 字节重复喂给 `A`；
/// 3. 再按 `len(pw)` 的每一位（从高到低）追加一个字节：该位为 1 加 `B[0]`，否则加 `pw[0]`；
/// 4. `A` 定稿后跑 1000 轮，每轮的拼接顺序由轮次的奇偶与 `%3` / `%7` 决定；
/// 5. 摘要以 (0,6,12) / (1,7,13) / (2,8,14) / (3,9,15) / (4,10,5) / (11) 的
///    24 位交错顺序编码成 22 个字符。
pub fn md5_crypt(password: &[u8], salt: &str) -> String {
    let pw = password;
    // salt 只取前 8 个字节
    let salt_bytes = {
        let mut s: Vec<u8> = salt.bytes().take(8).collect();
        s.truncate(8);
        s
    };

    // 1) A = MD5(pw + "$1$" + salt)
    let mut a_input = Vec::with_capacity(pw.len() + 3 + salt_bytes.len());
    a_input.extend_from_slice(pw);
    a_input.extend_from_slice(b"$1$");
    a_input.extend_from_slice(&salt_bytes);

    // 2) B = MD5(pw + salt + pw)
    let mut b_input = Vec::with_capacity(pw.len() * 2 + salt_bytes.len());
    b_input.extend_from_slice(pw);
    b_input.extend_from_slice(&salt_bytes);
    b_input.extend_from_slice(pw);
    let b = md5(&b_input);

    //   把 B 按 len(pw) 字节重复喂进去（整块 16 字节，末块取剩余）
    let mut rest = pw.len();
    while rest > 0 {
        let take = rest.min(16);
        a_input.extend_from_slice(&b[..take]);
        rest -= take;
    }

    // 3) "Then something really weird..."：按 len(pw) 的二进制位追加 1 字节。
    //    位为 1 时追加的是 **0x00** —— `crypt-md5.c` 在这之前
    //    `memset(final, 0, sizeof(final))` 清掉了 `B`，OpenSSL 的 `md5crypt`
    //    同样做了 `OPENSSL_cleanse`。**apr1 不做这个清零**（追加 `B[0]`），
    //    所以 `$1$` 与 `$apr1$` 在这一步是**(正确地)不同**的；
    //    照抄 apr1 的写法会让 `$1$` 全线算错。
    let mut bits = pw.len();
    while bits > 0 {
        if bits & 1 == 1 {
            a_input.push(0);
        } else if !pw.is_empty() {
            a_input.push(pw[0]);
        }
        bits >>= 1;
    }

    let mut digest = md5(&a_input);

    // 4) 1000 轮
    for i in 0..1000usize {
        let mut round = Vec::with_capacity(pw.len() * 2 + salt_bytes.len() + 16);
        if i & 1 == 1 {
            round.extend_from_slice(pw);
        } else {
            round.extend_from_slice(&digest);
        }
        if i % 3 != 0 {
            round.extend_from_slice(&salt_bytes);
        }
        if i % 7 != 0 {
            round.extend_from_slice(pw);
        }
        if i & 1 == 1 {
            round.extend_from_slice(&digest);
        } else {
            round.extend_from_slice(pw);
        }
        digest = md5(&round);
    }

    // 5) 编码：24 位交错（注意第 5 组用的是 4,10,5 —— 历史遗留的换位）
    let mut out = String::with_capacity(22);
    b64_from_24bit(digest[0], digest[6], digest[12], 4, &mut out);
    b64_from_24bit(digest[1], digest[7], digest[13], 4, &mut out);
    b64_from_24bit(digest[2], digest[8], digest[14], 4, &mut out);
    b64_from_24bit(digest[3], digest[9], digest[15], 4, &mut out);
    b64_from_24bit(digest[4], digest[10], digest[5], 4, &mut out);
    b64_from_24bit(0, 0, digest[11], 2, &mut out);
    out
}

// ---------------------------------------------------------------------------
// SHA-crypt（`$5$` / `$6$`）
// ---------------------------------------------------------------------------

/// SHA-crypt 的变体（决定摘要长度与编码顺序）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShaCrypt {
    /// `$5$`：SHA-256，43 字符摘要。
    Sha256,
    /// `$6$`：SHA-512，86 字符摘要。
    Sha512,
}

impl ShaCrypt {
    /// 该变体的摘要字节数。
    fn digest_len(self) -> usize {
        match self {
            ShaCrypt::Sha256 => 32,
            ShaCrypt::Sha512 => 64,
        }
    }
}

/// 默认成本轮数（Drepper 规格里的 `ROUNDS_DEFAULT`）。
pub const SHA_CRYPT_DEFAULT_ROUNDS: u32 = 5000;
/// 规格允许的最小轮数。
pub const SHA_CRYPT_MIN_ROUNDS: u32 = 1000;
/// 规格允许的最大轮数。
pub const SHA_CRYPT_MAX_ROUNDS: u32 = 999_999_999;

/// 用给定的 SHA-2 计算摘要（`rounds` 由调用方决定，默认 5000）。
fn sha_crypt_digest(kind: ShaCrypt, password: &[u8], salt: &[u8], rounds: u32) -> Vec<u8> {
    let dlen = kind.digest_len();
    let hash = |data: &[u8]| -> Vec<u8> {
        match kind {
            ShaCrypt::Sha256 => sha256(data).to_vec(),
            ShaCrypt::Sha512 => sha512(data).to_vec(),
        }
    };

    // 1) B = H(pw + salt + pw)
    let mut b_input = Vec::with_capacity(password.len() * 2 + salt.len());
    b_input.extend_from_slice(password);
    b_input.extend_from_slice(salt);
    b_input.extend_from_slice(password);
    let alt_b = hash(&b_input);

    // 2) A = H(pw + salt + B 重复到 len(pw))
    let mut a_input = Vec::with_capacity(password.len() + salt.len() + password.len() + dlen);
    a_input.extend_from_slice(password);
    a_input.extend_from_slice(salt);
    let mut cnt = password.len();
    while cnt > dlen {
        a_input.extend_from_slice(&alt_b);
        cnt -= dlen;
    }
    a_input.extend_from_slice(&alt_b[..cnt]);

    // 3) "Then something really weird..."
    //    对 len(pw) 的每一位：为 1 追加 B，否则追加 pw
    let mut cnt = password.len();
    while cnt > 0 {
        if cnt & 1 == 1 {
            a_input.extend_from_slice(&alt_b);
        } else {
            a_input.extend_from_slice(password);
        }
        cnt >>= 1;
    }
    let mut alt = hash(&a_input);

    // 4) P 序列：H(pw 重复 len(pw) 次)，再按 len(pw) 字节重复
    let mut p_seq = Vec::with_capacity(password.len());
    for _ in 0..password.len() {
        p_seq.extend_from_slice(password);
    }
    let dp = hash(&p_seq);
    let mut p_bytes = Vec::with_capacity(password.len());
    while p_bytes.len() < password.len() {
        let take = (password.len() - p_bytes.len()).min(dlen);
        p_bytes.extend_from_slice(&dp[..take]);
    }

    // 5) S 序列：H(salt 重复 **`16 + alt[0]`** 次)，再按 len(salt) 字节重复。
    //    这个次数既不是 `len(salt)` 也不是常数：glibc `sha256-crypt.c` 写的是
    //    `for (cnt = 0; cnt < 16 + alt_result[0]; ++cnt)`，
    //    `alt_result` 就是上面算出的中间摘要。凭印象写成 `len(salt)` 会得到
    //    长度正确、内容全错的摘要（本仓曾因此跑红两轮）。
    let s_reps = 16 + usize::from(alt[0]);
    let mut s_seq = Vec::with_capacity(salt.len().saturating_mul(s_reps));
    for _ in 0..s_reps {
        s_seq.extend_from_slice(salt);
    }
    let ds = hash(&s_seq);
    let mut s_bytes = Vec::with_capacity(salt.len());
    while s_bytes.len() < salt.len() {
        let take = (salt.len() - s_bytes.len()).min(dlen);
        s_bytes.extend_from_slice(&ds[..take]);
    }

    // 6) 成本循环
    for i in 0..rounds {
        let mut round = Vec::with_capacity(p_bytes.len() * 2 + s_bytes.len() + dlen);
        if i & 1 == 1 {
            round.extend_from_slice(&p_bytes);
        } else {
            round.extend_from_slice(&alt);
        }
        if i % 3 != 0 {
            round.extend_from_slice(&s_bytes);
        }
        if i % 7 != 0 {
            round.extend_from_slice(&p_bytes);
        }
        if i & 1 == 1 {
            round.extend_from_slice(&alt);
        } else {
            round.extend_from_slice(&p_bytes);
        }
        alt = hash(&round);
    }
    alt
}

/// SHA-256 / SHA-512 crypt 的摘要编码（Drepper 规格里的 `b64_from_24bit` 序列）。
fn encode_sha_crypt(kind: ShaCrypt, digest: &[u8]) -> String {
    let mut out = String::with_capacity(if kind == ShaCrypt::Sha256 { 43 } else { 86 });
    match kind {
        ShaCrypt::Sha256 => {
            // 10 组完整 4 字符 + 末组 3 字符（0, 31, 30）
            const IDX: [(usize, usize, usize); 10] = [
                (0, 10, 20),
                (21, 1, 11),
                (12, 22, 2),
                (3, 13, 23),
                (24, 4, 14),
                (15, 25, 5),
                (6, 16, 26),
                (27, 7, 17),
                (18, 28, 8),
                (9, 19, 29),
            ];
            for (a, b, c) in IDX {
                b64_from_24bit(digest[a], digest[b], digest[c], 4, &mut out);
            }
            b64_from_24bit(0, digest[31], digest[30], 3, &mut out);
        }
        ShaCrypt::Sha512 => {
            // 21 组完整 4 字符 + 末组 2 字符（0, 0, 63）
            const IDX: [(usize, usize, usize); 21] = [
                (0, 21, 42),
                (22, 43, 1),
                (44, 2, 23),
                (3, 24, 45),
                (25, 46, 4),
                (47, 5, 26),
                (6, 27, 48),
                (28, 49, 7),
                (50, 8, 29),
                (9, 30, 51),
                (31, 52, 10),
                (53, 11, 32),
                (12, 33, 54),
                (34, 55, 13),
                (56, 14, 35),
                (15, 36, 57),
                (37, 58, 16),
                (59, 17, 38),
                (18, 39, 60),
                (40, 61, 19),
                (62, 20, 41),
            ];
            for (a, b, c) in IDX {
                b64_from_24bit(digest[a], digest[b], digest[c], 4, &mut out);
            }
            b64_from_24bit(0, 0, digest[63], 2, &mut out);
        }
    }
    out
}

/// SHA-crypt：返回 `$5$`/`$6$` 的摘要部分（不含 `$<variant>$[rounds=N$]<salt>$` 前缀）。
///
/// `rounds` 必须是 `1000..=999_999_999`（规格边界）；调用方用
/// [`sha_crypt`] 的完整形态解析，不会走到越界值。
pub fn sha_crypt_digest_text(kind: ShaCrypt, password: &[u8], salt: &[u8], rounds: u32) -> String {
    let digest = sha_crypt_digest(kind, password, salt, rounds);
    encode_sha_crypt(kind, &digest)
}

/// 解析 `rounds=N` 前缀（返回 `(rounds, 剩余部分)`）。
///
/// 规格要求 `1000 <= N <= 999_999_999`；越界时**回落到默认 5000**
/// （与 glibc 一致：glibc 的 `sha256_crypt_r` 对越界值 clamp 到边界，
/// 但 glibc 的 `crypt.5` 又写明"out of range 时用默认值"。
/// 这里选**报错**——本仓"绝不猜"纪律优先于兼容 glibc 的模糊行为，
/// 且 htpasswd 产出的文件不会出现越界 rounds）。
pub fn parse_rounds_prefix(text: &str) -> Option<(u32, &str)> {
    let rest = text.strip_prefix("rounds=")?;
    let (num, tail) = rest.split_once('$')?;
    let rounds: u32 = num.parse().ok()?;
    if !(SHA_CRYPT_MIN_ROUNDS..=SHA_CRYPT_MAX_ROUNDS).contains(&rounds) {
        return None;
    }
    Some((rounds, tail))
}

/// SHA-crypt rounds 的应用级上限：规格允许到 999,999,999，但 HTTP 登录
/// 是公开可触发的 CPU 路径，且未知用户还要执行同阶 dummy 校验。取 100,000
/// 作为可运营的硬上限；更高成本必须在导入前重新哈希，不能运行时接受。
pub const SHA_CRYPT_APP_MAX_ROUNDS: u32 = 100_000;

/// 从 secret 读出 SHA-crypt 的有效轮次（无 `rounds=` 时为规格默认值）。
pub fn sha_crypt_rounds_of(secret: &str) -> Option<u32> {
    let rest = if let Some(r) = secret.strip_prefix("$5$") {
        r
    } else if let Some(r) = secret.strip_prefix("$6$") {
        r
    } else {
        return None;
    };
    match parse_rounds_prefix(rest) {
        Some((r, _)) => Some(r),
        None => Some(SHA_CRYPT_DEFAULT_ROUNDS),
    }
}

/// 完整校验一个 SHA-crypt secret：`$5$[rounds=N$]salt$digest`。
pub fn sha_crypt_verify(password: &[u8], kind: ShaCrypt, secret: &str) -> Option<bool> {
    let magic = match kind {
        ShaCrypt::Sha256 => "$5$",
        ShaCrypt::Sha512 => "$6$",
    };
    let rest = secret.strip_prefix(magic)?;
    let (rounds, rest) = match parse_rounds_prefix(rest) {
        Some((r, t)) => (r, t),
        None => (SHA_CRYPT_DEFAULT_ROUNDS, rest),
    };
    let (salt, want) = rest.split_once('$')?;
    let salt = salt.as_bytes();
    if salt.is_empty() || salt.len() > 16 {
        return None;
    }
    // 摘要长度是固定的（SHA-256 43 / SHA-512 86）：长度不对就是形状错，
    // 必须在加载期暴露，不能等到"比对永远失败"才发现
    let want_len = match kind {
        ShaCrypt::Sha256 => 43,
        ShaCrypt::Sha512 => 86,
    };
    if want.len() != want_len || !want.bytes().all(|b| CRYPT_ALPHABET.contains(&b)) {
        return None;
    }
    let got = sha_crypt_digest_text(kind, password, salt, rounds);
    // 摘要比对走 crate::const_eq：普通 `==` 是 memcmp 短路，会把摘要前缀
    // 泄漏成计时差异（模块文档承诺口令比对常量时间）
    Some(crate::const_eq(got.as_bytes(), want.as_bytes()))
}

/// 完整校验一个 MD5-crypt secret：`$1$salt$digest`。
pub fn md5_crypt_verify(password: &[u8], secret: &str) -> Option<bool> {
    let rest = secret.strip_prefix("$1$")?;
    let (salt, want) = rest.split_once('$')?;
    if salt.is_empty() || salt.len() > 8 || want.len() != 22 {
        return None;
    }
    if !want.bytes().all(|b| CRYPT_ALPHABET.contains(&b)) {
        return None;
    }
    let got = md5_crypt(password, salt);
    Some(crate::const_eq(got.as_bytes(), want.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 向量来源：`openssl passwd -1 -salt <salt> <password>`（逐条实跑，不凭记忆）。
    ///
    /// 覆盖：普通口令、空口令、短 salt、超过 8 字符的 salt（应被截断）。
    #[test]
    fn md5_crypt_matches_openssl_vectors() {
        let cases: &[(&str, &str, &str)] = &[
            ("password", "saltsalt", "$1$saltsalt$qjXMvbEw8oaL.CzflDtaK/"),
            ("", "saltsalt", "$1$saltsalt$5Jhcit4zN9UlGiA0txPkO0"),
            ("abc", "xy", "$1$xy$RZY8qkLk4POQ.JoAZLLJK."),
            (
                "hello world",
                "12345678",
                "$1$12345678$lo0TMwpURU6MI/a/.iXrK.",
            ),
        ];
        for (pw, salt, hash) in cases {
            let want = hash.rsplit('$').next().expect("digest");
            assert_eq!(md5_crypt(pw.as_bytes(), salt), want, "{pw:?}/{salt}");
            assert_eq!(md5_crypt_verify(pw.as_bytes(), hash), Some(true), "{hash}");
            assert_eq!(md5_crypt_verify(b"wrong", hash), Some(false), "{hash}");
        }
    }

    /// 向量来源：`openssl passwd -5 -salt <salt> <password>`（SHA-256 crypt）。
    #[test]
    fn sha256_crypt_matches_openssl_vectors() {
        let cases: &[(&str, &str, &str)] = &[
            (
                "password",
                "saltsalt",
                "$5$saltsalt$gOjOtoMpVhru2uyjeJSEc/JaLQWOXMNmlOnj6T4AtC.",
            ),
            (
                "abc",
                "xy",
                "$5$xy$oePq5sjIKS6h5h6flWwiho0FMwOu.0hNir9ZVNZQqr6",
            ),
        ];
        for (pw, salt, hash) in cases {
            let want = hash.rsplit('$').next().expect("digest");
            assert_eq!(
                sha_crypt_digest_text(ShaCrypt::Sha256, pw.as_bytes(), salt.as_bytes(), 5000),
                want,
                "{pw:?}/{salt}"
            );
            assert_eq!(
                sha_crypt_verify(pw.as_bytes(), ShaCrypt::Sha256, hash),
                Some(true),
                "{hash}"
            );
            assert_eq!(
                sha_crypt_verify(b"wrong", ShaCrypt::Sha256, hash),
                Some(false),
                "{hash}"
            );
        }
    }

    /// 向量来源：`openssl passwd -6 -salt <salt> <password>`（SHA-512 crypt）。
    #[test]
    fn sha512_crypt_matches_openssl_vectors() {
        let cases: &[(&str, &str, &str)] = &[
            (
                "password",
                "saltsalt",
                "$6$saltsalt$qFmFH.bQmmtXzyBY0s9v7Oicd2z4XSIecDzlB5KiA2/jctKu9YterLp8wwnSq.qc.eoxqOmSuNp2xS0ktL3nh/",
            ),
            (
                "abc",
                "xy",
                "$6$xy$d2Dx7SVK3l/VKch5PKiIf0JWrQiEj2Lyx4EkJw7a73E.s.asErKcG5DMmFsaP2WgyseGE.2ezRPq46jcosY3i1",
            ),
        ];
        for (pw, salt, hash) in cases {
            let want = hash.rsplit('$').next().expect("digest");
            assert_eq!(
                sha_crypt_digest_text(ShaCrypt::Sha512, pw.as_bytes(), salt.as_bytes(), 5000),
                want,
                "{pw:?}/{salt}"
            );
            assert_eq!(
                sha_crypt_verify(pw.as_bytes(), ShaCrypt::Sha512, hash),
                Some(true),
                "{hash}"
            );
            assert_eq!(
                sha_crypt_verify(b"Password", ShaCrypt::Sha512, hash),
                Some(false),
                "{hash}"
            );
        }
    }

    /// 摘要长度与字母表都必须是 crypt 口径（22 / 43 / 86 字符，`./0-9A-Za-z`）。
    #[test]
    fn digest_lengths_and_alphabet_match_the_crypt_spec() {
        let md5 = md5_crypt(b"x", "salt");
        assert_eq!(md5.len(), 22);
        let s256 = sha_crypt_digest_text(ShaCrypt::Sha256, b"x", b"salt", 5000);
        assert_eq!(s256.len(), 43);
        let s512 = sha_crypt_digest_text(ShaCrypt::Sha512, b"x", b"salt", 5000);
        assert_eq!(s512.len(), 86);
        for text in [&md5, &s256, &s512] {
            assert!(
                text.bytes().all(|b| CRYPT_ALPHABET.contains(&b)),
                "{text} 含有 crypt 字母表之外的字符"
            );
        }
    }

    /// `rounds=` 前缀：合法值被采纳，越界被拒绝（不 clamp、不静默回落）。
    #[test]
    fn rounds_prefix_is_parsed_or_rejected() {
        assert_eq!(
            parse_rounds_prefix("rounds=10000$abc"),
            Some((10000, "abc"))
        );
        assert_eq!(parse_rounds_prefix("rounds=999$abc"), None);
        assert_eq!(parse_rounds_prefix("rounds=1000$abc"), Some((1000, "abc")));
        assert_eq!(
            parse_rounds_prefix("rounds=1000000000$abc"),
            None,
            "超过 999999999 必须拒绝"
        );
        assert_eq!(parse_rounds_prefix("saltsalt$abc"), None);
    }

    /// `rounds=` 前缀会真的改变摘要（否则等于白配）。
    #[test]
    fn rounds_prefix_changes_the_digest() {
        let a = sha_crypt_digest_text(ShaCrypt::Sha256, b"pw", b"salt", 5000);
        let b = sha_crypt_digest_text(ShaCrypt::Sha256, b"pw", b"salt", 10000);
        assert_ne!(a, b, "不同轮数必须产不同摘要");
    }

    /// MD5-crypt 的 salt 超过 8 字符必须被截断（不是报错、也不是全用）。
    #[test]
    fn md5_crypt_truncates_salt_to_eight_bytes() {
        // openssl 实跑：`openssl passwd -1 -salt 12345678 123456789abcdef`
        // → `$1$12345678$foxlsNP7h8TSWO334E6RD/`（salt 被截到 8 字符）
        assert_eq!(
            md5_crypt(b"123456789abcdef", "123456789abcdef"),
            "foxlsNP7h8TSWO334E6RD/",
            "salt 只取前 8 字节，其余忽略"
        );
    }
}
