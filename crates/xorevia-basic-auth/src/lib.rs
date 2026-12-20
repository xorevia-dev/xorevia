//! # xorevia-basic-auth —— HTTP Basic 认证
//!
//! 对应 Nginx 的 `auth_basic` / `auth_basic_user_file`。
//!
//! 与"业务自己写一个登录接口"的区别在于**它工作在洋葱链上**：未认证的请求在进入
//! 业务路由之前就被挡掉，返回 401 + `WWW-Authenticate`，浏览器于是弹出经典的
//! 用户名密码框。这与 Nginx 的位置语义一致——`auth_basic` 是 location 级属性，
//! 而不是某个 handler 的内部判断。
//!
//! ## 口令存储：支持主流 htpasswd 形态
//!
//! Nginx 的 `auth_basic_user_file` 接受多种编码。本项目**只实现可自证正确的形态**，
//! 全部不需要引入第三方 crate：
//!
//! | 形态 | 例 | 说明 |
//! |------|----|------|
//! | 明文 | `alice:secret` | 仅测试用；生产环境会被日志/备份带走 |
//! | `{SHA}` | `{SHA}qUqP5cyxm6YcTAhz05Hph5gvu9M=` | RFC 2307 的 base64(SHA-1)，`htpasswd -s` 的产物 |
//! | `$apr1$` | `$apr1$saltsalt$LrttParrLPdxvgutaSXWJ0` | Apache MD5（`htpasswd -m`），1000 轮变体，与 OpenSSL `passwd -apr1` 逐字节一致 |
//! | `$2a$`/`$2b$`/`$2y$` | `$2y$05$CCCCCCCCCCCCCCCCCCCCC.E5YPO9kmyuRGyh0XouQYb4YMJKvyOeW` | bcrypt（`htpasswd -B`），自研实现（[`bcrypt`]）以 OpenBSD `blowfish.c` 为母本，跨实现锚点用 crypt_blowfish 的公开向量 |
//! | `$1$` | `$1$saltsalt$...` | MD5-crypt（`crypt(3)` 家族），自研实现（[`crypt`]） |
//! | `$5$` / `$6$` | `$6$rounds=5000$salt$...` | SHA-256-crypt / SHA-512-crypt，支持 `rounds=` 前缀，自研实现（[`crypt`]） |
//!
//! 只有**DES crypt**（13 字符裸摘要）与不认识的前缀会在**加载期报错**，
//! 而不是"加载成功但谁都登不进来"——后者是假开关。
//!
//! ## 安全取舍
//!
//! - **常量时间比较**：口令比对走逐字节 XOR 累加，不用 `==` 短栈退出。
//!   Basic 认证的派生值长度固定，时序侧信道在这里是真实存在的攻击面。
//! - **不缓存派生值**：每次请求都重新算。bcrypt / SHA-crypt 的轮数较高，
//!   但缓存会引入"改了口令不生效"的一致性问题，正确性优先。
//! - **不区分"用户不存在"与"口令错"**：两者都回同一个 401，不泄露账号枚举信息。
//! - **只认 `Authorization: Basic`**：其他 scheme（Bearer/Digest）一律无视，
//!   不做 scheme 嗅探。

use std::collections::HashMap;

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::Semaphore;

use xorevia_core::context::BoxFuture;
use xorevia_core::http::headers::KnownHeader;
use xorevia_core::http::{Request, Response, StatusCode};
use xorevia_middleware::{Middleware, Next};

mod bcrypt;
mod crypt;
mod md5;
mod sha2;

/// 生成完整的 bcrypt 口令哈希（`$2y$<cost>$…`）。
///
/// 面板的"首次打开初始化管理员"要写库，因此需要一个能**产出**哈希而
/// 不只是校验的入口；salt 由调用方用系统随机源生成（16 字节），本 crate
/// 不替调用方决定随机性来源。
pub use bcrypt::hash as bcrypt_hash;
/// 校验口令与 bcrypt 哈希：格式不认识返回 `None`，不匹配返回 `Some(false)`。
pub use bcrypt::verify as bcrypt_verify;
/// SHA-256（`{SHA}` 方案的内核）。会话令牌在库里只存它的摘要。
pub use sha2::sha256;

/// 认证域（realm）：出现在 `WWW-Authenticate: Basic realm="..."` 里。
/// 同一浏览器进程下，realm 相同的认证会被缓存——换 realm 才会重新弹框。
pub const DEFAULT_REALM: &str = "Restricted";

/// Apache MD5（`htpasswd -m`）的前缀。
const APR1_MAGIC: &str = "$apr1$";

/// apr1 的 64 字符表（crypt 的字母表，**不是**标准 base64）。
const APR1_ALPHABET: &[u8; 64] =
    b"./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

/// 口令 Hash 的编码形态。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HashKind {
    /// 明文（仅测试）
    Plain,
    /// `{SHA}` + base64(SHA-1)，RFC 2307
    Sha1Base64,
    /// Apache MD5（`$apr1$salt$hash`，1000 轮）
    Apr1,
    /// bcrypt（`$2a$`/`$2b$`/`$2y$`，`htpasswd -B`）
    Bcrypt,
    /// MD5-crypt（`$1$salt$hash`，`crypt(3)` 的 MD5 形态）
    Md5Crypt,
    /// SHA-256-crypt（`$5$[rounds=N$]salt$hash`）
    Sha256Crypt,
    /// SHA-512-crypt（`$6$[rounds=N$]salt$hash`）
    Sha512Crypt,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthError {
    pub value: String,
    pub reason: String,
}

impl fmt::Display for AuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "非法 auth_basic 配置 {:?}: {}", self.value, self.reason)
    }
}

impl std::error::Error for AuthError {}

/// 把 htpasswd 行脱敏：保留用户名段（运维要靠它定位是哪一行坏），
/// 冒号后的口令段整体替换为 `<redacted>`。错误文本会随启动失败进日志，
/// 冒号后面是口令哈希——明文形态时甚至是口令本身——不能原样落盘；
/// `Debug` 输出同样受益（`Result::unwrap()` 的 panic 消息走 `Debug`）。
///
/// 无冒号的行（"缺少冒号"错误）没有口令段可言，原样保留。
/// 用户名超长时按字符边界截断，防止异常行把错误文本撑爆。
fn redact_line(line: &str) -> String {
    let Some((user, _secret)) = line.split_once(':') else {
        return line.to_string();
    };
    // 截断必须落在字符边界上：用户名是不可信输入，可能含多字节字符
    const MAX_USER_CHARS: usize = 64;
    let mut cut = user.len();
    let mut count = 0usize;
    for (i, _) in user.char_indices() {
        if count == MAX_USER_CHARS {
            cut = i;
            break;
        }
        count += 1;
    }
    format!("{}:<redacted>", &user[..cut])
}

fn err(value: impl Into<String>, reason: impl Into<String>) -> AuthError {
    AuthError {
        value: redact_line(&value.into()),
        reason: reason.into(),
    }
}

// ---------------------------------------------------------------------------
// base64 编解码（RFC 4648 标准字母表）
// ---------------------------------------------------------------------------

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub fn b64_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(B64[(n >> 18) as usize & 63] as char);
        out.push(B64[(n >> 12) as usize & 63] as char);
        // 末尾 1~2 字节时用 = 补齐，字符数固定 4
        out.push(if chunk.len() > 1 {
            B64[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            B64[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

// ---------------------------------------------------------------------------
// 单元测试
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use xorevia_middleware::Endpoint;
    use std::sync::atomic::Ordering;
    use std::time::Duration;

    #[test]
    fn b64_round_trips_and_rejects_junk() {
        assert_eq!(b64_encode(b""), "");
        assert_eq!(b64_encode(b"f"), "Zg==");
        assert_eq!(b64_encode(b"fo"), "Zm8=");
        assert_eq!(b64_encode(b"foo"), "Zm9v");
        assert_eq!(b64_encode(b"foobar"), "Zm9vYmFy");
        for s in ["", "f", "fo", "foo", "foobar", "hello world"] {
            let enc = b64_encode(s.as_bytes());
            assert_eq!(b64_decode(&enc).unwrap(), s.as_bytes(), "{s}");
        }
        // 长度不合法、字母表外字符、非末尾补齐 —— 全部拒绝
        assert!(b64_decode("Zm9vYmF").is_none());
        assert!(b64_decode("Zm9v!mFy").is_none());
        assert!(b64_decode("Z=g=").is_none());
        assert!(b64_decode("Z===").is_none());
    }

    #[test]
    fn sha1_matches_rfc_anchors() {
        // FIPS 180-4 附录 A 的标准向量（转 base64）
        assert_eq!(b64_encode(&sha1(b"abc")), "qZk+NkcGgWq6PiVxeFDCbJzQ2J0=");
        assert_eq!(b64_encode(&sha1(b"")), "2jmj7l5rSw0yVb/vlWAYkK/YBwk=");
        assert_eq!(
            b64_encode(&sha1(b"The quick brown fox jumps over the lazy dog")),
            "L9ThxnotKPzthJ7hu3bnORuT6xI="
        );
    }

    #[test]
    fn parse_entry_accepts_plain_and_sha() {
        assert_eq!(
            parse_entry("alice:secret").unwrap().unwrap(),
            Entry {
                user: "alice".into(),
                kind: HashKind::Plain,
                secret: "secret".into()
            }
        );
        let sha = parse_entry("bob:{SHA}qUqP5cyxm6YcTAhz05Hph5gvu9M=")
            .unwrap()
            .unwrap();
        assert_eq!(sha.kind, HashKind::Sha1Base64);
        let apr = parse_entry("carol:$apr1$saltsalt$LrttParrLPdxvgutaSXWJ0")
            .unwrap()
            .unwrap();
        assert_eq!(apr.kind, HashKind::Apr1);
        assert!(
            Credentials::parse("carol:$apr1$saltsalt$LrttParrLPdxvgutaSXWJ0")
                .unwrap()
                .verify("carol", "secret")
        );
        assert_eq!(sha.user, "bob");
        // 注释与空行
        assert!(parse_entry("# comment").unwrap().is_none());
        assert!(parse_entry("").unwrap().is_none());
        // 结构性错误
        assert!(parse_entry("nocolon").is_err());
        assert!(parse_entry(":nouser").is_err());
        assert!(parse_entry("bad:{SHA}short").is_err());
    }

    #[test]
    fn unsupported_hash_formats_fail_loudly_at_load() {
        // 完全没实现的 scheme：必须在加载期报"不支持"，绝不能当明文放过去
        for line in ["x:{SSHA}abcd", "x:{CRYPT}abcd", "x:{SHA256}abcd"] {
            let e = parse_entry(line).unwrap_err();
            assert!(
                e.reason.contains("不支持"),
                "{line} 应被拒绝，实际 {}",
                e.reason
            );
        }
    }

    #[test]
    fn malformed_crypt_hashes_fail_at_load_instead_of_becoming_plaintext() {
        // `$1$` / `$5$` / `$6$` 已支持，但形状不对（摘要长度错、salt 超长、
        // rounds 越界）必须在加载期报错 —— 否则会退化成"永远登录不进"的静默故障
        for line in [
            "x:$1$abcd$efgh", // 摘要只有 4 字符（应为 22）
            "x:$5$abcd$efgh", // 摘要长度不对（应为 43）
            "x:$6$abcd$efgh", // 摘要长度不对（应为 86）
            "x:$5$12345678901234567$oePq5sjIKS6h5h6flWwiho0FMwOu.0hNir9ZVNZQqr6", // salt 17 字符
            "x:$5$rounds=999$salt$oePq5sjIKS6h5h6flWwiho0FMwOu.0hNir9ZVNZQqr6", // rounds 越界
        ] {
            let e = parse_entry(line).unwrap_err();
            assert!(
                e.reason.contains("crypt(3) Hash 的形状非法"),
                "{line} 应被拒绝，实际 {}",
                e.reason
            );
        }
    }

    #[test]
    fn all_four_crypt_families_verify_through_the_file_loader() {
        // 端到端：同一个 htpasswd 里混排 plain / {SHA} / $apr1$ / bcrypt /
        // $1$ / $5$ / $6$，全部能各自校验通过、错口令全部拒绝
        let text = concat!(
            "plain:pw\n",
            "sha:{SHA}87u9ZqY9S/F0eUBXjsPQEDUw4h0=\n",
            "apr:$apr1$saltsalt$yAAkm4libquA.ZWLHbSBq/\n",
            "bc:$2y$05$CCCCCCCCCCCCCCCCCCCCC.E5YPO9kmyuRGyh0XouQYb4YMJKvyOeW\n",
            "md5:$1$saltsalt$qjXMvbEw8oaL.CzflDtaK/\n",
            "s5:$5$saltsalt$gOjOtoMpVhru2uyjeJSEc/JaLQWOXMNmlOnj6T4AtC.\n",
            "s6:$6$saltsalt$qFmFH.bQmmtXzyBY0s9v7Oicd2z4XSIecDzlB5KiA2/jctKu9YterLp8wwnSq.qc.eoxqOmSuNp2xS0ktL3nh/\n",
        );
        let creds = Credentials::parse(text).expect("混合文件应能加载");
        assert_eq!(creds.len(), 7);
        for (user, pw) in [
            ("plain", "pw"),
            ("apr", "password"),
            ("sha", "hunter2"),
            ("bc", "U*U"),
            ("md5", "password"),
            ("s5", "password"),
            ("s6", "password"),
        ] {
            assert!(creds.verify(user, pw), "{user} 应通过");
            assert!(
                !creds.verify(user, "definitely-wrong"),
                "{user} 错口令应拒绝"
            );
        }
    }

    /// 兜底 dummy 常量必须全部形状合法：dummy 形状打错时 verify 会静默
    /// 跳过 KDF（返回 None→false），兜底就空转了——这个失败模式太安静，
    /// 必须有测试把它钉死。校验方式与 `parse_entry` 的加载期形状校验同源。
    #[test]
    fn dummy_constants_are_shape_valid() {
        // apr1：salt 1..=8 字符 + 22 字符摘要，且全落在 crypt 字母表
        let rest = DUMMY_APR1.strip_prefix(APR1_MAGIC).expect("apr1 前缀");
        let (salt, digest) = rest.split_once('$').expect("apr1 salt/摘要分隔符");
        assert!((1..=8).contains(&salt.len()), "apr1 dummy salt 长度");
        assert_eq!(digest.len(), 22, "apr1 dummy 摘要长度");
        assert!(digest.bytes().all(|b| APR1_ALPHABET.contains(&b)));
        // crypt(3)：三种形态各跑一遍解析期同款形状校验
        assert!(
            crypt::md5_crypt_verify(b"x", DUMMY_MD5_CRYPT).is_some(),
            "$1$ dummy 形状"
        );
        assert!(
            crypt::sha_crypt_verify(b"x", crypt::ShaCrypt::Sha256, DUMMY_SHA256_CRYPT).is_some(),
            "$5$ dummy 形状"
        );
        assert!(
            crypt::sha_crypt_verify(b"x", crypt::ShaCrypt::Sha512, DUMMY_SHA512_CRYPT).is_some(),
            "$6$ dummy 形状"
        );
        // bcrypt 锚点可解析，且 salt 文本与锚点的 salt 段逐字一致
        // （"$2a$05$" 前缀 7 字节后是 22 字节 salt 段）
        assert!(
            bcrypt::parse(DUMMY_BCRYPT_ANCHOR).is_some(),
            "bcrypt 锚点形状"
        );
        assert_eq!(
            DUMMY_BCRYPT_SALT_TEXT,
            &DUMMY_BCRYPT_ANCHOR[7..29],
            "salt 文本必须与锚点 salt 段一致"
        );
    }

    #[test]
    fn unknown_user_dummy_matches_max_sha_crypt_rounds() {
        // 命中路径用 rounds=100000 的 $6$；不存在用户的 dummy 必须同阶，
        // 不能退回默认 5000 轮常量（那会让枚举变成 20 倍计时差）。
        let rounds = 100_000u32;
        let digest =
            crypt::sha_crypt_digest_text(crypt::ShaCrypt::Sha512, b"whatever", b"saltsalt", rounds);
        let line = format!("alice:$6$rounds={rounds}$saltsalt${digest}");
        let creds = Credentials::parse(&line).expect("合法 sha512-crypt 行");
        let dummy = creds
            .dummies
            .iter()
            .find(|d| d.kind == HashKind::Sha512Crypt)
            .expect("必须生成 sha512-crypt dummy");
        assert_eq!(
            crypt::sha_crypt_rounds_of(&dummy.secret),
            Some(rounds),
            "dummy 轮数必须与文件内最高值一致"
        );
        assert!(
            crypt::sha_crypt_verify(b"x", crypt::ShaCrypt::Sha512, &dummy.secret).is_some(),
            "现算 dummy 必须形状合法"
        );
    }

    /// 回归：截断的 bcrypt 行（`u:$2a$05$ab`）曾让 `bcrypt::parse` 在
    /// `tail.split_at(22)` 处越界 panic。形状非法必须走加载期报错路径。
    #[test]
    fn truncated_bcrypt_line_fails_at_load_without_panicking() {
        let e = parse_entry("u:$2a$05$ab").expect_err("截断的 bcrypt 行必须被拒");
        assert!(e.reason.contains("bcrypt"), "实际 {}", e.reason);
        for bad in ["u:$2a$05$", "u:$2y$10$C", "u:$2b$05$CCCCCCCCCCCCCCCCCCCCC."] {
            assert!(parse_entry(bad).is_err(), "{bad:?} 必须被拒");
        }
        // 合法形态不受长度检查影响
        assert!(
            parse_entry("u:$2a$05$CCCCCCCCCCCCCCCCCCCCC.E5YPO9kmyuRGyh0XouQYb4YMJKvyOeW").is_ok()
        );
    }

    /// 错误文本会随启动失败进日志：冒号后是口令哈希（明文形态甚至是口令
    /// 本身），必须脱敏为 `<redacted>`；用户名保留供运维定位坏行。
    #[test]
    fn auth_error_text_never_leaks_the_password_segment() {
        let e = parse_entry("alice:{SHA}short").expect_err("形状非法");
        let text = e.to_string();
        assert!(text.contains("alice"), "用户名保留便于定位: {text}");
        assert!(!text.contains("short"), "口令段不得出现在错误文本: {text}");
        assert!(text.contains("<redacted>"));
        // Debug 输出同样脱敏（unwrap() 的 panic 消息走 Debug）
        assert!(!format!("{e:?}").contains("short"));

        // 无冒号的行没有口令段可言，原样保留
        let e2 = parse_entry("nocolon").expect_err("缺少冒号");
        assert!(
            e2.to_string().contains("nocolon"),
            "无口令段的行原样保留: {}",
            e2
        );

        // 超长用户名按字符边界截断，错误文本不被异常行撑爆
        let long_user = "u".repeat(200);
        let e3 = parse_entry(&format!("{long_user}:{{SHA}}bad")).expect_err("形状非法");
        assert!(e3.to_string().len() < 300, "超长用户名必须截断: {}", e3);
    }

    /// 计时侧信道回归：用户不存在时，兜底必须按文件里出现过的 KDF 形态
    /// 各跑一次完整校验（构造 dummy 条目），不能再拿一次 SHA-1 冒充。
    #[test]
    fn unknown_user_burns_dummy_work_per_hash_kind() {
        // 纯明文文件：命中路径只有 const_eq，不需要 KDF dummy
        let plain = Credentials::parse("p:pw\n").unwrap();
        assert!(plain.dummies.is_empty(), "明文形态不需要 dummy");

        // 纯 bcrypt 文件：dummy 按 entry 的 cost 现算，走完整 bcrypt 路径
        let bc =
            Credentials::parse("bc:$2y$05$CCCCCCCCCCCCCCCCCCCCC.E5YPO9kmyuRGyh0XouQYb4YMJKvyOeW\n")
                .unwrap();
        assert_eq!(bc.dummies.len(), 1);
        assert_eq!(bc.dummies[0].kind, HashKind::Bcrypt);
        assert!(
            bc.dummies[0]
                .secret
                .starts_with("$2y$05$CCCCCCCCCCCCCCCCCCCCC.")
        );
        // 行为不变：用户不存在仍返回 false，且这次调用覆盖了 dummy 校验路径
        assert!(!bc.verify("ghost", "whatever"));

        // 混排 apr1 + sha-crypt：每种形态各一条 dummy
        let mixed = Credentials::parse(concat!(
            "apr:$apr1$saltsalt$yAAkm4libquA.ZWLHbSBq/\n",
            "s6:$6$saltsalt$qFmFH.bQmmtXzyBY0s9v7Oicd2z4XSIecDzlB5KiA2/jctKu9YterLp8wwnSq.qc.eoxqOmSuNp2xS0ktL3nh/\n",
        ))
        .unwrap();
        assert_eq!(mixed.dummies.len(), 2);
        assert!(!mixed.verify("ghost", "x"));

        // bcrypt cost 取文件内最高：低 cost 条目不会把 dummy 拉低
        let two_costs = Credentials::parse(concat!(
            "low:$2y$04$CCCCCCCCCCCCCCCCCCCCC.E5YPO9kmyuRGyh0XouQYb4YMJKvyOeW\n",
            "high:$2y$06$CCCCCCCCCCCCCCCCCCCCC.E5YPO9kmyuRGyh0XouQYb4YMJKvyOeW\n",
        ))
        .unwrap();
        assert!(
            two_costs.dummies[0].secret.starts_with("$2y$06$"),
            "dummy cost 必须取文件内最高"
        );
    }

    /// 计时侧信道回归：无论用户是否存在、存在的是廉价还是昂贵条目，都先付
    /// 同一份 dummy 基线成本。关键不变量是"存在但用明文"不得比"用户不存在"
    /// 更快——两者都必须跑满文件内最高成本的 dummy。
    #[test]
    fn all_verify_paths_bear_the_dummy_baseline() {
        // 混排：一个明文锚点 + 一个高 cost bcrypt。dummy 按 bcrypt 最高成本构造。
        let creds = Credentials::parse(concat!(
            "weak:plaintext\n",
            "strong:$2y$10$CCCCCCCCCCCCCCCCCCCCC.E5YPO9kmyuRGyh0XouQYb4YMJKvyOeW\n",
        ))
        .unwrap();
        assert_eq!(creds.dummies.len(), 1);
        assert_eq!(creds.dummies[0].kind, HashKind::Bcrypt);
        // 三条路径都必须返回正确结果，且都经过 dummy 基线（verify 内部统一执行）：
        // 弱口令账号存在、强口令账号存在、账号不存在——语义不因加固改变。
        assert!(creds.verify("weak", "plaintext"));
        assert!(!creds.verify("weak", "wrong"));
        assert!(!creds.verify("ghost", "plaintext"));
        assert!(!creds.verify("strong", "nope"));
    }

    /// 回归：{SHA} 的 28 字符 base64 会解出 21 字节，而 SHA-1 是 20 字节。
    /// 只查"能否解码"会让坏串加载成功却永远登不进，必须在加载期拒绝。
    #[test]
    fn sha_entry_must_decode_to_exactly_20_bytes() {
        let good = b64_encode(&sha1(b"hunter2"));
        assert!(parse_entry(&format!("u:{{SHA}}{good}")).is_ok());
        // 28 个 A 是合法 base64 但解出 21 字节
        let wrong_len = "A".repeat(28);
        let e = parse_entry(&format!("u:{{SHA}}{wrong_len}")).expect_err("必须是 20 字节");
        assert!(
            e.reason.contains("20 字节"),
            "实际 {}，应说明摘要长度",
            e.reason
        );
    }

    #[test]
    fn credentials_verify_plain_and_sha() {
        let sha_b64 = b64_encode(&sha1(b"hunter2"));
        let creds =
            Credentials::parse(&format!("# 注释\nplain:plainpw\nsha:{{SHA}}{sha_b64}\n")).unwrap();
        assert_eq!(creds.len(), 2);
        assert!(creds.verify("plain", "plainpw"));
        assert!(!creds.verify("plain", "wrong"));
        assert!(creds.verify("sha", "hunter2"));
        assert!(!creds.verify("sha", "hunter3"));
        // 用户不存在与口令错同归 false
        assert!(!creds.verify("ghost", "anything"));
    }

    #[test]
    fn credentials_parse_rejects_a_bad_line_wholesale() {
        let e = Credentials::parse("good:pw\nbad-line-without-colon\n").unwrap_err();
        assert!(e.reason.contains("冒号"), "实际 {}", e.reason);
        assert_eq!(
            Credentials::parse("\n\n# only comments\n").unwrap().len(),
            0
        );
    }

    #[test]
    fn parse_authorization_splits_on_first_colon() {
        let enc = b64_encode(b"alice:pa:ss");
        let v = format!("Basic {enc}");
        assert_eq!(
            parse_authorization(&v),
            Some(("alice".into(), "pa:ss".into()))
        );
        // scheme 大小写不敏感（RFC 7235）
        let v = format!("basic {enc}");
        assert_eq!(
            parse_authorization(&v),
            Some(("alice".into(), "pa:ss".into()))
        );
        // 其他 scheme 不嗅探
        assert!(parse_authorization("Bearer abc").is_none());
        assert!(parse_authorization("Digest x").is_none());
        // base64 坏、UTF-8 坏、无冒号
        assert!(parse_authorization("Basic !!!!").is_none());
        assert!(parse_authorization(&format!("Basic {}", b64_encode(&[0xff, 0xfe]))).is_none());
        assert!(parse_authorization(&format!("Basic {}", b64_encode(b"nocolon"))).is_none());
        // 空用户名
        assert!(parse_authorization(&format!("Basic {}", b64_encode(b":pw"))).is_none());
    }

    #[test]
    fn const_eq_is_length_sensitive() {
        assert!(const_eq(b"abc", b"abc"));
        assert!(!const_eq(b"abc", b"abd"));
        assert!(!const_eq(b"abc", b"ab"));
    }

    #[test]
    fn realm_is_escaped_for_quoted_string() {
        assert_eq!(escape_realm("Ops"), "Ops");
        assert_eq!(escape_realm("a\"b"), "a\\\"b");
        assert_eq!(escape_realm("a\\b"), "a\\\\b");
        // 控制字符换成空格：不能让 CR/LF 进头值
        assert_eq!(escape_realm("a\r\nb"), "a  b");
    }

    // ---- 中间件级 ----

    #[derive(Clone)]
    struct St;

    /// 进程内终点：直接回 200，不走真实服务器。
    struct Echo;
    impl Endpoint<St> for Echo {
        fn call<'a>(&'a self, _req: Request, _state: &'a St) -> BoxFuture<'a, Response> {
            std::boxed::Box::pin(async { Response::text("ok") })
        }
    }

    fn creds() -> Credentials {
        Credentials::parse("alice:secret\n").unwrap()
    }

    fn req_with_auth(user: &str, pass: &str) -> Request {
        let token = b64_encode(format!("{user}:{pass}").as_bytes());
        let mut r = Request::get("/private");
        r.headers_mut().insert(
            KnownHeader::Authorization.as_str(),
            format!("Basic {token}"),
        );
        r
    }

    async fn run(mw: BasicAuth, req: Request) -> Response {
        let layer = mw.layer::<St>();
        Next::new(std::slice::from_ref(&layer), &St, &Echo)
            .run(req)
            .await
    }

    #[tokio::test]
    async fn missing_authorization_is_401_with_challenge() {
        let resp = run(BasicAuth::new(creds()), Request::get("/private")).await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            resp.headers().get_str("www-authenticate").as_deref(),
            Some("Basic realm=\"Restricted\"")
        );
    }

    #[tokio::test]
    async fn wrong_password_is_401() {
        let resp = run(BasicAuth::new(creds()), req_with_auth("alice", "wrong")).await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn unknown_user_is_401() {
        let resp = run(BasicAuth::new(creds()), req_with_auth("ghost", "x")).await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn other_scheme_is_401_not_sniffed() {
        let mut r = Request::get("/private");
        r.headers_mut().insert("authorization", "Bearer sometoken");
        let resp = run(BasicAuth::new(creds()), r).await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn correct_credentials_pass_through() {
        let mw = BasicAuth::new(creds());
        assert_eq!(mw.user_count(), 1);
        let resp = run(mw, req_with_auth("alice", "secret")).await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.body().as_bytes(), Some(&b"ok"[..]));
    }

    #[tokio::test]
    async fn realm_is_configurable() {
        let resp = run(
            BasicAuth::new(creds()).realm("Internal"),
            Request::get("/x"),
        )
        .await;
        assert_eq!(
            resp.headers().get_str("www-authenticate").as_deref(),
            Some("Basic realm=\"Internal\"")
        );
    }

    #[tokio::test]
    async fn realm_with_crlf_cannot_inject_a_header() {
        let resp = run(
            BasicAuth::new(creds()).realm("evil\"\r\nX-Injected: 1"),
            Request::get("/x"),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        assert!(
            resp.headers().get("x-injected").is_none(),
            "realm 里的 CRLF 不得注入新头部"
        );
    }

    #[tokio::test]
    async fn user_is_exposed_in_extensions_after_pass() {
        struct Spy;
        impl Endpoint<St> for Spy {
            fn call<'a>(&'a self, req: Request, _state: &'a St) -> BoxFuture<'a, Response> {
                std::boxed::Box::pin(async move {
                    match req.extensions().get::<AuthUser>().cloned() {
                        Some(AuthUser(u)) => Response::text(u),
                        None => Response::text("anonymous"),
                    }
                })
            }
        }
        let mw = BasicAuth::new(creds());
        let layer = mw.layer::<St>();
        let resp = Next::new(std::slice::from_ref(&layer), &St, &Spy)
            .run(req_with_auth("alice", "secret"))
            .await;
        assert_eq!(resp.body().as_bytes(), Some(&b"alice"[..]));
    }

    #[test]
    fn excessive_kdf_work_is_rejected_at_load() {
        let high_bcrypt = "u:$2y$13$CCCCCCCCCCCCCCCCCCCCC.E5YPO9kmyuRGyh0XouQYb4YMJKvyOeW";
        let error = parse_entry(high_bcrypt).expect_err("cost=13 超过应用上限");
        assert!(error.reason.contains("应用级上限 12"), "{error}");

        let high_rounds = "u:$6$rounds=100001$saltsalt$qFmFH.bQmmtXzyBY0s9v7Oicd2z4XSIecDzlB5KiA2/jctKu9YterLp8wwnSq.qc.eoxqOmSuNp2xS0ktL3nh/";
        let error = parse_entry(high_rounds).expect_err("rounds=100001 超过应用上限");
        assert!(error.reason.contains("应用级上限 100000"), "{error}");
    }

    #[tokio::test]
    async fn kdf_runs_off_the_async_worker() {
        let creds =
            Credentials::parse("bc:$2y$08$CCCCCCCCCCCCCCCCCCCCC.E5YPO9kmyuRGyh0XouQYb4YMJKvyOeW\n")
                .unwrap();
        let mw = BasicAuth::new(creds);
        let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let heartbeat_done = done.clone();
        let verify = async {
            let accepted = mw.verify_async("bc", "wrong").await;
            assert!(!accepted);
            done.store(true, Ordering::SeqCst);
        };
        let heartbeat = async {
            let mut ticks = 0usize;
            while !heartbeat_done.load(Ordering::SeqCst) {
                tokio::task::yield_now().await;
                ticks += 1;
            }
            ticks
        };
        let (_, ticks) = tokio::join!(verify, heartbeat);
        assert!(
            ticks > 0,
            "KDF 执行期间 current-thread runtime 必须仍能调度心跳"
        );
    }

    #[tokio::test]
    async fn blocking_verifications_are_bounded_before_spawning() {
        let creds =
            Credentials::parse("bc:$2y$06$CCCCCCCCCCCCCCCCCCCCC.E5YPO9kmyuRGyh0XouQYb4YMJKvyOeW\n")
                .unwrap();
        let mw = BasicAuth::new(creds).max_blocking_verifications(1);
        let first_mw = mw.clone();
        let first = tokio::spawn(async move { first_mw.verify_async("bc", "wrong").await });
        for _ in 0..100 {
            if mw.blocking.available_permits() == 0 {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert_eq!(
            mw.blocking.available_permits(),
            0,
            "第一个校验应占用唯一许可"
        );
        let second_mw = mw.clone();
        let second = tokio::spawn(async move { second_mw.verify_async("ghost", "wrong").await });
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(
            mw.blocking.available_permits(),
            0,
            "第二个请求必须等待而不是再 spawn"
        );
        assert!(!first.await.unwrap());
        assert!(!second.await.unwrap());
        assert_eq!(mw.blocking.available_permits(), 1, "任务结束后许可必须归还");
    }

    /// 审计 L-1：KDF 名额被占满时，排队的校验必须在 [`BasicAuth::ACQUIRE_TIMEOUT`]
    /// 内以"失败"结束，而不是无限期挂起（旧行为：请求永远不返回，连接与
    /// worker 被慢请求占死）。真实计时用例（约 5 秒）——tokio 未开 test-util，
    /// 不能 pause 时钟。
    #[tokio::test]
    async fn saturated_permit_queue_times_out_instead_of_hanging() {
        let creds =
            Credentials::parse("bc:$2y$06$CCCCCCCCCCCCCCCCCCCCC.E5YPO9kmyuRGyh0XouQYb4YMJKvyOeW\n")
                .unwrap();
        let mw = BasicAuth::new(creds).max_blocking_verifications(1);
        // 手工占死唯一名额
        let _permit = mw.blocking.acquire().await.expect("名额应可获取");
        let queued_mw = mw.clone();
        let queued = tokio::spawn(async move { queued_mw.verify_async("bc", "any").await });
        // 给足超时 + 调度余量：必须在这个窗口内拿到 false（=401），而不是到不了
        let verdict = tokio::time::timeout(
            BasicAuth::ACQUIRE_TIMEOUT + Duration::from_secs(5),
            queued,
        )
        .await
        .expect("排队校验必须超时返回，不能无限挂起")
        .expect("任务应正常结束");
        assert!(!verdict, "超时必须按校验失败处理（401 fail-closed）");
    }

    /// 手工计时基准：`cargo test -p xorevia-basic-auth timing_benchmark -- --ignored --nocapture`。
    /// 同轮打印已知用户错口令与未知用户的 median，避免把跨机器绝对耗时当断言。
    #[test]
    #[ignore = "手工计时基准，默认测试不执行昂贵的重复 KDF"]
    fn timing_benchmark_known_and_unknown_users() {
        let creds =
            Credentials::parse("bc:$2y$05$CCCCCCCCCCCCCCCCCCCCC.E5YPO9kmyuRGyh0XouQYb4YMJKvyOeW\n")
                .unwrap();
        let mut known = Vec::new();
        let mut unknown = Vec::new();
        for _ in 0..12 {
            let at = std::time::Instant::now();
            assert!(!creds.verify("bc", "wrong"));
            known.push(at.elapsed());
            let at = std::time::Instant::now();
            assert!(!creds.verify("ghost", "wrong"));
            unknown.push(at.elapsed());
        }
        known.sort();
        unknown.sort();
        eprintln!(
            "basic-auth median: known-wrong={:?}, unknown={:?}",
            known[6], unknown[6]
        );
    }

    #[test]
    fn md5_matches_rfc1321_vectors() {
        let vectors = [
            ("", "d41d8cd98f00b204e9800998ecf8427e"),
            ("a", "0cc175b9c0f1b6a831c399e269772661"),
            ("abc", "900150983cd24fb0d6963f7d28e17f72"),
            ("message digest", "f96b697d7cb7938d525a2f31aaf161d0"),
            (
                "abcdefghijklmnopqrstuvwxyz",
                "c3fcd3d76192e4007dfb496cca67e13b",
            ),
            (
                "12345678901234567890123456789012345678901234567890123456789012345678901234567890",
                "57edf4a22be3c955ac49da2e2107b67a",
            ),
        ];
        for (input, expected) in vectors {
            let digest = md5::md5(input.as_bytes());
            let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
            assert_eq!(hex, expected, "{input:?}");
        }
    }

    /// 母本是 `openssl passwd -apr1 -salt <salt> <password>`（OpenSSL 3.5.5）。
    /// 固定 salt 才能得到可复现的向量；这正是 htpasswd 文件里存的形态。
    #[test]
    fn apr1_matches_openssl_vectors() {
        let vectors = [
            ("secret", "saltsalt", "LrttParrLPdxvgutaSXWJ0"),
            ("hunter2", "abcd1234", "kp4J4Xt8p9etOa6EIGGzS/"),
            (
                "correct horse battery staple",
                "abcd1234",
                "PjP2SOs/.E0lgCFL/OyCQ/",
            ),
            ("a", "abcd1234", "0k2xcvade/h3Klo4QJveF1"),
            // 空口令也要算（htpasswd 允许，虽然不该有人这么建）
            ("", "abcd1234", "9ARrPhupKa1ZPJFmPEwwo."),
        ];
        for (password, salt, expected) in vectors {
            assert_eq!(
                apr1_md5(password.as_bytes(), salt),
                expected,
                "{password:?}"
            );
            // 端到端：拼成 htpasswd 行后能验通
            let line = format!("u:$apr1${salt}${expected}");
            let creds = Credentials::parse(&line).expect("合法 apr1 行");
            assert!(creds.verify("u", password), "{password:?}");
            assert!(!creds.verify("u", "wrong"));
        }
    }

    #[test]
    fn apr1_shape_errors_fail_at_load() {
        for bad in [
            "u:$apr1$",
            "u:$apr1$salt",                             // 缺摘要分隔符
            "u:$apr1$$LrttParrLPdxvgutaSXWJ0",          // 空 salt
            "u:$apr1$123456789$LrttParrLPdxvgutaSXWJ0", // salt 超 8 字符
            "u:$apr1$salt$short",                       // 摘要长度不对
            "u:$apr1$salt$LrttParrLPdxvgutaSXWJ!",      // 字母表外字符
        ] {
            assert!(parse_entry(bad).is_err(), "{bad:?} 必须被拒绝");
        }
    }
}

fn b64_decode(s: &str) -> Option<Vec<u8>> {
    // 只接受标准字母表 + = 补齐；长度必须合法，否则视为损坏而非静默截断。
    // 空串解为空串（`b64_encode(b"") == ""` 必须能 round-trip）。
    let s = s.trim();
    if s.is_empty() {
        return Some(Vec::new());
    }
    if !s.len().is_multiple_of(4) {
        return None;
    }
    let mut rev = [255u8; 256];
    for (i, c) in B64.iter().enumerate() {
        rev[*c as usize] = i as u8;
    }
    let bytes = s.as_bytes();
    // 末尾补齐字符数只可能是 0 / 1 / 2，且必须紧贴串尾
    let pad = match (bytes[bytes.len() - 1], bytes[bytes.len() - 2]) {
        (b'=', b'=') => 2,
        (b'=', _) => 1,
        _ => 0,
    };
    let data_chars = s.len() - pad;
    // 流式累积：每收满 8 位就吐一个字节，剩余位留给下一轮。
    // 这样做的好处是"输出几个字节"由数据字符数自然决定，不需要按 chunk 猜。
    let mut out = Vec::with_capacity(data_chars * 3 / 4);
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for (i, &c) in bytes.iter().enumerate() {
        if c == b'=' {
            // 补齐字符只能落在最后 pad 个位置，提前出现即为损坏
            if i < data_chars {
                return None;
            }
            continue;
        }
        let v = rev[c as usize];
        if v == 255 {
            return None;
        }
        acc = (acc << 6) | v as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Some(out)
}

// ---------------------------------------------------------------------------
// SHA-1（FIPS 180-4）—— 只用于 {SHA} 形态与常量时间比较的长度归一
// ---------------------------------------------------------------------------

fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for block in msg.chunks(64) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[4 * i],
                block[4 * i + 1],
                block[4 * i + 2],
                block[4 * i + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h[0], h[1], h[2], h[3], h[4]);
        #[allow(clippy::needless_range_loop)] // 80 轮压缩直接按索引读取消息调度表。
        for i in 0..80 {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDC),
                _ => (b ^ c ^ d, 0xCA62C1D6),
            };
            let tmp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(w[i]);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = tmp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }
    let mut out = [0u8; 20];
    for (i, v) in h.iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&v.to_be_bytes());
    }
    out
}

// ---------------------------------------------------------------------------
// Apache MD5（`$apr1$`，`htpasswd -m` / `openssl passwd -apr1`）
// ---------------------------------------------------------------------------

/// 计算 apr1 摘要正文（22 字符，不含前缀与 salt）。
///
/// 算法来自 Apache `apr_md5.c`：先做一次 `password + salt + password` 的混合摘要，
/// 再用它做**1000 轮**变体迭代（每轮按位选择 password / 摘要 / salt 的排列），
/// 最后按 crypt 的 6-bit 分组顺序编码。OpenSSL 的 `passwd -apr1` 是同一实现，
/// 测试直接用它的输出当母本（见 `apr1_matches_openssl_vectors`）。
fn apr1_md5(password: &[u8], salt: &str) -> String {
    let salt = salt.as_bytes();

    // ① 初始摘要上下文：password + "$apr1$" + salt
    let mut ctx = Vec::with_capacity(password.len() * 2 + 16);
    ctx.extend_from_slice(password);
    ctx.extend_from_slice(APR1_MAGIC.as_bytes());
    ctx.extend_from_slice(salt);

    // ② 混合摘要：password + salt + password
    let mut mixed = Vec::with_capacity(password.len() * 2 + salt.len());
    mixed.extend_from_slice(password);
    mixed.extend_from_slice(salt);
    mixed.extend_from_slice(password);
    let mut digest = md5::md5(&mixed);

    // ③ 把混合摘要按 password 的长度铺进上下文
    let mut left = password.len();
    while left > 0 {
        let take = left.min(16);
        ctx.extend_from_slice(&digest[..take]);
        left -= take;
    }

    // ④ 按 password 长度的二进制位追加 NUL 或口令首字节
    let mut bits = password.len();
    while bits > 0 {
        if bits & 1 == 1 {
            ctx.push(0);
        } else {
            ctx.push(password[0]);
        }
        bits >>= 1;
    }
    digest = md5::md5(&ctx);

    // ⑤ 1000 轮变体
    for round in 0..1000u32 {
        let mut buf = Vec::with_capacity(password.len() * 2 + salt.len() + 16);
        if round & 1 == 1 {
            buf.extend_from_slice(password);
        } else {
            buf.extend_from_slice(&digest);
        }
        if round % 3 != 0 {
            buf.extend_from_slice(salt);
        }
        if round % 7 != 0 {
            buf.extend_from_slice(password);
        }
        if round & 1 == 1 {
            buf.extend_from_slice(&digest);
        } else {
            buf.extend_from_slice(password);
        }
        digest = md5::md5(&buf);
    }

    // ⑥ crypt 的 6-bit 分组顺序（注意 4/10/5 与 11 的特殊顺序）
    let mut out = String::with_capacity(22);
    let groups = [
        (digest[0], digest[6], digest[12]),
        (digest[1], digest[7], digest[13]),
        (digest[2], digest[8], digest[14]),
        (digest[3], digest[9], digest[15]),
        (digest[4], digest[10], digest[5]),
    ];
    for (a, b, c) in groups {
        apr1_to64(
            u32::from(a) << 16 | u32::from(b) << 8 | u32::from(c),
            4,
            &mut out,
        );
    }
    apr1_to64(u32::from(digest[11]), 2, &mut out);
    out
}

/// crypt 字母表的 6-bit 输出（低 6 位先出，`n` 个字符）。
fn apr1_to64(mut value: u32, n: usize, out: &mut String) {
    for _ in 0..n {
        out.push(APR1_ALPHABET[(value & 0x3f) as usize] as char);
        value >>= 6;
    }
}

// ---------------------------------------------------------------------------
// 用户表（htpasswd 文件的内存形态）
// ---------------------------------------------------------------------------

/// 一条 htpasswd 记录。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub user: String,
    pub kind: HashKind,
    /// 已剥离前缀的 Hash 文本：明文口令 / base64(SHA-1)
    pub secret: String,
}

/// bcrypt cost 的应用级上限。
///
/// cost=15 的单次校验已足以让攻击者用少量并发占满 CPU；本组件又必须为
/// 未知用户执行同阶 dummy 校验，因此把上限收紧到 12（审计 L-3：注释长期
/// 自称"实用范围 ≤ 15"而常量却是 10，两者矛盾——取 12 作为折中：允许
/// 运维在 10 之上再加两档，仍远离能占满 CPU 的 15+）。需要更高成本的文件
/// 应在导入前由运维重新哈希，而不是让每个 HTTP worker 都承担 cost=31。
pub(crate) const BCRYPT_APP_MAX_COST: u32 = 12;

/// 解析一行 htpasswd。空行与 `#` 注释行返回 `Ok(None)`。
pub fn parse_entry(line: &str) -> std::result::Result<Option<Entry>, AuthError> {
    let line = line.trim_end_matches(['\r', '\n']);
    if line.is_empty() || line.starts_with('#') {
        return Ok(None);
    }
    let Some((user, secret)) = line.split_once(':') else {
        return Err(err(line, "缺少冒号分隔的用户名与口令Hash"));
    };
    let user = user.trim();
    if user.is_empty() {
        return Err(err(line, "用户名为空"));
    }
    let secret = secret.trim();
    if let Some(sha) = secret.strip_prefix("{SHA}") {
        if sha.len() != 28 {
            return Err(err(line, "{SHA} 的 base64 长度不是 28"));
        }
        // 28 个无填充 base64 字符恰好解出 21 字节，而 SHA-1 摘要是 20 字节。
        // 只查"能否解码"会让长度不对的串加载成功、却因 const_eq 长度不等
        // 永远登不进——与其它 crypt 形态"加载期拒绝坏形状"的纪律保持一致。
        if b64_decode(sha).is_none_or(|d| d.len() != 20) {
            return Err(err(
                line,
                "{SHA} 的 base64 解码后不是 20 字节(SHA-1 摘要长度)",
            ));
        }
        return Ok(Some(Entry {
            user: user.to_string(),
            kind: HashKind::Sha1Base64,
            secret: sha.to_string(),
        }));
    }
    // $apr1$（Apache MD5）：结构是 `$apr1$<salt>$<22 chars>`。salt 1..=8 字符，
    // 摘要 22 字符且只能落在 crypt 字母表内——写错的形状在加载期就拒，
    // 不允许"解析成功但永远校验不通过"。
    if let Some(rest) = secret.strip_prefix(APR1_MAGIC) {
        let Some((salt, digest)) = rest.split_once('$') else {
            return Err(err(line, "$apr1$ 缺少 salt/摘要分隔符".to_string()));
        };
        if salt.is_empty() || salt.len() > 8 {
            return Err(err(line, "$apr1$ 的 salt 必须是 1..=8 字符".to_string()));
        }
        if digest.len() != 22 || !digest.bytes().all(|b| APR1_ALPHABET.contains(&b)) {
            return Err(err(
                line,
                "$apr1$ 的摘要必须是 22 字符的 crypt 字母表".to_string(),
            ));
        }
        return Ok(Some(Entry {
            user: user.to_string(),
            kind: HashKind::Apr1,
            secret: secret.to_string(),
        }));
    }
    // bcrypt（`$2a$`/`$2b$`/`$2y$`，`htpasswd -B`）：自研实现见 [`bcrypt`]，
    // 解析失败的形状（cost 越界 / salt 非法 / 摘要长度不对）在加载期拒绝。
    if secret.starts_with("$2a$") || secret.starts_with("$2b$") || secret.starts_with("$2y$") {
        let Some((cost, _, _)) = bcrypt::parse(secret) else {
            return Err(err(
                line,
                "bcrypt Hash 的形状非法（cost 应为 04..=31，salt 22 字符，摘要 31 字符）",
            ));
        };
        // 应用级 cost 上限：规格允许到 31，但 HTTP 登录路径必须限制单次
        // CPU 成本；超限在加载期拒绝，不能等请求进来才永久占住 worker。
        if cost > BCRYPT_APP_MAX_COST {
            return Err(err(
                line,
                format!("bcrypt cost {cost} 超过应用级上限 {BCRYPT_APP_MAX_COST}（实用范围 ≤ 15）"),
            ));
        }
        return Ok(Some(Entry {
            user: user.to_string(),
            kind: HashKind::Bcrypt,
            secret: secret.to_string(),
        }));
    }
    // MD5-crypt / SHA-crypt（`$1$` / `$5$` / `$6$`，`crypt(3)` 的标准形态）：
    // 自研实现见 [`crypt`]，**不依赖平台 libc 的 `crypt_r`**（Windows 上根本没有）。
    // 形状非法（salt 过长 / 摘要长度不对 / rounds 越界）在加载期拒绝。
    for (prefix, kind) in [
        ("$1$", HashKind::Md5Crypt),
        ("$5$", HashKind::Sha256Crypt),
        ("$6$", HashKind::Sha512Crypt),
    ] {
        if secret.starts_with(prefix) {
            // 轮次应用级上限必须在形状校验**之前**：形状校验本身就会完整跑
            // 一遍 KDF，rounds=999999999 的条目会把启动/登录挂死数天
            if let Some(r) = crypt::sha_crypt_rounds_of(secret)
                && r > crypt::SHA_CRYPT_APP_MAX_ROUNDS
            {
                return Err(err(
                    line,
                    format!(
                        "crypt(3) rounds={r} 超过应用级上限 {}",
                        crypt::SHA_CRYPT_APP_MAX_ROUNDS
                    ),
                ));
            }
            let ok = match kind {
                HashKind::Md5Crypt => crypt::md5_crypt_verify(b"x", secret).is_some(),
                HashKind::Sha256Crypt => {
                    crypt::sha_crypt_verify(b"x", crypt::ShaCrypt::Sha256, secret).is_some()
                }
                _ => crypt::sha_crypt_verify(b"x", crypt::ShaCrypt::Sha512, secret).is_some(),
            };
            if !ok {
                return Err(err(
                    line,
                    "crypt(3) Hash 的形状非法（salt 超长或摘要长度不对）",
                ));
            }
            return Ok(Some(Entry {
                user: user.to_string(),
                kind,
                secret: secret.to_string(),
            }));
        }
    }
    // 任何 `{SCHEME}` 前缀只要不是我们支持的 `{SHA}`，一律显式拒绝。
    // 静默当明文放过去会变成"加载成功但谁都登不进"的静默故障 ——
    // 而且明文比对 `"{SSHA}xxx"` 与用户口令几乎不可能相等，等于永久 401。
    if secret.starts_with('{') {
        if let Some(end) = secret.find('}') {
            let scheme = &secret[1..end];
            return Err(err(
                line,
                format!(
                    "不支持 {{{scheme}}} 编码（仅支持明文 / {{SHA}} / $apr1$ / $2a$..$2y$ / $1$ / $5$ / $6$）"
                ),
            ));
        }
        return Err(err(line, "以 `{` 开头的口令 Hash 缺少 `}` 结束"));
    }
    if secret.is_empty() {
        return Err(err(line, "口令Hash为空"));
    }
    Ok(Some(Entry {
        user: user.to_string(),
        kind: HashKind::Plain,
        secret: secret.to_string(),
    }))
}

/// 各 KDF 形态的固定 dummy 串（形状合法的常量，校验结果恒为 false、用后即弃）。
///
/// apr1 / crypt(3) 的轮数由形态决定（恒定 1000 / ≥5000 轮），常量串天然与
/// 命中路径同阶；这些向量与单元测试里的 OpenSSL / htpasswd 锚点同源，
/// 形状已由既有测试钉住。
const DUMMY_APR1: &str = "$apr1$saltsalt$LrttParrLPdxvgutaSXWJ0";
const DUMMY_MD5_CRYPT: &str = "$1$saltsalt$qjXMvbEw8oaL.CzflDtaK/";
// 仅测试用来钉住旧安起点串的形状；生产 dummy 改为按文件内最大 rounds 现算。
#[cfg(test)]
const DUMMY_SHA256_CRYPT: &str = "$5$saltsalt$gOjOtoMpVhru2uyjeJSEc/JaLQWOXMNmlOnj6T4AtC.";
#[cfg(test)]
const DUMMY_SHA512_CRYPT: &str = "$6$saltsalt$qFmFH.bQmmtXzyBY0s9v7Oicd2z4XSIecDzlB5KiA2/jctKu9YterLp8wwnSq.qc.eoxqOmSuNp2xS0ktL3nh/";
/// bcrypt 锚点串：只借用它的 salt 字节，按文件内实际出现的 cost 现算 dummy 摘要。
const DUMMY_BCRYPT_ANCHOR: &str = "$2a$05$CCCCCCCCCCCCCCCCCCCCC.E5YPO9kmyuRGyh0XouQYb4YMJKvyOeW";
const DUMMY_BCRYPT_SALT_TEXT: &str = "CCCCCCCCCCCCCCCCCCCCC.";

/// 构造期收集文件里实际出现过的 KDF 形态，为每种生成一条 dummy 条目：
/// 用户不存在时逐条走**完整的校验路径**，兜底成本与命中路径同阶。
///
/// 为什么必须这样做：旧实现里"用户不存在"只烧 1 次 SHA-1（µs 级），而命中
/// 路径要跑完整 KDF（bcrypt 2^cost 轮 / apr1 1000 轮 / sha-crypt ≥5000 轮），
/// 时间差 2~4 个数量级，攻击者用它就能枚举用户名。
///
/// - 明文与 `{SHA}` 形态本身只有 const_eq / 一次 SHA-1，兜底的 SHA-1 已覆盖；
/// - bcrypt 的成本是 2^cost，dummy 必须按**文件内最高 cost** 现算一条合法串——
///   兜底宁可比命中更贵（残余信号被压成"更快 = 存在但 cost 更低"），
///   也绝不反过来让"不存在"成为最快的可区分路径。
fn build_dummies(entries: &HashMap<String, Entry>) -> Vec<Entry> {
    let mut dummies = Vec::new();
    let max_cost = entries
        .values()
        .filter(|e| e.kind == HashKind::Bcrypt)
        .filter_map(|e| bcrypt::parse(&e.secret).map(|(cost, _, _)| cost))
        .max();
    if let Some(cost) = max_cost {
        // 借锚点的 salt 现算 dummy 摘要：这次计算只在构造期发生一次，
        // verify 时针对真实口令的完整 KDF 才是兜底成本
        let (_, salt, _) = bcrypt::parse(DUMMY_BCRYPT_ANCHOR).expect("锚点串形状已由测试钉住");
        let digest = bcrypt::bcrypt(b"xorevia-dummy", &salt, cost);
        dummies.push(Entry {
            user: String::new(),
            kind: HashKind::Bcrypt,
            // cost 已被解析期限制在 04..=10，两位数字的形态必然成立
            secret: format!("$2y${cost:02}${DUMMY_BCRYPT_SALT_TEXT}{digest}"),
        });
    }
    let mut push_const = |kind: HashKind, secret: &str| {
        dummies.push(Entry {
            user: String::new(),
            kind,
            secret: secret.to_string(),
        })
    };
    let has = |kind: HashKind| entries.values().any(|e| e.kind == kind);
    if has(HashKind::Apr1) {
        push_const(HashKind::Apr1, DUMMY_APR1);
    }
    if has(HashKind::Md5Crypt) {
        push_const(HashKind::Md5Crypt, DUMMY_MD5_CRYPT);
    }
    // SHA-crypt 的 dummy 不能沿用默认 5000 轮的常量串：真实条目可以是
    // rounds=1,000,000，命中路径 200 倍慢，"用户不存在"就成了最快的分支，
    // 计时可枚举用户名。与 bcrypt 同口径，按文件内实际最大 rounds 现算。
    for (kind, magic) in [
        (HashKind::Sha256Crypt, crypt::ShaCrypt::Sha256),
        (HashKind::Sha512Crypt, crypt::ShaCrypt::Sha512),
    ] {
        let Some(rounds) = entries
            .values()
            .filter(|e| e.kind == kind)
            .filter_map(|e| crypt::sha_crypt_rounds_of(&e.secret))
            .max()
        else {
            continue;
        };
        let digest = crypt::sha_crypt_digest_text(magic, b"xorevia-dummy", b"saltsalt", rounds);
        let prefix = match magic {
            crypt::ShaCrypt::Sha256 => "$5$",
            crypt::ShaCrypt::Sha512 => "$6$",
        };
        dummies.push(Entry {
            user: String::new(),
            kind,
            secret: format!("{prefix}rounds={rounds}$saltsalt${digest}"),
        });
    }
    dummies
}

/// 口令校验表：`HashMap<user, Entry>` 的薄封装，构造期就把坏行全部拒掉。
///
/// `dummies` 是构造期按文件内出现过的 KDF 形态生成的兜底条目（见
/// [`build_dummies`]）：用户不存在时也要跑同阶的 KDF，堵住"用响应时间
/// 筛出有效用户名"的计时侧信道。
#[derive(Clone, Debug, Default)]
pub struct Credentials {
    entries: HashMap<String, Entry>,
    dummies: Vec<Entry>,
}

impl Credentials {
    /// 解析整份 htpasswd 文本。任一行非法即整体失败——
    /// "跳过坏行继续服务"会让运维以为某用户存在，是最难排查的一类故障。
    pub fn parse(text: &str) -> std::result::Result<Credentials, AuthError> {
        let mut entries = HashMap::new();
        for line in text.lines() {
            if let Some(e) = parse_entry(line)? {
                // 同名用户后出现者覆盖先出现者（与 Apache 一致）
                entries.insert(e.user.clone(), e);
            }
        }
        let dummies = build_dummies(&entries);
        Ok(Credentials { entries, dummies })
    }

    /// 从文件读取（同步小文件；htpasswd 通常是几十到几百行）。
    pub fn load(path: impl AsRef<std::path::Path>) -> std::result::Result<Credentials, AuthError> {
        let path = path.as_ref();
        let text = std::fs::read_to_string(path).map_err(|e| AuthError {
            // 路径不是机密，保留原文（Windows 盘符自带冒号，走 `err()` 的
            // 行脱敏会把 `F:\...\htpasswd` 错误地砍成 `F:<redacted>`）
            value: path.display().to_string(),
            reason: format!("读取失败: {e}"),
        })?;
        Credentials::parse(&text)
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// 口令长度上限（字节）。见 [`Credentials::verify`]：sha-crypt 的中间缓冲
    /// 与口号的平方成正比，不设上限时一个请求就能分配上百 MB。
    pub const MAX_PASSWORD_BYTES: usize = 512;

    /// 校验一对用户名/口令。
    ///
    /// **不区分"用户不存在"与"口令错误"**：两条路径都返回 false，调用方给出
    /// 同一个 401。更难的是**耗时也必须同阶**——只要有任何一条路径成为
    /// "最快分支"，它本身就是用户名枚举的判定器。
    ///
    /// 因此这里让**所有路径**先付同一份固定成本基线：一次 SHA-1（覆盖明文 /
    /// `{SHA}` 这类廉价形态）+ 全部 dummy KDF（按文件内最高 cost / rounds
    /// 现算，见 [`build_dummies`]）。只有在用户确实存在时才额外叠加一次真实
    /// 校验。dummy 基线**不能**只在"用户不存在"时跑：否则"存在但用明文/
    /// `{SHA}`"的账号只做 const_eq / 一次 SHA-1，会比不存在路径快几个数量级，
    /// 攻击者据此就能把弱口令账号从用户名海里挑出来。
    pub fn verify(&self, user: &str, password: &str) -> bool {
        // 口令长度硬上限。`sha_crypt_digest` 的第 4 步是 H(pw 重复 len(pw) 次)，
        // 中间缓冲是 **len(pw)²** 字节：头行上限 16 KiB 的 Basic 凭据能塞进
        // ~11.8 KB 口令 → 单次调用分配 ~139 MB，再乘 dummy 条数。glibc 自己
        // 把 key 截到 256 字节；这里取 512（远超任何真实口令，且平方后仅 256 KiB）。
        if password.len() > Self::MAX_PASSWORD_BYTES {
            return false;
        }
        // 固定成本基线：廉价形态一次 SHA-1，昂贵形态全部 dummy。
        // 对所有路径无条件执行，把主导成本与"用户是否存在"彻底解耦。
        let _ = sha1(password.as_bytes());
        for dummy in &self.dummies {
            let _ = verify_entry(password, dummy);
        }
        // 真实校验：存在时叠加（同阶内多一次 KDF，远程网络抖动下无法可靠区分），
        // 不存在时只有基线。返回值即最终答案。
        self.entries
            .get(user)
            .is_some_and(|entry| verify_entry(password, entry))
    }
}

/// 单条记录的完整校验路径。命中路径与兜底 dummy **共用同一个函数**：
/// 用户不存在时的兜底跑的就是命中路径同一段代码，成本天然同阶。
fn verify_entry(password: &str, entry: &Entry) -> bool {
    match entry.kind {
        HashKind::Plain => const_eq(entry.secret.as_bytes(), password.as_bytes()),
        HashKind::Sha1Base64 => {
            let Some(want) = b64_decode(&entry.secret) else {
                return false;
            };
            let got = sha1(password.as_bytes());
            const_eq(&want, &got)
        }
        HashKind::Apr1 => {
            // `$apr1$salt$digest`：salt 已在解析期校验过形状
            let rest = &entry.secret[APR1_MAGIC.len()..];
            let Some((salt, want)) = rest.split_once('$') else {
                return false;
            };
            let got = apr1_md5(password.as_bytes(), salt);
            const_eq(got.as_bytes(), want.as_bytes())
        }
        HashKind::Md5Crypt | HashKind::Sha256Crypt | HashKind::Sha512Crypt => {
            // 三种 `crypt(3)` 形态：解析期已校验过形状，这里只算摘要比对
            let got = match entry.kind {
                HashKind::Md5Crypt => crypt::md5_crypt_verify(password.as_bytes(), &entry.secret),
                HashKind::Sha256Crypt => crypt::sha_crypt_verify(
                    password.as_bytes(),
                    crypt::ShaCrypt::Sha256,
                    &entry.secret,
                ),
                _ => crypt::sha_crypt_verify(
                    password.as_bytes(),
                    crypt::ShaCrypt::Sha512,
                    &entry.secret,
                ),
            };
            got.unwrap_or(false)
        }
        HashKind::Bcrypt => {
            // bcrypt 的摘要长度恒定（31 字符），`const_eq` 的长度检查仍然生效。
            // 兜底成本的对齐不在这里发生：用户不存在时走的是构造期生成的
            // dummy 条目（按文件内最高 cost 现算），并经由本函数执行同样的
            // KDF——见 `build_dummies`，而不是像旧实现那样拿一次 SHA-1 冒充。
            matches!(bcrypt::verify(password, &entry.secret), Some(true))
        }
    }
}

/// 常量时间比较：逐字节 XOR 累加，长度不等立即 false（长度本身不是秘密）。
///
/// `pub(crate)`：bcrypt / crypt(3) 的摘要比对也必须走这里——它们的
/// `verify` 内部曾是普通 `==`，与模块文档"口令比对走逐字节 XOR 累加"
/// 的承诺不符（摘要第几个字节不同会泄漏成计时差异）。
pub(crate) fn const_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..a.len() {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

/// 解析 `Authorization: Basic <base64(user:pass)>`。
///
/// 只认 Basic；其他 scheme 一律返回 `None`，不做嗅探。
/// 用户名禁止含冒号（Basic 的口令可以含冒号，所以从**第一个**冒号切）。
pub fn parse_authorization(value: &str) -> Option<(String, String)> {
    let mut it = value.trim().splitn(2, char::is_whitespace);
    let scheme = it.next()?;
    let token = it.next()?.trim();
    if !scheme.eq_ignore_ascii_case("Basic") {
        return None;
    }
    let raw = b64_decode(token)?;
    let text = String::from_utf8(raw).ok()?;
    let idx = text.find(':')?;
    let user = &text[..idx];
    let pass = &text[idx + 1..];
    if user.is_empty() || user.contains(':') {
        return None;
    }
    Some((user.to_string(), pass.to_string()))
}

// ---------------------------------------------------------------------------
// 中间件
// ---------------------------------------------------------------------------

/// Basic 认证中间件（location 级）。
///
/// ```
/// use xorevia_basic_auth::BasicAuth;
///
/// let creds = xorevia_basic_auth::Credentials::parse("alice:secret\n").unwrap();
/// let mw: std::sync::Arc<dyn xorevia_middleware::Middleware<()>> =
///     BasicAuth::new(creds).realm("Ops").layer();
/// # let _ = mw;
/// ```
#[derive(Clone)]
pub struct BasicAuth {
    creds: Arc<Credentials>,
    realm: String,
    /// 在 spawn_blocking 之前先取得许可，避免请求洪峰把 Tokio 阻塞队列也打满。
    blocking: Arc<Semaphore>,
}

impl BasicAuth {
    /// 默认同时执行的 KDF 校验数；超过后请求异步等待，不新增阻塞任务。
    pub const DEFAULT_MAX_BLOCKING_VERIFICATIONS: usize = 8;

    pub fn new(creds: Credentials) -> BasicAuth {
        BasicAuth {
            creds: Arc::new(creds),
            realm: DEFAULT_REALM.to_string(),
            blocking: Arc::new(Semaphore::new(Self::DEFAULT_MAX_BLOCKING_VERIFICATIONS)),
        }
    }

    /// `auth_basic_user_file` 的等价物：直接给路径。
    pub fn from_file(
        path: impl AsRef<std::path::Path>,
    ) -> std::result::Result<BasicAuth, AuthError> {
        Ok(BasicAuth::new(Credentials::load(path)?))
    }

    /// realm 出现在 `WWW-Authenticate` 头里。
    pub fn realm(mut self, realm: impl Into<String>) -> BasicAuth {
        self.realm = realm.into();
        self
    }

    /// 用户数（仅用于测试与自省）。
    pub fn user_count(&self) -> usize {
        self.creds.len()
    }

    /// 限制同时进入 `spawn_blocking` 的 KDF 校验数。0 按 1 处理，确保
    /// 这个护栏不会被误配置成永久等待。
    pub fn max_blocking_verifications(mut self, max: usize) -> BasicAuth {
        self.blocking = Arc::new(Semaphore::new(max.max(1)));
        self
    }

    /// 单次校验等待阻塞名额的上限（审计 L-1）：`acquire` 无超时会在
    /// KDF 池被打满时让请求**无限期挂起**——既占住连接与 worker，又让
    /// 攻击者用慢请求把服务拖死。超时按"校验失败"处理（401 fail-closed），
    /// 合法用户重试即可，而攻击者拿不到任何额外的东西。
    const ACQUIRE_TIMEOUT: Duration = Duration::from_secs(5);

    async fn verify_async(&self, user: &str, password: &str) -> bool {
        let permit = match tokio::time::timeout(Self::ACQUIRE_TIMEOUT, self.blocking.acquire()).await
        {
            Ok(Ok(permit)) => permit,
            // 名额等待超时 / 信号量关闭 / 运行时关停：一律按校验失败处理
            Ok(Err(_)) | Err(_) => return false,
        };
        let creds = Arc::clone(&self.creds);
        let user = user.to_string();
        let password = password.to_string();
        let result = tokio::task::spawn_blocking(move || creds.verify(&user, &password)).await;
        drop(permit);
        result.unwrap_or(false)
    }

    /// 转成可 `use_middleware` 的层。
    pub fn layer<S>(self) -> std::sync::Arc<dyn Middleware<S>>
    where
        S: Clone + Send + Sync + 'static,
    {
        std::sync::Arc::new(self)
    }
}

impl<S: Clone + Send + Sync + 'static> Middleware<S> for BasicAuth {
    fn handle<'a>(&'a self, req: Request, next: Next<'a, S>) -> BoxFuture<'a, Response> {
        Box::pin(async move {
            // get_str 走的是 HeaderMap 的快路径（已知头槽位），
            // 且对非 UTF-8 值返回 None 而不是 panic —— 头值是不可信输入
            let presented = req
                .headers()
                .get_str(KnownHeader::Authorization.as_str())
                .and_then(|v| parse_authorization(&v));
            let ok = if let Some((user, password)) = presented.as_ref() {
                self.verify_async(user, password).await
            } else {
                false
            };
            if ok {
                // 放行：把用户名挂到 extensions，业务侧不必再解一次 base64
                let mut req = req;
                if let Some((u, _)) = presented {
                    req.extensions_mut().insert(AuthUser(u));
                }
                return next.run(req).await;
            }
            // 401 必须带 WWW-Authenticate，否则浏览器不会弹认证框，
            // 用户看到的就是一个没有任何解释的 401。
            // realm 要按 RFC 7235 的 quoted-string 转义：引号与反斜杠必须转掉，
            // 否则一个含引号的 realm 会截断头部（头注入）。
            let realm = escape_realm(&self.realm);
            Response::with_status(StatusCode::UNAUTHORIZED)
                .header("www-authenticate", format!("Basic realm=\"{realm}\""))
                .header(
                    KnownHeader::ContentType.as_str(),
                    "text/plain; charset=utf-8",
                )
                .body(b"401 Unauthorized\n".to_vec())
        })
    }

    fn name(&self) -> &str {
        "BasicAuth"
    }
}

/// 认证通过后挂到请求 extensions 的用户名。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthUser(pub String);

/// realm 按 quoted-string 转义（RFC 7235 §2.2）：只允许 qdtext。
fn escape_realm(realm: &str) -> String {
    let mut out = String::with_capacity(realm.len());
    for c in realm.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if (c as u32) < 0x20 || c as u32 == 0x7f => out.push(' '),
            c => out.push(c),
        }
    }
    out
}
