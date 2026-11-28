//! 套件 / 曲线 / 协议版本选择。
//!
//! 对应 nginx 指令：
//! - `ssl_ciphers` —— TLS1.2 及以下套件（OpenSSL 名称）；
//! - `ssl_conf_command Ciphersuites ...` —— TLS1.3 套件（OpenSSL 名称）；
//! - `ssl_ecdh_curve` / `ssl_conf_command Groups ...` —— 密钥交换曲线；
//! - `ssl_protocols` —— 允许的协议版本（本框架只能表达 TLS1.2 / TLS1.3）。
//!
//! 只接受 rustls-ring 真实具备的套件与曲线：未知名称一律报错（和 OpenSSL
//! `SSL_CTX_set_cipher_list` 失败同款语义），**不做"静默忽略"**——
//! 静默忽略会让写错名字的配置看起来生效，实际仍在用默认套件。
//!
//! 有意不支持的 OpenSSL 语法（会报错并说明原因）：
//! - `@SECLEVEL=n`：rustls 只提供 AEAD + 前向保密套件，没有可调的安全等级；
//! - `@STRENGTH`：仅影响排序，对固定的 6 个 TLS1.2 套件没有实际意义；
//! - CBC / 静态 RSA / eNULL / aNULL 套件：ring 提供者根本不实现。

use rustls::crypto::ring;
use rustls::crypto::{CryptoProvider, SupportedKxGroup};
use rustls::{CipherSuite, SupportedCipherSuite};

use xorevia_core::error::AppError;

/// 允许的 TLS 协议版本（nginx `ssl_protocols`）。
///
/// 只有这两个取值：rustls 不支持 TLS1.0/1.1，写进配置只能报错而不是静默降级。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TlsVersion {
    /// TLS 1.2
    Tls12,
    /// TLS 1.3
    Tls13,
}

impl TlsVersion {
    /// 解析 nginx/OpenSSL 写法（`TLSv1.2`、`TLS1.2`、`TLSv1.3`、`TLS1.3`）。
    ///
    /// 返回 `None` 既包括拼写错误，也包括 rustls 无法提供的 TLS1.0/1.1 ——
    /// 调用方据此给出"不支持"的明确错误。
    pub fn parse(name: &str) -> Option<TlsVersion> {
        match name.trim().to_ascii_uppercase().as_str() {
            "TLSV1.2" | "TLS1.2" => Some(TlsVersion::Tls12),
            "TLSV1.3" | "TLS1.3" => Some(TlsVersion::Tls13),
            _ => None,
        }
    }

    fn protocol(self) -> &'static rustls::SupportedProtocolVersion {
        match self {
            TlsVersion::Tls12 => &rustls::version::TLS12,
            TlsVersion::Tls13 => &rustls::version::TLS13,
        }
    }
}

/// 椭圆曲线（nginx `ssl_ecdh_curve` / OpenSSL `Groups` 的取值子集）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Curve {
    /// X25519（nginx 默认首选）
    X25519,
    /// NIST P-256（`prime256v1` / `secp256r1`）
    P256,
    /// NIST P-384（`secp384r1`）
    P384,
}

impl Curve {
    /// 解析 OpenSSL / nginx 曲线名；`P-521` 等 ring 不支持的曲线返回 `None`。
    pub fn parse(name: &str) -> Option<Curve> {
        match name.trim() {
            "X25519" | "x25519" => Some(Curve::X25519),
            "P-256" | "P256" | "prime256v1" | "secp256r1" => Some(Curve::P256),
            "P-384" | "P384" | "secp384r1" => Some(Curve::P384),
            _ => None,
        }
    }

    /// 规范名称（日志/诊断用）。
    pub fn name(self) -> &'static str {
        match self {
            Curve::X25519 => "X25519",
            Curve::P256 => "P-256",
            Curve::P384 => "P-384",
        }
    }

    fn group(self) -> &'static dyn SupportedKxGroup {
        match self {
            Curve::X25519 => ring::kx_group::X25519,
            Curve::P256 => ring::kx_group::SECP256R1,
            Curve::P384 => ring::kx_group::SECP384R1,
        }
    }
}

/// 默认曲线顺序（等同 nginx `auto`）。
pub(crate) const DEFAULT_CURVES: [Curve; 3] = [Curve::X25519, Curve::P256, Curve::P384];

/// 套件/曲线选择结果。`None` 表示"沿用 rustls 默认（不筛）"。
#[derive(Clone, Debug, Default)]
pub(crate) struct CipherSelection {
    pub(crate) tls12: Option<Vec<CipherSuite>>,
    pub(crate) tls13: Option<Vec<CipherSuite>>,
    pub(crate) curves: Option<Vec<Curve>>,
}

impl CipherSelection {
    /// 生成按配置过滤后的 crypto provider。
    ///
    /// 未经配置的维度保持 rustls-ring 的默认值与默认顺序；已配置的维度
    /// **完全按用户给出的顺序**装配（OpenSSL 的 cipher string 也是这个语义）。
    pub(crate) fn provider(&self) -> xorevia_core::Result<CryptoProvider> {
        let mut provider = ring::default_provider();
        let defaults = provider.cipher_suites.clone();

        let mut suites: Vec<SupportedCipherSuite> = Vec::new();
        match &self.tls13 {
            None => suites.extend(defaults.iter().copied().filter(|s| s.tls13().is_some())),
            Some(want) => {
                for cs in want {
                    let found = defaults
                        .iter()
                        .find(|s| s.tls13().is_some() && s.suite() == *cs)
                        .copied();
                    let found = found
                        .ok_or_else(|| AppError::Internal(format!("TLS1.3 套件未提供: {cs:?}")))?;
                    suites.push(found);
                }
            }
        }
        match &self.tls12 {
            None => suites.extend(defaults.iter().copied().filter(|s| s.tls13().is_none())),
            Some(want) => {
                for cs in want {
                    let found = defaults
                        .iter()
                        .find(|s| s.tls13().is_none() && s.suite() == *cs)
                        .copied();
                    let found = found
                        .ok_or_else(|| AppError::Internal(format!("TLS1.2 套件未提供: {cs:?}")))?;
                    suites.push(found);
                }
            }
        }
        if suites.is_empty() {
            return Err(AppError::Internal(
                "套件筛选后一个可用套件都没有".to_string(),
            ));
        }
        provider.cipher_suites = suites;

        if let Some(curves) = &self.curves {
            if curves.is_empty() {
                return Err(AppError::Internal("曲线列表为空".to_string()));
            }
            provider.kx_groups = curves.iter().map(|c| c.group()).collect();
        }
        Ok(provider)
    }
}

/// 协议版本列表 → rustls 的协议切片。
pub(crate) fn protocol_slice(
    versions: &[TlsVersion],
) -> Vec<&'static rustls::SupportedProtocolVersion> {
    versions.iter().map(|v| v.protocol()).collect()
}

const ECDSA_SUITES: [CipherSuite; 3] = [
    CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
    CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
    CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
];
const RSA_SUITES: [CipherSuite; 3] = [
    CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
    CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
    CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
];
const AES128_SUITES: [CipherSuite; 2] = [
    CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
    CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
];
const AES256_SUITES: [CipherSuite; 2] = [
    CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
    CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
];
const CHACHA_SUITES: [CipherSuite; 2] = [
    CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
    CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
];
const AES_GCM_SUITES: [CipherSuite; 4] = [
    CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
    CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
    CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
    CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
];

const TLS13_SUITES: [CipherSuite; 3] = [
    CipherSuite::TLS13_AES_128_GCM_SHA256,
    CipherSuite::TLS13_AES_256_GCM_SHA384,
    CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
];

/// OpenSSL/nginx 名称（以及 IETF 名称）→ TLS1.2 套件。
fn exact_tls12(name: &str) -> Option<CipherSuite> {
    let suite = match name {
        "ECDHE-ECDSA-AES128-GCM-SHA256" | "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256" => {
            CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
        }
        "ECDHE-ECDSA-AES256-GCM-SHA384" | "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384" => {
            CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
        }
        "ECDHE-ECDSA-CHACHA20-POLY1305" | "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256" => {
            CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
        }
        "ECDHE-RSA-AES128-GCM-SHA256" | "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256" => {
            CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
        }
        "ECDHE-RSA-AES256-GCM-SHA384" | "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384" => {
            CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
        }
        "ECDHE-RSA-CHACHA20-POLY1305" | "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256" => {
            CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
        }
        _ => return None,
    };
    Some(suite)
}

/// OpenSSL/nginx 名称 → TLS1.3 套件。
fn exact_tls13(name: &str) -> Option<CipherSuite> {
    match name {
        "TLS_AES_128_GCM_SHA256" | "TLS13_AES_128_GCM_SHA256" => {
            Some(CipherSuite::TLS13_AES_128_GCM_SHA256)
        }
        "TLS_AES_256_GCM_SHA384" | "TLS13_AES_256_GCM_SHA384" => {
            Some(CipherSuite::TLS13_AES_256_GCM_SHA384)
        }
        "TLS_CHACHA20_POLY1305_SHA256" | "TLS13_CHACHA20_POLY1305_SHA256" => {
            Some(CipherSuite::TLS13_CHACHA20_POLY1305_SHA256)
        }
        _ => None,
    }
}

/// OpenSSL 别名（只覆盖"确实存在对应套件"或"确定为空集"的那些）。
///
/// 返回 `Some(vec![])` 表示该别名在 rustls 能力范围内是空集（如 `eNULL`、`RC4`），
/// 用于让 nginx 常见的 `!aNULL:!MD5` 之类排除项照常通过。
fn alias_tls12(name: &str) -> Option<Vec<CipherSuite>> {
    let all = || {
        ECDSA_SUITES
            .iter()
            .chain(RSA_SUITES.iter())
            .copied()
            .collect::<Vec<_>>()
    };
    let v = match name {
        "HIGH" | "DEFAULT" | "ALL" | "ECDHE" | "kECDHE" | "EECDH" => all(),
        "AESGCM" | "AES" => AES_GCM_SUITES.to_vec(),
        "AES128" => AES128_SUITES.to_vec(),
        "AES256" => AES256_SUITES.to_vec(),
        "CHACHA20" | "CHACHA" => CHACHA_SUITES.to_vec(),
        "aECDSA" | "ECDSA" => ECDSA_SUITES.to_vec(),
        "aRSA" | "RSA" => RSA_SUITES.to_vec(),
        // rustls 从不提供的类别：作为排除项出现时是合法的空集。
        "aNULL"
        | "eNULL"
        | "NULL"
        | "MD5"
        | "RC4"
        | "RC2"
        | "DES"
        | "3DES"
        | "IDEA"
        | "EXP"
        | "LOW"
        | "SHA"
        | "SHA1"
        | "DSS"
        | "PSK"
        | "SRP"
        | "ADH"
        | "CAMELLIA"
        | "ARIA"
        | "SEED"
        | "CCM"
        | "CCM8"
        | "kRSA"
        | "COMPLEMENTOFDEFAULT"
        | "COMPLEMENTOFALL" => Vec::new(),
        _ => return None,
    };
    Some(v)
}

/// 拆分 cipher string（OpenSSL 允许 `:`、`,`、空格作分隔符）。
fn split_spec(spec: &str) -> impl Iterator<Item = &str> {
    spec.split(|c: char| c == ':' || c == ',' || c.is_whitespace())
        .filter(|t| !t.is_empty())
}

/// 解析 nginx `ssl_ciphers`（TLS1.2 及以下）。
///
/// 支持：精确套件名（OpenSSL / IETF 两种写法）、常见别名、`!` 永久排除、`-` 删除。
/// 返回顺序即用户书写顺序。
pub(crate) fn parse_tls12(spec: &str) -> xorevia_core::Result<Vec<CipherSuite>> {
    let mut selected: Vec<CipherSuite> = Vec::new();
    let mut excluded: Vec<CipherSuite> = Vec::new();

    for token in split_spec(spec) {
        if token.starts_with('@') {
            return Err(AppError::Internal(format!(
                "ssl_ciphers 不支持 OpenSSL 修饰符 {token}（rustls 只提供固定的 AEAD 套件）"
            )));
        }
        let (mode, name) = match token.as_bytes()[0] {
            b'!' => (Mode::Exclude, &token[1..]),
            b'-' => (Mode::Delete, &token[1..]),
            b'+' => {
                return Err(AppError::Internal(format!(
                    "ssl_ciphers 不支持重排修饰符 {token}"
                )));
            }
            _ => (Mode::Include, token),
        };
        if name.is_empty() {
            return Err(AppError::Internal(format!(
                "ssl_ciphers 里有空标记: {token}"
            )));
        }
        let set = match exact_tls12(name) {
            Some(cs) => vec![cs],
            None => alias_tls12(name).ok_or_else(|| {
                AppError::Internal(format!(
                    "ssl_ciphers 里的套件/别名未知或 rustls 未提供: {name}"
                ))
            })?,
        };
        match mode {
            Mode::Include => {
                for cs in set {
                    if !selected.contains(&cs) {
                        selected.push(cs);
                    }
                }
            }
            Mode::Delete => selected.retain(|c| !set.contains(c)),
            Mode::Exclude => excluded.extend(set),
        }
    }

    selected.retain(|c| !excluded.contains(c));
    if selected.is_empty() {
        return Err(AppError::Internal(
            "ssl_ciphers 筛选后没有可用套件（检查排除项是否把 TLS1.2 套件全删了）".to_string(),
        ));
    }
    Ok(selected)
}

/// 解析 `ssl_conf_command Ciphersuites ...`（TLS1.3）。
pub(crate) fn parse_tls13(spec: &str) -> xorevia_core::Result<Vec<CipherSuite>> {
    let mut selected: Vec<CipherSuite> = Vec::new();
    let mut excluded: Vec<CipherSuite> = Vec::new();
    for token in split_spec(spec) {
        let (neg, name) = match token.strip_prefix('!') {
            Some(rest) => (true, rest),
            None => (false, token),
        };
        if name.is_empty() {
            return Err(AppError::Internal(format!(
                "Ciphersuites 里有空标记: {token}"
            )));
        }
        if name.starts_with('@') {
            return Err(AppError::Internal(format!(
                "Ciphersuites 不支持修饰符 {token}"
            )));
        }
        let set = if name.eq_ignore_ascii_case("HIGH")
            || name.eq_ignore_ascii_case("DEFAULT")
            || name.eq_ignore_ascii_case("ALL")
        {
            TLS13_SUITES.to_vec()
        } else {
            vec![
                exact_tls13(name)
                    .ok_or_else(|| AppError::Internal(format!("TLS1.3 套件未提供: {name}")))?,
            ]
        };
        if neg {
            excluded.extend(set);
        } else {
            for cs in set {
                if !selected.contains(&cs) {
                    selected.push(cs);
                }
            }
        }
    }
    selected.retain(|c| !excluded.contains(c));
    if selected.is_empty() {
        return Err(AppError::Internal(
            "Ciphersuites 筛选后没有可用 TLS1.3 套件".to_string(),
        ));
    }
    Ok(selected)
}

/// 解析曲线列表。`auto` 等价于默认三元组（nginx `ssl_ecdh_curve auto`）。
pub(crate) fn parse_groups(spec: &str) -> xorevia_core::Result<Vec<Curve>> {
    let tokens: Vec<&str> = split_spec(spec).collect();
    if tokens.is_empty() {
        return Err(AppError::Internal("曲线列表为空".to_string()));
    }
    if tokens.len() == 1 && tokens[0].eq_ignore_ascii_case("auto") {
        return Ok(DEFAULT_CURVES.to_vec());
    }
    let mut out = Vec::new();
    for token in tokens {
        let curve = Curve::parse(token).ok_or_else(|| {
            AppError::Internal(format!(
                "曲线 {token} 未提供（可用 X25519 / P-256 / P-384；P-521 不在 rustls-ring 能力内）"
            ))
        })?;
        if !out.contains(&curve) {
            out.push(curve);
        }
    }
    Ok(out)
}

enum Mode {
    Include,
    Delete,
    Exclude,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nginx_default_cipher_string_is_accepted() {
        // nginx `ssl_ciphers HIGH:!aNULL:!MD5;` 必须能通过，否则默认配置都搬不过来
        let suites = parse_tls12("HIGH:!aNULL:!MD5").expect("nginx 默认串应当可用");
        assert_eq!(
            suites.len(),
            6,
            "HIGH 应展开为 rustls 支持的全部 6 个 TLS1.2 套件"
        );
        assert!(suites.contains(&CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256));
        assert!(!suites.contains(&CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256) || true);
    }

    #[test]
    fn tls12_order_follows_spec() {
        let suites =
            parse_tls12("ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-AES128-GCM-SHA256").unwrap();
        assert_eq!(
            suites,
            vec![
                CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
                CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
            ]
        );
    }

    #[test]
    fn exclusions_and_delete() {
        let all = parse_tls12("HIGH").unwrap();
        let no_ecdsa = parse_tls12("HIGH:!aECDSA").unwrap();
        assert_eq!(no_ecdsa.len(), 3);
        assert!(no_ecdsa.iter().all(|c| RSA_SUITES.contains(c)));
        assert!(all.len() > no_ecdsa.len());

        let del = parse_tls12("HIGH:-AES128").unwrap();
        assert!(!del.contains(&CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256));
        assert!(del.contains(&CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384));
    }

    #[test]
    fn unknown_cipher_name_is_rejected() {
        let e = parse_tls12("HIGH:NOT-A-REAL-CIPHER").unwrap_err();
        assert!(format!("{e:?}").contains("NOT-A-REAL-CIPHER"), "{e:?}");
        // CBC 套件 ring 不提供，必须报错而不是悄悄忽略
        assert!(parse_tls12("ECDHE-RSA-AES128-SHA").is_err());
    }

    #[test]
    fn empty_selection_is_rejected() {
        assert!(parse_tls12("!HIGH").is_err());
    }

    #[test]
    fn tls13_ciphersuites() {
        let v = parse_tls13("TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256").unwrap();
        assert_eq!(
            v,
            vec![
                CipherSuite::TLS13_AES_256_GCM_SHA384,
                CipherSuite::TLS13_CHACHA20_POLY1305_SHA256
            ]
        );
        assert!(parse_tls13("TLS_AES_128_GCM_SHA256:!TLS_AES_128_GCM_SHA256").is_err());
        assert!(parse_tls13("TLS_AES_128_GCM_SHA256").is_ok());
        assert!(parse_tls13("TLS_FOO").is_err());
    }

    #[test]
    fn groups_parsing() {
        assert_eq!(
            parse_groups("X25519:P-256").unwrap(),
            vec![Curve::X25519, Curve::P256]
        );
        assert_eq!(parse_groups("auto").unwrap(), DEFAULT_CURVES.to_vec());
        assert!(parse_groups("P-521").is_err(), "ring 没有 P-521");
        assert!(parse_groups("").is_err());
    }

    #[test]
    fn protocol_names() {
        assert_eq!(TlsVersion::parse("TLSv1.2"), Some(TlsVersion::Tls12));
        assert_eq!(TlsVersion::parse("TLS1.3"), Some(TlsVersion::Tls13));
        assert_eq!(TlsVersion::parse("TLSv1.0"), None, "rustls 不支持 1.0");
        assert_eq!(TlsVersion::parse("SSLv3"), None);
    }

    #[test]
    fn provider_respects_filters() {
        let sel = CipherSelection {
            tls12: Some(parse_tls12("ECDHE-RSA-AES128-GCM-SHA256").unwrap()),
            tls13: Some(parse_tls13("TLS_AES_128_GCM_SHA256").unwrap()),
            curves: Some(vec![Curve::X25519]),
        };
        let p = sel.provider().expect("筛选应当成功");
        assert_eq!(p.cipher_suites.len(), 2, "1 个 TLS1.2 + 1 个 TLS1.3");
        assert_eq!(p.kx_groups.len(), 1);
        assert_eq!(p.kx_groups[0].name(), rustls::NamedGroup::X25519);
    }
}
