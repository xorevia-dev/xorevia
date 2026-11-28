//! 最小 PEM 解码：证书链与私钥。
//!
//! 只实现 rustls 实际需要的三类私钥标签与 `CERTIFICATE`；不猜测加密私钥，
//! 也不接受非标准 base64。自研的原因是该能力只占几十行，而
//! `rustls-pemfile` 已停止维护，继续依赖会把一个无维护的解析器留在 TLS 边界上。

use std::fmt;

/// PEM 解码错误。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PemError {
    MissingEnd,
    BadBase64,
    NoCertificate,
    NoPrivateKey,
    UnsupportedPrivateKey(String),
}

impl fmt::Display for PemError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PemError::MissingEnd => f.write_str("PEM 块缺少 END 标记"),
            PemError::BadBase64 => f.write_str("PEM 报体不是合法 base64"),
            PemError::NoCertificate => f.write_str("PEM 中未找到 CERTIFICATE 块"),
            PemError::NoPrivateKey => f.write_str("PEM 中未找到私钥块"),
            PemError::UnsupportedPrivateKey(label) => {
                write!(f, "不支持的私钥 PEM 类型: {label}")
            }
        }
    }
}

impl std::error::Error for PemError {}

/// 支持的私钥 PEM 类型。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PrivateKeyPem {
    Pkcs1(Vec<u8>),
    Pkcs8(Vec<u8>),
    Sec1(Vec<u8>),
}

impl PrivateKeyPem {
    pub fn der(self) -> Vec<u8> {
        match self {
            PrivateKeyPem::Pkcs1(v) | PrivateKeyPem::Pkcs8(v) | PrivateKeyPem::Sec1(v) => v,
        }
    }
}

/// 解码全部证书块，按 PEM 中出现顺序返回 DER。
pub fn certificates(input: &[u8]) -> Result<Vec<Vec<u8>>, PemError> {
    let mut out = Vec::new();
    for (label, der) in blocks(input)? {
        if label == "CERTIFICATE" || label == "X509 CERTIFICATE" {
            out.push(der);
        }
    }
    if out.is_empty() {
        return Err(PemError::NoCertificate);
    }
    Ok(out)
}

/// 解码第一个受支持的私钥块。
///
/// 加密私钥（`ENCRYPTED PRIVATE KEY`）明确报错，绝不把它当普通 PKCS#8 塞给 rustls。
pub fn private_key(input: &[u8]) -> Result<PrivateKeyPem, PemError> {
    let mut unsupported = None;
    for (label, der) in blocks(input)? {
        match label.as_str() {
            "RSA PRIVATE KEY" => return Ok(PrivateKeyPem::Pkcs1(der)),
            "PRIVATE KEY" => return Ok(PrivateKeyPem::Pkcs8(der)),
            "EC PRIVATE KEY" => return Ok(PrivateKeyPem::Sec1(der)),
            "ENCRYPTED PRIVATE KEY" => {
                unsupported = Some(label);
            }
            _ => {}
        }
    }
    Err(match unsupported {
        Some(label) => PemError::UnsupportedPrivateKey(label),
        None => PemError::NoPrivateKey,
    })
}

fn blocks(input: &[u8]) -> Result<Vec<(String, Vec<u8>)>, PemError> {
    const BEGIN: &[u8] = b"-----BEGIN ";
    const DASHES: &[u8] = b"-----";
    let mut out = Vec::new();
    let mut pos = 0usize;
    while let Some(rel) = find(&input[pos..], BEGIN) {
        let begin = pos + rel;
        let label_start = begin + BEGIN.len();
        let Some(label_end_rel) = find(&input[label_start..], DASHES) else {
            return Err(PemError::MissingEnd);
        };
        let label_end = label_start + label_end_rel;
        let label = std::str::from_utf8(&input[label_start..label_end])
            .map_err(|_| PemError::BadBase64)?
            .to_string();
        let body_start = label_end + DASHES.len();
        let end_marker = format!("-----END {label}-----");
        let Some(end_rel) = find(&input[body_start..], end_marker.as_bytes()) else {
            return Err(PemError::MissingEnd);
        };
        let body_end = body_start + end_rel;
        let der = decode_base64(&input[body_start..body_end])?;
        out.push((label, der));
        pos = body_end + end_marker.len();
    }
    Ok(out)
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn decode_base64(input: &[u8]) -> Result<Vec<u8>, PemError> {
    let clean: Vec<u8> = input
        .iter()
        .copied()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if clean.is_empty() || !clean.len().is_multiple_of(4) {
        return Err(PemError::BadBase64);
    }
    let mut out = Vec::with_capacity(clean.len() / 4 * 3);
    // `as_chunks::<4>()` 与 `chunks_exact(4)` 等价地丢掉尾部余数；上面已经
    // 拒绝过非 4 倍长度的输入，所以这里不会有余数。clippy 1.100 起把常量
    // 分块的 `chunks_exact` 提示为 `as_chunks`，直接用编译期长度更明确。
    for (index, chunk) in clean.as_chunks::<4>().0.iter().enumerate() {
        let last = index + 1 == clean.len() / 4;
        let a = b64(chunk[0]).ok_or(PemError::BadBase64)?;
        let b = b64(chunk[1]).ok_or(PemError::BadBase64)?;
        let c = chunk[2];
        let d = chunk[3];
        out.push((a << 2) | (b >> 4));
        if c == b'=' {
            if !last || d != b'=' || (b & 0x0f) != 0 {
                return Err(PemError::BadBase64);
            }
            continue;
        }
        let c = b64(c).ok_or(PemError::BadBase64)?;
        out.push((b << 4) | (c >> 2));
        if d == b'=' {
            if !last || (c & 0x03) != 0 {
                return Err(PemError::BadBase64);
            }
            continue;
        }
        let d = b64(d).ok_or(PemError::BadBase64)?;
        out.push((c << 6) | d);
    }
    Ok(out)
}

fn b64(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_standard_certificate_and_all_key_labels() {
        let cert = b"-----BEGIN CERTIFICATE-----\nZm9v\n-----END CERTIFICATE-----\n";
        assert_eq!(certificates(cert).unwrap(), vec![b"foo".to_vec()]);
        for (label, expected) in [
            ("RSA PRIVATE KEY", PrivateKeyPem::Pkcs1(b"foo".to_vec())),
            ("PRIVATE KEY", PrivateKeyPem::Pkcs8(b"foo".to_vec())),
            ("EC PRIVATE KEY", PrivateKeyPem::Sec1(b"foo".to_vec())),
        ] {
            let pem = format!("-----BEGIN {label}-----\r\nZm9v\r\n-----END {label}-----\r\n");
            assert_eq!(private_key(pem.as_bytes()).unwrap(), expected);
        }
    }

    #[test]
    fn rejects_encrypted_truncated_and_bad_base64() {
        let encrypted =
            b"-----BEGIN ENCRYPTED PRIVATE KEY-----\nZm9v\n-----END ENCRYPTED PRIVATE KEY-----\n";
        assert!(matches!(
            private_key(encrypted),
            Err(PemError::UnsupportedPrivateKey(_))
        ));
        assert_eq!(
            certificates(b"-----BEGIN CERTIFICATE-----\nZm9v\n"),
            Err(PemError::MissingEnd)
        );
        assert_eq!(
            certificates(b"-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n"),
            Err(PemError::BadBase64)
        );
    }

    #[test]
    fn ignores_non_certificate_blocks() {
        let pem = b"-----BEGIN PRIVATE KEY-----\nZm9v\n-----END PRIVATE KEY-----\n\
                    -----BEGIN CERTIFICATE-----\nYmFy\n-----END CERTIFICATE-----\n";
        assert_eq!(certificates(pem).unwrap(), vec![b"bar".to_vec()]);
    }
}
