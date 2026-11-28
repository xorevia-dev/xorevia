//! `ssl_preread`：不解密 TLS，只从 ClientHello 里读 SNI / ALPN / 协议版本。
//!
//! 对应 nginx `ssl_preread on;` 与变量 `$ssl_preread_server_name` /
//! `$ssl_preread_protocol` / `$ssl_preread_alpn_protocols`。
//!
//! 三条安全口径：
//! - 只认标准 TLS 记录层（首字节 `0x16`）；SSLv2 与明文直接判 `NotTls`，**不猜**；
//! - 所有长度字段都做边界检查，越界一律 `NotTls`，绝不越读；
//! - SNI 是客户端输入：去掉 CR/LF/NUL 并限制长度，避免写日志时被注入换行。
//!
//! ClientHello 跨记录（少见）时会继续拼接后续 handshake 记录，直到凑满声明长度。

use std::io;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::time::Instant;

/// 从 ClientHello 里读出的事实。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClientHello {
    /// SNI（客户端原样，未做小写化）
    pub server_name: Option<String>,
    /// ALPN 协议列表（客户端提供顺序）
    pub alpn: Vec<String>,
    /// 最高支持版本（`TLSv1.3` / `TLSv1.2` …）
    pub protocol: Option<String>,
}

/// 单次解析进度。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HelloProgress {
    /// 已拿到完整 ClientHello
    Complete(ClientHello),
    /// 数据还不够（继续读）
    Incomplete,
    /// 不是 TLS 握手（明文 / SSLv2 / 非法长度）
    NotTls,
}

/// 解析缓冲区开头累积的字节。
pub fn parse(buf: &[u8]) -> HelloProgress {
    if buf.is_empty() {
        return HelloProgress::Incomplete;
    }
    if buf[0] != 0x16 {
        return HelloProgress::NotTls;
    }
    let mut pos = 0;
    let mut hs: Vec<u8> = Vec::new();
    let mut need: Option<usize> = None;
    loop {
        if pos >= buf.len() {
            return HelloProgress::Incomplete;
        }
        if buf.len() - pos < 5 {
            return HelloProgress::Incomplete;
        }
        if buf[pos] != 0x16 {
            return HelloProgress::NotTls;
        }
        let len = u16_at(buf, pos + 3).unwrap_or(0) as usize;
        if len == 0 || buf.len() - pos - 5 < len {
            return HelloProgress::Incomplete;
        }
        hs.extend_from_slice(&buf[pos + 5..pos + 5 + len]);
        pos += 5 + len;

        if need.is_none() && hs.len() >= 4 {
            need = u24_at(&hs, 1).map(|n| n + 4);
        }
        if let Some(n) = need
            && hs.len() >= n
        {
            return match parse_handshake(&hs[..n]) {
                Some(h) => HelloProgress::Complete(h),
                None => HelloProgress::NotTls,
            };
        }
        if pos >= buf.len() {
            return HelloProgress::Incomplete;
        }
    }
}

fn parse_handshake(hs: &[u8]) -> Option<ClientHello> {
    // handshake type 1 = ClientHello
    if hs.first().copied() != Some(0x01) || hs.len() < 4 {
        return None;
    }
    let body_len = u24_at(hs, 1)?;
    if hs.len() < 4 + body_len {
        return None;
    }
    let body = &hs[4..4 + body_len];
    let mut out = ClientHello::default();

    let legacy_version = u16_at(body, 0)?;
    out.protocol = version_name(legacy_version).map(str::to_string);

    // version(2) + random(32) + session_id
    let mut p = 34;
    let sid_len = *body.get(p)? as usize;
    p += 1 + sid_len;
    // cipher suites
    let cs_len = u16_at(body, p)? as usize;
    p += 2 + cs_len;
    // compression methods
    let comp_len = *body.get(p)? as usize;
    p += 1 + comp_len;
    if p == body.len() {
        return Some(out); // 没有 extensions（老客户端）
    }
    let ext_total = u16_at(body, p)? as usize;
    p += 2;
    let ext_end = p.checked_add(ext_total)?;
    if ext_end > body.len() {
        return None;
    }

    let mut best_tls13 = false;
    while p + 4 <= ext_end {
        let ext_type = u16_at(body, p)?;
        let ext_len = u16_at(body, p + 2)? as usize;
        p += 4;
        let data = body.get(p..p + ext_len)?;
        p += ext_len;

        match ext_type {
            // server_name
            0x0000 => {
                if out.server_name.is_none()
                    && let Some(name) = parse_sni(data)
                {
                    out.server_name = Some(name);
                }
            }
            // ALPN
            0x0010 => {
                let list_len = u16_at(data, 0)? as usize;
                if 2 + list_len > data.len() {
                    return None;
                }
                let mut q = 2;
                while q + 2 <= 2 + list_len {
                    let n = u16_at(data, q)? as usize;
                    q += 2;
                    let proto = data.get(q..q + n)?;
                    q += n;
                    if let Ok(text) = std::str::from_utf8(proto) {
                        out.alpn.push(text.to_string());
                    }
                }
            }
            // supported_versions（客户端侧是 u8 长度 + u16 列表）
            0x002b => {
                let list_len = *data.first()? as usize;
                let mut best: Option<u16> = None;
                let mut q = 1;
                while q + 2 <= 1 + list_len && q + 2 <= data.len() {
                    let v = u16_at(data, q)?;
                    if best.is_none_or(|b| v > b) {
                        best = Some(v);
                    }
                    q += 2;
                }
                if let Some(v) = best {
                    out.protocol = version_name(v).map(str::to_string);
                    best_tls13 |= v == 0x0304;
                }
            }
            _ => {}
        }
    }
    if best_tls13 {
        out.protocol = Some("TLSv1.3".to_string());
    }
    Some(out)
}

fn parse_sni(data: &[u8]) -> Option<String> {
    let list_len = u16_at(data, 0)? as usize;
    if 2 + list_len > data.len() {
        return None;
    }
    let mut p = 2;
    while p + 3 <= 2 + list_len {
        let name_type = *data.get(p)?;
        let n = u16_at(data, p + 1)? as usize;
        p += 3;
        let name = data.get(p..p + n)?;
        p += n;
        if name_type == 0 {
            let text = std::str::from_utf8(name).ok()?;
            return sanitize_sni(text);
        }
    }
    None
}

/// SNI 是客户端输入：只接受可打印 ASCII，并剔除控制字符。
fn sanitize_sni(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 255 {
        return None;
    }
    if !trimmed.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
        return None;
    }
    Some(trimmed.to_string())
}

fn version_name(v: u16) -> Option<&'static str> {
    match v {
        0x0300 => Some("SSLv3"),
        0x0301 => Some("TLSv1"),
        0x0302 => Some("TLSv1.1"),
        0x0303 => Some("TLSv1.2"),
        0x0304 => Some("TLSv1.3"),
        _ => None,
    }
}

fn u16_at(buf: &[u8], at: usize) -> Option<u16> {
    let end = at.checked_add(2)?;
    let bytes = buf.get(at..end)?;
    Some(u16::from_be_bytes([bytes[0], bytes[1]]))
}

fn u24_at(buf: &[u8], at: usize) -> Option<usize> {
    let end = at.checked_add(3)?;
    let bytes = buf.get(at..end)?;
    Some(usize::from(bytes[0]) << 16 | usize::from(bytes[1]) << 8 | usize::from(bytes[2]))
}

/// 读到完整 ClientHello 或明确不是 TLS 为止。
///
/// 已读出的字节留在 `out`（调用方必须把这部分原样转给上游，不能丢）；
/// 返回 `None` 表示"不是 TLS / 读超时 / 读空 / 超过上限"，按明文照常代理。
pub async fn read_client_hello<R>(
    reader: &mut R,
    out: &mut Vec<u8>,
    max_len: usize,
    read_timeout: Duration,
) -> io::Result<Option<ClientHello>>
where
    R: AsyncRead + Unpin,
{
    read_client_hello_until(reader, out, max_len, Instant::now() + read_timeout).await
}

/// 与 [`read_client_hello`] 相同，但所有分段读取共享一个绝对 deadline。
/// 慢速攻击者不能每读一个字节就把超时窗口重置一次。
pub async fn read_client_hello_until<R>(
    reader: &mut R,
    out: &mut Vec<u8>,
    max_len: usize,
    deadline: Instant,
) -> io::Result<Option<ClientHello>>
where
    R: AsyncRead + Unpin,
{
    loop {
        match parse(out) {
            HelloProgress::Complete(hello) => return Ok(Some(hello)),
            HelloProgress::NotTls => return Ok(None),
            HelloProgress::Incomplete => {}
        }
        if out.len() >= max_len {
            return Ok(None);
        }
        let mut chunk = [0u8; 4096];
        let read = tokio::time::timeout_at(deadline, reader.read(&mut chunk))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "ssl_preread 读超时"))??;
        if read == 0 {
            return Ok(None);
        }
        out.extend_from_slice(&chunk[..read]);
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;

    /// 供 crate 内其它测试复用：造一段带 SNI 的合法 ClientHello 字节。
    pub(crate) fn client_hello_bytes(sni: Option<&str>) -> Vec<u8> {
        client_hello(sni, &["h2"], &[0x0304])
    }

    fn ext(ext_type: u16, data: &[u8]) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(&ext_type.to_be_bytes());
        v.extend_from_slice(&(data.len() as u16).to_be_bytes());
        v.extend_from_slice(data);
        v
    }

    fn sni_ext(name: &str) -> Vec<u8> {
        let mut list = Vec::new();
        list.push(0u8); // host_name
        list.extend_from_slice(&(name.len() as u16).to_be_bytes());
        list.extend_from_slice(name.as_bytes());
        let mut data = Vec::new();
        data.extend_from_slice(&(list.len() as u16).to_be_bytes());
        data.extend_from_slice(&list);
        ext(0, &data)
    }

    fn alpn_ext(protocols: &[&str]) -> Vec<u8> {
        let mut list = Vec::new();
        for p in protocols {
            list.extend_from_slice(&(p.len() as u16).to_be_bytes());
            list.extend_from_slice(p.as_bytes());
        }
        let mut data = Vec::new();
        data.extend_from_slice(&(list.len() as u16).to_be_bytes());
        data.extend_from_slice(&list);
        ext(16, &data)
    }

    fn versions_ext(versions: &[u16]) -> Vec<u8> {
        let mut data = Vec::new();
        data.push((versions.len() * 2) as u8);
        for v in versions {
            data.extend_from_slice(&v.to_be_bytes());
        }
        ext(43, &data)
    }

    /// 组装一个最小可解析的 ClientHello（单条 TLS 记录）。
    fn client_hello(sni: Option<&str>, alpn: &[&str], versions: &[u16]) -> Vec<u8> {
        let mut hs = Vec::new();
        hs.push(1); // ClientHello
        let len_at = hs.len();
        hs.extend_from_slice(&[0, 0, 0]);
        hs.extend_from_slice(&0x0301u16.to_be_bytes()); // legacy version
        hs.extend_from_slice(&[7u8; 32]); // random
        hs.push(0); // session id len
        hs.extend_from_slice(&2u16.to_be_bytes()); // cipher suites
        hs.extend_from_slice(&[0x13, 0x01]);
        hs.push(1); // compression methods
        hs.push(0);
        let mut exts = Vec::new();
        if let Some(name) = sni {
            exts.extend_from_slice(&sni_ext(name));
        }
        if !alpn.is_empty() {
            exts.extend_from_slice(&alpn_ext(alpn));
        }
        if !versions.is_empty() {
            exts.extend_from_slice(&versions_ext(versions));
        }
        hs.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        hs.extend_from_slice(&exts);
        let body_len = hs.len() - 4;
        hs[len_at] = (body_len >> 16) as u8;
        hs[len_at + 1] = (body_len >> 8) as u8;
        hs[len_at + 2] = body_len as u8;

        let mut rec = Vec::new();
        rec.push(0x16);
        rec.extend_from_slice(&0x0301u16.to_be_bytes());
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        rec
    }

    #[test]
    fn extracts_sni_alpn_and_tls13() {
        let bytes = client_hello(
            Some("API.Example.com"),
            &["h2", "http/1.1"],
            &[0x0304, 0x0303],
        );
        let HelloProgress::Complete(hello) = parse(&bytes) else {
            panic!("应完整解析");
        };
        assert_eq!(hello.server_name.as_deref(), Some("API.Example.com"));
        assert_eq!(hello.alpn, vec!["h2".to_string(), "http/1.1".to_string()]);
        assert_eq!(hello.protocol.as_deref(), Some("TLSv1.3"));
    }

    #[test]
    fn falls_back_to_legacy_version_without_supported_versions() {
        let bytes = client_hello(Some("db.internal"), &[], &[]);
        let HelloProgress::Complete(hello) = parse(&bytes) else {
            panic!("应完整解析");
        };
        assert_eq!(hello.protocol.as_deref(), Some("TLSv1"));
    }

    #[test]
    fn plaintext_is_not_tls() {
        assert_eq!(parse(b"GET / HTTP/1.1\r\n"), HelloProgress::NotTls);
        assert_eq!(parse(b"SSH-2.0-OpenSSH"), HelloProgress::NotTls);
    }

    #[test]
    fn truncated_hello_is_incomplete_until_refilled() {
        let bytes = client_hello(Some("a.example.com"), &["h2"], &[0x0304]);
        for cut in 1..bytes.len() {
            assert_eq!(
                parse(&bytes[..cut]),
                HelloProgress::Incomplete,
                "前 {cut} 字节必须判为不完整"
            );
        }
        assert!(matches!(parse(&bytes), HelloProgress::Complete(_)));
    }

    #[test]
    fn hello_spanning_two_records_is_reassembled() {
        let bytes = client_hello(Some("split.example.com"), &["h2"], &[0x0304]);
        // 把唯一的记录拆成两条：保留各自记录头
        let hs = &bytes[5..];
        let mid = hs.len() / 2;
        let mut split = Vec::new();
        for part in [&hs[..mid], &hs[mid..]] {
            split.push(0x16);
            split.extend_from_slice(&0x0301u16.to_be_bytes());
            split.extend_from_slice(&(part.len() as u16).to_be_bytes());
            split.extend_from_slice(part);
        }
        match parse(&split) {
            HelloProgress::Complete(h) => {
                assert_eq!(h.server_name.as_deref(), Some("split.example.com"));
            }
            other => panic!("跨记录 ClientHello 应能重组: {other:?}"),
        }
    }

    #[test]
    fn garbage_sni_is_rejected_not_logged() {
        // 含换行的 SNI 必须丢弃（否则日志行会被注入）
        let bytes = client_hello(Some("evil\r\nX: y"), &[], &[]);
        let HelloProgress::Complete(hello) = parse(&bytes) else {
            panic!("结构本身仍可解析");
        };
        assert_eq!(hello.server_name, None);
    }

    #[tokio::test]
    async fn segmented_reads_do_not_reset_the_total_deadline() {
        let (mut reader, mut writer) = tokio::io::duplex(64);
        let writer_task = tokio::spawn(async move {
            for _ in 0..20 {
                if writer.write_all(&[0x16]).await.is_err() {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(8)).await;
            }
        });
        let mut out = Vec::new();
        let result = read_client_hello_until(
            &mut reader,
            &mut out,
            1024,
            Instant::now() + Duration::from_millis(40),
        )
        .await;
        writer_task.abort();
        assert_eq!(
            result.expect_err("累计超时必须触发").kind(),
            io::ErrorKind::TimedOut
        );
    }

    #[test]
    fn out_of_range_lengths_do_not_panic() {
        let mut bytes = client_hello(Some("a.example.com"), &[], &[]);
        let last = bytes.len() - 1;
        bytes[last] = 0xff; // 破坏最后一个扩展长度字段的尾部
        let _ = parse(&bytes); // 只要不 panic 即可
        let mut bad = vec![0x16, 0x03, 0x01, 0xff, 0xff];
        bad.extend_from_slice(&[0u8; 10]);
        assert_eq!(parse(&bad), HelloProgress::Incomplete);
    }
}
