//! 自研 HTTP/1.1 请求解析器（无 httparse / hyper）。
//!
//! 分两步：
//! 1. `scan_head`：在连接缓冲区中定位头部终止串 `\r\n\r\n`（增量，可返回"数据不足"）；
//! 2. `parse_head_ranges`：把头部字节切成请求行三段与各头部键值区间。
//!
//! 区间（`Range<usize>`）是唯一解析产物，`build_request` 据此对已冻结的 `Bytes`
//! 做切片，因此 URI 与头部值共享同一块头部内存，解析阶段零字符串分配。
//! 报文严格性策略：只接受 CRLF 行结束、token 字符合法、无歧义报体框架
//! （`Content-Length` 与 `Transfer-Encoding` 不得同时出现），防止请求走私。

use bytes::Bytes;
use std::ops::Range;

use super::Version;
use super::body::Body;
use super::headers::{HeaderLookup, HeaderMap, HeaderName, KnownHeader};
use super::method::Method;
use super::request::Request;
use super::status::StatusCode;
use super::uri::Uri;
use crate::util::str::trim_ows;

/// 解析器上限（由 `ServerConfig` 构造）。
#[derive(Clone, Copy, Debug)]
pub struct ParserLimits {
    /// 头部总字节上限，超出返回 431。
    pub max_head_bytes: usize,
    /// 头部行数上限。
    pub max_headers: usize,
    /// 单行字节上限。
    pub max_line_bytes: usize,
    /// 请求行中 URI 的字节上限，超出返回 414。
    pub max_uri_bytes: usize,
}

impl Default for ParserLimits {
    fn default() -> ParserLimits {
        ParserLimits {
            max_head_bytes: 32 * 1024,
            max_headers: 128,
            max_line_bytes: 16 * 1024,
            max_uri_bytes: 12 * 1024,
        }
    }
}

/// 头部扫描结果。
#[derive(Debug, PartialEq, Eq)]
pub enum Scan {
    /// 需要更多数据
    Incomplete,
    /// 头部完整，`head_len` 为含终止串（CRLFCRLF）的总长度
    Found { head_len: usize },
    /// 报文非法（裸 LF 行结束等），应 400 并关闭连接
    Malformed,
    /// 超出 `max_head_bytes` 仍未出现终止串，应 431 并关闭连接
    TooLarge,
}

/// 在 `buf` 中定位头部终止串（连续两个 CRLF）。
///
/// 起始处多余的空行按 RFC 9112 允许忽略（代理常插入）。
pub fn scan_head(buf: &[u8], limits: &ParserLimits) -> Scan {
    // 跳过前导 CRLF
    let mut start = 0usize;
    while buf.len() - start >= 2 && buf[start] == b'\r' && buf[start + 1] == b'\n' {
        start += 2;
    }

    let mut from = start;
    while let Some(rel) = memchr::memchr(b'\n', &buf[from..]) {
        let p = from + rel;
        if p == start || buf[p - 1] != b'\r' {
            return Scan::Malformed; // 裸 LF
        }
        // p 为当前行 `\n`；若下一行也是空行，则为终止串
        if buf.len() <= p + 2 {
            break; // 数据不足以判定
        }
        if buf[p + 1] == b'\r' && buf[p + 2] == b'\n' {
            return Scan::Found { head_len: p + 3 };
        }
        from = p + 1;
    }
    if buf.len() > limits.max_head_bytes {
        Scan::TooLarge
    } else {
        Scan::Incomplete
    }
}

/// 头部解析错误。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParseError {
    /// 数据不足（仅增量场景出现）
    Incomplete,
    /// 请求行格式非法
    RequestLine,
    /// URI 过长（超 `max_uri_bytes`）
    Uri,
    /// 请求 URI 语法非法：控制字符、NUL、非法字符等
    InvalidUri,
    /// HTTP 版本不支持
    Version,
    /// 头部行格式非法（缺冒号、名字含非法字符、裸 LF 等）
    HeaderLine,
    /// 头部过多/过大
    HeadersTooLarge,
    /// Content-Length 非法或多值冲突
    ContentLength,
    /// 同时出现 Content-Length 与 Transfer-Encoding（走私风险）
    AmbiguousFraming,
    /// Host 头重复或为空（RFC 9112 §3.2 必须拒绝）
    InvalidHost,
}

impl ParseError {
    /// 映射到对外状态码。
    pub fn status(&self) -> StatusCode {
        match self {
            ParseError::Incomplete => StatusCode::INTERNAL_SERVER_ERROR,
            ParseError::RequestLine | ParseError::HeaderLine | ParseError::ContentLength => {
                StatusCode::BAD_REQUEST
            }
            ParseError::Uri => StatusCode::URI_TOO_LONG,
            ParseError::InvalidUri => StatusCode::BAD_REQUEST,
            ParseError::Version => StatusCode::HTTP_VERSION_NOT_SUPPORTED,
            ParseError::HeadersTooLarge => StatusCode::HEADER_FIELDS_TOO_LARGE,
            ParseError::AmbiguousFraming | ParseError::InvalidHost => StatusCode::BAD_REQUEST,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            ParseError::Incomplete => "报文不完整",
            ParseError::RequestLine => "请求行非法",
            ParseError::Uri => "请求 URI 过长",
            ParseError::InvalidUri => "请求 URI 非法",
            ParseError::Version => "不支持的 HTTP 版本",
            ParseError::HeaderLine => "头部行非法",
            ParseError::HeadersTooLarge => "头部超出限制",
            ParseError::ContentLength => "Content-Length 非法",
            ParseError::AmbiguousFraming => "Content-Length 与 Transfer-Encoding 冲突",
            ParseError::InvalidHost => "Host 头重复或为空",
        }
    }
}

impl std::fmt::Display for ParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::error::Error for ParseError {}

/// 请求行与头部的字节区间。
pub struct HeadRanges {
    pub method: Range<usize>,
    pub target: Range<usize>,
    pub version: Range<usize>,
    pub headers: Vec<(Range<usize>, Range<usize>)>,
    pub head_len: usize,
}

/// 借用视图（供基准测试与自定义协议前置校验使用，零拷贝）。
pub struct ParsedHead<'a> {
    pub method: &'a [u8],
    pub target: &'a [u8],
    pub version: &'a [u8],
    pub headers: Vec<(&'a [u8], &'a [u8])>,
    pub head_len: usize,
}

/// 解析头部字节为区间集合。
///
/// 逐行扫描：行尾必须是 `\r\n`；首个非空行为请求行，后续为头部，
/// 遇到空行结束。`head_len` 为含终止串的字节数。
pub fn parse_head_ranges(head: &[u8], limits: &ParserLimits) -> Result<HeadRanges, ParseError> {
    if head.len() > limits.max_head_bytes {
        return Err(ParseError::HeadersTooLarge);
    }

    let mut pos = 0usize;
    while head.len() - pos >= 2 && head[pos] == b'\r' && head[pos + 1] == b'\n' {
        pos += 2;
    }

    let mut method = 0..0;
    let mut target = 0..0;
    let mut version = 0..0;
    let mut headers: Vec<(Range<usize>, Range<usize>)> = Vec::new();
    let mut first_line = true;

    loop {
        let nl = match memchr::memchr(b'\n', &head[pos..]) {
            Some(rel) => pos + rel,
            None => return Err(ParseError::RequestLine),
        };
        if nl == pos || head[nl - 1] != b'\r' {
            return Err(ParseError::HeaderLine); // 裸 LF
        }
        let line_start = pos;
        let line_end = nl - 1; // 不含 \r
        let line = &head[line_start..line_end];
        pos = nl + 1;

        if line.is_empty() {
            break; // 空行：头部结束
        }
        if line.len() > limits.max_line_bytes {
            return Err(ParseError::HeadersTooLarge);
        }

        if first_line {
            let (ms, me, ts, te, vs, ve) =
                split_request_line(line).ok_or(ParseError::RequestLine)?;
            method = line_start + ms..line_start + me;
            target = line_start + ts..line_start + te;
            version = line_start + vs..line_start + ve;
            if target.len() > limits.max_uri_bytes {
                return Err(ParseError::Uri);
            }
            first_line = false;
        } else {
            let (ns, ne, vs, ve) = split_header_line(line).ok_or(ParseError::HeaderLine)?;
            headers.push((
                line_start + ns..line_start + ne,
                line_start + vs..line_start + ve,
            ));
            if headers.len() > limits.max_headers {
                return Err(ParseError::HeadersTooLarge);
            }
        }
    }

    if first_line {
        // 只有空行，无请求行
        return Err(ParseError::RequestLine);
    }

    Ok(HeadRanges {
        method,
        target,
        version,
        headers,
        head_len: pos,
    })
}

/// 头部字节 → 借用视图。
pub fn parse_head<'a>(head: &'a [u8], limits: &ParserLimits) -> Result<ParsedHead<'a>, ParseError> {
    let r = parse_head_ranges(head, limits)?;
    Ok(ParsedHead {
        method: &head[r.method],
        target: &head[r.target],
        version: &head[r.version],
        headers: r
            .headers
            .iter()
            .map(|(n, v)| (&head[n.clone()], &head[v.clone()]))
            .collect(),
        head_len: r.head_len,
    })
}

/// 切分请求行，返回六元组区间（method/target/version）。
fn split_request_line(line: &[u8]) -> Option<(usize, usize, usize, usize, usize, usize)> {
    let m_end = memchr::memchr(b' ', line)?;
    if m_end == 0 {
        return None;
    }
    let t_start = m_end + 1;
    let rel = memchr::memchr(b' ', &line[t_start..])?;
    let t_end = t_start + rel;
    if t_end == t_start {
        return None;
    }
    let v_start = t_end + 1;
    let version = line.get(v_start..)?;
    if version.is_empty() || !version.starts_with(b"HTTP/") {
        return None;
    }
    // method 必须整体是 token（RFC 9112 §3）：`GE\rT` 这类夹带裸 CR 的方法若放行，
    // 会以 Extension 方法进访问日志，再经反代逐字节写进上游请求行——上游若把裸
    // CR 当行结束符，就是走私前置条件。头名已全量过 token 校验，方法必须同口径；
    // token 字符集本身不含空格，target 的空格检查保留为防御式断言。
    if !line[..m_end].iter().all(|b| is_token_byte(*b)) {
        return None;
    }
    if line[t_start..t_end].contains(&b' ') {
        return None;
    }
    Some((0, m_end, t_start, t_end, v_start, line.len()))
}

/// 切分头部行，返回 `(名字区间, 值区间)`；值已去除两侧 OWS。
///
/// 对请求与响应**方向无关**：反向代理解析上游响应头必须走同一套规则，
/// 否则同一个上游在服务端路径与代理路径上会得到不同的判定结论。
#[doc(hidden)]
pub fn split_header_line(line: &[u8]) -> Option<(usize, usize, usize, usize)> {
    let colon = memchr::memchr(b':', line)?;
    if colon == 0 {
        return None;
    }
    // RFC 9112 §5.1：字段名与冒号之间不得有空白——服务器必须回 400。
    // 宽松容忍会与严格对端产生"同名头"判定口径差（走私前置条件之一）：
    // `X-Foo : bar` 在我们这里叫 X-Foo，在严格实现里整行非法
    if colon > 0 && (line[colon - 1] == b' ' || line[colon - 1] == b'\t') {
        return None;
    }
    let name_end = colon;
    if name_end == 0 || !line[..name_end].iter().all(|b| is_token_byte(*b)) {
        return None;
    }
    let mut vs = colon + 1;
    while vs < line.len() && (line[vs] == b' ' || line[vs] == b'\t') {
        vs += 1;
    }
    let mut ve = line.len();
    while ve > vs && (line[ve - 1] == b' ' || line[ve - 1] == b'\t') {
        ve -= 1;
    }
    // 值中不得出现控制字符（允许 HTAB 与非 ASCII）
    for &b in &line[vs..ve] {
        if b != b'\t' && (b < 0x20 || b == 0x7f) {
            return None;
        }
    }
    Some((0, name_end, vs, ve))
}

/// RFC 9110 token 字符集。
#[doc(hidden)]
pub fn is_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

/// 报体框架计划。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BodyPlan {
    /// 无报体
    None,
    /// 定长
    Fixed(u64),
    /// chunked
    Chunked,
}

/// 根据头部决定报体框架（含走私防护校验）。
pub fn plan_body(headers: &HeaderMap) -> Result<BodyPlan, ParseError> {
    let has_te = headers.contains(KnownHeader::TransferEncoding);
    // 每请求都会走这里，`get_all` 的 `Vec` 分配纯属浪费：直接迭代同名条目，
    // 保留"重复值必须全部一致"的严格口径。
    let mut cl_values = headers
        .iter()
        .filter(|(n, _)| KnownHeader::ContentLength.matches(n))
        .map(|(_, v)| v);
    let first_cl = cl_values.next();

    if has_te {
        if first_cl.is_some() {
            // 同时出现两者有请求走私风险，服务端必须拒绝
            return Err(ParseError::AmbiguousFraming);
        }
        return if headers.is_chunked() {
            Ok(BodyPlan::Chunked)
        } else {
            // Transfer-Encoding 存在但末位不是 chunked：无法定框
            Err(ParseError::AmbiguousFraming)
        };
    }

    let Some(first) = first_cl else {
        return Ok(BodyPlan::None);
    };
    let first = parse_content_length(first).ok_or(ParseError::ContentLength)?;
    // 多值必须全部相同
    for v in cl_values {
        if parse_content_length(v) != Some(first) {
            return Err(ParseError::ContentLength);
        }
    }
    Ok(BodyPlan::Fixed(first))
}

/// 严格解析单个 `Content-Length` 值：只接受 HTTP OWS + 十进制数字。
///
/// 代理读上游响应时也必须走这里：若用 `str::trim().parse()`，上游的
/// `+5` / `5\xc2\xa0` 会被当成合法长度，与前端解析器的分帧口径分叉
/// （请求走私的前置条件）。
pub fn parse_content_length(v: &[u8]) -> Option<u64> {
    // 分帧字段只能用 HTTP OWS（SP/HTAB）填充。不能用 `str::trim()`：它按
    // Unicode White_Space 吞掉 U+00A0 等多字节空白，会让严格按 ASCII 解析
    // 的前端与 xorevia 对同一条报文得出不同 Content-Length，形成走私前置条件。
    let s = trim_ows(v);
    let s = std::str::from_utf8(s).ok()?;
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse::<u64>().ok()
}

/// 由完整头部字节构造请求（不含报体）。
pub fn build_request(head: Bytes, limits: &ParserLimits) -> Result<Request, ParseError> {
    let ranges = parse_head_ranges(head.as_ref(), limits)?;
    let method = Method::from_raw(head.slice(ranges.method.clone()));
    let target = head.slice(ranges.target.clone());
    let version_token = head.slice(ranges.version.clone());

    let version = match Version::from_token(version_token.as_ref()) {
        Version::Other => return Err(ParseError::Version),
        v => v,
    };

    let mut headers = HeaderMap::with_capacity(ranges.headers.len());
    for (n, v) in &ranges.headers {
        let name = HeaderName::from_raw(head.slice(n.clone()));
        let value = head.slice(v.clone());
        headers.push_parsed(name, value);
    }

    // RFC 9112 §3.2：含多个 Host 头或 Host 值为空的请求必须拒绝。
    // 前置代理若按「最后一个 Host」路由而 xorevia 取首个，会造成 vhost/ACL 口径分叉。
    {
        let mut hosts = headers
            .iter()
            .filter(|(n, _)| KnownHeader::Host.matches(n))
            .map(|(_, v)| v);
        let host = hosts.next();
        if hosts.next().is_some() || host.is_some_and(|h| trim_ows(h).is_empty()) {
            return Err(ParseError::InvalidHost);
        }
    }

    let uri = Uri::parse(target).ok_or(ParseError::InvalidUri)?;
    // 解码后逐段检查，避免代理按未归一化路径转发时把点段交给上游解释。
    // 只拒绝完整点段，`.hidden`、`...` 与 `a..b` 仍是合法文件名。
    if uri.decoded_path().split('/').any(|s| matches!(s, "." | "..")) {
        return Err(ParseError::InvalidUri);
    }
    // 路径中出现 NUL（含编码形式）直接拒绝
    if uri.path_bytes().contains(&0) || uri.decoded_path().contains('\0') {
        return Err(ParseError::InvalidUri);
    }

    // 报体由连接层填充，这里先置空
    Ok(Request {
        method,
        uri,
        version,
        headers,
        body: Body::Empty,
        remote_addr: None,
        params: Default::default(),
        extensions: Default::default(),
    })
}

/// 解析 chunked 分块长度行，并严格校验扩展语法。
///
/// 连接层传入不含 CRLF 的行，也兼容单元调用传入完整 CRLF 的形式。
/// 扩展虽不参与分帧，也不能跳过校验：不同前端对引号/控制字符的宽松程度
/// 可能不同，必须让这些差异在进入报体状态机之前收敛为 400。
pub fn parse_chunk_size(line: &[u8]) -> Result<u64, ParseError> {
    let line = if line.ends_with(b"\r\n") {
        &line[..line.len() - 2]
    } else {
        line
    };
    if line.iter().any(|b| *b == b'\r' || *b == b'\n') {
        return Err(ParseError::ContentLength);
    }

    let mut pos = 0usize;
    while pos < line.len() && (line[pos] == b' ' || line[pos] == b'\t') {
        pos += 1;
    }
    let size_start = pos;
    while pos < line.len() && line[pos].is_ascii_hexdigit() {
        pos += 1;
    }
    let s = std::str::from_utf8(&line[size_start..pos])
        .map_err(|_| ParseError::ContentLength)?;
    if s.is_empty() {
        return Err(ParseError::ContentLength);
    }
    let size = u64::from_str_radix(s, 16).map_err(|_| ParseError::ContentLength)?;
    let skip_ows = |p: &mut usize| {
        while *p < line.len() && (line[*p] == b' ' || line[*p] == b'\t') {
            *p += 1;
        }
    };
    skip_ows(&mut pos);

    while pos < line.len() {
        if line[pos] != b';' {
            return Err(ParseError::ContentLength);
        }
        pos += 1;
        skip_ows(&mut pos);
        let name_start = pos;
        while pos < line.len() && is_token_byte(line[pos]) {
            pos += 1;
        }
        if pos == name_start {
            return Err(ParseError::ContentLength);
        }
        skip_ows(&mut pos);
        if pos < line.len() && line[pos] == b'=' {
            pos += 1;
            skip_ows(&mut pos);
            if pos == line.len() {
                return Err(ParseError::ContentLength);
            }
            if line[pos] == b'"' {
                pos += 1;
                let mut closed = false;
                while pos < line.len() {
                    let b = line[pos];
                    pos += 1;
                    if b == b'"' {
                        closed = true;
                        break;
                    }
                    if b == b'\\' {
                        if pos == line.len() {
                            return Err(ParseError::ContentLength);
                        }
                        let escaped = line[pos];
                        pos += 1;
                        if escaped != b'\t'
                            && escaped != b' '
                            && !(escaped.is_ascii_graphic() || escaped >= 0x80)
                        {
                            return Err(ParseError::ContentLength);
                        }
                    } else if b != b'\t' && b != b' ' && !(b.is_ascii_graphic() || b >= 0x80)
                    {
                        return Err(ParseError::ContentLength);
                    }
                }
                if !closed {
                    return Err(ParseError::ContentLength);
                }
            } else {
                let value_start = pos;
                while pos < line.len() && is_token_byte(line[pos]) {
                    pos += 1;
                }
                if pos == value_start {
                    return Err(ParseError::ContentLength);
                }
            }
        }
        skip_ows(&mut pos);
    }
    Ok(size)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(text: &[u8]) -> Request {
        let head = Bytes::copy_from_slice(text);
        build_request(head, &ParserLimits::default()).expect("parse ok")
    }

    const SIMPLE: &[u8] = b"GET /api/health HTTP/1.1\r\nHost: 127.0.0.1\r\nAccept: */*\r\n\r\n";

    #[test]
    fn scans_head_incrementally() {
        let limits = ParserLimits::default();
        assert_eq!(scan_head(b"GET / HTTP/1.1\r\n", &limits), Scan::Incomplete);
        assert_eq!(
            scan_head(b"GET / HTTP/1.1\r\n\r", &limits),
            Scan::Incomplete
        );
        assert!(matches!(scan_head(SIMPLE, &limits), Scan::Found { .. }));
        assert_eq!(scan_head(b"GET /\nHost: x\n\n", &limits), Scan::Malformed);
        let huge = vec![b'a'; limits.max_head_bytes + 10];
        assert_eq!(
            scan_head(&huge, &limits),
            Scan::TooLarge,
            "无终止串且超限应判定为 431"
        );
        let mut big_head = b"GET / HTTP/1.1\r".to_vec();
        for _ in 0..(limits.max_head_bytes / 4) {
            big_head.extend_from_slice(b"x: y\r\n");
        }
        assert_eq!(scan_head(&big_head, &limits), Scan::TooLarge);
    }

    #[test]
    fn parses_simple_request() {
        let r = req(SIMPLE);
        assert_eq!(r.method(), &Method::Get);
        assert_eq!(r.path(), "/api/health");
        assert_eq!(r.version(), Version::Http11);
        assert_eq!(
            r.headers().get(KnownHeader::Host),
            Some(b"127.0.0.1".as_slice())
        );
        assert_eq!(r.headers().len(), 2);
        assert_eq!(r.query(), None);
    }

    #[test]
    fn method_must_be_a_token() {
        // `GE\rT` 这类夹带裸 CR 的方法若被收成 Extension，会经反代逐字节写进
        // 上游请求行（上游把裸 CR 当行结束符就是走私前置条件），解析期必须 400
        let limits = ParserLimits::default();
        for raw in [
            b"GE\rT /p HTTP/1.1\r\nHost: h\r\n\r\n".as_slice(),
            b"GE\0T /p HTTP/1.1\r\nHost: h\r\n\r\n".as_slice(),
            b"GE\x7fT /p HTTP/1.1\r\nHost: h\r\n\r\n".as_slice(),
        ] {
            assert!(
                build_request(Bytes::copy_from_slice(raw), &limits).is_err(),
                "方法字节非法仍被接受：{:?}",
                String::from_utf8_lossy(raw)
            );
        }
        // 合法扩展方法（全 token 字符）照常放行，不能把 PURGE 之类误杀
        let r = req(b"PURGE /p HTTP/1.1\r\nHost: h\r\n\r\n");
        assert_eq!(r.method().as_bytes(), b"PURGE");
    }

    #[test]
    fn header_case_and_order_preserved() {
        let r = req(b"POST /a HTTP/1.1\r\nCONTENT-TYPE: application/json\r\nx-Custom: v1\r\nx-Custom: v2\r\n\r\n");
        assert_eq!(r.method(), &Method::Post);
        assert_eq!(
            r.headers().get(KnownHeader::ContentType),
            Some(b"application/json".as_slice())
        );
        assert_eq!(r.headers().get_all("x-custom").len(), 2);
    }

    #[test]
    fn rejects_bare_lf() {
        assert!(
            build_request(
                Bytes::from_static(b"GET / HTTP/1.1\nHost: x\n\n"),
                &ParserLimits::default()
            )
            .is_err()
        );
    }

    #[test]
    fn rejects_missing_terminator_and_bad_request_line() {
        let e = build_request(
            Bytes::from_static(b"GET / HTTP/1.1\r\nHost: x\r\n"),
            &ParserLimits::default(),
        )
        .unwrap_err();
        assert!(matches!(
            e,
            ParseError::RequestLine | ParseError::HeaderLine
        ));
        assert_eq!(
            build_request(
                Bytes::from_static(b"GET  /x HTTP/1.1\r\n\r\n"),
                &ParserLimits::default()
            )
            .unwrap_err(),
            ParseError::RequestLine
        );
        assert_eq!(
            build_request(
                Bytes::from_static(b"GET /x\r\n\r\n"),
                &ParserLimits::default()
            )
            .unwrap_err(),
            ParseError::RequestLine
        );
    }

    #[test]
    fn rejects_unsupported_version() {
        assert_eq!(
            build_request(
                Bytes::from_static(b"GET / HTTP/2.0\r\n\r\n"),
                &ParserLimits::default()
            )
            .unwrap_err(),
            ParseError::Version
        );
    }

    #[test]
    fn tolerates_leading_crlf() {
        let r = req(b"\r\nGET /ok HTTP/1.1\r\n\r\n");
        assert_eq!(r.path(), "/ok");
    }

    #[test]
    fn rejects_header_without_colon_and_bad_name() {
        assert_eq!(
            build_request(
                Bytes::from_static(b"GET / HTTP/1.1\r\nNoColonHere\r\n\r\n"),
                &ParserLimits::default()
            )
            .unwrap_err(),
            ParseError::HeaderLine
        );
        assert_eq!(
            build_request(
                Bytes::from_static(b"GET / HTTP/1.1\r\nBad Name: v\r\n\r\n"),
                &ParserLimits::default()
            )
            .unwrap_err(),
            ParseError::HeaderLine
        );
    }

    #[test]
    fn limits_headers_count_and_size() {
        let mut text = b"GET / HTTP/1.1\r\n".to_vec();
        for i in 0..200 {
            text.extend_from_slice(format!("x-h{i}: v\r\n").as_bytes());
        }
        text.extend_from_slice(b"\r\n");
        let limits = ParserLimits {
            max_headers: 128,
            ..Default::default()
        };
        assert_eq!(
            build_request(Bytes::from(text.clone()), &limits).unwrap_err(),
            ParseError::HeadersTooLarge
        );
        let big_limits = ParserLimits {
            max_head_bytes: 64,
            ..Default::default()
        };
        assert_eq!(
            build_request(Bytes::from(text), &big_limits).unwrap_err(),
            ParseError::HeadersTooLarge
        );
    }

    #[test]
    fn uri_too_long_is_414() {
        let long = format!("GET /{} HTTP/1.1\r\n\r\n", "a".repeat(2000));
        let limits = ParserLimits {
            max_uri_bytes: 1024,
            ..Default::default()
        };
        assert_eq!(
            build_request(Bytes::from(long.into_bytes()), &limits).unwrap_err(),
            ParseError::Uri
        );
    }

    #[test]
    fn body_plans() {
        let mut h = HeaderMap::new();
        assert_eq!(plan_body(&h).unwrap(), BodyPlan::None);
        h.insert(KnownHeader::ContentLength, 12u64);
        assert_eq!(plan_body(&h).unwrap(), BodyPlan::Fixed(12));
        h.insert(KnownHeader::TransferEncoding, "chunked");
        assert_eq!(plan_body(&h).unwrap_err(), ParseError::AmbiguousFraming);

        let mut h2 = HeaderMap::new();
        h2.insert(KnownHeader::TransferEncoding, "gzip, chunked");
        assert_eq!(
            plan_body(&h2).unwrap_err(),
            ParseError::AmbiguousFraming,
            "请求里非 chunked 编码一律拒绝（nginx 同口径）"
        );

        let mut h3 = HeaderMap::new();
        h3.append(KnownHeader::ContentLength, "5");
        h3.append(KnownHeader::ContentLength, "5");
        assert_eq!(plan_body(&h3).unwrap(), BodyPlan::Fixed(5));
        h3.append(KnownHeader::ContentLength, "6");
        assert_eq!(plan_body(&h3).unwrap_err(), ParseError::ContentLength);

        let mut h4 = HeaderMap::new();
        h4.insert(KnownHeader::ContentLength, "abc");
        assert_eq!(plan_body(&h4).unwrap_err(), ParseError::ContentLength);
    }

    #[test]
    fn decoded_dot_segments_are_rejected_before_normalization() {
        for target in [
            "/a/../b",
            "/a/./b",
            "/%2e%2e/b",
            "/a/%2E/b",
            "/a/..%2fb",
        ] {
            let raw = format!("GET {target} HTTP/1.1\r\nHost: h\r\n\r\n");
            assert_eq!(
                build_request(Bytes::from(raw), &ParserLimits::default()).unwrap_err(),
                ParseError::InvalidUri,
                "点段必须原样拒绝：{target}"
            );
        }
        for target in ["/.hidden", "/...", "/a..b", "/a/%2e%2e%2e/b"] {
            let raw = format!("GET {target} HTTP/1.1\r\nHost: h\r\n\r\n");
            assert!(build_request(Bytes::from(raw), &ParserLimits::default()).is_ok());
        }
    }

    #[test]
    fn chunk_size_lines() {
        assert_eq!(parse_chunk_size(b"1a\r\n").unwrap(), 26);
        assert_eq!(parse_chunk_size(b"0;ext=1\r\n").unwrap(), 0);
        assert_eq!(parse_chunk_size(b"FF\r\n").unwrap(), 255);
        // 只接受 CRLF 行：裸 LF 不是 OWS，旧版 `str::trim()` 把它当填充吞掉，
        // 与严格解析对端产生分帧口径差，现在必须拒绝。
        assert!(parse_chunk_size(b"FF\n").is_err());
        assert!(parse_chunk_size(b"zz\r\n").is_err());
        assert!(parse_chunk_size(b"\r\n").is_err());
        assert_eq!(parse_chunk_size(b" 1a \r\n").unwrap(), 26);
        assert_eq!(
            parse_chunk_size(b"1a ; foo = bar ; q=\"a\\\"b\\\\c\"").unwrap(),
            26
        );
        for bad in [
            b"1a;=v".as_slice(),
            b"1a;foo=".as_slice(),
            b"1a;foo=\"unterminated".as_slice(),
            b"1a;foo=\"bad\nvalue\"".as_slice(),
            b"1a;foo=bar\x01".as_slice(),
            b"1a;foo=bar;".as_slice(),
            b"1a;foo==bar".as_slice(),
            b"1a;foo=\"bad\\\x7f\"".as_slice(),
            b"1a;foo=bar\rX".as_slice(),
            b"1a;foo=bar\n".as_slice(),
        ] {
            assert!(
                parse_chunk_size(bad).is_err(),
                "非法 chunk 扩展仍被接受：{:?}",
                bad
            );
        }
    }

    #[test]
    fn zero_copy_slices_share_head_buffer() {
        // 头部值应指向原始 head 分配（同一块内存的切片，无额外拷贝）
        let head = Bytes::from(SIMPLE.to_vec());
        let r = build_request(head.clone(), &ParserLimits::default()).unwrap();
        let v = r.headers().get_bytes(KnownHeader::Host).unwrap();
        let base = head.as_ptr() as usize;
        let p = v.as_ptr() as usize;
        assert!(
            p >= base && p + v.len() <= base + head.len(),
            "头部值应借用 head 缓冲区"
        );
        // 路径同样为零拷贝切片
        let path = r.uri().path_bytes().as_ptr() as usize;
        assert!(path >= base && path + r.uri().path_bytes().len() <= base + head.len());
    }

    #[test]
    fn rejects_nul_in_path() {
        assert!(
            build_request(
                Bytes::from_static(b"GET /a%00b HTTP/1.1\r\n\r\n"),
                &ParserLimits::default()
            )
            .is_err()
        );
    }

    #[test]
    fn options_star_target() {
        let r = req(b"OPTIONS * HTTP/1.1\r\n\r\n");
        assert_eq!(r.method(), &Method::Options);
        assert!(r.uri().is_star());
    }

    #[test]
    fn rejects_whitespace_before_colon() {
        // RFC 9112 §5.1：字段名与冒号之间的空白必须 400，不能宽松兼容
        //（与严格对端产生同名头判定口径差，走私前置条件之一）
        let e = build_request(
            Bytes::from_static(b"GET / HTTP/1.1\r\nServer : nginx\r\n\r\n"),
            &ParserLimits::default(),
        )
        .unwrap_err();
        assert_eq!(e, ParseError::HeaderLine);
    }

    #[test]
    fn multiple_transfer_encoding_lines_are_merged() {
        // RFC 9112 §6.1：多条 TE 头按序合并成一个编码列表。只看第一条的话
        // `chunked` + `gzip` 会被判成 chunked——与合并解析的对端口径分叉
        let mut h = HeaderMap::new();
        h.append(KnownHeader::TransferEncoding, "chunked");
        h.append(KnownHeader::TransferEncoding, "gzip");
        assert_eq!(plan_body(&h).unwrap_err(), ParseError::AmbiguousFraming);

        // 合并后仍是合法 chunked 分帧的形态放行
        let mut h2 = HeaderMap::new();
        h2.append(KnownHeader::TransferEncoding, "trailers");
        h2.append(KnownHeader::TransferEncoding, "chunked");
        assert_eq!(plan_body(&h2).unwrap(), BodyPlan::Chunked);
    }

    #[test]
    fn borrowed_view_parses_without_allocating_values() {
        let h = parse_head(SIMPLE, &ParserLimits::default()).unwrap();
        assert_eq!(h.method, b"GET");
        assert_eq!(h.target, b"/api/health");
        assert_eq!(h.version, b"HTTP/1.1");
        assert_eq!(h.headers.len(), 2);
        assert_eq!(h.headers[0].0, b"Host");
        assert_eq!(h.headers[0].1, b"127.0.0.1");
    }

    #[test]
    fn framing_fields_only_trim_ascii_ows() {
        // 多字节 Unicode 空白不能当 OWS：严格按 ASCII 解析的前端会把
        // `5\xc2\xa0` 判为非法 CL，xorevia 若用 str::trim 读成 5 就产生分帧分叉。
        assert!(parse_content_length(b"5\xc2\xa0").is_none());
        assert_eq!(
            parse_chunk_size(b"1\xc2\xa0\r\n"),
            Err(ParseError::ContentLength)
        );
        // SP/HTAB 仍按 OWS 处理，正常流量不受影响。
        assert_eq!(parse_content_length(b" 5 \t"), Some(5));
        assert_eq!(parse_chunk_size(b" 1a \r\n"), Ok(26));
    }

    #[test]
    fn duplicate_or_empty_host_header_is_rejected() {
        let dup = build_request(
            Bytes::from_static(b"GET / HTTP/1.1\r\nHost: a.example\r\nHost: b.example\r\n\r\n"),
            &ParserLimits::default(),
        )
        .unwrap_err();
        assert_eq!(dup, ParseError::InvalidHost);

        let empty = build_request(
            Bytes::from_static(b"GET / HTTP/1.1\r\nHost:\t \r\n\r\n"),
            &ParserLimits::default(),
        )
        .unwrap_err();
        assert_eq!(empty, ParseError::InvalidHost);
    }
}
