//! 上游方向的报文编解码。
//!
//! 这里只做"字节 ↔ 报文"，不含连接与策略。三条取向：
//!
//! - **判定规则与服务端解析器同源**：头部行切分、chunk 尺寸行都直接用
//!   `xorevia-core::http::parser` 里的同一份实现（那几个函数是 `#[doc(hidden)]`，不是给业务用的），
//!   避免同一个上游在代理路径与服务端路径上得到不同结论。
//! - **读不满就报"还需更多"，绝不猜**：增量函数都可续读，调用方补字节后从同一位置再进来。
//! - **超限就失败**：头部行数、单行长度、报体体积都受检，返回 502 而不是截断后当成功。

use xorevia_core::http::headers::KnownHeader;
use xorevia_core::http::parser::{
    ParserLimits, parse_chunk_size, parse_content_length, split_header_line,
};
use xorevia_core::http::{HeaderMap, HeaderName, Method, StatusCode, Version};
use xorevia_core::util::str::push_u64;

use crate::error::ProxyError;

const HTTP_PREFIX: &[u8] = b"HTTP/";

/// 该方法在"没有报体"时是否仍需显式声明 `Content-Length: 0`。
///
/// POST/PUT/PATCH 语义上带体，声明 0 才是诚实的；GET/HEAD 等不声明，
/// 免得有些上游把 `Content-Length: 0` 当成异常请求。
pub fn declares_empty_body(method: &Method) -> bool {
    matches!(method, Method::Post | Method::Put | Method::Patch)
}

/// 分帧声明的名字判定。
///
/// 必须**大小写不敏感**：`HeaderName` 对已知头部会输出规范大写形式（`Content-Length`），
/// 按小写字面量比较会漏掉，结果把客户端的长度/分帧声明原样发给上游 —— 那就是请求走私。
fn is_framing_claim(name: &str) -> bool {
    name.eq_ignore_ascii_case("content-length") || name.eq_ignore_ascii_case("transfer-encoding")
}

/// 写出请求头（不含报体）。
///
/// `Content-Length` / `Transfer-Encoding` 一律由 `body_len` 决定，
/// 调用方塞进 `headers` 的这两个头会被丢弃 —— 报体长度必须由实际字节说了算，
/// 透传客户端的分帧声明正是请求走私的入口。`Connection` 属于策略，由 `headers` 模块负责。
pub fn encode_request_head(
    dst: &mut Vec<u8>,
    method: &Method,
    target: &str,
    headers: &HeaderMap,
    body_len: Option<usize>,
    version: &str,
    chunked: bool,
) {
    dst.extend_from_slice(method.as_bytes());
    dst.push(b' ');
    push_request_target(dst, target);
    dst.extend_from_slice(b" ");
    dst.extend_from_slice(version.as_bytes());
    dst.extend_from_slice(b"\r\n");

    for (name, value) in headers.iter() {
        if is_framing_claim(name.as_str()) {
            continue;
        }
        dst.extend_from_slice(name.as_bytes());
        dst.extend_from_slice(b": ");
        push_header_value(dst, value);
        dst.extend_from_slice(b"\r\n");
    }

    // 分帧声明只有一个：定长写 `Content-Length`，不定长写 `Transfer-Encoding: chunked`。
    // 两个都写（或都不写）都是请求走私的入口，所以这里由 `chunked` 唯一决定。
    if chunked {
        dst.extend_from_slice(b"transfer-encoding: chunked\r\n");
    } else if let Some(n) = body_len {
        dst.extend_from_slice(b"content-length: ");
        push_u64(dst, n as u64);
        dst.extend_from_slice(b"\r\n");
    }
    dst.extend_from_slice(b"\r\n");
}

/// 把请求目标写进上游请求行：控制字节（含空格/DEL）一律百分号编码。
///
/// 上游请求行由本端重新拼装，而 target 可能来自**解码后**的客户端路径
/// （`proxy_pass` 带 URI 的改写、`$uri` / 正则捕获组展开）：`%0d%0a` 解码出的真实
/// CRLF 若逐字节写出，上游会把它当行结束符，看到"第二个请求"——请求走私，且第二个
/// 请求完全绕过代理侧的 location / ACL / 鉴权。编码而不是拒绝：这些字节在 URI 里
/// 本来就必须是百分号形式，编码后的语义与"路径里真的含这些字节"等价。
/// 写往上游的**头值**同样要有单点最后防线。
///
/// C-97 只处理了请求行 target，但头值也是重新拼线写出的；它可能来自内部
/// 子请求注入、h2/h3 出站改写或未来的新改写点。入站解析、`set_header::apply`
/// 与 `prepare_outbound` 今天都过滤过，但写出点必须独立兜底：任一新来源
/// 漏过滤，一个 CRLF 就能在上游拆出新请求头（甚至第二个请求）。
/// 口径与响应侧 `xorevia-core::http::encoder` 一致（CR/LF/NUL 剥离），这里
/// 连带剔除全部 C0 与 DEL，仅保留 HTAB/SP 和可见字节（含 UTF-8 高位字节）。
fn push_header_value(dst: &mut Vec<u8>, value: &[u8]) {
    for &b in value {
        if b == b'\t' || (b >= 0x20 && b != 0x7f) {
            dst.push(b);
        }
    }
}

fn push_request_target(dst: &mut Vec<u8>, target: &str) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for &b in target.as_bytes() {
        if b <= 0x20 || b == 0x7f {
            dst.push(b'%');
            dst.push(HEX[(b >> 4) as usize]);
            dst.push(HEX[(b & 0x0f) as usize]);
        } else {
            dst.push(b);
        }
    }
}

/// 写出一段 chunked 请求体（`Transfer-Encoding: chunked`）。
///
/// nginx 的 `proxy_request_buffering off` 就是这条路径：客户端的报体边收边转，
/// 不在代理这里攒成完整一块。上行必须用 chunked（长度未知），且**不能**同时写
/// `Content-Length`——两个分帧声明并存就是请求走私。
pub fn encode_chunk(dst: &mut Vec<u8>, data: &[u8]) {
    push_u64(dst, data.len() as u64);
    dst.extend_from_slice(b"\r\n");
    dst.extend_from_slice(data);
    dst.extend_from_slice(b"\r\n");
}

/// chunked 请求体的结束块（`0\r\n\r\n`）。
pub fn encode_last_chunk(dst: &mut Vec<u8>) {
    dst.extend_from_slice(b"0\r\n\r\n");
}

/// 已解析的上游响应头部。
#[derive(Clone, Debug)]
pub struct ResponseHead {
    pub version: Version,
    pub code: u16,
    pub reason: String,
    pub headers: HeaderMap,
    /// 含终止空行的头部字节数：报体从这一位开始。
    pub head_len: usize,
}

impl ResponseHead {
    pub fn status(&self) -> StatusCode {
        StatusCode::from_u16(self.code)
    }
}

/// 解析状态行：`HTTP/1.1 200 OK`。
///
/// 严格到"必须以 `HTTP/` 开头 + 三位数字"。版本只认 0.9/1.0/1.1：
/// 出现别的（例如 `HTTP/2.0`）说明对端不是 1.x，必须失败而不是按 1.1 猜分帧规则。
fn parse_status_line(line: &[u8]) -> Result<(Version, u16, String), ProxyError> {
    let bad =
        || ProxyError::BadResponse(format!("状态行非法: {:?}", String::from_utf8_lossy(line)));
    if !line.starts_with(HTTP_PREFIX) {
        return Err(bad());
    }
    let sp = line.iter().position(|b| *b == b' ').ok_or_else(bad)?;
    let version = match Version::from_token(&line[..sp]) {
        v @ (Version::Http09 | Version::Http10 | Version::Http11) => v,
        _ => return Err(bad()),
    };
    let rest = line.get(sp + 1..).ok_or_else(bad)?;
    if rest.len() < 3 || !rest[..3].iter().all(|b| b.is_ascii_digit()) {
        return Err(bad());
    }
    let code: u16 = rest[..3]
        .iter()
        .fold(0u16, |acc, b| acc * 10 + (*b - b'0') as u16);
    if !(100..=999).contains(&code) {
        return Err(bad());
    }
    let reason = match rest.len() {
        3 => String::new(),
        n if rest[3] == b' ' => String::from_utf8_lossy(&rest[4..n]).into_owned(),
        // `HTTP/1.1 200OK` 这种缺空格的写法不作宽容：分不出 reason 与后续字段
        _ => return Err(bad()),
    };
    Ok((version, code, reason))
}

/// 解析上游响应头部。`head` 可以比头部更长（报体留在后面），解析在空行处停止。
pub fn parse_response_head(head: &[u8], limits: &ParserLimits) -> Result<ResponseHead, ProxyError> {
    let too_large = |why: String| ProxyError::TooLarge(why);
    let err_line = |why: &str| ProxyError::BadResponse(format!("上游响应头非法：{why}"));

    let mut pos = 0usize;
    while head.len() - pos >= 2 && head[pos] == b'\r' && head[pos + 1] == b'\n' {
        pos += 2; // 前导空行按 RFC 9112 可忽略
    }
    if pos > limits.max_head_bytes {
        return Err(too_large("上游响应头部超出上限".into()));
    }

    let mut headers = HeaderMap::new();
    let mut status: Option<(Version, u16, String)> = None;

    loop {
        let nl = match head[pos..].iter().position(|b| *b == b'\n') {
            Some(rel) => pos + rel,
            None => return Err(err_line("缺少行终止符")),
        };
        if nl == pos || head[nl - 1] != b'\r' {
            return Err(err_line("裸 LF 行结束"));
        }
        let line = &head[pos..nl - 1];
        pos = nl + 1;
        if pos > limits.max_head_bytes {
            return Err(too_large("上游响应头部超出上限".into()));
        }
        if line.is_empty() {
            break;
        }
        if line.len() > limits.max_line_bytes {
            return Err(too_large(format!(
                "上游单行头部超过 {} 字节",
                limits.max_line_bytes
            )));
        }
        if status.is_none() {
            status = Some(parse_status_line(line)?);
            continue;
        }
        if headers.len() >= limits.max_headers {
            return Err(too_large(format!(
                "上游头部行数超过 {}",
                limits.max_headers
            )));
        }
        let (ns, ne, vs, ve) =
            split_header_line(line).ok_or_else(|| err_line("头部行缺冒号或名字含非法字符"))?;
        let name = HeaderName::from_raw(bytes::Bytes::copy_from_slice(&line[ns..ne]));
        headers.append(name, &line[vs..ve]);
    }

    let (version, code, reason) = status.ok_or_else(|| err_line("没有状态行"))?;
    Ok(ResponseHead {
        version,
        code,
        reason,
        headers,
        head_len: pos,
    })
}

/// 上游报体的分帧方式。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BodyFraming {
    /// 按协议定义没有报体（1xx / 204 / 304 / HEAD 响应 / 无法定界的 1.1 响应）。
    None,
    /// `Content-Length` 给定长度。
    Length(u64),
    /// chunked。
    Chunked,
    /// 以连接关闭收尾。
    CloseDelimited,
}

/// 决定上游报体如何取完。
///
/// 与服务端侧同一个强硬口径：`Content-Length` 与 `Transfer-Encoding` 共存 → 失败，
/// 因为两种分帧同时成立时"谁生效"就是走私空间（对应 `ambiguous_framing_is_rejected`）。
pub fn plan_response_body(head: &ResponseHead, head_only: bool) -> Result<BodyFraming, ProxyError> {
    // 1xx、204、304 与 HEAD 响应都按定义无报体；上游声明的长度只是元信息
    if head_only || head.code < 200 || head.code == 204 || head.code == 304 {
        return Ok(BodyFraming::None);
    }

    let te_values = head.headers.get_all("transfer-encoding");
    if !te_values.is_empty() {
        if head.headers.contains(KnownHeader::ContentLength) {
            return Err(ProxyError::BadResponse(
                "上游同时给出 Content-Length 与 Transfer-Encoding".into(),
            ));
        }
        // RFC 9112 §6.1：多条 TE 头按序合并成一个编码列表。只看第一条会漏掉
        // `chunked` + `gzip` 这类走私前置形态；合并列表里任何非 chunked/trailers
        // 的编码、重复 chunked、空 token 都无法安全转发 → 502
        let mut saw_chunked = false;
        for raw in &te_values {
            for token in raw.split(|b| *b == b',') {
                let t = xorevia_core::util::str::trim_ows(token);
                if t.is_empty() {
                    return Err(ProxyError::BadResponse("上游 TE 含空编码 token".into()));
                }
                if t.eq_ignore_ascii_case(b"chunked") {
                    if saw_chunked {
                        return Err(ProxyError::BadResponse(
                            "上游 TE 出现重复的 chunked".into(),
                        ));
                    }
                    saw_chunked = true;
                } else if !t.eq_ignore_ascii_case(b"trailers") {
                    return Err(ProxyError::BadResponse(format!(
                        "上游 TE 含不支持的分帧 {}",
                        String::from_utf8_lossy(t)
                    )));
                }
            }
        }
        if saw_chunked {
            return Ok(BodyFraming::Chunked);
        }
        // TE 存在但合并列表没有以 chunked 收尾：RFC 9112 §6.3 #3——
        // 长度只能以连接关闭收尾（CloseDelimited 不回池，天然安全）
    }

    if let Some(n) = consistent_content_length(&head.headers)? {
        // 长度上限在读取阶段按代理策略的报体预算检查：分帧判定只管"怎么取完"，
        // 不管"允不允许取这么多"，两件事混在一起会让策略改动波及判定逻辑。
        return Ok(BodyFraming::Length(n));
    }

    if matches!(head.version, Version::Http09 | Version::Http10)
        || head.headers.connection_has("close")
    {
        return Ok(BodyFraming::CloseDelimited);
    }
    // 1.1 且两种声明都没有：按 RFC 9112 §6.3 #8，报体以连接关闭收尾。
    // 绝不能按"无报体"处理——那会把报体还留在 socket 里的连接判成可复用
    // 并回池，残留字节会被下一个复用者当作响应头解析（跨请求响应替换/投毒）
    Ok(BodyFraming::CloseDelimited)
}

/// 多值 `Content-Length` 必须完全一致，否则视为冲突。
fn consistent_content_length(headers: &HeaderMap) -> Result<Option<u64>, ProxyError> {
    let mut seen: Option<u64> = None;
    for raw in headers.get_all("content-length") {
        // 与服务端请求解析器共用同一份严格口径：只吞 HTTP OWS、只接受
        // 十进制数字。`str::trim().parse()` 会放走 "+5" / Unicode 空白，
        // 让代理与严格前端对同一声明得出不同结论（走私前置条件）。
        let n = parse_content_length(raw).ok_or_else(|| {
            ProxyError::BadResponse(format!(
                "上游 Content-Length 非法: {:?}",
                String::from_utf8_lossy(raw)
            ))
        })?;
        match seen {
            None => seen = Some(n),
            Some(prev) if prev != n => {
                return Err(ProxyError::BadResponse(
                    "上游多个 Content-Length 不一致".into(),
                ));
            }
            Some(_) => {}
        }
    }
    Ok(seen)
}

/// chunked 解码进度。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChunkProgress {
    /// 还需更多字节：调用方读完一次 socket 再从同一 `at` 进来。
    Need,
    /// 终止块（及其后的 trailer）已读完，`at` 指向报体之后的下一字节。
    Done,
}

/// 尺寸行 / trailer 行这两个"等 CRLF"窗口的独立上限。
/// 解码后的报体有 `max` 封顶，但窗口内的原始缓冲若不封顶，恶意上游可以在
/// 块间或终止块之后无限滴灌无 CRLF 字节，把单请求内存推到任意大。
const MAX_LINE_WINDOW: usize = 16 * 1024;

/// 可续读的 chunked 解码器。
///
/// 尺寸行、块数据、块尾 CRLF、trailer 都可能跨 socket 边界，所以每次调用都从 `*at`
/// 往后消费，`out` 只追加已确认完整的块 —— 半途而废的块绝不会进 `out`。
pub fn read_chunked(
    buf: &[u8],
    at: &mut usize,
    out: &mut Vec<u8>,
    max: usize,
) -> Result<ChunkProgress, ProxyError> {
    loop {
        let nl = match find_crlf(buf, *at) {
            Some(p) => p,
            None => {
                if buf.len() - *at > MAX_LINE_WINDOW {
                    return Err(ProxyError::BadResponse("上游 chunk 尺寸行超长".into()));
                }
                return Ok(ChunkProgress::Need);
            }
        };
        let size = parse_chunk_size(&buf[*at..nl])
            .map_err(|e| ProxyError::BadResponse(format!("上游 chunk 尺寸行非法: {e:?}")))?;
        let data_start = nl + 2;
        if size > max as u64 || out.len() + size as usize > max {
            return Err(ProxyError::TooLarge(format!(
                "上游 chunked 报体超过上限 {max} 字节"
            )));
        }

        if size == 0 {
            // 终止块之后是 trailer 头部（允许为空），直到空行；
            // 行窗口与总量双重封顶，理由与尺寸行相同
            let mut p = data_start;
            let mut trailer_total = 0usize;
            loop {
                let nl2 = match find_crlf(buf, p) {
                    Some(q) => q,
                    None => {
                        if buf.len() - p > MAX_LINE_WINDOW {
                            return Err(ProxyError::BadResponse("上游 trailer 行超长".into()));
                        }
                        return Ok(ChunkProgress::Need);
                    }
                };
                let line = &buf[p..nl2];
                if line.is_empty() {
                    *at = nl2 + 2;
                    return Ok(ChunkProgress::Done);
                }
                if split_header_line(line).is_none() {
                    return Err(ProxyError::BadResponse("上游 trailer 行非法".into()));
                }
                trailer_total += line.len() + 2;
                if trailer_total > MAX_LINE_WINDOW {
                    return Err(ProxyError::BadResponse("上游 trailer 总量超限".into()));
                }
                p = nl2 + 2;
            }
        }

        let need_end = data_start + size as usize + 2; // 块数据 + CRLF
        if buf.len() < need_end {
            return Ok(ChunkProgress::Need);
        }
        if buf[need_end - 2] != b'\r' || buf[need_end - 1] != b'\n' {
            return Err(ProxyError::BadResponse("上游 chunk 结尾缺少 CRLF".into()));
        }
        out.extend_from_slice(&buf[data_start..data_start + size as usize]);
        *at = need_end;
    }
}

/// 找 `\r\n`，返回 `\r` 的下标。
fn find_crlf(buf: &[u8], from: usize) -> Option<usize> {
    let mut i = from;
    while i + 1 < buf.len() {
        if buf[i] == b'\r' && buf[i + 1] == b'\n' {
            return Some(i);
        }
        i += 1;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn head_of(raw: &[u8]) -> ResponseHead {
        parse_response_head(raw, &ParserLimits::default()).expect("应当能解析")
    }

    #[test]
    fn upstream_content_length_uses_the_strict_parser() {
        let mut h = HeaderMap::new();
        h.append("content-length", " 5 ");
        assert_eq!(consistent_content_length(&h).unwrap(), Some(5));
        for bad in ["+5", "5\u{a0}", "\u{a0}5", "-1", "1.5"] {
            let mut h = HeaderMap::new();
            h.append("content-length", bad);
            assert!(
                consistent_content_length(&h).is_err(),
                "{bad:?} 不能被当成合法长度"
            );
        }
    }

    #[test]
    fn request_head_is_a_byte_exact_http_11_serialization() {
        let mut h = HeaderMap::new();
        h.insert(KnownHeader::Host, "127.0.0.1:8081");
        h.append("x-a", "1");
        // 客户端带来的分帧声明必须被丢弃，改由 body_len 统一产出
        h.insert(KnownHeader::ContentLength, "999");
        h.insert("transfer-encoding", "chunked");

        let mut dst = Vec::new();
        encode_request_head(
            &mut dst,
            &Method::Get,
            "/users?id=3",
            &h,
            None,
            "HTTP/1.1",
            false,
        );
        assert_eq!(
            dst,
            b"GET /users?id=3 HTTP/1.1\r\nHost: 127.0.0.1:8081\r\nx-a: 1\r\n\r\n"
        );

        let mut dst = Vec::new();
        encode_request_head(
            &mut dst,
            &Method::Post,
            "/x",
            &h,
            Some(4),
            "HTTP/1.1",
            false,
        );
        assert!(dst.starts_with(b"POST /x HTTP/1.1\r\n"));
        assert!(
            dst.windows(17).any(|w| w == b"content-length: 4"),
            "{:?}",
            dst
        );
        assert!(
            !dst.windows(3).any(|w| w == b"999"),
            "客户端声明的长度必须被丢弃"
        );
        assert!(!String::from_utf8_lossy(&dst).contains("chunked"));
    }

    #[test]
    fn control_bytes_in_the_target_are_percent_encoded_not_emitted_raw() {
        // target 可能来自解码后的客户端路径（proxy_pass 带 URI 的改写 / $uri 展开）：
        // `%0d%0a` 解码出的真实 CRLF 若逐字节写出，上游会看到"第二个请求"，
        // 完全绕过代理侧的 location / ACL / 鉴权。编码后仍是一个请求。
        let mut dst = Vec::new();
        encode_request_head(
            &mut dst,
            &Method::Get,
            "/api/x\r\nHost: a\r\n\r\nGET /internal/admin HTTP/1.1",
            &HeaderMap::new(),
            None,
            "HTTP/1.1",
            false,
        );
        let text = String::from_utf8(dst).expect("编码后应是 ASCII");
        assert!(
            text.starts_with("GET /api/x%0D%0AHost:%20a%0D%0A%0D%0AGET%20/internal/admin%20HTTP/1.1 HTTP/1.1\r\n"),
            "{text}"
        );
        // 整个请求头里只有收尾的那一个空行：没有第二个请求行被造出来
        assert_eq!(text.matches("\r\n\r\n").count(), 1, "{text}");
        assert_eq!(text.lines().count(), 2, "{text}");
    }

    #[test]
    fn control_bytes_in_upstream_header_values_are_stripped() {
        // 模拟"内部某个改写点漏过滤"的脏 HeaderMap：写出点必须自己挡住，
        // 不能依赖入站解析。旧实现会原样写出，上游看到 `Injected: yes` 这一行。
        let mut h = HeaderMap::new();
        h.insert("x-note", "a\r\nInjected: yes\0\x01z");
        let mut dst = Vec::new();
        encode_request_head(
            &mut dst,
            &Method::Get,
            "/",
            &h,
            None,
            "HTTP/1.1",
            false,
        );
        let text = String::from_utf8_lossy(&dst).into_owned();
        assert!(
            !text.contains("\r\nInjected: yes"),
            "控制字节在上游拆出了新头部行：{text}"
        );
        assert!(text.contains("x-note: aInjected: yesz\r\n"), "{text}");
        assert_eq!(text.matches("\r\n\r\n").count(), 1, "{text}");
    }

    #[test]
    fn framing_claims_are_stripped_in_every_casing() {
        // 已知头部会被规范成 `Content-Length` 这类大写形式，客户端也能写成 CONTENT-LENGTH：
        // 任何一种 casing 漏掉，都是把上游分帧交给客户端说了算
        for name in ["content-length", "Content-Length", "CONTENT-LENGTH"] {
            let mut h = HeaderMap::new();
            h.insert(name, "9");
            let mut dst = Vec::new();
            encode_request_head(&mut dst, &Method::Get, "/", &h, None, "HTTP/1.1", false);
            assert!(
                !String::from_utf8_lossy(&dst)
                    .to_ascii_lowercase()
                    .contains("content-length"),
                "{name} 没被剥掉: {}",
                String::from_utf8_lossy(&dst)
            );
        }
        for name in [
            "transfer-encoding",
            "Transfer-Encoding",
            "TRANSFER-ENCODING",
        ] {
            let mut h = HeaderMap::new();
            h.insert(name, "chunked");
            let mut dst = Vec::new();
            encode_request_head(&mut dst, &Method::Get, "/", &h, None, "HTTP/1.1", false);
            assert!(
                !String::from_utf8_lossy(&dst)
                    .to_ascii_lowercase()
                    .contains("transfer-encoding"),
                "{name} 没被剥掉"
            );
        }
    }

    #[test]
    fn only_body_carrying_methods_declare_zero_length() {
        assert!(declares_empty_body(&Method::Post));
        assert!(declares_empty_body(&Method::Put));
        assert!(declares_empty_body(&Method::Patch));
        assert!(!declares_empty_body(&Method::Get));
        assert!(!declares_empty_body(&Method::Head));
    }

    #[test]
    fn status_line_accepts_and_rejects_precisely() {
        let h = head_of(b"HTTP/1.1 200 OK\r\n\r\n");
        assert_eq!((h.version, h.code), (Version::Http11, 200));
        assert_eq!(h.reason, "OK");
        assert_eq!(h.status(), StatusCode::OK);

        let h = head_of(b"HTTP/1.0 404\r\n\r\n");
        assert_eq!(
            (h.version, h.code, h.reason.as_str()),
            (Version::Http10, 404, ""),
            "缺 reason 合法"
        );

        for bad in [
            b"HTTP/1.1 20\r\n\r\n".as_slice(),     // 不足三位
            b"HTTP/1.1 2oo OK\r\n\r\n".as_slice(), // 非数字
            b"GET / HTTP/1.1\r\n\r\n".as_slice(),  // 把请求行当响应
            b"HTTP 200 OK\r\n\r\n".as_slice(),     // 缺版本
            b"HTTP/1.1\r\n\r\n".as_slice(),        // 缺状态码
            b"HTTP/2.0 200 OK\r\n\r\n".as_slice(), // 不是 1.x，绝不按 1.1 猜分帧
            b"HTTP/1.1 200OK\r\n\r\n".as_slice(),  // reason 前缺空格
        ] {
            let e = parse_response_head(bad, &ParserLimits::default());
            assert!(
                matches!(e, Err(ProxyError::BadResponse(_))),
                "{bad:?} → {e:?}"
            );
        }
    }

    #[test]
    fn bare_lf_in_upstream_head_is_rejected() {
        let e = parse_response_head(b"HTTP/1.1 200 OK\nx: y\r\n\r\n", &ParserLimits::default());
        assert!(matches!(e, Err(ProxyError::BadResponse(_))), "{e:?}");
    }

    #[test]
    fn header_lines_follow_the_same_rules_as_the_server_side() {
        let raw = b"HTTP/1.1 200 OK\r\nset-cookie: a=1\r\nset-cookie: b=2\r\nx-empty:\r\n\r\n";
        let h = head_of(raw);
        assert_eq!(
            h.headers.get_all("set-cookie").len(),
            2,
            "重复头必须全部保留"
        );
        assert_eq!(h.headers.get_all("set-cookie")[0], b"a=1");
        assert_eq!(h.headers.get("x-empty"), Some(&b""[..]), "空值合法");

        // obs-fold（续行以空白开头）没有冒号 → 判非法，与服务端一致
        assert!(matches!(
            parse_response_head(
                b"HTTP/1.1 200 OK\r\n  folded\r\n\r\n",
                &ParserLimits::default()
            ),
            Err(ProxyError::BadResponse(_))
        ));
    }

    #[test]
    fn head_len_ends_where_body_begins() {
        let raw = b"HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\nhello";
        let h = head_of(raw);
        assert_eq!(&raw[h.head_len..], b"hello");
    }

    #[test]
    fn framing_matrix() {
        let plan = |raw: &[u8], head_only: bool| plan_response_body(&head_of(raw), head_only);

        for raw in [
            b"HTTP/1.1 204 No Content\r\n\r\n".as_slice(),
            b"HTTP/1.1 304 Not Modified\r\ncontent-length: 12\r\n\r\n".as_slice(),
            b"HTTP/1.1 100 Continue\r\n\r\n".as_slice(),
            b"HTTP/1.1 101 Switching Protocols\r\n\r\n".as_slice(),
        ] {
            assert_eq!(
                plan(raw, false).unwrap(),
                BodyFraming::None,
                "{:?} 不该有报体",
                String::from_utf8_lossy(raw)
            );
        }
        assert_eq!(
            plan(b"HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\n", true).unwrap(),
            BodyFraming::None,
            "HEAD 响应永远没有报体"
        );
        assert_eq!(
            plan(b"HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\n", false).unwrap(),
            BodyFraming::Length(5)
        );
        assert_eq!(
            plan(
                b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n",
                false
            )
            .unwrap(),
            BodyFraming::Chunked
        );
        assert_eq!(
            plan(b"HTTP/1.0 200 OK\r\n\r\n", false).unwrap(),
            BodyFraming::CloseDelimited
        );
        assert_eq!(
            plan(b"HTTP/1.1 200 OK\r\nconnection: close\r\n\r\n", false).unwrap(),
            BodyFraming::CloseDelimited
        );
        assert_eq!(
            plan(b"HTTP/1.1 200 OK\r\n\r\n", false).unwrap(),
            BodyFraming::CloseDelimited,
            "1.1 无任何分帧声明 → 读到连接关闭；判 None 会让残留报体污染回池连接"
        );
        assert_eq!(
            plan(b"HTTP/1.1 200 OK\r\ntransfer-encoding: trailers\r\n\r\n", false)
                .unwrap(),
            BodyFraming::CloseDelimited,
            "TE 存在但没有 chunked 收尾：RFC 9112 §6.3 #3，以连接关闭定界"
        );
    }

    #[test]
    fn oversized_size_line_or_trailer_window_is_capped() {
        // 尺寸行 / trailer 这两个"等 CRLF"窗口必须独立封顶：否则恶意上游
        // 在块间或终止块之后无限滴灌无 CRLF 字节，单请求内存可推到任意大
        let huge = vec![b'a'; MAX_LINE_WINDOW + 64];
        let mut out = Vec::new();
        let mut at = 0usize;
        assert!(
            read_chunked(&huge, &mut at, &mut out, 1024).is_err(),
            "无 CRLF 的超长尺寸行必须被窗口上限拒绝"
        );
        let mut buf = b"0\r\n".to_vec();
        buf.extend_from_slice(&huge);
        let mut at = 0usize;
        let mut out = Vec::new();
        assert!(
            read_chunked(&buf, &mut at, &mut out, 1024).is_err(),
            "无 CRLF 的超长 trailer 必须被窗口上限拒绝"
        );
    }

    #[test]
    fn duplicate_or_reversed_chunked_tokens_fail_loudly() {
        let plan = |raw: &[u8]| plan_response_body(&head_of(raw), false);
        assert!(matches!(
            plan(b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\ntransfer-encoding: chunked\r\n\r\n"),
            Err(ProxyError::BadResponse(_))
        ));
        assert!(matches!(
            plan(b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\ntransfer-encoding: gzip\r\n\r\n"),
            Err(ProxyError::BadResponse(_))
        ));
    }

    #[test]
    fn ambiguous_or_conflicting_framing_fails_loudly() {
        let plan = |raw: &[u8]| plan_response_body(&head_of(raw), false);

        assert!(matches!(
            plan(b"HTTP/1.1 200 OK\r\ncontent-length: 3\r\ntransfer-encoding: chunked\r\n\r\n"),
            Err(ProxyError::BadResponse(_))
        ));
        assert!(matches!(
            plan(b"HTTP/1.1 200 OK\r\ncontent-length: 3\r\ncontent-length: 4\r\n\r\n"),
            Err(ProxyError::BadResponse(_))
        ));
        assert_eq!(
            plan(b"HTTP/1.1 200 OK\r\ncontent-length: 3\r\ncontent-length: 3\r\n\r\n").unwrap(),
            BodyFraming::Length(3),
            "一致的多值长度合法"
        );
        assert!(matches!(
            plan(b"HTTP/1.1 200 OK\r\ntransfer-encoding: gzip, chunked\r\n\r\n"),
            Err(ProxyError::BadResponse(_))
        ));
        // 分帧判定只管"怎么取完"，量级由读取阶段按策略预算拦（见 forward 的超大响应测试）
        assert_eq!(
            plan(b"HTTP/1.1 200 OK\r\ncontent-length: 4000000000\r\n\r\n").unwrap(),
            BodyFraming::Length(4_000_000_000)
        );
    }

    #[test]
    fn chunked_joins_blocks_and_skips_trailers() {
        let full =
            b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\nx-trailer: 1\r\n\r\n";
        let h = head_of(full);
        let mut out = Vec::new();
        let mut at = h.head_len;
        assert_eq!(
            read_chunked(full, &mut at, &mut out, 1024).unwrap(),
            ChunkProgress::Done
        );
        assert_eq!(out, b"hello world", "两个块按序拼接");
        assert_eq!(at, full.len(), "消费位置必须正好落在报体之后");
    }

    #[test]
    fn chunked_never_finishes_early_when_bytes_are_missing() {
        let full = b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
        let h = head_of(full);
        // 每个不完整的前缀都必须判"还需更多"，直到最后一个字节才 Done
        for step in h.head_len..full.len() {
            let mut out = Vec::new();
            let mut at = h.head_len;
            let r = read_chunked(&full[..step], &mut at, &mut out, 1024).unwrap();
            assert_eq!(r, ChunkProgress::Need, "第 {step} 字节就收尾说明提前结束");
            assert!(at <= step, "消费位置越过已有字节: {at} > {step}");
        }
        let mut out = Vec::new();
        let mut at = h.head_len;
        assert_eq!(
            read_chunked(full, &mut at, &mut out, 1024).unwrap(),
            ChunkProgress::Done
        );
        assert_eq!(out, b"hello");
    }

    #[test]
    fn chunked_guards_crlf_size_and_trailer() {
        let run = |raw: &'static [u8]| {
            let h = head_of(raw);
            let mut out = Vec::new();
            let mut at = h.head_len;
            read_chunked(raw, &mut at, &mut out, 64)
        };
        assert!(matches!(
            run(b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n2\r\nabX\r\n0\r\n\r\n"),
            Err(ProxyError::BadResponse(_))
        ));
        assert!(matches!(
            run(b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\nzz\r\n"),
            Err(ProxyError::BadResponse(_))
        ));
        assert!(matches!(
            run(b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n100\r\naaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\r\n0\r\n\r\n"),
            Err(ProxyError::TooLarge(_))
        ));
        // trailer 行非法 → 报错，不当作报体内容吞掉
        assert!(matches!(
            run(b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n0\r\nnonsense\r\n\r\n"),
            Err(ProxyError::BadResponse(_))
        ));
    }

    #[test]
    fn oversized_upstream_head_is_reported_not_truncated() {
        let big = format!("HTTP/1.1 200 OK\r\nx: {}\r\n\r\n", "a".repeat(40 * 1024));
        let e = parse_response_head(big.as_bytes(), &ParserLimits::default());
        assert!(matches!(e, Err(ProxyError::TooLarge(_))), "{e:?}");

        let many = format!(
            "HTTP/1.1 200 OK\r\n{}\r\n",
            (0..200)
                .map(|i| format!("x-{i}: 1\r\n"))
                .collect::<Vec<_>>()
                .join("")
        );
        let e = parse_response_head(many.as_bytes(), &ParserLimits::default());
        assert!(matches!(e, Err(ProxyError::TooLarge(_))), "{e:?}");
    }
}
