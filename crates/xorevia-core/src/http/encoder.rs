//! 自研响应序列化器：状态行 + 头部 + 报体框架决策与写出。
//!
//! 关键决策（RFC 9112 §6.3 报体框架）：
//! - `1xx/204/304` 与 `HEAD` 请求不得写出报体；`HEAD` 仍需保留 `Content-Length`；
//! - 已知长度 → `Content-Length`；未知长度（流式）→ HTTP/1.1 用 `chunked`，
//!   HTTP/1.0 退化为"关闭连接自终止"，并把连接标记为不可复用；
//! - `prepare` 会修正/补齐头部，保证头部声明与实际写出字节严格一致。

use std::io;

use bytes::Bytes;
use tokio::io::{AsyncWrite, AsyncWriteExt};

use super::Version;
use super::body::Body;
use super::headers::KnownHeader;
use super::method::Method;
use super::response::Response;
use crate::util::buf;
use crate::util::clock;
use crate::util::str::{push_u64, u64_digits};

/// 报体框架决策结果。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Framing {
    /// 无报体
    None,
    /// 定长
    Length(u64),
    /// chunked
    Chunked,
    /// 长度未知，靠关闭连接终止（HTTP/1.0 流式）
    CloseDelimited,
}

/// 序列化前置信息（从请求侧导出）。
#[derive(Clone, Copy, Debug)]
pub struct EncodeCtx {
    /// 请求版本（决定响应版本与 chunked 可用性）
    pub req_version: Version,
    /// 请求方法为 HEAD
    pub head_only: bool,
    /// 是否允许复用连接
    pub keep_alive: bool,
}

impl EncodeCtx {
    pub fn new(method: &Method, version: Version, keep_alive: bool) -> EncodeCtx {
        EncodeCtx {
            req_version: version,
            head_only: *method == Method::Head,
            keep_alive,
        }
    }
}

/// 准备结果：已修正的框架 + 是否必须关闭连接。
pub struct Prepared {
    pub framing: Framing,
    pub must_close: bool,
}

/// 依据报体与头部确定框架，并把框架头写入 `resp`。
pub fn prepare(resp: &mut Response, ctx: &EncodeCtx) -> Prepared {
    let status = resp.status();
    let mut framing = if status.body_must_be_empty() {
        // 1xx/204/304：既不写 body，也不声明长度
        resp.headers_mut().remove(KnownHeader::ContentLength);
        resp.headers_mut().remove(KnownHeader::TransferEncoding);
        Framing::None
    } else if let Some(len) = resp.body().content_length() {
        // 定长（Empty/Fixed/File）
        resp.headers_mut().remove(KnownHeader::TransferEncoding);
        // HEAD 的报体被剥成 Empty：此时应沿用业务声明的 Content-Length，
        // 使 HEAD 的头部字段与 GET 一致（RFC 9110 §10.2.3 / RFC 9112 §6.3）。
        let len = if len == 0 && ctx.head_only {
            resp.headers().content_length().unwrap_or(0)
        } else {
            len
        };
        // 静态资源等场景已经声明了规范值：逐字节比对后原地跳过，省掉
        // 一次 O(n) 替换 + 一次 Bytes 分配。非规范写法（如 "0042"）仍照旧
        // 改写成规范十进制，保持对外字节不变。
        let mut digits = [0u8; 20];
        let rendered = u64_digits(len, &mut digits);
        // 只有"恰好一条且已是规范十进制"才跳过：多条同名 CL 必须照旧由
        // insert 收敛成一条，不能因为首值恰好正确就把重复声明留给对端。
        let already_canonical = resp.headers().count(KnownHeader::ContentLength) == 1
            && resp.headers().get(KnownHeader::ContentLength) == Some(rendered);
        if !already_canonical {
            resp.headers_mut().insert(KnownHeader::ContentLength, len);
        }
        Framing::Length(len)
    } else {
        // 流式
        if ctx.req_version.is_http11() {
            resp.headers_mut().remove(KnownHeader::ContentLength);
            resp.headers_mut().insert(
                KnownHeader::TransferEncoding,
                Bytes::from_static(b"chunked"),
            );
            Framing::Chunked
        } else {
            resp.headers_mut().remove(KnownHeader::ContentLength);
            resp.headers_mut().remove(KnownHeader::TransferEncoding);
            Framing::CloseDelimited
        }
    };

    // HEAD：保留框架头但不写出报体
    if ctx.head_only && framing == Framing::Chunked {
        // 无法预知长度，退化为 0 长度 + keep-alive 可用
        resp.headers_mut().remove(KnownHeader::TransferEncoding);
        resp.headers_mut()
            .insert(KnownHeader::ContentLength, Bytes::from_static(b"0"));
        framing = Framing::Length(0);
    }

    let must_close = framing == Framing::CloseDelimited || !ctx.keep_alive;

    // Connection 头与自动头部
    //
    // 常量值一律 `Bytes::from_static`：这些头每个响应都要写，走 `&str` 入口
    // 就是每响应一次小对象 malloc，而字节内容完全相同。
    if must_close {
        // HTTP/1.0 与 1.1 的关闭声明都是 `close`（1.0 本就靠关闭终止，
        // 显式写出是为了让 1.1 对端也能提前释放连接）
        resp.headers_mut()
            .insert(KnownHeader::Connection, Bytes::from_static(b"close"));
    } else if !ctx.req_version.is_http11() {
        resp.headers_mut()
            .insert(KnownHeader::Connection, Bytes::from_static(b"Keep-Alive"));
    } else {
        // HTTP/1.1 默认可复用，显式 keep-alive 头无必要
        resp.headers_mut().remove(KnownHeader::Connection);
    }

    // Date（除非业务已给出，例如静态资源的 Last-Modified 场景仍需 Date）
    //
    // `cached_date_now()` 是按秒缓存的 `Bytes`：这里只有一次原子引用计数递增，
    // 既没有每请求的日期格式化/分配，也不再占用池化的头部缓冲。
    if !resp.headers().contains(KnownHeader::Date) {
        resp.headers_mut()
            .insert(KnownHeader::Date, clock::cached_date_now());
    }

    Prepared {
        framing,
        must_close,
    }
}

/// 生成响应头部字节（状态行 + 头部 + 空行）。
pub fn build_head(resp: &Response, version: Version) -> Vec<u8> {
    let mut out = buf::take_head_buf();
    out.extend_from_slice(version.as_bytes());
    out.push(b' ');
    push_u64(&mut out, resp.status().as_u16() as u64);
    out.push(b' ');
    out.extend_from_slice(resp.status().reason().as_bytes());
    out.extend_from_slice(b"\r\n");
    for (name, value) in resp.headers().iter() {
        // 头名同样可能来自业务拼装的不可信字符串（HeaderName::from 不校验
        // 字节）。与下面的值防线同口径，CR/LF/NUL 一律剥离，杜绝从名字通道
        // 拆出新响应头。
        let name_bytes = name.as_bytes();
        if name_bytes
            .iter()
            .any(|b| *b == b'\r' || *b == b'\n' || *b == 0)
        {
            out.extend(
                name_bytes
                    .iter()
                    .copied()
                    .filter(|b| *b != b'\r' && *b != b'\n' && *b != 0),
            );
        } else {
            out.extend_from_slice(name_bytes);
        }
        out.extend_from_slice(b": ");
        // 响应侧最后防线：头值里的 CR/LF/NUL 一律剥离（nginx 同款行为）。
        // 请求侧在解析期已拒绝控制字符，但响应值可能来自业务 handler 拼接的
        // 不可信输入（如把 percent 解码后的 query 反射进头），放走就是响应拆分
        if value
            .iter()
            .any(|b| *b == b'\r' || *b == b'\n' || *b == 0)
        {
            let cleaned: Vec<u8> = value
                .iter()
                .copied()
                .filter(|b| *b != b'\r' && *b != b'\n' && *b != 0)
                .collect();
            out.extend_from_slice(&cleaned);
        } else {
            out.extend_from_slice(value);
        }
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"\r\n");
    out
}

/// 池化头部缓冲的归还守卫。
///
/// 为什么要有它：`write` 原先只在**最后一行** `put_head_buf`，而它有三个提前离开的路径
/// —— `?` 传播写错误、`write_timeout` 到点把 future 取消（`Drop` 照样执行）、
/// 以及报体分支里的任何 `?`。每一次都会把池化缓冲"漏"给通用分配器，
/// 于是连接池被逐步抽干，下一个请求的 `take_head_buf` 只能 malloc。
struct PooledHead(Vec<u8>);

impl std::ops::Deref for PooledHead {
    type Target = Vec<u8>;
    fn deref(&self) -> &Vec<u8> {
        &self.0
    }
}

impl std::ops::DerefMut for PooledHead {
    fn deref_mut(&mut self) -> &mut Vec<u8> {
        &mut self.0
    }
}

impl Drop for PooledHead {
    fn drop(&mut self) {
        buf::put_head_buf(std::mem::take(&mut self.0));
    }
}

/// 写出响应（不含 101 升级场景，升级由 Handler 直接操作 socket）。
///
/// 小报体（< `COALESCE_LIMIT`）与头部合并为一次 `write_all`（1 个 syscall）；
/// 大报体分开写，避免无谓拷贝。返回写出的报体字节数（不含头部）。
pub async fn write<S: AsyncWrite + Unpin>(
    io: &mut S,
    body: Body,
    head: Vec<u8>,
    framing: Framing,
    head_only: bool,
) -> io::Result<u64> {
    // 1 个 syscall 与 2 个 syscall 的分界
    const COALESCE_LIMIT: u64 = 8 * 1024;

    // 交出所有权即交出归还责任：无论从哪里离开函数，缓冲都会回到线程池
    let mut head = PooledHead(head);
    let mut written = 0u64;
    match framing {
        Framing::None | Framing::Length(0) => {
            io.write_all(&head).await?;
        }
        Framing::Length(n) if !head_only => match body {
            Body::Fixed(bytes) => {
                written = bytes.len() as u64;
                if n <= COALESCE_LIMIT {
                    head.extend_from_slice(bytes.as_ref());
                    io.write_all(&head).await?;
                } else {
                    io.write_all(&head).await?;
                    io.write_all(bytes.as_ref()).await?;
                }
            }
            Body::File(f) => {
                io.write_all(&head).await?;
                written = write_file(io, &f).await?;
            }
            _ => {
                io.write_all(&head).await?;
            }
        },
        Framing::Chunked if !head_only => {
            io.write_all(&head).await?;
            written = write_chunks(io, body).await?;
            io.write_all(b"0\r\n\r\n").await?;
        }
        Framing::CloseDelimited if !head_only => {
            io.write_all(&head).await?;
            written = write_all_until_end(io, body).await?;
        }
        // HEAD 或无报体的定长：只写头部
        _ => {
            io.write_all(&head).await?;
        }
    }
    io.flush().await?;
    Ok(written)
}

/// 分段写文件（固定缓冲，不整文件读入内存）。
///
/// `prefix` 非空时先原样写出（FLV/MP4 伪流式合成头），其余从 `start` 起读 `len` 字节。
async fn write_file<S: AsyncWrite + Unpin>(
    io: &mut S,
    body: &super::body::FileBody,
) -> io::Result<u64> {
    use tokio::io::{AsyncReadExt, AsyncSeekExt};

    let mut written = 0u64;
    if !body.prefix.is_empty() {
        io.write_all(&body.prefix).await?;
        written += body.prefix.len() as u64;
    }
    let mut file = body.open_for_send().await?;
    if body.start > 0 {
        file.seek(io::SeekFrom::Start(body.start)).await?;
    }
    let mut remaining = body.len;
    let mut total = 0u64;
    let mut chunk = vec![0u8; 64 * 1024];
    while remaining > 0 {
        let want = std::cmp::min(remaining as usize, chunk.len());
        let got = file.read(&mut chunk[..want]).await?;
        if got == 0 {
            // 文件比声明短（传输途中被替换/截断）：头部已按声明长度写出
            // Content-Length，实发不足还照常复用连接的话，下一条响应的前缀
            // 会被对端当成这条报体的剩余部分——响应错位/走私。与 nginx 一致，
            // 短读按 I/O 错误终止，调用方据此关闭连接，绝不静默短写。
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "文件在传输中被截断，短于声明长度",
            ));
        }
        io.write_all(&chunk[..got]).await?;
        remaining -= got as u64;
        total += got as u64;
    }
    written += total;
    Ok(written)
}

/// chunked 写出（含每个分块的长度行）。
async fn write_chunks<S: AsyncWrite + Unpin>(io: &mut S, body: Body) -> io::Result<u64> {
    let mut rx = match body {
        Body::Stream { rx } => rx,
        _ => return Ok(0),
    };
    let mut total = 0u64;
    let mut frame = [0u8; 24];
    while let Some(item) = rx.recv().await {
        let bytes = item?;
        if bytes.is_empty() {
            continue;
        }
        // 单块长度上限 16MB，超出则切分为多个 chunk 帧
        let mut rest: &[u8] = bytes.as_ref();
        while !rest.is_empty() {
            let take = std::cmp::min(rest.len(), 1 << 24);
            let (part, tail) = rest.split_at(take);
            let n = push_hex_into(&mut frame, take as u64);
            frame[n..n + 2].copy_from_slice(b"\r\n");
            io.write_all(&frame[..n + 2]).await?;
            io.write_all(part).await?;
            io.write_all(b"\r\n").await?;
            total += take as u64;
            rest = tail;
        }
    }
    Ok(total)
}

/// 把 `n` 写成小写十六进制到 `buf`，返回写入字节数。
fn push_hex_into(buf: &mut [u8; 24], n: u64) -> usize {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut tmp = [0u8; 16];
    let mut i = tmp.len();
    let mut v = n;
    loop {
        i -= 1;
        tmp[i] = DIGITS[(v & 0xf) as usize];
        v >>= 4;
        if v == 0 {
            break;
        }
    }
    let len = tmp.len() - i;
    buf[..len].copy_from_slice(&tmp[i..]);
    len
}

/// 关闭终止型写出（HTTP/1.0 流式）。
async fn write_all_until_end<S: AsyncWrite + Unpin>(io: &mut S, body: Body) -> io::Result<u64> {
    match body {
        Body::Stream { mut rx } => {
            let mut total = 0u64;
            while let Some(item) = rx.recv().await {
                let bytes = item?;
                io.write_all(&bytes).await?;
                total += bytes.len() as u64;
            }
            Ok(total)
        }
        _ => Ok(0),
    }
}

/// 100 Continue 临时响应。
pub async fn write_continue<S: AsyncWrite + Unpin>(io: &mut S) -> io::Result<()> {
    io.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await?;
    io.flush().await
}

/// 直接写出原始头部字节（用于升级握手：101 由 Handler 自行拼装）。
pub async fn write_raw_head<S: AsyncWrite + Unpin>(io: &mut S, head: &[u8]) -> io::Result<()> {
    io.write_all(head).await?;
    io.flush().await
}

#[cfg(test)]
mod tests {
    use std::pin::Pin;

    use super::*;
    use crate::http::status::StatusCode;

    #[test]
    fn header_value_control_characters_are_stripped_on_the_way_out() {
        // 响应侧最后防线：handler 拼进头部的不可信值（如 percent 解码后的
        // query 反射）不允许造成响应拆分/头注入——CR/LF/NUL 在线上前剥离
        let resp = Response::builder()
            .status(StatusCode::OK)
            .header("x-note", "a\r\nInjected: yes")
            .body(Body::Empty);
        let head = build_head(&resp, Version::Http11);
        let text = String::from_utf8(head).expect("头部字节应是 UTF-8");
        assert!(
            !text.contains("Injected: yes\r\nx-"),
            "CRLF 拆出了新头部行：{text}"
        );
        assert!(text.contains("x-note: aInjected: yes"), "{text}");

        // 干净值走零分配快路径，行为不变
        let resp = Response::builder()
            .status(StatusCode::OK)
            .header("x-ok", "clean")
            .body(Body::Empty);
        let head = build_head(&resp, Version::Http11);
        assert!(String::from_utf8_lossy(&head).contains("x-ok: clean\r\n"));
    }

    #[test]
    fn header_name_control_characters_are_stripped_on_the_way_out() {
        // 自定义头名同样可被业务用不可信输入拼出来；CRLF 必须在线上前剥离，
        // 否则 `X\r\nInjected: 1` 会在响应里拆出独立头行。
        let resp = Response::builder()
            .status(StatusCode::OK)
            .header("X\r\nInjected: 1", "v")
            .body(Body::Empty);
        let head = build_head(&resp, Version::Http11);
        let text = String::from_utf8(head).expect("头部字节应是 UTF-8");
        assert!(
            !text.contains("\r\nInjected: 1: v"),
            "头名拆出了新头部行：{text}"
        );
    }

    #[tokio::test]
    async fn file_shorter_than_its_declared_length_is_an_io_error() {
        // 定长文件报体的头部已按声明长度写出 Content-Length。文件在传输途中被
        // 替换成更短的版本时若静默短写，对端会把下一条响应的前缀当成这条报体的
        // 剩余部分——响应错位/走私。短读必须上抛，让连接层据此关闭连接。
        let dir = std::env::temp_dir().join(format!("xorevia-encoder-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("临时目录");
        let path = dir.join("short.bin");
        std::fs::write(&path, b"01234").expect("写临时文件");

        let mut resp = Response::builder().body(Body::file(&path, 10));
        let p = prepare(&mut resp, &ctx(Method::Get, Version::Http11, true));
        assert_eq!(p.framing, Framing::Length(10));

        let head = build_head(&resp, Version::Http11);
        let mut sink: Vec<u8> = Vec::new();
        let err = write(
            &mut sink,
            Body::file(&path, 10),
            head,
            Framing::Length(10),
            false,
        )
        .await
        .expect_err("声明 10 字节而文件只有 5 字节，必须报错");
        assert_eq!(err.kind(), std::io::ErrorKind::UnexpectedEof);
        let _ = std::fs::remove_file(&path);
    }

    fn ctx(method: Method, version: Version, ka: bool) -> EncodeCtx {
        EncodeCtx::new(&method, version, ka)
    }

    #[tokio::test]
    async fn fixed_body_uses_content_length() {
        let mut resp = Response::text("hello");
        let p = prepare(&mut resp, &ctx(Method::Get, Version::Http11, true));
        assert_eq!(p.framing, Framing::Length(5));
        assert!(!p.must_close);
        assert_eq!(resp.headers().content_length(), Some(5));
        assert_eq!(resp.headers().get(KnownHeader::Connection), None);
        assert!(resp.headers().contains(KnownHeader::Date));
    }

    #[tokio::test]
    async fn duplicate_content_length_is_still_collapsed() {
        // 快路径只在"恰好一条且已规范"时跳过；业务 append 出重复 CL
        // 必须照旧被 insert 收敛成一条，不能把非法响应留给对端。
        let mut resp = Response::text("hello");
        resp.headers_mut().append(KnownHeader::ContentLength, "5");
        let p = prepare(&mut resp, &ctx(Method::Get, Version::Http11, true));
        assert_eq!(p.framing, Framing::Length(5));
        assert_eq!(resp.headers().count(KnownHeader::ContentLength), 1);
    }

    #[tokio::test]
    async fn head_request_keeps_length_without_body() {
        let mut resp = Response::text("hello");
        let p = prepare(&mut resp, &ctx(Method::Head, Version::Http11, true));
        assert_eq!(p.framing, Framing::Length(5));
    }

    #[tokio::test]
    async fn head_request_on_stream_reports_zero_length() {
        let (_tx, body) = Body::channel(2);
        let mut resp = Response::builder().body(body);
        let p = prepare(&mut resp, &ctx(Method::Head, Version::Http11, true));
        assert_eq!(p.framing, Framing::Length(0));
    }

    #[tokio::test]
    async fn head_request_keeps_declared_length_on_empty_body() {
        // 静态引擎对 HEAD 只给头部不给报体：声明长度必须原样保留
        let mut resp = Response::builder()
            .status(StatusCode::OK)
            .header(KnownHeader::ContentLength, "1169")
            .finish();
        let p = prepare(&mut resp, &ctx(Method::Head, Version::Http11, true));
        assert_eq!(p.framing, Framing::Length(1169));
        assert_eq!(resp.headers().content_length(), Some(1169));
        assert!(!p.must_close);
    }

    #[tokio::test]
    async fn head_write_emits_headers_only() {
        let mut sink: Vec<u8> = Vec::new();
        let mut resp = Response::builder()
            .status(StatusCode::OK)
            .header(KnownHeader::ContentLength, "1169")
            .finish();
        let p = prepare(&mut resp, &ctx(Method::Head, Version::Http11, true));
        let head = build_head(&resp, Version::Http11);
        let written = write(&mut sink, resp.into_body(), head, p.framing, true)
            .await
            .unwrap();
        assert_eq!(written, 0);
        let text = String::from_utf8(sink).unwrap();
        assert!(text.contains("Content-Length: 1169\r\n"));
        assert!(text.ends_with("\r\n\r\n"), "HEAD 不得写出报体: {text:?}");
    }

    #[tokio::test]
    async fn stream_body_uses_chunked_on_11() {
        let (_tx, body) = Body::channel(2);
        let mut resp = Response::builder().body(body);
        let p = prepare(&mut resp, &ctx(Method::Get, Version::Http11, true));
        assert_eq!(p.framing, Framing::Chunked);
        assert_eq!(
            resp.headers().get(KnownHeader::TransferEncoding),
            Some(b"chunked".as_slice())
        );
    }

    #[tokio::test]
    async fn stream_body_on_10_closes_connection() {
        let (_tx, body) = Body::channel(2);
        let mut resp = Response::builder().body(body);
        let p = prepare(&mut resp, &ctx(Method::Get, Version::Http10, true));
        assert_eq!(p.framing, Framing::CloseDelimited);
        assert!(p.must_close);
        assert_eq!(resp.headers().get(KnownHeader::ContentLength), None);
    }

    #[tokio::test]
    async fn no_content_drops_length() {
        let mut resp = Response::builder()
            .status(StatusCode::NO_CONTENT)
            .header(KnownHeader::ContentLength, "5")
            .finish();
        let p = prepare(&mut resp, &ctx(Method::Get, Version::Http11, true));
        assert_eq!(p.framing, Framing::None);
        assert_eq!(resp.headers().content_length(), None);
    }

    #[tokio::test]
    async fn close_sets_connection_header() {
        let mut resp = Response::text("x");
        let p = prepare(&mut resp, &ctx(Method::Get, Version::Http11, false));
        assert!(p.must_close);
        assert_eq!(
            resp.headers().get(KnownHeader::Connection),
            Some(b"close".as_slice())
        );
    }

    #[tokio::test]
    async fn http10_keepalive_sets_keep_alive_header() {
        let mut resp = Response::text("x");
        let p = prepare(&mut resp, &ctx(Method::Get, Version::Http10, true));
        assert!(!p.must_close);
        assert_eq!(
            resp.headers().get(KnownHeader::Connection),
            Some(b"Keep-Alive".as_slice())
        );
    }

    #[test]
    fn head_bytes_shape() {
        let resp = Response::builder()
            .status(StatusCode::FOUND)
            .header(KnownHeader::Location, "/x")
            .finish();
        let head = build_head(&resp, Version::Http11);
        let text = String::from_utf8(head).unwrap();
        assert!(text.starts_with("HTTP/1.1 302 Found\r\n"));
        assert!(text.contains("Location: /x\r\n"));
        assert!(text.ends_with("\r\n\r\n"));
    }

    #[tokio::test]
    async fn writes_fixed_body_coalesced() {
        let mut sink: Vec<u8> = Vec::new();
        let mut resp = Response::text("hello");
        let p = prepare(&mut resp, &ctx(Method::Get, Version::Http11, true));
        let head = build_head(&resp, Version::Http11);
        let body = resp.into_body();
        let written = write(&mut sink, body, head, p.framing, false)
            .await
            .unwrap();
        assert_eq!(written, 5);
        let text = String::from_utf8(sink).unwrap();
        assert!(text.contains("Content-Length: 5"));
        assert!(text.ends_with("hello"));
    }

    #[tokio::test]
    async fn writes_large_body_without_coalescing() {
        let mut sink: Vec<u8> = Vec::new();
        let big = vec![b'x'; 20 * 1024];
        let mut resp = Response::builder().body(Body::fixed(Bytes::from(big)));
        let p = prepare(&mut resp, &ctx(Method::Get, Version::Http11, true));
        assert_eq!(p.framing, Framing::Length(20 * 1024));
        let head = build_head(&resp, Version::Http11);
        let body = resp.into_body();
        let written = write(&mut sink, body, head, p.framing, false)
            .await
            .unwrap();
        assert_eq!(written, 20 * 1024);
        assert_eq!(sink.len(), written as usize + head_len_of(&sink));
    }

    fn head_len_of(buf: &[u8]) -> usize {
        // 定位头部空行结束位置，验证总长度 = 头部 + 报体
        buf.windows(4)
            .position(|w| w == b"\r\n\r\n")
            .map(|p| p + 4)
            .unwrap()
    }

    #[tokio::test]
    async fn chunked_output_framing() {
        let (tx, body) = Body::channel(4);
        tokio::spawn(async move {
            tx.send(Ok(Bytes::from_static(b"ab"))).await.unwrap();
            tx.send(Ok(Bytes::from_static(b"cde"))).await.unwrap();
        });
        let mut sink: Vec<u8> = Vec::new();
        let n = write(
            &mut sink,
            body,
            b"x\r\n\r\n".to_vec(),
            Framing::Chunked,
            false,
        )
        .await
        .unwrap();
        assert_eq!(n, 5);
        let text = String::from_utf8(sink).unwrap();
        assert!(text.ends_with("2\r\nab\r\n3\r\ncde\r\n0\r\n\r\n"), "{text}");
    }

    /// `Date` 的字节必须与直接格式化当前秒完全一致（RFC 1123、大小写与空格都不能变）。
    #[test]
    fn date_header_bytes_are_the_imf_fixdate_of_now() {
        use crate::util::clock;
        // 秒可能在"读秒 → 补头"之间翻页，重试到整个窗口落在同一秒为止
        let mut settled = false;
        for _ in 0..4 {
            let mut resp = Response::text("x");
            let before = clock::now_secs();
            prepare(&mut resp, &ctx(Method::Get, Version::Http11, true));
            if before != clock::now_secs() {
                continue;
            }
            let got = resp.headers().get(KnownHeader::Date).unwrap();
            assert_eq!(
                got,
                clock::format_http_date(before).as_bytes(),
                "缓存日期与秒数脱节"
            );
            // 长度固定 29 字节：`Sun, 11 Oct 2026 12:34:56 GMT`
            assert_eq!(got.len(), 29);
            settled = true;
            break;
        }
        assert!(settled, "始终落不进同一秒（时钟异常）");
    }

    /// 补 `Date` 不得再占用池化的头部缓冲：早先 `prepare` 把 `take_head_buf()` 的结果
    /// 变成 `Bytes` 交出去，池子每请求被抽干一格，下一个 `build_head` 只能 malloc。
    ///
    /// 用 `#[tokio::test]`（current_thread）而非 `#[test]` + 手建 runtime：
    /// 线程本地池的前后读数必须在**同一个线程**上取，否则比的是两个不同的池。
    #[tokio::test]
    async fn prepare_does_not_drain_the_head_pool() {
        // 先喂饱线程池，否则"池本来就是空的 → 取不到也丢不掉"会让断言空转
        for _ in 0..4 {
            buf::put_head_buf(Vec::with_capacity(256));
        }
        let before = buf::pool_stats().1;
        assert!(before >= 4, "线程池应已被喂饱");

        // 只补头的路径
        for _ in 0..8 {
            let mut resp = Response::text("x");
            prepare(&mut resp, &ctx(Method::Get, Version::Http11, true));
            assert!(resp.headers().contains(KnownHeader::Date));
        }
        assert_eq!(buf::pool_stats().1, before, "prepare 不该动头部池");

        // 完整一次响应（prepare + build_head + write）后池子必须原样回来
        let mut sink: Vec<u8> = Vec::new();
        for _ in 0..8 {
            let mut resp = Response::text("hello");
            let p = prepare(&mut resp, &ctx(Method::Get, Version::Http11, true));
            let head = build_head(&resp, Version::Http11);
            let body = resp.into_body();
            let _ = write(&mut sink, body, head, p.framing, false).await;
        }
        assert_eq!(
            buf::pool_stats().1,
            before,
            "一次完整写出前后，池子格数必须守恒"
        );
    }

    /// 写失败时（`?` 提前离开）头部缓冲仍要归还线程池 —— 超时取消走的是同一个 `Drop`。
    struct ErrSink;

    /// 始终失败的 `AsyncWrite`（模拟对端断开 / 写超时被取消）。
    struct Failing(ErrSink);

    impl AsyncWrite for Failing {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            _: &[u8],
        ) -> std::task::Poll<io::Result<usize>> {
            std::task::Poll::Ready(Err(io::Error::other("对端已断开")))
        }
        fn poll_flush(
            self: Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
        fn poll_shutdown(
            self: Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn write_error_still_returns_head_buf_to_pool() {
        // 喂饱线程池：`build_head` 会取走一格，写出失败后必须原样还回来
        for _ in 0..4 {
            buf::put_head_buf(Vec::with_capacity(256));
        }
        let before = buf::pool_stats().1;
        let mut io = Failing(ErrSink);
        let mut resp = Response::text("hello");
        let p = prepare(&mut resp, &ctx(Method::Get, Version::Http11, true));
        let head = build_head(&resp, Version::Http11);
        assert_eq!(buf::pool_stats().1, before - 1, "build_head 应取走一格");
        let body = resp.into_body();
        let err = write(&mut io, body, head, p.framing, false).await;
        assert!(err.is_err(), "写失败必须向上传播");
        assert_eq!(
            buf::pool_stats().1,
            before,
            "提前离开 write（`?` / 超时取消）也必须归还头部缓冲"
        );
    }
}
