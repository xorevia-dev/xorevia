//! 动态压缩：按 `Accept-Encoding` 协商，对可压缩的固定报体做 brotli / gzip / deflate。
//!
//! 策略取向：
//! - 只压缩"已知完整字节"的动态响应（API JSON、内联 HTML），不为流式响应缓冲整包；
//! - 静态资源优先命中预压缩文件（`.br` / `.gz`），未命中且小于阈值时由静态引擎调用本模块；
//! - 已有 `Content-Encoding`、低于 `min_size`、或压缩后反而变大的报体一律跳过；
//! - 压缩后把强 ETag 降级为弱 ETag（同一资源的不同编码不应互相冒充命中）。
//!
//! 算法通过 Cargo feature 物理裁剪：`gzip` 同时提供 gzip/deflate（共用 flate2），
//! `brotli-algo` 提供 br。协商层与编码层共用 [`Algorithm::is_compiled`] 判定，
//! 因此即使调用方自定义 `preferred`，也不会选出未编译的算法。

use std::io;
use std::sync::Arc;

use bytes::Bytes;

use xorevia_core::context::BoxFuture;
use xorevia_core::error::AppError;
use xorevia_core::http::headers::KnownHeader;
use xorevia_core::http::{Body, IntoResponse, Request, Response};
use xorevia_middleware::{Middleware, Next};

/// 幂等追加 `Vary`：静态引擎已经加过同一个 token 时不重复下发，
/// 避免多个中间件叠加出 `Vary: Accept-Encoding` 的重复头行。
fn note_vary(resp: &mut Response, token: &str) {
    let want = token.to_ascii_lowercase();
    let exists = resp.headers().get_all(KnownHeader::Vary).iter().any(|v| {
        String::from_utf8_lossy(v).split(',').any(|s| {
            let s = s.trim().to_ascii_lowercase();
            s == want || s == "*"
        })
    });
    if !exists {
        resp.headers_mut().append(KnownHeader::Vary, token);
    }
}

/// 支持的压缩算法。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Algorithm {
    Brotli,
    Gzip,
    Deflate,
}

impl Algorithm {
    pub fn as_str(&self) -> &'static str {
        match self {
            Algorithm::Brotli => "br",
            Algorithm::Gzip => "gzip",
            Algorithm::Deflate => "deflate",
        }
    }

    pub fn from_token(token: &str) -> Option<Algorithm> {
        Some(match token.trim().to_ascii_lowercase().as_str() {
            "br" => Algorithm::Brotli,
            "gzip" => Algorithm::Gzip,
            "deflate" => Algorithm::Deflate,
            _ => None?,
        })
    }

    /// 该算法的编码器是否真正编译进了当前依赖图。
    ///
    /// 保留枚举变体是为了公共 API 在各 feature 组合下保持一致；
    /// 协商与编码必须都检查这里，不能把"类型存在"误当成"实现存在"。
    pub const fn is_compiled(self) -> bool {
        match self {
            Algorithm::Gzip | Algorithm::Deflate => cfg!(feature = "gzip"),
            Algorithm::Brotli => cfg!(feature = "brotli-algo"),
        }
    }
}

/// 解析 `Accept-Encoding` 为 `(token, q)` 列表。
fn parse_accept(accept: &str) -> Vec<(String, f32)> {
    let mut out = Vec::new();
    for part in accept.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let mut it = part.split(';');
        let token = it.next().unwrap_or("").trim().to_ascii_lowercase();
        let q = it
            .find_map(|p| {
                p.trim()
                    .strip_prefix("q=")
                    .and_then(|v| v.trim().parse::<f32>().ok())
            })
            .unwrap_or(1.0);
        out.push((token, q));
    }
    out
}

/// 按 q 值降序选择算法；同 q 时按服务端偏好顺序取胜。返回 `None` 表示不压缩（identity）。
pub fn negotiate(accept: &str, preferred: &[Algorithm]) -> Option<Algorithm> {
    if accept.trim().is_empty() {
        // 未发送 `Accept-Encoding`：按 identity 处理。
        // RFC 9110 §12.5.3 允许服务端假定客户端接受任意编码，但实践中
        // 不带该头的多为 curl / 脚本 / 健康探针，它们不会解压，拿到压缩字节只会读到乱码；
        // 与静态引擎的预压缩变体选择（同样要求显式声明）保持一致也更可预测。
        return None;
    }
    let entries = parse_accept(accept);
    if entries.is_empty() {
        return None;
    }
    // 从高 q 到低 q 逐档判定
    let mut qs: Vec<f32> = entries
        .iter()
        .map(|(_, q)| *q)
        .filter(|q| *q > 0.0)
        .collect();
    qs.sort_by(|a, b| b.partial_cmp(a).unwrap_or(std::cmp::Ordering::Equal));
    qs.dedup();
    for q in qs {
        let at_q: Vec<&str> = entries
            .iter()
            .filter(|(_, eq)| (eq - q).abs() < f32::EPSILON)
            .map(|(t, _)| t.as_str())
            .collect();
        // 该档中是否存在受支持算法（或通配）
        for pref in preferred {
            // 自定义 preferred 也不能绕过编译期算法集合。
            if !pref.is_compiled() {
                continue;
            }
            let hit = at_q
                .iter()
                .any(|t| *t == "*" || Algorithm::from_token(t) == Some(*pref));
            if hit {
                return Some(*pref);
            }
        }
        // 该档只允许 identity：不压缩
        if at_q.contains(&"identity") {
            return None;
        }
    }
    None
}

/// 可压缩的内容类型判定。
pub fn is_compressible_content(content_type: &str) -> bool {
    let ct = content_type.to_ascii_lowercase();
    ct.starts_with("text/")
        || ct.contains("json")
        || ct.contains("xml")
        || ct.contains("javascript")
        || ct.contains("ecmascript")
        || ct.contains("svg+xml")
        || ct.contains("wasm")
        || ct.contains("x-font")
        || ct.starts_with("application/xhtml")
}

/// 压缩固定字节。
pub fn compress_bytes(data: &[u8], algo: Algorithm, quality: u32) -> io::Result<Vec<u8>> {
    match algo {
        #[cfg(feature = "gzip")]
        Algorithm::Gzip => {
            use flate2::write::GzEncoder;
            use std::io::Write;
            let mut e = GzEncoder::new(
                Vec::with_capacity(data.len() / 2 + 32),
                flate2::Compression::new(quality.min(9)),
            );
            e.write_all(data)?;
            e.finish()
        }
        #[cfg(feature = "gzip")]
        Algorithm::Deflate => {
            use flate2::write::DeflateEncoder;
            use std::io::Write;
            let mut e = DeflateEncoder::new(
                Vec::with_capacity(data.len() / 2 + 32),
                flate2::Compression::new(quality.min(9)),
            );
            e.write_all(data)?;
            e.finish()
        }
        #[cfg(feature = "brotli-algo")]
        Algorithm::Brotli => {
            use std::io::Write;
            // brotli 写包装器：(输出, 质量, lgwin 窗口指数, 内部写缓冲大小)
            let mut e = brotli::CompressorWriter::new(
                Vec::with_capacity(data.len() / 2 + 32),
                quality.min(11) as usize,
                22,
                8 * 1024,
            );
            e.write_all(data)?;
            e.flush()?;
            Ok(e.into_inner())
        }
        #[cfg(not(feature = "gzip"))]
        Algorithm::Gzip | Algorithm::Deflate => Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!("{} 编码器未编译（启用 gzip feature）", algo.as_str()),
        )),
        #[cfg(not(feature = "brotli-algo"))]
        Algorithm::Brotli => Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "brotli 编码器未编译（启用 brotli-algo feature）",
        )),
    }
}

/// 压缩中间件。
pub struct Compression {
    min_size: usize,
    quality: u32,
    preferred: Vec<Algorithm>,
}

impl Compression {
    /// brotli(6) 优先，其次 gzip(6)。
    #[allow(clippy::new_ret_no_self)] // 保持 builder 统一返回中间件层的既有 API。
    pub fn new<S: Clone + Send + Sync + 'static>() -> Arc<dyn Middleware<S>> {
        Arc::new(Compression::default())
    }

    pub fn gzip_only<S: Clone + Send + Sync + 'static>() -> Arc<dyn Middleware<S>> {
        Arc::new(Compression {
            min_size: 1024,
            quality: 6,
            preferred: vec![Algorithm::Gzip],
        })
    }

    pub fn builder() -> Compression {
        Compression::default()
    }

    pub fn min_size(mut self, bytes: usize) -> Compression {
        self.min_size = bytes;
        self
    }

    pub fn quality(mut self, q: u32) -> Compression {
        self.quality = q;
        self
    }

    pub fn preferred(mut self, order: &[Algorithm]) -> Compression {
        self.preferred = order.to_vec();
        self
    }

    /// 转为已擦除的中间件（链式注册用）。
    pub fn into_layer<S: Clone + Send + Sync + 'static>(self) -> Arc<dyn Middleware<S>> {
        Arc::new(self)
    }

    pub fn algorithms(&self) -> &[Algorithm] {
        &self.preferred
    }

    /// 依据客户端 `Accept-Encoding` 尝试压缩响应报体。
    ///
    /// 返回 `true` 表示报体已被替换。
    pub fn try_compress(
        &self,
        accept_encoding: &str,
        resp: &mut Response,
    ) -> Result<bool, AppError> {
        if resp.headers().contains(KnownHeader::ContentEncoding) {
            return Ok(false);
        }
        let bytes = match resp.body() {
            Body::Fixed(b) => b.clone(),
            _ => return Ok(false),
        };
        if bytes.len() < self.min_size {
            return Ok(false);
        }
        let ct = resp
            .headers()
            .get(KnownHeader::ContentType)
            .map(|v| String::from_utf8_lossy(v).into_owned())
            .unwrap_or_default();
        if !ct.is_empty() && !is_compressible_content(&ct) {
            return Ok(false);
        }
        let Some(algo) = negotiate(accept_encoding, &self.preferred) else {
            note_vary(resp, "Accept-Encoding");
            return Ok(false);
        };
        let compressed = compress_bytes(&bytes, algo, self.quality)
            .map_err(|e| AppError::Internal(format!("压缩失败: {e}")))?;
        if compressed.len() >= bytes.len() {
            // 压缩收益为负（已压缩数据/极小文件）
            note_vary(resp, "Accept-Encoding");
            return Ok(false);
        }
        resp.headers_mut()
            .insert(KnownHeader::ContentEncoding, algo.as_str());
        note_vary(resp, "Accept-Encoding");
        if let Some(etag) = resp.headers().get_bytes(KnownHeader::Etag) {
            let text = String::from_utf8_lossy(&etag).into_owned();
            if !text.starts_with("W/") {
                resp.headers_mut()
                    .insert(KnownHeader::Etag, format!("W/{text}"));
            }
        }
        *resp.body_mut() = Body::Fixed(Bytes::from(compressed));
        Ok(true)
    }
}

impl Default for Compression {
    // 无算法组合下两次 push 都会被 cfg 删除；`vec![]` 无法按特性逐项裁剪，
    // 故保留 `Vec::new()` + 条件 push。
    #[allow(clippy::vec_init_then_push)]
    fn default() -> Compression {
        #[allow(unused_mut)]
        let mut preferred = Vec::new();
        #[cfg(feature = "brotli-algo")]
        preferred.push(Algorithm::Brotli);
        #[cfg(feature = "gzip")]
        preferred.push(Algorithm::Gzip);
        Compression {
            min_size: 1024,
            quality: 6,
            preferred,
        }
    }
}

impl<S> Middleware<S> for Compression
where
    S: Clone + Send + Sync + 'static,
{
    fn handle<'a>(&'a self, mut req: Request, next: Next<'a, S>) -> BoxFuture<'a, Response> {
        // 派发前取出协商信息，避免链路后再借用请求
        let accept = req
            .headers_mut()
            .get(KnownHeader::AcceptEncoding)
            .map(|v| String::from_utf8_lossy(v).into_owned())
            .unwrap_or_default();
        std::boxed::Box::pin(async move {
            let mut resp = next.run(req).await;
            match self.try_compress(&accept, &mut resp) {
                Ok(_) => resp,
                Err(e) => e.into_response(),
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use xorevia_core::http::Method;
    use xorevia_core::http::{HeaderMap, IntoResponse, StatusCode};
    use xorevia_middleware::Endpoint;

    #[derive(Clone)]
    struct St;

    struct JsonEndpoint(usize);
    impl Endpoint<St> for JsonEndpoint {
        fn call<'a>(&'a self, _req: Request, _state: &'a St) -> BoxFuture<'a, Response> {
            let payload = self.0;
            std::boxed::Box::pin(async move {
                Response::builder()
                    .header(KnownHeader::ContentType, "application/json")
                    .body(Body::fixed(vec![b'a'; payload]))
            })
        }
    }

    fn req_with(accept: Option<&str>) -> Request {
        let mut h = HeaderMap::new();
        if let Some(a) = accept {
            h.insert(KnownHeader::AcceptEncoding, a);
        }
        Request::build(Method::Get, "/api/data", h, Body::Empty).unwrap()
    }

    async fn run(c: Compression, accept: Option<&str>, size: usize) -> Response {
        let layer: Arc<dyn Middleware<St>> = Arc::new(c);
        Next::new(&[layer], &St, &JsonEndpoint(size))
            .run(req_with(accept))
            .await
    }

    #[cfg(any(feature = "gzip", feature = "brotli-algo"))]
    #[tokio::test]
    async fn compresses_when_large_and_accepted() {
        let resp = run(Compression::default(), Some("gzip, br"), 4096).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let expected: &[u8] = if cfg!(feature = "brotli-algo") {
            b"br"
        } else {
            b"gzip"
        };
        assert_eq!(
            resp.headers().get(KnownHeader::ContentEncoding),
            Some(expected)
        );
        let len = resp.body().content_length().unwrap();
        assert!(len < 4096, "4096 个 'a' 应显著压缩，实际 {len}");
        assert!(!resp.headers().get_all(KnownHeader::Vary).is_empty());
    }

    #[tokio::test]
    async fn skips_when_below_min_size() {
        let resp = run(Compression::builder().min_size(8192), Some("gzip"), 4096).await;
        assert_eq!(resp.headers().get(KnownHeader::ContentEncoding), None);
        assert_eq!(resp.body().content_length(), Some(4096));
    }

    #[tokio::test]
    async fn identity_request_is_not_compressed() {
        let resp = run(Compression::default(), Some("identity;q=1, *;q=0"), 4096).await;
        assert_eq!(resp.headers().get(KnownHeader::ContentEncoding), None);
        assert_eq!(resp.body().content_length(), Some(4096));
    }

    /// 探针/脚本客户端不发 `Accept-Encoding`：必须原样返回，且仍声明 Vary。
    #[tokio::test]
    async fn absent_accept_encoding_is_not_compressed() {
        let resp = run(Compression::default(), None, 4096).await;
        assert_eq!(resp.headers().get(KnownHeader::ContentEncoding), None);
        assert_eq!(resp.body().content_length(), Some(4096));
        assert!(
            !resp.headers().get_all(KnownHeader::Vary).is_empty(),
            "应声明 Vary: Accept-Encoding，避免中间缓存串味"
        );
    }

    #[cfg(all(feature = "gzip", feature = "brotli-algo"))]
    #[tokio::test]
    async fn q_values_select_algorithm() {
        let resp = run(Compression::default(), Some("gzip;q=0.5, br;q=0.9"), 4096).await;
        assert_eq!(
            resp.headers().get(KnownHeader::ContentEncoding),
            Some(b"br".as_slice())
        );
        let resp2 = run(Compression::default(), Some("gzip;q=0.9, br;q=0.1"), 4096).await;
        assert_eq!(
            resp2.headers().get(KnownHeader::ContentEncoding),
            Some(b"gzip".as_slice())
        );
    }

    #[test]
    fn compressible_content_types() {
        for ct in [
            "text/plain",
            "text/html; charset=utf-8",
            "application/json",
            "application/javascript",
            "image/svg+xml",
            "application/wasm",
        ] {
            assert!(is_compressible_content(ct), "{ct}");
        }
        // woff/woff2 已是压缩容器，不应重复压缩
        for ct in [
            "image/png",
            "image/jpeg",
            "application/zip",
            "font/woff2",
            "font/woff",
        ] {
            assert!(!is_compressible_content(ct), "{ct}");
        }
    }

    #[cfg(feature = "gzip")]
    #[test]
    fn gzip_roundtrip() {
        use flate2::read::GzDecoder;
        use std::io::Read;
        let data = vec![b'x'; 10_000];
        let gz = compress_bytes(&data, Algorithm::Gzip, 6).unwrap();
        assert!(gz.len() < data.len());
        let mut d = GzDecoder::new(&gz[..]);
        let mut back = Vec::new();
        d.read_to_end(&mut back).unwrap();
        assert_eq!(back, data);
    }

    #[cfg(feature = "gzip")]
    #[test]
    fn deflate_roundtrip() {
        use flate2::read::DeflateDecoder;
        use std::io::Read;
        let data = vec![b'y'; 5_000];
        let z = compress_bytes(&data, Algorithm::Deflate, 6).unwrap();
        let mut back = Vec::new();
        DeflateDecoder::new(&z[..]).read_to_end(&mut back).unwrap();
        assert_eq!(back, data);
    }

    #[cfg(feature = "brotli-algo")]
    #[test]
    fn brotli_roundtrip() {
        let data: Vec<u8> = (0..20_000).map(|i| (i % 251) as u8).collect();
        let br = compress_bytes(&data, Algorithm::Brotli, 6).unwrap();
        assert!(br.len() < data.len(), "{} vs {}", br.len(), data.len());
        let mut out = Vec::new();
        brotli::BrotliDecompress(&mut &br[..], &mut out).unwrap();
        assert_eq!(out, data);
    }

    #[test]
    fn already_encoded_response_is_left_alone() {
        let c = Compression::default();
        let mut resp = Response::builder()
            .header(KnownHeader::ContentEncoding, "gzip")
            .header(KnownHeader::ContentType, "application/json")
            .body(Body::fixed(vec![b'a'; 4096]))
            .into_response();
        assert!(!c.try_compress("br", &mut resp).unwrap());
        assert_eq!(
            resp.headers().get(KnownHeader::ContentEncoding),
            Some(b"gzip".as_slice())
        );
    }

    #[test]
    fn etag_becomes_weak_after_compression() {
        let c = Compression::default();
        let mut resp = Response::builder()
            .header(KnownHeader::ContentType, "application/json")
            .header(KnownHeader::Etag, "\"abc\"")
            .body(Body::fixed(vec![b'a'; 4096]))
            .into_response();
        assert!(c.try_compress("gzip", &mut resp).unwrap());
        let etag = resp.headers().get(KnownHeader::Etag).unwrap();
        assert!(
            String::from_utf8_lossy(etag).starts_with("W/"),
            "{}",
            String::from_utf8_lossy(etag)
        );
    }

    #[test]
    fn vary_is_not_duplicated() {
        // 静态引擎已经声明过 `Vary: Accept-Encoding`：压缩层不能再追一条
        let c = Compression::default();
        let mut resp = Response::builder()
            .header(KnownHeader::ContentType, "text/html")
            .header(KnownHeader::Vary, "Accept-Encoding")
            .body(Body::fixed(vec![b'a'; 4096]))
            .into_response();
        assert!(c.try_compress("br", &mut resp).unwrap());
        assert_eq!(
            resp.headers().get_all(KnownHeader::Vary).len(),
            1,
            "重复 Vary 头行会让下游缓存误判"
        );
    }

    #[test]
    fn binary_content_type_not_compressed() {
        let c = Compression::default();
        let data: Vec<u8> = (0..4096u32).map(|i| (i.wrapping_mul(137)) as u8).collect();
        let mut resp = Response::builder()
            .header(KnownHeader::ContentType, "application/octet-stream")
            .body(Body::fixed(data))
            .into_response();
        assert!(!c.try_compress("gzip", &mut resp).unwrap());
        assert_eq!(resp.body().content_length(), Some(4096));
    }

    #[test]
    fn negotiate_cases() {
        assert_eq!(
            negotiate("", &[Algorithm::Gzip]),
            None,
            "未声明 Accept-Encoding 时不压缩：探针/脚本客户端应能直接读原文"
        );
        assert_eq!(
            negotiate("*", &[Algorithm::Brotli, Algorithm::Gzip]),
            Some(Algorithm::Brotli)
        );
        assert_eq!(negotiate("deflate", &[Algorithm::Gzip]), None);
        assert_eq!(negotiate("gzip;q=0", &[Algorithm::Gzip]), None);
        assert_eq!(negotiate("identity", &[Algorithm::Gzip]), None);
        assert_eq!(
            negotiate("BR, gzip", &[Algorithm::Brotli]),
            Some(Algorithm::Brotli),
            "大小写与顺序应被容忍"
        );
    }

    #[test]
    fn algorithm_tokens_roundtrip() {
        for a in [Algorithm::Brotli, Algorithm::Gzip, Algorithm::Deflate] {
            assert_eq!(Algorithm::from_token(a.as_str()), Some(a));
        }
        assert_eq!(Algorithm::from_token("zstd"), None);
    }

    #[tokio::test]
    async fn streaming_body_is_untouched() {
        struct StreamEndpoint;
        impl Endpoint<St> for StreamEndpoint {
            fn call<'a>(&'a self, _req: Request, _state: &'a St) -> BoxFuture<'a, Response> {
                std::boxed::Box::pin(async move {
                    let (_tx, body) = Body::channel(2);
                    Response::builder()
                        .header(KnownHeader::ContentType, "application/json")
                        .body(body)
                })
            }
        }
        let layer: Arc<dyn Middleware<St>> = Arc::new(Compression::default());
        let resp = Next::new(&[layer], &St, &StreamEndpoint)
            .run(req_with(Some("gzip")))
            .await;
        assert_eq!(resp.headers().get(KnownHeader::ContentEncoding), None);
        assert!(resp.body().is_stream());
    }
}
