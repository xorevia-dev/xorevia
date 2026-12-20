//! # xorevia-gunzip — 响应解压（Nginx `ngx_http_gunzip_module` 的等价物）
//!
//! ## 它解决什么问题
//!
//! 上游/静态引擎可能已经给出 `Content-Encoding: gzip` 的表示，而客户端（老浏览器、
//! `curl` 探针、某些 HTTP/1.0 代理）没有声明 `Accept-Encoding: gzip`，拿到的是无法
//! 解码的字节。Nginx 的 `gunzip on` 在**响应侧**解压，让这类客户端也能读。
//!
//! 本组件做同一件事：只有同时满足下面三条才替换报体——
//!
//! 1. 响应带 `Content-Encoding: gzip` / `br` / `deflate`（`x-gzip` 也认）；
//! 2. 客户端**没有**接受该编码（缺头、`gzip;q=0`、只接受另一种都算不接受）；
//! 3. 报体是完整的 `Body::Fixed`（文件/流式不缓冲，见"边界"）。
//!
//! ## 边界（刻意的）
//!
//! - **不缓冲 `Body::File` / `Body::Stream`**：为了解压而把整个文件读进内存，违背静态
//!   引擎"分段流式"的取向；流式响应更无法在未知长度时安全替换。这类响应保持原样。
//! - **解压失败/超过上限时保留原响应并记日志**，绝不返回半截解压结果。`max_output`
//!   默认 8 MiB，只限制"解压后"的大小，防 zip bomb。
//! - 替换后删除 `ETag`（它标识的是压缩表示），并幂等追加 `Vary: Accept-Encoding`，
//!   避免下游缓存把两种表示混为一谈。
//! - 与 nginx `gunzip` 的差异：nginx 只解 gzip；这里同时解 `br` 与 `deflate`（zlib 包装，
//!   兼容裸 deflate）。`compress` 机制既然能产出 br，客户端不接受时就得能还原，
//!   否则等于给老客户端发了一坨二进制。多层编码（`gzip, br`）不处理，保持原样。

#[cfg(any(feature = "gzip", feature = "brotli-algo"))]
use std::io::Read;
use std::sync::Arc;

use xorevia_core::context::BoxFuture;
use xorevia_core::http::headers::KnownHeader;
use xorevia_core::http::{Request, Response};
use xorevia_middleware::{Middleware, Next};

/// 解压后的默认上限：8 MiB。
pub const DEFAULT_MAX_OUTPUT: usize = 8 * 1024 * 1024;

/// 响应解压中间件。
pub struct Gunzip {
    max_output: usize,
}

impl Default for Gunzip {
    fn default() -> Self {
        Gunzip::new()
    }
}

impl Gunzip {
    pub fn new() -> Gunzip {
        Gunzip {
            max_output: DEFAULT_MAX_OUTPUT,
        }
    }

    /// 解压后允许的最大字节数；超过则保留原响应（不截断、不猜）。
    pub fn max_output(mut self, bytes: usize) -> Gunzip {
        self.max_output = bytes.max(1);
        self
    }

    pub fn layer<S: Clone + Send + Sync + 'static>(self) -> Arc<dyn Middleware<S>> {
        Arc::new(self)
    }
}

impl<S: Clone + Send + Sync + 'static> Middleware<S> for Gunzip {
    fn handle<'a>(&'a self, req: Request, next: Next<'a, S>) -> BoxFuture<'a, Response> {
        let accept = req
            .headers()
            .get(KnownHeader::AcceptEncoding)
            .map(<[u8]>::to_vec);
        let max = self.max_output;
        std::boxed::Box::pin(async move {
            let mut resp = next.run(req).await;
            let Some(encoding) = response_encoding(&resp) else {
                return resp;
            };
            if accepts(accept.as_deref(), encoding) {
                return resp;
            }
            let Some(raw) = resp.body().as_bytes() else {
                // 文件/流式：不为了解压把整包读进内存
                return resp;
            };
            let raw = raw.to_vec();
            let decoded = match decode(&raw, encoding, max) {
                Ok(bytes) => bytes,
                Err(e) => {
                    xorevia_telemetry_log(&e);
                    return resp;
                }
            };
            note_vary(&mut resp, "Accept-Encoding");
            resp.headers_mut().remove(KnownHeader::ContentEncoding);
            // ETag 标识的是压缩表示，替换报体后它不再成立
            resp.headers_mut().remove(KnownHeader::Etag);
            *resp.body_mut() = xorevia_core::http::Body::fixed(decoded);
            resp
        })
    }
}

/// 客户端是否接受某种编码。
///
/// 按 RFC 9110 的 qvalue 语义：具体编码的条目优先于 `*`；`q=0` 表示明确拒绝。
/// 缺头 / 无法解析 → 不接受（与 nginx 的 `gunzip` 判定一致：宁可不换表示，
/// 也不把压缩字节塞给读不懂的客户端）。
fn accepts(raw: Option<&[u8]>, coding: &str) -> bool {
    let Some(raw) = raw else {
        return false;
    };
    let Ok(s) = std::str::from_utf8(raw) else {
        return false;
    };
    let mut star: Option<f32> = None;
    let mut exact: Option<f32> = None;
    for part in s.split(',') {
        let mut it = part.split(';');
        let name = it.next().unwrap_or("").trim().to_ascii_lowercase();
        let q = it
            .find_map(|p| p.trim().strip_prefix("q="))
            .and_then(|q| q.trim().parse::<f32>().ok())
            .unwrap_or(1.0);
        if name == "*" {
            star = Some(q);
        } else if name == coding
            || (coding == "gzip" && name == "x-gzip")
            || (coding == "x-gzip" && name == "gzip")
        {
            exact = Some(q);
        }
    }
    exact.or(star).is_some_and(|q| q > 0.0)
}

/// 响应的内容编码（只认本组件能还原的单层编码；多层/未知一律返回 `None`）。
fn response_encoding(resp: &Response) -> Option<&'static str> {
    #[cfg(any(feature = "gzip", feature = "brotli-algo"))]
    let value = resp.headers().get(KnownHeader::ContentEncoding)?;
    #[cfg(any(feature = "gzip", feature = "brotli-algo"))]
    let value = std::str::from_utf8(value).ok()?.trim();
    #[cfg(feature = "gzip")]
    if value.eq_ignore_ascii_case("gzip") || value.eq_ignore_ascii_case("x-gzip") {
        return Some("gzip");
    }
    #[cfg(feature = "brotli-algo")]
    if value.eq_ignore_ascii_case("br") {
        return Some("br");
    }
    #[cfg(feature = "gzip")]
    if value.eq_ignore_ascii_case("deflate") {
        return Some("deflate");
    }
    {
        None
    }
}

/// 按编码解压；输出超过 `max` 或数据损坏都算失败（调用方保留原响应）。
#[cfg(any(feature = "gzip", feature = "brotli-algo"))]
fn decode(raw: &[u8], encoding: &str, max: usize) -> Result<Vec<u8>, String> {
    let limit = max as u64 + 1;
    let mut out = Vec::new();
    match encoding {
        #[cfg(feature = "gzip")]
        "gzip" => {
            flate2::read::GzDecoder::new(raw)
                .take(limit)
                .read_to_end(&mut out)
                .map_err(|e| format!("gzip 解压失败: {e}"))?;
        }
        #[cfg(feature = "brotli-algo")]
        "br" => {
            brotli::Decompressor::new(raw, 4096)
                .take(limit)
                .read_to_end(&mut out)
                .map_err(|e| format!("brotli 解压失败: {e}"))?;
        }
        #[cfg(feature = "gzip")]
        "deflate" => {
            // 规范允许 zlib 包装；现实里也有服务器直接发裸 deflate，两种都试
            match flate2::read::ZlibDecoder::new(raw)
                .take(limit)
                .read_to_end(&mut out)
            {
                Ok(_) => {}
                Err(zlib_err) => {
                    out.clear();
                    flate2::read::DeflateDecoder::new(raw)
                        .take(limit)
                        .read_to_end(&mut out)
                        .map_err(|raw_err| {
                            format!("deflate 解压失败: zlib={zlib_err}, raw={raw_err}")
                        })?;
                }
            }
        }
        other => return Err(format!("未支持的内容编码: {other}")),
    }
    if out.len() > max {
        return Err(format!("{encoding} 解压后超过 {max} 字节上限"));
    }
    Ok(out)
}

/// 两个算法 feature 都关闭时，组件没有可解码的表示；保留原响应由上层
/// `response_encoding` 提前返回，这里的错误只作为防御性兜底。
#[cfg(not(any(feature = "gzip", feature = "brotli-algo")))]
fn decode(_raw: &[u8], encoding: &str, _max: usize) -> Result<Vec<u8>, String> {
    Err(format!("未支持的内容编码: {encoding}"))
}

fn note_vary(resp: &mut Response, token: &str) {
    let exists = resp.headers().get_all(KnownHeader::Vary).iter().any(|v| {
        std::str::from_utf8(v).ok().is_some_and(|line| {
            line.split(',')
                .any(|t| t.trim().eq_ignore_ascii_case(token))
        })
    });
    if !exists {
        resp.headers_mut().append(KnownHeader::Vary, token);
    }
}

fn xorevia_telemetry_log(msg: &str) {
    xorevia_telemetry::log(xorevia_telemetry::Level::Warn, "gunzip", msg);
}

#[cfg(all(test, any(feature = "gzip", feature = "brotli-algo")))]
mod tests {
    use super::*;
    use xorevia_core::http::headers::KnownHeader;
    use xorevia_core::http::{Body, HeaderMap, Method, StatusCode};
    use xorevia_middleware::Endpoint;
    #[cfg(any(feature = "gzip", feature = "brotli-algo"))]
    use std::io::Write;

    #[derive(Clone)]
    struct St;

    struct Fixed(Response);

    impl Endpoint<St> for Fixed {
        fn call<'a>(&'a self, _req: Request, _state: &'a St) -> BoxFuture<'a, Response> {
            let mut resp = Response::builder().status(self.0.status()).finish();
            *resp.headers_mut() = self.0.headers().clone();
            let body = self.0.body().as_bytes().unwrap_or(&[]).to_vec();
            *resp.body_mut() = Body::fixed(body);
            std::boxed::Box::pin(async move { resp })
        }
    }

    #[cfg(feature = "gzip")]
    fn gzip(data: &[u8]) -> Vec<u8> {
        let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::new(6));
        e.write_all(data).unwrap();
        e.finish().unwrap()
    }

    #[cfg(feature = "gzip")]
    async fn run(layer: Gunzip, accept: Option<&str>, body: Vec<u8>) -> Response {
        run_encoded(layer, "gzip", accept, body).await
    }

    async fn run_encoded(
        layer: Gunzip,
        encoding: &str,
        accept: Option<&str>,
        body: Vec<u8>,
    ) -> Response {
        let layers: Vec<Arc<dyn Middleware<St>>> = vec![Arc::new(layer)];
        let mut headers = HeaderMap::new();
        headers.insert(KnownHeader::ContentEncoding, encoding);
        headers.insert(KnownHeader::ContentType, "text/plain");
        headers.insert(KnownHeader::Etag, "\"abc\"");
        let mut resp = Response::builder().status(StatusCode::OK).finish();
        *resp.body_mut() = Body::fixed(body);
        *resp.headers_mut() = headers;
        let mut req = Request::build(Method::Get, "/", HeaderMap::new(), Body::Empty).unwrap();
        if let Some(a) = accept {
            req.headers_mut().insert(KnownHeader::AcceptEncoding, a);
        }
        Next::new(&layers, &St, &Fixed(resp)).run(req).await
    }

    #[cfg(feature = "gzip")]
    #[tokio::test]
    async fn decompresses_when_client_did_not_accept_gzip() {
        let plain = b"hello gunzip".to_vec();
        let resp = run(Gunzip::new(), None, gzip(&plain)).await;
        assert_eq!(resp.body().as_bytes(), Some(plain.as_slice()));
        assert!(resp.headers().get(KnownHeader::ContentEncoding).is_none());
        assert!(resp.headers().get(KnownHeader::Etag).is_none());
        assert_eq!(
            resp.headers().get(KnownHeader::Vary),
            Some(b"Accept-Encoding".as_slice())
        );
    }

    #[cfg(feature = "gzip")]
    #[tokio::test]
    async fn leaves_gzip_when_client_accepts_it() {
        let body = gzip(b"hi");
        let resp = run(Gunzip::new(), Some("gzip, br"), body.clone()).await;
        assert_eq!(resp.body().as_bytes(), Some(body.as_slice()));
        assert!(resp.headers().get(KnownHeader::ContentEncoding).is_some());
        assert!(resp.headers().get(KnownHeader::Etag).is_some());
    }

    #[cfg(feature = "gzip")]
    #[tokio::test]
    async fn q_zero_means_not_accepted() {
        let plain = b"q0".to_vec();
        let resp = run(Gunzip::new(), Some("gzip;q=0, br"), gzip(&plain)).await;
        assert_eq!(resp.body().as_bytes(), Some(plain.as_slice()));
    }

    #[cfg(feature = "gzip")]
    #[tokio::test]
    async fn corrupt_gzip_is_left_untouched() {
        let body = b"not gzip".to_vec();
        let resp = run(Gunzip::new(), None, body.clone()).await;
        assert_eq!(resp.body().as_bytes(), Some(body.as_slice()));
        assert!(resp.headers().get(KnownHeader::ContentEncoding).is_some());
    }

    #[cfg(feature = "gzip")]
    #[tokio::test]
    async fn output_limit_keeps_original() {
        let plain = vec![b'x'; 1024];
        let body = gzip(&plain);
        let resp = run(Gunzip::new().max_output(16), None, body.clone()).await;
        assert_eq!(resp.body().as_bytes(), Some(body.as_slice()));
        assert!(resp.headers().get(KnownHeader::ContentEncoding).is_some());
    }

    #[cfg(feature = "brotli-algo")]
    fn brotli_bytes(data: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        {
            let mut w = brotli::CompressorWriter::new(&mut out, 4096, 5, 22);
            w.write_all(data).unwrap();
        }
        out
    }

    #[cfg(feature = "gzip")]
    fn zlib_bytes(data: &[u8]) -> Vec<u8> {
        let mut e = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::new(6));
        e.write_all(data).unwrap();
        e.finish().unwrap()
    }

    #[cfg(feature = "brotli-algo")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn brotli_is_decoded_when_client_lacks_br() {
        let plain = b"brotli payload for an old client".to_vec();
        let resp = run_encoded(Gunzip::new(), "br", None, brotli_bytes(&plain)).await;
        assert_eq!(resp.body().as_bytes().unwrap(), &plain[..]);
        assert!(resp.headers().get(KnownHeader::ContentEncoding).is_none());
        assert!(
            resp.headers().get(KnownHeader::Etag).is_none(),
            "旧 ETag 不再成立"
        );

        // 客户端声明接受 br → 保持压缩表示
        let kept = run_encoded(Gunzip::new(), "br", Some("br"), brotli_bytes(&plain)).await;
        assert_eq!(
            kept.headers()
                .get(KnownHeader::ContentEncoding)
                .map(|v| v.to_vec()),
            Some(b"br".to_vec())
        );
        assert_ne!(kept.body().as_bytes().unwrap(), &plain[..]);
    }

    #[cfg(all(feature = "gzip", not(feature = "brotli-algo")))]
    #[tokio::test]
    async fn br_is_untouched_when_brotli_decoder_is_not_compiled_in() {
        let body = b"already encoded br bytes".to_vec();
        let resp = run_encoded(Gunzip::new(), "br", None, body.clone()).await;
        assert_eq!(resp.body().as_bytes(), Some(body.as_slice()));
        assert_eq!(
            resp.headers().get(KnownHeader::ContentEncoding),
            Some(b"br".as_slice())
        );
        assert!(resp.headers().get(KnownHeader::Etag).is_some());
    }

    #[cfg(feature = "gzip")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn deflate_is_decoded_when_client_lacks_it() {
        let plain = b"zlib payload".to_vec();
        // 客户端只接受 gzip：deflate 表示必须还原
        let resp = run_encoded(Gunzip::new(), "deflate", Some("gzip"), zlib_bytes(&plain)).await;
        assert_eq!(resp.body().as_bytes().unwrap(), &plain[..]);
        assert!(resp.headers().get(KnownHeader::ContentEncoding).is_none());

        let kept = run_encoded(
            Gunzip::new(),
            "deflate",
            Some("deflate"),
            zlib_bytes(&plain),
        )
        .await;
        assert!(kept.headers().get(KnownHeader::ContentEncoding).is_some());
    }

    #[test]
    fn accept_encoding_parser_handles_wildcards_and_qvalues() {
        assert!(accepts(Some(b"br, gzip;q=0.5"), "gzip"));
        assert!(accepts(Some(b"*"), "gzip"));
        assert!(!accepts(Some(b"gzip;q=0"), "gzip"));
        assert!(!accepts(Some(b"br"), "gzip"));
        assert!(!accepts(None, "gzip"));
        // 具体条目优先于 `*`
        assert!(!accepts(Some(b"*;q=1, gzip;q=0"), "gzip"));
        assert!(accepts(Some(b"*;q=0, br"), "br"));
        // x-gzip 与 gzip 互认
        assert!(accepts(Some(b"x-gzip"), "gzip"));
    }
}
