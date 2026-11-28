//! # xorevia-image-filter — 响应图片变换（Nginx `image_filter` 的等价物）
//!
//! 对响应里已经缓冲成定长字节的图片做缩放 / 居中裁剪 / 旋转 / 百分比缩放，
//! 变换后重新编码回字节并回写。它是纯组件层：不读配置、不碰第三方 HTTP 栈，
//! 图像编解码只依赖 `image` crate，全 crate 零 `unsafe`。
//!
//! ## 处理范围
//!
//! - 只处理 `Body::Fixed` 且 `Content-Type` 声明为
//!   `image/png` / `image/jpeg` / `image/gif` / `image/webp` 的响应；
//!   文件 / 流式报体不为一次变换整包缓冲，非图片响应一律**原样透传**。
//! - **按声明格式解码，不做格式嗅探**：声明 png 却给 jpeg 字节视为非法图片。
//!   这样输出格式恒等于输入格式，`Content-Type` 无需改动，`jpeg_quality`
//!   也才谈得上"只对 JPEG 编码生效"——若统一编码成 JPEG，质量参数就会污染所有格式。
//! - `buffer_limit`（默认 1 MiB）先于解码拦截：超限不把大输入喂给解码器，直接 415；
//!   解码失败、编码失败同口径返回 415（都无法产出合法表示）。
//!
//! ## 头部改写
//!
//! - 报体字节变了，`Content-Length` 必须按新长度重写；
//! - `ETag` 与 `Last-Modified` 必须删除：
//!   它们标识的是旧字节，留着会让客户端 / CDN 命中假的 304；
//! - `Vary` **完全不动**：变换由响应体与固定操作链决定，不随任何请求头做协商，
//!   既没有新增 token 的依据，也不该叠加出重复头行，因此天然满足"不重复添加"。
//!
//! ## 装配顺序
//!
//! 链上若同时有压缩层，本中间件必须位于压缩层**内侧**（先于压缩执行）：
//! 否则看到的是 gzip/br 之后的字节，会被当成"解码失败"误报 415。
//! 这与 `xorevia-sub-filter` 的"压缩在外层"口径一致。

use std::sync::Arc;

use bytes::Bytes;
use image::imageops::FilterType;
use image::{DynamicImage, ImageFormat, ImageResult};
use xorevia_core::context::BoxFuture;
use xorevia_core::http::headers::KnownHeader;
use xorevia_core::http::{Body, Request, Response, StatusCode};
use xorevia_middleware::{Middleware, Next};

/// 默认缓冲上限：1 MiB。图片必须整包解码，先设上限避免大响应把内存打满。
pub const DEFAULT_BUFFER_LIMIT: usize = 1024 * 1024;

/// 解码期单边像素上限：图像头里声明的宽/高超过它直接按 415 拒绝。
/// `buffer_limit` 量的是**压缩后**字节，挡不住解压放大（1 MiB 的 PNG
/// 可以声明万亿像素），这条才是真正的内存封顶。
pub const MAX_IMAGE_DIMENSION: u32 = 16384;

/// 解码位图的内存上限（RGBA 4 字节/像素）：约 6.5 万 × 1 千像素的量级。
/// 合法的照片级输入（24MP ≈ 96 MiB RGBA）仍然放行。
pub const MAX_DECODE_ALLOC: usize = 256 * 1024 * 1024;

/// 默认 JPEG 质量，与 `image` crate 的 `JpegEncoder::new` 取值（75）保持一致。
pub const DEFAULT_JPEG_QUALITY: u8 = 75;

// 固定一个高质量重采样滤镜：操作链里可能多次改尺寸，统一滤镜避免各步算法不一致。
const FILTER: FilterType = FilterType::Lanczos3;

/// 一条图像变换操作，按加入顺序依次作用。
#[derive(Clone, Debug)]
pub enum Op {
    /// 等比适配到 `w × h` 框内（保持宽高比、不裁切，对应 `image::resize`）。
    Resize {
        /// 目标框宽度（像素）。
        w: u32,
        /// 目标框高度（像素）。
        h: u32,
    },
    /// 以图像中心为原点裁出 `w × h` 区域。
    Crop {
        /// 裁剪宽度（像素）。
        w: u32,
        /// 裁剪高度（像素）。
        h: u32,
    },
    /// 旋转 90 / 180 / 270 度。
    Rotate(Rotation),
    /// 按百分比等比缩放（100 = 原尺寸，200 = 放大一倍）。
    Scale {
        /// 缩放百分比。
        pct: u32,
    },
}

/// 支持的旋转角度。用枚举而非裸整数，使非法角度在类型层面就不存在。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rotation {
    /// 顺时针 90°（对应 `image` 的 `rotate90`）。
    Deg90,
    /// 180°。
    Deg180,
    /// 顺时针 270°（对应 `image` 的 `rotate270`）。
    Deg270,
}

impl Rotation {
    /// 把配置里的角度数字转成枚举；90/180/270 之外返回 `None`，
    /// 由配置装配层据此在启动期报错，而不是静默忽略（沿用本仓"不造假开关"口径）。
    pub fn from_degrees(deg: u16) -> Option<Rotation> {
        match deg {
            90 => Some(Rotation::Deg90),
            180 => Some(Rotation::Deg180),
            270 => Some(Rotation::Deg270),
            _ => None,
        }
    }
}

/// 响应图片变换中间件。
///
/// 通过 `ImageFilter::new` 起链，用 `resize` / `crop` / `rotate` / `scale` 追加操作，
/// 最后 `ImageFilter::into_layer` 收尾成可注册的 `Arc<dyn Middleware<S>>`。
#[derive(Clone, Debug)]
pub struct ImageFilter {
    ops: Vec<Op>,
    buffer_limit: usize,
    jpeg_quality: u8,
}

impl Default for ImageFilter {
    fn default() -> Self {
        ImageFilter::new()
    }
}

impl ImageFilter {
    /// 创建一个空操作链的过滤器，采用默认缓冲上限与默认 JPEG 质量。
    pub fn new() -> Self {
        ImageFilter {
            ops: Vec::new(),
            buffer_limit: DEFAULT_BUFFER_LIMIT,
            jpeg_quality: DEFAULT_JPEG_QUALITY,
        }
    }

    /// `image_filter_buffer`：允许解码的图片字节上限（默认 1 MiB），超限返回 415。
    pub fn buffer_limit(mut self, limit: usize) -> Self {
        self.buffer_limit = limit;
        self
    }

    /// `image_filter_jpeg_quality`：JPEG 编码质量，仅对 JPEG 响应生效。
    ///
    /// `image` 的有效区间是 `1..=100`，越界值夹到边界，避免编码器内部量化表异常。
    pub fn jpeg_quality(mut self, quality: u8) -> Self {
        self.jpeg_quality = quality.clamp(1, 100);
        self
    }

    /// 向操作链追加一条 `Op`（供配置装配层直接投喂解析出的操作序列）。
    pub fn with_op(mut self, op: Op) -> Self {
        self.ops.push(op);
        self
    }

    /// 追加一次等比适配缩放：结果能放进 `w × h` 框内且保持宽高比。
    pub fn resize(self, w: u32, h: u32) -> Self {
        self.with_op(Op::Resize { w, h })
    }

    /// 追加一次居中裁剪：裁出 `w × h` 区域。
    pub fn crop(self, w: u32, h: u32) -> Self {
        self.with_op(Op::Crop { w, h })
    }

    /// 追加一次旋转。
    pub fn rotate(self, r: Rotation) -> Self {
        self.with_op(Op::Rotate(r))
    }

    /// 追加一次按百分比的等比缩放。
    pub fn scale(self, pct: u32) -> Self {
        self.with_op(Op::Scale { pct })
    }

    /// 收尾：把过滤器转成可注册进中间件链的擦除类型。
    pub fn into_layer<S: Clone + Send + Sync + 'static>(self) -> Arc<dyn Middleware<S>> {
        Arc::new(self)
    }

    /// 依次把操作链作用到图像上。
    fn apply(&self, mut img: DynamicImage) -> DynamicImage {
        for op in &self.ops {
            img = match op {
                // 0 尺寸会让采样器 / 编码器异常，夹到至少 1px 属于防御性处理。
                Op::Resize { w, h } => img.resize((*w).max(1), (*h).max(1), FILTER),
                // 居中裁剪；目标大于原图时退化为原图尺寸，避免 crop 越界。
                Op::Crop { w, h } => {
                    let cw = (*w).min(img.width()).max(1);
                    let ch = (*h).min(img.height()).max(1);
                    let x = (img.width() - cw) / 2;
                    let y = (img.height() - ch) / 2;
                    img.crop_imm(x, y, cw, ch)
                }
                Op::Rotate(r) => match *r {
                    Rotation::Deg90 => img.rotate90(),
                    Rotation::Deg180 => img.rotate180(),
                    Rotation::Deg270 => img.rotate270(),
                },
                // 用 u64 中间量防 width*pct 溢出，再夹到合法像素范围。
                Op::Scale { pct } => {
                    let nw = scale_dim(img.width(), *pct);
                    let nh = scale_dim(img.height(), *pct);
                    img.resize_exact(nw, nh, FILTER)
                }
            };
        }
        img
    }
}

impl<S: Clone + Send + Sync + 'static> Middleware<S> for ImageFilter {
    fn handle<'a>(&'a self, req: Request, next: Next<'a, S>) -> BoxFuture<'a, Response> {
        // 与 xorevia-sub-filter 同形：克隆配置进 future，避免把 &self 的生命周期拖进异步块。
        let this = self.clone();
        std::boxed::Box::pin(async move {
            let mut resp = next.run(req).await;

            // 只处理定长字节报体；File/Stream/Empty 原样透传，不为变换整包缓冲。
            // 用 Bytes::clone 取零拷贝的引用计数副本，随后便可自由改写 resp。
            let bytes: Bytes = match resp.body() {
                Body::Fixed(b) => Bytes::clone(b),
                _ => return resp,
            };

            // Content-Type 必须是四种声明格式之一；其余（含非图片）原样透传。
            let Some(format) = resp
                .headers()
                .get(KnownHeader::ContentType)
                .and_then(format_of)
            else {
                return resp;
            };

            // 先拦长度再解码，避免把超大输入喂给解码器。
            if bytes.len() > this.buffer_limit {
                return unsupported_media_type();
            }

            // 按声明格式解码，不做格式嗅探；失败即 415。解码上限必须**显式**收紧：
            // 压缩字节很小不代表声明的像素量小（DEFLATE 压缩比 500:1+），
            // 1 MiB 的 PNG 可以声明万亿像素——解码与变换的峰值内存不能依赖
            // image crate 的默认值
            let img = {
                let mut reader = image::ImageReader::new(std::io::Cursor::new(&bytes));
                reader.set_format(format);
                // Limits 是 non_exhaustive：default 之后逐字段覆盖
                let mut limits = image::Limits::default();
                limits.max_image_width = Some(MAX_IMAGE_DIMENSION);
                limits.max_image_height = Some(MAX_IMAGE_DIMENSION);
                limits.max_alloc = Some(MAX_DECODE_ALLOC as u64);
                reader.limits(limits);
                match reader.decode() {
                    Ok(img) => img,
                    // 超限与坏数据同口径：都产出不了合法表示，415
                    Err(_) => return unsupported_media_type(),
                }
            };
            let img = this.apply(img);
            let encoded = match encode(&img, format, this.jpeg_quality) {
                Ok(v) => v,
                // 编码失败同样无法产出合法表示，与解码失败同口径返回 415。
                Err(_) => return unsupported_media_type(),
            };
            let len = encoded.len() as u64;

            // 报体字节已变：重写长度，删除会引发假 304 的校验头。
            *resp.body_mut() = Body::fixed(Bytes::from(encoded));
            let headers = resp.headers_mut();
            headers.insert(KnownHeader::ContentLength, len);
            headers.remove_all(KnownHeader::Etag);
            headers.remove_all(KnownHeader::LastModified);
            // 不碰 Vary：见模块文档，没有新增 token 的依据，原样保留即不会重复添加。
            resp
        })
    }
}

/// 从 `Content-Type` 解析出图像格式；去掉可能存在的 `; charset=...` 参数并大小写归一。
fn format_of(ct: &[u8]) -> Option<ImageFormat> {
    let mime = std::str::from_utf8(ct)
        .ok()?
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    match mime.as_str() {
        "image/png" => Some(ImageFormat::Png),
        "image/jpeg" => Some(ImageFormat::Jpeg),
        "image/gif" => Some(ImageFormat::Gif),
        "image/webp" => Some(ImageFormat::WebP),
        _ => None,
    }
}

/// 把图像编码回原格式：JPEG 用带 `jpeg_quality` 的编码器，其余走 `image` 默认编码器。
fn encode(img: &DynamicImage, format: ImageFormat, jpeg_quality: u8) -> ImageResult<Vec<u8>> {
    let mut cursor = std::io::Cursor::new(Vec::new());
    if format == ImageFormat::Jpeg {
        // write_with_encoder 会自动做颜色转换（如 RGBA→RGB），无需手动预处理。
        let encoder = image::codecs::jpeg::JpegEncoder::new_with_quality(&mut cursor, jpeg_quality);
        img.write_with_encoder(encoder)?;
    } else {
        img.write_to(&mut cursor, format)?;
    }
    Ok(cursor.into_inner())
}

/// 415：超限 / 解码失败 / 编码失败统一口径。
fn unsupported_media_type() -> Response {
    Response::with_status(StatusCode::UNSUPPORTED_MEDIA_TYPE).finish()
}

/// 按百分比缩放单边尺寸：至少 1px，且不超过 u32 像素上限。
fn scale_dim(dim: u32, pct: u32) -> u32 {
    let v = (u64::from(dim) * u64::from(pct)) / 100;
    v.clamp(1, u64::from(u32::MAX)) as u32
}

#[cfg(test)]
mod tests {
    use super::*;
    use xorevia_core::http::{HeaderMap, Method};
    use xorevia_middleware::Endpoint;

    #[derive(Clone)]
    struct St;

    /// 可配置的最小 endpoint：Response 不可 Clone，故每次调用按字段重建。
    struct Fixed {
        ct: &'static str,
        body: Vec<u8>,
        etag: Option<&'static str>,
        last_modified: Option<&'static str>,
        vary: Option<&'static str>,
        content_length: Option<u64>,
    }

    impl Fixed {
        fn new(ct: &'static str, body: Vec<u8>) -> Fixed {
            Fixed {
                ct,
                body,
                etag: None,
                last_modified: None,
                vary: None,
                content_length: None,
            }
        }
    }

    impl Endpoint<St> for Fixed {
        fn call<'a>(&'a self, _req: Request, _state: &'a St) -> BoxFuture<'a, Response> {
            let mut b = Response::builder().status(StatusCode::OK);
            b = b.header(KnownHeader::ContentType, self.ct);
            if let Some(e) = self.etag {
                b = b.header(KnownHeader::Etag, e);
            }
            if let Some(l) = self.last_modified {
                b = b.header(KnownHeader::LastModified, l);
            }
            if let Some(v) = self.vary {
                b = b.header(KnownHeader::Vary, v);
            }
            if let Some(n) = self.content_length {
                b = b.header(KnownHeader::ContentLength, n);
            }
            let resp = b.body(Body::fixed(self.body.clone()));
            std::boxed::Box::pin(async move { resp })
        }
    }

    async fn run(layer: ImageFilter, ep: Fixed) -> Response {
        let layers: Vec<Arc<dyn Middleware<St>>> = vec![layer.into_layer::<St>()];
        Next::new(&layers, &St, &ep)
            .run(Request::build(Method::Get, "/", HeaderMap::new(), Body::Empty).unwrap())
            .await
    }

    /// 用 image 编码生成合法 PNG（比手写字节更可靠，且尺寸已知）。
    fn png(w: u32, h: u32) -> Vec<u8> {
        let img = DynamicImage::new_rgb8(w, h);
        let mut buf = Vec::new();
        img.write_to(&mut std::io::Cursor::new(&mut buf), ImageFormat::Png)
            .unwrap();
        buf
    }

    fn decode_png(body: &[u8]) -> DynamicImage {
        image::load_from_memory_with_format(body, ImageFormat::Png).unwrap()
    }

    fn crc32(data: &[u8]) -> u32 {
        let mut table = [0u32; 256];
        for (i, e) in table.iter_mut().enumerate() {
            let mut c = i as u32;
            for _ in 0..8 {
                c = if c & 1 != 0 { 0xEDB8_8320 ^ (c >> 1) } else { c >> 1 };
            }
            *e = c;
        }
        let mut c = 0xFFFF_FFFFu32;
        for &b in data {
            c = table[((c ^ b as u32) & 0xFF) as usize] ^ (c >> 8);
        }
        c ^ 0xFFFF_FFFF
    }

    /// 声明 20000×20000 的最小 PNG（签名 + IHDR + IEND，几百字节）：
    /// 压缩字节远小于 buffer_limit，解码上限（单边 16384 px）必须把拒绝
    /// 挡在像素缓冲分配**之前**——否则单请求即可撬动 GB 级内存
    fn huge_declared_png() -> Vec<u8> {
        let mut ihdr = Vec::new();
        ihdr.extend_from_slice(&20000u32.to_be_bytes());
        ihdr.extend_from_slice(&20000u32.to_be_bytes());
        ihdr.extend_from_slice(&[8, 2, 0, 0, 0]); // bit depth 8, color type truecolor
        let mut out = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
        for (kind, data) in [("IHDR", ihdr.as_slice()), ("IEND", &[][..])] {
            out.extend_from_slice(&(data.len() as u32).to_be_bytes());
            out.extend_from_slice(kind.as_bytes());
            out.extend_from_slice(data);
            let mut crc_input = Vec::new();
            crc_input.extend_from_slice(kind.as_bytes());
            crc_input.extend_from_slice(data);
            out.extend_from_slice(&crc32(&crc_input).to_be_bytes());
        }
        out
    }

    #[tokio::test]
    async fn oversized_declared_dimensions_are_415_not_a_decode_bomb() {
        let ep = Fixed::new("image/png", huge_declared_png());
        let resp = run(ImageFilter::new().resize(10, 10), ep).await;
        assert_eq!(
            resp.status(),
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "超限声明必须 415（解码上限挡在分配之前）"
        );
    }

    #[tokio::test]
    async fn resize_produces_scaled_png_and_fixes_headers() {
        let mut ep = Fixed::new("image/png", png(20, 10));
        ep.etag = Some("\"v1\"");
        ep.last_modified = Some("Wed, 21 Oct 2015 07:28:00 GMT");
        ep.vary = Some("Accept-Encoding");
        ep.content_length = Some(999_999); // 故意写错，验证被改写

        let resp = run(ImageFilter::new().resize(10, 10), ep).await;
        assert_eq!(resp.status(), StatusCode::OK);

        // 20x10 等比适配进 10x10 框 → 10x5，且字节仍是可解码 PNG。
        let body = resp.body().as_bytes().unwrap();
        let decoded = decode_png(body);
        assert_eq!((decoded.width(), decoded.height()), (10, 5));

        assert_eq!(resp.headers().content_length(), Some(body.len() as u64));
        assert!(resp.headers().get(KnownHeader::Etag).is_none());
        assert!(resp.headers().get(KnownHeader::LastModified).is_none());
        let vary = resp.headers().get_all(KnownHeader::Vary);
        assert_eq!(vary.len(), 1, "Vary 不得重复添加");
        assert_eq!(vary[0], b"Accept-Encoding".as_slice());
    }

    #[tokio::test]
    async fn over_buffer_limit_returns_415() {
        let ep = Fixed::new("image/png", png(20, 10));
        let resp = run(ImageFilter::new().resize(5, 5).buffer_limit(8), ep).await;
        assert_eq!(resp.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }

    #[tokio::test]
    async fn invalid_image_bytes_return_415() {
        let ep = Fixed::new("image/png", b"not a png at all".to_vec());
        let resp = run(ImageFilter::new().resize(5, 5), ep).await;
        assert_eq!(resp.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }

    #[tokio::test]
    async fn non_image_response_passes_through_untouched() {
        let mut ep = Fixed::new("text/html", b"<h1>hello</h1>".to_vec());
        ep.etag = Some("\"v1\"");
        ep.vary = Some("Accept-Encoding");
        let resp = run(ImageFilter::new().resize(5, 5), ep).await;
        assert_eq!(
            resp.body().as_bytes().unwrap(),
            b"<h1>hello</h1>".as_slice()
        );
        assert_eq!(
            resp.headers().get(KnownHeader::Etag),
            Some(b"\"v1\"".as_slice())
        );
        assert_eq!(
            resp.headers().get(KnownHeader::Vary),
            Some(b"Accept-Encoding".as_slice())
        );
    }

    #[tokio::test]
    async fn rotate_90_swaps_dimensions() {
        let ep = Fixed::new("image/png", png(20, 10));
        let resp = run(ImageFilter::new().rotate(Rotation::Deg90), ep).await;
        let decoded = decode_png(resp.body().as_bytes().unwrap());
        assert_eq!((decoded.width(), decoded.height()), (10, 20));
    }

    #[tokio::test]
    async fn crop_then_scale_chain_applies_in_order() {
        // 20x10 → 居中裁 10x10 → 放大 200% → 20x20。
        let ep = Fixed::new("image/png", png(20, 10));
        let resp = run(ImageFilter::new().crop(10, 10).scale(200), ep).await;
        let decoded = decode_png(resp.body().as_bytes().unwrap());
        assert_eq!((decoded.width(), decoded.height()), (20, 20));
    }

    #[test]
    fn rotation_from_degrees_rejects_unsupported_angles() {
        assert_eq!(Rotation::from_degrees(90), Some(Rotation::Deg90));
        assert_eq!(Rotation::from_degrees(180), Some(Rotation::Deg180));
        assert_eq!(Rotation::from_degrees(270), Some(Rotation::Deg270));
        assert_eq!(Rotation::from_degrees(45), None);
    }
}
