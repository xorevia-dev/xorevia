//! `multipart/form-data` 请求体提取器（feature = `multipart`）。
//!
//! 为什么一次性物化而不是流式暴露：连接层已把请求报体收敛成 `Body::Fixed(Bytes)`
//! 并在读取阶段用 `max_body_bytes` 卡住上限（见 `http/body.rs` 的说明），
//! 所以"边收边解析"省不下内存，反而让 Handler 签名带上生命周期。
//! 于是这里把字段全部解析成 owned 结构，业务只面对 `MultipartField`。
//!
//! 大小与字段数限制沿用连接层的 `max_body_bytes` 与 `BodyLimit` 中间件，
//! 本模块不再另设上限（避免两处真相）。落盘目录一类的业务参数属于 `AppState` 字段，
//! 不从环境或配置文件读取。

use bytes::Bytes;

use xorevia_core::Result;
use xorevia_core::error::AppError;
use xorevia_core::http::Request;
use xorevia_core::http::headers::KnownHeader;
use xorevia_handler::FromRequest;
use xorevia_handler::extract::take_bytes;

/// 一个已解析的 form 字段。
#[derive(Debug, Clone)]
pub struct MultipartField {
    /// `Content-Disposition` 里的 `name`；匿名分段（如某些客户端的 `[]` 写法）为 `None`。
    pub name: Option<String>,
    /// `Content-Disposition` 里的 `filename`；纯文本字段为 `None`。
    pub file_name: Option<String>,
    /// 该分段的 `Content-Type`，缺省为 `None`（此时按 `text/plain` 理解）。
    pub content_type: Option<String>,
    /// 分段内容（已完整物化）。
    pub data: Bytes,
}

impl MultipartField {
    /// 是否为文件字段：判据是 `filename` 存在，而非 `Content-Type`。
    pub fn is_file(&self) -> bool {
        self.file_name.is_some()
    }

    /// 按 UTF-8 取文本内容；二进制字段会失败而不是替换成 U+FFFD。
    pub fn as_text(&self) -> Result<&str> {
        std::str::from_utf8(&self.data)
            .map_err(|e| AppError::BadRequest(format!("字段不是合法 UTF-8: {e}")))
    }

    /// 报体字节数。
    pub fn len(&self) -> usize {
        self.data.len()
    }

    /// 是否为空分段。
    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }
}

/// 已解析的 multipart 报体：按出现顺序保留全部字段（同名重复不合并，前端多文件上传依赖顺序）。
#[derive(Debug, Clone)]
pub struct Multipart {
    fields: Vec<MultipartField>,
}

impl Multipart {
    /// 全部字段。
    pub fn fields(&self) -> &[MultipartField] {
        &self.fields
    }

    /// 按 `name` 取第一个文本字段（无 `filename` 的那个）。
    pub fn text_field(&self, name: &str) -> Option<&MultipartField> {
        self.fields
            .iter()
            .find(|f| !f.is_file() && f.name.as_deref() == Some(name))
    }

    /// 按 `name` 取第一个文件字段（要求带 `filename`）。
    pub fn file(&self, name: &str) -> Option<&MultipartField> {
        self.fields
            .iter()
            .find(|f| f.is_file() && f.name.as_deref() == Some(name))
    }

    /// 按 `name` 取全部字段（多文件上传：`name="files[]"` 重复出现）。
    pub fn all(&self, name: &str) -> impl Iterator<Item = &MultipartField> {
        self.fields
            .iter()
            .filter(move |f| f.name.as_deref() == Some(name))
    }

    /// 取文本字段的值。
    pub fn text(&self, name: &str) -> Option<&str> {
        self.text_field(name)
            .and_then(|f| std::str::from_utf8(&f.data).ok())
    }

    /// 字段总数。
    pub fn len(&self) -> usize {
        self.fields.len()
    }

    /// 是否为空报体。
    pub fn is_empty(&self) -> bool {
        self.fields.is_empty()
    }

    /// 交出内部字段所有权（落盘、转 DTO 时用）。
    pub fn into_fields(self) -> Vec<MultipartField> {
        self.fields
    }
}

impl<S: Clone + Send + Sync + 'static> FromRequest<S> for Multipart {
    type Error = AppError;

    async fn from_request(req: &mut Request, _state: &S) -> Result<Self, Self::Error> {
        let content_type = req
            .headers()
            .get(KnownHeader::ContentType)
            .map(|v| String::from_utf8_lossy(v).into_owned())
            .unwrap_or_default();
        if content_type.is_empty() {
            return Err(AppError::BadRequest(
                "multipart 请求缺少 Content-Type".into(),
            ));
        }
        // boundary 只能来自 Content-Type；缺失或非法一律 400，不做任何猜测
        let boundary = multer::parse_boundary(&content_type)
            .map_err(|e| AppError::BadRequest(format!("Content-Type 不是合法 multipart: {e}")))?;

        let body = take_bytes(req)?;
        // `&[u8]` 实现了 tokio 的 AsyncRead（multer 的 tokio-io 特性），
        // 报体在本函数内始终存活，因此无需自造流适配器。
        let mut inner = multer::Multipart::with_reader(&body[..], boundary);
        let mut fields = Vec::new();
        while let Some(field) = inner.next_field().await.map_err(multer_error)? {
            // 在读取该字段内容之前计数：第 MAX_FIELDS+1 个字段直接拒绝，
            // 连它的字节都不物化（字段数放大是本模块唯一无上游等价物的面）。
            if fields.len() >= MAX_FIELDS {
                return Err(AppError::PayloadTooLarge {
                    limit: MAX_FIELDS as u64,
                });
            }
            let name = field.name().map(str::to_owned);
            let file_name = field.file_name().map(str::to_owned);
            let ct = field.content_type().map(|m| m.to_string());
            let data = field.bytes().await.map_err(multer_error)?;
            fields.push(MultipartField {
                name,
                file_name,
                content_type: ct,
                data,
            });
        }
        Ok(Multipart { fields })
    }
}

/// 单个 multipart 报体的字段数上限。
///
/// 字节维度天然有界：报体在连接层已物化成 `Bytes`（受 `max_body_bytes` 与
/// 可选的 `BodyLimit` 中间件双重约束），给 multer 配 `SizeLimit` 只能设出
/// "恒等于报体长度"的假闸门。真正的放大面是**字段数**——每个字段都带
/// name / filename / content_type 三份 `String` 堆分配，2 MiB 报体可被切成
/// 上万极小分段，堆开销数倍于报体本身，且后续业务遍历成本同步放大。
/// 取 1024 与常见表单框架的字段数上限同量级（正常表单远低于此）。
const MAX_FIELDS: usize = 1024;

/// multer 错误 → 框架错误：超限单独映射，其余都是请求本身有问题。
fn multer_error(e: multer::Error) -> AppError {
    match e {
        // 映射保留：一旦将来接入 `Constraints::size_limit` 即刻生效。
        // 当前字节上限由上游连接层与 BodyLimit 把守（见 MAX_FIELDS 注释）。
        multer::Error::FieldSizeExceeded { limit, .. } => AppError::PayloadTooLarge { limit },
        multer::Error::StreamSizeExceeded { limit } => AppError::PayloadTooLarge { limit },
        other => AppError::BadRequest(format!("multipart 解析失败: {other}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    // 测试自带的空状态标记：不引门面 crate，保持本 crate 自足
    #[derive(Clone)]
    struct NoState;
    use xorevia_core::http::{Body, HeaderMap, Method};

    /// 拼一条 multipart 报体（`--boundary\r\n` + 分段头 + 内容）。
    fn body_of(parts: &[&str]) -> String {
        let mut out = String::new();
        for p in parts {
            out.push_str("----XOREVIA\r\n");
            out.push_str(p);
            out.push_str("\r\n");
        }
        out.push_str("----XOREVIA--\r\n");
        out
    }

    fn request(content_type: Option<&str>, raw: impl Into<Bytes>) -> Request {
        let mut headers = HeaderMap::new();
        if let Some(ct) = content_type {
            headers.insert(KnownHeader::ContentType, ct);
        }
        Request::build(Method::Post, "/upload", headers, Body::fixed(raw.into()))
            .expect("测试构造的请求应合法")
    }

    #[tokio::test]
    async fn parses_text_and_file_fields() {
        let raw = body_of(&[
            "Content-Disposition: form-data; name=\"title\"\r\n\r\n周报",
            "Content-Disposition: form-data; name=\"report\"; filename=\"a.txt\"\r\n\
             Content-Type: text/plain\r\n\r\nhello xorevia",
        ]);
        let mut req = request(Some("multipart/form-data; boundary=--XOREVIA"), raw);
        let mp = Multipart::from_request(&mut req, &NoState).await.unwrap();

        assert_eq!(mp.len(), 2);
        assert_eq!(mp.text("title"), Some("周报"));
        let file = mp.file("report").expect("应解析出文件字段");
        assert_eq!(file.file_name.as_deref(), Some("a.txt"));
        assert_eq!(&file.data[..], b"hello xorevia");
        assert_eq!(
            file.content_type.as_deref(),
            Some("text/plain"),
            "分段 Content-Type 应原样保留"
        );
    }

    #[tokio::test]
    async fn keeps_repeated_fields_in_order() {
        let raw = body_of(&[
            "Content-Disposition: form-data; name=\"f\"; filename=\"1.txt\"\r\n\r\none",
            "Content-Disposition: form-data; name=\"f\"; filename=\"2.txt\"\r\n\r\ntwo",
            "Content-Disposition: form-data; name=\"f\"; filename=\"3.txt\"\r\n\r\nthree",
        ]);
        let mut req = request(Some("multipart/form-data; boundary=--XOREVIA"), raw);
        let mp = Multipart::from_request(&mut req, &NoState).await.unwrap();

        let names: Vec<&str> = mp.all("f").filter_map(|f| f.file_name.as_deref()).collect();
        assert_eq!(
            names,
            vec!["1.txt", "2.txt", "3.txt"],
            "重复字段必须保持出现顺序"
        );
    }

    #[tokio::test]
    async fn field_count_at_the_cap_is_accepted() {
        let parts: Vec<String> = (0..MAX_FIELDS)
            .map(|i| format!("Content-Disposition: form-data; name=\"f{i}\"\r\n\r\nx"))
            .collect();
        let refs: Vec<&str> = parts.iter().map(String::as_str).collect();
        let mut req = request(
            Some("multipart/form-data; boundary=--XOREVIA"),
            body_of(&refs),
        );
        let mp = Multipart::from_request(&mut req, &NoState).await.unwrap();
        assert_eq!(mp.len(), MAX_FIELDS, "恰好等于上限的字段数应放行");
    }

    #[tokio::test]
    async fn field_count_over_the_cap_is_413() {
        // 字段数放大：每个字段三份 String 堆分配，2 MiB 报体可切上万分段。
        // 第 MAX_FIELDS+1 个字段必须在读取其内容之前就被拒绝。
        let parts: Vec<String> = (0..=MAX_FIELDS)
            .map(|i| format!("Content-Disposition: form-data; name=\"f{i}\"\r\n\r\nx"))
            .collect();
        let refs: Vec<&str> = parts.iter().map(String::as_str).collect();
        let mut req = request(
            Some("multipart/form-data; boundary=--XOREVIA"),
            body_of(&refs),
        );
        let err = Multipart::from_request(&mut req, &NoState)
            .await
            .unwrap_err();
        assert_eq!(
            err.status(),
            xorevia_core::http::StatusCode::PAYLOAD_TOO_LARGE
        );
        assert!(matches!(
            err,
            AppError::PayloadTooLarge { limit } if limit as usize == MAX_FIELDS
        ));
    }

    #[tokio::test]
    async fn missing_content_type_is_400() {
        let mut req = request(
            None,
            body_of(&["Content-Disposition: form-data; name=\"a\"\r\n\r\nx"]),
        );
        let err = Multipart::from_request(&mut req, &NoState)
            .await
            .unwrap_err();
        assert_eq!(err.status(), xorevia_core::http::StatusCode::BAD_REQUEST);
        assert!(err.message().contains("Content-Type"));
    }

    #[tokio::test]
    async fn non_multipart_content_type_is_400() {
        let mut req = request(Some("application/json"), "{}");
        let err = Multipart::from_request(&mut req, &NoState)
            .await
            .unwrap_err();
        assert_eq!(err.status(), xorevia_core::http::StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn absent_boundary_is_400() {
        // 声明了 multipart 但没有 boundary：不得凭空猜一个分隔符
        let mut req = request(Some("multipart/form-data"), "whatever");
        let err = Multipart::from_request(&mut req, &NoState)
            .await
            .unwrap_err();
        assert_eq!(err.status(), xorevia_core::http::StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn truncated_field_is_400_not_panic() {
        // 缺终止 boundary 的报体：multer 报不完整，必须转成 400 而不是 panic
        let raw = "----XOREVIA\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nxx";
        let mut req = request(Some("multipart/form-data; boundary=--XOREVIA"), raw);
        let r = Multipart::from_request(&mut req, &NoState).await;
        match r {
            Ok(mp) => assert_eq!(mp.len(), 0, "没有终止符时不应伪造出字段"),
            Err(e) => assert_eq!(e.status(), xorevia_core::http::StatusCode::BAD_REQUEST),
        }
    }

    #[tokio::test]
    async fn binary_field_is_not_decoded_as_text() {
        let head = b"----XOREVIA\r\nContent-Disposition: form-data; name=\"blob\"; \
             filename=\"b.bin\"\r\nContent-Type: application/octet-stream\r\n\r\n";
        let mut raw: Vec<u8> = head.to_vec();
        raw.extend_from_slice(&[0x00, 0xFF, 0x10, 0x7F]);
        raw.extend_from_slice(b"\r\n----XOREVIA--\r\n");

        let mut req = request(
            Some("multipart/form-data; boundary=--XOREVIA"),
            Bytes::from(raw),
        );
        let mp = Multipart::from_request(&mut req, &NoState).await.unwrap();
        let blob = mp.file("blob").unwrap();
        assert_eq!(
            &blob.data[..],
            &[0x00u8, 0xFF, 0x10, 0x7F],
            "字节必须原样透传"
        );
        assert!(blob.as_text().is_err(), "二进制按文本取应报错");
    }

    #[tokio::test]
    async fn quoted_boundary_with_semicolon_and_space() {
        // boundary 带引号（浏览器偶发）且 Content-Type 有其他参数
        let raw = body_of(&["Content-Disposition: form-data; name=\"a\"\r\n\r\n1"]);
        let mut req = request(
            Some("multipart/form-data; boundary=\"--XOREVIA\"; charset=utf-8"),
            raw,
        );
        let mp = Multipart::from_request(&mut req, &NoState).await.unwrap();
        assert_eq!(mp.text("a"), Some("1"));
    }
}
