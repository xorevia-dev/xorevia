//! # xorevia-charset — 响应字符集声明与重编码（Nginx `ngx_http_charset_module` 的等价物）
//!
//! ## 做什么
//!
//! 1. **声明**：给 `Content-Type` 补 `charset=`（`charset <name>`）；
//! 2. **重编码**：配置了 [`Charset::source_charset`] 时，把 `Body::Fixed` 报体从
//!    源字符集转换到 `charset` 指定的目标字符集，并改写 `Content-Type` 的 charset
//!    参数。标准字符集（UTF-8 / GBK / Big5 / Shift_JIS / EUC-JP / EUC-KR /
//!    ISO-8859-* / Windows-125x / KOI8-R 等）由 `encoding_rs` 转换表完成。
//!
//! ## 与 Nginx 的规则对齐
//!
//! - 未配置 `source_charset`：只补声明；响应已带 charset 时**不覆盖**（与 nginx
//!   的默认口径一致：业务/上游自己声明优先）。
//! - 配置了 `source_charset`：
//!   - 响应无 charset → 视为源字符集，做转换并写目标 charset；
//!   - 响应 charset == 源字符集 → 做转换并改写为目标 charset；
//!   - 响应 charset != 源字符集 → `override_charset off`（默认）**原样保留**，
//!     `override_charset on` 才按源字符集转换并覆盖声明。
//! - 目标 charset 与源字符集相同 → 不做无谓的字节搬运。
//!
//! ## 边界（刻意收窄，不假装支持）
//!
//! - 只处理 `Body::Fixed`；文件/流式体不为了转码整包缓冲，保持原样。
//! - 响应带 `Content-Encoding`（gzip/br 等）时跳过重编码与声明——在压缩字节上
//!   转码只会破坏表示。
//! - `charset_map` 自定义映射表已支持，但仅限**单字节字符集对**（见 [`CharsetMap`]）：
//!   nginx 的多字节映射（单字节 → 多字节目标、含 `xxXX` 双字节码）需要一整套
//!   码表生成逻辑，本 crate 构造期显式拒绝，不用"只映射 ASCII"的半吊子实现。
//! - `charset off` 用「不安装本中间件」表达，构造期显式拒绝该名字以免误声明。
//! - 字符集标签按 WHATWG 规则解析（例如 `iso-8859-1` 落到 Windows-1252），与
//!   iconv 的严格 ISO 表存在差异，已在文档登记。
//!
//! ## 默认范围
//!
//! 只处理文本类响应（`text/*`、JSON、JavaScript、XML），并且：
//! - 无 `Content-Type` / 非文本类型 → 不碰（给图片加 charset 是无意义且有害的）；
//! - 1xx/204/304 → 不碰（没有报体）。
//!
//! ## 配置错误
//!
//! `charset` / `source_charset` 必须是 RFC 2978 的 token 形态（字母/数字/`-`/`_`/`.`）
//! 且是已知字符集标签；空串、含空白/分号/控制字符、未知标签在**构造期**报错——
//! 写错的 charset 会直接破坏 `Content-Type` 的可解析性。

use std::fmt;
use std::sync::Arc;

use encoding_rs::Encoding;
use xorevia_core::context::BoxFuture;
use xorevia_core::http::headers::KnownHeader;
use xorevia_core::http::{Body, Request, Response};
use xorevia_middleware::{Middleware, Next};

/// 默认声明字符集的类型（与 Nginx `charset_types` 的常用集合同向，外加 JSON）。
pub const DEFAULT_TYPES: &[&str] = &[
    "text/html",
    "text/xml",
    "text/plain",
    "text/vnd.wap.wml",
    "application/javascript",
    "application/rss+xml",
    "application/json",
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CharsetError(pub String);

impl fmt::Display for CharsetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "非法 charset: {}", self.0)
    }
}

impl std::error::Error for CharsetError {}

/// `charset_map <from> <to> { <hex> <hex>; ... }` —— 单字节字符集的自定义映射。
///
/// 语义与 nginx 一致：表里**没有列出**的字节按原样透传（identity），只有列出的
/// 源字节被替换成目标字节。两个字符集都必须是单字节（ISO-8859-* / Windows-125x /
/// KOI8-R 等）；多字节映射（如 `gbk` → `utf-8`）在构造期拒绝，不做半吊子实现。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CharsetMap {
    from: String,
    to: String,
    table: [u8; 256],
}

impl CharsetMap {
    /// 新建一张 identity 表（所有字节先按原样映射）。
    pub fn new(from: &str, to: &str) -> Result<CharsetMap, CharsetError> {
        let from = validate(from)?;
        let to = validate(to)?;
        if from == to {
            return Err(CharsetError(format!(
                "charset_map {from} → {to} 源与目标相同"
            )));
        }
        if !single_byte(&from) || !single_byte(&to) {
            return Err(CharsetError(format!(
                "charset_map {from} → {to} 不是单字节字符集对；多字节映射未实现"
            )));
        }
        let mut table = [0u8; 256];
        for (i, slot) in table.iter_mut().enumerate() {
            *slot = i as u8;
        }
        Ok(CharsetMap { from, to, table })
    }

    /// 追加一条 `XX YY;`（十六进制字节，允许 `0x` 前缀，大小写不敏感）。
    pub fn entry(mut self, src: &str, dst: &str) -> Result<CharsetMap, CharsetError> {
        let src = hex_byte(src)?;
        let dst = hex_byte(dst)?;
        self.table[src as usize] = dst;
        Ok(self)
    }

    /// 直接按字节码设置一条映射（代码构造时比写十六进制方便）。
    pub fn set(mut self, src: u8, dst: u8) -> CharsetMap {
        self.table[src as usize] = dst;
        self
    }

    /// 源字符集名（已规范化的小写标签）。
    pub fn from_charset(&self) -> &str {
        &self.from
    }

    /// 目标字符集名（已规范化的小写标签）。
    pub fn to_charset(&self) -> &str {
        &self.to
    }

    fn apply(&self, body: &[u8]) -> Vec<u8> {
        body.iter().map(|b| self.table[*b as usize]).collect()
    }
}

/// 响应字符集声明 + 重编码中间件。
#[derive(Clone, Debug)]
pub struct Charset {
    charset: String,
    types: Vec<String>,
    match_text_wildcard: bool,
    source: Option<String>,
    override_charset: bool,
    maps: Vec<CharsetMap>,
}

impl Charset {
    /// `charset <name>;`
    pub fn new(charset: &str) -> Result<Charset, CharsetError> {
        let c = validate(charset)?;
        Ok(Charset {
            charset: c,
            types: DEFAULT_TYPES.iter().map(|s| s.to_string()).collect(),
            match_text_wildcard: true,
            source: None,
            override_charset: false,
            maps: Vec::new(),
        })
    }

    /// `charset_map <from> <to> { ... }`：注册一张自定义映射表。
    ///
    /// 同一 `from → to` 对只能注册一张（与 nginx 对重复 `charset_map` 报错的
    /// 口径一致），重复注册在构造期失败而不是静默覆盖。
    pub fn charset_map(mut self, map: CharsetMap) -> Result<Charset, CharsetError> {
        if self
            .maps
            .iter()
            .any(|m| m.from == map.from && m.to == map.to)
        {
            return Err(CharsetError(format!(
                "charset_map {} → {} 重复定义",
                map.from, map.to
            )));
        }
        self.maps.push(map);
        Ok(self)
    }

    /// `source_charset <name>;` —— 配置后才会真正重编码。
    pub fn source_charset(self, source: &str) -> Result<Charset, CharsetError> {
        let s = validate(source)?;
        Ok(Charset {
            source: Some(s),
            ..self
        })
    }

    /// `override_charset on|off;`（默认 off）。
    ///
    /// on：上游已声明 charset 且与 `source_charset` 不同时，仍按源字符集转换并
    /// 覆盖声明；off：保持上游声明，不动报体。
    pub fn override_charset(mut self, on: bool) -> Charset {
        self.override_charset = on;
        self
    }

    /// 覆盖 `charset_types`。给空列表时只剩 `text/*` 通配。
    pub fn types(mut self, types: &[&str]) -> Charset {
        self.types = types
            .iter()
            .map(|t| t.trim().to_ascii_lowercase())
            .filter(|t| !t.is_empty())
            .collect();
        self
    }

    /// 是否连 `text/*` 一起处理（默认 true）。
    pub fn text_wildcard(mut self, on: bool) -> Charset {
        self.match_text_wildcard = on;
        self
    }

    pub fn layer<S: Clone + Send + Sync + 'static>(self) -> Arc<dyn Middleware<S>> {
        Arc::new(self)
    }

    fn wants(&self, mime: &str) -> bool {
        let m = mime.trim().to_ascii_lowercase();
        if self.match_text_wildcard && m.starts_with("text/") {
            return true;
        }
        self.types.iter().any(|t| t == &m)
    }
}

impl<S: Clone + Send + Sync + 'static> Middleware<S> for Charset {
    fn handle<'a>(&'a self, req: Request, next: Next<'a, S>) -> BoxFuture<'a, Response> {
        let this = self.clone();
        std::boxed::Box::pin(async move {
            let mut resp = next.run(req).await;
            let status = resp.status().as_u16();
            if status < 200 || status == 204 || status == 304 {
                return resp;
            }
            let Some(raw) = resp.headers().get(KnownHeader::ContentType) else {
                return resp;
            };
            let Ok(ct) = std::str::from_utf8(raw) else {
                return resp;
            };
            // 复制为自有字符串：后面要改写报体与头，不能再持有 `resp` 的借用。
            let ct = ct.to_string();
            let mime = ct.split(';').next().unwrap_or("").trim();
            if !this.wants(mime) {
                return resp;
            }

            let target = this.charset.as_str();
            let declared = charset_of(&ct);
            if declared.as_deref() == Some(target) {
                // 已经是目标字符集：无论有没有 source_charset 都无需处理。
                return resp;
            }

            let Some(src) = this.source.as_deref() else {
                // 只做声明；已有声明（且不同于目标）按 nginx 默认口径保留。
                if declared.is_none() {
                    let value = append_charset(&ct, target);
                    resp.headers_mut()
                        .insert(KnownHeader::ContentType, value.as_str());
                }
                return resp;
            };

            // 上游声明既不是目标也不是源字符集、且未开 override → 原样保留。
            if let Some(d) = declared.as_deref()
                && !d.eq_ignore_ascii_case(src)
                && !this.override_charset
            {
                return resp;
            }

            if let (Some(from), Some(to)) = (
                Encoding::for_label(src.as_bytes()),
                Encoding::for_label(target.as_bytes()),
            ) && from.name() == to.name()
            {
                if declared.is_none() {
                    let value = append_charset(&ct, target);
                    resp.headers_mut()
                        .insert(KnownHeader::ContentType, value.as_str());
                }
                return resp;
            }
            // 压缩后的字节不能直接转码；也不写声明，避免谎报没有转换过的报体。
            if resp.headers().get(KnownHeader::ContentEncoding).is_some() {
                return resp;
            }
            let Some(body) = resp.body().as_bytes() else {
                return resp;
            };
            let bytes = match this.maps.iter().find(|m| m.from == src && m.to == target) {
                Some(map) => map.apply(body),
                None => {
                    let Some(from) = Encoding::for_label(src.as_bytes()) else {
                        return resp;
                    };
                    let Some(to) = Encoding::for_label(target.as_bytes()) else {
                        return resp;
                    };
                    let (text, _, _) = from.decode(body);
                    let (bytes, _, _) = to.encode(&text);
                    bytes.into_owned()
                }
            };
            *resp.body_mut() = Body::fixed(bytes);
            let value = replace_charset(&ct, target);
            resp.headers_mut()
                .insert(KnownHeader::ContentType, value.as_str());
            resp
        })
    }
}

/// 校验字符集名：RFC 2978 token + 已知标签（`off` 由「不安装中间件」表达）。
fn validate(name: &str) -> Result<String, CharsetError> {
    let c = name.trim();
    if c.is_empty()
        || !c
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        || c.eq_ignore_ascii_case("off")
    {
        return Err(CharsetError(name.to_string()));
    }
    let lower = c.to_ascii_lowercase();
    if Encoding::for_label(lower.as_bytes()).is_none() {
        return Err(CharsetError(name.to_string()));
    }
    Ok(lower)
}

/// `charset_map` 的字节码：`C0` / `0xC0` / `c0` 都接受，拒绝其它形态。
fn hex_byte(raw: &str) -> Result<u8, CharsetError> {
    let s = raw.trim();
    let s = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s);
    if s.is_empty() || s.len() > 2 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(CharsetError(format!("charset_map 字节码 {raw:?} 非法")));
    }
    u8::from_str_radix(s, 16).map_err(|_| CharsetError(format!("charset_map 字节码 {raw:?} 非法")))
}

/// 是否是单字节字符集（每个字节都能 1:1 往返）。
///
/// `encoding_rs` 没有暴露"单字节"标志，这里用 256 个字节的往返测试判定：
/// 多字节/有状态字符集的单个字节会解码失败或编码回不去，任一处不满足即判否。
fn single_byte(label: &str) -> bool {
    let Some(enc) = Encoding::for_label(label.as_bytes()) else {
        return false;
    };
    (0u16..=255).all(|b| {
        let b = b as u8;
        let one = [b];
        let (text, bad) = enc.decode_without_bom_handling(&one);
        if bad {
            return false;
        }
        let (bytes, _, bad) = enc.encode(&text);
        !bad && bytes.len() == 1 && bytes[0] == b
    })
}

/// 从 `Content-Type` 里取 charset 参数（小写；支持引号形式）。
fn charset_of(ct: &str) -> Option<String> {
    for part in ct.split(';').skip(1) {
        let Some((k, v)) = part.trim().split_once('=') else {
            continue;
        };
        if k.trim().eq_ignore_ascii_case("charset") {
            let v = v.trim().trim_matches('"').trim();
            if !v.is_empty() {
                return Some(v.to_ascii_lowercase());
            }
        }
    }
    None
}

/// 在 `Content-Type` 末尾追加 charset 参数（无 charset 时用）。
fn append_charset(ct: &str, target: &str) -> String {
    format!("{}; charset={target}", ct.trim_end())
}

/// 把 `Content-Type` 里已有的 charset 参数替换为 `target`。
fn replace_charset(ct: &str, target: &str) -> String {
    let lower = ct.to_ascii_lowercase();
    let Some(pos) = lower.find("charset=") else {
        return append_charset(ct, target);
    };
    let start = pos + "charset=".len();
    let end = ct[start..].find(';').map(|i| start + i).unwrap_or(ct.len());
    let mut out = String::with_capacity(ct.len() + target.len());
    out.push_str(&ct[..pos]);
    out.push_str("charset=");
    out.push_str(target);
    out.push_str(&ct[end..]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use xorevia_core::http::{HeaderMap, Method, StatusCode};
    use xorevia_middleware::Endpoint;

    #[derive(Clone)]
    struct St;

    struct Fixed {
        status: StatusCode,
        ct: Option<&'static str>,
        ce: Option<&'static str>,
        body: Vec<u8>,
    }

    impl Endpoint<St> for Fixed {
        fn call<'a>(&'a self, _req: Request, _state: &'a St) -> BoxFuture<'a, Response> {
            let mut resp = Response::builder().status(self.status).finish();
            if let Some(ct) = self.ct {
                resp.headers_mut().insert(KnownHeader::ContentType, ct);
            }
            if let Some(ce) = self.ce {
                resp.headers_mut().insert(KnownHeader::ContentEncoding, ce);
            }
            *resp.body_mut() = Body::fixed(self.body.clone());
            std::boxed::Box::pin(async move { resp })
        }
    }

    async fn run(layer: Charset, ct: Option<&'static str>) -> Response {
        run_body(layer, ct, b"hello".to_vec(), StatusCode::OK).await
    }

    async fn run_body(
        layer: Charset,
        ct: Option<&'static str>,
        body: Vec<u8>,
        status: StatusCode,
    ) -> Response {
        run_full(layer, ct, None, body, status).await
    }

    async fn run_full(
        layer: Charset,
        ct: Option<&'static str>,
        ce: Option<&'static str>,
        body: Vec<u8>,
        status: StatusCode,
    ) -> Response {
        let layers: Vec<Arc<dyn Middleware<St>>> = vec![Arc::new(layer)];
        Next::new(
            &layers,
            &St,
            &Fixed {
                status,
                ct,
                ce,
                body,
            },
        )
        .run(Request::build(Method::Get, "/", HeaderMap::new(), Body::Empty).unwrap())
        .await
    }

    fn ct_of(resp: &Response) -> Option<String> {
        resp.headers()
            .get(KnownHeader::ContentType)
            .map(|v| String::from_utf8_lossy(v).into_owned())
    }

    fn body_of(resp: &Response) -> Vec<u8> {
        resp.body().as_bytes().unwrap_or(&[]).to_vec()
    }

    #[tokio::test]
    async fn adds_charset_to_text_types() {
        let resp = run(Charset::new("utf-8").unwrap(), Some("text/html")).await;
        assert_eq!(ct_of(&resp).as_deref(), Some("text/html; charset=utf-8"));
    }

    #[tokio::test]
    async fn respects_existing_charset() {
        let resp = run(
            Charset::new("utf-8").unwrap(),
            Some("text/html; charset=gbk"),
        )
        .await;
        assert_eq!(ct_of(&resp).as_deref(), Some("text/html; charset=gbk"));
        assert_eq!(body_of(&resp), b"hello");
    }

    #[tokio::test]
    async fn converts_from_source_charset() {
        let gbk = Encoding::for_label(b"gbk").unwrap();
        let (bytes, _, _) = gbk.encode("中文");
        let layer = Charset::new("utf-8")
            .unwrap()
            .source_charset("gbk")
            .unwrap();
        let resp = run_body(layer, Some("text/html"), bytes.into_owned(), StatusCode::OK).await;
        assert_eq!(ct_of(&resp).as_deref(), Some("text/html; charset=utf-8"));
        assert_eq!(body_of(&resp), "中文".as_bytes());
    }

    #[tokio::test]
    async fn keeps_foreign_charset_unless_override_is_on() {
        let layer = Charset::new("utf-8")
            .unwrap()
            .source_charset("gbk")
            .unwrap();
        let resp = run_body(
            layer.clone(),
            Some("text/html; charset=big5"),
            b"hello".to_vec(),
            StatusCode::OK,
        )
        .await;
        assert_eq!(
            ct_of(&resp).as_deref(),
            Some("text/html; charset=big5"),
            "override_charset 默认 off：上游声明优先"
        );

        let resp = run_body(
            layer.override_charset(true),
            Some("text/html; charset=big5"),
            b"hello".to_vec(),
            StatusCode::OK,
        )
        .await;
        assert_eq!(ct_of(&resp).as_deref(), Some("text/html; charset=utf-8"));
        assert_eq!(body_of(&resp), b"hello");
    }

    #[tokio::test]
    async fn skips_recoding_of_encoded_bodies() {
        let gbk = Encoding::for_label(b"gbk").unwrap();
        let (bytes, _, _) = gbk.encode("中文");
        let layer = Charset::new("utf-8")
            .unwrap()
            .source_charset("gbk")
            .unwrap();
        let resp = run_full(
            layer,
            Some("text/html"),
            Some("gzip"),
            bytes.into_owned(),
            StatusCode::OK,
        )
        .await;
        // 压缩字节不能直接转码；也不写声明，避免谎报没有转换过的报体。
        assert_eq!(ct_of(&resp).as_deref(), Some("text/html"));
        assert_eq!(body_of(&resp), {
            let (bytes, _, _) = gbk.encode("中文");
            bytes.into_owned()
        });
    }

    #[tokio::test]
    async fn converts_when_source_equals_declared() {
        let gbk = Encoding::for_label(b"gbk").unwrap();
        let (bytes, _, _) = gbk.encode("中文");
        let layer = Charset::new("utf-8")
            .unwrap()
            .source_charset("gbk")
            .unwrap();
        let resp = run_body(
            layer,
            Some("text/html; charset=GBK"),
            bytes.into_owned(),
            StatusCode::OK,
        )
        .await;
        assert_eq!(ct_of(&resp).as_deref(), Some("text/html; charset=utf-8"));
        assert_eq!(body_of(&resp), "中文".as_bytes());
    }

    #[tokio::test]
    async fn does_not_touch_binary_or_missing_content_type() {
        let resp = run(Charset::new("utf-8").unwrap(), Some("image/png")).await;
        assert_eq!(ct_of(&resp).as_deref(), Some("image/png"));
        let resp = run(Charset::new("utf-8").unwrap(), None).await;
        assert!(ct_of(&resp).is_none());
    }

    #[tokio::test]
    async fn skips_bodiless_statuses() {
        for status in [StatusCode::NO_CONTENT, StatusCode::NOT_MODIFIED] {
            let resp = run_body(
                Charset::new("utf-8").unwrap(),
                Some("text/html"),
                b"hello".to_vec(),
                status,
            )
            .await;
            assert_eq!(ct_of(&resp).as_deref(), Some("text/html"));
        }
    }

    #[test]
    fn invalid_charset_is_rejected() {
        for bad in [
            "",
            "utf 8",
            "utf-8; evil",
            "utf/8",
            "off",
            "no-such-charset",
        ] {
            assert!(Charset::new(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn custom_types_replace_the_defaults() {
        let c = Charset::new("utf-8")
            .unwrap()
            .types(&["application/x-custom"])
            .text_wildcard(false);
        assert!(c.wants("application/x-custom"));
        assert!(!c.wants("text/html"));
    }

    #[tokio::test]
    async fn charset_map_replaces_listed_bytes_and_passes_the_rest() {
        // 一张只把 0xC0 改成 0xE0 的表：未列出的 0x41 必须原样透传。
        let map = CharsetMap::new("windows-1251", "koi8-r")
            .unwrap()
            .entry("C0", "E0")
            .unwrap();
        let layer = Charset::new("koi8-r")
            .unwrap()
            .source_charset("windows-1251")
            .unwrap()
            .charset_map(map)
            .unwrap();
        let resp = run_body(
            layer,
            Some("text/html; charset=windows-1251"),
            vec![0xC0, 0x41],
            StatusCode::OK,
        )
        .await;
        assert_eq!(ct_of(&resp).as_deref(), Some("text/html; charset=koi8-r"));
        assert_eq!(body_of(&resp), vec![0xE0, 0x41]);
    }

    #[tokio::test]
    async fn charset_map_without_source_declaration_uses_the_map() {
        // 响应没有 charset：按 source_charset 视为源字符集，走同一张表。
        let map = CharsetMap::new("windows-1251", "koi8-r")
            .unwrap()
            .set(0xFF, 0x9A);
        let layer = Charset::new("koi8-r")
            .unwrap()
            .source_charset("windows-1251")
            .unwrap()
            .charset_map(map)
            .unwrap();
        let resp = run_body(layer, Some("text/plain"), vec![0xFF], StatusCode::OK).await;
        assert_eq!(ct_of(&resp).as_deref(), Some("text/plain; charset=koi8-r"));
        assert_eq!(body_of(&resp), vec![0x9A]);
    }

    #[test]
    fn charset_map_requires_single_byte_pairs_and_unique_registration() {
        // 多字节字符集对：构造期拒绝（不写半截映射）
        assert!(CharsetMap::new("gbk", "utf-8").is_err());
        assert!(CharsetMap::new("utf-8", "windows-1251").is_err());
        assert!(CharsetMap::new("iso-8859-1", "iso-8859-1").is_err());

        // 字节码格式：只接受 1~2 位十六进制
        assert!(hex_byte("C0").is_ok());
        assert!(hex_byte("0xC0").is_ok());
        assert!(hex_byte("c0").is_ok());
        for bad in ["", "GG", "C0C1", "0x"] {
            assert!(hex_byte(bad).is_err(), "{bad:?}");
        }

        // 同一 from → to 对重复注册报错（与 nginx 的 duplicate charset_map 同口径）
        let a = CharsetMap::new("windows-1251", "koi8-r").unwrap();
        let b = CharsetMap::new("windows-1251", "koi8-r").unwrap();
        let ok = Charset::new("koi8-r").unwrap().charset_map(a).unwrap();
        assert!(ok.charset_map(b).is_err());
    }

    #[test]
    fn content_type_param_helpers() {
        assert_eq!(
            charset_of("text/html; charset=\"GBK\"").as_deref(),
            Some("gbk")
        );
        assert_eq!(charset_of("text/html"), None);
        assert_eq!(
            replace_charset("text/html; charset=gbk", "utf-8"),
            "text/html; charset=utf-8"
        );
        assert_eq!(
            replace_charset("text/html; level=1; charset=gbk", "utf-8"),
            "text/html; level=1; charset=utf-8"
        );
        assert_eq!(
            append_charset("text/html ", "utf-8"),
            "text/html; charset=utf-8"
        );
    }
}
