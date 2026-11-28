//! 静态资源缓存：指纹（ETag/Last-Modified）、条件请求（304）与 `Cache-Control` 策略。
//!
//! 条件请求判定都提供"传入已构建好的 ETag 文本"的版本：热点路径上条目已把
//! 校验器文本预算好，`fp.etag()` 那次 `format!` 只在建条目时发生一次。

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;

use xorevia_core::http::headers::{HeaderMap, KnownHeader};
use xorevia_core::util::clock::parse_http_date;
use xorevia_core::util::str::{ascii_eq_ignore_case, push_u64};

/// 文件指纹（来自 `stat`，无需读取内容）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fingerprint {
    pub size: u64,
    pub mtime_secs: i64,
}

impl Fingerprint {
    /// 由元数据构造。
    pub fn of(size: u64, modified: Option<SystemTime>) -> Fingerprint {
        let mtime_secs = modified
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs() as i64)
            // 取整到秒：HTTP 日期是秒级精度，避免亚秒抖动导致 ETag 频繁变化
            .unwrap_or(0);
        Fingerprint { size, mtime_secs }
    }

    pub fn from_metadata(md: &std::fs::Metadata) -> Option<Fingerprint> {
        let modified = md.modified().ok();
        Some(Fingerprint::of(md.len(), modified))
    }

    /// 生成 ETag：`"<size>-<hash>"`，仅由元数据推出，跨重启稳定。
    pub fn etag(&self) -> String {
        let mut h: u64 = 0xcbf2_9ce4_8422_2325; // FNV-1a 偏移
        for b in self.size.to_le_bytes() {
            h ^= b as u64;
            h = h.wrapping_mul(0x100_0000_01b3);
        }
        for b in self.mtime_secs.to_le_bytes() {
            h ^= b as u64;
            h = h.wrapping_mul(0x100_0000_01b3);
        }
        format!("\"{:x}-{:x}\"", self.size, h)
    }

    /// Last-Modified 值（IMF-fixdate）。
    pub fn last_modified(&self) -> String {
        xorevia_core::util::clock::format_http_date(self.mtime_secs)
    }

    pub fn modified_system_time(&self) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(self.mtime_secs.max(0) as u64)
    }
}

/// 把指纹写入响应头部（强校验器：服务的字节与磁盘文件逐字节一致）。
pub fn write_validators(headers: &mut HeaderMap, fp: &Fingerprint) {
    headers.insert(KnownHeader::Etag, fp.etag());
    headers.insert(KnownHeader::LastModified, fp.last_modified());
}

/// 为**转换后的表示**写校验器：ETag 加 `W/` 前缀。
///
/// 为什么要弱化（RFC 9110 §8.8.3）：强 ETag 相等意味着"表示逐字节相同"，
/// 而动态压缩下 identity 与 gzip 两种表示共享同一个文件指纹（size/mtime）。
/// 若 gzip 响应也带强 ETag，客户端缓存了 identity 后拿它做 `If-None-Match`
/// 就能骗到一个 304，把错误字节当成最新表示继续使用。
pub fn write_validators_weak(headers: &mut HeaderMap, fp: &Fingerprint) {
    headers.insert(KnownHeader::Etag, format!("W/{}", fp.etag()));
    headers.insert(KnownHeader::LastModified, fp.last_modified());
}

/// 条件请求判定：命中则应返回 304。
///
/// 规则（RFC 9110 §13.2.2：优先 If-Match / If-Unmodified-Since，其次 GET/HEAD 的
/// If-None-Match/If-Modified-Since）：
/// - `If-None-Match` 存在时优先，`If-Modified-Since` 被忽略；
/// - `*` 表示"任何现有表示"（沿用既有语义）；
/// - `weak_validator` 为真表示选定表示带的是 `W/` 校验器（动态压缩产物）：
///   ETag 分支必须整体失效——弱校验器之间不允许做强比较，也就不得回执 304；
///   `If-Modified-Since` 分支允许保留（日期比较本就是弱比较，且同一 (URI, 编码)
///   的表示在同一 mtime 下的转换结果确定）。
pub fn should_return_304(headers: &HeaderMap, fp: &Fingerprint, weak_validator: bool) -> bool {
    should_return_304_with_etag(headers, fp, weak_validator, &fp.etag())
}

/// 同上，但由调用方给出**强 ETag 文本**（缓存条目里已预生成，命中路径不再 `format!`）。
pub fn should_return_304_with_etag(
    headers: &HeaderMap,
    fp: &Fingerprint,
    weak_validator: bool,
    etag: &str,
) -> bool {
    if let Some(inm) = headers.get(KnownHeader::IfNoneMatch) {
        let text = xorevia_core::util::str::lossy_utf8(inm);
        return etag_strong_matches(&text, etag, weak_validator);
    }
    if let Some(ims) = headers.get(KnownHeader::IfModifiedSince)
        && let Some(since) = parse_http_date(ims)
    {
        // 秒级比较：mtime <= since 表示未修改
        return fp.mtime_secs <= since;
    }
    false
}

/// `If-Match` / `If-Unmodified-Since` 前置条件判定（不满足则 412）。
///
/// `If-Match` 用强比较（RFC 9110 §13.1.2 / 8.8.3.1）：选定表示带弱校验器时
/// 任何显式标签都不命中，只有 `*`（"资源存在"）仍然通过。
pub fn precondition_failed(headers: &HeaderMap, fp: &Fingerprint, weak_validator: bool) -> bool {
    precondition_failed_with_etag(headers, fp, weak_validator, &fp.etag())
}

/// 同上，但 ETag 文本由条目预生成。
pub fn precondition_failed_with_etag(
    headers: &HeaderMap,
    fp: &Fingerprint,
    weak_validator: bool,
    etag: &str,
) -> bool {
    if let Some(im) = headers.get(KnownHeader::IfMatch) {
        let text = xorevia_core::util::str::lossy_utf8(im);
        if text.split(',').any(|item| item.trim() == "*") {
            return false;
        }
        return !etag_strong_matches(&text, etag, weak_validator);
    }
    if let Some(ius) = headers.get(KnownHeader::IfUnmodifiedSince)
        && let Some(until) = parse_http_date(ius)
    {
        return fp.mtime_secs > until;
    }
    false
}

/// ETag 列表匹配（弱比较：忽略 `W/` 前缀，支持 `*` 与逗号列表）。
///
/// 条件写方法（If-Match / 304 的 If-None-Match 侧）与 `If-Range` 各有专用
/// 判定：条件写走 [`etag_strong_matches`]；`If-Range` 按 RFC 9110 §13.1.5
/// 一律强比较，弱标签必须拿全量 200 而不是 206 分片。
pub fn etag_matches(list: &str, etag: &str) -> bool {
    let norm = strip_weak(etag);
    for item in list.split(',') {
        let item = item.trim();
        if item == "*" {
            return true;
        }
        if strip_weak(item) == norm {
            return true;
        }
    }
    false
}

/// ETag 强比较（RFC 9110 §8.8.3.2）：两侧都必须是不带 `W/` 的强校验器且逐字节相等。
/// `weak_server_validator` 为真表示服务端当前表示带弱校验器，此时除 `*` 外一律不匹配。
pub fn etag_strong_matches(list: &str, etag: &str, weak_server_validator: bool) -> bool {
    if weak_server_validator {
        // 服务端是转换表示：它的弱 ETag 与任何强标签都不相等，回 200/全量即可。
        return false;
    }
    list.split(',')
        .map(str::trim)
        .any(|item| (item == etag && !is_weak(item)) || item == "*")
}

fn is_weak(tag: &str) -> bool {
    tag.starts_with("W/")
}

fn strip_weak(tag: &str) -> &str {
    tag.strip_prefix("W/").unwrap_or(tag)
}

/// `Cache-Control` 策略。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CachePolicy {
    /// 内容哈希命名的产物：长 max-age + immutable
    Immutable,
    /// 需要回源校验：`no-cache`（仍带 ETag，走 304）
    #[default]
    Revalidate,
    /// `max-age=N` 的短时缓存
    MaxAge(Duration),
    /// 完全不缓存
    NoStore,
}

impl CachePolicy {
    /// 依据路径自动选择：哈希命名产物走 immutable，HTML 走 revalidate，其它走短 max-age。
    pub fn auto(path: &str) -> CachePolicy {
        let hashed = crate::mime_db::looks_hashed(path);
        let ext = crate::mime_db::extension_of(path).unwrap_or("");
        if hashed {
            CachePolicy::Immutable
        } else if matches!(ext, "html" | "htm" | "xhtml" | "webmanifest" | "manifest") {
            CachePolicy::Revalidate
        } else {
            CachePolicy::MaxAge(Duration::from_secs(3600))
        }
    }

    pub fn header_value(&self) -> String {
        match self {
            CachePolicy::Immutable => "public, max-age=31536000, immutable".to_string(),
            CachePolicy::Revalidate => "no-cache".to_string(),
            CachePolicy::MaxAge(d) => format!("public, max-age={}", d.as_secs()),
            CachePolicy::NoStore => "no-store".to_string(),
        }
    }

    /// 策略值的静态字节形式（建响应头时用，省掉一次 `String` 分配）。
    ///
    /// `MaxAge` 的秒数随配置变化，无法静态化 → 返回 `None`，调用方回落到
    /// [`header_value`](Self::header_value)。
    pub fn header_value_bytes(&self) -> Option<&'static [u8]> {
        match self {
            CachePolicy::Immutable => Some(b"public, max-age=31536000, immutable"),
            CachePolicy::Revalidate => Some(b"no-cache"),
            CachePolicy::NoStore => Some(b"no-store"),
            CachePolicy::MaxAge(_) => None,
        }
    }

    /// 是否允许写入内存缓存（no-store 的资源不缓存）。
    pub fn allow_memory_cache(&self) -> bool {
        !matches!(self, CachePolicy::NoStore)
    }
}

/// 追加 `Vary`（幂等：已存在同名 token 时不重复）。
///
/// 幂等判定在字节上完成，不建 `Vec<String>`、不做 `to_ascii_lowercase` 分配：
/// 原实现每请求要为此付出 4~6 个堆对象（现在只在建条目时发生一次）。
pub fn add_vary(headers: &mut HeaderMap, token: &str) {
    let t = token.as_bytes();
    let mut exists = false;
    for value in headers.get_all(KnownHeader::Vary) {
        let mut start = 0usize;
        loop {
            let end = value[start..]
                .iter()
                .position(|b| *b == b',')
                .map(|p| start + p)
                .unwrap_or(value.len());
            let item = trim_ascii_ws(&value[start..end]);
            if item == b"*" {
                return; // `*` 已覆盖一切，追加任何 token 都是冗余
            }
            if ascii_eq_ignore_case(item, t) {
                exists = true;
            }
            if end == value.len() {
                break;
            }
            start = end + 1;
        }
    }
    if !exists {
        headers.append(KnownHeader::Vary, token);
    }
}

/// 首尾 ASCII 空白裁剪（`Vary` 列表允许 OWS）。
fn trim_ascii_ws(v: &[u8]) -> &[u8] {
    let mut s = v;
    while let Some((c, rest)) = s.split_first() {
        if c.is_ascii_whitespace() {
            s = rest;
        } else {
            break;
        }
    }
    while let Some((c, rest)) = s.split_last() {
        if c.is_ascii_whitespace() {
            s = rest;
        } else {
            break;
        }
    }
    s
}

/// 206 的 `Cache-Control` 与 200 保持一致（分片可被缓存），此处仅提供值渲染辅助。
pub fn cache_value_with(policy: &CachePolicy, extra: Option<&str>) -> String {
    match extra {
        Some(x) if !x.is_empty() => format!("{}, {}", policy.header_value(), x),
        _ => policy.header_value(),
    }
}

/// 头部字节写入辅助（供 Range/压缩模块复用）。
pub fn push_header(out: &mut Vec<u8>, name: &[u8], value: &[u8]) {
    out.extend_from_slice(name);
    out.extend_from_slice(b": ");
    out.extend_from_slice(value);
    out.extend_from_slice(b"\r\n");
}

/// 数字写入辅助（避免每次调用分配 String）。
pub fn push_number(out: &mut Vec<u8>, n: u64) {
    push_u64(out, n);
}

/// 把 `Bytes` 头部值转为 `&str`（非 UTF-8 返回空串）。
pub fn header_str(b: &Bytes) -> &str {
    std::str::from_utf8(b.as_ref()).unwrap_or("")
}

/// 判定 `If-Range` 是否允许使用 Range 请求。
pub fn if_range_allows(headers: &HeaderMap, fp: &Fingerprint) -> bool {
    if_range_allows_with_etag(headers, fp, &fp.etag())
}

/// 同上，但 ETag 文本由缓存条目预生成（Range 命中路径不再 `format!`）。
pub fn if_range_allows_with_etag(headers: &HeaderMap, fp: &Fingerprint, etag: &str) -> bool {
    let Some(raw) = headers.get(KnownHeader::IfRange) else {
        return true;
    };
    let text = xorevia_core::util::str::lossy_utf8(raw);
    let trimmed = text.trim();
    if trimmed.starts_with('"') || trimmed.starts_with("W/\"") {
        // 形式为 ETag：If-Range 一律**强**比较（RFC 9110 §13.1.5）——弱标签
        // 不得启用 Range 分片，否则转换表示变更后会拼出内容错位的分片。
        // 走这条路径的都是原生文件表示（强校验器），weak 参数传 false
        return etag_strong_matches(trimmed, etag, false);
    }
    // 形式为日期
    match parse_http_date(raw) {
        Some(since) => fp.mtime_secs <= since,
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use xorevia_core::http::headers::HeaderMap;

    fn fp(size: u64, mtime: i64) -> Fingerprint {
        Fingerprint {
            size,
            mtime_secs: mtime,
        }
    }

    #[test]
    fn etag_is_stable_and_distinct() {
        let a = fp(100, 1_700_000_000);
        let b = fp(100, 1_700_000_001);
        assert_eq!(a.etag(), fp(100, 1_700_000_000).etag());
        assert_ne!(a.etag(), b.etag());
        assert!(a.etag().starts_with('"') && a.etag().ends_with('"'));
    }

    #[test]
    fn etag_matching_rules() {
        let e = fp(1, 2).etag();
        assert!(etag_matches(&e, &e));
        assert!(etag_matches("*", &e));
        assert!(etag_matches(&format!("\"other\", {e}"), &e));
        assert!(
            etag_matches(&format!("W/{e}"), &e),
            "弱 ETag 应与强 ETag 互相匹配"
        );
        assert!(etag_matches(&e, &format!("W/{e}")));
        assert!(!etag_matches("\"nope\"", &e));
    }

    #[test]
    fn conditional_304_via_etag() {
        let mut h = HeaderMap::new();
        let f = fp(2048, 1_700_000_000);
        h.insert(KnownHeader::IfNoneMatch, f.etag().as_str());
        assert!(should_return_304(&h, &f, false));
        h.insert(KnownHeader::IfNoneMatch, "\"different\"");
        assert!(!should_return_304(&h, &f, false));
    }

    #[test]
    fn weak_validator_blocks_etag_304_but_not_if_modified_since() {
        // 转换表示（动态压缩产物）带 W/ 校验器：客户端即使持有同一个强标签
        // 也不得收到 304——那会让 identity 缓存回执顶替 gzip 表示。
        let f = fp(2048, 1_700_000_000);
        let mut h = HeaderMap::new();
        h.insert(KnownHeader::IfNoneMatch, f.etag().as_str());
        assert!(!should_return_304(&h, &f, true), "弱校验器不得做强比较命中");
        // 但 `*`（任何现有表示）沿用既有语义
        h.insert(KnownHeader::IfNoneMatch, "*");
        assert!(
            !should_return_304(&h, &f, true),
            "* 在弱校验器下同样不回执 304"
        );
        // 日期分支是弱比较，允许保留
        h = HeaderMap::new();
        h.insert(
            KnownHeader::IfModifiedSince,
            xorevia_core::util::clock::format_http_date(1_700_000_000).as_str(),
        );
        assert!(should_return_304(&h, &f, true));
    }

    #[test]
    fn etag_strong_matching_rules() {
        let e = fp(1, 2).etag();
        assert!(etag_strong_matches(&e, &e, false));
        assert!(etag_strong_matches("*", &e, false));
        assert!(etag_strong_matches(&format!("\"other\", {e}"), &e, false));
        // 强比较：任何一侧带 W/ 都不允许命中
        assert!(!etag_strong_matches(&format!("W/{e}"), &e, false));
        assert!(
            !etag_strong_matches(&e, &e, true),
            "服务端弱校验器时一律不匹配"
        );
        assert!(!etag_strong_matches("\"nope\"", &e, false));
    }

    #[test]
    fn weak_validator_tag_format() {
        let mut h = HeaderMap::new();
        let f = fp(10, 100);
        write_validators_weak(&mut h, &f);
        let tag = String::from_utf8_lossy(h.get(KnownHeader::Etag).unwrap()).into_owned();
        assert_eq!(tag, format!("W/{}", f.etag()));
        assert_eq!(
            String::from_utf8_lossy(h.get(KnownHeader::LastModified).unwrap()),
            f.last_modified()
        );
    }

    #[test]
    fn if_none_match_wins_over_if_modified_since() {
        let mut h = HeaderMap::new();
        let f = fp(10, 1_000);
        h.insert(KnownHeader::IfNoneMatch, "\"mismatch\"");
        h.insert(KnownHeader::IfModifiedSince, f.last_modified().as_str());
        assert!(!should_return_304(&h, &f, false));
    }

    #[test]
    fn conditional_304_via_mtime() {
        let mut h = HeaderMap::new();
        let f = fp(10, 1_700_000_500);
        h.insert(
            KnownHeader::IfModifiedSince,
            xorevia_core::util::clock::format_http_date(1_700_000_500).as_str(),
        );
        assert!(should_return_304(&h, &f, false), "等于 mtime 应视为未修改");
        h.insert(
            KnownHeader::IfModifiedSince,
            xorevia_core::util::clock::format_http_date(1_700_000_499).as_str(),
        );
        assert!(!should_return_304(&h, &f, false));
    }

    #[test]
    fn preconditions() {
        let f = fp(5, 100);
        let mut h = HeaderMap::new();
        h.insert(KnownHeader::IfMatch, "\"zzz\"");
        assert!(precondition_failed(&h, &f, false));
        h.insert(KnownHeader::IfMatch, f.etag().as_str());
        assert!(!precondition_failed(&h, &f, false));

        // 转换表示带弱校验器：显式标签一律视为不满足（强比较），只有 `*` 通过
        h.insert(KnownHeader::IfMatch, f.etag().as_str());
        assert!(
            precondition_failed(&h, &f, true),
            "弱校验器不得让 If-Match 通过"
        );
        h.insert(KnownHeader::IfMatch, "*");
        assert!(!precondition_failed(&h, &f, true), "`*` 只依赖资源存在");

        let mut h2 = HeaderMap::new();
        h2.insert(
            KnownHeader::IfUnmodifiedSince,
            xorevia_core::util::clock::format_http_date(50).as_str(),
        );
        assert!(
            precondition_failed(&h2, &f, false),
            "文件比 If-Unmodified-Since 更新 -> 412"
        );
    }

    #[test]
    fn policy_selection() {
        assert_eq!(
            CachePolicy::auto("assets/app.3f2a9c.js"),
            CachePolicy::Immutable
        );
        assert_eq!(CachePolicy::auto("index.html"), CachePolicy::Revalidate);
        assert_eq!(
            CachePolicy::auto("img/logo.png"),
            CachePolicy::MaxAge(Duration::from_secs(3600))
        );
        assert!(CachePolicy::Immutable.header_value().contains("immutable"));
        assert_eq!(CachePolicy::NoStore.header_value(), "no-store");
        assert!(!CachePolicy::NoStore.allow_memory_cache());
        assert!(CachePolicy::Immutable.allow_memory_cache());
    }

    #[test]
    fn vary_is_idempotent_and_case_insensitive() {
        let mut h = HeaderMap::new();
        add_vary(&mut h, "Accept-Encoding");
        add_vary(&mut h, "accept-encoding");
        add_vary(&mut h, "Origin");
        assert_eq!(h.get_all(KnownHeader::Vary).len(), 2);
        let mut star = HeaderMap::new();
        add_vary(&mut star, "*");
        add_vary(&mut star, "Origin");
        assert_eq!(star.get_all(KnownHeader::Vary).len(), 1);
    }

    /// `Vary` 写成多个值行时同样必须幂等（字节级 token 判定，不靠整串相等）。
    #[test]
    fn vary_is_idempotent_across_multiple_value_lines() {
        let mut h = HeaderMap::new();
        h.append(KnownHeader::Vary, "Accept-Encoding");
        h.append(KnownHeader::Vary, "Origin, Cookie");
        add_vary(&mut h, "accept-encoding");
        add_vary(&mut h, "cookie");
        add_vary(&mut h, " Host");
        assert_eq!(h.get_all(KnownHeader::Vary).len(), 3, "只应新增 Host 一行");
        // `*` 出现在任意一行/任意一个 token 位置都不得再追加
        let mut star = HeaderMap::new();
        star.append(KnownHeader::Vary, "Origin, *");
        add_vary(&mut star, "Origin");
        add_vary(&mut star, "Cookie");
        assert_eq!(star.get_all(KnownHeader::Vary).len(), 1);
    }

    /// 预生成 ETag 文本的判定必须与"现算 ETag"逐例一致（条目命中路径用的就是前者）。
    #[test]
    fn precomputed_etag_agrees_with_generated() {
        for weak in [false, true] {
            for tag in ["MATCH", "\"other\"", "*  ", "\"a\", \"b\"", "W/\"weak\""] {
                let mut h = HeaderMap::new();
                h.insert(KnownHeader::IfNoneMatch, tag);
                let f = fp(2048, 1_700_000_000);
                assert_eq!(
                    should_return_304(&h, &f, weak),
                    should_return_304_with_etag(&h, &f, weak, &f.etag()),
                    "If-None-Match {tag:?} weak={weak}"
                );
                h.insert(KnownHeader::IfMatch, tag);
                assert_eq!(
                    precondition_failed(&h, &f, weak),
                    precondition_failed_with_etag(&h, &f, weak, &f.etag()),
                    "If-Match {tag:?} weak={weak}"
                );
            }
            // 非 UTF-8 的校验器标签：两条路径都必须"不匹配"而不是猜
            let mut h = HeaderMap::new();
            h.append(KnownHeader::IfNoneMatch, &[0xffu8, 0xfe][..]);
            let f = fp(1, 1);
            assert!(!should_return_304_with_etag(&h, &f, weak, &f.etag()));
        }
    }

    /// `If-Range` 的 ETag 分支同样吃预生成文本。
    #[test]
    fn if_range_uses_precomputed_etag() {
        let f = fp(9, 1_700_000_000);
        let mut h = HeaderMap::new();
        h.insert(KnownHeader::IfRange, f.etag().as_str());
        assert!(if_range_allows_with_etag(&h, &f, &f.etag()));
        h.insert(KnownHeader::IfRange, "\"other\"");
        assert!(!if_range_allows_with_etag(&h, &f, &f.etag()));
    }

    #[test]
    fn if_range_requires_strong_comparison() {
        // RFC 9110 §13.1.5：If-Range 一律强比较——弱标签不得启用 Range 分片，
        // 否则表示变更后可能拼出内容错位的 206
        let f = fp(9, 1_700_000_000);
        let etag = f.etag();
        let mut h = HeaderMap::new();
        h.insert(KnownHeader::IfRange, format!("W/{etag}").as_str());
        assert!(
            !if_range_allows_with_etag(&h, &f, &etag),
            "弱标签必须拿全量 200，而不是 206 分片"
        );
        // 强标签照常启用分片
        let mut h2 = HeaderMap::new();
        h2.insert(KnownHeader::IfRange, etag.as_str());
        assert!(if_range_allows_with_etag(&h2, &f, &etag));
    }

    #[test]
    fn cache_value_with_extra() {
        let p = CachePolicy::MaxAge(Duration::from_secs(60));
        assert_eq!(
            cache_value_with(&p, Some("must-revalidate")),
            "public, max-age=60, must-revalidate"
        );
        assert_eq!(cache_value_with(&p, None), "public, max-age=60");
    }

    #[test]
    fn if_range_accepts_etag_and_date() {
        let f = fp(9, 1_700_000_000);
        let mut h = HeaderMap::new();
        h.insert(KnownHeader::IfRange, f.etag().as_str());
        assert!(if_range_allows(&h, &f));
        h.insert(KnownHeader::IfRange, "\"other\"");
        assert!(!if_range_allows(&h, &f));
        let mut h2 = HeaderMap::new();
        h2.insert(KnownHeader::IfRange, f.last_modified().as_str());
        assert!(if_range_allows(&h2, &f));
        let mut h3 = HeaderMap::new();
        h3.insert(KnownHeader::IfRange, "garbage");
        assert!(!if_range_allows(&h3, &f));
    }

    #[test]
    fn fingerprint_from_systemtime_truncates_to_seconds() {
        let t = UNIX_EPOCH + Duration::new(1_700_000_000, 999_999_999);
        let f = Fingerprint::of(3, Some(t));
        assert_eq!(f.mtime_secs, 1_700_000_000);
        assert_eq!(
            f.modified_system_time(),
            UNIX_EPOCH + Duration::from_secs(1_700_000_000)
        );
    }

    #[test]
    fn header_helpers_write_bytes() {
        let mut out = Vec::new();
        push_header(&mut out, b"Content-Range", b"bytes 0-1/2");
        push_number(&mut out, 42);
        let text = String::from_utf8(out).unwrap();
        assert_eq!(text, "Content-Range: bytes 0-1/2\r\n42");
        assert_eq!(header_str(&Bytes::from_static(b"abc")), "abc");
        assert_eq!(header_str(&Bytes::from_static(&[0xff])), "");
    }

    #[test]
    fn path_argument_is_used_for_policy_only_via_ext() {
        // 确认带目录的路径也能按扩展名正确判定策略
        assert_eq!(CachePolicy::auto("/assets/x.html"), CachePolicy::Revalidate);
        assert_eq!(
            CachePolicy::auto("/assets/app.1a2b3c4d.js"),
            CachePolicy::Immutable
        );
    }
}
