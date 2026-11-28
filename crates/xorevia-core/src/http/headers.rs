//! 头部容器：`HeaderMap` + 已知头部数值索引。
//!
//! 设计要点：
//! - 头部名以 `HeaderName` 枚举存储，已知头部压成 `u8` 判别值，比较为整数比较；
//! - 头部值为 `Bytes`（指向请求头部原始字节的切片），解析过程零拷贝；
//! - 已知头部查找用首字母分桶索引（`FIRST_BUCKET`），避免每行 40+ 次字符串比较。

use bytes::Bytes;
use std::fmt;

use crate::util::str::{ascii_eq_ignore_case, csv_has_token, i64_to_bytes, trim_ows, u64_to_bytes};

/// 框架需要高频访问的头部，编译期赋序，运行期按 `u8` 判别。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum KnownHeader {
    Accept,
    AcceptEncoding,
    AcceptLanguage,
    AcceptRanges,
    AccessControlRequestHeaders,
    AccessControlRequestMethod,
    Allow,
    Authorization,
    CacheControl,
    Connection,
    ContentDisposition,
    ContentEncoding,
    ContentLength,
    ContentRange,
    ContentType,
    Cookie,
    Date,
    Etag,
    Expect,
    Host,
    IfMatch,
    IfModifiedSince,
    IfNoneMatch,
    IfRange,
    IfUnmodifiedSince,
    KeepAlive,
    LastModified,
    Location,
    Origin,
    Range,
    Referer,
    RetryAfter,
    SecWebSocketAccept,
    SecWebSocketKey,
    SecWebSocketProtocol,
    SecWebSocketVersion,
    Server,
    SetCookie,
    Trailer,
    TransferEncoding,
    Upgrade,
    UserAgent,
    Vary,
    XContentTypeOptions,
    XForwardedFor,
    XForwardedProto,
    XRequestId,
    XRateLimitLimit,
    XRateLimitRemaining,
    XRateLimitReset,
    XXssProtection,
}

/// 已知头部名（RFC 9110 注册名，大小写不敏感匹配）。
const KNOWN_TABLE: &[(KnownHeader, &str)] = &[
    (KnownHeader::Accept, "accept"),
    (KnownHeader::AcceptEncoding, "accept-encoding"),
    (KnownHeader::AcceptLanguage, "accept-language"),
    (KnownHeader::AcceptRanges, "accept-ranges"),
    (
        KnownHeader::AccessControlRequestHeaders,
        "access-control-request-headers",
    ),
    (
        KnownHeader::AccessControlRequestMethod,
        "access-control-request-method",
    ),
    (KnownHeader::Allow, "allow"),
    (KnownHeader::Authorization, "authorization"),
    (KnownHeader::CacheControl, "cache-control"),
    (KnownHeader::Connection, "connection"),
    (KnownHeader::ContentDisposition, "content-disposition"),
    (KnownHeader::ContentEncoding, "content-encoding"),
    (KnownHeader::ContentLength, "content-length"),
    (KnownHeader::ContentRange, "content-range"),
    (KnownHeader::ContentType, "content-type"),
    (KnownHeader::Cookie, "cookie"),
    (KnownHeader::Date, "date"),
    (KnownHeader::Etag, "etag"),
    (KnownHeader::Expect, "expect"),
    (KnownHeader::Host, "host"),
    (KnownHeader::IfMatch, "if-match"),
    (KnownHeader::IfModifiedSince, "if-modified-since"),
    (KnownHeader::IfNoneMatch, "if-none-match"),
    (KnownHeader::IfRange, "if-range"),
    (KnownHeader::IfUnmodifiedSince, "if-unmodified-since"),
    (KnownHeader::KeepAlive, "keep-alive"),
    (KnownHeader::LastModified, "last-modified"),
    (KnownHeader::Location, "location"),
    (KnownHeader::Origin, "origin"),
    (KnownHeader::Range, "range"),
    (KnownHeader::Referer, "referer"),
    (KnownHeader::RetryAfter, "retry-after"),
    (KnownHeader::SecWebSocketAccept, "sec-websocket-accept"),
    (KnownHeader::SecWebSocketKey, "sec-websocket-key"),
    (KnownHeader::SecWebSocketProtocol, "sec-websocket-protocol"),
    (KnownHeader::SecWebSocketVersion, "sec-websocket-version"),
    (KnownHeader::Server, "server"),
    (KnownHeader::SetCookie, "set-cookie"),
    (KnownHeader::Trailer, "trailer"),
    (KnownHeader::TransferEncoding, "transfer-encoding"),
    (KnownHeader::Upgrade, "upgrade"),
    (KnownHeader::UserAgent, "user-agent"),
    (KnownHeader::Vary, "vary"),
    (KnownHeader::XContentTypeOptions, "x-content-type-options"),
    (KnownHeader::XForwardedFor, "x-forwarded-for"),
    (KnownHeader::XForwardedProto, "x-forwarded-proto"),
    (KnownHeader::XRequestId, "x-request-id"),
    (KnownHeader::XRateLimitLimit, "x-ratelimit-limit"),
    (KnownHeader::XRateLimitRemaining, "x-ratelimit-remaining"),
    (KnownHeader::XRateLimitReset, "x-ratelimit-reset"),
    (KnownHeader::XXssProtection, "x-xss-protection"),
];

impl KnownHeader {
    /// 注册名（保持 RFC 大小写形式，输出时直接使用）。
    pub const fn as_str(&self) -> &'static str {
        match self {
            KnownHeader::Accept => "Accept",
            KnownHeader::AcceptEncoding => "Accept-Encoding",
            KnownHeader::AcceptLanguage => "Accept-Language",
            KnownHeader::AcceptRanges => "Accept-Ranges",
            KnownHeader::AccessControlRequestHeaders => "Access-Control-Request-Headers",
            KnownHeader::AccessControlRequestMethod => "Access-Control-Request-Method",
            KnownHeader::Allow => "Allow",
            KnownHeader::Authorization => "Authorization",
            KnownHeader::CacheControl => "Cache-Control",
            KnownHeader::Connection => "Connection",
            KnownHeader::ContentDisposition => "Content-Disposition",
            KnownHeader::ContentEncoding => "Content-Encoding",
            KnownHeader::ContentLength => "Content-Length",
            KnownHeader::ContentRange => "Content-Range",
            KnownHeader::ContentType => "Content-Type",
            KnownHeader::Cookie => "Cookie",
            KnownHeader::Date => "Date",
            KnownHeader::Etag => "ETag",
            KnownHeader::Expect => "Expect",
            KnownHeader::Host => "Host",
            KnownHeader::IfMatch => "If-Match",
            KnownHeader::IfModifiedSince => "If-Modified-Since",
            KnownHeader::IfNoneMatch => "If-None-Match",
            KnownHeader::IfRange => "If-Range",
            KnownHeader::IfUnmodifiedSince => "If-Unmodified-Since",
            KnownHeader::KeepAlive => "Keep-Alive",
            KnownHeader::LastModified => "Last-Modified",
            KnownHeader::Location => "Location",
            KnownHeader::Origin => "Origin",
            KnownHeader::Range => "Range",
            KnownHeader::Referer => "Referer",
            KnownHeader::RetryAfter => "Retry-After",
            KnownHeader::SecWebSocketAccept => "Sec-WebSocket-Accept",
            KnownHeader::SecWebSocketKey => "Sec-WebSocket-Key",
            KnownHeader::SecWebSocketProtocol => "Sec-WebSocket-Protocol",
            KnownHeader::SecWebSocketVersion => "Sec-WebSocket-Version",
            KnownHeader::Server => "Server",
            KnownHeader::SetCookie => "Set-Cookie",
            KnownHeader::Trailer => "Trailer",
            KnownHeader::TransferEncoding => "Transfer-Encoding",
            KnownHeader::Upgrade => "Upgrade",
            KnownHeader::UserAgent => "User-Agent",
            KnownHeader::Vary => "Vary",
            KnownHeader::XContentTypeOptions => "X-Content-Type-Options",
            KnownHeader::XForwardedFor => "X-Forwarded-For",
            KnownHeader::XForwardedProto => "X-Forwarded-Proto",
            KnownHeader::XRequestId => "X-Request-Id",
            KnownHeader::XRateLimitLimit => "X-RateLimit-Limit",
            KnownHeader::XRateLimitRemaining => "X-RateLimit-Remaining",
            KnownHeader::XRateLimitReset => "X-RateLimit-Reset",
            KnownHeader::XXssProtection => "X-XSS-Protection",
        }
    }

    /// 字节形式（响应序列化用，保持注册名大小写）。
    pub fn as_bytes(&self) -> &'static [u8] {
        self.as_str().as_bytes()
    }
}

/// 首字母分桶索引：`FIRST_BUCKET[首字母小写]` 给出 `KNOWN_TABLE` 的候选下标列表。
const BUCKET_WIDTH: usize = 8;
const EMPTY: u8 = u8::MAX;

const fn build_bucket() -> [[u8; BUCKET_WIDTH]; 256] {
    let mut out = [[EMPTY; BUCKET_WIDTH]; 256];
    let mut i = 0;
    while i < KNOWN_TABLE.len() {
        let name = KNOWN_TABLE[i].1.as_bytes();
        let b = (name[0] | 0x20) as usize; // ASCII 字母小写化
        let mut s = 0;
        while s < BUCKET_WIDTH {
            if out[b][s] == EMPTY {
                out[b][s] = i as u8;
                break;
            }
            s += 1;
        }
        i += 1;
    }
    out
}

static FIRST_BUCKET: [[u8; BUCKET_WIDTH]; 256] = build_bucket();

/// 大小写不敏感地把头部名解析为已知判别值。
pub fn known_from_bytes(name: &[u8]) -> Option<KnownHeader> {
    let first = *name.first()?;
    if !first.is_ascii_alphabetic() {
        return None;
    }
    let bucket = FIRST_BUCKET[(first | 0x20) as usize];
    for &idx in bucket.iter() {
        if idx == EMPTY {
            break;
        }
        let (k, s) = KNOWN_TABLE[idx as usize];
        if s.len() == name.len() && ascii_eq_ignore_case(s.as_bytes(), name) {
            return Some(k);
        }
    }
    None
}

/// 头部名：已知（整数判别）或自定义（原始字节）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HeaderName {
    Known(KnownHeader),
    Custom(Bytes),
}

impl HeaderName {
    /// 由原始字节构造：能识别为已知头部则压成判别值。
    pub fn from_raw(raw: Bytes) -> HeaderName {
        match known_from_bytes(raw.as_ref()) {
            Some(k) => HeaderName::Known(k),
            None => HeaderName::Custom(raw),
        }
    }

    pub fn as_bytes(&self) -> &[u8] {
        match self {
            HeaderName::Known(k) => k.as_bytes(),
            HeaderName::Custom(b) => b.as_ref(),
        }
    }

    pub fn as_str(&self) -> &str {
        std::str::from_utf8(self.as_bytes()).unwrap_or("")
    }

    /// 该名字是否等价于给定已知头部。
    #[inline]
    fn is_known(&self, k: KnownHeader) -> bool {
        match self {
            HeaderName::Known(x) => *x == k,
            // 自定义名需字符串比较（少见：客户端用非注册写法）
            HeaderName::Custom(b) => {
                b.len() == k.as_str().len()
                    && ascii_eq_ignore_case(b.as_ref(), k.as_str().as_bytes())
            }
        }
    }

    /// 该名字是否与给定字节名等价。
    #[inline]
    fn matches_bytes(&self, name: &[u8]) -> bool {
        match self {
            HeaderName::Known(k) => {
                k.as_str().len() == name.len() && ascii_eq_ignore_case(k.as_bytes(), name)
            }
            HeaderName::Custom(b) => {
                b.len() == name.len() && ascii_eq_ignore_case(b.as_ref(), name)
            }
        }
    }
}

impl fmt::Display for HeaderName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl From<KnownHeader> for HeaderName {
    fn from(k: KnownHeader) -> HeaderName {
        HeaderName::Known(k)
    }
}

impl<'a> From<&'a str> for HeaderName {
    fn from(s: &'a str) -> HeaderName {
        match known_from_bytes(s.as_bytes()) {
            Some(k) => HeaderName::Known(k),
            // 非常量字符串需拷贝名字（常见于业务自定义头，数量极少）
            None => HeaderName::Custom(Bytes::copy_from_slice(s.as_bytes())),
        }
    }
}

impl From<String> for HeaderName {
    fn from(s: String) -> HeaderName {
        match known_from_bytes(s.as_bytes()) {
            Some(k) => HeaderName::Known(k),
            None => HeaderName::Custom(Bytes::from(s)),
        }
    }
}

impl From<Bytes> for HeaderName {
    fn from(b: Bytes) -> HeaderName {
        HeaderName::from_raw(b)
    }
}

/// 可插入的头部值类型。
pub trait HeaderValueInput: private::Sealed {
    fn into_bytes(self) -> Bytes;
}

impl HeaderValueInput for Bytes {
    fn into_bytes(self) -> Bytes {
        self
    }
}
impl HeaderValueInput for &[u8] {
    fn into_bytes(self) -> Bytes {
        Bytes::copy_from_slice(self)
    }
}
impl HeaderValueInput for &str {
    fn into_bytes(self) -> Bytes {
        // 借用期未知的字符串只能复制。想零分配地写常量头部值（`Connection: close`、
        // `Content-Type` 这类每响应必写的头）请在调用点传 `Bytes::from_static(..)` ——
        // 这里不能另开一个 `&'static str` 的 impl：coherence 认为两者重叠（E0119）。
        Bytes::copy_from_slice(self.as_bytes())
    }
}
impl HeaderValueInput for String {
    fn into_bytes(self) -> Bytes {
        // `Bytes::from(String)` 直接接管已有堆缓冲，不复制
        Bytes::from(self)
    }
}
impl HeaderValueInput for Vec<u8> {
    fn into_bytes(self) -> Bytes {
        Bytes::from(self)
    }
}
impl HeaderValueInput for u64 {
    fn into_bytes(self) -> Bytes {
        // 定容刚好的十进制渲染，取代 `to_string` 的 `format_args` 机制
        u64_to_bytes(self)
    }
}
impl HeaderValueInput for usize {
    fn into_bytes(self) -> Bytes {
        u64_to_bytes(self as u64)
    }
}
impl HeaderValueInput for i64 {
    fn into_bytes(self) -> Bytes {
        i64_to_bytes(self)
    }
}

mod private {
    pub trait Sealed {}
    impl Sealed for bytes::Bytes {}
    impl Sealed for &[u8] {}
    impl Sealed for &str {}
    impl Sealed for String {}
    impl Sealed for Vec<u8> {}
    impl Sealed for u64 {}
    impl Sealed for usize {}
    impl Sealed for i64 {}
}

/// 查找键：字符串或已知头部。
pub trait HeaderLookup: private_lookup::Sealed {
    fn matches(&self, name: &HeaderName) -> bool;

    /// 该键能否定位到"已知头部槽位"（`HeaderMap::first` 的下标）。
    ///
    /// 返回 `Some` 时查找是 O(1)；`None` 表示需要线性扫描（自定义头部名）。
    fn known_slot(&self) -> Option<usize> {
        None
    }
}

impl HeaderLookup for KnownHeader {
    fn matches(&self, name: &HeaderName) -> bool {
        name.is_known(*self)
    }

    #[inline]
    fn known_slot(&self) -> Option<usize> {
        Some(*self as usize)
    }
}

impl HeaderLookup for &str {
    fn matches(&self, name: &HeaderName) -> bool {
        name.matches_bytes(self.as_bytes())
    }

    fn known_slot(&self) -> Option<usize> {
        known_from_bytes(self.as_bytes()).map(|k| k as usize)
    }
}

impl HeaderLookup for &[u8] {
    fn matches(&self, name: &HeaderName) -> bool {
        name.matches_bytes(self)
    }

    fn known_slot(&self) -> Option<usize> {
        known_from_bytes(self).map(|k| k as usize)
    }
}

impl HeaderLookup for &HeaderName {
    fn matches(&self, name: &HeaderName) -> bool {
        name.matches_bytes(self.as_bytes())
    }

    fn known_slot(&self) -> Option<usize> {
        match **self {
            HeaderName::Known(k) => Some(k as usize),
            HeaderName::Custom(_) => None,
        }
    }
}

impl HeaderLookup for HeaderName {
    fn matches(&self, name: &HeaderName) -> bool {
        name.matches_bytes(self.as_bytes())
    }

    fn known_slot(&self) -> Option<usize> {
        match *self {
            HeaderName::Known(k) => Some(k as usize),
            HeaderName::Custom(_) => None,
        }
    }
}

mod private_lookup {
    pub trait Sealed {}
    impl Sealed for crate::http::headers::KnownHeader {}
    impl Sealed for &str {}
    impl Sealed for &[u8] {}
    impl Sealed for &crate::http::headers::HeaderName {}
    impl Sealed for crate::http::headers::HeaderName {}
}

/// 已知头部槽位数上界：以 `KNOWN_TABLE` 长度为界，越界的判别值退化为线性扫描。
const KNOWN_COUNT: usize = KNOWN_TABLE.len();
/// 空槽标记（同时限制可被索引的条目数为 `u16::MAX`）。
const NO_SLOT: u16 = u16::MAX;

/// 头部集合。保持插入顺序，允许同名多值（如 `Set-Cookie`、`Vary`）。
#[derive(Clone)]
pub struct HeaderMap {
    entries: Vec<(HeaderName, Bytes)>,
    /// `KnownHeader` 判别值 → `entries` 中**首个**同名条目的下标，把已知头部查找降为 O(1)。
    ///
    /// 只在纯追加路径增量维护；任何会让下标漂移的操作（`insert` / `remove` / `retain`）
    /// 之后整表重建。查找命中后仍会用 `matches` 复核，槽位过期只会退化为扫描，不会读错值。
    first: [u16; KNOWN_COUNT],
}

impl Default for HeaderMap {
    fn default() -> HeaderMap {
        HeaderMap::new()
    }
}

impl HeaderMap {
    pub fn new() -> HeaderMap {
        HeaderMap {
            entries: Vec::new(),
            first: [NO_SLOT; KNOWN_COUNT],
        }
    }

    pub fn with_capacity(n: usize) -> HeaderMap {
        HeaderMap {
            entries: Vec::with_capacity(n),
            first: [NO_SLOT; KNOWN_COUNT],
        }
    }

    /// 追加一个条目后登记槽位（仅首个同名条目占位）。
    #[inline]
    fn note_slot(&mut self, known: Option<KnownHeader>, at: usize) {
        if let Some(k) = known
            && at < NO_SLOT as usize
        {
            let idx = k as usize;
            if idx < KNOWN_COUNT && self.first[idx] == NO_SLOT {
                self.first[idx] = at as u16;
            }
        }
    }

    /// 全表重建槽位：结构变动（删除/覆盖/过滤）后调用，O(n)。
    fn rebuild_slots(&mut self) {
        for s in self.first.iter_mut() {
            *s = NO_SLOT;
        }
        // 直接写 `self.first` 字段：与只读的 `self.entries` 是不相交借用，
        // 改成调用 `note_slot` 反而会因 &mut self 冲突编译不过。
        for (i, (n, _)) in self.entries.iter().enumerate() {
            let HeaderName::Known(k) = n else { continue };
            let idx = *k as usize;
            if i < NO_SLOT as usize && idx < KNOWN_COUNT && self.first[idx] == NO_SLOT {
                self.first[idx] = i as u16;
            }
        }
    }

    /// 定位首个匹配条目的下标：已知头部走槽位，未命中再线性扫描。
    fn lookup(&self, name: &impl HeaderLookup) -> Option<usize> {
        if let Some(slot) = name.known_slot()
            && slot < KNOWN_COUNT
        {
            let at = self.first[slot];
            if at != NO_SLOT {
                let i = at as usize;
                if i < self.entries.len() && name.matches(&self.entries[i].0) {
                    return Some(i);
                }
            }
        }
        self.entries.iter().position(|(n, _)| name.matches(n))
    }

    /// 与 `lookup` 同义，但键是已知的 `HeaderName`（同名判定走整数比较，不走字节）。
    fn index_of(&self, known: Option<KnownHeader>, name: &HeaderName) -> Option<usize> {
        if let Some(k) = known {
            let idx = k as usize;
            if idx < KNOWN_COUNT {
                let at = self.first[idx];
                if at != NO_SLOT {
                    let i = at as usize;
                    if i < self.entries.len() && self.entries[i].0.matches_name(name) {
                        return Some(i);
                    }
                }
                return self.entries.iter().position(|(n, _)| n.matches_name(name));
            }
        }
        self.entries.iter().position(|(n, _)| n.matches_name(name))
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// 插入：替换同名全部旧值，并把该值放到同名首个位置。
    pub fn insert(
        &mut self,
        name: impl Into<HeaderName>,
        value: impl HeaderValueInput,
    ) -> Option<Bytes> {
        let name = name.into();
        let value = value.into_bytes();
        let known = match &name {
            HeaderName::Known(k) => Some(*k),
            HeaderName::Custom(_) => None,
        };
        // 常见路径：表里没有同名条目（服务端补头基本都是"有则跳过/无则写入"），
        // 此时不需要 retain，也就不会让后续条目下标漂移。
        if self.index_of(known, &name).is_none() {
            let at = self.entries.len();
            self.entries.push((name, value));
            self.note_slot(known, at);
            return None;
        }
        let mut old = None;
        self.entries.retain(|(n, v)| {
            if n.matches_name(&name) {
                old = Some(v.clone());
                false
            } else {
                true
            }
        });
        self.entries.push((name, value));
        // retain 让下标整体前移，槽位只能整表重建
        self.rebuild_slots();
        old
    }

    /// 追加同名值（不清空旧值）。
    pub fn append(&mut self, name: impl Into<HeaderName>, value: impl HeaderValueInput) {
        let name = name.into();
        let known = match &name {
            HeaderName::Known(k) => Some(*k),
            HeaderName::Custom(_) => None,
        };
        let at = self.entries.len();
        self.entries.push((name, value.into_bytes()));
        self.note_slot(known, at);
    }

    /// 不存在时插入，返回是否写入。
    pub fn insert_if_absent(
        &mut self,
        name: impl Into<HeaderName> + HeaderLookup + Copy,
        value: impl HeaderValueInput,
    ) -> bool {
        if self.get(name).is_some() {
            false
        } else {
            self.append(name, value);
            true
        }
    }

    pub fn remove(&mut self, name: impl HeaderLookup) -> Option<Bytes> {
        let idx = self.lookup(&name)?;
        let removed = self.entries.remove(idx).1;
        // 删除会前移后续下标
        self.rebuild_slots();
        Some(removed)
    }

    pub fn remove_all(&mut self, name: impl HeaderLookup) -> usize {
        let before = self.entries.len();
        self.entries.retain(|(n, _)| !name.matches(n));
        let removed = before - self.entries.len();
        if removed > 0 {
            self.rebuild_slots();
        }
        removed
    }

    pub fn contains(&self, name: impl HeaderLookup) -> bool {
        self.lookup(&name).is_some()
    }

    /// 首个匹配值（字节）。
    pub fn get(&self, name: impl HeaderLookup) -> Option<&[u8]> {
        self.lookup(&name).map(|i| self.entries[i].1.as_ref())
    }

    /// 首个匹配值的 `Bytes` 克隆（引用计数递增，无内存拷贝）。
    pub fn get_bytes(&self, name: impl HeaderLookup) -> Option<Bytes> {
        self.lookup(&name).map(|i| self.entries[i].1.clone())
    }

    /// 首个匹配值按 UTF-8 读取，非法字节用替换符。
    pub fn get_str(&self, name: impl HeaderLookup) -> Option<std::borrow::Cow<'_, str>> {
        self.get(name).map(|b| {
            std::str::from_utf8(b)
                .map(std::borrow::Cow::Borrowed)
                .unwrap_or_else(|_| String::from_utf8_lossy(b))
        })
    }

    /// `Content-Length` 的数值形式。
    pub fn content_length(&self) -> Option<u64> {
        // 与解析器 parse_content_length 同口径：只吞 HTTP OWS，不吞 Unicode
        // 空白，避免两条路径对同一头值给出不同分帧结论。
        let v = trim_ows(self.get(KnownHeader::ContentLength)?);
        std::str::from_utf8(v).ok()?.parse::<u64>().ok()
    }

    /// `Transfer-Encoding` 合并后是否构成合法的 chunked 分帧。
    ///
    /// RFC 9112 §6.1：多条同名 TE 头按序合并成一个编码列表，`chunked`
    /// 必须恰好出现一次。只看第一条的话，`chunked` + `gzip` 两行会被判成
    /// chunked，与把重复 TE 合并解析的对端产生分帧口径差（走私前置条件）。
    /// 任何非 chunked/trailers 编码、重复 chunked、空 token 都判为 false，
    /// 由调用方按"无法定框"拒绝（fail-closed）。
    ///
    /// 零分配：每请求都会走一次（报体规划）。
    pub fn is_chunked(&self) -> bool {
        let mut saw_chunked = false;
        for (n, v) in &self.entries {
            if !n.is_known(KnownHeader::TransferEncoding) {
                continue;
            }
            for token in v.as_ref().split(|b| *b == b',') {
                let t = trim_ows(token);
                if t.is_empty() {
                    return false;
                }
                if t.eq_ignore_ascii_case(b"chunked") {
                    if saw_chunked {
                        return false; // chunked 只能出现一次
                    }
                    saw_chunked = true;
                } else if !t.eq_ignore_ascii_case(b"trailers") {
                    return false;
                }
            }
        }
        saw_chunked
    }

    /// `Connection` 头是否包含给定 token（如 `close` / `keep-alive` / `upgrade`）。
    ///
    /// 两条理由决定了实现形态：
    /// 1. **必须零分配** —— 连接层的复用判定与升级判定各调一次，每请求两次，
    ///    旧实现在这里白白产生 1–2 次堆分配，纯粹为了测一个 token；
    /// 2. **必须看全部同名值** —— `HeaderMap` 允许 `Connection` 出现多次，
    ///    只读首值会让 `Connection: keep-alive` + `Connection: close` 的组合
    ///    漏掉后到的 `close`（对端提前关连接、我们却继续复用）。
    ///
    /// `token` 为 ASCII 字面量；非法 UTF-8 的头部值一律判为不匹配（见
    /// `util::str::ascii_token_eq`），不 panic、不猜解。
    pub fn connection_has(&self, token: &str) -> bool {
        let token = token.as_bytes();
        self.entries
            .iter()
            .any(|(n, v)| n.is_known(KnownHeader::Connection) && csv_has_token(v.as_ref(), token))
    }

    /// 全部同名值。
    pub fn get_all(&self, name: impl HeaderLookup) -> Vec<&[u8]> {
        self.entries
            .iter()
            .filter(|(n, _)| name.matches(n))
            .map(|(_, v)| v.as_ref())
            .collect()
    }

    pub fn iter(&self) -> impl Iterator<Item = (&HeaderName, &[u8])> {
        self.entries.iter().map(|(n, v)| (n, v.as_ref()))
    }

    /// 供解析器直接压入（避免重复的已知头部识别开销由调用方完成）。
    pub(crate) fn push_parsed(&mut self, name: HeaderName, value: Bytes) {
        let known = match &name {
            HeaderName::Known(k) => Some(*k),
            HeaderName::Custom(_) => None,
        };
        let at = self.entries.len();
        self.entries.push((name, value));
        self.note_slot(known, at);
    }

    pub fn clear(&mut self) {
        self.entries.clear();
        for s in self.first.iter_mut() {
            *s = NO_SLOT;
        }
    }

    /// 按名字（大小写不敏感）删除并以迭代方式重写剩余头部，用于序列化前的合并处理。
    pub fn retain<F: FnMut(&HeaderName, &Bytes) -> bool>(&mut self, mut f: F) {
        self.entries.retain(|(n, v)| f(n, v));
        self.rebuild_slots();
    }
}

impl HeaderName {
    /// 同名判定（内部使用：已知头部为整数比较）。
    #[inline]
    fn matches_name(&self, other: &HeaderName) -> bool {
        match (self, other) {
            (HeaderName::Known(a), HeaderName::Known(b)) => a == b,
            _ => self.matches_bytes(other.as_bytes()),
        }
    }
}

/// 迭代 `(&HeaderName, &[u8])` 的别名，保持 `http::mod` 导出稳定。
pub type HeaderValueIter<'a> = std::slice::Iter<'a, (HeaderName, Bytes)>;

impl fmt::Debug for HeaderMap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut d = f.debug_map();
        for (n, v) in &self.entries {
            d.entry(&n.as_str(), &String::from_utf8_lossy(v));
        }
        d.finish()
    }
}

impl FromIterator<(HeaderName, Bytes)> for HeaderMap {
    fn from_iter<T: IntoIterator<Item = (HeaderName, Bytes)>>(iter: T) -> HeaderMap {
        let mut m = HeaderMap {
            entries: iter.into_iter().collect(),
            first: [NO_SLOT; KNOWN_COUNT],
        };
        m.rebuild_slots();
        m
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_lookup_is_case_insensitive() {
        assert_eq!(
            known_from_bytes(b"Content-Length"),
            Some(KnownHeader::ContentLength)
        );
        assert_eq!(
            known_from_bytes(b"CONTENT-LENGTH"),
            Some(KnownHeader::ContentLength)
        );
        assert_eq!(
            known_from_bytes(b"content-length"),
            Some(KnownHeader::ContentLength)
        );
        assert_eq!(known_from_bytes(b"ETag"), Some(KnownHeader::Etag));
        assert_eq!(known_from_bytes(b"x-custom"), None);
        assert_eq!(known_from_bytes(b""), None);
        // 每个已知头部都能被反解
        for (k, s) in KNOWN_TABLE {
            assert_eq!(
                &known_from_bytes(s.as_bytes()).unwrap_or(*k),
                k,
                "failed for {s}"
            );
            // 注册名大写形式也应识别
            let up = s.to_ascii_uppercase();
            assert_eq!(known_from_bytes(up.as_bytes()), Some(*k), "failed for {up}");
        }
    }

    #[test]
    fn insert_replaces_and_keeps_order() {
        let mut h = HeaderMap::new();
        h.append("x-a", "1");
        h.append(
            KnownHeader::ContentType,
            Bytes::from_static(b"application/json"),
        );
        assert_eq!(h.len(), 2);
        let old = h.insert(KnownHeader::ContentType, "text/plain");
        assert_eq!(old, Some(Bytes::from_static(b"application/json")));
        assert_eq!(
            h.get(KnownHeader::ContentType),
            Some(b"text/plain".as_slice())
        );
        assert_eq!(h.get("X-A"), Some(b"1".as_slice()));
        assert_eq!(h.content_length(), None);
    }

    #[test]
    fn content_length_and_chunked() {
        let mut h = HeaderMap::new();
        h.insert(KnownHeader::ContentLength, 42u64);
        assert_eq!(h.content_length(), Some(42));
        h.insert(KnownHeader::TransferEncoding, "chunked");
        assert!(h.is_chunked());
        // C-59：合并口径下非 chunked/trailers 编码一律判 false
        //（"gzip, chunked" 在请求里也是 400——与 nginx 同款）
        h.insert(KnownHeader::TransferEncoding, "gzip, chunked");
        assert!(!h.is_chunked());
        h.insert(KnownHeader::TransferEncoding, "chunked, gzip");
        assert!(!h.is_chunked());
    }

    /// 数值头部值必须渲染成与 `to_string()` **逐字节相同**的输出
    /// （改走 `push_u64` 同源渲染后，这条就是"客户端看到的头没变"的闸门）。
    #[test]
    fn numeric_values_match_to_string_bytes() {
        let mut h = HeaderMap::new();
        for n in [
            0u64,
            1,
            9,
            10,
            99,
            100,
            1169,
            u64::from(u32::MAX),
            10u64.pow(18),
            u64::MAX,
        ] {
            h.insert(KnownHeader::ContentLength, n);
            assert_eq!(
                h.get(KnownHeader::ContentLength),
                Some(n.to_string().as_bytes())
            );
            assert_eq!(h.content_length(), Some(n));
        }
        h.insert(KnownHeader::XRateLimitRemaining, 7usize);
        assert_eq!(
            h.get(KnownHeader::XRateLimitRemaining),
            Some(b"7".as_slice())
        );
        for n in [0i64, 1, -1, 500, -500, i64::MIN, i64::MAX] {
            h.insert(KnownHeader::RetryAfter, n);
            assert_eq!(
                h.get(KnownHeader::RetryAfter),
                Some(n.to_string().as_bytes())
            );
        }
    }

    #[test]
    fn connection_tokens() {
        let mut h = HeaderMap::new();
        h.insert(KnownHeader::Connection, "Keep-Alive, Upgrade");
        assert!(h.connection_has("upgrade"));
        assert!(!h.connection_has("close"));
    }

    /// `Connection` 的 token 判定是不可信输入上的热路径（每请求两次），
    /// 必须在不分配的前提下正确处理畸形与大小写混杂的输入。
    #[test]
    fn connection_token_scan_is_ascii_insensitive_and_fails_closed() {
        let has = |raw: &[u8], token: &str| {
            let mut h = HeaderMap::new();
            h.append(KnownHeader::Connection, raw);
            h.connection_has(token)
        };

        // 混合大小写 / 尾部多余 token / OWS 填充
        assert!(has(b"CLOSE", "close"));
        assert!(has(b"clOSe", "close"));
        assert!(has(b"  close ", "close"));
        assert!(has(b"\tclose\t, keep-alive", "close"));
        assert!(has(b"keep-alive,close", "close"));
        assert!(has(b"close, x", "close"));
        assert!(has(b"x, close", "close"));
        assert!(has(b"UPGRADE, keep-alive", "upgrade"));
        assert!(has(b"te, trailer", "trailer"));
        assert!(has(b"TE", "te"));

        // 未知 token 不影响其它判定，也不会被误认
        assert!(!has(b"weird, whatever", "close"));
        assert!(has(b"weird, whatever", "weird"));

        // 部分匹配绝不能算命中（历史事故点：`keepalive` 被当成 `keep-alive`）
        assert!(!has(b"keepalive", "keep-alive"));
        assert!(!has(b"keep-alive", "close"));
        assert!(!has(b"closely", "close"));
        assert!(!has(b"close2", "close"));
        assert!(!has(b"", "close"));
        assert!(!has(b",", "close"));

        // 非法 UTF-8：不 panic，且脏段一律判为不匹配（宁可忽略，不猜客户端意图）
        assert!(!has(b"cl\xf3se", "close"));
        assert!(!has(b"\xff\xfe", "close"));
        assert!(!has(b"close\xff", "close"));
        assert!(!has(b"\xff\xfe, x", "close"));
        // 同一条里的好 token 不受脏段影响
        assert!(has(b"upgrade,\xff\xfe", "upgrade"));
        // 空 token 只能匹配空段，绝不能匹配任何东西的实际值
        assert!(!has(b"close", ""));
        assert!(has(b" , ", "")); // 纯 OWS 段就是空 token（RFC 允许，无害）
    }

    /// 同名多个 `Connection` 值必须**全部**参与判定：只看首值会让
    /// `keep-alive` + `close` 的组合漏掉关闭意图（对端已关、我们还在复用）。
    #[test]
    fn connection_has_scans_every_same_name_value() {
        let mut h = HeaderMap::new();
        h.append(KnownHeader::Connection, "keep-alive");
        h.append(KnownHeader::Connection, "close");
        assert!(h.connection_has("keep-alive"));
        assert!(h.connection_has("close"));
        // 自定义写法的 `Connection` 名同样要认（`HeaderName::Custom`）
        let mut raw = HeaderMap::new();
        raw.append(
            HeaderName::from_raw(Bytes::from_static(b"COnNECTION")),
            "close",
        );
        assert!(raw.connection_has("close"));
    }

    /// `Transfer-Encoding` 合并扫描（C-59）：全部 token ∈ {chunked, trailers}
    /// 且 chunked 恰好一次才算 chunked，与 `Connection` 共用同一套零分配扫描语义。
    #[test]
    fn chunked_scan_has_no_lossy_lowercase() {
        let has = |raw: &[u8]| {
            let mut h = HeaderMap::new();
            h.append(KnownHeader::TransferEncoding, raw);
            h.is_chunked()
        };
        assert!(has(b"chunked"));
        assert!(has(b" CHUNKED "));
        assert!(has(b"trailers, chunked"));
        assert!(has(b"chunked, trailers"));
        // 合并列表里任何非 chunked/trailers 编码 → 判 false（plan_body 400）
        assert!(!has(b"gzip, chunked"));
        assert!(!has(b"gzip,deflate,chunked"));
        assert!(!has(b"chunked, gzip"));
        // chunked 只能出现一次
        assert!(!has(b"chunked, chunked"));
        // 尾随逗号：空 token 判 false
        assert!(!has(b"gzip, chunked,"));
        assert!(!has(b"chunked,"));
        assert!(!has(b""));
        // 非法 UTF-8 / 变形大小写不得被"猜"成 chunked
        assert!(!has(b"chunke\xffd"));
        assert!(!has(b"chunke"));
    }

    #[test]
    fn multi_value_headers() {
        let mut h = HeaderMap::new();
        h.append(KnownHeader::SetCookie, "a=1");
        h.append(KnownHeader::SetCookie, "b=2");
        assert_eq!(h.get_all(KnownHeader::SetCookie).len(), 2);
        assert_eq!(
            h.remove(KnownHeader::SetCookie),
            Some(Bytes::from_static(b"a=1"))
        );
        assert_eq!(h.len(), 1);
    }

    #[test]
    fn custom_name_preserves_bytes() {
        let n: HeaderName = "X-Custom-Thing".into();
        assert!(matches!(n, HeaderName::Custom(_)));
        assert_eq!(n.as_str(), "X-Custom-Thing");
        let mut h = HeaderMap::new();
        h.append(n, "v");
        assert_eq!(h.get("x-custom-thing"), Some(b"v".as_slice()));
    }

    #[test]
    fn insert_if_absent_does_not_overwrite() {
        let mut h = HeaderMap::new();
        h.insert(KnownHeader::Server, "xorevia");
        assert!(!h.insert_if_absent(KnownHeader::Server, "other"));
        assert_eq!(h.get(KnownHeader::Server), Some(b"xorevia".as_slice()));
        assert!(h.insert_if_absent(KnownHeader::Vary, "Accept-Encoding"));
        assert_eq!(h.len(), 2);
    }

    /// 槽位索引必须与"线性扫描首个匹配"完全一致 —— 混合增删改之后仍然一致。
    #[test]
    fn slot_index_agrees_with_linear_scan() {
        let mut h = HeaderMap::new();
        h.append(KnownHeader::SetCookie, "a=1");
        h.append(KnownHeader::SetCookie, "b=2");
        h.append(KnownHeader::Vary, "Accept-Encoding");
        h.append(HeaderName::from_raw(Bytes::from_static(b"x-foo")), "1");
        h.append(HeaderName::from_raw(Bytes::from_static(b"x-foo")), "2");
        h.append(KnownHeader::ContentLength, "7");

        let check = |m: &HeaderMap, tag: &str| {
            for (k, _) in KNOWN_TABLE {
                let by_slot = m.get(*k);
                let by_scan = m.iter().find(|(n, _)| n.is_known(*k)).map(|(_, v)| v);
                assert_eq!(by_slot, by_scan, "{tag}: {k:?}");
            }
            // 自定义名同样要与扫描一致
            assert_eq!(
                m.get("x-foo").is_some(),
                m.iter().any(|(n, _)| n.as_str() == "x-foo"),
                "{tag}: x-foo"
            );
        };

        check(&h, "append 后");
        // 同名首个值应被返回（槽位指向第一个条目）
        assert_eq!(h.get(KnownHeader::SetCookie), Some(b"a=1".as_slice()));
        assert_eq!(h.get_all(KnownHeader::SetCookie).len(), 2);

        // insert 覆盖全部同名值 → 只剩新值，且槽位指向它
        h.insert(KnownHeader::SetCookie, "c=3");
        assert_eq!(h.get(KnownHeader::SetCookie), Some(b"c=3".as_slice()));
        assert_eq!(h.get_all(KnownHeader::SetCookie).len(), 1);
        check(&h, "insert 后");

        // 删除会前移下标：后面的条目不得读到旧位置
        h.remove(KnownHeader::Vary);
        h.remove(KnownHeader::ContentLength);
        check(&h, "remove 后");
        assert_eq!(h.content_length(), None);

        // retain（序列化前的合并路径）同样要重建
        h.retain(|n, _| n.as_str() != "x-foo");
        check(&h, "retain 后");
        assert_eq!(h.get("x-foo"), None);

        // clear 之后所有槽位必须复位，避免读到悬挂下标
        h.clear();
        check(&h, "clear 后");
        assert_eq!(h.get(KnownHeader::SetCookie), None);
    }
}
