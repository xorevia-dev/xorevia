//! URI：请求目标的解析与访问。
//!
//! 支持 origin-form（`/a/b?c=1`）、absolute-form（`http://host/a`）、
//! authority-form（`host:443`，CONNECT）与 `*`（OPTIONS）。
//! 所有子字段均为对同一 `Bytes` 的切片，解析零额外拷贝。

use bytes::Bytes;
use std::borrow::Cow;

use crate::util::str::percent_decode_bytes;

/// 请求目标。
#[derive(Clone, Debug)]
pub struct Uri {
    scheme: Option<Bytes>,
    authority: Option<Bytes>,
    path: Bytes,
    query: Option<Bytes>,
    /// `*`（OPTIONS *）
    star: bool,
}

impl Uri {
    /// 解析请求目标字节。非法字符（控制字符、空格）返回 `None`。
    pub fn parse(raw: Bytes) -> Option<Uri> {
        let bytes = raw.as_ref();
        // 请求目标必须是合法 UTF-8：下游多处把 path/query 当 `&str` 用
        // （`path()` / `query()` 失败时退回 "/"/空串），若允许非法字节，
        // 两个不同的请求会在缓存键、日志与自述接口里折叠成同一个值。
        // 与 NUL / 控制字节一样在解析期拒绝，而不是让消费方各自猜。
        if bytes.is_empty()
            || bytes.iter().any(|b| *b <= b' ' || *b == 0x7f)
            || std::str::from_utf8(bytes).is_err()
        {
            return None;
        }
        if bytes == b"*" {
            return Some(Uri {
                scheme: None,
                authority: None,
                path: Bytes::from_static(b"*"),
                query: None,
                star: true,
            });
        }

        let mut rest_start = 0usize;
        let mut scheme = None;
        // scheme 只能出现在目标开头（`scheme "://" authority path`）。
        // 旧实现在整个目标里搜 "://"，于是 `/search?next=https://x` 被当成
        // 绝对形式、scheme 段 `/search?next=https` 非法 → 合法查询串 400。
        // 这里只看第一段：遇到 '/' '?' '#' 就说明已经不是 scheme 了。
        if bytes.first().is_some_and(u8::is_ascii_alphabetic) {
            let colon = bytes
                .iter()
                .position(|b| matches!(*b, b':' | b'/' | b'?' | b'#'))
                .unwrap_or(bytes.len());
            if bytes.get(colon) == Some(&b':')
                && bytes.get(colon + 1..colon + 3) == Some(b"//")
            {
                let s = &bytes[..colon];
                if !is_valid_scheme(s) {
                    return None;
                }
                scheme = Some(raw.slice(0..colon));
                rest_start = colon + 3;
            }
        }

        let mut authority = None;
        if scheme.is_some() {
            let end = bytes[rest_start..]
                .iter()
                .position(|b| *b == b'/' || *b == b'?' || *b == b'#')
                .map(|p| rest_start + p)
                .unwrap_or(bytes.len());
            if end == rest_start {
                return None; // 空 authority
            }
            authority = Some(raw.slice(rest_start..end));
            rest_start = end;
        }

        // 剩余部分：path [ "?" query ] [ "#" fragment ]
        let path_end = bytes[rest_start..]
            .iter()
            .position(|b| *b == b'?' || *b == b'#')
            .map(|p| rest_start + p)
            .unwrap_or(bytes.len());
        let mut path = raw.slice(rest_start..path_end);
        if scheme.is_some() && path.is_empty() {
            // absolute-form 允许 `http://host` 等价于 `http://host/`
            path = Bytes::from_static(b"/");
        }
        if authority.is_none() && scheme.is_none() && !path.starts_with(b"/") {
            // 非 origin-form 且非 absolute-form：只允许 authority-form（无 path）
            if path.contains(&b'/') || path.is_empty() {
                return None;
            }
        }

        let mut query = None;
        if bytes.get(path_end) == Some(&b'?') {
            let q_start = path_end + 1;
            let q_end = bytes[q_start..]
                .iter()
                .position(|b| *b == b'#')
                .map(|p| q_start + p)
                .unwrap_or(bytes.len());
            query = Some(raw.slice(q_start..q_end));
        }

        Some(Uri {
            scheme,
            authority,
            path,
            query,
            star: false,
        })
    }

    /// 便捷构造（测试与内部重定向用）。
    pub fn from_path(path: &str) -> Uri {
        Uri {
            scheme: None,
            authority: None,
            path: Bytes::copy_from_slice(path.as_bytes()),
            query: None,
            star: false,
        }
    }

    /// 便捷构造：`/path?query`（按第一个 `?` 切分，不做 percent 解码）。
    ///
    /// 反代路径改写（`proxy_pass` 带 URI）用它一次成型，避免先建 path 再补查询串。
    pub fn from_path_and_query(raw: &str) -> Uri {
        let (path, query) = match raw.find('?') {
            Some(i) => (
                &raw[..i],
                Some(Bytes::copy_from_slice(&raw.as_bytes()[i + 1..])),
            ),
            None => (raw, None),
        };
        Uri {
            scheme: None,
            authority: None,
            path: Bytes::copy_from_slice(path.as_bytes()),
            query,
            star: false,
        }
    }

    #[inline]
    pub fn is_star(&self) -> bool {
        self.star
    }

    #[inline]
    pub fn scheme(&self) -> Option<&str> {
        self.scheme
            .as_ref()
            .and_then(|b| std::str::from_utf8(b).ok())
    }

    #[inline]
    pub fn authority_str(&self) -> Option<&str> {
        self.authority
            .as_ref()
            .and_then(|b| std::str::from_utf8(b).ok())
    }

    /// 原始路径（未 percent 解码）。
    #[inline]
    pub fn path(&self) -> &str {
        std::str::from_utf8(&self.path).unwrap_or("/")
    }

    #[inline]
    pub fn path_bytes(&self) -> &[u8] {
        &self.path
    }

    /// percent 解码后的路径；无转义时零拷贝。
    pub fn decoded_path(&self) -> Cow<'_, str> {
        crate::util::str::percent_decode_str(&self.path)
    }

    #[inline]
    pub fn query(&self) -> Option<&str> {
        self.query
            .as_ref()
            .and_then(|b| std::str::from_utf8(b).ok())
    }

    #[inline]
    pub fn query_bytes(&self) -> Option<&[u8]> {
        self.query.as_ref().map(|b| b.as_ref())
    }

    /// `path?query` 形式（重定向 Location 拼装用）。
    pub fn path_and_query(&self) -> String {
        let path = self.path();
        let Some(q) = self.query.as_ref() else {
            return path.to_string();
        };
        let query = utf8_or_empty(q);
        // 重定向与缓存键都会高频调用；按精确总长一次分配，避免 `format!`
        // 为参数格式化和容量估算付出的额外分支。
        let mut out = String::with_capacity(path.len() + 1 + query.len());
        out.push_str(path);
        out.push('?');
        out.push_str(query);
        out
    }

    /// 完整重建串。
    pub fn full(&self) -> String {
        let mut s = String::with_capacity(32);
        if let Some(sc) = self.scheme() {
            s.push_str(sc);
            s.push_str("://");
        }
        if let Some(a) = self.authority_str() {
            s.push_str(a);
        }
        s.push_str(self.path());
        if let Some(q) = self.query() {
            s.push('?');
            s.push_str(q);
        }
        s
    }

    /// query 键值对迭代（`+` 视为空格，键值均 percent 解码）。
    pub fn query_pairs(&self) -> QueryPairs<'_> {
        QueryPairs {
            rest: self.query_bytes().unwrap_or(b""),
            done: self.query.is_none(),
        }
    }

    /// 由键值对反构 query URI（内部重定向/测试用）。
    pub fn from_pairs<'a, I: IntoIterator<Item = (&'a str, &'a str)>>(pairs: I) -> Uri {
        let mut s = String::from("/?");
        for (i, (k, v)) in pairs.into_iter().enumerate() {
            if i > 0 {
                s.push('&');
            }
            s.push_str(&percent_encode(k));
            s.push('=');
            s.push_str(&percent_encode(v));
        }
        Uri::parse(Bytes::from(s)).unwrap_or_else(|| Uri::from_path("/"))
    }
}

impl std::fmt::Display for Uri {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.full())
    }
}

fn utf8_or_empty(b: &[u8]) -> &str {
    std::str::from_utf8(b).unwrap_or("")
}

fn is_valid_scheme(s: &[u8]) -> bool {
    let Some((&first, rest)) = s.split_first() else {
        return false;
    };
    first.is_ascii_alphabetic()
        && rest
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'+' || *b == b'-' || *b == b'.')
}

/// query string 的键值对惰性迭代器。
pub struct QueryPairs<'a> {
    rest: &'a [u8],
    done: bool,
}

impl<'a> Iterator for QueryPairs<'a> {
    /// (键, 值)，均为解码后的 `Cow<str>`
    type Item = (Cow<'a, str>, Cow<'a, str>);

    fn next(&mut self) -> Option<Self::Item> {
        // 跳过空段（`a=1&&b=2`）必须用**循环**，不能递归：`?&&&&…` 的段数由
        // `max_uri_bytes`（默认 12 KiB）决定，递归深度可达上万层，而工作线程栈
        // 只有 2 MiB（`xorevia-rt` 的 `thread_stack_size`）。栈溢出是 abort，
        // `CatchPanic` 拦不住——一个未授权请求就能带走整个进程。
        loop {
            if self.done || self.rest.is_empty() {
                return None;
            }
            let (pair, rest) = match self.rest.iter().position(|b| *b == b'&') {
                Some(idx) => (&self.rest[..idx], &self.rest[idx + 1..]),
                None => (self.rest, &self.rest[self.rest.len()..]),
            };
            self.rest = rest;
            if pair.is_empty() {
                continue; // 空段：继续下一段
            }
            let (k, v) = match pair.iter().position(|b| *b == b'=') {
                Some(idx) => (&pair[..idx], &pair[idx + 1..]),
                None => (pair, &[][..]),
            };
            return Some((decode_form(k), decode_form(v)));
        }
    }
}

fn decode_form(b: &[u8]) -> Cow<'_, str> {
    // 无转义时零拷贝借用
    if !b.contains(&b'%') && !b.contains(&b'+') {
        return Cow::Borrowed(std::str::from_utf8(b).unwrap_or(""));
    }
    let mut out = Vec::with_capacity(b.len());
    crate::util::str::percent_decode_bytes_into(b, true, &mut out);
    match String::from_utf8(out) {
        Ok(s) => Cow::Owned(s),
        Err(e) => Cow::Owned(String::from_utf8_lossy(e.as_bytes()).into_owned()),
    }
}

/// query 键值对收集为 `Vec`（保留重复键），供 `Query<T>` 反序列化。
pub fn collect_query_pairs(uri: &Uri) -> Vec<(String, String)> {
    uri.query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect()
}

/// 对路径/参数做最小 percent 编码（保留 unreserved 与 `/`）。
pub fn percent_encode(input: &str) -> String {
    percent_encode_keep(input, b"/")
}

const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";

/// 对表单键值做 percent 编码（`keep` 内的字节不转义，空格总转 `%20`）。
pub fn percent_encode_keep(input: &str, keep: &[u8]) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') || keep.contains(b) {
            out.push(*b as char);
        } else {
            out.push('%');
            out.push(HEX_UPPER[(b >> 4) as usize] as char);
            out.push(HEX_UPPER[(b & 0xf) as usize] as char);
        }
    }
    out
}

/// 百分号编码字节（用于安全拼接文件名）。
pub fn percent_decode_to_vec(input: &[u8]) -> Vec<u8> {
    match percent_decode_bytes(input) {
        Cow::Borrowed(b) => b.to_vec(),
        Cow::Owned(v) => v,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(target: &str) -> Uri {
        Uri::parse(Bytes::copy_from_slice(target.as_bytes()))
            .unwrap_or_else(|| panic!("failed to parse {target}"))
    }

    #[test]
    fn origin_form() {
        let u = p("/api/user/42?page=2&limit=10");
        assert_eq!(u.path(), "/api/user/42");
        assert_eq!(u.query(), Some("page=2&limit=10"));
        assert_eq!(u.scheme(), None);
        assert_eq!(u.authority_str(), None);
        assert!(!u.is_star());
        assert_eq!(u.path_and_query(), "/api/user/42?page=2&limit=10");
        assert_eq!(p("/no-query").path_and_query(), "/no-query");
        assert_eq!(p("/empty-query?").path_and_query(), "/empty-query?");
    }

    #[test]
    fn star_and_authority_form() {
        assert!(p("*").is_star());
        let u = p("example.com:443");
        assert_eq!(u.path(), "example.com:443");
        assert_eq!(u.path_and_query(), "example.com:443");
    }

    #[test]
    fn scheme_is_only_recognized_at_the_start() {
        // 查询串里带 URL 是正常写法；不能因为其中出现 "://" 就把整条
        // 目标当成 absolute-form（旧实现会让这类请求一律 400）。
        let u = p("/search?next=https://example.com/callback");
        assert_eq!(u.scheme(), None);
        assert_eq!(u.path(), "/search");
        assert_eq!(u.query(), Some("next=https://example.com/callback"));
        let u = p("/?a=1&b=http://x");
        assert_eq!(u.scheme(), None);
        assert_eq!(u.path(), "/");
        assert_eq!(u.path_and_query(), "/?a=1&b=http://x");
        // 真正的绝对形式不受影响
        let u = p("https://example.com/a?next=http://x");
        assert_eq!(u.scheme(), Some("https"));
        assert_eq!(u.path(), "/a");
    }

    #[test]
    fn absolute_form() {
        let u = p("http://127.0.0.1:8080/web/index.html?a=1#frag");
        assert_eq!(u.scheme(), Some("http"));
        assert_eq!(u.authority_str(), Some("127.0.0.1:8080"));
        assert_eq!(u.path(), "/web/index.html");
        assert_eq!(u.query(), Some("a=1"));
        assert_eq!(u.full(), "http://127.0.0.1:8080/web/index.html?a=1");
    }

    #[test]
    fn query_pairs_decoding() {
        let u = p("/s?q=a%20b&flag&tag=%E4%B8%AD&list=1&list=2");
        let pairs: Vec<(String, String)> = u
            .query_pairs()
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        assert_eq!(
            pairs,
            vec![
                ("q".into(), "a b".into()),
                ("flag".into(), String::new()),
                ("tag".into(), "中".into()),
                ("list".into(), "1".into()),
                ("list".into(), "2".into()),
            ]
        );
        assert_eq!(collect_query_pairs(&u).len(), 5);
    }

    #[test]
    fn rejects_invalid_targets() {
        assert!(Uri::parse(Bytes::from_static(b"")).is_none());
        assert!(Uri::parse(Bytes::from_static(b"/a b")).is_none()); // 含空格
        assert!(Uri::parse(Bytes::from_static(b"/a\t")).is_none()); // 含制表符
        assert!(Uri::parse(Bytes::from_static(b"http://")).is_none()); // 空 authority
        // 非法 UTF-8 目标必须整条拒绝：否则 path()/query() 的兜底值会让
        // 代理缓存键与日志把不同请求折叠成同一个（缓存投毒面）。
        assert!(Uri::parse(Bytes::from_static(b"/\xff")).is_none());
        assert!(Uri::parse(Bytes::from_static(b"/a?q=\xff")).is_none());
        // absolute-form 无路径时归一为 "/"
        let u = Uri::parse(Bytes::from_static(b"http://x")).unwrap();
        assert_eq!(u.path(), "/");
    }

    #[test]
    fn decoded_path_zero_copy_when_no_escape() {
        let u = p("/assets/app.js");
        assert!(matches!(u.decoded_path(), Cow::Borrowed(_)));
        let u2 = p("/a%2Fb");
        assert_eq!(u2.decoded_path(), "/a/b");
    }

    #[test]
    fn encoding_helpers() {
        assert_eq!(percent_encode("/a b/c"), "/a%20b/c");
        assert_eq!(percent_encode_keep("a b", b""), "a%20b");
    }
}
