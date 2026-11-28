//! 上游响应头的可见性控制（nginx `proxy_hide_header` / `proxy_pass_header` /
//! `proxy_ignore_headers`）。
//!
//! nginx 用三条指令决定"上游的哪些头会交给客户端"：
//!
//! - **`proxy_hide_header <名字>`** —— 把某个上游响应头**藏起来**（不交给客户端）。
//!   nginx 的**默认隐藏集**是：
//!   `Date` / `Server` / `X-Pad` / `X-Accel-Expires` / `X-Accel-Redirect` /
//!   `X-Accel-Limit-Rate` / `X-Accel-Buffering` / `X-Accel-Charset`。
//! - **`proxy_pass_header <名字>`** —— 把默认隐藏集里的某个头**放行**
//!   （例如 `proxy_pass_header X-Accel-Expires;`）。
//!   ⚠️ nginx 的 `proxy_pass_header` **只能取消默认隐藏**，不能放行一个
//!   **不在**默认隐藏集里的头（那种需求 nginx 官方也建议用 `proxy_hide_header`
//!   的反面操作 —— 也就是本模块的 [`HeaderVisibility::pass`]）。
//! - **`proxy_ignore_headers <名字>`** —— **不处理**上游的这个头：
//!   `Expires` / `Cache-Control` / `Set-Cookie` / `Vary`（影响缓存判定），
//!   以及 `X-Accel-Redirect` / `X-Accel-Expires` / `X-Accel-Limit-Rate` /
//!   `X-Accel-Buffering` / `X-Accel-Charset`（影响 nginx 自己的处理）。
//!
//! ## 与 nginx 的关键口径
//!
//! - `hide` 与 `pass` 的判定是**大小写不敏感**的（nginx 用 `ngx_strcasecmp`）。
//! - `pass` **优先于** `hide`：nginx 把 `pass` 列出的名字从隐藏集里**摘掉**
//!   （`ngx_http_upstream_hide_headers_hash`：先加默认隐藏集，再加 `hide`，
//!   最后用 `pass` 逐个置空）。
//! - **默认隐藏集**在 nginx 里始终生效，`proxy_hide_header` 只是**追加**。
//! - `ignore_headers` 与 `hide_headers` 是**两回事**：前者是"别拿它做判断"
//!   （比如别用它算缓存时间），后者是"别把它发给客户端"。
//!
//! ## 与 nginx 的差异
//!
//! - nginx 的 `X-Accel-*` 头有一套**内部控制语义**（内部重定向、限速、缓冲开关、
//!   字符集转换）。本仓**没有**这些内部控制路径，所以这几个头的"ignore"只是
//!   不参与处理，**不会**让 nginx 那样的行为发生——**不会**假装支持。
//! - `proxy_ignore_headers` 里的 `Set-Cookie` / `Vary` / `Cache-Control` 在本仓
//!   影响的是 `xorevia-proxy-cache` 的缓存判定：通过 [`HeaderVisibility::ignored`]
//!   查询。

use std::collections::BTreeSet;

use xorevia_core::http::HeaderMap;
use xorevia_core::http::headers::KnownHeader;

/// nginx 的**默认隐藏集**（`ngx_http_proxy_hide_headers`）。
pub const DEFAULT_HIDE_HEADERS: &[&str] = &[
    "Date",
    "Server",
    "X-Pad",
    "X-Accel-Expires",
    "X-Accel-Redirect",
    "X-Accel-Limit-Rate",
    "X-Accel-Buffering",
    "X-Accel-Charset",
];

/// nginx `proxy_ignore_headers` 允许的名字（`ngx_http_upstream_ignore_headers_masks`）。
pub const IGNORABLE_HEADERS: &[&str] = &[
    "X-Accel-Redirect",
    "X-Accel-Expires",
    "X-Accel-Limit-Rate",
    "X-Accel-Buffering",
    "X-Accel-Charset",
    "Expires",
    "Cache-Control",
    "Set-Cookie",
    "Vary",
];

/// 上游响应头的可见性配置。
///
/// 构造期即固定（nginx 也是配置期固定），运行期只查不改。
#[derive(Clone, Debug, Default)]
pub struct HeaderVisibility {
    /// 最终要隐藏的头名集合（小写）。
    hidden: BTreeSet<String>,
    /// 被 `ignore` 的头名集合（小写）。
    ignored: BTreeSet<String>,
}

/// `proxy_hide_header` / `proxy_pass_header` / `proxy_ignore_headers` 的构造错误。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VisibilityError(pub String);

impl std::fmt::Display for VisibilityError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "上游响应头可见性配置错误: {}", self.0)
    }
}

impl std::error::Error for VisibilityError {}

impl HeaderVisibility {
    /// 默认配置：nginx 的默认隐藏集生效，没有 `ignore`。
    pub fn new() -> HeaderVisibility {
        HeaderVisibility {
            hidden: DEFAULT_HIDE_HEADERS
                .iter()
                .map(|n| n.to_ascii_lowercase())
                .collect(),
            ignored: BTreeSet::new(),
        }
    }

    /// `proxy_hide_header <名字>`：再隐藏一个头。
    pub fn hide(mut self, name: &str) -> HeaderVisibility {
        self.hidden.insert(name.to_ascii_lowercase());
        self
    }

    /// `proxy_pass_header <名字>`：把默认隐藏集里的头**放行**。
    ///
    /// nginx 只允许取消**默认隐藏**；放行一个本来就会透传的头没有副作用，
    /// 这里也接受（幂等）。
    pub fn pass(mut self, name: &str) -> HeaderVisibility {
        self.hidden.remove(&name.to_ascii_lowercase());
        self
    }

    /// `proxy_ignore_headers <名字>`：不处理上游的这个头。
    ///
    /// 不在 nginx 允许名单里的名字 → `Err`（构造期拒绝，不静默忽略）。
    pub fn ignore(mut self, name: &str) -> Result<HeaderVisibility, VisibilityError> {
        let lower = name.to_ascii_lowercase();
        if !IGNORABLE_HEADERS
            .iter()
            .any(|n| n.eq_ignore_ascii_case(&lower))
        {
            return Err(VisibilityError(format!(
                "proxy_ignore_headers 不认识 {name:?}（允许：{}）",
                IGNORABLE_HEADERS.join(", ")
            )));
        }
        self.ignored.insert(lower);
        Ok(self)
    }

    /// 这个头要不要藏起来（不交给客户端）。
    pub fn is_hidden(&self, name: &str) -> bool {
        self.hidden.contains(&name.to_ascii_lowercase())
    }

    /// 这个头是不是被 `ignore` 了（不参与处理，但**照常发给客户端**）。
    pub fn is_ignored(&self, name: &str) -> bool {
        self.ignored.contains(&name.to_ascii_lowercase())
    }

    /// 按配置过滤上游响应头：隐藏集里的头**移除**，`ignore` 的头**保留**
    /// （ignore 只影响处理，不影响可见性）。
    pub fn apply(&self, upstream: &HeaderMap) -> HeaderMap {
        let mut out = HeaderMap::new();
        for (name, value) in upstream.iter() {
            if self.is_hidden(name.as_str()) {
                continue;
            }
            out.append(name.clone(), value.to_vec());
        }
        out
    }

    /// 被 `ignore` 的 `Set-Cookie` / `Vary` / `Cache-Control` 是否应当
    /// 影响缓存判定（`xorevia-proxy-cache` 用）。
    ///
    /// nginx 的 `ignore_headers Set-Cookie` 表示"别因为这个 `Set-Cookie`
    /// 就拒绝缓存"；本仓给的是同一形状的开关。
    pub fn affects_cache(&self, name: &str) -> bool {
        !self.is_ignored(name)
    }
}

/// 上游响应里 nginx 自己会消费、因此默认不该出现在客户端可见响应里的头。
///
/// 与 [`DEFAULT_HIDE_HEADERS`] 一致，只是换了个语义名字（强调"这是 nginx 的
/// 内部控制头"）。
pub fn nginx_internal_headers() -> &'static [&'static str] {
    DEFAULT_HIDE_HEADERS
}

/// `Set-Cookie` 是否存在（缓存判定用）。
pub fn has_set_cookie(headers: &HeaderMap) -> bool {
    headers.get(KnownHeader::SetCookie).is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn map(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.insert(*k, v.as_bytes().to_vec());
        }
        h
    }

    /// 默认隐藏集与 nginx 一致。
    #[test]
    fn default_hidden_set_matches_nginx() {
        let v = HeaderVisibility::new();
        for name in [
            "Date",
            "Server",
            "X-Pad",
            "X-Accel-Expires",
            "X-Accel-Redirect",
            "X-Accel-Limit-Rate",
            "X-Accel-Buffering",
            "X-Accel-Charset",
        ] {
            assert!(v.is_hidden(name), "{name} 必须默认隐藏");
        }
        // 大小写不敏感
        assert!(v.is_hidden("x-accel-buffering"));
        // 普通头不隐藏
        assert!(!v.is_hidden("Content-Type"));
        assert!(!v.is_hidden("X-Custom"));
    }

    /// `proxy_pass_header` 能取消默认隐藏。
    #[test]
    fn pass_header_reopens_a_default_hidden_header() {
        let v = HeaderVisibility::new().pass("X-Accel-Expires");
        assert!(!v.is_hidden("X-Accel-Expires"));
        assert!(v.is_hidden("Server"), "其它默认隐藏项不受影响");
    }

    /// `proxy_hide_header` 是**追加**到默认隐藏集。
    #[test]
    fn hide_header_adds_to_the_default_set() {
        let v = HeaderVisibility::new().hide("X-Custom");
        assert!(v.is_hidden("X-Custom"));
        assert!(v.is_hidden("Server"), "默认隐藏集仍然生效");
    }

    /// `apply` 把隐藏的头移除，其余原样保留。
    #[test]
    fn apply_removes_hidden_headers_and_keeps_the_rest() {
        let v = HeaderVisibility::new();
        let out = v.apply(&map(&[
            ("Server", "nginx"),
            ("Date", "Mon, 01 Jan 2024 00:00:00 GMT"),
            ("Content-Type", "application/json"),
            ("Set-Cookie", "a=1"),
        ]));
        assert!(!out.contains("Server"), "Server 必须被藏起来");
        assert!(!out.contains("Date"), "Date 必须被藏起来");
        assert_eq!(out.get("Content-Type"), Some(&b"application/json"[..]));
        assert_eq!(out.get("Set-Cookie"), Some(&b"a=1"[..]));
    }

    /// `ignore` 与 `hide` 是两回事：ignore 的头**照常发给客户端**。
    #[test]
    fn ignore_does_not_hide_the_header() {
        let v = HeaderVisibility::new().ignore("Set-Cookie").expect("合法");
        assert!(v.is_ignored("Set-Cookie"));
        assert!(!v.is_hidden("Set-Cookie"), "ignore 不等于 hide");
        let out = v.apply(&map(&[("Set-Cookie", "a=1")]));
        assert_eq!(
            out.get("Set-Cookie"),
            Some(&b"a=1"[..]),
            "被 ignore 的头仍然发给客户端"
        );
        assert!(
            !v.affects_cache("Set-Cookie"),
            "ignore Set-Cookie → 不再影响缓存判定"
        );
    }

    /// `proxy_ignore_headers` 的名字必须在 nginx 的允许名单里。
    #[test]
    fn ignore_rejects_names_outside_the_nginx_allowlist() {
        assert!(HeaderVisibility::new().ignore("X-Custom").is_err());
        assert!(HeaderVisibility::new().ignore("Expires").is_ok());
        assert!(HeaderVisibility::new().ignore("cache-control").is_ok());
    }
}
