//! `proxy_next_upstream`：哪些失败值得换一台上游重试。
//!
//! nginx 的默认是 `error timeout`——连接/写失败与超时会换一台，**5xx 不会**
//! （业务错误换一台多半只是把同一段逻辑再跑一遍）。这里逐 token 对齐，并且保留
//! 本项目更保守的那条：**非幂等方法在"可能已送达"之后默认不重试**，
//! 除非显式打开 `non_idempotent`（nginx 同名 token）。
//!
//! 与 nginx 的差异（都登记在 agent/14 §4）：
//! - 只有一次"尝试预算"（[`crate::ProxyPolicy::max_attempts`]），没有
//!   `proxy_next_upstream_tries` / `_timeout` 两个独立预算；
//! - 状态码 token 支持任意 `http_4xx` / `http_5xx` 写法，但只对**上游已完整返回**
//!   的响应生效（半截响应的错误归 `error`）。

use std::fmt;

use crate::error::ProxyError;

/// `proxy_next_upstream` 的 token 集合。
///
/// ## 与 nginx 的口径
///
/// nginx 的判定是**位掩码包含**：`((next_upstream & ft_type) == ft_type)`
/// —— 失败类型的所有位都必须在掩码里才算"换一台"。
/// 例如 `ft_type = ERROR | NON_IDEMPOTENT`（非幂等请求遇到连接错误）要求
/// `error` 与 `non_idempotent` **同时**打开。
///
/// 状态码 token 的官方名单是 `http_500` / `http_502` / `http_503` / `http_504` /
/// `http_403` / `http_404` / `http_429`；本仓额外允许任意 `http_4xx`/`http_5xx`
/// （nginx 的掩码表只列了上面几个，但那只是"官方推荐集"，语义上按状态码判定）。
///
/// `invalid_header`（上游响应头非法）与 `updating`（缓存条目正在后台更新）
/// 这两个 token 需要 nginx 的内部机制才能产生，本仓**没有**对应的失败类型，
/// 写进来会是"永不命中的死开关"——所以**构造期直接报错**，不假装支持。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NextUpstream {
    /// 连接/写失败、上游报文非法、报体超限 → 换一台。
    pub error: bool,
    /// 超时（连接、读、写） → 换一台。
    pub timeout: bool,
    /// 非幂等请求（POST/PATCH/…）在"可能已送达"之后也允许重试。
    pub non_idempotent: bool,
    /// 命中这些状态码也换一台（`http_502` 等）。
    statuses: Vec<u16>,
}

impl Default for NextUpstream {
    /// nginx 默认：`error timeout`。
    fn default() -> NextUpstream {
        NextUpstream {
            error: true,
            timeout: true,
            non_idempotent: false,
            statuses: Vec::new(),
        }
    }
}

impl NextUpstream {
    /// 一个都不换（等价 nginx 的 `proxy_next_upstream off`）。
    pub fn off() -> NextUpstream {
        NextUpstream {
            error: false,
            timeout: false,
            non_idempotent: false,
            statuses: Vec::new(),
        }
    }

    pub fn error(mut self) -> NextUpstream {
        self.error = true;
        self
    }

    pub fn timeout(mut self) -> NextUpstream {
        self.timeout = true;
        self
    }

    pub fn non_idempotent(mut self) -> NextUpstream {
        self.non_idempotent = true;
        self
    }

    /// 追加一个状态码 token（`http_502`）。只接受 400..=599：其它码要么不是失败
    /// （2xx/3xx），要么由内核在生成阶段就产生，写进来只会变成"永不命中的 token"。
    pub fn http(mut self, status: u16) -> std::result::Result<NextUpstream, NextUpstreamError> {
        if !(400..=599).contains(&status) {
            return Err(NextUpstreamError::BadStatus(status));
        }
        if !self.statuses.contains(&status) {
            self.statuses.push(status);
        }
        Ok(self)
    }

    /// 从 `["error", "timeout", "http_502", "non_idempotent"]` 这种写法解析
    /// （对应 nginx 一行 token 列表）。`off` 只能单独出现。
    pub fn parse(items: &[&str]) -> std::result::Result<NextUpstream, NextUpstreamError> {
        let mut out = NextUpstream::off();
        if items.is_empty() {
            return Ok(out);
        }
        for raw in items {
            let token = raw.trim().to_ascii_lowercase();
            match token.as_str() {
                "error" => out.error = true,
                "timeout" => out.timeout = true,
                "non_idempotent" => out.non_idempotent = true,
                "off" => {
                    if items.len() != 1 {
                        return Err(NextUpstreamError::OffNotAlone);
                    }
                }
                // 这两个 token 依赖 nginx 的内部机制（响应头非法 / 缓存后台更新），
                // 本仓产生不了对应的失败类型：写进来就是永不命中的死开关，
                // 所以在构造期报错而不是假装支持。
                "invalid_header" | "updating" => {
                    return Err(NextUpstreamError::UnsupportedToken(token.clone()));
                }
                other => {
                    let Some(code) = other.strip_prefix("http_") else {
                        return Err(NextUpstreamError::Unknown(other.to_string()));
                    };
                    let status: u16 = code
                        .parse()
                        .map_err(|_| NextUpstreamError::Unknown(other.to_string()))?;
                    out = out.http(status)?;
                }
            }
        }
        Ok(out)
    }

    /// 该状态码是否配置为"换一台"。
    pub fn retries_status(&self, status: u16) -> bool {
        self.statuses.contains(&status)
    }

    /// 这个状态码要不要**记为上游失败**（进被动摘除的计数）。
    ///
    /// nginx 的口径（`ngx_http_upstream_next`）：`http_403` / `http_404` 用
    /// `NGX_PEER_NEXT` —— 那台上游**是好的**，只是这个资源没有，
    /// 所以**不计入失败**、不参与被动摘除；其它状态码（500/502/503/504/429）
    /// 用 `NGX_PEER_FAILED`，计入失败。
    pub fn counts_as_failure(&self, status: u16) -> bool {
        !matches!(status, 403 | 404)
    }

    /// 该错误是否配置为"换一台"（不管请求是否可能已送达——那由调用方按方法判定）。
    pub fn retries_error(&self, err: &ProxyError) -> bool {
        match err {
            ProxyError::Timeout(_) => self.timeout,
            ProxyError::Connect(_) | ProxyError::BadResponse(_) | ProxyError::TooLarge(_) => {
                self.error
            }
            // 配置错误、全摘除、未实现：换一台也不会变好
            ProxyError::BadOrigin(_)
            | ProxyError::NoUpstream(_)
            | ProxyError::Unsupported(_)
            | ProxyError::Forbidden(_) => false,
            // 状态码终止项只由 `retries_status` 判定
            ProxyError::UpstreamStatus(_) => false,
        }
    }
}

/// token 解析错误：写错必须在构造期报错（否则就是"永不重试"的静默开关）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NextUpstreamError {
    Unknown(String),
    BadStatus(u16),
    OffNotAlone,
    /// token 名合法，但本仓产生不了对应的失败类型（死开关）。
    UnsupportedToken(String),
}

impl fmt::Display for NextUpstreamError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            NextUpstreamError::Unknown(token) => write!(
                f,
                "未知的 proxy_next_upstream token: {token:?}（支持 error / timeout / non_idempotent / http_<400-599> / off）"
            ),
            NextUpstreamError::BadStatus(code) => {
                write!(f, "proxy_next_upstream 状态码 {code} 不在 400-599 内")
            }
            NextUpstreamError::OffNotAlone => {
                write!(f, "proxy_next_upstream 的 `off` 只能单独出现")
            }
            NextUpstreamError::UnsupportedToken(token) => {
                write!(
                    f,
                    "proxy_next_upstream 的 {token:?} 在本实现里不会命中（缺少对应的失败类型）：\
                     请改用 error / timeout / non_idempotent / http_<400-599>"
                )
            }
        }
    }
}

impl std::error::Error for NextUpstreamError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_matches_nginx_error_timeout() {
        let ni = NextUpstream::default();
        assert!(ni.error && ni.timeout);
        assert!(!ni.non_idempotent);
        assert!(!ni.retries_status(502));
        assert!(ni.retries_error(&ProxyError::Connect("x".into())));
        assert!(ni.retries_error(&ProxyError::Timeout("x".into())));
        // 报文非法/超限属于 error 组
        assert!(ni.retries_error(&ProxyError::BadResponse("x".into())));
        assert!(ni.retries_error(&ProxyError::TooLarge("x".into())));
        // 配置错误/全摘除/未实现不因重试而变好
        assert!(!ni.retries_error(&ProxyError::BadOrigin("x".into())));
        assert!(!ni.retries_error(&ProxyError::NoUpstream("x".into())));
        assert!(!ni.retries_error(&ProxyError::Unsupported("x".into())));
    }

    #[test]
    fn tokens_parse_each_family() {
        let ni = NextUpstream::parse(&["error", "http_502", "http_503", "non_idempotent"])
            .expect("合法 token");
        assert!(ni.error && !ni.timeout && ni.non_idempotent);
        assert!(ni.retries_status(502) && ni.retries_status(503));
        assert!(!ni.retries_status(504));
        assert!(!ni.retries_error(&ProxyError::Timeout("x".into())));

        assert_eq!(NextUpstream::parse(&["off"]).unwrap(), NextUpstream::off());
        assert_eq!(NextUpstream::parse(&[]).unwrap(), NextUpstream::off());
    }

    #[test]
    fn bad_tokens_fail_at_construction() {
        assert!(matches!(
            NextUpstream::parse(&["http_200"]).unwrap_err(),
            NextUpstreamError::BadStatus(200)
        ));
        assert!(matches!(
            NextUpstream::parse(&["http_999"]).unwrap_err(),
            NextUpstreamError::BadStatus(999)
        ));
        assert!(matches!(
            NextUpstream::parse(&["nope"]).unwrap_err(),
            NextUpstreamError::Unknown(_)
        ));
        assert!(matches!(
            NextUpstream::parse(&["off", "error"]).unwrap_err(),
            NextUpstreamError::OffNotAlone
        ));
        assert!(NextUpstream::off().http(500).is_ok());
    }

    /// nginx 的幂等判定：只有 POST / LOCK / PATCH 被标成 `NON_IDEMPOTENT`，
    /// GET/HEAD/OPTIONS/PUT/DELETE 都是幂等的。
    #[test]
    fn only_post_like_methods_need_the_non_idempotent_token() {
        // 这条判定落在 forward.rs 的 `may_repeat`；这里钉住 token 侧的语义：
        // `non_idempotent` 打开后，写请求才允许在"可能已送达"之后重试。
        let without = NextUpstream::default();
        assert!(!without.non_idempotent, "默认不开：写请求不重试");
        let with = NextUpstream::default().non_idempotent();
        assert!(with.non_idempotent, "显式打开后写请求可重试");
    }

    /// `http_403` / `http_404` **不计入上游失败**（nginx 用 `NGX_PEER_NEXT`）：
    /// 那台上游是好的，只是没这个资源，不该参与被动摘除。
    #[test]
    fn forbidden_and_not_found_do_not_count_as_upstream_failures() {
        let ni = NextUpstream::default();
        assert!(!ni.counts_as_failure(403));
        assert!(!ni.counts_as_failure(404));
        for status in [500u16, 502, 503, 504, 429] {
            assert!(ni.counts_as_failure(status), "{status} 必须计入失败");
        }
    }

    /// `invalid_header` / `updating` 在本仓产生不了对应的失败类型：
    /// 写进来是永不命中的死开关，必须在构造期报错。
    #[test]
    fn tokens_without_a_matching_failure_kind_are_rejected() {
        assert!(matches!(
            NextUpstream::parse(&["invalid_header"]).unwrap_err(),
            NextUpstreamError::UnsupportedToken(_)
        ));
        assert!(matches!(
            NextUpstream::parse(&["updating"]).unwrap_err(),
            NextUpstreamError::UnsupportedToken(_)
        ));
    }
}
