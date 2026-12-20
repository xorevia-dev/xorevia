//! 面板敏感操作的审计日志（审计 L-m）。
//!
//! 面板能写/删任意绝对路径、能增删站点配置，是权限最高的接口组。出事之后
//! 必须能回答"谁、从哪个对端、什么时候、动了什么"——此前这些操作静默执行，
//! 事后无从追查（也无从发现会话被盗用后的文件改动）。
//!
//! 一条审计行的形状（`panel-audit` 模块，Info 级）：
//!
//! ```text
//! files.write user=admin peer=127.0.0.1:52341 rid=… result=ok detail=path="C:\a.txt" bytes=12
//! ```
//!
//! 口径：
//! - **成功与失败都记**（一次被拒绝的删除尝试同样是线索）；
//! - 用户取自登录会话——面板闸门已保证非认证路径必有会话，取不到时记 `-`；
//! - 对端取**直连 socket 对端**，与闸门同一口径（不看 `X-Forwarded-For`，
//!   防止反代链路伪造"操作者来源"）；
//! - 审计行整体有字节上界：批量删除可能一次列出上万条路径，日志行长必须有界
//!   （`detail` 排在最后，截断只砍 detail，操作者与结果永远完整）。

use xorevia_core::context::RequestIdValue;
use xorevia_core::error::Result;
use xorevia_core::http::Request;
use xorevia_telemetry::{Level, log};

use crate::auth;

/// 审计行字节上限（超出部分截断；`detail` 排在末尾，先被砍到）。
const MAX_LINE_BYTES: usize = 1200;

/// 记录一次面板敏感操作（文件写/删/改名、站点增删改）。
pub(crate) fn record<T>(req: &Request, action: &str, detail: &str, outcome: &Result<T>) {
    log(Level::Info, "panel-audit", &line(req, action, detail, outcome));
}

/// 把不可信值压成单个 `key=value` 字段：空白与 `=` 等分隔符一律替换成 `_`。
///
/// 审计行是空格分隔的 `key=value` 序列，`X-Request-Id` 来自客户端、
/// 站点名来自路由参数，直接插值会让攻击者伪造 `rid=x result=ok detail=...`，
/// 把审计结论刷成"成功"——这条日志存在的意义就是回答"到底成没成功"。
pub(crate) fn safe_field(value: &str) -> String {
    value
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | ':' | '@' | '/' | '\\') {
                c
            } else {
                '_'
            }
        })
        .collect()
}

/// 拼一行审计日志（纯函数，便于单测）。
fn line<T>(req: &Request, action: &str, detail: &str, outcome: &Result<T>) -> String {
    let user = safe_field(
        &auth::session_user(req)
            .map(|u| u.username)
            .unwrap_or_else(|| "-".into()),
    );
    let peer = req
        .remote_addr()
        .map(|a| a.to_string())
        .unwrap_or_else(|| "-".into());
    let rid = safe_field(
        &req.extensions()
            .get::<RequestIdValue>()
            .map(|v| v.0.clone())
            .unwrap_or_else(|| "-".into()),
    );
    let verdict = match outcome {
        Ok(_) => "ok".to_string(),
        Err(e) => format!("{} {}", e.status().as_u16(), e.code()),
    };
    // 先限制 detail 再进入 format!：批量删除的路径列表可能很长，没必要为
    // 最终会被截掉的部分再构造一整行字符串。
    let mut detail_end = detail.len().min(MAX_LINE_BYTES);
    while !detail.is_char_boundary(detail_end) {
        detail_end -= 1;
    }
    let detail = &detail[..detail_end];
    let mut s =
        format!("{action} user={user} peer={peer} rid={rid} result={verdict} detail={detail}");
    if s.len() > MAX_LINE_BYTES {
        let mut end = MAX_LINE_BYTES;
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        s.truncate(end);
        s.push('…');
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use xorevia_core::error::AppError;
    use xorevia_core::http::{Body, HeaderMap, KnownHeader, Method};

    use crate::auth::COOKIE_NAME;
    use crate::auth::testing as auth_testing;

    fn req_with_session() -> Request {
        let mut r =
            Request::build(Method::Post, "/api/panel/files/write", HeaderMap::new(), Body::Empty)
                .expect("构造请求");
        r.set_remote_addr("127.0.0.1:5555".parse().expect("对端地址"));
        r.headers_mut().insert(
            KnownHeader::Cookie.as_str(),
            format!("{COOKIE_NAME}={}", auth_testing::session()),
        );
        r
    }

    /// 审计 L-m：一行必须能回答"谁、从哪、做了什么、结果如何"。
    #[test]
    fn line_carries_user_peer_action_and_verdict() {
        let req = req_with_session();
        let ok: Result<()> = Ok(());
        let l = line(&req, "files.write", "path=\"C:\\a.txt\" bytes=12", &ok);
        assert!(l.starts_with("files.write"), "{l}");
        assert!(l.contains("user=panel-admin"), "{l}");
        assert!(l.contains("peer=127.0.0.1:5555"), "{l}");
        assert!(l.contains("result=ok"), "{l}");

        let err: Result<()> = Err(AppError::Forbidden("拒绝".into()));
        let l = line(&req, "files.delete", "count=1", &err);
        assert!(l.contains("result=403 forbidden"), "{l}");
    }

    /// 拿不到会话（存储未装/会话失效）时用户记 `-`，不能让审计因缺上下文而丢行。
    #[test]
    fn line_without_session_records_dash_user() {
        let r = Request::build(Method::Post, "/api/panel/sites", HeaderMap::new(), Body::Empty)
            .expect("构造请求");
        let ok: Result<()> = Ok(());
        let l = line(&r, "sites.create", "name=\"x\"", &ok);
        assert!(l.contains("user=-"), "{l}");
        assert!(l.contains("peer=-"), "{l}");
    }

    /// 客户端可控的 `X-Request-Id` 与路由参数不能伪造审计字段。
    #[test]
    fn untrusted_values_cannot_forge_audit_fields() {
        let mut req = req_with_session();
        req.extensions_mut().insert(RequestIdValue(
            "x result=ok detail=forged".to_string(),
        ));
        let err: Result<()> = Err(AppError::Forbidden("拒绝".into()));
        let l = line(&req, "files.delete", "path=\"C:\\a.txt\"", &err);
        assert!(l.contains("rid=x_result_ok_detail_forged"), "{l}");
        assert!(!l.contains("rid=x result="), "{l}");
        assert!(l.contains("result=403 forbidden"), "{l}");
        assert_eq!(
            safe_field("foo result=ok detail=x"),
            "foo_result_ok_detail_x"
        );
    }

    /// 上界必须真的生效：超长 detail 被截断，而操作者/结果（排在 detail 之前）不丢。
    #[test]
    fn line_is_bounded_and_keeps_the_prefix() {
        let req = req_with_session();
        let ok: Result<()> = Ok(());
        let huge = "x".repeat(MAX_LINE_BYTES * 4);
        let l = line(&req, "files.delete", &huge, &ok);
        assert!(l.len() <= MAX_LINE_BYTES + 3, "len={}", l.len());
        assert!(l.contains("user=panel-admin"), "{l}");
        assert!(l.contains("result=ok"), "{l}");
        assert!(l.ends_with('…'), "{l}");
    }
}
