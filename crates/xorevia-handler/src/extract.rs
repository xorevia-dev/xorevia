//! 内置提取器（`FromRequest`）与常用响应包装（`IntoResponse`）。

use std::net::{IpAddr, SocketAddr};

use bytes::Bytes;
use serde::Serialize;
use serde::de::DeserializeOwned;

use super::FromRequest;
use xorevia_core::error::AppError;
use xorevia_core::http::headers::KnownHeader;
use xorevia_core::http::{IntoResponse, Method, Request, Response, StatusCode};
use xorevia_core::util::query_de;

/// 共享应用状态（`App::state(...)` 注册的值）。
pub struct State<S>(pub S);

impl<S> FromRequest<S> for State<S>
where
    S: Clone + Send + Sync + 'static,
{
    type Error = AppError;

    async fn from_request(_req: &mut Request, state: &S) -> Result<Self, Self::Error> {
        Ok(State(state.clone()))
    }
}

/// JSON 报体提取器 / 响应包装。
///
/// 报体上限由服务端 `max_body_bytes` 保护，超限已在连接层返回 413。
pub struct Json<T>(pub T);

impl<T> Json<T> {
    #[inline]
    pub fn into_inner(self) -> T {
        self.0
    }
}

impl<T: DeserializeOwned + Send + 'static, S: Clone + Send + Sync + 'static> FromRequest<S>
    for Json<T>
{
    type Error = AppError;

    async fn from_request(req: &mut Request, _state: &S) -> Result<Self, Self::Error> {
        let body = take_bytes(req)?;
        if body.is_empty() {
            return Err(AppError::BadRequest("缺少 JSON 请求体".into()));
        }
        let ct_is_json = req
            .headers()
            .get(KnownHeader::ContentType)
            .and_then(|v| std::str::from_utf8(v).ok())
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_default();
        // 宽容处理：很多客户端忘记设置 Content-Type，仍按 JSON 解析；
        // 但明确非 JSON 类型时报 415，避免误吞表单/二进制。
        if !ct_is_json.is_empty()
            && !ct_is_json.contains("json")
            && !ct_is_json.contains("text/plain")
        {
            return Err(AppError::UnsupportedMediaType(format!(
                "该接口需要 application/json，实际为 {ct_is_json}"
            )));
        }
        serde_json::from_slice::<T>(&body)
            .map(Json)
            .map_err(AppError::from)
    }
}

impl<T: Serialize> IntoResponse for Json<T> {
    fn into_response(self) -> Response {
        match serde_json::to_vec(&self.0) {
            Ok(v) => Response::json_bytes(Bytes::from(v)),
            Err(e) => AppError::Internal(format!("JSON 序列化失败: {e}")).into_response(),
        }
    }
}

/// 查询串提取器：`?page=2&limit=50` → 结构体。
pub struct Query<T>(pub T);

impl<T> Query<T> {
    #[inline]
    pub fn into_inner(self) -> T {
        self.0
    }
}

impl<T: DeserializeOwned + Send + 'static, S: Clone + Send + Sync + 'static> FromRequest<S>
    for Query<T>
{
    type Error = AppError;

    async fn from_request(req: &mut Request, _state: &S) -> Result<Self, Self::Error> {
        // 借用于请求自身的 query 字节（生命周期由 req 拥有）
        let pairs = collect_query(req)?;
        let refs: Vec<(&str, &str)> = pairs
            .iter()
            .map(|(k, v)| (k.as_ref(), v.as_ref()))
            .collect();
        let grouped = query_de::group_pairs(refs);
        query_de::from_pairs::<T>(&grouped)
            .map(Query)
            .map_err(de_error)
    }
}

fn collect_query(req: &Request) -> Result<Vec<(String, String)>, AppError> {
    Ok(xorevia_core::http::uri::collect_query_pairs(req.uri()))
}

/// 路径参数提取器：`/user/{id}` 中的 `id`。
///
/// 顶层为标量时要求恰好一个参数；结构体/元组按参数名或顺序匹配。
pub struct Path<T>(pub T);

impl<T> Path<T> {
    #[inline]
    pub fn into_inner(self) -> T {
        self.0
    }
}

impl<T: DeserializeOwned + Send + 'static, S: Clone + Send + Sync + 'static> FromRequest<S>
    for Path<T>
{
    type Error = AppError;

    async fn from_request(req: &mut Request, _state: &S) -> Result<Self, Self::Error> {
        let refs: Vec<(&str, &str)> = req.params().iter().collect();
        if refs.is_empty() {
            return Err(AppError::Internal("路由未捕获任何路径参数".into()));
        }
        let grouped = query_de::group_pairs(refs);
        query_de::from_pairs::<T>(&grouped)
            .map(Path)
            .map_err(de_error)
    }
}

/// `application/x-www-form-urlencoded` 报体提取器。
pub struct UrlForm<T>(pub T);

impl<T: DeserializeOwned + Send + 'static, S: Clone + Send + Sync + 'static> FromRequest<S>
    for UrlForm<T>
{
    type Error = AppError;

    async fn from_request(req: &mut Request, _state: &S) -> Result<Self, Self::Error> {
        let body = take_bytes(req)?;
        let text = String::from_utf8_lossy(&body).into_owned();
        let mut owned: Vec<(String, String)> = Vec::new();
        for seg in text.split('&').filter(|s| !s.is_empty()) {
            let (k, v) = match seg.split_once('=') {
                Some(kv) => kv,
                None => (seg, ""),
            };
            owned.push((decode_form(k), decode_form(v)));
        }
        let refs: Vec<(&str, &str)> = owned
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        let grouped = query_de::group_pairs(refs);
        query_de::from_pairs::<T>(&grouped)
            .map(UrlForm)
            .map_err(de_error)
    }
}

fn decode_form(input: &str) -> String {
    let mut out = Vec::with_capacity(input.len());
    xorevia_core::util::str::percent_decode_bytes_into(input.as_bytes(), true, &mut out);
    String::from_utf8_lossy(&out).into_owned()
}

/// 原始报体字节。
pub struct Payload(pub Bytes);

impl<S: Clone + Send + Sync + 'static> FromRequest<S> for Payload {
    type Error = AppError;

    async fn from_request(req: &mut Request, _state: &S) -> Result<Self, Self::Error> {
        Ok(Payload(take_bytes(req)?))
    }
}

/// 整个请求（放在参数列表最后使用，前面的提取器会消耗报体）。
pub struct RawRequest(pub Request);

impl<S: Clone + Send + Sync + 'static> FromRequest<S> for RawRequest {
    type Error = AppError;

    async fn from_request(req: &mut Request, _state: &S) -> Result<Self, Self::Error> {
        Ok(RawRequest(std::mem::take(req)))
    }
}

/// TCP 对端地址。
pub struct RemoteAddr(pub SocketAddr);

impl<S: Clone + Send + Sync + 'static> FromRequest<S> for RemoteAddr {
    type Error = AppError;

    async fn from_request(req: &mut Request, _state: &S) -> Result<Self, Self::Error> {
        req.remote_addr()
            .map(RemoteAddr)
            .ok_or_else(|| AppError::Internal("请求缺少对端地址".into()))
    }
}

/// 客户端 IP（判定规则见 `xorevia_core::http::request::client_ip_from`）。
pub struct ClientIp(pub IpAddr);

impl<S: Clone + Send + Sync + 'static> FromRequest<S> for ClientIp {
    type Error = AppError;

    async fn from_request(req: &mut Request, _state: &S) -> Result<Self, Self::Error> {
        req.client_ip()
            .map(ClientIp)
            .ok_or_else(|| AppError::Internal("请求缺少客户端地址".into()))
    }
}

/// 请求 ID。若上游中间件未设置则为空串（不阻断业务）。
pub struct RequestId(pub String);

impl<S: Clone + Send + Sync + 'static> FromRequest<S> for RequestId {
    type Error = AppError;

    async fn from_request(req: &mut Request, _state: &S) -> Result<Self, Self::Error> {
        Ok(RequestId(
            req.extensions()
                .get::<xorevia_core::context::RequestIdValue>()
                .map(|v| v.0.clone())
                .unwrap_or_default(),
        ))
    }
}

/// 全部请求头（键为原始大小写，值为字符串）。
#[derive(Clone, Debug, Default)]
pub struct HeaderPairs(pub Vec<(String, String)>);

impl HeaderPairs {
    pub fn get(&self, name: &str) -> Option<&str> {
        self.0
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

impl<S: Clone + Send + Sync + 'static> FromRequest<S> for HeaderPairs {
    type Error = AppError;

    async fn from_request(req: &mut Request, _state: &S) -> Result<Self, Self::Error> {
        Ok(HeaderPairs(
            req.headers()
                .iter()
                .map(|(n, v)| {
                    (
                        n.as_str().to_string(),
                        String::from_utf8_lossy(v).into_owned(),
                    )
                })
                .collect(),
        ))
    }
}

/// Cookie 键值对。
#[derive(Clone, Debug, Default)]
pub struct Cookies(pub Vec<(String, String)>);

impl Cookies {
    pub fn get(&self, name: &str) -> Option<&str> {
        self.0
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }
}

impl<S: Clone + Send + Sync + 'static> FromRequest<S> for Cookies {
    type Error = AppError;

    async fn from_request(req: &mut Request, _state: &S) -> Result<Self, Self::Error> {
        let raw = req
            .headers()
            .get(KnownHeader::Cookie)
            .map(|v| String::from_utf8_lossy(v).into_owned())
            .unwrap_or_default();
        let mut out = Vec::new();
        for part in raw.split(';') {
            let part = part.trim();
            if part.is_empty() {
                continue;
            }
            if let Some((k, v)) = part.split_once('=') {
                out.push((k.trim().to_string(), v.trim().to_string()));
            } else {
                out.push((part.to_string(), String::new()));
            }
        }
        Ok(Cookies(out))
    }
}

impl<S: Clone + Send + Sync + 'static> FromRequest<S> for Method {
    type Error = AppError;

    async fn from_request(req: &mut Request, _state: &S) -> Result<Self, Self::Error> {
        Ok(req.method().clone())
    }
}

/// 提取报体字节（仅 `Fixed`，连接层已完成长度上限校验）。
pub fn take_bytes(req: &mut Request) -> Result<Bytes, AppError> {
    match req.take_body() {
        xorevia_core::http::Body::Empty => Ok(Bytes::new()),
        xorevia_core::http::Body::Fixed(b) => Ok(b),
        _ => Err(AppError::BadRequest(
            "该接口不支持流式请求体，请改用 Payload 或提高缓冲上限".into(),
        )),
    }
}

fn de_error(e: query_de::DeError) -> AppError {
    AppError::BadRequest(format!("参数解析失败: {e}"))
}

/// 极简 501 响应（预留接口直接返回）。
pub fn not_implemented(hint: &str) -> Response {
    AppError::not_implemented(hint.to_string()).into_response()
}

/// 状态码 + JSON 消息的通用返回。
pub fn status_json(status: StatusCode, msg: &str) -> Response {
    (status, Json(serde_json::json!({ "message": msg }))).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;
    use xorevia_core::context::PeerInfo;
    use xorevia_core::http::{Body, HeaderMap, Params};

    #[derive(Clone)]
    struct NoState;

    fn poll_ok<F: Future>(f: F) -> F::Output {
        let mut f = std::pin::pin!(f);
        let w = std::task::Waker::noop();
        let mut cx = std::task::Context::from_waker(w);
        loop {
            match f.as_mut().poll(&mut cx) {
                std::task::Poll::Ready(v) => return v,
                std::task::Poll::Pending => std::thread::sleep(std::time::Duration::from_millis(1)),
            }
        }
    }

    #[derive(Debug, Deserialize, PartialEq)]
    struct Login {
        user: String,
        pass: String,
    }

    #[test]
    fn json_extractor() {
        let mut req = Request::post_json("/login", r#"{"user":"a","pass":"b"}"#);
        let Json(v) = poll_ok(Json::<Login>::extract(&mut req)).unwrap();
        assert_eq!(
            v,
            Login {
                user: "a".into(),
                pass: "b".into()
            }
        );
    }

    trait ExtractIt: FromRequest<NoState> {
        fn extract(
            req: &mut Request,
        ) -> impl Future<Output = Result<Self, <Self as FromRequest<NoState>>::Error>> + Send
        where
            Self: Sized,
        {
            <Self as FromRequest<NoState>>::from_request(req, &NoState)
        }
    }
    impl<T: FromRequest<NoState>> ExtractIt for T {}

    #[test]
    fn json_extractor_rejects_deep_nesting_without_unwinding_the_process() {
        // 默认递归上限必须把不可信深层 JSON 变成 4xx，而不是进程栈溢出。
        // 2000 层远高于 serde_json 的默认 128 层限制，也远小于连接层报体上限。
        let mut body = String::with_capacity(4001);
        body.extend(std::iter::repeat_n('[', 2000));
        body.push('0');
        body.extend(std::iter::repeat_n(']', 2000));
        let mut req = Request::post_json("/json", body);

        match poll_ok(Json::<serde_json::Value>::extract(&mut req)) {
            Ok(_) => panic!("超过递归上限的 JSON 必须拒绝"),
            Err(err) => assert_eq!(err.status(), StatusCode::BAD_REQUEST),
        }
    }

    #[test]
    fn json_rejects_wrong_content_type() {
        let mut req = Request::get("/x");
        req.headers_mut()
            .insert(KnownHeader::ContentType, "application/octet-stream");
        req.set_body(Body::fixed("{}"));
        match poll_ok(Json::<Login>::extract(&mut req)) {
            Ok(_) => panic!("非 JSON 内容类型应被拒绝"),
            Err(e) => assert_eq!(e.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE),
        }
    }

    #[test]
    fn query_extractor_with_defaults() {
        #[derive(Deserialize)]
        struct P {
            page: u32,
            #[serde(default)]
            size: Option<u32>,
        }
        let mut req = Request::get("/list?page=3");
        let Query(p) = poll_ok(Query::<P>::extract(&mut req)).unwrap();
        assert_eq!(p.page, 3);
        assert_eq!(p.size, None);
    }

    #[test]
    fn path_extractor_scalar_and_struct() {
        let mut req = Request::get("/u/1");
        req.params_mut().push("id", "1");
        let Path(id) = poll_ok(Path::<u64>::extract(&mut req)).unwrap();
        assert_eq!(id, 1);

        #[derive(Deserialize, PartialEq, Debug)]
        struct Two {
            id: u64,
            tab: String,
        }
        let mut req2 = Request::get("/u/2/posts");
        req2.params_mut().push("id", "2");
        req2.params_mut().push("tab", "posts");
        let Path(v) = poll_ok(Path::<Two>::extract(&mut req2)).unwrap();
        assert_eq!(
            v,
            Two {
                id: 2,
                tab: "posts".into()
            }
        );
    }

    #[test]
    fn form_extractor_decodes_plus_and_percent() {
        let mut req = Request::get("/login");
        req.set_body(Body::fixed("user=a+b&pass=%40x"));
        let UrlForm(v) = poll_ok(UrlForm::<Login>::extract(&mut req)).unwrap();
        assert_eq!(
            v,
            Login {
                user: "a b".into(),
                pass: "@x".into()
            }
        );
    }

    #[test]
    fn payload_and_raw_request_and_method() {
        let mut req = Request::post_json("/x", "body-bytes");
        let Payload(b) = poll_ok(Payload::extract(&mut req)).unwrap();
        assert_eq!(&b[..], b"body-bytes");

        let mut req2 = Request::get("/y");
        let m = poll_ok(Method::extract(&mut req2)).unwrap();
        assert_eq!(m, Method::Get);
        let RawRequest(r) = poll_ok(RawRequest::extract(&mut req2)).unwrap();
        assert_eq!(r.path(), "/y");
    }

    #[test]
    fn headers_and_cookies() {
        let mut req = Request::get("/");
        req.headers_mut().append("X-Trace-Id", "t1");
        req.headers_mut()
            .append(KnownHeader::Cookie, "sid=abc; theme=dark; empty=");
        let hp = poll_ok(HeaderPairs::extract(&mut req)).unwrap();
        assert_eq!(hp.get("x-trace-id"), Some("t1"));
        let ck = poll_ok(Cookies::extract(&mut req)).unwrap();
        assert_eq!(ck.get("sid"), Some("abc"));
        assert_eq!(ck.get("theme"), Some("dark"));
        assert_eq!(ck.get("empty"), Some(""));
        assert_eq!(ck.get("none"), None);
    }

    #[test]
    fn client_ip_respects_trust_proxy() {
        use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
        let mut req = Request::get("/");
        let peer: SocketAddr = SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 1), 5555).into();
        req.set_remote_addr(peer);
        req.headers_mut()
            .insert(KnownHeader::XForwardedFor, "203.0.113.9, 10.0.0.1");
        // 默认不信任代理头
        let ClientIp(ip) = poll_ok(ClientIp::extract(&mut req)).unwrap();
        assert_eq!(ip, IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)));
        // 标记信任后取**最右**段（代理追加的真实来源）
        req.extensions_mut().insert(PeerInfo {
            addr: peer,
            trust_proxy: true,
        });
        let ClientIp(ip) = poll_ok(ClientIp::extract(&mut req)).unwrap();
        assert_eq!(
            ip,
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            "最左的 203.0.113.9 是客户端自称，最右的 10.0.0.1 才是代理看到的"
        );
    }

    #[test]
    fn client_ip_handles_ipv6_shapes() {
        use std::net::SocketAddr;
        let mut req = Request::get("/");
        // 双栈 socket 交上来的 ::ffff:a.b.c.d 必须与写成 v4 时同判：
        // 否则同一台主机会在限流桶、名单与审计里变成两个来源
        let peer: SocketAddr = "[::ffff:203.0.113.7]:40000".parse().unwrap();
        req.set_remote_addr(peer);
        let ClientIp(ip) = poll_ok(ClientIp::extract(&mut req)).unwrap();
        assert_eq!(
            ip,
            "203.0.113.7".parse::<std::net::IpAddr>().unwrap(),
            "v4-mapped 必须还原"
        );

        req.extensions_mut().insert(PeerInfo {
            addr: peer,
            trust_proxy: true,
        });

        // 方括号写法（RFC 3986 的 v6 形态）要能读；放在最右段才是真来源
        req.headers_mut()
            .insert(KnownHeader::XForwardedFor, "10.0.0.1, [2001:db8::1]");
        let ClientIp(ip) = poll_ok(ClientIp::extract(&mut req)).unwrap();
        assert_eq!(ip, "2001:db8::1".parse::<std::net::IpAddr>().unwrap());

        // 链路本地带 zone：丢掉 zone 只留地址（std 的 Ipv6Addr 没有 zone，也不能拿它做判定）
        req.headers_mut()
            .insert(KnownHeader::XForwardedFor, "fe80::1%eth0");
        let ClientIp(ip) = poll_ok(ClientIp::extract(&mut req)).unwrap();
        assert_eq!(ip, "fe80::1".parse::<std::net::IpAddr>().unwrap());

        // 最右值是 "unknown"（代理写不出地址）：回落实际对端，
        // 绝不往链的更左边找——那一段是客户端自己写的
        req.headers_mut()
            .insert(KnownHeader::XForwardedFor, "10.0.0.1, unknown");
        let ClientIp(ip) = poll_ok(ClientIp::extract(&mut req)).unwrap();
        assert_eq!(ip, "203.0.113.7".parse::<std::net::IpAddr>().unwrap());
    }

    #[test]
    fn request_id_absent_is_empty() {
        let mut req = Request::get("/");
        let rid = poll_ok(RequestId::extract(&mut req)).unwrap();
        assert_eq!(rid.0, "");
        req.extensions_mut()
            .insert(xorevia_core::context::RequestIdValue("r-1".into()));
        let rid = poll_ok(RequestId::extract(&mut req)).unwrap();
        assert_eq!(rid.0, "r-1");
    }

    #[test]
    fn json_response_sets_content_type() {
        let resp = Json(serde_json::json!({"ok": true})).into_response();
        assert_eq!(
            resp.headers().get(KnownHeader::ContentType),
            Some(b"application/json; charset=utf-8".as_slice())
        );
    }

    #[test]
    fn params_helper_api() {
        let mut p = Params::new();
        p.push("a", "1");
        p.push(String::from("b"), String::from("2"));
        assert_eq!(p.get("a"), Some("1"));
        assert_eq!(p.get("b"), Some("2"));
        assert_eq!(p.len(), 2);
        p.truncate(1);
        assert_eq!(p.len(), 1);
        let mut req = Request::get("/");
        *req.params_mut() = p;
        assert_eq!(req.params().iter().count(), 1);
        let _ = HeaderMap::new();
    }

    #[test]
    fn not_implemented_returns_501() {
        let resp = not_implemented("创建用户接口待实现");
        assert_eq!(resp.status(), StatusCode::NOT_IMPLEMENTED);
    }
}
