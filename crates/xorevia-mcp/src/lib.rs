//! AI MCP 服务端组件包:Model Context Protocol over Streamable HTTP,自研零第三方 SDK。
//!
//! ## 定位(2026-11-12 新增,"超出 nginx OSS 能力"一族,见 14 卷 §7)
//!
//! MCP 是 AI 助手(Claude 等)连接数据源与工具的开放协议。本组件把 Xorevia 变成一个
//! MCP server:AI 客户端 POST JSON-RPC 到挂载端点,即可发现并调用该 Xorevia 实例
//! 暴露的 tools / resources / prompts——独立版用它把**运维面板能力**开放给 AI
//! (system / monitor / files / sites,见 app-shared 的桥接层)。
//!
//! ## 协议口径
//!
//! - 版本锚定 [`protocol::PROTOCOL_VERSION`](`2025-06-18`),兼容 `2025-03-26`;
//!   客户端请求更老版本时按 spec 回本组件最新版本。
//! - 传输:Streamable HTTP 的 **POST 单端点**(JSON 响应)。服务器不主动推送,
//!   因此 `GET`(SSE 流)按 spec 允许的方式回 405;`DELETE` 用于客户端显式终止会话。
//! - JSON-RPC 2.0 信封;MCP 2025-06-18 已移除 batch,**收到数组按 -32600 拒绝**。
//! - 会话:`initialize` 响应携带 `Mcp-Session-Id`,后续请求必须携带;缺失/过期/未知
//!   一律 404(客户端应重新 initialize)。工具业务错误是**结果**(`isError=true`),
//!   不是协议错误;未知工具名才是 -32602。
//!
//! ## 安全模型(与 `xorevia-panel` 的 PanelGuard 同源)
//!
//! 端点内建回环守卫:只看**直连对端**(`peer_ip`,不吃 `X-Forwarded-For`)、
//! 拿不到对端一律拒绝(fail-closed);显式开启时必须配置令牌(`Mcp::with_token`,随
//! 独立版 `[mcp].token` 传入),并答对 `Authorization: Bearer` 才放行,
//! 常量时间比对。令牌层另有**猜测节流**(与面板登录限速同口径的 trial-slot 语义):
//! 连续 5 次错误锁 60 秒,锁定期内每 60 秒放行一次验证——错误续锁(攻击者被压到
//! 约 1 次/分钟),正确令牌清桶,合法客户端最多等一个窗口,不依赖攻击者恰好停手。
//! MCP 是文件的 AI 操作面,与面板同级;远程使用请走 SSH 隧道。
//!
//! ## 边界(登记,后续可加)
//!
//! GET SSE 服务器主动推送(资源订阅/进度通知)、stdio 传输、OAuth 授权层、
//! `listChanged` 动态通知:均未实现;tools/resources/prompts 的能力面在
//! initialize 时如实宣告为无推送。
//!
//! ## 挂载(app 层/内嵌宿主)
//!
//! ```ignore
//! let mcp = Mcp::new("xorevia").version("0.1.0")
//!     .tool(Tool::new("ping_db", "检查数据库连通性", handler));
//! // Router::new().any("/", mcp) 后挂到任意前缀(独立版挂 /api/mcp)
//! ```

pub mod jsonrpc;
pub mod protocol;
pub mod session;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use xorevia_core::context::BoxFuture;
use xorevia_core::error::AppError;
use xorevia_core::http::{Body, IntoResponse, KnownHeader, Method, Request, Response, StatusCode};
use xorevia_handler::Handler;
use xorevia_telemetry::{Level, log};
use serde_json::{Value, json};

use jsonrpc::{
    INVALID_PARAMS, INVALID_REQUEST, METHOD_NOT_FOUND, PARSE_ERROR, RpcError, RpcRequest,
    RpcResponse,
};
use protocol::{
    CallToolResult, InitializeParams, PROTOCOL_VERSION, PromptDef, PromptMessage, ResourceContents,
    ResourceDef, ToolDef,
};

/// 会话头(Streamable HTTP spec 的 `Mcp-Session-Id`)。
pub const SESSION_HEADER: &str = "mcp-session-id";

/// 工具处理函数:收 JSON 参数,返回结果(任意 JSON,包成 text content)或
/// 业务错误消息(包成 `isError=true` 的结果)。
pub type ToolHandler =
    Arc<dyn Fn(Value) -> BoxFuture<'static, Result<Value, String>> + Send + Sync>;
/// 资源读取函数:返回文本内容(二进制资源登记为边界)。
pub type ResourceReader = Arc<dyn Fn() -> BoxFuture<'static, Result<String, String>> + Send + Sync>;
/// 提示词构建函数:收 JSON 参数,返回消息列表。
pub type PromptBuilder =
    Arc<dyn Fn(Value) -> BoxFuture<'static, Result<Vec<PromptMessage>, String>> + Send + Sync>;

/// 一个 MCP 工具。
pub struct Tool {
    pub name: String,
    pub description: Option<String>,
    pub input_schema: Value,
    pub handler: ToolHandler,
}

impl Tool {
    pub fn new(
        name: impl Into<String>,
        description: impl Into<String>,
        handler: ToolHandler,
    ) -> Tool {
        Tool {
            name: name.into(),
            description: Some(description.into()),
            input_schema: json!({ "type": "object" }),
            handler,
        }
    }

    /// 覆盖输入 schema(JSON Schema 形状;默认 `{"type":"object"}`)。
    pub fn input_schema(mut self, schema: Value) -> Tool {
        self.input_schema = schema;
        self
    }
}

/// 一个 MCP 资源(text-only)。
pub struct Resource {
    pub uri: String,
    pub name: String,
    pub description: Option<String>,
    pub mime_type: Option<String>,
    pub reader: ResourceReader,
}

impl Resource {
    pub fn new(
        uri: impl Into<String>,
        name: impl Into<String>,
        reader: ResourceReader,
    ) -> Resource {
        Resource {
            uri: uri.into(),
            name: name.into(),
            description: None,
            mime_type: None,
            reader,
        }
    }

    pub fn description(mut self, d: impl Into<String>) -> Resource {
        self.description = Some(d.into());
        self
    }

    pub fn mime(mut self, m: impl Into<String>) -> Resource {
        self.mime_type = Some(m.into());
        self
    }
}

/// 一个 MCP 提示词模板。
pub struct Prompt {
    pub name: String,
    pub description: Option<String>,
    pub arguments: Vec<protocol::PromptArg>,
    pub builder: PromptBuilder,
}

impl Prompt {
    pub fn new(name: impl Into<String>, builder: PromptBuilder) -> Prompt {
        Prompt {
            name: name.into(),
            description: None,
            arguments: Vec::new(),
            builder,
        }
    }

    pub fn description(mut self, d: impl Into<String>) -> Prompt {
        self.description = Some(d.into());
        self
    }

    pub fn arguments(mut self, args: Vec<protocol::PromptArg>) -> Prompt {
        self.arguments = args;
        self
    }
}

/// MCP 服务端:注册面(tools/resources/prompts)+ Streamable HTTP 分发。
///
/// 对状态 `S` 泛型(端点不读业务状态,同 [`xorevia_panel`](https://docs.rs) 的口径);
/// 实现 [`Handler`] 后可直接进 `Router`(独立版挂 `/api/mcp`)。
///
/// 不派生 `Debug`:可选令牌是秘密,不能经由任何格式化输出泄漏。
#[derive(Clone)]
pub struct Mcp {
    name: String,
    version: String,
    instructions: Option<String>,
    tools: Vec<Arc<Tool>>,
    resources: Vec<Arc<Resource>>,
    prompts: Vec<Arc<Prompt>>,
    session_ttl: Duration,
    token: Option<Arc<str>>,
    /// 本地字面量之外显式允许的 Host/Origin 主机名（不含端口/方括号）。
    allowed_hosts: Arc<[Arc<str>]>,
    /// 每个服务端实例独享的会话表，克隆时共享。
    sessions: Arc<session::SessionTable>,
    /// 令牌猜测节流表，克隆时共享（与 `sessions` 同口径：一个实例一套状态）。
    throttle: Arc<Throttle>,
}

impl Mcp {
    pub fn new(name: impl Into<String>) -> Mcp {
        Mcp {
            name: name.into(),
            version: "0.1.0".into(),
            instructions: None,
            tools: Vec::new(),
            resources: Vec::new(),
            prompts: Vec::new(),
            session_ttl: Duration::from_secs(30 * 60),
            token: None,
            allowed_hosts: Vec::<Arc<str>>::new().into(),
            sessions: Arc::new(session::SessionTable::new(session::DEFAULT_MAX_SESSIONS)),
            throttle: Arc::new(Throttle::default()),
        }
    }

    /// 配置 Bearer 令牌（与面板令牌层同一语义）。
    ///
    /// MCP 是面板的 AI 操作面，能读文件、改站点：配置令牌后，AI 客户端
    /// initialize/调用都要带同一个 `Authorization: Bearer` 头。空白令牌是
    /// 配置错误，不能静默退化为"仅回环"。
    pub fn with_token(mut self, token: Arc<str>) -> Mcp {
        assert!(!token.trim().is_empty(), "MCP token must not be blank");
        self.token = Some(token);
        self
    }

    /// 配置本地 Host/Origin 之外的显式白名单（与 `[panel].allowed_hosts` 同源）。
    ///
    /// 每项只接受主机名或 IP 字面量，可带方括号；端口、路径、userinfo 与空白
    /// 都是配置错误。Host 和 Origin 共用这份名单，避免 DNS rebinding 判定分叉。
    pub fn with_allowed_hosts(mut self, hosts: Vec<String>) -> Mcp {
        let normalized: Vec<Arc<str>> = hosts
            .into_iter()
            .map(|raw| {
                let host = raw.trim().trim_matches(['[', ']']);
                assert!(
                    !host.is_empty()
                        && !host.contains(['/', '@'])
                        && !host.chars().any(char::is_whitespace),
                    "invalid MCP allowed host: {raw:?}"
                );
                Arc::from(host)
            })
            .collect();
        self.allowed_hosts = normalized.into();
        self
    }

    /// 设置会话表容量（默认 1024，绝对上限 65536）。
    pub fn max_sessions(mut self, max_sessions: usize) -> Mcp {
        self.sessions = Arc::new(session::SessionTable::new(max_sessions));
        self
    }

    /// 服务器版本(`serverInfo.version`)。
    pub fn version(mut self, v: impl Into<String>) -> Mcp {
        self.version = v.into();
        self
    }

    /// 给 AI 客户端的使用说明(`initialize` 结果的 `instructions`)。
    pub fn instructions(mut self, i: impl Into<String>) -> Mcp {
        self.instructions = Some(i.into());
        self
    }

    /// 会话 TTL(默认 30 分钟;到期后客户端须重新 initialize)。
    pub fn session_ttl(mut self, ttl: Duration) -> Mcp {
        self.session_ttl = ttl;
        self
    }

    pub fn tool(mut self, tool: Tool) -> Mcp {
        // 同名注册是配置错误:静默覆盖会让 AI 看到的清单与实际行为分叉。
        assert!(
            !self.tools.iter().any(|t| t.name == tool.name),
            "duplicate MCP tool: {}",
            tool.name
        );
        self.tools.push(Arc::new(tool));
        self
    }

    pub fn resource(mut self, resource: Resource) -> Mcp {
        assert!(
            !self.resources.iter().any(|r| r.uri == resource.uri),
            "duplicate MCP resource uri: {}",
            resource.uri
        );
        self.resources.push(Arc::new(resource));
        self
    }

    pub fn prompt(mut self, prompt: Prompt) -> Mcp {
        assert!(
            !self.prompts.iter().any(|p| p.name == prompt.name),
            "duplicate MCP prompt: {}",
            prompt.name
        );
        self.prompts.push(Arc::new(prompt));
        self
    }

    /// 回环守卫(fail-closed) + 可选 Bearer 令牌:MCP 是文件的 AI 操作面,与面板同级。
    ///
    /// 三要点与 `xorevia-panel::guard` 同源(直连对端 / 归一化 v4-mapped / fail-closed);
    /// 令牌是第二道闸,不是回环的替代品。令牌比对走常量时间(逐字节 XOR 累加),
    /// 避免计时侧信道逐字节猜令牌。
    fn guard(&self, req: &Request) -> Option<Response> {
        let loopback = req.peer_ip().is_some_and(|ip| ip.is_loopback());
        if !loopback {
            return Some(
                AppError::Forbidden(
                    "MCP 端点只允许本机回环地址访问;远程请走 SSH 隧道,不要经反向代理对公网开放"
                        .into(),
                )
                .into_response(),
            );
        }
        // 对端来自 PROXY 头就不再是"直连回环"：与面板同口径的运行时兜底，
        // 防止内嵌宿主把 MCP 挂在 proxy_protocol 监听上。
        if req
            .extensions()
            .get::<xorevia_core::context::ProxyProtocolPeer>()
            .is_some_and(|m| m.0)
        {
            return Some(
                AppError::Forbidden("MCP 端点不接受经 PROXY protocol 改写的对端".into())
                    .into_response(),
            );
        }
        // Host 是 DNS rebinding 时唯一仍保留真实域名的字段；判定口径与
        // PanelGuard 一致：缺 Host 的内部派发放行，非法/非白名单 Host 拒绝。
        if !self.host_allowed(req.headers()) {
            return Some(
                AppError::Forbidden("MCP 端点拒绝非白名单 Host（DNS rebinding 防护）".into())
                    .into_response(),
            );
        }
        // 浏览器跨站 fetch 必带 Origin；`null`、非 http(s) 与非白名单来源拒绝。
        if let Some(origin) = req.headers().get_str("origin").map(|v| v.into_owned())
            && !self.origin_allowed(
                &origin,
                req.headers().get_str(KnownHeader::Host.as_str()).as_deref(),
            )
        {
            return Some(
                AppError::Forbidden("MCP 端点拒绝跨站 Origin（DNS rebinding 防护）".into())
                    .into_response(),
            );
        }
        if let Some(expected) = &self.token {
            // 猜测节流（trial-slot，见模块文档）：锁定且未到试饮窗口 → 429。
            // 放行时消费一个窗口，之后无论对错 60 秒内不再放行。
            let peer = Throttle::peer_key(req);
            if let Some(retry_after_secs) = self.throttle.check(&peer) {
                return Some(
                    AppError::TooManyRequests { retry_after_secs }.to_response(),
                );
            }
            // 头值是不可信输入:get_str 对非 UTF-8 返回 None;先转 owned 再拆
            // scheme,避免 Cow 的借用从临时值里漏出去。
            let presented = req
                .headers()
                .get_str(KnownHeader::Authorization.as_str())
                .map(|v| v.into_owned());
            let ok = presented
                .as_deref()
                .and_then(|v| v.split_once(' '))
                .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("bearer"))
                .is_some_and(|(_, rest)| ct_eq(rest.trim().as_bytes(), expected.as_bytes()));
            if !ok {
                self.throttle.failure(&peer);
                return Some(
                    Response::with_status(StatusCode::UNAUTHORIZED)
                        .header("www-authenticate", "Bearer")
                        .header(
                            KnownHeader::ContentType.as_str(),
                            "text/plain; charset=utf-8",
                        )
                        .body(b"401 Unauthorized: MCP token required\n".to_vec()),
                );
            }
            // 正确令牌清桶：合法客户端不因之前的误输被锁
            self.throttle.success(&peer);
        }
        None
    }

    /// Host 是否命中本地字面量或显式白名单；缺 Host 的内部派发放行。
    fn host_allowed(&self, headers: &xorevia_core::http::HeaderMap) -> bool {
        let Some(raw) = headers.get_str(KnownHeader::Host.as_str()) else {
            return true;
        };
        xorevia_core::util::addr::split_authority(raw.trim())
            .is_some_and(|authority| self.host_in_allowlist(authority.host))
    }

    fn host_in_allowlist(&self, host: &str) -> bool {
        if host.eq_ignore_ascii_case("localhost") {
            return true;
        }
        if let Ok(ip) = host.parse::<std::net::IpAddr>()
            && xorevia_core::util::addr::normalize_mapped(ip).is_loopback()
        {
            return true;
        }
        self.allowed_hosts
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(host))
    }

    /// Origin 只接受无路径的 http(s) authority，主机命中同一份 Host 白名单，
    /// 且必须与本次请求的 Host **同源到端口**——口径与 PanelGuard 一致。
    /// 只查白名单不绑 Host 会让 `http://localhost:3000` 的页面带着合法令牌
    /// 调 `localhost:8080/api/mcp` 并操作文件；Strict Cookie 不按端口隔离，
    /// 跨端口就是跨源。
    /// `split_authority` 同时修掉 IPv6 无端口解析：`http://[::1]` 不会被切成 `"["`。
    fn origin_allowed(&self, origin: &str, host_header: Option<&str>) -> bool {
        let Some((scheme, rest)) = origin.split_once("://") else {
            return false; // 含 `null`
        };
        if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
            return false;
        }
        if rest.contains(['/', '?', '#', '@']) {
            return false;
        }
        let Some(host_header) = host_header else {
            return false;
        };
        let Some(origin_authority) = xorevia_core::util::addr::split_authority(rest) else {
            return false;
        };
        let Some(host_authority) = xorevia_core::util::addr::split_authority(host_header.trim())
        else {
            return false;
        };
        origin_authority
            .host
            .eq_ignore_ascii_case(host_authority.host)
            && origin_authority.port == host_authority.port
            && self.host_in_allowlist(origin_authority.host)
    }

    fn session_ok(&self, req: &Request) -> bool {
        let Some(v) = req.headers().get(SESSION_HEADER) else {
            return false;
        };
        let Ok(s) = std::str::from_utf8(v) else {
            return false;
        };
        self.sessions.validate(s, self.session_ttl)
    }

    fn take_session(req: &Request) -> Option<String> {
        let v = req.headers().get(SESSION_HEADER)?;
        std::str::from_utf8(v).ok().map(String::from)
    }

    async fn handle(&self, req: Request) -> Response {
        if let Some(denied) = self.guard(&req) {
            return denied;
        }
        match req.method() {
            Method::Post => self.handle_post(req).await,
            Method::Delete => self.handle_delete(&req),
            // 无服务器主动消息(见模块文档"边界"),GET SSE 按 spec 允许回 405
            _ => Response::builder()
                .status(StatusCode::METHOD_NOT_ALLOWED)
                .body(Bytes::from_static(
                    b"MCP HTTP transport: use POST (Streamable HTTP); GET SSE is not provided",
                )),
        }
    }

    fn handle_delete(&self, req: &Request) -> Response {
        // DELETE 只能终止请求自带的、尚未过期的会话。不放行"只知道一个泄露
        // 的 session id 就能把别人踢下线"的路径：那是会话 DoS，不是客户端
        // 主动退出（POST 路径上的 session_ok 闸门此前只覆盖了通知/方法）。
        if !self.session_ok(req) {
            return Response::builder()
                .status(StatusCode::UNAUTHORIZED)
                .body(Bytes::from_static(
                    b"MCP session required or expired for DELETE\n",
                ));
        }
        if let Some(sid) = Self::take_session(req) {
            self.sessions.terminate(&sid);
        }
        Response::builder()
            .status(StatusCode::NO_CONTENT)
            .body(Body::empty())
    }

    async fn handle_post(&self, req: Request) -> Response {
        let bytes: Bytes = match req.body() {
            Body::Fixed(b) => b.clone(),
            _ => Bytes::new(),
        };
        // MCP 2025-06-18 移除 batch:数组一律 -32600(而不是解析失败后的 -32700)
        let value: Value = match serde_json::from_slice(&bytes) {
            Ok(v) => v,
            Err(e) => {
                return json_response(RpcResponse::failure(
                    Value::Null,
                    RpcError::new(PARSE_ERROR, format!("parse error: {e}")),
                ));
            }
        };
        if value.is_array() {
            return json_response(RpcResponse::failure(
                Value::Null,
                RpcError::new(
                    INVALID_REQUEST,
                    "batch requests were removed in MCP 2025-06-18; send one message per POST",
                ),
            ));
        }
        let rpc: RpcRequest = match serde_json::from_value(value) {
            Ok(r) => r,
            Err(e) => {
                return json_response(RpcResponse::failure(
                    Value::Null,
                    RpcError::new(INVALID_REQUEST, format!("invalid JSON-RPC request: {e}")),
                ));
            }
        };
        if rpc.jsonrpc != "2.0" {
            return json_response(RpcResponse::failure(
                rpc.id.clone().unwrap_or(Value::Null),
                RpcError::new(INVALID_REQUEST, "jsonrpc field must be \"2.0\""),
            ));
        }
        // 通知:不回 JSON-RPC 体,按传输层约定回 202
        if rpc.is_notification() {
            return Response::builder()
                .status(StatusCode::ACCEPTED)
                .body(Body::empty());
        }
        let id = rpc.id.unwrap_or(Value::Null);
        match rpc.method.as_str() {
            "initialize" => {
                let params: InitializeParams = serde_json::from_value(rpc.params.clone())
                    .unwrap_or(InitializeParams {
                        protocol_version: None,
                        capabilities: Value::Null,
                        client_info: Value::Null,
                    });
                let version = params
                    .protocol_version
                    .as_deref()
                    .map(protocol::negotiate)
                    .unwrap_or(PROTOCOL_VERSION);
                let mut result = json!({
                    "protocolVersion": version,
                    "capabilities": protocol::server_capabilities(),
                    "serverInfo": { "name": self.name, "version": self.version },
                });
                if let Some(i) = &self.instructions {
                    result["instructions"] = json!(i);
                }
                let Some(sid) = self.sessions.create(self.session_ttl) else {
                    return Response::builder()
                        .status(StatusCode::SERVICE_UNAVAILABLE)
                        .header("retry-after", "1")
                        .header(KnownHeader::ContentType.as_str(), "text/plain; charset=utf-8")
                        .body(Bytes::from_static(
                            b"MCP session capacity reached; retry after expiring or terminating a session\n",
                        ));
                };
                json_session_response(RpcResponse::success(id, result), &sid)
            }
            "ping" => json_response(RpcResponse::success(id, json!({}))),
            "notifications/initialized" => {
                // 客户端确认通知不该带 id(上面已按通知分流);带 id 到这里说明客户端实现有误
                json_response(RpcResponse::failure(
                    id,
                    RpcError::new(
                        INVALID_REQUEST,
                        "notifications/initialized must not carry an id",
                    ),
                ))
            }
            // ---- 以下全部要求有效会话 ----
            "tools/list" => {
                if !self.session_ok(&req) {
                    return session_expired();
                }
                let tools: Vec<ToolDef> = self
                    .tools
                    .iter()
                    .map(|t| ToolDef {
                        name: t.name.clone(),
                        description: t.description.clone(),
                        input_schema: t.input_schema.clone(),
                    })
                    .collect();
                json_response(RpcResponse::success(id, json!({ "tools": tools })))
            }
            "tools/call" => {
                if !self.session_ok(&req) {
                    return session_expired();
                }
                let name = rpc.params["name"].as_str().unwrap_or("").to_string();
                let Some(tool) = self.tools.iter().find(|t| t.name == name) else {
                    return json_response(RpcResponse::failure(
                        id,
                        RpcError::new(INVALID_PARAMS, format!("unknown tool: {name}")),
                    ));
                };
                let args = match rpc.params.get("arguments") {
                    Some(Value::Null) | None => json!({}),
                    Some(v) => v.clone(),
                };
                // 工具业务错误按 spec 是 isError=true 的结果,不是协议错误
                let result = match (tool.handler)(args).await {
                    Ok(v) => CallToolResult::text(v),
                    Err(msg) => CallToolResult::error(&msg),
                };
                json_response(RpcResponse::success(
                    id,
                    serde_json::to_value(result).unwrap_or(Value::Null),
                ))
            }
            "resources/list" => {
                if !self.session_ok(&req) {
                    return session_expired();
                }
                let items: Vec<ResourceDef> = self
                    .resources
                    .iter()
                    .map(|r| ResourceDef {
                        uri: r.uri.clone(),
                        name: r.name.clone(),
                        description: r.description.clone(),
                        mime_type: r.mime_type.clone(),
                    })
                    .collect();
                json_response(RpcResponse::success(id, json!({ "resources": items })))
            }
            "resources/read" => {
                if !self.session_ok(&req) {
                    return session_expired();
                }
                let uri = rpc.params["uri"].as_str().unwrap_or("").to_string();
                let Some(r) = self.resources.iter().find(|r| r.uri == uri) else {
                    return json_response(RpcResponse::failure(
                        id,
                        RpcError::new(INVALID_PARAMS, format!("unknown resource: {uri}")),
                    ));
                };
                let mime = r.mime_type.clone();
                match (r.reader)().await {
                    Ok(text) => {
                        let contents = ResourceContents {
                            uri: r.uri.clone(),
                            mime_type: mime,
                            text,
                        };
                        json_response(RpcResponse::success(id, json!({ "contents": [contents] })))
                    }
                    Err(msg) => json_response(RpcResponse::failure(
                        id,
                        RpcError::new(jsonrpc::INTERNAL_ERROR, msg),
                    )),
                }
            }
            "prompts/list" => {
                if !self.session_ok(&req) {
                    return session_expired();
                }
                let items: Vec<PromptDef> = self
                    .prompts
                    .iter()
                    .map(|p| PromptDef {
                        name: p.name.clone(),
                        description: p.description.clone(),
                        arguments: if p.arguments.is_empty() {
                            None
                        } else {
                            Some(p.arguments.clone())
                        },
                    })
                    .collect();
                json_response(RpcResponse::success(id, json!({ "prompts": items })))
            }
            "prompts/get" => {
                if !self.session_ok(&req) {
                    return session_expired();
                }
                let name = rpc.params["name"].as_str().unwrap_or("").to_string();
                let Some(p) = self.prompts.iter().find(|p| p.name == name) else {
                    return json_response(RpcResponse::failure(
                        id,
                        RpcError::new(INVALID_PARAMS, format!("unknown prompt: {name}")),
                    ));
                };
                let args = match rpc.params.get("arguments") {
                    Some(Value::Null) | None => json!({}),
                    Some(v) => v.clone(),
                };
                match (p.builder)(args).await {
                    Ok(messages) => {
                        json_response(RpcResponse::success(id, json!({ "messages": messages })))
                    }
                    Err(msg) => json_response(RpcResponse::failure(
                        id,
                        RpcError::new(jsonrpc::INTERNAL_ERROR, msg),
                    )),
                }
            }
            other => json_response(RpcResponse::failure(
                id,
                RpcError::new(METHOD_NOT_FOUND, format!("unknown method: {other}")),
            )),
        }
    }
}

fn session_expired() -> Response {
    // spec:会话过期/未知 → 404,客户端应重新 initialize
    Response::builder()
        .status(StatusCode::NOT_FOUND)
        .body(Bytes::new())
}

fn json_response(resp: RpcResponse) -> Response {
    let bytes = serde_json::to_vec(&resp).unwrap_or_default();
    Response::json_bytes(bytes)
}

fn json_session_response(resp: RpcResponse, sid: &str) -> Response {
    let mut out = json_response(resp);
    out.headers_mut().append(SESSION_HEADER, sid.to_string());
    out
}

pub use protocol::PromptArg;

impl<S: Clone + Send + Sync + 'static> Handler<S, (), Response> for Mcp {
    fn call(&self, req: Request, _state: S) -> BoxFuture<'static, Response> {
        let this = self.clone();
        Box::pin(async move { this.handle(req).await })
    }
}

// 保证 ToolHandler 的 Future 由调用方手写 Box::pin 即可满足 Send 约束;
// 这里显式绑定一次,避免使用方漏写时得到难读的报错。
#[allow(dead_code)]
fn _assert_tool_handler_future(h: &ToolHandler) -> BoxFuture<'static, Result<Value, String>> {
    h(json!({}))
}

// Future 必须可 Send:测试与桥接层共用这条编译期检查。
const _: fn(&ToolHandler) -> BoxFuture<'static, Result<Value, String>> =
    _assert_tool_handler_future;

/// 常量时间字节比较:等长输入的延迟只取决于长度(逐字节 XOR 累加,没有
/// "提前成功"的出口),长度不等立即 false(长度不是秘密)。与
/// `xorevia-panel::guard::ct_eq`、`xorevia-basic-auth` 的口令比较同一纪律;
/// 组件包互不依赖,各自持有一份是既有的隔离模式。
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

// ------------------------------------------------------------------ 令牌猜测节流

/// 与面板登录限速同口径的常量（trial-slot 语义，见模块文档）。
const TOKEN_MAX_FAILS: u32 = 5;
const TOKEN_LOCK_SECS: u64 = 60;
const TOKEN_TRIAL_SECS: u64 = 60;
/// 失败史 GC 窗口：与锁定上限同长，15 分钟无失败 = 重新开始。
const TOKEN_FAIL_HISTORY_SECS: u64 = 15 * 60;
const TOKEN_MAX_PEERS: usize = 4096;

#[derive(Debug)]
struct TokenAttempt {
    fails: u32,
    until_ms: i64,
    /// 锁定期内下一次"试饮"放行时刻。
    next_trial_ms: i64,
    last_fail_ms: i64,
}

/// 令牌猜测节流表：一个 `Mcp` 实例一套（克隆共享，与 `SessionTable` 同口径）。
///
/// 与面板 `xorevia-panel::auth` 的登录限速是**同一形态的两份实现**（组件包互不
/// 依赖，各自持有一份是既有的隔离模式）——两边必须一起修，见模块文档：
/// 1. 失败史按 [`TOKEN_FAIL_HISTORY_SECS`] 保留，串行连错 5 次同样触发锁定；
/// 2. 锁定期内每 [`TOKEN_TRIAL_SECS`] 秒放行一次验证（错误续锁、正确清桶）。
#[derive(Debug, Default)]
struct Throttle {
    map: Mutex<HashMap<String, TokenAttempt>>,
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

impl Throttle {
    /// 取对端键；拿不到地址用固定键，避免退化成"不限速"。
    /// 全部回环形态折叠成一个键（与面板 auth 同口径），避免本地攻击者
    /// 靠 127.0.0.1 / ::1 / v4-mapped 交替重试拿到多份失败预算。
    fn peer_key(req: &Request) -> String {
        match req.peer_ip() {
            Some(ip) if ip.is_loopback() => "loopback".to_string(),
            Some(ip) => ip.to_string(),
            None => "-".to_string(),
        }
    }

    /// 放行返回 `None`；拒绝返回 `Retry-After` 秒数。
    ///
    /// 锁中毒时 fail-open（宁可少一层限速也不把合法客户端锁死）但必须留痕
    /// （审计 L-13：静默跳过 = 限速失效对运维完全不可观测）。
    fn check(&self, peer: &str) -> Option<u64> {
        let now = now_ms();
        let Ok(mut map) = self.map.lock() else {
            log(
                Level::Warn,
                "mcp-throttle",
                "令牌节流表锁被污染：本次校验跳过限速（fail-open）",
            );
            return None;
        };
        // 失败史必须跨请求存活（否则串行尝试的下一次检查把 fails 归零，锁永远触发不了）
        map.retain(|_, a| {
            a.until_ms > now
                || now.saturating_sub(a.last_fail_ms) < TOKEN_FAIL_HISTORY_SECS as i64 * 1000
        });
        if map.len() >= TOKEN_MAX_PEERS && !map.contains_key(peer) {
            return Some(1);
        }
        let entry = map.entry(peer.to_string()).or_insert(TokenAttempt {
            fails: 0,
            until_ms: 0,
            next_trial_ms: 0,
            last_fail_ms: 0,
        });
        let locked = entry.until_ms > now;
        if locked && now < entry.next_trial_ms {
            return Some(((entry.next_trial_ms - now) / 1000).max(1) as u64);
        }
        if locked {
            // 消费试饮窗口：本次验证（无论对错）后 60 秒内不再放行
            entry.next_trial_ms = now.saturating_add(TOKEN_TRIAL_SECS as i64 * 1000);
        }
        None
    }

    fn failure(&self, peer: &str) {
        let now = now_ms();
        let Ok(mut map) = self.map.lock() else {
            log(
                Level::Warn,
                "mcp-throttle",
                "令牌节流表锁被污染：本次失败未记账（fail-open）",
            );
            return;
        };
        let entry = map.entry(peer.to_string()).or_insert(TokenAttempt {
            fails: 0,
            until_ms: 0,
            next_trial_ms: 0,
            last_fail_ms: 0,
        });
        entry.fails += 1;
        entry.last_fail_ms = now;
        if entry.fails >= TOKEN_MAX_FAILS {
            let over = entry.fails - TOKEN_MAX_FAILS;
            let lock_secs = TOKEN_LOCK_SECS
                .saturating_mul(1u64 << over.min(8))
                .min(TOKEN_FAIL_HISTORY_SECS);
            entry.until_ms = now.saturating_add((lock_secs * 1000) as i64);
            // 锁定开始/续期都推后试饮窗口：否则锁定瞬间白送一次猜测
            entry.next_trial_ms = now.saturating_add(TOKEN_TRIAL_SECS as i64 * 1000);
        }
    }

    fn success(&self, peer: &str) {
        match self.map.lock() {
            Ok(mut map) => {
                map.remove(peer);
            }
            Err(_) => {
                log(
                    Level::Warn,
                    "mcp-throttle",
                    "令牌节流表锁被污染：成功清零未能执行（fail-open）",
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use xorevia_core::http::HeaderMap;

    fn demo() -> Mcp {
        Mcp::new("xorevia-test")
            .version("9.9.9")
            .instructions("test server")
            .tool(Tool::new(
                "echo",
                "echoes arguments",
                Arc::new(|args| Box::pin(async move { Ok(args) })),
            ))
            .tool(Tool::new(
                "boom",
                "always fails",
                Arc::new(|_args| Box::pin(async move { Err("boom".to_string()) })),
            ))
            .resource(
                Resource::new(
                    "xorevia://x",
                    "X",
                    Arc::new(|| Box::pin(async { Ok("hi".to_string()) })),
                )
                .description("demo resource")
                .mime("text/plain"),
            )
            .prompt(
                Prompt::new(
                    "greet",
                    Arc::new(|args| {
                        Box::pin(async move {
                            Ok(vec![PromptMessage::user(format!(
                                "hi {}",
                                args["name"].as_str().unwrap_or("?")
                            ))])
                        })
                    }),
                )
                .description("demo prompt")
                .arguments(vec![protocol::PromptArg {
                    name: "name".into(),
                    description: None,
                    required: false,
                }]),
            )
    }

    fn post(body: &str, session: Option<&str>, peer: Option<&str>) -> Request {
        let mut h = HeaderMap::new();
        if let Some(s) = session {
            h.insert(SESSION_HEADER, s);
        }
        let mut r = Request::build(
            Method::Post,
            "/api/mcp",
            h,
            Body::Fixed(Bytes::from(body.to_owned())),
        )
        .unwrap();
        if let Some(p) = peer {
            r.set_remote_addr(p.parse().expect("对端地址"));
        }
        r
    }

    #[test]
    fn throttle_collapses_every_loopback_spelling_into_one_key() {
        let make = |raw: &str| {
            let mut r = Request::build(
                Method::Get,
                "/api/mcp",
                HeaderMap::new(),
                Body::empty(),
            )
            .unwrap();
            r.set_remote_addr(raw.parse().unwrap());
            r
        };
        let key = Throttle::peer_key(&make("127.0.0.1:1"));
        assert_eq!(key, Throttle::peer_key(&make("127.0.0.2:2")));
        assert_eq!(key, Throttle::peer_key(&make("[::1]:3")));
        assert_eq!(key, Throttle::peer_key(&make("[::ffff:127.0.0.1]:4")));
        assert_ne!(key, Throttle::peer_key(&make("203.0.113.7:5")));
    }

    async fn call(mcp: &Mcp, req: Request) -> (StatusCode, Value, Option<String>) {
        let resp = <Mcp as Handler<(), (), Response>>::call(mcp, req, ()).await;
        let sid = resp
            .headers()
            .get(SESSION_HEADER)
            .and_then(|v| std::str::from_utf8(v).ok())
            .map(String::from);
        let body = match resp.body() {
            Body::Fixed(b) => serde_json::from_slice(b).unwrap_or(Value::Null),
            _ => Value::Null,
        };
        (resp.status(), body, sid)
    }

    async fn init_and_get_session(mcp: &Mcp) -> String {
        let (status, body, sid) = call(
            mcp,
            post(
                r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"0"}}}"#,
                None,
                Some("127.0.0.1:5000"),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["result"]["protocolVersion"], "2025-06-18");
        assert_eq!(body["result"]["serverInfo"]["name"], "xorevia-test");
        assert_eq!(body["result"]["serverInfo"]["version"], "9.9.9");
        assert_eq!(body["result"]["instructions"], "test server");
        let sid = sid.expect("initialize 必须颁发会话头");
        // 客户端确认通知:202,无 JSON-RPC 体
        let (status, body, _) = call(
            mcp,
            post(
                r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
                Some(&sid),
                Some("127.0.0.1:5000"),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::ACCEPTED);
        assert_eq!(body, Value::Null);
        sid
    }

    #[tokio::test]
    async fn guard_rejects_public_peer_and_fail_closed() {
        let mcp = demo();
        let body = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#;
        let (status, _, _) = call(&mcp, post(body, None, Some("203.0.113.7:5000"))).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "非回环必须拒绝");
        // 没有对端信息(嵌入宿主直发)也必须拒绝,不能变成无条件放行
        let (status, _, _) = call(&mcp, post(body, None, None)).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        // 对端来自 PROXY 头时，即便声明的地址是回环也不能当作直连回环
        let mut proxied = post(body, None, Some("127.0.0.1:5000"));
        proxied
            .extensions_mut()
            .insert(xorevia_core::context::ProxyProtocolPeer(true));
        let (status, _, _) = call(&mcp, proxied).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "PROXY 改写的对端必须拒绝");
    }

    /// DNS rebinding：恶意网页把域名重绑到 127.0.0.1 后，跨站 fetch 一定带
    /// `Origin: http://evil.com`，而 TCP 直连对端依旧是回环——旧实现只看
    /// peer_ip，会把整组文件/站点工具交给任意网页。
    #[tokio::test]
    async fn cross_site_origin_is_rejected_even_from_loopback() {
        let mcp = demo();
        let body = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#;
        for bad in [
            "http://evil.example",
            "https://attacker.test:8443",
            "null",
            "http://127.0.0.1.evil.test",
        ] {
            let mut req = post(body, None, Some("127.0.0.1:5000"));
            req.headers_mut().insert("origin", bad);
            let (status, _, _) = call(&mcp, req).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "跨站 Origin 必须拒绝: {bad}");
        }
        // 本地来源必须与本次请求的 Host 同源到端口；scheme 不要求一致。
        for (ok, host) in [
            ("http://localhost:3000", "localhost:3000"),
            ("http://127.0.0.1:8080", "127.0.0.1:8080"),
            ("http://[::1]:8080", "[::1]:8080"),
            ("http://[::1]", "[::1]"),
            ("http://[::ffff:127.0.0.1]", "[::ffff:127.0.0.1]"),
        ] {
            let mut req = post(body, None, Some("127.0.0.1:5000"));
            req.headers_mut().insert("origin", ok);
            req.headers_mut().insert("host", host);
            let (status, _, _) = call(&mcp, req).await;
            assert_ne!(status, StatusCode::FORBIDDEN, "本地同源 Origin 应放行: {ok}");
        }
        // 同主机不同端口也是跨源：Strict Cookie 不按端口隔离，必须与 PanelGuard 同口径拒绝。
        let mut req = post(body, None, Some("127.0.0.1:5000"));
        req.headers_mut().insert("origin", "http://localhost:3000");
        req.headers_mut().insert("host", "localhost:8080");
        let (status, _, _) = call(&mcp, req).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "跨端口 Origin 必须拒绝");
        // 无 Origin 的非浏览器客户端保持可用（SSH 隧道 / curl）。
        let (status, _, _) = call(&mcp, post(body, None, Some("127.0.0.1:5000"))).await;
        assert_ne!(status, StatusCode::FORBIDDEN, "无 Origin 的本机调用应放行");
    }

    #[tokio::test]
    async fn host_allowlist_blocks_rebinding_and_origin_uses_the_same_list() {
        let mcp = demo().with_allowed_hosts(vec!["panel.example.com".to_string()]);
        let body = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#;
        for host in [
            "evil.example",
            "panel.example.com.evil.test",
            "user@panel.example.com",
        ] {
            let mut req = post(body, None, Some("127.0.0.1:5000"));
            req.headers_mut().insert("host", host);
            let (status, _, _) = call(&mcp, req).await;
            assert_eq!(
                status,
                StatusCode::FORBIDDEN,
                "非白名单 Host 必须拒绝: {host}"
            );
        }
        let mut req = post(body, None, Some("127.0.0.1:5000"));
        req.headers_mut().insert("host", "panel.example.com:8080");
        // Origin 必须与 Host 同源到端口：旧实现只查白名单，端口不一致也会放行。
        req.headers_mut()
            .insert("origin", "https://panel.example.com:8080");
        let (status, _, _) = call(&mcp, req).await;
        assert_eq!(status, StatusCode::OK, "显式白名单 Host/Origin 应放行");

        let mut req = post(body, None, Some("127.0.0.1:5000"));
        req.headers_mut().insert("host", "panel.example.com");
        req.headers_mut().insert("origin", "https://evil.example");
        let (status, _, _) = call(&mcp, req).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "Host 白名单不能放宽 Origin");
    }

    #[tokio::test]
    async fn session_capacity_rejects_initialize_without_evicting_live_sessions() {
        let mcp = demo().max_sessions(1);
        let body = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#;
        let (status, _, sid) = call(&mcp, post(body, None, Some("127.0.0.1:5000"))).await;
        assert_eq!(status, StatusCode::OK);
        let sid = sid.expect("首个 initialize 应得到会话");

        let (status, _, rejected_sid) = call(&mcp, post(body, None, Some("127.0.0.1:5000"))).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "满载必须 503");
        assert!(rejected_sid.is_none(), "拒绝时不能颁发新会话");

        let (status, _, _) = call(
            &mcp,
            post(
                r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
                Some(&sid),
                Some("127.0.0.1:5000"),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "容量拒绝不能覆盖旧会话");
    }

    /// 配置了令牌(`Mcp::with_token`)时,回环请求还要答对 Bearer:缺/错/非 Bearer 一律 401。
    #[tokio::test]
    async fn token_gate_is_401_when_configured() {
        let mcp = demo().with_token(Arc::from("t0k3n"));
        let body = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#;
        for auth in [None, Some("Bearer bad"), Some("Basic t0k3n"), Some("t0k3n")] {
            let mut req = post(body, None, Some("127.0.0.1:5000"));
            if let Some(a) = auth {
                req.headers_mut()
                    .insert(KnownHeader::Authorization.as_str(), a);
            }
            let (status, _, _) = call(&mcp, req).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{auth:?} 必须 401");
        }
    }

    /// 答对 Bearer 的回环请求正常走到 initialize(200 + 结果体);答对令牌的
    /// 非回环请求**仍然 403**——令牌是第二道闸,不是回环的替代品。
    #[tokio::test]
    async fn correct_bearer_passes_but_public_peer_stays_403() {
        let mcp = demo().with_token(Arc::from("t0k3n"));
        let body = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"0"}}}"#;
        let mut req = post(body, None, Some("127.0.0.1:5000"));
        req.headers_mut()
            .insert(KnownHeader::Authorization.as_str(), "Bearer t0k3n");
        let (status, json, _) = call(&mcp, req).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(json["result"]["serverInfo"]["name"], "xorevia-test");

        let mut req = post(body, None, Some("203.0.113.7:5000"));
        req.headers_mut()
            .insert(KnownHeader::Authorization.as_str(), "Bearer t0k3n");
        let (status, _, _) = call(&mcp, req).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }

    /// 未配置令牌的部署行为不变:回环请求不带 Authorization 也能过。
    #[tokio::test]
    async fn no_token_config_keeps_loopback_open() {
        let mcp = demo();
        let body = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#;
        let (status, _, _) = call(&mcp, post(body, None, Some("127.0.0.1:5000"))).await;
        assert_ne!(status, StatusCode::UNAUTHORIZED);
        assert_ne!(status, StatusCode::FORBIDDEN);
    }

    /// 审计 M-4:连续错令牌必须锁定,且锁定期内**串行**尝试也被节流
    /// (旧实现无任何节流,回环内任意进程可全速撞 `Mcp::with_token` 的令牌)。
    #[tokio::test]
    async fn repeated_wrong_tokens_are_throttled_then_locked() {
        let mcp = demo().with_token(Arc::from("t0k3n"));
        let body = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#;
        let wrong = |mcp: &Mcp, auth: &str| {
            let mcp = mcp.clone();
            let auth = auth.to_string();
            async move {
                let mut req = post(body, None, Some("127.0.0.1:5000"));
                req.headers_mut()
                    .insert(KnownHeader::Authorization.as_str(), auth.as_str());
                let (status, _, _) = call(&mcp, req).await;
                status
            }
        };
        for i in 0..TOKEN_MAX_FAILS {
            let status = wrong(&mcp, "Bearer bad").await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "第 {} 次应 401", i + 1);
        }
        // 第 6 次:锁定生效 → 429 + Retry-After(即使令牌正确也不放行——
        // 否则攻击者锁定后仍可全速试对正确令牌)
        let mut req = post(body, None, Some("127.0.0.1:5000"));
        req.headers_mut()
            .insert(KnownHeader::Authorization.as_str(), "Bearer t0k3n");
        let resp = <Mcp as Handler<(), (), Response>>::call(&mcp, req, ()).await;
        assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(
            resp.headers().get_str("retry-after").is_some(),
            "429 必须带 Retry-After"
        );
        // 试饮窗口到期(直接拨表,等价于 60 秒后):正确令牌必须能进并清桶
        {
            let mut map = mcp.throttle.map.lock().expect("节流表锁");
            map.get_mut("loopback").expect("锁定记录应在").next_trial_ms = 0;
        }
        let mut req = post(body, None, Some("127.0.0.1:5000"));
        req.headers_mut()
            .insert(KnownHeader::Authorization.as_str(), "Bearer t0k3n");
        let (status, _, _) = call(&mcp, req).await;
        assert_eq!(status, StatusCode::OK, "试饮窗口内的正确令牌应放行");
        assert!(
            mcp.throttle.map.lock().expect("节流表锁").is_empty(),
            "成功必须清桶"
        );
    }

    #[tokio::test]
    async fn parse_errors_and_batches_follow_the_spec() {
        let mcp = demo();
        let (status, body, _) = call(&mcp, post("not json", None, Some("127.0.0.1:5000"))).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["error"]["code"], PARSE_ERROR);
        assert_eq!(body["id"], Value::Null);

        let (status, body, _) = call(
            &mcp,
            post(
                r#"[{"jsonrpc":"2.0","id":1,"method":"ping"}]"#,
                None,
                Some("127.0.0.1:5000"),
            ),
        )
        .await;
        assert_eq!(
            body["error"]["code"], INVALID_REQUEST,
            "batch 已被 2025-06-18 移除"
        );
        assert_eq!(status, StatusCode::OK);

        let (status, body, _) = call(
            &mcp,
            post(
                r#"{"jsonrpc":"1.0","id":1,"method":"ping"}"#,
                None,
                Some("127.0.0.1:5000"),
            ),
        )
        .await;
        assert_eq!(
            body["error"]["code"], INVALID_REQUEST,
            "jsonrpc 字段必须是 2.0"
        );
        assert_eq!(status, StatusCode::OK);
    }

    #[tokio::test]
    async fn delete_requires_a_live_session_it_owns() {
        let mcp = demo();
        let sid = init_and_get_session(&mcp).await;
        // 缺会话头与伪造 id 都不能终止他人会话
        for bad in [None, Some("not-a-real-session-id")] {
            let mut h = HeaderMap::new();
            if let Some(s) = bad {
                h.insert(SESSION_HEADER, s);
            }
            let mut del = Request::build(Method::Delete, "/api/mcp", h, Body::empty()).unwrap();
            del.set_remote_addr("127.0.0.1:5000".parse().unwrap());
            let resp = <Mcp as Handler<(), (), Response>>::call(&mcp, del, ()).await;
            assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
            assert!(mcp.sessions.validate(&sid, mcp.session_ttl));
        }
        // 会话本人退出仍然 204
        let mut h = HeaderMap::new();
        h.insert(SESSION_HEADER, sid.as_str());
        let mut del = Request::build(Method::Delete, "/api/mcp", h, Body::empty()).unwrap();
        del.set_remote_addr("127.0.0.1:5000".parse().unwrap());
        let resp = <Mcp as Handler<(), (), Response>>::call(&mcp, del, ()).await;
        assert_eq!(resp.status(), StatusCode::NO_CONTENT);
        assert!(!mcp.sessions.validate(&sid, mcp.session_ttl));
    }

    #[tokio::test]
    async fn session_lifecycle_gates_the_registry_methods() {
        let mcp = demo();
        // 未 initialize:tools/list 必须被会话闸门挡下(404,客户端应重新 initialize)
        let (status, body, _) = call(
            &mcp,
            post(
                r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
                None,
                Some("127.0.0.1:5000"),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(body, Value::Null, "404 无 JSON-RPC 体");

        let sid = init_and_get_session(&mcp).await;
        let (status, body, _) = call(
            &mcp,
            post(
                r#"{"jsonrpc":"2.0","id":3,"method":"tools/list"}"#,
                Some(&sid),
                Some("127.0.0.1:5000"),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let tools = body["result"]["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 2);
        assert_eq!(tools[0]["name"], "echo");
        assert_eq!(tools[0]["inputSchema"]["type"], "object");

        // 客户端显式终止:204,之后会话失效
        let mut h = HeaderMap::new();
        h.insert(SESSION_HEADER, sid.as_str());
        let mut del = Request::build(Method::Delete, "/api/mcp", h, Body::empty()).unwrap();
        del.set_remote_addr("127.0.0.1:5000".parse().unwrap());
        let resp = <Mcp as Handler<(), (), Response>>::call(&mcp, del, ()).await;
        assert_eq!(resp.status(), StatusCode::NO_CONTENT);
        let (status, body, _) = call(
            &mcp,
            post(
                r#"{"jsonrpc":"2.0","id":4,"method":"tools/list"}"#,
                Some(&sid),
                Some("127.0.0.1:5000"),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(body, Value::Null);
    }

    #[tokio::test]
    async fn tools_call_round_trip_with_result_and_error_semantics() {
        let mcp = demo();
        let sid = init_and_get_session(&mcp).await;
        let ok = |n: &str, args: &str| {
            let body = format!(
                r#"{{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{{"name":"{n}","arguments":{args}}}}}"#
            );
            let mcp = mcp.clone();
            let sid = sid.clone();
            async move { call(&mcp, post(&body, Some(&sid), Some("127.0.0.1:5000"))).await }
        };
        let (status, body, _) = ok("echo", r#"{"q":1}"#).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["result"]["isError"], false);
        assert_eq!(body["result"]["content"][0]["type"], "text");
        assert!(
            body["result"]["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("\"q\": 1")
        );

        // 工具业务错误 = isError 结果,不是协议错误
        let (status, body, _) = ok("boom", "{}").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["result"]["isError"], true);
        assert_eq!(body["result"]["content"][0]["text"], "boom");

        // 未知工具 = 协议错误 -32602
        let (status, body, _) = ok("nope", "{}").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["error"]["code"], INVALID_PARAMS);
    }

    #[tokio::test]
    async fn resources_and_prompts_round_trip() {
        let mcp = demo();
        let sid = init_and_get_session(&mcp).await;
        let (status, body, _) = call(
            &mcp,
            post(
                r#"{"jsonrpc":"2.0","id":20,"method":"resources/list"}"#,
                Some(&sid),
                Some("127.0.0.1:5000"),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["result"]["resources"][0]["uri"], "xorevia://x");
        assert_eq!(body["result"]["resources"][0]["mimeType"], "text/plain");

        let (status, body, _) = call(
            &mcp,
            post(
                r#"{"jsonrpc":"2.0","id":21,"method":"resources/read","params":{"uri":"xorevia://x"}}"#,
                Some(&sid),
                Some("127.0.0.1:5000"),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["result"]["contents"][0]["text"], "hi");

        let (status, body, _) = call(
            &mcp,
            post(
                r#"{"jsonrpc":"2.0","id":22,"method":"prompts/get","params":{"name":"greet","arguments":{"name":"k"}}}"#,
                Some(&sid),
                Some("127.0.0.1:5000"),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["result"]["messages"][0]["role"], "user");
        assert_eq!(body["result"]["messages"][0]["content"]["text"], "hi k");
    }

    #[tokio::test]
    async fn unknown_method_and_version_negotiation_fallback() {
        let mcp = demo();
        let (status, body, _) = call(
            &mcp,
            post(
                r#"{"jsonrpc":"2.0","id":30,"method":"nonsense/x","params":{}}"#,
                None,
                Some("127.0.0.1:5000"),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["error"]["code"], METHOD_NOT_FOUND);

        // 请求更老/未知版本 → 回本组件最新版本
        let (status, body, _) = call(
            &mcp,
            post(
                r#"{"jsonrpc":"2.0","id":31,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}"#,
                None,
                Some("127.0.0.1:5000"),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["result"]["protocolVersion"], PROTOCOL_VERSION);

        // ping 无需会话
        let (status, body, _) = call(
            &mcp,
            post(
                r#"{"jsonrpc":"2.0","id":32,"method":"ping"}"#,
                None,
                Some("127.0.0.1:5000"),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["result"], json!({}));
    }

    #[test]
    fn duplicate_registrations_are_configuration_errors() {
        let result = std::panic::catch_unwind(|| {
            demo().tool(Tool::new(
                "echo",
                "dup",
                Arc::new(|args| Box::pin(async move { Ok(args) })),
            ))
        });
        assert!(result.is_err(), "同名 tool 注册必须 panic(配置错误)");
    }
}
