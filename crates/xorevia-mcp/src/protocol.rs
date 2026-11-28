//! MCP 协议类型与版本协商(自研,锚定 `2025-06-18`)。
//!
//! 只实现服务端**被动应答**所需的消息形状:initialize 能力协商、
//! tools / resources / prompts 的 list 与 call/read/get。服务器主动发起的
//! 通知(SSE 推送、资源订阅)不在本组件范围(见 lib.rs 顶部"边界")。

use serde::{Deserialize, Serialize};

/// 本组件实现并锚定的 MCP 协议版本。
pub const PROTOCOL_VERSION: &str = "2025-06-18";

/// 兼容的历史版本:客户端请求这些版本时原样回显(协商成功)。
pub const SUPPORTED_VERSIONS: &[&str] = &["2025-06-18", "2025-03-26"];

/// 版本协商:客户端请求的版本受支持则原样回显,否则返回本组件最新版本
/// (spec:server "respond with the latest version it supports")。
pub fn negotiate(requested: &str) -> &'static str {
    if SUPPORTED_VERSIONS.contains(&requested) {
        SUPPORTED_VERSIONS
            .iter()
            .find(|v| *v == &requested)
            .copied()
            .unwrap_or(PROTOCOL_VERSION)
    } else {
        PROTOCOL_VERSION
    }
}

/// `initialize` 请求参数(客户端能力与客户端信息本服务端只记录不校验)。
#[derive(Debug, Deserialize)]
pub struct InitializeParams {
    #[serde(default)]
    pub protocol_version: Option<String>,
    #[serde(default)]
    pub capabilities: serde_json::Value,
    #[serde(default)]
    pub client_info: serde_json::Value,
}

/// 服务器对外宣告的能力面:本组件提供 tools / resources / prompts 三族,
/// 均不含 `listChanged`(无主动推送,登记为边界)。
pub fn server_capabilities() -> serde_json::Value {
    serde_json::json!({
        "tools": { "listChanged": false },
        "resources": { "subscribe": false, "listChanged": false },
        "prompts": { "listChanged": false }
    })
}

/// `tools/list` 的一项:输入 schema 由注册方给出(默认 `{"type":"object"}`)。
#[derive(Debug, Clone, Serialize)]
pub struct ToolDef {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(rename = "inputSchema")]
    pub input_schema: serde_json::Value,
}

/// `tools/call` 的结果:text content 块列表 + `isError`(总是显式输出,协议形状确定)。
/// 工具的业务错误按 spec 是**结果**(isError=true),不是 JSON-RPC 协议错误。
#[derive(Debug, Serialize)]
pub struct CallToolResult {
    pub content: Vec<serde_json::Value>,
    #[serde(rename = "isError")]
    pub is_error: bool,
}

impl CallToolResult {
    pub fn text(value: serde_json::Value) -> CallToolResult {
        let text = match &value {
            serde_json::Value::String(s) => s.clone(),
            other => serde_json::to_string_pretty(other).unwrap_or_else(|_| "null".into()),
        };
        CallToolResult {
            content: vec![serde_json::json!({ "type": "text", "text": text })],
            is_error: false,
        }
    }

    pub fn error(message: &str) -> CallToolResult {
        CallToolResult {
            content: vec![serde_json::json!({ "type": "text", "text": message })],
            is_error: true,
        }
    }
}

/// `resources/list` 的一项。
#[derive(Debug, Clone, Serialize)]
pub struct ResourceDef {
    pub uri: String,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(rename = "mimeType", skip_serializing_if = "Option::is_none")]
    pub mime_type: Option<String>,
}

/// `resources/read` 的结果内容(只支持 text;二进制资源登记为边界)。
#[derive(Debug, Serialize)]
pub struct ResourceContents {
    pub uri: String,
    #[serde(rename = "mimeType", skip_serializing_if = "Option::is_none")]
    pub mime_type: Option<String>,
    pub text: String,
}

/// `prompts/list` 的一项参数。
#[derive(Debug, Clone, Serialize)]
pub struct PromptArg {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub required: bool,
}

/// `prompts/list` 的一项。
#[derive(Debug, Clone, Serialize)]
pub struct PromptDef {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub arguments: Option<Vec<PromptArg>>,
}

/// `prompts/get` 结果里的一条消息(role + text content)。
#[derive(Debug, Serialize)]
pub struct PromptMessage {
    pub role: String,
    pub content: serde_json::Value,
}

impl PromptMessage {
    pub fn user(text: impl Into<String>) -> PromptMessage {
        PromptMessage {
            role: "user".into(),
            content: serde_json::json!({ "type": "text", "text": text.into() }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn negotiation_echoes_supported_and_falls_back_to_latest() {
        assert_eq!(negotiate("2025-06-18"), "2025-06-18");
        assert_eq!(negotiate("2025-03-26"), "2025-03-26");
        assert_eq!(negotiate("2024-11-05"), PROTOCOL_VERSION);
        assert_eq!(negotiate(""), PROTOCOL_VERSION);
    }

    #[test]
    fn tool_result_wraps_non_string_values_as_pretty_text() {
        let r = CallToolResult::text(serde_json::json!({ "cpu": 12 }));
        assert_eq!(r.content.len(), 1);
        assert_eq!(r.content[0]["type"], "text");
        assert!(r.content[0]["text"].as_str().unwrap().contains("\"cpu\": 12"));
        assert!(!r.is_error);
        let e = CallToolResult::error("disk full");
        assert!(e.is_error);
        assert_eq!(e.content[0]["text"], "disk full");
    }
}
