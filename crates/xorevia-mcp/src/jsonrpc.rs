//! JSON-RPC 2.0 信封(自研,MCP 的传输载荷)。
//!
//! MCP 2025-06-18 明确**移除了 batch 数组**:一次 POST 只携带一条消息,
//! 收到数组按 `-32600 Invalid Request` 拒绝(与旧 spec 的兼容口径在
//! `lib.rs` 的分发里统一处理,不在这里)。

use serde::{Deserialize, Serialize};

/// JSON-RPC 2.0 标准错误码(MCP 沿用)。
pub const PARSE_ERROR: i64 = -32700;
pub const INVALID_REQUEST: i64 = -32600;
pub const METHOD_NOT_FOUND: i64 = -32601;
pub const INVALID_PARAMS: i64 = -32602;
pub const INTERNAL_ERROR: i64 = -32603;

/// 一条 JSON-RPC 请求(或通知:`id = None`)。
#[derive(Debug, Clone, Deserialize)]
pub struct RpcRequest {
    pub jsonrpc: String,
    #[serde(default)]
    pub id: Option<serde_json::Value>,
    pub method: String,
    #[serde(default)]
    pub params: serde_json::Value,
}

impl RpcRequest {
    /// 是否为通知(无 id):通知不回 JSON-RPC 响应体,按传输层约定回 202。
    pub fn is_notification(&self) -> bool {
        self.id.is_none()
    }
}

/// JSON-RPC 错误对象。
#[derive(Debug, Clone, Serialize)]
pub struct RpcError {
    pub code: i64,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<serde_json::Value>,
}

impl RpcError {
    pub fn new(code: i64, message: impl Into<String>) -> RpcError {
        RpcError {
            code,
            message: message.into(),
            data: None,
        }
    }

    pub fn with_data(mut self, data: serde_json::Value) -> RpcError {
        self.data = Some(data);
        self
    }
}

/// JSON-RPC 响应(`id` 必须回显请求的 id;通知不产生响应)。
#[derive(Debug, Serialize)]
pub struct RpcResponse {
    pub jsonrpc: &'static str,
    pub id: serde_json::Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<RpcError>,
}

impl RpcResponse {
    pub fn success(id: serde_json::Value, result: serde_json::Value) -> RpcResponse {
        RpcResponse {
            jsonrpc: "2.0",
            id,
            result: Some(result),
            error: None,
        }
    }

    pub fn failure(id: serde_json::Value, error: RpcError) -> RpcResponse {
        RpcResponse {
            jsonrpc: "2.0",
            id,
            result: None,
            error: Some(error),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_round_trips_with_and_without_id() {
        let req: RpcRequest = serde_json::from_str(
            r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"x"}}"#,
        )
        .unwrap();
        assert_eq!(req.id.as_ref().and_then(serde_json::Value::as_i64), Some(7));
        assert!(!req.is_notification());
        assert_eq!(req.params["name"], "x");

        let note: RpcRequest =
            serde_json::from_str(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#)
                .unwrap();
        assert!(note.is_notification());
        assert_eq!(note.params, serde_json::Value::Null);
    }

    #[test]
    fn response_omits_absent_side_and_echoes_null_id() {
        let ok = RpcResponse::success(serde_json::json!({"a": 1}), serde_json::json!({"b": 2}));
        let s = serde_json::to_string(&ok).unwrap();
        assert!(s.contains("\"result\"") && !s.contains("\"error\"") && s.contains("\"id\":{\"a\":1}"));

        let err = RpcResponse::failure(
            serde_json::Value::Null,
            RpcError::new(METHOD_NOT_FOUND, "nope").with_data(serde_json::json!({"m":"x"})),
        );
        let s = serde_json::to_string(&err).unwrap();
        assert!(s.contains("\"error\"") && !s.contains("\"result\"") && s.contains("\"data\":{\"m\":\"x\"}"));
    }
}
