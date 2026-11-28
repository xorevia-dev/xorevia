//! DTO：请求/响应结构体。全部实现 `Serialize`/`Deserialize`，
//! 由框架的 `Json` / `Query` / `Path` 提取器直接消费。

use serde::{Deserialize, Serialize};

/// 分页查询参数（`?page=1&limit=20&keyword=abc`）。
#[derive(Debug, Clone, Deserialize)]
pub struct PageQuery {
    /// 页码，从 1 开始
    #[serde(default = "default_page")]
    pub page: u32,
    /// 每页条数（上限 200，超出会被裁剪）
    #[serde(default = "default_limit")]
    pub limit: u32,
    /// 可选关键字
    #[serde(default)]
    pub keyword: Option<String>,
}

fn default_page() -> u32 {
    1
}
fn default_limit() -> u32 {
    20
}

impl PageQuery {
    /// 归一化后的分页参数。
    pub fn normalized(&self) -> (u32, u32) {
        let page = self.page.max(1);
        let limit = self.limit.clamp(1, 200);
        (page, limit)
    }

    /// 起始下标。
    pub fn offset(&self) -> usize {
        let (page, limit) = self.normalized();
        (page as usize - 1) * limit as usize
    }
}

/// 分页响应包装。
#[derive(Debug, Serialize)]
pub struct Page<T> {
    pub items: Vec<T>,
    pub page: u32,
    pub limit: u32,
    pub total: u64,
    pub pages: u32,
}

impl<T> Page<T> {
    pub fn new(items: Vec<T>, page: u32, limit: u32, total: u64) -> Page<T>
    where
        T: Sized,
    {
        let pages = if limit == 0 {
            0
        } else {
            total.div_ceil(limit as u64) as u32
        };
        Page {
            items,
            page,
            limit,
            total,
            pages,
        }
    }
}

/// 用户实体。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct User {
    pub id: u64,
    pub name: String,
    pub email: String,
    /// 角色：admin / member / guest
    #[serde(default = "default_role")]
    pub role: String,
    pub created_at_ms: u64,
}

fn default_role() -> String {
    "member".to_string()
}

/// 创建用户请求体。
#[derive(Debug, Clone, Deserialize)]
pub struct CreateUser {
    pub name: String,
    pub email: String,
    #[serde(default)]
    pub role: Option<String>,
}

/// 更新用户请求体（字段可选，仅覆盖提供的字段）。
#[derive(Debug, Clone, Deserialize)]
pub struct UpdateUser {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub role: Option<String>,
}

/// 统一 API 响应外壳（前端可稳定解析 `ok` / `error`）。
#[derive(Debug, Serialize)]
pub struct ApiResult<T: Serialize> {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<T>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl<T: Serialize> ApiResult<T> {
    pub fn done(data: T) -> ApiResult<T> {
        ApiResult {
            ok: true,
            data: Some(data),
            error: None,
        }
    }

    /// 骨架预留：业务需要“正常响应里带错误语义”时使用（多数场景直接用 `AppError`）。
    #[allow(dead_code)]
    pub fn failed(msg: impl Into<String>) -> ApiResult<T> {
        ApiResult {
            ok: false,
            data: None,
            error: Some(msg.into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn page_query_defaults_and_clamp() {
        let q: PageQuery = serde_json::from_str("{}").unwrap();
        assert_eq!(q.normalized(), (1, 20));
        let q2: PageQuery = serde_json::from_str(r#"{"page":0,"limit":9999}"#).unwrap();
        assert_eq!(q2.normalized(), (1, 200));
        assert_eq!(q2.offset(), 0);
        let q3: PageQuery = serde_json::from_str(r#"{"page":3,"limit":10}"#).unwrap();
        assert_eq!(q3.offset(), 20);
    }

    #[test]
    fn page_math() {
        let p: Page<u32> = Page::new(vec![1, 2], 1, 20, 45);
        assert_eq!(p.pages, 3);
        let json = serde_json::to_string(&p).unwrap();
        assert!(json.contains("\"total\":45"), "{json}");
    }

    #[test]
    fn api_result_shape() {
        let ok = ApiResult::done("x");
        let json = serde_json::to_string(&ok).unwrap();
        assert!(json.contains("\"ok\":true"), "{json}");
        assert!(!json.contains("error"), "{json}");
        let bad: ApiResult<&str> = ApiResult::failed("boom");
        let json = serde_json::to_string(&bad).unwrap();
        assert!(json.contains("\"error\":\"boom\""), "{json}");
    }
}
