//! 用户资源路由。
//!
//! 约定：`Result<Json<T>>` 里的 `Err(AppError)` 由框架统一转成 JSON 错误响应，
//! 业务代码只关心成功路径。

use xorevia::prelude::*;

use crate::models::{ApiResult, CreateUser, Page, PageQuery, User};
use crate::state::AppState;

/// `GET /api/users?page=1&limit=20&keyword=`
pub async fn list(
    State(st): State<AppState>,
    Query(q): Query<PageQuery>,
) -> Result<Json<ApiResult<Page<User>>>> {
    let (page, limit) = q.normalized();
    let (items, total) = st
        .users
        .list(q.offset(), limit as usize, q.keyword_truncated());
    Ok(Json(ApiResult::done(Page::new(items, page, limit, total))))
}

/// `GET /api/user/{id}`
pub async fn get_one(
    Path(id): Path<u64>,
    State(st): State<AppState>,
) -> Result<Json<ApiResult<User>>> {
    let user = st.users.get(id)?;
    Ok(Json(ApiResult::done(user)))
}

/// `POST /api/user`
pub async fn create(
    Json(input): Json<CreateUser>,
    State(st): State<AppState>,
) -> Result<Json<ApiResult<User>>> {
    let created = st.users.create(input)?;
    Ok(Json(ApiResult::done(created)))
}

/// `PUT /api/user/{id}` —— 已实现，示范部分更新（PATCH 语义）。
pub async fn update(
    Path(id): Path<u64>,
    Json(patch): Json<crate::models::UpdateUser>,
    State(st): State<AppState>,
) -> Result<Json<ApiResult<User>>> {
    let updated = st.users.update(id, patch)?;
    Ok(Json(ApiResult::done(updated)))
}

/// `DELETE /api/user/{id}` —— 已实现。
pub async fn remove(
    Path(id): Path<u64>,
    State(st): State<AppState>,
) -> Result<Json<ApiResult<u64>>> {
    st.users.remove(id)?;
    Ok(Json(ApiResult::done(id)))
}

/// 预留接口示例：尚未设计好的接口先用它占位，返回 501 且带提示信息。
///
/// `TODO(dev)`：在 `services/` 里补实现，然后把本函数替换为真实处理器。
pub async fn batch_import() -> Result<Json<ApiResult<u64>>> {
    Err(AppError::not_implemented(
        "POST /api/users/batch 待实现：接收 JSON 数组批量导入用户",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::UpdateUser;
    use xorevia::http::IntoResponse;

    #[test]
    fn list_returns_seeded_page() {
        let st = AppState::new();
        let resp = futures_block(list(
            State(st.clone()),
            Query(PageQuery {
                page: 1,
                limit: 2,
                keyword: None,
            }),
        ))
        .into_response();
        let v: serde_json::Value = serde_json::from_slice(&body_bytes(&resp)).unwrap();
        assert_eq!(v["ok"], true);
        assert_eq!(v["data"]["total"], 3);
        assert_eq!(v["data"]["items"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn get_missing_user_is_404() {
        let st = AppState::new();
        let resp = futures_block(get_one(Path(9999), State(st))).into_response();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    #[test]
    fn create_then_update_then_remove() {
        let st = AppState::new();
        let created = futures_block(create(
            Json(CreateUser {
                name: "  赵六 ".into(),
                email: "ZhaoLiu@Example.com".into(),
                role: None,
            }),
            State(st.clone()),
        ))
        .into_response();
        let v: serde_json::Value = serde_json::from_slice(&body_bytes(&created)).unwrap();
        let id = v["data"]["id"].as_u64().unwrap();
        assert_eq!(v["data"]["name"], "赵六");
        assert_eq!(v["data"]["email"], "zhaoliu@example.com");

        let updated = futures_block(update(
            Path(id),
            Json(UpdateUser {
                name: None,
                email: None,
                role: Some("admin".into()),
            }),
            State(st.clone()),
        ))
        .into_response();
        let v2: serde_json::Value = serde_json::from_slice(&body_bytes(&updated)).unwrap();
        assert_eq!(v2["data"]["role"], "admin");

        let gone = futures_block(remove(Path(id), State(st.clone()))).into_response();
        assert_eq!(gone.status(), StatusCode::OK);
        assert_eq!(st.users.count(), 3);
    }

    #[test]
    fn duplicate_email_is_conflict() {
        let st = AppState::new();
        let resp = futures_block(create(
            Json(CreateUser {
                name: "复制".into(),
                email: "lisi@example.com".into(),
                role: None,
            }),
            State(st),
        ))
        .into_response();
        assert_eq!(resp.status(), StatusCode::CONFLICT);
    }

    #[test]
    fn reserved_endpoint_is_501() {
        let resp = futures_block(batch_import()).into_response();
        assert_eq!(resp.status(), StatusCode::NOT_IMPLEMENTED);
    }

    #[test]
    fn create_and_update_return_400_for_invalid_fields() {
        let st = AppState::new();
        for input in [
            CreateUser {
                name: "x".repeat(crate::services::user::MAX_USER_NAME_BYTES + 1),
                email: "ok@example.com".into(),
                role: None,
            },
            CreateUser {
                name: "x".into(),
                email: "a@example".into(),
                role: None,
            },
            CreateUser {
                name: "x".into(),
                email: "ok@example.com".into(),
                role: Some("superuser".into()),
            },
        ] {
            let resp = futures_block(create(Json(input), State(st.clone()))).into_response();
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        }
        let resp = futures_block(update(
            Path(1),
            Json(UpdateUser {
                name: None,
                email: None,
                role: Some("superuser".into()),
            }),
            State(st),
        ))
        .into_response();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    #[test]
    fn create_returns_503_when_store_capacity_is_reached() {
        let mut st = AppState::new();
        st.users = std::sync::Arc::new(crate::services::user::InMemoryUserStore::with_capacity(3));
        let resp = futures_block(create(
            Json(CreateUser {
                name: "overflow".into(),
                email: "overflow@example.com".into(),
                role: None,
            }),
            State(st),
        ))
        .into_response();
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    fn body_bytes(resp: &Response) -> Vec<u8> {
        match resp.body() {
            xorevia::Body::Fixed(b) => b.to_vec(),
            _ => Vec::new(),
        }
    }

    /// 同步执行一个 future（处理器内部无 await 阻塞，直接轮询到完成）。
    fn futures_block<F: std::future::Future>(f: F) -> F::Output {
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
}
