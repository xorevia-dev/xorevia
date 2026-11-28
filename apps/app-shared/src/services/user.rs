//! 用户服务：trait 抽象 + 内存实现。
//!
//! 换成数据库时只需再写一个 `impl UserStore for DbStore`，
//! 路由代码（`apps/app/src/routes/user.rs`）完全不用改。

use std::collections::HashMap;
use std::sync::RwLock;

use xorevia::AppError;

use crate::models::{CreateUser, UpdateUser, User};

/// 用户存储接口。
pub trait UserStore: Send + Sync + 'static {
    fn get(&self, id: u64) -> Result<User, AppError>;
    fn list(&self, offset: usize, limit: usize, keyword: Option<&str>) -> (Vec<User>, u64);
    fn create(&self, input: CreateUser) -> Result<User, AppError>;
    fn update(&self, id: u64, patch: UpdateUser) -> Result<User, AppError>;
    fn remove(&self, id: u64) -> Result<(), AppError>;
    fn count(&self) -> u64;
}

/// 名称按 UTF-8 字节计数，避免多字节字符绕过长度边界。
pub const MAX_USER_NAME_BYTES: usize = 128;
/// RFC 5321 的邮箱总长度上限；本地部分另受 64 字节限制。
pub const MAX_USER_EMAIL_BYTES: usize = 254;
/// 内存演示存储的默认容量；达到上限后拒绝继续创建，而不是无限占用内存。
pub const DEFAULT_MAX_USERS: usize = 10_000;

#[derive(Debug)]
struct UserData {
    users: HashMap<u64, User>,
    emails: HashMap<String, u64>,
    next_id: u64,
}

/// 内存实现：用户表、邮箱唯一索引和 ID 计数器共用一把 `RwLock`。
///
/// 旧实现 create 按 `emails -> users` 加锁、update 按 `users -> emails` 加锁，
/// 两个请求相遇即永久死锁。合并后不存在第二把锁，也保证"邮箱写入成功但用户
/// 尚未落表"的中间状态不会被其他请求看到。
pub struct InMemoryUserStore {
    inner: RwLock<UserData>,
    max_users: usize,
}

impl InMemoryUserStore {
    /// 预置若干演示数据，便于前端联调。
    pub fn seeded() -> InMemoryUserStore {
        Self::with_capacity(DEFAULT_MAX_USERS)
    }

    /// 创建带显式容量上限的存储；容量在每次 create 的同一写锁内检查。
    pub fn with_capacity(max_users: usize) -> InMemoryUserStore {
        let store = InMemoryUserStore {
            inner: RwLock::new(UserData {
                users: HashMap::new(),
                emails: HashMap::new(),
                next_id: 1,
            }),
            max_users,
        };
        for (name, email) in [
            ("张三", "zhangsan@example.com"),
            ("李四", "lisi@example.com"),
            ("王五", "wangwu@example.com"),
        ] {
            // 容量小于种子数时允许得到空存储；其余种子数据均为编译期常量。
            let _ = store.create(CreateUser {
                name: name.to_string(),
                email: email.to_string(),
                role: None,
            });
        }
        store
    }

    fn now_ms() -> u64 {
        xorevia::util::clock::now_millis()
    }
}

fn normalize_name(raw: &str) -> Result<String, AppError> {
    let name = raw.trim();
    if name.is_empty() {
        return Err(AppError::BadRequest("name 不能为空".into()));
    }
    if name.len() > MAX_USER_NAME_BYTES {
        return Err(AppError::BadRequest(format!(
            "name 长度不能超过 {MAX_USER_NAME_BYTES} 字节"
        )));
    }
    if name.chars().any(char::is_control) {
        return Err(AppError::BadRequest("name 不能包含控制字符".into()));
    }
    Ok(name.to_string())
}

fn normalize_email(raw: &str) -> Result<String, AppError> {
    let email = raw.trim();
    if email.len() > MAX_USER_EMAIL_BYTES {
        return Err(AppError::BadRequest(format!(
            "email 长度不能超过 {MAX_USER_EMAIL_BYTES} 字节"
        )));
    }
    let Some((local, domain)) = email.split_once('@') else {
        return Err(AppError::BadRequest("email 格式非法".into()));
    };
    if local.is_empty()
        || domain.is_empty()
        || local.len() > 64
        || email
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
        || local.contains('@')
        || domain.contains('@')
        || local.starts_with('.')
        || local.ends_with('.')
        || local.contains("..")
        || !local
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".!#$%&'*+/=?^_`{|}~-".contains(&b))
    {
        return Err(AppError::BadRequest("email 格式非法".into()));
    }
    let labels: Vec<&str> = domain.split('.').collect();
    if labels.len() < 2
        || domain.len() > 253
        || labels.iter().any(|label| {
            label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return Err(AppError::BadRequest("email 格式非法".into()));
    }
    Ok(email.to_ascii_lowercase())
}

fn normalize_role(raw: &str) -> Result<String, AppError> {
    match raw {
        "admin" | "member" | "guest" => Ok(raw.to_string()),
        _ => Err(AppError::BadRequest(
            "role 只允许 admin、member 或 guest".into(),
        )),
    }
}

impl UserStore for InMemoryUserStore {
    fn get(&self, id: u64) -> Result<User, AppError> {
        self.inner
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .users
            .get(&id)
            .cloned()
            .ok_or_else(|| AppError::NotFoundMsg(format!("用户 {id} 不存在")))
    }

    fn list(&self, offset: usize, limit: usize, keyword: Option<&str>) -> (Vec<User>, u64) {
        let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
        let mut matched: Vec<User> = guard
            .users
            .values()
            .filter(|u| match keyword {
                Some(k) if !k.is_empty() => {
                    let k = k.to_lowercase();
                    u.name.to_lowercase().contains(&k) || u.email.to_lowercase().contains(&k)
                }
                _ => true,
            })
            .cloned()
            .collect();
        let total = matched.len() as u64;
        // 以 id 升序保证分页稳定
        matched.sort_by_key(|u| u.id);
        let items = matched.into_iter().skip(offset).take(limit).collect();
        (items, total)
    }

    fn create(&self, input: CreateUser) -> Result<User, AppError> {
        // 外部输入在拿锁之前完成归一化，缩短临界区。
        let name = normalize_name(&input.name)?;
        let email = normalize_email(&input.email)?;
        let role = match input.role {
            Some(role) => normalize_role(&role)?,
            None => "member".to_string(),
        };
        let mut data = self.inner.write().unwrap_or_else(|e| e.into_inner());
        if data.emails.contains_key(&email) {
            return Err(AppError::Conflict(format!("邮箱 {email} 已被占用")));
        }
        if data.users.len() >= self.max_users {
            return Err(AppError::ServiceUnavailable(
                "用户存储已达到容量上限".into(),
            ));
        }
        let id = data.next_id;
        data.next_id = data
            .next_id
            .checked_add(1)
            .ok_or_else(|| AppError::Internal("用户 ID 空间已耗尽".into()))?;
        let user = User {
            id,
            name,
            email: email.clone(),
            role,
            created_at_ms: Self::now_ms(),
        };
        // 索引与用户表在同一把写锁内提交，其他请求只能看到完整写入。
        data.emails.insert(email, id);
        data.users.insert(id, user.clone());
        Ok(user)
    }

    fn update(&self, id: u64, patch: UpdateUser) -> Result<User, AppError> {
        // 先验证整个 patch，避免"name 已改、email 非法"却返回错误的半提交状态。
        let name = patch.name.as_deref().map(normalize_name).transpose()?;
        let email = patch.email.as_deref().map(normalize_email).transpose()?;
        let role = patch.role.as_deref().map(normalize_role).transpose()?;

        let mut data = self.inner.write().unwrap_or_else(|e| e.into_inner());
        let old_email = data
            .users
            .get(&id)
            .map(|user| user.email.clone())
            .ok_or_else(|| AppError::NotFoundMsg(format!("用户 {id} 不存在")))?;
        if let Some(email) = &email
            && data
                .emails
                .get(email)
                .is_some_and(|existing| *existing != id)
        {
            return Err(AppError::Conflict(format!("邮箱 {email} 已被占用")));
        }
        // 先移除再改字段，避免同时借用 users 与 emails 两个字段；整个过程中
        // 写锁不释放，其他请求仍看不到中间状态。
        let Some(mut user) = data.users.remove(&id) else {
            return Err(AppError::NotFoundMsg(format!("用户 {id} 不存在")));
        };
        if let Some(email) = email {
            data.emails.remove(&old_email);
            data.emails.insert(email.clone(), id);
            user.email = email;
        }
        if let Some(name) = name {
            user.name = name;
        }
        if let Some(role) = role {
            user.role = role;
        }
        data.users.insert(id, user.clone());
        Ok(user.clone())
    }

    fn remove(&self, id: u64) -> Result<(), AppError> {
        let mut data = self.inner.write().unwrap_or_else(|e| e.into_inner());
        let user = data
            .users
            .remove(&id)
            .ok_or_else(|| AppError::NotFoundMsg(format!("用户 {id} 不存在")))?;
        data.emails.remove(&user.email);
        Ok(())
    }

    fn count(&self) -> u64 {
        self.inner
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .users
            .len() as u64
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Barrier};

    fn create(store: &InMemoryUserStore, name: &str, email: &str) -> User {
        store
            .create(CreateUser {
                name: name.into(),
                email: email.into(),
                role: None,
            })
            .unwrap()
    }

    #[test]
    fn seeded_store_has_three_users() {
        let s = InMemoryUserStore::seeded();
        assert_eq!(s.count(), 3);
        let (items, total) = s.list(0, 10, None);
        assert_eq!(total, 3);
        assert_eq!(items.len(), 3);
        assert_eq!(items[0].id, 1);
    }

    #[test]
    fn create_rejects_bad_email_and_duplicate() {
        let s = InMemoryUserStore::seeded();
        assert!(matches!(
            s.create(CreateUser {
                name: "x".into(),
                email: "not-an-email".into(),
                role: None,
            }),
            Err(AppError::BadRequest(_))
        ));
        let dup = s.create(CreateUser {
            name: "copy".into(),
            email: "zhangsan@example.com".into(),
            role: None,
        });
        assert!(matches!(dup, Err(AppError::Conflict(_))), "{dup:?}");
    }

    #[test]
    fn create_rejects_blank_name() {
        let s = InMemoryUserStore::seeded();
        let r = s.create(CreateUser {
            name: "   ".into(),
            email: "ok@example.com".into(),
            role: None,
        });
        assert!(matches!(r, Err(AppError::BadRequest(_))));
    }

    #[test]
    fn keyword_filter_is_case_insensitive_and_paginates() {
        let s = InMemoryUserStore::seeded();
        let (_, total) = s.list(0, 10, Some("ZHANG"));
        assert_eq!(total, 1);
        let (page2, total2) = s.list(2, 1, None);
        assert_eq!(total2, 3);
        assert_eq!(page2.len(), 1);
        assert_eq!(page2[0].id, 3);
    }

    #[test]
    fn update_patch_only_provided_fields() {
        let s = InMemoryUserStore::seeded();
        let u = s.get(1).unwrap();
        let before = u.email.clone();
        let updated = s
            .update(
                1,
                UpdateUser {
                    name: Some("  张三丰  ".into()),
                    email: None,
                    role: Some("admin".into()),
                },
            )
            .unwrap();
        assert_eq!(updated.name, "张三丰");
        assert_eq!(updated.role, "admin");
        assert_eq!(updated.email, before);
    }

    #[test]
    fn update_conflicts_on_taken_email() {
        let s = InMemoryUserStore::seeded();
        let r = s.update(
            1,
            UpdateUser {
                name: None,
                email: Some("lisi@example.com".into()),
                role: None,
            },
        );
        assert!(matches!(r, Err(AppError::Conflict(_))), "{r:?}");
    }

    #[test]
    fn remove_frees_email_and_is_idempotent_for_missing() {
        let s = InMemoryUserStore::seeded();
        s.remove(1).unwrap();
        assert!(matches!(s.get(1), Err(AppError::NotFoundMsg(_))));
        assert!(matches!(s.remove(1), Err(AppError::NotFoundMsg(_))));
        // 邮箱已释放，可重新注册
        let again = create(&s, "新张三", "zhangsan@example.com");
        assert!(again.id > 3);
    }

    #[test]
    fn create_and_update_validate_all_field_boundaries() {
        let s = InMemoryUserStore::seeded();
        let long_name = "名".repeat(MAX_USER_NAME_BYTES);
        assert!(matches!(
            s.create(CreateUser {
                name: long_name,
                email: "ok@example.com".into(),
                role: None,
            }),
            Err(AppError::BadRequest(_))
        ));
        for bad in [
            "missing-at.example.com",
            "@example.com",
            "a@",
            "a@@example.com",
            "a b@example.com",
            ".a@example.com",
            "a..b@example.com",
            "a@-example.com",
            "a@example..com",
            "a@example",
        ] {
            assert!(
                matches!(
                    s.create(CreateUser {
                        name: "x".into(),
                        email: bad.into(),
                        role: None,
                    }),
                    Err(AppError::BadRequest(_)),
                ),
                "{bad:?} 应被判为非法邮箱"
            );
        }
        assert!(matches!(
            s.create(CreateUser {
                name: "x".into(),
                email: "unique@example.com".into(),
                role: Some("superuser".into()),
            }),
            Err(AppError::BadRequest(_))
        ));
        assert!(matches!(
            s.update(
                1,
                UpdateUser {
                    name: Some("不应半提交".into()),
                    email: Some("bad".into()),
                    role: None,
                },
            ),
            Err(AppError::BadRequest(_))
        ));
        assert_eq!(s.get(1).unwrap().name, "张三", "失败 update 不得半提交");
    }

    #[test]
    fn capacity_limit_rejects_growth_without_losing_existing_rows() {
        let s = InMemoryUserStore::with_capacity(3);
        assert_eq!(s.count(), 3);
        let result = s.create(CreateUser {
            name: "overflow".into(),
            email: "overflow@example.com".into(),
            role: None,
        });
        assert!(matches!(result, Err(AppError::ServiceUnavailable(_))));
        assert_eq!(s.count(), 3);
        assert!(s.get(1).is_ok(), "容量拒绝不能破坏已有用户");
    }

    #[test]
    fn concurrent_create_and_update_do_not_deadlock() {
        // 旧实现 create 持 emails 等 users，update 持 users 等 emails；并发循环
        // 能稳定复现。这里用通道超时而不是 join：即使回归成死锁，测试也会在
        // 5 秒内失败，而不是把整个测试进程永久挂住。
        let store = Arc::new(InMemoryUserStore::seeded());
        let barrier = Arc::new(Barrier::new(3));
        let (tx, rx) = std::sync::mpsc::channel();
        for worker in 0..2 {
            let store = store.clone();
            let barrier = barrier.clone();
            let tx = tx.clone();
            std::thread::spawn(move || {
                barrier.wait();
                for i in 0..500 {
                    let result = if worker == 0 {
                        store.create(CreateUser {
                            name: format!("writer-{i}"),
                            email: format!("writer-{i}@example.com"),
                            role: Some("member".into()),
                        })
                    } else {
                        store.update(
                            1,
                            UpdateUser {
                                name: Some(format!("updated-{i}")),
                                email: None,
                                role: Some("guest".into()),
                            },
                        )
                    };
                    if let Err(e) = result {
                        let _ = tx.send(Err(e));
                        return;
                    }
                }
                let _ = tx.send(Ok(()));
            });
        }
        barrier.wait();
        for _ in 0..2 {
            rx.recv_timeout(std::time::Duration::from_secs(5))
                .expect("并发 create/update 不得死锁")
                .expect("并发写入应成功");
        }
        assert_eq!(store.count(), 503, "500 次创建都必须完整提交");
        assert_eq!(store.get(1).unwrap().name, "updated-499");
    }
}
