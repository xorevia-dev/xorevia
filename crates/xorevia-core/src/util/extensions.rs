//! 类型映射（typemap）：请求/响应上下文的异构扩展容器。
//!
//! 用于承载路由参数以外的框架注入物（升级通道、请求 ID、计时起点等），
//! 仅依赖 `std::any::TypeId`，无第三方 typemap。

use std::any::{Any, TypeId};
use std::collections::HashMap;
use std::fmt;

/// 按类型存取的异构容器，`Send + Sync`。
#[derive(Default)]
pub struct Extensions {
    map: HashMap<TypeId, Box<dyn Any + Send + Sync>>,
}

impl Extensions {
    pub fn new() -> Self {
        Self::default()
    }

    /// 插入值，返回旧值（如有）。
    pub fn insert<T: Send + Sync + 'static>(&mut self, val: T) -> Option<T> {
        self.map
            .insert(TypeId::of::<T>(), Box::new(val))
            .and_then(|b| b.downcast::<T>().ok())
            .map(|b| *b)
    }

    /// 读取引用。
    pub fn get<T: 'static>(&self) -> Option<&T> {
        self.map
            .get(&TypeId::of::<T>())
            .and_then(|b| b.downcast_ref::<T>())
    }

    pub fn get_mut<T: 'static>(&mut self) -> Option<&mut T> {
        self.map
            .get_mut(&TypeId::of::<T>())
            .and_then(|b| b.downcast_mut::<T>())
    }

    /// 取出并移除（Handler 消费式提取用）。
    pub fn remove<T: 'static>(&mut self) -> Option<T> {
        self.map
            .remove(&TypeId::of::<T>())
            .and_then(|b| b.downcast::<T>().ok())
            .map(|b| *b)
    }

    pub fn contains<T: 'static>(&self) -> bool {
        self.map.contains_key(&TypeId::of::<T>())
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }
}

impl Clone for Extensions {
    /// 注意：内部值不可克隆时会被丢弃，因此克隆仅用于框架内部的浅拷贝场景。
    fn clone(&self) -> Self {
        Self::default()
    }
}

impl fmt::Debug for Extensions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Extensions")
            .field("len", &self.map.len())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct A(i32);
    struct B(&'static str);

    #[test]
    fn insert_get_remove() {
        let mut ext = Extensions::new();
        assert!(ext.insert(A(1)).is_none());
        assert!(ext.insert(B("x")).is_none());
        assert!(ext.insert(B("y")).is_some_and(|b| b.0 == "x"));
        assert_eq!(ext.get::<A>().unwrap().0, 1);
        assert_eq!(ext.get::<B>().unwrap().0, "y");
        assert_eq!(ext.len(), 2);
        assert_eq!(ext.remove::<A>().unwrap().0, 1);
        assert_eq!(ext.len(), 1);
    }

    #[test]
    fn get_mut_updates() {
        let mut ext = Extensions::new();
        ext.insert(A(7));
        ext.get_mut::<A>().unwrap().0 = 9;
        assert_eq!(ext.get::<A>().unwrap().0, 9);
    }
}
