//! 类型映射（typemap）：请求/响应上下文的异构扩展容器。
//!
//! 用于承载路由参数以外的框架注入物（升级通道、请求 ID、计时起点等），
//! 仅依赖 `std::any::TypeId`，无第三方 typemap。
//!
//! ## 为什么是 `Vec` 而不是 `HashMap`
//!
//! 这是**每请求**都要写几次、读十几次的容器，而条目数极少（连接层 + 中间件 +
//! 路由通常 4~8 条）。`HashMap` 的固定成本在这个规模上是纯亏：首次 `insert`
//! 就要建表（一次分配 + 增长策略），每次 `get` 要跑一遍 SipHash，键还只有
//! 8 字节的 `TypeId`。改成紧凑 `Vec` 后：零空闲表、`insert`/`get` 是若干次
//! `u64` 比较，条目数的线性扫描在 8 条内远快于一次哈希。
//! 对外 API 与语义（插入覆盖同类型、`remove` 取出、`len` 为条目数）不变。

use std::any::{Any, TypeId};
use std::fmt;

/// 按类型存取的异构容器，`Send + Sync`。
#[derive(Default)]
pub struct Extensions {
    entries: Vec<(TypeId, Box<dyn Any + Send + Sync>)>,
}

impl Extensions {
    pub fn new() -> Self {
        Self::default()
    }

    /// 插入值，返回旧值（如有）。
    pub fn insert<T: Send + Sync + 'static>(&mut self, val: T) -> Option<T> {
        let key = TypeId::of::<T>();
        if let Some(slot) = self.entries.iter_mut().find(|(id, _)| *id == key) {
            let old = std::mem::replace(&mut slot.1, Box::new(val));
            return old.downcast::<T>().ok().map(|b| *b);
        }
        self.entries.push((key, Box::new(val)));
        None
    }

    /// 读取引用。
    pub fn get<T: 'static>(&self) -> Option<&T> {
        let key = TypeId::of::<T>();
        self.entries
            .iter()
            .find(|(id, _)| *id == key)
            .and_then(|(_, v)| v.downcast_ref::<T>())
    }

    pub fn get_mut<T: 'static>(&mut self) -> Option<&mut T> {
        let key = TypeId::of::<T>();
        self.entries
            .iter_mut()
            .find(|(id, _)| *id == key)
            .and_then(|(_, v)| v.downcast_mut::<T>())
    }

    /// 取出并移除（Handler 消费式提取用）。
    pub fn remove<T: 'static>(&mut self) -> Option<T> {
        let key = TypeId::of::<T>();
        let at = self.entries.iter().position(|(id, _)| *id == key)?;
        // `swap_remove`：本容器不暴露顺序，O(1) 优于 `Vec::remove` 的整体前移。
        let (_, boxed) = self.entries.swap_remove(at);
        boxed.downcast::<T>().ok().map(|b| *b)
    }

    pub fn contains<T: 'static>(&self) -> bool {
        let key = TypeId::of::<T>();
        self.entries.iter().any(|(id, _)| *id == key)
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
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
            .field("len", &self.entries.len())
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
        assert!(!ext.contains::<A>());
        assert!(ext.contains::<B>());
    }

    #[test]
    fn get_mut_updates() {
        let mut ext = Extensions::new();
        ext.insert(A(7));
        ext.get_mut::<A>().unwrap().0 = 9;
        assert_eq!(ext.get::<A>().unwrap().0, 9);
    }

    /// `Vec` 后端的两个易退化点：替换必须留在同一槽位（不能"再加一条"），
    /// `remove` 的 `swap_remove` 必须只搬走目标条目（不能把别的类型弄丢或串值）。
    #[test]
    fn replace_and_swap_remove_keep_every_other_entry_intact() {
        let mut ext = Extensions::new();
        ext.insert(A(1));
        ext.insert(B("b"));
        ext.insert(3u64);
        ext.insert(A(2));
        assert_eq!(ext.len(), 3, "同类型重复插入只能覆盖");
        assert_eq!(ext.get::<A>().unwrap().0, 2);

        assert_eq!(ext.remove::<B>().unwrap().0, "b");
        assert_eq!(ext.len(), 2);
        assert_eq!(ext.get::<A>().unwrap().0, 2);
        assert_eq!(*ext.get::<u64>().unwrap(), 3);
        assert!(ext.remove::<B>().is_none());
        assert_eq!(ext.clone().len(), 0, "克隆仍是浅拷贝（不带条目）");
    }
}
