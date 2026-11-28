//! 线程本地缓冲池：连接读缓冲与响应头缓冲的复用。
//!
//! 高并发下每请求一次 8KB `BytesMut` 分配 + 释放会显著抬高分配器压力；
//! 连接结束（或 keep-alive 循环复用）时把缓冲区归还本线程池，
//! 下一次 accept 直接取用，避免跨线程同步（线程本地即无锁）。

use bytes::BytesMut;
use std::cell::RefCell;

/// 单线程池内最多缓存的缓冲区数量，防止空闲连接占内存。
const MAX_POOLED: usize = 32;
/// 超过该容量的缓冲区不回收（避免长连接把池撑大）。
const MAX_KEPT_CAPACITY: usize = 64 * 1024;

thread_local! {
    static READ_POOL: RefCell<Vec<BytesMut>> = const { RefCell::new(Vec::new()) };
    static HEAD_POOL: RefCell<Vec<Vec<u8>>> = const { RefCell::new(Vec::new()) };
}

/// 取一个容量至少为 `min_capacity` 的读缓冲（空缓冲，可继续 `extend`）。
pub fn take_read_buf(min_capacity: usize) -> BytesMut {
    let mut buf = READ_POOL
        .with(|p| p.borrow_mut().pop())
        .unwrap_or_else(|| BytesMut::with_capacity(min_capacity));
    buf.clear();
    if buf.capacity() < min_capacity {
        buf.reserve(min_capacity);
    }
    buf
}

/// 归还读缓冲。
pub fn put_read_buf(mut buf: BytesMut) {
    buf.clear();
    if buf.capacity() > MAX_KEPT_CAPACITY {
        return;
    }
    READ_POOL.with(|p| {
        let mut p = p.borrow_mut();
        if p.len() < MAX_POOLED {
            p.push(buf);
        }
    });
}

/// 取一个响应头缓冲（写入 status-line + headers）。
pub fn take_head_buf() -> Vec<u8> {
    let mut v = HEAD_POOL
        .with(|p| p.borrow_mut().pop())
        .unwrap_or_else(|| Vec::with_capacity(256));
    v.clear();
    v
}

/// 归还响应头缓冲。
pub fn put_head_buf(mut v: Vec<u8>) {
    v.clear();
    if v.capacity() > MAX_KEPT_CAPACITY {
        return;
    }
    HEAD_POOL.with(|p| {
        let mut p = p.borrow_mut();
        if p.len() < MAX_POOLED {
            p.push(v);
        }
    });
}

/// 当前线程池占用情况（测试/自检用）。
pub fn pool_stats() -> (usize, usize) {
    READ_POOL.with(|r| HEAD_POOL.with(|h| (r.borrow().len(), h.borrow().len())))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reuse_roundtrip() {
        let before = pool_stats().0;
        let buf = take_read_buf(8 * 1024);
        assert!(buf.capacity() >= 8 * 1024);
        put_read_buf(buf);
        assert!(pool_stats().0 > before, "归还后池应增大");
        // 再次取用应为空缓冲且容量保持
        let buf2 = take_read_buf(4 * 1024);
        assert!(buf2.capacity() >= 8 * 1024);
        assert!(buf2.is_empty());
    }

    #[test]
    fn oversized_not_kept() {
        let big = BytesMut::with_capacity(MAX_KEPT_CAPACITY * 2);
        let before = pool_stats().0;
        put_read_buf(big);
        assert_eq!(pool_stats().0, before);
    }

    #[test]
    fn head_buf_grows_and_reuses() {
        let mut v = take_head_buf();
        v.extend_from_slice(b"HTTP/1.1 200 OK\r\n\r\n");
        put_head_buf(v);
        let v2 = take_head_buf();
        assert!(v2.is_empty());
    }
}
