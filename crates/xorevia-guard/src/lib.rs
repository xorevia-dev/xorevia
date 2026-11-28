//! 容量与时间治理组件：并发闸门、单请求超时、请求体上限。
//!
//! 三者都是"快速失败"的保护层，不做排队：拿不到许可立刻 503，
//! 超时按预算返回 408/504，报体超限交给连接层的 `max_body_bytes` 之外的显式阈值 413。

pub mod body_limit;
#[cfg(feature = "limit-conn")]
pub mod limit_conn;
pub mod max_concurrency;
pub mod timeout;
