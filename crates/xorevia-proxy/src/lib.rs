//! # xorevia-proxy —— 反向代理组件（全自研上游客户端）
//!
//! 框架其余部分是**服务端**方向（解析请求、序列化响应）；代理需要相反的半身：
//! **编码请求发出去、解析上游返回的响应**。本 crate 就是这一半身，
//! 不引入任何第三方 HTTP 库（`hyper`/`http`/`httparse`/`tower` 一律不用），
//! 报文规则与 `xorevia-core` 的服务端解析器共用同一份判定（头部行切分、chunk 尺寸行、
//! 地址与 authority 的切分都在 `xorevia_core::util::addr`）。
//!
//! 分里程碑实现，完成度必须如实标注：
//!
//! | 部分 | 状态 |
//! |------|------|
//! | 上游地址解析、请求编码、响应状态行/头部解析、报体分帧（CL/chunked/无体/短连接收尾） | ✅ M1 |
//! | 逐跳头清理（含 `Connection` 里点名的 token）、`X-Forwarded-*`/`X-Real-IP`/`Host` 改写 | ✅ M1 |
//! | 超时与响应体积上限、错误→502/503/504/501 映射 | ✅ M1（503 见 M2） |
//! | keep-alive 连接池（LIFO、空闲过期、每上游上界） | ✅ M2 |
//! | 多上游平滑加权轮询、连续失败被动摘除与冷却回归、fail-open/closed 策略、按幂等性重试 | ✅ M2 |
//! | 主动探活（`spawn_prober`，与被动摘除共用同一状态位） | ✅ M2 |
//! | 响应逐块下行（SSE / 长轮询；`Streaming::{ChunkedOnly, Always}`），半途而废转成错误块 | ✅ M3 |
//! | `Upgrade`（WebSocket）双向隧道 | ✅ M4：`Proxy::tunnel` 取 `xorevia_rt::UpgradeHandle` 交出的裸 socket，101 逐字节回写、握手夹带首帧转发、非 101 时通道归还；`ProxyPolicy::websocket(false)` 可退回 501 |
//! | `proxy_redirect` / `proxy_cookie_domain` / `proxy_cookie_path` | ✅ M4：`rewrite` 模块，出库前统一改写（缓冲与流式共用同一份响应头） |
//! | `proxy_http_version 1.0/1.1` | ✅ M4：`UpstreamVersion`；1.0 复用必须显式 `Connection: keep-alive` |
//! | `hash $key consistent`（ketama 一致性哈希） | ✅ M5：`chash` 模块逐条照抄 nginx `ngx_http_upstream_update_chash`（CRC32 + `weight*160` 虚拟节点 + 链式推进不 finalize），**落点与 nginx 逐键一致** |
//! | 请求体流式/文件式上行（`proxy_request_buffering off`） | ✅ M4：流式与文件报体用 **chunked 增量转发**，不在代理这里攒成完整一块；因报体一次性，**不可换台重试** |
//! | `https` 上游（客户端侧 TLS，feature `tls-upstream`） | ✅ M3：始终校验证书链与主机名，信任锚由 `UpstreamTls::from_root_pem` 提供；**没有"跳过校验"开关**。未开该 feature 或未配信任根时，在**拨号之前**报 501，绝不静默降级成明文 |
//! | `grpc_pass`（HTTP/2 上游、响应 trailers） | ✅ `grpc`：`grpc://` = h2c prior knowledge、`grpcs://` 需 `tls-upstream`；仅 POST（否则 405 + `Allow: POST`）、`te` 归一化为 `trailers`、`grpc-status`/`grpc-message` 原样透传；响应整段缓冲（对应 `proxy_buffering on`），不做连接复用 |
//! | 公共根证书（连公网 https 上游） | ❌ 仓内不含根证书包，要连公共 CA 签名的上游需引入 `webpki-roots` 之类 → 属新增第三方依赖，需单独批准 |
//! //! | 与门面 `App` 接线、`proxy` feature | ✅ 已接线（门面 `proxy` / `proxy-tls-upstream`），e2e 在 `nginx_e2e` |
//!
//! ## 三条安全口径（改动前务必读）
//!
//! 0. **上行分帧声明只有一个**。定长报体写 `Content-Length`，流式/文件写
//!    `Transfer-Encoding: chunked`；两者绝不同时出现（那是请求走私的入口）。
//! 1. **未信任代理时，客户端自带的 `X-Forwarded-For` 必须整条丢弃**。
//!    否则客户端可以伪造自己在内网、绕过上游的鉴权与限流。只有
//!    `PeerInfo::trust_proxy` 为真才保留原值再追加实际对端地址。
//! 2. **上游响应同时出现 `Content-Length` 与 `Transfer-Encoding` → 直接 502**，
//!    不猜哪一种分帧生效。这与服务端侧 `ambiguous_framing_is_rejected` 是同一个走私防线。
//! 3. **非幂等方法不换上游重试**。一次"看起来没成功"的 POST 打到两台机器上，
//!    比返回 502 糟糕得多（Nginx 的 `proxy_next_upstream` 默认也不重试非幂等请求）。

pub mod balance;
pub mod chash;
pub mod codec;
pub mod dns;
pub mod error;
pub mod forward;
pub mod headers;
pub mod io;
pub mod md5;
pub mod next;
pub mod origin;
pub mod pool;
pub mod rewrite;
pub mod set_header;
pub mod sticky;
pub mod visibility;

#[cfg(feature = "tls-upstream")]
pub mod tls;

#[cfg(feature = "grpc")]
pub mod grpc;

#[cfg(feature = "grpc")]
pub use grpc::{GrpcPolicy, GrpcProxy, grpc_status};

pub use balance::{Algorithm, BalancePolicy, HashKey, ServerStatus};
pub use chash::ConsistentRing;
pub use codec::{BodyFraming, ResponseHead};
pub use dns::Resolver;
pub use error::ProxyError;
pub use forward::{ProberHandle, Proxy, ProxyPolicy, Streaming, UpstreamVersion};
pub use next::{NextUpstream, NextUpstreamError};
pub use origin::{Origin, Scheme};
pub use pool::{Pool, PoolPolicy};
pub use rewrite::{CookieRewrite, RedirectRewrite};
pub use set_header::{SetHeaderError, SetHeaderRule, SetHeaders};
pub use sticky::{ServerId, StickyCookie};
pub use visibility::{HeaderVisibility, VisibilityError};

#[cfg(feature = "tls-upstream")]
pub use tls::UpstreamTls;

/// 组件版本标识（诊断用）。
pub const PROXY_VERSION: &str = concat!("xorevia-proxy/", env!("CARGO_PKG_VERSION"));
