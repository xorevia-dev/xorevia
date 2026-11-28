//! # xorevia-mail —— 邮件代理组件（POP3 / IMAP / SMTP）
//!
//! 对标 nginx 的 `mail` 模块：**协议感知的 TCP 反向代理**。客户端先与代理完成
//! 邮件协议的前端握手，代理把凭据交给外部认证服务（`auth_http`），拿到上游
//! 地址后连接真实邮件服务器、完成一次上游认证，然后纯字节透传。
//!
//! ## 为什么是独立 crate
//!
//! 邮件协议和 HTTP 没有共享的报文模型：问候语、状态码、认证机制、STARTTLS
//! 时机都不同。把它挂在 `xorevia-proxy`（HTTP 反向代理）上只会让两套状态机互相
//! 污染。本 crate 只依赖 `xorevia-core`（PEM 解析 / 地址切分 / 时钟）与
//! `xorevia-telemetry`（日志），不引用 HTTP 侧任何组件，也不被 HTTP 侧引用。
//!
//! ## 代码即配置
//!
//! ```no_run
//! use std::time::Duration;
//! use xorevia_mail::{MailProtocol, MailServer, Starttls};
//!
//! # async fn run() -> Result<(), xorevia_core::AppError> {
//! let service = MailServer::new()
//!     .auth_http("http://127.0.0.1:9000/auth")?
//!     .auth_http_header("X-Auth-Key", "secret")?
//!     .server_name("mail.example.com")
//!     .timeout(Duration::from_secs(60))
//!     .proxy_pass_error_message(true)
//!     .xclient(true)
//!     .listen("0.0.0.0:25", MailProtocol::Smtp)?
//!     .listen("0.0.0.0:110", MailProtocol::Pop3)?
//!     .listen("0.0.0.0:143", MailProtocol::Imap)?
//!     .bind()
//!     .await?;
//! service.run().await
//! # }
//! ```
//!
//! STARTTLS 需要 `tls` feature 与证书：
//!
//! ```no_run
//! # use xorevia_mail::{MailProtocol, MailServer, MailTls, Starttls};
//! # fn build() -> Result<MailServer, xorevia_core::AppError> {
//! let tls = MailTls::from_files("cert.pem", "key.pem")?;
//! MailServer::new()
//!     .auth_http("http://127.0.0.1:9000/auth")?
//!     .listen_tls("0.0.0.0:143", MailProtocol::Imap, Starttls::Only, tls.clone())?
//!     .listen_tls("0.0.0.0:110", MailProtocol::Pop3, Starttls::On, tls)?
//!     .listen_starttls("0.0.0.0:25", MailProtocol::Smtp, Starttls::Only)?
//!     // ↑ 证书必须逐个监听端显式传入：mail 的 TLS 是"每个 server 一份证书"，
//!     //   这里刻意不做全局兜底，避免把 A 域名的证书用到 B 域名上
//!     # ; Ok(MailServer::new())
//! # }
//! ```
//!
//! ## 与 nginx 的行为差异（有意，逐条记录）
//!
//! | 项 | nginx | 本 crate |
//! |----|-------|---------|
//! | auth_http 协议 | 支持 http / https | **只支持 http**；https 构造期报错，不做明文降级 |
//! | `auth_http_pass_client_cert` | 支持 | 未实现（mail 侧没有客户端证书链路） |
//! | `Auth-Wait` | 支持延迟重试 | 未实现（响应头忽略，不因此判失败） |
//! | `max_errors` | 认证/协议错误计数 | 同语义，默认 1 |
//! | 上游建连超时 | 复用 `timeout` | 单独的 `connect_timeout`（默认 10s） |
//! | `limit_conn` | 属于 stream，mail 没有 | 本 crate 内置按 IP/全局在途计数（见 [`limits`]） |
//! | 会话日志 | mail 无 `access_log` | 提供变量模板 + 同步落盘（见 [`log`]） |
//! | 会话优雅退出 | 关闭时结束会话 | 关机直接终止在途会话（见 [`MailService::run_until`]） |
//! | APOP / CRAM-MD5 | POP3/IMAP/SMTP 均支持 | 未实现：`APOP` 明确返回 `-ERR`；SMTP 仅 PLAIN/LOGIN；IMAP 仅 LOGIN/PLAIN |
//! | IMAP literal | 支持 `{n}` | 未支持 literal（命令参数只解析 atom / quoted string） |
//!
//! 仍待补齐（见 `agent/14-Nginx功能对齐.md` 的 P8 行）：IMAP IDLE 透传以外的
//! 前端命令解析、`Auth-Wait`、https 回调、SASL 机制扩展。透传阶段本身是纯字节
//! 转发，客户端能力集不受前端解析范围限制。
//!
//! ## 约束
//!
//! - 零 `unsafe`（与全仓纪律一致）；
//! - 不引入第三方邮件协议实现：POP3/IMAP/SMTP 的解析、auth_http 的 HTTP/1.0
//!   客户端都是本 crate 自研；
//! - 不修改 HTTP / stream 侧代码。

#![forbid(unsafe_code)]

pub mod config;
pub mod limits;
pub mod log;

mod auth;
#[cfg(feature = "imap")]
mod imap;
mod io;
mod line;
#[cfg(feature = "pop3")]
mod pop3;
mod server;
mod session;
#[cfg(feature = "smtp")]
mod smtp;

pub use config::{ListenerSpec, MailProtocol, MailSettings, MailTls, MailUpstreamTls, Starttls};
pub use limits::MailLimits;
pub use log::{MailLog, MailLogFormat, MailLogSink, MailSessionRecord};
pub use server::{MailServer, MailService};
