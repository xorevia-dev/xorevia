//! xorevia-acme：自研 ACME 客户端。
//!
//! 结构：
//! - [`provider`]：CA 厂商预设（Let's Encrypt / ZeroSSL / SSL.com / Google Trust / Buypass）；
//! - [`jws`]：ES256 JWS 签名与 JWK thumbprint；
//! - [`client`]：RFC 8555 目录、账户、订单、授权、finalize、证书下载；
//! - [`challenge`]：HTTP-01 / DNS-01 / TLS-ALPN-01 / 自定义头验证的材料与回调；
//! - [`dns`]：DNS  providers 的可插拔注册表（通用 HTTP 驱动 + 手动模式）；
//! - [`store`]：证书与账户密钥的磁盘存储。
//!
//! 传输层由 [`client::Transport`] 注入，本 crate 不引入第三方 HTTP 实现。

pub mod challenge;
pub mod client;
pub mod dns;
pub mod error;
pub mod jws;
pub mod provider;
pub mod store;

pub use error::AcmeError;
pub use provider::AcmeProvider;
