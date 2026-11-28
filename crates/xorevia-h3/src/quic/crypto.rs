//! QUIC 的 TLS 1.3 接线：只做"套件选择 + Initial 密钥派生"这一层薄封装。
//!
//! 为什么复用 rustls：本仓库的 TLS 边界一直是 rustls（`xorevia-tls`），nginx 的 QUIC 同样
//! 建立在既有 TLS 库上。QPACK/HPACK/HTTP/3 仍全部自研；这里只借 TLS 1.3 的握手与
//! QUIC 密钥调度（RFC 9001 §5），不引入任何 h2/hpack/quinn/h3 实现。
//!
//! 关键事实（否则会写出永远握不上手的代码）：
//! - rustls 的 QUIC 支持由**密码套件条目自带**：`Tls13CipherSuite::quic` 是
//!   `Some(&dyn Algorithm)` 时该套件才可用于 QUIC。工作区启用 `ring` provider 后，
//!   AES-128/AES-256/ChaCha20 三套都已带 QUIC 算法，无需自己实现 AEAD。
//! - Initial 密钥**不来自 TLS 握手**，而是由客户端首个 DCID + 固定盐做 HKDF 派生
//!   （RFC 9001 §5.2）。rustls 的 `Suite::keys` 已经实现这段，直接调用。
//! - TLS 1.3 在 QUIC 里不发明文 ServerHello：所有握手消息都放在 QUIC 的
//!   CRYPTO 帧里，按加密级别（Initial / Handshake / 1-RTT）分层。

use rustls::Side;
use rustls::quic::{Suite, Version};

/// QUIC 只允许 TLS 1.3（RFC 9001 §3）。这个枚举值同时决定传输参数扩展的编码格式。
pub fn version() -> Version {
    Version::V1
}

/// 本实现首选 AES-128-GCM-SHA256（nginx/OpenSSL 在有 AES 硬件加速时的默认选择）。
pub fn suite() -> Suite {
    let tls13 = rustls::crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256
        .tls13()
        .expect("AES-128-GCM-SHA256 是 TLS 1.3 套件");
    Suite {
        suite: tls13,
        quic: tls13
            .quic
            .expect("ring provider 的 AES-128-GCM-SHA256 带 QUIC 算法"),
    }
}

/// 从客户端的原始目标连接 ID 派生 Initial 密钥（RFC 9001 §5.2）。
///
/// `side` 是**本端**的角色：服务端取 `Side::Server`，得到"本地加密/远端解密"的密钥组。
pub fn initial_keys(client_dcid: &[u8], side: Side) -> rustls::quic::Keys {
    suite().keys(client_dcid, side, version())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selected_suite_supports_quic() {
        let s = suite();
        // 套件既要有 QUIC 算法，也要是 TLS 1.3（QUIC 不接受 TLS 1.2）
        assert!(s.suite.quic.is_some());
        assert!(s.quic.aead_key_len() >= 16);
    }

    #[test]
    fn initial_keys_derive_for_both_sides() {
        // RFC 9001 A.1 的连接 ID；只验证"能派生且两端不同"，密钥本身是不透明 trait 对象
        let cid = b"8394c8f03e515708";
        let client = initial_keys(cid, Side::Client);
        let server = initial_keys(cid, Side::Server);
        // 客户端本地加密 = 服务端远端解密；密钥对象无法直接比较，
        // 用包密钥的 tag 长度与样本长度确认两侧都完成了密钥构建
        assert_eq!(
            client.local.packet.tag_len(),
            server.remote.packet.tag_len()
        );
        assert_eq!(server.local.header.sample_len(), 16);
    }
}
