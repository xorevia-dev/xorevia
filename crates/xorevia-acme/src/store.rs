//! 证书与账户密钥的磁盘存储：按域名分目录，原子写入，续期时覆盖旧文件。

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// 一份已签发的证书（PEM 文本）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Certificate {
    /// 主域名（目录名）。
    pub domain: String,
    /// 完整证书链 PEM（叶证书在前）。
    pub chain_pem: String,
    /// 私钥 PKCS#8 PEM。
    pub key_pem: String,
    /// ACME 订单到期时间（Unix 秒），用于续期判断。
    pub expires_at: u64,
}

/// 证书仓库：根目录下的 `certs/<domain>/`。
#[derive(Debug, Clone)]
pub struct CertStore {
    root: PathBuf,
}

impl CertStore {
    /// 用给定根目录构造仓库。
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    /// 仓库根目录。
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// 某域名的证书目录。
    pub fn domain_dir(&self, domain: &str) -> PathBuf {
        self.root.join("certs").join(domain)
    }

    /// 读取已存证书；文件缺失时返回 `None`。
    pub fn load(&self, domain: &str) -> Option<Certificate> {
        let dir = self.domain_dir(domain);
        let chain = std::fs::read_to_string(dir.join("fullchain.pem")).ok()?;
        let key = std::fs::read_to_string(dir.join("privkey.pem")).ok()?;
        let meta = std::fs::read_to_string(dir.join("meta.json")).ok()?;
        let expires = serde_json::from_str::<serde_json::Value>(&meta)
            .ok()?
            .get("expires_at")?
            .as_u64()?;
        Some(Certificate {
            domain: domain.to_string(),
            chain_pem: chain,
            key_pem: key,
            expires_at: expires,
        })
    }

    /// 原子写入证书（先写临时文件再改名，避免续期中途被读到半份）。
    pub fn save(&self, cert: &Certificate) -> std::io::Result<()> {
        let dir = self.domain_dir(&cert.domain);
        std::fs::create_dir_all(&dir)?;
        write_atomic(&dir.join("fullchain.pem"), cert.chain_pem.as_bytes())?;
        write_atomic(&dir.join("privkey.pem"), cert.key_pem.as_bytes())?;
        let meta = serde_json::json!({ "expires_at": cert.expires_at });
        write_atomic(&dir.join("meta.json"), meta.to_string().as_bytes())
    }

    /// 是否需要续期（`within_secs` 内到期或证书缺失）。
    pub fn needs_renewal(&self, domain: &str, now: u64, within_secs: u64) -> bool {
        match self.load(domain) {
            None => true,
            Some(c) => c.expires_at.saturating_sub(now) <= within_secs,
        }
    }

    /// 保存账户私钥 DER（PKCS#8）与 kid。
    pub fn save_account(&self, provider_id: &str, key_der: &[u8], kid: &str) -> std::io::Result<()> {
        let dir = self.root.join("accounts").join(provider_id);
        std::fs::create_dir_all(&dir)?;
        write_atomic(&dir.join("key.der"), key_der)?;
        write_atomic(&dir.join("kid.txt"), kid.as_bytes())
    }

    /// 读取账户信息。
    pub fn load_account(&self, provider_id: &str) -> Option<(Vec<u8>, String)> {
        let dir = self.root.join("accounts").join(provider_id);
        let key = std::fs::read(dir.join("key.der")).ok()?;
        let kid = std::fs::read_to_string(dir.join("kid.txt")).ok()?;
        Some((key, kid.trim().to_string()))
    }
}

fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, bytes)?;
    std::fs::rename(&tmp, path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn save_load_and_renewal_window() {
        let root = std::env::temp_dir().join(format!("xorevia-acme-test-{}", std::process::id()));
        let store = CertStore::new(&root);
        let cert = Certificate {
            domain: "example.test".into(),
            chain_pem: "CHAIN".into(),
            key_pem: "KEY".into(),
            expires_at: 1000,
        };
        store.save(&cert).unwrap();
        assert_eq!(store.load("example.test"), Some(cert.clone()));
        assert!(store.needs_renewal("example.test", 900, 200));
        assert!(!store.needs_renewal("example.test", 900, 50));
        std::fs::remove_dir_all(root).ok();
    }
}
