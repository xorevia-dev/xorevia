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
    ///
    /// 这是纯路径拼接；实际读写走 [`CertStore::load`] / [`CertStore::save`]，
    /// 二者会先用 [`safe_identifier`] 拒绝路径穿越与绝对路径。
    pub fn domain_dir(&self, domain: &str) -> PathBuf {
        self.root.join("certs").join(domain)
    }

    /// 读取已存证书；文件缺失或域名非法时返回 `None`。
    pub fn load(&self, domain: &str) -> Option<Certificate> {
        if !safe_identifier(domain) {
            return None;
        }
        let dir = self.domain_dir(domain);
        if !existing_dir_within_root(&self.root, &dir).ok()? {
            return None;
        }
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
        if !safe_identifier(&cert.domain) {
            return Err(invalid_identifier("domain"));
        }
        let dir = self.domain_dir(&cert.domain);
        ensure_private_dir(&self.root, &dir)?;
        write_atomic(&dir.join("fullchain.pem"), cert.chain_pem.as_bytes(), false)?;
        write_atomic(&dir.join("privkey.pem"), cert.key_pem.as_bytes(), true)?;
        let meta = serde_json::json!({ "expires_at": cert.expires_at });
        write_atomic(&dir.join("meta.json"), meta.to_string().as_bytes(), false)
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
        if !safe_identifier(provider_id) {
            return Err(invalid_identifier("provider"));
        }
        let dir = self.root.join("accounts").join(provider_id);
        ensure_private_dir(&self.root, &dir)?;
        write_atomic(&dir.join("key.der"), key_der, true)?;
        write_atomic(&dir.join("kid.txt"), kid.as_bytes(), false)
    }

    /// 读取账户信息。
    pub fn load_account(&self, provider_id: &str) -> Option<(Vec<u8>, String)> {
        if !safe_identifier(provider_id) {
            return None;
        }
        let dir = self.root.join("accounts").join(provider_id);
        if !existing_dir_within_root(&self.root, &dir).ok()? {
            return None;
        }
        let key = std::fs::read(dir.join("key.der")).ok()?;
        let kid = std::fs::read_to_string(dir.join("kid.txt")).ok()?;
        Some((key, kid.trim().to_string()))
    }
}

/// 域名与 provider 名都只能是一个可移植的目录段。
///
/// 这里不信任调用方：`CertStore` 是公开 API，ACME 域名/厂商标识可能来自宿主
/// 配置或订单数据。除了 `.`/`..` 与两种路径分隔符，还拒绝盘符/ADS 冒号、
/// NUL/控制字符以及 Windows 会静默归一的尾点、尾空格和设备名。
fn safe_identifier(id: &str) -> bool {
    if id.is_empty()
        || id == "."
        || id == ".."
        || id.len() > 255
        || id.contains(['/', '\\', ':', '\0'])
        || id.chars().any(char::is_control)
        || id.ends_with(['.', ' '])
    {
        return false;
    }
    let stem = id
        .split('.')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    !matches!(
        stem.as_str(),
        "aux" | "con" | "nul" | "prn" | "conin$" | "conout$"
    ) && !(stem.len() == 4
        && (stem.starts_with("com") || stem.starts_with("lpt"))
        && stem.as_bytes()[3].is_ascii_digit())
}

fn invalid_identifier(kind: &str) -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::InvalidInput,
        format!("ACME {kind} must be one safe path segment"),
    )
}

/// 证书与账户目录可能包含私钥：Unix 上只允许属主访问。
///
/// `create_dir_all` 只对新建目录应用 mode；已存在的目录再显式收紧一次，
/// 覆盖旧版本创建的 0755 目录。Windows 的 ACL 由继承策略决定，这里不模拟
/// POSIX 权限位。
fn ensure_private_dir(root: &Path, dir: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    if !existing_dir_within_root(root, dir)? {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "ACME certificate/account directory resolves outside the store root",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// 已存在的域名/账户目录必须仍在存储根内；配置根本身可以是符号链接，
/// 因此两侧都 canonicalize 后比较，而不是要求根必须是字面真实路径。
fn existing_dir_within_root(root: &Path, dir: &Path) -> std::io::Result<bool> {
    let root = std::fs::canonicalize(root)?;
    let dir = std::fs::canonicalize(dir)?;
    Ok(dir.starts_with(root))
}

/// 原子写文件。`private = true` 用于私钥，临时文件始终 0600；
/// 覆盖旧文件时在 rename 前再设置一次权限，避免旧的 0644 inode 继续可读。
///
/// 临时名包含 CSPRNG 随机后缀且必须 `create_new`：固定 `privkey.tmp` 会让
/// 能写 store 目录的本地用户预先放置指向其他文件的符号链接，`truncate` 后
/// 借服务进程权限改写链接目标。Unix 另加 `O_NOFOLLOW` 作为纵深防御。
fn write_atomic(path: &Path, bytes: &[u8], private: bool) -> std::io::Result<()> {
    // 权限位只在 Unix 上有意义（见下方 cfg 块）；Windows 上参数仍要参与签名，
    // 否则 `#[cfg(unix)]` 分支引用它时会在 Unix 目标上编译失败。
    #[cfg(not(unix))]
    let _ = private;
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("asset");
    let (tmp, mut file) = loop {
        let suffix = random_suffix()?;
        let candidate = path.with_file_name(format!(".{file_name}.{suffix}.tmp"));
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
            options.custom_flags(libc::O_NOFOLLOW);
        }
        match options.open(&candidate) {
            Ok(file) => break (candidate, file),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = if private { 0o600 } else { 0o644 };
        file.set_permissions(std::fs::Permissions::from_mode(mode))?;
    }
    if let Err(e) = std::io::Write::write_all(&mut file, bytes)
        .and_then(|_| file.sync_all())
    {
        drop(file);
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    drop(file);
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(())
}

fn random_suffix() -> std::io::Result<String> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes)
        .map_err(|e| std::io::Error::other(format!("ACME temp-name RNG failed: {e}")))?;
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(32);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifiers_cannot_escape_the_store_root() {
        assert!(safe_identifier("example.com"));
        assert!(safe_identifier("*.example.com"));
        assert!(safe_identifier("letsencrypt-prod"));
        for bad in [
            "",
            ".",
            "..",
            "../outside",
            "a/b",
            r"a\b",
            "/tmp/outside",
            r"C:\outside",
            "C:outside",
            "CON.txt",
            "COM1",
            "trailing.",
            "trailing ",
            "nul\0",
        ] {
            assert!(!safe_identifier(bad), "{bad:?} 必须拒绝");
        }

        let root = std::env::temp_dir().join(format!(
            "xorevia-acme-traversal-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let store = CertStore::new(&root);
        let cert = Certificate {
            domain: "../outside".into(),
            chain_pem: "CHAIN".into(),
            key_pem: "KEY".into(),
            expires_at: 1000,
        };
        assert_eq!(store.save(&cert).unwrap_err().kind(), std::io::ErrorKind::InvalidInput);
        assert!(store.load("../outside").is_none());
        assert_eq!(
            store
                .save_account("../outside", b"key", "kid")
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::InvalidInput
        );
        assert!(store.load_account("../outside").is_none());
        assert!(!root.exists(), "非法标识必须在任何目录创建之前拒绝");
    }

    #[cfg(unix)]
    #[test]
    fn private_keys_and_dirs_are_owner_only_even_when_preexisting() {
        use std::os::unix::fs::PermissionsExt;

        let root = std::env::temp_dir().join(format!(
            "xorevia-acme-modes-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let domain_dir = root.join("certs/example.test");
        std::fs::create_dir_all(&domain_dir).unwrap();
        std::fs::set_permissions(&domain_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        let key_path = domain_dir.join("privkey.pem");
        std::fs::write(&key_path, "old key").unwrap();
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o644)).unwrap();

        let store = CertStore::new(&root);
        let cert = Certificate {
            domain: "example.test".into(),
            chain_pem: "CHAIN".into(),
            key_pem: "KEY".into(),
            expires_at: 1000,
        };
        store.save(&cert).unwrap();
        store.save_account("letsencrypt", b"account-key", "kid").unwrap();

        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&domain_dir), 0o700);
        assert_eq!(mode(&key_path), 0o600);
        assert_eq!(mode(&root.join("accounts/letsencrypt/key.der")), 0o600);
        assert_eq!(mode(&root.join("accounts/letsencrypt")), 0o700);
        std::fs::remove_dir_all(root).ok();
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_domain_directory_cannot_escape_root() {
        use std::os::unix::fs::symlink;

        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let base = std::env::temp_dir().join(format!(
            "xorevia-acme-dir-link-{}-{unique}",
            std::process::id()
        ));
        let root = base.join("store");
        let outside = base.join("outside");
        let domain_dir = root.join("certs/example.test");
        std::fs::create_dir_all(&domain_dir).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::remove_dir(&domain_dir).unwrap();
        symlink(&outside, &domain_dir).unwrap();

        let store = CertStore::new(&root);
        let cert = Certificate {
            domain: "example.test".into(),
            chain_pem: "CHAIN".into(),
            key_pem: "KEY".into(),
            expires_at: 1000,
        };
        assert_eq!(
            store.save(&cert).unwrap_err().kind(),
            std::io::ErrorKind::PermissionDenied
        );
        assert!(store.load("example.test").is_none());
        assert!(!outside.join("privkey.pem").exists());
        std::fs::remove_dir_all(base).ok();
    }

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
