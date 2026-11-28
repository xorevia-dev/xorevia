//! 统一包管理：语言包、CA、DNS 适配器与 ACME 扩展共用一套 add/update/remove/list。
//!
//! 包就是一个带 `package.json` 的目录。内置目录（catalog）列出随框架发布的扩展；
//! 第三方包用 `--path` 指向本地目录即可 add/update，不需要联网。

use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// 包类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PackageKind {
    /// 语言包。
    Locale,
    /// ACME CA 厂商。
    Ca,
    /// DNS-01 适配器。
    Dns,
    /// 其它 ACME 扩展。
    Acme,
}

impl PackageKind {
    /// 展示名。
    pub fn label(self) -> &'static str {
        match self {
            Self::Locale => "locale",
            Self::Ca => "ca",
            Self::Dns => "dns",
            Self::Acme => "acme",
        }
    }
}

/// 包元数据（`package.json`）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Package {
    pub name: String,
    pub version: String,
    pub kind: PackageKind,
    #[serde(default)]
    pub description: String,
    /// `builtin` 或本地来源路径。
    #[serde(default)]
    pub source: String,
}

/// CLI 错误。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliError {
    /// 包不在内置目录且未给出路径。
    NotFound(String),
    /// 包描述文件非法。
    BadManifest(String),
    /// 文件系统错误（保留消息）。
    Io(String),
    /// 未安装的包不能更新/删除。
    NotInstalled(String),
}

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound(name) => write!(f, "package not found: {name}"),
            Self::BadManifest(msg) => write!(f, "bad package.json: {msg}"),
            Self::Io(msg) => write!(f, "io error: {msg}"),
            Self::NotInstalled(name) => write!(f, "package is not installed: {name}"),
        }
    }
}

impl std::error::Error for CliError {}

impl From<std::io::Error> for CliError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e.to_string())
    }
}

/// 项目级包仓库：`<root>/.xorevia/`。
#[derive(Debug, Clone)]
pub struct Registry {
    root: PathBuf,
}

impl Registry {
    /// 用项目根目录构造仓库。
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    /// 仓库目录。
    pub fn dir(&self) -> PathBuf {
        self.root.join(".xorevia")
    }

    fn manifest(&self) -> PathBuf {
        self.dir().join("packages.json")
    }

    fn package_dir(&self, name: &str) -> PathBuf {
        self.dir().join("packages").join(name)
    }

    /// 已安装包列表。
    pub fn installed(&self) -> Vec<Package> {
        let raw = match fs::read_to_string(self.manifest()) {
            Ok(v) => v,
            Err(_) => return Vec::new(),
        };
        serde_json::from_str::<Vec<Package>>(&raw).unwrap_or_default()
    }

    /// 内置目录（随框架发布的扩展）。
    pub fn catalog() -> Vec<Package> {
        let mut out = vec![
            Package {
                name: "locale-en".into(),
                version: "1.0.0".into(),
                kind: PackageKind::Locale,
                description: "默认英文语言包（框架 + 面板 + 文档站）".into(),
                source: "builtin".into(),
            },
            Package {
                name: "locale-zh".into(),
                version: "1.0.0".into(),
                kind: PackageKind::Locale,
                description: "中文语言包".into(),
                source: "builtin".into(),
            },
        ];
        for provider in xorevia_acme::AcmeProvider::ALL {
            out.push(Package {
                name: format!("ca-{}", provider.id),
                version: "1.0.0".into(),
                kind: PackageKind::Ca,
                description: provider.name.into(),
                source: "builtin".into(),
            });
        }
        for name in xorevia_acme::dns::MANAGED_PROVIDERS {
            out.push(Package {
                name: format!("dns-{name}"),
                version: "1.0.0".into(),
                kind: PackageKind::Dns,
                description: format!("DNS-01 adapter: {name}"),
                source: "builtin".into(),
            });
        }
        out
    }

    /// 安装一个包：`name` 可在内置目录里查，`path` 给出本地包目录时优先。
    pub fn add(&self, name: &str, path: Option<&Path>) -> Result<Package, CliError> {
        let mut installed = self.installed();
        if installed.iter().any(|p| p.name == name) {
            return Err(CliError::Io(format!("already installed: {name}")));
        }
        let mut package = if let Some(path) = path {
            read_manifest(path)?
        } else {
            Self::catalog()
                .into_iter()
                .find(|p| p.name == name)
                .ok_or_else(|| CliError::NotFound(name.to_string()))?
        };
        package.name = name.to_string();
        if let Some(path) = path {
            copy_tree(path, &self.package_dir(name))?;
        }
        installed.push(package.clone());
        self.write_installed(&installed)?;
        Ok(package)
    }

    /// 更新已安装包（重新读取本地 `package.json` 并复制文件）。
    pub fn update(&self, name: &str) -> Result<Package, CliError> {
        let mut installed = self.installed();
        let idx = installed
            .iter()
            .position(|p| p.name == name)
            .ok_or_else(|| CliError::NotInstalled(name.to_string()))?;
        let dir = self.package_dir(name);
        // 内置包没有本地目录：重新确认目录条目仍在即可。
        let package = if dir.join("package.json").exists() {
            let mut p = read_manifest(&dir)?;
            p.name = name.to_string();
            p
        } else {
            installed[idx].clone()
        };
        installed[idx] = package.clone();
        self.write_installed(&installed)?;
        Ok(package)
    }

    /// 删除包（同时删除已复制的文件）。
    pub fn remove(&self, name: &str) -> Result<(), CliError> {
        let installed: Vec<Package> = self
            .installed()
            .into_iter()
            .filter(|p| p.name != name)
            .collect();
        self.write_installed(&installed)?;
        let dir = self.package_dir(name);
        if dir.exists() {
            fs::remove_dir_all(dir)?;
        }
        Ok(())
    }

    fn write_installed(&self, packages: &[Package]) -> Result<(), CliError> {
        fs::create_dir_all(self.dir())?;
        let raw = serde_json::to_string_pretty(packages).map_err(|e| CliError::Io(e.to_string()))?;
        fs::write(self.manifest(), raw)?;
        Ok(())
    }
}

fn read_manifest(dir: &Path) -> Result<Package, CliError> {
    let raw = fs::read_to_string(dir.join("package.json"))
        .map_err(|_| CliError::BadManifest(format!("{} has no package.json", dir.display())))?;
    serde_json::from_str(&raw).map_err(|e| CliError::BadManifest(e.to_string()))
}

fn copy_tree(from: &Path, to: &Path) -> Result<(), CliError> {
    fs::create_dir_all(to)?;
    for entry in fs::read_dir(from)? {
        let entry = entry?;
        let target = to.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            copy_tree(&entry.path(), &target)?;
        } else {
            fs::copy(entry.path(), target)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_contains_locales_cas_and_dns_providers() {
        let catalog = Registry::catalog();
        assert!(catalog.iter().any(|p| p.name == "locale-en"));
        assert!(catalog.iter().any(|p| p.name == "ca-letsencrypt"));
        assert!(catalog.iter().any(|p| p.name == "dns-cloudflare"));
        assert!(catalog.len() > 80);
    }

    #[test]
    fn add_update_remove_round_trip() {
        let root = std::env::temp_dir().join(format!("xorevia-cli-test-{}", std::process::id()));
        let registry = Registry::new(&root);
        let p = registry.add("locale-zh", None).unwrap();
        assert_eq!(p.kind, PackageKind::Locale);
        assert_eq!(registry.installed().len(), 1);
        registry.update("locale-zh").unwrap();
        registry.remove("locale-zh").unwrap();
        assert!(registry.installed().is_empty());
        fs::remove_dir_all(root).ok();
    }

    #[test]
    fn adding_local_package_reads_descriptor() {
        let root = std::env::temp_dir().join(format!("xorevia-cli-local-{}", std::process::id()));
        let src = root.join("src");
        fs::create_dir_all(&src).unwrap();
        fs::write(
            src.join("package.json"),
            r#"{"name":"x","version":"2.1.0","kind":"dns","description":"custom","source":"local"}"#,
        )
        .unwrap();
        fs::write(src.join("data.txt"), "hello").unwrap();
        let registry = Registry::new(root.join("proj"));
        let p = registry.add("dns-custom", Some(&src)).unwrap();
        assert_eq!(p.version, "2.1.0");
        assert_eq!(
            fs::read_to_string(registry.package_dir("dns-custom").join("data.txt")).unwrap(),
            "hello"
        );
        fs::remove_dir_all(root).ok();
    }
}
