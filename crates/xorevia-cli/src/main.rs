//! xorevia-cli：统一包管理入口。
//!
//! 用法：
//! ```text
//! xorevia-cli list                       # 已安装包
//! xorevia-cli catalog                    # 可安装的内置包
//! xorevia-cli add <name> [--path <dir>]  # 安装（本地包用 --path）
//! xorevia-cli update <name>              # 重新读取本地包描述并更新
//! xorevia-cli remove <name>              # 删除
//! ```

use std::path::{Path, PathBuf};

use xorevia_cli::{CliError, Registry};

fn main() {
    if let Err(err) = run() {
        eprintln!("error: {err}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), CliError> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let command = args.first().map(String::as_str).unwrap_or("help");
    let root = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let registry = Registry::new(root);

    match command {
        "list" => {
            let packages = registry.installed();
            if packages.is_empty() {
                println!("no packages installed");
            }
            for p in packages {
                println!("{} {} {} {}", p.name, p.version, p.kind.label(), p.description);
            }
        }
        "catalog" => {
            for p in Registry::catalog() {
                println!("{} {} {} {}", p.name, p.version, p.kind.label(), p.description);
            }
        }
        "add" => {
            let name = args.get(1).ok_or_else(|| CliError::Io("add needs a package name".into()))?;
            let path = args
                .iter()
                .position(|a| a == "--path")
                .and_then(|i| args.get(i + 1))
                .map(Path::new);
            let p = registry.add(name, path)?;
            println!("added {} {}", p.name, p.version);
        }
        "update" => {
            let name = args.get(1).ok_or_else(|| CliError::Io("update needs a package name".into()))?;
            let p = registry.update(name)?;
            println!("updated {} {}", p.name, p.version);
        }
        "remove" => {
            let name = args.get(1).ok_or_else(|| CliError::Io("remove needs a package name".into()))?;
            registry.remove(name)?;
            println!("removed {name}");
        }
        "help" | "--help" | "-h" => {
            println!("xorevia-cli <list|catalog|add|update|remove> [package] [--path <dir>]");
        }
        other => return Err(CliError::Io(format!("unknown command: {other}"))),
    }
    Ok(())
}
