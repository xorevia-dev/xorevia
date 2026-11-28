//! 内嵌版前端产物嵌入器（零第三方依赖）。
//!
//! 只在 `embed-frontend` feature 打开时，把 `frontend/web/` 的全部文件编译进
//! 二进制：为每个文件生成一条 `include_bytes!` 静态表项。feature 关闭时生成空表，
//! 裁剪构建不会把前端字节带进产物。
//!
//! 目录默认取 `../../frontend/web`（前端产物是共用代码，只在 core 保留一份），
//! 可用 `XOREVIA_EMBED_WEB_DIR` 覆盖，便于宿主把别的框架产物编进来。
//! 符号链接不跟随，避免把仓库外的文件悄悄打进包里。

use std::path::{Path, PathBuf};

fn main() {
    println!("cargo:rerun-if-env-changed=XOREVIA_EMBED_WEB_DIR");

    let enabled = std::env::var_os("CARGO_FEATURE_EMBED_FRONTEND").is_some();
    let out = PathBuf::from(std::env::var_os("OUT_DIR").expect("OUT_DIR 由 cargo 提供"))
        .join("embedded_frontend.rs");

    if !enabled {
        std::fs::write(
            &out,
            "/// feature 关闭时的空表（前端字节不进二进制）。\npub static XOREVIA_FRONTEND_ASSETS: &[(&str, &[u8], u64)] = &[];\n",
        )
        .expect("写入空嵌入表失败");
        return;
    }

    let manifest =
        PathBuf::from(std::env::var_os("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let web = std::env::var_os("XOREVIA_EMBED_WEB_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| manifest.join("../../frontend/web"));

    let mut files = Vec::new();
    collect(&web, &web, &mut files);
    files.sort_by(|a, b| a.0.cmp(&b.0));
    for (_, path) in &files {
        println!("cargo:rerun-if-changed={}", path.display());
    }
    // 目录本身也监听：新增文件必须触发重编
    println!("cargo:rerun-if-changed={}", web.display());

    let mut src = String::from(
        "/// 构建期生成的前端产物表：`(URL 路径, 字节, 构建期 mtime)`。\n\
         /// 由 app-lyra/build.rs 生成，手动编辑无效。\n\
         pub static XOREVIA_FRONTEND_ASSETS: &[(&str, &[u8], u64)] = &[\n",
    );
    for (url, path) in &files {
        let modified = std::fs::metadata(path)
            .ok()
            .and_then(|m| m.modified().ok())
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or(0);
        // 正斜杠在 Windows 同样可用；{:?} 负责转义引号等特殊字符。
        let literal = format!("{:?}", path.to_string_lossy().replace('\\', "/"));
        src.push_str(&format!(
            "    ({:?}, include_bytes!({}), {}),\n",
            url, literal, modified
        ));
    }
    src.push_str("];\n");
    std::fs::write(&out, src).expect("写入嵌入表失败");
}

/// 递归收集 `dir` 下的普通文件，生成以 `/` 开头的 URL 路径。
fn collect(base: &Path, dir: &Path, out: &mut Vec<(String, PathBuf)>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(kind) = entry.file_type() else {
            continue;
        };
        if kind.is_dir() {
            collect(base, &path, out);
        } else if kind.is_file() {
            let rel = path.strip_prefix(base).unwrap_or(&path);
            let url = format!("/{}", rel.to_string_lossy().replace('\\', "/"));
            out.push((url, path));
        }
    }
}
