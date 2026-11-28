//! 编译期嵌入的静态资源表（`ServeDir::embedded_dir` 的内存后端）。
//!
//! 与磁盘后端共用同一套响应构造、缓存、协商与 Range 语义；差别只在**字节来源**：
//! 磁盘后端从 `std::fs` 读，本后端从编译期烘进二进制的 `&'static [u8]` 读。因此
//! 一条内嵌二进制可以在**没有任何外部 `web/` 目录**的机器上提供完整前端。
//!
//! 资源表由宿主（或 build.rs）构造。表内的路径必须以 `/` 开头、相对挂载根，
//! 例如 `/index.html`、`/_next/static/chunks/app.js`。构建期已完成路径规范化，
//! 运行期仍按路径段复查（`safe_path_segment` / 禁用名），不放宽任何安全口径。

use std::time::{Duration, UNIX_EPOCH};

use bytes::Bytes;

use crate::cache::Fingerprint;

/// 一个编译期嵌入的资源。
#[derive(Clone, Debug)]
pub struct EmbeddedAsset {
    /// URL 路径（以 `/` 开头，相对挂载根）。
    pub path: String,
    /// 资源字节。`Bytes::from_static` 只包一层引用计数，不做 memcpy。
    pub bytes: Bytes,
    /// 构建期文件修改时间（UNIX 秒）。为校验器提供稳定指纹——嵌入后不可变。
    pub modified_secs: u64,
}

impl EmbeddedAsset {
    /// 用编译期字节构造一个资源。
    pub fn new(path: impl Into<String>, bytes: &'static [u8], modified_secs: u64) -> EmbeddedAsset {
        EmbeddedAsset {
            path: path.into(),
            bytes: Bytes::from_static(bytes),
            modified_secs,
        }
    }

    /// 指纹（size + 构建期 mtime），与磁盘资源 `Fingerprint::from_metadata` 同源。
    pub fn fingerprint(&self) -> Fingerprint {
        Fingerprint::of(
            self.bytes.len() as u64,
            Some(UNIX_EPOCH + Duration::from_secs(self.modified_secs)),
        )
    }
}

/// 编译期嵌入的静态资源集合。
///
/// `Clone` 只增加 `Arc` 引用计数（资源表本身共享）；`ServeDir` 借它把整棵前端
/// 产物挂到 URL 前缀，行为与 `dir()` 挂载的磁盘目录一一对应。
#[derive(Clone, Debug, Default)]
pub struct EmbeddedFs {
    assets: Vec<EmbeddedAsset>,
}

impl EmbeddedFs {
    /// 从已构造的资源列表建表。
    pub fn new(assets: Vec<EmbeddedAsset>) -> EmbeddedFs {
        EmbeddedFs { assets }
    }

    /// 从 build.rs 生成的静态表构造（零拷贝：每条只包一层 `Bytes::from_static`）。
    pub fn from_static(entries: &'static [(&'static str, &'static [u8], u64)]) -> EmbeddedFs {
        EmbeddedFs {
            assets: entries
                .iter()
                .map(|(path, bytes, modified)| EmbeddedAsset::new(*path, bytes, *modified))
                .collect(),
        }
    }

    /// 精确查一个资源（路径含前导 `/`）。
    pub fn get(&self, path: &str) -> Option<&EmbeddedAsset> {
        self.assets.iter().find(|a| a.path == path)
    }

    /// 目录是否存在：有任意资源落在 `dir/` 之下即可。
    /// 资源路径恒带前导 `/`，因此目录前缀也必须带，否则 `assets` 永远查不到
    /// `/assets/app.js`（目录请求就不会补尾斜杠）。
    pub fn has_dir(&self, dir: &str) -> bool {
        let prefix = if dir.is_empty() {
            "/".to_string()
        } else {
            format!("/{dir}/")
        };
        self.assets.iter().any(|a| a.path.starts_with(&prefix))
    }

    /// 目录的直接子项：`(名称, 是否目录)`。供目录列表使用（若有）。
    pub fn children(&self, dir: &str) -> Vec<(String, bool)> {
        let prefix = if dir.is_empty() {
            "/".to_string()
        } else {
            format!("/{dir}/")
        };
        let mut out = Vec::new();
        for asset in &self.assets {
            let Some(rest) = asset.path.strip_prefix(&prefix) else {
                continue;
            };
            let Some((name, tail)) = rest.split_once('/') else {
                if !rest.is_empty() && !out.iter().any(|(n, _): &(String, bool)| n == rest) {
                    out.push((rest.to_string(), false));
                }
                continue;
            };
            if !name.is_empty() && !out.iter().any(|(n, _): &(String, bool)| n == name) {
                out.push((name.to_string(), true));
            }
            let _ = tail;
        }
        out
    }

    /// 资源条数（诊断用）。
    pub fn len(&self) -> usize {
        self.assets.len()
    }

    /// 表是否为空。
    pub fn is_empty(&self) -> bool {
        self.assets.is_empty()
    }
}
