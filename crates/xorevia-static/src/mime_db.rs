//! MIME：扩展名到 `Content-Type` 的静态映射表（自研，不依赖 `mime` crate）。
//!
//! **表必须按扩展名字典序排列**：`lookup` 用二分查找（每请求最多 7 次比较，
//! 取代原先 114 次线性扫描 —— 静态资源热点路径上每请求要问三次同一张表）。
//! `tests::table_is_sorted_and_unique` 把这条约束钉在单测里，加条目时不会靠人记住。

/// 单条扩展名映射。
pub struct MimeEntry {
    pub ext: &'static str,
    pub mime: &'static str,
    /// 是否为文本类（需要追加 `charset=utf-8`）。
    pub text: bool,
    /// 是否值得压缩（文本/矢量/结构化数据）。
    pub compressible: bool,
}

/// 前端常见扩展名到 MIME 的映射表（**按 `ext` 字典序**，供二分查找）。
const TABLE: &[MimeEntry] = &[
    MimeEntry {
        ext: "7z",
        mime: "application/x-7z-compressed",
        text: false,
        compressible: false,
    },
    MimeEntry {
        ext: "aac",
        mime: "audio/aac",
        text: false,
        compressible: false,
    },
    MimeEntry {
        ext: "apng",
        mime: "image/apng",
        text: false,
        compressible: false,
    },
    MimeEntry {
        ext: "arrow",
        mime: "application/vnd.apache.arrow.stream",
        text: false,
        compressible: true,
    },
    MimeEntry {
        ext: "asc",
        mime: "text/plain",
        text: true,
        compressible: true,
    },
    MimeEntry {
        ext: "atom",
        mime: "application/atom+xml",
        text: true,
        compressible: true,
    },
    MimeEntry {
        ext: "avif",
        mime: "image/avif",
        text: false,
        compressible: false,
    },
    MimeEntry {
        ext: "bash",
        mime: "application/x-bash",
        text: true,
        compressible: true,
    },
    MimeEntry {
        ext: "bmp",
        mime: "image/bmp",
        text: false,
        compressible: false,
    },
    MimeEntry {
        ext: "br",
        mime: "application/brotli",
        text: false,
        compressible: false,
    },
    MimeEntry {
        ext: "bz2",
        mime: "application/x-bzip2",
        text: false,
        compressible: false,
    },
    MimeEntry {
        ext: "cer",
        mime: "application/x-x509-ca-cert",
        text: false,
        compressible: false,
    },
    MimeEntry {
        ext: "cjs",
        mime: "text/javascript",
        text: true,
        compressible: true,
    },
    MimeEntry {
        ext: "conf",
        mime: "text/plain",
        text: true,
        compressible: true,
    },
    MimeEntry {
        ext: "crt",
        mime: "application/x-x509-ca-cert",
        text: false,
        compressible: false,
    },
    MimeEntry {
        ext: "css",
        mime: "text/css",
        text: true,
        compressible: true,
    },
    MimeEntry {
        ext: "csv",
        mime: "text/csv",
        text: true,
        compressible: true,
    },
    MimeEntry {
        ext: "db",
        mime: "application/vnd.sqlite3",
        text: false,
        compressible: true,
    },
    MimeEntry {
        ext: "deb",
        mime: "application/vnd.debian.binary-package",
        text: false,
        compressible: false,
    },
    MimeEntry {
        ext: "dll",
        mime: "application/vnd.microsoft.portable-executable",
        text: false,
        compressible: false,
    },
    MimeEntry {
        ext: "dmg",
        mime: "application/x-apple-diskimage",
        text: false,
        compressible: false,
    },
    MimeEntry {
        ext: "doc",
        mime: "application/msword",
        text: false,
        compressible: false,
    },
    MimeEntry {
        ext: "docx",
        mime: "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        text: false,
        compressible: false,
    },
    MimeEntry {
        ext: "eot",
        mime: "application/vnd.ms-fontobject",
        text: false,
        compressible: true,
    },
    MimeEntry {
        ext: "exe",
        mime: "application/vnd.microsoft.portable-executable",
        text: false,
        compressible: false,
    },
    MimeEntry {
        ext: "flac",
        mime: "audio/flac",
        text: false,
        compressible: false,
    },
    MimeEntry {
        ext: "gcda",
        mime: "application/octet-stream",
        text: false,
        compressible: false,
    },
    MimeEntry {
        ext: "gif",
        mime: "image/gif",
        text: false,
        compressible: false,
    },
    MimeEntry {
        ext: "glb",
        mime: "model/gltf-binary",
        text: false,
        compressible: true,
    },
    MimeEntry {
        ext: "gltf",
        mime: "model/gltf+json",
        text: true,
        compressible: true,
    },
    MimeEntry {
        ext: "go",
        mime: "text/x-go",
        text: true,
        compressible: true,
    },
    MimeEntry {
        ext: "gz",
        mime: "application/gzip",
        text: false,
        compressible: false,
    },
    MimeEntry {
        ext: "htm",
        mime: "text/html",
        text: true,
        compressible: true,
    },
    MimeEntry {
        ext: "html",
        mime: "text/html",
        text: true,
        compressible: true,
    },
    MimeEntry {
        ext: "ico",
        mime: "image/x-icon",
        text: false,
        compressible: false,
    },
    MimeEntry {
        ext: "ics",
        mime: "text/calendar",
        text: true,
        compressible: true,
    },
    MimeEntry {
        ext: "ifb",
        mime: "text/calendar",
        text: true,
        compressible: true,
    },
    MimeEntry {
        ext: "ini",
        mime: "text/plain",
        text: true,
        compressible: true,
    },
    MimeEntry {
        ext: "jar",
        mime: "application/java-archive",
        text: false,
        compressible: false,
    },
    MimeEntry {
        ext: "java",
        mime: "text/x-java-source",
        text: true,
        compressible: true,
    },
    MimeEntry {
        ext: "jpeg",
        mime: "image/jpeg",
        text: false,
        compressible: false,
    },
    MimeEntry {
        ext: "jpg",
        mime: "image/jpeg",
        text: false,
        compressible: false,
    },
    MimeEntry {
        ext: "js",
        mime: "text/javascript",
        text: true,
        compressible: true,
    },
    MimeEntry {
        ext: "json",
        mime: "application/json",
        text: true,
        compressible: true,
    },
    MimeEntry {
        ext: "jsonld",
        mime: "application/ld+json",
        text: true,
        compressible: true,
    },
    MimeEntry {
        ext: "jsx",
        mime: "text/javascript",
        text: true,
        compressible: true,
    },
    MimeEntry {
        ext: "jxl",
        mime: "image/jxl",
        text: false,
        compressible: false,
    },
    MimeEntry {
        ext: "key",
        mime: "application/octet-stream",
        text: false,
        compressible: false,
    },
    MimeEntry {
        ext: "less",
        mime: "text/x-less",
        text: true,
        compressible: true,
    },
    MimeEntry {
        ext: "log",
        mime: "text/plain",
        text: true,
        compressible: true,
    },
    MimeEntry {
        ext: "m3u8",
        mime: "application/vnd.apple.mpegurl",
        text: true,
        compressible: true,
    },
    MimeEntry {
        ext: "m4a",
        mime: "audio/mp4",
        text: false,
        compressible: false,
    },
    MimeEntry {
        ext: "m4v",
        mime: "video/mp4",
        text: false,
        compressible: false,
    },
    MimeEntry {
        ext: "manifest",
        mime: "text/cache-manifest",
        text: true,
        compressible: true,
    },
    MimeEntry {
        ext: "map",
        mime: "application/json",
        text: true,
        compressible: true,
    },
    MimeEntry {
        ext: "markdown",
        mime: "text/markdown",
        text: true,
        compressible: true,
    },
    MimeEntry {
        ext: "md",
        mime: "text/markdown",
        text: true,
        compressible: true,
    },
    MimeEntry {
        ext: "mjs",
        mime: "text/javascript",
        text: true,
        compressible: true,
    },
    MimeEntry {
        ext: "mkv",
        mime: "video/x-matroska",
        text: false,
        compressible: false,
    },
    MimeEntry {
        ext: "mov",
        mime: "video/quicktime",
        text: false,
        compressible: false,
    },
    MimeEntry {
        ext: "mp3",
        mime: "audio/mpeg",
        text: false,
        compressible: false,
    },
    MimeEntry {
        ext: "mp4",
        mime: "video/mp4",
        text: false,
        compressible: false,
    },
    MimeEntry {
        ext: "oga",
        mime: "audio/ogg",
        text: false,
        compressible: false,
    },
    MimeEntry {
        ext: "ogg",
        mime: "audio/ogg",
        text: false,
        compressible: false,
    },
    MimeEntry {
        ext: "ogv",
        mime: "video/ogg",
        text: false,
        compressible: false,
    },
    MimeEntry {
        ext: "otf",
        mime: "font/otf",
        text: false,
        compressible: true,
    },
    MimeEntry {
        ext: "p12",
        mime: "application/x-pkcs12",
        text: false,
        compressible: false,
    },
    MimeEntry {
        ext: "parquet",
        mime: "application/vnd.apache.parquet",
        text: false,
        compressible: true,
    },
    MimeEntry {
        ext: "pdf",
        mime: "application/pdf",
        text: false,
        compressible: false,
    },
    MimeEntry {
        ext: "pem",
        mime: "application/x-pem-file",
        text: true,
        compressible: true,
    },
    MimeEntry {
        ext: "png",
        mime: "image/png",
        text: false,
        compressible: false,
    },
    MimeEntry {
        ext: "ppt",
        mime: "application/vnd.ms-powerpoint",
        text: false,
        compressible: false,
    },
    MimeEntry {
        ext: "ps",
        mime: "application/postscript",
        text: true,
        compressible: true,
    },
    MimeEntry {
        ext: "py",
        mime: "text/x-python",
        text: true,
        compressible: true,
    },
    MimeEntry {
        ext: "rar",
        mime: "application/vnd.rar",
        text: false,
        compressible: false,
    },
    MimeEntry {
        ext: "rpm",
        mime: "application/x-rpm",
        text: false,
        compressible: false,
    },
    MimeEntry {
        ext: "rs",
        mime: "text/rust",
        text: true,
        compressible: true,
    },
    MimeEntry {
        ext: "rss",
        mime: "application/rss+xml",
        text: true,
        compressible: true,
    },
    MimeEntry {
        ext: "rtf",
        mime: "application/rtf",
        text: true,
        compressible: true,
    },
    MimeEntry {
        ext: "sass",
        mime: "text/x-sass",
        text: true,
        compressible: true,
    },
    MimeEntry {
        ext: "scss",
        mime: "text/x-scss",
        text: true,
        compressible: true,
    },
    MimeEntry {
        ext: "sh",
        mime: "application/x-sh",
        text: true,
        compressible: true,
    },
    MimeEntry {
        ext: "shtml",
        mime: "text/html",
        text: true,
        compressible: true,
    },
    MimeEntry {
        ext: "sql",
        mime: "application/sql",
        text: true,
        compressible: true,
    },
    MimeEntry {
        ext: "sqlite",
        mime: "application/vnd.sqlite3",
        text: false,
        compressible: true,
    },
    MimeEntry {
        ext: "svg",
        mime: "image/svg+xml",
        text: true,
        compressible: true,
    },
    MimeEntry {
        ext: "svgz",
        mime: "image/svg+xml",
        text: false,
        compressible: false,
    },
    MimeEntry {
        ext: "swf",
        mime: "application/x-shockwave-flash",
        text: false,
        compressible: true,
    },
    MimeEntry {
        ext: "tgz",
        mime: "application/gzip",
        text: false,
        compressible: false,
    },
    MimeEntry {
        ext: "tif",
        mime: "image/tiff",
        text: false,
        compressible: false,
    },
    MimeEntry {
        ext: "tiff",
        mime: "image/tiff",
        text: false,
        compressible: false,
    },
    MimeEntry {
        ext: "toml",
        mime: "text/plain",
        text: true,
        compressible: true,
    },
    MimeEntry {
        ext: "ts",
        mime: "text/plain",
        text: true,
        compressible: true,
    },
    MimeEntry {
        ext: "tsv",
        mime: "text/tab-separated-values",
        text: true,
        compressible: true,
    },
    MimeEntry {
        ext: "tsx",
        mime: "text/plain",
        text: true,
        compressible: true,
    },
    MimeEntry {
        ext: "ttf",
        mime: "font/ttf",
        text: false,
        compressible: true,
    },
    MimeEntry {
        ext: "txt",
        mime: "text/plain",
        text: true,
        compressible: true,
    },
    MimeEntry {
        ext: "vrml",
        mime: "model/vrml",
        text: true,
        compressible: true,
    },
    MimeEntry {
        ext: "war",
        mime: "application/java-archive",
        text: false,
        compressible: false,
    },
    MimeEntry {
        ext: "wasm",
        mime: "application/wasm",
        text: false,
        compressible: true,
    },
    MimeEntry {
        ext: "wav",
        mime: "audio/wav",
        text: false,
        compressible: true,
    },
    MimeEntry {
        ext: "webm",
        mime: "video/webm",
        text: false,
        compressible: false,
    },
    MimeEntry {
        ext: "webmanifest",
        mime: "application/manifest+json",
        text: true,
        compressible: true,
    },
    MimeEntry {
        ext: "webp",
        mime: "image/webp",
        text: false,
        compressible: false,
    },
    MimeEntry {
        ext: "woff",
        mime: "font/woff",
        text: false,
        compressible: false,
    },
    MimeEntry {
        ext: "woff2",
        mime: "font/woff2",
        text: false,
        compressible: false,
    },
    MimeEntry {
        ext: "xhtml",
        mime: "application/xhtml+xml",
        text: true,
        compressible: true,
    },
    MimeEntry {
        ext: "xls",
        mime: "application/vnd.ms-excel",
        text: false,
        compressible: false,
    },
    MimeEntry {
        ext: "xlsx",
        mime: "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        text: false,
        compressible: false,
    },
    MimeEntry {
        ext: "xml",
        mime: "application/xml",
        text: true,
        compressible: true,
    },
    MimeEntry {
        ext: "yaml",
        mime: "text/yaml",
        text: true,
        compressible: true,
    },
    MimeEntry {
        ext: "yml",
        mime: "text/yaml",
        text: true,
        compressible: true,
    },
    MimeEntry {
        ext: "zip",
        mime: "application/zip",
        text: false,
        compressible: false,
    },
    MimeEntry {
        ext: "zst",
        mime: "application/zstd",
        text: false,
        compressible: false,
    },
];

/// 默认回退类型（未知扩展名）。
pub const DEFAULT_MIME: &str = "application/octet-stream";

/// 按扩展名查 MIME（表已排序 → 二分）。
///
/// 大小写语义与线性扫描时代一致：表项恒为小写，`"JS"` 查不到（不猜）。
pub fn lookup(ext: &str) -> Option<&'static MimeEntry> {
    TABLE
        .binary_search_by_key(&ext, |e| e.ext)
        .ok()
        .map(|i| &TABLE[i])
}

/// 一次路径解析同时给出 `Content-Type` 与"是否可压缩"。
///
/// 建条目时只调用一次并把结果存进缓存条目：原先每请求要扫三遍表
/// （`is_compressible_ext` × 2 + `content_type_for`），是热点路径上的主要无用开销。
pub struct AssetKind {
    pub content_type: String,
    pub compressible: bool,
}

/// 解析路径扩展名 → （Content-Type，是否可压缩）。
pub fn classify(path: &str, overrides: &[(String, String)]) -> AssetKind {
    let ext = extension_of(path).unwrap_or("");
    if let Some((_, mime)) = overrides.iter().find(|(e, _)| e == ext) {
        return AssetKind {
            content_type: with_charset(mime),
            compressible: lookup(ext).is_some_and(|e| e.compressible),
        };
    }
    match lookup(ext) {
        Some(e) if e.text => AssetKind {
            content_type: append_charset(e.mime),
            compressible: e.compressible,
        },
        Some(e) => AssetKind {
            content_type: e.mime.to_string(),
            compressible: e.compressible,
        },
        None => AssetKind {
            content_type: DEFAULT_MIME.to_string(),
            compressible: false,
        },
    }
}

/// 拼接 `Content-Type`：文本类附加 charset。
pub fn wants_charset(mime: &str) -> bool {
    // 覆盖表在每次建静态条目时调用；只做 ASCII 大小写不敏感扫描，
    // 不再为了几个前后缀/子串条件分配并小写化整个 MIME。
    starts_with_ignore_ascii_case(mime, "text/")
        || contains_ignore_ascii_case(mime, "json")
        || contains_ignore_ascii_case(mime, "xml")
        || contains_ignore_ascii_case(mime, "javascript")
        || contains_ignore_ascii_case(mime, "ecmascript")
        || contains_ignore_ascii_case(mime, "yaml")
        || contains_ignore_ascii_case(mime, "csv")
        || starts_with_ignore_ascii_case(mime, "application/xhtml")
}

fn starts_with_ignore_ascii_case(haystack: &str, needle: &str) -> bool {
    haystack
        .as_bytes()
        .get(..needle.len())
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(needle.as_bytes()))
}

fn contains_ignore_ascii_case(haystack: &str, needle: &str) -> bool {
    haystack
        .as_bytes()
        .windows(needle.len())
        .any(|w| w.eq_ignore_ascii_case(needle.as_bytes()))
}

/// 按最终长度一次分配，避免 `format!` 的通用参数处理。
fn append_charset(mime: &str) -> String {
    const SUFFIX: &str = "; charset=utf-8";
    let mut out = String::with_capacity(mime.len() + SUFFIX.len());
    out.push_str(mime);
    out.push_str(SUFFIX);
    out
}

/// 由 MIME 生成已带 charset 的值（覆盖表用）。
fn with_charset(mime: &str) -> String {
    if wants_charset(mime) {
        append_charset(mime)
    } else {
        mime.to_string()
    }
}

pub fn content_type_for(path: &str, overrides: &[(String, String)]) -> String {
    classify(path, overrides).content_type
}

/// 该路径的扩展名是否可压缩。
///
/// 与 [`classify`] 同源（同一张表的同一个 `compressible` 位），但不开消构建
/// `Content-Type` 字符串：建条目走 `classify`，协商护栏走这里。
pub fn is_compressible_ext(path: &str) -> bool {
    extension_of(path)
        .and_then(lookup)
        .is_some_and(|e| e.compressible)
}

/// 取最后一个点号之后的扩展名（不含点）。
pub fn extension_of(path: &str) -> Option<&str> {
    let file = path.rsplit('/').next()?;
    let dot = file.rfind('.')?;
    if dot + 1 >= file.len() {
        return None;
    }
    Some(&file[dot + 1..])
}

/// 是否为带内容哈希的文件名（`app.3f2a9c.js` / `index-a1b2c3d4.css`）。
/// 用于 `immutable` 缓存策略判定。
///
/// 实现刻意不分配：原版本为 Vite 风格判定额外建了一个 `Vec<&str>`。
pub fn looks_hashed(path: &str) -> bool {
    let Some(file) = path.rsplit('/').next() else {
        return false;
    };
    let stem_end = file.rfind('.').unwrap_or(file.len());
    // 任一分段（`-`、`_`、`.`）是长度 >= 6 的十六进制串即视为哈希
    for part in file[..stem_end].split(['-', '_', '.']) {
        if part.len() >= 6 && part.bytes().all(|b| b.is_ascii_hexdigit()) {
            return true;
        }
    }
    // Vite 风格：name.hash.ext —— 倒数第二段是哈希（不建 Vec，直接反向找两段点号）
    let Some(last_dot) = file.rfind('.') else {
        return false;
    };
    let Some(prev_dot) = file[..last_dot].rfind('.') else {
        return false;
    };
    let hash = &file[prev_dot + 1..last_dot];
    hash.len() >= 6 && hash.bytes().all(|b| b.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 二分查找的前提：表按 `ext` 升序且无重复。破坏即查不到/查错。
    #[test]
    fn table_is_sorted_and_unique() {
        let mut prev: Option<&str> = None;
        for e in TABLE {
            if let Some(p) = prev {
                assert!(p < e.ext, "TABLE 必须按扩展名升序：{p} 在 {} 之前", e.ext);
                assert_ne!(p, e.ext, "扩展名重复会让二分结果不确定: {p}");
            }
            prev = Some(e.ext);
        }
    }

    /// 二分后的查找语义必须与线性扫描逐项一致（含未命中与大小写）。
    #[test]
    fn binary_lookup_matches_linear_scan() {
        for e in TABLE {
            let hit = lookup(e.ext).expect("表内每个扩展名都必须查到");
            assert_eq!(hit.ext, e.ext);
            assert_eq!(hit.mime, e.mime);
            assert_eq!(hit.text, e.text);
            assert_eq!(hit.compressible, e.compressible);
        }
        for ext in ["nope", "", "JS", "HTML", "htmlx", "htm2", "zz"] {
            let linear = TABLE.iter().find(|x| x.ext == ext).map(|x| x.ext);
            assert_eq!(
                lookup(ext).map(|x| x.ext),
                linear,
                "二分与线性必须在 {ext:?} 上一致"
            );
        }
    }

    #[test]
    fn frontend_assets_resolve() {
        for (path, want) in [
            ("index.html", "text/html"),
            ("assets/app.a1b2c3.js", "text/javascript"),
            ("assets/app.mjs", "text/javascript"),
            ("assets/style.css", "text/css"),
            ("assets/pkg.wasm", "application/wasm"),
            ("img/logo.svg", "image/svg+xml"),
            ("img/photo.webp", "image/webp"),
            ("fonts/x.woff2", "font/woff2"),
            ("site.webmanifest", "application/manifest+json"),
            ("data/chunk-map", ""),
        ] {
            let ct = content_type_for(path, &[]);
            if want.is_empty() {
                assert!(ct == "application/octet-stream", "{path} -> {ct}");
            } else {
                assert!(ct.starts_with(want), "{path} -> {ct}");
            }
        }
    }

    #[test]
    fn charset_only_for_text() {
        assert!(content_type_for("a.html", &[]).contains("charset=utf-8"));
        assert!(!content_type_for("a.png", &[]).contains("charset"));
        assert!(content_type_for("a.json", &[]).contains("charset=utf-8"));
    }

    #[test]
    fn unknown_and_edge_extensions() {
        assert_eq!(content_type_for("noext", &[]), "application/octet-stream");
        assert_eq!(content_type_for("a.", &[]), "application/octet-stream");
        assert_eq!(content_type_for("archive.tar.gz", &[]), "application/gzip");
        assert_eq!(
            content_type_for("dir/a.css", &[]),
            "text/css; charset=utf-8"
        );
    }

    #[test]
    fn charset_detection_matches_legacy_ascii_lowercase() {
        fn legacy(mime: &str) -> bool {
            let m = mime.to_ascii_lowercase();
            m.starts_with("text/")
                || m.contains("json")
                || m.contains("xml")
                || m.contains("javascript")
                || m.contains("ecmascript")
                || m.contains("yaml")
                || m.contains("csv")
                || m.starts_with("application/xhtml")
        }

        let inputs = [
            "text/plain",
            "TEXT/HTML",
            "application/json",
            "application/ld+json",
            "application/xml",
            "text/javascript",
            "application/ecmascript",
            "application/yaml",
            "text/csv",
            "application/xhtml+xml",
            "application/octet-stream",
            "image/svg+xml",
            "application/manifest+json",
            "application/vnd.api+json; charset=utf-8",
            "text/中文",
        ];
        for mime in inputs {
            assert_eq!(wants_charset(mime), legacy(mime), "{mime}");
        }
        // 表内全部 MIME 也必须与旧实现逐项一致。
        for entry in TABLE {
            assert_eq!(
                wants_charset(entry.mime),
                legacy(entry.mime),
                "{}",
                entry.ext
            );
        }
    }

    #[test]
    fn overrides_take_effect() {
        let ov = vec![("js".to_string(), "application/javascript".to_string())];
        assert_eq!(
            content_type_for("app.js", &ov),
            "application/javascript; charset=utf-8"
        );
        let ov2 = vec![("wasm".to_string(), "application/wasm".to_string())];
        assert_eq!(content_type_for("m.wasm", &ov2), "application/wasm");
        // 覆盖只改类型，不改"是否可压缩"（否则协商会与建条目分叉）
        assert!(classify("m.wasm", &ov2).compressible);
    }

    #[test]
    fn compressible_flags() {
        assert!(is_compressible_ext("a.html"));
        assert!(is_compressible_ext("a.js"));
        assert!(is_compressible_ext("a.svg"));
        assert!(is_compressible_ext("a.wasm"));
        assert!(!is_compressible_ext("a.png"));
        assert!(!is_compressible_ext("a.woff2"));
        assert!(!is_compressible_ext("a.jpg"));
        // classify 与 is_compressible_ext 必须同源同结论
        assert!(!classify("a.png", &[]).compressible);
        assert!(classify("a.js", &[]).compressible);
    }

    #[test]
    fn hashed_asset_detection() {
        assert!(looks_hashed("assets/app.3f2a9c.js"));
        assert!(looks_hashed("assets/index-a1b2c3d4.css"));
        assert!(!looks_hashed("assets/app.js"));
        assert!(!looks_hashed("index.html"));
        // 无扩展名 / 只有一段点号（`app.abc123`）不得误判：Vite 风格规则要求
        // 至少三段（name.hash.ext），与原先 `segs.len() >= 3` 的结论一致。
        assert!(!looks_hashed("assets/app"));
        assert!(!looks_hashed("a.js"));
        assert!(!looks_hashed("app.abc123"));
        assert!(looks_hashed("app.abc123.js"));
        // 第一段就带哈希时（`a.3f2a9c.js`）同样命中：判定看分段，不看段数
        assert!(looks_hashed("a.3f2a9c.js"));
        assert!(looks_hashed("assets/vue-router.9f8e7d.js"));
    }

    #[test]
    fn table_entries_are_well_formed() {
        for e in TABLE {
            assert!(!e.ext.is_empty(), "扩展名不能为空");
            assert!(!e.ext.contains('.'), "扩展名不应含点号: {}", e.ext);
            assert!(!e.mime.is_empty());
            assert!(e.mime.contains('/'), "{}", e.mime);
        }
    }

    #[test]
    fn extension_of_picks_last_dot() {
        assert_eq!(extension_of("a/b.min.js"), Some("js"));
        assert_eq!(extension_of("a/b"), None);
        assert_eq!(extension_of("a/.gitignore"), Some("gitignore"));
    }
}
