//! # xorevia-dav —— 受限文件系统 DAV
//!
//! 支持 `OPTIONS` / `PUT` / `DELETE` / `MKCOL` / `COPY` / `MOVE` / `PROPFIND`。
//! 所有路径先按前缀剥离，再按路径段校验并 canonicalize；符号链接、`..`、NUL
//! 和跨根目录目标一律拒绝。非 DAV 方法继续进入内链。
//!
//! 明确不做：锁（LOCK/UNLOCK）、版本控制、递归目录 COPY、Range、属性自定义。

use std::fmt;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use bytes::Bytes;
use xorevia_core::context::BoxFuture;
use xorevia_core::http::headers::KnownHeader;
use xorevia_core::http::{Body, Request, Response, StatusCode, Uri};
use xorevia_middleware::{Middleware, Next};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DavError(pub String);

impl fmt::Display for DavError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DAV 配置错误: {}", self.0)
    }
}

impl std::error::Error for DavError {}

#[derive(Clone)]
pub struct Dav {
    root: Arc<PathBuf>,
    prefix: String,
    max_put: usize,
    seq: Arc<AtomicU64>,
}

impl fmt::Debug for Dav {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Dav")
            .field("root", &self.root)
            .field("prefix", &self.prefix)
            .field("max_put", &self.max_put)
            .finish()
    }
}

impl Dav {
    pub fn new(root: impl AsRef<Path>, prefix: &str) -> Result<Dav, DavError> {
        if !prefix.starts_with('/')
            || prefix.contains('?')
            || prefix.contains('#')
            || prefix.contains('\0')
            || prefix.contains('\\')
            || prefix.contains(':')
            || prefix
                .split('/')
                .any(|segment| segment == "." || segment == "..")
        {
            return Err(DavError(format!("非法 DAV 前缀 {prefix:?}")));
        }
        let root = std::fs::canonicalize(root.as_ref())
            .map_err(|e| DavError(format!("DAV 根目录不可用: {e}")))?;
        Ok(Dav {
            root: Arc::new(root),
            prefix: prefix.trim_end_matches('/').to_string(),
            max_put: 2 * 1024 * 1024,
            seq: Arc::new(AtomicU64::new(0)),
        })
    }

    pub fn max_put(mut self, bytes: usize) -> Dav {
        self.max_put = bytes.max(1);
        self
    }

    pub fn layer<S: Clone + Send + Sync + 'static>(self) -> Arc<dyn Middleware<S>> {
        Arc::new(self)
    }

    fn path(&self, decoded: &str, allow_missing: bool) -> Result<PathBuf, StatusCode> {
        let rest = decoded
            .strip_prefix(&self.prefix)
            .ok_or(StatusCode::NOT_FOUND)?;
        if !rest.is_empty() && !rest.starts_with('/') {
            return Err(StatusCode::NOT_FOUND);
        }
        // 段校验统一走内核的 safe_path_segment：这里原先只列了 . / .. / ':'，
        // 没拦 Windows 设备名（CON / NUL / COM1 / CON.txt…），而 PUT/MKCOL/
        // COPY/MOVE 随后直接把拼好的路径交给 std::fs::write —— 在 Windows 上
        // 打开的是控制台/串口/空设备，而不是 root 内的普通文件。
        if rest.contains('\0')
            || rest.contains('\\')
            || rest
                .split('/')
                .filter(|s| !s.is_empty())
                .any(|s| !xorevia_core::util::str::safe_path_segment(s))
        {
            return Err(StatusCode::FORBIDDEN);
        }
        let rel = rest.trim_start_matches('/');
        let mut target = self.root.as_ref().clone();
        let segments: Vec<_> = rel.split('/').filter(|s| !s.is_empty()).collect();
        for (index, segment) in segments.iter().enumerate() {
            target.push(segment);
            match std::fs::symlink_metadata(&target) {
                Ok(meta) if meta.file_type().is_symlink() => {
                    return Err(StatusCode::FORBIDDEN);
                }
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    if allow_missing && index + 1 == segments.len() {
                        break;
                    }
                    return Err(if allow_missing {
                        StatusCode::CONFLICT
                    } else {
                        StatusCode::NOT_FOUND
                    });
                }
                Err(_) => return Err(StatusCode::FORBIDDEN),
            }
        }
        let parent = if target == *self.root {
            self.root.as_path()
        } else {
            target.parent().ok_or(StatusCode::FORBIDDEN)?
        };
        let real_parent = std::fs::canonicalize(parent).map_err(|_| StatusCode::CONFLICT)?;
        if !real_parent.starts_with(self.root.as_ref()) {
            return Err(StatusCode::FORBIDDEN);
        }
        // 已存在的目标再 canonicalize 一次：后续写/删/复制都从这份规范路径出发，
        // 避免把“检查时根内、使用时已被替换”的词法路径带进文件系统调用。
        match std::fs::symlink_metadata(&target) {
            Ok(_) => {
                let real = std::fs::canonicalize(&target).map_err(|_| StatusCode::NOT_FOUND)?;
                if !real.starts_with(self.root.as_ref()) {
                    return Err(StatusCode::FORBIDDEN);
                }
                Ok(real)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(target),
            Err(_) => Err(StatusCode::FORBIDDEN),
        }
    }

    fn unique_sibling(&self, target: &Path, tag: &str) -> PathBuf {
        let id = self.seq.fetch_add(1, Ordering::Relaxed);
        target.with_file_name(format!(".xorevia-dav-{tag}-{}-{id}", std::process::id()))
    }

    fn install_copy(&self, src: &Path, dest: &Path) -> std::io::Result<()> {
        let temp = self.unique_sibling(dest, "copy");
        let mut source = open_source(src, &self.root)?;
        let mut output = open_new_temp(&temp, &self.root)?;
        std::io::copy(&mut source, &mut output)?;
        output.flush()?;
        drop(output);
        // 临时文件写完后再复核一次，确认父目录没有被替换到根外。
        let checked = open_source(&temp, &self.root)?;
        drop(checked);
        if let Err(e) = self.replace_path(dest, &temp) {
            let _ = std::fs::remove_file(&temp);
            return Err(e);
        }
        Ok(())
    }

    fn install_move(&self, src: &Path, dest: &Path) -> std::io::Result<()> {
        self.replace_path(dest, src)
    }

    fn replace_path(&self, dest: &Path, replacement: &Path) -> std::io::Result<()> {
        ensure_parent(dest, &self.root)?;
        ensure_parent(replacement, &self.root)?;
        let checked = open_source(replacement, &self.root)?;
        drop(checked);
        let existed = match std::fs::symlink_metadata(dest) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_file() {
                    return Err(invalid_data("DAV 目标不是可替换的普通文件"));
                }
                let current = open_source(dest, &self.root)?;
                drop(current);
                true
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
            Err(e) => return Err(e),
        };
        if !existed {
            std::fs::rename(replacement, dest)?;
        } else {
            let backup = self.unique_sibling(dest, "backup");
            std::fs::rename(dest, &backup)?;
            if let Err(e) = std::fs::rename(replacement, dest) {
                let _ = std::fs::rename(&backup, dest);
                return Err(e);
            }
            let _ = std::fs::remove_file(backup);
        }
        let installed = open_source(dest, &self.root)?;
        drop(installed);
        Ok(())
    }

    fn handle_dav(&self, req: &Request) -> Option<Response> {
        let path = req.uri().decoded_path();
        if !(path == self.prefix
            || path
                .strip_prefix(&self.prefix)
                .is_some_and(|rest| rest.starts_with('/')))
        {
            return None;
        }
        let method = req.method().as_str();
        if !matches!(
            method,
            "OPTIONS" | "PUT" | "DELETE" | "MKCOL" | "COPY" | "MOVE" | "PROPFIND"
        ) {
            return None;
        }
        Some(match method {
            "OPTIONS" => dav_options(),
            "PUT" => self.put(req, &path),
            "DELETE" => self.delete(&path),
            "MKCOL" => self.mkcol(req, &path),
            "COPY" => self.copy_move(req, &path, false),
            "MOVE" => self.copy_move(req, &path, true),
            "PROPFIND" => self.propfind(req, &path),
            _ => unreachable!(),
        })
    }

    fn put(&self, req: &Request, path: &str) -> Response {
        let target = match self.path(path, true) {
            Ok(target) => target,
            Err(code) => return status(code),
        };
        if target == *self.root {
            return status(StatusCode::CONFLICT);
        }
        let body = match req.body() {
            Body::Empty => &[][..],
            Body::Fixed(bytes) => bytes.as_ref(),
            _ => return status(StatusCode::NOT_IMPLEMENTED),
        };
        if body.len() > self.max_put {
            return status(StatusCode::PAYLOAD_TOO_LARGE);
        }
        let existed = std::fs::symlink_metadata(&target).is_ok();
        let mut file = match open_put_target(&target, &self.root) {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return status(StatusCode::CONFLICT);
            }
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                return status(StatusCode::FORBIDDEN);
            }
            Err(_) => return status(StatusCode::INTERNAL_SERVER_ERROR),
        };
        if file.set_len(0).and_then(|_| file.write_all(body)).is_err() {
            return status(StatusCode::INTERNAL_SERVER_ERROR);
        }
        if open_source(&target, &self.root).is_err() {
            return status(StatusCode::FORBIDDEN);
        }
        status(if existed {
            StatusCode::NO_CONTENT
        } else {
            StatusCode::CREATED
        })
    }

    fn delete(&self, path: &str) -> Response {
        let target = match self.path(path, false) {
            Ok(target) => target,
            Err(code) => return status(code),
        };
        if target == *self.root {
            return status(StatusCode::FORBIDDEN);
        }
        let opened = match open_any(&target, &self.root) {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return status(StatusCode::NOT_FOUND);
            }
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                return status(StatusCode::FORBIDDEN);
            }
            Err(_) => return status(StatusCode::INTERNAL_SERVER_ERROR),
        };
        let meta = match opened.metadata() {
            Ok(meta) => meta,
            Err(_) => return status(StatusCode::NOT_FOUND),
        };
        let result = if meta.is_file() {
            std::fs::remove_file(&target)
        } else if meta.is_dir() {
            if std::fs::read_dir(&target).is_ok_and(|mut d| d.next().is_some()) {
                return status(StatusCode::CONFLICT);
            }
            std::fs::remove_dir(&target)
        } else {
            return status(StatusCode::CONFLICT);
        };
        status(if result.is_ok() {
            StatusCode::NO_CONTENT
        } else {
            StatusCode::INTERNAL_SERVER_ERROR
        })
    }

    fn mkcol(&self, req: &Request, path: &str) -> Response {
        if req.body().as_bytes().is_none_or(|body| !body.is_empty()) {
            return status(StatusCode::UNSUPPORTED_MEDIA_TYPE);
        }
        let target = match self.path(path, true) {
            Ok(target) => target,
            Err(code) => return status(code),
        };
        if target == *self.root || std::fs::symlink_metadata(&target).is_ok() {
            return status(StatusCode::METHOD_NOT_ALLOWED);
        }
        if ensure_parent(&target, &self.root).is_err() {
            return status(StatusCode::CONFLICT);
        }
        if std::fs::create_dir(&target).is_err() {
            return status(StatusCode::CONFLICT);
        }
        if open_directory(&target, &self.root).is_err() {
            return status(StatusCode::FORBIDDEN);
        }
        status(StatusCode::CREATED)
    }

    fn copy_move(&self, req: &Request, source: &str, move_it: bool) -> Response {
        let src = match self.path(source, false) {
            Ok(src) => src,
            Err(code) => return status(code),
        };
        let Some(dest_raw) = req.headers().get("destination") else {
            return status(StatusCode::BAD_REQUEST);
        };
        let Ok(dest_raw) = std::str::from_utf8(dest_raw) else {
            return status(StatusCode::BAD_REQUEST);
        };
        let dest_path = Uri::parse(Bytes::copy_from_slice(dest_raw.as_bytes()))
            .map(|u| u.decoded_path().into_owned())
            .unwrap_or_else(|| dest_raw.to_string());
        let dest = match self.path(&dest_path, true) {
            Ok(dest) => dest,
            Err(code) => return status(code),
        };
        if dest == *self.root || dest == src {
            return status(StatusCode::CONFLICT);
        }
        let source = match open_source(&src, &self.root) {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return status(StatusCode::NOT_FOUND);
            }
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                return status(StatusCode::FORBIDDEN);
            }
            Err(_) => return status(StatusCode::CONFLICT),
        };
        let meta = match source.metadata() {
            Ok(m) => m,
            Err(_) => return status(StatusCode::NOT_FOUND),
        };
        drop(source);
        if meta.is_dir() {
            return status(StatusCode::NOT_IMPLEMENTED);
        }
        let dest_exists = std::fs::symlink_metadata(&dest).is_ok();
        if dest_exists {
            if std::fs::metadata(&dest).is_ok_and(|m| m.is_dir()) {
                return status(StatusCode::CONFLICT);
            }
            if req
                .headers()
                .get("overwrite")
                .and_then(|v| std::str::from_utf8(v).ok())
                .is_some_and(|v| v.eq_ignore_ascii_case("F"))
            {
                return status(StatusCode::PRECONDITION_FAILED);
            }
        }
        let result = if move_it {
            self.install_move(&src, &dest)
        } else {
            self.install_copy(&src, &dest)
        };
        status(if result.is_ok() {
            StatusCode::NO_CONTENT
        } else {
            StatusCode::CONFLICT
        })
    }

    fn propfind(&self, req: &Request, path: &str) -> Response {
        let target = match self.path(path, false) {
            Ok(target) => target,
            Err(code) => return status(code),
        };
        let depth = req
            .headers()
            .get("depth")
            .and_then(|v| std::str::from_utf8(v).ok())
            .unwrap_or("0");
        if !matches!(depth, "0" | "1") {
            return status(StatusCode::FORBIDDEN);
        }
        let target_file = match open_any(&target, &self.root) {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return status(StatusCode::NOT_FOUND);
            }
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                return status(StatusCode::FORBIDDEN);
            }
            Err(_) => return status(StatusCode::INTERNAL_SERVER_ERROR),
        };
        let target_is_dir = target_file.metadata().is_ok_and(|m| m.is_dir());
        let mut xml =
            String::from(r#"<?xml version="1.0" encoding="utf-8"?><D:multistatus xmlns:D="DAV:">"#);
        prop_entry(&mut xml, &target, &self.root, &self.prefix);
        if depth == "1"
            && target_is_dir
            && let Ok(entries) = std::fs::read_dir(&target)
        {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.starts_with(self.root.as_ref())
                    && !entry.file_type().is_ok_and(|t| t.is_symlink())
                {
                    prop_entry(&mut xml, &p, &self.root, &self.prefix);
                }
            }
        }
        xml.push_str("</D:multistatus>");
        let mut resp = Response::builder()
            .status(StatusCode::from_u16(207))
            .finish();
        resp.headers_mut()
            .insert(KnownHeader::ContentType, "application/xml; charset=utf-8");
        *resp.body_mut() = Body::fixed(xml);
        resp
    }
}

fn prop_entry(xml: &mut String, path: &Path, root: &Path, prefix: &str) {
    let Ok(file) = open_any(path, root) else {
        return;
    };
    let Ok(meta) = file.metadata() else {
        return;
    };
    let is_dir = meta.is_dir();
    let rel = path.strip_prefix(root).unwrap_or(path);
    let href = if rel.as_os_str().is_empty() {
        format!("{prefix}/")
    } else {
        format!("{prefix}/{}", rel.to_string_lossy().replace('\\', "/"))
    };
    let href = xml_escape(&href);
    xml.push_str("<D:response><D:href>");
    xml.push_str(&href);
    xml.push_str("</D:href><D:propstat><D:prop><D:resourcetype>");
    if is_dir {
        xml.push_str("<D:collection/>");
    }
    xml.push_str(
        "</D:resourcetype></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>",
    );
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

fn dav_options() -> Response {
    let mut resp = Response::builder().status(StatusCode::NO_CONTENT).finish();
    resp.headers_mut().insert("dav", "1");
    resp.headers_mut()
        .insert("allow", "OPTIONS, PUT, DELETE, MKCOL, COPY, MOVE, PROPFIND");
    resp
}

fn status(code: StatusCode) -> Response {
    Response::builder().status(code).finish()
}

fn invalid_data(message: &str) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, message)
}

/// Windows 打开最终对象本身；Unix 靠打开后 `dev/ino` 与再次 canonicalize
/// 的对象比对。两种平台都不会在读取/写入前跟随一个刚替换出来的最终链接。
fn open_options(write: bool, create_new: bool) -> std::fs::OpenOptions {
    let mut options = std::fs::OpenOptions::new();
    options.read(true).write(write).create(write).create_new(create_new);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS);
    }
    options
}

fn verify_opened(
    file: &std::fs::File,
    path: &Path,
    root: &Path,
    directory: Option<bool>,
) -> std::io::Result<()> {
    let root_now = root.canonicalize()?;
    if root_now != root || !root_now.is_dir() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "DAV 根边界发生变化",
        ));
    }
    let real = path.canonicalize()?;
    if !real.starts_with(root) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "DAV 目标越界",
        ));
    }
    let opened = file.metadata()?;
    if opened.file_type().is_symlink()
        || expected_type_matches(&opened, directory).is_none()
        || std::fs::symlink_metadata(path)?.file_type().is_symlink()
    {
        return Err(invalid_data("DAV 目标不是安全的普通对象"));
    }
    let real_after = path.canonicalize()?;
    if real_after != real || !real_after.starts_with(root) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "DAV 目标打开期间越界",
        ));
    }
    let current = std::fs::metadata(&real_after)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if opened.dev() != current.dev() || opened.ino() != current.ino() {
            return Err(invalid_data("DAV 目标打开期间被替换"));
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if opened.file_attributes() != current.file_attributes()
            || opened.creation_time() != current.creation_time()
            || opened.last_write_time() != current.last_write_time()
            || opened.len() != current.len()
        {
            return Err(invalid_data("DAV 目标打开期间可能被替换"));
        }
    }
    Ok(())
}

fn expected_type_matches(meta: &std::fs::Metadata, expected: Option<bool>) -> Option<()> {
    match expected {
        Some(true) if meta.is_dir() => Some(()),
        Some(false) if meta.is_file() => Some(()),
        None if meta.is_file() || meta.is_dir() => Some(()),
        _ => None,
    }
}

fn ensure_parent(path: &Path, root: &Path) -> std::io::Result<()> {
    let parent = path.parent().ok_or_else(|| invalid_data("DAV 目标无父目录"))?;
    let file = open_directory(parent, root)?;
    drop(file);
    Ok(())
}

/// 打开前的类型预检（第九轮 W-2 的完整形态）：FIFO / 设备 / 套接字这些特殊
/// 文件在 `open` **返回之前**就可能阻塞（FIFO 无对端时读写打开都等）或把 IO
/// 打进设备——`verify_opened` 是拿到句柄之后的复核，防不到这一段。
/// `expected` 与 `verify_opened` 同口径：Some(true)=目录、Some(false)=普通文件、
/// None=二者皆可；`allow_missing` 放行不存在的目标（写路径会新建普通文件）。
/// 拒绝用 PermissionDenied，各调用点映射成 403 FORBIDDEN（与越界拒绝同色）；
/// "检查后被换成特殊文件"的 TOCTOU 窗口与 symlink 边界同列（需 openat 根治）。
fn precheck_open_target(
    path: &Path,
    expected: Option<bool>,
    allow_missing: bool,
) -> std::io::Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(md) if expected_type_matches(&md, expected).is_some() => Ok(()),
        Ok(_) => Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "DAV 目标不是可安全打开的普通文件或目录",
        )),
        Err(e) if allow_missing && e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

fn open_source(path: &Path, root: &Path) -> std::io::Result<std::fs::File> {
    precheck_open_target(path, Some(false), false)?;
    let file = open_options(false, false).open(path)?;
    verify_opened(&file, path, root, Some(false))?;
    Ok(file)
}

fn open_put_target(path: &Path, root: &Path) -> std::io::Result<std::fs::File> {
    // 先不 truncate：类型/根边界复核通过后才 set_len(0)，避免设备或刚替换的
    // 目录在检查前被写入。
    precheck_open_target(path, Some(false), true)?;
    let file = open_options(true, false).open(path)?;
    verify_opened(&file, path, root, Some(false))?;
    Ok(file)
}

fn open_new_temp(path: &Path, root: &Path) -> std::io::Result<std::fs::File> {
    precheck_open_target(path, Some(false), true)?;
    let file = open_options(true, true).open(path)?;
    verify_opened(&file, path, root, Some(false))?;
    Ok(file)
}

fn open_any(path: &Path, root: &Path) -> std::io::Result<std::fs::File> {
    precheck_open_target(path, None, false)?;
    let file = open_options(false, false).open(path)?;
    verify_opened(&file, path, root, None)?;
    Ok(file)
}

fn open_directory(path: &Path, root: &Path) -> std::io::Result<std::fs::File> {
    precheck_open_target(path, Some(true), false)?;
    let file = open_options(false, false).open(path)?;
    verify_opened(&file, path, root, Some(true))?;
    Ok(file)
}

impl<S> Middleware<S> for Dav
where
    S: Clone + Send + Sync + 'static,
{
    fn handle<'a>(&'a self, req: Request, next: Next<'a, S>) -> BoxFuture<'a, Response> {
        std::boxed::Box::pin(async move {
            if let Some(resp) = self.handle_dav(&req) {
                resp
            } else {
                next.run(req).await
            }
        })
    }

    fn name(&self) -> &str {
        "Dav"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use xorevia_core::http::{HeaderMap, Method};
    use xorevia_middleware::Endpoint;
    use std::sync::atomic::AtomicU64;

    static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    struct Inner;
    impl Endpoint<()> for Inner {
        fn call<'a>(&'a self, _req: Request, _state: &'a ()) -> BoxFuture<'a, Response> {
            std::boxed::Box::pin(async { Response::text("inner") })
        }
    }

    async fn run(dav: Dav, req: Request) -> Response {
        Next::new(&[dav.layer::<()>()], &(), &Inner).run(req).await
    }

    fn temp() -> PathBuf {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!(
            "xorevia-dav-{}-{}-{}",
            std::process::id(),
            seq,
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    #[tokio::test]
    async fn put_mkcol_propfind_delete() {
        let root = temp();
        let dav = Dav::new(&root, "/dav").unwrap();
        let mut put = Request::build(
            Method::Put,
            "/dav/a.txt",
            HeaderMap::new(),
            Body::fixed("hi"),
        )
        .unwrap();
        assert_eq!(run(dav.clone(), put).await.status(), StatusCode::CREATED);
        assert_eq!(std::fs::read_to_string(root.join("a.txt")).unwrap(), "hi");

        put = Request::build(
            Method::from_token(b"MKCOL"),
            "/dav/dir",
            HeaderMap::new(),
            Body::Empty,
        )
        .unwrap();
        assert_eq!(run(dav.clone(), put).await.status(), StatusCode::CREATED);
        assert!(root.join("dir").is_dir());

        let prop = Request::build(
            Method::from_token(b"PROPFIND"),
            "/dav",
            HeaderMap::new(),
            Body::Empty,
        )
        .unwrap();
        assert_eq!(
            run(dav.clone(), prop).await.status(),
            StatusCode::from_u16(207)
        );

        let del =
            Request::build(Method::Delete, "/dav/a.txt", HeaderMap::new(), Body::Empty).unwrap();
        assert_eq!(run(dav, del).await.status(), StatusCode::NO_CONTENT);
        assert!(!root.join("a.txt").exists());
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn device_names_are_rejected_before_any_fs_write() {
        let root = temp();
        let dav = Dav::new(&root, "/dav").unwrap();
        // 旧校验只挡 . / .. / ':' / '\\'，这些名字会一路走到 std::fs::write；
        // Windows 会把它们归一化成设备，打开的就不是 root 里的普通文件。
        for bad in [
            "/dav/CON",
            "/dav/con",
            "/dav/CON.txt",
            "/dav/COM1",
            "/dav/COM1.",
            "/dav/NUL",
            "/dav/LPT1.log",
        ] {
            assert_eq!(
                dav.path(bad, true),
                Err(StatusCode::FORBIDDEN),
                "设备名必须拒绝: {bad}"
            );
        }
        assert!(dav.path("/dav/report.txt", true).is_ok());
        let _ = std::fs::remove_dir_all(&root);
    }

    /// 第九轮 W-2：FIFO/目录这类特殊文件在 `open` **返回之前**就可能把 IO 阻塞
    /// （FIFO 无对端）——类型预检必须先于任何 open 把它们拦下。
    #[tokio::test]
    async fn special_file_targets_are_rejected_before_opening() {
        let root = temp();
        let dav = Dav::new(&root, "/dav").unwrap();

        // 目录当 PUT 目标：不是可写的普通文件
        std::fs::create_dir(root.join("dir")).unwrap();
        let put = Request::build(
            Method::Put,
            "/dav/dir",
            HeaderMap::new(),
            Body::fixed("x"),
        )
        .unwrap();
        assert_eq!(run(dav.clone(), put).await.status(), StatusCode::FORBIDDEN);

        #[cfg(unix)]
        {
            let fifo = root.join("fifo");
            let st = std::process::Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .expect("mkfifo 可执行");
            assert!(st.success(), "mkfifo 创建失败");
            // PUT：旧行为是 O_WRONLY 阻塞到有读者，挂死 tokio worker
            let put = Request::build(
                Method::Put,
                "/dav/fifo",
                HeaderMap::new(),
                Body::fixed("x"),
            )
            .unwrap();
            assert_eq!(run(dav.clone(), put).await.status(), StatusCode::FORBIDDEN);
            // DELETE：旧行为是 O_RDONLY 阻塞
            let del =
                Request::build(Method::Delete, "/dav/fifo", HeaderMap::new(), Body::Empty).unwrap();
            assert_eq!(run(dav.clone(), del).await.status(), StatusCode::FORBIDDEN);
            // MKCOL 在 FIFO"目录"之下：父目录 open 同样会阻塞
            let mk = Request::build(
                Method::from_token(b"MKCOL"),
                "/dav/fifo/sub",
                HeaderMap::new(),
                Body::Empty,
            )
            .unwrap();
            assert_eq!(run(dav.clone(), mk).await.status(), StatusCode::CONFLICT);
        }
        let _ = std::fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn traversal_is_rejected() {
        let root = temp();
        let dav = Dav::new(&root, "/dav").unwrap();
        let req = Request::build(
            Method::Put,
            "/dav/../escape",
            HeaderMap::new(),
            Body::fixed("x"),
        )
        .unwrap();
        assert_eq!(run(dav, req).await.status(), StatusCode::FORBIDDEN);
        let _ = std::fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn prefix_depth_and_overwrite_guards_are_enforced() {
        let root = temp();
        let dav = Dav::new(&root, "/dav").unwrap();

        let outside =
            Request::build(Method::Get, "/davish", HeaderMap::new(), Body::Empty).unwrap();
        let response = run(dav.clone(), outside).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.body().as_bytes(), Some(&b"inner"[..]));

        let put = Request::build(
            Method::Put,
            "/dav/a.txt",
            HeaderMap::new(),
            Body::fixed("one"),
        )
        .unwrap();
        assert_eq!(run(dav.clone(), put).await.status(), StatusCode::CREATED);

        let put_again = Request::build(
            Method::Put,
            "/dav/b.txt",
            HeaderMap::new(),
            Body::fixed("two"),
        )
        .unwrap();
        assert_eq!(
            run(dav.clone(), put_again).await.status(),
            StatusCode::CREATED
        );

        let mut headers = HeaderMap::new();
        headers.insert("destination", "/dav/b.txt");
        headers.insert("overwrite", "F");
        let copy = Request::build(
            Method::from_token(b"COPY"),
            "/dav/a.txt",
            headers,
            Body::Empty,
        )
        .unwrap();
        assert_eq!(
            run(dav.clone(), copy).await.status(),
            StatusCode::PRECONDITION_FAILED
        );

        let mut headers = HeaderMap::new();
        headers.insert("depth", "infinity");
        let prop = Request::build(
            Method::from_token(b"PROPFIND"),
            "/dav",
            headers,
            Body::Empty,
        )
        .unwrap();
        assert_eq!(run(dav.clone(), prop).await.status(), StatusCode::FORBIDDEN);

        let mkcol = Request::build(
            Method::from_token(b"MKCOL"),
            "/dav/no-body",
            HeaderMap::new(),
            Body::fixed("body"),
        )
        .unwrap();
        assert_eq!(
            run(dav.clone(), mkcol).await.status(),
            StatusCode::UNSUPPORTED_MEDIA_TYPE
        );

        std::fs::create_dir(root.join("nonempty")).unwrap();
        std::fs::write(root.join("nonempty").join("x"), "x").unwrap();
        let delete = Request::build(
            Method::Delete,
            "/dav/nonempty",
            HeaderMap::new(),
            Body::Empty,
        )
        .unwrap();
        assert_eq!(run(dav, delete).await.status(), StatusCode::CONFLICT);
        let _ = std::fs::remove_dir_all(root);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn symlinks_are_rejected_even_when_the_target_is_inside_the_root() {
        use std::os::unix::fs::symlink;

        let root = temp();
        std::fs::write(root.join("real.txt"), "real").unwrap();
        symlink(root.join("real.txt"), root.join("link.txt")).unwrap();
        let dav = Dav::new(&root, "/dav").unwrap();
        let put = Request::build(
            Method::Put,
            "/dav/link.txt",
            HeaderMap::new(),
            Body::fixed("changed"),
        )
        .unwrap();
        assert_eq!(run(dav, put).await.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            std::fs::read_to_string(root.join("real.txt")).unwrap(),
            "real"
        );
        let _ = std::fs::remove_dir_all(root);
    }
}
