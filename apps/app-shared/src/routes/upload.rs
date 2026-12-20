//! `POST /api/upload` —— multipart 文件上传示范（feature = `multipart`）。
//!
//! 示范三件事：
//! 1. 提取器 `Multipart` 的用法（文本字段 + 文件字段）；
//! 2. 落盘目录属于 `AppState` 字段，不读环境变量也不读配置文件；
//! 3. 客户端给的 `filename` 一律当不可信输入 —— 只取基名并过滤字符，
//!    最终落盘名由服务端生成，杜绝 `../`、绝对路径与分隔符注入。

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::SystemTime;

use serde::Serialize;

use xorevia::prelude::*;

use crate::models::ApiResult;
use crate::state::AppState;

/// 进程内自增序号：与毫秒时间戳、进程号拼在一起保证落盘名跨进程不重复。
static UPLOAD_SEQ: AtomicU64 = AtomicU64::new(0);

/// 上传目录的配额状态；锁由 `AppState` 持有，串行化清理、预留与落盘。
#[derive(Default)]
pub struct UploadUsage {
    /// 当前目录占用字节数（每次上传前重算，包含历史文件）。
    pub bytes: u64,
}

/// 单个已保存文件的回执。
#[derive(Serialize)]
pub struct SavedFile {
    /// 表单字段名
    field: String,
    /// 客户端声明的文件名（原样回显，仅用于展示，不参与落盘命名）
    file_name: String,
    /// 服务端实际生成的落盘名
    stored_as: String,
    /// 字节数
    bytes: usize,
    /// 服务端给出的 `Content-Type`（缺省为 `application/octet-stream`）
    content_type: String,
}

/// 上传回执。
#[derive(Serialize)]
pub struct UploadReport {
    pub files: Vec<SavedFile>,
    /// 文本字段名（未落盘，仅回显便于前端联调）
    pub text_fields: Vec<String>,
}

/// 把不可信文件名压成安全基名：只保留 `[A-Za-z0-9._-]`，其余替换为 `_`。
fn sanitize_name(raw: &str) -> String {
    // 先取基名：POSIX 与 Windows 分隔符都要处理，客户端可能提交完整路径
    let base = raw.rsplit(['/', '\\']).next().unwrap_or(raw);
    let mut out: String = base
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect();
    // 点号串会被客户端用来拼出目录逃逸，统一压缩到单点
    while out.contains("..") {
        out = out.replace("..", ".");
    }
    out.truncate(out.len().min(64));
    // 空名、纯点、纯连字符都不可用作文件名
    if out.is_empty() || out.chars().all(|c| c == '.' || c == '-') {
        return "unnamed".to_string();
    }
    out
}

fn reconcile_uploads(dir: &Path, ttl: std::time::Duration) -> std::io::Result<u64> {
    let now = SystemTime::now();
    let mut total = 0u64;
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let meta = std::fs::symlink_metadata(entry.path())?;
        if !meta.is_file() {
            continue;
        }
        let expired = meta
            .modified()
            .ok()
            .and_then(|m| now.duration_since(m).ok())
            .is_some_and(|age| age > ttl);
        if expired {
            if std::fs::remove_file(entry.path()).is_err() {
                total = total.saturating_add(meta.len());
            }
        } else {
            total = total.saturating_add(meta.len());
        }
    }
    Ok(total)
}

fn reserve_upload(usage: &mut UploadUsage, max: u64, len: usize) -> Result<()> {
    let len = len as u64;
    if usage.bytes.saturating_add(len) > max {
        return Err(AppError::ServiceUnavailable(
            "上传目录配额已满，请稍后重试或清理旧文件".into(),
        ));
    }
    usage.bytes = usage.bytes.saturating_add(len);
    Ok(())
}

fn release_upload(usage: &mut UploadUsage, len: usize) {
    usage.bytes = usage.bytes.saturating_sub(len as u64);
}

/// 落盘名：`<毫秒>-<进程号>-<进程序号>-<安全基名>`，服务端完全掌控路径。
///
/// 唯一性由"毫秒时间戳 + 进程号 + 进程内自增序号"三层共同保证：仅有时间戳与
/// 进程内序号时，同机两个实例（或先后启动的两个进程窗口）指向同一 upload_dir，
/// 同毫秒同序号就会撞名，`tokio::fs::write` 会静默覆盖对方文件。进程号维度让
/// 不同进程在同一毫秒各自生成的名字天然错开（与 xorevia-dav `unique_sibling` 加入
/// pid 是同一先例）。pid/毫秒/序号均为十进制数字，`safe` 又已被 [`sanitize_name`]
/// 压成白名单字符，落盘名依旧不含路径分隔符。
fn stored_name(millis: u64, pid: u32, seq: u64, safe: &str) -> String {
    format!("{millis}-{pid}-{seq}-{safe}")
}

/// 原子创建并写入上传文件：`create_new` 保证预置文件/符号链接不会被覆盖，
/// Windows 再用 `FILE_FLAG_OPEN_REPARSE_POINT` 打开叶子本身，避免跟随链接。
fn create_new_write(path: &PathBuf, bytes: &[u8]) -> std::io::Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS);
    }
    let mut file = options.open(path)?;
    // `create_new(true)` 成功即证明这个目录项由本次调用创建；此后的失败只能
    // 清理它。打开失败（尤其是 AlreadyExists）绝不能走到删除分支：调用方若按
    // 生成名删除，可能删掉另一个请求/进程预先放置的同名文件。
    let meta = match file.metadata() {
        Ok(meta) => meta,
        Err(e) => {
            drop(file);
            let _ = std::fs::remove_file(path);
            return Err(e);
        }
    };
    if !meta.is_file() || meta.file_type().is_symlink() {
        drop(file);
        let _ = std::fs::remove_file(path);
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "上传目标不是普通文件",
        ));
    }
    if let Err(e) = file.write_all(bytes) {
        drop(file);
        let _ = std::fs::remove_file(path);
        return Err(e);
    }
    Ok(())
}

/// 在阻塞线程池执行新建写盘；调用方不再根据路径猜测文件是否由自己创建。
async fn persist_upload<B: AsRef<[u8]> + Send + 'static>(path: PathBuf, bytes: B) -> Result<()> {
    match tokio::task::spawn_blocking(move || create_new_write(&path, bytes.as_ref())).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(e)) => Err(AppError::Internal(format!("写入文件失败: {e}"))),
        Err(e) => {
            // JoinError 无法判断阻塞任务是否已经创建并写完文件，不能盲目删除；
            // 残留文件由上传目录 TTL 清理，避免误删同名的既有文件。
            Err(AppError::Internal(format!("上传写入任务失败: {e}")))
        }
    }
}

/// `POST /api/upload` —— 保存全部文件字段，回显文本字段名。
pub async fn upload(
    mp: Multipart,
    State(st): State<AppState>,
) -> Result<Json<ApiResult<UploadReport>>> {
    let files: Vec<&xorevia::MultipartField> = mp.fields().iter().filter(|f| f.is_file()).collect();
    if files.is_empty() {
        return Err(AppError::BadRequest(
            "报体里没有带 filename 的文件字段".into(),
        ));
    }

    tokio::fs::create_dir_all(&st.upload_dir)
        .await
        .map_err(|e| AppError::Internal(format!("创建上传目录失败: {e}")))?;

    let upload_dir = tokio::fs::canonicalize(&st.upload_dir)
        .await
        .map_err(|e| AppError::Internal(format!("解析上传目录失败: {e}")))?;
    let dir_meta = tokio::fs::metadata(&upload_dir)
        .await
        .map_err(|e| AppError::Internal(format!("读取上传目录失败: {e}")))?;
    if !dir_meta.is_dir() {
        return Err(AppError::Internal("上传路径不是目录".into()));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&upload_dir, std::fs::Permissions::from_mode(0o700));
    }
    let quota = st.upload_quota.clone();
    let mut usage = quota.lock().await;
    let cleanup_dir = upload_dir.clone();
    let cleanup_ttl = st.upload_ttl;
    usage.bytes = tokio::task::spawn_blocking(move || reconcile_uploads(&cleanup_dir, cleanup_ttl))
        .await
        .map_err(|e| AppError::Internal(format!("上传目录清理任务失败: {e}")))?
        .map_err(|e| AppError::Internal(format!("上传目录清理失败: {e}")))?;

    let millis = xorevia::util::clock::now_millis();
    let mut saved = Vec::with_capacity(files.len());
    for f in files {
        let safe = sanitize_name(f.file_name.as_deref().unwrap_or(""));
        let name = stored_name(
            millis,
            std::process::id(),
            UPLOAD_SEQ.fetch_add(1, Ordering::Relaxed),
            &safe,
        );
        let path: PathBuf = upload_dir.join(&name);
        let len = f.data.len();
        reserve_upload(&mut usage, st.upload_max_bytes, len)?;
        // `Bytes` 克隆只增加引用计数，可直接 move 进阻塞任务，无需复制文件内容。
        if let Err(e) = persist_upload(path, f.data.clone()).await {
            release_upload(&mut usage, f.data.len());
            return Err(e);
        }
        saved.push(SavedFile {
            field: f.name.clone().unwrap_or_default(),
            file_name: f.file_name.clone().unwrap_or_default(),
            stored_as: name,
            bytes: f.data.len(),
            content_type: f
                .content_type
                .clone()
                .unwrap_or_else(|| "application/octet-stream".into()),
        });
    }

    let text_fields: Vec<String> = mp
        .fields()
        .iter()
        .filter(|f| !f.is_file())
        .filter_map(|f| f.name.clone())
        .collect();

    Ok(Json(ApiResult::done(UploadReport {
        files: saved,
        text_fields,
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn takes_only_the_base_name() {
        assert_eq!(sanitize_name("../../etc/passwd"), "passwd");
        assert_eq!(sanitize_name(r"C:\Windows\System32\x.exe"), "x.exe");
        assert_eq!(sanitize_name("a/b\\c.txt"), "c.txt");
    }

    #[test]
    fn never_produces_traversal_sequences() {
        for raw in ["..", "../..", "....", "a..b", "..\\..\\secret", "…"] {
            let safe = sanitize_name(raw);
            assert!(!safe.contains(".."), "{raw} → {safe} 仍含 ..");
            assert!(
                !safe.contains('/') && !safe.contains('\\'),
                "{raw} → {safe} 仍含分隔符"
            );
        }
    }

    #[test]
    fn keeps_normal_names_unchanged() {
        assert_eq!(sanitize_name("report-2026_v1.pdf"), "report-2026_v1.pdf");
    }

    #[test]
    fn replaces_non_ascii_and_dots_only_names() {
        assert_eq!(sanitize_name("中文 报告.txt"), "_____.txt");
        assert_eq!(sanitize_name(""), "unnamed");
        assert_eq!(sanitize_name(".."), "unnamed");
        assert_eq!(sanitize_name("---"), "unnamed");
    }

    #[test]
    fn create_new_never_overwrites_a_prepositioned_target() {
        let dir = std::env::temp_dir().join(format!(
            "xorevia-upload-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("occupied.txt");
        std::fs::write(&path, b"keep").unwrap();
        let err = create_new_write(&path, b"replace").unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read(&path).unwrap(), b"keep");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn failed_persist_never_deletes_an_existing_target() {
        let dir = std::env::temp_dir().join(format!(
            "xorevia-upload-persist-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("occupied.txt");
        std::fs::write(&path, b"keep").unwrap();
        let err = persist_upload(path.clone(), b"replace".to_vec())
            .await
            .unwrap_err();
        assert!(matches!(err, AppError::Internal(_)));
        assert_eq!(std::fs::read(&path).unwrap(), b"keep");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[test]
    fn create_new_rejects_a_dangling_symlink_without_touching_its_target() {
        use std::os::unix::fs::symlink;

        let dir = std::env::temp_dir().join(format!(
            "xorevia-upload-link-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("target.txt");
        let link = dir.join("upload.txt");
        symlink(&target, &link).unwrap();
        assert_eq!(
            create_new_write(&link, b"payload").unwrap_err().kind(),
            std::io::ErrorKind::AlreadyExists
        );
        assert!(!target.exists(), "不得跟随悬空链接创建根外目标");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn quota_reservation_is_atomic_and_reversible() {
        let mut usage = UploadUsage::default();
        reserve_upload(&mut usage, 8, 5).expect("首次预留");
        assert_eq!(usage.bytes, 5);
        assert!(reserve_upload(&mut usage, 8, 4).is_err());
        assert_eq!(usage.bytes, 5);
        release_upload(&mut usage, 5);
        assert_eq!(usage.bytes, 0);
    }

    #[test]
    fn reconcile_removes_expired_files_and_counts_the_rest() {
        let dir = std::env::temp_dir().join(format!(
            "xorevia-upload-reconcile-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let old = dir.join("old.bin");
        let fresh = dir.join("fresh.bin");
        std::fs::write(&old, vec![b'x'; 3]).unwrap();
        std::fs::write(&fresh, vec![b'y'; 5]).unwrap();
        let old_time = std::time::SystemTime::now() - std::time::Duration::from_secs(120);
        let file = std::fs::OpenOptions::new().write(true).open(&old).unwrap();
        file.set_times(std::fs::FileTimes::new().set_modified(old_time))
            .unwrap();
        drop(file);
        let usage = UploadUsage {
            bytes: reconcile_uploads(&dir, std::time::Duration::from_secs(60)).unwrap(),
        };
        assert!(!old.exists());
        assert_eq!(usage.bytes, 5);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[test]
    fn uploaded_files_are_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!(
            "xorevia-upload-mode-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("private.bin");
        create_new_write(&path, b"secret").unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn stored_name_shape_embeds_millis_pid_seq_and_base() {
        // 形状：`毫秒-进程号-序号-基名`；数字段不含分隔符，基名保留在末尾
        assert_eq!(stored_name(1712, 4242, 3, "a.txt"), "1712-4242-3-a.txt");
    }

    #[test]
    fn stored_name_differs_across_pids_and_seqs() {
        // 同毫秒同基名下,不同进程号 / 不同序号必须产出不同名字：共享同一
        // upload_dir 的多实例若同毫秒撞名,写盘会静默覆盖对方文件
        let a = stored_name(1712, 111, 0, "a.txt");
        assert_ne!(
            a,
            stored_name(1712, 222, 0, "a.txt"),
            "不同进程同毫秒同序号必须错开(pid 维度)"
        );
        assert_ne!(
            a,
            stored_name(1712, 111, 1, "a.txt"),
            "同进程同毫秒不同序号必须错开(seq 维度)"
        );
        // 组合维度仍不引入分隔符 / 路径穿越序列
        assert!(!a.contains('/') && !a.contains('\\') && !a.contains(".."));
    }
}
