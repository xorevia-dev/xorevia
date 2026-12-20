//! 面板文件管理：浏览 / 读 / 写 / 重命名 / 删除。
//!
//! ## 安全模型（这一模块的全部重点）
//!
//! 面板能读整个文件系统，所以它是**权限最高**的接口。一旦路径穿越成立，
//! 攻击者可以读 `/etc/shadow`、写 `~/.ssh/authorized_keys`、删系统文件。
//! 本项目静态引擎已经有一套成熟的分段校验（`resolve_target` + `cache_key`），
//! 但面板**不能直接复用它**——静态引擎被限制在"挂载根"内，而面板的职责
//! 恰恰是浏览挂载根之外的目录。所以面板用的是另一套约束：
//!
//! 1. **只接受绝对路径**：不接受相对路径，也就不存在"相对于某个根"的歧义；
//! 2. **拒绝 NUL 与空段**：与静态引擎同一条（NUL 会截断 C 字符串）；
//! 3. **规范化后仍必须是绝对路径**：`\\?\`、`//server/share`（UNC）这类
//!    形态一律拒绝 —— UNC 会让面板变成内网扫描器；
//! 4. **删除/写入必须显式确认**：由前端弹窗 + 服务端二次校验路径形态
//!    （不允许删盘符根、不允许删 `C:\Windows` 这类系统目录的**根**）。
//!
//! ## 明确不做的事
//!
//! - **不做 chmod/chown**：Windows 没有，Linux 上做它需要 `libc` 依赖，
//!   收益（面板用户改权限）远小于代价（依赖树 + 跨平台分叉）。
//! - **不做解压/压缩**：那需要 tar/zip 两个 crate，违背依赖红线；
//!   用户可以在"终端"页面里跑系统命令。
//! - **不跟随符号链接到目录外**：列目录时若条目是 symlink，只报它是 symlink，
//!   不递归进去（防止 `ln -s / /root/x` 这种把整个文件系统挂进来）。

use std::path::{Path, PathBuf};

use serde_json::json;

use xorevia_core::error::{AppError, Result};
use xorevia_handler::{Json, Payload, RawRequest};

/// 面板文件操作的根约束：路径必须通过 `validate_abs` 校验。
///
/// 返回规范化后的路径（不解析符号链接，只做词法规范化），失败给出中文原因。
///
/// 面板文件操作的根约束：路径必须通过 [`validate_abs`] 校验。
///
/// 返回规范化后的路径（不解析符号链接，只做词法规范化），失败给出中文原因。
///
/// `pub`：这是安全边界函数，除了本 crate 的 HTTP handler 与单测，
/// app 装配层的 MCP 桥接（`xorevia-panel` 暴露给 AI 的文件工具）也必须走同一道闸门。
pub fn validate_abs(raw: &str) -> Result<PathBuf, AppError> {
    let p = Path::new(raw);
    if raw.is_empty() {
        return Err(AppError::BadRequest("路径为空".into()));
    }
    // NUL：与静态引擎同一条理由（截断 C 字符串）
    if raw.contains('\0') {
        return Err(AppError::BadRequest("路径含非法字符".into()));
    }
    // ADS（NTFS 备用数据流）：除盘符 `C:` 的那一个冒号外，任何位置的 `:` 都是在
    // 给文件/目录附加命名流（`C:\Users\Public:ads`）。components 规范化不会拆掉
    // 它，而命名流既能藏内容也能绕过按名检查——一律拒绝（保守方向；POSIX 上
    // 冒号文件名极罕见，拒绝的运维代价可忽略）。
    let bytes = raw.as_bytes();
    let drive_colon = bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':';
    if bytes
        .iter()
        .enumerate()
        .any(|(i, b)| *b == b':' && !(drive_colon && i == 1))
    {
        return Err(AppError::BadRequest(
            "路径包含备用数据流形态（除盘符外的冒号）".into(),
        ));
    }
    // UNC（\\server\share 或 //server/share）：拒绝，理由见模块头
    if raw.starts_with("\\\\") || raw.starts_with("//") {
        return Err(AppError::BadRequest("不支持 UNC 路径".into()));
    }
    // 只接受绝对路径
    if !p.is_absolute() {
        return Err(AppError::BadRequest("只接受绝对路径".into()));
    }
    // 词法规范化：`.` 直接丢弃；`..` 一律拒绝——面板是全盘浏览器，
    // 接受 `..` 没有任何收益，却会让 `C:\Windows\..` 这类尾部形态把
    // "受保护根"的词法判定整个绕开（ParentDir 原样保留的话，
    // parent() 不再是根、is_system_root 的 rest 含 '/' 判否）
    let mut out = PathBuf::new();
    for comp in p.components() {
        use std::path::Component;
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                return Err(AppError::BadRequest("路径不允许包含 `..`".into()));
            }
            other => {
                let s = other.as_os_str().to_string_lossy();
                // Win32 会静默剥离路径段末尾的 `.` 与空格：`C:\Windows.` 与
                // `C:\Windows` 指向同一目录，而 `components()` 是纯词法判定、
                // 会原样保留 `Windows.` —— 只按名字查表的保护根检查因此整层
                // 失效（8.3/ADS/UNC/`..` 都加固了，这一同族形态不能留）。
                // 面板是全盘浏览器，接受这种写法没有任何运维收益，一律拒绝。
                if s.ends_with('.') || s.ends_with(' ') {
                    return Err(AppError::BadRequest(
                        "路径段以点或空格结尾（Windows 会静默改写目标）".into(),
                    ));
                }
                out.push(other.as_os_str());
            }
        }
    }
    if out.as_os_str().is_empty() {
        return Err(AppError::BadRequest("路径规范化后为空".into()));
    }
    Ok(out)
}

/// 受保护的根目录：不允许对"文件系统根"或"系统关键目录的根"做删除。
///
/// 这不是安全边界（删除它本来就会失败或被系统拒绝），而是**可用性保护**：
/// 误触一次 `rm -rf /`、删掉 `C:\Windows` 的后果无法撤销，宁可在这里挡下来。
/// 只挡这些目录**本身**，不挡它们的子目录——否则整个系统盘都删不动，
/// 面板也没法管理 `/etc/nginx/conf.d` 这类正常运维目标。
///
/// 判定是纯词法的：不访问磁盘、不解析符号链接。面板入口的 `validate_abs`
/// 已经做过词法规范化，这里再引入 IO 只会让"文件不存在时怎么判"变成新分支。
///
/// `pub(crate)`：供测试直调，不进公开 API。
pub fn is_protected_root(p: &Path) -> bool {
    // ① 文件系统根（/ 或 C:\）：父目录为空或等于自身
    match p.parent() {
        None => return true,
        Some(par) if par.as_os_str().is_empty() || par == p => return true,
        Some(_) => {}
    }
    // ② 系统关键目录的根：模块头承诺过的那一层保护
    is_system_root(p)
}

/// 系统关键目录的根（只判第一层目录名，大小写不敏感）。
///
/// Windows 与 Unix 两套名字在所有平台都检查：跨平台测试能共用同一组断言，
/// 而 `C:\Windows` 在 Unix 上本就不是绝对路径，多判一次没有副作用。
fn is_system_root(p: &Path) -> bool {
    const UNIX_ROOTS: &[&str] = &[
        "/bin", "/boot", "/dev", "/etc", "/lib", "/lib64", "/proc", "/sbin", "/sys", "/usr",
    ];
    const WINDOWS_ROOTS: &[&str] = &[
        "windows",
        "program files",
        "program files (x86)",
        "programdata",
        "system volume information",
        // 8.3 短名归一后的受保护名（保守方向）：PROGRA~1 / PROGRA~2 是
        // Program Files / (x86) 的短名，PROGRA~3 通常落到 ProgramData，
        // SYSTEM~1 是 System Volume Information——剥掉 `~数字` 后都归一成
        // 这两段。真实存在的同名目录会被"误"保护：多保护一个目录没有运维
        // 损失，放行一个 8.3 短名的系统根才是事故。
        "progra",
        "system",
    ];

    // 统一分隔符后再切：`Path::components` 在 Unix 上不会把 `\` 当分隔符，
    // 而面板要处理的正是用户从 Windows 客户端传来的字符串。
    let normalized = p.to_string_lossy().replace('\\', "/");
    let s = normalized.trim_end_matches('/');

    // `C:/Windows`、`D:/Program Files`：单字母盘符 + 冒号 + 一层目录名
    let (drive, rest) = if s.len() >= 3 && s.as_bytes()[1] == b':' && s.as_bytes()[2] == b'/' {
        (true, &s[2..])
    } else {
        (false, s)
    };
    if let Some(name) = rest.strip_prefix('/')
        && !name.contains('/')
    {
        // 纵深防御：即便上游校验漏过，Win32 会静默剥离的尾点/空格在这里也
        // 一并归一，避免 `C:\Windows.` / `C:\PROGRA~1.` 被判成普通目录。
        let name = name.trim_end_matches(['.', ' ']);
        let lower = name.to_ascii_lowercase();
        if WINDOWS_ROOTS.contains(&strip_83_suffix(&lower)) {
            return true;
        }
    }
    // 盘符路径不可能是 Unix 系统目录（"/etc" 与 "C:/etc" 不是一回事）
    let unix_name = s.trim_end_matches(['.', ' ']);
    !drive && UNIX_ROOTS.contains(&unix_name.to_ascii_lowercase().as_str())
}

/// 8.3 短名归一（保守方向，宁可误判为受保护）：`WINDOWS~1` / `PROGRA~2` 这类
/// DOS 短名剥掉 `~数字` 后缀再比对——第一层目录名的纯字符串比较认不出短名，
/// `C:\WINDOWS~1` 就成了受保护根检查的旁路。
///
/// 只对**无点**的形态应用：`report~2.txt` 是真实文件名，剥后缀会误伤它的语义；
/// 而误判的方向是"多保护"，不会放行任何本该受保护的根。
fn strip_83_suffix(name: &str) -> &str {
    let Some((base, seq)) = name.split_once('~') else {
        return name;
    };
    // `~` 后必须全是数字才算短名序号（`foo~x` 是普通名字）；带点的形态
    // 含扩展名，不是 8.3 短名的形状
    if base.contains('.') || seq.is_empty() || !seq.bytes().all(|b| b.is_ascii_digit()) {
        return name;
    }
    base
}

/// 一条目录项。
fn entry_json(p: &Path) -> serde_json::Value {
    let name = p
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| p.to_string_lossy().into_owned());
    let md = std::fs::symlink_metadata(p);
    let (is_dir, is_symlink, size, mtime_ms) = match md {
        Ok(m) => {
            let ft = m.file_type();
            let mtime = m
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_millis() as i64)
                .unwrap_or(0);
            (ft.is_dir(), ft.is_symlink(), m.len(), mtime)
        }
        Err(_) => (false, false, 0, 0),
    };
    json!({
        "name": name,
        "path": p.to_string_lossy(),
        "is_dir": is_dir,
        "is_symlink": is_symlink,
        "size": size,
        "mtime_ms": mtime_ms,
    })
}

/// `GET /api/panel/files/list?path=...` —— 列目录。
pub async fn list(RawRequest(req): RawRequest) -> Result<Json<serde_json::Value>> {
    let raw = req
        .uri()
        .query_pairs()
        .find(|(k, _)| k == "path")
        .map(|(_, v)| v.into_owned())
        .unwrap_or_default();
    let dir = validate_abs(&raw)?;
    let md = std::fs::metadata(&dir)
        .map_err(|_| AppError::NotFoundMsg(format!("目录不存在: {}", dir.display())))?;
    if !md.is_dir() {
        return Err(AppError::BadRequest("目标不是目录".into()));
    }

    let mut items = Vec::new();
    let rd =
        std::fs::read_dir(&dir).map_err(|e| AppError::Internal(format!("读取目录失败: {e}")))?;
    for e in rd.flatten() {
        items.push(entry_json(&e.path()));
    }
    // 目录在前、其余按名字排序：与静态引擎的目录列表同一种序（全序、跨平台稳定）
    items.sort_by(|a, b| {
        let ad = a["is_dir"].as_bool().unwrap_or(false);
        let bd = b["is_dir"].as_bool().unwrap_or(false);
        bd.cmp(&ad).then(
            a["name"]
                .as_str()
                .unwrap_or("")
                .cmp(b["name"].as_str().unwrap_or("")),
        )
    });

    Ok(Json(json!({
        "path": dir.to_string_lossy(),
        "parent": dir.parent().map(|p| p.to_string_lossy().into_owned()),
        "entries": items,
        "protected_root": is_protected_root(&dir),
    })))
}

/// 从任意 `Read` 流式读取，硬封顶 `max` 字节。
///
/// `metadata().len()` 与 `std::fs::read` 是两次独立 syscall：普通文件在两次
/// 调用之间被追加成 GB 级即可绕过预检，字符设备（len=0，如 `/dev/zero`）
/// 更会一直读到进程 OOM。读取侧必须自带上限，不能把安全寄托在前一次 stat 上。
pub(crate) fn read_from_capped<R: std::io::Read>(
    mut reader: R,
    max: usize,
) -> Result<Vec<u8>, AppError> {
    use std::io::Read as _;
    let mut bytes = Vec::new();
    let n = reader
        .by_ref()
        .take(max as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| AppError::Internal(format!("读取失败: {e}")))?;
    if n > max {
        return Err(AppError::PayloadTooLarge { limit: max as u64 });
    }
    Ok(bytes)
}

/// 只认普通文件 + 读取量硬封顶：面板 HTTP 端点与 MCP 文件工具共用同一口径。
pub fn read_file_capped(path: &Path, max: usize) -> Result<Vec<u8>, AppError> {
    let md = std::fs::metadata(path)
        .map_err(|_| AppError::NotFoundMsg(format!("文件不存在: {}", path.display())))?;
    if md.is_dir() {
        return Err(AppError::BadRequest("目标是目录，请用 list".into()));
    }
    // 目录、字符设备、FIFO、socket 一律拒：`metadata().len()` 对它们常为 0，
    // 却可能永远读不完。
    if !md.is_file() {
        return Err(AppError::BadRequest("目标不是普通文件".into()));
    }
    if md.len() as usize > max {
        return Err(AppError::PayloadTooLarge { limit: max as u64 });
    }
    let f = std::fs::File::open(path)
        .map_err(|e| AppError::Internal(format!("读取失败: {e}")))?;
    read_from_capped(f, max)
}

/// 写入前的目标类型闸（第九轮 W-2）：只允许"普通文件"或"不存在（新建普通文件）"。
/// 面板 HTTP 端点与 MCP 文件工具共用同一口径（模块头"同一道闸门"纪律）。
///
/// - FIFO：`File::create`（O_WRONLY）阻塞到有读者出现，一条请求挂死一个 tokio worker；
/// - 字符设备 / DOS 设备名（`NUL` / `COM1` / `CON.txt`）：`metadata` 会把设备报成
///   "文件"，写入直接打进串口/打印机——设备名只能词法判定，走安全路径段同一口径；
/// - 目录：`File::create` 直接失败，但错误信息远不如这里明确。
///
/// 检查用 `metadata`（跟随符号链接）：链接指向 FIFO 同样被拒。检查与写入之间的
/// 替换窗口（TOCTOU）与 symlink 边界同列（第六轮），需 openat/O_NOFOLLOW 才能根治。
pub fn ensure_writable_file_target(path: &Path) -> Result<(), AppError> {
    use std::path::Component;
    for comp in path.components() {
        if let Component::Normal(seg) = comp
            && !xorevia_core::util::str::safe_path_segment(&seg.to_string_lossy())
        {
            return Err(AppError::BadRequest(format!(
                "路径段不安全（设备名/保留名）: {}",
                path.display()
            )));
        }
    }
    match std::fs::metadata(path) {
        Ok(md) if !md.is_file() => Err(AppError::BadRequest(format!(
            "目标不是普通文件（目录/FIFO/设备）: {}",
            path.display()
        ))),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(AppError::Internal(format!("无法检查目标类型: {e}"))),
    }
}

/// `GET /api/panel/files/read?path=...` —— 读文件（仅文本，上限 2 MiB）。
///
/// 上限的理由：面板是给人看的，不是给人 `cat` 大文件的；超限应提示用终端。
/// 二进制文件直接拒绝（返回 `is_binary: true`），避免把乱码塞进前端文本框。
pub async fn read(RawRequest(req): RawRequest) -> Result<Json<serde_json::Value>> {
    const MAX: usize = 2 * 1024 * 1024;
    let raw = req
        .uri()
        .query_pairs()
        .find(|(k, _)| k == "path")
        .map(|(_, v)| v.into_owned())
        .unwrap_or_default();
    let file = validate_abs(&raw)?;
    let bytes = read_file_capped(&file, MAX)?;
    // 简单二进制判定：前 8KB 内出现 NUL 即视为二进制
    let is_binary = bytes.iter().take(8192).any(|b| *b == 0);
    if is_binary {
        return Ok(Json(json!({ "is_binary": true, "size": bytes.len() })));
    }
    let text = String::from_utf8_lossy(&bytes).into_owned();
    Ok(Json(
        json!({ "is_binary": false, "content": text, "size": bytes.len() }),
    ))
}

/// `POST /api/panel/files/write` —— 写文件（JSON: path / content）。
///
/// 审计 L-m：写入成功与否都记一行 `panel-audit`（谁、从哪、写了哪个路径）。
pub async fn write(
    Payload(body): Payload,
    RawRequest(req): RawRequest,
) -> Result<Json<serde_json::Value>> {
    let v: serde_json::Value = serde_json::from_slice(&body)
        .map_err(|_| AppError::BadRequest("请求体不是合法 JSON".into()))?;
    let raw = v["path"].as_str().unwrap_or_default().to_string();
    let content = v["content"].as_str().unwrap_or_default().to_string();
    if raw.is_empty() {
        return Err(AppError::BadRequest("缺少 path".into()));
    }
    let outcome = write_target(&raw, &content);
    crate::audit::record(
        &req,
        "files.write",
        &format!("path={raw:?} bytes={}", content.len()),
        &outcome,
    );
    outcome
}

/// 实际的写入路径（校验 → 保护根 → 设备闸 → 落盘）。
///
/// 拆成独立函数是为了让 `write` 能拿到 `Result` 去记审计——成功与失败
/// 都是审计要覆盖的事件，`?` 直接往上抛就记不到了。
fn write_target(raw: &str, content: &str) -> Result<Json<serde_json::Value>> {
    let file = validate_abs(raw)?;
    // 写入与删除同一道可用性保护：把 `C:\Windows` 本身整个覆盖掉
    // 与 `remove_dir_all` 一样不可撤销（子目录不拦，正常运维不受影响）
    if is_protected_root(&file) {
        return Err(AppError::BadRequest(format!(
            "拒绝写入受保护的根目录: {}",
            file.display()
        )));
    }
    // 目标类型闸：FIFO/设备/目录在 create 时阻塞或打进设备（第九轮 W-2）
    ensure_writable_file_target(&file)?;
    std::fs::write(&file, content.as_bytes())
        .map_err(|e| AppError::Internal(format!("写入失败: {e}")))?;
    Ok(Json(json!({ "ok": true, "bytes": content.len() })))
}

/// `POST /api/panel/files/rename` —— 重命名 / 移动（JSON: from / to）。
///
/// 审计 L-m：移动（含跨目录）是不可逆操作，成功与失败都记一行。
pub async fn rename(
    Payload(body): Payload,
    RawRequest(req): RawRequest,
) -> Result<Json<serde_json::Value>> {
    let v: serde_json::Value = serde_json::from_slice(&body)
        .map_err(|_| AppError::BadRequest("请求体不是合法 JSON".into()))?;
    let from = v["from"].as_str().unwrap_or_default().to_string();
    let to = v["to"].as_str().unwrap_or_default().to_string();
    let outcome = rename_target(&from, &to);
    crate::audit::record(
        &req,
        "files.rename",
        &format!("from={from:?} to={to:?}"),
        &outcome,
    );
    outcome
}

/// 实际的重命名路径（校验 → 保护根 → 存在性 → 落盘）。
fn rename_target(from: &str, to: &str) -> Result<Json<serde_json::Value>> {
    let from = validate_abs(from)?;
    let to = validate_abs(to)?;
    // rename 原先没有任何保护根检查：`/etc → /etc.bak` 在 root 下可以直接
    // 得手（Windows 系统目录多半被锁失败，Linux root 下则是真实的破坏）
    for (label, p) in [("源", &from), ("目标", &to)] {
        if is_protected_root(p) {
            return Err(AppError::BadRequest(format!(
                "拒绝重命名受保护的根目录（{label}）: {}",
                p.display()
            )));
        }
    }
    if !from.exists() {
        return Err(AppError::NotFoundMsg(format!(
            "源不存在: {}",
            from.display()
        )));
    }
    if to.exists() {
        return Err(AppError::Conflict(format!("目标已存在: {}", to.display())));
    }
    std::fs::rename(&from, &to).map_err(|e| AppError::Internal(format!("重命名失败: {e}")))?;
    Ok(Json(
        json!({ "ok": true, "from": from.to_string_lossy(), "to": to.to_string_lossy() }),
    ))
}

/// `POST /api/panel/files/delete` —— 删除（JSON: paths[]）。
///
/// 三道闸：路径校验 → 保护根 → 存在性。删除是不可逆操作，所以**整批要么全成功
/// 要么整体失败**（先把每个都验完再动手），避免删到一半失败留下半套状态。
///
/// 审计 L-m：整批的去向记一行（成功与失败都记；路径列表有上界，见
/// [`crate::audit`] 的行长约束——超长 detail 会被截断，操作者与结果不丢）。
pub async fn delete(
    Payload(body): Payload,
    RawRequest(req): RawRequest,
) -> Result<Json<serde_json::Value>> {
    let v: serde_json::Value = serde_json::from_slice(&body)
        .map_err(|_| AppError::BadRequest("请求体不是合法 JSON".into()))?;
    let arr = v["paths"]
        .as_array()
        .ok_or_else(|| AppError::BadRequest("缺少 paths 数组".into()))?;
    let paths: Vec<String> = arr
        .iter()
        .map(|it| it.as_str().unwrap_or_default().to_string())
        .collect();

    let outcome = delete_targets(&paths);
    crate::audit::record(
        &req,
        "files.delete",
        &format!("count={} paths={paths:?}", paths.len()),
        &outcome,
    );
    outcome
}

/// 实际的删除路径（逐个校验 → 保护根 → 存在性 → 整批删除）。
fn delete_targets(paths: &[String]) -> Result<Json<serde_json::Value>> {
    // 先全部校验
    let mut targets: Vec<PathBuf> = Vec::with_capacity(paths.len());
    for raw in paths {
        let p = validate_abs(raw)?;
        if is_protected_root(&p) {
            return Err(AppError::BadRequest(format!(
                "拒绝删除受保护的根目录: {}",
                p.display()
            )));
        }
        if !p.exists() {
            return Err(AppError::NotFoundMsg(format!("不存在: {}", p.display())));
        }
        targets.push(p);
    }

    // 全部通过后才动手
    for p in &targets {
        let md = std::fs::symlink_metadata(p);
        let is_dir = md.as_ref().map(|m| m.is_dir()).unwrap_or(false);
        let r = if is_dir {
            std::fs::remove_dir_all(p)
        } else {
            std::fs::remove_file(p)
        };
        if let Err(e) = r {
            return Err(AppError::Internal(format!(
                "删除 {} 失败: {e}",
                p.display()
            )));
        }
    }
    Ok(Json(json!({ "ok": true, "deleted": targets.len() })))
}
