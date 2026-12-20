//! 静态资源引擎：把 `web/` 目录（Vue / Vite / Next.js export / 纯静态构建产物）挂到 `/`。
//!
//! 能力：多目录挂载、路径安全校验、索引与 SPA 回退、MIME 推断、
//! 条件请求（ETag / Last-Modified → 304、If-Match → 412）、`Cache-Control` 分策略、
//! Range（206 / 416）、预压缩变体（`.br` / `.gz`，`Precompressed::{Off,On,Always}`
//! 对应 nginx `gzip_static off|on|always`）与内存命中动态压缩、
//! 小文件内存缓存、可选目录列表。
//!
//! 安全边界（必须全部满足才允许读取）：
//! - 分段拒绝 `.`、`..`、含 `:` 的段（阻断 `C:` / 备用数据流 / 设备名）；
//! - percent 解码后仍要再校验一次（阻断 `%2e%2e%2f`）；
//! - 路径中出现 NUL 直接拒绝；
//! - 默认拒绝 `.` 开头的隐藏文件与 `node_modules`、`target`、`.git`；
//! - 最终 `canonicalize` 后必须仍在挂载根内（阻断符号链接逃逸）。
//!
//! 目录列表（`dir_listing`，默认关闭）：列出**被请求的那个目录**——无索引文件的
//! 子目录同样能列，标题/链接基址取实际请求路径；列表页是即时生成的表示，恒不携带
//! `ETag` / `Last-Modified` / `Accept-Ranges`（用目录 mtime 做校验器会在内容变化时
//! 产生错误的 304）。条目名与请求路径都会做 HTML 转义，防止带特殊字符的文件名构成
//! 存储型/反射型 XSS。
//!
//! ## 已验证查询缓存（热点路径）
//!
//! 请求进来先查两级条目，命中后**除了按配置复核指纹的那一次之外不做任何磁盘探测**：
//!
//! 1. `URL 路径 → Target`（已验证的磁盘目标：canonical 路径 + 指纹 + 可压缩位 +
//!    预压缩变体存在性 + 三个表示槽）。
//! 2. `canonical 磁盘路径(+ NUL 编码后缀) → Rep`（已验证的表示：报体字节 + 完整固定
//!    响应头 + 预生成 ETag 文本）。槽位里存的就是这个 `Arc<Rep>`，所以热路径连第二次
//!    哈希查找都不做。
//!
//! **条目只能由完整安全管线产生**：`Target` 只在 `resolve_target`（分段校验 + 禁用名 +
//! 索引探测）与 `cache_key`（`canonicalize` → `starts_with(挂载根)` 包含性检查）都通过
//! 之后才写入，因此查询缓存不可能变成"绕过校验去服务越界路径"的通道 —— 未命中、403、
//! 404、301、目录列表这些判定**一律不缓存**（负结果不缓存，新建文件立即生效）。
//!
//! ## 失效与新鲜度
//!
//! - **默认（`revalidate_after` = 0）**：每次命中都对本文件做一次 `metadata`，比对
//!   `Fingerprint{size, mtime}`；不一致就丢掉该 URL 条目连同它的表示，回落完整管线
//!   重新解析、重新校验、重新读盘 —— 对外可见的"文件改了立刻生效"与原实现一致。
//! - **`ServeDir::revalidate_after(Duration)`**：显式用"最长 N 时间可能读到旧字节"
//!   换掉那一次 `metadata`。默认关闭；没有配置文件/环境变量入口（AGENTS.md §4-3）。
//! - **`ServeDir::invalidate(path)`**：按磁盘路径（或其所在目录）立即失效；
//!   `invalidate_all()` 全清。部署脚本/热重载用它。
//! - **`preload_all()`**：预热表示字节（identity 键 + 固定头部），首个请求仍解析一次
//!   目标，但不再读盘。
//! - 指纹就是 `size + mtime 秒`（HTTP 校验器的精度）。**同尺寸且同一秒内的改写**在原
//!   实现里同样不会被发现：内存条目命中前只比对 `entry.fp == 当前指纹`，相等就直接出库
//!   旧字节。本缓存沿用**完全相同**的判定（`端到端 static_e2e::out_of_band_rewrite_is_visible_on_next_request`
//!   把这条口径钉住了），因此没有引入新的陈旧窗口。要更强的即时性就用 `invalidate` /
//!   `invalidate_all`（部署脚本、热重载），或按惯例给产物带内容哈希 + `immutable`。
//! - 预压缩变体的**存在性**按条目缓存（不再每请求探测），所以"事后往目录里补一个
//!   `.br`"要等条目重建才生效——只影响选哪种编码，不影响字节正确性。

mod embedded;

pub use embedded::{EmbeddedAsset, EmbeddedFs};

pub mod cache;
pub mod media;
pub mod mem_cache;
pub mod mime_db;
pub mod range;

use std::borrow::Cow;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use bytes::{Bytes, BytesMut};

use xorevia_core::Result;
use xorevia_core::context::BoxFuture;
use xorevia_core::error::AppError;
use xorevia_core::http::headers::{HeaderMap, HeaderName, KnownHeader};
use xorevia_core::http::{Body, FileBody, IntoResponse, Method, Request, Response, StatusCode};
use xorevia_core::util::clock;
use xorevia_core::util::str::push_u64;

use cache::{CachePolicy, Fingerprint};
use mem_cache::Lru;

/// SPA 回退策略。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SpaMode {
    /// 未命中即 404（多页站点/资源型目录适用）
    NotFound,
    /// 无扩展名的路径回 `<root>/index.html`（Vue Router / React Router history 模式）
    Index,
    /// 指定文件回退（如 `next.html`、`app/index.html`）
    File(String),
}

/// `try_files` 的一个候选条目（nginx `try_files file ... uri|=code` 的静态侧子集）。
#[derive(Clone, Debug, PartialEq, Eq)]
enum TryFile {
    /// `$uri`：请求路径本身（命中文件，或命中带索引文件的目录）
    Uri,
    /// `$uri/`：请求路径作为目录（索引文件 / 目录列表）
    UriDir,
    /// `$uri` 加后缀（如 `$uri.html`）—— SPA 的「干净 URL → 静态页」写法
    UriSuffix(String),
    /// 字面路径（`/index.html`，以挂载根为基）
    Literal(String),
    /// `=code`：直接以该状态码结束（只允许是最后一项）
    Status(u16),
}

impl TryFile {
    /// 解析一个候选。`=code` 必须由调用方确认是最后一项（nginx 同样只允许放在末尾）。
    fn parse(raw: &str) -> std::result::Result<TryFile, TryFilesError> {
        let item = raw.trim();
        if item.is_empty() {
            return Err(TryFilesError::BadItem(raw.to_string()));
        }
        if let Some(code) = item.strip_prefix('=') {
            let code: u16 = code
                .parse()
                .map_err(|_| TryFilesError::BadItem(raw.to_string()))?;
            if !(100..=599).contains(&code) {
                return Err(TryFilesError::BadItem(raw.to_string()));
            }
            return Ok(TryFile::Status(code));
        }
        if item == "$uri" {
            return Ok(TryFile::Uri);
        }
        if item == "$uri/" {
            return Ok(TryFile::UriDir);
        }
        if let Some(suffix) = item.strip_prefix("$uri") {
            if !suffix.starts_with('/') {
                return Ok(TryFile::UriSuffix(suffix.to_string()));
            }
            return Err(TryFilesError::BadItem(raw.to_string()));
        }
        if item.starts_with('/') {
            // 字面路径同样受段校验约束（`..` / 反斜杠 / 控制字符一律拒绝）
            if item
                .split('/')
                .any(|seg| !seg.is_empty() && !xorevia_core::util::str::safe_path_segment(seg))
            {
                return Err(TryFilesError::BadItem(raw.to_string()));
            }
            // 静态引擎拿不到 `Facts`，无法展开末项里的变量。像
            // `/index.php?$query_string` 这样的常见写法必须**启动期拒绝**，
            // 否则会把 `$query_string` 当成字面查询串发出去（错得无声无息）。
            // 字面查询串（`/fallback?x=1`）保留，原样交给内部跳转。
            if item.contains('$') {
                return Err(TryFilesError::BadItem(raw.to_string()));
            }
            return Ok(TryFile::Literal(item.to_string()));
        }
        // 相对路径与变量（`$arg_*` 等）都不支持：静态引擎只认这几类候选，
        // 其它写法必须构造期报错，绝不猜。
        Err(TryFilesError::BadItem(raw.to_string()))
    }
}

/// 已解析的 `try_files` 候选链。
///
/// 解析与使用分开，是为了让"进程级配置"（独立版 TOML）能在**启动期**报错，
/// 而不是等到第一个请求才发现候选写错：`TryFiles::parse` 是唯一的入口，
/// [`ServeDir::try_files`] 只是它的便捷包装。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TryFiles(Vec<TryFile>);

impl TryFiles {
    /// 解析并校验候选链（规则见 [`ServeDir::try_files`]）。
    pub fn parse(items: &[&str]) -> std::result::Result<TryFiles, TryFilesError> {
        if items.is_empty() {
            return Err(TryFilesError::Empty);
        }
        let mut parsed = Vec::with_capacity(items.len());
        for (i, raw) in items.iter().enumerate() {
            let item = TryFile::parse(raw)?;
            if matches!(item, TryFile::Status(_)) && i + 1 != items.len() {
                return Err(TryFilesError::StatusNotLast);
            }
            parsed.push(item);
        }
        Ok(TryFiles(parsed))
    }

    /// 候选数量（含终止项）。
    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// `try_files` 配置错误。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TryFilesError {
    /// 空候选链：nginx 要求至少一个文件与一个回退项
    Empty,
    /// 候选写法不受支持（相对路径、未知变量、非法状态码、越界路径段）
    BadItem(String),
    /// `=code` 出现在中间：其后的候选永远不会被尝试
    StatusNotLast,
}

impl fmt::Display for TryFilesError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TryFilesError::Empty => write!(f, "try_files 至少需要一个候选"),
            TryFilesError::BadItem(item) => write!(f, "非法 try_files 候选: {item:?}"),
            TryFilesError::StatusNotLast => write!(f, "try_files 的 `=code` 只能是最后一项"),
        }
    }
}

impl std::error::Error for TryFilesError {}

/// 预压缩变体策略（nginx `gzip_static off|on|always`）。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Precompressed {
    /// 不探测 `.br` / `.gz`（nginx `gzip_static off`）。
    Off,
    /// 只在客户端接受该编码时使用（nginx `gzip_static on`，默认）。
    #[default]
    On,
    /// 只要有预压缩文件就发送，**不看** `Accept-Encoding`（nginx `gzip_static always`）。
    Always,
}

/// 目录列表的输出格式（nginx `autoindex_format html|xml|json|jsonp`，默认 `html`）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DirFormat {
    /// 人类可读的 HTML 列表（默认）。
    Html,
    /// JSON 数组，字段与 nginx 对齐：`name` / `type` / `size`（仅文件）/ `mtime`。
    Json,
    /// `<?xml version="1.0"?><list>…`，`<file size= mtime=>名字</file>` / `<directory mtime=>…`。
    Xml,
    /// JSONP：`callback(<json>);`，回调名取查询串的 `callback`（缺省回退 JSON）。
    Jsonp,
}

/// 表示槽位下标：identity / gzip / br。
///
/// 一个目标最多三个表示（有磁盘预压缩变体时协商恒返回 `None`，两者不会争同一个槽），
/// 用定长数组而不是 `HashMap`：热路径既不分配也不哈希。
const SLOT_IDENTITY: usize = 0;
const SLOT_GZIP: usize = 1;
const SLOT_BR: usize = 2;
const SLOTS: usize = 3;

/// 内容编码 → 槽位。`None` = 未知标签，绝不猜（宁可放弃缓存也要说对编码）。
fn slot_of(encoding: Option<&str>) -> Option<usize> {
    match encoding {
        None => Some(SLOT_IDENTITY),
        Some("gzip") => Some(SLOT_GZIP),
        Some("br") => Some(SLOT_BR),
        Some(_) => None,
    }
}

/// 已挂载根。
#[derive(Clone)]
struct Root {
    /// URL 前缀（`""` 表示根）
    prefix: String,
    dir: PathBuf,
    /// **挂载时**解析一次的 canonical 形式：包含性检查原先每请求做两次
    /// `canonicalize`（Windows 上是开句柄 + `GetFileInformationByHandle`），
    /// 而挂载根在进程生命周期内不会变。
    abs_dir: PathBuf,
    download: bool,
    /// 编译期嵌入的资源表。`Some` 时本根**完全不碰磁盘**（对外仍复用同一套响应
    /// 构造/缓存/协商/Range 语义），单文件二进制因此不依赖外部 `web/` 目录。
    embedded: Option<Arc<EmbeddedFs>>,
}

impl Root {
    fn new(url_prefix: &str, path: impl AsRef<Path>, download: bool) -> Root {
        let dir = path.as_ref().to_path_buf();
        // 目录还不存在时退回给定路径（与原实现的 `unwrap_or_else` 一致：
        // 包含性检查照样按字面路径判定，绝不因为解析失败而放行越界路径）。
        let abs_dir = dir.canonicalize().unwrap_or_else(|_| dir.clone());
        Root {
            prefix: normalize_prefix(url_prefix),
            dir,
            abs_dir,
            download,
            embedded: None,
        }
    }

    /// 挂载一份编译期嵌入的资源表。虚拟根路径只用于缓存键与日志，不做 `canonicalize`。
    fn embedded(url_prefix: &str, fs: Arc<EmbeddedFs>, download: bool) -> Root {
        Root {
            prefix: normalize_prefix(url_prefix),
            dir: PathBuf::from("/"),
            abs_dir: PathBuf::from("/"),
            download,
            embedded: Some(fs),
        }
    }
}

/// 嵌入资源解析结论（与磁盘侧 `Resolved` 一一对应）。
enum EmbeddedResolved<'a> {
    /// 目录缺尾斜杠 → 301。
    Redirect(String),
    /// 命中资源。
    File(&'a EmbeddedAsset),
    /// 未命中 → SPA 回退或 404。
    Miss,
}

/// `resolve_target` 的判定结果。
///
/// 把"命中目录但无索引文件"单列一支（携带**实际请求的目录**与其 URL 路径），
/// 是修复"目录列表恒列挂载根、且子目录根本列不出来"的关键：列表必须由这一支
/// 决定，而不是靠上层再猜 `rel.is_empty()`。
enum Resolved {
    /// 目录但请求缺尾斜杠：301 补斜杠，让资源基址与列表链接正确解析
    Redirect(String),
    /// 命中一个具体文件（含"目录命中索引文件"）；`fp` 来自**判定它是文件的那次**
    /// `metadata`，所以后续不再重复 stat（原实现同一文件要 stat 两到三次）。
    File { path: PathBuf, fp: Fingerprint },
    /// 命中目录且无索引文件：`dir` 为磁盘目录，`url_path` 为带尾斜杠的请求路径
    Listing { dir: PathBuf, url_path: String },
    /// `random_index` 选中的文件：**每次请求重新抽**，因此不得进 URL→目标缓存
    Random { path: PathBuf, fp: Fingerprint },
    /// 磁盘上未命中：交由 SPA 回退或 404
    Miss,
}

/// 冷路径的最终去向：普通解析与 `try_files` 候选链都归一到这一组。
enum TryOutcome {
    /// 直接成响应（`=code` 终止项）
    Response(Response),
    /// 目录补尾斜杠 301
    Redirect(String),
    /// 命中文件；`cacheable=false` 表示不得写入 URL→目标缓存（非首个候选 / 随机抽签）
    File {
        path: PathBuf,
        fp: Fingerprint,
        cacheable: bool,
    },
    /// 命中目录且无索引文件（仅在启用目录列表时才作为终态）
    Listing { dir: PathBuf, url_path: String },
    /// `try_files` 末项是 URI 且静态侧未命中：向上层请求一次内部跳转
    Internal(String),
    /// 全部候选落空
    Miss,
}

/// `try_files` 末项动态 URI 的内部跳转请求（放在**响应扩展**里）。
///
/// 静态引擎只有文件系统，拿不到整张路由表；没有对应端点就无法执行 nginx 的
/// "URI 改写后重新匹配 location"。因此把目标 URI 放进响应扩展，由 `xorevia::App`
/// 的派发器（与 `error_page` 同一套内部派发方式）重建一次内部 GET 再派发。
/// 单独使用 `ServeDir`（没有 App 派发器）时，这个响应就是普通的 404。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TryFilesRedirect(pub String);

/// 磁盘预压缩变体（同目录的 `file.br` / `file.gz`）。
#[derive(Clone)]
struct Variant {
    path: Arc<PathBuf>,
    fp: Fingerprint,
}

/// 一个**已验证的磁盘目标**（URL 路径 → 目标）。
///
/// 只有 `resolve_target` + `cache_key` 的包含性检查全部通过后才写入缓存，
/// 因此命中它已经等价于"重新跑一遍安全管线"。
struct Target {
    /// 实际服务的磁盘路径（canonical 形式；canonicalize 失败时为字面路径，与原实现一致）
    disk: Arc<PathBuf>,
    /// 建条目时的指纹
    fp: Fingerprint,
    /// 扩展名是否可压缩（MIME 表结论，建条目时算一次，取代每请求三遍线性扫描）
    compressible: bool,
    /// 文件名是否带内容哈希（`looks_hashed` 的结论，建条目时算一次）。
    /// 为真且引擎开了 `trust_hashed` 时**跳过每请求的指纹复核**（热路径零 syscall）。
    hashed: bool,
    /// targets 缓存键（入缓存时绑定；未入缓存的实例为空串，槽位回充时 no-op）。
    /// 槽位填进 `Arc<Rep>` 后要按它把钉住的表示体**回充**进预算（13 C-184）。
    cache_key: String,
    /// 最近一次通过元数据复核的时刻（`mem_cache::NEVER` = 还没复核过）
    checked_at: AtomicU64,
    /// 预压缩变体存在性：未填 = 未探测；`None` = 磁盘上没有；`Some` = 有（含其指纹）
    br: OnceLock<Option<Variant>>,
    gz: OnceLock<Option<Variant>>,
    /// 三个已构建表示的槽位（identity / gzip / br）
    slots: [OnceLock<Arc<Rep>>; SLOTS],
}

impl Target {
    fn new(disk: Arc<PathBuf>, fp: Fingerprint, compressible: bool, hashed: bool) -> Target {
        Target {
            disk,
            fp,
            compressible,
            hashed,
            cache_key: String::new(),
            // 建条目时刚做过元数据复核，所以从"现在"起算新鲜度
            checked_at: AtomicU64::new(mem_cache::clock_us()),
            br: OnceLock::new(),
            gz: OnceLock::new(),
            slots: [OnceLock::new(), OnceLock::new(), OnceLock::new()],
        }
    }

    /// 绑定 targets 缓存键：供槽位填满表示体之后把钉住的内存**回充**进预算。
    /// 只有真正入缓存的实例才绑定（未入缓存/嵌入式实例保持空串）。
    fn with_cache_key(mut self, key: String) -> Target {
        self.cache_key = key;
        self
    }

    /// 目标字节是否仍是建条目时那一份（只比指纹，不读报体）。
    fn unchanged(&self, md: &std::fs::Metadata) -> bool {
        Fingerprint::from_metadata(md).is_some_and(|fp| fp == self.fp)
    }

    /// `ttl_us = 0` 时恒为"不新鲜"（= 每请求复核指纹，默认口径）。
    fn fresh(&self, ttl_us: u64) -> bool {
        if ttl_us == 0 {
            return false;
        }
        let at = self.checked_at.load(Ordering::Relaxed);
        at != mem_cache::NEVER && mem_cache::clock_us().saturating_sub(at) < ttl_us
    }

    /// 变体路径的首次探测（存在性按条目缓存一次，不再每请求 stat 两遍）。
    ///
    /// `suffix` 是磁盘后缀（`br` / `gz`）；返回的 `Variant` 带自己的指纹，
    /// 因为预压缩文件是**独立文件**，校验器与 `Last-Modified` 都取自它。
    fn variant(
        &self,
        root: &Root,
        slot: &OnceLock<Option<Variant>>,
        suffix: &str,
    ) -> Option<Variant> {
        if let Some(known) = slot.get() {
            return known.clone();
        }
        let mut cand = self.disk.as_path().to_path_buf();
        let mut name = cand
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        name.push('.');
        name.push_str(suffix);
        cand.set_file_name(name);
        let found = (|| {
            let file = open_verified_file(&cand, &root.abs_dir).ok()?;
            let fp = Fingerprint::from_metadata(&file.metadata().ok()?)?;
            let path = cand.canonicalize().ok()?;
            Some(Variant {
                path: Arc::new(path),
                fp,
            })
        })();
        // 只缓存"有/没有"这个事实：`set` 失败说明并发探测已抢先，结果一致
        let _ = slot.set(found.clone());
        slot.get().and_then(|v| v.clone())
    }
}

/// 一个**已验证的表示**：某个磁盘文件在某个内容编码下的出库信息。
struct Rep {
    /// 该表示来自哪个文件（预压缩变体时是 `.br` / `.gz`，不是目标本体）
    path: Arc<PathBuf>,
    /// 该表示所属文件的指纹
    fp: Fingerprint,
    /// 强 ETag 文本（条件请求比较用；`W/` 只出现在头里）
    etag: String,
    /// 是否为服务器转换后的表示（动态压缩产物 → 弱校验器）
    weak: bool,
    /// 是否为磁盘预压缩变体（决定 Range 是被忽略还是可用）
    is_variant: bool,
    /// 报体字节；`None` = 超过单文件上限或策略禁止缓存，交给连接层分段流式发送
    body: Option<Bytes>,
    /// 固定响应头：**含 `Content-Length`**（指纹带 size，条目有效期内长度不会变），
    /// 因此热路径不再逐字段拼接、也不再 `format!` 日期与 ETag。
    headers: HeaderMap,
    /// 304 用的头部（惰性构建：去掉 `Content-Length` / `Content-Encoding` / `Content-Type`）
    h304: OnceLock<HeaderMap>,
    /// `Content-Disposition`（仅下载挂载会用到；按表示来源文件名惰性生成）
    disposition: OnceLock<Bytes>,
}

/// 选定表示的描述。
struct Want {
    /// 槽位
    slot: usize,
    /// 来源文件
    path: Arc<PathBuf>,
    /// 该文件的指纹（变体用自己的元数据）
    fp: Fingerprint,
    /// `cache_key` 里的编码后缀：只有**动态压缩**产物带后缀（变体是独立磁盘路径）
    key_enc: Option<&'static str>,
    /// 响应里的 `Content-Encoding`
    header_enc: Option<&'static str>,
    weak: bool,
    is_variant: bool,
}

#[derive(Clone)]
struct EngineConfig {
    index_names: Vec<String>,
    spa: SpaMode,
    deny_prefixes: Vec<String>,
    /// 不接管的路径前缀（如 `/api`）：这些路径未命中时返回 404 而不是 SPA 壳页
    excluded_prefixes: Vec<String>,
    memory_cache_bytes: usize,
    max_memory_file: u64,
    cache_policy: Option<CachePolicy>,
    mime_overrides: Vec<(String, String)>,
    dir_listing: bool,
    dir_exact_size: bool,
    precompressed: Precompressed,
    min_compress_bytes: usize,
    quality: u32,
    /// 指纹复核窗口（0 = 每请求复核一次，与原实现同样新鲜）
    revalidate_after: Duration,
    /// 是否信任"内容哈希文件名"从而跳过每请求的指纹复核（默认关，见
    /// [`ServeDir::trust_hashed_filenames`]）。
    trust_hashed: bool,
    /// `try_files` 候选链（空 = 不启用）
    try_files: Vec<TryFile>,
    /// 目录无索引文件时随机挑一个文件（nginx `random_index on`）
    random_index: bool,
    /// 目录列表格式（nginx `autoindex_format`）
    dir_format: DirFormat,
    /// 单次请求最多服务多少个 Range 区间（nginx `max_ranges`；0 = 完全忽略 Range）
    max_ranges: usize,
    /// 是否生成/发送 `ETag`（nginx `etag off` 关闭；默认开）。
    ///
    /// 关闭后仍保留 `Last-Modified` 与 `If-Modified-Since` 语义；
    /// `If-None-Match` 因为服务端没有标签而按 RFC 走 200。
    etag: bool,
    /// 显式 `gzip_types` 白名单（nginx 语义）；`None` = 沿用按扩展名的内建判定。
    compress_types: Option<Vec<String>>,
    /// 目录列表时间是否按本地时区显示（nginx `autoindex_localtime`；默认关 = UTC）。
    ///
    /// 零 unsafe 约束下无法直接取系统时区，因此本地时区偏移由
    /// [`ServeDir::dir_tz_offset_minutes`] 显式给出；未给时与 UTC 等价。
    dir_localtime: bool,
    /// 本地时区相对 UTC 的分钟偏移（仅 `dir_localtime` 开启时参与展示）。
    dir_tz_offset_minutes: i32,
    /// `.flv` 伪流式（nginx `flv`）：`?start=<字节偏移>` 时补 13 字节 FLV 头再切片。
    flv: bool,
    /// `.mp4/.m4v/.m4a/.mov` 伪流式（nginx `mp4`）：`?start=<秒>` 时重组 moov + mdat。
    mp4: bool,
}

impl Default for EngineConfig {
    fn default() -> EngineConfig {
        EngineConfig {
            index_names: vec!["index.html".to_string()],
            spa: SpaMode::Index,
            deny_prefixes: vec![
                ".".to_string(),
                "node_modules".to_string(),
                "target".to_string(),
            ],
            excluded_prefixes: Vec::new(),
            memory_cache_bytes: 64 * 1024 * 1024,
            max_memory_file: 512 * 1024,
            cache_policy: None,
            mime_overrides: Vec::new(),
            dir_listing: false,
            dir_exact_size: true,
            precompressed: Precompressed::On,
            min_compress_bytes: 1024,
            quality: 6,
            revalidate_after: Duration::ZERO,
            trust_hashed: false,
            try_files: Vec::new(),
            random_index: false,
            dir_format: DirFormat::Html,
            max_ranges: range::MAX_RANGES,
            etag: true,
            compress_types: None,
            dir_localtime: false,
            dir_tz_offset_minutes: 0,
            flv: false,
            mp4: false,
        }
    }
}

impl EngineConfig {
    /// 该文件是否参与动态压缩。
    ///
    /// `compress_types == None` 时沿用内建"按扩展名判可压缩"的口径；
    /// 显式设置后按 nginx `gzip_types` 语义：`text/html` 永远压缩，其余命中
    /// 白名单（支持 `*`、`text/*` 这类通配）才压缩。
    fn compressible(&self, path: &str) -> bool {
        let Some(types) = &self.compress_types else {
            return mime_db::is_compressible_ext(path);
        };
        let kind = mime_db::classify(path, &self.mime_overrides);
        let base = kind
            .content_type
            .split(';')
            .next()
            .unwrap_or(&kind.content_type)
            .trim();
        if base.eq_ignore_ascii_case("text/html") {
            return true;
        }
        types.iter().any(|p| mime_matches(p, base))
    }
}

/// 目录列表时间：nginx HTML 口径 `07-Nov-2026 12:34`（UTC 或显式偏移）。
fn autoindex_time(secs: i64, offset_minutes: i32) -> String {
    let shifted = secs + i64::from(offset_minutes) * 60;
    let http = clock::format_http_date(shifted); // `Thu, 01 Jan 1970 00:00:00 GMT`
    let parts: Vec<&str> = http.split(' ').collect();
    if parts.len() < 5 {
        return http;
    }
    format!(
        "{}-{}-{} {}",
        parts[1],
        parts[2],
        parts[3],
        parts[4].get(..5).unwrap_or(parts[4])
    )
}

/// `gzip_types` 的 MIME 匹配：支持 `*`（任意）、`text/*`（前缀）与精确匹配。
fn mime_matches(pattern: &str, content_type: &str) -> bool {
    let pattern = pattern.trim();
    if pattern == "*" {
        return true;
    }
    if let Some(prefix) = pattern.strip_suffix('*') {
        return content_type
            .get(..prefix.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(prefix));
    }
    pattern.eq_ignore_ascii_case(content_type)
}

/// 静态资源服务句柄（可作为 `Handler` 直接挂到路由或 fallback）。
#[derive(Clone)]
pub struct ServeDir {
    roots: Arc<Vec<Root>>,
    cfg: Arc<EngineConfig>,
    /// URL 路径 → 已验证目标（读侧只有分片读锁）
    targets: Arc<Lru<Target>>,
    /// canonical 磁盘路径（+ NUL 编码后缀）→ 已验证表示
    reps: Arc<Lru<Rep>>,
    /// `watch` feature：持有文件监听器（必须保活，drop 即停止监听）。
    #[cfg(feature = "watch")]
    watchers: Arc<std::sync::Mutex<Vec<notify::RecommendedWatcher>>>,
}

/// 按**路径段**判断 `path` 是否落在 `prefix` 之下。
///
/// 不能用 `str::starts_with`：路由按段折叠空段（`xorevia-router` 的
/// `decoded.split('/').filter(|s| !s.is_empty())`），于是 `//api/nope` 会匹配不到
/// 任何 `/api/*` 路由、落进静态引擎，而 `"//api/nope".starts_with("/api")` 是
/// `false` —— 字面前缀匹配会把未命中的 API 路径放行成 200 壳页（第八轮 B-4，
/// C-2 不变量的同形态回归）。与 `xorevia-panel` 的 `guard::is_under` 是同一份口径。
fn path_under(path: &str, prefix: &str) -> bool {
    let mut want = prefix.split('/').filter(|s| !s.is_empty());
    let mut got = path.split('/').filter(|s| !s.is_empty());
    loop {
        match (want.next(), got.next()) {
            // prefix 的段全部按序命中 → path 在 prefix 之下（允许更长）
            (None, _) => return true,
            (Some(_), None) => return false,
            (Some(w), Some(g)) if w == g => continue,
            (Some(_), Some(_)) => return false,
        }
    }
}

impl ServeDir {
    pub fn new() -> ServeDir {
        ServeDir::from_cfg(EngineConfig::default(), Vec::new())
    }

    fn from_cfg(cfg: EngineConfig, roots: Vec<Root>) -> ServeDir {
        // 同一份内存预算切成"表示字节为主、目标条目为辅"：目标条目只占几十字节，
        // 但 SPA 深链会为每个 URL 各建一个，所以给它一个明确的小额度，超出由淘汰兜住。
        let bytes = cfg.memory_cache_bytes;
        let target_budget = bytes / 8;
        ServeDir {
            roots: Arc::new(roots),
            cfg: Arc::new(cfg),
            targets: Arc::new(Lru::new(target_budget)),
            reps: Arc::new(Lru::new(bytes - target_budget)),
            #[cfg(feature = "watch")]
            watchers: Arc::new(std::sync::Mutex::new(Vec::new())),
        }
    }

    /// 挂载一个目录到 URL 前缀（`"/"` 或 `"/docs"`）。
    pub fn dir(self, url_prefix: &str, path: impl AsRef<Path>) -> ServeDir {
        let mut roots = self.roots.iter().cloned().collect::<Vec<_>>();
        roots.push(Root::new(url_prefix, path, false));
        self.remount(roots)
    }

    /// 作为下载目录挂载（`Content-Disposition: attachment`）。
    pub fn download_dir(self, url_prefix: &str, path: impl AsRef<Path>) -> ServeDir {
        let mut roots = self.roots.iter().cloned().collect::<Vec<_>>();
        roots.push(Root::new(url_prefix, path, true));
        self.remount(roots)
    }

    /// 挂载一份**编译期嵌入**的资源表到 URL 前缀。
    ///
    /// 与 [`ServeDir::dir`] 的唯一差别是字节来源：本方法以后不从磁盘读，
    /// 所有响应语义（SPA / 方法策略 / 压缩 / 校验器 / Range / 内存缓存）共用同一份实现。
    /// 适合把前端产物直接编译进二进制，部署时不带 `web/` 目录。
    pub fn embedded_dir(self, url_prefix: &str, fs: Arc<EmbeddedFs>) -> ServeDir {
        let mut roots = self.roots.iter().cloned().collect::<Vec<_>>();
        roots.push(Root::embedded(url_prefix, fs, false));
        self.remount(roots)
    }

    /// 挂载集变了 = 同一 URL 可能改落到另一个根（前缀更长的那个），旧条目的判定
    /// 不再成立 → 结构变动时缓存整体重建（预算沿用当前配置，不静默改内存上限）。
    fn remount(self, roots: Vec<Root>) -> ServeDir {
        let cfg = self.cfg.clone();
        ServeDir::from_cfg((*cfg).clone(), roots)
    }

    fn with_cfg<F>(self, f: F) -> ServeDir
    where
        F: FnOnce(&mut EngineConfig),
    {
        let mut cfg = (*self.cfg).clone();
        f(&mut cfg);
        // 配置会改变判定结果（策略 / MIME 覆盖 / 回退 / 阈值…），缓存里的结论必须
        // 一起作废：留着一个"半个配置"的条目就是假开关。
        ServeDir::from_cfg(cfg, self.roots.iter().cloned().collect())
    }

    /// SPA 回退模式。
    pub fn spa_mode(self, mode: SpaMode) -> ServeDir {
        self.with_cfg(|c| c.spa = mode)
    }

    /// 索引文件名列表（按顺序探测）。
    pub fn index_names(self, names: &[&str]) -> ServeDir {
        self.with_cfg(|c| c.index_names = names.iter().map(|s| s.to_string()).collect())
    }

    /// 内存缓存总量（字节）。`0` 表示关闭（目标与表示都不缓存）。
    pub fn memory_cache(self, bytes: usize) -> ServeDir {
        self.with_cfg(|c| c.memory_cache_bytes = bytes)
    }

    /// 单个文件进入内存缓存的大小上限。
    pub fn max_memory_file(self, bytes: u64) -> ServeDir {
        self.with_cfg(|c| c.max_memory_file = bytes)
    }

    /// 固定 `Cache-Control` 策略（默认按路径自动选择）。
    pub fn cache_policy(self, policy: CachePolicy) -> ServeDir {
        self.with_cfg(|c| c.cache_policy = Some(policy))
    }

    /// 关闭自动 `Cache-Control`，交回业务控制。
    pub fn no_auto_cache_control(self) -> ServeDir {
        self.with_cfg(|c| c.cache_policy = Some(CachePolicy::NoStore))
    }

    /// 覆盖某扩展名的 MIME。
    pub fn override_mime(self, ext: &str, mime: &str) -> ServeDir {
        self.with_cfg(|c| {
            c.mime_overrides
                .push((ext.trim_start_matches('.').to_string(), mime.to_string()))
        })
    }

    /// 是否启用目录列表（默认关闭）。
    pub fn dir_listing(self, yes: bool) -> ServeDir {
        self.with_cfg(|c| c.dir_listing = yes)
    }

    /// 目录列表是否显示精确字节数；关闭后使用 K/M/G 等人类可读单位。
    pub fn dir_exact_size(self, yes: bool) -> ServeDir {
        self.with_cfg(|c| c.dir_exact_size = yes)
    }

    /// 目录列表时间是否按本地时区显示（nginx `autoindex_localtime`）。
    ///
    /// 零 unsafe 下不能直接读取系统时区：开启后请同时用
    /// [`ServeDir::dir_tz_offset_minutes`] 给出偏移，否则与 UTC 相同。
    pub fn dir_localtime(self, yes: bool) -> ServeDir {
        self.with_cfg(|c| c.dir_localtime = yes)
    }

    /// 本地时区相对 UTC 的分钟偏移（东八区为 `480`）。仅影响目录列表时间文本。
    pub fn dir_tz_offset_minutes(self, minutes: i32) -> ServeDir {
        self.with_cfg(|c| c.dir_tz_offset_minutes = minutes)
    }

    /// 是否优先使用同目录预压缩文件（`.br` / `.gz`，nginx `gzip_static on`）。
    pub fn precompressed(self, yes: bool) -> ServeDir {
        self.with_cfg(|c| {
            c.precompressed = if yes {
                Precompressed::On
            } else {
                Precompressed::Off
            }
        })
    }

    /// 预压缩变体策略（nginx `gzip_static off|on|always`）。
    pub fn precompressed_mode(self, mode: Precompressed) -> ServeDir {
        self.with_cfg(|c| c.precompressed = mode)
    }

    /// `gzip_static always`：有预压缩文件就发送，**忽略** `Accept-Encoding`。
    ///
    /// 只应在"客户端即使不声明也按已知编码解析"的受控链路里使用；普通浏览器
    /// 依赖 qvalue 协商，用默认的 [`Precompressed::On`]。
    pub fn precompressed_always(self, yes: bool) -> ServeDir {
        self.with_cfg(|c| {
            c.precompressed = if yes {
                Precompressed::Always
            } else {
                Precompressed::On
            }
        })
    }

    /// 是否发送 `ETag`（nginx `etag off` 关闭）。关闭后 `Last-Modified` 仍然生效。
    pub fn etag(self, yes: bool) -> ServeDir {
        self.with_cfg(|c| c.etag = yes)
    }

    /// `gzip_types` 白名单（nginx 语义）。
    ///
    /// 传入空列表时只剩 `text/html` 会被动态压缩；不调用本方法则沿用
    /// 内建的按扩展名判定（兼容既有部署）。
    pub fn compress_types(self, mimes: &[&str]) -> ServeDir {
        self.with_cfg(|c| {
            c.compress_types = Some(mimes.iter().map(|m| m.to_string()).collect());
        })
    }

    /// 动态压缩阈值与质量。
    pub fn compress_threshold(self, min_bytes: usize, quality: u32) -> ServeDir {
        self.with_cfg(|c| {
            c.min_compress_bytes = min_bytes;
            c.quality = quality;
        })
    }

    /// 拒绝的目录/文件前缀（默认含 `.`、`node_modules`、`target`）。
    pub fn deny_prefixes(self, prefixes: &[&str]) -> ServeDir {
        self.with_cfg(|c| c.deny_prefixes = prefixes.iter().map(|s| s.to_string()).collect())
    }

    /// 排除某些路径前缀（如 `"/api"`）：这些前缀下的未命中请求返回 404，
    /// 不会被 SPA 回退成 `index.html`——接口路由与前端共域时必需。
    pub fn exclude_prefix(self, prefix: &str) -> ServeDir {
        let p = prefix.to_string();
        self.with_cfg(|c| c.excluded_prefixes.push(p))
    }

    /// 指纹复核窗口：`Duration::ZERO`（默认）表示**每个请求**都对本文件做一次
    /// `metadata` 并比对 `Fingerprint{size, mtime}`，对外可见的新鲜度与原实现一致。
    ///
    /// 显式给一个非零窗口 = 用"最长 N 时间内可能读到旧字节"换掉那一次系统调用；
    /// 只适合带哈希命名的产物、或部署时会调 [`invalidate`](Self::invalidate) 的站点。
    /// 不提供配置文件 / 环境变量入口（AGENTS.md §4-3）。
    pub fn revalidate_after(self, window: Duration) -> ServeDir {
        self.with_cfg(|c| c.revalidate_after = window)
    }

    /// 信任"内容哈希文件名"：命中 [`mime_db::looks_hashed`] 的条目**跳过每请求的
    /// 指纹复核**（`revalidate_after` 的口径对它不再生效），代价见下。**默认关闭**。
    ///
    /// 为什么在语义上站得住：这类文件名把内容指纹编进了 URL（`app.a1b2c3.js`），
    /// 内容一变就是**另一个 URL**——同一个 URL 上的字节在构造上不会变。这正是
    /// [`CachePolicy::auto`] 已经据此下发 `Cache-Control: public, max-age=31536000,
    /// immutable` 的同一条推理：既然已经向客户端（以及中间缓存）承诺了这个 URL 的表示
    /// 在一整年内不需要回源校验，服务端自己反倒每请求回源核对一次磁盘，是自相矛盾的。
    ///
    /// **前提（调用方有责任确认）**：`CachePolicy::auto` 对哈希名下发的 `immutable`
    /// 是 **HTTP 层**的承诺，而本开关是**服务端磁盘层**的假设——两者相关但不等价。
    /// 若用 [`cache_policy`](Self::cache_policy) 覆盖成 `NoStore`/`MaxAge` 等（或
    /// [`no_auto_cache_control`](Self::no_auto_cache_control) 把自动头整个关掉），
    /// 哈希名就不再携带那份承诺了，此时开启本开关等于**单方面**假设文件名可信。
    /// 换言之：只有在"哈希名确实由构建工具按内容生成、且同名文件永远不会被原地覆盖"
    /// 的站点上才应开启。
    ///
    /// 收益是**结构性**的：命中该判定的资源在热路径上**零 syscall**（连那一次
    /// `metadata` 也省掉）。它是生产构建产物的主流形态（Vite / webpack 的
    /// `assets/*.<hash>.js` 全是），而 HTML 壳（`index.html`）不含哈希、仍走每请求复核，
    /// 所以"改 HTML 立刻生效"这条最常被依赖的新鲜度不会被削弱。
    ///
    /// **代价（必须显式知情）**：若有人违反该约定，把新内容写到**同名**哈希文件上，
    /// 这个 URL 会一直服务旧字节，直到进程重启或 [`invalidate`](Self::invalidate) /
    /// [`invalidate_all`](Self::invalidate_all) 被调用。注意这不是"新增"的失约——
    /// 同一个客户端此前已经因为 `immutable` 而不会回过源，中间缓存也不会；
    /// 开关只是让**服务端自己**保持与它已经做出的承诺一致。
    ///
    /// 不动任何安全不变量：路径穿越防线（`resolve_target` 分段校验 + `cache_key` 的
    /// `canonicalize` + 包含性检查）与缓存隔离（表示键）完全不受影响，本开关只影响
    /// "何时重新做一次指纹比对"。不提供配置文件 / 环境变量入口（AGENTS.md §4-3）。
    pub fn trust_hashed_filenames(self, yes: bool) -> ServeDir {
        self.with_cfg(|c| c.trust_hashed = yes)
    }

    /// `try_files` 候选链（nginx `try_files file ... uri|=code` 的静态侧子集）。
    ///
    /// 支持的候选写法只有四种 + 一种终止项，**其它写法在构造期报错**（绝不猜）：
    ///
    /// | 写法 | 含义 |
    /// |------|------|
    /// | `$uri` | 请求路径本身（文件，或带索引文件的目录） |
    /// | `$uri/` | 请求路径作为目录（索引文件 / 目录列表） |
    /// | `$uri.html` 等 | 请求路径追加后缀（干净 URL → 静态页） |
    /// | `/index.html` | 以挂载根为基的字面路径 |
    /// | `=404` | 直接以该状态码结束，**只能是最后一项** |
    ///
    /// 语义与 nginx 的差异（已登记在 agent/14 §4）：
    /// - 命中文件的候选即出库；全部落空时返回 404，**不再走 `spa_mode`**（try_files
    ///   就是内容处理器，最后的回退项自己写 `=404` 或 `/index.html`）；
    /// - 最后一项是字面 URI 且静态侧未命中时，返回带 [`TryFilesRedirect`] 扩展的 404；
    ///   经 `xorevia::App` 装配时由 App 派发器重建一次内部 GET（`InternalRedirect` +
    ///   最多 10 跳）重新过路由表——这就是 nginx 的内部重定向。单独使用本引擎时
    ///   仍表现为 404；
    /// - 只有**第一个**候选的命中会进 URL→目标缓存：后续候选一旦被缓存，前面哪天
    ///   出现的文件就永远轮不到它，这与 nginx 每请求逐个探测不一致。
    ///
    /// ```
    /// # use xorevia_static::ServeDir;
    /// // SPA：静态文件优先，否则回 index.html，再不行 404
    /// let dir = ServeDir::new()
    ///     .dir("/", "frontend/web")
    ///     .try_files(&["$uri", "$uri/", "/index.html", "=404"])
    ///     .expect("候选合法");
    /// # let _ = dir;
    /// ```
    pub fn try_files(self, items: &[&str]) -> std::result::Result<ServeDir, TryFilesError> {
        Ok(self.try_files_list(TryFiles::parse(items)?))
    }

    /// 用**已解析**的候选链配置（进程级配置在启动期解析一次，见 [`TryFiles::parse`]）。
    pub fn try_files_list(self, list: TryFiles) -> ServeDir {
        self.with_cfg(|c| c.try_files = list.0)
    }

    /// 目录请求随机挑一个文件返回（nginx `random_index on`）。
    ///
    /// - 与 nginx 一致，random_index **先于** index 模块：目录里有 `index.html`
    ///   也照样随机；autoindex 仍是最后手段；
    /// - 只挑**文件**，跳过 `.` 开头的隐藏项与 `deny_prefixes` 命中的名字；
    /// - 目录为空时退回未命中（沿用 `spa_mode` / 404 的既有口径）；
    /// - 每次请求重新抽（nginx 同样不缓存随机结果），因此随机命中的结果**不进**
    ///   URL→目标缓存；表示字节仍按磁盘路径缓存，不会重复读盘。
    pub fn random_index(self, yes: bool) -> ServeDir {
        self.with_cfg(|c| c.random_index = yes)
    }

    /// 目录列表格式（nginx `autoindex_format`）：`Html`（默认）/ `Json` / `Xml` / `Jsonp`。
    ///
    /// 三种机器格式与 nginx 的字段口径一致（`name` / `type` / `size` / `mtime`），
    /// 仍受 `dir_exact_size` 之外的排序参数（`?C=`/`?O=`）影响，但**不做** HTML 那一套
    /// 人类可读大小（JSON 里 `size` 恒为字节数）。
    pub fn dir_format(self, format: DirFormat) -> ServeDir {
        self.with_cfg(|c| c.dir_format = format)
    }

    /// 单次请求最多服务多少个 Range 区间（nginx `max_ranges`，默认 16；0 = 忽略 Range）。
    ///
    /// nginx 的语义是"超过上限就忽略 Range、返回 200 全量"，这里一致：超限不报错、
    /// 不截断，避免"半套区间"这种无法解释的响应。
    pub fn max_ranges(self, max: usize) -> ServeDir {
        self.with_cfg(|c| c.max_ranges = max)
    }

    /// `.flv` 伪流式（nginx `flv`）。
    ///
    /// `?start=<字节偏移>` 且偏移落在文件内时，按 nginx 口径返回
    /// `200` + `Content-Length = 13 + (size - start)`，报体是固定 13 字节 FLV 头
    /// 后接文件 `[start, size)`。其余请求（无 `start` / 偏移非法 / 偏移为 0）
    /// 保持正常静态服务。
    ///
    /// 与 nginx 的差异：nginx 的 `flv` 是 location 级开关，对**任意**文件生效；
    /// 本引擎没有 location 级配置，因此只对 `.flv` 后缀生效，避免与 `mp4` 或
    /// 普通资源交叉误伤（nginx 通常也是 `location ~ \.flv$ { flv; }` 用法）。
    pub fn flv(self, yes: bool) -> ServeDir {
        self.with_cfg(|c| c.flv = yes)
    }

    /// 媒体伪流式（nginx `mp4`）：`?start=<秒>` 时重组 `moov`（调整 `stco`/`co64`
    /// 偏移）并从关键帧所在的 `mdat` 位置起发送。
    ///
    /// 只对 `.mp4/.m4v/.m4a/.mov` 生效（同 [`ServeDir::flv`] 的差异说明）。
    /// 结构不支持时按 nginx 的 `NGX_DECLINED` 兜底：退回整文件 `200`。
    pub fn mp4(self, yes: bool) -> ServeDir {
        self.with_cfg(|c| c.mp4 = yes)
    }

    /// 挂载点数量。
    pub fn mounts(&self) -> usize {
        self.roots.len()
    }

    /// 缓存命中率（`Some` 表示启用内存缓存）。
    ///
    /// 口径：`len/used` 取表示缓存（报体字节都在那儿），命中率取目标缓存（=请求级，
    /// 与原实现的"内存命中率"同义）。
    pub fn cache_stats(&self) -> Option<(usize, usize, f64)> {
        if self.cfg.memory_cache_bytes == 0 {
            return None;
        }
        Some((
            self.reps.len(),
            self.reps.used(),
            (self.targets.hit_ratio() * 10000.0).round() / 10000.0,
        ))
    }

    /// 预热：把挂载目录下所有可缓存文件读入内存（小站部署后调用可让首个请求即命中）。
    ///
    /// 存的是**完整表示**（identity 键 + 固定响应头）；目标条目仍要等首个请求解析一次，
    /// 但那时不再读盘。
    pub fn preload_all(&self) -> Result<usize> {
        let mut loaded = 0usize;
        for root in self.roots.iter() {
            // 嵌入根的资源字节在二进制里，`dir`/`abs_dir` 是虚拟路径 "/"；
            // 若照常遍历就会 read_dir 宿主根目录读盘（甚至缓存无关文件）。
            // 嵌入根不参与磁盘预热——它本来就已经"全在内存"。
            if root.embedded.is_some() {
                continue;
            }
            if !root.dir.exists() {
                continue;
            }
            let mut stack = vec![root.dir.clone()];
            while let Some(dir) = stack.pop() {
                let entries =
                    std::fs::read_dir(&dir).map_err(|e| AppError::Internal(e.to_string()))?;
                for entry in entries {
                    let entry = entry.map_err(|e| AppError::Internal(e.to_string()))?;
                    let path = entry.path();
                    let ft = entry
                        .file_type()
                        .map_err(|e| AppError::Internal(e.to_string()))?;
                    if ft.is_dir() {
                        if self.is_denied(&path, &dir) {
                            continue;
                        }
                        stack.push(path);
                        continue;
                    }
                    if !ft.is_file() || self.is_denied(&path, &dir) {
                        continue;
                    }
                    if entry
                        .metadata()
                        .map_err(|e| AppError::Internal(e.to_string()))?
                        .len()
                        > self.cfg.max_memory_file
                    {
                        continue;
                    }
                    let (bytes, fp) = ServeDir::read_regular_capped(
                        &path,
                        &root.abs_dir,
                        self.cfg.max_memory_file,
                    )
                        .map_err(|e| AppError::Internal(e.to_string()))?;
                    // 包含性检查顺带完成（越界 = 失败关闭）
                    let key = self.cache_key(root, &path, None)?;
                    // 预热只可能存原始字节 → identity 键（无编码后缀），
                    // 与动态压缩的后缀键天然隔离。
                    let rep = self.build_rep(
                        Arc::new(path),
                        fp,
                        None,
                        Some(Bytes::from(bytes)),
                        false,
                        false,
                    )?;
                    let charge = rep_charge(&rep);
                    self.reps.insert(key, rep, charge);
                    loaded += 1;
                }
            }
        }
        Ok(loaded)
    }

    /// 使某路径（或其所在目录）的缓存失效。
    ///
    /// 两级都要清：表示按 canonical 磁盘路径匹配，目标按 URL **或**磁盘路径匹配 ——
    /// URL 键里不含磁盘路径，只清一边的话旧指纹的条目会继续出库。
    pub fn invalidate(&self, path: &Path) {
        let needle = path.to_string_lossy().to_string();
        self.reps.retain(|key, _rep| !key.contains(&needle));
        self.targets
            .retain(|key, t| !key.contains(&needle) && !t.disk.to_string_lossy().contains(&needle));
    }

    /// 清空全部缓存（部署 / 热重载后一次性生效）。
    pub fn invalidate_all(&self) {
        self.reps.clear();
        self.targets.clear();
    }

    /// 监听已挂载的磁盘目录，文件变更时精准失效相关缓存条目（需 `watch` feature）。
    ///
    /// 幂等：重复调用不会重复注册监听器。嵌入根（`embedded_dir`）不碰磁盘，跳过。
    /// 监听器必须随 `ServeDir` 存活——它存在 `self.watchers` 里，drop 即停。
    /// 失败只返回错误，调用方可选择忽略（退化为手动 `invalidate`）。
    #[cfg(feature = "watch")]
    pub fn watch(&self) -> std::io::Result<()> {
        use notify::Watcher;
        let mut installed = self
            .watchers
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if !installed.is_empty() {
            return Ok(());
        }
        // 先收集到局部集合：任一 root 失败时不能留下“已部分成功”的共享状态，
        // 否则下次重试会被 `!installed.is_empty()` 短路，失败 root 永远漏监听。
        let mut watchers = Vec::new();
        for root in self.roots.iter() {
            if root.embedded.is_some() {
                continue;
            }
            let reps = Arc::clone(&self.reps);
            let targets = Arc::clone(&self.targets);
            let mut w = notify::recommended_watcher(
                move |res: notify::Result<notify::Event>| {
                    let Ok(event) = res else { return };
                    for p in &event.paths {
                        let needle = p.to_string_lossy().to_string();
                        if needle.is_empty() {
                            continue;
                        }
                        reps.retain(|k, _| !k.contains(&needle));
                        targets.retain(|k, t| {
                            !k.contains(&needle)
                                && !t.disk.to_string_lossy().contains(&needle)
                        });
                    }
                },
            )
            .map_err(std::io::Error::other)?;
            w.watch(&root.abs_dir, notify::RecursiveMode::Recursive)
                .map_err(std::io::Error::other)?;
            watchers.push(w);
        }
        *installed = watchers;
        Ok(())
    }

    // ---------------------------------------------------------------------
    // 请求处理
    // ---------------------------------------------------------------------

    /// 处理一个静态资源请求。
    pub async fn serve(&self, req: &Request) -> Response {
        // percent 解码只做**一次**（原实现 `serve` 与 `serve_inner` 各解一遍，
        // 后者还无条件 `into_owned()`，即使 `Cow` 是借用的也照分配）。
        let path = req.uri().decoded_path();
        // 排除前缀（如 /api）直接 404，避免接口未命中时返回 SPA 壳页。
        // 必须**按段**比较：路由侧把空段折叠掉了，`//api/nope` 会落进静态引擎，
        // 而 `"//api/nope".starts_with("/api")` 是 false —— 字面前缀匹配会让
        // 未命中的 API 路径回 200 壳页（第八轮 B-4，C-2 不变量的同形态回归）。
        if self
            .cfg
            .excluded_prefixes
            .iter()
            .any(|p| path_under(&path, p.as_str()))
        {
            return AppError::NotFoundMsg(format!("接口不存在: {path}")).into_response();
        }
        // 方法策略：静态资源只对 GET/HEAD/OPTIONS 有意义。
        // 没有这一层，`POST /index.html` 这类请求也会拿到 200 + 页面。
        if let Some(resp) = self.method_guard(req) {
            return resp;
        }
        match self.serve_inner(req, &path).await {
            Ok(resp) => resp,
            Err(e) => e.into_response(),
        }
    }

    /// 返回 `Some` 表示该方法的请求不应读盘：
    /// - `OPTIONS`（含 `OPTIONS *`）一律 204 + `Allow`，不探测磁盘；
    /// - 其余非 GET/HEAD 方法 405 + `Allow`；
    /// - `GET/HEAD *` 的星号形式不是有效资源路径 → 400。
    fn method_guard(&self, req: &Request) -> Option<Response> {
        let m = req.method();
        if *m == Method::Get || *m == Method::Head {
            return if req.uri().is_star() {
                Some(
                    AppError::BadRequest("星号形式请求目标（`*`）仅适用于 OPTIONS".into())
                        .into_response(),
                )
            } else {
                None
            };
        }
        if *m == Method::Options {
            let mut resp = Response::builder().status(StatusCode::NO_CONTENT).finish();
            resp.headers_mut()
                .insert(KnownHeader::Allow, "GET, HEAD, OPTIONS");
            return Some(resp);
        }
        Some(
            AppError::MethodNotAllowed {
                allow: vec!["GET", "HEAD", "OPTIONS"],
            }
            .into_response(),
        )
    }

    async fn serve_inner(&self, req: &Request, path: &str) -> Result<Response> {
        if path.contains('\0') {
            return Err(AppError::BadRequest("路径含非法字符".into()));
        }
        let root = match self.match_root(path) {
            Some(r) => r,
            None => return Err(AppError::NotFound),
        };
        let rel = path[root.prefix.len()..].trim_start_matches('/');

        // 编译期嵌入的根：字节全在二进制里，走专用入口。下面的表示构造/协商/
        // 校验器/Range/缓存与磁盘路径共用同一份实现，只有"从哪里取字节"分叉。
        if let Some(fs) = root.embedded.clone() {
            return self.serve_embedded(req, root, &fs, path, rel).await;
        }

        // ① 已验证查询缓存：命中则跳过全部路径解析与 canonicalize
        let target = match self.fast_target(path) {
            Some(t) => t,
            // ② 未命中：跑完整管线（含全部安全校验），并把它的**判定结果**写入缓存
            None => match self.cold_target(root, path, rel, req.query()).await? {
                Cold::Response(resp) => return Ok(resp),
                Cold::Target(t) => t,
            },
        };

        // ③ 选定表示（预压缩变体存在性按条目缓存；协商结论与缓存键同源）
        let want = self.negotiate(req, root, &target)?;
        let (rep, from_memory) = self.ensure_rep(root, &target, &want).await?;

        // ④ 出库：前置条件 / 304 / Range / 报体，头部全部来自条目里预生成的那份
        let mut resp = self.respond(req, root, &target, &rep, from_memory)?;
        // `$request_filename`：报**原文件**路径（预压缩变体也报原文件，与 nginx
        // 的 `root + uri` 口径一致，而不是 `.br` / `.gz` 的旁路路径）
        resp.extensions_mut()
            .insert(xorevia_core::context::RequestFilename(
                target.disk.to_string_lossy().into_owned(),
            ));
        Ok(resp)
    }

    // ---------------------------------------------------------------------
    // 编译期嵌入后端
    //
    // 与磁盘后端共用 negotiate / build_rep_with / respond / Range 的全部语义；
    // 只有"字节从哪里来"分叉。嵌入资源不可变，因此省掉每请求 stat 与 mtime 复核。
    // ---------------------------------------------------------------------

    /// 解析相对路径到嵌入资源表。
    fn resolve_embedded<'a>(
        &self,
        root: &Root,
        fs: &'a EmbeddedFs,
        rel: &str,
    ) -> Result<EmbeddedResolved<'a>, AppError> {
        if rel.contains('\0') {
            return Err(AppError::BadRequest("路径含 NUL".into()));
        }
        // 段校验与磁盘侧完全同一口径：空段折叠，非法段/禁用名一律拒绝。
        let mut cleaned = String::with_capacity(rel.len());
        for seg in rel.split('/') {
            if seg.is_empty() {
                continue;
            }
            if !xorevia_core::util::str::safe_path_segment(seg) {
                return Err(AppError::Forbidden(format!("非法路径段: {seg}")));
            }
            if self.is_denied_name(seg) {
                return Err(AppError::Forbidden(format!("禁止访问: {seg}")));
            }
            cleaned.push('/');
            cleaned.push_str(seg);
        }
        let rel_path = cleaned.trim_start_matches('/');
        if rel_path.is_empty() || fs.has_dir(rel_path) {
            // 目录：缺尾斜杠先补，保证相对资源基址正确（与磁盘侧一致）。
            if !rel.is_empty() && !rel.ends_with('/') {
                let loc = strip_query_only(&format!("{}{}/", root.prefix, rel_path));
                return Ok(EmbeddedResolved::Redirect(loc));
            }
            for idx in &self.cfg.index_names {
                let candidate = if rel_path.is_empty() {
                    format!("/{idx}")
                } else {
                    format!("/{rel_path}/{idx}")
                };
                if let Some(asset) = fs.get(&candidate) {
                    return Ok(EmbeddedResolved::File(asset));
                }
            }
            return Ok(EmbeddedResolved::Miss);
        }
        if let Some(asset) = fs.get(&format!("/{rel_path}")) {
            return Ok(EmbeddedResolved::File(asset));
        }
        Ok(EmbeddedResolved::Miss)
    }

    /// SPA 回退，与磁盘侧 `spa_fallback` 同口径：带扩展名的请求不回退。
    fn embedded_spa<'a>(&self, fs: &'a EmbeddedFs, rel: &str) -> Option<&'a EmbeddedAsset> {
        if rel.is_empty() || mime_db::extension_of(rel).is_some() {
            return None;
        }
        match &self.cfg.spa {
            SpaMode::NotFound => None,
            SpaMode::Index => fs.get(&format!("/{}", self.cfg.index_names.first()?)),
            SpaMode::File(name) => fs.get(&format!("/{name}")),
        }
    }

    /// 嵌入根的完整请求处理。`serve()` 已做过排除前缀与方法策略检查。
    async fn serve_embedded(
        &self,
        req: &Request,
        root: &Root,
        fs: &Arc<EmbeddedFs>,
        path: &str,
        rel: &str,
    ) -> Result<Response> {
        let asset = match self.resolve_embedded(root, fs, rel)? {
            EmbeddedResolved::Redirect(loc) => {
                let resp = Response::builder()
                    .status(StatusCode::MOVED_PERMANENTLY)
                    .header(KnownHeader::Location, loc)
                    .finish();
                // 与磁盘侧相同：cache-control 关闭时不自动下发，两个口径都不留 unused_mut。
                #[cfg(feature = "cache-control")]
                let resp = {
                    let mut r = resp;
                    r.headers_mut()
                        .insert(KnownHeader::CacheControl, "public, max-age=300");
                    r
                };
                return Ok(resp);
            }
            EmbeddedResolved::File(asset) => asset,
            EmbeddedResolved::Miss => match self.embedded_spa(fs, rel) {
                Some(asset) => asset,
                None => return Err(AppError::NotFoundMsg(format!("静态资源不存在: {path}"))),
            },
        };

        let fp = asset.fingerprint();
        let kind = mime_db::classify(&asset.path, &self.cfg.mime_overrides);
        // 虚拟路径只当缓存键与日志名用，绝不再交给文件系统。
        let target = Arc::new(Target::new(
            Arc::new(PathBuf::from(&asset.path)),
            fp,
            kind.compressible,
            false,
        ));
        let want = self.negotiate(req, root, &target)?;
        let rep = self.ensure_rep_embedded(root, fs, &target, &want)?;
        let mut resp = self.respond(req, root, &target, &rep, true)?;
        resp.extensions_mut()
            .insert(xorevia_core::context::RequestFilename(asset.path.clone()));
        Ok(resp)
    }

    /// 从编译期字节构造表示。identity 表示**总是**先构建并填槽——Range 的单段与
    /// 多段都从它取内存切片（与磁盘热路径 `target.slots[SLOT_IDENTITY]` 同源）。
    fn ensure_rep_embedded(
        &self,
        _root: &Root,
        fs: &Arc<EmbeddedFs>,
        target: &Arc<Target>,
        want: &Want,
    ) -> Result<Arc<Rep>, AppError> {
        let served = want.path.to_string_lossy();
        let key = if served.starts_with('/') {
            served.into_owned()
        } else {
            format!("/{served}")
        };
        let asset = fs.get(&key).ok_or_else(|| AppError::NotFound)?;
        let policy = self
            .cfg
            .cache_policy
            .unwrap_or_else(|| CachePolicy::auto(&asset.path));
        let kind = mime_db::classify(&asset.path, &self.cfg.mime_overrides);

        let identity = if let Some(rep) = target.slots[SLOT_IDENTITY].get() {
            Arc::clone(rep)
        } else {
            let rep = Arc::new(self.build_rep_with(
                Arc::clone(&want.path),
                target.fp,
                None,
                Some(asset.bytes.clone()),
                false,
                false,
                &policy,
                &kind,
            )?);
            let _ = target.slots[SLOT_IDENTITY].set(Arc::clone(&rep));
            rep
        };
        if want.slot == SLOT_IDENTITY {
            return Ok(identity);
        }

        // 动态压缩：`negotiate` 已按 q 值与阈值选好编码，这里只负责产出字节。
        let label = want
            .key_enc
            .ok_or_else(|| AppError::Internal("嵌入表示缺少协商编码".into()))?;
        let compressed = dynamic_compress(&asset.bytes, &self.cfg, label)?
            .ok_or_else(|| AppError::Internal("嵌入资源动态压缩失败".into()))?;
        let rep = Arc::new(self.build_rep_with(
            Arc::clone(&want.path),
            want.fp,
            want.header_enc,
            Some(compressed),
            want.weak,
            false,
            &policy,
            &kind,
        )?);
        let _ = target.slots[want.slot].set(Arc::clone(&rep));
        Ok(rep)
    }

    /// 快路径：URL 查目标 + 按配置的窗口复核指纹。
    ///
    /// 任何"条目不再成立"的情况（文件消失、变成目录、指纹变了、时间不可读）都返回
    /// `None` 让调用方回落完整管线 —— 那里重新解析、重新校验，判定是未命中还是 SPA
    /// 回退还是 404，绝不拿旧条目硬撑。
    ///
    /// ## 为什么这里保留 `std::fs::metadata`（同步阻塞），不换 `tokio::fs`
    ///
    /// 默认口径（`revalidate_after = 0`）下**每个请求**都要对本文件做一次元数据复核，
    /// 而这一次调用就是静态热路径的**全部**内核态开销：进程内实测单次约 40 µs，而
    /// `serve()` 在"零复核"口径下只要 0.78 µs —— 即 98% 的时间花在这一个调用上。
    ///
    /// 但该 40 µs **不是 Xorevia 的开销，而是本机环境**：连与本项目无关的
    /// `C:\Windows\win.ini` 同样要 30~42 µs，而负查询只要 8 µs —— 这是文件系统过滤
    /// 驱动（本机为 Kaspersky；Defender 实时防护已关）给每一次"存在的路径"的元数据
    /// 查询加的税。正常机器上这一调用约 1 µs 量级。
    ///
    /// 因此**刻意不**改成 `tokio::fs::metadata`：那只是把同一个阻塞调用从 worker 线程
    /// 挪进阻塞池，**一次 syscall 都不会少**，却要为每次 1 µs 级的调用付
    /// `spawn_blocking` 的调度开销，在正常机器上很可能净负；而它那点收益又只能在这台
    /// 被过滤驱动放大的机器上"显得"可观，属于不可诚实测量的优化，故不引入这份复杂度。
    /// 真正普适的杠杆是**减少调用次数**：下面的 `trust_hashed_filenames` 旁路与既有的
    /// `revalidate_after` 窗口。
    ///
    /// ## `trust_hashed_filenames` 的旁路
    ///
    /// 开了该开关时，带内容哈希的文件名（`app.a1b2c3.js`）**连这一次复核也不做** ——
    /// 该 URL 的字节在构造上不会变。HTML 壳等非哈希名不受影响，仍走下面的每请求复核。
    fn fast_target(&self, path: &str) -> Option<Arc<Target>> {
        let target = self.targets.get(path)?;
        // 信任哈希文件名：该 URL 的字节在构造上不会变（内容一变就是另一个 URL），
        // 因此连那一次复核也省掉 —— 这是热路径上唯一的 syscall。条目仍会被
        // `invalidate` / `invalidate_all` / 文件消失后的失败关闭正常作废。
        if self.cfg.trust_hashed && target.hashed {
            return Some(target);
        }
        let ttl_us = self.cfg.revalidate_after.as_micros() as u64;
        if target.fresh(ttl_us) {
            return Some(target);
        }
        match std::fs::metadata(target.disk.as_path()) {
            Ok(md) if md.is_file() && target.unchanged(&md) => {
                if ttl_us != 0 {
                    target
                        .checked_at
                        .store(mem_cache::clock_us(), Ordering::Relaxed);
                }
                Some(target)
            }
            _ => {
                self.drop_target(path, &target);
                None
            }
        }
    }

    /// 丢弃一个不再成立的条目，连同它的表示 —— 避免旧指纹的字节被下一个条目按同键复用。
    fn drop_target(&self, path: &str, target: &Arc<Target>) {
        self.targets.remove(path);
        let base = target.disk.to_string_lossy().to_string();
        self.reps.remove(&base);
        for enc in ["gzip", "br"] {
            self.reps.remove(&format!("{base}\u{0}{enc}"));
        }
    }

    /// 选定本次请求要服务的表示。
    ///
    /// 判定全部基于条目里已有的事实（可压缩位、大小、变体存在性），因此不需要
    /// 再读 MIME 表以外的任何东西；唯一可能的磁盘探测是"变体存在性还没确定"。
    fn negotiate(&self, req: &Request, root: &Root, target: &Arc<Target>) -> Result<Want, AppError> {
        // `Accept-Encoding` 只在含非 UTF-8 字节时才会产生分配（热路径零分配）
        let accept = req
            .headers()
            .get(KnownHeader::AcceptEncoding)
            .map(xorevia_core::util::str::lossy_utf8)
            .unwrap_or_else(|| Cow::Borrowed(""));

        // 预压缩变体（存在性按条目缓存，不再每请求探测）
        let encoding = AcceptEncoding::parse(&accept);
        if let Some(v) = self.pick_variant(root, target, &encoding) {
            let slot = slot_of(Some(v.encoding)).ok_or_else(unknown_encoding)?;
            return Ok(Want {
                slot,
                path: v.variant.path,
                fp: v.variant.fp,
                // 变体是独立磁盘路径，键天然不同 → 不带编码后缀
                key_enc: None,
                header_enc: Some(v.encoding),
                // 原样发送磁盘文件 → 强校验器仍然成立
                weak: false,
                is_variant: true,
            });
        }

        let total = target.fp.size;
        let dynamic_enc = negotiate_dynamic(&encoding, total, target.compressible, &self.cfg);
        let enc = match dynamic_enc {
            Some(label) => label,
            None => {
                if !encoding.identity_acceptable() {
                    return Err(AppError::custom(
                        StatusCode::from_u16(406),
                        "没有可接受的静态响应编码",
                    ));
                }
                return Ok(Want {
                    slot: SLOT_IDENTITY,
                    path: Arc::clone(&target.disk),
                    fp: target.fp,
                    key_enc: None,
                    header_enc: None,
                    weak: false,
                    is_variant: false,
                });
            }
        };
        // 选定表示可能在内存里被压成与磁盘文件不同的字节 → 强 ETag 不再成立
        //（强相等承诺"逐字节相同"），校验器统一弱化为 `W/`。
        // 副作用：带 Range 时 206 服务的仍是原始分片却带弱校验器——弱校验器只表达
        // "不保证逐字节等价"，安全侧变弱不产生错误命中，可接受。
        let slot = slot_of(Some(enc)).ok_or_else(unknown_encoding)?;
        Ok(Want {
            slot,
            path: Arc::clone(&target.disk),
            fp: target.fp,
            key_enc: Some(enc),
            header_enc: Some(enc),
            weak: true,
            is_variant: false,
        })
    }

    /// 编码标签 → 预压缩变体（未知标签不猜）。
    fn variant_of(root: &Root, target: &Target, encoding: &str) -> Option<Variant> {
        match encoding {
            "br" => target.variant(root, &target.br, "br"),
            "gzip" => target.variant(root, &target.gz, "gz"),
            _ => None,
        }
    }

    /// 预压缩变体选择（`file.br` / `file.gz`，优先级 br > gzip）。
    ///
    /// 存在性只探测一次并记进条目（原实现每请求 1~2 次 `metadata`，而仓库自带 `web/`
    /// 里根本没有预压缩产物 —— 纯浪费）。代价：事后补 `.br` 要等条目重建，
    /// 那只影响"用哪种编码"，不会把字节服务错。
    fn pick_variant(
        &self,
        root: &Root,
        target: &Arc<Target>,
        accept: &AcceptEncoding,
    ) -> Option<PickedVariant> {
        // 嵌入根的资源路径是虚拟绝对路径（如 `/index.html`），派生出的 `.br` 也是
        // 虚拟路径。若照常探测，就可能把**部署机器上真实存在的同名文件**当作前端
        // 预压缩变体发出去（本地文件读取）。嵌入资源永不做磁盘变体探测。
        if root.embedded.is_some() {
            return None;
        }
        if self.cfg.precompressed == Precompressed::Off || !target.compressible {
            return None;
        }
        // `always` 与 nginx 一致：完全不看 `Accept-Encoding`，br 优先于 gzip。
        if self.cfg.precompressed == Precompressed::Always {
            for encoding in ["br", "gzip"] {
                if let Some(variant) = Self::variant_of(root, target, encoding) {
                    return Some(PickedVariant { variant, encoding });
                }
            }
            return None;
        }
        for (encoding, quality) in accept.preference_order() {
            if quality == 0 {
                continue;
            }
            if let Some(variant) = Self::variant_of(root, target, encoding) {
                return Some(PickedVariant { variant, encoding });
            }
        }
        None
    }

    /// 取回（必要时构建）选定表示。返回 `(表示, 报体是否已在内存里)`。
    async fn ensure_rep(
        &self,
        root: &Root,
        target: &Arc<Target>,
        want: &Want,
    ) -> Result<(Arc<Rep>, bool), AppError> {
        if let Some(rep) = target.slots[want.slot].get() {
            // 槽位只属于这个条目本身，而条目指纹刚被复核过 → 表示必然同指纹
            return Ok((Arc::clone(rep), true));
        }
        // 键 = canonical 磁盘路径 +（动态压缩时）NUL 分隔的编码后缀。
        // 跨表示不污染的原因（缺陷 B 的根治点）：
        // - 条目字节恒等于"该路径文件在 `enc` 编码下的表示"：只有动态压缩会改动
        //   内存字节，而读/写两侧用的是同一个协商结果；
        // - 预压缩变体本身就是另一个磁盘路径，键天然不同；
        // - 后缀分隔符取 NUL，路径里不可能出现（请求路径在入口已拒绝 NUL），
        //   任何真实文件都无法伪造出别人的后缀键；
        // - `cache_key` 顺带做包含性检查：越出挂载根的表示**永不入库**（失败关闭）。
        let want_key = self.cache_key(root, &want.path, want.key_enc)?;
        let served = strip_enc(&want_key);
        if let Some(rep) = self.reps.get(&want_key)
            && rep.fp == want.fp
        {
            let hit = Arc::clone(&rep);
            if target.slots[want.slot].set(Arc::clone(&hit)).is_ok() {
                // 槽位钉住的表示体计入 targets 预算（13 C-184）
                self.targets.recharge(&target.cache_key, rep_charge(&rep));
            }
            return Ok((hit, true));
        }
        // 磁盘路径相同但文件已变：旧条目整体重算（下面的构建会覆盖同键条目）
        // 策略与 MIME 只在这条"要建条目"的路径上算一次，结果直接烘进头部
        let policy = self
            .cfg
            .cache_policy
            .unwrap_or_else(|| CachePolicy::auto(&served));
        let kind = mime_db::classify(&served, &self.cfg.mime_overrides);
        let memory_allowed = policy.allow_memory_cache();
        // `compress` 关闭时协商恒返回 None → 走分段流式写出，不会把整个文件读进内存。
        let mut body = if want.fp.size <= self.cfg.max_memory_file
            && (memory_allowed || want.key_enc.is_some())
        {
            let read_path = Arc::clone(&want.path);
            let read_root = root.abs_dir.clone();
            let max = self.cfg.max_memory_file;
            let (raw, opened_fp) = tokio::task::spawn_blocking(move || {
                ServeDir::read_regular_capped(&read_path, &read_root, max)
            })
            .await
            .map_err(|e| AppError::Internal(format!("静态读取任务失败: {e}")))?
            .map_err(|e| AppError::Internal(format!("读取静态文件失败: {e}")))?;
            if opened_fp != want.fp {
                return Err(AppError::NotFound);
            }
            Some(Bytes::from(raw)) // 一次分配，之后只增引用计数（不再整文件 memcpy）
        } else {
            None
        };

        // 动态压缩；负收益时改服务原文 —— 编码标签、缓存键、槽位一起退回 identity
        let mut key_enc = want.key_enc;
        let mut header_enc = want.header_enc;
        let mut weak = want.weak;
        let mut slot = want.slot;
        if let (Some(label), Some(bytes)) = (want.key_enc, body.as_ref()) {
            match dynamic_compress(bytes, &self.cfg, label)? {
                Some(compressed) => body = Some(compressed),
                None => {
                    key_enc = None;
                    header_enc = None;
                    weak = false;
                    slot = SLOT_IDENTITY;
                }
            }
        }
        // 写侧用**实际**编码入键：负收益回退时原始字节写回 identity 键——与读侧预测的
        // 后缀键不同，各表示互不串门。
        let key = if key_enc == want.key_enc {
            want_key
        } else {
            self.cache_key(root, &want.path, key_enc)?
        };

        let rep = self.build_rep_with(
            Arc::new(PathBuf::from(strip_enc(&key).as_str())),
            want.fp,
            header_enc,
            body,
            weak,
            want.is_variant,
            &policy,
            &kind,
        )?;
        if !memory_allowed {
            // `no-store` 的资源不入缓存（每请求重读，与原实现一致），
            // 但响应头部仍然只算一次；槽位也不填，避免绕过策略。
            return Ok((Arc::new(rep), false));
        }
        let charge = rep_charge(&rep);
        let shared = self.reps.insert(key, rep, charge);
        if target.slots[slot].set(Arc::clone(&shared)).is_ok() {
            // Target 自身 charge 只有几百字节，但槽位一旦填进 Arc<Rep> 就
            // 钉住了整份报体——回充进 targets 预算（13 C-184）。reps 缓存
            // 里同一份内存也记了账，双份记账是**保守高估**，方向安全。
            self.targets.recharge(&target.cache_key, charge);
        }
        Ok((shared, false))
    }

    /// 由字节与元数据生成完整表示（固定响应头在这里一次性算完）。
    fn build_rep(
        &self,
        path: Arc<PathBuf>,
        fp: Fingerprint,
        encoding: Option<&'static str>,
        body: Option<Bytes>,
        weak: bool,
        is_variant: bool,
    ) -> Result<Rep, AppError> {
        let served = path.to_string_lossy().into_owned();
        let policy = self
            .cfg
            .cache_policy
            .unwrap_or_else(|| CachePolicy::auto(&served));
        let kind = mime_db::classify(&served, &self.cfg.mime_overrides);
        self.build_rep_with(path, fp, encoding, body, weak, is_variant, &policy, &kind)
    }

    /// 头部构建的唯一实现：`Content-Type` / 校验器 / `Cache-Control` / `Accept-Ranges`
    /// / `Content-Encoding` / `Vary` / `Content-Length` 全部只算一次并存进条目。
    #[allow(clippy::too_many_arguments)] // 头部构建的唯一实现，参数全部是已算好的事实。
    fn build_rep_with(
        &self,
        path: Arc<PathBuf>,
        fp: Fingerprint,
        encoding: Option<&'static str>,
        body: Option<Bytes>,
        weak: bool,
        is_variant: bool,
        policy: &CachePolicy,
        kind: &mime_db::AssetKind,
    ) -> Result<Rep, AppError> {
        // `etag off`：不生成标签也不发头；条件请求仍按 `Last-Modified` 工作。
        // 空标签会让 `If-None-Match` 自然不命中（RFC 要求它优先于 IMS），行为与 nginx 一致。
        let etag = if self.cfg.etag {
            fp.etag()
        } else {
            String::new()
        };
        let mut headers = HeaderMap::new();
        headers.insert(KnownHeader::ContentType, kind.content_type.clone());
        if self.cfg.etag {
            let mut tag = Vec::with_capacity(etag.len() + 2);
            if weak {
                tag.extend_from_slice(b"W/");
            }
            tag.extend_from_slice(etag.as_bytes());
            headers.insert(KnownHeader::Etag, tag);
        }
        headers.insert(KnownHeader::LastModified, fp.last_modified());
        #[cfg(feature = "cache-control")]
        match policy.header_value_bytes() {
            Some(v) => {
                headers.insert(KnownHeader::CacheControl, v);
            }
            None => {
                headers.insert(KnownHeader::CacheControl, policy.header_value());
            }
        }
        #[cfg(not(feature = "cache-control"))]
        let _ = policy;
        #[cfg(feature = "range")]
        headers.insert(KnownHeader::AcceptRanges, "bytes");
        if let Some(enc) = encoding {
            headers.insert(KnownHeader::ContentEncoding, enc);
        }
        // 动态压缩的 `Content-Encoding` 取自协商标签；负收益回退时协商会改走 identity
        // 分支（见 `ensure_rep`），头恒以"实际出库的字节"为准。
        cache::add_vary(&mut headers, "Accept-Encoding");
        // `Content-Length` 与指纹同源：条目有效期内长度不会变（size 变了就整体重建）。
        let mut cl = Vec::with_capacity(20);
        push_u64(
            &mut cl,
            body.as_ref().map(|b| b.len() as u64).unwrap_or(fp.size),
        );
        headers.insert(KnownHeader::ContentLength, cl);

        Ok(Rep {
            path,
            fp,
            etag,
            weak,
            is_variant,
            body,
            headers,
            h304: OnceLock::new(),
            disposition: OnceLock::new(),
        })
    }

    /// 按已验证表示出库一个响应。
    ///
    /// 冷路径与热路径共用这里，所以 `HEAD`/`GET`、`304`/`206`/`416`、压缩表示的
    /// 对外语义只有一份实现（原实现有两条几乎重复的构造路径，是历史缺陷的温床）。
    fn respond(
        &self,
        req: &Request,
        root: &Root,
        target: &Arc<Target>,
        rep: &Arc<Rep>,
        from_memory: bool,
    ) -> Result<Response, AppError> {
        // `range` 关闭时不参与协商的两项（避免裁剪构建留下未使用告警）
        #[cfg(not(feature = "range"))]
        let _ = (&target, rep.is_variant);
        if cache::precondition_failed_with_etag(req.headers(), &rep.fp, rep.weak, &rep.etag) {
            return Err(AppError::custom(
                StatusCode::PRECONDITION_FAILED,
                "If-Match / If-Unmodified-Since 前置条件不满足",
            ));
        }
        if cache::should_return_304_with_etag(req.headers(), &rep.fp, rep.weak, &rep.etag) {
            xorevia_telemetry::metrics::note_not_modified();
            let mut resp = Response::not_modified();
            *resp.headers_mut() = h304(rep);
            self.note_disposition(root, rep, resp.headers_mut());
            return Ok(resp);
        }

        // 媒体伪流式（nginx `flv` / `mp4`）：命中条件由模块自身判定，
        // 不参与 Range 协商（nginx 的 flv 处理函数同样直接构造整段报体）。
        if let Some(done) = self.pseudo_stream(req, root, target, rep) {
            return Ok(done);
        }

        // HEAD 走与 GET 完全相同的构造路径（含 304 / Range / 压缩变体），
        // 只在写出阶段由编码器丢弃报体，因此两种方法的头部字段一致。

        // Range 决策（`range` feature 关闭时完全不做区间协商，永远全量应答）。
        // 只有在请求真的带 `Range` 时才进入协商：原实现每请求克隆整个 `HeaderMap`，
        // 哪怕根本没有 Range。
        #[cfg(feature = "range")]
        if req.headers().get(KnownHeader::Range).is_some()
            && let Some(done) = self.try_range(req, root, target, rep)?
        {
            return Ok(done);
        }

        let mut resp = Response::builder().status(StatusCode::OK).finish();
        *resp.headers_mut() = rep.headers.clone();
        self.note_disposition(root, rep, resp.headers_mut());
        match &rep.body {
            Some(bytes) => {
                // 口径与原实现一致：字节已在内存里 = 命中，刚读盘 = 未命中
                xorevia_telemetry::metrics::note_static_hit(from_memory);
                *resp.body_mut() = Body::Fixed(bytes.clone());
            }
            None => {
                // 大文件 / no-store：交给连接层分段流式发送
                xorevia_telemetry::metrics::note_static_hit(false);
                let body = ServeDir::verified_file_body(
                    rep.path.as_path(),
                    &root.abs_dir,
                    0,
                    rep.fp.size,
                )
                    .map_err(|e| AppError::Internal(format!("静态文件复核失败: {e}")))?;
                *resp.body_mut() = Body::File(Arc::new(body));
            }
        }
        Ok(resp)
    }

    /// 媒体伪流式（nginx `flv` / `mp4`）。
    ///
    /// 只有 `ServeDir::flv(true)` / `ServeDir::mp4(true)` 打开的挂载点才进入；
    /// 预压缩变体（`.br/.gz` 等）字节语义不同，一律不参与。
    fn pseudo_stream(
        &self,
        req: &Request,
        root: &Root,
        target: &Arc<Target>,
        rep: &Arc<Rep>,
    ) -> Option<Response> {
        // 与预压缩探测同理：嵌入资源没有磁盘句柄，虚拟绝对路径不能交给媒体模块
        // 去 `canonicalize`/读盘，否则会读到宿主机器上的同名文件。
        if root.embedded.is_some() || rep.is_variant {
            return None;
        }
        let ext = target
            .disk
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("");

        if self.cfg.flv && ext.eq_ignore_ascii_case("flv") {
            return media::flv(req, rep, &root.abs_dir);
        }

        // MP4：`media::mp4` 统一处理 faststart 与 `start>0` 秒级裁剪；
        // 裁剪不支持的结构会回退整文件（nginx NGX_DECLINED 口径）。
        if self.cfg.mp4 && media::is_mp4_ext(ext) {
            return media::mp4(req, rep, &root.abs_dir);
        }
        None
    }

    /// `Content-Disposition`：只有下载挂载需要；值按表示来源文件的文件名生成，
    /// 首次需要时才计算（热路径不分配）。
    fn note_disposition(&self, root: &Root, rep: &Arc<Rep>, headers: &mut HeaderMap) {
        if !root.download {
            return;
        }
        let value = rep.disposition.get_or_init(|| {
            let name = rep
                .path
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| "download".into());
            Bytes::from(format!("attachment; filename=\"{}\"", escape_quoted(&name)))
        });
        headers.insert(HeaderName::from("Content-Disposition"), value.clone());
    }

    /// Range 协商：返回 `Some` 表示已可出库（206 / 416），`None` = 按全量继续。
    #[cfg(feature = "range")]
    fn try_range(
        &self,
        req: &Request,
        root: &Root,
        target: &Arc<Target>,
        rep: &Arc<Rep>,
    ) -> Result<Option<Response>, AppError> {
        let range_header = req
            .headers()
            .get(KnownHeader::Range)
            .map(|v| xorevia_core::util::str::lossy_utf8(v).into_owned())
            .unwrap_or_default();
        let spec = range::parse(&range_header);
        let use_range = !matches!(spec, range::RangeSpec::None)
            && cache::if_range_allows_with_etag(req.headers(), &rep.fp, &rep.etag)
            // 压缩/预压缩变体的偏移与原始文件不一致，忽略 Range
            && !rep.is_variant;
        let spec = if use_range {
            spec
        } else {
            range::RangeSpec::None
        };
        let total = rep.fp.size;
        match range::resolve_with(&spec, total, self.cfg.max_ranges) {
            range::Decision::Unsatisfiable => {
                let mut bad = Response::builder()
                    .status(StatusCode::RANGE_NOT_SATISFIABLE)
                    .finish();
                *bad.headers_mut() = h416(rep);
                self.note_disposition(root, rep, bad.headers_mut());
                bad.headers_mut()
                    .insert(KnownHeader::ContentRange, format!("bytes */{total}"));
                return Ok(Some(bad));
            }
            range::Decision::Partial(r) => {
                let mut resp = Response::builder()
                    .status(StatusCode::PARTIAL_CONTENT)
                    .finish();
                {
                    let hs = resp.headers_mut();
                    *hs = h206(rep);
                    let mut cr = Vec::with_capacity(48);
                    cr.extend_from_slice(b"bytes ");
                    push_u64(&mut cr, r.start);
                    cr.push(b'-');
                    push_u64(&mut cr, r.end);
                    cr.push(b'/');
                    push_u64(&mut cr, total);
                    hs.insert(KnownHeader::ContentRange, cr);
                    let mut cl = Vec::with_capacity(20);
                    push_u64(&mut cl, r.len());
                    hs.insert(KnownHeader::ContentLength, cl);
                }
                self.note_disposition(root, rep, resp.headers_mut());
                // 分片字节来源：identity 表示已在内存里就直接切片（只增引用计数），
                // 否则交给连接层分段发送 —— 与对外可见的 206 行为逐字节一致。
                let body = match target.slots[SLOT_IDENTITY].get() {
                    Some(ident)
                        if ident.body.is_some()
                            && ident.fp == target.fp
                            // 全程 u64 比较再转换：`(r.end + 1) as usize` 先行
                            // 截断会在 32 位上把越界 end 截成小值骗过守卫，随后
                            // `slice(start > end)` 直接 panic（单请求 DoS；
                            // 64 位上 usize 即 u64，不可触发）。守卫成立时
                            // r.start ≤ r.end < body.len() ≤ usize::MAX，
                            // 两个 `as usize` 都不会截断。
                            && r.end.saturating_add(1)
                                <= ident.body.as_ref().map(|b| b.len() as u64).unwrap_or(0) =>
                    {
                        let b = ident.body.as_ref().expect("上面判过 is_some");
                        Body::Fixed(b.slice(r.start as usize..(r.end + 1) as usize))
                    }
                    _ => {
                        let body = ServeDir::verified_file_body(
                            target.disk.as_path(),
                            &root.abs_dir,
                            r.start,
                            r.len(),
                        )
                        .map_err(|e| AppError::Internal(format!("Range 文件复核失败: {e}")))?;
                        Body::File(Arc::new(body))
                    }
                };
                *resp.body_mut() = body;
                return Ok(Some(resp));
            }
            range::Decision::Multipart(parts) => {
                let boundary = multipart_boundary();
                let mut resp = Response::builder()
                    .status(StatusCode::PARTIAL_CONTENT)
                    .finish();
                {
                    let hs = resp.headers_mut();
                    *hs = h206(rep);
                    hs.insert(
                        KnownHeader::ContentType,
                        format!("multipart/byteranges; boundary={boundary}"),
                    );
                }
                self.note_disposition(root, rep, resp.headers_mut());
                let ctype = rep
                    .headers
                    .get(KnownHeader::ContentType)
                    .map(|v| v.to_vec())
                    .unwrap_or_else(|| b"application/octet-stream".to_vec());
                let body = match root.embedded.clone() {
                    Some(fs) => {
                        // 嵌入资源没有磁盘句柄：字节直接从编译期表切片。
                        let served = target.disk.to_string_lossy();
                        let key = if served.starts_with('/') {
                            served.into_owned()
                        } else {
                            format!("/{served}")
                        };
                        let asset = fs.get(&key).ok_or_else(|| AppError::NotFound)?;
                        multipart_body_embedded(asset, ctype, total, boundary, parts)
                    }
                    None => multipart_body(
                        target.disk.clone(),
                        root.abs_dir.clone(),
                        ctype,
                        total,
                        boundary,
                        parts,
                    ),
                };
                *resp.body_mut() = body;
                return Ok(Some(resp));
            }
            range::Decision::Full => Ok(None),
        }
    }

    // ---------------------------------------------------------------------
    // 路径与挂载
    // ---------------------------------------------------------------------

    // ---------------------------------------------------------------------
    // 文件打开安全边界
    // ---------------------------------------------------------------------

    /// canonicalize 后再次打开并复核：Windows 不跟随最终 reparse point；Unix
    /// 用打开句柄的 `dev/ino` 与再次 canonicalize 的对象比对。这样“检查时是根内
    /// 普通文件、打开时已被换成根外符号链接”的竞态会在读取任何字节前失败关闭。
    pub(crate) fn open_verified_file(
        path: &Path,
        root: &Path,
    ) -> std::io::Result<std::fs::File> {
        ServeDir::open_verified(path, root, Some(false))
    }

    fn open_verified_directory(path: &Path, root: &Path) -> std::io::Result<std::fs::File> {
        ServeDir::open_verified(path, root, Some(true))
    }

    fn open_verified_any(path: &Path, root: &Path) -> std::io::Result<std::fs::File> {
        ServeDir::open_verified(path, root, None)
    }

    fn open_verified(
        path: &Path,
        root: &Path,
        expected: Option<bool>,
    ) -> std::io::Result<std::fs::File> {
        let root_now = root.canonicalize()?;
        if root_now != root || !root_now.is_dir() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "静态资源根已变化",
            ));
        }
        let real = path.canonicalize()?;
        if !real.starts_with(root) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "路径越出静态资源根",
            ));
        }
        let mut options = std::fs::OpenOptions::new();
        options.read(true);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
            const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
            options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS);
        }
        let file = options.open(path)?;
        let opened = file.metadata()?;
        if opened.file_type().is_symlink()
            || expected.is_some_and(|is_dir| is_dir != opened.is_dir())
            || (!opened.is_file() && !opened.is_dir())
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "打开后的对象类型不安全",
            ));
        }
        // 最终组件本身也必须是普通对象；canonical 路径调用点已先解析符号链接，
        // 这里拒绝的是 canonicalize 之后被替换成的新链接。
        if std::fs::symlink_metadata(path)?.file_type().is_symlink() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "目标被替换为符号链接",
            ));
        }
        let real_after = path.canonicalize()?;
        if real_after != real || !real_after.starts_with(root) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "打开期间路径边界发生变化",
            ));
        }
        let current = std::fs::metadata(&real_after)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if opened.dev() != current.dev() || opened.ino() != current.ino() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "打开期间文件对象被替换",
                ));
            }
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            // 稳定的 by-handle 身份字段尚未稳定；用可稳定获取的属性/时间/尺寸
            // 做复核，同时最终 reparse point 已在打开标志上拒绝跟随。
            if opened.file_attributes() != current.file_attributes()
                || opened.creation_time() != current.creation_time()
                || opened.last_write_time() != current.last_write_time()
                || opened.len() != current.len()
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "打开期间文件对象可能被替换",
                ));
            }
        }
        Ok(file)
    }

    fn read_regular_capped(
        path: &Path,
        root: &Path,
        max: u64,
    ) -> std::io::Result<(Vec<u8>, Fingerprint)> {
        use std::io::Read;
        let mut file = open_verified_file(path, root)?;
        let meta = file.metadata()?;
        if meta.len() > max || usize::try_from(meta.len()).is_err() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "静态文件超过内存上限",
            ));
        }
        let fp = Fingerprint::from_metadata(&meta)
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidData, "文件时间不可读"))?;
        let mut out = Vec::with_capacity(meta.len() as usize);
        (&mut file)
            .take(max.saturating_add(1))
            .read_to_end(&mut out)?;
        if out.len() as u64 > max {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "静态文件读取期间超过内存上限",
            ));
        }
        Ok((out, fp))
    }

    fn verified_file_body(
        path: &Path,
        root: &Path,
        start: u64,
        len: u64,
    ) -> std::io::Result<FileBody> {
        let file = open_verified_file(path, root)?;
        let size = file.metadata()?.len();
        if start.checked_add(len).is_none_or(|end| end > size) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "文件短于声明长度",
            ));
        }
        Ok(FileBody::with_verified_file(
            path, start, len, Bytes::new(), file,
        ))
    }

    fn match_root(&self, path: &str) -> Option<&Root> {
        let mut best: Option<(usize, &Root)> = None;
        for (i, root) in self.roots.iter().enumerate() {
            let prefix = &root.prefix;
            if prefix.is_empty() || prefix == "/" {
                if best.is_none() {
                    best = Some((i, root));
                }
            } else if (path == prefix.as_str()
                || path
                    .strip_prefix(prefix.as_str())
                    .is_some_and(|rest| rest.starts_with('/')))
                && best
                    .as_ref()
                    .is_none_or(|(_, r)| prefix.len() > r.prefix.len())
            {
                best = Some((i, root));
            }
        }
        best.map(|(_, r)| r)
    }

    /// 校验并解析目标路径。返回命中类型：文件、需补尾斜杠的重定向、待列表的目录，或未命中。
    ///
    /// stat 去重：判定"是目录还是文件"用的那一次元数据同时就是指纹来源（原实现在这里
    /// `is_dir()` + 每个索引名一次 `is_file()`，之后又 stat 一次本体）。
    fn resolve_target(&self, root: &Root, rel: &str) -> Result<Resolved, AppError> {
        if rel.contains('\0') {
            return Err(AppError::BadRequest("路径含 NUL".into()));
        }
        // 段校验必须在拼接之前：空段直接跳过（`a//b` 等价 `a/b`），
        // `.`/`..`/含冒号段/禁用名一律拒绝，越界路径根本走不到文件系统调用。
        let mut cleaned = String::with_capacity(rel.len());
        for seg in rel.split('/') {
            if seg.is_empty() {
                continue;
            }
            let decoded = seg; // 上层已整体解码
            if !xorevia_core::util::str::safe_path_segment(decoded) {
                return Err(AppError::Forbidden(format!("非法路径段: {decoded}")));
            }
            if self.is_denied_name(decoded) {
                return Err(AppError::Forbidden(format!("禁止访问: {decoded}")));
            }
            cleaned.push('/');
            cleaned.push_str(decoded);
        }
        let rel_path = cleaned.trim_start_matches('/');
        let joined = root.dir.join(rel_path);
        // 字面包含性检查（防御纵深）：段校验已拒绝 `..`/`\`/盘符段，join 理论上
        // 不会越出根；这里显式挡一次 Windows join 对带根参数的整体替换语义——
        // 包含性绝不能只依赖"fs 调用之后的 canonicalize"（301 重定向分支在它
        // 之前就返回了，见上层 TryOutcome::Redirect）。
        if !joined.starts_with(&root.dir) {
            return Err(AppError::Forbidden("路径越出静态资源根目录".into()));
        }

        let abs = match joined.canonicalize() {
            Ok(abs) => abs,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Resolved::Miss),
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                return Err(AppError::Forbidden("路径越出静态资源根目录".into()));
            }
            Err(_) => return Ok(Resolved::Miss),
        };
        if !abs.starts_with(&root.abs_dir) {
            return Err(AppError::Forbidden("路径越出静态资源根目录".into()));
        }
        if self.canonical_path_denied(&abs, &root.abs_dir) {
            return Err(AppError::Forbidden("命中禁用前缀清单".into()));
        }
        let opened = match open_verified_any(&abs, &root.abs_dir) {
            Ok(opened) => opened,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Resolved::Miss),
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                return Err(AppError::Forbidden("路径越出静态资源根目录".into()));
            }
            Err(_) => return Ok(Resolved::Miss),
        };
        // 上面为了兼容目录统一打开；最终类型以下方句柄元数据为准。
        let md = opened.metadata().map_err(|_| AppError::NotFound)?;
        drop(opened);
        if md.is_dir() {
            // 目录：需要尾斜杠以让相对资源正确解析
            if !rel.ends_with('/') && !rel.is_empty() {
                let loc = format!(
                    "{}/",
                    strip_query_only(&format!("{}{}", root.prefix, rel_path))
                );
                return Ok(Resolved::Redirect(loc));
            }
            // `random_index on`：nginx 的 random_index 模块**先于** index 模块处理
            // 目录请求（目录里就算有 `index.html` 也照样随机），却不影响 autoindex
            // （列表仍是最后手段）。抽签结果每次请求重算，所以只带回文件与指纹，
            // 由上层决定不进缓存（见 `cold_target` 的 cacheable）。
            if self.cfg.random_index
                && let Some((path, fp)) = self.pick_random_file(&abs, &root.abs_dir)
            {
                return Ok(Resolved::Random { path, fp });
            }
            for idx in &self.cfg.index_names {
                let cand = abs.join(idx);
                if let Ok(file) = open_verified_file(&cand, &root.abs_dir)
                    && let Ok(meta) = file.metadata()
                    && let Some(fp) = Fingerprint::from_metadata(&meta)
                {
                    return Ok(Resolved::File { path: cand, fp });
                }
            }
            // 无索引文件：记下**这个**目录及其 URL 路径，供上层在启用列表时使用；
            // 未启用列表时上层仍按"未命中"走 SPA 回退/404（保持既有行为不变）。
            return Ok(Resolved::Listing {
                dir: abs,
                url_path: listing_url_path(&root.prefix, rel_path),
            });
        }
        if !md.is_file() {
            // 既不是文件也不是目录（设备 / 管道）：按未命中处理，与原实现一致
            return Ok(Resolved::Miss);
        }
        let file = open_verified_file(&abs, &root.abs_dir).map_err(|_| AppError::NotFound)?;
        let fp = Fingerprint::from_metadata(&file.metadata().map_err(|_| AppError::NotFound)?)
            .ok_or_else(|| AppError::Internal("文件时间不可读".into()))?;
        Ok(Resolved::File { path: abs, fp })
    }

    /// `random_index`：在目录里抽一个普通文件。
    ///
    /// 隐藏项（`.` 开头）与 `deny_prefixes` 命中的名字不参与：一份"随机目录页"若能把
    /// `.env` / `node_modules` 抽出来，这个开关就成了信息泄露通道。候选先按路径排序，
    /// 让"抽签结果只取决于种子"，不随文件系统枚举顺序抖动。
    fn pick_random_file(&self, dir: &Path, root: &Path) -> Option<(PathBuf, Fingerprint)> {
        let mut files: Vec<PathBuf> = std::fs::read_dir(dir)
            .ok()?
            .filter_map(|entry| entry.ok())
            .filter(|entry| entry.file_type().map(|t| t.is_file()).unwrap_or(false))
            .map(|entry| entry.path())
            .filter(|path| {
                path.file_name()
                    .map(|name| name.to_string_lossy().into_owned())
                    .is_some_and(|name| !name.starts_with('.') && !self.is_denied_name(&name))
            })
            .collect();
        if files.is_empty() {
            return None;
        }
        files.sort();
        let index = (random_seed() % files.len() as u64) as usize;
        let path = files.swap_remove(index);
        let file = open_verified_file(&path, root).ok()?;
        let fp = Fingerprint::from_metadata(&file.metadata().ok()?)?;
        Some((path, fp))
    }

    /// 冷路径：完整解析 + 全部安全校验，并把**判定结果**写入已验证查询缓存。
    async fn cold_target(
        &self,
        root: &Root,
        path: &str,
        rel: &str,
        query: Option<&str>,
    ) -> Result<Cold, AppError> {
        let outcome = if self.cfg.try_files.is_empty() {
            match self.resolve_target(root, rel)? {
                Resolved::Redirect(loc) => TryOutcome::Redirect(loc),
                Resolved::File { path, fp } => TryOutcome::File {
                    path,
                    fp,
                    cacheable: true,
                },
                Resolved::Random { path, fp } => TryOutcome::File {
                    path,
                    fp,
                    cacheable: false,
                },
                Resolved::Listing { dir, url_path } => TryOutcome::Listing { dir, url_path },
                Resolved::Miss => TryOutcome::Miss,
            }
        } else {
            self.resolve_try_files(root, rel)?
        };

        // `try_files` 配了就**不再**走 `spa_mode`：候选链的最后一项自己表达回退
        // （`/index.html` 或 `=404`）。两个机制同时生效会让「为什么这个 URL 回了
        // 壳页」变成不可推理的问题。
        let allow_spa = self.cfg.try_files.is_empty();
        let (joined, _fp, cacheable) = match outcome {
            TryOutcome::Response(resp) => return Ok(Cold::Response(resp)),
            TryOutcome::Redirect(loc) => {
                let resp = Response::builder()
                    .status(StatusCode::MOVED_PERMANENTLY)
                    .header(KnownHeader::Location, loc)
                    .finish();
                // `cache-control` 关闭时不自动下发任何 Cache-Control（交回调用方控制）；
                // 用"重新绑定 + 局部 mut"的写法，两个 feature 口径下都不留 unused_mut 告警。
                #[cfg(feature = "cache-control")]
                let resp = {
                    let mut r = resp;
                    r.headers_mut()
                        .insert(KnownHeader::CacheControl, "public, max-age=300");
                    r
                };
                return Ok(Cold::Response(resp));
            }
            TryOutcome::File {
                path,
                fp,
                cacheable,
            } => (path, fp, cacheable),
            TryOutcome::Listing { dir, url_path } => {
                if self.cfg.dir_listing {
                    // 列表判定与列表内容都不缓存：目录内容随时可能变
                    return Ok(Cold::Response(
                        self.list_directory(root, &dir, &url_path, query).await,
                    ));
                }
                match allow_spa.then(|| self.spa_fallback(root, rel)).flatten() {
                    Some((p, fp)) => (p, fp, true),
                    None => return Err(AppError::NotFoundMsg(format!("静态资源不存在: /{rel}"))),
                }
            }
            TryOutcome::Internal(uri) => {
                let mut resp =
                    AppError::NotFoundMsg(format!("try_files 回退 URI: {uri}")).into_response();
                resp.extensions_mut().insert(TryFilesRedirect(uri));
                return Ok(Cold::Response(resp));
            }
            TryOutcome::Miss => match allow_spa.then(|| self.spa_fallback(root, rel)).flatten() {
                Some((p, fp)) => (p, fp, true),
                None => return Err(AppError::NotFoundMsg(format!("静态资源不存在: /{rel}"))),
            },
        };

        // canonical + 包含性检查（失败关闭）：canonical 路径同时是表示缓存键的来源。
        // `canonicalize` 失败必须直接拒绝，**不能**回退成字面路径：字面路径的
        // `starts_with(abs_dir)` 恒为真（它本来就从 `root.dir` 拼出来），等于把
        // 符号链接解析与"规范化后复查禁用名"一起跳过。
        let abs = joined.canonicalize().map_err(|_| AppError::NotFound)?;
        if !abs.starts_with(&root.abs_dir) {
            return Err(AppError::Forbidden("路径越出静态资源根目录".into()));
        }
        // canonical 之后逐组件复查禁用清单：Windows 的 8.3 短名（`GIT~1`）
        // 与符号链接在这里才展开成真实名称——字面段的禁用检查挡不住别名通道
        if self.canonical_path_denied(&abs, &root.abs_dir) {
            return Err(AppError::Forbidden("命中禁用前缀清单".into()));
        }
        // 打开句柄再做一次类型/根边界/对象身份复核，指纹取这次打开的元数据。
        // 即使 canonicalize 与 Target 入缓存之间发生 symlink 替换，也不会把旧路径
        // 的判定带到新对象上。
        let file = open_verified_file(&abs, &root.abs_dir).map_err(|_| AppError::NotFound)?;
        let fp = Fingerprint::from_metadata(&file.metadata().map_err(|_| AppError::NotFound)?)
            .ok_or_else(|| AppError::Internal("文件时间不可读".into()))?;
        let compressible = self.cfg.compressible(&abs.to_string_lossy());
        let hashed = mime_db::looks_hashed(&abs.to_string_lossy());
        let target =
            Target::new(Arc::new(abs), fp, compressible, hashed).with_cache_key(path.to_string());
        // 非首个候选的命中 / 随机目录命中都**不进** URL→目标缓存：否则"前面哪天出现的
        // 文件"与"下一次抽签"都会被旧条目永久压住，与 nginx 每请求重新判定的口径不符。
        if !cacheable {
            return Ok(Cold::Target(Arc::new(target)));
        }
        let charge = target.charge(path);
        // 判定结果入缓存：同一 URL 的后续请求直接跳过上面整条链。
        let shared = self.targets.insert(path.to_string(), target, charge);
        Ok(Cold::Target(shared))
    }

    /// `try_files` 候选链求值：首个命中的文件即结论，`=code` 终止整条链。
    ///
    /// 与 nginx 的取舍写在 [`ServeDir::try_files`] 的文档里；这里只强调两条实现约束：
    /// - 目录缺索引 = 该候选**不算命中**（继续下一个），这样 `$uri/` 不会把
    ///   "目录存在但没页面"错当成可服务内容；
    /// - 只有 `$uri` / `$uri/` 的目录补斜杠会转成 301，字面候选命中目录不会
    ///   （不凭空造一个 301）；末项字面 URI 未命中时转成 [`TryOutcome::Internal`]。
    fn resolve_try_files(&self, root: &Root, rel: &str) -> Result<TryOutcome, AppError> {
        for (index, item) in self.cfg.try_files.iter().enumerate() {
            let first = index == 0;
            let last = index + 1 == self.cfg.try_files.len();
            let resolved = match item {
                TryFile::Status(code) => {
                    return Ok(TryOutcome::Response(
                        Response::builder()
                            .status(StatusCode::from_u16(*code))
                            .finish(),
                    ));
                }
                TryFile::Uri => self.resolve_target(root, rel),
                TryFile::UriDir => {
                    let dir_rel = if rel.is_empty() || rel.ends_with('/') {
                        rel.to_string()
                    } else {
                        format!("{rel}/")
                    };
                    self.resolve_target(root, &dir_rel)
                }
                TryFile::UriSuffix(suffix) => {
                    // 根路径没有"名字"可加后缀（拼出 `.html` 这种被禁名）
                    if rel.is_empty() {
                        continue;
                    }
                    self.resolve_target(root, &format!("{rel}{suffix}"))
                }
                TryFile::Literal(literal) => {
                    self.resolve_target(root, literal.trim_start_matches('/'))
                }
            };
            let resolved = match resolved {
                Ok(r) => r,
                // 后继候选命中被禁名/不存在：它就不是"存在的候选"，继续下一个。
                // 首个候选（`$uri`）的拒绝照旧向上抛——那才是请求者直接点的路径。
                Err(AppError::Forbidden(_) | AppError::NotFound | AppError::NotFoundMsg(_))
                    if !first =>
                {
                    // 最后一项是 URI 时，静态侧未命中就交给上层做内部跳转，
                    // 而不是直接落成 404（nginx 的 `try_files ... /fallback` 语义）。
                    if let (true, TryFile::Literal(uri)) = (last, item) {
                        return Ok(TryOutcome::Internal(uri.clone()));
                    }
                    continue;
                }
                Err(e) => return Err(e),
            };
            match resolved {
                Resolved::File { path, fp } => {
                    return Ok(TryOutcome::File {
                        path,
                        fp,
                        cacheable: first,
                    });
                }
                Resolved::Random { path, fp } => {
                    return Ok(TryOutcome::File {
                        path,
                        fp,
                        cacheable: false,
                    });
                }
                Resolved::Redirect(loc) if matches!(item, TryFile::Uri | TryFile::UriDir) => {
                    return Ok(TryOutcome::Redirect(loc));
                }
                Resolved::Listing { dir, url_path } if self.cfg.dir_listing => {
                    return Ok(TryOutcome::Listing { dir, url_path });
                }
                // 目录无索引 / 字面候选指向目录 / 未命中的候选：继续尝试下一个
                Resolved::Redirect(_) | Resolved::Listing { .. } | Resolved::Miss => {
                    if let (true, TryFile::Literal(uri)) = (last, item) {
                        return Ok(TryOutcome::Internal(uri.clone()));
                    }
                }
            }
        }
        Ok(TryOutcome::Miss)
    }

    fn spa_fallback(&self, root: &Root, rel: &str) -> Option<(PathBuf, Fingerprint)> {
        // 明确请求资源文件（带扩展名）不做回退：让 404 保持 404，
        // 避免前端把 HTML 当成 JS/CSS 加载而产生难排查的错误
        if rel.is_empty() {
            return None;
        }
        if mime_db::extension_of(rel).is_some() {
            return None;
        }
        let cand = match &self.cfg.spa {
            SpaMode::NotFound => return None,
            SpaMode::Index => root.dir.join(self.cfg.index_names.first()?),
            SpaMode::File(name) => root.dir.join(name),
        };
        let abs = cand.canonicalize().ok()?;
        if !abs.starts_with(&root.abs_dir) || self.canonical_path_denied(&abs, &root.abs_dir) {
            return None;
        }
        let file = open_verified_file(&abs, &root.abs_dir).ok()?;
        let fp = Fingerprint::from_metadata(&file.metadata().ok()?)?;
        Some((abs, fp))
    }

    fn is_denied_name(&self, name: &str) -> bool {
        // ASCII 大小写折叠比较：Windows 文件系统大小写不敏感，字节级前缀
        // 匹配挡不住 `/Node_Modules`、`/Target` 这类变体。保守取宽——Linux 上
        // 只是把大小写变体也一并禁掉，绝不会放行任何本该被禁的路径
        self.cfg.deny_prefixes.iter().any(|p| {
            let p = p.as_bytes();
            name.len() >= p.len()
                && name.as_bytes()[..p.len()].eq_ignore_ascii_case(p)
        })
    }

    /// canonical 路径的每个组件再过一遍禁用清单。
    ///
    /// `canonicalize` 会把 Windows 8.3 短名（`GIT~1`）展开成真实名称、把
    /// 大小写变体落成磁盘上的实际拼写——字面段的禁用检查在符号链接/别名
    /// 通道上可能被绕开，这里在"真相"上再兜一道。
    fn canonical_path_denied(&self, abs: &Path, root_abs: &Path) -> bool {
        match abs.strip_prefix(root_abs) {
            Ok(rel) => rel.components().any(|c| {
                c.as_os_str()
                    .to_str()
                    .is_some_and(|n| self.is_denied_name(n))
            }),
            // 越界路径已在调用点的包含性检查里拒绝；这里兜底不拦
            Err(_) => false,
        }
    }

    fn is_denied(&self, path: &Path, _root: &Path) -> bool {
        path.file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| self.is_denied_name(n))
    }

    /// 内存缓存键：规范磁盘路径 +（动态压缩时）实际内容编码后缀。
    ///
    /// 不变式：键为 `path\0enc` 的条目**只可能**存放"路径 `path` 的原始字节经
    /// `enc` 压缩后的表示"，identity（无后缀）键只可能存放原始字节或预压缩变体
    /// 文件自身的字节——因为写侧与读侧都经过本函数、编码标签取自同一个协商结果。
    /// 分隔符选 NUL：文件系统路径不可能含 NUL（且请求入口已拒绝 NUL），
    /// 后缀无法被任何真实路径伪造碰撞；`invalidate` 用 `contains(路径)` 判失效，
    /// 追加后缀不影响失效语义。
    ///
    /// 副作用：本函数同时是**包含性检查**——越出挂载根的路径直接 `Err(403)`，
    /// 表示永不入库（失败关闭）。
    fn cache_key(
        &self,
        root: &Root,
        path: &Path,
        encoding: Option<&str>,
    ) -> Result<String, AppError> {
        // 同样失败关闭：回退字面路径会让"规范化后再判包含性"变成自证。
        let abs = path.canonicalize().map_err(|_| AppError::NotFound)?;
        if !abs.starts_with(&root.abs_dir) {
            return Err(AppError::Forbidden("路径越出静态资源根目录".into()));
        }
        let mut key = abs.to_string_lossy().to_string();
        if let Some(enc) = encoding {
            key.push('\0');
            key.push_str(enc);
        }
        Ok(key)
    }

    // ---------------------------------------------------------------------
    // 目录列表
    // ---------------------------------------------------------------------

    /// 目录列表页：列出**被请求的那个目录**（`dir`），标题与链接基址用实际请求路径
    /// （`url_path`，恒以 `/` 结尾）。
    ///
    /// 响应是即时生成的 HTML 表示，因此只带 `Content-Type`（由 `Response::html` 设置）：
    /// 绝不携带 `ETag` / `Last-Modified` / `Accept-Ranges`——把目录 mtime 当校验器会在
    /// 目录内容变化后仍命中旧的 304，`Range` 对动态页面也无意义。
    async fn list_directory(
        &self,
        root: &Root,
        dir: &Path,
        url_path: &str,
        query: Option<&str>,
    ) -> Response {
        if !self.cfg.dir_listing {
            return AppError::Forbidden("未启用目录列表".into()).into_response();
        }
        // 与文件读取同源的安全兜底：请求段虽已过滤 `..`/NUL/禁用名，但目录本身
        // 可能是指向根外的符号链接；canonicalize 后必须仍在挂载根内，否则拒绝。
        // 解析失败同样拒绝（回退字面路径会跳过符号链接检查）。
        let Ok(dir_abs) = dir.canonicalize() else {
            return AppError::NotFound.into_response();
        };
        if !dir_abs.starts_with(&root.abs_dir) {
            return AppError::Forbidden("路径越出静态资源根目录".into()).into_response();
        }
        // canonical 之后逐组件复查禁用清单（8.3 短名 / 大小写别名在这里现出真名）
        if self.canonical_path_denied(&dir_abs, &root.abs_dir) {
            return AppError::Forbidden("命中禁用前缀清单".into()).into_response();
        }
        let dir_file = match open_verified_directory(&dir_abs, &root.abs_dir) {
            Ok(file) => file,
            Err(_) => return AppError::NotFound.into_response(),
        };

        let mut entries: Vec<(String, u64, bool, u64)> = Vec::new();
        match tokio::fs::read_dir(&dir_abs).await {
            Ok(mut rd) => loop {
                match rd.next_entry().await {
                    Ok(Some(e)) => {
                        let name = e.file_name().to_string_lossy().to_string();
                        if self.is_denied_name(&name) {
                            continue;
                        }
                        let file_type = e.file_type().await.ok();
                        if file_type.is_some_and(|t| t.is_symlink()) {
                            continue; // 不通过列表探测根外链接目标的元数据
                        }
                        let md = e.metadata().await.ok();
                        let is_dir = md.as_ref().is_some_and(|m| m.is_dir());
                        let size = md.as_ref().map(|m| m.len()).unwrap_or(0);
                        let modified = md
                            .as_ref()
                            .and_then(|m| m.modified().ok())
                            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                            .map(|d| d.as_secs())
                            .unwrap_or(0);
                        entries.push((name, size, is_dir, modified));
                    }
                    Ok(None) => break,
                    Err(_) => break,
                }
            },
            Err(e) => return AppError::Internal(format!("读取目录失败: {e}")).into_response(),
        }
        // 枚举期间父目录可能被 rename+symlink 替换；发送页面前再次 canonicalize
        // 并与仍持有的目录句柄比对，边界变化时不泄漏任何条目。
        let current_path = match dir_abs.canonicalize() {
            Ok(p) if p == dir_abs && p.starts_with(&root.abs_dir) => p,
            _ => return AppError::Forbidden("目录边界发生变化".into()).into_response(),
        };
        let (opened, current) = match (dir_file.metadata(), std::fs::metadata(&current_path)) {
            (Ok(a), Ok(b)) => (a, b),
            _ => return AppError::NotFound.into_response(),
        };
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if opened.dev() != current.dev() || opened.ino() != current.ino() {
                return AppError::Forbidden("目录对象被替换".into()).into_response();
            }
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            if opened.file_attributes() != current.file_attributes()
                || opened.creation_time() != current.creation_time()
                || opened.last_write_time() != current.last_write_time()
            {
                return AppError::Forbidden("目录对象可能被替换".into()).into_response();
            }
        }
        let (sort_key, descending) = parse_dir_sort(query);
        // 目录始终优先；目录组和文件组内各自按 nginx autoindex 的 C=/O= 语义排序。
        entries.sort_by(|a, b| {
            b.2.cmp(&a.2).then_with(|| {
                let ord = match sort_key {
                    DirSortKey::Name => a.0.cmp(&b.0),
                    DirSortKey::Size => a.1.cmp(&b.1).then(a.0.cmp(&b.0)),
                    DirSortKey::Modified => a.3.cmp(&b.3).then(a.0.cmp(&b.0)),
                };
                if descending { ord.reverse() } else { ord }
            })
        });

        // 链接用**绝对路径** href（请求路径 + 条目名），不依赖浏览器按尾斜杠推导基址：
        // 挂载在子前缀或子目录时都不会再错链。
        let base = xorevia_core::http::uri::percent_encode(url_path);
        match self.cfg.dir_format {
            DirFormat::Html => {
                let title = html_escape(url_path);
                let mut body = BytesMut::new();
                body.extend_from_slice(
                    b"<!doctype html><html><head><meta charset=\"utf-8\"><title>Index of ",
                );
                body.extend_from_slice(title.as_bytes());
                body.extend_from_slice(b"</title></head><body><h1>Index of ");
                body.extend_from_slice(title.as_bytes());
                body.extend_from_slice(b"</h1><ul>");
                for (name, size, is_dir, modified) in &entries {
                    let display = if *is_dir {
                        format!("{name}/")
                    } else {
                        name.clone()
                    };
                    body.extend_from_slice(b"<li><a href=\"");
                    body.extend_from_slice(base.as_bytes());
                    body.extend_from_slice(
                        xorevia_core::http::uri::percent_encode(&display).as_bytes(),
                    );
                    body.extend_from_slice(b"\">");
                    body.extend_from_slice(html_escape(&display).as_bytes());
                    body.extend_from_slice(b"</a>");
                    // nginx 的 HTML 列表同时给时间与大小；时间默认 UTC，
                    // `autoindex_localtime on` 时按显式偏移换算。
                    let offset = if self.cfg.dir_localtime {
                        self.cfg.dir_tz_offset_minutes
                    } else {
                        0
                    };
                    body.extend_from_slice(
                        format!(" {}", autoindex_time(*modified as i64, offset)).as_bytes(),
                    );
                    if !is_dir {
                        let size = if self.cfg.dir_exact_size {
                            format!("{size} bytes")
                        } else {
                            human_size(*size)
                        };
                        body.extend_from_slice(format!(" ({size})").as_bytes());
                    }
                    body.extend_from_slice(b"</li>");
                }
                body.extend_from_slice(b"</ul></body></html>");
                Response::html(body.freeze())
            }
            // JSON / JSONP：字段顺序与 nginx 一致（name / type / size / mtime）。
            // 注：nginx 的 JSON 用 HTTP-date；机器消费者要的是"能解析"，不是本地化。
            DirFormat::Json | DirFormat::Jsonp => {
                let mut rows = Vec::with_capacity(entries.len());
                for (name, size, is_dir, modified) in &entries {
                    let kind = if *is_dir { "directory" } else { "file" };
                    let mut row =
                        format!("{{ \"name\":\"{}\", \"type\":\"{kind}\"", json_escape(name));
                    if !*is_dir {
                        row.push_str(&format!(", \"size\":{size}"));
                    }
                    row.push_str(&format!(
                        ", \"mtime\":\"{}\" }}",
                        clock::format_http_date(*modified as i64)
                    ));
                    rows.push(row);
                }
                let json = format!("[\n{}\n]\n", rows.join(",\n"));
                let body = match self.cfg.dir_format {
                    DirFormat::Jsonp => {
                        let Some(callback) = jsonp_callback(query) else {
                            return AppError::BadRequest(
                                "JSONP 目录列表需要一个合法的 callback 参数".into(),
                            )
                            .into_response();
                        };
                        format!("{callback}({json});")
                    }
                    _ => json,
                };
                // JSONP 是脚本而不是数据：给 `application/javascript`，否则浏览器不会当脚本执行
                let content_type = match self.cfg.dir_format {
                    DirFormat::Jsonp => "application/javascript",
                    _ => "application/json",
                };
                Response::builder()
                    .status(StatusCode::OK)
                    .header(KnownHeader::ContentType, content_type)
                    .body(body)
            }
            // XML：nginx 的 <file size= mtime=>名字</file> / <directory mtime=>名字</directory>
            DirFormat::Xml => {
                let mut body = String::with_capacity(64 + entries.len() * 80);
                body.push_str("<?xml version=\"1.0\"?>\n<list>\n");
                for (name, size, is_dir, modified) in &entries {
                    let mtime = clock::format_http_date(*modified as i64);
                    if *is_dir {
                        body.push_str(&format!(
                            "<directory mtime=\"{mtime}\">{}</directory>\n",
                            html_escape(name)
                        ));
                    } else {
                        body.push_str(&format!(
                            "<file mtime=\"{mtime}\" size=\"{size}\">{}</file>\n",
                            html_escape(name)
                        ));
                    }
                }
                body.push_str("</list>\n");
                Response::builder()
                    .status(StatusCode::OK)
                    .header(KnownHeader::ContentType, "text/xml; charset=utf-8")
                    .body(body)
            }
        }
    }
}

/// 供 `media` 子模块与同 crate 调用点复用的安全打开入口。
pub(crate) fn open_verified_file(
    path: &Path,
    root: &Path,
) -> std::io::Result<std::fs::File> {
    ServeDir::open_verified_file(path, root)
}

fn open_verified_directory(path: &Path, root: &Path) -> std::io::Result<std::fs::File> {
    ServeDir::open_verified_directory(path, root)
}

fn open_verified_any(path: &Path, root: &Path) -> std::io::Result<std::fs::File> {
    ServeDir::open_verified_any(path, root)
}

impl Default for ServeDir {
    fn default() -> ServeDir {
        ServeDir::new()
    }
}

/// 只暴露"会影响对外行为"的配置项：缓存句柄与根目录的磁盘路径不进 `Debug`
/// （路径可能含部署机的绝对路径，日志里没必要泄漏）。
impl fmt::Debug for ServeDir {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServeDir")
            .field("mounts", &self.roots.len())
            .field("spa", &self.cfg.spa)
            .field("dir_listing", &self.cfg.dir_listing)
            .field("random_index", &self.cfg.random_index)
            .field("try_files", &self.cfg.try_files)
            .field("precompressed", &self.cfg.precompressed)
            .finish()
    }
}

/// `cold_target` 的两种结果：能直接出库（301 / 目录列表），或得到一个已验证目标。
#[allow(clippy::large_enum_variant)] // Cold path; keep the direct Response without an extra box.
enum Cold {
    Response(Response),
    Target(Arc<Target>),
}

/// `pick_variant` 的结果（磁盘后缀 → 响应里的编码标签）。
struct PickedVariant {
    variant: Variant,
    encoding: &'static str,
}

fn unknown_encoding() -> AppError {
    AppError::Internal("内部：未知内容编码标签".into())
}

impl Target {
    /// 目标条目由缓存持有 `Arc`；`Lru::insert` 交回同一个句柄，所以这里不需要 `Clone`
    /// （`OnceLock` / `AtomicU64` 本来也不可克隆）。
    fn charge(&self, url: &str) -> usize {
        url.len() + self.disk.as_path().to_string_lossy().len() + 256
    }
}

// ---------------------------------------------------------------------------
// 头部派生视图（惰性一次，之后共享）
// ---------------------------------------------------------------------------

/// 304 的头部：去掉 `Content-Length` / `Content-Encoding` / `Content-Type`。
fn h304(rep: &Arc<Rep>) -> HeaderMap {
    rep.h304
        .get_or_init(|| {
            let mut h = rep.headers.clone();
            h.remove(KnownHeader::ContentLength);
            h.remove(KnownHeader::ContentEncoding);
            h.remove(KnownHeader::ContentType);
            h
        })
        .clone()
}

/// 416 的头部：与 200 同源但**不带 `Content-Length`**；非变体表示也不带
/// `Content-Encoding`（原实现在 416 之前还没写编码标签，此处保持逐字段一致）。
#[cfg(feature = "range")]
fn h416(rep: &Arc<Rep>) -> HeaderMap {
    let mut h = rep.headers.clone();
    h.remove(KnownHeader::ContentLength);
    if !rep.is_variant {
        h.remove(KnownHeader::ContentEncoding);
    }
    h
}

/// 206 的头部：分片来自原始文件，所以必须去掉 `Content-Encoding`。
#[cfg(feature = "range")]
fn h206(rep: &Arc<Rep>) -> HeaderMap {
    h416(rep)
}

/// 每次响应独立的 boundary：随机种子 + 时间 + 进程内序号，避免被文件内容预测。
#[cfg(feature = "range")]
fn multipart_boundary() -> String {
    use std::hash::BuildHasher;
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    // 两个独立随机种子各产生 64 位，拼成不可预测的 128 位临时键。
    let a = std::collections::hash_map::RandomState::new().hash_one((seq, nanos));
    let b = std::collections::hash_map::RandomState::new().hash_one(nanos);
    format!("xorevia-{a:016x}{b:016x}")
}

/// `multipart/byteranges` 报体：一边读文件一边发，不把多段内容整体读进内存。
///
/// 用流式报体（chunked）而不是 `Content-Length`：多段响应的总长虽然可以预算，
/// 但要为它引入"已知长度的多段 Body"这一新类型；chunked 是等价合法的表达，
/// 且读取失败时能立刻终止连接而不是发一个长度对不上的响应。
#[cfg(feature = "range")]
fn multipart_body(
    path: Arc<PathBuf>,
    root: PathBuf,
    content_type: Vec<u8>,
    total: u64,
    boundary: String,
    parts: Vec<range::ByteRange>,
) -> Body {
    use std::io::SeekFrom;
    use tokio::io::{AsyncReadExt, AsyncSeekExt};

    let (tx, body) = Body::channel(4);
    tokio::spawn(async move {
        let file = match tokio::task::spawn_blocking(move || {
            open_verified_file(&path, &root)
        })
        .await
        {
            Ok(Ok(file)) => file,
            Ok(Err(e)) => {
                let _ = tx.send(Err(e)).await;
                return;
            }
            Err(e) => {
                let _ = tx.send(Err(std::io::Error::other(e.to_string()))).await;
                return;
            }
        };
        let mut file = match file.metadata() {
            Ok(meta) if meta.len() >= total => tokio::fs::File::from_std(file),
            _ => {
                let _ = tx
                    .send(Err(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "file shrank before serving multipart ranges",
                    )))
                    .await;
                return;
            }
        };
        for (i, r) in parts.iter().enumerate() {
            let mut head = Vec::with_capacity(128 + content_type.len());
            if i > 0 {
                head.extend_from_slice(b"\r\n");
            }
            head.extend_from_slice(b"--");
            head.extend_from_slice(boundary.as_bytes());
            head.extend_from_slice(b"\r\nContent-Type: ");
            head.extend_from_slice(&content_type);
            head.extend_from_slice(b"\r\nContent-Range: bytes ");
            push_u64(&mut head, r.start);
            head.push(b'-');
            push_u64(&mut head, r.end);
            head.push(b'/');
            push_u64(&mut head, total);
            head.extend_from_slice(b"\r\n\r\n");
            if tx.send(Ok(Bytes::from(head))).await.is_err() {
                return;
            }
            if let Err(e) = file.seek(SeekFrom::Start(r.start)).await {
                let _ = tx.send(Err(e)).await;
                return;
            }
            let mut remaining = r.len();
            let mut buf = vec![0u8; 64 * 1024];
            while remaining > 0 {
                let want = remaining.min(buf.len() as u64) as usize;
                match file.read(&mut buf[..want]).await {
                    Ok(0) => {
                        // 文件在请求中途被截断：chunked 允许用错误终止，不能悄悄少发
                        let _ = tx
                            .send(Err(std::io::Error::new(
                                std::io::ErrorKind::UnexpectedEof,
                                "file shrank while serving multipart ranges",
                            )))
                            .await;
                        return;
                    }
                    Ok(n) => {
                        remaining -= n as u64;
                        if tx
                            .send(Ok(Bytes::copy_from_slice(&buf[..n])))
                            .await
                            .is_err()
                        {
                            return;
                        }
                    }
                    Err(e) => {
                        let _ = tx.send(Err(e)).await;
                        return;
                    }
                }
            }
        }
        let _ = tx
            .send(Ok(Bytes::from(format!("\r\n--{boundary}--\r\n"))))
            .await;
    });
    body
}

/// 嵌入资源的多段 Range 报体：字节来自编译期表，按 `multipart/byteranges` 格式拼装。
/// 与磁盘版 `multipart_body` 输出逐字节一致（含段间 CRLF 与收尾边界），只是不 seek 文件。
#[cfg(feature = "range")]
fn multipart_body_embedded(
    asset: &EmbeddedAsset,
    content_type: Vec<u8>,
    total: u64,
    boundary: String,
    parts: Vec<range::ByteRange>,
) -> Body {
    let mut out = Vec::with_capacity(256 + (total as usize).min(64 * 1024));
    for (i, r) in parts.iter().enumerate() {
        if i > 0 {
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(b"--");
        out.extend_from_slice(boundary.as_bytes());
        out.extend_from_slice(b"\r\nContent-Type: ");
        out.extend_from_slice(&content_type);
        out.extend_from_slice(b"\r\nContent-Range: bytes ");
        push_u64(&mut out, r.start);
        out.push(b'-');
        push_u64(&mut out, r.end);
        out.push(b'/');
        push_u64(&mut out, total);
        out.extend_from_slice(b"\r\n\r\n");
        // `range::resolve_with` 已按 total 约束过区间，这里仍做边界保护，
        // 任何异常都只跳过该段字节，绝不 panic（响应格式保持合法）。
        let start = r.start as usize;
        let end = (r.end + 1) as usize;
        if start <= end && end <= asset.bytes.len() {
            out.extend_from_slice(&asset.bytes[start..end]);
        }
    }
    out.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    Body::Fixed(Bytes::from(out))
}

/// 表示键里 `\0` 之前的部分 = canonical 磁盘路径（无后缀时整串就是路径）。
fn strip_enc(key: &str) -> String {
    match key.split_once('\0') {
        Some((path, _)) => path.to_string(),
        None => key.to_string(),
    }
}

/// 表示的内存记账：报体 + 固定头部 + 校验器文本 + 磁盘路径 + 表节点开销估计。
fn rep_charge(rep: &Rep) -> usize {
    let body = rep.body.as_ref().map(|b| b.len()).unwrap_or(0);
    let headers: usize = rep
        .headers
        .iter()
        .map(|(n, v)| n.as_bytes().len() + v.len())
        .sum();
    body + headers + rep.etag.len() + rep.path.as_path().to_string_lossy().len() + 96
}

// ---------------------------------------------------------------------------
// 动态压缩
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Default)]
struct AcceptEncoding {
    br: Option<u16>,
    gzip: Option<u16>,
    star: Option<u16>,
    identity: Option<u16>,
}

impl AcceptEncoding {
    fn parse(value: &str) -> AcceptEncoding {
        let mut out = AcceptEncoding::default();
        for item in value.split(',') {
            let mut parts = item.trim().split(';');
            let coding = parts.next().unwrap_or("").trim();
            if coding.is_empty() {
                continue;
            }
            let mut q = 1000;
            for attr in parts {
                if let Some((name, value)) = attr.trim().split_once('=')
                    && name.trim().eq_ignore_ascii_case("q")
                {
                    q = parse_qvalue(value.trim()).unwrap_or(0);
                }
            }
            if coding.eq_ignore_ascii_case("br") {
                out.br = Some(q);
            } else if coding.eq_ignore_ascii_case("gzip") || coding.eq_ignore_ascii_case("x-gzip") {
                out.gzip = Some(q);
            } else if coding.eq_ignore_ascii_case("identity") {
                out.identity = Some(q);
            } else if coding == "*" {
                out.star = Some(q);
            }
        }
        out
    }

    fn quality(&self, coding: &str) -> u16 {
        let explicit = if coding == "br" {
            self.br
        } else if coding == "gzip" {
            self.gzip
        } else {
            None
        };
        explicit.or(self.star).unwrap_or(0)
    }

    fn preference_order(&self) -> [(&'static str, u16); 2] {
        let mut order = [("br", self.quality("br")), ("gzip", self.quality("gzip"))];
        // 同权重按服务端偏好：br 优先。C 排序稳定，但这里显式表达。
        if order[1].1 > order[0].1 {
            order.swap(0, 1);
        }
        order
    }

    fn identity_acceptable(&self) -> bool {
        self.identity
            .unwrap_or_else(|| if self.star == Some(0) { 0 } else { 1000 })
            > 0
    }
}

fn parse_qvalue(value: &str) -> Option<u16> {
    let value = value.parse::<f32>().ok()?;
    if !value.is_finite() || !(0.0..=1.0).contains(&value) {
        return None;
    }
    Some((value * 1000.0).round() as u16)
}

/// 动态压缩协商：返回选定表示在内存中压缩时应使用的内容编码（`None` = identity）。
///
/// 判定集中在这里，是为了让缓存键、ETag 弱化、条件请求三处用到同一个结论；
/// 优先级（br > gzip）必须与 [`dynamic_compress`] 一致，否则读侧预测的编码与
/// 写侧缓存的编码落在不同键上，缓存永远命不中。
///
/// `compressible` 取自条目里预算好的 MIME 结论（原先每请求重扫一遍表）。
#[cfg(feature = "compress")]
fn negotiate_dynamic(
    accept: &AcceptEncoding,
    total: u64,
    compressible: bool,
    cfg: &EngineConfig,
) -> Option<&'static str> {
    if !compressible {
        return None;
    }
    if total < cfg.min_compress_bytes as u64 || total > cfg.max_memory_file {
        return None;
    }
    // 只能协商出**真正编译进当前依赖图**的编码：只开 `gzip` 裁剪掉 brotli 时，
    // 客户端同时接受 `br` 也必须回退到 gzip，不能选出一个「类型存在、实现不存在」
    // 的算法再在 `dynamic_compress` 处失败。
    let preferred = accept
        .preference_order()
        .into_iter()
        .find(|(encoding, quality)| {
            *quality > 0
                && xorevia_compress::Algorithm::from_token(encoding)
                    .is_some_and(|algo| algo.is_compiled())
        })?;
    Some(preferred.0)
}

#[cfg(not(feature = "compress"))]
fn negotiate_dynamic(
    accept: &AcceptEncoding,
    total: u64,
    compressible: bool,
    cfg: &EngineConfig,
) -> Option<&'static str> {
    // 编码器没有编译进来时静态引擎必须原样服务（feature 矩阵里 static-engine 单独过编译）。
    let _ = (accept, total, compressible, cfg);
    None
}

/// 读盘后按已协商的编码动态压缩。
///
/// 独立成函数是为了让 `static-engine` 与 `compress` 两个 feature 能真正解耦：
/// 关掉压缩时静态引擎仍要能编译并原样服务。
/// `enc` 来自 [`negotiate_dynamic`]：这里只允许实现同一个优先级映射，
/// 编码结果与协商标签不一致会直接污染缓存键的对应关系。
///
/// 返回 `None` = 负收益（已压缩内容 / 极小文件），调用方据此改走 identity 分支，
/// 避免体积反向膨胀，也让 `Content-Encoding` 与真实出库字节对齐。
#[cfg(feature = "compress")]
fn dynamic_compress(raw: &Bytes, cfg: &EngineConfig, enc: &'static str) -> Result<Option<Bytes>> {
    use xorevia_compress::Algorithm;

    let algo = match enc {
        "br" => Algorithm::Brotli,
        _ => Algorithm::Gzip,
    };
    // 防御性兜底：协商层已经按编译集合收窄，这里再挡一次，
    // 避免任何调用方把未编译的编码标签带进来时变成 500。
    if !algo.is_compiled() {
        return Ok(None);
    }
    let compressed = xorevia_compress::compress_bytes(raw, algo, cfg.quality)
        .map_err(|e| AppError::Internal(format!("压缩失败: {e}")))?;
    if compressed.len() < raw.len() {
        Ok(Some(Bytes::from(compressed)))
    } else {
        Ok(None)
    }
}

#[cfg(not(feature = "compress"))]
fn dynamic_compress(raw: &Bytes, _cfg: &EngineConfig, _enc: &'static str) -> Result<Option<Bytes>> {
    let _ = raw;
    Ok(None)
}

// ---------------------------------------------------------------------------
// 路径工具
// ---------------------------------------------------------------------------

fn normalize_prefix(prefix: &str) -> String {
    let p = prefix.trim();
    if p.is_empty() || p == "/" {
        String::new()
    } else {
        format!("/{}", p.trim_matches('/'))
    }
}

fn strip_query_only(path: &str) -> String {
    path.split(['?', '#']).next().unwrap_or(path).to_string()
}

fn escape_quoted(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

/// 目录列表的 URL 路径（标题与链接基址）：挂载前缀 + 相对路径，恒以 `/` 结尾。
/// 空相对路径（列挂载根）得到 `"/"` 或 `"<prefix>/"`，避免出现 `//` 或漏掉尾斜杠。
fn listing_url_path(prefix: &str, rel_path: &str) -> String {
    let mut out = String::with_capacity(prefix.len() + rel_path.len() + 2);
    out.push_str(prefix); // `""` 或 `"/docs"`（无前导外的尾斜杠）
    out.push('/');
    if !rel_path.is_empty() {
        out.push_str(rel_path);
        out.push('/');
    }
    out
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DirSortKey {
    Name,
    Size,
    Modified,
}

fn parse_dir_sort(query: Option<&str>) -> (DirSortKey, bool) {
    let mut key = DirSortKey::Name;
    let mut descending = false;
    for pair in query.unwrap_or("").split(['&', ';']) {
        let Some((name, value)) = pair.split_once('=') else {
            continue;
        };
        if name.eq_ignore_ascii_case("C") {
            key = match value.to_ascii_uppercase().as_str() {
                "S" => DirSortKey::Size,
                "M" => DirSortKey::Modified,
                _ => DirSortKey::Name,
            };
        } else if name.eq_ignore_ascii_case("O") {
            descending = value.eq_ignore_ascii_case("D");
        }
    }
    (key, descending)
}

/// 无第三方依赖的随机种子：高分辨率时钟 ⊕ 进程内单调计数器。
///
/// 用途只有"目录里挑一个文件"（`random_index`），不需要密码学强度；但要足够打散，
/// 否则同一毫秒内的并发请求会永远落在同一个桶。xorshift64* 做最终混淆。
fn random_seed() -> u64 {
    use std::sync::atomic::AtomicU64;
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let mut x = nanos ^ SEQ.fetch_add(0x9E37_79B9_7F4A_7C15, Ordering::Relaxed);
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    x.wrapping_mul(0x2545_F491_4F6C_DD1D)
}

fn human_size(size: u64) -> String {
    if size < 1024 {
        return format!("{size} bytes");
    }
    const UNITS: [&str; 5] = ["K", "M", "G", "T", "P"];
    let mut value = size as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() {
        value /= 1024.0;
        unit += 1;
    }
    let label = UNITS[unit.saturating_sub(1)];
    if value >= 10.0 {
        format!("{value:.0}{label}")
    } else {
        format!("{value:.1}{label}")
    }
}

/// HTML 文本/属性转义。目录名与请求路径都可能含 `<`、`>`、`&`、`"`
/// （`safe_path_segment` 不拦这些），不转义会让含特殊字符的文件名在列表页构成 XSS。
/// JSON 字符串转义（只处理必须转义的字符；非 ASCII 原样输出，JSON 允许 UTF-8）。
fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 || c as u32 == 0x7f => {
                out.push_str(&format!("\\u{:04x}", c as u32))
            }
            c => out.push(c),
        }
    }
    out
}

/// 从查询串里取 JSONP 回调名，并按 JS 标识符路径校验（`a.b.c`）。
///
/// 原样回显 `callback` 等于把响应变成反射型 XSS 的载体（回调名里可以塞
/// `<script>` 或换行）；nginx 不校验，这里**必须**校验。非法名返回 `None`，
/// 调用方以 400 拒绝，而不是悄悄退回 JSON（那会让"配了 JSONP 却拿到 JSON"难以发现）。
fn jsonp_callback(query: Option<&str>) -> Option<String> {
    let raw = query?
        .split('&')
        .find_map(|kv| kv.strip_prefix("callback="))?;
    if raw.is_empty() || raw.len() > 64 {
        return None;
    }
    let ok = raw.split('.').all(|part| {
        let mut chars = part.chars();
        matches!(chars.next(), Some(c) if c.is_ascii_alphabetic() || c == '_' || c == '$')
            && chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$')
    });
    ok.then(|| raw.to_string())
}

fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

/// `Handler<S>` 适配：静态引擎不依赖业务状态。
impl<S> xorevia_handler::Handler<S> for ServeDir
where
    S: Clone + Send + Sync + 'static,
{
    fn call(&self, req: Request, _state: S) -> BoxFuture<'static, Response> {
        let engine = self.clone();
        std::boxed::Box::pin(async move { engine.serve(&req).await })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn accept(value: &str) -> AcceptEncoding {
        AcceptEncoding::parse(value)
    }

    fn engine_cfg(min: usize, max: u64) -> EngineConfig {
        EngineConfig {
            min_compress_bytes: min,
            max_memory_file: max,
            ..Default::default()
        }
    }

    #[test]
    fn autoindex_time_matches_nginx_format() {
        assert_eq!(autoindex_time(0, 0), "01-Jan-1970 00:00");
        assert_eq!(autoindex_time(0, 480), "01-Jan-1970 08:00");
        assert_eq!(autoindex_time(0, -300), "31-Dec-1969 19:00");
    }

    /// 第八轮 B-4：排除前缀必须按段比较。
    ///
    /// 路由侧折叠空段，`//api/nope` 会落进静态引擎；字面前缀匹配放行它，
    /// 未命中的 API 路径就回 200 壳页（C-2 不变量的同形态回归）。
    #[test]
    fn excluded_prefix_matching_is_segment_based() {
        assert!(path_under("/api/nope", "/api"));
        assert!(path_under("/api", "/api"));
        assert!(path_under("//api/nope", "/api"), "空段必须被折叠");
        assert!(path_under("/api/", "/api"));
        assert!(!path_under("/apix/nope", "/api"), "不得按字符串前缀命中");
        assert!(!path_under("/", "/api"));
        assert!(!path_under("/ap", "/api"));
    }

    #[test]
    fn gzip_types_whitelist_matches_nginx_semantics() {
        let mut c = engine_cfg(1024, 512 * 1024);
        c.compress_types = Some(vec!["application/json".to_string()]);
        assert!(c.compressible("/srv/a.html"), "text/html 永远压缩");
        assert!(c.compressible("/srv/a.json"), "列入白名单");
        assert!(!c.compressible("/srv/a.txt"), "未列入白名单不压");
        c.compress_types = Some(vec!["text/*".to_string()]);
        assert!(c.compressible("/srv/a.txt"), "text/* 前缀通配");
        assert!(!c.compressible("/srv/a.png"), "text/* 不匹配 image/png");
        c.compress_types = Some(vec!["*".to_string()]);
        assert!(c.compressible("/srv/a.bin"), "* 匹配任意");
        assert!(mime_matches("text/*", "text/plain"));
        assert!(!mime_matches("text/*", "application/json"));
        assert!(!mime_matches("application/json", "text/plain"));
    }

    /// `etag off` 只关掉 ETag；`Last-Modified` / `If-Modified-Since` 仍然工作。
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn etag_off_still_honors_if_modified_since() {
        let dir = temp_fixture("etag_off");
        std::fs::write(dir.join("a.txt"), b"hello").expect("写文件");
        let s = ServeDir::new()
            .dir("/", &dir)
            .etag(false)
            .spa_mode(SpaMode::NotFound);

        let r = s.serve(&Request::get("/a.txt")).await;
        assert_eq!(r.status(), StatusCode::OK);
        assert!(
            r.headers().get(KnownHeader::Etag).is_none(),
            "etag off 不应发送 ETag"
        );
        let last_modified = String::from_utf8_lossy(
            r.headers()
                .get(KnownHeader::LastModified)
                .expect("Last-Modified 必须保留"),
        )
        .into_owned();

        let mut req = Request::get("/a.txt");
        req.headers_mut().insert("if-modified-since", last_modified);
        let r2 = s.serve(&req).await;
        assert_eq!(r2.status(), StatusCode::NOT_MODIFIED, "IMS 仍然生效");
        std::fs::remove_dir_all(&dir).expect("清理夹具");
    }

    /// 嵌入根的虚拟绝对路径（如 `/index.html.br`）绝不能被拿去探测宿主磁盘，
    /// 否则部署机器上恰好有同名文件时就会把它当作前端资源发出去（本地文件读取）。
    #[test]
    fn embedded_root_never_probes_disk_variants() {
        let fs = Arc::new(EmbeddedFs::new(vec![EmbeddedAsset::new(
            "/index.html",
            b"<h1>x</h1>",
            1_700_000_000,
        )]));
        let root = Root::embedded("/", fs, false);
        let target = Arc::new(Target::new(
            Arc::new(PathBuf::from("/index.html")),
            Fingerprint::of(10, None),
            true,
            false,
        ));
        let s = ServeDir::new();
        for header in ["br", "gzip", "br, gzip", "*"] {
            assert!(
                s.pick_variant(&root, &target, &accept(header)).is_none(),
                "嵌入根不得探测磁盘变体（Accept-Encoding: {header}）"
            );
        }
    }

    /// 编译期嵌入后端：命中 / SPA / 排除前缀 / 目录重定向 / Range 全部复用磁盘语义，
    /// 但字节来自内存表（测试里根本不存在这些文件，磁盘后端必然 404）。
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn embedded_fs_serves_bytes_without_any_disk_file() {
        let fs = Arc::new(EmbeddedFs::new(vec![
            EmbeddedAsset::new("/index.html", b"<h1>embedded</h1>", 1_700_000_000),
            EmbeddedAsset::new("/assets/app.js", b"console.log(1)", 1_700_000_000),
        ]));
        let s = ServeDir::new()
            .embedded_dir("/", fs)
            .spa_mode(SpaMode::Index)
            .exclude_prefix("/api")
            .max_memory_file(1024);

        let r = s.serve(&Request::get("/assets/app.js")).await;
        assert_eq!(r.status(), StatusCode::OK);
        assert_eq!(r.body().as_bytes().expect("固定报体"), b"console.log(1)");
        assert!(r.headers().get(KnownHeader::Etag).is_some());

        // SPA 回退只针对无扩展名路径；带扩展名的缺失资源保持 404。
        let r = s.serve(&Request::get("/deep/route")).await;
        assert_eq!(r.status(), StatusCode::OK);
        assert_eq!(r.body().as_bytes().expect("固定报体"), b"<h1>embedded</h1>");
        let r = s.serve(&Request::get("/missing.js")).await;
        assert_eq!(r.status(), StatusCode::NOT_FOUND);

        // 排除前缀与目录补斜杠与磁盘侧逐条一致。
        let r = s.serve(&Request::get("/api/nope")).await;
        assert_eq!(r.status(), StatusCode::NOT_FOUND);
        let r = s.serve(&Request::get("/assets")).await;
        assert_eq!(r.status(), StatusCode::MOVED_PERMANENTLY);
        // 与磁盘侧同一口径：`/` 挂载前缀归一为空，因此重定向是相对路径 `assets/`。
        assert_eq!(r.headers().get(KnownHeader::Location).unwrap(), b"assets/");

        // Range 分片直接切内存字节（不经文件系统）。`range` 是裁剪开关，
        // 关闭时静态引擎本就不做区间协商，断言只在编译进该能力时成立。
        #[cfg(feature = "range")]
        {
            let mut req = Request::get("/assets/app.js");
            req.headers_mut().insert("range", "bytes=0-4");
            let r = s.serve(&req).await;
            assert_eq!(r.status(), StatusCode::PARTIAL_CONTENT);
            assert_eq!(r.body().as_bytes().expect("固定报体"), b"conso");
        }
    }

    /// 协商护栏在两种 feature 口径下都必须成立（阈值/上限/变体/类型/Accept-Encoding）。
    #[test]
    fn negotiation_guards_apply_in_both_feature_sets() {
        let c = engine_cfg(1024, 512 * 1024);
        assert_eq!(
            negotiate_dynamic(&accept("gzip"), 10, true, &c),
            None,
            "低于阈值不压"
        );
        assert_eq!(
            negotiate_dynamic(&accept("gzip"), c.max_memory_file + 1, true, &c),
            None,
            "超过单文件上限不进内存路径"
        );
        assert_eq!(
            negotiate_dynamic(&accept("gzip"), 2048, false, &c),
            None,
            "不可压缩类型不压"
        );
        assert_eq!(
            negotiate_dynamic(&accept(""), 2048, true, &c),
            None,
            "未声明 Accept-Encoding 不压（固定不变量）"
        );
    }

    /// 协商结果必须是当前依赖图里真实存在的编码器：只开 `gzip` 裁剪掉 brotli 时，
    /// `Accept-Encoding: gzip, br` 必须回退到 gzip，而不是协商出一个无法编码的 `br`。
    #[cfg(feature = "compress")]
    #[test]
    fn negotiation_never_picks_an_uncompiled_algorithm() {
        let c = engine_cfg(1024, 512 * 1024);
        for header in ["br", "gzip", "gzip, br", "br;q=1, gzip;q=0.8", "*"] {
            if let Some(picked) = negotiate_dynamic(&accept(header), 2048, true, &c) {
                let algo = xorevia_compress::Algorithm::from_token(picked)
                    .expect("协商结果必须是已知编码标签");
                assert!(
                    algo.is_compiled(),
                    "Accept-Encoding: {header} 协商出了未编译的 {picked}"
                );
            }
        }
    }

    #[cfg(feature = "compress")]
    #[test]
    fn negotiation_prefers_brotli_like_dynamic_compress() {
        let c = engine_cfg(1024, 512 * 1024);
        assert_eq!(
            negotiate_dynamic(&accept("gzip"), 2048, true, &c),
            Some("gzip")
        );
        let br = xorevia_compress::Algorithm::Brotli.is_compiled();
        assert_eq!(
            negotiate_dynamic(&accept("br"), 2048, true, &c),
            br.then_some("br"),
            "未编译 brotli 时不能协商出 br"
        );
        assert_eq!(
            negotiate_dynamic(&accept("gzip, br"), 2048, true, &c),
            Some(if br { "br" } else { "gzip" }),
            "读侧优先级必须与 dynamic_compress 完全一致，否则缓存键永远对不上；\
             且只能落在当前依赖图真实存在的编码器上"
        );
    }

    #[test]
    fn accept_encoding_qvalues_control_static_negotiation() {
        let preferred = accept("gzip;q=0.4, br;q=0.9").preference_order();
        assert_eq!(preferred[0].0, "br");
        assert_eq!(preferred[0].1, 900);
        assert_eq!(preferred[1].1, 400);

        let gzip_disabled = accept("gzip;q=0, *;q=1");
        assert_eq!(gzip_disabled.quality("gzip"), 0);
        assert_eq!(gzip_disabled.quality("br"), 1000);

        assert_eq!(
            accept("br;q=0.5, gzip;q=0.5").preference_order()[0].0,
            "br",
            "同权重按服务端偏好"
        );
        assert_eq!(accept("x-gzip").quality("gzip"), 1000);
        assert!(!accept("*;q=0").identity_acceptable());
        assert!(accept("br;q=0, gzip;q=0").identity_acceptable());
    }

    #[cfg(not(feature = "compress"))]
    #[test]
    fn negotiation_is_inert_without_codec() {
        let c = engine_cfg(1024, 512 * 1024);
        assert_eq!(
            negotiate_dynamic(&accept("br, gzip"), 2048, true, &c),
            None,
            "编码器未编译进静态引擎时必须原样服务"
        );
    }

    #[test]
    fn cache_key_carries_encoding_and_never_collides() {
        // 键 = 规范路径 + NUL 分隔的编码后缀；identity（无后缀）与 gzip/br 三个键互不相同。
        // `cache_key` 对 canonicalize 失败是**失败关闭**（回退字面路径会跳过符号链接
        // 解析），所以夹具必须是真实存在的文件，不能拿字面路径当输入。
        let base = std::env::temp_dir().join(format!("xorevia-cache-key-{}", std::process::id()));
        std::fs::create_dir_all(base.join("a")).unwrap();
        std::fs::write(base.join("a").join("app.js"), b"// fixture\n").unwrap();
        let base = base.canonicalize().unwrap();
        let p = base.join("a").join("app.js").canonicalize().unwrap();

        let s = ServeDir::new().dir("/static", &base);
        let root = &s.roots[0];
        let id = s.cache_key(root, &p, None).unwrap();
        let gz = s.cache_key(root, &p, Some("gzip")).unwrap();
        let br = s.cache_key(root, &p, Some("br")).unwrap();
        assert_eq!(id, p.to_string_lossy().to_string());
        assert_ne!(id, gz);
        assert_ne!(gz, br);
        assert_eq!(gz, format!("{id}\u{0}gzip"));
        assert_eq!(br, format!("{id}\u{0}br"));
        // `invalidate` 依赖 `contains(路径)` 判失效：追加后缀不得破坏失效匹配
        assert!(gz.contains(id.as_str()) && br.contains(id.as_str()));
        // 键里 `\0` 之前才是磁盘路径
        assert_eq!(strip_enc(&gz), id);
        assert_eq!(strip_enc(&id), id);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn cache_key_rejects_paths_outside_root() {
        let s = ServeDir::new().dir("/", Path::new("/static-files-root"));
        let root = &s.roots[0];
        assert!(
            s.cache_key(root, Path::new("/elsewhere/app.js"), Some("gzip"))
                .is_err()
        );
    }

    /// 槽位映射必须与协商标签一一对应，未知标签绝不落到 identity 槽。
    #[test]
    fn slot_mapping_is_exact() {
        assert_eq!(slot_of(None), Some(SLOT_IDENTITY));
        assert_eq!(slot_of(Some("gzip")), Some(SLOT_GZIP));
        assert_eq!(slot_of(Some("br")), Some(SLOT_BR));
        assert_eq!(slot_of(Some("deflate")), None, "未知编码不得复用别人的槽位");
    }

    /// `root.dir` 的 canonical 形式在挂载时算一次：包含性检查不再每请求 canonicalize 根。
    #[test]
    fn root_canonicalizes_dir_once_at_mount() {
        let dir = temp_fixture("mount_abs");
        let s = ServeDir::new().dir("/", &dir);
        let root = &s.roots[0];
        assert_eq!(root.abs_dir, dir.canonicalize().unwrap());
        // 不存在的目录不炸：退回字面路径，检查仍按字面判定（失败关闭）
        let s2 = ServeDir::new().dir("/", Path::new("/definitely-not-here-xyz"));
        assert_eq!(
            s2.roots[0].abs_dir,
            PathBuf::from("/definitely-not-here-xyz")
        );
        std::fs::remove_dir_all(&dir).expect("清理夹具");
    }

    /// 单元测试临时目录：放 `target/`（已 gitignore），用完即删（AGENTS.md §4.8）。
    fn temp_fixture(name: &str) -> PathBuf {
        let base = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/unit-static")
            .join(name);
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).expect("创建单元测试目录");
        base.canonicalize().expect("规范化夹具路径")
    }

    #[cfg(feature = "watch")]
    #[test]
    fn watch_retry_after_partial_failure_does_not_return_false_success() {
        let first = temp_fixture("watch_partial_first");
        let second = temp_fixture("watch_partial_second");
        let serve = ServeDir::new().dir("/first", &first).dir("/second", &second);

        // 模拟后一个 root 暂时不可监视：首个 watcher 已创建，第二个失败。
        std::fs::remove_dir_all(&second).expect("暂时移除第二个 root");
        assert!(serve.watch().is_err(), "缺失 root 的 watch 必须失败");
        assert!(
            serve
                .watchers
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .is_empty(),
            "部分成功的 watcher 不得提交为完整注册状态"
        );

        std::fs::create_dir_all(&second).expect("恢复第二个 root");
        serve.watch().expect("恢复后重试应注册全部 root");
        assert_eq!(
            serve
                .watchers
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .len(),
            2
        );
        serve.watch().expect("重复调用保持幂等");
        assert_eq!(
            serve
                .watchers
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .len(),
            2
        );
        std::fs::remove_dir_all(&first).expect("清理第一个夹具");
        std::fs::remove_dir_all(&second).expect("清理第二个夹具");
    }

    #[test]
    fn verified_open_accepts_regular_files_and_directories_inside_root() {
        let dir = temp_fixture("verified_open");
        std::fs::write(dir.join("a.txt"), b"safe").unwrap();
        let file = open_verified_file(&dir.join("a.txt"), &dir).unwrap();
        assert!(file.metadata().unwrap().is_file());
        let directory = open_verified_directory(&dir, &dir).unwrap();
        assert!(directory.metadata().unwrap().is_dir());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn verified_open_rejects_symlink_replacement_outside_root() {
        use std::os::unix::fs::symlink;

        let dir = temp_fixture("verified_open_link");
        let outside = temp_fixture("verified_open_outside");
        std::fs::write(outside.join("secret.txt"), b"secret").unwrap();
        symlink(outside.join("secret.txt"), dir.join("link.txt")).unwrap();
        assert!(
            open_verified_file(&dir.join("link.txt"), &dir).is_err(),
            "canonicalize 后打开的最终链接必须失败关闭"
        );
        std::fs::remove_dir_all(dir).unwrap();
        std::fs::remove_dir_all(outside).unwrap();
    }

    #[test]
    fn listing_url_path_always_ends_with_exactly_one_slash() {
        // 尾斜杠是相对/绝对链接正确解析与标题显示的基址；空相对路径（列挂载根）
        // 必须得到 "/" 或 "<prefix>/"，绝不能出现 "//" 或缺尾斜杠。
        assert_eq!(listing_url_path("", ""), "/");
        assert_eq!(listing_url_path("/docs", ""), "/docs/");
        assert_eq!(listing_url_path("", "sub"), "/sub/");
        assert_eq!(listing_url_path("/docs", "a/b"), "/docs/a/b/");
        assert!(!listing_url_path("/docs", "").contains("//"));
    }

    #[test]
    fn autoindex_sort_and_human_size_are_stable() {
        assert_eq!(parse_dir_sort(Some("C=N&O=A")), (DirSortKey::Name, false));
        assert_eq!(parse_dir_sort(Some("C=S;O=D")), (DirSortKey::Size, true));
        assert_eq!(
            parse_dir_sort(Some("C=M&O=A")),
            (DirSortKey::Modified, false)
        );
        assert_eq!(parse_dir_sort(Some("C=unknown")), (DirSortKey::Name, false));
        assert_eq!(human_size(1023), "1023 bytes");
        assert_eq!(human_size(1024), "1.0K");
        assert_eq!(human_size(10 * 1024), "10K");
        assert_eq!(human_size(15 * 1024 * 1024), "15M");
    }

    #[test]
    fn html_escape_blocks_script_injection_in_listing() {
        // safe_path_segment 不拦 < > & "，文件名/请求路径若原样写进 HTML 就是 XSS。
        assert_eq!(html_escape("<a>&\"'"), "&lt;a&gt;&amp;&quot;&#39;");
        assert_eq!(html_escape("plain/ok"), "plain/ok");
    }

    #[test]
    fn resolve_target_lists_the_requested_directory() {
        let dir = temp_fixture("resolve_listing");
        std::fs::create_dir_all(dir.join("sub")).expect("建子目录");
        std::fs::write(dir.join("sub").join("b.txt"), b"x").expect("写子文件");
        std::fs::write(dir.join("a.txt"), b"y").expect("写根文件");

        let s = ServeDir::new().dir("/", &dir).dir_listing(true);
        let root = &s.roots[0];

        // 子目录带尾斜杠 → Listing，且列的是子目录本身（不是挂载根）——核心修复点。
        match s.resolve_target(root, "sub/").unwrap() {
            Resolved::Listing { dir: d, url_path } => {
                assert_eq!(d, dir.join("sub"));
                assert_eq!(url_path, "/sub/");
            }
            _ => panic!("子目录应判为 Listing"),
        }
        // 子目录缺尾斜杠 → Redirect（301 补斜杠，无回归）。
        assert!(matches!(
            s.resolve_target(root, "sub").unwrap(),
            Resolved::Redirect(_)
        ));
        // 根目录（rel 为空）→ Listing，url_path="/"。
        match s.resolve_target(root, "").unwrap() {
            Resolved::Listing { url_path, .. } => assert_eq!(url_path, "/"),
            _ => panic!("根目录应判为 Listing"),
        }
        // 具体文件 → File（并带回判定用过的指纹，避免再 stat 一次）；不存在 → Miss。
        match s.resolve_target(root, "a.txt").unwrap() {
            Resolved::File { path, fp } => {
                assert_eq!(path, dir.join("a.txt"));
                assert_eq!(fp.size, 1);
            }
            _ => panic!("a.txt 应判为 File"),
        }
        assert!(matches!(
            s.resolve_target(root, "nope/").unwrap(),
            Resolved::Miss
        ));

        std::fs::remove_dir_all(&dir).expect("清理夹具");
    }

    /// 13 C-184：槽位填进 `Arc<Rep>` 后，钉住的表示体必须**回充**进 targets
    /// 预算。Target 自身 charge 只有几百字节；旧实现把整份报体挂在缓存里
    /// 却不计账，32 MiB 预算实际可驻留数 GB。
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn slot_fill_charges_the_pinned_rep_into_the_target_budget() {
        let dir = temp_fixture("target_charge");
        // 8 KiB 报体：远大于 Target 自身的几百字节 charge
        std::fs::write(dir.join("a.txt"), vec![b'x'; 8192]).expect("写夹具");
        let s = ServeDir::new().dir("/", &dir).spa_mode(SpaMode::NotFound);

        let r1 = s.serve(&Request::get("/a.txt")).await;
        assert_eq!(r1.status(), StatusCode::OK);
        let used = s.targets.used();
        assert!(
            used >= 8192,
            "targets 记账必须包含槽位钉住的表示体，实际 {used}"
        );

        // 二次请求走热路径（reps 命中 → 槽位回填 → 依然记账）
        let r2 = s.serve(&Request::get("/a.txt")).await;
        assert_eq!(r2.status(), StatusCode::OK);
        assert!(s.targets.used() >= 8192);
        std::fs::remove_dir_all(&dir).expect("清理夹具");
    }

    /// 已验证查询缓存的核心契约：**外部改动立即生效**（默认口径下与原实现等价）。
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn validated_lookup_reflects_out_of_band_file_change() {
        let dir = temp_fixture("validated_change");
        std::fs::write(dir.join("a.txt"), b"first").expect("写初版");
        let s = ServeDir::new().dir("/", &dir).spa_mode(SpaMode::NotFound);

        let r1 = s.serve(&Request::get("/a.txt")).await;
        assert_eq!(r1.status(), StatusCode::OK);
        assert_eq!(body_of(&r1), b"first");
        // 第一次请求已经把目标 + identity 表示放进缓存
        assert!(s.targets.get("/a.txt").is_some());

        // 带外改写（尺寸变化 => 指纹变化）：下一次请求必须看到新字节
        std::fs::write(dir.join("a.txt"), b"second-longer").expect("改写");
        let r2 = s.serve(&Request::get("/a.txt")).await;
        assert_eq!(r2.status(), StatusCode::OK);
        assert_eq!(body_of(&r2), b"second-longer", "指纹变了必须重建条目");

        // 等尺寸改写：mtime 也会变（秒级）；若同一秒内改写则与原实现的校验器精度一致，
        // 这里显式 `invalidate` 演示"部署脚本用哪个开关"。
        std::fs::write(dir.join("a.txt"), b"third-place!").expect("再改写");
        s.invalidate(&dir.join("a.txt"));
        let r3 = s.serve(&Request::get("/a.txt")).await;
        assert_eq!(
            body_of(&r3),
            b"third-place!",
            "invalidate 后必须立即读到新字节"
        );

        std::fs::remove_dir_all(&dir).expect("清理夹具");
    }

    /// 目标消失后再建立：负判定不缓存，新文件必须立即可见。
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn missing_then_created_is_visible_immediately() {
        let dir = temp_fixture("late_file");
        let s = ServeDir::new().dir("/", &dir).spa_mode(SpaMode::NotFound);
        let r = s.serve(&Request::get("/late.css")).await;
        assert_eq!(r.status(), StatusCode::NOT_FOUND);
        std::fs::write(dir.join("late.css"), b"body{}").expect("后建文件");
        let r2 = s.serve(&Request::get("/late.css")).await;
        assert_eq!(
            r2.status(),
            StatusCode::OK,
            "新建文件绝不能被缓存的负判定挡住"
        );
        assert_eq!(body_of(&r2), b"body{}");
        std::fs::remove_dir_all(&dir).expect("清理夹具");
    }

    /// `revalidate_after` 是显式换吞吐的开关：窗口内不做元数据复核，因此条目会保留。
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn revalidate_window_keeps_entry_until_invalidate() {
        let dir = temp_fixture("revalidate_window");
        std::fs::write(dir.join("w.txt"), b"old").expect("写旧值");
        let s = ServeDir::new()
            .dir("/", &dir)
            .spa_mode(SpaMode::NotFound)
            .revalidate_after(Duration::from_secs(60));
        assert_eq!(body_of(&s.serve(&Request::get("/w.txt")).await), b"old");
        std::fs::write(dir.join("w.txt"), b"brand-new").expect("写新值");
        // 窗口内：仍给旧字节（这就是被显式买下的取舍）
        assert_eq!(body_of(&s.serve(&Request::get("/w.txt")).await), b"old");
        s.invalidate_all();
        assert_eq!(
            body_of(&s.serve(&Request::get("/w.txt")).await),
            b"brand-new"
        );
        std::fs::remove_dir_all(&dir).expect("清理夹具");
    }

    /// `watch` feature：文件变更自动失效缓存，无需手动 invalidate。
    /// 与上面的 `revalidate_window_keeps_entry_until_invalidate` 对照——同样 60s 窗口，
    /// 那个靠手动 invalidate 才看到新字节，这个靠 watcher 自动失效即可看到。
    #[cfg(feature = "watch")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn watch_invalidates_cache_on_file_change() {
        let dir = temp_fixture("watch_invalidate");
        let file = dir.join("w.txt");
        std::fs::write(&file, b"old").expect("写旧值");
        let s = ServeDir::new()
            .dir("/", &dir)
            .spa_mode(SpaMode::NotFound)
            .revalidate_after(Duration::from_secs(60));
        s.watch().expect("启动文件监听");
        // watch 幂等：重复调用不应重复注册导致报错
        s.watch().expect("watch 必须幂等");
        assert_eq!(body_of(&s.serve(&Request::get("/w.txt")).await), b"old");

        std::fs::write(&file, b"brand-new").expect("写新值");
        // 轮询等待 watcher 触发失效（文件系统事件异步到达，给足 3 秒）。
        let mut seen = false;
        for _ in 0..60 {
            tokio::time::sleep(Duration::from_millis(50)).await;
            if body_of(&s.serve(&Request::get("/w.txt")).await) == b"brand-new" {
                seen = true;
                break;
            }
        }
        assert!(seen, "watch 必须在文件变更后自动失效缓存并让新字节可见");
        std::fs::remove_dir_all(&dir).expect("清理夹具");
    }

    /// `trust_hashed_filenames` 开关的**宿主实现**必须真实生效，且只能作用于哈希名。
    ///
    /// 三条臂都是**可失败的**（AGENTS.md §4-9：任何对外宣告都要绑定真实实现）：
    /// ① 默认关 → 哈希名与普通名一样，改写下一个请求立刻可见（与改动前逐字节一致）；
    /// ② 开启后 → 哈希名跳过复核（**若实现被改成对所有文件都跳过，第三条臂必红**）；
    /// ③ 开启后 → **非**哈希名（`index.html`）仍每请求复核。
    /// 第三条是"改 HTML 立刻生效"不被削弱的关键护栏。
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn trust_hashed_filenames_is_host_backed_and_opt_in() {
        // ---- ① 默认关：哈希名与普通名一样，改写立刻可见 ----
        let dir = temp_fixture("trust_hashed_off");
        std::fs::write(dir.join("app.a1b2c3.js"), b"old-hash").expect("写初版");
        let off = ServeDir::new().dir("/", &dir).spa_mode(SpaMode::NotFound);
        assert!(
            !off.cfg.trust_hashed,
            "该开关必须默认关闭（改变默认新鲜度语义等于偷偷买走一条不变量）"
        );
        assert_eq!(
            body_of(&off.serve(&Request::get("/app.a1b2c3.js")).await),
            b"old-hash"
        );
        std::fs::write(dir.join("app.a1b2c3.js"), b"new-hash-longer").expect("带外改写");
        assert_eq!(
            body_of(&off.serve(&Request::get("/app.a1b2c3.js")).await),
            b"new-hash-longer",
            "默认口径下哈希名资源也必须在下一个请求立刻看到新字节"
        );
        std::fs::remove_dir_all(&dir).expect("清理夹具");

        // ---- ②/③ 显式开启：哈希名跳过复核，非哈希名不受影响 ----
        let dir = temp_fixture("trust_hashed_on");
        std::fs::write(dir.join("app.a1b2c3.js"), b"old-hash").expect("写初版");
        std::fs::write(dir.join("index.html"), b"<p>old</p>").expect("写 HTML");
        std::fs::write(dir.join("plain.txt"), b"old-plain").expect("写普通名");
        let on = ServeDir::new()
            .dir("/", &dir)
            .spa_mode(SpaMode::NotFound)
            .trust_hashed_filenames(true);
        assert_eq!(
            body_of(&on.serve(&Request::get("/app.a1b2c3.js")).await),
            b"old-hash"
        );
        assert_eq!(
            body_of(&on.serve(&Request::get("/index.html")).await),
            b"<p>old</p>"
        );
        assert_eq!(
            body_of(&on.serve(&Request::get("/plain.txt")).await),
            b"old-plain"
        );
        // 断言判定本身：只有哈希名被标成 hashed
        assert!(
            on.targets.get("/app.a1b2c3.js").is_some_and(|t| t.hashed),
            "哈希名必须被 looks_hashed 认出来，否则旁路根本不生效"
        );
        assert!(
            on.targets.get("/index.html").is_some_and(|t| !t.hashed),
            "index.html 不是哈希名，绝不能被标成 hashed"
        );
        assert!(
            on.targets.get("/plain.txt").is_some_and(|t| !t.hashed),
            "普通名绝不能被标成 hashed"
        );

        std::fs::write(dir.join("app.a1b2c3.js"), b"new-hash-longer").expect("带外改写哈希名");
        std::fs::write(dir.join("index.html"), b"<p>newer</p>").expect("带外改写 HTML");
        std::fs::write(dir.join("plain.txt"), b"new-plain-longer").expect("带外改写普通名");

        assert_eq!(
            body_of(&on.serve(&Request::get("/app.a1b2c3.js")).await),
            b"old-hash",
            "② 开启后哈希名条目按约定保留（该 URL 的字节在构造上不变）"
        );
        assert_eq!(
            body_of(&on.serve(&Request::get("/index.html")).await),
            b"<p>newer</p>",
            "③ 非哈希名（HTML 壳）绝不能一起被跳过复核：改 HTML 必须立刻生效"
        );
        assert_eq!(
            body_of(&on.serve(&Request::get("/plain.txt")).await),
            b"new-plain-longer",
            "③ 普通名同样必须每请求复核"
        );
        // 显式失效仍然必须立即生效（旁路不是"无法作废"）
        on.invalidate(&dir.join("app.a1b2c3.js"));
        assert_eq!(
            body_of(&on.serve(&Request::get("/app.a1b2c3.js")).await),
            b"new-hash-longer",
            "invalidate 必须能穿透 trust_hashed 的旁路"
        );
        std::fs::remove_dir_all(&dir).expect("清理夹具");
    }

    /// 缓存关闭（`memory_cache(0)`）时行为必须与"每请求跑完整管线"一致。
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn memory_cache_zero_disables_lookups() {
        let dir = temp_fixture("cache_off");
        std::fs::write(dir.join("o.txt"), b"plain").expect("写文件");
        let s = ServeDir::new()
            .dir("/", &dir)
            .memory_cache(0)
            .spa_mode(SpaMode::NotFound);
        assert!(s.cache_stats().is_none(), "关闭缓存时不得报出命中率");
        assert_eq!(body_of(&s.serve(&Request::get("/o.txt")).await), b"plain");
        assert!(s.targets.get("/o.txt").is_none(), "关闭后不该有条目");
        assert_eq!(body_of(&s.serve(&Request::get("/o.txt")).await), b"plain");
        std::fs::remove_dir_all(&dir).expect("清理夹具");
    }

    /// 越界判定必须与是否命中缓存无关：伪造 URL 永远进不到条目里。
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn validated_lookup_never_serves_escaped_paths() {
        let dir = temp_fixture("escape_lookup");
        std::fs::create_dir_all(&dir).expect("建目录");
        // 根外哨兵（若被服务出去就是泄漏）
        let outside = dir.parent().expect("有上级").join("escape-sentinel.txt");
        std::fs::write(&outside, b"secret").expect("写根外哨兵");

        let s = ServeDir::new().dir("/", &dir).spa_mode(SpaMode::NotFound);
        // 先正常命中一次，把缓存弄热
        std::fs::write(dir.join("ok.txt"), b"ok").expect("写正常文件");
        assert_eq!(body_of(&s.serve(&Request::get("/ok.txt")).await), b"ok");

        for probe in [
            "/../escape-sentinel.txt",
            "/%2e%2e/escape-sentinel.txt",
            "/..%2f..%2fescape-sentinel.txt",
            "/./../escape-sentinel.txt",
        ] {
            let r = s.serve(&Request::get(probe)).await;
            let text = String::from_utf8_lossy(&body_of(&r)).into_owned();
            assert!(
                r.status() == StatusCode::NOT_FOUND || r.status() == StatusCode::FORBIDDEN,
                "{probe} 必须失败关闭，实际 {}",
                r.status()
            );
            assert!(!text.contains("secret"), "{probe} 泄漏了根外文件: {text}");
        }
        let _ = std::fs::remove_file(&outside);
        std::fs::remove_dir_all(&dir).expect("清理夹具");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn list_directory_renders_requested_dir_and_carries_no_validators() {
        let dir = temp_fixture("render_listing");
        std::fs::create_dir_all(dir.join("sub")).expect("建子目录");
        std::fs::write(dir.join("sub").join("inside.txt"), b"hello").expect("写子文件");
        // 根里的哨兵文件绝不能出现在子目录列表里（证明列的是被请求目录）。
        std::fs::write(dir.join("root-sentinel.txt"), b"z").expect("写根文件");
        // 被拒绝名（deny_prefixes 默认含 `.`）不应列出。
        std::fs::write(dir.join("sub").join(".hidden"), b"z").expect("写隐藏文件");

        let s = ServeDir::new().dir("/", &dir).dir_listing(true);
        let root = &s.roots[0];
        let resp = s
            .list_directory(root, &dir.join("sub"), "/sub/", None)
            .await;

        assert_eq!(resp.status(), StatusCode::OK);
        // Content-Type 来自 Response::html；生成型页面不得携带任何文件校验器/Range 头。
        assert!(
            resp.headers()
                .get(KnownHeader::ContentType)
                .is_some_and(|v| String::from_utf8_lossy(v).contains("text/html"))
        );
        for h in [
            KnownHeader::Etag,
            KnownHeader::LastModified,
            KnownHeader::AcceptRanges,
            KnownHeader::CacheControl,
        ] {
            assert!(
                resp.headers().get(h).is_none(),
                "目录列表不得声明校验器/缓存/Range 头: {h:?}"
            );
        }

        let body = String::from_utf8_lossy(resp.body().as_bytes().expect("固定报体")).into_owned();
        assert!(
            body.contains("Index of /sub/"),
            "标题应为实际请求路径: {body}"
        );
        assert!(body.contains("inside.txt"), "应列出子目录内容: {body}");
        assert!(
            !body.contains("root-sentinel.txt"),
            "子目录列表绝不能混入根目录内容: {body}"
        );
        assert!(!body.contains(".hidden"), "被拒绝名不得出现在列表: {body}");
        // 目录内绝对链接：基址 = 请求路径，条目带尾斜杠/文件名。
        assert!(
            body.contains("href=\"/sub/inside.txt\""),
            "链接应为指向被请求目录的绝对路径: {body}"
        );

        std::fs::remove_dir_all(&dir).expect("清理夹具");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn list_directory_refuses_dir_outside_mount_root() {
        // 列目录与读文件同源的安全兜底：即便被喂一个越界目录，也不能泄漏其内容。
        let dir = temp_fixture("escape_listing");
        std::fs::create_dir_all(&dir).expect("建目录");
        let outside = std::env::temp_dir();
        let s = ServeDir::new().dir("/", &dir).dir_listing(true);
        let root = &s.roots[0];
        let resp = s.list_directory(root, &outside, "/../../", None).await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN, "越界目录必须 403");
        std::fs::remove_dir_all(&dir).expect("清理夹具");
    }

    /// 条件请求必须吃条目里预生成的 ETag，且与"现算"结果一致。
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn warm_hit_still_answers_conditional_requests() {
        let dir = temp_fixture("conditional_warm");
        std::fs::write(dir.join("c.txt"), "conditional".repeat(200).into_bytes()).expect("写文件");
        let s = ServeDir::new().dir("/", &dir).spa_mode(SpaMode::NotFound);

        let first = s.serve(&Request::get("/c.txt")).await;
        let etag = header_of(&first, KnownHeader::Etag);
        assert!(
            !etag.starts_with("W/"),
            "identity 表示必须是强校验器: {etag}"
        );
        // 再来一次普通 GET 把条目弄热
        assert_eq!(body_of(&s.serve(&Request::get("/c.txt")).await).len(), 2200);

        let mut h = HeaderMap::new();
        h.insert(KnownHeader::IfNoneMatch, etag.as_str());
        let req = Request::build(Method::Get, "/c.txt", h, Body::Empty).expect("构造请求");
        let r = s.serve(&req).await;
        assert_eq!(
            r.status(),
            StatusCode::NOT_MODIFIED,
            "热条目仍要正确回执 304"
        );
        // 304 不得带 Content-Length / Content-Encoding / Content-Type
        for hd in [
            KnownHeader::ContentLength,
            KnownHeader::ContentEncoding,
            KnownHeader::ContentType,
        ] {
            assert!(r.headers().get(hd).is_none(), "304 不得带 {hd:?}");
        }
        std::fs::remove_dir_all(&dir).expect("清理夹具");
    }

    /// HEAD 与 GET 的头部（含 `Content-Length`）必须逐字段一致。
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn head_headers_match_get_from_warm_entry() {
        let dir = temp_fixture("head_get");
        std::fs::write(dir.join("h.txt"), b"0123456789").expect("写文件");
        let s = ServeDir::new().dir("/", &dir).spa_mode(SpaMode::NotFound);
        let get = s.serve(&Request::get("/h.txt")).await;
        // 弄热之后再来一次，确保用的是同一份预生成头部
        let _ = s.serve(&Request::get("/h.txt")).await;

        let req = Request::build(Method::Head, "/h.txt", HeaderMap::new(), Body::Empty)
            .expect("构造 HEAD 请求");
        let head = s.serve(&req).await;
        assert_eq!(head.status(), StatusCode::OK);
        for hd in [
            KnownHeader::ContentType,
            KnownHeader::Etag,
            KnownHeader::LastModified,
            KnownHeader::ContentLength,
        ] {
            assert_eq!(
                header_of(&head, hd),
                header_of(&get, hd),
                "HEAD 的 {hd:?} 必须与 GET 逐字段一致"
            );
        }
        assert_eq!(header_of(&head, KnownHeader::ContentLength), "10");
        // 编码器负责抑制 HEAD 报体；引擎侧不得写报体字节进 body
        assert!(matches!(head.body(), Body::Fixed(_)));
        std::fs::remove_dir_all(&dir).expect("清理夹具");
    }

    #[cfg(feature = "compress")]
    #[test]
    fn dynamic_compress_returns_bytes_or_identity_fallback() {
        // 高重复内容：正收益，返回压缩字节
        let raw = Bytes::from("function tick(){return 1;}\n".repeat(400).into_bytes());
        let out = dynamic_compress(&raw, &engine_cfg(1024, 512 * 1024), "gzip").unwrap();
        assert!(out.is_some());
        assert!(out.as_ref().unwrap().len() < raw.len());
        let br = xorevia_compress::Algorithm::Brotli.is_compiled();
        let out_br = dynamic_compress(&raw, &engine_cfg(1024, 512 * 1024), "br").unwrap();
        assert_eq!(out_br.is_some(), br, "未编译 brotli 时必须原样返回（None）");
        if let Some(out_br) = out_br {
            assert!(out_br.len() < raw.len());
        }
        // 负收益必须回退（None），调用方据此把键/槽位/编码标签一起退回 identity
        let tiny = Bytes::from_static(b"ab");
        assert!(
            dynamic_compress(&tiny, &engine_cfg(1024, 512 * 1024), "gzip")
                .unwrap()
                .is_none()
        );
    }

    /// `gzip_static always`：不声明 `Accept-Encoding` 也拿预压缩文件；
    /// `off` 即使客户端接受也不探测变体。
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn precompressed_always_ignores_accept_encoding() {
        let dir = temp_fixture("precompressed_always");
        std::fs::write(dir.join("a.txt"), b"raw-bytes").expect("写原文件");
        std::fs::write(dir.join("a.txt.gz"), b"gz-bytes").expect("写预压缩文件");

        let on = ServeDir::new().dir("/", &dir).spa_mode(SpaMode::NotFound);
        assert_eq!(
            body_of(&on.serve(&Request::get("/a.txt")).await),
            b"raw-bytes",
            "默认 on 在客户端未声明编码时发原文"
        );
        let mut h = HeaderMap::new();
        h.insert(KnownHeader::AcceptEncoding, "gzip");
        let gz_req = Request::build(Method::Get, "/a.txt", h, Body::Empty).expect("构造请求");
        let gz = on.serve(&gz_req).await;
        assert_eq!(header_of(&gz, KnownHeader::ContentEncoding), "gzip");
        assert_eq!(body_of(&gz), b"gz-bytes");

        let always = ServeDir::new()
            .dir("/", &dir)
            .precompressed_always(true)
            .spa_mode(SpaMode::NotFound);
        let forced = always.serve(&Request::get("/a.txt")).await;
        assert_eq!(
            header_of(&forced, KnownHeader::ContentEncoding),
            "gzip",
            "gzip_static always 必须忽略 Accept-Encoding"
        );
        assert_eq!(body_of(&forced), b"gz-bytes");

        let off = ServeDir::new()
            .dir("/", &dir)
            .precompressed(false)
            .spa_mode(SpaMode::NotFound);
        let plain = off.serve(&gz_req).await;
        assert_eq!(header_of(&plain, KnownHeader::ContentEncoding), "");
        assert_eq!(body_of(&plain), b"raw-bytes");

        std::fs::remove_dir_all(&dir).expect("清理夹具");
    }

    /// 表示隔离（缺陷 B 的单元层护栏）：identity 与 gzip 两个槽位互不串门。
    #[cfg(feature = "compress")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn identity_and_compressed_slots_never_cross() {
        let dir = temp_fixture("slot_isolation");
        let raw = "export const row = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';\n".repeat(80);
        std::fs::write(dir.join("big.js"), raw.as_bytes()).expect("写夹具");
        let s = ServeDir::new().dir("/", &dir).spa_mode(SpaMode::NotFound);

        let mut h = HeaderMap::new();
        h.insert(KnownHeader::AcceptEncoding, "gzip");
        let gz_req = Request::build(Method::Get, "/big.js", h, Body::Empty).expect("构造请求");
        let gz = s.serve(&gz_req).await;
        assert_eq!(header_of(&gz, KnownHeader::ContentEncoding), "gzip");
        assert!(gz.body().as_bytes().unwrap().starts_with(&[0x1f, 0x8b][..]));
        assert!(
            header_of(&gz, KnownHeader::Etag).starts_with("W/"),
            "转换表示必须弱化校验器"
        );

        let id = s.serve(&Request::get("/big.js")).await;
        assert_eq!(
            header_of(&id, KnownHeader::ContentEncoding),
            "",
            "identity 请求不得收到 Content-Encoding"
        );
        assert_eq!(body_of(&id), raw.as_bytes(), "identity 必须拿到原始字节");

        // 再来一次 gzip：命中带后缀的槽位，头部仍然自洽
        let gz2 = s.serve(&gz_req).await;
        assert_eq!(header_of(&gz2, KnownHeader::ContentEncoding), "gzip");
        assert_eq!(
            gz2.body().as_bytes().unwrap(),
            gz.body().as_bytes().unwrap()
        );
        std::fs::remove_dir_all(&dir).expect("清理夹具");
    }

    /// 未声明 `Accept-Encoding` 时不得压缩；`Vary` 恒且只有一份。
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn vary_is_present_once_and_encoding_absent() {
        let dir = temp_fixture("vary_once");
        std::fs::write(dir.join("v.js"), "x".repeat(4000).into_bytes()).expect("写文件");
        let s = ServeDir::new().dir("/", &dir).spa_mode(SpaMode::NotFound);
        for _ in 0..2 {
            let r = s.serve(&Request::get("/v.js")).await;
            assert_eq!(header_of(&r, KnownHeader::ContentEncoding), "");
            let vary = r
                .headers()
                .get_all(KnownHeader::Vary)
                .iter()
                .map(|v| String::from_utf8_lossy(v).into_owned())
                .collect::<Vec<String>>();
            assert_eq!(vary.len(), 1, "Vary 必须幂等，实际 {vary:?}");
            assert!(vary[0].eq_ignore_ascii_case("Accept-Encoding"), "{vary:?}");
        }
        std::fs::remove_dir_all(&dir).expect("清理夹具");
    }

    // --- 目录列表格式 / max_ranges --------------------------------------------

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn directory_listing_formats_render_machine_readable_bodies() {
        let dir = temp_fixture("listing_formats");
        std::fs::create_dir_all(dir.join("sub")).expect("建子目录");
        std::fs::write(dir.join("a.txt"), b"hello").expect("写文件");

        let json = ServeDir::new()
            .dir("/", &dir)
            .dir_listing(true)
            .dir_format(DirFormat::Json);
        let resp = json
            .list_directory(&json.roots[0], &dir, "/", Some("C=N"))
            .await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            String::from_utf8_lossy(resp.headers().get(KnownHeader::ContentType).unwrap()),
            "application/json"
        );
        let body = String::from_utf8_lossy(resp.body().as_bytes().unwrap()).into_owned();
        assert!(body.starts_with('['), "JSON 必须是数组: {body}");
        assert!(body.contains("\"name\":\"a.txt\""), "{body}");
        assert!(body.contains("\"type\":\"file\""), "{body}");
        assert!(body.contains("\"size\":5"), "{body}");
        assert!(body.contains("\"name\":\"sub\""), "{body}");
        assert!(body.contains("\"type\":\"directory\""), "{body}");
        assert!(body.contains("\"mtime\":\""), "{body}");

        let xml = ServeDir::new()
            .dir("/", &dir)
            .dir_listing(true)
            .dir_format(DirFormat::Xml);
        let resp = xml.list_directory(&xml.roots[0], &dir, "/", None).await;
        assert_eq!(
            String::from_utf8_lossy(resp.headers().get(KnownHeader::ContentType).unwrap()),
            "text/xml; charset=utf-8"
        );
        let body = String::from_utf8_lossy(resp.body().as_bytes().unwrap()).into_owned();
        assert!(body.starts_with("<?xml version=\"1.0\"?>"), "{body}");
        assert!(body.contains("<file mtime="), "{body}");
        assert!(body.contains("size=\"5\">a.txt</file>"), "{body}");
        assert!(body.contains("<directory mtime="), "{body}");

        // JSONP：回调名从 query 取；没有/非法 callback 一律 400（绝不悄悄退回 JSON）
        let jsonp = ServeDir::new()
            .dir("/", &dir)
            .dir_listing(true)
            .dir_format(DirFormat::Jsonp);
        let resp = jsonp
            .list_directory(&jsonp.roots[0], &dir, "/", Some("callback=cb.show"))
            .await;
        let body = String::from_utf8_lossy(resp.body().as_bytes().unwrap()).into_owned();
        assert!(body.starts_with("cb.show(["), "{body}");
        assert!(body.trim_end().ends_with(");"), "{body}");

        let missing = jsonp.list_directory(&jsonp.roots[0], &dir, "/", None).await;
        assert_eq!(missing.status(), StatusCode::BAD_REQUEST);
        let evil = jsonp
            .list_directory(&jsonp.roots[0], &dir, "/", Some("callback=<script>"))
            .await;
        assert_eq!(evil.status(), StatusCode::BAD_REQUEST);

        std::fs::remove_dir_all(&dir).expect("清理夹具");
    }

    // 没有 `range` feature 时引擎根本不看 `Range` 头，这条断言只能在开着它时成立
    #[cfg(feature = "range")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn max_ranges_controls_multi_range_handling() {
        let dir = temp_fixture("max_ranges");
        std::fs::write(dir.join("f.txt"), b"0123456789").expect("写文件");
        let req = || {
            let mut r = Request::get("/f.txt");
            r.headers_mut()
                .insert(KnownHeader::Range, "bytes=0-1,4-5,8-9");
            r
        };

        // 默认 16：三段 → multipart/byteranges
        let s = ServeDir::new().dir("/", &dir).spa_mode(SpaMode::NotFound);
        let r = s.serve(&req()).await;
        assert_eq!(r.status(), StatusCode::PARTIAL_CONTENT);
        assert!(
            String::from_utf8_lossy(r.headers().get(KnownHeader::ContentType).unwrap())
                .starts_with("multipart/byteranges")
        );

        // 上限 2：超过 → 按 nginx 语义忽略 Range，回 200 全量
        let s = ServeDir::new()
            .dir("/", &dir)
            .spa_mode(SpaMode::NotFound)
            .max_ranges(2);
        let r = s.serve(&req()).await;
        assert_eq!(r.status(), StatusCode::OK);
        assert_eq!(body_of(&r), b"0123456789");
        assert!(r.headers().get(KnownHeader::ContentRange).is_none());

        // 0 = 完全忽略 Range（单段也不处理）
        let s = ServeDir::new()
            .dir("/", &dir)
            .spa_mode(SpaMode::NotFound)
            .max_ranges(0);
        let mut single = Request::get("/f.txt");
        single.headers_mut().insert(KnownHeader::Range, "bytes=0-1");
        let r = s.serve(&single).await;
        assert_eq!(r.status(), StatusCode::OK);
        assert_eq!(body_of(&r), b"0123456789");

        std::fs::remove_dir_all(&dir).expect("清理夹具");
    }

    // --- try_files / random_index --------------------------------------------

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn try_files_serves_the_first_existing_candidate() {
        let dir = temp_fixture("try_files_hit");
        std::fs::write(dir.join("index.html"), b"shell").expect("写壳页");
        std::fs::write(dir.join("page.html"), b"page-body").expect("写页面");
        std::fs::write(dir.join("a.txt"), b"a-body").expect("写文件");
        let s = ServeDir::new()
            .dir("/", &dir)
            .spa_mode(SpaMode::NotFound)
            .try_files(&["$uri", "$uri/", "$uri.html", "/index.html", "=404"])
            .expect("候选合法");

        // 第一个候选命中：普通文件不受影响
        let r = s.serve(&Request::get("/a.txt")).await;
        assert_eq!(r.status(), StatusCode::OK);
        assert_eq!(body_of(&r), b"a-body");

        // `$uri` / `$uri/` 未命中，`$uri.html` 命中：干净 URL → 静态页
        let r = s.serve(&Request::get("/page")).await;
        assert_eq!(r.status(), StatusCode::OK);
        assert_eq!(body_of(&r), b"page-body");
        assert_eq!(
            header_of(&r, KnownHeader::ContentType),
            "text/html; charset=utf-8"
        );

        // 全部路径候选落空 → 字面回退项
        let r = s.serve(&Request::get("/deep/link")).await;
        assert_eq!(r.status(), StatusCode::OK);
        assert_eq!(body_of(&r), b"shell");

        std::fs::remove_dir_all(&dir).expect("清理夹具");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn try_files_status_terminator_wins_over_spa_mode() {
        let dir = temp_fixture("try_files_status");
        std::fs::write(dir.join("index.html"), b"shell").expect("写壳页");
        // 故意同时打开 SPA：try_files 一旦配置，就不再走 SPA 回退（候选链自己表达回退）
        let s = ServeDir::new()
            .dir("/", &dir)
            .spa_mode(SpaMode::Index)
            .try_files(&["$uri", "=404"])
            .expect("候选合法");
        let r = s.serve(&Request::get("/missing")).await;
        assert_eq!(r.status(), StatusCode::NOT_FOUND);
        assert_ne!(
            body_of(&r),
            b"shell",
            "try_files 配了 `=404` 就不许再回 SPA 壳页"
        );

        // 目录缺索引且未开列表：`$uri/` 不算命中，继续走到终止项
        let s2 = ServeDir::new()
            .dir("/", &dir)
            .try_files(&["$uri/", "=403"])
            .expect("候选合法");
        assert_eq!(
            s2.serve(&Request::get("/nope/")).await.status(),
            StatusCode::FORBIDDEN
        );

        std::fs::remove_dir_all(&dir).expect("清理夹具");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn try_files_last_literal_uri_miss_defers_to_the_app_layer() {
        let dir = temp_fixture("try_files_internal");
        std::fs::write(dir.join("index.html"), b"shell").expect("写壳页");
        std::fs::write(dir.join("real.html"), b"real-page").expect("写文件");

        // 末项是**不存在**的字面 URI：静态引擎不自己 404，而是把目标写进响应扩展，
        // 由持有路由表的 `App` 做内部跳转（单独用引擎时就是 404）。
        let s = ServeDir::new()
            .dir("/", &dir)
            .spa_mode(SpaMode::NotFound)
            .try_files(&["$uri", "/app-fallback"])
            .expect("候选合法");
        let r = s.serve(&Request::get("/missing/page")).await;
        assert_eq!(r.status(), StatusCode::NOT_FOUND);
        assert_eq!(
            r.extensions()
                .get::<TryFilesRedirect>()
                .map(|t| t.0.as_str()),
            Some("/app-fallback"),
            "末项未命中必须请求内部跳转"
        );

        // 末项是**存在**的字面文件：直接服务，不产生内部跳转
        let s = ServeDir::new()
            .dir("/", &dir)
            .spa_mode(SpaMode::NotFound)
            .try_files(&["$uri", "/real.html"])
            .expect("候选合法");
        let r = s.serve(&Request::get("/missing")).await;
        assert_eq!(r.status(), StatusCode::OK);
        assert_eq!(body_of(&r), b"real-page");
        assert!(
            r.extensions().get::<TryFilesRedirect>().is_none(),
            "命中的字面候选不得再触发内部跳转"
        );

        std::fs::remove_dir_all(&dir).expect("清理夹具");
    }

    /// `$request_filename`：命中文件时把**实际服务的磁盘路径**写进响应扩展；
    /// 未命中（404 / 目录列表 / 纯动态）时没有扩展（变量为空）。
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn served_file_reports_request_filename_in_response_extensions() {
        let dir = temp_fixture("request_filename");
        std::fs::write(dir.join("index.html"), b"hi").expect("写文件");
        let s = ServeDir::new().dir("/", &dir).spa_mode(SpaMode::NotFound);

        let r = s.serve(&Request::get("/index.html")).await;
        assert_eq!(r.status(), StatusCode::OK);
        let actual = r
            .extensions()
            .get::<xorevia_core::context::RequestFilename>()
            .map(|f| f.0.clone());
        let expected = dir.join("index.html").canonicalize().expect("canonicalize");
        assert_eq!(actual.as_deref(), Some(expected.to_string_lossy().as_ref()));

        let r = s.serve(&Request::get("/missing")).await;
        assert_eq!(r.status(), StatusCode::NOT_FOUND);
        assert!(
            r.extensions()
                .get::<xorevia_core::context::RequestFilename>()
                .is_none()
        );

        std::fs::remove_dir_all(&dir).expect("清理夹具");
    }

    #[test]
    fn try_files_rejects_configurations_it_cannot_honour() {
        use TryFilesError::*;
        assert!(matches!(ServeDir::new().try_files(&[]).unwrap_err(), Empty));
        // 相对路径 / 未知变量 / 越界段 / 非法状态码一律构造期报错
        for bad in [
            "index.html",
            "$arg_x",
            "/../etc/passwd",
            "=abc",
            "=99",
            "=600",
        ] {
            assert!(
                matches!(ServeDir::new().try_files(&[bad]).unwrap_err(), BadItem(_)),
                "{bad:?} 必须被拒绝"
            );
        }
        // `=code` 只能在末尾：后面的候选永远不会被尝试
        assert!(matches!(
            ServeDir::new()
                .try_files(&["=404", "/index.html"])
                .unwrap_err(),
            StatusNotLast
        ));
        assert!(matches!(
            ServeDir::new().try_files(&["=404", "$uri"]).unwrap_err(),
            StatusNotLast
        ));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn try_files_skips_derived_candidates_it_may_not_serve() {
        let dir = temp_fixture("try_files_derived");
        std::fs::write(dir.join("index.html"), b"shell").expect("写壳页");
        std::fs::write(dir.join(".env"), b"secret").expect("写敏感文件");
        let s = ServeDir::new()
            .dir("/", &dir)
            .spa_mode(SpaMode::NotFound)
            .try_files(&["$uri", "$uri.html", "/index.html", "=404"])
            .expect("候选合法");

        // 根路径上的 `$uri.html` 会拼出 `.html`（被禁名）：必须当作"不存在"，
        // 继续走到 `/index.html`，而不是把一次正常的首页请求变成 403。
        let root = s.serve(&Request::get("/")).await;
        assert_eq!(root.status(), StatusCode::OK);
        assert_eq!(body_of(&root), b"shell");

        // 首个候选是请求者直接点的路径：被禁名照旧拒绝（安全边界不因回退链放宽）
        let denied = s.serve(&Request::get("/.env")).await;
        assert_eq!(denied.status(), StatusCode::FORBIDDEN);

        std::fs::remove_dir_all(&dir).expect("清理夹具");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn try_files_sees_a_file_that_appears_after_a_fallback_hit() {
        let dir = temp_fixture("try_files_appears");
        std::fs::write(dir.join("index.html"), b"shell").expect("写壳页");
        let s = ServeDir::new()
            .dir("/", &dir)
            .try_files(&["$uri", "/index.html", "=404"])
            .expect("候选合法");

        // 回退命中不会把 URL→目标缓存钉在 index.html 上
        let r = s.serve(&Request::get("/late.txt")).await;
        assert_eq!(body_of(&r), b"shell");
        assert!(
            s.targets.get("/late.txt").is_none(),
            "非首个候选的命中不得进 URL→目标缓存"
        );

        std::fs::write(dir.join("late.txt"), b"late-body").expect("补文件");
        let r = s.serve(&Request::get("/late.txt")).await;
        assert_eq!(body_of(&r), b"late-body", "后来出现的文件必须立刻轮到自己");

        std::fs::remove_dir_all(&dir).expect("清理夹具");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn random_index_serves_a_real_file_every_time() {
        let dir = temp_fixture("random_index");
        std::fs::write(dir.join("a.txt"), b"aaa").expect("写 a");
        std::fs::write(dir.join("b.txt"), b"bbb").expect("写 b");
        std::fs::write(dir.join(".secret"), b"never").expect("写隐藏文件");
        std::fs::create_dir_all(dir.join("sub")).expect("建子目录");
        let s = ServeDir::new()
            .dir("/", &dir)
            .spa_mode(SpaMode::NotFound)
            .random_index(true);

        let mut seen = std::collections::HashSet::new();
        for _ in 0..40 {
            let r = s.serve(&Request::get("/")).await;
            assert_eq!(r.status(), StatusCode::OK);
            let body = body_of(&r);
            assert!(
                body == b"aaa" || body == b"bbb",
                "只能抽到普通文件，实际 {body:?}"
            );
            seen.insert(body.clone());
            assert!(
                s.targets.get("/").is_none(),
                "随机抽签结果不得进 URL→目标缓存（否则永远同一个文件）"
            );
        }
        assert_eq!(seen.len(), 2, "40 次抽签必须覆盖两个文件: {seen:?}");

        // 关闭后回到未命中
        let off = ServeDir::new()
            .dir("/", &dir)
            .spa_mode(SpaMode::NotFound)
            .random_index(false);
        assert_eq!(
            off.serve(&Request::get("/")).await.status(),
            StatusCode::NOT_FOUND
        );

        std::fs::remove_dir_all(&dir).expect("清理夹具");
    }

    // --- 断言辅助 -----------------------------------------------------------

    /// FLV：`?start=N` 按 nginx 口径补常量 13 字节头，长度 = 13 + (size - N)。
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn flv_start_prepends_the_fixed_header() {
        let dir = temp_fixture("flv_start");
        std::fs::write(dir.join("a.flv"), b"0123456789abcdefghij").expect("写 flv");
        let s = ServeDir::new().dir("/", &dir).flv(true);

        let r = s.serve(&Request::get("/a.flv?start=5")).await;
        assert_eq!(r.status(), StatusCode::OK);
        assert_eq!(
            header_of(&r, KnownHeader::ContentLength),
            (media::FLV_HEADER.len() + 15).to_string(),
            "Content-Length = 13 + (size - start)"
        );
        match r.body() {
            Body::File(f) => {
                assert_eq!(&f.prefix[..], media::FLV_HEADER);
                assert_eq!(f.start, 5);
                assert_eq!(f.len, 15);
            }
            other => panic!("应为合成文件报体，实际 {other:?}"),
        }

        // 偏移越界 / 非法：nginx 回落 start=0 → 正常整文件（无前缀）
        for q in ["?start=20", "?start=0", "?start=abc"] {
            let r = s.serve(&Request::get(&format!("/a.flv{q}"))).await;
            assert_eq!(r.status(), StatusCode::OK);
            assert_eq!(
                body_of(&r),
                b"0123456789abcdefghij".to_vec(),
                "{q} 应回落整文件"
            );
            assert!(
                header_of(&r, KnownHeader::ContentLength) == "20",
                "{q} 长度应为文件原长"
            );
        }
        std::fs::remove_dir_all(&dir).expect("清理夹具");
    }

    /// MP4 faststart：`moov` 后置的文件被重排成 `ftyp + moov(已平移 stco) + mdat`。
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn mp4_faststart_patches_chunk_offsets() {
        let (bytes, old_data, moov_len, ftyp_len) = non_faststart_mp4();
        let dir = temp_fixture("mp4_faststart");
        std::fs::write(dir.join("v.mp4"), &bytes).expect("写 mp4");
        let s = ServeDir::new().dir("/", &dir).mp4(true);

        let r = s.serve(&Request::get("/v.mp4?start=0")).await;
        match r.body() {
            Body::File(f) => {
                // prefix = ftyp + 平移后的 moov + mdat 头（8 字节）
                let prefix_len = ftyp_len + moov_len + 8;
                assert_eq!(f.prefix.len(), prefix_len, "合成头长度");
                assert_eq!(f.start, old_data, "数据起点仍是原 mdat 数据区");
                assert_eq!(f.len, 8, "mdat 数据长度");
                assert_eq!(
                    header_of(&r, KnownHeader::ContentLength),
                    (prefix_len + 8).to_string()
                );

                // stco 的表项被平移到新的 mdat 数据起点（= prefix 长度）
                let at = f
                    .prefix
                    .windows(4)
                    .position(|w| w == b"stco")
                    .expect("合成 moov 里应有 stco");
                let patched = u32::from_be_bytes([
                    f.prefix[at + 12],
                    f.prefix[at + 13],
                    f.prefix[at + 14],
                    f.prefix[at + 15],
                ]) as usize;
                assert_eq!(patched, prefix_len, "stco 平移到新数据起点");
            }
            other => panic!("应为 faststart 合成报体，实际 {other:?}"),
        }

        // 已是 faststart（moov 在 mdat 前）：不重排，按整文件返回。
        let fast = already_faststart_mp4();
        std::fs::write(dir.join("ok.mp4"), &fast).expect("写 faststart mp4");
        let r = s.serve(&Request::get("/ok.mp4")).await;
        assert_eq!(r.status(), StatusCode::OK);
        assert_eq!(body_of(&r), fast, "已 faststart 应整文件原样返回");
        assert_eq!(
            header_of(&r, KnownHeader::ContentLength),
            fast.len().to_string()
        );
        std::fs::remove_dir_all(&dir).expect("清理夹具");
    }

    /// 构造 `ftyp + mdat + moov(stco→mdat 数据)` 的非 faststart 文件。
    /// 返回 (字节, mdat 数据起点, moov 长度, ftyp 长度)。
    fn non_faststart_mp4() -> (Vec<u8>, u64, usize, usize) {
        let ftyp = atom(b"ftyp", b"isom\0\0\0\0isom");
        let old_data = (ftyp.len() + 8) as u64; // mdat 头 8 字节
        let mut stco_payload = vec![0u8, 0, 0, 0, 0, 0, 0, 1];
        stco_payload.extend_from_slice(&(old_data as u32).to_be_bytes());
        let moov = atom(
            b"moov",
            &atom(
                b"trak",
                &atom(
                    b"mdia",
                    &atom(b"minf", &atom(b"stbl", &atom(b"stco", &stco_payload))),
                ),
            ),
        );
        let mut bytes = ftyp.clone();
        bytes.extend_from_slice(&atom(b"mdat", b"12345678"));
        bytes.extend_from_slice(&moov);
        (bytes, old_data, moov.len(), ftyp.len())
    }

    fn already_faststart_mp4() -> Vec<u8> {
        let ftyp = atom(b"ftyp", b"isom\0\0\0\0isom");
        let moov = atom(
            b"moov",
            &atom(
                b"trak",
                &atom(
                    b"mdia",
                    &atom(
                        b"minf",
                        &atom(
                            b"stbl",
                            &atom(b"stco", &[0u8, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0]),
                        ),
                    ),
                ),
            ),
        );
        let mut bytes = ftyp;
        bytes.extend_from_slice(&moov);
        bytes.extend_from_slice(&atom(b"mdat", b"12345678"));
        bytes
    }

    fn atom(kind: &[u8; 4], payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + payload.len());
        out.extend_from_slice(&((8 + payload.len()) as u32).to_be_bytes());
        out.extend_from_slice(kind);
        out.extend_from_slice(payload);
        out
    }

    #[test]
    fn media_query_parsing_matches_nginx_rules() {
        assert_eq!(media::arg_value(Some("start=5&x=1"), "start"), Some("5"));
        assert_eq!(media::arg_value(Some("x=1;start=9"), "start"), Some("9"));
        assert_eq!(media::arg_value(Some("start="), "start"), Some(""));
        assert_eq!(media::arg_value(Some("xstart=1"), "start"), None);
        assert_eq!(media::arg_value(None, "start"), None);

        assert_eq!(media::parse_seconds("12"), Some(12));
        assert_eq!(media::parse_seconds("12.5"), Some(12));
        assert_eq!(media::parse_seconds("12.345"), Some(12));
        assert_eq!(media::parse_seconds("12.3456"), None, "最多 3 位小数");
        assert_eq!(media::parse_seconds("-1"), None);
        assert_eq!(media::parse_seconds(".5"), None);
        assert_eq!(media::parse_seconds("abc"), None);
        assert!(media::is_mp4_ext("MP4"));
        assert!(!media::is_mp4_ext("m4p"));
    }

    fn body_of(resp: &Response) -> Vec<u8> {
        resp.body()
            .as_bytes()
            .map(|b| b.to_vec())
            .unwrap_or_default()
    }

    fn header_of(resp: &Response, name: KnownHeader) -> String {
        resp.headers()
            .get(name)
            .map(|v| String::from_utf8_lossy(v).into_owned())
            .unwrap_or_default()
    }
}
