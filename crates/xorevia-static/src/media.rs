//! 媒体伪流式：nginx `flv` / `mp4` 模块的 Rust 实现。
//!
//! 两个模块都不引入任何解码器，只做**字节级重排**：
//!
//! - **FLV**（nginx `ngx_http_flv_module`）：`?start=<字节偏移>` 时，响应为
//!   固定 13 字节 FLV 头 + 文件 `[start, size)`。头部是常量（不是文件里的头），
//!   `Content-Length = 13 + (size - start)`。语义逐条对齐 nginx 源码。
//! - **MP4**（nginx `ngx_http_mp4_module`）：`start=0` 时把 `moov` 挪到 `mdat`
//!   之前（faststart）并平移 `stco`/`co64`；`start>0` 时按秒裁剪样本表、
//!   重排 `mdat` 数据起点并同步时长（见 [`mp4`]）。任何不支持的结构都返回
//!   `None`，由调用方按 nginx `NGX_DECLINED` 兜底退回整文件。

use std::sync::Arc;

use xorevia_core::http::headers::KnownHeader;
use xorevia_core::http::{Body, FileBody, Request, Response, StatusCode};

use super::Rep;

/// nginx `ngx_flv_header`（9 字节 FLV 头 + 4 字节 previousTagSize0=0）。
pub(crate) const FLV_HEADER: &[u8] = b"FLV\x01\x05\0\0\0\x09\0\0\0\0";

/// MP4 重排的独立内存/操作上限。样本数与块数先封顶，再分配任何按 count
/// 增长的 Vec；常量样本大小路径因此也不会被 4GiB 表头拖进长循环。
const MAX_FTYP_BYTES: u64 = 1024 * 1024;
const MAX_MOOV_BYTES: u64 = 10 * 1024 * 1024;
const MAX_TOP_LEVEL_ATOMS: usize = 4096;
const MAX_TABLE_ROWS: usize = 262_144;
const MAX_SAMPLE_COUNT: u32 = 1_000_000;
const MAX_CHUNKS: usize = 262_144;
const MAX_PARSE_BYTES: usize = 24 * 1024 * 1024;
const MAX_MEDIA_WORK_BYTES: u64 = 96 * 1024 * 1024;

/// 取查询串里第一个 `name=value` 的 value（nginx `ngx_http_arg` 口径）。
pub(crate) fn arg_value<'a>(query: Option<&'a str>, name: &str) -> Option<&'a str> {
    let query = query?;
    query.split(['&', ';']).find_map(|pair| {
        let (k, v) = pair.split_once('=')?;
        (k == name).then_some(v)
    })
}

/// nginx `ngx_http_mp4_atofp`：秒数（最多 3 位小数），非法返回 `None`。
///
/// 与 nginx 一致：只接受非负十进制；缺省或非法由调用方按“不处理”兜底。
pub(crate) fn parse_seconds(raw: &str) -> Option<u64> {
    let (int_part, frac) = raw.split_once('.').unwrap_or((raw, ""));
    if int_part.is_empty() || int_part.len() > 12 || frac.len() > 3 {
        return None;
    }
    if !int_part.bytes().all(|b| b.is_ascii_digit()) || !frac.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    int_part.parse::<u64>().ok()
}

pub(crate) fn is_mp4_ext(ext: &str) -> bool {
    matches!(
        ext.to_ascii_lowercase().as_str(),
        "mp4" | "m4v" | "m4a" | "mov"
    )
}

/// 以 `prefix` 合成头的文件报体（FLV / MP4 共用）。
///
/// 头部字段全部沿用表示（MIME/校验器/缓存策略/Accept-Ranges），只改写
/// `Content-Length`：nginx 这两个模块都会把合成头计入长度。
fn with_prefix_body(
    rep: &Arc<Rep>,
    root: &std::path::Path,
    start: u64,
    len: u64,
    prefix: impl Into<bytes::Bytes>,
) -> Option<Response> {
    let file = super::open_verified_file(rep.path.as_path(), root).ok()?;
    let size = file.metadata().ok()?.len();
    if start.checked_add(len).is_none_or(|end| end > size) {
        return None;
    }
    let prefix = prefix.into();
    let total = (prefix.len() as u64).checked_add(len)?;
    let mut resp = Response::builder().status(StatusCode::OK).finish();
    let headers = resp.headers_mut();
    *headers = rep.headers.clone();
    let mut cl = Vec::with_capacity(20);
    xorevia_core::util::str::push_u64(&mut cl, total);
    headers.insert(KnownHeader::ContentLength, cl);
    *resp.body_mut() = Body::File(Arc::new(FileBody::with_verified_file(
        rep.path.as_path(),
        start,
        len,
        prefix,
        file,
    )));
    Some(resp)
}

/// FLV：`?start=<字节偏移>`（`1 <= start < size`）时构造合成响应。
pub(crate) fn flv(req: &Request, rep: &Arc<Rep>, root: &std::path::Path) -> Option<Response> {
    let start = arg_value(req.query(), "start")?.parse::<u64>().ok()?;
    let size = rep.fp.size;
    if start == 0 || start >= size {
        // nginx：偏移非法或 ≥ 文件长度时回落 start=0（整文件）。
        return None;
    }
    with_prefix_body(rep, root, start, size - start, FLV_HEADER)
}

/// MP4 faststart：把 `moov` 挪到 `mdat` 前并平移块偏移。
///
/// 返回 `None` 表示“不处理、整文件返回”，对应 nginx 的 `NGX_DECLINED`
/// （文件结构不支持或本来就是 faststart 布局）。
///
/// `start>0` 的秒级裁剪由 [`mp4`] 分流到独立实现；本函数只负责
/// "把非 faststart 文件变成可流式文件"这一件事，避免两条路径互相牵连。
pub(crate) fn mp4_faststart(rep: &Arc<Rep>, root: &std::path::Path) -> Option<Response> {
    let path = rep.path.as_path();
    let size = rep.fp.size;

    let file = super::open_verified_file(path, root).ok()?;
    if file.metadata().ok()?.len() != size {
        return None;
    }
    let atoms = read_top_level(file, size).ok()?;
    let ftyp = atoms.iter().find(|a| &a.kind == b"ftyp");
    let moov = atoms.iter().find(|a| &a.kind == b"moov")?;
    let mdat = atoms.iter().find(|a| &a.kind == b"mdat")?;

    // 已经 faststart（moov 在 mdat 之前）→ 字节本来就可流式，不重排。
    if moov.offset < mdat.offset {
        return None;
    }
    if moov.size > MAX_MOOV_BYTES
        || moov.size < 8
        || mdat.header >= mdat.size
        || ftyp.is_some_and(|f| f.size > MAX_FTYP_BYTES)
        || atoms.iter().filter(|a| &a.kind == b"moov").count() != 1
        || atoms.iter().filter(|a| &a.kind == b"mdat").count() != 1
        || atoms.iter().any(|a| &a.kind == b"moof" || &a.kind == b"cmov")
    {
        return None;
    }

    let mut moov_bytes = read_range(path, root, moov.offset, moov.size as usize).ok()?;
    let ftyp_bytes: Vec<u8> = match ftyp {
        Some(f) => read_range(path, root, f.offset, f.size as usize).ok()?,
        None => Vec::new(),
    };

    let prefix_len = ftyp_bytes.len() as u64 + moov.size + mdat.header;
    let old_data = mdat.offset + mdat.header;
    let delta = i64::try_from(prefix_len).ok()?.checked_sub(i64::try_from(old_data).ok()?)?;

    if !adjust_chunk_offsets(&mut moov_bytes, delta) {
        return None;
    }

    let mut prefix = Vec::with_capacity(usize::try_from(prefix_len).ok()?);
    prefix.extend_from_slice(&ftyp_bytes);
    prefix.extend_from_slice(&moov_bytes);
    let mdat_header = read_range(path, root, mdat.offset, mdat.header as usize).ok()?;
    prefix.extend_from_slice(&mdat_header);

    let data_len = mdat.size - mdat.header;
    with_prefix_body(rep, root, old_data, data_len, prefix)
}

/// 解析秒数（最多 3 位小数）为毫秒；非法或溢出返回 `None`。
///
/// 合法性校验与整秒部分复用 [`parse_seconds`]（口径一致且让它在别处仍有调用方），
/// 这里只补上小数部分的毫秒换算。
fn parse_start_millis(raw: &str) -> Option<u64> {
    let whole = parse_seconds(raw)?;
    let frac = raw.split_once('.').map_or("", |(_, f)| f);
    let mut fv = 0u64;
    for b in frac.bytes() {
        fv = fv * 10 + (b - b'0') as u64;
    }
    for _ in frac.len()..3 {
        fv *= 10; // 不足 3 位时补齐到毫秒量级
    }
    whole.checked_mul(1000)?.checked_add(fv)
}

/// MP4 伪流式入口：按 `?start=<秒>` 分流 faststart 与秒级裁剪。
///
/// 缺省 / 非法 / `start=0` 都交给 [`mp4_faststart`]（nginx 把非法 start
/// 视作 0）；`start>0` 进入 [`crop_mp4`]。任何不支持的结构返回 `None`，
/// 由调用方按 `NGX_DECLINED` 兜底返回整文件。
pub(crate) fn mp4(
    req: &Request,
    rep: &Arc<Rep>,
    root: &std::path::Path,
) -> Option<Response> {
    let ms = arg_value(req.query(), "start")
        .and_then(parse_start_millis)
        .unwrap_or(0);
    if ms == 0 {
        return mp4_faststart(rep, root);
    }
    crop_mp4(rep, root, ms)
}

struct Atom {
    kind: [u8; 4],
    offset: u64,
    size: u64,
    /// 头部长度（普通 8，largsize 16）。
    header: u64,
}

/// 扫顶层 atom（`size==0` 表示到文件尾；`size==1` 表示 64 位 largsize）。
fn read_top_level(mut file: std::fs::File, file_size: u64) -> std::io::Result<Vec<Atom>> {
    use std::io::{Read, Seek, SeekFrom};

    let mut atoms = Vec::new();
    let mut offset = 0u64;
    while offset + 8 <= file_size {
        if atoms.len() >= MAX_TOP_LEVEL_ATOMS {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "顶层 atom 数量超过上限",
            ));
        }
        file.seek(SeekFrom::Start(offset))?;
        let mut head = [0u8; 8];
        file.read_exact(&mut head)?;
        let mut size = u32::from_be_bytes([head[0], head[1], head[2], head[3]]) as u64;
        let kind = [head[4], head[5], head[6], head[7]];
        let mut header = 8u64;
        if size == 1 {
            let mut large = [0u8; 8];
            file.read_exact(&mut large)?;
            size = u64::from_be_bytes(large);
            header = 16;
        } else if size == 0 {
            size = file_size - offset;
        }
        if size < header || offset.saturating_add(size) > file_size {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "atom 大小越界",
            ));
        }
        atoms.push(Atom {
            kind,
            offset,
            size,
            header,
        });
        offset += size;
    }
    Ok(atoms)
}

fn read_range(
    path: &std::path::Path,
    root: &std::path::Path,
    offset: u64,
    len: usize,
) -> std::io::Result<Vec<u8>> {
    use std::io::{Read, Seek, SeekFrom};
    if len > MAX_MOOV_BYTES as usize {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "atom 读取超过内存上限",
        ));
    }
    let mut file = super::open_verified_file(path, root)?;
    let size = file.metadata()?.len();
    if offset.checked_add(len as u64).is_none_or(|end| end > size) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "atom 读取越界",
        ));
    }
    file.seek(SeekFrom::Start(offset))?;
    let mut out = vec![0u8; len];
    file.read_exact(&mut out)?;
    Ok(out)
}

/// 容器下钻的深度上限：真实 MP4 的容器树只有五层左右（`moov>trak>mdia>minf>
/// stbl`），32 已是数百倍余量；恶意构造的 `moov>moov>moov>…`（每层仅 8 字节
/// box 头）若无上限可把递归推到数十万层——栈溢出是 abort，会击穿整个进程。
/// 与本模块"任何不支持的结构都交回调用方走整文件兜底"的口径一致：超限按
/// 失败处理，绝不 panic。`parse_one`/`parse_children` 的互递归与 `walk` 的
/// 递归共用这一道闸，`serialize` 等按树递归的后续步骤因此同样有界。
const MAX_CONTAINER_DEPTH: usize = 32;

/// 递归重写 `stco` / `co64` 的块偏移。
///
/// 只下钻 nginx mp4 模块也会进入的容器（`moov/trak/mdia/minf/stbl`）；
/// 遇到 `cmov`（压缩 moov）直接失败，交给调用方兜底整文件。
fn adjust_chunk_offsets(moov: &mut [u8], delta: i64) -> bool {
    const CONTAINERS: [&[u8; 4]; 5] = [b"moov", b"trak", b"mdia", b"minf", b"stbl"];
    let mut ok = true;
    // 传入的缓冲即 moov 本体（记 0 层），下钻容器体才逐层加一
    walk(moov, &CONTAINERS, delta, &mut ok, 0);
    ok
}

/// `depth` = 当前扫描缓冲所处的嵌套深度：0 为 moov 本体，每下钻一层容器体
/// 加一，超过 [`MAX_CONTAINER_DEPTH`] 层即置失败标记——恰好放行 32 层容器
/// 嵌套，第 33 层起交回整文件兜底。
fn walk(buf: &mut [u8], containers: &[&[u8; 4]], delta: i64, ok: &mut bool, depth: usize) {
    if depth > MAX_CONTAINER_DEPTH {
        *ok = false;
        return;
    }
    let mut at = 0usize;
    while at + 8 <= buf.len() {
        let size32 = u32::from_be_bytes([buf[at], buf[at + 1], buf[at + 2], buf[at + 3]]);
        let kind = [buf[at + 4], buf[at + 5], buf[at + 6], buf[at + 7]];
        let (size, header) = if size32 == 1 {
            if at + 16 > buf.len() {
                *ok = false;
                return;
            }
            let large = u64::from_be_bytes([
                buf[at + 8],
                buf[at + 9],
                buf[at + 10],
                buf[at + 11],
                buf[at + 12],
                buf[at + 13],
                buf[at + 14],
                buf[at + 15],
            ]);
            (large as usize, 16usize)
        } else {
            (size32 as usize, 8usize)
        };
        if size < header || at + size > buf.len() {
            *ok = false;
            return;
        }
        if &kind == b"cmov" {
            *ok = false;
            return;
        }
        if &kind == b"stco" {
            if !adjust_offset_table(&mut buf[at + header..at + size], delta, 4) {
                *ok = false;
            }
        } else if &kind == b"co64" {
            if !adjust_offset_table(&mut buf[at + header..at + size], delta, 8) {
                *ok = false;
            }
        } else if containers.iter().any(|c| **c == kind) {
            walk(&mut buf[at + header..at + size], containers, delta, ok, depth + 1);
            if !*ok {
                return;
            }
        }
        at += size;
    }
}

/// `stco`/`co64` 数据区：version+flags(4) + entry_count(4) + 表项。
fn adjust_offset_table(data: &mut [u8], delta: i64, width: usize) -> bool {
    if data.len() < 8 {
        return false;
    }
    let count = u32::from_be_bytes([data[4], data[5], data[6], data[7]]) as usize;
    if count > MAX_TABLE_ROWS {
        return false;
    }
    let Some(entries) = count.checked_mul(width) else {
        return false;
    };
    let need = 8usize.checked_add(entries);
    if need.is_none_or(|n| n > data.len()) {
        return false;
    }
    for i in 0..count {
        let base = 8 + i * width;
        let old = if width == 4 {
            u32::from_be_bytes([data[base], data[base + 1], data[base + 2], data[base + 3]]) as u64
        } else {
            u64::from_be_bytes([
                data[base],
                data[base + 1],
                data[base + 2],
                data[base + 3],
                data[base + 4],
                data[base + 5],
                data[base + 6],
                data[base + 7],
            ])
        };
        let new = old as i64 + delta;
        if new < 0 || (width == 4 && new > u32::MAX as i64) {
            return false;
        }
        let new = new as u64;
        if width == 4 {
            data[base..base + 4].copy_from_slice(&(new as u32).to_be_bytes());
        } else {
            data[base..base + 8].copy_from_slice(&new.to_be_bytes());
        }
    }
    true
}

// ---- `start>0` 裁剪：atom 树与样本表重写 ----------------------------------

/// 解析后的 atom 节点：容器保留子结构，叶子保留头部之后的原始字节。
/// 重序列化时统一按内容重算 size，因此既不依赖原 size 写法，也能处理 64 位 largesize。
enum AtomNode {
    Container {
        kind: [u8; 4],
        children: Vec<AtomNode>,
    },
    Leaf {
        kind: [u8; 4],
        data: Vec<u8>,
    },
}

impl AtomNode {
    /// 取四字符类型码，供按路径查找容器/叶子。
    fn kind(&self) -> &[u8; 4] {
        match self {
            AtomNode::Container { kind, .. } | AtomNode::Leaf { kind, .. } => kind,
        }
    }
    /// 仅容器有子结构；叶子返回 `None`。
    fn children(&self) -> Option<&Vec<AtomNode>> {
        match self {
            AtomNode::Container { children, .. } => Some(children),
            AtomNode::Leaf { .. } => None,
        }
    }
    /// 容器的可变子结构，供裁剪时原地改写表项。
    fn children_mut(&mut self) -> Option<&mut Vec<AtomNode>> {
        match self {
            AtomNode::Container { children, .. } => Some(children),
            AtomNode::Leaf { .. } => None,
        }
    }
    /// 叶子头部之后的原始字节（含 version/flags）。
    fn data(&self) -> Option<&[u8]> {
        match self {
            AtomNode::Leaf { data, .. } => Some(data),
            AtomNode::Container { .. } => None,
        }
    }
    /// 叶子的可变字节，供整段替换重写后的表。
    fn data_mut(&mut self) -> Option<&mut Vec<u8>> {
        match self {
            AtomNode::Leaf { data, .. } => Some(data),
            AtomNode::Container { .. } => None,
        }
    }
}

/// 需要下钻的容器。`edts` 纳入是为了能发现 `elst` 并安全拒绝；
/// 其余未知 atom 一律当叶子原样保留，避免误改其内部结构。
fn is_container(kind: &[u8; 4]) -> bool {
    const C: [&[u8; 4]; 6] = [b"moov", b"trak", b"mdia", b"minf", b"stbl", b"edts"];
    C.iter().any(|c| **c == *kind)
}

/// atom 树解析预算：叶子字节会复制一份，节点/Vec 本身也要记账。超限直接
/// 交回整文件兜底，避免 10MiB moov 再展开成数十 MiB 的树结构。
struct ParseBudget {
    bytes: usize,
    nodes: usize,
}

impl ParseBudget {
    fn new() -> Self {
        Self {
            bytes: 0,
            nodes: 0,
        }
    }

    fn reserve(&mut self, data: usize) -> bool {
        let charge = std::mem::size_of::<AtomNode>()
            .saturating_add(16)
            .saturating_add(data);
        self.nodes = self.nodes.saturating_add(1);
        self.bytes = self.bytes.saturating_add(charge);
        self.nodes <= MAX_TABLE_ROWS && self.bytes <= MAX_PARSE_BYTES
    }
}

/// 解析单个 atom（含自身头）；`size==0` 到缓冲区尾，`size==1` 为 64 位 largesize。
/// `depth` 为该 atom 所处的容器嵌套层数（顶层 moov 为 1），超过
/// [`MAX_CONTAINER_DEPTH`] 直接返回 `None` 交回整文件兜底。
fn parse_one(buf: &[u8], depth: usize) -> Option<(AtomNode, usize)> {
    parse_one_with_budget(buf, depth, &mut ParseBudget::new())
}

fn parse_one_with_budget(
    buf: &[u8],
    depth: usize,
    budget: &mut ParseBudget,
) -> Option<(AtomNode, usize)> {
    if depth > MAX_CONTAINER_DEPTH {
        return None;
    }
    if buf.len() < 8 {
        return None;
    }
    let size32 = be_u32(&buf[0..4]);
    let kind = [buf[4], buf[5], buf[6], buf[7]];
    let (size, header) = if size32 == 1 {
        if buf.len() < 16 {
            return None;
        }
        (be_u64(&buf[8..16]) as usize, 16usize)
    } else if size32 == 0 {
        (buf.len(), 8usize)
    } else {
        (size32 as usize, 8usize)
    };
    if !(header..=buf.len()).contains(&size) {
        return None;
    }
    // 压缩 moov / 分片 MP4 没有可安全裁剪的样本表
    if &kind == b"cmov" || &kind == b"moof" {
        return None;
    }
    let body = &buf[header..size];
    let node = if is_container(&kind) {
        if !budget.reserve(0) {
            return None;
        }
        AtomNode::Container {
            kind,
            children: parse_children_with_budget(body, depth + 1, budget)?,
        }
    } else {
        if !budget.reserve(body.len()) {
            return None;
        }
        AtomNode::Leaf {
            kind,
            data: body.to_vec(),
        }
    };
    Some((node, size))
}

/// 顺序解析容器的全部子 atom；任一项越界、非法或嵌套超 [`MAX_CONTAINER_DEPTH`]
/// 即整体失败。
fn parse_children_with_budget(
    buf: &[u8],
    depth: usize,
    budget: &mut ParseBudget,
) -> Option<Vec<AtomNode>> {
    let mut out = Vec::new();
    let mut at = 0usize;
    while at < buf.len() {
        let (node, used) = parse_one_with_budget(&buf[at..], depth, budget)?;
        out.push(node);
        at += used;
    }
    Some(out)
}

/// 重序列化：按子内容重算 size；超过 32 位可表达范围时写 64 位 largesize。
fn serialize(nodes: &[AtomNode]) -> Vec<u8> {
    let mut out = Vec::new();
    for node in nodes {
        let (kind, body): (&[u8; 4], Vec<u8>) = match node {
            AtomNode::Leaf { kind, data } => (kind, data.clone()),
            AtomNode::Container { kind, children } => (kind, serialize(children)),
        };
        if 8usize.saturating_add(body.len()) <= u32::MAX as usize {
            out.extend_from_slice(&((8 + body.len()) as u32).to_be_bytes());
            out.extend_from_slice(kind);
        } else {
            out.extend_from_slice(&1u32.to_be_bytes());
            out.extend_from_slice(kind);
            out.extend_from_slice(&(16u64 + body.len() as u64).to_be_bytes());
        }
        out.extend_from_slice(&body);
    }
    out
}

/// 递归检查是否含指定类型的 atom（用于发现 `elst` 并安全拒绝）。
fn contains_kind(node: &AtomNode, target: &[u8; 4]) -> bool {
    node.kind() == target
        || node
            .children()
            .is_some_and(|cs| cs.iter().any(|c| contains_kind(c, target)))
}

/// 表项数（只读声明，不分配）；用于在裁剪前给所有后续 Vec 做总内存预算。
fn declared_rows(data: &[u8], row: u64) -> Option<u64> {
    if data.len() < 8 || row == 0 {
        return None;
    }
    let count = be_u32(&data[4..8]) as u64;
    count.checked_mul(row)?.checked_add(8)?;
    Some(count)
}

fn tree_charge(node: &AtomNode) -> u64 {
    let own = (std::mem::size_of::<AtomNode>() + 16) as u64;
    match node {
        AtomNode::Container { children, .. } => children.iter().fold(own, |acc, c| {
            acc.saturating_add(tree_charge(c))
        }),
        AtomNode::Leaf { data, .. } => own.saturating_add(data.len() as u64),
    }
}

/// 裁剪前总内存估算：树复制、表解析、块数组、新表与序列化都计入同一个
/// 96MiB 预算。估算偏保守，宁可回退整文件，也不让恶意 count 先分配再发现超限。
fn media_work_estimate(root: &AtomNode, moov_bytes: u64, ftyp_bytes: u64) -> Option<u64> {
    let mut total = tree_charge(root)
        .checked_add(moov_bytes.saturating_mul(4))?
        .checked_add(ftyp_bytes)?;
    for trak in root.children()?.iter().filter(|n| n.kind() == b"trak") {
        for (name, row, weight) in [
            (*b"stts", 8u64, 32u64),
            (*b"stsc", 12, 32),
            (*b"stss", 4, 8),
            (*b"ctts", 8, 16),
        ] {
            if let Some(data) = tbl(trak, name) {
                let rows = declared_rows(data, row)?;
                total = total.checked_add(rows.checked_mul(weight)?)?;
            }
        }
        if let Some(data) = tbl(trak, *b"stsz")
            && data.len() >= 12
        {
            let count = be_u32(&data[8..12]) as u64;
            total = total.checked_add(count.checked_mul(16)?)?;
        }
        let (off_width, offsets) = if let Some(data) = tbl(trak, *b"stco") {
            (4, data)
        } else if let Some(data) = tbl(trak, *b"co64") {
            (8, data)
        } else {
            return None;
        };
        let chunks = declared_rows(offsets, off_width)?;
        total = total.checked_add(chunks.checked_mul(48)?)?;
    }
    Some(total)
}

/// 按容器路径取叶子原始字节；递归写法避免多次可变借用交叠。
fn leaf<'a>(node: &'a AtomNode, path: &[[u8; 4]]) -> Option<&'a [u8]> {
    match path.split_first() {
        Some((first, rest)) => leaf(node.children()?.iter().find(|c| *c.kind() == *first)?, rest),
        None => node.data(),
    }
}

/// 按容器路径替换叶子字节。
fn set_leaf(node: &mut AtomNode, path: &[[u8; 4]], data: Vec<u8>) -> Option<()> {
    match path.split_first() {
        Some((first, rest)) => set_leaf(
            node.children_mut()?
                .iter_mut()
                .find(|c| *c.kind() == *first)?,
            rest,
            data,
        ),
        None => {
            *node.data_mut()? = data;
            Some(())
        }
    }
}

/// 读取 `trak/mdia/minf/stbl/<name>` 的叶子字节。
fn tbl(trak: &AtomNode, name: [u8; 4]) -> Option<&[u8]> {
    leaf(trak, &[*b"mdia", *b"minf", *b"stbl", name])
}

/// 写回 `trak/mdia/minf/stbl/<name>` 的叶子字节。
fn set_tbl(trak: &mut AtomNode, name: [u8; 4], data: Vec<u8>) -> Option<()> {
    set_leaf(trak, &[*b"mdia", *b"minf", *b"stbl", name], data)
}

/// 读大端 `u32`（调用方保证切片至少 4 字节）。
fn be_u32(b: &[u8]) -> u32 {
    u32::from_be_bytes([b[0], b[1], b[2], b[3]])
}

/// 读大端 `u64`（调用方保证切片至少 8 字节）。
fn be_u64(b: &[u8]) -> u64 {
    u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
}

/// 按偏移读 4/8 字节无符号数，越界返回 `None`。
fn read_uint(data: &[u8], off: usize, width: usize) -> Option<u64> {
    let s = data.get(off..off.checked_add(width)?)?;
    Some(if width == 4 {
        be_u32(s) as u64
    } else {
        be_u64(s)
    })
}

/// 按偏移写 4/8 字节无符号数；v0 字段装不下时失败（交回整文件）。
fn write_uint(data: &mut [u8], off: usize, width: usize, val: u64) -> Option<()> {
    let s = data.get_mut(off..off.checked_add(width)?)?;
    if width == 4 {
        if val > u32::MAX as u64 {
            return None;
        }
        s.copy_from_slice(&(val as u32).to_be_bytes());
    } else {
        s.copy_from_slice(&val.to_be_bytes());
    }
    Some(())
}

/// 毫秒 × timescale / 1000；用 u128 避免大 timescale 溢出。
fn scale_millis(ms: u64, timescale: u64) -> Option<u64> {
    u64::try_from(ms as u128 * timescale as u128 / 1000).ok()
}

/// 返回 (duration 偏移, duration 宽度, timescale 偏移)；后者为 0 表示该 atom 无 timescale。
fn dur_layout(kind: &[u8; 4], version: u8) -> Option<(usize, usize, usize)> {
    let mv = kind == b"mvhd" || kind == b"mdhd";
    let tk = kind == b"tkhd";
    if mv {
        return match version {
            0 => Some((16, 4, 12)),
            1 => Some((24, 8, 20)),
            _ => None,
        };
    }
    if tk {
        return match version {
            0 => Some((20, 4, 0)),
            1 => Some((28, 8, 0)),
            _ => None,
        };
    }
    None
}

/// 读 mvhd/mdhd/tkhd 的 timescale 与 duration 及其字段位置，供改写时长用。
fn read_header(data: &[u8], kind: &[u8; 4]) -> Option<(u8, u64, u64, usize, usize)> {
    let version = *data.first()?;
    let (dur_off, dur_w, ts_off) = dur_layout(kind, version)?;
    let timescale = if ts_off > 0 {
        read_uint(data, ts_off, 4)?
    } else {
        0
    };
    let duration = read_uint(data, dur_off, dur_w)?;
    Some((version, timescale, duration, dur_off, dur_w))
}

/// 解析「version+flags(4) + entry_count(4) + 定长表项」型表。
fn parse_table(data: &[u8], row: usize) -> Option<([u8; 4], Vec<&[u8]>)> {
    if data.len() < 8 || row == 0 {
        return None;
    }
    let head = [data[0], data[1], data[2], data[3]];
    let count = be_u32(&data[4..8]) as usize;
    if count > MAX_TABLE_ROWS {
        return None;
    }
    let need = 8usize.checked_add(count.checked_mul(row)?)?;
    if need > data.len() {
        return None;
    }
    Some((head, data[8..need].chunks_exact(row).collect()))
}

/// 由「version/flags 头 + 表项行」重建定长表，entry_count 随行数重算。
fn build_table(head: [u8; 4], rows: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + rows.iter().map(|r| r.len()).sum::<usize>());
    out.extend_from_slice(&head);
    out.extend_from_slice(&(rows.len() as u32).to_be_bytes());
    for r in rows {
        out.extend_from_slice(r);
    }
    out
}

/// 样本表通用形状：(原始 4 字节表头, [(样本数, 值)])。
type PairTable = ([u8; 4], Vec<(u32, u32)>);
/// `stsc` 表：(原始 4 字节表头, [(首块号, 每块样本数, 描述索引)])。
type StscTable = ([u8; 4], Vec<(u32, u32, u32)>);

/// 解析 `stts`：返回 (头, [(样本数, 每样本时长)])；零时长样本拒绝。
fn parse_stts(data: &[u8]) -> Option<PairTable> {
    let (head, rows) = parse_table(data, 8)?;
    let mut v = Vec::with_capacity(rows.len());
    for r in rows {
        let delta = be_u32(&r[4..8]);
        if delta == 0 {
            return None; // 0 时长样本无法定位，交回整文件
        }
        v.push((be_u32(&r[0..4]), delta));
    }
    Some((head, v))
}

/// 解析 `stsc`：返回 (头, [(首块号, 每块样本数, 描述索引)])。
fn parse_stsc(data: &[u8]) -> Option<StscTable> {
    let (head, rows) = parse_table(data, 12)?;
    Some((
        head,
        rows.iter()
            .map(|r| (be_u32(&r[0..4]), be_u32(&r[4..8]), be_u32(&r[8..12])))
            .collect(),
    ))
}

/// 解析 `stco`（宽 4）或 `co64`（宽 8）的块偏移表。
fn parse_offsets(data: &[u8], width: usize) -> Option<([u8; 4], Vec<u64>)> {
    let (head, rows) = parse_table(data, width)?;
    Some((
        head,
        rows.iter()
            .map(|r| {
                if width == 4 {
                    be_u32(&r[0..4]) as u64
                } else {
                    be_u64(&r[0..8])
                }
            })
            .collect(),
    ))
}

/// 解析 `stss`：关键帧样本号（1 起）。
fn parse_stss(data: &[u8]) -> Option<([u8; 4], Vec<u32>)> {
    let (head, rows) = parse_table(data, 4)?;
    Some((head, rows.iter().map(|r| be_u32(&r[0..4])).collect()))
}

/// 解析 `ctts`：返回 (头, [(样本数, 偏移位模式)])；位模式原样保留。
fn parse_ctts(data: &[u8]) -> Option<PairTable> {
    let (head, rows) = parse_table(data, 8)?;
    Some((
        head,
        rows.iter()
            .map(|r| (be_u32(&r[0..4]), be_u32(&r[4..8])))
            .collect(),
    ))
}

/// 解析 `stsz`：常量样本大小时无大小表，否则逐一读出。
fn parse_stsz(data: &[u8]) -> Option<([u8; 4], u32, u32, Vec<u32>)> {
    if data.len() < 12 {
        return None;
    }
    let head = [data[0], data[1], data[2], data[3]];
    let sample_size = be_u32(&data[4..8]);
    let count = be_u32(&data[8..12]);
    if count > MAX_SAMPLE_COUNT {
        return None;
    }
    let sizes = if sample_size == 0 {
        let need = 12usize.checked_add((count as usize).checked_mul(4)?)?;
        if need > data.len() {
            return None;
        }
        data[12..need].chunks_exact(4).map(be_u32).collect()
    } else {
        Vec::new()
    };
    Some((head, sample_size, count, sizes))
}

/// 第 `i` 个样本的字节数；常量大小或逐一大小表越界时返回 `None`。
fn ssz_size(sample_size: u32, sizes: &[u32], i: u64) -> Option<u64> {
    if sample_size != 0 {
        return Some(sample_size as u64);
    }
    sizes.get(i as usize).map(|&s| s as u64)
}

/// `stts` 展开后的连续段，用于按样本索引求解码时刻。
struct SttsSeg {
    start_sample: u64,
    start_dts: u64,
    count: u32,
    delta: u32,
}

/// 第 `i` 个样本的解码时刻；段表未覆盖该索引时返回 `None`。
fn dts_at(segs: &[SttsSeg], i: u64) -> Option<u64> {
    for s in segs {
        if (s.start_sample..s.start_sample + s.count as u64).contains(&i) {
            return s
                .start_dts
                .checked_add((i - s.start_sample).checked_mul(s.delta as u64)?);
        }
    }
    None
}

/// 构造新 mdat 头；数据长度超 32 位 size 可表达范围时改用 largesize。
fn build_mdat_header(data_len: u64) -> Option<Vec<u8>> {
    if let Ok(sz) = u32::try_from(8u64.checked_add(data_len)?) {
        let mut h = Vec::with_capacity(8);
        h.extend_from_slice(&sz.to_be_bytes());
        h.extend_from_slice(b"mdat");
        Some(h)
    } else {
        let mut h = Vec::with_capacity(16);
        h.extend_from_slice(&1u32.to_be_bytes());
        h.extend_from_slice(b"mdat");
        h.extend_from_slice(&16u64.checked_add(data_len)?.to_be_bytes());
        Some(h)
    }
}

/// 单轨裁剪结果：本轨剩余数据的绝对起点与新的 `tkhd` 时长（电影 timescale）。
struct TrackCrop {
    data_start: u64,
    tkhd_duration: u64,
}

/// 裁剪单个 trak 并原地改写样本表与时长。
///
/// 视频轨（有 stss）对齐到不晚于目标时刻的最后一个关键帧，音频轨按累计时长
/// 定位；随后把首块整体前移到第一个保留样本的字节，使剩余样本仍是一段连续数据。
fn crop_trak(
    trak: &mut AtomNode,
    start_ms: u64,
    mvhd_timescale: u64,
    mdat: &Atom,
) -> Option<TrackCrop> {
    let (_, timescale, mdhd_duration, mdhd_off, mdhd_w) =
        read_header(leaf(trak, &[*b"mdia", *b"mdhd"])?, b"mdhd")?;
    if timescale == 0 {
        return None;
    }
    let (_, _, tkhd_duration, tkhd_off, tkhd_w) = read_header(leaf(trak, &[*b"tkhd"])?, b"tkhd")?;

    // 先把各表读成自有数据，之后才能可变地写回
    let (stts_head, stts) = parse_stts(tbl(trak, *b"stts")?)?;
    let (stsz_head, sample_size, sample_count, sizes) = parse_stsz(tbl(trak, *b"stsz")?)?;
    let (stsc_head, stsc) = parse_stsc(tbl(trak, *b"stsc")?)?;
    let (stss_head, sync) = match tbl(trak, *b"stss") {
        Some(d) => {
            let (h, v) = parse_stss(d)?;
            (Some(h), v)
        }
        None => (None, Vec::new()),
    };
    let (ctts_head, ctts_ents) = match tbl(trak, *b"ctts") {
        Some(d) => {
            let (h, v) = parse_ctts(d)?;
            (Some(h), v)
        }
        None => (None, Vec::new()),
    };
    let (off_head, offsets, off_width, off_kind) = match (tbl(trak, *b"stco"), tbl(trak, *b"co64"))
    {
        (Some(d), None) => {
            let (h, v) = parse_offsets(d, 4)?;
            (h, v, 4usize, *b"stco")
        }
        (None, Some(d)) => {
            let (h, v) = parse_offsets(d, 8)?;
            (h, v, 8usize, *b"co64")
        }
        _ => return None, // 缺块偏移表或两种并存
    };

    // stts → 段表、总样本数、总时长；必须与 stsz 的样本数一致
    let mut segs = Vec::with_capacity(stts.len());
    let mut n = 0u64;
    let mut dts = 0u64;
    for &(count, delta) in &stts {
        segs.push(SttsSeg {
            start_sample: n,
            start_dts: dts,
            count,
            delta,
        });
        n = n.checked_add(count as u64)?;
        dts = dts.checked_add((count as u64).checked_mul(delta as u64)?)?;
    }
    if n == 0 || n != sample_count as u64 {
        return None;
    }
    let total_ticks = dts;

    let target = scale_millis(start_ms, timescale)?;
    if target >= total_ticks {
        return None; // start 超出本轨时长
    }

    let is_video = stss_head.is_some() && !sync.is_empty();
    let start_sample = if is_video {
        let mut idxs = Vec::with_capacity(sync.len());
        for &num in &sync {
            if num < 1 {
                return None;
            }
            let idx = num as u64 - 1;
            if idx >= n {
                return None; // 表项越界
            }
            idxs.push(idx);
        }
        let mut first = *idxs.iter().min()?;
        for &idx in &idxs {
            if dts_at(&segs, idx)? <= target {
                first = first.max(idx);
            }
        }
        first
    } else {
        let mut dropped = 0u64;
        for s in &segs {
            if s.start_dts >= target {
                break;
            }
            let k = ((target - s.start_dts) / s.delta as u64).min(s.count as u64);
            dropped += k;
            if k < s.count as u64 {
                break;
            }
        }
        dropped
    };
    if start_sample >= n {
        return None;
    }
    let dropped_ticks = dts_at(&segs, start_sample)?;

    // stsc → 每块样本数与描述索引，必须与 stsz 样本数吻合
    let num_chunks = offsets.len();
    if num_chunks == 0 || num_chunks > MAX_CHUNKS {
        return None;
    }
    let mut chunk_spc = vec![0u32; num_chunks];
    let mut chunk_desc = vec![0u32; num_chunks];
    for (i, &(fc, spc, desc)) in stsc.iter().enumerate() {
        if fc < 1 || spc == 0 || (i > 0 && fc <= stsc[i - 1].0) {
            return None; // first_chunk 必须严格递增
        }
        let start = fc as usize - 1;
        if start >= num_chunks {
            return None;
        }
        let end = if i + 1 < stsc.len() {
            (stsc[i + 1].0 as usize - 1).min(num_chunks)
        } else {
            num_chunks
        };
        for slot in &mut chunk_spc[start..end] {
            *slot = spc;
        }
        for slot in &mut chunk_desc[start..end] {
            *slot = desc;
        }
    }
    if chunk_spc.contains(&0) {
        return None; // 有块未被 stsc 覆盖
    }
    let mut chunk_start = Vec::with_capacity(num_chunks + 1);
    chunk_start.push(0u64);
    let mut acc = 0u64;
    for &spc in &chunk_spc {
        acc = acc.checked_add(spc as u64)?;
        chunk_start.push(acc);
    }
    if chunk_start[num_chunks] != n {
        return None;
    }

    // 块偏移必须落在 mdat 数据区且严格递增，否则字节不连续、无法安全裁剪
    let mdat_data_start = mdat.offset + mdat.header;
    let mdat_end = mdat.offset + mdat.size;
    for &o in &offsets {
        if !(mdat_data_start..mdat_end).contains(&o) {
            return None;
        }
    }
    if offsets.windows(2).any(|w| w[1] <= w[0]) {
        return None;
    }

    let mut ci = None;
    for (c, w) in chunk_start.windows(2).enumerate() {
        if (w[0]..w[1]).contains(&start_sample) {
            ci = Some(c);
            break;
        }
    }
    let ci = ci?;
    let pos = start_sample - chunk_start[ci];

    // 首块前移到 start_sample 的字节：跳过块内被删样本，数据才从关键帧开始。
    // 常量样本大小直接乘法；逐一大小表才需要前缀扫描，且扫描长度已受
    // MAX_SAMPLE_COUNT 限制，最坏也是确定的有界工作量。
    let mut skip_bytes = 0u64;
    if sample_size != 0 {
        skip_bytes = pos.checked_mul(sample_size as u64)?;
    } else {
        for s in chunk_start[ci]..start_sample {
            skip_bytes = skip_bytes.checked_add(ssz_size(sample_size, &sizes, s)?)?;
        }
    }
    let data_start = offsets[ci].checked_add(skip_bytes)?;
    if !(mdat_data_start..mdat_end).contains(&data_start) {
        return None;
    }

    // 新 stco/co64：从 ci 起保留，首项换成 data_start
    let mut new_offsets = Vec::with_capacity(num_chunks - ci);
    new_offsets.push(data_start);
    new_offsets.extend_from_slice(&offsets[ci + 1..]);
    let mut off_rows = Vec::with_capacity(new_offsets.len());
    for &o in &new_offsets {
        if off_width == 4 {
            if o > u32::MAX as u64 {
                return None;
            }
            off_rows.push((o as u32).to_be_bytes().to_vec());
        } else {
            off_rows.push(o.to_be_bytes().to_vec());
        }
    }

    // 新 stsc：首块只剩 spc-pos 个样本，其余块不变；first_chunk 重新从 1 编号
    let mut spcs = Vec::with_capacity(num_chunks - ci);
    let mut descs = Vec::with_capacity(num_chunks - ci);
    spcs.push((chunk_spc[ci] as u64 - pos) as u32);
    descs.push(chunk_desc[ci]);
    spcs.extend_from_slice(&chunk_spc[ci + 1..]);
    descs.extend_from_slice(&chunk_desc[ci + 1..]);
    let mut stsc_rows: Vec<Vec<u8>> = Vec::new();
    let mut prev: Option<(u32, u32)> = None;
    for (k, (&spc, &desc)) in spcs.iter().zip(descs.iter()).enumerate() {
        let cur = (spc, desc);
        if prev != Some(cur) {
            let mut r = Vec::with_capacity(12);
            r.extend_from_slice(&((k + 1) as u32).to_be_bytes());
            r.extend_from_slice(&spc.to_be_bytes());
            r.extend_from_slice(&desc.to_be_bytes());
            stsc_rows.push(r);
            prev = Some(cur);
        }
    }

    // 新 stts：丢弃前 start_sample 个样本
    let mut stts_rows: Vec<Vec<u8>> = Vec::new();
    let mut to_drop = start_sample;
    for &(count, delta) in &stts {
        let count = count as u64;
        if to_drop >= count {
            to_drop -= count;
            continue;
        }
        let mut r = Vec::with_capacity(8);
        r.extend_from_slice(&((count - to_drop) as u32).to_be_bytes());
        r.extend_from_slice(&delta.to_be_bytes());
        stts_rows.push(r);
        to_drop = 0;
    }

    // 新 stsz：常量大小只改 count；逐一大小则同时截断大小表。
    //
    // 预分配必须按**实际解析出来的**大小表封顶：`stsz` 表头里声明的样本数只有
    // 4 个字节，12 字节的表头就能要求 `kept * 4` ≈ 17 GB 的预分配，而分配失败
    // 是 abort（第九轮 R-3）。`sizes` 是从文件里真读出来的，长度由文件大小封顶。
    let kept = n - start_sample;
    let capacity = if sample_size == 0 {
        12 + (kept.min(sizes.len() as u64) as usize) * 4
    } else {
        12
    };
    let mut new_stsz = Vec::with_capacity(capacity);
    new_stsz.extend_from_slice(&stsz_head);
    new_stsz.extend_from_slice(&sample_size.to_be_bytes());
    new_stsz.extend_from_slice(&(kept as u32).to_be_bytes());
    if sample_size == 0 {
        for &sz in &sizes[start_sample as usize..] {
            new_stsz.extend_from_slice(&sz.to_be_bytes());
        }
    }

    // 新 stss：关键帧号按保留区间重编号
    let new_stss = stss_head.map(|head| {
        let mut rows = Vec::new();
        for &num in &sync {
            if num as u64 > start_sample {
                rows.push(((num as u64 - start_sample) as u32).to_be_bytes().to_vec());
            }
        }
        build_table(head, &rows)
    });

    // 新 ctts：与 stts 同样丢弃前缀
    let new_ctts = ctts_head.map(|head| {
        let mut rows = Vec::new();
        let mut to_drop = start_sample;
        for &(count, off) in &ctts_ents {
            let count = count as u64;
            if to_drop >= count {
                to_drop -= count;
                continue;
            }
            let mut r = Vec::with_capacity(8);
            r.extend_from_slice(&((count - to_drop) as u32).to_be_bytes());
            r.extend_from_slice(&off.to_be_bytes());
            rows.push(r);
            to_drop = 0;
        }
        build_table(head, &rows)
    });

    let dropped_movie =
        u64::try_from(dropped_ticks as u128 * mvhd_timescale as u128 / timescale as u128).ok()?;
    let new_tkhd_dur = tkhd_duration.saturating_sub(dropped_movie);
    let new_mdhd_dur = mdhd_duration.saturating_sub(dropped_ticks);

    let mut mdhd_vec = leaf(trak, &[*b"mdia", *b"mdhd"])?.to_vec();
    write_uint(&mut mdhd_vec, mdhd_off, mdhd_w, new_mdhd_dur)?;
    let mut tkhd_vec = leaf(trak, &[*b"tkhd"])?.to_vec();
    write_uint(&mut tkhd_vec, tkhd_off, tkhd_w, new_tkhd_dur)?;

    set_leaf(trak, &[*b"mdia", *b"mdhd"], mdhd_vec)?;
    set_leaf(trak, &[*b"tkhd"], tkhd_vec)?;
    set_tbl(trak, *b"stts", build_table(stts_head, &stts_rows))?;
    set_tbl(trak, *b"stsz", new_stsz)?;
    set_tbl(trak, *b"stsc", build_table(stsc_head, &stsc_rows))?;
    set_tbl(trak, off_kind, build_table(off_head, &off_rows))?;
    if let Some(d) = new_stss {
        set_tbl(trak, *b"stss", d)?;
    }
    if let Some(d) = new_ctts {
        set_tbl(trak, *b"ctts", d)?;
    }

    Some(TrackCrop {
        data_start,
        tkhd_duration: new_tkhd_dur,
    })
}

/// `start>0` 秒级裁剪的总装：重建 moov 并把 mdat 数据起点前移到剩余样本。
fn crop_mp4(
    rep: &Arc<Rep>,
    root_path: &std::path::Path,
    start_ms: u64,
) -> Option<Response> {
    let path = rep.path.as_path();
    let size = rep.fp.size;
    let file = super::open_verified_file(path, root_path).ok()?;
    if file.metadata().ok()?.len() != size {
        return None;
    }
    let atoms = read_top_level(file, size).ok()?;

    let moov = atoms.iter().find(|a| &a.kind == b"moov")?;
    let mdat = atoms.iter().find(|a| &a.kind == b"mdat")?;
    let ftyp = atoms.iter().find(|a| &a.kind == b"ftyp");
    if atoms.iter().filter(|a| &a.kind == b"moov").count() != 1
        || atoms.iter().filter(|a| &a.kind == b"mdat").count() != 1
        || atoms
            .iter()
            .any(|a| &a.kind == b"moof" || &a.kind == b"cmov")
    {
        return None;
    }
    if moov.size > MAX_MOOV_BYTES
        || moov.size < 8
        || mdat.header >= mdat.size
        || ftyp.is_some_and(|f| f.size > MAX_FTYP_BYTES)
    {
        return None;
    }
    let moov_bytes = read_range(path, root_path, moov.offset, moov.size as usize).ok()?;
    let (mut root, _) = parse_one(&moov_bytes, 1)?;
    if root.kind() != b"moov" || contains_kind(&root, b"elst") {
        return None; // elst 无法安全缩放，交回整文件
    }
    let ftyp_size = ftyp.map_or(0, |f| f.size);
    if media_work_estimate(&root, moov.size, ftyp_size)
        .is_none_or(|n| n > MAX_MEDIA_WORK_BYTES)
    {
        return None;
    }

    let (_, mvhd_ts, mvhd_dur, mvhd_off, mvhd_w) = read_header(leaf(&root, &[*b"mvhd"])?, b"mvhd")?;
    if mvhd_ts == 0 || mvhd_dur == 0 || scale_millis(start_ms, mvhd_ts)? >= mvhd_dur {
        return None; // start 超出总时长
    }

    let mut data_start = u64::MAX;
    let mut max_tkhd = 0u64;
    for trak in root.children_mut()?.iter_mut() {
        if trak.kind() != b"trak" {
            continue;
        }
        let r = crop_trak(trak, start_ms, mvhd_ts, mdat)?;
        data_start = data_start.min(r.data_start);
        max_tkhd = max_tkhd.max(r.tkhd_duration);
    }
    if data_start == u64::MAX {
        return None; // 没有任何可裁剪的 trak
    }
    let mdat_data_start = mdat.offset + mdat.header;
    let mdat_end = mdat.offset + mdat.size;
    if !(mdat_data_start..mdat_end).contains(&data_start) || data_start > size {
        return None;
    }

    let mut mvhd_vec = leaf(&root, &[*b"mvhd"])?.to_vec();
    write_uint(&mut mvhd_vec, mvhd_off, mvhd_w, max_tkhd)?;
    set_leaf(&mut root, &[*b"mvhd"], mvhd_vec)?;

    let mut new_moov = serialize(std::slice::from_ref(&root));
    let data_len = size - data_start;
    let mdat_head = build_mdat_header(data_len)?;
    let ftyp_bytes = match ftyp {
        Some(f) => read_range(path, root_path, f.offset, f.size as usize).ok()?,
        None => Vec::new(),
    };
    let prefix_len = ftyp_bytes.len() as u64 + new_moov.len() as u64 + mdat_head.len() as u64;
    let delta = i64::try_from(prefix_len)
        .ok()?
        .checked_sub(i64::try_from(data_start).ok()?)?;
    if !adjust_chunk_offsets(&mut new_moov, delta) {
        return None; // stco 平移后超出 32 位等，交回整文件
    }

    let mut prefix = Vec::with_capacity(usize::try_from(prefix_len).ok()?);
    prefix.extend_from_slice(&ftyp_bytes);
    prefix.extend_from_slice(&new_moov);
    prefix.extend_from_slice(&mdat_head);
    with_prefix_body(rep, root_path, data_start, data_len, prefix)
}

#[cfg(test)]
mod tests {
    use super::*;
    use xorevia_core::http::headers::HeaderMap;
    use std::sync::OnceLock;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    // --- 最小 MP4 构造 -------------------------------------------------------

    /// 构造普通 atom：32 位 size + 四字符类型 + 负载。
    fn atom(kind: &[u8; 4], payload: &[u8]) -> Vec<u8> {
        let mut v = Vec::with_capacity(8 + payload.len());
        v.extend_from_slice(&((8 + payload.len()) as u32).to_be_bytes());
        v.extend_from_slice(kind);
        v.extend_from_slice(payload);
        v
    }

    /// 满盒子：version+flags 固定为 0，随后拼 body。
    fn full(kind: &[u8; 4], body: &[u8]) -> Vec<u8> {
        let mut p = Vec::with_capacity(4 + body.len());
        p.extend_from_slice(&[0, 0, 0, 0]);
        p.extend_from_slice(body);
        atom(kind, &p)
    }

    /// 把 `u32` 序列写成大端字节。
    fn u32s(vals: &[u32]) -> Vec<u8> {
        let mut out = Vec::with_capacity(vals.len() * 4);
        for &v in vals {
            out.extend_from_slice(&v.to_be_bytes());
        }
        out
    }

    /// entry_count(4) + 定长表项。
    fn full_table(kind: &[u8; 4], rows: &[Vec<u8>]) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&(rows.len() as u32).to_be_bytes());
        for r in rows {
            body.extend_from_slice(r);
        }
        full(kind, &body)
    }

    /// 构造 `stts`（样本数 / 时长对）。
    fn stts(pairs: &[(u32, u32)]) -> Vec<u8> {
        let rows: Vec<Vec<u8>> = pairs.iter().map(|(c, d)| u32s(&[*c, *d])).collect();
        full_table(b"stts", &rows)
    }

    /// 构造 `stss`（关键帧样本号，1 起）。
    fn stss(nums: &[u32]) -> Vec<u8> {
        let rows: Vec<Vec<u8>> = nums.iter().map(|n| n.to_be_bytes().to_vec()).collect();
        full_table(b"stss", &rows)
    }

    /// 构造 `stsc`（首块号 / 每块样本数 / 描述索引）。
    fn stsc(entries: &[(u32, u32, u32)]) -> Vec<u8> {
        let rows: Vec<Vec<u8>> = entries
            .iter()
            .map(|(a, b, c)| u32s(&[*a, *b, *c]))
            .collect();
        full_table(b"stsc", &rows)
    }

    /// 构造 `stco`（32 位块偏移表）。
    fn stco(offsets: &[u32]) -> Vec<u8> {
        let rows: Vec<Vec<u8>> = offsets.iter().map(|o| o.to_be_bytes().to_vec()).collect();
        full_table(b"stco", &rows)
    }

    /// 构造 `stsz`：常量样本大小时不写大小表。
    fn stsz(sample_size: u32, count: u32, sizes: &[u32]) -> Vec<u8> {
        let mut body = u32s(&[sample_size, count]);
        if sample_size == 0 {
            body.extend_from_slice(&u32s(sizes));
        }
        full(b"stsz", &body)
    }

    /// 构造 v0 `mvhd`（timescale / duration 写到标准偏移）。
    fn mvhd(timescale: u32, duration: u32) -> Vec<u8> {
        let mut p = vec![0u8; 100];
        p[12..16].copy_from_slice(&timescale.to_be_bytes());
        p[16..20].copy_from_slice(&duration.to_be_bytes());
        atom(b"mvhd", &p)
    }

    /// 构造 v0 `tkhd`（duration 写到标准偏移）。
    fn tkhd(duration: u32) -> Vec<u8> {
        let mut p = vec![0u8; 84];
        p[20..24].copy_from_slice(&duration.to_be_bytes());
        atom(b"tkhd", &p)
    }

    /// 构造 v0 `mdhd`（timescale / duration 写到标准偏移）。
    fn mdhd(timescale: u32, duration: u32) -> Vec<u8> {
        let mut p = vec![0u8; 20];
        p[12..16].copy_from_slice(&timescale.to_be_bytes());
        p[16..20].copy_from_slice(&duration.to_be_bytes());
        atom(b"mdhd", &p)
    }

    /// 最小 MP4 夹具参数；`bad_stsz_count`/`extra_top`/`moov_after_mdat` 用于构造异常结构。
    struct Cfg {
        timescale: u32,
        n_samples: u32,
        delta: u32,
        sample_size: u32,
        samples_per_chunk: u32,
        keyframes: Vec<u32>,
        bad_stsz_count: Option<u32>,
        extra_top: Option<[u8; 4]>,
        moov_after_mdat: bool,
    }

    impl Default for Cfg {
        fn default() -> Cfg {
            Cfg {
                timescale: 1000,
                n_samples: 10,
                delta: 1000,
                sample_size: 100,
                samples_per_chunk: 2,
                keyframes: vec![1, 4, 7, 10],
                bad_stsz_count: None,
                extra_top: None,
                moov_after_mdat: false,
            }
        }
    }

    /// 构造 moov；块偏移依赖 mdat 数据起点，故由调用方两遍量出后再填。
    fn build_moov(cfg: &Cfg, mdat_data_start: u64) -> Vec<u8> {
        let num_chunks = (cfg.n_samples / cfg.samples_per_chunk) as usize;
        let chunk_bytes = cfg.samples_per_chunk as u64 * cfg.sample_size as u64;
        let offsets: Vec<u32> = (0..num_chunks)
            .map(|i| (mdat_data_start + i as u64 * chunk_bytes) as u32)
            .collect();
        let sizes = vec![cfg.sample_size; cfg.n_samples as usize];
        let stbl_payload = [
            stts(&[(cfg.n_samples, cfg.delta)]),
            stss(&cfg.keyframes),
            stsc(&[(1, cfg.samples_per_chunk, 1)]),
            stsz(
                cfg.sample_size,
                cfg.bad_stsz_count.unwrap_or(cfg.n_samples),
                &sizes,
            ),
            stco(&offsets),
        ]
        .concat();
        let stbl = atom(b"stbl", &stbl_payload);
        let minf = atom(b"minf", &stbl);
        let mdia = atom(
            b"mdia",
            &[mdhd(cfg.timescale, cfg.n_samples * cfg.delta), minf].concat(),
        );
        let trak = atom(b"trak", &[tkhd(cfg.n_samples * cfg.delta), mdia].concat());
        atom(
            b"moov",
            &[mvhd(cfg.timescale, cfg.n_samples * cfg.delta), trak].concat(),
        )
    }

    /// 按配置拼出 `ftyp + moov + mdat`（或 `ftyp + mdat + moov`）。
    fn build_mp4(cfg: &Cfg) -> Vec<u8> {
        let ftyp = atom(b"ftyp", b"isom\0\0\0\0isom");
        let probe = build_moov(cfg, 0);
        let extra_len = if cfg.extra_top.is_some() { 8 } else { 0 };
        let mdat_data_start = if cfg.moov_after_mdat {
            (ftyp.len() + extra_len + 8) as u64
        } else {
            (ftyp.len() + extra_len + probe.len() + 8) as u64
        };
        let moov = build_moov(cfg, mdat_data_start);
        let mdat = atom(
            b"mdat",
            &vec![0xABu8; (cfg.n_samples * cfg.sample_size) as usize],
        );
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&ftyp);
        if let Some(k) = cfg.extra_top {
            bytes.extend_from_slice(&atom(&k, &[]));
        }
        if cfg.moov_after_mdat {
            bytes.extend_from_slice(&mdat);
            bytes.extend_from_slice(&moov);
        } else {
            bytes.extend_from_slice(&moov);
            bytes.extend_from_slice(&mdat);
        }
        bytes
    }

    // --- 断言辅助 -------------------------------------------------------------

    static SEQ: AtomicU64 = AtomicU64::new(0);

    /// 直接构造 `Arc<Rep>`：报体/头部字段用空值，命中路径只依赖 `path`/`fp.size`/`headers`。
    fn rep_for(path: &std::path::Path, size: u64) -> Arc<Rep> {
        Arc::new(super::Rep {
            path: Arc::new(path.to_path_buf()),
            fp: crate::cache::Fingerprint::of(size, None),
            etag: String::new(),
            weak: false,
            is_variant: false,
            body: None,
            headers: HeaderMap::default(),
            h304: OnceLock::new(),
            disposition: OnceLock::new(),
        })
    }

    /// 写到系统临时目录；唯一文件名避免并行测试互相覆盖。
    fn write_tmp(bytes: &[u8]) -> (std::path::PathBuf, Arc<Rep>) {
        let pid = std::process::id();
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("时钟")
            .as_nanos();
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let mut p = std::env::temp_dir()
            .canonicalize()
            .expect("临时目录必须可规范化");
        p.push(format!("xorevia_mp4_{pid}_{nanos}_{seq}.mp4"));
        std::fs::write(&p, bytes).expect("写临时 mp4");
        let rep = rep_for(&p, bytes.len() as u64);
        (p, rep)
    }

    /// 读响应的 `Content-Length` 并解析为字节数。
    fn content_length(resp: &Response) -> u64 {
        let v = resp
            .headers()
            .get(KnownHeader::ContentLength)
            .expect("应有 Content-Length");
        String::from_utf8_lossy(v)
            .parse()
            .expect("Content-Length 应为数字")
    }

    /// 在（合成前缀的）atom 树里按 kind 找第一个叶子的 body。
    fn find_atom<'a>(buf: &'a [u8], target: &[u8; 4]) -> Option<&'a [u8]> {
        const CONTAINERS: [&[u8; 4]; 6] = [b"moov", b"trak", b"mdia", b"minf", b"stbl", b"edts"];
        let mut at = 0usize;
        while at + 8 <= buf.len() {
            let sz = be_u32(&buf[at..at + 4]) as usize;
            if sz < 8 || at + sz > buf.len() {
                return None;
            }
            let kind = [buf[at + 4], buf[at + 5], buf[at + 6], buf[at + 7]];
            if &kind == target {
                return Some(&buf[at + 8..at + sz]);
            }
            if CONTAINERS.iter().any(|c| **c == kind)
                && let Some(f) = find_atom(&buf[at + 8..at + sz], target)
            {
                return Some(f);
            }
            at += sz;
        }
        None
    }

    /// 读定长表的 `entry_count`（body 前 4 字节为 version/flags）。
    fn entry_count(body: &[u8]) -> u32 {
        be_u32(&body[4..8])
    }

    // --- 用例 -----------------------------------------------------------------

    /// start>0：视频轨对齐关键帧，各表项减少、时长同步缩短、Content-Length 变小。
    #[test]
    fn mp4_start_crops_tables_and_shrinks_length() {
        let bytes = build_mp4(&Cfg::default());
        let (path, rep) = write_tmp(&bytes);
        let size = bytes.len() as u64;

        assert_eq!(entry_count(find_atom(&bytes, b"stco").unwrap()), 5);
        assert_eq!(be_u32(&find_atom(&bytes, b"stsz").unwrap()[8..12]), 10);

        let req = Request::get("/v.mp4?start=3.5");
        let resp = mp4(&req, &rep, path.parent().unwrap()).expect("start>0 应裁剪成功");
        assert!(content_length(&resp) < size, "Content-Length 应变小");

        let prefix: &[u8] = match resp.body() {
            Body::File(f) => &f.prefix,
            other => panic!("应为合成文件报体: {other:?}"),
        };
        assert_eq!(
            entry_count(find_atom(prefix, b"stco").unwrap()),
            4,
            "stco 截断到剩余块"
        );
        assert_eq!(
            be_u32(&find_atom(prefix, b"stsz").unwrap()[8..12]),
            7,
            "stsz 样本数减少"
        );
        assert_eq!(
            entry_count(find_atom(prefix, b"stss").unwrap()),
            3,
            "stss 关键帧重编号"
        );
        assert_eq!(be_u32(&find_atom(prefix, b"mvhd").unwrap()[16..20]), 7000);
        assert_eq!(be_u32(&find_atom(prefix, b"tkhd").unwrap()[20..24]), 7000);
        assert_eq!(be_u32(&find_atom(prefix, b"mdhd").unwrap()[16..20]), 7000);

        let _ = std::fs::remove_file(&path);
    }

    /// 不支持结构 / 非法表 / start 超出时长都按 NGX_DECLINED 回退整文件。
    #[test]
    fn mp4_rejects_unsupported_structures_and_out_of_range_start() {
        for (cfg, why) in [
            (
                Cfg {
                    extra_top: Some(*b"moof"),
                    ..Cfg::default()
                },
                "moof",
            ),
            (
                Cfg {
                    bad_stsz_count: Some(999),
                    ..Cfg::default()
                },
                "stsz 样本数不一致",
            ),
            (
                Cfg {
                    keyframes: vec![1, 99],
                    ..Cfg::default()
                },
                "stss 表项越界",
            ),
        ] {
            let bytes = build_mp4(&cfg);
            let (p, rep) = write_tmp(&bytes);
            assert!(
                mp4(&Request::get("/v.mp4?start=3.5"), &rep, p.parent().unwrap()).is_none(),
                "{why} 应回退整文件"
            );
            let _ = std::fs::remove_file(&p);
        }

        let bytes = build_mp4(&Cfg::default());
        let (p, rep) = write_tmp(&bytes);
        assert!(
            mp4(&Request::get("/v.mp4?start=999"), &rep, p.parent().unwrap()).is_none(),
            "start 超出总时长应回退整文件"
        );
        let _ = std::fs::remove_file(&p);
    }

    /// 缺省 / 非法 / start=0 一律交给 faststart（非 faststart 文件应被重排）。
    #[test]
    fn mp4_delegates_zero_missing_and_illegal_start_to_faststart() {
        let cfg = Cfg {
            moov_after_mdat: true,
            ..Cfg::default()
        };
        let bytes = build_mp4(&cfg);
        let (p, rep) = write_tmp(&bytes);

        let fast_len = content_length(
            &mp4_faststart(&rep, p.parent().unwrap()).expect("非 faststart 应可重排"),
        );
        for q in ["", "?start=0", "?start=abc", "?start=0.000"] {
            let r = mp4(&Request::get(&format!("/v.mp4{q}")), &rep, p.parent().unwrap())
                .expect("缺省/非法/0 应交给 faststart");
            assert_eq!(content_length(&r), fast_len, "{q} 应与 faststart 一致");
        }
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn huge_constant_sample_count_fails_before_any_table_allocation() {
        // 只有 12 字节表头：常量样本大小本应让旧实现接受 u32::MAX count，
        // 随后在按样本定位/重建时走进数十亿次操作。预算必须在解析表头时拒绝。
        let mut data = vec![0u8; 12];
        data[4..8].copy_from_slice(&100u32.to_be_bytes());
        data[8..12].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(
            parse_stsz(&data).is_none(),
            "巨大 count 必须快速失败，不能进入样本/块操作预算"
        );
    }

    #[test]
    fn huge_declared_table_count_is_rejected_without_multiplication_overflow() {
        let mut data = vec![0u8; 8];
        data[4..8].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(parse_table(&data, 8).is_none());
    }

    /// 连续嵌套 `n` 层的 moov（每层仅 8 字节 box 头包住内层）：构造深嵌套
    /// 结构，用于验证容器递归的深度闸。
    fn nested_moov(n: usize) -> Vec<u8> {
        let mut inner: Vec<u8> = Vec::new();
        for _ in 0..n {
            inner = atom(b"moov", &inner);
        }
        inner
    }

    /// 超过深度上限的嵌套必须优雅失败（交回整文件兜底），而不是把递归推到
    /// 数十万层后栈溢出——栈溢出是 abort，会击穿整个进程。
    #[test]
    fn deep_nesting_past_the_depth_cap_fails_gracefully() {
        // crop 路径的解析入口：超限返回 None，调用方按 NGX_DECLINED 回退整文件
        assert!(
            parse_one(&nested_moov(40), 1).is_none(),
            "超限嵌套必须返回 None 而不是栈溢出"
        );
        // stco 平移路径：超限置失败标记，同样交回整文件
        let mut buf = nested_moov(40);
        assert!(!adjust_chunk_offsets(&mut buf, 100), "超限嵌套必须置失败标记");
    }

    /// 数出容器树深度（根记 1 层）：测试内专用，深度本身受上限约束。
    fn container_depth(node: &AtomNode) -> usize {
        match node.children() {
            Some(c) if !c.is_empty() => 1 + container_depth(&c[0]),
            _ => 1,
        }
    }

    /// ≤ 上限的嵌套仍正常解析：深度闸只拦异常结构，不能把合法（哪怕罕见）
    /// 的深容器树修死。
    #[test]
    fn nesting_within_the_depth_cap_still_parses() {
        // 恰好 32 层（上限内）应解析出同等深度的容器树
        let bytes = nested_moov(32);
        let (node, used) = parse_one(&bytes, 1).expect("上限内的嵌套必须仍可解析");
        assert_eq!(used, bytes.len(), "应消耗全部字节");
        assert_eq!(container_depth(&node), 32, "容器嵌套深度应逐层保留");

        // stco 平移路径：上限内扫描正常结束且无失败标记
        let mut buf = nested_moov(32);
        assert!(adjust_chunk_offsets(&mut buf, 100), "上限内不得误报失败");
    }
}
