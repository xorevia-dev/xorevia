//! HPACK 头部压缩（RFC 7541）：整数前缀码、静态表、动态表、四种表示类型与 Huffman。
//!
//! Huffman 码表与位流转换在 [`crate::huffman`]；字符串字面量的 `H` 位为 1 时按
//! 位流解码，解码失败返回 `Error::Huffman`（对应 `COMPRESSION_ERROR`）。
//! 编码器默认输出不打包字面量（与 RFC 示例逐字节一致、便于诊断），
//! 需要压缩率时用 [`Encoder::with_huffman(true)`]，只在打包后更短时才置 `H` 位。
//!
//! 表状态由**编码器**单方面决定、解码器照抄，因此这里刻意不做 RFC 7541 §7.3 允许
//! 的"命中即前移到 MRU"优化：一旦两侧前移判断有细微差别，动态表就会分叉，
//! 之后每个索引都解析错。不做这个优化只损失压缩率，不损失正确性。

use std::borrow::Cow;
use std::collections::VecDeque;

use crate::frame::Error;
use crate::huffman;

/// 未协商 `SETTINGS_HEADER_TABLE_SIZE` 时的默认容量。
pub const DEFAULT_MAX_TABLE_SIZE: usize = 4096;
/// 本端编码器动态表容量的硬上限（16 KiB）。
///
/// 对端可以把自己的 `SETTINGS_HEADER_TABLE_SIZE` 声明到 `u32::MAX`，而 RFC 7541 §4.2
/// 允许我们只采纳"不超过本端愿意维护的大小"——不夹的话动态表永不淘汰，
/// 每个响应的头都会永久驻留（第七轮 M-3、第八轮 E-4）。服务端会话与
/// `xorevia_h2::client` 的 gRPC 上游必须用同一个上限，避免两端口径漂移。
pub const MAX_ENCODER_TABLE_SIZE: usize = 16 * 1024;
/// 每条表项的固定开销（RFC 7541 §4.1）。
const ENTRY_OVERHEAD: usize = 32;
/// 静态表项数（RFC 7541 §A.2：索引 1..=61）。
const STATIC_LEN: usize = 61;

/// RFC 7541 §A.2 静态表。空串表示"只有名字在表里，值为空"。
///
/// 索引必须与 RFC 逐条对齐：写错一条，对端发来的每个索引引用都会解析成别的头。
/// `static_table_matches_rfc_anchors` 测试钉住了条数与几个已知锚点。
const STATIC: [(&str, &str); STATIC_LEN] = [
    (":authority", ""),
    (":method", "GET"),
    (":method", "POST"),
    (":path", "/"),
    (":path", "/index.html"),
    (":scheme", "http"),
    (":scheme", "https"),
    (":status", "200"),
    (":status", "204"),
    (":status", "206"),
    (":status", "304"),
    (":status", "400"),
    (":status", "404"),
    (":status", "500"),
    ("accept-charset", ""),
    ("accept-encoding", "gzip, deflate"),
    ("accept-language", ""),
    ("accept-ranges", ""),
    ("accept", ""),
    ("access-control-allow-origin", ""),
    ("age", ""),
    ("allow", ""),
    ("authorization", ""),
    ("cache-control", ""),
    ("content-disposition", ""),
    ("content-encoding", ""),
    ("content-language", ""),
    ("content-length", ""),
    ("content-location", ""),
    ("content-range", ""),
    ("content-type", ""),
    ("cookie", ""),
    ("date", ""),
    ("etag", ""),
    ("expect", ""),
    ("expires", ""),
    ("from", ""),
    ("host", ""),
    ("if-match", ""),
    ("if-modified-since", ""),
    ("if-none-match", ""),
    ("if-range", ""),
    ("if-unmodified-since", ""),
    ("last-modified", ""),
    ("link", ""),
    ("location", ""),
    ("max-forwards", ""),
    ("proxy-authenticate", ""),
    ("proxy-authorization", ""),
    ("range", ""),
    ("referer", ""),
    ("refresh", ""),
    ("retry-after", ""),
    ("server", ""),
    ("set-cookie", ""),
    ("strict-transport-security", ""),
    ("transfer-encoding", ""),
    ("user-agent", ""),
    ("vary", ""),
    ("via", ""),
    ("x-forwarded-for", ""),
];

/// 一条头部字段。名字与值都按原始字节保存：HPACK 不要求 UTF-8，
/// 用 `String` 会在非 ASCII 值上丢数据，所以只在诊断时用 [`Field::name_str`] 做 lossy 转换。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Field {
    pub name: Vec<u8>,
    pub value: Vec<u8>,
}

impl Field {
    pub fn new(name: impl Into<Vec<u8>>, value: impl Into<Vec<u8>>) -> Field {
        Field {
            name: name.into(),
            value: value.into(),
        }
    }

    /// 计入动态表容量的大小（RFC 7541 §4.1）。
    pub fn size(&self) -> usize {
        self.name.len() + self.value.len() + ENTRY_OVERHEAD
    }

    pub fn name_str(&self) -> Cow<'_, str> {
        String::from_utf8_lossy(&self.name)
    }

    pub fn value_str(&self) -> Cow<'_, str> {
        String::from_utf8_lossy(&self.value)
    }

    fn name_is(&self, name: &[u8]) -> bool {
        self.name == name
    }
}

/// 编码后的头部块：交给 [`Decoder::decode`]，或按 `MAX_FRAME_SIZE` 切片后用
/// `HEADERS`/`CONTINUATION` 帧发出。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HeaderBlock(Vec<u8>);

impl HeaderBlock {
    pub fn new(bytes: Vec<u8>) -> HeaderBlock {
        HeaderBlock(bytes)
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    pub fn into_vec(self) -> Vec<u8> {
        self.0
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl From<Vec<u8>> for HeaderBlock {
    fn from(v: Vec<u8>) -> HeaderBlock {
        HeaderBlock(v)
    }
}

// ----------------------------------------------------------------------------------------
// 整数前缀编码（RFC 7541 §5.1）与字符串字面量（§5.2）
// ----------------------------------------------------------------------------------------

/// 写"可选前缀 + 后续 7 位分组"。`high` 是首字节高位（表示类型）的原样比特。
fn put_int(dst: &mut Vec<u8>, high: u8, prefix_bits: u32, value: u64) {
    let mask = (1u16 << prefix_bits) - 1;
    if value < u64::from(mask) {
        dst.push(high | value as u8);
        return;
    }
    dst.push(high | mask as u8);
    let mut rest = value - u64::from(mask);
    while rest >= 128 {
        // 必须按 128 取模：直接 as u8 再 & 0x7f 会把低 8 位当低 7 位，>=256 的值会写错
        dst.push(((rest % 128) as u8) | 0x80);
        rest /= 128;
    }
    dst.push(rest as u8);
}

/// 写字符串字面量。`huffman` 为真时只在打包结果更短时才置 `H` 位（RFC 7541 §5.2）。
fn put_str(dst: &mut Vec<u8>, s: &[u8], huffman: bool) {
    if huffman {
        let packed = huffman::encode(s);
        if packed.len() < s.len() {
            put_int(dst, 0x80, 7, packed.len() as u64);
            dst.extend_from_slice(&packed);
            return;
        }
    }
    put_int(dst, 0, 7, s.len() as u64);
    dst.extend_from_slice(s);
}

/// 只读游标：把"字节不够"统一成 [`Error::BlockTruncated`]，免得每处手写越界检查。
struct Cur<'a> {
    src: &'a [u8],
    at: usize,
}

impl<'a> Cur<'a> {
    fn new(src: &'a [u8]) -> Cur<'a> {
        Cur { src, at: 0 }
    }

    fn peek(&self) -> Result<u8, Error> {
        self.src.get(self.at).copied().ok_or(Error::BlockTruncated)
    }

    fn byte(&mut self) -> Result<u8, Error> {
        let b = self.peek()?;
        self.at += 1;
        Ok(b)
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        let end = self.at.checked_add(n).ok_or(Error::BlockTruncated)?;
        let s = self.src.get(self.at..end).ok_or(Error::BlockTruncated)?;
        self.at = end;
        Ok(s)
    }

    /// 首字节已在外部消费时用其低位继续解整数。
    fn int_from(&mut self, first: u8, prefix_bits: u32) -> Result<u64, Error> {
        let mask = ((1u16 << prefix_bits) - 1) as u8;
        let mut value = u64::from(first & mask);
        if value < u64::from(mask) {
            return Ok(value);
        }
        let mut shift = 0u32;
        loop {
            let b = self.byte()?;
            let add = u64::from(b & 0x7f)
                .checked_shl(shift)
                .ok_or(Error::IntegerOverflow)?;
            value = value.checked_add(add).ok_or(Error::IntegerOverflow)?;
            // 索引与长度都不可能真要 32 位以上：宁可报错，也不给出一个回绕后的错值
            if value > u64::from(u32::MAX) {
                return Err(Error::IntegerOverflow);
            }
            if b & 0x80 == 0 {
                return Ok(value);
            }
            shift += 7;
            if shift >= 32 {
                return Err(Error::IntegerOverflow);
            }
        }
    }

    /// 解字符串字面量；`H` 位为 1 时按 Huffman 位流解码，失败即 `COMPRESSION_ERROR`。
    fn string(&mut self) -> Result<Vec<u8>, Error> {
        let first = self.byte()?;
        let len = self.int_from(first, 7)? as usize;
        let raw = self.take(len)?;
        if first & 0x80 != 0 {
            return huffman::decode(raw).map_err(|()| Error::Huffman);
        }
        Ok(raw.to_vec())
    }

    fn is_exhausted(&self) -> bool {
        self.at >= self.src.len()
    }
}

// ----------------------------------------------------------------------------------------
// 表：静态表 + 动态表
// ----------------------------------------------------------------------------------------

/// 动态表：前端是最近插入的条目（索引最小），尾部是待逐出的条目。
#[derive(Clone, Debug)]
struct DynamicTable {
    entries: VecDeque<Field>,
    size: usize,
    capacity: usize,
}

impl DynamicTable {
    fn new(capacity: usize) -> DynamicTable {
        DynamicTable {
            entries: VecDeque::new(),
            size: 0,
            capacity,
        }
    }

    fn len(&self) -> usize {
        self.entries.len()
    }

    fn size(&self) -> usize {
        self.size
    }

    fn set_capacity(&mut self, capacity: usize) {
        self.capacity = capacity;
        self.evict();
    }

    fn evict(&mut self) {
        while self.size > self.capacity {
            match self.entries.pop_back() {
                Some(old) => self.size -= old.size(),
                None => {
                    self.size = 0;
                    break;
                }
            }
        }
    }

    /// RFC 7541 §4.4：条目比整张表还大时，清空表且**不插入**该条目。
    fn insert(&mut self, f: Field) {
        if f.size() > self.capacity {
            self.entries.clear();
            self.size = 0;
            return;
        }
        self.size += f.size();
        self.entries.push_front(f);
        self.evict();
    }

    /// `pos` 为相对 MRU 的偏移（0 = 最近插入）。
    fn get(&self, pos: usize) -> Option<&Field> {
        self.entries.get(pos)
    }

    fn find_full(&self, name: &[u8], value: &[u8]) -> Option<usize> {
        self.entries
            .iter()
            .position(|e| e.name == name && e.value == value)
    }

    fn find_name(&self, name: &[u8]) -> Option<usize> {
        self.entries.iter().position(|e| e.name_is(name))
    }

    fn clear(&mut self) {
        self.entries.clear();
        self.size = 0;
    }
}

/// 查表（RFC 7541 §2.3.3 的统一编号：1..=61 静态，62.. 动态 MRU 优先）。
/// 返回克隆值：头部块很小，先保正确与可读，热点以后再说。
fn ref_field(index: usize, table: &DynamicTable) -> Option<Field> {
    if index == 0 {
        return None;
    }
    if index <= STATIC_LEN {
        let (n, v) = STATIC[index - 1];
        return Some(Field::new(n, v));
    }
    table.get(index - STATIC_LEN - 1).cloned()
}

fn static_full(name: &[u8], value: &[u8]) -> Option<usize> {
    STATIC
        .iter()
        .position(|(n, v)| n.as_bytes() == name && v.as_bytes() == value)
        .map(|p| p + 1)
}

fn static_name(name: &[u8]) -> Option<usize> {
    STATIC
        .iter()
        .position(|(n, _)| n.as_bytes() == name)
        .map(|p| p + 1)
}

/// 名+值全匹配的索引（静态优先，命中即用，不再插入动态表）。
fn lookup_full(name: &[u8], value: &[u8], table: &DynamicTable) -> Option<usize> {
    if let Some(i) = static_full(name, value) {
        return Some(i);
    }
    table.find_full(name, value).map(|p| STATIC_LEN + p + 1)
}

/// 只有名匹配的索引（用于 `6.2.1`，值以字面量给出）。
fn lookup_name(name: &[u8], table: &DynamicTable) -> Option<usize> {
    if let Some(i) = static_name(name) {
        return Some(i);
    }
    table.find_name(name).map(|p| STATIC_LEN + p + 1)
}

// ----------------------------------------------------------------------------------------
// 编码器
// ----------------------------------------------------------------------------------------

/// HPACK 编码器：自己持有动态表，解码器必须收到完全一致的插表/逐出指令才能同步。
#[derive(Clone, Debug)]
pub struct Encoder {
    /// 对端 `SETTINGS_HEADER_TABLE_SIZE` 允许的上限。
    max_size: usize,
    /// 已经告知对端的容量；与内部表容量不同时，下一个块要先发容量更新。
    declared: usize,
    /// 容量变更后尚未发出的容量更新（RFC 7541 §4.2：变更后的下一个块必须以它开头）。
    size_update_pending: bool,
    /// 是否对字符串字面量做 Huffman 打包（只有更短时才置 `H` 位）。
    huffman: bool,
    table: DynamicTable,
}

impl Default for Encoder {
    fn default() -> Encoder {
        Encoder::new()
    }
}

impl Encoder {
    pub fn new() -> Encoder {
        Encoder::with_max_size(DEFAULT_MAX_TABLE_SIZE)
    }

    pub fn with_max_size(max_size: usize) -> Encoder {
        Encoder {
            max_size,
            declared: max_size,
            // 第一个块必须先声明容量：两侧对"初始容量"的假设可能不同（对端 SETTINGS 尚未到达），
            // 多发一次合法的容量更新比让动态表分叉便宜得多。
            size_update_pending: true,
            // 默认不打包：与 RFC 各示例逐字节一致，排查压缩问题时更直观
            huffman: false,
            table: DynamicTable::new(max_size),
        }
    }

    /// 打开/关闭 Huffman 打包（服务端连接建立后应打开）。
    pub fn set_huffman(&mut self, on: bool) {
        self.huffman = on;
    }

    /// 构造时指定 Huffman 开关。
    pub fn with_huffman(mut self, on: bool) -> Encoder {
        self.huffman = on;
        self
    }

    /// 应用对端的 `SETTINGS_HEADER_TABLE_SIZE`（= 我方编码器可用的上限）。
    ///
    /// 只逐出超限条目、**不整表清空**：对端的解码器收到容量更新后做的正是同一件逐出，
    /// 两侧从同一状态出发就会落到同一状态。清空会让索引含义瞬间分叉。
    pub fn set_max_size(&mut self, max_size: usize) {
        if max_size == self.max_size {
            return;
        }
        self.max_size = max_size;
        self.table.set_capacity(max_size);
        self.declared = self.table.capacity;
        self.size_update_pending = true;
    }

    pub fn max_size(&self) -> usize {
        self.max_size
    }

    pub fn table_size(&self) -> usize {
        self.table.size()
    }

    pub fn table_len(&self) -> usize {
        self.table.len()
    }

    /// 丢弃动态表内容（连接重建时用；对端表状态必须同步清空）。
    pub fn clear(&mut self) {
        self.table.clear();
    }

    /// 当前表内容（MRU 优先），诊断与测试用。
    pub fn dump(&self) -> Vec<Field> {
        self.table.entries.iter().cloned().collect()
    }

    /// 编码一个头部块。
    ///
    /// `allow_indexing` 对应"这个字段值不值得进表"的决定权交给调用方：
    /// 每次请求都不同的值（`date`、`set-cookie`、带随机 boundary 的值）进表只会挤掉有用条目。
    pub fn encode(&mut self, fields: &[Field], allow_indexing: bool) -> HeaderBlock {
        let mut dst = Vec::new();
        if std::mem::take(&mut self.size_update_pending) {
            put_int(&mut dst, 0x20, 5, self.declared as u64);
        }
        for f in fields {
            self.encode_one(&mut dst, f, allow_indexing);
        }
        HeaderBlock(dst)
    }

    fn encode_one(&mut self, dst: &mut Vec<u8>, f: &Field, allow_indexing: bool) {
        if let Some(idx) = lookup_full(&f.name, &f.value, &self.table) {
            put_int(dst, 0x80, 7, idx as u64);
            return;
        }
        // RFC 7541 §7.3：大于容量四分之一的条目不值得为它逐出一串有用条目
        let worth = allow_indexing && f.size() * 4 <= self.table.capacity;
        if worth {
            match lookup_name(&f.name, &self.table) {
                Some(idx) => {
                    put_int(dst, 0x40, 6, idx as u64);
                    put_str(dst, &f.value, self.huffman);
                }
                None => {
                    // 名字也不在表里：索引 0 + 名字字面量（RFC 7541 §C.2.1 明确允许）
                    put_int(dst, 0x40, 6, 0);
                    put_str(dst, &f.name, self.huffman);
                    put_str(dst, &f.value, self.huffman);
                }
            }
            self.table.insert(f.clone());
            return;
        }
        if let Some(idx) = lookup_name(&f.name, &self.table) {
            put_int(dst, 0x10, 4, idx as u64);
        } else {
            put_int(dst, 0x10, 4, 0);
            put_str(dst, &f.name, self.huffman);
        }
        put_str(dst, &f.value, self.huffman);
    }
}

// ----------------------------------------------------------------------------------------
// 解码器
// ----------------------------------------------------------------------------------------

/// HPACK 解码器：与编码器成对使用，各自持有同一份动态表。
#[derive(Clone, Debug)]
pub struct Decoder {
    /// 本地允许的最大容量（来自我方 `SETTINGS_HEADER_TABLE_SIZE`）。
    max_size: usize,
    /// 对端当前生效的容量——对端发的容量更新不得超过它。
    peer_capacity: usize,
    table: DynamicTable,
}

impl Default for Decoder {
    fn default() -> Decoder {
        Decoder::new()
    }
}

impl Decoder {
    pub fn new() -> Decoder {
        Decoder::with_max_size(DEFAULT_MAX_TABLE_SIZE)
    }

    pub fn with_max_size(max_size: usize) -> Decoder {
        Decoder {
            max_size,
            peer_capacity: max_size,
            table: DynamicTable::new(max_size),
        }
    }

    /// 我方通告的容量变了：解码器随之收紧对端可用容量，并逐出超限条目。
    pub fn set_max_size(&mut self, max_size: usize) {
        self.max_size = max_size;
        if self.peer_capacity > max_size {
            self.peer_capacity = max_size;
            self.table.set_capacity(max_size);
        }
    }

    pub fn capacity(&self) -> usize {
        self.table.capacity
    }

    pub fn table_size(&self) -> usize {
        self.table.size()
    }

    pub fn table_len(&self) -> usize {
        self.table.len()
    }

    pub fn clear(&mut self) {
        self.table.clear();
    }

    pub fn dump(&self) -> Vec<Field> {
        self.table.entries.iter().cloned().collect()
    }

    pub fn decode(&mut self, block: &HeaderBlock) -> Result<Vec<Field>, Error> {
        self.decode_bytes(block.as_bytes())
    }

    /// 解一个完整头部块。块内任何非法表示都直接失败：此时动态表可能已经插了几条，
    /// 但连接按协议要求本来就要关掉（`COMPRESSION_ERROR`），不需要回滚。
    ///
    /// 不设字段总量预算，只给测试与"调用方自己已封顶"的场景用；线上路径一律走
    /// [`Self::decode_bytes_capped`]。
    pub fn decode_bytes(&mut self, src: &[u8]) -> Result<Vec<Field>, Error> {
        self.decode_bytes_capped(src, usize::MAX)
    }

    /// 同 [`Self::decode_bytes`]，但**边解边算** RFC 7541 §4.1 的字段大小
    /// （`name + value + 32`），一超限立刻中止。
    ///
    /// 为什么必须在解码过程中算：一条 1 字节的索引表示就能从动态表取回一个几 KB 的
    /// 字段（`0xBE` = 索引 62），64 KiB 的块可以展开成数百 MiB。先解完再量尺寸，
    /// 等于把放大攻击的分配放在校验之前（与第七轮 H-1 同性质）。
    ///
    /// 中止时动态表已与对端失步，调用方**必须**按连接级错误处理（关连接），
    /// 不能当流错误继续用这条连接。
    pub fn decode_bytes_capped(
        &mut self,
        src: &[u8],
        max_list_size: usize,
    ) -> Result<Vec<Field>, Error> {
        let mut out = Vec::new();
        let mut budget = ListBudget {
            used: 0,
            max: max_list_size,
        };
        let mut c = Cur::new(src);
        while !c.is_exhausted() {
            self.decode_one(&mut c, &mut out, &mut budget)?;
        }
        Ok(out)
    }

    fn decode_one(
        &mut self,
        c: &mut Cur<'_>,
        out: &mut Vec<Field>,
        budget: &mut ListBudget,
    ) -> Result<(), Error> {
        // 五种表示按高位从前到后依次判定，掩码必须比前一级更窄：
        // `001xxxxx`（容量更新）的低位是全 1 时首字节会是 0x3f，用 0xf8 判定会漏。
        let first = c.peek()?;
        if first & 0x80 != 0 {
            // §6.1 索引表项
            c.byte()?;
            let index = c.int_from(first, 7)? as usize;
            let f = ref_field(index, &self.table).ok_or(Error::BadIndex)?;
            return budget.push(out, f);
        }
        if first & 0xc0 == 0x40 {
            // §6.2.1 带名字索引的字面量，插入动态表
            return self.decode_literal(c, out, budget, 6, true);
        }
        if first & 0xe0 == 0x20 {
            // §6.3 动态表容量更新
            c.byte()?;
            let n = c.int_from(first, 5)? as usize;
            if n > self.max_size {
                return Err(Error::BadTableSize);
            }
            self.peer_capacity = n;
            self.table.set_capacity(n);
            return Ok(());
        }
        // §6.2.2（`0001xxxx`）与 §6.2.3（`0000xxxx`）：两者解码语义相同——取字面量、不入表。
        // 差别只在对端编码器的"永不索引"承诺，本端不索引就已经满足。
        self.decode_literal(c, out, budget, 4, false)
    }

    fn decode_literal(
        &mut self,
        c: &mut Cur<'_>,
        out: &mut Vec<Field>,
        budget: &mut ListBudget,
        prefix: u32,
        insert: bool,
    ) -> Result<(), Error> {
        let first = c.byte()?;
        let index = c.int_from(first, prefix)? as usize;
        let name = if index == 0 {
            // §6.2.1 允许索引 0（RFC 7541 §C.2.1）：名字以字面量给出，字段仍然入表
            c.string()?
        } else {
            ref_field(index, &self.table).ok_or(Error::BadIndex)?.name
        };
        let value = c.string()?;
        let f = Field { name, value };
        if insert {
            self.table.insert(f.clone());
        }
        budget.push(out, f)
    }
}

/// 头部块解码途中的累计预算（RFC 7541 §4.1：size = name + value + 32）。
struct ListBudget {
    used: usize,
    max: usize,
}

impl ListBudget {
    fn push(&mut self, out: &mut Vec<Field>, f: Field) -> Result<(), Error> {
        self.used = self
            .used
            .saturating_add(f.name.len() + f.value.len() + 32);
        if self.used > self.max {
            return Err(Error::HeaderListTooLarge);
        }
        out.push(f);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame::code;

    fn field(name: &str, value: &str) -> Field {
        Field::new(name, value)
    }

    /// 首块一定带容量声明；字节级断言前把它吃掉，免得每个测试都要重复。
    fn fresh_encoder() -> Encoder {
        let mut enc = Encoder::new();
        enc.encode(&[], true);
        enc
    }

    /// 手工构造只含容量更新的块，避免测试依赖编码器内部顺序。
    fn size_update_block(n: u64) -> Vec<u8> {
        let mut v = Vec::new();
        put_int(&mut v, 0x20, 5, n);
        v
    }

    #[test]
    fn static_table_matches_rfc_anchors() {
        assert_eq!(STATIC.len(), STATIC_LEN, "静态表必须正好 61 条");
        let empty = DynamicTable::new(0);
        // 这几条索引一旦写错，对端发来的每个引用都会解析成另一个头
        assert_eq!(ref_field(1, &empty).unwrap(), field(":authority", ""));
        assert_eq!(ref_field(2, &empty).unwrap(), field(":method", "GET"));
        assert_eq!(ref_field(3, &empty).unwrap(), field(":method", "POST"));
        assert_eq!(ref_field(8, &empty).unwrap(), field(":status", "200"));
        assert_eq!(ref_field(11, &empty).unwrap(), field(":status", "304"));
        assert_eq!(ref_field(14, &empty).unwrap(), field(":status", "500"));
        assert_eq!(
            ref_field(16, &empty).unwrap(),
            field("accept-encoding", "gzip, deflate")
        );
        assert_eq!(ref_field(61, &empty).unwrap(), field("x-forwarded-for", ""));
        assert_eq!(ref_field(62, &empty), None, "空动态表没有 62 号");
        for i in 1..=STATIC_LEN {
            assert_eq!(
                ref_field(i, &empty).unwrap(),
                Field::new(STATIC[i - 1].0, STATIC[i - 1].1),
                "静态表第 {i} 条取回的内容不一致"
            );
        }
    }

    #[test]
    fn integer_prefix_encoding_matches_rfc_examples() {
        let mut v = Vec::new();
        put_int(&mut v, 0, 5, 10);
        assert_eq!(v, [0x0a]);
        v.clear();
        put_int(&mut v, 0, 5, 1337);
        assert_eq!(v, [0x1f, 0x9a, 0x0a], "RFC 7541 的 1337 / 5 位前缀例子");
        v.clear();
        put_int(&mut v, 0, 8, 42);
        assert_eq!(v, [42]);
        v.clear();
        put_int(&mut v, 0, 6, 63);
        assert_eq!(v, [0x3f, 0x00], "等于前缀最大值时必须再续一个 0 字节");
    }

    #[test]
    fn integer_encoding_does_not_leak_into_type_bits_and_round_trips() {
        for bits in 1..=8u32 {
            let mask = ((1u16 << bits) - 1) as u8;
            for value in [
                0u64,
                1,
                63,
                127,
                128,
                255,
                10_000,
                1_000_000,
                u64::from(u32::MAX),
            ] {
                let mut v = Vec::new();
                put_int(&mut v, 0, bits, value);
                assert_eq!(v[0] & !mask, 0, "{bits} 位前缀把值写进了高位");
                let mut c = Cur::new(&v);
                let first = c.byte().unwrap();
                assert_eq!(
                    c.int_from(first, bits).unwrap(),
                    value,
                    "{bits} 位前缀的 {value} 没能还原"
                );
                assert!(c.is_exhausted(), "{bits} 位前缀的 {value} 还剩字节");
            }
        }
    }

    #[test]
    fn runaway_and_truncated_integers_fail_loudly() {
        // 一串永不收尾的续字节：必须靠位数上限退出，而不是死循环或回绕成小值
        let bad = [0x1f, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80];
        let mut c = Cur::new(&bad);
        let first = c.byte().unwrap();
        assert_eq!(c.int_from(first, 5), Err(Error::IntegerOverflow));
        // 续字节不够 → 块被截断
        let mut c = Cur::new(&[0x1f, 0x80]);
        let first = c.byte().unwrap();
        assert_eq!(c.int_from(first, 5), Err(Error::BlockTruncated));
        assert_eq!(Error::IntegerOverflow.code(), code::COMPRESSION_ERROR);
    }

    #[test]
    fn entry_size_counts_the_fixed_overhead() {
        assert_eq!(
            field("custom-key", "custom-value").size(),
            54,
            "RFC 7541 §4.1"
        );
    }

    #[test]
    fn indexed_representation_needs_both_name_and_value() {
        let mut enc = fresh_encoder();
        // 名与值都在静态表（2 号）→ 单字节索引表示
        assert_eq!(
            enc.encode(&[field(":method", "GET")], true).as_bytes(),
            &[0x82]
        );
        // 只有名在表里（28 号 content-length）→ 6.2.1 带名字索引，并插入动态表
        assert_eq!(
            enc.encode(&[field("content-length", "42")], true)
                .as_bytes(),
            &[0x5c, 0x02, b'4', b'2']
        );
        // 再发同一个字段：已在动态表 62 号 → 退化为单字节
        assert_eq!(
            enc.encode(&[field("content-length", "42")], true)
                .as_bytes(),
            &[0xbe]
        );
    }

    #[test]
    fn literal_without_indexing_matches_the_rfc_example_bytes() {
        let mut enc = fresh_encoder();
        let mut want = vec![0x10u8]; // 6.2.2，4 位前缀，名索引 0
        want.push(10);
        want.extend_from_slice(b"custom-key");
        want.push(12);
        want.extend_from_slice(b"custom-value");
        let block = enc.encode(&[field("custom-key", "custom-value")], false);
        assert_eq!(block.as_bytes(), &want[..], "RFC 7541 §C.1.1 的字节序列");
        let mut dec = Decoder::new();
        assert_eq!(
            dec.decode(&block).unwrap(),
            vec![field("custom-key", "custom-value")]
        );
        assert_eq!(dec.table_len(), 0, "不索引的字面量不得进表");
        assert_eq!(enc.table_len(), 0);
    }

    #[test]
    fn never_indexed_6_2_3_decodes_like_without_indexing() {
        let mut dec = Decoder::new();
        let out = dec.decode_bytes(&[0x00, 0x01, b'x', 0x01, b'y']).unwrap();
        assert_eq!(out, vec![field("x", "y")]);
        assert_eq!(dec.table_len(), 0);
    }

    #[test]
    fn literal_name_with_incremental_indexing_stays_in_sync() {
        let mut enc = fresh_encoder();
        let mut dec = Decoder::new();
        let first = enc.encode(&[field("x-custom", "v")], true);
        assert_eq!(
            &first.as_bytes()[..1],
            &[0x40],
            "必须是 6.2.1 前缀 + 索引 0"
        );
        assert_eq!(dec.decode(&first).unwrap(), vec![field("x-custom", "v")]);
        assert_eq!(dec.table_len(), 1, "6.2.1 要让两侧同时插表");
        assert_eq!(dec.dump(), enc.dump(), "两侧动态表必须完全一致");
        let second = enc.encode(&[field("x-custom", "v")], true);
        assert_eq!(second.as_bytes(), &[0xbe], "第二次应退化为单个索引");
        assert_eq!(dec.decode(&second).unwrap(), vec![field("x-custom", "v")]);
    }

    #[test]
    fn huffman_literal_decodes_and_round_trips() {
        let packed_name = crate::huffman::encode(b"x-custom");
        let packed_value = crate::huffman::encode(b"v");
        let mut block = vec![0x10, 0x80 | packed_name.len() as u8];
        block.extend_from_slice(&packed_name);
        block.push(0x80 | packed_value.len() as u8);
        block.extend_from_slice(&packed_value);
        let mut dec = Decoder::new();
        assert_eq!(
            dec.decode_bytes(&block).unwrap(),
            vec![field("x-custom", "v")]
        );

        // 编码器打开 Huffman 时，客户端解回来必须一模一样
        let mut enc = fresh_encoder().with_huffman(true);
        let mut dec = Decoder::new();
        let fields = vec![field("accept-encoding", "gzip, deflate, br, zstd")];
        let block = enc.encode(&fields, false);
        assert_eq!(dec.decode(&block).unwrap(), fields);
        assert_eq!(dec.dump(), enc.dump());
    }

    #[test]
    fn huffman_packing_is_used_only_when_shorter() {
        let mut plain = fresh_encoder();
        let mut huff = fresh_encoder().with_huffman(true);
        let fields = vec![field("x-repetitive", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")];
        let plain_block = plain.encode(&fields, false);
        let huff_block = huff.encode(&fields, false);
        assert!(
            huff_block.len() < plain_block.len(),
            "重复字符应被 Huffman 压短：huff={} plain={}",
            huff_block.len(),
            plain_block.len()
        );
        // 短字符串打包后更长，必须退回不打包（H=0）
        let mut plain2 = fresh_encoder();
        let mut huff2 = fresh_encoder().with_huffman(true);
        let short = vec![field("x", "v")];
        assert_eq!(
            huff2.encode(&short, false).as_bytes(),
            plain2.encode(&short, false).as_bytes(),
            "打包不划算时不得置 H 位"
        );
    }

    #[test]
    fn invalid_huffman_stream_is_a_compression_error() {
        // 6.2.2 + 名索引 0，名字字面量 H=1、长度 1、字节 0x00（非法位流）
        let mut dec = Decoder::new();
        assert_eq!(dec.decode_bytes(&[0x10, 0x81, 0x00]), Err(Error::Huffman));
        assert_eq!(Error::Huffman.code(), code::COMPRESSION_ERROR);
    }

    /// 第八轮 E-1：索引表示的解码放大必须在**解码过程中**被截断。
    ///
    /// 一条 1 字节的 `0xBE`（索引 62）就能取回整条表项。修复前 `decode_bytes`
    /// 会把 64 KiB 的块全解成 `Vec<Field>` 再量尺寸——65536 条 4 KB 字段约 264 MiB。
    #[test]
    fn indexed_reference_expansion_is_capped_while_decoding() {
        let mut dec = Decoder::new();
        // 先让动态表装上一条 1B 名 + 4000B 值的表项（size = 1+4000+32 = 4033 ≤ 4096）
        let mut seed = Vec::new();
        put_int(&mut seed, 0x40, 6, 0); // 增量索引 + 名字索引 0（字面量名）
        put_int(&mut seed, 0x00, 7, 1); // 名字长度 1，H=0
        seed.push(b'a');
        put_int(&mut seed, 0x00, 7, 4000); // 值长度 4000，H=0
        seed.extend(std::iter::repeat_n(b'x', 4000));
        dec.decode_bytes(&seed).unwrap();
        assert_eq!(dec.table_len(), 1, "表项必须真的进了动态表");

        // 64 KiB 的单字节索引引用：不设预算时展开成 65536 × 4033 ≈ 264 MiB
        let refs = vec![0xbe_u8; 64 * 1024];
        assert_eq!(
            dec.decode_bytes_capped(&refs, 32 * 1024),
            Err(Error::HeaderListTooLarge)
        );
        assert_eq!(
            Error::HeaderListTooLarge.code(),
            code::COMPRESSION_ERROR,
            "中止解码后动态表已失步，只能按连接级错误处理"
        );

        // 预算够大时同一个块必须能解完，语义没有被削掉
        let mut dec = Decoder::new();
        dec.decode_bytes(&seed).unwrap();
        assert_eq!(dec.decode_bytes_capped(&refs, usize::MAX).unwrap().len(), 65536);
    }

    #[test]
    fn bad_index_and_truncated_block_are_compression_errors() {
        let mut dec = Decoder::new();
        assert_eq!(
            dec.decode_bytes(&[0x80]),
            Err(Error::BadIndex),
            "索引 0 不是表项"
        );
        assert_eq!(
            dec.decode_bytes(&[0xbe]),
            Err(Error::BadIndex),
            "空动态表没有 62 号"
        );
        assert_eq!(
            dec.decode_bytes(&[0x40]),
            Err(Error::BlockTruncated),
            "索引 0 后必须跟名字字面量"
        );
        assert_eq!(
            dec.decode_bytes(&[0x10, 0x05, b'a']),
            Err(Error::BlockTruncated),
            "声称 5 字节只给了 1"
        );
        assert_eq!(Error::BadIndex.code(), code::COMPRESSION_ERROR);
    }

    #[test]
    fn empty_block_is_not_an_error() {
        let mut dec = Decoder::new();
        assert_eq!(dec.decode_bytes(&[]).unwrap(), Vec::<Field>::new());
        assert!(dec.decode(&HeaderBlock::default()).unwrap().is_empty());
    }

    #[test]
    fn dynamic_table_evicts_from_the_back() {
        let mut t = DynamicTable::new(100);
        // 每条 2 + 2 + 32 = 36 → 只装得下 2 条
        t.insert(field("aa", "bb"));
        t.insert(field("cc", "dd"));
        assert_eq!(t.size(), 72);
        t.insert(field("ee", "ff"));
        assert_eq!(t.len(), 2, "超限后从表尾逐出");
        assert_eq!(
            t.get(0).unwrap(),
            &field("ee", "ff"),
            "前端必须是最近插入的条目"
        );
        assert_eq!(t.get(1).unwrap(), &field("cc", "dd"));
        assert!(t.size() <= t.capacity);
    }

    #[test]
    fn entry_larger_than_the_whole_table_is_dropped_along_with_it() {
        let mut t = DynamicTable::new(100);
        t.insert(field("aa", "bb"));
        t.insert(Field::new(vec![b'x'; 90], vec![b'y'; 20])); // 142 > 100
        assert_eq!(t.len(), 0, "RFC 7541 §4.4：清空且不插入");
        assert_eq!(t.size(), 0);
    }

    #[test]
    fn capacity_shrink_evicts_until_it_fits() {
        let mut t = DynamicTable::new(1000);
        for i in 0..10 {
            t.insert(Field::new(format!("n{i}"), "v"));
        }
        assert_eq!(t.len(), 10);
        t.set_capacity(120);
        assert_eq!(t.len(), 3);
        assert_eq!(
            t.get(0).unwrap().name,
            b"n9".to_vec(),
            "逐出必须从最旧的开始"
        );
    }

    #[test]
    fn encoder_and_decoder_never_diverge_over_many_blocks() {
        let mut enc = Encoder::new();
        let mut dec = Decoder::new();
        for i in 0..60u32 {
            let block = enc.encode(
                &[field("x-index", &i.to_string()), field(":path", "/feed")],
                i % 3 != 0,
            );
            assert_eq!(dec.decode(&block).unwrap().len(), 2, "第 {i} 块字段数不对");
            assert_eq!(enc.dump(), dec.dump(), "第 {i} 块之后两侧表必须一致");
        }
        assert!(enc.table_size() <= DEFAULT_MAX_TABLE_SIZE);
    }

    #[test]
    fn size_update_is_emitted_once_and_applied() {
        let mut enc = Encoder::with_max_size(1024);
        let mut dec = Decoder::with_max_size(4096);
        let block = enc.encode(&[], true);
        assert_eq!(
            block.as_bytes(),
            &size_update_block(1024)[..],
            "首块必须先声明容量"
        );
        assert_eq!(block.as_bytes(), &[0x3f, 0xe1, 0x07]);
        assert!(dec.decode(&block).unwrap().is_empty());
        assert_eq!(dec.capacity(), 1024);
        assert!(
            enc.encode(&[], true).is_empty(),
            "容量没再变就不该重复发更新"
        );
    }

    #[test]
    fn size_update_beyond_local_limit_is_rejected() {
        let mut dec = Decoder::with_max_size(64);
        assert_eq!(
            dec.decode_bytes(&size_update_block(4096)),
            Err(Error::BadTableSize),
            "对端不得把表撑到我方通告值以上"
        );
        assert_eq!(Error::BadTableSize.code(), code::COMPRESSION_ERROR);
    }

    #[test]
    fn decoder_tightening_capacity_evicts_and_lowers_the_ceiling() {
        let mut enc = Encoder::new();
        let mut dec = Decoder::new();
        for i in 0..20u32 {
            let block = enc.encode(&[Field::new(format!("x{i}"), "v")], true);
            dec.decode(&block).unwrap();
        }
        assert_eq!(dec.table_len(), 20);
        dec.set_max_size(100);
        assert_eq!(dec.table_len(), 2, "收紧到 100 只留得下最近两条");
        assert_eq!(
            dec.decode_bytes(&size_update_block(200)),
            Err(Error::BadTableSize),
            "收紧后再收大容量更新必须报错"
        );
    }

    #[test]
    fn realistic_headers_round_trip_across_blocks() {
        let mut enc = Encoder::new();
        let mut dec = Decoder::new();
        let request = vec![
            field(":method", "GET"),
            field(":path", "/api/users"),
            field(":scheme", "https"),
            field(":authority", "example.com"),
            field("user-agent", "xorevia-bench/1"),
        ];
        let response = vec![
            field(":status", "200"),
            field("content-type", "application/json"),
            field("content-length", "17"),
        ];
        for (i, block) in [request.clone(), response.clone(), response.clone()]
            .iter()
            .enumerate()
        {
            let encoded = enc.encode(block, true);
            let decoded = dec
                .decode(&encoded)
                .unwrap_or_else(|e| panic!("第 {i} 块解码失败：{e}"));
            assert_eq!(&decoded, block, "第 {i} 块必须逐字段还原");
        }
        // 再发一次同样的响应：应几乎全部退化为索引引用
        let repeat = enc.encode(&response, true);
        assert!(
            repeat.len() < 5,
            "重复头部块应压到几个字节，实际 {}",
            repeat.len()
        );
        assert_eq!(dec.decode(&repeat).unwrap(), response);
        let plain: usize = request.iter().map(|f| f.name.len() + f.value.len()).sum();
        let again = enc.encode(&request, true);
        assert!(again.len() < plain, "重复请求头必须比原文小");
        assert_eq!(dec.decode(&again).unwrap(), request);
    }

    #[test]
    fn indices_above_127_need_multiple_bytes_and_stay_resolvable() {
        let mut enc = Encoder::with_max_size(65_536);
        let mut dec = Decoder::with_max_size(65_536);
        let many: Vec<Field> = (0..140u32)
            .map(|i| Field::new(format!("h{i}"), "v"))
            .collect();
        let first = enc.encode(&many, true);
        assert_eq!(dec.decode(&first).unwrap(), many);
        // 表尾（最旧）条目的索引远大于 127，索引表示必须还能引用它
        let oldest = many.first().unwrap().clone();
        let again = enc.encode(std::slice::from_ref(&oldest), true);
        assert_eq!(again.as_bytes(), &[0xff, 0x4a], "61+139+1 = 201 要两字节");
        assert_eq!(dec.decode(&again).unwrap(), vec![oldest]);
        assert_eq!(enc.dump(), dec.dump());
    }

    #[test]
    fn entry_inserted_mid_block_is_referenceable_in_the_same_block() {
        // 插表时机必须"立即生效"：同块内后面的字段要能引用前面刚插入的条目。
        // 若编码器等到整块编完才插表、或解码器编完整块才插，两侧索引就会错开。
        let mut enc = fresh_encoder();
        let mut dec = Decoder::new();
        let dup = field("x-dup", "1");
        let block = enc.encode(&[dup.clone(), dup.clone()], true);
        assert_eq!(
            block.as_bytes(),
            &[0x40, 0x05, b'x', b'-', b'd', b'u', b'p', 0x01, b'1', 0xbe],
            "第二个字段必须退化为动态索引 62"
        );
        assert_eq!(dec.decode(&block).unwrap(), vec![dup.clone(), dup]);
        assert_eq!(dec.table_len(), 1, "同值重复字段不该插两次");
        assert_eq!(enc.dump(), dec.dump());
    }

    #[test]
    fn non_utf8_bytes_survive_the_codec() {
        let raw = Field::new(vec![b'c', 0x7b], vec![0xff, 0xfe]);
        let mut enc = Encoder::new();
        let mut dec = Decoder::new();
        let block = enc.encode(std::slice::from_ref(&raw), true);
        assert_eq!(dec.decode(&block).unwrap(), vec![raw.clone()]);
        // 诊断转换只做 lossy，绝不改动原始字节
        assert_eq!(&*raw.value_str(), "\u{fffd}\u{fffd}");
        assert_eq!(raw.value, vec![0xff, 0xfe]);
        let len = block.len();
        assert!(!block.is_empty());
        assert_eq!(block.into_vec().len(), len);
    }
}
