//! QPACK —— HTTP/3 的头部压缩（RFC 9204），全自研。
//!
//! 与 HPACK 的三点根本差异，都是容易写错的地方：
//!
//! 1. **静态表从 0 开始编号**（HPACK 从 1 开始），共 99 条，见 §3.1 与附录 A。
//! 2. **编码器与解码器状态分离**：插入只通过编码器流上的指令发生，字段段本身**不改表**；
//!    所以表示形式引用的是"段开始时"的表状态，靠段头的 Required Insert Count 与 Base 定位。
//! 3. **同一张表有两套相对索引语境**（§3.2.5）：编码器指令里 rel 0 = 最新插入项；
//!    字段段表示里 rel 0 = `Base - 1`。混用会让解出来的头部悄悄错位，且不报错。
//!
//! ## 本里程碑的取向
//!
//! - **解码器做全**：静态表 + 动态表 + 五种表示 + 编码器/解码器流指令，因为对端一定会用动态表，
//!   拒绝就是不通。
//! - **编码器刻意保守**：只用静态表（精确匹配→索引、名字匹配→名字引用、否则字面量），
//!   Required Insert Count 恒为 0、不写动态表、不发编码器流指令 —— 规范 §4.2 明确允许
//!   （"An endpoint MAY avoid creating an encoder stream if it will not be used"）。
//!   这样先打通语义，动态表编码留到拥塞控制那轮一起调，不做半吊子的插入策略。
//! - **Huffman 位按 RFC 7541 附录 B 解**（QPACK §4.1.2 原样复用）：非法位流（含 EOS、
//!   填充不合规）一律 `QPACK_DECOMPRESSION_FAILED`，绝不猜解。编码侧只在 Huffman
//!   确实更短时才置 `H=1`。

use std::collections::VecDeque;
use std::fmt;

/// 静态表条目（名字与值都是 ASCII 字面量，见附录 A）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StaticEntry {
    pub name: &'static str,
    pub value: &'static str,
}

/// 静态表条目的构造函数（`const fn` 才能在 `const` 数组里逐条写下来）。
const fn se(name: &'static str, value: &'static str) -> StaticEntry {
    StaticEntry { name, value }
}

/// QPACK 静态表：99 条，**下标即索引**（0 起）。逐条抄自 RFC 9204 附录 A Table 4。
///
/// 顺序不能动：编码器按"最常见优先"排布，换位就是改变线上编码。
pub const STATIC_TABLE: &[StaticEntry] = &[
    se(":authority", ""),                                    // 0
    se(":path", "/"),                                        // 1
    se("age", "0"),                                          // 2
    se("content-disposition", ""),                           // 3
    se("content-length", "0"),                               // 4
    se("cookie", ""),                                        // 5
    se("date", ""),                                          // 6
    se("etag", ""),                                          // 7
    se("if-modified-since", ""),                             // 8
    se("if-none-match", ""),                                 // 9
    se("last-modified", ""),                                 // 10
    se("link", ""),                                          // 11
    se("location", ""),                                      // 12
    se("referer", ""),                                       // 13
    se("set-cookie", ""),                                    // 14
    se(":method", "CONNECT"),                                // 15
    se(":method", "DELETE"),                                 // 16
    se(":method", "GET"),                                    // 17
    se(":method", "HEAD"),                                   // 18
    se(":method", "OPTIONS"),                                // 19
    se(":method", "POST"),                                   // 20
    se(":method", "PUT"),                                    // 21
    se(":scheme", "http"),                                   // 22
    se(":scheme", "https"),                                  // 23
    se(":status", "103"),                                    // 24
    se(":status", "200"),                                    // 25
    se(":status", "304"),                                    // 26
    se(":status", "404"),                                    // 27
    se(":status", "503"),                                    // 28
    se("accept", "*/*"),                                     // 29
    se("accept", "application/dns-message"),                 // 30
    se("accept-encoding", "gzip, deflate, br"),              // 31
    se("accept-ranges", "bytes"),                            // 32
    se("access-control-allow-headers", "cache-control"),     // 33
    se("access-control-allow-headers", "content-type"),      // 34
    se("access-control-allow-origin", "*"),                  // 35
    se("cache-control", "max-age=0"),                        // 36
    se("cache-control", "max-age=2592000"),                  // 37
    se("cache-control", "max-age=604800"),                   // 38
    se("cache-control", "no-cache"),                         // 39
    se("cache-control", "no-store"),                         // 40
    se("cache-control", "public, max-age=31536000"),         // 41
    se("content-encoding", "br"),                            // 42
    se("content-encoding", "gzip"),                          // 43
    se("content-type", "application/dns-message"),           // 44
    se("content-type", "application/javascript"),            // 45
    se("content-type", "application/json"),                  // 46
    se("content-type", "application/x-www-form-urlencoded"), // 47
    se("content-type", "image/gif"),                         // 48
    se("content-type", "image/jpeg"),                        // 49
    se("content-type", "image/png"),                         // 50
    se("content-type", "text/css"),                          // 51
    se("content-type", "text/html; charset=utf-8"),          // 52
    se("content-type", "text/plain"),                        // 53
    se("content-type", "text/plain;charset=utf-8"),          // 54
    se("range", "bytes=0-"),                                 // 55
    se("strict-transport-security", "max-age=31536000"),     // 56
    se(
        "strict-transport-security",
        "max-age=31536000; includesubdomains",
    ), // 57
    se(
        "strict-transport-security",
        "max-age=31536000; includesubdomains; preload",
    ), // 58
    se("vary", "accept-encoding"),                           // 59
    se("vary", "origin"),                                    // 60
    se("x-content-type-options", "nosniff"),                 // 61
    se("x-xss-protection", "1; mode=block"),                 // 62
    se(":status", "100"),                                    // 63
    se(":status", "204"),                                    // 64
    se(":status", "206"),                                    // 65
    se(":status", "302"),                                    // 66
    se(":status", "400"),                                    // 67
    se(":status", "403"),                                    // 68
    se(":status", "421"),                                    // 69
    se(":status", "425"),                                    // 70
    se(":status", "500"),                                    // 71
    se("accept-language", ""),                               // 72
    se("access-control-allow-credentials", "FALSE"),         // 73
    se("access-control-allow-credentials", "TRUE"),          // 74
    se("access-control-allow-headers", "*"),                 // 75
    se("access-control-allow-methods", "get"),               // 76
    se("access-control-allow-methods", "get, post, options"), // 77
    se("access-control-allow-methods", "options"),           // 78
    se("access-control-expose-headers", "content-length"),   // 79
    se("access-control-request-headers", "content-type"),    // 80
    se("access-control-request-method", "get"),              // 81
    se("access-control-request-method", "post"),             // 82
    se("alt-svc", "clear"),                                  // 83
    se("authorization", ""),                                 // 84
    se(
        "content-security-policy",
        "script-src 'none'; object-src 'none'; base-uri 'none'",
    ), // 85
    se("early-data", "1"),                                   // 86
    se("expect-ct", ""),                                     // 87
    se("forwarded", ""),                                     // 88
    se("if-range", ""),                                      // 89
    se("origin", ""),                                        // 90
    se("purpose", "prefetch"),                               // 91
    se("server", ""),                                        // 92
    se("timing-allow-origin", "*"),                          // 93
    se("upgrade-insecure-requests", "1"),                    // 94
    se("user-agent", ""),                                    // 95
    se("x-forwarded-for", ""),                               // 96
    se("x-frame-options", "deny"),                           // 97
    se("x-frame-options", "sameorigin"),                     // 98
];

/// 前缀整数的最大位数（RFC 9204 §4.1.1：必须能解到 62 位）。
const MAX_PREFIX_BITS: u32 = 62;

/// 一个解出来的头部字段。`never_indexed` 来自表示形式的 `N` 位，转发时必须保留
/// 字面量形式（§4.5.4），否则中继会把敏感值沉淀进动态表。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Field {
    pub name: Vec<u8>,
    pub value: Vec<u8>,
    pub never_indexed: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum QpackError {
    /// 输入不够，需要更多字节。与"线上非法"必须区分：前者是还没读完。
    Truncated { what: &'static str },
    /// `H=1` 但位流不是合法的 Huffman 编码（含 EOS / 填充不合规）。
    HuffmanInvalid(crate::huffman::HuffmanError),
    /// 前缀整数的续字节过长（超过 8 字节 / 62 位）。
    IntegerTooLong,
    /// 静态表索引越界（§3.1）。
    StaticIndexOutOfRange(u64),
    /// 动态表索引指向已被逐出或尚未插入的条目。
    DynamicIndexOutOfRange(u64),
    /// 段头声明的 Required Insert Count 无法由合法编码器产生（§4.5.1.1）。
    BadRequiredInsertCount(&'static str),
    /// `S=1` 但 `Required Insert Count <= Delta Base`，Base 会是负数（§4.5.1.2）。
    NegativeBase,
    /// 编码器把容量设成超过本地允许的上限（§4.3.1）。
    CapacityTooLarge { capacity: usize, max: usize },
    /// 待插入条目比整张表还大（§3.2.2）。
    EntryTooLarge { entry: usize, capacity: usize },
    /// 动态表还没建起来就被引用（容量为 0 却声明了非零 Required Insert Count）。
    DynamicTableDisabled,
    /// 解码器流上的指令不合法（如 Increment 为 0 或超过已发送量）。
    BadDecoderInstruction(&'static str),
    /// RFC 9204 §4.5.1 的解码字段列表大小超过限制；必须在构造字段前失败。
    FieldSectionTooLarge { size: usize, max: usize },
}

impl QpackError {
    /// 对应的 QUIC 连接错误码名（RFC 9204 §6 / RFC 9114 §8.1）。
    ///
    /// 接线时由上层把它转成 `ConnectionClose` 的应用协议错误码：
    /// `QPACK_DECOMPRESSION_FAILED=0x0200`、`QPACK_ENCODER_STREAM_ERROR=0x0201`、
    /// `QPACK_DECODER_STREAM_ERROR=0x0202`。
    pub fn code(&self) -> &'static str {
        match self {
            QpackError::HuffmanInvalid(_)
            | QpackError::IntegerTooLong
            | QpackError::StaticIndexOutOfRange(_)
            | QpackError::DynamicIndexOutOfRange(_)
            | QpackError::BadRequiredInsertCount(_)
            | QpackError::NegativeBase
            | QpackError::DynamicTableDisabled => "QPACK_DECOMPRESSION_FAILED",
            QpackError::CapacityTooLarge { .. } | QpackError::EntryTooLarge { .. } => {
                "QPACK_ENCODER_STREAM_ERROR"
            }
            QpackError::BadDecoderInstruction(_) => "QPACK_DECODER_STREAM_ERROR",
            QpackError::Truncated { .. } | QpackError::FieldSectionTooLarge { .. } => {
                "QPACK_DECOMPRESSION_FAILED"
            }
        }
    }
}

impl fmt::Display for QpackError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            QpackError::Truncated { what } => write!(f, "{what} 数据不完整"),
            QpackError::HuffmanInvalid(e) => write!(f, "Huffman 位流非法: {e}"),
            QpackError::IntegerTooLong => write!(f, "前缀整数的续字节超过 62 位"),
            QpackError::StaticIndexOutOfRange(i) => {
                write!(f, "静态表索引 {i} 越界（表长 {}）", STATIC_TABLE.len())
            }
            QpackError::DynamicIndexOutOfRange(i) => write!(f, "动态表索引 {i} 不在表内"),
            QpackError::BadRequiredInsertCount(w) => write!(f, "Required Insert Count 非法: {w}"),
            QpackError::NegativeBase => {
                write!(f, "S=1 时 Required Insert Count 必须大于 Delta Base")
            }
            QpackError::CapacityTooLarge { capacity, max } => {
                write!(f, "动态表容量 {capacity} 超过允许上限 {max}")
            }
            QpackError::EntryTooLarge { entry, capacity } => {
                write!(f, "条目 {entry} 字节大于表容量 {capacity}")
            }
            QpackError::DynamicTableDisabled => write!(f, "最大容量为 0 时不得引用动态表"),
            QpackError::BadDecoderInstruction(w) => write!(f, "解码器流指令非法: {w}"),
            QpackError::FieldSectionTooLarge { size, max } => {
                write!(f, "字段列表 {size} 字节超过限制 {max}")
            }
        }
    }
}

impl std::error::Error for QpackError {}

type Result<T> = std::result::Result<T, QpackError>;

// ---------------------------------------------------------------- 原语

/// 读前缀整数（RFC 7541 §5.1，QPACK 原样复用）。`prefix_bits` 是首字节里可用于数值的低位数。
///
/// 返回（值, 占用字节数）。**超过 8 字节直接报错**：那意味着对方在让我们左移溢出。
pub fn read_int(buf: &[u8], at: usize, prefix_bits: u32) -> Result<(u64, usize)> {
    if prefix_bits == 0 || prefix_bits > MAX_PREFIX_BITS {
        return Err(QpackError::IntegerTooLong);
    }
    let first = *buf.get(at).ok_or(QpackError::Truncated {
        what: "前缀整数"
    })?;
    let mask = (1u16 << prefix_bits) - 1;
    let mut value = (first & mask as u8) as u64;
    let mut used = 1usize;
    if value < mask as u64 {
        return Ok((value, used));
    }
    let mut shift = 0u32;
    loop {
        if shift >= 56 {
            // 8 字节已用完还要求续字节 = 数值超出 62 位
            return Err(QpackError::IntegerTooLong);
        }
        let b = *buf.get(at + used).ok_or(QpackError::Truncated {
            what: "前缀整数续字节",
        })?;
        used += 1;
        value += ((b & 0x7f) as u64) << shift;
        shift += 7;
        if b & 0x80 == 0 {
            break;
        }
    }
    Ok((value, used))
}

/// 写前缀整数。`first_high` 是该字节已被占用的**高位**模板（如 indexed 的 `0b1100_0000`）。
pub fn write_int(out: &mut Vec<u8>, first_high: u8, prefix_bits: u32, value: u64) {
    let mask = (1u16 << prefix_bits) - 1;
    if value < mask as u64 {
        out.push(first_high | value as u8);
        return;
    }
    out.push(first_high | mask as u8);
    let mut rest = value - mask as u64;
    while rest >= 128 {
        out.push((rest as u8) | 0x80);
        rest >>= 7;
    }
    out.push(rest as u8);
}

/// 读字符串字面量。`h_mask` 是 H 位在首字节里的位置掩码，`prefix_bits` 是长度的前缀位数。
///
/// QPACK 允许字符串从字节中间开始（§4.1.2），所以 H 的掩码要按调用点的位布局给。
/// `H=1` 时按 RFC 7541 附录 B 的码表解 Huffman；位流非法按
/// `QPACK_DECOMPRESSION_FAILED` 处理，绝不"尽力而为"解出一个看起来合理的头部。
fn read_str(buf: &[u8], at: usize, h_mask: u8, prefix_bits: u32) -> Result<(Vec<u8>, usize)> {
    let first = *buf.get(at).ok_or(QpackError::Truncated {
        what: "字符串首字节",
    })?;
    let huffman = first & h_mask != 0;
    let (len, used) = read_int(buf, at, prefix_bits)?;
    let start = at + used;
    let end = start
        + usize::try_from(len).map_err(|_| QpackError::Truncated {
            what: "字符串长度"
        })?;
    let raw = buf
        .get(start..end)
        .ok_or(QpackError::Truncated {
            what: "字符串内容"
        })?
        .to_vec();
    // 消耗 = 整数占的字节 + 内容长度。写成 `used + end - at` 会把整数段重复计一次，
    // 之后每个读位置都往右偏一格，解出来的头部会安静地错位。
    let data = if huffman {
        crate::huffman::decode(&raw).map_err(QpackError::HuffmanInvalid)?
    } else {
        raw
    };
    Ok((data, end - at))
}

/// 写字符串字面量。`h_mask` 是 H 位的位置；Huffman 只在**确实更短**时才用
/// （§4.1.2 允许任意选择），否则保持原始字节，避免为省一两个字节付出解压成本。
fn write_str(out: &mut Vec<u8>, first_high: u8, h_mask: u8, prefix_bits: u32, s: &[u8]) {
    let packed = crate::huffman::encoded_len(s);
    if packed < s.len() {
        write_int(out, first_high | h_mask, prefix_bits, packed as u64);
        out.extend_from_slice(&crate::huffman::encode(s));
    } else {
        write_int(out, first_high, prefix_bits, s.len() as u64);
        out.extend_from_slice(s);
    }
}

// ---------------------------------------------------------------- 动态表

/// 动态表条目的对外视图。内部 `DynEntry` 不泄漏出去，否则 `DynamicTable` 的
/// 每个查询方法都会因为返回私有类型而告警（本仓库要求零告警）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DynamicEntry {
    pub name: Vec<u8>,
    pub value: Vec<u8>,
}

#[derive(Debug)]
struct DynEntry {
    name: Vec<u8>,
    value: Vec<u8>,
    /// 该条目被多少个"尚未确认的字段段"引用（§2.1.1：非 0 即不可逐出）。
    refs: usize,
}

impl DynEntry {
    fn view(&self) -> DynamicEntry {
        DynamicEntry {
            name: self.name.clone(),
            value: self.value.clone(),
        }
    }
}

/// 动态表（§3.2）。绝对索引只增不减，`dropped` 记录最早还在表里那条的绝对索引。
#[derive(Debug, Default)]
pub struct DynamicTable {
    entries: VecDeque<DynEntry>,
    /// 累计插入数（= 下一个条目的绝对索引）
    inserted: u64,
    /// 累计逐出数
    dropped: u64,
    size: usize,
    capacity: usize,
}

/// 条目开销固定 32 字节（§3.2.1，按未 Huffman 化的长度计）。
const ENTRY_OVERHEAD: usize = 32;

pub fn entry_size(name: &[u8], value: &[u8]) -> usize {
    name.len() + value.len() + ENTRY_OVERHEAD
}

impl DynamicTable {
    pub fn new() -> DynamicTable {
        DynamicTable::default()
    }

    pub fn size(&self) -> usize {
        self.size
    }
    pub fn capacity(&self) -> usize {
        self.capacity
    }
    pub fn len(&self) -> usize {
        self.entries.len()
    }
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
    /// 累计插入数。编码 Required Insert Count 与做 Known Received Count 记账都要它。
    pub fn inserted(&self) -> u64 {
        self.inserted
    }

    /// 设置容量；超出上限由调用方先判（§3.2.3）。缩容时从尾部逐出（§3.2.2）。
    pub fn set_capacity(&mut self, capacity: usize) {
        self.capacity = capacity;
        self.evict_while_over_capacity();
    }

    fn evict_while_over_capacity(&mut self) {
        while self.size > self.capacity {
            match self.entries.back() {
                // 不可逐出的条目卡在尾部时：宁可让表暂时超容，也不能把还被引用的条目扔掉
                // （真正超限由编码器负责；这里保持"绝不破坏引用完整性"）
                Some(e) if e.refs > 0 => break,
                Some(_) => {
                    let e = self.entries.pop_back().expect("上面已确认非空");
                    self.size -= entry_size(&e.name, &e.value);
                    self.dropped += 1;
                }
                None => break,
            }
        }
    }

    /// 插入（§3.2.2）：先按新条目大小逐出，再插到头部。
    pub fn insert(&mut self, name: Vec<u8>, value: Vec<u8>) -> Result<()> {
        let sz = entry_size(&name, &value);
        if sz > self.capacity {
            return Err(QpackError::EntryTooLarge {
                entry: sz,
                capacity: self.capacity,
            });
        }
        while self.size + sz > self.capacity {
            match self.entries.back() {
                Some(e) if e.refs > 0 => break,
                Some(_) => {
                    let e = self.entries.pop_back().expect("上面已确认非空");
                    self.size -= entry_size(&e.name, &e.value);
                    self.dropped += 1;
                }
                None => break,
            }
        }
        self.entries.push_front(DynEntry {
            name,
            value,
            refs: 0,
        });
        self.size += sz;
        self.inserted += 1;
        Ok(())
    }

    /// 绝对索引 → 条目；越界或已被逐出报错。
    pub fn get_abs(&self, index: u64) -> Result<DynamicEntry> {
        if index < self.dropped || index >= self.inserted {
            return Err(QpackError::DynamicIndexOutOfRange(index));
        }
        let pos = (self.inserted - 1 - index) as usize;
        self.entries
            .get(pos)
            .map(DynEntry::view)
            .ok_or(QpackError::DynamicIndexOutOfRange(index))
    }

    /// 编码器指令语境：rel 0 = 最新插入（§3.2.5 Figure 2）。
    pub fn get_encoder_relative(&self, rel: u64) -> Result<DynamicEntry> {
        if rel >= self.entries.len() as u64 {
            return Err(QpackError::DynamicIndexOutOfRange(rel));
        }
        self.entries
            .get(rel as usize)
            .map(DynEntry::view)
            .ok_or(QpackError::DynamicIndexOutOfRange(rel))
    }

    /// 字段段语境：rel 0 = `Base - 1`（§3.2.5 Figure 3）。
    pub fn get_field_relative(&self, rel: u64, base: u64) -> Result<DynamicEntry> {
        if base == 0 || rel >= base {
            return Err(QpackError::DynamicIndexOutOfRange(rel));
        }
        self.get_abs(base - 1 - rel)
    }

    /// post-Base 语境：0 = 绝对索引 `Base`（§3.2.6）。
    pub fn get_post_base(&self, idx: u64, base: u64) -> Result<DynamicEntry> {
        self.get_abs(base + idx)
    }

    pub fn mark_referenced(&mut self, abs: u64) {
        if let Some(i) = abs.checked_sub(self.dropped)
            && let Some(e) = self.entries.get_mut(i as usize)
        {
            e.refs += 1;
        }
    }

    /// 某个流上的字段段被确认后，释放它占用的引用（§2.1.4）。
    pub fn release(&mut self, abs: u64) {
        if let Some(i) = abs.checked_sub(self.dropped)
            && let Some(e) = self.entries.get_mut(i as usize)
        {
            e.refs = e.refs.saturating_sub(1);
        }
    }

    /// 复制一条已有条目（§4.3.4 Duplicate）。先取出内容再插入，避免借用的旧条目已被逐出。
    pub fn duplicate(&mut self, rel: u64) -> Result<()> {
        let (name, value) = {
            let e = self.get_encoder_relative(rel)?;
            (e.name.clone(), e.value.clone())
        };
        self.insert(name, value)
    }
}

/// 一次编码的产出：字段段 + 需要另外发出的段头（Required Insert Count 与 Base）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncodedSection {
    pub bytes: Vec<u8>,
    /// 本段引用的动态表条目绝对索引，解码方确认后据此释放
    pub referenced: Vec<u64>,
}

/// QPACK 编解码器。`max_table_capacity` 是**本端作为解码器**允许的动态表上限
/// （HTTP/3 里由 `SETTINGS_QPACK_MAX_TABLE_CAPACITY` 通告，§3.2.3）。
#[derive(Debug, Default)]
pub struct Qpack {
    table: DynamicTable,
    max_table_capacity: usize,
    /// 每个流上"已解出但还没被确认"的段引用了哪些绝对索引。
    /// 收到 Section Ack 才释放（§2.1.4）；不释放的话这些条目永远不可逐出，
    /// 动态表会在长连接上被卡死在一个位置——这是能被打穿的真实资源点。
    pending: std::collections::HashMap<u64, Vec<u64>>,
}

impl Qpack {
    pub fn new(max_table_capacity: usize) -> Qpack {
        Qpack {
            table: DynamicTable::new(),
            max_table_capacity,
            pending: std::collections::HashMap::new(),
        }
    }

    pub fn table(&self) -> &DynamicTable {
        &self.table
    }
    pub fn max_table_capacity(&self) -> usize {
        self.max_table_capacity
    }

    /// `MaxEntries = floor(MaxTableCapacity / 32)`（§4.5.1.1）。
    fn max_entries(&self) -> u64 {
        (self.max_table_capacity / ENTRY_OVERHEAD) as u64
    }

    // ------------------------------------------------------------ 解码器流（本端发出的指令）

    /// 解析编码器流上的指令序列（§4.3）。
    ///
    /// 位模式必须**从窄到宽**逐级判：`000`(Duplicate) 与 `001`(Set Capacity) 在只看高两位时
    /// 都是 `00`，先判 `0xC0` 就会把设置容量当成复制（与 HPACK 表示形式同一类坑）。
    pub fn apply_encoder_stream(&mut self, bytes: &[u8]) -> Result<usize> {
        let mut at = 0usize;
        while at < bytes.len() {
            let first = bytes[at];
            if first & 0x80 != 0 {
                // '1xx' → Insert with Name Reference
                let static_ref = first & 0x40 != 0;
                let (idx, used) = read_int(bytes, at, 6)?;
                at += used;
                // 编码器指令语境的 rel 0 = 最新插入（§3.2.5 Figure 2）：
                // 以 `inserted` 为 Base 走字段段语境，恰好得到同一结果
                let base = self.table.inserted;
                let name = self.name_by_ref(static_ref, idx, base)?;
                let (value, used) = read_str(bytes, at, 0x80, 7)?;
                at += used;
                self.table.insert(name, value)?;
            } else if first & 0xC0 == 0b0100_0000 {
                // '01x' → Insert with Literal Name，名字是 6 位前缀串（H 占第 6 位）
                let (name, used) = read_str(bytes, at, 0x20, 5)?;
                at += used;
                let (value, used) = read_str(bytes, at, 0x80, 7)?;
                at += used;
                self.table.insert(name, value)?;
            } else if first & 0xE0 == 0b0010_0000 {
                // '001' → Set Dynamic Table Capacity，5 位前缀
                let (cap, used) = read_int(bytes, at, 5)?;
                let cap = usize::try_from(cap).map_err(|_| QpackError::CapacityTooLarge {
                    capacity: usize::MAX,
                    max: self.max_table_capacity,
                })?;
                if cap > self.max_table_capacity {
                    return Err(QpackError::CapacityTooLarge {
                        capacity: cap,
                        max: self.max_table_capacity,
                    });
                }
                self.table.set_capacity(cap);
                at += used;
            } else {
                // '000' → Duplicate。四种模式（`1`、`01`、`001`、`000`）已覆盖首字节全部取值，
                // 所以这里不再留"未知指令"分支：那条分支永远不会走到，留着就是假错误。
                let (rel, used) = read_int(bytes, at, 5)?;
                at += used;
                self.table.duplicate(rel)?;
            }
        }
        Ok(at)
    }

    /// 静态/动态名引用取名字。动态侧走**字段段语境**（rel 相对 Base）。
    fn name_by_ref(&self, static_ref: bool, idx: u64, base: u64) -> Result<Vec<u8>> {
        if static_ref {
            let e = STATIC_TABLE
                .get(idx as usize)
                .ok_or(QpackError::StaticIndexOutOfRange(idx))?;
            return Ok(e.name.as_bytes().to_vec());
        }
        Ok(self.table.get_field_relative(idx, base)?.name)
    }

    // ------------------------------------------------------------ 字段段

    /// 解一个编码字段段（§4.5.1 段头 + §4.5.2~4.5.6 表示形式）。
    ///
    /// `stream_id` 只用于记账：Required Insert Count 非 0 的段必须回一条 Section Ack，
    /// 否则动态表里的条目永远不可逐出。
    pub fn decode_section(&mut self, stream_id: u64, bytes: &[u8]) -> Result<DecodedSection> {
        self.decode_section_capped(stream_id, bytes, usize::MAX)
    }

    /// 带字段列表上限的解码；每解析出一条就计入 `name + value + 32`。
    /// 上限必须在 push 前检查，索引字段的一字节表示可能展开成很大的重复字段列表。
    pub fn decode_section_capped(
        &mut self,
        stream_id: u64,
        bytes: &[u8],
        max_field_section_size: usize,
    ) -> Result<DecodedSection> {
        let (enc_insert_count, used) = read_int(bytes, 0, 8)?;
        let mut at = used;
        let ric = self.decode_required_insert_count(enc_insert_count)?;
        let base = self.decode_base(bytes, &mut at, ric)?;

        let mut fields = Vec::new();
        let mut referenced: Vec<u64> = Vec::new();
        let mut decoded_size = 0usize;
        fn charge(total: &mut usize, name: usize, value: usize, max: usize) -> Result<()> {
            let size = total
                .saturating_add(name)
                .saturating_add(value)
                .saturating_add(32);
            if size > max {
                return Err(QpackError::FieldSectionTooLarge { size, max });
            }
            *total = size;
            Ok(())
        }

        while at < bytes.len() {
            let first = bytes[at];
            let hi = first >> 4;
            if first & 0x80 != 0 {
                // '1RT'：Indexed Field Line
                let static_ref = first & 0x40 != 0;
                let (idx, used) = read_int(bytes, at, 6)?;
                at += used;
                if static_ref {
                    let e = STATIC_TABLE
                        .get(idx as usize)
                        .ok_or(QpackError::StaticIndexOutOfRange(idx))?;
                    charge(
                        &mut decoded_size,
                        e.name.len(),
                        e.value.len(),
                        max_field_section_size,
                    )?;
                    fields.push(Field {
                        name: e.name.as_bytes().to_vec(),
                        value: e.value.as_bytes().to_vec(),
                        never_indexed: false,
                    });
                } else {
                    let abs = self.abs_of_field_relative(idx, base)?;
                    let e = self.table.get_abs(abs)?;
                    charge(
                        &mut decoded_size,
                        e.name.len(),
                        e.value.len(),
                        max_field_section_size,
                    )?;
                    fields.push(Field {
                        name: e.name,
                        value: e.value,
                        never_indexed: false,
                    });
                    referenced.push(abs);
                }
            } else if hi == 0b0001 {
                // '0001'：Indexed Field Line With Post-Base Index
                let (idx, used) = read_int(bytes, at, 4)?;
                at += used;
                let abs = base + idx;
                let e = self.table.get_post_base(idx, base)?;
                charge(
                    &mut decoded_size,
                    e.name.len(),
                    e.value.len(),
                    max_field_section_size,
                )?;
                fields.push(Field {
                    name: e.name,
                    value: e.value,
                    never_indexed: false,
                });
                referenced.push(abs);
            } else if hi & 0b1100 == 0b0100 {
                // '01NT'：Literal Field Line With Name Reference
                let never = first & 0x20 != 0;
                let static_ref = first & 0x10 != 0;
                let (idx, used) = read_int(bytes, at, 4)?;
                at += used;
                let abs = if static_ref {
                    None
                } else {
                    Some(self.abs_of_field_relative(idx, base)?)
                };
                let name = self.name_by_ref(static_ref, idx, base)?;
                let (value, used) = read_str(bytes, at, 0x80, 7)?;
                at += used;
                if let Some(a) = abs {
                    referenced.push(a);
                }
                charge(
                    &mut decoded_size,
                    name.len(),
                    value.len(),
                    max_field_section_size,
                )?;
                fields.push(Field {
                    name,
                    value,
                    never_indexed: never,
                });
            } else if hi == 0b0000 {
                // '0000N'：Literal Field Line with Post-Base Name Reference
                let never = first & 0x08 != 0;
                let (idx, used) = read_int(bytes, at, 3)?;
                at += used;
                let abs = base + idx;
                let name = self.table.get_post_base(idx, base)?.name;
                let (value, used) = read_str(bytes, at, 0x80, 7)?;
                at += used;
                referenced.push(abs);
                charge(
                    &mut decoded_size,
                    name.len(),
                    value.len(),
                    max_field_section_size,
                )?;
                fields.push(Field {
                    name,
                    value,
                    never_indexed: never,
                });
            } else {
                // '001NH'：Literal Field Line with Literal Name
                // 五种模式的位前缀（`1`、`0001`、`01NT`、`0000N`、`001NH`）已穷尽首字节，
                // 因此这里不再留"未知位模式"分支——写一条走不到的错误分支，等于声称协议里有它。
                // H 在第 3 位（0x08）、名字长度是 3 位前缀：位序抄错就会把 H 当成长度的一部分
                let never = first & 0x10 != 0;
                let (name, used) = read_str(bytes, at, 0x08, 3)?;
                at += used;
                let (value, used) = read_str(bytes, at, 0x80, 7)?;
                at += used;
                charge(
                    &mut decoded_size,
                    name.len(),
                    value.len(),
                    max_field_section_size,
                )?;
                fields.push(Field {
                    name,
                    value,
                    never_indexed: never,
                });
            }
        }

        for abs in &referenced {
            self.table.mark_referenced(*abs);
        }
        if ric != 0 {
            // §4.4.1：声明了非零 Required Insert Count 的段必须被确认，否则条目永远不可逐出
            self.pending.insert(stream_id, referenced.clone());
        }
        let ack = if ric != 0 {
            Some(section_ack(stream_id))
        } else {
            None
        };
        Ok(DecodedSection {
            fields,
            referenced,
            ack,
            required_insert_count: ric,
            base,
        })
    }

    fn abs_of_field_relative(&self, rel: u64, base: u64) -> Result<u64> {
        if base == 0 || rel >= base {
            return Err(QpackError::DynamicIndexOutOfRange(rel));
        }
        Ok(base - 1 - rel)
    }

    /// §4.5.1.1 的解码式，逐行照抄规范分支。
    fn decode_required_insert_count(&self, enc: u64) -> Result<u64> {
        if enc == 0 {
            return Ok(0);
        }
        if self.max_table_capacity == 0 {
            return Err(QpackError::DynamicTableDisabled);
        }
        let max_entries = self.max_entries();
        let full_range = 2 * max_entries;
        if enc > full_range {
            return Err(QpackError::BadRequiredInsertCount(
                "EncodedInsertCount 超过 2*MaxEntries",
            ));
        }
        let total_inserts = self.table.inserted();
        let max_value = total_inserts + max_entries;
        let max_wrapped = (max_value / full_range) * full_range;
        let mut ric = max_wrapped + enc - 1;
        if ric > max_value {
            if ric <= full_range {
                return Err(QpackError::BadRequiredInsertCount("回绕次数无法还原"));
            }
            ric -= full_range;
        }
        if ric == 0 {
            return Err(QpackError::BadRequiredInsertCount("0 必须编码为 0"));
        }
        Ok(ric)
    }

    /// 段头第二字节：`S` + 7 位前缀 Delta Base（§4.5.1.2）。
    fn decode_base(&self, bytes: &[u8], at: &mut usize, ric: u64) -> Result<u64> {
        let first = *bytes.get(*at).ok_or(QpackError::Truncated {
            what: "段头 Base"
        })?;
        let signed = first & 0x80 != 0;
        let (delta, used) = read_int(bytes, *at, 7)?;
        *at += used;
        if signed {
            if ric <= delta {
                return Err(QpackError::NegativeBase);
            }
            Ok(ric - delta - 1)
        } else {
            Ok(ric + delta)
        }
    }

    // ------------------------------------------------------------ 编码器

    /// 编码一个字段段。策略：只用静态表，因此 Required Insert Count 与 Base 恒为 0。
    ///
    /// 为什么不动态插表：插表要维护跨流的确认时序与阻塞上限，接在拥塞控制那一轮一起做才有意义；
    /// 半套插入策略会让"能不能逐出"变成隐性耦合，比慢一点的编码更危险。
    pub fn encode_section(fields: &[Field]) -> EncodedSection {
        let mut out = vec![0x00, 0x00]; // Required Insert Count = 0, S=0 Delta Base = 0
        for f in fields {
            match static_exact(&f.name, &f.value) {
                Some(idx) => {
                    // Indexed Field Line，T=1
                    write_int(&mut out, 0b1100_0000, 6, idx as u64);
                }
                None => match static_name(&f.name) {
                    Some(idx) => {
                        // Literal with Name Reference：'01' N T + 4 位索引
                        let hi = 0b0100_0000 | if f.never_indexed { 0x20 } else { 0 } | 0x10;
                        write_int(&mut out, hi, 4, idx as u64);
                        write_str(&mut out, 0x00, 0x80, 7, &f.value);
                    }
                    None => {
                        // Literal with Literal Name：'001' N H NameLen(3+)
                        // N 在第 4 位（0x10），H 在第 3 位（0x08，仅当 Huffman 更短时才置位），长度占 3 位
                        let hi = 0b0010_0000 | if f.never_indexed { 0x10 } else { 0 };
                        write_str(&mut out, hi, 0x08, 3, &f.name);
                        write_str(&mut out, 0x00, 0x80, 7, &f.value);
                    }
                },
            }
        }
        EncodedSection {
            bytes: out,
            referenced: Vec::new(),
        }
    }

    /// 生成 Section Acknowledgment（§4.4.1）。
    pub fn section_ack(&self, stream_id: u64) -> Vec<u8> {
        section_ack(stream_id)
    }

    /// 生成 Insert Count Increment（§4.4.3）。0 是非法值，调用方给出增量而不是目标值。
    pub fn insert_count_increment(&self, increment: u64) -> Option<Vec<u8>> {
        if increment == 0 {
            return None;
        }
        let mut out = Vec::new();
        write_int(&mut out, 0b0000_0000, 6, increment);
        Some(out)
    }

    /// 生成 Stream Cancellation（§4.4.2）。
    pub fn stream_cancellation(&self, stream_id: u64) -> Vec<u8> {
        let mut out = Vec::new();
        write_int(&mut out, 0b0100_0000, 6, stream_id);
        out
    }

    /// 解析对端（作为解码器）发来的解码器流指令（§4.4）。
    ///
    /// 返回 `(确认的流数, 累计 Known Received Count 增量)`。Increment 为 0 或超过已发送量
    /// 属于协议错误（§4.4.3），不能只忽略——那会让动态表的记账悄悄跑偏。
    pub fn apply_decoder_stream(
        &mut self,
        bytes: &[u8],
        sent_inserts: u64,
    ) -> Result<(usize, u64)> {
        let mut at = 0usize;
        let mut acks = 0usize;
        let mut known = 0u64;
        while at < bytes.len() {
            let first = bytes[at];
            if first & 0x80 != 0 {
                // '1' → Section Acknowledgment，7 位前缀流号
                let (sid, used) = read_int(bytes, at, 7)?;
                at += used;
                if let Some(refs) = self.pending.remove(&sid) {
                    for abs in refs {
                        self.table.release(abs);
                    }
                }
                acks += 1;
            } else if first & 0xC0 == 0b0100_0000 {
                // '01' → Stream Cancellation，6 位前缀流号
                let (sid, used) = read_int(bytes, at, 6)?;
                at += used;
                if let Some(refs) = self.pending.remove(&sid) {
                    for abs in refs {
                        self.table.release(abs);
                    }
                }
            } else if first & 0xC0 == 0b0000_0000 {
                // '00' → Insert Count Increment，6 位前缀增量
                let (inc, used) = read_int(bytes, at, 6)?;
                at += used;
                if inc == 0 {
                    return Err(QpackError::BadDecoderInstruction("Increment 为 0"));
                }
                known += inc;
                if known > sent_inserts {
                    return Err(QpackError::BadDecoderInstruction(
                        "Increment 超过已发送的插入数",
                    ));
                }
            } else {
                return Err(QpackError::BadDecoderInstruction("未知指令"));
            }
        }
        Ok((acks, known))
    }

    /// 还在等待确认的段数（诊断用）。
    pub fn pending_sections(&self) -> usize {
        self.pending.len()
    }
}

/// 一次解码的产出。
#[derive(Clone, Debug)]
pub struct DecodedSection {
    pub fields: Vec<Field>,
    /// 本段引用的动态表条目（供上层在收到确认后释放）
    pub referenced: Vec<u64>,
    /// 需要回给对端的 Section Ack（Required Insert Count 为 0 时不需要）
    pub ack: Option<Vec<u8>>,
    pub required_insert_count: u64,
    pub base: u64,
}

fn section_ack(stream_id: u64) -> Vec<u8> {
    let mut out = Vec::new();
    write_int(&mut out, 0b1000_0000, 7, stream_id);
    out
}

/// 全等匹配（名字与值）→ 静态表索引。
fn static_exact(name: &[u8], value: &[u8]) -> Option<usize> {
    STATIC_TABLE
        .iter()
        .position(|e| e.name.as_bytes() == name && e.value.as_bytes() == value)
}

/// 只匹配名字 → 该名字第一次出现的静态表索引（表内同名多条时取最小索引，编码最短）。
fn static_name(name: &[u8]) -> Option<usize> {
    STATIC_TABLE.iter().position(|e| e.name.as_bytes() == name)
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod audit_tests {
    use super::*;

    #[test]
    fn indexed_field_amplification_is_stopped_inside_decode_loop() {
        let mut block = vec![0x00, 0x00]; // RIC=0, Base=0
        block.extend(std::iter::repeat_n(0xd1, 4096)); // 静态表 17：:method: GET
        let one = 7 + 3 + 32;
        let mut qpack = Qpack::new(4096);
        assert_eq!(
            qpack
                .decode_section_capped(0, &[0x00, 0x00, 0xd1], one)
                .unwrap()
                .fields
                .len(),
            1
        );

        let err = qpack.decode_section_capped(0, &block, one).unwrap_err();
        assert_eq!(
            err,
            QpackError::FieldSectionTooLarge {
                size: 2 * one,
                max: one
            },
            "第二条字段超过上限就必须停止"
        );
        let err = qpack.decode_section_capped(0, &block, 1000).unwrap_err();
        assert_eq!(
            err,
            QpackError::FieldSectionTooLarge {
                size: 24 * one,
                max: 1000
            },
            "第 24 条一超过总上限就必须停止，不能先展开 4096 条"
        );
    }
}
