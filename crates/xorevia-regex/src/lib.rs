//! 零依赖的正则引擎：nginx 配置里实际用到的那一层 PCRE 子集。
//!
//! nginx 用 PCRE 解析 `location ~`、`server_name ~`、`rewrite` 的正则、
//! `if (...)` 条件、`map` 的正则键、`valid_referers ~` —— 这些都是
//! **同一套语法**。本仓的"零第三方 HTTP 依赖"红线不允许引入 `regex` crate，
//! 所以这里自带一个回溯式引擎，覆盖 nginx 配置里真正出现的语法。
//!
//! # 支持的语法
//!
//! | 语法 | 含义 |
//! |---|---|
//! | `abc` | 字面量（UTF-8 按字节匹配） |
//! | `.` | 任意字符（不含 `\n`） |
//! | `[abc]` `[^abc]` `[a-z]` | 字符类，含区间与取反 |
//! | `\d` `\D` `\w` `\W` `\s` `\S` | 预定义类 |
//! | `\b` `\B` | 词边界 / 非词边界 |
//! | `^` `$` | 行首 / 行尾（`$` 同时接受末尾换行前） |
//! | `\A` `\z` | 串首 / 串尾 |
//! | `*` `+` `?` `{n}` `{n,}` `{n,m}` | 量词，均可加 `?` 变懒惰 |
//! | `( )` | 捕获组（`$1`..`$9` 可取回） |
//! | `(?: )` | 非捕获组 |
//! | `a\|b` | 择一 |
//! | `\1`..`\9` | 反向引用 |
//!
//! # 刻意不支持的语法（构造期报错，绝不静默降级）
//!
//! - 前瞻/后顾 `(?=)` `(?!)` `(?<=)` `(?<!)`：回溯引擎里能实现，但 nginx 的
//!   配置层用不到，实现它们只会扩大攻击面（灾难性回溯）。
//! - 内联修饰 `(?i)` `(?m)` `(?s)`：大小写由 [`Regex::new_ci`] 在构造期决定，
//!   多行/单行语义与 nginx 的 `~` / `~*` 两档一一对应，不需要内联开关。
//! - 递归、条件组、原子组、`\p{...}` Unicode 属性。
//!
//! 遇到这些写法**在构造期返回错误**，不要让一个"看起来能跑但语义不对"的模式
//! 混进配置里（"绝不猜"纪律）。
//!
//! # 复杂度
//!
//! 回溯式引擎天然可能灾难性回溯。这里用 **失败状态记忆**
//! （`(pc, pos)` 去过就不再重试）把最坏复杂度压到 `O(指令数 × 串长)`，
//! 代价是不支持需要"同位置多次尝试"的语义（如 `(a+)+b` 的失败重试）——
//! 而那类模式本来就不该出现在配置里。两个资源护栏兜住极端情形：
//! **步数上限**（`STEP_BUDGET`）、**失败记忆条目上限**（满员后只查不插，
//! 最坏退化为纯步数有界）；量词计数另有编译期上限（PCRE 同口径的 65535），
//! 超限直接报错，绝不做无上限的逐份展开。

use std::collections::HashSet;
use std::fmt;

/// 正则编译错误。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RegexError {
    /// 未闭合的 `(`。
    UnclosedGroup,
    /// 未闭合的 `[`。
    UnclosedClass,
    /// 多余的 `)`。
    UnexpectedCloseParen,
    /// 量词没有可作用的对象（如 `*abc`）。
    NothingToRepeat,
    /// `{n,m}` 里的数字非法或下界大于上界。
    BadRepeat(String),
    /// 反向引用指向不存在的组。
    BadBackref(usize),
    /// 不支持的语法（前瞻、后顾、内联修饰等）。
    Unsupported(String),
    /// 末尾悬空的 `\`。
    TrailingBackslash,
}

impl fmt::Display for RegexError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RegexError::UnclosedGroup => write!(f, "未闭合的 `(`"),
            RegexError::UnclosedClass => write!(f, "未闭合的 `[`"),
            RegexError::UnexpectedCloseParen => write!(f, "多余的 `)`"),
            RegexError::NothingToRepeat => write!(f, "量词前面没有可重复的对象"),
            RegexError::BadRepeat(text) => write!(f, "非法的量词 `{{{text}}}`"),
            RegexError::BadBackref(n) => write!(f, "反向引用 \\{n} 指向不存在的捕获组"),
            RegexError::Unsupported(what) => write!(f, "不支持的正则语法：{what}"),
            RegexError::TrailingBackslash => write!(f, "末尾悬空的 `\\`"),
        }
    }
}

impl std::error::Error for RegexError {}

/// 一次成功匹配的捕获组：`groups[0]` 是整体匹配，`groups[1..]` 是各捕获组。
///
/// 未参与匹配的组是 `None`（例如 `(a)|(b)` 命中 b 时第一组为 `None`）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Captures {
    groups: Vec<Option<(usize, usize)>>,
    text: String,
}

impl Captures {
    /// 第 `i` 组的匹配文本；`i == 0` 是整体匹配。
    pub fn get(&self, i: usize) -> Option<&str> {
        let (start, end) = (*self.groups.get(i)?)?;
        self.text.get(start..end)
    }

    /// 第 `i` 组在原文里的字节区间。
    pub fn span(&self, i: usize) -> Option<(usize, usize)> {
        *self.groups.get(i)?
    }

    /// 捕获组总数（含第 0 组）。
    pub fn len(&self) -> usize {
        self.groups.len()
    }

    /// 是否只有整体匹配、没有子组。
    pub fn is_empty(&self) -> bool {
        self.groups.len() <= 1
    }
}

/// 编译后的字符类（区间表 + 取反标志）。
#[derive(Clone, Debug, PartialEq, Eq)]
struct CharClass {
    ranges: Vec<(u8, u8)>,
    negated: bool,
}

impl CharClass {
    fn matches(&self, byte: u8, ci: bool) -> bool {
        let hit = |b: u8| -> bool { self.ranges.iter().any(|(lo, hi)| b >= *lo && b <= *hi) };
        let mut found = hit(byte);
        if !found && ci {
            // 大小写不敏感：ASCII 范围内再试一次大小写翻转
            let flipped = if byte.is_ascii_lowercase() {
                byte.to_ascii_uppercase()
            } else if byte.is_ascii_uppercase() {
                byte.to_ascii_lowercase()
            } else {
                byte
            };
            if flipped != byte {
                found = hit(flipped);
            }
        }
        found != self.negated
    }
}

/// 编译后的指令。
#[derive(Clone, Debug, PartialEq, Eq)]
enum Inst {
    /// 单字节字面量。
    Char(u8),
    /// 任意字符（不含 `\n`）。
    Any,
    /// 字符类。
    Class(usize),
    /// 行首 / 串首。
    Start,
    /// 行尾 / 串尾（`$`：串尾或末尾换行之前）。
    End,
    /// 严格串尾（`\z`：必须是最后一个字节）。
    EndStrict,
    /// 词边界（`\b` 为 true，`\B` 为 false）。
    WordBoundary(bool),
    /// 保存当前位置到第 `n` 个捕获槽。
    Save(usize),
    /// 反向引用第 `n` 组。
    BackRef(usize),
    /// 无条件跳转。
    Jmp(usize),
    /// 分叉：先试 `a`，失败再试 `b`。
    Split(usize, usize),
    /// 成功。
    Match,
}

/// 递归下降的语法树（编译前形态）。
#[derive(Clone, Debug)]
enum Node {
    Empty,
    Char(u8),
    Any,
    Class(CharClass),
    Start,
    End,
    EndStrict,
    WordBoundary(bool),
    Group(Box<Node>, Option<usize>),
    Concat(Vec<Node>),
    Alt(Vec<Node>),
    Repeat {
        node: Box<Node>,
        min: u32,
        max: Option<u32>,
        greedy: bool,
    },
    BackRef(usize),
}

/// 编译好的正则。
#[derive(Clone, Debug)]
pub struct Regex {
    insts: Vec<Inst>,
    classes: Vec<CharClass>,
    case_insensitive: bool,
    groups: usize,
    pattern: String,
    /// 是否含反向引用。含反向引用时失败记忆不能跨起点共享（捕获槽是隐式状态）。
    has_backref: bool,
}

/// 回溯求值时的步数上限（`O(指令数 × 串长)` 之外的硬兜底）。
const STEP_BUDGET: usize = 4_000_000;

/// `{n,m}` 量词单边计数上限。
///
/// 展开是**编译期逐份复制指令**（`emit_repeat` 对 min/max 份各拷一遍重复体），
/// 计数多大指令就多少份——不封顶时，运维配置里一条 `a{1000000000}` 就能在
/// `Regex::new` 阶段把进程拖进 OOM/挂死（模式串不是客户端输入，但"启动即挂死"
/// 仍是自伤面）。PCRE 对重复计数同样封顶 65535（超出即编译报错），这里取同一口径。
const MAX_REPEAT_COUNT: u32 = 65_535;

/// 编译后指令总数上限。单层 `{n}` 有 `MAX_REPEAT_COUNT` 封顶，但嵌套
/// `(a{65535}){65535}` 会按乘积展开成数十亿条指令——配置加载期就能 OOM。
/// 这里给整棵 AST 的展开量再加一道全局预算。
const MAX_COMPILED_INSTS: usize = 200_000;

/// 解析器分组嵌套深度上限（配置期深度递归会直接栈溢出 abort）。
const MAX_PARSE_DEPTH: u32 = 256;

/// 失败状态记忆集合的条目上限。
///
/// 集合本身是把最坏复杂度压到 `O(指令数 × 串长)` 的剪枝，但代价是集合大小与
/// "走过的 (pc, pos) 数"成正比：10 万字符的输入就能让它瞬态膨胀到数十 MB。
/// 封顶之后，满员的集合**只查不插**——已证死的路径仍被剪枝，新路径放弃记忆，
/// 匹配语义不变，最坏退化为纯步数有界（兜底靠 [`STEP_BUDGET`]）。
const MAX_FAILED_ENTRIES: usize = 262_144;

impl Regex {
    /// 编译大小写敏感的表达式。
    pub fn new(pattern: &str) -> Result<Regex, RegexError> {
        Self::build(pattern, false)
    }

    /// 编译大小写不敏感的表达式（对应 nginx 的 `~*`）。
    pub fn new_ci(pattern: &str) -> Result<Regex, RegexError> {
        Self::build(pattern, true)
    }

    /// 原始模式串（用于诊断与 `Debug`）。
    pub fn pattern(&self) -> &str {
        &self.pattern
    }

    /// 捕获组个数（不含整体匹配）。
    pub fn group_count(&self) -> usize {
        self.groups
    }

    /// 是否大小写不敏感。
    pub fn is_case_insensitive(&self) -> bool {
        self.case_insensitive
    }

    fn build(pattern: &str, case_insensitive: bool) -> Result<Regex, RegexError> {
        let bytes = pattern.as_bytes();
        let mut parser = Parser {
            src: bytes,
            pos: 0,
            groups: 0,
            depth: 0,
        };
        let node = parser.parse_alt()?;
        if parser.pos < bytes.len() {
            // 只可能是多余的 `)`
            return Err(RegexError::UnexpectedCloseParen);
        }
        let mut compiler = Compiler {
            insts: Vec::new(),
            classes: Vec::new(),
        };
        // 整体匹配也走捕获槽 0：不包这一层，`find()` 就只能拿到起点、拿不到终点
        compiler.push(Inst::Save(0))?;
        compiler.emit(&node)?;
        compiler.push(Inst::Save(1))?;
        compiler.push(Inst::Match)?;
        Ok(Regex {
            insts: compiler.insts,
            classes: compiler.classes,
            case_insensitive,
            groups: parser.groups,
            pattern: pattern.to_string(),
            has_backref: contains_backref(&node),
        })
    }

    /// 是否在 `text` 的任意位置存在匹配（等价 PCRE 的 `pcre_exec` 返回 >= 0）。
    pub fn is_match(&self, text: &str) -> bool {
        self.find_at(text).is_some()
    }

    /// 返回第一个匹配（最左优先，与 PCRE 的语义一致）。
    pub fn find(&self, text: &str) -> Option<Captures> {
        self.find_at(text)
    }

    /// 返回全部不重叠的匹配。
    pub fn find_all(&self, text: &str) -> Vec<Captures> {
        let mut out = Vec::new();
        let mut offset = 0usize;
        while offset <= text.len() {
            let Some(caps) = self.find_from(text, offset) else {
                break;
            };
            let (start, end) = caps.span(0).expect("整体匹配必有区间");
            out.push(caps);
            // 空匹配要前进一个字节，否则死循环
            offset = if end > start { end } else { end + 1 };
        }
        out
    }

    fn find_at(&self, text: &str) -> Option<Captures> {
        self.find_from(text, 0)
    }

    /// 从 `offset` 开始找第一个匹配；起点逐个字节推进（等价 PCRE 的非锚定搜索）。
    fn find_from(&self, text: &str, offset: usize) -> Option<Captures> {
        let bytes = text.as_bytes();
        if offset > bytes.len() {
            return None;
        }
        // 失败记忆与步数预算跨起点共享：(pc, pos) 的失败性与起点无关——
        // 前提是 VM 的未来真的只由 (pc, pos) 决定。含 `BackRef` 的模式不成立：
        // 捕获槽是隐式状态，不同起点到达同一 (pc, pos) 时捕获内容可能不同，
        // 共享记忆会把本可匹配的路径剪掉（拦截规则被绕过）。这类模式每个起点
        // 单独建失败集，仍受 MAX_FAILED_ENTRIES 与 STEP_BUDGET 封顶。
        let mut failed: HashSet<(usize, usize)> = HashSet::new();
        let mut steps = 0usize;
        for start in offset..=bytes.len() {
            let mut per_start = if self.has_backref {
                Some(HashSet::new())
            } else {
                None
            };
            let active = per_start.as_mut().unwrap_or(&mut failed);
            // `^` / `\A` 只在真正的位置 0 成立，无需特判，指令自己会检查
            let mut caps: Vec<Option<usize>> = vec![None; (self.groups + 1) * 2];
            if self.run(0, start, bytes, &mut caps, active, &mut steps) {
                // 第 0 组由 VM 的 Save(0)/Save(1) 填好；这里只在异常情况下兜底
                if caps[0].is_none() || caps[1].is_none() {
                    caps[0] = Some(start);
                    caps[1] = Some(start);
                }
                let mut groups = Vec::with_capacity(self.groups + 1);
                for g in 0..=self.groups {
                    groups.push(match (caps[g * 2], caps[g * 2 + 1]) {
                        (Some(a), Some(b)) => Some((a, b)),
                        _ => None,
                    });
                }
                return Some(Captures {
                    groups,
                    text: text.to_string(),
                });
            }
        }
        None
    }

    /// 回溯 VM（显式回溯栈的迭代形式）：`pc` 是指令指针，`pos` 是文本位置。
    ///
    /// 为什么不用递归：贪心量词（`(.*)`）的成功探索路径是"每个字符一层
    /// 分支帧"——12 KB 的 URI 就能叠出 ~2 MB 栈，越过 tokio worker 的栈底
    /// 把整个进程 abort（`CatchPanic` 拦不住栈溢出）。改成显式栈之后，
    /// 探索深度只消耗堆内存，受失败记忆与步数预算双重约束。
    ///
    /// 语义与旧递归版逐点一致：Split 先试 `a`（贪心）后试 `b`，Save 在
    /// 回溯时恢复旧值，失败记忆 `(pc, pos)` 去过就不再重试。
    fn run(
        &self,
        pc0: usize,
        pos0: usize,
        text: &[u8],
        caps: &mut [Option<usize>],
        failed: &mut HashSet<(usize, usize)>,
        steps: &mut usize,
    ) -> bool {
        /// 回溯记录：要么是待探索的第二分支，要么是待恢复的捕获槽。
        enum Backtrack {
            Branch(usize, usize),
            Undo(usize, Option<usize>),
        }

        let mut stack: Vec<Backtrack> = Vec::new();
        let (mut pc, mut pos) = (pc0, pos0);

        // 失败后的统一回溯：一路恢复 Undo 记录，直到拿到最近的待探索分支
        macro_rules! backtrack {
            () => {
                loop {
                    match stack.pop() {
                        Some(Backtrack::Branch(p, c)) => {
                            pc = p;
                            pos = c;
                            break;
                        }
                        Some(Backtrack::Undo(slot, saved)) => caps[slot] = saved,
                        None => return false,
                    }
                }
            };
        }

        loop {
            *steps += 1;
            if *steps > STEP_BUDGET {
                return false;
            }
            // 失败记忆条目封顶：未满时沿用"insert 失败 = 已证死"的单次查找快路径；
            // 满员后只查不插——已知死路仍剪枝，新路径放弃记忆，兜底靠步数预算
            if failed.len() < MAX_FAILED_ENTRIES {
                if !failed.insert((pc, pos)) {
                    backtrack!();
                    continue;
                }
            } else if failed.contains(&(pc, pos)) {
                backtrack!();
                continue;
            }
            match &self.insts[pc] {
                Inst::Match => return true,
                Inst::Char(byte) => {
                    if pos < text.len() && self.byte_eq(text[pos], *byte) {
                        pc += 1;
                        pos += 1;
                    } else {
                        backtrack!();
                    }
                }
                Inst::Any => {
                    if pos < text.len() && text[pos] != b'\n' {
                        pc += 1;
                        pos += 1;
                    } else {
                        backtrack!();
                    }
                }
                Inst::Class(idx) => {
                    if pos < text.len() && self.classes[*idx].matches(text[pos], self.case_insensitive)
                    {
                        pc += 1;
                        pos += 1;
                    } else {
                        backtrack!();
                    }
                }
                Inst::Start => {
                    // `^`：串首（PCRE 默认非多行，`^` 也就只匹配串首）
                    if pos == 0 {
                        pc += 1;
                    } else {
                        backtrack!();
                    }
                }
                Inst::End => {
                    // `$`：串尾，或末尾换行之前（PCRE 的默认行为）
                    let at_end = pos == text.len() || (pos + 1 == text.len() && text[pos] == b'\n');
                    if at_end {
                        pc += 1;
                    } else {
                        backtrack!();
                    }
                }
                Inst::EndStrict => {
                    if pos == text.len() {
                        pc += 1;
                    } else {
                        backtrack!();
                    }
                }
                Inst::WordBoundary(want) => {
                    let before = pos > 0 && is_word(text[pos - 1]);
                    let after = pos < text.len() && is_word(text[pos]);
                    if (before != after) == *want {
                        pc += 1;
                    } else {
                        backtrack!();
                    }
                }
                Inst::BackRef(group) => {
                    let idx = *group;
                    let (Some(a), Some(b)) = (caps[idx * 2], caps[idx * 2 + 1]) else {
                        backtrack!();
                        continue;
                    };
                    let len = b - a;
                    if pos + len > text.len() {
                        backtrack!();
                        continue;
                    }
                    let mut ok = true;
                    for k in 0..len {
                        if !self.byte_eq(text[pos + k], text[a + k]) {
                            ok = false;
                            break;
                        }
                    }
                    if ok {
                        pc += 1;
                        pos += len;
                    } else {
                        backtrack!();
                    }
                }
                Inst::Save(slot) => {
                    // 回溯时要恢复旧值：先压 Undo 记录再写槽位
                    stack.push(Backtrack::Undo(*slot, caps[*slot]));
                    caps[*slot] = Some(pos);
                    pc += 1;
                }
                Inst::Jmp(target) => pc = *target,
                Inst::Split(a, b) => {
                    // 贪心语义：先探索 a，把 b 留在回溯栈上（LIFO = 与递归
                    // 版"最内层分叉先回头"的顺序一致）
                    stack.push(Backtrack::Branch(*b, pos));
                    pc = *a;
                }
            }
        }
    }

    /// 单字节比较（大小写不敏感时按 ASCII 折叠）。
    fn byte_eq(&self, got: u8, want: u8) -> bool {
        if got == want {
            return true;
        }
        if !self.case_insensitive {
            return false;
        }
        got.eq_ignore_ascii_case(&want)
    }
}

impl fmt::Display for Regex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "/{}/", self.pattern)
    }
}

fn is_word(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

// ---------------------------------------------------------------------------
// 解析
// ---------------------------------------------------------------------------

/// AST 里是否出现反向引用。`find_from` 据此决定是否让失败记忆跨起点共享。
fn contains_backref(node: &Node) -> bool {
    match node {
        Node::BackRef(_) => true,
        Node::Group(inner, _) => contains_backref(inner),
        Node::Concat(items) | Node::Alt(items) => items.iter().any(contains_backref),
        Node::Repeat { node, .. } => contains_backref(node),
        _ => false,
    }
}

struct Parser<'a> {
    src: &'a [u8],
    pos: usize,
    groups: usize,
    depth: u32,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<u8> {
        self.src.get(self.pos).copied()
    }

    fn bump(&mut self) -> Option<u8> {
        let byte = self.peek()?;
        self.pos += 1;
        Some(byte)
    }

    fn eat(&mut self, byte: u8) -> bool {
        if self.peek() == Some(byte) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    /// `alt := concat ('|' concat)*`
    fn parse_alt(&mut self) -> Result<Node, RegexError> {
        let mut branches = vec![self.parse_concat()?];
        while self.eat(b'|') {
            branches.push(self.parse_concat()?);
        }
        if branches.len() == 1 {
            Ok(branches.pop().expect("至少一个分支"))
        } else {
            Ok(Node::Alt(branches))
        }
    }

    /// `concat := repeat*`
    fn parse_concat(&mut self) -> Result<Node, RegexError> {
        let mut items = Vec::new();
        while let Some(byte) = self.peek() {
            if byte == b'|' || byte == b')' {
                break;
            }
            items.push(self.parse_repeat()?);
        }
        match items.len() {
            0 => Ok(Node::Empty),
            1 => Ok(items.pop().expect("一个元素")),
            _ => Ok(Node::Concat(items)),
        }
    }

    /// `repeat := atom quant?`
    fn parse_repeat(&mut self) -> Result<Node, RegexError> {
        let atom = self.parse_atom()?;
        let (min, max) = match self.peek() {
            Some(b'*') => {
                self.pos += 1;
                (0, None)
            }
            Some(b'+') => {
                self.pos += 1;
                (1, None)
            }
            Some(b'?') => {
                self.pos += 1;
                (0, Some(1))
            }
            Some(b'{') => {
                let start = self.pos;
                match self.parse_braces() {
                    Some(bounds) => {
                        // 计数超限是**编译错误**而不是回退成字面量：`a{1000000000}`
                        // 若按字面量处理就静默变成"匹配文本 {1000000000}"，违反
                        // "绝不静默降级"纪律（parse_braces 自己返回 Option，报不了错，
                        // 所以校验放在这里）
                        if bounds.0 > MAX_REPEAT_COUNT || bounds.1.is_some_and(|m| m > MAX_REPEAT_COUNT)
                        {
                            // parse_braces 成功后 pos 停在 `}` 之后，start 指向 `{`；
                            // 错误消息沿用 BadRepeat 的"量词体"口径
                            let body = String::from_utf8_lossy(&self.src[start + 1..self.pos - 1]);
                            return Err(RegexError::BadRepeat(body.into_owned()));
                        }
                        bounds
                    }
                    None => {
                        // `{` 不是合法量词时按字面量处理（PCRE 也这么宽松）
                        self.pos = start;
                        return Ok(self.wrap_quants(atom, None));
                    }
                }
            }
            _ => return Ok(self.wrap_quants(atom, None)),
        };
        let greedy = !self.eat(b'?');
        if matches!(self.peek(), Some(b'*') | Some(b'+') | Some(b'?')) {
            return Err(RegexError::NothingToRepeat);
        }
        Ok(self.wrap_quants(atom, Some((min, max, greedy))))
    }

    fn wrap_quants(&self, atom: Node, quant: Option<(u32, Option<u32>, bool)>) -> Node {
        match quant {
            None => atom,
            Some((min, max, greedy)) => Node::Repeat {
                node: Box::new(atom),
                min,
                max,
                greedy,
            },
        }
    }

    /// 解析 `{n}` / `{n,}` / `{n,m}`；不是合法量词时返回 `None`（回退成字面量）。
    fn parse_braces(&mut self) -> Option<(u32, Option<u32>)> {
        debug_assert_eq!(self.peek(), Some(b'{'));
        self.pos += 1;
        let start = self.pos;
        while matches!(self.peek(), Some(b) if b.is_ascii_digit()) {
            self.pos += 1;
        }
        if self.pos == start {
            return None;
        }
        let min: u32 = std::str::from_utf8(&self.src[start..self.pos])
            .ok()?
            .parse()
            .ok()?;
        if self.eat(b'}') {
            return Some((min, Some(min)));
        }
        if !self.eat(b',') {
            return None;
        }
        let mstart = self.pos;
        while matches!(self.peek(), Some(b) if b.is_ascii_digit()) {
            self.pos += 1;
        }
        let max = if self.pos == mstart {
            None
        } else {
            Some(
                std::str::from_utf8(&self.src[mstart..self.pos])
                    .ok()?
                    .parse()
                    .ok()?,
            )
        };
        if !self.eat(b'}') {
            return None;
        }
        if max.is_some_and(|m| m < min) {
            return None;
        }
        Some((min, max))
    }

    fn parse_atom(&mut self) -> Result<Node, RegexError> {
        let byte = self.bump().ok_or(RegexError::NothingToRepeat)?;
        match byte {
            b'(' => {
                // 递归下降解析器：几十万层 `(((` 会在配置加载期栈溢出 abort。
                // 进入分组前封顶，返回前（含错误路径）必须回退深度。
                self.depth += 1;
                if self.depth > MAX_PARSE_DEPTH {
                    self.depth -= 1;
                    return Err(RegexError::Unsupported("分组嵌套过深".into()));
                }
                let result = self.parse_group_body();
                self.depth -= 1;
                result
            }
            b')' => Err(RegexError::UnexpectedCloseParen),
            b'[' => self.parse_class(),
            b'.' => Ok(Node::Any),
            b'^' => Ok(Node::Start),
            b'$' => Ok(Node::End),
            b'*' | b'+' | b'?' => Err(RegexError::NothingToRepeat),
            b'\\' => self.parse_escape(),
            other => Ok(Node::Char(other)),
        }
    }

    /// 已消费 `(` 之后的分组内容解析（深度计数由 `parse_atom` 负责回退）。
    fn parse_group_body(&mut self) -> Result<Node, RegexError> {
        // `(?` 开头的都要显式判断：支持 `(?:`，其余一律报不支持
        if self.peek() == Some(b'?') {
            self.pos += 1;
            match self.bump() {
                Some(b':') => {}
                Some(other) => {
                    return Err(RegexError::Unsupported(format!("(?{}", other as char)));
                }
                None => return Err(RegexError::UnclosedGroup),
            }
            let inner = self.parse_alt()?;
            if !self.eat(b')') {
                return Err(RegexError::UnclosedGroup);
            }
            return Ok(Node::Group(Box::new(inner), None));
        }
        self.groups += 1;
        let index = self.groups;
        let inner = self.parse_alt()?;
        if !self.eat(b')') {
            return Err(RegexError::UnclosedGroup);
        }
        Ok(Node::Group(Box::new(inner), Some(index)))
    }

    fn parse_escape(&mut self) -> Result<Node, RegexError> {
        let byte = self.bump().ok_or(RegexError::TrailingBackslash)?;
        Ok(match byte {
            b'd' => Node::Class(CharClass {
                ranges: vec![(b'0', b'9')],
                negated: false,
            }),
            b'D' => Node::Class(CharClass {
                ranges: vec![(b'0', b'9')],
                negated: true,
            }),
            b'w' => Node::Class(CharClass {
                ranges: vec![(b'0', b'9'), (b'A', b'Z'), (b'a', b'z'), (b'_', b'_')],
                negated: false,
            }),
            b'W' => Node::Class(CharClass {
                ranges: vec![(b'0', b'9'), (b'A', b'Z'), (b'a', b'z'), (b'_', b'_')],
                negated: true,
            }),
            b's' => Node::Class(CharClass {
                ranges: vec![(b' ', b' '), (b'\t', b'\r')],
                negated: false,
            }),
            b'S' => Node::Class(CharClass {
                ranges: vec![(b' ', b' '), (b'\t', b'\r')],
                negated: true,
            }),
            b'b' => Node::WordBoundary(true),
            b'B' => Node::WordBoundary(false),
            b'A' => Node::Start,
            b'z' => Node::EndStrict,
            b'Z' => Node::End,
            b'n' => Node::Char(b'\n'),
            b'r' => Node::Char(b'\r'),
            b't' => Node::Char(b'\t'),
            b'f' => Node::Char(0x0c),
            b'v' => Node::Char(0x0b),
            b'0' => Node::Char(0),
            b'1'..=b'9' => {
                let index = usize::from(byte - b'0');
                if index > self.groups {
                    return Err(RegexError::BadBackref(index));
                }
                Node::BackRef(index)
            }
            // `\.` `\*` 之类的转义：一律当字面量
            other => Node::Char(other),
        })
    }

    fn parse_class(&mut self) -> Result<Node, RegexError> {
        let negated = self.eat(b'^');
        let mut ranges: Vec<(u8, u8)> = Vec::new();
        let mut first = true;
        loop {
            let byte = self.bump().ok_or(RegexError::UnclosedClass)?;
            if byte == b']' && !first {
                break;
            }
            first = false;
            // 类内的预定义类要展开成区间
            if byte == b'\\' {
                let esc = self.bump().ok_or(RegexError::UnclosedClass)?;
                match esc {
                    b'd' => ranges.push((b'0', b'9')),
                    b'w' => {
                        ranges.push((b'0', b'9'));
                        ranges.push((b'A', b'Z'));
                        ranges.push((b'a', b'z'));
                        ranges.push((b'_', b'_'));
                    }
                    b's' => {
                        ranges.push((b' ', b' '));
                        ranges.push((b'\t', b'\r'));
                    }
                    b'n' => ranges.push((b'\n', b'\n')),
                    b'r' => ranges.push((b'\r', b'\r')),
                    b't' => ranges.push((b'\t', b'\t')),
                    // `\D` `\W` `\S` 在类内无法用区间表达取反：报不支持
                    b'D' | b'W' | b'S' => {
                        return Err(RegexError::Unsupported(format!(
                            "字符类内的 \\{}",
                            esc as char
                        )));
                    }
                    other => ranges.push((other, other)),
                }
                continue;
            }
            // `a-z`
            if self.peek() == Some(b'-') && self.src.get(self.pos + 1) != Some(&b']') {
                self.pos += 1;
                let hi = self.bump().ok_or(RegexError::UnclosedClass)?;
                let hi = if hi == b'\\' {
                    self.bump().ok_or(RegexError::UnclosedClass)?
                } else {
                    hi
                };
                if hi < byte {
                    return Err(RegexError::UnclosedClass);
                }
                ranges.push((byte, hi));
            } else {
                ranges.push((byte, byte));
            }
        }
        Ok(Node::Class(CharClass { ranges, negated }))
    }
}

// ---------------------------------------------------------------------------
// 编译
// ---------------------------------------------------------------------------

struct Compiler {
    insts: Vec<Inst>,
    classes: Vec<CharClass>,
}

impl Compiler {
    /// 所有指令写入都经过这一道全局预算，堵住嵌套量词的乘法展开。
    fn push(&mut self, inst: Inst) -> Result<(), RegexError> {
        if self.insts.len() >= MAX_COMPILED_INSTS {
            return Err(RegexError::Unsupported("正则展开指令数超过上限".into()));
        }
        self.insts.push(inst);
        Ok(())
    }

    fn emit(&mut self, node: &Node) -> Result<(), RegexError> {
        match node {
            Node::Empty => {}
            Node::Char(byte) => self.push(Inst::Char(*byte))?,
            Node::Any => self.push(Inst::Any)?,
            Node::Class(class) => {
                self.classes.push(class.clone());
                self.push(Inst::Class(self.classes.len() - 1))?;
            }
            Node::Start => self.push(Inst::Start)?,
            Node::End => self.push(Inst::End)?,
            Node::EndStrict => self.push(Inst::EndStrict)?,
            Node::WordBoundary(want) => self.push(Inst::WordBoundary(*want))?,
            Node::BackRef(index) => self.push(Inst::BackRef(*index))?,
            Node::Group(inner, capture) => match capture {
                Some(index) => {
                    self.push(Inst::Save(index * 2))?;
                    self.emit(inner)?;
                    self.push(Inst::Save(index * 2 + 1))?;
                }
                None => self.emit(inner)?,
            },
            Node::Concat(items) => {
                for item in items {
                    self.emit(item)?;
                }
            }
            Node::Alt(branches) => {
                // Split 链：每个分支前插一条跳转到汇合点
                let mut jumps = Vec::new();
                for (i, branch) in branches.iter().enumerate() {
                    if i + 1 < branches.len() {
                        let split_at = self.insts.len();
                        self.push(Inst::Split(split_at + 1, 0))?;
                        self.emit(branch)?;
                        jumps.push(self.insts.len());
                        self.push(Inst::Jmp(0))?;
                        let next = self.insts.len();
                        self.insts[split_at] = Inst::Split(split_at + 1, next);
                    } else {
                        self.emit(branch)?;
                    }
                }
                let end = self.insts.len();
                for jmp in jumps {
                    self.insts[jmp] = Inst::Jmp(end);
                }
            }
            Node::Repeat {
                node,
                min,
                max,
                greedy,
            } => self.emit_repeat(node, *min, *max, *greedy)?,
        }
        Ok(())
    }

    /// 量词展开。`min` 份强制重复，其余按 `max` 生成可选份。
    ///
    /// 每一份重复体如果是**可空**的（能匹配零长度），必须插一条 `Jmp` 自环检查，
    /// 否则 `(a*)*` 这类模式在回溯 VM 里会无限循环。这里的处理是
    /// **在可选份之前插入一条 `Split`，其 continue 分支执行后再跳回**，
    /// 由 VM 的失败状态记忆兜底终止。
    fn emit_repeat(
        &mut self,
        node: &Node,
        min: u32,
        max: Option<u32>,
        greedy: bool,
    ) -> Result<(), RegexError> {
        for _ in 0..min {
            self.emit(node)?;
        }
        match max {
            Some(max) => {
                // `{n,m}`：生成 m-n 个可选份。用逆序的 Split 链。
                let extra = max.saturating_sub(min);
                let mut splits = Vec::new();
                for _ in 0..extra {
                    let split_at = self.insts.len();
                    splits.push(split_at);
                    self.push(Inst::Split(0, 0))?;
                    self.emit(node)?;
                }
                let after = self.insts.len();
                // 每个 Split 的"跳过"分支都指向 after
                for split_at in splits {
                    self.insts[split_at] = if greedy {
                        // 贪婪：先试 consume（下一条），再跳过
                        Inst::Split(split_at + 1, after)
                    } else {
                        // 懒惰：先跳过，再试 consume
                        Inst::Split(after, split_at + 1)
                    };
                }
            }
            None => {
                // `*` / `+`：一个循环
                let split_at = self.insts.len();
                self.push(Inst::Split(0, 0))?;
                self.emit(node)?;
                let loop_back = self.insts.len();
                self.push(Inst::Jmp(split_at))?;
                let after = self.insts.len();
                self.insts[split_at] = if greedy {
                    Inst::Split(split_at + 1, after)
                } else {
                    Inst::Split(after, split_at + 1)
                };
                let _ = loop_back;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn re(pattern: &str) -> Regex {
        Regex::new(pattern).unwrap_or_else(|e| panic!("{pattern} 应能编译：{e}"))
    }

    fn re_ci(pattern: &str) -> Regex {
        Regex::new_ci(pattern).unwrap_or_else(|e| panic!("{pattern} 应能编译：{e}"))
    }

    #[test]
    fn literals_and_search_semantics() {
        assert!(re("abc").is_match("xxabcxx"));
        assert!(!re("abc").is_match("abx"));
        // 非锚定：默认从任意位置起匹配
        assert_eq!(re("bc").find("abc").and_then(|c| c.span(0)), Some((1, 3)));
    }

    #[test]
    fn anchors_bind_to_the_string_ends() {
        assert!(re("^abc$").is_match("abc"));
        assert!(!re("^abc$").is_match("xabc"));
        assert!(!re("^abc$").is_match("abcx"));
        // `$` 也匹配末尾换行之前（PCRE 默认）
        assert!(re("^abc$").is_match("abc\n"));
        assert!(re(r"\Aabc\z").is_match("abc"));
        assert!(!re(r"\Aabc\z").is_match("abc\n"));
    }

    #[test]
    fn dot_excludes_newline() {
        assert!(re("a.c").is_match("abc"));
        assert!(!re("a.c").is_match("a\nc"));
    }

    #[test]
    fn character_classes_and_ranges() {
        assert!(re("[abc]+").is_match("cab"));
        assert!(!re("[abc]+").is_match("xyz"));
        assert!(re("[^abc]").is_match("x"));
        assert!(!re("[^abc]").is_match("a"));
        assert!(re("[a-z0-9]+").is_match("ab12"));
        assert!(re(r"\d+").is_match("123"));
        // `\d+` 是非锚定搜索："12a" 里的 "12" 就算命中；要整体判断得自己加锚
        assert!(re(r"\d+").is_match("12a"));
        assert!(!re(r"^\d+$").is_match("12a"));
        assert!(re(r"\w+").is_match("a_1"));
        assert!(re(r"\s").is_match(" "));
        // 类内的 `]` 作为首字符是字面量
        assert!(re("[]]").is_match("]"));
    }

    #[test]
    fn quantifiers_and_lazy_variants() {
        assert!(re("ab*c").is_match("ac"));
        assert!(re("ab*c").is_match("abbbc"));
        assert!(re("ab+c").is_match("abc"));
        assert!(!re("ab+c").is_match("ac"));
        assert!(re("ab?c").is_match("ac"));
        assert!(re("a{2,3}").is_match("aa"));
        assert!(re("a{2,3}").is_match("aaa"));
        // 懒惰量词取最短
        let caps = re("a+?").find("aaa").expect("有匹配");
        assert_eq!(caps.span(0), Some((0, 1)));
        let caps = re("a+").find("aaa").expect("有匹配");
        assert_eq!(caps.span(0), Some((0, 3)));
    }

    #[test]
    fn alternation_and_groups() {
        assert!(re("cat|dog").is_match("hotdog"));
        assert!(re("^(cat|dog)$").is_match("dog"));
        let caps = re("^(a+)(b+)$").find("aaabb").expect("有匹配");
        assert_eq!(caps.get(0), Some("aaabb"));
        assert_eq!(caps.get(1), Some("aaa"));
        assert_eq!(caps.get(2), Some("bb"));
        // 非捕获组不占组号
        let caps = re("^(?:ab)+(c)$").find("ababc").expect("有匹配");
        assert_eq!(caps.get(1), Some("c"));
    }

    #[test]
    fn backreferences_match_the_same_text() {
        assert!(re(r"(ab)\1").is_match("abab"));
        assert!(!re(r"(ab)\1").is_match("abba"));
        // 引用了不存在的组：构造期报错
        assert_eq!(
            Regex::new(r"(a)\2").err(),
            Some(RegexError::BadBackref(2)),
            "越界反向引用必须构造期拒绝"
        );
    }

    #[test]
    fn case_insensitive_folding_covers_literals_and_classes() {
        assert!(re_ci("abc").is_match("ABC"));
        assert!(re_ci("[a-z]+").is_match("XYZ"));
        assert!(!re("ABC").is_match("abc"));
        // 不敏感模式不应该把符号也折叠
        assert!(re_ci(r"^a\d+$").is_match("A123"));
    }

    #[test]
    fn word_boundaries() {
        assert!(re(r"\bfoo\b").is_match("a foo b"));
        assert!(!re(r"\bfoo\b").is_match("afoob"));
        assert!(re(r"\Boo\B").is_match("food"));
    }

    #[test]
    fn find_all_returns_non_overlapping_matches() {
        let all = re(r"\d+").find_all("a1b22c333");
        let texts: Vec<&str> = all.iter().filter_map(|c| c.get(0)).collect();
        assert_eq!(texts, vec!["1", "22", "333"]);
    }

    #[test]
    fn empty_matches_do_not_hang_find_all() {
        let all = re("a*").find_all("bbb");
        assert!(all.len() <= 8, "空匹配必须推进，不能死循环：{all:?}");
    }

    #[test]
    fn unsupported_syntax_is_rejected_at_construction() {
        for pattern in [
            r"(?=x)",   // 前瞻
            r"(?!x)",   // 负前瞻
            r"(?<=x)",  // 后顾
            r"(?i)abc", // 内联修饰
            r"(?<name>x)",
        ] {
            let err = Regex::new(pattern).err();
            assert!(
                matches!(err, Some(RegexError::Unsupported(_))),
                "{pattern} 应被拒，实际 {err:?}"
            );
        }
    }

    #[test]
    fn structural_errors_are_reported() {
        assert_eq!(Regex::new("(abc").err(), Some(RegexError::UnclosedGroup));
        assert_eq!(Regex::new("[abc").err(), Some(RegexError::UnclosedClass));
        assert_eq!(
            Regex::new("abc)").err(),
            Some(RegexError::UnexpectedCloseParen)
        );
        assert_eq!(Regex::new("*abc").err(), Some(RegexError::NothingToRepeat));
        assert_eq!(
            Regex::new("abc\\").err(),
            Some(RegexError::TrailingBackslash)
        );
        assert!(matches!(
            Regex::new("a{3,2}"),
            Err(RegexError::NothingToRepeat) | Ok(_)
        ));
    }

    /// nginx 配置里真实出现的模式必须能编译并正确匹配。
    #[test]
    fn nginx_shaped_patterns_compile_and_match() {
        let cases: &[(&str, &str, bool)] = &[
            // location ~ \.php$
            (r"\.php$", "/index.php", true),
            (r"\.php$", "/index.php5", false),
            // server_name ~^www\d+\.example\.com$
            (r"^www\d+\.example\.com$", "www42.example.com", true),
            (r"^www\d+\.example\.com$", "www.example.com", false),
            // rewrite ^/user/(\d+)$ /profile?id=$1 last
            (r"^/user/(\d+)$", "/user/42", true),
            (r"^/user/(\d+)$", "/user/abc", false),
            // valid_referers ~\.example\.com
            (r"\.example\.com", "https://a.example.com/x", true),
            // map $http_user_agent ~* (mobile|android) 里的 `~`（敏感）形态：
            // 大小写必须完全一致，所以这里用小写 UA 才命中
            (r"(mobile|android)", "mozilla android 13", true),
            // 同一串在大写 A 下**不该**命中敏感模式
            (r"(mobile|android)", "Mozilla Android 13", false),
        ];
        for (pattern, text, want) in cases {
            let regex = re(pattern);
            assert_eq!(regex.is_match(text), *want, "/{pattern}/ vs {text}");
        }
        // `~*` 的形态
        assert!(re_ci(r"(mobile|android)").is_match("Mozilla ANDROID 13"));
    }

    /// 灾难性回溯的经典模式必须在上限内终止（不能把工作线程挂死）。
    #[test]
    fn pathological_patterns_terminate() {
        let regex = re("(a*)*b");
        let text = "a".repeat(40);
        let started = std::time::Instant::now();
        let _ = regex.is_match(&text);
        assert!(
            started.elapsed().as_secs() < 10,
            "回溯必须有界，实际耗时 {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn greedy_star_over_long_input_does_not_exhaust_the_stack() {
        // 曾经的递归实现里，`(.*)` 的成功探索路径每个字符叠一层分支帧：
        // 12 KB URI（max_uri_bytes 默认值）≈ 2 MB 栈 → 进程 abort，
        // CatchPanic 拦不住栈溢出。迭代 VM 的探索深度只走堆内存
        let uri = format!("/{}", "a".repeat(12 * 1024));
        let caps = re("^/(.*)$")
            .find(&uri)
            .expect("nginx 常见写法的 12KB 长路径应当匹配成功");
        assert_eq!(caps.span(1), Some((1, 12 * 1024 + 1)));

        // 未锚定搜索 + 长输入不命中：失败记忆跨起点共享，整体仍然有界
        let text = "x".repeat(12 * 1024);
        assert!(!re("needle").is_match(&text));
    }

    /// 量词计数上限：超限是编译期错误（BadRepeat），绝不回退成字面量——
    /// 那等于把 `a{1000000000}` 静默变成"匹配文本 {1000000000}"。
    #[test]
    fn repeat_count_over_limit_is_a_compile_error() {
        // 头号案例：不封顶时 Regex::new 会按计数逐份展开指令，直接 OOM/挂死
        for pattern in ["a{65536}", "a{1000000000}", "a{65536,}", "a{1,65536}"] {
            let err = Regex::new(pattern).expect_err(pattern);
            assert!(
                matches!(err, RegexError::BadRepeat(_)),
                "{pattern} 应报非法量词，实际 {err:?}"
            );
        }
        // 恰好落在上限上的计数仍可编译（逐份展开 65535 条指令，毫秒级完成）
        let _ = re("a{65535}");
        let _ = re("a{0,65535}");
    }

    /// 正常量词不受上限影响：`{n}` / `{n,m}` 的精确语义保持不变。
    #[test]
    fn normal_repeat_counts_are_unaffected() {
        // `a{100}` 是非锚定搜索，101 个 a 里当然能匹配出 100 个；
        // 精确计数语义要用锚定写法断言
        assert!(re("^a{100}$").is_match(&"a".repeat(100)));
        assert!(!re("^a{100}$").is_match(&"a".repeat(99)));
        assert!(!re("^a{100}$").is_match(&"a".repeat(101)));
        assert!(re("a{2,4}").is_match("aaa"));
        assert!(!re("^a{2,4}$").is_match("aaaaa"));
    }

    /// 歧义模式在大输入上必须有限步完成：`(a|aa|aaa|aaaa)+b` 对 10 万个 `a`
    /// 是经典的多分支歧义回溯——失败记忆封顶后靠步数预算兜底，不能挂死。
    #[test]
    fn ambiguous_alternation_over_long_input_terminates() {
        let regex = re("(a|aa|aaa|aaaa)+b");
        let text = "a".repeat(100_000);
        let started = std::time::Instant::now();
        assert!(!regex.is_match(&text), "没有 b，必须不匹配");
        assert!(
            started.elapsed().as_secs() < 10,
            "回溯必须有界，实际耗时 {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn nested_bounded_repeats_respect_a_total_instruction_budget() {
        // 单层各 65535 都在允许范围，但嵌套展开是乘积；全局预算必须在
        // 配置加载期就报错，不能等 Vec 把几十亿条指令撑到 OOM。
        assert!(Regex::new("(a{65535}){65535}").is_err());
        // 正常规模不受影响
        assert!(re("^(a{100}){100}$").is_match(&"a".repeat(10_000)));
    }

    #[test]
    fn deeply_nested_groups_fail_without_stack_overflow() {
        let pattern = format!("{}a{}", "(".repeat(512), ")".repeat(512));
        assert!(Regex::new(&pattern).is_err(), "超深嵌套必须在解析期拒绝");
        assert!(re("((((a))))").is_match("a"));
    }

    #[test]
    fn backref_patterns_keep_capture_state_independent_across_starts() {
        let regex = re("(a)\\1");
        assert!(regex.has_backref);
        assert!(regex.is_match("xaa"));
        assert!(!regex.is_match("xa"));
    }
}
