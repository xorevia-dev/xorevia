//! Xorevia 组件：`rewrite` 指令族（`rewrite` / `return` / `set` / `break` / `if`）。
//!
//! nginx 的 `ngx_http_rewrite_module` 把五类指令编译成一条指令链：
//! `rewrite <正则> <替换> [last|break|redirect|permanent]`、`return ...`、
//! `set $var <值>`、`break`、以及 `if (<条件>) { ... }` 块。
//!
//! | nginx | Xorevia | 语义 |
//! |-------|------|------|
//! | `return 301 /new;` | `Rewrite::redirect(301, "/new")` | 302/301 带 `Location` 头 |
//! | `return 200 "text";` | `Rewrite::response(200, "text")` | 直接返回状态码与报体 |
//! | `return 404;` | `Rewrite::status(404)` | 只返回状态码（空报体） |
//! | `return https://$host$request_uri;` | `Rewrite::redirect_to_url(...)` | 单参数 URL = **302**（不是 301） |
//! | `set $var value;` | `Rewrite::set("var", "value")` | 写请求级变量 |
//! | `break;` | `Rewrite::break_()` | 停止本指令链，交给下一层 |
//! | `rewrite ^/old/(.*)$ /new/$1 last;` | `Rewrite::rewrite(r"^/old/(.*)$", "/new/$1", Flag::Last)` | 正则重写（`$1`..`$9` 取捕获组） |
//! | `if ($http_user_agent ~* msie) { ... }` | `Rewrite::if_block(Condition::regex(...), \|rw\| ...)` | 条件块 |
//!
//! ## 与 nginx 的关键口径
//!
//! - **`return 200 "text"` 的报体**是 `text`（nginx 原样输出，不加引号）。
//! - **`return <URL>`（只有一个参数）**等价于 `return 302 <URL>`。
//! - **`return <状态码>`（只有一个参数）**返回该状态码，报体为空。
//! - 状态码 **> 999** 是 nginx 的**配置期错误**（`ngx_http_rewrite_return`）。
//! - `rewrite` 的替换串以 `http://` / `https://` / `$scheme` 开头时是**外部跳转**
//!   （302；带 `permanent` 才是 301），否则是**内部改写**。
//! - `rewrite` **没有 flag**：改完 URI 继续跑本链后续指令；
//!   `break`：改完 URI 立即停止本链，留在当前 location（不再匹配新 location）；
//!   `last`：改完 URI 立即停止本链，下游按新 URI 重新匹配 location。
//! - 正则 `rewrite` 的替换里 `$1`..`$9` 是捕获组；其余 `$name` 是 nginx 变量。
//! - `if` 的可用运算符：`=` `!=` `~` `~*` `!~` `!~*`（文件测试 `-f`/`-d`/`-e`
//!   需要 nginx 的 `$request_filename`，本仓无对应变量，**构造期报错**）。
//!
//! ## 与 nginx 的差异
//!
//! - `if` 内的配置块是 nginx 的"伪 location"，会独立建立一套模块上下文；
//!   本仓的 `if` 块是**指令链内联**，语义等价于"条件成立就执行这些指令"。
//! - `last` 之后的**重新 location 匹配**由 `xorevia-location` 的预分发钩子完成
//!   （本中间件只负责改写 URI 并返回 [`RewriteOutcome::Last`]）。

use std::sync::Arc;

use xorevia_core::context::{BoxFuture, RequestVars};
use xorevia_core::http::{Request, Response, StatusCode};
use xorevia_middleware::{Middleware, Next};
use xorevia_regex::Regex;
use xorevia_vars::{Facts, Ref, Template};

/// `rewrite` 指令链的构造错误。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RewriteError(pub String);

impl std::fmt::Display for RewriteError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "rewrite 配置错误: {}", self.0)
    }
}

impl std::error::Error for RewriteError {}

/// `rewrite` 的 flag（nginx 的 `last` / `break` / `redirect` / `permanent`）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Flag {
    /// 没有 flag：改完 URI 继续跑本链后续指令。
    None,
    /// 改完 URI 立即停止本链，下游按新 URI 重新匹配（nginx 的"重新搜 location"）。
    Last,
    /// 改完 URI 停止本链，但仍留在当前 location。
    Break,
    /// 外部跳转 302。
    Redirect,
    /// 外部跳转 301。
    Permanent,
}

/// 正则重写的替换串：字面量 + `$1`..`$9` 捕获组 + `$name` 变量。
///
/// 捕获组与 nginx 变量在**同一个扫里**解析完，所以替换进去的文本里即使含
/// `$foo` 也不会被二次求值（nginx 有这个问题，本仓不复制）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Replacement {
    parts: Vec<ReplPart>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum ReplPart {
    Lit(String),
    Capture(usize),
    Var(Template),
}

impl Replacement {
    /// 编译替换串。`$0`..`$9` 是捕获组，其余 `$name` 是 nginx 变量。
    pub fn compile(raw: &str, groups: usize) -> Result<Replacement, RewriteError> {
        Replacement::compile_with(raw, groups, None)
    }

    /// 同 [`Replacement::compile`]，但接受已声明的命名变量（`set $foo` 的 `$foo`）。
    pub fn compile_with(
        raw: &str,
        groups: usize,
        declared: Option<&dyn xorevia_vars::NamedSource>,
    ) -> Result<Replacement, RewriteError> {
        let mut parts: Vec<ReplPart> = Vec::new();
        let mut lit = String::new();
        let mut chars = raw.chars().peekable();
        while let Some(c) = chars.next() {
            if c != '$' {
                lit.push(c);
                continue;
            }
            if chars.peek() == Some(&'$') {
                chars.next();
                lit.push('$');
                continue;
            }
            // `$1`..`$9` / `$0`：捕获组
            if let Some(&d) = chars.peek()
                && d.is_ascii_digit()
            {
                chars.next();
                let index = usize::from(d as u8 - b'0');
                if index > groups {
                    return Err(RewriteError(format!(
                        "替换串引用 ${index}，但正则只有 {groups} 个捕获组"
                    )));
                }
                if !lit.is_empty() {
                    parts.push(ReplPart::Lit(std::mem::take(&mut lit)));
                }
                parts.push(ReplPart::Capture(index));
                continue;
            }
            // `$name` / `${name}`：交给 xorevia-vars 的模板解析（拼错即构造期报错）
            let mut name = String::new();
            let braced = chars.peek() == Some(&'{');
            if braced {
                chars.next();
                loop {
                    match chars.next() {
                        Some('}') => break,
                        Some(n) if n.is_ascii_alphanumeric() || n == '_' => name.push(n),
                        _ => {
                            return Err(RewriteError(
                                "替换串里的 `${...}` 花括号不配对".to_string(),
                            ));
                        }
                    }
                }
            } else {
                while let Some(&n) = chars.peek() {
                    if n.is_ascii_alphanumeric() || n == '_' {
                        name.push(n);
                        chars.next();
                    } else {
                        break;
                    }
                }
            }
            if name.is_empty() {
                // `$` 后面不是名字：按字面量（与 nginx 一致）
                lit.push('$');
                continue;
            }
            let template = Template::compile_with(&format!("${name}"), declared)
                .map_err(|e| RewriteError(format!("替换串里的 ${name} 非法: {e}")))?;
            if !lit.is_empty() {
                parts.push(ReplPart::Lit(std::mem::take(&mut lit)));
            }
            parts.push(ReplPart::Var(template));
        }
        if !lit.is_empty() {
            parts.push(ReplPart::Lit(lit));
        }
        Ok(Replacement { parts })
    }

    /// 用一次匹配的捕获组与请求事实渲染。
    fn render(&self, caps: &xorevia_regex::Captures, facts: &Facts) -> String {
        let mut out = String::new();
        for part in &self.parts {
            match part {
                ReplPart::Lit(text) => out.push_str(text),
                ReplPart::Capture(index) => {
                    if let Some(text) = caps.get(*index) {
                        // 捕获组可能来自 decoded_path 中 %0d%0a 还原出的真实 CRLF，
                        // 取反字符类（[^/]+）能匹配它们。与变量渲染同口径 sanitize，
                        // 避免把帧字符带进 Location/内部 URI（编码器虽会再剥一次，
                        // 但这里统一收口，不给绕过编码器的调用方留缝）。
                        out.push_str(&xorevia_vars::sanitize(text));
                    }
                }
                ReplPart::Var(template) => out.push_str(&render(template, facts)),
            }
        }
        out
    }

    /// 替换串是否含捕获组引用（用于"无捕获的重写可直接缓存"这类优化）。
    pub fn has_captures(&self) -> bool {
        self.parts.iter().any(|p| matches!(p, ReplPart::Capture(_)))
    }
}

/// `if (...)` 的条件。
#[derive(Clone, Debug)]
pub enum Condition {
    /// `<左> = <右>`（字符串相等；nginx 的 `=` 是精确比较）。
    Equals(Template, String),
    /// `<左> != <右>`。
    NotEquals(Template, String),
    /// `<左> ~ <正则>` / `<左> ~* <正则>`。
    Matches(Template, Regex),
    /// `<左> !~ <正则>` / `<左> !~* <正则>`。
    NotMatches(Template, Regex),
}

impl Condition {
    /// `$var = "value"`。
    pub fn equals(left: &str, right: &str) -> Result<Condition, RewriteError> {
        Condition::equals_with(left, right, None)
    }

    /// 同 [`Condition::equals`]，但接受已声明的命名变量。
    pub fn equals_with(
        left: &str,
        right: &str,
        declared: Option<&dyn xorevia_vars::NamedSource>,
    ) -> Result<Condition, RewriteError> {
        Ok(Condition::Equals(
            Template::compile_with(left, declared)
                .map_err(|e| RewriteError(format!("条件左值 {left:?} 非法: {e}")))?,
            right.to_string(),
        ))
    }

    /// `$var != "value"`。
    pub fn not_equals(left: &str, right: &str) -> Result<Condition, RewriteError> {
        Condition::not_equals_with(left, right, None)
    }

    /// 同 [`Condition::not_equals`]，但接受已声明的命名变量。
    pub fn not_equals_with(
        left: &str,
        right: &str,
        declared: Option<&dyn xorevia_vars::NamedSource>,
    ) -> Result<Condition, RewriteError> {
        Ok(Condition::NotEquals(
            Template::compile_with(left, declared)
                .map_err(|e| RewriteError(format!("条件左值 {left:?} 非法: {e}")))?,
            right.to_string(),
        ))
    }

    /// `$var ~ <正则>`（`case_insensitive` 对应 `~*`）。
    pub fn matches(
        left: &str,
        pattern: &str,
        case_insensitive: bool,
    ) -> Result<Condition, RewriteError> {
        Condition::matches_with(left, pattern, case_insensitive, None)
    }

    /// 同 [`Condition::matches`]，但接受已声明的命名变量。
    pub fn matches_with(
        left: &str,
        pattern: &str,
        case_insensitive: bool,
        declared: Option<&dyn xorevia_vars::NamedSource>,
    ) -> Result<Condition, RewriteError> {
        Ok(Condition::Matches(
            Template::compile_with(left, declared)
                .map_err(|e| RewriteError(format!("条件左值 {left:?} 非法: {e}")))?,
            compile_regex(pattern, case_insensitive)?,
        ))
    }

    /// `$var !~ <正则>`（`case_insensitive` 对应 `!~*`）。
    pub fn not_matches(
        left: &str,
        pattern: &str,
        case_insensitive: bool,
    ) -> Result<Condition, RewriteError> {
        Condition::not_matches_with(left, pattern, case_insensitive, None)
    }

    /// 同 [`Condition::not_matches`]，但接受已声明的命名变量。
    pub fn not_matches_with(
        left: &str,
        pattern: &str,
        case_insensitive: bool,
        declared: Option<&dyn xorevia_vars::NamedSource>,
    ) -> Result<Condition, RewriteError> {
        Ok(Condition::NotMatches(
            Template::compile_with(left, declared)
                .map_err(|e| RewriteError(format!("条件左值 {left:?} 非法: {e}")))?,
            compile_regex(pattern, case_insensitive)?,
        ))
    }

    /// 求值。`lookup` 与 [`Template::render`] 的用法一致（提供头部变量取值）。
    pub fn test(&self, facts: &Facts) -> bool {
        match self {
            Condition::Equals(left, right) => render(left, facts) == *right,
            Condition::NotEquals(left, right) => render(left, facts) != *right,
            Condition::Matches(left, regex) => regex.is_match(&render(left, facts)),
            Condition::NotMatches(left, regex) => !regex.is_match(&render(left, facts)),
        }
    }
}

/// 递归收集 `set` 的变量名（`if` 块内的也算）。
fn collect_var_names(directives: &[Directive], out: &mut Vec<String>) {
    for directive in directives {
        match directive {
            Directive::Set { name, .. } => out.push(name.clone()),
            Directive::If { directives, .. } => collect_var_names(directives, out),
            _ => {}
        }
    }
}

/// 编译一条正则（`case_insensitive` = nginx 的 `~*` / `!~*`）。
fn compile_regex(pattern: &str, case_insensitive: bool) -> Result<Regex, RewriteError> {
    let regex = if case_insensitive {
        Regex::new_ci(pattern)
    } else {
        Regex::new(pattern)
    };
    regex.map_err(|e| RewriteError(format!("正则 {pattern:?} 非法: {e}")))
}

/// `Rewrite` 写入的变量名（供下游声明 `$var` 合法）。
///
/// nginx 的 `set $foo …` 会让 `$foo` 在**整个配置作用域**里成为合法变量。
/// 本仓没有"配置作用域"的概念，变量是**请求级**的（存在 `RequestVars` 里），
/// 所以由消费方（如 `xorevia-headers`）在构造期声明它认识的变量名。
#[derive(Clone, Debug, Default)]
pub struct RewriteVars {
    names: Vec<String>,
}

impl RewriteVars {
    /// 空的变量表。
    pub fn new() -> RewriteVars {
        RewriteVars::default()
    }

    /// 声明一个变量名（不带 `$`）。
    pub fn declare(mut self, name: impl Into<String>) -> RewriteVars {
        let name = name.into().trim_start_matches('$').to_string();
        if !name.is_empty() && !self.names.contains(&name) {
            self.names.push(name);
        }
        self
    }
}

impl xorevia_vars::NamedSource for RewriteVars {
    fn names(&self) -> Vec<String> {
        self.names.clone()
    }

    fn value(&self, name: &str, facts: &xorevia_vars::Facts) -> Option<String> {
        facts.request_vars.get(name).map(str::to_string)
    }
}

/// 一条指令。
#[derive(Clone, Debug)]
enum Directive {
    /// `return <状态码>`：只返回状态码。
    Status(u16),
    /// `return <状态码> <文本>`：返回状态码与报体。
    Response(u16, Template),
    /// `return <URL>`：302 + `Location`。
    RedirectTo(Template),
    /// `return <状态码> <URL>`：指定状态码的重定向（带 `Location` 头）。
    Redirect { status: u16, target: Template },
    /// `rewrite <正则> <替换> [flag]`。
    RegexRewrite {
        regex: Regex,
        replacement: Replacement,
        flag: Flag,
    },
    /// `if (<条件>) { ... }`：条件成立则顺序执行内部指令。
    If {
        condition: Condition,
        directives: Arc<Vec<Directive>>,
    },
    /// `set $var <值>`。
    Set { name: String, value: Template },
    /// `break`：停止本链。
    Break,
}

/// nginx 的 `rewrite` 指令链（中间件）。
///
/// 第一个注册的指令**最外层**（与本仓中间件的通用约定一致）。
#[derive(Clone)]
pub struct Rewrite {
    directives: Arc<Vec<Directive>>,
    /// 本链（含 `if` 子块）里 `set` 过的变量名。
    ///
    /// 构造期就要收齐：`Template::compile_with` 只接受**已声明**的变量名，
    /// 否则"拼错变量名"会被静默当成未知变量丢掉（与 nginx 的宽松行为不同，
    /// 但本仓纪律要求配置写错即启动失败）。
    declared: RewriteVars,
}

impl std::fmt::Debug for Rewrite {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Rewrite")
            .field("directives", &self.directives.len())
            .finish()
    }
}

impl Rewrite {
    /// 空的指令链（什么都不做）。
    pub fn new() -> Rewrite {
        Rewrite {
            directives: Arc::new(Vec::new()),
            declared: RewriteVars::new(),
        }
    }

    /// 用本链已声明的变量集编译模板（`set $foo` 定的 `$foo` 才能被后文引用）。
    fn compile_in(&self, text: &str) -> Result<Template, RewriteError> {
        Template::compile_with(text, Some(&self.declared))
            .map_err(|e| RewriteError(format!("值 {text:?} 语法错误: {e}")))
    }

    /// `return <状态码>`（只返回状态码，报体为空）。
    ///
    /// 状态码 > 999 → `Err`（nginx 的配置期口径）。
    pub fn status(mut self, status: u16) -> Result<Rewrite, RewriteError> {
        if status > 999 {
            return Err(RewriteError(format!("非法返回码 {status}")));
        }
        self.directives = Arc::new(
            self.directives
                .iter()
                .cloned()
                .chain(std::iter::once(Directive::Status(status)))
                .collect(),
        );
        Ok(self)
    }

    /// `return <状态码> <文本>`（返回状态码与报体）。
    pub fn response(mut self, status: u16, text: &str) -> Result<Rewrite, RewriteError> {
        if status > 999 {
            return Err(RewriteError(format!("非法返回码 {status}")));
        }
        let template = self.compile_in(text)?;
        self.directives = Arc::new(
            self.directives
                .iter()
                .cloned()
                .chain(std::iter::once(Directive::Response(status, template)))
                .collect(),
        );
        Ok(self)
    }

    /// `return <URL>`：302 + `Location`（nginx 的口径）。
    ///
    /// 目标应以 `http://` / `https://` / `$scheme` 开头——否则 nginx 会把它
    /// 当成状态码解析并在配置期报错。
    pub fn redirect_to_url(mut self, url: &str) -> Result<Rewrite, RewriteError> {
        validate_redirect_config(url, false)
            .map_err(|why| RewriteError(format!("return 的目标 {url:?} 非法: {why}")))?;
        let template = self.compile_in(url)?;
        self.directives = Arc::new(
            self.directives
                .iter()
                .cloned()
                .chain(std::iter::once(Directive::RedirectTo(template)))
                .collect(),
        );
        Ok(self)
    }

    /// `return <状态码> <URL>`：带 `Location` 头的重定向。
    ///
    /// `301` → 301 Moved Permanently；其它状态码按 nginx 原样使用。
    pub fn redirect(mut self, status: u16, url: &str) -> Result<Rewrite, RewriteError> {
        if status > 999 {
            return Err(RewriteError(format!("非法返回码 {status}")));
        }
        validate_redirect_config(url, true)?;
        let template = self.compile_in(url)?;
        self.directives = Arc::new(
            self.directives
                .iter()
                .cloned()
                .chain(std::iter::once(Directive::Redirect {
                    status,
                    target: template,
                }))
                .collect(),
        );
        Ok(self)
    }

    /// `set $var <值>`：写请求级变量。
    ///
    /// 变量名不带 `$`（与 nginx 的配置写法一致：`set $foo bar`）。
    pub fn set(mut self, name: &str, value: &str) -> Result<Rewrite, RewriteError> {
        let name = name.trim_start_matches('$').to_string();
        if name.is_empty() {
            return Err(RewriteError("set 的变量名不能为空".to_string()));
        }
        let template = self.compile_in(value)?;
        // 先声明再入链：同一链里后出现的模板才能引用 `$name`
        self.declared = self.declared.clone().declare(name.clone());
        self.directives = Arc::new(
            self.directives
                .iter()
                .cloned()
                .chain(std::iter::once(Directive::Set {
                    name,
                    value: template,
                }))
                .collect(),
        );
        Ok(self)
    }

    /// `rewrite <正则> <替换> [flag]`。
    ///
    /// 替换串以 `http://` / `https://` / `$scheme` 开头时是**外部跳转**
    /// （302；带 [`Flag::Permanent`] 才是 301），否则是**内部改写**——
    /// 与本仓 `Nit` 无关，纯粹照 nginx 的判定。
    pub fn rewrite(
        mut self,
        pattern: &str,
        replacement: &str,
        flag: Flag,
    ) -> Result<Rewrite, RewriteError> {
        let regex = compile_regex(pattern, false)?;
        let groups = regex.group_count();
        validate_redirect_config(replacement, true)?;
        let replacement = Replacement::compile_with(replacement, groups, Some(&self.declared))?;
        self.directives = Arc::new(
            self.directives
                .iter()
                .cloned()
                .chain(std::iter::once(Directive::RegexRewrite {
                    regex,
                    replacement,
                    flag,
                }))
                .collect(),
        );
        Ok(self)
    }

    /// `rewrite <正则> <替换> [flag]`，`~*` 形态（大小写不敏感的正则）。
    pub fn rewrite_ci(
        mut self,
        pattern: &str,
        replacement: &str,
        flag: Flag,
    ) -> Result<Rewrite, RewriteError> {
        let regex = compile_regex(pattern, true)?;
        let groups = regex.group_count();
        validate_redirect_config(replacement, true)?;
        let replacement = Replacement::compile_with(replacement, groups, Some(&self.declared))?;
        self.directives = Arc::new(
            self.directives
                .iter()
                .cloned()
                .chain(std::iter::once(Directive::RegexRewrite {
                    regex,
                    replacement,
                    flag,
                }))
                .collect(),
        );
        Ok(self)
    }

    /// `if (<条件>) { ... }`：条件成立就顺序执行块内指令。
    ///
    /// `build` 收到一条空链，返回它填好的版本——这样块内的指令能复用
    /// 全部 builder 方法（含嵌套 `if`）。
    pub fn if_block<F>(mut self, condition: Condition, build: F) -> Result<Rewrite, RewriteError>
    where
        F: FnOnce(Rewrite) -> Result<Rewrite, RewriteError>,
    {
        let inner = build(Rewrite {
            directives: Arc::new(Vec::new()),
            // 内层能看见外层已 set 的变量（nginx 的作用域是嵌套可读）
            declared: self.declared.clone(),
        })?;
        // 内层 `set` 的变量对**后续外层指令**可见（nginx 同语义：
        // `if` 块不是独立作用域，变量在请求级别常驻）
        self.declared = inner.declared.clone();
        self.directives = Arc::new(
            self.directives
                .iter()
                .cloned()
                .chain(std::iter::once(Directive::If {
                    condition,
                    directives: inner.directives.clone(),
                }))
                .collect(),
        );
        Ok(self)
    }

    /// `break`：停止本指令链，交给下一层。
    pub fn break_(mut self) -> Rewrite {
        self.directives = Arc::new(
            self.directives
                .iter()
                .cloned()
                .chain(std::iter::once(Directive::Break))
                .collect(),
        );
        self
    }

    /// 本指令链 `set` 的变量名（供下游声明）。
    pub fn var_names(&self) -> Vec<String> {
        let mut names = Vec::new();
        collect_var_names(&self.directives, &mut names);
        names
    }

    /// 本指令链 `set` 的变量表（可直接挂给 `Headers::named`）。
    pub fn vars(&self) -> RewriteVars {
        let mut vars = RewriteVars::new();
        for name in self.var_names() {
            vars = vars.declare(name);
        }
        vars
    }

    /// 装成中间件层。
    pub fn layer<S: Clone + Send + Sync + 'static>(&self) -> Arc<dyn Middleware<S>> {
        Arc::new(self.clone())
    }

    /// 在路由分发前跑一遍本链（`xorevia-location` 的预分发钩子用它实现 `last` 再匹配）。
    ///
    /// 与中间件入口的区别：这里**不调用下游**，只把链的结果（含是否要求重匹配）
    /// 交回给路由层。`break` / `last` 的 URI 改写已经写回 `req`。
    pub fn apply(&self, req: &mut Request) -> RewriteOutcome {
        let mut facts = facts_of(req);
        match run_chain(&self.directives, req, &mut facts) {
            ChainOutcome::Continue => RewriteOutcome::Continue,
            ChainOutcome::Break => RewriteOutcome::Break,
            ChainOutcome::Last => RewriteOutcome::Last,
            ChainOutcome::Respond(response) => RewriteOutcome::Respond(response),
        }
    }
}

impl Default for Rewrite {
    fn default() -> Rewrite {
        Rewrite::new()
    }
}

fn http_scheme_len(target: &str) -> Option<usize> {
    ["http://", "https://"].iter().find_map(|prefix| {
        target
            .get(..prefix.len())
            .filter(|s| s.eq_ignore_ascii_case(prefix))
            .map(|_| prefix.len())
    })
}

/// 完整的 http(s) absolute-form 前缀（大小写不敏感，但不接受 `https:/` 等缺省形态）。
fn has_http_scheme(target: &str) -> bool {
    http_scheme_len(target).is_some()
}

/// 构造期白名单：只允许完整 http(s)://、`$scheme://` 或安全相对路径。
fn validate_redirect_config(target: &str, allow_relative: bool) -> Result<(), RewriteError> {
    let why = if has_http_scheme(target) {
        if safe_redirect_target(target) {
            return Ok(());
        }
        "http(s) authority 非法"
    } else if let Some(rest) = target
        .strip_prefix("$scheme://")
        .or_else(|| target.strip_prefix("${scheme}://"))
    {
        // 模板里的 `$scheme` 只可能由连接层事实渲染成 http/https；先替换占位符，
        // 对剩余 authority 执行与最终 Location 相同的校验。
        if safe_redirect_target(&format!("https://{rest}")) {
            return Ok(());
        }
        "$scheme authority 非法"
    } else if allow_relative && safe_relative_target(target) {
        return Ok(());
    } else {
        "只允许完整 http(s)://、$scheme:// 或安全相对路径"
    };
    Err(RewriteError(format!("目标 {target:?} 非法: {why}")))
}

/// 最终渲染值是否构成外部跳转；模糊 scheme 不落入内部 URI 分支。
fn is_external_url_target(target: &str) -> bool {
    has_http_scheme(target)
}

/// 相对路径首段不得含冒号，否则浏览器会把它解释为 scheme（`javascript:` 等）。
fn safe_relative_target(location: &str) -> bool {
    if location.is_empty()
        || location.starts_with("//")
        || location.contains('\\')
        || location.chars().any(char::is_whitespace)
        || location.bytes().any(|b| b <= b' ' || b == 0x7f)
    {
        return false;
    }
    let first_segment = location
        .find(['/', '?', '#'])
        .map_or(location, |end| &location[..end]);
    !first_segment.contains(':')
}

/// 外部跳转目标的 authority 安全性校验（与 `xorevia-secure::RedirectHttps` 同口径）。
///
/// `return 302 $scheme://$host$request_uri;` 用客户端 Host 自跳转是 nginx 标准
/// 用法，框架不禁止"合法域名"本身——那是配置责任。这里只挡框架层必须挡的
/// userinfo、控制字符、非法 authority 与任何模糊 scheme。
fn safe_redirect_target(location: &str) -> bool {
    if location.contains('\\')
        || location.chars().any(char::is_whitespace)
        || location.bytes().any(|b| b <= b' ' || b == 0x7f)
    {
        return false;
    }
    if let Some(scheme_len) = http_scheme_len(location) {
        let rest = &location[scheme_len..];
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        return safe_redirect_host(authority);
    }
    safe_relative_target(location)
}

/// authority 只放行 reg-name / 可选数字端口 / 带方括号的 IPv6 字面量。
/// `@`（userinfo 分隔）、控制字符、空格一律拒绝——与 RedirectHttps 的
/// `safe_redirect_host` 逐字同口径。
fn safe_redirect_host(host: &str) -> bool {
    fn reg_name(s: &str) -> bool {
        !s.is_empty()
            && s.bytes().all(|b| {
                b.is_ascii_alphanumeric()
                    || b >= 0x80
                    || matches!(
                        b,
                        b'-' | b'.'
                            | b'_'
                            | b'~'
                            | b'!'
                            | b'$'
                            | b'&'
                            | b'\''
                            | b'('
                            | b')'
                            | b'*'
                            | b'+'
                            | b','
                            | b';'
                            | b'='
                            | b'%'
                    )
            })
    }
    fn port(s: &str) -> bool {
        !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
    }
    if host.is_empty() || host.bytes().any(|b| b <= b' ' || b == 0x7f) {
        return false;
    }
    if let Some(rest) = host.strip_prefix('[') {
        let Some(end) = rest.find(']') else {
            return false;
        };
        if rest[..end].parse::<std::net::Ipv6Addr>().is_err() {
            return false;
        }
        let tail = &rest[end + 1..];
        return tail.is_empty() || (tail.starts_with(':') && port(&tail[1..]));
    }
    if host.contains(':') {
        let mut parts = host.rsplitn(2, ':');
        let p = parts.next().unwrap_or_default();
        let name = parts.next().unwrap_or_default();
        return port(p) && reg_name(name);
    }
    reg_name(host)
}

/// 把请求转成 nginx 变量的求值事实。
fn facts_of(req: &Request) -> Facts {
    let mut facts = Facts::new();
    facts.host = req.host().unwrap_or_default().to_ascii_lowercase();
    facts.uri = req.uri().decoded_path().into_owned();
    facts.request_uri = req.uri().path_and_query();
    facts.query_string = req.uri().query().unwrap_or_default().to_string();
    facts.method = req.method().as_str().to_string();
    facts.protocol = match req.version() {
        xorevia_core::http::Version::Http09 => "HTTP/0.9".to_string(),
        xorevia_core::http::Version::Http10 => "HTTP/1.0".to_string(),
        xorevia_core::http::Version::Http11 => "HTTP/1.1".to_string(),
        xorevia_core::http::Version::Other => "HTTP/1.1".to_string(),
    };
    // $scheme 与代理出站 XFP 共用 `Request::is_secure()`：含可信代理链经 RealIp
    // 还原后留下的 TrustedProxyHop + XFP: https。只看 TlsEstablished 会在 TLS
    // 终止型 LB 部署里把 `return $scheme://$host$uri` 导向明文 Location（M-2）。
    facts.scheme = if req.is_secure() {
        "https".to_string()
    } else {
        "http".to_string()
    };
    facts.headers = req.headers().clone();
    facts.request_vars = req
        .extensions()
        .get::<RequestVars>()
        .cloned()
        .unwrap_or_default();
    facts
}

/// 渲染一条模板（含 `$http_*` 头部变量与 `set` 写入的命名变量）。
fn render(template: &Template, facts: &Facts) -> String {
    template.render(facts, &lookup_of(facts))
}

/// 变量取值闭包：头部变量从请求头拿，命名变量从 `RequestVars` 拿。
///
/// `set $foo` 写的就是 `RequestVars`，所以**所有**渲染路径都必须走这里，
/// 否则 `set` 完的变量在下一条指令里读出来是空串（而不是报错）——
/// 那是最难查的一类静默故障。
fn lookup_of(facts: &Facts) -> impl Fn(&Ref) -> Option<String> + '_ {
    move |r: &Ref| match r {
        Ref::Header { name, sent: false } => facts
            .headers
            .get(name.as_str())
            .map(|v| String::from_utf8_lossy(v).into_owned()),
        Ref::Named(name) => facts.request_vars.get(name).map(|s| s.to_string()),
        _ => None,
    }
}

impl<S> Middleware<S> for Rewrite
where
    S: Clone + Send + Sync + 'static,
{
    fn handle<'a>(&'a self, mut req: Request, next: Next<'a, S>) -> BoxFuture<'a, Response> {
        let this = self.clone();
        std::boxed::Box::pin(async move {
            let mut facts = facts_of(&req);
            match run_chain(&this.directives, &mut req, &mut facts) {
                ChainOutcome::Respond(response) => return *response,
                // `break` / `last` 只影响路由层的再匹配，中间件本身都继续往下走。
                ChainOutcome::Continue | ChainOutcome::Break | ChainOutcome::Last => {}
            }
            next.run(req).await
        })
    }

    fn name(&self) -> &str {
        "Rewrite"
    }
}

/// 跑完一条指令链之后的结果。
enum ChainOutcome {
    /// 没有中止指令：继续交给下一层。
    Continue,
    /// `rewrite … break` / `break`：停止本链，留在当前 location。
    Break,
    /// `rewrite … last`：停止本链，按新 URI 重新匹配 location。
    Last,
    /// 已产出响应（`return` / 外部跳转）。
    Respond(Box<Response>),
}

/// 指令链对**路由**的可见结果（供 `xorevia-location` 的预分发钩子使用）。
#[derive(Debug)]
pub enum RewriteOutcome {
    /// 没有中止：按当前 location 继续。
    Continue,
    /// 停止本链，留在当前 location（`break`）。
    Break,
    /// 停止本链，按新 URI 重新匹配 location（`last`）。
    Last,
    /// 已产出响应（`return` / 外部跳转），不再进入反代。
    Respond(Box<Response>),
}

/// 构造外部跳转响应：先校验 Location 的 authority，不安全则 fail-closed 返回
/// 400（绝不发出可被 userinfo 混淆/CRLF 污染的 Location）。
fn redirect_response(status: StatusCode, location: String) -> Response {
    if safe_redirect_target(&location) {
        Response::builder()
            .status(status)
            .header("location", location)
            .finish()
    } else {
        Response::builder().status(StatusCode::BAD_REQUEST).finish()
    }
}

/// 顺序执行一条指令链。`if` 块会递归调用自己。
fn run_chain(directives: &[Directive], req: &mut Request, facts: &mut Facts) -> ChainOutcome {
    for directive in directives.iter() {
        match directive {
            Directive::Status(status) => {
                return ChainOutcome::Respond(Box::new(
                    Response::builder()
                        .status(StatusCode::from_u16(*status))
                        .finish(),
                ));
            }
            Directive::Response(status, template) => {
                let body = render(template, facts);
                return ChainOutcome::Respond(Box::new(
                    Response::builder()
                        .status(StatusCode::from_u16(*status))
                        .header("content-type", "text/plain")
                        .body(xorevia_core::http::Body::fixed(body.into_bytes())),
                ));
            }
            Directive::RedirectTo(template) => {
                let location = render(template, facts);
                return ChainOutcome::Respond(Box::new(redirect_response(
                    StatusCode::FOUND,
                    location,
                )));
            }
            Directive::Redirect { status, target } => {
                let location = render(target, facts);
                return ChainOutcome::Respond(Box::new(redirect_response(
                    StatusCode::from_u16(*status),
                    location,
                )));
            }
            Directive::Set { name, value } => {
                let rendered = render(value, facts);
                let mut vars = facts.request_vars.clone();
                vars.set(name.clone(), rendered.clone());
                facts.request_vars = vars.clone();
                req.extensions_mut().insert(vars);
            }
            Directive::RegexRewrite {
                regex,
                replacement,
                flag,
            } => {
                let subject = facts.uri.clone();
                let Some(caps) = regex.find(&subject) else {
                    continue;
                };
                let rendered = replacement.render(&caps, facts);
                let external = is_external_url_target(&rendered)
                    || matches!(flag, Flag::Redirect | Flag::Permanent);
                if external {
                    let status = match flag {
                        Flag::Permanent => StatusCode::MOVED_PERMANENTLY,
                        _ => StatusCode::FOUND,
                    };
                    return ChainOutcome::Respond(Box::new(redirect_response(status, rendered)));
                }
                // 内部改写：换掉 URI，后续指令与下游都看新地址
                // 内部改写同样只接受安全相对路径；变量/捕获组可能在渲染后
                // 引入 javascript: 或 https:/ 等模糊形态，必须 fail-closed。
                if !safe_relative_target(&rendered) {
                    return ChainOutcome::Respond(Box::new(
                        Response::builder().status(StatusCode::BAD_REQUEST).finish(),
                    ));
                }
                if let Some(uri) =
                    xorevia_core::http::Uri::parse(bytes::Bytes::copy_from_slice(rendered.as_bytes()))
                {
                    req.set_uri(uri);
                    facts.uri = req.uri().decoded_path().into_owned();
                    facts.request_uri = req.uri().path_and_query();
                    facts.query_string = req.uri().query().unwrap_or_default().to_string();
                }
                if matches!(flag, Flag::Last) {
                    // `last` 在 nginx 里就是内部重定向（重新匹配 location），
                    // 因此打上标记，让 `location ... internal` 的守卫放行。
                    req.extensions_mut()
                        .insert(xorevia_core::context::InternalRedirect);
                    return ChainOutcome::Last;
                }
                if matches!(flag, Flag::Break) {
                    // `break`：留在当前 location，不再匹配新 location，也不跑后续指令。
                    return ChainOutcome::Break;
                }
            }
            Directive::If {
                condition,
                directives,
            } => {
                if condition.test(facts) {
                    match run_chain(directives, req, facts) {
                        ChainOutcome::Continue => {}
                        other => return other,
                    }
                }
            }
            Directive::Break => {
                // 停止本链，留在当前 location。
                return ChainOutcome::Break;
            }
        }
    }
    ChainOutcome::Continue
}

#[cfg(test)]
mod tests {
    use super::*;
    use xorevia_middleware::Endpoint;

    struct Fixed;
    impl Endpoint<()> for Fixed {
        fn call<'a>(&'a self, _req: Request, _state: &'a ()) -> BoxFuture<'a, Response> {
            std::boxed::Box::pin(async move {
                Response::builder()
                    .status(StatusCode::OK)
                    .body(xorevia_core::http::Body::fixed("downstream"))
            })
        }
    }

    async fn run(rw: Rewrite, req: Request) -> Response {
        let chain = vec![rw.layer::<()>()];
        Next::new(&chain, &(), &Fixed).run(req).await
    }

    /// M-2：`$scheme` 与代理出站 XFP 同源。RealIp 还原可信代理链后留下
    /// `TrustedProxyHop`，即使本机是明文、`trust_proxy` 已冻结，`return $scheme://`
    /// 也必须渲染 https，否则会把客户端导向明文 Location。
    #[test]
    fn scheme_follows_trusted_proxy_hop() {
        let mut req = Request::get("/x");
        req.headers_mut().insert("x-forwarded-proto", "https");
        req.extensions_mut()
            .insert(xorevia_core::context::TrustedProxyHop);
        assert_eq!(facts_of(&req).scheme, "https");

        let mut spoofed = Request::get("/x");
        spoofed.headers_mut().insert("x-forwarded-proto", "https");
        assert_eq!(facts_of(&spoofed).scheme, "http");
    }

    /// `return 404;` → 404，空报体。
    #[tokio::test]
    async fn return_status_yields_that_status() {
        let rw = Rewrite::new().status(404).expect("合法");
        let resp = run(rw, Request::get("/x")).await;
        assert_eq!(resp.status().as_u16(), 404);
        assert!(resp.body().as_bytes().unwrap().is_empty());
    }

    /// `return 200 "text";` → 200 + 报体 `text`。
    #[tokio::test]
    async fn return_status_with_text_yields_the_body() {
        let rw = Rewrite::new().response(200, "hello").expect("合法");
        let resp = run(rw, Request::get("/x")).await;
        assert_eq!(resp.status().as_u16(), 200);
        assert_eq!(resp.body().as_bytes(), Some(&b"hello"[..]));
    }

    /// `return https://…` → 302 + `Location`（nginx 的口径：单参数 URL 是 302）。
    #[tokio::test]
    async fn return_url_yields_a_302_with_location() {
        let rw = Rewrite::new()
            .redirect_to_url("https://example.com/new")
            .expect("合法");
        let resp = run(rw, Request::get("/x")).await;
        assert_eq!(resp.status().as_u16(), 302);
        assert_eq!(
            resp.headers().get("location"),
            Some(&b"https://example.com/new"[..])
        );
    }

    /// 回归：`return 302 $scheme://$host$request_uri;` 中 Host 含 userinfo
    /// 混淆（`trusted.example.com@evil.example`）时必须 fail-closed 返回 400，
    /// 绝不发出看着以可信域开头实则跳到 evil.example 的 Location。
    #[tokio::test]
    async fn redirect_rejects_userinfo_confusion_in_host() {
        use xorevia_core::http::HeaderMap;
        let rw = Rewrite::new()
            .redirect_to_url("https://$host/path")
            .expect("合法模板");
        let mut headers = HeaderMap::new();
        headers.insert("host", "trusted.example.com@evil.example");
        let req = Request::build(
            xorevia_core::http::Method::Get,
            "/x",
            headers,
            xorevia_core::http::Body::Empty,
        )
        .expect("请求");
        let resp = run(rw, req).await;
        assert_eq!(resp.status().as_u16(), 400, "混淆 Host 必须 fail-closed");
        assert!(
            resp.headers().get("location").is_none(),
            "不得发出 Location"
        );
    }

    /// 合法 Host 的自跳转仍正常（不破坏 nginx 标准 canonical redirect 用法）。
    #[tokio::test]
    async fn redirect_allows_legit_host() {
        use xorevia_core::http::HeaderMap;
        let rw = Rewrite::new()
            .redirect_to_url("https://$host/path")
            .expect("合法模板");
        let mut headers = HeaderMap::new();
        headers.insert("host", "www.example.com");
        let req = Request::build(
            xorevia_core::http::Method::Get,
            "/x",
            headers,
            xorevia_core::http::Body::Empty,
        )
        .expect("请求");
        let resp = run(rw, req).await;
        assert_eq!(resp.status().as_u16(), 302);
        assert_eq!(
            resp.headers().get("location"),
            Some(&b"https://www.example.com/path"[..])
        );
    }

    /// 第八轮 G-4：`//host` 是协议相对 URL，浏览器按绝对跳转处理。
    ///
    /// 它不含 `://`，修复前会落进"相对跳转"分支被放行 —— 任何把客户端可控
    /// 内容拼进 `Location` 的模板都变成开放重定向。
    #[test]
    fn protocol_relative_redirect_is_rejected() {
        assert!(safe_redirect_target("/new-path"), "普通相对跳转必须放行");
        assert!(safe_redirect_target("new-path"));
        assert!(safe_redirect_target("https://www.example.com/path"));
        assert!(
            !safe_redirect_target("//evil.example/x"),
            "协议相对 URL 必须拒"
        );
        assert!(!safe_redirect_target("/\\evil.example"), "反斜杠形态必须拒");
        assert!(!safe_redirect_target("\\\\evil.example"));
        // 第九轮 R9-1：WHATWG 把 `\` 与 `/` 等价，单前导反斜杠同样能拼出 authority
        assert!(
            !safe_redirect_target("\\/evil.example"),
            "单前导反斜杠必须拒"
        );
        assert!(!safe_redirect_target("\\//evil.example"));
        assert!(
            !safe_redirect_target("https:\\\\evil.example"),
            "没有 :// 但带反斜杠的绝对形态同样必须拒"
        );
    }

    #[test]
    fn ambiguous_scheme_and_authority_targets_are_rejected_at_construction() {
        for target in [
            "javascript:alert(1)",
            "data:text/html,hello",
            "https:/evil.example",
            "https:evil.example",
            "http:///evil.example",
            "//evil.example/path",
            "/\\evil.example",
            "$scheme:evil.example",
            "$scheme:///evil.example",
            "https://example.com\\@evil.example",
            "https://example.com/path\r\nx-injected: yes",
        ] {
            assert!(
                Rewrite::new().redirect(302, target).is_err(),
                "return 302 必须在构造期拒绝 {target:?}"
            );
            assert!(
                Rewrite::new()
                    .rewrite(r"^/old$", target, Flag::None)
                    .is_err(),
                "rewrite 替换必须在构造期拒绝 {target:?}"
            );
        }
        for target in [
            "http://example.com/path",
            "https://example.com/path",
            "HTTPS://example.com/path",
            "$scheme://$host$request_uri",
            "/local/path",
            "local/path?x=1",
        ] {
            Rewrite::new()
                .redirect(302, target)
                .unwrap_or_else(|e| panic!("安全目标 {target:?} 应允许: {e}"));
        }
    }

    #[tokio::test]
    async fn variable_expansion_cannot_introduce_an_ambiguous_redirect_scheme() {
        let rw = Rewrite::new()
            .redirect(302, "$arg_next")
            .expect("安全相对模板");
        for target in ["javascript:alert(1)", "data:text/html,x", "https:/evil"] {
            let resp = run(rw.clone(), Request::get(&format!("/old?next={target}"))).await;
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "{target}");
            assert!(resp.headers().get("location").is_none(), "{target}");
        }
    }

    #[tokio::test]
    async fn internal_rewrite_rejects_ambiguous_variable_expansion() {
        let rw = Rewrite::new()
            .rewrite(r"^/old$", "$arg_next", Flag::Last)
            .expect("安全相对模板");
        for target in ["javascript:alert(1)", "data:text/html,x", "https:/evil"] {
            let resp = run_echo(rw.clone(), Request::get(&format!("/old?next={target}"))).await;
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "{target}");
        }
    }

    /// `set $x v` 写入请求变量，下游能读到。
    #[tokio::test]
    async fn set_writes_a_request_variable() {
        use xorevia_core::context::RequestVars;

        struct Peek;
        impl Endpoint<()> for Peek {
            fn call<'a>(&'a self, req: Request, _state: &'a ()) -> BoxFuture<'a, Response> {
                std::boxed::Box::pin(async move {
                    let value = req
                        .extensions()
                        .get::<RequestVars>()
                        .and_then(|v| v.get("greeting").map(str::to_string))
                        .unwrap_or_default();
                    Response::builder()
                        .status(StatusCode::OK)
                        .body(xorevia_core::http::Body::fixed(value.into_bytes()))
                })
            }
        }

        let rw = Rewrite::new().set("greeting", "hi").expect("合法");
        let chain = vec![rw.layer::<()>()];
        let resp = Next::new(&chain, &(), &Peek).run(Request::get("/x")).await;
        assert_eq!(resp.body().as_bytes(), Some(&b"hi"[..]));
    }

    /// 变量求值：`$request_uri` 等内置变量可用。
    #[tokio::test]
    async fn values_interpolate_nginx_variables() {
        let rw = Rewrite::new()
            .response(200, "$request_method $request_uri")
            .expect("合法");
        let resp = run(rw, Request::get("/a/b?c=1")).await;
        assert_eq!(resp.body().as_bytes(), Some(&b"GET /a/b?c=1"[..]));
    }

    /// `break` → 停止本链，交给下游（而不是返回响应）。
    #[tokio::test]
    async fn break_hands_over_to_the_next_layer() {
        let rw = Rewrite::new().break_();
        let resp = run(rw, Request::get("/x")).await;
        assert_eq!(resp.status().as_u16(), 200);
        assert_eq!(resp.body().as_bytes(), Some(&b"downstream"[..]));
    }

    /// 指令按注册顺序执行；`return` 立即结束请求。
    #[tokio::test]
    async fn directives_run_in_order_and_return_stops_the_chain() {
        let rw = Rewrite::new()
            .set("a", "1")
            .expect("合法")
            .status(418)
            .expect("合法")
            .set("b", "2")
            .expect("合法");
        let resp = run(rw, Request::get("/x")).await;
        assert_eq!(resp.status().as_u16(), 418);
    }

    /// 非法配置必须在**构造期**报错（nginx 的口径）。
    #[test]
    fn invalid_directives_are_rejected_at_construction() {
        assert!(
            Rewrite::new().status(1000).is_err(),
            "状态码 > 999 必须报错"
        );
        assert!(
            Rewrite::new().redirect_to_url("/relative").is_err(),
            "单参数目标既不是 URL 也不是状态码 → 报错"
        );
        assert!(Rewrite::new().set("", "x").is_err(), "变量名不能为空");
        assert!(
            Rewrite::new().response(200, "$no_such_var").is_err(),
            "不认识的变量必须在构造期报错"
        );
    }

    /// `vars()` 列出本链 `set` 的变量名，供下游声明 `$var` 合法。
    #[test]
    fn var_names_are_exposed_for_downstream_declaration() {
        let rw = Rewrite::new()
            .set("a", "1")
            .expect("合法")
            .set("b", "2")
            .expect("合法");
        let mut names = rw.var_names();
        names.sort();
        assert_eq!(names, vec!["a".to_string(), "b".to_string()]);
        // 可直接挂给 `Headers::named`
        let source: Arc<dyn xorevia_vars::NamedSource> = Arc::new(rw.vars());
        assert!(source.is_defined("a"));
        assert!(!source.is_defined("zzz"));
    }

    /// 回显请求路径的终点：用来断言"内部改写真的换了 URI"。
    struct EchoUri;
    impl Endpoint<()> for EchoUri {
        fn call<'a>(&'a self, req: Request, _state: &'a ()) -> BoxFuture<'a, Response> {
            std::boxed::Box::pin(async move {
                Response::builder()
                    .status(StatusCode::OK)
                    .body(xorevia_core::http::Body::fixed(req.uri().path_and_query()))
            })
        }
    }

    async fn run_echo(rw: Rewrite, req: Request) -> Response {
        let chain = vec![rw.layer::<()>()];
        Next::new(&chain, &(), &EchoUri).run(req).await
    }

    /// `rewrite ^/old/(\d+)$ /new/$1 last;` → 下游看到 `/new/42`。
    #[tokio::test]
    async fn regex_rewrite_rewrites_the_uri_with_captures() {
        let rw = Rewrite::new()
            .rewrite(r"^/old/(\d+)$", "/new/$1", Flag::Last)
            .expect("合法");
        let resp = run_echo(rw, Request::get("/old/42")).await;
        assert_eq!(resp.status().as_u16(), 200);
        assert_eq!(resp.body().as_bytes(), Some(&b"/new/42"[..]));
    }

    /// `last` = nginx 内部重定向：下游必须看到 `InternalRedirect` 标记，
    /// 否则 `location ... internal` 会拒绝这条改写后的请求。
    #[tokio::test]
    async fn last_marks_the_request_as_an_internal_redirect() {
        struct EchoMark;
        impl Endpoint<()> for EchoMark {
            fn call<'a>(&'a self, req: Request, _state: &'a ()) -> BoxFuture<'a, Response> {
                std::boxed::Box::pin(async move {
                    let marked = req
                        .extensions()
                        .get::<xorevia_core::context::InternalRedirect>()
                        .is_some();
                    Response::builder()
                        .status(StatusCode::OK)
                        .body(xorevia_core::http::Body::fixed(if marked {
                            "internal"
                        } else {
                            "external"
                        }))
                })
            }
        }
        async fn run_mark(rw: Rewrite, req: Request) -> Response {
            let chain = vec![rw.layer::<()>()];
            Next::new(&chain, &(), &EchoMark).run(req).await
        }

        let chain = Rewrite::new()
            .rewrite(r"^/old$", "/new", Flag::Last)
            .expect("合法");
        let resp = run_mark(chain, Request::get("/old")).await;
        assert_eq!(resp.body().as_bytes(), Some(&b"internal"[..]));

        // `break` 不是内部重定向：不改标记
        let chain = Rewrite::new()
            .rewrite(r"^/old$", "/new", Flag::Break)
            .expect("合法");
        let resp = run_mark(chain, Request::get("/old")).await;
        assert_eq!(resp.body().as_bytes(), Some(&b"external"[..]));
    }

    /// 不匹配时原样透传（正则重写不能无条件改写）。
    #[tokio::test]
    async fn regex_rewrite_leaves_non_matching_uris_alone() {
        let rw = Rewrite::new()
            .rewrite(r"^/old/(\d+)$", "/new/$1", Flag::Last)
            .expect("合法");
        let resp = run_echo(rw, Request::get("/other/x")).await;
        assert_eq!(resp.body().as_bytes(), Some(&b"/other/x"[..]));
    }

    /// 替换串以 `http://` 开头 → 外部跳转 302（**不是**内部改写）。
    #[tokio::test]
    async fn rewrite_to_an_absolute_url_is_a_302() {
        let rw = Rewrite::new()
            .rewrite(r"^/old$", "https://example.com/new", Flag::None)
            .expect("合法");
        let resp = run_echo(rw, Request::get("/old")).await;
        assert_eq!(resp.status().as_u16(), 302);
        assert_eq!(
            resp.headers().get("location"),
            Some(&b"https://example.com/new"[..])
        );
    }

    /// `permanent` → 301。
    #[tokio::test]
    async fn permanent_flag_yields_a_301() {
        let rw = Rewrite::new()
            .rewrite(r"^/old$", "/new", Flag::Permanent)
            .expect("合法");
        let resp = run_echo(rw, Request::get("/old")).await;
        assert_eq!(resp.status().as_u16(), 301);
        assert_eq!(resp.headers().get("location"), Some(&b"/new"[..]));
    }

    /// `redirect` flag 即使目标是相对路径也产外部跳转。
    #[tokio::test]
    async fn redirect_flag_forces_an_external_redirect() {
        let rw = Rewrite::new()
            .rewrite(r"^/old$", "/new", Flag::Redirect)
            .expect("合法");
        let resp = run_echo(rw, Request::get("/old")).await;
        assert_eq!(resp.status().as_u16(), 302);
    }

    /// 引用不存在的捕获组必须在构造期报错（不留"运行期静默空串"）。
    #[tokio::test]
    async fn replacement_referencing_a_missing_group_fails_at_construction() {
        let Err(err) = Rewrite::new().rewrite(r"^/a$", "/b/$2", Flag::None) else {
            panic!("应报错");
        };
        assert!(
            err.0.contains("捕获组"),
            "错误信息应指明捕获组越界：{}",
            err.0
        );
    }

    /// `if ($uri ~ ^/admin) { return 403; }`。
    #[tokio::test]
    async fn if_block_runs_when_the_regex_matches() {
        let rw = Rewrite::new()
            .if_block(
                Condition::matches("$uri", "^/admin", false).expect("合法"),
                |inner| inner.status(403),
            )
            .expect("合法")
            .status(404);
        let resp = run_echo(rw.expect("合法"), Request::get("/admin/x")).await;
        assert_eq!(resp.status().as_u16(), 403);
    }

    /// 条件不成立时块内指令不执行，继续跑后面的指令。
    #[tokio::test]
    async fn if_block_is_skipped_when_the_condition_fails() {
        let rw = Rewrite::new()
            .if_block(
                Condition::matches("$uri", "^/admin", false).expect("合法"),
                |inner| inner.status(403),
            )
            .expect("合法")
            .status(404);
        let resp = run_echo(rw.expect("合法"), Request::get("/public")).await;
        assert_eq!(resp.status().as_u16(), 404, "应落到后续指令");
    }

    /// `~*` 的大写折叠：`$http_user_agent ~* msie` 命中 `MSIE 11`。
    #[tokio::test]
    async fn case_insensitive_condition_folds_ascii() {
        let build = |ci: bool| {
            Rewrite::new()
                .if_block(
                    Condition::matches("$http_user_agent", "msie", ci).expect("合法"),
                    |inner| inner.status(403),
                )
                .expect("合法")
        };
        let mut req = Request::get("/x");
        req.headers_mut()
            .insert("user-agent", "Mozilla/5.0 MSIE 11");
        let resp = run_echo(build(true), req).await;
        assert_eq!(resp.status().as_u16(), 403, "~* 应命中大写");

        let mut req = Request::get("/x");
        req.headers_mut()
            .insert("user-agent", "Mozilla/5.0 MSIE 11");
        let resp = run_echo(build(false), req).await;
        assert_eq!(resp.status().as_u16(), 200, "~ 不应命中大写");
    }

    /// `if ($request_method = POST) { ... }`。
    #[tokio::test]
    async fn equality_condition_compares_strings() {
        let rw = Rewrite::new()
            .if_block(
                Condition::equals("$request_method", "POST").expect("合法"),
                |inner| inner.status(405),
            )
            .expect("合法");
        let resp = run_echo(rw, Request::post_json("/x", "body")).await;
        assert_eq!(resp.status().as_u16(), 405);
        let resp = run_echo(
            Rewrite::new()
                .if_block(
                    Condition::equals("$request_method", "POST").expect("合法"),
                    |inner| inner.status(405),
                )
                .expect("合法"),
            Request::get("/x"),
        )
        .await;
        assert_eq!(resp.status().as_u16(), 200, "GET 不该命中");
    }

    /// `!~` 取反。
    #[tokio::test]
    async fn negated_regex_condition_inverts_the_test() {
        let rw = Rewrite::new()
            .if_block(
                Condition::not_matches("$uri", "^/api/", false).expect("合法"),
                |inner| inner.status(404),
            )
            .expect("合法");
        let resp = run_echo(rw, Request::get("/api/x")).await;
        assert_eq!(resp.status().as_u16(), 200, "命中 /api/ 时 !~ 为假");
        let resp = run_echo(
            Rewrite::new()
                .if_block(
                    Condition::not_matches("$uri", "^/api/", false).expect("合法"),
                    |inner| inner.status(404),
                )
                .expect("合法"),
            Request::get("/web"),
        )
        .await;
        assert_eq!(resp.status().as_u16(), 404, "不命中 /api/ 时 !~ 为真");
    }

    /// `set` 在 `if` 块内写变量，外层指令能读到。
    #[tokio::test]
    async fn set_inside_an_if_block_is_visible_downstream() {
        let rw = Rewrite::new()
            .if_block(
                Condition::matches("$uri", "^/x", false).expect("合法"),
                |inner| inner.set("tag", "hit"),
            )
            .expect("合法")
            .rewrite(r"^/x$", "/y?tag=$tag", Flag::Last)
            .expect("合法");
        let resp = run_echo(rw, Request::get("/x")).await;
        assert_eq!(
            resp.body().as_bytes(),
            Some(&b"/y?tag=hit"[..]),
            "if 块内 set 的变量要能被后续 rewrite 读到"
        );
    }

    /// URI 改写之后 `$uri` 必须跟着变（否则后续指令还在看旧路径）。
    #[tokio::test]
    async fn rewritten_uri_updates_the_facts() {
        let rw = Rewrite::new()
            .rewrite(r"^/a$", "/b", Flag::None)
            .expect("合法")
            .if_block(Condition::equals("$uri", "/b").expect("合法"), |inner| {
                inner.status(204)
            })
            .expect("合法");
        let resp = run_echo(rw, Request::get("/a")).await;
        assert_eq!(
            resp.status().as_u16(),
            204,
            "改写后 $uri 应为 /b，if 条件应成立"
        );
    }
}
