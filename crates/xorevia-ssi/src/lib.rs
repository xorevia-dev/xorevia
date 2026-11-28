//! # xorevia-ssi —— SSI 安全子集
//!
//! 支持：
//! - `<!--# include virtual="/fragment.html" -->`
//! - `<!--# include file="relative.html" -->`（相对当前文件所在目录，仍受根目录约束）
//! - `<!--# echo var="uri" -->`，默认 HTML entity 转义，可带 `default=`
//! - `<!--# set var="name" value="$uri-x" -->`
//! - `<!--# if expr="..." -->` / `elif` / `else` / `endif`（可嵌套）
//!
//! `if` 的表达式子集与 nginx 的 SSI 条件同形：`=`、`!=`、`~`、`!~`、`!`、
//! `&&`、`||`、括号，以及"变量非空且不是 `0`"的真值判断。正则使用本仓自带的
//! [`xorevia_regex`]（零第三方依赖）。
//!
//! 模块指令的对应关系：`ssi_types` → [`Ssi::types`]（默认 `text/html`）、
//! `ssi_value_length` → [`Ssi::value_length`]（默认 256 字节）、
//! `ssi_silent_errors` → [`Ssi::silent_errors`]（默认关，出错 500；打开后原样返回）。
//!
//! - `<!--# config errmsg="..." timefmt="..." -->`：`errmsg` 是**单条指令失败**时就地
//!   替换的文本（nginx 默认会把错误写进页面；本仓未配置时仍返回 500，更保守）；
//!   `timefmt` 决定 `$date_local` / `$date_gmt` 的格式（默认与 nginx 相同：
//!   `"%A, %d-%b-%Y %H:%M:%S %Z"`，支持常用 strftime 转换符）。
//! - `<!--# block name="x" -->…<!--# endblock -->`：把块内**渲染结果**存进变量 `x`
//!   而不输出（nginx 1.5.24 起标记为废弃，语义保留；可嵌套）。
//!
//! 只处理无 `Content-Encoding` 的 `Body::Fixed` 文本响应。未识别的指令返回 500，
//! 绝不原样执行或静默吞掉。include 路径经过段级校验与 canonicalize 根目录复核，
//! 递归深度和输出大小都有上限。

use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use xorevia_core::context::{BoxFuture, PeerInfo, RequestIdValue, TlsEstablished};
use xorevia_core::http::headers::KnownHeader;
use xorevia_core::http::{Body, Request, Response};
use xorevia_core::util::addr::normalize_mapped;
use xorevia_core::util::clock;
use xorevia_middleware::{Middleware, Next};
use xorevia_regex::Regex;
use xorevia_vars::{Facts, Ref, parse_ref};

/// 单个 include 文件的字节上限。
///
/// `max_output` 与递归深度检查都发生在"整体读入 + 渲染"之后；SSI 根与
/// 可写入口（DAV/上传目录）同根时，没有这个预检就能用一条
/// `include virtual` 反复把任意大文件全量拉进内存。
const MAX_INCLUDE_BYTES: u64 = 16 * 1024 * 1024;
/// 所有嵌套 include 的源字节与渲染复制共享的累计内存预算。
const MAX_SSI_MEMORY_BYTES: usize = 32 * 1024 * 1024;

/// 一次渲染共享的输出/内存账本。include 读取前先按源文件大小预占输出额度，
/// 读取完成即释放这部分预占，改由实际输出逐段计费；嵌套 include 因此不会
/// 各自复制一份 max_output，也不会在读取之后才发现输出超限。
struct RenderBudget {
    remaining_output: usize,
    memory_spent: usize,
    max_memory: usize,
}

impl RenderBudget {
    fn new(max_output: usize) -> Self {
        Self {
            remaining_output: max_output,
            memory_spent: 0,
            max_memory: max_output
                .saturating_mul(2)
                .clamp(1024, MAX_SSI_MEMORY_BYTES),
        }
    }

    fn reserve_include(&mut self, size: usize) -> Result<(), SsiError> {
        if size > self.remaining_output {
            return Err(budget_error("include 源文件超过剩余输出预算"));
        }
        self.charge_memory(size)?;
        self.remaining_output -= size;
        Ok(())
    }

    fn restore_include_output(&mut self, size: usize) {
        self.remaining_output = self.remaining_output.saturating_add(size);
    }

    fn charge_memory(&mut self, size: usize) -> Result<(), SsiError> {
        self.memory_spent = self
            .memory_spent
            .checked_add(size)
            .ok_or_else(|| budget_error("SSI 内存预算溢出"))?;
        if self.memory_spent > self.max_memory {
            return Err(budget_error("SSI 内存超过上限"));
        }
        Ok(())
    }

    fn emit(&mut self, size: usize) -> Result<(), SsiError> {
        if size > self.remaining_output {
            return Err(budget_error("SSI 输出超过上限"));
        }
        self.charge_memory(size)?;
        self.remaining_output -= size;
        Ok(())
    }
}

fn budget_error(message: &str) -> SsiError {
    SsiError(format!("SSI 预算超限: {message}"))
}

impl SsiError {
    fn is_budget_exceeded(&self) -> bool {
        self.0.starts_with("SSI 预算超限:")
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SsiError(pub String);

impl fmt::Display for SsiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SSI 错误: {}", self.0)
    }
}

impl std::error::Error for SsiError {}

#[derive(Clone)]
pub struct Ssi {
    root: Arc<PathBuf>,
    max_depth: usize,
    max_output: usize,
    /// 参与 SSI 处理的 MIME 类型（nginx `ssi_types`，默认只有 `text/html`）
    types: Vec<String>,
    /// 单个变量值的最大字节数（nginx `ssi_value_length`，默认 256）
    value_length: usize,
    /// 出错时是否放过原响应（nginx `ssi_silent_errors`）
    silent_errors: bool,
}

impl fmt::Debug for Ssi {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ssi")
            .field("root", &self.root)
            .field("max_depth", &self.max_depth)
            .field("max_output", &self.max_output)
            .field("types", &self.types)
            .field("value_length", &self.value_length)
            .field("silent_errors", &self.silent_errors)
            .finish()
    }
}

impl Ssi {
    pub fn new(root: impl AsRef<Path>) -> Result<Ssi, SsiError> {
        let root = std::fs::canonicalize(root.as_ref())
            .map_err(|e| SsiError(format!("SSI 根目录不可用: {e}")))?;
        Ok(Ssi {
            root: Arc::new(root),
            max_depth: 8,
            max_output: 8 * 1024 * 1024,
            types: vec!["text/html".to_string()],
            value_length: 256,
            silent_errors: false,
        })
    }

    pub fn max_depth(mut self, depth: usize) -> Ssi {
        self.max_depth = depth.max(1);
        self
    }

    pub fn max_output(mut self, bytes: usize) -> Ssi {
        self.max_output = bytes.max(1024);
        self
    }

    /// 参与 SSI 处理的 MIME 类型（nginx `ssi_types`）。
    ///
    /// 只比较 `Content-Type` 的分号前部分，大小写不敏感；空列表退回默认的
    /// `text/html`（避免"一个都不配"变成静默关闭）。
    pub fn types(mut self, types: &[&str]) -> Ssi {
        let list: Vec<String> = types
            .iter()
            .map(|t| t.trim().to_ascii_lowercase())
            .filter(|t| !t.is_empty())
            .collect();
        if !list.is_empty() {
            self.types = list;
        }
        self
    }

    /// 单个变量值的最大字节数（nginx `ssi_value_length`，默认 256）。
    ///
    /// 截断落在字符边界上，不会把 UTF-8 切成半个字符。
    pub fn value_length(mut self, bytes: usize) -> Ssi {
        self.value_length = bytes.max(1);
        self
    }

    /// 出错时是否原样返回原响应（nginx `ssi_silent_errors`）。
    ///
    /// nginx 的 `on` 是不输出页内错误串；本仓默认（`false`）直接 500，
    /// 打开后连 500 也不返回，保持原响应——比 nginx 更保守，但同样"不猜"。
    pub fn silent_errors(mut self, yes: bool) -> Ssi {
        self.silent_errors = yes;
        self
    }

    pub fn layer<S: Clone + Send + Sync + 'static>(self) -> Arc<dyn Middleware<S>> {
        Arc::new(self)
    }

    fn render(&self, input: &str, facts: &Facts, depth: usize) -> Result<String, SsiError> {
        let mut scope = Scope::new(self.value_length);
        let mut budget = RenderBudget::new(self.max_output);
        budget.charge_memory(input.len())?;
        self.render_in(input, facts, depth, None, &mut scope, &mut budget)
    }

    fn render_in(
        &self,
        input: &str,
        facts: &Facts,
        depth: usize,
        base: Option<&Path>,
        scope: &mut Scope,
        budget: &mut RenderBudget,
    ) -> Result<String, SsiError> {
        if depth > self.max_depth {
            return Err(SsiError("include 递归深度超限".into()));
        }
        let mut out = String::new();
        let mut frames: Vec<Cond> = Vec::new();
        // `block` 的捕获栈：`(变量名, 已渲染内容)`。栈顶不为空时，输出改写入栈顶，
        // 到达 `endblock` 才把内容存成变量（块本身不对外输出）。
        let mut captures: Vec<(String, String)> = Vec::new();
        let mut pos = 0;
        while let Some(rel) = input[pos..].find("<!--#") {
            let start = pos + rel;
            if active(&frames) {
                emit(&mut out, &mut captures, &input[pos..start], budget)?;
            }
            let body_start = start + 5;
            let Some(end_rel) = input[body_start..].find("-->") else {
                return Err(SsiError("SSI 指令缺少 -->".into()));
            };
            let end = body_start + end_rel;
            let directive = input[body_start..end].trim();
            let (name, attrs) = parse_directive(directive)?;
            match name.as_str() {
                "if" => {
                    let parent = active(&frames);
                    let expr = attrs
                        .get("expr")
                        .ok_or_else(|| SsiError("if 缺少 expr".into()))?;
                    // 父级已不成立时不再求值：死分支里的未知变量不应让整页 500。
                    let cond = if parent {
                        eval_expr(expr, scope, facts)?
                    } else {
                        false
                    };
                    frames.push(Cond {
                        parent,
                        taken: parent && cond,
                        active: parent && cond,
                        else_seen: false,
                    });
                }
                "elif" => {
                    let Some(top) = frames.last_mut() else {
                        return Err(SsiError("elif 没有对应的 if".into()));
                    };
                    if top.else_seen {
                        return Err(SsiError("elif 不能出现在 else 之后".into()));
                    }
                    if top.parent && !top.taken {
                        let expr = attrs
                            .get("expr")
                            .ok_or_else(|| SsiError("elif 缺少 expr".into()))?;
                        if eval_expr(expr, scope, facts)? {
                            top.taken = true;
                            top.active = true;
                        } else {
                            top.active = false;
                        }
                    } else {
                        top.active = false;
                    }
                }
                "else" => {
                    let Some(top) = frames.last_mut() else {
                        return Err(SsiError("else 没有对应的 if".into()));
                    };
                    if top.else_seen {
                        return Err(SsiError("同一个 if 里出现了两个 else".into()));
                    }
                    top.else_seen = true;
                    top.active = top.parent && !top.taken;
                    top.taken = true;
                }
                "endif" => {
                    if frames.pop().is_none() {
                        return Err(SsiError("endif 没有对应的 if".into()));
                    }
                }
                "block" => {
                    if active(&frames) {
                        let name = attrs
                            .get("name")
                            .ok_or_else(|| SsiError("block 缺少 name".into()))?;
                        let name = checked_var_name(name)?;
                        if captures.len() >= 8 {
                            return Err(SsiError("block 嵌套层数过多".into()));
                        }
                        captures.push((name.to_string(), String::new()));
                    }
                }
                "endblock" => {
                    if active(&frames) {
                        let Some((name, value)) = captures.pop() else {
                            return Err(SsiError("endblock 没有对应的 block".into()));
                        };
                        let value = clamp_value(value, scope.max_value);
                        scope.vars.insert(name, value);
                    }
                }
                _ => {
                    if active(&frames) {
                        match self.execute(&name, &attrs, facts, depth, base, scope, budget) {
                            Ok(text) => emit(&mut out, &mut captures, &text, budget)?,
                            // `config errmsg`：单条指令失败就地替换成配置的文本，
                            // 页面其余部分照常渲染（nginx 的默认行为；本仓未配置时
                            // 仍是 500，宁可让问题暴露也不静默写错页）。
                            Err(e) => match &scope.errmsg {
                                Some(msg) if !e.is_budget_exceeded() => {
                                    emit(&mut out, &mut captures, msg, budget)?
                                }
                                _ => return Err(e),
                            },
                        }
                        if out.len() > self.max_output
                            || captures
                                .last()
                                .is_some_and(|(_, v)| v.len() > self.max_output)
                        {
                            return Err(SsiError("SSI 输出超过上限".into()));
                        }
                    }
                }
            }
            pos = end + 3;
        }
        if active(&frames) {
            emit(&mut out, &mut captures, &input[pos..], budget)?;
        }
        if !frames.is_empty() {
            return Err(SsiError("if 块缺少 endif".into()));
        }
        if !captures.is_empty() {
            return Err(SsiError("block 缺少 endblock".into()));
        }
        if out.len() > self.max_output {
            return Err(SsiError("SSI 输出超过上限".into()));
        }
        Ok(out)
    }

    // SSI 指令的执行上下文天然就是这 7 项（指令名/属性/事实/深度/基准目录/
    // 作用域/渲染预算）——打包成 struct 只会把 match 分支里的取参变长，
    // 属于为 lint 而改形状（clippy 1.100 起 8 参告警）。
    #[allow(clippy::too_many_arguments)]
    fn execute(
        &self,
        name: &str,
        attrs: &BTreeMap<String, String>,
        facts: &Facts,
        depth: usize,
        base: Option<&Path>,
        scope: &mut Scope,
        budget: &mut RenderBudget,
    ) -> Result<String, SsiError> {
        match name {
            "include" => {
                if let Some(path) = attrs.get("virtual") {
                    let (content, dir) = self.read_virtual(path, budget)?;
                    self.render_in(&content, facts, depth + 1, Some(&dir), scope, budget)
                } else if let Some(path) = attrs.get("file") {
                    let (content, dir) = self.read_relative(base, path, budget)?;
                    self.render_in(&content, facts, depth + 1, Some(&dir), scope, budget)
                } else {
                    Err(SsiError("include 需要 virtual 或 file".into()))
                }
            }
            "echo" => {
                let var = attrs
                    .get("var")
                    .ok_or_else(|| SsiError("echo 缺少 var".into()))?;
                let mut value = lookup(var, scope, facts)?;
                // nginx 的 `default` 只在变量为空时生效。
                if value.is_empty()
                    && let Some(default) = attrs.get("default")
                {
                    value = expand(default, scope, facts)?;
                }
                if attrs.get("encoding").is_some_and(|v| v == "none") {
                    Ok(value)
                } else {
                    Ok(html_escape(&value))
                }
            }
            "set" => {
                let var = attrs
                    .get("var")
                    .ok_or_else(|| SsiError("set 缺少 var".into()))?;
                let value = attrs
                    .get("value")
                    .ok_or_else(|| SsiError("set 缺少 value".into()))?;
                let name = checked_var_name(var)?;
                let value = expand(value, scope, facts)?;
                scope.vars.insert(name.to_string(), value);
                Ok(String::new())
            }
            // `config`：只接受 nginx 定义的两个参数；拼错的参数必须报错，
            // 否则"写了 timefmt 却打错"会静默无效。
            "config" => {
                if attrs.is_empty() {
                    return Err(SsiError("config 至少需要一个参数".into()));
                }
                for key in attrs.keys() {
                    if !matches!(key.as_str(), "errmsg" | "timefmt") {
                        return Err(SsiError(format!("config 不支持参数 {key:?}")));
                    }
                }
                if let Some(msg) = attrs.get("errmsg") {
                    scope.errmsg = Some(msg.clone());
                }
                if let Some(fmt) = attrs.get("timefmt") {
                    scope.timefmt = Some(fmt.clone());
                }
                Ok(String::new())
            }
            other => Err(SsiError(format!("不支持的 SSI 指令: {other}"))),
        }
    }

    fn read_virtual(&self, path: &str, budget: &mut RenderBudget) -> Result<(String, PathBuf), SsiError> {
        if !path.starts_with('/') {
            return Err(SsiError(format!("include virtual 必须以 / 开头: {path:?}")));
        }
        let rel = path.trim_start_matches('/');
        if rel.is_empty() {
            return Err(SsiError("include 路径不能是根目录".into()));
        }
        self.read_checked(self.root.join(rel), path, budget)
    }

    fn read_relative(
        &self,
        base: Option<&Path>,
        path: &str,
        budget: &mut RenderBudget,
    ) -> Result<(String, PathBuf), SsiError> {
        if path.is_empty()
            || path.starts_with('/')
            || path
                .split('/')
                .any(|s| s.is_empty() || s == "." || s == "..")
        {
            return Err(SsiError(format!("include file 路径非法: {path:?}")));
        }
        let base = base.unwrap_or(self.root.as_path());
        self.read_checked(base.join(path), path, budget)
    }

    /// 读取并复核路径：段级非法字符、NUL、反斜杠与 `..` 在入口就拒绝；
    /// canonicalize 后打开普通文件句柄，再次复核根边界与对象身份，并在读取
    /// 前从共享输出预算预占源文件大小。
    fn read_checked(
        &self,
        joined: PathBuf,
        label: &str,
        budget: &mut RenderBudget,
    ) -> Result<(String, PathBuf), SsiError> {
        if label.contains('\0')
            || label.bytes().any(|b| b == b'\\')
            || label
                .split('/')
                .filter(|s| !s.is_empty())
                .any(|s| !xorevia_core::util::str::safe_path_segment(s))
        {
            return Err(SsiError(format!("include 路径非法: {label:?}")));
        }
        let real = std::fs::canonicalize(&joined)
            .map_err(|e| SsiError(format!("include 文件不可用 {label}: {e}")))?;
        if !real.starts_with(self.root.as_path()) {
            return Err(SsiError(format!("include 逃出根目录: {label:?}")));
        }
        let mut file = open_include_file(&real, self.root.as_path())
            .map_err(|e| SsiError(format!("include 文件打开失败 {label}: {e}")))?;
        let size = file
            .metadata()
            .map_err(|e| SsiError(format!("include 文件不可用 {label}: {e}")))?
            .len();
        if size > MAX_INCLUDE_BYTES {
            return Err(SsiError(format!(
                "include 文件超过 {MAX_INCLUDE_BYTES} 字节上限: {label}"
            )));
        }
        let size = usize::try_from(size)
            .map_err(|_| budget_error("include 文件大小超出平台可表示范围"))?;
        budget.reserve_include(size)?;
        // 预占只用于“读取前否决”，读取完成后立即释放；随后嵌套渲染按实际
        // 输出共享同一账本，不会把合法的短输出误判成超限。
        let read_result = (|| {
            use std::io::Read;
            let mut bytes = Vec::with_capacity(size);
            (&mut file)
                .take(size as u64 + 1)
                .read_to_end(&mut bytes)
                .map_err(|e| SsiError(format!("include 文件读取失败 {label}: {e}")))?;
            if bytes.len() > size {
                return Err(budget_error("include 文件读取期间增长"));
            }
            String::from_utf8(bytes)
                .map_err(|_| SsiError(format!("include 文件不是可读 UTF-8: {label}")))
        })();
        budget.restore_include_output(size);
        let content = read_result?;
        let dir = real
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| self.root.as_path().to_path_buf());
        Ok((content, dir))
    }
}

/// 打开 include 的普通文件句柄，并在读取前复核 canonical 路径、根边界与
/// 对象身份；Windows 最终 reparse point 不跟随，Unix 比对 `dev/ino`。
fn open_include_file(path: &Path, root: &Path) -> std::io::Result<std::fs::File> {
    let root_now = root.canonicalize()?;
    if root_now != root || !root_now.is_dir() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "SSI 根边界发生变化",
        ));
    }
    let real = path.canonicalize()?;
    if real != path || !real.starts_with(root) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "SSI include 越界",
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
    if !opened.is_file()
        || opened.file_type().is_symlink()
        || std::fs::symlink_metadata(path)?.file_type().is_symlink()
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "SSI include 不是普通文件",
        ));
    }
    let real_after = path.canonicalize()?;
    if real_after != real || !real_after.starts_with(root) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "SSI include 打开期间越界",
        ));
    }
    let current = std::fs::metadata(&real_after)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if opened.dev() != current.dev() || opened.ino() != current.ino() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "SSI include 打开期间被替换",
            ));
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
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "SSI include 打开期间可能被替换",
            ));
        }
    }
    Ok(file)
}

impl<S> Middleware<S> for Ssi
where
    S: Clone + Send + Sync + 'static,
{
    fn handle<'a>(&'a self, req: Request, next: Next<'a, S>) -> BoxFuture<'a, Response> {
        std::boxed::Box::pin(async move {
            let mut facts = facts_of(&req);
            let mut resp = next.run(req).await;
            // `$request_filename` 由静态引擎写在**响应扩展**里（值在内容阶段才确定）
            if let Some(name) = resp
                .extensions()
                .get::<xorevia_core::context::RequestFilename>()
            {
                facts.request_filename = name.0.clone();
            }
            let status = resp.status().as_u16();
            if status < 200 || status == 204 || status == 304 {
                return resp;
            }
            if resp.headers().get(KnownHeader::ContentEncoding).is_some() {
                return resp;
            }
            // `ssi_types`：只比 Content-Type 的分号前部分（essence），大小写不敏感。
            let selected = resp
                .headers()
                .get(KnownHeader::ContentType)
                .and_then(|v| std::str::from_utf8(v).ok())
                .is_some_and(|v| {
                    v.split(';')
                        .next()
                        .is_some_and(|m| self.types.iter().any(|t| t == m.trim()))
                });
            if !selected {
                return resp;
            }
            let Some(body) = resp.body().as_bytes() else {
                return resp;
            };
            let Ok(text) = std::str::from_utf8(body) else {
                return resp;
            };
            match self.render(text, &facts, 0) {
                Ok(rendered) => {
                    *resp.body_mut() = Body::fixed(rendered);
                    resp.headers_mut().remove(KnownHeader::ContentLength);
                    resp.headers_mut().remove(KnownHeader::AcceptRanges);
                    resp.headers_mut().remove(KnownHeader::Etag);
                    resp.headers_mut().remove(KnownHeader::LastModified);
                    resp
                }
                // `ssi_silent_errors on`：不把处理失败暴露给客户端，保持原响应。
                Err(_) if self.silent_errors => resp,
                Err(e) => xorevia_core::http::response::IntoResponse::into_response(
                    xorevia_core::error::AppError::Internal(e.to_string()),
                ),
            }
        })
    }

    fn name(&self) -> &str {
        "Ssi"
    }
}

/// 一个输入文件里的条件栈帧。
struct Cond {
    /// 外层是否成立（父级条件全为真）
    parent: bool,
    /// 本链是否已经选中过分支（elif/else 不再生效）
    taken: bool,
    /// 当前分支是否应输出
    active: bool,
    /// 同一层是否出现过 else
    else_seen: bool,
}

fn active(frames: &[Cond]) -> bool {
    frames.last().is_none_or(|f| f.active)
}

/// 输出一段文本：`block` 捕获栈非空时写进栈顶，否则正常输出。
fn emit(
    out: &mut String,
    captures: &mut [(String, String)],
    text: &str,
    budget: &mut RenderBudget,
) -> Result<(), SsiError> {
    budget.emit(text.len())?;
    match captures.last_mut() {
        Some((_, buf)) => buf.push_str(text),
        None => out.push_str(text),
    }
    Ok(())
}

/// `set` / `block` 的变量名：去掉 `$` 后只允许 `[A-Za-z0-9_]`。
fn checked_var_name(raw: &str) -> Result<&str, SsiError> {
    let name = raw.trim().trim_start_matches('$');
    if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return Err(SsiError(format!("SSI 变量名非法: {raw:?}")));
    }
    Ok(name)
}

/// SSI 变量作用域。`set` / `block` 写入这里；`echo` / 表达式先查这里，再回落到 `xorevia-vars`。
struct Scope {
    vars: BTreeMap<String, String>,
    /// 单值上限（`ssi_value_length`）；比较与输出共用同一口径。
    max_value: usize,
    /// `config errmsg`：设置后，单条指令失败就地替换成这段文本（nginx 语义）
    errmsg: Option<String>,
    /// `config timefmt`：`$date_local` / `$date_gmt` 的 strftime 格式
    timefmt: Option<String>,
}

impl Scope {
    fn new(max_value: usize) -> Scope {
        Scope {
            vars: BTreeMap::new(),
            max_value,
            errmsg: None,
            timefmt: None,
        }
    }
}

/// 按字节上限截断，且只在字符边界落刀（String 必须是合法 UTF-8）。
fn clamp_value(value: String, max: usize) -> String {
    if value.len() <= max {
        return value;
    }
    let mut end = max;
    while end > 0 && !value.is_char_boundary(end) {
        end -= 1;
    }
    value[..end].to_string()
}

fn parse_directive(input: &str) -> Result<(String, BTreeMap<String, String>), SsiError> {
    let text = input.trim();
    let name_end = text.find(char::is_whitespace).unwrap_or(text.len());
    let name = text[..name_end].to_string();
    if name.is_empty() {
        return Err(SsiError("空 SSI 指令".into()));
    }
    let mut attrs = BTreeMap::new();
    let mut rest = text[name_end..].trim_start();
    while !rest.is_empty() {
        let Some((key, after)) = rest.split_once('=') else {
            return Err(SsiError(format!("SSI 属性非法: {rest:?}")));
        };
        let key = key.trim();
        if key.is_empty()
            || !key
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
        {
            return Err(SsiError(format!("SSI 属性名非法: {key:?}")));
        }
        rest = after.trim_start();
        let value;
        if let Some(quoted) = rest.strip_prefix('"') {
            let mut out = String::new();
            let mut escaped = false;
            let mut consumed = 0;
            let mut closed = false;
            for (i, c) in quoted.char_indices() {
                consumed = i + c.len_utf8();
                if escaped {
                    out.push(c);
                    escaped = false;
                    continue;
                }
                match c {
                    '\\' => escaped = true,
                    '"' => {
                        closed = true;
                        break;
                    }
                    _ => out.push(c),
                }
            }
            if !closed {
                return Err(SsiError("SSI 属性值缺少右引号".into()));
            }
            value = out;
            rest = quoted[consumed..].trim_start();
        } else {
            let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
            value = rest[..end].to_string();
            rest = rest[end..].trim_start();
        }
        attrs.insert(key.to_string(), value);
    }
    Ok((name, attrs))
}

/// 查一个 SSI/nginx 变量：`set` 的本地作用域优先，其次 `xorevia-vars` 的请求事实。
fn lookup(name: &str, scope: &Scope, facts: &Facts) -> Result<String, SsiError> {
    let bare = name.trim().trim_start_matches('$');
    if let Some(value) = scope.vars.get(bare) {
        return Ok(clamp_value(value.clone(), scope.max_value));
    }
    // `date_local` / `date_gmt` 不来自 `xorevia-vars`：它们的格式由 `config timefmt`
    // 决定（nginx 的 SSI 在请求内维护这个格式串），因此在这里直接求值。
    if let Some(value) = date_variable(bare, scope, facts) {
        return Ok(clamp_value(value, scope.max_value));
    }
    let r: Ref = parse_ref(bare).map_err(|e| SsiError(e.to_string()))?;
    match &r {
        Ref::Builtin(_) | Ref::Arg(_) | Ref::Header { .. } | Ref::Cookie(_) => {
            Ok(clamp_value(facts.value_of(&r), scope.max_value))
        }
        Ref::Named(_) => Err(SsiError(format!("SSI 变量未定义: ${bare}"))),
    }
}

/// 展开值里的 `$name` / `${name}`。未知变量是错误，不静默变空串。
fn expand(input: &str, scope: &Scope, facts: &Facts) -> Result<String, SsiError> {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '$' {
            out.push(c);
            continue;
        }
        if chars.peek() == Some(&'$') {
            chars.next();
            out.push('$');
            continue;
        }
        let mut name = String::new();
        if chars.peek() == Some(&'{') {
            chars.next();
            loop {
                match chars.next() {
                    Some('}') => break,
                    Some(n) => name.push(n),
                    None => return Err(SsiError("${...} 缺少右花括号".into())),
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
            out.push('$');
            continue;
        }
        out.push_str(&lookup(&name, scope, facts)?);
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// `config timefmt` 与 `$date_local` / `$date_gmt`
// ---------------------------------------------------------------------------

/// nginx SSI 的默认 `timefmt`（`config timefmt` 未设置时使用）。
const DEFAULT_TIMEFMT: &str = "%A, %d-%b-%Y %H:%M:%S %Z";

const WEEKDAYS: [&str; 7] = [
    "Sunday",
    "Monday",
    "Tuesday",
    "Wednesday",
    "Thursday",
    "Friday",
    "Saturday",
];
const WEEKDAYS_ABBR: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
const MONTH_NAMES: [&str; 12] = [
    "January",
    "February",
    "March",
    "April",
    "May",
    "June",
    "July",
    "August",
    "September",
    "October",
    "November",
    "December",
];
const MONTH_ABBRS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];
/// 每月之前的天数（非闰年，0 基）。
const DAYS_BEFORE: [u32; 12] = [0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334];

fn date_variable(name: &str, scope: &Scope, facts: &Facts) -> Option<String> {
    let gmt = match name {
        "date_local" => false,
        "date_gmt" => true,
        _ => return None,
    };
    let fmt = scope.timefmt.as_deref().unwrap_or(DEFAULT_TIMEFMT);
    Some(strftime(fmt, facts.now_secs, facts.tz_offset_secs, gmt))
}

/// 常用 strftime 转换符的子集（nginx 借 C 库实现，这里不引 libc/chrono）。
///
/// 不认识的转换符原样保留（`%x`），绝不猜；`%Z` 在本地时间下输出数字偏移
/// （`+08:00`），因为本仓没有时区名数据库——比瞎编一个 `CST` 诚实。
fn strftime(fmt: &str, now_secs: i64, tz_offset_secs: i32, gmt: bool) -> String {
    let secs = if gmt {
        now_secs
    } else {
        now_secs + i64::from(tz_offset_secs)
    };
    let (year, month, day, hour, min, sec) = xorevia_vars::civil_from_unix(secs);
    let days = secs.div_euclid(86_400);
    // 1970-01-01 是星期四：0 = Sunday
    let wday = (days + 4).rem_euclid(7) as usize;
    let yday = {
        let mut d = DAYS_BEFORE[(month - 1) as usize] + day - 1;
        if month > 2 && is_leap(year) {
            d += 1;
        }
        d
    };
    let (sign, off) = if gmt {
        ("+", 0)
    } else if tz_offset_secs < 0 {
        ("-", -tz_offset_secs / 60)
    } else {
        ("+", tz_offset_secs / 60)
    };
    let mut out = String::with_capacity(fmt.len() * 2);
    let mut chars = fmt.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '%' {
            out.push(c);
            continue;
        }
        let Some(spec) = chars.next() else {
            out.push('%');
            break;
        };
        match spec {
            'a' => out.push_str(WEEKDAYS_ABBR[wday]),
            'A' => out.push_str(WEEKDAYS[wday]),
            'b' | 'h' => out.push_str(MONTH_ABBRS[(month - 1) as usize]),
            'B' => out.push_str(MONTH_NAMES[(month - 1) as usize]),
            'd' => out.push_str(&format!("{day:02}")),
            'e' => out.push_str(&format!("{day:2}")),
            'H' => out.push_str(&format!("{hour:02}")),
            'I' => {
                let h12 = if hour % 12 == 0 { 12 } else { hour % 12 };
                out.push_str(&format!("{h12:02}"));
            }
            'j' => out.push_str(&format!("{:03}", yday + 1)),
            'm' => out.push_str(&format!("{month:02}")),
            'M' => out.push_str(&format!("{min:02}")),
            'p' => out.push_str(if hour < 12 { "AM" } else { "PM" }),
            'S' => out.push_str(&format!("{sec:02}")),
            'U' => out.push_str(&format!("{:02}", (yday + 7 - wday as u32) / 7)),
            'w' => out.push_str(&wday.to_string()),
            'W' => {
                let monday_first = ((wday + 6) % 7) as u32;
                out.push_str(&format!("{:02}", (yday + 7 - monday_first) / 7));
            }
            'y' => out.push_str(&format!("{:02}", year.rem_euclid(100))),
            'Y' => out.push_str(&format!("{year:04}")),
            'Z' => {
                if gmt {
                    out.push_str("GMT");
                } else {
                    out.push_str(&format!("{sign}{:02}:{:02}", off / 60, off % 60));
                }
            }
            'z' => out.push_str(&format!("{sign}{:02}{:02}", off / 60, off % 60)),
            '%' => out.push('%'),
            other => {
                out.push('%');
                out.push(other);
            }
        }
    }
    out
}

fn is_leap(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

fn html_escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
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

// ---------------------------------------------------------------------------
// if 表达式
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
enum Tok {
    LParen,
    RParen,
    Not,
    And,
    Or,
    Eq,
    Ne,
    Match,
    NotMatch,
    Word(String),
}

fn tokenize(input: &str) -> Result<Vec<Tok>, SsiError> {
    let chars: Vec<char> = input.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c.is_whitespace() {
            i += 1;
            continue;
        }
        match c {
            '(' => {
                out.push(Tok::LParen);
                i += 1;
            }
            ')' => {
                out.push(Tok::RParen);
                i += 1;
            }
            '&' => {
                if chars.get(i + 1) == Some(&'&') {
                    out.push(Tok::And);
                    i += 2;
                } else {
                    return Err(SsiError("表达式里的 `&` 必须是 `&&`".into()));
                }
            }
            '|' => {
                if chars.get(i + 1) == Some(&'|') {
                    out.push(Tok::Or);
                    i += 2;
                } else {
                    return Err(SsiError("表达式里的 `|` 必须是 `||`".into()));
                }
            }
            '!' => {
                if chars.get(i + 1) == Some(&'=') {
                    out.push(Tok::Ne);
                    i += 2;
                } else if chars.get(i + 1) == Some(&'~') {
                    out.push(Tok::NotMatch);
                    i += 2;
                } else {
                    out.push(Tok::Not);
                    i += 1;
                }
            }
            '=' => {
                out.push(Tok::Eq);
                // 慷慨接受 `==`，但语义与 nginx 的 `=` 相同。
                i += if chars.get(i + 1) == Some(&'=') { 2 } else { 1 };
            }
            '~' => {
                out.push(Tok::Match);
                i += 1;
            }
            '"' | '\'' => {
                let quote = c;
                i += 1;
                let mut value = String::new();
                let mut closed = false;
                while i < chars.len() {
                    let ch = chars[i];
                    i += 1;
                    if ch == '\\' && i < chars.len() {
                        value.push(chars[i]);
                        i += 1;
                        continue;
                    }
                    if ch == quote {
                        closed = true;
                        break;
                    }
                    value.push(ch);
                }
                if !closed {
                    return Err(SsiError("表达式字符串缺少右引号".into()));
                }
                out.push(Tok::Word(value));
            }
            _ => {
                let mut word = String::new();
                while i < chars.len() {
                    let ch = chars[i];
                    if ch.is_whitespace()
                        || matches!(ch, '(' | ')' | '&' | '|' | '!' | '=' | '~' | '"' | '\'')
                    {
                        break;
                    }
                    word.push(ch);
                    i += 1;
                }
                if word.is_empty() {
                    return Err(SsiError(format!("表达式里无法识别的字符: {c:?}")));
                }
                out.push(Tok::Word(word));
            }
        }
    }
    Ok(out)
}

enum Value {
    Text(String),
    Bool(bool),
}

impl Value {
    fn truthy(&self) -> bool {
        match self {
            Value::Text(text) => !text.is_empty() && text != "0",
            Value::Bool(flag) => *flag,
        }
    }
}

struct Expr<'a> {
    toks: &'a [Tok],
    pos: usize,
    scope: &'a Scope,
    facts: &'a Facts,
    /// 当前递归深度。`!` 链与括号链都靠它封顶：工作线程栈只有 2 MiB，
    /// 几千层 `!!!!…` 或 `((((…` 就是栈溢出，而栈溢出是 abort，
    /// `CatchPanic` 拦不住（第八轮 G-2；正则侧同类护栏见 `xorevia-regex` 的
    /// `MAX_PARSE_DEPTH`，两处必须保持同一纪律）。
    depth: usize,
}

/// `if` 表达式允许的最大嵌套深度。真实模板不会接近这个量级。
const MAX_EXPR_DEPTH: usize = 64;

impl<'a> Expr<'a> {
    fn eval(mut self) -> Result<bool, SsiError> {
        let value = self.parse_or()?;
        if self.pos != self.toks.len() {
            return Err(SsiError("表达式末尾有多余的记号".into()));
        }
        Ok(value)
    }

    fn parse_or(&mut self) -> Result<bool, SsiError> {
        let mut value = self.parse_and()?;
        while self.eat(&Tok::Or) {
            let rhs = self.parse_and()?;
            value = value || rhs;
        }
        Ok(value)
    }

    fn parse_and(&mut self) -> Result<bool, SsiError> {
        let mut value = self.parse_unary()?;
        while self.eat(&Tok::And) {
            let rhs = self.parse_unary()?;
            value = value && rhs;
        }
        Ok(value)
    }

    fn parse_unary(&mut self) -> Result<bool, SsiError> {
        if self.eat(&Tok::Not) {
            self.enter()?;
            let inner = self.parse_unary();
            self.leave();
            return Ok(!inner?);
        }
        let left = self.parse_value()?;
        let op = self.peek_cmp();
        let Some(op) = op else {
            return Ok(left.truthy());
        };
        self.pos += 1;
        let Value::Text(left) = left else {
            return Err(SsiError("比较运算的左侧不能是括号表达式".into()));
        };
        let right = self.parse_text()?;
        Ok(match op {
            Cmp::Eq => left == right,
            Cmp::Ne => left != right,
            Cmp::Match => Regex::new(&right)
                .map_err(|e| SsiError(format!("if 正则非法 {right:?}: {e}")))?
                .is_match(&left),
            Cmp::NotMatch => !Regex::new(&right)
                .map_err(|e| SsiError(format!("if 正则非法 {right:?}: {e}")))?
                .is_match(&left),
        })
    }

    fn parse_value(&mut self) -> Result<Value, SsiError> {
        if self.eat(&Tok::LParen) {
            self.enter()?;
            let value = self.parse_or();
            self.leave();
            let value = value?;
            if !self.eat(&Tok::RParen) {
                return Err(SsiError("表达式缺少右括号".into()));
            }
            return Ok(Value::Bool(value));
        }
        Ok(Value::Text(self.parse_text()?))
    }

    /// 进入一层递归。超限立即报错而不是继续压栈。
    fn enter(&mut self) -> Result<(), SsiError> {
        self.depth += 1;
        if self.depth > MAX_EXPR_DEPTH {
            return Err(SsiError(format!(
                "if 表达式嵌套超过 {MAX_EXPR_DEPTH} 层"
            )));
        }
        Ok(())
    }

    fn leave(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }

    fn parse_text(&mut self) -> Result<String, SsiError> {
        match self.toks.get(self.pos) {
            Some(Tok::Word(word)) => {
                self.pos += 1;
                expand(word, self.scope, self.facts)
            }
            _ => Err(SsiError("表达式缺少操作数".into())),
        }
    }

    fn peek_cmp(&self) -> Option<Cmp> {
        match self.toks.get(self.pos) {
            Some(Tok::Eq) => Some(Cmp::Eq),
            Some(Tok::Ne) => Some(Cmp::Ne),
            Some(Tok::Match) => Some(Cmp::Match),
            Some(Tok::NotMatch) => Some(Cmp::NotMatch),
            _ => None,
        }
    }

    fn eat(&mut self, tok: &Tok) -> bool {
        if self.toks.get(self.pos) == Some(tok) {
            self.pos += 1;
            true
        } else {
            false
        }
    }
}

#[derive(Clone, Copy)]
enum Cmp {
    Eq,
    Ne,
    Match,
    NotMatch,
}

fn eval_expr(input: &str, scope: &Scope, facts: &Facts) -> Result<bool, SsiError> {
    let toks = tokenize(input)?;
    if toks.is_empty() {
        return Err(SsiError("if 的 expr 为空".into()));
    }
    Expr {
        toks: &toks,
        pos: 0,
        scope,
        facts,
        depth: 0,
    }
    .eval()
}

fn facts_of(req: &Request) -> Facts {
    let peer = req.extensions().get::<PeerInfo>();
    let connection = req
        .extensions()
        .get::<xorevia_core::context::ConnectionInfo>()
        .copied();
    let server_name = req
        .extensions()
        .get::<xorevia_core::context::ServerName>()
        .map(|n| n.0.clone())
        .unwrap_or_default();
    let secure = req
        .extensions()
        .get::<TlsEstablished>()
        .is_some_and(|v| v.0);
    Facts {
        remote_addr: peer
            .map(|p| normalize_mapped(p.addr.ip()).to_string())
            .unwrap_or_default(),
        remote_port: peer.map(|p| p.addr.port()).unwrap_or(0),
        request_id: req
            .extensions()
            .get::<RequestIdValue>()
            .map(|v| v.0.clone())
            .unwrap_or_default(),
        host: req.host().unwrap_or("").to_string(),
        uri: req.uri().decoded_path().into_owned(),
        request_uri: req.uri().path_and_query(),
        query_string: req.uri().query().unwrap_or("").to_string(),
        scheme: if secure { "https" } else { "http" }.to_string(),
        method: req.method().as_str().to_string(),
        protocol: format!("{:?}", req.version()),
        headers: req.headers().clone(),
        now_secs: clock::now_secs(),
        server_addr: connection
            .map(|c| normalize_mapped(c.local_addr.ip()).to_string())
            .unwrap_or_default(),
        server_port: connection.map(|c| c.local_addr.port()).unwrap_or(0),
        server_name,
        connection: connection.map(|c| c.serial).unwrap_or(0),
        connection_requests: connection.map(|c| c.requests).unwrap_or(0),
        ..Facts::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use xorevia_core::http::{HeaderMap, Method, StatusCode};
    use xorevia_middleware::Endpoint;

    struct Page(&'static str);
    impl Endpoint<()> for Page {
        fn call<'a>(&'a self, _req: Request, _state: &'a ()) -> BoxFuture<'a, Response> {
            std::boxed::Box::pin(async move {
                let mut resp = Response::builder().status(StatusCode::OK).finish();
                resp.headers_mut()
                    .insert(KnownHeader::ContentType, "text/html");
                resp.headers_mut().insert(KnownHeader::Etag, "\"stale\"");
                resp.headers_mut()
                    .insert(KnownHeader::LastModified, "Wed, 21 Oct 2015 07:28:00 GMT");
                *resp.body_mut() = Body::fixed(self.0);
                resp
            })
        }
    }

    struct TypedPage(&'static str, &'static str);
    impl Endpoint<()> for TypedPage {
        fn call<'a>(&'a self, _req: Request, _state: &'a ()) -> BoxFuture<'a, Response> {
            std::boxed::Box::pin(async move {
                let mut resp = Response::builder().status(StatusCode::OK).finish();
                resp.headers_mut().insert(KnownHeader::ContentType, self.1);
                *resp.body_mut() = Body::fixed(self.0);
                resp
            })
        }
    }

    fn fixture(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "xorevia-ssi-{}-{}-{name}",
            std::process::id(),
            line!()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn echo_escapes_by_default() {
        let dir = fixture("echo");
        let ssi = Ssi::new(&dir).unwrap();
        let facts = Facts {
            uri: "/<script>".into(),
            ..Facts::default()
        };
        let out = ssi
            .render(r#"a<!--# echo var="uri" -->b"#, &facts, 0)
            .unwrap();
        assert_eq!(out, "a/&lt;script&gt;b");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn include_and_echo_are_rendered() {
        let dir = fixture("include");
        std::fs::write(dir.join("part.html"), r#"<p><!--# echo var="uri" --></p>"#).unwrap();
        let ssi = Ssi::new(&dir).unwrap();
        let page = r#"<!--# include virtual="/part.html" -->"#;
        let layers = vec![ssi.layer::<()>()];
        let resp = Next::new(&layers, &(), &Page(page))
            .run(Request::build(Method::Get, "/x", HeaderMap::new(), Body::Empty).unwrap())
            .await;
        assert_eq!(resp.body().as_bytes(), Some(b"<p>/x</p>".as_slice()));
        assert!(resp.headers().get(KnownHeader::Etag).is_none());
        assert!(resp.headers().get(KnownHeader::LastModified).is_none());
        assert!(resp.headers().get(KnownHeader::ContentLength).is_none());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn set_and_nested_if_blocks_choose_the_right_branch() {
        let dir = fixture("if");
        let ssi = Ssi::new(&dir).unwrap();
        let facts = Facts {
            uri: "/x.php".into(),
            ..Facts::default()
        };
        let page = concat!(
            r#"<!--# set var="who" value="xorevia" -->"#,
            r#"A<!--# if expr="$who = xorevia" -->"#,
            r#"B<!--# if expr="$who != xorevia" -->C<!--# else -->D<!--# endif -->"#,
            r#"<!--# elif expr="$who = nope" -->X"#,
            r#"<!--# else -->Y<!--# endif -->E"#,
        );
        assert_eq!(ssi.render(page, &facts, 0).unwrap(), "ABDE");

        let regex = r#"<!--# if expr="$uri ~ \.php$" -->php<!--# endif -->"#;
        assert_eq!(ssi.render(regex, &facts, 0).unwrap(), "php");
        let negated = r#"<!--# if expr="$uri !~ \.php$" -->plain<!--# else -->php<!--# endif -->"#;
        assert_eq!(ssi.render(negated, &facts, 0).unwrap(), "php");
        let grouped = r#"<!--# if expr="($uri = /x.php) && !($uri = /y)" -->ok<!--# endif -->"#;
        assert_eq!(ssi.render(grouped, &facts, 0).unwrap(), "ok");
        let _ = std::fs::remove_dir_all(dir);
    }

    /// 第八轮 G-2：`if` 表达式的递归必须有上限。
    ///
    /// 修复前 `!` 链与括号链会一路递归到底，几千层就把 2 MiB 的工作线程栈打穿——
    /// 栈溢出是 abort，`CatchPanic` 拦不住，一个畸形模板就能带走整个进程。
    #[test]
    fn deeply_nested_if_expressions_are_rejected_not_overflowed() {
        let dir = fixture("expr_depth");
        let ssi = Ssi::new(&dir).unwrap();
        let facts = Facts::default();

        let bangs = format!("{}1", "!".repeat(5000));
        let err = ssi
            .render(
                &format!(r#"<!--# if expr="{bangs}" -->x<!--# endif -->"#),
                &facts,
                0,
            )
            .unwrap_err();
        assert!(err.0.contains("嵌套"), "应报嵌套过深，实际: {err}");

        let parens = format!("{}1{}", "(".repeat(5000), ")".repeat(5000));
        let err = ssi
            .render(
                &format!(r#"<!--# if expr="{parens}" -->x<!--# endif -->"#),
                &facts,
                0,
            )
            .unwrap_err();
        assert!(err.0.contains("嵌套"), "应报嵌套过深，实际: {err}");

        // 正常深度仍要能求值（护栏不能把合法模板一起挡掉）
        let ok = r#"<!--# if expr="!!(1 = 1)" -->ok<!--# endif -->"#;
        assert_eq!(ssi.render(ok, &facts, 0).unwrap(), "ok");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn inactive_branches_do_not_read_includes_or_evaluate_unknown_vars() {        let dir = fixture("dead_branch");
        let ssi = Ssi::new(&dir).unwrap();
        let facts = Facts::default();
        let page = concat!(
            r#"<!--# if expr="$uri = nope" -->"#,
            r#"<!--# include virtual="/not-there.html" -->"#,
            r#"<!--# endif -->alive"#,
        );
        assert_eq!(ssi.render(page, &facts, 0).unwrap(), "alive");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn include_file_is_relative_to_the_including_file() {
        let dir = fixture("include_file");
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        std::fs::write(
            dir.join("sub/part.html"),
            r#"<!--# include file="tail.html" -->"#,
        )
        .unwrap();
        std::fs::write(dir.join("sub/tail.html"), "tail").unwrap();
        let ssi = Ssi::new(&dir).unwrap();
        let facts = Facts::default();
        assert_eq!(
            ssi.render(r#"<!--# include file="sub/part.html" -->"#, &facts, 0)
                .unwrap(),
            "tail"
        );
        // `..` 仍然被拒绝，不能借 file= 逃出根目录
        assert!(
            ssi.render(r#"<!--# include file="../x" -->"#, &facts, 0)
                .is_err()
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    /// `ssi_types`：默认只处理 `text/html`；显式声明后按 MIME essence 选择。
    #[tokio::test]
    async fn types_select_which_content_types_are_processed() {
        let dir = fixture("types");
        let page = r#"<!--# echo var="uri" -->"#;
        let typed = TypedPage(page, "text/plain");

        let html_only = vec![Ssi::new(&dir).unwrap().layer::<()>()];
        let resp = Next::new(&html_only, &(), &typed)
            .run(Request::build(Method::Get, "/x", HeaderMap::new(), Body::Empty).unwrap())
            .await;
        assert_eq!(
            resp.body().as_bytes(),
            Some(page.as_bytes()),
            "默认 text/html 不处理 text/plain"
        );

        let plain = vec![Ssi::new(&dir).unwrap().types(&["text/plain"]).layer::<()>()];
        let resp = Next::new(&plain, &(), &typed)
            .run(Request::build(Method::Get, "/x", HeaderMap::new(), Body::Empty).unwrap())
            .await;
        assert_eq!(resp.body().as_bytes(), Some(b"/x".as_slice()));
        let _ = std::fs::remove_dir_all(dir);
    }

    /// `ssi_value_length`：默认 256 字节，截断必须落在 UTF-8 字符边界上。
    #[test]
    fn value_length_truncates_variables_on_char_boundaries() {
        let dir = fixture("value_len");
        let echo = r#"<!--# echo var="uri" -->"#;

        let long = Facts {
            uri: "a".repeat(300),
            ..Facts::default()
        };
        let out = Ssi::new(&dir).unwrap().render(echo, &long, 0).unwrap();
        assert_eq!(out.len(), 256, "默认 ssi_value_length 是 256 字节");

        let cjk = Facts {
            uri: "中中中".into(),
            ..Facts::default()
        };
        let out = Ssi::new(&dir)
            .unwrap()
            .value_length(4)
            .render(echo, &cjk, 0)
            .unwrap();
        assert_eq!(out, "中", "4 字节落在字符中间时必须回退到边界");
        let _ = std::fs::remove_dir_all(dir);
    }

    /// `ssi_silent_errors on`：处理失败时保持原响应；默认仍然 500（不猜）。
    #[tokio::test]
    async fn silent_errors_keeps_the_original_response() {
        let dir = fixture("silent");
        let page = r#"before<!--# include virtual="/missing.html" -->after"#;
        let req = || Request::build(Method::Get, "/x", HeaderMap::new(), Body::Empty).unwrap();

        let strict = vec![Ssi::new(&dir).unwrap().layer::<()>()];
        let resp = Next::new(&strict, &(), &Page(page)).run(req()).await;
        assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);

        let silent = vec![Ssi::new(&dir).unwrap().silent_errors(true).layer::<()>()];
        let resp = Next::new(&silent, &(), &Page(page)).run(req()).await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.body().as_bytes(), Some(page.as_bytes()));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn traversal_and_unknown_directives_are_rejected() {
        let dir = fixture("reject");
        let ssi = Ssi::new(&dir).unwrap();
        let facts = Facts::default();
        assert!(
            ssi.render(r#"<!--# include virtual="/../x" -->"#, &facts, 0)
                .is_err()
        );
        assert!(ssi.render(r#"<!--# if expr="x" -->"#, &facts, 0).is_err());
        // `config` 是已实现的指令：参数拼错必须报错，不吞掉
        assert!(
            ssi.render(r#"<!--# config unknown="x" -->"#, &facts, 0)
                .is_err()
        );
        assert!(
            ssi.render(r#"<!--# config -->"#, &facts, 0).is_err(),
            "空 config 没有意义"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    /// `config errmsg`：单条指令失败就地替换，页面其余部分照常输出；
    /// 未配置错误串时仍返回错误（由中间件决定 500 还是原样放行）。
    #[test]
    fn config_errmsg_replaces_a_failing_include_in_place() {
        let dir = fixture("errmsg");
        let ssi = Ssi::new(&dir).unwrap();
        let facts = Facts::default();
        let page = concat!(
            r#"<!--# config errmsg="[missing]" -->"#,
            "before|",
            r#"<!--# include virtual="/nope.html" -->"#,
            "|after",
        );
        assert_eq!(
            ssi.render(page, &facts, 0).unwrap(),
            "before|[missing]|after"
        );
        let strict = r#"before<!--# include virtual="/nope.html" -->after"#;
        assert!(
            ssi.render(strict, &facts, 0).is_err(),
            "未配置 errmsg 时必须让错误显式暴露"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    /// `config timefmt` + `$date_local` / `$date_gmt`：格式可控、时区可区分。
    #[test]
    fn config_timefmt_controls_date_variables() {
        let dir = fixture("timefmt");
        let ssi = Ssi::new(&dir).unwrap();
        // 2021-01-02 03:04:05 UTC（周六），本地偏移 +08:00
        let facts = Facts {
            now_secs: 1_609_556_645,
            tz_offset_secs: 8 * 3600,
            ..Facts::default()
        };
        let page = concat!(
            r#"<!--# config timefmt="%Y-%m-%d %H:%M:%S|%a|%A|%b|%j|%U|%W|%z|%Z" -->"#,
            r#"gmt=<!--# echo var="date_gmt" -->"#,
            r#";local=<!--# echo var="date_local" -->"#,
        );
        assert_eq!(
            ssi.render(page, &facts, 0).unwrap(),
            "gmt=2021-01-02 03:04:05|Sat|Saturday|Jan|002|00|00|+0000|GMT;\
             local=2021-01-02 11:04:05|Sat|Saturday|Jan|002|00|00|+0800|+08:00"
        );
        // 未配置 timefmt 时与 nginx 的默认格式一致
        assert_eq!(
            ssi.render(r#"<!--# echo var="date_gmt" -->"#, &facts, 0)
                .unwrap(),
            "Saturday, 02-Jan-2021 03:04:05 GMT"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    /// `block` / `endblock`：块内渲染结果存进变量而不输出；可嵌套；不配对报错。
    #[test]
    fn block_captures_rendered_content_without_emitting_it() {
        let dir = fixture("block");
        std::fs::write(dir.join("p.html"), "P").unwrap();
        let ssi = Ssi::new(&dir).unwrap();
        let facts = Facts::default();
        let page = concat!(
            r#"<!--# block name="outer" -->"#,
            r#"[<!--# include virtual="/p.html" -->]"#,
            r#"<!--# endblock -->"#,
            r#"<!--# echo var="outer" -->"#,
        );
        assert_eq!(ssi.render(page, &facts, 0).unwrap(), "[P]");

        // 嵌套：内层先结清，外层只拿到"内层不输出"之后的剩余内容
        let nested = concat!(
            r#"<!--# block name="a" -->A"#,
            r#"<!--# block name="b" -->B<!--# endblock -->C<!--# endblock -->"#,
            r#"a=<!--# echo var="a" -->;b=<!--# echo var="b" -->"#,
        );
        assert_eq!(ssi.render(nested, &facts, 0).unwrap(), "a=AC;b=B");

        // 不配对 / 缺 name 一律报错
        assert!(
            ssi.render(r#"<!--# block name="x" -->open"#, &facts, 0)
                .is_err()
        );
        assert!(ssi.render(r#"<!--# endblock -->"#, &facts, 0).is_err());
        assert!(
            ssi.render(r#"<!--# block -->x<!--# endblock -->"#, &facts, 0)
                .is_err()
        );
        let _ = std::fs::remove_dir_all(dir);
    }
}
