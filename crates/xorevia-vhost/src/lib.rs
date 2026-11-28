//! # xorevia-vhost —— 按 Host 分发虚拟主机（Nginx `server_name` / `server` 块的等价物）
//!
//! ## 为什么这是本项目缺得最贵的一块
//!
//! 一个进程只有一张路由表（`App` 持有一个 `Router`）。Nginx 用多个 `server` 块
//! 让同一个进程按 `Host` 头服务多个站点：`blog.example.com` 走一套 location，
//! `api.example.com` 走另一套。缺了它，"多站点"只能靠多进程或多套前缀
//! （`/blog/...`），而后者改变的是 URL 形状，迁移方接受不了。
//!
//! ## 与 Nginx 的匹配口径（逐条对齐，不含糊）
//!
//! | Nginx `server_name` 写法 | 本 crate |
//! |--------------------------|---------|
//! | `example.com` | 精确匹配（大小写不敏感，主机名本就不区分大小写） |
//! | `*.example.com` | 一级通配：匹配 `a.example.com`，**不**匹配 `example.com` 本身、也不匹配 `a.b.example.com` |
//! | `example.*` | 顶级域通配（少见但合法） |
//! | `.example.com` | 与 `*.example.com` 等价（Nginx 自己就这么定的） |
//! | 正则 `~^(\d+)\.example` / `~*` | [`HostMatch::Regex`]：在字面/通配名之后按书写顺序匹配 |
//! | `""`（默认服务器） | [`HostMatch::Default`]：没有任何 server_name 命中时接管 |
//! | `_` | 同上（Nginx 的"废弃但仍在用"的默认服务器写法） |
//!
//! ### 捕获组注入 `$1..$9`（2026-11-14，补齐 Nginx 语义）
//!
//! `server_name` 正则里的捕获组在 Nginx 里会变成该 server 块内的配置变量；
//! 本仓现在做同样的事：命中 [`HostMatch::Regex`] 后，捕获组写入请求级变量
//! `RequestVars`（键 `1..9`，未参与的组为空串），随后——
//!
//! - **该 vhost 自己的中间件层**（[`Vhost::layer`]）可以立刻读到：在
//!   `Headers::named(table.vars())` 上配 `add_header X-Node $1`，等价于 Nginx
//!   "写在 server 块里" 的指令。外层全局中间件读不到（它们在派发**之前**
//!   已取走请求快照），这与 Nginx "server 块内指令只在块内可见" 的语义一致；
//! - 派发之后的业务处理器可以从 `RequestVars` 扩展里取（键 `1`..`9`）。
//!
//! 需要"按 Host 里的一段路由"时，在 Handler 里读 `Host` 头自己切分 ——
//! 那是业务逻辑，不是路由层的职责。
//!
//! ## 匹配顺序（Nginx 的语义，必须照抄）
//!
//! ```text
//! 1. 精确匹配（最高优先）
//! 2. 一级通配 `*.example.com`（最长的那条胜出）
//! 3. 顶级域通配 `example.*`
//! 4. 正则 `~` / `~*`（按书写顺序的首个命中）
//! 5. 默认服务器（第一个注册的 default，或显式标记的那个）
//! ```
//!
//! 第 2 条"最长胜出"是 Nginx 的实际行为（`*.example.com` 与 `*.a.example.com`
//! 同时能匹配 `x.a.example.com` 时后者胜），照抄而不是"取第一个"。

use std::fmt;
use std::sync::Arc;

use xorevia_core::context::{BoxFuture, RequestVars};
use xorevia_core::http::{IntoResponse, Request, Response};
use xorevia_middleware::{Endpoint, Middleware, Next};

/// 一个主机名的匹配方式。
///
/// 不派生 `PartialEq`：`Regex` 变体里装的是编译后的正则，两个"同样的模式"
/// 也不该被当成相等（那会让测试误判"配置一致"）。
#[derive(Clone, Debug)]
pub enum HostMatch {
    /// 精确匹配（大小写不敏感）
    Exact(String),
    /// 一级通配：`*.example.com` 匹配 `a.example.com`，不匹配 `example.com` 与 `a.b.example.com`
    Wildcard(String),
    /// 顶级域通配：`example.*`
    TldWildcard(String),
    /// 正则：`server_name ~^www\d+\.example\.com$` / `~*`
    ///
    /// 正则名必须排在所有字面/通配名**之后**（nginx 的搜索顺序：
    /// 精确 → 最长 `*.` 通配 → 最长 `.*` 通配 → **首个命中的正则**）。
    Regex(xorevia_regex::Regex),
    /// 默认服务器：没有其它规则命中时接管
    Default,
}

/// 构造期错误。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VhostError {
    /// 主机名写法不合法
    BadName(String),
    /// 默认服务器重复注册（一个进程只能有一个兜底）
    DuplicateDefault,
}

/// 手工实现：`Regex` 变体按"模式文本 + 大小写敏感"比较，
/// 这样配置层的断言（"解析出来的规则等于预期的规则"）依然成立。
impl PartialEq for HostMatch {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (HostMatch::Exact(a), HostMatch::Exact(b)) => a == b,
            (HostMatch::Wildcard(a), HostMatch::Wildcard(b)) => a == b,
            (HostMatch::TldWildcard(a), HostMatch::TldWildcard(b)) => a == b,
            (HostMatch::Default, HostMatch::Default) => true,
            (HostMatch::Regex(a), HostMatch::Regex(b)) => {
                a.pattern() == b.pattern() && a.is_case_insensitive() == b.is_case_insensitive()
            }
            _ => false,
        }
    }
}

impl Eq for HostMatch {}

impl fmt::Display for VhostError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            VhostError::BadName(n) => write!(f, "非法 server_name: {n:?}"),
            VhostError::DuplicateDefault => {
                write!(f, "默认服务器只能有一个（Nginx 的 default_server 语义）")
            }
        }
    }
}

impl std::error::Error for VhostError {}

/// 构造结果。
pub type Result<T> = std::result::Result<T, VhostError>;

impl HostMatch {
    /// 解析 Nginx 的 `server_name` 写法。
    ///
    /// 接受：`example.com`、`*.example.com`、`.example.com`、`example.*`、`_`、`""`。
    /// 拒绝：空主机名（除 `_`/`""` 的默认语义）、含端口（`Host` 头的端口由
    /// [`normalize_host`] 提前剥掉，写在这里说明配置阶段不接受）、
    /// 含 `/` 或空白（那不像主机名）。
    pub fn parse(raw: &str) -> Result<HostMatch> {
        let name = raw.trim();
        // Nginx 的两个"默认服务器"写法
        if name == "_" || name.is_empty() {
            return Ok(HostMatch::Default);
        }
        // `~` 敏感 / `~*` 不敏感的正则 server_name
        if let Some(pattern) = name.strip_prefix("~*") {
            if pattern.is_empty() {
                return Err(VhostError::BadName(raw.to_string()));
            }
            let regex = xorevia_regex::Regex::new_ci(pattern)
                .map_err(|_| VhostError::BadName(raw.to_string()))?;
            return Ok(HostMatch::Regex(regex));
        }
        if let Some(pattern) = name.strip_prefix('~') {
            if pattern.is_empty() {
                return Err(VhostError::BadName(raw.to_string()));
            }
            let regex = xorevia_regex::Regex::new(pattern)
                .map_err(|_| VhostError::BadName(raw.to_string()))?;
            return Ok(HostMatch::Regex(regex));
        }
        if name.contains('/') || name.chars().any(|c| c.is_whitespace()) {
            return Err(VhostError::BadName(raw.to_string()));
        }
        // 端口不属于 server_name：`example.com:8080` 是 listen 的一部分
        if name.rsplit_once(':').is_some_and(|(h, p)| {
            !h.is_empty() && p.chars().all(|c| c.is_ascii_digit()) && !h.contains(':')
        }) {
            return Err(VhostError::BadName(raw.to_string()));
        }
        if let Some(rest) = name.strip_prefix("*.") {
            if rest.is_empty() {
                return Err(VhostError::BadName(raw.to_string()));
            }
            return Ok(HostMatch::Wildcard(rest.to_ascii_lowercase()));
        }
        // `.example.com` 与 `*.example.com` 等价（Nginx 自己的口径）
        if let Some(rest) = name.strip_prefix('.') {
            if rest.is_empty() {
                return Err(VhostError::BadName(raw.to_string()));
            }
            return Ok(HostMatch::Wildcard(rest.to_ascii_lowercase()));
        }
        if let Some(rest) = name.strip_suffix(".*") {
            if rest.is_empty() {
                return Err(VhostError::BadName(raw.to_string()));
            }
            return Ok(HostMatch::TldWildcard(rest.to_ascii_lowercase()));
        }
        if name.contains('*') {
            // 只有"一级通配"和"顶级域通配"两种合法形态，`a.*.b` 之类不接受
            return Err(VhostError::BadName(raw.to_string()));
        }
        Ok(HostMatch::Exact(name.to_ascii_lowercase()))
    }

    /// 这条规则与给定主机名是否匹配（主机名必须已小写、已剥端口）。
    pub fn matches(&self, host: &str) -> bool {
        self.match_captures(host).is_some()
    }

    /// 命中并带回捕获组：`None` = 不命中；`Some(vec)` = 命中。
    ///
    /// 非正则规则的 vec 恒为空（没有捕获可给）；正则规则的 vec 是
    /// `$1..$N`（下标 0 的整体匹配不进变量，与 Nginx 的 `$1` 口径一致），
    /// 未参与匹配的组（`(a)|(b)` 命中 b 时的 a）取**空串**——Nginx 同样
    /// 把未命中的捕获当空串，而不是让模板渲染报"变量不存在"。
    pub fn match_captures(&self, host: &str) -> Option<Vec<String>> {
        match self {
            HostMatch::Exact(n) => (host == n.as_str()).then(Vec::new),
            HostMatch::Wildcard(suffix) => {
                // 一级通配：**必须落在标签边界上**，恰好还有一个点。
                // 裸 `strip_suffix` 会把后缀当成任意字符串后缀，于是
                // `*.corp.com` 会命中 `evilcorp.com`（第八轮 G-1）——
                // 攻击者注册一个同后缀的域名就能落进别人的 vhost。
                let first = host.strip_suffix(suffix.as_str())?;
                let label = first.strip_suffix('.')?;
                (!label.is_empty() && !label.contains('.')).then(Vec::new)
            }
            HostMatch::TldWildcard(prefix) => {
                // 与上面同一条边界规则：`corp.*` 命中 `corp.com`，
                // 不命中 `corpx`（没有点就不是顶级域通配）。
                let rest = host.strip_prefix(prefix.as_str())?;
                let tld = rest.strip_prefix('.')?;
                (!tld.is_empty() && !tld.contains('.')).then(Vec::new)
            }
            HostMatch::Regex(regex) => regex.find(host).map(|caps| {
                (1..caps.len())
                    .map(|i| caps.get(i).map(str::to_owned).unwrap_or_default())
                    .collect()
            }),
            HostMatch::Default => None,
        }
    }

    /// 匹配的"具体程度"：同分时用来挑最长的那条（Nginx 的最长通获胜出）。
    fn specificity(&self) -> u32 {
        match self {
            HostMatch::Exact(n) => 10_000 + n.len() as u32,
            HostMatch::Wildcard(s) => 1_000 + s.len() as u32,
            HostMatch::TldWildcard(s) => 500 + s.len() as u32,
            // 正则排在所有字面/通配之后：nginx 先试精确与通配，只有都不中才轮到正则
            HostMatch::Regex(_) => 100,
            HostMatch::Default => 0,
        }
    }
}

/// 从 `Host` 头取出用于匹配的主机名：剥端口、剥方括号、转小写。
///
/// **不能**用 `split(':')`：IPv6 字面量（`[::1]:8080`）会被切成 `"["`。
/// 这里只需要主机部分，因此按 RFC 3986 的 authority 形态处理。
pub fn normalize_host(host_header: &str) -> String {
    let h = host_header.trim();
    if let Some(rest) = h.strip_prefix('[') {
        // [::1]:8080 → ::1。`]` 之后只允许空或 `:port`；无 `]`，或尾巴是
        // 别的内容（`[::1]whatever.evil.com`）都是畸形 Host——nginx 直接
        // 拒收，这里返回空串让请求落不到任何注册名上（default/421 兜底），
        // 而不是把尾巴静默丢弃后命中 `[::1]` 这类字面量注册块
        let Some((host, tail)) = rest.split_once(']') else {
            return String::new();
        };
        if !(tail.is_empty() || tail.starts_with(':')) {
            return String::new();
        }
        return host.trim().to_ascii_lowercase();
    }
    // 无方括号：只有当主机部分不含冒号时，最后一个冒号才可能是端口分隔符。
    // 裸 IPv6（2001:db8::1）含多个冒号，此时"最后一段是数字"是巧合而不是端口。
    // 把它剥掉会静默把主机指错（AGENTS.md 陷阱 12 说的就是这类 bug）。
    match h.rsplit_once(":") {
        Some((host, port))
            if !port.is_empty()
                && port.chars().all(|c| c.is_ascii_digit())
                && !host.contains(":") =>
        {
            host.to_ascii_lowercase()
        }
        _ => h.to_ascii_lowercase(),
    }
}
/// 一个虚拟主机：匹配规则 + 它自己的端点 +（可选）自己的中间件层。
///
/// `layer` 挂的中间件在**派发命中之后**运行，等价于 Nginx "server 块里的指令"：
/// 它们能看到本块正则名写入的 `$1..$9`（外层全局中间件在派发前已取走快照，
/// 看不到——这正是块内/块外的边界）。
pub struct Vhost<S>
where
    S: Clone + Send + Sync + 'static,
{
    names: Vec<HostMatch>,
    endpoint: Arc<dyn Endpoint<S>>,
    layers: Vec<Arc<dyn Middleware<S>>>,
    /// 观测用的人类可读名
    label: String,
}

/// 手写 `Debug`：`Arc<dyn Endpoint<S>>` 没有 `Debug`，而派生会连带要求它有。
/// 只打印匹配规则与标签 —— 端点是不可打印的（它是业务逻辑）。
impl<S: Clone + Send + Sync + 'static> std::fmt::Debug for Vhost<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Vhost")
            .field("names", &self.names)
            .field("layers", &self.layers.len())
            .field("label", &self.label)
            .finish_non_exhaustive()
    }
}
impl<S: Clone + Send + Sync + 'static> Vhost<S> {
    /// 用一个 `server_name` 列表构造（第一个是"主名"，其余是别名）。
    pub fn new(names: &[&str], endpoint: Arc<dyn Endpoint<S>>) -> Result<Vhost<S>> {
        let mut parsed = Vec::with_capacity(names.len());
        for n in names {
            parsed.push(HostMatch::parse(n)?);
        }
        if parsed.iter().any(|m| matches!(m, HostMatch::Default)) && parsed.len() > 1 {
            // 默认服务器与其它名字混在一个 server 块里：Nginx 允许，但语义混乱
            // （那个 server 既当兜底又当精确匹配）。这里允许，匹配时 Default 分支
            // 优先级最低，不会挤掉精确规则。
        }
        let label = names.first().map(|s| s.to_string()).unwrap_or_default();
        Ok(Vhost {
            names: parsed,
            endpoint,
            layers: Vec::new(),
            label,
        })
    }

    /// 给这个虚拟主机挂一层自己的中间件（server 块内指令的等价物）。
    ///
    /// 先注册者在外层（与全局 `App::use_middleware` 的约定一致）；
    /// 层内经 `Headers::named(table.vars())` 之类可以读到本块正则的捕获组。
    pub fn layer(mut self, layer: Arc<dyn Middleware<S>>) -> Vhost<S> {
        self.layers.push(layer);
        self
    }

    /// 最优命中：具体程度 + 捕获组（非正则命中的捕获为空表）。
    fn best(&self, host: &str) -> Option<(u32, Vec<String>)> {
        self.names
            .iter()
            .filter(|m| !matches!(m, HostMatch::Default))
            .find_map(|m| m.match_captures(host).map(|caps| (m.specificity(), caps)))
    }

    fn is_default(&self) -> bool {
        self.names.iter().any(|m| matches!(m, HostMatch::Default))
    }
}

/// 虚拟主机的匹配结果。
enum Picked<'a, S>
where
    S: Clone + Send + Sync + 'static,
{
    /// 命中的块 + 该块的捕获组（非正则命中为空表）
    Hit(&'a Vhost<S>, Vec<String>),
    /// 没有任何规则命中，也没有默认服务器
    Miss,
}

/// 虚拟主机表：一组 `Vhost` + 按 Nginx 顺序的匹配。
#[derive(Clone, Debug)]
pub struct VhostTable<S>
where
    S: Clone + Send + Sync + 'static,
{
    hosts: Vec<Arc<Vhost<S>>>,
    default: Option<Arc<Vhost<S>>>,
}

impl<S: Clone + Send + Sync + 'static> VhostTable<S> {
    pub fn new() -> VhostTable<S> {
        VhostTable {
            hosts: Vec::new(),
            default: None,
        }
    }

    /// 注册一个虚拟主机。
    ///
    /// 含 `_` / `""` 的那个成为默认服务器；重复注册默认服务器报错
    /// （Nginx 也是启动期报错，而不是"后一个覆盖前一个"）。
    #[allow(clippy::should_implement_trait)] // builder 语义，返回 Result 而非 std::ops::Add。
    pub fn add(mut self, vhost: Vhost<S>) -> Result<VhostTable<S>> {
        if vhost.is_default() {
            if self.default.is_some() {
                return Err(VhostError::DuplicateDefault);
            }
            let shared = Arc::new(vhost);
            self.default = Some(Arc::clone(&shared));
            self.hosts.push(shared);
        } else {
            self.hosts.push(Arc::new(vhost));
        }
        Ok(self)
    }

    /// 便捷：单个名字 + 端点。
    pub fn single(name: &str, endpoint: Arc<dyn Endpoint<S>>) -> Result<VhostTable<S>> {
        VhostTable::new().add(Vhost::new(&[name], endpoint)?)
    }

    /// 已注册的虚拟主机数。
    pub fn len(&self) -> usize {
        self.hosts.len()
    }

    pub fn is_empty(&self) -> bool {
        self.hosts.is_empty()
    }

    /// 全部名字（观测/自省用）。
    pub fn names(&self) -> Vec<String> {
        self.hosts.iter().map(|v| v.label.clone()).collect()
    }

    fn pick(&self, host: &str) -> Picked<'_, S> {
        // 1) 精确与通配：具体程度最高的胜出（Nginx 的最长通配优先）
        let mut best: Option<(u32, &Arc<Vhost<S>>, Vec<String>)> = None;
        for v in &self.hosts {
            if let Some((score, caps)) = v.best(host)
                && best.as_ref().is_none_or(|(bs, _, _)| score > *bs)
            {
                best = Some((score, v, caps));
            }
        }
        if let Some((_, v, caps)) = best {
            return Picked::Hit(v, caps);
        }
        // 2) 默认服务器（兜底块没有正则名，捕获恒为空）
        match &self.default {
            Some(d) => Picked::Hit(d, Vec::new()),
            None => Picked::Miss,
        }
    }

    /// 派发：按 `Host` 头选虚拟主机，把正则捕获写进请求级变量，再交给它自己的端点。
    pub async fn dispatch(&self, mut req: Request, state: &S) -> Response {
        let host = req.host().map(normalize_host).unwrap_or_default();
        match self.pick(&host) {
            Picked::Hit(v, caps) => {
                // 捕获组只在实际有捕获时才碰扩展（常见路径零开销）。
                // 键 `1..N` 与 `$1..$N` 对齐；rewrite 的 `set $1 ...` 用的是同一
                // 名字空间，已有值必须保留，否则攻击者可控的 Host 片段会覆盖
                // 业务写入的受信任变量（下游 add_header/rewrite 的值注入）。
                if !caps.is_empty() {
                    let vars = req
                        .extensions_mut()
                        .get::<RequestVars>()
                        .cloned()
                        .unwrap_or_default();
                    let mut vars = vars.0;
                    for (i, cap) in caps.iter().enumerate() {
                        vars.entry((i + 1).to_string())
                            .or_insert_with(|| cap.clone());
                    }
                    req.extensions_mut().insert(RequestVars(vars));
                }
                // 命中块自己的层在捕获写入**之后**运行（server 块内指令的语义）
                let endpoint = &v.endpoint;
                Next::new(&v.layers, state, endpoint.as_ref()).run(req).await
            }
            Picked::Miss => {
                // 没有默认服务器：421 是"这个服务器不认识这个 Host"的准确状态码
                // （RFC 9110 §15.5.20）。用 421 而不是 404：404 会被客户端与缓存
                // 理解成"这个路径不存在"，而事实是"整个站点不在这里"。
                xorevia_core::error::AppError::custom(
                    xorevia_core::http::StatusCode::from_u16(421),
                    format!("未配置 Host 为 {host:?} 的虚拟主机"),
                )
                .into_response()
            }
        }
    }
}

impl<S: Clone + Send + Sync + 'static> Default for VhostTable<S> {
    fn default() -> VhostTable<S> {
        VhostTable::new()
    }
}

/// 把虚拟主机表包成 `Endpoint`，于是它可以被 `App::fallback` 或某个前缀路由使用。
pub struct VhostEndpoint<S>
where
    S: Clone + Send + Sync + 'static,
{
    table: Arc<VhostTable<S>>,
}

impl<S: Clone + Send + Sync + 'static> VhostEndpoint<S> {
    pub fn new(table: VhostTable<S>) -> VhostEndpoint<S> {
        VhostEndpoint {
            table: Arc::new(table),
        }
    }
}

impl<S: Clone + Send + Sync + 'static> Endpoint<S> for VhostEndpoint<S> {
    fn call<'a>(&'a self, req: Request, state: &'a S) -> BoxFuture<'a, Response> {
        // `dispatch` 需要 `&self`，收缩到本次调用的生命周期即可
        let table = Arc::clone(&self.table);
        std::boxed::Box::pin(async move { table.dispatch(req, state).await })
    }
}

/// `$1..$9` 的命名变量源：vhost 正则 server_name 的捕获组。
///
/// 供块内中间件经 `Headers::named(table.vars())` 之类声明"这个模板里的
/// `$1` 是合法变量"。取值走请求级变量（`facts.request_vars`，键 `1..9`，
/// [`VhostTable::dispatch`] 在派发时写入）：**评估发生在派发之后**的消费者
/// 才拿得到值——全局外层中间件的快照在派发前取走，读到的恒为空。
#[derive(Clone, Debug, Default)]
pub struct VhostVars {
    /// 声明的变量名（`1..9`，不带 `$`）。
    names: Vec<String>,
}

impl VhostVars {
    /// 声明 `$1..$max`（`max` 钳到 1..=9，与 Nginx 一致地只到 9）。
    pub fn up_to(max: usize) -> VhostVars {
        VhostVars {
            names: (1..=max.clamp(1, 9)).map(|i| i.to_string()).collect(),
        }
    }
}

impl xorevia_vars::NamedSource for VhostVars {
    fn names(&self) -> Vec<String> {
        self.names.clone()
    }

    /// 名字在声明集里就"已定义"——值有没有取决于本次请求是否命中正则；
    /// 未命中时取值为空串（与 Nginx 把未命中的捕获当空串一致）。
    fn is_defined(&self, name: &str) -> bool {
        self.names.iter().any(|n| n == name)
    }

    fn value(&self, name: &str, facts: &xorevia_vars::Facts) -> Option<String> {
        facts.request_vars.get(name).map(str::to_string)
    }
}

impl<S: Clone + Send + Sync + 'static> VhostTable<S> {
    /// 本表的捕获组变量源（声明 `$1..$9`；按块内实际正则的组数用
    /// [`VhostVars::up_to`] 收窄声明面亦可）。
    pub fn vars() -> VhostVars {
        VhostVars::up_to(9)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    // 命名变量源的方法在 trait 上：测试里直接按 trait 名调用
    use xorevia_vars::NamedSource as _;

    fn host_of(name: &str) -> String {
        normalize_host(name)
    }

    #[test]
    fn parses_all_nginx_forms() {
        assert_eq!(
            HostMatch::parse("example.com").unwrap(),
            HostMatch::Exact("example.com".into())
        );
        assert_eq!(
            HostMatch::parse("*.example.com").unwrap(),
            HostMatch::Wildcard("example.com".into())
        );
        // `.example.com` 与 `*.example.com` 等价
        assert_eq!(
            HostMatch::parse(".example.com").unwrap(),
            HostMatch::Wildcard("example.com".into())
        );
        assert_eq!(
            HostMatch::parse("example.*").unwrap(),
            HostMatch::TldWildcard("example".into())
        );
        assert_eq!(HostMatch::parse("_").unwrap(), HostMatch::Default);
        assert_eq!(HostMatch::parse("").unwrap(), HostMatch::Default);
        // 大小写归一
        assert_eq!(
            HostMatch::parse("EXAMPLE.com").unwrap(),
            HostMatch::Exact("example.com".into())
        );
    }

    #[test]
    fn rejects_port_and_garbage() {
        assert!(HostMatch::parse("example.com:8080").is_err());
        assert!(HostMatch::parse("a.*.b").is_err());
        assert!(HostMatch::parse("exa mple.com").is_err());
        assert!(HostMatch::parse("example.com/path").is_err());
        assert!(HostMatch::parse("*.").is_err());
    }

    #[test]
    fn wildcard_is_exactly_one_label() {
        let m = HostMatch::parse("*.example.com").unwrap();
        assert!(m.matches(&host_of("a.example.com")));
        // 不匹配裸域
        assert!(!m.matches(&host_of("example.com")));
        // 不匹配两级子域
        assert!(!m.matches(&host_of("a.b.example.com")));
    }

    /// 第八轮 G-1：通配必须落在**标签边界**上。
    ///
    /// 修复前 `strip_suffix` 把后缀当任意字符串后缀，`evilcorp.com` 会命中
    /// `*.corp.com` —— 攻击者注册一个同后缀域名就能落进别人的 vhost，
    /// 拿到那套 `root` / 反代 / 访问控制。
    #[test]
    fn wildcard_requires_a_label_boundary() {
        let m = HostMatch::parse("*.corp.com").unwrap();
        assert!(m.matches(&host_of("www.corp.com")));
        assert!(
            !m.matches(&host_of("evilcorp.com")),
            "同后缀但不同标签的域名不得命中"
        );
        assert!(!m.matches(&host_of("corp.com")), "裸域不命中");
        assert!(!m.matches(&host_of(".corp.com")), "空标签不命中");

        // `corp.*` 同理：没有点就不是顶级域通配
        let t = HostMatch::parse("corp.*").unwrap();
        assert!(t.matches(&host_of("corp.com")));
        assert!(!t.matches(&host_of("corpx")), "缺少分隔点不得命中");
        assert!(!t.matches(&host_of("corpx.com")), "前缀之后必须是点");
    }

    #[test]
    fn tld_wildcard() {
        let m = HostMatch::parse("example.*").unwrap();
        assert!(m.matches(&host_of("example.com")));
        assert!(m.matches(&host_of("example.org")));
        assert!(!m.matches(&host_of("example.co.uk")));
        assert!(!m.matches(&host_of("notexample.com")));
    }

    #[test]
    fn longest_wildcard_wins() {
        let mut t = VhostTable::<()>::new();
        t = t
            .add(Vhost::new(&["*.example.com"], Arc::new(Echo("short"))).unwrap())
            .unwrap();
        t = t
            .add(Vhost::new(&["*.a.example.com"], Arc::new(Echo("long"))).unwrap())
            .unwrap();
        // x.a.example.com 同时命中两条：更长的那条胜
        assert_eq!(pick_label(&t, "x.a.example.com"), "long");
        // 只命中短的那条
        assert_eq!(pick_label(&t, "x.example.com"), "short");
    }

    #[test]
    fn exact_beats_wildcard() {
        let mut t = VhostTable::<()>::new();
        t = t
            .add(Vhost::new(&["*.example.com"], Arc::new(Echo("wild"))).unwrap())
            .unwrap();
        t = t
            .add(Vhost::new(&["api.example.com"], Arc::new(Echo("exact"))).unwrap())
            .unwrap();
        assert_eq!(pick_label(&t, "api.example.com"), "exact");
        assert_eq!(pick_label(&t, "other.example.com"), "wild");
    }

    #[test]
    fn default_server_is_last_resort() {
        let mut t = VhostTable::<()>::new();
        t = t
            .add(Vhost::new(&["_"], Arc::new(Echo("default"))).unwrap())
            .unwrap();
        t = t
            .add(Vhost::new(&["a.com"], Arc::new(Echo("a"))).unwrap())
            .unwrap();
        assert_eq!(pick_label(&t, "a.com"), "a");
        assert_eq!(pick_label(&t, "zzz.com"), "default");
    }

    #[test]
    fn duplicate_default_is_rejected() {
        let t = VhostTable::<()>::new()
            .add(Vhost::new(&["_"], Arc::new(Echo("one"))).unwrap())
            .unwrap();
        let e = t
            .add(Vhost::new(&[""], Arc::new(Echo("two"))).unwrap())
            .unwrap_err();
        assert_eq!(e, VhostError::DuplicateDefault);
    }

    #[test]
    fn normalize_host_handles_ipv6_and_port() {
        assert_eq!(normalize_host("[::1]:8080"), "::1");
        assert_eq!(normalize_host("example.com:443"), "example.com");
        assert_eq!(normalize_host("Example.COM"), "example.com");
        // 裸 v6（无方括号）不当成 host:port
        assert_eq!(normalize_host("2001:db8::1"), "2001:db8::1");
    }

    #[test]
    fn no_host_no_default_means_421() {
        let t = VhostTable::<()>::new()
            .add(Vhost::new(&["a.com"], Arc::new(Echo("a"))).unwrap())
            .unwrap();
        // 无 Host 头（HTTP/1.0 客户端）→ 找不到 → 421
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let resp = rt.block_on(t.dispatch(Request::get("/"), &()));
        assert_eq!(resp.status().as_u16(), 421);
    }

    // ---- 测试辅助 ----

    struct Echo(&'static str);
    impl Endpoint<()> for Echo {
        fn call<'a>(&'a self, _req: Request, _state: &'a ()) -> BoxFuture<'a, Response> {
            let label = self.0;
            std::boxed::Box::pin(async move { Response::text(label) })
        }
    }

    fn pick_label(t: &VhostTable<()>, host: &str) -> String {
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let mut req = Request::get("/");
        req.headers_mut()
            .insert(xorevia_core::http::headers::KnownHeader::Host, host);
        let resp = rt.block_on(t.dispatch(req, &()));
        match resp.body() {
            xorevia_core::http::Body::Fixed(b) => String::from_utf8_lossy(b.as_ref()).into_owned(),
            _ => String::new(),
        }
    }

    /// `server_name ~^www\d+\.example\.com$`（nginx 的正则 server_name）。
    #[test]
    fn regex_server_name_matches_and_parses() {
        let m = HostMatch::parse(r"~^www\d+\.example\.com$").expect("合法");
        assert!(matches!(m, HostMatch::Regex(_)));
        assert!(m.matches("www42.example.com"));
        assert!(!m.matches("www.example.com"), "至少要有一位数字");
        assert!(!m.matches("www42.example.com.evil"), "锚定必须生效");
    }

    /// `~*` 是大小写不敏感的正则。
    #[test]
    fn case_insensitive_regex_server_name() {
        let m = HostMatch::parse(r"~*^api\.example\.com$").expect("合法");
        assert!(m.matches("api.example.com"));
        assert!(m.matches("API.EXAMPLE.COM"), "~* 应折叠大小写");
        let m = HostMatch::parse(r"~^api\.example\.com$").expect("合法");
        assert!(!m.matches("API.EXAMPLE.COM"), "~ 不应折叠大小写");
    }

    /// 非法的正则 server_name 必须在构造期报错（不留"永不命中"的规则）。
    #[test]
    fn malformed_regex_server_name_is_rejected() {
        assert!(HostMatch::parse(r"~^(unclosed").is_err());
        assert!(HostMatch::parse("~").is_err(), "空正则应拒绝");
        assert!(HostMatch::parse("~*").is_err(), "空 ~* 应拒绝");
    }

    /// nginx 的搜索顺序：精确 > 通配 > 正则 > 默认。
    /// 泛匹配的正则**不得**抢走精确/通配该赢的主机。
    #[test]
    fn exact_and_wildcard_win_over_regex() {
        assert!(
            HostMatch::Exact("a.example.com".into()).specificity()
                > HostMatch::Wildcard("example.com".into()).specificity()
        );
        let regex = HostMatch::Regex(xorevia_regex::Regex::new(r"^.*\.example\.com$").unwrap());
        assert!(
            HostMatch::TldWildcard("a".into()).specificity() > regex.specificity(),
            "通配必须排在正则之前"
        );
        assert!(HostMatch::Default.specificity() < regex.specificity());
    }

    // ---- 捕获组注入 $1..$9（2026-11-14）----

    #[test]
    fn regex_captures_are_extracted() {
        let m = HostMatch::parse(r"~^www(\d+)\.example\.com$").unwrap();
        assert_eq!(
            m.match_captures("www42.example.com"),
            Some(vec!["42".to_string()]),
            "$1 = 数字段"
        );
        // 非正则命中：命中但无捕获（空表）
        let exact = HostMatch::parse("example.com").unwrap();
        assert_eq!(exact.match_captures("example.com"), Some(Vec::new()));
        assert_eq!(exact.match_captures("other.com"), None);
        // 不命中：None（与"命中但没捕获"区分开）
        assert_eq!(m.match_captures("www.example.com"), None);
    }

    #[test]
    fn unmatched_group_is_empty_string() {
        // `(a)|(b)` 命中 b 时，第 1 组未参与 → 空串（Nginx 同口径）
        let m = HostMatch::Regex(xorevia_regex::Regex::new(r"^(a)|(b)example$").unwrap());
        let caps = m.match_captures("bexample").unwrap();
        assert_eq!(caps.len(), 2);
        assert_eq!(caps[0], "", "未参与的组是空串，不是让模板报缺变量");
        assert_eq!(caps[1], "b");
    }

    /// 捕获组先写入请求级变量，**块自己的层**（`Vhost::layer`）在写入之后运行，
    /// 等价于 Nginx "server 块内指令能看到本块的 $1"。
    #[tokio::test]
    async fn captures_reach_the_vhosts_own_layers() {
        struct EchoCapture;
        impl Middleware<()> for EchoCapture {
            fn handle<'a>(&'a self, req: Request, next: Next<'a, ()>) -> BoxFuture<'a, Response> {
                Box::pin(async move {
                    // 层在派发**之后**运行：直接读派发时写进扩展的捕获组
                    let one = req
                        .extensions()
                        .get::<RequestVars>()
                        .and_then(|v| v.0.get("1").cloned())
                        .unwrap_or_default();
                    let _ = next.run(req).await;
                    Response::text(format!("captured={one}"))
                })
            }
            fn name(&self) -> &str {
                "EchoCapture"
            }
        }
        // 端点回显自己的标签；层在它外面把 `$1` 读出来拼进响应。
        let vhost = Vhost::new(
            &[r"~^www(\d+)\.example$"],
            Arc::new(Echo("ep")),
        )
        .unwrap()
        .layer(Arc::new(EchoCapture));
        let t = VhostTable::<()>::new().add(vhost).unwrap();

        let mut req = Request::get("/");
        req.headers_mut()
            .insert(xorevia_core::http::headers::KnownHeader::Host, "www77.example");
        let resp = t.dispatch(req, &()).await;
        let body = match resp.body() {
            xorevia_core::http::Body::Fixed(b) => String::from_utf8_lossy(b.as_ref()).into_owned(),
            _ => String::new(),
        };
        assert_eq!(body, "captured=77", "块内层必须读到本块正则的 $1");
    }

    #[tokio::test]
    async fn vhost_captures_do_not_overwrite_existing_request_vars() {
        struct ShowVar;
        impl Endpoint<()> for ShowVar {
            fn call<'a>(&'a self, req: Request, _state: &'a ()) -> BoxFuture<'a, Response> {
                let one = req
                    .extensions()
                    .get::<RequestVars>()
                    .and_then(|v| v.0.get("1").cloned())
                    .unwrap_or_default();
                Box::pin(async move { Response::text(one) })
            }
        }
        let table = VhostTable::<()>::new()
            .add(Vhost::new(
                &[r"~^www(\d+)\.example$"],
                Arc::new(ShowVar),
            )
            .unwrap())
            .unwrap();
        let mut req = Request::get("/");
        req.headers_mut()
            .insert(xorevia_core::http::headers::KnownHeader::Host, "www77.example");
        // rewrite 的 `set $1 trusted` 先写过同名变量；vhost 捕获不能盖掉它。
        req.extensions_mut().insert(RequestVars(
            [("1".to_string(), "trusted".to_string())]
                .into_iter()
                .collect(),
        ));
        let resp = table.dispatch(req, &()).await;
        let body = match resp.body() {
            xorevia_core::http::Body::Fixed(b) => String::from_utf8_lossy(b.as_ref()).into_owned(),
            _ => String::new(),
        };
        assert_eq!(body, "trusted");
    }

    /// `vars()` 的声明面与取值：`$1..$9` 全部声明为合法，取值走请求级变量。
    #[test]
    fn vars_source_declares_one_through_nine() {
        let v = VhostTable::<()>::vars();
        assert_eq!(v.names(), (1..=9).map(|i| i.to_string()).collect::<Vec<_>>());
        assert!(v.is_defined("1"));
        assert!(v.is_defined("9"));
        assert!(!v.is_defined("10"), "Nginx 的 server_name 捕获只到 $9");
        assert!(!v.is_defined("host"));
        let mut facts = xorevia_vars::Facts::new();
        facts.request_vars = RequestVars(
            [("1".to_string(), "42".to_string())].into_iter().collect(),
        );
        assert_eq!(v.value("1", &facts), Some("42".to_string()));
        assert_eq!(v.value("2", &facts), None, "未写入的组取不到值");
    }
}
