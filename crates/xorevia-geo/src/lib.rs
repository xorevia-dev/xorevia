//! # xorevia-geo —— geo 与 map：Nginx 两个"查表求值"原语的代码化等价物
//!
//! Nginx 里 `geo` 与 `map` 是**同一个形状**的两样东西：给一个键，查一张表，
//! 得出一个值，没查到的给默认值。差别只在键的来源：
//!
//! | 指令 | 键 | 典型用途 |
//! |------|----|---------|
//! | `geo $remote_addr $var { ... }` | 对端地址（支持 CIDR） | 按来源网段分流：内网放行、机房限流、灰度地域 |
//! | `map $http_user_agent $var { ... }` | 任意变量的值 | 按 UA 判定、按租户头分流、按路径前缀分组 |
//!
//! 两者在本 crate 共用同一套表结构与查找实现（[`Table`]），只有 [`Key`] 不同。
//! 这不是偷懒：Nginx 里这两个模块的查找语义就是同一套（最长前缀/精确命中优先、
//! 未命中给 default），分成两份实现必然在其中一份上悄悄漂移。
//!
//! ## 与 Nginx 的行为差异（都是刻意的）
//!
//! 1. **正则键只用于 `map`，且按书写顺序首个命中**（`~` / `~*`，由本仓自带的
//!    [`xorevia_regex`] 编译）；`geo` 的地址表继续只接受 CIDR，地址键上写正则是
//!    构造期错误。查找优先级与 Nginx 一致：精确 → 正则（书写顺序）→ `default`。
//! 2. **键不匹配时给 `default`，永不返回"未定义"**。与 Nginx 的 `default` 子句一致，
//!    但我们的 `default` **必填**（构造期不给就报错）：Nginx 允许省略 `default`
//!    从而得到空串，那是"拼错了键名却拿到空值"的经典事故源。
//! 3. **CIDR 前缀越界即报错，绝不钳位**。与 `xorevia-acl` 同一条口径：钳位会把
//!    "整个 /8 走内网策略"静默降级成"只有一个地址走内网策略"。
//! 4. **值是纯字符串**，不做变量嵌套展开。要展开，把查表结果再喂给
//!    [`xorevia_vars::Template`]——两步都比"表里能写变量"可读。

use std::fmt;
use std::net::IpAddr;

use xorevia_acl::net::Cidr;
use xorevia_vars::KeySource;

/// 一组命名查表（`geo $remote_addr $region` / `map $http_user_agent $tier`）。
///
/// 这是 Nginx "先定义变量、再由别的指令引用"那半边；消费方（`add_header`、
/// `log_format`）通过 [`xorevia_vars::NamedSource`] 只看到"按名字取值"。
/// 注册表本身不做变量嵌套：表值是纯字符串，要再展开就把它喂回
/// [`xorevia_vars::Template`]（两步都比"表里能写变量"可读）。
#[derive(Clone, Debug, Default)]
pub struct Geo {
    tables: Vec<(String, Table)>,
}

impl Geo {
    pub fn new() -> Geo {
        Geo::default()
    }

    /// 定义一个命名变量（Nginx `geo $key $name { ... }` 的 `$name`）。
    ///
    /// 名字必须是字母/数字/下划线——它要能写进 `$name` 模板并与内置变量同一个
    /// 词法空间；重复定义直接报错（Nginx 也是启动期报错，后一条不会静默覆盖）。
    pub fn define(mut self, name: &str, table: Table) -> Result<Geo> {
        if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            return Err(GeoError::BadName(name.to_string()));
        }
        if self.tables.iter().any(|(n, _)| n == name) {
            return Err(GeoError::DuplicateName(name.to_string()));
        }
        self.tables.push((name.to_string(), table));
        Ok(self)
    }

    /// 已定义的名字（保持注册顺序）。
    pub fn names(&self) -> Vec<String> {
        self.tables.iter().map(|(n, _)| n.clone()).collect()
    }

    pub fn is_defined(&self, name: &str) -> bool {
        self.tables.iter().any(|(n, _)| n == name)
    }

    /// 按名字查表；未定义的名字返回 `None`（调用方在构造期就该拦下）。
    pub fn lookup(&self, name: &str, facts: &xorevia_vars::Facts) -> Option<Hit> {
        self.tables
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, t)| t.lookup(facts))
    }

    /// 按名字取最终值（未命中 default 也算值）。
    pub fn value(&self, name: &str, facts: &xorevia_vars::Facts) -> Option<String> {
        self.lookup(name, facts).map(|h| h.value().to_string())
    }

    pub fn len(&self) -> usize {
        self.tables.len()
    }

    pub fn is_empty(&self) -> bool {
        self.tables.is_empty()
    }
}

impl xorevia_vars::NamedSource for Geo {
    fn names(&self) -> Vec<String> {
        Geo::names(self)
    }

    fn is_defined(&self, name: &str) -> bool {
        Geo::is_defined(self, name)
    }

    fn value(&self, name: &str, facts: &xorevia_vars::Facts) -> Option<String> {
        Geo::value(self, name, facts)
    }
}

/// 查表用的键：地址（geo）或变量值（map）。
#[derive(Clone, Debug)]
pub enum Key {
    /// 对端地址。命中按"最长前缀"：`10.0.0.0/8` 与 `10.1.2.3` 同时能匹配
    /// `10.1.2.3` 时，`/32` 那条胜出（与 Nginx 的 geo 一致）。
    RemoteAddr,
    /// 某个变量的值（`$http_user_agent`、`$uri`、`$http_x_tenant` ...）。
    Var(xorevia_vars::VarKey),
}

impl Key {
    /// `geo` 的键：对端地址。
    pub fn remote_addr() -> Key {
        Key::RemoteAddr
    }

    /// `map` 的键：某个变量的值。变量名不合法时构造期报错。
    pub fn var(name: &str) -> std::result::Result<Key, xorevia_vars::VarError> {
        Ok(Key::Var(xorevia_vars::VarKey::new(name)?))
    }

    fn key_of(&self, facts: &xorevia_vars::Facts) -> Option<String> {
        match self {
            Key::RemoteAddr => xorevia_vars::RemoteAddrKey.key(facts),
            Key::Var(vk) => vk.key(facts),
        }
    }

    /// 供日志与错误信息使用的键描述。
    pub fn describe(&self) -> String {
        match self {
            Key::RemoteAddr => "$remote_addr".to_string(),
            Key::Var(vk) => format!("${}", vk.r#ref_nginx_name()),
        }
    }
}

/// 查表结果。

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Hit {
    /// 命中某条表项
    Entry(String),
    /// 未命中，落在 default 上（default 值随结果一起给出）
    Default(String),
}

impl Hit {
    /// 取最终值（命中值与 default 都是字符串）。
    pub fn value(&self) -> &str {
        match self {
            Hit::Entry(v) => v,
            Hit::Default(v) => v,
        }
    }

    /// 是否命中具体表项（未命中走 default 时为 false）。
    pub fn matched(&self) -> bool {
        matches!(self, Hit::Entry(_))
    }
}

/// 一张查表。
///
/// 有序表：先精确键、后地址段（段内按前缀长度降序）。这个顺序是 Nginx 的
/// "更具体的规则胜出"在代码里的直接投影，也是本 crate 唯一需要维护的秩序。
#[derive(Debug)]
pub struct Table {
    key: Key,
    default: String,
    exact: Vec<(String, String)>,
    cidrs: Vec<(Cidr, String)>,
    /// `map` 的正则键（`~正则` / `~*正则`）。
    ///
    /// nginx 的顺序：**所有精确键先试**，全部落空后才按**书写顺序**试正则，
    /// 首个命中即返回（正则之间不比较"长短"）。
    regexes: Vec<(xorevia_regex::Regex, String)>,
    /// 命中计数（供观测：这张表到底有没有被用到）
    hits: std::sync::atomic::AtomicU64,
    misses: std::sync::atomic::AtomicU64,
}

impl Table {
    /// 构造一张表。`default` 必填：省略 default 会让"拼错键名"与"键本来就不存在"
    /// 得到同一个空值，那是运维事故，不是宽容。
    pub fn new(key: Key, default: impl Into<String>) -> Table {
        Table {
            key,
            default: default.into(),
            exact: Vec::new(),
            cidrs: Vec::new(),
            regexes: Vec::new(),
            hits: std::sync::atomic::AtomicU64::new(0),
            misses: std::sync::atomic::AtomicU64::new(0),
        }
    }

    /// 加一条精确键（`map` 的常见形态）。
    pub fn exact(mut self, key: &str, value: impl Into<String>) -> Table {
        self.exact.push((key.to_string(), value.into()));
        self
    }

    /// 加一条地址段（`geo` 的常见形态）。
    ///
    /// 键不是 `Key::RemoteAddr` 时返回 [`GeoError::WrongKeyKind`] ——
    /// 往 map 里塞 CIDR 说明配置写错了，静默忽略等于那条规则永远不生效。
    pub fn cidr(
        mut self,
        cidr: &str,
        value: impl Into<String>,
    ) -> std::result::Result<Table, GeoError> {
        if !matches!(self.key, Key::RemoteAddr) {
            return Err(GeoError::WrongKeyKind);
        }
        let parsed =
            Cidr::parse(cidr).map_err(|e| GeoError::BadCidr(cidr.to_string(), e.to_string()))?;
        self.cidrs.push((parsed, value.into()));
        Ok(self)
    }

    /// 加一条正则键（`map $http_user_agent ~* (mobile|android) mobile;`）。
    ///
    /// `pattern` 不带 `~` / `~*` 前缀——那两档由 `case_insensitive` 决定，
    /// 调用方从配置里剥掉再传进来。往 `geo`（地址表）里塞正则是配置错误：
    /// 那条规则会永远不生效，所以构造期直接拒绝。
    pub fn regex(
        mut self,
        pattern: &str,
        case_insensitive: bool,
        value: impl Into<String>,
    ) -> std::result::Result<Table, GeoError> {
        if !matches!(self.key, Key::Var(_)) {
            return Err(GeoError::WrongKeyKind);
        }
        let compiled = if case_insensitive {
            xorevia_regex::Regex::new_ci(pattern)
        } else {
            xorevia_regex::Regex::new(pattern)
        }
        .map_err(|e| GeoError::BadKey {
            key: pattern.to_string(),
            reason: e.to_string(),
        })?;
        self.regexes.push((compiled, value.into()));
        Ok(self)
    }

    /// 查表。`facts` 提供键的取值。
    pub fn lookup(&self, facts: &xorevia_vars::Facts) -> Hit {
        let Some(k) = self.key.key_of(facts) else {
            return self.miss();
        };
        if let Some((_, v)) = self.exact.iter().find(|(ek, _)| *ek == k) {
            self.hits.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            return Hit::Entry(v.clone());
        }
        // nginx 的 map 顺序：精确键全试过之后才轮到正则，正则按书写顺序首个命中
        for (regex, v) in &self.regexes {
            if regex.is_match(&k) {
                self.hits.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                return Hit::Entry(v.clone());
            }
        }
        if matches!(self.key, Key::RemoteAddr)
            && let Ok(ip) = k.parse::<IpAddr>()
        {
            // 最长前缀胜出：先按前缀长度降序，命中即返回
            let mut best: Option<(&Cidr, &String)> = None;
            for (c, v) in &self.cidrs {
                if c.contains(ip) && best.is_none_or(|(bc, _)| c.bits > bc.bits) {
                    best = Some((c, v));
                }
            }
            if let Some((_, v)) = best {
                self.hits.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                return Hit::Entry(v.clone());
            }
        }
        self.miss()
    }

    /// 未命中：记一次并返回 default。
    fn miss(&self) -> Hit {
        self.misses
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Hit::Default(self.default.clone())
    }

    /// default 值（未命中时调用方也能直接读到）。
    pub fn default_value(&self) -> &str {
        &self.default
    }

    /// 表项总数。
    pub fn len(&self) -> usize {
        self.exact.len() + self.cidrs.len() + self.regexes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// 命中 / 未命中计数（观测用：判断这张表是否形同虚设）。
    pub fn counters(&self) -> (u64, u64) {
        (
            self.hits.load(std::sync::atomic::Ordering::Relaxed),
            self.misses.load(std::sync::atomic::Ordering::Relaxed),
        )
    }
}

/// 克隆一张表：表项与 default 照搬，计数器归零。
///
/// 刻意不让计数器跟着走：克隆出来的表通常挂在另一个作用域（另一个 location / 另一个
/// 中间件实例），把命中数加在一起会让"这张表到底有没有被用到"变成读不出来的数。
impl Clone for Table {
    fn clone(&self) -> Table {
        Table {
            key: self.key.clone(),
            default: self.default.clone(),
            exact: self.exact.clone(),
            cidrs: self.cidrs.clone(),
            regexes: self.regexes.clone(),
            hits: std::sync::atomic::AtomicU64::new(0),
            misses: std::sync::atomic::AtomicU64::new(0),
        }
    }
}

/// 构造期错误。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GeoError {
    /// 往非地址键的表里加了地址段
    WrongKeyKind,
    /// CIDR 字面量非法
    BadCidr(String, String),
    /// 变量名不合法（必须是 `[A-Za-z0-9_]+`）
    BadName(String),
    /// `map` 的正则键非法
    BadKey { key: String, reason: String },
    /// 同名变量重复定义
    DuplicateName(String),
}

impl fmt::Display for GeoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            GeoError::WrongKeyKind => write!(
                f,
                "地址段/正则条目用错了表类型：CIDR 只能进 geo（键 $remote_addr），正则只能进 map（键是变量）"
            ),
            GeoError::BadCidr(c, why) => write!(f, "非法 CIDR {c}: {why}"),
            GeoError::BadName(n) => {
                write!(f, "非法变量名 {n:?}：只允许字母/数字/下划线且不能为空")
            }
            GeoError::BadKey { key, reason } => {
                write!(f, "map 的正则键 {key:?} 非法: {reason}")
            }
            GeoError::DuplicateName(n) => write!(f, "变量 ${n} 重复定义"),
        }
    }
}

impl std::error::Error for GeoError {}

/// 构造结果。
pub type Result<T> = std::result::Result<T, GeoError>;

#[cfg(test)]
mod tests {
    use super::*;
    use xorevia_vars::Facts;

    fn facts(addr: &str) -> Facts {
        Facts {
            remote_addr: addr.to_string(),
            ..Default::default()
        }
    }

    #[test]
    fn geo_matches_longest_prefix() {
        let t = Table::new(Key::remote_addr(), "wan")
            .cidr("10.0.0.0/8", "lan")
            .unwrap()
            .cidr("10.1.2.0/24", "office")
            .unwrap();
        // /24 比 /8 更具体 → office
        assert_eq!(t.lookup(&facts("10.1.2.3")).value(), "office");
        // 只命中 /8 → lan
        assert_eq!(t.lookup(&facts("10.9.9.9")).value(), "lan");
        // 都不命中 → default
        assert_eq!(t.lookup(&facts("203.0.113.7")).value(), "wan");
    }

    #[test]
    fn geo_family_isolation() {
        // v6 地址不能被 v4 段命中（`0.0.0.0/0` 也不许吃掉 v6）
        let t = Table::new(Key::remote_addr(), "wan")
            .cidr("0.0.0.0/0", "all-v4")
            .unwrap();
        assert_eq!(t.lookup(&facts("198.51.100.1")).value(), "all-v4");
        assert_eq!(t.lookup(&facts("2001:db8::1")).value(), "wan");
    }

    #[test]
    fn geo_v4_mapped_is_the_same_host() {
        let t = Table::new(Key::remote_addr(), "wan")
            .cidr("127.0.0.0/8", "local")
            .unwrap();
        assert_eq!(t.lookup(&facts("::ffff:127.0.0.1")).value(), "local");
    }

    #[test]
    fn map_exact_and_default() {
        let t = Table::new(Key::var("http_x_tenant").unwrap(), "free").exact("acme", "enterprise");
        let f = Facts::default();
        assert_eq!(t.lookup(&f).value(), "free", "键取不到 → default");
        let mut f = Facts::default();
        f.headers.insert("x-tenant", "acme");
        assert_eq!(t.lookup(&f).value(), "enterprise", "头部键来自 Facts 快照");
        // uri 做键更直白
        let t2 = Table::new(Key::var("uri").unwrap(), "other")
            .exact("/api/health", "probe")
            .exact("/api/users", "crud");
        let mut f2 = Facts {
            uri: "/api/health".to_string(),
            ..Facts::default()
        };
        assert_eq!(t2.lookup(&f2).value(), "probe");
        f2.uri = "/api/nope".to_string();
        assert_eq!(t2.lookup(&f2).value(), "other");
    }

    #[test]
    fn cidr_entry_rejected_on_map_key() {
        let err = Table::new(Key::var("uri").unwrap(), "x")
            .cidr("10.0.0.0/8", "lan")
            .unwrap_err();
        assert_eq!(err, GeoError::WrongKeyKind);
    }

    #[test]
    fn bad_cidr_is_reported_not_clamped() {
        let err = Table::new(Key::remote_addr(), "x")
            .cidr("10.0.0.0/777", "lan")
            .unwrap_err();
        assert!(matches!(err, GeoError::BadCidr(_, _)));
    }

    #[test]
    fn counters_distinguish_hit_and_miss() {
        let t = Table::new(Key::remote_addr(), "wan")
            .cidr("10.0.0.0/8", "lan")
            .unwrap();
        let _ = t.lookup(&facts("10.1.1.1"));
        let _ = t.lookup(&facts("203.0.113.7"));
        assert_eq!(t.counters(), (1, 1));
    }

    #[test]
    fn registry_exposes_named_variables_and_rejects_typos() {
        let geo = Geo::new()
            .define(
                "region",
                Table::new(Key::remote_addr(), "wan")
                    .cidr("10.0.0.0/8", "lan")
                    .unwrap(),
            )
            .unwrap()
            .define(
                "tier",
                Table::new(Key::var("http_x_tenant").unwrap(), "free").exact("acme", "pro"),
            )
            .unwrap();
        let mut f = facts("10.1.2.3");
        f.headers.insert("x-tenant", "acme");
        assert_eq!(geo.value("region", &f).as_deref(), Some("lan"));
        assert_eq!(geo.value("tier", &f).as_deref(), Some("pro"));
        assert_eq!(geo.value("nope", &f), None);
        assert!(geo.is_defined("region"));
        assert_eq!(geo.len(), 2);

        // 模板构造期就能挡住拼错的名字
        let t = xorevia_vars::Template::compile_with("$region/$tier", Some(&geo)).unwrap();
        assert_eq!(
            t.render(&f, &|r| match r {
                xorevia_vars::Ref::Named(n) => geo.value(n, &f),
                _ => None,
            }),
            "lan/pro"
        );
        assert!(xorevia_vars::Template::compile_with("$regoin", Some(&geo)).is_err());
    }

    #[test]
    fn registry_rejects_bad_and_duplicate_names() {
        let t = Table::new(Key::remote_addr(), "x");
        assert!(matches!(
            Geo::new().define("bad-name", t.clone()),
            Err(GeoError::BadName(_))
        ));
        let g = Geo::new().define("region", t.clone()).unwrap();
        assert!(matches!(
            g.define("region", t),
            Err(GeoError::DuplicateName(_))
        ));
    }

    /// `map $http_user_agent ~* (mobile|android) mobile;`
    #[test]
    fn map_regex_keys_match_and_prefer_exact() {
        let table = Table::new(Key::var("http_user_agent").unwrap(), "-")
            .exact("curl/8.0", "curl")
            .regex("(mobile|android)", true, "mobile")
            .expect("合法");
        let mut facts = xorevia_vars::Facts::new();
        facts
            .headers
            .insert("user-agent", "Mozilla/5.0 (Android 13)");
        assert_eq!(table.lookup(&facts), Hit::Entry("mobile".into()));
        facts.headers.insert("user-agent", "curl/8.0");
        assert_eq!(
            table.lookup(&facts),
            Hit::Entry("curl".into()),
            "精确键必须优先于正则"
        );
        facts.headers.insert("user-agent", "Mozilla/5.0 (X11)");
        assert_eq!(table.lookup(&facts), Hit::Default("-".into()));
    }

    /// 正则之间按**书写顺序**首个命中，不比较长短。
    #[test]
    fn map_regex_keys_are_tried_in_writing_order() {
        let table = Table::new(Key::var("http_user_agent").unwrap(), "-")
            .regex(r"Chrome", false, "chrome")
            .expect("合法")
            .regex(r"Chrome/[0-9]+", false, "chrome-versioned")
            .expect("合法");
        let mut facts = xorevia_vars::Facts::new();
        facts.headers.insert("user-agent", "Chrome/120");
        assert_eq!(
            table.lookup(&facts),
            Hit::Entry("chrome".into()),
            "先写的那条胜出（nginx 同口径）"
        );
    }

    /// 往 `geo`（地址表）里塞正则必须构造期报错，不能留一条永不生效的规则。
    #[test]
    fn regex_keys_are_rejected_on_address_tables() {
        let err = Table::new(Key::remote_addr(), "-")
            .regex("^10", false, "x")
            .expect_err("应报错");
        assert_eq!(err, GeoError::WrongKeyKind);
    }

    /// 非法正则在构造期报错。
    #[test]
    fn malformed_map_regex_fails_at_construction() {
        let err = Table::new(Key::var("uri").unwrap(), "-")
            .regex("^(unclosed", false, "x")
            .expect_err("应报错");
        assert!(matches!(err, GeoError::BadKey { .. }));
    }
}
