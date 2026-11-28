//! 进程级多语言注册表：默认英文，语言包可插拔。
//!
//! 设计取向：
//! - **默认英文**：框架对外消息一律以英文为基线，避免把某种语言硬编码成协议语义。
//! - **语言包可插拔**：任何组件/宿主都能在启动期注册一份 [`LanguagePack`]，
//!   不需要改框架源码；同语言重复注册会覆盖旧包，便于热替换。
//! - **零第三方依赖**：只用 `std`，不引入 fluent / gettext 之类的运行时。
//! - **回退链**：当前语言 → 当前语言的基础语言（如 `zh-CN` → `zh`）→ 内置英文 → key 本身。
//!   缺一条翻译只会退化显示，绝不会让请求失败。
//!
//! 典型用法：
//! ```no_run
//! use xorevia_core::i18n::{self, LanguagePack};
//!
//! let zh = LanguagePack::new("zh-CN")
//!     .with("error.not_found", "资源不存在");
//! i18n::register_pack(zh).unwrap();
//! i18n::set_locale("zh-CN").unwrap();
//! assert_eq!(i18n::translate("error.not_found"), "资源不存在");
//! ```

use std::collections::HashMap;
use std::fmt;
use std::sync::{OnceLock, RwLock};

/// 默认语言标签（所有内置消息的基线）。
pub const DEFAULT_LOCALE: &str = "en";

/// BCP 47 风格的语言标签（如 `en`、`zh-CN`）。不做严格校验，只做规范化与基础语言提取。
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Locale(String);

impl Locale {
    /// 构造语言标签：去空白、小写化语言子标签但保留地区大小写习惯（`zh-CN`）。
    pub fn new(tag: impl Into<String>) -> Self {
        let raw = tag.into();
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Self(DEFAULT_LOCALE.to_string());
        }
        let mut parts = trimmed.split('-');
        let language = parts.next().unwrap_or_default().to_ascii_lowercase();
        let mut rest: Vec<String> = parts.map(|s| s.to_string()).collect();
        // 地区子标签规范成大写（`zh-cn` → `zh-CN`），其余子标签原样保留。
        if let Some(region) = rest.first_mut() {
            *region = region.to_ascii_uppercase();
        }
        if rest.is_empty() {
            Self(language)
        } else {
            Self(format!("{}-{}", language, rest.join("-")))
        }
    }

    /// 语言标签字符串。
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// 基础语言（`zh-CN` → `zh`），用于回退查找。
    pub fn language(&self) -> &str {
        self.0.split('-').next().unwrap_or(DEFAULT_LOCALE)
    }
}

impl From<&str> for Locale {
    fn from(tag: &str) -> Self {
        Self::new(tag)
    }
}

impl From<String> for Locale {
    fn from(tag: String) -> Self {
        Self::new(tag)
    }
}

impl fmt::Display for Locale {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// 一份语言包：某个语言标签下的 key → 文案映射。
#[derive(Debug, Clone)]
pub struct LanguagePack {
    locale: Locale,
    fallback: Option<Locale>,
    entries: HashMap<String, String>,
}

impl LanguagePack {
    /// 新建空语言包。
    pub fn new(locale: impl Into<Locale>) -> Self {
        Self {
            locale: locale.into(),
            fallback: None,
            entries: HashMap::new(),
        }
    }

    /// 追加一条翻译。
    pub fn with(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.entries.insert(key.into(), value.into());
        self
    }

    /// 指定翻译缺失时的回退语言（默认回退链已含基础语言与英文，这里可额外插入一跳）。
    pub fn with_fallback(mut self, locale: impl Into<Locale>) -> Self {
        self.fallback = Some(locale.into());
        self
    }

    /// 所属语言标签。
    pub fn locale(&self) -> &Locale {
        &self.locale
    }

    /// 翻译条目数。
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// 是否为空包。
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// 语言包注册错误。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LocaleError {
    /// 试图切换到未注册的语言。
    UnknownLocale(String),
}

impl fmt::Display for LocaleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownLocale(tag) => write!(f, "locale is not registered: {tag}"),
        }
    }
}

impl std::error::Error for LocaleError {}

#[derive(Debug)]
struct State {
    locale: Locale,
    packs: HashMap<Locale, LanguagePack>,
}

fn state() -> &'static RwLock<State> {
    static STATE: OnceLock<RwLock<State>> = OnceLock::new();
    STATE.get_or_init(|| {
        RwLock::new(State {
            locale: Locale::new(DEFAULT_LOCALE),
            packs: HashMap::new(),
        })
    })
}

fn lock() -> std::sync::RwLockWriteGuard<'static, State> {
    // 中毒时取回内部数据：多语言表只是文案，不应因别的线程 panic 而让请求失败。
    state().write().unwrap_or_else(|p| p.into_inner())
}

fn read() -> std::sync::RwLockReadGuard<'static, State> {
    state().read().unwrap_or_else(|p| p.into_inner())
}

/// 注册（或替换）一份语言包。
pub fn register_pack(pack: LanguagePack) -> Result<(), LocaleError> {
    let mut s = lock();
    s.packs.insert(pack.locale().clone(), pack);
    Ok(())
}

/// 当前进程语言（默认 `en`）。
pub fn locale() -> Locale {
    read().locale.clone()
}

/// 切换当前进程语言；必须先注册对应语言包（内置英文永远可用）。
pub fn set_locale(tag: impl Into<Locale>) -> Result<(), LocaleError> {
    let wanted = tag.into();
    let mut s = lock();
    if wanted.as_str() != DEFAULT_LOCALE
        && !s.packs.contains_key(&wanted)
        && !s.packs.contains_key(&Locale::new(wanted.language()))
    {
        return Err(LocaleError::UnknownLocale(wanted.to_string()));
    }
    s.locale = wanted;
    Ok(())
}

/// 已注册的语言标签（含内置英文，按字典序）。
pub fn available_locales() -> Vec<Locale> {
    let s = read();
    let mut tags: Vec<Locale> = s.packs.keys().cloned().collect();
    if !tags.iter().any(|l| l.as_str() == DEFAULT_LOCALE) {
        tags.push(Locale::new(DEFAULT_LOCALE));
    }
    tags.sort_by_key(|l| l.as_str().to_string());
    tags
}

/// 用当前语言翻译 key。
pub fn translate(key: &str) -> String {
    let current = locale();
    translate_for(&current, key)
}

/// 用指定语言翻译 key；走完整回退链。
pub fn translate_for(tag: &Locale, key: &str) -> String {
    let s = read();
    let en = LanguagePack::english();
    let mut chain = Vec::new();
    chain.push(tag.clone());
    if tag.language() != tag.as_str() {
        chain.push(Locale::new(tag.language()));
    }
    if let Some(pack) = s.packs.get(tag) {
        if let Some(extra) = &pack.fallback {
            chain.push(extra.clone());
        }
    }
    chain.push(Locale::new(DEFAULT_LOCALE));

    for candidate in chain {
        if candidate.as_str() == DEFAULT_LOCALE {
            if let Some(v) = en.entries.get(key) {
                return v.clone();
            }
        } else if let Some(v) = s.packs.get(&candidate).and_then(|p| p.entries.get(key)) {
            return v.clone();
        }
    }
    key.to_string()
}

impl LanguagePack {
    /// 内置英文包：框架所有对外错误消息的基线，始终可用。
    pub fn english() -> Self {
        Self::new(DEFAULT_LOCALE)
            .with("error.not_found", "Resource not found")
            .with("error.method_not_allowed", "Method not allowed for this path")
            .with("error.request_timeout", "Request timed out")
            .with("error.payload_too_large", "Request body too large")
            .with("error.uri_too_long", "Request URI too long")
            .with("error.range_not_satisfiable", "Range not satisfiable")
            .with("error.too_many_requests", "Too many requests")
            .with("error.header_fields_too_large", "Request header too large")
            .with("error.internal", "Internal server error")
            .with("common.ok", "OK")
            .with("common.cancel", "Cancel")
    }

    /// 内置中文包（默认不注册，调用方按需 `register_pack`）。
    pub fn chinese() -> Self {
        Self::new("zh")
            .with("error.not_found", "资源不存在")
            .with("error.method_not_allowed", "该路径不支持此方法")
            .with("error.request_timeout", "请求超时")
            .with("error.payload_too_large", "请求体超出限制")
            .with("error.uri_too_long", "请求 URI 过长")
            .with("error.range_not_satisfiable", "Range 超出资源范围")
            .with("error.too_many_requests", "请求过于频繁")
            .with("error.header_fields_too_large", "请求头过大")
            .with("error.internal", "服务器内部错误")
            .with("common.ok", "确定")
            .with("common.cancel", "取消")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locale_normalizes_tags_and_extracts_language() {
        let l = Locale::new(" ZH-cn ");
        assert_eq!(l.as_str(), "zh-CN");
        assert_eq!(l.language(), "zh");
    }

    #[test]
    fn default_is_english_and_unknown_key_falls_back_to_key() {
        let key = "i18n.test.unused.key";
        assert_eq!(translate(key), key);
        assert_eq!(translate("error.not_found"), "Resource not found");
    }

    #[test]
    fn registered_pack_overrides_english_and_falls_back_to_base_language() {
        register_pack(
            LanguagePack::chinese()
                .with("i18n.test.greeting", "你好")
                .with("i18n.test.only_base", "基础语言"),
        )
        .unwrap();
        assert_eq!(
            translate_for(&Locale::new("zh-CN"), "i18n.test.greeting"),
            "你好"
        );
        assert_eq!(
            translate_for(&Locale::new("zh-CN"), "i18n.test.only_base"),
            "基础语言"
        );
        assert_eq!(
            translate_for(&Locale::new("zh-CN"), "error.not_found"),
            "资源不存在"
        );
    }

    #[test]
    fn setting_unregistered_locale_is_an_error() {
        let err = set_locale("xx-YY").unwrap_err();
        assert_eq!(err, LocaleError::UnknownLocale("xx-YY".to_string()));
    }
}
