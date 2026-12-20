//! 编译期语言包的汇总与安装入口。
//!
//! 语言包按 Cargo feature 编入二进制（如 `i18n-zh` 打开 `xorevia-i18n-zh`），
//! 门面在这里把它们汇总成可注册的 [`LanguagePack`]。注册/切换仍由
//! [`xorevia_core::i18n`] 负责，本模块不引入第二套运行时，也不读任何文件。
//!
//! 典型用法（独立版 `[i18n].locale = "zh"` 的比较链）：
//! ```no_run
//! use xorevia::locale;
//!
//! // 未编入该语言时返回 UnknownLocale，启动期明确失败而不是静默用英文。
//! let installed = locale::install("zh").expect("需要 --features i18n-zh");
//! assert_eq!(installed.as_str(), "zh");
//! ```
//!
//! 英文基线永远可用，不需要任何 feature。

use xorevia_core::i18n::{self, LanguagePack, Locale, LocaleError};

/// 当前二进制编入的**非英语**内置语言包。
///
/// 英文基线不在这里：它由 `LanguagePack::english()` 始终提供，是回退链的最后一跳。
pub fn builtin_packs() -> Vec<LanguagePack> {
    #[cfg(feature = "i18n-zh")]
    {
        vec![xorevia_i18n_zh::pack()]
    }
    #[cfg(not(feature = "i18n-zh"))]
    {
        Vec::new()
    }
}

/// 编译期可用的语言标签（含英文基线，按标签排序）。
pub fn available() -> Vec<Locale> {
    let mut tags = vec![Locale::new(i18n::DEFAULT_LOCALE)];
    tags.extend(builtin_packs().into_iter().map(|p| p.locale().clone()));
    tags.sort_by_key(|l| l.as_str().to_string());
    tags.dedup();
    tags
}

/// 该语言是否已编入当前二进制（英文基线永远可用）。
///
/// 匹配规则与回退链一致：`zh-CN` / `zh-TW` 都能命中 `zh` 包（地区变体走
/// 基础语言回退）；要区分地区文案，请提供 `zh-TW` 专属包——`install` 会优先
/// 精确匹配，精确包不存在时才回退到基础语言。
pub fn supports(tag: &str) -> bool {
    let wanted = Locale::new(tag);
    wanted.language() == i18n::DEFAULT_LOCALE
        || builtin_packs().iter().any(|p| {
            p.locale().as_str() == wanted.as_str() || p.locale().language() == wanted.language()
        })
}

/// 注册并切换到编译期语言包；该语言未编入时返回 [`LocaleError::UnknownLocale`]。
///
/// 传入 `zh-CN` 且只编入 `zh` 时，语言包按 `zh` 注册、当前语言保留 `zh-CN`，
/// 翻译走 "当前语言 → 基础语言 → 英文" 的回退链，与 `i18n::translate_for` 一致。
pub fn install(tag: &str) -> Result<Locale, LocaleError> {
    let wanted = Locale::new(tag);
    if wanted.language() == i18n::DEFAULT_LOCALE {
        // 英文基线按语言回退，`en-US` 不需要注册一份重复的英文包。
        i18n::set_locale(wanted.clone())?;
        return Ok(wanted);
    }
    let packs = builtin_packs();
    // 精确标签优先（zh-TW 专属包 > zh 基础包），否则按基础语言回退。
    let pack = packs
        .iter()
        .find(|p| p.locale().as_str() == wanted.as_str())
        .cloned()
        .or_else(|| {
            packs
                .into_iter()
                .find(|p| p.locale().language() == wanted.language())
        });
    let Some(pack) = pack else {
        return Err(LocaleError::UnknownLocale(wanted.to_string()));
    };
    i18n::register_pack(pack)?;
    i18n::set_locale(wanted.clone())?;
    Ok(wanted)
}

#[cfg(test)]
mod tests {
    use std::sync::{Mutex, MutexGuard};

    use super::*;

    // `set_locale` 是进程级状态；同一测试二进制里的安装/切换用例必须串行，
    // 否则一个用例可能在另一个用例的安装与断言之间切走语言。
    static LOCALE_TEST_LOCK: Mutex<()> = Mutex::new(());

    fn locale_test_guard() -> MutexGuard<'static, ()> {
        LOCALE_TEST_LOCK.lock().unwrap_or_else(|p| p.into_inner())
    }

    #[test]
    fn english_is_always_available_including_regional_variants() {
        let _guard = locale_test_guard();
        assert!(supports("en"));
        assert!(supports("en-US"));
        assert!(supports("en-GB"));
        assert!(available().iter().any(|l| l.as_str() == "en"));
        assert_eq!(install("en").expect("英文基线").as_str(), "en");

        let installed = install("en-US").expect("英语地区变体应回退到英文基线");
        assert_eq!(installed.as_str(), "en-US");
        assert_eq!(i18n::translate("error.not_found"), "Resource not found");
        install("en").expect("恢复英文");
    }

    #[cfg(not(feature = "i18n-zh"))]
    #[test]
    fn chinese_is_absent_without_the_feature() {
        assert!(!supports("zh"));
        assert!(available().iter().all(|l| l.as_str() != "zh"));
        assert_eq!(
            install("zh"),
            Err(LocaleError::UnknownLocale("zh".to_string()))
        );
    }

    #[cfg(feature = "i18n-zh")]
    #[test]
    fn chinese_pack_is_listed_and_translates() {
        let _guard = locale_test_guard();
        assert!(supports("zh"));
        assert!(supports("zh-CN"));
        assert!(available().iter().any(|l| l.as_str() == "zh"));

        let installed = install("zh-CN").expect("i18n-zh 已编入");
        assert_eq!(installed.as_str(), "zh-CN");
        assert_eq!(i18n::translate("error.not_found"), "资源不存在");

        // 测试污染全局语言：恢复英文，避免影响同一测试二进制里的其它用例。
        install("en").expect("恢复英文");
    }

    #[test]
    fn unknown_locale_is_rejected() {
        assert!(!supports("fr"));
        assert_eq!(
            install("fr"),
            Err(LocaleError::UnknownLocale("fr".to_string()))
        );
    }
}
