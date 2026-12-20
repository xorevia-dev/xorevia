//! 中文语言包：编译期数据 crate，由门面 feature `i18n-zh` 选入。
//!
//! 为什么是 crate 而不是运行时 JSON：
//! - 语言包是**数据**，不是配置。编进二进制意味着启动期零文件 IO、零路径/权限面，
//!   也不会把"读不到语言包"变成一种线上故障；
//! - 代价是新增语言必须重新编译，这与 nginx 的模块化编译口径一致；
//! - 门面只负责按 feature 把包汇总成 [`LanguagePack`]，注册与切换仍走
//!   `xorevia_core::i18n::{register_pack, set_locale}`，没有第二套运行时。
//!
//! 英文基线（回退链的最后一跳）仍在 `xorevia_core::i18n::LanguagePack::english()`；
//! 本 crate 只承载非英语译文。谁新增了框架固定消息，两边必须同时补齐——
//! 下面的 `covers_every_english_key` 测试会把漏翻钉死。

use xorevia_core::i18n::LanguagePack;

/// 语言标签（BCP 47）。
pub const LOCALE: &str = "zh";

/// 框架固定消息的中文译文（`key` 与英文基线一一对应）。
pub const MESSAGES: &[(&str, &str)] = &[
    ("error.not_found", "资源不存在"),
    ("error.route_not_found", "未匹配路由：{method} {path}"),
    ("error.method_not_allowed", "该路径不支持此方法"),
    ("error.request_timeout", "请求超时"),
    ("error.payload_too_large", "请求体超出限制"),
    ("error.uri_too_long", "请求 URI 过长"),
    ("error.range_not_satisfiable", "Range 超出资源范围"),
    ("error.too_many_requests", "请求过于频繁"),
    ("error.header_fields_too_large", "请求头过大"),
    ("error.internal", "服务器内部错误"),
    ("common.ok", "确定"),
    ("common.cancel", "取消"),
];

/// 构造一份可直接 `register_pack` 的中文语言包。
pub fn pack() -> LanguagePack {
    LanguagePack::from_pairs(LOCALE, MESSAGES)
}

#[cfg(test)]
mod tests {
    use super::*;
    use xorevia_core::i18n::{self, Locale};

    /// 英文基线的全部 key；新增固定消息时这里与 `MESSAGES` 一起改。
    const ENGLISH_KEYS: &[&str] = &[
        "error.not_found",
        "error.route_not_found",
        "error.method_not_allowed",
        "error.request_timeout",
        "error.payload_too_large",
        "error.uri_too_long",
        "error.range_not_satisfiable",
        "error.too_many_requests",
        "error.header_fields_too_large",
        "error.internal",
        "common.ok",
        "common.cancel",
    ];

    #[test]
    fn covers_every_english_key() {
        for key in ENGLISH_KEYS {
            assert!(
                MESSAGES.iter().any(|(k, _)| k == key),
                "中文语言包缺少 key: {key}"
            );
        }
        assert_eq!(MESSAGES.len(), ENGLISH_KEYS.len(), "中文语言包有多余 key");
    }

    #[test]
    fn pack_has_the_expected_locale_and_size() {
        let pack = pack();
        assert_eq!(pack.locale().as_str(), LOCALE);
        assert_eq!(pack.len(), MESSAGES.len());
        assert_eq!(pack.locale().language(), "zh");
    }

    #[test]
    fn registered_pack_translates_framework_errors() {
        i18n::register_pack(pack()).expect("注册中文包");
        let zh = Locale::new("zh-CN");
        assert_eq!(i18n::translate_for(&zh, "error.not_found"), "资源不存在");
        // 缺翻译仍回退英文基线，不会把 key 抛给客户端。
        assert_eq!(
            i18n::translate_for(&zh, "i18n.test.missing.everywhere"),
            "i18n.test.missing.everywhere"
        );
    }
}
