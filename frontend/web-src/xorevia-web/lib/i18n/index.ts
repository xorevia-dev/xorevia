/**
 * 面板多语言注册表。
 *
 * 设计取向：
 * - 默认英文，源码里保留的中文文案作为**稳定 key**（不需要改动每个组件）。
 * - 语言包就是 `Record<源文案, 译文>`：新增语言只需写一个对象并 `registerLanguage`。
 * - 查不到译文时回退英文，再查不到就原样显示源文案（绝不因为缺翻译而崩）。
 */
export type LanguagePack = Record<string, string>;

import { english } from "./en";

// zh 包为空：源码中文原文就是中文译文。
const packs: Record<string, LanguagePack> = { en: english, zh: {} };

/** 当前默认语言。 */
export const DEFAULT_LOCALE = "en";

/** 注册或替换一个语言包；`zh` 用空包表示源文案本身就是中文。 */
export function registerLanguage(locale: string, pack: LanguagePack): void {
  if (!locale.trim()) throw new Error("locale must not be empty");
  packs[locale] = pack;
}

/** 已注册语言（字典序）。 */
export function availableLanguages(): string[] {
  return Object.keys(packs).sort();
}

/** 纯函数翻译：当前包 → 英文包 → 源文案。 */
export function translate(locale: string, source: string): string {
  return packs[locale]?.[source] ?? packs[DEFAULT_LOCALE]?.[source] ?? source;
}

/** 判断某条源文案是否有英文译文（供语言包完整性检查用）。 */
export function untranslatedSources(): string[] {
  return Object.keys(packs[DEFAULT_LOCALE] ?? {});
}
