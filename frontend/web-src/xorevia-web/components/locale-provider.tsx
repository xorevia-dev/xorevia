"use client"

/**
 * 面板语言上下文。
 *
 * 为什么同时提供 t() 与文本节点翻译：
 * - 新代码用 `t("中文原文")` 显式翻译，类型安全、可测试；
 * - 历史组件的纯展示文案无需逐个改写：挂载后对文本节点套用同一份语言包。
 *   静态导出的面板没有服务端 i18n 路由，这是零构建配置的折中。
 */
import { createContext, useContext, useEffect, useMemo, useState } from "react"
import { availableLanguages, DEFAULT_LOCALE, translate } from "@/lib/i18n"

type LocaleContextValue = {
  locale: string
  setLocale: (locale: string) => void
  t: (source: string) => string
  languages: string[]
}

const LocaleContext = createContext<LocaleContextValue | null>(null)
const STORAGE_KEY = "xorevia-locale"

/** 保存每个文本节点首次出现时的原文，切回源语言时用它还原。 */
const originals = new WeakMap<Text, string>()
let applying = false

function applyToDom(locale: string): void {
  applying = true
  try {
    const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT)
    let node: Node | null
    while ((node = walker.nextNode())) {
      const text = node as Text
      if (!originals.has(text)) originals.set(text, text.nodeValue ?? "")
      const raw = originals.get(text)!
      const source = raw.trim()
      if (!source) continue
      // zh 包为空：源文案本身就是中文，直接还原原文
      const next = locale === "zh" ? source : translate(locale, source)
      if (next === source) {
        if (text.nodeValue !== raw) text.nodeValue = raw
        continue
      }
      const lead = raw.match(/^\s*/)?.[0] ?? ""
      const tail = raw.match(/\s*$/)?.[0] ?? ""
      const value = lead + next + tail
      if (text.nodeValue !== value) text.nodeValue = value
    }
  } finally {
    applying = false
  }
}

export function LocaleProvider({ children }: { children: React.ReactNode }) {
  const [locale, setLocaleState] = useState<string>(DEFAULT_LOCALE)

  useEffect(() => {
    const saved = window.localStorage.getItem(STORAGE_KEY)
    if (saved) setLocaleState(saved)
  }, [])

  useEffect(() => {
    document.documentElement.lang = locale === "zh" ? "zh-CN" : "en"
    applyToDom(locale)
    const observer = new MutationObserver(() => {
      if (!applying) applyToDom(locale)
    })
    observer.observe(document.body, {
      childList: true,
      subtree: true,
      characterData: true,
    })
    return () => observer.disconnect()
  }, [locale])

  const value = useMemo<LocaleContextValue>(() => {
    return {
      locale,
      setLocale: (next) => {
        window.localStorage.setItem(STORAGE_KEY, next)
        setLocaleState(next)
      },
      t: (source) => (locale === "zh" ? source : translate(locale, source)),
      languages: availableLanguages(),
    }
  }, [locale])

  return <LocaleContext.Provider value={value}>{children}</LocaleContext.Provider>
}

export function useI18n(): LocaleContextValue {
  const ctx = useContext(LocaleContext)
  if (!ctx) throw new Error("useI18n must be used inside LocaleProvider")
  return ctx
}
