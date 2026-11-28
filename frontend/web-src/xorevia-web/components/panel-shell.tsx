"use client"

/**
 * 面板外壳：侧边导航 + 顶栏 + 内容区。
 *
 * ## 为什么不用 next/link 而是 useState 切页
 *
 * 面板的每个"页面"都是同一份实时数据的另一种视图（仪表盘/站点/文件）。
 * 用路由切过去会让每次切换都重新走一遍 Next 的导航 + 数据获取，
 * 而面板用户的实际行为是"在两个视图间反复横跳对比"。用状态切页零延迟，
 * 且不需要为每个视图建一个 route 文件。
 *
 * 代价是浏览器后退键失效 —— 面板是工具型应用（对比 1Panel/宝塔），
 * 工具型应用的可用性优先级高于"符合网页习惯"。
 */

import { useState } from "react"
import { cn } from "@/lib/utils"
import { useI18n } from "@/components/locale-provider"

export type PanelPage = "dashboard" | "sites" | "files" | "monitor"

const NAV: { id: PanelPage; label: string; hint: string }[] = [
  { id: "dashboard", label: "仪表盘", hint: "系统总览" },
  { id: "monitor", label: "监控", hint: "实时曲线" },
  { id: "sites", label: "站点", hint: "虚拟主机" },
  { id: "files", label: "文件", hint: "文件管理" },
]

export interface PanelShellProps {
  /** 当前页 */
  page: PanelPage
  onNavigate: (p: PanelPage) => void
  /** 顶栏右侧的状态文字（连接状态等） */
  status?: React.ReactNode
  /** 已登录的管理员用户名（显示在顶栏，注销按钮旁） */
  username?: string
  /** 注销：服务端删会话，页面回登录界面 */
  onLogout?: () => void
  children: React.ReactNode
}

export function PanelShell({
  page,
  onNavigate,
  status,
  username,
  onLogout,
  children,
}: PanelShellProps) {
  const { locale, setLocale } = useI18n()
  return (
    <div className="flex min-h-svh bg-background">
      {/* 侧边导航 */}
      <aside className="sticky top-0 flex h-svh w-56 shrink-0 flex-col border-r border-border bg-sidebar">
        <div className="flex h-14 items-center gap-2 border-b border-border px-4">
          <div className="flex size-7 items-center justify-center rounded-lg bg-primary text-primary-foreground text-xs font-bold">
            X
          </div>
          <div className="min-w-0">
            <div className="truncate text-sm font-medium">Xorevia 面板</div>
            <div className="truncate text-[10px] text-muted-foreground">
              服务器管理
            </div>
          </div>
        </div>
        <nav className="flex flex-col gap-0.5 p-2">
          {NAV.map((item) => (
            <button
              key={item.id}
              type="button"
              onClick={() => onNavigate(item.id)}
              aria-current={page === item.id ? "page" : undefined}
              className={cn(
                "flex flex-col items-start gap-0.5 rounded-lg px-3 py-2 text-left transition-colors",
                page === item.id
                  ? "bg-sidebar-accent text-sidebar-accent-foreground"
                  : "text-muted-foreground hover:bg-sidebar-accent/50 hover:text-foreground",
              )}
            >
              <span className="text-sm font-medium">{item.label}</span>
              <span className="text-[10px] opacity-70">{item.hint}</span>
            </button>
          ))}
        </nav>
        <div className="mt-auto border-t border-border p-3 text-[10px] leading-relaxed text-muted-foreground">
          所有操作仅作用于本机。
          <br />
          删除与覆盖不可撤销。
        </div>
      </aside>

      {/* 主区 */}
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-10 flex h-14 items-center justify-between border-b border-border bg-background/95 px-6 backdrop-blur">
          <h1 className="text-sm font-medium">
            {NAV.find((n) => n.id === page)?.label ?? "面板"}
          </h1>
          <div className="flex items-center gap-3">
            <select
              aria-label="Language"
              value={locale}
              onChange={(e) => setLocale(e.target.value)}
              className="rounded-md border border-border bg-background px-2 py-1 text-xs"
            >
              <option value="en">English</option>
              <option value="zh">中文</option>
            </select>
            <div className="text-xs text-muted-foreground">{status}</div>
            {username && (
              <div className="flex items-center gap-2 border-l border-border pl-3">
                <span className="text-xs text-muted-foreground" title="当前登录用户">
                  {username}
                </span>
                {onLogout && (
                  <button
                    type="button"
                    onClick={onLogout}
                    className="rounded-md border border-border px-2 py-1 text-xs text-muted-foreground transition-colors hover:bg-muted hover:text-foreground"
                  >
                    退出
                  </button>
                )}
              </div>
            )}
          </div>
        </header>
        <main className="flex-1 p-6">{children}</main>
      </div>
    </div>
  )
}
