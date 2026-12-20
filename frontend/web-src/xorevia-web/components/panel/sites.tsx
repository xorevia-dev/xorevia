"use client"

/**
 * 站点管理页：虚拟主机 CRUD。
 *
 * ## 为什么 UI 上到处提示"需重启生效"
 *
 * 本项目没有配置热更新（`hot-reload` 是已删除的假开关，缺口登记在 docs/agent/13 §A）。
 * 面板**如实在 UI 上说明这一点**，而不是让用户以为点一下开关服务就重启了。
 * 1Panel/宝塔在这里会真的重载 nginx，我们没有那个能力 —— 装成有比没有更糟。
 */

import { useCallback, useEffect, useState } from "react"
import { Button } from "@/components/ui/button"
import { panel, type Site, type SiteKind } from "@/lib/panel-api"

interface Draft {
  name: string
  domains: string
  listen: string
  kind: SiteKind
  root: string
  upstream: string
}

const EMPTY: Draft = {
  name: "",
  domains: "",
  listen: "8080",
  kind: "static",
  root: "",
  upstream: "",
}

export function Sites() {
  const [sites, setSites] = useState<Site[]>([])
  const [draft, setDraft] = useState<Draft>(EMPTY)
  const [err, setErr] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  const reload = useCallback((isActive: () => boolean = () => true) => {
    return panel.sites().then((v) => {
      if (!isActive()) return
      setSites(v.sites)
      setErr(null)
    }).catch((e) => {
      if (isActive()) setErr(e instanceof Error ? e.message : String(e))
    })
  }, [])

  useEffect(() => {
    let alive = true
    void reload(() => alive)
    return () => {
      alive = false
    }
  }, [reload])

  const submit = async () => {
    setBusy(true)
    setErr(null)
    try {
      const port = Number.parseInt(draft.listen, 10)
      if (!Number.isFinite(port) || port <= 0 || port > 65535) {
        throw new Error("端口必须是 1-65535")
      }
      await panel.createSite({
        name: draft.name.trim(),
        domains: draft.domains
          .split(/[,;\s]+/)
          .map((s) => s.trim())
          .filter(Boolean),
        listen: port,
        kind: draft.kind,
        root: draft.kind === "static" ? draft.root.trim() || null : null,
        upstream: draft.kind === "proxy" ? draft.upstream.trim() || null : null,
      })
      setDraft(EMPTY)
      await reload()
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e))
    } finally {
      setBusy(false)
    }
  }

  const remove = async (name: string) => {
    if (!confirm(`删除站点「${name}」？此操作不可撤销。`)) return
    setErr(null)
    try {
      await panel.removeSite(name)
      await reload()
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e))
    }
  }

  const toggle = async (name: string) => {
    setErr(null)
    try {
      await panel.toggleSite(name)
      await reload()
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e))
    }
  }

  return (
    <div className="flex flex-col gap-4">
      <div className="rounded-xl border border-border bg-muted/40 px-4 py-3 text-xs leading-relaxed text-muted-foreground">
        <b className="text-foreground">注意：</b>
        站点配置的变更<b className="text-foreground">需要重启进程才生效</b> ——
        本项目没有配置热更新能力（这是已登记的缺口，不是故障）。
        面板不会假装&ldquo;点一下就重启了服务&rdquo;。
      </div>

      {err && (
        <div className="rounded-xl border border-destructive/40 bg-destructive/5 px-4 py-3 text-xs text-destructive">
          {err}
        </div>
      )}

      {/* 列表 */}
      <div className="overflow-hidden rounded-xl border border-border">
        <table className="w-full text-sm">
          <thead className="bg-muted/50 text-xs text-muted-foreground">
            <tr>
              <th className="px-4 py-2 text-left font-medium">名称</th>
              <th className="px-4 py-2 text-left font-medium">类型</th>
              <th className="px-4 py-2 text-left font-medium">域名</th>
              <th className="px-4 py-2 text-right font-medium">端口</th>
              <th className="px-4 py-2 text-left font-medium">目标</th>
              <th className="px-4 py-2 text-right font-medium">操作</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-border">
            {sites.length === 0 && (
              <tr>
                <td colSpan={6} className="px-4 py-8 text-center text-xs text-muted-foreground">
                  还没有站点。用下面的表单创建第一个。
                </td>
              </tr>
            )}
            {sites.map((s) => (
              <tr key={s.name}>
                <td className="px-4 py-2 font-mono text-xs">{s.name}</td>
                <td className="px-4 py-2 text-xs">
                  <span className="rounded-md bg-muted px-1.5 py-0.5 text-[10px]">
                    {s.kind === "static" ? "静态" : "代理"}
                  </span>
                </td>
                <td className="px-4 py-2 text-xs text-muted-foreground">
                  {s.domains.length ? s.domains.join(", ") : "—"}
                </td>
                <td className="px-4 py-2 text-right font-mono text-xs tabular-nums">{s.listen}</td>
                <td className="max-w-48 truncate px-4 py-2 font-mono text-[10px] text-muted-foreground">
                  {s.root ?? s.upstream ?? "—"}
                </td>
                <td className="px-4 py-2 text-right whitespace-nowrap">
                  <Button variant="ghost" size="xs" onClick={() => toggle(s.name)}>
                    {s.enabled ? "停用" : "启用"}
                  </Button>{" "}
                  <Button variant="destructive" size="xs" onClick={() => remove(s.name)}>
                    删除
                  </Button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      {/* 新建表单 */}
      <section className="rounded-xl border border-border bg-card p-4">
        <h2 className="mb-3 text-sm font-medium">新建站点</h2>
        <div className="grid gap-3 sm:grid-cols-2">
          <label className="flex flex-col gap-1 text-xs">
            名称（字母/数字/-/_）
            <input
              className="h-8 rounded-lg border border-border bg-background px-2 font-mono text-xs"
              value={draft.name}
              onChange={(e) => setDraft({ ...draft, name: e.target.value })}
              placeholder="blog"
            />
          </label>
          <label className="flex flex-col gap-1 text-xs">
            端口
            <input
              className="h-8 rounded-lg border border-border bg-background px-2 font-mono text-xs"
              value={draft.listen}
              onChange={(e) => setDraft({ ...draft, listen: e.target.value })}
              inputMode="numeric"
            />
          </label>
          <label className="flex flex-col gap-1 text-xs">
            域名（逗号分隔，可空）
            <input
              className="h-8 rounded-lg border border-border bg-background px-2 font-mono text-xs"
              value={draft.domains}
              onChange={(e) => setDraft({ ...draft, domains: e.target.value })}
              placeholder="blog.local, www.blog.local"
            />
          </label>
          <label className="flex flex-col gap-1 text-xs">
            类型
            <select
              className="h-8 rounded-lg border border-border bg-background px-2 text-xs"
              value={draft.kind}
              onChange={(e) => setDraft({ ...draft, kind: e.target.value as SiteKind })}
            >
              <option value="static">静态目录</option>
              <option value="proxy">反向代理</option>
            </select>
          </label>
          {draft.kind === "static" ? (
            <label className="flex flex-col gap-1 text-xs sm:col-span-2">
              磁盘根目录（绝对路径）
              <input
                className="h-8 rounded-lg border border-border bg-background px-2 font-mono text-xs"
                value={draft.root}
                onChange={(e) => setDraft({ ...draft, root: e.target.value })}
                placeholder="F:\sites\blog"
              />
            </label>
          ) : (
            <label className="flex flex-col gap-1 text-xs sm:col-span-2">
              上游地址（http:// 或 https://）
              <input
                className="h-8 rounded-lg border border-border bg-background px-2 font-mono text-xs"
                value={draft.upstream}
                onChange={(e) => setDraft({ ...draft, upstream: e.target.value })}
                placeholder="http://127.0.0.1:9000"
              />
            </label>
          )}
        </div>
        <div className="mt-3">
          <Button size="sm" disabled={busy || !draft.name.trim()} onClick={submit}>
            {busy ? "提交中…" : "创建站点"}
          </Button>
        </div>
      </section>
    </div>
  )
}
