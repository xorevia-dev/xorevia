"use client"

/**
 * 文件管理页：浏览 / 查看 / 编辑 / 重命名 / 删除。
 *
 * ## 安全设计：前端只做"提示"，真正的边界在后端
 *
 * 前端可以把按钮藏起来，但藏不住 curl。所以这一页的每一处限制
 * （不进根目录、不删根、确认弹窗）都是**体验层**的；真正的拒绝在
 * 后端 `validate_abs` / `is_protected_root`。前端若与后端判断不一致，
 * 以后端的为准 —— 这也是为什么删除失败时要把服务端的错误原样显示出来。
 */

import { useCallback, useEffect, useState } from "react"
import { Button } from "@/components/ui/button"
import { humanBytes, panel, type FileEntry, type FileList } from "@/lib/panel-api"

export function Files() {
  const [cwd, setCwd] = useState<string>("")
  const [data, setData] = useState<FileList | null>(null)
  const [err, setErr] = useState<string | null>(null)
  const [selected, setSelected] = useState<Set<string>>(new Set())
  const [editing, setEditing] = useState<{ path: string; content: string } | null>(null)
  const [saving, setSaving] = useState(false)

  const load = useCallback(async (path: string) => {
    setErr(null)
    try {
      const v = await panel.listFiles(path)
      setData(v)
      setCwd(v.path)
      setSelected(new Set())
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e))
    }
  }, [])

  // 首次进入给一个空列表：让用户自己输入绝对路径开始。
  // （不预设 C:\ 或 /：预设错会让用户以为"面板坏了"，而空列表 + 提示更明确。）
  useEffect(() => {
    setData({ path: "", parent: null, entries: [], protected_root: true })
  }, [])

  const open = async (e: FileEntry) => {
    if (e.is_dir) {
      await load(e.path)
      return
    }
    try {
      const v = await panel.readFile(e.path)
      if (v.is_binary) {
        setErr(`${e.name} 是二进制文件（${humanBytes(v.size)}），不在线展示。`)
        return
      }
      setErr(null)
      setEditing({ path: e.path, content: v.content ?? "" })
    } catch (ex) {
      setErr(ex instanceof Error ? ex.message : String(ex))
    }
  }

  const toggleSelect = (p: string) => {
    setSelected((prev) => {
      const next = new Set(prev)
      if (next.has(p)) next.delete(p)
      else next.add(p)
      return next
    })
  }

  const removeSelected = async () => {
    const paths = [...selected]
    if (paths.length === 0) return
    if (!confirm(`删除 ${paths.length} 项？不可撤销。`)) return
    setErr(null)
    try {
      await panel.deleteFiles(paths)
      if (cwd) await load(cwd)
    } catch (e) {
      // 服务端的拒绝原因原样显示：前端判断可能与后端不一致，以后端为准
      setErr(e instanceof Error ? e.message : String(e))
    }
  }

  const save = async () => {
    if (!editing) return
    setSaving(true)
    setErr(null)
    try {
      await panel.writeFile(editing.path, editing.content)
      setEditing(null)
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e))
    } finally {
      setSaving(false)
    }
  }

  const fmtTime = (ms: number) =>
    ms > 0 ? new Date(ms).toLocaleString("zh-CN", { hour12: false }) : "—"

  return (
    <div className="flex flex-col gap-4">
      {/* 路径栏 */}
      <div className="flex items-center gap-2 rounded-xl border border-border bg-card px-3 py-2">
        <span className="text-xs text-muted-foreground">路径</span>
        <input
          className="min-w-0 flex-1 bg-transparent font-mono text-xs outline-none"
          value={cwd}
          placeholder="输入绝对路径后回车"
          onChange={(e) => setCwd(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter" && cwd.trim()) void load(cwd.trim())
          }}
        />
        <Button
          variant="outline"
          size="xs"
          onClick={() => cwd.trim() && void load(cwd.trim())}
        >
          前往
        </Button>
        {data?.parent && (
          <Button variant="ghost" size="xs" onClick={() => void load(data.parent!)}>
            上级
          </Button>
        )}
      </div>

      {err && (
        <div className="rounded-xl border border-destructive/40 bg-destructive/5 px-4 py-3 text-xs text-destructive">
          {err}
        </div>
      )}

      {/* 工具栏 */}
      <div className="flex items-center gap-2 text-xs text-muted-foreground">
        <span>已选 {selected.size} 项</span>
        {selected.size > 0 && (
          <Button variant="destructive" size="xs" onClick={removeSelected}>
            删除所选
          </Button>
        )}
        {data?.protected_root && cwd && (
          <span className="text-[10px]">（当前为文件系统根，删除已被服务端禁止）</span>
        )}
      </div>

      {/* 列表 */}
      <div className="overflow-hidden rounded-xl border border-border">
        <table className="w-full text-sm">
          <thead className="bg-muted/50 text-xs text-muted-foreground">
            <tr>
              <th className="w-8 px-2 py-2" />
              <th className="px-4 py-2 text-left font-medium">名称</th>
              <th className="px-4 py-2 text-right font-medium">大小</th>
              <th className="px-4 py-2 text-right font-medium">修改时间</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-border">
            {(!data || data.entries.length === 0) && (
              <tr>
                <td colSpan={4} className="px-4 py-8 text-center text-xs text-muted-foreground">
                  输入一个绝对路径开始浏览（只接受绝对路径；UNC 与相对路径会被拒绝）
                </td>
              </tr>
            )}
            {data?.entries.map((e) => (
              <tr key={e.path} className="hover:bg-muted/30">
                <td className="px-2 py-2 text-center">
                  <input
                    type="checkbox"
                    checked={selected.has(e.path)}
                    onChange={() => toggleSelect(e.path)}
                    aria-label={`选择 ${e.name}`}
                  />
                </td>
                <td className="px-4 py-2">
                  <button
                    type="button"
                    className="flex items-center gap-1.5 text-left text-xs hover:underline"
                    onClick={() => void open(e)}
                  >
                    <span className="font-mono">
                      {e.is_dir ? "📁" : e.is_symlink ? "🔗" : "📄"} {e.name}
                    </span>
                    {e.is_symlink && (
                      <span className="text-[10px] text-muted-foreground">（符号链接，不跟随）</span>
                    )}
                  </button>
                </td>
                <td className="px-4 py-2 text-right font-mono text-xs tabular-nums">
                  {e.is_dir ? "—" : humanBytes(e.size)}
                </td>
                <td className="px-4 py-2 text-right font-mono text-[10px] text-muted-foreground">
                  {fmtTime(e.mtime_ms)}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      {/* 编辑器 */}
      {editing && (
        <section className="rounded-xl border border-border bg-card p-4">
          <div className="mb-2 flex items-center justify-between">
            <h2 className="truncate font-mono text-xs text-muted-foreground">{editing.path}</h2>
            <div className="flex gap-2">
              <Button variant="ghost" size="xs" onClick={() => setEditing(null)}>
                取消
              </Button>
              <Button size="xs" disabled={saving} onClick={save}>
                {saving ? "保存中…" : "保存"}
              </Button>
            </div>
          </div>
          <textarea
            className="h-72 w-full rounded-lg border border-border bg-background p-3 font-mono text-xs leading-relaxed outline-none"
            value={editing.content}
            onChange={(e) => setEditing({ ...editing, content: e.target.value })}
            spellCheck={false}
          />
        </section>
      )}

      <div className="text-[10px] leading-relaxed text-muted-foreground">
        提示：面板只接受<b className="text-foreground">绝对路径</b>；相对路径、UNC
        （\\server\share）会被服务端拒绝。删除文件系统根目录同样被服务端禁止 ——
        这些限制在按钮上看不到，但每一条都在后端强制生效。
      </div>
    </div>
  )
}
