"use client"

/**
 * 仪表盘：系统总览。
 *
 * ## 设计原则：不可用的指标要"看起来不可用"
 *
 * 后端在取不到某项（Windows 上没有无 unsafe 的 CPU/内存接口）时返回 `null`。
 * 前端对 `null` 显示"—"和"本平台暂不支持"，**绝不显示 0** ——
 * 一个 0% 的 CPU 读数会让运维以为机器闲着，而"不可用"才会让人去看终端。
 */

import { useEffect, useState } from "react"
import { humanBytes, panel, type Overview } from "@/lib/panel-api"

function Stat({
  label,
  value,
  sub,
  pct,
  tone = "default",
}: {
  label: string
  value: string
  sub?: string
  /** 0-100；有值才渲染进度条 */
  pct?: number | null
  tone?: "default" | "warn" | "danger"
}) {
  const barColor =
    tone === "danger"
      ? "bg-destructive"
      : tone === "warn"
        ? "bg-chart-3"
        : "bg-primary"
  return (
    <div className="rounded-xl border border-border bg-card p-4">
      <div className="text-xs text-muted-foreground">{label}</div>
      <div className="mt-1 font-mono text-lg font-medium tabular-nums">{value}</div>
      {sub && <div className="mt-0.5 text-[10px] text-muted-foreground">{sub}</div>}
      {pct != null && (
        <div className="mt-2 h-1.5 overflow-hidden rounded-full bg-muted">
          <div
            className={`${barColor} h-full rounded-full transition-all`}
            style={{ width: `${Math.min(100, Math.max(0, pct))}%` }}
          />
        </div>
      )}
    </div>
  )
}

/** 取不到的统一样式。 */
function Unsupported({ what }: { what: string }) {
  return (
    <div className="rounded-xl border border-dashed border-border bg-muted/30 p-4 text-center">
      <div className="text-xs text-muted-foreground">{what}</div>
      <div className="mt-1 text-[10px] text-muted-foreground/70">本平台暂不支持</div>
    </div>
  )
}

export function Dashboard() {
  const [data, setData] = useState<Overview | null>(null)
  const [err, setErr] = useState<string | null>(null)

  useEffect(() => {
    let alive = true
    const load = async () => {
      try {
        const v = await panel.overview()
        if (alive) {
          setData(v)
          setErr(null)
        }
      } catch (e) {
        if (alive) setErr(e instanceof Error ? e.message : String(e))
      }
    }
    void load()
    // 3 秒轮询：面板总览变化不快，3s 足够且不至于把机器打满
    const t = setInterval(load, 3000)
    return () => {
      alive = false
      clearInterval(t)
    }
  }, [])

  if (err && !data) {
    return (
      <div className="rounded-xl border border-destructive/40 bg-destructive/5 p-6 text-sm">
        <div className="font-medium text-destructive">无法读取系统信息</div>
        <div className="mt-1 text-xs text-muted-foreground">{err}</div>
      </div>
    )
  }

  if (!data) {
    return <div className="text-sm text-muted-foreground">加载中…</div>
  }

  const memTone =
    (data.memory?.used_pct ?? 0) >= 90
      ? "danger"
      : (data.memory?.used_pct ?? 0) >= 75
        ? "warn"
        : "default"

  return (
    <div className="flex flex-col gap-6">
      {/* 主机信息条 */}
      <div className="flex flex-wrap items-center gap-x-6 gap-y-1 rounded-xl border border-border bg-card px-4 py-3 text-xs text-muted-foreground">
        <span>
          主机：<b className="font-medium text-foreground">{data.hostname ?? "未知"}</b>
        </span>
        <span>
          系统：<b className="font-medium text-foreground">{data.os}</b>
        </span>
        <span>
          架构：<b className="font-medium text-foreground">{data.arch}</b>
        </span>
        <span>
          核心：<b className="font-medium text-foreground">{data.cores}</b>
        </span>
      </div>

      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        {data.cpu ? (
          "pct" in data.cpu ? (
            // Windows：采集器已算好利用率，直接显示进度条
            <Stat
              label="CPU 利用率"
              value={`${data.cpu.pct.toFixed(1)}%`}
              sub="来自系统采集"
              pct={data.cpu.pct}
              tone={data.cpu.pct >= 90 ? "danger" : data.cpu.pct >= 75 ? "warn" : "default"}
            />
          ) : (
            // Linux：拿到的是计数器快照，百分比要两次采样才出，
            // 所以这里指向「监控」页（那边由服务端算好）
            <Stat label="CPU" value="已采集" sub="见「监控」页看利用率" />
          )
        ) : (
          <Unsupported what="CPU 利用率" />
        )}
        {data.memory ? (
          <Stat
            label="内存"
            value={humanBytes(data.memory.used)}
            sub={`共 ${humanBytes(data.memory.total)} · 可用 ${humanBytes(data.memory.free)}`}
            pct={data.memory.used_pct}
            tone={memTone}
          />
        ) : (
          <Unsupported what="内存" />
        )}
        <Stat label="磁盘" value={`${data.disks.length} 块`} sub="见下方明细" />
        <Stat label="网络接口" value={`${data.net.length} 个`} sub="累计流量" />
      </div>

      {/* 磁盘明细 */}
      <section>
        <h2 className="mb-2 text-sm font-medium">磁盘</h2>
        {data.disks.length === 0 ? (
          <div className="rounded-xl border border-dashed border-border p-6 text-center text-xs text-muted-foreground">
            本平台未采集到磁盘容量信息（无 unsafe 接口，见后端说明）。
          </div>
        ) : (
          <div className="overflow-hidden rounded-xl border border-border">
            <table className="w-full text-sm">
              <thead className="bg-muted/50 text-xs text-muted-foreground">
                <tr>
                  <th className="px-4 py-2 text-left font-medium">挂载点</th>
                  <th className="px-4 py-2 text-left font-medium">文件系统</th>
                  <th className="px-4 py-2 text-right font-medium">已用</th>
                  <th className="px-4 py-2 text-right font-medium">可用</th>
                  <th className="px-4 py-2 text-right font-medium">用量</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border">
                {data.disks.map((d) => (
                  <tr key={d.mount}>
                    <td className="px-4 py-2 font-mono text-xs">{d.mount}</td>
                    <td className="px-4 py-2 text-xs text-muted-foreground">{d.fs}</td>
                    <td className="px-4 py-2 text-right font-mono text-xs tabular-nums">
                      {humanBytes(d.total - d.free)}
                    </td>
                    <td className="px-4 py-2 text-right font-mono text-xs tabular-nums">
                      {humanBytes(d.free)}
                    </td>
                    <td className="px-4 py-2 text-right font-mono text-xs tabular-nums">
                      {d.used_pct.toFixed(1)}%
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* 进程 */}
      <section>
        <h2 className="mb-2 text-sm font-medium">进程（按内存）</h2>
        <div className="overflow-hidden rounded-xl border border-border">
          <table className="w-full text-sm">
            <thead className="bg-muted/50 text-xs text-muted-foreground">
              <tr>
                <th className="px-4 py-2 text-left font-medium">PID</th>
                <th className="px-4 py-2 text-left font-medium">名称</th>
                <th className="px-4 py-2 text-right font-medium">内存</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border">
              {data.top_processes.map((p) => (
                <tr key={p.pid}>
                  <td className="px-4 py-2 font-mono text-xs tabular-nums">{p.pid}</td>
                  <td className="px-4 py-2 text-xs">
                    {p.name || <span className="text-muted-foreground">（本平台不提供）</span>}
                  </td>
                  <td className="px-4 py-2 text-right font-mono text-xs tabular-nums">
                    {humanBytes(p.memory_bytes)}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  )
}
