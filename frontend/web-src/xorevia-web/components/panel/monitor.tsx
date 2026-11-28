"use client"

/**
 * 监控页：CPU / 内存 / 网络速率折线图。
 *
 * ## 为什么自己画 SVG 而不引图表库
 *
 * 一个折线图引入 recharts（+d3）会往依赖树里加几百 KB 和十几个传递依赖。
 * 面板只需要三条折线 + 坐标轴，自己画 SVG 约 40 行，且完全可控
 * （颜色跟随主题变量、无额外运行时）。这与后端"不引 sysinfo"是同一条取舍。
 *
 * ## 断点怎么画
 *
 * 后端在算不出 CPU 利用率时给 `null`（计数器回退、间隔太短）。
 * 折线遇到 `null` **断开**而不是当成 0 —— 连成 0 会让曲线假性下跌，
 * 运维按假曲线做判断比没有曲线更糟。
 */

import { useEffect, useState } from "react"
import { humanBytes, humanRate, panel, type History } from "@/lib/panel-api"

/** 一条折线。`values` 里的 `null` 表示断点。 */
function Sparkline({
  values,
  max,
  color,
  height = 56,
}: {
  values: (number | null)[]
  max: number
  /** CSS 颜色（主题变量） */
  color: string
  height?: number
}) {
  const W = 100
  const H = height
  const n = values.length
  if (n === 0) {
    return <div className="text-xs text-muted-foreground">暂无数据</div>
  }

  const y = (v: number) => H - (Math.min(v, max) / (max || 1)) * H

  // 分段：遇 null 断开，各自成一条 path
  const segments: string[] = []
  let cur: string[] = []
  values.forEach((v, i) => {
    if (v == null) {
      if (cur.length > 1) segments.push(cur.join(" "))
      cur = []
      return
    }
    const x = n === 1 ? W : (i / (n - 1)) * W
    cur.push(`${cur.length === 0 ? "M" : "L"}${x.toFixed(2)},${y(v).toFixed(2)}`)
  })
  if (cur.length > 1) segments.push(cur.join(" "))

  return (
    <svg
      viewBox={`0 0 ${W} ${H}`}
      preserveAspectRatio="none"
      className="h-14 w-full"
      role="img"
      aria-label="趋势图"
    >
      {/* 顶部与 50% 参考线 */}
      <line x1="0" y1="0" x2={W} y2="0" stroke="currentColor" strokeOpacity="0.08" />
      <line x1="0" y1={H / 2} x2={W} y2={H / 2} stroke="currentColor" strokeOpacity="0.08" />
      {segments.map((d, i) => (
        <path
          key={i}
          d={d}
          fill="none"
          stroke={color}
          strokeWidth="1.5"
          vectorEffect="non-scaling-stroke"
        />
      ))}
    </svg>
  )
}

function ChartCard({
  title,
  value,
  unit,
  children,
}: {
  title: string
  value: string
  unit?: string
  children: React.ReactNode
}) {
  return (
    <div className="rounded-xl border border-border bg-card p-4">
      <div className="flex items-baseline justify-between">
        <div className="text-xs text-muted-foreground">{title}</div>
        <div className="font-mono text-sm font-medium tabular-nums">
          {value}
          {unit && <span className="ml-0.5 text-[10px] text-muted-foreground">{unit}</span>}
        </div>
      </div>
      <div className="mt-2 text-muted-foreground">{children}</div>
    </div>
  )
}

export function Monitor() {
  const [h, setH] = useState<History | null>(null)
  const [err, setErr] = useState<string | null>(null)

  useEffect(() => {
    let alive = true
    const load = async () => {
      try {
        const v = await panel.history(120)
        if (alive) {
          setH(v)
          setErr(null)
        }
      } catch (e) {
        if (alive) setErr(e instanceof Error ? e.message : String(e))
      }
    }
    void load()
    const t = setInterval(load, 2000)
    return () => {
      alive = false
      clearInterval(t)
    }
  }, [])

  if (err && !h) {
    return (
      <div className="rounded-xl border border-destructive/40 bg-destructive/5 p-6 text-sm">
        <div className="font-medium text-destructive">无法读取监控数据</div>
        <div className="mt-1 text-xs text-muted-foreground">{err}</div>
      </div>
    )
  }

  const pts = h?.points ?? []
  const last = pts.at(-1)
  const maxRx = Math.max(1024 * 1024, ...pts.map((p) => p.net_rx_bps))
  const maxTx = Math.max(1024 * 1024, ...pts.map((p) => p.net_tx_bps))

  return (
    <div className="flex flex-col gap-4">
      <div className="text-xs text-muted-foreground">
        采样间隔 {(h?.interval_ms ?? 1000) / 1000}s · 最近 {pts.length} / {h?.capacity ?? 0} 点
        {last?.cpu_pct == null && " · CPU 利用率当前不可用（曲线断开处即）"}
      </div>

      <div className="grid gap-3 lg:grid-cols-3">
        <ChartCard
          title="CPU 利用率"
          value={last?.cpu_pct != null ? `${last.cpu_pct.toFixed(1)}%` : "—"}
        >
          <Sparkline values={pts.map((p) => p.cpu_pct)} max={100} color="var(--chart-1)" />
        </ChartCard>

        <ChartCard
          title="内存已用"
          value={last ? humanBytes(last.mem_used) : "—"}
          unit={last && last.mem_total > 0 ? `/ ${humanBytes(last.mem_total)}` : undefined}
        >
          <Sparkline
            values={pts.map((p) => (p.mem_total > 0 ? (p.mem_used / p.mem_total) * 100 : null))}
            max={100}
            color="var(--chart-2)"
          />
        </ChartCard>

        <ChartCard title="网络下行" value={last ? humanRate(last.net_rx_bps) : "—"}>
          <Sparkline
            values={pts.map((p) => p.net_rx_bps)}
            max={maxRx}
            color="var(--chart-3)"
          />
        </ChartCard>
      </div>

      <div className="grid gap-3 lg:grid-cols-2">
        <ChartCard title="网络上行" value={last ? humanRate(last.net_tx_bps) : "—"}>
          <Sparkline values={pts.map((p) => p.net_tx_bps)} max={maxTx} color="var(--chart-4)" />
        </ChartCard>
        <div className="rounded-xl border border-border bg-card p-4 text-xs leading-relaxed text-muted-foreground">
          <div className="mb-1 font-medium text-foreground">关于断点</div>
          曲线断开表示该时刻服务端算不出这个指标（例如 CPU 计数器被重置、
          或本平台不提供该数据）。面板不会把断开处补成 0 ——
          那会让曲线出现假性下跌，比没有数据更危险。
        </div>
      </div>
    </div>
  )
}
