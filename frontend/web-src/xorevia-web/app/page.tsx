"use client"

/**
 * 面板主页：认证闸门 + 外壳 + 四个视图。
 *
 * ## 认证（2026-11-28：账号 + 会话换掉了装配期令牌）
 *
 * 进页面先问 `/auth/status`，三种结果对应三种界面：
 *
 * | 库里有没有账号 | 有没有会话 | 界面 |
 * |---|---|---|
 * | 没有 | — | 初始化管理员（用户名 + 口令 + 确认） |
 * | 有 | 没有 | 登录 |
 * | 有 | 有 | 面板外壳 |
 *
 * 凭据从不进 JS：登录成功后服务端下发 `HttpOnly` + `SameSite=Strict` 的会话
 * Cookie，浏览器自己带在 `/api/panel/**` 的请求上。任何视图的 401（会话过期、
 * 被注销、库被重置）都会由 panel-api 广播事件，这里回到登录界面——不会把用户
 * 留在"一半数据能看、一半 401"的中间态。
 *
 * ## 为什么整页是 client component
 *
 * 面板的每个视图都要轮询实时数据，没有可以静态预渲染的部分。外壳本身
 * （导航/标题）也跟着一起客户端化，代价是首屏多一次 JS —— 对工具型应用
 * 这是正确的取舍。
 */

import { useCallback, useEffect, useState } from "react"
import { PanelShell, type PanelPage } from "@/components/panel-shell"
import { Dashboard } from "@/components/panel/dashboard"
import { Monitor } from "@/components/panel/monitor"
import { Sites } from "@/components/panel/sites"
import { Files } from "@/components/panel/files"
import { Button } from "@/components/ui/button"
import { ApiError, AUTH_REQUIRED_EVENT, panel } from "@/lib/panel-api"

/** 认证阶段的四个状态。`loading` 只存在一瞬间（一次 `/auth/status`）。 */
type Phase = "loading" | "setup" | "login" | "ready"

export default function Page() {
  const [page, setPage] = useState<PanelPage>("dashboard")
  const [host, setHost] = useState<string>("…")
  const [phase, setPhase] = useState<Phase>("loading")
  const [username, setUsername] = useState<string>("")

  /** 问一次服务端"该显示哪个界面"。401/网络错都落到登录页（提交时才报真实原因）。 */
  const probe = useCallback((isActive: () => boolean = () => true) => {
    return panel.authStatus().then((s) => {
      if (!isActive()) return
      if (!s.initialized) {
        setPhase("setup")
      } else if (!s.authenticated) {
        setPhase("login")
      } else {
        setUsername(s.username ?? "")
        setPhase("ready")
      }
    }).catch(() => {
      if (isActive()) setPhase("login")
    })
  }, [])

  useEffect(() => {
    let alive = true
    void probe(() => alive)
    return () => {
      alive = false
    }
  }, [probe])

  // 会话在别处失效（过期/被注销）：回登录页重新要口令，而不是继续打 401。
  useEffect(() => {
    let alive = true
    const onAuth = () => {
      void probe(() => alive)
    }
    window.addEventListener(AUTH_REQUIRED_EVENT, onAuth)
    return () => {
      alive = false
      window.removeEventListener(AUTH_REQUIRED_EVENT, onAuth)
    }
  }, [probe])

  // 顶栏显示主机名：让用户确认"我连的是哪台机器"。
  // 面板最容易出的事故就是"以为在改测试机，其实在改生产机"。
  useEffect(() => {
    if (phase !== "ready") return
    let alive = true
    const load = async () => {
      try {
        const v = await panel.overview()
        if (alive) setHost(v.hostname ?? "未知主机")
      } catch {
        if (alive) setHost("连接失败")
      }
    }
    void load()
    const t = setInterval(load, 10_000)
    return () => {
      alive = false
      clearInterval(t)
    }
  }, [phase])

  const onAuthenticated = useCallback((name: string) => {
    setUsername(name)
    setPhase("ready")
  }, [])

  const logout = useCallback(async () => {
    try {
      await panel.logout()
    } catch {
      // 注销是幂等的：网络失败也照样回登录页（Cookie 过期后自然失效）
    }
    setPhase("login")
  }, [])

  if (phase === "loading") {
    return (
      <div className="flex min-h-svh items-center justify-center bg-background">
        <p className="text-sm text-muted-foreground">正在检查面板状态…</p>
      </div>
    )
  }

  if (phase !== "ready") {
    return <AuthScreen mode={phase} onAuthenticated={onAuthenticated} />
  }

  return (
    <PanelShell
      page={page}
      onNavigate={setPage}
      status={host}
      username={username}
      onLogout={logout}
    >
      {page === "dashboard" && <Dashboard />}
      {page === "monitor" && <Monitor />}
      {page === "sites" && <Sites />}
      {page === "files" && <Files />}
    </PanelShell>
  )
}

/** 首次初始化 / 登录。两者只差一个"确认口令"字段与文案。 */
function AuthScreen({
  mode,
  onAuthenticated,
}: {
  mode: "setup" | "login"
  onAuthenticated: (username: string) => void
}) {
  const [username, setUsername] = useState("")
  const [password, setPassword] = useState("")
  const [confirm, setConfirm] = useState("")
  const [setupToken, setSetupToken] = useState("")
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const setup = mode === "setup"

  const submit = async (e: React.FormEvent) => {
    e.preventDefault()
    if (busy) return
    const name = username.trim()
    if (name === "") {
      setError("请填写用户名")
      return
    }
    if (setup && password !== confirm) {
      setError("两次输入的口令不一致")
      return
    }
    if (setup && setupToken.trim() === "") {
      setError("请填写服务端 [panel].setup_token")
      return
    }
    setBusy(true)
    setError(null)
    try {
      const r = setup
        ? await panel.setup(name, password, setupToken.trim())
        : await panel.login(name, password)
      onAuthenticated(r.username)
    } catch (err) {
      setError(describe(err))
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="flex min-h-svh items-center justify-center bg-background p-4">
      <form
        onSubmit={submit}
        className="w-[min(26rem,92vw)] space-y-5 rounded-xl border border-border bg-background p-6 shadow-sm"
      >
        <div className="space-y-1.5">
          <div className="flex items-center gap-2">
            <div className="flex size-7 items-center justify-center rounded-lg bg-primary text-primary-foreground text-xs font-bold">
              X
            </div>
            <h1 className="text-base font-medium">Xorevia 面板</h1>
          </div>
          <p className="text-sm text-muted-foreground">
            {setup
              ? "首次使用：填写服务端初始化凭证，并设置管理员用户名与口令。"
              : "请输入管理员用户名与口令。"}
          </p>
        </div>

        <div className="space-y-3">
          {setup && (
            <label className="block space-y-1">
              <span className="text-xs text-muted-foreground">初始化凭证</span>
              <input
                type="password"
                autoComplete="off"
                value={setupToken}
                onChange={(e) => setSetupToken(e.target.value)}
                placeholder="服务端 [panel].setup_token"
                className="h-9 w-full rounded-md border border-border bg-transparent px-3 text-sm outline-none focus-visible:ring-2 focus-visible:ring-ring"
              />
            </label>
          )}
          <label className="block space-y-1">
            <span className="text-xs text-muted-foreground">用户名</span>
            <input
              autoFocus
              autoComplete="username"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              placeholder={setup ? "至少 2 个字符" : "管理员用户名"}
              className="h-9 w-full rounded-md border border-border bg-transparent px-3 text-sm outline-none focus-visible:ring-2 focus-visible:ring-ring"
            />
          </label>
          <label className="block space-y-1">
            <span className="text-xs text-muted-foreground">口令</span>
            <input
              type="password"
              autoComplete={setup ? "new-password" : "current-password"}
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder={setup ? "至少 8 个字节，最多 72" : "口令"}
              className="h-9 w-full rounded-md border border-border bg-transparent px-3 text-sm outline-none focus-visible:ring-2 focus-visible:ring-ring"
            />
          </label>
          {setup && (
            <label className="block space-y-1">
              <span className="text-xs text-muted-foreground">确认口令</span>
              <input
                type="password"
                autoComplete="new-password"
                value={confirm}
                onChange={(e) => setConfirm(e.target.value)}
                placeholder="再输入一次"
                className="h-9 w-full rounded-md border border-border bg-transparent px-3 text-sm outline-none focus-visible:ring-2 focus-visible:ring-ring"
              />
            </label>
          )}
        </div>

        {error && (
          <p role="alert" className="text-xs text-destructive">
            {error}
          </p>
        )}

        <div className="flex items-center justify-between gap-2">
          <p className="text-[10px] leading-relaxed text-muted-foreground">
            忘记口令只能停服务删掉面板数据库后重新初始化。
          </p>
          <Button type="submit" size="sm" disabled={busy}>
            {busy ? "处理中…" : setup ? "创建管理员" : "登录"}
          </Button>
        </div>
      </form>
    </div>
  )
}

/** 把服务端错误翻成人能读的一句话（错误体里带中文 message 时直接用）。 */
function describe(err: unknown): string {
  if (err instanceof ApiError) {
    if (err.status === 429) {
      const wait = err.retryAfter > 0 ? `，请 ${err.retryAfter} 秒后重试` : ""
      return `失败次数过多${wait}`
    }
    return err.message
  }
  return "请求失败，请检查面板服务是否在运行"
}
