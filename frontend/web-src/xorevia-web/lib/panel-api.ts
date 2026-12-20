/**
 * 面板 API 客户端。
 *
 * ## 为什么不让 Next.js 的服务端组件直接 fetch
 *
 * 面板的所有数据都是"这台机器的实时状态"，每次进页面都要最新值。
 * 用服务端组件会在每次导航时重新拉取，而面板的典型交互是"停在一个页面看曲线"——
 * 那需要客户端轮询。所以这一层是纯客户端的 fetcher，服务端组件只负责外壳。
 *
 * ## 为什么 basePath 写死 /api/panel
 *
 * 前端与后端由同一个 Xorevia 进程托管（同域），所以不需要可配置的 API 地址，
 * 也就不需要环境变量。这与后端"无配置文件"的约定一致。
 *
 * ## 认证：账号 + 会话 Cookie（2026-11-28）
 *
 * 面板不再有装配期登录令牌。首次打开时页面调用 `/auth/status` 得知"库里还没有账号"，
 * 要求填写一次性 `[panel].setup_token` 并设置管理员用户名/口令（`/auth/setup`）；之后
 * `/auth/login` 换一个 `HttpOnly` 会话 Cookie，由浏览器按 `Path=/api/panel` +
 * `SameSite=Strict` 发送；初始化凭证不写入 Cookie 或 sessionStorage。
 *
 * 会话过期/被踢时服务端回 401，本层广播 `xorevia-panel-auth-required`，
 * 页面外壳据此回到登录界面。`/auth/*` 自身的 401 只是"口令不对"，不广播。
 */

const BASE = "/api/panel";

/** 会话失效（非认证端点回 401）时广播；页面外壳监听它回登录页。 */
export const AUTH_REQUIRED_EVENT = "xorevia-panel-auth-required";

/** 一次 HTTP 失败：带上服务端给的 status 与 message，让 UI 能显示真实原因。 */
export class ApiError extends Error {
  constructor(
    readonly status: number,
    message: string,
    /** 429 时的 Retry-After 秒数（服务端给的，没给就是 0）。 */
    readonly retryAfter = 0,
  ) {
    super(message);
    this.name = "ApiError";
  }
}

/** 服务端错误体形状（`AppError::to_response`）：`{error, message, status}`。 */
interface ErrorBody {
  error?: string;
  message?: string;
}

async function errorMessage(r: Response, method: string, path: string): Promise<string> {
  try {
    const body = (await r.json()) as ErrorBody;
    if (typeof body.message === "string" && body.message !== "") return body.message;
  } catch {
    // 非 JSON（网关/代理层的错误页）时用状态码兜底
  }
  return `${method} ${path} 失败: ${r.status}`;
}

/** 一次面板请求：同源 Cookie 自动带上，不做任何缓存。 */
async function request<T>(
  method: string,
  path: string,
  body?: unknown,
  extraHeaders?: Record<string, string>,
): Promise<T> {
  const headers: Record<string, string> = { Accept: "application/json", ...extraHeaders };
  if (body !== undefined) headers["Content-Type"] = "application/json";
  const r = await fetch(`${BASE}${path}`, {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
    // 会话是 HttpOnly Cookie：显式同源，避免将来改成跨域部署时静默丢凭据
    credentials: "same-origin",
    // 面板数据必须每次都是最新的：不要任何缓存
    cache: "no-store",
  });
  if (!r.ok) {
    const message = await errorMessage(r, method, path);
    // 认证端点自己的 401 = 口令错，不是"会话失效"，不广播
    if (r.status === 401 && !path.startsWith("/auth/")) {
      if (typeof window !== "undefined") {
        window.dispatchEvent(new CustomEvent(AUTH_REQUIRED_EVENT));
      }
    }
    const retryAfter = Number(r.headers.get("retry-after") ?? 0) || 0;
    throw new ApiError(r.status, message, retryAfter);
  }
  return (await r.json()) as T;
}

// ---------------------------------------------------------------- 认证

/** `GET /auth/status`：前端据此决定显示"初始化管理员"还是"登录"。 */
export interface AuthStatus {
  /** 库里是否已有账号；false = 首次打开，要初始化管理员 */
  initialized: boolean;
  /** 当前请求是否带着有效会话 */
  authenticated: boolean;
  /** 已登录时的用户名 */
  username: string | null;
  /** 会话有效期（秒），用于界面提示 */
  session_ttl_secs: number;
}

/** `POST /auth/setup` / `login` 的响应。 */
export interface AuthResult {
  ok: boolean;
  username: string;
}

// ---------------------------------------------------------------- 类型

/** 磁盘一项。`total === 0` 表示本平台取不到容量（前端据此显示"—"）。 */
export interface Disk {
  mount: string;
  total: number;
  free: number;
  used_pct: number;
  fs: string;
}

/** 进程一项。 */
export interface Process {
  pid: number;
  memory_bytes: number;
  name: string;
}

/** `GET /system/overview` 的响应。 */
export interface Overview {
  hostname: string | null;
  os: string;
  arch: string;
  cores: number;
  /**
   * CPU 信息，两种平台形状不同：
   * - Windows：`{ pct }` —— 采集器已算好利用率；
   * - Linux：`{ idle, total }` —— 计数器快照，需要两次采样才出百分比。
   * `null` 表示采集器还没产出第一个点。
   */
  cpu: { pct: number } | { idle: number; total: number } | null;
  memory: { total: number; used: number; free: number; used_pct: number } | null;
  disks: Disk[];
  net: { iface: string; rx_bytes: number; tx_bytes: number }[];
  top_processes: Process[];
}

/** 监控曲线上的一个点。 */
export interface Sample {
  seq: number;
  cpu_pct: number | null;
  mem_used: number;
  mem_total: number;
  net_rx_bps: number;
  net_tx_bps: number;
}

/** `GET /monitor/history` 的响应。 */
export interface History {
  points: Sample[];
  interval_ms: number;
  capacity: number;
}

/** 站点类型。 */
export type SiteKind = "static" | "proxy";

/** 一个站点。 */
export interface Site {
  name: string;
  domains: string[];
  listen: number;
  kind: SiteKind;
  root?: string | null;
  upstream?: string | null;
  enabled: boolean;
  created_ms: number;
}

/** 文件管理器的一项。 */
export interface FileEntry {
  name: string;
  path: string;
  is_dir: boolean;
  is_symlink: boolean;
  size: number;
  mtime_ms: number;
}

/** `GET /files/list` 的响应。 */
export interface FileList {
  path: string;
  parent: string | null;
  entries: FileEntry[];
  /** 当前目录是否文件系统根（前端据此禁用"删除此目录"） */
  protected_root: boolean;
}

// ---------------------------------------------------------------- 调用

export const panel = {
  // ---- 认证（不需要会话的前三个 + 注销）----
  authStatus: () => request<AuthStatus>("GET", "/auth/status"),

  /** 首次初始化管理员；成功即已登录（服务端直接下发会话 Cookie）。 */
  setup: (username: string, password: string, setupToken: string) =>
    request<AuthResult>(
      "POST",
      "/auth/setup",
      { username, password },
      { Authorization: `Bearer ${setupToken}` },
    ),

  login: (username: string, password: string) =>
    request<AuthResult>("POST", "/auth/login", { username, password }),

  logout: () => request<{ ok: boolean }>("POST", "/auth/logout"),

  // ---- 数据 ----
  overview: () => request<Overview>("GET", "/system/overview"),

  history: (points = 60) => request<History>("GET", `/monitor/history?points=${points}`),

  sites: () => request<{ sites: Site[] }>("GET", "/sites"),

  createSite: (site: Omit<Site, "created_ms" | "enabled">) =>
    request<{ ok: boolean; site: Site }>("POST", "/sites", { ...site, enabled: true }),

  removeSite: (name: string) =>
    request<{ ok: boolean }>("DELETE", `/sites/${encodeURIComponent(name)}`),

  toggleSite: (name: string) =>
    request<{ ok: boolean; enabled: boolean }>(
      "POST",
      `/sites/${encodeURIComponent(name)}/toggle`,
    ),

  listFiles: (path: string) =>
    request<FileList>("GET", `/files/list?path=${encodeURIComponent(path)}`),

  readFile: (path: string) =>
    request<{ is_binary: boolean; content?: string; size: number }>(
      "GET",
      `/files/read?path=${encodeURIComponent(path)}`,
    ),

  writeFile: (path: string, content: string) =>
    request<{ ok: boolean; bytes: number }>("POST", "/files/write", { path, content }),

  renameFile: (from: string, to: string) =>
    request<{ ok: boolean }>("POST", "/files/rename", { from, to }),

  deleteFiles: (paths: string[]) =>
    request<{ ok: boolean; deleted: number }>("POST", "/files/delete", { paths }),
};

/** 字节数转人类可读（面板里到处都是，统一一处避免各写各的进制）。 */
export function humanBytes(n: number): string {
  if (n <= 0) return "0 B";
  const units = ["B", "KiB", "MiB", "GiB", "TiB"];
  const i = Math.min(Math.floor(Math.log(n) / Math.log(1024)), units.length - 1);
  const v = n / 1024 ** i;
  // 小于 10 的保留一位，其它取整：避"1023.99 MiB"这种噪音
  return `${v < 10 ? v.toFixed(1) : Math.round(v)} ${units[i]}`;
}

/** 速率转人类可读（字节/秒）。 */
export function humanRate(n: number): string {
  return `${humanBytes(n)}/s`;
}
