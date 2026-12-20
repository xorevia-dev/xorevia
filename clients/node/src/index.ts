/**
 * Xorevia client for JavaScript / TypeScript.
 *
 * Zero runtime dependencies: uses the built-in `fetch` (Node >= 18, also works in browsers, Deno and
 * Bun). The server contract this implements is documented in `clients/CONTRACT.md`.
 *
 * ```ts
 * import { XoreviaClient } from "xorevia-client";
 *
 * const xorevia = new XoreviaClient();               // defaults to http://127.0.0.1:8080
 * await xorevia.health();                          // -> { status: "ok", ... }
 * const page = await xorevia.users.list({ page: 1, limit: 10 });
 * const user = await xorevia.users.create({ name: "Ada", email: "ada@example.com" });
 * ```
 */

/** The default server address, matching `xorevia_app_shared::LISTEN_ADDR`. */
export const DEFAULT_BASE_URL = "http://127.0.0.1:8080";

/** Same 64 MiB read cap the C++ SDK applies; a hostile endpoint must not OOM the caller. */
const MAX_RESPONSE_BYTES = 64 * 1024 * 1024;

/** 异常中的 URL 不允许带 userinfo 密码/token。 */
function redactUrl(value: string): string {
  try {
    const url = new URL(value);
    if (url.username || url.password) {
      url.username = "***";
      url.password = "";
    }
    return url.toString();
  } catch {
    return "<invalid URL>";
  }
}

/** path 不能凭空给同 origin 的请求塞入 userinfo（凭据只来自 operator 的 baseUrl）。 */
function forbidExtraUserInfo(base: URL, url: URL): void {
  if (url.username !== base.username || url.password !== base.password) {
    throw new XoreviaConnectionError(
      `refusing URL with userinfo not present in the configured baseUrl (${redactUrl(url.toString())})`,
    );
  }
}

/** C0/DEL 在任何 fetch 实现（含注入的自定义 fetch）写出报文前就拒绝。 */
function rejectControlChars(value: string, what: string): void {
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) {
      throw new XoreviaConnectionError(`control character in ${what} (header injection)`);
    }
  }
}

async function readCappedText(response: Response): Promise<string> {
  const reader = response.body?.getReader();
  if (!reader) return "";
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    if (!value) continue;
    total += value.byteLength;
    if (total > MAX_RESPONSE_BYTES) {
      await reader.cancel();
      throw new Error(`response exceeds ${MAX_RESPONSE_BYTES} bytes`);
    }
    chunks.push(value);
  }
  const merged = new Uint8Array(total);
  let at = 0;
  for (const chunk of chunks) {
    merged.set(chunk, at);
    at += chunk.byteLength;
  }
  return new TextDecoder().decode(merged);
}

/** A non-2xx response from the server, carrying the status code and the server's message. */
export class XoreviaError extends Error {
  /** HTTP status code. */
  readonly status: number;
  /** The `error` slug the server sent (`bad_request`, `not_found`, …), when present. */
  readonly code: string;
  /** Response headers, so callers can read e.g. `Retry-After` off a 429. */
  readonly headers: Headers;
  /** The raw parsed body, when it could be parsed as JSON. */
  readonly body: unknown;

  constructor(status: number, code: string, message: string, headers: Headers, body: unknown) {
    super(message || `HTTP ${status}`);
    this.name = "XoreviaError";
    this.status = status;
    this.code = code;
    this.headers = headers;
    this.body = body;
  }
}

/** Raised when the request never reached the server (network failure) or exceeded the timeout. */
export class XoreviaConnectionError extends Error {
  override readonly cause: unknown;
  constructor(message: string, cause?: unknown) {
    super(message);
    this.name = "XoreviaConnectionError";
    this.cause = cause;
  }
}

export interface XoreviaClientOptions {
  /** Server base URL. Default `http://127.0.0.1:8080`. */
  baseUrl?: string;
  /** Per-request timeout in milliseconds. Default 30 000. */
  timeoutMs?: number;
  /** Extra headers sent on every request (e.g. an auth token). */
  headers?: Record<string, string>;
  /** Custom fetch implementation (testing, proxies, older runtimes). */
  fetch?: typeof fetch;
}

/** Liveness / readiness payload (`GET /api/health`, `GET /api/ready`). */
export interface HealthStatus {
  status: string;
  probe: string;
  uptime_ms: number;
  active_connections: number;
  in_flight: number;
  served: number;
}

/** A capability package and whether it is wired into the facade (`/api/info`). */
export interface ExtensionInfo {
  crate: string;
  capability: string;
  wired: boolean;
  reason: string;
}

/** Framework self-description (`GET /api/info`). */
export interface InfoResponse {
  service: string;
  framework: { name: string; version: string };
  features: string[];
  extensions: ExtensionInfo[];
  uptime_ms: number;
  users: number;
  endpoints: string[];
  server?: Record<string, unknown>;
  middlewares?: Array<Record<string, unknown>>;
  routes?: Array<{ pattern: string; methods: string[] }>;
}

/** Paginated business payload: the `data` half of a list response. */
export interface Page<T> {
  items: T[];
  page: number;
  limit: number;
  total: number;
  pages: number;
}

/** A user resource. */
export interface User {
  id: number;
  name: string;
  email: string;
  role: string;
  created_at_ms: number;
}

export interface CreateUser {
  name: string;
  email: string;
  role?: string;
}

/** PATCH semantics: only the provided fields change. */
export interface UpdateUser {
  name?: string;
  email?: string;
  role?: string;
}

export interface ListUsersQuery {
  page?: number;
  limit?: number;
  keyword?: string;
}

/** One entry of `GET /api/routes`. */
export interface RouteInfo {
  pattern: string;
  methods: string[];
}

/** Metrics snapshot (`GET /api/_metrics`, JSON form). */
export interface MetricsSnapshot {
  requests: {
    total: number;
    active: number;
    by_class: Record<string, number>;
    error_rate: number;
    connections: Record<string, number>;
  };
  latency_ms: { avg: number; p50: number; p95: number; p99: number };
  histogram: unknown;
  bytes: Record<string, number>;
  static: Record<string, number>;
  rate_limited: number;
  upgrades: number;
  uptime_ms: number;
}

/** Options accepted by every low-level request. */
export interface RequestOptions {
  method?: string;
  /** JSON-serializable request body. */
  body?: unknown;
  /** Extra query parameters (undefined values are skipped). */
  query?: Record<string, string | number | boolean | undefined>;
  /** Per-call timeout override. */
  timeoutMs?: number;
  /** Per-call header override. */
  headers?: Record<string, string>;
}

/** Client for the built-in probing endpoints. */
export class SystemResource {
  private readonly c: XoreviaClient;

  constructor(client: XoreviaClient) {
    this.c = client;
  }

  /** `GET /api/health` — liveness. */
  health(opts?: RequestOptions): Promise<HealthStatus> {
    return this.c.raw<HealthStatus>("/api/health", opts);
  }

  /** `GET /api/ready` — readiness; **throws `XoreviaError` with status 503 while draining**. */
  ready(opts?: RequestOptions): Promise<HealthStatus> {
    return this.c.raw<HealthStatus>("/api/ready", opts);
  }

  /** `GET /api/info` — framework self-description. */
  info(opts?: RequestOptions): Promise<InfoResponse> {
    return this.c.raw<InfoResponse>("/api/info", opts);
  }

  /** `GET /api/_metrics` — metrics snapshot. Add `{ prometheus: true }` for the text form. */
  metrics(opts?: RequestOptions & { prometheus?: boolean }): Promise<MetricsSnapshot | string> {
    const query = opts?.prometheus ? { format: "prometheus" } : opts?.query;
    const req: RequestOptions = { ...opts, query };
    return this.c.raw<MetricsSnapshot | string>("/api/_metrics", req);
  }

  /** `GET /api/routes` — registered route table. */
  routes(opts?: RequestOptions): Promise<{ count: number; routes: RouteInfo[] }> {
    return this.c.raw<{ count: number; routes: RouteInfo[] }>("/api/routes", opts);
  }
}

/** Client for the demo `User` resource (the template for your own business resources). */
export class UsersResource {
  private readonly c: XoreviaClient;

  constructor(client: XoreviaClient) {
    this.c = client;
  }

  /** `GET /api/users` — paginated list. */
  list(query: ListUsersQuery = {}, opts?: RequestOptions): Promise<Page<User>> {
    return this.c.envelope<Page<User>>("/api/users", {
      ...opts,
      query: { ...query, ...opts?.query },
    });
  }

  /** `GET /api/user/{id}`. */
  get(id: number, opts?: RequestOptions): Promise<User> {
    return this.c.envelope<User>(`/api/user/${id}`, opts);
  }

  /** `POST /api/user` — 409 on duplicate email. */
  create(input: CreateUser, opts?: RequestOptions): Promise<User> {
    return this.c.envelope<User>("/api/user", { ...opts, method: "POST", body: input });
  }

  /** `PUT /api/user/{id}` — PATCH semantics. */
  update(id: number, patch: UpdateUser, opts?: RequestOptions): Promise<User> {
    return this.c.envelope<User>(`/api/user/${id}`, { ...opts, method: "PUT", body: patch });
  }

  /** `DELETE /api/user/{id}` — resolves to the deleted id. */
  remove(id: number, opts?: RequestOptions): Promise<number> {
    return this.c.envelope<number>(`/api/user/${id}`, { ...opts, method: "DELETE" });
  }
}

/**
 * The Xorevia HTTP client.
 *
 * Two layers of methods:
 * - `raw<T>()` — returns the response body as-is (for the built-in probing endpoints, which have no
 *   `{ok,data}` envelope).
 * - `envelope<T>()` — unwraps the business envelope `{ok:true,data:T}`, throwing on `{error,...}`.
 */
export class XoreviaClient {
  readonly baseUrl: string;
  readonly timeoutMs: number;
  private readonly defaultHeaders: Record<string, string>;
  private readonly fetchImpl: typeof fetch;

  readonly system: SystemResource;
  readonly users: UsersResource;

  constructor(options: XoreviaClientOptions = {}) {
    this.baseUrl = (options.baseUrl ?? DEFAULT_BASE_URL).replace(/\/+$/, "");
    // Only http(s) may reach the network — mirrors the Python SDK's scheme allowlist.
    const scheme = (() => {
      try {
        return new URL(this.baseUrl).protocol;
      } catch {
        throw new XoreviaConnectionError(`invalid baseUrl: ${redactUrl(this.baseUrl)}`);
      }
    })();
    if (scheme !== "http:" && scheme !== "https:") {
      throw new XoreviaConnectionError(
        `refusing baseUrl scheme ${scheme}; only http/https are allowed`,
      );
    }
    this.timeoutMs = options.timeoutMs ?? 30_000;
    this.defaultHeaders = options.headers ?? {};
    // Bind so `fetch` keeps working when pulled off the global object.
    this.fetchImpl = options.fetch ?? globalThis.fetch.bind(globalThis);
    if (typeof this.fetchImpl !== "function") {
      throw new XoreviaConnectionError(
        "no fetch implementation available; Node >= 18 or pass `fetch` explicitly",
      );
    }
    this.system = new SystemResource(this);
    this.users = new UsersResource(this);
  }

  /**
   * Perform a request and return the parsed body (no envelope unwrapping).
   *
   * A non-2xx response throws [`XoreviaError`]; a network failure or timeout throws
   * [`XoreviaConnectionError`].
   */
  async raw<T>(path: string, opts: RequestOptions = {}): Promise<T> {
    const { response, text } = await this.send(path, opts);
    const parsed = parseJson(text);
    if (!response.ok) {
      throw toXoreviaError(response, parsed);
    }
    // The metrics text form (`?format=prometheus`) is not JSON: hand back the raw string.
    return (parsed === undefined ? (text as unknown) : parsed) as T;
  }

  /**
   * Perform a request and unwrap the business envelope `{ok:true,data:T}`.
   *
   * The framework returns errors as `{error,message,status}`, so a success-shaped body is guaranteed
   * only after the status check — which is why this method never inspects `ok` on a non-2xx response.
   */
  async envelope<T>(path: string, opts: RequestOptions = {}): Promise<T> {
    const body = await this.raw<unknown>(path, opts);
    if (body !== null && typeof body === "object" && "ok" in body) {
      const env = body as { ok: boolean; data?: T; error?: string | null };
      if (!env.ok) {
        throw new XoreviaError(200, "business_error", env.error ?? "request failed", new Headers(), body);
      }
      return env.data as T;
    }
    // No envelope (e.g. a 204 or a non-enveloped endpoint): return as-is.
    return body as T;
  }

  private async send(
    path: string,
    opts: RequestOptions,
  ): Promise<{ response: Response; text: string }> {
    const url = this.buildUrl(path, opts.query);
    const headers: Record<string, string> = { Accept: "application/json", ...this.defaultHeaders, ...opts.headers };
    for (const [name, value] of Object.entries(headers)) {
      rejectControlChars(name, "header name");
      rejectControlChars(value, `header '${name}'`);
    }
    // Never follow redirects: a 3xx must surface as an error rather than silently moving the request
    // to a host the caller did not configure. (The Python SDK enforces the same rule.)
    const method = opts.method ?? "GET";
    rejectControlChars(method, "method");
    const init: RequestInit = { method, headers, redirect: "error" };

    if (opts.body !== undefined) {
      headers["Content-Type"] = headers["Content-Type"] ?? "application/json";
      init.body = typeof opts.body === "string" ? opts.body : JSON.stringify(opts.body);
    }

    const timeout = opts.timeoutMs ?? this.timeoutMs;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeout);
    init.signal = controller.signal;

    let response: Response;
    let text: string;
    try {
      response = await this.fetchImpl(url, init);
      // The timeout must cover the body read too — clearing it the moment the response headers
      // arrive would let a stalled body hold the caller forever (`text()` is not interruptible
      // except through the abort signal tied to this timer).
      text = await readCappedText(response);
    } catch (err) {
      // AbortError means the timeout fired; anything else is a transport failure.
      const timedOut = err instanceof Error && err.name === "AbortError";
      // `url` 可能带 userinfo（同 origin 的 `http://user:token@host/...`），
      // undici 会因凭据抛错；异常消息必须用脱敏形式，否则 token 进日志/异常平台。
      const safe = redactUrl(url);
      throw new XoreviaConnectionError(
        timedOut ? `request to ${safe} timed out after ${timeout}ms` : `request to ${safe} failed`,
        err,
      );
    } finally {
      clearTimeout(timer);
    }
    return { response, text };
  }

  private buildUrl(path: string, query?: RequestOptions["query"]): string {
    rejectControlChars(path, "path/query");
    const base = new URL(this.baseUrl);
    let url: URL;
    if (path.startsWith("http://") || path.startsWith("https://")) {
      // An absolute URL is only honored when it targets the configured origin. `baseUrl` is
      // operator configuration while a `path` may be built from user input, so allowing a foreign
      // origin here would turn a path into a request to an arbitrary host.
      url = new URL(path);
      if (url.origin !== base.origin) {
        throw new XoreviaConnectionError(
          `refusing absolute URL for origin ${redactUrl(url.origin)}: client is bound to ${redactUrl(base.origin)}`,
        );
      }
      forbidExtraUserInfo(base, url);
    } else {
      url = new URL(`${this.baseUrl}${path}`);
      // The relative branch has the same forgery surface as the absolute one: WHATWG parsing
      // treats `@` as the userinfo delimiter, so a path like `"@evil.com/x"` turns
      // `${baseUrl}${path}` into `http://127.0.0.1:8080@evil.com/x` whose host is `evil.com`.
      // Whatever shape the path takes, the built URL must still land on the configured origin.
      if (url.origin !== base.origin) {
        throw new XoreviaConnectionError(
          `refusing path that resolves to origin ${redactUrl(url.origin)}: client is bound to ${redactUrl(base.origin)}`,
        );
      }
      forbidExtraUserInfo(base, url);
    }
    if (query) {
      for (const [k, v] of Object.entries(query)) {
        if (v !== undefined && v !== null) url.searchParams.set(k, String(v));
      }
    }
    return url.toString();
  }
}

function parseJson(text: string): unknown {
  if (text.length === 0) return undefined;
  try {
    return JSON.parse(text);
  } catch {
    return undefined;
  }
}

function toXoreviaError(response: Response, parsed: unknown): XoreviaError {
  let code = "";
  let message = "";
  if (parsed !== null && typeof parsed === "object") {
    const body = parsed as { error?: unknown; message?: unknown };
    if (typeof body.error === "string") code = body.error;
    if (typeof body.message === "string") message = body.message;
  }
  return new XoreviaError(response.status, code, message, response.headers, parsed);
}

/** Convenience factory: `xorevia("http://127.0.0.1:8080")`. */
export function xorevia(baseUrl?: string, options: Omit<XoreviaClientOptions, "baseUrl"> = {}): XoreviaClient {
  return new XoreviaClient({ baseUrl, ...options });
}

export default XoreviaClient;
