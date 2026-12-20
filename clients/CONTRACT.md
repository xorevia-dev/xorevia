# Xorevia HTTP client contract

Shared notes for the four official SDKs — `clients/node` (TS), `clients/python`, `clients/go`,
`clients/cpp`. All of them talk to the same server contract; keeping them in lockstep is a documentation
problem first, so the shapes below were captured from a **live** `xorevia` rather than read off
the source. A server change that breaks an SDK then shows up as a failing SDK test, not a silent type
lie.

Where the SDKs differ, it is only in *language idiom*, never in wire behavior:

| Concern | Node/TS | Python | Go | C++ |
|---|---|---|---|---|
| HTTP | built-in `fetch` | `urllib.request` | `net/http` | hand-written HTTP/1.1 |
| JSON | `JSON.parse` | `json` module | `encoding/json` | hand-written codec |
| Errors | `throw` / `XoreviaError` | raise / `XoreviaError` | `error` return / `*xorevia.Error` | throw / `xorevia::Error` |
| Probes | `.system.*` | `.system.*` | `.System.*` | `.health()` etc. |
| Streaming | not implemented | not implemented | not implemented | not implemented (close-delimited only) |
| TLS | via `fetch` | via `urllib` | via `net/http` | **not supported** (no crypto backend; fails loudly) |

## The two envelopes (they are NOT the same shape)

Success — business endpoints, the uniform envelope `ApiResult<T>`:

```json
{ "ok": true, "data": { } }
```

Failure — produced by the framework from `AppError`, **never** nested under `ok`:

```json
{ "error": "bad_request", "message": "name 不能为空", "status": 400 }
```

A client that assumes one shape for both will mis-report every error. That is the most common
integration bug against this server, hence the callout.

## Pagination lives INSIDE `data`

```json
{ "ok": true, "data": { "items": [], "page": 1, "limit": 2, "total": 3, "pages": 2 } }
```

## Probing endpoints (built-in, always present)

| Endpoint | Shape |
|---|---|
| `GET /api/health` | `{ status, probe:"liveness", uptime_ms, active_connections, in_flight, served }` |
| `GET /api/ready` | same, `probe:"readiness"`; **503 while draining** |
| `GET /api/info` | `{ service, framework:{name,version}, features[], extensions[], server{}, middlewares[], routes[], endpoints[] }` |
| `GET /api/_metrics` | `{ requests{total,active,by_class,error_rate,connections}, latency_ms{avg,p50,p95,p99}, histogram{}, bytes{}, static{}, rate_limited, upgrades, uptime_ms }`; add `?format=prometheus` for text |
| `GET /api/routes` | `{ count, routes:[{pattern, methods}] }` |

## User resource (demo CRUD, the reference for business endpoints)

| Call | Path | Notes |
|---|---|---|
| list | `GET /api/users?page=&limit=&keyword=` | paginated envelope |
| get | `GET /api/user/{id}` | 404 if missing |
| create | `POST /api/user` | JSON `{name, email, role?}`; 409 on duplicate email |
| update | `PUT /api/user/{id}` | PATCH semantics — only provided fields change |
| remove | `DELETE /api/user/{id}` | returns the deleted id |

## Conventions the SDKs honor

- **Loopback default**: the server binds `127.0.0.1:8080` (`xorevia_app_shared::LISTEN_ADDR`); the SDKs
  default to the same.
- **Server identity**: `framework.name` is `"xorevia"`, extension crate names use the `xorevia-*` namespace,
  and `service` remains operator-configurable with `"xorevia"` as the default.
- **No third-party runtime dependencies**: Node uses the built-in `fetch` (Node ≥ 18); Python uses
  `urllib.request` from the standard library.
- **Errors are exceptions**: a non-2xx response raises/throws an error carrying `status` and the
  server-supplied `message`; it never silently returns `undefined`/`None`.
- **Timeouts are explicit**: both SDKs accept a timeout and enforce it, so a hung server cannot hang
  the caller forever.
- **Transport policy (all four SDKs, identical)**: only `http`/`https` schemes; **redirects are never
  followed** (a 3xx surfaces as an error); **every request must land on the configured origin** -
  `baseUrl` is operator configuration while a path may be built from user input, so letting a path
  escape the origin (an absolute URL to another host, or a relative path that resolves there - e.g.
  `"@evil.com/x"`, which URL parsers read as userinfo + foreign host) would be a request-forgery
  vector. Error messages must redact URL userinfo (`user:password@`) so credentials cannot leak into
  logs; all four SDKs implement this before including a URL in an error. Request input (path/query, method, headers)
  carrying CR/LF or other control characters is refused: it would upgrade request input into HTTP
  request splitting. The C++ client additionally refuses `https://` outright because it links no
  TLS backend, rather than downgrading silently.
- **Credentials stay out of diagnostics**: URL userinfo is redacted on **every** error path (including
  transport failures), not just origin-refusal paths; printing/logging a client object must not reveal
  configured `Authorization` / `Cookie` values. A non-positive timeout is clamped to a minimal window
  or rejected — never interpreted as "no timeout" (Go's `http.Client.Timeout = 0`).
- **Status codes the SDKs surface distinctly**: `400` bad request, `404` not found, `405` method not
  allowed, `409` conflict, `413` too large, `429` rate limited (carries `Retry-After`), `501` not
  implemented (reserved stub endpoints), `503` unavailable (draining / breaker open / concurrency gate).
