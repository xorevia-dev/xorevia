<p align="center">
  <img src="https://resources.xorevia.net/ico/xorevia.png" alt="Xorevia" width="96" />
</p>

English | [简体中文](README_ZH.md)

# @xorevia-dev/client (JavaScript / TypeScript)

Official client for the Xorevia web framework.

**Zero runtime dependencies** — built on the global `fetch` (Node ≥ 18, browsers, Deno, Bun).

```bash
npm install @xorevia-dev/client
```

## Usage

```ts
import { XoreviaClient } from "@xorevia-dev/client";

const xorevia = new XoreviaClient();            // defaults to http://127.0.0.1:8080
// const xorevia = new XoreviaClient({ baseUrl: "https://api.example.com", timeoutMs: 5000 });

// built-in probes
const health = await xorevia.system.health();     // { status: "ok", uptime_ms, ... }
const info   = await xorevia.system.info();       // framework self-description
const m      = await xorevia.system.metrics();    // JSON snapshot

// the demo User resource (your template for real ones)
const page = await xorevia.users.list({ page: 1, limit: 20 });
const user = await xorevia.users.create({ name: "Ada", email: "ada@example.com" });
await xorevia.users.update(user.id, { role: "admin" });   // PATCH semantics
await xorevia.users.remove(user.id);

// any other endpoint
const raw = await xorevia.raw<{ status: string }>("/api/health");
```

## Errors

Non-2xx responses throw `XoreviaError`, carrying the HTTP status, the server's error slug, its message,
and the response headers:

```ts
import { XoreviaError, XoreviaConnectionError } from "@xorevia-dev/client";

try {
  await xorevia.users.get(999999);
} catch (err) {
  if (err instanceof XoreviaError) {
    console.log(err.status, err.code, err.message);   // 404 not_found 用户 999999 不存在
  } else if (err instanceof XoreviaConnectionError) {
    console.log("server unreachable or timed out");
  }
}
```

`XoreviaConnectionError` means the request never reached the server (network failure or timeout) — it is
deliberately distinct from an HTTP error.

## Two envelopes

The server answers business endpoints with `{ "ok": true, "data": ... }` and errors with
`{ "error": "...", "message": "...", "status": 400 }`. `envelope()` unwraps the first and throws on the
second; `raw()` returns the body untouched (used by the probing endpoints, which have no envelope).
See [`../CONTRACT.md`](../CONTRACT.md) for the full captured contract.

## Development

```bash
npm install          # dev dependency: typescript
npm run typecheck
npm test             # spawns xorevia and asserts on the real wire
```

`npm test` looks for `target/debug/xorevia[.exe]`; override with `XOREVIA_TEST_BIN`, or point at an
already-running server with `XOREVIA_TEST_URL`. If neither is available the suite **skips** rather than
reporting a false pass.

## License

MIT
