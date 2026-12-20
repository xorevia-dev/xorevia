/**
 * Node SDK tests — run against a real Xorevia server.
 *
 * Like the framework's own e2e suite, these do not mock HTTP: they boot `xorevia` (or point at
 * `XOREVIA_TEST_URL`) and assert on the actual wire. Env:
 *
 *   XOREVIA_TEST_BIN  path to the xorevia binary
 *                     (default ../../../target/debug/xorevia[.exe] ——
 *                      服务器二进制来自同一主仓的 Atlas 发行版)
 *   XOREVIA_TEST_URL  use an already-running server instead of spawning one
 *
 * If neither a binary nor a URL is available the suite reports a skip rather than a false pass.
 */
import { after, before, describe, it } from "node:test";
import assert from "node:assert/strict";
import { spawn, type ChildProcess } from "node:child_process";
import { existsSync, mkdtempSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { XoreviaClient, XoreviaError, XoreviaConnectionError } from "../src/index.ts";

const PORT = 18631;
const BASE = process.env.XOREVIA_TEST_URL ?? `http://127.0.0.1:${PORT}`;

let child: ChildProcess | undefined;
let workdir: string | undefined;
let client: XoreviaClient;
let skipped = false;

function locateBinary(): string | undefined {
  if (process.env.XOREVIA_TEST_BIN) return process.env.XOREVIA_TEST_BIN;
  const exe = process.platform === "win32" ? "xorevia.exe" : "xorevia";
  // 服务器二进制由同一主仓的 Atlas 发行版生成：
  // clients/node/test → 上溯 3 级到主仓根 → target/…
  const candidates = [
    resolve(import.meta.dirname, "..", "..", "..", "target", "debug", exe),
    resolve(import.meta.dirname, "..", "..", "..", "target", "release", exe),
  ];
  return candidates.find((p) => existsSync(p));
}

async function waitForReady(c: XoreviaClient, attempts = 60): Promise<boolean> {
  for (let i = 0; i < attempts; i++) {
    try {
      const h = await c.raw<{ status: string }>("/api/health", { timeoutMs: 1000 });
      if (h.status === "ok") return true;
    } catch {
      /* not up yet */
    }
    await new Promise((r) => setTimeout(r, 250));
  }
  return false;
}

before(async () => {
  client = new XoreviaClient({ baseUrl: BASE, timeoutMs: 5000 });
  if (process.env.XOREVIA_TEST_URL) return; // external server: nothing to spawn

  const bin = locateBinary();
  if (!bin) {
    skipped = true;
    return;
  }
  // Spawn the standalone distribution with an isolated config so it never touches a dev server.
  workdir = mkdtempSync(join(tmpdir(), "xorevia-node-sdk-"));
  writeFileSync(
    join(workdir, "config.toml"),
    `[server]\nlisten = ["127.0.0.1:${PORT}"]\nservice_name = "node-sdk-test"\n`,
  );
  child = spawn(bin, [], { cwd: workdir, stdio: "ignore" });
  if (!(await waitForReady(client))) {
    skipped = true;
  }
});

after(async () => {
  // On Windows the spawned process may still hold the temp dir briefly after kill(); wait for it
  // to exit before removing, and never fail the suite over cleanup (the OS clears temp anyway).
  if (child && child.exitCode === null) {
    child.kill();
    await new Promise<void>((resolve) => {
      const done = () => resolve();
      child!.once("exit", done);
      setTimeout(done, 3000);
    });
  }
  if (workdir) {
    try {
      rmSync(workdir, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
    } catch {
      /* best-effort cleanup */
    }
  }
});

describe("xorevia-client (node)", () => {
  it("reports a skip instead of a false pass when no server is available", (t) => {
    if (skipped) {
      t.skip(`no Xorevia server at ${BASE} and no binary found`);
      return;
    }
    assert.ok(true);
  });

  it("health returns the liveness payload", async (t) => {
    if (skipped) return t.skip();
    const h = await client.system.health();
    assert.equal(h.status, "ok");
    assert.equal(h.probe, "liveness");
    assert.ok(typeof h.uptime_ms === "number" && h.uptime_ms >= 0);
  });

  it("ready is available when not draining", async (t) => {
    if (skipped) return t.skip();
    const r = await client.system.ready();
    assert.equal(r.probe, "readiness");
  });

  it("info reports the configured service name and honest extensions", async (t) => {
    if (skipped) return t.skip();
    const info = await client.system.info();
    assert.equal(info.service, "node-sdk-test");
    assert.equal(info.framework.name, "xorevia");
    // Wiring must follow the compiled feature set, not a stale "always unwired" list.
    for (const [crate, feature] of [["xorevia-h2", "http2"], ["xorevia-h3", "http3"]] as const) {
      const extension = info.extensions.find((e) => e.crate === crate);
      assert.ok(extension, `missing ${crate}`);
      assert.equal(extension.wired, info.features.includes(feature), `${crate} wiring`);
    }
  });

  it("metrics returns the JSON snapshot with the documented keys", async (t) => {
    if (skipped) return t.skip();
    const m = (await client.system.metrics()) as Record<string, unknown>;
    assert.ok("requests" in m && "latency_ms" in m && "uptime_ms" in m);
  });

  it("metrics can return the Prometheus text form", async (t) => {
    if (skipped) return t.skip();
    const text = (await client.system.metrics({ prometheus: true })) as string;
    assert.match(text, /# TYPE/);
  });

  it("user CRUD round-trips through the business envelope", async (t) => {
    if (skipped) return t.skip();
    const created = await client.users.create({ name: "Ada", email: `ada${Date.now()}@example.com` });
    assert.ok(created.id > 0);
    assert.equal(created.name, "Ada");

    const fetched = await client.users.get(created.id);
    assert.equal(fetched.email, created.email);

    const updated = await client.users.update(created.id, { role: "admin" });
    assert.equal(updated.role, "admin");
    assert.equal(updated.name, "Ada", "PATCH semantics: untouched fields survive");

    const page = await client.users.list({ page: 1, limit: 100 });
    assert.ok(page.items.some((u) => u.id === created.id));
    assert.equal(page.page, 1);

    const deleted = await client.users.remove(created.id);
    assert.equal(deleted, created.id);
  });

  it("a missing user surfaces a XoreviaError with the server's status and slug", async (t) => {
    if (skipped) return t.skip();
    await assert.rejects(
      () => client.users.get(999999),
      (err: unknown) => {
        assert.ok(err instanceof XoreviaError);
        assert.equal(err.status, 404);
        assert.equal(err.code, "not_found");
        assert.ok(err.message.length > 0, "the server message must survive");
        return true;
      },
    );
  });

  it("validation failures are 400 with a readable message", async (t) => {
    if (skipped) return t.skip();
    await assert.rejects(
      () => client.users.create({ name: "", email: "not-an-email" }),
      (err: unknown) => {
        assert.ok(err instanceof XoreviaError);
        assert.equal(err.status, 400);
        return true;
      },
    );
  });

  it("a wrong method is 405, distinct from 404", async (t) => {
    if (skipped) return t.skip();
    await assert.rejects(
      () => client.raw("/api/users", { method: "PUT", body: {} }),
      (err: unknown) => {
        assert.ok(err instanceof XoreviaError);
        assert.equal(err.status, 405);
        return true;
      },
    );
  });

  it("rejects a non-http(s) base URL at construction", () => {
    for (const bad of ["file:///etc/passwd", "ftp://example.com", "not-a-url"]) {
      assert.throws(
        () => new XoreviaClient({ baseUrl: bad }),
        (err: unknown) => err instanceof XoreviaConnectionError,
        `baseUrl ${bad} should be refused`,
      );
    }
  });

  it("refuses an absolute path pointing at a different origin", async () => {
    // `baseUrl` is operator config; a `path` may be built from user input. Letting a path escape the
    // configured origin would be a request-forgery vector.
    await assert.rejects(
      () => client.raw("http://169.254.169.254/latest/meta-data/"),
      (err: unknown) => {
        assert.ok(err instanceof XoreviaConnectionError, `got ${String(err)}`);
        assert.match(String(err), /refusing absolute URL/);
        return true;
      },
    );
  });

  it("refuses a relative path that would escape the origin via userinfo", async () => {
    // WHATWG parsing treats `@` as the userinfo delimiter: `baseUrl + "@evil.com/x"` becomes
    // `http://127.0.0.1:PORT@evil.com/x` whose host is `evil.com`. A path may be built from user
    // input, so this must be refused like the absolute-URL case instead of quietly carrying the
    // configured headers (Authorization, …) to the attacker's host.
    await assert.rejects(
      () => client.raw("@evil.com/x"),
      (err: unknown) => {
        assert.ok(err instanceof XoreviaConnectionError, `got ${String(err)}`);
        assert.match(String(err), /refusing/);
        return true;
      },
    );
    await assert.rejects(
      () => client.raw("@evil.com/x", { method: "POST", body: { a: 1 } }),
      (err: unknown) => err instanceof XoreviaConnectionError,
    );
  });

  it("redacts URL userinfo from origin errors", async () => {
    await assert.rejects(
      () => client.raw("http://user:super-secret-token@169.254.169.254/latest/meta-data/"),
      (err: unknown) => {
        const message = String(err);
        assert.ok(err instanceof XoreviaConnectionError);
        assert.ok(!message.includes("super-secret-token"), message);
        return true;
      },
    );
  });

  it("redacts URL userinfo from transport errors too", async () => {
    const failingFetch: typeof fetch = () => Promise.reject(new Error("socket exploded"));
    const c = new XoreviaClient({
      baseUrl: BASE.replace("://", "://user:super-secret-token@"),
      fetch: failingFetch,
    });
    await assert.rejects(
      () => c.raw("/api/health"),
      (err: unknown) => {
        const message = String(err);
        assert.ok(err instanceof XoreviaConnectionError, message);
        assert.ok(!message.includes("super-secret-token"), message);
        return true;
      },
    );
  });

  it("rejects control characters even with an injected custom fetch", async () => {
    let called = false;
    const customFetch: typeof fetch = () => {
      called = true;
      return Promise.reject(new Error("should not be reached"));
    };
    const c = new XoreviaClient({ baseUrl: BASE, fetch: customFetch });
    for (const path of ["/api/health\r\nX-Admin: 1", "/api/\u0000health"]) {
      await assert.rejects(
        () => c.raw(path),
        (err: unknown) => err instanceof XoreviaConnectionError && /control character/.test(String(err)),
      );
    }
    await assert.rejects(
      () => c.raw("/api/health", { headers: { "X-Trace": "ok\r\nX-Admin: 1" } }),
      (err: unknown) => err instanceof XoreviaConnectionError && /control character/.test(String(err)),
    );
    assert.equal(called, false, "校验必须在 fetch 之前发生");
  });

  it("the per-request timeout covers the body read, not just the response headers", async () => {
    // A fetch that resolves its headers immediately but never finishes the body must still trip
    // the timeout; clearing the timer at header-arrival would leave `response.text()` hung forever.
    const slowBodyFetch: typeof fetch = (_input, init) => {
      const signal = (init as RequestInit | undefined)?.signal ?? null;
      const reader = {
        read: () =>
          new Promise<ReadableStreamReadResult<Uint8Array>>((_resolve, reject) => {
            signal?.addEventListener("abort", () => {
              const err = new Error("aborted");
              err.name = "AbortError";
              reject(err);
            });
          }),
        cancel: async () => {},
      };
      return Promise.resolve({
        ok: true,
        status: 200,
        headers: new Headers(),
        body: { getReader: () => reader },
      } as unknown as Response);
    };
    const slow = new XoreviaClient({ baseUrl: BASE, timeoutMs: 60, fetch: slowBodyFetch });
    await assert.rejects(
      () => slow.raw("/api/health"),
      (err: unknown) => {
        assert.ok(err instanceof XoreviaConnectionError, `got ${String(err)}`);
        assert.match(String(err), /timed out/);
        return true;
      },
    );
  });

  it("accepts an absolute path that matches the configured origin", async (t) => {
    if (skipped) return t.skip();
    const h = await client.raw<{ status: string }>(`${BASE}/api/health`);
    assert.equal(h.status, "ok");
  });

  it("an unreachable server raises XoreviaConnectionError, not XoreviaError", async () => {
    // Port 1 is never a Xorevia server; this must be a *connection* failure.
    const dead = new XoreviaClient({ baseUrl: "http://127.0.0.1:1", timeoutMs: 1500 });
    await assert.rejects(
      () => dead.system.health(),
      (err: unknown) => {
        assert.ok(err instanceof XoreviaConnectionError, `got ${String(err)}`);
        assert.ok(!(err instanceof XoreviaError), "connection failures are not HTTP errors");
        return true;
      },
    );
  });
});
