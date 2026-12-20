<p align="center">
  <img src="https://resources.xorevia.net/ico/xorevia.png" alt="Xorevia" width="96" />
</p>

[English](README.md) | 简体中文

# @xorevia-dev/client (JavaScript / TypeScript)

Xorevia Web 框架的官方客户端。

**零运行时依赖** —— 基于全局 `fetch` 构建（Node ≥ 18、浏览器、Deno、Bun）。

```bash
npm install @xorevia-dev/client
```

## 用法

```ts
import { XoreviaClient } from "@xorevia-dev/client";

const xorevia = new XoreviaClient();            // 默认 http://127.0.0.1:8080
// const xorevia = new XoreviaClient({ baseUrl: "https://api.example.com", timeoutMs: 5000 });

// 内置探活
const health = await xorevia.system.health();     // { status: "ok", uptime_ms, ... }
const info   = await xorevia.system.info();       // 框架自描述
const m      = await xorevia.system.metrics();    // JSON 快照

// 演示用的 User 资源（真实资源照此仿写）
const page = await xorevia.users.list({ page: 1, limit: 20 });
const user = await xorevia.users.create({ name: "Ada", email: "ada@example.com" });
await xorevia.users.update(user.id, { role: "admin" });   // PATCH 语义
await xorevia.users.remove(user.id);

// 任意其它端点
const raw = await xorevia.raw<{ status: string }>("/api/health");
```

## 错误

非 2xx 响应抛出 `XoreviaError`，携带 HTTP 状态码、服务端的错误 slug、消息与响应头：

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

`XoreviaConnectionError` 表示请求根本没到达服务端（网络失败或超时）——刻意与 HTTP 错误区分。

## 两种信封

业务端点用 `{ "ok": true, "data": ... }` 应答，错误用 `{ "error": "...", "message": "...", "status": 400 }` 应答。`envelope()` 解开前者、对后者抛错；`raw()` 原样返回响应体（用于没有信封的探活端点）。完整抓取的契约见 [`../CONTRACT.md`](../CONTRACT.md)。

## 开发

```bash
npm install          # 开发依赖：typescript
npm run typecheck
npm test             # 拉起 xorevia 并断言真实线上行为
```

`npm test` 会找 `target/debug/xorevia[.exe]`；可用 `XOREVIA_TEST_BIN` 覆盖，或用 `XOREVIA_TEST_URL` 指向已在运行的服务端。两者都没有时套件会**跳过**，而不是报告假通过。

## 许可证

MIT
