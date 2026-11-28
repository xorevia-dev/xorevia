#!/usr/bin/env node
//! `out/` → `src/frontend/web/` 同步：先清旧产物再复制，杜绝手写 demo 与多套 buildId 残留（C-34）。
//!
//! 为什么必须"先删再复制"：Next.js 每次 `next build` 都换 buildId 与 chunk 哈希，
//! 覆盖式复制会把上一轮的 `_next/static/<oldBuildId>/`、`assets/`、`ws.html`
//! 全留在原地 —— 静态引擎照样能把它们服务出去，前端却再也不会引用。
//! 曾经因此出现两套 buildId 并存，而 e2e 还在断言一个早就不存在的 demo 文件。
//!
//! 用法（任意工作目录均可）：
//!   node src/frontend/sync-web.mjs
//! 前提：先在 src/frontend/web-src/xorevia-web 执行 `npm run build` 生成 out/。
//! 零第三方依赖，只用 Node 内置模块（Node 18+）。

import { cpSync, existsSync, mkdirSync, readdirSync, rmSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const frontendDir = dirname(fileURLToPath(import.meta.url));
const outDir = join(frontendDir, "web-src", "xorevia-web", "out");
const destDir = join(frontendDir, "web");

if (!existsSync(outDir)) {
  console.error(
    `[sync-web] 找不到 ${outDir}；请先在 src/frontend/web-src/xorevia-web 执行 npm run build`,
  );
  process.exit(1);
}
mkdirSync(destDir, { recursive: true });

// ① `_next/` 整体换掉：旧 buildId / 旧 chunk 一个都不留
rmSync(join(destDir, "_next"), { recursive: true, force: true });

// ② 根目录下 out/ 里没有的条目也删掉（保留 .gitkeep 让空目录能入库）
let stale = 0;
for (const name of readdirSync(destDir)) {
  if (name === ".gitkeep" || name === "_next") continue;
  if (!existsSync(join(outDir, name))) {
    rmSync(join(destDir, name), { recursive: true, force: true });
    stale += 1;
    console.log(`[sync-web] 清理陈旧产物: ${name}`);
  }
}

cpSync(outDir, destDir, { recursive: true, force: true });
console.log(
  `[sync-web] 已同步 ${outDir} → ${destDir}（清理 ${stale} 项陈旧产物）`,
);
