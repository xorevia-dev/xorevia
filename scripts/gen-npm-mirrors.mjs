#!/usr/bin/env node
// 生成 crate → npm 镜像包（每产物一个目录，可直接 `npm publish`）。
//
// 背景：crates.io 上是 62 个可发布 crate（`apps/*` 三个是 `publish = false`），
// npm 上目前只有 1 个 SDK 包（`@xorevia-dev/client`）。两侧的"数量对齐"没有
// 代码级等价物（一边是 Rust 组件，一边是 JS 运行时），所以这里生成的是**元数据
// 镜像包**：README + `crate.json`（版本/特性/依赖的快照）+ 一个 `xorevia` 字段
// 指向 crates.io。不写假实现、不导出任何函数——`require()` 一个镜像包拿不到
// 任何 API，这是刻意的，避免使用者以为 npm 上能跑 Rust 服务端。
//
// 用法：
//   node scripts/gen-npm-mirrors.mjs                       # 写 dist/npm-mirrors/**
//   node scripts/gen-npm-mirrors.mjs --out /tmp/mirrors --tsv /tmp/list.tsv
//   node scripts/gen-npm-mirrors.mjs --scope ""             # 用无 scope 的 crate 原名
//
// 输出契约（供 `publish-npm-mirrors.yml` 消费）：`--tsv` 每行
// `npm包名<TAB>版本<TAB>dist-tag<TAB>目录`，顺序按 crate 名排序，稳定可 diff。

import { execFileSync } from "node:child_process";
import { mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const args = process.argv.slice(2);

/** 取 `--name value` 形式的值。 */
function option(name, fallback) {
  const at = args.indexOf(name);
  return at >= 0 && at + 1 < args.length ? args[at + 1] : fallback;
}

const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const outRoot = resolve(repoRoot, option("--out", "dist/npm-mirrors"));
const tsvPath = option("--tsv", "");
// 默认全部收进 `@xorevia-dev/` scope（与既有 SDK `@xorevia-dev/client` 同族）；
// 传 `--scope ""` 得到与 crate 同名的无 scope 包。
const scope = option("--scope", "@xorevia-dev/");
const repositoryFallback = "https://github.com/xorevia-dev/xorevia";
const homepageFallback = "https://www.xorevia.net";

/** `cargo metadata --no-deps`：只读本地清单，不联网、不解析依赖树。 */
function cargoMetadata() {
  const raw = execFileSync(
    "cargo",
    ["metadata", "--no-deps", "--format-version", "1"],
    { cwd: repoRoot, maxBuffer: 64 * 1024 * 1024, encoding: "utf8" },
  );
  return JSON.parse(raw);
}

/** crate 名 → npm 包名。`xorevia-core` + `@xorevia-dev/` → `@xorevia-dev/core`。 */
function npmName(crate) {
  const short = crate.startsWith("xorevia-") ? crate.slice("xorevia-".length) : crate;
  return `${scope}${short}`;
}

/** npm 期望的仓库地址形态：`git+<url>.git`（否则 publish 会告警并自动改写）。 */
function gitUrl(url) {
  return `git+${url.replace(/\.git$/, "")}.git`;
}

/** npm 名称规则：全小写、无空格、可含 `-._`，scope 内段同样如此。 */
/** 预发布版本 → npm dist-tag（`0.0.1-alpha.3` → `alpha`；稳定版 → `latest`）。
 *
 * npm 对含预发布段的版本强制要求 `publish --tag <tag>`，否则直接拒绝发布；
 * 而且绝不能让这类版本占用 `latest`（那会把 alpha 冒充成稳定版）。
 */
function distTag(version) {
  const at = version.indexOf("-");
  if (at < 0) {
    return "latest";
  }
  const pre = version.slice(at + 1).split(".")[0];
  return /^[a-z][a-z0-9-]*$/i.test(pre) ? pre.toLowerCase() : "next";
}

function assertValidName(name) {
  const valid = /^(?:@[a-z0-9][a-z0-9._-]*\/)?[a-z0-9][a-z0-9._-]*$/.test(name);
  if (!valid || name.length > 214) {
    throw new Error(`crate 名无法映射成合法 npm 包名: ${name}`);
  }
}

function renderReadme(pkg, npm) {
  const features = Object.keys(pkg.features).sort();
  return `# ${npm.name}

> **Rust crate 的 npm 元数据镜像**：本包对应 crates.io 上的 [\`${pkg.name}\`](${pkg.registry}@${pkg.version})。
> 它不包含可执行的 JavaScript，也不导出任何 API —— Xorevia 服务端是 Rust 进程，
> 不能在 Node 里 \`require\` 出来。这里只发布版本号、特性清单与依赖快照，
> 让 JS 侧的工具能对齐版本、读懂能力，不必去抓 crates.io 的 HTML。

${pkg.description}

## 安装真正的实现

\`\`\`bash
cargo add ${pkg.name}@${pkg.version}
\`\`\`

- crates.io：<${pkg.registry}>
- 文档：<https://docs.rs/${pkg.name}/${pkg.version}>
- 官网：<${homepageFallback}>

## 在 Node/浏览器里调用 Xorevia

用官方 SDK \`@xorevia-dev/client\`（零运行时依赖，走 HTTP）：

\`\`\`bash
npm install @xorevia-dev/client
\`\`\`

## 本包携带的文件

| 文件 | 内容 |
|------|------|
| \`crate.json\` | crate 名、版本、描述、feature 清单、依赖与仓库地址（机器可读） |
| \`README.md\` | 本说明 |

## Feature（编译期能力）

${features.length ? features.map((f) => `- \`${f}\``).join("\n") : "- （该 crate 没有可选 feature）"}

## 版本约定

npm 包的版本与 crate 版本**逐字相同**（单一真源是仓库根的 \`VERSION\`）。
镜像包只在该 crate 发布新版本时重发，不独立演进。
`;
}

function main() {
  const meta = cargoMetadata();
  // 单一真源：仓库根 `VERSION` 必须与所有 crate 的版本逐字相同。npm 镜像的
  // 版本直接抄 crate 版本，所以这里是"npm 与 crates.io 版本对齐"的唯一闸门：
  // 有人只改了 Cargo.toml 没改 VERSION（或反之）时，生成阶段就失败，
  // 而不是把两套版本发出去之后才发现。
  const want = readFileSync(join(repoRoot, "VERSION"), "utf8").trim();
  const mismatched = meta.packages
    .filter((p) => !Array.isArray(p.publish) || p.publish.length > 0)
    .filter((p) => p.version !== want);
  if (mismatched.length > 0) {
    throw new Error(
      `版本漂移：VERSION=${want}，但 ${mismatched
        .map((p) => `${p.name}@${p.version}`)
        .join(", ")} 不一致；先对齐再生成镜像包`,
    );
  }
  // `publish = false` 的 crate（apps/*）不进 npm：它们不是可复用组件。
  const packages = meta.packages
    .filter((p) => !Array.isArray(p.publish) || p.publish.length > 0)
    .map((p) => ({
      name: p.name,
      version: p.version,
      description: (p.description || `${p.name} (Xorevia framework crate)`).trim(),
      license: p.license || "MIT",
      repository: p.repository || repositoryFallback,
      homepage: p.homepage || homepageFallback,
      features: p.features || {},
      dependencies: p.dependencies.filter((d) => d.kind === null || d.kind === "normal").map((d) => d.name).sort(),
      targets: p.targets.map((t) => t.kind.join("+")).sort(),
      npm: npmName(p.name),
      registry: `https://crates.io/crates/${p.name}`,
    }))
    .sort((a, b) => a.name.localeCompare(b.name));

  rmSync(outRoot, { recursive: true, force: true });
  const rows = [];
  for (const pkg of packages) {
    assertValidName(pkg.npm);
    const dir = join(outRoot, pkg.npm.startsWith("@") ? pkg.npm.split("/")[1] : pkg.npm);
    mkdirSync(dir, { recursive: true });
    const manifest = {
      name: pkg.npm,
      version: pkg.version,
      description: `${pkg.description} [Rust crate ${pkg.name}]`,
      keywords: ["xorevia", "rust", pkg.name],
      license: pkg.license,
      homepage: pkg.homepage,
      repository: { type: "git", url: gitUrl(pkg.repository) },
      bugs: { url: `${pkg.repository}/issues` },
      files: ["README.md", "crate.json"],
      publishConfig: { access: "public" },
      xorevia: {
        crate: pkg.name,
        version: pkg.version,
        registry: pkg.registry,
        language: "rust",
      },
    };
    const crate = {
      name: pkg.name,
      version: pkg.version,
      description: pkg.description,
      crates_io: pkg.registry,
      docs: `https://docs.rs/${pkg.name}/${pkg.version}`,
      repository: pkg.repository,
      license: pkg.license,
      targets: pkg.targets,
      features: pkg.features,
      dependencies: pkg.dependencies,
    };
    writeFileSync(join(dir, "package.json"), `${JSON.stringify(manifest, null, 2)}\n`);
    writeFileSync(join(dir, "crate.json"), `${JSON.stringify(crate, null, 2)}\n`);
    writeFileSync(join(dir, "README.md"), renderReadme(pkg, { name: pkg.npm }));
    rows.push(`${pkg.npm}\t${pkg.version}\t${distTag(pkg.version)}\t${dir}`);
  }

  if (tsvPath) {
    writeFileSync(resolve(repoRoot, tsvPath), `${rows.join("\n")}\n`);
  }
  const versions = [...new Set(packages.map((p) => p.version))];
  console.log(
    `生成 ${packages.length} 个镜像包 → ${outRoot}（版本 ${versions.join(", ")}${tsvPath ? `，清单 ${tsvPath}` : ""}）`,
  );
  for (const row of rows) {
    const [name, version, tag] = row.split("\t");
    console.log(`  ${name}@${version} (dist-tag ${tag})`);
  }
}

main();
