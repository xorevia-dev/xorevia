<p align="center">
  <img src="https://resources.xorevia.net/ico/xorevia.png" alt="Xorevia" width="96" />
</p>

# Xorevia

[![Version](https://img.shields.io/badge/version-0.0.1--alpha.2-orange)](https://github.com/xorevia-dev)
[![License](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

[English](README.md) | 简体中文

**Xorevia** 是一个高性能 Rust Web 框架：**手写 HTTP/1.1 协议内核** + HTTP/2（HPACK / Huffman 全自研）+ HTTP/3（QUIC / QPACK / Retry 全自研），协议层**零第三方 HTTP 依赖**（不引入 hyper / axum / http / httparse / tower），按 nginx 的能力面逐项对齐（proxy / ACL / rewrite / location / geo / map / SSI / proxy-cache / dav / mail / L4 stream……）。

> 当前状态：`0.0.1-alpha.3`，接口仍在演进。框架源码经历过 9 轮安全审计（信任边界、请求走私、路径穿越、DNS rebinding 等逐类收口），安全基线见文末。

Xorevia 对外发布的全部东西都在这一个仓库里：框架 crate、业务共享层、两种发行形态、面板前端、客户端 SDK 与互操作夹具。工作区根就是仓库根，cargo 命令直接在检出目录里跑。

## 目录布局

```bash
cargo run                         # 独立版（默认成员），127.0.0.1:8080
cargo test --workspace            # 框架 + 两个发行版一起测
```

| 路径 | 内容 |
|------|------|
| `crates/` | 62 个组件/能力 crate：`xorevia` 门面、Lite/Standard/Full 预设、运维面板、MCP、ACME、中文语言包、CLI |
| `apps/app-shared/` | 业务装配层：路由/中间件/状态/模型，只此一份 |
| `apps/app-atlas/` | **独立版**（默认发行版，bin `xorevia`）：像 nginx 一样起进程，支持 TOML / nginx / Caddyfile / Apache 四种互斥配置来源 |
| `apps/app-lyra/` | **内嵌版**（库）：宿主拥有 `main`、runtime 与信号；`build.rs` 可把前端烘进二进制 |
| `frontend/` | 面板前端源码（`web-src/xorevia-web`，Next.js）与构建产物（`web/`） |
| `clients/` | 客户端 SDK：node / python / go / cpp，契约见 `clients/CONTRACT.md` |
| `test/` | 互操作夹具（HTTP/1.1 + TLS、HTTP/3 对 aioquic）；独立 Cargo 项目，不是工作区成员 |

文档站单独一个仓库：[xorevia-docs](https://github.com/xorevia-dev/xorevia-docs)。

```text
crates/
├── xorevia-core/        协议内核：HTTP/1.1 解析器·编码器·头部·分帧 + 错误 + 工具（无 feature）
├── xorevia-rt/          运行时 + accept + 连接循环 + 优雅停机（reuseport / proxy_protocol 在此）
├── xorevia-h2/ h3/      HTTP/2 与 HTTP/3 全自研实现（h2 走 default；h3 走 http3 feature）
├── xorevia-router/ handler/ multipart/ tls/ sse/ ws/ static/   路由与端点层
├── xorevia-proxy/       反向代理（上游池 / 一致性哈希 / sticky cookie / Upgrade 隧道 / TLS 上游）
├── xorevia-acl/ vars/ geo/ location/ rewrite/ vhost/ accesslog/ …   nginx 指令族
├── xorevia-panel/       运维面板 /api/panel/**（回环闸门 + 首次打开设管理员，SQLite 会话）
├── xorevia-mcp/         AI MCP 服务端（面板操作面暴露给 AI 助手）
├── xorevia-acme/        自研 ACME 自动证书（多 CA、四种验证方式）
├── xorevia-cli/         语言包 / CA / DNS 适配器的统一包管理
└── xorevia/             ★ 门面：App 装配 + prelude + 62 个能力 feature + 全部 e2e
apps/app-shared/         业务共享层（两个发行版共用同一份业务代码）
apps/app-atlas/          独立版（bin xorevia，默认成员）· apps/app-lyra/  内嵌版（库）
frontend/                面板前端源码（web-src）与静态产物（web）
clients/                 node / python / go / cpp 客户端 SDK + CONTRACT.md
test/                    互操作夹具（非工作区成员）
```

## 快速开始

```bash
cargo check --workspace           # 最快反馈
cargo test --workspace            # 全量测试（3700+ 用例，零 warning 标准）
cargo test --workspace --all-features  # 全能力编译下再跑一遍
```

依赖红线（由 workspace lints 与测试钉住）：

- **`unsafe` 全仓禁用**（`unsafe_code = "forbid"`，每个 crate 继承）
- **协议层零第三方 HTTP 依赖**：tokio / bytes / memchr / serde / serde_json 之外只有 `xorevia-rt` 的 `socket2`（backlog 必须在每条绑定路径生效）
- **零 warning 标准**：`cargo test` / `cargo check` 在默认与裁剪 feature 集下都必须无警告
- 库代码不读配置文件、不读环境变量（唯一例外是 atlas 进程入口接受一种互斥配置来源，每个键都映射到真实旋钮）

## 主要能力

| 面 | 说明 |
|----|------|
| HTTP 内核 | 增量解析、known-header O(1) 索引、反走私（CL+TE / 多 CL / 大小写变体）、协议错误可读后关闭 |
| HTTP/2 · HTTP/3 | HPACK / Huffman / QPACK 全自研；RFC golden vector 钉住；h3 含 Retry（RFC 9001 App A.4 逐字节复现） |
| 反向代理 | 轮询 / least_conn / hash（nginx 逐键一致）/ 一致性哈希 / sticky cookie、`proxy_next_upstream` 幂等判定逐项对齐 |
| nginx 对齐 | rewrite / location / geo / map / referer / SSI / proxy-cache / dav / mail / stream / gateways … 等价·部分·缺失三档映射 |
| 安全 | ACL（Windows 平台折叠）、secure-link、auth_basic（常量时间）、realip（最右不可信段）、面板回环闸门 + 首次初始化管理员 + SQLite 会话 |
| 观测 | 结构化日志、Prometheus 文本（逐字段合规断言）、`/api/_metrics`、`stub_status` |
| 业务层 | `app-shared` 装配一次、两个发行版共用；面板 + MCP + ACME + i18n 皆可裁剪 |

## 相关链接

- 文档站：<https://docs.xorevia.net>（仓库：[xorevia-docs](https://github.com/xorevia-dev/xorevia-docs)）
- 发行版：`apps/app-atlas`（独立版，默认成员）与 `apps/app-lyra`（内嵌版）都在本仓库
- 客户端 SDK（node / python / go / cpp）：本仓库 [`clients/`](clients) 与 [`clients/CONTRACT.md`](clients/CONTRACT.md)

## License

MIT
