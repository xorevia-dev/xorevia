<p align="center">
  <img src="https://resources.xorevia.net/ico/xorevia.png" alt="Xorevia" width="96" />
</p>

[English](README.md) | 简体中文

# app-shared —— 两个发行版共享的装配与业务代码

这一层只有一件事：**让同一套 `/api` 语义在两个二进制里只有一份实现**。

## 为什么要有它

拆出两个发行版（`app-atlas` 独立版 / `app-lyra` 内嵌版）之后，
如果每个发行版各自写一份 `build()`，很快就会出现：

- 改一个接口要改两处，漏一处就"测试跑的是 A、生产跑的是 B"；
- 中间件顺序在某个版本里被无意调换，只有那个版本的线上行为异常；
- 静态挂载规则（`exclude_prefix("/api")`）只在一个版本里配了，另一个版本的
  接口 404 被 SPA 壳页吞成 200。

所以路由、中间件、状态、模型、服务全部住在这里，发行版只决定"进程长什么样"。

## 目录

| 路径 | 内容 |
|------|------|
| `src/lib.rs` | `build(state, static_mode, service_name)` —— 唯一装配入口 |
| `src/api/mod.rs` | `/api` 总路由（框架 ↔ 业务的唯一交界） |
| `src/routes/` | 每个资源一个文件：`user` / `meta` / `events`(SSE) / `ws` / `upload` |
| `src/services/` | 业务逻辑：`trait UserStore` + 内存实现 |
| `src/models/` | DTO：`ApiResult<T>` / `Page` / `User` / `CreateUser` / … |
| `src/state.rs` | `AppState`（全 `Arc`，每请求 Clone 廉价）+ 服务名槽位 |
| `src/middleware.rs` | 业务中间件：`AdminGuard`、`process_time` |

## 两个发行版怎么用它

```rust
// 独立版（默认纯 API）：不挂静态引擎，用共享层默认服务名
xorevia_app_shared::build(state, StaticMode::Disabled, "xorevia");

// 独立版（config.toml 打开 [static]/[panel]）：挂静态引擎托管前端产物与面板
xorevia_app_shared::build(state, StaticMode::Enabled, "xorevia");

// 内嵌版：同上，但把 App 交出去、不 run
let app = xorevia_app_shared::build(state, StaticMode::Enabled, "xorevia");
```

## 关键约定

- **`service_name` 必须由调用方给**，不要在这里读默认值当最终值。
  `/api/info` 在 `build()` 末尾登记它，而 `Server:` 头 / `X-Powered-By` 也读同一个值 ——
  五处必须同源，否则一个进程会对外报两个名字。
- **`web_dir()` 的路径深度是 `../../frontend/web`**（本 crate 位于 `xorevia/apps/app-shared/`，`../../` 落在工作区根 `xorevia/`）。
  少写一层会静默指向错误目录，表现为"静态全 404 但 /api 正常"。
- **`AdminGuard` 必须在治理中间件之后、`mount` 之前注册**：
  先注册者在外层，这样"未命中业务路由"的请求也会经过令牌校验。

## 测试

```powershell
cd xorevia                                  # Cargo workspace 根（仓库根只放文档）
cargo test -p xorevia-app-shared
```

共享层自身没有端到端测试 —— 端到端由两个发行版各自跑（它们才是真正起进程的层），
而"同一套装配"这件事由 `xorevia/apps/app-atlas/tests/api_e2e.rs` 的既有用例覆盖。
