<p align="center">
  <img src="https://resources.xorevia.net/ico/xorevia.png" alt="Xorevia" width="96" />
</p>

English | [简体中文](README_ZH.md)

# app-shared — Shared assembly and business code for both distributions

This layer has exactly one job: **keep one implementation of the same `/api` semantics across both binaries**.

## Why it exists

After splitting into two distributions (`app-atlas` standalone / `app-lyra` embedded), if each wrote its own `build()`, you would quickly get:

- one endpoint change needing two edits — miss one and "tests run A, production runs B";
- middleware order silently swapped in one edition, so only that edition misbehaves in production;
- a static mount rule (`exclude_prefix("/api")`) configured in only one edition, so the other edition's 404s get swallowed into a 200 by the SPA shell.

So routes, middleware, state, models and services all live here; a distribution only decides "what the process looks like".

## Layout

| Path | Contents |
|------|----------|
| `src/lib.rs` | `build(state, static_mode, service_name)` — the one assembly entry point |
| `src/api/mod.rs` | the `/api` master router (the only boundary between framework and business) |
| `src/routes/` | one file per resource: `user` / `meta` / `events` (SSE) / `ws` / `upload` |
| `src/services/` | business logic: `trait UserStore` + in-memory implementation |
| `src/models/` | DTOs: `ApiResult<T>` / `Page` / `User` / `CreateUser` / … |
| `src/state.rs` | `AppState` (all `Arc`, cheap per-request clone) + service-name slot |
| `src/middleware.rs` | business middleware: `AdminGuard`, `process_time` |

## How the two distributions use it

```rust
// standalone (API-only by default): no static engine, shared layer's default service name
xorevia_app_shared::build(state, StaticMode::Disabled, "xorevia");

// standalone (config.toml enables [static]/[panel]): mount the static engine for the frontend and panel
xorevia_app_shared::build(state, StaticMode::Enabled, "xorevia");

// embedded: same as above, but hand the App back instead of running it
let app = xorevia_app_shared::build(state, StaticMode::Enabled, "xorevia");
```

## Key conventions

- **`service_name` must be supplied by the caller** — do not read a default here as the final value.
  `/api/info` registers it at the end of `build()`, and the `Server:` header / `X-Powered-By` read the same value —
  five places must share one source, or a process will advertise two names.
- **`web_dir()` is at path depth `../../frontend/web`** (this crate lives at `xorevia/apps/app-shared/`, so `../../` lands at the workspace root `xorevia/`).
  One level short silently points at the wrong directory, showing up as "all static 404 but /api works".
- **`AdminGuard` must be registered after the governance middleware but before `mount`**:
  earlier registrations sit further out, so requests that miss every business route still pass token validation.

## Testing

```powershell
cd xorevia                                  # Cargo workspace root (repo root only holds docs)
cargo test -p xorevia-app-shared
```

The shared layer has no end-to-end tests of its own — the two distributions each run them (they are the layers that actually start a process),
and "one shared assembly" is covered by the existing cases in `xorevia/apps/app-atlas/tests/api_e2e.rs`.
