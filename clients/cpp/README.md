<p align="center">
  <img src="https://resources.xorevia.net/ico/xorevia.png" alt="Xorevia" width="96" />
</p>

English | [简体中文](README_ZH.md)

# xorevia-client (C++17)

Official C++ client for the **Xorevia** web framework.

**Zero third-party dependencies** — no libcurl, no Boost, no JSON library. The JSON codec and the
HTTP/1.1 transport are both part of this package, matching the framework's own stance that the
protocol layer is self-built.

Header-only: add `include/` to your include path and you are done.

```cpp
#include <xorevia/client.hpp>

xorevia::Client c;                                  // http://127.0.0.1:8080
auto health = c.health();                        // xorevia::HealthStatus
auto page   = c.list_users({1, 20, ""});         // xorevia::Page<xorevia::User>
auto user   = c.create_user({"Ada", "ada@example.com", ""});
```

## CMake

```cmake
add_subdirectory(clients/cpp)            # or: find_package(xorevia-client)
target_link_libraries(myapp PRIVATE xorevia-client::xorevia-client)
```

Or with a preset:

```bash
cmake --preset msvc          # Visual Studio 2022 x64
cmake --build --preset msvc
```

`CMakePresets.json` builds into `target/cpp-build` so artifacts stay out of the source tree.

## API

| Method | Endpoint |
|---|---|
| `health()` / `ready()` | `GET /api/health`, `GET /api/ready` (`ready()` throws with status 503 while draining) |
| `info()` | `GET /api/info` — features, extensions (incl. the `wired:false` crates), routes |
| `metrics()` / `metrics_text()` | `GET /api/_metrics` as JSON, or the Prometheus text form |
| `routes()` | `GET /api/routes` |
| `list_users(q)` / `get_user(id)` | paginated list, single fetch |
| `create_user(in)` / `update_user(id, patch)` / `remove_user(id)` | CRUD — `update_user` has PATCH semantics |
| `raw(method, path, body, query)` | any endpoint, body returned untouched |
| `envelope(method, path, …)` | any endpoint, unwraps `{"ok":true,"data":…}` |

## Errors

Non-2xx throws `xorevia::Error` carrying `status()`, `code()`, `message()`, `headers()` and `body()`:

```cpp
try {
    c.get_user(999999);
} catch (const xorevia::Error& e) {
    // e.status() == 404, e.code() == "not_found"
} catch (const xorevia::ConnectionError& e) {
    // transport failure, rejected scheme, timeout
}
```

`xorevia::ConnectionError` means the request never completed — deliberately distinct from an HTTP error.

## Two envelopes

Business endpoints answer `{"ok":true,"data":…}`; errors answer `{"error":"…","message":"…","status":400}`.
`envelope()` unwraps the first and throws `Error` on the second; `raw()` returns the body untouched (the
probe endpoints have no envelope). Full captured contract: [`../CONTRACT.md`](../CONTRACT.md).

## Transport policy

Same rules as the Node/Python/Go SDKs:

- only `http`/`https` schemes;
- **every request must land on the configured origin**, so a user-derived path cannot become a
  request to another host (including the `"@evil.com/x"` userinfo shape);
- request input (path/query, method, headers, `content_type` for direct `detail::exchange` callers)
  carrying CR/LF or other control characters is refused — it would upgrade request input into HTTP
  request splitting;
- `timeout_ms` is a total connect/send/receive deadline, not a per-recv idle timeout (DNS resolution
  remains bounded by the operating system resolver); response headers are capped at 64 KiB and the
  full response at 64 MiB.
- the transport opens **one connection per request** and reads until close (`Connection: close`).

## Deliberate limitations

| Item | Why |
|---|---|
| **No TLS** | A TLS client needs a crypto backend; linking OpenSSL would break the zero-dependency rule. `https://` URLs fail loudly with an explanatory error rather than silently sending plaintext. Front it with a local reverse proxy, or build against your own TLS layer. |
| No keep-alive pooling | A synchronous one-shot client; pooling is a performance feature, not a correctness one. |
| No chunked decoding | The client sends `Connection: close`, so the server's response is close-delimited. Streaming endpoints (SSE) are out of scope. |
| Offline JSON subset | Handles objects/arrays/strings/numbers/bools/null, `\uXXXX` incl. surrogate pairs, and keeps 64-bit integers exact via their original text. It is not a validating schema engine. |

## Testing

The test binary contains **no process-execution code**: start a server yourself and point the suite at
it. Without `XOREVIA_TEST_URL` only the offline (JSON + transport-policy) checks run.

```bash
# terminal 1, from the workspace root
./target/debug/xorevia --config config.toml

# terminal 2
cmake -S clients/cpp -B target/cpp-build -G "Visual Studio 17 2022" -A x64
cmake --build target/cpp-build --config Release
XOREVIA_TEST_URL=http://127.0.0.1:8080 ./target/cpp-build/Release/xorevia_cpp_tests
```

On Unix, use `-G "Unix Makefiles"` (or Ninja) and `./target/cpp-build/xorevia_cpp_tests`.

## Installing from a package manager

**vcpkg** — a ready-made port template lives in [`vcpkg/`](vcpkg/) (`vcpkg.json` + `portfile.cmake`).
Install via the custom-ports overlay, or submit the two files to `microsoft/vcpkg` upstream:

```bash
vcpkg install --overlay-ports=clients/cpp/vcpkg xorevia
```

**Manual** — download `xorevia-cpp-<tag>.zip` from GitHub Releases (it carries `include/` and
`LICENSE`), unzip, and add `include/` to your include path.

## License

MIT
