<p align="center">
  <img src="https://resources.xorevia.net/ico/xorevia.png" alt="Xorevia" width="96" />
</p>

[English](README.md) | 简体中文

# xorevia-client (C++17)

**Xorevia** Web 框架的官方 C++ 客户端。

**零第三方依赖** —— 不用 libcurl、不用 Boost、不用 JSON 库。JSON 编解码与 HTTP/1.1 传输都在本包内实现，与框架自身"协议层自研"的立场一致。

纯头文件：把 `include/` 加进 include path 即可。

```cpp
#include <xorevia/client.hpp>

xorevia::Client c;                                  // http://127.0.0.1:8080
auto health = c.health();                        // xorevia::HealthStatus
auto page   = c.list_users({1, 20, ""});         // xorevia::Page<xorevia::User>
auto user   = c.create_user({"Ada", "ada@example.com", ""});
```

## CMake

```cmake
add_subdirectory(clients/cpp)            # 或：find_package(xorevia-client)
target_link_libraries(myapp PRIVATE xorevia-client::xorevia-client)
```

也可用预设：

```bash
cmake --preset msvc          # Visual Studio 2022 x64
cmake --build --preset msvc
```

`CMakePresets.json` 把产物放到 `target/cpp-build`，让构建物不污染源码树。

## API

| 方法 | 端点 |
|---|---|
| `health()` / `ready()` | `GET /api/health`、`GET /api/ready`（排空期间 `ready()` 抛 503） |
| `info()` | `GET /api/info` —— features、extensions（含 `wired:false` 的 crate）、路由 |
| `metrics()` / `metrics_text()` | `GET /api/_metrics`，JSON 或 Prometheus 文本格式 |
| `routes()` | `GET /api/routes` |
| `list_users(q)` / `get_user(id)` | 分页列表、单条获取 |
| `create_user(in)` / `update_user(id, patch)` / `remove_user(id)` | CRUD —— `update_user` 为 PATCH 语义 |
| `raw(method, path, body, query)` | 任意端点，响应体原样返回 |
| `envelope(method, path, …)` | 任意端点，解开 `{"ok":true,"data":…}` |

## 错误

非 2xx 抛出 `xorevia::Error`，携带 `status()`、`code()`、`message()`、`headers()` 与 `body()`：

```cpp
try {
    c.get_user(999999);
} catch (const xorevia::Error& e) {
    // e.status() == 404, e.code() == "not_found"
} catch (const xorevia::ConnectionError& e) {
    // 传输失败、scheme 被拒、超时
}
```

`xorevia::ConnectionError` 表示请求根本没完成 —— 刻意与 HTTP 错误区分。

## 两种信封

业务端点应答 `{"ok":true,"data":…}`；错误应答 `{"error":"…","message":"…","status":400}`。`envelope()` 解开前者、对后者抛 `Error`；`raw()` 原样返回响应体（探活端点没有信封）。完整抓取的契约见 [`../CONTRACT.md`](../CONTRACT.md)。

## 传输策略

与 Node/Python/Go SDK 规则一致：

- 只允许 `http`/`https` scheme；
- **每个请求都必须落在已配置的 origin 上**，这样用户派生出的路径不会变成发往其它主机的请求（包括 `"@evil.com/x"` 这种 userinfo 形态）；
- 请求输入（路径/query、方法、头部、直接调用 `detail::exchange` 时的 `content_type`）若含 CR/LF 或其它控制字符会被拒绝 —— 否则会把请求输入升级成 HTTP 请求拆分；
- `timeout_ms` 是连接/发送/接收的总截止时间，不是逐次 recv 的空闲超时（DNS 解析仍由操作系统解析器约束）；响应头上限 64 KiB，完整响应上限 64 MiB。
- 传输层**每请求开一条连接**并读到关闭（`Connection: close`）。

## 刻意的限制

| 项 | 原因 |
|---|---|
| **无 TLS** | TLS 客户端需要密码学后端；链接 OpenSSL 会破坏零依赖规则。`https://` URL 会明确报错并给出解释，而不是静默发明文。请在其前面放本地反向代理，或自行对接 TLS 层。 |
| 无 keep-alive 池 | 同步一次性客户端；连接池是性能特性，不是正确性特性。 |
| 无 chunked 解码 | 客户端发送 `Connection: close`，服务端响应以关闭为界。流式端点（SSE）不在范围内。 |
| 离线 JSON 子集 | 支持对象/数组/字符串/数字/布尔/null、`\uXXXX`（含代理对），并通过原始文本保持 64 位整数精度。它不是校验型 schema 引擎。 |

## 测试

测试二进制里**没有任何进程执行代码**：自行启动服务端并让套件指向它。不设 `XOREVIA_TEST_URL` 时只跑离线（JSON + 传输策略）检查。

```bash
# 终端 1，在工作区根
./target/debug/xorevia --config config.toml

# 终端 2
cmake -S clients/cpp -B target/cpp-build -G "Visual Studio 17 2022" -A x64
cmake --build target/cpp-build --config Release
XOREVIA_TEST_URL=http://127.0.0.1:8080 ./target/cpp-build/Release/xorevia_cpp_tests
```

在 Unix 上用 `-G "Unix Makefiles"`（或 Ninja）以及 `./target/cpp-build/xorevia_cpp_tests`。

## 从包管理器安装

**vcpkg** —— 现成的 port 模板在 [`vcpkg/`](vcpkg/)（`vcpkg.json` + `portfile.cmake`）。可通过自定义 ports overlay 安装，或把这两个文件提交到 `microsoft/vcpkg` 上游：

```bash
vcpkg install --overlay-ports=clients/cpp/vcpkg xorevia
```

**手动** —— 从 GitHub Releases 下载 `xorevia-cpp-<tag>.zip`（含 `include/` 与 `LICENSE`），解压，把 `include/` 加进 include path。

## 许可证

MIT
