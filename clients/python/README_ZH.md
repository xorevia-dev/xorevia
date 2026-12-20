<p align="center">
  <img src="https://resources.xorevia.net/ico/xorevia.png" alt="Xorevia" width="96" />
</p>

[English](README.md) | 简体中文

# xorevia-client (Python)

Xorevia Web 框架的官方客户端。

**零运行时依赖** —— 纯标准库（`urllib.request`），Python 3.10+。

```bash
pip install xorevia-client
```

## 用法

```python
from xorevia_client import XoreviaClient

xorevia = XoreviaClient()                       # 默认 http://127.0.0.1:8080
# xorevia = XoreviaClient(base_url="https://api.example.com", timeout=5.0)

# 内置探活
health = xorevia.system.health()             # {"status": "ok", "uptime_ms": ..., ...}
info   = xorevia.system.info()               # 框架自描述
metrics = xorevia.system.metrics()           # JSON 快照
text    = xorevia.system.metrics(prometheus=True)   # Prometheus 文本格式

# 演示用的 User 资源（真实资源照此仿写）
page = xorevia.users.list(page=1, limit=20)
user = xorevia.users.create(name="Ada", email="ada@example.com")
xorevia.users.update(user["id"], role="admin")      # PATCH 语义
xorevia.users.remove(user["id"])

# 自动翻页遍历所有用户
for u in xorevia.users.iter_all(limit=50):
    print(u["name"])

# 任意其它端点
raw = xorevia.raw("/api/health")
```

客户端是上下文管理器（close 是空操作，仅为对称性提供）：

```python
with XoreviaClient() as xorevia:
    print(xorevia.system.health()["status"])
```

## 错误

非 2xx 响应抛出 `XoreviaError`，携带 `status`、`code`（服务端的错误 slug）、`message` 与 `headers`：

```python
from xorevia_client import XoreviaError, XoreviaConnectionError

try:
    xorevia.users.get(999999)
except XoreviaError as err:
    print(err.status, err.code, err.message)   # 404 not_found 用户 999999 不存在
except XoreviaConnectionError:
    print("server unreachable or timed out")
```

`XoreviaConnectionError` 表示请求根本没完成（传输失败、scheme 被拒、超时）——刻意与 HTTP 错误区分。

## 两种信封

业务端点应答 `{"ok": true, "data": ...}`；错误应答 `{"error": "...", "message": "...", "status": 400}`。`envelope()` 解开前者、对后者抛错；`raw()` 原样返回响应体（用于没有信封的探活端点）。完整抓取的契约见 [`../CONTRACT.md`](../CONTRACT.md)。

## 安全说明

base URL 由运维配置提供，因此允许回环与私有地址 —— Xorevia 默认绑定 `127.0.0.1:8080`。客户端仍强制 **scheme 白名单**（只允许 `http`/`https`）、**不跟随重定向**，并对每个请求施加**显式超时**。如果你把不可信 URL 喂给它（例如用户提交的 webhook），请先自行校验主机。

## 开发

```bash
python -m unittest discover -s tests -v      # 在 clients/python/ 下执行
```

套件会拉起 `xorevia` 并断言真实线上行为。可用 `XOREVIA_TEST_BIN` 覆盖，或用 `XOREVIA_TEST_URL` 指向已在运行的服务端。两者都没有时**跳过**，而不是假通过。

## 许可证

MIT
