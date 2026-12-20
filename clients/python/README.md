<p align="center">
  <img src="https://resources.xorevia.net/ico/xorevia.png" alt="Xorevia" width="96" />
</p>

English | [简体中文](README_ZH.md)

# xorevia-client (Python)

Official client for the Xorevia web framework.

**Zero runtime dependencies** — pure standard library (`urllib.request`), Python 3.10+.

```bash
pip install xorevia-client
```

## Usage

```python
from xorevia_client import XoreviaClient

xorevia = XoreviaClient()                       # defaults to http://127.0.0.1:8080
# xorevia = XoreviaClient(base_url="https://api.example.com", timeout=5.0)

# built-in probes
health = xorevia.system.health()             # {"status": "ok", "uptime_ms": ..., ...}
info   = xorevia.system.info()               # framework self-description
metrics = xorevia.system.metrics()           # JSON snapshot
text    = xorevia.system.metrics(prometheus=True)   # Prometheus exposition

# the demo User resource (your template for real ones)
page = xorevia.users.list(page=1, limit=20)
user = xorevia.users.create(name="Ada", email="ada@example.com")
xorevia.users.update(user["id"], role="admin")      # PATCH semantics
xorevia.users.remove(user["id"])

# iterate every user, following pagination
for u in xorevia.users.iter_all(limit=50):
    print(u["name"])

# any other endpoint
raw = xorevia.raw("/api/health")
```

The client is a context manager (a no-op close, present for symmetry):

```python
with XoreviaClient() as xorevia:
    print(xorevia.system.health()["status"])
```

## Errors

Non-2xx responses raise `XoreviaError`, carrying `status`, `code` (the server's error slug), `message`,
and `headers`:

```python
from xorevia_client import XoreviaError, XoreviaConnectionError

try:
    xorevia.users.get(999999)
except XoreviaError as err:
    print(err.status, err.code, err.message)   # 404 not_found 用户 999999 不存在
except XoreviaConnectionError:
    print("server unreachable or timed out")
```

`XoreviaConnectionError` means the request never completed (transport failure, rejected scheme, timeout) —
deliberately distinct from an HTTP error.

## Two envelopes

Business endpoints answer `{"ok": true, "data": ...}`; errors answer
`{"error": "...", "message": "...", "status": 400}`. `envelope()` unwraps the first and raises on the
second; `raw()` returns the body untouched (used by the probing endpoints, which have no envelope).
The full captured contract is in [`../CONTRACT.md`](../CONTRACT.md).

## Security note

The base URL is operator-supplied configuration, so loopback and private addresses are allowed — Xorevia
binds `127.0.0.1:8080` by default. The client still enforces a **scheme allowlist** (`http`/`https` only),
**does not follow redirects**, and applies an **explicit timeout** to every request. If you feed
untrusted URLs into it (e.g. a user-supplied webhook), validate the host yourself first.

## Development

```bash
python -m unittest discover -s tests -v      # from clients/python/
```

The suite spawns `xorevia` and asserts on the real wire. Override with `XOREVIA_TEST_BIN`, or point
at a running server with `XOREVIA_TEST_URL`. With neither available it **skips** rather than passing falsely.

## License

MIT
