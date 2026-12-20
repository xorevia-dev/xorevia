"""
Xorevia client for Python.

Zero runtime dependencies: everything is built on ``urllib.request`` from the standard library, so the
package works anywhere Python 3.10+ runs. The server contract is documented in ``clients/CONTRACT.md``.

Quick start::

    from xorevia_client import XoreviaClient

    xorevia = XoreviaClient()                      # defaults to http://127.0.0.1:8080
    xorevia.health()                            # -> {"status": "ok", ...}
    page = xorevia.users.list(page=1, limit=10)
    user = xorevia.users.create(name="Ada", email="ada@example.com")

Address policy
--------------

This is a **client** SDK: the base URL is operator-supplied configuration (read from your own config or
environment), not attacker-controlled request input. That is why loopback and private ranges are
permitted — the server binds ``127.0.0.1:8080`` by default and refusing loopback would break the primary
use case.

What this module *does* enforce, because it is cheap and closes the realistic abuse paths:

* **Scheme allowlist** — only ``http`` and ``https``; ``file:``/``ftp:``/``gopher:`` etc. are rejected
  before any socket is opened.
* **No redirect following** — a 3xx is surfaced as an error instead of being chased. That prevents an
  allowed host from redirecting a request into somewhere the caller did not intend.
* **Explicit timeouts** — every request carries a timeout, so a hung peer cannot hang the caller.

If you feed *untrusted* URLs into this client (for example a user-supplied webhook target), resolve and
validate the host yourself first; this SDK deliberately does not guess your network boundary.
"""

from __future__ import annotations

import json
import socket
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, Iterator, Mapping, Optional

__all__ = [
    "DEFAULT_BASE_URL",
    "XoreviaClient",
    "XoreviaError",
    "XoreviaConnectionError",
    "SystemResource",
    "UsersResource",
    "xorevia",
    "__version__",
]

__version__ = "0.0.1-alpha.3"

#: The default server address, matching ``xorevia_app_shared::LISTEN_ADDR``.
DEFAULT_BASE_URL = "http://127.0.0.1:8080"

#: Same 64 MiB read cap the C++ SDK applies: a hostile endpoint cannot stream
#: unlimited bytes into the caller within the request timeout window.
MAX_RESPONSE_BYTES = 64 * 1024 * 1024


def _read_capped(stream: Any) -> bytes:
    data = stream.read(MAX_RESPONSE_BYTES + 1)
    if len(data) > MAX_RESPONSE_BYTES:
        raise XoreviaConnectionError(f"response exceeds {MAX_RESPONSE_BYTES} bytes")
    return data

#: Only these schemes may reach the network (see the module docstring).
_ALLOWED_SCHEMES = ("http", "https")


class XoreviaError(Exception):
    """A non-2xx response from the server.

    Carries the HTTP ``status``, the server's ``code`` slug (``bad_request``, ``not_found``, ...),
    the ``message`` it sent, and the response ``headers`` so callers can read e.g. ``Retry-After``.
    """

    def __init__(
        self,
        status: int,
        code: str,
        message: str,
        headers: Optional[Mapping[str, str]] = None,
        body: Any = None,
    ) -> None:
        super().__init__(message or f"HTTP {status}")
        self.status = status
        self.code = code
        self.message = message
        self.headers = dict(headers or {})
        self.body = body

    def __repr__(self) -> str:  # pragma: no cover - cosmetic
        return f"XoreviaError(status={self.status}, code={self.code!r}, message={self.message!r})"


class XoreviaConnectionError(Exception):
    """The request never completed: transport failure, rejected scheme, or timeout."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Surface 3xx as an HTTPError instead of following it (see the module docstring)."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D401 - stdlib hook
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)


def _reject_control_chars(value: str, what: str) -> None:
    """Reject C0/DEL before anything reaches the request head (CONTRACT.md).

    CPython's http.client happens to reject CR/LF, but NUL/SOH/DEL are written
    verbatim into headers and the request line — a request-splitting primitive.
    """
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value):
        raise XoreviaConnectionError(f"control character in {what} (header injection)")


def _redact_url(url: str) -> str:
    """删除 userinfo，避免异常/日志泄露 URL 中的密码或 token。"""
    try:
        parts = urllib.parse.urlsplit(url)
        if parts.username is None and parts.password is None:
            return url
        host = parts.hostname or ""
        if ":" in host and not host.startswith("["):
            host = f"[{host}]"
        if parts.port is not None:
            host = f"{host}:{parts.port}"
        netloc = f"***@{host}"
        return urllib.parse.urlunsplit((parts.scheme, netloc, parts.path, parts.query, parts.fragment))
    except ValueError:
        return "<malformed URL>"


def _check_scheme(url: str) -> None:
    """Reject anything that is not http/https before a socket is opened."""
    try:
        scheme = urllib.parse.urlsplit(url).scheme.lower()
    except ValueError:
        raise XoreviaConnectionError("malformed URL: <redacted>") from None
    if scheme not in _ALLOWED_SCHEMES:
        raise XoreviaConnectionError(
            f"refusing to request {scheme or '<no scheme>'}:// URL; "
            f"only {'/'.join(_ALLOWED_SCHEMES)} are allowed"
        )


class _Transport:
    """Thin urllib wrapper with the shared header/timeout/scheme/error policy."""

    def __init__(self, base_url: str, timeout: float, headers: Optional[Mapping[str, str]] = None) -> None:
        self.base_url = base_url.rstrip("/")
        _check_scheme(self.base_url)
        self.timeout = timeout
        self.headers = dict(headers or {})

    def request(
        self,
        path: str,
        method: str = "GET",
        body: Any = None,
        query: Optional[Mapping[str, Any]] = None,
        headers: Optional[Mapping[str, str]] = None,
        timeout: Optional[float] = None,
    ) -> Any:
        url = self._url(path, query)
        _check_scheme(url)
        # All four SDKs promise to refuse control characters in request input;
        # do it ourselves instead of relying on whichever characters http.client
        # happens to reject in the running interpreter.
        _reject_control_chars(url, "path/query")
        _reject_control_chars(method, "method")
        merged = {"Accept": "application/json", **self.headers, **dict(headers or {})}
        for name, value in merged.items():
            _reject_control_chars(str(name), "header name")
            _reject_control_chars(str(value), f"header '{name}'")
        data: Optional[bytes] = None
        if body is not None:
            data = body.encode("utf-8") if isinstance(body, str) else json.dumps(body).encode("utf-8")
            merged.setdefault("Content-Type", "application/json")

        req = urllib.request.Request(url, data=data, headers=merged, method=method)
        try:
            with _OPENER.open(req, timeout=timeout or self.timeout) as resp:
                return self._decode(_read_capped(resp), text_ok=True)
        except urllib.error.HTTPError as err:
            parsed = self._decode(_read_capped(err), text_ok=False)
            code, message = "", ""
            if isinstance(parsed, dict):
                code = str(parsed.get("error") or "")
                message = str(parsed.get("message") or "")
            raise XoreviaError(err.code, code, message, dict(err.headers or {}), parsed) from None
        except (urllib.error.URLError, socket.timeout, TimeoutError) as err:
            reason = getattr(err, "reason", err)
            raise XoreviaConnectionError(f"request to {_redact_url(url)} failed: {reason}") from err

    @staticmethod
    def _origin(url: str) -> tuple[str, str, int]:
        """URL 的 origin：`(scheme, hostname, port)`，忽略 userinfo，默认端口归一化。

        ``http://user@host:8080/x`` 与 ``http://host:8080/x`` 是同一个 origin；
        但 ``http://127.0.0.1:8080@evil.com/x`` 的真实主机是 ``evil.com``（最后
        一个 ``@`` 之后的部分），必须与配置 origin 比对后才能放行。
        """
        try:
            parts = urllib.parse.urlsplit(url)
        except ValueError:
            # 畸形 bracketed host 等会让 urlsplit 自己抛 ValueError；失败关闭，
            # 不能让原始 ValueError 漏出 SDK 的异常契约。
            return ("", "", -1)
        scheme = (parts.scheme or "").lower()
        host = (parts.hostname or "").lower()
        try:
            port = parts.port
        except ValueError:
            # 非法端口不可能等于配置的合法端口；哨兵使比较必然失败（失败关闭）。
            return (scheme, host, -1)
        if port is None:
            port = 443 if scheme == "https" else 80
        return (scheme, host, port)

    def _url(self, path: str, query: Optional[Mapping[str, Any]]) -> str:
        if path.startswith(("http://", "https://")):
            url = path
        else:
            url = f"{self.base_url}{path}"
        # 两条分支统一校验结果 origin：``base_url`` 是运维配置，``path`` 可能由
        # 用户输入拼出。相对分支尤其危险——``@evil.com/x`` 会被 URL 解析器读成
        # userinfo + 外部主机，urllib 会连到 evil.com 并把本客户端的 Authorization
        # 等请求头一并送出去（SSRF + 凭据外泄）。与 Node/Go SDK 同一口径。
        if self._origin(url) != self._origin(self.base_url):
            raise XoreviaConnectionError(
                f"refusing URL outside configured origin: {_redact_url(url)}: "
                f"client is bound to {_redact_url(self.base_url)}"
            )
        # userinfo 不改变 origin，但 urllib 会把 user@ 当成连接主机的一部分，
        # 同 origin 的 `http://user@host/x` 过闸门后仍连不通。明确拒绝而不是
        # 放一个晦涩的 DNS 错误给调用方（Node/Go 也无论如何在 URL 里不带它）。
        try:
            parsed = urllib.parse.urlsplit(url)
        except ValueError:
            raise XoreviaConnectionError(f"malformed URL: {_redact_url(url)}") from None
        if parsed.username is not None or parsed.password is not None:
            raise XoreviaConnectionError(f"refusing URL with userinfo: {_redact_url(url)}")
        if query:
            pruned = {k: v for k, v in query.items() if v is not None}
            if pruned:
                sep = "&" if urllib.parse.urlparse(url).query else "?"
                url = f"{url}{sep}{urllib.parse.urlencode(pruned, doseq=True)}"
        return url

    @staticmethod
    def _decode(raw: bytes, text_ok: bool) -> Any:
        if not raw:
            return None if not text_ok else ""
        try:
            return json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return raw.decode("utf-8", errors="replace")


class SystemResource:
    """The built-in probing endpoints (no ``{ok,data}`` envelope — they return their payload directly)."""

    def __init__(self, client: "XoreviaClient") -> None:
        self._c = client

    def health(self, **kw: Any) -> Dict[str, Any]:
        """``GET /api/health`` — liveness."""
        return self._c.raw("/api/health", **kw)

    def ready(self, **kw: Any) -> Dict[str, Any]:
        """``GET /api/ready`` — readiness; **raises ``XoreviaError`` with status 503 while draining**."""
        return self._c.raw("/api/ready", **kw)

    def info(self, **kw: Any) -> Dict[str, Any]:
        """``GET /api/info`` — framework self-description."""
        return self._c.raw("/api/info", **kw)

    def metrics(self, prometheus: bool = False, **kw: Any) -> Any:
        """``GET /api/_metrics`` — JSON snapshot, or the Prometheus text form when ``prometheus=True``."""
        if prometheus:
            kw["query"] = {**kw.get("query", {}), "format": "prometheus"}
        return self._c.raw("/api/_metrics", **kw)

    def routes(self, **kw: Any) -> Dict[str, Any]:
        """``GET /api/routes`` — registered route table."""
        return self._c.raw("/api/routes", **kw)


class UsersResource:
    """The demo ``User`` resource — the template for your own business resources."""

    def __init__(self, client: "XoreviaClient") -> None:
        self._c = client

    def list(self, page: Optional[int] = None, limit: Optional[int] = None,
             keyword: Optional[str] = None, **kw: Any) -> Dict[str, Any]:
        """``GET /api/users`` — paginated list (``{items, page, limit, total, pages}``)."""
        query = {"page": page, "limit": limit, "keyword": keyword}
        return self._c.envelope("/api/users", query=query, **kw)

    def iter_all(self, limit: int = 100, keyword: Optional[str] = None) -> Iterator[Dict[str, Any]]:
        """Iterate every user, following pagination until ``pages`` is exhausted."""
        page = 1
        while True:
            chunk = self.list(page=page, limit=limit, keyword=keyword)
            for item in chunk.get("items", []):
                yield item
            if page >= int(chunk.get("pages", 1) or 1):
                return
            page += 1

    def get(self, user_id: int, **kw: Any) -> Dict[str, Any]:
        """``GET /api/user/{id}``."""
        return self._c.envelope(f"/api/user/{user_id}", **kw)

    def create(self, name: str, email: str, role: Optional[str] = None, **kw: Any) -> Dict[str, Any]:
        """``POST /api/user`` — raises ``XoreviaError`` (409) on duplicate email."""
        body: Dict[str, Any] = {"name": name, "email": email}
        if role is not None:
            body["role"] = role
        return self._c.envelope("/api/user", method="POST", body=body, **kw)

    def update(self, user_id: int, **fields: Any) -> Dict[str, Any]:
        """``PUT /api/user/{id}`` — PATCH semantics: only the fields you pass change."""
        return self._c.envelope(f"/api/user/{user_id}", method="PUT", body=dict(fields))

    def remove(self, user_id: int, **kw: Any) -> int:
        """``DELETE /api/user/{id}`` — returns the deleted id."""
        return self._c.envelope(f"/api/user/{user_id}", method="DELETE", **kw)


class XoreviaClient:
    """The Xorevia HTTP client.

    Two layers:

    * :meth:`raw` returns the body as-is — for the built-in probing endpoints, which have no envelope.
    * :meth:`envelope` unwraps the business envelope ``{"ok": true, "data": ...}`` and raises on error.
    """

    def __init__(
        self,
        base_url: str = DEFAULT_BASE_URL,
        timeout: float = 30.0,
        headers: Optional[Mapping[str, str]] = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self._t = _Transport(self.base_url, timeout, headers)
        self.system = SystemResource(self)
        self.users = UsersResource(self)

    # -- low level ---------------------------------------------------------

    def raw(self, path: str, method: str = "GET", body: Any = None,
            query: Optional[Mapping[str, Any]] = None,
            headers: Optional[Mapping[str, str]] = None,
            timeout: Optional[float] = None, **_ignored: Any) -> Any:
        """Perform a request and return the parsed body (no envelope unwrapping)."""
        return self._t.request(path, method=method, body=body, query=query,
                               headers=headers, timeout=timeout)

    def envelope(self, path: str, **kw: Any) -> Any:
        """Perform a request and unwrap ``{"ok": true, "data": ...}``."""
        body = self.raw(path, **kw)
        if isinstance(body, dict) and "ok" in body:
            if not body.get("ok"):
                raise XoreviaError(200, "business_error", str(body.get("error") or "request failed"),
                                body=body)
            return body.get("data")
        return body

    def close(self) -> None:
        """Present for symmetry with other SDKs; urllib opens no persistent pool."""

    def __enter__(self) -> "XoreviaClient":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()

    def __repr__(self) -> str:  # pragma: no cover - cosmetic
        return f"XoreviaClient(base_url={self.base_url!r}, timeout={self.timeout})"


def xorevia(base_url: str = DEFAULT_BASE_URL, **kw: Any) -> XoreviaClient:
    """Convenience factory: ``xorevia("http://127.0.0.1:8080")``."""
    return XoreviaClient(base_url=base_url, **kw)
