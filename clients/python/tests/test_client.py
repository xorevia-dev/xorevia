"""Python SDK tests — run against a real Xorevia server.

Like the Node suite and the framework's own e2e tests, these never mock HTTP: they spawn
``xorevia`` (or use ``XOREVIA_TEST_URL``) and assert on the actual wire.

Environment:

* ``XOREVIA_TEST_BIN`` — path to the xorevia binary (default: the same repository's
  ``xorevia/target/debug/xorevia[.exe]`` from the Atlas distribution)
* ``XOREVIA_TEST_URL`` — use an already-running server instead of spawning one

If neither is available the suite skips rather than reporting a false pass.

Run::

    python -m unittest discover -s clients/python/tests -v
"""

from __future__ import annotations

import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from xorevia_client import (  # noqa: E402
    XoreviaClient,
    XoreviaConnectionError,
    XoreviaError,
    xorevia,
)

PORT = 18632
BASE = os.environ.get("XOREVIA_TEST_URL", f"http://127.0.0.1:{PORT}")
# 服务器二进制由同一主仓的 Atlas 发行版生成：
# clients/python/tests → 上溯 3 级到主仓根 → target/…
WORKSPACE_ROOT = Path(__file__).resolve().parents[3]


def _locate_binary() -> Path | None:
    if os.environ.get("XOREVIA_TEST_BIN"):
        return Path(os.environ["XOREVIA_TEST_BIN"])
    exe = "xorevia.exe" if os.name == "nt" else "xorevia"
    for profile in ("debug", "release"):
        candidate = WORKSPACE_ROOT / "target" / profile / exe
        if candidate.exists():
            return candidate
    return None


def _port_open(host: str, port: int) -> bool:
    with socket.socket() as s:
        s.settimeout(0.25)
        return s.connect_ex((host, port)) == 0


class LiveServerCase(unittest.TestCase):
    """Base class: starts a throwaway server once for the whole module."""

    proc: subprocess.Popen | None = None
    workdir: str | None = None
    skipped_reason: str | None = None
    client: XoreviaClient

    @classmethod
    def setUpClass(cls) -> None:
        cls.client = XoreviaClient(base_url=BASE, timeout=5)
        if os.environ.get("XOREVIA_TEST_URL"):
            if not _wait_ready(cls.client):
                raise unittest.SkipTest(f"XOREVIA_TEST_URL={BASE} is not answering")
            return

        binary = _locate_binary()
        if binary is None:
            raise unittest.SkipTest("no xorevia binary found; set XOREVIA_TEST_BIN or XOREVIA_TEST_URL")

        cls.workdir = tempfile.mkdtemp(prefix="xorevia-py-sdk-")
        cfg = Path(cls.workdir) / "config.toml"
        cfg.write_text(
            f'[server]\nlisten = ["127.0.0.1:{PORT}"]\nservice_name = "py-sdk-test"\n',
            encoding="utf-8",
        )
        cls.proc = subprocess.Popen(
            [str(binary)],
            cwd=cls.workdir,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        if not _wait_ready(cls.client):
            cls.tearDownClass()
            raise unittest.SkipTest("spawned server never became ready")

    @classmethod
    def tearDownClass(cls) -> None:
        if cls.proc is not None:
            cls.proc.terminate()
            try:
                cls.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                cls.proc.kill()
                cls.proc.wait(timeout=5)
            cls.proc = None
        if cls.workdir:
            shutil.rmtree(cls.workdir, ignore_errors=True)
            cls.workdir = None

    # -- helpers -----------------------------------------------------------

    @staticmethod
    def _unique_email() -> str:
        return f"py{int(time.time() * 1000)}@example.com"


def _wait_ready(client: XoreviaClient, attempts: int = 60) -> bool:
    for _ in range(attempts):
        try:
            if client.system.health().get("status") == "ok":
                return True
        except (XoreviaError, XoreviaConnectionError):
            pass
        time.sleep(0.25)
    return False


class TestProbes(LiveServerCase):
    def test_health(self) -> None:
        h = self.client.health() if hasattr(self.client, "health") else self.client.system.health()
        self.assertEqual(h["status"], "ok")
        self.assertEqual(h["probe"], "liveness")
        self.assertGreaterEqual(h["uptime_ms"], 0)

    def test_ready(self) -> None:
        self.assertEqual(self.client.system.ready()["probe"], "readiness")

    def test_info_is_honest(self) -> None:
        info = self.client.system.info()
        self.assertEqual(info["service"], "py-sdk-test")
        self.assertEqual(info["framework"]["name"], "xorevia")
        features = set(info["features"])
        extensions = {e["crate"]: e for e in info["extensions"]}
        self.assertIn("xorevia-h2", extensions)
        h2 = extensions["xorevia-h2"]
        self.assertEqual(h2["wired"], "http2" in features)
        if not h2["wired"]:
            self.assertTrue(h2["reason"])

    def test_metrics_json(self) -> None:
        m = self.client.system.metrics()
        for key in ("requests", "latency_ms", "uptime_ms"):
            self.assertIn(key, m)

    def test_metrics_prometheus_text(self) -> None:
        text = self.client.system.metrics(prometheus=True)
        self.assertIn("# TYPE", text)

    def test_routes(self) -> None:
        routes = self.client.system.routes()
        self.assertGreater(routes["count"], 0)
        self.assertTrue(any("/api/users" in r["pattern"] for r in routes["routes"]))


class TestUsersCrud(LiveServerCase):
    def test_full_round_trip(self) -> None:
        email = self._unique_email()
        created = self.client.users.create(name="Ada", email=email)
        self.assertGreater(created["id"], 0)
        self.assertEqual(created["name"], "Ada")
        self.assertEqual(created["email"], email)

        uid = created["id"]
        self.assertEqual(self.client.users.get(uid)["email"], email)

        updated = self.client.users.update(uid, role="admin")
        self.assertEqual(updated["role"], "admin")
        self.assertEqual(updated["name"], "Ada", "PATCH semantics: untouched fields survive")

        page = self.client.users.list(page=1, limit=100)
        self.assertIn(uid, [u["id"] for u in page["items"]])
        self.assertEqual(page["page"], 1)

        self.assertEqual(self.client.users.remove(uid), uid)

    def test_pagination_metadata(self) -> None:
        page = self.client.users.list(page=1, limit=2)
        for key in ("items", "page", "limit", "total", "pages"):
            self.assertIn(key, page)
        self.assertLessEqual(len(page["items"]), 2)

    def test_iter_all_follows_pagination(self) -> None:
        all_users = list(self.client.users.iter_all(limit=1))
        self.assertGreaterEqual(len(all_users), 3, "seed data has three users")
        ids = [u["id"] for u in all_users]
        self.assertEqual(len(ids), len(set(ids)), "iter_all must not repeat users")


class TestErrors(LiveServerCase):
    def test_not_found_carries_status_and_slug(self) -> None:
        with self.assertRaises(XoreviaError) as ctx:
            self.client.users.get(999999)
        self.assertEqual(ctx.exception.status, 404)
        self.assertEqual(ctx.exception.code, "not_found")
        self.assertTrue(ctx.exception.message, "the server message must survive")

    def test_validation_is_400(self) -> None:
        with self.assertRaises(XoreviaError) as ctx:
            self.client.users.create(name="", email="nope")
        self.assertEqual(ctx.exception.status, 400)

    def test_wrong_method_is_405_not_404(self) -> None:
        with self.assertRaises(XoreviaError) as ctx:
            self.client.raw("/api/users", method="PUT", body={})
        self.assertEqual(ctx.exception.status, 405)

    def test_duplicate_email_is_409(self) -> None:
        email = self._unique_email()
        self.client.users.create(name="First", email=email)
        with self.assertRaises(XoreviaError) as ctx:
            self.client.users.create(name="Second", email=email)
        self.assertEqual(ctx.exception.status, 409)


class TestTransport(unittest.TestCase):
    """Offline tests: no server required."""

    def test_unreachable_raises_connection_error(self) -> None:
        dead = xorevia("http://127.0.0.1:1", timeout=1.0)
        with self.assertRaises(XoreviaConnectionError):
            dead.system.health()

    def test_non_http_scheme_is_rejected_before_connecting(self) -> None:
        with self.assertRaises(XoreviaConnectionError) as ctx:
            xorevia("file:///etc/passwd")
        self.assertIn("only http/https", str(ctx.exception))

    def test_absolute_path_to_foreign_origin_is_refused(self) -> None:
        # ``base_url`` is operator config; a ``path`` may be built from user input. Letting a path
        # escape the configured origin would be a request-forgery vector.
        client = xorevia("http://127.0.0.1:18632")
        with self.assertRaises(XoreviaConnectionError) as ctx:
            client.raw("http://169.254.169.254/latest/meta-data/")
        self.assertIn("outside configured origin", str(ctx.exception))

    def test_relative_path_with_userinfo_cannot_escape_origin(self) -> None:
        # ``@evil.com/x`` appended to the base URL is parsed as userinfo + a foreign
        # host: urllib would connect to evil.com and send our configured Authorization
        # header with it. The relative branch must enforce the same origin check as the
        # absolute one (CONTRACT.md promises this for all four SDKs).
        client = XoreviaClient(
            "http://127.0.0.1:18632", headers={"Authorization": "Bearer SECRET"}
        )
        with self.assertRaises(XoreviaConnectionError) as ctx:
            client.raw("@evil.com/x")
        self.assertIn("outside configured origin", str(ctx.exception))

    def test_userinfo_is_refused_even_on_same_origin(self) -> None:
        # urllib would try to connect to ``user@host`` instead of ``host``; refuse
        # it explicitly rather than handing the caller an opaque DNS failure.
        client = xorevia("http://127.0.0.1:18632")
        with self.assertRaises(XoreviaConnectionError) as ctx:
            client.raw("http://user@127.0.0.1:18632/api/health")
        self.assertIn("userinfo", str(ctx.exception))

    def test_userinfo_password_is_redacted_from_errors(self) -> None:
        client = xorevia("http://127.0.0.1:18632")
        with self.assertRaises(XoreviaConnectionError) as ctx:
            client.raw("http://user:super-secret-token@127.0.0.1:18632/api/health")
        message = str(ctx.exception)
        self.assertIn("userinfo", message)
        self.assertNotIn("super-secret-token", message)
        self.assertIn("***@", message)

    def test_absolute_path_on_same_origin_is_allowed(self) -> None:
        # Same-origin absolute URLs stay usable (some callers build them by hand).
        # Assert on URL construction directly: the old "connection failed" trick
        # depended on port 18632 being free and false-failed when the live suite
        # had a server there.
        client = xorevia("http://127.0.0.1:18632")
        self.assertEqual(
            client._t._url("http://127.0.0.1:18632/api/health", None),
            "http://127.0.0.1:18632/api/health",
        )

    def test_control_characters_in_request_input_are_refused(self) -> None:
        # CONTRACT.md: control characters in path/method/headers are refused.
        # http.client happens to catch CR/LF, but NUL/SOH/DEL go out verbatim
        # unless the SDK rejects them itself.
        client = xorevia("http://127.0.0.1:18632")
        for bad in ["a\x00b", "a\x01b", "a\x7fb", "a\r\nb"]:
            with self.assertRaises(XoreviaConnectionError):
                client.raw("/api/search/" + bad)
            with self.assertRaises(XoreviaConnectionError):
                client.raw("/api/health", headers={"X-Test": bad})
            with self.assertRaises(XoreviaConnectionError):
                client.raw("/api/health", method="GE" + bad + "T")

    def test_timeout_is_enforced(self) -> None:
        slow = xorevia("http://127.0.0.1:1", timeout=0.2)
        with self.assertRaises(XoreviaConnectionError):
            slow.system.health()


if __name__ == "__main__":
    unittest.main(verbosity=2)
