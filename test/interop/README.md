<p align="center">
  <img src="https://resources.xorevia.net/ico/xorevia.png" alt="Xorevia" width="96" />
</p>

English | [简体中文](README_ZH.md)

# HTTP/3 interoperability regression (test-only)

Drive HTTP/3 against a real server with an external client, [aioquic](https://github.com/aiortc/aioquic), covering the paths most likely to pass "self-test against self" yet fail against the outside world:

| Case | Checkpoint |
| --- | --- |
| POST body | A 256 KB body goes through the server's streaming forward and is echoed back byte-for-byte |
| Concurrent streams | 8 bidirectional streams on one QUIC connection run at once, each echoed correctly |
| Response trailers | The HEADERS after the body carry `grpc-status` / `grpc-message` |
| Streaming response body | 2 MB / 16 KB fragments, byte-identical, fragment count > 1, 1-RTT receive keys changed |
| Key Update | After the client initiates a key change, the server can still decrypt new streams |
| Certificate hot reload | After rewriting the cert file, new connections show a changed fingerprint and complete the handshake (UDP listener is not rebuilt) |

The server (`src/main.rs`) uses `xorevia-rt`'s h3 adapter directly — the same path as production.
It listens on TCP (h1/h2) and UDP on the same port (h3) simultaneously.

## Prerequisites

- Rust toolchain (`cargo build` works from the repository root).
- Python **3.10+** (3.12 recommended).
- Ability to install `aioquic` / `cryptography` (the script installs them isolated in `src/test/interop/.venv`, leaving the global environment untouched).
- UDP loopback allowed on this machine (QUIC runs over UDP; the firewall must permit the chosen port).
- The port is free (default `8443`, change with `--port`). On dev machines `8443` is often taken by a local proxy
  (Clash/mihomo and friends); regressions usually use `--port 9443`.

When TCP works but UDP does not, it hangs at the handshake (seen as a response timeout). First check that no other process holds the port over UDP: `Get-NetUDPEndpoint -LocalPort 9443`.

## One-shot run (Windows)

```powershell
cd test\interop
.\run.ps1
```

The script: creates `.venv` → installs dependencies → `cargo build --release` → generates a self-signed cert (if missing)
→ starts the server → runs the six cases → stops the server.

Skip the rebuild:

```powershell
.\run.ps1 --skip-build
```

## Manual run

```powershell
cd test\interop
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
cargo build --release
.\.venv\Scripts\python.exe interop.py --port 8443
```

Common `interop.py` flags:

```
--port 8443        listen/connect port
--server <path>    interop-server executable (default target/release/interop-server[.exe])
--cert/--key       cert paths (default cert.pem/key.pem next to the script)
--skip-cert        reuse an existing cert without regenerating
```

A non-zero exit code means a case failed; failure details print to the terminal and server logs stream with the process.
On a case timeout it additionally prints the **stuck streams** (`status` / received `body` length / trailers) and the
last 20 lines of the server log — read that first before deciding whether it is a client, server or port problem.

Run 10+ times in a row to confirm stability (the concurrent and key-update cases are timing-sensitive):

```powershell
1..10 | ForEach-Object { .\.venv\Scripts\python.exe interop.py --port 9443 }
```

## Isolation from build artifacts

- `Cargo.toml` contains its own `[workspace]` and does not take part in the repository's main workspace build/test;
- build artifacts (`target/`), the virtualenv and certificates are all in this directory's `.gitignore`;
- aioquic is a test-only dependency and never enters a published crate.

## Bonus: curl cross-check

If the local curl supports HTTP/3 (`curl --version` shows `HTTP3`), you can add one independent comparison:

```powershell
curl.exe --http3-only -k -X POST --data-binary "@payload.bin" https://127.0.0.1:8443/echo
```

The curl 8.21 on the current dev machine was not built with HTTP/3, so the regression uses aioquic as the reference.
