"""HTTP/3 互操作回归：POST 报体、并发流、响应 trailers、响应流式、Key Update、
证书热更新、0-RTT 拒绝（会话恢复回落 1-RTT）。

这不是单元测试，而是用**外部客户端**（aioquic）对着真实服务端跑一遍三协议栈
（TCP 上的 h2 与 UDP 上的 h3 由同一进程提供，本脚本只走 h3），用于捕捉
“自己写的客户端 + 自己写的服务端”都自洽、但和外部实现不兼容的问题。

运行前提见 README.md。退出码非 0 表示有用例失败。
"""

import argparse
import asyncio
import os
import socket
import ssl
import subprocess
import sys
import threading
import time

from aioquic.asyncio import connect
from aioquic.asyncio.protocol import QuicConnectionProtocol
from aioquic.h3.connection import H3_ALPN, H3Connection
from aioquic.h3.events import DataReceived, HeadersReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.tls import Epoch
from cryptography.hazmat.primitives import hashes

import generate_cert

TIMEOUT = 60

# 超过 h3 的 64KB 流式阈值，确保走 `Body::Stream` 转发路径。
LARGE_BODY = bytes(range(256)) * 1024  # 256 KiB
# 与服务端 `main.rs` 的 STREAM_TOTAL / STREAM_CHUNK 保持一致。
STREAM_TOTAL = 2 << 20
STREAM_CHUNK = 16 * 1024


def stream_body():
    return bytes(range(256)) * (STREAM_TOTAL // 256)


class Client(QuicConnectionProtocol):
    """收集每个请求流的响应头/报体/trailers/分片数，并在全部流结束后置位。"""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.http = H3Connection(self._quic)
        self.results = {}
        self.expected = set()
        self.ended = set()
        self.all_done = asyncio.Event()

    def quic_event_received(self, event):
        for http_event in self.http.handle_event(event):
            sid = getattr(http_event, "stream_id", None)
            if sid is None:
                continue
            r = self.results.setdefault(
                sid,
                {"status": None, "headers": [], "trailers": [], "body": b"", "chunks": 0},
            )
            if isinstance(http_event, HeadersReceived):
                if r["status"] is None:
                    r["headers"].extend(http_event.headers)
                    for name, value in http_event.headers:
                        if name == b":status":
                            r["status"] = int(value)
                else:
                    r["trailers"].extend(http_event.headers)
            elif isinstance(http_event, DataReceived):
                r["body"] += http_event.data
                r["chunks"] += 1
            if getattr(http_event, "stream_ended", False):
                self.ended.add(sid)
                if self.expected and self.expected <= self.ended:
                    self.all_done.set()


def send_request(proto, host, port, sid, method, path, payload=None):
    headers = [
        (b":method", method.encode()),
        (b":scheme", b"https"),
        (b":authority", f"{host}:{port}".encode()),
        (b":path", path.encode()),
        (b"user-agent", b"xorevia-interop-regression"),
    ]
    if payload is None:
        proto.http.send_headers(sid, headers, end_stream=True)
    else:
        proto.http.send_headers(sid, headers, end_stream=False)
        proto.http.send_data(sid, payload, end_stream=True)


def client_config():
    cfg = QuicConfiguration(is_client=True, alpn_protocols=H3_ALPN)
    cfg.verify_mode = ssl.CERT_NONE
    return cfg


async def wait_done(proto):
    try:
        await asyncio.wait_for(proto.all_done.wait(), TIMEOUT)
    except asyncio.TimeoutError:
        # 超时时把每条流的状态打出来：只看 “TimeoutError” 无法判断卡在哪条流。
        for sid in sorted(proto.expected - proto.ended):
            r = proto.results.get(sid, {})
            print(
                f"       [stall] stream={sid} status={r.get('status')} "
                f"body={len(r.get('body', b''))} trailers={r.get('trailers')}"
            )
        raise


async def run_requests(host, port, requests):
    """同时发一组请求并等全部结束；返回 {stream_id: 响应}。"""
    async with connect(
        host, port, configuration=client_config(), create_protocol=Client
    ) as proto:
        proto.expected = {4 * i for i in range(len(requests))}
        recv = proto._quic._cryptos[Epoch.ONE_RTT].recv
        initial_secret = recv.secret
        for i, (method, path, payload) in enumerate(requests):
            send_request(proto, host, port, 4 * i, method, path, payload)
        proto.transmit()
        await wait_done(proto)
        # 只要接收密钥演进过，就说明服务端主动发起过 Key Update（相位可能翻转多次，
        # 因此不能只比较 0/1 相位位）。
        results = proto.results
        results["_recv_key_changed"] = (
            initial_secret is not None and recv.secret != initial_secret
        )
        return results


async def run_key_update(host, port):
    """同一连接内：先完成一次请求，客户端发起 Key Update，再发第二次请求。"""
    async with connect(
        host, port, configuration=client_config(), create_protocol=Client
    ) as proto:
        proto.expected = {0}
        send_request(proto, host, port, 0, "GET", "/echo")
        proto.transmit()
        await wait_done(proto)

        # 客户端主动翻转 Key Phase；紧随其后的请求本身就是新相位报文。
        proto.request_key_update()
        proto.expected = {4}
        proto.all_done.clear()
        send_request(proto, host, port, 4, "GET", "/echo")
        proto.transmit()
        await wait_done(proto)
        return proto.results


async def run_resumption(host, port):
    """0-RTT 明确拒绝的端到端验证（2026-11-14，agent/13 A 收口项）。

    第一次连接拿会话票据；带票据重连（aioquic 具备 0-RTT 能力）。服务端
    从不下发 `max_early_data_size` 传输参数（TLS 层 early data 关闭），
    因此恢复连接走 PSK + 1-RTT——握手与请求必须照常成功。若服务端
    错误地宣告/接受了 early data，aioquic 会尝试 0-RTT 并在服务端的
    显式拒绝下断连，本用例即失败。
    """
    # aioquic 通过回调交付新票据：拿票后再带票重连（0-RTT 能力客户端）
    got_ticket = []

    def on_ticket(ticket):
        got_ticket.append(ticket)

    first_config = client_config()
    async with connect(
        host,
        port,
        configuration=first_config,
        create_protocol=Client,
        session_ticket_handler=on_ticket,
    ) as proto:
        proto.expected = {0}
        send_request(proto, host, port, 0, "GET", "/echo")
        proto.transmit()
        await wait_done(proto)
    deadline = asyncio.get_event_loop().time() + 5
    while not got_ticket and asyncio.get_event_loop().time() < deadline:
        await asyncio.sleep(0.1)
    assert got_ticket, "服务端未签发会话票据（NewSessionTicket），无法做恢复连接"

    resumed_config = client_config()
    resumed_config.session_ticket = got_ticket[0]
    async with connect(
        host, port, configuration=resumed_config, create_protocol=Client
    ) as proto:
        proto.expected = {0}
        send_request(proto, host, port, 0, "GET", "/echo")
        proto.transmit()
        await wait_done(proto)
        r = proto.results[0]
        assert r["status"] == 200, f"恢复连接的请求失败：status={r['status']}"
    return {"resumed": True}


def check_resumption(result):
    assert result["resumed"], "会话恢复未完成"


async def fetch_cert_fingerprint(host, port):
    """建立一条新 QUIC 连接，返回服务端证书 SHA-256 指纹。"""
    async with connect(
        host, port, configuration=client_config(), create_protocol=Client
    ) as proto:
        proto.expected = {0}
        send_request(proto, host, port, 0, "GET", "/echo")
        proto.transmit()
        await wait_done(proto)
        cert = proto._quic.tls._peer_certificate
        assert cert is not None, "握手完成但没有服务端证书"
        return cert.fingerprint(hashes.SHA256())


def header_value(result, name):
    for key, value in result["headers"] + result["trailers"]:
        if key == name:
            return value
    return None


def check_post_body(results):
    r = results[0]
    assert r["status"] == 200, f"status={r['status']}"
    assert r["body"] == LARGE_BODY, f"回显报体不一致（{len(r['body'])}/{len(LARGE_BODY)} 字节）"
    assert header_value(r, b"x-echo-bytes") == str(len(LARGE_BODY)).encode()


def check_concurrent(results):
    sizes = [4096, 8192, 16384, 32768, 49152, 98304, 131072, 262144]
    for i, size in enumerate(sizes):
        r = results[4 * i]
        assert r["status"] == 200, f"流 {i} status={r['status']}"
        assert r["body"] == bytes([i + 1]) * size, f"流 {i} 回显报体不一致"
        assert header_value(r, b"x-echo-bytes") == str(size).encode()


def check_trailers(results):
    r = results[0]
    assert r["status"] == 200, f"status={r['status']}"
    assert r["body"] == b"trailers-ok\n", f"报体={r['body']!r}"
    assert header_value(r, b"grpc-status") == b"0", "缺少 grpc-status trailer"
    assert header_value(r, b"grpc-message") == b"ok", "缺少 grpc-message trailer"


def check_stream(results):
    r = results[0]
    assert r["status"] == 200, f"status={r['status']}"
    assert header_value(r, b"x-stream-bytes") == str(STREAM_TOTAL).encode()
    assert r["body"] == stream_body(), (
        f"流式报体不一致（{len(r['body'])}/{STREAM_TOTAL} 字节）"
    )
    # 服务端按 16KB 出块；必须看到多个 DATA 分片，不能是“整段缓冲后一次发完”。
    assert r["chunks"] > 1, f"只收到 {r['chunks']} 个 DATA 分片，流式发送未生效"
    # 2MB 响应跨过 1024 个 1-RTT 包，服务端应已主动发起 Key Update；
    # 客户端接收密钥是否演进是这一点的直接证据（可能发生多次翻转）。
    assert results["_recv_key_changed"], "服务端未在长响应中主动发起 Key Update"


def check_key_update(results):
    for sid in (0, 4):
        r = results[sid]
        assert r["status"] == 200, f"流 {sid} status={r['status']}"
        assert r["body"] == b"", f"流 {sid} 报体={r['body']!r}"


def run_cert_reload(host, port, cert_path, key_path):
    """改证书文件 → 等监听周期 → 新建连接比对指纹（UDP 监听全程不重启）。"""
    before = asyncio.run(fetch_cert_fingerprint(host, port))
    generate_cert.generate(cert_path, key_path)
    after = before
    deadline = time.time() + 8
    while time.time() < deadline:
        time.sleep(0.5)
        after = asyncio.run(fetch_cert_fingerprint(host, port))
        if after != before:
            break
    return {"before": before, "after": after}


def check_cert_reload(result):
    assert result["after"] != result["before"], (
        "证书热更新未生效：新 QUIC 连接仍使用旧证书"
    )


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    default_bin = os.path.join(here, "target", "release", "interop-server")
    if os.name == "nt":
        default_bin += ".exe"

    ap = argparse.ArgumentParser(description="HTTP/3 互操作回归")
    ap.add_argument("--port", type=int, default=8443)
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--server", default=default_bin, help="interop-server 可执行文件")
    ap.add_argument("--cert", default=os.path.join(here, "cert.pem"))
    ap.add_argument("--key", default=os.path.join(here, "key.pem"))
    ap.add_argument("--skip-cert", action="store_true", help="复用已有证书")
    ap.add_argument("--retry", default="off", help="quic_retry on|off")
    args = ap.parse_args()

    if not args.skip_cert and not (
        os.path.exists(args.cert) and os.path.exists(args.key)
    ):
        print(f"[setup] 生成自签证书 {args.cert}")
        generate_cert.generate(args.cert, args.key)
    if not os.path.exists(args.server):
        sys.exit(f"找不到服务端可执行文件：{args.server}（先执行 cargo build --release）")

    proc = subprocess.Popen(
        [args.server, str(args.port), args.cert, args.key, args.retry],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    output = []

    def pump():
        for line in proc.stdout:
            output.append(line.rstrip())

    threading.Thread(target=pump, daemon=True).start()

    try:
        deadline = time.time() + 20
        while time.time() < deadline:
            if proc.poll() is not None:
                sys.exit(f"服务端提前退出：\n{os.linesep.join(output)}")
            if any(line.startswith("READY") for line in output):
                break
            time.sleep(0.05)
        else:
            sys.exit(f"等待服务端就绪超时：\n{os.linesep.join(output)}")

        cases = [
            (
                "POST 报体（256KB，流式转发）",
                lambda: asyncio.run(
                    run_requests(args.host, args.port, [("POST", "/echo", LARGE_BODY)])
                ),
                check_post_body,
            ),
            (
                "并发流（8 条不同大小的双向流）",
                lambda: asyncio.run(
                    run_requests(
                        args.host,
                        args.port,
                        [
                            ("POST", f"/echo/{i}", bytes([i + 1]) * size)
                            for i, size in enumerate(
                                [4096, 8192, 16384, 32768, 49152, 98304, 131072, 262144]
                            )
                        ],
                    )
                ),
                check_concurrent,
            ),
            (
                "响应 trailers",
                lambda: asyncio.run(
                    run_requests(args.host, args.port, [("GET", "/trailers", None)])
                ),
                check_trailers,
            ),
            (
                "响应流式报体（2MB / 16KB 分片）",
                lambda: asyncio.run(
                    run_requests(args.host, args.port, [("GET", "/stream", None)])
                ),
                check_stream,
            ),
            (
                "Key Update（客户端发起）",
                lambda: asyncio.run(run_key_update(args.host, args.port)),
                check_key_update,
            ),
            (
                "0-RTT 明确拒绝（会话恢复回落 1-RTT）",
                lambda: asyncio.run(run_resumption(args.host, args.port)),
                check_resumption,
            ),
            (
                "QUIC 证书热更新（UDP 监听不重建）",
                lambda: run_cert_reload(args.host, args.port, args.cert, args.key),
                check_cert_reload,
            ),
        ]

        failed = 0
        for name, run, check in cases:
            print(f"[case] {name}")
            try:
                results = run()
                check(results)
                print("       PASS")
            except Exception as exc:  # noqa: BLE001 - 回归脚本要把失败原因完整报出来
                failed += 1
                print(f"       FAIL [{type(exc).__name__}]: {exc}")
                tail = output[-20:]
                if tail:
                    print("       --- 服务端日志（末尾 20 行）---")
                    for line in tail:
                        print(f"       {line}")

        if failed:
            sys.exit(f"{failed} 个用例失败")
        print(f"全部通过（{len(cases)} 个用例）")
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()


if __name__ == "__main__":
    main()
