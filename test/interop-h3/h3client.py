"""Minimal aioquic HTTP/3 client for interop probing (test-only)."""

import asyncio
import logging
import ssl
import sys

logging.basicConfig(level=logging.DEBUG)

from aioquic.asyncio import connect
from aioquic.asyncio.protocol import QuicConnectionProtocol
from aioquic.h3.connection import H3Connection, H3_ALPN
from aioquic.h3.events import DataReceived, HeadersReceived
from aioquic.quic.configuration import QuicConfiguration


class H3Client(QuicConnectionProtocol):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.http = H3Connection(self._quic)
        self.events = []
        self.done = asyncio.Event()

    def quic_event_received(self, event):
        for http_event in self.http.handle_event(event):
            self.http_event_received(http_event)

    def http_event_received(self, event):
        self.events.append(event)
        if getattr(event, "stream_ended", False) and event.stream_id == 0:
            self.done.set()


async def main():
    host = sys.argv[1]
    port = int(sys.argv[2])
    path = sys.argv[3] if len(sys.argv) > 3 else "/"

    cfg = QuicConfiguration(is_client=True, alpn_protocols=H3_ALPN)
    cfg.verify_mode = ssl.CERT_NONE

    async with connect(host, port, configuration=cfg, create_protocol=H3Client) as proto:
        proto.http.send_headers(
            stream_id=0,
            headers=[
                (b":method", b"GET"),
                (b":scheme", b"https"),
                (b":authority", f"{host}:{port}".encode()),
                (b":path", path.encode()),
                (b"user-agent", b"aioquic-interop"),
            ],
        )
        proto.http.send_data(stream_id=0, data=b"", end_stream=True)
        proto.transmit()
        await asyncio.wait_for(proto.done.wait(), timeout=10)

    status = None
    headers = []
    body = b""
    trailers = []
    for e in proto.events:
        if isinstance(e, HeadersReceived):
            target = headers if e.stream_id == 0 and status is None else trailers
            target.extend(e.headers)
            for k, v in e.headers:
                if k == b":status":
                    status = int(v)
        elif isinstance(e, DataReceived):
            body += e.data

    print(f"HTTP/3 status: {status}")
    print(f"headers: {[(k.decode(), v.decode(errors='replace')) for k, v in headers]}")
    if trailers:
        print(f"trailers: {[(k.decode(), v.decode(errors='replace')) for k, v in trailers]}")
    print(f"body-len: {len(body)}")
    print(body.decode(errors="replace"))
    assert status == 200, f"期望 200，实际 {status}"


asyncio.run(main())
