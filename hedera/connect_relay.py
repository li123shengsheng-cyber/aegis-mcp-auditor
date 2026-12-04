"""Standalone local CONNECT relay (operator tooling, not part of the demo).

Chains HTTP CONNECT requests from local clients (the Hiero SDK's gRPC
stack) to the sandbox egress proxy given by the HTTPS_PROXY env var,
and relays bytes both ways. Needed because this VM denies direct TCP
to Hedera node ports, while gRPC's built-in proxy handling resolves
the egress proxy hostname to a non-HTTP internal address and fails.

Run it in the background, then start the SDK process with the proxy
env vars pointing at http://127.0.0.1:18080 from process start:

    HTTPS_PROXY=... python3 -m hedera.connect_relay &
    https_proxy=http://127.0.0.1:18080 python3 -m hedera.proxy_runner run
"""

from __future__ import annotations

import base64
import os
import select
import socket
import sys
import threading
from urllib.parse import urlparse

RELAY_PORT = 18080


def _upstream() -> tuple[str, int, str | None]:
    u = urlparse(os.environ.get("HTTPS_PROXY") or os.environ.get("https_proxy") or "")
    auth = None
    if u.username:
        auth = base64.b64encode(f"{u.username}:{u.password or ''}".encode()).decode()
    return u.hostname or "", u.port or 3128, auth


def _open_tunnel(target_host: str, target_port: int) -> socket.socket:
    """Open a TCP tunnel to target via the sandbox egress proxy."""
    host, port, auth = _upstream()
    sock = socket.create_connection((host, port), timeout=15)
    lines = [f"CONNECT {target_host}:{target_port} HTTP/1.1",
             f"Host: {target_host}:{target_port}"]
    if auth:
        lines.append(f"Proxy-Authorization: Basic {auth}")
    sock.sendall(("\r\n".join(lines) + "\r\n\r\n").encode())
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            raise ConnectionError("proxy closed during CONNECT")
        buf += chunk
    status = buf.split(b"\r\n", 1)[0]
    if b" 200 " not in status:
        raise ConnectionError(f"CONNECT failed: {status!r}")
    return sock


def _pipe(a: socket.socket, b: socket.socket) -> None:
    sockets = [a, b]
    try:
        while True:
            readable, _, _ = select.select(sockets, [], [], 300)
            if not readable:
                return
            for src in readable:
                data = src.recv(65536)
                if not data:
                    return
                (b if src is a else a).sendall(data)
    except OSError:
        return
    finally:
        for s in sockets:
            try:
                s.close()
            except OSError:
                pass


def _relay_client(client: socket.socket) -> None:
    try:
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = client.recv(4096)
            if not chunk:
                client.close()
                return
            buf += chunk
        first = buf.split(b"\r\n", 1)[0].decode("latin-1")
        parts = first.split(" ")
        if len(parts) < 2 or parts[0].upper() != "CONNECT":
            client.close()
            return
        host, _, port = parts[1].rpartition(":")
        try:
            upstream = _open_tunnel(host, int(port))
        except Exception as exc:
            print(f"[connect_relay] CONNECT {host}:{port} FAILED: {exc!r}",
                  flush=True)
            raise
        print(f"[connect_relay] CONNECT {host}:{port} established", flush=True)
        client.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        _pipe(client, upstream)
    except Exception as exc:
        print(f"[connect_relay] client error: {exc!r}", flush=True)
        try:
            client.close()
        except OSError:
            pass


def main() -> int:
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("127.0.0.1", RELAY_PORT))
    server.listen(64)
    print(f"[connect_relay] listening on 127.0.0.1:{RELAY_PORT}", flush=True)
    while True:
        client, _ = server.accept()
        threading.Thread(target=_relay_client, args=(client,), daemon=True).start()
    return 0


if __name__ == "__main__":
    sys.exit(main())
