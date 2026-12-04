"""Operator runner for egress-proxied environments (not part of the demo).

This VM may only reach the internet through an HTTP(S) egress proxy:
raw TCP to Hedera testnet nodes (port 50212) is denied by policy, and
the Hiero SDK's first step — fetching each node's TLS certificate over
a raw socket to pin its hash — therefore fails before gRPC even starts.
The sandbox's gRPC proxy handling is also unreliable (it resolves the
egress proxy hostname to a non-HTTP internal address), so this runner
avoids gRPC proxying entirely:

  1. Fetches every testnet node's TLS certificate through the egress
     proxy (HTTP CONNECT + TLS, verification off for the fetch itself),
     then cross-checks each certificate's SHA-384 (PEM) against the
     `node_cert_hash` published in the mirror node's address book —
     exactly the pinning the SDK would have done. Any mismatch aborts.
  2. Starts a local byte-level forwarder on 127.0.0.1:50212 — the one
     loopback address gRPC's no_proxy handling reliably bypasses, and
     the port that makes the SDK treat an address as TLS — piped
     through a fresh CONNECT tunnel to one real testnet node, so TLS
     stays end-to-end between the SDK and that node. (A one-node
     network is enough for the demo's transactions; if the node is
     unhealthy, point AEGIS_NODE_ACCOUNT at another one.)
  3. Replaces `Client.for_testnet()` in-process with a
     `Client.for_network()` pointing at the loopback forwarders, with
     the verified node-cert bundle as gRPC trust roots (Hedera node
     certs are self-signed; the SDK normally pins the fetched cert
     itself as the root — same net effect) and the SDK's separate hash
     check disabled (it compares against the cert it could not fetch).

Project code is untouched; run this instead of run.py / create_topic:

    python3 -m hedera.proxy_runner create-topic   # one-time topic setup
    python3 -m hedera.proxy_runner run [args...]  # a normal run.py cycle
"""

from __future__ import annotations

import hashlib
import os
import runpy
import socket
import ssl
import sys
import threading
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
CERT_BUNDLE = PROJECT_ROOT / "hedera" / "node-certs.pem"
MIRROR_NODES = "https://testnet.mirrornode.hedera.com/api/v1/network/nodes?limit=100"
NODE_TLS_PORT = 50212


def _node_list() -> list[tuple[str, str, int]]:
    """(account_id, host, port) for every node in the SDK's testnet set."""
    from hiero_sdk_python import Client

    client = Client.for_testnet()
    nodes = []
    for node in client.network.nodes:
        host, _, port = str(node._address).rpartition(":")
        nodes.append((str(node._account_id), host, int(port)))
    return nodes


def _fetch_node_certs(nodes: list[tuple[str, str, int]]) -> bytes:
    """Fetch + pin-check every testnet node cert; return the PEM bundle."""
    import requests

    from hedera.connect_relay import _open_tunnel

    expected: dict[str, str] = {}
    resp = requests.get(MIRROR_NODES, timeout=30)
    resp.raise_for_status()
    for node in resp.json().get("nodes", []):
        cert_hash = (node.get("node_cert_hash") or "").lower()
        if cert_hash.startswith("0x"):
            cert_hash = cert_hash[2:]
        expected[str(node["node_account_id"])] = cert_hash

    bundle_parts: list[str] = []
    for account, host, port in nodes:
        raw = _open_tunnel(host, port)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with ctx.wrap_socket(raw, server_hostname=host) as tls:
            der = tls.getpeercert(binary_form=True)
        pem = ssl.DER_cert_to_PEM_cert(der)
        digest = hashlib.sha384(pem.encode()).hexdigest()
        want = expected.get(account, "")
        verdict = "MATCH" if want and digest == want else "MISMATCH"
        print(f"  node {account} {host}:{port}: cert sha384 {digest[:16]}... "
              f"vs mirror node_cert_hash: {verdict}")
        if verdict != "MATCH":
            raise SystemExit(f"node {account} certificate does not match the "
                             "mirror address book; refusing to continue")
        bundle_parts.append(pem)
    bundle = "".join(bundle_parts).encode()
    CERT_BUNDLE.write_bytes(bundle)
    return bundle


def _start_forwarder(node: tuple[str, str, int]) -> dict[str, str]:
    """Loopback forwarder to one node; returns {local_addr: account_id}."""
    from hedera.connect_relay import _open_tunnel, _pipe

    account, host, port = node
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("127.0.0.1", NODE_TLS_PORT))
    server.listen(64)

    def serve() -> None:
        while True:
            try:
                conn, _ = server.accept()
            except OSError:
                return

            def handle(conn=conn) -> None:
                try:
                    upstream = _open_tunnel(host, port)
                except OSError:
                    conn.close()
                    return
                _pipe(conn, upstream)

            threading.Thread(target=handle, daemon=True).start()

    threading.Thread(target=serve, daemon=True).start()
    return {f"127.0.0.1:{NODE_TLS_PORT}": account}


def _patch_client(bundle: bytes, mapping: dict[str, str]) -> None:
    import hiero_sdk_python
    from hiero_sdk_python import AccountId

    network_map = {addr: AccountId.from_string(account)
                   for addr, account in mapping.items()}

    def patched(cls, *args, **kwargs):
        client = hiero_sdk_python.Client.for_network(network_map, "testnet")
        client.set_tls_root_certificates(bundle)
        client.set_verify_certificates(False)
        return client

    hiero_sdk_python.Client.for_testnet = classmethod(patched)


def main() -> int:
    if len(sys.argv) < 2 or sys.argv[1] not in ("create-topic", "run"):
        print(__doc__)
        return 2
    nodes = _node_list()
    print(f"[proxy_runner] {len(nodes)} testnet nodes; fetching and "
          "pin-checking node certificates via egress proxy...")
    bundle = _fetch_node_certs(nodes)
    wanted = os.environ.get("AEGIS_NODE_ACCOUNT")
    node = next((n for n in nodes if n[0] == wanted), nodes[-1])
    mapping = _start_forwarder(node)
    _patch_client(bundle, mapping)
    print(f"[proxy_runner] certs verified; forwarder 127.0.0.1:"
          f"{NODE_TLS_PORT} -> node {node[0]} ({node[1]}:{node[2]}); running.")
    if sys.argv[1] == "create-topic":
        from hedera.create_topic import main as create_main

        return create_main()
    sys.argv = ["run.py", *sys.argv[2:]]
    runpy.run_module("run", run_name="__main__")
    return 0


if __name__ == "__main__":
    sys.exit(main())
