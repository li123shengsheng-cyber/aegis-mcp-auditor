#!/usr/bin/env python3
"""Compare Aegis's local hash-chained audit trail against the public
Hedera mirror node: every on-chain (hcs-testnet) record in the local log
must appear as a message on the HCS topic with an identical hash.

Usage: python3 tools/verify_latest.py [topic_id] [log_path]
Defaults: topic 0.0.11722663, log logs/audit-trail.jsonl
"""
import base64
import json
import sys
import urllib.request

TOPIC = sys.argv[1] if len(sys.argv) > 1 else "0.0.11722663"
LOG = sys.argv[2] if len(sys.argv) > 2 else "logs/audit-trail.jsonl"
MIRROR = "https://testnet.mirrornode.hedera.com/api/v1/topics/{}/messages?order=asc&limit=100"


def main() -> int:
    local = [json.loads(line) for line in open(LOG)]
    onchain = {}
    url = MIRROR.format(TOPIC)
    while url:
        with urllib.request.urlopen(url, timeout=20) as r:
            data = json.load(r)
        for m in data["messages"]:
            payload = json.loads(base64.b64decode(m["message"]))
            onchain[payload["hash"]] = m["sequence_number"]
        nxt = data.get("links", {}).get("next")
        url = ("https://testnet.mirrornode.hedera.com" + nxt) if nxt else None

    print(f"HCS topic {TOPIC}: {len(onchain)} attestation(s) on-chain")
    matched = 0
    local_hashes = set()
    for e in local:
        local_hashes.add(e["hash"])
        if e["mode"] != "hcs-testnet":
            continue
        seq = onchain.get(e["hash"])
        if seq is not None:
            matched += 1
            print(f"  local seq {e['seq']:>2}  {e['record']['type']:<14} "
                  f"{e['hash'][:16]}...  ->  topic seq {seq}  MATCH")
        else:
            print(f"  local seq {e['seq']:>2}  {e['record']['type']:<14} "
                  f"{e['hash'][:16]}...  ->  NOT ON TOPIC")
    for h, seq in sorted(onchain.items(), key=lambda kv: kv[1]):
        if h not in local_hashes:
            print(f"  topic seq {seq}: on-chain commitment with no local "
                  f"record ({h[:16]}...) — disclosed in docs/hedera-live-proof.md")
    hcs_total = sum(1 for e in local if e["mode"] == "hcs-testnet")
    print(f"Result: {matched}/{hcs_total} on-chain record(s) matched the local trail.")
    return 0 if matched == hcs_total else 1


if __name__ == "__main__":
    raise SystemExit(main())
