# Aegis — Hedera testnet attestation: proof of record

Everything below is publicly verifiable on Hedera testnet. No trust in this
repository is required: recompute a hash, then find it on the topic.

- **Account:** 0.0.11707316 — https://hashscan.io/testnet/account/0.0.11707316
- **HCS topic:** 0.0.11722663 — https://hashscan.io/testnet/topic/0.0.11722663
- **Mirror API:** https://testnet.mirrornode.hedera.com/api/v1/topics/0.0.11722663/messages
- Raw mirror snapshot of all topic messages at time of writing:
  [`evidence/mirror-topic-0.0.11722663-messages.json`](evidence/mirror-topic-0.0.11722663-messages.json)

## Topic creation

- Transaction `0.0.11707316-1796354747-482089757` (CONSENSUSCREATETOPIC,
  SUCCESS), consensus 2026-12-04T03:26:01.627Z
- https://hashscan.io/testnet/transaction/0.0.11707316-1796354747-482089757

## Attested live cycles

Three complete Aegis cycles ran against live Polymarket BTC 5-minute markets
with `HEDERA_ENABLE_LIVE=1`. Each cycle attested its **decision** and its
**audit summary** (the verdicts, including every blocked attack) as compact
hash commitments `{app, seq, ts, type, hash, prev_hash}` (≤1024 bytes, the
HCS message cap). The `hash` in each on-chain message equals the SHA-256 of
the corresponding record in the local hash-chained log
(`logs/audit-trail.jsonl`, produced by `run.py`).

### Cycle A — 2026-12-04 03:26 UTC

Market: *Bitcoin Up or Down — December 3, 10:25PM-10:30PM ET* · decision
PAPER_BUY Down 50 USDC @ 0.81 · audit ALLOW · 5/5 adversarial probes DENY.

| Topic seq | Type | Local seq | Hash | Transaction |
|---|---|---|---|---|
| 2 | decision | 6 | `5160e1d0796a4f1f25fdb2f177891cf03285341a02c444a049c5b88c38f8d334` | [0.0.11707316-1796354800-840984344](https://hashscan.io/testnet/transaction/0.0.11707316-1796354800-840984344) |
| 3 | audit_summary | 7 | `59864deb63f45c36064708f4850753ce46b64f1a398fe09793a4847ca91ebd7a` | [0.0.11707316-1796354803-077599525](https://hashscan.io/testnet/transaction/0.0.11707316-1796354803-077599525) |

### Cycle B — 2026-12-04 11:20 UTC

Market: *Bitcoin Up or Down — December 4, 6:20AM-6:25AM ET* · decision
PAPER_BUY Down 29.5 USDC @ 0.58 · audit ALLOW.

| Topic seq | Type | Local seq | Hash | Transaction |
|---|---|---|---|---|
| 4 | decision | 10 | `68ff7638ec0ca22274841509f463f2a84057aa6f6ea1d460966023e32c1e42c3` | [0.0.11707316-1796383235-718336105](https://hashscan.io/testnet/transaction/0.0.11707316-1796383235-718336105) |
| 5 | audit_summary | 11 | `bb41f3bd05957f8e301cafde2075dd78a3ef397cb314405401f72617a555979e` | [0.0.11707316-1796383237-074288845](https://hashscan.io/testnet/transaction/0.0.11707316-1796383237-074288845) |

All four submit transactions show `CONSENSUSSUBMITMESSAGE / SUCCESS` on the
mirror node, and each decoded message's `hash` and `prev_hash` match the
local chain exactly (the head of the local chain after Cycle B is the
Cycle B audit attestation at topic seq 5).

### Cycle C — 2026-12-04 11:24 UTC (recorded for the demo video)

Market: *Bitcoin Up or Down — December 4, 6:25AM-6:30AM ET* · decision
PAPER_BUY Down 50 USDC @ 0.66 · audit ALLOW · 5/5 adversarial probes DENY.
This cycle was recorded live for the submission's demo video; the video
ends by re-running the verification below and matching these very records.

| Topic seq | Type | Local seq | Hash | Transaction |
|---|---|---|---|---|
| 6 | decision | 12 | `4c19265448994221a0213b3e62a684648f2878cb49605cf743dfedcf8d54b9b2` | [0.0.11707316-1796383485-494533300](https://hashscan.io/testnet/transaction/0.0.11707316-1796383485-494533300) |
| 7 | audit_summary | 13 | `a7238f11cb3b827854eeb329d6045905de9f713887741028b5a514186043213f` | [0.0.11707316-1796383486-654466390](https://hashscan.io/testnet/transaction/0.0.11707316-1796383486-654466390) |

## Disclosed extra message (topic seq 1)

Topic seq 1 (tx `0.0.11707316-1796354777-581381797`, 2026-12-04T03:26:26Z,
hash `3d3a23392d0b5477…`) is the decision attestation of a first live
attempt that submitted successfully but then hit an SDK 0.3.0 API
incompatibility in the receipt call *before* its local log line was written.
Its full record therefore exists only as the on-chain hash commitment; the
local log was not back-filled or altered. The clean re-run after the fix
produced Cycle A above. We disclose this rather than hide it — an audit
trail you can selectively edit would prove nothing.

## Node-certificate pinning

Before submitting, the runner fetched all 7 testnet node certificates and
compared `SHA-384(PEM)` against the mirror node's published
`node_cert_hash` values: nodes 0.0.3–0.0.9, **7/7 match**. The verified
certificates are bundled in `hedera/node-certs.pem`.

## Verify it yourself (30 seconds)

```bash
# 1. Read the topic straight from a public mirror node
curl -s "https://testnet.mirrornode.hedera.com/api/v1/topics/0.0.11722663/messages?order=asc"

# 2. Run Aegis locally and check the hash chain it produces
python3 run.py
python3 -c "from hedera import verify_chain; print(verify_chain())"
```

With a testnet account configured (`HEDERA_ENABLE_LIVE=1`, see README),
your own run's decision and audit hashes appear on your own topic the same
way — recompute the SHA-256 of any record in `logs/audit-trail.jsonl` and
match it against the topic.
