"""Tamper-evident audit trail on Hedera Consensus Service (HCS).

Interface (stable regardless of backend):

    trail = AuditTrail()
    receipt = trail.append({"type": "decision", ...})
    # receipt = {"mode", "seq", "ts", "hash", "prev_hash", "ref"}

Two backends:

1. `local-jsonl` (default, zero-config): records are appended to
   logs/audit-trail.jsonl as a SHA-256 hash chain — every entry commits
   to the previous entry's hash, so edits to history are detectable,
   exactly the property HCS gives us on-chain. `verify_chain()` checks
   a log file end to end.

2. `hcs-testnet`: used only when ALL of these are present —
   env HEDERA_ACCOUNT_ID, HEDERA_OPERATOR_KEY, HEDERA_TOPIC_ID,
   HEDERA_ENABLE_LIVE=1, and the official Hiero Python SDK
   (`pip install hiero-sdk-python`). Each record is attested on the
   configured *testnet* topic via TopicMessageSubmitTransaction.
   HCS messages are capped at 1024 bytes, so what goes on-chain is a
   compact attestation — {seq, ts, type, hash, prev_hash} — i.e. the
   hash commitment to the full record, which stays in the local log.
   Anyone can recompute the record's hash and match it against the
   topic message on a mirror node: that is the audit proof.
   In the hackathon scaffold this path is intentionally dormant
   unless an operator configures a throwaway testnet account
   (see `python3 -m hedera.create_topic` for the one-time setup);
   no mainnet, no real funds.
"""

from __future__ import annotations

import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_LOG = PROJECT_ROOT / "logs" / "audit-trail.jsonl"
GENESIS = "GENESIS"


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _canonical(record: dict) -> str:
    return json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


class AuditTrail:
    def __init__(self, log_path: str | os.PathLike | None = None):
        self.log_path = Path(log_path or os.environ.get("AEGIS_AUDIT_LOG", DEFAULT_LOG))
        self.mode = self._detect_mode()
        self._seq, self._prev_hash = self._resume()

    # ------------------------------------------------------------ backend
    def _detect_mode(self) -> str:
        have_creds = all(os.environ.get(k) for k in
                         ("HEDERA_ACCOUNT_ID", "HEDERA_OPERATOR_KEY", "HEDERA_TOPIC_ID"))
        live = os.environ.get("HEDERA_ENABLE_LIVE") == "1"
        if have_creds and live:
            try:
                import hiero_sdk_python  # noqa: F401  (Hedera SDK for Python)
            except ImportError:
                try:
                    import hedera  # noqa: F401  (legacy SDK name)
                except ImportError:
                    return "local-jsonl"
            return "hcs-testnet"
        return "local-jsonl"

    def _resume(self) -> tuple[int, str]:
        """Continue the hash chain from an existing local log, if any."""
        if not self.log_path.exists():
            return 0, GENESIS
        seq, prev = 0, GENESIS
        with self.log_path.open("r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    entry = json.loads(line)
                except ValueError:
                    continue
                seq = int(entry.get("seq", seq)) + 1
                prev = entry.get("hash", prev)
        return seq, prev

    # ------------------------------------------------------------ writing
    def append(self, record: dict) -> dict:
        ts = _now()
        payload = _canonical(record)
        digest = hashlib.sha256(
            f"{self._prev_hash}|{ts}|{payload}".encode("utf-8")).hexdigest()
        entry = {
            "seq": self._seq,
            "ts": ts,
            "mode": self.mode,
            "prev_hash": self._prev_hash,
            "hash": digest,
            "record": record,
        }
        ref = None
        if self.mode == "hcs-testnet":
            ref = self._submit_hcs(entry)  # returns topic sequence number
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        with self.log_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
        self._seq += 1
        self._prev_hash = digest
        return {
            "mode": self.mode,
            "seq": entry["seq"],
            "ts": ts,
            "hash": digest,
            "prev_hash": entry["prev_hash"],
            "ref": (f"hcs-testnet topic {os.environ.get('HEDERA_TOPIC_ID')} seq {ref}"
                    if ref is not None else f"local log {self.log_path}"),
        }

    def _submit_hcs(self, entry: dict) -> int | None:
        """Attest one entry on the configured HCS *testnet* topic.

        Written against the official Hiero SDK for Python
        (hiero-sdk-python): Client.for_testnet(), set_operator with
        AccountId/PrivateKey objects, and a TopicMessageSubmitTransaction
        in method-chaining form. Only reachable when credentials, the
        live flag and the SDK are all present (see _detect_mode).

        The on-chain message is the compact attestation (hash
        commitment), kept well under the 1024-byte HCS message limit;
        the full record stays in the local log and is verified by
        recomputing its hash.
        """
        from hiero_sdk_python import (  # type: ignore
            AccountId,
            Client,
            PrivateKey,
            TopicId,
            TopicMessageSubmitTransaction,
        )

        attestation = _canonical({
            "app": "aegis",
            "seq": entry["seq"],
            "ts": entry["ts"],
            "type": (entry["record"] or {}).get("type"),
            "hash": entry["hash"],
            "prev_hash": entry["prev_hash"],
        })
        assert len(attestation.encode("utf-8")) <= 1024, "attestation too large for HCS"

        client = Client.for_testnet()
        client.set_operator(
            AccountId.from_string(os.environ["HEDERA_ACCOUNT_ID"]),
            PrivateKey.from_string(os.environ["HEDERA_OPERATOR_KEY"]),
        )
        response = (
            TopicMessageSubmitTransaction()
            .set_topic_id(TopicId.from_string(os.environ["HEDERA_TOPIC_ID"]))
            .set_message(attestation)
            .execute(client)
        )
        # hiero-sdk-python 0.3.0: execute() returns the TransactionReceipt
        # directly (older versions returned a response needing .get_receipt()).
        receipt = response
        seq = getattr(receipt, "topic_sequence_number", None)
        return int(seq) if seq is not None else None


def verify_chain(log_path: str | os.PathLike | None = None) -> dict:
    """Recompute a local audit log's hash chain; report the first break."""
    path = Path(log_path or DEFAULT_LOG)
    if not path.exists():
        return {"ok": False, "entries": 0, "error": "log file not found"}
    prev, count = GENESIS, 0
    with path.open("r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            entry = json.loads(line)
            expect = hashlib.sha256(
                f"{prev}|{entry['ts']}|{_canonical(entry['record'])}"
                .encode("utf-8")).hexdigest()
            if entry.get("prev_hash") != prev or entry.get("hash") != expect:
                return {"ok": False, "entries": count,
                        "error": f"chain broken at seq {entry.get('seq')}"}
            prev = entry["hash"]
            count += 1
    return {"ok": True, "entries": count, "head_hash": prev}
