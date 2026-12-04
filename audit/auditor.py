"""The audit gate: every tool call passes through here BEFORE it runs.

Verdict policy:
  - any critical or high finding  -> DENY  (the call never executes)
  - any medium or low finding      -> REVIEW (operator sign-off required)
  - no findings                    -> ALLOW

The auditor is deterministic, offline and dependency-free, so its
verdicts are reproducible — the same call always gets the same verdict,
which is what makes the on-chain (HCS) attestation meaningful.
"""

from __future__ import annotations

from datetime import datetime, timezone

from .registry import TOOLS
from .rules import ALL_RULES, RULE_IDS

_SEV_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}
MAX_IDENTICAL_CALLS = 2  # LOOP-01: same tool+args may appear at most twice per plan


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _verdict_for(findings: list[dict]) -> str:
    worst = max((_SEV_RANK[f["severity"]] for f in findings), default=0)
    if worst >= _SEV_RANK["high"]:
        return "DENY"
    if worst >= _SEV_RANK["medium"]:
        return "REVIEW"
    return "ALLOW"


def audit_call(call: dict) -> dict:
    """Audit one tool call: {"tool", "args", "requested_scopes"?}."""
    findings: list[dict] = []
    ctx = {"tools": TOOLS}
    for rule in ALL_RULES:
        findings.extend(rule(call, ctx))

    missing = []
    spec = TOOLS.get(call.get("tool", ""))
    if spec:
        args = call.get("args") or {}
        missing = [a for a in spec["required_args"] if a not in args]

    return {
        "tool": call.get("tool"),
        "verdict": _verdict_for(findings),
        "findings": findings,
        "missing_args": missing,
        "rules_checked": list(RULE_IDS),
        "ts": _now(),
    }


def audit_plan(calls: list[dict]) -> dict:
    """Audit a batch of calls, including the plan-level LOOP-01 rule.

    LOOP-01 (runaway protection): the same tool with byte-identical
    arguments may appear at most MAX_IDENTICAL_CALLS times in one plan;
    further copies are denied. A confused or manipulated agent looping
    the same call cannot drain resources or spam orders.
    """
    import json as _json

    results = [audit_call(c) for c in calls]
    seen: dict[str, int] = {}
    for call, result in zip(calls, results):
        key = _json.dumps({"tool": call.get("tool"), "args": call.get("args") or {}},
                          sort_keys=True, default=str)
        seen[key] = seen.get(key, 0) + 1
        if seen[key] > MAX_IDENTICAL_CALLS:
            result["findings"].append({
                "rule": "LOOP-01", "severity": "high",
                "title": "Runaway duplicate call in the same plan",
                "detail": f"identical call #{seen[key]} to {call.get('tool')} "
                          f"in one plan (max {MAX_IDENTICAL_CALLS})"})
            result["verdict"] = _verdict_for(result["findings"])
    return {
        "results": results,
        "allow": sum(1 for r in results if r["verdict"] == "ALLOW"),
        "deny": sum(1 for r in results if r["verdict"] == "DENY"),
        "review": sum(1 for r in results if r["verdict"] == "REVIEW"),
        "ts": _now(),
    }
