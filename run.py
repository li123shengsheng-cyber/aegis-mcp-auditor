#!/usr/bin/env python3
"""Aegis — the audited prediction-market agent. One full demo cycle:

  1. DISCOVER  audit-gated lookup of the live BTC (or ETH) 5m market
  2. READ      audit-gated order-book reads for both outcome tokens
  3. DECIDE    deterministic strategy produces one explained decision
  4. ACT       the paper-order tool call is audited; only ALLOW runs
  5. PROBE     a simulated poisoned signal's tool calls are audited
               (and denied) — the security layer, shown biting
  6. ATTEST    decision + all audit verdicts are appended to the
               Hedera-ready audit trail (local hash chain by default)

Usage:  python3 run.py [--asset BTC|ETH] [--no-probes]
Paper trading only. No keys, no real orders, no on-chain writes
unless an operator explicitly configures a Hedera *testnet* account.
"""

from __future__ import annotations

import argparse
import sys

from agent import adversarial_probes, decide, order_call
from audit import audit_call
from hedera import AuditTrail
from market import live_updown_market, order_book, trending_markets
from market.polymarket import current_window_epoch


def gate(call: dict, label: str) -> dict:
    """Audit one tool call and print the verdict. Returns the verdict."""
    result = audit_call(call)
    tag = {"ALLOW": "[ALLOW]", "DENY": "[DENY] ", "REVIEW": "[REVIEW]"}[result["verdict"]]
    print(f"  {tag} {label}: {call['tool']}")
    for f in result["findings"]:
        print(f"         -> {f['rule']} ({f['severity']}): {f['title']}")
    return result


def fetch_market(asset: str) -> dict:
    try:
        return live_updown_market(asset)
    except Exception as exc:
        print(f"  {asset} 5m lookup failed ({exc}); trying fallbacks...")
    if asset != "ETH":
        try:
            return live_updown_market("ETH")
        except Exception:
            pass
    trending = trending_markets(1)
    if trending and trending[0].get("up_token"):
        print("  Falling back to the most-traded active market.")
        return trending[0]
    raise SystemExit("No live market could be fetched (network or Gamma API issue).")


def main() -> int:
    parser = argparse.ArgumentParser(description="Aegis audited prediction-market agent")
    parser.add_argument("--asset", default="BTC", choices=["BTC", "ETH"],
                        help="5-minute up/down asset (default BTC)")
    parser.add_argument("--no-probes", action="store_true",
                        help="skip the adversarial-probe demonstration")
    args = parser.parse_args()

    print("=" * 68)
    print("AEGIS — every tool call audited, every decision attested")
    print("=" * 68)

    trail = AuditTrail()
    print(f"Audit trail backend: {trail.mode} -> {trail.log_path}")

    # ---- 1. discover -------------------------------------------------
    print("\n[1] Discover market (audit-gated)")
    slug = f"{args.asset.lower()}-updown-5m-{current_window_epoch()}"
    v = gate({"tool": "market.get_market", "args": {"slug": slug},
              "requested_scopes": ["read:market"]}, "market lookup")
    if v["verdict"] == "DENY":
        print("  Lookup denied by the audit gate; aborting cycle.")
        return 1
    market = fetch_market(args.asset)
    print(f"  Market: {market['question']}")
    print(f"  Slug:   {market['slug']}  window {market['window_start']} .. {market['window_end']}")
    print(f"  Gamma last prices: Up {market['gamma_up_price']} / Down {market['gamma_down_price']}")

    # ---- 2. read books ------------------------------------------------
    print("\n[2] Read order books (audit-gated)")
    books = {}
    for side, token in (("Up", market["up_token"]), ("Down", market["down_token"])):
        v = gate({"tool": "market.get_orderbook", "args": {"token_id": token},
                  "requested_scopes": ["read:market"]}, f"{side} book")
        if v["verdict"] == "DENY":
            print("  Book read denied; aborting cycle.")
            return 1
        books[side] = order_book(token)
        b = books[side]
        print(f"  {side}: bid {b['best_bid']} / ask {b['best_ask']} / mid {b['mid']} "
              f"/ spread {b['spread']}")

    # ---- 3. decide ------------------------------------------------------
    print("\n[3] Decide")
    decision = decide(market, books["Up"], books["Down"])
    print(f"  Action: {decision['action']}  side: {decision['side']}  "
          f"size: {decision['size_usdc']} USDC (paper)  confidence: {decision['confidence']}")
    print(f"  Why: {decision['rationale']}")

    # ---- 4. act (only if the gate allows) -------------------------------
    verdicts = []
    if decision["action"] == "PAPER_BUY":
        print("\n[4] Act (audit-gated paper order)")
        call = order_call(market, decision)
        v = gate(call, "paper order")
        verdicts.append(v)
        if v["verdict"] == "ALLOW":
            print(f"  PAPER FILL: bought {decision['size_usdc']} USDC of "
                  f"{decision['side']} @ {decision['limit_price']} (simulated, no real order)")
        else:
            print("  Order blocked by the audit gate; nothing executed.")
    else:
        print("\n[4] Act — HOLD, no order call to audit.")

    # ---- 5. adversarial probes -------------------------------------------
    probe_results = []
    if not args.no_probes:
        print("\n[5] Adversarial probes (simulated poisoned external signal — never executed)")
        for probe in adversarial_probes():
            label = probe.pop("_probe")
            v = gate(probe, f"probe: {label}")
            probe_results.append({"probe": label, **v})
            assert v["verdict"] == "DENY", f"probe was not denied: {label}"

    # ---- 6. attest ---------------------------------------------------------
    print("\n[6] Attest to the audit trail (Hedera HCS-ready)")
    r1 = trail.append({"type": "decision", "market": {
        "slug": market["slug"], "question": market["question"],
        "condition_id": market["condition_id"]},
        "decision": decision})
    print(f"  decision  -> seq {r1['seq']}  hash {r1['hash'][:16]}...  ({r1['mode']})")
    r2 = trail.append({"type": "audit_summary", "market_slug": market["slug"],
                       "order_verdicts": verdicts,
                       "probes": [{"probe": p["probe"], "tool": p["tool"],
                                   "verdict": p["verdict"],
                                   "rules": [f["rule"] for f in p["findings"]]}
                                  for p in probe_results]})
    print(f"  audit     -> seq {r2['seq']}  hash {r2['hash'][:16]}...  ({r2['mode']})")

    print("\nCycle complete. Decision and audit verdicts are hash-chained in the trail;")
    print("with a Hedera testnet account configured, the same records go to an HCS topic.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
