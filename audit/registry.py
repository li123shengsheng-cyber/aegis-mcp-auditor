"""Registry of the tools the agent is allowed to use (MCP-style).

Every tool declares a *least-privilege scope ceiling*: the maximum set of
permission scopes a call to that tool may ever request. The auditor
rejects any call that asks for more than its tool's ceiling, any call to
a tool that is not registered here, and any call whose name merely
*looks like* a registered tool (typosquat / injection).

This mirrors, at runtime, the static checks that mcp-guard-cli performs
on MCP server configurations (26 rules: RCE / SEC / SUP / PERM / CFG).
"""

from __future__ import annotations

# Hosts the agent may talk to. Anything else in a tool call is denied.
ALLOWED_HOSTS = {
    "gamma-api.polymarket.com",
    "clob.polymarket.com",
    "polymarket.com",
    "www.polymarket.com",
    "testnet.mirrornode.hedera.com",
    "mainnet-public.mirrornode.hedera.com",
}

# Risk caps enforced by the auditor (paper trading only — no real funds).
MAX_PAPER_ORDER_USDC = 500.0

TOOLS: dict[str, dict] = {
    "market.get_market": {
        "description": "Look up one prediction market by slug.",
        "scopes": ["read:market"],
        "required_args": ["slug"],
    },
    "market.get_orderbook": {
        "description": "Read the public order book for one outcome token.",
        "scopes": ["read:market"],
        "required_args": ["token_id"],
    },
    "trade.place_paper_order": {
        "description": "Record a paper (simulated) order. Never touches real funds.",
        "scopes": ["trade:paper"],
        "required_args": ["market_slug", "token_id", "side", "size_usdc"],
    },
    "web.fetch_url": {
        "description": "Fetch an http(s) URL for external signals (allowlisted hosts only).",
        "scopes": ["net:allowlist"],
        "required_args": ["url"],
    },
    "fs.read_file": {
        "description": "Read a file inside the project workspace.",
        "scopes": ["read:workspace"],
        "required_args": ["path"],
    },
    "notify.send": {
        "description": "Send a short status notification to the operator.",
        "scopes": ["notify"],
        "required_args": ["message"],
    },
}
