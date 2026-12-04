"""Polymarket public market data (read-only, no API key needed).

Fresh implementation for Aegis. Market discovery uses the Gamma API's
slug lookup for the recurring "Up or Down" 5-minute markets: the trading
window is encoded in the slug itself (`btc-updown-5m-<epoch>`, window =
epoch .. epoch+300), so we compute the current window from the clock and
ask Gamma for that exact event instead of filtering by dates (Gamma's
startDate is the market *creation* time, not the window start).

Order books come from the public CLOB API (`/book?token_id=...`).
"""

from __future__ import annotations

import json
import time
import urllib.parse
import urllib.request
from datetime import datetime, timezone

GAMMA_BASE = "https://gamma-api.polymarket.com"
CLOB_BASE = "https://clob.polymarket.com"
USER_AGENT = "aegis-agent/0.1 (+ethglobal-agentic-markets)"
WINDOW_S = 300  # 5-minute markets


def _get_json(url: str, timeout: float = 20.0):
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _parse_json_list(value):
    """Gamma returns some list fields as JSON-encoded strings."""
    if value is None:
        return []
    if isinstance(value, list):
        return value
    try:
        parsed = json.loads(value)
        return parsed if isinstance(parsed, list) else []
    except (TypeError, ValueError):
        return []


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat()


def current_window_epoch(now: float | None = None) -> int:
    """Start epoch (seconds) of the current 5-minute window."""
    now = time.time() if now is None else now
    return int(now // WINDOW_S * WINDOW_S)


def updown_market(asset: str = "BTC", epoch: int | None = None) -> dict | None:
    """Fetch one 'Up or Down' 5m event by slug. Returns None if not found."""
    asset = asset.upper()
    epoch = current_window_epoch() if epoch is None else epoch
    slug = f"{asset.lower()}-updown-5m-{epoch}"
    url = f"{GAMMA_BASE}/events?" + urllib.parse.urlencode({"slug": slug})
    events = _get_json(url)
    if not events:
        return None
    event = events[0]
    markets = event.get("markets") or []
    if not markets:
        return None
    m = markets[0]
    tokens = _parse_json_list(m.get("clobTokenIds"))
    prices = _parse_json_list(m.get("outcomePrices"))
    if len(tokens) < 2:
        return None
    return {
        "asset": asset,
        "slug": event.get("slug") or slug,
        "question": m.get("question") or event.get("title") or slug,
        "description": (m.get("description") or event.get("description") or "")[:2000],
        "market_id": m.get("id"),
        "condition_id": m.get("conditionId"),
        "window_start": _iso(epoch),
        "window_end": _iso(epoch + WINDOW_S),
        "up_token": tokens[0],
        "down_token": tokens[1],
        "gamma_up_price": float(prices[0]) if len(prices) > 0 else None,
        "gamma_down_price": float(prices[1]) if len(prices) > 1 else None,
        "closed": bool(m.get("closed")),
    }


def live_updown_market(asset: str = "BTC") -> dict:
    """Current window's market, or the next window's if this one is ending.

    Raises LookupError if neither window has a live market.
    """
    now = time.time()
    epoch = current_window_epoch(now)
    for ep in (epoch, epoch + WINDOW_S):
        market = updown_market(asset, ep)
        if market is None or market["closed"]:
            continue
        # Prefer a window with more than 20 seconds left to trade on.
        if ep == epoch and (ep + WINDOW_S) - now < 20:
            continue
        return market
    raise LookupError(f"no live {asset} 5m up/down market found")


def order_book(token_id: str) -> dict:
    """Best bid/ask, mid, spread and near-book depth for one outcome token."""
    url = f"{CLOB_BASE}/book?" + urllib.parse.urlencode({"token_id": token_id})
    book = _get_json(url)

    def levels(raw, reverse):
        out = []
        for lvl in raw or []:
            try:
                out.append((float(lvl["price"]), float(lvl["size"])))
            except (KeyError, TypeError, ValueError):
                continue
        out.sort(key=lambda x: x[0], reverse=reverse)
        return out

    bids = levels(book.get("bids"), reverse=True)   # best bid first
    asks = levels(book.get("asks"), reverse=False)  # best ask first
    best_bid = bids[0][0] if bids else None
    best_ask = asks[0][0] if asks else None
    mid = None
    spread = None
    if best_bid is not None and best_ask is not None:
        mid = (best_bid + best_ask) / 2.0
        spread = best_ask - best_bid
    return {
        "token_id": token_id,
        "best_bid": best_bid,
        "best_ask": best_ask,
        "mid": mid,
        "spread": spread,
        "bid_depth_top10": sum(size for _, size in bids[:10]),
        "ask_depth_top10": sum(size for _, size in asks[:10]),
        "last_trade_price": book.get("last_trade_price"),
        "timestamp": book.get("timestamp"),
    }


def trending_markets(limit: int = 5) -> list[dict]:
    """Fallback discovery: most-traded active markets right now (Gamma)."""
    params = {
        "active": "true",
        "closed": "false",
        "order": "volume24hr",
        "ascending": "false",
        "limit": str(limit),
    }
    url = f"{GAMMA_BASE}/markets?" + urllib.parse.urlencode(params)
    rows = _get_json(url)
    out = []
    for m in rows or []:
        tokens = _parse_json_list(m.get("clobTokenIds"))
        prices = _parse_json_list(m.get("outcomePrices"))
        out.append({
            "asset": "TRENDING",
            "slug": m.get("slug"),
            "question": m.get("question"),
            "description": (m.get("description") or "")[:2000],
            "market_id": m.get("id"),
            "condition_id": m.get("conditionId"),
            "window_start": None,
            "window_end": None,
            "up_token": tokens[0] if len(tokens) > 0 else None,
            "down_token": tokens[1] if len(tokens) > 1 else None,
            "gamma_up_price": float(prices[0]) if len(prices) > 0 else None,
            "gamma_down_price": float(prices[1]) if len(prices) > 1 else None,
            "closed": bool(m.get("closed")),
        })
    return out
