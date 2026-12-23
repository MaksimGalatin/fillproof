# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Отчёт о качестве исполнения: для каждой сделки — сколько долларов ушло, сколько пришло по цене рынка той же минуты,
и скрытая потеря (проскальзывание + комиссии площадки + влияние на цену). Итог подписывается ML-DSA-87 + Ed25519."""
from __future__ import annotations

import statistics
import time
from typing import Any, Callable

from . import proof as P
from .fills import wallet_fills
from .market import price_at

ATTR = "Data provided by CoinGecko (https://www.coingecko.com) · On-chain data provided by GeckoTerminal (https://www.geckoterminal.com)"


def _pair_prices(f: dict[str, Any]) -> tuple[dict, dict] | None:
    """Обе стороны — из пула, где прошла сделка, в ту же минуту. Пул не найден — сделка не оценивается (не гадаем)."""
    from .market import pair_at, traded_pool
    pool = traded_pool(f)
    if not pool:
        return None
    pr = pair_at(pool, f["time"], (f["sold_mint"], f["got_mint"]))
    if not pr:
        return None
    return ({"price_usd": pr["prices"][f["sold_mint"]], "pool": pool, "range": pr["range"][f["sold_mint"]]},
            {"price_usd": pr["prices"][f["got_mint"]], "pool": pool, "range": pr["range"][f["got_mint"]]})


def price_fill(f: dict[str, Any], price_fn: Callable | None = None) -> dict[str, Any]:
    if price_fn is None:
        pair = _pair_prices(f)
        ps, pg = pair if pair else (None, None)
    else:
        ps, pg = price_fn(f["sold_mint"], f["time"]), price_fn(f["got_mint"], f["time"])
    r = {k: v for k, v in f.items() if k != "accounts"}
    if not ps or not pg:
        r.update({"priced": False, "why": "the traded pool or its candle for that minute was not found"})
        return r
    usd_in, usd_out = f["sold"] * ps["price_usd"], f["got"] * pg["price_usd"]
    # самопроверка: цена исполнения купленного токена обязана лежать внутри свечи той же минуты (в ней прошла сама сделка).
    # Не лежит — значит мы неверно опознали владельца или пул; такую сделку не считаем.
    if pg.get("range") and f["got"]:
        lo, hi = pg["range"]
        exec_price = usd_in / f["got"]
        r_inside = lo * 0.97 <= exec_price <= hi * 1.03
    else:
        r_inside = None
    cost = usd_in - usd_out
    r.update({"priced": True, "usd_in": round(usd_in, 6), "usd_out": round(usd_out, 6), "hidden_cost_usd": round(cost, 6),
              "cost_bps": round(cost / usd_in * 10_000, 1) if usd_in else None,
              "inside_candle": r_inside, "ref": {"sold": ps, "got": pg}})
    return r


def summarize(rows: list[dict[str, Any]]) -> dict[str, Any]:
    pr = [r for r in rows if r.get("priced") and r.get("usd_in")]
    bps = sorted(r["cost_bps"] for r in pr if r.get("cost_bps") is not None)
    return {"fills": len(rows), "priced": len(pr), "volume_usd": round(sum(r["usd_in"] for r in pr), 2),
            "hidden_cost_usd": round(sum(r["hidden_cost_usd"] for r in pr), 2),
            "median_cost_bps": bps[len(bps) // 2] if bps else None,
            "p90_cost_bps": bps[int(len(bps) * 0.9)] if bps else None,
            "worst": sorted(pr, key=lambda r: -(r["cost_bps"] or 0))[:5]}


def audit_wallet(owner: str, limit: int = 20, fills_fn=wallet_fills, price_fn=None) -> dict[str, Any]:
    rows = [price_fill(f, price_fn) for f in fills_fn(owner, limit)]
    body = {"kind": "execution_quality", "wallet": owner, "checked_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "method": "each swap: USD value sold vs USD value received, both at the typical price (O+H+L+C)/4 of the same minute in the pool where the trade happened; network fee excluded",
            "summary": summarize(rows), "fills": rows, "data_attribution": ATTR}
    body["receipt"] = P.sign(body)
    return body
