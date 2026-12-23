# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Исследование: сколько на самом деле теряет трейдер на длинном хвосте Solana.
Берём последние сделки в пулах (GeckoTerminal trades), читаем каждую транзакцию из Solana и сравниваем, сколько
долларов ушло и пришло по цене рынка той же минуты. Публикуем только сводку по группам, без адресов людей."""
from __future__ import annotations

import time
from typing import Any

from . import net, proof as P
from .audit import ATTR, price_fill
from .fills import as_fill


def pool_trades(pool: str, n: int) -> list[dict[str, Any]]:
    d = net.get_json(f"{net.GT}/networks/solana/pools/{pool}/trades")
    out = []
    for x in (d or {}).get("data") or []:
        a = x.get("attributes") or {}
        if a.get("tx_hash") and a.get("tx_from_address"):
            out.append({"sig": a["tx_hash"], "owner": a["tx_from_address"], "volume_usd": float(a.get("volume_in_usd") or 0),
                        "from_mint": a.get("from_token_address"), "to_mint": a.get("to_token_address"),
                        "from_amount": float(a.get("from_token_amount") or 0), "to_amount": float(a.get("to_token_amount") or 0)})
    return out[:n]


def bucket(v: float, edges=(100, 1_000, 10_000, 100_000)) -> str:
    for e in edges:
        if v < e:
            return f"< ${e:,}"
    return f"≥ ${edges[-1]:,}"


def run(pools: list[dict[str, Any]], per_pool: int = 6) -> dict[str, Any]:
    rows, skipped_outside = [], 0
    for p in pools:
        for t in pool_trades(p["pool"], per_pool):
            try:
                tx = net.rpc("getTransaction", [t["sig"], {"encoding": "jsonParsed", "maxSupportedTransactionVersion": 0, "commitment": "confirmed"}])
            except Exception:
                continue
            f = as_fill(tx or {}, t["owner"])
            if not f or f["failed"]:
                continue
            gt_amt = {t.get("from_mint"): t.get("from_amount"), t.get("to_mint"): t.get("to_amount")}
            ref = gt_amt.get(f["sold_mint"])
            if not ref or abs(f["sold"] - ref) > 0.05 * ref:   # владелец не тот, кто менял (бот, ретранслятор) — пропускаем
                continue
            r = price_fill(f)
            if r.get("priced") and r.get("inside_candle") is False:
                skipped_outside += 1
            elif r.get("priced") and r.get("cost_bps") is not None and abs(r["cost_bps"]) < 5000:
                rows.append({"pool_liquidity_bucket": bucket(p.get("liquidity_usd") or 0), "size_bucket": bucket(r["usd_in"]),
                             "cost_bps": r["cost_bps"], "usd_in": r["usd_in"], "hidden_cost_usd": r["hidden_cost_usd"]})
            time.sleep(0.4)

    def grp(key):
        g: dict[str, list] = {}
        for r in rows:
            g.setdefault(r[key], []).append(r["cost_bps"])
        return {k: {"trades": len(v), "median_bps": sorted(v)[len(v) // 2]} for k, v in sorted(g.items())}

    bps = sorted(r["cost_bps"] for r in rows)
    body = {"kind": "long_tail_execution_study", "taken_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "pools": len(pools), "trades_priced": len(rows), "trades_rejected_price_outside_own_candle": skipped_outside,
            "median_cost_bps": bps[len(bps) // 2] if bps else None, "p90_cost_bps": bps[int(len(bps) * 0.9)] if bps else None,
            "total_volume_usd": round(sum(r["usd_in"] for r in rows), 2), "total_hidden_cost_usd": round(sum(r["hidden_cost_usd"] for r in rows), 2),
            "by_pool_liquidity": grp("pool_liquidity_bucket"), "by_trade_size": grp("size_bucket"),
            "method": "each trade: USD sold vs USD received at the typical price (O+H+L+C)/4 of the same minute in the pool where the trade happened; trades whose execution price falls outside the same minute's candle (±3%) are rejected as mis-identified; trades whose owner balance change disagrees with GeckoTerminal's trade record by more than 5% are skipped; network fee excluded; |cost| ≥ 50% dropped as unpriceable",
            "rows": rows, "data_attribution": ATTR}
    body["receipt"] = P.sign(body)
    return body
