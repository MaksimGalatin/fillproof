# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Сделки кошелька из Solana: что ушло и что пришло в одной транзакции (по изменению балансов владельца)."""
from __future__ import annotations

from typing import Any

from . import net

SOL = "So11111111111111111111111111111111111111112"


def owner_deltas(tx: dict[str, Any], owner: str) -> dict[str, float]:
    """Изменение балансов владельца в транзакции: токены по mint и SOL (с вычетом комиссии сети, если платил он)."""
    meta = tx.get("meta") or {}
    keys = [(k.get("pubkey") if isinstance(k, dict) else k) for k in ((tx.get("transaction") or {}).get("message") or {}).get("accountKeys") or []]
    out: dict[str, float] = {}
    pre = {(b.get("accountIndex"), b.get("mint")): b for b in meta.get("preTokenBalances") or [] if b.get("owner") == owner}
    post = {(b.get("accountIndex"), b.get("mint")): b for b in meta.get("postTokenBalances") or [] if b.get("owner") == owner}
    for key in set(pre) | set(post):
        a = float(((pre.get(key) or {}).get("uiTokenAmount") or {}).get("uiAmount") or 0)
        b = float(((post.get(key) or {}).get("uiTokenAmount") or {}).get("uiAmount") or 0)
        out[key[1]] = out.get(key[1], 0.0) + (b - a)
    if owner in keys:
        i = keys.index(owner)
        pb, qb = meta.get("preBalances") or [], meta.get("postBalances") or []
        if i < len(pb) and i < len(qb):
            d = (qb[i] - pb[i]) / 1e9
            if i == 0:
                d += (meta.get("fee") or 0) / 1e9   # комиссию сети учитываем отдельно, это не цена сделки
            if abs(d) > 1e-6:
                out[SOL] = out.get(SOL, 0.0) + d
    return {m: round(v, 12) for m, v in out.items() if abs(v) > 1e-12}


def as_fill(tx: dict[str, Any], owner: str) -> dict[str, Any] | None:
    """Своп — ровно один актив ушёл и один пришёл. Остальное (переводы, минты, многоногие сделки) — не своп."""
    d = owner_deltas(tx, owner)
    sold = [(m, -v) for m, v in d.items() if v < 0]
    got = [(m, v) for m, v in d.items() if v > 0]
    if len(sold) != 1 or len(got) != 1:
        return None
    meta = tx.get("meta") or {}
    sig = ((tx.get("transaction") or {}).get("signatures") or [None])[0]
    keys = [(k.get("pubkey") if isinstance(k, dict) else k) for k in ((tx.get("transaction") or {}).get("message") or {}).get("accountKeys") or []]
    return {"signature": sig, "time": tx.get("blockTime"), "accounts": keys, "sold_mint": sold[0][0], "sold": sold[0][1],
            "got_mint": got[0][0], "got": got[0][1], "fee_sol": (meta.get("fee") or 0) / 1e9, "failed": meta.get("err") is not None}


def wallet_fills(owner: str, limit: int = 30, fetch=None) -> list[dict[str, Any]]:
    fetch = fetch or (lambda sig: net.rpc("getTransaction", [sig, {"encoding": "jsonParsed", "maxSupportedTransactionVersion": 0, "commitment": "confirmed"}]))
    sigs = net.rpc("getSignaturesForAddress", [owner, {"limit": min(limit * 3, 1000)}]) or []
    out = []
    for s in sigs:
        if s.get("err"):
            continue
        tx = fetch(s["signature"])
        f = as_fill(tx or {}, owner)
        if f and not f["failed"]:
            out.append(f)
        if len(out) >= limit:
            break
    return out
