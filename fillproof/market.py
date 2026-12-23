# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Цена рынка в минуту сделки: минутная свеча главного пула токена на GeckoTerminal (onchain-данные CoinGecko), в долларах.
Берём типичную цену минуты (открытие + максимум + минимум + закрытие) / 4: на быстрых мем-токенах цена открытия
одна сильно зависит от того, в какой момент минуты прошла сделка."""
from __future__ import annotations

import functools
import time
from typing import Any

from . import net


@functools.lru_cache(maxsize=512)
def top_pool(mint: str) -> str | None:
    d = net.get_json(f"{net.GT}/networks/solana/tokens/{mint}/pools?page=1")
    data = (d or {}).get("data") or []
    return ((data[0].get("attributes") or {}).get("address")) if data else None


MAJORS = {"So11111111111111111111111111111111111111112", "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v",
          "Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB"}


def price_at(mint: str, ts: int, pace: float = 2.1) -> dict[str, Any] | None:
    """Свечи есть только в минуты со сделками. Для SOL и стейблкоинов цена за час почти не меняется — допуск 60 минут;
    для остальных токенов — 5 минут, иначе сделка не оценивается (не гадаем)."""
    pool = top_pool(mint)
    if not pool:
        return None
    url = f"{net.GT}/networks/solana/pools/{pool}/ohlcv/minute?aggregate=1&before_timestamp={int(ts) + 60}&limit=5&currency=usd&token={mint}"
    time.sleep(pace)
    d = net.get_json(url)
    rows = ((((d or {}).get("data") or {}).get("attributes") or {}).get("ohlcv_list")) or []
    best = min(rows, key=lambda r: abs(int(r[0]) - (int(ts) // 60) * 60), default=None)
    tol = 3600 if mint in MAJORS else 300
    if not best or abs(int(best[0]) - int(ts)) > tol:
        return None
    typical = (float(best[1]) + float(best[2]) + float(best[3]) + float(best[4])) / 4   # типичная цена минуты (O+H+L+C)/4
    return {"price_usd": typical, "candle_ts": int(best[0]), "age_s": int(ts) - int(best[0]), "pool": pool,
            "source": "GeckoTerminal minute OHLCV (CoinGecko onchain)"}


@functools.lru_cache(maxsize=512)
def token_pools(mint: str) -> tuple[str, ...]:
    d = net.get_json(f"{net.GT}/networks/solana/tokens/{mint}/pools?page=1")
    return tuple(((x.get("attributes") or {}).get("address")) for x in (d or {}).get("data") or [] if (x.get("attributes") or {}).get("address"))


def traded_pool(fill: dict) -> str | None:
    """Пул, в котором прошла сделка: пул токена, чей адрес есть среди счетов транзакции."""
    keys = set(fill.get("accounts") or [])
    for m in (fill["got_mint"], fill["sold_mint"]):
        if m in MAJORS:
            continue
        for p in token_pools(m):
            if p in keys:
                return p
    return None


def pair_at(pool: str, ts: int, mints: tuple[str, str], pace: float = 2.1) -> dict | None:
    """Цены ОБЕИХ сторон сделки в долларах из одного и того же пула в одну и ту же минуту (свеча этой минуты есть всегда:
    в ней прошла сама сделка). Сравнение честное: одна площадка, одна минута, одна методика."""
    out, rng = {}, {}
    for m in mints:
        time.sleep(pace)
        url = f"{net.GT}/networks/solana/pools/{pool}/ohlcv/minute?aggregate=1&before_timestamp={int(ts) + 60}&limit=2&currency=usd&token={m}"
        d = net.get_json(url)
        rows = ((((d or {}).get("data") or {}).get("attributes") or {}).get("ohlcv_list")) or []
        row = next((r for r in rows if int(r[0]) == (int(ts) // 60) * 60), None)
        if not row:
            return None
        out[m] = (float(row[1]) + float(row[2]) + float(row[3]) + float(row[4])) / 4
        rng[m] = (float(row[3]), float(row[2]))
    return {"pool": pool, "prices": out, "range": rng, "source": "GeckoTerminal minute OHLCV of the traded pool (CoinGecko onchain)"}
