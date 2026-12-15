# SPDX-License-Identifier: MIT
"""Двухфазные намерения платежа и лимит скорости расхода (SQLite).

RESERVED  — агент заявил платёж: кому, сколько, какого токена, до какого времени;
CONFIRMED — транзакция совпала с намерением и подписана (один раз: повтор — отказ);
EXPIRED   — срок вышел, намерение больше не годится.
Подпись транзакции разрешается только под живое RESERVED-намерение; так ни подмена получателя,
ни повтор старой транзакции, ни «лишний» платёж не проходят."""
from __future__ import annotations

import sqlite3
import time
import uuid
from pathlib import Path
from typing import Any

SCHEMA = """CREATE TABLE IF NOT EXISTS intents(id TEXT PRIMARY KEY, payee TEXT, mint TEXT, amount REAL, usd REAL,
            state TEXT, created REAL, expires REAL, signature TEXT)"""


class Ledger:
    def __init__(self, path: str | Path = ":memory:", max_usd_per_hour: float = 1000.0, clock=time.time):
        self.db = sqlite3.connect(str(path))
        self.db.execute(SCHEMA)
        self.max_usd_per_hour, self.clock = max_usd_per_hour, clock

    def expire(self) -> int:
        cur = self.db.execute("UPDATE intents SET state='EXPIRED' WHERE state='RESERVED' AND expires < ?", (self.clock(),))
        self.db.commit()
        return cur.rowcount

    def spent_last_hour(self) -> float:
        r = self.db.execute("SELECT COALESCE(SUM(usd),0) FROM intents WHERE state IN ('RESERVED','CONFIRMED') AND created > ?",
                            (self.clock() - 3600,)).fetchone()
        return float(r[0])

    def reserve(self, payee: str, mint: str, amount: float, usd: float, ttl_s: int = 300) -> dict[str, Any]:
        self.expire()
        if self.spent_last_hour() + usd > self.max_usd_per_hour:
            raise PermissionError(f"velocity limit: ${self.spent_last_hour() + usd:,.2f} in the last hour is above ${self.max_usd_per_hour:,.2f}")
        iid = uuid.uuid4().hex[:16]
        now = self.clock()
        self.db.execute("INSERT INTO intents VALUES(?,?,?,?,?,?,?,?,NULL)", (iid, payee, mint, amount, usd, "RESERVED", now, now + ttl_s))
        self.db.commit()
        return self.get(iid)

    def get(self, iid: str) -> dict[str, Any] | None:
        r = self.db.execute("SELECT id,payee,mint,amount,usd,state,created,expires,signature FROM intents WHERE id=?", (iid,)).fetchone()
        return dict(zip(("id", "payee", "mint", "amount", "usd", "state", "created", "expires", "signature"), r)) if r else None

    def confirm(self, iid: str, signature: str) -> dict[str, Any]:
        self.expire()
        it = self.get(iid)
        if not it:
            raise KeyError("unknown intent")
        if it["state"] != "RESERVED":
            raise PermissionError(f"intent is {it['state']}: a confirmed or expired intent cannot be used again")
        self.db.execute("UPDATE intents SET state='CONFIRMED', signature=? WHERE id=?", (signature, iid))
        self.db.commit()
        return self.get(iid)
