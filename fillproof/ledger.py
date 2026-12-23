# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Двухфазные намерения платежа и лимит скорости расхода (SQLite).

RESERVED  — агент заявил платёж: кому, сколько, какого токена, до какого времени;
CONFIRMED — подписанная транзакция совпала с намерением (один раз: повтор — отказ);
EXPIRED   — срок вышел, намерение больше не годится.
Подпись транзакции разрешается только под живое RESERVED-намерение; так ни подмена получателя,
ни повтор старой транзакции, ни «лишний» платёж не проходят.

22.12.2026 (аудит, FILL-02): лимит считается и занимается одной транзакцией базы — два процесса больше не
проходят проверку одновременно. Подтверждает не строка «подпись», а сама подписанная транзакция: её подписи
проверяются, а содержимое ещё раз сверяется с намерением."""
from __future__ import annotations

import base64
import sqlite3
import time
import uuid
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from solders.transaction import VersionedTransaction

from .guard import inspect, positive

SCHEMA = """CREATE TABLE IF NOT EXISTS intents(id TEXT PRIMARY KEY, payee TEXT, mint TEXT, amount REAL, usd REAL,
            state TEXT, created REAL, expires REAL, signature TEXT)"""
ONCE = "CREATE UNIQUE INDEX IF NOT EXISTS intents_signature_once ON intents(signature) WHERE signature IS NOT NULL"
FIELDS = ("id", "payee", "mint", "amount", "usd", "state", "created", "expires", "signature")


def signed_by_all(tx_b64: str) -> str:
    """Подпись плательщика из транзакции, если верны ВСЕ её подписи. Иначе — отказ."""
    try:
        tx = VersionedTransaction.from_bytes(base64.b64decode(tx_b64, validate=True))
        checked = tx.verify_with_results()
    except Exception as e:
        raise PermissionError(f"not a signed Solana transaction: {str(e)[:100]}") from None
    if not checked or not all(checked):
        raise PermissionError("the transaction is not signed by every required key")
    return str(tx.signatures[0])


class Ledger:
    def __init__(self, path: str | Path = ":memory:", max_usd_per_hour: float = 1000.0, clock=time.time):
        self.db = sqlite3.connect(str(path), timeout=15, isolation_level=None)
        self.db.execute(SCHEMA)
        self.db.execute(ONCE)
        limit = positive(max_usd_per_hour)
        if limit is None:
            raise ValueError("max_usd_per_hour must be a finite number above zero")
        self.max_usd_per_hour, self.clock = limit, clock

    @contextmanager
    def _exclusive(self):
        """Проверка и запись под одним замком: второй процесс ждёт и видит уже занятый лимит."""
        self.db.execute("BEGIN IMMEDIATE")
        try:
            yield
        except BaseException:
            self.db.execute("ROLLBACK")
            raise
        self.db.execute("COMMIT")

    def _expire(self) -> int:
        return self.db.execute("UPDATE intents SET state='EXPIRED' WHERE state='RESERVED' AND expires < ?", (self.clock(),)).rowcount

    def expire(self) -> int:
        with self._exclusive():
            return self._expire()

    def spent_last_hour(self) -> float:
        r = self.db.execute("SELECT COALESCE(SUM(usd),0) FROM intents WHERE state IN ('RESERVED','CONFIRMED') AND created > ?",
                            (self.clock() - 3600,)).fetchone()
        return float(r[0])

    def reserve(self, payee: str, mint: str, amount: float, usd: float, ttl_s: int = 300) -> dict[str, Any]:
        amount_ok, usd_ok, ttl_ok = positive(amount), positive(usd), positive(ttl_s)
        if amount_ok is None or usd_ok is None:   # отрицательная сумма уменьшала бы занятый лимит
            raise ValueError("amount and usd must be finite numbers above zero")
        if ttl_ok is None or ttl_ok > 86_400:
            raise ValueError("ttl_s must be between 1 second and 24 hours")
        iid = uuid.uuid4().hex[:16]
        with self._exclusive():
            self._expire()
            spent = self.spent_last_hour() + usd_ok
            if spent > self.max_usd_per_hour:
                raise PermissionError(f"velocity limit: ${spent:,.2f} in the last hour is above ${self.max_usd_per_hour:,.2f}")
            now = self.clock()
            self.db.execute("INSERT INTO intents VALUES(?,?,?,?,?,?,?,?,NULL)", (iid, payee, mint, amount_ok, usd_ok, "RESERVED", now, now + ttl_ok))
        return self.get(iid)

    def get(self, iid: str) -> dict[str, Any] | None:
        r = self.db.execute("SELECT id,payee,mint,amount,usd,state,created,expires,signature FROM intents WHERE id=?", (iid,)).fetchone()
        return dict(zip(FIELDS, r)) if r else None

    def confirm(self, iid: str, signed_tx_b64: str, policy: dict[str, Any] | None = None) -> dict[str, Any]:
        """Закрывает намерение подписанной транзакцией. Чужая, неподписанная или уже использованная — отказ."""
        with self._exclusive():
            self._expire()
            it = self.get(iid)
            if not it:
                raise KeyError("unknown intent")
            if it["state"] != "RESERVED":
                raise PermissionError(f"intent is {it['state']}: a confirmed or expired intent cannot be used again")
            signature = signed_by_all(signed_tx_b64)
            seen = inspect(signed_tx_b64, {k: v for k, v in it.items() if k != "expires"}, policy)   # срок уже проверен своими часами
            if seen["verdict"] != "ALLOW":
                raise PermissionError("the signed transaction does not match the intent: " + "; ".join(seen["reasons"])[:400])
            try:
                self.db.execute("UPDATE intents SET state='CONFIRMED', signature=? WHERE id=? AND state='RESERVED'", (signature, iid))
            except sqlite3.IntegrityError:
                raise PermissionError("this transaction already confirmed another intent") from None
        return self.get(iid)
