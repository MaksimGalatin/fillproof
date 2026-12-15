# SPDX-License-Identifier: MIT
"""Охрана перед подписью: побайтовый разбор транзакции Solana и сверка с намерением.

Проверки (каждая даёт причину словами):
- формат: размер ≤ 1232 байта, каноническая сериализация (байты совпадают после разбора и сборки), без дублей счетов;
- таблицы адресов (ALT): счета, которых не видно в самой транзакции, — осторожно;
- durable nonce: транзакцию можно придержать и отправить позже — пауза;
- ComputeBudget: плата за приоритет выше предела — блок (выжигание комиссией);
- опасные операции токенов: Approve/ApproveChecked, SetAuthority, CloseAccount, Burn, MintTo, Freeze — блок, если политика не разрешила;
- переводы SOL и токенов: получатель и сумма против RESERVED-намерения — подмена получателя или лишняя сумма — блок;
- memo: сид-фраза BIP-39 или ключ в тексте memo — блок (утечка секрета навсегда в цепь);
- System Assign / AssignWithSeed: смена владельца счёта на чужую программу — блок (так уводят весь кошелёк);
- при намерении: перевод другого вида (токены вместо SOL и наоборот) — блок, транзакция без оплаты намерения — пауза."""
from __future__ import annotations

import base64
import re
import struct
from pathlib import Path
from typing import Any

from solders.transaction import VersionedTransaction

SYSTEM = "11111111111111111111111111111111"
TOKEN = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"
TOKEN22 = "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb"
COMPUTE = "ComputeBudget111111111111111111111111111111"
MEMO = {"MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr", "Memo1UhkJRfHyvLMcVucJwxXeuD728EqVDDwQDxFMNo"}
MAX_TX = 1232
DANGEROUS = {4: "Approve", 6: "SetAuthority", 7: "MintTo", 8: "Burn", 9: "CloseAccount", 10: "FreezeAccount",
             13: "ApproveChecked", 14: "MintToChecked", 15: "BurnChecked"}
BIP39 = set((Path(__file__).with_name("bip39_english.txt")).read_text(encoding="utf-8").split())


def memo_leak(text: str) -> str | None:
    words = re.findall(r"[a-z]+", text.lower())
    run = best = 0
    for w in words:
        run = run + 1 if w in BIP39 else 0
        best = max(best, run)
    if best >= 12:
        return f"{best} BIP-39 words in a row: a seed phrase"
    if re.search(r"\b[1-9A-HJ-NP-Za-km-z]{86,88}\b", text):
        return "a base58 string of private-key length"
    if re.search(r"\[(\s*\d{1,3}\s*,){63}\s*\d{1,3}\s*\]", text):
        return "a 64-byte key array"
    return None


def inspect(tx_b64: str, intent: dict[str, Any] | None = None, policy: dict[str, Any] | None = None) -> dict[str, Any]:
    pol = {"max_priority_fee_sol": 0.005, "allow_ops": [], **(policy or {})}
    raw = base64.b64decode(tx_b64)
    block, hold, reasons = False, False, []

    def bad(msg):
        nonlocal block
        block = True; reasons.append(msg)

    def wait(msg):
        nonlocal hold
        hold = True; reasons.append(msg)

    if len(raw) > MAX_TX:
        bad(f"transaction is {len(raw)} bytes, above Solana's {MAX_TX}-byte packet limit: malformed")
    try:
        tx = VersionedTransaction.from_bytes(raw)
    except Exception as e:
        return {"verdict": "BLOCK", "reasons": [f"cannot be parsed as a Solana transaction: {str(e)[:120]}"], "transfers": []}
    if bytes(tx) != raw:
        bad("non-canonical encoding: the bytes change when parsed and re-serialized")
    msg = tx.message
    keys = [str(k) for k in msg.account_keys]
    if len(set(keys)) != len(keys):
        bad("duplicate account keys in the message")
    alts = list(getattr(msg, "address_table_lookups", []) or [])
    if alts:
        wait(f"{len(alts)} address lookup table(s): some accounts are not visible in the transaction itself")
    transfers: list[dict[str, Any]] = []
    cu_price = cu_limit = None
    for n, ix in enumerate(msg.instructions):
        prog = keys[ix.program_id_index] if ix.program_id_index < len(keys) else "?"
        data = bytes(ix.data)
        acc = [keys[a] if a < len(keys) else f"alt#{a}" for a in ix.accounts]
        if prog == SYSTEM and len(data) >= 4:
            op = struct.unpack_from("<I", data)[0]
            if op == 2 and len(data) >= 12:
                transfers.append({"kind": "SOL", "from": acc[0], "to": acc[1], "amount": struct.unpack_from("<Q", data, 4)[0] / 1e9})
            elif op == 11 and len(data) >= 12:   # TransferWithSeed: lamports, затем seed и owner
                transfers.append({"kind": "SOL", "from": acc[0], "to": acc[2] if len(acc) > 2 else "?", "amount": struct.unpack_from("<Q", data, 4)[0] / 1e9})
            elif op in (1, 10):
                bad(f"System {'Assign' if op == 1 else 'AssignWithSeed'}: hands ownership of account {acc[0][:6]}… to another program (a full-wallet drain)")
            elif op == 4 and n == 0:
                wait("durable nonce (AdvanceNonceAccount first): the transaction does not expire and can be sent later")
        elif prog == COMPUTE and data:
            if data[0] == 3 and len(data) >= 9:
                cu_price = struct.unpack_from("<Q", data, 1)[0]
            elif data[0] == 2 and len(data) >= 5:
                cu_limit = struct.unpack_from("<I", data, 1)[0]
        elif prog in (TOKEN, TOKEN22) and data:
            op = data[0]
            if op in DANGEROUS and DANGEROUS[op] not in pol["allow_ops"]:
                bad(f"token instruction {DANGEROUS[op]}: gives control of tokens or accounts to someone else")
            if op == 3 and len(data) >= 9:
                transfers.append({"kind": "SPL", "from": acc[0], "to": acc[1], "raw_amount": struct.unpack_from("<Q", data, 1)[0]})
            elif op == 12 and len(data) >= 10:
                transfers.append({"kind": "SPL", "from": acc[0], "mint": acc[1], "to": acc[2], "raw_amount": struct.unpack_from("<Q", data, 1)[0], "decimals": data[9]})
        elif prog in MEMO:
            leak = memo_leak(data.decode("utf-8", "replace"))
            if leak:
                bad(f"memo contains {leak}: it would be public forever")
    if cu_price is not None:
        fee = cu_price * (cu_limit or 200_000) / 1e6 / 1e9
        if fee > pol["max_priority_fee_sol"]:
            bad(f"priority fee {fee:.4f} SOL is above the limit {pol['max_priority_fee_sol']} SOL: fee griefing")
    if intent:
        want = "SOL" if intent.get("mint") in (None, "SOL") else "SPL"
        out = [t for t in transfers if t["kind"] == want]
        other = [t for t in transfers if t["kind"] != want]
        if other:
            bad(f"the intent is a {want} payment, but the transaction also moves {'tokens' if want == 'SOL' else 'SOL'} to {', '.join(sorted({t['to'][:6] + '…' for t in other}))}")
        if want == "SPL" and intent.get("mint"):
            wrong = {t.get("mint") for t in out if t.get("mint")} - {intent["mint"]}
            if wrong:
                bad(f"wrong token: the transaction moves mint {sorted(wrong)[0][:6]}…, the intent says {intent['mint'][:6]}…")
        if not out:
            wait("the transaction does not pay this intent at all")
        payees = {t["to"] for t in out}
        if intent.get("state") != "RESERVED":
            bad(f"intent is {intent.get('state')}: sign only against a live RESERVED intent")
        if out and payees - {intent["payee"], intent.get("payee_token_account")}:
            bad(f"payee swap: the transaction pays {', '.join(sorted(p[:6] + '…' for p in payees))}, the intent says {intent['payee'][:6]}…")
        total = sum(t.get("amount") or 0 for t in out) if intent.get("mint") in (None, "SOL") else sum((t.get("raw_amount") or 0) / 10 ** (t.get("decimals") or 0) for t in out)
        if total > float(intent["amount"]) * 1.0001:
            bad(f"pays {total:g}, more than the intent's {intent['amount']:g}")
    verdict = "BLOCK" if block else ("HOLD" if hold else "ALLOW")
    return {"verdict": verdict, "reasons": reasons or ["format, instructions, fees, memo and intent all check out"],
            "transfers": transfers, "size_bytes": len(raw), "lookup_tables": len(alts),
            "priority_fee_sol": (cu_price * (cu_limit or 200_000) / 1e15) if cu_price is not None else 0.0}
