# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Примеры для страницы: настоящие транзакции с одноразовыми адресами и настоящий ответ guard.inspect на каждую.
    python -m fillproof.examples      пересобирает data/guard_examples.json"""
from __future__ import annotations

import base64
import json
from pathlib import Path

from solders.hash import Hash
from solders.instruction import AccountMeta, Instruction
from solders.keypair import Keypair
from solders.message import Message
from solders.pubkey import Pubkey
from solders.signature import Signature
from solders.system_program import AssignParams, TransferParams, assign, transfer
from solders.transaction import VersionedTransaction

from .guard import COMPUTE, MEMO, TOKEN, inspect

OUT = Path(__file__).resolve().parents[1] / "data" / "guard_examples.json"


def _key(n: int) -> Pubkey:
    return Keypair.from_seed(bytes([n]) * 32).pubkey()   # тестовые адреса: одинаковы при каждой сборке, средств на них нет


def _tx(ixs, payer) -> str:
    msg = Message.new_with_blockhash(ixs, payer, Hash.default())
    return base64.b64encode(bytes(VersionedTransaction.populate(msg, [Signature.default()]))).decode()


def build() -> dict:
    payer, shop, thief, acct = (_key(n) for n in (1, 2, 3, 4))
    intent = {"state": "RESERVED", "payee": str(shop), "mint": "SOL", "amount": 0.5}
    pay = lambda to, lamports: transfer(TransferParams(from_pubkey=payer, to_pubkey=to, lamports=lamports))
    approve = Instruction(Pubkey.from_string(TOKEN), bytes([4]) + (10**18).to_bytes(8, "little"),
                          [AccountMeta(acct, False, True), AccountMeta(thief, False, False), AccountMeta(payer, True, False)])
    fee = [Instruction(Pubkey.from_string(COMPUTE), bytes([2]) + (1_400_000).to_bytes(4, "little"), []),
           Instruction(Pubkey.from_string(COMPUTE), bytes([3]) + (50_000_000).to_bytes(8, "little"), [])]
    words = "abandon ability able about above absent absorb abstract absurd abuse access accident"   # первые слова открытого словаря BIP-39, не чей-то кошелёк
    memo = Instruction(Pubkey.from_string(sorted(MEMO)[0]), words.encode(), [AccountMeta(payer, True, False)])
    cases = [("Honest payment", "0.5 SOL goes to the shop, exactly as agreed.", [pay(shop, 500_000_000)]),
             ("Swapped payee", "The amount is right, but the money goes to someone else.", [pay(thief, 500_000_000)]),
             ("Overpayment", "The shop is right, but the transaction takes 0.9 SOL instead of 0.5.", [pay(shop, 900_000_000)]),
             ("Hidden approval", "The payment is honest, but a second instruction lets a stranger spend your tokens.", [pay(shop, 500_000_000), approve]),
             ("Wallet takeover", "The payment is honest, but the wallet itself is handed to another program.", [pay(shop, 500_000_000), assign(AssignParams(pubkey=payer, owner=thief))]),
             ("Burned in fees", "The payment is honest, but the priority fee is far above your limit.", fee + [pay(shop, 500_000_000)]),
             ("Seed phrase in a memo", "The payment is honest, but the note would publish twelve wallet words forever.", [pay(shop, 500_000_000), memo])]
    out = []
    for title, what, ixs in cases:
        b64 = _tx(ixs, payer); r = inspect(b64, intent)
        out.append({"title": title, "what": what, "tx_base64": b64, "verdict": r["verdict"], "reasons": r["reasons"], "size_bytes": r.get("size_bytes", 0)})
    return {"intent": intent, "examples": out}


if __name__ == "__main__":
    OUT.write_text(json.dumps(build(), ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    print(OUT)
