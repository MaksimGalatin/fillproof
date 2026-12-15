# SPDX-License-Identifier: MIT
"""FillProof без сети: сделки, отчёт, подпись, постквантовое шифрование, намерения, побайтовая охрана."""
import base64
import json

import pytest
from cryptography.exceptions import InvalidTag
from solders.hash import Hash
from solders.instruction import AccountMeta, Instruction
from solders.keypair import Keypair
from solders.message import Message, MessageV0
from solders.pubkey import Pubkey
from solders.signature import Signature
from solders.system_program import TransferParams, transfer
from solders.transaction import VersionedTransaction

from fillproof import proof as P
from fillproof.audit import audit_wallet, price_fill
from fillproof.fills import SOL, as_fill, owner_deltas
from fillproof.guard import COMPUTE, MEMO, TOKEN, inspect, memo_leak
from fillproof.ledger import Ledger
from fillproof.pqseal import keygen, open_sealed, public_part, seal

OWNER = "7xKXtg2CW87d97TXJSDpbD5jBkheTqA83TZRuJosgAsU"
BONK = "DezXAZ8z7PnrnRJjz3wXBoRgixCa6xjnB7YaB1pPB263"


def swap_tx(sol_spent=1.0, bonk_got=100_000.0):
    return {"blockTime": 1797300000, "transaction": {"signatures": ["SIG"], "message": {"accountKeys": [{"pubkey": OWNER}, {"pubkey": "POOL"}]}},
            "meta": {"fee": 5000, "err": None, "preBalances": [5_000_000_000, 0], "postBalances": [int(5e9 - sol_spent * 1e9 - 5000), 0],
                     "preTokenBalances": [], "postTokenBalances": [{"accountIndex": 1, "mint": BONK, "owner": OWNER, "uiTokenAmount": {"uiAmount": bonk_got}}]}}


def test_fill_from_balance_deltas_excludes_network_fee():
    d = owner_deltas(swap_tx(), OWNER)
    assert d[SOL] == pytest.approx(-1.0) and d[BONK] == 100_000.0
    f = as_fill(swap_tx(), OWNER)
    assert f["sold_mint"] == SOL and f["got"] == 100_000.0


def test_hidden_cost_and_signed_report():
    prices = {SOL: 150.0, BONK: 0.0015}
    pf = lambda mint, ts: {"price_usd": prices[mint], "candle_ts": ts, "pool": "P"}
    r = price_fill(as_fill(swap_tx(), OWNER), pf)
    assert r["usd_in"] == 150.0 and r["usd_out"] == 150.0 and r["cost_bps"] == 0.0
    r2 = price_fill(as_fill(swap_tx(bonk_got=97_000.0), OWNER), pf)
    assert r2["cost_bps"] == pytest.approx(300.0)
    rep = audit_wallet(OWNER, fills_fn=lambda o, n: [as_fill(swap_tx(bonk_got=97_000.0), OWNER)], price_fn=pf)
    assert rep["summary"]["hidden_cost_usd"] == pytest.approx(4.5) and P.verify(rep)
    rep["summary"]["hidden_cost_usd"] = 0
    assert not P.verify(rep)


def test_pq_seal_roundtrip_and_tamper():
    k = keygen()
    env = seal({"report": 1}, public_part(k), b"fillproof")
    assert json.loads(open_sealed(env, k)) == {"report": 1}
    bad = dict(env); ct = bytearray(base64.b64decode(bad["ct"])); ct[0] ^= 1; bad["ct"] = base64.b64encode(bytes(ct)).decode()
    with pytest.raises(InvalidTag):
        open_sealed(bad, k)
    with pytest.raises(Exception):
        open_sealed(env, keygen())


def test_two_phase_intents_and_velocity():
    t = [1000.0]
    L = Ledger(max_usd_per_hour=500, clock=lambda: t[0])
    a = L.reserve("PAYEE", "SOL", 1.0, 150.0, ttl_s=60)
    assert a["state"] == "RESERVED"
    assert L.confirm(a["id"], "S1")["state"] == "CONFIRMED"
    with pytest.raises(PermissionError):
        L.confirm(a["id"], "S2")
    b = L.reserve("PAYEE", "SOL", 1.0, 150.0, ttl_s=60); t[0] += 120
    assert L.expire() == 1 and L.get(b["id"])["state"] == "EXPIRED"
    with pytest.raises(PermissionError):
        L.reserve("PAYEE", "SOL", 3.0, 450.0)


def _tx(ixs, payer):
    msg = Message.new_with_blockhash(ixs, payer, Hash.default())
    return base64.b64encode(bytes(VersionedTransaction.populate(msg, [Signature.default()]))).decode()


def test_guard_payee_swap_and_amount():
    payer, payee, thief = Keypair().pubkey(), Keypair().pubkey(), Keypair().pubkey()
    ok = _tx([transfer(TransferParams(from_pubkey=payer, to_pubkey=payee, lamports=500_000_000))], payer)
    intent = {"state": "RESERVED", "payee": str(payee), "mint": "SOL", "amount": 0.5}
    assert inspect(ok, intent)["verdict"] == "ALLOW"
    swapped = _tx([transfer(TransferParams(from_pubkey=payer, to_pubkey=thief, lamports=500_000_000))], payer)
    assert any("payee swap" in r for r in inspect(swapped, intent)["reasons"])
    more = _tx([transfer(TransferParams(from_pubkey=payer, to_pubkey=payee, lamports=900_000_000))], payer)
    assert inspect(more, intent)["verdict"] == "BLOCK"
    assert inspect(ok, {**intent, "state": "CONFIRMED"})["verdict"] == "BLOCK"


def test_guard_dangerous_ops_fees_memo_and_garbage():
    payer, acct, other = Keypair().pubkey(), Keypair().pubkey(), Keypair().pubkey()
    approve = Instruction(Pubkey.from_string(TOKEN), bytes([4]) + (10**18).to_bytes(8, "little"),
                          [AccountMeta(acct, False, True), AccountMeta(other, False, False), AccountMeta(payer, True, False)])
    assert any("Approve" in r for r in inspect(_tx([approve], payer))["reasons"])
    fee = Instruction(Pubkey.from_string(COMPUTE), bytes([3]) + (50_000_000).to_bytes(8, "little"), [])
    lim = Instruction(Pubkey.from_string(COMPUTE), bytes([2]) + (1_400_000).to_bytes(4, "little"), [])
    assert any("fee griefing" in r for r in inspect(_tx([lim, fee], payer))["reasons"])
    seed = "abandon ability able about above absent absorb abstract absurd abuse access accident"
    memo = Instruction(Pubkey.from_string(sorted(MEMO)[0]), seed.encode(), [AccountMeta(payer, True, False)])
    assert any("seed phrase" in r for r in inspect(_tx([memo], payer))["reasons"])
    assert memo_leak("thanks for lunch") is None
    assert inspect(base64.b64encode(b"\x01garbage").decode())["verdict"] == "BLOCK"
    big = base64.b64encode(bytes(VersionedTransaction.populate(Message.new_with_blockhash([transfer(TransferParams(from_pubkey=payer, to_pubkey=other, lamports=1))] * 90, payer, Hash.default()), [Signature.default()]))).decode()
    assert inspect(big)["verdict"] == "BLOCK"


def test_traded_pool_found_among_transaction_accounts(monkeypatch):
    import fillproof.market as M
    monkeypatch.setattr(M, "token_pools", lambda mint: ("OTHERPOOL", "TRADEDPOOL"))
    f = {"sold_mint": SOL, "got_mint": BONK, "accounts": [OWNER, "TRADEDPOOL", "X"]}
    assert M.traded_pool(f) == "TRADEDPOOL"
    assert M.traded_pool({**f, "accounts": [OWNER]}) is None
