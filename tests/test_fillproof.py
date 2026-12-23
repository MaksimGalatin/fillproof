# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""FillProof без сети: сделки, отчёт, подпись, постквантовое шифрование, намерения, побайтовая охрана."""
import base64
import json
import subprocess
import sys
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidTag
from solders.hash import Hash
from solders.instruction import AccountMeta, Instruction
from solders.keypair import Keypair
from solders.message import Message, MessageV0
from solders.pubkey import Pubkey
from solders.signature import Signature
from solders.system_program import AssignParams, TransferParams, assign, transfer
from solders.transaction import VersionedTransaction

from fillproof import proof as P
from fillproof.audit import audit_wallet, price_fill
from fillproof.fills import SOL, as_fill, owner_deltas
from fillproof.guard import ATA, COMPUTE, MEMO, TOKEN, inspect, memo_leak, token_account
from fillproof.ledger import Ledger
from fillproof.pqseal import keygen, open_sealed, public_part, seal

ROOT = Path(__file__).resolve().parents[1]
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


def _signed(to, lamports, who, blockhash=None):
    msg = Message.new_with_blockhash([transfer(TransferParams(from_pubkey=who.pubkey(), to_pubkey=to, lamports=lamports))], who.pubkey(), blockhash or Hash.default())
    return base64.b64encode(bytes(VersionedTransaction(msg, [who]))).decode()


def test_two_phase_intents_and_velocity():
    t = [1000.0]; who, shop, thief = Keypair(), Keypair().pubkey(), Keypair().pubkey()
    L = Ledger(max_usd_per_hour=500, clock=lambda: t[0])
    a = L.reserve(str(shop), "SOL", 1.0, 150.0, ttl_s=60)
    assert a["state"] == "RESERVED"
    for fake in ("S1", _signed(thief, 10**9, who), _signed(shop, 2 * 10**9, who), _tx([transfer(TransferParams(from_pubkey=who.pubkey(), to_pubkey=shop, lamports=10**9))], who.pubkey())):
        with pytest.raises(PermissionError):      # строка, чужой получатель, лишняя сумма, без подписи
            L.confirm(a["id"], fake)
    good = _signed(shop, 10**9, who)
    assert L.confirm(a["id"], good)["state"] == "CONFIRMED"
    with pytest.raises(PermissionError):
        L.confirm(a["id"], good)
    b = L.reserve(str(shop), "SOL", 1.0, 150.0, ttl_s=60)
    with pytest.raises(PermissionError):          # та же транзакция второе намерение не закрывает
        L.confirm(b["id"], good)
    t[0] += 120
    assert L.expire() == 1 and L.get(b["id"])["state"] == "EXPIRED"
    with pytest.raises(PermissionError):
        L.reserve(str(shop), "SOL", 3.0, 450.0)
    for amount, usd in ((1.0, -400.0), (float("nan"), 1.0), (1.0, float("inf")), (0, 1)):
        with pytest.raises(ValueError):           # отрицательная сумма освобождала бы лимит
            L.reserve(str(shop), "SOL", amount, usd)


def test_velocity_limit_holds_across_processes(tmp_path):
    """Восемь процессов разом занимают по $100 при пределе $300: пройти должны ровно трое."""
    code = ("import sys;from fillproof.ledger import Ledger\n"
            "try: Ledger(sys.argv[1], max_usd_per_hour=300).reserve('P','SOL',1,100); print('ok')\n"
            "except PermissionError: print('limit')")
    db = str(tmp_path / "i.db"); Ledger(db)
    run = [subprocess.Popen([sys.executable, "-c", code, db], stdout=subprocess.PIPE, text=True, cwd=ROOT) for _ in range(8)]
    said = [p.communicate(timeout=60)[0].strip() for p in run]
    assert said.count("ok") == 3 and said.count("limit") == 5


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


def test_guard_other_asset_assign_and_wrong_mint():
    payer, payee, thief, mint, usdc = (Keypair().pubkey() for _ in range(5))
    sol_intent = {"state": "RESERVED", "payee": str(payee), "mint": "SOL", "amount": 1.0}
    # оплата SOL по счёту, а в той же транзакции токены уходят вору: раньше не ловилось
    pay = transfer(TransferParams(from_pubkey=payer, to_pubkey=payee, lamports=1_000_000_000))
    steal = Instruction(Pubkey.from_string(TOKEN), bytes([3]) + (10**9).to_bytes(8, "little"),
                        [AccountMeta(mint, False, True), AccountMeta(thief, False, True), AccountMeta(payer, True, False)])
    r = inspect(_tx([pay, steal], payer), sol_intent)
    assert r["verdict"] == "BLOCK" and any("also moves tokens" in x for x in r["reasons"])
    # только токены вору, ни одного лампорта продавцу
    r = inspect(_tx([steal], payer), sol_intent)
    assert r["verdict"] == "BLOCK" and any("does not pay this intent" in x for x in r["reasons"])
    # смена владельца кошелька
    r = inspect(_tx([assign(AssignParams(pubkey=payer, owner=thief))], payer))
    assert r["verdict"] == "BLOCK" and any("Assign" in x for x in r["reasons"])
    # TransferChecked другого минта при токенном счёте
    tc = Instruction(Pubkey.from_string(TOKEN), bytes([12]) + (5_000_000).to_bytes(8, "little") + bytes([6]),
                     [AccountMeta(mint, False, True), AccountMeta(usdc, False, False), AccountMeta(payee, False, True), AccountMeta(payer, True, False)])
    tok_intent = {"state": "RESERVED", "payee": str(payee), "mint": str(Keypair().pubkey()), "amount": 5.0}
    r = inspect(_tx([tc], payer), tok_intent)
    assert any("wrong token" in x for x in r["reasons"])
    assert inspect(_tx([tc], payer), {**tok_intent, "mint": str(usdc)})["verdict"] == "ALLOW"
    # пустая транзакция против счёта — пауза, а не «можно»
    memo = Instruction(Pubkey.from_string(sorted(MEMO)[0]), b"hello", [AccountMeta(payer, True, False)])
    assert inspect(_tx([memo], payer), sol_intent)["verdict"] == "HOLD"


def test_guard_durable_nonce_and_lookup_free_canonical():
    payer, nonce, auth = Keypair().pubkey(), Keypair().pubkey(), Keypair().pubkey()
    adv = Instruction(Pubkey.from_string("11111111111111111111111111111111"), (4).to_bytes(4, "little"),
                      [AccountMeta(nonce, False, True), AccountMeta(Pubkey.from_string("SysvarRecentB1ockHashes11111111111111111111"), False, False), AccountMeta(auth, True, False)])
    r = inspect(_tx([adv], payer))
    assert r["verdict"] == "HOLD" and any("durable nonce" in x for x in r["reasons"])
    ok = inspect(_tx([transfer(TransferParams(from_pubkey=payer, to_pubkey=auth, lamports=1))], payer))
    assert ok["verdict"] == "ALLOW" and ok["lookup_tables"] == 0 and ok["size_bytes"] <= 1232


def test_guard_does_not_allow_what_it_cannot_read():
    payer, shop, mint, src = (Keypair().pubkey() for _ in range(4))
    pay = transfer(TransferParams(from_pubkey=payer, to_pubkey=shop, lamports=10**9))
    sol = {"state": "RESERVED", "payee": str(shop), "mint": "SOL", "amount": 1.0}
    unknown = Instruction(Keypair().pubkey(), b"\x01\x02", [AccountMeta(payer, True, True)])
    assert inspect(_tx([pay, unknown], payer), sol)["verdict"] == "BLOCK"
    assert inspect(_tx([unknown], payer))["verdict"] == "HOLD"
    assert inspect(_tx([pay, unknown], payer), sol, {"allow_programs": [str(unknown.program_id)]})["verdict"] == "ALLOW"
    for op in (0, 3, 5, 6, 7, 8, 99):      # команды System, которых охрана не знает или которые увозят SOL
        ix = Instruction(Pubkey.from_string("11111111111111111111111111111111"), op.to_bytes(4, "little") + (10**9).to_bytes(8, "little"), [AccountMeta(payer, True, True), AccountMeta(src, False, True)])
        assert inspect(_tx([pay, ix], payer), sol)["verdict"] == "BLOCK", op
    for data in (b"", bytes([20]), bytes([26, 0]), bytes([200])):
        assert inspect(_tx([pay, Instruction(Pubkey.from_string(TOKEN), data, [AccountMeta(src, False, True)])], payer), sol)["verdict"] == "BLOCK", data
    # обрезанные команды — отказ, а не падение
    assert inspect(_tx([Instruction(Pubkey.from_string(TOKEN), bytes([3]) + (1).to_bytes(8, "little"), [])], payer), sol)["verdict"] == "BLOCK"
    assert inspect("это не base64")["verdict"] == "BLOCK"


def test_guard_token_payment_needs_mint_and_the_sellers_account():
    payer, shop, mint, src, stranger = (Keypair().pubkey() for _ in range(5))
    ata = Pubkey.from_string(token_account(str(shop), str(mint), TOKEN))
    want = {"state": "RESERVED", "payee": str(shop), "mint": str(mint), "amount": 5.0}
    def checked(to):
        return Instruction(Pubkey.from_string(TOKEN), bytes([12]) + (5_000_000).to_bytes(8, "little") + bytes([6]),
                           [AccountMeta(src, False, True), AccountMeta(mint, False, False), AccountMeta(to, False, True), AccountMeta(payer, True, False)])
    create = Instruction(Pubkey.from_string(ATA), bytes([1]), [AccountMeta(payer, True, True), AccountMeta(ata, False, True)])
    assert inspect(_tx([create, checked(ata)], payer), want)["verdict"] == "ALLOW"
    assert any("payee swap" in r for r in inspect(_tx([checked(stranger)], payer), want)["reasons"])
    plain = Instruction(Pubkey.from_string(TOKEN), bytes([3]) + (5).to_bytes(8, "little"), [AccountMeta(src, False, True), AccountMeta(ata, False, True), AccountMeta(payer, True, False)])
    assert any("does not name the token" in r for r in inspect(_tx([plain], payer), want)["reasons"])


def test_guard_rejects_broken_or_expired_intent():
    payer, shop = Keypair().pubkey(), Keypair().pubkey()
    tx = _tx([transfer(TransferParams(from_pubkey=payer, to_pubkey=shop, lamports=10**9))], payer)
    sol = {"state": "RESERVED", "payee": str(shop), "mint": "SOL", "amount": 1.0}
    assert inspect(tx, sol)["verdict"] == "ALLOW"
    for bad in ({"amount": float("nan")}, {"amount": None}, {"amount": -1}, {"amount": "1e999"}, {"expires": 1.0}):
        assert inspect(tx, {**sol, **bad})["verdict"] == "BLOCK", bad


def test_cli_reserve_guard_confirm(tmp_path, capsys):
    from fillproof.cli import main
    who, shop, db = Keypair(), Keypair().pubkey(), str(tmp_path / "book.db")
    assert main(["reserve", str(shop), "SOL", "1", "150", "--ledger", db]) == 0
    iid = json.loads(capsys.readouterr().out)["id"]; tx = _signed(shop, 10**9, who)
    assert main(["guard", tx, "--ledger", db, "--intent-id", iid]) == 0
    assert main(["guard", _signed(who.pubkey(), 10**9, who), "--ledger", db, "--intent-id", iid]) == 2
    assert main(["confirm", iid, tx, "--ledger", db]) == 0 and main(["confirm", iid, tx, "--ledger", db]) == 2
    assert main(["guard", tx, "--ledger", db, "--intent-id", iid]) == 2 and main(["guard", tx, "--ledger", db, "--intent-id", "no-such"]) == 2
