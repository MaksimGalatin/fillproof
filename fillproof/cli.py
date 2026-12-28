# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""fillproof — командная строка.
    fillproof audit <wallet> [--limit 20] [--seal recipient_public.json]   отчёт о качестве исполнения (подписан; можно зашифровать)
    fillproof guard <tx_base64> [--intent intent.json | --ledger f.db --intent-id ID]   охрана перед подписью
    fillproof reserve <payee> <mint|SOL> <amount> <usd> --ledger f.db      занять намерение и лимит расхода
    fillproof confirm <intent id> <signed tx base64> --ledger f.db         закрыть намерение подписанной транзакцией
    fillproof keygen <out.json>                                            ключи получателя (X25519 + ML-KEM-1024)
    fillproof open <sealed.json> <keys.json>                               расшифровать отчёт
    fillproof verify <report.json>                                         проверить подпись Ed25519 + ML-DSA-87
    fillproof study [--pools 12] [--per-pool 6]                            исследование: скрытые потери на длинном хвосте"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path


def main(argv=None) -> int:
    sys.stdout.reconfigure(encoding="utf-8")
    ap = argparse.ArgumentParser(prog="fillproof", description="Execution quality and pre-sign guard for Solana. Data provided by CoinGecko · On-chain data provided by GeckoTerminal.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("audit"); a.add_argument("wallet"); a.add_argument("--limit", type=int, default=20); a.add_argument("--seal")
    g = sub.add_parser("guard"); g.add_argument("tx"); g.add_argument("--intent"); g.add_argument("--ledger"); g.add_argument("--intent-id")
    e = sub.add_parser("reserve"); e.add_argument("payee"); e.add_argument("mint"); e.add_argument("amount", type=float); e.add_argument("usd", type=float)
    e.add_argument("--ledger", required=True); e.add_argument("--ttl", type=int, default=300); e.add_argument("--max-usd-per-hour", type=float, default=1000.0)
    c = sub.add_parser("confirm"); c.add_argument("id"); c.add_argument("tx"); c.add_argument("--ledger", required=True)
    k = sub.add_parser("keygen"); k.add_argument("out")
    o = sub.add_parser("open"); o.add_argument("sealed"); o.add_argument("keys")
    v = sub.add_parser("verify"); v.add_argument("file"); v.add_argument("--trusted", action="append", default=[], metavar="FINGERPRINT")
    s = sub.add_parser("study"); s.add_argument("--pools", type=int, default=12); s.add_argument("--per-pool", type=int, default=6); s.add_argument("--snapshot")
    x = ap.parse_args(argv)
    if x.cmd == "audit":
        from .audit import audit_wallet
        r = audit_wallet(x.wallet, x.limit)
        if x.seal:
            from .net import decode_json_strict
            from .pqseal import seal
            print(json.dumps(seal(r, decode_json_strict(Path(x.seal).read_text(encoding="utf-8")), b"fillproof-report"), indent=1))
        else:
            print(json.dumps(r, ensure_ascii=False, indent=1))
        return 0
    if x.cmd == "guard":
        from .guard import inspect
        from .net import decode_json_strict
        intent = decode_json_strict(Path(x.intent).read_text(encoding="utf-8")) if x.intent else None
        if x.ledger or x.intent_id:
            if not (x.ledger and x.intent_id) or x.intent:
                ap.error("use either --intent FILE, or --ledger FILE together with --intent-id ID")
            from .ledger import Ledger
            book = Ledger(x.ledger); book.expire()
            intent = book.get(x.intent_id) or {"state": "UNKNOWN", "payee": "", "mint": "SOL", "amount": None}
        r = inspect(x.tx, intent)
        print(json.dumps(r, ensure_ascii=False, indent=1))
        return {"ALLOW": 0, "HOLD": 1}.get(r["verdict"], 2)
    if x.cmd in ("reserve", "confirm"):
        from .ledger import Ledger
        try:
            r = Ledger(x.ledger, max_usd_per_hour=x.max_usd_per_hour).reserve(x.payee, x.mint, x.amount, x.usd, x.ttl) if x.cmd == "reserve" else Ledger(x.ledger).confirm(x.id, x.tx)
        except (PermissionError, ValueError, KeyError) as e:
            print(json.dumps({"ok": False, "reason": str(e.args[0] if e.args else e)}, ensure_ascii=False, indent=1))
            return 2
        print(json.dumps(r, ensure_ascii=False, indent=1))
        return 0
    if x.cmd == "keygen":
        from .pqseal import _write_private, keygen, public_part
        keys = keygen(); _write_private(Path(x.out), json.dumps(keys, indent=1))
        pub = Path(x.out).with_suffix(".public.json"); pub.write_text(json.dumps(public_part(keys), indent=1), encoding="utf-8")
        print(f"private keys: {x.out} (keep secret) · public keys: {pub}")
        return 0
    if x.cmd == "open":
        from .net import decode_json_strict
        from .pqseal import open_sealed
        print(open_sealed(decode_json_strict(Path(x.sealed).read_text(encoding="utf-8")), decode_json_strict(Path(x.keys).read_text(encoding="utf-8"))).decode())
        return 0
    if x.cmd == "verify":
        from . import proof as P
        from .net import decode_json_strict
        r = P.check(decode_json_strict(Path(x.file).read_text(encoding="utf-8")), x.trusted)
        print("receipt valid" if r["valid"] else "receipt INVALID")
        print(f"content unchanged: {'yes' if r['integrity'] else 'NO'}\nsignatures: {r['profile']}\nsigned by: {r['signer']}"
              f"\nkey fingerprint: {r['fingerprint'] or '-'}\n{r['reason']}")
        return 0 if r["valid"] else 1
    if x.cmd == "study":
        from .net import decode_json_strict
        from .study import run
        snap = decode_json_strict(Path(x.snapshot).read_text(encoding="utf-8")) if x.snapshot else None
        if snap:
            rows = sorted(snap["new_token_rows"], key=lambda r: -(r.get("volume_24h_usd") or 0))[:x.pools]
            pools = [{"pool": r["pool"], "liquidity_usd": r["reserve_usd"]} for r in rows]
        else:
            from . import net
            d = net.get_json(f"{net.GT}/networks/solana/trending_pools?page=1") or {}
            pools = [{"pool": p["attributes"]["address"], "liquidity_usd": float(p["attributes"].get("reserve_in_usd") or 0)} for p in d.get("data", [])[:x.pools]]
        r = run(pools, x.per_pool)
        print(json.dumps(r, ensure_ascii=False, indent=1))
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
