# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Подпись: цела ли квитанция, обе ли подписи на месте и чей это ключ — три разных ответа."""
import base64
import hashlib
import json
from pathlib import Path

from fillproof import proof as P
from fillproof.cli import main

ROOT = Path(__file__).resolve().parents[1]


def _signed(monkeypatch, seed: str) -> dict:
    monkeypatch.setenv("FILLPROOF_SIGNING_SEED_HEX", seed)
    body = {"verdict": "ALLOW", "n": 1}
    body["receipt"] = P.sign(body)
    return body


def test_published_fingerprint_matches_the_key_file():
    k = json.loads((ROOT / "keys" / "PUBLIC_KEYS.json").read_text(encoding="utf-8"))
    fp = hashlib.sha256(bytes.fromhex(k["ed25519_public"]) + base64.b64decode(k["pq_public_b64"])).hexdigest()
    assert list(P.PUBLISHED_SIGNERS) == [fp]


def test_forgery_with_a_strangers_key_is_not_valid(monkeypatch):
    forged = _signed(monkeypatch, "11" * 32)          # правильно подписано, но чужим ключом
    monkeypatch.setenv("FILLPROOF_SIGNING_SEED_HEX", "22" * 32)
    c = P.check(forged)
    assert c["integrity"] and c["signer"] == "unknown" and not c["valid"] and not P.verify(forged)
    assert P.verify(forged, [c["fingerprint"]])       # доверие называет владелец, а не сама квитанция


def test_dropping_the_post_quantum_part_is_not_valid(monkeypatch):
    r = _signed(monkeypatch, "33" * 32)
    assert P.verify(r)
    r["receipt"] = {k: v for k, v in r["receipt"].items() if not k.startswith("pq_")}
    c = P.check(r)
    assert c["integrity"] and c["profile"] == "ed25519 only" and not c["valid"]


def test_checking_does_not_create_a_key(monkeypatch, tmp_path):
    forged = _signed(monkeypatch, "44" * 32)
    monkeypatch.delenv("FILLPROOF_SIGNING_SEED_HEX")
    monkeypatch.setattr(P, "KEY_FILE", tmp_path / "k" / "signing_seed")
    assert not P.verify(forged) and not P.KEY_FILE.exists()
    for junk in ({}, {"receipt": 1}, {"receipt": {}}, {"receipt": {"sha256": P.hashlib.sha256(P.canonical({})).hexdigest()}}):
        assert not P.verify(junk)


def test_cli_verify_names_the_signer(monkeypatch, tmp_path, capsys):
    f = tmp_path / "r.json"
    f.write_text(json.dumps(_signed(monkeypatch, "55" * 32)), encoding="utf-8")
    assert main(["verify", str(f)]) == 0 and "this computer" in capsys.readouterr().out
    monkeypatch.setenv("FILLPROOF_SIGNING_SEED_HEX", "66" * 32)
    assert main(["verify", str(f)]) == 1
    out = capsys.readouterr().out
    assert "receipt INVALID" in out and "content unchanged: yes" in out and "signed by: unknown" in out
    fp = P.fingerprint(json.loads(f.read_text(encoding="utf-8"))["receipt"])
    assert main(["verify", str(f), "--trusted", fp]) == 0
