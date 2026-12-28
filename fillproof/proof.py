# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Квитанция отчёта FillProof: sha256 канонического JSON + ГИБРИДНАЯ подпись Ed25519 и ML-DSA-87 (FIPS 204).

Зачем две подписи. Ed25519 — проверенный стандарт сегодня; ML-DSA-87 — постквантовая подпись NIST (FIPS 204),
устойчивая к будущему квантовому компьютеру. Квитанция действительна, только если сходятся ОБЕ:
чтобы подделать вердикт задним числом, нужно сломать и классическую, и постквантовую схему.
Ключ — один случайный 32-байтный секрет в ~/.fillproof/signing_seed (права 0600), обе пары выводятся из него.
Тот же способ, что в аудите PADAM NOCTURNE 0.9.5. Если ML-DSA недоступна (OpenSSL < 3.5) —
квитанция честно помечается "ed25519" без постквантовой части.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

try:
    from cryptography.hazmat.primitives.asymmetric import mldsa as _mldsa
except Exception:  # старый OpenSSL — без постквантовой части
    _mldsa = None

# Отпечаток опубликованных ключей (keys/PUBLIC_KEYS.json): sha256(открытый Ed25519 ‖ открытый ML-DSA-87).
# Он лежит в коде, а не берётся из квитанции: ключ внутри квитанции может вписать туда кто угодно.
PUBLISHED_SIGNERS = {"9306749da886d9235fad2df094aff186f4b537afec9148aab3ac7d768a985bce": "FillProof published key"}
KEY_FILE = Path(os.environ.get("FILLPROOF_CACHE", Path.home() / ".fillproof")) / "signing_seed"


def _save_new_key(path: Path, data: bytes) -> bytes:
    """Write a new key in one step and return the key that is now on disk.

    The file appears at its final name only when it is complete, so a second start never reads an empty key.
    If two programs start together, the first file stays and both use it.
    """
    beside = path.with_name(f".{path.name}.{secrets.token_hex(8)}.tmp")
    fd = os.open(beside, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        try:
            os.link(beside, path)
        except FileExistsError:
            pass
        except OSError:              # this disk has no hard links
            if not path.exists():
                os.replace(beside, path)
    finally:
        beside.unlink(missing_ok=True)
    return path.read_bytes()


def _read_key(path: Path) -> bytes:
    raw = path.read_bytes()
    if len(raw) < 32:   # an empty or cut file would give everyone the same weak key
        raise ValueError(f"{path} is damaged: a signing key needs 32 bytes. Move this file away and start again.")
    return raw[:32]


def _seed() -> bytes:
    env = os.environ.get("FILLPROOF_SIGNING_SEED_HEX", "").strip()   # на сервере без диска (Vercel) ключ приходит из окружения
    if env:
        seed = bytes.fromhex(env)
        if len(seed) < 32:   # короткий секрет молча давал бы слабый ключ
            raise ValueError("FILLPROOF_SIGNING_SEED_HEX must hold at least 32 bytes")
        return seed[:32]
    KEY_FILE.parent.mkdir(parents=True, exist_ok=True)
    if KEY_FILE.exists():
        return _read_key(KEY_FILE)
    return _save_new_key(KEY_FILE, secrets.token_bytes(32))[:32]


def _keys():
    s = _seed()
    ed = ed25519.Ed25519PrivateKey.from_private_bytes(hashlib.sha3_256(b"fillproof-ed25519-v1|" + s).digest())
    dsa, alg = None, "none"
    if _mldsa is not None and hasattr(_mldsa, "MLDSA87PrivateKey"):
        dsa, alg = _mldsa.MLDSA87PrivateKey.from_seed_bytes(hashlib.sha3_256(b"fillproof-mldsa87-v1|" + s).digest()), "ML-DSA-87"
    elif _mldsa is not None and hasattr(_mldsa, "MLDSA65PrivateKey"):
        dsa, alg = _mldsa.MLDSA65PrivateKey.from_seed_bytes(hashlib.sha3_256(b"fillproof-mldsa65-v1|" + s).digest()), "ML-DSA-65"
    return ed, dsa, alg


def canonical(body: dict[str, Any]) -> bytes:
    b = {k: v for k, v in body.items() if k != "receipt"}
    return json.dumps(b, sort_keys=True, ensure_ascii=False, separators=(",", ":"), default=str).encode("utf-8")


def _raw(pub) -> bytes:
    return pub.public_bytes(Encoding.Raw, PublicFormat.Raw)


def sign(body: dict[str, Any]) -> dict[str, str]:
    data = canonical(body)
    ed, dsa, alg = _keys()
    r = {"sha256": hashlib.sha256(data).hexdigest(),
         "scheme": f"ed25519+{alg}" if dsa else "ed25519",
         "ed25519_public": _raw(ed.public_key()).hex(),
         "ed25519_signature": ed.sign(data).hex()}
    if dsa:
        r["pq_alg"] = alg
        r["pq_public_b64"] = base64.b64encode(_raw(dsa.public_key())).decode()
        r["pq_signature_b64"] = base64.b64encode(dsa.sign(data)).decode()
    return r


def fingerprint(receipt: dict[str, Any]) -> str:
    """Отпечаток обеих открытых частей; без постквантовой части отпечаток не совпадёт ни с одним доверенным."""
    try:
        return hashlib.sha256(bytes.fromhex(receipt["ed25519_public"]) + base64.b64decode(receipt.get("pq_public_b64") or "")).hexdigest()
    except (KeyError, TypeError, ValueError):
        return ""


def _own_fingerprint() -> str:
    """Отпечаток ключа этого компьютера. Проверка чужой квитанции сама ключ не заводит."""
    if not os.environ.get("FILLPROOF_SIGNING_SEED_HEX", "").strip() and not KEY_FILE.exists():
        return ""
    ed, dsa, _alg = _keys()
    return hashlib.sha256(_raw(ed.public_key()) + (_raw(dsa.public_key()) if dsa else b"")).hexdigest()


def check(body: dict[str, Any], trusted: tuple[str, ...] | list[str] = ()) -> dict[str, Any]:
    """Три разных ответа, а не один: цела ли квитанция, обе ли подписи на месте, чей это ключ.

    Раньше проверялись только подписи ключами из самой квитанции: подписать подделку своим ключом мог любой,
    а убрав постквантовую часть, получить «верно» по одной классической подписи."""
    r = body.get("receipt") if isinstance(body, dict) else None
    out: dict[str, Any] = {"valid": False, "integrity": False, "profile": "none", "signer": "unknown", "fingerprint": "", "reason": "no receipt"}
    if not isinstance(r, dict):
        return out
    data = canonical(body)
    if hashlib.sha256(data).hexdigest() != r.get("sha256"):
        return {**out, "reason": "the content was changed after signing"}
    try:
        ed25519.Ed25519PublicKey.from_public_bytes(bytes.fromhex(r["ed25519_public"])).verify(bytes.fromhex(r["ed25519_signature"]), data)
        out["profile"] = "ed25519 only"
        if r.get("pq_alg") or r.get("pq_signature_b64") or r.get("pq_public_b64"):
            if _mldsa is None:
                return {**out, "reason": "ML-DSA is not available here, the post-quantum signature cannot be checked"}
            cls = {"ML-DSA-87": "MLDSA87PublicKey", "ML-DSA-65": "MLDSA65PublicKey"}[r["pq_alg"]]
            getattr(_mldsa, cls).from_public_bytes(base64.b64decode(r["pq_public_b64"])).verify(base64.b64decode(r["pq_signature_b64"]), data)
            out["profile"] = "ed25519+" + r["pq_alg"]
    except Exception:
        return {**out, "reason": "a signature does not match"}
    fp = fingerprint(r)
    out.update(integrity=True, fingerprint=fp)
    if fp in PUBLISHED_SIGNERS:
        out["signer"] = PUBLISHED_SIGNERS[fp]
    elif fp in {str(t).strip().lower() for t in trusted}:
        out["signer"] = "key you named as trusted"
    elif fp and fp == _own_fingerprint():
        out["signer"] = "this computer"
    if out["profile"] == "ed25519 only":
        out["reason"] = "only the classical signature is present: both are required"
    elif out["signer"] == "unknown":
        out["reason"] = "the signatures are correct, but the key is not ours and not one you trust"
    else:
        out.update(valid=True, reason="content, both signatures and the signer check out")
    return out


def verify(body: dict[str, Any], trusted: tuple[str, ...] | list[str] = ()) -> bool:
    """Верна целиком: содержимое цело, обе подписи сошлись, ключ доверенный. Подробности — в check()."""
    return bool(check(body, trusted)["valid"])
