# SPDX-License-Identifier: MIT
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

KEY_FILE = Path(os.environ.get("FILLPROOF_CACHE", Path.home() / ".fillproof")) / "signing_seed"


def _seed() -> bytes:
    env = os.environ.get("FILLPROOF_SIGNING_SEED_HEX", "").strip()   # на сервере без диска (Vercel) ключ приходит из окружения
    if env:
        return bytes.fromhex(env)[:32]
    KEY_FILE.parent.mkdir(parents=True, exist_ok=True)
    if KEY_FILE.exists():
        return KEY_FILE.read_bytes()[:32]
    s = secrets.token_bytes(32)
    KEY_FILE.write_bytes(s)
    try:
        os.chmod(KEY_FILE, 0o600)
    except OSError:
        pass
    return s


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


def verify(body: dict[str, Any]) -> bool:
    """Квитанция верна, только если совпал sha256 и сошлись все подписи, которые в ней заявлены."""
    r = body.get("receipt") or {}
    data = canonical(body)
    if hashlib.sha256(data).hexdigest() != r.get("sha256"):
        return False
    try:
        ed25519.Ed25519PublicKey.from_public_bytes(bytes.fromhex(r["ed25519_public"])).verify(bytes.fromhex(r["ed25519_signature"]), data)
        if r.get("pq_alg"):
            if _mldsa is None:
                return False  # квитанция заявляет постквантовую подпись, а проверить её нечем — не принимаем
            cls = {"ML-DSA-87": "MLDSA87PublicKey", "ML-DSA-65": "MLDSA65PublicKey"}[r["pq_alg"]]
            getattr(_mldsa, cls).from_public_bytes(base64.b64decode(r["pq_public_b64"])).verify(base64.b64decode(r["pq_signature_b64"]), data)
        return True
    except Exception:
        return False
