# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Постквантовое шифрование отчётов: гибрид X25519 + ML-KEM-1024 (FIPS 203) → HKDF-SHA256 → AES-256-GCM.

Зачем. Отчёт о сделках раскрывает стратегию трейдера. Зашифрованный сегодня классикой, он может быть записан
и расшифрован завтра квантовым компьютером («собери сейчас, расшифруй потом», HNDL). Гибрид держится, пока
не сломаны ОБЕ схемы: X25519 (классическая) и ML-KEM-1024 (постквантовая, NIST FIPS 203).
Формат конверта — JSON: версия, эфемерный X25519, шифротекст ML-KEM, nonce, шифротекст AES-GCM (base64)."""
from __future__ import annotations

import base64
import json
import os
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import mlkem, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

VERSION = "x25519+ML-KEM-1024/HKDF-SHA256/AES-256-GCM v1"
b64, unb64 = (lambda b: base64.b64encode(b).decode()), base64.b64decode
RAW = dict(encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw)


def _write_private(path: Path, text: str) -> None:
    """Private keys are readable by their owner only, from the moment the file appears."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        if os.name == "posix":      # an older file may have wider rights
            os.fchmod(f.fileno(), 0o600)
        f.write(text)


def keygen() -> dict[str, str]:
    """Новая пара ключей получателя. Секретную часть хранит только получатель."""
    seed = os.urandom(64)   # ML-KEM хранится семенем (64 байта, FIPS 203), ключ выводится из него
    xk, kk = x25519.X25519PrivateKey.generate(), mlkem.MLKEM1024PrivateKey.from_seed_bytes(seed)
    return {"x25519_private": b64(xk.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())),
            "mlkem1024_seed": b64(seed),
            "x25519_public": b64(xk.public_key().public_bytes(**RAW)),
            "mlkem1024_public": b64(kk.public_key().public_bytes(**RAW))}


def public_part(keys: dict[str, str]) -> dict[str, str]:
    return {k: v for k, v in keys.items() if k.endswith("_public")}


def _kdf(ss_x: bytes, ss_k: bytes, context: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"pqseal v1|" + context).derive(ss_x + ss_k)


def seal(data: bytes | dict[str, Any], recipient_public: dict[str, str], aad: bytes = b"") -> dict[str, str]:
    if isinstance(data, dict):
        data = json.dumps(data, ensure_ascii=False, sort_keys=True).encode()
    eph = x25519.X25519PrivateKey.generate()
    ss_x = eph.exchange(x25519.X25519PublicKey.from_public_bytes(unb64(recipient_public["x25519_public"])))
    ss_k, ct_k = mlkem.MLKEM1024PublicKey.from_public_bytes(unb64(recipient_public["mlkem1024_public"])).encapsulate()
    eph_pub = eph.public_key().public_bytes(**RAW)
    key = _kdf(ss_x, ss_k, eph_pub + ct_k)
    nonce = os.urandom(12)
    return {"v": VERSION, "eph_x25519": b64(eph_pub), "mlkem_ct": b64(ct_k), "nonce": b64(nonce), "aad": b64(aad),
            "ct": b64(AESGCM(key).encrypt(nonce, data, aad))}


def open_sealed(env: dict[str, str], recipient_keys: dict[str, str]) -> bytes:
    """Расшифровка. Любая подмена конверта (шифротекст, ML-KEM, эфемерный ключ, aad) — исключение InvalidTag."""
    if env.get("v") != VERSION:
        raise ValueError("unknown envelope version")
    xk = x25519.X25519PrivateKey.from_private_bytes(unb64(recipient_keys["x25519_private"]))
    kk = mlkem.MLKEM1024PrivateKey.from_seed_bytes(unb64(recipient_keys["mlkem1024_seed"]))
    eph_pub, ct_k = unb64(env["eph_x25519"]), unb64(env["mlkem_ct"])
    key = _kdf(xk.exchange(x25519.X25519PublicKey.from_public_bytes(eph_pub)), kk.decapsulate(ct_k), eph_pub + ct_k)
    return AESGCM(key).decrypt(unb64(env["nonce"]), unb64(env["ct"]), unb64(env.get("aad", "")))


def _reject_duplicate_keys(pairs):
    obj = {}
    for key, val in pairs:
        if key in obj:
            raise ValueError(f"Duplicate JSON key: {key!r}")
        obj[key] = val
    return obj


def _reject_nonfinite(token):
    raise ValueError(f"Non-finite JSON constant: {token!r}")


def _decode_json_strict(raw: str):
    return json.loads(raw, object_pairs_hook=_reject_duplicate_keys, parse_constant=_reject_nonfinite)


def main(argv=None) -> int:
    """python -m <пакет>.pqseal keygen keys.json | seal file.json recipient.public.json > sealed.json | open sealed.json keys.json"""
    import sys
    from pathlib import Path
    a = list(sys.argv[1:] if argv is None else argv)
    sys.stdout.reconfigure(encoding="utf-8")
    if a[:1] == ["keygen"] and len(a) == 2:
        k = keygen(); _write_private(Path(a[1]), json.dumps(k, indent=1))
        pub = Path(a[1]).with_suffix(".public.json"); pub.write_text(json.dumps(public_part(k), indent=1), encoding="utf-8")
        print(f"private: {a[1]} (keep it secret) · public: {pub}")
        return 0
    if a[:1] == ["seal"] and len(a) == 3:
        print(json.dumps(seal(Path(a[1]).read_bytes(), _decode_json_strict(Path(a[2]).read_text(encoding="utf-8")), Path(a[1]).name.encode()), indent=1))
        return 0
    if a[:1] == ["open"] and len(a) == 3:
        sys.stdout.buffer.write(open_sealed(_decode_json_strict(Path(a[1]).read_text(encoding="utf-8")), _decode_json_strict(Path(a[2]).read_text(encoding="utf-8"))))
        return 0
    print(main.__doc__)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
