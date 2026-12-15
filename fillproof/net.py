# SPDX-License-Identifier: MIT
"""Сеть: Solana RPC и GeckoTerminal (onchain-данные CoinGecko) с терпеливым повтором при 429 и кешем."""
from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.request
from typing import Any

GT = "https://api.geckoterminal.com/api/v2"
CG = "https://api.coingecko.com/api/v3"
RPC = os.environ.get("SOLANA_RPC_URL", "https://api.mainnet-beta.solana.com")
UA = {"User-Agent": "fillproof/1.0 (+https://github.com/MaksimGalatin/fillproof)", "Accept": "application/json"}
_CACHE: dict[str, Any] = {}
PROVENANCE: list[dict[str, Any]] = []


def get_json(url: str, tries: int = 4, pause: float = 6.0, cache: bool = True) -> Any:
    if cache and url in _CACHE:
        return _CACHE[url]
    for i in range(tries):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=30) as r:
                d = json.loads(r.read())
            PROVENANCE.append({"url": url, "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())})
            if cache:
                _CACHE[url] = d
            return d
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return None
            if e.code == 429 and i < tries - 1:
                time.sleep(pause * (i + 1))
                continue
            raise
    return None


def rpc(method: str, params: list, tries: int = 4) -> Any:
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    for i in range(tries):
        try:
            rq = urllib.request.Request(RPC, data=body, headers={**UA, "Content-Type": "application/json"})
            with urllib.request.urlopen(rq, timeout=30) as r:
                d = json.loads(r.read())
            if "error" in d:
                raise RuntimeError(f"RPC {method}: {d['error']}")
            return d.get("result")
        except urllib.error.HTTPError as e:
            if e.code == 429 and i < tries - 1:
                time.sleep(3 * (i + 1))
                continue
            raise
