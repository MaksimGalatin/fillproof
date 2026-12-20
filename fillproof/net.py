# SPDX-License-Identifier: MIT
"""Сеть: Solana RPC и GeckoTerminal (onchain-данные CoinGecko) с терпеливым повтором при 429 и кешем."""
from __future__ import annotations

import ipaddress
import json
import os
import socket
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

GT = "https://api.geckoterminal.com/api/v2"
CG = "https://api.coingecko.com/api/v3"
RPC = os.environ.get("SOLANA_RPC_URL", "https://api.mainnet-beta.solana.com")
UA = {"User-Agent": "fillproof/1.0 (+https://github.com/MaksimGalatin/fillproof)", "Accept": "application/json"}
_CACHE: dict[str, Any] = {}
PROVENANCE: list[dict[str, Any]] = []


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, val in pairs:
        if key in obj:
            raise ValueError(f"Duplicate JSON key: {key!r}")
        obj[key] = val
    return obj


def _reject_nonfinite(token: str) -> Any:
    raise ValueError(f"Non-finite JSON constant: {token!r}")


def decode_json_strict(raw: str | bytes) -> Any:
    text = raw.decode("utf-8") if isinstance(raw, (bytes, bytearray)) else raw
    return json.loads(text, object_pairs_hook=_reject_duplicate_keys, parse_constant=_reject_nonfinite)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(newurl, code, f"Redirect blocked ({code})", headers, fp)


_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())


def _is_forbidden_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        return _is_forbidden_ip(ip.ipv4_mapped)
    return (
        ip.is_private or ip.is_loopback or ip.is_link_local
        or ip.is_reserved or ip.is_multicast or ip.is_unspecified
    )


def _validate_url(url: str) -> None:
    u = urllib.parse.urlparse(url.strip())
    scheme = u.scheme.lower()
    host = (u.hostname or "").lower()
    if scheme == "https":
        if not host or host in ("localhost", "localhost.localdomain") or host.endswith((".local", ".internal")):
            raise ValueError(f"Unsafe host in URL: {url!r}")
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            for info in socket.getaddrinfo(host, u.port or 443, proto=socket.IPPROTO_TCP):
                resolved = ipaddress.ip_address(info[4][0].split("%", 1)[0])
                if _is_forbidden_ip(resolved):
                    raise ValueError(f"Forbidden resolved IP for {host}: {resolved}")
            return
        if _is_forbidden_ip(ip):
            raise ValueError(f"Forbidden IP in URL: {host}")
        return
    if scheme == "http" and host in ("127.0.0.1", "localhost", "::1"):
        return
    raise ValueError(f"Unsafe URL scheme or host: {url!r}")


def safe_urlopen(url_or_req: str | urllib.request.Request, *, timeout: float = 30.0):
    target = url_or_req.full_url if isinstance(url_or_req, urllib.request.Request) else str(url_or_req)
    _validate_url(target)
    return _OPENER.open(url_or_req, timeout=timeout)


def get_json(url: str, tries: int = 4, pause: float = 6.0, cache: bool = True) -> Any:
    if cache and url in _CACHE:
        return _CACHE[url]
    for i in range(tries):
        try:
            with safe_urlopen(urllib.request.Request(url, headers=UA), timeout=30) as r:
                d = decode_json_strict(r.read())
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
            with safe_urlopen(rq, timeout=30) as r:
                d = decode_json_strict(r.read())
            if "error" in d:
                raise RuntimeError(f"RPC {method}: {d['error']}")
            return d.get("result")
        except urllib.error.HTTPError as e:
            if e.code == 429 and i < tries - 1:
                time.sleep(3 * (i + 1))
                continue
            raise
