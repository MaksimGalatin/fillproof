# SPDX-License-Identifier: MIT
"""Страница проекта (GitHub Pages) из подписанного файла исследования data/study.json. Числа берутся только оттуда."""
from __future__ import annotations

import html
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REPO = "https://github.com/MaksimGalatin/fillproof"
e = html.escape
CSS = """body{margin:0;background:#0b0f14;color:#e6edf3;font:16px/1.55 system-ui,-apple-system,Segoe UI,Roboto,sans-serif}
main{max-width:980px;margin:0 auto;padding:28px 18px}a{color:#7cc4ff}h1{font-size:34px;margin:.2em 0}h2{margin-top:1.6em}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:12px;margin:16px 0}.card{background:#121821;border:1px solid #2b3a4d;border-radius:12px;padding:14px}
.card b{font-size:28px;display:block}.mut{color:#9da7b3}table{border-collapse:collapse;width:100%;display:block;overflow-x:auto}td,th{border-bottom:1px solid #2b3a4d;padding:6px 8px;text-align:left}
pre{background:#121821;border:1px solid #2b3a4d;border-radius:8px;padding:12px;overflow-x:auto}code{overflow-wrap:anywhere}
.pqv button{cursor:pointer;margin:6px 8px 6px 0;padding:9px 14px;border-radius:8px;border:1px solid #2b3a4d;background:#121821;color:inherit;font:inherit;font-weight:600}.pqv-verdict.ok{color:#3fb950;font-weight:700}.pqv-verdict.bad{color:#f85149;font-weight:700}"""


def build(out: Path = ROOT / "docs") -> Path:
    s = json.loads((ROOT / "data" / "study.json").read_text(encoding="utf-8"))
    out.mkdir(exist_ok=True)
    (out / "data").mkdir(exist_ok=True)
    (out / "data" / "study.json").write_text(json.dumps(s, ensure_ascii=False), encoding="utf-8")
    body = {k: v for k, v in s.items() if k != "receipt"}
    (out / "data" / "study.canonical.json").write_bytes(json.dumps(body, sort_keys=True, ensure_ascii=False, separators=(",", ":"), default=str).encode())
    (out / "data" / "study.sig.json").write_text(json.dumps(s["receipt"]), encoding="utf-8")
    rows = lambda g: "".join(f"<tr><td>{e(k)}</td><td>{v['trades']}</td><td>{v['median_bps']:g} bps</td></tr>" for k, v in g.items())
    page = f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>FillProof — what your Solana trades really cost</title><meta name="description" content="Execution quality and a pre-sign guard for Solana trades, against the CoinGecko / GeckoTerminal market price of the same minute.">
<style>{CSS}</style></head><body><main>
<p class="mut">Data provided by <a href="https://www.coingecko.com">CoinGecko</a> · On-chain data provided by <a href="https://www.geckoterminal.com">GeckoTerminal</a></p>
<h1>FillProof</h1>
<p><b>What your Solana trades really cost, and a guard that stops a bad one before you sign.</b>
Every swap is priced against the market of the same minute on CoinGecko's on-chain data (GeckoTerminal), so slippage, venue fees and price impact show up as dollars, not as a feeling.
Reports are signed (Ed25519 + ML-DSA-87) and can be encrypted for one reader with ML-KEM-1024 + X25519, so a strategy stays private even against a future quantum computer.</p>
<h2>What trading the long tail costs right now</h2>
<p>We read the latest trades in {s['pools']} of the most active new Solana pools, took each transaction from Solana, and priced both sides at the typical price of that minute.</p>
<div class="cards"><div class="card"><b>{s['trades_priced']}</b>trades priced</div><div class="card"><b>{s['median_cost_bps'] if s['median_cost_bps'] is not None else '–'} bps</b>median hidden cost</div>
<div class="card"><b>{s['p90_cost_bps'] if s['p90_cost_bps'] is not None else '–'} bps</b>worst 10% pay at least</div><div class="card"><b>${s['total_hidden_cost_usd']:,.2f}</b>hidden cost on ${s['total_volume_usd']:,.2f} traded</div></div>
<h3>By pool liquidity</h3><table><thead><tr><th>pool liquidity</th><th>trades</th><th>median cost</th></tr></thead><tbody>{rows(s['by_pool_liquidity'])}</tbody></table>
<h3>By trade size</h3><table><thead><tr><th>trade size</th><th>trades</th><th>median cost</th></tr></thead><tbody>{rows(s['by_trade_size'])}</tbody></table>
<p>Self-check: a trade is kept only if its execution price lies inside the candle of its own minute (±3%). {s.get('trades_rejected_price_outside_own_candle', 0)} trades failed it and were not counted —
without this check, mis-identified owners and pools produce a false "30–48% cost" cluster.</p>
<p class="mut">Method: {e(s['method'])}. Taken {e(s['taken_at'])}. No wallet addresses are published: only grouped numbers. A negative cost means the trader got more than the minute's typical price (the price moved in their favour within the minute).</p>
<h2>Guard before you sign</h2>
<p><code>fillproof guard &lt;tx&gt; --intent intent.json</code> parses the transaction byte by byte and compares it with what you meant to do:</p>
<ul><li><b>format</b>: at most 1,232 bytes, canonical encoding, no duplicate accounts; address lookup tables flagged;</li>
<li><b>never-sign operations</b>: Approve, SetAuthority, CloseAccount, Burn, MintTo, Freeze — unless your policy allows them; System Assign, which hands a whole wallet to another program;</li>
<li><b>durable nonce</b>: a transaction that never expires can be held and sent later;</li>
<li><b>fee griefing</b>: a priority fee above your limit;</li>
<li><b>payee swap, overpay and a second asset</b>: every transfer against a live RESERVED intent — tokens slipped into a SOL payment, the wrong mint, or a transaction that does not pay the intent at all; RESERVED → CONFIRMED once, EXPIRED after its time; an hourly spending limit;</li>
<li><b>memo leaks</b>: a seed phrase (12+ BIP-39 words) or a private key written into a memo, public forever.</li></ul>
<h2>Run it</h2>
<pre><code>pip install git+{REPO}
fillproof audit &lt;your wallet&gt; --limit 20            # signed execution report
fillproof keygen me.json                              # X25519 + ML-KEM-1024 keys
fillproof audit &lt;your wallet&gt; --seal me.public.json  # report only you can open
fillproof open sealed.json me.json
fillproof guard &lt;base64 tx&gt; --intent intent.json
fillproof verify data/study.json</code></pre>
<h2>Check the signature in your browser</h2>
<div id="pqv" class="pqv"></div><script src="pqverify.js"></script>
<script>PQVerify.mount(document.getElementById("pqv"), {{canonical: "data/study.canonical.json", signature: "data/study.sig.json",
  pinned: "https://raw.githubusercontent.com/MaksimGalatin/fillproof/main/keys/PUBLIC_KEYS.json", pinnedLabel: "keys/PUBLIC_KEYS.json in the GitHub repository",
  fields: ["taken_at", "trades_priced", "median_cost_bps"]}});</script>
<footer class="mut"><p>Data provided by CoinGecko · On-chain data provided by GeckoTerminal · Solana JSON-RPC · Built by Maksim Galatin (CODE Eternal LLC) for the CoinGecko × Superteam Long Tail hackathon · <a href="{REPO}">source (MIT)</a></p></footer>
</main></body></html>"""
    (out / "index.html").write_text(page, encoding="utf-8")
    return out / "index.html"


if __name__ == "__main__":
    print(build())
