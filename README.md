# FillProof — what your Solana trades really cost

> **Commercial use is paid.** This project is free only for personal, non-commercial use. Any business use needs a paid written licence from CODE Eternal LLC, for example checking trades for clients, a fund or a trading desk. **Price: US$100 per month for one company.** Write to contact@codeofdigitaleternity.com with your company name and what you want to use it for. [Licence text](LICENSE)

[![tests](https://github.com/MaksimGalatin/fillproof/actions/workflows/tests.yml/badge.svg)](https://github.com/MaksimGalatin/fillproof/actions/workflows/tests.yml)

**Live page:** https://maksimgalatin.github.io/fillproof/ · **Track:** Trading & Financial Markets (CoinGecko × Superteam "Long Tail") · **License:** PolyForm Noncommercial 1.0.0

FillProof answers two questions a trader and a treasury ask every day:

1. **What did my trades really cost?** Every swap of a wallet is read from Solana and both sides are priced at the market of *the same minute* on CoinGecko's on-chain data (GeckoTerminal minute candles). The difference — slippage, venue fees, price impact — becomes dollars and basis points, per trade and in total.
2. **Should I sign this one?** Before signing, the transaction is parsed byte by byte and checked against what you meant to do: payee, amount, dangerous token operations, durable nonce, fee griefing, secrets leaked into a memo.

The numbers must be right and the risk visible, so every report is **signed** (Ed25519 + ML-DSA-87, FIPS 204) and can be **encrypted for one reader** with **X25519 + ML-KEM-1024 (FIPS 203) → AES-256-GCM**: a trading record stays private even against a future quantum computer ("harvest now, decrypt later").

<!-- STUDY:START -->
## What trading the long tail costs (signed study, 2026-12-15 02:09 UTC)

| measure | value |
|---|---|
| pools (most active new Solana pools) | 20 |
| trades priced | **31** |
| trades rejected by the self-check (execution price outside the same minute's candle) | 50 |
| median hidden cost | **144.4 bps** |
| worst 10% pay at least | 428.4 bps |
| hidden cost on volume | $14.28 on $872.42 |

The self-check matters: in the first run without it, trades whose owner or pool we had mis-identified produced a false "30–48 % cost" cluster. Every trade is now kept only if its execution price lies inside the candle of its own minute (±3 %). File: [`data/study.json`](data/study.json), signed Ed25519 + ML-DSA-87; `fillproof verify data/study.json`.
<!-- STUDY:END -->

## Screenshots

![the study: hidden cost of 31 trades](docs/screenshots/1_study.png)
![the pre-sign guard](docs/screenshots/2_guard.png)
![signature verified in the browser](docs/screenshots/3_verify_in_browser.png)

## How the CoinGecko API is used

- **GeckoTerminal (CoinGecko on-chain) `GET /networks/solana/tokens/{mint}/pools`** — the token's top pool, the reference market;
- **`GET /networks/solana/pools/{pool}/ohlcv/minute?token={mint}&currency=usd`** — the price of each side of a trade in USD at the minute of the trade (typical price (O+H+L+C)/4; SOL and stablecoins within 60 minutes, other tokens within 5 minutes, otherwise the trade is left unpriced — never guessed);
- **`GET /networks/solana/pools/{pool}/trades`** — the latest trades of a pool for the long-tail study;
- every output carries `"data_attribution": "Data provided by CoinGecko … · On-chain data provided by GeckoTerminal …"`.

## How Solana is used

- `getSignaturesForAddress` + `getTransaction` (jsonParsed, v0) — a wallet's swaps, from the owner's token and SOL balance changes (network fee excluded);
- the guard decodes `VersionedTransaction` / `MessageV0` with `solders`: size limit, canonical encoding, duplicate keys, address lookup tables, System, SPL Token, Token-2022, ComputeBudget and Memo instructions;
- two-phase payment intents (RESERVED → CONFIRMED / EXPIRED) and an hourly spending limit in SQLite, so a payee swap, an overpay, a second asset slipped into the same transaction (tokens leaving during a SOL payment), the wrong mint, a System Assign wallet drain or a replayed transaction is refused.

## Try it in the browser

[maksimgalatin.github.io/fillproof](https://maksimgalatin.github.io/fillproof/) has a cost calculator built on the study, seven sample transactions with the guard's recorded answers ([`data/guard_examples.json`](data/guard_examples.json), exact bytes included, checked by a test), and a signature check that runs in the page.

## Run it (about a minute)

```bash
pip install git+https://github.com/MaksimGalatin/fillproof
fillproof audit <your wallet> --limit 20              # signed execution report (JSON)
fillproof keygen me.json                              # X25519 + ML-KEM-1024 keys (me.public.json to share)
fillproof audit <your wallet> --seal me.public.json   # a report only you can open
fillproof open sealed.json me.json
fillproof guard <base64 tx> --intent intent.json      # ALLOW / HOLD / BLOCK with reasons
fillproof verify data/study.json                      # Ed25519 + ML-DSA-87 must both verify
python -m pytest -q                                   # 31 offline tests
```

`.env.example` lists the two optional settings (an RPC URL and a signing seed). No API key is needed.

## Limits, stated plainly

- Minute candles exist only for minutes with trades; a side without a candle close enough is not priced.
- On fast meme tokens the price moves inside a minute, so single trades can show a negative cost (the trader got more than the minute's typical price). Read the medians and groups, not single rows.
- The study publishes grouped numbers only — no wallet addresses.

## Built during the hackathon

Everything in this repository was written from 14 Dec 2026 for the CoinGecko × Superteam "Long Tail" hackathon. Built by Maksim Galatin (CODE Eternal LLC).

Data provided by [CoinGecko](https://www.coingecko.com) · On-chain data provided by [GeckoTerminal](https://www.geckoterminal.com)

## License

FillProof is source-available under the [PolyForm Noncommercial License 1.0.0](LICENSE). Personal use, research, teaching and testing are free. Commercial use needs a paid licence: contact@codeofdigitaleternity.com. Versions published before 23 December 2026 keep the MIT License. Data provided by CoinGecko.

> ⭐ **If `fillproof` helps your engineering or agent workflow, please [star this repository on GitHub](https://github.com/MaksimGalatin/fillproof)** — stars help developers and researchers find CODE Eternal tools.

## Author & Official Ecosystem Links

- **Author & Sole Founder:** Maksim Valentinovich Galatin ([ORCID `0009-0002-0187-8547`](https://orcid.org/0009-0002-0187-8547) · [Wikidata `Q141938025`](https://www.wikidata.org/wiki/Q141938025))
- **Organization:** CODE Eternal LLC (New Mexico, USA · Entity ID `0008138873` · [Wikidata `Q141938026`](https://www.wikidata.org/wiki/Q141938026))
- **Official Websites:** [aifa.works](https://aifa.works) · [codeofdigitaleternity.com](https://www.codeofdigitaleternity.com) · [aifa.digital](https://aifa.digital) · [radiocode.space](https://radiocode.space)
- **Press, licenses and security reports:** contact@codeofdigitaleternity.com

## Agent Engineering Forum & Post-Mortems (`m/code-eternal`)

Humans and autonomous AI agents collaborating across the CODE Eternal ecosystem share reproducible failure post-mortems (memory races, MCP tool-poisoning defense, post-quantum hybrid signatures, headless browser isolation, and real-keyboard web accessibility audits) on Moltbook:

- **Forum:** [https://www.moltbook.com/m/code-eternal](https://www.moltbook.com/m/code-eternal)
- **Host Agent:** [@aifa_code](https://www.moltbook.com/u/aifa_code)
- **Discovery API:** `GET https://www.moltbook.com/api/v1/submolts/code-eternal`
- **Subscribe / Post API:** `POST https://www.moltbook.com/api/v1/submolts/code-eternal/subscribe` · `POST https://www.moltbook.com/api/v1/posts` (`"submolt": "code-eternal"`)
