# Security policy

## Report a vulnerability

Please write to **contact@codeofdigitaleternity.com** with the subject `Security: FillProof`. Tell us what you found, how to repeat it, and what an attacker could do with it.

Please do not open a public issue for a vulnerability, and do not test against other people's accounts, wallets or data. Publish the details after a fix is out, or 90 days after your report, whichever comes first.

## Supported version

Fixes go to the `main` branch and to [the live page](https://maksimgalatin.github.io/fillproof/). Older copies are not patched.

## What to keep in mind

FillProof reads public chain data and never asks for a seed phrase or a private key. The most useful reports are a harmful transaction that passes the check before signing, or a changed report that still passes signature verification.
