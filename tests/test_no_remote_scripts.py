# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Pages never run scripts from a third-party CDN: a replaced CDN file could answer "signature valid" for a forgery."""
import hashlib
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PAGES = ['docs']
VENDORED = {'docs/noble-ml-dsa-0.8.0.js': '5ed3f654b2640e586c6284668a87396760c65842397356c34ae2f20995451e9f'}
REMOTE = re.compile(r"""(?:<script[^>]+src=|\.src\s*=\s*|import\s*\(\s*|from\s+)["'`](?:https?:)?//[^"'`]+""")


def test_no_remote_scripts():
    for folder in PAGES:
        for f in sorted((ROOT / folder).rglob("*")):
            if f.suffix not in (".html", ".js", ".mjs", ".py"):
                continue
            for m in REMOTE.finditer(f.read_text(encoding="utf-8")):
                tail = f.read_text(encoding="utf-8")[m.end():m.end() + 200]
                assert 'integrity="sha384-' in tail, f"{f.name}: {m.group(0)[:120]}"


def test_vendored_files_are_the_reviewed_ones():
    for name, digest in VENDORED.items():
        data = (ROOT / name).read_bytes().replace(b"\r\n", b"\n")
        assert hashlib.sha256(data).hexdigest() == digest, name


def test_verifier_loads_the_library_next_to_itself():
    for name in VENDORED:
        if "noble" in name:
            text = (ROOT / name).with_name("pqverify.js").read_text(encoding="utf-8")
            assert "noble-ml-dsa-0.8.0.js" in text and "esm.sh" not in text and "jsdelivr" not in text
