"""A signing key is written in one step: two starts share one key, and a damaged file is refused."""
import stat
import subprocess
import sys
import os
from pathlib import Path

import pytest

from fillproof import proof

ROOT = Path(__file__).resolve().parents[1]


def test_starts_at_the_same_time_share_one_full_key(tmp_path):
    code = "from fillproof import proof; print(proof._seed().hex())"
    env = {**os.environ, "FILLPROOF_CACHE": str(tmp_path), "PYTHONPATH": str(ROOT)}
    env.pop("FILLPROOF_SIGNING_SEED_HEX", None)
    runs = [subprocess.Popen([sys.executable, "-c", code], stdout=subprocess.PIPE, text=True, env=env, cwd=ROOT) for _ in range(6)]
    keys = {r.communicate(timeout=90)[0].strip() for r in runs}
    assert len(keys) == 1 and len(keys.pop()) == 64
    assert [p.name for p in tmp_path.iterdir()] == ["signing_seed"]
    if os.name == "posix":
        assert stat.S_IMODE((tmp_path / "signing_seed").stat().st_mode) == 0o600


def test_the_first_key_stays_and_an_empty_file_is_refused(tmp_path):
    p = tmp_path / "signing_seed"
    assert proof._save_new_key(p, b"a" * 32) == b"a" * 32
    assert proof._save_new_key(p, b"b" * 32) == b"a" * 32
    p.write_bytes(b"")
    with pytest.raises(ValueError):
        proof._read_key(p)


def test_private_key_file_of_keygen_is_closed_to_others(tmp_path):
    from fillproof import pqseal
    p = tmp_path / "keys.json"
    p.write_text("old and longer content")
    pqseal._write_private(p, "{}")
    assert p.read_text() == "{}"
    if os.name == "posix":
        assert stat.S_IMODE(p.stat().st_mode) == 0o600
