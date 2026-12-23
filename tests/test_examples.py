# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Примеры на странице — не придуманные: сохранённые ответы совпадают с тем, что сейчас отвечает guard."""
import json
import re

from fillproof.examples import OUT, build
from fillproof.site import ROOT, build as build_page


def test_saved_examples_match_the_guard():
    assert json.loads(OUT.read_text(encoding="utf-8")) == build()


def test_verdicts_are_what_the_page_says():
    v = {x["title"]: x["verdict"] for x in build()["examples"]}
    assert v.pop("Honest payment") == "ALLOW" and set(v.values()) == {"BLOCK"}


def test_page_is_english_and_has_the_calculator(tmp_path):
    page = build_page(tmp_path).read_text(encoding="utf-8")
    assert not re.search("[А-Яа-яЁё]", page) and 'id="cOut"' in page and "guard_examples.json" in page
    assert (ROOT / "docs" / "index.html").read_text(encoding="utf-8") == page
