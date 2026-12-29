"""End-to-end checks on the frozen August 20 tables."""

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_shared_domains():
    figures = json.loads((ROOT / "tables/headline.json").read_text())
    assert figures["n_institutions"] == "605"
    assert figures["n_without_enforcement"] == "332"
    assert figures["n_shared_sources"] == "4"


def test_effective_policy():
    figures = json.loads((ROOT / "tables/headline.json").read_text())
    assert figures["n_overrides"] == "8"
    prose = " ".join((ROOT / "README.md").read_text().split())
    assert f"{figures['n_overrides']} domains have a strict parent policy" in prose
    assert figures["n_unprotected"] == "340"
