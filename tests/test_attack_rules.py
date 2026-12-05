"""Every contextual rule must fire on its positive sample and stay silent on its negative sample."""
from __future__ import annotations

import json

import pytest

from conftest import ROOT, rules, scan, write
from attack_cases import CASES

APP_RULES = json.loads((ROOT / "rules" / "app_rules.json").read_text(encoding="utf-8"))["rules"]
IDS = [r["id"] for r in APP_RULES]


def test_every_rule_has_cases():
    missing = [i for i in IDS if i not in CASES]
    assert not missing, f"rules without pos/neg tests: {missing}"


def test_rule_metadata_complete():
    for r in APP_RULES:
        for k in ("title", "severity", "cwe", "owasp", "cause", "impact", "fix", "verify"):
            assert r.get(k), (r["id"], k)
        assert r.get("status", "Suspected") in ("Suspected", "Needs Review"), r["id"]  # never Confirmed by heuristic
        if r["id"].startswith("BL-AI-"):
            assert "LLM" in r["owasp"] and "2025" in r["owasp"], r["id"]


@pytest.mark.parametrize("rule_id", sorted(CASES))
def test_positive(rule_id, tmp_path, policy):
    c = CASES[rule_id]
    write(tmp_path / "pos", c["pos"])
    assert rule_id in rules(scan(c["mode"], tmp_path / "pos", policy)), f"{rule_id} should fire"


@pytest.mark.parametrize("rule_id", sorted(CASES))
def test_negative(rule_id, tmp_path, policy):
    c = CASES[rule_id]
    write(tmp_path / "neg", c["neg"])
    assert rule_id not in rules(scan(c["mode"], tmp_path / "neg", policy)), f"{rule_id} should NOT fire"
