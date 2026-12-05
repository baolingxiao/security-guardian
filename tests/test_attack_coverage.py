"""Attack-checklist coverage table: every referenced id exists, every new rule is mapped, and pre-release shows the table."""
import json
import re

from conftest import ROOT, write
from test_manual_checklist import APP, _pre_release

COV = json.loads((ROOT / "rules" / "attack_coverage.json").read_text(encoding="utf-8"))["sections"]
CODE = "\n".join(p.read_text(encoding="utf-8") for p in list((ROOT / "guardian").rglob("*.py")) + list((ROOT / "rules").glob("*_rules.json")))


def test_referenced_ids_exist():
    from guardian.verification.manual import ITEM_BY_ID
    for sec in COV:
        for it in sec["items"]:
            assert it["method"] in ("auto", "partial", "manual"), it
            assert it["rules"] or it["manual"], it
            if it["method"] != "auto":
                assert it["manual"], f"partial/manual item needs a manual check: {it['item']}"
            if it["manual"]:
                assert it["manual"] in ITEM_BY_ID, it["manual"]
            for rid in it["rules"]:
                needle = rid[:-1] if rid.endswith("*") else rid
                assert needle in CODE, f"unknown rule id in coverage: {rid}"


def test_every_app_rule_is_mapped():
    mapped = {r for s in COV for it in s["items"] for r in it["rules"]}
    for r in json.loads((ROOT / "rules" / "app_rules.json").read_text(encoding="utf-8"))["rules"]:
        assert r["id"] in mapped, f"{r['id']} missing from attack_coverage.json"


def test_every_manual_item_is_referenced():
    from guardian.verification.manual import ITEM_BY_ID
    used = {it["manual"] for s in COV for it in s["items"] if it["manual"]}
    assert set(ITEM_BY_ID) <= used, set(ITEM_BY_ID) - used


def test_pre_release_report_has_coverage(tmp_path):
    d = write(tmp_path / "app", {**APP, "api/pay.js": "// stripe checkout\nconst quantity = Number(req.body.quantity);\n"})
    _, rep, out = _pre_release(tmp_path, d, "cov")
    rows = rep["stats"]["attack_coverage"]
    by_item = {r["item"]: r for r in rows}
    assert by_item["数量为负数 / 小数 / 超大"]["outcome"].startswith("发现")
    assert by_item["子域名接管"]["outcome"] == "待人工核查"
    assert by_item["竞态条件（并发重复兑换 / 超卖）"]["outcome"].endswith("待人工核查")
    md = (out / "security-report.md").read_text(encoding="utf-8")
    html = (out / "security-report.html").read_text(encoding="utf-8")
    assert "攻击清单覆盖" in md and "攻击清单覆盖" in html
    assert re.search(r"仅人工核查", html)
