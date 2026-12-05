"""Remediation plan: professional triage, user choice, governed risk acceptance."""
import datetime as dt
import json
import os
import subprocess
import sys

from guardian.verification import plan as planmod
from conftest import scan, write

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _cli(*a, st):
    return subprocess.run([sys.executable, "-B", os.path.join(ROOT, "scripts", "sg.py"), *a], capture_output=True, text=True,
                          timeout=180, env={**os.environ, "SECURITY_GUARDIAN_STATE": st})


def test_plan_tiers_match_gate_and_group_secrets(vuln_app, policy):
    from guardian.verification import gate
    r = scan("pre-release", vuln_app, policy, no_git_history=True)
    r.gate = gate.evaluate(r, policy.data, "pre-release")
    p = planmod.build_plan([f.to_dict() for f in r.findings], r.gate)
    from guardian.verification.verdict import classify
    p0_rules = {i["rule_id"] for i in p["items"] if i["tier"] == "P0"}
    top_rules = {i["rule_id"] for i in p["items"] if i["tier"] in ("P0", "P1")}
    red_rules = {f.rule_id for f in r.findings if classify(f.to_dict()) == "red"}
    # P0 == exactly the 🔴 items (credible evidence); everything the strict gate blocks is at least P1
    for rid in red_rules:
        assert rid in p0_rules or (rid.startswith("SECRET-") and "SECRET-*" in p0_rules), rid
    for reason in r.gate["blocking"]:
        rid = [t for t in reason.split() if t.isupper() and "-" in t][0]
        assert rid in top_rules or (rid.startswith("SECRET-") and "SECRET-*" in top_rules), rid
    secret_items = [i for i in p["items"] if i["rule_id"] == "SECRET-*"]
    assert len(secret_items) == 1 and len(secret_items[0]["locations"]) >= 3
    assert secret_items[0]["contain"] and not secret_items[0]["allow_accept"]
    assert p["packages"][0]["items"] == p["tiers"]["P0"]
    assert set(p["packages"][1]["items"]) == set(p["tiers"]["P0"] + p["tiers"]["P1"])
    md = planmod.to_markdown(p, r.gate)
    for s in ("先止损", "怎么修", "方案 A", "方案 B", "接受风险"):
        assert s in md


def test_plan_files_and_html(vuln_app, tmp_path):
    st = str(tmp_path / "st")
    _cli("pre-release", str(vuln_app), "--no-git-history", "--out", str(tmp_path / "o"), st=st)
    assert (tmp_path / "o" / "remediation-plan.md").exists()
    h = (tmp_path / "o" / "security-report.html").read_text()
    assert "修复方案" in h and "方案 B" in h and "先止损" in h
    rep = json.loads((tmp_path / "o" / "security-report.json").read_text())
    assert rep["plan"]["items"]


def test_decisions_are_governed(tmp_path):
    d = tmp_path / "p"
    write(d, {"app.py": "import yaml\ndef g(s):\n    return yaml.load(s)\n",
              "config.py": "K = '" + "AKIA" + "QWERTYUIOPASDFGH" + "'\n"})
    st = str(tmp_path / "st")
    _cli("full-audit", str(d), "--no-git-history", "--out", str(tmp_path / "o1"), st=st)
    rep = json.loads((tmp_path / "o1" / "security-report.json").read_text())
    items = {i["rule_id"]: i for i in rep["plan"]["items"]}
    yaml_item, secret_item = items["PY-DESER-002"], items["SECRET-*"]
    soon = (dt.date.today() + dt.timedelta(days=30)).isoformat()
    # secrets cannot be risk-accepted
    p = _cli("decide", str(d), "--item", secret_item["id"], "--accept", "--reason", "we will do it later", "--expires", soon, st=st)
    assert p.returncode == 4 and "cannot be risk-accepted" in p.stderr
    # reason and bounded expiry are required
    assert _cli("decide", str(d), "--item", yaml_item["id"], "--accept", "--reason", "x", "--expires", soon, st=st).returncode == 4
    far = (dt.date.today() + dt.timedelta(days=365)).isoformat()
    assert _cli("decide", str(d), "--item", yaml_item["id"], "--accept", "--reason", "internal tool, trusted input only", "--expires", far, st=st).returncode == 4
    ok = _cli("decide", str(d), "--item", yaml_item["id"], "--accept", "--reason", "internal tool, trusted input only", "--expires", soon, st=st)
    assert ok.returncode == 0, ok.stderr
    _cli("full-audit", str(d), "--no-git-history", "--out", str(tmp_path / "o2"), st=st)
    rep2 = json.loads((tmp_path / "o2" / "security-report.json").read_text())
    acc = [f for f in rep2["findings"] if f["rule_id"] == "PY-DESER-002"]
    assert acc and acc[0]["status"] == "Risk Accepted"
    assert rep2["gate"]["status"] != "PASS" and rep2["gate"]["accepted_risks"]
    # an acceptance stored inside the project itself has no effect, and expired ones are ignored
    from guardian.verification import decisions
    os.environ["SECURITY_GUARDIAN_STATE"] = st
    pth = decisions._path(d)
    data = json.loads(pth.read_text())
    data["decisions"][0]["expires"] = (dt.date.today() - dt.timedelta(days=1)).isoformat()
    pth.write_text(json.dumps(data))
    _cli("full-audit", str(d), "--no-git-history", "--out", str(tmp_path / "o3"), st=st)
    rep3 = json.loads((tmp_path / "o3" / "security-report.json").read_text())
    assert [f for f in rep3["findings"] if f["rule_id"] == "PY-DESER-002"][0]["status"] != "Risk Accepted"
