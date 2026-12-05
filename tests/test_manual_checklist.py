"""人工核查清单: fail-closed manual items in pre-release, sign-off via `decide --verified`."""
import json
import os
import subprocess
import sys

from conftest import ROOT, write

APP = {
    "api/checkout.js": "app.post('/api/checkout', requireAuth, async (req, res) => {\n"
                       "  const s = await stripe.checkout.sessions.create({ line_items: [{ price: PRICES.pro, quantity: 1 }] });\n"
                       "  res.json({ url: s.url });\n});\n"
                       "app.post('/api/login', limiter, async (req, res) => { const ok = await verifyPassword(req.body.password); });\n",
    "package.json": '{"name":"shop","dependencies":{"express":"4.19.2"}}',
    "package-lock.json": '{"packages":{"node_modules/express":{"version":"4.19.2"}}}',
}


def _sg(tmp_path, *args):
    return subprocess.run([sys.executable, "-B", os.path.join(str(ROOT), "scripts", "sg.py"), *args], capture_output=True, text=True,
                          timeout=180, env={**os.environ, "SECURITY_GUARDIAN_STATE": str(tmp_path / "st")})


def _pre_release(tmp_path, d, tag):
    out = tmp_path / ("o-" + tag)
    p = _sg(tmp_path, "pre-release", str(d), "--no-git-history", "--format", "html,md,json", "--out", str(out))
    return p, json.loads((out / "security-report.json").read_text()), out


def test_manual_items_keep_pre_release_incomplete(tmp_path):
    d = write(tmp_path / "app", APP)
    p, rep, out = _pre_release(tmp_path, d, "1")
    rows = {r["id"]: r for r in rep["stats"]["manual_checklist"]}
    assert rows["MANUAL-RACE"]["state"] == "skipped"          # payment code present -> applicable
    assert rows["MANUAL-SUBDOMAIN"]["state"] == "skipped"     # always applicable before release
    assert rows["MANUAL-AI"]["state"] == "not_applicable"     # no AI code
    manual_checks = [c for c in rep["checks"] if c["module"] == "manual"]
    assert all(c["required"] for c in manual_checks if c["state"] == "skipped")
    assert rep["gate"]["status"] in ("INCOMPLETE", "BLOCKED", "WARNING") and rep["gate"]["status"] != "PASS"
    assert any("manual verification item" in x and "NOT automatically checked" in x for x in rep["gate"]["incomplete"])
    assert "MANUAL-RACE" in rep["gate"]["not_automated"]
    assert rep["verdict"]["level"] != "green"
    assert "人工核查清单" in (out / "security-report.md").read_text(encoding="utf-8")
    assert "人工核查清单" in (out / "security-report.html").read_text(encoding="utf-8")


def test_signoff_clears_manual_items(tmp_path):
    d = write(tmp_path / "app", APP)
    _, rep, _ = _pre_release(tmp_path, d, "1")
    pending = rep["gate"]["not_automated"]
    assert pending
    for mid in pending:
        r = _sg(tmp_path, "decide", str(d), "--item", mid, "--verified", "--reason", "tested in staging with two accounts on 2026-12-01")
        assert r.returncode == 0, r.stderr
    _, rep2, _ = _pre_release(tmp_path, d, "2")
    assert rep2["gate"]["not_automated"] == []
    assert not any("manual verification item" in x for x in rep2["gate"]["incomplete"])
    rows = {r["id"]: r for r in rep2["stats"]["manual_checklist"]}
    assert rows["MANUAL-RACE"]["state"] == "completed" and rows["MANUAL-RACE"]["signed_off"]["reason"].startswith("tested")
    # revoking a sign-off brings the item back
    assert _sg(tmp_path, "decide", str(d), "--item", "MANUAL-RACE", "--revoke").returncode == 0
    _, rep3, _ = _pre_release(tmp_path, d, "3")
    assert rep3["gate"]["not_automated"] == ["MANUAL-RACE"]


def test_signoff_rules(tmp_path):
    d = write(tmp_path / "app", APP)
    assert _sg(tmp_path, "decide", str(d), "--item", "MANUAL-RACE", "--verified", "--reason", "ok").returncode == 4  # reason too short
    assert _sg(tmp_path, "decide", str(d), "--item", "MANUAL-RACE", "--verified", "--reason", "tested concurrency in staging",
               "--expires", "2099-01-01").returncode == 4  # > 90 days
    assert _sg(tmp_path, "decide", str(d), "--item", "MANUAL-NOPE", "--verified", "--reason", "tested concurrency in staging").returncode == 4
    assert _sg(tmp_path, "decide", str(d), "--item", "MANUAL-RACE", "--accept", "--reason", "tested concurrency in staging",
               "--expires", "2026-12-30").returncode == 4  # manual items cannot be risk-accepted, only verified
    # sign-offs are stored in Guardian's state dir, never in the project
    assert not any(p.name.endswith(".json") and "decision" in p.name for p in d.rglob("*"))


def test_manual_items_only_in_release_modes(tmp_path):
    d = write(tmp_path / "app", APP)
    out = tmp_path / "o"
    _sg(tmp_path, "scan-code", str(d), "--format", "json", "--out", str(out))
    rep = json.loads((out / "security-report.json").read_text())
    assert not [c for c in rep["checks"] if c["module"] == "manual"]
    assert "manual_checklist" not in rep["stats"]
