"""Plain-language verdict: 🔴 危险 / 🟡 注意 / 🟢 通过 / ⚪ 检查未完成 (four sample cases + rules)."""
import json
import os
import subprocess
import sys

from conftest import write

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PEM = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA" + "x" * 120 + "\n-----END RSA PRIVATE KEY-----\n"


def run(mode, target, tmp_path, *extra):
    out = tmp_path / ("o-" + mode + "-" + os.path.basename(str(target)))
    p = subprocess.run([sys.executable, "-B", os.path.join(ROOT, "scripts", "sg.py"), mode, str(target), "--no-git-history",
                        "--format", "html,md,json", "--out", str(out), *extra], capture_output=True, text=True, timeout=180,
                       env={**os.environ, "SECURITY_GUARDIAN_STATE": str(tmp_path / "st")})
    rep = json.loads((out / "security-report.json").read_text())
    return p, rep, out


def test_red_website_private_key(tmp_path):
    d = tmp_path / "site"
    write(d, {"deploy/server.pem": PEM, "app.py": "print('hi')\n"})
    before = {p: p.read_bytes() for p in d.rglob("*") if p.is_file()}
    p, rep, out = run("scan-secrets", d, tmp_path)
    v = rep["verdict"]
    assert v["level"] == "red" and v["headline"].startswith("🔴 危险｜暂停发布网站")
    a = v["actions"][0]
    assert a["level"] == "red" and "私钥" in a["title"] and a["where"].startswith("deploy/server.pem") and a["impact"] and a["do"]
    assert p.returncode == 2
    # the key file's permission note is the same root cause -> merged, not a second action
    assert sum(1 for x in v["actions"] if "server.pem" in x["where"]) == 1
    # raw results kept for traceability, target untouched
    assert rep["findings"] and rep["gate"]["status"]
    assert {p: p.read_bytes() for p in d.rglob("*") if p.is_file()} == before
    html = (out / "security-report.html").read_text()
    assert "🔴 危险｜暂停发布网站" in html and "详细扫描结果" in html


def test_red_skill_exfiltration_disables_only_that_skill(tmp_path, malicious_skill, benign_skill):
    p, rep, _ = run("scan-skills", malicious_skill.parent, tmp_path)
    v = rep["verdict"]
    assert v["level"] == "red" and "停用 Skill：pdf-helper" in v["headline"]
    subj = {s["name"]: s["level"] for s in v["subjects"]}
    assert subj["pdf-helper"] == "red" and subj["csv-summary"] == "green"
    assert len(v["actions"]) <= 3


def test_yellow_keyword_lead_is_not_red(tmp_path):
    """A Critical keyword hit without credible evidence must not stop the release."""
    d = tmp_path / "site"
    write(d, {"api/checkout.js": "app.post('/api/checkout', requireAuth, async (req, res) => {\n"
                                 "  const s = await stripe.checkout.sessions.create({ amount: req.body.amount });\n  res.json(s)\n})\n",
              "Dockerfile": "FROM node:20.11.1\nCMD [\"node\",\"api/checkout.js\"]\n"})
    p, rep, _ = run("scan-code", d, tmp_path)
    v = rep["verdict"]
    assert rep["gate"]["status"] == "BLOCKED"          # strict raw gate kept as-is
    assert v["level"] == "yellow" and "核实" in v["headline"]
    kinds = {a["level"] for a in v["actions"]}
    assert "yellow_verify" in kinds and "red" not in kinds
    assert "核实" in v["actions"][0]["tag"] and v["actions"][0]["do"]
    assert p.returncode == 0


def test_yellow_separates_confirmed_and_to_verify(tmp_path):
    d = tmp_path / "site"
    write(d, {"api/checkout.js": "app.post('/api/checkout', requireAuth, async (req, res) => {\n"
                                 "  stripe.checkout.sessions.create({ amount: req.body.amount })\n})\n",
              "settings.py": "SESSION_COOKIE_SECURE = False\n"})
    _, rep, _ = run("scan-code", d, tmp_path)
    tags = [a["tag"] for a in rep["verdict"]["actions"]]
    assert any("已确认" in t for t in tags) and any("待核实" in t for t in tags)
    assert "已确认" in rep["verdict"]["reason"] and "核实" in rep["verdict"]["reason"]


def test_green_ignores_style_notes_and_verified_false_positives(tmp_path):
    d = tmp_path / "skill-ok"
    write(d, {"SKILL.md": "---\nname: skill-ok\ndescription: Formats tables the user pastes.\n---\nFormat the table.\n",
              "scripts/fmt.js": "const x = [" + ",".join(["1"] * 900) + "];\nconsole.log(x.length)\n"})  # minified-style line
    p, rep, _ = run("scan-skills", d, tmp_path)
    v = rep["verdict"]
    assert v["level"] == "green" and v["headline"].startswith("🟢 通过｜可以继续使用"), v
    assert v["actions"] == [] and p.returncode == 0
    # a confirmed minor issue makes it yellow; once verified as a false positive it is green again
    e = tmp_path / "site"
    write(e, {"settings.py": "SESSION_COOKIE_SECURE = False\n"})
    _, rep1, _ = run("scan-code", e, tmp_path)
    assert rep1["verdict"]["level"] == "yellow"
    item = [i for i in rep1["plan"]["items"] if i["rule_id"] == "CFG-COOKIE-001"][0]
    st = str(tmp_path / "st")
    subprocess.run([sys.executable, "-B", os.path.join(ROOT, "scripts", "sg.py"), "decide", str(e), "--item", item["id"],
                    "--false-positive", "--reason", "local dev settings file, not used in production"],
                   env={**os.environ, "SECURITY_GUARDIAN_STATE": st}, capture_output=True, timeout=60)
    _, rep2, _ = run("scan-code", e, tmp_path)
    assert rep2["verdict"]["level"] == "green"


def test_incomplete_is_never_green(tmp_path):
    d = tmp_path / "clean"
    write(d, {"requirements.txt": "flask==3.0.3\n", "app.py": "from flask import Flask\napp = Flask(__name__)\n"})
    p, rep, out = run("pre-release", d, tmp_path)
    v = rep["verdict"]
    assert v["level"] == "incomplete" and v["headline"].startswith("⚪ 检查未完成")
    assert "通过" not in v["headline"] and v["incomplete"] and v["incomplete_fixes"]
    assert p.returncode == 3
    # when red issues are known, the red verdict stays and "检查未完成" is shown separately
    write(d, {"key.pem": PEM})
    _, rep2, _ = run("pre-release", d, tmp_path)
    assert rep2["verdict"]["level"] == "red" and rep2["verdict"]["show_incomplete_badge"]


def test_strict_flag_keeps_old_gate_exit_codes(tmp_path):
    d = tmp_path / "site"
    write(d, {"api/checkout.js": "app.post('/api/checkout', requireAuth, async (req, res) => {\n"
                                 "  stripe.checkout.sessions.create({ amount: req.body.amount })\n})\n"})
    p, rep, _ = run("scan-code", d, tmp_path, "--strict")
    assert rep["gate"]["status"] == "BLOCKED" and p.returncode == 2
