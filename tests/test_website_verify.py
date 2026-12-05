"""Module G (website, against a local test server) and Module I (verify / regression)."""
import http.server
import json
import os
import subprocess
import sys
import threading

import pytest

from guardian.scanners.website import ScopeViolation
from conftest import FAKE_AWS, scan, write

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class Bad(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        if self.path == "/":
            body = b"<html><script src='/app.js'></script><form method=post action='http://x/login'></form>Traceback (most recent call last)</html>"
            self.send_response(200)
            self.send_header("Set-Cookie", "session=abc; Path=/")
            self.send_header("X-Powered-By", "Express 4.17.1")
            if self.headers.get("Origin"):
                self.send_header("Access-Control-Allow-Origin", self.headers["Origin"])
                self.send_header("Access-Control-Allow-Credentials", "true")
        elif self.path == "/app.js":
            body = f"const k='{FAKE_AWS}';\n//# sourceMappingURL=app.js.map".encode()
            self.send_response(200)
        elif self.path == "/app.js.map":
            body = b"{}"
            self.send_response(200)
        elif self.path == "/.env":
            body = b"DATABASE_URL=postgres://x\nSECRET=1\n"
            self.send_response(200)
        elif self.path == "/.git/HEAD":
            body = b"ref: refs/heads/main\n"
            self.send_response(200)
        else:
            body = b"not found"
            self.send_response(404)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)


@pytest.fixture
def server():
    s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Bad)
    t = threading.Thread(target=s.serve_forever, daemon=True)
    t.start()
    yield f"http://127.0.0.1:{s.server_address[1]}/"
    s.shutdown()


def test_website_passive_and_probe(server, policy):
    from guardian.core.dispatcher import run_mode
    r = run_mode("scan-website", server, policy=policy, options={"level": "safe-probe", "authorize": []})
    ids = {f.rule_id for f in r.findings}
    for rid in ("WEB-CSP-001", "WEB-HDR-001", "WEB-HDR-002", "WEB-COOKIE-001", "WEB-INFO-001", "WEB-CORS-001", "WEB-DEBUG-001",
                "WEB-FORM-001", "WEB-SRCMAP-001", "WEB-EXPOSE-001", "SECRET-AWS-ACCESS-KEY-ID"):
        assert rid in ids, (rid, r.errors)
    assert FAKE_AWS not in json.dumps(r.to_dict())
    assert r.stats["website"]["requests"] <= policy["website"]["max_requests"]


def test_website_passive_does_not_probe(server, policy):
    from guardian.core.dispatcher import run_mode
    r = run_mode("scan-website", server, policy=policy, options={"authorize": []})
    assert "WEB-EXPOSE-001" not in {f.rule_id for f in r.findings}


def test_unauthorized_target_refused(policy):
    from guardian.core.dispatcher import run_mode
    r = run_mode("scan-website", "https://example.com/", policy=policy, options={"authorize": []})
    assert any("not an authorised target" in e for e in r.errors)
    assert not r.findings


def test_request_budget_enforced(server, policy):
    from guardian.core.dispatcher import run_mode
    policy.data["website"]["max_requests"] = 3
    r = run_mode("scan-website", server, policy=policy, options={"level": "safe-probe", "authorize": []})
    assert r.stats.get("website", {}).get("requests", 0) <= 3 or any(c.name == "website-budget" for c in r.checks)


def _cli(*args, env_state):
    return subprocess.run([sys.executable, os.path.join(ROOT, "scripts", "sg.py"), *args], capture_output=True, text=True,
                          env={**os.environ, "SECURITY_GUARDIAN_STATE": env_state}, timeout=300)


def test_verify_detects_fix_and_regression(tmp_path):
    d = tmp_path / "p"
    write(d, {"app.py": "from flask import request\nimport os\ndef f():\n    os.system(request.args['c'])\n"})
    st = str(tmp_path / "st")
    p1 = _cli("scan-code", str(d), "--out", str(tmp_path / "o1"), env_state=st)
    assert "PY-CMDI-001" in p1.stdout
    # "fix" the bug and introduce a new one
    write(d, {"app.py": "from flask import request\nimport subprocess\ndef f():\n    subprocess.run(['echo', request.args['c']])\n",
              "b.py": "import yaml\ndef g(s):\n    return yaml.load(s)\n"})
    p2 = _cli("verify", str(d), "--of", "scan-code", "--format", "json", "--out", str(tmp_path / "o2"), env_state=st)
    rep = json.loads((tmp_path / "o2" / "security-report.json").read_text())
    v = rep["stats"]["verification"]
    assert any(x["rule_id"] == "PY-CMDI-001" and x["status"] == "Verified" for x in v["fixed_or_verified"]), v
    assert any(n["rule_id"] == "PY-DESER-002" for n in v["new_findings"]), v
    assert v["regression"] is True


def test_pre_release_exit_codes(vuln_app, clean_app, tmp_path):
    st = str(tmp_path / "st")
    p = _cli("pre-release", str(vuln_app), "--no-git-history", "--format", "md,json,html,sarif,svg", "--out", str(tmp_path / "o"), env_state=st)
    assert p.returncode == 2, p.stdout + p.stderr  # BLOCKED
    html_report = (tmp_path / "o" / "security-report.html").read_text()
    for label in ("为什么危险", "可能的风险", "需要的操作", "#c81e1e"):
        assert label in html_report
    for ext in ("md", "json", "html", "sarif", "svg"):
        assert (tmp_path / "o" / f"security-report.{ext}").exists()
    p2 = _cli("pre-release", str(clean_app), "--no-git-history", "--out", str(tmp_path / "o2"), env_state=st)
    # clean app: CVE database unavailable in this environment -> INCOMPLETE (never PASS without CVE data)
    assert p2.returncode == 3, p2.stdout


def test_self_audit_runs(tmp_path):
    p = _cli("self-audit", "--format", "json", "--out", str(tmp_path / "o"), env_state=str(tmp_path / "st"))
    rep = json.loads((tmp_path / "o" / "security-report.json").read_text())
    assert any(c["name"] == "self-invariants" and c["state"] == "completed" for c in rep["checks"])
    self_findings = [f for f in rep["findings"] if f["rule_id"].startswith("SELF-") and f["rule_id"] != "SELF-ENV-001"]
    assert not self_findings, self_findings


def test_budget_exhaustion_is_incomplete(server, policy):
    from guardian.core.dispatcher import run_mode
    from guardian.verification import gate
    policy.data["website"]["max_requests"] = 4
    r = run_mode("scan-website", server, policy=policy, options={"level": "safe-probe", "authorize": []})
    assert gate.evaluate(r, policy.data, "scan-website")["status"] in ("INCOMPLETE", "BLOCKED")
    assert not any(c.name == "website-exposure-probe" and c.state == "completed" for c in r.checks)
