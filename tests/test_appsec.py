"""Modules C-F, H: source code, business logic, secrets, dependencies, deployment."""
import json
import subprocess

from conftest import FAKE_AWS, FAKE_GH, FAKE_STRIPE, rules, scan, write


def test_python_taint_vs_safe_query(vuln_app, policy):
    r = scan("scan-code", vuln_app, policy)
    sqli = [f for f in r.findings if f.rule_id == "PY-SQLI-001"]
    assert sqli and all("?" not in f.evidence for f in sqli), "parameterised query must not be flagged"
    ids = rules(r)
    for rid in ("PY-CMDI-001", "PY-REDIRECT-001", "PY-SSRF-001", "PY-TLS-001", "PY-PATH-001", "PY-SSTI-001",
                "PY-DESER-001", "PY-DESER-002", "PY-CRYPTO-002", "AUTH-JWT-003", "CFG-DEBUG-002", "CFG-DEBUG-003"):
        assert rid in ids, rid


def test_js_and_business_logic(vuln_app, policy):
    ids = rules(scan("scan-code", vuln_app, policy))
    for rid in ("JS-SQLI-001", "JS-XSS-001", "JS-CORS-001", "JS-CRYPTO-001", "BL-MASS-001", "SECRET-CLIENT-001",
                "BL-IDOR-001", "BL-ADMIN-001", "BL-PAY-001", "BL-PAY-002", "BL-PAY-003", "BL-RATE-001",
                "BL-RLS-001", "BL-RLS-002", "BL-FIREBASE-001", "BL-FIREBASE-002", "BL-CLIENTAUTHZ-001", "BL-SUPA-001"):
        assert rid in ids, rid


def test_rls_enabled_table_not_flagged(vuln_app, policy):
    r = scan("scan-code", vuln_app, policy)
    rls = [f for f in r.findings if f.rule_id == "BL-RLS-001"]
    assert any("profiles" in f.title for f in rls)
    assert not any("'notes'" in f.title for f in rls), "notes has RLS enabled"


def test_clean_app_low_noise(clean_app, policy):
    r = scan("full-audit", clean_app, policy, no_git_history=True)
    serious = [f for f in r.findings if f.severity in ("Critical", "High")]
    assert not serious, [(f.rule_id, f.file, f.evidence) for f in serious]


def test_secrets_detected_and_redacted(vuln_app, policy):
    r = scan("scan-secrets", vuln_app, policy, no_git_history=True)
    ids = rules(r)
    assert {"SECRET-AWS-ACCESS-KEY-ID", "SECRET-STRIPE-SECRET", "SECRET-GITHUB-TOKEN", "SECRET-ENVFILE-001"} <= ids
    blob = json.dumps(r.to_dict())
    for s in (FAKE_AWS, FAKE_STRIPE, FAKE_GH):
        assert s not in blob, "full secret leaked into report"


def test_git_history_secret(tmp_path, policy):
    d = tmp_path / "repo"
    d.mkdir()
    run = lambda *a: subprocess.run(["git", *a], cwd=d, check=True, capture_output=True)
    run("init", "-q")
    run("config", "user.email", "t@t")
    run("config", "user.name", "t")
    (d / "k.py").write_text(f"KEY = '{FAKE_AWS}'\n")
    run("add", ".")
    run("commit", "-qm", "add")
    (d / "k.py").write_text("KEY = os.environ['KEY']\n")
    run("commit", "-qam", "remove")
    r = scan("scan-secrets", d, policy)
    hist = [f for f in r.findings if f.evidence.startswith("[git:")]
    assert hist, "secret removed from HEAD must still be found in history"
    assert FAKE_AWS not in json.dumps(r.to_dict())


def test_dependencies_and_cve_fail_closed(vuln_app, policy, tmp_path):
    sbom = tmp_path / "sbom.json"
    r = scan("scan-dependencies", vuln_app, policy, sbom=sbom)
    ids = rules(r)
    for rid in ("DEP-TYPO-001", "DEP-PIN-001", "DEP-SRC-001", "DEP-PIN-002", "DEP-IDX-001", "DEP-IMG-001", "DEP-RCE-001",
                "SECRET-DOCKER-001", "DEP-ROOT-001", "CI-PIN-001", "CI-PRT-001", "CI-PERM-001", "CI-INJ-001", "DEP-LOCK-001"):
        assert rid in ids, rid
    cve = [c for c in r.checks if c.name == "cve-database"]
    assert cve and cve[0].state == "failed", "missing osv-scanner must FAIL the CVE check, not pass it"
    bom = json.loads(sbom.read_text())
    assert bom["bomFormat"] == "CycloneDX" and any(c["name"] == "requests" for c in bom["components"])


def test_deployment(vuln_app, policy):
    ids = rules(scan("scan-deployment", vuln_app, policy))
    for rid in ("DEPLOY-CONT-001", "DEPLOY-CONT-002", "DEPLOY-DB-001", "SECRET-COMPOSE-001", "DEPLOY-TLS-001", "DEPLOY-NGINX-001"):
        assert rid in ids, rid


def test_changed_since_limits_scope(tmp_path, policy):
    d = tmp_path / "r"
    d.mkdir()
    run = lambda *a: subprocess.run(["git", *a], cwd=d, check=True, capture_output=True)
    run("init", "-q"); run("config", "user.email", "t@t"); run("config", "user.name", "t")
    write(d, {"old.py": "import os\nos.system(input())\n"})
    run("add", "."); run("commit", "-qm", "1")
    write(d, {"new.py": "from flask import request\nimport os\ndef f():\n    os.system(request.args['c'])\n"})
    r = scan("scan-code", d, policy, changed_since="HEAD")
    files = {f.file for f in r.findings}
    assert "new.py" in files and "old.py" not in files


def test_real_world_trial_false_positives(tmp_path, policy):
    """From the first real-project trial (Next.js + Supabase + Stripe starter)."""
    import base64
    payload = base64.urlsafe_b64encode(json.dumps({"iss": "supabase-demo", "role": "anon", "exp": 1983812996}).encode()).decode().rstrip("=")
    demo = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9." + payload + ".CRXP1A7WOeoJeXxjNni43kdQwgnWNReilDMblYTn_I0"
    write(tmp_path, {".env.local.example": f"NEXT_PUBLIC_SUPABASE_ANON_KEY={demo}\n", ".env.example": "STRIPE_SECRET_KEY=\n",
                     "schema.sql": "create table products (id text primary key);\nalter table products enable row level security;\n"
                                   "create policy \"public read\" on products for select using (true);\n"})
    r = scan("full-audit", tmp_path, policy, no_git_history=True)
    ids = {f.rule_id for f in r.findings if f.severity in ("Critical", "High", "Medium")}
    assert "SECRET-JWT" not in rules(r) and "DEPLOY-PERM-002" not in ids and "BL-RLS-002" not in ids, ids
    assert any(f.rule_id == "BL-RLS-002" and f.status == "Needs Review" for f in r.findings)


def test_chinese_text_is_not_a_secret(tmp_path, policy):
    write(tmp_path, {"i18n.py": 'MSG = {"secret": "拿到这个凭据的人可以直接冒用你的账号", "password": "请输入至少八位密码字符"}\n',
                     "real.py": 'API_KEY = "Zx9Kq2Lm8Np4Rt6Vw1Yb3"\n'})
    r = scan("scan-secrets", tmp_path, policy, no_git_history=True)
    files = {f.file for f in r.findings if f.rule_id.startswith("SECRET-GENERIC")}
    assert "i18n.py" not in files and "real.py" in files
