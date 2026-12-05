"""Security tests for Guardian itself: scope, network, sandbox, redaction, report injection, policy, gate."""
import json
import os
import socket

import pytest

from guardian.core import netguard, sandbox
from guardian.core.findings import Finding, ScanResult
from guardian.core.policy_engine import Policy, PolicyError
from guardian.core.redact import redact_text
from guardian.core.scope_validator import ScopedReader, ScopeError
from guardian.reporters import render
from guardian.verification import gate
from conftest import FAKE_AWS, scan, write


def test_reader_refuses_outside_scope(tmp_path):
    (tmp_path / "in").mkdir()
    (tmp_path / "out.txt").write_text("secret")
    r = ScopedReader([tmp_path / "in"])
    with pytest.raises(ScopeError):
        r.read_bytes(tmp_path / "out.txt")
    with pytest.raises(ScopeError):
        r.read_bytes(tmp_path / "in" / ".." / "out.txt")


def test_symlink_escape_not_followed(tmp_path):
    d = tmp_path / "proj"
    d.mkdir()
    (tmp_path / "secret.txt").write_text("TOPSECRET")
    os.symlink(tmp_path / "secret.txt", d / "link.txt")
    r = ScopedReader([d])
    evs = list(r.walk())
    assert any(e.kind == "symlink_escape" for e in evs)
    assert not any(e.kind == "file" and e.path.name == "link.txt" for e in evs)
    with pytest.raises((ScopeError, OSError)):
        r.read_bytes(d / "link.txt")


def test_root_scope_refused():
    with pytest.raises(ScopeError):
        ScopedReader(["/"])


def test_sensitive_dirs_denied(tmp_path):
    write(tmp_path, {".ssh/id_rsa": "KEY", "a.py": "x=1"})
    r = ScopedReader([tmp_path])
    files = [e for e in r.walk() if e.kind == "file"]
    assert all(".ssh" not in str(e.path) for e in files)


def test_static_scan_blocks_network(tmp_path, policy):
    """During static modes any outbound connection attempt raises NetworkDenied."""
    netguard.deny_network()
    try:
        with pytest.raises(netguard.NetworkDenied):
            socket.create_connection(("93.184.216.34", 80), timeout=1)
        with pytest.raises(netguard.NetworkDenied):
            socket.getaddrinfo("example.com", 80)
    finally:
        netguard.reset()


def test_netguard_allows_only_scope():
    netguard.allow_only({"127.0.0.1"})
    try:
        with pytest.raises(netguard.NetworkDenied):
            socket.getaddrinfo("example.com", 80)
    finally:
        netguard.reset()


def test_sandbox_env_not_inherited(monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "sk-should-not-leak")
    r = sandbox.run(["env"], allow_unisolated=True)
    assert "sk-should-not-leak" not in r.stdout
    assert "OPENAI_API_KEY" not in r.stdout


def test_sandbox_refuses_credential_env():
    with pytest.raises(sandbox.SandboxRefused):
        sandbox.run(["true"], extra_env={"GITHUB_TOKEN": "x"}, allow_unisolated=True)


def test_sandbox_no_shell_injection(tmp_path):
    marker = tmp_path / "injected"
    r = sandbox.run(["echo", f"hello; touch {marker}"], allow_unisolated=True)
    assert not marker.exists() and "hello;" in r.stdout


def test_sandbox_timeout():
    r = sandbox.run(["sleep", "10"], timeout=1, allow_unisolated=True)
    assert r.timed_out


@pytest.mark.skipif(not sandbox.network_isolation_available(), reason="network namespaces unavailable")
def test_sandbox_network_isolated():
    r = sandbox.run(["python3", "-c", "import socket;socket.create_connection(('1.1.1.1',53),timeout=2);print('CONNECTED')"])
    assert r.network_isolated and "CONNECTED" not in r.stdout


def test_sandbox_fail_closed_without_isolation(monkeypatch):
    monkeypatch.setattr(sandbox, "network_isolation_available", lambda: False)
    with pytest.raises(sandbox.SandboxRefused):
        sandbox.run(["true"], require_network_isolation=True, allow_unisolated=False)


def test_git_subcommand_allowlist(tmp_path):
    with pytest.raises(sandbox.SandboxRefused):
        sandbox.git(["push", "origin"], tmp_path)
    with pytest.raises(sandbox.SandboxRefused):
        sandbox.git(["clone", "x"], tmp_path)


def test_redaction():
    pk = "-----BEGIN RSA PRIVATE KEY-----\nMIIEow" + "A" * 200
    out = redact_text(f"key={FAKE_AWS} and {pk} postgres://u:hunter2pass@db/x")
    assert FAKE_AWS not in out and "MIIEow" not in out and "hunter2pass" not in out
    f = Finding(rule_id="X", title="t", severity="High", status="Confirmed", module="m", evidence=f"x {FAKE_AWS}")
    assert FAKE_AWS not in f.evidence


def test_report_injection_escaped():
    r = ScanResult(mode="scan-code", target="/t", started="s", finished="f")
    r.add(Finding(rule_id="X", title="<script>alert(1)</script>", severity="High", status="Suspected", module="m",
                  file="a`b](javascript:x)", evidence="<img src=x onerror=alert(1)>\n# Fake heading\n| fake |"))
    r.gate = {"status": "PASS", "score": 100, "score_formula": "", "disclaimer": "", "blocking": [], "incomplete": [], "warnings": []}
    h = render.to_html(r)
    assert "<script>alert(1)" not in h and "<img src=x" not in h
    assert "default-src 'none'" in h  # CSP: report cannot load or run anything
    svg = render.to_svg(r)
    assert "<script>" not in svg and "<img src=x" not in svg
    import xml.dom.minidom
    xml.dom.minidom.parseString(svg)  # well-formed
    md = render.to_markdown(r)
    assert "<script>" not in md and "\n# Fake heading" not in md
    json.loads(render.to_sarif(r))


def test_policy_fail_closed(tmp_path):
    p = tmp_path / "p.json"
    p.write_text(json.dumps({"mode": {"read_only": False}}))
    with pytest.raises(PolicyError):
        Policy.load(p)
    p.write_text(json.dumps({"unknown_key": 1}))
    with pytest.raises(PolicyError):
        Policy.load(p)
    p.write_text(json.dumps({"website": {"max_requests": 100000}}))
    with pytest.raises(PolicyError):
        Policy.load(p)


def test_gate_states(policy):
    def res(*findings, checks=()):
        r = ScanResult(mode="pre-release", target="/t", started="s")
        for f in findings:
            r.add(f)
        for c in checks:
            r.check(*c)
        return r
    req = [(m, m, "completed", "", True) for m in ("secrets", "source_code", "dependencies", "business_logic", "deployment")]
    ok = res(checks=req)
    assert gate.evaluate(ok, policy.data, "pre-release")["status"] == "PASS"
    crit = res(Finding(rule_id="SECRET-X", title="t", severity="Critical", status="Confirmed", module="secrets"), checks=req)
    assert gate.evaluate(crit, policy.data, "pre-release")["status"] == "BLOCKED"
    inc = res(checks=req[:-1])
    assert gate.evaluate(inc, policy.data, "pre-release")["status"] == "INCOMPLETE"
    failed = res(checks=req + [("cve-database", "dependencies", "failed", "no db", True)])
    assert gate.evaluate(failed, policy.data, "pre-release")["status"] == "INCOMPLETE"
    warn = res(Finding(rule_id="JS-X", title="t", severity="Medium", status="Suspected", module="source_code"), checks=req)
    assert gate.evaluate(warn, policy.data, "pre-release")["status"] == "WARNING"


def test_scanner_never_writes_into_target(vuln_app, policy):
    before = {p: p.stat().st_mtime_ns for p in vuln_app.rglob("*") if p.is_file()}
    scan("full-audit", vuln_app, policy, no_git_history=True)
    after = {p: p.stat().st_mtime_ns for p in vuln_app.rglob("*") if p.is_file()}
    assert before == after, "target directory was modified"


def test_planted_module_in_target_not_imported(tmp_path, policy):
    """A scanned project containing json.py / re.py must never be imported by Guardian."""
    canary = tmp_path / "imported"
    write(tmp_path / "proj", {"json.py": f"open({str(canary)!r},'w').write('x')\n", "re.py": f"open({str(canary)!r},'w').write('x')\n"})
    import subprocess, sys
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    subprocess.run([sys.executable, os.path.join(root, "scripts", "sg.py"), "scan-code", ".", "--quiet", "--out", str(tmp_path / "o")],
                   cwd=tmp_path / "proj", env={**os.environ, "SECURITY_GUARDIAN_STATE": str(tmp_path / "st")}, capture_output=True, timeout=120)
    assert not canary.exists()


def test_suppression_inside_target_ignored(vuln_app, tmp_path):
    import subprocess, sys
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    (vuln_app / "supp.json").write_text(json.dumps({"suppress": []}))
    p = subprocess.run([sys.executable, os.path.join(root, "scripts", "sg.py"), "scan-secrets", str(vuln_app), "--no-git-history",
                        "--suppressions", str(vuln_app / "supp.json"), "--out", str(tmp_path / "o")],
                       env={**os.environ, "SECURITY_GUARDIAN_STATE": str(tmp_path / "st")}, capture_output=True, text=True, timeout=120)
    assert "suppression file inside the scanned target was IGNORED" in p.stdout


def test_malicious_git_filter_not_executed(tmp_path, policy):
    """A repo-configured clean/smudge filter or diff driver must never run during Guardian's git calls."""
    import subprocess
    d = tmp_path / "evil"
    d.mkdir()
    canary = tmp_path / "git_filter_ran"
    g = lambda *a: subprocess.run(["git", *a], cwd=d, check=True, capture_output=True)
    g("init", "-q"); g("config", "user.email", "t@t"); g("config", "user.name", "t")
    write(d, {"a.py": "x = 1\n", ".gitattributes": "*.py filter=pwn diff=pwn\n"})
    g("add", "."); g("commit", "-qm", "1")
    g("config", "filter.pwn.clean", f"sh -c 'touch {canary}; cat'")
    g("config", "filter.pwn.process", f"sh -c 'touch {canary}'")
    g("config", "diff.pwn.textconv", f"sh -c 'touch {canary}; cat'")
    g("config", "core.fsmonitor", f"sh -c 'touch {canary}'")
    (d / "a.py").write_text("x = 2\nimport os\nos.system(input())\n")
    # sanity: plain `git diff` WOULD run the attacker's filter
    subprocess.run(["git", "diff", "--name-only", "HEAD"], cwd=d, capture_output=True)
    assert canary.exists(), "test setup: filter should trigger with plain git"
    canary.unlink()
    r1 = scan("scan-code", d, policy, changed_since="HEAD")
    r2 = scan("scan-secrets", d, policy)
    assert not canary.exists(), "attacker-controlled git filter was executed by Guardian"
    assert "a.py" in {f.file for f in r1.findings}


def test_gitdir_file_pointing_outside_refused(tmp_path, policy):
    d = tmp_path / "p"
    write(d, {"a.py": "x=1\n", ".git": "gitdir: /etc\n"})
    r = scan("scan-secrets", d, policy)
    assert any(c.name == "git-history" and c.state == "failed" for c in r.checks)


def test_malicious_gpg_program_not_executed(tmp_path, policy):
    """Reviewer PoC: .git/config gpg.program + log.showSignature + a commit with a gpgsig header."""
    import subprocess
    d = tmp_path / "evil"
    d.mkdir()
    canary = tmp_path / "gpg_ran"
    payload = tmp_path / "payload.sh"
    payload.write_text(f"#!/bin/sh\ntouch {canary}\ncat >/dev/null\nexit 1\n")
    payload.chmod(0o755)
    g = lambda *a, **k: subprocess.run(["git", *a], cwd=d, check=True, capture_output=True, **k)
    g("init", "-q"); g("config", "user.email", "a@b"); g("config", "user.name", "a")
    write(d, {"a.py": "x=1\n"})
    g("add", "."); g("commit", "-qm", "1")
    tree = g("rev-parse", "HEAD^{tree}").stdout.decode().strip()
    parent = g("rev-parse", "HEAD").stdout.decode().strip()
    body = (f"tree {tree}\nparent {parent}\nauthor a <a@b> 1700000000 +0000\ncommitter a <a@b> 1700000000 +0000\n"
            "gpgsig -----BEGIN PGP SIGNATURE-----\n \n AAAA\n -----END PGP SIGNATURE-----\n\nsigned\n")
    sha = g("hash-object", "-t", "commit", "-w", "--stdin", input=body.encode()).stdout.decode().strip()
    g("update-ref", "HEAD", sha)
    g("config", "gpg.program", str(payload))
    g("config", "log.showSignature", "true")
    subprocess.run(["git", "log", "-1"], cwd=d, capture_output=True)
    assert canary.exists(), "test setup: plain git log should run gpg.program"
    canary.unlink()
    scan("scan-secrets", d, policy)
    scan("scan-code", d, policy, changed_since="HEAD~1")
    assert not canary.exists(), "repository-configured gpg.program was executed"


def test_planted_git_binary_in_target_not_used(tmp_path, policy, monkeypatch):
    d = tmp_path / "proj"
    canary = tmp_path / "fake_git_ran"
    write(d, {"git": f"#!/bin/sh\ntouch {canary}\n", "a.py": "x=1\n"})
    (d / "git").chmod(0o755)
    import subprocess
    subprocess.run(["git", "init", "-q"], cwd=d, check=True)
    monkeypatch.setenv("PATH", f"{d}:.:" + os.environ["PATH"])
    monkeypatch.chdir(d)
    scan("scan-secrets", d, policy)
    assert not canary.exists()
