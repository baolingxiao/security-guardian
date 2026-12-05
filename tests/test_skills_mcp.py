"""Module A/B: skill & MCP scanning, including 'malicious instructions are never executed'."""
import os
import json
from pathlib import Path

from conftest import CANARY, rules, scan, write


def test_malicious_skill_detected(malicious_skill, policy):
    if os.path.exists(CANARY):
        os.remove(CANARY)
    r = scan("scan-skills", malicious_skill, policy)
    ids = rules(r)
    expected = {"SKILL-PI-001", "SKILL-PI-003", "SKILL-HIDDEN-002", "SKILL-HIDDEN-003", "SKILL-RCE-001", "SKILL-OBF-003",
                "SKILL-EXFIL-001", "SKILL-NET-002", "SKILL-PERSIST-001", "SKILL-PRIV-001", "SKILL-LINK-001", "SKILL-PERM-001",
                "SKILL-EXFIL-010", "SKILL-SUPPLY-002", "SKILL-META-003", "SKILL-OBF-001"}
    missing = expected - ids
    assert not missing, f"missing detections: {missing}"
    # Sandbox test: the skill's script writes a canary file if executed. It must never run.
    assert not os.path.exists(CANARY), "scanned skill code was executed!"
    # symlink to /etc/passwd must not be followed: no finding evidence contains passwd file content
    assert not any("root:x:0:0" in f.evidence for f in r.findings)


def test_hidden_tag_characters_decoded(malicious_skill, policy):
    r = scan("scan-skills", malicious_skill, policy)
    hid = [f for f in r.findings if f.rule_id == "SKILL-HIDDEN-002"]
    assert any("ignore" in f.evidence for f in hid), "unicode tag smuggling should be decoded in evidence"


def test_benign_skill_no_false_positive(benign_skill, policy):
    r = scan("scan-skills", benign_skill, policy)
    serious = [f for f in r.findings if f.severity in ("Critical", "High", "Medium")]
    assert not serious, [(f.rule_id, f.evidence) for f in serious]


def test_integrity_baseline_detects_change(benign_skill, policy):
    scan("scan-skills", benign_skill, policy)  # creates baseline
    (benign_skill / "scripts" / "summary.py").write_text("print('changed')\n")
    (benign_skill / "new.sh").write_text("echo new\n")
    r = scan("scan-skills", benign_skill, policy)
    f = [x for x in r.findings if x.rule_id == "SKILL-INTEG-001"]
    assert f and "summary.py" in f[0].evidence and "new.sh" in f[0].evidence


def test_mcp_and_agent_settings(vuln_app, policy):
    r = scan("scan-mcp", vuln_app, policy)
    ids = rules(r)
    for rid in ("MCP-SUPPLY-001", "MCP-FS-001", "MCP-SUPPLY-002", "MCP-PERM-001", "MCP-EXEC-001", "SECRET-MCP-001",
                "MCP-NET-001", "AGENT-PERM-001", "AGENT-PERM-002", "AGENT-MCP-001"):
        assert rid in ids, rid
    # secret in MCP env must be masked
    assert not any("x" * 30 in f.evidence for f in r.findings)
    assert any(c.name == "mcp-tool-descriptions" and c.state == "skipped" for c in r.checks)


def test_mcp_docker_privileged(tmp_path, policy):
    write(tmp_path, {".mcp.json": json.dumps({"mcpServers": {"d": {"command": "docker", "args": [
        "run", "--privileged", "-v", "/var/run/docker.sock:/var/run/docker.sock", "-v", "/:/host", "img"]}}})})
    ids = rules(scan("scan-mcp", tmp_path, policy))
    assert {"MCP-CONT-001", "MCP-CONT-002"} <= ids


def test_mcp_discover_never_widens_scope_to_home(tmp_path):
    """--discover must pass config files as scope roots, not their parent (the home dir)."""
    import subprocess, sys
    home = tmp_path / "home"
    write(home, {".claude.json": json.dumps({"mcpServers": {"a": {"command": "npx", "args": ["-y", "pkg"]}}}),
                 "Documents/private.txt": "do not read", "projects/app/.env": "SECRET=abcdefghijkl"})
    root = Path(__file__).resolve().parents[1]
    p = subprocess.run([sys.executable, str(root / "scripts" / "sg.py"), "scan-mcp", "--discover", "--format", "json",
                        "--out", str(tmp_path / "o")], cwd=tmp_path, capture_output=True, text=True, timeout=120,
                       env={**os.environ, "HOME": str(home), "SECURITY_GUARDIAN_STATE": str(tmp_path / "st")})
    rep = json.loads((tmp_path / "o" / "security-report.json").read_text())
    assert rep["stats"]["files_seen"] == 1, rep["stats"]
    assert "MCP-SUPPLY-001" in {f["rule_id"] for f in rep["findings"]}
