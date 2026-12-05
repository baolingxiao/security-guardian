"""SKILL.md must stay portable: only Agent Skills spec fields, valid limits, no agent-specific frontmatter."""
import os
import re

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def test_skill_md_follows_agent_skills_spec():
    text = open(os.path.join(ROOT, "SKILL.md"), encoding="utf-8").read()
    m = re.match(r"\A---\n(.*?)\n---\n", text, re.S)
    assert m, "frontmatter missing"
    fm = m.group(1)
    keys = re.findall(r"^([a-zA-Z-]+):", fm, re.M)
    assert set(keys) <= {"name", "description", "license", "compatibility", "metadata", "allowed-tools", "version"}, keys
    assert "allowed-tools" not in keys, "pre-approved tools are agent-specific and weaken safety"
    name = re.search(r"^name:\s*(.+)$", fm, re.M).group(1).strip()
    assert name == "security-guardian" and re.fullmatch(r"[a-z0-9]+(-[a-z0-9]+)*", name) and len(name) <= 64
    desc = re.search(r"^description:\s*(.+)$", fm, re.M).group(1).strip()
    assert 0 < len(desc) <= 1024
    comp = re.search(r"^compatibility:\s*(.+)$", fm, re.M).group(1).strip()
    assert len(comp) <= 500
    assert len(text.splitlines()) < 500
