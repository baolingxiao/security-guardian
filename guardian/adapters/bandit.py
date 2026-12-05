"""Bandit adapter (Apache-2.0) for Python projects."""
from __future__ import annotations

from ..core.context import Context
from . import base

MODULE = "source_code"
SEV = {"HIGH": "High", "MEDIUM": "Medium", "LOW": "Low"}


def maybe_run(ctx: Context) -> None:
    exe = base.tool_path("bandit")
    if not exe:
        base.missing(ctx, MODULE, "bandit", "built-in Python AST rules were used")
        return
    ctx.result.engines["bandit"] = base.version(ctx, exe, ["--version"])
    data = base.run_json(ctx, MODULE, "bandit", [exe, "-r", "-f", "json", "-q", "-x", ".venv,node_modules,tests", str(ctx.target)])
    for r in (data or {}).get("results", []) if isinstance(data, dict) else []:
        ctx.add(rule_id=f"BANDIT-{r.get('test_id')}", title=f"bandit: {str(r.get('issue_text', ''))[:100]}",
                severity=SEV.get(r.get("issue_severity"), "Low"),
                status="Suspected" if r.get("issue_confidence") == "HIGH" else "Needs Review", module=MODULE,
                file=str(r.get("filename", "")).replace(str(ctx.target) + "/", ""), line=r.get("line_number"),
                evidence=str(r.get("code", ""))[:200], cwe=f"CWE-{(r.get('issue_cwe') or {}).get('id', '')}",
                cause="Bandit rule match.", impact=str(r.get("issue_text", "")), recommendation=str(r.get("more_info", "")))
