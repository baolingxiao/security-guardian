"""Semgrep / Opengrep adapter (engine LGPL-2.1).

Licensing note (see RESEARCH.md): Semgrep-maintained registry rules are under
the Semgrep Rules License v1.0 (internal-use only). Guardian therefore does
NOT bundle or download registry rules; it runs with `--config` pointing at
rules the user supplies (or Guardian's own rules/semgrep/ directory) and with
--metrics=off. Network is blocked by the sandbox, so `--config auto` (which
downloads rules) is never used.
"""
from __future__ import annotations

from pathlib import Path

from ..core.context import RULES_DIR, Context
from . import base

MODULE = "source_code"
SEV = {"ERROR": "High", "WARNING": "Medium", "INFO": "Low"}


def maybe_run(ctx: Context, config: str | None = None) -> None:
    exe = base.tool_path("opengrep") or base.tool_path("semgrep")
    if not exe:
        base.missing(ctx, MODULE, "semgrep", "built-in AST/heuristic rules only; cross-file dataflow for JS/TS not available")
        return
    cfg = config or str(RULES_DIR / "semgrep")
    if not Path(cfg).exists():
        ctx.result.check("adapter:semgrep", MODULE, "skipped", "no local semgrep rules configured")
        return
    ctx.result.engines["semgrep"] = base.version(ctx, exe, ["--version"])
    data = base.run_json(ctx, MODULE, "semgrep", [exe, "scan", "--json", "--metrics=off", "--disable-version-check",
                                                   "--config", cfg, str(ctx.target)])
    for r in (data or {}).get("results", []) if isinstance(data, dict) else []:
        extra = r.get("extra", {}) if isinstance(r, dict) else {}
        ctx.add(rule_id=f"SEMGREP-{str(r.get('check_id', ''))[-50:]}", title=str(extra.get("message", "semgrep finding"))[:120],
                severity=SEV.get(str(extra.get("severity")), "Medium"), status="Suspected", module=MODULE,
                file=str(Path(str(r.get("path", ""))).relative_to(ctx.target)) if str(r.get("path", "")).startswith(str(ctx.target)) else str(r.get("path", "")),
                line=(r.get("start") or {}).get("line"), evidence=str(extra.get("lines", ""))[:200],
                cause="Semgrep rule match.", impact="See rule message.", recommendation="Review and fix per rule guidance.")
