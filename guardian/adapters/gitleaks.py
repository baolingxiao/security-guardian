"""gitleaks adapter (MIT). Runs `gitleaks dir` with redaction; never `git` mode with network."""
from __future__ import annotations

import os
import tempfile

from ..core.context import Context
from . import base

MODULE = "secrets"


def maybe_run(ctx: Context) -> None:
    exe = base.tool_path("gitleaks")
    if not exe:
        base.missing(ctx, MODULE, "gitleaks", "built-in secret rules were used instead")
        return
    ctx.result.engines["gitleaks"] = base.version(ctx, exe, ["version"])
    # --redact=100 so the tool itself never prints full secrets; report to stdout as JSON
    data = base.run_json(ctx, MODULE, "gitleaks", [exe, "dir", str(ctx.target), "--redact=100", "--no-banner",
                                                    "--report-format", "json", "--report-path", "/dev/stdout", "--exit-code", "0"])
    for item in data or []:
        if not isinstance(item, dict):
            continue
        ctx.add(rule_id=f"SECRET-GL-{str(item.get('RuleID', 'unknown'))[:40]}", title=f"gitleaks: {item.get('Description', '')}"[:120],
                severity="High", status="Confirmed", module=MODULE, file=os.path.relpath(str(item.get("File", "")), ctx.target),
                line=item.get("StartLine") if isinstance(item.get("StartLine"), int) else None,
                evidence=str(item.get("Match", ""))[:200], cwe="CWE-798", owasp="A04:2025",
                cause="Detected by gitleaks.", impact="Credential exposure.",
                recommendation="Rotate the credential and remove it from code and history.", confidence="high")
