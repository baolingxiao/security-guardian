"""Trivy adapter (Apache-2.0) - container image / filesystem misconfiguration.

Supply-chain note (RESEARCH.md): Trivy v0.69.4, setup-trivy and most
trivy-action tags were compromised in March 2026 (GHSA-69fq-xp46-6x23 /
CVE-2026-33634). Guardian refuses to run known-compromised versions and
always runs Trivy with --offline-scan --skip-db-update inside the sandbox.
"""
from __future__ import annotations

import re

from ..core.context import Context
from . import base

MODULE = "dependencies"
COMPROMISED = {"0.69.4", "0.69.5", "0.69.6"}


def maybe_run(ctx: Context) -> None:
    exe = base.tool_path("trivy")
    if not exe:
        base.missing(ctx, MODULE, "trivy", "container image CVE scanning not performed")
        return
    v = base.version(ctx, exe, ["--version"])
    m = re.search(r"(\d+\.\d+\.\d+)", v)
    if m and m.group(1) in COMPROMISED:
        ctx.result.check("adapter:trivy", MODULE, "failed",
                         f"trivy {m.group(1)} is a KNOWN-COMPROMISED release (CVE-2026-33634); refusing to run. Reinstall a safe version and rotate credentials on this machine.", required=True)
        ctx.add(rule_id="DEP-TOOL-001", title=f"Known-compromised Trivy {m.group(1)} installed", severity="Critical", status="Confirmed",
                module=MODULE, evidence=v, cause="Malicious Trivy release from the March 2026 supply-chain attack.",
                impact="Credential-stealing malware may have run on this machine/CI.",
                recommendation="Remove it, install a verified release, rotate all secrets accessible from this environment.")
        return
    ctx.result.engines["trivy"] = v
    data = base.run_json(ctx, MODULE, "trivy", [exe, "fs", "--offline-scan", "--skip-db-update", "--format", "json",
                                                 "--scanners", "vuln,misconfig", "--quiet", str(ctx.target)])
    for res in (data or {}).get("Results", []) if isinstance(data, dict) else []:
        for vv in res.get("Vulnerabilities") or []:
            ctx.add(rule_id=f"DEP-CVE-{vv.get('VulnerabilityID')}", title=f"{vv.get('PkgName')}@{vv.get('InstalledVersion')}: {str(vv.get('Title', ''))[:80]}",
                    severity={"CRITICAL": "Critical", "HIGH": "High", "MEDIUM": "Medium", "LOW": "Low"}.get(vv.get("Severity"), "Informational"),
                    status="Confirmed", module=MODULE, file=res.get("Target"), evidence=f"{vv.get('VulnerabilityID')} fixed in {vv.get('FixedVersion')}",
                    cause="Trivy advisory match.", impact="See advisory.", recommendation=f"Upgrade to {vv.get('FixedVersion') or 'a fixed version'}.", owasp="A03:2025")
