"""OSV-Scanner adapter (Apache-2.0). Offline mode only.

Guardian runs `osv-scanner --offline` so no dependency list ever leaves the
machine. The local DB must be downloaded by the user beforehand (an explicit,
network-using step Guardian will not perform). The DB age is recorded; if the
DB is missing or older than the threshold, the CVE check is marked failed /
stale and the release gate becomes INCOMPLETE -- never "no vulnerabilities".
"""
from __future__ import annotations

import os
import time
from pathlib import Path

from ..core.context import Context
from . import base

MODULE = "dependencies"
MAX_DB_AGE_DAYS = 7


def db_dir() -> Path:
    return Path(os.environ.get("OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY") or os.path.join(os.environ.get("TMPDIR", "/tmp"), "osv-scanner"))


def db_age_days() -> float | None:
    d = db_dir()
    if not d.exists():
        return None
    newest = max((p.stat().st_mtime for p in d.rglob("*.zip")), default=None)
    return None if newest is None else (time.time() - newest) / 86400


def maybe_run(ctx: Context) -> bool:
    """Returns True only if a CVE check completed against a fresh DB."""
    exe = base.tool_path("osv-scanner")
    if not exe:
        ctx.result.check("cve-database", MODULE, "failed",
                         "osv-scanner not installed: known-CVE matching NOT performed. Install osv-scanner and run "
                         "`osv-scanner --offline --download-offline-databases .` once (this step uses the network).", required=True)
        return False
    age = db_age_days()
    if age is None:
        ctx.result.check("cve-database", MODULE, "failed", f"no offline OSV database at {db_dir()}", required=True)
        return False
    ctx.result.engines["osv-scanner"] = base.version(ctx, exe, ["--version"]) + f" db_age_days={age:.1f}"
    ctx.result.stats["vuln_db_updated_days_ago"] = round(age, 1)
    if age > MAX_DB_AGE_DAYS:
        ctx.result.check("cve-database", MODULE, "failed", f"OSV database is {age:.0f} days old (> {MAX_DB_AGE_DAYS}); results would be stale", required=True)
        return False
    data = base.run_json(ctx, MODULE, "osv-scanner", [exe, "scan", "source", "--offline", "--format", "json", "-r", str(ctx.target)])
    if data is None:
        ctx.result.check("cve-database", MODULE, "failed", "osv-scanner run failed", required=True)
        return False
    for res in data.get("results", []) if isinstance(data, dict) else []:
        src = (res.get("source") or {}).get("path", "")
        for pkg in res.get("packages", []):
            p = pkg.get("package", {})
            for v in pkg.get("vulnerabilities", []):
                sev = "High"
                for g in pkg.get("groups", []):
                    try:
                        ms = float(g.get("max_severity") or 0)
                        sev = "Critical" if ms >= 9 else "High" if ms >= 7 else "Medium" if ms >= 4 else "Low"
                    except ValueError:
                        pass
                ctx.add(rule_id=f"DEP-CVE-{v.get('id', '?')}", title=f"{p.get('name')}@{p.get('version')}: {str(v.get('summary', ''))[:90]}",
                        severity=sev, status="Confirmed", module=MODULE, file=os.path.relpath(src, ctx.target) if src else None,
                        evidence=f"{p.get('ecosystem')} {p.get('name')} {p.get('version')} {v.get('id')} aliases={v.get('aliases', [])[:3]}",
                        cwe="CWE-1395", owasp="A03:2025", cause="Dependency version matches a published advisory (OSV).",
                        impact="Depends on whether the vulnerable code path is reachable; treat as exploitable until shown otherwise.",
                        recommendation="Upgrade to a fixed version (see advisory).", confidence="high")
    ctx.result.check("cve-database", MODULE, "completed", f"OSV offline DB age {age:.1f} days", required=True)
    return True
