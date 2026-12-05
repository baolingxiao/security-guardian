"""Remediation verification: compare a re-scan with the stored previous scan.

The baseline lives in Guardian's state dir (outside the scanned project) so
the project cannot tamper with it.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

from ..core.findings import Finding, ScanResult
from ..core.integrity import state_dir


def _path(target: Path, mode: str) -> Path:
    key = hashlib.sha256(f"{target.resolve()}|{mode}".encode()).hexdigest()[:24]
    return state_dir() / "scans" / f"{key}.json"


def save(result: ScanResult, target: Path, mode: str) -> Path:
    p = _path(target, mode)
    p.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp = p.with_suffix(".tmp")
    tmp.write_text(json.dumps(result.to_dict(), indent=1))
    os.replace(tmp, p)
    os.chmod(p, 0o600)
    return p


def load(target: Path, mode: str) -> dict | None:
    p = _path(target, mode)
    return json.loads(p.read_text()) if p.exists() else None


def compare(previous: dict, current: ScanResult) -> dict:
    cur = {f.fingerprint: f for f in current.findings}
    prev = {f["fingerprint"]: f for f in previous.get("findings", []) if f.get("status") not in ("Fixed", "Verified", "False Positive")}
    completed_modules = {c.module for c in current.checks if c.state == "completed"}
    failed_modules = {c.module for c in current.checks if c.state == "failed" and c.required}
    fixed, still, new = [], [], []
    for fp, f in prev.items():
        if fp in cur:
            still.append(fp)
            continue
        fpath = f.get("file") or ""
        from_history = str(f.get("evidence", "")).startswith("[git:")
        rescanned = (not fpath) or from_history or fpath.startswith(("http://", "https://")) or fpath in current.scanned \
            or any(fpath.startswith(s.rstrip("/") + "/") for s in current.scanned if s.endswith("/"))
        if not rescanned:
            # file was not read in this run (diff audit, size limit, deleted...) - cannot claim anything
            rec_status, note = "Not Tested", "file was not re-scanned in this run; previous finding carried over unverified"
            still.append(fp)
            current.add(Finding(**{k: f[k] for k in ("rule_id", "title", "severity", "module", "file", "line", "evidence", "cause",
                                                       "impact", "recommendation", "verify_hint", "cwe", "owasp", "confidence")},
                                status=rec_status, extra={"previous_status": f["status"], "note": note}))
            continue
        verified = f["module"] in completed_modules and f["module"] not in failed_modules
        status = "Verified" if verified else "Fixed"
        rec = Finding(**{k: f[k] for k in ("rule_id", "title", "severity", "module", "file", "line", "evidence", "cause",
                                             "impact", "recommendation", "verify_hint", "cwe", "owasp", "confidence")},
                      status=status, extra={"previous_status": f["status"],
                                            "note": "no longer detected; the module's checks completed" if verified
                                            else "no longer detected, but the module did not complete - not verified"})
        current.add(rec)
        fixed.append({"rule_id": f["rule_id"], "file": f["file"], "status": status})
    for fp, f in cur.items():
        if fp not in prev and f.status not in ("Fixed", "Verified"):
            new.append({"rule_id": f.rule_id, "file": f.file, "severity": f.severity})
            f.extra["new_since_previous_scan"] = True
    summary = {"previous_scan": previous.get("finished"), "fixed_or_verified": fixed, "still_present": len(still),
               "new_findings": new, "regression": bool([n for n in new if n["severity"] in ("Critical", "High")])}
    current.stats["verification"] = summary
    return summary
