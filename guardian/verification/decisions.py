"""User decisions on plan items: accept risk / false positive; sign-off of manual checklist items (verified).

Stored in Guardian's state dir (never in the scanned project, so a project cannot
pre-approve its own vulnerabilities). Professional rules applied:
  * every decision needs a reason; risk acceptance needs an expiry (max 90 days)
  * expired acceptances are ignored automatically
  * leaked secrets cannot be risk-accepted (they must be rotated)
  * accepted risks never produce PASS: the gate is at least WARNING and lists them
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
from pathlib import Path

from ..core.integrity import state_dir

MAX_DAYS = 90


def _path(target: Path) -> Path:
    key = hashlib.sha256(str(Path(target).resolve()).encode()).hexdigest()[:24]
    return state_dir() / "decisions" / f"{key}.json"


def load(target: Path) -> list[dict]:
    p = _path(target)
    if not p.exists():
        return []
    try:
        return json.loads(p.read_text()).get("decisions", [])
    except (json.JSONDecodeError, OSError):
        return []


def record(target: Path, key: str, decision: str, reason: str, expires: str | None, category: str) -> dict:
    if decision not in ("accept", "false_positive", "revoke", "verified"):
        raise ValueError("decision must be accept, false_positive, verified or revoke")
    if decision == "verified":
        if not key.startswith("MANUAL-"):
            raise ValueError("--verified is only for manual checklist items (MANUAL-...)")
        today = dt.date.today()
        exp = dt.date.fromisoformat(expires) if expires else today + dt.timedelta(days=MAX_DAYS)
        if exp <= today or (exp - today).days > MAX_DAYS:
            raise ValueError(f"--expires must be in the future and at most {MAX_DAYS} days away")
        expires = exp.isoformat()
    if decision != "revoke" and len(reason.strip()) < 10:
        raise ValueError("a reason of at least 10 characters is required")
    if decision == "accept":
        if category == "secret":
            raise ValueError("leaked secrets cannot be risk-accepted: revoke/rotate the credential instead")
        if not expires:
            raise ValueError("risk acceptance needs --expires YYYY-MM-DD")
        exp = dt.date.fromisoformat(expires)
        today = dt.date.today()
        if exp <= today or (exp - today).days > MAX_DAYS:
            raise ValueError(f"--expires must be in the future and at most {MAX_DAYS} days away")
    items = [d for d in load(target) if d["key"] != key]
    entry = {"key": key, "decision": decision, "reason": reason.strip(), "expires": expires,
             "decided": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}
    if decision != "revoke":
        items.append(entry)
    p = _path(target)
    p.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp = p.with_suffix(".tmp")
    tmp.write_text(json.dumps({"target": str(Path(target).resolve()), "decisions": items}, indent=1, ensure_ascii=False))
    os.replace(tmp, p)
    os.chmod(p, 0o600)
    return entry


def apply(result, target: Path) -> None:
    from .plan import category, plan_key
    decisions = {d["key"]: d for d in load(target)}
    if not decisions:
        return
    today = dt.date.today()
    applied = 0
    for f in result.findings:
        if f.status not in ("Confirmed", "Suspected", "Needs Review"):
            continue
        d = decisions.get(plan_key(f.rule_id, f.recommendation))
        if not d:
            continue
        if d["decision"] == "accept":
            if not d.get("expires") or dt.date.fromisoformat(d["expires"]) < today or category(f.rule_id) == "secret":
                f.extra["expired_risk_acceptance"] = d.get("expires")
                continue
            f.extra.update({"previous_status": f.status, "accepted_reason": d["reason"], "accepted_until": d["expires"]})
            f.status = "Risk Accepted"
        elif d["decision"] == "false_positive":
            f.extra.update({"previous_status": f.status, "false_positive_reason": d["reason"]})
            f.status = "False Positive"
        applied += 1
    result.stats["decisions_applied"] = applied
