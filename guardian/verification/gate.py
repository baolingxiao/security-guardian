"""Release Security Gate + transparent risk score.

Precedence: BLOCKED > INCOMPLETE > WARNING > PASS.
PASS only means "the required checks ran and no gate rule matched" -- it is
never a statement that the application is secure.
"""
from __future__ import annotations

from ..core.findings import ScanResult

OPEN = {"Confirmed", "Suspected", "Needs Review"}
WEIGHT = {"Critical": 25, "High": 10, "Medium": 4, "Low": 1, "Informational": 0}
STATUS_FACTOR = {"Confirmed": 1.0, "Suspected": 0.6, "Needs Review": 0.3}

SCORE_FORMULA = ("score = max(0, 100 - Σ weight(severity) × factor(status)) over open findings; "
                 "weights Critical 25 / High 10 / Medium 4 / Low 1 / Info 0; factors Confirmed 1.0 / Suspected 0.6 / "
                 "Needs Review 0.3; capped at 60 when any required check is incomplete. The score is an aid for "
                 "prioritisation only, not a measure of security.")


def score(result: ScanResult, incomplete: bool) -> int:
    s = 100.0
    for f in result.findings:
        if f.status in OPEN:
            s -= WEIGHT[f.severity] * STATUS_FACTOR[f.status]
    s = max(0.0, s)
    if incomplete:
        s = min(s, 60.0)
    return round(s)


def evaluate(result: ScanResult, policy: dict, mode: str) -> dict:
    g = policy["gate"]
    reasons_block, reasons_warn, reasons_incomplete = [], [], []
    for f in result.findings:
        if f.status not in OPEN:
            continue
        if f.status == "Confirmed" and f.severity in g["block_on_severity_confirmed"]:
            reasons_block.append(f"{f.severity} confirmed: {f.rule_id} {f.file or ''}")
        elif f.status == "Suspected" and f.severity in g["block_on_severity_suspected"]:
            reasons_block.append(f"{f.severity} suspected: {f.rule_id} {f.file or ''}")
        elif any(f.rule_id.startswith(p) for p in g["block_rule_prefixes"]) and f.status in ("Confirmed", "Suspected") \
                and f.severity in ("Critical", "High"):
            reasons_block.append(f"gate rule {f.rule_id} ({f.severity}, {f.status}) {f.file or ''}")
        elif f.severity in g["warn_on_severity"]:
            reasons_warn.append(f"{f.severity} {f.status}: {f.rule_id}")
    required_modules = set(g["required_checks"].get(mode, []))
    ran_modules = {c.module for c in result.checks if c.state in ("completed", "not_applicable")}
    for m in sorted(required_modules - ran_modules):
        reasons_incomplete.append(f"required module '{m}' did not complete any check")
    manual_pending = []
    for c in result.checks:
        if c.module == "manual":
            if c.state == "skipped" and c.required:
                manual_pending.append(c.name.split(":", 1)[-1])
            continue
        # any FAILED check in a required module, or any failed/skipped check explicitly marked required
        if (c.state == "failed" and (c.module in required_modules or c.required)) or (c.state == "skipped" and c.required):
            reasons_incomplete.append(f"check '{c.name}' {c.state}: {c.detail[:140]}")
    if manual_pending:
        reasons_incomplete.append(f"{len(manual_pending)} manual verification item(s) NOT automatically checked and not signed off "
                                  f"(fail-closed, see 人工核查清单): {', '.join(manual_pending)}")
    if result.errors:
        reasons_incomplete.append(f"{len(result.errors)} scanner error(s) - see report")
    accepted = [f"{f.rule_id} {f.file or ''} (until {f.extra.get('accepted_until')}): {f.extra.get('accepted_reason', '')[:80]}"
                for f in result.findings if f.status == "Risk Accepted"]
    if accepted:
        reasons_warn.insert(0, f"{len(accepted)} risk(s) accepted by the user - not fixed")
    if reasons_block:
        status = "BLOCKED"
    elif reasons_incomplete:
        status = "INCOMPLETE"
    elif reasons_warn:
        status = "WARNING"
    else:
        status = "PASS"
    incomplete = bool(reasons_incomplete)
    return {
        "status": status,
        "blocking": reasons_block[:50],
        "incomplete": reasons_incomplete[:50],
        "warnings": reasons_warn[:50],
        "accepted_risks": accepted[:50],
        "not_automated": manual_pending,
        "score": score(result, incomplete),
        "score_formula": SCORE_FORMULA,
        "disclaimer": "A security gate cannot replace a professional production security assessment. "
                      "No findings does not mean no vulnerabilities.",
    }


EXIT_CODES = {"PASS": 0, "WARNING": 0, "BLOCKED": 2, "INCOMPLETE": 3}
