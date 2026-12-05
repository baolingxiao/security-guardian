"""Finding / report data model.

Every scanner returns Finding objects. Evidence strings MUST pass through
redact() before being stored -- Finding.__post_init__ enforces this so that a
scanner author cannot forget.
"""
from __future__ import annotations

import dataclasses
import hashlib
from dataclasses import dataclass, field
from typing import Any

from .redact import redact_text

SEVERITIES = ["Critical", "High", "Medium", "Low", "Informational"]
SEVERITY_RANK = {s: i for i, s in enumerate(SEVERITIES)}

# Verification states required by the spec.
STATUSES = [
    "Confirmed",       # proven by deterministic evidence (e.g. literal secret, missing RLS statement)
    "Suspected",       # high-confidence heuristic, needs human confirmation
    "Needs Review",    # a risk that only a human can judge (business intent)
    "False Positive",
    "Risk Accepted",   # user accepted the risk with a reason and an expiry (never yields PASS)
    "Not Tested",
    "Not Applicable",
    "Fixed",           # no longer present in a re-scan
    "Verified",        # fixed AND the re-scan of that check completed without error
]

MAX_EVIDENCE = 300


def clean(value: Any, limit: int | None = None) -> Any:
    """Redact secrets and neutralise control characters in any string coming from scanned
    content, so it cannot leak credentials or forge report / terminal structure."""
    if isinstance(value, str):
        v = redact_text(value).replace("«", "‹").replace("»", "›")  # cannot close the «untrusted» quotes
        v = "".join(ch if (ch.isprintable() or ch == " ") else "\u2423" for ch in v)
        if limit and len(v) > limit:
            v = v[:limit] + "…"
        return v
    if isinstance(value, dict):
        return {clean(k): clean(x) for k, x in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [clean(x) for x in value]
    return value


def clean_location(file: str | None) -> str | None:
    if file and file.startswith(("http://", "https://")):
        file = file.split("?", 1)[0].split("#", 1)[0]  # query strings often carry tokens
    return clean(file, 400) if file else file


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: str
    status: str
    module: str
    file: str | None = None
    line: int | None = None
    evidence: str = ""
    cause: str = ""
    impact: str = ""
    recommendation: str = ""
    verify_hint: str = ""
    cwe: str | None = None
    owasp: str | None = None
    confidence: str = "medium"  # low / medium / high
    extra: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.severity not in SEVERITY_RANK:
            raise ValueError(f"bad severity {self.severity}")
        if self.status not in STATUSES:
            raise ValueError(f"bad status {self.status}")
        # redact secrets and neutralise control characters in EVERY text field
        self.evidence = clean(self.evidence or "", MAX_EVIDENCE)
        self.title = clean(self.title, 200)
        self.file = clean_location(self.file)
        for name in ("cause", "impact", "recommendation", "verify_hint"):
            setattr(self, name, clean(getattr(self, name) or "", 2000))
        self.extra = clean(self.extra)

    @property
    def fingerprint(self) -> str:
        """Stable id used by `verify` to match findings across scans.
        Line numbers are excluded so unrelated edits don't break matching."""
        basis = f"{self.rule_id}|{self.file or ''}|{self.evidence[:80]}"
        return hashlib.sha256(basis.encode("utf-8", "replace")).hexdigest()[:16]

    def to_dict(self) -> dict[str, Any]:
        d = dataclasses.asdict(self)
        d["fingerprint"] = self.fingerprint
        return d


@dataclass
class CheckRecord:
    """Records that a check ran (or didn't) -- used for coverage and fail-closed gating."""
    name: str
    module: str
    state: str  # completed / skipped / failed / not_applicable
    detail: str = ""
    required: bool = False

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


@dataclass
class ScanResult:
    mode: str
    target: str
    started: str
    finished: str = ""
    findings: list[Finding] = field(default_factory=list)
    checks: list[CheckRecord] = field(default_factory=list)
    engines: dict[str, str] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    stats: dict[str, Any] = field(default_factory=dict)
    gate: dict[str, Any] = field(default_factory=dict)
    plan: dict = field(default_factory=dict)
    verdict: dict = field(default_factory=dict)
    scanned: set[str] = field(default_factory=set)  # rel paths actually read this run (used by verify)

    def add(self, f: Finding) -> None:
        self.findings.append(f)

    def check(self, name: str, module: str, state: str, detail: str = "", required: bool = False) -> None:
        self.checks.append(CheckRecord(clean(name, 200), module, state, clean(detail, 1000), required))

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": "security-guardian",
            "mode": self.mode,
            "target": clean(self.target),
            "started": self.started,
            "finished": self.finished,
            "engines": clean(self.engines),
            "stats": clean(self.stats),
            "gate": self.gate,
            "verdict": clean(self.verdict),
            "plan": clean(self.plan),
            "findings": [f.to_dict() for f in sorted(self.findings, key=lambda x: (SEVERITY_RANK[x.severity], x.file or "", x.line or 0))],
            "checks": [c.to_dict() for c in self.checks],
            "errors": [clean(e, 1000) for e in self.errors],
            "warnings": [clean(w, 1000) for w in self.warnings],
        }
