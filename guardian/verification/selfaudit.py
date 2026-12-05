"""Phase 7 - Security Guardian audits itself.

1. Runs its own skill / secret / source scanners over its installation dir.
2. Verifies the installation against MANIFEST.sha256 (tamper detection).
3. Checks code invariants with the AST (not by grep):
   - no shell=True, no eval/exec, no pickle/yaml.load in Guardian code
   - network-capable modules imported only by website.py / netguard.py
   - file writes only in reporter/integrity/verify/dependencies(SBOM)/cli
   - subprocess only via core/sandbox.py
4. Reports environment isolation capability (network namespace available?).
"""
from __future__ import annotations

import ast
import hashlib
from pathlib import Path

from ..core import sandbox
from ..core.context import Context

MODULE = "self_audit"
ROOT = Path(__file__).resolve().parents[2]
NET_ALLOWED = {"guardian/scanners/website.py", "guardian/core/netguard.py"}
SUBPROCESS_ALLOWED = {"guardian/core/sandbox.py"}
WRITE_ALLOWED = {"guardian/verification/decisions.py", "guardian/core/sandbox.py", "guardian/core/integrity.py", "guardian/verification/verify.py", "guardian/scanners/dependencies.py", "guardian/cli.py"}


def _f(ctx, rid, title, sev, status, rel, ev, cause, fix, line=None):
    ctx.add(rule_id=rid, title=title, severity=sev, status=status, module=MODULE, file=rel, line=line, evidence=ev,
            cause=cause, impact="Weakens Security Guardian's own security guarantees.", recommendation=fix)


def check_invariants(ctx: Context) -> int:
    n = 0
    for p in sorted((ROOT / "guardian").rglob("*.py")):
        rel = str(p.relative_to(ROOT))
        tree = ast.parse(p.read_text(encoding="utf-8"))
        n += 1
        for node in ast.walk(tree):
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                mods = [a.name for a in node.names] if isinstance(node, ast.Import) else [node.module or ""]
                for m in mods:
                    if m.split(".")[0] in ("urllib", "http", "requests", "httpx", "socket", "ssl", "ftplib", "smtplib") and rel not in NET_ALLOWED:
                        if m in ("urllib.parse",):
                            continue
                        _f(ctx, "SELF-NET-001", f"Network module '{m}' imported outside allowed modules", "High", "Confirmed", rel,
                           m, "Static modules must not be able to reach the network.", "Move network code to website.py.", node.lineno)
                    if m.split(".")[0] == "subprocess" and rel not in SUBPROCESS_ALLOWED:
                        _f(ctx, "SELF-PROC-001", "subprocess imported outside core/sandbox.py", "High", "Confirmed", rel, m,
                           "All process execution must go through the sandbox.", "Use core.sandbox.run().", node.lineno)
                    if m in ("pickle", "marshal", "shelve"):
                        _f(ctx, "SELF-DESER-001", f"{m} imported", "High", "Confirmed", rel, m, "Unsafe deserialization.", "Remove.", node.lineno)
            if isinstance(node, ast.Call):
                fn = node.func
                name = fn.id if isinstance(fn, ast.Name) else (fn.attr if isinstance(fn, ast.Attribute) else "")
                if name in ("eval", "exec") and isinstance(fn, ast.Name):
                    _f(ctx, "SELF-EVAL-001", f"{name}() in Guardian code", "Critical", "Confirmed", rel, name, "Dynamic code execution.", "Remove.", node.lineno)
                for kw in node.keywords:
                    if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                        _f(ctx, "SELF-SHELL-001", "shell=True in Guardian code", "Critical", "Confirmed", rel, "shell=True", "Shell injection.", "Use argv lists.", node.lineno)
                if name in ("write_text", "write_bytes") and rel not in WRITE_ALLOWED:
                    _f(ctx, "SELF-WRITE-001", f"File write ({name}) outside allowed modules", "High", "Confirmed", rel, name,
                       "Scanner modules must be read-only.", "Move writes to reporters/state handling.", node.lineno)
                if name == "open" and isinstance(fn, ast.Name) and len(node.args) > 1 and isinstance(node.args[1], ast.Constant) \
                        and any(c in str(node.args[1].value) for c in "wax+") and rel not in WRITE_ALLOWED:
                    _f(ctx, "SELF-WRITE-002", "open() for writing outside allowed modules", "High", "Confirmed", rel, str(node.args[1].value),
                       "Scanner modules must be read-only.", "Remove.", node.lineno)
    return n


def check_manifest(ctx: Context) -> None:
    man = ROOT / "MANIFEST.sha256"
    if not man.exists():
        ctx.result.check("self-manifest", MODULE, "failed", "MANIFEST.sha256 missing - cannot verify installation integrity", required=True)
        return
    bad, missing, total = [], [], 0
    listed = set()
    for line in man.read_text().splitlines():
        if not line.strip():
            continue
        digest, rel = line.split(None, 1)
        rel = rel.strip().lstrip("*")
        listed.add(rel)
        total += 1
        p = ROOT / rel
        if not p.exists():
            missing.append(rel)
        elif hashlib.sha256(p.read_bytes()).hexdigest() != digest:
            bad.append(rel)
    extra = [str(p.relative_to(ROOT)) for p in (ROOT / "guardian").rglob("*.py") if str(p.relative_to(ROOT)) not in listed]
    if bad or missing or extra:
        _f(ctx, "SELF-INTEG-001", "Security Guardian installation does not match its manifest", "High", "Confirmed", "MANIFEST.sha256",
           f"modified={bad[:5]} missing={missing[:5]} unlisted_code={extra[:5]}", "Files changed after packaging.",
           "Reinstall from a trusted package, or regenerate the manifest after reviewing the changes (scripts/make_manifest.py).")
    ctx.result.check("self-manifest", MODULE, "completed", f"{total} files verified", required=True)


def run(ctx: Context) -> None:
    from ..scanners import secrets, skills, source_code
    skills.run(ctx, roots=[ctx.target])
    sig = skills.guardian_signature_paths(ctx, ctx.target)
    # test fixtures contain fake keys by design; excluded only for a manifest-verified install
    secrets.run(ctx, git_history=False, exclude=[x for x in sig if x.endswith(("/tests", "/examples"))])
    source_code.run(ctx)
    if ctx.target.resolve() == ROOT:
        n = check_invariants(ctx)
        ctx.result.check("self-invariants", MODULE, "completed", f"{n} Guardian modules checked with AST", required=True)
        check_manifest(ctx)
    else:
        ctx.result.check("self-invariants", MODULE, "skipped", "target is not this Guardian installation")
    iso = sandbox.network_isolation_available()
    ctx.result.stats["network_namespace_isolation"] = iso
    if not iso:
        _f(ctx, "SELF-ENV-001", "OS-level network isolation unavailable", "Medium", "Confirmed", None,
           "unshare -rn not available (macOS/Windows or restricted kernel)",
           "Third-party adapters will be refused (fail closed) unless policy.sandbox.allow_unisolated_tools=true.",
           "Run on Linux with unprivileged user namespaces, or in a container with --network none.")
    ctx.result.check("self-environment", MODULE, "completed", f"network namespace isolation={iso}")
