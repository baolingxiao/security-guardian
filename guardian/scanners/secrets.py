"""Module E - Secrets detection (working tree, build output, git history).

Values are never stored: each hit is masked immediately (first 4 chars +
length + sha256 prefix). Uses gitleaks via adapter when installed; the
built-in detector always runs so a missing tool never means "no secrets".
"""
from __future__ import annotations

import math
import re
from collections import Counter
from pathlib import Path

from ..core import sandbox
from ..core.context import Context, iter_lines, apply_context_rules, load_context_rules
from ..core.redact import SECRET_PATTERNS, is_placeholder, mask

MODULE = "secrets"

SKIP_FILES = ("package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "uv.lock", "Cargo.lock", "go.sum", "composer.lock")
CLIENT_DIRS = ("dist", "build", ".next/static", "out", "public", "static")
HIGH = {"gitlab-token", "sendgrid-key", "azure-storage-key", "supabase-secret", "aws-access-key-id", "github-token", "github-fine-grained", "anthropic-key", "openai-key", "stripe-secret",
        "private-key", "gcp-service-account", "slack-token", "npm-token", "hf-token", "db-url-password", "stripe-webhook-secret"}

ROTATE = ("1) Revoke/rotate the credential at the provider NOW (deleting it from code does not invalidate it). "
          "2) Replace it with an environment variable / secret manager reference. "
          "3) If it was committed, purge it from git history (git filter-repo / BFG) and force-push, and treat it as compromised anyway. "
          "4) Check the provider's access logs for misuse.")


def entropy(s: str) -> float:
    if not s:
        return 0.0
    c = Counter(s)
    return -sum(n / len(s) * math.log2(n / len(s)) for n in c.values())


def _is_test_path(rel: str) -> bool:
    return bool(re.search(r"(^|/)(tests?|__tests__|spec|fixtures?|examples?|mocks?)(/|$)|\.(test|spec)\.", rel))


EXAMPLE_FILE = re.compile(r"(^|/)[^/]*\.(example|sample|template|dist)(\.[\w]+)?$|(^|/)\.env\.(example|sample|template)$", re.I)


def _jwt_claims(token: str) -> dict:
    import base64
    import json
    try:
        payload = token.split(".")[1]
        data = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _supabase_service_role(token: str) -> bool:
    import base64
    import json
    try:
        payload = token.split(".")[1]
        data = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
        return data.get("role") == "service_role"
    except Exception:
        return False


def scan_text(ctx: Context, rel: str, text: str, origin: str = "file") -> int:
    hits = 0
    client = any(rel.startswith(d + "/") or f"/{d}/" in rel for d in CLIENT_DIRS) or rel.endswith((".map",))
    for lineno, line in iter_lines(text):
        for rid, name, pat in SECRET_PATTERNS:
            for m in pat.finditer(line):
                val = m.group(m.lastindex) if m.lastindex else m.group(0)
                if not val or is_placeholder(val):
                    continue
                if rid in ("generic-assignment", "env-assignment"):
                    if entropy(val) < 3.0 or len(val) < 12 or re.fullmatch(r"[a-z_.]+\(?.*", val):
                        continue
                    if re.search(r"(?i)(process\.env|os\.environ|getenv)", line):
                        continue
                sev = "Critical" if rid in HIGH else "High"
                title = name
                if rid == "jwt" and _supabase_service_role(val):
                    rid, title, sev = "supabase-service-role", "Supabase service_role key (bypasses RLS)", "Critical"
                elif rid == "jwt":
                    claims = _jwt_claims(val)
                    if claims.get("iss") == "supabase-demo":
                        continue  # publicly documented Supabase local-development demo key
                    sev = "Medium"
                if rid == "stripe-test-secret":
                    sev = "Medium"
                status = "Confirmed"
                if EXAMPLE_FILE.search(rel) and rid not in HIGH and not (rid == "supabase-service-role"):
                    status, sev = "Needs Review", "Low"
                    title += " in example/template file"
                if _is_test_path(rel) and rid not in HIGH:
                    status, sev = "Needs Review", "Low"
                if client and sev in ("High", "Critical", "Medium"):
                    title += " in client-side bundle"
                    sev = "Critical"
                if rid == "google-api-key":
                    # Firebase web keys are designed to be public; risk depends on restrictions
                    sev, status = "Low", "Needs Review"
                    title = "Google/Firebase API key (public by design; verify API restrictions)"
                ctx.add(rule_id=f"SECRET-{rid.upper()}", title=title, severity=sev, status=status, module=MODULE,
                        file=rel, line=lineno if origin == "file" else None,
                        evidence=f"[{origin}] {mask(val)}", cwe="CWE-798", owasp="A04:2025",
                        cause="A credential is stored in plain text " + ("in git history." if origin.startswith("git") else "in the repository."),
                        impact="Anyone with access to the code/history (or the website, for client bundles) can use this credential.",
                        recommendation=ROTATE, verify_hint="Re-run scan-secrets (including --git-history). Also confirm the old key is revoked at the provider.",
                        confidence="high" if rid in HIGH else "medium")
                hits += 1
                break  # one finding per pattern per line
    return hits


def scan_env_files(ctx: Context) -> None:
    for ev in ctx.events():
        if ev.kind != "file":
            continue
        n = ev.path.name
        if re.fullmatch(r"\.env(\.(local|production|prod|development|dev|staging))?", n):
            gi = ctx.target / ".gitignore"
            ignored = False
            if gi.is_file():
                t = ctx.text(gi) or ""
                ignored = bool(re.search(r"(?m)^\s*\.env(\*|\.\*|\.local)?\s*$|^\s*\*\.env", t)) or n in t
            ctx.add(rule_id="SECRET-ENVFILE-001", title=f"Environment file {n} present" + ("" if ignored else " and NOT git-ignored"),
                    severity="Low" if ignored else "High", status="Confirmed", module=MODULE, file=ev.rel, evidence=n,
                    cwe="CWE-538", cause="Env files usually hold production credentials.",
                    impact="If committed or deployed as a static file, all secrets inside leak.",
                    recommendation="Add `.env*` (except .env.example) to .gitignore; keep secrets in the host's secret manager.")


def scan_git_history(ctx: Context, max_commits: int = 500) -> None:
    g = ctx.target / ".git"
    if not g.exists():
        ctx.result.check("git-history", MODULE, "not_applicable", "not a git repository")
        return
    if not g.is_dir() or g.is_symlink():
        ctx.result.check("git-history", MODULE, "failed", ".git is a file/symlink pointing elsewhere - history not scanned (scope)", required=True)
        return
    try:
        r = sandbox.git(["log", "-p", "--all", f"-n{max_commits}", "--format=commit %H", "--unified=0"], ctx.target, timeout=300)
    except (FileNotFoundError, sandbox.SandboxRefused) as e:
        ctx.result.check("git-history", MODULE, "failed", f"git unavailable: {e}", required=True)
        return
    if r.truncated:
        ctx.result.check("git-history", MODULE, "failed", "git history output exceeded the size cap and was truncated", required=True)
        return
    if r.returncode != 0 or r.timed_out:
        ctx.result.check("git-history", MODULE, "failed", f"git log failed rc={r.returncode} timeout={r.timed_out}", required=True)
        return
    ctx.result.engines["git"] = f"{r.binary} sha256:{r.binary_sha256[:12]}"
    commit, fname, hits = "", "", 0
    buf: list[str] = []

    def flush():
        nonlocal hits
        if buf and fname and not fname.endswith(SKIP_FILES):
            hits += scan_text(ctx, fname, "\n".join(buf), origin=f"git:{commit[:10]}")
    for line in r.stdout.splitlines():
        if line.startswith("commit "):
            flush(); buf = []
            commit = line[7:]
        elif line.startswith("+++ "):
            flush(); buf = []
            fname = line[4:].strip().strip('"')
            fname = fname[2:] if fname.startswith("b/") else fname
        elif line.startswith("+") and not line.startswith("+++"):
            buf.append(line[1:])
    flush()
    # history findings duplicate working-tree ones; keep both but mark origin in evidence
    cnt = sandbox.git(["rev-list", "--all", "--count"], ctx.target)
    total = int(cnt.stdout.strip() or 0) if cnt.returncode == 0 and cnt.stdout.strip().isdigit() else None
    if total and total > max_commits:
        ctx.result.warnings.append(f"git history has {total} commits; only the newest {max_commits} were scanned")
    ctx.result.check("git-history", MODULE, "completed", f"{min(total or max_commits, max_commits)} commit(s) scanned (added lines), {hits} hit(s)")


def run(ctx: Context, git_history: bool = True, exclude: list[str] | None = None) -> None:
    n = 0
    ctx_rules = load_context_rules(MODULE)
    for ev, text in ctx.files():
        if ev.path.name in SKIP_FILES:
            continue
        if exclude and any(str(ev.path) == x or str(ev.path).startswith(x + "/") for x in exclude):
            continue
        n += 1
        scan_text(ctx, ev.rel, text)
        apply_context_rules(ctx, ctx_rules, ev, text, MODULE)
    scan_env_files(ctx)
    ctx.result.check("secrets-files", MODULE, "completed", f"{n} text files scanned")
    if git_history:
        scan_git_history(ctx)
    else:
        ctx.result.check("git-history", MODULE, "skipped", "disabled by --no-git-history")
    from ..adapters import gitleaks
    gitleaks.maybe_run(ctx)
