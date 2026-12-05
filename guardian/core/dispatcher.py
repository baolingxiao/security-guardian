"""Mode dispatcher. Builds the scope, applies the network policy, runs scanners,
evaluates the gate and writes reports. Never writes inside the scanned target."""
from __future__ import annotations

import os
import signal
import time
from pathlib import Path

from . import netguard, sandbox
from .context import Context
from .findings import ScanResult
from .integrity import state_dir
from .policy_engine import Policy
from .scope_validator import ScopedReader, ScopeError

STATIC_MODES = {"scan-installed", "scan-skills", "scan-mcp", "scan-code", "scan-secrets", "scan-dependencies", "scan-deployment",
                "full-audit", "pre-release", "self-audit"}
FULL = ["secrets", "source_code", "business_logic", "dependencies", "deployment", "mcp", "skills"]


def now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


class ScanTimeout(Exception):
    pass


def _alarm(seconds: int):
    if hasattr(signal, "SIGALRM"):
        def h(*_):
            raise ScanTimeout(f"scan exceeded {seconds}s")
        signal.signal(signal.SIGALRM, h)
        signal.alarm(seconds)


def _cancel_alarm():
    if hasattr(signal, "SIGALRM"):
        signal.alarm(0)


def _git_dir_ok(target: Path) -> bool:
    g = target / ".git"
    # a .git FILE ("gitdir: /elsewhere") or symlink would make git read outside the authorised scope
    return g.is_dir() and not g.is_symlink()


def _blob_sha1(data: bytes) -> str:
    import hashlib
    return hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()


def changed_files(target: Path, ref: str) -> set[str]:
    """Files changed since `ref`, computed WITHOUT letting git touch the working tree.

    `git diff <ref>` against the worktree can run clean/smudge filter programs configured
    by a malicious repository (.gitattributes + .git/config). We therefore only use
    tree-to-tree diffs and index reads, and hash working-tree files ourselves."""
    if not ref or ref.startswith("-") or any(c in ref for c in " ;|&$`\n"):
        raise ScopeError("invalid git ref")
    if not _git_dir_ok(target):
        raise ScopeError(".git is missing, a file, or a symlink - refusing git operations")
    r = sandbox.git(["diff", "--name-only", "--diff-filter=ACMR", ref, "HEAD", "--"], target)
    if r.returncode != 0:
        raise ScopeError(f"git diff failed: {r.stderr[:200]}")
    files = {l.strip() for l in r.stdout.splitlines() if l.strip()}
    idx = sandbox.git(["ls-tree", "-r", "-z", "HEAD"], target)
    if idx.returncode != 0:
        raise ScopeError(f"git ls-tree failed: {idx.stderr[:200]}")
    tracked = {}
    for entry in idx.stdout.split("\0"):
        if "\t" in entry:
            meta, path = entry.split("\t", 1)
            parts = meta.split()  # mode type sha
            if len(parts) >= 3:
                tracked[path] = parts[2]
    reader = ScopedReader([target])
    for ev in reader.walk():
        if ev.kind != "file":
            continue
        rel = ev.rel
        if rel not in tracked:
            files.add(rel)  # untracked
        else:
            try:
                if _blob_sha1(reader.read_bytes(ev.path)) != tracked[rel]:
                    files.add(rel)
            except ScopeError:
                files.add(rel)
    return files


def run_mode(mode: str, target: str | None, *, policy: Policy, roots: list[str] | None = None, options: dict | None = None) -> ScanResult:
    options = options or {}
    started = now()
    result = ScanResult(mode=mode, target=str(target or roots or ""), started=started)
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        result.warnings.append("Running as root. Security Guardian needs no privileges; run it as a normal user.")
    if mode in STATIC_MODES:
        netguard.deny_network()
    _alarm(policy["limits"]["scan_timeout_seconds"])
    try:
        if mode == "scan-website":
            from ..scanners import website
            # website mode has no file scope; a dummy context with an empty temp dir keeps the API uniform
            tmp = state_dir() / "empty"
            tmp.mkdir(exist_ok=True)
            ctx = Context(Path(tmp), ScopedReader([tmp], policy.limits()), policy, result, options)
            website.run(ctx, str(target), options.get("authorize", []), options.get("level") or policy["website"]["default_level"])
        else:
            scan_roots = [Path(r) for r in (roots or [target])]
            reader = ScopedReader(scan_roots, policy.limits())
            sandbox.FORBIDDEN_ROOTS[:] = [str(r) for r in reader.roots] + [os.getcwd()]
            tpath = reader.roots[0]
            result.target = str(tpath) if len(reader.roots) == 1 else ", ".join(map(str, reader.roots))
            ctx = Context(tpath, reader, policy, result, options)
            if options.get("changed_since"):
                ctx.only_files = changed_files(tpath, options["changed_since"])
                result.stats["diff_audit"] = {"ref": options["changed_since"], "files": sorted(ctx.only_files)[:200]}
            _run_static(mode, ctx, reader, options)
            from .context import record_coverage
            record_coverage(ctx)
            result.stats["files_seen"] = reader.files_seen
            result.stats["bytes_read"] = reader.bytes_read
    except ScanTimeout as e:
        result.errors.append(str(e))
        result.check("runtime", "core", "failed", str(e), required=True)
    except ScopeError as e:
        result.errors.append(f"scope error: {e}")
        result.check("scope", "core", "failed", str(e), required=True)
    except Exception as e:  # noqa: BLE001 - fail closed: record and continue to reporting
        result.errors.append(f"internal error: {type(e).__name__}: {e}")
        result.check("internal", "core", "failed", type(e).__name__, required=True)
    finally:
        _cancel_alarm()
        blocked = netguard.blocked_attempts()
        if blocked:
            result.warnings.append(f"network policy blocked {len(blocked)} connection attempt(s): {sorted(set(blocked))[:5]}")
        netguard.reset()
    result.finished = now()
    return result


def _run_static(mode: str, ctx: Context, reader: ScopedReader, options: dict) -> None:
    from ..scanners import business_logic, dependencies, deployment, mcp, secrets, skills, source_code
    if mode == "scan-skills":
        skills.run(ctx, roots=reader.roots, update_baseline=options.get("update_baseline", False))
    elif mode == "scan-mcp":
        mcp.run(ctx)
    elif mode == "scan-installed":
        skill_roots = [r for r in reader.roots if r.is_dir()]
        if skill_roots:
            skills.run(ctx, roots=skill_roots, update_baseline=options.get("update_baseline", False))
        mcp.run(ctx)
    elif mode == "scan-code":
        source_code.run(ctx)
        business_logic.run(ctx)
    elif mode == "scan-secrets":
        secrets.run(ctx, git_history=not options.get("no_git_history"))
    elif mode == "scan-dependencies":
        dependencies.run(ctx, options.get("sbom"))
    elif mode == "scan-deployment":
        deployment.run(ctx)
    elif mode in ("full-audit", "pre-release"):
        secrets.run(ctx, git_history=not options.get("no_git_history"))
        source_code.run(ctx)
        business_logic.run(ctx)
        dependencies.run(ctx, options.get("sbom"))
        ctx.options["_deps_ran"] = True
        deployment.run(ctx)
        mcp.run(ctx)
        if any(ev.kind == "file" and ev.path.name.lower() == "skill.md" for ev in ctx.events()):
            skills.run(ctx, roots=[ctx.target])
    elif mode == "self-audit":
        from ..verification import selfaudit
        selfaudit.run(ctx)
    else:
        raise ValueError(f"unknown mode {mode}")
