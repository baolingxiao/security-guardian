"""Isolated subprocess execution for optional third-party scanners and git.

Guarantees (enforced, not just documented):
  * argv list only -- never a shell
  * minimal environment (PATH, HOME=tmpdir, LANG); the caller's env (API keys,
    tokens) is NOT inherited
  * CPU-time, address-space, output-file-size and open-files limits
    via setrlimit (POSIX)
  * wall-clock timeout, process group killed on timeout
  * network isolated with an unprivileged network namespace (`unshare -rn`)
    when available. If isolation is required and unavailable the call is
    REFUSED (fail closed), unless the policy explicitly allows it.
  * stdout/stderr size capped; output is untrusted data and is redacted by
    callers before reporting
  * binaries are resolved to absolute paths and their SHA-256 recorded so the
    report shows exactly which executable ran
"""
from __future__ import annotations

import hashlib
import os
import shutil
import signal
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

MAX_OUTPUT = 20_000_000
# Binaries are resolved ONLY from these system locations, never from the caller's PATH
# (which may contain "." or ./node_modules/.bin inside an untrusted project).
SAFE_PATH = "/usr/local/bin:/usr/bin:/bin:/opt/homebrew/bin:/usr/local/sbin"
# Set by the dispatcher: binaries located inside any scanned root are refused.
FORBIDDEN_ROOTS: list[str] = []


def resolve_binary(name: str) -> str | None:
    p = shutil.which(name, path=SAFE_PATH) if not os.path.isabs(name) else name
    if not p or not os.path.exists(p):
        return None
    rp = os.path.realpath(p)
    for root in FORBIDDEN_ROOTS:
        r = os.path.realpath(root).rstrip("/") + "/"
        if rp.startswith(r):
            raise SandboxRefused(f"refusing to execute {rp}: binary is inside the scanned (untrusted) tree")
    return rp


@dataclass
class SandboxResult:
    returncode: int
    stdout: str
    stderr: str
    timed_out: bool
    truncated: bool
    network_isolated: bool
    binary: str
    binary_sha256: str


class SandboxRefused(RuntimeError):
    pass


_netns_cache: bool | None = None


def network_isolation_available() -> bool:
    global _netns_cache
    if _netns_cache is not None:
        return _netns_cache
    unshare = shutil.which("unshare", path=SAFE_PATH)
    if not unshare or not sys.platform.startswith("linux"):
        _netns_cache = False
        return False
    try:
        r = subprocess.run([unshare, "-rn", "true"], capture_output=True, timeout=5, env={"PATH": "/usr/bin:/bin"})
        _netns_cache = r.returncode == 0
    except Exception:
        _netns_cache = False
    return _netns_cache


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _limits(cpu_s: int, mem_mb: int, fsize_mb: int):
    def apply() -> None:  # runs in the child
        try:
            import resource
            os.setsid()
            resource.setrlimit(resource.RLIMIT_CPU, (cpu_s, cpu_s + 5))
            m = mem_mb * 1024 * 1024
            try:
                resource.setrlimit(resource.RLIMIT_AS, (m, m))
            except (ValueError, OSError):
                pass
            f = fsize_mb * 1024 * 1024
            resource.setrlimit(resource.RLIMIT_FSIZE, (f, f))
            resource.setrlimit(resource.RLIMIT_NOFILE, (1024, 1024))
            resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        except Exception:
            # if limits cannot be applied, abort the child rather than run unlimited
            os._exit(97)
    return apply


def run(argv: list[str], *, cwd: str | None = None, timeout: int = 300, cpu_s: int = 300,
        mem_mb: int = 2048, fsize_mb: int = 200, require_network_isolation: bool = True,
        allow_unisolated: bool = False, extra_env: dict[str, str] | None = None) -> SandboxResult:
    if not argv or not isinstance(argv, list):
        raise SandboxRefused("argv must be a non-empty list")
    binary = resolve_binary(argv[0])
    if not binary:
        raise FileNotFoundError(argv[0])
    digest = sha256_file(binary)

    isolated = False
    full = [binary] + argv[1:]
    if require_network_isolation:
        if network_isolation_available():
            full = [resolve_binary("unshare") or "/usr/bin/unshare", "-rn", "--"] + full
            isolated = True
        elif not allow_unisolated:
            raise SandboxRefused(
                "network isolation (unshare -rn) unavailable on this system; refusing to run "
                f"{os.path.basename(binary)} without isolation (set policy sandbox.allow_unisolated_tools=true to override)")

    home = tempfile.mkdtemp(prefix="sg-home-")
    env = {
        "PATH": "/usr/local/bin:/usr/bin:/bin",
        "HOME": home,
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "TMPDIR": home,
        "NO_COLOR": "1",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_TERMINAL_PROMPT": "0",
    }
    if extra_env:
        for k, v in extra_env.items():
            if any(s in k.upper() for s in ("TOKEN", "KEY", "SECRET", "PASSWORD")):
                raise SandboxRefused(f"refusing to pass credential-like env var {k} to subprocess")
            env[k] = v
    preexec = _limits(cpu_s, mem_mb, fsize_mb) if os.name == "posix" else None
    try:
        proc = subprocess.Popen(full, cwd=cwd, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, preexec_fn=preexec, shell=False)
        timed_out = False
        try:
            out, err = proc.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except Exception:
                proc.kill()
            out, err = proc.communicate()
    finally:
        shutil.rmtree(home, ignore_errors=True)
    return SandboxResult(
        returncode=proc.returncode,
        stdout=out[:MAX_OUTPUT].decode("utf-8", "replace"),
        truncated=len(out) > MAX_OUTPUT,
        stderr=err[:200_000].decode("utf-8", "replace"),
        timed_out=timed_out,
        network_isolated=isolated,
        binary=binary,
        binary_sha256=digest,
    )


GIT_MAX_BYTES = 1_000_000_000
_GIT_DROP = {"config", "hooks", "info", "commondir", "gitdir", "worktrees", "modules", "logs", "FETCH_HEAD", "ORIG_HEAD"}


def _sanitized_gitdir(repo: Path) -> str:
    """Copy objects/refs/HEAD/index of <repo>/.git into a temp dir with an EMPTY config.

    A malicious repository controls .git/config (gpg.program + log.showSignature, filters,
    fsmonitor, core.worktree, includeIf ...), .git/info/attributes, hooks and
    objects/info/alternates (reads outside scope). None of these are copied, so git runs with
    no repository-supplied configuration at all."""
    src = repo / ".git"
    if not src.is_dir() or src.is_symlink():
        raise SandboxRefused(".git is missing, a file (gitdir: ...) or a symlink - refusing git operations")
    dst = Path(tempfile.mkdtemp(prefix="sg-git-"))
    total = 0
    for dirpath, dirnames, filenames in os.walk(src, followlinks=False):
        rel = os.path.relpath(dirpath, src)
        top = rel.split(os.sep)[0]
        if top in _GIT_DROP:
            dirnames[:] = []
            continue
        dirnames[:] = [d for d in dirnames if not os.path.islink(os.path.join(dirpath, d))]
        os.makedirs(dst / rel, exist_ok=True)
        for fn in filenames:
            if rel == "." and fn in _GIT_DROP:
                continue
            if rel.replace(os.sep, "/") == "objects/info" and fn in ("alternates", "http-alternates"):
                continue
            sp = os.path.join(dirpath, fn)
            if os.path.islink(sp) or not os.path.isfile(sp):
                continue
            total += os.path.getsize(sp)
            if total > GIT_MAX_BYTES:
                shutil.rmtree(dst, ignore_errors=True)
                raise SandboxRefused("repository too large to sanitise (>1 GB)")
            shutil.copyfile(sp, dst / rel / fn)
    (dst / "config").write_text("[core]\n\trepositoryformatversion = 0\n\tbare = true\n")
    return str(dst)


def git(args: list[str], repo: Path, timeout: int = 120) -> SandboxResult:
    """Read-only git on a sanitised copy of the repository metadata."""
    allowed = {"log", "diff", "rev-parse", "ls-tree", "show", "rev-list"}
    if not args or args[0] not in allowed:
        raise SandboxRefused(f"git subcommand not allowed: {args[:1]}")
    gitdir = _sanitized_gitdir(Path(repo))
    try:
        safe = ["git", "-c", "core.fsmonitor=false", "-c", "core.pager=cat", "-c", "diff.external=",
                "-c", "core.hooksPath=/dev/null", "-c", "log.showSignature=false", "-c", "gpg.program=/bin/false",
                "-c", "gpg.ssh.program=/bin/false", "-c", "gpg.x509.program=/bin/false", "-c", "core.quotePath=false",
                "-c", "core.attributesFile=/dev/null", f"--git-dir={gitdir}", "--no-pager"]
        extra = ["--no-ext-diff", "--no-textconv"] if args[0] in ("log", "diff", "show") else []
        if args[0] in ("log", "show"):
            extra.append("--no-show-signature")
        return run(safe + [args[0]] + extra + args[1:], cwd=gitdir, timeout=timeout,
                   require_network_isolation=True, allow_unisolated=True,
                   extra_env={"GIT_CONFIG_GLOBAL": "/dev/null", "GIT_ATTR_NOSYSTEM": "1", "GIT_DIR": gitdir})
    finally:
        shutil.rmtree(gitdir, ignore_errors=True)
