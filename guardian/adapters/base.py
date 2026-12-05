"""Common logic for optional third-party scanner adapters.

Adapters are OPTIONAL. If the tool is not installed, the adapter records a
'skipped' check with the reason -- it never installs anything and never
downloads rules or databases. Tools run inside core.sandbox (no shell, no
inherited env, resource limits, network namespace when available).
Their output is untrusted: parsed as JSON, never evaluated, and every string
is redacted by the Finding model.
"""
from __future__ import annotations

import json
from typing import Any

from ..core import sandbox
from ..core.context import Context


def tool_path(name: str) -> str | None:
    try:
        return sandbox.resolve_binary(name)  # fixed system PATH; refuses binaries inside the target
    except sandbox.SandboxRefused:
        return None


def version(ctx: Context, binary: str, args: list[str]) -> str:
    try:
        pol = ctx.policy["sandbox"]
        r = sandbox.run([binary] + args, timeout=30, require_network_isolation=pol["require_network_isolation"],
                        allow_unisolated=pol["allow_unisolated_tools"])
        v = (r.stdout or r.stderr).strip().splitlines()[0][:80] if (r.stdout or r.stderr).strip() else "unknown"
        return f"{v} ({r.binary} sha256:{r.binary_sha256[:12]})"
    except Exception as e:  # noqa: BLE001
        return f"unknown ({type(e).__name__})"


def run_json(ctx: Context, module: str, name: str, argv: list[str], timeout: int | None = None) -> Any | None:
    pol = ctx.policy["sandbox"]
    try:
        r = sandbox.run(argv, cwd=str(ctx.target), timeout=timeout or ctx.policy["limits"]["scan_timeout_seconds"],
                        cpu_s=pol["cpu_seconds"], mem_mb=pol["memory_mb"], fsize_mb=pol["output_file_mb"],
                        require_network_isolation=pol["require_network_isolation"],
                        allow_unisolated=pol["allow_unisolated_tools"])
    except sandbox.SandboxRefused as e:
        ctx.result.check(f"adapter:{name}", module, "failed", str(e))
        return None
    except FileNotFoundError:
        ctx.result.check(f"adapter:{name}", module, "skipped", f"{name} not installed")
        return None
    if r.timed_out:
        ctx.result.check(f"adapter:{name}", module, "failed", "timed out")
        return None
    try:
        data = json.loads(r.stdout) if r.stdout.strip() else None
    except json.JSONDecodeError:
        ctx.result.check(f"adapter:{name}", module, "failed", f"unparseable output rc={r.returncode}: {r.stderr[:200]}")
        return None
    ctx.result.check(f"adapter:{name}", module, "completed",
                     f"rc={r.returncode} network_isolated={r.network_isolated}")
    return data


def missing(ctx: Context, module: str, name: str, why: str) -> None:
    ctx.result.check(f"adapter:{name}", module, "skipped", f"{name} not installed - {why}")
