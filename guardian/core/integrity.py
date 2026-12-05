"""SHA-256 integrity baselines: detect added / removed / modified files.

Baselines are stored OUTSIDE the scanned directory (in the user's state dir)
so a malicious skill cannot rewrite its own baseline.
"""
from __future__ import annotations

import hashlib
import json
import os
import time
from pathlib import Path

from .scope_validator import ScopedReader


def state_dir() -> Path:
    base = os.environ.get("SECURITY_GUARDIAN_STATE") or os.path.join(
        os.environ.get("XDG_STATE_HOME", os.path.expanduser("~/.local/state")), "security-guardian")
    p = Path(base)
    p.mkdir(parents=True, exist_ok=True, mode=0o700)
    return p


def hash_tree(reader: ScopedReader, root: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    for ev in reader.walk(root):
        rel = os.path.relpath(ev.path, root)
        if ev.kind == "file":
            out[rel] = hashlib.sha256(reader.read_bytes(ev.path)).hexdigest()
        elif ev.kind.startswith("symlink"):
            out[rel] = "symlink:" + hashlib.sha256(ev.detail.encode()).hexdigest()
        elif ev.kind == "too_large":
            out[rel] = f"too_large:{ev.size}"
    return out


def baseline_path(name: str) -> Path:
    safe = hashlib.sha256(name.encode()).hexdigest()[:24]
    return state_dir() / "baselines" / f"{safe}.json"


def save_baseline(name: str, hashes: dict[str, str]) -> Path:
    p = baseline_path(name)
    p.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp = p.with_suffix(".tmp")
    tmp.write_text(json.dumps({"name": name, "created": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                               "files": hashes}, indent=1, sort_keys=True))
    os.replace(tmp, p)
    os.chmod(p, 0o600)
    return p


def load_baseline(name: str) -> dict | None:
    p = baseline_path(name)
    if not p.exists():
        return None
    return json.loads(p.read_text())


def diff(old: dict[str, str], new: dict[str, str]) -> dict[str, list[str]]:
    return {
        "added": sorted(set(new) - set(old)),
        "removed": sorted(set(old) - set(new)),
        "modified": sorted(k for k in set(old) & set(new) if old[k] != new[k]),
    }
