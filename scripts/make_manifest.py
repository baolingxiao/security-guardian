#!/usr/bin/env python3
"""Regenerate MANIFEST.sha256 for this installation (maintainers only, after review)."""
import hashlib
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SKIP_DIRS = {"__pycache__", ".git", ".pytest_cache"}
lines = []
for dirpath, dirnames, filenames in os.walk(ROOT):
    dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
    for fn in sorted(filenames):
        rel = os.path.relpath(os.path.join(dirpath, fn), ROOT)
        if rel == "MANIFEST.sha256" or fn.endswith(".pyc"):
            continue
        with open(os.path.join(dirpath, fn), "rb") as f:
            lines.append(f"{hashlib.sha256(f.read()).hexdigest()}  {rel}")
with open(os.path.join(ROOT, "MANIFEST.sha256"), "w") as f:
    f.write("\n".join(lines) + "\n")
print(f"{len(lines)} files", file=sys.stderr)
