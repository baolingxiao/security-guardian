"""Authorised-scope enforcement for file access.

All file reads by scanners go through ScopedReader. It:
  * resolves real paths and refuses anything outside the authorised roots
  * never follows a symlink whose target escapes the roots (reports it instead)
  * refuses device files, FIFOs, sockets
  * enforces size / depth / file-count limits
  * opens files read-only (O_RDONLY | O_NOFOLLOW where available)
"""
from __future__ import annotations

import os
import stat
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterator

# Directories that are never scanned when walking (noise / huge), but can be
# targeted explicitly.
DEFAULT_SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", ".mypy_cache",
                     ".pytest_cache", ".turbo", ".cache", "dist-newstyle", ".tox"}

# Never readable even if inside a root -- defence in depth against a user
# pointing the scanner at $HOME.
DENY_NAMES = {".ssh", ".gnupg", ".aws", ".kube", ".docker", "Keychains", ".password-store"}


class ScopeError(Exception):
    pass


@dataclass
class Limits:
    max_file_bytes: int = 2_000_000
    max_files: int = 20_000
    max_depth: int = 12
    max_total_bytes: int = 300_000_000


@dataclass
class WalkEvent:
    kind: str  # file / symlink_escape / symlink_internal / special / too_large / denied / binary
    path: Path
    rel: str
    size: int = 0
    detail: str = ""


@dataclass
class ScopedReader:
    roots: list[Path]
    limits: Limits = field(default_factory=Limits)
    skip_dirs: set[str] = field(default_factory=lambda: set(DEFAULT_SKIP_DIRS))
    bytes_read: int = 0
    files_seen: int = 0

    def __post_init__(self) -> None:
        resolved = []
        for r in self.roots:
            p = Path(os.path.expanduser(str(r)))
            if not p.exists():
                raise ScopeError(f"scope root does not exist: {p}")
            rp = p.resolve(strict=True)
            if rp == Path(rp.anchor):
                raise ScopeError("refusing to use filesystem root '/' as scan scope")
            if any(part in DENY_NAMES for part in rp.parts):
                raise ScopeError(f"refusing to scan credential directory {rp}")
            resolved.append(rp)
        self.roots = resolved

    # ------------------------------------------------------------------ scope
    def in_scope(self, p: Path) -> bool:
        try:
            rp = p.resolve(strict=False)
        except (OSError, RuntimeError):
            return False
        for root in self.roots:
            if rp == root or root in rp.parents:
                if any(part in DENY_NAMES for part in rp.relative_to(root).parts):
                    return False
                return True
        return False

    def rel(self, p: Path) -> str:
        for root in self.roots:
            try:
                return str(p.relative_to(root)) if p != root else p.name
            except ValueError:
                continue
        return str(p)

    # ------------------------------------------------------------------- walk
    def walk(self, start: Path | None = None) -> Iterator[WalkEvent]:
        starts = [start] if start else list(self.roots)
        for s in starts:
            s = Path(s)
            if not self.in_scope(s):
                raise ScopeError(f"path outside authorised scope: {s}")
            if s.is_file() and not s.is_symlink():
                ev = self._file_event(s)
                if ev:
                    yield ev
                continue
            yield from self._walk_dir(s, 0)

    def _walk_dir(self, d: Path, depth: int) -> Iterator[WalkEvent]:
        if depth > self.limits.max_depth:
            yield WalkEvent("too_deep", d, self.rel(d), detail=f"depth>{self.limits.max_depth}")
            return
            return
        try:
            with os.scandir(d) as it:
                entries = sorted(it, key=lambda e: e.name)
        except OSError as e:
            yield WalkEvent("denied", d, self.rel(d), detail=str(e))
            return
        for e in entries:
            p = Path(e.path)
            if e.name in DENY_NAMES:
                yield WalkEvent("denied", p, self.rel(p), detail="sensitive directory excluded by policy")
                continue
            if e.is_symlink():
                try:
                    target = os.readlink(p)
                except OSError:
                    target = "?"
                if self.in_scope(p):
                    yield WalkEvent("symlink_internal", p, self.rel(p), detail=target)
                else:
                    yield WalkEvent("symlink_escape", p, self.rel(p), detail=target)
                continue  # never follow symlinks while walking
            try:
                st = e.stat(follow_symlinks=False)
            except OSError as ex:
                yield WalkEvent("denied", p, self.rel(p), detail=str(ex))
                continue
            if stat.S_ISDIR(st.st_mode):
                if e.name in self.skip_dirs:
                    yield WalkEvent("skipped_dir", p, self.rel(p), detail="default skip list")
                    continue
                yield from self._walk_dir(p, depth + 1)
            elif stat.S_ISREG(st.st_mode):
                ev = self._file_event(p, st)
                if ev:
                    yield ev
            else:
                yield WalkEvent("special", p, self.rel(p), detail="device/fifo/socket not read")

    def _file_event(self, p: Path, st: os.stat_result | None = None) -> WalkEvent | None:
        st = st or p.stat()
        self.files_seen += 1
        if self.files_seen > self.limits.max_files:
            return WalkEvent("limit", p, self.rel(p), detail=f"max_files {self.limits.max_files} reached")
        if st.st_size > self.limits.max_file_bytes:
            return WalkEvent("too_large", p, self.rel(p), st.st_size)
        return WalkEvent("file", p, self.rel(p), st.st_size)

    # ------------------------------------------------------------------- read
    def read_bytes(self, p: Path) -> bytes:
        p = Path(p)
        if not self.in_scope(p):
            raise ScopeError(f"read outside authorised scope refused: {p}")
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        fd = os.open(p, flags)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise ScopeError(f"not a regular file: {p}")
            if st.st_size > self.limits.max_file_bytes:
                raise ScopeError(f"file too large: {p}")
            if self.bytes_read + st.st_size > self.limits.max_total_bytes:
                raise ScopeError("total read budget exhausted")
            chunks = []
            remaining = self.limits.max_file_bytes + 1
            while remaining > 0:
                b = os.read(fd, min(65536, remaining))
                if not b:
                    break
                chunks.append(b)
                remaining -= len(b)
            data = b"".join(chunks)
            self.bytes_read += len(data)
            return data
        finally:
            os.close(fd)

    def read_text(self, p: Path, force: bool = False) -> str | None:
        """Decode as text. Binary-looking content returns None unless `force` (used for files whose
        extension says they are text: a NUL byte or fake magic must not hide them from analysis)."""
        data = self.read_bytes(p)
        if is_binary(data) and not force:
            return None
        return data.replace(b"\x00", b"").decode("utf-8", errors="replace")


def is_binary(data: bytes) -> bool:
    if not data:
        return False
    head = data[:8192]
    if b"\x00" in head:
        return True
    # magic numbers for common executables / archives
    for magic in (b"\x7fELF", b"MZ", b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe", b"PK\x03\x04", b"\x1f\x8b"):
        if head.startswith(magic):
            return True
    return False
