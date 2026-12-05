"""Shared scan context and small helpers used by all scanners."""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterator

from .findings import Finding, ScanResult
from .policy_engine import Policy
from .scope_validator import ScopedReader, WalkEvent

RULES_DIR = Path(__file__).resolve().parents[2] / "rules"
MAX_LINE = 4000  # longer lines are split into overlapping chunks before regex matching (ReDoS / perf guard)
OVERLAP = 400
TEXT_EXT = (".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".vue", ".svelte", ".sh", ".bash", ".zsh", ".ps1", ".rb", ".pl",
            ".bat", ".cmd", ".md", ".mdx", ".txt", ".rst", ".html", ".htm", ".json", ".yaml", ".yml", ".toml", ".ini", ".cfg",
            ".conf", ".env", ".sql", ".rules", ".xml", ".map", ".lock", ".php", ".go", ".java", ".kt", ".cs", ".rs", ".tf")
TEXT_NAMES = ("Dockerfile", "Makefile", "SKILL.md", ".env", ".npmrc", ".gitattributes", "Procfile")


@dataclass
class Context:
    target: Path
    reader: ScopedReader
    policy: Policy
    result: ScanResult
    options: dict = field(default_factory=dict)
    only_files: set[str] | None = None  # for --changed-since diff audits
    _cache: dict = field(default_factory=dict)

    def files(self, exts: tuple[str, ...] | None = None, names: tuple[str, ...] | None = None,
              start: Path | None = None) -> Iterator[tuple[WalkEvent, str]]:
        """Yield (event, text) for in-scope text files. Records skipped files once."""
        for ev in self.events(start):
            if ev.kind != "file":
                continue
            if self.only_files is not None and ev.rel not in self.only_files:
                continue
            name = ev.path.name
            if exts or names:
                if not ((exts and name.lower().endswith(exts)) or (names and name in names)):
                    continue
            text = self.text(ev.path)
            if text is None:
                continue
            yield ev, text

    def events(self, start: Path | None = None) -> list[WalkEvent]:
        """Walk events for `start`, or for ALL authorised roots when start is None."""
        key = str(start) if start else "<all-roots>"
        if key not in self._cache:
            if start:
                self._cache[key] = list(self.reader.walk(start))
            else:
                evs: list[WalkEvent] = []
                for root in self.reader.roots:
                    evs += list(self.reader.walk(root))
                self._cache[key] = evs
        return self._cache[key]

    def is_texty(self, p: Path) -> bool:
        n = p.name
        if n.lower().endswith(TEXT_EXT) or n in TEXT_NAMES or n.startswith(".env"):
            return True
        # content-based: shebang scripts, or content that is mostly printable once NULs are removed
        try:
            head = self.reader.read_bytes(p)[:8192]
        except Exception:  # noqa: BLE001
            return False
        if head.startswith(b"#!"):
            return True
        body = head.replace(b"\x00", b"")
        if not body:
            return False
        printable = sum(32 <= b < 127 or b in (9, 10, 13) or b >= 0x80 for b in body) / len(body)
        return printable > 0.95 and head.count(0) < len(head) * 0.3

    def text(self, p: Path) -> str | None:
        k = ("t", str(p))
        if k not in self._cache:
            try:
                force = self.is_texty(p)
                self._cache[k] = self.reader.read_text(p, force=force)
                self.result.scanned.add(self.reader.rel(p))
            except Exception as e:  # noqa: BLE001 - recorded, not swallowed
                self.result.errors.append(f"read failed {p.name}: {type(e).__name__}")
                self._cache[k] = None
        return self._cache[k]

    def add(self, **kw) -> Finding:
        f = Finding(**kw)
        self.result.add(f)
        return f


def load_rules(name: str) -> list[dict]:
    data = json.loads((RULES_DIR / name).read_text(encoding="utf-8"))
    rules = []
    for r in data["rules"]:
        r = dict(r)
        r["_re"] = re.compile(r["pattern"], re.I if r.get("ignore_case", True) else 0)
        if "exclude" in r:
            r["_ex"] = re.compile(r["exclude"], re.I)
        rules.append(r)
    return rules


def iter_lines(text: str) -> Iterator[tuple[int, str]]:
    for i, line in enumerate(text.splitlines(), 1):
        if len(line) <= MAX_LINE:
            yield i, line
        else:  # never silently ignore the tail of a long (e.g. minified) line
            step = MAX_LINE - OVERLAP
            for start in range(0, len(line), step):
                yield i, line[start:start + MAX_LINE]


def apply_line_rules(ctx: Context, rules: list[dict], ev: WalkEvent, text: str, module: str,
                     status: str = "Suspected", file_kind: str | None = None) -> int:
    n = 0
    seen: set[tuple[str, int]] = set()
    for lineno, line in iter_lines(text):
        for r in rules:
            if (r["id"], lineno) in seen:
                continue
            kinds = r.get("file_kinds")
            if kinds and file_kind not in kinds:
                continue
            m = r["_re"].search(line)
            if not m:
                continue
            if "_ex" in r and r["_ex"].search(line):
                continue
            seen.add((r["id"], lineno))
            sev = r.get("doc_severity", r["severity"]) if file_kind == "doc" else r["severity"]
            ctx.add(rule_id=r["id"], title=r["title"], severity=sev, status=r.get("status", status),
                    module=module, file=ev.rel, line=lineno, evidence=line.strip(), cause=r.get("cause", ""),
                    impact=r.get("impact", ""), recommendation=r.get("fix", ""), cwe=r.get("cwe"),
                    owasp=r.get("owasp"), confidence=r.get("confidence", "medium"),
                    verify_hint=r.get("verify", "Re-run the scan; the line should no longer match."))
            n += 1
    return n


def record_coverage(ctx: Context) -> None:
    """Fail closed on silent coverage gaps: oversized text files, depth / file-count limits."""
    gaps: list[str] = []
    for key, evs in list(ctx._cache.items()):
        if not isinstance(evs, list):
            continue
        for ev in evs:
            if ev.kind == "too_large" and ctx.is_texty(ev.path):
                gaps.append(f"text file over size limit not scanned: {ev.rel} ({ev.size} bytes)")
            elif ev.kind in ("too_deep", "limit"):
                gaps.append(f"{ev.kind}: {ev.rel} {ev.detail}")
            elif ev.kind == "skipped_dir" and ev.path.name not in ("node_modules", ".git", ".venv", "venv", "__pycache__", ".mypy_cache", ".pytest_cache", ".tox"):
                gaps.append(f"directory skipped by default: {ev.rel}")
            elif ev.kind == "denied" and "policy" not in ev.detail:
                gaps.append(f"unreadable: {ev.rel}")
    gaps = sorted(set(gaps))
    if gaps:
        ctx.result.check("coverage", "core", "failed", f"{len(gaps)} item(s) not scanned: " + "; ".join(gaps[:10]), required=True)
    else:
        ctx.result.check("coverage", "core", "completed", "all in-scope text files within limits were scanned")


# ----------------------------------------------------------------------------- contextual rules
EXT_GROUPS = {
    "@js": (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte"),
    "@py": (".py",),
    "@sql": (".sql",),
    "@cfg": (".json", ".yaml", ".yml", ".toml", ".tf", ".env", ".conf", ".ini"),
}


def load_context_rules(scanner: str) -> list[dict]:
    """Rules from rules/app_rules.json for one scanner.

    Fields: pattern (line regex), exts (extension list or @groups), path_include / path_exclude,
    requires (list of regexes that must ALL occur somewhere in the file), suppress_file (regex:
    if it occurs anywhere in the file the rule does not fire - e.g. a limiter or auth check),
    suppress_window (regex looked for within +-window lines), exclude (line regex), max_per_file.
    """
    key = ("ctxrules", scanner)
    cache = _RULE_CACHE.get(key)
    if cache is not None:
        return cache
    data = json.loads((RULES_DIR / "app_rules.json").read_text(encoding="utf-8"))
    out = []
    expanded = []
    for r in data["rules"]:
        # "variants": same rule id, alternative (pattern, path_include, ...) combinations
        for v in r.get("variants") or [{}]:
            expanded.append({**{k: x for k, x in r.items() if k != "variants"}, **v})
    for r in expanded:
        if r["scanner"] != scanner:
            continue
        r = dict(r)
        flags = re.I if r.get("ignore_case", True) else 0
        r["_re"] = re.compile(r["pattern"], flags)
        exts: list[str] = []
        for e in r.get("exts", ["@js", "@py"]):
            exts += list(EXT_GROUPS.get(e, (e,)))
        r["_exts"] = tuple(exts)
        for k in ("path_include", "path_exclude", "suppress_file", "suppress_window", "exclude"):
            if r.get(k):
                r["_" + k] = re.compile(r[k], flags)
        r["_requires"] = [re.compile(x, flags) for x in r.get("requires", [])]
        out.append(r)
    _RULE_CACHE[key] = out
    return out


_RULE_CACHE: dict = {}
DEFAULT_PATH_EXCLUDE = re.compile(r"(^|/)(tests?|__tests__|spec|__mocks__|fixtures?|e2e|cypress|node_modules)/|\.(test|spec|stories)\.[jt]sx?$|\.d\.ts$|_test\.py$|(^|/)test_[^/]*\.py$")
GENERATED_PATH = re.compile(r"\.min\.(js|mjs|cjs)$|\.bundled?\.m?js$|(^|/)(dist|build|out|\.next|\.nuxt|\.output|vendor|coverage)/|-[A-Z0-9]{8}\.m?js$")
COMMENT_LINE = re.compile(r"^\s*(#|//|/\*|\*|--\s|<!--)")


def apply_context_rules(ctx: Context, rules: list[dict], ev: WalkEvent, text: str, module: str) -> int:
    rel = ev.rel
    low = rel.lower()
    lines = None
    n = 0
    for r in rules:
        if r["_exts"] and not low.endswith(r["_exts"]):
            continue
        if GENERATED_PATH.search(rel):
            continue
        if not r.get("include_tests") and DEFAULT_PATH_EXCLUDE.search(rel):
            continue
        if "_path_include" in r and not r["_path_include"].search(rel):
            continue
        if "_path_exclude" in r and r["_path_exclude"].search(rel):
            continue
        if any(not rx.search(text) for rx in r["_requires"]):
            continue
        if "_suppress_file" in r and r["_suppress_file"].search(text):
            continue
        count = 0
        for lineno, line in iter_lines(text):
            if len(line) > 1500 or not r["_re"].search(line) or COMMENT_LINE.match(line):
                continue
            if "_exclude" in r and r["_exclude"].search(line):
                continue
            if "_suppress_window" in r:
                if lines is None:
                    lines = text.splitlines()
                w = int(r.get("window", 20))
                if r["_suppress_window"].search("\n".join(lines[max(0, lineno - 1 - w): lineno + w])):
                    continue
            ctx.add(rule_id=r["id"], title=r["title"], severity=r["severity"], status=r.get("status", "Suspected"),
                    module=module, file=rel, line=lineno, evidence=line.strip(), cause=r.get("cause", ""),
                    impact=r.get("impact", ""), recommendation=r.get("fix", ""), verify_hint=r.get("verify", ""),
                    cwe=r.get("cwe"), owasp=r.get("owasp"), confidence=r.get("confidence", "medium"))
            count += 1
            n += 1
            if count >= int(r.get("max_per_file", 2)):
                break
    return n
