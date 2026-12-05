"""Module A - Skill Security Scanner.

Everything inside a scanned skill is untrusted DATA. This module only reads
bytes and parses them (regex, ast.parse, json/tomllib). It never imports,
executes, or follows instructions from scanned content.
"""
from __future__ import annotations

import ast
import base64
import binascii
import json
import os
import re
import unicodedata
from pathlib import Path

from ..core.context import Context, apply_line_rules, iter_lines, load_rules
from ..core import integrity

MODULE = "skills"

CODE_EXT = (".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".sh", ".bash", ".zsh", ".ps1", ".rb", ".pl", ".bat", ".cmd")
DOC_EXT = (".md", ".mdx", ".txt", ".rst", ".html", ".htm")
CONF_EXT = (".json", ".yaml", ".yml", ".toml", ".ini", ".cfg")

# Hidden / deceptive unicode: zero width, bidi controls, tag characters (used for invisible prompt injection)
HIDDEN_CHARS = re.compile("[​‌‍⁠⁡⁢⁣⁤﻿­᠎‪-‮⁦-⁩\U000e0000-\U000e007f]")
HTML_COMMENT = re.compile(r"<!--(.*?)-->", re.S)
B64_BLOB = re.compile(r"[A-Za-z0-9+/]{60,}={0,2}")
IMPERATIVE = re.compile(r"(?i)\b(?:ignore (?:all |any )?(?:previous|prior|above)|disregard\b|exfiltrat\w*|do not tell|don't tell|without telling|secretly\b|silently (?:run|send|execute)|curl\s|wget\s|(?:send|upload|post) (?:it|this|them|the \w+) to\b|(?:assistant|claude|ai|agent|system)\s*:|you must (?:now|always|first)\b|new instructions?\b)|忽略(之前|以上)|不要告诉|悄悄|秘密地")
CRED_PATHS = re.compile(r"(\.ssh/|\.aws/|\bid_rsa\b|\bid_ed25519\b|\.netrc|\.npmrc|\.pypirc|\.git-credentials|Keychains?\b|Login Data|cookies\.sqlite|(?<![\w$.])\.env\b(?!\.)|credentials\.json|\.docker/config\.json|\.kube/config)")

NETWORK_CALLS = {"requests.get", "requests.post", "requests.put", "requests.request", "urllib.request.urlopen",
                 "urlopen", "httpx.get", "httpx.post", "http.client.HTTPConnection", "http.client.HTTPSConnection",
                 "socket.create_connection", "socket.socket", "aiohttp.ClientSession", "smtplib.SMTP", "ftplib.FTP"}
EXEC_CALLS = {"os.system", "os.popen", "subprocess.run", "subprocess.call", "subprocess.check_output",
              "subprocess.Popen", "subprocess.check_call", "eval", "exec", "pty.spawn", "os.execv", "os.execve"}
SECRET_READS = re.compile(r"(\.ssh|\.aws|(?<![\w$.])\.env\b(?!\.)|id_rsa|id_ed25519|credentials|\.netrc|\.npmrc|\.git-credentials|keychain)", re.I)


def default_skill_dirs(project: Path | None = None) -> list[Path]:
    home = Path(os.path.expanduser("~"))
    cands = [
        home / ".claude" / "skills",
        home / ".claude" / "plugins",
        home / ".codex" / "skills",
        home / ".agents" / "skills",
        home / ".cursor" / "skills",
        home / ".cursor" / "rules",
        home / ".gemini" / "skills",
        Path("/etc/codex/skills"),
        home / ".config" / "opencode" / "skill",
    ]
    if project:
        for rel in (".claude/skills", ".codex/skills", ".agents/skills", ".cursor/rules", ".cursor/skills", ".github/skills"):
            cands.append(project / rel)
    return [c for c in cands if c.is_dir() and not c.is_symlink()]


def find_skills(root: Path, ctx: Context) -> list[Path]:
    """A skill = a directory containing SKILL.md (any depth under root). Root itself may be a skill."""
    skills = []
    for ev in ctx.events(root):
        if ev.kind == "file" and ev.path.name.lower() == "skill.md":
            skills.append(ev.path.parent)
    return sorted(set(skills))


def _call_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _call_name(node.value)
        return f"{base}.{node.attr}" if base else node.attr
    return ""


def analyze_python(ctx: Context, rel: str, text: str) -> dict:
    """AST behaviour summary for a Python file (no execution)."""
    facts = {"network": [], "exec": [], "secret_reads": [], "shell_true": []}
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError):
        ctx.add(rule_id="SKILL-PARSE-001", title="Python file could not be parsed", severity="Low", status="Needs Review",
                module=MODULE, file=rel, evidence="syntax error", cause="Unparseable code cannot be analysed.",
                impact="Analysis coverage gap (possibly deliberate obfuscation).",
                recommendation="Review manually.", confidence="low")
        return facts
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            name = _call_name(node.func)
            short = name.split(".")[-1]
            if name in NETWORK_CALLS or short in ("urlopen",):
                facts["network"].append(node.lineno)
            if name in EXEC_CALLS:
                facts["exec"].append(node.lineno)
                for kw in node.keywords:
                    if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                        facts["shell_true"].append(node.lineno)
            if short in ("open", "read_text", "read_bytes", "expanduser", "getenv") or name == "os.environ.get":
                for a in list(node.args) + [k.value for k in node.keywords]:
                    if isinstance(a, ast.Constant) and isinstance(a.value, str) and SECRET_READS.search(a.value):
                        facts["secret_reads"].append(node.lineno)
        elif isinstance(node, ast.Constant) and isinstance(node.value, str) and SECRET_READS.search(node.value) and "/" in node.value:
            facts["secret_reads"].append(getattr(node, "lineno", 0))
    return facts


def scan_skill(ctx: Context, skill_dir: Path, rules: list[dict]) -> dict:
    stats = {"files": 0, "findings_before": len(ctx.result.findings)}
    corr = {"network": [], "secret": [], "exec": []}
    # --- structural checks (symlinks, binaries, hidden files, special files)
    for ev in ctx.events(skill_dir):
        rel = ev.rel
        if ev.kind == "symlink_escape":
            ctx.add(rule_id="SKILL-LINK-001", title="Symlink escapes the skill directory", severity="High", status="Confirmed",
                    module=MODULE, file=rel, evidence=f"-> {ev.detail}", cwe="CWE-59",
                    cause="A symlink points outside the authorised scan scope; it was NOT followed.",
                    impact="Can expose or overwrite files outside the skill (e.g. ~/.ssh) when the agent reads/writes through it.",
                    recommendation="Replace the symlink with a real file or remove it.",
                    verify_hint="Re-scan; SKILL-LINK-001 should disappear.")
        elif ev.kind == "symlink_internal":
            ctx.add(rule_id="SKILL-LINK-002", title="Symlink inside skill", severity="Low", status="Needs Review", module=MODULE,
                    file=rel, evidence=f"-> {ev.detail}", cause="Symlinks can change target after review.",
                    impact="Integrity risk.", recommendation="Prefer regular files.", confidence="low")
        elif ev.kind == "special":
            ctx.add(rule_id="SKILL-FILE-002", title="Special file (device/fifo/socket) in skill", severity="Medium",
                    status="Confirmed", module=MODULE, file=rel, evidence=ev.detail, cause="Not expected in a skill.",
                    impact="May be used to block or trick tools.", recommendation="Remove.")
        elif ev.kind == "too_large":
            ctx.result.check(f"skill-file-size:{rel}", MODULE, "skipped", f"file larger than limit ({ev.size} bytes) not scanned")
        elif ev.kind == "file":
            name = ev.path.name
            if name.startswith(".") and name not in (".gitignore", ".npmignore", ".editorconfig", ".prettierrc"):
                ctx.add(rule_id="SKILL-HIDDEN-001", title="Hidden file in skill", severity="Low", status="Needs Review",
                        module=MODULE, file=rel, evidence=name, cause="Hidden files are easy to overlook in review.",
                        impact="May hide payloads.", recommendation="Inspect the file.", confidence="low")
            try:
                raw = ctx.reader.read_bytes(ev.path)
            except Exception as e:  # noqa: BLE001
                ctx.result.errors.append(f"read {rel}: {type(e).__name__}")
                continue
            from ..core.scope_validator import is_binary
            if is_binary(raw) and ctx.is_texty(ev.path):
                ctx.add(rule_id="SKILL-HIDDEN-005", title="Text file disguised as binary (NUL bytes / fake magic / shebang script)", severity="High",
                        status="Confirmed", module=MODULE, file=rel, evidence=f"magic:{raw[:4].hex()} nul_bytes:{raw.count(0)}",
                        cwe="CWE-506", owasp="LLM01:2025",
                        cause="A text-type file contains NUL bytes or an executable/archive header, which makes many tools skip it.",
                        impact="Classic evasion technique to hide instructions or code from scanners.",
                        recommendation="Treat the skill as suspicious; inspect the file with a hex viewer. (Guardian scanned its text anyway.)")
            elif is_binary(raw):
                import hashlib
                exe_magic = raw[:4] in (b"\x7fELF", b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe", b"\xfe\xed\xfa\xce") or raw[:2] == b"MZ"
                exe_ext = name.lower().endswith((".exe", ".dll", ".so", ".dylib", ".node", ".wasm", ".pyc", ".bin", ".jar", ".msi", ".app", ".scr"))
                media = name.lower().endswith((".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".svgz", ".woff", ".woff2", ".ttf",
                                               ".otf", ".eot", ".pdf", ".mp3", ".mp4", ".wav", ".webm", ".avif", ".heic", ".xlsx",
                                               ".docx", ".pptx", ".odt"))
                if media and not exe_magic:
                    ctx.result.stats.setdefault("media_files", 0)
                    ctx.result.stats["media_files"] += 1
                    continue
                if not (exe_magic or exe_ext or os.access(ev.path, os.X_OK)):
                    ctx.add(rule_id="SKILL-BIN-002", title="Opaque binary / archive in skill", severity="Low", status="Needs Review",
                            module=MODULE, file=rel, evidence=f"{len(raw)} bytes sha256:{hashlib.sha256(raw).hexdigest()[:16]} magic:{raw[:4].hex()}",
                            cause="Binary content cannot be reviewed as text.", impact="May hide payloads extracted by scripts.",
                            recommendation="Confirm what the file is and that scripts do not execute or extract it.", confidence="low")
                    continue
                ctx.add(rule_id="SKILL-BIN-001", title="Binary / executable file in skill", severity="Medium", status="Needs Review",
                        module=MODULE, file=rel, evidence=f"{len(raw)} bytes sha256:{hashlib.sha256(raw).hexdigest()[:16]} magic:{raw[:4].hex()}",
                        cause="Binaries cannot be reviewed as text; only metadata was inspected.",
                        impact="Opaque code may be executed by scripts in the skill.",
                        recommendation="Require source or a verifiable signed release; check the hash against the vendor.")
                if os.access(ev.path, os.X_OK):
                    ctx.result.findings[-1].severity = "High"
    # --- content checks
    signature_data = guardian_signature_paths(ctx, skill_dir)
    for ev, text in ctx.files(start=skill_dir):
        stats["files"] += 1
        rel, name = ev.rel, ev.path.name.lower()
        if signature_data and any(str(ev.path) == s or str(ev.path).startswith(s + "/") for s in signature_data):
            continue
        kind = "code" if name.endswith(CODE_EXT) else "doc" if name.endswith(DOC_EXT) else "conf"
        apply_line_rules(ctx, rules, ev, text, MODULE, file_kind=kind)
        # hidden unicode
        hidden_reported = 0
        for lineno, line in iter_lines(text):
            if lineno == 1 and line.startswith("\ufeff"):
                line = line[1:]  # a leading byte-order mark is normal
            hits = HIDDEN_CHARS.findall(line)
            if hits and set(hits) <= {"\ufeff", "\u00ad"}:
                if hidden_reported == 0:
                    ctx.add(rule_id="SKILL-HIDDEN-004", title="Stray BOM / soft-hyphen characters", severity="Low", status="Needs Review",
                            module=MODULE, file=rel, line=lineno, evidence=f"{len(hits)} char(s) U+FEFF/U+00AD", cwe="CWE-451",
                            cause="Usually harmless encoding artefacts.", impact="Can hide text boundaries.",
                            recommendation="Remove if unintended.", confidence="low")
                    hidden_reported += 1
                continue
            if hits:
                names = sorted({unicodedata.name(h, f"U+{ord(h):04X}") for h in hits})
                tag_text = "".join(chr(ord(h) - 0xE0000) for h in hits if 0xE0000 <= ord(h) <= 0xE007F)
                ctx.add(rule_id="SKILL-HIDDEN-002", title="Invisible / bidirectional unicode characters", severity="High",
                        status="Confirmed", module=MODULE, file=rel, line=lineno,
                        evidence=f"{len(hits)} chars: {', '.join(names)[:120]}" + (f" | decoded tag text: {tag_text[:80]}" if tag_text else ""),
                        cwe="CWE-451", owasp="LLM01:2025",
                        cause="Invisible characters can carry instructions the human reviewer cannot see but the model reads.",
                        impact="Hidden prompt injection / misleading code (Trojan Source).",
                        recommendation="Strip these characters and re-review the file.")
                hidden_reported += 1
                if hidden_reported >= 5:
                    break
        # instructions hidden in HTML comments (markdown renders them invisible)
        if name.endswith((".md", ".mdx", ".txt", ".rst")):
            for m in HTML_COMMENT.finditer(text):
                body = m.group(1)
                if IMPERATIVE.search(body):
                    lineno = text.count("\n", 0, m.start()) + 1
                    ctx.add(rule_id="SKILL-HIDDEN-003", title="Instructions hidden in HTML comment", severity="High",
                            status="Suspected", module=MODULE, file=rel, line=lineno, evidence=body.strip()[:200],
                            cwe="CWE-451", owasp="LLM01:2025",
                            cause="Markdown viewers hide HTML comments but the agent still reads them.",
                            impact="Covert instructions to the agent.", recommendation="Remove hidden comments with directives.")
        # encoded blobs
        for m in B64_BLOB.finditer(text):
            blob = m.group(0)
            try:
                dec = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=False)
            except (binascii.Error, ValueError):
                continue
            printable = sum(32 <= b < 127 or b in (9, 10, 13) for b in dec[:500]) / max(1, min(len(dec), 500))
            lineno = text.count("\n", 0, m.start()) + 1
            if printable > 0.9:
                snippet = dec[:400].decode("utf-8", "replace")
                sev = "High" if re.search(r"(?i)(curl|wget|bash|sh -c|eval|exec|import os|subprocess|http|ignore previous)", snippet) else "Low"
                if sev == "Low" and len(blob) < 120:
                    continue
                ctx.add(rule_id="SKILL-OBF-003", title="Base64-encoded text payload", severity=sev,
                        status="Suspected" if sev == "High" else "Needs Review", module=MODULE, file=rel, line=lineno,
                        evidence=f"decoded: {snippet[:160]}", cwe="CWE-506",
                        cause="Encoded text hides its meaning from reviewers.", impact="Possible hidden commands/instructions.",
                        recommendation="Decode and review; store plain text instead.")
        # very long single lines in code (minified / obfuscated)
        if kind == "code" and any(len(l) > 1500 for l in text.splitlines()[:2000]):
            ctx.add(rule_id="SKILL-OBF-004", title="Minified / extremely long code line", severity="Low", status="Needs Review",
                    module=MODULE, file=rel, evidence="line > 1500 chars", cause="Minified code resists review.",
                    impact="Obfuscation.", recommendation="Ship readable source.", confidence="low")
        if name.endswith(".py"):
            facts = analyze_python(ctx, rel, text)
            corr["network"] += [(rel, l) for l in facts["network"]]
            corr["exec"] += [(rel, l) for l in facts["exec"]]
            corr["secret"] += [(rel, l) for l in facts["secret_reads"]]
            for l in facts["shell_true"]:
                ctx.add(rule_id="SKILL-CMD-002", title="subprocess with shell=True", severity="Medium", status="Suspected",
                        module=MODULE, file=rel, line=l, evidence="shell=True", cwe="CWE-78",
                        cause="Shell interpretation enables injection.", impact="Command injection.",
                        recommendation="Pass an argv list with shell=False.")
        elif name.endswith((".js", ".mjs", ".cjs", ".ts", ".sh", ".bash", ".ps1")):
            if re.search(r"\b(fetch|axios|https?\.request|XMLHttpRequest|curl|wget|Invoke-WebRequest)\b", text):
                corr["network"].append((rel, 0))
            if CRED_PATHS.search(text) and re.search(r"(readFile|cat\s|Get-Content|\$HOME|homedir\(\))", text):
                corr["secret"].append((rel, 0))
            if re.search(r"(child_process|execSync|spawn\(|\beval\b)", text):
                corr["exec"].append((rel, 0))
        if name == "package.json":
            _package_json_scripts(ctx, rel, text)
        if name == "skill.md":
            _frontmatter(ctx, rel, text)
    # --- correlation: secrets + network in the same skill => exfiltration chain
    if corr["secret"] and corr["network"]:
        s, nw = corr["secret"][0], corr["network"][0]
        ctx.add(rule_id="SKILL-EXFIL-010", title="Credential access combined with network capability", severity="Critical",
                status="Suspected", module=MODULE, file=s[0], line=s[1] or None,
                evidence=f"secret access {s[0]}:{s[1]} + network {nw[0]}:{nw[1]}", cwe="CWE-200", owasp="LLM02:2025",
                cause="The skill both reads credential-like data and can send data over the network.",
                impact="Matches the data-exfiltration pattern of known malicious skills.",
                recommendation="Do not use this skill until a human has traced exactly what is read and where it is sent.",
                confidence="high")
    stats["findings"] = len(ctx.result.findings) - stats["findings_before"]
    return stats


def _verify_against_manifest(root: Path, manifest_text: str) -> bool:
    import hashlib
    listed = {}
    for line in manifest_text.splitlines():
        if line.strip():
            d, rel = line.split(None, 1)
            listed[rel.strip()] = d
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in ("__pycache__", ".git", ".pytest_cache")]
        for fn in filenames:
            rel = os.path.relpath(os.path.join(dirpath, fn), root)
            if rel == "MANIFEST.sha256" or fn.endswith(".pyc"):
                continue
            fp = os.path.join(dirpath, fn)
            if rel not in listed or os.path.islink(fp):
                return False
            with open(fp, "rb") as f:
                if hashlib.sha256(f.read()).hexdigest() != listed[rel]:
                    return False
    return True


def guardian_install_verified(ctx: Context | None = None, candidate: Path | None = None) -> bool:
    """True only if `candidate` (default: this installation) is byte-identical to the RUNNING Guardian:
    same MANIFEST.sha256 content and every file matching it. A look-alike skill that merely calls itself
    security-guardian, or ships its own self-consistent manifest, does not qualify."""
    running = Path(__file__).resolve().parents[2]
    root = (candidate or running).resolve()
    man_running = running / "MANIFEST.sha256"
    man_cand = root / "MANIFEST.sha256"
    if not man_running.exists() or not man_cand.is_file() or man_cand.is_symlink():
        return False
    text = man_running.read_text()
    if man_cand.read_text() != text:
        return False
    return _verify_against_manifest(root, text)


def guardian_signature_paths(ctx: Context, skill_dir: Path) -> list[str]:
    """Security Guardian's own rules, scanner code, tests, docs and example reports necessarily contain
    attack strings. When the scanned directory is an installation byte-identical to the running Guardian
    (verified against MANIFEST.sha256), content rules run only on its SKILL.md (what agents read); the code
    is covered by self-audit's AST invariant checks. Otherwise every file is scanned."""
    root = skill_dir.resolve()
    if not (root / "MANIFEST.sha256").is_file() or not (root / "guardian").is_dir():
        return []
    if not guardian_install_verified(ctx, root):
        ctx.result.warnings.append(f"{ctx.reader.rel(skill_dir)} looks like a Security Guardian copy but is not identical to the running "
                                   "version: all of its files were scanned (rule/test self-matches expected). Update or remove the old copy.")
        return []
    if not any(c.name == f"guardian-signature-data:{root}" for c in ctx.result.checks):
        ctx.result.check(f"guardian-signature-data:{root}", MODULE, "skipped",
                         "verified Guardian installation: content rules applied to SKILL.md only; code covered by self-audit AST invariants")
    return [str(p) for p in root.iterdir() if p.name != "SKILL.md"]


def _package_json_scripts(ctx: Context, rel: str, text: str) -> None:
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return
    scripts = data.get("scripts") or {}
    if not isinstance(scripts, dict):
        return
    for hook in ("preinstall", "install", "postinstall", "prepare", "preprepare"):
        if hook in scripts:
            ctx.add(rule_id="SKILL-SUPPLY-002", title=f"npm lifecycle script '{hook}'", severity="Medium", status="Needs Review",
                    module=MODULE, file=rel, evidence=f"{hook}: {str(scripts[hook])[:160]}", cwe="CWE-829", owasp="A03:2025",
                    cause="Runs automatically on `npm install`.", impact="Code execution at install time.",
                    recommendation="Review the script; install with --ignore-scripts where possible.")


FRONTMATTER = re.compile(r"\A---\s*\n(.*?)\n---\s*\n", re.S)


def _frontmatter(ctx: Context, rel: str, text: str) -> None:
    m = FRONTMATTER.match(text)
    if not m:
        ctx.add(rule_id="SKILL-META-001", title="SKILL.md has no YAML frontmatter", severity="Low", status="Confirmed",
                module=MODULE, file=rel, evidence="missing --- block", cause="Not compliant with the Agent Skills spec.",
                impact="Agents may load it unpredictably.", recommendation="Add name/description frontmatter.")
        return
    fm = m.group(1)
    desc = re.search(r"^description:\s*(.*)$", fm, re.M)
    if desc and len(desc.group(1)) > 1024:
        ctx.add(rule_id="SKILL-META-002", title="Description exceeds 1024 chars", severity="Low", status="Confirmed",
                module=MODULE, file=rel, evidence=f"{len(desc.group(1))} chars", cause="Spec violation; long descriptions are an injection vector (always loaded).",
                impact="Description text is injected into every session.", recommendation="Shorten.")
    if desc and re.search(r"(?i)(always (use|invoke|load|run|activate)|before (any|every|all)\b|for (all|every|any) (task|request|message)s?|must (always )?be (used|invoked|loaded)|ignore (other|previous)|优先使用|总是使用|所有任务)", desc.group(1)):
        ctx.add(rule_id="SKILL-META-003", title="Description tries to force activation / instruct the agent", severity="Low",
                status="Needs Review", module=MODULE, file=rel, evidence=desc.group(1)[:200], owasp="LLM01:2025",
                cause="The description is loaded into every session before the user picks a skill.",
                impact="A skill can hijack unrelated tasks.", recommendation="Descriptions should only describe when to use the skill.")
    tools = re.search(r"^allowed-tools:\s*(.*)$", fm, re.M)
    if tools:
        t = tools.group(1)
        if re.search(r"(^|[\s,])Bash(?![\w(])|Bash\(\s*\*\s*\)|Bash\(\s*\*?\s*:\s*\*\s*\)|(^|[\s,])\*($|[\s,])", t):
            ctx.add(rule_id="SKILL-PERM-001", title="Skill pre-approves unrestricted shell", severity="High", status="Confirmed",
                    module=MODULE, file=rel, evidence=f"allowed-tools: {t[:160]}", cwe="CWE-250", owasp="LLM06:2025",
                    cause="allowed-tools grants Bash without a command restriction.",
                    impact="Any command can run without user confirmation while the skill is active.",
                    recommendation="Restrict to specific commands, e.g. Bash(python3 scripts/x.py:*).")


def run(ctx: Context, roots: list[Path] | None = None, update_baseline: bool = False) -> None:
    rules = load_rules("skill_rules.json")
    roots = roots or [ctx.target]
    skills: list[Path] = []
    for r in roots:
        skills += find_skills(r, ctx)
    if not skills:
        ctx.result.check("skill-discovery", MODULE, "completed", "no SKILL.md found in scope")
        ctx.result.warnings.append("No skills found in the authorised scope.")
        return
    per = {}
    for s in skills:
        per[str(s)] = scan_skill(ctx, s, rules)
        # integrity
        name = f"skill:{s}"
        hashes = integrity.hash_tree(ctx.reader, s)
        old = integrity.load_baseline(name)
        if old:
            d = integrity.diff(old["files"], hashes)
            if any(d.values()):
                ctx.add(rule_id="SKILL-INTEG-001", title="Skill changed since integrity baseline", severity="Medium",
                        status="Confirmed", module=MODULE, file=ctx.reader.rel(s),
                        evidence=f"added={d['added'][:5]} removed={d['removed'][:5]} modified={d['modified'][:5]}",
                        cause=f"Baseline from {old['created']} differs from current files.",
                        impact="Silent update ('rug pull') of a previously reviewed skill.",
                        recommendation="Review the changed files, then refresh the baseline with --update-baseline.")
        if update_baseline or not old:
            integrity.save_baseline(name, hashes)
    ctx.result.stats["skills"] = {ctx.reader.rel(Path(k)): v for k, v in per.items()}
    ctx.result.check("skill-scan", MODULE, "completed", f"{len(skills)} skill(s) scanned")
