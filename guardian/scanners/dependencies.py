"""Module F - Dependency & supply-chain security, plus SBOM generation.

Built-in (offline, stdlib): manifest/lockfile parsing, unpinned versions,
install scripts, non-registry sources, typosquat similarity, GitHub Actions
pinning & injection, Dockerfile base images.
Known-CVE matching requires osv-scanner with a local DB (adapter). If it is
unavailable the 'cve-database' check FAILS and the gate is INCOMPLETE --
Guardian never claims "no known vulnerabilities" without a fresh database.
"""
from __future__ import annotations

import json
import re
import tomllib
import uuid
from datetime import datetime, timezone
from pathlib import Path

from ..core.context import Context, iter_lines

MODULE = "dependencies"

POPULAR_NPM = ["react", "react-dom", "next", "express", "lodash", "axios", "vue", "typescript", "zod", "prisma", "@prisma/client",
               "stripe", "openai", "jsonwebtoken", "bcrypt", "bcryptjs", "dotenv", "cors", "helmet", "mongoose", "pg", "mysql2",
               "tailwindcss", "vite", "webpack", "eslint", "jest", "chalk", "commander", "moment", "dayjs", "uuid", "nodemailer",
               "socket.io", "passport", "sequelize", "knex", "redis", "ioredis", "supabase", "@supabase/supabase-js", "firebase", "colors"]
POPULAR_PY = ["requests", "django", "flask", "fastapi", "numpy", "pandas", "sqlalchemy", "pydantic", "boto3", "openai", "anthropic",
              "urllib3", "cryptography", "pyjwt", "jinja2", "celery", "redis", "psycopg2", "psycopg2-binary", "uvicorn", "gunicorn",
              "pillow", "beautifulsoup4", "selenium", "pytest", "langchain", "stripe", "python-dotenv", "httpx", "aiohttp", "setuptools"]


def lev(a: str, b: str) -> int:
    if abs(len(a) - len(b)) > 2:
        return 9
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def typosquat(name: str, popular: list[str]) -> str | None:
    n = name.lower()
    if n in popular:
        return None
    for p in popular:
        if len(p) >= 4 and (lev(n, p) == 1 or n.replace("-", "") == p.replace("-", "") and n != p):
            return p
    return None


class Inventory:
    def __init__(self) -> None:
        self.components: list[dict] = []

    def add(self, eco: str, name: str, version: str | None, source: str) -> None:
        purl_type = {"npm": "npm", "pypi": "pypi", "maven": "maven"}.get(eco, eco)
        comp = {"type": "library", "name": name, "version": version or "unknown",
                "properties": [{"name": "sg:source", "value": source}]}
        if version and re.fullmatch(r"[\w.+-]+", version):
            comp["purl"] = f"pkg:{purl_type}/{name.replace('@', '%40')}@{version}"
        self.components.append(comp)


def _f(ctx, rid, title, sev, status, rel, ev, cause, impact, fix, line=None, cwe="CWE-1104", owasp="A03:2025", conf="medium", verify=""):
    ctx.add(rule_id=rid, title=title, severity=sev, status=status, module=MODULE, file=rel, line=line, evidence=ev,
            cause=cause, impact=impact, recommendation=fix, cwe=cwe, owasp=owasp, confidence=conf, verify_hint=verify)


def package_json(ctx: Context, rel: str, text: str, inv: Inventory, has_lock: bool) -> None:
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        ctx.result.errors.append(f"bad JSON {rel}")
        return
    for sec in ("dependencies", "devDependencies", "optionalDependencies"):
        deps = data.get(sec) or {}
        if not isinstance(deps, dict):
            continue
        for name, spec in deps.items():
            spec = str(spec)
            if re.match(r"^(git\+|git:|github:|https?:|file:|link:)|^[\w-]+/[\w.-]+(#.*)?$", spec):
                _f(ctx, "DEP-SRC-001", f"{name} installed from non-registry source", "Medium", "Confirmed", rel, f"{name}: {spec}",
                   "Dependency fetched from a URL/git ref instead of the registry.", "Mutable code, bypasses registry security.",
                   "Publish/consume a registry version or pin to a commit SHA.", cwe="CWE-829")
            elif spec in ("*", "latest", "") or spec.startswith(">"):
                _f(ctx, "DEP-PIN-001", f"{name} has an unbounded version range", "Medium", "Confirmed", rel, f"{name}: {spec}",
                   "Any future version will be installed.", "Malicious/breaking releases pulled automatically.", "Use an exact or caret range plus a lockfile.")
            sq = typosquat(name, POPULAR_NPM)
            if sq:
                _f(ctx, "DEP-TYPO-001", f"'{name}' looks like a typo of popular package '{sq}'", "High", "Suspected", rel, f"{name} ~ {sq}",
                   "Name is 1 edit away from a popular package.", "Typosquatting packages often steal credentials at install.",
                   f"Verify you meant '{sq}'.", cwe="CWE-1357")
            inv.add("npm", name, re.sub(r"^[\^~=v]", "", spec) if re.match(r"^[\^~=]?\d", spec) else None, rel)
    for hook in ("preinstall", "install", "postinstall"):
        s = (data.get("scripts") or {}).get(hook) if isinstance(data.get("scripts"), dict) else None
        if s and re.search(r"(curl|wget|node\s+-e|bash|sh\s+-c|powershell|eval)", str(s)):
            _f(ctx, "DEP-SCRIPT-001", f"Dangerous {hook} script in project", "High", "Suspected", rel, f"{hook}: {s}",
               "Install hook downloads or evaluates code.", "Code execution on every developer machine / CI.", "Remove or vendor the script.", cwe="CWE-829")
    if not has_lock and (data.get("dependencies") or data.get("devDependencies")):
        _f(ctx, "DEP-LOCK-001", "No lockfile for package.json", "Medium", "Confirmed", rel, "package-lock/pnpm-lock/yarn.lock missing",
           "Installs are not reproducible.", "Different (possibly malicious) versions in CI/prod.", "Commit a lockfile; use `npm ci`.")


def package_lock(ctx: Context, rel: str, text: str, inv: Inventory) -> None:
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return
    pk = data.get("packages") or {}
    for path, meta in pk.items():
        if not path or not isinstance(meta, dict):
            continue
        name = meta.get("name") or path.split("node_modules/")[-1]
        inv.add("npm", name, meta.get("version"), rel)
        res = str(meta.get("resolved") or "")
        if res and not res.startswith(("https://registry.npmjs.org/", "https://registry.yarnpkg.com/")):
            _f(ctx, "DEP-SRC-002", f"{name} resolved from non-default registry/URL", "Low", "Needs Review", rel, res[:150],
               "Lockfile points outside the public registry.", "Dependency confusion or tampered source if unintended.",
               "Confirm the registry is yours/trusted.", cwe="CWE-427", conf="low")
        if meta.get("hasInstallScript"):
            ctx.result.stats.setdefault("npm_install_scripts", []).append(name)


def yarn_pnpm_lock(ctx: Context, rel: str, text: str, inv: Inventory) -> None:
    if rel.endswith("yarn.lock"):
        for m in re.finditer(r'^"?(@?[^@\s"]+)@[^\n]*:\n\s+version "?([^"\n]+)"?', text, re.M):
            inv.add("npm", m.group(1), m.group(2), rel)
    else:
        for m in re.finditer(r"^\s{2}/?'?(@?[^@\s/']+(?:/[^@\s']+)?)@(\d[^:'(\s]*)", text, re.M):
            inv.add("npm", m.group(1), m.group(2), rel)


def requirements(ctx: Context, rel: str, text: str, inv: Inventory) -> None:
    for lineno, line in iter_lines(text):
        line = line.split("#")[0].strip()
        if not line or line.startswith(("-r", "--", "-c", "-e .")):
            if line.startswith(("--index-url", "--extra-index-url", "-i ")):
                _f(ctx, "DEP-IDX-001", "Custom/extra package index", "Medium" if "extra" in line else "Low", "Needs Review", rel, line,
                   "--extra-index-url lets pip pick the highest version from ANY index.", "Dependency confusion.",
                   "Use a single index (--index-url) or a proxy with namespace rules.", line=lineno, cwe="CWE-427")
            continue
        if re.match(r"^(git\+|https?://|-e\s+git)", line):
            _f(ctx, "DEP-SRC-001", "Python dependency from URL/git", "Medium", "Confirmed", rel, line, "Mutable source.",
               "Supply-chain risk.", "Pin to a release or commit hash.", line=lineno, cwe="CWE-829")
            continue
        m = re.match(r"^([A-Za-z0-9_.\-\[\],]+)\s*(==|>=|~=|<=|>|<|!=)?\s*([^\s;]*)", line)
        if not m:
            continue
        name = re.sub(r"\[.*\]", "", m.group(1))
        if m.group(2) != "==":
            _f(ctx, "DEP-PIN-002", f"{name} not pinned to an exact version", "Low", "Confirmed", rel, line,
               "Range or no version specifier.", "Non-reproducible installs; new malicious versions installed automatically.",
               "Pin with == and use hashes (pip-compile --generate-hashes / uv lock).", line=lineno)
        sq = typosquat(name, POPULAR_PY)
        if sq:
            _f(ctx, "DEP-TYPO-001", f"'{name}' looks like a typo of popular package '{sq}'", "High", "Suspected", rel, line,
               "1 edit from a popular package.", "Typosquat malware.", f"Verify you meant '{sq}'.", line=lineno, cwe="CWE-1357")
        inv.add("pypi", name, m.group(3) if m.group(2) == "==" else None, rel)


def pyproject(ctx: Context, rel: str, text: str, inv: Inventory) -> None:
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return
    deps = (data.get("project") or {}).get("dependencies") or []
    for d in deps:
        m = re.match(r"^([A-Za-z0-9_.\-]+)", str(d))
        if m:
            inv.add("pypi", m.group(1), (re.search(r"==\s*([\w.]+)", str(d)) or [None, None])[1], rel)
            sq = typosquat(m.group(1), POPULAR_PY)
            if sq:
                _f(ctx, "DEP-TYPO-001", f"'{m.group(1)}' looks like a typo of '{sq}'", "High", "Suspected", rel, str(d),
                   "1 edit from a popular package.", "Typosquat malware.", f"Verify you meant '{sq}'.", cwe="CWE-1357")


def uv_poetry_lock(ctx: Context, rel: str, text: str, inv: Inventory) -> None:
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return
    for p in data.get("package", []):
        if isinstance(p, dict):
            inv.add("pypi", str(p.get("name")), str(p.get("version")), rel)


def pipfile_lock(ctx: Context, rel: str, text: str, inv: Inventory) -> None:
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return
    for sec in ("default", "develop"):
        for name, meta in (data.get(sec) or {}).items():
            inv.add("pypi", name, str(meta.get("version", "")).lstrip("="), rel)


def pom(ctx: Context, rel: str, text: str, inv: Inventory) -> None:
    import xml.etree.ElementTree as ET  # parsing only; DTDs/entities are not resolved by ElementTree
    if "<!DOCTYPE" in text or "<!ENTITY" in text:
        ctx.result.warnings.append(f"{rel}: DOCTYPE/ENTITY present - not parsed (XXE guard)")
        return
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        return
    ns = {"m": root.tag.split("}")[0].strip("{")} if root.tag.startswith("{") else {}
    q = (lambda t: f"m:{t}") if ns else (lambda t: t)
    for dep in root.iter(("{%s}dependency" % ns["m"]) if ns else "dependency"):
        g = dep.find(q("groupId"), ns)
        a = dep.find(q("artifactId"), ns)
        v = dep.find(q("version"), ns)
        name = f"{g.text if g is not None else ''}:{a.text if a is not None else ''}"
        ver = v.text if v is not None else None
        inv.add("maven", name, ver, rel)
        if ver and (ver.endswith("SNAPSHOT") or ver in ("LATEST", "RELEASE") or ver.startswith("[")):
            _f(ctx, "DEP-PIN-003", f"Maven dependency {name} uses floating version {ver}", "Medium", "Confirmed", rel, f"{name}:{ver}",
               "Floating versions change over time.", "Non-reproducible builds.", "Pin a fixed release.")


def dockerfile(ctx: Context, rel: str, text: str) -> None:
    has_user = False
    for lineno, line in iter_lines(text):
        s = line.strip()
        m = re.match(r"(?i)^FROM\s+(?:--platform=\S+\s+)?(\S+)", s)
        if m:
            img = m.group(1)
            if img.lower() != "scratch" and "@sha256:" not in img and (":" not in img.split("/")[-1] or img.endswith(":latest")):
                _f(ctx, "DEP-IMG-001", f"Base image not pinned: {img}", "Medium", "Confirmed", rel, s,
                   "Image tag is missing or 'latest'.", "Builds silently change; compromised tags propagate.",
                   "Pin a version tag and digest (image:1.2.3@sha256:...).", line=lineno)
            elif "@sha256:" not in img and img.lower() != "scratch":
                _f(ctx, "DEP-IMG-002", f"Base image pinned by tag only: {img}", "Low", "Confirmed", rel, s, "Tags are mutable.",
                   "Tag can be re-pointed to a malicious image.", "Add @sha256 digest.", line=lineno, conf="low")
        if re.match(r"(?i)^USER\s+(?!root\b|0\b)", s):
            has_user = True
        if re.search(r"(curl|wget)[^|]*\|\s*(ba)?sh", s):
            _f(ctx, "DEP-RCE-001", "Dockerfile pipes remote script to shell", "High", "Confirmed", rel, s, "Unverified remote code at build.",
               "Compromised build images.", "Download, verify checksum, then run.", line=lineno, cwe="CWE-494", owasp="A08:2025")
        if re.match(r"(?i)^ADD\s+https?://", s):
            _f(ctx, "DEP-ADD-001", "ADD from remote URL", "Medium", "Confirmed", rel, s, "No integrity check.", "Tampered artifacts.",
               "Use curl + checksum verification (or ADD --checksum=).", line=lineno, cwe="CWE-494", owasp="A08:2025")
        if re.match(r"(?i)^(ENV|ARG)\s+\w*(SECRET|PASSWORD|TOKEN|API_?KEY)\w*\s*=?\s*\S+", s):
            _f(ctx, "SECRET-DOCKER-001", "Secret baked into image via ENV/ARG", "High", "Suspected", rel, s,
               "ENV/ARG values are stored in image layers/history.", "Anyone who pulls the image gets the secret.",
               "Use build secrets (--mount=type=secret) or runtime env.", line=lineno, cwe="CWE-538", owasp="A04:2025")
    if not has_user:
        _f(ctx, "DEP-ROOT-001", "Container runs as root (no USER)", "Medium", "Confirmed", rel, "no non-root USER instruction",
           "Default user is root.", "Container escape impact is maximised.", "Add `USER 10001` (non-root) after installing packages.",
           cwe="CWE-250", owasp="A02:2025")


def github_actions(ctx: Context, rel: str, text: str) -> None:
    for lineno, line in iter_lines(text):
        m = re.search(r"uses:\s*([\w.-]+/[\w./-]+)@([\w.-]+)", line)
        if m and not re.fullmatch(r"[0-9a-f]{40}", m.group(2)):
            owner = m.group(1).split("/")[0]
            sev = "Low" if owner in ("actions", "github") else "Medium"
            if "trivy-action" in m.group(1) or "setup-trivy" in m.group(1):
                sev = "High"
            _f(ctx, "CI-PIN-001", f"Action {m.group(1)} pinned to mutable ref '{m.group(2)}'", sev, "Confirmed", rel, line.strip(),
               "Tags/branches can be force-pushed (as in the March 2026 trivy-action compromise).",
               "Attacker-controlled code runs in CI with your secrets.", "Pin to a full 40-char commit SHA (with a version comment).",
               line=lineno, cwe="CWE-829", owasp="A03:2025")
        if re.search(r"\$\{\{\s*github\.event\.(issue|pull_request|comment|review|head_commit|commits|pages)[^}]{0,200}\.(title|body|message|name|ref|label)", line) and \
                re.search(r"(run:|script:)", "\n".join(text.splitlines()[max(0, lineno - 6):lineno])):
            _f(ctx, "CI-INJ-001", "Untrusted event data interpolated into a run step", "High", "Confirmed", rel, line.strip(),
               "${{ }} is substituted into the shell script before it runs.", "Anyone opening an issue/PR can execute code in CI.",
               "Pass via env: (e.g. env: TITLE: ${{ github.event.issue.title }}) and use \"$TITLE\".", line=lineno, cwe="CWE-94", owasp="A03:2025")
    if re.search(r"(?m)^\s*pull_request_target\s*:", text) or re.search(r"(?m)^\s*on:[^\n]{0,300}pull_request_target", text):
        if re.search(r"ref:\s*\$\{\{\s*github\.event\.pull_request\.head\.(sha|ref)", text):
            _f(ctx, "CI-PRT-001", "pull_request_target checks out untrusted PR code", "Critical", "Confirmed", rel,
               "pull_request_target + checkout of PR head", "Runs fork code with repository secrets and write token.",
               "Full repository / secret compromise (the root cause of the 2026 Trivy breach).",
               "Use pull_request, or never checkout/execute PR code in pull_request_target.", cwe="CWE-829", owasp="A03:2025")
        else:
            _f(ctx, "CI-PRT-002", "Workflow uses pull_request_target", "Medium", "Needs Review", rel, "pull_request_target",
               "Privileged trigger for fork PRs.", "Dangerous if any step uses PR content.", "Prefer pull_request; review carefully.", cwe="CWE-829")
    if re.search(r"(?m)^\s*permissions:\s*write-all", text):
        _f(ctx, "CI-PERM-001", "Workflow token has write-all permissions", "Medium", "Confirmed", rel, "permissions: write-all",
           "GITHUB_TOKEN can write everything.", "A compromised step can push code/releases.", "Set minimal per-job permissions (contents: read).",
           cwe="CWE-250", owasp="A02:2025")
    elif not re.search(r"(?m)^\s*permissions:", text):
        _f(ctx, "CI-PERM-002", "No explicit permissions block", "Low", "Confirmed", rel, "permissions not set",
           "Token uses repo/org default (may be write).", "Excess privilege.", "Add `permissions: contents: read` at top level.",
           cwe="CWE-250", owasp="A02:2025", conf="low")


def write_sbom(ctx: Context, inv: Inventory, path: Path) -> None:
    seen, comps = set(), []
    for c in inv.components:
        k = (c["name"], c["version"])
        if k not in seen:
            seen.add(k)
            comps.append(c)
    bom = {"bomFormat": "CycloneDX", "specVersion": "1.5", "serialNumber": f"urn:uuid:{uuid.uuid4()}", "version": 1,
           "metadata": {"timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                        "tools": [{"vendor": "security-guardian", "name": "security-guardian", "version": "0.1.0"}],
                        "component": {"type": "application", "name": ctx.target.name}},
           "components": comps}
    path.write_text(json.dumps(bom, indent=1))
    ctx.result.stats["sbom"] = {"path": str(path), "components": len(comps)}


NODE_BUILTINS = {"assert", "async_hooks", "buffer", "child_process", "cluster", "console", "constants", "crypto", "dgram", "diagnostics_channel",
                 "dns", "domain", "events", "fs", "http", "http2", "https", "inspector", "module", "net", "os", "path", "perf_hooks", "process",
                 "punycode", "querystring", "readline", "repl", "stream", "string_decoder", "sys", "test", "timers", "tls", "trace_events", "tty",
                 "url", "util", "v8", "vm", "wasi", "worker_threads", "zlib"}
JS_IMPORT = re.compile(r"""(?:\bimport\s[^'"\n;]*?\bfrom\s*|\bimport\s*\(\s*|\brequire\(\s*|\bimport\s+|\bexport\s[^'"\n;]*?\bfrom\s*)['"]([^'"./\s][^'"\s]*)['"]""")
ALIAS_PREFIX = ("@/", "~/", "~~/", "#", "$", "virtual:", "astro:", "bun:", "cloudflare:", "node:", "data:", "http:", "https:", "jsr:", "npm:")
JS_SRC = (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte", ".astro")


def _root_pkg(spec: str) -> str:
    parts = spec.split("/")
    return "/".join(parts[:2]) if spec.startswith("@") else parts[0]


def slopsquat_check(ctx: Context) -> None:
    """DEP-SLOP-001 (offline): AI-written code often imports packages nobody installed, or adds names to package.json without
    installing them. The first `npm install <name>` then fetches whatever is registered under that (possibly hallucinated and
    squatted) name. Flags (a) bare imports not declared in any package.json and (b) declared deps missing from the lockfile."""
    declared: set[str] = set()
    local_names: set[str] = set()
    aliases: set[str] = set()
    manifests: list[tuple[str, dict]] = []
    locks: dict[str, str] = {}
    for ev, text in ctx.files():
        n = ev.path.name
        if "/node_modules/" in "/" + ev.rel:
            continue
        if n == "package.json":
            try:
                d = json.loads(text)
            except ValueError:
                continue
            if isinstance(d, dict):
                manifests.append((ev.rel, d))
                if isinstance(d.get("name"), str):
                    local_names.add(d["name"])
                for k in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
                    if isinstance(d.get(k), dict):
                        declared.update(d[k])
                if isinstance(d.get("imports"), dict):
                    aliases.update(x.rstrip("*") for x in d["imports"])
        elif n in ("package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock"):
            locks[str(Path(ev.rel).parent)] = text
        elif re.fullmatch(r"(ts|js)config(\.\w+)?\.json", n):
            aliases.update(m.group(1).rstrip("*") for m in re.finditer(r'"([^"\s]+?)\*?"\s*:\s*\[', text))
    if not manifests:
        return
    # (a) bare imports not declared anywhere
    reported = 0
    seen: set[str] = set()
    for ev, text in ctx.files(exts=JS_SRC):
        rel = ev.rel
        if re.search(r"(^|/)(node_modules|dist|build|out|\.next|coverage|vendor)/|\.min\.js$|\.d\.ts$", rel):
            continue
        for lineno, line in iter_lines(text):
            if re.match(r"\s*(//|\*|/\*|import\s+type\b|export\s+type\b)", line):
                continue
            for m in JS_IMPORT.finditer(line):
                spec = m.group(1)
                if spec.startswith(ALIAS_PREFIX) or any(a and spec.startswith(a) for a in aliases):
                    continue
                root = _root_pkg(spec)
                types_pkg = "@types/" + (root[1:].replace("/", "__") if root.startswith("@") else root)
                if root in declared or types_pkg in declared or root in local_names or root in NODE_BUILTINS or root in seen or not re.fullmatch(r"(@[a-z0-9][\w.-]*/)?[a-z0-9][\w.-]*", root):
                    continue
                seen.add(root)
                _f(ctx, "DEP-SLOP-001", f"Package '{root}' is imported but not declared in package.json", "Medium", "Needs Review", rel,
                   line.strip()[:160], "代码里 import / require 了这个包，但任何 package.json 里都没有声明它。AI 生成的代码常会引用并不存在、或名字记错的包。",
                   "下次有人按报错提示执行 npm install " + root + " 时，会装上注册表里叫这个名字的包；攻击者会抢注这些“AI 幻觉包名”（slopsquatting）并在安装脚本里放恶意代码。",
                   "先在 npmjs.com 确认该包确实是你要的那个（作者、下载量、发布时间、仓库地址），再显式加入 package.json 并提交 lockfile；如果是笔误或幻觉，改成正确的包名或删掉这行。",
                   line=lineno, cwe="CWE-1357", conf="medium",
                   verify="重新扫描：该包已在 package.json 与 lockfile 中声明，或 import 已删除；npm ci 能在干净环境里成功安装。")
                reported += 1
                if reported >= 10:
                    break
            if reported >= 10:
                break
        if reported >= 10:
            break
    # (b) declared deps missing from the lockfile next to package.json
    for rel, d in manifests:
        lock = locks.get(str(Path(rel).parent))
        if lock is None:
            continue  # DEP-LOCK-001 already reports a missing lockfile
        deps = {}
        for k in ("dependencies", "devDependencies", "optionalDependencies"):
            if isinstance(d.get(k), dict):
                deps.update(d[k])
        missing = [nm for nm, spec in deps.items() if isinstance(spec, str) and not spec.startswith(("workspace:", "file:", "link:", "portal:"))
                   and not re.search(r"""(^|[\s"'/])""" + re.escape(nm) + r"""(@|"?\s*:|'?\s*:)""", lock)]
        if missing:
            _f(ctx, "DEP-SLOP-001", f"{len(missing)} dependenc{'y' if len(missing) == 1 else 'ies'} declared in {rel} but missing from the lockfile",
               "Medium", "Needs Review", rel, ", ".join(missing[:10]),
               "package.json 里新增了依赖，但 lockfile 里没有对应条目，说明它从未被真正安装和锁定（常见于 AI 直接改 package.json）。",
               "部署或 CI 执行 npm install 时才第一次解析这些名字；如果名字是幻觉或拼错，可能装上被抢注的恶意包，而且版本不受 lockfile 约束。",
               "逐个确认包名真实可信后在本地执行一次 npm install，提交更新后的 lockfile；CI 使用 npm ci（lockfile 不一致时直接失败）。",
               cwe="CWE-1357", conf="medium", verify="npm ci 在干净目录中成功执行，且重新扫描后不再提示缺失。")


def run(ctx: Context, sbom_path: Path | None = None) -> None:
    inv = Inventory()
    names = {ev.path.name for ev in ctx.events() if ev.kind == "file"}
    has_lock = bool(names & {"package-lock.json", "pnpm-lock.yaml", "yarn.lock", "bun.lockb", "npm-shrinkwrap.json"})
    manifests = 0
    for ev, text in ctx.files():
        n, rel = ev.path.name, ev.rel
        if n == "package.json":
            package_json(ctx, rel, text, inv, has_lock); manifests += 1
        elif n in ("package-lock.json", "npm-shrinkwrap.json"):
            package_lock(ctx, rel, text, inv); manifests += 1
        elif n in ("yarn.lock", "pnpm-lock.yaml"):
            yarn_pnpm_lock(ctx, rel, text, inv); manifests += 1
        elif re.fullmatch(r"requirements.*\.txt", n):
            requirements(ctx, rel, text, inv); manifests += 1
        elif n == "pyproject.toml":
            pyproject(ctx, rel, text, inv); manifests += 1
        elif n in ("uv.lock", "poetry.lock"):
            uv_poetry_lock(ctx, rel, text, inv); manifests += 1
        elif n == "Pipfile.lock":
            pipfile_lock(ctx, rel, text, inv); manifests += 1
        elif n == "pom.xml":
            pom(ctx, rel, text, inv); manifests += 1
        elif n == "Dockerfile" or n.endswith(".Dockerfile") or n.startswith("Dockerfile."):
            dockerfile(ctx, rel, text)
        elif re.search(r"(^|/)\.github/workflows/[^/]+\.ya?ml$", rel):
            github_actions(ctx, rel, text)
    slopsquat_check(ctx)
    ctx.result.stats["dependency_manifests"] = manifests
    ctx.result.stats["dependency_components"] = len(inv.components)
    ctx.result.check("dependency-manifests", MODULE, "completed" if manifests else "not_applicable", f"{manifests} manifest(s)", required=bool(manifests))
    if sbom_path:
        write_sbom(ctx, inv, sbom_path)
    if manifests:
        from ..adapters import osv, trivy
        osv.maybe_run(ctx)
        trivy.maybe_run(ctx)
    else:
        ctx.result.check("cve-database", MODULE, "not_applicable", "no dependency manifests found")
