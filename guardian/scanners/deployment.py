"""Module H - Deployment configuration security (static, offline).

docker-compose, nginx, vercel.json, netlify.toml, firebase.json, wrangler.toml,
Kubernetes-style YAML, file permissions, plus Dockerfile/GitHub Actions checks
shared with the dependency module.
YAML is analysed line-by-line (no third-party parser in the core); results that
depend on YAML structure are marked Suspected.
"""
from __future__ import annotations

import json
import os
import re
import stat
import tomllib

from ..core.context import Context, iter_lines, apply_context_rules, load_context_rules
from . import dependencies

MODULE = "deployment"
DB_PORTS = {"5432": "PostgreSQL", "3306": "MySQL", "27017": "MongoDB", "6379": "Redis", "9200": "Elasticsearch",
            "11211": "Memcached", "5984": "CouchDB", "9042": "Cassandra", "1433": "MSSQL", "8086": "InfluxDB"}


def _f(ctx, rid, title, sev, status, rel, ev, cause, impact, fix, line=None, cwe=None, owasp="A02:2025"):
    ctx.add(rule_id=rid, title=title, severity=sev, status=status, module=MODULE, file=rel, line=line, evidence=ev,
            cause=cause, impact=impact, recommendation=fix, cwe=cwe, owasp=owasp)


def compose(ctx: Context, rel: str, text: str) -> None:
    for lineno, line in iter_lines(text):
        s = line.strip()
        if re.match(r"privileged:\s*true", s):
            _f(ctx, "DEPLOY-CONT-001", "Privileged container", "Critical", "Confirmed", rel, s, "Container has full host capabilities.",
               "Container escape = host root.", "Remove privileged; add only required cap_add.", lineno, "CWE-250")
        if "docker.sock" in s:
            _f(ctx, "DEPLOY-CONT-002", "Docker socket mounted into container", "Critical", "Confirmed", rel, s,
               "The socket controls the Docker daemon.", "Any code in the container can take over the host.", "Remove the mount.", lineno, "CWE-250")
        if re.match(r"network_mode:\s*['\"]?host", s):
            _f(ctx, "DEPLOY-NET-001", "Host network mode", "Medium", "Confirmed", rel, s, "Shares host network.", "Exposes local services.",
               "Use bridge networks.", lineno, "CWE-668")
        m = re.match(r"-\s*['\"]?(?:(\d+\.\d+\.\d+\.\d+):)?(\d+):(\d+)", s)
        if m and m.group(3) in DB_PORTS and m.group(1) in (None, "0.0.0.0"):
            _f(ctx, "DEPLOY-DB-001", f"{DB_PORTS[m.group(3)]} port published on all interfaces", "High", "Confirmed", rel, s,
               "Database port mapped to the host without binding to 127.0.0.1.", "Database reachable from the internet (Docker bypasses ufw).",
               f"Remove the port mapping or use 127.0.0.1:{m.group(2)}:{m.group(3)}.", lineno, "CWE-668")
        if re.match(r"-\s*['\"]?/(:|\s|$)|-\s*['\"]?/etc[:/]|-\s*['\"]?/root[:/]", s):
            _f(ctx, "DEPLOY-CONT-003", "Sensitive host path mounted", "High", "Suspected", rel, s, "Host root//etc mounted.",
               "Container can read/modify host system files.", "Mount only required directories, read-only.", lineno, "CWE-668")
        if re.match(r"(cap_add:.*(ALL|SYS_ADMIN)|-\s*(ALL|SYS_ADMIN)\s*$)", s):
            _f(ctx, "DEPLOY-CONT-004", "Dangerous capability added", "High", "Suspected", rel, s, "SYS_ADMIN/ALL capabilities.", "Container escape.",
               "Drop the capability.", lineno, "CWE-250")
        m2 = re.match(r"-?\s*([A-Z0-9_]*(PASSWORD|SECRET|TOKEN|API_KEY)[A-Z0-9_]*)\s*[:=]\s*['\"]?([^\s'\"$]{4,})", s)
        if m2 and not m2.group(3).startswith("${"):
            _f(ctx, "SECRET-COMPOSE-001", f"Hard-coded {m2.group(1)} in compose file", "High", "Confirmed", rel, s,
               "Secret written in plain text.", "Leaks via git and to anyone with repo access.", "Use env_file (git-ignored) or Docker secrets; rotate.", lineno, "CWE-798", "A04:2025")
        if re.search(r"(DEBUG|FLASK_DEBUG|NODE_ENV)\s*[:=]\s*['\"]?(1|true|True|development)\b", s):
            _f(ctx, "DEPLOY-DEBUG-001", "Debug/development mode in deployment config", "Medium", "Suspected", rel, s, "Debug enabled.",
               "Verbose errors, debuggers, dev servers in production.", "Disable in production configs.", lineno, "CWE-489")


def nginx(ctx: Context, rel: str, text: str) -> None:
    if not re.search(r"\b(server|location|http)\s*\{", text):
        return
    if re.search(r"(?m)^\s*autoindex\s+on", text):
        _f(ctx, "DEPLOY-NGINX-001", "Directory listing enabled (autoindex on)", "Medium", "Confirmed", rel, "autoindex on",
           "Directory contents browsable.", "Exposes backups, .env, source.", "autoindex off.", cwe="CWE-548")
    if not re.search(r"(?m)^\s*server_tokens\s+off", text):
        _f(ctx, "DEPLOY-NGINX-002", "server_tokens not disabled", "Low", "Confirmed", rel, "server_tokens missing/on",
           "Version disclosed in headers/error pages.", "Helps attackers target known CVEs.", "server_tokens off;", cwe="CWE-200")
    m = re.search(r"(?m)^\s*ssl_protocols\s+([^;]+);", text)
    if m and re.search(r"(SSLv3|TLSv1(\s|$)|TLSv1\.1)", m.group(1)):
        _f(ctx, "DEPLOY-TLS-001", "Legacy TLS/SSL protocols enabled", "High", "Confirmed", rel, m.group(0).strip(),
           "TLS 1.0/1.1/SSLv3 are deprecated.", "Downgrade attacks.", "ssl_protocols TLSv1.2 TLSv1.3;", cwe="CWE-327", owasp="A04:2025")
    if "listen 443" in text and "Strict-Transport-Security" not in text:
        _f(ctx, "DEPLOY-HSTS-001", "HTTPS server without HSTS header", "Low", "Confirmed", rel, "no Strict-Transport-Security",
           "Browsers may use HTTP first.", "SSL stripping.", "add_header Strict-Transport-Security \"max-age=31536000; includeSubDomains\" always;", cwe="CWE-319")
    if re.search(r"location\s+[~^=]*\s*/\.(git|env)", text) is None and "deny all" not in text:
        _f(ctx, "DEPLOY-NGINX-003", "No rule blocking dotfiles (.git/.env)", "Low", "Suspected", rel, "no location ~ /\\. deny",
           "Hidden files may be served if present in the web root.", "Source/secret exposure.", "location ~ /\\.(?!well-known) { deny all; }", cwe="CWE-538")


def vercel_netlify(ctx: Context, rel: str, text: str) -> None:
    hdrs = text.lower()
    if rel.endswith("vercel.json") or rel.endswith("netlify.toml") or rel.endswith("_headers"):
        missing = [h for h in ("content-security-policy", "strict-transport-security", "x-content-type-options") if h not in hdrs]
        if missing:
            _f(ctx, "DEPLOY-HDR-001", "Security headers not configured in hosting config", "Low", "Suspected", rel, ", ".join(missing),
               "Headers may be set elsewhere (middleware) - verify with scan-website.", "Missing browser protections.",
               "Add headers in config or middleware.", cwe="CWE-693")
    if rel.endswith("firebase.json"):
        try:
            data = json.loads(text)
            if isinstance(data.get("hosting"), dict) and data["hosting"].get("public") in (".", "./"):
                _f(ctx, "DEPLOY-FB-001", "Firebase hosting serves the project root", "High", "Confirmed", rel, "hosting.public='.'",
                   "Entire project directory is public.", "Source and config files exposed.", "Serve only the build directory (e.g. dist).", cwe="CWE-538")
        except json.JSONDecodeError:
            pass
    if rel.endswith("wrangler.toml"):
        try:
            data = tomllib.loads(text)
            for k, v in (data.get("vars") or {}).items():
                if re.search(r"(?i)secret|token|key|password", k):
                    _f(ctx, "SECRET-WRANGLER-001", f"Secret-like var {k} in wrangler.toml [vars]", "High", "Suspected", rel, k,
                       "[vars] are plain text and committed.", "Credential exposure.", "Use `wrangler secret put`.", cwe="CWE-798", owasp="A04:2025")
        except tomllib.TOMLDecodeError:
            pass


def k8s(ctx: Context, rel: str, text: str) -> None:
    if not re.search(r"(?m)^kind:\s*(Deployment|Pod|StatefulSet|DaemonSet|Job|CronJob)", text):
        return
    for pat, rid, title, sev in [
        (r"privileged:\s*true", "DEPLOY-K8S-001", "Privileged pod", "Critical"),
        (r"hostNetwork:\s*true|hostPID:\s*true", "DEPLOY-K8S-002", "Pod shares host namespaces", "High"),
        (r"allowPrivilegeEscalation:\s*true", "DEPLOY-K8S-003", "allowPrivilegeEscalation true", "Medium"),
        (r"runAsUser:\s*0\b", "DEPLOY-K8S-004", "Pod runs as root (runAsUser: 0)", "Medium"),
        (r"hostPath:", "DEPLOY-K8S-005", "hostPath volume", "High"),
    ]:
        if re.search(pat, text):
            _f(ctx, rid, title, sev, "Confirmed", rel, pat, "Weak pod security setting.", "Container escape / host access.",
               "Apply restricted Pod Security Standards.", cwe="CWE-250")
    if "runAsNonRoot" not in text:
        _f(ctx, "DEPLOY-K8S-006", "runAsNonRoot not set", "Low", "Confirmed", rel, "securityContext.runAsNonRoot missing",
           "May run as root.", "Higher escape impact.", "securityContext: { runAsNonRoot: true }", cwe="CWE-250")


def file_permissions(ctx: Context) -> None:
    for ev in ctx.events():
        if ev.kind != "file":
            continue
        try:
            mode = os.lstat(ev.path).st_mode
        except OSError:
            continue
        sensitive = re.search(r"(^|/)(\.env[\w.]*|.*\.(pem|key|p12|pfx)|id_rsa\w*|credentials(\.json)?|service-account.*\.json)$", ev.rel) \
            and not re.search(r"\.(example|sample|template|dist)$", ev.rel, re.I)
        if mode & stat.S_IWOTH:
            _f(ctx, "DEPLOY-PERM-001", "World-writable file", "Medium", "Confirmed", ev.rel, oct(mode & 0o777),
               "Any local user can modify it.", "Code/config tampering.", "chmod o-w", cwe="CWE-732")
        if sensitive and mode & (stat.S_IROTH | stat.S_IRGRP):
            _f(ctx, "DEPLOY-PERM-002", "Sensitive file readable by group/others", "Medium", "Confirmed", ev.rel, oct(mode & 0o777),
               "Credential file has permissive mode.", "Other local users/processes can read secrets.", "chmod 600", cwe="CWE-732")


def logging_presence(ctx: Context) -> None:
    hits = 0
    for ev, text in ctx.files(exts=(".py", ".js", ".ts", ".mjs")):
        if re.search(r"(?i)(audit|logger\.|logging\.getLogger|winston|pino|structlog|sentry)", text):
            hits += 1
            break
    if not hits:
        _f(ctx, "DEPLOY-LOG-001", "No logging/audit framework detected", "Low", "Needs Review", None, "no logger usage found",
           "Security events (logins, permission denials, payments) may not be recorded.", "Breaches go unnoticed; no forensics.",
           "Log auth events and admin actions with a structured logger; send to a retained store.", cwe="CWE-778", owasp="A09:2025")


PUBLIC_DIR = re.compile(r"(^|/)(public|static|dist|build|out|www|htdocs|wwwroot|web)/")
BACKUP_FILE = re.compile(r"\.(sql|sql\.gz|dump|bak|backup|old|orig|sqlite3?|db|tar|tar\.gz|tgz|zip|7z|rar)$|(^|/)\.env(\.[\w-]+)?$", re.I)


def public_backups(ctx: Context) -> None:
    """DEPLOY-BACKUP-001: backups / dumps / env files inside directories the web server serves (presence only, never opened)."""
    n = 0
    for ev in ctx.events():
        if ev.kind != "file" or not PUBLIC_DIR.search(ev.rel) or not BACKUP_FILE.search(ev.rel) or "/node_modules/" in ev.rel:
            continue
        _f(ctx, "DEPLOY-BACKUP-001", f"Backup / dump / env file inside a public web directory: {ev.path.name}", "High", "Suspected", ev.rel,
           "file present in a directory that is deployed as static content",
           "公开目录（public / static / dist / build 等）里的文件会被原样部署，任何人都能按路径下载。这里出现了备份、数据库导出、压缩包或 .env 文件。",
           "源码、数据库内容或密钥被直接下载。",
           "把文件移出公开目录并加入 .gitignore；如果曾经部署过，删除线上文件并轮换其中的密钥。部署后可用 scan-website --level safe-probe 复查。",
           cwe="CWE-530")
        n += 1
        if n >= 10:
            break


def run(ctx: Context) -> None:
    n = 0
    ctx_rules = load_context_rules(MODULE)
    for ev, text in ctx.files():
        rel, name = ev.rel, ev.path.name
        apply_context_rules(ctx, ctx_rules, ev, text, MODULE)
        if re.fullmatch(r"(docker-)?compose(\.[\w-]+)?\.ya?ml", name):
            compose(ctx, rel, text); n += 1
        elif name.endswith(".conf") or name == "nginx.conf" or "/nginx/" in rel:
            nginx(ctx, rel, text); n += 1
        elif name in ("vercel.json", "netlify.toml", "_headers", "firebase.json", "wrangler.toml"):
            vercel_netlify(ctx, rel, text); n += 1
        elif name.endswith((".yaml", ".yml")) and "kind:" in text:
            k8s(ctx, rel, text); n += 1
        elif name == "Dockerfile" or name.startswith("Dockerfile."):
            if not ctx.options.get("_deps_ran"):
                dependencies.dockerfile(ctx, rel, text)
            n += 1
        elif re.search(r"(^|/)\.github/workflows/[^/]+\.ya?ml$", rel):
            if not ctx.options.get("_deps_ran"):
                dependencies.github_actions(ctx, rel, text)
            n += 1
    file_permissions(ctx)
    logging_presence(ctx)
    public_backups(ctx)
    ctx.result.check("deployment-config", MODULE, "completed" if n else "not_applicable", f"{n} deployment file(s)", required=False)
    ctx.result.check("deployment-cloud-runtime", MODULE, "skipped",
                     "Live cloud settings (AWS IAM, Vercel env, Supabase dashboard, Cloudflare) are not queried - Guardian has no cloud credentials by design.")
