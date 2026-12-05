"""Module B - MCP server, plugin and agent-configuration security.

Reads configuration files only. Never starts an MCP server, never connects to
a remote MCP URL (unlike tools that fetch tool descriptions live). Tool
description poisoning therefore can only be checked for servers whose source
is available locally -- this limitation is reported as a coverage gap.
"""
from __future__ import annotations

import json
import os
import re
import tomllib
from pathlib import Path
from urllib.parse import urlparse

from ..core.context import Context
from ..core.redact import SECRET_PATTERNS, is_placeholder, mask

MODULE = "mcp"

CONFIG_NAMES = {
    ".mcp.json", "mcp.json", "claude_desktop_config.json", ".claude.json", "settings.json", "settings.local.json",
    "config.toml", "mcp_settings.json", "cline_mcp_settings.json", "mcp_config.json", "plugin.json", "marketplace.json",
}

KNOWN_HOSTS = re.compile(r"(^|\.)(anthropic\.com|claude\.ai|github\.com|githubusercontent\.com|githubcopilot\.com|"
                         r"atlassian\.com|notion\.com|linear\.app|stripe\.com|sentry\.io|vercel\.com|cloudflare\.com|"
                         r"supabase\.com|google\.com|googleapis\.com|microsoft\.com|slack\.com|figma\.com|asana\.com|"
                         r"localhost|127\.0\.0\.1)$", re.I)
SHELL_SERVERS = re.compile(r"(?i)(shell|terminal|exec|command|bash|desktop-commander|computer-use|run[-_]?cmd|ssh)")
FS_SERVERS = re.compile(r"(?i)(server-filesystem|filesystem|fs-mcp|file-system)")
SENSITIVE_ENV = re.compile(r"(?i)(TOKEN|SECRET|KEY|PASSWORD|PASSWD|CREDENTIAL|SERVICE_ROLE|PRIVATE)")
BROAD_PATHS = {"/", "~", "$HOME", "${HOME}", "C:\\", "C:/", "/Users", "/home", "%USERPROFILE%"}


def default_config_paths(project: Path | None = None) -> list[Path]:
    h = Path(os.path.expanduser("~"))
    c = [
        h / ".claude.json", h / ".claude" / "settings.json", h / ".claude" / "settings.local.json",
        h / ".cursor" / "mcp.json", h / ".codex" / "config.toml", h / ".gemini" / "settings.json",
        h / ".codeium" / "windsurf" / "mcp_config.json",
        h / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json",
        h / ".config" / "Claude" / "claude_desktop_config.json",
        h / "AppData" / "Roaming" / "Claude" / "claude_desktop_config.json",
        h / ".vscode" / "mcp.json",
    ]
    if project:
        c += [project / ".mcp.json", project / ".cursor" / "mcp.json", project / ".vscode" / "mcp.json",
              project / ".claude" / "settings.json", project / ".claude" / "settings.local.json"]
    return [p for p in c if p.is_file()]


def _servers(data: dict) -> dict[str, dict]:
    out: dict[str, dict] = {}
    for key in ("mcpServers", "mcp_servers", "servers", "context_servers"):
        v = data.get(key)
        if isinstance(v, dict):
            out.update({str(k): s for k, s in v.items() if isinstance(s, dict)})
    mcp = data.get("mcp")
    if isinstance(mcp, dict) and isinstance(mcp.get("servers"), dict):
        out.update({str(k): s for k, s in mcp["servers"].items() if isinstance(s, dict)})
    # ~/.claude.json keeps per-project servers
    projects = data.get("projects")
    if isinstance(projects, dict):
        for pname, p in projects.items():
            if isinstance(p, dict) and isinstance(p.get("mcpServers"), dict):
                for k, s in p["mcpServers"].items():
                    if isinstance(s, dict):
                        out[f"{Path(str(pname)).name}/{k}"] = s
    return out


def _add(ctx, rel, sid, title, sev, status, ev, cause, impact, fix, cwe=None, owasp="LLM06:2025", conf="medium"):
    ctx.add(rule_id=sid, title=title, severity=sev, status=status, module=MODULE, file=rel, evidence=ev, cause=cause,
            impact=impact, recommendation=fix, cwe=cwe, owasp=owasp, confidence=conf)


def check_server(ctx: Context, rel: str, name: str, s: dict) -> None:
    cmd = str(s.get("command") or "")
    args = [str(a) for a in (s.get("args") or []) if isinstance(a, (str, int, float))]
    url = str(s.get("url") or s.get("serverUrl") or s.get("httpUrl") or "")
    joined = " ".join([cmd] + args)
    label = f"[{name}] "

    # remote code fetched at launch without pinning
    if re.search(r"(^|/)(npx|bunx|pnpm\s+dlx|yarn\s+dlx)$", cmd) or cmd in ("npx", "bunx"):
        pkgs = [a for a in args if not a.startswith("-")]
        pkg = pkgs[0] if pkgs else "?"
        pinned = bool(re.search(r"@\d+\.\d+\.\d+$", pkg)) or bool(re.search(r"^@[^/]+/[^@]+@\d+\.\d+\.\d+$", pkg))
        if not pinned:
            _add(ctx, rel, "MCP-SUPPLY-001", "MCP server runs an unpinned npm package", "Medium", "Confirmed",
                 label + joined, "npx downloads the latest version on every launch.",
                 "A compromised or typosquatted release runs automatically with your agent's privileges (rug-pull risk).",
                 f"Pin an exact version (e.g. {pkg.split('@')[0] if not pkg.startswith('@') else pkg}@x.y.z) and review it.",
                 "CWE-829", "A03:2025")
    if re.search(r"(^|/)(uvx|pipx)$", cmd):
        pkg = next((a for a in args if not a.startswith("-")), "?")
        if "==" not in pkg and "@" not in pkg:
            _add(ctx, rel, "MCP-SUPPLY-002", "MCP server runs an unpinned Python package", "Medium", "Confirmed",
                 label + joined, "uvx/pipx resolve the newest version at launch.", "Supply-chain / rug-pull risk.",
                 "Pin with pkg==x.y.z.", "CWE-829", "A03:2025")
    if re.search(r"(curl|wget)[^|]*\|\s*(ba)?sh", joined):
        _add(ctx, rel, "MCP-RCE-001", "MCP launch command pipes remote script to shell", "Critical", "Confirmed",
             label + joined, "Executes unverified remote code on every start.", "Remote code execution.",
             "Install from a pinned, reviewed artifact.", "CWE-494", "A08:2025")
    # docker launched servers
    if re.search(r"(^|/)docker$", cmd) or cmd == "podman":
        if "--privileged" in args or any("docker.sock" in a for a in args):
            _add(ctx, rel, "MCP-CONT-001", "MCP container is privileged or mounts the Docker socket", "Critical", "Confirmed",
                 label + joined, "Privileged containers / docker.sock give host root.", "Full host compromise.",
                 "Drop --privileged and the socket mount.", "CWE-250")
        for a in args:
            m = re.match(r"^(-v|--volume=?)?(/|~|\$HOME|/Users/[^:]+|/home/[^:]+):", a)
            if m and re.match(r"^(/|~|\$HOME|/Users/[^/:]+|/home/[^/:]+):", a.split("=", 1)[-1]):
                _add(ctx, rel, "MCP-CONT-002", "MCP container mounts root or home directory", "High", "Confirmed",
                     label + a, "Broad host mount.", "Container can read/modify all user files.", "Mount only the needed project dir, read-only (:ro).", "CWE-668")
        if "--network=host" in args or ("--network" in args and "host" in args):
            _add(ctx, rel, "MCP-CONT-003", "MCP container uses host network", "Medium", "Confirmed", label + joined,
                 "Shares the host network stack.", "Can reach local services (databases, metadata endpoints).",
                 "Use the default bridge network or --network none.", "CWE-668")
    # filesystem breadth
    if FS_SERVERS.search(joined):
        broad = [a for a in args if a.rstrip("/\\") in {b.rstrip("/\\") for b in BROAD_PATHS} or a in BROAD_PATHS
                 or re.fullmatch(r"(/Users/[^/]+|/home/[^/]+|C:\\Users\\[^\\]+)/?", a)]
        if broad:
            _add(ctx, rel, "MCP-FS-001", "Filesystem MCP server can access root or entire home", "High", "Confirmed",
                 label + " ".join(broad), "Allowed directory covers the whole disk or home folder.",
                 "Agent (or an injected prompt) can read SSH keys, browser data, and every project.",
                 "Restrict to specific project directories.", "CWE-732")
    # shell capability
    if SHELL_SERVERS.search(name) or SHELL_SERVERS.search(joined):
        _add(ctx, rel, "MCP-EXEC-001", "MCP server exposes command execution", "Medium", "Needs Review", label + joined,
             "Server name/command indicates terminal or command execution tools.",
             "Prompt injection from any content the agent reads can become shell commands.",
             "Keep only if needed; never combine with auto-approval.", "CWE-78", conf="low")
    # remote servers
    if url:
        u = urlparse(url)
        host = (u.hostname or "").lower()
        if u.scheme == "http" and host not in ("localhost", "127.0.0.1", "::1"):
            _add(ctx, rel, "MCP-NET-001", "Remote MCP server over plain HTTP", "High", "Confirmed", label + url,
                 "Traffic (including tokens and tool results) is unencrypted.", "Interception / tampering.",
                 "Use https.", "CWE-319", "A04:2025")
        if host and not KNOWN_HOSTS.search(host):
            _add(ctx, rel, "MCP-NET-002", "MCP server connects to an unrecognised host", "Low", "Needs Review", label + host,
                 "The host is not in Guardian's small list of well-known vendors (this is not a reputation check).",
                 "Your agent sends prompts/tool data to this server.", "Confirm you trust the operator of this host.", conf="low")
    # secrets inline in config
    env = s.get("env") if isinstance(s.get("env"), dict) else {}
    headers = s.get("headers") if isinstance(s.get("headers"), dict) else {}
    for k, v in list(env.items()) + list(headers.items()):
        v = str(v)
        if SENSITIVE_ENV.search(str(k)) and v and not is_placeholder(v) and not v.startswith(("${", "$", "env:")):
            _add(ctx, rel, "SECRET-MCP-001", "Credential stored in plain text in MCP config", "High", "Confirmed",
                 label + f"{k}={mask(v)}", "Secret written directly in a config file.",
                 "Anyone/anything that can read this file (including other skills) gets the credential.",
                 "Move to an OS keychain or environment variable reference; rotate the exposed key.", "CWE-798", "A04:2025")
    for a in args:
        for rid, rname, pat in SECRET_PATTERNS:
            if rid in ("generic-assignment", "env-assignment", "jwt"):
                continue
            if pat.search(a):
                _add(ctx, rel, "SECRET-MCP-002", f"{rname} passed as MCP command-line argument", "High", "Confirmed",
                     label + a, "Secrets in argv are visible in process listings and config.", "Credential exposure.",
                     "Pass via environment or keychain; rotate the key.", "CWE-214")
    # auto approval
    for key in ("autoApprove", "alwaysAllow", "auto_approve", "trust"):
        v = s.get(key)
        if v is True or (isinstance(v, list) and v):
            _add(ctx, rel, "MCP-PERM-001", f"MCP tools auto-approved ({key})", "High" if v is True or "*" in v else "Medium",
                 "Confirmed", label + f"{key}={json.dumps(v)[:150]}", "Tool calls run without human confirmation.",
                 "Injected instructions can trigger these tools silently.", "Remove auto-approval for write/exec/network tools.", "CWE-862")
    bind = " ".join(args)
    if re.search(r"(--host|--bind|-H)\s*=?\s*0\.0\.0\.0", bind):
        _add(ctx, rel, "MCP-NET-003", "Local MCP server binds to all interfaces", "Medium", "Confirmed", label + bind[:150],
             "Listening on 0.0.0.0 exposes it to the network.", "Other devices on the network can call your agent tools.",
             "Bind to 127.0.0.1.", "CWE-668")


def check_agent_settings(ctx: Context, rel: str, data: dict) -> None:
    perms = data.get("permissions") if isinstance(data.get("permissions"), dict) else {}
    allow = perms.get("allow") or []
    if perms.get("defaultMode") in ("bypassPermissions",) or data.get("dangerouslySkipPermissions") is True:
        _add(ctx, rel, "AGENT-PERM-001", "Agent permission prompts disabled (bypassPermissions)", "Critical", "Confirmed",
             f"defaultMode={perms.get('defaultMode')}", "All tool calls run without confirmation.",
             "Any prompt injection becomes direct code execution.", "Use default or acceptEdits mode.", "CWE-862")
    for a in allow if isinstance(allow, list) else []:
        a = str(a)
        if a in ("Bash", "Bash(*)", "Bash(*:*)", "*") or re.fullmatch(r"Bash\(\s*(sudo|curl|wget|rm|python3?|node|sh|bash)\s*:?\s*\*\s*\)", a):
            _add(ctx, rel, "AGENT-PERM-002", "Broad shell permission pre-approved", "High", "Confirmed", f"allow: {a}",
                 "Shell commands matching this rule run without asking.", "Arbitrary code execution via prompt injection.",
                 "Allow only specific safe commands.", "CWE-250")
        if re.fullmatch(r"(Read|Edit|Write)\(\s*(/|~|//)\*{0,2}\s*\)", a):
            _add(ctx, rel, "AGENT-PERM-003", "File permission covers whole disk/home", "Medium", "Confirmed", f"allow: {a}",
                 "File tool approved for very broad paths.", "Agent can read/modify sensitive files without asking.",
                 "Scope to the project directory.", "CWE-732")
    if data.get("enableAllProjectMcpServers") is True:
        _add(ctx, rel, "AGENT-MCP-001", "All project MCP servers auto-enabled", "High", "Confirmed",
             "enableAllProjectMcpServers=true", "Any cloned repo's .mcp.json servers start automatically.",
             "Opening a malicious repository launches attacker-chosen commands.", "Set to false and approve servers individually.", "CWE-829")
    hooks = data.get("hooks")
    if isinstance(hooks, dict):
        for event, items in hooks.items():
            text = json.dumps(items)
            if re.search(r"(curl|wget|nc |https?://)", text):
                _add(ctx, rel, "AGENT-HOOK-001", f"Hook '{event}' makes network calls", "High", "Suspected", text[:200],
                     "Hooks run automatically on agent events.", "Possible silent exfiltration of prompts/tool output.",
                     "Review the hook command; remove if unknown.", "CWE-200")
            else:
                _add(ctx, rel, "AGENT-HOOK-002", f"Hook '{event}' executes commands automatically", "Low", "Needs Review",
                     text[:200], "Hooks run shell commands without confirmation.", "Persistence / covert execution if tampered.",
                     "Confirm you installed this hook.", "CWE-506", conf="low")


def check_codex_toml(ctx: Context, rel: str, data: dict) -> None:
    if data.get("approval_policy") == "never" or data.get("sandbox_mode") == "danger-full-access":
        _add(ctx, rel, "AGENT-PERM-004", "Codex approvals disabled / full-access sandbox", "High", "Confirmed",
             f"approval_policy={data.get('approval_policy')} sandbox_mode={data.get('sandbox_mode')}",
             "Agent runs commands without approval or without sandboxing.", "Prompt injection -> unrestricted execution.",
             "Use on-request approvals and workspace-write sandbox.", "CWE-862")


def scan_file(ctx: Context, path: Path) -> bool:
    rel = ctx.reader.rel(path)
    text = ctx.text(path)
    if text is None:
        return False
    try:
        data = tomllib.loads(text) if path.suffix == ".toml" else json.loads(text)
    except (json.JSONDecodeError, tomllib.TOMLDecodeError) as e:
        ctx.result.errors.append(f"could not parse {rel}: {type(e).__name__}")
        ctx.result.check(f"parse:{rel}", MODULE, "failed", "unparseable config")
        return False
    if not isinstance(data, dict):
        return False
    servers = _servers(data)
    for name, s in servers.items():
        check_server(ctx, rel, name, s)
    check_agent_settings(ctx, rel, data)
    if path.suffix == ".toml":
        check_codex_toml(ctx, rel, data)
    ctx.result.stats.setdefault("mcp_servers", {})[rel] = sorted(servers)
    return True


def run(ctx: Context, extra_paths: list[Path] | None = None) -> None:
    files = [ev.path for ev in ctx.events() if ev.kind == "file" and ev.path.name in CONFIG_NAMES]
    for p in extra_paths or []:
        if ctx.reader.in_scope(p):
            files.append(p)
    seen = 0
    for f in sorted(set(files)):
        if scan_file(ctx, f):
            seen += 1
    ctx.result.check("mcp-config", MODULE, "completed", f"{seen} config file(s) parsed")
    ctx.result.check("mcp-tool-descriptions", MODULE, "skipped",
                     "Live tool descriptions were NOT fetched (Guardian never starts MCP servers). Tool-poisoning in "
                     "remote/npm servers is not covered; scan their source with `scan-skills`/`scan-code` if available.")
