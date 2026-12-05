# Security Guardian

> 中文版：[README.md](README.md)

A read-only, low-privilege security engineering Skill for AI agents and vibe-coding developers. It audits installed Skills, MCP servers and agent settings, application source code (including business-logic flaws typical of AI-generated apps), secrets, dependencies, deployment configuration and authorised websites, then produces evidence-based reports and a release security gate.

- **Python 3.11+, standard library only.** Nothing to `pip install`.
- **Offline by default.** Static modes block all network access in-process; only `scan-website` talks to the network, and only to hosts you authorise.
- **Never executes what it scans**, never starts MCP servers, never modifies your project.
- **Fails closed.** Missing tools, stale vulnerability data or failed checks make the gate `INCOMPLETE`, never `PASS`.

## Install

Security Guardian follows the open [Agent Skills specification](https://agentskills.io/specification) and its engine is a plain Python CLI, so it is not tied to any one agent. Copy the folder into your tool's skills directory (its name must stay `security-guardian`):

| Agent | Personal install | Project install |
|---|---|---|
| Codex | `~/.agents/skills/security-guardian/` | `.agents/skills/security-guardian/` |
| Claude Code | `~/.claude/skills/security-guardian/` | `.claude/skills/security-guardian/` |
| Cursor / other Agent-Skills tools | the tool's skills directory | — |

```bash
git clone https://github.com/baolingxiao/security-guardian ~/.agents/skills/security-guardian   # Codex
# or: ~/.claude/skills/security-guardian for Claude Code
python3 ~/.agents/skills/security-guardian/scripts/sg.py self-audit   # verify the install
```

In Codex you can also invoke it explicitly with `$security-guardian` or `/skills`. Then ask your agent in natural language, e.g. "检查我安装的所有 Skills 是否安全" or "Is this project ready to launch?".

**Uninstall:** delete the skill directory, and optionally Guardian's state dir: `rm -rf ~/.local/state/security-guardian` (or `$SECURITY_GUARDIAN_STATE`). Guardian installs nothing else.

## CLI

```bash
SG=~/.agents/skills/security-guardian/scripts/sg.py   # your install path
python3 $SG scan-skills --discover                 # all installed skills (Claude/Codex/Cursor/Gemini/...)
python3 $SG scan-skills ./some-skill               # one skill
python3 $SG scan-mcp --discover                    # MCP servers + agent permission settings
python3 $SG scan-code .                            # SAST + business logic
python3 $SG scan-code . --changed-since HEAD~1     # audit the last commit only
python3 $SG scan-secrets .                         # working tree + git history
python3 $SG scan-dependencies . --sbom sbom.json   # supply chain + CycloneDX SBOM
python3 $SG scan-deployment .
python3 $SG scan-website http://localhost:3000 [--level safe-probe]
python3 $SG scan-website https://staging.example.com --authorize staging.example.com
python3 $SG full-audit .
python3 $SG pre-release . --format md,json,html,sarif --out ./security-reports
python3 $SG fix .                                  # remediation plan (read-only)
python3 $SG verify . --of full-audit               # re-scan and compare: Verified / Fixed / still present / new
python3 $SG self-audit
```

Exit codes: `0` PASS or WARNING · `2` BLOCKED · `3` INCOMPLETE · `4` usage/scope/policy error.

Report formats: Markdown (bilingual, plain-language), JSON, HTML (escaped, CSP-locked), SARIF 2.1.0 (GitHub code scanning).

## Optional engines (recommended)

Guardian never installs these. If present on `PATH` they run inside the sandbox:

| Tool | Adds | Notes |
|---|---|---|
| `osv-scanner` | Known-CVE matching | Run once, with network, `osv-scanner --offline --download-offline-databases .`; Guardian then runs `--offline`. DB older than 7 days ⇒ check fails. **Without it the pre-release gate is INCOMPLETE.** |
| `gitleaks` | Extra secret rules | MIT. |
| `semgrep` / `opengrep` | Cross-file taint for JS/TS | Put your own rules in `rules/semgrep/`. Semgrep registry rules are not bundled (licence). |
| `bandit` | Extra Python checks | |
| `trivy` | Container/IaC | 0.69.4–0.69.6 are refused (March 2026 compromise). |

## CI/CD

`examples/github-actions-security-guardian.yml` runs `pre-release` and uploads SARIF. Pin every action to a commit SHA. The job fails on `BLOCKED` (exit 2) and `INCOMPLETE` (exit 3). For local CI / git hooks:

```bash
python3 path/to/sg.py pre-release . --no-git-history --format sarif --out .sg && echo ok
```

## Policy

`config/policy.json` (JSON so the core needs no YAML parser). Pass overrides with `--policy my.json`; unknown keys or unsafe values (e.g. `read_only: false`, request budgets above hard caps) are rejected. Website targets other than localhost must be listed in `website.authorized_targets` or passed with `--authorize`.

## Layout

```
SKILL.md                  agent instructions (entry point)
scripts/sg.py             CLI entry (isolated sys.path)
guardian/core/            policy, scope, sandbox, netguard, findings, redaction, integrity, dispatcher
guardian/scanners/        skills, mcp, source_code, business_logic, secrets, dependencies, website, deployment
guardian/adapters/        optional: semgrep, bandit, gitleaks, osv, trivy, zap
guardian/reporters/       md / json / html / sarif
guardian/verification/    gate, verify, self-audit
rules/                    JSON detection rules (reviewable, linear regexes)
config/policy.json
tests/                    pytest suite (fixtures generated at runtime)
```

The brief's suggested layout put `core/`, `scanners/` etc. at the top level. They are nested under one `guardian/` package so that generic names like `core` cannot be shadowed by (or shadow) modules in a scanned project, and so the CLI can strip the working directory from `sys.path`.

## Known limitations & residual risk
See `TEST_REPORT.md` (end) and `THREAT_MODEL.md`. In short: heuristics produce false positives/negatives; JS/TS analysis is per-line; business-logic results need runtime confirmation with two test accounts; MCP tool descriptions are not fetched; cloud dashboards are not inspected; without osv-scanner there is no CVE matching; on non-Linux systems third-party adapters are refused unless you relax the policy.
