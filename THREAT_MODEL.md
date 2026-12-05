# THREAT_MODEL.md

## Assets
1. The user's machine (files, credentials in `~/.ssh`, `~/.aws`, browser data, env vars).
2. The user's projects and their secrets.
3. The integrity of Guardian's verdicts (a forged PASS is a security failure).
4. The AI agent that runs Guardian (its tools: shell, file edit, network).

## Actors
| Actor | Capability |
|---|---|
| Malicious skill / plugin author | Controls every byte of a scanned skill (text, scripts, filenames, symlinks, binaries). |
| Malicious repository | Controls project files, `.git` contents, configs, files named like Python modules. |
| Malicious website | Controls HTTP responses, redirects, headers, DNS (rebinding). |
| Compromised third-party scanner | A tool Guardian invokes is trojaned (the March 2026 Trivy incident). |
| Prompt injector | Text inside any scanned content aimed at the auditing agent. |

## Trust boundaries & controls

| # | Threat | Control (enforced in code) | Residual risk |
|---|---|---|---|
| T1 | Scanned skill code executes during audit | Static analysis only (regex, `ast.parse`, `json`, `tomllib`); no import/exec of target files; `scripts/sg.py` removes CWD from `sys.path` and disables bytecode writing. Test: canary file never created; planted `json.py`/`re.py` never imported. | Python's `ast.parse` on hostile input could hit interpreter bugs (low). |
| T2 | Prompt injection controls the agent | SKILL.md rule #1; stdout marks evidence as `untrusted-evidence: «…»`; evidence truncated to 300 chars, control characters neutralised; analysis layer (Python) has no ability to edit files or reach the network in static modes. | An LLM can still be influenced by quoted text. Mitigated, not eliminated. |
| T3 | Reading outside the authorised scope | `ScopedReader`: realpath containment, `O_NOFOLLOW`, symlinks never followed while walking, `/` refused, `.ssh/.aws/.gnupg/.kube/.docker` denied even inside scope, size/count/depth/byte budgets. `scan-mcp --discover` passes config *files* (not the home dir) as roots. | TOCTOU on parent directories between `resolve()` and `open()` (requires a concurrent local attacker). |
| T4 | Data exfiltration by Guardian or a library | `netguard.deny_network()` in all static modes (socket connect/getaddrinfo raise); only `website.py`/`netguard.py` may import network modules (AST-checked by `self-audit`). | A C extension could open sockets without Python's `socket` module (none are used). |
| T5 | Trojaned third-party scanner | Optional only; argv without shell; env reduced to PATH/HOME(tmp)/LANG — no tokens; refuses to pass credential-like env vars; rlimits (CPU, memory, file size, fds, no core); timeout + process-group kill; `unshare -rn` network namespace, **refused** if unavailable unless policy allows; binary SHA-256 logged; Trivy 0.69.4–0.69.6 blocked. | Without a container, a trojaned binary can still read user-readable files. Use a container for maximum isolation. |
| T6 | Malicious repo abuses git | Only `log/diff/show/status/ls-files/rev-parse`; `-c core.fsmonitor=false core.hooksPath=/dev/null diff.external= core.pager=cat`, `--no-ext-diff --no-textconv`, `GIT_CONFIG_NOSYSTEM=1`, HOME = empty temp dir, network namespace. | See self-review notes in SECURITY.md for git edge cases. |
| T7 | Secret leakage via reports | Masking at `Finding` construction (first 4 chars + length + sha256 prefix); errors/warnings/check details also redacted; gitleaks run with `--redact=100`. | Novel secret formats not matched by any pattern stay unmasked in evidence lines. |
| T8 | Report injection (XSS / fake markdown) | HTML fully escaped + CSP meta `default-src 'none'`; Markdown evidence in code spans, `<>[]|` escaped. | — |
| T9 | Project hides its own findings | Suppression files inside the scanned target are ignored; baselines & previous scans live in Guardian's state dir. | A user can still suppress via an external file (intended). |
| T10 | Website scan harms third parties | Host allowlist (policy + explicit `--authorize`), DNS pinned to resolved IPs (rebinding blocked by netguard), request budget (≤500 hard cap), rate limit (≤10 rps), runtime cap, no redirects followed off-scope, no credentials/cookies sent, no attack payloads (active testing delegated to ZAP with explicit authorisation). | Even passive requests can trigger WAF alerts on the target. |
| T11 | Forged PASS | Gate precedence BLOCKED > INCOMPLETE > WARNING > PASS; any failed required check or scanner error ⇒ INCOMPLETE; CVE check without a fresh offline DB ⇒ failed. | Heuristic false negatives (see Known limitations). |
| T12 | Guardian itself tampered with | `MANIFEST.sha256` verified by `self-audit`; signature-data skip only when manifest verifies. | An attacker who can rewrite both code and manifest owns the install anyway. |
| T13 | Resource exhaustion | File/byte/depth limits, `SIGALRM` global timeout, regexes linear with line-length cap (4000 chars). | Pathological but legal Python files can make `ast.parse` slow. |
