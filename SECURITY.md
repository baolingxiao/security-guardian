# SECURITY.md — Security Guardian's own security properties

## Guarantees enforced in code (not only in SKILL.md text)

| Requirement (brief §7) | Status | Where enforced |
|---|---|---|
| 1 Read-only by default | Enforced | No scanner writes; AST self-audit fails on write calls outside reporter/state modules; test `test_scanner_never_writes_into_target` |
| 2 Static audit denies network | Enforced | `core/netguard.py` + AST check that only `website.py` imports network modules |
| 3 Network audit only to authorised targets | Enforced | `website.authorize()` + `netguard.allow_only()` with pinned IPs |
| 4 Never execute scanned instructions | Enforced | No exec/import of targets; canary test |
| 5/6 No auto-run of skills / MCP servers | Enforced | No code path starts them |
| 7 No remote script download/exec | Enforced | No downloads anywhere in the codebase |
| 8 No admin privileges | Enforced | Never requests; warns when run as root |
| 9 No reads outside scope | Enforced | `ScopedReader` |
| 10 Symlinks escaping scope not followed | Enforced | `ScopedReader.walk` / `O_NOFOLLOW` |
| 11/12 No upload; no full credentials to AI | Enforced | No network; masking in `Finding` |
| 13/14 No file modification; no deleting/disabling skills | Enforced | Fix mode only prints a plan; the agent edits only with user approval |
| 15 No unreviewed dependency installs | Enforced | Stdlib only; adapters never install |
| 16/17 No home mount / docker socket | Enforced | Guardian launches no containers |
| 18 No unnecessary env to subprocesses | Enforced | `sandbox.run` minimal env; credential-like vars refused |
| 19 CPU/memory/file/depth/time limits | Enforced | rlimits, `Limits`, `SIGALRM` |
| 20 Third-party scanner version/integrity | Partial | Version + binary SHA-256 recorded; known-bad Trivy versions blocked; no vendor signature verification (would need network) |
| 21/22 Untrusted input / prompt-injection resistance | Partial | Evidence fenced & labelled; LLM influence cannot be fully prevented |
| 23 Redacted reports | Enforced for known secret formats |
| 24 Independent review | Done — see "Independent review" below |

If network-namespace isolation (`unshare -rn`) is unavailable (macOS, Windows, hardened kernels), third-party adapters are **refused** by default (fail closed). `self-audit` reports this as `SELF-ENV-001`.

## Data written by Guardian
Only to its state dir (`$SECURITY_GUARDIAN_STATE` or `~/.local/state/security-guardian`, mode 0700): integrity baselines, previous scan results (for `verify`), reports. Reports contain masked evidence and file paths — treat them as confidential.

## Reporting a vulnerability in Guardian
Run `self-audit` first. Report privately to the maintainer of your copy; do not open public issues containing exploit details.

## Independent review
See `TEST_REPORT.md` → "Independent review findings" for the issues found by a separate reviewer and their resolution status.
