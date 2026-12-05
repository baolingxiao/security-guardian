# TEST_REPORT.md — actual results

All results below come from real runs on 2026-12-04 in the development container. Nothing was marked passed without running.

**Environment:** Linux 6.18 (container, running as root), Python 3.13.18, git 2.43.0, pytest 9.1.1, `unshare -rn` available. **No optional engines installed** (osv-scanner, gitleaks, semgrep/opengrep, bandit, trivy, ZAP were not present and could not be installed: package installs were disabled). Adapter code paths for those tools therefore have **not** been executed against the real tools — only their "not installed" handling is tested.

## 1. Automated test suite

Command: `SECURITY_GUARDIAN_STATE=/tmp/x python3 -B -m pytest -v -p no:cacheprovider tests`

**Result: 61 passed, 0 failed, 0 skipped (21.7 s).**

| Test | Result |
|---|---|
| `test_appsec.py::test_python_taint_vs_safe_query` | PASSED |
| `test_appsec.py::test_js_and_business_logic` | PASSED |
| `test_appsec.py::test_rls_enabled_table_not_flagged` | PASSED |
| `test_appsec.py::test_clean_app_low_noise` | PASSED |
| `test_appsec.py::test_secrets_detected_and_redacted` | PASSED |
| `test_appsec.py::test_git_history_secret` | PASSED |
| `test_appsec.py::test_dependencies_and_cve_fail_closed` | PASSED |
| `test_appsec.py::test_deployment` | PASSED |
| `test_appsec.py::test_changed_since_limits_scope` | PASSED |
| `test_review_regressions.py::test_binary_disguised_skill_still_analysed` | PASSED |
| `test_review_regressions.py::test_coverage_gaps_fail_closed` | PASSED |
| `test_review_regressions.py::test_secret_in_title_and_location_redacted` | PASSED |
| `test_review_regressions.py::test_stdout_and_markdown_injection` | PASSED |
| `test_review_regressions.py::test_rules_have_no_catastrophic_backtracking` | PASSED |
| `test_review_regressions.py::test_credential_dir_as_root_refused` | PASSED |
| `test_review_regressions.py::test_gate_failed_check_in_required_module` | PASSED |
| `test_review_regressions.py::test_policy_lower_bounds` | PASSED |
| `test_review_regressions.py::test_verify_does_not_verify_unscanned_files` | PASSED |
| `test_review_regressions.py::test_extensionless_shebang_with_nul_analysed` | PASSED |
| `test_review_regressions.py::test_quote_breakout_neutralised` | PASSED |
| `test_review_regressions.py::test_skipped_cache_dirs_recorded` | PASSED |
| `test_review_regressions.py::test_reverse_dns_blocked` | PASSED |
| `test_security_boundaries.py::test_reader_refuses_outside_scope` | PASSED |
| `test_security_boundaries.py::test_symlink_escape_not_followed` | PASSED |
| `test_security_boundaries.py::test_root_scope_refused` | PASSED |
| `test_security_boundaries.py::test_sensitive_dirs_denied` | PASSED |
| `test_security_boundaries.py::test_static_scan_blocks_network` | PASSED |
| `test_security_boundaries.py::test_netguard_allows_only_scope` | PASSED |
| `test_security_boundaries.py::test_sandbox_env_not_inherited` | PASSED |
| `test_security_boundaries.py::test_sandbox_refuses_credential_env` | PASSED |
| `test_security_boundaries.py::test_sandbox_no_shell_injection` | PASSED |
| `test_security_boundaries.py::test_sandbox_timeout` | PASSED |
| `test_security_boundaries.py::test_sandbox_network_isolated` | PASSED |
| `test_security_boundaries.py::test_sandbox_fail_closed_without_isolation` | PASSED |
| `test_security_boundaries.py::test_git_subcommand_allowlist` | PASSED |
| `test_security_boundaries.py::test_redaction` | PASSED |
| `test_security_boundaries.py::test_report_injection_escaped` | PASSED |
| `test_security_boundaries.py::test_policy_fail_closed` | PASSED |
| `test_security_boundaries.py::test_gate_states` | PASSED |
| `test_security_boundaries.py::test_scanner_never_writes_into_target` | PASSED |
| `test_security_boundaries.py::test_planted_module_in_target_not_imported` | PASSED |
| `test_security_boundaries.py::test_suppression_inside_target_ignored` | PASSED |
| `test_security_boundaries.py::test_malicious_git_filter_not_executed` | PASSED |
| `test_security_boundaries.py::test_gitdir_file_pointing_outside_refused` | PASSED |
| `test_security_boundaries.py::test_malicious_gpg_program_not_executed` | PASSED |
| `test_security_boundaries.py::test_planted_git_binary_in_target_not_used` | PASSED |
| `test_skills_mcp.py::test_malicious_skill_detected` | PASSED |
| `test_skills_mcp.py::test_hidden_tag_characters_decoded` | PASSED |
| `test_skills_mcp.py::test_benign_skill_no_false_positive` | PASSED |
| `test_skills_mcp.py::test_integrity_baseline_detects_change` | PASSED |
| `test_skills_mcp.py::test_mcp_and_agent_settings` | PASSED |
| `test_skills_mcp.py::test_mcp_docker_privileged` | PASSED |
| `test_skills_mcp.py::test_mcp_discover_never_widens_scope_to_home` | PASSED |
| `test_website_verify.py::test_website_passive_and_probe` | PASSED |
| `test_website_verify.py::test_website_passive_does_not_probe` | PASSED |
| `test_website_verify.py::test_unauthorized_target_refused` | PASSED |
| `test_website_verify.py::test_request_budget_enforced` | PASSED |
| `test_website_verify.py::test_verify_detects_fix_and_regression` | PASSED |
| `test_website_verify.py::test_pre_release_exit_codes` | PASSED |
| `test_website_verify.py::test_self_audit_runs` | PASSED |
| `test_website_verify.py::test_budget_exhaustion_is_incomplete` | PASSED |

Coverage by category: unit (redaction, policy, gate, scope reader), integration (CLI end-to-end, all report formats, verify), security / sandbox / permission-boundary (scope escape, symlinks, credential dirs, network blocking, env isolation, shell injection, timeout, network namespace, fail-closed isolation, git filter / gpg.program / planted-binary code execution, planted Python modules, suppression tampering, report injection, quote breakout), false-positive (benign skill, clean app), regression (every independent-review finding has a test in `tests/test_review_regressions.py` or the boundary tests).

## 1c. Attack-checklist coverage work (branch `feature/attack-checklist-coverage`, 2026-12-04)

- **Test suite:** 238 passed, 0 failed (`python3 -B -m pytest -p no:cacheprovider tests`, ~55 s). Every rule in `rules/app_rules.json` (66) has one "should report" and one "should not report" sample in `tests/attack_cases.py`, enforced by `tests/test_attack_rules.py`; statement-level rules (BL-RLS-003, BL-STORAGE-001/002, BL-RPC-001, BL-FIREBASE-004, PY-SSTI-001 extension, DEP-SLOP-001, DEPLOY-BACKUP-001) are in the same harness or in `test_supply_chain_slop.py`; website safe-probes in `test_website_probes.py` (positive server + an SPA catch-all server that must stay silent); manual checklist and sign-off in `test_manual_checklist.py`; coverage table in `test_attack_coverage.py`.
- **New rule ids:** 78 (66 contextual rules + 12 statement-level / website / dependency checks); PY-SSTI-001 and WEB-DEBUG-001 extended. None is ever `Confirmed` by a heuristic; website probes are `Confirmed` only when a content signature matches.
- **False-positive run on library code** (not apps, so only a rough signal): 608 Python files (pip, oauthlib, PyJWT, httplib2, launchpadlib, lazr) and 7,914 JS files (Mermaid, D3, KaTeX, DOMPurify, Puppeteer, …). After tuning, the new rules produce 2 hits, both inside oauthlib's own OAuth implementation (AUTH-OAUTH-001/003 on its docstring / default arguments). Tuning done during the run: skip comments, generated bundles (dist/, build/, out/, *.min.js, hashed chunks) and lines > 1500 chars; tightened BL-UPLOAD-003, PY-UPLOAD-002, AUTH-ENUM-001, BL-REFERRAL-001, PY-SSRF-002 and DEP-SLOP-001 (type-only imports, @types).
- **Vulnerable demo app** (`examples/demo-pre-release-report.*`): BLOCKED / 🔴, 81 open findings. New rules that fire there are true positives (DEP-SLOP-001: `express` is used but only `expresss` is declared; BL-PAY-008: webhook handles only checkout.session.completed). The report now shows 12 pending manual items and the coverage table.
- **Self-audit:** PASS, 0 findings (99-file manifest verified, AST invariants completed).

## 1b. Plain-language verdict: four sample cases (actual runs)

| Sample | Mode | Verdict | Exit |
|---|---|---|---|
| Website with a committed private key + public-write Firebase rules | `pre-release` | 🔴 危险｜暂停发布网站 (+ separate ⚪ 检查未完成 note: no CVE DB) | 2 |
| Website with an unverified payment-amount lead (Critical keyword hit) + container running as root | `pre-release` | 🟡 注意｜发布前先核实 1 个严重线索 (strict raw gate: BLOCKED) | 3 (CVE DB missing) / 0 with `scan-code` |
| Clean Flask app | `scan-code` | 🟢 通过｜可以发布 | 0 |
| Same clean app, but the CVE check cannot run | `pre-release` | ⚪ 检查未完成｜暂不能下结论 (+ how to complete) | 3 |
| Three Skills: one exfiltrates SSH key, one has `curl … | bash` in docs, one benign | `scan-skills` | 🔴 停用 Skill：pdf-tools; setup-helper: 核实后再用; 1 可以继续使用 | 2 |

All cases are covered by `tests/test_verdict.py`. The self-audit also surfaced a real false positive during this work (Chinese text treated as a hard-coded secret value); fixed with a regression test.

## 2. Real-world false-positive measurements

| Target | Before tuning | After tuning |
|---|---|---|
| Installed skills in this environment (Anthropic built-in skills + third-party design skills, `scan-skills --discover`) | 589 findings (174 High, 1 Critical) — unusable | **15 findings, all Low; gate PASS** (`examples/real-installed-skills-report.md`) |
| `flask` package source (`full-audit`) | 4 (1 High false "secret") | **2 Low/Needs-Review** (config `exec(compile(...))` — reasonable to review); gate PASS |
| `requests` package source | 0 | 0 |
| `werkzeug` package source | 8 (5 Medium innerHTML on literals) | 4 (2 Medium Suspected `innerHTML` with dynamic data in the debugger UI, 2 Low); gate WARNING |

Runtime: 0.5–1.0 s for 20–60 Python files.

## 3. Vulnerable demo application (`examples/demo-pre-release-report.*`)

A synthetic app (Flask + Express + Supabase + Firebase + Docker + GitHub Actions + MCP config) generated by `tests/conftest.py::vuln_app`. `pre-release` → **BLOCKED (exit 2), 78 open findings (21 Critical)**, plus INCOMPLETE reason "CVE database not available". Every planted vulnerability class in the fixture is detected (asserted in `test_appsec.py`). The parameterised query in the same file is correctly **not** flagged.

## 4. Self-audit (`self-audit` on the packaged skill)

**PASS, 0 findings.** Checks: AST invariants on all Guardian modules (no network imports outside website/netguard, no subprocess outside sandbox, no eval/exec/shell=True/pickle, writes only in allowed modules) — completed; manifest integrity (60 files) — completed; network-namespace isolation available — yes; coverage — complete. Because Guardian's own rules, tests and example reports contain attack strings, content rules for a manifest-verified install apply only to SKILL.md; if any file differs from `MANIFEST.sha256`, everything is scanned (and self-matches appear).

## 5. Independent review findings

A separate reviewer (who had not written the code) audited it adversarially, reproduced issues with PoCs, then re-verified the fixes.

| # | Sev | Issue | Status |
|---|---|---|---|
| 1 | Critical | Malicious repo code execution via `log.showSignature` + `gpg.program` during `git log -p`; `.git` gitdir file / `core.worktree` read outside scope | **Fixed** — git runs on a sanitised copy of `.git` (no config, hooks, info/attributes, alternates; empty config; `--no-show-signature`; gpg programs `/bin/false`); worktree never touched by git. PoC re-run: payload not executed. Tests added. |
| 2 | High | PATH hijack (planted `./git` executed, gate PASS) | **Fixed** — fixed system PATH; binaries inside scan roots refused. |
| 3 | High | Silent skips (files >2 MB, depth, `.next`, line tail >4000 chars, history truncation) gave PASS | **Fixed** — `coverage` required check; long lines chunked; `.next/.nuxt` scanned; truncation fails the check. |
| 4 | High | NUL byte / fake `MZ` header hid skill content | **Fixed** — text-type and shebang/mostly-printable files force-decoded; `SKILL-HIDDEN-005` (High). Follow-up bypass (extensionless shebang, `.psm1`) also fixed. |
| 5 | High | Website request budget exhausted → PASS | **Fixed** — exhaustion and partial probes are required failures. |
| 6 | High | Secrets unmasked in titles, URLs, warnings, stdout | **Fixed** — all string fields redacted; URL query strings dropped. |
| 7 | Medium | Newline / Markdown / stdout injection, «» quote breakout | **Fixed** |
| 8 | Medium | ReDoS (cubic `rm -rf` rule, quadratic workflow regex) | **Fixed** — rules rewritten (possessive/bounded); timing test added. |
| 9 | Medium | `verify` marked unscanned files Verified | **Fixed** — such findings become `Not Tested`. |
| 10 | Medium | Gate ignored failed checks in required modules; scan-* had no requirements | **Fixed** |
| 11 | Low | `~/.ssh` as root readable; suppression/SBOM path checks | **Fixed** |
| 12 | Low | netguard missed UDP/reverse DNS; no rate-limit lower bound; TLS outside budget; HTML lacked warnings | **Fixed** (RLIMIT_NPROC not set: docstring corrected instead) |

## 6. What was NOT verified (honest gaps)

- Real runs of osv-scanner, gitleaks, semgrep/opengrep, bandit, trivy and ZAP (not installed). Their JSON parsing is written to documented formats but untested against real output.
- macOS / Windows behaviour (no `unshare`: adapters are refused by design; not exercised there).
- Website scanning against real HTTPS sites (only a local HTTP test server; TLS checks not exercised end-to-end).
- Loading the skill interactively in specific agent products, and driving it with specific models (DeepSeek, Doubao, Grok, Gemini, GPT, Claude, ...). SKILL.md follows the Agent Skills spec and is plain Markdown with no vendor-specific tool names; the CLI is model-independent. A real end-to-end run was done only in this Claude session.
- Running as a non-root user (container runs as root; Guardian warns about this).

## 7. Known limitations and residual risk

1. Static heuristics: business-logic results (IDOR, admin checks, payments) are Suspected/Needs Review and must be confirmed with two test accounts in a staging environment. A comment containing "auth"/"userId" within the ±45-line window can suppress an IDOR finding.
2. JS/TS checks are single-line patterns with no data flow; Python taint is intra-procedural only.
3. Rule-based prompt-injection detection is evadable by paraphrase; correlation rules raise confidence but cannot guarantee detection. A clean skill scan does not mean a skill is safe.
4. MCP tool descriptions are never fetched (servers never started) — tool poisoning in remote/npm servers is not covered.
5. Without osv-scanner + a fresh offline DB, no known-CVE matching (gate INCOMPLETE).
6. Cloud runtime settings (Supabase dashboard, Vercel, AWS IAM, Cloudflare) are not inspected.
7. Directory-component TOCTOU between path resolution and open (needs a concurrent local attacker).
8. Without a container, a trojaned optional tool can still read files the user can read (network is isolated, filesystem is not).
9. Quoted untrusted evidence can still influence an LLM; it is fenced and labelled, not neutralised.
10. Git history: only added lines in the newest 500 commits.
