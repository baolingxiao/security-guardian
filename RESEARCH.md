# RESEARCH.md — Phase 0 open-source research

Research date: 2026-12-04. Method: official repository pages, official documentation, and vendor/security advisories fetched during development. Where a fact could not be verified in this session it is marked **(not re-verified)**. No third-party project was installed or executed during development (the environment had none installed and package installs were disabled).

## 1. Summary of decisions

| Project | License | Integration in Guardian | Why |
|---|---|---|---|
| cisco-ai-defense/skill-scanner | Apache-2.0 | Design reference only | Multi-engine design (static YAML/YARA, AST dataflow, LLM judge, VirusTotal). Its own docs call detection "best-effort"; rules alone caught a small share of malicious skills in its held-out test. Confirms that pattern rules must be combined with behaviour correlation and that a clean scan ≠ safe. Optional cloud/LLM engines conflict with Privacy-First, so not embedded. |
| snyk/agent-scan | Apache-2.0 | Design reference only | Requires a Snyk token, **sends** agent config, tool descriptions and skill content to the Agent Scan API, and **starts stdio MCP servers** to fetch tool descriptions (with consent in interactive mode). Both violate Guardian's constraints (no upload, never start unknown MCP servers). Guardian keeps the config-level checks and records "tool descriptions not fetched" as a coverage gap. |
| semgrep/semgrep (CE) | Engine LGPL-2.1; registry rules under **Semgrep Rules License v1.0** (internal business use; not redistributable in a product) | Optional adapter (`semgrep` or `opengrep`), local rules only, `--metrics=off`, never `--config auto` | Mature taint engine for JS/TS that Guardian does not re-implement. Rules are not bundled because of the rules licence. Opengrep (LGPL-2.1 fork) is accepted as a drop-in. |
| PyCQA/bandit | Apache-2.0 **(not re-verified)** | Optional adapter | Mature Python AST checks; runs offline. |
| CodeQL | CLI under GitHub CodeQL Terms (proprietary-free): free for OSI-licensed codebases / research; automated analysis of private code needs GitHub Code Security licence | **Not integrated** | Licence does not allow general use on users' private vibe-coded projects without a paid licence. Note: the URL in the brief (`github.com/CodeQL`) could not be fetched (rate-limited) and is not the official repo; the official sources are `github/codeql` (queries) and `github/codeql-cli-binaries`. |
| gitleaks/gitleaks | MIT | Optional adapter (`gitleaks dir --redact=100`) | Fast, offline, permissive. Development has slowed (security-patch-only commits in 2026); successor **Betterleaks** (MIT, same original author, 2026) noted as alternative. |
| trufflesecurity/trufflehog | AGPL-3.0 | **Not integrated** | AGPL copyleft obligations, and its key differentiator (live credential verification) makes outbound calls to providers with the secret — conflicts with "never send credentials anywhere". |
| aquasecurity/trivy | Apache-2.0 | Optional adapter, `--offline-scan --skip-db-update`, **refuses known-compromised versions** | Trivy itself was the victim of a supply-chain attack: on 2026-03-19 a malicious v0.69.4 binary was published, 76/77 `trivy-action` tags and all `setup-trivy` tags were force-pushed to credential-stealing code; malicious Docker Hub images 0.69.5/0.69.6 followed on 2026-03-22 (GHSA-69fq-xp46-6x23 / CVE-2026-33634). Root cause was a `pull_request_target` workflow exploit and non-atomic credential rotation. Guardian therefore (a) blocks 0.69.4–0.69.6, (b) flags mutable `trivy-action` refs as High, (c) flags `pull_request_target` + PR-head checkout as Critical. This is the clearest evidence for "never blindly trust security tools". |
| google/osv-scanner | Apache-2.0 | Optional adapter, **`--offline` only**; DB age recorded; stale/missing DB ⇒ check FAILS ⇒ gate INCOMPLETE | Supports a true offline mode in which it "will not download or update the local database, nor send any project or dependency information anywhere". Database download is a separate, explicit, user-run step. |
| zaproxy/zaproxy | Apache-2.0 **(not re-verified)** | Not executed; Guardian prints a ZAP baseline command for authorised active testing | Active scanning sends attack payloads and needs a JVM/Docker with network; Guardian's own website module stays passive/safe-probe. |
| OWASP ASVS | CC BY-SA 4.0 | Standard mapping | Latest stable **5.0.0 (May 2025)**. |
| OWASP Top 10 | CC BY-SA | Standard mapping | **2025 edition** (announced Nov 2025): A01 Broken Access Control (now incl. SSRF), A02 Security Misconfiguration, A03 Software Supply Chain Failures, A04 Cryptographic Failures, … A09 Security Logging & Alerting Failures, A10 Mishandling of Exceptional Conditions. |
| OWASP Top 10 for LLM Applications | CC BY-SA | Standard mapping | **2025 version** (Nov 2024) used. OWASP's GenAI site lists a 2026 resource; it was not reviewed in this session, so it is not claimed. |
| OWASP API Security Top 10 | CC BY-SA | Standard mapping | 2023 edition **(not re-verified)**. |

## 2. Comparison (as applied to Guardian's constraints)

| Criterion | Built-in Guardian rules | Semgrep/Opengrep | Bandit | gitleaks | osv-scanner | Trivy | ZAP |
|---|---|---|---|---|---|---|---|
| Needs network | No | No (with local rules) | No | No | No in `--offline` (DB download is separate) | No with `--offline-scan --skip-db-update` and a local DB | Yes (target) |
| Needs admin | No | No | No | No | No | No (Docker scanning would) | No (Docker optional) |
| Uploads data | No | Only if logged in / metrics; disabled | No | No | No in offline mode | No offline | No |
| Accuracy | Heuristic; Python intra-procedural taint; JS single-line | Real taint/dataflow | AST patterns | Strong regex+entropy | Precise version matching | Precise | Dynamic |
| Resource use | Low (≈0.5–1 s for 20–60 files measured) | Medium-high | Low | Low | Low | Medium-high | High |

## 3. Implementation principles derived

1. **Correlation over keywords** (skill-scanner): a credential read *and* a network capability in one skill produce a Critical `SKILL-EXFIL-010`; isolated keywords stay Medium/Low.
2. **Never execute the thing being audited** (agent-scan contrast): config-only MCP analysis; coverage gap reported.
3. **Third-party tools are untrusted code** (Trivy incident): version blocklist, binary SHA-256 recorded in the report, sandbox with no inherited environment and a network namespace.
4. **Licence hygiene**: no Semgrep registry rules, no AGPL code, no CodeQL.
5. **Offline vulnerability data with freshness accounting** (osv-scanner): never claim "no CVEs" without a fresh DB.

## 4. Sources

- https://github.com/cisco-ai-defense/skill-scanner
- https://github.com/snyk/agent-scan
- https://semgrep.dev/docs/faq/overview · https://docs.semgrep.dev/licensing · https://docs.semgrep.dev/faq/comparisons/opengrep
- https://docs.github.com/en/code-security/concepts/code-scanning/codeql/codeql-cli · GitHub CodeQL Terms (scancode licensedb mirror)
- gitleaks / betterleaks / trufflehog licensing: dev.co, particula.tech, aikido.dev, Debian copyright file for trufflehog
- Trivy incident: https://github.com/aquasecurity/trivy/security/advisories/GHSA-69fq-xp46-6x23 · https://www.aquasec.com/blog/trivy-supply-chain-attack-what-you-need-to-know/ · https://snyk.io/articles/trivy-github-actions-supply-chain-compromise/
- https://google.github.io/osv-scanner/usage/offline-mode · https://github.com/google/osv-scanner
- https://github.com/OWASP/ASVS · https://owasp.org/Top10/2025/ · https://genai.owasp.org/resource/owasp-top-10-for-llm-applications-2025/
- Agent Skills specification: https://agentskills.io/specification
