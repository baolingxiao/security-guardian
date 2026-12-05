# Standards mapping and coverage

Versions verified during development (2026-12-04): OWASP Top 10 **2025**, OWASP ASVS **5.0.0**, OWASP Top 10 for LLM Applications **2025**. Not re-verified: OWASP API Security Top 10 **2023**, NIST SSDF **SP 800-218 v1.1**, CVSS **v4.0** (used only to read OSV severities). Guardian does **not** claim compliance with any of these standards; it maps findings to them.

Coverage legend: **A** automated check exists · **P** partial / heuristic · **M** manual (Guardian reports "Not Tested").

## OWASP Top 10:2025
| ID | Coverage | Guardian rules |
|---|---|---|
| A01 Broken Access Control (incl. SSRF) | P | BL-IDOR-*, BL-ADMIN-001, BL-MASS-001/002, BL-TENANT-001, BL-EXPOSE-001, BL-CRON-001, BL-RLS-001/002/003, BL-STORAGE-001/002, BL-RPC-001, BL-FIREBASE-001..004, BL-SUPA-001, PY/JS-SSRF-001/002, PY/JS-PATH, *-REDIRECT, CSRF-001, AUTH-CSRF-001, BL-AI-011; manual: MANUAL-IDOR |
| A02 Security Misconfiguration | A | CFG-*, WEB-HDR/CSP/HSTS/CORS, WEB-BACKUP/DBADMIN/APIDOCS/DEBUG-003/GQL-001, DEPLOY-* (incl. SRCMAP/DBADMIN/BACKUP/S3), JS-XXE-001, PY-XXE-001, BL-GQL-002, BL-AI-008, CI-PERM-*; manual: MANUAL-CLOUD, MANUAL-SUBDOMAIN |
| A03 Software Supply Chain Failures | P | DEP-* (incl. DEP-SLOP-001 offline slopsquatting check), CI-PIN/PRT/INJ, MCP-SUPPLY-*, SKILL-SUPPLY-*; CVE matching only with osv-scanner; manual: MANUAL-DEPS |
| A04 Cryptographic Failures | P | *-CRYPTO-*, *-TLS-*, SECRET-* (incl. SECRET-CLIENT-002), AUTH-JWT-005 |
| A05 Injection | P | PY-SQLI/CMDI/SSTI/XSS/EVAL, JS-SQLI/XSS/CMDI/EVAL, JS/PY-NOSQL-001, JS-SSTI-001, JS-PROTO-001, JS/PY-CSV-001, JS/PY-EMAIL-001, BL-UPLOAD-003, BL-AI-006/007 |
| A06 Insecure Design | P | BL-PAY-001..008, BL-COUPON-001, BL-RACE-001, BL-REFERRAL-001, BL-AI-*, BL-RATE-001, BL-EMAIL-001, BL-SMS-001, BL-PAGE-001/002, BL-GQL-001, JS-BODY-001, JS/PY-REDOS-001, JS-UPLOAD-001/002, PY-UPLOAD-002; manual: MANUAL-RACE, MANUAL-ENTITLE, MANUAL-REFUND, MANUAL-RATE, MANUAL-ABUSE, MANUAL-UPLOAD |
| A07 Authentication Failures | P | AUTH-* (incl. OTP-001..004, ENUM-001, RESET-001..004, REAUTH-001, SESSION-001/002, JWT-001..005, TOKEN-001, OAUTH-001..003, SEED-001), WEB-COOKIE-001, CFG-COOKIE-001; manual: MANUAL-FLOW, MANUAL-SESSION, MANUAL-MFA |
| A08 Software or Data Integrity Failures | P | *-DESER-*, BL-PAY-002 (webhook signatures), DEP-RCE/ADD, SKILL-RCE-001 |
| A09 Security Logging & Alerting Failures | P | DEPLOY-LOG-001 (presence only), SECRET-LOG-001 (secrets written to logs) |
| A10 Mishandling of Exceptional Conditions | P | PY-ERR-001, JS-ERR-001, WEB-DEBUG-001 |

## OWASP Top 10 for LLM Applications 2025
| ID | Coverage | Rules |
|---|---|---|
| LLM01 Prompt Injection | P | SKILL-PI-*, SKILL-HIDDEN-*, SKILL-META-003, BL-AI-001, BL-AI-005 (indirect); manual: MANUAL-AI |
| LLM02 Sensitive Information Disclosure | P | SKILL-EXFIL-*, SKILL-NET-*, SECRET-* |
| LLM03 Supply Chain | P | SKILL-SUPPLY-*, MCP-SUPPLY-*, SKILL-INTEG-001 |
| LLM05 Improper Output Handling | P | BL-AI-006 (output as HTML), BL-AI-007 (output into SQL/shell/eval) |
| LLM06 Excessive Agency | P | SKILL-PERM-001, SKILL-PI-005, MCP-PERM/EXEC/FS, AGENT-PERM-*, BL-AI-002, BL-AI-011 |
| LLM07 System Prompt Leakage | P | BL-AI-008 (secrets in system prompt) |
| LLM08 Vector & Embedding Weaknesses | P | BL-AI-004 |
| LLM10 Unbounded Consumption | P | BL-AI-003, BL-AI-009, BL-AI-010 |
| LLM04/09 | M | not covered statically |

## OWASP ASVS 5.0 (selected chapters)
| Chapter | Coverage |
|---|---|
| V1 Encoding & Sanitization | P (injection sinks) |
| V3 Web Frontend Security | P (headers, CSP, cookies, CORS) |
| V6 Authentication / V7 Session | P (JWT, reset tokens, cookies, rate limiting heuristics) |
| V8 Authorization | P (IDOR/admin/RLS/Firebase heuristics) — **runtime verification with two accounts required** |
| V11 Cryptography / V12 Secure Communication | P |
| V13 Configuration | A (secrets, debug, deployment) |
| V15 Secure Coding & Architecture (dependencies) | P |
| Others | M |

## OWASP API Security Top 10 2023
API1 BOLA → BL-IDOR-*, BL-TENANT-001; API2 Broken Authentication → AUTH-*; API3 BOPLA → BL-MASS-001/002, BL-EXPOSE-001, BL-RLS-003; API4 Unrestricted Resource Consumption → BL-RATE-001, BL-PAGE-*, BL-GQL-001, JS-BODY-001, BL-EMAIL/SMS-001, BL-AI-003/009/010; API5 BFLA → BL-ADMIN-001, BL-CRON-001; API6 Sensitive Business Flows → BL-COUPON/RACE/REFERRAL-001 (+ MANUAL-RACE/ABUSE); API7 SSRF → *-SSRF-001/002; API8 Misconfiguration → CFG/WEB/DEPLOY; API9 Inventory → SBOM, WEB-APIDOCS-001, WEB-GQL-001; API10 → M.

## Attack checklist and manual items
`rules/attack_coverage.json` maps 94 attack-checklist items to rule ids with a method: **auto** (a static rule decides), **partial** (a static rule finds leads; a manual check is still required) or **manual** (static analysis cannot decide). `pre-release` / `full-audit` reports render it as 「攻击清单覆盖」.

Manual items (`guardian/verification/manual.py`, report section 「人工核查清单」): MANUAL-IDOR, MANUAL-RACE, MANUAL-ENTITLE, MANUAL-REFUND, MANUAL-FLOW, MANUAL-SESSION, MANUAL-MFA, MANUAL-RATE, MANUAL-ABUSE, MANUAL-UPLOAD, MANUAL-AI, MANUAL-CLOUD, MANUAL-SUBDOMAIN, MANUAL-DEPS. Applicable items that nobody signed off are required checks in state *skipped*, so the gate is INCOMPLETE (fail-closed) and lists them under `gate.not_automated`. Sign-off: `decide <target> --item MANUAL-XXX --verified --reason "..."` (≤ 90 days).

Contextual rules (`rules/app_rules.json`) only fire when the mitigation is **not** found in the same file (`suppress_file`) or within a few lines (`suppress_window`), e.g. a limiter, an ownership filter, a fileFilter. They are never `Confirmed`; each has a positive and a negative test in `tests/attack_cases.py`.

## Evidence requirements by status
- **Confirmed**: literal evidence that is itself the defect (a secret value, `using (true)`, `privileged: true`, a header absent in a live response).
- **Suspected**: a source→sink trace (Python taint) or a strong pattern lacking full context.
- **Needs Review**: depends on intent; a human must decide.
- **Verified**: absent in a re-scan in which the producing module completed without failure.
