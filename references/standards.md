# Standards mapping and coverage

Versions verified during development (2026-12-04): OWASP Top 10 **2025**, OWASP ASVS **5.0.0**, OWASP Top 10 for LLM Applications **2025**. Not re-verified: OWASP API Security Top 10 **2023**, NIST SSDF **SP 800-218 v1.1**, CVSS **v4.0** (used only to read OSV severities). Guardian does **not** claim compliance with any of these standards; it maps findings to them.

Coverage legend: **A** automated check exists · **P** partial / heuristic · **M** manual (Guardian reports "Not Tested").

## OWASP Top 10:2025
| ID | Coverage | Guardian rules |
|---|---|---|
| A01 Broken Access Control (incl. SSRF) | P | BL-IDOR-*, BL-ADMIN-001, BL-MASS-001, BL-RLS-*, BL-FIREBASE-*, BL-SUPA-001, PY-SSRF-001, JS-SSRF-001, PY/JS-PATH, *-REDIRECT, CSRF-001 |
| A02 Security Misconfiguration | A | CFG-*, WEB-HDR/CSP/HSTS/CORS, DEPLOY-*, CI-PERM-* |
| A03 Software Supply Chain Failures | P | DEP-*, CI-PIN/PRT/INJ, MCP-SUPPLY-*, SKILL-SUPPLY-*; CVE matching only with osv-scanner |
| A04 Cryptographic Failures | P | *-CRYPTO-*, *-TLS-*, SECRET-* |
| A05 Injection | P | PY-SQLI/CMDI/SSTI/XSS/EVAL, JS-SQLI/XSS/CMDI/EVAL |
| A06 Insecure Design | P | BL-PAY-*, BL-AI-*, BL-RATE-001 |
| A07 Authentication Failures | P | AUTH-*, WEB-COOKIE-001, CFG-COOKIE-001 |
| A08 Software or Data Integrity Failures | P | *-DESER-*, BL-PAY-002 (webhook signatures), DEP-RCE/ADD, SKILL-RCE-001 |
| A09 Security Logging & Alerting Failures | P | DEPLOY-LOG-001 (presence only) |
| A10 Mishandling of Exceptional Conditions | P | PY-ERR-001, JS-ERR-001, WEB-DEBUG-001 |

## OWASP Top 10 for LLM Applications 2025
| ID | Coverage | Rules |
|---|---|---|
| LLM01 Prompt Injection | P | SKILL-PI-*, SKILL-HIDDEN-*, SKILL-META-003, BL-AI-001 |
| LLM02 Sensitive Information Disclosure | P | SKILL-EXFIL-*, SKILL-NET-*, SECRET-* |
| LLM03 Supply Chain | P | SKILL-SUPPLY-*, MCP-SUPPLY-*, SKILL-INTEG-001 |
| LLM06 Excessive Agency | P | SKILL-PERM-001, SKILL-PI-005, MCP-PERM/EXEC/FS, AGENT-PERM-*, BL-AI-002 |
| LLM08 Vector & Embedding Weaknesses | P | BL-AI-004 |
| LLM10 Unbounded Consumption | P | BL-AI-003 |
| LLM04/05/07/09 | M | not covered statically |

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
API1 BOLA → BL-IDOR-*; API2 Broken Authentication → AUTH-*; API3 BOPLA → BL-MASS-001; API4 Unrestricted Resource Consumption → BL-RATE-001, BL-AI-003; API5 BFLA → BL-ADMIN-001; API7 SSRF → *-SSRF-001; API8 Misconfiguration → CFG/WEB/DEPLOY; API9 Inventory → SBOM; API6/API10 → M.

## Evidence requirements by status
- **Confirmed**: literal evidence that is itself the defect (a secret value, `using (true)`, `privileged: true`, a header absent in a live response).
- **Suspected**: a source→sink trace (Python taint) or a strong pattern lacking full context.
- **Needs Review**: depends on intent; a human must decide.
- **Verified**: absent in a re-scan in which the producing module completed without failure.
