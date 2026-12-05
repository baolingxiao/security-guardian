# Third-party dependencies and licences

## Runtime dependencies
**None.** Security Guardian uses only the Python standard library (3.11+: `ast`, `tomllib`, `json`, `re`, `ssl`, `socket`, `urllib`, `subprocess`, `resource`, `hashlib`, `html`, `xml.etree`).

## Test dependencies
| Package | Licence | Use |
|---|---|---|
| pytest | MIT | test runner (dev only) |
| git (CLI) | GPL-2.0 | used by tests and by `scan-secrets` history scan if present; invoked read-only |

## Optional external tools (never bundled, never installed by Guardian)
| Tool | Licence | Invocation |
|---|---|---|
| osv-scanner | Apache-2.0 | `--offline` only |
| gitleaks | MIT | `dir --redact=100` |
| semgrep CE / opengrep | LGPL-2.1 (engine) | user-supplied local rules, `--metrics=off` |
| bandit | Apache-2.0 | `-f json` |
| trivy | Apache-2.0 | `--offline-scan --skip-db-update`; versions 0.69.4–0.69.6 refused |
| OWASP ZAP | Apache-2.0 | not executed; command printed for authorised active tests |

Not used: TruffleHog (AGPL-3.0, live credential verification sends secrets to providers), CodeQL (licence restricts use on private code), Semgrep registry rules (Semgrep Rules License v1.0).

## Standards referenced
OWASP Top 10:2025, ASVS 5.0.0, Top 10 for LLM Applications 2025, API Security Top 10 2023 (CC BY-SA 4.0); CWE (MITRE terms of use). Only identifiers and short paraphrased descriptions are used; no standard text is reproduced.
