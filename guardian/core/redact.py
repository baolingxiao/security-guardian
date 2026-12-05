"""Secret redaction. Applied to every string that leaves a scanner.

Policy: never output more than the first 4 characters of a credential, plus
its length and a short SHA-256 prefix (so a user can correlate occurrences
without the value ever being shown).
"""
from __future__ import annotations

import hashlib
import re

# Patterns are intentionally shared with the secrets scanner.
SECRET_PATTERNS: list[tuple[str, str, re.Pattern[str]]] = [
    ("aws-access-key-id", "AWS Access Key ID", re.compile(r"\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b")),
    ("aws-secret-key", "AWS Secret Access Key", re.compile(r"(?i)aws(.{0,20})?(secret|private)?.{0,20}['\"=:\s]([A-Za-z0-9/+=]{40})\b")),
    ("github-token", "GitHub Token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,255}\b")),
    ("github-fine-grained", "GitHub Fine-grained Token", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{60,255}\b")),
    ("anthropic-key", "Anthropic API Key", re.compile(r"\bsk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_\-]{80,}\b")),
    ("openai-key", "OpenAI API Key", re.compile(r"\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_\-]{20,}T3BlbkFJ[A-Za-z0-9_\-]{20,}\b|\bsk-(?:proj|svcacct|admin)-[A-Za-z0-9_\-]{40,}\b")),
    ("stripe-secret", "Stripe Secret / Restricted Key", re.compile(r"\b(?:sk|rk)_live_[A-Za-z0-9]{20,}\b")),
    ("stripe-test-secret", "Stripe Test Secret Key", re.compile(r"\b(?:sk|rk)_test_[A-Za-z0-9]{20,}\b")),
    ("stripe-webhook-secret", "Stripe Webhook Secret", re.compile(r"\bwhsec_[A-Za-z0-9]{24,}\b")),
    ("slack-token", "Slack Token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b")),
    ("google-api-key", "Google / Firebase API Key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("private-key", "Private Key Block", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----")),
    ("gcp-service-account", "GCP Service Account JSON", re.compile(r"\"type\"\s*:\s*\"service_account\"")),
    ("jwt", "JSON Web Token", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    ("db-url-password", "Database URL with password", re.compile(r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^\s:/@'\"]+:([^\s@'\"]{3,})@[^\s'\"]+")),
    ("npm-token", "npm Token", re.compile(r"\bnpm_[A-Za-z0-9]{36}\b")),
    ("hf-token", "Hugging Face Token", re.compile(r"\bhf_[A-Za-z0-9]{34,}\b")),
    ("gitlab-token", "GitLab Token", re.compile(r"\bglpat-[A-Za-z0-9_\-]{20,}\b")),
    ("sendgrid-key", "SendGrid API Key", re.compile(r"\bSG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}\b")),
    ("twilio-key", "Twilio API Key", re.compile(r"\bSK[0-9a-f]{32}\b")),
    ("mailgun-key", "Mailgun API Key", re.compile(r"\bkey-[0-9a-f]{32}\b")),
    ("azure-storage-key", "Azure Storage Account Key", re.compile(r"AccountKey=([A-Za-z0-9+/=]{60,})")),
    ("supabase-secret", "Supabase secret key", re.compile(r"\bsb_secret_[A-Za-z0-9_\-]{20,}\b")),
    ("generic-assignment", "Hard-coded secret assignment",
     re.compile(r"(?i)\b([A-Z0-9_]*(?:SECRET|PASSWORD|PASSWD|API_?KEY|ACCESS_?TOKEN|AUTH_?TOKEN|PRIVATE_?KEY|SERVICE_ROLE(?:_KEY)?)[A-Z0-9_]*)['\"]?\s*[:=]\s*['\"]([A-Za-z0-9_\-+/=.:@!$%^&*~#]{8,})['\"]")),
    ("env-assignment", "Secret in KEY=VALUE config",
     re.compile(r"^\s*(?:export\s+)?([A-Z0-9_]*(?:SECRET|PASSWORD|PASSWD|API_?KEY|ACCESS_?TOKEN|AUTH_?TOKEN|PRIVATE_?KEY|SERVICE_ROLE(?:_KEY)?)[A-Z0-9_]*)=([A-Za-z0-9_\-+/=.:@!$%^&*~]{8,})\s*$")),
]

_PLACEHOLDER = re.compile(r"(?i)^(?:x+|\*+|changeme|change_me|your[_-].*|example.*|placeholder|dummy|test|<.*>|\$\{.*\}|\{\{.*\}\}|process\.env.*|os\.environ.*|env\(.*|None|null|true|false|redacted.*)$")


def mask(value: str) -> str:
    h = hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()[:8]
    keep = value[:4] if len(value) >= 12 else ""
    return f"{keep}…[REDACTED len={len(value)} sha256:{h}]"


def is_placeholder(value: str) -> bool:
    return bool(_PLACEHOLDER.match(value.strip()))


def redact_text(text: str) -> str:
    if not text:
        return text
    out = text
    # private key blocks: drop everything after the header on the same string
    out = re.sub(r"(-----BEGIN [A-Z ]*PRIVATE KEY[A-Z ]*-----).*", r"\1 [REDACTED]", out, flags=re.S)
    for rid, _name, pat in SECRET_PATTERNS:
        if rid == "private-key":
            continue

        def _sub(m: re.Match[str]) -> str:
            # if the pattern has a capturing group for the value, mask only that group
            if m.lastindex:
                g = m.lastindex
                val = m.group(g)
                if val is None or "[REDACTED" in val or is_placeholder(val):
                    return m.group(0)
                s, e = m.span(g)
                base = m.start(0)
                full = m.group(0)
                return full[: s - base] + mask(val) + full[e - base:]
            val = m.group(0)
            if "[REDACTED" in val:
                return val
            return mask(val)

        out = pat.sub(_sub, out)
    return out
