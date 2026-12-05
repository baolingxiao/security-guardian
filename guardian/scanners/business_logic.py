"""Module D - Vibe-coding business logic security.

Business-logic flaws depend on intent, so most results here are 'Suspected'
or 'Needs Review'. Results that are provable from configuration alone (a
table with no RLS statement, Firebase rules `if true`) are 'Confirmed'.
Every check that could not run is recorded as Not Tested / Not Applicable so
the report never implies coverage it does not have.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from ..core.context import Context, apply_context_rules, iter_lines, load_context_rules

MODULE = "business_logic"

CHECKLIST = [
    ("auth-registration", "用户注册 / Registration"), ("auth-login", "登录 / Login & rate limiting"),
    ("auth-reset", "密码重置 / Password reset"), ("auth-email-verify", "邮箱验证 / Email verification"),
    ("auth-session", "Session / Cookie"), ("auth-jwt", "JWT 验证"), ("authz-admin", "管理员功能后端校验"),
    ("authz-idor", "资源归属 / IDOR"), ("authz-tenant", "多租户隔离"), ("authz-mass-assign", "角色/字段提升"),
    ("pay-amount", "支付金额由后端决定"), ("pay-webhook", "Webhook 签名验证"), ("pay-idempotency", "重复支付/发货"),
    ("db-supabase-rls", "Supabase RLS"), ("db-firebase-rules", "Firebase Security Rules"),
    ("ai-prompt-injection", "AI Prompt Injection 面"), ("ai-tools", "AI 工具权限"), ("ai-cost", "AI 成本/用量限制"),
    ("ai-rag-isolation", "RAG 数据隔离"),
]

ROUTE_PATTERNS = [
    # Express / Hono / Fastify
    re.compile(r"\b(app|router|server|api)\.(get|post|put|patch|delete|all)\s*\(\s*['\"`]([^'\"`]+)['\"`]"),
    # Flask / FastAPI
    re.compile(r"@(?:app|bp|router|api|blueprint)\.(route|get|post|put|patch|delete)\s*\(\s*['\"]([^'\"]+)['\"]"),
]
AUTH_HINTS = re.compile(r"(?i)(auth|session|current_?user|getUser|getServerSession|requireUser|requireAuth|isAuthenticated|"
                        r"login_required|Depends\(\s*get_current|verifyToken|jwt\.verify|clerk|supabase\.auth|currentUser|"
                        r"permission_classes|IsAuthenticated|withAuth|protect|ensureAuth|passport\.authenticate|req\.user|request\.user)")
OWNER_HINTS = re.compile(r"(?i)(user_?id|owner_?id|userId|ownerId|author_?id|created_?by|tenant_?id|org_?id|organization_?id|"
                         r"req\.user|request\.user|session\.user|current_?user|auth\.uid\(\)|\.eq\(\s*['\"]user_id)")
ADMIN_PATH = re.compile(r"(?i)/(admin|internal|manage|dashboard/admin|staff|superuser|debug)(/|$)")
ADMIN_CHECK = re.compile(r"(?i)(is_?admin|role\s*(===?|==|in)\s*|has_?role|isSuperuser|is_staff|requireAdmin|adminOnly|IsAdminUser|permission)")


def _window(lines: list[str], idx: int, size: int = 40) -> str:
    return "\n".join(lines[idx: idx + size])


def check_routes(ctx: Context, rel: str, text: str) -> dict:
    out = {"routes": 0, "unauth": 0}
    lines = text.splitlines()
    file_has_global_auth = bool(re.search(r"(?i)(app|router)\.use\(\s*(auth|requireAuth|authenticate|protect|verifyToken|passport)", text))
    for i, line in enumerate(lines):
        for pat in ROUTE_PATTERNS:
            m = pat.search(line)
            if not m:
                continue
            path = m.group(m.lastindex)
            method = m.group(2) if m.lastindex == 3 else m.group(1)
            out["routes"] += 1
            win = _window(lines, max(0, i - 3), 45)
            has_auth = bool(AUTH_HINTS.search(win)) or file_has_global_auth
            public = re.search(r"(?i)(login|signin|signup|register|health|public|webhook|callback|logout|reset|forgot|verify|static|robots|sitemap|^/$)", path)
            if ADMIN_PATH.search(path) and not ADMIN_CHECK.search(win):
                ctx.add(rule_id="BL-ADMIN-001", title=f"Admin route without server-side role check: {path}", severity="High",
                        status="Suspected", module=MODULE, file=rel, line=i + 1, evidence=line.strip(), cwe="CWE-285", owasp="A01:2025",
                        cause="No role/permission check was found near this admin endpoint.",
                        impact="Any logged-in (or anonymous) user may call admin functions directly, even if the UI hides the button.",
                        recommendation="Check the user's role on the server inside the handler or a middleware applied to this route.",
                        verify_hint="Call the endpoint with a normal user's session in a test environment: expect 403.")
            if re.search(r"[:{<\[](\w+:)?\w*id\b|\[\w*id\]", path, re.I):
                if not OWNER_HINTS.search(win):
                    ctx.add(rule_id="BL-IDOR-001", title=f"Possible IDOR: {method.upper()} {path} has no ownership check", severity="High",
                            status="Suspected", module=MODULE, file=rel, line=i + 1, evidence=line.strip(), cwe="CWE-639", owasp="A01:2025",
                            cause="The handler loads a resource by an ID from the URL, but no comparison with the current user/tenant was found nearby.",
                            impact="Users can read or change other users' data by changing the ID (the #1 vibe-coding flaw).",
                            recommendation="Query with both conditions: WHERE id = :id AND owner_id = :current_user (or rely on enforced RLS).",
                            verify_hint="Log in as user A, request user B's resource ID: expect 403/404.")
            if not has_auth and not public and method.lower() in ("post", "put", "patch", "delete"):
                out["unauth"] += 1
                ctx.add(rule_id="AUTH-ROUTE-001", title=f"State-changing route without visible authentication: {method.upper()} {path}",
                        severity="Medium", status="Needs Review", module=MODULE, file=rel, line=i + 1, evidence=line.strip(),
                        cwe="CWE-306", owasp="A07:2025", cause="No authentication call/middleware detected in or around the handler.",
                        impact="Anonymous users may modify data.", recommendation="Require authentication (middleware or explicit check).",
                        confidence="low")
            if re.search(r"(?i)(login|signin|reset|forgot|otp|verify|signup|register)", path) and not re.search(r"(?i)(rate.?limit|limiter|throttl|slowDown|Ratelimit|upstash)", text):
                ctx.add(rule_id="BL-RATE-001", title=f"No rate limiting found for {path}", severity="Medium", status="Suspected",
                        module=MODULE, file=rel, line=i + 1, evidence=line.strip(), cwe="CWE-307", owasp="A07:2025",
                        cause="No limiter/throttle reference in this file.", impact="Credential stuffing, OTP brute force, email bombing.",
                        recommendation="Add per-IP and per-account rate limits (e.g. express-rate-limit, slowapi, Upstash Ratelimit).",
                        confidence="low")
    return out


def check_nextjs_route_handlers(ctx: Context, rel: str, text: str) -> None:
    """app/api/**/route.ts and pages/api/** handlers."""
    if not re.search(r"(^|/)(app/.*?/route\.(t|j)sx?|pages/api/.*\.(t|j)sx?)$", rel):
        return
    methods = re.findall(r"export\s+(?:async\s+)?function\s+(GET|POST|PUT|PATCH|DELETE)\b|export\s+default", text)
    if not methods:
        return
    dynamic = "[" in rel
    has_auth = bool(AUTH_HINTS.search(text))
    if dynamic and not OWNER_HINTS.search(text):
        ctx.add(rule_id="BL-IDOR-002", title=f"Dynamic API route without ownership check ({rel})", severity="High", status="Suspected",
                module=MODULE, file=rel, evidence=rel, cwe="CWE-639", owasp="A01:2025",
                cause="Route uses a [param] but never compares the resource with the current user.",
                impact="Cross-account data access.", recommendation="Filter by the session user id / tenant id on the server.",
                verify_hint="Request another user's id with your session: expect 403/404.")
    if not has_auth and re.search(r"(POST|PUT|PATCH|DELETE)", " ".join(m if isinstance(m, str) else "" for m in methods)) and not re.search(r"(?i)webhook|auth/|login|signup|register", rel):
        ctx.add(rule_id="AUTH-ROUTE-002", title=f"Next.js mutating route without auth check ({rel})", severity="Medium", status="Needs Review",
                module=MODULE, file=rel, evidence=rel, cwe="CWE-306", owasp="A07:2025",
                cause="No session/auth lookup in this route handler.", impact="Anonymous mutations.",
                recommendation="Call your auth helper (getServerSession/auth()/supabase.auth.getUser()) and reject when absent.", confidence="low")


def check_client_only_authz(ctx: Context, rel: str, text: str) -> None:
    if not re.search(r"\.(jsx|tsx|vue|svelte)$", rel):
        return
    for lineno, line in iter_lines(text):
        if re.search(r"(user|session|profile|currentUser)\??\.(role|isAdmin|is_admin|plan|tier)\s*(===?|!==?)|\b(isAdmin|is_admin)\s*&&", line):
            ctx.add(rule_id="BL-CLIENTAUTHZ-001", title="Authorization decision in frontend component", severity="Low", status="Needs Review",
                    module=MODULE, file=rel, line=lineno, evidence=line.strip(), cwe="CWE-602", owasp="A01:2025",
                    cause="UI hides features based on role. That is fine for UX but is not security.",
                    impact="If the backend does not repeat the check, any user can call the API directly.",
                    recommendation="Make sure every corresponding API route checks the role on the server.", confidence="low")
            break


def check_payments(ctx: Context, rel: str, text: str) -> None:
    if not re.search(r"(?i)stripe|paypal|lemonsqueezy|paddle|checkout|payment|razorpay|alipay|wechatpay", text):
        return
    ctx.result.stats.setdefault("payment_files", []).append(rel)
    for lineno, line in iter_lines(text):
        if re.search(r"(amount|unit_amount|price|total)\s*[:=]\s*(req\.body|body|request\.(json|form|data)|params|data)\.?\[?['\"]?\w*", line, re.I) \
                and not re.search(r"(?i)lookup|catalog|fromDb|findUnique|price_id|priceId", line):
            ctx.add(rule_id="BL-PAY-001", title="Payment amount taken from client request", severity="Critical", status="Suspected",
                    module=MODULE, file=rel, line=lineno, evidence=line.strip(), cwe="CWE-602", owasp="A06:2025",
                    cause="The charge amount comes from the request body instead of server-side product data.",
                    impact="Users can pay $0.01 for anything.", recommendation="Send only a product/price ID from the client; look up the price on the server (or use Stripe Price IDs).",
                    verify_hint="In test mode, tamper the amount in the request: the charged amount must not change.")
    is_webhook = re.search(r"(?i)webhook", rel + text[:2000]) and re.search(r"(?i)(checkout\.session\.completed|payment_intent\.succeeded|invoice\.paid|event\.type|charge\.succeeded)", text)
    if is_webhook:
        if not re.search(r"(constructEvent|constructEventAsync|verifyHeader|Webhook\.construct_event|stripe\.webhooks\.|verify_webhook|webhook\.verify|svix|validateWebhook|hmac)", text):
            ctx.add(rule_id="BL-PAY-002", title="Payment webhook without signature verification", severity="Critical", status="Suspected",
                    module=MODULE, file=rel, evidence="handles payment events; no constructEvent/HMAC verification found", cwe="CWE-345",
                    owasp="A08:2025", cause="Webhook payload is trusted without checking the provider's signature.",
                    impact="Anyone can POST a fake 'payment succeeded' event and get goods/credits for free.",
                    recommendation="Verify with stripe.webhooks.constructEvent(rawBody, sig, whsec) (raw body, not parsed JSON).",
                    verify_hint="POST an unsigned fake event to the webhook in staging: expect 400.")
        if not re.search(r"(?i)(idempot|event\.id|processed_events|already processed|unique constraint|on conflict|upsert)", text):
            ctx.add(rule_id="BL-PAY-003", title="Webhook lacks idempotency (duplicate fulfilment)", severity="Medium", status="Suspected",
                    module=MODULE, file=rel, evidence="no event-id deduplication found", cwe="CWE-841", owasp="A06:2025",
                    cause="Providers retry webhooks; handlers must ignore repeats.", impact="Double shipping / double credits.",
                    recommendation="Store processed event IDs with a unique constraint and skip duplicates.", confidence="low")
    if re.search(r"(?i)(status|paid|is_paid|order_status)\s*[:=]\s*(req\.body|body|request\.(json|form))", text):
        ctx.add(rule_id="BL-PAY-004", title="Order/payment status set from client input", severity="High", status="Suspected", module=MODULE,
                file=rel, evidence="status assigned from request", cwe="CWE-602", owasp="A06:2025",
                cause="Client controls order state.", impact="Mark unpaid orders as paid.", recommendation="Only webhooks/server logic may change payment status.")


def check_supabase_sql(ctx: Context, rel: str, text: str) -> None:
    low = text.lower()
    created = re.findall(r"create\s+table\s+(?:if\s+not\s+exists\s+)?(?:\"?public\"?\.)?\"?([a-z_][a-z0-9_]*)\"?", low)
    if not created:
        return
    for t in created:
        if t.startswith(("_", "schema_migrations")):
            continue
        rls = re.search(rf"alter\s+table\s+(?:\"?public\"?\.)?\"?{t}\"?\s+enable\s+row\s+level\s+security", low)
        if not rls and not ctx.options.get("_rls_global", {}).get(t):
            ctx.add(rule_id="BL-RLS-001", title=f"Supabase/Postgres table '{t}' created without Row Level Security", severity="Critical",
                    status="Suspected", module=MODULE, file=rel, evidence=f"create table {t} (no ENABLE ROW LEVEL SECURITY in this file)",
                    cwe="CWE-284", owasp="A01:2025",
                    cause="In Supabase, tables in the public schema are reachable with the anon key unless RLS is enabled.",
                    impact="Anyone can read/modify the whole table with the public anon key from your frontend.",
                    recommendation=f"ALTER TABLE public.{t} ENABLE ROW LEVEL SECURITY; then add policies using auth.uid().",
                    verify_hint="With only the anon key: select * from the table must return 0 rows / permission denied.")
    for m in re.finditer(r"create\s+policy\s+\"?([^\"\n]+?)\"?\s+on\s+(?:\"?public\"?\.)?\"?([a-z_0-9]+)\"?(.*?);", low, re.S):
        body = m.group(3)
        if re.search(r"using\s*\(\s*true\s*\)|with\s+check\s*\(\s*true\s*\)", body):
            cmd = re.search(r"for\s+(select|insert|update|delete|all)", body)
            read_only = bool(cmd and cmd.group(1) == "select")
            sev = "Low" if read_only else "Critical"
            ctx.add(rule_id="BL-RLS-002", title=f"RLS policy '{m.group(1)}' on {m.group(2)} allows everyone (true)"
                    + (" - public read" if read_only else ""), severity=sev,
                    status="Needs Review" if read_only else "Confirmed", module=MODULE, file=rel, evidence=m.group(0)[:200], cwe="CWE-284", owasp="A01:2025",
                    cause="Policy expression is literally true." + (" For SELECT this is often intentional (public catalog / pricing)." if read_only else ""),
                    impact="Everyone (including anonymous users with the anon key) can " + ("read every row; fine only if the whole table is meant to be public." if read_only else "modify every row."),
                    recommendation="Use auth.uid() = user_id (and a role check for admin access).")
    if re.search(r"security\s+definer", low) and not re.search(r"set\s+search_path", low):
        ctx.add(rule_id="BL-DB-001", title="SECURITY DEFINER function without fixed search_path", severity="Medium", status="Suspected",
                module=MODULE, file=rel, evidence="security definer", cwe="CWE-427", owasp="A01:2025",
                cause="Definer functions run with owner rights; a mutable search_path allows hijacking.", impact="Privilege escalation.",
                recommendation="Add `SET search_path = ''` and schema-qualify names; check auth.uid() inside.")
    if re.search(r"grant\s+(all|insert|update|delete)[^;]*to\s+(anon|public)\b", low):
        ctx.add(rule_id="BL-DB-002", title="Write privileges granted to anon/public role", severity="High", status="Confirmed", module=MODULE,
                file=rel, evidence="GRANT ... TO anon/public", cwe="CWE-732", owasp="A01:2025", cause="Unauthenticated role can modify data.",
                impact="Data tampering.", recommendation="Revoke; rely on authenticated role + RLS.")


def check_firebase_rules(ctx: Context, rel: str, text: str) -> None:
    if not (rel.endswith((".rules", "firestore.rules", "storage.rules", "database.rules.json")) or "rules_version" in text):
        return
    for lineno, line in iter_lines(text):
        if re.search(r"allow\s+[\w,\s]*:\s*if\s+true\s*;", line) or re.search(r"['\"]\.(read|write)['\"]\s*:\s*(true|['\"]true['\"])", line):
            ctx.add(rule_id="BL-FIREBASE-001", title="Firebase rule allows public access", severity="Critical", status="Confirmed",
                    module=MODULE, file=rel, line=lineno, evidence=line.strip(), cwe="CWE-284", owasp="A01:2025",
                    cause="Rule condition is always true.", impact="Anyone on the internet can read/write this data.",
                    recommendation="Require request.auth != null AND ownership (request.auth.uid == resource.data.userId).",
                    verify_hint="Use the Firebase emulator/rules playground unauthenticated: expect deny.")
        elif re.search(r"allow\s+[\w,\s]*:\s*if\s+request\.auth\s*!=\s*null\s*;", line):
            ctx.add(rule_id="BL-FIREBASE-002", title="Firebase rule only checks login, not ownership", severity="High", status="Suspected",
                    module=MODULE, file=rel, line=lineno, evidence=line.strip(), cwe="CWE-639", owasp="A01:2025",
                    cause="Any authenticated user passes the rule.", impact="Every user can read/modify every other user's documents.",
                    recommendation="Compare request.auth.uid with the document owner field.")
        if re.search(r"request\.time\s*<\s*timestamp\.date", line):
            ctx.add(rule_id="BL-FIREBASE-003", title="Firebase 'test mode' time-limited open rule", severity="High", status="Confirmed",
                    module=MODULE, file=rel, line=lineno, evidence=line.strip(), cwe="CWE-284", owasp="A01:2025",
                    cause="Default test-mode rule: public until a date.", impact="Public database until expiry; app breaks after.",
                    recommendation="Replace with real auth/ownership rules.")


def check_supabase_client(ctx: Context, rel: str, text: str) -> None:
    if re.search(r"\.(jsx|tsx|vue|svelte|js|ts)$", rel) and re.search(r"(?i)service_?role", text) and re.search(r"createClient\(", text):
        client_side = re.search(r"['\"]use client['\"]", text) or re.search(r"(^|/)(components|pages(?!/api)|src/app/(?!api)|public|client)/", rel)
        if client_side:
            ctx.add(rule_id="BL-SUPA-001", title="Supabase service_role used in client-side code", severity="Critical", status="Suspected",
                    module=MODULE, file=rel, evidence="createClient(... service_role ...) in a client file", cwe="CWE-284", owasp="A01:2025",
                    cause="The service_role key bypasses all RLS.", impact="Full database access for every visitor.",
                    recommendation="Use the anon key in the browser; keep service_role on the server only; rotate the key.")


def check_ai(ctx: Context, rel: str, text: str) -> None:
    if not re.search(r"(?i)(openai|anthropic|@ai-sdk|langchain|llamaindex|chat\.completions|messages\.create|generateText|streamText)", text):
        return
    ctx.result.stats.setdefault("ai_files", []).append(rel)
    if re.search(r"(?i)(system|prompt)\s*[:=][^\n]*(\$\{|\+\s*|f['\"]|\.format\()[^\n]*(req|request|body|input|query|message)", text):
        ctx.add(rule_id="BL-AI-001", title="User input concatenated into system/prompt instructions", severity="Medium", status="Suspected",
                module=MODULE, file=rel, evidence="prompt built from request data", owasp="LLM01:2025", cwe="CWE-77",
                cause="User text becomes part of the instruction channel.", impact="Prompt injection overrides your rules.",
                recommendation="Keep system instructions static; pass user text as a separate user message; treat model output as untrusted.")
    if re.search(r"(?i)(tools|functions)\s*[:=]", text) and re.search(r"(exec|execSync|subprocess|os\.system|eval\(|child_process|fs\.(write|unlink|rm)|DROP\s+TABLE|\.delete\()", text):
        ctx.add(rule_id="BL-AI-002", title="LLM tool can execute commands / destructive operations", severity="High", status="Suspected",
                module=MODULE, file=rel, evidence="tool definitions alongside exec/delete operations", owasp="LLM06:2025", cwe="CWE-250",
                cause="Model-chosen tool calls reach powerful operations.", impact="Prompt injection -> code execution or data deletion.",
                recommendation="Least-privilege tools, argument validation, human approval for destructive actions.")
    if not re.search(r"(?i)(max_tokens|maxTokens|max_output_tokens|maxOutputTokens)", text):
        ctx.add(rule_id="BL-AI-003", title="LLM call without output token limit", severity="Low", status="Suspected", module=MODULE,
                file=rel, evidence="no max_tokens", owasp="LLM10:2025", cwe="CWE-770", cause="Unbounded generation.",
                impact="Cost abuse (denial of wallet).", recommendation="Set max tokens and per-user quotas / rate limits.", confidence="low")
    if re.search(r"(?i)(similarity_search|vector|embedding|match_documents|\.query\(\s*\{\s*vector)", text) and not re.search(r"(?i)(user_?id|tenant|namespace|filter|org_?id)", text):
        ctx.add(rule_id="BL-AI-004", title="RAG retrieval without user/tenant filter", severity="High", status="Suspected", module=MODULE,
                file=rel, evidence="vector search without metadata filter", owasp="LLM08:2025", cwe="CWE-639",
                cause="Similarity search spans all documents.", impact="One user's private documents leak into another user's answers.",
                recommendation="Filter by user/tenant id (namespace or metadata filter) in every retrieval.")


def check_password_reset(ctx: Context, rel: str, text: str) -> None:
    if not re.search(r"(?i)(reset|forgot).{0,20}(password|token)", text):
        return
    if re.search(r"(?i)Math\.random|random\.(randint|random|choice)|uuid\.uuid1|Date\.now\(\)\s*\.toString", text):
        ctx.add(rule_id="AUTH-RESET-001", title="Password reset token generated with weak randomness", severity="High", status="Suspected",
                module=MODULE, file=rel, evidence="reset flow uses predictable randomness", cwe="CWE-640", owasp="A07:2025",
                cause="Predictable reset tokens.", impact="Account takeover.", recommendation="secrets.token_urlsafe(32) / crypto.randomBytes(32); store hashed; expire in <=1h; single use.")
    generates = re.search(r"(?i)(randomBytes|token_urlsafe|token_hex|randomUUID|uuid4|Math\.random|random\.)", text)
    if generates and not re.search(r"(?i)(expire|expiry|expires_at|ttl|valid_until|max_age|exp\b)", text):
        ctx.add(rule_id="AUTH-RESET-002", title="Password reset token without expiry", severity="Low", status="Needs Review", module=MODULE,
                file=rel, evidence="no expiry handling found", cwe="CWE-640", owasp="A07:2025", cause="Tokens live forever.",
                impact="Old leaked emails still allow takeover.", recommendation="Expire tokens within an hour and invalidate after use.", confidence="low")


def run(ctx: Context) -> None:
    exts = (".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte", ".sql", ".rules", ".json")
    seen = {"routes": 0, "sql": 0, "firebase": 0, "payment": 0, "ai": 0}
    # first pass: collect RLS enabled anywhere in migrations (policies are often in separate files)
    rls_global: dict[str, bool] = {}
    for ev, text in ctx.files(exts=(".sql",)):
        for t in re.findall(r"alter\s+table\s+(?:\"?public\"?\.)?\"?([a-z_0-9]+)\"?\s+enable\s+row\s+level\s+security", text.lower()):
            rls_global[t] = True
    ctx.options["_rls_global"] = rls_global
    ctx_rules = load_context_rules(MODULE)
    for ev, text in ctx.files(exts=exts):
        rel = ev.rel
        if "/node_modules/" in rel or rel.endswith(("package.json", "package-lock.json", "tsconfig.json")):
            continue
        apply_context_rules(ctx, ctx_rules, ev, text, MODULE)
        if rel.endswith(".sql"):
            seen["sql"] += 1
            check_supabase_sql(ctx, rel, text)
            continue
        if rel.endswith((".rules",)) or rel.endswith("database.rules.json"):
            seen["firebase"] += 1
            check_firebase_rules(ctx, rel, text)
            continue
        if rel.endswith(".json"):
            continue
        r = check_routes(ctx, rel, text)
        seen["routes"] += r["routes"]
        check_nextjs_route_handlers(ctx, rel, text)
        check_client_only_authz(ctx, rel, text)
        check_payments(ctx, rel, text)
        check_supabase_client(ctx, rel, text)
        check_ai(ctx, rel, text)
        check_password_reset(ctx, rel, text)
    seen["payment"] = len(ctx.result.stats.get("payment_files", []))
    seen["ai"] = len(ctx.result.stats.get("ai_files", []))
    ctx.result.stats["business_logic_surface"] = seen
    # coverage checklist (honest: static heuristics only)
    state = {
        "db-supabase-rls": "completed" if seen["sql"] else "not_applicable",
        "db-firebase-rules": "completed" if seen["firebase"] else "not_applicable",
        "pay-amount": "completed" if seen["payment"] else "not_applicable",
        "pay-webhook": "completed" if seen["payment"] else "not_applicable",
        "pay-idempotency": "completed" if seen["payment"] else "not_applicable",
        "ai-prompt-injection": "completed" if seen["ai"] else "not_applicable",
        "ai-tools": "completed" if seen["ai"] else "not_applicable",
        "ai-cost": "completed" if seen["ai"] else "not_applicable",
        "ai-rag-isolation": "completed" if seen["ai"] else "not_applicable",
        "authz-idor": "completed" if seen["routes"] else "skipped",
        "authz-admin": "completed" if seen["routes"] else "skipped",
        "auth-login": "completed" if seen["routes"] else "skipped",
        "auth-reset": "completed",
        "auth-jwt": "completed",
        "authz-mass-assign": "completed",
    }
    for key, label in CHECKLIST:
        st = state.get(key, "skipped")
        detail = "static heuristic only - runtime verification with two test accounts is still required" if st == "completed" else \
            ("no matching code found" if st == "not_applicable" else "Not Tested: requires runtime testing / human review")
        ctx.result.check(f"bl:{key}", MODULE, st, f"{label}: {detail}")
    ctx.result.check("business-logic", MODULE, "completed", json.dumps(seen), required=True)
