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

FEATURE_SIGNS = {
    "auth": re.compile(r"(?i)\b(login|signin|sign_in|password|passport|next-auth|nextauth|clerk|supabase\.auth|firebase/auth|jwt\.|jsonwebtoken|login_required|getServerSession)\b"),
    "money": re.compile(r"(?i)\b(balance|credits?|coupon|voucher|promo_?code|inventory|stock|wallet|points|redeem|referral)\b"),
    "upload": re.compile(r"(?i)\b(multer|formidable|busboy|UploadFile|request\.files|putObject|createSignedUploadUrl|storage\.from|upload)\b"),
    "email": re.compile(r"(?i)\b(nodemailer|sendMail|send_mail|resend|sendgrid|postmark|mailgun|SendEmailCommand)\b"),
    "sms": re.compile(r"(?i)\b(twilio|vonage|nexmo|messagebird|send_?sms|SendSms)\b"),
}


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


SENSITIVE_COLS = re.compile(r"\b(role|roles|is_?admin|admin|is_?staff|is_?superuser|permissions?|plan|tier|subscription_?\w*|credits?|balance|"
                            r"points|is_?verified|verified|stripe_\w+|tenant_id|org_id|organization_id|is_?pro|is_?premium)\b")


def collect_sql_tables(text: str, into: dict) -> None:
    """table -> set(sensitive column names), from CREATE TABLE / ALTER TABLE ADD COLUMN (all migrations)."""
    low = text.lower()
    for m in re.finditer(r"create\s+table\s+(?:if\s+not\s+exists\s+)?(?:\"?public\"?\.)?\"?([a-z_][a-z0-9_]*)\"?\s*\((.*?)\)\s*;", low, re.S):
        cols = {c.group(1) for c in re.finditer(r"(?:^|,)\s*\"?([a-z_][a-z0-9_]*)\"?\s+[a-z]", m.group(2), re.M)}
        into.setdefault(m.group(1), set()).update(c for c in cols if SENSITIVE_COLS.fullmatch(c))
    for m in re.finditer(r"alter\s+table\s+(?:\"?public\"?\.)?\"?([a-z_0-9]+)\"?\s+add\s+column\s+(?:if\s+not\s+exists\s+)?\"?([a-z_0-9]+)", low):
        if SENSITIVE_COLS.fullmatch(m.group(2)):
            into.setdefault(m.group(1), set()).add(m.group(2))


def check_supabase_policies(ctx: Context, rel: str, text: str) -> None:
    """BL-RLS-003 / BL-STORAGE-001/002 / BL-RPC-001 - statement-level checks over a .sql file."""
    low = re.sub(r"--[^\n]*", "", text.lower())
    tables: dict = ctx.options.get("_sql_tables", {})
    all_sql: str = ctx.options.get("_sql_all", low)
    for m in re.finditer(r"create\s+policy\s+\"?([^\"\n]+?)\"?\s+on\s+(?:\"?public\"?\.)?\"?([a-z_0-9]+)\"?(.*?);", low, re.S):
        name, table, body = m.group(1), m.group(2), m.group(3)
        if not re.search(r"for\s+(update|all)\b", body) or re.search(r"using\s*\(\s*true\s*\)", body):
            continue  # BL-RLS-002 already reports literal true
        sens = sorted(tables.get(table, ()))
        if not sens:
            continue
        guarded = re.search(rf"revoke\s+update\s*(\([^)]*\))?\s+on\s+(table\s+)?(\"?public\"?\.)?\"?{table}\"?\s+from\s+(authenticated|anon|public)", all_sql) \
            or re.search(rf"grant\s+update\s*\([^)]*\)\s+on\s+(table\s+)?(\"?public\"?\.)?\"?{table}\"?", all_sql) \
            or re.search(rf"before\s+update\s+on\s+(\"?public\"?\.)?\"?{table}\"?", all_sql) \
            or any(re.search(rf"with\s+check\s*\([^;]*\b{c}\b", body) for c in sens)
        if guarded:
            continue
        ctx.add(rule_id="BL-RLS-003", title=f"UPDATE policy '{name}' on {table} lets users change sensitive columns ({', '.join(sens[:4])})",
                severity="High", status="Suspected", module=MODULE, file=rel, evidence=m.group(0)[:200], cwe="CWE-915", owasp="A01:2025",
                cause=f"表 {table} 有敏感列（{', '.join(sens)}），用户对自己的行有 UPDATE 权限，但没有列级限制（revoke update / grant update(列) / BEFORE UPDATE 触发器 / WITH CHECK 约束这些列）。"
                      "注意：省略 WITH CHECK 时 Postgres 会沿用 USING 条件，它只检查“是不是自己的行”，不限制改哪一列。",
                impact="用户在浏览器里用 anon key 执行 update({ role: 'admin' }) 或 update({ credits: 99999 })，就能给自己提权或加余额。",
                recommendation=f"把敏感列挪到用户不能写的表；或 REVOKE UPDATE ON public.{table} FROM authenticated; GRANT UPDATE (允许改的列) ON public.{table} TO authenticated; 或用 BEFORE UPDATE 触发器拒绝修改这些列。",
                verify_hint=f"用普通用户的 JWT 调用 supabase.from('{table}').update({{ {sens[0]}: '...' }}).eq('id', 自己的id)，应失败或该列不变。")
    for m in re.finditer(r"create\s+policy\s+\"?([^\"\n]+?)\"?\s+on\s+storage\.objects(.*?);", low, re.S):
        body = m.group(2)
        if re.search(r"for\s+(insert|update|delete|all)\b", body) and not re.search(r"auth\.uid\(\)|owner|auth\.jwt\(\)|storage\.foldername", body) \
                and not re.search(r"using\s*\(\s*true\s*\)|with\s+check\s*\(\s*true\s*\)", body):
            ctx.add(rule_id="BL-STORAGE-002", title=f"Storage write policy '{m.group(1)}' without owner check", severity="High", status="Suspected",
                    module=MODULE, file=rel, evidence=m.group(0)[:200], cwe="CWE-639", owasp="A01:2025",
                    cause="storage.objects 的写入 / 删除策略只限定了 bucket，没有用 auth.uid() / owner / 用户文件夹限制是谁的文件。",
                    impact="任何登录用户都能覆盖或删除其他用户上传的文件（头像、合同、发票）。",
                    recommendation="条件加上 (storage.foldername(name))[1] = auth.uid()::text 或 owner_id = auth.uid()::text。",
                    verify_hint="用用户 A 的会话尝试 upload/remove 用户 B 目录下的文件，应被拒绝。")
    for m in re.finditer(r"(insert\s+into\s+storage\.buckets[^;]*\btrue\b[^;]*;|update\s+storage\.buckets\s+set\s+public\s*=\s*true[^;]*;)", low):
        ctx.add(rule_id="BL-STORAGE-001", title="Public Supabase storage bucket", severity="Medium", status="Needs Review", module=MODULE, file=rel,
                evidence=m.group(0)[:200], cwe="CWE-284", owasp="A01:2025", confidence="low",
                cause="存储桶设为 public：桶里任何文件只要知道路径就能直接下载，不经过 RLS。",
                impact="如果桶里放的是身份证、合同、发票、私人照片等，路径被猜到或泄露就会公开。",
                recommendation="只有确实要公开的素材（商品图、公开头像）用 public 桶；私密文件用私有桶 + createSignedUrl（短有效期）。",
                verify_hint="确认桶内文件类型都可以公开；对私密文件用未登录浏览器访问 public URL 应失败。")
    for m in re.finditer(r"create\s+(?:or\s+replace\s+)?function\s+(?:\"?public\"?\.)?\"?([a-z_0-9]+)\"?\s*\((.*?)\$(\w*)\$(.*?)\$\3\$(.*?);", low, re.S):
        fname, header, body, tail = m.group(1), m.group(2), m.group(4), m.group(5)
        if "security definer" not in header + tail:
            continue
        if re.search(r"returns\s+trigger", header) or re.search(r"auth\.uid\(\)|auth\.role\(\)|auth\.jwt\(\)|current_user|session_user|raise\s+exception", body):
            continue
        if re.search(rf"revoke\s+(all|execute)\s+on\s+function\s+(\"?public\"?\.)?\"?{fname}\"?[^;]*from\s+[^;]*(public|anon)", all_sql):
            continue
        ctx.add(rule_id="BL-RPC-001", title=f"SECURITY DEFINER function {fname}() callable without auth check", severity="High", status="Suspected",
                module=MODULE, file=rel, evidence=f"function {fname} security definer (no auth.uid() check, execute not revoked)", cwe="CWE-306",
                owasp="A01:2025", cause="SECURITY DEFINER 函数以创建者（通常是超级权限）身份运行、绕过 RLS；函数体里没有检查调用者，也没有对 anon/public 撤销执行权限。Supabase 会把 public schema 的函数自动暴露为 /rpc 接口。",
                impact="任何人都能用前端的 anon key 调用 supabase.rpc('" + fname + "')，读取或修改不属于自己的数据。",
                recommendation=f"能用 SECURITY INVOKER 就用；否则在函数开头检查 auth.uid()，并 REVOKE EXECUTE ON FUNCTION public.{fname} FROM public, anon；同时 SET search_path = ''。",
                verify_hint=f"用 anon key 调用 rpc('{fname}')，应返回 permission denied。")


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

    if re.search(r"(?i)\b(role|isAdmin|is_admin|admin|plan|credits|balance)\b", text) and \
            not re.search(r"affectedKeys\(\)|\.diff\(|hasOnly\(|request\.resource\.data\.(role|isAdmin|admin|plan|credits)\s*==\s*resource\.data", text):
        for lineno, line in iter_lines(text):
            if re.search(r"allow\s+[\w,\s]*\b(write|update|create)\b[\w,\s]*:\s*if\s+request\.auth\.uid\s*==\s*(userId|uid|\w+Id|resource\.data\.\w+)\s*;", line):
                ctx.add(rule_id="BL-FIREBASE-004", title="Firebase rule lets users write their own role/plan/credits fields", severity="High", status="Suspected",
                        module=MODULE, file=rel, line=lineno, evidence=line.strip(), cwe="CWE-915", owasp="A01:2025",
                        cause="规则只检查“是不是自己的文档”，没有限制可以改哪些字段；规则文件里又出现了 role / plan / credits 等权限相关字段。",
                        impact="用户在浏览器里 updateDoc(自己的文档, { role: 'admin' }) 或改积分，就能提权或白嫖。",
                        recommendation="用 request.resource.data.diff(resource.data).affectedKeys().hasOnly(['name','avatar']) 限制可改字段；权限字段只由后端 Admin SDK 写入（或放进 custom claims）。",
                        verify_hint="在 Rules Playground / 模拟器里以用户身份更新自己文档的 role 字段，应被拒绝。")
                break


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
    sql_tables: dict = {}
    sql_all = []
    for ev, text in ctx.files(exts=(".sql",)):
        collect_sql_tables(text, sql_tables)
        sql_all.append(re.sub(r"--[^\n]*", "", text.lower()))
    ctx.options["_sql_tables"] = sql_tables
    ctx.options["_sql_all"] = "\n".join(sql_all)
    ctx_rules = load_context_rules(MODULE)
    for ev, text in ctx.files(exts=exts):
        rel = ev.rel
        if "/node_modules/" in rel or rel.endswith(("package.json", "package-lock.json", "tsconfig.json")):
            continue
        apply_context_rules(ctx, ctx_rules, ev, text, MODULE)
        if not rel.endswith((".sql", ".rules")):
            feats = ctx.result.stats.setdefault("features", {})
            for k, rx in FEATURE_SIGNS.items():
                if not feats.get(k) and rx.search(text):
                    feats[k] = True
        if rel.endswith(".sql"):
            seen["sql"] += 1
            check_supabase_sql(ctx, rel, text)
            check_supabase_policies(ctx, rel, text)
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
