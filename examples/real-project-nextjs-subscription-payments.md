# Security Guardian 安全审计报告 / Security Report

- **审计目标 Target:** `vercel/nextjs-subscription-payments`
- **模式 Mode:** pre-release  ·  **时间 Time:** 2026-12-05T00:55:42Z → 2026-12-05T00:55:42Z
- **工具 Tool:** security-guardian 0.1.0
- **检测引擎 Engines:** git: /usr/bin/git sha256:eb54b535467e

## 1. 管理摘要 / Executive summary

**上线安全门禁 Release gate: INCOMPLETE** — 不完整：必要检查未完成，不能判断是否可上线

辅助评分 Advisory score: **60/100** (公式见附录 / formula in appendix)

| 严重程度 Severity | 未关闭 Open |
|---|---|
| Critical | 0 |
| High | 0 |
| Medium | 2 |
| Low | 5 |
| Informational | 0 |

验证状态 Status: 高置信度疑似 Suspected: 2, 需人工确认 Needs Review: 5

**未完成的必要检查 Incomplete required checks:**

- check 'cve-database' failed: osv-scanner not installed: known-CVE matching NOT performed. Install osv-scanner and run \`osv-scanner --offline --download-offline-databases

> 没有发现漏洞 ≠ 绝对安全。本报告只覆盖下方列出的已执行检查；静态启发式结果需要结合运行时测试确认。
> No findings does not mean secure. Only the checks listed below were performed.

### 优先修复 Fix first

1. **[Medium] SECURITY DEFINER function without fixed search\_path** — `schema.sql` (高置信度疑似)
2. **[Medium] SECURITY DEFINER function without fixed search\_path** — `supabase/migrations/20230530034630_init.sql` (高置信度疑似)
3. **[Low] No logging/audit framework detected** —  (需人工确认)
4. **[Low] RLS policy 'allow public read-only access.' on products allows everyone (true) - public read** — `schema.sql` (需人工确认)
5. **[Low] RLS policy 'allow public read-only access.' on prices allows everyone (true) - public read** — `schema.sql` (需人工确认)
6. **[Low] RLS policy 'allow public read-only access.' on products allows everyone (true) - public read** — `supabase/migrations/20230530034630_init.sql` (需人工确认)
7. **[Low] RLS policy 'allow public read-only access.' on prices allows everyone (true) - public read** — `supabase/migrations/20230530034630_init.sql` (需人工确认)

## 2. 漏洞详情 / Findings

### [Medium] SECURITY DEFINER function without fixed search\_path
- **规则 Rule:** `BL-DB-001`  ·  **状态 Status:** Suspected (高置信度疑似)  ·  **置信度 Confidence:** medium
- **位置 Location:** `schema.sql`
- **证据 Evidence:** `security definer`
- **标准 Refs:** CWE-427 A01:2025
- **原因 Cause:** Definer functions run with owner rights; a mutable search\_path allows hijacking.
- **影响 Impact:** Privilege escalation.
- **修复 Fix:** Add \`SET search\_path = ''\` and schema-qualify names; check auth.uid() inside.

### [Medium] SECURITY DEFINER function without fixed search\_path
- **规则 Rule:** `BL-DB-001`  ·  **状态 Status:** Suspected (高置信度疑似)  ·  **置信度 Confidence:** medium
- **位置 Location:** `supabase/migrations/20230530034630_init.sql`
- **证据 Evidence:** `security definer`
- **标准 Refs:** CWE-427 A01:2025
- **原因 Cause:** Definer functions run with owner rights; a mutable search\_path allows hijacking.
- **影响 Impact:** Privilege escalation.
- **修复 Fix:** Add \`SET search\_path = ''\` and schema-qualify names; check auth.uid() inside.

### [Low] No logging/audit framework detected
- **规则 Rule:** `DEPLOY-LOG-001`  ·  **状态 Status:** Needs Review (需人工确认)  ·  **置信度 Confidence:** medium
- **位置 Location:** `-`
- **证据 Evidence:** `no logger usage found`
- **标准 Refs:** CWE-778 A09:2025
- **原因 Cause:** Security events (logins, permission denials, payments) may not be recorded.
- **影响 Impact:** Breaches go unnoticed; no forensics.
- **修复 Fix:** Log auth events and admin actions with a structured logger; send to a retained store.

### [Low] RLS policy 'allow public read-only access.' on products allows everyone (true) - public read
- **规则 Rule:** `BL-RLS-002`  ·  **状态 Status:** Needs Review (需人工确认)  ·  **置信度 Confidence:** medium
- **位置 Location:** `schema.sql`
- **证据 Evidence:** `create policy "allow public read-only access." on products for select using (true);`
- **标准 Refs:** CWE-284 A01:2025
- **原因 Cause:** Policy expression is literally true. For SELECT this is often intentional (public catalog / pricing).
- **影响 Impact:** Everyone (including anonymous users with the anon key) can read every row; fine only if the whole table is meant to be public.
- **修复 Fix:** Use auth.uid() = user\_id (and a role check for admin access).

### [Low] RLS policy 'allow public read-only access.' on prices allows everyone (true) - public read
- **规则 Rule:** `BL-RLS-002`  ·  **状态 Status:** Needs Review (需人工确认)  ·  **置信度 Confidence:** medium
- **位置 Location:** `schema.sql`
- **证据 Evidence:** `create policy "allow public read-only access." on prices for select using (true);`
- **标准 Refs:** CWE-284 A01:2025
- **原因 Cause:** Policy expression is literally true. For SELECT this is often intentional (public catalog / pricing).
- **影响 Impact:** Everyone (including anonymous users with the anon key) can read every row; fine only if the whole table is meant to be public.
- **修复 Fix:** Use auth.uid() = user\_id (and a role check for admin access).

### [Low] RLS policy 'allow public read-only access.' on products allows everyone (true) - public read
- **规则 Rule:** `BL-RLS-002`  ·  **状态 Status:** Needs Review (需人工确认)  ·  **置信度 Confidence:** medium
- **位置 Location:** `supabase/migrations/20230530034630_init.sql`
- **证据 Evidence:** `create policy "allow public read-only access." on products for select using (true);`
- **标准 Refs:** CWE-284 A01:2025
- **原因 Cause:** Policy expression is literally true. For SELECT this is often intentional (public catalog / pricing).
- **影响 Impact:** Everyone (including anonymous users with the anon key) can read every row; fine only if the whole table is meant to be public.
- **修复 Fix:** Use auth.uid() = user\_id (and a role check for admin access).

### [Low] RLS policy 'allow public read-only access.' on prices allows everyone (true) - public read
- **规则 Rule:** `BL-RLS-002`  ·  **状态 Status:** Needs Review (需人工确认)  ·  **置信度 Confidence:** medium
- **位置 Location:** `supabase/migrations/20230530034630_init.sql`
- **证据 Evidence:** `create policy "allow public read-only access." on prices for select using (true);`
- **标准 Refs:** CWE-284 A01:2025
- **原因 Cause:** Policy expression is literally true. For SELECT this is often intentional (public catalog / pricing).
- **影响 Impact:** Everyone (including anonymous users with the anon key) can read every row; fine only if the whole table is meant to be public.
- **修复 Fix:** Use auth.uid() = user\_id (and a role check for admin access).

## 3. 检查覆盖 / Coverage

| 检查 Check | 模块 Module | 状态 State | 说明 Detail |
|---|---|---|---|
| secrets-files | secrets | completed | 84 text files scanned |
| git-history | secrets | completed | 1 commit(s) scanned (added lines), 0 hit(s) |
| adapter:gitleaks | secrets | skipped | gitleaks not installed - built-in secret rules were used instead |
| source-code | source_code | completed (required) | python=0 js/ts=57 |
| adapter:semgrep | source_code | skipped | semgrep not installed - built-in AST/heuristic rules only; cross-file dataflow for JS/TS not available |
| bl:auth-registration | business_logic | skipped | 用户注册 / Registration: Not Tested: requires runtime testing / human review |
| bl:auth-login | business_logic | skipped | 登录 / Login & rate limiting: Not Tested: requires runtime testing / human review |
| bl:auth-reset | business_logic | completed | 密码重置 / Password reset: static heuristic only - runtime verification with two test accounts is still required |
| bl:auth-email-verify | business_logic | skipped | 邮箱验证 / Email verification: Not Tested: requires runtime testing / human review |
| bl:auth-session | business_logic | skipped | Session / Cookie: Not Tested: requires runtime testing / human review |
| bl:auth-jwt | business_logic | completed | JWT 验证: static heuristic only - runtime verification with two test accounts is still required |
| bl:authz-admin | business_logic | skipped | 管理员功能后端校验: Not Tested: requires runtime testing / human review |
| bl:authz-idor | business_logic | skipped | 资源归属 / IDOR: Not Tested: requires runtime testing / human review |
| bl:authz-tenant | business_logic | skipped | 多租户隔离: Not Tested: requires runtime testing / human review |
| bl:authz-mass-assign | business_logic | completed | 角色/字段提升: static heuristic only - runtime verification with two test accounts is still required |
| bl:pay-amount | business_logic | completed | 支付金额由后端决定: static heuristic only - runtime verification with two test accounts is still required |
| bl:pay-webhook | business_logic | completed | Webhook 签名验证: static heuristic only - runtime verification with two test accounts is still required |
| bl:pay-idempotency | business_logic | completed | 重复支付/发货: static heuristic only - runtime verification with two test accounts is still required |
| bl:db-supabase-rls | business_logic | completed | Supabase RLS: static heuristic only - runtime verification with two test accounts is still required |
| bl:db-firebase-rules | business_logic | not_applicable | Firebase Security Rules: no matching code found |
| bl:ai-prompt-injection | business_logic | not_applicable | AI Prompt Injection 面: no matching code found |
| bl:ai-tools | business_logic | not_applicable | AI 工具权限: no matching code found |
| bl:ai-cost | business_logic | not_applicable | AI 成本/用量限制: no matching code found |
| bl:ai-rag-isolation | business_logic | not_applicable | RAG 数据隔离: no matching code found |
| business-logic | business_logic | completed (required) | {"routes": 0, "sql": 3, "firebase": 0, "payment": 12, "ai": 0} |
| dependency-manifests | dependencies | completed (required) | 2 manifest(s) |
| cve-database | dependencies | failed (required) | osv-scanner not installed: known-CVE matching NOT performed. Install osv-scanner and run \`osv-scanner --offline --download-offline-databases .\` once (this step uses the network). |
| adapter:trivy | dependencies | skipped | trivy not installed - container image CVE scanning not performed |
| deployment-config | deployment | not_applicable | 0 deployment file(s) |
| deployment-cloud-runtime | deployment | skipped | Live cloud settings (AWS IAM, Vercel env, Supabase dashboard, Cloudflare) are not queried - Guardian has no cloud credentials by design. |
| mcp-config | mcp | completed | 1 config file(s) parsed |
| mcp-tool-descriptions | mcp | skipped | Live tool descriptions were NOT fetched (Guardian never starts MCP servers). Tool-poisoning in remote/npm servers is not covered; scan their source with \`scan-skills\`/\`scan-code\` if available. |
| coverage | core | completed | all in-scope text files within limits were scanned |

## 5. 警告 / Warnings

- Running as root. Security Guardian needs no privileges; run it as a normal user.

## 剩余风险 / Residual risk

- 静态分析无法证明业务逻辑正确；IDOR/权限问题需用两个测试账号在测试环境验证。
- JS/TS 规则为单行启发式，无跨文件数据流（可选安装 Semgrep/Opengrep 增强）。
- 未安装 osv-scanner（含新鲜离线数据库）时不做已知 CVE 匹配，门禁为 INCOMPLETE。
- MCP 工具描述未在线获取（Guardian 不启动 MCP Server）。

## 附录 Appendix: 评分公式 Score formula

score = max(0, 100 - Σ weight(severity) × factor(status)) over open findings; weights Critical 25 / High 10 / Medium 4 / Low 1 / Info 0; factors Confirmed 1.0 / Suspected 0.6 / Needs Review 0.3; capped at 60 when any required check is incomplete. The score is an aid for prioritisation only, not a measure of security.

_A security gate cannot replace a professional production security assessment. No findings does not mean no vulnerabilities._
