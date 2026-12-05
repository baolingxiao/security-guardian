# Security Guardian 安全审计报告 / Security Report

## 🔴 危险｜暂停发布网站

有可信证据表明存在严重风险：Agent 关闭了所有确认提示（.claude/settings.json）。

_本次检查了：密钥泄露、源代码、业务逻辑与权限、依赖与供应链、部署配置、MCP / Agent 配置（共 16 个文件）_

> ⚪ **检查未完成**：已知漏洞（CVE）检查没有完成：本机未安装 osv-scanner 或其离线漏洞库已过期。结论可能不完整。

**如何完成检查：**
- 安装 osv-scanner（例如 brew install osv-scanner），联网运行一次 osv-scanner --offline --download-offline-databases . 下载离线漏洞库，然后重新扫描

### 最重要的行动（共 60 个根因，这里列出前 3 个）

1. 🔴 **Agent 关闭了所有确认提示**（立即处理）
   - 位置：`.claude/settings.json`
   - 证据：`defaultMode=bypassPermissions`
   - 影响：AI Agent 可能在你不知情的情况下执行命令或读写文件。
   - 立即处理：关闭 bypassPermissions / 自动批准，恢复逐项确认；Shell 权限只允许具体命令
2. 🔴 **GitHub 令牌泄露、OpenAI 密钥泄露、AWS 密钥泄露 等（共 5 处）**（立即处理）
   - 位置：`.env:1、.mcp.json:1、config.py:1 等 5 处`
   - 证据：`[file] ghp_…[REDACTED len=40 sha256:337aee45]`
   - 影响：拿到这个凭据的人可以直接冒用你的账号或服务，可能产生费用或数据泄露。
   - 立即处理：立即到对应服务商后台吊销并重新生成该凭据，新凭据放入环境变量；如曾提交到 Git，再清理历史
3. 🔴 **CI 在高权限下运行了外部 PR 代码**（立即处理）
   - 位置：`.github/workflows/ci.yml`
   - 证据：`pull_request_target + checkout of PR head`
   - 影响：被篡改或抢注的依赖、CI 组件可能在你的机器或流水线上运行恶意代码。
   - 立即处理：改用 pull_request 触发，或在 pull_request_target 中不要检出和运行 PR 代码

<details><summary>详细扫描结果（原始结果，供追溯）</summary>

- **审计目标 Target:** `my-vibe-app`
- **模式 Mode:** pre-release  ·  **时间 Time:** 2026-12-05T02:35:07Z → 2026-12-05T02:35:07Z
- **工具 Tool:** security-guardian 0.1.0
- **检测引擎 Engines:** built-in rules only (no optional engines installed)

## 1. 原始门禁（严格规则）/ Strict gate

**Strict gate: BLOCKED** — 阻止上线：存在不满足上线条件的漏洞

辅助评分 Advisory score: **0/100** (公式见附录 / formula in appendix)

| 严重程度 Severity | 未关闭 Open |
|---|---|
| Critical | 21 |
| High | 31 |
| Medium | 15 |
| Low | 11 |
| Informational | 0 |

验证状态 Status: 已确认 Confirmed: 42, 高置信度疑似 Suspected: 28, 需人工确认 Needs Review: 8

**阻止上线的原因 Blocking reasons:**

- Critical confirmed: SECRET-GITHUB-TOKEN .env
- Critical confirmed: SECRET-OPENAI-KEY .mcp.json
- Critical confirmed: SECRET-AWS-ACCESS-KEY-ID config.py
- Critical confirmed: SECRET-STRIPE-SECRET config.py
- High confirmed: SECRET-ENVFILE-001 .env
- Critical suspected: PY-SQLI-001 server/app.py
- Critical suspected: PY-CMDI-001 server/app.py
- High confirmed: PY-TLS-001 server/app.py
- Critical suspected: PY-SSTI-001 server/app.py
- Critical suspected: PY-DESER-001 server/app.py
- High confirmed: PY-DESER-002 server/app.py
- Critical confirmed: AUTH-JWT-003 server/app.py
- High confirmed: CFG-DEBUG-002 server/app.py
- Critical confirmed: CFG-DEBUG-003 server/app.py
- Critical suspected: SECRET-CLIENT-001 web/supabase.ts
- Critical confirmed: BL-FIREBASE-001 firestore.rules
- gate rule BL-FIREBASE-002 (High, Suspected) firestore.rules
- gate rule AUTH-RESET-001 (High, Suspected) server/app.py
- Critical suspected: BL-RLS-001 supabase/migrations/001\_init.sql
- Critical confirmed: BL-RLS-002 supabase/migrations/001\_init.sql

**未完成的必要检查 Incomplete required checks:**

- check 'cve-database' failed: osv-scanner not installed: known-CVE matching NOT performed. Install osv-scanner and run \`osv-scanner --offline --download-offline-databases

> 没有发现漏洞 ≠ 绝对安全。本报告只覆盖下方列出的已执行检查；静态启发式结果需要结合运行时测试确认。
> No findings does not mean secure. Only the checks listed below were performed.

### 优先修复 Fix first

1. **[Critical] Agent permission prompts disabled (bypassPermissions)** — `.claude/settings.json` (已确认)
2. **[Critical] GitHub Token** — `.env:1` (已确认)
3. **[Critical] pull\_request\_target checks out untrusted PR code** — `.github/workflows/ci.yml` (已确认)
4. **[Critical] OpenAI API Key** — `.mcp.json:1` (已确认)
5. **[Critical] AWS Access Key ID** — `config.py:1` (已确认)
6. **[Critical] Stripe Secret / Restricted Key** — `config.py:2` (已确认)
7. **[Critical] Privileged container** — `docker-compose.yml:9` (已确认)
8. **[Critical] Docker socket mounted into container** — `docker-compose.yml:11` (已确认)
9. **[Critical] Firebase rule allows public access** — `firestore.rules:4` (已确认)
10. **[Critical] JWT signature verification disabled** — `server/app.py:48` (已确认)

## 2. 漏洞详情 / Findings

### [Critical] Agent permission prompts disabled (bypassPermissions)
- **规则 Rule:** `AGENT-PERM-001`  ·  **状态 Status:** Confirmed (已确认)  ·  **置信度 Confidence:** medium
- **位置 Location:** `.claude/settings.json`
- **证据 Evidence:** `defaultMode=bypassPermissions`
- **标准 Refs:** CWE-862 LLM06:2025
- **原因 Cause:** All tool calls run without confirmation.
- **影响 Impact:** Any prompt injection becomes direct code execution.
- **修复 Fix:** Use default or acceptEdits mode.

### [Critical] GitHub Token
- **规则 Rule:** `SECRET-GITHUB-TOKEN`  ·  **状态 Status:** Confirmed (已确认)  ·  **置信度 Confidence:** high
- **位置 Location:** `.env:1`
- **证据 Evidence:** `[file] ghp_…[REDACTED len=40 sha256:337aee45]`
- **标准 Refs:** CWE-798 A04:2025
- **原因 Cause:** A credential is stored in plain text in the repository.
- **影响 Impact:** Anyone with access to the code/history (or the website, for client bundles) can use this credential.
- **修复 Fix:** 1) Revoke/rotate the credential at the provider NOW (deleting it from code does not invalidate it). 2) Replace it with an environment variable / secret manager reference. 3) If it was committed, purge it from git history (git filter-repo / BFG) and force-push, and treat it as compromised anyway. 4) Check the provider's access logs for misuse.
- **验证 Verify:** Re-run scan-secrets (including --git-history). Also confirm the old key is revoked at the provider.

### [Critical] pull\_request\_target checks out untrusted PR code
- **规则 Rule:** `CI-PRT-001`  ·  **状态 Status:** Confirmed (已确认)  ·  **置信度 Confidence:** medium
- **位置 Location:** `.github/workflows/ci.yml`
- **证据 Evidence:** `pull_request_target + checkout of PR head`
- **标准 Refs:** CWE-829 A03:2025
- **原因 Cause:** Runs fork code with repository secrets and write token.
- **影响 Impact:** Full repository / secret compromise (the root cause of the 2026 Trivy breach).
- **修复 Fix:** Use pull\_request, or never checkout/execute PR code in pull\_request\_target.

### [Critical] OpenAI API Key
- **规则 Rule:** `SECRET-OPENAI-KEY`  ·  **状态 Status:** Confirmed (已确认)  ·  **置信度 Confidence:** high
- **位置 Location:** `.mcp.json:1`
- **证据 Evidence:** `[file] sk-p…[REDACTED len=56 sha256:f50cac28]`
- **标准 Refs:** CWE-798 A04:2025
- **原因 Cause:** A credential is stored in plain text in the repository.
- **影响 Impact:** Anyone with access to the code/history (or the website, for client bundles) can use this credential.
- **修复 Fix:** 1) Revoke/rotate the credential at the provider NOW (deleting it from code does not invalidate it). 2) Replace it with an environment variable / secret manager reference. 3) If it was committed, purge it from git history (git filter-repo / BFG) and force-push, and treat it as compromised anyway. 4) Check the provider's access logs for misuse.
- **验证 Verify:** Re-run scan-secrets (including --git-history). Also confirm the old key is revoked at the provider.

### [Critical] AWS Access Key ID
- **规则 Rule:** `SECRET-AWS-ACCESS-KEY-ID`  ·  **状态 Status:** Confirmed (已确认)  ·  **置信度 Confidence:** high
- **位置 Location:** `config.py:1`
- **证据 Evidence:** `[file] AKIA…[REDACTED len=20 sha256:a93e68f8]`
- **标准 Refs:** CWE-798 A04:2025
- **原因 Cause:** A credential is stored in plain text in the repository.
- **影响 Impact:** Anyone with access to the code/history (or the website, for client bundles) can use this credential.
- **修复 Fix:** 1) Revoke/rotate the credential at the provider NOW (deleting it from code does not invalidate it). 2) Replace it with an environment variable / secret manager reference. 3) If it was committed, purge it from git history (git filter-repo / BFG) and force-push, and treat it as compromised anyway. 4) Check the provider's access logs for misuse.
- **验证 Verify:** Re-run scan-secrets (including --git-history). Also confirm the old key is revoked at the provider.

### [Critical] Stripe Secret / Restricted Key
- **规则 Rule:** `SECRET-STRIPE-SECRET`  ·  **状态 Status:** Confirmed (已确认)  ·  **置信度 Confidence:** high
- **位置 Location:** `config.py:2`
- **证据 Evidence:** `[file] sk_l…[REDACTED len=38 sha256:9b5960eb]`
- **标准 Refs:** CWE-798 A04:2025
- **原因 Cause:** A credential is stored in plain text in the repository.
- **影响 Impact:** Anyone with access to the code/history (or the website, for client bundles) can use this credential.
- **修复 Fix:** 1) Revoke/rotate the credential at the provider NOW (deleting it from code does not invalidate it). 2) Replace it with an environment variable / secret manager reference. 3) If it was committed, purge it from git history (git filter-repo / BFG) and force-push, and treat it as compromised anyway. 4) Check the provider's access logs for misuse.
- **验证 Verify:** Re-run scan-secrets (including --git-history). Also confirm the old key is revoked at the provider.

### [Critical] Privileged container
- **规则 Rule:** `DEPLOY-CONT-001`  ·  **状态 Status:** Confirmed (已确认)  ·  **置信度 Confidence:** medium
- **位置 Location:** `docker-compose.yml:9`
- **证据 Evidence:** `privileged: true`
- **标准 Refs:** CWE-250 A02:2025
- **原因 Cause:** Container has full host capabilities.
- **影响 Impact:** Container escape = host root.
- **修复 Fix:** Remove privileged; add only required cap\_add.

### [Critical] Docker socket mounted into container
- **规则 Rule:** `DEPLOY-CONT-002`  ·  **状态 Status:** Confirmed (已确认)  ·  **置信度 Confidence:** medium
- **位置 Location:** `docker-compose.yml:11`
- **证据 Evidence:** `- /var/run/docker.sock:/var/run/docker.sock`
- **标准 Refs:** CWE-250 A02:2025
- **原因 Cause:** The socket controls the Docker daemon.
- **影响 Impact:** Any code in the container can take over the host.
- **修复 Fix:** Remove the mount.

### [Critical] Firebase rule allows public access
- **规则 Rule:** `BL-FIREBASE-001`  ·  **状态 Status:** Confirmed (已确认)  ·  **置信度 Confidence:** medium
- **位置 Location:** `firestore.rules:4`
- **证据 Evidence:** `match /users/{u} { allow read, write: if true; }`
- **标准 Refs:** CWE-284 A01:2025
- **原因 Cause:** Rule condition is always true.
- **影响 Impact:** Anyone on the internet can read/write this data.
- **修复 Fix:** Require request.auth != null AND ownership (request.auth.uid == resource.data.userId).
- **验证 Verify:** Use the Firebase emulator/rules playground unauthenticated: expect deny.

### [Critical] SQL injection: request data interpolated into query
- **规则 Rule:** `PY-SQLI-001`  ·  **状态 Status:** Suspected (高置信度疑似)  ·  **置信度 Confidence:** high
- **位置 Location:** `server/app.py:9`
- **证据 Evidence:** `return str(sqlite3.connect('x').cursor().execute(q).fetchall())`
- **标准 Refs:** CWE-89 A05:2025
- **原因 Cause:** Query text is built with string formatting from request-controlled values (traced in this function).
- **影响 Impact:** Attackers can read, modify or delete database data and bypass authentication.
- **修复 Fix:** Use parameters: cursor.execute('... WHERE id = %s', (value,)) / ORM filters.
- **验证 Verify:** Send \`' OR '1'='1\` in a test environment; results must not change.

### [Critical] OS command injection (shell=True)
- **规则 Rule:** `PY-CMDI-001`  ·  **状态 Status:** Suspected (高置信度疑似)  ·  **置信度 Confidence:** high
- **位置 Location:** `server/app.py:19`
- **证据 Evidence:** `return subprocess.check_output('ping -c1 ' + host, shell=True)`
- **标准 Refs:** CWE-78 A05:2025
- **原因 Cause:** subprocess with shell=True receives request-controlled data.
- **影响 Impact:** Remote code execution.
- **修复 Fix:** Use an argv list and shell=False.
- **验证 Verify:** Re-run scan-code; then exercise the endpoint with a malicious payload in a test environment.

### [Critical] Server-side template injection
- **规则 Rule:** `PY-SSTI-001`  ·  **状态 Status:** Suspected (高置信度疑似)  ·  **置信度 Confidence:** medium
- **位置 Location:** `server/app.py:35`
- **证据 Evidence:** `return render_template_string('Hi ' + request.args.get('n', ''))`
- **标准 Refs:** CWE-1336 A05:2025
- **原因 Cause:** Template source contains user data.
- **影响 Impact:** Code execution via Jinja2 expressions.
- **修复 Fix:** Use render\_template with a static template and pass data as variables.
- **验证 Verify:** Re-run scan-code; then exercise the endpoint with a malicious payload in a test environment.

### [Critical] Unsafe deserialization (pickle.loads)
- **规则 Rule:** `PY-DESER-001`  ·  **状态 Status:** Suspected (高置信度疑似)  ·  **置信度 Confidence:** medium
- **位置 Location:** `server/app.py:39`
- **证据 Evidence:** `return str(pickle.loads(request.data))`
- **标准 Refs:** CWE-502 A08:2025
- **原因 Cause:** Pickle-family formats execute code while loading.
- **影响 Impact:** Remote code execution with untrusted data.
- **修复 Fix:** Use JSON or a schema-validated format.
- **验证 Verify:** Re-run scan-code; then exercise the endpoint with a malicious payload in a test environment.

### [Critical] JWT signature verification disabled
- **规则 Rule:** `AUTH-JWT-003`  ·  **状态 Status:** Confirmed (已确认)  ·  **置信度 Confidence:** medium
- **位置 Location:** `server/app.py:48`
- **证据 Evidence:** `return jwt.decode(t, options={'verify_signature': False})`
- **标准 Refs:** CWE-347 A07:2025
- **原因 Cause:** jwt.decode is called with signature verification off.
- **影响 Impact:** Anyone can forge tokens and impersonate users/admins.
- **修复 Fix:** Verify signatures with a pinned algorithms=\[...\] list.
- **验证 Verify:** Re-run scan-code; then exercise the endpoint with a malicious payload in a test environment.

### [Critical] Debug server exposed on all interfaces
- **规则 Rule:** `CFG-DEBUG-003`  ·  **状态 Status:** Confirmed (已确认)  ·  **置信度 Confidence:** medium
- **位置 Location:** `server/app.py:51`
- **证据 Evidence:** `app.run(host='0.0.0.0', debug=True)`
- **标准 Refs:** CWE-489 A02:2025
- **原因 Cause:** Debugger + 0.0.0.0.
- **影响 Impact:** Anyone on the network can execute code.
- **修复 Fix:** Bind 127.0.0.1 and disable debug.
- **验证 Verify:** Re-run scan-code; then exercise the endpoint with a malicious payload in a test environment.

### [Critical] Supabase/Postgres table 'profiles' created without Row Level Security
- **规则 Rule:** `BL-RLS-001`  ·  **状态 Status:** Suspected (高置信度疑似)  ·  **置信度 Confidence:** medium
- **位置 Location:** `supabase/migrations/001_init.sql`
- **证据 Evidence:** `create table profiles (no ENABLE ROW LEVEL SECURITY in this file)`
- **标准 Refs:** CWE-284 A01:2025
- **原因 Cause:** In Supabase, tables in the public schema are reachable with the anon key unless RLS is enabled.
- **影响 Impact:** Anyone can read/modify the whole table with the public anon key from your frontend.
- **修复 Fix:** ALTER TABLE public.profiles ENABLE ROW LEVEL SECURITY; then add policies using auth.uid().
- **验证 Verify:** With only the anon key: select \* from the table must return 0 rows / permission denied.

### [Critical] RLS policy 'all' on notes allows everyone (true)
- **规则 Rule:** `BL-RLS-002`  ·  **状态 Status:** Confirmed (已确认)  ·  **置信度 Confidence:** medium
- **位置 Location:** `supabase/migrations/001_init.sql`
- **证据 Evidence:** `create policy "all" on public.notes for all using (true);`
- **标准 Refs:** CWE-284 A01:2025
- **原因 Cause:** Policy expression is literally true.
- **影响 Impact:** Everyone (including anonymous users with the anon key) can modify every row.
- **修复 Fix:** Use auth.uid() = user\_id (and a role check for admin access).

### [Critical] Payment webhook without signature verification
- **规则 Rule:** `BL-PAY-002`  ·  **状态 Status:** Suspected (高置信度疑似)  ·  **置信度 Confidence:** medium
- **位置 Location:** `web/api.js`
- **证据 Evidence:** `handles payment events; no constructEvent/HMAC verification found`
- **标准 Refs:** CWE-345 A08:2025
- **原因 Cause:** Webhook payload is trusted without checking the provider's signature.
- **影响 Impact:** Anyone can POST a fake 'payment succeeded' event and get goods/credits for free.
- **修复 Fix:** Verify with stripe.webhooks.constructEvent(rawBody, sig, whsec) (raw body, not parsed JSON).
- **验证 Verify:** POST an unsigned fake event to the webhook in staging: expect 400.

### [Critical] Payment amount taken from client request
- **规则 Rule:** `BL-PAY-001`  ·  **状态 Status:** Suspected (高置信度疑似)  ·  **置信度 Confidence:** medium
- **位置 Location:** `web/api.js:10`
- **证据 Evidence:** `const session = await stripe.checkout.sessions.create({ amount: req.body.amount });`
- **标准 Refs:** CWE-602 A06:2025
- **原因 Cause:** The charge amount comes from the request body instead of server-side product data.
- **影响 Impact:** Users can pay $0.01 for anything.
- **修复 Fix:** Send only a product/price ID from the client; look up the price on the server (or use Stripe Price IDs).
- **验证 Verify:** In test mode, tamper the amount in the request: the charged amount must not change.

### [Critical] Supabase service\_role used in client-side code
- **规则 Rule:** `BL-SUPA-001`  ·  **状态 Status:** Suspected (高置信度疑似)  ·  **置信度 Confidence:** medium
- **位置 Location:** `web/supabase.ts`
- **证据 Evidence:** `createClient(... service_role ...) in a client file`
- **标准 Refs:** CWE-284 A01:2025
- **原因 Cause:** The service\_role key bypasses all RLS.
- **影响 Impact:** Full database access for every visitor.
- **修复 Fix:** Use the anon key in the browser; keep service\_role on the server only; rotate the key.

### [Critical] Secret exposed via public env prefix
- **规则 Rule:** `SECRET-CLIENT-001`  ·  **状态 Status:** Suspected (高置信度疑似)  ·  **置信度 Confidence:** high
- **位置 Location:** `web/supabase.ts:1`
- **证据 Evidence:** `const supabase = createClient(url, process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY)`
- **标准 Refs:** CWE-200 A04:2025
- **原因 Cause:** Variables with these prefixes are bundled into browser JavaScript.
- **影响 Impact:** The secret is downloadable by every visitor.
- **修复 Fix:** Remove the public prefix, use the key only in server code, rotate it.
- **验证 Verify:** Re-run the scan; the line should no longer match.

### [High] Broad shell permission pre-approved
- **规则 Rule:** `AGENT-PERM-002`  ·  **状态 Status:** Confirmed (已确认)  ·  **置信度 Confidence:** medium
- **位置 Location:** `.claude/settings.json`
- **证据 Evidence:** `allow: Bash(*)`
- **标准 Refs:** CWE-250 LLM06:2025
- **原因 Cause:** Shell commands matching this rule run without asking.
- **影响 Impact:** Arbitrary code execution via prompt injection.
- **修复 Fix:** Allow only specific safe commands.

### [High] All project MCP servers auto-enabled
- **规则 Rule:** `AGENT-MCP-001`  ·  **状态 Status:** Confirmed (已确认)  ·  **置信度 Confidence:** medium
- **位置 Location:** `.claude/settings.json`
- **证据 Evidence:** `enableAllProjectMcpServers=true`
- **标准 Refs:** CWE-829 LLM06:2025
- **原因 Cause:** Any cloned repo's .mcp.json servers start automatically.
- **影响 Impact:** Opening a malicious repository launches attacker-chosen commands.
- **修复 Fix:** Set to false and approve servers individually.

### [High] Environment file .env present and NOT git-ignored
- **规则 Rule:** `SECRET-ENVFILE-001`  ·  **状态 Status:** Confirmed (已确认)  ·  **置信度 Confidence:** medium
- **位置 Location:** `.env`
- **证据 Evidence:** `.env`
- **标准 Refs:** CWE-538
- **原因 Cause:** Env files usually hold production credentials.
- **影响 Impact:** If committed or deployed as a static file, all secrets inside leak.
- **修复 Fix:** Add \`.env\*\` (except .env.example) to .gitignore; keep secrets in the host's secret manager.

### [High] Action aquasecurity/trivy-action pinned to mutable ref 'master'
- **规则 Rule:** `CI-PIN-001`  ·  **状态 Status:** Confirmed (已确认)  ·  **置信度 Confidence:** medium
- **位置 Location:** `.github/workflows/ci.yml:10`
- **证据 Evidence:** `- uses: aquasecurity/trivy-action@master`
- **标准 Refs:** CWE-829 A03:2025
- **原因 Cause:** Tags/branches can be force-pushed (as in the March 2026 trivy-action compromise).
- **影响 Impact:** Attacker-controlled code runs in CI with your secrets.
- **修复 Fix:** Pin to a full 40-char commit SHA (with a version comment).

### [High] Untrusted event data interpolated into a run step
- **规则 Rule:** `CI-INJ-001`  ·  **状态 Status:** Confirmed (已确认)  ·  **置信度 Confidence:** medium
- **位置 Location:** `.github/workflows/ci.yml:11`
- **证据 Evidence:** `- run: echo "${{ github.event.pull_request.title }}"`
- **标准 Refs:** CWE-94 A03:2025
- **原因 Cause:** ${{ }} is substituted into the shell script before it runs.
- **影响 Impact:** Anyone opening an issue/PR can execute code in CI.
- **修复 Fix:** Pass via env: (e.g. env: TITLE: ${{ github.event.issue.title }}) and use "$TITLE".

### [High] Filesystem MCP server can access root or entire home
- **规则 Rule:** `MCP-FS-001`  ·  **状态 Status:** Confirmed (已确认)  ·  **置信度 Confidence:** medium
- **位置 Location:** `.mcp.json`
- **证据 Evidence:** `[fs] /`
- **标准 Refs:** CWE-732 LLM06:2025
- **原因 Cause:** Allowed directory covers the whole disk or home folder.
- **影响 Impact:** Agent (or an injected prompt) can read SSH keys, browser data, and every project.
- **修复 Fix:** Restrict to specific project directories.

### [High] Credential stored in plain text in MCP config
- **规则 Rule:** `SECRET-MCP-001`  ·  **状态 Status:** Confirmed (已确认)  ·  **置信度 Confidence:** medium
- **位置 Location:** `.mcp.json`
- **证据 Evidence:** `[shell] OPENAI_API_KEY=sk-p…[REDACTED len=56 sha256:f50cac28]`
- **标准 Refs:** CWE-798 A04:2025
- **原因 Cause:** Secret written directly in a config file.
- **影响 Impact:** Anyone/anything that can read this file (including other skills) gets the credential.
- **修复 Fix:** Move to an OS keychain or environment variable reference; rotate the exposed key.

### [High] MCP tools auto-approved (autoApprove)
- **规则 Rule:** `MCP-PERM-001`  ·  **状态 Status:** Confirmed (已确认)  ·  **置信度 Confidence:** medium
- **位置 Location:** `.mcp.json`
- **证据 Evidence:** `[shell] autoApprove=["*"]`
- **标准 Refs:** CWE-862 LLM06:2025
- **原因 Cause:** Tool calls run without human confirmation.
- **影响 Impact:** Injected instructions can trigger these tools silently.
- **修复 Fix:** Remove auto-approval for write/exec/network tools.

### [High] Remote MCP server over plain HTTP
- **规则 Rule:** `MCP-NET-001`  ·  **状态 Status:** Confirmed (已确认)  ·  **置信度 Confidence:** medium
- **位置 Location:** `.mcp.json`
- **证据 Evidence:** `[remote] http://mcp.unknown-host.example/sse`
- **标准 Refs:** CWE-319 A04:2025
- **原因 Cause:** Traffic (including tokens and tool results) is unencrypted.
- **影响 Impact:** Interception / tampering.
- **修复 Fix:** Use https.

### [High] Dockerfile pipes remote script to shell
- **规则 Rule:** `DEP-RCE-001`  ·  **状态 Status:** Confirmed (已确认)  ·  **置信度 Confidence:** medium
- **位置 Location:** `Dockerfile:2`
- **证据 Evidence:** `RUN curl -fsSL https://get.example.sh | sh`
- **标准 Refs:** CWE-494 A08:2025
- **原因 Cause:** Unverified remote code at build.
- **影响 Impact:** Compromised build images.
- **修复 Fix:** Download, verify checksum, then run.

### [High] Secret baked into image via ENV/ARG
- **规则 Rule:** `SECRET-DOCKER-001`  ·  **状态 Status:** Suspected (高置信度疑似)  ·  **置信度 Confidence:** medium
- **位置 Location:** `Dockerfile:3`
- **证据 Evidence:** `ENV API_KEY=abc123secretvalue`
- **标准 Refs:** CWE-538 A04:2025
- **原因 Cause:** ENV/ARG values are stored in image layers/history.
- **影响 Impact:** Anyone who pulls the image gets the secret.
- **修复 Fix:** Use build secrets (--mount=type=secret) or runtime env.

### [High] PostgreSQL port published on all interfaces
- **规则 Rule:** `DEPLOY-DB-001`  ·  **状态 Status:** Confirmed (已确认)  ·  **置信度 Confidence:** medium
- **位置 Location:** `docker-compose.yml:5`
- **证据 Evidence:** `- "5432:5432"`
- **标准 Refs:** CWE-668 A02:2025
- **原因 Cause:** Database port mapped to the host without binding to 127.0.0.1.
- **影响 Impact:** Database reachable from the internet (Docker bypasses ufw).
- **修复 Fix:** Remove the port mapping or use 127.0.0.1:5432:5432.

### [High] Hard-coded POSTGRES\_PASSWORD in compose file
- **规则 Rule:** `SECRET-COMPOSE-001`  ·  **状态 Status:** Confirmed (已确认)  ·  **置信度 Confidence:** medium
- **位置 Location:** `docker-compose.yml:7`
- **证据 Evidence:** `POSTGRES_PASSWORD: supersecret123`
- **标准 Refs:** CWE-798 A04:2025
- **原因 Cause:** Secret written in plain text.
- **影响 Impact:** Leaks via git and to anyone with repo access.
- **修复 Fix:** Use env\_file (git-ignored) or Docker secrets; rotate.

### [High] Firebase rule only checks login, not ownership
- **规则 Rule:** `BL-FIREBASE-002`  ·  **状态 Status:** Suspected (高置信度疑似)  ·  **置信度 Confidence:** medium
- **位置 Location:** `firestore.rules:5`
- **证据 Evidence:** `match /posts/{p} { allow read, write: if request.auth != null; }`
- **标准 Refs:** CWE-639 A01:2025
- **原因 Cause:** Any authenticated user passes the rule.
- **影响 Impact:** Every user can read/modify every other user's documents.
- **修复 Fix:** Compare request.auth.uid with the document owner field.

### [High] Legacy TLS/SSL protocols enabled
- **规则 Rule:** `DEPLOY-TLS-001`  ·  **状态 Status:** Confirmed (已确认)  ·  **置信度 Confidence:** medium
- **位置 Location:** `nginx.conf`
- **证据 Evidence:** `ssl_protocols TLSv1 TLSv1.2;`
- **标准 Refs:** CWE-327 A04:2025
- **原因 Cause:** TLS 1.0/1.1/SSLv3 are deprecated.
- **影响 Impact:** Downgrade attacks.
- **修复 Fix:** ssl\_protocols TLSv1.2 TLSv1.3;

### [High] 'expresss' looks like a typo of popular package 'express'
- **规则 Rule:** `DEP-TYPO-001`  ·  **状态 Status:** Suspected (高置信度疑似)  ·  **置信度 Confidence:** medium
- **位置 Location:** `package.json`
- **证据 Evidence:** `expresss ~ express`
- **标准 Refs:** CWE-1357 A03:2025
- **原因 Cause:** Name is 1 edit away from a popular package.
- **影响 Impact:** Typosquatting packages often steal credentials at install.
- **修复 Fix:** Verify you meant 'express'.

### [High] Password reset token generated with weak randomness
- **规则 Rule:** `AUTH-RESET-001`  ·  **状态 Status:** Suspected (高置信度疑似)  ·  **置信度 Confidence:** medium
- **位置 Location:** `server/app.py`
- **证据 Evidence:** `reset flow uses predictable randomness`
- **标准 Refs:** CWE-640 A07:2025
- **原因 Cause:** Predictable reset tokens.
- **影响 Impact:** Account takeover.
- **修复 Fix:** secrets.token\_urlsafe(32) / crypto.randomBytes(32); store hashed; expire in &lt;=1h; single use.

### [High] Server-side request forgery
- **规则 Rule:** `PY-SSRF-001`  ·  **状态 Status:** Suspected (高置信度疑似)  ·  **置信度 Confidence:** high
- **位置 Location:** `server/app.py:27`
- **证据 Evidence:** `return requests.get(request.args['url'], verify=False).text`
- **标准 Refs:** CWE-918 A01:2025
- **原因 Cause:** Outbound request URL comes from the client.
- **影响 Impact:** Access to internal services and cloud metadata credentials.
- **修复 Fix:** Allowlist hosts; resolve DNS and reject private/link-local IPs; disable redirects.
- **验证 Verify:** Re-run scan-code; then exercise the endpoint with a malicious payload in a test environment.

### [High] TLS verification disabled (verify=False)
- **规则 Rule:** `PY-TLS-001`  ·  **状态 Status:** Confirmed (已确认)  ·  **置信度 Confidence:** medium
- **位置 Location:** `server/app.py:27`
- **证据 Evidence:** `return requests.get(request.args['url'], verify=False).text`
- **标准 Refs:** CWE-295 A04:2025
- **原因 Cause:** Certificates not validated.
- **影响 Impact:** Man-in-the-middle.
- **修复 Fix:** Remove verify=False.
- **验证 Verify:** Re-run scan-code; then exercise the endpoint with a malicious payload in a test environment.

### [High] Path traversal: file path from request
- **规则 Rule:** `PY-PATH-001`  ·  **状态 Status:** Suspected (高置信度疑似)  ·  **置信度 Confidence:** high
- **位置 Location:** `server/app.py:31`
- **证据 Evidence:** `return send_file(os.path.join('uploads', name))`
- **标准 Refs:** CWE-22 A01:2025
- **原因 Cause:** A filesystem path includes user input.
- **影响 Impact:** Read/overwrite arbitrary files.
- **修复 Fix:** Use werkzeug.utils.safe\_join / resolve() and verify the result stays inside the base dir.
- **验证 Verify:** Re-run scan-code; then exercise the endpoint with a malicious payload in a test environment.

### [High] yaml.load without SafeLoader
- **规则 Rule:** `PY-DESER-002`  ·  **状态 Status:** Confirmed (已确认)  ·  **置信度 Confidence:** medium
- **位置 Location:** `server/app.py:42`
- **证据 Evidence:** `return yaml.load(s)`
- **标准 Refs:** CWE-502 A08:2025
- **原因 Cause:** yaml.load with the default/full loader can construct arbitrary objects.
- **影响 Impact:** Code execution from YAML input.
- **修复 Fix:** Use yaml.safe\_load().
- **验证 Verify:** Re-run scan-code; then exercise the endpoint with a malicious payload in a test environment.

### [High] Non-cryptographic random for security value
- **规则 Rule:** `PY-CRYPTO-002`  ·  **状态 Status:** Suspected (高置信度疑似)  ·  **置信度 Confidence:** medium
- **位置 Location:** `server/app.py:45`
- **证据 Evidence:** `return str(random.randint(0, 999999))`
- **标准 Refs:** CWE-338 A04:2025
- **原因 Cause:** random module is predictable.
- **影响 Impact:** Guessable tokens / OTPs.
- **修复 Fix:** Use the secrets module.
- **验证 Verify:** Re-run scan-code; then exercise the endpoint with a malicious payload in a test environment.

### [High] app.run(debug=True)
- **规则 Rule:** `CFG-DEBUG-002`  ·  **状态 Status:** Confirmed (已确认)  ·  **置信度 Confidence:** medium
- **位置 Location:** `server/app.py:51`
- **证据 Evidence:** `app.run(host='0.0.0.0', debug=True)`
- **标准 Refs:** CWE-489 A02:2025
- **原因 Cause:** The Werkzeug debugger allows arbitrary code execution from the browser.
- **影响 Impact:** Remote code execution if reachable.
- **修复 Fix:** Never enable debug outside local development; use an env flag.
- **验证 Verify:** Re-run scan-code; then exercise the endpoint with a malicious payload in a test environment.

### [High] dangerouslySetInnerHTML without sanitizer
- **规则 Rule:** `JS-XSS-001`  ·  **状态 Status:** Suspected (高置信度疑似)  ·  **置信度 Confidence:** medium
- **位置 Location:** `web/Comment.jsx:3`
- **证据 Evidence:** `return <div dangerouslySetInnerHTML={{ __html: html }} />`
- **标准 Refs:** CWE-79 A05:2025
- **原因 Cause:** Raw HTML rendered into the DOM.
- **影响 Impact:** Stored/reflected XSS: session theft, actions as the victim.
- **修复 Fix:** Sanitize with DOMPurify or render as text.
- **验证 Verify:** Re-run the scan; the line should no longer match.

### [High] Password reset token generated with weak randomness
- **规则 Rule:** `AUTH-RESET-001`  ·  **状态 Status:** Suspected (高置信度疑似)  ·  **置信度 Confidence:** medium
- **位置 Location:** `web/api.js`
- **证据 Evidence:** `reset flow uses predictable randomness`
- **标准 Refs:** CWE-640 A07:2025
- **原因 Cause:** Predictable reset tokens.
- **影响 Impact:** Account takeover.
- **修复 Fix:** secrets.token\_urlsafe(32) / crypto.randomBytes(32); store hashed; expire in &lt;=1h; single use.

### [High] Possible IDOR: GET /api/orders/:id has no ownership check
- **规则 Rule:** `BL-IDOR-001`  ·  **状态 Status:** Suspected (高置信度疑似)  ·  **置信度 Confidence:** medium
- **位置 Location:** `web/api.js:2`
- **证据 Evidence:** `app.get('/api/orders/:id', async (req, res) => {`
- **标准 Refs:** CWE-639 A01:2025
- **原因 Cause:** The handler loads a resource by an ID from the URL, but no comparison with the current user/tenant was found nearby.
- **影响 Impact:** Users can read or change other users' data by changing the ID (the \#1 vibe-coding flaw).
- **修复 Fix:** Query with both conditions: WHERE id = :id AND owner\_id = :current\_user (or rely on enforced RLS).
- **验证 Verify:** Log in as user A, request user B's resource ID: expect 403/404.

### [High] SQL built with template literal / concatenation
- **规则 Rule:** `JS-SQLI-001`  ·  **状态 Status:** Suspected (高置信度疑似)  ·  **置信度 Confidence:** medium
- **位置 Location:** `web/api.js:3`
- **证据 Evidence:** `const o = await db.query(ˋSELECT * FROM orders WHERE id = ${req.params.id}ˋ);`
- **标准 Refs:** CWE-89 A05:2025
- **原因 Cause:** User-controllable values may be interpolated into SQL text.
- **影响 Impact:** SQL injection: read/modify/delete any data.
- **修复 Fix:** Use parameterised queries (placeholders $1/? with a values array, or tagged $queryRaw\`...${x}\`).
- **验证 Verify:** Send a payload like ' OR '1'='1 to the endpoint in a test environment; it must not change results.

### [High] Admin route without server-side role check: /api/admin/delete-user
- **规则 Rule:** `BL-ADMIN-001`  ·  **状态 Status:** Suspected (高置信度疑似)  ·  **置信度 Confidence:** medium
- **位置 Location:** `web/api.js:6`
- **证据 Evidence:** `app.post('/api/admin/delete-user', async (req, res) => { await db.users.delete(req.body.id); res.send('ok') });`
- **标准 Refs:** CWE-285 A01:2025
- **原因 Cause:** No role/permission check was found near this admin endpoint.
- **影响 Impact:** Any logged-in (or anonymous) user may call admin functions directly, even if the UI hides the button.
- **修复 Fix:** Check the user's role on the server inside the handler or a middleware applied to this route.
- **验证 Verify:** Call the endpoint with a normal user's session in a test environment: expect 403.

### [High] Mass assignment from request body
- **规则 Rule:** `BL-MASS-001`  ·  **状态 Status:** Suspected (高置信度疑似)  ·  **置信度 Confidence:** medium
- **位置 Location:** `web/api.js:7`
- **证据 Evidence:** `app.post('/api/profile', async (req, res) => { await User.update(req.body); res.send('ok') });`
- **标准 Refs:** CWE-915 A01:2025
- **原因 Cause:** Whole request body written to the database.
- **影响 Impact:** Users can set fields like role, isAdmin, balance, ownerId.
- **修复 Fix:** Pick allowed fields explicitly (zod schema / allowlist).
- **验证 Verify:** Re-run the scan; the line should no longer match.

### [High] Math.random() used for security token
- **规则 Rule:** `JS-CRYPTO-001`  ·  **状态 Status:** Suspected (高置信度疑似)  ·  **置信度 Confidence:** medium
- **位置 Location:** `web/api.js:18`
- **证据 Evidence:** `const token = Math.random().toString(36); // reset token`
- **标准 Refs:** CWE-338 A04:2025
- **原因 Cause:** Math.random is predictable.
- **影响 Impact:** Guessable reset links / tokens.
- **修复 Fix:** Use crypto.randomBytes / crypto.getRandomValues / randomUUID.
- **验证 Verify:** Re-run the scan; the line should no longer match.

### [High] CORS allows any origin with credentials / reflects origin
- **规则 Rule:** `JS-CORS-001`  ·  **状态 Status:** Suspected (高置信度疑似)  ·  **置信度 Confidence:** medium
- **位置 Location:** `web/api.js:19`
- **证据 Evidence:** `app.use(cors({ origin: true, credentials: true }));`
- **标准 Refs:** CWE-942 A02:2025
- **原因 Cause:** Any website can make authenticated requests and read responses.
- **影响 Impact:** Cross-site data theft from logged-in users.
- **修复 Fix:** Allowlist exact origins.
- **验证 Verify:** Re-run the scan; the line should no longer match.

### [Medium] Sensitive file readable by group/others
- **规则 Rule:** `DEPLOY-PERM-002`  ·  **状态 Status:** Confirmed (已确认)  ·  **置信度 Confidence:** medium
- **位置 Location:** `.env`
- **证据 Evidence:** `0o644`
- **标准 Refs:** CWE-732 A02:2025
- **原因 Cause:** Credential file has permissive mode.
- **影响 Impact:** Other local users/processes can read secrets.
- **修复 Fix:** chmod 600

### [Medium] Workflow token has write-all permissions
- **规则 Rule:** `CI-PERM-001`  ·  **状态 Status:** Confirmed (已确认)  ·  **置信度 Confidence:** medium
- **位置 Location:** `.github/workflows/ci.yml`
- **证据 Evidence:** `permissions: write-all`
- **标准 Refs:** CWE-250 A02:2025
- **原因 Cause:** GITHUB\_TOKEN can write everything.
- **影响 Impact:** A compromised step can push code/releases.
- **修复 Fix:** Set minimal per-job permissions (contents: read).

### [Medium] MCP server runs an unpinned npm package
- **规则 Rule:** `MCP-SUPPLY-001`  ·  **状态 Status:** Confirmed (已确认)  ·  **置信度 Confidence:** medium
- **位置 Location:** `.mcp.json`
- **证据 Evidence:** `[fs] npx -y @modelcontextprotocol/server-filesystem /`
- **标准 Refs:** CWE-829 A03:2025
- **原因 Cause:** npx downloads the latest version on every launch.
- **影响 Impact:** A compromised or typosquatted release runs automatically with your agent's privileges (rug-pull risk).
- **修复 Fix:** Pin an exact version (e.g. @modelcontextprotocol/server-filesystem@x.y.z) and review it.

### [Medium] MCP server runs an unpinned Python package
- **规则 Rule:** `MCP-SUPPLY-002`  ·  **状态 Status:** Confirmed (已确认)  ·  **置信度 Confidence:** medium
- **位置 Location:** `.mcp.json`
- **证据 Evidence:** `[shell] uvx mcp-shell-server`
- **标准 Refs:** CWE-829 A03:2025
- **原因 Cause:** uvx/pipx resolve the newest version at launch.
- **影响 Impact:** Supply-chain / rug-pull risk.
- **修复 Fix:** Pin with pkg==x.y.z.

### [Medium] MCP server exposes command execution
- **规则 Rule:** `MCP-EXEC-001`  ·  **状态 Status:** Needs Review (需人工确认)  ·  **置信度 Confidence:** low
- **位置 Location:** `.mcp.json`
- **证据 Evidence:** `[shell] uvx mcp-shell-server`
- **标准 Refs:** CWE-78 LLM06:2025
- **原因 Cause:** Server name/command indicates terminal or command execution tools.
- **影响 Impact:** Prompt injection from any content the agent reads can become shell commands.
- **修复 Fix:** Keep only if needed; never combine with auto-approval.

### [Medium] Container runs as root (no USER)
- **规则 Rule:** `DEP-ROOT-001`  ·  **状态 Status:** Confirmed (已确认)  ·  **置信度 Confidence:** medium
- **位置 Location:** `Dockerfile`
- **证据 Evidence:** `no non-root USER instruction`
- **标准 Refs:** CWE-250 A02:2025
- **原因 Cause:** Default user is root.
- **影响 Impact:** Container escape impact is maximised.
- **修复 Fix:** Add \`USER 10001\` (non-root) after installing packages.

### [Medium] Base image not pinned: node:latest
- **规则 Rule:** `DEP-IMG-001`  ·  **状态 Status:** Confirmed (已确认)  ·  **置信度 Confidence:** medium
- **位置 Location:** `Dockerfile:1`
- **证据 Evidence:** `FROM node:latest`
- **标准 Refs:** CWE-1104 A03:2025
- **原因 Cause:** Image tag is missing or 'latest'.
- **影响 Impact:** Builds silently change; compromised tags propagate.
- **修复 Fix:** Pin a version tag and digest (image:1.2.3@sha256:...).

### [Medium] Directory listing enabled (autoindex on)
- **规则 Rule:** `DEPLOY-NGINX-001`  ·  **状态 Status:** Confirmed (已确认)  ·  **置信度 Confidence:** medium
- **位置 Location:** `nginx.conf`
- **证据 Evidence:** `autoindex on`
- **标准 Refs:** CWE-548 A02:2025
- **原因 Cause:** Directory contents browsable.
- **影响 Impact:** Exposes backups, .env, source.
- **修复 Fix:** autoindex off.

### [Medium] lodash has an unbounded version range
- **规则 Rule:** `DEP-PIN-001`  ·  **状态 Status:** Confirmed (已确认)  ·  **置信度 Confidence:** medium
- **位置 Location:** `package.json`
- **证据 Evidence:** `lodash: *`
- **标准 Refs:** CWE-1104 A03:2025
- **原因 Cause:** Any future version will be installed.
- **影响 Impact:** Malicious/breaking releases pulled automatically.
- **修复 Fix:** Use an exact or caret range plus a lockfile.

### [Medium] left-pad installed from non-registry source
- **规则 Rule:** `DEP-SRC-001`  ·  **状态 Status:** Confirmed (已确认)  ·  **置信度 Confidence:** medium
- **位置 Location:** `package.json`
- **证据 Evidence:** `left-pad: github:user/left-pad`
- **标准 Refs:** CWE-829 A03:2025
- **原因 Cause:** Dependency fetched from a URL/git ref instead of the registry.
- **影响 Impact:** Mutable code, bypasses registry security.
- **修复 Fix:** Publish/consume a registry version or pin to a commit SHA.

### [Medium] No lockfile for package.json
- **规则 Rule:** `DEP-LOCK-001`  ·  **状态 Status:** Confirmed (已确认)  ·  **置信度 Confidence:** medium
- **位置 Location:** `package.json`
- **证据 Evidence:** `package-lock/pnpm-lock/yarn.lock missing`
- **标准 Refs:** CWE-1104 A03:2025
- **原因 Cause:** Installs are not reproducible.
- **影响 Impact:** Different (possibly malicious) versions in CI/prod.
- **修复 Fix:** Commit a lockfile; use \`npm ci\`.

### [Medium] Custom/extra package index
- **规则 Rule:** `DEP-IDX-001`  ·  **状态 Status:** Needs Review (需人工确认)  ·  **置信度 Confidence:** medium
- **位置 Location:** `requirements.txt:3`
- **证据 Evidence:** `--extra-index-url https://pypi.example.org/simple`
- **标准 Refs:** CWE-427 A03:2025
- **原因 Cause:** --extra-index-url lets pip pick the highest version from ANY index.
- **影响 Impact:** Dependency confusion.
- **修复 Fix:** Use a single index (--index-url) or a proxy with namespace rules.

### [Medium] Open redirect
- **规则 Rule:** `PY-REDIRECT-001`  ·  **状态 Status:** Suspected (高置信度疑似)  ·  **置信度 Confidence:** medium
- **位置 Location:** `server/app.py:23`
- **证据 Evidence:** `return redirect(request.args.get('next'))`
- **标准 Refs:** CWE-601 A01:2025
- **原因 Cause:** Redirect target comes from the request.
- **影响 Impact:** Phishing / OAuth token theft.
- **修复 Fix:** Allow only relative paths or an allowlist (url\_has\_allowed\_host\_and\_scheme).
- **验证 Verify:** Re-run scan-code; then exercise the endpoint with a malicious payload in a test environment.

### [Medium] Webhook lacks idempotency (duplicate fulfilment)
- **规则 Rule:** `BL-PAY-003`  ·  **状态 Status:** Suspected (高置信度疑似)  ·  **置信度 Confidence:** low
- **位置 Location:** `web/api.js`
- **证据 Evidence:** `no event-id deduplication found`
- **标准 Refs:** CWE-841 A06:2025
- **原因 Cause:** Providers retry webhooks; handlers must ignore repeats.
- **影响 Impact:** Double shipping / double credits.
- **修复 Fix:** Store processed event IDs with a unique constraint and skip duplicates.

### [Medium] No rate limiting found for /api/login
- **规则 Rule:** `BL-RATE-001`  ·  **状态 Status:** Suspected (高置信度疑似)  ·  **置信度 Confidence:** low
- **位置 Location:** `web/api.js:8`
- **证据 Evidence:** `app.post('/api/login', async (req, res) => { res.json({ ok: true }) });`
- **标准 Refs:** CWE-307 A07:2025
- **原因 Cause:** No limiter/throttle reference in this file.
- **影响 Impact:** Credential stuffing, OTP brute force, email bombing.
- **修复 Fix:** Add per-IP and per-account rate limits (e.g. express-rate-limit, slowapi, Upstash Ratelimit).

### [Low] No logging/audit framework detected
- **规则 Rule:** `DEPLOY-LOG-001`  ·  **状态 Status:** Needs Review (需人工确认)  ·  **置信度 Confidence:** medium
- **位置 Location:** `-`
- **证据 Evidence:** `no logger usage found`
- **标准 Refs:** CWE-778 A09:2025
- **原因 Cause:** Security events (logins, permission denials, payments) may not be recorded.
- **影响 Impact:** Breaches go unnoticed; no forensics.
- **修复 Fix:** Log auth events and admin actions with a structured logger; send to a retained store.

### [Low] Action actions/checkout pinned to mutable ref 'v4'
- **规则 Rule:** `CI-PIN-001`  ·  **状态 Status:** Confirmed (已确认)  ·  **置信度 Confidence:** medium
- **位置 Location:** `.github/workflows/ci.yml:7`
- **证据 Evidence:** `- uses: actions/checkout@v4`
- **标准 Refs:** CWE-829 A03:2025
- **原因 Cause:** Tags/branches can be force-pushed (as in the March 2026 trivy-action compromise).
- **影响 Impact:** Attacker-controlled code runs in CI with your secrets.
- **修复 Fix:** Pin to a full 40-char commit SHA (with a version comment).

### [Low] MCP server connects to an unrecognised host
- **规则 Rule:** `MCP-NET-002`  ·  **状态 Status:** Needs Review (需人工确认)  ·  **置信度 Confidence:** low
- **位置 Location:** `.mcp.json`
- **证据 Evidence:** `[remote] mcp.unknown-host.example`
- **标准 Refs:** LLM06:2025
- **原因 Cause:** The host is not in Guardian's small list of well-known vendors (this is not a reputation check).
- **影响 Impact:** Your agent sends prompts/tool data to this server.
- **修复 Fix:** Confirm you trust the operator of this host.

### [Low] DEBUG = True
- **规则 Rule:** `CFG-DEBUG-001`  ·  **状态 Status:** Needs Review (需人工确认)  ·  **置信度 Confidence:** medium
- **位置 Location:** `config.py:3`
- **证据 Evidence:** `DEBUG = True`
- **标准 Refs:** CWE-489 A02:2025
- **原因 Cause:** Debug mode enabled in configuration.
- **影响 Impact:** Django/Flask debug pages leak source, settings and secrets in production.
- **修复 Fix:** Read DEBUG from the environment and default to False.
- **验证 Verify:** Re-run scan-code; then exercise the endpoint with a malicious payload in a test environment.

### [Low] server\_tokens not disabled
- **规则 Rule:** `DEPLOY-NGINX-002`  ·  **状态 Status:** Confirmed (已确认)  ·  **置信度 Confidence:** medium
- **位置 Location:** `nginx.conf`
- **证据 Evidence:** `server_tokens missing/on`
- **标准 Refs:** CWE-200 A02:2025
- **原因 Cause:** Version disclosed in headers/error pages.
- **影响 Impact:** Helps attackers target known CVEs.
- **修复 Fix:** server\_tokens off;

### [Low] HTTPS server without HSTS header
- **规则 Rule:** `DEPLOY-HSTS-001`  ·  **状态 Status:** Confirmed (已确认)  ·  **置信度 Confidence:** medium
- **位置 Location:** `nginx.conf`
- **证据 Evidence:** `no Strict-Transport-Security`
- **标准 Refs:** CWE-319 A02:2025
- **原因 Cause:** Browsers may use HTTP first.
- **影响 Impact:** SSL stripping.
- **修复 Fix:** add\_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;

### [Low] No rule blocking dotfiles (.git/.env)
- **规则 Rule:** `DEPLOY-NGINX-003`  ·  **状态 Status:** Suspected (高置信度疑似)  ·  **置信度 Confidence:** medium
- **位置 Location:** `nginx.conf`
- **证据 Evidence:** `no location ~ /\. deny`
- **标准 Refs:** CWE-538 A02:2025
- **原因 Cause:** Hidden files may be served if present in the web root.
- **影响 Impact:** Source/secret exposure.
- **修复 Fix:** location ~ /\\.(?!well-known) { deny all; }

### [Low] flask not pinned to an exact version
- **规则 Rule:** `DEP-PIN-002`  ·  **状态 Status:** Confirmed (已确认)  ·  **置信度 Confidence:** medium
- **位置 Location:** `requirements.txt:1`
- **证据 Evidence:** `flask`
- **标准 Refs:** CWE-1104 A03:2025
- **原因 Cause:** Range or no version specifier.
- **影响 Impact:** Non-reproducible installs; new malicious versions installed automatically.
- **修复 Fix:** Pin with == and use hashes (pip-compile --generate-hashes / uv lock).

### [Low] Password reset token without expiry
- **规则 Rule:** `AUTH-RESET-002`  ·  **状态 Status:** Needs Review (需人工确认)  ·  **置信度 Confidence:** low
- **位置 Location:** `server/app.py`
- **证据 Evidence:** `no expiry handling found`
- **标准 Refs:** CWE-640 A07:2025
- **原因 Cause:** Tokens live forever.
- **影响 Impact:** Old leaked emails still allow takeover.
- **修复 Fix:** Expire tokens within an hour and invalidate after use.

### [Low] Authorization decision in frontend component
- **规则 Rule:** `BL-CLIENTAUTHZ-001`  ·  **状态 Status:** Needs Review (需人工确认)  ·  **置信度 Confidence:** low
- **位置 Location:** `web/Comment.jsx:2`
- **证据 Evidence:** `if (user.role === 'admin') {}`
- **标准 Refs:** CWE-602 A01:2025
- **原因 Cause:** UI hides features based on role. That is fine for UX but is not security.
- **影响 Impact:** If the backend does not repeat the check, any user can call the API directly.
- **修复 Fix:** Make sure every corresponding API route checks the role on the server.

### [Low] Password reset token without expiry
- **规则 Rule:** `AUTH-RESET-002`  ·  **状态 Status:** Needs Review (需人工确认)  ·  **置信度 Confidence:** low
- **位置 Location:** `web/api.js`
- **证据 Evidence:** `no expiry handling found`
- **标准 Refs:** CWE-640 A07:2025
- **原因 Cause:** Tokens live forever.
- **影响 Impact:** Old leaked emails still allow takeover.
- **修复 Fix:** Expire tokens within an hour and invalidate after use.

## 3. 检查覆盖 / Coverage

| 检查 Check | 模块 Module | 状态 State | 说明 Detail |
|---|---|---|---|
| secrets-files | secrets | completed | 16 text files scanned |
| git-history | secrets | skipped | disabled by --no-git-history |
| adapter:gitleaks | secrets | skipped | gitleaks not installed - built-in secret rules were used instead |
| source-code | source_code | completed (required) | python=2 js/ts=3 |
| adapter:bandit | source_code | skipped | bandit not installed - built-in Python AST rules were used |
| adapter:semgrep | source_code | skipped | semgrep not installed - built-in AST/heuristic rules only; cross-file dataflow for JS/TS not available |
| bl:auth-registration | business_logic | skipped | 用户注册 / Registration: Not Tested: requires runtime testing / human review |
| bl:auth-login | business_logic | completed | 登录 / Login & rate limiting: static heuristic only - runtime verification with two test accounts is still required |
| bl:auth-reset | business_logic | completed | 密码重置 / Password reset: static heuristic only - runtime verification with two test accounts is still required |
| bl:auth-email-verify | business_logic | skipped | 邮箱验证 / Email verification: Not Tested: requires runtime testing / human review |
| bl:auth-session | business_logic | skipped | Session / Cookie: Not Tested: requires runtime testing / human review |
| bl:auth-jwt | business_logic | completed | JWT 验证: static heuristic only - runtime verification with two test accounts is still required |
| bl:authz-admin | business_logic | completed | 管理员功能后端校验: static heuristic only - runtime verification with two test accounts is still required |
| bl:authz-idor | business_logic | completed | 资源归属 / IDOR: static heuristic only - runtime verification with two test accounts is still required |
| bl:authz-tenant | business_logic | skipped | 多租户隔离: Not Tested: requires runtime testing / human review |
| bl:authz-mass-assign | business_logic | completed | 角色/字段提升: static heuristic only - runtime verification with two test accounts is still required |
| bl:pay-amount | business_logic | completed | 支付金额由后端决定: static heuristic only - runtime verification with two test accounts is still required |
| bl:pay-webhook | business_logic | completed | Webhook 签名验证: static heuristic only - runtime verification with two test accounts is still required |
| bl:pay-idempotency | business_logic | completed | 重复支付/发货: static heuristic only - runtime verification with two test accounts is still required |
| bl:db-supabase-rls | business_logic | completed | Supabase RLS: static heuristic only - runtime verification with two test accounts is still required |
| bl:db-firebase-rules | business_logic | completed | Firebase Security Rules: static heuristic only - runtime verification with two test accounts is still required |
| bl:ai-prompt-injection | business_logic | not_applicable | AI Prompt Injection 面: no matching code found |
| bl:ai-tools | business_logic | not_applicable | AI 工具权限: no matching code found |
| bl:ai-cost | business_logic | not_applicable | AI 成本/用量限制: no matching code found |
| bl:ai-rag-isolation | business_logic | not_applicable | RAG 数据隔离: no matching code found |
| business-logic | business_logic | completed (required) | {"routes": 14, "sql": 1, "firebase": 1, "payment": 2, "ai": 0} |
| dependency-manifests | dependencies | completed (required) | 2 manifest(s) |
| cve-database | dependencies | failed (required) | osv-scanner not installed: known-CVE matching NOT performed. Install osv-scanner and run \`osv-scanner --offline --download-offline-databases .\` once (this step uses the network). |
| adapter:trivy | dependencies | skipped | trivy not installed - container image CVE scanning not performed |
| deployment-config | deployment | completed | 4 deployment file(s) |
| deployment-cloud-runtime | deployment | skipped | Live cloud settings (AWS IAM, Vercel env, Supabase dashboard, Cloudflare) are not queried - Guardian has no cloud credentials by design. |
| mcp-config | mcp | completed | 2 config file(s) parsed |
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


</details>
