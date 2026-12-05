# 🧭 修复方案 / Remediation plan

当前门禁：**BLOCKED**。下面按专业安全团队的做法排好了优先级，**修哪些由你决定**。

> 做法：先止损（如先吊销泄露的密钥）→ 按处置决策分级（参考 CISA SSVC：Act / Attend / Track* / Track）→ 同一根因只修一次 → 修完复检。

## 一、选择一个方案（或自己挑选编号）

- **方案 A：最小可上线方案**（12 项：F1–F12）：只处理 🔴 危险项（P0）。处理完后结论不再是“危险”，其余问题留待以后。
- **方案 B：推荐方案（专业安全工程师的默认选择）**（45 项：F1–F45）：危险项 + 严重线索的核实与修复（P0 + P1）。覆盖登录、权限、支付等核心安全边界。
- **方案 C：全面加固**（71 项：F1–F71）：全部处理，包括次要和可选项。

告诉 AI 例如：`按方案 B 修` 或 `修 F1 F2 F5，F7 暂缓，F9 接受风险`。

## 二、每一项的处理选项

| 选项 | 含义 |
|---|---|
| ✅ 修复 | AI 做最小改动（不重构、不删功能），改前先提交以便回滚，改后自动复检 |
| ⏳ 暂缓 | 本次不修，保留在报告里。P0 暂缓时门禁仍是 BLOCKED |
| 📝 接受风险 | 需写明理由和到期日（最长 90 天），到期自动失效。泄露的密钥不能接受风险，只能轮换 |
| 🚫 误报 | 确认不是问题，需写明理由 |

## P0 · 必须修（🔴 危险项）（Act）— 12 项

_有可信证据表明存在严重风险。 时间：立即处理；处理前暂停发布 / 停用相关 Skill。_

### F1 · 轮换所有已泄露的凭据（7 处：AWS Access Key ID, GitHub Token, OpenAI API Key, Stripe Secret / Restricted Key 等）  `[Critical/Confirmed]`
- 类别：密钥 / 凭据泄露 · 谁来做：需要你本人在服务商后台操作 + AI 可改代码 · 预计工作量：S（15–30 分钟/个） · 编号键：`ce5756`
- 位置：config.py:1, .env:1, .mcp.json:1, config.py:2, docker-compose.yml:7 等 7 处
- 风险：Anyone with access to the code/history (or the website, for client bundles) can use this credential.
- **先止损：**
  1. 立刻到服务商后台吊销（Revoke）这个密钥，并生成新密钥
  2. 检查服务商的访问日志，确认泄露期间有没有异常调用
- **怎么修：**
  1. 把新密钥放进环境变量或密钥管理服务，代码里只读取变量名
  2. 从代码中删除旧密钥；如果曾提交到 Git，用 git filter-repo 清理历史并强制推送，通知协作者重新克隆
- **怎么确认修好了：** Re-run scan-secrets (including --git-history). Also confirm the old key is revoked at the provider.
- 以后如何避免：在提交前加入密钥扫描（pre-commit / CI 运行 scan-secrets）；.env 加入 .gitignore
- ⚠️ 此项不能接受风险，只能修复。

### F2 · Secret exposed via public env prefix  `[Critical/Suspected]`
- 类别：密钥 / 凭据泄露 · 谁来做：需要你本人在服务商后台操作 + AI 可改代码 · 预计工作量：S（15–30 分钟/个） · 编号键：`0f31ce`
- 位置：web/supabase.ts:1
- 风险：The secret is downloadable by every visitor.
- **先止损：**
  1. 立刻到服务商后台吊销（Revoke）这个密钥，并生成新密钥
  2. 检查服务商的访问日志，确认泄露期间有没有异常调用
- **怎么修：**
  1. 把新密钥放进环境变量或密钥管理服务，代码里只读取变量名
  2. 从代码中删除旧密钥；如果曾提交到 Git，用 git filter-repo 清理历史并强制推送，通知协作者重新克隆
  3. 具体到本项：Remove the public prefix, use the key only in server code, rotate it.
- **怎么确认修好了：** Re-run the scan; the line should no longer match.
- 以后如何避免：在提交前加入密钥扫描（pre-commit / CI 运行 scan-secrets）；.env 加入 .gitignore
- ⚠️ 此项不能接受风险，只能修复。

### F3 · Agent permission prompts disabled (bypassPermissions)  `[Critical/Confirmed]`
- 类别：AI Agent / MCP 权限 · 谁来做：AI 可改配置，需要你确认 · 预计工作量：S · 编号键：`19bdcd`
- 位置：.claude/settings.json
- 风险：Any prompt injection becomes direct code execution.
- **先止损：**
  1. 如果怀疑已被利用：先停用相关 MCP 服务器或 Skill
- **怎么修：**
  1. 关闭 bypassPermissions / 自动批准，恢复逐项确认
  2. 文件系统类 MCP 只授权项目目录
  3. 固定 npx/uvx 包的版本；移除明文密钥并轮换
  4. 具体到本项：Use default or acceptEdits mode.

### F4 · JWT signature verification disabled  `[Critical/Confirmed]`
- 类别：登录与会话（JWT / Cookie / 重置密码 / 限流） · 谁来做：AI 可改代码 · 预计工作量：S–M · 编号键：`fdfd20`
- 位置：server/app.py:48
- 风险：Anyone can forge tokens and impersonate users/admins.
- **怎么修：**
  1. JWT 必须验签并固定算法，禁止 none
  2. Cookie 设置 HttpOnly、Secure、SameSite
  3. 重置令牌用安全随机数、设置过期并一次性使用
  4. 登录、注册、验证码接口加限流
  5. 具体到本项：Verify signatures with a pinned algorithms=[...] list.
- **怎么确认修好了：** Re-run scan-code; then exercise the endpoint with a malicious payload in a test environment.

### F5 · Firebase rule allows public access  `[Critical/Confirmed]`
- 类别：数据库权限（Supabase RLS / Firebase Rules） · 谁来做：AI 可改代码；需要在数据库执行迁移 · 预计工作量：M · 编号键：`f3beaf`
- 位置：firestore.rules:4
- 风险：Anyone on the internet can read/write this data.
- **怎么修：**
  1. 为每张表开启 Row Level Security，并用 auth.uid() = user_id 编写策略
  2. Firebase 规则检查 request.auth.uid 与文档所有者一致
  3. service_role 密钥只能在服务端使用
  4. 具体到本项：Require request.auth != null AND ownership (request.auth.uid == resource.data.userId).
- **怎么确认修好了：** Use the Firebase emulator/rules playground unauthenticated: expect deny.
- 以后如何避免：只用匿名 key 测试：除公开数据外应读不到任何行

### F6 · RLS policy 'all' on notes allows everyone (true)  `[Critical/Confirmed]`
- 类别：数据库权限（Supabase RLS / Firebase Rules） · 谁来做：AI 可改代码；需要在数据库执行迁移 · 预计工作量：M · 编号键：`60f044`
- 位置：supabase/migrations/001_init.sql
- 风险：Everyone (including anonymous users with the anon key) can modify every row.
- **怎么修：**
  1. 为每张表开启 Row Level Security，并用 auth.uid() = user_id 编写策略
  2. Firebase 规则检查 request.auth.uid 与文档所有者一致
  3. service_role 密钥只能在服务端使用
  4. 具体到本项：Use auth.uid() = user_id (and a role check for admin access).
- 以后如何避免：只用匿名 key 测试：除公开数据外应读不到任何行

### F7 · Debug server exposed on all interfaces  `[Critical/Confirmed]`
- 类别：安全配置（Debug / CORS / 安全头 / TLS） · 谁来做：AI 可改配置 · 预计工作量：S · 编号键：`a60ab3`
- 位置：server/app.py:51
- 风险：Anyone on the network can execute code.
- **怎么修：**
  1. 生产环境关闭 Debug，错误信息不返回给客户端
  2. CORS 只允许明确的来源
  3. 补齐 CSP、HSTS、X-Content-Type-Options 等安全头；只允许 TLS 1.2+
  4. 具体到本项：Bind 127.0.0.1 and disable debug.
- **怎么确认修好了：** Re-run scan-code; then exercise the endpoint with a malicious payload in a test environment.

### F8 · pull_request_target checks out untrusted PR code  `[Critical/Confirmed]`
- 类别：依赖与供应链 / CI · 谁来做：AI 可改配置 · 预计工作量：S–M · 编号键：`edd403`
- 位置：.github/workflows/ci.yml
- 风险：Full repository / secret compromise (the root cause of the 2026 Trivy breach).
- **怎么修：**
  1. 确认可疑包名是否拼写错误，替换为正确的包
  2. 锁定依赖版本并提交锁文件
  3. GitHub Actions 固定到完整 commit SHA；不要在 pull_request_target 中检出 PR 代码
  4. 安装 osv-scanner 并下载离线库，补做已知漏洞检查
  5. 具体到本项：Use pull_request, or never checkout/execute PR code in pull_request_target.

### F9 · Privileged container  `[Critical/Confirmed]`
- 类别：部署与容器 · 谁来做：AI 可改配置 · 预计工作量：S–M · 编号键：`48154c`
- 位置：docker-compose.yml:9
- 风险：Container escape = host root.
- **怎么修：**
  1. 去掉 privileged 和 Docker socket 挂载
  2. 数据库端口不对公网暴露（绑定 127.0.0.1 或内网）
  3. 容器使用非 root 用户；镜像固定版本
  4. 具体到本项：Remove privileged; add only required cap_add.

### F10 · Docker socket mounted into container  `[Critical/Confirmed]`
- 类别：部署与容器 · 谁来做：AI 可改配置 · 预计工作量：S–M · 编号键：`88099b`
- 位置：docker-compose.yml:11
- 风险：Any code in the container can take over the host.
- **怎么修：**
  1. 去掉 privileged 和 Docker socket 挂载
  2. 数据库端口不对公网暴露（绑定 127.0.0.1 或内网）
  3. 容器使用非 root 用户；镜像固定版本
  4. 具体到本项：Remove the mount.

### F11 · OS command injection (shell=True)  `[Critical/Suspected]`
- 类别：注入漏洞（SQL / 命令 / 模板 / 代码执行） · 谁来做：AI 可改代码 · 预计工作量：S–M · 编号键：`32e498`
- 位置：server/app.py:19
- 风险：Remote code execution.
- **怎么修：**
  1. 改用参数化查询 / 参数数组，绝不把用户输入拼接进 SQL、命令或模板
  2. 对必须动态的部分使用白名单校验
  3. 具体到本项：Use an argv list and shell=False.
- **怎么确认修好了：** Re-run scan-code; then exercise the endpoint with a malicious payload in a test environment.
- 以后如何避免：为该接口补一条用恶意输入的测试用例

### F12 · SQL injection: request data interpolated into query  `[Critical/Suspected]`
- 类别：注入漏洞（SQL / 命令 / 模板 / 代码执行） · 谁来做：AI 可改代码 · 预计工作量：S–M · 编号键：`2569b2`
- 位置：server/app.py:9
- 风险：Attackers can read, modify or delete database data and bypass authentication.
- **怎么修：**
  1. 改用参数化查询 / 参数数组，绝不把用户输入拼接进 SQL、命令或模板
  2. 对必须动态的部分使用白名单校验
  3. 具体到本项：Use parameters: cursor.execute('... WHERE id = %s', (value,)) / ORM filters.
- **怎么确认修好了：** Send `' OR '1'='1` in a test environment; results must not change.
- 以后如何避免：为该接口补一条用恶意输入的测试用例

## P1 · 先核实或尽快修（严重线索）（Attend）— 33 项

_严重或高危，但证据还需要核实；或已确认的高危问题。 时间：建议发布前完成，最迟 7 天内。_

### F13 · Payment amount taken from client request  `[Critical/Suspected]`
- 类别：支付逻辑 · 谁来做：AI 可改代码 · 预计工作量：M · 编号键：`37c385`
- 位置：web/api.js:10
- 风险：Users can pay $0.01 for anything.
- **怎么修：**
  1. 金额只能由服务端根据商品/价格 ID 计算
  2. Webhook 用 stripe.webhooks.constructEvent 等方式验签（使用原始请求体）
  3. 按 event.id 去重，防止重复发货
  4. 具体到本项：Send only a product/price ID from the client; look up the price on the server (or use Stripe Price IDs).
- **怎么确认修好了：** In test mode, tamper the amount in the request: the charged amount must not change.
- 以后如何避免：在支付沙箱里篡改金额、伪造 Webhook，确认都被拒绝

### F14 · Payment webhook without signature verification  `[Critical/Suspected]`
- 类别：支付逻辑 · 谁来做：AI 可改代码 · 预计工作量：M · 编号键：`937e09`
- 位置：web/api.js
- 风险：Anyone can POST a fake 'payment succeeded' event and get goods/credits for free.
- **怎么修：**
  1. 金额只能由服务端根据商品/价格 ID 计算
  2. Webhook 用 stripe.webhooks.constructEvent 等方式验签（使用原始请求体）
  3. 按 event.id 去重，防止重复发货
  4. 具体到本项：Verify with stripe.webhooks.constructEvent(rawBody, sig, whsec) (raw body, not parsed JSON).
- **怎么确认修好了：** POST an unsigned fake event to the webhook in staging: expect 400.
- 以后如何避免：在支付沙箱里篡改金额、伪造 Webhook，确认都被拒绝

### F15 · Supabase/Postgres table 'profiles' created without Row Level Security  `[Critical/Suspected]`
- 类别：数据库权限（Supabase RLS / Firebase Rules） · 谁来做：AI 可改代码；需要在数据库执行迁移 · 预计工作量：M · 编号键：`7c596b`
- 位置：supabase/migrations/001_init.sql
- 风险：Anyone can read/modify the whole table with the public anon key from your frontend.
- **怎么修：**
  1. 为每张表开启 Row Level Security，并用 auth.uid() = user_id 编写策略
  2. Firebase 规则检查 request.auth.uid 与文档所有者一致
  3. service_role 密钥只能在服务端使用
  4. 具体到本项：ALTER TABLE public.profiles ENABLE ROW LEVEL SECURITY; then add policies using auth.uid().
- **怎么确认修好了：** With only the anon key: select * from the table must return 0 rows / permission denied.
- 以后如何避免：只用匿名 key 测试：除公开数据外应读不到任何行

### F16 · Supabase service_role used in client-side code  `[Critical/Suspected]`
- 类别：数据库权限（Supabase RLS / Firebase Rules） · 谁来做：AI 可改代码；需要在数据库执行迁移 · 预计工作量：M · 编号键：`d33e16`
- 位置：web/supabase.ts
- 风险：Full database access for every visitor.
- **怎么修：**
  1. 为每张表开启 Row Level Security，并用 auth.uid() = user_id 编写策略
  2. Firebase 规则检查 request.auth.uid 与文档所有者一致
  3. service_role 密钥只能在服务端使用
  4. 具体到本项：Use the anon key in the browser; keep service_role on the server only; rotate the key.
- 以后如何避免：只用匿名 key 测试：除公开数据外应读不到任何行

### F17 · Unsafe deserialization (pickle.loads)  `[Critical/Suspected]`
- 类别：不安全反序列化 · 谁来做：AI 可改代码 · 预计工作量：S · 编号键：`ed9f7c`
- 位置：server/app.py:39
- 风险：Remote code execution with untrusted data.
- **怎么修：**
  1. 改用 JSON 或 yaml.safe_load 等安全格式，绝不反序列化不可信数据
  2. 具体到本项：Use JSON or a schema-validated format.
- **怎么确认修好了：** Re-run scan-code; then exercise the endpoint with a malicious payload in a test environment.

### F18 · Server-side template injection  `[Critical/Suspected]`
- 类别：注入漏洞（SQL / 命令 / 模板 / 代码执行） · 谁来做：AI 可改代码 · 预计工作量：S–M · 编号键：`41ae5e`
- 位置：server/app.py:35
- 风险：Code execution via Jinja2 expressions.
- **怎么修：**
  1. 改用参数化查询 / 参数数组，绝不把用户输入拼接进 SQL、命令或模板
  2. 对必须动态的部分使用白名单校验
  3. 具体到本项：Use render_template with a static template and pass data as variables.
- **怎么确认修好了：** Re-run scan-code; then exercise the endpoint with a malicious payload in a test environment.
- 以后如何避免：为该接口补一条用恶意输入的测试用例

### F19 · Secret baked into image via ENV/ARG  `[High/Suspected]`
- 类别：密钥 / 凭据泄露 · 谁来做：需要你本人在服务商后台操作 + AI 可改代码 · 预计工作量：S（15–30 分钟/个） · 编号键：`5d2ac9`
- 位置：Dockerfile:3
- 风险：Anyone who pulls the image gets the secret.
- **先止损：**
  1. 立刻到服务商后台吊销（Revoke）这个密钥，并生成新密钥
  2. 检查服务商的访问日志，确认泄露期间有没有异常调用
- **怎么修：**
  1. 把新密钥放进环境变量或密钥管理服务，代码里只读取变量名
  2. 从代码中删除旧密钥；如果曾提交到 Git，用 git filter-repo 清理历史并强制推送，通知协作者重新克隆
  3. 具体到本项：Use build secrets (--mount=type=secret) or runtime env.
- 以后如何避免：在提交前加入密钥扫描（pre-commit / CI 运行 scan-secrets）；.env 加入 .gitignore

### F20 · All project MCP servers auto-enabled  `[High/Confirmed]`
- 类别：AI Agent / MCP 权限 · 谁来做：AI 可改配置，需要你确认 · 预计工作量：S · 编号键：`d507c2`
- 位置：.claude/settings.json
- 风险：Opening a malicious repository launches attacker-chosen commands.
- **先止损：**
  1. 如果怀疑已被利用：先停用相关 MCP 服务器或 Skill
- **怎么修：**
  1. 关闭 bypassPermissions / 自动批准，恢复逐项确认
  2. 文件系统类 MCP 只授权项目目录
  3. 固定 npx/uvx 包的版本；移除明文密钥并轮换
  4. 具体到本项：Set to false and approve servers individually.

### F21 · Broad shell permission pre-approved  `[High/Confirmed]`
- 类别：AI Agent / MCP 权限 · 谁来做：AI 可改配置，需要你确认 · 预计工作量：S · 编号键：`c49f1e`
- 位置：.claude/settings.json
- 风险：Arbitrary code execution via prompt injection.
- **先止损：**
  1. 如果怀疑已被利用：先停用相关 MCP 服务器或 Skill
- **怎么修：**
  1. 关闭 bypassPermissions / 自动批准，恢复逐项确认
  2. 文件系统类 MCP 只授权项目目录
  3. 固定 npx/uvx 包的版本；移除明文密钥并轮换
  4. 具体到本项：Allow only specific safe commands.

### F22 · Password reset token generated with weak randomness  `[High/Suspected]`
- 类别：登录与会话（JWT / Cookie / 重置密码 / 限流） · 谁来做：AI 可改代码 · 预计工作量：S–M · 编号键：`54c7cb`
- 位置：server/app.py, web/api.js
- 风险：Account takeover.
- **怎么修：**
  1. JWT 必须验签并固定算法，禁止 none
  2. Cookie 设置 HttpOnly、Secure、SameSite
  3. 重置令牌用安全随机数、设置过期并一次性使用
  4. 登录、注册、验证码接口加限流
  5. 具体到本项：secrets.token_urlsafe(32) / crypto.randomBytes(32); store hashed; expire in <=1h; single use.

### F23 · Admin route without server-side role check: /api/admin/delete-user  `[High/Suspected]`
- 类别：越权访问 / IDOR / 管理员接口 · 谁来做：AI 可改代码，需要你确认业务规则 · 预计工作量：M · 编号键：`91e7fc`
- 位置：web/api.js:6
- 风险：Any logged-in (or anonymous) user may call admin functions directly, even if the UI hides the button.
- **怎么修：**
  1. 在服务端每个接口里校验：当前用户是否拥有该资源（查询条件加上 owner_id = 当前用户）
  2. 管理员接口在后端校验角色，不能只在前端隐藏按钮
  3. 只接收允许修改的字段（白名单），防止用户改 role、balance 等字段
  4. 具体到本项：Check the user's role on the server inside the handler or a middleware applied to this route.
- **怎么确认修好了：** Call the endpoint with a normal user's session in a test environment: expect 403.
- 以后如何避免：用两个测试账号互相访问对方资源，确认返回 403/404

### F24 · Firebase rule only checks login, not ownership  `[High/Suspected]`
- 类别：数据库权限（Supabase RLS / Firebase Rules） · 谁来做：AI 可改代码；需要在数据库执行迁移 · 预计工作量：M · 编号键：`d13a68`
- 位置：firestore.rules:5
- 风险：Every user can read/modify every other user's documents.
- **怎么修：**
  1. 为每张表开启 Row Level Security，并用 auth.uid() = user_id 编写策略
  2. Firebase 规则检查 request.auth.uid 与文档所有者一致
  3. service_role 密钥只能在服务端使用
  4. 具体到本项：Compare request.auth.uid with the document owner field.
- 以后如何避免：只用匿名 key 测试：除公开数据外应读不到任何行

### F25 · Possible IDOR: GET /api/orders/:id has no ownership check  `[High/Suspected]`
- 类别：越权访问 / IDOR / 管理员接口 · 谁来做：AI 可改代码，需要你确认业务规则 · 预计工作量：M · 编号键：`3ce95a`
- 位置：web/api.js:2
- 风险：Users can read or change other users' data by changing the ID (the #1 vibe-coding flaw).
- **怎么修：**
  1. 在服务端每个接口里校验：当前用户是否拥有该资源（查询条件加上 owner_id = 当前用户）
  2. 管理员接口在后端校验角色，不能只在前端隐藏按钮
  3. 只接收允许修改的字段（白名单），防止用户改 role、balance 等字段
  4. 具体到本项：Query with both conditions: WHERE id = :id AND owner_id = :current_user (or rely on enforced RLS).
- **怎么确认修好了：** Log in as user A, request user B's resource ID: expect 403/404.
- 以后如何避免：用两个测试账号互相访问对方资源，确认返回 403/404

### F26 · Mass assignment from request body  `[High/Suspected]`
- 类别：越权访问 / IDOR / 管理员接口 · 谁来做：AI 可改代码，需要你确认业务规则 · 预计工作量：M · 编号键：`03ea67`
- 位置：web/api.js:7
- 风险：Users can set fields like role, isAdmin, balance, ownerId.
- **怎么修：**
  1. 在服务端每个接口里校验：当前用户是否拥有该资源（查询条件加上 owner_id = 当前用户）
  2. 管理员接口在后端校验角色，不能只在前端隐藏按钮
  3. 只接收允许修改的字段（白名单），防止用户改 role、balance 等字段
  4. 具体到本项：Pick allowed fields explicitly (zod schema / allowlist).
- **怎么确认修好了：** Re-run the scan; the line should no longer match.
- 以后如何避免：用两个测试账号互相访问对方资源，确认返回 403/404

### F27 · app.run(debug=True)  `[High/Confirmed]`
- 类别：安全配置（Debug / CORS / 安全头 / TLS） · 谁来做：AI 可改配置 · 预计工作量：S · 编号键：`eb378f`
- 位置：server/app.py:51
- 风险：Remote code execution if reachable.
- **怎么修：**
  1. 生产环境关闭 Debug，错误信息不返回给客户端
  2. CORS 只允许明确的来源
  3. 补齐 CSP、HSTS、X-Content-Type-Options 等安全头；只允许 TLS 1.2+
  4. 具体到本项：Never enable debug outside local development; use an env flag.
- **怎么确认修好了：** Re-run scan-code; then exercise the endpoint with a malicious payload in a test environment.

### F28 · Untrusted event data interpolated into a run step  `[High/Confirmed]`
- 类别：依赖与供应链 / CI · 谁来做：AI 可改配置 · 预计工作量：S–M · 编号键：`4aa125`
- 位置：.github/workflows/ci.yml:11
- 风险：Anyone opening an issue/PR can execute code in CI.
- **怎么修：**
  1. 确认可疑包名是否拼写错误，替换为正确的包
  2. 锁定依赖版本并提交锁文件
  3. GitHub Actions 固定到完整 commit SHA；不要在 pull_request_target 中检出 PR 代码
  4. 安装 osv-scanner 并下载离线库，补做已知漏洞检查
  5. 具体到本项：Pass via env: (e.g. env: TITLE: ${{ github.event.issue.title }}) and use "$TITLE".

### F29 · Action aquasecurity/trivy-action pinned to mutable ref 'master'  `[High/Confirmed]`
- 类别：依赖与供应链 / CI · 谁来做：AI 可改配置 · 预计工作量：S–M · 编号键：`70c19c`
- 位置：.github/workflows/ci.yml:10, .github/workflows/ci.yml:7
- 风险：Attacker-controlled code runs in CI with your secrets.
- **怎么修：**
  1. 确认可疑包名是否拼写错误，替换为正确的包
  2. 锁定依赖版本并提交锁文件
  3. GitHub Actions 固定到完整 commit SHA；不要在 pull_request_target 中检出 PR 代码
  4. 安装 osv-scanner 并下载离线库，补做已知漏洞检查
  5. 具体到本项：Pin to a full 40-char commit SHA (with a version comment).

### F30 · Dockerfile pipes remote script to shell  `[High/Confirmed]`
- 类别：部署与容器 · 谁来做：AI 可改配置 · 预计工作量：S–M · 编号键：`69c8b1`
- 位置：Dockerfile:2
- 风险：Compromised build images.
- **怎么修：**
  1. 去掉 privileged 和 Docker socket 挂载
  2. 数据库端口不对公网暴露（绑定 127.0.0.1 或内网）
  3. 容器使用非 root 用户；镜像固定版本
  4. 具体到本项：Download, verify checksum, then run.

### F31 · 'expresss' looks like a typo of popular package 'express'  `[High/Suspected]`
- 类别：依赖与供应链 / CI · 谁来做：AI 可改配置 · 预计工作量：S–M · 编号键：`82661b`
- 位置：package.json
- 风险：Typosquatting packages often steal credentials at install.
- **怎么修：**
  1. 确认可疑包名是否拼写错误，替换为正确的包
  2. 锁定依赖版本并提交锁文件
  3. GitHub Actions 固定到完整 commit SHA；不要在 pull_request_target 中检出 PR 代码
  4. 安装 osv-scanner 并下载离线库，补做已知漏洞检查
  5. 具体到本项：Verify you meant 'express'.

### F32 · PostgreSQL port published on all interfaces  `[High/Confirmed]`
- 类别：部署与容器 · 谁来做：AI 可改配置 · 预计工作量：S–M · 编号键：`24c034`
- 位置：docker-compose.yml:5
- 风险：Database reachable from the internet (Docker bypasses ufw).
- **怎么修：**
  1. 去掉 privileged 和 Docker socket 挂载
  2. 数据库端口不对公网暴露（绑定 127.0.0.1 或内网）
  3. 容器使用非 root 用户；镜像固定版本
  4. 具体到本项：Remove the port mapping or use 127.0.0.1:5432:5432.

### F33 · Legacy TLS/SSL protocols enabled  `[High/Confirmed]`
- 类别：部署与容器 · 谁来做：AI 可改配置 · 预计工作量：S–M · 编号键：`d85745`
- 位置：nginx.conf
- 风险：Downgrade attacks.
- **怎么修：**
  1. 去掉 privileged 和 Docker socket 挂载
  2. 数据库端口不对公网暴露（绑定 127.0.0.1 或内网）
  3. 容器使用非 root 用户；镜像固定版本
  4. 具体到本项：ssl_protocols TLSv1.2 TLSv1.3;

### F34 · CORS allows any origin with credentials / reflects origin  `[High/Suspected]`
- 类别：安全配置（Debug / CORS / 安全头 / TLS） · 谁来做：AI 可改配置 · 预计工作量：S · 编号键：`433d4a`
- 位置：web/api.js:19
- 风险：Cross-site data theft from logged-in users.
- **怎么修：**
  1. 生产环境关闭 Debug，错误信息不返回给客户端
  2. CORS 只允许明确的来源
  3. 补齐 CSP、HSTS、X-Content-Type-Options 等安全头；只允许 TLS 1.2+
  4. 具体到本项：Allowlist exact origins.
- **怎么确认修好了：** Re-run the scan; the line should no longer match.

### F35 · Math.random() used for security token  `[High/Suspected]`
- 类别：登录与会话（JWT / Cookie / 重置密码 / 限流） · 谁来做：AI 可改代码 · 预计工作量：S–M · 编号键：`a1f0dd`
- 位置：web/api.js:18
- 风险：Guessable reset links / tokens.
- **怎么修：**
  1. JWT 必须验签并固定算法，禁止 none
  2. Cookie 设置 HttpOnly、Secure、SameSite
  3. 重置令牌用安全随机数、设置过期并一次性使用
  4. 登录、注册、验证码接口加限流
  5. 具体到本项：Use crypto.randomBytes / crypto.getRandomValues / randomUUID.
- **怎么确认修好了：** Re-run the scan; the line should no longer match.

### F36 · SQL built with template literal / concatenation  `[High/Suspected]`
- 类别：注入漏洞（SQL / 命令 / 模板 / 代码执行） · 谁来做：AI 可改代码 · 预计工作量：S–M · 编号键：`5327c9`
- 位置：web/api.js:3
- 风险：SQL injection: read/modify/delete any data.
- **怎么修：**
  1. 改用参数化查询 / 参数数组，绝不把用户输入拼接进 SQL、命令或模板
  2. 对必须动态的部分使用白名单校验
  3. 具体到本项：Use parameterised queries (placeholders $1/? with a values array, or tagged $queryRaw`...${x}`).
- **怎么确认修好了：** Send a payload like ' OR '1'='1 to the endpoint in a test environment; it must not change results.
- 以后如何避免：为该接口补一条用恶意输入的测试用例

### F37 · dangerouslySetInnerHTML without sanitizer  `[High/Suspected]`
- 类别：跨站脚本 XSS · 谁来做：AI 可改代码 · 预计工作量：S · 编号键：`e92737`
- 位置：web/Comment.jsx:3
- 风险：Stored/reflected XSS: session theft, actions as the victim.
- **怎么修：**
  1. 默认用框架的自动转义渲染文本；确需 HTML 时用 DOMPurify 等净化库
  2. 加上 Content-Security-Policy 作为第二道防线
  3. 具体到本项：Sanitize with DOMPurify or render as text.
- **怎么确认修好了：** Re-run the scan; the line should no longer match.
- 以后如何避免：代码评审时禁止新增 dangerouslySetInnerHTML / innerHTML 而不净化

### F38 · Filesystem MCP server can access root or entire home  `[High/Confirmed]`
- 类别：AI Agent / MCP 权限 · 谁来做：AI 可改配置，需要你确认 · 预计工作量：S · 编号键：`50142e`
- 位置：.mcp.json
- 风险：Agent (or an injected prompt) can read SSH keys, browser data, and every project.
- **先止损：**
  1. 如果怀疑已被利用：先停用相关 MCP 服务器或 Skill
- **怎么修：**
  1. 关闭 bypassPermissions / 自动批准，恢复逐项确认
  2. 文件系统类 MCP 只授权项目目录
  3. 固定 npx/uvx 包的版本；移除明文密钥并轮换
  4. 具体到本项：Restrict to specific project directories.

### F39 · Remote MCP server over plain HTTP  `[High/Confirmed]`
- 类别：AI Agent / MCP 权限 · 谁来做：AI 可改配置，需要你确认 · 预计工作量：S · 编号键：`53c79a`
- 位置：.mcp.json
- 风险：Interception / tampering.
- **先止损：**
  1. 如果怀疑已被利用：先停用相关 MCP 服务器或 Skill
- **怎么修：**
  1. 关闭 bypassPermissions / 自动批准，恢复逐项确认
  2. 文件系统类 MCP 只授权项目目录
  3. 固定 npx/uvx 包的版本；移除明文密钥并轮换
  4. 具体到本项：Use https.

### F40 · MCP tools auto-approved (autoApprove)  `[High/Confirmed]`
- 类别：AI Agent / MCP 权限 · 谁来做：AI 可改配置，需要你确认 · 预计工作量：S · 编号键：`0ff3fa`
- 位置：.mcp.json
- 风险：Injected instructions can trigger these tools silently.
- **先止损：**
  1. 如果怀疑已被利用：先停用相关 MCP 服务器或 Skill
- **怎么修：**
  1. 关闭 bypassPermissions / 自动批准，恢复逐项确认
  2. 文件系统类 MCP 只授权项目目录
  3. 固定 npx/uvx 包的版本；移除明文密钥并轮换
  4. 具体到本项：Remove auto-approval for write/exec/network tools.

### F41 · Non-cryptographic random for security value  `[High/Suspected]`
- 类别：登录与会话（JWT / Cookie / 重置密码 / 限流） · 谁来做：AI 可改代码 · 预计工作量：S–M · 编号键：`b014b9`
- 位置：server/app.py:45
- 风险：Guessable tokens / OTPs.
- **怎么修：**
  1. JWT 必须验签并固定算法，禁止 none
  2. Cookie 设置 HttpOnly、Secure、SameSite
  3. 重置令牌用安全随机数、设置过期并一次性使用
  4. 登录、注册、验证码接口加限流
  5. 具体到本项：Use the secrets module.
- **怎么确认修好了：** Re-run scan-code; then exercise the endpoint with a malicious payload in a test environment.

### F42 · yaml.load without SafeLoader  `[High/Confirmed]`
- 类别：不安全反序列化 · 谁来做：AI 可改代码 · 预计工作量：S · 编号键：`e5d2e6`
- 位置：server/app.py:42
- 风险：Code execution from YAML input.
- **怎么修：**
  1. 改用 JSON 或 yaml.safe_load 等安全格式，绝不反序列化不可信数据
  2. 具体到本项：Use yaml.safe_load().
- **怎么确认修好了：** Re-run scan-code; then exercise the endpoint with a malicious payload in a test environment.

### F43 · Path traversal: file path from request  `[High/Suspected]`
- 类别：路径穿越 / 文件上传 · 谁来做：AI 可改代码 · 预计工作量：S–M · 编号键：`8ea582`
- 位置：server/app.py:31
- 风险：Read/overwrite arbitrary files.
- **怎么修：**
  1. 对路径做 resolve 后校验仍在允许目录内；上传使用随机文件名和扩展名白名单
  2. 上传文件存放在 Web 根目录之外并限制大小
  3. 具体到本项：Use werkzeug.utils.safe_join / resolve() and verify the result stays inside the base dir.
- **怎么确认修好了：** Re-run scan-code; then exercise the endpoint with a malicious payload in a test environment.

### F44 · Server-side request forgery  `[High/Suspected]`
- 类别：服务端请求伪造 SSRF · 谁来做：AI 可改代码 · 预计工作量：M · 编号键：`3a6685`
- 位置：server/app.py:27
- 风险：Access to internal services and cloud metadata credentials.
- **怎么修：**
  1. 只允许访问白名单域名
  2. 解析 DNS 后拒绝内网、回环和云元数据地址（169.254.169.254），并禁止自动跳转
  3. 具体到本项：Allowlist hosts; resolve DNS and reject private/link-local IPs; disable redirects.
- **怎么确认修好了：** Re-run scan-code; then exercise the endpoint with a malicious payload in a test environment.
- 以后如何避免：把出站请求集中到一个经过校验的工具函数

### F45 · TLS verification disabled (verify=False)  `[High/Confirmed]`
- 类别：安全配置（Debug / CORS / 安全头 / TLS） · 谁来做：AI 可改配置 · 预计工作量：S · 编号键：`1953ce`
- 位置：server/app.py:27
- 风险：Man-in-the-middle.
- **怎么修：**
  1. 生产环境关闭 Debug，错误信息不返回给客户端
  2. CORS 只允许明确的来源
  3. 补齐 CSP、HSTS、X-Content-Type-Options 等安全头；只允许 TLS 1.2+
  4. 具体到本项：Remove verify=False.
- **怎么确认修好了：** Re-run scan-code; then exercise the endpoint with a malicious payload in a test environment.

## P2 · 计划修复（次要）（Track*）— 17 项

_有前提条件或影响有限，但会积累成风险。 时间：纳入正常迭代，建议 30 天内。_

### F46 · Webhook lacks idempotency (duplicate fulfilment)  `[Medium/Suspected]`
- 类别：支付逻辑 · 谁来做：AI 可改代码 · 预计工作量：M · 编号键：`d2b1d7`
- 位置：web/api.js
- 风险：Double shipping / double credits.
- **怎么修：**
  1. 金额只能由服务端根据商品/价格 ID 计算
  2. Webhook 用 stripe.webhooks.constructEvent 等方式验签（使用原始请求体）
  3. 按 event.id 去重，防止重复发货
  4. 具体到本项：Store processed event IDs with a unique constraint and skip duplicates.
- 以后如何避免：在支付沙箱里篡改金额、伪造 Webhook，确认都被拒绝

### F47 · Refund/cancel/dispute events not handled (entitlement not revoked)  `[Medium/Needs Review]`
- 类别：支付逻辑 · 谁来做：AI 可改代码 · 预计工作量：M · 编号键：`6b1d5f`
- 位置：web/api.js:15
- 风险：用户付款 → 开通 → 申请退款或信用卡拒付后，权益仍然保留；订阅到期不续费也一直能用。
- **怎么修：**
  1. 金额只能由服务端根据商品/价格 ID 计算
  2. Webhook 用 stripe.webhooks.constructEvent 等方式验签（使用原始请求体）
  3. 按 event.id 去重，防止重复发货
  4. 具体到本项：订阅 customer.subscription.deleted / updated、invoice.payment_failed、charge.refunded、charge.dispute.created，并据此回收权益；积分类商品退款时扣回。
- **怎么确认修好了：** Stripe CLI: stripe trigger charge.refunded / customer.subscription.deleted，确认测试账号权益被回收。
- 以后如何避免：在支付沙箱里篡改金额、伪造 Webhook，确认都被拒绝

### F48 · No rate limiting found for /api/login  `[Medium/Suspected]`
- 类别：登录与会话（JWT / Cookie / 重置密码 / 限流） · 谁来做：AI 可改代码 · 预计工作量：S–M · 编号键：`aace86`
- 位置：web/api.js:8
- 风险：Credential stuffing, OTP brute force, email bombing.
- **怎么修：**
  1. JWT 必须验签并固定算法，禁止 none
  2. Cookie 设置 HttpOnly、Secure、SameSite
  3. 重置令牌用安全随机数、设置过期并一次性使用
  4. 登录、注册、验证码接口加限流
  5. 具体到本项：Add per-IP and per-account rate limits (e.g. express-rate-limit, slowapi, Upstash Ratelimit).

### F49 · Workflow token has write-all permissions  `[Medium/Confirmed]`
- 类别：依赖与供应链 / CI · 谁来做：AI 可改配置 · 预计工作量：S–M · 编号键：`744e4f`
- 位置：.github/workflows/ci.yml
- 风险：A compromised step can push code/releases.
- **怎么修：**
  1. 确认可疑包名是否拼写错误，替换为正确的包
  2. 锁定依赖版本并提交锁文件
  3. GitHub Actions 固定到完整 commit SHA；不要在 pull_request_target 中检出 PR 代码
  4. 安装 osv-scanner 并下载离线库，补做已知漏洞检查
  5. 具体到本项：Set minimal per-job permissions (contents: read).

### F50 · Custom/extra package index  `[Medium/Needs Review]`
- 类别：依赖与供应链 / CI · 谁来做：AI 可改配置 · 预计工作量：S–M · 编号键：`2feecf`
- 位置：requirements.txt:3
- 风险：Dependency confusion.
- **怎么修：**
  1. 确认可疑包名是否拼写错误，替换为正确的包
  2. 锁定依赖版本并提交锁文件
  3. GitHub Actions 固定到完整 commit SHA；不要在 pull_request_target 中检出 PR 代码
  4. 安装 osv-scanner 并下载离线库，补做已知漏洞检查
  5. 具体到本项：Use a single index (--index-url) or a proxy with namespace rules.

### F51 · Base image not pinned: node:latest  `[Medium/Confirmed]`
- 类别：部署与容器 · 谁来做：AI 可改配置 · 预计工作量：S–M · 编号键：`56cfaf`
- 位置：Dockerfile:1
- 风险：Builds silently change; compromised tags propagate.
- **怎么修：**
  1. 去掉 privileged 和 Docker socket 挂载
  2. 数据库端口不对公网暴露（绑定 127.0.0.1 或内网）
  3. 容器使用非 root 用户；镜像固定版本
  4. 具体到本项：Pin a version tag and digest (image:1.2.3@sha256:...).

### F52 · No lockfile for package.json  `[Medium/Confirmed]`
- 类别：依赖与供应链 / CI · 谁来做：AI 可改配置 · 预计工作量：S–M · 编号键：`f097d5`
- 位置：package.json
- 风险：Different (possibly malicious) versions in CI/prod.
- **怎么修：**
  1. 确认可疑包名是否拼写错误，替换为正确的包
  2. 锁定依赖版本并提交锁文件
  3. GitHub Actions 固定到完整 commit SHA；不要在 pull_request_target 中检出 PR 代码
  4. 安装 osv-scanner 并下载离线库，补做已知漏洞检查
  5. 具体到本项：Commit a lockfile; use `npm ci`.

### F53 · lodash has an unbounded version range  `[Medium/Confirmed]`
- 类别：依赖与供应链 / CI · 谁来做：AI 可改配置 · 预计工作量：S–M · 编号键：`7c8dc7`
- 位置：package.json
- 风险：Malicious/breaking releases pulled automatically.
- **怎么修：**
  1. 确认可疑包名是否拼写错误，替换为正确的包
  2. 锁定依赖版本并提交锁文件
  3. GitHub Actions 固定到完整 commit SHA；不要在 pull_request_target 中检出 PR 代码
  4. 安装 osv-scanner 并下载离线库，补做已知漏洞检查
  5. 具体到本项：Use an exact or caret range plus a lockfile.

### F54 · Container runs as root (no USER)  `[Medium/Confirmed]`
- 类别：部署与容器 · 谁来做：AI 可改配置 · 预计工作量：S–M · 编号键：`169a1f`
- 位置：Dockerfile
- 风险：Container escape impact is maximised.
- **怎么修：**
  1. 去掉 privileged 和 Docker socket 挂载
  2. 数据库端口不对公网暴露（绑定 127.0.0.1 或内网）
  3. 容器使用非 root 用户；镜像固定版本
  4. 具体到本项：Add `USER 10001` (non-root) after installing packages.

### F55 · Package 'express' is imported but not declared in package.json  `[Medium/Needs Review]`
- 类别：依赖与供应链 / CI · 谁来做：AI 可改配置 · 预计工作量：S–M · 编号键：`1ca724`
- 位置：web/api.js:1
- 风险：下次有人按报错提示执行 npm install express 时，会装上注册表里叫这个名字的包；攻击者会抢注这些“AI 幻觉包名”（slopsquatting）并在安装脚本里放恶意代码。
- **怎么修：**
  1. 确认可疑包名是否拼写错误，替换为正确的包
  2. 锁定依赖版本并提交锁文件
  3. GitHub Actions 固定到完整 commit SHA；不要在 pull_request_target 中检出 PR 代码
  4. 安装 osv-scanner 并下载离线库，补做已知漏洞检查
  5. 具体到本项：先在 npmjs.com 确认该包确实是你要的那个（作者、下载量、发布时间、仓库地址），再显式加入 package.json 并提交 lockfile；如果是笔误或幻觉，改成正确的包名或删掉这行。
- **怎么确认修好了：** 重新扫描：该包已在 package.json 与 lockfile 中声明，或 import 已删除；npm ci 能在干净环境里成功安装。

### F56 · left-pad installed from non-registry source  `[Medium/Confirmed]`
- 类别：依赖与供应链 / CI · 谁来做：AI 可改配置 · 预计工作量：S–M · 编号键：`f58e67`
- 位置：package.json
- 风险：Mutable code, bypasses registry security.
- **怎么修：**
  1. 确认可疑包名是否拼写错误，替换为正确的包
  2. 锁定依赖版本并提交锁文件
  3. GitHub Actions 固定到完整 commit SHA；不要在 pull_request_target 中检出 PR 代码
  4. 安装 osv-scanner 并下载离线库，补做已知漏洞检查
  5. 具体到本项：Publish/consume a registry version or pin to a commit SHA.

### F57 · Directory listing enabled (autoindex on)  `[Medium/Confirmed]`
- 类别：部署与容器 · 谁来做：AI 可改配置 · 预计工作量：S–M · 编号键：`716d47`
- 位置：nginx.conf
- 风险：Exposes backups, .env, source.
- **怎么修：**
  1. 去掉 privileged 和 Docker socket 挂载
  2. 数据库端口不对公网暴露（绑定 127.0.0.1 或内网）
  3. 容器使用非 root 用户；镜像固定版本
  4. 具体到本项：autoindex off.

### F58 · Sensitive file readable by group/others  `[Medium/Confirmed]`
- 类别：部署与容器 · 谁来做：AI 可改配置 · 预计工作量：S–M · 编号键：`13f232`
- 位置：.env
- 风险：Other local users/processes can read secrets.
- **怎么修：**
  1. 去掉 privileged 和 Docker socket 挂载
  2. 数据库端口不对公网暴露（绑定 127.0.0.1 或内网）
  3. 容器使用非 root 用户；镜像固定版本
  4. 具体到本项：chmod 600

### F59 · MCP server exposes command execution  `[Medium/Needs Review]`
- 类别：AI Agent / MCP 权限 · 谁来做：AI 可改配置，需要你确认 · 预计工作量：S · 编号键：`853648`
- 位置：.mcp.json
- 风险：Prompt injection from any content the agent reads can become shell commands.
- **先止损：**
  1. 如果怀疑已被利用：先停用相关 MCP 服务器或 Skill
- **怎么修：**
  1. 关闭 bypassPermissions / 自动批准，恢复逐项确认
  2. 文件系统类 MCP 只授权项目目录
  3. 固定 npx/uvx 包的版本；移除明文密钥并轮换
  4. 具体到本项：Keep only if needed; never combine with auto-approval.

### F60 · MCP server runs an unpinned npm package  `[Medium/Confirmed]`
- 类别：AI Agent / MCP 权限 · 谁来做：AI 可改配置，需要你确认 · 预计工作量：S · 编号键：`81831f`
- 位置：.mcp.json
- 风险：A compromised or typosquatted release runs automatically with your agent's privileges (rug-pull risk).
- **先止损：**
  1. 如果怀疑已被利用：先停用相关 MCP 服务器或 Skill
- **怎么修：**
  1. 关闭 bypassPermissions / 自动批准，恢复逐项确认
  2. 文件系统类 MCP 只授权项目目录
  3. 固定 npx/uvx 包的版本；移除明文密钥并轮换
  4. 具体到本项：Pin an exact version (e.g. @modelcontextprotocol/server-filesystem@x.y.z) and review it.

### F61 · MCP server runs an unpinned Python package  `[Medium/Confirmed]`
- 类别：AI Agent / MCP 权限 · 谁来做：AI 可改配置，需要你确认 · 预计工作量：S · 编号键：`003d5b`
- 位置：.mcp.json
- 风险：Supply-chain / rug-pull risk.
- **先止损：**
  1. 如果怀疑已被利用：先停用相关 MCP 服务器或 Skill
- **怎么修：**
  1. 关闭 bypassPermissions / 自动批准，恢复逐项确认
  2. 文件系统类 MCP 只授权项目目录
  3. 固定 npx/uvx 包的版本；移除明文密钥并轮换
  4. 具体到本项：Pin with pkg==x.y.z.

### F62 · Open redirect  `[Medium/Suspected]`
- 类别：开放重定向 · 谁来做：AI 可改代码 · 预计工作量：S · 编号键：`e41fd4`
- 位置：server/app.py:23
- 风险：Phishing / OAuth token theft.
- **怎么修：**
  1. 只允许站内相对路径或白名单域名作为跳转目标
  2. 具体到本项：Allow only relative paths or an allowlist (url_has_allowed_host_and_scheme).
- **怎么确认修好了：** Re-run scan-code; then exercise the endpoint with a malicious payload in a test environment.

## P3 · 可选加固 / 记录即可（Track）— 9 项

_低风险、需人工判断或属于最佳实践建议。 时间：有空再做，或记录为已知风险。_

### F63 · Password reset token without expiry  `[Low/Needs Review]`
- 类别：登录与会话（JWT / Cookie / 重置密码 / 限流） · 谁来做：AI 可改代码 · 预计工作量：S–M · 编号键：`e00764`
- 位置：server/app.py, web/api.js
- 风险：Old leaked emails still allow takeover.
- **怎么修：**
  1. JWT 必须验签并固定算法，禁止 none
  2. Cookie 设置 HttpOnly、Secure、SameSite
  3. 重置令牌用安全随机数、设置过期并一次性使用
  4. 登录、注册、验证码接口加限流
  5. 具体到本项：Expire tokens within an hour and invalidate after use.

### F64 · Authorization decision in frontend component  `[Low/Needs Review]`
- 类别：越权访问 / IDOR / 管理员接口 · 谁来做：AI 可改代码，需要你确认业务规则 · 预计工作量：M · 编号键：`91e1c9`
- 位置：web/Comment.jsx:2
- 风险：If the backend does not repeat the check, any user can call the API directly.
- **怎么修：**
  1. 在服务端每个接口里校验：当前用户是否拥有该资源（查询条件加上 owner_id = 当前用户）
  2. 管理员接口在后端校验角色，不能只在前端隐藏按钮
  3. 只接收允许修改的字段（白名单），防止用户改 role、balance 等字段
  4. 具体到本项：Make sure every corresponding API route checks the role on the server.
- 以后如何避免：用两个测试账号互相访问对方资源，确认返回 403/404

### F65 · DEBUG = True  `[Low/Needs Review]`
- 类别：安全配置（Debug / CORS / 安全头 / TLS） · 谁来做：AI 可改配置 · 预计工作量：S · 编号键：`6d5f6a`
- 位置：config.py:3
- 风险：Django/Flask debug pages leak source, settings and secrets in production.
- **怎么修：**
  1. 生产环境关闭 Debug，错误信息不返回给客户端
  2. CORS 只允许明确的来源
  3. 补齐 CSP、HSTS、X-Content-Type-Options 等安全头；只允许 TLS 1.2+
  4. 具体到本项：Read DEBUG from the environment and default to False.
- **怎么确认修好了：** Re-run scan-code; then exercise the endpoint with a malicious payload in a test environment.

### F66 · flask not pinned to an exact version  `[Low/Confirmed]`
- 类别：依赖与供应链 / CI · 谁来做：AI 可改配置 · 预计工作量：S–M · 编号键：`5ff565`
- 位置：requirements.txt:1
- 风险：Non-reproducible installs; new malicious versions installed automatically.
- **怎么修：**
  1. 确认可疑包名是否拼写错误，替换为正确的包
  2. 锁定依赖版本并提交锁文件
  3. GitHub Actions 固定到完整 commit SHA；不要在 pull_request_target 中检出 PR 代码
  4. 安装 osv-scanner 并下载离线库，补做已知漏洞检查
  5. 具体到本项：Pin with == and use hashes (pip-compile --generate-hashes / uv lock).

### F67 · HTTPS server without HSTS header  `[Low/Confirmed]`
- 类别：部署与容器 · 谁来做：AI 可改配置 · 预计工作量：S–M · 编号键：`964dc9`
- 位置：nginx.conf
- 风险：SSL stripping.
- **怎么修：**
  1. 去掉 privileged 和 Docker socket 挂载
  2. 数据库端口不对公网暴露（绑定 127.0.0.1 或内网）
  3. 容器使用非 root 用户；镜像固定版本
  4. 具体到本项：add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;

### F68 · No logging/audit framework detected  `[Low/Needs Review]`
- 类别：日志与审计 · 谁来做：AI 可改代码 · 预计工作量：M · 编号键：`b1e444`
- 位置：-
- 风险：Breaches go unnoticed; no forensics.
- **怎么修：**
  1. 记录登录、权限拒绝、支付和管理员操作等安全事件到结构化日志
  2. 日志里不要出现密码、token、完整请求体
  3. 具体到本项：Log auth events and admin actions with a structured logger; send to a retained store.

### F69 · server_tokens not disabled  `[Low/Confirmed]`
- 类别：部署与容器 · 谁来做：AI 可改配置 · 预计工作量：S–M · 编号键：`e96bd5`
- 位置：nginx.conf
- 风险：Helps attackers target known CVEs.
- **怎么修：**
  1. 去掉 privileged 和 Docker socket 挂载
  2. 数据库端口不对公网暴露（绑定 127.0.0.1 或内网）
  3. 容器使用非 root 用户；镜像固定版本
  4. 具体到本项：server_tokens off;

### F70 · No rule blocking dotfiles (.git/.env)  `[Low/Suspected]`
- 类别：部署与容器 · 谁来做：AI 可改配置 · 预计工作量：S–M · 编号键：`249ea8`
- 位置：nginx.conf
- 风险：Source/secret exposure.
- **怎么修：**
  1. 去掉 privileged 和 Docker socket 挂载
  2. 数据库端口不对公网暴露（绑定 127.0.0.1 或内网）
  3. 容器使用非 root 用户；镜像固定版本
  4. 具体到本项：location ~ /\.(?!well-known) { deny all; }

### F71 · MCP server connects to an unrecognised host  `[Low/Needs Review]`
- 类别：AI Agent / MCP 权限 · 谁来做：AI 可改配置，需要你确认 · 预计工作量：S · 编号键：`88bb25`
- 位置：.mcp.json
- 风险：Your agent sends prompts/tool data to this server.
- **先止损：**
  1. 如果怀疑已被利用：先停用相关 MCP 服务器或 Skill
- **怎么修：**
  1. 关闭 bypassPermissions / 自动批准，恢复逐项确认
  2. 文件系统类 MCP 只授权项目目录
  3. 固定 npx/uvx 包的版本；移除明文密钥并轮换
  4. 具体到本项：Confirm you trust the operator of this host.
