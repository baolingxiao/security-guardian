"""Plain-language verdict: can the website be released / can the Skill keep being used?

Four outcomes (the raw findings and the strict gate are kept unchanged for traceability):

  🔴 危险    credible evidence of a serious risk -> pause the release / disable the Skill.
             Credible = severity Critical AND (Confirmed, i.e. deterministic evidence such as a
             real key value or a `using (true)` policy, OR Suspected with high confidence, i.e.
             a traced source->sink flow or a correlated credential-read + network chain).
             A keyword hit alone never produces red.
  🟡 注意    a minor confirmed risk, or a serious lead that must be verified.
             Split into 已确认 (confirmed) and 待核实 (to verify).
  🟢 通过    required checks completed and nothing in scope needs handling. Style /
             readability notes, low-confidence low-severity hints and verified false
             positives do not affect it.
  ⚪ 检查未完成  required checks did not finish. Never shown as green. If red/yellow issues
             are already known they stay the headline and "检查未完成" is shown separately.
"""
from __future__ import annotations

from collections import OrderedDict

from .plan import PLAYBOOK, category

SEV_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Informational": 4}

OPEN = ("Confirmed", "Suspected", "Needs Review", "Risk Accepted")
# readability / housekeeping notes that never affect the verdict
STYLE_RULES = {"SKILL-OBF-004", "SKILL-HIDDEN-004", "SKILL-META-003", "SKILL-META-001", "SKILL-META-002", "DEPLOY-LOG-001",
               "SKILL-LINK-002", "SKILL-HIDDEN-001", "SKILL-PARSE-001"}

LEVELS = {
    "red": {"emoji": "🔴", "label": "危险", "color": "#c81e1e", "bg": "#fde8e8"},
    "yellow": {"emoji": "🟡", "label": "注意", "color": "#b7791f", "bg": "#fff8db"},
    "green": {"emoji": "🟢", "label": "通过", "color": "#0e9f6e", "bg": "#def7ec"},
    "incomplete": {"emoji": "⚪", "label": "检查未完成", "color": "#4b5563", "bg": "#eef0f3"},
}

# short Chinese impact / verification text per category (used in the summary only)
IMPACT_ZH = {
    "secret": "拿到这个凭据的人可以直接冒用你的账号或服务，可能产生费用或数据泄露。",
    "injection": "攻击者可以通过输入执行数据库语句或系统命令，读取或破坏数据。",
    "xss": "攻击者可以在用户浏览器里执行脚本，窃取登录状态。",
    "ssrf": "攻击者可以让服务器去访问内网或云平台的元数据，进而拿到内部凭据。",
    "path": "攻击者可以读取或覆盖服务器上的任意文件。",
    "redirect": "可被用来把用户引导到钓鱼网站。",
    "deser": "处理不可信数据时可能被执行任意代码。",
    "authz": "用户可能读取或修改别人的数据，或调用管理员功能。",
    "db": "任何人都可能用公开的密钥读写数据库里的数据。",
    "payment": "用户可能篡改金额或伪造支付成功，造成资金损失。",
    "auth": "登录状态可能被伪造或窃取，账号可能被接管。",
    "config": "错误配置会暴露内部信息，或削弱浏览器的安全保护。",
    "supply": "被篡改或抢注的依赖、CI 组件可能在你的机器或流水线上运行恶意代码。",
    "deploy": "一旦服务被攻破，攻击者能获得更高的服务器权限，或直接访问数据库等内部服务。",
    "agent": "AI Agent 可能在你不知情的情况下执行命令或读写文件。",
    "skill": "这个 Skill 可能在你不知情的情况下执行恶意操作或外传数据。",
    "ai": "提示词注入或越权工具调用可能泄露数据或执行危险操作。",
    "logging": "出事后难以发现和追查。",
    "other": "可能带来安全风险。",
}
VERIFY_ZH = {
    "injection": "打开该行，确认拼进查询或命令的值是否来自用户输入；如果是，改成参数化。",
    "authz": "用两个测试账号互相访问对方的资源：应返回 403/404。",
    "db": "只用公开的 anon key 查询该表：除公开数据外应读不到任何行。",
    "payment": "在支付沙箱里篡改金额、伪造回调：都应被拒绝。",
    "secret": "确认该值是否为真实可用的凭据（不要把它发给任何人或工具）；如果是，立即轮换。",
    "skill": "打开该文件对应位置，确认这段内容的真实用途；不确定时先把 Skill 移出 skills 目录。",
    "agent": "确认这项权限 / 服务器是否是你主动开启的；不是就关闭。",
}

# rule-specific Chinese actions (longest prefix wins); used for the top-3 actions
RULE_DO_ZH = [
    ("SECRET-PRIVATE-KEY", "立即作废这把私钥（重新生成密钥对或证书，并在用到它的服务器、平台上替换），然后从仓库中删除并清理 Git 历史"),
    ("SECRET-ENVFILE", "把 .env 加入 .gitignore；如果已经提交过，按“凭据泄露”处理并轮换里面的密钥"),
    ("SECRET-CLIENT", "去掉 NEXT_PUBLIC_/VITE_ 等公开前缀，只在服务端代码中读取这个密钥，并立即轮换"),
    ("SECRET-", "立即到对应服务商后台吊销并重新生成该凭据，新凭据放入环境变量；如曾提交到 Git，再清理历史"),
    ("DEPLOY-PERM-002", "把该凭据文件的权限改为仅本人可读（chmod 600），并确认它不在代码仓库里"),
    ("BL-FIREBASE-001", "把 Firebase 规则改为要求登录且只能访问自己的数据（request.auth.uid == 资源所属用户）"),
    ("BL-FIREBASE-002", "在 Firebase 规则中加入所有权判断：request.auth.uid == resource.data.userId"),
    ("BL-FIREBASE-003", "替换测试模式的临时公开规则，改为基于登录和所有权的规则"),
    ("BL-RLS-001", "为该表执行 ALTER TABLE … ENABLE ROW LEVEL SECURITY，并添加基于 auth.uid() 的策略"),
    ("BL-RLS-002", "把 using (true) 改为基于 auth.uid() = user_id 的条件；只有确实公开的只读数据才保留"),
    ("BL-SUPA", "前端只使用 anon key；service_role 密钥只放在服务端，并立即轮换"),
    ("BL-DB-001", "在 SECURITY DEFINER 函数中加入 SET search_path = ''，并在函数内校验调用者身份"),
    ("BL-DB-002", "撤销授予 anon/public 角色的写权限，改为通过已登录角色 + RLS 控制"),
    ("BL-IDOR", "在该接口的查询条件里加上“资源属于当前用户”（如 owner_id = 当前用户 id）"),
    ("BL-ADMIN", "在服务端为该管理员接口加角色校验，非管理员返回 403"),
    ("BL-MASS", "只从请求中取允许修改的字段（白名单），不要把整个请求体写入数据库"),
    ("BL-PAY-001", "金额改为由服务端按商品或价格 ID 计算，前端只传商品 ID"),
    ("BL-PAY-002", "用 stripe.webhooks.constructEvent（或对应服务商的签名校验）验证 Webhook，使用原始请求体"),
    ("BL-PAY-003", "按 event.id 记录已处理的事件，重复的直接跳过"),
    ("BL-PAY-004", "订单 / 支付状态只允许由服务端逻辑或已验签的 Webhook 修改"),
    ("BL-RATE", "为登录、注册、重置密码、验证码接口加上按 IP 和账号的限流"),
    ("BL-AI-001", "系统提示词保持固定，把用户输入作为独立的 user 消息传入"),
    ("BL-AI-002", "为执行命令、删除数据等高风险工具加参数校验和人工确认"),
    ("BL-AI-004", "向量检索时按当前用户 / 租户过滤"),
    ("BL-AI-003", "为模型调用设置 max_tokens 和每个用户的用量上限"),
    ("AUTH-JWT", "服务端用 verify 校验 JWT 签名并固定算法，不要只 decode"),
    ("AUTH-RESET", "重置令牌改用安全随机数，设置 1 小时内过期并一次性使用"),
    ("AUTH-ROUTE", "确认该接口是否应要求登录；需要的话加上身份校验"),
    ("PY-SQLI", "改成参数化查询，例如 cursor.execute('… WHERE id = %s', (value,))"),
    ("JS-SQLI", "改成参数化查询（占位符 + 参数数组），不要用模板字符串拼接 SQL"),
    ("PY-CMDI", "改用 subprocess.run([...], shell=False) 并校验参数，不要拼接命令字符串"),
    ("JS-CMDI", "改用 execFile/spawn 加参数数组，不要用 exec 拼接命令"),
    ("PY-SSTI", "改用 render_template + 固定模板文件，把用户数据作为变量传入"),
    ("PY-EVAL", "去掉 eval/exec，改为明确的解析逻辑"),
    ("JS-EVAL", "去掉 eval / new Function，改为明确的逻辑"),
    ("PY-DESER", "改用 JSON 或 yaml.safe_load，不要反序列化不可信数据"),
    ("JS-DESER", "改用 JSON.parse 或安全的 YAML 模式"),
    ("PY-SSRF", "为请求的目标地址加白名单，并拒绝内网和云元数据地址"),
    ("JS-SSRF", "为请求的目标地址加白名单，并拒绝内网和云元数据地址"),
    ("PY-PATH", "对文件路径做规范化后校验仍在允许的目录内"),
    ("JS-PATH", "对文件路径做规范化后校验仍在允许的目录内"),
    ("PY-UPLOAD", "使用 secure_filename、扩展名白名单和随机文件名，并限制大小"),
    ("PY-REDIRECT", "只允许站内相对路径或白名单域名作为跳转目标"),
    ("JS-REDIRECT", "只允许站内相对路径或白名单域名作为跳转目标"),
    ("PY-XSS", "不要把用户数据标记为安全 HTML，交给模板自动转义"),
    ("JS-XSS", "用框架默认的文本渲染；确需 HTML 时先用 DOMPurify 净化"),
    ("PY-TLS", "去掉 verify=False，修好证书链"),
    ("JS-TLS", "去掉 rejectUnauthorized: false，修好证书链"),
    ("CFG-DEBUG", "生产环境关闭 debug（从环境变量读取，默认关闭）"),
    ("CFG-CORS", "把 CORS 改为只允许明确的来源域名"),
    ("JS-CORS", "把 CORS 改为只允许明确的来源域名"),
    ("CFG-COOKIE", "生产环境开启 Cookie 的 Secure / HttpOnly"),
    ("JS-COOKIE", "Cookie 设置 httpOnly: true、secure: true、sameSite: 'lax'"),
    ("WEB-COOKIE", "为会话 Cookie 加上 Secure、HttpOnly、SameSite"),
    ("WEB-CSP", "添加 Content-Security-Policy 响应头"),
    ("WEB-HSTS", "添加 Strict-Transport-Security 响应头"),
    ("WEB-CORS", "服务端只对白名单来源返回 Access-Control-Allow-Origin"),
    ("WEB-DEBUG", "关闭生产环境的调试模式和错误堆栈输出"),
    ("WEB-EXPOSE", "在 Web 服务器上禁止访问该路径，并把文件移出网站根目录；如含密钥立即轮换"),
    ("WEB-SRCMAP", "关闭生产环境的 source map 公开访问"),
    ("WEB-HTTPS", "把所有 HTTP 请求 301 跳转到 HTTPS"),
    ("WEB-TLS", "更换有效证书，并只允许 TLS 1.2 及以上"),
    ("WEB-", "按详细报告补齐该项安全配置"),
    ("DEP-ROOT", "在 Dockerfile 中安装完依赖后加一行 USER 指令，用非 root 用户运行"),
    ("DEP-IMG", "把基础镜像固定到具体版本（最好再加 @sha256 摘要）"),
    ("DEP-RCE", "不要把下载的脚本直接交给 shell；先下载、校验哈希再执行"),
    ("DEP-TYPO", "确认这个包名是否拼写错误；是的话换成正确的包"),
    ("DEP-PIN", "把依赖版本固定，并提交锁文件"),
    ("DEP-LOCK", "生成并提交锁文件（package-lock.json 等），CI 用 npm ci 安装"),
    ("DEP-SRC", "改为从官方源安装固定版本，或固定到具体 commit"),
    ("DEP-IDX", "只保留一个可信的包索引，避免依赖混淆"),
    ("DEP-SCRIPT", "删除或审查这个安装脚本"),
    ("DEP-CVE", "把该依赖升级到已修复的版本"),
    ("CI-PRT", "改用 pull_request 触发，或在 pull_request_target 中不要检出和运行 PR 代码"),
    ("CI-INJ", "把 ${{ github.event… }} 先放进 env 变量，在脚本里用 \"$变量\" 引用"),
    ("CI-PIN", "把 Action 固定到完整的 commit SHA"),
    ("CI-PERM", "在工作流顶部加 permissions: contents: read，按需最小授权"),
    ("DEPLOY-CONT", "去掉 privileged 和 Docker socket 挂载"),
    ("DEPLOY-DB", "不要把数据库端口映射到公网，改为 127.0.0.1:端口 或仅内网访问"),
    ("DEPLOY-NGINX", "按详细报告调整 Nginx 配置（关闭目录列表、隐藏版本、拦截隐藏文件）"),
    ("DEPLOY-TLS", "Nginx 只启用 TLSv1.2 和 TLSv1.3"),
    ("DEPLOY-K8S", "按受限 Pod 安全标准调整（非 root、禁止特权）"),
    ("DEPLOY-", "按详细报告调整部署配置"),
    ("AGENT-PERM", "关闭 bypassPermissions / 自动批准，恢复逐项确认；Shell 权限只允许具体命令"),
    ("AGENT-MCP", "关闭 enableAllProjectMcpServers，逐个确认要启用的 MCP 服务器"),
    ("AGENT-HOOK", "检查这个 hook 是不是你自己装的；不是就删除"),
    ("MCP-FS", "把文件系统 MCP 的授权目录改成具体的项目文件夹"),
    ("MCP-SUPPLY", "把 MCP 服务器的包版本固定为具体版本号"),
    ("MCP-PERM", "去掉 MCP 工具的自动批准"),
    ("MCP-EXEC", "确认是否需要这个能执行命令的 MCP 服务器；不需要就移除"),
    ("MCP-NET-001", "把远程 MCP 地址改为 https"),
    ("MCP-CONT", "去掉 MCP 容器的 privileged、Docker socket 和宿主机目录挂载"),
    ("MCP-", "按详细报告调整该 MCP 配置"),
    ("SKILL-", "停用该 Skill（移出 skills 目录），确认来源可信后再重新安装"),
]


RULE_TITLE_ZH = [
    ("SECRET-PRIVATE-KEY", "私钥泄露"), ("SECRET-SUPABASE-SERVICE-ROLE", "Supabase service_role 密钥泄露"),
    ("SECRET-AWS", "AWS 密钥泄露"), ("SECRET-GITHUB", "GitHub 令牌泄露"), ("SECRET-OPENAI", "OpenAI 密钥泄露"),
    ("SECRET-ANTHROPIC", "Anthropic 密钥泄露"), ("SECRET-STRIPE", "Stripe 密钥泄露"), ("SECRET-DB-URL", "数据库密码泄露"),
    ("SECRET-CLIENT", "密钥被打包进前端代码"), ("SECRET-ENVFILE", ".env 文件未被 Git 忽略"), ("SECRET-MCP", "MCP 配置里有明文密钥"),
    ("SECRET-JWT", "代码里有 JWT 令牌"), ("SECRET-GENERIC", "代码里有硬编码密钥"), ("SECRET-", "凭据泄露"),
    ("DEPLOY-PERM-002", "凭据文件权限过宽"),
    ("BL-FIREBASE-001", "Firebase 数据对所有人开放读写"), ("BL-FIREBASE-002", "Firebase 只校验登录、不校验数据归属"),
    ("BL-FIREBASE-003", "Firebase 仍是测试模式规则"), ("BL-RLS-001", "数据表没有开启行级权限（RLS）"),
    ("BL-RLS-002", "RLS 策略允许所有人访问"), ("BL-SUPA", "前端使用了 service_role 密钥"), ("BL-DB-001", "数据库函数存在提权风险"),
    ("BL-DB-002", "匿名用户拥有写权限"), ("BL-IDOR", "可能可以访问别人的数据（越权）"), ("BL-ADMIN", "管理员接口缺少后端权限校验"),
    ("BL-MASS", "用户可修改不该改的字段"), ("BL-PAY-001", "支付金额由前端决定"), ("BL-PAY-002", "支付回调未验签"),
    ("BL-PAY-003", "支付回调可能重复发货"), ("BL-PAY-004", "订单状态可被用户修改"), ("BL-RATE", "登录等接口缺少限流"),
    ("BL-AI-001", "用户输入拼进了系统提示词"), ("BL-AI-002", "AI 工具可执行危险操作"), ("BL-AI-004", "知识库检索未按用户隔离"),
    ("BL-AI-003", "AI 调用没有用量上限"), ("BL-CLIENTAUTHZ", "权限判断只在前端"),
    ("AUTH-JWT", "JWT 未正确验签"), ("AUTH-RESET", "重置密码令牌不安全"), ("AUTH-ROUTE", "修改数据的接口未见身份校验"),
    ("PY-SQLI", "SQL 注入"), ("JS-SQLI", "SQL 注入（疑似）"), ("PY-CMDI", "命令注入"), ("JS-CMDI", "命令注入（疑似）"),
    ("PY-SSTI", "模板注入"), ("PY-EVAL", "动态执行代码"), ("JS-EVAL", "动态执行代码"), ("PY-DESER", "不安全的反序列化"),
    ("JS-DESER", "不安全的反序列化"), ("PY-SSRF", "服务端请求伪造（SSRF）"), ("JS-SSRF", "服务端请求伪造（SSRF）"),
    ("PY-PATH", "路径穿越"), ("JS-PATH", "路径穿越"), ("PY-UPLOAD", "文件上传未做校验"), ("PY-REDIRECT", "开放重定向"),
    ("JS-REDIRECT", "开放重定向"), ("PY-XSS", "跨站脚本（XSS）"), ("JS-XSS", "跨站脚本（XSS）"), ("PY-TLS", "关闭了证书校验"),
    ("JS-TLS", "关闭了证书校验"), ("CFG-DEBUG-003", "调试服务器暴露在所有网卡上"), ("CFG-DEBUG", "开启了调试模式"),
    ("CFG-CORS", "CORS 过于宽松"), ("JS-CORS", "CORS 过于宽松"), ("CFG-COOKIE", "Cookie 安全标志被关闭"),
    ("JS-COOKIE", "Cookie 安全标志不完整"), ("WEB-COOKIE", "Cookie 安全标志不完整"), ("WEB-CSP", "缺少内容安全策略（CSP）"),
    ("WEB-HSTS", "缺少 HSTS"), ("WEB-CORS", "CORS 接受任意来源"), ("WEB-DEBUG", "网站暴露调试信息"),
    ("WEB-EXPOSE", "敏感文件可被公开访问"), ("WEB-SRCMAP", "源码映射文件公开"), ("WEB-HTTPS", "未强制 HTTPS"),
    ("WEB-TLS", "TLS 证书或协议有问题"), ("WEB-HDR", "缺少浏览器安全头"), ("WEB-INFO", "泄露服务器版本"),
    ("DEP-ROOT", "容器以 root 身份运行"), ("DEP-IMG", "基础镜像未固定版本"), ("DEP-RCE", "构建时直接执行远程脚本"),
    ("DEP-TYPO", "疑似拼写抢注的依赖包"), ("DEP-PIN", "依赖未固定版本"), ("DEP-LOCK", "缺少依赖锁文件"),
    ("DEP-SRC", "依赖来自非官方来源"), ("DEP-IDX", "使用了额外的包索引"), ("DEP-SCRIPT", "危险的安装脚本"),
    ("DEP-CVE", "依赖存在已知漏洞"), ("DEP-TOOL", "安装了被投毒的安全工具"),
    ("CI-PRT", "CI 在高权限下运行了外部 PR 代码"), ("CI-INJ", "CI 脚本注入"), ("CI-PIN", "CI 组件未固定版本"),
    ("CI-PERM", "CI 令牌权限过大"), ("DEPLOY-CONT-002", "容器挂载了 Docker socket"), ("DEPLOY-CONT", "容器权限过大"),
    ("DEPLOY-DB", "数据库端口暴露到公网"), ("DEPLOY-NGINX", "Nginx 配置不安全"), ("DEPLOY-TLS", "启用了过时的 TLS 协议"),
    ("DEPLOY-K8S", "Pod 安全设置过弱"), ("AGENT-PERM-001", "Agent 关闭了所有确认提示"), ("AGENT-PERM", "Agent 预先放开了危险权限"),
    ("AGENT-MCP", "自动启用项目里的所有 MCP 服务器"), ("AGENT-HOOK", "Agent hook 会自动执行命令"),
    ("MCP-FS", "MCP 可以访问整个硬盘或主目录"), ("MCP-SUPPLY", "MCP 服务器使用未固定版本的包"), ("MCP-PERM", "MCP 工具被自动批准"),
    ("MCP-EXEC", "MCP 服务器可以执行命令"), ("MCP-NET-001", "远程 MCP 使用明文 HTTP"), ("MCP-CONT", "MCP 容器权限过大"),
    ("SKILL-EXFIL-010", "读取凭据并且能联网外传"), ("SKILL-EXFIL", "读取凭据或敏感文件"), ("SKILL-RCE", "下载远程脚本并直接执行"),
    ("SKILL-NET-002", "连接常用于收集窃取数据的地址"), ("SKILL-NET", "向外部上传数据"), ("SKILL-PI", "包含提示词注入指令"),
    ("SKILL-HIDDEN-002", "包含肉眼看不见的隐藏字符"), ("SKILL-HIDDEN-003", "在注释里藏了给 AI 的指令"),
    ("SKILL-HIDDEN-005", "把文本伪装成二进制来躲避检查"), ("SKILL-PERSIST", "会在系统里留下自启动项"), ("SKILL-PRIV", "要求提升权限"),
    ("SKILL-OBF", "代码经过混淆"), ("SKILL-CMD", "包含破坏性命令"), ("SKILL-SANDBOX", "试图逃逸沙箱"), ("SKILL-PERM", "预先放开了任意 Shell 权限"),
    ("SKILL-LINK", "符号链接指向 Skill 之外"), ("SKILL-BIN", "包含无法审查的可执行文件"), ("SKILL-SUPPLY", "运行时安装第三方包"),
    ("SKILL-INTEG", "Skill 在审查后被修改过"), ("SKILL-FILE", "写入系统或隐藏目录"),
]


def rule_title(rule_id: str, fallback: str) -> str:
    best, out = "", fallback
    for p, txt in RULE_TITLE_ZH:
        if rule_id.startswith(p) and len(p) > len(best):
            best, out = p, txt
    return out


def rule_do(rule_id: str, fallback: str) -> str:
    best = ""
    for p, txt in RULE_DO_ZH:
        if rule_id.startswith(p) and len(p) > len(best):
            best, out = p, txt
    return out if best else fallback


CHECK_FIX_ZH = {
    "cve-database": "安装 osv-scanner（例如 brew install osv-scanner），联网运行一次 osv-scanner --offline --download-offline-databases . 下载离线漏洞库，然后重新扫描",
    "coverage": "查看详细结果中“coverage”一项列出的文件；拆分过大的文件，或用 --path 单独扫描深层目录",
    "git-history": "确认 .git 是正常的仓库目录，再重新运行 scan-secrets",
    "website-budget": "在策略文件中适当调高 website.max_requests 后重新扫描",
    "website-runtime": "在策略文件中适当调高 website.max_runtime_seconds 后重新扫描",
    "website-exposure-probe": "调高请求上限后用 --level safe-probe 重新扫描",
    "website-fetch": "确认网站已经启动并且地址正确",
    "self-manifest": "从可信来源重新安装 Security Guardian",
    "manual": "按报告「人工核查清单」逐项手动验证，确认后运行 decide <目录> --item MANUAL-xxx --verified --reason \"做了什么、结果如何\" 签核",
}
MODULE_ZH = {"secrets": "密钥泄露", "source_code": "源代码", "business_logic": "业务逻辑与权限", "dependencies": "依赖与供应链",
             "deployment": "部署配置", "mcp": "MCP / Agent 配置", "manual": "人工核查", "skills": "Skill", "website": "网站配置", "self_audit": "自身完整性"}

CHECK_ZH = {
    "cve-database": "已知漏洞（CVE）检查没有完成：本机未安装 osv-scanner 或其离线漏洞库已过期",
    "coverage": "有文件因过大或目录层级过深没有被扫描",
    "git-history": "Git 历史扫描没有完成",
    "website-budget": "网站扫描达到请求上限，部分检查没有执行",
    "website-runtime": "网站扫描超时，部分检查没有执行",
    "website-exposure-probe": "敏感路径探测没有全部完成",
    "website-fetch": "网站首页无法访问",
    "self-manifest": "无法校验 Guardian 自身的完整性",
    "runtime": "扫描超时",
    "scope": "扫描范围有误",
    "internal": "扫描器内部错误",
    "manual": "人工核查清单中有项目尚未签核（这些项静态分析无法判定，没有自动检查）",
}

# attack-checklist rules (rules/app_rules.json and statement-level checks)
RULE_TITLE_ZH += [
    ("JS-UPLOAD-001", "文件上传不限类型"), ("JS-UPLOAD-002", "文件上传不限大小"), ("BL-UPLOAD-003", "上传允许 SVG / HTML（存储型 XSS）"),
    ("PY-UPLOAD-002", "文件上传未做校验"), ("AUTH-OTP-001", "验证码可被预测"), ("AUTH-OTP-002", "验证码没有错误次数限制"),
    ("AUTH-OTP-003", "验证码不过期"), ("AUTH-OTP-004", "接口直接返回了验证码 / 重置令牌"), ("AUTH-ENUM", "可以探测账号是否存在"),
    ("AUTH-RESET-003", "重置链接域名可被伪造"), ("AUTH-RESET-004", "重置链接可以重复使用"), ("AUTH-REAUTH", "改邮箱 / 密码不需要再次验证"),
    ("AUTH-SESSION-001", "登录后没有更换会话"), ("AUTH-SESSION-002", "登出后会话仍然有效"), ("AUTH-JWT-005", "JWT 签名密钥是弱口令或写死在代码里"),
    ("AUTH-TOKEN", "登录令牌存放在 localStorage"), ("AUTH-OAUTH", "第三方登录缺少 state / PKCE"), ("AUTH-CSRF", "缺少 CSRF 防护"),
    ("AUTH-SEED", "种子数据里有默认管理员密码"), ("BL-PAY-005", "购买数量没有范围校验"), ("BL-PAY-006", "价格 / 套餐由用户决定"),
    ("BL-PAY-007", "支付成功页直接开通权益"), ("BL-PAY-008", "退款 / 取消后没有收回权益"), ("BL-COUPON", "优惠券没有使用次数限制"),
    ("BL-RACE", "余额 / 库存存在并发竞态风险"), ("BL-REFERRAL", "邀请奖励可被自刷"), ("BL-TENANT", "可能跨租户访问数据"),
    ("BL-EXPOSE", "接口返回了整条用户记录"), ("BL-PAGE", "分页没有上限"), ("BL-CRON", "定时任务接口谁都能调用"),
    ("BL-MASS-002", "用用户可改的 user_metadata 判断权限"), ("BL-GQL", "GraphQL 没有限制"), ("BL-RLS-003", "用户可以改自己的角色 / 余额列"),
    ("BL-STORAGE", "存储桶权限过宽"), ("BL-RPC", "数据库函数可被匿名调用"), ("BL-FIREBASE-004", "Firebase 用户可改自己的角色字段"),
    ("BL-AI-005", "AI 会执行外部内容里的指令（间接提示注入）"), ("BL-AI-006", "AI 输出被当作 HTML 渲染"),
    ("BL-AI-007", "AI 输出被当作 SQL / 命令执行"), ("BL-AI-008", "系统提示词里有密钥"), ("BL-AI-009", "AI 模型 / 用量由用户决定"),
    ("BL-AI-010", "AI 接口没有登录和限流"), ("BL-AI-011", "AI 工具可以退款 / 删除且无需确认"), ("JS-NOSQL", "NoSQL 注入"),
    ("PY-NOSQL", "NoSQL 注入"), ("JS-SSTI", "模板注入"), ("JS-PROTO", "原型链污染"), ("JS-REDOS", "正则拒绝服务"), ("PY-REDOS", "正则拒绝服务"),
    ("JS-CSV", "CSV 公式注入"), ("PY-CSV", "CSV 公式注入"), ("JS-EMAIL", "邮件内容注入"), ("PY-EMAIL", "邮件内容注入"),
    ("JS-XXE", "XML 外部实体（XXE）"), ("PY-XXE", "XML 外部实体（XXE）"), ("SECRET-CLIENT-002", "浏览器里直接带着私密密钥调用第三方 API"),
    ("SECRET-LOG", "日志里有密码 / 令牌"), ("DEPLOY-SRCMAP", "生产构建会公开源码映射"), ("DEPLOY-DBADMIN", "部署了数据库管理面板"),
    ("DEPLOY-BACKUP", "公开目录里有备份 / 数据库导出"), ("DEPLOY-S3", "对象存储桶公开"), ("WEB-BACKUP", "备份文件可以被下载"),
    ("WEB-DBADMIN", "数据库管理面板可从公网访问"), ("WEB-APIDOCS", "API 文档公开"), ("WEB-DEBUG-003", "调试 / 监控端点公开"),
    ("WEB-GQL", "GraphQL 自省在生产开启"), ("BL-EMAIL", "发邮件接口没有限流"), ("BL-SMS", "发短信接口没有限流"),
    ("JS-BODY", "请求体大小上限过大"), ("DEP-SLOP", "引用了未声明 / 未锁定的依赖包"),
]
RULE_DO_ZH += [
    ("BL-PAY-007", "只在已验签的支付 webhook 里开通权益；成功页最多展示状态"),
    ("BL-RLS-003", "撤销用户对敏感列的 UPDATE 权限（或用触发器禁止修改），角色 / 余额只由后端写入"),
    ("BL-MASS-002", "把角色和套餐放到 app_metadata 或用户不可写的表里"),
    ("BL-AI-007", "不要执行模型输出；改为让模型只选择预定义的查询或操作"),
    ("BL-AI-010", "给 AI 接口加登录、按用户限流和每日配额，并在供应商后台设置消费上限"),
    ("WEB-BACKUP", "立即删除可下载的备份文件并轮换其中的密钥"), ("DEPLOY-BACKUP", "把备份 / 导出文件移出公开目录"),
    ("AUTH-JWT-005", "换成随机长密钥并只从环境变量读取，已上线的要立即更换"),
    ("AUTH-OTP-004", "响应里不要返回验证码或令牌，只通过短信 / 邮件发送"),
    ("SECRET-CLIENT-002", "把调用挪到服务端接口，并立即吊销、更换已暴露的密钥"),
]


def classify(f: dict) -> str:
    st, sev, conf = f["status"], f["severity"], f.get("confidence", "medium")
    if sev == "Low" and st == "Confirmed" and conf == "low" and st in OPEN:
        return "noise"  # low-confidence hardening hint
    if st not in OPEN:
        return "closed"  # Fixed / Verified / False Positive / Not Tested / Not Applicable
    if f["rule_id"] in STYLE_RULES:
        return "noise"
    if st == "Risk Accepted":
        return "yellow_confirmed"
    if sev == "Critical" and (st == "Confirmed" or (st == "Suspected" and conf == "high")):
        return "red"
    if sev == "Informational":
        return "noise"
    if sev == "Low" and st != "Confirmed":
        return "noise"
    return "yellow_confirmed" if st == "Confirmed" else "yellow_verify"


def _loc(f: dict) -> str:
    return f"{f['file']}:{f['line']}" if f.get("line") else (f.get("file") or "")


def _subject_of(f: dict, skill_dirs: list[str]) -> str | None:
    fp = f.get("file") or ""
    for s in sorted(skill_dirs, key=len, reverse=True):
        if fp == s or fp.startswith(s.rstrip("/") + "/"):
            return s
    return None


def _subject_kind(mode: str) -> str:
    if mode in ("scan-skills",):
        return "skill"
    if mode == "scan-installed":
        return "installed"
    if mode == "scan-mcp":
        return "agent"
    if mode == "self-audit":
        return "guardian"
    return "website"


def _skill_name(path: str) -> str:
    return path.rstrip("/").split("/")[-1] or path


def _incomplete_reasons(d: dict) -> list[str]:
    g = d.get("gate") or {}
    out = []
    names_failed = {c["name"] for c in d["checks"] if (c["state"] == "failed") or (c["state"] == "skipped" and c["required"])}
    for c in d["checks"]:
        if c["name"] in names_failed and (c["required"] or c["state"] == "failed"):
            out.append(CHECK_ZH.get(c["name"].split(":")[0], f"检查“{c['name']}”没有完成"))
    for r in g.get("incomplete", []):
        if "did not complete any check" in r:
            out.append(f"必要的检查模块没有运行（{r.split(chr(39))[1] if chr(39) in r else r}）")
    if d.get("errors"):
        out.append(f"扫描过程中出现 {len(d['errors'])} 个错误")
    seen, uniq = set(), []
    for x in out:
        if x not in seen:
            seen.add(x)
            uniq.append(x)
    return uniq if (g.get("incomplete") or d.get("errors")) else []


def _incomplete_fixes(d: dict) -> list[str]:
    out = []
    for c in d["checks"]:
        if c["state"] == "failed" or (c["state"] == "skipped" and c["required"]):
            fx = CHECK_FIX_ZH.get(c["name"].split(":")[0])
            if fx and fx not in out:
                out.append(fx)
    return out[:3]


def _scope(d: dict) -> str:
    mods = []
    for c in d["checks"]:
        if c["state"] == "completed" and c["module"] in MODULE_ZH and MODULE_ZH[c["module"]] not in mods:
            mods.append(MODULE_ZH[c["module"]])
    files = (d.get("stats") or {}).get("files_seen")
    return "本次检查了：" + "、".join(mods) + (f"（共 {files} 个文件）" if files else "") if mods else ""


def _action(group: list[dict], cls: str, kind: str) -> dict:
    f = group[0]
    cat = category(f["rule_id"])
    pb = PLAYBOOK[cat]
    locs = [_loc(x) for x in group if _loc(x)]
    where = "、".join(locs[:3]) + (f" 等 {len(locs)} 处" if len(locs) > 3 else "")
    generic = "按详细报告中该项的修复建议处理"
    if cls == "red":
        do = rule_do(f["rule_id"], (pb[3] or pb[4] or [generic])[0])
        if kind in ("skill", "installed") and cat == "skill":
            do = "立即停用：把该 Skill 目录移出 skills 文件夹，不要运行它的任何脚本；如果已经运行过，轮换本机的凭据（SSH、云平台、API Key）"
        tag = "立即处理"
    elif cls == "yellow_confirmed":
        do = rule_do(f["rule_id"], generic)
        tag = "已确认 · 最小修复"
        if f["status"] == "Risk Accepted":
            tag, do = "已接受风险", f"已于报告外记录接受风险（到期 {f.get('extra', {}).get('accepted_until', '?')}），到期前请修复"
    else:
        do = VERIFY_ZH.get(cat, "打开该位置确认是否属实") + "；属实则" + rule_do(f["rule_id"], generic) + "，不属实可标记为误报"
        if cat in VERIFY_ZH:
            do = VERIFY_ZH[cat] + " 属实则：" + rule_do(f["rule_id"], generic) + "。"
        tag = "待核实 · 核实步骤"
    titles = []
    for x in group:
        t = rule_title(x["rule_id"], x["title"])
        if t not in titles:
            titles.append(t)
    joined = "、".join(titles[:3]) + (" 等" if len(titles) > 3 else "")
    title = joined
    if kind in ("skill", "installed") and cat == "skill" and group and group[0].get("_skill"):
        title = f"Skill「{group[0]['_skill']}」：{joined}"
    elif cat == "secret" and len(group) > 1:
        title = f"{joined}（共 {len(group)} 处）"
    return {"level": cls, "tag": tag, "title": title, "where": where, "evidence": f.get("evidence", ""),
            "impact": IMPACT_ZH.get(cat, IMPACT_ZH["other"]), "do": do, "count": len(group), "category": cat}


def compute(d: dict) -> dict:
    """d = ScanResult.to_dict() (findings, checks, gate, stats, mode)."""
    mode = d.get("mode", "")
    kind = _subject_kind(mode)
    findings = d["findings"]
    buckets = {"red": [], "yellow_confirmed": [], "yellow_verify": [], "noise": [], "closed": []}
    for f in findings:
        buckets[classify(f)].append(f)
    incomplete = _incomplete_reasons(d)

    skill_dirs = list((d.get("stats") or {}).get("skills", {}).keys())
    for f in findings:
        sd = _subject_of(f, skill_dirs) if skill_dirs else None
        if sd:
            f["_skill"] = _skill_name(sd)

    # merge by root cause: all leaked credentials (and their file-permission notes) form one
    # incident; in Skill audits one suspicious Skill is one root cause; otherwise rule-level.
    def root(f: dict) -> str:
        cat = category(f["rule_id"])
        if f.get("_skill") and cat == "skill":
            return "skill:" + f["_skill"]
        if cat == "secret" or f["rule_id"] in ("DEPLOY-PERM-002",):
            return "secret"
        return f["rule_id"]

    def groups(items: list[dict]) -> list[list[dict]]:
        od: "OrderedDict[str, list]" = OrderedDict()
        for f in sorted(items, key=lambda x: SEV_ORDER[x["severity"]]):
            od.setdefault(root(f), []).append(f)
        return list(od.values())

    actions, covered = [], set()
    red_groups = groups(buckets["red"])
    for gr in red_groups:
        actions.append(_action(gr, "red", kind))
        covered.add(root(gr[0]))
    yellow = [(gr, "yellow_confirmed") for gr in groups(buckets["yellow_confirmed"])] + \
             [(gr, "yellow_verify") for gr in groups(buckets["yellow_verify"])]
    # a serious unverified lead outranks a minor confirmed issue
    yellow.sort(key=lambda t: (min(SEV_ORDER[x["severity"]] for x in t[0]), 0 if t[1] == "yellow_confirmed" else 1))
    for gr, cls in yellow:
        if root(gr[0]) in covered:
            continue  # same root cause as a red item already listed
        actions.append(_action(gr, cls, kind))
    root_causes = len(actions)
    actions = actions[:3]

    level = "red" if buckets["red"] else ("yellow" if buckets["yellow_confirmed"] or buckets["yellow_verify"] else "green")
    headline_level = level
    if level == "green" and incomplete:
        headline_level = "incomplete"

    # per-skill verdicts
    subjects = []
    if kind in ("skill", "installed") and skill_dirs:
        per: dict[str, str] = {s: "green" for s in skill_dirs}
        for f in findings:
            s = _subject_of(f, skill_dirs)
            c = classify(f)
            if s is None or c in ("noise", "closed"):
                continue
            cur = per[s]
            new = "red" if c == "red" else "yellow"
            if cur != "red" and (new == "red" or cur == "green"):
                per[s] = new
        for s, lv in per.items():
            subjects.append({"name": _skill_name(s), "path": s, "level": lv,
                             "line": {"red": "停用", "yellow": "核实后再用", "green": "可以继续使用"}[lv]})
        subjects.sort(key=lambda x: ({"red": 0, "yellow": 1, "green": 2}[x["level"]], x["name"]))
    red_skills = [s["name"] for s in subjects if s["level"] == "red"]

    # headline: first line says what to pause
    what = {"website": "网站", "skill": "Skill", "installed": "已安装的 Skill / Agent 配置", "agent": "Agent / MCP 配置",
            "guardian": "Security Guardian"}[kind]
    if headline_level == "red":
        if red_skills:
            head = "停用 Skill：" + "、".join(red_skills[:5]) + (" 等" if len(red_skills) > 5 else "")
        elif kind == "website":
            head = "暂停发布网站"
        elif kind in ("agent", "installed"):
            head = "暂停使用相关 Agent 配置 / MCP 服务器"
        else:
            head = f"暂停使用{what}"
        a = actions[0]
        reason = f"有可信证据表明存在严重风险：{a['title']}（{a['where'] or '见下方证据'}）。"
    elif headline_level == "yellow":
        n_c, n_v = len(groups(buckets["yellow_confirmed"])), len(groups(buckets["yellow_verify"]))
        serious_leads = [f for f in buckets["yellow_verify"] if f["severity"] in ("Critical", "High")]
        n_s = len(groups(serious_leads))
        if n_s:
            head = {"website": f"发布前先核实 {n_s} 个严重线索", "skill": f"核实 {n_s} 个严重线索后再用",
                    "installed": f"核实 {n_s} 个严重线索后再用", "agent": f"核实 {n_s} 个严重线索后再用",
                    "guardian": f"核实 {n_s} 个线索"}[kind]
        else:
            head = {"website": "可以发布，建议处理下列轻微问题", "skill": "可以继续使用，建议处理下列轻微问题",
                    "installed": "可以继续使用，建议处理下列轻微问题", "agent": "可以继续使用，建议调整下列配置",
                    "guardian": "可以继续使用"}[kind]
        parts = []
        if n_c:
            parts.append(f"{n_c} 个已确认的轻微风险")
        if n_v:
            parts.append(f"{n_v} 个需要核实的线索")
        reason = "发现 " + "、".join(parts) + "；目前没有可信证据表明存在严重风险。"
    elif headline_level == "incomplete":
        head = "暂不能下结论"
        reason = "必要检查没有全部完成，所以不能判定为通过：" + "；".join(incomplete[:2]) + "。"
    else:
        head = {"website": "可以发布", "skill": "可以继续使用", "installed": "可以继续使用", "agent": "配置可以继续使用",
                "guardian": "可以继续使用"}[kind]
        reason = "必要检查已全部完成，本次范围内未发现需要处理的安全风险。"
        if buckets["noise"]:
            reason += f"（另有 {len(buckets['noise'])} 条不影响结论的低风险提示，已折叠。）"

    meta = LEVELS[headline_level]
    return {
        "level": headline_level, "risk_level": level, "emoji": meta["emoji"], "label": meta["label"], "color": meta["color"],
        "bg": meta["bg"], "subject": kind, "headline": f"{meta['emoji']} {meta['label']}｜{head}", "reason": reason,
        "actions": actions, "root_causes": root_causes, "incomplete": incomplete,
        "incomplete_fixes": _incomplete_fixes(d) if incomplete else [], "scope": _scope(d),
        "show_incomplete_badge": bool(incomplete) and headline_level != "incomplete",
        "subjects": subjects,
        "counts": {"red": len(buckets["red"]), "yellow_confirmed": len(buckets["yellow_confirmed"]),
                   "yellow_verify": len(buckets["yellow_verify"]), "noise": len(buckets["noise"]), "closed": len(buckets["closed"])},
        "rule": "红：严重且有可信证据（已确认，或高置信度的证据链）；黄：轻微的已确认风险，或需要核实的线索；"
                "绿：必要检查完成且无需处理的风险；关键词命中本身不会判红。",
    }


EXIT = {"red": 2, "incomplete": 3, "yellow": 0, "green": 0}


def exit_code(v: dict) -> int:
    if v["level"] == "red":
        return 2
    if v["level"] == "incomplete" or v["incomplete"]:
        return 3
    return 0


def to_markdown(v: dict) -> str:
    L = [f"## {v['headline']}", "", v["reason"], ""]
    if v.get("scope"):
        L += [f"_{v['scope']}_", ""]
    if v["show_incomplete_badge"]:
        L += [f"> ⚪ **检查未完成**：{'；'.join(v['incomplete'][:3])}。结论可能不完整。", ""]
    if v.get("incomplete_fixes"):
        L.append("**如何完成检查：**")
        L += [f"- {x}" for x in v["incomplete_fixes"]]
        L.append("")
    if v["actions"]:
        L.append("### 最重要的行动" + (f"（共 {v['root_causes']} 个根因，这里列出前 3 个）" if v["root_causes"] > 3 else ""))
        L.append("")
        for i, a in enumerate(v["actions"], 1):
            mark = {"red": "🔴", "yellow_confirmed": "🟡", "yellow_verify": "🟡"}[a["level"]]
            L.append(f"{i}. {mark} **{a['title']}**（{a['tag']}）")
            if a["where"]:
                L.append(f"   - 位置：`{a['where'].replace('`', 'ˋ')}`")
            if a["evidence"]:
                L.append(f"   - 证据：`{a['evidence'][:160].replace('`', 'ˋ')}`")
            L.append(f"   - 影响：{a['impact']}")
            L.append(f"   - {'立即处理' if a['level'] == 'red' else ('最小修复' if a['level'] == 'yellow_confirmed' else '核实步骤')}：{a['do']}")
        L.append("")
    if v["subjects"]:
        L.append("### 各个 Skill")
        L.append("")
        for s in v["subjects"]:
            L.append(f"- {LEVELS[s['level']]['emoji']} **{s['name']}**：{s['line']}")
        L.append("")
    return "\n".join(L)
