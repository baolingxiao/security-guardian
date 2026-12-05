"""Remediation plan: turn findings into a prioritised, user-selectable fix plan.

Modelled on how professional security teams triage (see docs/remediation-methodology.md):
  1. Contain first   - e.g. a leaked key is revoked/rotated BEFORE code is touched.
  2. Decide, don't just score - tiers map to SSVC-style decisions
     (Act / Attend / Track* / Track) with a target timeline.
  3. Fix root causes once - findings with the same rule and fix are grouped.
  4. The user chooses - every item offers: fix now / defer / accept risk (with reason and
     expiry) / mark false positive. Blocking items cannot silently pass the gate.
"""
from __future__ import annotations

import hashlib
from collections import OrderedDict

from ..core.findings import SEVERITY_RANK

OPEN = ("Confirmed", "Suspected", "Needs Review")

TIERS = OrderedDict([
    ("P0", {"zh": "必须修（🔴 危险项）", "decision": "Act", "color": "#c81e1e", "when": "立即处理；处理前暂停发布 / 停用相关 Skill",
            "why": "有可信证据表明存在严重风险。"}),
    ("P1", {"zh": "先核实或尽快修（严重线索）", "decision": "Attend", "color": "#e8590c", "when": "建议发布前完成，最迟 7 天内",
            "why": "严重或高危，但证据还需要核实；或已确认的高危问题。"}),
    ("P2", {"zh": "计划修复（次要）", "decision": "Track*", "color": "#c28a00", "when": "纳入正常迭代，建议 30 天内",
            "why": "有前提条件或影响有限，但会积累成风险。"}),
    ("P3", {"zh": "可选加固 / 记录即可", "decision": "Track", "color": "#1c64f2", "when": "有空再做，或记录为已知风险",
            "why": "低风险、需人工判断或属于最佳实践建议。"}),
])

# category -> (Chinese name, who does it, effort, containment steps, fix steps, prevention)
PLAYBOOK = {
    "secret": ("密钥 / 凭据泄露", "需要你本人在服务商后台操作 + AI 可改代码", "S（15–30 分钟/个）",
               ["立刻到服务商后台吊销（Revoke）这个密钥，并生成新密钥", "检查服务商的访问日志，确认泄露期间有没有异常调用"],
               ["把新密钥放进环境变量或密钥管理服务，代码里只读取变量名", "从代码中删除旧密钥；如果曾提交到 Git，用 git filter-repo 清理历史并强制推送，通知协作者重新克隆"],
               "在提交前加入密钥扫描（pre-commit / CI 运行 scan-secrets）；.env 加入 .gitignore"),
    "injection": ("注入漏洞（SQL / 命令 / 模板 / 代码执行）", "AI 可改代码", "S–M",
                  [], ["改用参数化查询 / 参数数组，绝不把用户输入拼接进 SQL、命令或模板", "对必须动态的部分使用白名单校验"],
                  "为该接口补一条用恶意输入的测试用例"),
    "xss": ("跨站脚本 XSS", "AI 可改代码", "S", [], ["默认用框架的自动转义渲染文本；确需 HTML 时用 DOMPurify 等净化库", "加上 Content-Security-Policy 作为第二道防线"],
            "代码评审时禁止新增 dangerouslySetInnerHTML / innerHTML 而不净化"),
    "ssrf": ("服务端请求伪造 SSRF", "AI 可改代码", "M", [], ["只允许访问白名单域名", "解析 DNS 后拒绝内网、回环和云元数据地址（169.254.169.254），并禁止自动跳转"],
             "把出站请求集中到一个经过校验的工具函数"),
    "path": ("路径穿越 / 文件上传", "AI 可改代码", "S–M", [], ["对路径做 resolve 后校验仍在允许目录内；上传使用随机文件名和扩展名白名单", "上传文件存放在 Web 根目录之外并限制大小"], ""),
    "redirect": ("开放重定向", "AI 可改代码", "S", [], ["只允许站内相对路径或白名单域名作为跳转目标"], ""),
    "deser": ("不安全反序列化", "AI 可改代码", "S", [], ["改用 JSON 或 yaml.safe_load 等安全格式，绝不反序列化不可信数据"], ""),
    "authz": ("越权访问 / IDOR / 管理员接口", "AI 可改代码，需要你确认业务规则", "M",
              [], ["在服务端每个接口里校验：当前用户是否拥有该资源（查询条件加上 owner_id = 当前用户）", "管理员接口在后端校验角色，不能只在前端隐藏按钮", "只接收允许修改的字段（白名单），防止用户改 role、balance 等字段"],
              "用两个测试账号互相访问对方资源，确认返回 403/404"),
    "db": ("数据库权限（Supabase RLS / Firebase Rules）", "AI 可改代码；需要在数据库执行迁移", "M",
           [], ["为每张表开启 Row Level Security，并用 auth.uid() = user_id 编写策略", "Firebase 规则检查 request.auth.uid 与文档所有者一致", "service_role 密钥只能在服务端使用"],
           "只用匿名 key 测试：除公开数据外应读不到任何行"),
    "payment": ("支付逻辑", "AI 可改代码", "M", [], ["金额只能由服务端根据商品/价格 ID 计算", "Webhook 用 stripe.webhooks.constructEvent 等方式验签（使用原始请求体）", "按 event.id 去重，防止重复发货"],
                "在支付沙箱里篡改金额、伪造 Webhook，确认都被拒绝"),
    "auth": ("登录与会话（JWT / Cookie / 重置密码 / 限流）", "AI 可改代码", "S–M",
             [], ["JWT 必须验签并固定算法，禁止 none", "Cookie 设置 HttpOnly、Secure、SameSite", "重置令牌用安全随机数、设置过期并一次性使用", "登录、注册、验证码接口加限流"], ""),
    "config": ("安全配置（Debug / CORS / 安全头 / TLS）", "AI 可改配置", "S",
               [], ["生产环境关闭 Debug，错误信息不返回给客户端", "CORS 只允许明确的来源", "补齐 CSP、HSTS、X-Content-Type-Options 等安全头；只允许 TLS 1.2+"], ""),
    "supply": ("依赖与供应链 / CI", "AI 可改配置", "S–M",
               [], ["确认可疑包名是否拼写错误，替换为正确的包", "锁定依赖版本并提交锁文件", "GitHub Actions 固定到完整 commit SHA；不要在 pull_request_target 中检出 PR 代码", "安装 osv-scanner 并下载离线库，补做已知漏洞检查"], ""),
    "deploy": ("部署与容器", "AI 可改配置", "S–M", [], ["去掉 privileged 和 Docker socket 挂载", "数据库端口不对公网暴露（绑定 127.0.0.1 或内网）", "容器使用非 root 用户；镜像固定版本"], ""),
    "agent": ("AI Agent / MCP 权限", "AI 可改配置，需要你确认", "S",
              ["如果怀疑已被利用：先停用相关 MCP 服务器或 Skill"], ["关闭 bypassPermissions / 自动批准，恢复逐项确认", "文件系统类 MCP 只授权项目目录", "固定 npx/uvx 包的版本；移除明文密钥并轮换"], ""),
    "skill": ("可疑 / 恶意 Skill", "需要你决定是否删除", "S",
              ["立即停用：把该 Skill 目录移出 skills 文件夹（隔离，不要运行它的任何脚本）", "如果已经运行过：轮换本机可能被读取的凭据（SSH、云平台、API Key）"],
              ["只从可信来源重新安装；安装前再用 scan-skills 检查"], "定期运行 scan-installed，并启用完整性基线"),
    "ai": ("AI 功能安全（提示词注入 / 工具权限 / RAG / 成本）", "AI 可改代码", "M",
           [], ["系统提示词保持固定，用户内容作为独立消息传入", "高风险工具调用需要人工确认，参数做校验", "向量检索按用户/租户过滤", "设置 max_tokens 和用户配额"], ""),
    "logging": ("日志与审计", "AI 可改代码", "M", [], ["记录登录、权限拒绝、支付和管理员操作等安全事件到结构化日志", "日志里不要出现密码、token、完整请求体"], ""),
    "abuse": ("滥用与资源耗尽（限流 / 分页 / 请求大小 / 发信发短信）", "AI 可改代码 + 你在供应商后台设置上限", "S–M",
              ["在短信 / 邮件 / AI 供应商后台设置消费上限与地区限制"],
              ["按 IP + 账号限流，公开表单加人机验证", "分页设置默认值和上限，请求体与上传设置大小上限", "GraphQL 加深度 / 复杂度限制"],
              "上线前用脚本连续请求关键接口，确认会返回 429 / 413"),
    "other": ("其他", "视情况", "S–M", [], ["按问题卡片里的修复建议处理"], ""),
}

PREFIX_CATEGORY = [
    ("SECRET-LOG", "logging"), ("SECRET-", "secret"), ("SKILL-", "skill"), ("MCP-", "agent"), ("AGENT-", "agent"),
    ("PY-SQLI", "injection"), ("JS-SQLI", "injection"), ("PY-CMD", "injection"), ("JS-CMDI", "injection"), ("PY-EVAL", "injection"),
    ("JS-EVAL", "injection"), ("PY-SSTI", "injection"), ("PY-XSS", "xss"), ("JS-XSS", "xss"), ("PY-SSRF", "ssrf"), ("JS-SSRF", "ssrf"),
    ("PY-PATH", "path"), ("JS-PATH", "path"), ("PY-UPLOAD", "path"), ("PY-REDIRECT", "redirect"), ("JS-REDIRECT", "redirect"),
    ("JS-NOSQL", "injection"), ("PY-NOSQL", "injection"), ("JS-SSTI", "injection"), ("JS-PROTO", "injection"), ("JS-CSV", "injection"),
    ("PY-CSV", "injection"), ("JS-EMAIL", "injection"), ("PY-EMAIL", "injection"), ("JS-XXE", "injection"), ("PY-XXE", "injection"),
    ("JS-UPLOAD", "path"), ("BL-UPLOAD", "path"), ("BL-TENANT", "authz"), ("BL-EXPOSE", "authz"), ("BL-CRON", "authz"),
    ("BL-STORAGE", "db"), ("BL-RPC", "db"), ("BL-COUPON", "payment"), ("BL-RACE", "payment"), ("BL-REFERRAL", "payment"),
    ("BL-PAGE", "abuse"), ("BL-GQL", "abuse"), ("BL-EMAIL", "abuse"), ("BL-SMS", "abuse"), ("JS-BODY", "abuse"), ("JS-REDOS", "abuse"),
    ("PY-REDOS", "abuse"), ("WEB-BACKUP", "deploy"), ("WEB-DBADMIN", "deploy"),
    ("PY-DESER", "deser"), ("JS-DESER", "deser"), ("BL-IDOR", "authz"), ("BL-ADMIN", "authz"), ("BL-MASS", "authz"),
    ("BL-CLIENTAUTHZ", "authz"), ("CSRF-", "authz"), ("BL-RLS", "db"), ("BL-FIREBASE", "db"), ("BL-SUPA", "db"), ("BL-DB", "db"),
    ("BL-PAY", "payment"), ("AUTH-", "auth"), ("BL-RATE", "auth"), ("WEB-COOKIE", "auth"), ("CFG-COOKIE", "auth"), ("JS-COOKIE", "auth"),
    ("JS-CRYPTO", "auth"), ("PY-CRYPTO", "auth"), ("CFG-", "config"), ("WEB-", "config"), ("JS-CORS", "config"), ("JS-TLS", "config"),
    ("PY-TLS", "config"), ("PY-ERR", "config"), ("JS-ERR", "config"), ("DEPLOY-LOG", "logging"), ("DEPLOY-", "deploy"),
    ("DEP-ROOT", "deploy"), ("DEP-IMG", "deploy"), ("DEP-RCE", "deploy"), ("DEP-ADD", "deploy"), ("DEP-", "supply"), ("CI-", "supply"), ("BL-AI", "ai"), ("SEMGREP-", "other"), ("BANDIT-", "other"),
]
CRITICAL_BOUNDARY = ("authz", "db", "payment", "auth", "secret", "injection", "agent", "skill")


def category(rule_id: str) -> str:
    for p, c in PREFIX_CATEGORY:
        if rule_id.startswith(p):
            return c
    return "other"


def tier(f: dict, blocking_rules: set[str] | None = None) -> str:
    """P0 = exactly the items that make the verdict 🔴 (credible evidence of a serious risk).
    Serious leads without credible evidence are P1 (verify first); see verdict.classify."""
    from .verdict import classify
    c = classify(f)
    sev = f["severity"]
    if c == "red":
        return "P0"
    if c in ("yellow_confirmed", "yellow_verify") and sev in ("Critical", "High"):
        return "P1"
    if c in ("yellow_confirmed", "yellow_verify") and sev == "Medium":
        return "P2"
    return "P3"


def plan_key(rule_id: str, recommendation: str) -> str:
    return hashlib.sha256(f"{rule_id}|{recommendation}".encode()).hexdigest()[:6]


def build_plan(findings: list[dict], gate: dict | None = None) -> dict:
    gate = gate or {}
    blocking_rules = set()
    for reason in gate.get("blocking", []):
        for tok in reason.replace(":", " ").split():
            if tok.isupper() and "-" in tok:
                blocking_rules.add(tok)
    groups: "OrderedDict[str, dict]" = OrderedDict()
    for f in sorted([f for f in findings if f["status"] in OPEN], key=lambda f: (SEVERITY_RANK[f["severity"]], f["rule_id"])):
        cat = category(f["rule_id"])
        # one root cause = one work item. All leaked credentials form a single incident
        # ("rotate every exposed secret"); everything else groups by rule + fix.
        group_rule = "SECRET-*" if cat == "secret" and f["severity"] in ("Critical", "High") and f["status"] == "Confirmed" else f["rule_id"]
        key = plan_key(group_rule, "" if group_rule == "SECRET-*" else f.get("recommendation", ""))
        g = groups.get(key)
        if not g:
            g = groups[key] = {"key": key, "rule_id": group_rule, "title": f["title"], "category": cat,
                               "severity": f["severity"], "status": f["status"], "tier": tier(f, blocking_rules),
                               "cause": f.get("cause", ""), "impact": f.get("impact", ""), "fix": f.get("recommendation", ""),
                               "verify": f.get("verify_hint", ""), "locations": [], "fingerprints": []}
        g["locations"].append(f"{f['file']}:{f['line']}" if f.get("line") else (f.get("file") or "-"))
        g.setdefault("kinds", [])
        if f["title"] not in g["kinds"]:
            g["kinds"].append(f["title"])
        g["fingerprints"].append(f["fingerprint"])
        # the most urgent instance decides the tier of the group
        t = tier(f, blocking_rules)
        if list(TIERS).index(t) < list(TIERS).index(g["tier"]):
            g["tier"], g["severity"], g["status"] = t, f["severity"], f["status"]
    items = sorted(groups.values(), key=lambda g: (list(TIERS).index(g["tier"]), SEVERITY_RANK[g["severity"]],
                                                    0 if g["category"] == "secret" else 1))
    for i, it in enumerate(items, 1):
        it["id"] = f"F{i}"
        if it["rule_id"] == "SECRET-*":
            it["title"] = f"轮换所有已泄露的凭据（{len(it['locations'])} 处：{', '.join(it['kinds'][:4])}{' 等' if len(it['kinds']) > 4 else ''}）"
            it["fix"] = ""  # the secret playbook below is the complete procedure
        pb = PLAYBOOK[it["category"]]
        it["category_zh"], it["who"], it["effort"] = pb[0], pb[1], pb[2]
        it["contain"], it["steps"], it["prevent"] = list(pb[3]), list(pb[4]), pb[5]
        it["allow_accept"] = it["tier"] != "P0" or it["category"] not in ("secret",)
    by = {t: [i for i in items if i["tier"] == t] for t in TIERS}
    packages = [
        {"id": "A", "name": "最小可上线方案", "items": [i["id"] for i in by["P0"]],
         "desc": "只处理 🔴 危险项（P0）。处理完后结论不再是“危险”，其余问题留待以后。"},
        {"id": "B", "name": "推荐方案（专业安全工程师的默认选择）", "items": [i["id"] for i in by["P0"] + by["P1"]],
         "desc": "危险项 + 严重线索的核实与修复（P0 + P1）。覆盖登录、权限、支付等核心安全边界。"},
        {"id": "C", "name": "全面加固", "items": [i["id"] for i in items],
         "desc": "全部处理，包括次要和可选项。"},
    ]
    return {"items": items, "tiers": {t: [i["id"] for i in by[t]] for t in TIERS}, "packages": packages,
            "counts": {t: len(by[t]) for t in TIERS}}


def ranges(ids: list[str]) -> str:
    nums = sorted(int(i[1:]) for i in ids)
    out, start, prev = [], None, None
    for n in nums:
        if start is None:
            start = prev = n
        elif n == prev + 1:
            prev = n
        else:
            out.append(f"F{start}" if start == prev else f"F{start}–F{prev}")
            start = prev = n
    if start is not None:
        out.append(f"F{start}" if start == prev else f"F{start}–F{prev}")
    return ", ".join(out) or "（无）"


def to_markdown(plan: dict, gate: dict | None = None) -> str:
    gate = gate or {}
    L = ["# 🧭 修复方案 / Remediation plan", ""]
    if gate.get("status"):
        L.append(f"当前门禁：**{gate['status']}**。下面按专业安全团队的做法排好了优先级，**修哪些由你决定**。")
    L += ["", "> 做法：先止损（如先吊销泄露的密钥）→ 按处置决策分级（参考 CISA SSVC：Act / Attend / Track* / Track）→ 同一根因只修一次 → 修完复检。", ""]
    L.append("## 一、选择一个方案（或自己挑选编号）\n")
    for p in plan["packages"]:
        L.append(f"- **方案 {p['id']}：{p['name']}**（{len(p['items'])} 项：{ranges(p['items'])}）：{p['desc']}")
    L += ["", "告诉 AI 例如：`按方案 B 修` 或 `修 F1 F2 F5，F7 暂缓，F9 接受风险`。", ""]
    L.append("## 二、每一项的处理选项\n")
    L.append("| 选项 | 含义 |\n|---|---|\n| ✅ 修复 | AI 做最小改动（不重构、不删功能），改前先提交以便回滚，改后自动复检 |\n"
             "| ⏳ 暂缓 | 本次不修，保留在报告里。P0 暂缓时门禁仍是 BLOCKED |\n"
             "| 📝 接受风险 | 需写明理由和到期日（最长 90 天），到期自动失效。泄露的密钥不能接受风险，只能轮换 |\n"
             "| 🚫 误报 | 确认不是问题，需写明理由 |\n")
    for t, meta in TIERS.items():
        items = [i for i in plan["items"] if i["tier"] == t]
        if not items:
            continue
        L.append(f"## {t} · {meta['zh']}（{meta['decision']}）— {len(items)} 项\n")
        L.append(f"_{meta['why']} 时间：{meta['when']}。_\n")
        for it in items:
            locs = ", ".join(it["locations"][:5]) + (f" 等 {len(it['locations'])} 处" if len(it["locations"]) > 5 else "")
            L.append(f"### {it['id']} · {it['title']}  `[{it['severity']}/{it['status']}]`")
            L.append(f"- 类别：{it['category_zh']} · 谁来做：{it['who']} · 预计工作量：{it['effort']} · 编号键：`{it['key']}`")
            L.append(f"- 位置：{locs}")
            if it["impact"]:
                L.append(f"- 风险：{it['impact']}")
            if it["contain"]:
                L.append("- **先止损：**")
                L += [f"  {n}. {s}" for n, s in enumerate(it["contain"], 1)]
            L.append("- **怎么修：**")
            steps = it["steps"] + ([f"具体到本项：{it['fix']}"] if it["fix"] else [])
            L += [f"  {n}. {s}" for n, s in enumerate(steps, 1)]
            if it["verify"]:
                L.append(f"- **怎么确认修好了：** {it['verify']}")
            if it["prevent"]:
                L.append(f"- 以后如何避免：{it['prevent']}")
            if not it["allow_accept"]:
                L.append("- ⚠️ 此项不能接受风险，只能修复。")
            L.append("")
    return "\n".join(L)
