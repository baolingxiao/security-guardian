# 修复方案的方法论 / Remediation methodology

Security Guardian 的修复方案模仿专业安全团队处理漏洞的方式，而不是简单按分数排序。

## 1. 先止损，再修复（Containment first）
对已经泄露的凭据，第一步永远是到服务商处**吊销 / 轮换**，然后才是改代码和清理 Git 历史。原因：从代码里删掉密钥不会让它失效；在清理历史期间，旧密钥仍然可以被使用。主流指南（GitHub Secret Scanning 修复指南、HashiCorp Well-Architected Framework、GitGuardian 修复手册）都把"轮换"放在"清理历史"之前，并要求检查服务商访问日志。

## 2. 按处置决策分级，而不只是打分
参考 CISA 的 Stakeholder-Specific Vulnerability Categorization（SSVC）：它把漏洞落到四种**处置决策**（Track / Track* / Attend / Act），而不是一个数字。Guardian 的四个等级与之对应：

| Guardian | SSVC | 含义 | 建议时间 |
|---|---|---|---|
| P0 必须修 | Act | 正是阻止上线的那些问题（以及已确认的严重问题） | 上线前；泄露类当天止损 |
| P1 强烈建议 | Attend | 高风险，或涉及登录 / 权限 / 支付 / 数据库权限等核心安全边界 | 上线前，最迟 7 天 |
| P2 计划修 | Track* | 有前提条件或影响有限 | 正常迭代，约 30 天 |
| P3 可选 | Track | 低风险、需人工判断或属于加固建议 | 排期或记录 |

> 时间建议是 Guardian 的默认值，不是 CISA 的规定。SSVC 本身由组织根据自身情况设定时间表。

## 3. 一个根因 = 一个工单
同一规则、同一修复方式的多处发现合并成一项；所有已泄露的凭据合并为一次"凭据轮换"事件。这样修复者处理的是**原因**而不是一行行告警。

## 4. 用户做决定，例外必须受管控
每一项都给出四个选项：修复 / 暂缓 / 接受风险 / 误报。参照常见的漏洞例外（risk acceptance / security exception）管理实践：
- 接受风险**必须有理由和到期日**（Guardian 上限 90 天），到期自动失效，恢复为待处理；
- 例外是"受管控的延期"，不是永久豁免；
- 已泄露的凭据**不能**接受风险，只能轮换；
- 接受了风险的项目不会让门禁变成 PASS（最多 WARNING，并在报告中列出）；
- 决定记录在 Guardian 的状态目录里，不在被扫描的项目里，项目自身无法"预先批准"自己的漏洞。

## 5. 最小修改 + 复检
修复只做与该项相关的最小改动（不重构、不删功能），先提交以便回滚，修完运行 `verify`：区分"已修复并验证 / 已修复（检查不完整）/ 仍存在 / 新引入（回归）"。

## 参考
- CISA, Stakeholder-Specific Vulnerability Categorization (SSVC): https://www.cisa.gov/ssvc
- CERT/CC SSVC decision outcomes: https://certcc.github.io/SSVC/reference/decision_points/outcomes
- GitHub Docs, Remediating a leaked secret: https://docs.github.com/en/enterprise-cloud@latest/code-security/tutorials/remediate-leaked-secrets/remediating-a-leaked-secret
- HashiCorp Well-Architected Framework, Remediate leaked secrets: https://developer.hashicorp.com/well-architected-framework/secure-systems/secrets/manage-leaked-secrets/remediate-leaked-secrets
- OWASP Vulnerability Management Guide: https://owasp.org/www-project-vulnerability-management-guide/
- securitytemplates, Security exception / risk acceptance runbooks: https://github.com/securitytemplates/sectemplates
