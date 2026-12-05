"""Report rendering: Markdown, JSON, HTML (escaped), SARIF 2.1.0.

All content originating from scanned material (evidence, file names,
messages) is untrusted: HTML output escapes everything, Markdown output puts
evidence in inline code with backticks neutralised, so a malicious file
cannot inject markup or links into the report.
"""
from __future__ import annotations

import html
import json
from collections import Counter

from ..core.findings import SEVERITIES, SEVERITY_RANK, ScanResult
from .. import __version__

STATUS_ZH = {"Confirmed": "已确认", "Suspected": "高置信度疑似", "Needs Review": "需人工确认", "False Positive": "误报",
             "Not Tested": "未测试", "Not Applicable": "不适用", "Fixed": "已修复(未完全验证)", "Verified": "已修复并验证"}
GATE_ZH = {"PASS": "通过（在已执行检查范围内）", "WARNING": "警告：存在需人工确认的风险", "BLOCKED": "阻止上线：存在不满足上线条件的漏洞",
           "INCOMPLETE": "不完整：必要检查未完成，不能判断是否可上线"}


def _md_code(s: str) -> str:
    s = (s or "").replace("`", "ˋ").replace("\n", " ")
    return f"`{s}`" if s else ""


def _md_text(s: str) -> str:
    # neutralise markdown/HTML control chars coming from scanned content
    s = (s or "").replace("\r", " ").replace("\n", " ")
    for ch in "\\`*_#<>[]|":
        s = s.replace(ch, "\\" + ch) if ch not in "<>" else s.replace(ch, "&lt;" if ch == "<" else "&gt;")
    return s


def to_json(r: ScanResult) -> str:
    return json.dumps(r.to_dict(), indent=2, ensure_ascii=False)


def to_markdown(r: ScanResult) -> str:
    d = r.to_dict()
    g = d["gate"] or {}
    open_f = [f for f in d["findings"] if f["status"] in ("Confirmed", "Suspected", "Needs Review")]
    sev = Counter(f["severity"] for f in open_f)
    stat = Counter(f["status"] for f in d["findings"])
    L = []
    L.append(f"# Security Guardian 安全审计报告 / Security Report\n")
    L.append(f"- **审计目标 Target:** {_md_code(d['target'])}")
    L.append(f"- **模式 Mode:** {d['mode']}  ·  **时间 Time:** {d['started']} → {d['finished']}")
    L.append(f"- **工具 Tool:** security-guardian {__version__}")
    eng = ", ".join(f"{k}: {v}" for k, v in d["engines"].items()) or "built-in rules only (no optional engines installed)"
    L.append(f"- **检测引擎 Engines:** {_md_text(eng)}\n")
    if g:
        L.append("## 1. 管理摘要 / Executive summary\n")
        L.append(f"**上线安全门禁 Release gate: {g['status']}** — {GATE_ZH.get(g['status'], '')}\n")
        L.append(f"辅助评分 Advisory score: **{g['score']}/100** (公式见附录 / formula in appendix)\n")
    L.append("| 严重程度 Severity | 未关闭 Open |\n|---|---|")
    for s in SEVERITIES:
        L.append(f"| {s} | {sev.get(s, 0)} |")
    L.append("")
    L.append("验证状态 Status: " + ", ".join(f"{STATUS_ZH.get(k, k)} {k}: {v}" for k, v in stat.items()) + "\n")
    if g.get("blocking"):
        L.append("**阻止上线的原因 Blocking reasons:**\n")
        L += [f"- {_md_text(x)}" for x in g["blocking"][:20]]
        L.append("")
    if g.get("incomplete"):
        L.append("**未完成的必要检查 Incomplete required checks:**\n")
        L += [f"- {_md_text(x)}" for x in g["incomplete"][:20]]
        L.append("")
    L.append("> 没有发现漏洞 ≠ 绝对安全。本报告只覆盖下方列出的已执行检查；静态启发式结果需要结合运行时测试确认。\n"
             "> No findings does not mean secure. Only the checks listed below were performed.\n")
    top = sorted(open_f, key=lambda f: (SEVERITY_RANK[f["severity"]], f["status"] != "Confirmed"))[:10]
    if top:
        L.append("### 优先修复 Fix first\n")
        for i, f in enumerate(top, 1):
            loc = f"{f['file']}:{f['line']}" if f.get("line") else (f.get("file") or "")
            L.append(f"{i}. **[{f['severity']}] {_md_text(f['title'])}** — {_md_code(loc)} ({STATUS_ZH.get(f['status'], f['status'])})")
        L.append("")
    L.append("## 2. 漏洞详情 / Findings\n")
    if not d["findings"]:
        L.append("_在已执行的检查中未发现问题。 No findings in the checks that ran._\n")
    for f in d["findings"]:
        loc = f"{f['file']}:{f['line']}" if f.get("line") else (f.get("file") or "-")
        L.append(f"### [{f['severity']}] {_md_text(f['title'])}")
        L.append(f"- **规则 Rule:** `{f['rule_id']}`  ·  **状态 Status:** {f['status']} ({STATUS_ZH.get(f['status'], '')})  ·  **置信度 Confidence:** {f['confidence']}")
        L.append(f"- **位置 Location:** {_md_code(loc)}")
        if f.get("evidence"):
            L.append(f"- **证据 Evidence:** {_md_code(f['evidence'])}")
        refs = " ".join(x for x in (f.get("cwe"), f.get("owasp")) if x)
        if refs:
            L.append(f"- **标准 Refs:** {refs}")
        if f.get("cause"):
            L.append(f"- **原因 Cause:** {_md_text(f['cause'])}")
        if f.get("impact"):
            L.append(f"- **影响 Impact:** {_md_text(f['impact'])}")
        if f.get("recommendation"):
            L.append(f"- **修复 Fix:** {_md_text(f['recommendation'])}")
        if f.get("verify_hint"):
            L.append(f"- **验证 Verify:** {_md_text(f['verify_hint'])}")
        if f.get("extra"):
            L.append(f"- **备注 Notes:** {_md_code(json.dumps(f['extra'], ensure_ascii=False)[:300])}")
        L.append("")
    L.append("## 3. 检查覆盖 / Coverage\n")
    L.append("| 检查 Check | 模块 Module | 状态 State | 说明 Detail |\n|---|---|---|---|")
    for c in d["checks"]:
        L.append(f"| {_md_text(c['name'])} | {c['module']} | {c['state']}{' (required)' if c['required'] else ''} | {_md_text(c['detail'])[:220]} |")
    L.append("")
    if d["errors"]:
        L.append("## 4. 扫描器错误 / Scanner errors\n")
        L += [f"- {_md_code(e)}" for e in d["errors"][:50]]
        L.append("")
    if d["warnings"]:
        L.append("## 5. 警告 / Warnings\n")
        L += [f"- {_md_text(w)}" for w in d["warnings"][:50]]
        L.append("")
    L.append("## 剩余风险 / Residual risk\n")
    L.append("- 静态分析无法证明业务逻辑正确；IDOR/权限问题需用两个测试账号在测试环境验证。\n"
             "- JS/TS 规则为单行启发式，无跨文件数据流（可选安装 Semgrep/Opengrep 增强）。\n"
             "- 未安装 osv-scanner（含新鲜离线数据库）时不做已知 CVE 匹配，门禁为 INCOMPLETE。\n"
             "- MCP 工具描述未在线获取（Guardian 不启动 MCP Server）。\n")
    if g:
        L.append("## 附录 Appendix: 评分公式 Score formula\n")
        L.append(_md_text(g["score_formula"]) + "\n")
        L.append(f"_{_md_text(g['disclaimer'])}_\n")
    return "\n".join(L)


def to_html(r: ScanResult) -> str:
    d = r.to_dict()
    e = html.escape
    g = d["gate"] or {}
    color = {"Critical": "#7f1d1d", "High": "#b91c1c", "Medium": "#b45309", "Low": "#1d4ed8", "Informational": "#475569"}
    rows = []
    for f in d["findings"]:
        loc = f"{f['file']}:{f['line']}" if f.get("line") else (f.get("file") or "")
        rows.append(
            f"<details><summary><b style='color:{color[f['severity']]}'>[{e(f['severity'])}]</b> {e(f['title'])} "
            f"<span class='st'>{e(f['status'])}</span> <code>{e(loc)}</code></summary>"
            f"<dl><dt>Rule</dt><dd><code>{e(f['rule_id'])}</code> {e(f.get('cwe') or '')} {e(f.get('owasp') or '')}</dd>"
            f"<dt>Evidence</dt><dd><code>{e(f.get('evidence') or '')}</code></dd>"
            f"<dt>Cause</dt><dd>{e(f.get('cause') or '')}</dd><dt>Impact</dt><dd>{e(f.get('impact') or '')}</dd>"
            f"<dt>Fix</dt><dd>{e(f.get('recommendation') or '')}</dd><dt>Verify</dt><dd>{e(f.get('verify_hint') or '')}</dd></dl></details>")
    checks = "".join(f"<tr><td>{e(c['name'])}</td><td>{e(c['module'])}</td><td>{e(c['state'])}</td><td>{e(c['detail'][:300])}</td></tr>" for c in d["checks"])
    return f"""<!DOCTYPE html><html lang="zh"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>Security Guardian Report</title>
<style>body{{font:15px/1.5 system-ui,sans-serif;max-width:1000px;margin:2rem auto;padding:0 1rem;color:#0f172a}}
code{{background:#f1f5f9;padding:1px 4px;border-radius:4px;word-break:break-all}}details{{border:1px solid #e2e8f0;border-radius:8px;margin:.4rem 0;padding:.5rem .8rem}}
.st{{font-size:12px;background:#e2e8f0;border-radius:10px;padding:1px 8px;margin-left:6px}}dt{{font-weight:600;margin-top:.3rem}}
table{{border-collapse:collapse;width:100%;font-size:13px}}td,th{{border:1px solid #e2e8f0;padding:4px 6px;text-align:left;vertical-align:top}}
.gate{{font-size:1.4rem;font-weight:700}}</style></head><body>
<h1>Security Guardian 安全审计报告</h1>
<p>Target <code>{e(d['target'])}</code> · Mode <b>{e(d['mode'])}</b> · {e(d['started'])} → {e(d['finished'])}</p>
<p class="gate">Release gate: {e(g.get('status', 'n/a'))} — {e(GATE_ZH.get(g.get('status', ''), ''))}</p>
<p>Advisory score {e(str(g.get('score', 'n/a')))}/100. {e(g.get('score_formula', ''))}</p>
<p><i>{e(g.get('disclaimer', ''))}</i></p>
<h2>Findings ({len(d['findings'])})</h2>{''.join(rows) or '<p>No findings in the checks that ran.</p>'}
<h2>Coverage</h2><table><tr><th>Check</th><th>Module</th><th>State</th><th>Detail</th></tr>{checks}</table>
<h2>Errors</h2><ul>{''.join(f'<li><code>{e(x)}</code></li>' for x in d['errors']) or '<li>none</li>'}</ul>
<h2>Warnings</h2><ul>{''.join(f'<li>{e(x)}</li>' for x in d['warnings']) or '<li>none</li>'}</ul>
</body></html>"""


def to_sarif(r: ScanResult) -> str:
    d = r.to_dict()
    level = {"Critical": "error", "High": "error", "Medium": "warning", "Low": "note", "Informational": "note"}
    rules, results = {}, []
    for f in d["findings"]:
        if f["status"] in ("False Positive", "Fixed", "Verified", "Not Applicable"):
            continue
        rules.setdefault(f["rule_id"], {"id": f["rule_id"], "name": f["rule_id"], "shortDescription": {"text": f["title"][:200]},
                                         "help": {"text": f.get("recommendation") or ""},
                                         "properties": {"tags": [t for t in (f.get("cwe"), f.get("owasp")) if t], "security-severity":
                                                        {"Critical": "9.5", "High": "8.0", "Medium": "5.5", "Low": "3.0", "Informational": "0.0"}[f["severity"]]}})
        res = {"ruleId": f["rule_id"], "level": level[f["severity"]],
               "message": {"text": f"{f['title']} [{f['status']}] {f.get('evidence') or ''}"[:1000]},
               "partialFingerprints": {"sgFingerprint/v1": f["fingerprint"]}}
        if f.get("file") and not str(f["file"]).startswith(("http://", "https://")):
            loc = {"physicalLocation": {"artifactLocation": {"uri": f["file"]}}}
            if f.get("line"):
                loc["physicalLocation"]["region"] = {"startLine": int(f["line"])}
            res["locations"] = [loc]
        results.append(res)
    sarif = {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
             "runs": [{"tool": {"driver": {"name": "security-guardian", "version": __version__,
                                           "rules": list(rules.values())}}, "results": results}]}
    return json.dumps(sarif, indent=1)
