"""Visual reports: a colour-coded HTML dashboard and an SVG summary card.

Design rules:
  * self-contained (no external fonts, scripts, images) and locked down with
    CSP `default-src 'none'` - safe to open even though it quotes hostile content
  * everything that came from scanned material is HTML-escaped
  * every finding is shown as: severity colour + status, then
    为什么危险 (cause) / 可能的风险 (impact) / 需要的操作 (fix) / 如何确认已修复 (verify)
"""
from __future__ import annotations

import html
from collections import Counter

from .. import __version__
from ..core.findings import SEVERITIES, SEVERITY_RANK, ScanResult

E = html.escape

SEV = {
    "Critical": {"zh": "严重", "color": "#c81e1e", "bg": "#fde8e8", "icon": "⛔",
                 "plain": "可以被直接利用，后果严重（数据泄露、被接管、资金损失）。上线前必须修复。"},
    "High": {"zh": "高危", "color": "#e8590c", "bg": "#fff0e6", "icon": "🔴",
             "plain": "风险很高，攻击者稍加努力就能利用。应尽快修复。"},
    "Medium": {"zh": "中危", "color": "#c28a00", "bg": "#fff8db", "icon": "🟠",
               "plain": "在特定条件下可被利用，或会放大其他漏洞的影响。建议在上线前处理。"},
    "Low": {"zh": "低危", "color": "#1c64f2", "bg": "#e8f0fe", "icon": "🔵",
            "plain": "影响有限或需要特殊前提，可排期处理。"},
    "Informational": {"zh": "提示", "color": "#6b7280", "bg": "#f1f3f5", "icon": "⚪",
                      "plain": "不是漏洞，是改进建议。"},
}
STATUS = {
    "Confirmed": ("已确认", "✔", "证据本身就是缺陷，不需要再猜。"),
    "Suspected": ("高度疑似", "?", "很可能是真的，但需要结合上下文确认。"),
    "Needs Review": ("需人工判断", "👁", "取决于你的业务意图，只有你能判断。"),
    "False Positive": ("误报", "✕", "已被标记为误报。"),
    "Risk Accepted": ("已接受风险", "📝", "你已决定暂不修复，并写明了理由和到期日。"),
    "Not Tested": ("未测试", "∅", "本次没有重新检查到这一项。"),
    "Not Applicable": ("不适用", "—", ""),
    "Fixed": ("已修复", "✓", "复扫时已消失，但相关检查未完整运行。"),
    "Verified": ("已修复并验证", "✓✓", "复扫时已消失，且相关检查完整运行。"),
}
GATE = {
    "PASS": ("#0e9f6e", "通过", "要求范围内的检查都已完成，没有命中阻断规则。这不等于绝对安全。"),
    "WARNING": ("#c28a00", "警告", "没有阻断级问题，但有需要你确认的风险。"),
    "BLOCKED": ("#c81e1e", "阻止上线", "存在不满足上线条件的漏洞，修复前不要上线。"),
    "INCOMPLETE": ("#4b5563", "检查不完整", "有必要的检查没有完成，无法判断能否上线。"),
}
OPEN = ("Confirmed", "Suspected", "Needs Review")
CHECK_STATE = {"completed": ("完成", "#0e9f6e"), "failed": ("失败", "#c81e1e"), "skipped": ("跳过", "#c28a00"),
               "not_applicable": ("不适用", "#6b7280")}

CSS = """
:root{--fg:#111827;--muted:#6b7280;--bg:#f6f7f9;--card:#fff;--line:#e5e7eb;--code:#f3f4f6}
@media (prefers-color-scheme:dark){:root{--fg:#e5e7eb;--muted:#9ca3af;--bg:#0f1115;--card:#171a21;--line:#2a2f3a;--code:#11141a}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:15px/1.6 -apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Hiragino Sans GB","Microsoft YaHei",Roboto,sans-serif}
.wrap{max-width:1080px;margin:0 auto;padding:28px 20px 60px}
header h1{margin:0;font-size:24px}header .meta{color:var(--muted);font-size:13px;margin-top:4px;word-break:break-all}
.gate{display:flex;gap:24px;align-items:center;border-radius:16px;padding:22px 26px;color:#fff;margin:20px 0}
.gate .big{font-size:30px;font-weight:800;letter-spacing:.5px}.gate .sub{opacity:.95;margin-top:2px}
.ring{flex:none;width:104px;height:104px;border-radius:50%;display:grid;place-items:center}
.ring>div{width:80px;height:80px;border-radius:50%;display:grid;place-items:center;font-weight:800;font-size:24px;line-height:1.1;text-align:center}
.ring small{display:block;font-size:11px;font-weight:600;opacity:.8}
.tiles{display:grid;grid-template-columns:repeat(5,1fr);gap:10px;margin:8px 0 10px}
.tile{border-radius:12px;padding:12px 14px;border:1px solid var(--line);background:var(--card)}
.tile .n{font-size:28px;font-weight:800}.tile .l{font-size:13px;font-weight:700}
.bar{display:flex;height:12px;border-radius:999px;overflow:hidden;background:var(--line);margin:6px 0 22px}
h2{font-size:18px;margin:30px 0 12px}
.top{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:6px 16px}
.top li{margin:8px 0}
.sec{border-radius:14px;margin:14px 0;background:var(--card);border:1px solid var(--line);overflow:hidden}
.sec>summary{cursor:pointer;list-style:none;padding:12px 16px;font-weight:800;display:flex;justify-content:space-between;align-items:center}
.sec>summary::-webkit-details-marker{display:none}
.sec .desc{font-weight:500;font-size:13px;opacity:.85}
.card{border-top:1px solid var(--line);padding:16px 18px 18px 18px;border-left:6px solid}
.row{display:flex;flex-wrap:wrap;gap:8px;align-items:center}
.pill{display:inline-flex;align-items:center;gap:5px;border-radius:999px;padding:2px 10px;font-size:12px;font-weight:700;white-space:nowrap}
.st-solid{color:#fff}.st-dash{border:1.5px dashed}.st-line{border:1.5px solid}
.rid{font:12px ui-monospace,SFMono-Regular,Menlo,monospace;color:var(--muted)}
.title{font-size:17px;font-weight:800;margin:8px 0 2px}
.loc{font:13px ui-monospace,SFMono-Regular,Menlo,monospace;color:var(--muted);word-break:break-all}
.grid{display:grid;grid-template-columns:1fr 1fr;gap:10px;margin-top:12px}
.box{border-radius:10px;padding:10px 12px;background:var(--code)}
.box b{display:block;font-size:12px;letter-spacing:.3px;margin-bottom:3px}
.box p{margin:0;font-size:14px}
.ev{margin-top:10px;font-size:12px;color:var(--muted)}
.ev code{display:block;margin-top:4px;padding:8px 10px;border-radius:8px;background:var(--code);color:var(--fg);font:12.5px ui-monospace,SFMono-Regular,Menlo,monospace;white-space:pre-wrap;word-break:break-all}
table{border-collapse:collapse;width:100%;font-size:13px;background:var(--card);border-radius:12px;overflow:hidden}
td,th{border-bottom:1px solid var(--line);padding:7px 10px;text-align:left;vertical-align:top}th{font-size:12px;color:var(--muted)}
.legend{display:grid;grid-template-columns:1fr 1fr;gap:14px}
.legend div{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:12px 14px;font-size:13px}
.legend p{margin:6px 0}
.alert{border-radius:12px;padding:12px 16px;margin:8px 0;border:1px solid var(--line);background:var(--card)}
footer{color:var(--muted);font-size:12px;margin-top:30px}
.pk{display:grid;grid-template-columns:repeat(3,1fr);gap:10px;margin-bottom:14px}
.pk div{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:12px 14px;font-size:13px}
.pk div.rec{border:2px solid #0e9f6e}.pk b{font-size:15px}
.lane{border-radius:14px;margin:12px 0;background:var(--card);border:1px solid var(--line);overflow:hidden}
.lane summary::-webkit-details-marker{display:none}.lane header{padding:10px 16px;color:#fff;font-weight:800;display:flex;justify-content:space-between;gap:10px;flex-wrap:wrap}
.lane header span{font-weight:500;font-size:13px;opacity:.95}
.fix{border-top:1px solid var(--line);padding:14px 18px}
.fix .id{display:inline-block;min-width:44px;text-align:center;font-weight:900;border-radius:8px;color:#fff;padding:1px 8px;margin-right:6px}
.fix ol{margin:4px 0 6px 18px;padding:0}.fix li{margin:2px 0}
.fix .k{font-size:12px;font-weight:800;margin-top:8px}
.opts{display:flex;gap:6px;flex-wrap:wrap;margin-top:8px}
.opts span{border:1px solid var(--line);border-radius:999px;padding:1px 9px;font-size:12px}
.say{background:var(--code);border-radius:10px;padding:10px 14px;font-size:14px;margin:10px 0}
.verdict{border-radius:18px;padding:24px 28px;margin:18px 0 10px;border:2px solid}
.verdict .h{font-size:28px;font-weight:900;line-height:1.3}.verdict .r{font-size:16px;margin-top:6px}
.inc{display:inline-block;margin-top:12px;border-radius:10px;padding:6px 12px;background:#eef0f3;color:#374151;font-size:14px;border:1px dashed #6b7280}
.act{background:var(--card);border:1px solid var(--line);border-left:6px solid;border-radius:12px;padding:12px 16px;margin:10px 0}
.act .t{font-weight:800;font-size:16px}.act .tag{font-size:12px;font-weight:800;border-radius:999px;padding:1px 9px;color:#fff;margin-left:6px;white-space:nowrap}
.act dl{display:grid;grid-template-columns:72px 1fr;gap:4px 10px;margin:8px 0 0;font-size:14px}.act dt{color:var(--muted)}.act dd{margin:0;word-break:break-word}
.subj{display:flex;flex-wrap:wrap;gap:8px;margin:8px 0}.subj span{border-radius:999px;padding:3px 12px;font-size:13px;font-weight:700;border:1px solid var(--line);background:var(--card)}
.raw{margin-top:26px;border:1px solid var(--line);border-radius:14px;background:var(--card)}
.raw>summary{cursor:pointer;padding:12px 16px;font-weight:800}.raw>.in{padding:0 16px 16px}
@media (max-width:720px){.pk{grid-template-columns:1fr}.tiles{grid-template-columns:repeat(2,1fr)}.grid,.legend{grid-template-columns:1fr}.gate{flex-direction:column;align-items:flex-start}}
@media print{.sec{break-inside:avoid}details{display:block}}
"""


def _status_pill(status: str, color: str) -> str:
    zh, icon, _ = STATUS.get(status, (status, "", ""))
    if status == "Confirmed":
        return f'<span class="pill st-solid" style="background:{color}">{icon} {zh}</span>'
    if status == "Suspected":
        return f'<span class="pill st-dash" style="border-color:{color};color:{color}">{icon} {zh}</span>'
    if status in ("Fixed", "Verified"):
        return f'<span class="pill st-solid" style="background:#0e9f6e">{icon} {zh}</span>'
    return f'<span class="pill st-line" style="border-color:{color};color:{color}">{icon} {zh}</span>'


def _card(f: dict) -> str:
    s = SEV[f["severity"]]
    loc = f"{f['file']}:{f['line']}" if f.get("line") else (f.get("file") or "（无具体文件）")
    refs = " · ".join(E(x) for x in (f.get("cwe"), f.get("owasp")) if x)
    boxes = []
    for label, key in (("🔥 为什么危险", "cause"), ("⚠️ 可能的风险", "impact"), ("🛠 需要的操作", "recommendation"),
                       ("✅ 如何确认已修复", "verify_hint")):
        if f.get(key):
            boxes.append(f'<div class="box"><b style="color:{s["color"]}">{label}</b><p>{E(f[key])}</p></div>')
    ev = f'<div class="ev">原文证据（来自被扫描文件，属不可信内容，仅供参考）<code>{E(f["evidence"])}</code></div>' if f.get("evidence") else ""
    note = ""
    if f.get("extra", {}).get("note"):
        note = f'<div class="ev">备注：{E(str(f["extra"]["note"]))}</div>'
    return (f'<div class="card" style="border-left-color:{s["color"]}">'
            f'<div class="row"><span class="pill st-solid" style="background:{s["color"]}">{s["icon"]} {s["zh"]} {E(f["severity"])}</span>'
            f'{_status_pill(f["status"], s["color"])}'
            f'<span class="pill st-line" style="border-color:var(--line);color:var(--muted)">置信度 {E(f.get("confidence", ""))}</span>'
            f'<span class="rid">{E(f["rule_id"])}{" · " + refs if refs else ""}</span></div>'
            f'<div class="title">{E(f["title"])}</div><div class="loc">📍 {E(loc)}</div>'
            f'<div class="grid">{"".join(boxes)}</div>{ev}{note}</div>')


def _plan_html(plan: dict, gate: dict) -> str:
    from ..verification.plan import TIERS, ranges
    if not plan.get("items"):
        return ""
    pk = "".join(
        f'<div class="{"rec" if p["id"] == "B" else ""}"><b>方案 {p["id"]} · {E(p["name"])}</b><p style="margin:6px 0">{E(p["desc"])}</p>'
        f'<div style="color:var(--muted)">包含 {len(p["items"])} 项：{E(ranges(p["items"]))}</div></div>' for p in plan["packages"])
    lanes = []
    for t, meta in TIERS.items():
        items = [i for i in plan["items"] if i["tier"] == t]
        if not items:
            continue
        cards = []
        for it in items:
            locs = ", ".join(it["locations"][:4]) + (f" 等 {len(it['locations'])} 处" if len(it["locations"]) > 4 else "")
            contain = ('<div class="k" style="color:#c81e1e">🚨 先止损</div><ol>' + "".join(f"<li>{E(x)}</li>" for x in it["contain"]) + "</ol>") if it["contain"] else ""
            steps = it["steps"] + ([f"具体到本项：{it['fix']}"] if it["fix"] else [])
            opts = '<span>✅ 修复</span><span>⏳ 暂缓</span>' + ('<span>📝 接受风险（需理由+到期日）</span>' if it["allow_accept"] else '<span style="opacity:.6">📝 不可接受风险（只能修复）</span>') + '<span>🚫 误报</span>'
            cards.append(
                f'<div class="fix"><div><span class="id" style="background:{meta["color"]}">{it["id"]}</span><b>{E(it["title"])}</b> '
                f'<span class="pill st-line" style="border-color:{SEV[it["severity"]]["color"]};color:{SEV[it["severity"]]["color"]}">{SEV[it["severity"]]["zh"]} · {E(STATUS.get(it["status"], (it["status"],))[0])}</span></div>'
                f'<div class="loc" style="margin-top:4px">📍 {E(locs)}</div>'
                f'<div style="font-size:13px;color:var(--muted);margin-top:4px">类别：{E(it["category_zh"])} · 谁来做：{E(it["who"])} · 工作量：{E(it["effort"])}</div>'
                + (f'<div class="k" style="color:{meta["color"]}">⚠️ 不修的风险</div><div style="font-size:14px">{E(it["impact"])}</div>' if it["impact"] else "")
                + contain + f'<div class="k" style="color:{meta["color"]}">🛠 怎么修</div><ol>' + "".join(f"<li>{E(x)}</li>" for x in steps) + "</ol>"
                + (f'<div class="k" style="color:#0e9f6e">✅ 怎么确认修好了</div><div style="font-size:14px">{E(it["verify"])}</div>' if it["verify"] else "")
                + (f'<div class="k">🔁 以后如何避免</div><div style="font-size:14px">{E(it["prevent"])}</div>' if it["prevent"] else "")
                + f'<div class="opts">{opts}</div></div>')
        op = " open" if t in ("P0", "P1") else ""
        lanes.append(f'<details class="lane"{op}><summary style="list-style:none;cursor:pointer"><header style="background:{meta["color"]}">{t} · {E(meta["zh"])} · {len(items)} 项'
                     f'<span>{E(meta["why"])} ⏱ {E(meta["when"])}</span></header></summary>{"".join(cards)}</details>')
    accepted = ""
    if gate.get("accepted_risks"):
        accepted = '<div class="alert" style="border-left:6px solid #c28a00"><b>📝 你已接受的风险（未修复，到期后自动恢复为待处理）</b><ul>' + "".join(
            f"<li>{E(x)}</li>" for x in gate["accepted_risks"]) + "</ul></div>"
    return ('<h2>🧭 修复方案（修哪些由你决定）</h2>'
            '<p style="margin-top:-4px">按专业安全团队的做法排序：<b>先止损</b>（例如先吊销泄露的密钥）→ 按处置决策分级（参考 CISA SSVC：Act / Attend / Track* / Track）→ '
            '同一根因只修一次 → 修完自动复检。</p>'
            f'<div class="pk">{pk}</div>'
            '<div class="say">💬 直接告诉 AI 你的选择，例如：<b>“按方案 B 修”</b>，或 <b>“修 F1 F2 F5，F7 暂缓，F9 接受风险，理由是……，到 2027-01-31”</b>。'
            'AI 会先提交当前代码以便回滚，只做最小改动，修完自动复检。</div>' + accepted + "".join(lanes))


def _verdict_html(v: dict) -> str:
    if not v:
        return ""
    acts = []
    for i, a in enumerate(v.get("actions", []), 1):
        c = "#c81e1e" if a["level"] == "red" else ("#b7791f" if a["level"] == "yellow_confirmed" else "#8a6d1a")
        lab = "立即处理" if a["level"] == "red" else ("最小修复" if a["level"] == "yellow_confirmed" else "核实步骤")
        rows = (f'<dt>位置</dt><dd><code>{E(a["where"])}</code></dd>' if a["where"] else "") + \
               (f'<dt>证据</dt><dd><code>{E(a["evidence"][:200])}</code></dd>' if a["evidence"] else "") + \
               f'<dt>影响</dt><dd>{E(a["impact"])}</dd><dt>{lab}</dt><dd><b>{E(a["do"])}</b></dd>'
        acts.append(f'<div class="act" style="border-left-color:{c}"><div class="t">{i}. {E(a["title"])}'
                    f'<span class="tag" style="background:{c}">{E(a["tag"])}</span></div><dl>{rows}</dl></div>')
    more = f'<p style="color:var(--muted);font-size:13px">共 {v["root_causes"]} 个根因，这里只列出最重要的 3 个，其余见下方详细结果。</p>' if v.get("root_causes", 0) > 3 else ""
    inc = f'<div class="inc">⚪ 检查未完成：{E("；".join(v["incomplete"][:3]))}。结论可能不完整。</div>' if v.get("show_incomplete_badge") else ""
    if v.get("incomplete_fixes"):
        inc += '<div style="margin-top:10px;font-size:14px"><b>如何完成检查：</b><ol style="margin:4px 0 0 18px;padding:0">' + "".join(
            f"<li>{E(x)}</li>" for x in v["incomplete_fixes"]) + "</ol></div>"
    if v.get("scope"):
        inc += f'<div style="margin-top:8px;font-size:13px;color:#4b5563">{E(v["scope"])}</div>'

    subj = ""
    if v.get("subjects"):
        from ..verification.verdict import LEVELS as VL
        chips = "".join(f'<span style="border-color:{VL[x["level"]]["color"]};color:{VL[x["level"]]["color"]}">{VL[x["level"]]["emoji"]} {E(x["name"])}：{E(x["line"])}</span>'
                        for x in v["subjects"] if x["level"] != "green")
        greens = [x for x in v["subjects"] if x["level"] == "green"]
        if greens:
            chips += f'<span style="border-color:#0e9f6e;color:#0e9f6e">🟢 其余 {len(greens)} 个 Skill 可以继续使用</span>'
        subj = f'<h2>🧩 各个 Skill</h2><div class="subj">{chips}</div>'
    return (f'<section class="verdict" style="background:{v["bg"]};border-color:{v["color"]};color:#111827">'
            f'<div class="h" style="color:{v["color"]}">{E(v["headline"])}</div><div class="r">{E(v["reason"])}</div>{inc}</section>'
            + (f'<h2>👉 最重要的行动</h2>{"".join(acts)}{more}' if acts else "") + subj)


def _manual_html(rows: list[dict]) -> str:
    """人工核查清单: items static analysis cannot decide; pending items keep the gate incomplete (fail-closed)."""
    if not rows:
        return ""
    from ..verification.manual import SIGNOFF_HELP
    pending = [r for r in rows if r["state"] == "skipped"]
    badge = {"skipped": ("⚪ 待核查", "#4b5563"), "completed": ("✅ 已签核", "#0e9f6e"), "not_applicable": ("— 不适用", "#9ca3af")}
    cards = []
    for r in sorted(rows, key=lambda r: {"skipped": 0, "completed": 1, "not_applicable": 2}[r["state"]]):
        zh, color = badge[r["state"]]
        if r["state"] == "not_applicable":
            cards.append(f'<div class="card" style="border-left-color:{color};opacity:.7"><div class="row"><span class="pill st-solid" style="background:{color}">{zh}</span>'
                         f'<span class="rid">{E(r["id"])}</span></div><div class="title">{E(r["title"])}</div><div class="loc">未发现相关功能</div></div>')
            continue
        steps = "".join(f"<li>{E(x)}</li>" for x in r["steps"])
        so = r.get("signed_off")
        sign = f'<div class="ev">签核：{E(so["decided"][:10])}，有效至 {E(so["expires"])}；{E(so["reason"])}</div>' if so else ""
        rel = f'<div class="ev">相关自动规则：{E(", ".join(r["related"]))} · {E(r["owasp"])}</div>' if r["related"] else f'<div class="ev">{E(r["owasp"])}</div>'
        cards.append(f'<div class="card" style="border-left-color:{color}"><div class="row"><span class="pill st-solid" style="background:{color}">{zh}</span>'
                     f'<span class="rid">{E(r["id"])}</span></div><div class="title">{E(r["title"])}</div>'
                     f'<div class="grid"><div class="box"><b>🤔 为什么要人工查</b><p>{E(r["why"])}</p></div>'
                     f'<div class="box"><b>🧪 怎么手动验证</b><ol>{steps}</ol></div></div>{rel}{sign}</div>')
    head = (f'<details class="sec"{" open" if pending else ""}><summary style="background:#eef0f3;color:#374151">'
            f'<span>🧑‍🔍 人工核查清单 · 待核查 {len(pending)} 项</span><span class="desc">这些项目没有自动检查；未签核时不会判定为“通过”</span></summary>'
            f'<div class="alert" style="border-left:6px solid #4b5563">静态分析无法判定这些风险（例如竞态是否真实存在、子域名接管、云控制台里的配置）。'
            f'按 fail-closed 原则，适用但未签核的项目会让结论保持“⚪ 检查未完成”。{E(SIGNOFF_HELP)}</div>')
    return head + "".join(cards) + "</details>"


def _coverage_html(rows: list[dict]) -> str:
    if not rows:
        return ""
    from ..verification.coverage import METHOD_ZH
    mcolor = {"auto": "#0e9f6e", "partial": "#c28a00", "manual": "#4b5563"}
    trs = []
    last = None
    for r in rows:
        refs = ", ".join(r["rules"][:5]) + (" …" if len(r["rules"]) > 5 else "")
        if r["manual"]:
            refs = (refs + " · " if refs else "") + r["manual"]
        oc = "#c81e1e" if r["hits"] else ("#4b5563" if "待人工" in r["outcome"] else "#0e9f6e" if "签核" in r["outcome"] else "#6b7280")
        sec = E(r["section"]) if r["section"] != last else ""
        last = r["section"]
        trs.append(f'<tr><td><b>{sec}</b></td><td>{E(r["item"])}</td><td><span class="pill st-solid" style="background:{mcolor[r["method"]]}">'
                   f'{METHOD_ZH[r["method"]]}</span></td><td style="font-size:12px">{E(refs)}</td><td style="color:{oc};font-weight:600">{E(r["outcome"])}</td></tr>')
    n_manual = sum(1 for r in rows if r["method"] == "manual")
    n_partial = sum(1 for r in rows if r["method"] == "partial")
    return (f'<h2>🗺️ 攻击清单覆盖</h2><p style="color:var(--muted)">共 {len(rows)} 类攻击：自动规则 {len(rows) - n_manual - n_partial} 类，'
            f'自动线索 + 人工核查 {n_partial} 类，仅人工核查 {n_manual} 类。“自动规则未发现”只表示列出的静态规则没有命中，不代表一定没有问题。</p>'
            f'<table><tr><th>分类</th><th>攻击</th><th>检查方式</th><th>规则 / 人工项</th><th>本次结果</th></tr>{"".join(trs)}</table>')


def to_html(r: ScanResult) -> str:
    d = r.to_dict()
    g = d.get("gate") or {}
    findings = d["findings"]
    open_f = [f for f in findings if f["status"] in OPEN]
    done_f = [f for f in findings if f["status"] in ("Fixed", "Verified")]
    other_f = [f for f in findings if f not in open_f and f not in done_f]
    sev_count = Counter(f["severity"] for f in open_f)
    total = max(1, len(open_f))
    gcolor, gzh, gdesc = GATE.get(g.get("status", ""), ("#4b5563", "未评估", ""))
    score = int(g.get("score", 0) or 0)

    tiles = "".join(
        f'<div class="tile" style="border-top:5px solid {SEV[s]["color"]}"><div class="n" style="color:{SEV[s]["color"]}">{sev_count.get(s, 0)}</div>'
        f'<div class="l">{SEV[s]["icon"]} {SEV[s]["zh"]}</div><div style="font-size:12px;color:var(--muted)">{s}</div></div>' for s in SEVERITIES)
    bar = "".join(f'<div title="{s}: {sev_count.get(s, 0)}" style="width:{100 * sev_count.get(s, 0) / total:.2f}%;background:{SEV[s]["color"]}"></div>'
                  for s in SEVERITIES if sev_count.get(s))

    prio = sorted(open_f, key=lambda f: (SEVERITY_RANK[f["severity"]], f["status"] != "Confirmed"))[:5]
    top = "".join(
        f'<li><span class="pill st-solid" style="background:{SEV[f["severity"]]["color"]}">{SEV[f["severity"]]["zh"]}</span> '
        f'<b>{E(f["title"])}</b> <span class="loc">— {E((f.get("file") or "") + (":" + str(f["line"]) if f.get("line") else ""))}</span></li>'
        for f in prio)

    sections = []
    for s in SEVERITIES:
        items = [f for f in open_f if f["severity"] == s]
        if not items:
            continue
        items.sort(key=lambda f: (f["status"] != "Confirmed", f["status"] != "Suspected", f.get("file") or ""))
        is_open = " open" if s in ("Critical", "High") or len(open_f) <= 15 else ""
        sections.append(
            f'<details class="sec"{is_open}><summary style="background:{SEV[s]["bg"]};color:{SEV[s]["color"]}">'
            f'<span>{SEV[s]["icon"]} {SEV[s]["zh"]} {s} · {len(items)} 项</span><span class="desc">{SEV[s]["plain"]}</span></summary>'
            + "".join(_card(f) for f in items) + "</details>")
    if done_f:
        sections.append('<details class="sec" open><summary style="background:#def7ec;color:#0e9f6e"><span>✓ 已修复 · '
                        f'{len(done_f)} 项</span><span class="desc">与上一次扫描相比已消失的问题</span></summary>'
                        + "".join(_card(f) for f in done_f) + "</details>")
    if other_f:
        sections.append(f'<details class="sec"><summary><span>其他（误报 / 未测试）· {len(other_f)} 项</span></summary>'
                        + "".join(_card(f) for f in other_f) + "</details>")

    alerts = ""
    if g.get("blocking"):
        alerts += '<div class="alert" style="border-left:6px solid #c81e1e"><b>⛔ 阻止上线的原因</b><ul>' + "".join(
            f"<li>{E(x)}</li>" for x in g["blocking"][:15]) + "</ul></div>"
    if g.get("incomplete"):
        alerts += '<div class="alert" style="border-left:6px solid #4b5563"><b>⏸ 没有完成的必要检查（所以不能给出"通过"）</b><ul>' + "".join(
            f"<li>{E(x)}</li>" for x in g["incomplete"][:15]) + "</ul></div>"
    if d["errors"] or d["warnings"]:
        alerts += '<div class="alert"><b>ℹ️ 扫描器提示</b><ul>' + "".join(f"<li>{E(x)}</li>" for x in (d["errors"] + d["warnings"])[:20]) + "</ul></div>"

    checks = "".join(
        f'<tr><td>{E(c["name"])}</td><td>{E(c["module"])}</td><td><span class="pill st-solid" style="background:{CHECK_STATE.get(c["state"], (c["state"], "#6b7280"))[1]}">'
        f'{CHECK_STATE.get(c["state"], (c["state"], ""))[0]}</span>{" <b>必要</b>" if c["required"] else ""}</td><td>{E(c["detail"][:300])}</td></tr>'
        for c in d["checks"])

    legend_sev = "".join(f'<p><span class="pill st-solid" style="background:{SEV[s]["color"]}">{SEV[s]["icon"]} {SEV[s]["zh"]}</span> {SEV[s]["plain"]}</p>'
                         for s in SEVERITIES)
    legend_st = "".join(f'<p>{_status_pill(k, "#374151")} {STATUS[k][2]}</p>' for k in ("Confirmed", "Suspected", "Needs Review", "Verified"))
    engines = ", ".join(f"{k}: {v}" for k, v in d["engines"].items()) or "仅内置规则（未安装可选引擎）"

    body = [
        f'<header><h1>🛡️ Security Guardian 安全审计报告</h1><div class="meta">目标 {E(d["target"])} · 模式 {E(d["mode"])} · '
        f'{E(d["started"])} → {E(d["finished"])} · 引擎 {E(engines)} · v{__version__}</div></header>',
        _verdict_html(d.get("verdict") or {}),
        _manual_html((d.get("stats") or {}).get("manual_checklist") or []),
        '<details class="raw"><summary>📂 详细扫描结果（原始结果，供追溯）：严格门禁、全部告警、修复方案、检查覆盖</summary><div class="in">',
        f'<section class="gate" style="background:{gcolor}"><div class="ring" style="background:conic-gradient(#fff {score * 3.6}deg, rgba(255,255,255,.28) 0)">'
        f'<div style="background:{gcolor}">{score}<small>/ 100 辅助分</small></div></div>'
        f'<div><div class="big">严格门禁：{E(g.get("status", "—"))} · {gzh}</div><div class="sub">{gdesc}</div>'
        f'<div class="sub" style="margin-top:6px">未关闭问题 {len(open_f)} 项</div></div></section>',
        f'<div class="tiles">{tiles}</div><div class="bar">{bar}</div>', alerts,
        f'<h2>🎯 优先修复这几项</h2><ol class="top">{top}</ol>' if top else '<h2>🎯 在已执行的检查中没有发现未关闭的问题</h2>',
        _plan_html(d.get("plan") or {}, g),
        '<h2>📋 全部问题（按危险等级）</h2>', "".join(sections) or "<p>无。</p>",
        '<h2>📖 怎么看这份报告</h2>', f'<div class="legend"><div><b>危险等级</b>{legend_sev}</div><div><b>可信程度</b>{legend_st}'
        f'<p style="margin-top:10px">辅助分是公开公式算出来的，只用于排优先级：{E(g.get("score_formula", ""))}</p></div></div>',
        _coverage_html((d.get("stats") or {}).get("attack_coverage") or []),
        f'<h2>🔍 检查覆盖情况</h2><table><tr><th>检查</th><th>模块</th><th>状态</th><th>说明</th></tr>{checks}</table>',
        '</div></details>',
        f'<footer>判定规则：{E((d.get("verdict") or {}).get("rule", ""))} {E(g.get("disclaimer", ""))} 没有发现问题 ≠ 绝对安全；本报告只覆盖上面列出的检查。</footer>',
    ]
    return ('<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
            "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">"
            f'<title>{E((d.get("verdict") or {}).get("headline", g.get("status", "")))} · Security Guardian</title><style>{CSS}</style></head>'
            f'<body><div class="wrap">{"".join(body)}</div></body></html>')


def _t(s: str, n: int) -> str:
    s = s or ""
    return E(s if len(s) <= n else s[: n - 1] + "…")


def to_svg(r: ScanResult) -> str:
    """1200x630 summary card (share in chat, PRs, README). Text is escaped."""
    d = r.to_dict()
    g = d.get("gate") or {}
    open_f = [f for f in d["findings"] if f["status"] in OPEN]
    cnt = Counter(f["severity"] for f in open_f)
    gcolor, gzh, gdesc = GATE.get(g.get("status", ""), ("#4b5563", "未评估", ""))
    v = d.get("verdict") or {}
    if v:
        gcolor = v["color"]
    mx = max([cnt.get(s, 0) for s in SEVERITIES] + [1])
    bars = []
    for i, s in enumerate(SEVERITIES):
        y = 250 + i * 52
        w = 420 * cnt.get(s, 0) / mx
        bars.append(f'<text x="60" y="{y + 25}" font-size="22" font-weight="700" fill="{SEV[s]["color"]}">{SEV[s]["zh"]}</text>'
                    f'<rect x="150" y="{y + 4}" width="420" height="30" rx="8" fill="#eef0f3"/>'
                    f'<rect x="150" y="{y + 4}" width="{max(w, 0):.1f}" height="30" rx="8" fill="{SEV[s]["color"]}"/>'
                    f'<text x="585" y="{y + 27}" font-size="22" font-weight="800" fill="#111827">{cnt.get(s, 0)}</text>')
    items = []
    for i, a in enumerate((v.get("actions") or [])[:3]):
        y = 290 + i * 96
        c = "#c81e1e" if a["level"] == "red" else "#b7791f"
        items.append(f'<rect x="650" y="{y - 24}" width="8" height="76" rx="3" fill="{c}"/>'
                     f'<text x="672" y="{y}" font-size="19" font-weight="700" fill="#111827">{i + 1}. {_t(a["title"], 26)}</text>'
                     f'<text x="672" y="{y + 24}" font-size="15" fill="{c}">{_t(a["tag"], 20)} · {_t(a["where"], 30)}</text>'
                     f'<text x="672" y="{y + 46}" font-size="15" fill="#374151">{_t(a["do"], 32)}</text>')
    if not items:
        items.append('<text x="650" y="300" font-size="22" fill="#0e9f6e">没有需要处理的行动</text>')
    return f"""<svg xmlns="http://www.w3.org/2000/svg" width="1200" height="630" viewBox="0 0 1200 630" font-family="-apple-system,'Segoe UI','PingFang SC','Microsoft YaHei',sans-serif">
<rect width="1200" height="630" rx="24" fill="#ffffff"/>
<rect width="1200" height="170" rx="24" fill="{gcolor}"/><rect y="146" width="1200" height="24" fill="{gcolor}"/>
<text x="60" y="70" font-size="26" font-weight="700" fill="#ffffff" opacity="0.9">🛡️ Security Guardian · {_t(d["mode"], 20)}</text>
<text x="60" y="128" font-size="44" font-weight="800" fill="#ffffff">{_t(v.get("headline", "") if v else (g.get("status", "—") + " · " + gzh), 26)}</text>
<text x="1140" y="80" font-size="56" font-weight="800" fill="#ffffff" text-anchor="end">{int(g.get("score", 0) or 0)}</text>
<text x="1140" y="112" font-size="18" fill="#ffffff" text-anchor="end" opacity="0.9">/ 100 辅助分</text>
<text x="60" y="222" font-size="20" font-weight="700" fill="#374151">{_t(v.get("reason", "") if v else ("未关闭问题 " + str(len(open_f)) + " 项"), 50)}</text>
<text x="650" y="250" font-size="18" font-weight="700" fill="#6b7280"> </text>
{''.join(bars)}{''.join(items)}
<text x="60" y="600" font-size="15" fill="#9ca3af">{_t(d["target"], 80)} · {E(d["finished"])} · 没有发现问题 ≠ 绝对安全</text>
</svg>"""
