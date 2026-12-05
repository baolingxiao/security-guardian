"""Attack-checklist coverage table for pre-release / full-audit reports (rules/attack_coverage.json).

For every attack the checklist names, shows HOW Guardian covers it (automatic rule / automatic lead + manual
check / manual only), which rule ids, and what THIS run found. "未发现" only means the listed static rules did
not match - it is not proof of absence.
"""
from __future__ import annotations

import json
from pathlib import Path

from ..core.findings import ScanResult

FILE = Path(__file__).resolve().parents[2] / "rules" / "attack_coverage.json"
OPEN = {"Confirmed", "Suspected", "Needs Review"}
METHOD_ZH = {"auto": "自动规则", "partial": "自动线索 + 人工核查", "manual": "仅人工核查"}


def load() -> list[dict]:
    return json.loads(FILE.read_text(encoding="utf-8"))["sections"]


def _match(rule_id: str, pats: list[str]) -> bool:
    return any(rule_id.startswith(p[:-1]) if p.endswith("*") else rule_id == p for p in pats)


def apply(result: ScanResult, mode: str) -> None:
    if mode not in ("pre-release", "full-audit"):
        return
    manual_state = {r["id"]: r["state"] for r in (result.stats.get("manual_checklist") or [])}
    open_ids = [f.rule_id for f in result.findings if f.status in OPEN]
    rows = []
    for sec in load():
        for it in sec["items"]:
            hits = sum(1 for rid in open_ids if _match(rid, it["rules"])) if it["rules"] else 0
            ms = manual_state.get(it["manual"]) if it.get("manual") else None
            if hits:
                outcome = f"发现 {hits} 项"
            elif it["method"] == "manual" or ms == "skipped":
                outcome = {"skipped": "待人工核查", "completed": "人工已签核", "not_applicable": "不适用"}.get(ms or "skipped", "待人工核查")
                if it["method"] != "manual" and ms == "skipped":
                    outcome = "自动规则未发现；待人工核查"
            else:
                outcome = "自动规则未发现" + ("；人工已签核" if ms == "completed" else "")
            rows.append({"section": sec["section"], "item": it["item"], "method": it["method"], "rules": it["rules"],
                         "manual": it.get("manual"), "outcome": outcome, "hits": hits})
    result.stats["attack_coverage"] = rows


def to_markdown(rows: list[dict]) -> list[str]:
    if not rows:
        return []
    L = ["## 攻击清单覆盖 / Attack checklist coverage\n",
         "> “自动规则未发现”只表示列出的静态规则没有命中，不代表一定没有这个问题。“仅人工核查”的项目没有自动检查。\n",
         "| 分类 | 攻击 | 检查方式 | 规则 / 人工项 | 本次结果 |", "|---|---|---|---|---|"]
    for r in rows:
        refs = ", ".join(r["rules"][:6]) + (" …" if len(r["rules"]) > 6 else "")
        if r["manual"]:
            refs = (refs + " · " if refs else "") + r["manual"]
        L.append(f"| {r['section']} | {r['item']} | {METHOD_ZH[r['method']]} | {refs} | {r['outcome']} |")
    L.append("")
    return L
