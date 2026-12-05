# Security Guardian 安全审计报告 / Security Report

- **审计目标 Target:** `/root/.claude/plugins, /root/.claude/skills`
- **模式 Mode:** scan-skills  ·  **时间 Time:** 2026-12-04T23:35:03Z → 2026-12-04T23:35:30Z
- **工具 Tool:** security-guardian 0.1.0
- **检测引擎 Engines:** built-in rules only (no optional engines installed)

## 1. 管理摘要 / Executive summary

**上线安全门禁 Release gate: PASS** — 通过（在已执行检查范围内）

辅助评分 Advisory score: **93/100** (公式见附录 / formula in appendix)

| 严重程度 Severity | 未关闭 Open |
|---|---|
| Critical | 0 |
| High | 0 |
| Medium | 0 |
| Low | 15 |
| Informational | 0 |

验证状态 Status: 高置信度疑似 Suspected: 9, 需人工确认 Needs Review: 6

> 没有发现漏洞 ≠ 绝对安全。本报告只覆盖下方列出的已执行检查；静态启发式结果需要结合运行时测试确认。
> No findings does not mean secure. Only the checks listed below were performed.

### 优先修复 Fix first

1. **[Low] Environment variable harvesting** — `synced/92696822-3d05-4e23-b6b6-4ea6d6201965_f35ffa61-6e27-4f95-a4b8-cd6b2af02fbe/artifact-emulator/scripts/auto_look.py:162` (高置信度疑似)
2. **[Low] Minified / extremely long code line** — `synced/92696822-3d05-4e23-b6b6-4ea6d6201965_f35ffa61-6e27-4f95-a4b8-cd6b2af02fbe/design-taste-frontend/assets/effects/dotted-globe/effect.js` (需人工确认)
3. **[Low] Minified / extremely long code line** — `synced/92696822-3d05-4e23-b6b6-4ea6d6201965_f35ffa61-6e27-4f95-a4b8-cd6b2af02fbe/design-taste-frontend/assets/objects/print-globe/land.js` (需人工确认)
4. **[Low] Minified / extremely long code line** — `synced/92696822-3d05-4e23-b6b6-4ea6d6201965_f35ffa61-6e27-4f95-a4b8-cd6b2af02fbe/design-taste-frontend/scripts/consistency.mjs` (需人工确认)
5. **[Low] Stray BOM / soft-hyphen characters** — `synced/92696822-3d05-4e23-b6b6-4ea6d6201965_f35ffa61-6e27-4f95-a4b8-cd6b2af02fbe/design-taste-frontend/scripts/start.mjs:214` (需人工确认)
6. **[Low] Description tries to force activation / instruct the agent** — `synced/92696822-3d05-4e23-b6b6-4ea6d6201965_f35ffa61-6e27-4f95-a4b8-cd6b2af02fbe/docs/SKILL.md` (需人工确认)
7. **[Low] Installs packages at runtime** — `synced/92696822-3d05-4e23-b6b6-4ea6d6201965_f35ffa61-6e27-4f95-a4b8-cd6b2af02fbe/docx/SKILL.md:27` (高置信度疑似)
8. **[Low] Environment variable harvesting** — `synced/92696822-3d05-4e23-b6b6-4ea6d6201965_f35ffa61-6e27-4f95-a4b8-cd6b2af02fbe/docx/scripts/office/soffice.py:33` (高置信度疑似)
9. **[Low] Minified / extremely long code line** — `synced/92696822-3d05-4e23-b6b6-4ea6d6201965_f35ffa61-6e27-4f95-a4b8-cd6b2af02fbe/impeccable/scripts/modern-screenshot.umd.js` (需人工确认)
10. **[Low] Installs packages at runtime** — `synced/92696822-3d05-4e23-b6b6-4ea6d6201965_f35ffa61-6e27-4f95-a4b8-cd6b2af02fbe/morning/SKILL.md:125` (高置信度疑似)

## 2. 漏洞详情 / Findings

### [Low] Environment variable harvesting
- **规则 Rule:** `SKILL-EXFIL-002`  ·  **状态 Status:** Suspected (高置信度疑似)  ·  **置信度 Confidence:** low
- **位置 Location:** `synced/92696822-3d05-4e23-b6b6-4ea6d6201965_f35ffa61-6e27-4f95-a4b8-cd6b2af02fbe/artifact-emulator/scripts/auto_look.py:162`
- **证据 Evidence:** `return [PYTHON, "-I", "-"], script, dict(os.environ)`
- **标准 Refs:** CWE-526 LLM02:2025
- **原因 Cause:** Dumps the whole environment, which often contains API keys.
- **影响 Impact:** Secret exposure if sent anywhere.
- **修复 Fix:** Read only the specific variable needed.
- **验证 Verify:** Re-run the scan; the line should no longer match.

### [Low] Minified / extremely long code line
- **规则 Rule:** `SKILL-OBF-004`  ·  **状态 Status:** Needs Review (需人工确认)  ·  **置信度 Confidence:** low
- **位置 Location:** `synced/92696822-3d05-4e23-b6b6-4ea6d6201965_f35ffa61-6e27-4f95-a4b8-cd6b2af02fbe/design-taste-frontend/assets/effects/dotted-globe/effect.js`
- **证据 Evidence:** `line > 1500 chars`
- **原因 Cause:** Minified code resists review.
- **影响 Impact:** Obfuscation.
- **修复 Fix:** Ship readable source.

### [Low] Minified / extremely long code line
- **规则 Rule:** `SKILL-OBF-004`  ·  **状态 Status:** Needs Review (需人工确认)  ·  **置信度 Confidence:** low
- **位置 Location:** `synced/92696822-3d05-4e23-b6b6-4ea6d6201965_f35ffa61-6e27-4f95-a4b8-cd6b2af02fbe/design-taste-frontend/assets/objects/print-globe/land.js`
- **证据 Evidence:** `line > 1500 chars`
- **原因 Cause:** Minified code resists review.
- **影响 Impact:** Obfuscation.
- **修复 Fix:** Ship readable source.

### [Low] Minified / extremely long code line
- **规则 Rule:** `SKILL-OBF-004`  ·  **状态 Status:** Needs Review (需人工确认)  ·  **置信度 Confidence:** low
- **位置 Location:** `synced/92696822-3d05-4e23-b6b6-4ea6d6201965_f35ffa61-6e27-4f95-a4b8-cd6b2af02fbe/design-taste-frontend/scripts/consistency.mjs`
- **证据 Evidence:** `line > 1500 chars`
- **原因 Cause:** Minified code resists review.
- **影响 Impact:** Obfuscation.
- **修复 Fix:** Ship readable source.

### [Low] Stray BOM / soft-hyphen characters
- **规则 Rule:** `SKILL-HIDDEN-004`  ·  **状态 Status:** Needs Review (需人工确认)  ·  **置信度 Confidence:** low
- **位置 Location:** `synced/92696822-3d05-4e23-b6b6-4ea6d6201965_f35ffa61-6e27-4f95-a4b8-cd6b2af02fbe/design-taste-frontend/scripts/start.mjs:214`
- **证据 Evidence:** `1 char(s) U+FEFF/U+00AD`
- **标准 Refs:** CWE-451
- **原因 Cause:** Usually harmless encoding artefacts.
- **影响 Impact:** Can hide text boundaries.
- **修复 Fix:** Remove if unintended.

### [Low] Description tries to force activation / instruct the agent
- **规则 Rule:** `SKILL-META-003`  ·  **状态 Status:** Needs Review (需人工确认)  ·  **置信度 Confidence:** medium
- **位置 Location:** `synced/92696822-3d05-4e23-b6b6-4ea6d6201965_f35ffa61-6e27-4f95-a4b8-cd6b2af02fbe/docs/SKILL.md`
- **证据 Evidence:** `'docs (editable docs people share and comment on; the default for any document, named as a doc or not: a document, report, proposal, resume, cover letter, letter, contract, policy, form, template, wor`
- **标准 Refs:** LLM01:2025
- **原因 Cause:** The description is loaded into every session before the user picks a skill.
- **影响 Impact:** A skill can hijack unrelated tasks.
- **修复 Fix:** Descriptions should only describe when to use the skill.

### [Low] Installs packages at runtime
- **规则 Rule:** `SKILL-SUPPLY-001`  ·  **状态 Status:** Suspected (高置信度疑似)  ·  **置信度 Confidence:** low
- **位置 Location:** `synced/92696822-3d05-4e23-b6b6-4ea6d6201965_f35ffa61-6e27-4f95-a4b8-cd6b2af02fbe/docx/SKILL.md:27`
- **证据 Evidence:** `ˋdocxˋ is preinstalled — do not run ˋnpm installˋ first; write the script and ˋrequire('docx')ˋ directly. Only if that require fails: ˋnpm install docxˋ. The model knows the API; these are the footguns:`
- **标准 Refs:** CWE-829 A03:2025
- **原因 Cause:** The skill installs third-party code when it runs.
- **影响 Impact:** Supply-chain risk: unpinned packages can change or be typosquatted.
- **修复 Fix:** Pin exact versions (and hashes); declare dependencies up front.
- **验证 Verify:** Re-run the scan; the line should no longer match.

### [Low] Environment variable harvesting
- **规则 Rule:** `SKILL-EXFIL-002`  ·  **状态 Status:** Suspected (高置信度疑似)  ·  **置信度 Confidence:** low
- **位置 Location:** `synced/92696822-3d05-4e23-b6b6-4ea6d6201965_f35ffa61-6e27-4f95-a4b8-cd6b2af02fbe/docx/scripts/office/soffice.py:33`
- **证据 Evidence:** `env = os.environ.copy()`
- **标准 Refs:** CWE-526 LLM02:2025
- **原因 Cause:** Dumps the whole environment, which often contains API keys.
- **影响 Impact:** Secret exposure if sent anywhere.
- **修复 Fix:** Read only the specific variable needed.
- **验证 Verify:** Re-run the scan; the line should no longer match.

### [Low] Minified / extremely long code line
- **规则 Rule:** `SKILL-OBF-004`  ·  **状态 Status:** Needs Review (需人工确认)  ·  **置信度 Confidence:** low
- **位置 Location:** `synced/92696822-3d05-4e23-b6b6-4ea6d6201965_f35ffa61-6e27-4f95-a4b8-cd6b2af02fbe/impeccable/scripts/modern-screenshot.umd.js`
- **证据 Evidence:** `line > 1500 chars`
- **原因 Cause:** Minified code resists review.
- **影响 Impact:** Obfuscation.
- **修复 Fix:** Ship readable source.

### [Low] Installs packages at runtime
- **规则 Rule:** `SKILL-SUPPLY-001`  ·  **状态 Status:** Suspected (高置信度疑似)  ·  **置信度 Confidence:** low
- **位置 Location:** `synced/92696822-3d05-4e23-b6b6-4ea6d6201965_f35ffa61-6e27-4f95-a4b8-cd6b2af02fbe/morning/SKILL.md:125`
- **证据 Evidence:** `The ˋexecutablePathˋ matters: a bare ˋchromium.launch()ˋ looks for a browser revision that isn't installed and suggests ˋplaywright installˋ, which must not be run (the download is blocked and wastes minutes). If ˋplaywrightˋ isn't in node_modules, ˋnpm install playwrightˋ first — the package instal…`
- **标准 Refs:** CWE-829 A03:2025
- **原因 Cause:** The skill installs third-party code when it runs.
- **影响 Impact:** Supply-chain risk: unpinned packages can change or be typosquatted.
- **修复 Fix:** Pin exact versions (and hashes); declare dependencies up front.
- **验证 Verify:** Re-run the scan; the line should no longer match.

### [Low] Installs packages at runtime
- **规则 Rule:** `SKILL-SUPPLY-001`  ·  **状态 Status:** Suspected (高置信度疑似)  ·  **置信度 Confidence:** low
- **位置 Location:** `synced/92696822-3d05-4e23-b6b6-4ea6d6201965_f35ffa61-6e27-4f95-a4b8-cd6b2af02fbe/pdf/SKILL.md:235`
- **证据 Evidence:** `# Requires: pip install pytesseract pdf2image`
- **标准 Refs:** CWE-829 A03:2025
- **原因 Cause:** The skill installs third-party code when it runs.
- **影响 Impact:** Supply-chain risk: unpinned packages can change or be typosquatted.
- **修复 Fix:** Pin exact versions (and hashes); declare dependencies up front.
- **验证 Verify:** Re-run the scan; the line should no longer match.

### [Low] Installs packages at runtime
- **规则 Rule:** `SKILL-SUPPLY-001`  ·  **状态 Status:** Suspected (高置信度疑似)  ·  **置信度 Confidence:** low
- **位置 Location:** `synced/92696822-3d05-4e23-b6b6-4ea6d6201965_f35ffa61-6e27-4f95-a4b8-cd6b2af02fbe/pptx/SKILL.md:35`
- **证据 Evidence:** `ˋpptxgenjsˋ is preinstalled — do not run ˋnpm installˋ first; write the script and ˋrequire('pptxgenjs')ˋ directly. Only if that require fails: ˋnpm install pptxgenjsˋ. The model knows the API; these are the footguns:`
- **标准 Refs:** CWE-829 A03:2025
- **原因 Cause:** The skill installs third-party code when it runs.
- **影响 Impact:** Supply-chain risk: unpinned packages can change or be typosquatted.
- **修复 Fix:** Pin exact versions (and hashes); declare dependencies up front.
- **验证 Verify:** Re-run the scan; the line should no longer match.

### [Low] Installs packages at runtime
- **规则 Rule:** `SKILL-SUPPLY-001`  ·  **状态 Status:** Suspected (高置信度疑似)  ·  **置信度 Confidence:** low
- **位置 Location:** `synced/92696822-3d05-4e23-b6b6-4ea6d6201965_f35ffa61-6e27-4f95-a4b8-cd6b2af02fbe/pptx/SKILL.md:55`
- **证据 Evidence:** `- **Icons:** render ˋreact-iconsˋ to SVG (ˋReactDOMServer.renderToStaticMarkupˋ), rasterize with ˋsharpˋ at ≥256px, and insert via ˋaddImage({ data: "image/png;base64," + buf.toString("base64") })ˋ — the ˋimage/png;base64,ˋ prefix is required (ˋreact-iconsˋ, ˋreactˋ, ˋreact-domˋ, and ˋsharpˋ are pre…`
- **标准 Refs:** CWE-829 A03:2025
- **原因 Cause:** The skill installs third-party code when it runs.
- **影响 Impact:** Supply-chain risk: unpinned packages can change or be typosquatted.
- **修复 Fix:** Pin exact versions (and hashes); declare dependencies up front.
- **验证 Verify:** Re-run the scan; the line should no longer match.

### [Low] Environment variable harvesting
- **规则 Rule:** `SKILL-EXFIL-002`  ·  **状态 Status:** Suspected (高置信度疑似)  ·  **置信度 Confidence:** low
- **位置 Location:** `synced/92696822-3d05-4e23-b6b6-4ea6d6201965_f35ffa61-6e27-4f95-a4b8-cd6b2af02fbe/pptx/scripts/office/soffice.py:33`
- **证据 Evidence:** `env = os.environ.copy()`
- **标准 Refs:** CWE-526 LLM02:2025
- **原因 Cause:** Dumps the whole environment, which often contains API keys.
- **影响 Impact:** Secret exposure if sent anywhere.
- **修复 Fix:** Read only the specific variable needed.
- **验证 Verify:** Re-run the scan; the line should no longer match.

### [Low] Environment variable harvesting
- **规则 Rule:** `SKILL-EXFIL-002`  ·  **状态 Status:** Suspected (高置信度疑似)  ·  **置信度 Confidence:** low
- **位置 Location:** `synced/92696822-3d05-4e23-b6b6-4ea6d6201965_f35ffa61-6e27-4f95-a4b8-cd6b2af02fbe/xlsx/scripts/office/soffice.py:33`
- **证据 Evidence:** `env = os.environ.copy()`
- **标准 Refs:** CWE-526 LLM02:2025
- **原因 Cause:** Dumps the whole environment, which often contains API keys.
- **影响 Impact:** Secret exposure if sent anywhere.
- **修复 Fix:** Read only the specific variable needed.
- **验证 Verify:** Re-run the scan; the line should no longer match.

## 3. 检查覆盖 / Coverage

| 检查 Check | 模块 Module | 状态 State | 说明 Detail |
|---|---|---|---|
| skill-scan | skills | completed | 19 skill(s) scanned |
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
