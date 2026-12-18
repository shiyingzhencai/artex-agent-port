# CHANGES — 相对上游的修改（AGPL-3.0 §5）

整理日期：2026-12-18。本仓库基于下列上游作品的方法论/文档/脚本改编与扩展；逐项修改如下（详见 `artex-port/THIRD-PARTY-NOTICES.txt`）。

## 1. vibe-pentest（1.0.25，AGPL-3.0）
- `tools/report/` 的 5 个脚本/文档文件与上游 1.0.25 字节一致（`generate_report.py`、`report_renderers/generate_html.py`、
  `report_renderers/generate_word.py`、`references/report-json-format.md`、`references/pentest_json_spec.md`）。
- 修改：移动至 `tools/report/`；新增 `tools/report/README.md` 与 `tools/report/SKILL.md`（渲染器版本桩）；
  新增适配器 `tools/report_from_graph.py` 与自测 `tools/selftest_report_pipeline.py`（本项目新代码）。
- `tools/report/report_renderers/generate_html.py` 保持上游原样（其中示例 IP 属上游原文）。

## 2. usestrix/strix（Apache-2.0）
- 4 张 skill（api-security-testing / application-security-testing / web-app-penetration-testing /
  owasp-top-10-testing）保留 Apache-2.0 声明；翻译/改写为本地工作流；OWASP 材料按 CC-BY-3.0 / CC-BY-SA-4.0 保留署名。
- `api-recon/` 方法源自 ARTEX（strix 衍生），本地化为 `api-recon/` 文档与 `scripts/`；
  将 `harvest_static.py` / `spider_mpa.py` 改为默认校验 TLS（可用 `RECON_INSECURE_TLS=1` 关闭）。
- 本包不含完整 Apache-2.0 版权附录；版权归 strix 作者，署名见 `artex-port/LICENSES/Apache-2.0.txt` 与上游仓库。

## 3. Autumn-27/ARTEX（AGPL-3.0；其衍生线 ARTEX-Pro 同源同许可）
- 方法卡（api-recon/ vuln-test/ authz-test/）与编排概念（planner/worker/graph state、PLANNER-SKILL 精要）来自 ARTEX；
  未复制 Go 源码；编排以纯文件 + Python/Node 重写。
- 本地新增/修改（本项目原创部分）：`chain/graph/` 文件化编排（AUTO-LOOP/PLANNER-SKILL/DISPATCH-TEMPLATE/
  DIAGNOSTIC-METHOD/FINDINGS-SCHEMA）；诊断纪律、Nday 环境组件评估；出口闸 `EGRESS_GATE` 与命名出口
  egress profile（`egress_gate*.py` / `egress_profiles.py` / `egress_audit.py`）；报告流水线（`report_from_graph.py`）；
  测试卡覆盖清单/确认后深化/账户取得条款（vuln-test §4b/§8/§9/§10、authz-test §7）；`graph_orch.py` 等工具与 `selftest_*.py`。

## 4. OWASP / zhaoxuya520/reverse-skill / danielmiessler/SecLists
- OWASP 材料：保留署名（© OWASP Foundation）与 CC-BY-3.0 / CC-BY-SA-4.0 声明。
- reverse-skill（MIT）：仅思路参考（authorized-pentest-router），未复制代码。
- SecLists（MIT）：仅保留 `common.txt` 与 `Common-DB-Backups.txt`（与上游字节一致），其余未确认许可词表未随包。
