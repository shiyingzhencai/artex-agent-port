# artex-agent-port

> Agent-agnostic port of ARTEX methods：把 ARTEX 的方法论拆成纯文件（skill + 编排文档）+ 少量 Python/Node 辅助脚本。
> 入口：`artex-port/chain/graph/AUTO-LOOP.md`（完整说明见 `artex-port/README.md`）

## 项目目的

ARTEX 原版依赖 Go + Docker + Postgres 常驻服务，每次开测前都得先把这套环境搭起来。
本项目把它背后的方法论拆成纯文件（skill + 编排文档）与少量 Python/Node 脚本——不需要 Docker、Go、数据库，拿来就能用；
并做了增强和修改：图编排文件化（`state.json` + planner/worker 子代理边界）、诊断纪律与 Nday 环境组件评估、
出口闸 `EGRESS_GATE` 与命名出口（egress profile）、集成了 vibe-pentest 的报告脚本（findings → report.json → HTML / Word）、
测试卡覆盖清单与确认后深化/账户取得条款等。任何能读文件、跑命令、派子代理的 agent 都可以直接使用。

## 目录结构

```
artex-agent-port/
├── README.md                  ← 本文件
├── LICENSE                    ← AGPL-3.0 全文
├── CHANGES.md                 ← 相对上游的修改声明
├── artex-port/                ← 技能 + 编排文档
│   ├── LICENSE / LICENSES/    ← AGPL-3.0 + Apache-2.0 文本
│   ├── THIRD-PARTY-NOTICES.txt
│   ├── chain/graph/           ← ★ 自治编排：AUTO-LOOP.md / PLANNER-SKILL.md /
│   │                            DISPATCH-TEMPLATE.md / DIAGNOSTIC-METHOD.md / state.json
│   ├── api-recon/ vuln-test/ authz-test/  ← 单段技能 + 本地判据
│   ├── web-app-penetration-testing/ api-security-testing/ application-security-testing/
│   │                            ← 原版方法 skill（strix，Apache-2.0 改写）
│   ├── authorized-pentest-router/ ← 路由 skill
│   └── owasp-top-10-testing/   ← OWASP 映射 skill（含 OWASP 材料）
└── tools/                     ← 配套工具（放到工作区 tools/）
    ├── graph_orch.py          ← 图状态 CLI（add-goal/set-goal/writeback/add-intents/...）
    ├── selftest_graph_orch.py / selftest_work_queue.py
    ├── http_test.py / verify_egress.py / login_bruteforce.py / hostctl.py / run_ddddocr.py
    ├── egress_gate.py / egress_gate_run.py / egress_profiles.py / egress_audit.py
    │                          ← 出口闸 + 命名出口（--egress <profile>）
    ├── report_from_graph.py   ← graph state.json → 报告（report.json / HTML / Word）
    ├── report/                ← vibe-pentest 报告脚本（generate_report / generate_html /
    │                            generate_word / references / SKILL.md / README.md）
    ├── selftest_egress_gate_env.py / selftest_egress_profiles.py / selftest_report_pipeline.py
    ├── reconctl.py / work_queue.py / build_s3_queue.py / catalogue_slice.py /
    │   recon_bundle.py / closeout_check.py / matrix_audit.py / todo_audit.py
    ├── check_lesson_reflow.py
    ├── wordlists/             ← common.txt / Common-DB-Backups.txt（SecLists MIT）
    ├── nday/                  ← fact_to_evidence.py / fingerprint_match.py / run_nuclei.py /
    │   update_nday_lib.py
    └── config/http_test.template.json ← 脱敏配置模板（含 egress_profiles 示例；复制为 http_test.json 自行填）
```

## 快速开始

1. 把 `artex-port/` 与 `tools/` 放到工作区（`<workspace>/artex-port`、`<workspace>/tools`）。
2. 复制 `tools/config/http_test.template.json` → `<workspace>/config/http_test.json`，填 `proxy`（多出口写 `egress_profiles`）；或设 `HTTP_TEST_CONFIG`。
3. 把 `artex-port/chain/graph/AUTO-LOOP.md` + 目标 URL 交给 agent；单段测试给 `api-recon/WRAPPER.md` / `vuln-test/WRAPPER.md` / `authz-test/WRAPPER.md`。
4. 收口出报告：`python tools/report_from_graph.py --state <task>/graph/state.json --formats json,html,word` → `<task>/report/report.{json,html,docx}`。

## 依赖

- Python 3（标准库为主）；`httpx`（`http_test.py` / `login_bruteforce.py` 必需）
- `python-docx` + `matplotlib`：Word 报告（缺则自动跳过，JSON/HTML 不受影响）
- Node + `puppeteer-core`（可选，api-recon 的 JS 抓取）
- `sqlmap` / `ffuf` / `nuclei`（可选）
- 不需要 Docker / Go / 数据库 / 常驻服务

## 验证（包内自测）

- `selftest_graph_orch.py` 36/36；`selftest_work_queue.py` 10/10
- `egress_gate.py --self-test` 28/28；`egress_gate_run.py --self-test` 18/18
- `selftest_egress_gate_env.py` 15/15；`selftest_egress_profiles.py` 10/10
- `selftest_report_pipeline.py`：合成 state 端到端 + 闸门；可用 `SELFTEST_STATE=<task>/graph/state.json` 追加样本 state 端到端
- `selftest_reconctl.py` / `selftest_build_s3_queue.py` / `selftest_rich_payload.py`：需外部夹具工作区

## 已知限制

- 旧规则面工具（`reconctl.py` / `recon_bundle.py` / `closeout_check.py` / `matrix_audit.py` / `todo_audit.py`）依赖 `rules-src` 规则面（未随包）；
  核心流程（AUTO-LOOP + graph_orch + api-recon/vuln-test/authz-test + http_test/egress_gate + report_from_graph）不依赖它们。
- 夹具工作区、nuclei 模板、未确认许可的词表未随包。

## 许可

AGPL-3.0（全文见 `LICENSE`）。第三方归属与修改声明见 `artex-port/THIRD-PARTY-NOTICES.txt` 与 `CHANGES.md`。
