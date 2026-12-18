# Agent-Agnostic 渗透测试编排体系

> 定位：把 ARTEX 的编排能力"拔"成纯文件 + skill + 辅助脚本，任意能读文件/跑命令/派子代理的 AI agent 都能用。
> **不需要 Docker、不需要 Go 程序、不需要数据库、不需要常驻服务。**

---

## 一、这套东西解决什么问题

把 ARTEX 原版程序（Go + Docker + Postgres）的三层拆开：

| 层 | 原版形态 | 本包形态 |
|---|---|---|
| 方法层 | 6 份 SKILL.md（另有 vuln-test/authz-test 方法卡） | `*/SKILL.md`（多数来自 strix，Apache-2.0 改写；含 OWASP 材料按 CC-BY/CC-BY-SA） |
| 工具层 | Go 内置工具 + MCP | `api-recon/scripts/` 纯 Python/Node 脚本 |
| 编排层 | goroutine planner/worker + DB 图 | `chain/graph/` 文件图 + `graph_orch.py` + 子代理边界 |

要点：**子代理边界 ≡ agentcore run**（子代理内部多步、外层只见委派+结果），所以编排不需要新程序，只需要"图状态文件化 + planner 持续唤醒"。

**项目目的**：ARTEX 原版依赖 Go + Docker + Postgres 常驻服务，每次开测前都得先把这套环境搭起来。
本项目把它背后的方法论拆成纯文件（skill + 编排文档）与少量 Python/Node 脚本——不需要 Docker、Go、数据库，拿来就能用；并做了增强和修改：

- 图编排文件化：`state.json` + planner/worker 子代理边界（无 goroutine / 无 DB）
- 诊断纪律与 Nday 环境组件评估
- 出口闸 `EGRESS_GATE` 与命名出口（egress profile，可同时打多个内网）
- 集成了 vibe-pentest 的报告脚本：findings → `report.json` → HTML / Word 报告流水线
- 测试卡覆盖清单、确认后深化与测试账户取得条款

任何能读文件、跑命令、派子代理的 agent 都可以直接使用。

---

## 二、包含什么

```
artex-port/
├── README.md                    ← 本文件
├── LESSONS-LEARNED.md           ← 实测教训回流台账（判据机检源）
├── api-recon/                   ← API/参数面侦察（ARTEX 原文 + scripts）
│   ├── SKILL.md / reference.md / WRAPPER.md / FIXES.md
│   └── scripts/                 ← harvest_static.py / spider_mpa.py / runtime_harvest.js 等
├── vuln-test/                   ← 漏洞测试 worker（web-app + api-security 方法 + 本地判据）
│   ├── SKILL-METHOD.md / WRAPPER.md / FIXES.md
├── authz-test/                  ← 授权测试 worker（BOLA / 功能级授权对照）
│   ├── METHOD.md / WRAPPER.md / FIXES.md
├── web-app-penetration-testing/ ← 原版方法 skill（strix，Apache-2.0 改写）
├── api-security-testing/        ← 原版方法 skill（strix，Apache-2.0 改写）
├── application-security-testing/ ← 原版方法 skill
├── authorized-pentest-router/   ← 路由 skill（思路参考 reverse-skill，MIT）
├── owasp-top-10-testing/        ← OWASP 映射 skill（含 OWASP 材料，CC-BY/CC-BY-SA）
└── chain/
    ├── ORCHESTRATOR.md          ← 一次性四阶段链（早期形态，保留供对比）
    ├── FINDINGS-SCHEMA.md       ← 统一 finding / 复核结果 schema
    └── graph/                   ← ★ 核心：自治编排
        ├── state.json           ← 图状态模板（intents/goals/facts/triggers）
        ├── PLANNER-SKILL.md     ← planner 角色（ARTEX planner prompt 原文精要）
        ├── AUTO-LOOP.md         ← 六步自治循环（运行时指令）
        ├── DISPATCH-TEMPLATE.md ← worker 委派模板
        ├── DIAGNOSTIC-METHOD.md ← 诊断纪律（五步/8维/证据五档，按需读）
        └── README.md            ← graph 使用说明

tools/  （需放到工作区 tools/ 目录）
├── graph_orch.py               ← 图状态 CLI：frontier/claim/claim-batch/writeback/
│                                  add-intents/add-goal/set-goal/status/drain-triggers/reap（文件锁原子 CAS）
├── selftest_graph_orch.py       ← 36 项自测
├── http_test.py                 ← HTTP 请求工具（`--no-proxy` 直连；配置见 config/http_test.template.json）
├── verify_egress.py             ← EGRESS 自证行校验
├── login_bruteforce.py          ← 登录口令测试（依赖 http_test、httpx）
├── hostctl.py                   ← 直连闸/主机控制辅助
├── run_ddddocr.py               ← OCR 辅助（可选）
├── reconctl.py                  ← 另一条 agent-agnostic 执行载体（CLI 状态机）
├── selftest_reconctl.py         ← 20 项自测
├── work_queue.py                ← 通用工作队列（claim/result/原子锁）
├── build_s3_queue.py            ← 工作项生成（--rich 默认 / --lean 回退）
├── catalogue_slice.py           ← 端点目录切片（build_s3_queue 依赖）
├── recon_bundle.py              ← 侦察打包（reconctl 依赖）
├── closeout_check.py / matrix_audit.py / todo_audit.py ← 收口/矩阵/待办机检（reconctl 依赖）
├── check_lesson_reflow.py       ← 判据回流机检
├── wordlists/                   ← common.txt / Common-DB-Backups.txt（SecLists MIT；其余未确认许可的词表未随包）
├── nday/                        ← fact_to_evidence.py / fingerprint_match.py / run_nuclei.py / update_nday_lib.py（指纹 lib 未随包）
├── report/                      ← 报告生成流水线（vibe-pentest 报告脚本，AGPL-3.0 移植）
│   ├── generate_report.py       ← findings/*.json → report.json（校验/复查闸门/覆盖度闸门/增量 diff）
│   ├── report_renderers/        ← generate_html.py / generate_word.py（Word 需 python-docx + matplotlib）
│   ├── references/              ← report-json-format.md / pentest_json_spec.md
│   └── SKILL.md                 ← 版本号（渲染器读）
├── report_from_graph.py         ← graph state.json → findings → report.json → HTML/Word（适配器）
├── selftest_report_pipeline.py  ← 6 项自测（type 映射/脱敏/闸门/真实 state 端到端）
├── config/http_test.template.json ← http_test 配置模板（复制为 http_test.json；**勿把含凭据的配置入包**）
└── selftest_*.py                ← 对应自测
```

> 注意：部分自测/载体有本机路径常量——`selftest_graph_orch.py` 的 `WS/GRAPH`、
> `reconctl.py` 的 `RULES_ROOT/BASE_TOOLS` 默认指向原始工作区；迁移目录时需改这两个常量。
> 外部依赖：`httpx`（必需，http_test/login）、Node + `puppeteer-core`（api-recon 的 JS 脚本）、
> `sqlmap`/`ffuf`（可选）；`selftest_build_s3_queue.py`/`selftest_rich_payload.py` 需 `--workspace <夹具工作区>`。

---

## 三、怎么用（最小路径）

### 3.1 侦察（单段）
把目标交给 agent，给它 `api-recon/WRAPPER.md` + 目标 URL。它自己读 SKILL.md → Phase 0-1b → 交 `site_map.json`。实测：25 步 / 2 分钟 / 3 端点。

### 3.2 漏洞测试（单段）
给 `vuln-test/WRAPPER.md` + site_map + 目标。实测：63 步 / 10 分钟，可检出认证绕过型 SQLi。

### 3.3 自治编排（完整）
给 `chain/graph/AUTO-LOOP.md` + 目标，按六步循环：

```
1. graph_orch.py status           → 看意图/目标状态
2. goal 全 met（`status.goals.all_met == true`）→ 结束；空 goals 不得结束
3. graph_orch.py drain-triggers   → 取本轮触发
4. planner（读 PLANNER-SKILL.md）→ add-intents ≤4（硬底线：frontier=0 必补方向）
5. worker 池：claim-batch 原子领取 → 并发派 2-3 个子代理实测 → writeback
6. 回到 1
```

终止：goal met / 连续 2 轮无新 fact / 人工停止。终止后若 goal 全 met 且 Nday 评估已做 → 按 3.7 收口出报告（`report_from_graph.py`）。

### 3.4 定时心跳
ARTEX 用 600s 心跳唤醒 planner。本体系可用 `schedule_create`（FREQ=MINUTELY;INTERVAL=10）驱动一轮，或由外层 agent 手动多轮。状态全在 state.json，会话无状态也能续跑。

### 3.5 出口闸开关 `EGRESS_GATE`（进程级 env，默认关）

不设 / `EGRESS_GATE=0`（或 off/false/no）：行为与旧版一致（`http_test --no-proxy` 直连，
或按 `http_test.json` 的配置走池）。`EGRESS_GATE=1`（或 on/true/yes）：**本次请求经本地闸**
（`egress_gate.py`，`127.0.0.1:18080`；可选 `EGRESS_GATE_PORT`）出网——闸没在监听会自动拉起
并在证据目录写 `gate_audit_http_test.jsonl`；`EGRESS` 自证行从闸日志的**真实记录**回填，
与 `verify_egress.py --workspace` 的闸日志交叉核对一致。非法值 / 与 `--no-proxy`、`--i-know-direct`、
异址 `--proxy` 冲突 → 退出码 2；闸模式缺配置 → 退出码 4；闸起不来 → 退出码 5；回填失败 → 退出码 6。
**不要**写系统/用户环境变量（不 setx、不写注册表）；只在你启动 DSH 的进程环境里设一次（子代理继承），
或在命令前缀写 `$env:EGRESS_GATE='1'; python ...`（每次命令独立，不持久）。

### 3.6 命名出口（egress profile）— 同时打多个内网

内网 IP 段会重复（10.x / 192.168.x 多处复写），**不能按目标 IP 自动选出口**。做法：配置里一次定义
多个命名出口，**每条请求显式带名字**；每个命名出口各自一个闸（端口/审计按名字派生，互不串）。

`config/http_test.json`（单一配置源）顶层加 `egress_profiles`：

```json
{
  "proxy": { "...": "原默认池，可留" },
  "egress_profiles": {
    "intranetA": { "proxy": "socks5://user:pass@tunA:1080" },
    "intranetB": { "proxy": "socks5://user:pass@tunB:1080" },
    "vps":       { "proxy": "http://user:pass@vpsX:8080" },
    "directL":   { "mode": "direct" },
    "poolL":     { "mode": "pool" }
  }
}
```

用法（同一窗口/agent 可交替打多个内网；多窗口并发互不影响）：

```
python tools/http_test.py --url http://10.0.0.5/admin/ --egress intranetA ...
python tools/http_test.py --url http://10.0.0.5/admin/ --egress intranetB ...
python tools/egress_gate_run.py --egress intranetA --style sqlmap -- sqlmap -u ...
# 也可用 env EGRESS_PROFILE=<name> 作窗口默认（--egress 显式优先）
```

行为要点：
- `--egress <name>` 等价于对该 profile 开闸：`http_test` 的 proxy 指到该 profile 的闸
  （端口 = `18080 + crc32(name)%1000`，与 `egress_gate_run --tag` 同算法）；闸按 profile 配置选上游
  （proxy→按 scheme 得 B2/B4；direct→B1；pool→走顶层池）；**profile 模式下不经"私网自动直连"**
  （direct 全直连 / proxy·pool 全走上游，忽略目标 IP）——这正是多内网场景需要的。
- 闸审计：`<config 上两级>/logs/gate_audit_<safe>_<port>.jsonl`（匹配 `gate_audit*.jsonl` 扫描，供
  `verify_egress --workspace` 交叉核对）；`EGRESS` 行从该闸日志真实记录回填（tier/src/mode/proxy 一致）。
- 闸身份探针：`GET http://127.0.0.1<port>/__egress_gate/info`（返回 profile/port/audit，无凭据）；
  端口被别的 profile/非闸程序占用 → 拒绝复用并 fail loud（退出码 5），不会把请求发到错误服务。
- 冲突/错误：未知 profile → 2；`--no-proxy`/`--i-know-direct`/异址 `--proxy`/`--egress-tier` 与 profile
  推导不符/`EGRESS_GATE=0` → 2；profile 缺 proxy 或配置坏 → 4；闸起不来 → 5；回填失败 → 6。
- `egress_gate_run.py --egress <name>` 与 `--tag/--gate-port/--gate-audit` 互斥（退出码 2）；
  它会给子进程导出 `EGRESS_GATE=1/EGRESS_PROFILE/PORT/AUDIT`，子进程里再调 `http_test` 也按同一闸。
- 兼容：不配 `egress_profiles`、不传 `--egress`、不设 `EGRESS_PROFILE` → 行为与旧版完全一致。

### 3.7 收口出报告（报告流水线）

终止条件满足（goal met 且 Nday 评估已做）后执行一次：

```
python tools/report_from_graph.py --state <task>/graph/state.json --formats json,html,word
```

- 产物：`<task>/report/report.json`、`report.html`、`report.docx`（+ `vuln_chart.png`）；只读 state，不改状态。
- 适配器把 state 的 `findings[]` 映射成 vibe vuln schema（`type`→VALID_TYPES、缺 `severity`→`info`、
  `status`→`confidence`、补 `title`/`target_url`/`authenticated`；evidence 里 Cookie/PHPSESSID 等打码）。
- 脚本在 `tools/report/`（vibe-pentest 报告脚本原样移植；Word 需 `python-docx`+`matplotlib`，缺则跳过）。
- 闸门：`verification.json` reject → `--accept-rejected` 放行；`attack_surface.json` pending → `--allow-coverage-gap` 放行；缺省只警告。
- `report.json`/HTML/Word 按敏感产物管理（勿入包）；`http_interactions` 暂留空。

---

## 四、验证状态（主代理实测，非自报）

| 验证项 | 结果 |
|---|---|
| 图状态原子认领 | 8 进程并发抢 12 意图：认领 12 / 唯一 12 / 重复 0 |
| selftest_graph_orch | 36/36 PASS |
| selftest_reconctl | 20/20 PASS（需外部夹具工作区） |
| 反馈回路（模拟三轮） | 意图 4→2→1，frontier=0 每次补方向，血缘链完整 |
| 真实目标（driver+workflow） | 2 轮 / 16 findings / 1 critical / 224 EGRESS |
| 真实目标（bridge 常规下发） | 5 轮 / 15 findings（3c/10h/1l/1info）/ 16 意图全 done / goal met |
| 对比 ARTEX 原版程序 | 原版 11 findings / 27 分钟；本体系 15-16 findings，无 Docker |
| EGRESS_GATE 开关 / 命名出口 | selftest_egress_gate_env 15/15；selftest_egress_profiles 10/10；端到端 profile 闸启动/身份探针/回填均通过 |
| 报告流水线 | selftest_report_pipeline 6/6；真实 state 生成 report.json(11 条=1c/10h)+HTML+Word，state 未改 |

---

## 五、质量约束（已固化，改动前必须过机检）

- **EGRESS 自证**：每个触目标请求逐行留 `EGRESS tier=... src=... mode=... proxy=...`；`verify_egress.py` 交叉核对防补写
- **写者分离**：worker 只写私有产物 + result，主账（findings/matrix/closeout）唯一写者
- **三件套**：confirmed finding 需 baseline/proof/control 三份独立证据，各有 EGRESS 行
- **不采信自报**：所有 worker result 必须机检后才采信
- **判据回流**：实测发现的修正必须回写判据文件，不能只记台账（`check_lesson_reflow.py` 机检）
- **不越界**：不测 edu.cn、不打目标外资产、不做破坏性操作

---

## 六、已知边界

1. **并发上限 3**：参考 ARTEX 原版默认 2-3 worker。
2. **无 goroutine / 无内存 channel**：per-intent cancel/steer/kill 做不到，靠下轮不重派近似
3. **无 transcript 续跑**：worker 会话无状态，进度落文件，`reap` 回收超时 running
4. **bridge depth 限制**：子代理深度耗尽时无法再派 subagent，可用 workflow 并行等价替代（已验证）
5. **模型决定深度**：同一体系用不同模型，检出数差异大。
6. **去重**：findings 可能含合并项，需要人工去重。

---

## 七、来源与许可

- 本仓库整体以 **GNU AGPL-3.0** 发布（见包根 `LICENSE` 与本目录 `LICENSE`）。
- 上游与归属（详见 `THIRD-PARTY-NOTICES.txt`，含修改声明与许可文本位置）：
  - vibe-pentest（`https://github.com/ok-helloworld/vibe-pentest`，AGPL-3.0）：`tools/report/` 报告脚本移植；
  - usestrix/strix（`https://github.com/usestrix/strix`，Apache-2.0）：4 张 skill 卡的格式与措辞；
  - Autumn-27/ARTEX（AGPL-3.0；其衍生线 ARTEX-Pro 同源同许可）：方法论、编排概念与部分判据来源；无 Go 源码复制，编排以纯文件 + Python/Node 重写；
  - OWASP Top 10 / API（CC-BY-3.0 / CC-BY-SA-4.0）：`owasp-top-10-testing` 卡内材料保留署名与相同方式共享；
  - wordlists：`common.txt` / `Common-DB-Backups.txt` 取自 danielmiessler/SecLists（MIT）。
- 相对上游的修改（AGPL-3.0 §5 声明）：文件路径/结构重组；新增本地条款与工具（诊断纪律、Nday 环境组件评估、出口闸与命名出口、报告流水线、测试卡覆盖/深化/账户取得条款、自测脚本）；详见 `THIRD-PARTY-NOTICES.txt`。
- 本包不包含任何 API key / 代理凭据 / 靶场数据；`tools/config/http_test.json` 需自行填写（仅提供脱敏模板）。

## 八、版本与变更

相对上游的修改见 `CHANGES.md` 与 `THIRD-PARTY-NOTICES.txt`。
