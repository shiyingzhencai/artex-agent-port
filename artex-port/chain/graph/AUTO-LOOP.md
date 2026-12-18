# 图编排 · AUTO-LOOP（每轮自治循环的运行时指令）

> 本文件供主会话 / agent 在**每轮心跳或手动触发**时读取，是一条自治循环的运行时指令，
> 不是一次性说明。
> **状态载体**：`chain/graph/state.json` 是**空模板**（`{"intents":[],"goals":[],"facts":[],"triggers":[]}`），
> **不得直接写它**——每跑一轮任务，先把模板复制到本次任务工作区
> （如 `workspace/<target>_<timestamp>/graph/state.json`，参考真实副本
> `workspace/_graph_live_8090/graph/state.json`），之后所有 `--state` 都指向该副本；
> 跑完模板保持空数组（`selftest_graph_orch.py` 会断言）。
> CLI 为 `workspace/tools/graph_orch.py`。
> 角色边界：planner 只生成意图并判目标（读 `PLANNER-SKILL.md`），worker 只执行与写回
> （读 `DISPATCH-TEMPLATE.md`），两者不互相代替。

## 每轮（由 schedule 心跳 或 手动触发）：

1. `python tools/graph_orch.py status --state <state>` → 看 open/running 意图、goal 状态
   （含 `goals.all_met`：goals 非空且全 `met` 才为 true）。
2. 若 `status.goals.all_met == true` → **先确认 Nday 评估已做过**（须覆盖 asset fact **全部组件**：应用产品 +
   `asset.banner` 环境组件如 Web 服务器 / 运行时 / DB / 中间件 / 代理，逐组件有结论并落 fact）；
   未做则不得结束，须按 PLANNER-SKILL 的【穷尽后必须评估 Nday】补一次 Nday 候选评估
   （有 CVE 候选→派 Nday 意图；无→记"无 Nday 候选"）后才能结束。
   `goals` 为空（`all_met=false`）→ **不得结束**，先 `add-goal --state <state> --text <目标>` 登记目标。
3. `python tools/graph_orch.py drain-triggers --state <state>` → 取本轮触发事件。
4. 【planner 角色】读 `PLANNER-SKILL.md` + state + triggers → 生成 **≤4** 新意图
   （`add-intents`，硬底线：frontier=0 且无 running 时必须补至少一条向目标推进的意图）。
5. 【worker 池】`frontier` 列 open，用 `claim-batch --worker <pool> --limit 3` 一次性原子领取，
   并发派 **2-3 个**子代理（并发上限 3，并发3，本地模型承载力），每个 worker 按
   `DISPATCH-TEMPLATE.md` 用自己领到的意图 id 实测 → `writeback`（fact / finding / trigger）。
   - 共享端点靠 `claim-batch`「一次文件锁 + 逐条分配不同 owner」与 `claim` 的文件锁 CAS
     保证不重复 claim；两 worker 撞同一意图必有一个拿到 `claim_conflict`（非 0）。
   - 崩溃残留的 running 用 `reap --older-than <秒>` 归还 open，下一轮重新可领。
- **Nday 归属**：Nday 意图受 planner 的 [HARD] Nday 轮次纪律约束（常规面穷尽前不派）；
  它不作为固定轮次，而由 planner 在常规面无可推进方向时动态派生。
6. 回到 1（下一轮）。

## 终止条件

- `status.goals.all_met == true`（goals 非空）**且 Nday 评估已做过**（覆盖全部组件：应用 + 环境/中间件；有候选→已派 Nday 意图；无候选→已记"无 Nday 候选"）；
- 连续 2 轮无新 fact / finding（停摆保护，避免空转烧预算）；
- 人工停止。

## 收口出报告（终止时一次，不进每轮循环）

终止条件满足后（`goals.all_met == true` 且 Nday 评估已做），主会话执行一次：

```
python tools/report_from_graph.py --state <task>/graph/state.json --formats json,html,word
```

- 输出：`<task>/report/report.json` + `report.html` + `report.docx`（+ `vuln_chart.png`）；产物目录固定、可重复覆盖。
- 只读 state、只写 `report/`；报告失败不改 state / 不重跑测试。
- 出报告前核对 `coverage[]`：每必测类（vuln-test SKILL-METHOD §4b / authz-test METHOD §7）有终态；缺类先补测或写成因（not_covered/not_assessed），再出报告。
- `verification.json` / `attack_surface.json` / `session.json` 缺省不阻断（只警告）：有 rejected 用 `--accept-rejected <ids|all>` 放行，有 pending 覆盖度缺口用 `--allow-coverage-gap` 放行。
- 适配器会把 evidence 里的 Cookie / PHPSESSID / Authorization / password 类值打码；`report.json` / HTML / Word 按敏感产物管理（勿入包）。
- 报告生成即本次测试定稿；之后产生新 finding 必须重跑本步（`report.json` 覆盖写）。

## 每轮交接

worker 的 `writeback` 自动写 `done` / `finding` trigger，下一轮 `drain-triggers` 消费；
若本轮发现新面 / 新 finding / 目标状态变化，按 `PLANNER-SKILL.md` 第 5 节补写 trigger。
心跳（≥600s）只保证没人干活时也唤醒，不替代硬底线——唤醒后 frontier 为空且无 running，
必须按 PLANNER-SKILL 补新意图，否则任务停摆。
