# 图状态 + planner 循环（文件化复刻，非改 chain）

> 复刻 ARTEX 编排层核心两件事：**planner 持续唤醒** + **图状态文件化**。
> 本目录只新增文件，不改 `chain/ORCHESTRATOR.md` / `chain/FINDINGS-SCHEMA.md`、
> 不改任何 wrapper / closeout_check；无 DB / Docker / 常驻服务。
> 子代理边界 ≡ 现有 `agentcore run`——本机制**不需要新程序**。

## 文件

- `state.json`：图状态。`intents[]` / `goals[]` / `facts[]` / `triggers[]`
  （`findings[]` 在首次 `writeback --finding` 时按需创建）。
  字段对齐 `db/exploration.go:66-84` 的 `Node{ID,Kind,Payload,State,Owner,Priority,Anchors}`。
- `PLANNER-SKILL.md`：planner 每轮的决策 prompt 精要（源码 `agent/planner.go:298-340`）。
- `DIAGNOSTIC-METHOD.md`：诊断纪律（五步 / 8 维失败分类 / 证据五档），**按需读**——仅实测结果与预期不符时读。
- `tools/graph_orch.py`（工作区根 `workspace/tools/`）：状态机 CLI，子命令如下。

## 状态机与子命令

```
意图:  open --claim--> running --writeback--> done | exhausted | blocked
目标:  open --> met                （planner 判定，写 goals[].state/evidence_id）
```

| 子命令 | 作用 | 源码对应 |
|---|---|---|
| `frontier --state <p>` | 列 `open` 意图（priority desc / id asc） | `Frontier()` exploration.go:1135-1148 |
| `claim --state <p> --id I-001 --worker W` | 文件锁 CAS：open→running，写 owner/claim_at；冲突非 0 | `ClaimIntent()` exploration.go:1172-1181 |
| `writeback --state <p> --id I-001 --worker W --state-to done [--fact …] [--finding …] [--triggers …]` | 校验 owner==worker，写终态、追加 fact/finding/triggers（含自动 `done` 触发） | worker 写回 + `NotifyDone` engine.go:1155 |
| `add-intents --state <p> --from <json>` | 批量追加意图（≤4，summary 相似去重） | planner 唯一生成者 planner.go:298,335 |
| `add-goal --state <p> --text <goal> [--id G-001] [--target <url>] [--criteria <str>]` | 追加 `open` 目标（缺省 id 递增；显式 id 重复 → `duplicate_id`） | 目标登记（planner） |
| `set-goal --state <p> --id G-001 --state-to open\|met [--evidence FND-001] [--note <str>]` | 判定目标：`met` 写 `met_at`/`met_note`/`evidence_id` 并追加 `goal` trigger；`--evidence` 只校验 finding 存在 | `prove_goal` planner.go:315 |
| `status --state <p>` | 意图/目标/fact/trigger 统计（`goals.all_met`：goals 非空且全 met 才为 true） | `Stats()` exploration.go:1183-1200 |
| `drain-triggers --state <p>` | 读并清空 triggers（debounce 批量） | engine.go:877 |

原子性：所有写先拿 `<state>.lock`（`os.open` + `O_CREAT|O_EXCL` 自旋，5s 超时），
再写 `<state>.<pid>.tmp` 并 `os.replace`。所有子命令向 stdout 输出单个 JSON；失败返回非 0。

> PowerShell 传 JSON 参数会被剥引号（本工作区已知问题）：`--fact/--finding/--triggers`
> 既接受 JSON 字面量，也接受**存有 JSON 的文件路径**；从 PS 调用一律传文件路径。

## 任何 agent 如何跑一轮 planner

1. **读态势**：`python tools/graph_orch.py status --state <graph>/state.json` +
   `frontier --state <graph>/state.json`；读 `triggers`（`drain-triggers`）与 `facts`。
2. **按 `PLANNER-SKILL.md` 决策**：判目标、核对硬底线（无 open/running 意图时必须补）、
   否定方向至多复核一次、与已有意图去重。
3. **写意图（唯一写动作）**：把新方向写进一个 JSON 文件，然后
   `python tools/graph_orch.py add-intents --state <graph>/state.json --from <file>`。
   一次最多 4 条，**不要逐条多次调**。planner 自己不测试。
4. **worker 执行**：每个 worker 从 `frontier` 取一条 →
   `claim --id I-00x --worker <id>` → 用既有 `agentcore run` 完成测试 →
   `writeback --id I-00x --worker <id> --state-to done --fact <…> [--finding <…>]`。
   只有 owner 能写回；其它 worker 抢同一意图会得到冲突（非 0）。
5. **写 triggers 收尾**：若发现新面/新 finding/目标变化，追加 `triggers`（`done` 由
   writeback 自动写，`finding` 随 `--finding` 自动写；其它用 `--triggers`）。
   下一轮由 `drain-triggers` 消费。
6. **收口前 Nday 评估**：常规面穷尽、准备判 goal met 前，按 `PLANNER-SKILL.md` 的
   【穷尽后必须评估 Nday】对 asset fact **全部组件**（应用产品 + banner 里的 Web 服务器 /
   运行时 / DB / 中间件 / 代理）逐组件查 CVE、写适用性依据并落 fact；有可实测候选派 1 条
   聚合 Nday intent，无则落"无 Nday 候选"。跳过评估不得收口。
7. **收口出报告**（终止后一次，不进每轮循环）：`goals.all_met == true` 且 Nday 评估已做后，
   主会话执行 `python tools/report_from_graph.py --state <graph>/state.json --formats json,html,word`
   → `<task>/report/`（report.json + report.html + report.docx）。详见 `AUTO-LOOP.md`「收口出报告」。

## 心跳（近似 planner 双触发）

源码 `server/engine.go:901-913` 的 planner 循环有**双触发**：边沿（`t.notify`，
worker 结束 / finding / kill / resume）与心跳（`heartbeat`，兜底 + 周期复查）；
心跳间隔下限 = 默认 = `db.MinPlanHeartbeatSeconds = 600`（`db/tasks.go:81-83`，
`engine.go:779-786`）。文件化复刻用调度器近似心跳：

```
schedule_create(
  title="图编排 planner 心跳",
  prompt="读 <graph>/state.json，按 chain/graph/PLANNER-SKILL.md 跑一轮 planner；"
         "先 drain-triggers，再 add-intents（≤4），有发现写 triggers。",
  rrule="DTSTART;TZID=Asia/Shanghai:20261215T154000\nRRULE:FREQ=MINUTELY;INTERVAL=10",
  target="this_session"
)
```

`FREQ=MINUTELY;INTERVAL=10` = 600s，即近似 ARTEX 的 600s 心跳；边沿触发由 worker
`writeback` 自动写的 `done`/`finding` triggers 承担（下一轮 `drain-triggers` 消费）。
心跳只保证"没人干活时也会唤醒"，不替代硬底线——若唤醒后发现 frontier 为空且无
running 意图，必须按 PLANNER-SKILL 补新意图，否则任务停摆。
