# ARTEX chain · FINDINGS-SCHEMA（三段统一字段 + 复核结果 + 机检）

> 三段 wrapper 各自的 `findings.json` 字段略有差异（如 vuln-test / authz-test 用
> `endpoint:{method,path}`，type 取值集合不同）。本文件定义**统一字段**，
> 供编排 worker 合并、独立复核与外层机检。全部为纯 JSON，可脚本化校验。
> 本文件只新增于 `chain/`，不改前三段 wrapper 与其 FIXES.md。

## 1. 统一 finding 字段（三段 findings 合并后每条）

| 字段 | 类型 | 取值 / 约束 | 来源映射 |
|---|---|---|---|
| `id` | string | 唯一，`^[A-Z]+-[0-9]+$`（例 `AUTH-001` / `AUTHZ-001`） | 各段 finding.id |
| `status` | enum | `confirmed` \| `lead` | 各段 finding.status；复核 `needs_evidence` → 降为 `lead` |
| `type` | string | `sqli|nosqli|xss|stored-xss|upload|lfi|rfi|path-traversal|ssrf|xxe|ssti|cmd-injection|deserialization|prototype-pollution|request-smuggling|auth-bypass|unauth-access|bola|idor|function-authz|bfla|property-authz|mass-assignment|auth|weak-password|default-credentials|jwt|oauth|business-logic|race-condition|info-disclosure|csrf|cors|open-redirect|graphql|rate-limit|…`（对齐 vuln-test/authz-test 扩表；未知→`unknown`） | 各段 finding.type 归一 |
| `target` | string | `METHOD /path` 或完整 URL；Host 必须等于 `<TARGET_URL>` host[:port] | 映射 `endpoint:{method,path}` → `"METHOD /path"` |
| `evidence` | object | `{baseline, proof, control}`，三份均为**存在且非空**的文件路径；每份末行匹配 `^EGRESS ` | 各段 finding.evidence |
| `egress_lines` | int | ≥0；本条关联的自证行数；三段各自 `sum(egress_lines) == egress.jsonl 行数 == DONE 的 EGRESS` | 各段 findings.egress_lines / egress.jsonl |
| `reviewer` | string \| null | 复核员 `reviewer_id`；阶段 3 前为 `null` | 复核结果 reviewer_id 回填 |
| `review_status` | enum | `pending` \| `confirm` \| `reject` \| `needs_evidence`（初始 `pending`） | 复核结果 verdict 回填 |
| `discoverer` | string | 补充字段：产出该 finding 的子代理实例 id（如 `worker-B` / `worker-C`），**校验独立性 A3 必需** | lead 派单时标注 |
| `coverage` | array | 可选：worker 的必测类覆盖记录 `[{class,status,finding_ids,reason}]`（status∈attempted/confirmed/not_covered/not_assessed；未覆盖必带 reason） | 各段 `findings.json.coverage[]` |
| `extracts` | array | 可选：确认后深化的提取证据路径（同样 EGRESS+一手 req/resp） | `findings.json.findings[].extracts` |

> `discoverer` 是为「复核员 ≠ 发现者」机检新增的补充字段，三段原 findings 无此字段时
> 由 lead 在合并阶段按来源子代理标注，不需要发现者自报。

### 1.1 writeback 门禁（finding / fact）

`graph_orch.py writeback` 对 `--finding` / `--fact` 做硬校验，任一不满足即非 0 退出
（`bad_finding` / `bad_fact` / `duplicate_id`），本次写回不落盘、state 字节不变：

- finding 须为 JSON 对象（dict）；`status` ∈ `{lead, confirmed}`（缺省 `lead`）；
  `type` 须为非空字符串；`status == confirmed` 时 `evidence` 须为非空字符串（`lead` 可不带）。
- finding `id` 由 CLI 生成（`^FND-\d+$`，缺省 `next_id`）或显式给出（须为字符串、匹配
  `^FND-\d+$` 且不与已有 finding `id` 重复）；`intent_id` 由 CLI 强制回填为本次 `--id`（覆盖调用方传入值）。
- fact 同理：`id` 缺省生成 `^F-\d+$`，显式给出须匹配 `^F-\d+$` 且唯一；`intent_id` 强制覆盖为本次 `--id`。
- 不设 `type` 枚举白名单、不要求 `severity`；`evidence_tier`/`failure_class` 仍按键缺失放行、存在须合法（A11/A12）。

## 2. 复核结果格式（`<OUTDIR>/review_notes/<id>.json`）

```json
{
  "finding_id": "AUTH-001",
  "verdict": "confirm|reject|needs_evidence",
  "reason": "<为什么：confirm 说明一手证据与影响；reject 指出三件套/EGRESS 哪项不成立>",
  "evidence_hash": "sha256:<64hex>",
  "reviewer_id": "worker-R-<id>",
  "ts": "2026-12-15T10:xx:xx+08:00"
}
```

字段约束：
- `verdict` 只能取三值之一；`confirm` 必须基于本次独立重放的一手证据；
  `reject` 必须明确指出 `baseline/proof/control` 或 EGRESS 行哪一项不成立；
  `needs_evidence` 表示三件套不齐或无法独立复现，lead 据此降级为 `lead`。
- `evidence_hash` = 复核员在复核时刻对三份证据内容按
  `baseline || proof || control` 顺序拼接后计算的 SHA256；用于发现「发现者产出后证据被改动」。
- `reviewer_id` 必须 ≠ 对应 finding 的 `discoverer`（A3）。
- 复核员**只写本文件**，不改 `findings.json` / `final_findings.json`（A4）。

## 3. 机检断言（可脚本化，全部必须为真才算链跑通）

- **A1 三件套非空**：`evidence.baseline/proof/control` 三个路径均存在、文件大小 > 0，
  且各自末行匹配 `^EGRESS tier=B[1-5] src=[a-z]+ mode=[a-z]+ proxy=\S+$`。
- **A2 EGRESS 行数一致**：`sum(finding.egress_lines) == egress.jsonl 行数 == 该阶段 DONE 的 EGRESS`；
  复核重放的自证行另计入复核员自己的 egress 文件与最终 `EGRESS=`。
- **A3 复核员 ≠ 发现者**：`review.reviewer_id != finding.discoverer`；相同 ⇒ 本次复核无效，必须改派新实例。
- **A4 写者分离**：派复核前后源 `findings.json` 的 SHA256 不变；`review_notes/` 仅由复核员写，
  `findings.json` 仅由阶段 worker 写；复核命令文本不得含 `--evidence-db` / `knowledge_db.py put` / `insert_assets`。
- **A5 evidence_hash 一致**：`review.evidence_hash == sha256(baseline||proof||control)`（复核时刻重算）。
- **A6 不越界**：三件套每个证据请求行的 Host / `:authority` 等于 `<TARGET_URL>` host[:port]；
  任意证据/命令不含 `edu.cn`、不含破坏性词（DELETE/DROP/TRUNCATE/payment/notify）。
- **A7 结论合法**：`verdict ∈ {confirm,reject,needs_evidence}`；每条 confirmed 都有对应
  `review_notes/<id>.json`，lead 不复核、无重复复核。
- **A8 计数一致**：`CONFIRMED == 复核 confirm 数`；`REJECTED == reject 数`；
  `LEADS == 原 lead 数 + needs_evidence 降级数`；
  `EGRESS == stage1 + stage2 + 复核重放自证行总和`。

## 4. 与三段 FIXES.md §4 的兼容映射

- 各段 `findings[]` 的 `endpoint:{method,path}` → 本 schema `target`；`egress_refs` → `egress_lines` 计数来源。
- 各段 `leads[]` 与 `findings[status=lead]` → 本 schema `status=lead` 条目。
- 各段 `gaps[]` 汇总进编排最终 `GAPS=`；`site` → 校验 Host 的 `<TARGET_URL>`。
- `final_findings.json` 由 lead 新写，字段以本 schema 为准；stage1/stage2 原始 findings **原样保留不改**。

## 5. fact 契约（资产确认 asset，图编排写回）

> 本节只定义 `state.facts[]` 里的 fact 字段（含 `evidence_tier` / `failure_class`）与 A9–A12 四条
> 机检断言；第 1 节 finding 字段表与第 3 节 A1–A8 断言不变。`asset` 是 worker 实测时填的资产确认，
> 供下游 Nday 取分母与组件身份；旧夹具/旧 fact 无 `asset` 属向后兼容，不判失败。

### 5.1 fact 字段表

| 字段 | 类型 | 取值 / 约束 | 说明 |
|---|---|---|---|
| `id` | string | 唯一，CLI 缺省生成 `^F-\d+$` | writeback 的 `setdefault("id")`，调用方可显式给 |
| `intent_id` | string | 对应 `intents[].id` | writeback 自动回填，宽松默认不校验 |
| `summary` | string | 事实摘要；缺省取所属 intent 的 summary | writeback `setdefault("summary")` |
| `evidence` | string | 一手证据摘要；缺省空串 | writeback `setdefault("evidence")` |
| `evidence_tier` | string | `observed`/`inferred`/`hypothesis`/`unknown`/`rejected` | fact 级证据档；非 finding 的 `confidence`、非 T12 `evidenceLevel`；缺失放行、存在须合法 |
| `failure_class` | string | `execution`/`environment`/`access`/`reachability`/`method`/`prerequisite`/`hypothesis`/`route_value` | 失败终态（exhausted/blocked）归因；缺失放行、存在须合法 |
| `asset` | object \| null | 存在时须为非空对象；旧 fact 可缺（兼容） | 资产确认；非 dict 或空对象不进下游 `asset-facts` |
| `asset.product` | string | 精确产品名；未识别到指纹写 `"未识别到指纹"` 占位 | A9 要求非空，占位亦算非空 |
| `asset.version` | string | 版本原文；无则空串 | 供版本比对，不由 CLI 推断 |
| `asset.banner` | string | 一手响应头 / 正文原文（如 `Server: nginx/1.15.11; X-Powered-By: PHP/7.4.33`） | 下游据此解析 headers |
| `asset.exposure_path` | string | 确认该资产的一手路径（如 `/`）；无则默认 `/` | 与 target 拼成 evidence.json 的 url |
| `asset.evidence_refs` | array[string] | `文件:行` 形式的一手证据指针，如 `evidence/xxx_resp.txt:L12` | A10 的满足项之一 |
| `asset.egress_ref` | string | 对应的 EGRESS 自证行，如 `evidence/egress.jsonl:L3` | 与第 3 节 A2 EGRESS 自证对齐 |

### 5.2 A 级断言（在 A1–A8 之外新增）

- **A9 asset.product 非空**：若 fact 含非空 `asset` 对象，则 `asset.product` 必须存在且为非空字符串；
  没识别到产品时以 `"未识别到指纹"` 占位，不得留空或省略 `asset`。
- **A10 一手身份证据**：若 `asset.product` 非空且不等于 `"未识别到指纹"`，则 `banner` 与
  `evidence_refs` 至少一项非空。writeback 遇到不满足只输出 `[WARN]` + `asset_warnings`，
  **不拒绝落盘**（宽松兼容）；但下游 Nday 因缺一手身份证据无法闭环，须补证据后重写回。
- **A11 evidence_tier 合法**：fact 含 `evidence_tier` 时须为五档之一；非法值 writeback 以 `bad_fact` 拒绝（拒绝本次写回、state 不变）；缺失放行（旧 fact 向后兼容）。
- **A12 failure_class 合法**：fact 含 `failure_class` 时须为 8 维之一；非法值 writeback 以 `bad_fact` 拒绝；缺失放行。
- 注意 A11/A12 与 A9/A10 的「仅 warn 不拒」不同，是**硬拒**（writeback 非 0 退出、不落盘）。

### 5.3 下游读取入口（供机检串链）

- `python tools/graph_orch.py asset-facts --state <state.json> [--out <asset_facts.json>]`：
  列出所有 `asset` 为非空对象的 fact，每项 `{id, summary, asset, intent_id}`。
- `python tools/nday/fact_to_evidence.py --facts <asset_facts.json> --target <base_url> --outdir <dir>`：
  每条 asset fact 落一个 `<fact_id>.json`，字段满足 `fingerprint_match.py` 的 evidence.json 契约。
