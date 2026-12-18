# ARTEX vuln-test 工具替代与质量约束挂载（纯文件改造）

> 本环境**没有 ZAP MCP、没有 Docker/Go 后端、没有常驻服务**。本文只做等价替代与约束挂载，
> 不改变 `SKILL-METHOD.md` 的方法判据。不改 `artex-port` 下任何其他文件。

## 1. ZAP MCP 缺失 → 替代 + 缺口登记

| ARTEX 原文动作 | 本环境替代 | GAPS 登记串 |
|---|---|---|
| ZAP Spider + 被动扫描 `[web L32]` | 读 api-recon 的 `site_map.json`：`apis` / `apisFromStatic` / `apisFromRuntime` / `params` / `frontendRoutes` / `featuresTriggered`；**不二次爬取** | `ZAP-SPIDER=NA(replaced-by-site_map)` |
| ZAP Active Scan（须明确授权）`[web L32]` | 本轮不做自动主动扫描；按意图手工有限矩阵（`http_test.py`） | `ZAP-ACTIVE=NA` |
| ZAP 告警 + 请求证据 | 一手证据由 `--save-request` / `--save-response` 落地 | 无缺口 |

原文硬规则 `[web L45]` `[api L64]`：**未执行的扫描不写成完成**；MCP 不可用必须记缺口，
写进 `findings.json.gaps` 和 DONE 的 `GAPS=`。

## 2. 工具替代（命令级）

辅助脚本绝对路径（本工作区）：
`C:\harness\deepseek-harness\workspace\tools\http_test.py`
校验器：`C:\harness\deepseek-harness\workspace\tools\verify_egress.py`。

- **http_test.py（主力）**：`--url` `--method` `--headers` `--cookies` `--data-file`、
  `--egress-tier <B1..B5>`、`--save-request <file>`、`--save-response <file>`、
  `--json-log <file>`、`--rate-ledger <file>` / `--max-rps <n>`、`--response-filter` /
  `--response-max-lines`。默认 `--egress-tier` 未给为 B2（src=default）。
  - **禁用** `--evidence-db`（写主账知识库）；**禁用** `--i-know-direct`（越直连闸须外层预授权）。
  - 验证 302 时不开 `--follow-redirects`（否则看不到原始 302 + Set-Cookie）。
  - JSON body 一律走 `--data-file <payload.json>`：PowerShell 内联传 JSON 会被剥引号
    （工作区 AGENTS.md G-2），造成假证据；命令里禁止出现 `--data '{` 形态。
- **ffuf CLI**：`-rate 5 -t 5 -w <small wordlist>`，字典项逐条计入请求预算；不递归、不高并发。
- **sqlmap**：按 `SKILL-METHOD.md` §3 固定参数原文照抄；请求副本留在 OUTDIR，不打印凭据。
- **浏览器**：`src-browser` skill（Playwright + 系统 Chrome）做截图/登录/flow 抓包；
  `browser.mjs` 不在本移植目录，不得臆造路径，缺则记 GAPS。

## 3. 质量约束挂载点（全部可机检）

### 3.1 EGRESS（逐请求自证）

每份 `.req.raw` / `.resp.raw` 末尾**恰好一行**（行首、字段集固定）：
```
EGRESS tier=B2 src=cli mode=pool proxy=1.2.3.4:8080
```
字段：`tier=B1|B2|B3|B4|B5 src=default|cli|env mode=pool|vps|direct proxy=<host:port>|none`；
`direct` 必须 `proxy=none`，`pool|vps` 必须 proxy 非 none；B1 要求 direct，B5 不允许出现。

机检：
```
python tools/verify_egress.py <OUTDIR>/evidence
python tools/verify_egress.py <OUTDIR>/evidence --workspace <工作区目录>   # 与 gate_audit*.jsonl 交叉核对，防事后补写
```
`EGRESS=` 数 == `evidence/` 下请求件自证行总数 == `egress.jsonl` 行数（失败/超时也落一行）。

### 3.2 写者分离（不改主账）

- 允许写：`<OUTDIR>/findings.json`、`evidence/`、`egress.jsonl`、`gaps.md`、`payloads/`。
- 禁止：命令中出现 `--evidence-db` / `knowledge_db.py put` / `insert_assets`；不得真实调用
  `report_finding` / `record_fact` 写回 Go 图（本地只落私有文件，见下方映射）；
  禁止写 OUTDIR 之外任何路径；`site_map.json` 只读。
- 机检：所有证据路径以 OUTDIR 开头；命令文本 grep 上述禁用串为空。
- ARTEX 写回工具 → 本地文件映射（对齐 api-recon/FIXES.md §4）：
  `report_finding` → `findings.json.findings`（`status=confirmed`）；
  `record_fact` → `findings.json.leads[]` 或 `gaps.md`（**不**写 Go 图）；
  `insert_assets` → 不调用。原文 §5 提到的 `record_fact` 只作方法语义，本地一律落私有文件。

### 3.3 三件套（baseline / proof / control）

每个 `status=confirmed` 的 finding 在 `evidence/<ID>/` 下必须有：
- `baseline.*`：正常请求（无 payload），常规响应；
- `proof.*`：payload 请求，出现差异（如 302 + Set-Cookie + 后台正文）；
- `control.*`：阴性对照（无权对象 / 去掉关键条件 / 无害字段），**应不触发差异**。

三份各自末尾均有合法 EGRESS 行。缺任一或任一对照意外触发 ⇒ 降为 `lead`。
机检：`findings.json` 中 confirmed 条目的 `evidence` 三路径存在、各自末行匹配 `^EGRESS ` 且校验器通过。

### 3.4 不越界

- 每个证据请求行的 Host / `:authority` 必须等于输入目标 host（含端口）；否则该证据作废。
- 黑名单词 `edu.cn` 出现在任意证据/命令中 ⇒ 作废并记 GAPS。
- 禁止破坏性操作词（DELETE/DROP/TRUNCATE/payment/notify/批量写），除非外层明确授权。
- 机检：逐件 grep Host 与黑名单词；输出作废清单写入 `gaps.md`。

### 3.5 SQLi 深化（库名 / 凭据最小样本；用户 2026-12-17 补充）

- confirmed SQLi 的 finding/evidence 必须体现"库名提取尝试"：成功→库名落 evidence；失败→记录请求与原因。
- 未提供测试账户时，必须体现"凭据提取尝试"：成功→注明"凭据来自 SQLi 提取"并仅用于登录后测试；
  失败→记 GAPS/未观测。禁全表/批量 dump、读无关业务数据、文件读写/OS/堆叠查询。
- 凭据不落报告/日志/证据原文（脱敏）；提取请求同样留 EGRESS 行 + 三件套。

## 4. findings.json 结构（供外层机检）

```json
{
  "site": "<TARGET_URL>",
  "site_map": "<SITE_MAP 路径>",
  "findings": [
    {"id":"AUTH-001","type":"auth-bypass|sqli|xss|stored-xss|upload|lfi|rfi|path-traversal|ssrf|xxe|ssti|cmd-injection|nosqli|deserialization|prototype-pollution|business-logic|csrf|cors|open-redirect|info-disclosure|weak-password|auth|default-credentials|graphql|rate-limit|…",
     "status":"confirmed|lead","severity":"critical|high|medium|low|info","title":"<中文要点>",
     "authenticated":true|false,"confidence":"confirmed|likely|potential",
     "endpoint":{"method":"POST","path":"/..."},
     "identity":"<测试账号/角色>","impact":"<影响>",
     "evidence":{"baseline":"...","proof":"...","control":"..."},
     "egress_refs":["..."],"method_ref":"SKILL-METHOD.md §x"}
  ],
  "leads": [],
  "coverage": [
    {"class":"sqli","status":"confirmed","finding_ids":["AUTH-001"],"reason":""},
    {"class":"xss","status":"not_covered","finding_ids":[],"reason":"无回显点/未发现输入反射"}
  ],
  "gaps": ["ZAP-SPIDER=NA(replaced-by-site_map)", "ZAP-ACTIVE=NA"],
  "egress_lines": 0
}
```

机检断言：
- M1 `COUNT == findings.filter(status=="confirmed").length`；
- M2 `LEADS == leads.length + findings.filter(status=="lead").length`；
- M3 confirmed 条目三件套齐全且各自通过 `verify_egress.py`；
- M4 `egress_lines == DONE 的 EGRESS == egress.jsonl 行数`；
- M5 所有证据 Host 为目标 host、无 `edu.cn`、无 `--evidence-db`；
- M6 每条 confirmed 有 `method_ref` 指向 `SKILL-METHOD.md` 小节（【本地】判据标 §7）。
- M7 `coverage[]` 覆盖 `SKILL-METHOD.md` §4b 必测类（每类有 status；not_covered/not_assessed 必须带 reason）。
- M8 每条 confirmed 带深化记录（`extracts[]` 或 evidence 内注明）；深化请求同样有 EGRESS 行。
- M9 每条 finding 必须有 `severity`（枚举 critical/high/medium/low/info）与 `title`；confirmed 还须 `authenticated`（bool）与 `confidence`（枚举 confirmed/likely/potential）。

## 5. 来源

- ARTEX：https://github.com/Autumn-27/ARTEX（skill 源自 usestrix/strix，Apache-2.0）
- 本移植只摘 `web-app-penetration-testing/SKILL.md` + `api-security-testing/SKILL.md` 的方法，
  未引入 Go 编排层、Docker 镜像或 MCP 依赖；质量约束为本地加固，非上游要求。
