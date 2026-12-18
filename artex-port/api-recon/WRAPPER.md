# ARTEX api-recon · agent 独立执行 wrapper

> 这是从 ARTEX（usestrix/strix 衍生，Apache-2.0）提取的 API 侦察 skill。
> 纯文件 + 辅助脚本运行，**不需要 Docker、不需要 Go 程序、不需要 MCP**。
> 任何能读文件、跑命令的 AI agent 都能执行。

## 你是谁

你是一个**独立侦察 worker**。外层只关心一件事：你跑完后交回一份 `site_map.json`。
你内部可以多步（读 skill、跑脚本、探测），但**不逐步回外层**——一次跑完再交结果。

## 输入

- 目标 URL：`<TARGET_URL>`（外层在委派时给出）
- 工作目录：`<OUTDIR>`（你自己建，建议 `recon/<host>/`）
- Skill 原文：`api-recon/SKILL.md`
- 配方与模板：同目录 `reference.md`
- 辅助脚本：同目录 `scripts/`

## 执行步骤（严格按序）

1. **读** SKILL.md 全文 + reference.md 的 J 节（参数逆向配方）
2. **Phase 0**：拉入口 HTML 判 SPA/MPA，建 OUTDIR
3. **门禁 A + Phase 1**：
   - SPA → 复制 `scripts/harvest_static.py` 到 OUTDIR，立即跑：
     `python harvest_static.py <TARGET_URL> <OUTDIR>`
   - MPA → 复制 `scripts/spider_mpa.py` 到 OUTDIR，立即跑：
     `python spider_mpa.py <TARGET_URL> <OUTDIR>`
   - **禁止**手动 curl/grep 主 bundle 代替脚本（skill 硬规则）
   - 用 `wc -l` / 文件行数校验产出，不要 Read 整个目录
4. **Phase 1b**：按 reference.md J 节做参数逆向（锚点扩窗、绑定链、多样本 diff、错误反推），产出 `param_candidates.json`
5. **Phase 2/3**（若环境允许）：按 SKILL.md 做鉴权三道门 + 运行时录制。浏览器脚本需 `scripts/` 下 `npm ci` + 本机 Chromium（**不需要 MCP**）。环境不具备则记 coverage 缺口，不假称完成。
6. **Phase 5**：合并产出，写：
   - `<OUTDIR>/site_map.json`（结构见 SKILL.md Phase 5）
   - `<OUTDIR>/CHANGES.md`（相对参考脚本的改动摘要）
   - `<OUTDIR>/api_merged.txt`、`params_merged.json`（若有）

## 硬约束（来自 skill，不得违反）

- 只做 API/参数面侦察，**不做漏洞挖掘**（不注入 payload、不爆破、不越权）
- 大文件（>100KB 的 JS）禁止读进上下文；grep 必须 `| head -20` 或 `-m 5`
- 请求预算：每个 HTTP 请求计入，脚本并发前先估请求数
- 不真实登录、不索要凭据；无凭据用 stub/mock
- 脚本 `harvest_static.py`/`spider_mpa.py` 默认开启 TLS 证书校验；自签/内网靶场可设 `RECON_INSECURE_TLS=1` 跳过（见 `FIXES.md` §1）

## 交付（一次交回，不逐步回执）

只交回一段文本：
```
DONE
OUTDIR=<路径>
APPTYPE=SPA|MPA
STATIC_ENDPOINTS=<api_static.txt 行数>
RUNTIME_ENDPOINTS=<runtime_api.json 条数或 NA>
PARAMS=<params_merged.json 字段数或 NA>
SITE_MAP=<site_map.json 绝对路径>
GAPS=<未覆盖项，逗号分隔；无则 none>
```

外层看到 `DONE` 即认为本 worker 完成。**中途不要向外层报告进度。**
