# report/ — 报告生成流水线（graph state → report.json / HTML / Word）

从 vibe-pentest 移植的报告脚本（原样、零改动），供 `../report_from_graph.py` 调用。

## 文件

```
report/
├── generate_report.py            # findings/*.json → report.json（校验/复查闸门/覆盖度闸门/增量 diff）
├── report_renderers/
│   ├── generate_html.py          # report.json → HTML（纯标准库，模板内嵌）
│   └── generate_word.py          # report.json → Word（需 python-docx + matplotlib）
├── references/
│   ├── report-json-format.md     # report.json 格式参考
│   └── pentest_json_spec.md      # 规范别名副本
└── SKILL.md                      # 版本号（渲染器读；缺了只显示 version=unknown）
```

## 怎么用（推荐：走适配器）

```
python ../report_from_graph.py --state <task>/graph/state.json --formats json,html,word
```

适配器 `../report_from_graph.py` 会把 graph 的 `findings[]` 转成本流水线期望的 vuln schema
（见 `../report_from_graph.py` 的 `map_type` / `build_vulns`），写到 `<out>/findings/graph_state.json`，
然后依次调用：

```
python generate_report.py <out> --target-url <url> [--tech-stack ...] [--accept-rejected ...] [--allow-coverage-gap]
python report_renderers/generate_html.py <out>/report.json --out-dir <out> --output report.html
python report_renderers/generate_word.py <out>/report.json --out-dir <out> --output report.docx
```

## 直接调（vibe 原生命令）

```
python generate_report.py <workspace> --target-url <url>
python report_renderers/generate_html.py <workspace>/report.json
python report_renderers/generate_word.py <workspace>/report.json
```

输入：`<workspace>/findings/*.json` = `{"agent":"…","findings":[{vuln…}]}`；
必填字段：`vuln_id,title,type,severity,confidence,authenticated,target_url,description`。

可选闸门文件（缺省不阻断，只提示/警告）：
- `verification.json`（`{"findings":[{"vuln_id":"…","verdict":"reject"}]}`）→ reject 阻断，`--accept-rejected <ids|all>` 放行；
- `attack_surface.json`（数组，`status=pending` 项）→ 阻断，`--allow-coverage-gap` 放行；
- `session.json` → 存在时回写 finalized_at/report_id；`fingerprint.json` → 供渲染器取站点名/技术栈。

## 依赖

- `generate_report.py` / `generate_html.py`：纯标准库
- `generate_word.py`：`python-docx` + `matplotlib`（缺则 `report_from_graph.py` 自动跳过 Word 并提示）
- 中文图表字体：系统 `SimHei`（Windows 自带；缺了图表文字可能乱码，不崩溃）

## 注意

- `report.json`、HTML、Word 与 evidence 属敏感产物，勿入包；适配器对 evidence 的
  Cookie / PHPSESSID / Authorization / password 类值做了打码。
- 许可：AGPL-3.0（上游 vibe-pentest，作者 helloworld，https://github.com/ok-helloworld/vibe-pentest）。本目录脚本原样移植，仅移动位置并新增本 README / SKILL.md 版本桩；修改声明与完整许可见包根 `LICENSE` 与 `artex-port/THIRD-PARTY-NOTICES.txt`。
- `http_interactions` 目前由适配器留空（未从 raw 文件生成，避免凭据入报告）。
