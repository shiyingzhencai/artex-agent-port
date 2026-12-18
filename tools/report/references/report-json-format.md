# report.json 格式参考

本文档定义 Phase 6 最终输出文件 `workspace/report.json` 的示例结构、字段约束以及 `type -> type_zh` 映射表。

## 规范名与版本归档约定

- **规范输出名固定为 `workspace/report.json`**（覆盖写，即唯一"当前版"）。
- `generate_report.py` 写新报告前，会把工作区根已有的历史版本 `report_*.json`（含 `report_VUL-*.json`，不含 `report.json` 本身）**移入 `workspace/archive/`**，保留原文件名；同名冲突时追加 `_dup<时间>` 后缀。
- 新报告与 `archive/` 中最近一版（按报告内 `generated_at`，缺失时按文件 mtime）自动 diff，结果写入 `report_meta.diff_vs_previous` 并打印中文摘要到 stdout。

## report.json 格式（Phase 6 最终输出）

```json
{
  "report_meta": {
    "report_id": "VUL-2026-XXXXX",
    "generated_at": "2026-05-15 02:00:00",
    "tester": "vibe-pentest-agent-v1",
    "scope": {
      "target_url": "http://target:port/",
      "tech_stack": ["java", "spring_boot_3", "halo_cms"]
    },
    "test_accounts": [
      {"role": "管理员", "username": "admin", "password": "***"}
    ],
    "accepted_rejected": ["finding-2"],
    "diff_vs_previous": {
      "previous_file": "archive/report_20260829T191618.json",
      "added": ["VUL-005 [high] 新发现的漏洞标题"],
      "upgraded": ["VUL-001 severity medium→high 漏洞标题"],
      "downgraded": [],
      "removed": ["VUL-004 [low] 被移除的漏洞标题"]
    }
  },
  "summary": {
    "total": 7,
    "critical": 0,
    "high": 1,
    "medium": 1,
    "low": 4,
    "info": 1
  },
  "vulnerabilities": [
    {
      "vuln_id": "VUL-001",
      "title": "漏洞标题 - 简述路径和问题",
      "type": "information_disclosure",
      "type_zh": "信息泄露",
      "severity": "high",
      "confidence": "confirmed",
      "authenticated": true,
      "target_url": "http://...",
      "description": "详细描述，包含影响分析。",
      "RepairSuggestions": "1. 针对该漏洞的具体修复建议；2. 多条建议用分号分隔。",
      "http_test_commands": [
        {
          "label": "漏洞验证回放命令",
          "command": "python \"d:/vibe_pentest/scripts/http_test.py\" --url \"http://...\" --method GET --show-command --show-summary --include-headers",
          "expected_evidence": "执行后应看到的关键响应证据"
        }
      ],
      "http_interactions": [
        {
          "seq": 1,
          "label": "此交互的说明",
          "request": {"method": "GET", "url": "http://...", "headers": {}, "body": null},
          "response": {"status_code": 200, "headers": {}, "body": "..."}
        }
      ]
    }
  ]
}
```

## report.json 格式约束

| 字段 | 类型 | 约束 |
|------|------|------|
| `vuln_id` | string | `VUL-NNN` 格式，NNN 从 001 起，按 severity→confidence 排序分配（严重优先） |
| `type` | string | 见下方完整 type 枚举表（共 42 种），不在表中的值将被映射为 `unknown` |
| `type_zh` | string | 由 type 自动映射，同一 type 始终使用相同中文表述 |
| `severity` | string | `critical` > `high` > `medium` > `low` > `info`；**从 findings 原样透传**，枚举外取值将使报告生成 fail loud（中文报错退出，不做静默映射） |
| `confidence` | string | `confirmed`（有完整 HTTP 证据）、`likely`（间接证据）、`potential`（疑似）；**从 findings 原样透传**，枚举外取值 fail loud |
| `authenticated` | boolean | `true` = 需要登录，`false` = 匿名可触发 |
| `http_test_commands` | array | 可选；用于保留可直接复制回放的 `http_test.py` 命令，建议包含 `label`、`command`、`expected_evidence` |
| `http_interactions` | array | 至少 1 条，每条必须包含 request.method、request.url、response.status_code |

## report_meta 新增字段

以下字段为 `generate_report.py` 新增，渲染器会忽略未知字段；既有字段的名称与含义不变。

### report_meta.accepted_rejected

- 类型：string 数组，无放行时为 `[]`。
- 含义：`verification.json` 中 verdict=reject 但被 `--accept-rejected <ID[,ID...]|all>` 显式放行并收录进本报告的条目 vuln_id 清单。
- 复查闸门：`verification.json` 存在时，reject 且未放行的现存条目会**阻断报告生成**（中文错误列出文件、vuln_id、标题、拒绝理由与处置指引）；`verification.json` 不存在时不阻断（多站点跳过复查是合法路径），但单目标场景会打印显著警告"单目标未执行漏洞证据复查"。

### report_meta.diff_vs_previous

- 类型：object；工作区无历史版本时为 `null`。
- 含义：与 `archive/` 中最近一版报告的对比结果。`previous_file` 为对比对象（相对工作区路径）；`added`/`removed` 为本版新增/移除的条目摘要；`upgraded`/`downgraded` 为 severity 变高/变低的条目（格式 `VUL-NNN severity 旧→新 标题`）。
- 条目同一性匹配：`(type, target_url)` 完全相等为主，匹配不上时用标题相似度（阈值 0.6）辅助。

### vulnerabilities[].verification_adjustment（可选）

- 类型：object `{"original": "...", "adjusted": "...", "reason": "..."}`；同时调整 severity 与 confidence 两个字段时为上述对象的数组。
- 含义：仅当 `verification.json` 对应条目带有编排者写入的显式降级结论 `adjustment`（形如 `{"confidence": "likely", "severity": "medium", "reason": "..."}`）时出现，记录报告生成时唯一被允许的取值调整及其原因；无调整时不出现该字段。

## type -> type_zh 漏洞类型完整映射表

与 `scripts/generate_report.py` 中的 `TYPE_ZH_MAP` 保持一致。

| type | type_zh | type | type_zh |
|------|---------|------|---------|
| `sqli` | SQL注入 | `nosqli` | SQL注入 |
| `xss_stored` | XSS注入 | `xss_reflected` | XSS注入 |
| `xss_dom` | XSS注入 | `ssrf` | SSRF |
| `xxe` | XXE注入 | `ssti` | 模板注入 |
| `rce` | 远程代码执行 | `command_injection` | 命令注入 |
| `insecure_deserialization` | 反序列化漏洞 | `crlf_injection` | CRLF注入 |
| `xslt_injection` | 注入攻击 | `el_injection` | 注入攻击 |
| `jndi_injection` | 注入攻击 | `prototype_pollution` | 原型污染 |
| `type_juggling` | 类型混淆 | `request_smuggling` | HTTP走私 |
| `auth_bypass` | 认证绕过 | `idor` | 越权访问 |
| `broken_access_control` | 访问控制缺陷 | `csrf` | CSRF |
| `weak_password` | 弱口令 | `brute_force` | 暴力破解 |
| `lfi` | 文件包含 | `rfi` | 文件包含 |
| `dir_traversal` | 目录穿越 | `file_upload` | 文件上传漏洞 |
| `webshell` | Webshell | | |
| `information_disclosure` | 信息泄露 | `open_redirect` | 开放重定向 |
| `url_redirect` | 开放重定向 | `cookie_security` | Cookie安全问题 |
| `git_exposure` | 信息泄露 | `directory_listing` | 信息泄露 |
| `waf_bypass` | WAF绕过 | `clickjacking` | 点击劫持 |
| `workflow_bypass` | 业务逻辑漏洞 | `race_condition` | 竞争条件 |
| `pricing_manipulation` | 业务逻辑漏洞 | `coupon_abuse` | 业务逻辑漏洞 |
| `subscription_hijack` | 业务逻辑漏洞 | | |
| `unknown` | 未分类 | | |
