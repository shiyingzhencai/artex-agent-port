#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
收口交付物对账器 —— 防「最终交付物清单漏项」。

背景（2026-09-11 jsfz 轮实测）：
  该轮产出齐全（报告/清单/矩阵/脚本/证据），但 **src-flow.md v1.6 最终交付物第 4 条
  「Word 渲染层」整条漏交付**——report.json 与 export/ 均不存在。
  根因：收口时未逐条对照 src-flow 最终交付物清单，只按通用口径产出。
  本工具把「交付物清单」变成可执行对账。

对账项（src-flow.md v1.6 最终交付物 + 降级承载 #14 + 2026-09-14 M16/⑨ 留痕〔2026-09-15 M4 放宽〕 + 2026-09-15 M21 数值工件化）：
  1. 单漏洞报告文件（序号-漏洞名.md）≥1
  2. SRC 提交清单
  3. 综合报告（报告总览-*.md / 综合报告*.md）
  4. Word 渲染层（三步链产物）：findings/*.json + report.json + export/*.docx
     ——必交 SRC 提交参考版（src-flow.md L152/L120 口径，2026-09-13 用户指令）：未产出即未收口（硬缺项），前置不满足须先补齐或按「未收口」登记上报
  5. 降级承载：findings.md / lessons.md / coverage-matrix.md
  6. 复现脚本 exp/*.py 数量与报告数一致（缺则告警）
  7. 覆盖矩阵须含「覆盖：M/N」算术对账行
  8. 每个 finding 须在 findings.md 有登记（按报告文件名主键粗匹配）
  9. payload/AboutSecurity 参考库引用留痕（M16 / src-flow.md L130 接入点⑨；**2026-09-15 M4 放宽**）：
     硬判据只剩两条 —— ①有留痕时四列齐（类型目录/文件·取用条目·对应 finding 或 intent·为何不取其余；
     无数据行时须有「本轮未取用+原因」声明）⇒ 否则硬缺项；②「本轮未取用+原因」的原因须 ∈ 白名单
     {类型不涉库 · 无引用需求 · 本轮无相关拦截}，白名单外（含「纪律所限」类不可判定理由）⇒ 硬缺项。
     **降级为提示补记（不再硬缺项）**：工作区有库引用**形态**（报告/委派/证据文件出现
     `PayloadsAllTheThings <类型目录>/<文件>` / `AboutSecurity <目录>/<文件>`；2026-09-14 收紧：仅提及库名、
     库名落在挂载目录路径里、规则模板占位形态 `<类型目录>` 均**不构成引用**）而 evidence/payload_ref.md 缺失，
     以及存在 {WORKSPACE_DIR}/.hostctl/register.jsonl 命中拦截记录（waf-block / 403 / 429 / 拦截类）
     而无库引用行（拦截后查库为推荐、可事后补）；无引用且无留痕 ⇒ 允许；留痕含「本轮未取用+原因」⇒ 通过。
     （判据口径唯一处＝src-tool-routing.md §十三第 6 条；不判「变体枚举/--tamper」语义——那属复核角色，
     机器判定只看四列齐与未取用原因可判定性。）
  10. 待办卡（2026-09-14 用户裁定「待办层强制化」；条目号 1–10）：`{WORKSPACE_DIR}/todo-card.md`
      存在 + 调常驻审计器 `workspace\tools\todo_audit.py --final` 退出码 0（§9.1 固定区逐字齐
      + 全 completed + 动态区清零）；**未建卡/未销号/格式漂移 ⇒ 收口 FAIL（硬缺项，不降 warn）**。
  11. 委派数值工件化（M21，2026-09-15 用户批准；条目号 11）：四判据 —— ①工件完备
      （`{WORKSPACE_DIR}/budget.json` 存在且字段齐：`schema`／`effective.from_round`／`anchor.md5|bytes|chars`／
      `point_stop.confirm_max`／`sample.max`／`timeout_sec`／`authority[]`／`receipt_required[6]`／`coverage_note`）
      ②数值背书＋单位归一（`delegation_anchor.txt` 里的单位数值必须在工件有**同值字段**且有
      `authority[]` 指位：`180s→timeout_sec`、`5 条→sample.max`、`2 个→point_stop.confirm_max`）
      ③结构化 `authority` 行内容校验（逐条读 `file/line/contains`，被引行须确含被引串；相对
      `rules-src` 解析，口径同 `init_workspace.py::_verify_authority`）④锚行 md5 漂移
      （锚行 md5 = `budget.anchor.md5` = 唯一正文件渲染 md5）。判据口径与
      `workspace/tools/matrix_audit.py::m3_delegation_receipt_check` **必须同步**（同一判据的工具面双落点）。
      **历史轮次追溯不适用**（无 `budget.json` 且轮次戳不晚于生效起点 `2026-09-15`）⇒ 不判 FAIL，
      detail 显式写「未覆盖/未观测」。**覆盖范围：只覆盖 `delegation_anchor.txt` 与 `budget.json`，
      不覆盖委派文本本身**（未观测 ≠ 阴性）。**1.37.0b（G2 判据面）**：budget.json v2——单位归一
      **优先读 `declarations[].field→unit` 映射**（硬编码表仅作工件缺位兼容回退，stderr 旗标，非 exit1）；
      锚行数值背书须能在 `declarations[]` 找到 {value 匹配,unit 一致,basis 三重源
      file:line+contains 齐,rationale/approver 非空}——齐＝升级 PASS；缺位且 schema=v2 且工作区
      生日≥`2026-09-21`（M3_V2_EFFECTIVE_FROM 切分线）＝FAIL，<切分线/旧 schema=豁免；item11 ①
      对 v2 件增 `declarations` 必查与 `attempt_record` 类型判（null＝本轮未启用＝合规）。

  12. 阶段门时序自证（P-27 ⑤，2026-09-16 规则面丢失事故教训；条目号 12，**报告项 hard=False**）：
      自证 gate-log 的阶段门是在该阶段完成时当轮记录的——①同一模式内不同阶段的 PASS 间隔 < 5s
      （门时间聚簇）②命名形如 s<n>_*/s<n>-* 的产物 mtime 早于其前置阶段门的 PASS（门次错位）。
      任一命中 ⇒ 按「疑似批量补记/未按序执行」登记；**不硬拦**（历史轮次普遍存在该形态，硬拦会让
      全部历史轮次变红而失去信噪比）。正对照＝某历史轮次（2026-09-16：S2→S3 仅隔 8ms、S4→S4.5
      仅隔 7ms、3 个 s3_* 产物早于 S2 门）；负对照＝另两轮（两项皆 0）。

  13. 归档收口（2026-09-17 归档规则缺陷事故；条目号 13，**硬缺项 hard=True**）：
      事故＝归档收口这条**必做动作**同时从人工出口判据（`src-flow-pipeline` §9.1 第 8 条）
      与机器门禁（本工具）缺席，两处「一致缺项」被误读为相互确认 ⇒ 收口被判完成。
      判据取自 `src-archive` §5 归档自检清单，本项只自动化**可机器判定**的子集：
      ① `evidence/` 有实质取证内容（证据截图 或 `req_*.txt`）；② `evidence/free_exploration.md`
      在盘且非空；④ 报告链产物齐（`report.json` + `export/*.docx`）。§5 第 3／5／6／7／8／9 条
      需库回查或抽样判断，**不在此自动判定**（仍以人工逐条核对为准；本项不冒充 §5 全绿）。
      **历史轮次豁免**：既无 `evidence/`、又无任何报告/报告链产物 ⇒ 记「归档 未观测」不判 FAIL
      （未观测 ≠ 阴性）；一旦有报告链产物而归档取证缺失，即判硬缺项。

  14. 阴性≠已测（规则 4，2026-09-18 业主确认；条目号 14，**硬缺项 hard=True**）：
      事故＝`cgcc-zhengshuchaxun_20260918_020116` 轮把「列得出未排除面（请求头注入、AJAX 族、
      orderby）」的面标成了 tested-clear。判据：**矩阵里标 `tested-clear` 的格子，若同格 reason
      出现「未排除/未测/未穷尽/未覆盖/尚未测试/没试/未尝试/未验证」等表述 ⇒ FAIL**。
      理由：列得出未排除面就只能标 `partial`（部分测过）并把未排除项写成待办；`tested-clear`
      的语义是「这个面上该试的都试完了」，两者不可兼得。**无矩阵文件 ⇒ 记「未观测」，
       不因此判 FAIL**（未观测 ≠ 阴性）——**但必须在报告里逐条列明为什么没观测**（见下「未观测登记」）。

  15. 产物归属与删除纪律（方案 B，2026-09-18 业主确认；条目号 15，**硬缺项 hard=True**）：
      条款＝**只能删自己写的；既有文件只可追加；共享载体（`rules-src`、`~\\.dsh\\.agent-presets`、
      两库）只增不删**；豁免口＝显式批准的清理/归档任务可删（须业主点名+清单留痕）。
      判据：①与开工基线 `<WORKSPACE_DIR>/_session_baseline.json`（文件清单+大小+sha256）对拍——
      **消失的文件必须能在自建清单 `<WORKSPACE_DIR>/_session_created.json` 里找到，否则 FAIL**；
      ②**共享载体出现任何删除 ⇒ FAIL**。**基线缺失 ⇒ 记「未观测」，
       不因此判 FAIL**（未观测 ≠ 阴性）——**但必须在报告里逐条列明为什么没观测**（见下「未观测登记」）。
      **边界**：本项管**文件删除**；「对目标系统发删除请求」是另一码事（未授权三轴里的删除类，
      一律不实测，见 `s4-t1-unauth` §4.1）。

  16. 未观测登记（2026-09-18 业主裁定；**1.18.1 加固：未观测 ≠ PASS**；条目号 16，**硬缺项 hard=True**）：
  17. 覆盖声明 M/N 与 matrix_audit.py 实测一致（Q2，2026-09-18 业主；条目号 17，**硬缺项 hard=True**）
  18. 机制 1：action 全量清单（三来源合并件）做分母——清单缺失 / 声明 M 与 matrix_audit 实测不一致 ⇒ FAIL
      （2026-09-18 业主拍板；条目号 18，**硬缺项 hard=True**；清单件＝evidence/action_inventory_*.md；
      口径唯一处＝s4-common §8 M20；判据实现＝action_list_denominator_check() → (ok, detail, unobserved)）

  19. 运行时双通道产物（运行时双通道，1.21.0 业主拍板；条目号 19，**硬缺项 hard=True**）：
      规则载体＝s2-info-collection §4「运行时抓包专线」/§9 出口——通道① peek-api-tool(mode=capture)
      ＋通道② src-browser 运行时面（console/登录态/页面行为），产物合并去重件
      evidence/runtime_api_inventory.md。判据：
      ① `evidence/` 下存在运行时产物（`endpoints.json` / `CAPTURE.md` 任一——顶层或 `evidence/*/`
         一层子目录皆认（1.22.0 F4a），或合并去重件 `runtime_api_inventory.md`——仅顶层）
         ⇒ PASS；
      ② 无运行时产物但登记了豁免（豁免行/注记含「运行时」与独立词「na」且带成因文字——承载面收窄＝
         evidence/ 下 .md（规则文本指定落点＝s2_inventory 或出口注记；不扫 reports/与根目录，
         防报告引用规则原文造成豁免误判））⇒ PASS（detail 引用登记原文；裸 na 不合格）；
      ③ 两者皆无 ⇒ FAIL、rc=1（fail 明细给 `channels: capture×N browser×M` 结构化句）；
      ④ 底层工件缺失到无法判定（evidence/ 目录不存在且覆盖矩阵、开工基线也缺——工作区未开工形态）
         ⇒ 沿 item16 口径返回 unobserved=True（[未覆盖] 单列、须报告登记原因），不误伤。
      判据实现＝runtime_channel_evidence_check() → (ok, detail, unobserved)。

  20. 扩展面补充侦察存在性（P3.10-4，2026-09-19 业主拍板；条目号 20，**硬缺项 hard=True**）：
      规则载体＝rules.md P3.10-4「扩展面补充侦察」。触发＝「evidence/（及工作区根）中文件名
      含 action 且正文含三来源合并声明的 md 清单件（含 action_inventory_*；1.24.0 F3-1 与
      item17/18 清单认定同宽——名字＋内容双条件）」
      （机制 1 清单件在盘 ⇒ 后台扩展已发生）。判据（1.25.0：六项任务②-④产物/登记/豁免
      ＋⑥params 存在性；非后台类面的触发由 P3.10-1b 评估记录承载，机器判据仅覆盖后台类）：
      ① 无触发 ⇒ unobserved=True（未观测单列、不挡收口）；
      ② evidence/ 顶层或一层子目录存在运行时产物（endpoints.json/capture.md 任一）⇒ PASS；
      ③ evidence/*.md 含「后台」逐形态登记行（capture/browser/na 字样）⇒ PASS；
      ④ evidence/params_inventory_*.md 在盘（glob；1.25.0 F1-3 ⑥params 级补清点产物，
         ≥1 命中即 PASS，detail 列件名）⇒ PASS；
      ⑤ evidence/*.md 豁免行（运行时/补充侦察＋独立 na＋窄表成因词）⇒ PASS；
      ⑥ 有触发而四态全缺 ⇒ FAIL、rc=1（fail 明细给
         `js_recon×N runtime_capture×M 登记行×K params×P`）。
      判据实现＝extension_recon_supplement_check() → (ok, detail, unobserved)。

  16. 未观测登记（2026-09-18 业主裁定；**1.18.1 加固：未观测 ≠ PASS**；条目号 16，**硬缺项 hard=True**）：
      背景＝item14/item15 在**没拿到观测对象**（无矩阵 / 无基线）时打 `[OK] … 未观测 PASS`。
      业主复核指出这是设计缺陷：**不开工留 `_session_baseline.json`、矩阵里不写终态格即可自动 PASS
      ⇒「没记录」被当成「没问题」**，与台账 §19 教训 A（禁止静默降级、缺席被读成合规）相悖。
      「未观测」＝**该门禁没拿到观测对象**，**不是「检查过、没问题」**——与「阴性」也不同层：
      **阴性 ≠ 已测（规则 4）；未观测 ≠ 阴性，更 ≠ PASS**。现行三条口径：
      ① **不因未观测判该项 FAIL**（避免误伤本来就没有矩阵/基线的目标），但汇总里**单列**为
         `[未覆盖]`，不再借 `[OK]` 呈现——防止「未观测」被读成「通过」；
      ② 未观测项**必须在收口报告里逐条列明原因**：报告须含「未观测」登记段，每行一条
         「未观测项 + 为什么没观测」；
      ③ **说不出为什么没观测 ⇒ 不许算过**：存在未观测项而未观测登记缺失/为空/原因列不出
         ⇒ **FAIL、rc=1**。
      **豁免**：本轮**未出现任何未观测项**（两门禁都拿到了观测对象）⇒ 不要求登记，记 `[OK]`。

  23. 分母 pf 产物闸（1.40.0 批3b 无条件化，Packer-Fuzzer rev3；**硬缺项 hard=True**，除豁免分支）：
      规则载体＝rules.md P3.10-3 行尾 P3.10-3-2（1.40.0 批3b：每 S2 会话必跑一次，无主包在场前置）／s2 卡 §4 必跑行＋§9 镜像半句；
      工具登记＝src-tool-routing.md 能力类总览行（EOF L375，1.40.0）。判据：
      ① **无前置触发**：每 S2 会话必有一条 pf 产物；evidence\\packerfuzzer_inventory.json
         （顶层或 evidence/ 一层子目录容错，或 evidence/pf_*inventory*.json）缺失 ⇒ **FAIL**（近期轮）；豁免仅两通道：
         a) 工具故障落 budget.json `shape_exclusions[]`（条目含 packerfuzzer/pf- 关键词）⇒ 不判 FAIL
         （unobserved 登记）；b) 轮次戳早于豁免线（本地 2026-09-24 00:00＝M23_EFFECTIVE_TS；
         批记账日 M23_EFFECTIVE=2026-09-25）⇒ 历史豁免（动作型判定：unobserved 登记不判 FAIL）；
      ② 产物在位闸：可解析且 `$schema=pf-rev2-json/1.1`；
      ③ chunks.ids 非空并承接进 s2_inventory 分母行（evidence\\s2_inventory.md 或
         s2_inventory_merged.md 有一手 URL/产物指位分母行）；**chunks.ids 空 ⇒ 记一行
         `chunks_unobserved` 备注不判 FAIL**（未观测 ≠ 阴性）；meta.errors_count>0 ⇒ 处置登记义务
         （登记或 budget shape_exclusions），缺登记 ⇒ FAIL；endpoints confidence=low ⇒ 只在
         detail 报数（出列/留列裁决权归主代理，机器不判）。
      （机器闸无会话类型信号＝动作型固有限制；「每 S2 会话」语义域由规则正文先载，机器按产物缺失闸执行——docstring 公示 1.40.0 批3b。）
      判据实现＝packer_fuzzer_denominator_check() → (ok, detail, unobserved)。

  24. 后台波 chunk 形态分母承接闸（1.41.0 批B；P3.10-3-3 之二；**硬缺项 hard=True**，除豁免分支）：
      规则载体＝rules.md P3.10-3-3（1.41.0 批B 承接口，划界句解绑条款＝P3.10-3-2 尾「批B」指向）/src-flow.md S3 委派模板指纹指位。
      触发＝S3 后台波已发生＝机制 1 清单件在盘（与 item20 触发同源：文件名含 action＋正文三来源合并声明）。
      判据（1.39.3 形态自举并集反推同款承接）：
      ① 触发后必有后台 chunk 形态计数账 `evidence/bg_chunks_inventory.md`（或 .json，命名与 pf 主包契约平行）
         缺失 ⇒ **FAIL**（近期轮）；豁免仅两通道：
         a) 工具故障落 budget.json `shape_exclusions[]`（条目含 bg_chunks/bg-chunks 关键词）⇒ 不判 FAIL
            （unobserved 登记）；b) 轮次戳早于豁免线（本地 2026-09-25 00:00＝M24_EFFECTIVE_TS；
            批记账日 M24_EFFECTIVE=2026-09-26）⇒ 历史豁免（动作型判定：unobserved 登记）；
      ② 计数账在盘且形态类目观测为空（chunk/source-map/service worker/动态 import 四类词表零命中）
         ⇒ 记一行 `bg_chunks_unobserved` 备注不判 FAIL（未观测 ≠ 阴性）；
      ③ 形态类目观测非空而 `bg_chunks_inventory` token 未承接进覆盖矩阵或机制 1 清单/登记行
         ⇒ FAIL（不能只留文件不入账）。
      （机检只做机器可判定子集；`confidence=low` 出列裁决权与逐类 observed/na 完整性复核归主代理。）
      判据实现＝bg_chunks_denominator_check() → (ok, detail, unobserved)。

  25. 未认证可达面板波继承提示（1.41.0 批B；1.39.2 显式继承链；**提示级 hard=False**，恒 OK 不影响退出码）：
      规则载体＝rules.md P3.10-3-3 之三（1.39.2 同三档终态/同现象级移交强制/同 P4.6 raw 终判继承）。
      判据：evidence/clue-ledger.md（缺件 ⇒ 未覆盖）中「未登录/未认证」200 页面候选行
      与三档终态词（数据类/公开文档类/边界类）差集逐行列提示——留清单不判 FAIL
      （P4.6 raw 终判权与三档裁定权归主代理，机器不可判；提示级对齐 item21/22 家法）。
      判据实现＝unauth_reachable_inherit_check(ws) → (ok, detail)。

规范名（平台 gate pentest P3 required files，不可改）：{WORKSPACE_DIR}/coverage-matrix.md（覆盖矩阵）、
{WORKSPACE_DIR}/review-log.md（复核记录）；下划线变体 coverage_matrix.md 与
evidence/coverage_matrix.md 为非规范名——判 FAIL 并提示重命名为 coverage-matrix.md。
（口径：本工具对账**条目号 1–27**——2026-09-25 1.40.0 起含 item23 分母 pf 产物闸；
2026-09-26 1.41.0 批B 起含 item24 后台波 chunk 形态承接闸（hard=True）与 item25 未认证可达面继承提示（hard=False）；
2026-09-26 1.42.0 batchF 起含 item26 全量风险 sweep 必答闸（hard=True）；
2026-09-26 1.43.0 批G-1 起含 item27 族级/全量结论挂闸（hard=True；M22b 工具落点）；
其中条目 5 拆为 findings.md／lessons.md／coverage-matrix.md 三行，故基础对账行数为 15 行＋item17-27 增列；
条目 12 为报告项（hard=False）＝item21/22/25 为提示级（hard=False），均不影响退出码；
条目 23 除豁免分支（shape_exclusions 工具故障／历史轮次）外为硬缺项（1.40.0 批3b 无前置）；
平台 gate P3 required files 的 review-log.md 由 stage_gate 侧强制。）

用法：
  python closeout_check.py --workspace <WORKSPACE_DIR> [--json <out.json>]

退出码：0=全部齐备；1=存在缺项；2=参数错误（条目 12 为报告项 hard=False，不影响退出码；
条目 26 为全量风险 sweep 必答闸（hard=True）＝1 工艺产物必在；无先次记录/历史豁免/工具故障豁免只到未覆盖单列，不影响 rc；
条目 13 归档收口为硬缺项，缺失即 rc=1）
"""

import argparse
import fnmatch
import glob
import hashlib
import json
import os
import re
import subprocess
import sys
from datetime import datetime, timedelta, timezone

REPORT_RE = re.compile(r"^\d+-.+\.md$")
COVERAGE_ARITH_RE = re.compile(r"覆盖[：:]\s*\d+\s*/\s*\d+")

# ---- P-27 ⑤ / 2026-09-16 事故教训：阶段门时序自证（报告项，不硬拦）----
GATE_CLUSTER_S = 5.0
GATE_STAGE_ORDER = ("T0", "S0", "S1", "S2", "S2.5", "S3", "S4", "S4.5", "S5")
GATE_ROW_RE = re.compile(r"^\|\s*([0-9T:\-\.Z]+)\s*\|\s*([A-Za-z]+)/([A-Za-z0-9\.]+)\s*\|\s*(\w+)\s*\|")
GATE_ARTIFACT_RE = re.compile(r"^(s[0-9](?:\.[0-9])?)[_\-]", re.I)
GATE_LOCAL_TZ = timezone(timedelta(hours=8))  # gate-log 时间为 UTC 'Z'，产物 mtime 为本地时间

# ---- M16 / 接入点⑨：payload 参考库引用留痕（2026-09-14 接门禁；2026-09-15 M4 放宽）----
# 口径唯一处＝src-tool-routing.md §十三第 6 条；s4-common §8 NEG-15/M16、src-flow.md L130 接入点⑨ 为指位
# 逐字一致；与 matrix_audit.py::payload_ref_check（:1266）的同名实现必须同步（两份为同一判据的工具面双落点）。
PAYLOAD_REF_REL = os.path.join("evidence", "payload_ref.md")
PAYLOAD_REF_COLS = ("类型目录", "取用条目", "finding", "为何不取")
# 机器判据（2026-09-14 用户拍板「收紧为引用形态」）：引用 = 库名之后紧跟路径样式 `<类型目录>/<文件>`。
# 不构成引用：①仅提及库名 ②库名落在挂载目录路径里（workspace\tools\payloads\PayloadsAllTheThings、
# …\kb_candidates\AboutSecurity-master）③规则模板占位形态（`PayloadsAllTheThings <类型目录>/<文件>`）。
PAYLOAD_REF_LIB = r"(?:PayloadsAllTheThings|AboutSecurity)"
PAYLOAD_REF_CONN = r"[`\"' \t：:，、=\\/]{0,3}"
PAYLOAD_REF_SEG = r"[^\s`\"'|;:：，、；。！？…—·“”‘’()\[\]{}<>（）【】《》*\\/][^`\"'|;:；。！？…—·“”‘’()\[\]{}<>（）【】《》*\\/]*"
PAYLOAD_REF_LIB_RE = re.compile(
    PAYLOAD_REF_LIB + r"(?![-_A-Za-z0-9])" + PAYLOAD_REF_CONN
    + r"(?:" + PAYLOAD_REF_SEG + r"[\\/])+" + r"(?:" + PAYLOAD_REF_SEG + r")?"
)
PAYLOAD_REF_SCAN_DIRS = ("evidence", "artifacts", "findings", "reports", "exp", "scripts", "delegations")
PAYLOAD_REF_EXTS = (".md", ".txt", ".json", ".yaml", ".yml", ".log", ".csv")
PAYLOAD_REF_MAX_BYTES = 2 * 1024 * 1024


def payload_ref_candidates(ws):
    """库引用扫描面 = 工作区根文件 + 指定交付/证据目录（确定性信号，不做全文递归）。"""
    out = []
    try:
        for name in os.listdir(ws):
            p = os.path.join(ws, name)
            if os.path.isfile(p):
                out.append(p)
    except OSError:
        pass
    for d in PAYLOAD_REF_SCAN_DIRS:
        for root, dirs, files in os.walk(os.path.join(ws, d)):
            dirs[:] = [x for x in dirs if x not in (".git", "__pycache__", "node_modules")]
            for name in files:
                out.append(os.path.join(root, name))
    return out


def payload_ref_references(ws):
    """(命中文件相对路径列表, 命中文件数)：匹配**引用形态**（库名 + 路径样式 `<类型目录>/<文件>`），跳过留痕件自身。"""
    ref = os.path.normcase(os.path.join(ws, PAYLOAD_REF_REL))
    hits = []
    for p in payload_ref_candidates(ws):
        if os.path.normcase(p) == ref or not p.lower().endswith(PAYLOAD_REF_EXTS):
            continue
        try:
            if os.path.getsize(p) > PAYLOAD_REF_MAX_BYTES:
                continue
            body = open(p, encoding="utf-8", errors="replace").read()
        except OSError:
            continue
        if PAYLOAD_REF_LIB_RE.search(body):
            hits.append(os.path.relpath(p, ws))
    return hits, len(hits)


def payload_ref_shape_check(ws):
    """M16/⑨ 形态判据 → (ok, detail)。**2026-09-15 M4 放宽**：有引用**形态**无留痕＝提示补记（不再 FAIL，
    留痕推荐、可事后补）；无引用形态无留痕＝允许；有留痕时须四列齐（仍 FAIL）。

    拦截后处置与「未取用原因白名单」见下方 payload_ref_check 包装层（2026-09-15 / M4 放宽）。"""
    path = os.path.join(ws, PAYLOAD_REF_REL)
    refs, n_refs = payload_ref_references(ws)
    ref_note = "库引用（引用形态）%d 个文件%s" % (n_refs, ("（%s）" % "、".join(refs[:3])) if refs else "")
    if not os.path.isfile(path):
        if refs:
            return True, "有%s 但留痕缺失 %s —— M16/⑨ **降级为提示补记**（2026-09-15 M4：留痕推荐、可事后补，已不判 FAIL；仅提及库名/挂载路径不算引用）" % (ref_note, PAYLOAD_REF_REL)
        return True, "无库引用形态（仅提及库名/挂载路径不算引用）且无留痕：允许（M16 口径②；若实际取用须补 %s）" % PAYLOAD_REF_REL
    text = open(path, encoding="utf-8", errors="replace").read()
    header, widths = None, []
    for line in text.splitlines():
        s = line.strip()
        if not s.startswith("|"):
            continue
        cells = [c.strip() for c in s.strip("|").split("|")]
        if all(c and set(c) <= set("-: ") for c in cells):
            continue
        if header is None:
            header = cells
        else:
            widths.append(len(cells))
    decl = ("未取用" in text and "原因" in text)
    if header is None:
        if decl:
            return True, "留痕含「本轮未取用+原因」声明（无非表格四列，按口径③通过）：%s" % PAYLOAD_REF_REL
        return False, "留痕存在但无四列表头、也无「本轮未取用+原因」声明：%s" % PAYLOAD_REF_REL
    missing = [c for c in PAYLOAD_REF_COLS if not any(c in h for h in header)]
    if missing:
        return False, "留痕四列不全，缺「%s」（表头=%s）：%s" % ("/".join(missing), " | ".join(header), PAYLOAD_REF_REL)
    narrow = [w for w in widths if w < len(header)]
    if narrow:
        return False, "留痕有 %d 行列数少于表头（%d 列）：%s" % (len(narrow), len(header), PAYLOAD_REF_REL)
    if not widths and not decl:
        return False, "留痕无数据行且无「本轮未取用+原因」声明（%s；二者必居其一）" % PAYLOAD_REF_REL
    return True, "%s；四列齐（数据行 %d）%s" % (ref_note, len(widths), PAYLOAD_REF_REL)

# ---- 拦截后处置（2026-09-15 用户裁定 A/B → **2026-09-15 M4 降级为提示补记**）----
# 判定面：有命中拦截记录而无库引用行 ⇒ 只出提示、恒 OK（拦截后查库与留痕为推荐、可事后补）。
# 口径唯一处＝src-tool-routing.md §十三第 6 条；两份工具的同名实现必须同步（同一判据的工具面双落点）。
HOSTCTL_EVENT_REL = os.path.join(".hostctl", "register.jsonl")
INTERCEPT_EVENT_RE = re.compile(r"waf|block|forbidden|intercept|拦截|banned|denied|403|429", re.I)
UNUSED_REASON_WHITELIST = ("类型不涉库", "无引用需求", "本轮无相关拦截")
# 类型归属只读**结构字段**（2026-09-15 M1 修 bug②）：废 `kw in blob.lower()` 自由文本子串 ——
# 实测 `bruteforce` 含 `rce` 会被推成「需补 Command Injection 库引用行」；detail 是自由文本，不作类型来源。
# 字段缺失 ⇒ 不产生类型要求（退回「至少一条库引用行」判定，见 intercept_obligation_check 尾分支）。
INTERCEPT_TYPE_FIELDS = ("type", "vuln_type", "vuln", "vuln_class", "category",
                         "test_type", "payload_type", "plugin")
INTERCEPT_TYPE_MAP = {
    "sql injection": "SQL Injection", "sqli": "SQL Injection", "sql": "SQL Injection",
    "xss": "XSS", "cross site scripting": "XSS",
    "xxe": "XXE", "xml external entity": "XXE",
    "file inclusion": "File Inclusion", "lfi": "File Inclusion", "rfi": "File Inclusion",
    "command injection": "Command Injection", "rce": "Command Injection",
    "ssrf": "SSRF",
    "upload insecure files": "Upload Insecure Files", "file upload": "Upload Insecure Files",
    "insecure deserialization": "Insecure Deserialization", "deserialization": "Insecure Deserialization",
    "nosql injection": "NoSQL Injection", "ldap injection": "LDAP Injection", "ssti": "SSTI",
}
# 否定语义（2026-09-15 M1 修 bug③，对齐 s4-common NEG-2「拦截类判据…不能只看状态码」）：
# 记录 detail 明确写出「非 WAF 拦截／应用自身行为」时**不计入拦截记录**
# （实测 gs.hhu.edu.cn_20260906_082211：event=403 但 detail 逐字含 deterministic app behavior, NOT WAF block）。
# 只读 detail 文本，不读整行——否则 event/字段名里的英文词可能误触发否定。
INTERCEPT_NEGATION_RE = re.compile(
    r"not\s+(?:a\s+)?waf|no\s+waf|non-?waf|非\s*waf|非拦截|未拦截|不是拦截|"
    r"deterministic\s+app(?:lication)?\s+behavior|应用(?:自身)?行为",
    re.I)
# 2026-09-15 M1 收紧（由 ⓒ(i) 量化发现真实漏报）：event 字段**自身断言拦截**时，一律不得按 detail 否定语义排除。
# 实测误排除两例：event=`waf` + detail「app behavior **unknown**」（被裸 `app behavior` 误命中，语义相反）；
#                event=`waf_block` + detail「WAF 常规拦截…**非封禁**」（被 `非封禁` 误命中——说的是不封禁，不是非拦截）。
INTERCEPT_EVENT_STRONG_RE = re.compile(r"waf|block|intercept|banned|denied|拦截", re.I)


def structural_intercept_types(recs):
    """被拦类型（M1 修 bug②）：只认 INTERCEPT_TYPE_FIELDS 的**精确取值**（经 INTERCEPT_TYPE_MAP 归一），
    不做自由文本子串匹配；字段取值先归一（下划线/连字符→空格，兼容 snake_case）后查表；
    结构字段缺失 ⇒ 返回空列表（调用方按「至少一条库引用行」判定）。"""
    out = []
    for r in recs:
        try:
            obj = json.loads(r.get("blob") or "")
        except Exception:
            continue
        if not isinstance(obj, dict):
            continue
        for f in INTERCEPT_TYPE_FIELDS:
            v = obj.get(f)
            if not isinstance(v, str):
                continue
            # 结构字段取值惯用 snake_case/kebab（`command_injection`/`file-upload`）⇒ 先归一为空格分词
            key = re.sub(r"[\s_\-]+", " ", v.strip().lower())
            if key in INTERCEPT_TYPE_MAP:
                out.append(INTERCEPT_TYPE_MAP[key])
    return out


def declaration_lines(text):
    """「本轮未取用+原因」**声明行**（M1 修 bug④）：只认两种结构形态 ——
    ① 表格**数据行**（`|` 开头、非分隔行、非表头行）；② 段首加粗声明行（`**…未取用…**`）。
    **排除** Markdown 引用行（`>` 开头）——那是判据口径原文、不是声明
    （实测 njucm FAIL 的「原文」就是文件里抄的口径引用行）。"""
    out, lines = [], text.splitlines()
    for i, l in enumerate(lines):
        s = l.strip()
        if "未取用" not in s or s.startswith(">"):
            continue
        if s.startswith("|"):
            cells = [c.strip() for c in s.strip("|").split("|")]
            if all(c and set(c) <= set("-: ") for c in cells):
                continue
            nxt = lines[i + 1].strip() if i + 1 < len(lines) else ""
            if nxt.startswith("|") and all(c and set(c) <= set("-: ")
                                           for c in nxt.strip("|").split("|")):
                continue                       # 本行是表头（下一行是分隔行）
            out.append(s)
        elif re.match(r"^\*\*[^*]*未取用[^*]*\*\*", s):
            out.append(s)
    return out


def hostctl_intercept_records(ws):
    """(命中拦截记录, 事件总行数)：event 字段（无则整行）含 waf/block/403/429/拦截/banned/denied 即计入；
    **detail 文本显式否定拦截语义（NOT WAF／应用自身行为）者不计入**（M1 bug③）；数值字段剔除防误报保留。"""
    path = os.path.join(ws, HOSTCTL_EVENT_REL)
    if not os.path.isfile(path):
        return [], 0
    recs, total = [], 0
    for i, line in enumerate(open(path, encoding="utf-8", errors="replace").read().splitlines(), 1):
        s = line.strip()
        if not s:
            continue
        total += 1
        try:
            obj = json.loads(s)
        except Exception:
            obj = None
        ev = ""
        if isinstance(obj, dict):
            ev = str(obj.get("event") or obj.get("ev") or obj.get("kind") or "")
            # 实测 schema（hostctl.py cmd_register）= {t,host,event,detail,pid}；剔数值字段，
            # 否则 epoch 小数/pid 里的 429、403 数字会造成误报（实测 12 例假阳性）。
            blob = json.dumps({k: v for k, v in obj.items() if not isinstance(v, (int, float))},
                              ensure_ascii=False)
        else:
            blob = s
        if not (INTERCEPT_EVENT_RE.search(ev) or INTERCEPT_EVENT_RE.search(blob)):
            continue
        detail = ""
        if isinstance(obj, dict):
            detail = str(obj.get("detail") or obj.get("msg") or obj.get("note") or "")
        if (not INTERCEPT_EVENT_STRONG_RE.search(ev)) and detail and INTERCEPT_NEGATION_RE.search(detail):
            continue          # bug③（收紧版）：仅当 event 自身未断言拦截时，才允许按 detail 否定语义排除
        recs.append({"line": i, "event": ev or "(无 event 字段)", "blob": blob})
    return recs, total


def payload_ref_data_rows(ws):
    """`payload_ref.md` 数据行首列（类型目录/文件）文本；表头与分隔行不计。"""
    path = os.path.join(ws, PAYLOAD_REF_REL)
    if not os.path.isfile(path):
        return []
    table = []                     # [(是否分隔行, cells)]，按文件顺序；表头按「下一行是分隔行」结构判定
    for line in open(path, encoding="utf-8", errors="replace").read().splitlines():
        s = line.strip()
        if not s.startswith("|"):
            continue
        cells = [c.strip() for c in s.strip("|").split("|")]
        table.append((all(c and set(c) <= set("-: ") for c in cells), cells))
    rows = []
    for i, (is_sep, cells) in enumerate(table):
        if is_sep:
            continue
        if i + 1 < len(table) and table[i + 1][0]:
            continue               # bug①：**每张表**的表头都不计（旧实现只跳首次表头）
        if cells and cells[0] and cells[0].replace(" ", "") != "类型目录/文件":
            rows.append(cells[0])
    return rows


def payload_ref_reference_rows(ws):
    """库引用行 = 首列形如 `<类型目录>/<文件>` 的数据行（「本轮未取用」占位行不算引用行）。"""
    return [r for r in payload_ref_data_rows(ws) if ("/" in r or "\\" in r) and "未取用" not in r]


def intercept_obligation_check(ws):
    """拦截后处置判据（§十三第 6 条；**2026-09-15 M4 已降级**）→ (ok, detail)：
    有命中拦截记录时**只出提示补记、恒 ok=True**——拦截后查库与留痕为推荐、可事后补，不再判 FAIL
    （口径唯一处＝src-tool-routing.md §十三第 6 条）。类型归属与「被拦类型缺行」信息照常报出，供复核参考。"""
    recs, total = hostctl_intercept_records(ws)
    if not recs:
        return True, "无 .hostctl/register.jsonl 命中拦截记录（事件行 %d）⇒ 不触发拦截后处置" % total
    rows = payload_ref_reference_rows(ws)
    ev_note = "、".join(sorted({r["event"] for r in recs})[:3])
    if not rows:
        return True, ("存在 %d 条命中拦截记录（%s）但 %s 无库引用行 —— **降级为提示补记**"
                      "（2026-09-15 M4：拦截后查库为推荐、可事后补，已不判 FAIL；"
                      "口径唯一处＝src-tool-routing.md §十三第 6 条）"
                      % (len(recs), ev_note, PAYLOAD_REF_REL))
    types = []
    for name in structural_intercept_types(recs):      # bug②：结构字段取值，非自由文本子串
        if name not in types:
            types.append(name)
    missing = [t for t in types if not any(t.lower() in r.lower() for r in rows)]
    if missing:
        return True, ("存在 %d 条命中拦截记录（%s）；%s 缺被拦类型「%s」的库引用行（现有行：%s）—— "
                      "**降级为提示补记**（M4 后无库引用行不判 FAIL）"
                      % (len(recs), ev_note, PAYLOAD_REF_REL, "、".join(missing),
                         "、".join(rows[:3])))
    return True, ("存在 %d 条命中拦截记录（%s）；%s 有库引用行 %d 条%s"
                  % (len(recs), ev_note, PAYLOAD_REF_REL, len(rows),
                     ("（被拦类型 %s 均有对应行）" % "、".join(types)) if types
                     else "（记录未带类型字段 ⇒ 按「至少一条库引用行」判定）"))


def unused_reason_check(ws):
    """「本轮未取用+原因」的原因可判定性 → (ok, detail)：白名单仅三条（src-flow.md L130 接入点⑨）。"""
    path = os.path.join(ws, PAYLOAD_REF_REL)
    if not os.path.isfile(path):
        return True, "无 %s ⇒ 无「本轮未取用+原因」声明可判" % PAYLOAD_REF_REL
    decl = declaration_lines(open(path, encoding="utf-8", errors="replace").read())   # bug④：只认声明行
    if not decl:
        return True, "无「本轮未取用+原因」声明（按有引用/留痕口径判定）"
    for l in decl:
        if any(w in l for w in UNUSED_REASON_WHITELIST):
            return True, "「本轮未取用+原因」原因可判定（命中白名单）：%s" % l[:120]
    return False, ("「本轮未取用+原因」的原因不在白名单 {类型不涉库 · 无引用需求 · 本轮无相关拦截} 内 ⇒ 判 FAIL"
                   "（「纪律所限」「规则禁止」类不可判定理由一律不成立；口径：src-flow.md L130 接入点⑨）；原文：%s"
                   % decl[0][:120])


def payload_ref_check(ws):
    """M16/⑨ → (ok, detail)。**2026-09-15 M4 放宽**：硬判据只剩两条 ——
    ①有留痕时四列齐 ②「本轮未取用+原因」原因可判定（∈ 白名单）；
    「有引用无留痕」与「拦截后无库引用行」降级为提示补记（不判 FAIL）。
    口径唯一处＝src-tool-routing.md §十三第 6 条。"""
    ok, detail = payload_ref_shape_check(ws)
    if not ok:
        return False, detail
    r_ok, r_detail = unused_reason_check(ws)
    _, o_detail = intercept_obligation_check(ws)
    if not r_ok:
        return False, r_detail
    return True, "%s；%s；拦截后（仅提示、不判 FAIL）：%s" % (detail, r_detail, o_detail)


# ---- M21 / 委派数值工件化（2026-09-15 用户批准；判据单源＝本件 delegation_receipt_check，matrix_audit.py:632 m3_delegation_receipt_check 为薄封装转调）----
# 口径同 init_workspace.py：结构化 authority 行内容校验（_verify_authority）与锚行唯一正文件渲染
# （_render_anchor）——本工具不复制那两条正文，只按同一结构化字段口径逐条机检。
# 覆盖范围（条款正文同文，orch-common §2.2）：只覆盖 delegation_anchor.txt 与 budget.json，
# **不覆盖委派文本本身**（未观测 ≠ 阴性）。
M3_EFFECTIVE_FROM = "2026-09-15"
# M5（2026-09-15）锚行单源化生效起点＝M5 落地日（实测）：锚行正文由唯一正文件
# `workspace/rules-src/delegation-anchor.txt` 渲染，脚本内常量已删除。**顺延**：M5 之前的工作区
# 锚行由旧来源渲染、无法原地修好 ⇒ **历史豁免**（轮次戳早于该起点 ⇒ 判据④不判不达标，只写
# 「未覆盖/未观测」）；起点当日及以后初始化的工作区按新正文件判定。
M5_ANCHOR_EFFECTIVE_FROM = "2026-09-15"
M3_ANCHOR_REL = "delegation_anchor.txt"
M3_BUDGET_REL = "budget.json"
M3_COVERAGE_NOTE = ("[M21][覆盖声明] 本判据只覆盖 delegation_anchor.txt 与 budget.json，"
                    "**不覆盖委派文本本身**（未观测 ≠ 阴性）；单位面只归一 个/条/s·秒 三档")
M3_ROUND_RE = re.compile(r"_(\d{8})_\d{6}$")
M3_UNIT_RE = re.compile(
    r"(?<![\w§])(?<!L)(?<!第)(\d+(?:\.\d+)?)\s*(条/波次|条|次|req/s|req|秒|s|分钟|min|个|%|pps)")
# 1.37.0b（G2 判据面）：**优先读 budget.json declarations[].field→unit 映射**；下面硬编码表仅作
# 工件缺位（v1 存量/declarations 缺失）时兼容回退——回退时打 stderr 旗标，**非 exit1**（存量豁免）。
M3_UNIT_FIELD = {"个": "point_stop.confirm_max", "条": "sample.max", "s": "timeout_sec", "秒": "timeout_sec"}
M3_REQUIRED_FIELDS = ("schema", "effective.from_round", "anchor.md5", "anchor.bytes", "anchor.chars",
                      "point_stop.confirm_max", "sample.max", "timeout_sec", "authority", "receipt_required")
# 1.37.0b（G2 判据面）切分线：schema=v2 且工作区轮次戳 ≥ 本线而锚行数值背书在 declarations[]
# 缺位 ⇒ FAIL；<本线 / 旧 schema（v1）⇒ 豁免（存量 v1 老件 --resume 升级路径不动既有值）。
M3_V2_EFFECTIVE_FROM = "2026-09-21"


def _m3_unit_field_map(budget):
    """1.37.0b v2 判据面：budget.json declarations[].unit→field 映射；工件缺位 ⇒ 空表（回退硬表）。"""
    out = {}
    if isinstance(budget, dict) and isinstance(budget.get("declarations"), list):
        for dcl in budget["declarations"]:
            if (isinstance(dcl, dict) and isinstance(dcl.get("unit"), str)
                    and isinstance(dcl.get("field"), str)):
                out.setdefault(dcl["unit"], dcl["field"])
    return out


def _m3_basis_problems(basis, rules_src):
    """declarations[].basis 三重源机检（file:line+contains；同流同口径 _m3_authority_problems）→ 问题表。"""
    out = []
    rel, lineno, want = basis.get("file"), basis.get("line"), basis.get("contains")
    if not (rel and isinstance(lineno, int) and want):
        out.append("basis 结构化字段不全 %r" % (basis,))
        return out
    path = os.path.join(rules_src, str(rel).replace("/", os.sep))
    if not os.path.isfile(path):
        out.append("basis 被引文件不存在 %s" % rel)
        return out
    lines = open(path, encoding="utf-8").read().split("\n")
    if not (0 < lineno <= len(lines)):
        out.append("basis %s L%d 越界（共 %d 行）" % (rel, lineno, len(lines)))
        return out
    if want not in lines[lineno - 1]:
        out.append("basis %s L%d 不含 %r" % (rel, lineno, want))
    return out


def _m3_declaration_backing(budget, field, num, unit, rules_src):
    """1.37.0b declarations 判据行：锚行数值背书须能在 declarations[] 找到 {value 匹配, unit 一致,
    basis 三重源齐, rationale/approver 非空} → (backed, detail)。只收集，不中止。"""
    best = None
    for dcl in (budget.get("declarations") or []):
        if not isinstance(dcl, dict):
            continue
        if dcl.get("field") != field:
            continue
        try:
            val_ok = float(dcl.get("value", float("nan"))) == float(num)
        except (TypeError, ValueError):
            val_ok = False
        unit_ok = isinstance(dcl.get("unit"), str) and dcl["unit"] == unit
        basis = dcl.get("basis") if isinstance(dcl.get("basis"), dict) else {}
        basis_ok = not _m3_basis_problems(basis, rules_src)
        nonempty = (isinstance(dcl.get("rationale"), str) and bool(dcl["rationale"])
                    and isinstance(dcl.get("approver"), str) and bool(dcl["approver"]))
        parts = [w for w, hit in (("value", val_ok), ("unit", unit_ok), ("basis", basis_ok),
                                  ("rationaleapproved", nonempty)) if not hit]
        summary = ("%s: value=%r unit=%r basis 齐=%s rationale/approver 非空=%s（缺 %s）"
                   % (field, dcl.get("value"), dcl.get("unit"), basis_ok, nonempty,
                      "+".join(parts) or "无"))
        best = summary if best in (None,) else best
        if val_ok and unit_ok and basis_ok and nonempty:
            return True, summary
    return False, ("declarations[] 无 {value 匹配,unit 一致,basis 三重源齐,rationale/approver 非空} 条目"
                   "（closest：%s）" % (best or "无同 field 条目"))


def _m3_unit_numbers(text):
    """锚行里的单位数值 (数, 单位)；**条款指位形态排除**：`第 N 条`（含空格）不是配额数字。"""
    out = []
    for m in M3_UNIT_RE.finditer(text):
        if text[:m.start()].rstrip().endswith("第"):
            continue
        out.append((m.group(1), m.group(2)))
    return out


def _m3_dig(doc, dotted):
    """按点号路径取值；任一层缺失/非 dict ⇒ None。"""
    cur = doc
    for part in dotted.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return None
        cur = cur[part]
    return cur


def _m3_repo_root(start):
    """向上探测仓库根（同时含 workspace/rules-src 与 workspace/tools）；与 cwd 无关、与落位无关。

    **惰性调用**：绝不在模块级执行——`verify_rules.py --negative-controls` 的 M16 组会
    `exec_module` 加载本文件，模块级探测失败会连带炸掉该组。
    """
    d = os.path.dirname(os.path.abspath(start))
    while True:
        if (os.path.isdir(os.path.join(d, "workspace", "rules-src"))
                and os.path.isdir(os.path.join(d, "workspace", "tools"))):
            return d
        parent = os.path.dirname(d)
        if parent == d:
            raise RuntimeError("向上探测至 %s 仍未找到 workspace/rules-src + workspace/tools" % d)
        d = parent


def _m3_anchor_render_md5():
    """当前唯一正文件渲染的锚行 md5 —— **复用实装件** `init_workspace.py::_render_anchor()`，不另写渲染。"""
    import importlib.machinery
    import importlib.util
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "init_workspace.py")
    if not os.path.isfile(path):
        raise RuntimeError("实装件缺失：%s（无法取得当前锚行渲染基准）" % path)
    name = "m3_anchor_renderer_for_closeout_check"
    if name not in sys.modules:
        loader = importlib.machinery.SourceFileLoader(name, path)
        spec = importlib.util.spec_from_loader(name, loader)
        mod = importlib.util.module_from_spec(spec)
        sys.modules[name] = mod
        loader.exec_module(mod)
    return hashlib.md5(sys.modules[name]._render_anchor().encode("utf-8")).hexdigest()


def _m3_authority_problems(authority, rules_src):
    """结构化 authority 逐条机检（口径同 init_workspace.py::_verify_authority）：读 src 与 corroboration
    的 file/line/contains，行内须确含被引串。只**收集**问题，不中止。"""
    out = []
    for entry in authority:
        if not isinstance(entry, dict):
            out.append("结构化字段不全 %r" % (entry,))
            continue
        parts = [entry.get("src", {})] + list(entry.get("corroboration", []) or [])
        for part in parts:
            field = entry.get("field")
            if not isinstance(part, dict):
                out.append("%s：结构化字段不全 %r" % (field, part))
                continue
            rel, lineno, want = part.get("file"), part.get("line"), part.get("contains")
            if not (rel and isinstance(lineno, int) and want):
                out.append("%s：结构化字段不全 %r" % (field, part))
                continue
            path = os.path.join(rules_src, str(rel).replace("/", os.sep))
            if not os.path.isfile(path):
                out.append("%s：被引文件不存在 %s" % (field, rel))
                continue
            lines = open(path, encoding="utf-8").read().split("\n")
            if not (0 < lineno <= len(lines)):
                out.append("%s：%s L%d 越界（共 %d 行）" % (field, rel, lineno, len(lines)))
                continue
            if want not in lines[lineno - 1]:
                out.append("%s：%s L%d 不含 %r" % (field, rel, lineno, want))
    return out


def delegation_receipt_check(ws):
    """M21 四判据（工件完备 / 数值背书＋单位归一 / authority 行内容 / 锚行 md5 漂移）→ (ok, detail)。

    判据单源＝本函数；`matrix_audit.py::m3_delegation_receipt_check`（:632）为薄封装转调本函数。
    历史轮次（无 budget.json 且轮次戳不晚于生效起点）追溯不适用 ⇒ 返回 ok=True 且 detail 显式写
    「未覆盖/未观测」（未观测 ≠ 阴性）。
    """
    import datetime
    ws = str(ws)
    problems = []
    notes = []                                  # 非不达标说明（历史豁免），不参与 ok 判定
    anchor_p = os.path.join(ws, M3_ANCHOR_REL)
    budget_p = os.path.join(ws, M3_BUDGET_REL)
    budget = None
    rules_src = None                            # 1.37.0b：declarations 判据行复用 ③ 的 rules-src 基准
    try:
        rules_src = os.path.join(_m3_repo_root(__file__), "workspace", "rules-src")
    except RuntimeError:
        rules_src = None                        # ③ 段会明示；② v2 背书此时按缺位处理不误判
    v2 = False
    if os.path.isfile(budget_p):
        try:
            with open(budget_p, encoding="utf-8") as fh:
                budget = json.load(fh)
        except (OSError, ValueError) as exc:
            problems.append("[M21] 工件完备：budget.json 不可解析（%s: %s）" % (type(exc).__name__, exc))
    v2 = isinstance(budget, dict) and budget.get("schema") == "dsh-budget/2"
    stamp = M3_ROUND_RE.search(os.path.basename(os.path.normpath(ws)))
    stamp = stamp.group(1) if stamp else None
    applicable = budget is not None or (stamp is not None and stamp > M3_EFFECTIVE_FROM.replace("-", ""))
    from_round = _m3_dig(budget, "effective.from_round") if budget is not None else None
    today = datetime.date.today().strftime("%Y%m%d")
    if isinstance(from_round, str) and from_round.replace("-", "") > (stamp or today):
        applicable = False
    if not applicable:
        return True, ("%s；[M21][未覆盖/未观测] 历史轮次（生效起点 %s；轮次戳 %s；budget.json %s）"
                      "⇒ M21 判据追溯不适用，不判 FAIL"
                      % (M3_COVERAGE_NOTE, M3_EFFECTIVE_FROM, stamp or "(无)",
                         "有" if budget else "无"))

    # ---- ① 工件完备 ----
    if budget is None:
        problems.append("[M21] 工件完备：budget.json 缺失（新轮次 ⇒ FAIL；件缺失 ⇒ 应生成：用现行 "
                        "init_workspace.py 初始化，或以 --resume 补齐）")
    else:
        miss = [k for k in M3_REQUIRED_FIELDS if _m3_dig(budget, k) is None]
        receipt = budget.get("receipt_required")
        if not (isinstance(receipt, list) and len(receipt) == 6):
            miss.append("receipt_required[6]")
        if not isinstance(budget.get("coverage_note"), str) or not budget.get("coverage_note"):
            miss.append("coverage_note")
        if v2:   # 1.37.0b：v2 件增 declarations 必查与 attempt_record 类型判
            decl = budget.get("declarations")
            if not (isinstance(decl, list) and decl):
                miss.append("declarations[]")
            else:
                bad_dcl = ["?%d" % i for i, d in enumerate(decl, 1)
                           if not (isinstance(d, dict) and isinstance(d.get("value"), int)
                                   and isinstance(d.get("unit"), str)
                                   and isinstance(d.get("field"), str)
                                   and isinstance(d.get("basis"), dict)
                                   and isinstance(d.get("rationale"), str) and d.get("rationale")
                                   and isinstance(d.get("approver"), str) and d.get("approver"))]
                if bad_dcl:
                    miss.append("declarations 六字段（第 %s 条）" % "/".join(bad_dcl))
            att = budget.get("attempt_record")
            if att is not None and not (isinstance(att, dict)
                                        and {"wave", "taxonomy", "attempts", "declared"} <= set(att)):
                miss.append("attempt_record 类型（null 或 {wave,taxonomy,attempts,declared}；%r）" % (att,))
        if miss:
            problems.append("[M21] 工件完备：budget.json 缺字段 %s" % "/".join(miss))

    # ---- ② 数值背书 ＋ 单位归一 ----
    if not os.path.isfile(anchor_p):
        problems.append("[M21] 工件完备：锚行工件缺失 %s（数值判据的输入）" % anchor_p)
    elif budget is not None:
        auth_fields = {e.get("field") for e in (budget.get("authority") or []) if isinstance(e, dict)}
        # 1.37.0b：单位归一优先读 declarations 映射；工件缺位 ⇒ 兼容回退硬编码表（stderr 旗标，非 exit1）
        if not _m3_unit_field_map(budget):
            print("[M21][unit-map][旗标] budget.json declarations[] 单位映射缺位（旧 schema 或 v2 缺件）"
                  "⇒ 单位归一回退硬编码表（兼容存量；仅旗标，非 exit1）", file=sys.stderr)
        unit_map = _m3_unit_field_map(budget)
        unit_map = unit_map if unit_map else M3_UNIT_FIELD
        with open(anchor_p, encoding="utf-8") as fh:
            anchor_text = fh.read()
        for num, unit in _m3_unit_numbers(anchor_text):
            field = unit_map.get(unit)
            if field is None:
                problems.append("[M21] 数值背书：锚行数值「%s %s」单位无归一档 ⇒ 工件无同值字段可背书"
                                "（应改规范指位，或把该数值落 budget.json）" % (num, unit))
                continue
            val = _m3_dig(budget, field)
            if val is None or float(val) != float(num):
                problems.append("[M21] 数值背书：锚行「%s %s」在 budget.json 无同值字段（%s=%r，期望 %s）"
                                % (num, unit, field, val, float(num)))
            elif field not in auth_fields:
                problems.append("[M21] 数值背书：字段 %s 无 authority[] 指位（数字缺规则侧出处）" % field)
            elif rules_src is not None:
                # 1.37.0b declarations 判据行：升级 PASS 须 declarations 背书齐
                d_ok, d_why = _m3_declaration_backing(budget, field, num, unit, rules_src)
                v2_cut = (stamp is None) or (stamp >= M3_V2_EFFECTIVE_FROM.replace("-", ""))
                if not d_ok and v2:
                    if v2_cut:
                        problems.append("[M21][declarations] 数值背书缺位：锚行「%s %s」（%s）"
                                        % (num, unit, d_why))
                    else:
                        notes.append("[M21][declarations][豁免] 轮次戳 %s 早于切分线 %s ⇒ declarations"
                                     "背书缺位不判 FAIL（<切分线=豁免）" % (stamp, M3_V2_EFFECTIVE_FROM))

    # ---- ③ 结构化 authority 行内容校验（相对 rules-src 解析被引路径）----
    if budget is not None and isinstance(budget.get("authority"), list):
        try:
            rules_src = os.path.join(_m3_repo_root(__file__), "workspace", "rules-src")
        except RuntimeError as exc:
            problems.append("[M21] authority：无法解析规则源基准（相对 rules-src 解析）：%s" % exc)
        else:
            problems.extend("[M21] authority：" + p
                            for p in _m3_authority_problems(budget["authority"], rules_src))

    # ---- ④ 锚行 md5 漂移（早于 M5 落地日 ⇒ 历史豁免）----
    anchor_applicable = (stamp is None) or (stamp >= M5_ANCHOR_EFFECTIVE_FROM.replace("-", ""))
    if not anchor_applicable:
        notes.append("[M5][未覆盖/未观测] 历史豁免：本工作区轮次戳 %s 早于 M5 锚行单源化生效起点 %s ⇒ "
                     "锚行由旧来源渲染，判据④（锚行 md5 漂移）不适用" % (stamp, M5_ANCHOR_EFFECTIVE_FROM))
    elif budget is not None and os.path.isfile(anchor_p):
        want = _m3_dig(budget, "anchor.md5")
        with open(anchor_p, "rb") as fh:
            got = hashlib.md5(fh.read()).hexdigest()
        if not isinstance(want, str) or want != got:
            problems.append("[M21] 锚行 md5：锚行工件 md5=%s ≠ budget.anchor.md5=%r"
                            "（锚行被改过 ⇒ 应重新初始化工作区，或用 init_workspace.py --refresh-anchor 刷新）" % (got, want))
        try:
            live = _m3_anchor_render_md5()
        except BaseException as exc:
            problems.append("[M21] 锚行 md5：无法取得当前唯一正文件渲染基准（%s: %s）" % (type(exc).__name__, exc))
        else:
            if isinstance(want, str) and live != want:
                problems.append("[M21] 锚行 md5：budget.anchor.md5=%s ≠ 当前唯一正文件渲染 md5=%s"
                                "（唯一正文件已变更而工件未同步 ⇒ 用 --refresh-anchor 刷新或重新初始化工作区）" % (want, live))

    if problems:
        return False, M3_COVERAGE_NOTE + "；" + "；".join(problems)
    ok_txt = ("四判据全过（工件完备／数值背书／authority 行内容／锚行 md5 未漂移）" if anchor_applicable
              else "三判据全过（工件完备／数值背书／authority 行内容）；判据④锚行 md5 按 M5 顺延历史豁免")
    return True, "%s；%s%s" % (M3_COVERAGE_NOTE, ok_txt,
                               ("；" + "；".join(notes)) if notes else "")


def exists_any(ws, patterns):
    for p in patterns:
        if glob.glob(os.path.join(ws, p)):
            return True
    return False


def find_any(ws, patterns):
    out = []
    for p in patterns:
        out.extend(glob.glob(os.path.join(ws, p)))
    return sorted(set(out))


def matrix_missing_detail(ws):
    """矩阵规范名缺失时的 detail：先报非规范名（legacy 下划线变体）实际路径，否则报规范名不存在。

    平台 gate pentest P3 的 required file 为 coverage-matrix.md（连字符·工作区根目录）；
    coverage_matrix.md / evidence/coverage_matrix.md 为非规范名——判 FAIL 并提示重命名，
    避免「两个硬校验工具互判对方缺件」以静默缺件形式出现。
    """
    legacy = [p for p in ("coverage_matrix.md", os.path.join("evidence", "coverage_matrix.md"))
              if os.path.isfile(os.path.join(ws, p))]
    if legacy:
        return "发现非规范名 %s，请重命名为 coverage-matrix.md（平台 gate P3 要求）" % "、".join(legacy)
    return "coverage-matrix.md 不存在（平台 gate P3 规范名：WORKSPACE_DIR 根目录）"


TODO_TOOL = os.path.join(os.path.dirname(os.path.abspath(__file__)), "todo_audit.py")
TODO_CARD_REL = "{WORKSPACE_DIR}/todo-card.md"


def todo_card_check(ws):
    """item10 待办卡硬判据（2026-09-14 用户裁定：未建/未销/格式漂移 ⇒ 收口 FAIL）。

    判据全部委派给常驻审计器 workspace\\tools\\todo_audit.py（其判据引自 rules-src
    `src-flow-pipeline` §9.1/§9.3/§9.4/§9.5），本函数只做「存在性 + `--final` 严格档」两件事：
      ① `{WORKSPACE_DIR}/todo-card.md` 不存在 ⇒ FAIL（§9.1：未落盘工件＝未建立待办＝收口差异）；
      ② `todo_audit.py --final` 退出码 ≠ 0 ⇒ FAIL（固定区 10 条齐/逐字 + 全 completed + 动态区清零）。
    不做 warn 降档：待办层是用户 2026-09-14 拍板的强制项。
    """
    card = os.path.join(ws, "todo-card.md")
    if not os.path.isfile(card):
        return False, ("未落盘工件：%s 不存在 —— §9.1 落盘条款／§9.5：未落盘工件＝未建立待办＝收口差异"
                       "（按未执行计入，判未收口）" % TODO_CARD_REL)
    if not os.path.isfile(TODO_TOOL):
        return False, "审计器缺失：%s（无法判定 ⇒ 按 FAIL 处理，不放宽判据）" % TODO_TOOL
    try:
        cp = subprocess.run([sys.executable, TODO_TOOL, ws, "--final"],
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            encoding="utf-8", errors="replace", timeout=180)
    except Exception as exc:  # 工具不可执行/超时：按 FAIL 处理
        return False, "审计器执行失败：%s: %s" % (type(exc).__name__, exc)
    tail = [l.strip() for l in (cp.stdout or "").splitlines() if l.strip()]
    reason = next((l for l in tail if l.startswith(("FAIL", "PASS"))), tail[-1] if tail else "(无输出)")
    return cp.returncode == 0, ("todo_audit.py --final 退出码 %d（0=PASS/1=FAIL/2=MISSING）；%s"
                                % (cp.returncode, reason[:200]))


def _gate_rows(ws):
    """解析 {ws}/gate-log.md 的门记录。无 gate-log.md 返回 None（本项不适用）。"""
    p = os.path.join(ws, "gate-log.md")
    if not os.path.isfile(p):
        return None
    rows = []
    for line in open(p, encoding="utf-8", errors="replace"):
        m = GATE_ROW_RE.match(line)
        if not m:
            continue
        try:
            t = datetime.fromisoformat(m.group(1).replace("Z", "+00:00"))
        except ValueError:
            continue
        rows.append({"t": t, "mode": m.group(2), "stage": m.group(3), "result": m.group(4).lower()})
    return rows


# ---- 归档收口（2026-09-17 归档规则缺陷事故；条目号 13；hard=True）----
# 事故：归档收口是必做动作，却**同时**从人工出口判据（src-flow-pipeline §9.1 第 8 条）与
# 机器门禁（本工具）缺席；两处「一致缺项」被误读为相互确认 ⇒ 收口被判完成。
# 判据来源＝src-archive §5 归档自检清单（DoD）；本函数只自动化其中**可机器判定**的子集。
ARCHIVE_SKILL_REL = os.path.join("rules-src", "skills", "src-archive", "SKILL.md")
ARCHIVE_EVIDENCE_DIR = "evidence"
ARCHIVE_FREE_EXPLORATION = os.path.join("evidence", "free_exploration.md")
ARCHIVE_SHOT_EXTS = (".png", ".jpg", ".jpeg", ".webp", ".gif")
ARCHIVE_REQ_PREFIX = "req_"
ARCHIVE_BLAST_NAMES = ("attempts.jsonl", "SUCCESS.json")
ARCHIVE_SHOT_HINT_RE = re.compile(r"login|登录|xss|idor|越权|unauth|未授权|后台|admin", re.I)


def archive_closeout_check(ws):
    """item13 归档硬项（判据取自 `src-archive` §5 归档自检清单）→ (ok, detail)。

    可机器判定的子集（§5 条目号）：
      ① 证据目录齐：`evidence/` 有实质取证内容——证据截图（登录框／登录后后台／XSS console／
         越权前后／未授权敏感页，整页＋URL 栏）或 `req_*.txt` 请求包；
      ② 自由探索留痕：`evidence/free_exploration.md` 在盘且非空（无发现也须写「无异常」）；
      ④ 报告链已跑完：`report.json` 与 `export/*.docx` 均在盘（与既有 item4 同源判据，此处只做归档侧复核）。
      §5 第 3／5／6／7／8／9 条（矩阵命名、export-session 已跑、凭据入库、成果页闭环、沉淀、脱敏抽查）
      需库回查或抽样判断，**不在此自动判定**，仍以人工逐条核对为准（本项只自动化可机器判定子集，
      不以子集通过冒充 §5 全绿）。
    **历史轮次豁免**：仅当工作区**既无** `evidence/` 目录、**又无**任何报告/报告链产物
    （`report.json`、`export/*.docx`、`findings/*.json`、`序号-漏洞名.md`）时，判为「归档流程未观测」
    ⇒ 不判 FAIL（避免把规则落地前、未进入收口阶段的旧轮次一律判红而失去信噪比）；
    一旦存在上述任一产物而归档取证缺失，即按硬缺项判 FAIL。
    """
    ev = os.path.join(ws, ARCHIVE_EVIDENCE_DIR)
    report_json = find_any(ws, ["report.json"])
    docx = find_any(ws, ["export/*.docx", "*.docx"])
    findings_json = find_any(ws, ["findings/*.json"])
    reports = [p for p in find_any(ws, ["reports/*.md", "*.md"])
               if REPORT_RE.match(os.path.basename(p))]
    engaged = bool(report_json or docx or findings_json or reports)

    if not os.path.isdir(ev) and not engaged:
        return True, ("[归档 未观测] 无 %s/ 且无任何报告链/报告产物（report.json、export/*.docx、"
                      "findings/*.json、序号-漏洞名.md 均无）⇒ 该轮未进入归档收口阶段，本项不判 FAIL"
                      "（未观测 ≠ 阴性；判据＝src-archive §5 可机器判定子集）"
                      % ARCHIVE_EVIDENCE_DIR)

    problems = []
    if not os.path.isdir(ev):
        problems.append("[归档§5-①] 证据目录缺失：%s/ 不存在（归档取证未落盘）" % ARCHIVE_EVIDENCE_DIR)
    else:
        shots, reqs, blasts = [], [], []
        for dp, dn, fn in os.walk(ev):
            dn[:] = [d for d in dn if d not in (".git", "__pycache__")]
            for f in fn:
                low = f.lower()
                if low.endswith(ARCHIVE_SHOT_EXTS):
                    shots.append(f)
                elif f.startswith(ARCHIVE_REQ_PREFIX) and low.endswith(".txt"):
                    reqs.append(f)
                elif f in ARCHIVE_BLAST_NAMES:
                    blasts.append(f)
        if not shots and not reqs:
            problems.append("[归档§5-①] %s/ 下既无证据截图（%s）也无 req_*.txt 请求包 ⇒ 取证内容缺失"
                            % (ARCHIVE_EVIDENCE_DIR, "/".join(ARCHIVE_SHOT_EXTS)))
        else:
            hinted = [s for s in shots if ARCHIVE_SHOT_HINT_RE.search(s)]
            if shots and not hinted:
                problems.append("[归档§5-①] 证据截图 %d 张但文件名均无场景提示（应含 登录框／登录后后台／"
                                "XSS console／越权前后／未授权敏感页 之一）⇒ 场景覆盖不可机器确认"
                                % len(shots))
        _ = blasts                                  # 爆破证据为「如适用」，不单独判缺

    fe = os.path.join(ws, ARCHIVE_FREE_EXPLORATION)
    if not (os.path.isfile(fe) and os.path.getsize(fe) > 0):
        problems.append("[归档§5-②] 自由探索留痕缺失或为空：%s（无发现也须写「无异常」）"
                        % ARCHIVE_FREE_EXPLORATION.replace(os.sep, "/"))

    if not report_json or not docx:
        problems.append("[归档§5-④] 报告链未跑完：report.json=%d，export/*.docx=%d（未产出 docx ＝ 未收口）"
                        % (len(report_json), len(docx)))

    if problems:
        return False, ("归档收口缺失 ⇒ 硬缺项（判据＝src-archive §5 可机器判定子集；"
                       "口径：`src-flow-pipeline` §9.1 第 8 条出口判据含「归档收口（src-archive §5 自检全绿）」，"
                       "未做 ⇒ 登记为收口差异、判未收口）；" + "；".join(problems))
    return True, ("归档收口就位（src-archive §5 可机器判定子集）：%s/ 截图 %d 张、req_*.txt %d 个；"
                  "%s 在盘；report.json + export/*.docx 在盘。§5 第 3／5／6／7／8／9 条需库回查或抽样，"
                  "仍以人工逐条核对为准（本项不冒充 §5 全绿）"
                  % (ARCHIVE_EVIDENCE_DIR, len([f for f in os.listdir(ev) if f.lower().endswith(ARCHIVE_SHOT_EXTS)]),
                     len([f for f in os.listdir(ev) if f.startswith(ARCHIVE_REQ_PREFIX)]),
                     ARCHIVE_FREE_EXPLORATION.replace(os.sep, "/")))


# ---- item14 阴性≠已测（规则 4，2026-09-18 业主确认）----
# 「未排除面」表述词：tested-clear 的格若同格 reason 出现这些词 ⇒ 该格其实没测干净，FAIL。
NEG_EXCLUSION_WORDS = (
    "未排除", "未测", "未穷尽", "未覆盖", "尚未测试", "没试", "未尝试", "未验证",
)
# 只认「终态是 tested-clear」的格；格行形如 `| category/item | tested-clear | reason |`
MATRIX_STATE_CLEAR = "tested-clear"


def _matrix_grid_rows(ws):
    """扫覆盖矩阵里的格子行 → [(行号, 格子, 终态, reason原文)]。

    口径：表格行 ≥3 列、第 2 列取值 ∈ 四态+partial（大小写不敏感）时，认定为**终态格行**；
    表头行与分隔行天然不满足（第 2 列不是态名）。矩阵文件缺省 `coverage-matrix.md`
    （连字符规范名），下划线变体一并扫（否则会漏判——item5 已把非规范名判红）。
    """
    cands = [os.path.join(ws, "coverage-matrix.md"),
             os.path.join(ws, "coverage_matrix.md"),
             os.path.join(ws, "evidence", "coverage_matrix.md")]
    states = (MATRIX_STATE_CLEAR, "tested-found", "na", "budget-stop", "partial")
    rows = []
    for p in cands:
        if not os.path.isfile(p):
            continue
        with open(p, encoding="utf-8", errors="replace") as fh:
            for i, ln in enumerate(fh.read().split("\n"), 1):
                s = ln.strip()
                if not s.startswith("|"):
                    continue
                cells = [c.strip() for c in s.strip("|").split("|")]
                if len(cells) < 3:
                    continue
                if cells[1].lower() not in states:
                    continue
                rows.append((p, i, cells[0], cells[1].lower(), "|".join(cells[2:])))
    return rows


def negative_is_not_tested_check(ws):
    """item14 阴性≠已测（规则 4）→ (ok, detail, unobserved)。

    判据（`src-flow-pipeline` §11 门禁一；条款＝`s4-common` §6「阴性≠已测」/ §8 规则 4（阴性≠已测））：
    矩阵里标 `tested-clear` 的格子，若**同格 reason 出现「未排除/未测/未穷尽」等表述** ⇒ **FAIL**。
    理由：列得出未排除面就只能标 `partial`（部分测过）并把未排除项写成待办；
    `tested-clear` 的语义是「这个面上该试的都试完了」——两者不可兼得。
    未观测：无矩阵文件 ⇒ 本项**不判 FAIL**但记 `unobserved=True`（未观测 ≠ 阴性）；
    未观测项须在报告的「未观测」登记段逐条列明原因，由 item16 判（说不出为什么没观测 ⇒ FAIL）。
    """
    rows = _matrix_grid_rows(ws)
    if not rows:
        return True, ("[阴性≠已测 未观测] 未找到覆盖矩阵（coverage-matrix.md / coverage_matrix.md / "
                      "evidence/coverage_matrix.md 均无，或其中无终态格行）⇒ 本项不判 FAIL，"
                      "但记「未观测」并须在报告逐条列明原因（未观测 ≠ 阴性；"
                      "判据＝src-flow-pipeline §11 门禁一 / s4-common §8 规则 4（阴性≠已测））"), True
    clear_rows = [r for r in rows if r[3] == MATRIX_STATE_CLEAR]
    offenders = []
    for p, ln, grid, _st, reason in clear_rows:
        hit = [w for w in NEG_EXCLUSION_WORDS if w in reason]
        if hit:
            offenders.append("%s:%d 格「%s」标 tested-clear 但 reason 含「%s」"
                             % (os.path.basename(p), ln, grid, "/".join(hit)))
    if offenders:
        return False, ("阴性≠已测 ⇒ 硬缺项（列得出未排除面就只能标 partial，未排除项须写成待办；"
                       "判据＝src-flow-pipeline §11 门禁一 / s4-common §8 规则 4（阴性≠已测））；"
                       + "；".join(offenders[:8])), False
    return True, ("阴性≠已测通过：终态格 %d 行，其中 tested-clear %d 行，reason 命中未排除面表述 0 处"
                  "（判据＝src-flow-pipeline §11 门禁一）" % (len(rows), len(clear_rows))), False


# ---- item15 产物归属与删除纪律（方案 B，2026-09-18 业主确认）----
DELETION_BASELINE = "_session_baseline.json"
DELETION_CREATED = "_session_created.json"
# 共享载体：只增不删（规则本体的三条载体路径；含两库根）
DELETION_SHARED_MARKERS = (
    os.path.normcase(r"\workspace\rules-src"),
    os.path.normcase(r"\.dsh\.agent-presets"),
    os.path.normcase(r"\dsh-redteam-model"),
)


def _is_shared_carrier(path, ws):
    """路径是否落在共享载体内（rules-src / .agent-presets / 两库根）。"""
    np = os.path.normcase(os.path.abspath(path))
    nws = os.path.normcase(os.path.abspath(ws))
    if np.startswith(nws + os.sep) and os.path.normcase(os.sep + os.path.relpath(np, nws)).startswith(
            os.path.normcase(os.sep + "rules-src")):
        return True
    return any(m in np for m in DELETION_SHARED_MARKERS)


def _load_json_list(path):
    with open(path, encoding="utf-8", errors="replace") as fh:
        return json.load(fh)


def deletion_ownership_check(ws):
    """item15 产物归属与删除纪律（方案 B）→ (ok, detail, unobserved)。

    判据（`src-flow-pipeline` §10/§11 门禁二；条款＝`src-archive` §5 第 11 条）：
      ① 与开工基线 `_session_baseline.json`（文件清单+大小+sha256）对拍：
         **消失的文件必须能在自建清单 `_session_created.json` 里找到，否则 FAIL**；
      ② **共享载体（rules-src / ~\\.dsh\\.agent-presets / 两库）出现任何删除 ⇒ FAIL**。
    未观测：基线文件缺失 ⇒ 本项**不判 FAIL**但记 `unobserved=True`（未观测 ≠ 阴性）；
    未观测项须在报告的「未观测」登记段逐条列明原因，由 item16 判。
    但基线在盘时，**删了基线里记过、又不在自建清单里的文件**一律硬缺项。
    """
    base_p = os.path.join(ws, DELETION_BASELINE)
    created_p = os.path.join(ws, DELETION_CREATED)
    if not os.path.isfile(base_p):
        return True, ("[删除纪律 未观测] 无开工基线 %s ⇒ 本项不判 FAIL，但记「未观测」"
                      "并须在报告逐条列明原因（未观测 ≠ 阴性；"
                      "判据＝src-flow-pipeline §11 门禁二 / src-archive §5 第 11 条）"
                      % DELETION_BASELINE), True

    try:
        baseline = _load_json_list(base_p)
    except (ValueError, OSError) as exc:
        return False, ("删除纪律 ⇒ 硬缺项：基线 %s 不可解析（%s）——基线必须是文件清单 JSON"
                       % (DELETION_BASELINE, exc)), False
    files = baseline.get("files", baseline) if isinstance(baseline, dict) else baseline
    if isinstance(files, dict):
        base_items = list(files.items())
    elif isinstance(files, list):
        base_items = []
        for e in files:
            if isinstance(e, dict):
                base_items.append((e.get("path") or e.get("rel") or "", e))
            else:
                base_items.append((str(e), {}))
    else:
        return False, ("删除纪律 ⇒ 硬缺项：基线 %s 结构不可识别（既非 dict 也非 list）" % DELETION_BASELINE), False

    created = set()
    if os.path.isfile(created_p):
        try:
            cl = _load_json_list(created_p)
        except (ValueError, OSError) as exc:
            return False, ("删除纪律 ⇒ 硬缺项：自建清单 %s 不可解析（%s）" % (DELETION_CREATED, exc)), False
        cl_files = cl.get("files", cl) if isinstance(cl, dict) else cl
        if isinstance(cl_files, dict):
            created = {os.path.normcase(os.path.abspath(k if os.path.isabs(k) else os.path.join(ws, k)))
                       for k in cl_files}
        else:
            for e in cl_files or []:
                rel = e.get("path") if isinstance(e, dict) else str(e)
                if rel:
                    created.add(os.path.normcase(os.path.abspath(
                        rel if os.path.isabs(rel) else os.path.join(ws, rel))))

    missing, shared_gone = [], []
    for rel, meta in base_items:
        if not rel:
            continue
        ap = os.path.abspath(rel if os.path.isabs(rel) else os.path.join(ws, rel))
        if os.path.exists(ap):
            continue
        why = "不在自建清单 %s" % DELETION_CREATED
        if os.path.normcase(ap) in created:
            continue                                     # 自建产物，删得合法
        if _is_shared_carrier(ap, ws):
            shared_gone.append("%s（共享载体）" % rel)
        else:
            missing.append("%s（%s）" % (rel, why))

    if shared_gone or missing:
        parts = []
        if shared_gone:
            parts.append("共享载体出现删除 %d 项：%s" % (len(shared_gone), "、".join(shared_gone[:6])))
        if missing:
            parts.append("文件消失且不在自建清单 %d 项：%s" % (len(missing), "、".join(missing[:6])))
        return False, ("删除归属 ⇒ 硬缺项（只能删自己写的；既有文件只可追加；共享载体只增不删；"
                       "豁免须业主点名+清单留痕——判据＝src-flow-pipeline §11 门禁二）；" + "；".join(parts)), False

    ren = 0
    for rel, meta in base_items:
        if not rel:
            continue
        ap = os.path.abspath(rel if os.path.isabs(rel) else os.path.join(ws, rel))
        want = (meta or {}).get("sha256") if isinstance(meta, dict) else None
        if not want or not os.path.isfile(ap):
            continue
        h = hashlib.sha256()
        with open(ap, "rb") as fh:
            for chunk in iter(lambda: fh.read(1 << 16), b""):
                h.update(chunk)
        if h.hexdigest() != want:
            ren += 1
    return True, ("删除纪律通过：基线 %d 项，消失 0 项，共享载体删除 0 项"
                  "（内容变更 %d 项——只可追加，改写须在报告写明；判据＝src-flow-pipeline §11 门禁二）"
                  % (len(base_items), ren)), False


# ---- item16 未观测登记（未观测 ≠ PASS，2026-09-18 业主裁定；1.18.1 加固）----
# 报告里「未观测」登记段的段头词：任一行含这些词即视为登记段起点。
UNOBSERVED_HEAD_WORDS = ("未观测登记", "未观测项", "未覆盖登记", "未观测说明")
# 判「这条登记确实给了原因」：行内出现因果/缘由表述或分隔符后的非空内容。
UNOBSERVED_CAUSE_WORDS = (
    "因为", "原因", "未开工", "尚未开工", "没有矩阵", "无矩阵", "未跑", "未建",
    "无基线", "缺基线", "历史轮次", "不适用", "无留痕", "未留痕", "未初始化",
    "既无", "本轮无", "无需", "跳过", "轮次早于", "生效起点",
)
# 判「这行只是空壳/占位」——登记段里这些行不算有效条目。
UNOBSERVED_EMPTY_TOKENS = ("", "-", "—", "无", "N/A", "n/a", "NA", "（无）", "(无)", "待补", "TBD")


def _report_texts(ws):
    """收口报告候选正文 → [(路径, 全文)]。

    候选＝收口报告（reports/*.md）＋工作区根 *.md 里的报告档名（与 main() 的
    REPORT_RE 口径同源，避免两处判据漂移）。找不到任何报告 ⇒ 返回空列表。
    """
    cands = find_any(ws, ["reports/*.md", "*.md"])
    out = []
    for p in sorted(set(cands)):
        if not REPORT_RE.match(os.path.basename(p)):
            continue
        try:
            with open(p, encoding="utf-8", errors="replace") as fh:
                out.append((p, fh.read()))
        except OSError:
            continue
    return out


def coverage_arith_consistency_check(ws, cm_path):
    """item17 覆盖声明 M/N 与 matrix_audit.py 实测一致（Q2 裁定，2026-09-18 业主）→ (ok, detail, unobserved)。

    判据（业主 Q2 裁定原文）：
      · **M/N 以 `matrix_audit.py` 的输出为准**（该工具实算 M=矩阵行数 / N=已终态格数）；
      · `coverage-matrix.md` 里的人写声明**只允许三种字面之一**——`M/N`（工具实测值）、
        `46/28` 形态（工具实测值的字面量）、或**引用 matrix_audit 输出的一行**；
      · 声明中的 M/N 与工具输出**不一致 ⇒ FAIL、rc=1**；
      · 清单解析出的模块数（如 18）属「action 清单」工件，**与矩阵 M 不是同一分母，不允混写**。

    事故：`item7` 只验「覆盖：M/N」**字样**（正则 `\\d+/\\d+` 即过）、**不验数字** ⇒
    案例 `cgcc-zhengshuchaxun_20260918_020116` 同一工件并存 **25 / 28 / 18 / 46** 四个数，
    门禁一个都不拦（25=人头声明、28=类型格声明、18=清单解析、46=矩阵行数）。

    未观测：矩阵不存在 ⇒ 返回 unobserved=True（不判 FAIL，走 item16 登记口径）。
    """
    if not os.path.isfile(cm_path):
        return False, matrix_missing_detail(ws), True
    audit = os.path.join(os.path.dirname(os.path.abspath(__file__)), "matrix_audit.py")
    if not os.path.isfile(audit):
        return False, "matrix_audit.py 不存在：%s（M/N 唯一定义处缺失）" % audit, False
    try:
        proc = subprocess.run(
            [sys.executable, "-B", audit, ws, "-q", "--semantic", "off"],
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=180)
    except Exception as exc:  # 工具不可用 ⇒ 未观测，不静默判 PASS
        return False, "matrix_audit.py 调用失败（%s）⇒ M/N 无法核对（未观测）" % exc, True
    out = (proc.stdout or "") + (proc.stderr or "")
    m = re.search(r"M\s*=\s*(\d+)\s*行\s*/\s*N\s*=\s*(\d+)\s*终态", out)
    if not m:
        return False, ("matrix_audit.py 输出未含 `M=<n> 行 / N=<n> 终态` 形态 ⇒ 无法核对（未观测）；"
                       "输出首行：%s" % out.strip().splitlines()[0][:120] if out.strip() else "（空输出）"), True
    tool_m, tool_n = m.group(1), m.group(2)
    txt = open(cm_path, encoding="utf-8", errors="replace").read()
    # 逐行取声明：允许两种合法形态——
    #   ①声明行本身写工具实测值（`覆盖：47/28`）；
    #   ②声明行本身显式引用工具输出（同**行**出现 `matrix_audit`）。
    # **不得**用「文件任意处提到 matrix_audit」当豁免（那样任何矩阵只要提一次工具名就恒过——
    # 本 check 初版即踩此坑，对 26/26 vs 47/28 误判为 PASS；改为逐行判定 + 断言 26/26 必 FAIL）。
    decls = []
    for lineno, line in enumerate(txt.splitlines(), 1):
        for hit in COVERAGE_ARITH_RE.finditer(line):
            decls.append((lineno, hit.group(0), line))
    if not decls:
        return False, "覆盖矩阵无「覆盖：M/N」算术对账行（item7 同源）", False
    bad = []
    for lineno, decl, line in decls:
        stand = re.search(r"覆盖[：:]\s*(\d+)\s*/\s*(\d+)", decl)
        if stand and stand.group(1) == tool_m and stand.group(2) == tool_n:
            continue  # 形态①：声明值 == 工具实测值
        # 形态②：声明行**取工具输出为值**——须满足「同一行出现 matrix_audit **且**同一行出现工具实测的两个数字」。
        # 仅提工具名（如 L3 那句「matrix_audit.py 差集 = 0 项」）**不构成**引用值，否则任何矩阵提一次工具名即恒过。
        if "matrix_audit" in line and tool_m in line and tool_n in line:
            continue
        bad.append("L%d %s" % (lineno, decl))
    if bad:
        return False, ("覆盖声明与 matrix_audit.py 实测不一致：声明 %s / 工具实测 M=%s N=%s "
                       "（Q2：M/N 以工具输出为准；清单解析出的模块数不是矩阵分母、不允混写；"
                       "豁免仅限「声明值 == 实测值」或「声明行同时含工具名与实测两数（即取工具输出为值）」）"
                       % ("、".join(bad[:3]), tool_m, tool_n)), False
    return True, "覆盖声明 M=%s N=%s 与 matrix_audit.py 实测一致（声明 %d 行）" % (tool_m, tool_n, len(decls)), False


# ---- item17/18 表行与三来源判据（1.24.0 F3-2/F3-4 加固；判据单源＝本件 action_list_denominator_check，matrix_audit.py:1518 为薄封装转调）----
# 表行判据（1.24.0 F3-2）：≥4 列且首列非空——4 个内容格×5 个竖线，首列有序号或控制器名均认
# （正文「控制器｜action｜是否已测｜结论」两态兼容；旧判据「首列数字」自本版回收）。
# 判据单源＝本件 action_list_denominator_check（:1324）；matrix_audit.py:1518 为薄封装转调。
ACTION_TABLE_ROW_PIPES = 5
ACTION_TABLE_ROW_RE = re.compile(r"\|\s*[^|\s][^|]*\|")


def is_action_table_row(ln):
    """表行＝≥4 列且首列非空（1.24.0 F3-2：自「首列数字」判据对齐正文四列形态）。"""
    return ln.count("|") >= ACTION_TABLE_ROW_PIPES and bool(ACTION_TABLE_ROW_RE.match(ln))


# 三来源合并声明词表（1.24.0 F3-4）：「三来源／三路合并／三源合并」三形态任一即认——
# 仍要求三来源合并语义存在（词表封闭约束，不放宽为任意文本）；词表单源＝本件 THREE_SOURCE_PHRASES（:1316），matrix_audit.py M20 经 :1518 薄封装转调本件。
THREE_SOURCE_PHRASES = ("三来源", "三路合并", "三源合并")


def has_three_source(txt):
    """三来源合并声明三形态判定（1.24.0 F3-4）。"""
    return any(w in txt for w in THREE_SOURCE_PHRASES)


def action_list_denominator_check(ws, cm_path):
    """item18 机制 1（2026-09-18 业主拍板）：action 清单缺失 / 声明 M 与 matrix_audit 实测不一致 ⇒ FAIL。

    判据（`s4-common` §8 M20 唯一口径；本处只实现机器可判定子集）：
      · 认证后台 **action 全量清单件**（三来源合并件：页面内嵌 JS `$.ajax url`/form `action`
        /form `action`
        ＋ 响应解剖 ＋ 框架外推）在盘——`evidence/`（及工作区根）中文名含 `action` 的 .md
        且正文含「三来源/三路合并/三源合并」之一（1.24.0 F3-4 三形态任一）合并声明；
        **缺失 ⇒ FAIL、rc=1**；
      · 逐行形态（控制器｜action｜是否已测｜结论）的表行数随行计数进 detail（多匹配对账，
        不做语义裁断；表行判据 1.24.0 F3-2＝≥4 列且首列非空，首列序号/控制器名均认）；
      · 「声明 M 与 matrix_audit.py 实测一致」复用 item17 同源判定——不一致 ⇒ FAIL（同一事实
        由 item17/item18 两条判据钉住）；矩阵缺失 ⇒ 未观测（不判 FAIL，走 item16 口径）。
    """
    lists = []
    for p in sorted(set(glob.glob(os.path.join(ws, "evidence", "*.md"))
                        + glob.glob(os.path.join(ws, "*.md")))):
        name = os.path.basename(p).lower()
        if "action" not in name:
            continue
        try:
            txt = open(p, encoding="utf-8", errors="replace").read()
        except OSError:
            continue
        if has_three_source(txt):
            rows = [ln for ln in txt.splitlines() if is_action_table_row(ln)]
            lists.append((p, rows))
    if not lists:
        return False, ("action 全量清单缺失（机制 1 分母件：evidence/action_inventory_*.md，"
                       "三来源合并——内嵌 JS $.ajax url / 响应解剖 / 框架外推；"
                       "清单没抄成，不许按它开测；口径唯一处＝rules.md 后台测试流程纪律机制 1 条）"), False
    empty = [os.path.relpath(p, ws) for p, rows in lists if not rows]
    if empty:
        return False, ("action 清单已抄但 0 行（%s）：正文仅三来源声明、无逐行 action 表行"
                       "（控制器｜action｜是否已测｜结论）——清单没抄成，不许按它开测" % "、".join(empty)), False
    parts = ["%s（action 表行 %d）" % (os.path.relpath(p, ws), len(rows)) for p, rows in lists]
    if not os.path.isfile(cm_path):
        return True, ("action 清单在盘：%s；覆盖矩阵缺失 ⇒ M/N 声明一致性与 item17 同源返 unobserved（未判 FAIL）"
                      % ("；".join(parts[:2]))), True
    ar_ok, ar_detail, ar_unobs = coverage_arith_consistency_check(ws, cm_path)
    if ar_unobs:
        return True, "action 清单在盘：%s；矩阵缺失 ⇒ M/N 一致性未观测（未判 FAIL）" % ("；".join(parts[:2])), True
    if not ar_ok:
        return False, "action 清单在盘（%s）；声明 M 与 matrix_audit.py 实测不一致：%s" % (
            "；".join(parts[:2]), ar_detail), False
    return True, ("action 清单在盘（%s）；声明 M N 与 matrix_audit.py 实测一致（item17 同源复判）"
                  % ("；".join(parts[:2]))), False


# ---- item19 运行时双通道产物（运行时双通道，1.21.0 业主拍板：两通道强制＋合并去重）----
# 通道① peek-api capture 产物文件名（evidence/ 下任一在盘即算通道①产物在盘）。
RUNTIME_CAPTURE_FILES = ("endpoints.json", "capture.md")
# 两通道产物合并去重件（单一运行时端点视图）。
RUNTIME_INVENTORY_FILE = "runtime_api_inventory.md"
# 豁免判据：「运行时」＋独立词「na」（大小写不敏感、两侧非字母数字，防吞 navigation/name 类词）＋成因文字。
RUNTIME_NA_RE = re.compile(r"(?i)(?<![a-z0-9_])na(?![a-z0-9_])")
# 成因文字词表＝独立封闭窄表（1.22.0 拍板 F6a）：纯静态成因＋工具不可用/工具故障（承接 F10 后半）。
# 「跳过/历史轮次/时间不足/不适用」等 item16 宽表词不再构成 item19 豁免；
# UNOBSERVED_CAUSE_WORDS 本身不动，item16 继续用。
RUNTIME_NA_CAUSE_WORDS = (
    "纯静态站", "无前端动态面", "无 XHR", "无 fetch", "无网络请求", "无 JS 执行",
    "工具不可用", "工具故障",
)


def runtime_channel_evidence_check(ws):
    """item19 运行时双通道产物（1.21.0 业主拍板）→ (ok, detail, unobserved)。

    判据（规则载体＝s2-info-collection §4「运行时抓包专线」必做判据 / §9 出口，运行时双通道 1.21.0）：
      · `evidence/` 下存在运行时产物（`endpoints.json` / `CAPTURE.md` 任一——顶层或 `evidence/*/`
        一层子目录皆认（1.22.0 F4a），或合并去重件 `runtime_api_inventory.md`——仅顶层）⇒ PASS；
      · 无运行时产物但登记了豁免（豁免行/注记含「运行时」与「na」且带成因文字——承载面收窄＝
        evidence/ 下 .md（s2_inventory 或出口注记；不扫 reports/与根目录，防规则原文引用误判））
        ⇒ PASS（detail 引用登记原文；裸 na 不合格）；
      · 两者皆无 ⇒ FAIL、rc=1（fail 明细给 `channels: capture×N browser×M` 结构化句——
        capture 计通道①产物文件、browser 计 evidence/ 下文件名含 console 的 src-browser 留痕）；
      · 底层工件缺失到无法判定（evidence/ 目录不存在且覆盖矩阵、开工基线也缺）⇒ 沿 item16 口径
        返回 unobserved=True（ok=True：未观测不计硬缺项，[未覆盖] 单列＋须报告登记原因），不误伤。
    """
    ev_dir = os.path.join(ws, "evidence")
    cm_path = os.path.join(ws, "coverage-matrix.md")
    baseline_path = os.path.join(ws, "_session_baseline.json")
    if (not os.path.isdir(ev_dir) and not os.path.isfile(cm_path)
            and not os.path.isfile(baseline_path)):
        return True, ("evidence/ 目录、覆盖矩阵、开工基线均缺 ⇒ 工作区未开工形态，运行时产物无从观测"
                      "（沿 item16 口径记未观测：未观测 ≠ 阴性、更 ≠ PASS，须在报告「未观测」登记段列明原因）"), True

    capture_hits, inventory_hits, browser_hits = [], [], []
    variant_hits = []  # 1.24.0 F3-3：非标准名产物——只进 detail 提示（不判通道、不构成 PASS）。
    if os.path.isdir(ev_dir):
        for fn in sorted(os.listdir(ev_dir)):
            p = os.path.join(ev_dir, fn)
            if os.path.isdir(p):
                # 1.22.0 F4a：evidence/*/ 一层容错——endpoints.json/capture.md 落子目录也认
                # （playbook 范例 output 落 evidence 子目录的历史轮次产物不再误判 capture×0）；
                # 合并件 runtime_api_inventory.md 仍只认顶层（单一运行时端点视图规范落点）。
                for sfn in sorted(os.listdir(p)):
                    sp = os.path.join(p, sfn)
                    sl = sfn.lower()
                    if os.path.isfile(sp) and sl in RUNTIME_CAPTURE_FILES:
                        capture_hits.append("%s/%s" % (fn, sfn))
                    elif os.path.isfile(sp) and ("endpoints" in sl or "capture" in sl):
                        # 1.24.0 F3-3：capture 语义变体（capture_api/captures_* 等）落 json/md
                        # 但不在标准名集合 ⇒ 不进 capture_hits、不构成 PASS，仅 detail 提示。
                        variant_hits.append("%s/%s" % (fn, sfn))
                continue
            if not os.path.isfile(p):
                continue
            low = fn.lower()
            if low == RUNTIME_INVENTORY_FILE:
                inventory_hits.append(fn)
            elif low in RUNTIME_CAPTURE_FILES:
                capture_hits.append(fn)
            elif "endpoints" in low or "capture" in low:
                # 1.24.0 F3-3：非标准名产物（名含 endpoints/capture 但不在标准名集合）只进提示通路。
                variant_hits.append(fn)
            if "console" in low:
                browser_hits.append(fn)

    if capture_hits or inventory_hits:
        parts = []
        if capture_hits:
            parts.append("通道① capture 产物：%s" % "、".join(capture_hits))
        if inventory_hits:
            parts.append("合并去重件：%s" % "、".join(inventory_hits))
        if browser_hits:
            parts.append("通道② src-browser 留痕（文件名含 console）：%s" % "、".join(browser_hits[:3]))
        else:
            parts.append("通道② src-browser 留痕：evidence/ 文件名未见 console 标记"
                         "（本项只对产物存在性做机器判定，通道②执行痕迹以 s2_inventory/出口注记人工核对为准）")
        detail = ("运行时产物存在性子集命中（%s）；通道齐备性以人工复核 s2-info-collection §4/§9 为准"
                  % "；".join(parts))
        if variant_hits:
            detail += "；非标准名产物（不判通道，人工核对）：%s" % "、".join(variant_hits)
        return True, detail, False

    exempt_hits = []
    # 承载面收窄＝evidence/*.md（规则文本指定落点＝s2_inventory 或出口注记，均在 evidence/）。
    # 不扫 reports/ 与根目录 *.md——报告/任意 md 引用规则原文（「运行时…na…纯静态」三要素齐）会造成豁免误判。
    for p in sorted(set(find_any(ws, ["evidence/*.md"]))):
        try:
            txt = open(p, encoding="utf-8", errors="replace").read()
        except OSError:
            continue
        for lineno, line in enumerate(txt.splitlines(), 1):
            if ("运行时" in line and RUNTIME_NA_RE.search(line)
                    and any(w in line for w in RUNTIME_NA_CAUSE_WORDS)):
                exempt_hits.append("%s L%d：%s" % (os.path.relpath(p, ws), lineno, line.strip()[:80]))
    if exempt_hits:
        detail = ("无运行时产物但登记了豁免（豁免行含「运行时」+「na」+成因文字）：%s"
                  % "；".join(exempt_hits[:2]))
        if variant_hits:
            detail += "；非标准名产物（不判通道，人工核对）：%s" % "、".join(variant_hits)
        return True, detail, False

    detail = ("运行时双通道产物缺失 ⇒ 硬缺项（channels: capture×%d browser×%d；"
                  "evidence/ 下无 endpoints.json/CAPTURE.md/runtime_api_inventory.md，"
                  "且无「运行时+na+成因」豁免登记——两通道必做＋合并去重件＝s2-info-collection §4/§9，"
                  "运行时双通道 1.21.0）" % (len(capture_hits), len(browser_hits)))
    if variant_hits:
        detail += ("；非标准名产物（不判通道，人工核对）：%s"
                   % "、".join(variant_hits))
    return False, detail, False


# ---- item20 扩展面补充侦察存在性（P3.10-4，1.23.0 业主拍板）----
# 触发＝「文件名含 action 且正文含三来源合并声明的 md 清单件（含 action_inventory_*）」在盘
# （evidence/ 或工作区根；1.24.0 F3-1 降宽：与 item17/18 清单认定同宽（名字＋has_three_source 双条件），
# 同清单换名不再漏触发；只名字含 action 的任意笔记不触发——防无关 md 误触硬项）。
# （机制 1 清单件在盘 ⇒ 后台扩展已发生）。
# 补侦察豁免成因沿 item19 窄表 RUNTIME_NA_CAUSE_WORDS（不扩权）；豁免扫描仍限 evidence/*.md
# （1.21.0 收窄承袭——不引用规则原文作豁免源，不扫 reports/ 与根目录）。
def extension_recon_supplement_check(ws):
    """item20 扩展面补充侦察存在性（P3.10-4，1.23.0 业主拍板）→ (ok, detail, unobserved)。

    判据（规则载体＝rules.md P3.10-4「扩展面补充侦察」）：
      · 触发＝「evidence/ 或工作区根 中文件名含 action 且正文含三来源合并声明的 .md 清单件（含 action_inventory_*）」在盘
        （1.24.0 F3-1：与 item17/18 清单认定同宽——名字＋内容双条件；机制 1 清单件在盘
        ⇒ 后台扩展已发生）；detail 列出触发件名；
      · 无触发 ⇒ (True, "未触发（无 action_inventory_*.md，无后台扩展）", True)——unobserved 单列，
        不挡收口（未观测 ≠ 阴性，与 item19 未开工口径同构）；
      · 有触发 ⇒ 任一满足即 PASS，否则 FAIL「补侦察未做：js_recon×N runtime_capture×M 登记行×K params×P」：
        a) 运行时产物在盘：evidence/ 顶层或一层子目录（=`evidence/*/`，含 ③ 登录态落盘
           `evidence/<后台标识>/` 的 auth 背景）存在 endpoints.json / capture.md 任一（1.22.0 F4a
           容错承袭）⇒ PASS（detail 逐件指位）；
        b) s2_inventory/exit_notes 等 evidence/*.md 中含「后台」的逐形态登记行（capture/browser/na
           字样，na 为独立词）——③ 的回填动作在盘 ⇒ PASS；
        c) 豁免行：evidence/*.md 中含「运行时」或「补充侦察」＋独立 na＋窄表成因词
           （RUNTIME_NA_CAUSE_WORDS——工具故障可豁免，裸 na 不合格）⇒ PASS；
        d) params 通路（1.25.0 F1-3）：evidence/params_inventory_*.md 在盘（glob，仅 evidence/
           顶层——P3.10-4 ⑥产物定盘位置；≥1 命中即 PASS，detail 列件名）。
    ②-④/⑥产物不进矩阵分母（P3.10-4 边界），本项只做**存在性**机器判定；齐备性与逐形态完整性
    以人工复核 s2-info-collection §4/§9 与 rules.md P3.10-4 为准。「非后台类面的触发由
    P3.10-1b 评估记录承载，机器判据仅覆盖后台类」——本项不扩展触发条件（仍 action 清单判定）。
    """
    ev_dir = os.path.join(ws, "evidence")
    # 触发收集（1.24.0 F3-1，复核修正）：与 item17/18 清单认定同宽——evidence/*.md＋工作区根 *.md 中
    # 「文件名含 action 且正文含三来源合并声明」者（含 action_inventory_*；has_three_source 同 L1157 判据）。
    # 触发层须双条件（名字＋内容）：只名字含 action 的任意笔记不触发（防无关 md 误触硬项）。
    cands = sorted(set(glob.glob(os.path.join(ws, "evidence", "*.md"))
                       + glob.glob(os.path.join(ws, "*.md"))))
    inv_hits = []
    for p in cands:
        if "action" not in os.path.basename(p).lower():
            continue
        try:
            txt3 = open(p, encoding="utf-8", errors="replace").read()
        except OSError:
            continue
        if has_three_source(txt3):
            inv_hits.append(p)
    if not inv_hits:
        return True, ("未触发（无机制 1 清单件：文件名含 action＋正文三来源并声明——无后台扩展；"
                      "非后台类面的触发由 P3.10-1b 评估记录承载，机器判据仅覆盖后台类）"), True

    capture_hits, jsrecon_hits = [], []
    if os.path.isdir(ev_dir):
        for fn in sorted(os.listdir(ev_dir)):
            p = os.path.join(ev_dir, fn)
            low = fn.lower()
            if os.path.isfile(p):
                if low in RUNTIME_CAPTURE_FILES:
                    capture_hits.append(fn)
                if "js_recon" in low:
                    jsrecon_hits.append(fn)
                continue
            for sfn in sorted(os.listdir(p)):
                sp = os.path.join(p, sfn)
                if not os.path.isfile(sp):
                    continue
                sl = sfn.lower()
                if sl in RUNTIME_CAPTURE_FILES:
                    capture_hits.append("%s/%s" % (fn, sfn))
                if "js_recon" in sl:
                    jsrecon_hits.append("%s/%s" % (fn, sfn))

    reg_hits, exempt_hits = [], []
    # params 通路（1.25.0 F1-3）：evidence/params_inventory_*.md 仅 evidence/ 顶层 glob；
    # 至少一个命中（item20 PASS 通路 d）⇒ 同样视为补充侦察存在问题性产物。
    params_hits = sorted(
        os.path.relpath(x, ws).replace("\\", "/")
        for x in glob.glob(os.path.join(ev_dir, "params_inventory_*.md")))

    # 登记与豁免扫描均限 evidence/*.md（1.21.0 收窄承袭——报告/规则原文引用不构成豁免）。
    for p in sorted(set(find_any(ws, ["evidence/*.md"]))):
        try:
            txt = open(p, encoding="utf-8", errors="replace").read()
        except OSError:
            continue
        for lineno, line in enumerate(txt.splitlines(), 1):
            if ("后台" in line
                    and (RUNTIME_NA_RE.search(line) or "capture" in line.lower()
                         or "browser" in line.lower())):
                reg_hits.append("%s L%d：%s" % (os.path.relpath(p, ws), lineno, line.strip()[:80]))
            if (("运行时" in line or "补充侦察" in line)
                    and RUNTIME_NA_RE.search(line)
                    and any(w in line for w in RUNTIME_NA_CAUSE_WORDS)):
                exempt_hits.append("%s L%d：%s" % (os.path.relpath(p, ws), lineno, line.strip()[:80]))

    if capture_hits or reg_hits or exempt_hits or params_hits:
        parts = ["触发：%s" % ("；".join(os.path.relpath(x, ws) for x in inv_hits[:2]))]
        if capture_hits:
            parts.append("运行时产物：%s" % "、".join(capture_hits))
        if reg_hits:
            parts.append("后台逐形态登记行：%s" % "；".join(reg_hits[:2]))
        if exempt_hits:
            parts.append("补侦察豁免（na＋窄表成因）：%s" % "；".join(exempt_hits[:2]))
        if params_hits:
            parts.append("params 补清点件：%s" % "、".join(params_hits))
        return True, ("扩展面补充侦察存在性命中：%s；齐备性与逐形态完整性以人工复核 "
                      "rules.md P3.10-4 / s2-info-collection §9 为准" % "；".join(parts)), False

    return False, ("扩展面补充侦察未做（触发＝%s）：js_recon×%d runtime_capture×%d 登记行×%d params×%d "
                   "——P3.10-4 六项任务②-④⑥产物/登记/豁免全缺（存在性由 item20 承担；"
                   "成因豁免须 na＋窄表成因词，裸 na 不合格）"
                   % ("；".join(os.path.relpath(x, ws) for x in inv_hits[:2]),
                      len(jsrecon_hits), len(capture_hits), len(reg_hits), len(params_hits))), False


PRIMARY_GLOBS = [
    "evidence/js_recon_*.json", "evidence/js_recon_*.md", "evidence/appjs_*.json",
    "evidence/appjs_*.md", "evidence/s2b_*.json", "evidence/s2b_*.md",
    "evidence/browser_capture/", "evidence/chunks/", "evidence/*.jsonl",
]
_PRIMARY_TOKENS = [
    ("chunk", "懒加载 chunk（数字 id/命名 chunk 均含）"),
    ("sourceMappingURL", "source-map 内联声明（展开件维）"),
    ('.map"', "source-map 独立文件形态"),
    ("sw.js", "service worker 预缓存形态"),
    ("workbox", "workbox 预缓存形态"),
    ("manifest", "manifest / webmanifest 形态"),
    ("preload", "preload 预加载形态"),
    ("import(", "动态 import 块形态"),
    ("WebSocket", "WebSocket 长连面"),
    ("EventSource", "SSE 推送面"),
]
# 消费面统一名：一级注记位（非封闭）。_PRIMARY_TOKENS＝内建元组本体（不变），
# SHAPE_FORM_WORDS＝消费面列表（asis 按 L1628 循环体引用名维持不变）。
SHAPE_FORM_WORDS = list(_PRIMARY_TOKENS)

GEN_DIR = ("artifacts", "evidence")
GEN_EXT = (".js", ".mjs", ".json", ".jsonl", ".map", ".html")
GEN_ROOT_EXCLUDE = ("budget.json", "*_inventory*.md", "route_matrix.md", "review-log.md",
                    "evidence-index.md", "todo-card.md", "gate-log.md", "assets.md",
                    "operation-state.json")


def _one_hand_mask_rules(ws):
    """内建 mask 规则（_*/** 整枝）＋per-build one_hand_mask.txt 可增补（fnmatch）。惰性读盘。"""
    rules = ["_*/**"]
    m = os.path.join(ws, "one_hand_mask.txt")
    try:
        if os.path.isfile(m):
            for raw in open(m, encoding="utf-8", errors="replace"):
                line = raw.strip()
                if not line or line.startswith("#"):
                    continue
                rules.append(line)
    except Exception:
        pass
    return rules


def _one_hand_masked(rel, rules):
    # mask 语法：普通行＝排除（fnmatch）；`!` 起头行＝强制纳入白名单（越过内建排除，优先判定）。
    for r in rules:
        try:
            if r.startswith("!"):
                pat = r[1:]
                if fnmatch.fnmatch(rel, pat) or fnmatch.fnmatch(rel.replace("/", "\\"), pat):
                    return False
        except Exception:
            return False
    for r in rules:
        if r.startswith("!"):
            continue
        try:
            if fnmatch.fnmatch(rel, r) or fnmatch.fnmatch(rel.replace("/", "\\"), r):
                return True
        except Exception:
            return False
    return False


def one_hand_candidates(ws):
    """一手候选集：artifacts/**＋evidence/**＋ws 根一层手扩展；排除集＝GEN_ROOT_EXCLUDE＋mask；
    PRIMARY_GLOBS 降级为回退（仅当本函数产出为空时触发）。惰性调用——绝不在模块级执行
    （同 _m3_repo_root 承诺：verify_rules.py M16 组 exec_module 加载本文件）。"""
    rules = _one_hand_mask_rules(ws)
    probes = []
    try:
        for d in GEN_DIR:
            root = os.path.join(ws, d)
            if not os.path.isdir(root):
                continue
            for dp, _dns, fns in os.walk(root):
                dirs = dp[len(ws):].lstrip(os.sep).lstrip("/").replace(os.sep, "/")
                for fn in fns:
                    rel = (dirs + "/" + fn) if dirs else (d + "/" + fn)
                    base = os.path.splitext(fn)[1].lower()
                    if base not in GEN_EXT:
                        continue
                    if _one_hand_masked(rel, rules) or any(fnmatch.fnmatch(fn, ex) for ex in GEN_ROOT_EXCLUDE):
                        continue
                    probes.append(os.path.join(dp, fn))
        for fn in os.listdir(ws):
            fp = os.path.join(ws, fn)
            if os.path.isfile(fp) and os.path.splitext(fn)[1].lower() in GEN_EXT:
                rel = fn
                if _one_hand_masked(rel, rules) or any(fnmatch.fnmatch(fn, ex) for ex in GEN_ROOT_EXCLUDE):
                    continue
                probes.append(fp)
        if probes:
            return probes
    except Exception:
        pass
    return find_any(ws, PRIMARY_GLOBS)


def asset_shape_selfboot_check(ws):
    """item21 提示级对账（1.39.3 形态自举判据·1.39.4 扫描域自举·只提示、不新增 FAIL 线）→ (ok, detail)。

    判据（rules.md P3.10-3 行尾 1.39.3 ＝ s2 卡出口同文；1.39.4 扫描域定型）：
      · 扫描域＝one_hand_candidates：artifacts/**＋evidence/**＋ws 根一层一手扩展
        （.js/.mjs/.json/.jsonl/.map/.html）；内建排除名集合（GEN_ROOT_EXCLUDE）＋
        `_*/**` 目录整枝 mask＋per-build one_hand_mask.txt（# 注释行）兜底；
        封闭 PRIMARY_GLOBS 退役为回退（仅当 GEN 枚举为空时触发——负控老基线行为不变）。
      · 词库自举：SHAPE_FORM_WORDS 为一级注记位（_PRIMARY_TOKENS 源内初始化、非封闭）；
        新扩展文件名/目录名 token 以 detail 附注提示「词表候选新增」，不自动改源。
      · 「已登记」判据＝分母清单内含该 token 且带 URL/资源指位的行——纯叙述提及不算登记。
      · 手上产物缺失 ⇒ 未开工不误伤；各项恒 OK、恒提示（hard=False）。
    词表是可增补的开放清单，不判 FAIL。
    """
    denom_paths = [
        os.path.join(ws, "evidence", "s2_inventory.md"),
        os.path.join(ws, "evidence", "runtime_api_inventory.md"),
        os.path.join(ws, "route_matrix.md"),
    ]
    denom_paths.extend(glob.glob(os.path.join(ws, "evidence", "action_inventory_*.md")))
    denom_bodies = []
    for p in denom_paths:
        if os.path.isfile(p):
            try:
                denom_bodies.append(open(p, encoding="utf-8", errors="replace").read())
            except Exception:
                pass

    raw_paths = one_hand_candidates(ws)
    raw_bodies = []
    for p in raw_paths:
        if os.path.isfile(p):
            try:
                raw_bodies.append(open(p, encoding="utf-8", errors="replace").read())
            except Exception:
                pass
    if not raw_bodies:
        return True, ("一手 JS/HTML 产物未找到（%d 件分母清单已查）⇒ 未开工/无一手产物，不误伤"
                      "（1.39.3 提示级，恒 OK）" % len(denom_bodies))
    if not denom_bodies:
        return True, ("一手产物 %d 件，分母清单 0 件 ⇒ 未开工形态，不误伤（1.39.3 提示级，恒 OK）"
                      % len(raw_bodies))

    raw_text = "\n".join(raw_bodies)
    URLISH = re.compile(r'(?:https?://|/[^\s]*\.(?:js|json|map|wasm|js\.map))')

    def _registered(token):
        # 「已登记」＝分母清单里存在含该 token 且带 URL/资源指位的行——纯叙述提及不算登记
        # （防「无 chunk 记录」这类叙述句被读成已登记）。
        for body in denom_bodies:
            for ln in body.split("\n"):
                if token in ln and URLISH.search(ln):
                    return True
        return False

    missing = []
    for token, label in SHAPE_FORM_WORDS:
        if token in raw_text and not _registered(token):
            missing.append(label)
    if missing:
        detail = ("疑似未登记形态 %d 类：%s —— 出口判据＝观察产物并集反推分母（1.39.3），"
                  "排除须回执申报理由；本项**恒提示、不判 FAIL**（词表可增补）"
                  % (len(missing), "；".join(missing[:4]) + ("…" if len(missing) > 3 else "")))
    else:
        detail = ("未发现「一手产物有、分母清单无」的形态类目差（词表 %d 类目已对账）"
                  "（1.39.3 提示级）" % len(SHAPE_FORM_WORDS))
    return True, detail


def shape_declaration_consistency_check(ws):
    """item22 排除申报一致性（1.39.4 提示级·hard=False 恒 OK，无新增 FAIL 线）→ (ok, detail)。

    判据（rules.md P3.10-3/P4.1 行尾 1.39.4 ＋ s2 卡出口行尾 1.39.4 同线）：
      · 排除性叙句（触发词＝等价覆盖/无需/不探测/已覆盖/无需逐一 ＋ 形态 token
        chunk/import(/jsonpScriptSrc/__webpack_require__/webpackJsonp，且行内无 URL 指位）
        而 budget.json shape_exclusions[] 无对应申报条目 ⇒ 提示「排除性自判越权」
        （纯叙述句自判＝无效排除）；
      · 行含 URL 指位的 token 行＝登记行：URL 指位在 shape_exclusions 对应 scope 条目有
        file:line ⇒ 视为登记、不构成提示；
      · shape_exclusions 元素＝dict 且 {scope, reason, authority} 三必填齐；缺项 ⇒ 提示
        「shape_exclusions 第 N 条字段不全」；
      · budget.json 未取/不可解析 ⇒ 未覆盖分支，恒 OK（M21 未覆盖分支同家法）。
    URLISH 正则与 item21（asset_shape_selfboot_check）同门。
    """
    URLISH = re.compile(r'(?:https?://|/[^\s]*\.(?:js|json|map|wasm|js\.map))')
    FORM_TOKENS = ("chunk", "import(", "jsonpScriptSrc", "__webpack_require__", "webpackJsonp")
    EXCL_WORDS = ("等价覆盖", "无需", "不探测", "已覆盖", "无需逐一")
    bp = os.path.join(ws, "budget.json")
    try:
        if not os.path.isfile(bp):
            return True, ("budget.json 未取/不可解析 ⇒ item22 未覆盖，恒 OK"
                          "（M21 未覆盖分支同家法；1.39.4 提示级）")
        with open(bp, encoding="utf-8", errors="replace") as fh:
            data = json.load(fh)
        if not isinstance(data, dict):
            raise ValueError("budget.json 顶层非对象")
    except Exception:
        return True, ("budget.json 未取/不可解析 ⇒ item22 未覆盖，恒 OK"
                      "（M21 未覆盖分支同家法；1.39.4 提示级）")
    excl = data.get("shape_exclusions")
    if not isinstance(excl, list):
        excl = []

    hints = []

    def _entry_text(e):
        parts = [e.get("scope"), e.get("reason"), e.get("authority"), e.get("file:line")]
        return " ".join(str(x) for x in parts if x)

    for i, e in enumerate(excl, 1):
        if not isinstance(e, dict) or not {"scope", "reason", "authority"} <= set(e):
            hints.append("shape_exclusions 第 %d 条字段不全（须 {scope, reason, authority} 三必填）" % i)

    def _declared(ln):
        toks = [t for t in FORM_TOKENS if t in ln]
        for e in excl:
            if isinstance(e, dict) and any(t in _entry_text(e) for t in toks):
                return True
        return False

    denom_paths = [
        os.path.join(ws, "evidence", "s2_inventory.md"),
        os.path.join(ws, "evidence", "runtime_api_inventory.md"),
        os.path.join(ws, "route_matrix.md"),
    ]
    denom_paths.extend(glob.glob(os.path.join(ws, "evidence", "action_inventory_*.md")))
    for p in denom_paths:
        if not os.path.isfile(p):
            continue
        try:
            body = open(p, encoding="utf-8", errors="replace").read()
        except Exception:
            continue
        for ln in body.split("\n"):
            if not (any(w in ln for w in EXCL_WORDS) and any(t in ln for t in FORM_TOKENS)):
                continue
            mu = URLISH.search(ln)
            if mu:
                u = mu.group(0)
                if any(isinstance(e, dict) and u in _entry_text(e) for e in excl):
                    continue
                if _declared(ln):
                    continue
                hints.append("排除叙句带 URL 指位而 shape_exclusions 无对应 file:line 登记行：%s"
                             % ln.strip()[:80])
            elif not _declared(ln):
                hints.append("排除性自判越权（纯叙述句自判＝无效排除，分母不撤）：%s" % ln.strip()[:80])

    if hints:
        detail = ("排除申报一致性提示（1.39.4 提示级，恒 OK）：排除性自判越权/字段不全 %d 条——%s"
                  "；排除须落 budget.json shape_exclusions[] 逐条申报（机检＝本项 item22）"
                  % (len(hints), "；".join(hints[:3]) + ("…" if len(hints) > 3 else "")))
    else:
        detail = ("未发现排除性自判越权叙句；shape_exclusions %d 条申报已对账"
                  "（1.39.4 提示级，item22 恒 OK）" % len(excl))
    return True, detail


# ---- item23 分母 pf 产物闸（1.40.0 批3b 无条件化，Packer-Fuzzer rev3；hard=True）----
M23_EFFECTIVE = "2026-09-25"  # 批记账日（审计日）；豁免线取本地时区 9-24 00:00（CST）——晚于该时刻的轮次一律不平豁免
M23_EFFECTIVE_TS = datetime(2026, 9, 24, 0, 0, 0, tzinfo=timezone(timedelta(hours=8)))
PF_INV_REL = os.path.join("evidence", "packerfuzzer_inventory.json")
PF_SCHEMA = "pf-rev2-json/1.1"


def _pf_product_paths(ws):
    pats = ["packerfuzzer_inventory.json", "pf_*inventory*.json", "*fuzzer*inventory*.json"]
    out = []
    try:
        ev = os.path.join(ws, "evidence")
        for fn in os.listdir(ev):
            fp = os.path.join(ev, fn)
            if not os.path.isfile(fp):
                continue
            if any(fnmatch.fnmatch(fn, p) for p in pats):
                out.append(fp)
        for dn in os.listdir(ev):
            sub = os.path.join(ev, dn)
            if os.path.isdir(sub):
                for fn in os.listdir(sub):
                    if os.path.isfile(os.path.join(sub, fn)) and \
                            any(fnmatch.fnmatch(fn, p) for p in pats):
                        out.append(os.path.join(sub, fn))
    except OSError:
        pass
    return out


def _pf_denom_bodies(ws):
    outs = []
    for name in ("s2_inventory.md", "s2_inventory_merged.md"):
        p = os.path.join(ws, "evidence", name)
        if os.path.isfile(p):
            try:
                outs.append(open(p, encoding="utf-8", errors="replace").read())
            except OSError:
                pass
    return outs


def _pf_round_stamp(ws):
    """轮次戳：gate-log.md 门时间最大值（GATE_ROW_RE），缺 ⇒ 最近一手产物 mtime；再缺 ⇒ None。"""
    best = None
    try:
        gl = os.path.join(ws, "gate-log.md")
        if os.path.isfile(gl):
            for raw in open(gl, encoding="utf-8", errors="replace"):
                m = GATE_ROW_RE.match(raw.strip())
                if m:
                    try:
                        t = datetime.strptime(m.group(1).replace("Z", "+0000"),
                                              "%Y-%m-%dT%H:%M:%S.%f%z")
                    except ValueError:
                        t = datetime.strptime(m.group(1).replace("Z", "+0000"),
                                              "%Y-%m-%dT%H:%M:%S%z")
                    if best is None or t > best:
                        best = t
    except Exception:
        best = None
    if best is not None:
        return best
    try:
        latest = 0.0
        for d in GEN_DIR:
            root = os.path.join(ws, d)
            if os.path.isdir(root):
                for dp, _dns, fns in os.walk(root):
                    for fn in fns:
                        mt = os.path.getmtime(os.path.join(dp, fn))
                        latest = max(latest, mt)
        if latest:
            return datetime.fromtimestamp(latest, timezone.utc)
    except Exception:
        pass
    return None


def packer_fuzzer_denominator_check(ws):
    """item23 分母 pf 产物闸（1.40.0 批3b 无条件化；hard=True）→ (ok, detail, unobserved)。

    判据与豁免（动作型）见模块 docstring「23.」段；1.40.0 批3b 起无前置触发
    （每 S2 会话必有一条 pf 产物，缺=FAIL；豁免＝shape_exclusions 工具故障申报 或 历史轮次；
    chunks.ids 空 ⇒ chunks_unobserved 备注不判 FAIL）；不再复用 item21 one_hand_candidates
    作触发前置（item21 本体与其余判据零触碰）；禁用 token 清单见 1394⑥ 划界回归（本文件源码零命中）。
    """
    products = _pf_product_paths(ws)

    def _unobs(msg):
        return True, msg, True

    if not products:
        stamp = _pf_round_stamp(ws)
        if stamp is not None and stamp < M23_EFFECTIVE_TS:
            day = stamp.astimezone(timezone.utc).strftime("%Y-%m-%d")
            return _unobs("轮次戳 %s 早于 1.40.0 豁免线（本地 2026-09-24 00:00；批记账日 %s）且无 pf 产物 ⇒ 历史豁免登记"
                          "（items13-16 家法，动作型判定：不判 FAIL）" % (day, M23_EFFECTIVE))
        try:
            bp = os.path.join(ws, "budget.json")
            if os.path.isfile(bp):
                bj = json.load(open(bp, encoding="utf-8", errors="replace"))
                for e in (isinstance(bj, dict) and bj.get("shape_exclusions")) or []:
                    txt = json.dumps(e, ensure_ascii=False) if isinstance(e, dict) else str(e)
                    if "packerfuzzer" in txt or "pf-" in txt:
                        return _unobs("无 pf 产物 ⇒ 工具故障豁免（budget.json shape_exclusions[] 在案：%s）——"
                                      "unobserved 登记不判 FAIL（1.40.0 批3b 豁免通道 a；未观测 ≠ 阴性）"
                                      % (txt[:120],))
        except Exception:
            pass
        return False, ("本轮（每 S2 会话无条件必做项，无前置判定）无 pf 产物：每 S2 会话必跑 "
                       "packer-fuzzer（`-t adv --rps 3 --jo evidence\\packerfuzzer_inventory.json`，"
                       "规则页＝rules.md P3.10-3-2；用法＝tools\\packer-fuzzer\\README_tool.md）——"
                       "分母形态 SOURCE 缺失"), False

    bad = []
    doc = None
    doc_path = None
    for p in products:
        try:
            cand = json.load(open(p, encoding="utf-8", errors="replace"))
        except (OSError, ValueError) as exc:
            bad.append("JSON 不可解析 %s（%s: %s）" % (os.path.relpath(p, ws), type(exc).__name__, exc))
            continue
        if not isinstance(cand, dict):
            bad.append("JSON 结构非对象：%s" % os.path.relpath(p, ws))
            continue
        if cand.get("$schema") != PF_SCHEMA:
            bad.append("$schema=%r ≠ pf-rev2-json/1.1（%s）——schema 变更须 bump 并登记 "
                       "tools\\packer-fuzzer\\docs\\JSON_SCHEMA.md" % (cand.get("$schema"), os.path.relpath(p, ws)))
            continue
        doc, doc_path = cand, p
        break
    if doc is None:
        return False, ("pf 产物在盘但未过在位闸（%d 件）：%s" % (len(products), "；".join(bad) if bad else "均为坏 JSON")), False

    parts = ["产物 %s（$schema=pf-rev2-json/1.1）" % os.path.relpath(doc_path, ws)]
    problems = []

    # ③-1 chunks.ids 非空并承接 s2_inventory 分母行
    chunks = doc.get("chunks") if isinstance(doc.get("chunks"), dict) else {}
    ids = chunks.get("ids") if isinstance(chunks.get("ids"), list) else []
    denom = _pf_denom_bodies(ws)
    carried = any(("packerfuzzer_inventory" in b) for b in denom)
    if ids and not carried:
        for i in ids[:6]:
            token = "%s.js" % i
            if any(token in b for b in denom):
                carried = True
                break
    if not ids:
        parts.append("chunks_unobserved（chunks.ids 为空/缺键——分母承接面记一行备注，"
                     "1.40.0 批3b 起不判 FAIL；未观测 ≠ 阴性）")
    elif not carried:
        problems.append("chunks.ids %d 个未承接进 s2_inventory 分母行（不能只留 JSON 不入账）" % len(ids))

    # ③-2 errors_count>0 处置登记义务
    meta = doc.get("meta") if isinstance(doc.get("meta"), dict) else {}
    errors_count = meta.get("errors_count") if isinstance(meta.get("errors_count"), int) else 0
    if errors_count > 0:
        shape_doc = ""
        exit_notes = os.path.join(ws, "evidence", "exit_notes.md")
        needles = ("errors_count", "pf-errors", "packerfuzzer" + "errors")
        found = any(n in b for b in denom for n in ("errors_count",))
        if not found and os.path.isfile(exit_notes):
            try:
                found = any(n in open(exit_notes, encoding="utf-8", errors="replace").read()
                            for n in ("errors_count", "errors_count>0", "pf-errors"))
            except OSError:
                found = False
        try:
            bp = os.path.join(ws, "budget.json")
            if os.path.isfile(bp):
                bj = json.load(open(bp, encoding="utf-8", errors="replace"))
                for e in (isinstance(bj, dict) and bj.get("shape_exclusions")) or []:
                    txt = json.dumps(e, ensure_ascii=False) if isinstance(e, dict) else str(e)
                    if "packerfuzzer" in txt or "pf-" in txt:
                        found = True
                        break
        except Exception:
            pass
        if not found:
            problems.append("meta.errors_count>0（%d）无处置登记（须逐条登记或落 budget.json "
                            "shape_exclusions[]，纯 JSON 遗留不闭环）" % errors_count)
        else:
            parts.append("errors_count>0（%d）处置登记在盘" % errors_count)

    # ③-3 conf=low 出列报数（主代理裁决域，机器不判）
    eps = doc.get("endpoints") if isinstance(doc.get("endpoints"), list) else []
    lows = 0
    highs = 0
    for e in eps:
        if isinstance(e, dict):
            if e.get("confidence") == "low":
                lows += 1
            else:
                highs += 1
    parts.append("endpoints confidence=high×%d low×%d（low=出列候选——裁决权归主代理，"
                 "机器只报数不判）" % (highs, lows))
    if problems:
        return False, "；".join(parts) + " ⇒ " + "；".join(problems), False
    return True, "；".join(parts) + "（三查通过：产物在位/chunks 承接/errors 处置齐备；conf=low 出列义务已报数）", False


# ---- item24 后台波 chunk 形态分母承接闸（1.41.0 批B；P3.10-3-3 之二；hard=True）----
M24_EFFECTIVE = "2026-09-26"  # 批B 记账日（审计日）；豁免线取本地时区 9-25 00:00（CST）——晚于该时刻的轮次一律不平豁免
M24_EFFECTIVE_TS = datetime(2026, 9, 25, 0, 0, 0, tzinfo=timezone(timedelta(hours=8)))
BG_SHAPE_WORDS = ("chunk", "source-map", "sourcemap", "service worker", "serviceworker", "动态 import")


def _bg_product_paths(ws):
    pats = ["bg_chunks_inventory.md", "bg_chunks_inventory*.json", "bg-chunks_inventory*.md"]
    out = []
    try:
        ev = os.path.join(ws, "evidence")
        for fn in os.listdir(ev):
            fp = os.path.join(ev, fn)
            if not os.path.isfile(fp):
                continue
            if any(fnmatch.fnmatch(fn, p) for p in pats):
                out.append(fp)
        for dn in os.listdir(ev):
            sub = os.path.join(ev, dn)
            if os.path.isdir(sub):
                for fn in os.listdir(sub):
                    if os.path.isfile(os.path.join(sub, fn)) and \
                            any(fnmatch.fnmatch(fn, p) for p in pats):
                        out.append(os.path.join(sub, fn))
    except OSError:
        pass
    return out


def _bg_wave_trigger(ws):
    """S3 后台波已发生＝机制 1 清单件在盘（与 item20 触发完全同源：文件名含 action＋正文三来源）。"""
    cands = sorted(set(glob.glob(os.path.join(ws, "evidence", "*.md"))
                       + glob.glob(os.path.join(ws, "*.md"))))
    inv_hits = []
    for p in cands:
        if "action" not in os.path.basename(p).lower():
            continue
        try:
            txt = open(p, encoding="utf-8", errors="replace").read()
        except OSError:
            continue
        if has_three_source(txt):
            inv_hits.append(p)
    return inv_hits


def bg_chunks_denominator_check(ws):
    """item24 后台波 chunk 形态分母承接闸（1.41.0 批B；hard=True）→ (ok, detail, unobserved)。

    判据与豁免（动作型）见模块 docstring「24.」段；触发＝机制 1 清单件在盘（item20 同源）；
    豁免＝shape_exclusions 工具故障（bg_chunks/bg-chunks 关键词） 或 历史轮次（M24_EFFECTIVE=2026-09-26）；
    观测类目全空 ⇒ bg_chunks_unobserved 备注不判 FAIL；token 未承接 ⇒ FAIL。
    判据正文唯一处＝rules.md P3.10-3-3（1.41.0 批B）。
    """
    def _unobs(msg):
        return True, msg, True

    inv_hits = _bg_wave_trigger(ws)
    if not inv_hits:
        return _unobs("未触发（无机制 1 清单件——无 S3 后台扩展波；非后台类面的触发由 "
                      "P3.10-1b 评估记录承载，机器判据仅覆盖后台类）")
    products = _bg_product_paths(ws)
    if not products:
        stamp = _pf_round_stamp(ws)
        if stamp is not None and stamp < M24_EFFECTIVE_TS:
            day = stamp.astimezone(timezone.utc).strftime("%Y-%m-%d")
            return _unobs("轮次戳 %s 早于 1.41.0 批B 豁免线（本地 2026-09-25 00:00；批记账日 %s）"
                          "且无后台 chunk 形态计数账 ⇒ 历史豁免登记（items13-16 家法，"
                          "动作型判定：不判 FAIL）" % (day, M24_EFFECTIVE))
        try:
            bp = os.path.join(ws, "budget.json")
            if os.path.isfile(bp):
                bj = json.load(open(bp, encoding="utf-8", errors="replace"))
                for e in (isinstance(bj, dict) and bj.get("shape_exclusions")) or []:
                    txt = json.dumps(e, ensure_ascii=False) if isinstance(e, dict) else str(e)
                    if "bg_chunks" in txt or "bg-chunks" in txt or "chunk 形态" in txt:
                        return _unobs("S3 后台波已触发（%s）且无后台 chunk 形态计数账 ⇒ 工具故障豁免"
                                      "（budget.json shape_exclusions[] 在案：%s）——unobserved 登记"
                                      "不判 FAIL（1.41.0 批B 豁免通道 a；未观测 ≠ 阴性）"
                                      % (os.path.relpath(inv_hits[0], ws), txt[:120]))
        except Exception:
            pass
        return False, ("S3 后台波已发生（触发＝机制 1 清单件在盘：%s）且无后台 chunk 形态计数账 "
                       "evidence\\bg_chunks_inventory.md（1.39.3 形态自举并集反推同款承接；"
                       "规则页＝rules.md P3.10-3-3，1.41.0 批B）" % os.path.relpath(inv_hits[0], ws)), False

    doc, doc_path, doc_text = None, None, ""
    bad = []
    for p in products:
        try:
            t = open(p, encoding="utf-8", errors="replace").read()
        except OSError as exc:
            bad.append("读取失败 %s（%s）" % (os.path.relpath(p, ws), exc))
            continue
        if not t.strip():
            bad.append("空文件 %s" % os.path.relpath(p, ws))
            continue
        if ".json" in p.lower():
            try:
                json.loads(t)
            except ValueError as exc:
                bad.append("JSON 不可解析 %s（%s）" % (os.path.relpath(p, ws), exc))
                continue
        doc, doc_path, doc_text = p, p, t
        break
    if doc is None:
        return False, ("后台 chunk 形态计数账在盘但未过在位闸（%d 件）：%s" % (
            len(products), "；".join(bad) if bad else "均不可读")), False

    low = doc_text.replace("bg_chunks", " ").replace("bg-chunks", " ").replace("Bg_Chunks", " ").lower()
    observed = [w for w in BG_SHAPE_WORDS if w in low or w.replace("-", " ") in low]
    carried = False
    for p in sorted(set(glob.glob(os.path.join(ws, "*.md"))
                        + glob.glob(os.path.join(ws, "evidence", "*.md")))):
        if os.path.normpath(p) == os.path.normpath(doc_path):
            continue  # 计数账本体自身含 token 不自证承接（自引用豁免）
        try:
            if "bg_chunks_inventory" in open(p, encoding="utf-8", errors="replace").read():
                carried = True
                break
        except OSError:
            continue
    if not observed:
        note = "bg_chunks_unobserved（计数账在盘但 chunk/source-map/service worker/动态 import 四类观测全空——记一行备注不判 FAIL；未观测 ≠ 阴性）"
    else:
        note = "形态观测类目 %s（四类并集反推，逐类 observed/na 完整性复核归主代理）" % "、".join(observed)
    if observed and not carried:
        return False, ("bg_chunks 计数账在盘（%s）：%s ⇒ bg_chunks_inventory token 未承接进覆盖矩阵/机制 1 清单"
                       "（不能只留文件不入账）" % (os.path.relpath(doc_path, ws), note)), False
    return True, "bg_chunks 计数账在盘：%s（%s）" % (os.path.relpath(doc_path, ws), note), False


def unauth_reachable_inherit_check(ws):
    """item25 未认证可达面板波继承提示（1.41.0 批B；1.39.2 继承链；提示级恒 OK）→ (ok, detail)。

    判据见模块 docstring「25.」段：clue-ledger 未认证可达面候选行 vs 三档终态词差集逐行列提示；
    恒提示不判 FAIL（P4.6 raw 终判权归主代理，机器不可判；提示级对齐 item21/22 家法）。
    """
    try:
        clue = os.path.join(ws, "evidence", "clue-ledger.md")
        if not os.path.isfile(clue):
            return True, ("evidence/clue-ledger.md 不在盘 ⇒ item25 未覆盖，恒 OK（未开工形态不误伤；"
                          "提示级对齐 item21/22 家法）")
        txt = open(clue, encoding="utf-8", errors="replace").read()
    except OSError:
        return True, ("clue-ledger 不可读 ⇒ item25 未覆盖，恒 OK")
    tiers = ("数据类", "公开文档类", "边界类")
    candidates = []
    for lineno, line in enumerate(txt.splitlines(), 1):
        if ("未登录" not in line and "未认证" not in line):
            continue
        if not any(w in line for w in ("200", "页面", "接口")):
            continue
        candidates.append((lineno, line))
    if not candidates:
        return True, "clue-ledger 无未认证可达面候选行 ⇒ 该继承链本轮无新增面（1.39.2 同文；恒 OK）"
    missing = []
    for lineno, line in candidates:
        if not any(t in line for t in tiers):
            missing.append("%s L%d：%s" % (os.path.relpath(clue, ws), lineno, line.strip()[:90]))
    if missing:
        return True, ("未认证可达面候选行缺三档终态标记 %d/%d 行（1.39.2 继承链提示——终态三档"
                      "[数据类/公开文档类/边界类]与 P4.6 raw 终判权归主代理，机器不可判；"
                      "须逐行处置或理由登记）：%s"
                      % (len(missing), len(candidates), "；".join(missing[:3])))
    return True, ("未认证可达面候选行 %d 行三档终态标记齐（1.41.0 批B 继承链同文；恒提示不判 FAIL）" % len(candidates))


# ---- item26 全量风险 sweep 必答闸（1.42.0 批F；eng_proposal §6.2 收编；hard=True；行面唯一判据＝rules.md 附七）----
# 工具面做了双件差异化：sweep 判据面单在 closeout_check.py（无 matrix_audit 同型 twin）；出口工件＝sweep_hits.txt/sweep_disposition.md。
SWEEP_PATTERNS = (
    ("CVE", re.compile(r"CVE-\d{4}-\d+")),
    ("password", re.compile(r"(?i)password")),
    ("key=", re.compile(r"key=")),
    ("token", re.compile(r"token")),
    ("private", re.compile(r"private")),
    ("BEGIN RSA", re.compile(r"BEGIN RSA")),
    ("status-401-403", re.compile(r"(?<!\d)(401|403)(?!\d)")),
)
# 豁免关键词表（工具故障类初批 token——源自 item23/24 同线；词表可增补，开放清单同 item21 家法）：
M26_EXCL_KEYWORDS = ("packerfuzzer", "pf-", "bg_chunks", "bg-chunks")


def risk_sweep_hit_check(ws):
    """item26 全量风险 sweep 必答闸（1.42.0 批F；hard=True）→ (ok, detail, unobserved)。

    判据与豁免（动作型）：见模块 docstring 口径段与 rules.md 附七（1.42.0 批F 文末追加，行面零中断）：
    · 机械 grep 全 evidence corpus（收口报告 + 报告档名工作区根件 + evidence/*.md|txt|log|json，
      report.json 报表类 except，sweep_hits.txt/sweep_disposition.md 自产工件不扫）——七表 patterns 命中；
    · 命中行逐条「文件＋行号＋token＋上下文首 40 字」导出 evidence\sweep_hits.txt（收口新工件，系统附加件）；
    · 收口报告或 evidence\sweep_disposition.md 须对每命中给一行「已处置（理由＋证据）／未处置（理由）」；
      逐条处置行数 < 命中数 ⇒ FAIL（逐条申报机检线，item22 家法）；
    · corpus 全零命中 ⇒ PASS 阴性处置（不产工件）；
    · 无先次 closeout 运行记录（无任何报告档名文件）⇒ unobserved 未覆盖单列（item16 家法，不误伤）；
    · 豁免＝budget.json shape_exclusions[] 工具故障关键词（M26_EXCL_KEYWORDS，可增补）
      或 轮次早于 M24_EFFECTIVE_TS（1.41.0 批B 常量零触——历史豁免登记，不判 FAIL）。
    执行成本登记：本项每收口跑一次，sweep_hits.txt 全文重写（非追加）。
    """
    def _unobs(msg):
        return True, msg, True

    reports = _report_texts(ws)
    if not reports:
        return _unobs("无先次 closeout 运行记录（无任何「\\d+-.+\\.md」报告档名工件）⇒ item26 未覆盖单列"
                      "（item16 家法；未开工不误伤）")
    stamp = _pf_round_stamp(ws)
    if stamp is not None and stamp < M24_EFFECTIVE_TS:
        day = stamp.astimezone(timezone.utc).strftime("%Y-%m-%d")
        return _unobs("轮次戳 %s 早于 1.42.0 豁免线（本地 2026-09-25 00:00；批记账日 M24_EFFECTIVE=%s）"
                      "⇒ 历史豁免登记（items13-16 家法，动作型判定：不判 FAIL）" % (day, M24_EFFECTIVE))
    try:
        bp = os.path.join(ws, "budget.json")
        if os.path.isfile(bp):
            bj = json.load(open(bp, encoding="utf-8", errors="replace"))
            for e in (isinstance(bj, dict) and bj.get("shape_exclusions")) or []:
                txt = json.dumps(e, ensure_ascii=False) if isinstance(e, dict) else str(e)
                if any(k in txt for k in M26_EXCL_KEYWORDS):
                    return _unobs("shape_exclusions 工具故障豁免在案（%.100s）⇒ unobserved 登记不判 FAIL"
                                  "（1.42.0 批F 豁免通道 a；未观测 ≠ 阴性）" % (txt))
    except Exception:
        pass

    corpus = [(os.path.relpath(rel, ws), txt) for rel, txt in reports]
    skip_out = ("sweep_hits", "sweep_disposition")
    for p in sorted(set(glob.glob(os.path.join(ws, "evidence", "*.md"))
                        + glob.glob(os.path.join(ws, "evidence", "*.txt"))
                        + glob.glob(os.path.join(ws, "evidence", "*.log"))
                        + glob.glob(os.path.join(ws, "evidence", "*.json")))):
        base = os.path.basename(p).lower()
        if any(s in base for s in skip_out):
            continue
        rl = os.path.relpath(p, ws)
        if any(rl == rp for rp, _ in corpus):
            continue
        try:
            corpus.append((rl, open(p, encoding="utf-8", errors="replace").read()))
        except OSError:
            continue

    hits = []
    for rel, txt in corpus:
        for lineno, line in enumerate(txt.splitlines(), 1):
            for name, pat in SWEEP_PATTERNS:
                if pat.search(line):
                    ctx = re.sub(r"\s+", " ", line.strip())[:40]
                    hits.append("%s:%d %s %s" % (rel, lineno, name, ctx))
                    break
    hits_path = os.path.join(ws, "evidence", "sweep_hits.txt")
    if not hits:
        return True, ("全 evidence corpus 七表 patterns 零命中（扫 %d 件）⇒ 阴性处置（不产工件）" % len(corpus)), False
    try:
        os.makedirs(os.path.dirname(hits_path), exist_ok=True)
        with open(hits_path, "w", encoding="utf-8") as fh:
            fh.write("\n".join(hits) + "\n")
    except Exception:
        return False, ("sweep_hits.txt 导出失败（%s）⇒ 逐条处置不可核账 ⇒ FAIL（逐条申报机检线）" % hits_path), False
    # ---------- item26 处置数（evidence\sweep_disposition.md 独立读取——不在 sweep corpus（自产工件豁免），
    # 但逐条处置行必须从这里或收口报告计账）----
    disp_rows = []
    disp_path = os.path.join(ws, "evidence", "sweep_disposition.md")
    if os.path.isfile(disp_path):
        disp_rows = [d for d in open(disp_path, encoding="utf-8", errors="replace").read().splitlines()
                     if any(w in d for w in ("已处置", "未处置"))]
    else:
        for rl, txt in corpus:
            if "sweep_disposition" in os.path.basename(rl).lower():
                disp_rows = [d for d in txt.splitlines() if any(w in d for w in ("已处置", "未处置"))]
                break
    need = len(hits)
    if len(disp_rows) < need:
        return False, ("全量风险 sweep 命中 %d 行（已导出 evidence\sweep_hits.txt）⇒ 逐条处置件不足："
                       "evidence\sweep_disposition.md（或收口报告）需 %d 行「已处置（理由＋证据）／未处置（理由）」，"
                       "实得 %d 行；样本：%s" % (need, need, len(disp_rows), "; ".join(hits[:3]))), False
    return True, ("全量风险 sweep 命中 %d 行（evidence\sweep_hits.txt；逐条处置行 %d 覆盖——"
                  "处置内容裁决权归主代理终判，本项只做计数闸）" % (need, len(disp_rows))), False

# ---- item27 族级/全量结论挂闸（1.43.0 批G-1；M22b 工具落点；hard=True；行面判据＝src-flow.md P-21 批G 追加段）----
# 语义：矩阵/报告出现「全族 404 / 无鉴权 / 系统性生效 / 全部端点无 X」类族级或否定性结论句时，
# 必须附三要素（①成员级逐端点判定明细指位 ②族内已判成员数/族总数 ③未判成员「未测成」原因）；
# 缺一判 FAIL（同 P-21「聚合只允许压缩表述、不允许丢条目」基调）。单点 404/401 外推整族＝收口缺陷。
FAMILY_CONCLUSION_PATTERNS = (
    re.compile(r"全族\s*404"),
    re.compile(r"系统性生效"),
    re.compile(r"整族"),
    re.compile(r"全部端点\s*(无|不|未)"),
    re.compile(r"全量\s*(读|可读|无鉴权|无权限)"),
    re.compile(r"(整个|全部)\s*(后台|接口面|模块)\s*(无|不|未|可)"),
)
FAMILY_THREE_ELEMENTS = (
    ("成员级", ("成员级", "逐端点", "per-endpoint")),
    ("已判数/族总数", ("已判", "族总数", "N/M", "覆盖：")),
    ("未判原因", ("未判", "未测成", "未测", "豁免")),
)


def family_conclusion_gate_check(ws):
    """item27 族级结论挂闸（1.43.0 批G-1；hard=True）→ (ok, detail, unobserved)。"""
    cm = os.path.join(ws, "coverage-matrix.md")
    if not os.path.isfile(cm):
        return False, "coverage-matrix.md 不存在（平台 gate P3 规范名；族级结论挂闸无法判）", False
    try:
        with open(cm, "r", encoding="utf-8", errors="replace") as fh:
            text = fh.read()
    except OSError as exc:
        return False, "coverage-matrix.md 读取失败：%s" % exc, False
    hits = []
    for row_no, line in enumerate(text.splitlines(), 1):
        if any(p.search(line) for p in FAMILY_CONCLUSION_PATTERNS):
            hits.append((row_no, line.strip()))
    if not hits:
        # 无族级句=本闸无观测对象 ⇒ 未覆盖单列（同 item26 未观测线），本项不判 FAIL
        return True, ("无族级/全量否定结论句 ⇒ 本闸未触发（未覆盖登记，不判 FAIL）"), True
    missing = []
    for row_no, line in hits:
        lacks = [name for name, kws in FAMILY_THREE_ELEMENTS
                 if not any(kw in line for kw in kws)]
        if lacks:
            missing.append((row_no, line[:60], lacks))
    if missing:
        return False, ("族级结论句缺三要素：%d/%d 行不合（%s；要求 ①成员级明细指位 ②已判数/族总数 ③未判原因——"
                       "缺一不得落族级结论，src-flow.md P-21 批G 段；单点外推整族=收口缺陷）"
                       % (len(missing), len(hits),
                          "；".join("L%d「%s」缺%s" % (r, l, "+".join(m)) for r, l, m in missing[:5]))), False
    return True, ("族级/全量否定结论句 %d 行全部含三要素（成员明细/已判数·族总数/未判原因）⇒ 挂闸 PASS" % len(hits)), False


def unobserved_register_check(ws, unobserved_items):
    """item16 未观测登记（未观测 ≠ PASS）→ (ok, detail)。

    判据（`src-flow-pipeline` §11 门禁三；条款＝本条模块 docstring「未观测登记」）：
      · `unobserved_items` 为空（两门禁都拿到了观测对象）⇒ **不要求登记**，直接 PASS（豁免）；
      · 否则报告须含「未观测」登记段，且**逐条**为每个未观测项给出**原因**；
      · 登记段缺失 / 为空 / 原因列不出（空壳行、占位符）⇒ **FAIL、rc=1**。
    理由：1.18.0 起未观测项借 `[OK]` 呈现 ⇒「没记录」被读成「没问题」（台账 §19 教训 A）。
    **说不出为什么没观测 ⇒ 不许算过**——与规则 4「阴性 ≠ 已测」同构。
    """
    if not unobserved_items:
        return True, ("未出现未观测项（item14/item15 均取得观测对象）⇒ 本项豁免，不要求登记"
                      "（判据＝src-flow-pipeline §11 门禁三）")

    names = "、".join(str(no) for no, _d in unobserved_items)
    reports = _report_texts(ws)
    if not reports:
        return False, ("未观测 ≠ PASS ⇒ 硬缺项：存在未观测项（%s）但**找不到收口报告**，"
                       "无从列明原因 ⇒ 本项判 FAIL（说不出为什么没观测 ⇒ 不许算过；"
                       "判据＝src-flow-pipeline §11 门禁三）" % names)

    hits = []
    for path, text in reports:
        lines = text.split("\n")
        for i, ln in enumerate(lines):
            s = ln.strip()
            if any(w in s for w in UNOBSERVED_HEAD_WORDS):
                hits.append((path, i, lines))
    if not hits:
        return False, ("未观测 ≠ PASS ⇒ 硬缺项：存在未观测项（%s），但报告里**没有「未观测」登记段**"
                       "（已查 %d 份报告：%s）⇒ 说不出为什么没观测，不许算过"
                       "（判据＝src-flow-pipeline §11 门禁三）"
                       % (names, len(reports), "、".join(os.path.basename(p) for p, _t in reports)))

    entries = []
    for path, start, lines in hits:
        for ln in lines[start + 1:]:
            s = ln.strip()
            if s.startswith("#"):
                break
            if not s:
                continue
            body = s.lstrip("-*· \t")
            if body in UNOBSERVED_EMPTY_TOKENS:
                continue
            if any(w in body for w in UNOBSERVED_CAUSE_WORDS):
                entries.append(body)
    if not entries:
        return False, ("未观测 ≠ PASS ⇒ 硬缺项：存在未观测项（%s）且报告里有「未观测」登记段，"
                       "但段内**列不出任何有效原因**（空壳行/占位符不算）⇒ 说不出为什么没观测，"
                       "不许算过（判据＝src-flow-pipeline §11 门禁三）" % names)

    return True, ("未观测登记通过：未观测项 %s；报告登记段有效原因 %d 条（%s）"
                  "（未观测 ≠ 阴性、更 ≠ PASS；判据＝src-flow-pipeline §11 门禁三）"
                  % (names, len(entries),
                     "；".join(e[:60] for e in entries[:3])))


def gate_timing_check(ws):
    """P-27 ⑤：①门时间聚簇 ②后段产物早于前段门 PASS ⇒ 疑似补记。

    判据（机器可判，报告项）：同一模式下不同阶段的 PASS 间隔 < GATE_CLUSTER_S 秒；
    或命名形如 s<n>_*/s<n>-* 的产物 mtime 早于其前置阶段门的 PASS 时间。
    设计取舍：默认 hard=False——历史轮次普遍存在该形态，硬拦会把全部历史轮次判红而失去信噪比。
    """
    rows = _gate_rows(ws)
    if rows is None:
        return True, "无 gate-log.md（本项只对含阶段门的轮次适用）"
    tz = GATE_LOCAL_TZ
    passes = [r for r in rows if r["result"] == "pass"]
    clusters = []
    for a, b in zip(passes, passes[1:]):
        dt = (b["t"] - a["t"]).total_seconds()
        if a["mode"] == b["mode"] and a["stage"] != b["stage"] and dt < GATE_CLUSTER_S:
            clusters.append("%s→%s 仅隔 %.3fs（%s）"
                            % (a["stage"], b["stage"], dt, b["t"].astimezone(tz).strftime("%H:%M:%S")))
    misorder = {}
    for dp, dn, fn in os.walk(ws):
        for f in fn:
            pth = os.path.join(dp, f)
            if pth.endswith("gate-log.md"):
                continue
            m = GATE_ARTIFACT_RE.match(f)
            if not m:
                continue
            st = m.group(1).upper()
            if st not in GATE_STAGE_ORDER:
                continue
            try:
                mt = datetime.fromtimestamp(os.path.getmtime(pth), tz)
            except OSError:
                continue
            for g in passes:
                gs = g["stage"]
                if gs not in GATE_STAGE_ORDER or gs in ("T0", "S0", "S1"):
                    continue
                if GATE_STAGE_ORDER.index(st) <= GATE_STAGE_ORDER.index(gs):
                    continue
                if mt < g["t"].astimezone(tz):
                    misorder.setdefault((st, gs), []).append(os.path.relpath(pth, ws))
                    break
    parts = []
    if clusters:
        parts.append("门时间聚簇 %d 处：%s" % (len(clusters), "；".join(clusters)))
    if misorder:
        parts.append("后段产物早于前段门 %d 组：%s"
                     % (len(misorder),
                        "；".join("%s 产物 %d 个早于 %s 门" % (st, len(v), gs)
                                  for (st, gs), v in sorted(misorder.items()))))
    if not parts:
        return True, "门时序自证通过（无聚簇、无错位；门记录 %d 条 / PASS %d 条）" % (len(rows), len(passes))
    return False, "疑似批量补记/门次错位 ⇒ 按未按序执行登记（本项为报告项不硬拦）：" + "；".join(parts)


def main() -> int:
    ap = argparse.ArgumentParser(description="收口交付物对账（src-flow v1.6 最终交付物）")
    ap.add_argument("--workspace", required=True)
    ap.add_argument("--json", dest="json_out")
    args = ap.parse_args()

    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:
        pass

    ws = args.workspace
    if not os.path.isdir(ws):
        print("[错误] 工作区不存在: %s" % ws, file=sys.stderr)
        return 2

    _rp = find_any(ws, ["reports/*.md", "*.md"])
    reports = sorted({os.path.basename(p) for p in _rp if REPORT_RE.match(os.path.basename(p))})
    findings_json = find_any(ws, ["findings/*.json"])
    docx = find_any(ws, ["export/*.docx", "*.docx"])
    report_json = find_any(ws, ["report.json"])
    exp_scripts = find_any(ws, ["exp/*.py"])
    src_list = find_any(ws, ["SRC提交清单*.md", "*提交清单*.md"])
    overview = find_any(ws, ["报告总览*.md", "综合报告*.md"])

    items = []
    unobserved_items = []                               # item16 的输入：未取得观测对象的门禁项

    def add(no, name, ok, detail, hard=True, unobserved=False):
        items.append({"no": no, "item": name, "ok": bool(ok), "detail": detail,
                      "hard": hard, "unobserved": bool(unobserved)})
        if unobserved:
            unobserved_items.append((no, name))

    add(1, "单漏洞报告文件（序号-漏洞名.md）", len(reports) >= 1,
        "发现 %d 份：%s" % (len(reports), ", ".join(reports) if reports else "无"))

    add(2, "SRC 提交清单", bool(src_list),
        ", ".join(os.path.basename(x) for x in src_list) or "未找到")

    add(3, "综合报告（报告总览/综合报告）", bool(overview),
        ", ".join(os.path.basename(x) for x in overview) or "未找到")

    word_ok = bool(findings_json) and bool(report_json) and bool(docx)
    add(4, "Word 渲染层（三步链产物·必交 SRC 参考版）", word_ok,
        "findings/*.json=%d, report.json=%d, export/*.docx=%d"
        % (len(findings_json), len(report_json), len(docx))
        + "——Word 渲染层为必交 SRC 参考版（2026-09-13 用户指令）：未产出即未收口，先补齐或按「未收口」登记上报（条款见 src-flow.md L152/L120）",
        hard=True)

    for n, f in [("findings.md", "findings.md"), ("lessons.md", "lessons.md"),
                 ("coverage-matrix.md", "coverage-matrix.md")]:
        p = os.path.join(ws, f)
        ok = os.path.isfile(p) and os.path.getsize(p) > 0
        detail = ("%dB" % os.path.getsize(p)) if os.path.isfile(p) else "未找到"
        if not ok and f == "coverage-matrix.md":
            detail = matrix_missing_detail(ws)
        add(5, "降级承载：%s" % n, ok, detail)

    add(6, "复现脚本数量 == 报告数", len(exp_scripts) >= len(reports),
        "exp/*.py=%d vs 报告=%d" % (len(exp_scripts), len(reports)), hard=False)

    cm = os.path.join(ws, "coverage-matrix.md")
    if os.path.isfile(cm):
        txt = open(cm, encoding="utf-8", errors="replace").read()
        add(7, "覆盖矩阵含「覆盖：M/N」算术对账行", bool(COVERAGE_ARITH_RE.search(txt)),
            (COVERAGE_ARITH_RE.search(txt).group(0) if COVERAGE_ARITH_RE.search(txt) else "未找到对账行"))
    else:
        add(7, "覆盖矩阵含「覆盖：M/N」算术对账行", False, matrix_missing_detail(ws))

    fm = os.path.join(ws, "findings.md")
    if os.path.isfile(fm) and reports:
        txt = open(fm, encoding="utf-8", errors="replace").read()
        missing = [r for r in reports if r.split("-", 1)[1][:-3][:12] not in txt]
        add(8, "每个 finding 在 findings.md 有登记", not missing,
            "未登记：%s" % ", ".join(missing) if missing else "全部已登记", hard=False)
    else:
        _why = "findings.md 缺失" if not os.path.isfile(fm) else "无可核报告（未找到「序号-漏洞名.md」）"
        add(8, "每个 finding 在 findings.md 有登记", False, _why, hard=False)

    ref_ok, ref_detail = payload_ref_check(ws)
    add(9, "payload/AboutSecurity 参考库引用留痕（M16/⑨）", ref_ok, ref_detail, hard=True)

    todo_ok, todo_detail = todo_card_check(ws)
    add(10, "待办卡（{WORKSPACE_DIR}/todo-card.md）建立与销号（§9.1 固定区逐字＋§9.3 动态区）",
        todo_ok, todo_detail, hard=True)

    m3_ok, m3_detail = delegation_receipt_check(ws)
    add(11, "委派数值工件化（M21：budget.json 完备／数值背书＋单位归一／authority 行内容／锚行 md5）",
        m3_ok, m3_detail, hard=True)

    gate_ok, gate_detail = gate_timing_check(ws)
    add(12, "阶段门时序自证（P-27 ⑤：门时间聚簇／后段产物早于前段门 ⇒ 疑似补记；报告项）",
        gate_ok, gate_detail, hard=False)

    arch_ok, arch_detail = archive_closeout_check(ws)
    add(13, "归档收口（src-archive §5 自检·可机器判定子集：evidence/ 取证 ＋ free_exploration.md ＋ 报告链产物）",
        arch_ok, arch_detail, hard=True)

    neg_ok, neg_detail, neg_unobs = negative_is_not_tested_check(ws)
    add(14, "阴性≠已测（规则 4：tested-clear 格 reason 不得含未排除/未测/未穷尽等表述；列得出未排除面 ⇒ 只能 partial）",
        neg_ok, neg_detail, hard=True, unobserved=neg_unobs)

    del_ok, del_detail, del_unobs = deletion_ownership_check(ws)
    add(15, "产物归属与删除纪律（方案 B：与开工基线对拍，消失文件须在自建清单；共享载体只增不删）",
        del_ok, del_detail, hard=True, unobserved=del_unobs)

    uno_ok, uno_detail = unobserved_register_check(ws, unobserved_items)
    add(16, "未观测登记（未观测 ≠ PASS：未观测项须在收口报告逐条列明原因；说不出为什么没观测 ⇒ FAIL）",
        uno_ok, uno_detail, hard=True, unobserved=False)

    # item17（Q2 裁定，2026-09-18 业主）：M/N 声明必须与 matrix_audit.py 实测输出一致。
    # 事故＝item7 只验「覆盖：M/N」字样（正则匹配 数字/数字 即过）、不验数字：
    # 案例 cgcc-zhengshuchaxun_20260918_020116 同一工件并存 25/28/18/46 四个数而门禁一个都不拦。
    if os.path.isfile(cm):
        ar_ok, ar_detail, ar_unobs = coverage_arith_consistency_check(ws, cm)
        add(17, "覆盖声明 M/N 与 matrix_audit.py 实测一致（Q2：M/N 以工具输出为准，禁止多套口径并存）",
            ar_ok, ar_detail, hard=True, unobserved=ar_unobs)
    else:
        add(17, "覆盖声明 M/N 与 matrix_audit.py 实测一致（Q2：M/N 以工具输出为准，禁止多套口径并存）",
            False, matrix_missing_detail(ws), hard=True, unobserved=True)

    # item18（机制 1，2026-09-18 业主拍板）：action 清单做分母——清单缺失 / 声明 M 与实测不一致 ⇒ FAIL。
    a_ok, a_detail, a_unobs = action_list_denominator_check(ws, cm)
    add(18, "机制 1：action 全量清单（三来源合并件）做分母（清单缺失 / 声明 M 与 matrix_audit 实测不一致 ⇒ FAIL）",
        a_ok, a_detail, hard=True, unobserved=a_unobs)

    # item19（运行时双通道，1.21.0 业主拍板）：运行时抓包两通道产物强制——通道① peek-api capture
    # ＋通道② src-browser 运行时面，产物合并去重件 evidence/runtime_api_inventory.md；
    # 无产物且无「运行时+na+成因」豁免登记 ⇒ FAIL（channels 结构化句）；未开工形态 ⇒ 未观测不误伤。
    rt_ok, rt_detail, rt_unobs = runtime_channel_evidence_check(ws)
    add(19, "运行时双通道产物（capture 通道＋src-browser 运行时证据＋合并去重件 runtime_api_inventory.md；"
            "无产物而无 na+成因豁免登记 ⇒ FAIL）",
        rt_ok, rt_detail, hard=True, unobserved=rt_unobs)

    # item20（P3.10-4，2026-09-19 业主拍板；1.24.0 F3-1 触发降宽=名字＋三来源双条件）：后台扩展已发生
    # （文件名含 action 且正文含三来源声明的 md 清单件——含 action_inventory_*——在盘）时，
    # 扩展面补充侦察产物/逐形态登记/豁免任一在盘即 PASS；全缺 ⇒ FAIL；无触发 ⇒ 未观测不挡收口。
    xr_ok, xr_detail, xr_unobs = extension_recon_supplement_check(ws)
    add(20, "扩展面补充侦察存在性（P3.10-4：后台扩展触发后补侦察产物/登记/豁免任一在盘；"
            "四态全缺 ⇒ FAIL；无文件名含 action＋正文三来源声明的 md 清单件 ⇒"
            " 未触发不挡收口）",
        xr_ok, xr_detail, hard=True, unobserved=xr_unobs)

    # item21（形态自举判据，1.39.3）：一手 JS/HTML 产物形态类目 vs 分母清单差集——只提示、恒 OK；
    # 词表可增补（开放清单），把「这次是 chunk 下次是别的」做成机器可观测提示窗口。
    sh_ok, sh_detail = asset_shape_selfboot_check(ws)
    add(21, "形态自举差集提示（1.39.3：一手产物形态类目 vs 分母清单对账；疑似未登记形态列名单，"
            "恒提示不判 FAIL；词表可增补）",
        sh_ok, sh_detail, hard=False)

    # item22（排除申报一致性，1.39.4）：排除性自判叙句 vs budget.json shape_exclusions[]——
    # 纯叙述句自判＝无效排除；补申报条目 ⇒ 提示清零；恒提示不判 FAIL（提示级，逐条申报机检线）。
    sd_ok, sd_detail = shape_declaration_consistency_check(ws)
    add(22, "排除申报一致性（1.39.4：排除性自判叙句 vs budget.json shape_exclusions[]；"
            "叙述句＝无效排除；恒提示不判 FAIL）",
        sd_ok, sd_detail, hard=False)

    # item23（分母 pf 产物闸，1.40.0 批3b 无条件化）：每 S2 会话必有一条 pf 产物
    # （evidence\packerfuzzer_inventory.json $schema=pf-rev2-json/1.1）缺失 ⇒ FAIL；
    # 产物在盘则三查（chunks.ids 承接/空＝chunks_unobserved 备注 ＋ errors_count>0 处置登记 ＋ conf=low 报数）；
    # 豁免＝shape_exclusions 工具故障申报 或 轮次早于 2026-09-25 ⇒ 历史豁免登记；无会话类型信号（动作型公示）。
    pf_ok, pf_detail, pf_unobs = packer_fuzzer_denominator_check(ws)
    add(23, "分母 pf 产物闸（1.40.0 批3b 无前置：每 S2 会话必有一条 evidence\\packerfuzzer_inventory.json"
            "（$schema=pf-rev2-json/1.1）；chunks.ids 承接 s2_inventory 分母行/空＝chunks_unobserved 备注；"
            "errors_count>0 处置登记；豁免＝shape_exclusions 工具故障 或 历史轮次）",
        pf_ok, pf_detail, hard=True, unobserved=pf_unobs)

    # item24（后台波 chunk 形态分母承接闸，1.41.0 批B）：S3 后台波已发生（机制 1 清单件在盘，
    # 与 item20 触发同源）⇒ 必有后台 chunk 形态计数账 evidence/bg_chunks_inventory.md
    # （1.39.3 形态自举并集反推同款承接；命名与 pf 主包契约平行）；产物缺 ⇒ FAIL；
    # 豁免＝budget.json shape_exclusions 工具故障（bg_chunks/bg-chunks 关键词） 或 历史轮次；
    # 观测类目全空 ⇒ bg_chunks_unobserved 备注不判 FAIL；token 未承接 ⇒ FAIL（不能只留文件不入账）。
    bg_ok, bg_detail, bg_unobs = bg_chunks_denominator_check(ws)
    add(24, "后台波 chunk 形态分母承接闸（1.41.0 批B：S3 后台波触发后必有 evidence\\bg_chunks_inventory.md；"
            "形态自举并集反推同款承接；观测全空＝bg_chunks_unobserved 备注不判 FAIL；"
            "豁免＝shape_exclusions 工具故障 或 历史轮次）",
        bg_ok, bg_detail, hard=True, unobserved=bg_unobs)

    # item25（未认证可达面板波继承提示，1.41.0 批B；1.39.2 继承链）：clue-ledger 未认证可达面
    # 候选行 vs 三档终态词（数据类/公开文档类/边界类）差集逐行列提示——恒提示不判 FAIL
    # （P4.6 raw 终判权归主代理，机器不可判；提示级对齐 item21/22 家法）。
    ua_ok, ua_detail = unauth_reachable_inherit_check(ws)
    add(25, "未认证可达面板波继承提示（1.41.0 批B：1.39.2 显式继承链——未认证 200 面格同三档终态；"
            "恒提示不判 FAIL）",
        ua_ok, ua_detail, hard=False)
    # item26（全量风险 sweep 必答闸，1.42.0 批F；hard=True；无先次记录/历史豁免线 ⇒ 未覆盖不误伤）
    rs_ok, rs_detail, rs_unobs = risk_sweep_hit_check(ws)
    add(26, "全量风险 sweep 必答闸（1.42.0 批F：机械 grep 全 evidence corpus 七表 patterns"
            "（CVE-／(?i)password／key=／token／private／BEGIN RSA／401|403）；命中行逐条导出"
            r"evidence\sweep_hits.txt" + r"；收口报告或 evidence\sweep_disposition.md 逐条给"
            "「已处置（理由＋证据）／未处置（理由）」⇒ 缺逐条处置即 FAIL；"
            "豁免＝shape_exclusions 工具故障关键词 或 历史轮次）",
        rs_ok, rs_detail, hard=True, unobserved=rs_unobs)
    # item27（族级/全量结论挂闸，1.43.0 批G-1；hard=True；M22b 工具落点；无族级句即未覆盖单列不误伤）
    fg_ok, fg_detail, fg_unobs = family_conclusion_gate_check(ws)
    add(27, "族级/全量结论挂闸（1.43.0 批G-1：矩阵出现「全族 404／无鉴权／系统性生效／全部端点无 X」"
            "类族级或否定性结论句 ⇒ 必附三要素（①成员级逐端点明细指位②已判数/族总数③未判原因）；"
            "缺一 FAIL；单点 404/401 外推整族=收口缺陷）",
        fg_ok, fg_detail, hard=True, unobserved=fg_unobs)

    print("=" * 78)
    print("收口交付物对账：%s" % ws)
    print("=" * 78)
    hard_fail = 0
    unobserved_shown = []
    for it in items:
        if it["unobserved"]:
            # 未观测 ≠ PASS：不借 [ OK ] 呈现，单列 [未覆盖]（本项不判 FAIL，见模块 docstring「未观测登记」）
            mark = "  [未覆盖]"
            unobserved_shown.append(it)
        else:
            mark = "  [ OK ]" if it["ok"] else ("  [FAIL]" if it["hard"] else "  [WARN]")
        if not it["ok"] and it["hard"]:
            hard_fail += 1
        print("%s %d. %s" % (mark, it["no"], it["item"]))
        print("           %s" % it["detail"])

    print("-" * 78)
    if unobserved_shown:
        print("[未覆盖] 未观测项单列（%d 项，未观测 ≠ PASS、≠ 阴性；不判 FAIL，"
              "但须在报告「未观测」登记段逐条列明原因，缺解释由 item16 判 FAIL）："
              % len(unobserved_shown))
        for it in unobserved_shown:
            print("           [未覆盖] %d. %s" % (it["no"], it["item"]))
    verdict = "PASS" if hard_fail == 0 else "FAIL"
    print("判定: %s（硬缺项 %d%s）"
          % (verdict, hard_fail,
             "；未覆盖 %d 项已单列" % len(unobserved_shown) if unobserved_shown else ""))
    if hard_fail:
        print("→ 硬缺项（①②③④⑤⑦⑨⑩⑪⑬⑭⑮⑯ 等）须补齐后方可宣布交付完成；Word 渲染层为必交 SRC 参考版，"
              "未产出即未收口（2026-09-13 用户指令；三步链见 lessons.md L4-9）；"
              "⑩ 待办卡为强制项（2026-09-14 用户裁定：未建卡/未销号 = 收口差异）；"
              "⑪ M21 委派数值工件化为强制项（2026-09-15 用户批准：新轮次缺 budget.json／锚行 md5 漂移／"
              "数值无同值字段背书 = 硬缺项；判据只覆盖 delegation_anchor.txt 与 budget.json，"
              "不覆盖委派文本本身）；"
              "⑬ 归档收口为强制项（2026-09-17 归档规则缺陷事故：归档此前同时从出口判据与机器门禁缺席 ⇒ "
              "本项补齐机器侧；判据＝src-archive §5 可机器判定子集）；"
              "⑭ 阴性≠已测为强制项（2026-09-18 业主确认：列得出未排除面就只能标 partial；"
              "判据＝src-flow-pipeline §11 门禁一 / s4-common §8 规则 4（阴性≠已测））；"
              "⑮ 产物归属与删除纪律为强制项（2026-09-18 业主确认·方案 B：只能删自己写的、"
              "既有文件只可追加、共享载体只增不删；判据＝src-flow-pipeline §10/§11 门禁二）；"
              "⑯ 未观测登记为强制项（2026-09-18 业主裁定·1.18.1 加固「未观测 ≠ PASS」：未观测项记 [未覆盖] "
              "并在汇总单列——不再借 [OK] 呈现、不再隐身于通过项，须在报告逐条列明原因，"
              "说不出为什么没观测 ⇒ FAIL；判据＝src-flow-pipeline §11 门禁三）；"
              "⑲ 运行时双通道产物为强制项（1.21.0 业主拍板：通道① peek-api capture＋通道② src-browser "
              "运行时面＋合并去重件 evidence/runtime_api_inventory.md；无产物而无 na+成因豁免登记 ⇒ FAIL，"
              "未开工形态记未观测单列；判据＝s2-info-collection §4/§9 运行时抓包专线）；"
           "⑳ 扩展面补充侦察存在性为强制项（P3.10-4，2026-09-19 业主拍板；1.24.0 F3-1 触发降宽："
           "文件名含 action＋正文三来源声明的 md 清单件⇒ 后台扩展已发生，"
           "补侦察②③④产物/逐形态登记/豁免任一在盘即 PASS，"
          "四态全缺 ⇒ FAIL；无触发记未观测单列；判据＝rules.md P3.10-4 / "
          "closeout_check.extension_recon_supplement_check）；"
           "item23 分母 pf 产物闸为强制项（1.40.0 批3b 无前置：每 S2 会话必跑 packer-fuzzer 一次"
           " `-t adv --rps 3 --jo evidence\\packerfuzzer_inventory.json`（$schema=pf-rev2-json/1.1）＝"
           "分母形态 SOURCE 素材栏；chunks.ids 承接 s2_inventory 分母行/空＝chunks_unobserved 备注、errors_count>0 处置登记、"
           "conf=low 出列裁决权归主代理；无 pf 产物则 FAIL；豁免＝shape_exclusions 工具故障 或 历史轮次；"
           "判据＝rules.md P3.10-3-2 / "
           "closeout_check.packer_fuzzer_denominator_check）；"
           "item24 后台波 chunk 形态分母承接闸为强制项（1.41.0 批B：S3 后台波已发生——机制 1 清单件在盘"
           "（与 item20 触发同源）⇒ 必产 evidence\\bg_chunks_inventory.md，1.39.3 形态自举并集反推同款承接"
           "（chunk/source-map/service worker/动态 import 四类词表）、豁免＝shape_exclusions 工具故障"
           "（bg_chunks/bg-chunks 关键词） 或 历史轮次、只留文件不入账⇒FAIL；"
           "判据＝rules.md P3.10-3-3 / closeout_check.bg_chunks_denominator_check）")

    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as fh:
            json.dump({"verdict": verdict, "items": items}, fh,
                      ensure_ascii=False, indent=2)
        print("JSON: %s" % args.json_out)

    return 0 if verdict == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
