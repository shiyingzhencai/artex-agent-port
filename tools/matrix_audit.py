#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""matrix_audit.py —— 收口硬步骤机械对账：盘点 × 矩阵差集 = 空（2026-09-10 comicweb 复盘 #1/#2/#14）。

对应规则落点：
  - src-flow.md S5 收口清单①②（矩阵分母 = s2_inventory 模块行机械生成；差集非空 = 收口失败报告不落盘）
  - pentest-playbook SKILL.md 收口机械化清单⑨（覆盖完备性 gate；复核员独立重建分母的机械辅助件）

判定口径（每模块三种合法去向）：
  direct / part  矩阵行（主类|格子|证据|备注）能按模块名回指（全名 / 去扩展名 / 路径与下划线分段，大小写不敏感）；
  category       仅限纯类型清单行（行内无具体模块名 token）：类型标签与矩阵主类匹配，且承接目标行终态必须是 na/budget-stop（「整类不测」承接）；带具体模块名的条目禁止类型承接（防代表点聚合吞掉单模块缺失——G1 事故镜像，2026-09-10 反测实锤）；
  exclusion      模块/行带显式排除集引用注记（排除/不测/红线/低危/只记录/死链/禁测/不收录/不适用/索引/不构成/低价值）。
  三者皆无 → 计入差集；差集非空 exit 1。反向差集（矩阵行无法回指清单）仅报告不拦截。

用法：
  python matrix_audit.py <workspace_dir> [--inventory <s2_inventory.md>] [--matrix <coverage-matrix.md>]
                         [--per-endpoint <evidence/per-endpoint-states.md>] [--clues <evidence/clue-ledger.md>]
                         [--untested-list <untested-list.md>] [--stop-loss <evidence/stop-loss-log.md>]
                         [--family-matrix <evidence/family-matrix.md>]
                         [--semantic on|warn|off] [--no-xref] [-q]
默认读 <workspace_dir>/evidence/s2_inventory.md 与 <workspace_dir>/coverage-matrix.md
（覆盖矩阵规范名=平台 gate pentest P3 required file：连字符·工作区根目录；下划线变体
coverage_matrix.md / evidence/coverage_matrix.md 为非规范名——缺失时报错并提示重命名）。
既有硬步骤（s2_inventory × coverage-matrix 差集 = 空）与既有参数不变；语义判据是**新增报告层**：
退出码：0 = 差集为空（且 --semantic on 时语义判据全过）；1 = 差集非空，或 --semantic on 下语义不达标；
2 = 工件缺失或不可解析。

语义判据（2026-09-12 新增；逐条输出带条款编号，便于复核员/审计把工具输出对回条款）：
  - `[M1]…[M14]` = `rules-src\\skills\\s4-common\\SKILL.md` §8（NEG-1…NEG-13）机器可检查项清单，口径一致；
  - `[M15]` = §8 NEG-14 越界线索六字段同帐登记（src-flow.md P-25 越界线索闭环；六字段正文只定义于
    `orch-common` §2.2「越界线索回执」，本工具不复制正文）——线索账「越界线索」栏 / `operation_intent`
    终态二者至少其一 ＋ 覆盖矩阵显式引用注记 ＋ 无则显式写「无」；条目缺六字段之一或置信度
    ∉ {speculative, plausible} ⇒ 报不达标；
  - `[M16]` = §8 NEG-15 payload/AboutSecurity 参考库引用留痕（src-flow.md L130 接入点⑨；**2026-09-15 M4 放宽**：有引用无留痕／拦截后无库引用行降级为提示补记、不判 FAIL）；
  - `[M21]` = M21 委派数值工件化（2026-09-15 用户批准；与 `closeout_check.py::delegation_receipt_check`
    必须同步，同一判据的工具面双落点）四判据：①工件完备（`budget.json` 存在且字段齐）②数值背书
    ＋单位归一（锚行里的单位数值必须在工件有同值字段且有 `authority[]` 指位）③结构化 `authority`
    行内容校验（逐条读 `file/line/contains`，被引行须确含被引串）④锚行 md5 漂移（锚行 md5 =
    `budget.anchor.md5` = 唯一正文件渲染 md5）。**覆盖范围：本判据只覆盖 `delegation_anchor.txt` 与
    `budget.json`，不覆盖委派文本本身**（未观测 ≠ 阴性）；历史轮次按生效起点 `2026-09-15` 豁免，
    输出显式写「未覆盖/未观测」；单位面只归一 `个/条/s·秒` 三档；
  - `[P-20]…[P-24]` = src-flow.md S5 收口补充条款 + src-tool-routing.md §十四/§十五（覆盖面/过程闸/止损）。
  `--semantic` 严格度（**默认 warn=只报不拦**，保持既有流程退出码不变；正式收口须显式 `--semantic on`；
  off=跳过）：

  M1（NEG-1）阴性行四查字段齐（方法/参数名/参数位置/必需参数集）+ 一手来源=代码或抓包；
  M2（NEG-2）归因字段存在且取值 ∈{鉴权类·参数绑定类·真实异常类·拦截类}，并按取值附对应对照组成
     （组①同前缀不存在路径同码 / 组②带齐必需参数 vs 缺参数 / 组③同族不同前缀），拦截类另附可区分特征；
  M3（NEG-2/NEG-10）「未测成/不可判」不得记 tested-clear / budget-stop，且须进收口单列清单；
  M4（NEG-3）不一致信号格含 ≥2 条并列假设，每条带区分性验证记录；
  M5（NEG-4）同族对照工件已入证据（`family_matrix.py` 输出或手工对照表）且族内鉴权不一致的族逐个定性
     ——件缺失 ⇒ 报不达标并给出应生成的手工件名（不静默跳过）；
  M6（NEG-5）「按规则不测」的发现与线索账逐条对账，差集非空即报；
  M7（NEG-6）收敛声明必须附 NEG-1 四查回执（件缺失 ⇒ 给出应生成件名）；
  M8（NEG-7）面级成本算式「端点数 × 单点请求数 vs 预算」存在（探索图 facts 或矩阵）；
  M9（NEG-8）引用 artifacts/** 派生件处附抽验回执（件名·抽样量·命中问题）；
  M10（NEG-9）矩阵同时给逐端点判定数与行数（两层可见）+ 压缩留痕字段；矩阵行须有对应逐端点记录；
  M11（NEG-10）「不可判」项显式登记：终态 + 区分性设计缺失说明 + 阳性对照记录；
  M12（NEG-11）矩阵行证据 id 与证据索引/线索账可双向定位（判定性结论不得只躺在 evidence 文档里）；
  M13（NEG-12）量级/否定性表述所在结论句附前后对照原文，或已改标「未验证的推断」；
  M14（NEG-13）结论句强度与 evidenceLevel 匹配（impact⇒可写全量；confirmed⇒只写可复现；partial/unknown⇒迹象）；
  M16（NEG-15/接入点⑨）参考库引用留痕（**2026-09-15 M4 放开变体尝试后放宽**；口径唯一处＝
      src-tool-routing.md §十三第 6 条）只保留两条硬判据：①有留痕时四列齐（类型目录/文件·取用条目·
      对应 finding 或 intent·为何不取其余；无数据行时须有「本轮未取用+原因」声明）②「本轮未取用+原因」的原因
      须 ∈ 白名单 {类型不涉库 · 无引用需求 · 本轮无相关拦截}，白名单外（含「纪律所限」类不可判定理由）
      ⇒ 报不达标。**降级为提示补记（不再判 FAIL）**：报告/委派/证据出现库引用**形态**而留痕缺失（留痕推荐、
      可事后补）；存在 `{WORKSPACE_DIR}/.hostctl/register.jsonl` 命中拦截记录而无库引用行（拦截后查库为推荐）。
      引用形态判定不变：库名 + 路径样式 `<类型目录>/<文件>`；仅提及库名、库名落在挂载目录路径里、规则模板
      占位形态均**不构成引用**；无引用且无留痕 = 允许（不做变体枚举/--tamper 语义判定，交复核角色）；
  M19（**规则 5**，2026-09-18 业主裁定）换端点重跑：同一类型下的**每个候选 sink** 都跑**同一套变体**，
      且**每端点每套变体 ≤3 轮**。形态判据：矩阵行自述存在多个候选 sink（多 sink/多候选/同族端点/另一端点/
      候选端点/其他端点/同族控制器）却无任何变体测试留痕 ⇒ 报；变体轮次疑似超上限（第4-9轮 / 4-9 轮变体）⇒ 报；
      矩阵自述「仅其一跑变体 / 只测了一个端点」却存在 `tested-clear` 格 ⇒ 报（该格只能记 `partial`）。
      口径唯一处＝`s4-common` §1「点到即止的粒度：点到即止 ≠ 点到就停」（本处只实现形态判据，不猜语义）；
  M20（**机制 1**，2026-09-18 业主拍板）action 清单做分母：认证后台 **action 全量清单件**
      （`evidence/action_inventory_*.md`，三来源合并件——页面内嵌 JS `$.ajax url:/form action`
      ＋ 响应解剖 ＋ 框架外推，逐行 控制器｜action｜是否已测｜结论）在盘且正文含「三来源/三路
      合并/三源合并」之一（1.24.0 F3-4 三形态任一）合并声明 ⇒ 缺失报；清单内逐行表行（判据
      1.24.0 F3-2＝≥4 列且首列非空，首列序号/控制器名均认）计数进输出（多匹配对账，不猜语义）；
      覆盖矩阵声明 M 与实测
      一致性归 `closeout_check.py` item17/item18。口径唯一处＝rules.md 后台测试流程纪律机制 1 条 / `s4-common` §8 M20；
  P-20 分母来源与已知盲区必须声明（分母不得是任何一张现成清单）；
  P-21 终态语义（tested-clear 判据来源 + 证据 id；budget-stop 三必填；覆盖率声明算术一致；聚合留痕与
     聚合 N vs 逐端点记录数一致）；
  P-22 波次证据端点/参数名与矩阵行、线索账交叉核对（--no-xref 关闭）；
  P-24 波次止损记录 evidence/stop-loss-log.md 存在且字段完整。  M22a（批G 1.43.0，warn）清点件「名称推断/猜测」来源须标『未回源·名称推断』并进矩阵「未测成·缺回源依据」行，标注缺失=提示；M22b（批G 1.43.0，FAIL）族级/全量否定句必附三要素（成员级逐端点明细指位／已判成员数·族总成员数／未判成员『未测成』原因），缺一 `--semantic on` 阻断；M22c（批G 1.43.0，warn）端点主键归一失败行=书写缺陷，`endpoint_cluegate.json` 命中≥1 被当新端点探测须列清单。

解析容错（以 comicweb.cn_20260910_160613 工件实测格式为基准）：
  清单模块行 = 「标签×N：token(注记) / token(注记)；标签×N：注记」与「- token → 注记」两种形态；
  括号（全角/半角）内的模块词元按别名处理，挂到该片段最后一个主模块（如 sqli_iu(sqli_login)），
  不计为独立模块；词元判定要求含字母数字（排除「未授权/弱口令」类 CJK 斜杠残片）；
  模块节 = 标题含「模块入口清单 / 登陆口专线 / 登录口专线 / 模块清单」的章节；
  矩阵行 = 「| # | 主类 | 格子 | 终态 | 证据编号 | 备注 |」，终态四档按前缀识别。
  匹配为启发式：类型内同名前缀/代表点采样行会承接同类型模块——输出逐模块覆盖明细
  （direct/part/category/exclusion + 命中矩阵行号）供复核员人工目检抽查。
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import closeout_check as _cc_src
from dataclasses import dataclass, field
from pathlib import Path

TERMINAL_STATES = ("tested-found", "tested-clear", "na", "budget-stop")
EXCLUDE_MARKERS = (
    "排除", "不测", "红线", "低危", "只记录", "死链", "禁测",
    "不收录", "不适用", "索引", "不构成", "低价值",
)
QUALIFIERS = ("不安全", "任意", "其他", "其余", "静态")
WEB_EXTS = ("php", "html", "htm", "asp", "aspx", "jsp", "jspx", "do", "action", "cgi")
SECTION_RE = re.compile(r"^#{1,6}\s+.*?(模块入口清单|登陆口专线|登录口专线|模块清单)")
TOKEN_RE = re.compile(r"[A-Za-z0-9_.\-/]+")
PAREN_RE = re.compile(r"[（(]([^（()）]*)[)）]")
DECLARED_MN_RE = re.compile(r"M\s*=\s*(\d+)\s*[/／]\s*N\s*=\s*(\d+)")
COUNT_SUFFIX_RE = re.compile(r"[×x]\d+\s*$")

# ---------------- 语义判据常量（P-20…P-24，2026-09-12） ----------------
UNTESTED_MARKERS = ("未测成", "untested")
CLEAR_BASIS_MARKERS = ("判据", "前置", "四查", "对照", "基线")
BUDGET_MEASURED_MARKERS = ("已测", "测到", "完成", "已按")
BUDGET_BASIS_MARKERS = ("预算", "时间", "窗口", "环境", "授权", "上限")
BUDGET_REST_MARKERS = ("未覆盖", "未测", "余量", "未触及")
BUDGET_ABUSE_MARKERS = (
    "无凭据", "未认证", "证据不足", "不可判", "判据不成立", "无判据",
    "fail-closed", "fail closed",
)
MECHANISM_WORDS = ("fail-closed", "fail closed", "鉴权", "未认证", "未授权", "控制器", "已拦截")
# 归因字段取值 = S4-common §8 NEG-2 四类（+「判据无效」用于明示无法归因）
ATTRIBUTION_VALUES = ("鉴权类", "参数绑定类", "真实异常类", "拦截类", "判据无效")
# ---------------- M1…M14 机器可检查项常量（判据口径同 skill-pilot\S4-common.SKILL.md §8） ----------------
NEG1_FIELD_MARKERS = ("方法", "参数名", "参数位置", "必需参数")
NEG1_SOURCE_MARKERS = ("代码", "抓包", "调用处", "真实流量", "一手来源")
CONTRAST_GROUPS = (
    ("不存在路径", "同码", "无区分力"),
    ("带齐", "缺参数", "不带参数", "参数缺失"),
    ("同族", "同前缀", "族内"),
)
# 归因取值 → 必须附带的对照组成（组0 是任何归因的前提）
ATTR_CONTRAST = {"鉴权类": 1, "参数绑定类": 1, "真实异常类": 0, "拦截类": 2, "判据无效": 0}
INTERCEPT_FEATURE_MARKERS = ("特征串", "体积", "模板指纹", "字节", "特征")
NEG3_SIGNAL_MARKERS = ("不一致", "矛盾", "不符", "异常码", "异常长度")
NEG3_HYPOTHESIS_RE = re.compile(r"假设|解读|两种可能|可能")
NEG3_VERIFY_RE = re.compile(r"区分性验证|区分验证|验证[①②③④一二三四1-4]|验证：|验证:")
NEG5_UNDECIDED_MARKERS = ("不测", "未测", "不收录", "暂不", "只登记")
NEG6_CONVERGE_RE = re.compile(r"已确认\s*\d|达到次数上限|次数上限|点?到即止上限|收敛")
NEG8_ARTIFACT_MARKERS = ("artifacts/", "artifacts\\", "派生件", "调用点清单")
# 面级成本算式：两个数之间允许夹算式文字（如「端点数 12 × 单点请求数 3」）
NEG7_BUDGET_RE = re.compile(r"\d+\s*[×x*][^0-9\n]{0,24}\d+")
NEG9_COMPRESS_MARKERS = ("压缩", "聚合", "逐端点", "留痕")
NEG10_UNDECIDABLE_RE = re.compile(r"不可判")
NEG10_DESIGN_MARKERS = ("区分性设计", "区分", "阳性对照", "已知正确")
NEG12_SCALE_MARKERS = ("全量", "不生效", "绕过", "无限制", "全部", "均为", "均无")
NEG12_INFERENCE_MARKER = "未验证的推断"
NEG13_IMPACT_MARKERS = ("影响已证", "impact", "已证影响")
NEG13_IMPACT_CLAIM = ("可读取", "可改写", "全量数据")
NEG13_CONFIRM_CLAIM = ("确认", "证实", "已证")
FIVEXX_RE = re.compile(r"(?<![0-9])5\d\d(?![0-9])|5xx", re.I)
COVER_CLAIM_RE = re.compile(r"覆盖\s*[：:]?\s*(\d+)\s*[/／]\s*(\d+)")
DIVIDE_SOURCE_RE = re.compile(r"分母来源")
BLINDSPOT_RE = re.compile(r"盲区")
AGG_CLAIM_RE = re.compile(r"(\d+)\s*(?:个|项|条|处)?\s*(?:端点|接口|路径)")
BREAKDOWN_RE = re.compile(
    r"(?:tested-found|tested-clear|budget-stop|na|未测成|判据无效|不可判)\s*[=＝:：]?\s*\d+|分布"
)
PLACEHOLDER_CELLS = ("", "-", "—", "–", "无", "n/a", "待补", "todo", "tbd", "未知")
ENDPOINT_TOKEN_RE = re.compile(r"(?<![\w./])(/(?:[a-z0-9][\w\-]*)(?:/[\w\-.{}]+)+)")
PARAM_TOKEN_RE = re.compile(r"`([A-Za-z][A-Za-z0-9_]{3,})`")
FS_FIRST_SEGMENT = {
    "home", "etc", "usr", "tmp", "root", "var", "opt", "proc", "dev", "mnt",
    "srv", "boot", "media", "run", "sys", "users", "workspace",
}
ARTIFACT_TOKEN_NOISE = (
    "inventory", "ledger", "matrix", "evidence", "coverage", "review", "state",
    "anchor", "exploration", "sticky", "stop", "loss", "http", "hostctl",
    "bruteforce", "fingerprint", "extract", "render", "report", "findings",
    "delegation", "pending", "untested", "endpoint",
)


def is_module_token(token: str) -> bool:
    """模块名判定：带 Web 扩展名 / 下划线 / 路径分隔的 ASCII 词元，且必须含字母数字（排除斜杠残片与纯数字）。"""
    low = token.lower()
    if not low or low.isdigit():
        return False
    if not re.search(r"[a-z0-9]", low):
        return False
    if any(low.endswith("." + ext) for ext in WEB_EXTS):
        return True
    if "_" in low or "/" in low:
        return True
    return False


def full_variants(token: str) -> list[str]:
    """全名级变体：词元全名 + 去扩展名词干（≥2 字符）。"""
    low = token.lower()
    out: list[str] = []
    if len(low) >= 2:
        out.append(low)
    stem = re.sub(r"\.(?:%s)$" % "|".join(WEB_EXTS), "", low)
    if len(stem) >= 2 and stem not in out:
        out.append(stem)
    return out


def part_variants(token: str) -> list[str]:
    """分段级变体：路径/下划线/连字符分段；非尾段 ≥3 字符，尾段（区分性后缀）放宽到 ≥2 字符；剔除扩展名碎片。"""
    parts = [p for p in re.split(r"[/_.\-]+", token.lower()) if p]
    out: list[str] = []
    for idx, part in enumerate(parts):
        min_len = 2 if idx == len(parts) - 1 else 3
        if len(part) >= min_len and part not in WEB_EXTS and part not in out:
            out.append(part)
    return sorted(out, key=len, reverse=True)


@dataclass
class MatrixRow:
    no: str
    cat: str
    cell: str
    state: str
    evidence: str
    note: str
    lineno: int

    @property
    def state_key(self) -> str:
        for state in TERMINAL_STATES:
            if self.state.startswith(state):
                return state
        return "unknown"

    @property
    def terminal(self) -> bool:
        return self.state_key != "unknown"

    @property
    def untested(self) -> bool:
        """「未测成（附原因）」= 记录态但非覆盖态：计入矩阵行数、不计入已终态数（P-21）。"""
        state = self.state.casefold()
        return any(self.state.startswith(m) or state.startswith(m.casefold())
                   for m in UNTESTED_MARKERS)

    @property
    def text_blob(self) -> str:
        """语义判据的整行文本面（终态+证据+备注+格子）。"""
        return " | ".join((self.state, self.evidence, self.note, self.cell))

    @property
    def search_text(self) -> str:
        return "|".join((self.cat, self.cell, self.evidence, self.note)).casefold()

    @property
    def cell_tokens(self) -> list[str]:
        return [t for t in TOKEN_RE.findall(self.cell) if is_module_token(t)]


@dataclass
class Module:
    key: str
    display: str
    tokens: list[str] = field(default_factory=list)
    label: str = ""
    exclude: bool = False
    lines: list[int] = field(default_factory=list)

    def full_list(self) -> list[str]:
        out: list[str] = []
        for token in self.tokens:
            for variant in full_variants(token):
                if variant not in out:
                    out.append(variant)
        return out

    def part_list(self) -> list[str]:
        out: list[str] = []
        for token in self.tokens:
            for variant in part_variants(token):
                if variant not in out:
                    out.append(variant)
        return sorted(out, key=len, reverse=True)


def has_exclusion(text: str) -> bool:
    return any(marker in text for marker in EXCLUDE_MARKERS)


def label_core(label: str) -> str:
    return COUNT_SUFFIX_RE.sub("", label).strip()


def category_match(label: str, rows: list[MatrixRow]) -> MatrixRow | None:
    """类型标签 → 矩阵主类：精确同名优先，其次去限定词后的双向子串（≥2 字符）。"""
    core = label_core(label)
    if len(core) < 2:
        return None
    cands = [core.casefold()]
    for qualifier in QUALIFIERS:
        stripped = core.replace(qualifier, "").strip()
        if len(stripped) >= 2 and stripped.casefold() not in cands:
            cands.append(stripped.casefold())
    for row in rows:
        if row.terminal and row.cat.casefold() == cands[0]:
            return row
    for cand in cands:
        for row in rows:
            if row.terminal and (cand in row.cat.casefold() or row.cat.casefold() in cand):
                return row
    return None


def _dedup_tokens(tokens: list[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for token in tokens:
        low = token.lower()
        if low not in seen:
            seen.add(low)
            out.append(token)
    return out


def parse_inventory(text: str) -> list[Module]:
    """解析模块节（模块入口清单/登陆口专线等）→ 去重模块表（保留出现行号与行标签）。"""
    modules: dict[str, Module] = {}
    order: list[str] = []
    in_section = False
    for lineno, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line:
            continue
        if line.startswith("#"):
            in_section = bool(SECTION_RE.match(line))
            continue
        if not in_section:
            continue
        body = line[1:].strip() if line.startswith("-") else line
        line_label = ""
        head, sep, tail = body.partition("：")
        if sep and not any(is_module_token(t) for t in TOKEN_RE.findall(head)):
            line_label = head.strip()
            body = tail
        for segment in (s for s in re.split(r"[；;]", body) if s.strip()):
            seg_label = line_label
            seg_head, seg_sep, seg_tail = segment.partition("：")
            if seg_sep and not any(is_module_token(t) for t in TOKEN_RE.findall(seg_head)):
                seg_label = seg_head.strip()
                segment = seg_tail
            pieces = [p for p in re.split(r"\s+/\s+", segment) if p.strip()] or [segment]
            for piece in pieces:
                paren_groups = PAREN_RE.findall(piece)
                remainder = PAREN_RE.sub(" ", piece)
                main_tokens = _dedup_tokens(
                    t for t in TOKEN_RE.findall(remainder) if is_module_token(t)
                )
                alias_tokens = _dedup_tokens(
                    t for t in TOKEN_RE.findall(" ".join(paren_groups))
                    if is_module_token(t)
                )
                if not main_tokens and alias_tokens:
                    main_tokens, alias_tokens = alias_tokens, []
                if main_tokens:
                    last_module: Module | None = None
                    for token in main_tokens:
                        key = token.lower()
                        module = modules.get(key)
                        if module is None:
                            module = Module(key=key, display=token, tokens=[token])
                            modules[key] = module
                            order.append(key)
                        elif token not in module.tokens:
                            module.tokens.append(token)
                        if seg_label and not module.label:
                            module.label = seg_label
                        module.lines.append(lineno)
                        if has_exclusion(piece):
                            module.exclude = True
                        last_module = module
                    for token in alias_tokens:  # 别名挂到最后一个主模块，不单列
                        if last_module is not None and token.lower() not in (t.lower() for t in last_module.tokens):
                            last_module.tokens.append(token)
                    continue
                if not seg_label:
                    continue  # 无标签无词元的散文碎片，不构成模块
                key = seg_label.casefold()
                module = modules.get(key)
                if module is None:
                    module = Module(key=key, display=seg_label, label=seg_label)
                    modules[key] = module
                    order.append(key)
                module.lines.append(lineno)
                if has_exclusion(piece) or has_exclusion(seg_label):
                    module.exclude = True
    return [modules[k] for k in order]


def parse_matrix(text: str) -> list[MatrixRow]:
    rows: list[MatrixRow] = []
    for lineno, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line.startswith("|"):
            continue
        cells = [c.strip() for c in line.strip("|").split("|")]
        if len(cells) < 4:
            continue
        if cells[0] in ("#", "") or set(cells[0]) <= set("-: "):
            continue  # 表头/分隔行
        rows.append(MatrixRow(
            no=cells[0],
            cat=cells[1] if len(cells) > 1 else "",
            cell=cells[2] if len(cells) > 2 else "",
            state=cells[3] if len(cells) > 3 else "",
            evidence=cells[4] if len(cells) > 4 else "",
            note=cells[5] if len(cells) > 5 else "",
            lineno=lineno,
        ))
    return rows


def cover_module(module: Module, rows: list[MatrixRow]) -> tuple[str | None, MatrixRow | None]:
    """覆盖判定四段优先级：全名→格子/主类，全名→全行，分段→格子/主类，分段→全行；纯类型行退类型承接（仅整类不测）、排除集引用。"""
    fulls = module.full_list()
    parts = module.part_list()
    for row in rows:
        if any(variant in (row.cat + "|" + row.cell).casefold() for variant in fulls):
            return ("direct", row)
    for row in rows:
        if any(variant in row.search_text for variant in fulls):
            return ("direct", row)
    for row in rows:
        if any(variant in (row.cat + "|" + row.cell).casefold() for variant in parts):
            return ("part", row)
    for row in rows:
        if any(variant in row.search_text for variant in parts):
            return ("part", row)
    # category 承接仅限纯类型清单行（无具体模块名 token）：承接目标必须 na/budget-stop（整类不测）。
    # 带具体模块名的条目（direct/part 失败者）禁止类型承接——防代表点聚合吞掉单模块缺失（G1 事故镜像，2026-09-10 反测实锤）。
    if module.label and not module.tokens:
        row = category_match(module.label, rows)
        if row is not None and row.terminal in ("na", "budget-stop"):
            return ("category", row)
    if module.exclude:
        return ("exclusion", None)
    return (None, None)


def reverse_diff(rows: list[MatrixRow], inventory_text: str) -> tuple[list[MatrixRow], list[MatrixRow]]:
    """矩阵行回指检查：格子带模块词元但全文回指不到清单 → 反向差集；格子无模块词元 → 聚合行。"""
    inventory_casefold = inventory_text.casefold()
    unmatched: list[MatrixRow] = []
    aggregates: list[MatrixRow] = []
    for row in rows:
        tokens = row.cell_tokens
        if not tokens:
            aggregates.append(row)
            continue
        if not any(
            any(variant in inventory_casefold for variant in full_variants(token) + part_variants(token))
            for token in tokens
        ):
            unmatched.append(row)
    return unmatched, aggregates


@dataclass
class PerEndpointRow:
    endpoint: str
    module: str
    state: str
    evidence: str
    lineno: int


def parse_table_rows(text: str, min_cells: int = 3) -> list[tuple[list[str], int]]:
    """通用 markdown 表行解析：跳过表头（下一非空行是 |---| 分隔行的那一行）与分隔行 → [(cells, lineno)]。"""
    lines = text.splitlines()
    out: list[tuple[list[str], int]] = []
    for idx, raw in enumerate(lines):
        line = raw.strip()
        if not line.startswith("|"):
            continue
        cells = [c.strip() for c in line.strip("|").split("|")]
        if len(cells) < min_cells:
            continue
        if cells[0] in ("#", "") or set(cells[0]) <= set("-: "):
            continue
        nxt = ""
        for nxt_raw in lines[idx + 1:]:
            if nxt_raw.strip():
                nxt = nxt_raw.strip()
                break
        if nxt.startswith("|") and set(nxt.strip("|").replace("|", "")) <= set("-: "):
            continue  # 表头行
        out.append((cells, idx + 1))
    return out


def module_key_of(text: str) -> str:
    """从端点/模块串取模块键：最后一个模块词元（去扩展名），无词元则取全串。"""
    tokens = [t for t in TOKEN_RE.findall(text) if is_module_token(t)]
    if not tokens:
        return text.strip().casefold()
    return tokens[-1].lower()


def parse_per_endpoint(text: str) -> list[PerEndpointRow]:
    """逐端点判定分布表解析：首行 `| 端点 | 模块 | 终态 | 证据 |`（3 列时第 2 列视作终态、模块由端点推导）。"""
    out: list[PerEndpointRow] = []
    for cells, lineno in parse_table_rows(text, min_cells=3):
        if len(cells) >= 4:
            endpoint, module, state, evidence = cells[0], cells[1], cells[2], cells[3]
        else:
            endpoint, module, state, evidence = cells[0], "", cells[1], cells[2]
        if not module:
            module = module_key_of(endpoint)
        out.append(PerEndpointRow(endpoint, module, state, evidence, lineno))
    return out


def _is_placeholder(text: str) -> bool:
    return text.strip().casefold() in PLACEHOLDER_CELLS


def _evidence_id_ok(text: str) -> bool:
    return bool(re.search(r"ev[-_]?\d+|f[-_]\d+|[a-z_]+\d+|\.md|\.txt|evidence", text, re.I))


def _row_evidence_text(row: MatrixRow, workspace: Path) -> str:
    """行文本 + 该行证据/备注里可解析到的工件正文（限 5 件；用于把「写进证据但未写进格」的内容计入判据面）。"""
    text = row.text_blob
    refs = re.findall(r"[A-Za-z0-9_\-./\\]+\.(?:md|txt|json|jsonl|log)", row.evidence + " " + row.note)
    chunks: list[str] = []
    for ref in refs[:5]:
        for cand in (workspace / ref, workspace / "evidence" / Path(ref).name):
            try:
                if cand.is_file():
                    chunks.append(cand.read_text(encoding="utf-8", errors="replace"))
                    break
            except OSError:
                continue
    return text + "\n" + "\n".join(chunks)


# ---- M21 / 委派数值工件化（判据单源＝closeout_check.py::delegation_receipt_check，本件 :661 薄封装保签名转调）----
# 口径同 init_workspace.py：结构化 authority 行内容校验（_verify_authority）与锚行唯一正文件渲染
# （_render_anchor）——本工具**不复制**那两条正文，只按同一结构化字段口径逐条机检。
# 覆盖范围（条款正文同文，orch-common §2.2）：只覆盖 delegation_anchor.txt 与 budget.json，
# **不覆盖委派文本本身**（未观测 ≠ 阴性）。
M3_EFFECTIVE_FROM = "2026-09-15"      # 判据生效起点：历史轮次追溯不适用（RC-9 生效轮次纪律）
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
# 单位数值：`第12条`（条款指位）与 `L43` 由 lookbehind 排除；无单位数字（404/153B/epoch/pid）天然不命中。
M3_UNIT_RE = re.compile(
    r"(?<![\w§])(?<!L)(?<!第)(\d+(?:\.\d+)?)\s*(条/波次|条|次|req/s|req|秒|s|分钟|min|个|%|pps)")
M3_UNIT_FIELD = {"个": "point_stop.confirm_max", "条": "sample.max", "s": "timeout_sec", "秒": "timeout_sec"}
M3_REQUIRED_FIELDS = ("schema", "effective.from_round", "anchor.md5", "anchor.bytes", "anchor.chars",
                      "point_stop.confirm_max", "sample.max", "timeout_sec", "authority", "receipt_required")
# 非不达标声明（豁免/覆盖范围）：由 main() 在语义判据段后打印，**不参与退出码**
SEMANTIC_NOTES: list[str] = []


def _m3_unit_numbers(text: str) -> list[tuple[str, str]]:
    """锚行里的单位数值 (数, 单位)；**条款指位形态排除**：`第 N 条`（含空格）不是配额数字。"""
    out: list[tuple[str, str]] = []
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


def _m3_repo_root(start: str) -> str:
    """向上探测仓库根：同时含 `workspace/rules-src` 与 `workspace/tools` 的目录（与 cwd 无关、与落位无关）。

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


def _m3_anchor_render_md5() -> str:
    """当前唯一正文件渲染的锚行 md5 —— **复用实装件** `init_workspace.py::_render_anchor()`，不另写渲染。"""
    import importlib.machinery
    import importlib.util
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "init_workspace.py")
    if not os.path.isfile(path):
        raise RuntimeError("实装件缺失：%s（无法取得当前锚行渲染基准）" % path)
    name = "m3_anchor_renderer_for_matrix_audit"
    if name not in sys.modules:
        loader = importlib.machinery.SourceFileLoader(name, path)
        spec = importlib.util.spec_from_loader(name, loader)
        mod = importlib.util.module_from_spec(spec)
        sys.modules[name] = mod
        loader.exec_module(mod)
    return hashlib.md5(sys.modules[name]._render_anchor().encode("utf-8")).hexdigest()


def m3_delegation_receipt_check(workspace: Path) -> list[str]:
    """M21 四判据单源＝closeout_check.py::delegation_receipt_check（薄封装保签名转调，M21）。"""
    ok, detail = _cc_src.delegation_receipt_check(str(workspace))
    if ok:
        SEMANTIC_NOTES.append(detail)
        return []
    return ["[M21] " + detail]


def stamp_or_today(stamp):
    """轮次戳（YYYYMMDD）为空时退回今天，用于「生效起点落在未来」判定。"""
    import datetime
    return stamp or datetime.date.today().strftime("%Y%m%d")


# ---- M15（NEG-14）越界线索六字段同帐登记 ＋ 矩阵引用注记（2026-09-15 机器化）----
# 六字段正文只定义于 orch-common §2.2「越界线索回执」；本工具只按字段名/取值机检，不复制正文。
M15_MARKER = "越界线索"
M15_FIELDS = (
    ("位置", ("位置",)),
    ("现象原文逐字", ("现象",)),
    ("扩展理由", ("为何可能可扩展", "扩展理由", "理由")),
    ("复现件路径", ("复现",)),
    ("置信度", ("置信度",)),
    ("建议归属类型", ("建议归属", "归属类型", "归属")),
)
M15_NONE_RE = re.compile(r"越界线索[\s：:]{0,8}无|无越界线索|越界线索栏[^。\n]{0,10}无")
M15_CONF_RE = re.compile(r"置信度[^。\n]{0,12}?[：:]?\s*(speculative|plausible)")
M15_END_RE = re.compile(r"^#{1,6}\s|^>\s|^---")


def _m15_entries(section: str) -> list[str]:
    """取「越界线索」栏的条目（列表项/表格行起头，续行并入）；只保留含字段标记的条目。"""
    entries: list[str] = []
    cur = None
    for line in section.split("\n")[1:]:
        stripped = line.strip()
        if M15_END_RE.match(stripped):
            break
        if not stripped:
            if cur is not None:
                entries.append(cur)
                cur = None
            continue
        if re.match(r"^\s*(?:[-*+]|\d+[.、)]|\|)", line) or cur is None:
            if cur is not None:
                entries.append(cur)
            cur = line
        else:
            cur = (cur or "") + " " + line
    if cur is not None:
        entries.append(cur)
    return [e for e in entries if any(k in e for _n, keys in M15_FIELDS for k in keys)]


def m15_clue_checks(matrix_text: str, workspace: Path, clues_path: Path) -> list[str]:
    """M15（NEG-14）机器可检查项：线索账/`operation_intent` 栏 ＋ 矩阵引用注记 ＋ 六字段逐条。"""
    bad: list[str] = []
    clue_text = clues_path.read_text(encoding="utf-8", errors="replace") if clues_path.is_file() else ""
    intent_p = Path(workspace) / "evidence" / "operation_intent.md"
    intent_text = intent_p.read_text(encoding="utf-8", errors="replace") if intent_p.is_file() else ""
    ledger = clue_text + "\n" + intent_text
    declared_none = bool(M15_NONE_RE.search(ledger + "\n" + matrix_text))
    idx = ledger.find(M15_MARKER)
    if idx < 0:
        if not declared_none:
            bad.append("[M15] 线索账与 operation_intent 均无「越界线索」栏，且未显式写「无」"
                       "（无则显式写「无」；件缺失 ⇒ 应生成 %s 的「越界线索」栏，"
                       "六字段正文见 orch-common §2.2）" % clues_path)
        return bad
    entries = _m15_entries(ledger[idx:])
    if not entries:
        if not declared_none:
            bad.append("[M15] 线索账「越界线索」栏为空且未显式写「无」（空节不成立）")
        return bad
    if M15_MARKER not in matrix_text:
        bad.append("[M15] 线索账有 %d 条越界线索但覆盖矩阵无显式引用注记（P-25：矩阵引用注记可见）"
                   % len(entries))
    for no, body in enumerate(entries, 1):
        miss = [name for name, keys in M15_FIELDS if not any(k in body for k in keys)]
        if miss:
            bad.append("[M15] 越界线索 #%d 缺字段：%s（六字段正文见 orch-common §2.2「越界线索回执」）"
                       % (no, "/".join(miss)))
        elif not M15_CONF_RE.search(body):
            bad.append("[M15] 越界线索 #%d 置信度取值须 ∈ {speculative, plausible}" % no)
    return bad


def neg_clause_checks(
    matrix_text: str,
    rows: list[MatrixRow],
    workspace: Path,
    per_endpoint_path: Path,
    clues_path: Path,
    untested_path: Path,
    family_matrix_path: Path,
) -> list[str]:
    """S4-common §8（NEG-1…NEG-13）的机器可检查项 M1…M14 → 逐条带 [M#] 编号的不达标项。

    判据口径同 `skill-pilot\\S4-common.SKILL.md` §8 机器可检查项清单（M1…M14），便于复核员/审计
    把工具输出对回条款编号。件缺失类判据（M5/M8/M9）**不静默跳过**，一律报不达标并给出应生成的手工件名。
    """
    bad: list[str] = []
    ev_dir = workspace / "evidence"

    # ---- M1（NEG-1）阴性行四查字段 + 一手来源 ----
    for row in rows:
        if row.state_key != "tested-clear":
            continue
        scope = _row_evidence_text(row, workspace)
        missing = [m for m in NEG1_FIELD_MARKERS if m not in scope]
        if missing:
            bad.append(f"[M1] L{row.lineno} #{row.no} 阴性/未命中行缺 NEG-1 四查字段：{'/'.join(missing)}"
                       "（方法/参数名/参数位置/必需参数集；四项的一手来源只能是代码或抓包）")
        elif not any(m in scope for m in NEG1_SOURCE_MARKERS):
            bad.append(f"[M1] L{row.lineno} #{row.no} 四查未标注一手来源=代码或抓包（未抽验的派生件不得作依据）")

    # ---- M2（NEG-2）归因字段 + 三组区分性对照 + 拦截类可区分特征 ----
    attributed: list[tuple[MatrixRow, list[str]]] = []
    for row in rows:
        text = _row_evidence_text(row, workspace)
        if not (FIVEXX_RE.search(text) or any(w in text.casefold() for w in MECHANISM_WORDS)):
            continue
        values = [v for v in ATTRIBUTION_VALUES if v in text]
        if not values:
            bad.append(f"[M2] L{row.lineno} #{row.no} 缺归因字段（取值 ∈ 鉴权类·参数绑定类·真实异常类·拦截类）"
                       "——通用 5xx/错误体不得断言机制层结论，须归入「未测成」")
            continue
        attributed.append((row, values))
        if "拦截类" in values and not any(m in text for m in INTERCEPT_FEATURE_MARKERS):
            bad.append(f"[M2] L{row.lineno} #{row.no} 拦截类归因缺可区分特征（特征串/体积/模板指纹——不能只看状态码）")
    if attributed:
        scope = matrix_text + "\n" + "\n".join(_row_evidence_text(r, workspace) for r, _ in attributed)
        required: set[int] = {0}  # 组0（同前缀不存在路径同码对照）是任何归因的前提
        for _, values in attributed:
            for value in values:
                required.add(ATTR_CONTRAST.get(value, 0))
        for idx in sorted(required):
            group = CONTRAST_GROUPS[idx]
            if not any(m in scope for m in group):
                bad.append(f"[M2] 归因行存在但缺对照组{'①②③'[idx]}：{'/'.join(group)}"
                           "（三组对照原文齐：同前缀不存在路径同码 / 带齐必需参数 vs 缺参数 / 同族不同前缀）")

    # ---- M3（NEG-2/NEG-10 + 跨包裁定）第五标签「未测成」的映射与判据字段 ----
    for row in rows:
        text = row.text_blob
        invalid_basis = any(m in text for m in ("判据无效", "无区分力", "不可判", "证据不足", "无法归因"))
        if row.untested:
            if "tested-clear" in text.casefold() or ("未命中" in text and not invalid_basis):
                bad.append(f"[M3] L{row.lineno} #{row.no} 终态为「未测成」却同时承载 tested-clear/未命中语义"
                           "（判据无效的行不得按阴性记；平台侧对判据无效的收口：改记未测成（untested-list 登「未测成／未测成·不可判」）并在 reason 前缀「判据无效·」——不得记为 budget-stop（budget-stop 语义=已按判据测过因预算停止；与 closeout_check 同源判据，改任何一侧必须双向同步））")
            if not invalid_basis:
                bad.append(f"[M3] L{row.lineno} #{row.no} 终态为「未测成」但判据字段未标无效"
                           "（须写明 reason=判据无效/不可判/证据不足/无法归因）")
        elif row.state_key in ("tested-clear", "budget-stop") and invalid_basis:
            bad.append(f"[M3] L{row.lineno} #{row.no} 终态记 {row.state_key} 但判据字段标为无效"
                       "（判据无效的行必须改记「未测成」/「未测成·不可判」并进收口单列清单）")

    # ---- M4（NEG-3）不一致信号格须 ≥2 条并列假设，各带一条区分性验证 ----
    for row in rows:
        text = _row_evidence_text(row, workspace)
        if not any(m in text for m in NEG3_SIGNAL_MARKERS):
            continue
        hypotheses = len(NEG3_HYPOTHESIS_RE.findall(text))
        verifies = len(NEG3_VERIFY_RE.findall(text))
        if hypotheses < 2 or verifies < 2:
            bad.append(f"[M4] L{row.lineno} #{row.no} 不一致信号格并列假设/区分性验证不足"
                       f"（实测 假设标记 {hypotheses} / 验证标记 {verifies}，须 ≥2 且每条各带一条区分性验证）")

    # ---- M5（NEG-4）同族对照工件（件缺失不静默跳过） ----
    if not family_matrix_path.is_file():
        bad.append(f"[M5] 同族对照工件缺失：{family_matrix_path}（件缺失 ⇒ 应生成：`family_matrix.py` 输出或手工"
                   "并列对照表，含同族各端点状态/鉴权差异/异常项 + 逐族定性）")
    else:
        fam_rows = parse_table_rows(family_matrix_path.read_text(encoding="utf-8", errors="replace"), min_cells=3)
        if not fam_rows:
            bad.append(f"[M5] 同族对照工件无可解析表行：{family_matrix_path.name}")
        for cells, lineno in fam_rows:
            joined = " | ".join(cells)
            if not any(m in joined for m in ("定性", "结论", "鉴权差异", "不一致")):
                bad.append(f"[M5] {family_matrix_path.name} L{lineno} 缺族内定性/鉴权差异列"
                           "（族内鉴权不一致的族须逐个定性）")

    # ---- M6（NEG-5）「按规则不测」发现须登记为线索（与线索账对账） ----
    undecided = [
        r for r in rows
        if any(m in r.text_blob for m in NEG5_UNDECIDED_MARKERS) and not r.untested
    ]
    if undecided:
        if not clues_path.is_file():
            bad.append(f"[M6] 矩阵存在 {len(undecided)} 行「按规则不测/不收录」发现但线索账缺失：{clues_path}"
                       "（登记为线索：位置+现象+不测依据；禁止静默蒸发）")
        else:
            clue_text = clues_path.read_text(encoding="utf-8", errors="replace")
            for row in undecided:
                keys = [t for t in TOKEN_RE.findall(row.cell) if is_module_token(t)] or [row.cell.strip()]
                if not any(k and k.casefold() in clue_text.casefold() for k in keys):
                    bad.append(f"[M6] L{row.lineno} #{row.no} 「按规则不测」发现未登记线索（线索账差集非空）")

    # ---- M7（NEG-6）收敛声明须附 NEG-1 四查回执 ----
    if NEG6_CONVERGE_RE.search(matrix_text):
        receipt = ev_dir / "neg1-receipt.md"
        scope = matrix_text + (receipt.read_text(encoding="utf-8", errors="replace") if receipt.is_file() else "")
        if not any(m in scope for m in ("四查", "NEG-1")):
            bad.append("[M7] 收敛声明（已确认 N / 达到次数上限）未附 NEG-1 四查回执"
                       f"（件缺失 ⇒ 应生成 {receipt}：逐点四查字段与一手来源）")

    # ---- M8（NEG-7）面级成本算式 ----
    graph = ev_dir / "free_exploration.md"
    scope = matrix_text + (graph.read_text(encoding="utf-8", errors="replace") if graph.is_file() else "")
    if not (NEG7_BUDGET_RE.search(scope) and "预算" in scope):
        where = (str(graph) if graph.is_file()
                 else f"{graph}（件缺失 ⇒ 应生成：探索图 facts 含「端点数 × 单点请求数 vs 预算」算式）")
        bad.append(f"[M8] 缺面级成本算式（端点数 × 单点请求数 vs 预算）：「预算不足」无算式不得作为不覆盖理由：{where}")

    # ---- M9（NEG-8）派生件抽验回执 ----
    if any(m in (matrix_text + scope) for m in NEG8_ARTIFACT_MARKERS):
        receipt = ev_dir / "artifact-sampling.md"
        if not receipt.is_file():
            bad.append(f"[M9] 引用 artifacts/** 派生件但缺抽验回执：件缺失 ⇒ 应生成 {receipt}"
                       "（件名 · 抽样量 · 命中问题 · 结论；未抽验的派生件不得作依据）")
        else:
            body = receipt.read_text(encoding="utf-8", errors="replace")
            need = [m for m in ("件名", "抽样", "命中") if m not in body]
            if need:
                bad.append(f"[M9] {receipt.name} 字段不完整：{'/'.join(need)}")

    # ---- M10（NEG-9）逐端点判定数与行数两层可见 + 压缩留痕 ----
    if per_endpoint_path.is_file():
        per_rows = parse_per_endpoint(per_endpoint_path.read_text(encoding="utf-8", errors="replace"))
        if any(AGG_CLAIM_RE.search(r.text_blob) for r in rows) and not any(
            m in matrix_text for m in NEG9_COMPRESS_MARKERS
        ):
            bad.append("[M10] 存在模块级聚合行但矩阵缺压缩留痕字段（压缩条数/压缩口径/原始判定存放位置）")
        for row in rows:
            keys = [t.casefold() for t in row.cell_tokens]
            if not keys:
                continue
            if not any(k and (k in p.module.casefold() or k in p.endpoint.casefold())
                       for p in per_rows for k in keys):
                bad.append(f"[M10] L{row.lineno} #{row.no} 矩阵行无对应逐端点判定记录"
                           f"（逐端点判定数与行数须两层可见；原始判定落 {per_endpoint_path.name}）")
        # 未测成* 的逐端点判定须与收口单列清单自洽（跨包裁定：不计入分子，单独报 N 行）
        per_untested = [
            p for p in per_rows
            if p.state.startswith(("未测成", "untested")) or NEG10_UNDECIDABLE_RE.search(p.state)
        ]
        if per_untested:
            ut_text = untested_path.read_text(encoding="utf-8", errors="replace") if untested_path.is_file() else ""
            for per_row in per_untested:
                if not ut_text or not (per_row.endpoint.casefold() in ut_text.casefold()
                                       or per_row.module.casefold() in ut_text.casefold()):
                    bad.append(f"[M10] 逐端点「{per_row.endpoint}」（{per_row.state}）未在收口单列清单可列出"
                               f"（{untested_path.name}）")

    # ---- M11（NEG-10）不可判项：终态 + 区分性设计缺失说明 + 阳性对照记录 ----
    for row in rows:
        text = _row_evidence_text(row, workspace)
        if not NEG10_UNDECIDABLE_RE.search(text):
            continue
        need = [m for m in ("区分性设计", "阳性对照") if m not in text]
        if need:
            bad.append(f"[M11] L{row.lineno} #{row.no} 不可判项缺：{'/'.join(need)}"
                       "（终态 + 区分性设计缺失说明 + 阳性对照记录）")

    # ---- M12（NEG-11）结论回填：矩阵行证据 id 与证据索引双向可定位 ----
    index_path = workspace / "evidence-index.md"
    if index_path.is_file():
        index_text = index_path.read_text(encoding="utf-8", errors="replace")
        for row in rows:
            if _is_placeholder(row.evidence):
                continue
            ids = re.findall(r"[A-Za-z]+[-_]?\d+", row.evidence)
            if ids and not any(i in index_text for i in ids):
                bad.append(f"[M12] L{row.lineno} #{row.no} 证据 id「{row.evidence}」在证据索引零命中"
                           "（判定性结论须回填矩阵行/线索账，且可双向定位）")

    # ---- M13（NEG-12）量级/否定性表述须附对照原文 ----
    for row in rows:
        text = _row_evidence_text(row, workspace)
        if not any(m in text for m in NEG12_SCALE_MARKERS):
            continue
        if NEG12_INFERENCE_MARKER in text:
            continue
        if not any(m in text for m in ("对照", "差分", "基线")):
            bad.append(f"[M13] L{row.lineno} #{row.no} 量级/否定性表述缺对照实验支撑"
                       "（前后对照原文，或改标「未验证的推断」）")

    # ---- M14（NEG-13）结论强度与 evidenceLevel 匹配 ----
    for row in rows:
        text = _row_evidence_text(row, workspace)
        if any(m in text for m in NEG13_IMPACT_CLAIM) and not any(m in text for m in NEG13_IMPACT_MARKERS):
            bad.append(f"[M14] L{row.lineno} #{row.no} 表述「可读取/可改写全量数据」但无 impact 影响已证证据"
                       "（confirmed 只写可复现；partial/unknown 只写迹象/未验证）")
        if any(m in text for m in NEG13_CONFIRM_CLAIM) and (
            _is_placeholder(row.evidence) or row.state_key == "na" or row.untested
        ):
            bad.append(f"[M14] L{row.lineno} #{row.no} 结论句强度超出证据等级"
                       "（未测成 / na / 无证据指位处不得写确认·证实）")

    # ---- M15（NEG-14）越界线索六字段同帐登记 ＋ 矩阵引用注记 ----
    bad.extend(m15_clue_checks(matrix_text, workspace, clues_path))

    # ---- M21 委派数值工件化（四判据；历史轮次豁免，覆盖声明入 SEMANTIC_NOTES）----
    bad.extend(m3_delegation_receipt_check(workspace))
    return bad


# ---- M16 / 接入点⑨：payload 参考库引用留痕（2026-09-14 接门禁；2026-09-15 M4 放宽）----
# 口径唯一处＝src-tool-routing.md §十三第 6 条；s4-common §8 NEG-15/M16、src-flow.md L130 接入点⑨ 为指位。
# 与 closeout_check.py 的同名实现必须同步（同一判据的工具面双落点）。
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


def payload_ref_candidates(ws: Path) -> list[Path]:
    """库引用扫描面 = 工作区根文件 + 指定交付/证据目录（确定性信号，不做全文递归）。"""
    out: list[Path] = []
    try:
        for name in os.listdir(ws):
            p = ws / name
            if p.is_file():
                out.append(p)
    except OSError:
        pass
    for d in PAYLOAD_REF_SCAN_DIRS:
        for root, dirs, files in os.walk(ws / d):
            dirs[:] = [x for x in dirs if x not in (".git", "__pycache__", "node_modules")]
            out.extend(Path(root) / name for name in files)
    return out


def payload_ref_references(ws: Path) -> tuple[list[str], int]:
    """(命中文件相对路径列表, 命中数)：匹配**引用形态**（库名 + 路径样式 `<类型目录>/<文件>`），跳过留痕件自身。"""
    ref = os.path.normcase(str(ws / PAYLOAD_REF_REL))
    hits: list[str] = []
    for p in payload_ref_candidates(ws):
        if os.path.normcase(str(p)) == ref or not str(p).lower().endswith(PAYLOAD_REF_EXTS):
            continue
        try:
            if p.stat().st_size > PAYLOAD_REF_MAX_BYTES:
                continue
            body = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if PAYLOAD_REF_LIB_RE.search(body):
            hits.append(os.path.relpath(str(p), str(ws)))
    return hits, len(hits)


def rule5_multi_sink_check(matrix_text: str, rows: list) -> list[str]:
    """M19（规则 5，2026-09-18 业主裁定）换端点重跑 → 不达标说明列表。

    口径唯一处＝`s4-common` §1「点到即止的粒度：点到即止 ≠ 点到就停」；本函数只实现形态判据。

    判据（形态级，不猜语义）：某类型行若**自述存在多个候选 sink**（触发表述），但**只对其中一个**
    给出了变体测试留痕（其余候选无变体轮次记录），则该格**不得标 `tested-clear`** —— 只能标 `partial`。
    另：变体轮次若显式超过硬上限（每端点每套变体 ≤3 轮）亦报。

    触发词保守：仅在矩阵自述「多 sink / 同族 / 另一端点 / 候选端点」类形态时启用，避免误伤。
    """
    bad: list[str] = []
    # 自述「多候选 sink」的形态标记
    multi_sink_markers = ("多 sink", "多个 sink", "多候选", "多个候选", "同族端点", "另一端点",
                          "候选端点", "其他端点", "同族控制器")
    # 变体测试留痕标记（有其一即认为该行有变体轮次记录）
    variant_markers = ("变体", "双扩展", "大小写", "尾点", "替代后缀", "绕过")
    for row in rows:
        blob = row.text_blob
        if not any(m in blob for m in multi_sink_markers):
            continue
        if not any(m in blob for m in variant_markers):
            bad.append(f"[M19] L{row.lineno} #{row.no} 自述存在多个候选 sink 但无任何变体测试留痕"
                       "（规则 5：换端点 ⇒ 同一套变体重跑一遍）")
            continue
        # 达硬上限的显式轮次记录（如「第4轮」「4 轮」）——仅提示，不猜语义
        if re.search(r"(第\s*[4-9]\s*轮|[4-9]\s*轮变体)", blob):
            bad.append(f"[M19] L{row.lineno} #{row.no} 变体轮次疑似超过硬上限"
                       "（规则 5：每端点每套变体 ≤3 轮；超轮次须改记 partial + 待办）")
    # 矩阵整体声明 `tested-clear` 但正文自述「仅其一跑变体」＝同形
    if "仅其一" in matrix_text or "只测了一个端点" in matrix_text:
        if re.search(r"\|\s*tested-clear\s*\|", matrix_text):
            bad.append("[M19] 矩阵自述「仅其一跑变体 / 只测了一个端点」却存在 tested-clear 格"
                       "（规则 5：该格只能记 partial）")
    return bad


def payload_ref_shape_check(ws: Path) -> tuple[bool, str]:
    """M16/⑨ 形态判据 → (ok, detail)。**2026-09-15 M4 放宽**：有引用**形态**无留痕＝提示补记（不再 FAIL，
    留痕推荐、可事后补）；无引用形态无留痕＝允许；有留痕时须四列齐（仍 FAIL）。

    拦截后处置与「未取用原因白名单」见下方 payload_ref_check 包装层（2026-09-15 / M4 放宽）。"""
    path = ws / PAYLOAD_REF_REL
    refs, n_refs = payload_ref_references(ws)
    ref_note = "库引用（引用形态）%d 个文件%s" % (n_refs, ("（%s）" % "、".join(refs[:3])) if refs else "")
    if not path.is_file():
        if refs:
            return True, "有%s 但留痕缺失 %s —— M16/⑨ **降级为提示补记**（2026-09-15 M4：留痕推荐、可事后补，已不判 FAIL；仅提及库名/挂载路径不算引用）" % (ref_note, PAYLOAD_REF_REL)
        return True, "无库引用形态（仅提及库名/挂载路径不算引用）且无留痕：允许（M16 口径②；若实际取用须补 %s）" % PAYLOAD_REF_REL
    text = path.read_text(encoding="utf-8", errors="replace")
    header: list[str] | None = None
    widths: list[int] = []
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
    path = ws / HOSTCTL_EVENT_REL
    if not path.is_file():
        return [], 0
    recs, total = [], 0
    for i, line in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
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
    path = ws / PAYLOAD_REF_REL
    if not path.is_file():
        return []
    table = []                     # [(是否分隔行, cells)]，按文件顺序；表头按「下一行是分隔行」结构判定
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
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
    path = ws / PAYLOAD_REF_REL
    if not path.is_file():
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


def semantic_checks(
    matrix_text: str,
    rows: list[MatrixRow],
    workspace: Path,
    per_endpoint_path: Path,
    clues_path: Path,
    untested_path: Path,
    stop_loss_path: Path,
    family_matrix_path: Path,
    xref: bool,
) -> list[str]:
    """语义判据 = M1…M21＋M22a-c（NEG 机器可检查项 + M21 委派数值工件化 + M22a-c 三判据）+ P-20…P-24 → 不达标项（空列表 = 全过）。"""
    SEMANTIC_NOTES.clear()
    bad: list[str] = neg_clause_checks(
        matrix_text, rows, workspace, per_endpoint_path, clues_path, untested_path, family_matrix_path,
    )

    # ① 分母来源与已知盲区（P-20）
    if not DIVIDE_SOURCE_RE.search(matrix_text):
        bad.append("[P-20] 矩阵未声明「分母来源」：分母怎么来的/谁枚举的/粒度到哪一层必须写在矩阵里"
                   "（分母不得是任何一张现成清单；且须附清单外发现通道）")
    if not BLINDSPOT_RE.search(matrix_text):
        bad.append("[P-20] 矩阵未声明分母来源的「已知盲区」（现成清单/目标自带表/被动源产出各自漏掉什么）")

    # ② 终态语义（P-21）
    for row in rows:
        text = row.text_blob
        if row.state_key == "tested-clear":
            if _is_placeholder(row.evidence) or not _evidence_id_ok(row.evidence):
                bad.append(f"[P-21] L{row.lineno} #{row.no} tested-clear 缺证据 id")
            if not any(m in text for m in CLEAR_BASIS_MARKERS):
                bad.append(f"[P-21] L{row.lineno} #{row.no} tested-clear 缺判据来源"
                           "（判据/前置/四查/对照/基线——阴性前置四查做到了哪几项）")
        elif row.state_key == "budget-stop":
            if _is_placeholder(row.evidence):
                bad.append(f"[P-21] L{row.lineno} #{row.no} budget-stop 缺证据 id/指位")
            if any(m in text for m in BUDGET_ABUSE_MARKERS):
                bad.append(f"[P-21] L{row.lineno} #{row.no} budget-stop 承载证据不足/判据无效类措辞"
                           "——须改记「未测成（附原因）」并进收口清单")
            missing = []
            if not any(m in text for m in BUDGET_MEASURED_MARKERS):
                missing.append("已测程度")
            if not any(m in text for m in BUDGET_BASIS_MARKERS):
                missing.append("停止依据")
            if not any(m in text for m in BUDGET_REST_MARKERS):
                missing.append("未覆盖面")
            if missing:
                bad.append(f"[P-21] L{row.lineno} #{row.no} budget-stop 缺必填项：{'/'.join(missing)}")

    # ③ 5xx 归因（P-21 硬句：5xx 不得断言机制层结论）
    for row in rows:
        text = row.text_blob
        if not FIVEXX_RE.search(text):
            continue
        mechanism = any(w in text.casefold() for w in MECHANISM_WORDS) or row.state_key in (
            "tested-clear", "budget-stop",
        )
        if not mechanism:
            continue
        if not any(v in text for v in ATTRIBUTION_VALUES):
            bad.append(f"[P-21] L{row.lineno} #{row.no} 以 5xx 作判据/断言机制层结论但缺归因字段"
                       "（鉴权类/参数绑定类/真实异常类/判据无效）——5xx 不得断言机制层结论")

    # ④ 未测成闭合（M3/P-21：所有「未测成*」行必须能在收口单列清单里被列出）
    untested_rows = [r for r in rows if r.untested]
    if untested_rows:
        if not untested_path.is_file():
            bad.append(f"[M3] 矩阵含 {len(untested_rows)} 行「未测成」但收口单列清单缺失：{untested_path}")
        else:
            ut_text = untested_path.read_text(encoding="utf-8", errors="replace")
            for row in untested_rows:
                keys = [row.no] + [t for t in TOKEN_RE.findall(row.cell) if is_module_token(t)]
                if not any(k and k.casefold() in ut_text.casefold() for k in keys):
                    bad.append(f"[M3] L{row.lineno} #{row.no} 未测成行未在收口单列清单中闭合"
                               f"（{untested_path.name}）")

    # ⑤ 覆盖率算术对账（P-21）
    n_terminal = sum(1 for r in rows if r.terminal)
    for claimed_m, claimed_n in COVER_CLAIM_RE.findall(matrix_text):
        if int(claimed_m) != len(rows) or int(claimed_n) != n_terminal:
            bad.append(f"[P-21] 覆盖率声明「覆盖 {claimed_m}/{claimed_n}」与台账不一致"
                       f"（实测 M={len(rows)} 行 / N={n_terminal} 已终态；未测成 {len(untested_rows)} 行不计入 N）")
    declared = DECLARED_MN_RE.search(matrix_text)
    if declared and (int(declared.group(1)) != len(rows) or int(declared.group(2)) != n_terminal):
        bad.append(f"[P-21] 文件头声明 M={declared.group(1)} / N={declared.group(2)} 与台账不一致"
                   f"（实测 M={len(rows)} / N={n_terminal}）")

    # ⑥ 聚合留痕 + ⑦ 聚合算术一致（P-21）
    per_rows: list[PerEndpointRow] = []
    if per_endpoint_path.is_file():
        per_rows = parse_per_endpoint(per_endpoint_path.read_text(encoding="utf-8", errors="replace"))
    else:
        bad.append(f"[P-21] 逐端点判定分布缺失：{per_endpoint_path}"
                   "（矩阵两层=逐端点判定分布 + 模块行终态；只给模块行=个体判定在聚合层丢失）")
    for row in rows:
        text = row.text_blob
        claim = AGG_CLAIM_RE.search(text)
        if claim is None:
            continue
        if not BREAKDOWN_RE.search(text):
            bad.append(f"[P-21] L{row.lineno} #{row.no} 聚合行声称 {claim.group(1)} 个端点/接口/路径"
                       "但未写明个体分布（聚合只允许压缩表述、不允许丢条目）")
        if per_rows:
            keys = [t.casefold() for t in row.cell_tokens] or [row.cell.casefold()]
            matched = [
                p for p in per_rows
                if any(k and (k in p.module.casefold() or p.module.casefold() in k
                              or k in p.endpoint.casefold()) for k in keys)
            ]
            claimed_k = int(claim.group(1))
            if matched and len(matched) != claimed_k:
                bad.append(f"[P-21] L{row.lineno} #{row.no} 聚合声称 {claimed_k} 个端点，"
                           f"与逐端点记录数 {len(matched)} 不一致（{per_endpoint_path.name}）")
    if per_rows:
        matrix_cf = matrix_text.casefold()
        orphan = [p for p in per_rows if p.module.casefold() not in matrix_cf
                  and p.endpoint.casefold() not in matrix_cf]
        if orphan:
            bad.append(f"[P-22] 逐端点记录 {len(orphan)} 条未回填矩阵"
                       f"（例：{', '.join(p.endpoint for p in orphan[:3])}）")

    # ⑧ 波次证据回填交叉核对（P-22）
    if xref:
        ev_dir = workspace / "evidence"
        skip = {path.resolve() for path in (per_endpoint_path, clues_path, untested_path,
                                            stop_loss_path, family_matrix_path,
                                            workspace / "evidence" / "payload_ref.md")}
        wave_files = []
        if ev_dir.is_dir():
            for path in sorted(ev_dir.glob("*.md")):
                try:
                    if path.resolve() in skip:
                        continue
                except OSError:
                    pass
                wave_files.append(path)
        if wave_files:
            clues_text = clues_path.read_text(encoding="utf-8", errors="replace") if clues_path.is_file() else ""
            hay = (matrix_text + "\n" + clues_text).casefold()
            miss_endpoint: list[str] = []
            miss_param: list[str] = []
            for path in wave_files:
                body = path.read_text(encoding="utf-8", errors="replace")
                for token in sorted(set(ENDPOINT_TOKEN_RE.findall(body))):
                    if token.strip("/").split("/")[0].casefold() in FS_FIRST_SEGMENT:
                        continue
                    if token.casefold() not in hay and token not in miss_endpoint:
                        miss_endpoint.append(token)
                for token in sorted(set(PARAM_TOKEN_RE.findall(body))):
                    low = token.casefold()
                    if any(noise in low for noise in ARTIFACT_TOKEN_NOISE):
                        continue
                    if not (any(ch.isupper() for ch in token) or "_" in token):
                        continue
                    if token not in (matrix_text + "\n" + clues_text) and token not in miss_param:
                        miss_param.append(token)
            if not clues_path.is_file() and (miss_endpoint or miss_param):
                bad.append(f"[P-22] 线索账缺失：{clues_path}（波次证据回填的核对面之一）")
            if miss_endpoint:
                bad.append(f"[P-22] 波次证据端点 {len(miss_endpoint)} 个未回填矩阵/线索账"
                           f"（例：{', '.join(miss_endpoint[:5])}）")
            if miss_param:
                bad.append(f"[P-22] 波次证据参数名 {len(miss_param)} 个未回填矩阵/线索账"
                           f"（例：{', '.join(miss_param[:5])}）")

    # ⑨ 波次止损记录（P-24）
    if not stop_loss_path.is_file():
        bad.append(f"[P-24] 波次止损记录缺失：{stop_loss_path}"
                   "（表列：波次|总尝试次数|突变判据与时刻|突变后继续尝试次数|处置）")
    else:
        stop_rows = parse_table_rows(stop_loss_path.read_text(encoding="utf-8", errors="replace"), min_cells=3)
        if not stop_rows:
            bad.append(f"[P-24] 止损记录无可解析表行：{stop_loss_path.name}")
        for cells, lineno in stop_rows:
            if len(cells) < 5:
                bad.append(f"[P-24] {stop_loss_path.name} L{lineno} 列数不足"
                           "（须 波次|总尝试次数|突变判据与时刻|突变后继续尝试次数|处置）")
                continue
            need = []
            if not re.search(r"\d", cells[1]):
                need.append("总尝试次数（数字）")
            if _is_placeholder(cells[2]):
                need.append("突变判据与时刻")
            if not re.search(r"\d", cells[3]):
                need.append("突变后继续尝试次数（数字）")
            if _is_placeholder(cells[4]):
                need.append("处置")
            if need:
                bad.append(f"[P-24] {stop_loss_path.name} L{lineno} 字段不完整：{'/'.join(need)}")

    # ---- M16（NEG-15）payload/AboutSecurity 参考库引用留痕（接入点⑨；2026-09-15 M4 放宽）----
    ref_ok, ref_detail = payload_ref_check(workspace)
    if not ref_ok:
        bad.append(f"[M16] {ref_detail}"
                   "（M4 后仍 FAIL 的两条=有留痕时四列齐 /「本轮未取用+原因」原因 ∈ 白名单 "
                   "{类型不涉库 · 无引用需求 · 本轮无相关拦截}；有引用无留痕与拦截后无库引用行已降级为"
                   "提示补记、不判 FAIL；口径唯一处=src-tool-routing.md §十三第 6 条）")

    # ---- M19（规则 5，2026-09-18 业主裁定）换端点重跑：多候选 sink 须各跑同一套变体 ----
    # 口径唯一处＝s4-common §1「点到即止的粒度：点到即止 ≠ 点到就停」；本处只实现形态判据。
    bad.extend(rule5_multi_sink_check(matrix_text, rows))

    # ---- M20（机制 1，2026-09-18 业主拍板）action 清单做分母 ----
    # 口径唯一处＝rules.md 后台测试流程纪律机制 1 条 / s4-common §8 M20。
    bad.extend(action_list_denominator_check(workspace))

    # ---- M22a/M22b/M22c（批G，1.43.0：来源层级 + 族级结论挂闸 + 端点主键归一）----
    # 口径唯一处＝s4-common §8 M22a/M22b/M22c 三行；M22b=FAIL（--semantic on 阻断），M22a/M22c=warn（提示不拦）。
    m22_bad, m22_notes = batchg_semantic_checks(matrix_text, rows, workspace)
    bad.extend(m22_bad)
    SEMANTIC_NOTES.extend(m22_notes)

    return bad


# ---- M20 表行与三来源判据（判据单源＝closeout_check.py item17/18，本件 :1634 薄封装保签名转调，不再各存独立拷贝，
# 各自身内注释同步，防单边漏改）----
# 表行判据（1.24.0 F3-2）：≥4 列且首列非空——4 个内容格×5 个竖线，首列有序号或控制器名均认
# （正文「控制器｜action｜是否已测｜结论」两态兼容；旧判据「首列数字」自本版回收）。
_ACTION_TABLE_ROW_RE = re.compile(r"\|\s*[^|\s][^|]*\|")


def is_action_table_row(ln: str) -> bool:
    """表行＝≥4 列且首列非空（1.24.0 F3-2：自「首列数字」判据对齐正文四列形态）。"""
    return ln.count("|") >= 5 and bool(_ACTION_TABLE_ROW_RE.match(ln))


# 三来源合并声明词表（1.24.0 F3-4）：「三来源／三路合并／三源合并」三形态任一即认——
# 仍要求三来源合并语义存在（词表封闭约束，不放宽为任意文本）。
THREE_SOURCE_PHRASES = ("三来源", "三路合并", "三源合并")


def has_three_source(txt: str) -> bool:
    """三来源合并声明三形态判定（1.24.0 F3-4）。"""
    return any(w in txt for w in THREE_SOURCE_PHRASES)


def action_list_denominator_check(workspace: Path) -> list[str]:
    """M20 判据单源＝closeout_check.py::action_list_denominator_check（薄封装保签名转调，M20）。"""
    ok, detail, unobs = _cc_src.action_list_denominator_check(
        str(workspace), str(workspace / "coverage-matrix.md"))
    if ok:
        SEMANTIC_NOTES.append(detail)
        return []
    return ["[M20] " + detail]


def main(argv: list[str] | None = None) -> int:
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, ValueError):
        pass
    parser = argparse.ArgumentParser(
        description="收口硬步骤机械对账：s2_inventory × coverage-matrix 差集 = 空（2026-09-10 comicweb 复盘 #1/#2/#14）",
    )
    parser.add_argument("workspace", help="任务工作区目录（读 evidence/s2_inventory.md 与 coverage-matrix.md）")
    parser.add_argument("--inventory", help="覆盖默认的 s2_inventory.md 路径")
    parser.add_argument("--matrix", help="覆盖默认的 coverage-matrix.md 路径")
    parser.add_argument("-q", "--quiet", action="store_true", help="只输出统计与差集，不列逐模块明细")
    parser.add_argument("--per-endpoint", help="逐端点判定分布表（默认 <workspace>/evidence/per-endpoint-states.md）")
    parser.add_argument("--clues", help="线索账（默认 <workspace>/evidence/clue-ledger.md）")
    parser.add_argument("--untested-list", help="未测成清单（默认 <workspace>/untested-list.md）")
    parser.add_argument("--stop-loss", help="波次止损记录（默认 <workspace>/evidence/stop-loss-log.md）")
    parser.add_argument("--family-matrix", help="同族对照工件（默认 <workspace>/evidence/family-matrix.md）")
    parser.add_argument("--semantic", choices=("on", "warn", "off"), default="warn",
                        help="语义判据（M1…M21＋M22a-c＋P-20…P-24）严格度：warn=只报不拦（默认，"
                             "保持既有流程退出码不变）；on=不达标即 exit 1（正式收口必须用）；off=跳过")
    parser.add_argument("--no-xref", action="store_true", help="关闭波次证据端点/参数名交叉核对（判据⑧）")
    args = parser.parse_args(argv)

    workspace = Path(args.workspace)
    inventory_path = Path(args.inventory) if args.inventory else workspace / "evidence" / "s2_inventory.md"
    matrix_path = Path(args.matrix) if args.matrix else workspace / "coverage-matrix.md"
    for path in (inventory_path, matrix_path):
        if not path.is_file():
            print(f"[错误] 工件缺失: {path}")
            if path == matrix_path:
                legacy = [p for p in (workspace / "coverage_matrix.md",
                                      workspace / "evidence" / "coverage_matrix.md") if p.is_file()]
                if legacy:
                    print("[提示] 发现非规范名 %s，请重命名为 %s"
                          "（平台 gate P3 要求：coverage-matrix.md·工作区根目录）"
                          % ("、".join(str(p) for p in legacy), workspace / "coverage-matrix.md"))
            return 2
    inventory_text = inventory_path.read_text(encoding="utf-8", errors="replace")
    matrix_text = matrix_path.read_text(encoding="utf-8", errors="replace")

    modules = parse_inventory(inventory_text)
    rows = parse_matrix(matrix_text)
    if not modules:
        print(f"[错误] 清单未解析出模块（检查模块节标题：模块入口清单/登陆口专线）: {inventory_path}")
        return 2
    if not rows:
        print(f"[错误] 矩阵未解析出数据行（检查 | # | 主类 | 格子 | 终态 | 表格）: {matrix_path}")
        return 2

    state_counts = {state: 0 for state in TERMINAL_STATES}
    for row in rows:
        if row.terminal:
            state_counts[row.state_key] += 1
    m_total = len(rows)
    n_terminal = sum(state_counts.values())

    declared = DECLARED_MN_RE.search(matrix_text)
    declared_m = int(declared.group(1)) if declared else None
    declared_n = int(declared.group(2)) if declared else None

    reasons: dict[str, tuple[str | None, MatrixRow | None]] = {}
    missing: list[Module] = []
    reason_counts = {"direct": 0, "part": 0, "category": 0, "exclusion": 0}
    for module in modules:
        reason, row = cover_module(module, rows)
        reasons[module.key] = (reason, row)
        if reason is None:
            missing.append(module)
        else:
            reason_counts[reason] += 1

    reverse_unmatched, aggregates = reverse_diff(rows, inventory_text)

    print(f"== matrix_audit == workspace: {workspace}")
    print(f"[矩阵] {matrix_path.name}: M={m_total} 行 / N={n_terminal} 终态 | "
          + " ".join(f"{k}={v}" for k, v in state_counts.items()))
    if declared_m is not None:
        consistent = declared_m == m_total and declared_n == n_terminal
        print(f"[声明] 文件头声明 M={declared_m} / N={declared_n} → 与实测{'一致' if consistent else '不一致（漂移，需对账）'}")
    else:
        print("[声明] 文件头未找到 M=xx / N=xx 声明（跳过声明核对）")
    print(f"[清单] {inventory_path.name}: 模块 {len(modules)} 项 | "
          + " ".join(f"{k}={v}" for k, v in reason_counts.items())
          + f" | 差集={len(missing)}")

    per_endpoint_path = (Path(args.per_endpoint) if args.per_endpoint
                         else workspace / "evidence" / "per-endpoint-states.md")
    clues_path = Path(args.clues) if args.clues else workspace / "evidence" / "clue-ledger.md"
    untested_path = Path(args.untested_list) if args.untested_list else workspace / "untested-list.md"
    stop_loss_path = Path(args.stop_loss) if args.stop_loss else workspace / "evidence" / "stop-loss-log.md"
    family_matrix_path = (Path(args.family_matrix) if args.family_matrix
                          else workspace / "evidence" / "family-matrix.md")

    n_untested = sum(1 for row in rows if row.untested)
    semantic_fail: list[str] = []
    if args.semantic == "off":
        print("[语义] --semantic off：跳过 M1…M21＋M22a-c 与 P-20…P-24 判据（不得用于正式收口）")
    else:
        semantic_fail = semantic_checks(
            matrix_text, rows, workspace, per_endpoint_path, clues_path,
            untested_path, stop_loss_path, family_matrix_path, xref=not args.no_xref,
        )
        verdict = "全部通过" if not semantic_fail else f"{len(semantic_fail)} 项不达标"
        print(f"== 语义判据（M1…M21＋M22a-c＋P-20…P-24）: {verdict}（--semantic {args.semantic}；"
              f"矩阵 {m_total} 行 / 已终态 N={n_terminal} / 未测成 = {n_untested} 行【不计入覆盖率分子】）")
        if semantic_fail:
            tag = "[不达标]" if args.semantic == "on" else "[警告]"
            for item in semantic_fail:
                print(f"  {tag} {item}")
        for note in SEMANTIC_NOTES:
            print(f"  [覆盖声明] {note}")
    semantic_hard = bool(semantic_fail) and args.semantic == "on"

    if not args.quiet:
        for module in modules:
            reason, row = reasons[module.key]
            label = f" [{module.label}]" if module.label else ""
            aliases = [t for t in module.tokens[1:]]
            alias_note = f" (别名: {', '.join(aliases)})" if aliases else ""
            source = ",".join(map(str, module.lines))
            if reason in ("direct", "part", "category"):
                print(f"  - {module.display}{label}{alias_note} (清单 L{','.join(map(str, module.lines))}) "
                      f"→ {reason} 矩阵行#{row.no} (终态 {row.state})")
            elif reason == "exclusion":
                print(f"  - {module.display}{label}{alias_note} (清单 L{','.join(map(str, module.lines))}) → 显式排除集引用")
            else:
                print(f"  - {module.display}{label}{alias_note} (清单 L{','.join(map(str, module.lines))}) → [差集] 无终态行/无排除集引用/无类型承接")

    if missing:
        print(f"[差集] {len(missing)} 项非空 → 收口失败，报告不落盘（每模块三种合法去向：矩阵终态行/显式排除集引用/scope 外未确认归属）")
        print(f"[反向差集] {len(reverse_unmatched)} 项 | 聚合行 {len(aggregates)} 条（不计入）")
        return 1
    print("[差集] 0 项 → 盘点 × 矩阵差集 = 空（收口通过）")
    print(f"[反向差集] {len(reverse_unmatched)} 项（矩阵行无法回指清单，仅报告不拦截） | 聚合行 {len(aggregates)} 条（不计入）")
    if semantic_hard:
        print("[语义] 语义判据未过 → 收口不通过（整改后重跑）")
        return 1
    return 0


# ---- M22a/M22b/M22c（批G，1.43.0）判据面 ----
# 落位 EOF 的理由同 M21 v2：_selftest_1290_anchors.py ⑤3/⑤4 以 matrix_audit.py 判据行逐字内容为锚（内容锚，非行号），
# 前区增行破坏该锚 ⇒ 本批增量整段落文件末尾（校验点 894 之前零增行）。
# 各判据口径唯一处＝s4-common §8 M22a/M22b/M22c 三行（1.43.0 批G）。
_M22B_FAMILY_RE = re.compile(r"(全族|全部(?:端点|接口|路径)|所有端点|系统性(?:生效|适用)|全量(?:生效|无|不存在)|无一(?:端点)?(?:存在|生效))")
_M22B_NEGATIVE_WORDS = ("404", "401", "无鉴权", "无未授权", "不生效", "不存在", "无 X", "系统性地")
_M22B_DETAIL_MARKERS = ("逐端点", "成员级", "明细", "per-endpoint-states", "distribution", "分布")
_M22B_COUNT_MARKERS = ("已判", "族总", "N/", "/N", "/M", "M/N", "9/", "未判")
_M22B_REASON_MARKERS = ("未测成", "未测", "原因")


def batchg_semantic_checks(matrix_text, rows, workspace):
    """1.43.0 批G 语义三判据 → (bad, notes)。

    M22a（warn）  来源层级标注：清点件「名称推断/猜测」来源须标『未回源·名称推断』并进矩阵
                  「未测成·缺回源依据」；标注缺失=提示不拦（字典/JS/抓包三通道豁免）。
    M22b（FAIL）  族级/全量结论挂闸：族级/全量否定句必附三要素，缺一进 bad（--semantic on 阻断）。
    M22c（warn）  端点主键归一：endpoint_cluegate.json 归一失败行=书写缺陷；
                  命中≥1 被当新端点探测必列清单（提示不拦，破例须处置）。
    """
    bad: list[str] = []
    notes: list[str] = []
    ev = workspace / "evidence"
    inv_text = ""
    if ev.is_dir():
        for f in sorted(ev.glob("action_inventory_*.md")) + sorted(ev.glob("params_inventory_*.md")):
            try:
                inv_text += f.read_text(encoding="utf-8", errors="replace")
            except OSError:
                pass

    # ---- M22a：来源层级标注（warn）----
    if inv_text:
        guess_hits = [ln for ln in inv_text.split("\n") if "名称推断" in ln or "猜测" in ln or "名称猜测" in ln]
        if guess_hits and "未回源·名称推断" not in matrix_text and "缺回源依据" not in matrix_text:
            notes.append("[M22a] 清点件含「名称推断/猜测」来源 %d 行但矩阵无『未回源·名称推断 / 缺回源依据』"
                         "标注（warn：字典/JS/抓包三通道豁免，名称推断层必须显式标注）" % len(guess_hits))

    # ---- M22b：族级/全量结论挂闸（FAIL）----
    for row in rows:
        blob = row.text_blob
        if not _M22B_FAMILY_RE.search(blob):
            continue
        if not any(w in blob for w in _M22B_NEGATIVE_WORDS):
            continue
        missing = []
        if not any(m in blob for m in _M22B_DETAIL_MARKERS):
            missing.append("①成员级逐端点判定明细指位")
        if not any(m in blob for m in _M22B_COUNT_MARKERS):
            missing.append("②族内已判成员数/族总成员数")
        if not any(m in blob for m in _M22B_REASON_MARKERS):
            missing.append("③未判成员『未测成』原因")
        if missing:
            bad.append("[M22b] L%d #%s 族级/全量否定结论句缺三要素：%s"
                       "（族级/全量结论挂闸——缺一不得落族级结论；单点 404/401 外推整族=收口缺陷）"
                       % (row.lineno, row.no, "/".join(missing)))

    # ---- M22c：端点主键归一（warn）----
    gate = ev / "endpoint_cluegate.json"
    if gate.is_file():
        try:
            rep = json.loads(gate.read_text(encoding="utf-8", errors="replace"))
        except ValueError:
            rep = None
        if isinstance(rep, dict):
            bad_rows = [ep.get("key") or ep.get("path") for ep in rep.get("endpoints", [])
                        if not (ep.get("key") and " " in ep.get("key"))]
            if bad_rows:
                notes.append("[M22c] endpoint_cluegate.json 含 %d 行主键归一失败=书写缺陷（warn）：%s"
                             % (len(bad_rows), ", ".join(str(b) for b in bad_rows[:5])))
            unres = rep.get("unresolved")
            if isinstance(unres, list) and unres:
                notes.append("[M22c] endpoint_cluegate.json 命中≥1 被当新端点探测 %d 条（warn，破例须处置）：%s"
                             % (len(unres), ", ".join(str(u.get("key", "?")) for u in unres[:5])))
    return bad, notes


if __name__ == "__main__":
    sys.exit(main())
