#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""todo_audit.py —— 待办卡（`{WORKSPACE_DIR}/todo-card.md`）机械审计（常驻执行件）

判据**全部引自规则面**（`workspace\\rules-src\\skills\\src-flow-pipeline\\SKILL.md` §9 —— 本文件只做
机器可解析的抽取，**不复制规则正文**；规则面不可读 ⇒ 响亮报错，绝不放宽）：
  · §9.1 固定区：条目数（表头「固定区：N 条」）＋ N 条条目**逐字**（表行代码跨度）＋ 标题正则（§9.1 代码块）
  · §9.1 落盘条款：工件＝`{WORKSPACE_DIR}/todo-card.md`（**未落盘工件＝未建立待办＝收口差异**）
  · §9.3 动态区：`[待…]` 前缀（须与固定区正则可区分）＋ 每条**必须带对象指位**（线索账行/finding id/子代理 id）
  · §9.4 生命周期：pending → in_progress → completed，条目**不删**
  · §9.5 收口差异：未落盘／未销号 ⇒ 收口差异（不得写「已遵守」，判未收口）

卡格式（本工具唯一消费格式；不合规即判「格式漂移」，报告末尾给出示例行）::

    ## 固定区（N 条逐字）
    - [pending] [T0] 接手与开工初始化｜必读 …｜出口=…
    （N 行；状态 ∈ pending／in_progress／completed；`[TAG] …` 正文须与 §9.1 **逐字**一致）
    ## 动态区
    - [待裁定] <正文>（对象指位：finding f-3）

档位与退出码：
  默认（报告档）：结构／逐字／格式合法 ⇒ 0；结构破坏（缺条目／逐字漂移／重复／格式漂移）⇒ 1；卡缺失 ⇒ 2
  `--final`（严格档，S5 收口用）：在默认档之上追加「固定区 N 条全 `completed` ＋ 动态区清零」⇒ 未满足 ⇒ 1
  工具／环境错误（规则面不可读、卡不可读等）⇒ 1（**响亮报错**；不为变绿放宽判据）

用法::

    python todo_audit.py [<workspace_dir>] [--final] [--rules <src-flow-pipeline SKILL.md>]

只读：本工具**不写任何文件**（无 `--out`，报告只到 stdout）。
"""
from __future__ import annotations

import argparse
import os
import re
import sys

CARD_NAME = "todo-card.md"
EXIT_PASS, EXIT_FAIL, EXIT_MISSING = 0, 1, 2
STATUSES = ("pending", "in_progress", "completed")
# 规则面定位：主源（rules-src 单一事实源）→ 兜底（pilot 活树副本，manifest 登记为 expected=same）
RULE_CANDIDATES = (
    os.path.join("rules-src", "skills", "src-flow-pipeline", "SKILL.md"),
    os.path.join("rules", "skill-pilot", "FLOW-pipeline.SKILL.md"),
)
# §9.3「每条必须带对象指位」的机器判据（宽口径：命中任一即视为带指位）
PTR_RE = re.compile(
    r"finding|f-\d|session-|agent|子代理|id\s*[=:：]|evidence[\\/]|\.md\b|\.json\b|\.ya?ml\b|L\d+\b|台账|账行|矩阵|委派|工作区")
FORMAT_HINT = "  - [pending] [T0] 接手与开工初始化｜必读 src-flow-pipeline,orch-common｜出口=…（固定区逐字抄 §9.1）"
PROBLEM_HARD = ("missing", "extra", "drift", "dup", "fmt", "lifecycle", "dyn_left")


class CriteriaError(Exception):
    """规则面（§9）不可解析 —— 属工具/环境错误，按 FAIL(1) 响亮报错。"""


def _utf8_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass


def read_text(path: str) -> str:
    with open(path, "rb") as fh:
        raw = fh.read()
    return raw.decode("utf-8-sig", errors="replace").replace("\r\n", "\n")


def find_rules(cli_path):
    """规则面主源定位：--rules → <workspace>/rules-src/... → <workspace>/rules/skill-pilot/..."""
    if cli_path:
        if not os.path.isfile(cli_path):
            raise CriteriaError("--rules 指定的规则面不存在：%s" % cli_path)
        return os.path.abspath(cli_path)
    ws = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    for rel in RULE_CANDIDATES:
        p = os.path.join(ws, rel)
        if os.path.isfile(p):
            return p
    raise CriteriaError("规则面不可读：已尝试 %s" % "；".join(os.path.join(ws, r) for r in RULE_CANDIDATES))


def load_criteria(rules_path):
    """从 §9 抽取机器判据：条目数 / N 条逐字 / 标题正则 / 步号集合。"""
    lines = read_text(rules_path).split("\n")
    try:
        i0 = next(i for i, l in enumerate(lines) if l.startswith("### 9.1"))
        i1 = next(i for i in range(i0 + 1, len(lines)) if lines[i].startswith("### "))
    except StopIteration:
        raise CriteriaError("规则面缺少 §9.1 小节：%s" % rules_path)
    sect = lines[i0 + 1:i1]
    m = re.search(r"固定区[：:]\s*(\d+)\s*条", lines[i0])
    if not m:
        raise CriteriaError("§9.1 表头未声明「固定区：N 条」：%s" % lines[i0][:60])
    expected = int(m.group(1))
    items = [mm.group(1) for mm in (re.match(r"^\|\s*\d+\s*\|\s*`(.+)`\s*\|\s*$", l) for l in sect) if mm]
    rx = next((l.strip() for l in sect if l.strip().startswith("^\\[(")), None)
    if rx is None:
        raise CriteriaError("§9.1 未找到标题正则代码行")
    if len(items) != expected:
        raise CriteriaError("§9.1 条目数 %d ≠ 表头声明 %d（规则面自身不一致）" % (len(items), expected))
    tags_m = re.search(r"\^\\\[\(([^)]+)\)\\\]", rx)
    if not tags_m:
        raise CriteriaError("§9.1 标题正则未含步号分组：%s" % rx)
    tags = [t.replace("\\", "") for t in tags_m.group(1).split("|")]
    tag_re = re.compile(r"^\[(" + "|".join(re.escape(t) for t in tags) + r")\]")
    return {"path": rules_path, "expected": expected, "items": items, "title_re": rx,
            "tags": tags, "tag_re": tag_re}


ITEM_LINE_RE = re.compile(r"^\s*[-*+]?\s*\[(?P<status>[A-Za-z_]+)\]\s*(?P<item>\[[^\]]+\].*?)\s*$")
DYN_LINE_RE = re.compile(r"^\s*[-*+]?\s*\[(?P<prefix>待[^\]]*)\]\s*(?P<body>.+?)\s*$")


def parse_card(text, crit):
    """→ fixed[(lineno,status,item)], dyn[(lineno,prefix,body)], drift[(lineno,line)], other[int]"""
    fixed, dyn, drift, other = [], [], [], 0
    for i, line in enumerate(text.split("\n"), 1):
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        m = ITEM_LINE_RE.match(s)
        if m and crit["tag_re"].match(m.group("item")) and m.group("status") in STATUSES:
            fixed.append((i, m.group("status"), m.group("item")))
            continue
        d = DYN_LINE_RE.match(s)
        if d:
            dyn.append((i, d.group("prefix"), d.group("body")))
            continue
        if crit["tag_re"].search(s) or "｜必读" in s or "｜出口=" in s:
            drift.append((i, s))
            continue
        other += 1
    return fixed, dyn, drift, other


def tag_of(item):
    m = re.match(r"^\[([^\]]+)\]", item)
    return m.group(1) if m else "?"


def first_diff(a, b):
    for i, (x, y) in enumerate(zip(a, b)):
        if x != y:
            return i
    return min(len(a), len(b))


def audit(ws, final, crit):
    out, probs, warns = [], [], []
    card = os.path.join(ws, CARD_NAME)
    out.append("== 待办卡审计（todo_audit.py）==")
    out.append("  工作区    : %s" % ws)
    out.append("  规则面源  : %s" % crit["path"])
    out.append("  判据      : §9.1 固定区 %d 条逐字＋标题正则 / §9.3 动态区前缀与对象指位 / §9.4 生命周期 / §9.5 收口差异"
               % crit["expected"])
    out.append("  档位      : %s" % ("--final（严格：固定区全 completed ＋ 动态区清零）" if final else "默认（报告）"))
    out.append("  卡        : %s  [%s]" % (card, "存在" if os.path.isfile(card) else "缺失"))
    if not os.path.isfile(card):
        out += ["", "== 判定 ==",
                "  FAIL(MISSING)：未落盘工件＝未建立待办＝收口差异（§9.1 落盘条款／§9.5；按未执行计入，判未收口）",
                "  期望工件：{WORKSPACE_DIR}/%s（固定区 %d 条逐字＋动态区）" % (CARD_NAME, crit["expected"]),
                "  格式示例：" + FORMAT_HINT,
                "", "  退出码: %d（0=PASS / 1=FAIL / 2=MISSING）" % EXIT_MISSING]
        return "\n".join(out), EXIT_MISSING, probs, warns

    fixed, dyn, drift, other = parse_card(read_text(card), crit)
    item_by_tag = {tag_of(x): x for x in crit["items"]}
    seen = {}
    for ln, status, item in fixed:
        t = tag_of(item)
        if t in seen:
            probs.append(("dup", "固定区条目 %s 重复（第 %d 行与第 %d 行）" % (t, seen[t][0], ln)))
        else:
            seen[t] = (ln, status, item)

    out += ["", "== 固定区（§9.1 · %d 条逐字）==" % crit["expected"]]
    for n, want in enumerate(crit["items"], 1):
        t = tag_of(want)
        if t not in seen:
            out.append("  [FAIL] %d. %s  status=(缺失)  ← §9.1 逐字条目未落卡" % (n, want[:64]))
            probs.append(("missing", "固定区缺条目 %s：%s" % (t, want)))
            continue
        ln, status, got = seen[t]
        if got != want:
            k = first_diff(got, want)
            out.append("  [FAIL] %d. %s  status=%s  ← 逐字漂移@%d：实得「%s」/§9.1「%s」"
                       % (n, want[:64], status, k, got[max(0, k - 12):k + 12], want[max(0, k - 12):k + 12]))
            probs.append(("drift", "条目 %s 正文与 §9.1 不逐字（首个差异@%d）" % (t, k)))
        else:
            out.append("  [ OK ] %d. %s  status=%s（L%d）" % (n, want[:64], status, ln))
    for t, (ln, status, item) in sorted(seen.items(), key=lambda kv: kv[1][0]):
        if t not in item_by_tag:
            probs.append(("extra", "固定区出现 §9.1 之外的条目 %s（L%d）：%s" % (t, ln, item[:60])))
            out.append("  [FAIL] -- %s  ← §9.1 无此条目（L%d）" % (item[:64], ln))

    out += ["", "== 动态区（§9.3 · 前缀 [待…]，须带对象指位）=="]
    if not dyn:
        out.append("  [ OK ] 动态区为空")
    for ln, prefix, body in dyn:
        has_ptr = bool(PTR_RE.search(body))
        mark = "[ OK ]" if has_ptr else "[WARN]"
        out.append("  %s L%d [%s] %s%s" % (mark, ln, prefix, body[:70], "" if has_ptr else "  ← 未见对象指位"))
        if not has_ptr:
            msg = "动态区条目 L%d 未见对象指位（§9.3：线索账行／finding id／子代理 id）" % ln
            (probs if final else warns).append(("pointer", msg))

    out += ["", "== 格式（状态标记／可解析性）=="]
    if not drift:
        out.append("  [ OK ] 无格式漂移行（其余 %d 行为说明性文本，忽略）" % other)
    for ln, s in drift:
        probs.append(("fmt", "格式漂移 L%d：%s" % (ln, s[:70])))
        out.append("  [FAIL] L%d %s  ← 缺状态标记或非 §9.1 条目形态" % (ln, s[:70]))

    if final:
        out += ["", "== 收口档（--final）=="]
        bad = [(tag_of(x), ln, st) for ln, st, x in fixed if st != "completed"]
        for t, ln, st in bad:
            probs.append(("lifecycle", "条目 %s 未 completed（status=%s，L%d）" % (t, st, ln)))
        out.append("  %s 固定区全 completed（未完成 %d 条%s）"
                   % ("[ OK ]" if not bad else "[FAIL]", len(bad),
                      "：" + "、".join("%s=%s" % (t, st) for t, _l, st in bad) if bad else ""))
        if dyn:
            probs.append(("dyn_left", "动态区未清零（%d 条）：收口前须去向三选一（已派／已判不测并落账／已进报告）" % len(dyn)))
        out.append("  %s 动态区已清零（残留 %d 条）" % ("[ OK ]" if not dyn else "[FAIL]", len(dyn)))

    hard = [p for p in probs if p[0] in PROBLEM_HARD]
    code = EXIT_FAIL if hard else EXIT_PASS
    out += ["", "== 判定 =="]
    if not hard:
        out.append("  PASS（结构／逐字／格式合法%s）" % ("，收口档亦满足" if final else "；收口档请用 --final"))
    else:
        agg = {}
        for cls, msg in hard:
            agg.setdefault(cls, []).append(msg)
        out.append("  FAIL：%d 项 —— %s" % (len(hard), "；".join("%s×%d" % (k, len(v)) for k, v in sorted(agg.items()))))
        for cls, msg in hard[:12]:
            out.append("    - [%s] %s" % (cls, msg))
        out.append("  格式示例：" + FORMAT_HINT)
        out.append("  口径：§9.1 固定区逐字＋§9.3 动态区＋§9.4 生命周期＋§9.5 收口差异（未落盘/未销号＝收口差异）")
    if warns:
        out.append("  观察档（不阻断）：%d 项 —— %s" % (len(warns), "；".join(m for _c, m in warns)))
    out.append("  退出码: %d（0=PASS / 1=FAIL / 2=MISSING）" % code)
    return "\n".join(out), code, probs, warns


def main() -> int:
    _utf8_stdio()
    ap = argparse.ArgumentParser(description="待办卡机械审计（判据引自 rules-src §9）")
    ap.add_argument("workspace", nargs="?", default=os.getcwd(), help="工作区目录（默认 cwd）")
    ap.add_argument("--final", action="store_true", help="严格档（收口用）：固定区全 completed ＋ 动态区清零")
    ap.add_argument("--rules", help="规则面路径（默认 <workspace>/rules-src/skills/src-flow-pipeline/SKILL.md）")
    a = ap.parse_args()

    ws = os.path.abspath(a.workspace)
    try:
        crit = load_criteria(find_rules(a.rules))
    except CriteriaError as e:
        print("== 待办卡审计（todo_audit.py）==")
        print("  FAIL：规则面判据不可读 —— %s" % e)
        print("  （工具/环境错误：按 FAIL 处理，不放宽判据）")
        print("  退出码: %d（0=PASS / 1=FAIL / 2=MISSING）" % EXIT_FAIL)
        return EXIT_FAIL
    if not os.path.isdir(ws):
        print("== 待办卡审计（todo_audit.py）==")
        print("  FAIL：工作区不存在 —— %s" % ws)
        print("  退出码: %d（0=PASS / 1=FAIL / 2=MISSING）" % EXIT_FAIL)
        return EXIT_FAIL
    txt, code, _probs, _warns = audit(ws, a.final, crit)
    print(txt)
    return code


if __name__ == "__main__":
    sys.exit(main())
