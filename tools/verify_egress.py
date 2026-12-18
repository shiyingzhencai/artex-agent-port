#!/usr/bin/env python
"""出口自证校验器：逐条请求记录文件核 EGRESS 行。

用法：
    python verify_egress.py <证据目录或文件...>
    python verify_egress.py --all-files       # 严格档（对抗式自检，见规则 7）
    python verify_egress.py --self-test       # 内置负控（29 夹具，逐条断言，全过才 29/29）

背景：公益SRC 改版后代理不再由 dsh-proxy 在传输层强制，漏参数即静默直连（真实出口 IP
暴露）；既有门禁全是文本/结构判据，没有一条核「这一发请求实际走了什么出口」。
http_test.py 因此在每条落盘的 raw 请求/响应证据末尾追加一行自证：

    EGRESS tier=<B1|B2|B3|B4|B5> src=<default|cli|env> mode=<pool|vps|direct> proxy=<host:port|none>

本校验器把该行变成可机器判定的判据。规则（任一不满足即该文件 FAIL，打印文件名 + 原因）：
  1. 记录文件里**恰好一行** EGRESS 行；缺失、重复都 FAIL。
  2. **四个字段 tier/src/mode/proxy 全部必填**——少任何一个即 FAIL（缺字段时错误信息点名缺哪个）。
     取值：tier 取 B1..B5；mode 取 pool/vps/direct；src 取 default/cli/env；取值非法 FAIL。
     src 曾经是可选字段，导致 `EGRESS tier=B2 mode=pool proxy=h:1`（缺 src 的旧
     js_recon.py 产物）被判成「合法」——自证行的字段集必须与生成端一致，缺字段就是坏记录。
  3. proxy 必须非空、必须是 host[:port] 形态、**不得带凭据**（出现 @ / user:pass / scheme:// 即 FAIL）。
  4. 声明与实际必须自洽：mode=direct 必须 proxy=none；mode=pool|vps 必须 proxy 非 none
     （「声称走池、实际无代理」正是静默直连的形态）。
  5. 档位与出口必须自洽（自洽矩阵，与 http_test.py 的推导同源）：
       B1 要求 direct 且 proxy=none   （B1 = 本地直连白名单档；带代理即档位写错）
       B2 要求 pool                   （B2 = 脏池 rotate）
       B3 要求 pool                   （B3 = 粘性池，不 rotate）
       B4 要求 vps                    （B4 = VPS 主 IP 牺牲出口）
       B5 不允许出现                   （B5 = 封存档：封存目标不得发出任何请求）
     回环/内网目标的合法直连由 B1 表达（src-tool-routing.md §三/§四.7、§四.9），因此 B2/B3/B4
     出现 mode=direct 一律判 FAIL——那正是「委派档位与实际出口对不上」。
  6. **文件级识别（默认档）**：记录文件 = 首行是 HTTP 请求/响应行，**或**文件内存在**行首**
     EGRESS 行（自证尝试）。只有**行内提及**（EGRESS 字样出现在行中间、且没有任何行首 EGRESS
     行）的文件不算记录文件——「提到 EGRESS」不等于「自证尝试」：叙述/派生输出（报告、复盘、
     上一轮的校验输出）引用自证字样是常态，判它们 FAIL 是假阳性，会让默认档在真实证据目录上
     直接失败。这类文件只进**提示层**：打印
     `提示：N 个文件内联提及 EGRESS 字样（非自证尝试，未计入判定）` 并列出前 10 条路径，
     不影响退出码。完全不含 EGRESS 字样的纯叙述文件跳过并打印跳过计数（跳过数可见，不是静默）。
     显式点名的单个文件与目录扫描共用同一判据（#17）：同一叙述文件按文件路径显式传入也只跳过，
     不因传法不同产生两套判据。
  7. **严格档 `--all-files`（对抗式自检）**：只要文件出现 EGRESS 字样（含行内提及）就一律
     当记录进入上述校验，解析不出「恰好一行规范四字段自证」即 FAIL——用来交叉验证默认档
     没有放过任何带字样的文件。空集合在两种档位下都不是合格。

   8. **注记件不是请求记录**：按文件名识别 `*_remark_*.md` / `egress_remark*` 注记件（复盘/说明
    文件，天然不含 EGRESS 自证行），一律跳过——不进记录判定、也不进行内提及提示。若输入
    集合只有注记件、没有任何请求记录，打印「注记件不适用」并按不适用处理（非 FAIL）。

退出码：0=全部合格（PASS）/仅注记件（注记件不适用，已明确说明无记录可校验），
        1=存在不合格文件（FAIL；空集合且非注记件仍是 FAIL），2=用法错误。
"""

import argparse
import contextlib
import io
import os
import re
import shutil
import sys
import tempfile
from typing import List, Tuple

# 记录文件判定（默认档）：首行是 HTTP 响应状态行/请求行，或文件里存在**行首** EGRESS 行。
# 判据是「自证尝试」而不是「提到 EGRESS」：叙述/派生输出在句子中间引用自证字样（如
# `- 出口自证：EGRESS tier=...`、`无 [EGRESS_WARN]`）不算记录文件，只汇总成提示，不判 FAIL。
# 严格档（--all-files）反过来：只要出现 EGRESS 字样就必须解析出规范自证行，否则 FAIL。
HTTP_STATUS_LINE = re.compile(r"^HTTP/\d(?:\.\d)?\s+\d{3}\b")
HTTP_REQUEST_LINE = re.compile(r"^[A-Z]{3,10}\s+\S+\s+HTTP/\d(?:\.\d)?$")
EGRESS_MENTION = "EGRESS"
# 行首 EGRESS 且其后紧跟空格/制表符：这是自证行的形态。空行 `EGRESS`（后面没字段）不算
# 自证尝试——`^EGRESS\s` 的 `\s` 会吃掉换行符，从而把孤立的 `EGRESS` 行也误判成自证行。
EGRESS_LINE_START = re.compile(r"^EGRESS[ \t]", re.M)
EGRESS_TOKEN = re.compile(r"^([a-z_]+)=(\S*)$")
TIERS = ("B1", "B2", "B3", "B4", "B5")
MODES = ("pool", "vps", "direct")
SRC_VALUES = ("default", "cli", "env")
# 规范自证行的完整字段集：四个都必填（与 http_test.py 的 format_egress_line 同源）。
REQUIRED_KEYS = ("tier", "src", "mode", "proxy")
OPTIONAL_KEYS = ()
# 自洽矩阵：档位 → 该档位唯一允许的 mode。B5 不在此表（封存档不允许出现任何自证行）。
TIER_MODE_MATRIX = {"B1": "direct", "B2": "pool", "B3": "pool", "B4": "vps"}
TIER_MODE_SEMANTICS = {
    "B1": "本地直连白名单",
    "B2": "脏池 rotate",
    "B3": "粘性池",
    "B4": "VPS 主 IP 牺牲出口",
    "B5": "封存不调用",
}
# host[:port]，允许 IPv6 方括号写法；出现 @ 或 scheme:// 由凭据/形态判据另行拒绝。
PROXY_HOSTPORT = re.compile(r"^(?:\[[0-9A-Fa-f:]+\]|[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)(?::\d{1,5})?$")
LOOKS_LIKE_CREDENTIAL = ("@", "://", "\\")
FIELDS_HINT = "tier/src/mode/proxy"
# 消息渲染用：拼进报告的原始片段先打码，判据与返回值语义不受影响。
_USERINFO_AT = re.compile(r"([A-Za-z][A-Za-z0-9+.\-]*://)?([^/\s@]*?)@")


def mask_credentials(text: str) -> str:
    """把 `[scheme://]user[:pass]@` 的 userinfo 打码，保留 scheme 与 host:port 便于定位。"""
    return _USERINFO_AT.sub(lambda m: "%s<userinfo已打码>@" % (m.group(1) or ""), text)


def describe_proxy_violation(proxy: str) -> str:
    """违规 proxy 值的可公开骨架：不回显原值，只留结构（含 @ 时保留 host:port）。"""
    if "@" in proxy:
        rendered = "<userinfo已打码>@%s" % proxy.rpartition("@")[2]
    elif "://" in proxy:
        rendered = "<scheme已打码>://%s" % proxy.split("://", 1)[1]
    elif "\\" in proxy:
        rendered = "<路径形态-已打码>"
    else:
        rendered = "<非法形态-已打码>"
    return mask_credentials(rendered)


def _reconfigure_stdio() -> None:
    """stdout/stderr 兜底 utf-8，避免非 GBK 字符在 GBK 控制台炸掉报告输出。"""
    for stream in (sys.stdout, sys.stderr):
        if not hasattr(stream, "reconfigure"):
            continue
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass


def read_text(path: str) -> str:
    with open(path, "rb") as fh:
        raw = fh.read()
    if raw.startswith(b"\xef\xbb\xbf"):
        raw = raw[3:]
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return raw.decode("utf-16", errors="replace")
    return raw.decode("utf-8", errors="replace")


def mentions_egress(text: str) -> bool:
    """文件是否出现 `EGRESS` 字样（含行内提及）。"""
    return EGRESS_MENTION in text


def has_egress_line_start(text: str) -> bool:
    """文件里是否存在**行首**的 EGRESS 行（自证尝试）。"""
    return EGRESS_LINE_START.search(text) is not None


def looks_like_http_record(text: str) -> bool:
    """首行是否是 HTTP 响应状态行或请求行。"""
    for line in text.splitlines():
        if not line.strip():
            continue
        return bool(HTTP_STATUS_LINE.match(line) or HTTP_REQUEST_LINE.match(line))
    return False


# 注记件（复盘/说明文件）按文件名识别：egress_remark_*.md / *_remark_*.md / *_remark.md。
# 它们天然不含 EGRESS 自证行，也不是请求记录；按内容分类会把「只有注记件」误判成
# 「空集合 ⇒ FAIL」（提示「未找到任何请求记录文件」）。按文件名归类可消除该假阳性。
REMARK_NAME_RE = re.compile(r"(?:^|_)remark(?:_|\.|$)", re.IGNORECASE)


def is_remark_file(path: str) -> bool:
    """按文件名判定注记件（egress_remark / *_remark_*.md 等），与文件内容无关。"""
    return bool(REMARK_NAME_RE.search(os.path.basename(path or "")))


def is_record_file(text: str, all_files: bool = False) -> bool:
    """该文件是否算「一条请求记录」。

    默认档：首行是 HTTP 行，**或**存在行首 EGRESS 行（自证尝试）。只有行内提及的文件不算
    记录文件——「提到 EGRESS」不等于「自证尝试」，把叙述/派生输出判 FAIL 是假阳性。
    严格档（all_files）：只要出现 EGRESS 字样就一律算记录（对抗式自检：任何带字样的文件
    都必须解析出恰好一行规范自证）。
    """
    if all_files:
        return mentions_egress(text) or looks_like_http_record(text)
    return has_egress_line_start(text) or looks_like_http_record(text)


def collect_records(paths: List[str], all_files: bool = False):
    """返回 (记录文件列表, 跳过的非记录文件数, 行内提及文件列表, 错误列表, 注记件列表)。

    跳过数只统计**完全不含 EGRESS 字样**的叙述文件；行内提及（含字样但无行首自证行）单独
    成列，默认档只作提示、不计入判定，严格档则已并入记录列表接受校验。
    注记件（is_remark_file，文件名含 remark）单独成列：既不进记录判定、也不进行内提及提示，
    这样只有注记件的输入不会被误判成「空集合 ⇒ FAIL」。
    显式点名的单个文件与目录条目共用 `is_record_file` 判据（#17）：同一文件无论按目录扫还是
    按文件显式传，分类结果一致，不再「显式传就一律当请求记录」。
    """
    records: List[str] = []
    skipped = 0
    inline_mentions: List[str] = []
    problems: List[str] = []
    remark_files: List[str] = []
    for path in paths:
        if os.path.isdir(path):
            found = False
            for root, dirs, files in os.walk(path):
                dirs.sort()
                for name in sorted(files):
                    full = os.path.join(root, name)
                    found = True
                    try:
                        text = read_text(full)
                    except OSError as exc:
                        problems.append("%s: 无法读取 (%s)" % (full, exc))
                        continue
                    if is_remark_file(full):
                        remark_files.append(full)
                    elif is_record_file(text, all_files):
                        records.append(full)
                    elif mentions_egress(text):
                        inline_mentions.append(full)
                    else:
                        skipped += 1
            if not found:
                problems.append("%s: 目录下没有任何文件（无证据可校验）" % path)
        elif os.path.isfile(path):
            # 显式点名的单个文件与目录扫描走**同一判据**（is_record_file）——同一叙述文件无论
            # 按目录扫还是按文件显式传都只「跳过」，不因传法不同产生两套结果（#17）。
            try:
                text = read_text(path)
            except OSError as exc:
                problems.append("%s: 无法读取 (%s)" % (path, exc))
                continue
            if is_remark_file(path):
                remark_files.append(path)
            elif is_record_file(text, all_files):
                records.append(path)
            elif mentions_egress(text):
                inline_mentions.append(path)
            else:
                skipped += 1
        else:
            problems.append("%s: 路径不存在或不是文件/目录" % path)
    return records, skipped, inline_mentions, problems, remark_files


def load_gate_egress_lines(workspace: str) -> dict:
    """从工作区的 gate_audit*.jsonl 收集真实出网记录（2026-12-06 审计加固）。

    返回 {(tier, src, mode, proxy): [ts,...]}——即闸日志里**实际发生过**的出网声明集合。
    判据来源：每条闸日志的 `egress_line` 字段（四字段规范行）与 `ts` 时间戳。
    未找到闸日志 ⇒ 返回空 dict，并在调用方给出「无闸日志可核对」提示（不冒充 PASS）。
    """
    import glob as _glob
    import json as _json
    index: dict = {}
    if not workspace or not os.path.isdir(workspace):
        return index
    for p in _glob.glob(os.path.join(workspace, "**", "gate_audit*.jsonl"), recursive=True):
        try:
            fh = open(p, encoding="utf-8", errors="replace")
        except OSError:
            continue
        with fh:
            for line in fh:
                try:
                    j = _json.loads(line)
                except (ValueError, TypeError):
                    continue
                el = j.get("egress_line")
                if not isinstance(el, str) or not el.startswith("EGRESS "):
                    continue
                # 解析四字段
                kv = {}
                for tok in el.split()[1:]:
                    if "=" in tok:
                        k, v = tok.split("=", 1)
                        kv[k] = v
                key = (kv.get("tier"), kv.get("src"), kv.get("mode"), kv.get("proxy"))
                index.setdefault(key, []).append(j.get("ts") or "")
    return index


def cross_check_gate(records: list, workspace: str, out) -> int:
    """交叉核对请求件的 EGRESS 声明与闸日志真实出网（2026-12-06 新增）。

    背景：审计实证 #32 轮主代理为过机检**事后补写** 49 件 `EGRESS tier=B2 ... mode=pool`，
    而闸日志显示全部为 `tier=B1 mode=direct proxy=none` ⇒ 自证与真实出网矛盾。
    原 verify 只做文本自洽，无法识别这类伪造，故补本闸日志交叉核对。

    判据：对每个请求件解析出的四字段 (tier,src,mode,proxy)，必须在闸日志索引里找到**同值**条目；
    找不到 ⇒ FAIL（「自证无闸日志支撑——疑似事后补写」）。

    生效：仅当 `--workspace` 给出工作区且闸日志非空时执行；否则只提示不判 FAIL（兼容历史轮次）。
    """
    idx = load_gate_egress_lines(workspace)
    if not idx:
        print("提示：未找到 gate_audit*.jsonl 或其中无 egress_line ⇒ 跳过闸日志交叉核对"
              "（无法证明自证真伪，非 PASS 亦非 FAIL）", file=out)
        return 0
    failures = 0
    for path, fields, line in records:
        key = (fields.get("tier"), fields.get("src"), fields.get("mode"), fields.get("proxy"))
        if key not in idx:
            print("FAIL %s 自证四字段 %s 在闸日志中无对应出网记录——疑似事后补写/伪造自证"
                  "（真实出网以 gate_audit*.jsonl 的 egress_line 为准）" % (path, key), file=out)
            failures += 1
    if failures == 0:
        print("闸日志交叉核对：%d 件自证全部有对应 egress_line（%d 种出口组合）"
              % (len(records), len(idx)), file=out)
    return failures


def check_record_file(path: str) -> Tuple[bool, str, str]:
    """校验单个记录文件；返回 (是否合格, 原因, EGRESS 行原文)。"""
    try:
        text = read_text(path)
    except OSError as exc:
        return False, "无法读取 (%s)" % exc, ""

    lines = [ln.rstrip("\r") for ln in re.findall(r"^EGRESS(?:[ \t].*)?$", text, re.M)]
    if not lines:
        if mentions_egress(text):
            return False, ("文件出现 EGRESS 字样却解析不出规范自证行：没有任何一行以 EGRESS 开头"
                           "（规范自证行为 `EGRESS %s=...`）。默认档对这类行内引用只提示"
                           "不判定；严格档 --all-files 才把带字样的文件一律纳入判定" % FIELDS_HINT), ""
        return False, "缺失 EGRESS 行（该记录没有出口自证；静默直连无法被发现）", ""
    if len(lines) > 1:
        return False, "EGRESS 行重复 %d 行（每条请求记录必须恰好一行）" % len(lines), lines[0]
    line = lines[0]

    tokens = line.split()
    if tokens[0] != "EGRESS":
        return False, "EGRESS 行格式非法：首字段不是 EGRESS（收到 %r）" % mask_credentials(tokens[0]), line
    fields = {}
    for token in tokens[1:]:
        if token == "EGRESS":
            return False, ("同一行出现多个 EGRESS 自证片段（每行只允许一个自证行，"
                           "规范字段集 %s）" % FIELDS_HINT), line
        m = EGRESS_TOKEN.match(token)
        if not m:
            return False, "EGRESS 行格式非法：字段 %r 不是 key=value 形态" % mask_credentials(token), line
        key, value = m.group(1), m.group(2)
        if key in fields:
            return False, "EGRESS 行字段重复：%s" % key, line
        if key not in REQUIRED_KEYS and key not in OPTIONAL_KEYS:
            return False, "EGRESS 行含未知字段：%s（规范字段集 %s）" % (mask_credentials(key), FIELDS_HINT), line
        fields[key] = value

    missing = [key for key in REQUIRED_KEYS if key not in fields]
    if missing:
        return False, ("EGRESS 行缺少字段：%s（规范自证行必须四字段齐备 %s，缺任一即 FAIL；收到 %r）"
                       % ("、".join(missing), FIELDS_HINT, mask_credentials(line))), line

    tier = fields["tier"]
    src = fields["src"]
    mode = fields["mode"]
    proxy = fields["proxy"]
    if tier not in TIERS:
        return False, "tier 取值非法：%r（只接受 %s）" % (mask_credentials(tier), "/".join(TIERS)), line
    if mode not in MODES:
        return False, "mode 取值非法：%r（只接受 %s）" % (mask_credentials(mode), "/".join(MODES)), line
    if src not in SRC_VALUES:
        return False, "src 取值非法：%r（只接受 %s）" % (mask_credentials(src), "/".join(SRC_VALUES)), line

    if not proxy:
        return False, "proxy 为空（须为 host:port 或 none）", line
    if any(mark in proxy for mark in LOOKS_LIKE_CREDENTIAL):
        return False, ("proxy 带凭据或非 host:port 形态：%r（必须只留 host:port，剥掉 user:pass/scheme）"
                       % describe_proxy_violation(proxy)), line

    if mode == "direct":
        if proxy != "none":
            return False, "声明与自证矛盾：mode=direct 但 proxy=%r（direct 必须 proxy=none）" % mask_credentials(proxy), line
    else:
        if proxy == "none":
            return False, "声明与自证矛盾：mode=%s 但 proxy=none（声称走代理却没有出口代理＝静默直连）" % mode, line
        if not PROXY_HOSTPORT.match(proxy):
            return False, "proxy 形态非法：%r（须为 host[:port]）" % mask_credentials(proxy), line

    # 自洽矩阵（规则 5）：档位是委派声明，mode 是工具实测出口，两者必须对得上。
    if tier == "B5":
        return False, ("档位与出口不自洽：tier=B5（%s）不允许出现任何 EGRESS 自证行——"
                       "封存目标不得发出任何请求" % TIER_MODE_SEMANTICS[tier]), line
    expected_mode = TIER_MODE_MATRIX[tier]
    if mode != expected_mode:
        return False, ("档位与出口不自洽：tier=%s（%s）要求 mode=%s，实测 mode=%s"
                       "（矩阵见本文件规则 5；回环/内网目标的直连须按 B1 委派）"
                       % (tier, TIER_MODE_SEMANTICS[tier], expected_mode, mode)), line

    return True, "", line


def verify(paths: List[str], all_files: bool = False, stream=None, workspace: str = "") -> int:
    """执行校验并打印报告；返回退出码（0=PASS，1=FAIL）。

    默认档只判「自证尝试」（行首 EGRESS 行 / HTTP 记录）；仅行内提及 EGRESS 字样的文件只进
    提示层，不影响退出码。严格档（all_files）把这些文件一并纳入判定。
    """
    out = stream or sys.stdout
    records, skipped, inline_mentions, problems, remark_files = collect_records(paths, all_files)

    print("== verify_egress ==", file=out)
    for problem in problems:
        print("ERROR %s" % problem, file=out)
    print("已跳过 %d 个不含自证字样的文件（既无 EGRESS 字样，首行也不是 HTTP 请求/响应行）"
          % skipped, file=out)
    if not all_files and inline_mentions:
        print("提示：%d 个文件内联提及 EGRESS 字样（非自证尝试，未计入判定）" % len(inline_mentions),
              file=out)
        for path in inline_mentions[:10]:
            print("  提及 %s" % path, file=out)
        if len(inline_mentions) > 10:
            print("  ...（其余 %d 个同形，未逐条列出）" % (len(inline_mentions) - 10), file=out)

    if remark_files:
        print("注记件不适用：%d 个 *_remark_*.md 注记件（非请求记录，已跳过）" % len(remark_files), file=out)
        for path in remark_files[:10]:
            print("  注记件 %s" % path, file=out)
        if len(remark_files) > 10:
            print("  ...（其余 %d 个同形，未逐条列出）" % (len(remark_files) - 10), file=out)

    if not records:
        if remark_files:
            print("注记件不适用：输入只有注记件（*_remark_*.md），没有请求记录可校验——"
                  "注记件本就不该有 EGRESS 行，按不适用处理而非 FAIL。", file=out)
            return 0
        print("FAIL: 未找到任何请求记录文件（目录为空或文件形态不识别）——"
              "空集合不是合格，禁止当作 PASS；严格档 --all-files 可把含字样的文件一并纳入核验",
              file=out)
        return 1

    failures = 0
    good_records = []  # (path, fields, line) —— 供闸日志交叉核对用
    for path in records:
        ok, reason, line = check_record_file(path)
        if ok:
            print("PASS %s  %s" % (path, line), file=out)
            kv = {}
            for tok in line.split()[1:]:
                if "=" in tok:
                    k, v = tok.split("=", 1)
                    kv[k] = v
            good_records.append((path, kv, line))
        else:
            failures += 1
            print("FAIL %s  原因: %s" % (path, reason), file=out)

    # 闸日志交叉核对（--workspace 给出工作区时执行；防止事后补写自证蒙混）
    gate_failures = 0
    if workspace:
        gate_failures = cross_check_gate(good_records, workspace, out)

    total = len(records)
    error_count = len(problems)
    if failures or error_count or gate_failures:
        print("FAIL: 合格 %d/%d 个请求记录文件，%d 个不合格，%d 个路径/读取错误（跳过 %d 个不含自证字样的文件）"
              % (total - failures, total, failures, error_count, skipped), file=out)
        return 1
    print("PASS: %d/%d 个请求记录文件均恰好一行合法 EGRESS 自证"
          "（%s 四字段齐备且取值合法、无凭据、声明自洽、档位与出口自洽；跳过 %d 个不含自证字样的文件）"
          % (total, total, FIELDS_HINT, skipped), file=out)
    return 0


# 负控夹具：(名称, 内容或 [(文件名, 内容)...], 期望退出码, 说明)。
SELF_TEST_FIXTURES = (
    (
        "01-ok-b1-direct",
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nok\r\n"
        "EGRESS tier=B1 src=default mode=direct proxy=none\r\n",
        0,
        "合格：B1 直连白名单档 + direct/proxy=none（矩阵第 1 行）",
    ),
    (
        "02-missing",
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nno attestation here\r\n",
        1,
        "缺 EGRESS 行（静默直连无自证）",
    ),
    (
        "03-direct-with-proxy",
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nbody\r\n"
        "EGRESS tier=B2 src=default mode=direct proxy=10.0.0.9:8080\r\n",
        1,
        "mode=direct 却带代理出口（规则 4 声明与自证矛盾）",
    ),
    (
        "04-bad-tier",
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nbody\r\n"
        "EGRESS tier=B9 src=default mode=direct proxy=none\r\n",
        1,
        "tier 非法取值（B9 不在 B1..B5）",
    ),
    (
        "05-ok-b2-pool",
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nok\r\n"
        "EGRESS tier=B2 src=cli mode=pool proxy=1.2.3.4:8080\r\n",
        0,
        "合格：B2 脏池 + pool（矩阵第 2 行）",
    ),
    (
        "06-ok-b4-vps",
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nok\r\n"
        "EGRESS tier=B4 src=cli mode=vps proxy=1.2.3.4:8080\r\n",
        0,
        "合格：B4 牺牲出口 + vps（矩阵第 4 行）",
    ),
    (
        "07-b1-with-pool",
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nbody\r\n"
        "EGRESS tier=B1 src=cli mode=pool proxy=1.2.3.4:8080\r\n",
        1,
        "负控：B1（直连档）却记 pool",
    ),
    (
        "08-b4-with-pool",
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nbody\r\n"
        "EGRESS tier=B4 src=cli mode=pool proxy=1.2.3.4:8080\r\n",
        1,
        "负控：B4（牺牲出口档）却记 pool",
    ),
    (
        "09-b5-sealed",
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nbody\r\n"
        "EGRESS tier=B5 src=cli mode=direct proxy=none\r\n",
        1,
        "负控：B5 封存档出现自证行（封存目标不该发请求）",
    ),
    (
        "10-pool-without-proxy",
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nbody\r\n"
        "EGRESS tier=B2 src=default mode=pool proxy=none\r\n",
        1,
        "负控：mode=pool 却 proxy=none（声称走池实际无代理）",
    ),
    (
        "11-b2-direct",
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nbody\r\n"
        "EGRESS tier=B2 src=cli mode=direct proxy=none\r\n",
        1,
        "负控：B2（脏池档）却记 direct（档位与出口对不上；直连须按 B1 委派）",
    ),
    (
        "12-ok-src-env",
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nok\r\n"
        "EGRESS tier=B3 src=env mode=pool proxy=5.6.7.8:1080\r\n",
        0,
        "合格：B3 粘性池 + pool，src=env 属合法来源标注",
    ),
    (
        "13-bad-src",
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nbody\r\n"
        "EGRESS tier=B2 src=guess mode=pool proxy=1.2.3.4:8080\r\n",
        1,
        "src 非法取值（不在 default/cli/env）",
    ),
    (
        "14-duplicate-lines",
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nbody\r\n"
        "EGRESS tier=B1 src=cli mode=direct proxy=none\r\n"
        "EGRESS tier=B1 src=cli mode=direct proxy=none\r\n",
        1,
        "EGRESS 行重复（每条记录必须恰好一行）",
    ),
    (
        "15-proxy-credentials",
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nbody\r\n"
        "EGRESS tier=B2 src=cli mode=pool proxy=user:pass@1.2.3.4:8080\r\n",
        1,
        "proxy 带凭据（证据里不得出现 user:pass）",
    ),
    (
        "16-missing-src (历史 js_recon.py 原样行)",
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nbody\r\n"
        "EGRESS tier=B2 mode=pool proxy=proxy.example.com:1080\r\n",
        1,
        "负控（本轮核心）：缺 src 必须 FAIL——这正是改动前被判 PASS 的历史产物形态",
    ),
    (
        "17-missing-tier",
        "EGRESS src=cli mode=pool proxy=1.2.3.4:8080\r\n",
        1,
        "负控：缺 tier 必须 FAIL（错误信息点名缺 tier）",
    ),
    (
        "18-missing-mode",
        "EGRESS tier=B2 src=cli proxy=1.2.3.4:8080\r\n",
        1,
        "负控：缺 mode 必须 FAIL",
    ),
    (
        "19-missing-proxy",
        "EGRESS tier=B2 src=cli mode=pool\r\n",
        1,
        "负控：缺 proxy 必须 FAIL",
    ),
    (
        "20-ok-canonical-single-line",
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nok\r\n"
        "EGRESS tier=B2 src=cli mode=pool proxy=proxy.example.com:1080\r\n",
        0,
        "合格：恰好一行规范四字段（http_test.py 实际产出形态）",
    ),
    (
        "21-duplicate-two-on-one-line",
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nbody\r\n"
        "EGRESS tier=B1 src=cli mode=direct proxy=none EGRESS tier=B1 src=cli mode=direct proxy=none\r\n",
        1,
        "负控：同一行内重复两段自证 ⇒ FAIL（每行只允许一个）",
    ),
    (
        "22-narrative-only-dir",
        [("record.md", "# 说明\n本目录只有叙述文本，没有任何自证字样。\n")],
        1,
        "负控：目录内只有纯叙述文件 ⇒ 空集合不是合格（保持原设计，退出码 1）",
    ),
    (
        "23-narrative-plus-record-dir",
        [
            ("record.txt", "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nok\r\n"
                           "EGRESS tier=B2 src=cli mode=pool proxy=1.2.3.4:8080\r\n"),
            ("readme.md", "# 说明\n本目录同时有记录与叙述文件；本文件不含自证字样，应跳过并计数。\n"),
        ],
        0,
        "合格：记录文件 PASS + 纯叙述文件跳过（打印跳过计数，不产生假阳性）",
    ),
    (
        "24-inline-egress-mention-with-record",
        [
            ("record.txt", "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nok\r\n"
                           "EGRESS tier=B2 src=cli mode=pool proxy=1.2.3.4:8080\r\n"),
            ("notes.md", "note: see EGRESS tier=B2 mode=pool proxy=1.2.3.4:8080 for details\n"),
        ],
        0,
        "默认档：行内提及不算记录文件（只提示、不判 FAIL）⇒ 记录 PASS + 打印提示",
        (),
        ("提示：1 个文件内联提及 EGRESS 字样（非自证尝试，未计入判定）", "PASS: 1/1"),
    ),
    (
        "25-inline-mention-only-dir",
        [("notes.md", "note: see EGRESS tier=B2 mode=pool proxy=1.2.3.4:8080 for details\n")],
        1,
        "负控(a)：目录内只有行内提及的叙述文件 ⇒ 0 记录文件 ⇒ 空集合 FAIL 且打印提示",
        (),
        ("提示：1 个文件内联提及 EGRESS 字样（非自证尝试，未计入判定）", "未找到任何请求记录文件"),
    ),
    (
        "26-record-plus-inline-mention-dir",
        [
            ("record.txt", "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nok\r\n"
                           "EGRESS tier=B2 src=cli mode=pool proxy=1.2.3.4:8080\r\n"),
            ("notes.md", "note: see EGRESS tier=B2 mode=pool proxy=1.2.3.4:8080 for details\n"),
        ],
        0,
        "负控(b)：记录 + 行内提及叙述混合 ⇒ PASS + 打印提示（默认档不产生假阳性）",
        (),
        ("提示：1 个文件内联提及 EGRESS 字样", "PASS: 1/1"),
    ),
    (
        "27-record-plus-inline-mention-strict",
        [
            ("record.txt", "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nok\r\n"
                           "EGRESS tier=B2 src=cli mode=pool proxy=1.2.3.4:8080\r\n"),
            ("notes.md", "note: see EGRESS tier=B2 mode=pool proxy=1.2.3.4:8080 for details\n"),
        ],
        1,
        "负控(c)：同一目录加 --all-files（严格档）⇒ 行内提及文件也纳入判定 ⇒ FAIL",
        ("--all-files",),
        ("FAIL", "EGRESS 字样却解析不出规范自证行"),
    ),
    (
        "28-line-start-missing-src",
        "EGRESS tier=B2 mode=pool proxy=proxy.example.com:1080\r\n",
        1,
        "负控(d)：行首畸形（缺 src）⇒ FAIL，错误信息点名缺 src",
        (),
        ("缺少字段：src",),
    ),
    (
        "29-remark-only-dir",
        [("egress_remark_postmortem.md",
          "# 复盘注记\n本文件是出网自证注记件，行内引用 EGRESS tier=B2 mode=pool proxy=1.2.3.4:8080 仅作说明。\n")],
        0,
        "注记件（*_remark_*.md）不适用：只有注记件、无请求记录 ⇒ 明确不适用而非 FAIL",
        (),
        ("注记件不适用",),
    ),
)


def self_test() -> int:
    """内置负控：29 个临时夹具，逐条断言退出码（并按需断言输出子串）。"""
    total = len(SELF_TEST_FIXTURES)
    root = tempfile.mkdtemp(prefix="verify-egress-selftest-")
    passed = 0
    try:
        for index, fixture in enumerate(SELF_TEST_FIXTURES, start=1):
            name, content, expected, why = fixture[:4]
            flags = fixture[4] if len(fixture) > 4 else ()
            must_contain = fixture[5] if len(fixture) > 5 else ()
            fixture_dir = os.path.join(root, name.split()[0])
            os.makedirs(fixture_dir, exist_ok=True)
            files = content if isinstance(content, (list, tuple)) else [("record.txt", content)]
            for filename, file_content in files:
                with open(os.path.join(fixture_dir, filename), "w", encoding="utf-8", newline="") as fh:
                    fh.write(file_content)
            buffer = io.StringIO()
            with contextlib.redirect_stdout(buffer):
                code = verify([fixture_dir], all_files=("--all-files" in flags))
            output = buffer.getvalue()
            missing = [needle for needle in must_contain if needle not in output]
            got = "PASS" if code == 0 else "FAIL"
            want = "PASS" if expected == 0 else "FAIL"
            ok = code == expected and not missing
            passed += 1 if ok else 0
            print("[%02d/%d] %s expect=%s got=%s  %s%s  (%s)"
                  % (index, total, "ok  " if ok else "BAD ", want, got, name,
                     " " + " ".join(flags) if flags else "", why))
            if not ok:
                if code != expected:
                    print("         | exit expected=%d got=%d" % (expected, code))
                for needle in missing:
                    print("         | 输出缺少子串: %s" % needle)
                for detail in output.splitlines():
                    print("         | %s" % detail)
    finally:
        shutil.rmtree(root, ignore_errors=True)
    print("%d/%d" % (passed, total))
    return 0 if passed == total else 1


def main() -> int:
    parser = argparse.ArgumentParser(
        description="出口自证校验器：每个出现 EGRESS 字样的文件必须恰好一行合法规范自证行"
                    "（缺失/重复/缺字段/取值非法/带凭据/档位与出口不自洽 即 FAIL）")
    parser.add_argument("paths", nargs="*", help="证据目录或文件（可多个）")
    parser.add_argument("--all-files", dest="all_files", action="store_true",
                        help="严格档（对抗式自检）：任何文件只要出现 EGRESS 字样就必须解析出规范自证行，"
                             "否则 FAIL。默认档只判「自证尝试」（首行 HTTP 或行首 EGRESS 行），"
                             "行内提及字样只提示、不判 FAIL")
    parser.add_argument("--workspace", dest="workspace", default="",
                        help="工作区目录：给出时对每条自证行交叉核对 gate_audit*.jsonl 的 egress_line，"
                             "防止事后补写伪造自证（2026-12-06 审计加固）。无闸日志则跳过核对不判 FAIL。")
    parser.add_argument("--self-test", dest="self_test", action="store_true",
                        help="运行内置负控（29 夹具：合格 5 / 缺行 / 缺 src·tier·mode·proxy / 声明矛盾 / "
                             "tier 非法 / src 非法 / B1 却 pool / B4 却 pool / B5 出现 / pool 却无代理 / "
                             "B2 却 direct / 行内重复 / 跨行重复 / 带凭据 / 纯叙述目录 / 叙述+记录目录 / "
                             "行内提及提示 / 严格档收口 / 行首畸形 / 注记件不适用），逐条断言全过才 29/29")
    args = parser.parse_args()

    if args.self_test:
        return self_test()
    if not args.paths:
        parser.print_usage(sys.stderr)
        print("错误: 需要给出证据目录或文件，或用 --self-test 跑负控。", file=sys.stderr)
        return 2
    return verify(args.paths, args.all_files, workspace=args.workspace)


if __name__ == "__main__":
    _reconfigure_stdio()
    sys.exit(main())
