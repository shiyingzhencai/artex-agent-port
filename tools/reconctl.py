#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""agent-agnostic 执行载体：把阶段编排搬到代码，worker 只循环 next → 干活 → submit。

CLI（严格对应 reconctl-spec.md 第三节）：
    init     --target --workspace [--scope] [--rich]
    next     [--type] [--queue] [--workspace]
    submit   --id --result <json 文件或内联 JSON> [--queue] [--workspace]
    status   [--workspace]
    closeout [--workspace]

--queue 为可选文件名（默认 work_queue.jsonl；复核传 review_queue.jsonl），
按 <workspace>/evidence/<name> 解析；绝对路径原样使用。仅作用于本次调用，不改 state.queue。

依赖边界：只用标准库 + subprocess + 文件；所有判据复用既有工具
（recon_bundle / build_s3_queue / work_queue / closeout_check / matrix_audit /
todo_audit / verify_egress），路径由 TOOL_PATHS 绝对常量统一给出，不 import 其内部函数、
不改任何现有工具文件。

状态落 <workspace>/.reconctl/state.json；工作队列默认 evidence/work_queue.jsonl，
S4 复核队列 evidence/review_queue.jsonl 由 --queue 显式指定。
"""
import argparse
import datetime as _dt
import glob
import json
import os
import re
import subprocess
import sys
import tempfile

PY = sys.executable

# 工具路径一律用绝对路径常量，禁止由脚本所在目录推导——历史 bug 即由此调到无 --subset 的旧版。
# 规则面工具与队列/建队/还原工具都在本工作区 tools 下，按实际位置取。
BASE_TOOLS = os.path.dirname(os.path.abspath(__file__))
RULES_ROOT = os.path.dirname(BASE_TOOLS)
TOOLS = BASE_TOOLS  # 仅作 subprocess 工作目录，不再作为工具路径来源

TOOL_PATHS = {
    "closeout_check": os.path.join(RULES_ROOT, "tools", "closeout_check.py"),
    "matrix_audit": os.path.join(RULES_ROOT, "tools", "matrix_audit.py"),
    "todo_audit": os.path.join(RULES_ROOT, "tools", "todo_audit.py"),
    "verify_egress": os.path.join(RULES_ROOT, "tools", "verify_egress.py"),
    "work_queue": os.path.join(BASE_TOOLS, "work_queue.py"),
    "build_s3_queue": os.path.join(BASE_TOOLS, "build_s3_queue.py"),
    "recon_bundle": os.path.join(BASE_TOOLS, "recon_bundle.py"),
}
_TOOL_ALIASES = {os.path.basename(p): k for k, p in TOOL_PATHS.items()}

STATE_DIR = ".reconctl"
STATE_FILE = "state.json"
LEDGER_FILE = "ledger.jsonl"
MATRIX_DELTA_FILE = "coverage-matrix.delta.jsonl"
QUEUE_REL = os.path.join("evidence", "work_queue.jsonl")
REVIEW_QUEUE_REL = os.path.join("evidence", "review_queue.jsonl")
DEFAULT_QUEUE_NAME = "work_queue.jsonl"
REVIEW_QUEUE_NAME = "review_queue.jsonl"
WORKER = "reconctl"

# reconctl-spec.md 第四节 STAGES 表（逐字；done_when 全部机检）
STAGES = [
    ("T0", [], "scripts_ok"),
    ("S0", ["T0"], "waf_classified + items_done"),
    ("S1", ["S0"], "items_done + reviews_pass"),
    ("S2", ["S1"], "catalogue_done + matrix_diff_zero"),
    ("S3", ["S2"], "items_done + checks_pass"),
    ("S3.5", ["S3"], "gain_done_or_downgrade"),
    ("S4", ["S3.5"], "review_done + verdict_written"),
    ("S5", ["S4"], "gates_green + report_exists"),
]

# build_s3_queue.py 生成的 S3 类型（用于 S3 阶段 items_done 判据）
S3_TYPES = ("unauth", "sqli", "bruteforce", "upload", "infoleak", "idor",
            "logic", "nday", "other")
REVIEW_TYPES = ("review",)
GAIN_TYPES = ("gain", "s3.5")

# 默认 checks 为 closeout_check.py 的对账条目号；worker 可覆盖。
DEFAULT_CHECKS = [6, 14, 17]
RESULT_REQUIRED = ("id", "worker", "terminal_state", "finding_candidate",
                   "evidence_refs", "reason", "checks", "claim_at", "done_at")

# S4 复核 result 的 8 字段 schema（与测试 schema 并存，按关键字段自动识别）。
REVIEW_RESULT_REQUIRED = ("finding_id", "conclusion", "class", "challenge",
                          "evidence_ids", "evidence_hash", "verified_at", "reviewer_id")
REVIEW_CHECKS_DEFAULT = ["item29b", "item32", "item34"]  # 三件套 / ≤2 / 双判
REVIEW_CONCLUSIONS = ("confirm", "reject", "needs_evidence", "not_reproduced")
REVIEW_CLASSES = ("I", "II", "III", "IV")

_subset_capability = {}  # closeout_check.py 路径 → 是否支持 --subset（惰性探测，缓存）


# --------------------------------------------------------------------------- 基础工具
def _now():
    return _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds")


def _emit(obj):
    print(json.dumps(obj, ensure_ascii=False))


def _run(cmd, cwd=TOOLS, timeout=600):
    """不经 shell 的 subprocess 执行，返回 (rc, stdout, stderr)。"""
    try:
        r = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True,
                           encoding="utf-8", errors="replace", timeout=timeout)
        return r.returncode, r.stdout or "", r.stderr or ""
    except subprocess.TimeoutExpired:
        return 124, "", "TIMEOUT after %ss" % timeout
    except OSError as exc:
        return -1, "", "EXC %s: %s" % (type(exc).__name__, exc)


def _tool(tool, args, timeout=600):
    """按 TOOL_PATHS 解析绝对路径后调用既有工具（subprocess 边界，不 import 内部函数）。"""
    key = tool if tool in TOOL_PATHS else _TOOL_ALIASES.get(os.path.basename(tool), tool)
    path = TOOL_PATHS.get(key, tool)
    if not os.path.isabs(path):
        path = os.path.join(TOOLS, path)
    return _run([PY, path] + list(args), timeout=timeout)


def closeout_tool(ws=None):
    """取现行版 closeout_check（支持 --subset），不再按在盘证据回退到旧版。"""
    return TOOL_PATHS["closeout_check"]


def resolve_workspace(explicit=None):
    return os.path.abspath(explicit) if explicit else os.getcwd()


def state_path(ws):
    return os.path.join(ws, STATE_DIR, STATE_FILE)


def queue_path(ws, state=None):
    rel = (state or {}).get("queue") or QUEUE_REL
    return rel if os.path.isabs(rel) else os.path.join(ws, rel)


def queue_path_from_arg(ws, queue_arg, state=None):
    """--queue 覆盖：裸文件名按 <ws>/evidence/ 解析，带目录按 <ws>/ 解析，绝对路径原样。

    不传时退回 state.queue（默认 evidence/work_queue.jsonl），保证默认行为零回归；
    仅作用于本次调用，不写 state.queue。
    """
    if not queue_arg:
        return queue_path(ws, state)
    if os.path.isabs(queue_arg):
        return queue_arg
    if os.path.dirname(queue_arg):
        return os.path.join(ws, queue_arg)
    return os.path.join(ws, "evidence", queue_arg)


def load_state(ws):
    path = state_path(ws)
    if not os.path.isfile(path):
        return None
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else None
    except (OSError, ValueError):
        return None


def _parse_closeout_stages(ws):
    """从既有工作区的 evidence/closeout.md 读各阶段出口结论（兼容 reconctl 之前的工作区）。"""
    path = os.path.join(ws, "evidence", "closeout.md")
    if not os.path.isfile(path):
        return {}
    try:
        with open(path, "r", encoding="utf-8") as fh:
            text = fh.read()
    except OSError:
        return {}
    parts = re.split(r"(?m)^##\s+([A-Za-z0-9.]+)\s*$", text)
    out = {}
    for i in range(1, len(parts) - 1, 2):
        name, body = parts[i], parts[i + 1]
        rows = []
        for line in body.splitlines():
            s = line.strip()
            if not s.startswith("|"):
                continue
            cells = [c.strip() for c in s.strip("|").split("|")]
            if len(cells) < 3 or not cells[0].isdigit():
                continue
            verdict = cells[2]
            rows.append(verdict.lower().startswith("pass") or verdict in ("✓", "通过"))
            if any(tok in verdict for tok in ("未测成", "降级", "放行场景", "na", "NA")):
                out.setdefault("_downgrade", set()).add(name)
        out[name] = {"pass": bool(rows) and all(rows), "rows": len(rows),
                     "unpassed": sum(1 for r in rows if not r),
                     "downgrade": name in out.get("_downgrade", set())}
    out.pop("_downgrade", None)
    return out


def _parse_subset_compat(ws):
    """从既有工作区的 evidence/subset_checks.jsonl 读 subset 机检记录。"""
    path = os.path.join(ws, "evidence", "subset_checks.jsonl")
    records = []
    if not os.path.isfile(path):
        return records
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            if not line.strip():
                continue
            try:
                obj = json.loads(line)
            except ValueError:
                continue
            if not isinstance(obj, dict):
                continue
            summary = str(obj.get("summary", "")).upper()
            checks = [c.strip() for c in str(obj.get("subset", "")).split(",") if c.strip()]
            records.append({"checks": checks,
                            "pass": "PASS" in summary and "FAIL" not in summary,
                            "at": obj.get("ts"), "tool_rc": 0,
                            "items_total": obj.get("executed"),
                            "source": "subset_checks.jsonl", "phase_hint": obj.get("phase_hint")})
    return records


def load_state_for_query(ws):
    """既有工作区无 .reconctl/state.json 时，按在盘机检产物构造只读兼容视图。"""
    state = load_state(ws)
    if state is not None:
        return state, "state.json"
    doc = _parse_closeout_stages(ws)
    compat = new_state(ws, "", "", True)
    compat["schema"] = "reconctl-compat/1"
    compat["_compat"] = True
    compat["compat_stages"] = doc
    compat["init"]["recon_local_rc"] = 0 if doc.get("T0", {}).get("pass") else None
    compat["subset_records"] = _parse_subset_compat(ws)
    for name, info in doc.items():
        compat.setdefault("stages", {}).setdefault(name, {})["evidence"] = {
            "closeout_md_pass": info["pass"], "closeout_md_rows": info["rows"]}
    return compat, "compat:closeout.md+subset_checks.jsonl"


def save_state(ws, state):
    path = state_path(ws)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    state["updated_at"] = _now()
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(state, fh, ensure_ascii=False, indent=2)
        fh.write("\n")


def new_state(ws, target, scope, rich):
    return {
        "schema": "reconctl-state/1",
        "target": target,
        "workspace": ws,
        "scope": scope or "",
        "rich": bool(rich),
        "queue": QUEUE_REL,
        "created_at": _now(),
        "updated_at": _now(),
        "init": {},
        "stages": {},
        "subset_records": [],
    }


def _read_json_file(path):
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def _write_temp_json(obj, prefix="reconctl_"):
    fd, path = tempfile.mkstemp(prefix=prefix, suffix=".json")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(obj, fh, ensure_ascii=False)
    except BaseException:
        try:
            os.unlink(path)
        except OSError:
            pass
        raise
    return path


def _host_from_url(url):
    m = re.match(r"^[A-Za-z][A-Za-z0-9+.-]*://([^/]+)", url or "")
    return m.group(1).split("@")[-1].split(":")[0] if m else ""


def _is_http(url):
    return bool(re.match(r"^https?://", url or "", re.I))


def _allow_from_scope(scope, target):
    if scope and os.path.isfile(scope):
        for line in open(scope, "r", encoding="utf-8", errors="replace"):
            token = line.strip().split("#", 1)[0].strip()
            if token:
                return token.split("/")[0].split(":")[0]
    return _host_from_url(target)


# --------------------------------------------------------------------------- 队列只读查询（复用 work_queue.py）
def _queue_items(ws, state=None):
    q = queue_path(ws, state)
    if not os.path.isfile(q):
        return []
    rc, out, _err = _tool("work_queue", ["list", "--queue", q])
    if rc != 0:
        return []
    try:
        data = json.loads(out)
        return data if isinstance(data, list) else []
    except ValueError:
        return []


def _queue_stats(ws, state=None):
    q = queue_path(ws, state)
    if not os.path.isfile(q):
        return {"total": 0, "by_status": {}, "by_type": {}}
    rc, out, _err = _tool("work_queue", ["stats", "--queue", q])
    if rc != 0:
        return {"total": 0, "by_status": {}, "by_type": {}}
    try:
        return json.loads(out)
    except ValueError:
        return {"total": 0, "by_status": {}, "by_type": {}}


def _matrix_inventory_args(ws):
    """matrix_audit 默认读 s2_inventory.md；事件驱动工作区以 s1_inventory.md 承载清单。"""
    if os.path.isfile(os.path.join(ws, "evidence", "s2_inventory.md")):
        return []
    alt = os.path.join(ws, "evidence", "s1_inventory.md")
    return ["--inventory", alt] if os.path.isfile(alt) else []


def _items_status(items, types=None):
    """返回 (存在相关项, 全部 done, 相关项数, 明细)。空集视为 vacuous true。"""
    rel = [it for it in items if types is None or it.get("type") in types]
    pending = [it.get("id") for it in rel if it.get("status") != "done"]
    return (bool(rel), not pending, len(rel), pending[:5])


# --------------------------------------------------------------------------- 阶段机检（规格第七节）
def _waf_classified(ws):
    path = os.path.join(ws, "evidence", "recon_bundle", "waf_classification.json")
    if not os.path.isfile(path):
        return False, "waf_classification.json 缺失"
    try:
        data = _read_json_file(path)
    except (OSError, ValueError) as exc:
        return False, "waf_classification.json 不可解析：%s" % exc
    return isinstance(data, dict) and "tier" in data, "tier=%s" % data.get("tier")


def _subset_records(state):
    return [r for r in (state.get("subset_records") or []) if isinstance(r, dict)]


def _check_t0(ws, state, items):
    init = state.get("init") or {}
    rc = init.get("recon_local_rc")
    compat = (state.get("compat_stages") or {}).get("T0") or {}
    ok = rc == 0 or (rc is None and compat.get("pass"))
    return ok, "recon_bundle local rc=%s%s" % (
        rc, "（兼容视图：closeout.md T0）" if rc is None else ""), {
        "recon_local_rc": rc, "closeout_md_pass": compat.get("pass")}


def _check_s0(ws, state, items):
    waf_ok, waf_detail = _waf_classified(ws)
    _has, done, n, pending = _items_status(items)
    s0 = (state.get("stages") or {}).get("S0") or {}
    item37 = (s0.get("evidence") or {}).get("item37_pass", waf_ok)
    ok = waf_ok and done and bool(item37)
    return ok, "waf=%s(%s); items_done=%s(%d, 未完成=%s); item37=%s" % (
        waf_ok, waf_detail, done, n, pending, item37), {
        "waf_classified": waf_ok, "items_done": done, "item37_pass": bool(item37)}


def _check_s1(ws, state, items):
    subs = _subset_records(state)
    _rh, review_done, rn, rpending = _items_status(items, REVIEW_TYPES)
    _sh, s1_done, sn, spending = _items_status(items, ("s1",))
    ok = len(subs) >= 1 and review_done and s1_done
    return ok, "subset 记录=%d; review done=%s(%d, %s); S1 items done=%s(%d, %s)" % (
        len(subs), review_done, rn, rpending, s1_done, sn, spending), {
        "subset_records": len(subs), "review_done": review_done, "s1_items_done": s1_done}


def _check_s2(ws, state, items):
    cat = os.path.join(ws, "evidence", "api_catalogue.json")
    cat_ok = os.path.isfile(cat)
    inv = os.path.join(ws, "evidence", "s2_inventory.md")
    matrix = os.path.join(ws, "coverage-matrix.md")
    diff_rc = None
    diff_detail = "matrix 输入缺位（未观测）"
    if (os.path.isfile(inv) or _matrix_inventory_args(ws)) and os.path.isfile(matrix):
        rc, out, err = _tool("matrix_audit", [ws, "--quiet"] + _matrix_inventory_args(ws), timeout=300)
        diff_rc = rc
        diff_detail = (out + err).strip().splitlines()[-1:] or ["rc=%s" % rc]
        diff_detail = diff_detail[0][:300]
    compat = (state.get("compat_stages") or {}).get("S2") or {}
    compat_used = diff_rc is None and compat.get("pass")
    diff_zero = diff_rc == 0 or compat_used
    if compat_used:
        diff_detail = "s2_inventory.md 缺位，取 closeout.md S2 出口结论（兼容视图）"
    subs = _subset_records(state)
    ok = cat_ok and diff_zero and len(subs) >= 1
    return ok, "catalogue=%s; matrix_diff_zero=%s(rc=%s, %s); subset=%d" % (
        cat_ok, diff_zero, diff_rc, diff_detail, len(subs)), {
        "catalogue": cat_ok, "matrix_diff_zero": diff_zero,
        "matrix_diff_source": "closeout.md" if compat_used else "matrix_audit.py",
        "subset_records": len(subs)}


def _check_s3(ws, state, items):
    _has, done, n, pending = _items_status(items, S3_TYPES)
    subs = _subset_records(state)
    passed = sum(1 for r in subs if r.get("pass"))
    ok = done and len(subs) >= 1 and passed >= 1
    return ok, "S3 items done=%s(%d, %s); subset=%d; pass=%d" % (
        done, n, pending, len(subs), passed), {
        "items_done": done, "subset_records": len(subs), "machine_pass": passed >= 1}


def _check_s35(ws, state, items):
    _has, gain_done, n, _pending = _items_status(items, GAIN_TYPES)
    downgrade = []
    for folder in (ws, os.path.join(ws, "evidence")):
        downgrade += glob.glob(os.path.join(folder, "downgrade*"))
    compat = (state.get("compat_stages") or {}).get("S3.5") or {}
    downgraded = bool(compat.get("downgrade") or compat.get("pass"))
    compat_used = not (n > 0 and gain_done) and not downgrade and downgraded
    ok = (n > 0 and gain_done) or bool(downgrade) or downgraded
    return ok, "gain done=%s(%d); 降级行=%d%s" % (
        gain_done, n, len(downgrade),
        "；兼容视图：closeout.md S3.5 降级放行" if compat_used else ""), {
        "gain_done": n > 0 and gain_done, "downgrade_files": len(downgrade),
        "closeout_md_pass": compat.get("pass") if compat_used else None,
        "closeout_md_downgrade": compat.get("downgrade") if compat_used else None}


def _check_s4(ws, state, items):
    _rh, review_done, rn, rpending = _items_status(items, REVIEW_TYPES)
    log = os.path.join(ws, "review-log.md")
    verdict = os.path.isfile(log) and os.path.getsize(log) > 0
    ok = review_done and verdict
    return ok, "review done=%s(%d, %s); verdict_written=%s" % (
        review_done, rn, rpending, verdict), {"review_done": review_done, "verdict_written": verdict}


def _report_exists(ws):
    rp = os.path.join(ws, "reports")
    if os.path.isdir(rp):
        if any(os.path.isfile(os.path.join(rp, f)) for f in os.listdir(rp)):
            return True
    try:
        for f in os.listdir(ws):
            if re.match(r"^\d+-.+\.md$", f):
                return True
    except OSError:
        pass
    return False


def _check_s5(ws, state, items):
    ev = (((state.get("stages") or {}).get("S5") or {}).get("evidence") or {})
    compat = (state.get("compat_stages") or {}).get("S5") or {}
    gates = bool(ev.get("gates_green")) or (
        ev.get("gates_green") is None and compat.get("pass"))
    reports = bool(ev.get("report_exists")) or _report_exists(ws)
    ok = gates and reports
    return ok, "gates_green=%s; report_exists=%s" % (gates, reports), {
        "gates_green": gates, "report_exists": reports}


STAGE_CHECKERS = {
    "T0": _check_t0, "S0": _check_s0, "S1": _check_s1,
    "S2": _check_s2, "S3": _check_s3, "S3.5": _check_s35,
    "S4": _check_s4, "S5": _check_s5,
}


def compute_stages(ws, state, items=None, persist=False):
    """按 STAGES 顺序计算；硬前置未 done 时强制本阶段 not done（S2 前必须 S1 done）。"""
    if items is None:
        items = _queue_items(ws, state)
    results = {}
    for name, deps, done_when in STAGES:
        pred_ok, detail, evidence = STAGE_CHECKERS[name](ws, state, items)
        missing = [d for d in deps if not results.get(d, {}).get("done")]
        done = pred_ok and not missing
        if missing and pred_ok:
            detail = "前置未完成(%s)；本阶段判据=%s" % (",".join(missing), detail)
        row = {"stage": name, "deps": list(deps), "done_when": done_when,
               "done": bool(done), "detail": detail, "evidence": evidence}
        results[name] = row
        state.setdefault("stages", {})[name] = row
    if persist:
        save_state(ws, state)
    return results


# --------------------------------------------------------------------------- worker 契约
def _extract_judge(task):
    """从 worker_task 原文抽确认判据（复用 build_s3_queue 文案，不重实现判据）。"""
    m = re.search(r"确认判据[:：]\s*(.+?)。(?=证据[:：]|\Z)", task or "", re.S)
    if m:
        return m.group(1).strip()
    return ""


def _task_text(item, payload):
    return payload.get("worker_task") or "%s %s 定向验证（%s）" % (
        payload.get("method") or "GET", payload.get("path") or item.get("id", ""), item.get("type", ""))


def _review_worker_contract(item, payload):
    """review 项 worker 契约：结论 I/II/III/IV 分类 + 挑战/残余/三件套判据。"""
    finding_id = payload.get("finding_id") or item.get("finding_id") or item.get("id", "")
    task = "复核 finding %s 的结论 I/II/III/IV 分类" % finding_id
    judge = ("I/II 类必挑战（结论性缺陷，改变即影响收录/定级）；"
             "III 类记残余观察（不阻断、不返工）；verified 必附三件套（基线/差分/marker）。")
    checks = payload.get("checks")
    if not (isinstance(checks, list) and checks):
        checks = list(REVIEW_CHECKS_DEFAULT)
    context = {
        "finding_id": finding_id,
        "finding_ref": payload.get("finding_ref") or "",
        "vuln_class": payload.get("vuln_class") or "",
        "severity": payload.get("severity") or "",
        "round": payload.get("round"),
        "evidence_paths": payload.get("evidence_paths") or [],
        "discoverer": payload.get("discoverer") or "",
        "note": payload.get("note") or "",
    }
    return {"id": item.get("id"), "type": item.get("type"), "task": task,
            "judge": judge, "checks": checks, "context": context}


def to_worker_contract(item, ws):
    """工作项 → 规格第五节 worker 契约；review 项走复核契约，其余含 21 字段 payload 投影。"""
    payload = item.get("payload") if isinstance(item.get("payload"), dict) else {}
    if item.get("type") in REVIEW_TYPES:
        return _review_worker_contract(item, payload)
    task = _task_text(item, payload)
    judge = _extract_judge(task) or "相对响应基线产生可复现且可区分的分支即 found；否则 clear/未测成"
    checks = payload.get("checks")
    if not (isinstance(checks, list) and checks):
        checks = list(DEFAULT_CHECKS)
    context = {
        "endpoint_id": payload.get("endpoint_id") or item.get("id"),
        "method": payload.get("method") or "GET",
        "url": payload.get("url") or "",
        "path": payload.get("path") or "",
        "auth_state": payload.get("auth_state") or "",
        "params": payload.get("params") or [],
        "baseline_state": payload.get("baseline_state"),
        "baseline": payload.get("baseline_state"),  # 规格第三节简写别名
        "facts": payload.get("facts") or [],
        "clues": payload.get("clues") or [],
        "s1_evidence": payload.get("s1_evidence") or {},
        "evidence_refs": payload.get("evidence_refs") or {},
    }
    return {"id": item.get("id"), "type": item.get("type"), "task": task,
            "judge": judge, "checks": checks, "context": context}


# --------------------------------------------------------------------------- subset 机检
def _subset_supported(path):
    if path not in _subset_capability:
        rc, out, _err = _tool(path, ["--help"], timeout=60)
        _subset_capability[path] = (rc == 0 and "--subset" in out)
    return _subset_capability[path]


def _match_check(items, check):
    token = str(check).strip()
    if token.isdigit():
        for it in items:
            if str(it.get("no")) == token:
                return it
        return None
    for it in items:
        if token.lower() in str(it.get("item", "")).lower():
            return it
    return None


def run_subset_check(ws, checks, state=None):
    """closeout_check（现行版，支持 --subset）机检 + 本地按 checks 过滤；未命中 = fail-closed。

    判据由工具产出（不重实现）；工具支持 --subset 时只执行指定条目，--json 结果按 checks 过滤。
    """
    fd, json_out = tempfile.mkstemp(prefix="reconctl_closeout_", suffix=".json")
    os.close(fd)
    try:
        tool = closeout_tool(ws)
        args = ["--workspace", ws, "--json", json_out]
        if _subset_supported(tool):
            args += ["--subset", ",".join(str(c) for c in checks)]
        rc, out, err = _tool(tool, args, timeout=600)
        items = []
        if os.path.isfile(json_out):
            try:
                doc = _read_json_file(json_out)
                items = doc.get("items", []) if isinstance(doc, dict) else []
            except (OSError, ValueError):
                items = []
        matched, unmatched = [], []
        for check in checks:
            hit = _match_check(items, check)
            (matched if hit else unmatched).append({"check": check, "item": hit} if hit else check)
        bad = [m for m in matched if not (m["item"].get("ok") and not m["item"].get("unobserved"))]
        passed = bool(checks) and not unmatched and not bad
        if unmatched:
            reason = "checks 未在对账结果中命中：%s" % unmatched
        elif bad:
            reason = "机检未通过：%s" % [
                "%s(%s)" % (m["check"], m["item"].get("detail", "")[:200]) for m in bad]
        else:
            reason = "subset 机检全过"
        evidence_dir = os.path.join(ws, STATE_DIR)
        os.makedirs(evidence_dir, exist_ok=True)
        keep = os.path.join(evidence_dir, "last_closeout_check.json")
        if os.path.isfile(json_out):
            with open(json_out, "r", encoding="utf-8") as src, open(keep, "w", encoding="utf-8") as dst:
                dst.write(src.read())
        return {"pass": passed, "checks": list(checks), "reason": reason,
                "tool": tool, "tool_rc": rc, "items_total": len(items),
                "matched": [{"check": m["check"], "no": m["item"].get("no"),
                             "ok": bool(m["item"].get("ok")),
                             "unobserved": bool(m["item"].get("unobserved")),
                             "detail": m["item"].get("detail", "")} for m in matched],
                "unmatched": list(unmatched),
                "verdict": ("PASS" if passed else "FAIL"), "evidence": keep,
                "stdout_tail": out[-400:], "stderr_tail": err[-200:]}
    finally:
        try:
            os.unlink(json_out)
        except OSError:
            pass


def run_review_check(ws, result, state=None):
    """复核 schema 结构机检：三件套(item29b)/≤2(item32)/双判(item34)，不调 closeout_check。

    复核判据在 result 自身，closeout_check 的对账条目与该三件套不同名，故走独立结构校验；
    result 自带 checks 时按其列出的条目逐项判定，否则用 REVIEW_CHECKS_DEFAULT。
    """
    checks = result.get("checks")
    if not (isinstance(checks, list) and checks):
        checks = list(REVIEW_CHECKS_DEFAULT)
    evidence_ids = result.get("evidence_ids") or []
    conclusion = str(result.get("conclusion", "")).strip().lower()
    cls = str(result.get("class", "")).strip().upper()
    triple = (all(k in result for k in ("baseline_id", "proof_id", "control_id"))
              or len(evidence_ids) >= 3)
    verdicts = []
    for check in checks:
        key = str(check).strip()
        if key == "item29b":
            ok, note = triple, "三件套/证据齐备"
        elif key == "item32":
            ok = bool(str(result.get("challenge", "")).strip()) if cls in ("I", "II") else True
            note = "I/II 必挑战；III/IV 记残余"
        elif key == "item34":
            ok = conclusion in REVIEW_CONCLUSIONS and bool(str(result.get("reviewer_id", "")).strip())
            note = "双判/结论合法"
        else:
            ok, note = bool(result.get("evidence_hash")) and bool(result.get("verified_at")), "扩展机检"
        verdicts.append({"check": check, "ok": bool(ok), "note": note})
    missing = [k for k in REVIEW_RESULT_REQUIRED if k not in result]
    passed = not missing and all(v["ok"] for v in verdicts)
    if missing:
        reason = "复核字段缺失：%s" % missing
    elif not all(v["ok"] for v in verdicts):
        reason = "复核机检未通过：%s" % [
            "%s(%s)" % (v["check"], v["note"]) for v in verdicts if not v["ok"]]
    else:
        reason = "复核三件套/≤2/双判机检全过"
    return {"pass": passed, "checks": list(checks), "reason": reason,
            "tool": "review-result-schema/1", "tool_rc": 0,
            "items_total": len(verdicts), "verdicts": verdicts,
            "verdict": "PASS" if passed else "FAIL", "at": _now()}


# --------------------------------------------------------------------------- 投影层（result → 主账）
def _safe_name(text):
    return re.sub(r"[^A-Za-z0-9_.-]", "_", str(text))[:80]


def project_result(ws, item_id, result):
    """finding_candidate 且机检 pass ⇒ findings 记录(status=pending)；terminal_state 写主账 delta。"""
    out = {"findings_written": [], "ledger": "", "matrix_delta": ""}
    ledger = os.path.join(ws, STATE_DIR, LEDGER_FILE)
    os.makedirs(os.path.dirname(ledger), exist_ok=True)
    entry = {"id": item_id, "worker": result.get("worker"),
             "terminal_state": result.get("terminal_state"),
             "finding_candidate": result.get("finding_candidate") or [],
             "evidence_refs": result.get("evidence_refs") or [],
             "claim_at": result.get("claim_at"), "done_at": result.get("done_at"),
             "projected_at": _now()}
    with open(ledger, "a", encoding="utf-8", newline="\n") as fh:
        fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
    out["ledger"] = ledger

    delta = os.path.join(ws, STATE_DIR, MATRIX_DELTA_FILE)
    with open(delta, "a", encoding="utf-8", newline="\n") as fh:
        fh.write(json.dumps({"id": item_id, "terminal_state": result.get("terminal_state"),
                             "reason": result.get("reason", ""), "at": _now()},
                            ensure_ascii=False) + "\n")
    out["matrix_delta"] = delta

    candidates = result.get("finding_candidate") or []
    if candidates:
        fdir = os.path.join(ws, "findings")
        os.makedirs(fdir, exist_ok=True)
        stamp = _dt.datetime.now().strftime("%Y%m%d_%H%M%S")
        path = os.path.join(fdir, "reconctl_%s_%s.json" % (_safe_name(item_id), stamp))
        with open(path, "w", encoding="utf-8", newline="\n") as fh:
            json.dump({"id": item_id, "status": "pending", "source": "reconctl submit",
                       "finding_candidate": candidates,
                       "evidence_refs": result.get("evidence_refs") or [],
                       "reason": result.get("reason", ""), "at": _now()},
                      fh, ensure_ascii=False, indent=2)
            fh.write("\n")
        out["findings_written"].append(path)
    return out


def project_review_result(ws, item_id, result):
    """复核 result 投影：只追加 review-log.md 一行 + 写复核专件，不写 findings/matrix。

    写者分离：findings 状态与 coverage-matrix 归测试链 project_result 独占，
    复核链只留可审计的追加日志与专项引用件；返回空 findings_written/matrix_delta 明示这一点。
    """
    out = {"review_log": "", "review_note": "", "findings_written": [],
           "matrix_delta": "", "ledger": ""}
    review_log = os.path.join(ws, "review-log.md")
    header = ("# 复核日志（reconctl 投影；只追加，不改 findings/matrix）\n\n"
              "| item_id | finding_id | conclusion | class | reviewer_id | verified_at | evidence_hash | evidence_ids |\n"
              "| --- | --- | --- | --- | --- | --- | --- | --- |\n")
    new = not os.path.isfile(review_log)
    with open(review_log, "a", encoding="utf-8", newline="\n") as fh:
        if new:
            fh.write(header)
        cells = [item_id, result.get("finding_id", ""), result.get("conclusion", ""),
                 result.get("class", ""), result.get("reviewer_id", ""),
                 result.get("verified_at", ""), str(result.get("evidence_hash", ""))[:12],
                 ",".join(str(e) for e in (result.get("evidence_ids") or []))]
        fh.write("| " + " | ".join(str(c).replace("|", "\\|") for c in cells) + " |\n")
    out["review_log"] = review_log

    notes_dir = os.path.join(ws, "review-notes")
    os.makedirs(notes_dir, exist_ok=True)
    note = os.path.join(notes_dir, "%s.json" % _safe_name(item_id))
    payload = {"id": item_id, "schema": "review-result/1", "result": result,
               "projected_at": _now(), "writer": "reconctl submit(review)"}
    with open(note, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(payload, fh, ensure_ascii=False, indent=2)
        fh.write("\n")
    out["review_note"] = note
    return out


# --------------------------------------------------------------------------- CLI 命令
def cmd_init(args):
    ws = os.path.abspath(args.workspace)
    os.makedirs(ws, exist_ok=True)
    os.makedirs(os.path.join(ws, STATE_DIR), exist_ok=True)
    os.makedirs(os.path.join(ws, "evidence"), exist_ok=True)
    target = args.target
    scope = args.scope or ""
    rich = not args.lean

    state = new_state(ws, target, scope, rich)
    allow = _allow_from_scope(scope, target)

    rc_local, out_local, err_local = _run([
        PY, TOOL_PATHS["recon_bundle"],
        "--url", target, "--workspace", ws, "--phase", "local"], timeout=900)
    rc_light = -2
    if not args.no_light and _is_http(target):
        rc_light, _o, _e = _run([
            PY, TOOL_PATHS["recon_bundle"],
            "--url", target, "--workspace", ws, "--phase", "light",
            "--allow", allow], timeout=900)

    qargs = ["--workspace", ws, "--rich" if rich else "--lean"]
    rc_build, out_build, err_build = _tool("build_s3_queue", qargs, timeout=300)

    q = queue_path(ws, state)
    os.makedirs(os.path.dirname(q), exist_ok=True)
    if not os.path.isfile(q):
        with open(q, "w", encoding="utf-8", newline="\n"):
            pass

    state["init"] = {
        "recon_local_rc": rc_local, "recon_light_rc": rc_light,
        "build_queue_rc": rc_build, "allow": allow,
        "mode": "rich" if rich else "lean",
        "recon_local_tail": (out_local + err_local)[-1000:],
        "build_queue_tail": (out_build + err_build)[-1000:],
        "at": _now(),
    }
    stages = compute_stages(ws, state, persist=False)
    save_state(ws, state)

    summary = {"cmd": "init", "status": "ok", "workspace": ws, "target": target,
               "queue": q, "work_items": _queue_stats(ws, state).get("total", 0),
               "mode": "rich" if rich else "lean",
               "recon_local_rc": rc_local, "recon_light_rc": rc_light,
               "build_queue_rc": rc_build,
               "stages": [{"stage": s, "done": stages[s]["done"]} for s, _d, _w in STAGES],
               "release_conditions": {s: w for s, _d, w in STAGES}}
    print("=" * 72)
    print("reconctl init | target=%s | workspace=%s" % (target, ws))
    print("recon_bundle: local rc=%s, light rc=%s%s" % (
        rc_local, rc_light, "" if rc_light == -2 else " (allow=%s)" % allow))
    print("work queue: %s (%d 项, %s)" % (summary["queue"], summary["work_items"], summary["mode"]))
    for s, _d, w in STAGES:
        print("  [%s] %-5s done_when=%s" % ("OK" if stages[s]["done"] else " -- ", s, w))
    print("=" * 72)
    _emit(summary)
    return 0


def cmd_next(args):
    ws = resolve_workspace(args.workspace)
    state = load_state(ws) or {}
    q = queue_path_from_arg(ws, getattr(args, "queue", ""), state)
    item_type = args.type or "*"
    if not os.path.isfile(q):
        _emit({"status": "empty", "reason": "queue not found: %s" % q})
        return 0
    rc, out, err = _tool("work_queue", [
        "claim", "--queue", q, "--type", item_type, "--worker", WORKER, "--limit", "1"])
    if rc != 0:
        _emit({"status": "error", "reason": (err or out).strip()[-400:]})
        return 2
    try:
        claimed = json.loads(out)
    except ValueError:
        _emit({"status": "error", "reason": "work_queue claim 输出非 JSON"})
        return 2
    if not claimed:
        _emit({"status": "empty", "reason": "no pending item (type=%s)" % item_type})
        return 0
    _emit(to_worker_contract(claimed[0], ws))
    return 0


def _load_result(arg):
    if os.path.isfile(arg):
        with open(arg, "r", encoding="utf-8") as fh:
            return json.load(fh)
    return json.loads(arg)


def detect_schema(result):
    """按关键字段判定 result schema：复核字段成组出现 ⇒ review，否则 test（默认）。"""
    if not isinstance(result, dict):
        return "test"
    if "conclusion" in result and "reviewer_id" in result:
        return "review"
    strong = ("conclusion", "challenge", "class", "verified_at", "evidence_hash",
              "finding_id", "evidence_ids")
    if sum(1 for k in strong if k in result) >= 3:
        return "review"
    return "test"


def validate_result(result, expect_id, schema=None):
    """两套 schema 共用入口；schema 省略时按 detect_schema 自动识别。"""
    if not isinstance(result, dict):
        return ["result must be a JSON object"]
    schema = schema or detect_schema(result)
    errors = []
    if schema == "review":
        for key in REVIEW_RESULT_REQUIRED:
            if key not in result:
                errors.append("missing field: %s" % key)
        if "evidence_ids" in result and not isinstance(result["evidence_ids"], list):
            errors.append("evidence_ids must be a list")
        if "checks" in result and not isinstance(result["checks"], list):
            errors.append("checks must be a list")
        if isinstance(result.get("checks"), list) and not result["checks"]:
            errors.append("checks must be non-empty (退回补声明)")
        return errors
    for key in RESULT_REQUIRED:
        if key not in result:
            errors.append("missing field: %s" % key)
    if "id" in result and str(result["id"]) != str(expect_id):
        errors.append("id mismatch: result.id=%s, --id=%s" % (result["id"], expect_id))
    for key in ("finding_candidate", "evidence_refs", "checks"):
        if key in result and not isinstance(result[key], list):
            errors.append("%s must be a list" % key)
    if isinstance(result.get("checks"), list) and not result["checks"]:
        errors.append("checks must be non-empty (退回补声明)")
    return errors


def _try_release(q, item_id):
    return _tool("work_queue", ["release", "--queue", q, "--id", str(item_id),
                                   "--worker", WORKER], timeout=60)


def cmd_submit(args):
    ws = resolve_workspace(args.workspace)
    state, _source = load_state_for_query(ws)
    persist = not state.get("_compat")
    q = queue_path_from_arg(ws, getattr(args, "queue", ""), state)
    try:
        result = _load_result(args.result)
    except (OSError, ValueError) as exc:
        _emit({"status": "rejected", "stage": "parse", "reason": "result 不可读：%s" % exc,
               "id": args.id})
        return 2

    schema = detect_schema(result)
    errors = validate_result(result, args.id, schema)
    if errors:
        _try_release(q, args.id)
        _emit({"status": "rejected", "stage": "schema", "id": args.id,
               "schema": schema, "errors": errors})
        return 2

    if schema == "review":
        subset = run_review_check(ws, result, state)
        record_bucket = "review_records"
    else:
        subset = run_subset_check(ws, result["checks"], state)
        record_bucket = "subset_records"
    record = {"id": args.id, "schema": schema, "checks": subset["checks"],
              "pass": subset["pass"], "tool_rc": subset["tool_rc"],
              "items_total": subset["items_total"], "reason": subset["reason"], "at": _now()}
    state.setdefault(record_bucket, []).append(record)

    if subset["pass"]:
        projection = (project_review_result(ws, args.id, result) if schema == "review"
                      else project_result(ws, args.id, result))
        tmp = _write_temp_json(result)
        try:
            rc, out, err = _tool("work_queue", ["result", "--queue", q, "--id", str(args.id),
                                                   "--worker", WORKER, "--result-file", tmp], timeout=60)
        finally:
            try:
                os.unlink(tmp)
            except OSError:
                pass
        if rc != 0:
            _emit({"status": "error", "reason": (err or out).strip()[-400:], "id": args.id})
            return 2
        compute_stages(ws, state, persist=persist)
        _emit({"status": "accepted", "decision": "pass", "id": args.id,
               "schema": schema, "subset": subset, "projection": projection,
               "work_queue": {"status": "done"}})
        return 0

    _try_release(q, args.id)
    compute_stages(ws, state, persist=persist)
    _emit({"status": "rejected", "decision": "fail", "id": args.id,
           "schema": schema, "subset": subset, "reason": subset["reason"],
           "work_queue": {"status": "pending"}})
    return 1


def cmd_status(args):
    ws = resolve_workspace(args.workspace)
    state, source = load_state_for_query(ws)
    items = _queue_items(ws, state)
    stages = compute_stages(ws, state, items, persist=False)
    pending = [it for it in items if it.get("status") == "pending"]
    avail = sorted({it.get("type") for it in pending if it.get("type")})
    subs = _subset_records(state)
    _emit({
        "cmd": "status", "workspace": ws, "target": state.get("target"),
        "state_source": source,
        "stage_table": [{k: stages[s][k] for k in ("stage", "deps", "done_when", "done", "detail")}
                        for s, _d, _w in STAGES],
        "queue_stats": _queue_stats(ws, state),
        "next_type": avail[0] if avail else None,
        "available_types": avail,
        "subset_checks": {"count": len(subs),
                          "pass": sum(1 for r in subs if r.get("pass")),
                          "fail": sum(1 for r in subs if not r.get("pass")),
                          "records": subs[-5:]},
        "release_conditions": {s: {"done_when": w, "satisfied": stages[s]["done"]}
                               for s, _d, w in STAGES},
        "verdict": "READY" if all(stages[s]["done"] for s, _d, _w in STAGES) else "BLOCKED",
    })
    return 0


def cmd_closeout(args):
    ws = resolve_workspace(args.workspace)
    state = load_state(ws) or {}
    fd, json_out = tempfile.mkstemp(prefix="reconctl_closeout_", suffix=".json")
    os.close(fd)
    commands = [
        ("closeout", ["--workspace", ws, "--json", json_out]),
        ("matrix", [ws] + _matrix_inventory_args(ws)),
        ("todo", [ws, "--final"]),
        ("egress", [os.path.join(ws, "evidence")]),
    ]
    scripts = {"closeout": closeout_tool(ws), "matrix": TOOL_PATHS["matrix_audit"],
               "todo": TOOL_PATHS["todo_audit"], "egress": TOOL_PATHS["verify_egress"]}
    checks = []
    try:
        for name, cargs in commands:
            rc, out, err = _tool(scripts[name], cargs, timeout=900)
            checks.append({"name": name, "tool": scripts[name], "rc": rc,
                           "ok": rc == 0, "tail": (out + err).strip()[-500:]})
    finally:
        try:
            os.unlink(json_out)
        except OSError:
            pass

    reports = _report_exists(ws)
    green = all(c["ok"] for c in checks) and reports
    evidence = {"gates_green": all(c["ok"] for c in checks),
                "report_exists": reports, "at": _now(),
                "checks": [{"name": c["name"], "rc": c["rc"]} for c in checks]}
    if state.get("schema") and not state.get("_compat"):
        state.setdefault("stages", {}).setdefault("S5", {})["evidence"] = evidence
        compute_stages(ws, state, persist=True)
    _emit({"cmd": "closeout", "workspace": ws, "checks": checks,
           "report_exists": reports, "gates_green": evidence["gates_green"],
           "green": green, "verdict": "PASS" if green else "FAIL",
           "failing": [c["name"] for c in checks if not c["ok"]] +
                      ([] if reports else ["reports/"])})
    return 0 if green else 1


# --------------------------------------------------------------------------- 入口
def build_parser():
    p = argparse.ArgumentParser(
        description="agent-agnostic 执行载体（reconctl-spec.md 第三节六命令）")
    sub = p.add_subparsers(dest="cmd", required=True)

    i = sub.add_parser("init", help="建 state.json + 跑 recon_bundle + 生成工作队列")
    i.add_argument("--target", required=True)
    i.add_argument("--workspace", required=True)
    i.add_argument("--scope", default="")
    i.add_argument("--rich", action="store_true", default=True, help="rich 模式（默认）")
    i.add_argument("--lean", action="store_true", help="精简 payload 回退")
    i.add_argument("--no-light", action="store_true", help="跳过触目标阶段（离线/自测安全档）")

    n = sub.add_parser("next", help="原子认领一个工作项并输出 worker 契约")
    n.add_argument("--type", default="")
    n.add_argument("--queue", default="", help="队列文件名（默认 work_queue.jsonl；复核传 review_queue.jsonl）")
    n.add_argument("--workspace", default="")

    s = sub.add_parser("submit", help="校验 result + subset/复核机检 + 投影写主账")
    s.add_argument("--id", required=True)
    s.add_argument("--result", required=True, help="result JSON 文件路径或内联 JSON")
    s.add_argument("--queue", default="", help="队列文件名（默认 work_queue.jsonl；复核传 review_queue.jsonl）")
    s.add_argument("--workspace", default="")

    st = sub.add_parser("status", help="阶段表 + 队列统计 + 下一可用 type")
    st.add_argument("--workspace", default="")

    c = sub.add_parser("closeout", help="四机检全量 + reports 存在性")
    c.add_argument("--workspace", default="")
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    dispatch = {"init": cmd_init, "next": cmd_next, "submit": cmd_submit,
                "status": cmd_status, "closeout": cmd_closeout}
    try:
        return dispatch[args.cmd](args)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        _emit({"status": "error", "cmd": args.cmd,
               "reason": "%s: %s" % (type(exc).__name__, exc)})
        return 2


if __name__ == "__main__":
    sys.exit(main())
