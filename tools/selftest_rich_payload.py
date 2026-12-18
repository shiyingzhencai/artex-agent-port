# -*- coding: utf-8 -*-
"""selftest_rich_payload.py —— build_s3_queue.py 默认 rich / --lean / --rich 三模式自测（只读 fixture 工作区）。

用法：
    python tools/selftest_rich_payload.py [--workspace <WS>]

覆盖：不传开关＝rich（21 字段）、--lean＝精简（14 字段）、--rich＝兼容等价默认。
默认工作区：{workspace}/fixture-workspace
全部产物写到临时目录，不碰工作区任何母本/证据文件。
"""
import fnmatch
import hashlib
import json
import os
import py_compile
import subprocess
import sys
import tempfile

_SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)

import build_s3_queue as b  # noqa: E402
from work_queue import load_queue  # noqa: E402

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

DEFAULT_WS = os.path.join(
    os.path.dirname(_SCRIPT_DIR),
    "workspace", "fixture-workspace",
)
BUILD_SCRIPT = os.path.join(_SCRIPT_DIR, "build_s3_queue.py")
EVIDENCE_FILES = (
    "api_catalogue.json", "clue-ledger.md", "per-endpoint-states.md", "route_matrix_draft.md",
)

# 任务书列出的 13 个精简字段（实际实现另有 cross_tag 控制字段 original_tag，共 14 键）
SPECIFIED_LEAN_FIELDS = (
    "endpoint_id", "method", "url", "path", "auth_state", "params", "required", "format",
    "location", "evidence_refs", "priority", "tag_reason", "cross_tag",
)

_results = []


def check(name, ok, detail=""):
    _results.append((name, bool(ok), detail))
    print("[%s] %s%s" % ("PASS" if ok else "FAIL", name, (" — " + detail) if detail else ""))
    return bool(ok)


def sha256(path):
    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


def payload_size(payload):
    return len(json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))


def run_build(workspace, out_path, mode):
    """mode: default（不传开关，默认 rich）/ lean（--lean）/ rich（--rich 兼容）。"""
    argv = [sys.executable, BUILD_SCRIPT, "--workspace", workspace, "--out", out_path]
    if mode == "lean":
        argv.append("--lean")
    elif mode == "rich":
        argv.append("--rich")
    elif mode != "default":
        raise ValueError("未知 mode: %s" % mode)
    proc = subprocess.run(argv, capture_output=True, text=True, encoding="utf-8", errors="replace")
    return proc


def source_text(workspace, pattern):
    evdir = os.path.join(workspace, "evidence")
    if not os.path.isdir(evdir):
        return ""
    chunks = []
    for name in sorted(os.listdir(evdir)):
        if fnmatch.fnmatch(name, pattern):
            with open(os.path.join(evdir, name), "r", encoding="utf-8", errors="replace") as fh:
                chunks.append(fh.read())
    return "\n".join(chunks)


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    workspace = DEFAULT_WS
    if "--workspace" in argv:
        pos = argv.index("--workspace")
        if pos + 1 >= len(argv):
            print("ERROR: --workspace 缺参数")
            return 2
        workspace = os.path.abspath(argv[pos + 1])

    if not os.path.isfile(os.path.join(workspace, "evidence", "api_catalogue.json")):
        print("ERROR: 工作区母本不存在：%s" % workspace)
        return 2

    workdir = tempfile.mkdtemp(prefix="selftest_rich_payload_")
    default_path = os.path.join(workdir, "queue_default.jsonl")
    lean_path = os.path.join(workdir, "queue_lean.jsonl")
    rich_path = os.path.join(workdir, "queue_rich.jsonl")
    before = {
        name: sha256(os.path.join(workspace, "evidence", name))
        for name in EVIDENCE_FILES if os.path.isfile(os.path.join(workspace, "evidence", name))
    }

    default_proc = run_build(workspace, default_path, "default")
    lean_proc = run_build(workspace, lean_path, "lean")
    rich_proc = run_build(workspace, rich_path, "rich")
    any_fail = default_proc.returncode or lean_proc.returncode or rich_proc.returncode
    check("CLI 三模式退出码 0",
          not any_fail,
          "default=%d lean=%d rich=%d%s" % (default_proc.returncode, lean_proc.returncode,
              rich_proc.returncode, ("; stderr=" + (default_proc.stderr + lean_proc.stderr + rich_proc.stderr).strip()[:200])
              if any_fail else ""))
    if any_fail:
        print(default_proc.stdout[-800:], default_proc.stderr[-800:],
              lean_proc.stdout[-800:], lean_proc.stderr[-800:],
              rich_proc.stdout[-800:], rich_proc.stderr[-800:])
        return 1

    default_items = load_queue(default_path)
    lean_items = load_queue(lean_path)
    rich_items = load_queue(rich_path)
    default_payloads = {item["id"]: item["payload"] for item in default_items}
    lean_payloads = {item["id"]: item["payload"] for item in lean_items}
    rich_payloads = {item["id"]: item["payload"] for item in rich_items}
    expected_rich_keys = set(b.BASE_PAYLOAD_KEYS) | set(b.RICH_FIELDS)

    # 1. --lean 精简模式字段数不变（14 字段）
    first_lean = lean_items[0]["payload"]
    missing_spec = [key for key in SPECIFIED_LEAN_FIELDS if key not in first_lean]
    check("--lean 精简模式 13 个约定字段齐全", not missing_spec,
          "缺=%s；实际字段=%d（13 约定字段 + original_tag 控制字段，改动前后一致）"
          % (missing_spec, len(first_lean)))
    check("--lean 精简模式字段集 == 基线 14 键", set(first_lean) == set(b.BASE_PAYLOAD_KEYS),
          "keys=%s" % sorted(first_lean))
    check("--lean 精简模式无 rich 字段", not any(k in first_lean for k in b.RICH_FIELDS))

    # 2. 默认 = rich（21 字段），--rich 兼容等价
    first_default = default_items[0]["payload"]
    bad_default = [iid for iid, payload in default_payloads.items()
                   if not expected_rich_keys.issubset(payload)]
    check("默认（不传开关）每工作项含 21 字段（14+7）", not bad_default,
          "工作项=%d，缺字段项=%d；首项字段数=%d" % (len(default_items), len(bad_default), len(first_default)))
    check("默认字段集 == 14 基线 + 7 rich（允许 truncated 标记）",
          expected_rich_keys.issubset(first_default)
          and set(first_default) <= expected_rich_keys | {"truncated"},
          "keys=%s" % sorted(first_default))
    bad_rich = [iid for iid, payload in rich_payloads.items()
                if not expected_rich_keys.issubset(payload)]
    check("--rich 兼容：仍产出 21 字段", not bad_rich,
          "工作项=%d，缺字段项=%d" % (len(rich_items), len(bad_rich)))
    check("默认 payload 与 --rich payload 逐项一致（兼容）",
          default_payloads == rich_payloads,
          "default=%d rich=%d 全等=%s" % (len(default_payloads), len(rich_payloads),
                                         default_payloads == rich_payloads))
    sample = default_items[0]["payload"]
    check("rich 字段内容形态正确",
          isinstance(sample.get("param_probe"), list)
          and isinstance(sample.get("facts"), list)
          and isinstance(sample.get("clues"), list)
          and len(sample.get("clues", [])) <= b.MAX_CLUE_LINES
          and isinstance(sample.get("verify_record_summary"), dict)
          and isinstance(sample.get("s1_evidence"), dict)
          and isinstance(sample.get("worker_task"), str)
          and "确认判据" in sample.get("worker_task", "")
          and "证据" in sample.get("worker_task", ""),
          "sample=%s" % lean_items[0]["id"])
    check("三模式工作项 id 完全一致",
          set(lean_payloads) == set(default_payloads) == set(rich_payloads),
          "lean=%d default=%d rich=%d" % (len(lean_payloads), len(default_payloads), len(rich_payloads)))

    # 3. 母本/证据只读（sha256 前后一致）
    after = {
        name: sha256(os.path.join(workspace, "evidence", name))
        for name in EVIDENCE_FILES if os.path.isfile(os.path.join(workspace, "evidence", name))
    }
    changed = [name for name in before if before[name] != after.get(name)]
    check("母本与证据 sha256 前后一致（只读）", before == after and bool(before),
          "核验 %d 件，变动=%s" % (len(before), changed))

    # 4. 单工作项 ≤30KB
    sizes = {iid: payload_size(payload) for iid, payload in rich_payloads.items()}
    too_big = [(iid, size) for iid, size in sizes.items() if size > b.MAX_PAYLOAD_BYTES]
    check("单工作项 payload ≤30KB", not too_big,
          "max=%d B / 上限=%d B；超限项=%s" % (max(sizes.values()), b.MAX_PAYLOAD_BYTES, too_big[:3]))
    truncated = [iid for iid, payload in rich_payloads.items() if payload.get("truncated")]
    print("       truncated 工作项：%d" % len(truncated))
    synthetic = json.loads(json.dumps(sample))
    synthetic["facts"] = ["X" * 5000 for _ in range(100)]
    synthetic["clues"] = ["Y" * 5000 for _ in range(20)]
    b._enforce_payload_limit(synthetic)
    check("超限截断分支（truncated:true 且 ≤30KB）",
          synthetic.get("truncated") is True and payload_size(synthetic) <= b.MAX_PAYLOAD_BYTES,
          "合成超限 → 截断后 %d B，facts=%d clues=%d"
          % (payload_size(synthetic), len(synthetic["facts"]), len(synthetic["clues"])))

    # 5. fact/clue 真实匹配到现有产物
    eid = next((key for key in rich_payloads if key.startswith("E-01__")), None)
    e01 = rich_payloads.get(eid, {})
    fact_src = source_text(workspace, "per-endpoint-states*.md") + "\n" + source_text(workspace, "route_matrix*.md")
    clue_src = source_text(workspace, "clue-ledger*.md")

    def sourced(texts, source):
        return [t for t in texts if t.split("…[clipped]")[0][:60] in source]

    check("E-01 rich payload 有 fact/clue", bool(e01.get("facts")) and bool(e01.get("clues")),
          "facts=%d clues=%d" % (len(e01.get("facts", [])), len(e01.get("clues", []))))
    check("fact 行可在来源文件逐字回读", bool(sourced(e01.get("facts", []), fact_src)),
          "命中 %d/%d" % (len(sourced(e01.get("facts", []), fact_src)), len(e01.get("facts", []))))
    check("clue 行可在 clue-ledger 逐字回读", bool(sourced(e01.get("clues", []), clue_src)),
          "命中 %d/%d" % (len(sourced(e01.get("clues", []), clue_src)), len(e01.get("clues", []))))

    records = b.load_catalogue(workspace)
    route_lines = [(os.path.basename(p), line)
                   for p in b._evidence_files(workspace, ("route_matrix*.md",))
                   for line in b._read_lines(p)]
    route_hits = [(ep.get("id"), line) for ep in records if isinstance(ep, dict)
                  for _, line in route_lines if b._match_score(line, ep)]
    check("route_matrix 行能按端点匹配", bool(route_hits),
          "命中 %d 行，示例端点=%s" % (len(route_hits), route_hits[0][0] if route_hits else "-"))

    ctx = b.load_rich_context(workspace)
    ghost = {"id": "ZZ-NOMATCH", "path": "/__no_such_path__", "url": "https://x.invalid/__no_such_path__"}
    check("匹配不到时 fact/clue 留空数组且不报错",
          b._related_lines(ctx["fact_lines"], ghost, b.MAX_FACT_LINES, b.MAX_LINE_CHARS) == []
          and b._related_lines(ctx["clue_lines"], ghost, b.MAX_CLUE_LINES, b.MAX_LINE_CHARS) == [])

    # 6. py_compile + --help
    try:
        py_compile.compile(BUILD_SCRIPT, doraise=True)
        py_compile.compile(os.path.join(_SCRIPT_DIR, "selftest_rich_payload.py"), doraise=True)
        compiled = True
    except py_compile.PyCompileError:
        compiled = False
    help_proc = subprocess.run([sys.executable, BUILD_SCRIPT, "--help"],
                               capture_output=True, text=True, encoding="utf-8", errors="replace")
    check("py_compile + --help 含 --rich/--lean",
          compiled and help_proc.returncode == 0
          and "--rich" in help_proc.stdout and "--lean" in help_proc.stdout)

    # 同一端点精简 vs 默认(rich) 大小对比
    print("\n同一端点 payload 大小对比（字节，JSON 紧凑序列化）：")
    print("  %-28s %10s %10s %10s" % ("id", "lean", "rich(默认)", "delta"))
    for key in list(lean_payloads)[:6]:
        lp = payload_size(lean_payloads[key])
        rp = sizes.get(key, 0)
        print("  %-28s %10d %10d %+10d" % (key, lp, rp, rp - lp))

    failed = [name for name, ok, _ in _results if not ok]
    print("\nSUMMARY selftest rich payload: %d/%d PASS, %d FAIL" %
          (len(_results) - len(failed), len(_results), len(failed)))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
