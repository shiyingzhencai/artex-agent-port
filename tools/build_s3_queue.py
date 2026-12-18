# -*- coding: utf-8 -*-
"""build_s3_queue.py —— 从 S2 母本机械生成 S3 类型 worker 的工作队列。

用法：
    python build_s3_queue.py --workspace <WS> [--out <queue 路径>] [--lean]

默认输出 {WS}/evidence/work_queue.jsonl。

默认（rich）：每个 payload 内联 worker 所需上下文（baseline_state / param_probe /
verify_record_summary / facts / clues / s1_evidence / worker_task），worker 直接消费，
不再翻前序证据件（对照实验：read/grep 42→1）。只读现有产物，不改母本/证据。
--lean：显式回退精简 payload（14 字段），供对照/调试复现旧模式。
--rich：保留兼容，等价于默认（不传任何开关亦为 rich）。

规则（单一事实源尽量复用，不自造归一表）：
  1. 读键链 catalogue → endpoints → records（与 catalogue_slice 一致）；只读母本，不改母本。
  2. dispatch_tag 归一直接 import catalogue_slice.normalize（ALIASES 唯一词表）；
     单值/数组均可，多标签生成多个工作项；「不测」/「未归类」整端点排除。
  3. SQLi 跨标签补充（S3 主卡 :118-126）：端点 params 非空且带 query/body 输入面，
     即使 dispatch_tag 不是 4.2，也额外生成一个 sqli 工作项
     （payload.cross_tag=True + payload.original_tag=原 tag）。
     输入面判据：params[].location / 顶层 location{} 命中 query/body/form/json，
     或 verify_record.param_location 命中——某类 S2-B 占位端点的 params[].location
     一律为「—」，只有 verify_record.param_location 保留了 query/body-form/body-json
     的真实输入面信号，故必须纳入判据，否则跨标签补充在真实母本上永不触发。
  4. 每工作项 payload：endpoint_id / method / url / path / auth_state / params /
     required / format / location / evidence_refs / priority / tag_reason /
     cross_tag / original_tag。
  5. id = {endpoint_id}__{type}__{auth}；type 用 catalogue_slice 规范类名
     （unauth/sqli/bruteforce/...），对应 S3 类型 worker；auth 取 anon/auth 两面。
  6. 经 work_queue.init_queue 原子建队列（临时 items 文件读入后即删）。
"""
import argparse
import copy
import fnmatch
import json
import os
import sys
import tempfile

_SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)

import catalogue_slice  # noqa: E402  ALIASES / normalize 唯一词表
from work_queue import QueueError, init_queue  # noqa: E402  init 唯一原子建队列入口

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")

SKIP_CLASSES = ("不测", "未归类")
SQLI_CLASS = "sqli"
FACE_ANON = "anon"
FACE_AUTH = "auth"
INPUT_FACE_TOKENS = ("query", "body", "form", "json")
PAYLOAD_FIELDS = (
    "method", "url", "path", "auth_state", "params", "required", "format",
    "location", "evidence_refs", "priority", "tag_reason",
)

# rich 模式上限与字段（对照实验：精简模式一律不进入这些逻辑）
MAX_PAYLOAD_BYTES = 30 * 1024
MAX_FACT_LINES = 12
MAX_CLUE_LINES = 3
MAX_LINE_CHARS = 1200
MAX_PROBES = 12
MAX_PROBE_CHARS = 400
RICH_FIELDS = (
    "baseline_state", "param_probe", "verify_record_summary", "facts", "clues",
    "s1_evidence", "worker_task",
)
BASE_PAYLOAD_KEYS = (
    "method", "url", "path", "auth_state", "params", "required", "format",
    "location", "evidence_refs", "priority", "tag_reason", "endpoint_id",
    "cross_tag", "original_tag",
)

WORKER_ACTION = {
    "unauth": "验证匿名态能否直达本端点并读到非公开数据；对照已记录的基线响应，补做伪造会话/头、方法变体与同前缀不存在路径对照",
    "sqli": "在本端点已记录的输入面上补做最小注入载荷实发，观察相对响应基线是否出现可复现差异",
    "bruteforce": "在本端点已记录的登录/认证入口上做有限弱口令组合验证，判断是否可取得认证态",
    "upload": "验证本端点是否存在可执行文件上传面及上传件可否被解析访问，仅做非破坏性最小实发",
    "infoleak": "检查本端点响应是否含 PII/凭据/内网地址等非公开字段，并与响应基线逐字节对照",
    "idor": "用可枚举标识对照访问他人资源，判断是否存在越权读取或改动",
    "logic": "针对本端点的业务校验链做最小定向实发，判断是否存在可被绕过的非预期状态",
    "nday": "按本端点命中的组件/框架指纹核对已知漏洞 PoC，只做非破坏性验证",
    "other": "按本端点对应的高危专项卡判据做最小定向实发，确认是否存在可复现危害",
}

CONFIRM_CRITERIA = {
    "unauth": "匿名响应与基线可区分且含非公开数据即 found；所有变体同态记未测成/clear",
    "sqli": "注入载荷产生可复现且相对基线可区分的分支并能读出库信息即 found；否则未测成",
    "bruteforce": "弱口令组合成功取得认证态即 found；否则 clear",
    "upload": "上传脚本可被访问且解析执行即 found；否则 clear/未测成",
    "infoleak": "响应出现非公开敏感字段且与基线区分即 found；否则 clear",
    "idor": "替换标识后可读写他人资源即 found；否则 clear",
    "logic": "业务校验被绕过产生非预期状态即 found；否则 clear",
    "nday": "PoC 命中且危害可复现即 found；否则 clear",
    "other": "对应专项卡判据满足且危害可复现即 found；否则 clear",
}

_DEFAULT_ACTION = WORKER_ACTION["other"]
_DEFAULT_CRITERION = CONFIRM_CRITERIA["other"]


# --------------------------------------------------------------------------- 读母本
def catalogue_path(workspace):
    return os.path.join(workspace, "evidence", "api_catalogue.json")


def load_catalogue(workspace):
    """读母本端点数组；兼容 catalogue/endpoints/records 键，读到 0 条显式失败。"""
    path = catalogue_path(workspace)
    if not os.path.isfile(path):
        raise FileNotFoundError("母本不存在：%s" % path)
    with open(path, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    if isinstance(data, list):
        records = data
    else:
        records = None
        if isinstance(data, dict):
            for key in ("catalogue", "endpoints", "records"):
                value = data.get(key)
                if isinstance(value, list) and value:
                    records = value
                    break
    if not records:
        raise ValueError("无法识别母本格式（catalogue/endpoints/records 均缺失或读到 0 条）：%s" % path)
    return records


# --------------------------------------------------------------------------- 归一 / 判据
def endpoint_id(endpoint):
    return str(endpoint.get("id") or endpoint.get("key") or endpoint.get("path") or "")


def raw_tags(endpoint):
    """dispatch_tag 单值或数组 → 原始标签列表；缺字段时回落到 dispatch。"""
    value = endpoint.get("dispatch_tag")
    if value is None or value == "":
        value = endpoint.get("dispatch")
    if isinstance(value, (list, tuple)):
        return [str(tag).strip() for tag in value if str(tag).strip()]
    text = str(value or "").strip()
    return [text] if text else []


def normalized_classes(endpoint):
    """原始标签 → (原值, catalogue_slice 规范类) 列表，保留顺序与重复供审计。"""
    return [(tag, catalogue_slice.normalize(tag)) for tag in raw_tags(endpoint)]


def auth_face(endpoint):
    """auth_state → anon/auth 两面；unauth/anon 优先判匿名，避免 unauth 被 auth 子串误吞。"""
    value = str(endpoint.get("auth_state") or "").strip().lower()
    if "unauth" in value or "anon" in value or value in ("", "none", "no"):
        return FACE_ANON
    if "auth" in value or "login" in value or "登录" in value or "认证" in value:
        return FACE_AUTH
    return FACE_ANON


def _is_input_face(value):
    text = str(value or "").lower()
    return any(token in text for token in INPUT_FACE_TOKENS)


def has_query_body_params(endpoint):
    """params 非空 + 存在 query/body 输入面（含 verify_record.param_location 兜底）。"""
    params = endpoint.get("params")
    if not isinstance(params, list) or not params:
        return False
    for param in params:
        if isinstance(param, dict):
            if _is_input_face(param.get("location")):
                return True
        elif _is_input_face(param):  # params 为字符串名列表的旧格式
            return True
    locations = endpoint.get("location")
    if isinstance(locations, dict):
        if any(_is_input_face(value) for value in locations.values()):
            return True
    verify = endpoint.get("verify_record")
    if isinstance(verify, dict) and _is_input_face(verify.get("param_location")):
        return True
    return False


# --------------------------------------------------------------------------- rich 上下文（只读现有产物）
def _clip(value, limit):
    text = str(value) if value is not None else ""
    return text if len(text) <= limit else text[:limit] + "…[clipped]"


def _payload_size(payload):
    return len(json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))


def _read_lines(path):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return [line.strip() for line in fh if line.strip()]
    except OSError:
        return []


def _evidence_files(workspace, patterns):
    evdir = os.path.join(workspace, "evidence")
    if not os.path.isdir(evdir):
        return []
    return [
        os.path.join(evdir, name)
        for name in sorted(os.listdir(evdir))
        if any(fnmatch.fnmatch(name, pattern) for pattern in patterns)
    ]


def load_rich_context(workspace):
    """只读现有产物，构造 fact/clue 行索引；文件缺失留空，不报错、不改任何产物。"""
    fact_lines = []
    for path in _evidence_files(workspace, ("per-endpoint-states*.md", "route_matrix*.md")):
        for line in _read_lines(path):
            fact_lines.append((os.path.basename(path), line))
    clue_lines = []
    for path in _evidence_files(workspace, ("clue-ledger.md", "clue-ledger_*.md")):
        for line in _read_lines(path):
            clue_lines.append((os.path.basename(path), line))
    return {"workspace": workspace, "fact_lines": fact_lines, "clue_lines": clue_lines}


def _token_in(line, token):
    """token 作为完整词元出现（前后不为路径/标识字符），避免 /login.action 命中 /user/login.action。"""
    start = 0
    while True:
        idx = line.find(token, start)
        if idx < 0:
            return False
        before = line[idx - 1] if idx > 0 else ""
        after = line[idx + len(token): idx + len(token) + 1]
        before_bad = bool(before) and (before.isalnum() or before in "_-.")
        after_bad = bool(after) and (after.isalnum() or after in "_-.")
        if not before_bad and not after_bad:
            return True
        start = idx + 1


def _match_score(line, endpoint):
    """端点 id/path/url 匹配打分：url 3、id/path 2、裸 path 1；0 为不相关。"""
    url = str(endpoint.get("url") or "")
    path = str(endpoint.get("path") or "")
    eid = endpoint_id(endpoint)
    if url and url in line:
        return 3
    if url and ":443/" in url and url.replace(":443/", "/", 1) in line:
        return 3
    if eid and _token_in(line, eid):
        return 2
    if path and path != "/":
        if _token_in(line, path):
            return 2
        bare = path.lstrip("/")
        if bare and bare != path and _token_in(line, bare):
            return 1
    return 0


def _related_lines(lines, endpoint, limit, clip):
    """按相关度取行（同分同文件保持原文顺序），去重；匹配不到返回空数组。"""
    scored = [
        (score, name, line)
        for name, line in lines
        for score in (_match_score(line, endpoint),)
        if score
    ]
    scored.sort(key=lambda row: (-row[0], row[1]))
    out = []
    seen = set()
    for _, _, line in scored:
        text = _clip(line, clip)
        if text in seen:
            continue
        seen.add(text)
        out.append(text)
        if len(out) >= limit:
            break
    return out


def _verify_record_summary(endpoint):
    """verify_record 摘要 + 响应基线（baseline_diff/evidence_refs 已有的实测事实）。"""
    verify = endpoint.get("verify_record")
    summary = {}
    if isinstance(verify, dict):
        for key in ("method", "param_name", "param_location", "required_params"):
            summary[key] = _clip(verify.get(key), 300)
    else:
        summary = {"method": None, "param_name": None, "param_location": None, "required_params": None}
    diff = endpoint.get("baseline_diff")
    if isinstance(diff, dict):
        observed = diff.get("observed")
        summary["response_baseline"] = {
            "observed": observed if isinstance(observed, dict) else {},
            "conclusion": _clip(diff.get("conclusion"), 300),
        }
    else:
        refs = endpoint.get("evidence_refs")
        summary["response_baseline"] = {
            "body_len": refs.get("body_len"),
            "body_sha1_8": refs.get("body_sha1_8"),
        } if isinstance(refs, dict) else {}
    return summary


def _param_probe_summary(endpoint):
    probes = endpoint.get("param_probe")
    if not isinstance(probes, list):
        return []
    out = []
    for probe in probes[:MAX_PROBES]:
        if isinstance(probe, dict):
            out.append({key: _clip(value, MAX_PROBE_CHARS) for key, value in probe.items()})
        else:
            out.append(_clip(probe, MAX_PROBE_CHARS))
    return out


def _s1_summary(endpoint):
    return {
        key: endpoint.get(key)
        for key in ("s1_head_status", "s1_content_type", "s1_body_len", "s1_evidence_ref")
    }


def _worker_task(clazz, endpoint, face, workspace):
    path = str(endpoint.get("path") or endpoint_id(endpoint))
    method = str(endpoint.get("method") or "GET")
    action = WORKER_ACTION.get(clazz, _DEFAULT_ACTION)
    criterion = CONFIRM_CRITERIA.get(clazz, _DEFAULT_CRITERION)
    evdir = os.path.join(workspace, "evidence", "one_hand_s3_%s" % clazz)
    return (
        "本端点 %s %s（%s 面，类型 %s）任务：%s。"
        "已知基线见本 payload 的 baseline_state / verify_record_summary / s1_evidence / param_probe，"
        "不要重新通读母本与前序证据件，只在基线上补做本类型所需的最小定向实发。"
        "确认判据：%s。"
        "证据：一手 req/resp 原件写 %s/；结构化结论写回本工作项 result（work_queue result）；"
        "禁止改 api_catalogue.json 或公共证据件。"
    ) % (method, path, face, clazz, action, criterion, evdir)


def _enforce_payload_limit(payload):
    """单工作项 ≤30KB；超限按 clues→facts→param_probe→响应基线→长文本顺序截断并记 truncated。"""
    if _payload_size(payload) <= MAX_PAYLOAD_BYTES:
        return
    payload["truncated"] = True
    for key in ("clues", "facts"):
        if isinstance(payload.get(key), list):
            payload[key] = [_clip(line, 300) for line in payload[key]]
    if _payload_size(payload) <= MAX_PAYLOAD_BYTES:
        return
    for key in ("clues", "facts", "param_probe"):
        value = payload.get(key)
        if isinstance(value, list):
            while value and _payload_size(payload) > MAX_PAYLOAD_BYTES:
                value.pop()
    if _payload_size(payload) <= MAX_PAYLOAD_BYTES:
        return
    summary = payload.get("verify_record_summary")
    if isinstance(summary, dict):
        summary.pop("response_baseline", None)
    for key, value in list(payload.items()):
        if _payload_size(payload) <= MAX_PAYLOAD_BYTES:
            break
        if isinstance(value, str) and len(value) > 300:
            payload[key] = _clip(value, 300)


def enrich_payload(payload, endpoint, clazz, face, rich_ctx):
    """给基础 payload 内联 7 类上下文；只读取已传入的端点记录与行索引。"""
    payload["baseline_state"] = endpoint.get("baseline_state")
    payload["param_probe"] = _param_probe_summary(endpoint)
    payload["verify_record_summary"] = _verify_record_summary(endpoint)
    payload["facts"] = _related_lines(rich_ctx["fact_lines"], endpoint, MAX_FACT_LINES, MAX_LINE_CHARS)
    payload["clues"] = _related_lines(rich_ctx["clue_lines"], endpoint, MAX_CLUE_LINES, MAX_LINE_CHARS)
    payload["s1_evidence"] = _s1_summary(endpoint)
    payload["worker_task"] = _worker_task(clazz, endpoint, face, rich_ctx["workspace"])
    _enforce_payload_limit(payload)


# --------------------------------------------------------------------------- 工作项
def make_payload(endpoint, original_tag, cross_tag, clazz="", face="", rich_ctx=None):
    payload = {field: copy.deepcopy(endpoint.get(field)) for field in PAYLOAD_FIELDS}
    payload["endpoint_id"] = endpoint_id(endpoint)
    payload["cross_tag"] = bool(cross_tag)
    payload["original_tag"] = original_tag
    if rich_ctx is not None:
        enrich_payload(payload, endpoint, clazz, face, rich_ctx)
    return payload


def _append_item(items, seen, by_type_auth, endpoint, original_tag, clazz, face, cross_tag, rich_ctx=None):
    item_id = "%s__%s__%s" % (endpoint_id(endpoint), clazz, face)
    if item_id in seen:
        return False
    seen.add(item_id)
    items.append({
        "id": item_id,
        "type": clazz,
        "payload": make_payload(endpoint, original_tag, cross_tag, clazz, face, rich_ctx),
    })
    key = (clazz, face)
    by_type_auth[key] = by_type_auth.get(key, 0) + 1
    return True


def build_items(records, rich_ctx=None):
    """母本 → ({id,type,payload} 工作项, (type,auth) 计数, 跳过统计, 跨标签补充数)。

    rich_ctx=None（默认）走精简模式；传入 load_rich_context 结果则内联 7 类上下文字段。
    """
    items = []
    seen = set()
    by_type_auth = {}
    skipped = {"不测": 0, "未归类": 0}
    cross_count = 0

    for endpoint in records:
        if not isinstance(endpoint, dict):
            continue
        classes = normalized_classes(endpoint)
        if not classes:
            skipped["未归类"] += 1
            continue
        # 不测/未归类按整端点排除（切片桶语义），不因为同条含可测标签而漏出
        if any(clazz in SKIP_CLASSES for _, clazz in classes):
            for _, clazz in classes:
                if clazz in skipped:
                    skipped[clazz] += 1
            continue

        face = auth_face(endpoint)
        effective = [(tag, clazz) for tag, clazz in classes if clazz not in SKIP_CLASSES]
        for tag, clazz in effective:
            _append_item(items, seen, by_type_auth, endpoint, tag, clazz, face, False, rich_ctx)

        # SQLi 跨标签补充：原 tag 非 sqli 且带 query/body 输入面 → 额外一个 sqli 工作项
        if not any(clazz == SQLI_CLASS for _, clazz in effective) and has_query_body_params(endpoint):
            tags = raw_tags(endpoint)
            original_tag = tags if len(tags) > 1 else tags[0]
            if _append_item(items, seen, by_type_auth, endpoint, original_tag, SQLI_CLASS, face, True, rich_ctx):
                cross_count += 1

    return items, by_type_auth, skipped, cross_count


def write_queue(items, out_path):
    """临时 items 文件 + work_queue.init_queue 原子建队列；临时文件读后即删。"""
    fd, tmp_path = tempfile.mkstemp(prefix="build_s3_queue_", suffix=".json")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(items, fh, ensure_ascii=False)
        return init_queue(out_path, tmp_path)
    finally:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass


def stats_text(by_type_auth):
    lines = ["  %-12s %-6s %s" % ("type", "auth", "count")]
    for (clazz, face), count in sorted(by_type_auth.items()):
        lines.append("  %-12s %-6s %d" % (clazz, face, count))
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description="从 S2 母本生成 S3 类型 worker 工作队列")
    parser.add_argument("--workspace", required=True, help="S2 工作区目录（含 evidence/api_catalogue.json）")
    parser.add_argument("--out", default="", help="队列输出路径（默认 {WS}/evidence/work_queue.jsonl）")
    parser.add_argument("--rich", action="store_true", default=True,
                        help="为每个 payload 内联 7 类上下文（默认行为；保留兼容）")
    parser.add_argument("--lean", action="store_true",
                        help="显式回退精简 payload（14 字段，对照/调试复现旧模式）；与 --rich 同传时以本开关为准")
    args = parser.parse_args(argv)

    workspace = os.path.abspath(args.workspace)
    out_path = os.path.abspath(args.out) if args.out else os.path.join(
        workspace, "evidence", "work_queue.jsonl")
    use_rich = args.rich and not args.lean
    rich_ctx = load_rich_context(workspace) if use_rich else None
    try:
        records = load_catalogue(workspace)
        items, by_type_auth, skipped, cross_count = build_items(records, rich_ctx)
        written = write_queue(items, out_path)
    except (FileNotFoundError, ValueError, OSError, QueueError, KeyError, TypeError) as exc:
        print("ERROR: %s" % exc, file=sys.stderr)
        return 2

    print("母本：%s（%d 端点）" % (catalogue_path(workspace), len(records)))
    print("队列：%s（%d 工作项；SQLi 跨标签补充 %d；跳过 不测=%d 未归类=%d）"
          % (out_path, written, cross_count, skipped["不测"], skipped["未归类"]))
    print("type × auth：")
    print(stats_text(by_type_auth))
    if rich_ctx is not None:
        print("rich 模式：内联 %d 类上下文字段（fact 源 %d 行 / clue 源 %d 行）"
              % (len(RICH_FIELDS), len(rich_ctx["fact_lines"]), len(rich_ctx["clue_lines"])))
    else:
        print("lean 模式：精简 payload（%d 字段；--lean 回退）" % len(BASE_PAYLOAD_KEYS))
    summary = {
        "queue": out_path,
        "total": written,
        "by_type_auth": {"/".join(key): value for key, value in sorted(by_type_auth.items())},
        "cross_tag_sqli": cross_count,
        "skipped": skipped,
        "mode": "rich" if use_rich else "lean",
    }
    if rich_ctx is not None:
        summary["rich"] = True
    print("SUMMARY " + json.dumps(summary, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
