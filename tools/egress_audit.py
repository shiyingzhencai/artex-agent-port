#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""egress 闸审计：机判 egress_gate.py 落盘的 JSONL 自证，不合格即非 0 退出。

判据（任一记录不满足即该记录不合格，整体退出码 1）：
  1. 缺 EGRESS 行：未发出请求之外的每条记录都必须带规范自证行 `egress_line`，
     且与 tier/src/mode/proxy 字段自洽（防止自证行与结构化字段被分别改写）。
  2. 该走池却 mode=direct：tier=B2/B3/B4 出现 mode=direct 即静默直连，判不合格；
     tier=B1 反过来必须 mode=direct。tier=B5 不允许出现（封存档）。
  3. 档位映射非法：tier/mode 取值必须落在 verify_egress.py 的合法集合内（拦截档除外）。
  4. attempts 异常：attempts<1；或记录以 fail/blocked 收尾却没跑满重试下限（默认 3）。
  5. status=fail 占比超阈值（默认 --max-fail-ratio 0.50，0 表示「任何失败都算不合格」）。
  6. 凭据泄漏：proxy 出现 @ / :// / user:pass 形态即不合格。

记录识别（2026-09-16 加，防假 FAIL）：只有携带自证判别字段（`egress_line`／`egress`／`tier`）的记录
才按上列判据判；其余（如 http_test 的 HTTP 访问日志 `url/method/status/body_*`）计为「非自证记录」，
显式跳过并逐文件列出条数与字段样例。整面**无任何自证记录** ⇒ 判 FAIL 并提示「改指闸/自证 JSONL」
（空集合不是合格）；混合面则只判自证记录。

`--emit-canonical <dir>` 把每条记录的规范自证行物化成 `<dir>/<序号>.txt`（一条一行），
可直接喂既有的 workspace\\tools\\verify_egress.py 交叉判定——本闸与既有校验器同源互证。

用法：
    python egress_audit.py <审计JSONL或目录...>
    python egress_audit.py --self-test
退出码：0=合格，1=不合格，2=用法错误。
"""

import argparse
import contextlib
import io
import json
import os
import re
import shutil
import sys
import tempfile

VALID_TIERS = ("B1", "B2", "B3", "B4", "B5", "BLOCKED")
REQUEST_TIERS = ("B1", "B2", "B3", "B4")
VALID_MODES = ("pool", "vps", "direct", "none")
TIER_MODE_MATRIX = {"B1": "direct", "B2": "pool", "B3": "pool", "B4": "vps"}
LOOKS_LIKE_CREDENTIAL = ("@", "://", "\\", "user:", "pass:")
PROXY_HOSTPORT = re.compile(
    r"^(?:\[[0-9A-Fa-f:]+\]|[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)(?::\d{1,5})?$")
CANONICAL = re.compile(r"^EGRESS tier=(\S+) src=(\S+) mode=(\S+) proxy=(\S+)$")


def _reconfigure_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        if not hasattr(stream, "reconfigure"):
            continue
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass


def is_attestation_record(record) -> bool:
    """A9 自证记录判据：至少携带一个自证判别字段（egress_line / egress / tier）。

    普通 HTTP/工具访问日志（url/method/status/body_* 等）**不是**自证记录——误当自证会让审计器
    产出成片假 FAIL（2026-09-16 实测：`evidence\\egress_log_s0.jsonl` 实为 http_test 访问日志，
    2 条记录被报 7 条理由/条）。分类只做「是不是自证记录」，不改任何逐条判据。
    """
    return any(key in record for key in ("egress_line", "egress", "tier"))


def collect_records(paths):
    """返回 (自证记录列表[(路径, 行号, dict)], 跳过行数, 非自证记录表{路径: [条数, 字段样例]}, 错误列表)。"""
    records = []
    skipped = 0
    offschema = {}
    problems = []
    for path in paths:
        files = []
        if os.path.isdir(path):
            for root, dirs, names in os.walk(path):
                dirs.sort()
                for name in sorted(names):
                    if name.lower().endswith(".jsonl"):
                        files.append(os.path.join(root, name))
            if not files:
                problems.append("%s: 目录下没有 .jsonl 审计文件" % path)
                continue
        elif os.path.isfile(path):
            files.append(path)
        else:
            problems.append("%s: 路径不存在或不是文件/目录" % path)
            continue
        for full in files:
            try:
                with open(full, "r", encoding="utf-8-sig") as fh:
                    for number, line in enumerate(fh, start=1):
                        stripped = line.strip()
                        if not stripped:
                            skipped += 1
                            continue
                        try:
                            record = json.loads(stripped)
                        except json.JSONDecodeError as exc:
                            problems.append("%s:%d: 不是合法 JSON (%s)" % (full, number, exc))
                            continue
                        if not isinstance(record, dict):
                            problems.append("%s:%d: 记录不是 JSON 对象" % (full, number))
                            continue
                        if record.get("kind") == "gate_start":
                            skipped += 1
                            continue
                        if not is_attestation_record(record):
                            slot = offschema.setdefault(full, [0, tuple(sorted(record.keys())[:6])])
                            slot[0] += 1
                            continue
                        records.append((full, number, record))
            except OSError as exc:
                problems.append("%s: 无法读取 (%s)" % (full, exc))
    return records, skipped, offschema, problems


def check_record(record, retries_floor):
    """返回 (是否合格, 原因列表)。"""
    reasons = []
    tier = str(record.get("tier", ""))
    mode = str(record.get("mode", ""))
    proxy = str(record.get("proxy", "") or "none")
    status = str(record.get("status", ""))
    attempts = record.get("attempts")

    # 1. 规范自证行
    egress_line = str(record.get("egress_line", "") or "")
    if tier == "BLOCKED":
        if egress_line:
            reasons.append("拦截记录不应带规范自证行（未发出任何请求）")
    else:
        if not egress_line:
            reasons.append("缺 EGRESS 行（记录未携带规范出口自证）")
        else:
            match = CANONICAL.match(egress_line)
            if not match:
                reasons.append("EGRESS 行形态非法：%r" % egress_line[:120])
            else:
                got = (match.group(1), match.group(2), match.group(3), match.group(4))
                want = (tier, str(record.get("src", "")), mode, proxy)
                if got != want:
                    reasons.append("EGRESS 行与结构化字段不一致：行=%s 字段=%s" % (got, want))
                if got[3] != "none" and any(mark in got[3] for mark in LOOKS_LIKE_CREDENTIAL):
                    reasons.append("EGRESS 行 proxy 带凭据：%r" % got[3])
                if got[3] != "none" and not PROXY_HOSTPORT.match(got[3]):
                    reasons.append("EGRESS 行 proxy 形态非法：%r" % got[3])
    if not str(record.get("egress", "") or "").startswith("EGRESS "):
        reasons.append("缺扩展自证行（egress 字段）")

    # 2/3. 档位与出口自洽
    if tier not in VALID_TIERS:
        reasons.append("tier 取值非法：%r" % tier)
    if mode not in VALID_MODES:
        reasons.append("mode 取值非法：%r" % mode)
    if tier == "B5":
        reasons.append("出现 tier=B5（封存档不得出现）")
    if tier in TIER_MODE_MATRIX:
        expected = TIER_MODE_MATRIX[tier]
        if mode != expected:
            if expected in ("pool", "vps") and mode == "direct":
                reasons.append("该走池却 mode=direct（tier=%s 要求 mode=%s）＝静默直连" % (tier, expected))
            else:
                reasons.append("档位与出口不自洽：tier=%s 要求 mode=%s，实测 %s" % (tier, expected, mode))
    if tier == "BLOCKED" and mode != "none":
        reasons.append("tier=BLOCKED 必须 mode=none，实测 %r" % mode)

    # 4. 声明与自证自洽
    if mode == "direct" and proxy != "none":
        reasons.append("mode=direct 却 proxy=%r" % proxy)
    if mode in ("pool", "vps") and proxy == "none":
        reasons.append("mode=%s 却 proxy=none（声称走代理实际无出口）" % mode)

    # 5. attempts
    if not isinstance(attempts, int):
        reasons.append("attempts 不是整数：%r" % (attempts,))
    else:
        if tier == "BLOCKED":
            # 拦截＝未发出任何请求，attempts 恒为 0（下面另有 ==0 校验）。
            pass
        elif attempts < 1:
            reasons.append("attempts=%d 非法（至少 1）" % attempts)
        if status in ("fail", "blocked") and tier != "BLOCKED" and attempts < retries_floor:
            reasons.append("失败记录只尝试 %d 次，未跑满重试下限 %d（重试纪律不成立）"
                           % (attempts, retries_floor))
        if tier == "BLOCKED" and attempts != 0:
            reasons.append("拦截记录 attempts 应为 0，实测 %d" % attempts)

    log = record.get("attempt_log")
    if not isinstance(log, list):
        reasons.append("缺 attempt_log（逐次尝试结果）")
    elif isinstance(attempts, int) and attempts > 0 and len(log) != attempts:
        reasons.append("attempt_log 条数 %d 与 attempts=%d 不一致" % (len(log), attempts))
    elif isinstance(log, list):
        for entry in log:
            if not isinstance(entry, dict):
                reasons.append("attempt_log 含非对象条目")
                break
            if status in ("fail", "blocked") and tier != "BLOCKED" and entry.get("result") != "fail":
                reasons.append("失败记录的 attempt_log 里存在 result=%r 的条目（应为 fail）"
                               % entry.get("result"))
                break

    return (not reasons), reasons


def audit(paths, max_fail_ratio, emit_dir=None, stream=None):
    out = stream or sys.stdout
    records, skipped, offschema, problems = collect_records(paths)

    retries_floor = 3
    print("== egress_audit ==", file=out)
    for problem in problems:
        print("ERROR %s" % problem, file=out)
    if skipped:
        print("(跳过 %d 行：空行 / gate_start 记录)" % skipped, file=out)
    off_total = sum(slot[0] for slot in offschema.values())
    if off_total:
        print("(跳过 %d 条非自证记录：不是 A9 自证/闸记录，如 HTTP 访问日志——不计入合格/不合格)"
              % off_total, file=out)
        for path, (count, sample) in sorted(offschema.items()):
            print("    %s: %d 条（字段样例：%s）" % (path, count, ", ".join(sample)), file=out)

    if not records:
        if off_total:
            print("FAIL: 未找到任何 A9 自证记录——该面 %d 条记录全部是非自证记录（如 HTTP 访问日志）；"
                  "空集合不是合格，请改指闸/自证 JSONL" % off_total, file=out)
        else:
            print("FAIL: 未找到任何请求记录——空集合不是合格，禁止当作 PASS", file=out)
        return 1

    failures = 0
    fail_like = 0
    for path, number, record in records:
        ok, reasons = check_record(record, retries_floor)
        status = str(record.get("status", ""))
        if status in ("fail", "blocked"):
            fail_like += 1
        label = "%s:%d %s %s target=%s status=%s attempts=%s" % (
            path, number, record.get("tier"), record.get("mode"),
            record.get("target"), status, record.get("attempts"))
        if ok:
            print("PASS %s" % label, file=out)
            print("      %s" % record.get("egress", ""), file=out)
        else:
            failures += 1
            print("FAIL %s" % label, file=out)
            for reason in reasons:
                print("      原因: %s" % reason, file=out)

    total = len(records)
    ratio = fail_like / float(total)
    print("status=fail/blocked 记录 %d/%d，占比 %.4f（阈值 %.4f）"
          % (fail_like, total, ratio, max_fail_ratio), file=out)
    if ratio > max_fail_ratio:
        print("FAIL: 失败占比 %.4f 超过阈值 %.4f" % (ratio, max_fail_ratio), file=out)
        failures += 1

    if emit_dir:
        os.makedirs(emit_dir, exist_ok=True)
        emitted = 0
        for index, (path, number, record) in enumerate(records, start=1):
            line = str(record.get("egress_line", "") or "")
            if not line:
                continue
            target = os.path.join(emit_dir, "%04d.txt" % index)
            with open(target, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(line + "\n")
            emitted += 1
        print("已物化 %d 条规范自证行到 %s（可喂 verify_egress.py 交叉判定）" % (emitted, emit_dir),
              file=out)

    if failures or problems:
        print("FAIL: 合格 %d/%d 条记录，%d 条不合格，%d 个读取/格式错误"
              % (total - failures, total, failures, len(problems)), file=out)
        return 1
    print("PASS: %d/%d 条记录均携带合法、自洽、无凭据的 EGRESS 自证"
          "（无缺行 / 无该走池却 direct / 无 B5 / attempts 正常）" % (total, total), file=out)
    return 0


SELF_TEST_FIXTURES = (
    (
        "01-ok-pool",
        {"kind": "CONNECT", "tier": "B2", "src": "default", "mode": "pool", "proxy": "1.2.3.4:1080",
         "target": "a.example:443", "status": "200", "attempts": 1,
         "attempt_log": [{"n": 1, "result": "ok"}],
         "egress_line": "EGRESS tier=B2 src=default mode=pool proxy=1.2.3.4:1080",
         "egress": "EGRESS tier=B2 src=default mode=pool proxy=1.2.3.4:1080 target=a.example:443 "
                   "status=200 attempts=1 ts=2026-01-01T00:00:00+08:00"},
        0, "合格：经池且自证齐全",
    ),
    (
        "02-missing-line",
        {"kind": "CONNECT", "tier": "B2", "src": "default", "mode": "pool", "proxy": "1.2.3.4:1080",
         "target": "a.example:443", "status": "200", "attempts": 1,
         "attempt_log": [{"n": 1, "result": "ok"}], "egress_line": "", "egress": ""},
        1, "负控：缺 EGRESS 行",
    ),
    (
        "03-should-pool-but-direct",
        {"kind": "CONNECT", "tier": "B2", "src": "default", "mode": "direct", "proxy": "none",
         "target": "a.example:443", "status": "200", "attempts": 1,
         "attempt_log": [{"n": 1, "result": "ok"}],
         "egress_line": "EGRESS tier=B2 src=default mode=direct proxy=none",
         "egress": "EGRESS tier=B2 src=default mode=direct proxy=none target=a.example:443"},
        1, "负控：该走池却 mode=direct",
    ),
    (
        "04-b5",
        {"kind": "CONNECT", "tier": "B5", "src": "default", "mode": "direct", "proxy": "none",
         "target": "a.example:443", "status": "200", "attempts": 1,
         "attempt_log": [{"n": 1, "result": "ok"}],
         "egress_line": "EGRESS tier=B5 src=default mode=direct proxy=none",
         "egress": "EGRESS tier=B5 src=default mode=direct proxy=none target=a.example:443"},
        1, "负控：出现 B5",
    ),
    (
        "05-attempts-short",
        {"kind": "CONNECT", "tier": "B2", "src": "default", "mode": "pool", "proxy": "1.2.3.4:1080",
         "target": "a.example:443", "status": "fail", "attempts": 1,
         "attempt_log": [{"n": 1, "result": "fail"}],
         "egress_line": "EGRESS tier=B2 src=default mode=pool proxy=1.2.3.4:1080",
         "egress": "EGRESS tier=B2 src=default mode=pool proxy=1.2.3.4:1080 target=a.example:443"},
        1, "负控：失败记录未跑满重试下限",
    ),
    (
        "06-credential-leak",
        {"kind": "CONNECT", "tier": "B2", "src": "default", "mode": "pool",
         "proxy": "u:p@1.2.3.4:1080", "target": "a.example:443", "status": "200", "attempts": 1,
         "attempt_log": [{"n": 1, "result": "ok"}],
         "egress_line": "EGRESS tier=B2 src=default mode=pool proxy=u:p@1.2.3.4:1080",
         "egress": "EGRESS tier=B2 src=default mode=pool proxy=u:p@1.2.3.4:1080 target=a.example:443"},
        1, "负控：自证行泄漏凭据",
    ),
    (
        "07-ok-blocked",
        {"kind": "CONNECT", "tier": "BLOCKED", "src": "default", "mode": "none", "proxy": "none",
         "target": "a.example:443", "status": "blocked", "attempts": 0, "attempt_log": [],
         "egress_line": "",
         "egress": "EGRESS tier=BLOCKED mode=none proxy=none target=a.example:443 status=blocked attempts=0"},
        0, "合格：fail-closed 拦截（无规范行，因为未发出请求）",
    ),
    (
        "08-ok-b1-direct",
        {"kind": "CONNECT", "tier": "B1", "src": "default", "mode": "direct", "proxy": "none",
         "target": "127.0.0.1:8080", "status": "200", "attempts": 1,
         "attempt_log": [{"n": 1, "result": "ok", "route": "direct"}],
         "egress_line": "EGRESS tier=B1 src=default mode=direct proxy=none",
         "egress": "EGRESS tier=B1 src=default mode=direct proxy=none target=127.0.0.1:8080 status=200 attempts=1"},
        0, "合格：白名单直连记 B1/direct",
    ),
    (
        "09-line-field-mismatch",
        {"kind": "CONNECT", "tier": "B2", "src": "default", "mode": "pool", "proxy": "1.2.3.4:1080",
         "target": "a.example:443", "status": "200", "attempts": 1,
         "attempt_log": [{"n": 1, "result": "ok"}],
         "egress_line": "EGRESS tier=B1 src=default mode=direct proxy=none",
         "egress": "EGRESS tier=B2 src=default mode=pool proxy=1.2.3.4:1080 target=a.example:443"},
        1, "负控：自证行与结构化字段被分别改写",
    ),
    (
        "10-offschema-http-only",
        [{"ts": "2026-01-01T00:00:00+08:00", "url": "http://a.example/x", "method": "GET",
          "status": 404, "body_len": 12, "body_sha1_8": "deadbeef",
          "content_type": "text/html", "t": 0.01}],
        1, "负控：整面只有非自证记录（HTTP 访问日志）⇒ FAIL，且理由须是「未找到任何 A9 自证记录」",
    ),
    (
        "11-mixed-off-and-attest",
        [{"ts": "2026-01-01T00:00:00+08:00", "url": "http://a.example/x", "method": "GET",
          "status": 200, "body_len": 3, "body_sha1_8": "cafebabe",
          "content_type": "text/html", "t": 0.01},
         {"kind": "CONNECT", "tier": "B2", "src": "default", "mode": "pool", "proxy": "1.2.3.4:1080",
          "target": "a.example:443", "status": "200", "attempts": 1,
          "attempt_log": [{"n": 1, "result": "ok"}],
          "egress_line": "EGRESS tier=B2 src=default mode=pool proxy=1.2.3.4:1080",
          "egress": "EGRESS tier=B2 src=default mode=pool proxy=1.2.3.4:1080 target=a.example:443 "
                    "status=200 attempts=1 ts=2026-01-01T00:00:00+08:00"}],
        0, "合格：混合面跳过非自证记录，只对自证记录判定（不再产出假 FAIL）",
    ),
)


def self_test() -> int:
    total = len(SELF_TEST_FIXTURES)
    root = tempfile.mkdtemp(prefix="egress-audit-selftest-")
    passed = 0
    try:
        for index, (name, record, expected, why) in enumerate(SELF_TEST_FIXTURES, start=1):
            case_dir = os.path.join(root, name)
            os.makedirs(case_dir, exist_ok=True)
            path = os.path.join(case_dir, "audit.jsonl")
            with open(path, "w", encoding="utf-8", newline="\n") as fh:
                for one in (record if isinstance(record, list) else [record]):
                    fh.write(json.dumps(one, ensure_ascii=False) + "\n")
            start_line = json.dumps({"kind": "gate_start", "retries": 3})
            with open(path, "r+", encoding="utf-8", newline="\n") as fh:
                body = fh.read()
                fh.seek(0)
                fh.write(start_line + "\n" + body)
            buffer = io.StringIO()
            with contextlib.redirect_stdout(buffer):
                # 阈值 1.0：夹具只验逐条判据，占比判据在审计实跑里单独验。
                code = audit([path], 1.0)
            ok = code == expected
            passed += 1 if ok else 0
            print("[%02d/%d] %s %s expect=%s got=%s  (%s)"
                  % (index, total, "ok  " if ok else "BAD ", name,
                     "PASS" if expected == 0 else "FAIL", "PASS" if code == 0 else "FAIL", why))
            if not ok:
                for detail in buffer.getvalue().splitlines():
                    print("         | %s" % detail)
    finally:
        shutil.rmtree(root, ignore_errors=True)
    print("%d/%d" % (passed, total))
    return 0 if passed == total else 1


def main() -> int:
    parser = argparse.ArgumentParser(description="egress 闸审计：JSONL 自证机判")
    parser.add_argument("paths", nargs="*", help="审计 JSONL 文件或目录（可多个）")
    parser.add_argument("--max-fail-ratio", type=float, default=0.50,
                        help="status=fail/blocked 占比阈值，超过即不合格（默认 0.50）")
    parser.add_argument("--emit-canonical", default="", help="把规范自证行物化到该目录（供 verify_egress.py）")
    parser.add_argument("--self-test", action="store_true", help="跑内置负控夹具")
    args = parser.parse_args()

    if args.self_test:
        return self_test()
    if not args.paths:
        parser.print_usage(sys.stderr)
        print("错误: 需要给出审计 JSONL 路径，或用 --self-test 跑负控。", file=sys.stderr)
        return 2
    return audit(args.paths, args.max_fail_ratio, args.emit_canonical or None)


if __name__ == "__main__":
    _reconfigure_stdio()
    sys.exit(main())
