# -*- coding: utf-8 -*-
"""selftest_build_s3_queue.py —— build_s3_queue.py 在 夹具工作区的实测自测。

用法：python selftest_build_s3_queue.py [--workspace <WS>]

检查：
  0. py_compile 两个脚本均通过
  1. 生成队列，工作项数落在 30-50（45 端点实测应为 30）
  2. 多标签端点生成多项（E-05/E-06/E-07 → unauth + bruteforce + sqli 跨标签）
  3. 「不测」/「未归类」端点未进队列
  4. SQLi 跨标签补充生效（E-01..E-07 各一个 cross_tag=True 的 sqli 工作项）
  5. id 唯一、payload 字段齐全、母本只读未变
  5c. rich 路径（build_items 显式 rich_ctx）产 21 字段；
      CLI 默认 / --lean / --rich 三模式由 selftest_rich_payload.py 覆盖
"""
import argparse
import hashlib
import json
import os
import py_compile
import sys
import tempfile

_SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)

import build_s3_queue as builder  # noqa: E402
import work_queue  # noqa: E402

_REPO_WS = os.path.dirname(_SCRIPT_DIR)
DEFAULT_WORKSPACE = os.path.join(
    _REPO_WS, "workspace",
    "fixture-workspace")

PAYLOAD_FIELDS = set(builder.PAYLOAD_FIELDS) | {
    "endpoint_id", "cross_tag", "original_tag",
}


def _sha256(path):
    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


def _fail(msg):
    raise AssertionError(msg)


def run(workspace):
    # 0. py_compile
    py_compile.compile(os.path.join(_SCRIPT_DIR, "build_s3_queue.py"), doraise=True)
    py_compile.compile(os.path.join(_SCRIPT_DIR, "selftest_build_s3_queue.py"), doraise=True)
    print("T0 py_compile build_s3_queue.py / selftest_build_s3_queue.py 通过")

    mother = builder.catalogue_path(workspace)
    if not os.path.isfile(mother):
        _fail("母本不存在：%s" % mother)
    before_hash = _sha256(mother)

    records = builder.load_catalogue(workspace)
    if len(records) != 45:
        _fail("夹具母本端点数应为 45，实际 %d" % len(records))

    # 1. 生成队列（输出到临时目录，不污染工作区）
    items, by_type_auth, skipped, cross_count = builder.build_items(records)
    tmpdir = tempfile.mkdtemp(prefix="selftest_s3_queue_")
    queue_path = os.path.join(tmpdir, "work_queue.jsonl")
    written = builder.write_queue(items, queue_path)
    queue = work_queue.load_queue(queue_path)

    if not (30 <= written <= 50):
        _fail("工作项数 %d 不在 30-50 合理区间" % written)
    if written != len(queue):
        _fail("init 写入 %d != load 读出 %d" % (written, len(queue)))
    print("T1 工作项数 %d（30-50 区间内）" % written)

    # 5a. id 唯一 + payload 字段齐全
    ids = [it["id"] for it in queue]
    if len(set(ids)) != len(ids):
        _fail("工作项 id 不唯一")
    for it in queue:
        missing = PAYLOAD_FIELDS - set(it["payload"])
        if missing:
            _fail("工作项 %s 缺 payload 字段：%s" % (it["id"], sorted(missing)))
        if it["status"] != "pending":
            _fail("工作项 %s 初始状态非 pending：%s" % (it["id"], it["status"]))
    print("T5a id 唯一、payload 字段齐全、初始 pending")

    # 3. 不测/未归类端点未进队列（按母本标签从数据推导，不硬编码）
    excluded_ids = set()
    for ep in records:
        classes = builder.normalized_classes(ep)
        if any(clazz in builder.SKIP_CLASSES for _, clazz in classes):
            excluded_ids.add(builder.endpoint_id(ep))
    leaked = sorted({it["payload"]["endpoint_id"] for it in queue} & excluded_ids)
    if leaked:
        _fail("不测/未归类端点进入了队列：%s" % leaked)
    if skipped["不测"] < 10 or skipped["未归类"] < 15:
        _fail("跳过计数异常：%s" % skipped)
    print("T3 不测/未归类端点未进队列（排除 %d 个端点；跳过统计 %s）"
          % (len(excluded_ids), skipped))

    # 2. 多标签端点生成多项
    for eid in ("E-05", "E-06", "E-07"):
        types = sorted({it["type"] for it in queue if it["payload"]["endpoint_id"] == eid})
        if not {"unauth", "bruteforce"}.issubset(types):
            _fail("多标签端点 %s 未生成 unauth+bruteforce 两项：%s" % (eid, types))
    print("T2 多标签端点 E-05/E-06/E-07 各生成 unauth + bruteforce（+sqli 跨标签）")

    # 4. SQLi 跨标签补充
    cross_items = [it for it in queue if it["payload"].get("cross_tag") is True]
    if cross_count != 7 or len(cross_items) != 7:
        _fail("SQLi 跨标签补充数应为 7，实际 count=%d / items=%d"
              % (cross_count, len(cross_items)))
    expected_cross_ids = {"E-0%d__sqli__anon" % i for i in range(1, 8)}
    actual_cross_ids = {it["id"] for it in cross_items}
    if actual_cross_ids != expected_cross_ids:
        _fail("跨标签工作项 id 不符：期望 %s，实际 %s"
              % (sorted(expected_cross_ids), sorted(actual_cross_ids)))
    for it in cross_items:
        if it["type"] != "sqli":
            _fail("跨标签项 %s 的 type 非 sqli：%s" % (it["id"], it["type"]))
        if not it["payload"].get("original_tag"):
            _fail("跨标签项 %s 缺 original_tag" % it["id"])
        eid = it["payload"]["endpoint_id"]
        classes = {clazz for _, clazz in builder.normalized_classes(
            next(ep for ep in records if builder.endpoint_id(ep) == eid))}
        if "sqli" in classes:
            _fail("跨标签项 %s 的原标签已是 sqli（不应补充）" % it["id"])
    print("T4 SQLi 跨标签补充 %d 项：%s" % (len(cross_items), sorted(actual_cross_ids)))

    # 5b. 母本只读未变
    if _sha256(mother) != before_hash:
        _fail("母本被修改：%s" % mother)
    print("T5b 母本 sha256 前后一致（只读）")

    # 5c. rich 路径（API 显式 rich_ctx）产 21 字段
    rich_items, _, _, _ = builder.build_items(records, builder.load_rich_context(workspace))
    expected_rich = set(PAYLOAD_FIELDS) | set(builder.RICH_FIELDS)
    sample_rich = rich_items[0]["payload"]
    missing_rich = expected_rich - set(sample_rich)
    if missing_rich:
        _fail("rich 路径首项缺字段：%s（实际 %d 字段）" % (sorted(missing_rich), len(sample_rich)))
    if len(rich_items) != len(items):
        _fail("rich/lean 工作项数不一致：%d vs %d" % (len(rich_items), len(items)))
    print("T5c rich 路径首项 %d 字段（14 基线 + 7 rich），工作项数 %d 与精简一致"
          % (len(sample_rich), len(rich_items)))

    # 汇总统计
    expected_by_type_auth = {
        ("unauth", "anon"): 8, ("bruteforce", "anon"): 3,
        ("other", "anon"): 2, ("nday", "anon"): 1,
        ("infoleak", "anon"): 9, ("sqli", "anon"): 7,
    }
    if by_type_auth != expected_by_type_auth:
        _fail("type×auth 统计与 夹具实测期望不符：%s" % by_type_auth)
    print("统计 type × auth：")
    print(builder.stats_text(by_type_auth))

    # 清理临时输出
    for name in ("work_queue.jsonl", "work_queue.jsonl.tmp", "work_queue.jsonl.lock"):
        path = os.path.join(tmpdir, name)
        if os.path.exists(path):
            os.unlink(path)
    os.rmdir(tmpdir)

    print("OK：build_s3_queue.py 自测全绿（队列 %d 项，跨标签 %d 项）" % (written, cross_count))
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description="build_s3_queue.py 在 夹具工作区的实测自测")
    parser.add_argument("--workspace", default=DEFAULT_WORKSPACE, help="夹具工作区目录")
    args = parser.parse_args(argv)
    try:
        return run(os.path.abspath(args.workspace))
    except (AssertionError, OSError, ValueError, KeyError, work_queue.QueueError) as exc:
        print("FAIL: %s" % exc, file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
