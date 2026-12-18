# -*- coding: utf-8 -*-
"""通用工作队列：常驻订阅 + 原子认领 + 结构化结果 + 主代理批量写回。

队列是一个 JSONL 文件，每行一个工作项：
    {"id":"...","type":"sqli|unauth|review|...","payload":{},"status":"pending|claimed|done",
     "claim_by":"","claim_at":"","result":null}

并发互斥：Windows 无 fcntl，使用锁文件 <queue>.lock + os.open(O_CREAT|O_EXCL) 自旋
等待（默认 5s 超时，30s 以上的陈旧锁可被打破）。所有写操作遵循
「读全文 → 改内存 → 写 <queue>.tmp → os.replace(tmp, queue)」原子替换流程。
进程崩溃遗留的 claimed 状态不会被自动回收，需主代理显式 release。
"""
import argparse
import datetime as _dt
import json
import os
import sys
import time
import uuid

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")

LOCK_TIMEOUT_SECS = 5.0
LOCK_POLL_SECS = 0.01
LOCK_STALE_SECS = 30.0
REQUIRED_FIELDS = ("id", "type", "payload", "status", "claim_by", "claim_at", "result")


class QueueError(Exception):
    """队列操作的显式失败（CLI 转成非 0 退出码）。"""


# --------------------------------------------------------------------------- 锁与原子写
class FileLock:
    """基于 O_CREAT|O_EXCL 的跨进程互斥锁，上下文管理器用法。"""

    def __init__(self, queue_path, timeout=LOCK_TIMEOUT_SECS):
        self.lock_path = os.fspath(queue_path) + ".lock"
        self.timeout = timeout
        self._acquired = False

    def __enter__(self):
        deadline = time.monotonic() + self.timeout
        while True:
            try:
                fd = os.open(self.lock_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
                try:
                    os.write(fd, str(os.getpid()).encode("ascii"))
                finally:
                    os.close(fd)
                self._acquired = True
                return self
            except FileExistsError:
                try:
                    age = time.time() - os.path.getmtime(self.lock_path)
                except OSError:
                    age = 0.0
                if age > LOCK_STALE_SECS:
                    try:
                        os.unlink(self.lock_path)  # 崩溃残留；竞争下仅一方成功
                    except OSError:
                        pass
                    continue
                if time.monotonic() >= deadline:
                    raise QueueError("lock timeout after %.1fs: %s" % (self.timeout, self.lock_path))
                time.sleep(LOCK_POLL_SECS)

    def __exit__(self, exc_type, exc, tb):
        if self._acquired:
            try:
                os.unlink(self.lock_path)
            except OSError:
                pass
        return False


def _tmp_path(queue_path):
    return os.fspath(queue_path) + ".tmp"


def atomic_write(queue_path, items):
    """整文件原子替换；调用方须持有 FileLock。"""
    path = os.fspath(queue_path)
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, exist_ok=True)
    tmp = _tmp_path(path)
    with open(tmp, "w", encoding="utf-8", newline="\n") as fh:
        for item in items:
            fh.write(json.dumps(item, ensure_ascii=False, separators=(",", ":")) + "\n")
        fh.flush()
        os.fsync(fh.fileno())
    # Windows: 读者短暂持有目标文件句柄时 MoveFileEx 可能报 PermissionError；持锁下重试安全。
    for attempt in range(5):
        try:
            os.replace(tmp, path)
            return
        except OSError:
            if attempt == 4:
                raise
            time.sleep(0.02)


def _now():
    return _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds")


def _normalize(raw):
    """把任意输入项补成完整字段的工作项，不修改传入 dict。"""
    if not isinstance(raw, dict):
        raise QueueError("item must be a JSON object, got %s" % type(raw).__name__)
    item = dict(raw)
    item["id"] = str(item.get("id") or uuid.uuid4().hex)
    item["type"] = str(item.get("type") or "default")
    payload = item.get("payload")
    item["payload"] = payload if isinstance(payload, dict) else {}
    status = item.get("status", "pending")
    if status not in ("pending", "claimed", "done"):
        raise QueueError("bad status %r for item %s" % (status, item["id"]))
    item["status"] = status
    item["claim_by"] = str(item.get("claim_by") or "")
    item["claim_at"] = str(item.get("claim_at") or "")
    item["result"] = item.get("result")
    return item


def load_queue(queue_path):
    """只读加载 JSONL；空文件返回 []。"""
    path = os.fspath(queue_path)
    if not os.path.exists(path):
        raise QueueError("queue not found: %s" % path)
    items = []
    with open(path, "r", encoding="utf-8") as fh:
        for lineno, line in enumerate(fh, 1):
            line = line.strip()
            if not line:
                continue
            try:
                raw = json.loads(line)
            except ValueError as exc:
                raise QueueError("invalid JSON at %s:%d: %s" % (path, lineno, exc))
            items.append(_normalize(raw))
    return items


def _load_items_file(path):
    """items 文件支持 JSON 数组 / {"items": [...]} / JSONL。"""
    with open(path, "r", encoding="utf-8") as fh:
        text = fh.read()
    try:
        data = json.loads(text)
    except ValueError:
        data = None
    if isinstance(data, list):
        return data
    if isinstance(data, dict) and isinstance(data.get("items"), list):
        return data["items"]
    raws = []
    for line in text.splitlines():
        if line.strip():
            raws.append(json.loads(line))
    if not raws:
        raise QueueError("no work items in %s" % path)
    return raws


# --------------------------------------------------------------------------- 核心函数
def init_queue(queue_path, items_path):
    """从 items 文件建队列（原子写）。返回写入条目数。"""
    raws = _load_items_file(items_path)
    items = [_normalize(r) for r in raws]
    seen = set()
    for item in items:
        if item["id"] in seen:
            raise QueueError("duplicate id: %s" % item["id"])
        seen.add(item["id"])
    os.makedirs(os.path.dirname(os.path.abspath(os.fspath(queue_path))), exist_ok=True)
    with FileLock(queue_path):
        atomic_write(queue_path, items)
    return len(items)


def claim_items(queue_path, item_type, worker, limit=1):
    """原子认领至多 limit 个该类型的 pending 项，返回认领到的完整工作项数组。"""
    if limit < 1:
        raise QueueError("--limit must be >= 1")
    claimed = []
    with FileLock(queue_path):
        items = load_queue(queue_path)
        for item in items:
            if len(claimed) >= limit:
                break
            if item["status"] != "pending":
                continue
            if item_type not in ("*", "all") and item["type"] != item_type:
                continue
            item["status"] = "claimed"
            item["claim_by"] = str(worker)
            item["claim_at"] = _now()
            claimed.append(item)
        if claimed:
            atomic_write(queue_path, items)
    return claimed


def submit_result(queue_path, item_id, worker, result):
    """校验 claim_by==worker 且状态为 claimed，写入 done + 结构化 result。"""
    with FileLock(queue_path):
        items = load_queue(queue_path)
        target = next((it for it in items if it["id"] == str(item_id)), None)
        if target is None:
            raise QueueError("item not found: %s" % item_id)
        if target["status"] != "claimed" or target["claim_by"] != str(worker):
            raise QueueError("refuse result: item %s not claimed by %s (claim_by=%r, status=%s)"
                             % (item_id, worker, target["claim_by"], target["status"]))
        target["status"] = "done"
        target["result"] = result
        atomic_write(queue_path, items)
        return target


def release_item(queue_path, item_id, worker):
    """归还超时任务：仅 claim_by==worker 的 claimed 项可回到 pending。"""
    with FileLock(queue_path):
        items = load_queue(queue_path)
        target = next((it for it in items if it["id"] == str(item_id)), None)
        if target is None:
            raise QueueError("item not found: %s" % item_id)
        if target["status"] != "claimed" or target["claim_by"] != str(worker):
            raise QueueError("refuse release: item %s not claimed by %s (claim_by=%r, status=%s)"
                             % (item_id, worker, target["claim_by"], target["status"]))
        target["status"] = "pending"
        target["claim_by"] = ""
        target["claim_at"] = ""
        target["result"] = None
        atomic_write(queue_path, items)
        return target


def list_items(queue_path, item_type=None, status=None):
    """只读查询；os.replace 保证读到的是某一时刻的完整版本。"""
    items = load_queue(queue_path)
    if item_type is not None:
        items = [it for it in items if it["type"] == item_type]
    if status is not None:
        items = [it for it in items if it["status"] == status]
    return items


def get_stats(queue_path):
    """返回 {"total", "by_status", "by_type"} 计数。"""
    items = load_queue(queue_path)
    by_status = {}
    by_type = {}
    for item in items:
        by_status[item["status"]] = by_status.get(item["status"], 0) + 1
        by_type[item["type"]] = by_type.get(item["type"], 0) + 1
    return {"total": len(items), "by_status": by_status, "by_type": by_type}


# --------------------------------------------------------------------------- CLI
def _emit(obj):
    print(json.dumps(obj, ensure_ascii=False))


def build_parser():
    p = argparse.ArgumentParser(description="通用工作队列（JSONL + 原子认领）")
    sub = p.add_subparsers(dest="cmd", required=True)

    q = sub.add_parser("init", help="从 items 文件建队列（原子写）")
    q.add_argument("--queue", required=True)
    q.add_argument("--items", required=True)

    q = sub.add_parser("claim", help="原子认领工作项")
    q.add_argument("--queue", required=True)
    q.add_argument("--type", required=True, help='类型；"*" 或 "all" 表示不限类型')
    q.add_argument("--worker", required=True)
    q.add_argument("--limit", type=int, default=1)

    q = sub.add_parser("result", help="写回结构化结果（仅认领者可写）")
    q.add_argument("--queue", required=True)
    q.add_argument("--id", required=True)
    q.add_argument("--worker", required=True)
    q.add_argument("--result-file", required=True)

    q = sub.add_parser("list", help="只读查询")
    q.add_argument("--queue", required=True)
    q.add_argument("--type")
    q.add_argument("--status")

    q = sub.add_parser("stats", help="各状态/类型计数")
    q.add_argument("--queue", required=True)

    q = sub.add_parser("release", help="归还超时任务（仅认领者可归还）")
    q.add_argument("--queue", required=True)
    q.add_argument("--id", required=True)
    q.add_argument("--worker", required=True)

    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        if args.cmd == "init":
            _emit({"initialized": init_queue(args.queue, args.items), "queue": args.queue})
        elif args.cmd == "claim":
            _emit(claim_items(args.queue, args.type, args.worker, args.limit))
        elif args.cmd == "result":
            with open(args.result_file, "r", encoding="utf-8") as fh:
                result = json.load(fh)
            _emit(submit_result(args.queue, args.id, args.worker, result))
        elif args.cmd == "list":
            _emit(list_items(args.queue, args.type, args.status))
        elif args.cmd == "stats":
            _emit(get_stats(args.queue))
        elif args.cmd == "release":
            _emit(release_item(args.queue, args.id, args.worker))
    except (QueueError, OSError, ValueError) as exc:
        print("ERROR: %s" % exc, file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
