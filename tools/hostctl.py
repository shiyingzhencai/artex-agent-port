#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
hostctl.py — 跨进程共享的宿主级限速 + 封禁情报寄存器。

用法:
    python hostctl.py <tick|register|status|reset> <host> [--dir DIR] [--max-rps N] [--window W] [--sleep] [detail...]

子命令:
    tick <host> [--max-rps N] [--window W] [--sleep]
        为 <host> 追加一次请求时间戳，并返回最近 --window 秒内的 rps。
        若 rps > --max-rps 且给了 --sleep，则按需 sleep 后再打印 JSON。
    register <host> <event> [detail...]
        登记一次事件（ban/cooldown/waf/blocked/rate_limited/conn_reset 等），
        追加到 register.jsonl，并同步一行可读记录到 host_register.md。
    status [host]
        打印 host_register.md（可按 host 过滤），再打印每个 host 的 ledger rps 概览。
    reset <host>
        删除该 host 的限速 ledger（<host>.jsonl），清空计数。

数据目录 --dir 默认 os.getcwd()/.hostctl，自动创建。
任何 IO 异常只打印警告到 stderr 并退出码 0 —— 限速组件失败不应阻断发包。
未知子命令/缺参数：stderr 打印用法，退出码 2。
"""

import argparse
import json
import os
import re
import sys
import time

DEFAULT_DIR = os.path.join(os.getcwd(), ".hostctl")
DEFAULT_WINDOW = 3
DEFAULT_MAX_RPS = 3


def normalize_host(raw):
    """剥掉 http(s):// 与路径/查询/片段，只留 host:port（无端口就 host）。"""
    h = (raw or "").strip()
    if "://" in h:
        h = h.split("://", 1)[1]
    h = h.split("/", 1)[0]
    h = h.split("?", 1)[0]
    h = h.split("#", 1)[0]
    return h


def safe_key(host):
    """Windows 文件名不允许冒号等字符，生成文件系统安全的 ledger 文件名 key。"""
    return re.sub(r"[^A-Za-z0-9._-]", "_", host)


def ensure_dir(data_dir):
    os.makedirs(data_dir, exist_ok=True)


def _read_recent_entries(path, now, window):
    count = 0
    try:
        with open(path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    entry = json.loads(line)
                except ValueError:
                    continue
                ts = entry.get("t")
                if ts is not None and now - float(ts) <= window:
                    count += 1
    except OSError:
        pass
    return count


def cmd_tick(args):
    host = normalize_host(args.host)
    data_dir = args.dir
    ensure_dir(data_dir)
    window = max(1, int(args.window))
    max_rps = max(0.01, float(args.max_rps))
    ledger = os.path.join(data_dir, safe_key(host) + ".jsonl")
    now = time.time()
    entry = {"t": now, "host": host}
    if getattr(args, "direct", False):
        # 直连模式记账（直连硬闸累计口径）：代理模式不传 --direct，不加该字段
        entry["direct_no_proxy"] = True

    with open(ledger, "a", encoding="utf-8") as f:
        f.write(json.dumps(entry) + "\n")

    n = _read_recent_entries(ledger, now, window)
    rps = n / float(window)
    sleep_ms = 0.0
    if rps > max_rps:
        sleep_ms = (n / max_rps - float(window)) * 1000.0
    applied_sleep = 0.0
    if args.sleep and sleep_ms > 0:
        time.sleep(sleep_ms / 1000.0)
        applied_sleep = sleep_ms

    print(json.dumps({
        "host": host,
        "rps": round(rps, 3),
        "sleep_ms": round(sleep_ms, 1),
        "applied_sleep": round(applied_sleep, 1),
        "entries": n,
    }))


def cmd_register(args):
    host = normalize_host(args.host)
    data_dir = args.dir
    ensure_dir(data_dir)
    detail = " ".join(args.detail) if args.detail else ""
    now = time.time()
    entry = {
        "t": now,
        "host": host,
        "event": args.event,
        "detail": detail,
        "pid": os.getpid(),
    }
    with open(os.path.join(data_dir, "register.jsonl"), "a", encoding="utf-8") as f:
        f.write(json.dumps(entry) + "\n")
    ts = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(now))
    with open(os.path.join(data_dir, "host_register.md"), "a", encoding="utf-8") as f:
        f.write("- [{}] {} — {} — {}\n".format(ts, host, args.event, detail))
    print(json.dumps(entry))


def cmd_status(args):
    data_dir = args.dir
    md_path = os.path.join(data_dir, "host_register.md")
    filter_host = normalize_host(args.host) if args.host else ""
    records = 0
    if os.path.isfile(md_path):
        with open(md_path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.rstrip("\n")
                if not line:
                    continue
                if filter_host and filter_host not in line:
                    continue
                print(line)
                records += 1
    if records == 0:
        print("(no records)")

    # 每个 host 当前 ledger rps 概览
    if os.path.isdir(data_dir):
        now = time.time()
        for name in sorted(os.listdir(data_dir)):
            if not name.endswith(".jsonl") or name == "register.jsonl":
                continue
            host = name[:-6]
            if filter_host and safe_key(filter_host) != host:
                continue
            path = os.path.join(data_dir, name)
            n = _read_recent_entries(path, now, DEFAULT_WINDOW)
            rps = n / float(DEFAULT_WINDOW)
            print("Ledger {}: rps={:.3f} entries={}".format(host, rps, n))


def cmd_reset(args):
    host = normalize_host(args.host)
    data_dir = args.dir
    ledger = os.path.join(data_dir, safe_key(host) + ".jsonl")
    if os.path.isfile(ledger):
        os.remove(ledger)
    print(json.dumps({"host": host, "reset": True}))


def build_parser():
    parser = argparse.ArgumentParser(
        prog="hostctl",
        description="跨进程共享的宿主级限速 + 封禁情报寄存器",
    )
    sub = parser.add_subparsers(dest="command", required=True, metavar="<tick|register|status|reset>")

    p_tick = sub.add_parser("tick", help="记录一次请求并计算 rps/是否需要限速 sleep")
    p_tick.add_argument("host", help="目标 host，可带端口，如 1.2.3.4:8080")
    p_tick.add_argument("--dir", default=DEFAULT_DIR, help="数据目录（默认 ./.hostctl）")
    p_tick.add_argument("--max-rps", type=int, default=DEFAULT_MAX_RPS, help="rps 上限（默认 3）")
    p_tick.add_argument("--window", type=int, default=DEFAULT_WINDOW, help="统计窗口秒数（默认 3）")
    p_tick.add_argument("--sleep", action="store_true", help="超限时实际 sleep 后再返回")
    p_tick.add_argument("--direct", action="store_true",
                        help="直连模式记账：tick 记录追加 direct_no_proxy: true 字段"
                             "（代理模式不传该旗标，不加字段；既有字段不变，仅追加）")

    p_reg = sub.add_parser("register", help="登记一条封禁/限速情报事件")
    p_reg.add_argument("host", help="目标 host")
    p_reg.add_argument("event", help="事件类型，如 ban/cooldown/waf/blocked/rate_limited/conn_reset")
    p_reg.add_argument("detail", nargs="*", default=[], help="可选补充说明")
    p_reg.add_argument("--dir", default=DEFAULT_DIR, help="数据目录（默认 ./.hostctl）")

    p_status = sub.add_parser("status", help="查看封禁情报与各 host 限速概览")
    p_status.add_argument("host", nargs="?", default="", help="可选，只显示该 host")
    p_status.add_argument("--dir", default=DEFAULT_DIR, help="数据目录（默认 ./.hostctl）")

    p_reset = sub.add_parser("reset", help="清空某 host 的限速计数")
    p_reset.add_argument("host", help="目标 host")
    p_reset.add_argument("--dir", default=DEFAULT_DIR, help="数据目录（默认 ./.hostctl）")

    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv if argv is not None else sys.argv[1:])

    try:
        if args.command == "tick":
            cmd_tick(args)
        elif args.command == "register":
            cmd_register(args)
        elif args.command == "status":
            cmd_status(args)
        elif args.command == "reset":
            cmd_reset(args)
        else:
            parser.print_usage(sys.stderr)
            return 2
    except Exception as exc:  # 限速组件失败不应阻断发包
        print("hostctl warning: {}: {}".format(type(exc).__name__, exc), file=sys.stderr)
        return 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
