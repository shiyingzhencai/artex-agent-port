#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Nuclei 定向封装（公益SRC模式，安全边界内置）。

原则：
- 只允许针对精确模板（--template <路径或id>）执行；**禁止**裸跑全库/按 tags 批量（防止全库扫触发 WAF）。
- WAF 闸门：目标确认有 WAF 时必须传 --waf，脚本直接拒绝运行（P3.x 规则：有 WAF 禁 nuclei，改 http_test.py 手工验证）。
- 限速/UA/超时由本脚本强制注入（默认 2 req/s + Chrome UA）。
- 输出 JSONL（-jsonl -o out.jsonl），供 AI 解析结果。

用法：
  python run_nuclei.py --url https://target/ --template seeyon --dir <nday_dir> [-o out.jsonl] [--rate 2] [--ua ...] [--timeout 20] [--waf] [--dry-run]
"""
import argparse
import glob
import json
import os
import shutil
import subprocess
import sys

DEFAULT_DIR = os.path.dirname(os.path.abspath(__file__))
CHROME_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
             "(KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36")
MAX_TEMPLATES = 10


def find_nuclei(nday_dir):
    exe = os.path.join(nday_dir, "bin", "nuclei.exe")
    if os.path.isfile(exe):
        return exe
    p = shutil.which("nuclei")
    return p


def resolve_template(arg, tpl_root, nday_dir):
    """返回真实模板路径列表；arg 为路径或 id/名称。"""
    if os.path.isabs(arg) or os.path.isfile(arg):
        real = os.path.realpath(arg)
        root_real = os.path.realpath(tpl_root)
        if not real.startswith(root_real + os.sep):
            raise ValueError("模板必须在 nuclei-templates 目录内: %s" % arg)
        return [real]
    # 按名称/ID 在模板库里定位
    pat = os.path.join(tpl_root, "**", "*%s*" % arg)
    matches = [f for f in glob.glob(pat, recursive=True)
               if os.path.isfile(f) and f.endswith((".yaml", ".yml"))]
    if not matches:
        raise ValueError("未在模板库定位到模板: %s" % arg)
    if len(matches) > MAX_TEMPLATES:
        sample = "、".join(os.path.basename(x) for x in matches[:8])
        raise ValueError("模板匹配过多(%d)过于宽泛，请用更精确 id，样例: %s ..." % (len(matches), sample))
    return sorted(matches)


def main():
    ap = argparse.ArgumentParser(description="Nuclei 定向安全封装")
    ap.add_argument("--url", required=True, help="目标 URL")
    ap.add_argument("--template", action="append", required=True, help="模板（可多次），路径或模板库内名称/id")
    ap.add_argument("--dir", default=DEFAULT_DIR, help="nday 目录（默认 %s）" % DEFAULT_DIR)
    ap.add_argument("--rate", type=int, default=2, help="每秒请求上限（默认 2）")
    ap.add_argument("--ua", default=CHROME_UA, help="User-Agent（默认 Chrome UA）")
    ap.add_argument("--timeout", type=int, default=20, help="单请求超时秒数（默认 20）")
    ap.add_argument("-o", "--output", default=None, help="输出 JSONL 路径（默认 <cwd>/nuclei_out.jsonl）")
    ap.add_argument("--waf", action="store_true", help="目标确认存在 WAF：禁止 nuclei（P3.x 闸门）")
    ap.add_argument("--dry-run", action="store_true", help="只打印将执行的命令")
    args = ap.parse_args()

    if args.waf:
        print("[run_nuclei] 目标存在 WAF，禁止 nuclei（P3.x 闸门）。请改为手工 http_test.py 定向验证。")
        return 3

    exe = find_nuclei(args.dir)
    if not exe:
        print("[run_nuclei] 未找到 nuclei.exe（期望 %s/bin/nuclei.exe 或 PATH）。可先跑 update_nday_lib.py --route B。" % args.dir)
        return 2

    tpl_root = os.path.join(args.dir, "templates", "nuclei-templates")
    if not os.path.isdir(tpl_root):
        print("[run_nuclei] 模板库不存在: %s（先跑 update_nday_lib.py --route B）" % tpl_root)
        return 2

    try:
        templates = []
        for t in args.template:
            for r in resolve_template(t, tpl_root, args.dir):
                if r not in templates:
                    templates.append(r)
    except ValueError as e:
        print("[run_nuclei] %s" % e)
        return 2

    out = args.output or os.path.join(args.dir, "out", "nuclei_out_%s.jsonl" %
                                      __import__("datetime").datetime.now().strftime("%Y%m%d_%H%M%S"))
    cmd = [exe, "-u", args.url]
    for t in templates:
        cmd += ["-t", t]
    cmd += ["-rl", str(args.rate), "-H", "User-Agent: %s" % args.ua,
            "-timeout", str(args.timeout), "-retries", "0",
            "-silent", "-nc", "-jsonl", "-o", out]

    print("[run_nuclei] 模板(%d):" % len(templates))
    for t in templates:
        print("   - " + t.replace("\\", "/"))
    print("[run_nuclei] 命令: " + " ".join(cmd))

    if args.dry_run:
        return 0

    try:
        r = subprocess.run(cmd, timeout=args.timeout * 12 + 60)
    except subprocess.TimeoutExpired:
        print("[run_nuclei] 执行超时被终止。")
        return 2
    if r.returncode != 0:
        print("[run_nuclei] nuclei 退出码 %d（有输出仍可查看 %s）" % (r.returncode, out))
    else:
        print("[run_nuclei] 完成，输出: %s" % out)
    return r.returncode


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as e:
        print("[run_nuclei] 异常（忽略）: %s %s" % (type(e).__name__, str(e)[:120]))
        sys.exit(1)
