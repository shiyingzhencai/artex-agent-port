#!/usr/bin/env python3
"""egress_gate_run.py — 非 http_test 通道的统一出网包装器（闸前置）。

用途：让 sqlmap / wafw00f / 浏览器 / 任意裸命令在**命令行里不写任何凭据**的前提下出网，
并保证每次出网都留下机器可判的闸日志。

    python egress_gate_run.py --style sqlmap -- sqlmap -u http://example.com/ --batch
    python egress_gate_run.py --style wafw00f -- wafw00f http://example.com/
    python egress_gate_run.py --style browser -- chrome --headless https://example.com/
    python egress_gate_run.py --style raw -- curl -sS http://example.com/

行为：
  1. 闸复用/自启：`127.0.0.1:<--gate-port>`（默认 18080）已在监听则直接复用；未监听则由本包装器
     启动 `egress_gate.py`（日志写 workspace\\logs\\egress-gate-run-<port>.log，PID 由闸写 pidfile）。
     结束后**只关自己启的那个**（`--keep-gate` 可保留）。
  2. 注入代理：给子进程设 `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`（含小写形态）指向闸，并清空
     `NO_PROXY`/`no_proxy`——出网一律经闸，不允许任何目标绕过（回环/私网由闸自己判直连）。
  3. 按 `--style` 追加/改写工具参数：sqlmap `--proxy=<闸>`；wafw00f `-p <闸>`；
     browser `--proxy-server=<闸>`（可执行名像 Chrome/Chromium/Edge 时追加进 argv，否则只打印 +
     写入 `EGRESS_BROWSER_ARGS`）；raw 只注入环境变量。已有同名参数会被**改写**为闸地址。
  4. 凭据闸：命令里出现 `socks5://`（含 socks4/socks5h）或 `scheme://user:pass@host` 形态 ⇒ 直接
     拒绝退出（退出码 2），提示改用本包装器；输出里凭据一律打码。
  5. 结束摘要：按本次运行的**记录增量**打印请求总数、tier×mode 直方图、BLOCKED 条数、gate JSONL
     路径；有 BLOCKED ⇒ 退出码 4（被拦不会被静默吞掉）。

退出码：0 正常；子进程非 0 原样透传；2 用法/凭据拒绝；3 闸启动失败；4 本次运行出现 BLOCKED。

边界与纪律（**重要**）：
  * gate JSONL 是**闸日志**（gate 自有格式：每行含 kind/tier/mode/proxy/status/attempts/egress 等），
    交给 `egress_audit.py` 判读；**不要**喂给 `verify_egress.py`——后者判的是「规范自证记录」
    （`EGRESS tier=.. src=.. mode=.. proxy=..`），闸的 `tier=BLOCKED` 行按设计不含 src，不属该类。
  * 纪律：**经本包装器出网 ⇒ 有 gate 日志（机器可判）；直接调工具 ⇒ 无任何记录**。要留证就走这里。
  * 闸本体 `egress_gate.py` 不被本工具修改；本工具只做「启动/复用 + 注入 + 汇总」。

自测：`python egress_gate_run.py --self-test`（纯离线，只验凭据闸/参数改写/环境注入/日志增量解析）。
"""

import argparse
import collections
import json
import os
import re
import socket
import subprocess
import sys
import time
import zlib

import egress_profiles as eprof

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(HERE)
GATE_SCRIPT = os.path.join(HERE, "egress_gate.py")
DEFAULT_GATE_PORT = 18080
DEFAULT_GATE_CONFIG = os.path.join(REPO_ROOT, "config", "http_test.json")
DEFAULT_GATE_AUDIT = os.path.join(REPO_ROOT, "logs", "egress.jsonl")
DEFAULT_LOG_DIR = os.path.join(REPO_ROOT, "logs")

STYLES = ("sqlmap", "wafw00f", "browser", "raw")
# 各通道的代理参数拼写（sqlmap 的 -p 是 --param，绝不能当代理项处理）
STYLE_FLAGS = {
    "sqlmap": ("--proxy",),
    "wafw00f": ("-p", "--proxy"),
    "browser": ("--proxy-server",),
    "raw": (),
}
BROWSER_EXE_HINTS = ("chrome", "chromium", "msedge", "brave", "playwright")

# 凭据闸：命令行里出现这些形态 ⇒ 拒绝（防凭据回流到工具输出/证据/进程表）
CREDENTIAL_PATTERNS = (
    re.compile(r"socks(?:4|5h?)?://", re.IGNORECASE),
    re.compile(r"[a-zA-Z][a-zA-Z0-9+.-]*://[^/@\s]+:[^/@\s]+@"),
)


def _reconfigure_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        if not hasattr(stream, "reconfigure"):
            continue
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass


def mask_credentials(text: str) -> str:
    """把凭据形态打码，用于任何回显（拒绝提示、命令回显）。"""
    masked = CREDENTIAL_PATTERNS[1].sub(lambda m: m.group(0).split("://")[0] + "://***:***@", text)
    for token in masked.split():
        if CREDENTIAL_PATTERNS[0].search(token):
            masked = masked.replace(token, "socks5://***")
    return masked


def find_credentials(text: str):
    """返回命中的凭据形态列表（空列表 = 干净）。"""
    hits = []
    for pattern in CREDENTIAL_PATTERNS:
        for match in pattern.finditer(text):
            hits.append(match.group(0))
    return hits


def gate_url(port: int) -> str:
    return "http://127.0.0.1:%d" % port


def port_is_open(port: int, timeout: float = 0.4) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        return sock.connect_ex(("127.0.0.1", port)) == 0


def rewrite_flag(argv, names, value):
    """把 argv 里的代理参数改写为 value；没有则追加。返回 (新 argv, 是否改写)。"""
    out = []
    index = 0
    replaced = False
    while index < len(argv):
        token = argv[index]
        hit = None
        for name in names:
            if token == name:
                hit = ("sep", name)
                break
            if token.startswith(name + "="):
                hit = ("eq", name)
                break
            if not name.startswith("--") and token.startswith(name) and len(token) > len(name):
                hit = ("glued", name)
                break
        if hit is None:
            out.append(token)
            index += 1
            continue
        kind, name = hit
        if kind == "sep":
            index += 2 if index + 1 < len(argv) else 1
            out.extend([name, value])
        elif kind == "eq":
            out.append(name + "=" + value)
            index += 1
        else:
            out.append(name + value)
            index += 1
        replaced = True
    if not replaced and names:
        # 追加：长选项用 --opt=value；短选项必须拆成两个 token（`-p=x` 会被 argparse 当成值 "=x"）
        name = names[0]
        if name.startswith("--"):
            out.append(name + "=" + value)
        else:
            out.extend([name, value])
        replaced = True
    return out, replaced


def build_child_env(port: int, style: str, audit_path: str = "", profile: str = ""):
    """注入代理环境变量；清空 NO_PROXY 以免任何目标绕过闸。

    同时导出 EGRESS_GATE=1 + PORT/AUDIT（+ 可选 EGRESS_PROFILE）：被包装的子进程里若再调
    http_test.py，会按同一闸/同一 profile 回填，而不是走自身 config 代理绕过 wrapper。
    """
    env = dict(os.environ)
    proxy = gate_url(port)
    for key in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
        env[key] = proxy
    env["NO_PROXY"] = ""
    env["no_proxy"] = ""
    env["EGRESS_GATE"] = "1"
    env["EGRESS_GATE_PORT"] = str(int(port))
    if audit_path:
        env["EGRESS_GATE_AUDIT"] = audit_path
    if profile:
        env["EGRESS_PROFILE"] = profile
    if style == "browser":
        env["EGRESS_BROWSER_ARGS"] = "--proxy-server=%s" % proxy
    return env


def is_browser_executable(argv) -> bool:
    if not argv:
        return False
    base = os.path.basename(argv[0]).lower()
    return any(hint in base for hint in BROWSER_EXE_HINTS)


def build_child_argv(argv, style: str, port: int):
    """按 style 追加/改写代理参数；browser 仅在可执行名像浏览器时改 argv。"""
    proxy = gate_url(port)
    names = STYLE_FLAGS.get(style, ())
    if style == "browser":
        if is_browser_executable(argv):
            return rewrite_flag(list(argv), names, proxy)
        return list(argv), False
    if not names:
        return list(argv), False
    return rewrite_flag(list(argv), names, proxy)


def audit_size(path: str) -> int:
    try:
        return os.path.getsize(path)
    except OSError:
        return 0


def read_new_records(path: str, offset: int):
    """读取 offset 之后的新记录（逐行 JSON）；坏行单独返回。"""
    try:
        with open(path, "rb") as handle:
            handle.seek(offset)
            blob = handle.read()
    except OSError:
        return [], []
    records = []
    bad = []
    for line in blob.decode("utf-8", "replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            bad.append(line[:200])
            continue
        if isinstance(item, dict):
            records.append(item)
        else:
            bad.append(line[:200])
    return records, bad


def start_gate(args):
    """启动闸；返回 (Popen, pidfile 路径)。失败抛 RuntimeError。"""
    os.makedirs(DEFAULT_LOG_DIR, exist_ok=True)
    log_path = os.path.join(DEFAULT_LOG_DIR, "egress-gate-run-%d.log" % args.gate_port)
    pidfile = os.path.join(DEFAULT_LOG_DIR, "egress-gate-run-%d.pid" % args.gate_port)
    try:
        os.remove(pidfile)
    except OSError:
        pass
    command = [sys.executable, GATE_SCRIPT,
               "--port", str(args.gate_port),
               "--config", args.gate_config,
               "--audit", args.gate_audit,
               "--pidfile", pidfile]
    if getattr(args, "egress", ""):
        command.extend(["--egress-profile", args.egress])
    for entry in args.allow:
        command.extend(["--allow", entry])
    with open(log_path, "ab") as log:
        proc = subprocess.Popen(command, stdout=log, stderr=subprocess.STDOUT, cwd=REPO_ROOT)
    deadline = time.time() + max(1.0, args.gate_wait)
    while time.time() < deadline:
        if port_is_open(args.gate_port):
            return proc, pidfile
        if proc.poll() is not None:
            break
        time.sleep(0.15)
    tail = ""
    try:
        with open(log_path, "r", encoding="utf-8", errors="replace") as handle:
            tail = "".join(handle.readlines()[-6:])
    except OSError:
        pass
    if proc.poll() is None:
        proc.terminate()
    raise RuntimeError("闸启动失败（端口 %d 未就绪）；日志尾部：\n%s" % (args.gate_port, tail.strip()))


def stop_own_gate(proc, pidfile: str = "") -> None:
    if proc is None or proc.poll() is not None:
        return
    proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=5)
    if pidfile:
        try:
            os.remove(pidfile)
        except OSError:
            pass


def upstream_failures(records) -> int:
    """`status=fail` 的请求记录条数（上游不可用/握手失败）。

    BLOCKED 是被闸拒绝（另有计数），不计入这里；直连失败也算 fail，摘要里另行点出。
    """
    total = 0
    for record in records:
        if not isinstance(record, dict):
            continue
        if str(record.get("kind")) not in ("HTTP", "CONNECT"):
            continue
        if str(record.get("status")) == "fail":
            total += 1
    return total


def summarize(records, bad_lines, path: str, offset: int) -> int:
    """打印本次运行增量摘要；返回退出码建议（0 或 4）。"""
    requests = [r for r in records if str(r.get("kind")) in ("HTTP", "CONNECT")]
    others = [r for r in records if str(r.get("kind")) not in ("HTTP", "CONNECT")]
    histogram = collections.Counter(
        "%s/%s" % (r.get("tier"), r.get("mode")) for r in requests
    )
    blocked = sum(1 for r in requests if str(r.get("tier")) == "BLOCKED")
    failed = upstream_failures(records)
    failed_records = [r for r in requests if str(r.get("status")) == "fail"]
    direct_failed = sum(1 for r in failed_records if str(r.get("mode")) == "direct")
    print()
    print("== egress_gate_run 摘要 ==")
    print("gate JSONL: %s（本轮增量 %d 字节，新增记录 %d 条：请求 %d 条，其它 %d 条）"
          % (path, audit_size(path) - offset, len(records), len(requests), len(others)))
    print("请求总数: %d" % len(requests))
    if histogram:
        print("档位直方图: %s" % "，".join("%s=%d" % (k, v) for k, v in sorted(histogram.items())))
    else:
        print("档位直方图: （无请求记录）")
    print("池内失败: %d（上游不可用/握手失败）" % failed)
    for record in failed_records[:3]:
        print("  失败明细: target=%s tier=%s mode=%s note=%s"
              % (record.get("target"), record.get("tier"), record.get("mode"), record.get("note")))
    if len(failed_records) > 3:
        print("  ...（其余 %d 条同形，未逐条列出）" % (len(failed_records) - 3))
    if direct_failed:
        print("  注意: 其中 %d 条是直连（mode=direct）失败，不是池侧问题。" % direct_failed)
    print("BLOCKED: %d" % blocked)
    for record in requests:
        if str(record.get("tier")) == "BLOCKED":
            print("  BLOCKED 明细: target=%s status=%s note=%s"
                  % (record.get("target"), record.get("status"), record.get("note")))
    if bad_lines:
        print("警告: %d 行无法解析为 JSON（前 200 字符）：%s" % (len(bad_lines), bad_lines[0]))
    print("[边界] gate JSONL 是闸日志（gate 格式），交 egress_audit.py 判读；"
          "不要喂给 verify_egress.py（后者判规范自证记录，BLOCKED 行按设计不含 src）。")
    print("[纪律] 经本包装器出网 ⇒ 有 gate 日志（机器可判）；直接调工具 ⇒ 无记录。")
    if blocked:
        return 4
    return 0


SELF_TEST_CASES = (
    ("凭据闸: socks5 命中", True, lambda: bool(find_credentials("--proxy socks5://u:p@h:1"))),
    ("凭据闸: http user:pass@ 命中", True,
     lambda: bool(find_credentials("--proxy=http://u:p@h:8080"))),
    ("凭据闸: 干净命令不误报", False, lambda: bool(find_credentials("sqlmap -u http://example.com/"))),
    ("凭据闸: markdown 邮箱不误报", False, lambda: bool(find_credentials("see mailto:a@b.com"))),
    ("sqlmap: 追加 --proxy", True,
     lambda: rewrite_flag(["-u", "http://example.com/"], ("--proxy",), "http://127.0.0.1:18080")[0]
     == ["-u", "http://example.com/", "--proxy=http://127.0.0.1:18080"]),
    ("sqlmap: -p 不被当代理（是 --param）",
     ["-p", "id", "--proxy=http://127.0.0.1:18080"],
     lambda: rewrite_flag(["-p", "id"], ("--proxy",), "http://127.0.0.1:18080")[0]),
    ("wafw00f: 追加短选项拆两个 token（`-p x`，不能写成 `-p=x`）",
     ["wafw00f", "http://example.com/", "-p", "http://127.0.0.1:18080"],
     lambda: rewrite_flag(["wafw00f", "http://example.com/"], ("-p", "--proxy"),
                          "http://127.0.0.1:18080")[0]),
    ("追加时也要报 replaced=True", True,
     lambda: rewrite_flag(["wafw00f", "x"], ("-p", "--proxy"), "http://127.0.0.1:18080")[1]),
    ("wafw00f: 改写已有 -p",
     ["http://example.com/", "-p", "http://127.0.0.1:18080"],
     lambda: rewrite_flag(["http://example.com/", "-p", "socks5://x.y:1"], ("-p", "--proxy"),
                          "http://127.0.0.1:18080")[0]),
    ("wafw00f: 改写 --proxy= 形态",
     ["--proxy=http://127.0.0.1:18080"],
     lambda: rewrite_flag(["--proxy=http://old:1"], ("-p", "--proxy"), "http://127.0.0.1:18080")[0]),
    ("browser: chrome 追加 --proxy-server", True,
     lambda: rewrite_flag(["chrome", "--headless"], ("--proxy-server",),
                          "http://127.0.0.1:18080")[0] ==
     ["chrome", "--headless", "--proxy-server=http://127.0.0.1:18080"]),
    ("browser: 非浏览器可执行名不动 argv", False,
     lambda: build_child_argv(["python", "x.py"], "browser", 18080)[1]),
    ("env: 注入大小写代理且清空 NO_PROXY", True,
     lambda: all(build_child_env(18080, "raw")[k] == "http://127.0.0.1:18080"
                 for k in ("HTTP_PROXY", "https_proxy", "ALL_PROXY")) and
     build_child_env(18080, "raw")["NO_PROXY"] == ""),
    ("env: browser 额外给 EGRESS_BROWSER_ARGS", "--proxy-server=http://127.0.0.1:18080",
     lambda: build_child_env(18080, "browser")["EGRESS_BROWSER_ARGS"]),
    ("打码: 不泄露 user:pass", True,
     lambda: "u:p" not in mask_credentials("curl --proxy socks5://u:p@h:1 http://x/")),
    ("打码: 命中片段回显也不泄露", True,
     lambda: all("u:p" not in mask_credentials(hit)
                 for hit in find_credentials("--proxy socks5://u:p@h:1"))),
    ("日志增量: 只解析 offset 之后的行", 1,
     lambda: len(read_new_records(_selftest_jsonl(), 5)[0])),
    ("摘要: 池内失败只数 status=fail（排除 200 / BLOCKED / 非请求记录）", 2,
     lambda: upstream_failures([
         {"kind": "HTTP", "status": "fail", "tier": "B2", "mode": "pool"},
         {"kind": "CONNECT", "status": "200", "tier": "B2", "mode": "pool"},
         {"kind": "HTTP", "status": "blocked", "tier": "BLOCKED", "mode": "none"},
         {"kind": "CONNECT", "status": "fail", "tier": "B1", "mode": "direct"},
         {"kind": "gate_start", "status": "fail"},
         "not-a-dict",
     ])),
)


def _selftest_jsonl() -> str:
    path = os.path.join(DEFAULT_LOG_DIR, "egress-run-selftest.jsonl")
    os.makedirs(DEFAULT_LOG_DIR, exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write("{\"a\": 1}\n")
        handle.write("not-json\n")
        handle.write("{\"kind\": \"HTTP\", \"tier\": \"B2\"}\n")
    return path


def self_test() -> int:
    total = len(SELF_TEST_CASES)
    passed = 0
    for index, (name, expected, probe) in enumerate(SELF_TEST_CASES, start=1):
        try:
            got = probe()
        except Exception as exc:  # 夹具自身炸掉也算 BAD，不让自测掩盖失败
            got = "EXC:%r" % exc
        ok = got == expected
        passed += 1 if ok else 0
        print("[%02d/%d] %s %s" % (index, total, "ok  " if ok else "BAD ", name))
        if not ok:
            print("         got=%r want=%r" % (got, expected))
    try:
        os.remove(os.path.join(DEFAULT_LOG_DIR, "egress-run-selftest.jsonl"))
    except OSError:
        pass
    print("%d/%d" % (passed, total))
    return 0 if passed == total else 1


def build_parser():
    parser = argparse.ArgumentParser(
        description="非 http_test 通道的统一出网包装器：命令行不写凭据，出网一律经 egress_gate 并落闸日志",
        epilog="边界：gate JSONL 是闸日志（gate 格式），交 egress_audit.py 判读；不要喂给 verify_egress.py。"
               "纪律：经包装器出网 ⇒ 有 gate 日志（机器可判）；直接调工具 ⇒ 无记录。")
    parser.add_argument("--style", choices=STYLES, default="raw",
                        help="通道样式：sqlmap(--proxy=)/wafw00f(-p)/browser(--proxy-server=)/raw(仅环境变量)")
    parser.add_argument("--gate-port", type=int, default=DEFAULT_GATE_PORT, help="闸端口（只绑回环）")
    parser.add_argument("--egress", default="",
                        help="命名出口（egress profile）名：端口/上游/审计按 profile 名派生"
                             "（与 --tag/--gate-port/--gate-audit 互斥；缺省走旧 tag 逻辑）")
    parser.add_argument("--gate-config", default=DEFAULT_GATE_CONFIG,
                        help="闸的池配置（默认同 http_test.py 单一源；负控可指向临时配置）")
    parser.add_argument("--gate-audit", default=None,
                        help="闸的 JSONL 落盘路径；**默认按会话隔离**（见 --tag），"
                             "不再默认写共享 logs/egress.jsonl——多会话并行时共享文件会互相串台")
    parser.add_argument("--tag", default=None,
                        help="本会话隔离标签（建议＝WORKSPACE_DIR 名或目标 host）。"
                             "缺省用「会话工作区名」或「PID」：闸端口与 JSONL 路径都按 tag 派生，"
                             "保证并行会话不共用 18080 端口与同一份 egress.jsonl")
    parser.add_argument("--allow", action="append", default=[],
                        help="追加闸的直连白名单（域名后缀/IP/CIDR），可重复")
    parser.add_argument("--gate-wait", type=float, default=10.0, help="自启闸时等待端口就绪的秒数")
    parser.add_argument("--keep-gate", action="store_true", help="结束后不关本轮自启的闸")
    parser.add_argument("--dry-run", action="store_true",
                        help="只打印生效命令/环境变量与闸状态，不启闸、不执行子进程")
    parser.add_argument("--grace", type=float, default=0.5, help="子进程结束后等待闸落盘的秒数")
    parser.add_argument("--self-test", dest="self_test", action="store_true", help="跑内置离线自测")
    parser.add_argument("command", nargs=argparse.REMAINDER,
                        help="`--` 之后的子命令及其参数")
    return parser


def main() -> int:
    _reconfigure_stdio()
    parser = build_parser()
    args = parser.parse_args()
    if args.self_test:
        return self_test()

    # ---- 会话隔离（2026-12-04）----
    # 旧行为：所有会话共用闸端口 18080 与 logs/egress.jsonl。多会话并行时，
    # 后启动的会话直接复用已在监听的闸，其请求全被写进**同一个** JSONL，
    # 于是 A 会话的 gate 分片里混进 B 会话的目标
    # （实测：A 会话分片里混进 B 会话的记录，被复核员误判为「越界访问」）。
    # 现行为：端口与 JSONL 默认按 tag 派生，会话之间天然隔离。
    #   · tag 优先取 --tag；否则取当前工作区目录名（DSH_WORKSPACE_DIR 环境变量）；
    #     再否则用 PID。
    #   · 端口 = 18080 + (tag 的 CRC32 % 1000)，JSONL = logs/egress-<tag>.jsonl
    #   · 显式给 --gate-port / --gate-audit 时以显式值为准（保持向后兼容）。
    if args.egress:
        # 命名出口（egress profile）：端口/审计按 profile 名派生；与 --tag/--gate-port/--gate-audit 互斥。
        if args.tag is not None or args.gate_port != DEFAULT_GATE_PORT or args.gate_audit:
            print("错误: --egress 与 --tag/--gate-port/--gate-audit 互斥（端口与审计按 profile 名派生，退出码 2）。",
                  file=sys.stderr)
            return 2
        cfg_path = args.gate_config if os.path.isfile(args.gate_config or "") else eprof.default_config_path()
        try:
            _cfg = eprof.load_json_config(cfg_path)
            _prof = eprof.resolve_profile(_cfg, cfg_path, args.egress)
        except eprof.ProfileError as exc:
            print("错误: %s（egress profile=%s，退出码 2）" % (exc, args.egress), file=sys.stderr)
            return 2
        args.gate_config = cfg_path
        args.gate_port = _prof["port"]
        args.gate_audit = _prof["audit"]
        _tag = _prof["safe"]
    else:
        if args.tag is None:
            ws = os.environ.get("DSH_WORKSPACE_DIR") or os.environ.get("WORKSPACE_DIR") or ""
            tag = os.path.basename(ws.rstrip("\\/")) if ws else "pid%d" % os.getpid()
            args.tag = tag
        _tag = "".join(ch if ch.isalnum() or ch in "-_." else "_" for ch in args.tag)[:48] or "default"
        if args.gate_port == DEFAULT_GATE_PORT:
            try:
                _slot = zlib.crc32(_tag.encode("utf-8")) % 1000
                args.gate_port = DEFAULT_GATE_PORT + _slot
            except Exception:
                pass
        if not args.gate_audit:
            try:
                os.makedirs(DEFAULT_LOG_DIR, exist_ok=True)
            except OSError:
                pass
            args.gate_audit = os.path.join(DEFAULT_LOG_DIR, "egress-%s.jsonl" % _tag)

    command = list(args.command)
    if command and command[0] == "--":
        command = command[1:]
    if not command:
        parser.error("缺少子命令：用法 `--style <样式> -- <命令及参数…>`")

    raw_line = " ".join(command)
    hits = find_credentials(raw_line)
    if hits:
        # 命中片段本身也带凭据 ⇒ 先打码再回显（拒绝提示绝不回流 user:pass）
        shown = ", ".join(sorted({mask_credentials(hit) for hit in hits}))
        print("错误: 命令里检测到 inline 凭据形态 %s —— 已拒绝执行。" % shown, file=sys.stderr)
        print("      命中的命令（已打码）: %s" % mask_credentials(raw_line), file=sys.stderr)
        print("      改用本包装器，命令行不要写任何凭据：", file=sys.stderr)
        print("        python egress_gate_run.py --style %s -- %s"
              % (args.style, mask_credentials(raw_line)), file=sys.stderr)
        print("      凭据由闸从 %s 自行读取，工具侧只需要 `http://127.0.0.1:%d`。"
              % (args.gate_config, args.gate_port), file=sys.stderr)
        return 2

    child_argv, replaced = build_child_argv(command, args.style, args.gate_port)
    child_env = build_child_env(args.gate_port, args.style, args.gate_audit, args.egress)
    listening = port_is_open(args.gate_port)
    if listening:
        _info = eprof.probe_gate_info(args.gate_port)
        if _info is None:
            if args.egress:
                print("错误: 端口 %d 被非闸进程占用（无身份应答），拒绝误复用（退出码 3）。" % args.gate_port,
                      file=sys.stderr)
                return 3
        else:
            _got = str(_info.get("profile") or "")
            if _got != (args.egress or ""):
                print("错误: 端口 %d 上的闸属于 profile=%r，与本次 profile=%r 不符（拒绝误复用，退出码 3）。"
                      % (args.gate_port, _got, args.egress or ""), file=sys.stderr)
                return 3

    print("== egress_gate_run ==")
    print("样式: %s" % args.style)
    print("闸: %s:%d（%s）" % ("127.0.0.1", args.gate_port,
                             "已在跑，复用" if listening else
                             "未监听；dry-run 不启动" if args.dry_run else "未监听，本轮自启"))
    print("生效命令: %s%s" % (" ".join(child_argv),
                             "（代理参数已指向闸）" if replaced else
                             "" if args.style != "browser" else "（argv 未注入，用 --proxy-server 或 EGRESS_BROWSER_ARGS）"))
    if args.style == "browser":
        print("浏览器代理参数: --proxy-server=%s（等价 EGRESS_BROWSER_ARGS）" % gate_url(args.gate_port))
    print("代理环境变量: HTTP_PROXY=HTTPS_PROXY=ALL_PROXY=%s（NO_PROXY 已清空）" % gate_url(args.gate_port))
    if args.dry_run:
        print("[dry-run] 不启闸、不执行子进程。")
        return 0

    offset = audit_size(args.gate_audit)
    own_gate = None
    pidfile = ""
    try:
        if not listening:
            own_gate, pidfile = start_gate(args)
            print("闸已启动: pid=%d pidfile=%s" % (own_gate.pid, pidfile))
            if args.egress:
                _info = eprof.probe_gate_info(args.gate_port)
                if _info is None or str(_info.get("profile") or "") != args.egress:
                    print("错误: 启动后的闸身份不符（期望 profile=%r），退出码 3。" % args.egress,
                          file=sys.stderr)
                    try:
                        stop_own_gate(own_gate, pidfile)
                    except Exception:
                        pass
                    return 3
        try:
            completed = subprocess.run(child_argv, env=child_env, cwd=os.getcwd())
            child_code = completed.returncode
        except FileNotFoundError as exc:
            print("错误: 子命令不可执行（%s）" % exc, file=sys.stderr)
            child_code = 127
        if args.grace > 0:
            time.sleep(args.grace)
    finally:
        if own_gate is not None and not args.keep_gate:
            stop_own_gate(own_gate, pidfile)
            print("闸已关闭（本轮自启的 pid=%d）" % own_gate.pid)

    records, bad_lines = read_new_records(args.gate_audit, offset)
    blocked_code = summarize(records, bad_lines, args.gate_audit, offset)
    print("子进程退出码: %d" % child_code)
    if child_code != 0:
        return child_code
    return blocked_code


if __name__ == "__main__":
    sys.exit(main())
