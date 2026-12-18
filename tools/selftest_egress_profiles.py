# -*- coding: utf-8 -*-
"""selftest_egress_profiles.py — 命名出口（egress profile）离线自测。

纯离线（不联网、不起真闸）：profile 解析/端口派生/审计命名/冲突矩阵/身份探针解析/
闸路由（profile 模式绕过私网自动直连）/wrapper 透传。
只写 %TEMP%。
"""
import argparse
import importlib.util
import json
import os
import pathlib
import socket
import subprocess
import sys
import tempfile
import threading
import time

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")

HERE = pathlib.Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import egress_profiles as eprof  # noqa: E402

HT = HERE / "http_test.py"
GR = HERE / "egress_gate_run.py"
TMP = pathlib.Path(tempfile.mkdtemp(prefix="selftest_profiles_"))

RESULTS = []
FAILS = 0


def must(name, ok, detail=""):
    global FAILS
    if not ok:
        FAILS += 1
    RESULTS.append((name, bool(ok), detail))
    print(("  PASS  " if ok else "  FAIL  ") + name + (" | " + str(detail) if detail else ""))
    return ok


def load_mod(path, name):
    spec = importlib.util.spec_from_file_location(name, str(path))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def make_cfg():
    cfg = {
        "proxy": {"enabled": False},
        "egress_profiles": {
            "intranetA": {"proxy": "socks5://u:p@tunA:1080"},
            "intranetB": {"proxy": "http://u:p@tunB:8080"},
            "directL": {"mode": "direct"},
            "poolL": {"mode": "pool"},
            "badtier": {"proxy": "socks5://u:p@tunC:1080", "tier": "B4"},
            "noproxy": {"foo": 1},
            "badurl": {"proxy": "ftp://x:1"},
        },
    }
    path = TMP / "cfg.json"
    path.write_text(json.dumps(cfg, ensure_ascii=False), encoding="utf-8")
    return str(path), cfg


def run_http(args, env_patch=None, timeout=30):
    env = dict(os.environ)
    for k in ("EGRESS_GATE", "EGRESS_GATE_PORT", "EGRESS_GATE_AUDIT", "EGRESS_PROFILE"):
        env.pop(k, None)
    if env_patch:
        env.update(env_patch)
    return subprocess.run([sys.executable, str(HT)] + args, capture_output=True, text=True,
                          encoding="utf-8", errors="replace", env=env, timeout=timeout)


def run_wrap(args, timeout=30):
    env = dict(os.environ)
    for k in ("EGRESS_GATE", "EGRESS_GATE_PORT", "EGRESS_GATE_AUDIT", "EGRESS_PROFILE"):
        env.pop(k, None)
    return subprocess.run([sys.executable, str(GR)] + args, capture_output=True, text=True,
                          encoding="utf-8", errors="replace", env=env, timeout=timeout)


def main():
    cfg_path, cfg = make_cfg()

    # ---- 1 sanitize/port
    ok = eprof.sanitize_profile("intranet A/1") == "intranet_A_1"
    p1 = eprof.profile_port("intranetA")
    ok = ok and 18080 <= p1 < 19080 and p1 == eprof.profile_port("intranetA")
    p2 = eprof.profile_port("intranetB")
    ok = ok and p2 != p1
    must("1 sanitize + profile_port 稳定/范围/不同名不同槽", ok, "%s %s %s" % (p1, p2, eprof.sanitize_profile("x/y")))

    # ---- 2 resolve_profile kinds
    a = eprof.resolve_profile(cfg, cfg_path, "intranetA")
    b = eprof.resolve_profile(cfg, cfg_path, "intranetB")
    d = eprof.resolve_profile(cfg, cfg_path, "directL")
    pl = eprof.resolve_profile(cfg, cfg_path, "poolL")
    ok = (a["kind"] == "proxy" and a["tier"] == "B2" and a["proxy"] == "socks5://u:p@tunA:1080"
          and b["kind"] == "proxy" and b["tier"] == "B4"
          and d["kind"] == "direct" and d["tier"] == "B1" and d["proxy"] == ""
          and pl["kind"] == "pool")
    must("2 resolve_profile：socks→B2 / http→B4 / direct→B1 / pool", ok,
         "%s %s %s %s" % (a["kind"], a["tier"], b["tier"], d["tier"]))

    # ---- 3 audit name matches glob & port
    ok = (a["port"] == p1 and os.path.basename(a["audit"]) == "gate_audit_intranetA_%d.jsonl" % p1
          and a["audit"].endswith(os.path.join("logs", "gate_audit_intranetA_%d.jsonl" % p1)))
    must("3 audit 路径 logs/gate_audit_<safe>_<port>.jsonl 匹配 gate_audit*.jsonl", ok, a["audit"])

    # ---- 4 error matrix
    def _err(name):
        try:
            eprof.resolve_profile(cfg, cfg_path, name)
            return ""
        except eprof.ProfileError as exc:
            return exc.code
    ok = (_err("nope") == "unknown_profile" and _err("badtier") == "bad_profile"
          and _err("noproxy") == "bad_profile" and _err("badurl") == "bad_profile")
    must("4 错误码：未知 profile=unknown_profile / 定义坏=bad_profile", ok,
         [_err("nope"), _err("badtier"), _err("noproxy"), _err("badurl")])

    # ---- 5 探针解析（本地假闸应答）
    srv_port = 18777
    stop = threading.Event()

    def fake_gate():
        ls = socket.socket()
        ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        ls.bind(("127.0.0.1", srv_port))
        ls.listen(5)
        ls.settimeout(0.3)
        while not stop.is_set():
            try:
                conn, _ = ls.accept()
            except socket.timeout:
                continue
            try:
                conn.settimeout(1.0)
                conn.recv(4096)
                info = {"ok": True, "purpose": "egress_gate", "profile": "intranetA",
                        "port": srv_port, "audit": a["audit"]}
                body = json.dumps(info).encode("utf-8")
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                             b"Content-Length: " + str(len(body)).encode() +
                             b"\r\nConnection: close\r\n\r\n" + body)
            finally:
                conn.close()
        ls.close()

    th = threading.Thread(target=fake_gate, daemon=True)
    th.start()
    time.sleep(0.3)
    info = eprof.probe_gate_info(srv_port, timeout=1.0)
    stop.set()
    th.join(timeout=1.0)
    must("5 probe_gate_info 解析假闸应答（profile/audit）",
         isinstance(info, dict) and info.get("profile") == "intranetA"
         and info.get("audit") == a["audit"], info)
    must("5b probe_gate_info 对无监听端口 -> None", eprof.probe_gate_info(18779, timeout=0.3) is None)

    # ---- 6 闸路由：profile 模式绕过私网自动直连
    import egress_gate as gmod
    ok = True
    detail = []
    for pname, want in (("intranetA", ("B2", "pool")), ("directL", ("B1", "direct"))):
        args = argparse.Namespace(config=cfg_path, egress_profile=pname, port=0,
                                  audit=str(TMP / ("gate_%s.jsonl" % pname)), allow=[],
                                  retries=3, timeout=5.0)
        st = gmod.GateState(args)
        h = object.__new__(gmod.GateHandler)
        h.state = st
        tier, mode, purl = h.route("10.0.0.5", 8080)
        detail.append((pname, tier, mode))
        ok = ok and (tier, mode) == want
    # 无 profile：私网字面量仍自动直连（旧行为不变）
    args = argparse.Namespace(config=cfg_path, egress_profile="", port=0,
                              audit=str(TMP / "gate_none.jsonl"), allow=[], retries=3, timeout=5.0)
    st0 = gmod.GateState(args)
    h0 = object.__new__(gmod.GateHandler)
    h0.state = st0
    t0, m0, _ = h0.route("10.0.0.5", 8080)
    ok = ok and (t0, m0) == ("B1", "direct")
    must("6 route：profile=proxy→B2/pool、direct→B1/direct、无 profile 仍私网直连", ok,
         "%s none=%s/%s" % (detail, t0, m0))

    # ---- 7 http_test 冲突/错误矩阵（纯参数路径，不触网）
    cp = run_http(["--url", "http://127.0.0.1:9/", "--config", cfg_path, "--egress", "nope"])
    ok = cp.returncode == 2 and "未知 egress profile" in cp.stderr
    cp2 = run_http(["--url", "http://127.0.0.1:9/", "--config", cfg_path, "--egress", "intranetA",
                    "--no-proxy"])
    ok = ok and cp2.returncode == 2
    cp3 = run_http(["--url", "http://127.0.0.1:9/", "--config", cfg_path, "--egress", "intranetA",
                    "--proxy", "http://10.0.0.1:8080"])
    ok = ok and cp3.returncode == 2
    cp4 = run_http(["--url", "http://127.0.0.1:9/", "--config", cfg_path, "--egress", "intranetA",
                    "--egress-tier", "B4"])
    ok = ok and cp4.returncode == 2 and "不符" in cp4.stderr
    cp5 = run_http(["--url", "http://127.0.0.1:9/", "--config", cfg_path, "--egress", "intranetA"],
                   {"EGRESS_GATE": "0"})
    ok = ok and cp5.returncode == 2 and "EGRESS_GATE" in cp5.stderr
    cp6 = run_http(["--url", "http://127.0.0.1:9/", "--config", cfg_path],
                   {"EGRESS_PROFILE": "nope"})
    ok = ok and cp6.returncode == 2 and "未知 egress profile" in cp6.stderr
    must("7 http_test：未知 profile / --no-proxy / 异址 --proxy / tier 不符 / EGRESS_GATE=0 / env 默认 均 exit 2",
         ok, "rc=%s/%s/%s/%s/%s/%s" % (cp.returncode, cp2.returncode, cp3.returncode,
                                       cp4.returncode, cp5.returncode, cp6.returncode))

    # ---- 8 egress_gate_run：--egress 冲突 + dry-run 生效
    cp = run_wrap(["--egress", "intranetA", "--tag", "x", "--style", "raw", "--", "echo", "hi"])
    cp2 = run_wrap(["--egress", "intranetA", "--gate-port", "18081", "--style", "raw", "--", "echo", "hi"])
    cp3 = run_wrap(["--egress", "nope", "--style", "raw", "--", "echo", "hi"])
    ok = cp.returncode == 2 and cp2.returncode == 2 and cp3.returncode == 2
    cp4 = run_wrap(["--egress", "intranetA", "--gate-config", cfg_path, "--style", "raw",
                    "--dry-run", "--", "echo", "hi"])
    ok = ok and cp4.returncode == 0 and ("127.0.0.1:%d" % a["port"]) in cp4.stdout
    must("8 egress_gate_run：--egress 与 --tag/--gate-port 互斥、未知 profile 2、dry-run 用 profile 端口",
         ok, "rc=%s/%s/%s/%s" % (cp.returncode, cp2.returncode, cp3.returncode, cp4.returncode))

    # ---- 9 wrapper 导出 env 含 profile
    rmod = load_mod(GR, "egress_gate_run_t")
    env = rmod.build_child_env(18599, "raw", "/tmp/x.jsonl", "intranetA")
    ok = (env.get("EGRESS_GATE") == "1" and env.get("EGRESS_PROFILE") == "intranetA"
          and env.get("EGRESS_GATE_PORT") == "18599"
          and env.get("EGRESS_GATE_AUDIT") == "/tmp/x.jsonl")
    must("9 build_child_env 导出 EGRESS_GATE=1/EGRESS_PROFILE/PORT/AUDIT", ok,
         {k: env.get(k) for k in ("EGRESS_GATE", "EGRESS_PROFILE", "EGRESS_GATE_PORT")})

    print("\n%d/%d PASS; FAILS=%d" % (len(RESULTS) - FAILS, len(RESULTS), FAILS))
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
