# -*- coding: utf-8 -*-
"""selftest_egress_gate_env.py — EGRESS_GATE 进程级开关与闸日志回填的离线自测。

纯离线（不联网、不起真闸）：只验证 env 解析/冲突/端口/回填/ensure 失败路径。
只写 %TEMP%。
"""
import importlib.util
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import time

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")

HERE = pathlib.Path(__file__).resolve().parent
HT = HERE / "http_test.py"
R = HERE / "egress_gate_run.py"
TMP = pathlib.Path(tempfile.mkdtemp(prefix="selftest_gate_env_"))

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


def run_http(args, env_patch=None, timeout=30):
    env = dict(os.environ)
    env.pop("EGRESS_GATE", None)
    env.pop("EGRESS_GATE_PORT", None)
    env.pop("EGRESS_GATE_AUDIT", None)
    if env_patch:
        env.update(env_patch)
    return subprocess.run([sys.executable, str(HT)] + args, capture_output=True, text=True,
                          encoding="utf-8", errors="replace", env=env, timeout=timeout)


def main():
    ht = load_mod(HT, "http_test")
    rmod = load_mod(R, "egress_gate_run")

    # ---- 1 env off values
    saved = os.environ.pop("EGRESS_GATE", None)
    try:
        ok = ht.egress_gate_env_state() == (False, "")
        for v in ("0", "off", "false", "no", "", "  "):
            os.environ["EGRESS_GATE"] = v
            ok = ok and ht.egress_gate_env_state() == (False, "")
        must("1 EGRESS_GATE 未设/0/off/false/no/空 -> off", ok)
        # ---- 2 on values
        ok = True
        for v in ("1", "on", "true", "yes", " TRUE ", "On"):
            os.environ["EGRESS_GATE"] = v
            ok = ok and ht.egress_gate_env_state()[0] is True
        must("2 EGRESS_GATE 1/on/true/yes -> on", ok)
        # ---- 3 invalid
        os.environ["EGRESS_GATE"] = "maybe"
        en, err = ht.egress_gate_env_state()
        must("3 EGRESS_GATE 非法值 -> off + error", en is False and bool(err), err)
    finally:
        os.environ.pop("EGRESS_GATE", None)
        if saved is not None:
            os.environ["EGRESS_GATE"] = saved

    # ---- 4 port
    os.environ.pop("EGRESS_GATE_PORT", None)
    ok = ht.egress_gate_port() == (18080, "")
    os.environ["EGRESS_GATE_PORT"] = "18599"
    ok = ok and ht.egress_gate_port() == (18599, "")
    os.environ["EGRESS_GATE_PORT"] = "abc"
    ok = ok and ht.egress_gate_port()[1] != ""
    os.environ["EGRESS_GATE_PORT"] = "70000"
    ok = ok and ht.egress_gate_port()[1] != ""
    os.environ["EGRESS_GATE_PORT"] = "0"
    ok = ok and ht.egress_gate_port()[1] != ""
    os.environ.pop("EGRESS_GATE_PORT", None)
    must("4 EGRESS_GATE_PORT 默认/合法/越界/非数字", ok)

    # ---- 5 conflict
    class A:
        pass
    def ns(**kw):
        a = A()
        [setattr(a, k, v) for k, v in kw.items()]
        return a
    gurl = "http://127.0.0.1:18080"
    ok = ht.egress_gate_conflict_reason(ns(no_proxy=False, i_know_direct=False, proxy=""), gurl) == ""
    ok = ok and ht.egress_gate_conflict_reason(ns(no_proxy=True, i_know_direct=False, proxy=""), gurl) != ""
    ok = ok and ht.egress_gate_conflict_reason(ns(no_proxy=False, i_know_direct=True, proxy=""), gurl) != ""
    ok = ok and ht.egress_gate_conflict_reason(ns(no_proxy=False, i_know_direct=False, proxy=gurl), gurl) == ""
    ok = ok and ht.egress_gate_conflict_reason(ns(no_proxy=False, i_know_direct=False, proxy="http://10.0.0.1:8080"), gurl) != ""
    must("5 冲突矩阵（--no-proxy/--i-know-direct/--proxy 异址/同址）", ok)

    # ---- 6 target hostport
    ok = (ht.request_target_hostport("http://example.com/") == "example.com:80"
          and ht.request_target_hostport("https://example.com/x") == "example.com:443"
          and ht.request_target_hostport("http://example.com:8090/a") == "example.com:8090")
    must("6 request_target_hostport 默认端口推导", ok)

    # ---- 7 backfill
    audit = TMP / "gate_audit_test.jsonl"
    lines = [
        {"kind": "gate_start", "port": 18080, "ts": "2026-12-17T00:00:00+08:00"},
        {"egress_line": "EGRESS tier=B2 src=default mode=pool proxy=1.2.3.4:8080",
         "target": "example.com:80", "status": 200, "ts": "2026-12-17T00:00:01+08:00"},
        {"egress_line": "", "target": "example.com:80", "status": "blocked", "ts": "2026-12-17T00:00:02+08:00"},
    ]
    audit.write_text("\n".join(json.dumps(x, ensure_ascii=False) for x in lines) + "\n", encoding="utf-8")
    line = ht.egress_gate_backfill_line(str(audit), 0, "example.com:80", wait_seconds=0.3)
    must("7 回填：匹配 target 的最后一条非空 egress_line",
         line == "EGRESS tier=B2 src=default mode=pool proxy=1.2.3.4:8080", repr(line))
    # mismatch → 空串（短等待）
    line2 = ht.egress_gate_backfill_line(str(audit), 0, "other.example:443", wait_seconds=0.2)
    must("7b 回填：target 不匹配 -> 空串", line2 == "", repr(line2))

    # ---- 8 ensure failure path（不联网，monkeypatch）
    orig_open = ht._tcp_port_open
    orig_popen = ht.subprocess.Popen
    orig_probe = ht.eprof.probe_gate_info
    try:
        ht._tcp_port_open = lambda *a, **k: False
        class FakeP:
            pid = 1
            def poll(self):
                return 1
        def fake_popen(*a, **k):
            raise OSError("boom")
        ht.subprocess.Popen = fake_popen
        ok, detail = ht.egress_gate_ensure(18099, "cfg.json", str(TMP / "a.jsonl"))
        must("8 ensure 启动失败 -> (False, 带原因)", ok is False and "boom" in detail, detail)
        # reuse path：端口在听 + 身份探针应答（非 profile 闸 → profile=""）
        ht._tcp_port_open = lambda *a, **k: True
        ht.eprof.probe_gate_info = lambda *a, **k: {"ok": True, "purpose": "egress_gate", "profile": "", "port": 18099}
        ok2, detail2 = ht.egress_gate_ensure(18099, "cfg.json", str(TMP / "a.jsonl"))
        must("8b ensure 端口已在听 + 身份匹配 -> reuse", ok2 is True and detail2 == "reuse", detail2)
        # 身份不符 → 拒绝复用
        ok3, detail3 = ht.egress_gate_ensure(18099, "cfg.json", str(TMP / "a.jsonl"), profile="intranetA")
        must("8c ensure 端口属于别的 profile -> 拒绝复用",
             ok3 is False and "不符" in detail3, detail3)
    finally:
        ht._tcp_port_open = orig_open
        ht.subprocess.Popen = orig_popen
        ht.eprof.probe_gate_info = orig_probe

    # ---- 9 subprocess: 非法 env -> exit 2
    cp = run_http(["--url", "http://127.0.0.1:9/"], {"EGRESS_GATE": "maybe"})
    must("9 EGRESS_GATE 非法 -> exit 2", cp.returncode == 2 and "非法" in cp.stderr,
         "rc=%d %s" % (cp.returncode, cp.stderr.strip()[:100]))

    # ---- 10 subprocess: 冲突 -> exit 2
    cp = run_http(["--url", "http://127.0.0.1:9/", "--no-proxy"], {"EGRESS_GATE": "1"})
    cp2 = run_http(["--url", "http://127.0.0.1:9/", "--i-know-direct"], {"EGRESS_GATE": "1"})
    cp3 = run_http(["--url", "http://127.0.0.1:9/", "--proxy", "http://10.0.0.1:8080"],
                   {"EGRESS_GATE": "1"})
    must("10 冲突：--no-proxy/--i-know-direct/--proxy 异址 -> exit 2",
         cp.returncode == 2 and cp2.returncode == 2 and cp3.returncode == 2,
         "rc=%d/%d/%d" % (cp.returncode, cp2.returncode, cp3.returncode))

    # ---- 11 subprocess: 闸模式缺配置 -> exit 4
    cp = run_http(["--url", "http://127.0.0.1:9/", "--config", str(TMP / "nope.json")],
                  {"EGRESS_GATE": "1"})
    must("11 闸模式缺配置 -> exit 4", cp.returncode == 4 and "CONFIG_MISSING" in cp.stderr,
         "rc=%d %s" % (cp.returncode, cp.stderr.strip()[:120]))

    # ---- 12 egress_gate_run 导出 EGRESS_GATE_PORT/AUDIT 给子进程
    env = rmod.build_child_env(18599, "raw", "/tmp/x_audit.jsonl")
    ok = (env.get("EGRESS_GATE_PORT") == "18599"
          and env.get("EGRESS_GATE_AUDIT") == "/tmp/x_audit.jsonl"
          and env.get("HTTP_PROXY") == "http://127.0.0.1:18599"
          and env.get("NO_PROXY") == "")
    must("12 egress_gate_run build_child_env 导出 EGRESS_GATE_PORT/AUDIT", ok,
         str({k: env.get(k) for k in ("EGRESS_GATE_PORT", "EGRESS_GATE_AUDIT", "HTTP_PROXY", "NO_PROXY")}))

    print("\n%d/%d PASS; FAILS=%d" % (len(RESULTS) - FAILS, len(RESULTS), FAILS))
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
