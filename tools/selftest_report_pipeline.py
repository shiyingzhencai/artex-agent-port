# -*- coding: utf-8 -*-
"""selftest_report_pipeline.py — graph → vibe 报告流水线离线自测。

覆盖：type 映射、脱敏、authenticated 启发、合成 state 端到端、真实 state 端到端、
attack_surface / verification 闸门（阻断 + 放行）、state 不被改动。
只写 %TEMP%。
"""
import hashlib
import importlib.util
import json
import os
import pathlib
import subprocess
import sys
import tempfile

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")

HERE = pathlib.Path(__file__).resolve().parent
ADAPTER = HERE / "report_from_graph.py"
_ENV_STATE = os.environ.get("SELFTEST_STATE", "").strip()
REAL_STATE = pathlib.Path(_ENV_STATE) if _ENV_STATE else None
TMP = pathlib.Path(tempfile.mkdtemp(prefix="selftest_report_"))
RESULTS = []
FAILS = 0


def must(name, ok, detail=""):
    global FAILS
    if not ok:
        FAILS += 1
    RESULTS.append((name, bool(ok), detail))
    print(("  PASS  " if ok else "  FAIL  ") + name + (" | " + str(detail) if detail else ""))
    return ok


def load_adapter():
    spec = importlib.util.spec_from_file_location("report_from_graph", str(ADAPTER))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def sha(path):
    return hashlib.sha256(pathlib.Path(path).read_bytes()).hexdigest()


def run_adapter(*args, timeout=180):
    return subprocess.run([sys.executable, str(ADAPTER), *args], capture_output=True, text=True,
                          encoding="utf-8", errors="replace", timeout=timeout)


def main():
    mod = load_adapter()

    # ---- 1 map_type
    cases = {
        "sqli": "sqli", "sqli+xss": "sqli", "auth-bypass+sqli": "sqli",
        "broken_access_control_sqli_unauth_update": "sqli",
        "xss": "xss_reflected", "reflected-xss": "xss_reflected", "stored-xss": "xss_stored",
        "info-disclosure": "information_disclosure", "information_disclosure": "information_disclosure",
        "info-leak": "information_disclosure", "weak-default-credentials": "weak_password",
        "default-credentials + patient-PII-exposure": "weak_password",
        "missing-authorization": "broken_access_control", "broken-access-control": "broken_access_control",
        "broken_access_control": "broken_access_control", "broken_access_control_idor": "idor",
        "bola": "idor", "idor_doctor_cross_patient_profile_read": "idor",
        "csrf": "csrf", "account-enumeration": "information_disclosure",
        "session-fixation": "auth_bypass", "auth_weakness": "auth_bypass",
        "authentication-bypass": "auth_bypass", "missing-validation": "workflow_bypass",
        "unauthenticated-parameter-axis-with-unstable-oracle": "unknown",
    }
    bad = {k: (mod.map_type(k), v) for k, v in cases.items() if mod.map_type(k) != v}
    must("1 map_type 27 种实测 type → VALID_TYPES", not bad, bad)

    # ---- 2 redact + authenticated
    ev = "Cookie: PHPSESSID=abcdef0123456789abcdef; Set-Cookie: sid=xyz123; Authorization: Bearer tok999"
    red = mod.redact(ev)
    ok = ("abcdef0123456789" not in red and "sid=xyz123" not in red and "tok999" not in red
          and ("PHPSESSID=***" in red or "Cookie: ***" in red))
    ok = ok and mod.redact("PHPSESSID=abcdef0123456789") == "PHPSESSID=***"
    ok = ok and (mod.guess_authenticated("未授权访问 /admin") is False
                 and mod.guess_authenticated("登录后会话可读") is True)
    must("2 redact 打码 cookie/token；guess_authenticated 启发", ok, red[:120])

    # ---- 3 synthetic e2e
    syn_state = TMP / "syn" / "graph" / "state.json"
    syn_state.parent.mkdir(parents=True)
    syn = {
        "goals": [{"id": "G-001", "state": "met", "target": "http://example.test/"}],
        "facts": [{"asset": {"banner": "Server: nginx/1.25; X-Powered-By: PHP/8.2"}}],
        "intents": [], "triggers": [],
        "findings": [
            {"id": "FND-001", "type": "sqli", "severity": "high", "status": "confirmed",
             "evidence": "GET /login.php 未授权 useremail 注入可绕登录；PHPSESSID=abcdef0123456789"},
            {"id": "FND-002", "type": "xss", "status": "lead", "evidence": "POST /search 反射 XSS"},
        ],
    }
    syn_state.write_text(json.dumps(syn, ensure_ascii=False), encoding="utf-8")
    h0 = sha(syn_state)
    out = TMP / "syn_out"
    cp = run_adapter("--state", str(syn_state), "--out-dir", str(out), "--formats", "json,html,word")
    rpt = out / "report.json"
    ok = cp.returncode == 0 and rpt.is_file()
    detail = "rc=%s" % cp.returncode
    if ok:
        j = json.loads(rpt.read_text(encoding="utf-8"))
        vs = j.get("vulnerabilities", [])
        sev = {v.get("vuln_id"): v.get("severity") for v in vs}
        ok = (j.get("summary", {}).get("total") == 2 and len(vs) == 2
              and sum(1 for v in vs if v.get("severity") == "info") == 1
              and any(v.get("severity") == "high" for v in vs)
              and (out / "report.html").is_file() and (out / "report.html").stat().st_size > 1000
              and "abcdef0123456789" not in rpt.read_text(encoding="utf-8"))
        detail = "sum=%s sev=%s" % (j.get("summary"), sev)
    ok = ok and sha(syn_state) == h0
    must("3 合成 state 端到端：11→2 条、缺 severity→info、html 生成、脱敏、state 未改", ok, detail)

    # ---- 4 real state e2e
    if REAL_STATE is not None and REAL_STATE.is_file():
        h1 = sha(REAL_STATE)
        out2 = TMP / "real_out"
        cp = run_adapter("--state", str(REAL_STATE), "--out-dir", str(out2), "--formats", "json,html,word")
        rpt2 = out2 / "report.json"
        ok = cp.returncode == 0 and rpt2.is_file()
        detail = "rc=%s" % cp.returncode
        if ok:
            j = json.loads(rpt2.read_text(encoding="utf-8"))
            vs = j.get("vulnerabilities", [])
            types = [v.get("type") for v in vs]
            ok = (len(vs) >= 1 and j["summary"]["total"] == len(vs)
                  and all(t != "unknown" for t in types)
                  and (out2 / "report.html").stat().st_size > 1024
                  and (out2 / "report.docx").stat().st_size > 1024)
            detail = "total=%s crit=%s high=%s unknown=%s" % (
                len(vs), j["summary"].get("critical"), j["summary"].get("high"),
                sum(1 for t in types if t == "unknown"))
        ok = ok and sha(REAL_STATE) == h1
        must("4 样本 state 端到端（SELFTEST_STATE）：类型全映射 / HTML/docx 生成 / state 未改", ok, detail)
    else:
        must("4 样本 state 端到端（未设 SELFTEST_STATE / 文件不存在，skip）", True, "skip")

    # ---- 5 attack_surface 闸门：pending 阻断 + --allow-coverage-gap 放行
    out3 = TMP / "gate_out"
    out3.mkdir(parents=True)
    (out3 / "attack_surface.json").write_text(json.dumps(
        [{"id": "S-1", "name": "admin", "status": "pending"}], ensure_ascii=False), encoding="utf-8")
    cp_block = run_adapter("--state", str(syn_state), "--out-dir", str(out3), "--formats", "json")
    blocked = cp_block.returncode != 0
    cp_ok = run_adapter("--state", str(syn_state), "--out-dir", str(out3), "--formats", "json",
                        "--allow-coverage-gap")
    must("5 attack_surface pending 阻断；--allow-coverage-gap 放行",
         blocked and cp_ok.returncode == 0, "block_rc=%s allow_rc=%s" % (cp_block.returncode, cp_ok.returncode))

    # ---- 6 verification reject 闸门
    out4 = TMP / "ver_out"
    out4.mkdir(parents=True)
    (out4 / "verification.json").write_text(json.dumps(
        {"findings": [{"vuln_id": "FND-001", "verdict": "reject"}]}, ensure_ascii=False), encoding="utf-8")
    cp_v = run_adapter("--state", str(syn_state), "--out-dir", str(out4), "--formats", "json")
    cp_v_ok = run_adapter("--state", str(syn_state), "--out-dir", str(out4), "--formats", "json",
                          "--accept-rejected", "all")
    must("6 verification reject 阻断；--accept-rejected all 放行",
         cp_v.returncode != 0 and cp_v_ok.returncode == 0,
         "block_rc=%s accept_rc=%s" % (cp_v.returncode, cp_v_ok.returncode))

    print("\n%d/%d PASS; FAILS=%d" % (len(RESULTS) - FAILS, len(RESULTS), FAILS))
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
