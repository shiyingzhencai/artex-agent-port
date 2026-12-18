#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""report_from_graph.py — 从 graph 编排的 state.json 生成 vibe 格式报告（report.json / HTML / Word）。

流程：
  读 <state.json>（findings[] + facts[] + goals[]）
    → 适配成 tools/report/findings/<agent>.json 的 vuln schema
    → 调 tools/report/generate_report.py 生成 report.json
    → 调 report_renderers/generate_html.py / generate_word.py 渲染（word 缺依赖则跳过）

不改 state.json；只写 --out-dir（默认 <task>/report）。

用法：
  python tools/report_from_graph.py --state <task>/graph/state.json \
      [--target-url http://...] [--out-dir <dir>] [--formats json,html,word] \
      [--report-id VUL-...] [--tech-stack ...] \
      [--accept-rejected ID,ID|all] [--allow-coverage-gap]
"""
import argparse
import importlib.util
import json
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPORT_DIR = os.path.join(HERE, "report")
GEN_REPORT = os.path.join(REPORT_DIR, "generate_report.py")
RENDER_DIR = os.path.join(REPORT_DIR, "report_renderers")
GEN_HTML = os.path.join(RENDER_DIR, "generate_html.py")
GEN_WORD = os.path.join(RENDER_DIR, "generate_word.py")

VALID_SEVERITIES = ("critical", "high", "medium", "low", "info")
VALID_CONFIDENCES = ("confirmed", "likely", "potential")

TYPE_ZH = {
    "sqli": "SQL注入", "nosqli": "NoSQL注入", "xss_stored": "存储型XSS", "xss_reflected": "反射型XSS",
    "xss_dom": "DOM型XSS", "ssrf": "SSRF", "xxe": "XXE", "ssti": "模板注入", "rce": "远程命令执行",
    "command_injection": "命令注入", "insecure_deserialization": "反序列化", "crlf_injection": "CRLF注入",
    "xslt_injection": "XSLT注入", "el_injection": "表达式注入", "jndi_injection": "JNDI注入",
    "prototype_pollution": "原型污染", "type_juggling": "类型混淆", "request_smuggling": "请求走私",
    "auth_bypass": "认证绕过", "idor": "越权访问(IDOR)", "broken_access_control": "未授权/访问控制缺失",
    "csrf": "CSRF", "weak_password": "弱口令", "brute_force": "暴力破解", "lfi": "本地文件包含",
    "rfi": "远程文件包含", "dir_traversal": "路径穿越", "file_upload": "文件上传", "webshell": "WebShell",
    "workflow_bypass": "业务逻辑绕过", "race_condition": "竞态条件", "pricing_manipulation": "价格篡改",
    "coupon_abuse": "优惠券滥用", "subscription_hijack": "订阅劫持", "information_disclosure": "信息泄露",
    "open_redirect": "开放重定向", "url_redirect": "URL跳转", "waf_bypass": "WAF绕过",
    "clickjacking": "点击劫持", "cookie_security": "Cookie安全", "git_exposure": "Git泄露",
    "directory_listing": "目录遍历", "unknown": "其他漏洞",
}

_SECRET_RES = [
    (re.compile(r"(?i)(PHPSESSID\s*=\s*)([A-Za-z0-9]{6,})"), r"\1***"),
    (re.compile(r"(?i)(Set-Cookie\s*:\s*)([^\r\n]{1,300})"), r"\1***"),
    (re.compile(r"(?i)(Cookie\s*:\s*)([^\r\n]{1,300})"), r"\1***"),
    (re.compile(r"(?i)(Authorization\s*:\s*)([^\r\n]{1,300})"), r"\1***"),
    (re.compile(r"(?i)((?:password|passwd|pwd|token|secret|api[_-]?key)\s*[=:]\s*)([^\s,;'\"]{4,})"), r"\1***"),
]


def redact(text):
    s = "" if text is None else str(text)
    for rx, rep in _SECRET_RES:
        s = rx.sub(rep, s)
    return s


def map_type(raw):
    """我们的 type 字符串 → generate_report 的 VALID_TYPES。未知 → 'unknown'。"""
    s = str(raw or "").strip().lower().replace(" ", "_")
    if not s:
        return "unknown"

    def has(*subs):
        return any(sub in s for sub in subs)

    if has("sqli", "sql_injection", "sql-injection", "sql注入"):
        return "sqli" if not has("nosql") else "nosqli"
    if has("nosql", "nosqli"):
        return "nosqli"
    if has("xss"):
        if has("stored", "存储"):
            return "xss_stored"
        if has("dom"):
            return "xss_dom"
        return "xss_reflected"
    if has("ssrf"):
        return "ssrf"
    if has("xxe"):
        return "xxe"
    if has("ssti"):
        return "ssti"
    if has("deserial"):
        return "insecure_deserialization"
    if has("crlf"):
        return "crlf_injection"
    if has("xslt"):
        return "xslt_injection"
    if has("el_injection", "el-injection"):
        return "el_injection"
    if has("jndi"):
        return "jndi_injection"
    if has("prototype"):
        return "prototype_pollution"
    if has("type_juggling", "type-juggling"):
        return "type_juggling"
    if has("smuggling"):
        return "request_smuggling"
    if has("csrf"):
        return "csrf"
    if has("auth_weakness", "auth-weakness", "session-fixation", "session_fixation"):
        return "auth_bypass"
    if has("auth") and has("bypass"):
        return "auth_bypass"
    if has("-bypass", "_bypass"):
        return "auth_bypass"
    if has("weak_password", "weak-password", "weak_password", "weak-default", "weak_default",
           "default-cred", "default_cred", "default_password", "default-password",
           "默认口令", "弱口令", "默认凭据"):
        return "weak_password"
    if has("brute"):
        return "brute_force"
    if has("idor", "bola"):
        return "idor"
    if has("broken_access_control", "broken-access-control", "broken_access", "broken-access"):
        return "broken_access_control"
    if has("missing_authorization", "missing-authorization", "unauthorized", "未授权"):
        return "broken_access_control"
    if has("enumeration", "enumerate", "账号枚举", "用户枚举"):
        return "information_disclosure"
    if has("info-disclosure", "info_disclosure", "information_disclosure", "information-disclosure",
           "info-leak", "info_leak", "information-leak", "information_leak", "infoleak",
           "information disclosure", "信息泄露", "information_exposure"):
        return "information_disclosure"
    if has("lfi"):
        return "lfi"
    if has("rfi"):
        return "rfi"
    if has("traversal", "dir_traversal"):
        return "dir_traversal"
    if has("upload"):
        return "file_upload"
    if has("webshell"):
        return "webshell"
    if has("missing-validation", "missing_validation", "workflow", "logic"):
        return "workflow_bypass"
    if has("race"):
        return "race_condition"
    if has("pricing"):
        return "pricing_manipulation"
    if has("coupon"):
        return "coupon_abuse"
    if has("subscription"):
        return "subscription_hijack"
    if has("open_redirect", "open-redirect", "redirect"):
        return "open_redirect"
    if has("clickjacking"):
        return "clickjacking"
    if has("cookie"):
        return "cookie_security"
    if has("git"):
        return "git_exposure"
    if has("directory_listing", "directory-listing", "dir_listing"):
        return "directory_listing"
    if has("waf"):
        return "waf_bypass"
    if has("rce", "command_injection", "command-injection", "cmd_injection", "命令执行", "命令注入"):
        return "rce" if has("rce") else "command_injection"
    return "unknown"


def guess_authenticated(evidence):
    s = str(evidence or "").lower()
    if any(k in s for k in ("未授权", "未登录", "未认证", "匿名", "无 cookie", "无cookie", "no cookie",
                            "unauthenticated", "unauthenticated", "anonymous", "without login")):
        return False
    if any(k in s for k in ("登录后", "认证后", "已登录", "会话", "session", "cookie", "phpsessid",
                            "admin 会话", "patient 会话", "doctor 会话")):
        return True
    return False


def _endpoint(finding, evidence):
    for key in ("target", "endpoint", "url", "path"):
        val = finding.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()[:120]
    m = re.search(r"(?:GET|POST|PUT|DELETE|PATCH|HEAD)\s+(/[^\s'\"`?]*)", evidence or "")
    if m:
        return m.group(1)
    m = re.search(r"(/[A-Za-z0-9_./-]+\.php)", evidence or "")
    return m.group(1) if m else ""


def build_vulns(state, target_url, warnings=None):
    findings = state.get("findings") or []
    out = []
    for idx, f in enumerate(findings, 1):
        if not isinstance(f, dict):
            continue
        raw_type = f.get("type") or f.get("subtype") or ""
        mtype = map_type(raw_type)
        sev = str(f.get("severity") or "").strip().lower()
        if sev not in VALID_SEVERITIES:
            if warnings is not None:
                warnings.append("finding %s severity=%r 非法/缺失 → info" % (f.get("id") or idx, f.get("severity")))
            sev = "info"
        conf = "confirmed" if str(f.get("status") or "").lower() == "confirmed" else "potential"
        ev_raw = f.get("evidence")
        if isinstance(ev_raw, dict):
            ev_raw = json.dumps(ev_raw, ensure_ascii=False)
        ev = redact(ev_raw)
        endpoint = _endpoint(f, ev)
        title = str(f.get("title") or "").strip()
        if not title:
            title = "%s - %s" % (TYPE_ZH.get(mtype, "漏洞"), endpoint or "站点")
        if not re.search(r"[\u4e00-\u9fff]", title):
            title = "漏洞 - " + title
        desc = ev.strip()[:8000]
        if str(raw_type).strip() and mtype == "unknown":
            desc = ("（原始分类: %s）\n" % raw_type) + desc
        elif str(raw_type).strip() and mtype != str(raw_type).strip().lower().replace(" ", "_"):
            desc = ("（原始分类: %s）\n" % raw_type) + desc
        if mtype == "unknown" and warnings is not None:
            warnings.append("finding %s 类型 %r 未映射到 VALID_TYPES → unknown" % (f.get("id") or idx, raw_type))
        turl = str(f.get("target_url") or "").strip()
        if not turl.lower().startswith(("http://", "https://")):
            turl = target_url
        out.append({
            "vuln_id": str(f.get("id") or ("FND-%03d" % idx)),
            "title": title[:200],
            "type": mtype,
            "severity": sev,
            "confidence": conf,
            "authenticated": guess_authenticated(ev),
            "target_url": turl,
            "description": desc,
            "http_interactions": [],
        })
    return out


def detect_tech_stack(state):
    out = []
    for f in state.get("facts") or []:
        if not isinstance(f, dict):
            continue
        asset = f.get("asset") or {}
        banner = str(asset.get("banner") or "")
        for m in re.finditer(r"(?i)(?:server|x-powered-by)\s*:\s*([^;<\r\n]+)", banner):
            val = m.group(1).strip()
            if val and val not in out:
                out.append(val)
    return out[:8]


def derive_target(state):
    for g in state.get("goals") or []:
        if isinstance(g, dict):
            t = str(g.get("target") or "").strip()
            if t.lower().startswith(("http://", "https://")):
                return t.rstrip("/") + "/" if not t.endswith("/") else t
    for it in state.get("intents") or []:
        if isinstance(it, dict):
            payload = it.get("payload") or {}
            t = str(payload.get("target") or "").strip()
            if t.lower().startswith(("http://", "https://")):
                return t
    return ""


def main(argv=None):
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass
    ap = argparse.ArgumentParser(description="graph state.json → vibe 报告（report.json / HTML / Word）")
    ap.add_argument("--state", required=True, help="graph 的 state.json 路径")
    ap.add_argument("--target-url", default="", help="目标 URL（缺省从 state.goals[0].target 推）")
    ap.add_argument("--out-dir", default="", help="输出目录（缺省 <task>/report，task=state 上两级）")
    ap.add_argument("--formats", default="json,html,word",
                    help="要产出的格式：json,html,word 逗号分隔（默认全部；word 缺依赖自动跳过）")
    ap.add_argument("--report-id", default="", help="自定义 report_id（默认自动 VUL-...）")
    ap.add_argument("--tech-stack", nargs="*", default=None, help="技术栈（缺省从 facts.asset.banner 推）")
    ap.add_argument("--accept-rejected", default="", help="透传 generate_report.py（rejected 放行）")
    ap.add_argument("--allow-coverage-gap", action="store_true", help="透传 generate_report.py")
    args = ap.parse_args(argv)

    state_path = os.path.abspath(args.state)
    if not os.path.isfile(state_path):
        print("错误: state 文件不存在: %s" % state_path, file=sys.stderr)
        return 2
    if not os.path.isfile(GEN_REPORT):
        print("错误: 找不到报告脚本 %s" % GEN_REPORT, file=sys.stderr)
        return 2
    with open(state_path, "r", encoding="utf-8-sig") as fh:
        state = json.load(fh)

    target_url = (args.target_url or "").strip() or derive_target(state)
    if not target_url:
        print("错误: 无法确定 --target-url（state.goals[0].target 也缺失）", file=sys.stderr)
        return 2
    if not target_url.endswith("/"):
        target_url += "/"

    out_dir = os.path.abspath(args.out_dir) if args.out_dir else os.path.join(
        os.path.dirname(os.path.dirname(state_path)), "report")
    findings_dir = os.path.join(out_dir, "findings")
    os.makedirs(findings_dir, exist_ok=True)
    for name in os.listdir(findings_dir):
        if name.endswith(".json"):
            try:
                os.remove(os.path.join(findings_dir, name))
            except OSError:
                pass

    warnings = []
    vulns = build_vulns(state, target_url, warnings)
    with open(os.path.join(findings_dir, "graph_state.json"), "w", encoding="utf-8") as fh:
        json.dump({"agent": "graph-state", "findings": vulns}, fh, ensure_ascii=False, indent=2)
    print("[report_from_graph] findings=%d → %s" % (len(vulns), findings_dir))
    for w in warnings:
        print("[report_from_graph] WARN: %s" % w, file=sys.stderr)

    formats = {x.strip().lower() for x in (args.formats or "").split(",") if x.strip()}
    if not formats:
        formats = {"json", "html", "word"}

    cmd = [sys.executable, GEN_REPORT, out_dir, "--target-url", target_url]
    if args.report_id:
        cmd += ["--report-id", args.report_id]
    tech = args.tech_stack if args.tech_stack is not None else detect_tech_stack(state)
    if tech:
        cmd += ["--tech-stack"] + list(tech)
    if args.accept_rejected:
        cmd += ["--accept-rejected", args.accept_rejected]
    if args.allow_coverage_gap:
        cmd += ["--allow-coverage-gap"]
    cp = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace")
    if cp.stdout:
        sys.stdout.write(cp.stdout)
    if cp.stderr:
        sys.stderr.write(cp.stderr)
    if cp.returncode != 0:
        print("[report_from_graph] generate_report.py 失败 rc=%d" % cp.returncode, file=sys.stderr)
        return cp.returncode

    report_json = os.path.join(out_dir, "report.json")
    if not os.path.isfile(report_json):
        print("[report_from_graph] 未生成 report.json: %s" % report_json, file=sys.stderr)
        return 1
    print("[report_from_graph] report.json → %s" % report_json)

    if "html" in formats and os.path.isfile(GEN_HTML):
        hcmd = [sys.executable, GEN_HTML, report_json, "--out-dir", out_dir, "--output", "report.html"]
        hcp = subprocess.run(hcmd, cwd=out_dir, capture_output=True, text=True,
                             encoding="utf-8", errors="replace")
        if hcp.stdout:
            sys.stdout.write(hcp.stdout)
        if hcp.stderr:
            sys.stderr.write(hcp.stderr)
        if hcp.returncode != 0:
            print("[report_from_graph] generate_html.py 失败 rc=%d" % hcp.returncode, file=sys.stderr)
            return hcp.returncode
        print("[report_from_graph] html → %s" % os.path.join(out_dir, "report.html"))

    if "word" in formats and os.path.isfile(GEN_WORD):
        missing = [m for m in ("docx", "matplotlib") if importlib.util.find_spec(m) is None]
        if missing:
            print("[report_from_graph] 跳过 Word：缺 Python 包 %s" % ",".join(missing), file=sys.stderr)
        else:
            wcmd = [sys.executable, GEN_WORD, report_json, "--out-dir", out_dir, "--output", "report.docx"]
            wcp = subprocess.run(wcmd, cwd=out_dir, capture_output=True, text=True,
                                 encoding="utf-8", errors="replace")
            if wcp.stdout:
                sys.stdout.write(wcp.stdout)
            if wcp.stderr:
                sys.stderr.write(wcp.stderr)
            if wcp.returncode != 0:
                print("[report_from_graph] generate_word.py 失败 rc=%d" % wcp.returncode, file=sys.stderr)
                return wcp.returncode
            print("[report_from_graph] word → %s" % os.path.join(out_dir, "report.docx"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
