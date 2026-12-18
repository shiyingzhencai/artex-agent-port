#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""recon_bundle.py — 侦察工具聚合器。

用途：LLM 只传靶标，一次调用跑完所有「必跑 + 低 WAF 风险 + 确定性」工具，
产出统一 manifest。消除每个子代理重复读规则、重复探测环境的开销。

用法：
  # 阶段一：零触目标（纯本地，永远安全）
  python recon_bundle.py --url <URL> --workspace <WS> --phase local

  # 阶段二：轻量触目标（1-3 次同源/公开源请求；经闸门、带自证）
  python recon_bundle.py --url <URL> --workspace <WS> --phase light --allow <裸host> [--ports 80,443]

  # 一次跑完两阶段
  python recon_bundle.py --url <URL> --workspace <WS> --phase all --allow <裸host>

  # WAF 三档自动定档（只读已落盘产物，不出网）
  python recon_bundle.py waf-classify --workspace <WS>

产出（落 {WS}/evidence/recon_bundle/）：
  bundle_manifest.md  — 各工具命令、退出码、产物指位、耗时
  check_tools_report.txt / todo_audit_report.txt / endpoint_cluegate.json 等原样落盘
  wafw00f_round1..3.txt — wafw00f 3 轮（各经闸 + hostctl tick + stdout 落盘）
  resp_head.txt / req_head.txt — 响应头原文（http_test.py --include-headers，含 EGRESS 自证）
  port_<port>.txt — --ports 逐端口轻量 HEAD 画像
  waf_classification.json — WAF 三档定档结果（waf-classify 子命令）
  每触目标请求前调 hostctl.py tick，经 egress_gate_run.py --style raw，落 EGRESS 自证

边界（来自 survey-mandatory-tools 调研）：
   纳入 = 零触（init/check_tools/todo_audit/hostctl/cluegate/nday）+ 轻量触目标（fingerprint/wafw00f×3/响应头/js_recon/逐端口 HEAD/fetch_icp）
   排除 = dir_probe（目录扫描高 WAF）、PackerFuzzer（递归抓取中高 WAF，单独跑）、
          login_bruteforce（高频）、peek-api/browser.mjs（EPERM 不确定）、nmap/masscan
   403/429 即停该工具并在 manifest 记 register，不重试、不续跑。
"""
import argparse
import datetime as dt
import glob
import json
import os
import re
import shlex
import subprocess
import sys
import time
import urllib.parse

PY = sys.executable
TOOLS = os.path.dirname(os.path.abspath(__file__))
RULES = os.path.dirname(TOOLS)

# 〔T07〕WAF 三档字面。来源（原文，不自创）：
#   rebuild-src/skills/s0/s0-c/SKILL.md:74-84（产物字面→归映射表 + 顺序判定三步短路）
#   rebuild-src/terms.md:14（T07：①确认有 WAF ②未识别≠无 WAF ③三重证据齐备）
#   main-agent-rules/S0-main-agent.md:88（wafw00f 3 轮产物 + 响应头原文）
# 身份识别正则（原文三形态：裸 `is behind a WAF`、`is behind <厂商> WAF`、
# 中文 `检测到/存在…WAF`）。`[^\n]` 允许厂商名内部的句点（如 Safeline (Chaitin Tech.) WAF），
# 但不跨行；`is not behind any WAF` 不会被本正则命中（is 与 behind 之间有 not）。
WAF_IDENTITY_RE = re.compile(
    r"is\s+behind\s+(?:a\s+)?[^\n]{0,80}?\bWAF\b"
    r"|(?:检测到|存在)[^\n]{0,40}?WAF",
    re.I,
)
WAF_NOT_IDENTIFIED_LITERALS = (
    "No WAF detected by the generic detection",
    "is not behind any WAF",
)
BLOCK_STATUS_LITERALS = ("403", "429")
BLOCK_TEXT_LITERALS = ("blocked", "intercept", "forbidden", "blocking", "拦截", "阻断")

# waf-classify 运行时实读此 yaml 的 `regex('…', header)` 条目（见 load_waf_header_signatures）。
WAF_DETECT_YAML = os.path.join(TOOLS, "fingerprints_rules", "waf_detect.yaml")

# 内置硬编码兜底签名表。**不声称来源于 yaml**：仅当 WAF_DETECT_YAML 读取/解析失败时启用，
# 来源说明会明确写「使用内置硬编码表，yaml 读取失败」。运行时优先实读 yaml（含新增的
# sl-session 条目）；s0-c §3 第三指位只取响应头类条目，body matcher 不取。
WAF_HEADER_SIGNATURES_FALLBACK = (
    ("X-Powered-By-Anquanbao", "安全宝"),
    ("Server: yunjiasu", "云加速"),
    ("Server: blockdos.net", "BlockDos"),
    ("Server: cloudflare", "Cloudflare"),
    ("__cfduid=", "Cloudflare"),
    ("Server: huaweicloudwaf", "华为云WAF"),
    ("hwwafsesid=", "华为云WAF"),
    ("Server: imunify360", "Imunify360"),
    ("Server: nsfocus", "绿盟WAF"),
    ("Server: pentawaf", "PentaWaf"),
    ("Server: safe3 web firewall", "Safe3WAF"),
    ("X-Powered-By: Safe3WAF", "Safe3WAF"),
    ("Server: safedog", "安全狗"),
    ("safedog-flow-item=", "安全狗"),
    ("Server: sonicwall", "SonicWALL"),
    ("Server: qianxin-waf", "奇安信WAF"),
    ("WZWS-Ray", "网御WAF"),
    ("X-Powered-By-360WZB", "网御WAF"),
    ("Server: yundun", "云盾WAF"),
    ("X-Cache: YUNDUN", "云盾WAF"),
    ("yd_cookie=", "云盾WAF"),
    ("yunsuo_session=", "云锁"),
)


def run(cmd, cwd=None, timeout=600):
    """执行命令，返回 (rc, stdout_tail, elapsed_s)。不经 shell，避免引号剥离。"""
    t0 = time.time()
    try:
        r = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True,
                           encoding="utf-8", errors="replace", timeout=timeout)
        out = (r.stdout or "") + (("\n[stderr]\n" + r.stderr) if r.stderr else "")
        return r.returncode, out[-4000:], round(time.time() - t0, 1)
    except subprocess.TimeoutExpired as e:
        return 124, "TIMEOUT after %ss" % timeout, round(time.time() - t0, 1)
    except Exception as e:
        return -1, "EXC %s: %s" % (type(e).__name__, e), round(time.time() - t0, 1)


def host_tick(ws, host):
    """每次触目标请求前落 hostctl tick（失败不阻断，记 manifest）。"""
    cmd = [PY, os.path.join(TOOLS, "hostctl.py"), "status", host,
           "--dir", os.path.join(ws, ".hostctl")]
    return run(cmd, timeout=30)


def gated(cmd, ws, audit_name, cwd=None, timeout=300):
    """经 egress 闸执行触目标命令；闸日志落 evidence/。"""
    audit = os.path.join(ws, "evidence", audit_name)
    wrap = [PY, os.path.join(TOOLS, "egress_gate_run.py"),
            "--style", "raw", "--gate-audit", audit, "--", *cmd]
    return run(wrap, cwd=cwd, timeout=timeout)


def read_text(path):
    """读文本产物；缺位返回空串（定档按「指位不足」处理，不抛异常）。"""
    if not path or not os.path.isfile(path):
        return ""
    try:
        with open(path, "r", encoding="utf-8", errors="replace", newline="") as fh:
            return fh.read()
    except OSError:
        return ""


def url_with_port(url, port):
    """把 URL 的端口替换为 port（逐端口画像用）；解析失败原样返回。"""
    try:
        parts = urllib.parse.urlsplit(url)
        host = parts.hostname or ""
        if not host:
            return url
        netloc = "[%s]" % host if ":" in host else host
        netloc += ":%s" % port
        if parts.username:
            auth = parts.username
            if parts.password:
                auth += ":" + parts.password
            netloc = auth + "@" + netloc
        return urllib.parse.urlunsplit(
            (parts.scheme, netloc, parts.path or "/", parts.query, parts.fragment))
    except Exception:
        return url


def header_section(text):
    """取保存响应的头部区（状态行 + 头行，空行之前）；body 类 matcher 不参与判定。"""
    for sep in ("\r\n\r\n", "\n\n"):
        idx = text.find(sep)
        if idx != -1:
            return text[:idx]
    return text


def load_waf_header_signatures(yaml_path=None):
    """实读 waf_detect.yaml，抽出 header 类 regex 子表达式，转成签名表。

    返回 (签名表, 来源说明)。签名表元素为 (子串, 厂商名)，厂商名取所在 fingerprint 的
    `name`；只取 `regex('…', header)`，body matcher 与复合 dsl（含 &&）不取。
    yaml 读不到或解析不出任何 header 条目时回退内置硬编码表，来源说明明确标注回退，
    不谎称「yaml header 类逐条未命中」。
    """
    path = yaml_path or WAF_DETECT_YAML
    fallback = (tuple(WAF_HEADER_SIGNATURES_FALLBACK),
                "使用内置硬编码表，yaml 读取失败（%s）" % path)
    text = read_text(path)
    if not text:
        return fallback

    sigs = []
    current_name = ""
    for raw in text.splitlines():
        line = raw.strip()
        if re.match(r"^-\s+name:\s*", line):
            current_name = re.sub(r"^-\s+name:\s*['\"]?(.*?)['\"]?\s*$", r"\1", line).strip()
            continue
        # 形态： "regex('Server: cloudflare', header)"；允许前后 dsl 列表的引号与逗号。
        for m in re.finditer(r"regex\(\s*['\"]([^'\"]+)['\"]\s*,\s*header\s*\)", line, re.I):
            needle = m.group(1)
            if needle:
                sigs.append((needle, current_name or "yaml-header"))
    if not sigs:
        return fallback
    # 去重保序
    seen = set()
    unique = []
    for sig in sigs:
        key = sig[0].lower()
        if key not in seen:
            seen.add(key)
            unique.append(sig)
    return tuple(unique), "实读 waf_detect.yaml（%s）header 类条目 %d 条" % (path, len(unique))


def collect_waf_artifacts(ws):
    """合并新旧两类产物路径，供 waf-classify 判定。

    新：evidence/recon_bundle/wafw00f_round1..3.txt、resp_head.txt（recon_bundle 自产）；
    旧：evidence/wafw00f_*.txt、evidence/resp_head_*.txt（S0 补充工位产出）。
    返回 (rounds, resp_texts, sources)：rounds 为 (标签, 文本) 列表，resp_texts 同理，
    sources 记录各路径来源，便于 evidence 逐字展示。
    """
    rb = os.path.join(ws, "evidence", "recon_bundle")
    ev = os.path.join(ws, "evidence")
    rounds, resp_texts, sources = [], [], []

    # 新路径：wafw00f_round1..3.txt
    for i in (1, 2, 3):
        path = os.path.join(rb, "wafw00f_round%d.txt" % i)
        if os.path.isfile(path):
            rounds.append(("wafw00f_round%d.txt" % i, read_text(path)))
            sources.append("recon_bundle/wafw00f_round%d.txt" % i)

    # 旧路径：evidence/wafw00f_*.txt（S0 补充工位）
    for path in sorted(glob.glob(os.path.join(ev, "wafw00f_*.txt"))):
        rounds.append((os.path.basename(path), read_text(path)))
        sources.append("evidence/%s" % os.path.basename(path))

    # 新路径：resp_head.txt
    new_resp = os.path.join(rb, "resp_head.txt")
    if os.path.isfile(new_resp):
        resp_texts.append(("resp_head.txt(recon_bundle)", read_text(new_resp)))
        sources.append("recon_bundle/resp_head.txt")

    # 旧路径：evidence/resp_head_*.txt（S0 补充工位）
    for path in sorted(glob.glob(os.path.join(ev, "resp_head_*.txt"))):
        resp_texts.append((os.path.basename(path), read_text(path)))
        sources.append("evidence/%s" % os.path.basename(path))

    return rounds, resp_texts, sources


def register_block_records(ws):
    """读 .hostctl/register.jsonl；返回 (总条数, 拦截类条数)，文件缺失返回 None。"""
    path = os.path.join(ws, ".hostctl", "register.jsonl")
    if not os.path.isfile(path):
        return None
    lines = [ln for ln in read_text(path).splitlines() if ln.strip()]
    blocks = []
    for ln in lines:
        low = ln.lower()
        if any(code in low for code in BLOCK_STATUS_LITERALS) or \
           any(tok in low for tok in BLOCK_TEXT_LITERALS):
            blocks.append(ln)
    return len(lines), len(blocks)


def classify_waf(ws):
    """按 S0-C §3〔T07〕顺序判定三步短路，读产物出三档并落 waf_classification.json。

    步1 产物命中 WAF 身份正则 ⇒ ①；步2 三重证据三项全成立 ⇒ ③；步3 否则 ⇒ ②。
    产物路径兼容 recon_bundle 新路径（wafw00f_round1..3.txt / resp_head.txt）与
    S0 补充工位旧路径（evidence/wafw00f_*.txt / evidence/resp_head_*.txt），合并判定。
    响应头签名表运行时实读 waf_detect.yaml，读取失败才回退内置表并如实标注来源。
    三重证据 = wafw00f 未识别字面 + register 无拦截 + 响应头无安全设备特征。
    nuclei：①禁用 / ②不用 / ③允许（只精确模板、绝不全库扫）。
    """
    rounds, resp_texts, sources = collect_waf_artifacts(ws)
    signatures, sig_source = load_waf_header_signatures()
    evidence = ["响应头签名表来源: %s" % sig_source]

    # 步1：产物命中 WAF 身份正则 ⇒ ①，判定结束（s0-c §3 步1，terms.md:14 ①）
    hit = None
    for name, text in rounds:
        m = WAF_IDENTITY_RE.search(text)
        if m:
            hit = (name, m.group(0))
            evidence.append("%s: 命中 WAF 身份正则 `%s`（产物字面→归①，s0-c §3 步1）"
                            % (name, m.group(0)))
            break

    if hit:
        evidence.append("响应头产物: %s（①已由 wafw00f 身份短路，不依赖本指位）" %
                        ("、".join(name for name, _ in resp_texts) if resp_texts else "缺位"))
        result = {
            "tier": 1,
            "evidence": evidence,
            "nuclei_allowed": False,
            "reason": ("S0-C §3 步1 短路：%s 命中 WAF 身份正则 `%s` ⇒ 落①「确认有 WAF」"
                       "（terms.md:14 ① nuclei 禁用；s0-c §3 档① nuclei 禁用）。"
                       "按原文首条即定档，不再评估三重证据。") % (hit[0], hit[1]),
        }
        return _write_classification(ws, result)

    # 步2：三重证据〔#96〕三项全部成立 ⇒ ③
    # 指位①：wafw00f 产物为「未识别」字面
    e1 = bool(rounds) and all(
        any(lit.lower() in text.lower() for lit in WAF_NOT_IDENTIFIED_LITERALS)
        for _, text in rounds)
    for name, text in rounds:
        low = text.lower()
        if any(lit.lower() in low for lit in WAF_NOT_IDENTIFIED_LITERALS):
            evidence.append("%s: `未识别` 字面（No WAF detected / is not behind any WAF）" % name)
        elif any(code in low for code in BLOCK_STATUS_LITERALS) or \
             any(tok in low for tok in BLOCK_TEXT_LITERALS):
            evidence.append("%s: 命中拦截迹象（403/429/拦截字面）" % name)
        else:
            evidence.append("%s: 无确定结论（s0-c §3 映射表第3行）" % name)
    numbered = [n for n, _ in rounds if n.startswith("wafw00f_round")]
    if not rounds:
        evidence.append("wafw00f_round1..3.txt / evidence/wafw00f_*.txt: 产物全部缺位（取证预算不足）")
    for missing in range(len(numbered) + 1, 4):
        evidence.append("wafw00f_round%d.txt: 缺位（403/429 即停或取证预算不足）" % missing)
    if sources:
        evidence.append("wafw00f/响应头产物来源: %s" % ", ".join(sources))

    # 指位②：.hostctl/register.jsonl 文件存在且无拦截记录
    reg = register_block_records(ws)
    if reg is None:
        e2 = True
        evidence.append("register.jsonl: 文件不存在——light 阶段 hostctl tick（status）不写 register，"
                        "按「无拦截记录」计；S0-C 执行点须以 register 事件即时复核（s0-c §3 末条）")
    else:
        total, blocks = reg
        e2 = blocks == 0
        evidence.append("register.jsonl: 事件=%d 拦截类=%d ⇒ %s" %
                        (total, blocks, "无拦截记录" if e2 else "有拦截记录"))

    # 指位③：响应头无安全设备特征（签名表来自实读 yaml 或如实标注的兜底表）
    header_hits = []
    resp_status_block = False
    for name, resp_text in resp_texts:
        head = header_section(resp_text)
        low_head = head.lower()
        for sig, label in signatures:
            if sig.lower() in low_head:
                header_hits.append("%s: %s(%s)" % (name, sig, label))
        first = head.splitlines()[0] if head.splitlines() else ""
        if any(code in first for code in BLOCK_STATUS_LITERALS):
            resp_status_block = True
    e3 = bool(resp_texts) and not header_hits and not resp_status_block
    if not resp_texts:
        evidence.append("响应头产物（resp_head.txt / resp_head_*.txt）: 缺位（第三指位不足）")
    elif header_hits:
        evidence.append("响应头命中安全设备特征 %s" % ", ".join(header_hits))
    elif resp_status_block:
        evidence.append("响应头状态行含拦截码")
    else:
        evidence.append("响应头无安全设备特征（%s，header 类逐条未命中）" % sig_source)

    if e1 and e2 and e3:
        result = {
            "tier": 3,
            "evidence": evidence,
            "nuclei_allowed": True,
            "reason": ("S0-C §3 步2 短路：三重证据三项全成立——"
                       "①wafw00f 产物为「未识别」字面 ②register.jsonl 无拦截记录 "
                       "③响应头无安全设备特征 ⇒ 落③「确认无 WAF」"
                       "（terms.md:14 ③ 只精确模板、绝不全库扫；nuclei_allowed=true "
                       "仅表示许可，执行仍须即时复核三重证据）。"),
        }
        return _write_classification(ws, result)

    # 步3：否则 ⇒ ②（含「无确定结论」「取证预算不足」「任一指位不足」）
    failed = []
    if not e1:
        failed.append("指位①wafw00f 未识别字面不成立")
    if not e2:
        failed.append("指位②register 有拦截记录")
    if not e3:
        failed.append("指位③响应头有安全设备特征/拦截码或缺位")
    result = {
        "tier": 2,
        "evidence": evidence,
        "nuclei_allowed": False,
        "reason": ("S0-C §3 步3：%s ⇒ 落②「默认疑似」"
                   "（terms.md:14 ② 未识别≠无 WAF，不用 nuclei；s0-c §3 档②须显式声明按保守默认执行）。"
                   "无确定结论/取证预算不足/任一指位不足同归本档。" % "；".join(failed)),
    }
    return _write_classification(ws, result)


def _write_classification(ws, result):
    """落 waf_classification.json 并返回结果字典（只读产物，不出网）。"""
    rb = os.path.join(ws, "evidence", "recon_bundle")
    os.makedirs(rb, exist_ok=True)
    out = os.path.join(rb, "waf_classification.json")
    with open(out, "w", encoding="utf-8") as fh:
        json.dump(result, fh, ensure_ascii=False, indent=2)
        fh.write("\n")
    return result


def cli_waf_classify(ws):
    """waf-classify 子命令：定档 + 落盘 + 人读摘要。"""
    result = classify_waf(ws)
    print("[waf-classify] WAF档=%s  nuclei_allowed=%s" %
          ("①②③"[result["tier"] - 1], str(result["nuclei_allowed"]).lower()))
    print("[waf-classify] reason: %s" % result["reason"])
    for item in result["evidence"]:
        print("  - %s" % item)
    print("[waf-classify] -> %s" %
          os.path.join(ws, "evidence", "recon_bundle", "waf_classification.json"))
    return 0


def build_parser():
    ap = argparse.ArgumentParser(description="侦察工具聚合器（LLM 只传靶标）")
    ap.add_argument("--url", required=True, help="目标 URL（含 scheme）")
    ap.add_argument("--workspace", required=True, help="工作区目录")
    ap.add_argument("--phase", choices=("local", "light", "all"), default="all")
    ap.add_argument("--allow", default="", help="裸 host（触目标阶段必填，用于 hostctl/闸门白名单）")
    ap.add_argument("--egress-tier", default="B2", help="出口档位（默认 B2 池）")
    ap.add_argument("--skip-icp", action="store_true", help="跳过 fetch_icp")
    ap.add_argument("--ports", default="", help="逐端口轻量 HEAD 画像，逗号分隔（如 80,443,8080）")
    return ap


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)

    # 子命令：waf-classify（只读产物、不出网），不与其他必填参数混用
    if argv and argv[0] == "waf-classify":
        sub = argparse.ArgumentParser(
            description="WAF 三档〔T07〕自动定档（读 wafw00f 3 轮 + 响应头，不出网）")
        sub.add_argument("--workspace", required=True, help="工作区目录")
        ns = sub.parse_args(argv[1:])
        return cli_waf_classify(ns.workspace)

    args = build_parser().parse_args(argv)

    ws = args.workspace
    out_dir = os.path.join(ws, "evidence", "recon_bundle")
    os.makedirs(out_dir, exist_ok=True)
    host = args.allow or (args.url.split("://")[-1].split("/")[0].split(":")[0])
    rows = []

    def record(name, phase, cmd, rc, elapsed, note=""):
        rows.append({"name": name, "phase": phase, "cmd": " ".join(shlex.quote(c) for c in cmd),
                     "rc": rc, "elapsed_s": elapsed, "note": note})
        flag = "OK" if rc == 0 else ("SKIP" if rc == 124 else "FAIL")
        print("[%s] %-22s rc=%-4s %.1fs %s" % (flag, name, rc, elapsed, note), flush=True)

    # ---------- 阶段一：零触目标（纯本地，永远安全） ----------
    if args.phase in ("local", "all"):
        local = [
            ("todo_audit", [PY, os.path.join(TOOLS, "todo_audit.py"), ws], "todo_audit_report.txt"),
            ("hostctl_status", [PY, os.path.join(TOOLS, "hostctl.py"), "status", host,
                                "--dir", os.path.join(ws, ".hostctl")], "hostctl_snapshot.md"),
        ]
        for name, cmd, out_name in local:
            rc, out, el = run(cmd, cwd=TOOLS)
            with open(os.path.join(out_dir, out_name), "w", encoding="utf-8") as f:
                f.write(out)
            record(name, "local", cmd, rc, el)

        # endpoint_cluegate（读 evidence 目录）
        # out-prefix 用 recon_bundle 另存，避免覆盖既有产物（cluegate 默认拒绝覆盖）
        cg = [PY, os.path.join(TOOLS, "endpoint_cluegate.py"),
              "--evdir", os.path.join(ws, "evidence"),
              "--out-prefix", os.path.join(out_dir, "cluegate_bundle")]
        rc, out, el = run(cg, cwd=TOOLS)
        with open(os.path.join(out_dir, "endpoint_cluegate_result.txt"), "w", encoding="utf-8") as f:
            f.write(out)
        record("endpoint_cluegate", "local", cg, rc, el)

        # check_tools 用 -o 落报告（rc=1 表示工具链有 FAIL 项，属真实结果非脚本故障）
        ct = [PY, os.path.join(TOOLS, "check_tools.py"),
              "-o", os.path.join(out_dir, "check_tools_report.txt")]
        rc, out, el = run(ct, cwd=TOOLS)
        record("check_tools", "local", ct, rc, el,
               "rc=1=工具链存在FAIL项（真实自检结果），报告已落盘" if rc == 1 else "")

        # nday 更新检查（读 .last_update）
        nday = os.path.join(TOOLS, "nday")
        if os.path.isdir(nday):
            marker = os.path.join(nday, ".last_update")
            note = "marker=%s" % ("present" if os.path.isfile(marker) else "absent")
            record("nday_marker", "local", [nday], 0, 0, note)

    # ---------- 阶段二：轻量触目标（经闸 + 逐次 tick） ----------
    aborted = False
    if args.phase in ("light", "all"):
        if not args.allow:
            print("触目标阶段需要 --allow <裸host>；已跳过", file=sys.stderr)
        else:
            rc, out, el = host_tick(ws, host)
            record("hostctl_tick", "light", ["hostctl.py", "status", host], rc, el)

            def light_step(name, cmd, out_name, note=""):
                """单步：工具缺位跳过 / 每步 tick / 经闸 / stdout 落盘 / 403-429 即停。"""
                if not os.path.isfile(cmd[1]):
                    record(name, "light", cmd, -2, 0, "工具缺位，跳过")
                    return False
                host_tick(ws, host)
                rc, out, el = gated(cmd, ws, "gate_audit_bundle_%s.jsonl" % name,
                                    cwd=os.path.dirname(cmd[1]) or None)
                with open(os.path.join(out_dir, out_name), "w", encoding="utf-8") as f:
                    f.write(out)
                stopped = "403" in out or "429" in out
                record(name, "light", cmd, rc, el,
                       note + (" | 命中403/429 STOP" if stopped else ""))
                return stopped

            # 1) 指纹
            if not aborted:
                aborted = light_step(
                    "run_fingerprint",
                    [PY, os.path.join(TOOLS, "run_fingerprint.py"),
                     "-u", args.url, "--workdir", ws], "fingerprint_result.txt")

            # 2) wafw00f 3 轮（S0-B 规则：每轮经闸 + stdout 落盘；S0-C 读 3 轮产物）
            for round_no in (1, 2, 3):
                if aborted:
                    record("abort_rest", "light", [], 0, 0,
                           "403/429 命中，后续触目标工具跳过（wafw00f 第%d轮起）" % round_no)
                    break
                aborted = light_step(
                    "run_wafw00f_r%d" % round_no,
                    [PY, os.path.join(TOOLS, "run_wafw00f.py"), args.url, host],
                    "wafw00f_round%d.txt" % round_no,
                    "wafw00f 第%d/3轮" % round_no)

            # 3) 响应头原文（http_test.py --include-headers，含 EGRESS 自证）
            if not aborted and os.path.isfile(os.path.join(TOOLS, "http_test.py")):
                header_cmd = [PY, os.path.join(TOOLS, "http_test.py"),
                              "--url", args.url, "--include-headers",
                              "--save-response", os.path.join(out_dir, "resp_head.txt"),
                              "--save-request", os.path.join(out_dir, "req_head.txt"),
                              "--egress-tier", args.egress_tier]
                aborted = light_step("resp_head", header_cmd, "resp_head_result.txt",
                                     "响应头原文+EGRESS自证")

            # 4) js_recon
            if not aborted:
                aborted = light_step(
                    "js_recon",
                    [PY, os.path.join(TOOLS, "js_recon.py"), args.url,
                     "-o", os.path.join(out_dir, "js_recon.json"), "--workspace", ws],
                    "js_recon_result.txt")

            # 5) 逐端口轻量 HEAD（--ports 逗号分隔）
            ports = [p.strip() for p in args.ports.split(",") if p.strip().isdigit()]
            for port in ports:
                if aborted:
                    record("abort_rest", "light", [], 0, 0,
                           "403/429 命中，端口 %s 的 HEAD 跳过" % port)
                    break
                if not os.path.isfile(os.path.join(TOOLS, "http_test.py")):
                    record("port_%s" % port, "light", [], -2, 0, "http_test.py 缺位，跳过")
                    continue
                port_cmd = [PY, os.path.join(TOOLS, "http_test.py"),
                            "--url", url_with_port(args.url, port),
                            "--method", "HEAD", "--include-headers",
                            "--save-response", os.path.join(out_dir, "port_%s.txt" % port),
                            "--egress-tier", args.egress_tier]
                aborted = light_step("port_%s" % port, port_cmd,
                                     "port_%s_result.txt" % port, "轻量 HEAD")

            # fetch_icp（公开源，不算目标请求）
            if not args.skip_icp and os.path.isfile(os.path.join(TOOLS, "fetch_icp.py")):
                domain = host.split(":")[0]
                meta = os.path.join(out_dir, "ncc_meta.json")
                cmd = [PY, os.path.join(TOOLS, "fetch_icp.py"), "--domain", domain, "--meta", meta]
                rc, out, el = run(cmd, cwd=TOOLS, timeout=300)
                with open(os.path.join(out_dir, "fetch_icp_result.txt"), "w", encoding="utf-8") as f:
                    f.write(out)
                record("fetch_icp", "light", cmd, rc, el)

    # ---------- manifest ----------
    ts = dt.datetime.now().astimezone().isoformat()
    lines = ["# recon_bundle manifest", "",
             "- 生成: %s" % ts,
             "- 目标: %s" % args.url,
             "- 工作区: %s" % ws,
             "- 阶段: %s" % args.phase,
             "- 工具数: %d" % len(rows),
             "- 成功: %d / 失败: %d / 跳过: %d" % (
                 sum(1 for r in rows if r["rc"] == 0),
                 sum(1 for r in rows if r["rc"] not in (0, -2, 124)),
                 sum(1 for r in rows if r["rc"] in (-2, 124))),
             "", "| 工具 | 阶段 | rc | 耗时(s) | 命令 | 备注 |",
             "|---|---|---|---|---|---|"]
    for r in rows:
        lines.append("| %s | %s | %s | %s | `%s` | %s |" % (
            r["name"], r["phase"], r["rc"], r["elapsed_s"],
            r["cmd"][:120], r["note"]))
    lines += ["", "## 边界说明", "",
              "本聚合器**不含** dir_probe（目录扫描高 WAF）、PackerFuzzer（递归抓取，单独跑）、",
              "login_bruteforce（高频）、peek-api/browser.mjs（EPERM 不确定）、nmap/masscan。",
              "触目标工具均经 egress_gate_run.py 并逐次 hostctl tick；403/429 即停。",
              "WAF 三档定档另跑 `python recon_bundle.py waf-classify --workspace <WS>`。", ""]
    mf = os.path.join(out_dir, "bundle_manifest.md")
    with open(mf, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))
    print("\nmanifest: %s" % mf)
    return 0


if __name__ == "__main__":
    sys.exit(main())
