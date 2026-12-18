#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Nday 本地库每日维护脚本（公益SRC模式）。

惰性更新：读取 <dir>/.last_update 中的日期，当天已更新则直接跳过；否则执行更新。
更新失败/超时/无网络 -> 保留旧库继续测试，不写 marker（下次运行自动重试），exit 0 不阻塞任务。
下载对网络类异常（URLError/IncompleteRead/超时/连接重置）自动重试 2 次（共 3 次尝试，
间隔 2s/5s 递增）；最终失败语义不变。

路由：
  A 知识库: lib/ehole_finger.json（EHole 指纹+已知漏洞+默认口令）
            lib/wappalyzer_technologies.json（webappanalyzer 27 类目合并）
  B 工具库: bin/nuclei.exe（projectdiscovery/nuclei Windows amd64，固定 v3.11.1）
            templates/nuclei-templates/（nuclei-templates codeload tarball，仅 .yaml/.yml）

用法：python update_nday_lib.py [--dir <nday_dir>] [--force] [--route A|B|all] [--timeout 秒]
网络：A 路由与 templates 走 codeload；nuclei.exe 走 github.com releases（主站可能不可达，失败即保留旧库；
      git 走 openssl 后端在本机不可用），用 urllib（Python 默认 OpenSSL）下载。
"""
import argparse
import datetime
import http.client
import io
import json
import os
import socket
import sys
import tarfile
import time
import urllib.error
import urllib.request
import zipfile

DEFAULT_DIR = os.path.dirname(os.path.abspath(__file__))
UA = {"User-Agent": "Mozilla/5.0"}
NUCLEI_TAG = "v3.11.1"  # 固定版本号（脚本不解析 latest 标签）

EHole_URL = "https://codeload.github.com/EdgeSecurityTeam/EHole/tar.gz/refs/heads/main"
WAPP_URL = "https://codeload.github.com/enthec/webappanalyzer/tar.gz/refs/heads/main"
NUCLEI_EXE_URL = ("https://github.com/projectdiscovery/nuclei/releases/download/%s/"
                  "nuclei_%s_windows_amd64.zip") % (NUCLEI_TAG, NUCLEI_TAG.replace("v", ""))
TEMPLATES_URL = "https://codeload.github.com/projectdiscovery/nuclei-templates/tar.gz/refs/heads/main"


def log(msg):
    print("[update_nday_lib] " + msg)


# 网络类异常：命中即自动重试（共 3 次尝试，间隔 2s/5s 递增）；其余异常保持原语义
# 直接抛出。注：HTTPError 是 URLError 子类，404/403 也会重试 2 次，代价可忽略。
NETWORK_ERRORS = (http.client.IncompleteRead, urllib.error.URLError,
                  socket.timeout, ConnectionResetError)
DL_RETRY_DELAYS = (2, 5)


def dl(url, timeout):
    req = urllib.request.Request(url, headers=UA)
    for attempt in range(1 + len(DL_RETRY_DELAYS)):
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                data = r.read()
            if not data:
                raise IOError("empty response: " + url)
            return data
        except NETWORK_ERRORS as e:
            if attempt >= len(DL_RETRY_DELAYS):
                raise
            delay = DL_RETRY_DELAYS[attempt]
            log("WARN 下载失败(第 %d/3 次尝试): %s %s %s，%ds 后重试" %
                (attempt + 1, url, type(e).__name__, str(e)[:80], delay))
            time.sleep(delay)


def write_marker(nday_dir, today):
    with open(os.path.join(nday_dir, ".last_update"), "w", encoding="utf-8") as f:
        f.write(today + "\n")


def read_marker(nday_dir):
    p = os.path.join(nday_dir, ".last_update")
    if not os.path.isfile(p):
        return None
    with open(p, "r", encoding="utf-8") as f:
        return f.read().strip()


# ── 路由 A：知识库 ─────────────────────────────────────────────────────────
def route_a(nday_dir, timeout):
    ok = True
    lib = os.path.join(nday_dir, "lib")
    os.makedirs(lib, exist_ok=True)
    try:
        # EHole finger.json
        raw = dl(EHole_URL, timeout)
        t = tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz")
        dest = None
        for m in t.getmembers():
            if m.name.endswith("finger.json"):
                data = t.extractfile(m).read()
                dest = os.path.join(lib, "ehole_finger.json")
                with open(dest, "wb") as f:
                    f.write(data)
                break
        if not dest:
            raise IOError("finger.json not found in EHole tarball")
        try:
            json.loads(open(dest, encoding="utf-8").read())
            log("EHole finger.json OK -> %s (%d bytes)" % (dest, os.path.getsize(dest)))
        except Exception:
            raise IOError("ehole_finger.json invalid JSON")
    except Exception as e:
        ok = False
        log("WARN EHole 更新失败: %s %s" % (type(e).__name__, str(e)[:100]))

    try:
        raw = dl(WAPP_URL, timeout)
        t = tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz")
        merged = {}
        root = None
        for m in t.getmembers():
            if m.name.endswith("src/technologies/") and m.isdir():
                root = m.name
                break
        if not root:
            root = None
            for m in t.getmembers():
                if m.name.endswith("src/technologies"):
                    root = m.name
                    break
        prefix = root.rstrip("/") + "/" if root else "src/technologies/"
        n = 0
        for m in t.getmembers():
            if not m.name.startswith(prefix) or not m.name.endswith(".json"):
                continue
            if m.isdir():
                continue
            try:
                d = json.loads(t.extractfile(m).read().decode("utf-8", "replace"))
            except Exception:
                continue
            if isinstance(d, dict):
                merged.update(d)
                n += 1
        if n < 10:
            raise IOError("only %d category files merged" % n)
        out = os.path.join(lib, "wappalyzer_technologies.json")
        with open(out, "w", encoding="utf-8") as f:
            json.dump({"technologies": merged,
                       "_meta": {"source": "enthec/webappanalyzer",
                                 "updated": datetime.date.today().isoformat(),
                                 "categories": n}}, f, ensure_ascii=False)
        log("Wappalyzer 合并 OK -> %s (%d techs / %d files)" % (out, len(merged), n))
    except Exception as e:
        ok = False
        log("WARN Wappalyzer 更新失败: %s %s" % (type(e).__name__, str(e)[:100]))
    return ok


# ── 路由 B：工具库 ─────────────────────────────────────────────────────────
def route_b(nday_dir, timeout):
    ok = True
    bin_dir = os.path.join(nday_dir, "bin")
    tpl_dir = os.path.join(nday_dir, "templates", "nuclei-templates")
    os.makedirs(bin_dir, exist_ok=True)

    # nuclei.exe
    try:
        exe_path = os.path.join(bin_dir, "nuclei.exe")
        zip_path = os.path.join(bin_dir, "nuclei_tmp.zip")
        data = dl(NUCLEI_EXE_URL, timeout)
        with open(zip_path, "wb") as f:
            f.write(data)
        z = zipfile.ZipFile(zip_path)
        got = False
        for name in z.namelist():
            if name.endswith("nuclei.exe"):
                with open(exe_path, "wb") as f:
                    f.write(z.read(name))
                got = True
                break
        os.remove(zip_path)
        if not got:
            raise IOError("nuclei.exe not in zip")
        log("nuclei.exe OK -> %s (%d bytes)" % (exe_path, os.path.getsize(exe_path)))
    except Exception as e:
        ok = False
        log("WARN nuclei.exe 更新失败: %s %s" % (type(e).__name__, str(e)[:100]))

    # nuclei-templates
    try:
        raw = dl(TEMPLATES_URL, timeout)
        t = tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz")
        members = [m for m in t.getmembers() if m.isfile() and (m.name.endswith(".yaml") or m.name.endswith(".yml"))]
        base = members[0].name.split("/", 1)[0] if members else "nuclei-templates-main"
        os.makedirs(tpl_dir, exist_ok=True)
        written = 0
        for m in members:
            rel = m.name.split("/", 1)[1] if "/" in m.name else m.name
            rel = rel.replace("\\", os.sep)
            target = os.path.join(tpl_dir, rel)
            os.makedirs(os.path.dirname(target), exist_ok=True)
            with open(target, "wb") as f:
                f.write(t.extractfile(m).read())
            written += 1
        log("nuclei-templates OK -> %s (%d yaml)" % (tpl_dir, written))
    except Exception as e:
        ok = False
        log("WARN nuclei-templates 更新失败: %s %s" % (type(e).__name__, str(e)[:100]))
    return ok


def main():
    ap = argparse.ArgumentParser(description="Nday 本地库每日维护（惰性更新，失败不阻塞）")
    ap.add_argument("--dir", default=DEFAULT_DIR, help="nday 目录（默认 %s）" % DEFAULT_DIR)
    ap.add_argument("--force", action="store_true", help="忽略 marker 强制更新")
    ap.add_argument("--route", choices=["A", "B", "all"], default="all", help="更新范围（默认 all）")
    ap.add_argument("--timeout", type=int, default=120, help="每项下载超时秒数（默认 120）")
    args = ap.parse_args()

    nday_dir = args.dir
    today = datetime.date.today().isoformat()
    if not args.force:
        m = read_marker(nday_dir)
        if m == today:
            log("库已是最新（%s），跳过更新" % m)
            return 0
        log("上次更新 %s，需要更新" % (m or "从未更新"))

    results = {}
    if args.route in ("A", "all"):
        results["A"] = route_a(nday_dir, args.timeout)
    if args.route in ("B", "all"):
        results["B"] = route_b(nday_dir, args.timeout)

    requested = ["A"] if args.route == "A" else (["B"] if args.route == "B" else ["A", "B"])
    if all(results.get(r) for r in requested):
        write_marker(nday_dir, today)
        log("全部更新成功，marker -> %s" % today)
    else:
        log("部分更新失败（%s），不写 marker，下次运行自动重试；旧库继续可用。" %
            {k: ("OK" if v else "FAIL") for k, v in results.items()})
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as e:
        log("致命错误（忽略，不阻塞）: %s %s" % (type(e).__name__, str(e)[:120]))
        sys.exit(0)
