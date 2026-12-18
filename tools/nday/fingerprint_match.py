#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""指纹收敛 + Nday 候选定位（公益SRC模式）。

输入 evidence JSON（AI 探测得到）：
{
  "url": "http://target/",
  "title": "页面标题",
  "body": "首页 HTML（可省略）",
  "headers": {"server": "nginx", "x-powered-by": "php/7.4"},   # 小写键
  "favicon_mmh3": 123456789,                                   # 可选
  "static_paths": ["/seeyon/USER-DATA/IMAGES/LOGIN/login.gif"] # 页面关键静态路径/串
}

输出：
- ehole 命中（cms + 证据）
- wappalyzer 命中（轻量 html/headers/url/script 正则）
- nday_candidates（按产品名/别名在 nuclei-templates 里定位匹配模板，供 run_nuclei.py 定向验证）

用法：python fingerprint_match.py <evidence.json> [--dir <nday_dir>] [-o out.json]
"""
import argparse
import glob
import json
import os
import re
import sys

DEFAULT_DIR = os.path.dirname(os.path.abspath(__file__))

# 常见中文/厂商产品 → 英文/识别词（用于模板定位）
ALIASES = {
    "致远": "seeyon", "致远oa": "seeyon",
    "用友": "yonyou", "用友nc": "yonyounc", "ufida": "yonyou",
    "泛微": "weaver", "泛微e-cology": "weaver", "e-cology": "weaver", "ecology": "weaver",
    "蓝凌": "landray", "landrayoa": "landray",
    "通达": "tongda", "通达oa": "tongda",
    "帆软": "finereport", "finereport": "finereport", "帆软报表": "finereport",
    "禅道": "zentao", "zentao": "zentao",
    "若依": "ruoyi", "ruoyi": "ruoyi",
    "大华": "dahua", "dahua": "dahua",
    "海康": "hikvision", "hikvision": "hikvision",
    "海康威视": "hikvision",
    "天融信": "topsec", "topsec": "topsec",
    "深信服": "sangfor", "sangfor": "sangfor",
    "奇安信": "qianxin",
    "安恒": "dbappsecurity", "dbappsecurity": "dbappsecurity",
    "绿盟": "nsfocus", "nsfocus": "nsfocus",
    "启明星辰": "venustech",
    "phpstudy": "phpstudy",
    "wordpress": "wordpress", "wp-": "wordpress",
    "discuz": "discuz", "discuzx": "discuz",
    "phpmyadmin": "phpmyadmin",
    "weblogic": "weblogic", "oracleweblogic": "weblogic",
    "tomcat": "tomcat", "apache-tomcat": "tomcat",
    "jenkins": "jenkins", "jenkinsci": "jenkins",
    "shiro": "shiro", "apache-shiro": "shiro",
    "struts2": "struts2", "struts": "struts2",
    "log4j": "log4j", "log4j2": "log4j",
    "spring": "spring", "springboot": "spring", "spring-boot": "spring",
    "fastjson": "fastjson",
    "nacos": "nacos",
    "redis": "redis",
    "kafka": "kafka",
    "activemq": "activemq",
    "jboss": "jboss",
    "jbossas": "jboss",
    "gitlab": "gitlab",
    "grafana": "grafana",
    "sonarqube": "sonarqube",
    "druid": "druid",
}


def load_kb(nday_dir):
    kb = {"ehole": [], "wapp": {"technologies": {}}}
    fp = os.path.join(nday_dir, "lib", "ehole_finger.json")
    if os.path.isfile(fp):
        try:
            kb["ehole"] = json.loads(open(fp, encoding="utf-8").read()).get("fingerprint", [])
        except Exception:
            kb["ehole"] = []
    wp = os.path.join(nday_dir, "lib", "wappalyzer_technologies.json")
    if os.path.isfile(wp):
        try:
            kb["wapp"] = json.loads(open(wp, encoding="utf-8").read())
        except Exception:
            kb["wapp"] = {"technologies": {}}
    return kb


def match_headers(ev):
    h = ev.get("headers") or {}
    return {str(k).lower(): str(v) for k, v in h.items()}


def match_ehole(kb, ev):
    body = ev.get("body") or ""
    title = ev.get("title") or ""
    headers = match_headers(ev)
    header_blob = " ".join(headers.values())
    fav = ev.get("favicon_mmh3")
    hits = []
    for e in kb["ehole"]:
        loc = e.get("location", "body")
        m = e.get("method", "keyword")
        kws = e.get("keyword") or []
        matched = None
        if m == "faviconhash":
            if fav is not None:
                try:
                    if int(float(kws[0])) == int(fav):
                        matched = "favicon_mmh3=%s" % fav
                except Exception:
                    pass
        elif m == "keyword":
            if loc == "body":
                for k in kws:
                    if isinstance(k, str) and k and k.lower() in body.lower():
                        matched = "body: %s" % k
                        break
            elif loc == "title":
                for k in kws:
                    if isinstance(k, str) and k and k.lower() in title.lower():
                        matched = "title: %s" % k
                        break
            elif loc == "header":
                for k in kws:
                    if isinstance(k, str) and k and k.lower() in header_blob.lower():
                        matched = "header: %s" % k
                        break
        if matched:
            hits.append({"source": "ehole", "product": e.get("cms", "?"),
                         "method": m, "location": loc, "evidence": matched,
                         "kw_len": len(kws[0]) if kws and m != "faviconhash" else 999})
    # 特异性排序：精确 faviconhash 或长关键词优先（泛关键词如 "login" 沉底）
    hits.sort(key=lambda h: -h["kw_len"])
    # 去重（同产品只留首个 = 特异性最高）
    seen, out = set(), []
    for h in hits:
        if h["product"] in seen:
            continue
        seen.add(h["product"])
        h.pop("kw_len", None)
        out.append(h)
    return out


def _safe_regex(p):
    try:
        return re.compile(p, re.IGNORECASE)
    except Exception:
        return None


def match_wapp(kb, ev):
    techs = (kb.get("wapp") or {}).get("technologies", {})
    body = ev.get("body") or ""
    url = ev.get("url") or ""
    headers = match_headers(ev)
    static_blob = " ".join(ev.get("static_paths") or [])
    hits = []
    for name, rules in techs.items():
        if not isinstance(rules, dict):
            continue
        why = []
        for p in rules.get("html") or []:
            rx = _safe_regex(p)
            if rx and rx.search(body):
                why.append("html:" + p[:40])
                break
        if not why:
            for hname, hp in (rules.get("headers") or {}).items():
                if hname.lower() in headers:
                    rx = _safe_regex(str(hp))
                    if rx is None or rx.search(headers[hname.lower()]):
                        why.append("header:%s" % hname)
                        break
        if not why:
            for p in rules.get("url") or []:
                rx = _safe_regex(p)
                if rx and rx.search(url):
                    why.append("url:" + p[:40])
                    break
        if not why:
            for p in rules.get("script") or []:
                rx = _safe_regex(p)
                if rx and rx.search(static_blob):
                    why.append("script:" + p[:40])
                    break
        if why:
            hits.append({"source": "wappalyzer", "product": name,
                         "website": rules.get("website", ""),
                         "implies": rules.get("implies", []),
                         "evidence": why[0]})
    return hits


def tokens_for(product):
    toks = set()
    low = product.lower()
    toks.update(re.findall(r"[a-z0-9]+", low))
    alias = ALIASES.get(low) or ALIASES.get(product)
    if alias:
        toks.add(alias)
        toks.update(re.findall(r"[a-z0-9]+", alias))
    return toks


def locate_templates(nday_dir, products):
    tpl_root = os.path.join(nday_dir, "templates", "nuclei-templates")
    out = []
    if not os.path.isdir(tpl_root):
        return out
    for prod in products:
        toks = tokens_for(prod)
        cands = set()
        for tok in toks:
            if len(tok) < 3:
                continue
            for pat in (os.path.join(tpl_root, "**", "*%s*" % tok),
                        os.path.join(tpl_root, "**", "*%s*.yaml" % tok)):
                for f in glob.glob(pat, recursive=True):
                    if os.path.isfile(f) and f.endswith((".yaml", ".yml")):
                        cands.add(f)
        if cands:
            cands = sorted(cands)
            if len(cands) > 20:
                cands = cands[:20]
            out.append({"product": prod, "template_count": len(cands),
                        "templates": [c.replace(tpl_root, "nuclei-templates").replace("\\", "/") for c in cands]})
    return out


def main():
    ap = argparse.ArgumentParser(description="指纹收敛 + Nday 候选定位")
    ap.add_argument("evidence", help="evidence JSON 文件路径")
    ap.add_argument("--dir", default=DEFAULT_DIR, help="nday 目录（默认 %s）" % DEFAULT_DIR)
    ap.add_argument("-o", "--output", default=None, help="输出 JSON 路径")
    args = ap.parse_args()

    try:
        ev = json.loads(open(args.evidence, encoding="utf-8").read())
    except Exception as e:
        print("evidence 读取失败: %s" % e)
        return 2
    kb = load_kb(args.dir)
    ehole = match_ehole(kb, ev)
    wapp = match_wapp(kb, ev)
    products = [h["product"] for h in ehole] + [h["product"] for h in wapp]
    nday = locate_templates(args.dir, products)
    result = {
        "input": ev.get("url", ""),
        "ehole_matches": ehole,
        "wappalyzer_matches": wapp,
        "nday_candidates": nday,
        "_stats": {"ehole_kb": len(kb["ehole"]),
                   "wapp_kb": len(kb["wapp"].get("technologies", {})),
                   "ehole_hits": len(ehole), "wapp_hits": len(wapp),
                   "nday_candidate_groups": len(nday)},
    }
    text = json.dumps(result, ensure_ascii=False, indent=2)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            f.write(text)
        print("已写入 %s" % args.output)
    else:
        print(text)
    print("\n[STATS] %s" % json.dumps(result["_stats"], ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
