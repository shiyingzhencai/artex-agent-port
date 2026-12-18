#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""asset fact → evidence.json 适配层（图编排 writeback → Nday fingerprint_match.py）。

读取 `graph_orch.py asset-facts` 的 JSON 数组（也可直接给 state.json，或含
`facts`/`asset_facts` 数组的对象），把每条含非空 asset 的 fact 转成一个 evidence.json，
字段满足 fingerprint_match.py 的既有输入契约：
    {"url": ..., "title": ..., "body": ..., "headers": {小写键}, "static_paths": [], "favicon_mmh3": null}

url = <base_url> + asset.exposure_path；title = asset.product；
body = asset.banner；headers 从 banner 里的 "Key: value"（分号/换行分隔）解析并小写化键。

用法：
  python fact_to_evidence.py --facts <asset_facts.json> --target <base_url> --outdir <dir>
  python fact_to_evidence.py --state <state.json> --target <base_url> --outdir <dir>
"""
import argparse
import json
import os
import re
import sys

HEADER_RE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9-]*)\s*:\s*(.+?)\s*$")


def parse_headers(banner):
    """从一手 banner 原文解析响应头，键统一小写（fingerprint_match.py 约定）。"""
    headers = {}
    for segment in re.split(r"[;\r\n]+", str(banner or "")):
        match = HEADER_RE.match(segment)
        if match:
            headers[match.group(1).lower()] = match.group(2).strip()
    return headers


def base_url(target):
    text = str(target or "").strip().rstrip("/")
    if not re.match(r"^https?://", text, re.IGNORECASE):
        text = "http://" + text
    return text


def exposure_path(asset):
    path = str(asset.get("exposure_path") or "").strip()
    if not path:
        return "/"
    return path if path.startswith("/") else "/" + path


def load_facts(path):
    """接受 asset-facts 数组、{facts/asset_facts:[...]} 对象，或直接读 state.json。"""
    with open(path, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        for key in ("facts", "asset_facts", "asset-facts"):
            value = data.get(key)
            if isinstance(value, list):
                return value
    raise ValueError("facts JSON 需为数组，或含 facts/asset_facts 数组（也接受 state.json）")


def to_evidence(fact, target):
    """单条 asset fact → evidence.json；asset 缺失/为空时返回 None 由调用方跳过。"""
    if not isinstance(fact, dict):
        return None
    asset = fact.get("asset")
    if not isinstance(asset, dict) or not asset:
        return None
    banner = str(asset.get("banner") or "")
    return {
        "url": base_url(target) + exposure_path(asset),
        "title": str(asset.get("product") or ""),
        "body": banner,
        "headers": parse_headers(banner),
        "static_paths": [],
        "favicon_mmh3": None,
    }


def main(argv=None):
    ap = argparse.ArgumentParser(description="asset fact → evidence.json（Nday 前置适配层）")
    group = ap.add_mutually_exclusive_group(required=True)
    group.add_argument("--facts", help="graph_orch.py asset-facts 的输出 JSON（也可直接给 state.json）")
    group.add_argument("--state", help="state.json 路径，直接从 facts[] 取 asset 非空项")
    ap.add_argument("--target", required=True, help="目标 base_url，如 http://target 或 target:8080")
    ap.add_argument("--outdir", required=True, help="evidence.json 输出目录")
    args = ap.parse_args(argv)

    try:
        facts = load_facts(args.facts or args.state)
        os.makedirs(args.outdir, exist_ok=True)
        written, skipped = [], 0
        for index, fact in enumerate(facts):
            evidence = to_evidence(fact, args.target)
            if evidence is None:
                skipped += 1
                continue
            fact_id = str(fact.get("id") or ("fact-%02d" % (index + 1)))
            safe_id = re.sub(r"[^\w.-]", "_", fact_id) or ("fact-%02d" % (index + 1))
            out_path = os.path.join(args.outdir, safe_id + ".json")
            with open(out_path, "w", encoding="utf-8") as fh:
                json.dump(evidence, fh, ensure_ascii=False, indent=2)
                fh.write("\n")
            written.append({"fact_id": fact_id, "evidence": out_path})
        print(json.dumps({"ok": True, "count": len(written), "skipped": skipped,
                          "outdir": args.outdir, "files": written}, ensure_ascii=False))
        return 0
    except (OSError, ValueError, TypeError, KeyError) as exc:
        print(json.dumps({"ok": False, "reason": "fact_to_evidence_error",
                          "detail": str(exc)}, ensure_ascii=False))
        return 2


if __name__ == "__main__":
    sys.exit(main())
