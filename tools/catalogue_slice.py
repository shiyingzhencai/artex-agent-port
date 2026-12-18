# -*- coding: utf-8 -*-
"""catalogue_slice.py —— 按 dispatch 机械分拣 S2.5 母本为派生切片（不判类、不碰内容）。

用法:
  python catalogue_slice.py <api_catalogue.json> [--all] [--dispatch <类>] [--out <dir>] [--legacy]
    --all       生成母本中出现的全部 dispatch 类切片（每类一个文件）
    --dispatch  只生成指定类（规范类名或原始 dispatch 值均可，自动归一）
    --out       切片输出目录（默认 <母本同目录>/dispatch）
    --legacy    旧格式母本：endpoints[]/unclassified[]，dispatch 字段读 dispatch_label→dispatch_tag→dispatch，
                并按 §4 中文标题别名词表归一（-legacy 母本不带此旗标 = 显式失败，防空跑假绿）
断言: 各切片条目数之和 == 母本条目数（不丢不改）；每切片内 dispatch 归一一致。
读键统一链: catalogue（标准）→ endpoints（legacy）→ records（兜底）；读到 0 条 = 显式失败
（报「无法识别母本格式」，rc=2，杜绝空读假绿）。
"""
import io
import json
import pathlib
import sys
import argparse

# dispatch 词表（v4 定稿）：规范类 = §4 九行（slug 别名）＋ {不测, 未归类} 两个非类型桶。
# school 英文短名（unauth/idor/infoleak/sqli/logic/upload/bruteforce）↔ §4 中文标题互相归一；
# 4.8 Nday / 4.9 兜底（无专属卡）接受：school 无条目 → 该桶不出现、不报错。
CLAZZ = ("unauth", "sqli", "bruteforce", "upload", "infoleak", "idor", "logic", "nday", "other",
         "不测", "未归类")

ALIASES = [
    ("unauth", ["未授权", "认证路径绕过", "unauth", "unauthorized", "4.1"]),
    ("sqli", ["sql注入", "sql 注入", "sqli", "sql injection", "4.2"]),
    ("bruteforce", ["弱口令", "密码爆破", "爆破", "bruteforce", "4.3"]),
    ("upload", ["任意文件上传", "文件上传", "上传", "upload", "4.4"]),
    ("infoleak", ["信息泄露", "信息泄漏", "infoleak", "4.5"]),
    ("idor", ["越权", "idor", "bola", "4.6"]),
    ("logic", ["逻辑", "logic", "4.7"]),
    ("nday", ["nday", "n-day", "组件", "4.8"]),
    ("other", ["无专属卡", "xxe", "任意文件读取", "文件包含", "命令注入", "反序列化", "rce", "4.9"]),
]


def normalize(value):
    """原始 dispatch → 规范类。未知值归「未归类」并记入 unmapped（不丢、可审计）。"""
    v = str(value or "").strip()
    if not v:
        return "未归类"
    if v in CLAZZ:
        return v
    vl = v.lower()
    for clazz, keys in ALIASES:      # 顺序即优先级（other 兜底在后）
        if any(k in vl for k in keys):
            return clazz
    return "未归类"


def dispatch_of(rec, legacy):
    if legacy:
        for k in ("dispatch_label", "dispatch_tag", "dispatch"):
            v = rec.get(k)
            if v:
                return str(v).strip()
        return ""
    return str(rec.get("dispatch") or "").strip()


def record_ix(rec):
    for k in ("key", "id", "path", "url"):
        v = rec.get(k)
        if v:
            return str(v)
    return None


def main():
    ap = argparse.ArgumentParser(description="S2.5 api_catalogue 机械分拣切片（v4：读键统一链＋词表归一＋空读显式失败）")
    ap.add_argument("catalogue", help="api_catalogue.json 路径")
    ap.add_argument("--all", action="store_true", help="生成母本中出现过的全部类切片")
    ap.add_argument("--dispatch", default="", help="只生成指定类（规范类名或原始值，自动归一）")
    ap.add_argument("--out", default="", help="切片输出目录（默认 <母本目录>/dispatch）")
    ap.add_argument("--legacy", action="store_true", help="旧格式母本（endpoints[]/dispatch_label 映射）")
    a = ap.parse_args()
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8")

    src = pathlib.Path(a.catalogue)
    if not src.is_file():
        print("ERROR: 母本不存在：%s" % src, file=sys.stderr)
        return 2
    try:
        data = json.loads(src.read_text(encoding="utf-8"))
    except ValueError as exc:
        print("ERROR: 母本 JSON 解析失败：%s" % exc, file=sys.stderr)
        return 2

    # ---- 读键统一链：catalogue（标准）→ endpoints（legacy）→ records（兜底）；空读显式失败 ----
    fmt = ""
    records = None
    if isinstance(data, list):
        records, fmt = data, "list"
    else:
        for key in ("catalogue", "endpoints", "records"):
            v = data.get(key)
            if isinstance(v, list) and v:
                records, fmt = v, key
                break
    if records is None:
        print("ERROR: ERR: cannot recognize format (catalogue/endpoints/records 均缺失或读到 0 条）；empty-read != success。"
              "文件：%s" % src, file=sys.stderr)
        return 2

    if fmt == "endpoints" and not a.legacy:
        print("ERROR: endpoints[] 母本须用 --legacy（dispatch_label/tag 字段映射），否则整母本误归「未归类」＝假绿。"
              "文件：%s（%d 条）" % (src, len(records)), file=sys.stderr)
        return 2

    # ---- 按 dispatch 分桶（保序；词表归一）----
    buckets = {}
    order = []
    unmapped = []
    for rec in records:
        raw = dispatch_of(rec, a.legacy)
        clazz = normalize(raw)
        if raw and clazz == "未归类" and raw != "未归类":
            unmapped.append(raw)
        if clazz not in buckets:
            buckets[clazz] = []
            order.append(clazz)
        buckets[clazz].append(rec)

    # legacy 母本自证：unclassified[] 视图必须是未归类桶的覆盖（58 条 = endpoints 43 + unclassified 15 重合自证）
    if a.legacy and isinstance(data, dict) and isinstance(data.get("unclassified"), list) and data["unclassified"]:
        classed_keys = {record_ix(r) for r in buckets.get("未归类", [])}
        unc_keys = {record_ix(u) for u in data["unclassified"]}
        uncovered = sorted(k for k in unc_keys if k and k not in classed_keys)
        if uncovered:
            print("ERROR: unclassified[] 视图 %d 条中有 %d 条未被未归类桶覆盖（不丢不改被破坏）：%s"
                  % (len(unc_keys), len(uncovered), "；".join(uncovered[:5])), file=sys.stderr)
            return 2

    # ---- 决定要生成哪些类 ----
    if a.dispatch:
        if not a.all:
            wanted = [normalize(a.dispatch)]
        else:
            ap.error("--dispatch 与 --all 互斥")
    elif a.all:
        wanted = order
    else:
        ap.error("需 --dispatch <类> 或 --all")

    out_dir = pathlib.Path(a.out) if a.out else (src.parent / "dispatch")
    out_dir.mkdir(parents=True, exist_ok=True)

    total_sliced = 0
    for clazz in order:
        if a.dispatch and not a.all and clazz != normalize(a.dispatch):
            continue
        rows = buckets[clazz]
        slice_doc = {
            "meta": {
                "slice_of": str(src.resolve()),
                "source_format": fmt,
                "mode": "legacy" if a.legacy else "standard",
                "filter": "dispatch==" + clazz,
                "count": len(rows),
                "generated_by": "catalogue_slice.py",
                "unmapped_raw": sorted(set(unmapped)),
            },
            "catalogue": rows,
        }
        (out_dir / (clazz + ".json")).write_text(
            json.dumps(slice_doc, ensure_ascii=False, indent=1), encoding="utf-8")
        total_sliced += len(rows)
        print("  [%s] %d 条 → %s" % (clazz, len(rows), clazz + ".json"))

    # 断言：不丢不改（切片总数=母本）、类内 dispatch 归一一致
    assert total_sliced == len(records), "切片总数 %d != 母本 %d（不丢不改被破坏）" % (total_sliced, len(records))
    for clazz in buckets:
        if a.dispatch and not a.all and clazz != normalize(a.dispatch):
            continue
        assert all(normalize(dispatch_of(c, a.legacy)) == clazz for c in buckets[clazz]), "类内 dispatch 不一致: %s" % clazz
    print("OK：切片总数=%d 与母本一致，各类 dispatch 一致（legacy=%s，formats=%s）" % (total_sliced, a.legacy, fmt))
    if unmapped:
        print("WARN: %d 个原始 dispatch 值无法归入词表（已归「未归类」）：%s"
              % (len(set(unmapped)), "；".join(sorted(set(unmapped))[:6])), file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())