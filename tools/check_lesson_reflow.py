#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""check_lesson_reflow.py — 判据回流机检。

检查 LESSONS-LEARNED.md 里每条标注 [已回流] 的教训，是否真的在
"回流位置"列出的判据文件里能找到对应关键词。标 [未回流] ⇒ FAIL。

用途：把"实测教训必须回写判据文件"从文字纪律变成脚本可判门禁。
用法：python check_lesson_reflow.py <LESSONS-LEARNED.md> [--json]
"""
import argparse
import json
import os
import re
import sys

# 每条教训的回流校验关键词（教训ID → 必须出现在回流文件里的词）
LESSON_CHECKS = {
    "L-001": ["命中", "admin@example.com", "禁止"],
    "L-002": ["OR", "WAF", "拦截"],
    "L-003": ["匿名", "降级", "lead"],
    "L-004": ["follow-redirects", "302"],
    "L-005": ["control", "阴性"],
}


def parse_lessons(path):
    """解析 LESSONS-LEARNED.md，返回 [{id, status, files[]}]。"""
    text = open(path, encoding="utf-8").read()
    lessons = []
    # 按 ## L-xxx 分段
    blocks = re.split(r"\n## (L-\d{3})", text)
    for i in range(1, len(blocks), 2):
        lid = blocks[i]
        body = blocks[i + 1]
        m = re.search(r"\[(已回流|未回流)\]", body)
        status = m.group(1) if m else "未标注"
        # 回流位置：`xxx\WRAPPER.md` 或 `xxx\SKILL-METHOD.md`
        files = re.findall(r"`([^`]+\.(?:md|py))`", body)
        lessons.append({"id": lid, "status": status, "files": files})
    return lessons


def resolve(base, rel):
    """回流文件路径相对 LESSONS 文件所在目录解析。"""
    p = rel.replace("/", os.sep).replace("\\", os.sep)
    if os.path.isabs(p):
        return p
    return os.path.join(base, p)


def check(lessons_path):
    base = os.path.dirname(os.path.abspath(lessons_path))
    lessons = parse_lessons(lessons_path)
    results = []
    all_ok = True
    for L in lessons:
        entry = {"id": L["id"], "status": L["status"], "files": L["files"], "problems": []}
        if L["status"] == "未回流" or L["status"] == "未标注":
            entry["problems"].append("状态=%s，必须回写判据文件并标 [已回流]" % L["status"])
            all_ok = False
        if not L["files"]:
            entry["problems"].append("无回流位置（缺判据文件路径）")
            all_ok = False
        keywords = LESSON_CHECKS.get(L["id"], [])
        for rel in L["files"]:
            fp = resolve(base, rel)
            if not os.path.isfile(fp):
                entry["problems"].append("回流文件不存在: %s" % rel)
                all_ok = False
                continue
            content = open(fp, encoding="utf-8", errors="replace").read()
            for kw in keywords:
                if kw not in content:
                    entry["problems"].append("%s 缺关键词 '%s'" % (rel, kw))
                    all_ok = False
        results.append(entry)
    return all_ok, results


def main():
    ap = argparse.ArgumentParser(description="判据回流机检")
    ap.add_argument("lessons", help="LESSONS-LEARNED.md 路径")
    ap.add_argument("--json", action="store_true", help="JSON 输出")
    args = ap.parse_args()
    ok, results = check(args.lessons)
    if args.json:
        print(json.dumps({"pass": ok, "results": results}, ensure_ascii=False, indent=2))
    else:
        print("== 判据回流机检 ==")
        for r in results:
            status = "OK" if not r["problems"] else "FAIL"
            print("  [%s] %s status=%s files=%d" % (status, r["id"], r["status"], len(r["files"])))
            for p in r["problems"]:
                print("      - %s" % p)
        print("判定: %s" % ("PASS" if ok else "FAIL"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
