# -*- coding: utf-8 -*-
"""graph_orch.py 自测：frontier 过滤、claim 双进程 CAS、越权写回、
终态+fact+trigger、批量≤4+去重、drain-triggers、状态机、status 统计、原子写、
PLANNER-SKILL 关键词；新增 claim-batch 并发/原子性、reap 超时回收、
AUTO-LOOP/DISPATCH-TEMPLATE 关键词；新增 asset fact 留存/asset-facts/下游适配全链夹具；
新增诊断字段夹具（evidence_tier/failure_class 合法落盘、非法坏值硬拒、诊断文档关键词）。只写 %TEMP%，只读工作区里的脚本与文档。
"""
import datetime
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

_SCRIPT_DIR = pathlib.Path(__file__).resolve().parent
# 打包布局可整体搬运：<pkg>/tools/ + <pkg>/artex-port/chain/graph；否则按原工作区布局。
if (_SCRIPT_DIR.parent / "artex-port" / "chain" / "graph" / "PLANNER-SKILL.md").is_file() \
        and (_SCRIPT_DIR / "graph_orch.py").is_file():
    WS = _SCRIPT_DIR.parent
    GO = _SCRIPT_DIR / "graph_orch.py"
    NDAY = _SCRIPT_DIR / "nday"
    GRAPH = (_SCRIPT_DIR.parent / "artex-port" / "chain" / "graph")
    SCHEMA = GRAPH.parent / "FINDINGS-SCHEMA.md"
else:
    WS = _SCRIPT_DIR.parent
    GO = _SCRIPT_DIR / "graph_orch.py"
    NDAY = _SCRIPT_DIR / "nday"
    GRAPH = _SCRIPT_DIR.parent / "artex-port" / "chain" / "graph"
    SCHEMA = GRAPH.parent / "FINDINGS-SCHEMA.md"
F2E = NDAY / "fact_to_evidence.py"
FM = NDAY / "fingerprint_match.py"
TMP = pathlib.Path(tempfile.mkdtemp(prefix="selftest_graph_orch_"))

RESULTS = []
FAILS = 0


def must(name, ok, detail=""):
    global FAILS
    if not ok:
        FAILS += 1
    RESULTS.append((name, bool(ok), detail))
    print(("  PASS  " if ok else "  FAIL  ") + name + (" | " + str(detail) if detail else ""))
    return ok


def cli(*args, timeout=30):
    return subprocess.run([sys.executable, str(GO)] + [str(a) for a in args],
                          capture_output=True, text=True, encoding="utf-8",
                          errors="replace", cwd=str(WS), timeout=timeout)


def pycli(script, *args, timeout=30):
    return subprocess.run([sys.executable, str(script)] + [str(a) for a in args],
                          capture_output=True, text=True, encoding="utf-8",
                          errors="replace", cwd=str(WS), timeout=timeout)


def jout(cp):
    try:
        return json.loads(cp.stdout.strip())
    except ValueError:
        return None


def mkstate(name, intents=None, goals=None, facts=None, triggers=None,
            findings=None):
    path = TMP / name
    data = {"intents": intents or [], "goals": goals or [], "facts": facts or [],
            "triggers": triggers or []}
    if findings is not None:
        data["findings"] = findings
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    return path


def mkjson(name, obj):
    path = TMP / name
    path.write_text(json.dumps(obj, ensure_ascii=False), encoding="utf-8")
    return path


def intent(i, state="open", **extra):
    d = {"id": i, "summary": "方向 " + i, "state": state, "priority": 0,
         "payload": {}, "goal_id": "G-001", "created_at": "2026-12-15T00:00:00+08:00"}
    d.update(extra)
    return d


def read_state(path):
    return json.loads(pathlib.Path(path).read_text(encoding="utf-8"))


print("graph_orch selftest — TMP=%s" % TMP)

# ---------------------------------------------------------------- 1 frontier
s1 = mkstate("f1.json", [intent("I-001"), intent("I-002", "running"),
                         intent("I-003", "done"), intent("I-004", priority=7)])
r1 = jout(cli("frontier", "--state", s1))
must("1 frontier 只列 open 且按 priority/id 排序",
     [x["id"] for x in r1["intents"]] == ["I-004", "I-001"],
     "rc=%s ids=%s" % (r1 is not None, [x["id"] for x in r1.get("intents", [])]))

# ---------------------------------------------------------------- 2 claim CAS 两进程
s2 = mkstate("f2.json", [intent("I-001")])
p1 = subprocess.Popen([sys.executable, str(GO), "claim", "--state", str(s2),
                       "--id", "I-001", "--worker", "W-A"],
                      stdout=subprocess.PIPE, stderr=subprocess.PIPE)
p2 = subprocess.Popen([sys.executable, str(GO), "claim", "--state", str(s2),
                       "--id", "I-001", "--worker", "W-B"],
                      stdout=subprocess.PIPE, stderr=subprocess.PIPE)
o1, _ = p1.communicate(timeout=30)
o2, _ = p2.communicate(timeout=30)
ok1, ok2 = p1.returncode == 0, p2.returncode == 0
st2 = read_state(s2)
winner = "W-A" if ok1 else "W-B"
must("2 claim 双进程 CAS 仅一个成功",
     ok1 != ok2 and st2["intents"][0]["state"] == "running"
     and st2["intents"][0]["owner"] == winner and st2["intents"][0].get("claim_at"),
     "rc=(%d,%d) owner=%s" % (p1.returncode, p2.returncode, st2["intents"][0].get("owner")))

# ---------------------------------------------------------------- 3 非 owner 写回被拒
s3 = mkstate("f3.json", [intent("I-001")])
cli("claim", "--state", s3, "--id", "I-001", "--worker", "W-owner")
r3 = cli("writeback", "--state", s3, "--id", "I-001", "--worker", "W-other",
         "--state-to", "done", "--fact", mkjson("f3_fact.json", {"summary": "越权"}))
j3 = jout(r3)
st3 = read_state(s3)
must("3 非 owner 写回被拒且状态不变",
     r3.returncode != 0 and j3.get("reason") == "owner_mismatch"
     and st3["intents"][0]["state"] == "running" and not st3["facts"],
     "rc=%d reason=%s" % (r3.returncode, j3.get("reason")))

# ---------------------------------------------------------------- 4 writeback 终态+fact+trigger
s4 = mkstate("f4.json", [intent("I-001", summary="测试某接口")])
cli("claim", "--state", s4, "--id", "I-001", "--worker", "W-1")
r4 = jout(cli("writeback", "--state", s4, "--id", "I-001", "--worker", "W-1",
              "--state-to", "done",
              "--fact", mkjson("f4_fact.json", {"summary": "发现端点", "evidence": "e"}),
              "--finding", mkjson("f4_find.json", {"type": "auth", "status": "lead"}),
              "--triggers", mkjson("f4_tr.json", [{"kind": "hint", "ref": "h1"}])))
st4 = read_state(s4)
kinds = [t["kind"] for t in st4["triggers"]]
must("4 writeback 写终态 + fact + finding + trigger",
     r4.get("ok") and st4["intents"][0]["state"] == "done"
     and len(st4["facts"]) == 1 and st4["facts"][0]["intent_id"] == "I-001"
     and len(st4["findings"]) == 1
     and kinds.count("done") == 1 and "finding" in kinds and "hint" in kinds,
     "state=%s facts=%d findings=%d kinds=%s" %
     (st4["intents"][0]["state"], len(st4["facts"]), len(st4["findings"]), kinds))

# ---------------------------------------------------------------- 5 add-intents ≤4 + 去重
s5 = mkstate("f5.json", [intent("I-001", summary="枚举/test接口")])
r5a = cli("add-intents", "--state", s5,
          "--from", mkjson("f5_five.json", {"intents": [{"summary": "新方向%d" % i} for i in range(5)]}))
j5a = jout(r5a)
r5b = jout(cli("add-intents", "--state", s5,
               "--from", mkjson("f5_dedup.json", {"intents": [
                   {"summary": "枚举-test-接口"},                 # 与 I-001 相似
                   {"summary": "从上传链打穿RCE"},                # 新
                   {"summary": "从上传链打穿 RCE！"},             # 与上一批内相似
               ]})))
st5 = read_state(s5)
must("5 add-intents 批量≤4 且去重",
     r5a.returncode != 0 and j5a.get("reason") == "batch_too_large"
     and r5b.get("ok") and r5b.get("skipped") == 2
     and len(st5["intents"]) == 2
     and st5["intents"][1]["state"] == "open" and st5["intents"][1]["id"] == "I-002",
     "over_rc=%d added=%s total=%d" % (r5a.returncode, r5b.get("added"), len(st5["intents"])))

# ---------------------------------------------------------------- 6 drain-triggers
s6 = mkstate("f6.json", triggers=[{"kind": "done", "ref": "I-001", "ts": "t1"},
                                  {"kind": "finding", "ref": "FND-001", "ts": "t2"}])
d6 = jout(cli("drain-triggers", "--state", s6))
d6b = jout(cli("drain-triggers", "--state", s6))
st6 = read_state(s6)
must("6 drain-triggers 读后清空",
     d6.get("count") == 2 and len(d6.get("triggers", [])) == 2
     and d6b.get("count") == 0 and st6["triggers"] == [],
     "first=%s second=%s" % (d6.get("count"), d6b.get("count")))

# ---------------------------------------------------------------- 7 状态机转换合法
s7 = mkstate("f7.json", [intent("I-001"), intent("I-002", "running", owner="W-1")])
bad1 = jout(cli("writeback", "--state", s7, "--id", "I-001", "--worker", "W-1",
                "--state-to", "done"))                       # open 直接写回
bad2 = jout(cli("claim", "--state", s7, "--id", "I-002", "--worker", "W-2"))  # running 再 claim
bad3 = cli("writeback", "--state", s7, "--id", "I-002", "--worker", "W-1",
           "--state-to", "paused")                            # 非终态枚举
r7 = cli("writeback", "--state", s7, "--id", "I-002", "--worker", "W-1",
         "--state-to", "exhausted")                           # 合法 running -> exhausted
st7 = read_state(s7)
must("7 状态机：open→running→终态合法，越级/重复/非法态拒绝",
     bad1.get("reason") == "bad_transition" and bad2.get("reason") == "claim_conflict"
     and bad3.returncode != 0 and r7.returncode == 0
     and st7["intents"][0]["state"] == "open"
     and st7["intents"][1]["state"] == "exhausted",
     "bad=(%s,%s,%d) final=%s" %
     (bad1.get("reason"), bad2.get("reason"), bad3.returncode, st7["intents"][1]["state"]))

# ---------------------------------------------------------------- 8 status 统计
s8 = mkstate("f8.json",
             [intent("I-1"), intent("I-2"), intent("I-3", "running"), intent("I-4", "done")],
             [{"id": "G-1", "text": "目标", "state": "open", "evidence_id": ""},
              {"id": "G-2", "text": "目标", "state": "met", "evidence_id": "FND-1"}],
             [{"id": "F-1"}, {"id": "F-2"}],
             [{"kind": "done"}, {"kind": "finding"}, {"kind": "hint"}])
st8 = jout(cli("status", "--state", s8))
must("8 status 统计正确",
     st8["intents"]["total"] == 4 and st8["intents"]["open"] == 2
     and st8["intents"]["running"] == 1 and st8["intents"]["by_state"]["done"] == 1
     and st8["goals"]["open"] == 1 and st8["goals"]["met"] == 1
     and st8["facts"]["total"] == 2 and st8["triggers"]["total"] == 3
     and st8["triggers"]["by_kind"]["finding"] == 1,
     "intents=%s goals=%s facts=%s" % (st8["intents"], st8["goals"], st8["facts"]))

# ---------------------------------------------------------------- 9 原子写不留半文件
spec = importlib.util.spec_from_file_location("graph_orch", str(GO))
gmod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gmod)
s9 = mkstate("f9.json", [intent("I-001")])
original = pathlib.Path(s9).read_bytes()
real_replace = gmod.os.replace

def explode(*_a, **_kw):
    raise OSError("simulated interrupt before os.replace")

gmod.os.replace = explode
try:
    gmod.atomic_write_json(s9, {"intents": [], "goals": [], "facts": [], "triggers": []})
except OSError:
    pass
finally:
    gmod.os.replace = real_replace
after = pathlib.Path(s9).read_bytes()
leftovers = list(TMP.glob("f9.json.*.tmp"))
gmod.atomic_write_json(s9, {"intents": [intent("I-002")], "goals": [],
                            "facts": [], "triggers": []})
must("9 原子写：中断原文件不变、无 .tmp 残留、正常写后 JSON 完整",
     after == original and not leftovers
     and read_state(s9)["intents"][0]["id"] == "I-002"
     and not list(TMP.glob("f9.json.*.tmp")),
     "unchanged=%s leftovers=%d" % (after == original, len(leftovers)))

# ---------------------------------------------------------------- 10 PLANNER-SKILL 关键词
skill_text = (GRAPH / "PLANNER-SKILL.md").read_text(encoding="utf-8")
keywords = ["硬底线", "最多 4", "否定", "复核一次", "唯一意图生成者", "add-intents"]
missing = [k for k in keywords if k not in skill_text]
must("10 PLANNER-SKILL 含硬底线/≤4/否定复核关键词",
     not missing and "planner.go:303" in skill_text and "planner.go:312" in skill_text,
     "missing=%s" % missing)

def iso_ago(seconds):
    return (datetime.datetime.now().astimezone()
            - datetime.timedelta(seconds=seconds)).isoformat(timespec="seconds")


# ---------------------------------------------------------------- 11 claim-batch 三人三条
s11 = mkstate("cb1.json", [intent("I-001", priority=5), intent("I-002"),
                           intent("I-003"), intent("I-004")])
j11 = jout(cli("claim-batch", "--state", s11, "--worker", "W", "--limit", 3))
st11 = read_state(s11)
ids11 = [x["id"] for x in j11["claimed"]]
owners11 = [x["owner"] for x in j11["claimed"]]
must("11 claim-batch 一次领3条不同意图/3 worker 各得一个",
     j11.get("ok") and j11.get("count") == 3 and ids11 == ["I-001", "I-002", "I-003"]
     and len(set(ids11)) == 3 and owners11 == ["W-1", "W-2", "W-3"]
     and all(x["state"] == "running" and x.get("claim_at") for x in j11["claimed"])
     and sum(1 for it in st11["intents"] if it["state"] == "running") == 3
     and st11["intents"][3]["state"] == "open",
     "ids=%s owners=%s" % (ids11, owners11))

s11b = mkstate("cb1b.json", [intent("I-001"), intent("I-002"), intent("I-003")])
j11b = jout(cli("claim-batch", "--state", s11b, "--worker", "POOL", "--limit", 3,
                "--workers", "W-A,W-B,W-C"))
must("11b claim-batch --workers 显式一人一条",
     [x["owner"] for x in j11b["claimed"]] == ["W-A", "W-B", "W-C"]
     and j11b.get("count") == 3,
     "owners=%s" % [x["owner"] for x in j11b["claimed"]])

# ---------------------------------------------------------------- 12 claim-batch 双进程原子性
s12 = mkstate("cb2.json", [intent("I-%03d" % i) for i in range(1, 5)])
p11 = subprocess.Popen([sys.executable, str(GO), "claim-batch", "--state", str(s12),
                        "--worker", "A", "--limit", "2"],
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE)
p12 = subprocess.Popen([sys.executable, str(GO), "claim-batch", "--state", str(s12),
                        "--worker", "B", "--limit", "2"],
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE)
oa, _ = p11.communicate(timeout=30)
ob, _ = p12.communicate(timeout=30)
ca, cb = json.loads(oa), json.loads(ob)
ida = [x["id"] for x in ca["claimed"]]
idb = [x["id"] for x in cb["claimed"]]
st12 = read_state(s12)
must("12 claim-batch 双进程同时 batch claim 无重复",
     p11.returncode == 0 and p12.returncode == 0
     and len(ida) == 2 and len(idb) == 2
     and not (set(ida) & set(idb)) and len(set(ida + idb)) == 4
     and sum(1 for it in st12["intents"] if it["state"] == "running") == 4,
     "rc=(%d,%d) A=%s B=%s" % (p11.returncode, p12.returncode, ida, idb))

# ---------------------------------------------------------------- 13 三 worker 并行 claim 不同意图
s13 = mkstate("cb3.json", [intent("I-001"), intent("I-002"), intent("I-003")])
wprocs = [subprocess.Popen([sys.executable, str(GO), "claim", "--state", str(s13),
                            "--id", "I-%03d" % i, "--worker", "W%d" % i],
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE)
          for i in (1, 2, 3)]
for p in wprocs:
    p.communicate(timeout=30)
st13 = read_state(s13)
must("13 三 worker 并行 claim 三个不同意图各自成功",
     all(p.returncode == 0 for p in wprocs)
     and all(it["state"] == "running" for it in st13["intents"])
     and [it["owner"] for it in st13["intents"]] == ["W1", "W2", "W3"]
     and all(it.get("claim_at") for it in st13["intents"]),
     "rc=%s owners=%s" % ([p.returncode for p in wprocs],
                          [it["owner"] for it in st13["intents"]]))

# ---------------------------------------------------------------- 14 reap 超时 running 归还 open
s14 = mkstate("rp1.json", [
    intent("I-old", "running", owner="W-crash", claim_at=iso_ago(7200)),
    intent("I-fresh", "running", owner="W-live", claim_at=iso_ago(10)),
    intent("I-open"),
    intent("I-done", "done", owner="W-x", claim_at=iso_ago(7200)),
])
j14 = jout(cli("reap", "--state", s14, "--older-than", 3600))
st14 = read_state(s14)
by14 = {it["id"]: it for it in st14["intents"]}
must("14 reap 把超时 running 归还 open 并清 owner/claim_at",
     j14.get("ok") and j14.get("count") == 1 and j14.get("reaped") == ["I-old"]
     and by14["I-old"]["state"] == "open"
     and "owner" not in by14["I-old"] and "claim_at" not in by14["I-old"]
     and by14["I-fresh"]["state"] == "running" and by14["I-fresh"]["owner"] == "W-live"
     and by14["I-done"]["state"] == "done" and by14["I-open"]["state"] == "open",
     "reaped=%s old=%s fresh=%s" % (j14.get("reaped"), by14["I-old"]["state"],
                                    by14["I-fresh"]["state"]))

# ---------------------------------------------------------------- 15 reap 不动未超时 running
s15 = mkstate("rp2.json", [intent("I-1", "running", owner="W1", claim_at=iso_ago(60)),
                           intent("I-2", "running", owner="W2", claim_at=iso_ago(120))])
j15 = jout(cli("reap", "--state", s15, "--older-than", 3600))
st15 = read_state(s15)
must("15 reap 不动未超时的 running",
     j15.get("ok") and j15.get("count") == 0 and j15.get("reaped") == []
     and all(it["state"] == "running" and it.get("claim_at") for it in st15["intents"])
     and [it["owner"] for it in st15["intents"]] == ["W1", "W2"],
     "count=%s" % j15.get("count"))

# ---------------------------------------------------------------- 16 循环/派单文档关键指令
loop_text = (GRAPH / "AUTO-LOOP.md").read_text(encoding="utf-8")
dispatch_text = (GRAPH / "DISPATCH-TEMPLATE.md").read_text(encoding="utf-8")
loop_kw = ["≤4", "硬底线", "并发3", "writeback", "drain-triggers",
           "claim-batch", "reap", "终止条件"]
dispatch_kw = ["payload", "EGRESS", "writeback", "终态", "不越界", "不改主账", "--state"]
miss_loop = [k for k in loop_kw if k not in loop_text]
miss_dispatch = [k for k in dispatch_kw if k not in dispatch_text]
must("16 AUTO-LOOP/DISPATCH-TEMPLATE 含≤4/硬底线/并发3/writeback 等关键指令",
     not miss_loop and not miss_dispatch,
     "miss_loop=%s miss_dispatch=%s" % (miss_loop, miss_dispatch))

# ---------------------------------------------------------------- 17 高并发 claim-batch 撞单压测
s17 = mkstate("cb4.json", [intent("I-%03d" % i) for i in range(1, 5)])
stress = [subprocess.Popen([sys.executable, str(GO), "claim-batch", "--state", str(s17),
                            "--worker", "P%d" % i, "--limit", "1"],
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE)
          for i in range(8)]
claimed17 = []
for p in stress:
    out, _ = p.communicate(timeout=30)
    claimed17.extend(x["id"] for x in json.loads(out)["claimed"])
st17 = read_state(s17)
must("17 8 进程并发 claim-batch(limit=1) 抢 4 条无重复",
     all(p.returncode == 0 for p in stress)
     and len(claimed17) == 4 and len(set(claimed17)) == 4
     and all(it["state"] == "running" for it in st17["intents"]),
     "claimed=%s" % claimed17)

# ---------------------------------------------------------------- 18 writeback 带 asset 原样落盘
asset18 = {"product": "ExampleCMS", "version": "2.x",
           "banner": "Server: nginx/1.15.11; X-Powered-By: PHP/7.4.33",
           "exposure_path": "/", "evidence_refs": ["evidence/xxx_resp.txt:L12"],
           "egress_ref": "evidence/egress.jsonl:L3"}
s18 = mkstate("af1.json", [intent("I-001", summary="确认资产指纹")])
cli("claim", "--state", s18, "--id", "I-001", "--worker", "W-af")
r18 = jout(cli("writeback", "--state", s18, "--id", "I-001", "--worker", "W-af",
               "--state-to", "done",
               "--fact", mkjson("af1_fact.json", {"summary": "资产确认", "evidence": "一手响应",
                                                  "asset": asset18})))
st18 = read_state(s18)
f18 = st18["facts"][0] if st18["facts"] else {}
must("18 writeback 带 asset 完整对象原样落盘（不强制字段）",
     r18.get("ok") and r18.get("asset_warnings") == [] and len(st18["facts"]) == 1
     and f18.get("asset") == asset18
     and all(k in f18 for k in ("id", "intent_id", "summary", "evidence")),
     "warnings=%s asset=%s" % (r18.get("asset_warnings"), f18.get("asset")))

# ---------------------------------------------------------------- 19 无 asset 向后兼容
s19 = mkstate("af2.json", [intent("I-002", summary="旧夹具无 asset")])
cli("claim", "--state", s19, "--id", "I-002", "--worker", "W-af")
r19 = jout(cli("writeback", "--state", s19, "--id", "I-002", "--worker", "W-af",
               "--state-to", "done",
               "--fact", mkjson("af2_fact.json", {"summary": "旧事实", "evidence": "e"})))
f19 = read_state(s19)["facts"][0]
s19b = mkstate("af2b.json", [intent("I-003", summary="缺省摘要")])
cli("claim", "--state", s19b, "--id", "I-003", "--worker", "W-af")
jout(cli("writeback", "--state", s19b, "--id", "I-003", "--worker", "W-af",
         "--state-to", "done", "--fact", mkjson("af2b_fact.json", {})))
f19b = read_state(s19b)["facts"][0]
must("19 writeback 无 asset 旧字段/setdefault 宽松默认照常",
     r19.get("ok") and r19.get("asset_warnings") == [] and "asset" not in f19
     and f19.get("id") == "F-001" and f19.get("intent_id") == "I-002"
     and f19.get("summary") == "旧事实" and f19.get("evidence") == "e"
     and "asset" not in f19b and f19b.get("summary") == "缺省摘要"
     and f19b.get("evidence") == "" and f19b.get("id") == "F-001",
     "f19=%s f19b=%s" % (f19, f19b))

# ---------------------------------------------------------------- 20 asset-facts 只列非空 asset
s20 = mkstate("af3.json", facts=[
    {"id": "F-001", "summary": "有asset", "intent_id": "I-001", "asset": asset18},
    {"id": "F-002", "summary": "空asset", "intent_id": "I-002", "asset": {}},
    {"id": "F-003", "summary": "null asset", "intent_id": "I-003", "asset": None},
    {"id": "F-004", "summary": "无asset", "intent_id": "I-004"},
    {"id": "F-005", "summary": "非对象asset", "intent_id": "I-005", "asset": "x"}])
af20 = TMP / "asset_facts.json"
r20 = jout(cli("asset-facts", "--state", s20, "--out", af20))
rows20 = json.loads(af20.read_text(encoding="utf-8"))
rows20_stdout = jout(cli("asset-facts", "--state", s20))
must("20 asset-facts 只列非空 asset 且每项含 id/summary/asset/intent_id",
     r20.get("ok") and r20.get("count") == 1 and len(rows20) == 1
     and rows20[0] == {"id": "F-001", "summary": "有asset", "asset": asset18,
                       "intent_id": "I-001"}
     and isinstance(rows20_stdout, list) and len(rows20_stdout) == 1,
     "out=%s stdout=%s" % (r20, rows20_stdout))

# ---------------------------------------------------------------- 21 product 缺证据只 warn 不拒
s21 = mkstate("af4.json", [intent("I-006")])
cli("claim", "--state", s21, "--id", "I-006", "--worker", "W-af")
cp21 = cli("writeback", "--state", s21, "--id", "I-006", "--worker", "W-af",
           "--state-to", "done",
           "--fact", mkjson("af4_fact.json", {"summary": "缺一手证据",
                                              "asset": {"product": "ExampleCMS", "version": "2.x"}}))
j21 = jout(cp21)
st21 = read_state(s21)
s21b = mkstate("af4b.json", [intent("I-007")])
cli("claim", "--state", s21b, "--id", "I-007", "--worker", "W-af")
cp21b = cli("writeback", "--state", s21b, "--id", "I-007", "--worker", "W-af",
            "--state-to", "done",
            "--fact", mkjson("af4b_fact.json", {"asset": {"product": "未识别到指纹"}}))
j21b = jout(cp21b)
must("21 asset.product 非空缺 banner/refs → warn 不拒；占位不 warn",
     cp21.returncode == 0 and j21.get("ok") and len(j21.get("asset_warnings", [])) == 1
     and "[WARN]" in cp21.stderr
     and st21["intents"][0]["state"] == "done"
     and st21["facts"][0]["asset"] == {"product": "ExampleCMS", "version": "2.x"}
     and cp21b.returncode == 0 and j21b.get("asset_warnings") == [],
     "warnings=%s warn_out=%s placeholder_warnings=%s" %
     (j21.get("asset_warnings"), "[WARN]" in cp21.stderr, j21b.get("asset_warnings")))

# ---------------------------------------------------------------- 22 fact_to_evidence 转换
evdir = TMP / "evidence_from_fact"
r22 = jout(pycli(F2E, "--facts", af20, "--target", "http://target.example", "--outdir", evdir))
e22 = json.loads((evdir / "F-001.json").read_text(encoding="utf-8"))
evdir2 = TMP / "evidence_from_state"
r22b = jout(pycli(F2E, "--state", s20, "--target", "target.example:8080", "--outdir", evdir2))
e22b = json.loads((evdir2 / "F-001.json").read_text(encoding="utf-8"))
must("22 fact_to_evidence 落 evidence.json：url/title/body/headers 小写键",
     r22.get("ok") and r22.get("count") == 1 and r22.get("skipped") == 0
     and e22.get("url") == "http://target.example/"
     and e22.get("title") == "ExampleCMS"
     and e22.get("body") == "Server: nginx/1.15.11; X-Powered-By: PHP/7.4.33"
     and e22.get("headers", {}).get("server") == "nginx/1.15.11"
     and e22.get("headers", {}).get("x-powered-by") == "PHP/7.4.33"
     and all(k == k.lower() for k in e22.get("headers", {}))
     and e22.get("static_paths") == [] and e22.get("favicon_mmh3") is None
     and r22b.get("count") == 1 and e22b.get("url") == "http://target.example:8080/",
     "e22=%s" % e22)

# ---------------------------------------------------------------- 23 全链：evidence.json → fingerprint_match
kbdir = TMP / "nday_kb"
(kbdir / "lib").mkdir(parents=True, exist_ok=True)
(kbdir / "lib" / "ehole_finger.json").write_text(json.dumps({
    "fingerprint": [{"cms": "ExampleCMS", "location": "header", "method": "keyword",
                     "keyword": ["nginx/1.15.11"]}]}), encoding="utf-8")
fm_out = TMP / "fm_out.json"
cp23 = pycli(FM, evdir / "F-001.json", "--dir", kbdir, "-o", fm_out)
o23 = json.loads(fm_out.read_text(encoding="utf-8"))
cp23b = pycli(FM, evdir / "F-001.json")
must("23 全链 asset fact→evidence.json→fingerprint_match 命中",
     cp23.returncode == 0 and o23.get("input") == "http://target.example/"
     and any(h.get("product") == "ExampleCMS" for h in o23.get("ehole_matches", []))
     and o23.get("_stats", {}).get("ehole_hits", 0) >= 1
     and cp23b.returncode == 0 and "http://target.example/" in cp23b.stdout,
     "rc=%d input=%s hits=%s default_rc=%d" %
     (cp23.returncode, o23.get("input"), o23.get("_stats"), cp23b.returncode))

# ---------------------------------------------------------------- 24 诊断字段合法落盘
s24 = mkstate("diag1.json", [intent("I-001", summary="诊断字段合法")])
cli("claim", "--state", s24, "--id", "I-001", "--worker", "W-diag")
r24 = jout(cli("writeback", "--state", s24, "--id", "I-001", "--worker", "W-diag",
               "--state-to", "exhausted",
               "--fact", mkjson("diag1_fact.json", {
                   "summary": "只改一个变量后仍被拦", "evidence": "403 同码",
                   "evidence_tier": "observed", "failure_class": "method"})))
st24 = read_state(s24)
j24 = jout(cli("status", "--state", s24))
f24 = st24["facts"][0] if st24["facts"] else {}
must("24 合法 evidence_tier+failure_class 落盘且 status 分档计数正确",
     r24.get("ok") and st24["intents"][0]["state"] == "exhausted"
     and f24.get("evidence_tier") == "observed" and f24.get("failure_class") == "method"
     and j24["facts"]["total"] == 1
     and j24["facts"]["by_evidence_tier"].get("observed") == 1
     and j24["facts"]["by_failure_class"].get("method") == 1,
     "ok=%s f=%s status=%s" % (r24.get("ok"), f24, j24.get("facts")))

# ---------------------------------------------------------------- 25 非法 evidence_tier 硬拒
s25 = mkstate("diag2.json", [intent("I-001", summary="非法证据档")])
cli("claim", "--state", s25, "--id", "I-001", "--worker", "W-diag")
before25 = pathlib.Path(s25).read_bytes()
cp25 = cli("writeback", "--state", s25, "--id", "I-001", "--worker", "W-diag",
           "--state-to", "done",
           "--fact", mkjson("diag2_fact.json", {
               "summary": "证据档撞名旧 confidence", "evidence": "e",
               "evidence_tier": "confirmed"}))
st25 = read_state(s25)
must("25 非法 evidence_tier → 非0 + stderr bad_fact + state 原样不变",
     cp25.returncode != 0 and "bad_fact" in cp25.stderr
     and st25["intents"][0]["state"] == "running" and st25["facts"] == []
     and pathlib.Path(s25).read_bytes() == before25,
     "rc=%d stderr=%r facts=%d" % (cp25.returncode, cp25.stderr.strip()[:120],
                                   len(st25["facts"])))

# ---------------------------------------------------------------- 26 非法 failure_class 硬拒
s26 = mkstate("diag3.json", [intent("I-001", summary="非法失败归因")])
cli("claim", "--state", s26, "--id", "I-001", "--worker", "W-diag")
before26 = pathlib.Path(s26).read_bytes()
cp26 = cli("writeback", "--state", s26, "--id", "I-001", "--worker", "W-diag",
           "--state-to", "exhausted",
           "--fact", mkjson("diag3_fact.json", {
               "summary": "失败归因用旧词 waf", "evidence": "e",
               "failure_class": "waf"}))
st26 = read_state(s26)
must("26 非法 failure_class → 非0 + stderr bad_fact + state 原样不变",
     cp26.returncode != 0 and "bad_fact" in cp26.stderr
     and st26["intents"][0]["state"] == "running" and st26["facts"] == []
     and pathlib.Path(s26).read_bytes() == before26,
     "rc=%d stderr=%r facts=%d" % (cp26.returncode, cp26.stderr.strip()[:120],
                                   len(st26["facts"])))

# ---------------------------------------------------------------- 27 诊断文档关键词
dispatch27 = (GRAPH / "DISPATCH-TEMPLATE.md").read_text(encoding="utf-8")
planner27 = (GRAPH / "PLANNER-SKILL.md").read_text(encoding="utf-8")
schema27 = SCHEMA.read_text(encoding="utf-8")
diag_path27 = GRAPH / "DIAGNOSTIC-METHOD.md"
diag27 = diag_path27.read_text(encoding="utf-8") if diag_path27.exists() else ""
miss27 = []
for label27, text27, kws27 in (
        ("DISPATCH", dispatch27, ["DIAGNOSTIC-METHOD", "failure_class", "evidence_tier"]),
        ("PLANNER", planner27, ["evidence_tier", "failure_class"]),
        ("SCHEMA", schema27, ["A11", "A12", "evidence_tier", "failure_class"]),
        ("DIAGNOSTIC", diag27, ["route_value", "observed", "rejected", "NEG-2"])):
    for k27 in kws27:
        if k27 not in text27:
            miss27.append("%s:%s" % (label27, k27))
diag_bytes27 = len(diag27.encode("utf-8"))
diag_lines27 = len(diag27.splitlines())
must("27 诊断纪律文档关键词齐全（DIAGNOSTIC-METHOD 存在且 ≤2KB/≤50行）",
     diag_path27.exists() and not miss27
     and diag_bytes27 <= 2048 and diag_lines27 <= 50,
     "missing=%s bytes=%d lines=%d" % (miss27, diag_bytes27, diag_lines27))

# ---------------------------------------------------------------- 28 Nday 穷尽后必须评估
auto28 = (GRAPH / "AUTO-LOOP.md").read_text(encoding="utf-8")
miss28 = []
for label28, text28, kws28 in (
        ("PLANNER", planner27, ["穷尽后必须评估 Nday", "不得直接判 goal met", "无 Nday 候选"]),
        ("AUTO-LOOP", auto28, ["Nday 评估已做过", "无 Nday 候选"])):
    for k28 in kws28:
        if k28 not in text28:
            miss28.append("%s:%s" % (label28, k28))
must("28 Nday 穷尽后必须评估纪律在 PLANNER 与 AUTO-LOOP 均存在",
     not miss28, "missing=%s" % miss28)

# ---------------------------------------------------------------- 29 Nday 环境组件逐项评估
miss29 = []
for label29, text29, kws29 in (
        ("PLANNER", planner27, ["全部组件", "环境组件", "适用性依据", "落 fact"]),
        ("AUTO-LOOP", auto28, ["全部组件"]),
        ("DISPATCH", dispatch27, ["环境组件头"])):
    for k29 in kws29:
        if k29 not in text29:
            miss29.append("%s:%s" % (label29, k29))
must("29 Nday 环境组件逐项评估纪律在 PLANNER/AUTO-LOOP/DISPATCH 均存在",
     not miss29, "missing=%s" % miss29)

# ---------------------------------------------------------------- 30 goal 闭环
s30 = mkstate("goal1.json")
r30a = jout(cli("add-goal", "--state", s30, "--text", "拿到后台管理员权限",
                "--target", "http://target.example", "--criteria", "后台可访问"))
st30 = read_state(s30)
g30 = st30["goals"][0] if st30["goals"] else {}
before30dup = pathlib.Path(s30).read_bytes()
cp30dup = cli("add-goal", "--state", s30, "--id", "G-001", "--text", "重复 id")
j30dup = jout(cp30dup)
ok30dup = (cp30dup.returncode != 0 and j30dup.get("reason") == "duplicate_id"
           and pathlib.Path(s30).read_bytes() == before30dup)
r30b = jout(cli("add-goal", "--state", s30, "--text", "第二个目标"))
st30b = read_state(s30)
g30b = next((g for g in st30b["goals"] if g.get("id") == "G-002"), {})

st30w = read_state(s30)
st30w["findings"] = [{"id": "FND-001", "type": "auth", "status": "lead"}]
pathlib.Path(s30).write_text(json.dumps(st30w, ensure_ascii=False, indent=2),
                             encoding="utf-8")
r30c = jout(cli("set-goal", "--state", s30, "--id", "G-001", "--state-to", "met",
                "--evidence", "FND-001", "--note", "已拿到后台"))
st30c = read_state(s30)
g30c = next((g for g in st30c["goals"] if g.get("id") == "G-001"), {})
goal_tr30 = [t for t in st30c["triggers"]
             if t.get("kind") == "goal" and t.get("ref") == "G-001"]
before30miss = pathlib.Path(s30).read_bytes()
cp30miss = cli("set-goal", "--state", s30, "--id", "G-002", "--state-to", "met",
               "--evidence", "FND-999")
j30miss = jout(cp30miss)
ok30miss = (cp30miss.returncode != 0 and j30miss.get("reason") == "finding_not_found"
            and pathlib.Path(s30).read_bytes() == before30miss)
st30_empty = jout(cli("status", "--state", mkstate("goal_empty.json")))
st30_part = jout(cli("status", "--state", s30))
s30all = mkstate("goal_all.json", goals=[
    {"id": "G-001", "text": "a", "state": "met", "evidence_id": "FND-1"},
    {"id": "G-002", "text": "b", "state": "met", "evidence_id": ""}])
st30_all = jout(cli("status", "--state", s30all))
must("30 goal 闭环：add-goal 自动 G-001/重复 id 拒、set-goal met 写证据+goal trigger、坏 evidence 拒且 state 不变、all_met 三态",
     r30a.get("ok") and g30.get("id") == "G-001" and g30.get("state") == "open"
     and g30.get("text") == "拿到后台管理员权限" and g30.get("created_at")
     and g30.get("target") == "http://target.example"
     and g30.get("criteria") == "后台可访问"
     and ok30dup and r30b.get("ok") and r30b.get("id") == "G-002"
     and g30b.get("state") == "open"
     and r30c.get("ok") and g30c.get("state") == "met"
     and g30c.get("evidence_id") == "FND-001" and g30c.get("met_at")
     and g30c.get("met_note") == "已拿到后台" and len(goal_tr30) == 1
     and ok30miss
     and st30_empty["goals"]["all_met"] is False
     and st30_part["goals"]["all_met"] is False
     and st30_all["goals"]["all_met"] is True,
     "add=%s dup=%s met=%s miss=%s all_met=(%s,%s,%s)" %
     (g30.get("id"), ok30dup, g30c.get("state"), ok30miss,
      st30_empty["goals"]["all_met"], st30_part["goals"]["all_met"],
      st30_all["goals"]["all_met"]))

# ---------------------------------------------------------------- 31 writeback 门禁 + id 权威
s31 = mkstate("wb1.json", [intent("I-001", summary="写回门禁")],
              facts=[{"id": "F-001"}],
              findings=[{"id": "FND-001", "type": "auth", "status": "lead"}])
cli("claim", "--state", s31, "--id", "I-001", "--worker", "W-1")
before31 = pathlib.Path(s31).read_bytes()


def wb31(label, finding=None, fact=None):
    args = ["writeback", "--state", s31, "--id", "I-001", "--worker", "W-1",
            "--state-to", "done"]
    if finding is not None:
        args += ["--finding", mkjson("wb1_%s_f.json" % label, finding)]
    if fact is not None:
        args += ["--fact", mkjson("wb1_%s_fact.json" % label, fact)]
    cp = cli(*args)
    return cp, jout(cp), pathlib.Path(s31).read_bytes() == before31


cp31a, j31a, same31a = wb31("badstatus", finding={"type": "auth", "status": "bogus",
                                                  "evidence": "e"})
cp31b, j31b, same31b = wb31("noev", finding={"type": "auth", "status": "confirmed"})
cp31c, j31c, same31c = wb31("notype", finding={"type": "  ", "status": "lead"})
cp31d, j31d, same31d = wb31("dupf", finding={"id": "FND-001", "type": "auth",
                                             "status": "lead"})
cp31e, j31e, same31e = wb31("dupfa", fact={"id": "F-001", "summary": "重复 fact id"})
s31b = mkstate("wb2.json", [intent("I-002", summary="写回成功")])
cli("claim", "--state", s31b, "--id", "I-002", "--worker", "W-2")
r31 = jout(cli("writeback", "--state", s31b, "--id", "I-002", "--worker", "W-2",
               "--state-to", "done",
               "--fact", mkjson("wb2_fact.json", {"summary": "f", "evidence": "e",
                                                  "intent_id": "I-999"}),
               "--finding", mkjson("wb2_f.json", {"type": "auth", "status": "confirmed",
                                                  "evidence": "e", "intent_id": "I-888"})))
st31b = read_state(s31b)
f31 = st31b["facts"][0] if st31b["facts"] else {}
fd31 = st31b["findings"][0] if st31b["findings"] else {}
must("31 writeback 门禁：非法 status/confirmed 无 evidence/空 type/重复 finding/fact id 均拒且 state 不变；confirmed 有 evidence 通过；intent_id 强制回填 args.id",
     cp31a.returncode != 0 and j31a.get("reason") == "bad_finding" and same31a
     and cp31b.returncode != 0 and j31b.get("reason") == "bad_finding" and same31b
     and cp31c.returncode != 0 and j31c.get("reason") == "bad_finding" and same31c
     and cp31d.returncode != 0 and j31d.get("reason") == "duplicate_id" and same31d
     and cp31e.returncode != 0 and j31e.get("reason") == "duplicate_id" and same31e
     and r31.get("ok") and f31.get("intent_id") == "I-002"
     and fd31.get("intent_id") == "I-002" and fd31.get("status") == "confirmed"
     and fd31.get("evidence") == "e" and fd31.get("id") == "FND-001"
     and f31.get("id") == "F-001",
     "reasons=(%s,%s,%s,%s,%s) ok=%s f=%s fd=%s" %
     (j31a.get("reason"), j31b.get("reason"), j31c.get("reason"),
      j31d.get("reason"), j31e.get("reason"), r31.get("ok"),
      f31.get("intent_id"), fd31.get("intent_id")))

# ---------------------------------------------------------------- 32 load_state 坏类型/缺键
s32bad = TMP / "bad_state.json"
s32bad.write_text(json.dumps({"intents": "x", "goals": [], "facts": [],
                              "triggers": []}), encoding="utf-8")
cp32 = cli("status", "--state", s32bad)
j32 = jout(cp32)
s32miss = mkstate("no_findings.json", [intent("I-001")])
cp32b = cli("status", "--state", s32miss)
j32b = jout(cp32b)
must("32 load_state 坏类型 → 非 0 bad_state（不静默清空）；缺 findings 键兼容可读",
     cp32.returncode != 0 and j32.get("reason") == "bad_state"
     and cp32b.returncode == 0 and j32b.get("intents", {}).get("total") == 1
     and "findings" not in read_state(s32miss),
     "rc=%d reason=%s compat_rc=%d" %
     (cp32.returncode, j32.get("reason"), cp32b.returncode))

# ---------------------------------------------------------------- 33 文件锁 陈旧/新鲜/释放归属
s33 = mkstate("lock1.json", [intent("I-001")])
lock33 = pathlib.Path(str(s33) + ".lock")
lock33.write_text("999999 2026-12-16T00:00:00+08:00 deadbeefdeadbeef",
                  encoding="utf-8")
old33 = time.time() - 60
os.utime(lock33, (old33, old33))
cp33 = cli("claim", "--state", s33, "--id", "I-001", "--worker", "W-lock")
j33 = jout(cp33)
st33 = read_state(s33)
stale33 = (cp33.returncode == 0 and j33.get("ok")
           and st33["intents"][0]["state"] == "running"
           and not lock33.exists())

fresh_path = TMP / "fresh_lock.json"
fresh_lock = pathlib.Path(str(fresh_path) + ".lock")
fresh_content33 = "999999 2026-12-16T00:00:00+08:00 cafebabecafebabe"
fresh_lock.write_text(fresh_content33, encoding="utf-8")
fresh33 = False
try:
    with gmod.file_lock(str(fresh_path), timeout=0.3):
        pass
except gmod.LockTimeout:
    fresh33 = (fresh_lock.exists()
               and fresh_lock.read_text(encoding="utf-8") == fresh_content33)
if fresh_lock.exists():
    fresh_lock.unlink()

own_path = TMP / "own_lock.json"
own_lock = pathlib.Path(str(own_path) + ".lock")
own33 = False
with gmod.file_lock(str(own_path), timeout=1.0) as lp33:
    own_tokens33 = pathlib.Path(lp33).read_text(encoding="utf-8").split()
    own_existed33 = pathlib.Path(lp33).exists()
own33 = own_existed33 and len(own_tokens33) == 3 and not own_lock.exists()

other_path = TMP / "other_lock.json"
other_lock = pathlib.Path(str(other_path) + ".lock")
other33 = False
with gmod.file_lock(str(other_path), timeout=1.0) as lp33b:
    pathlib.Path(lp33b).write_text(
        "12345 2026-12-16T00:00:00+08:00 ffffffffffffffff", encoding="utf-8")
other33 = (other_lock.exists()
           and "ffffffffffffffff" in other_lock.read_text(encoding="utf-8"))
if other_lock.exists():
    other_lock.unlink()
must("33 文件锁：陈旧锁(60s)清理后可用、新鲜锁短超时不被抢占、自锁释放删除、他锁不误删",
     stale33 and fresh33 and own33 and other33,
     "stale=%s fresh=%s own=%s other=%s tokens=%s" %
     (stale33, fresh33, own33, other33, own_tokens33))

# ---------------------------------------------------------------- 34 reap 缺/坏 claim_at
s34 = mkstate("rp3.json", [
    intent("I-bad", "running", owner="W-bad"),
    intent("I-badts", "running", owner="W-bad2", claim_at="not-a-time"),
    intent("I-fresh", "running", owner="W-live", claim_at=iso_ago(10)),
])
j34 = jout(cli("reap", "--state", s34, "--older-than", 3600))
st34 = read_state(s34)
by34 = {it["id"]: it for it in st34["intents"]}
must("34 reap：缺/坏 claim_at 的 running 归还 open 并列入 bad_claim_at，未超时 running 不动",
     j34.get("ok") and j34.get("reaped") == ["I-bad", "I-badts"]
     and j34.get("bad_claim_at") == ["I-bad", "I-badts"] and j34.get("count") == 2
     and by34["I-bad"]["state"] == "open" and "owner" not in by34["I-bad"]
     and "claim_at" not in by34["I-bad"]
     and by34["I-badts"]["state"] == "open" and "owner" not in by34["I-badts"]
     and by34["I-fresh"]["state"] == "running"
     and by34["I-fresh"].get("owner") == "W-live",
     "reaped=%s bad=%s states=%s" %
     (j34.get("reaped"), j34.get("bad_claim_at"),
      {k: v["state"] for k, v in by34.items()}))

# ---------------------------------------------------------------- 模板完整性
tpl = json.loads((GRAPH / "state.json").read_text(encoding="utf-8"))
must("附加：state.json 初始模板含 4 个空数组键",
     all(isinstance(tpl.get(k), list) and not tpl[k]
         for k in ("intents", "goals", "facts", "triggers")),
     "keys=%s" % sorted(tpl.keys()))

print("\n%d/%d PASS; FAILS=%d" % (len(RESULTS) - FAILS, len(RESULTS), FAILS))
sys.exit(1 if FAILS else 0)
