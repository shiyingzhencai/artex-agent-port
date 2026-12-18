# -*- coding: utf-8 -*-
"""work_queue.py 自测（9 个夹具）：init/stats、type 过滤、双 worker 去重、
重复 claim 去重、result 写回、越权写 result 拒绝、release 复用、越权 release 拒绝、
3+ 进程并发认领唯一性压力测试。只写 %TEMP%，不触碰工作区。
"""
import json
import pathlib
import subprocess
import sys
import tempfile

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")

_SCRIPT_DIR = pathlib.Path(__file__).resolve().parent
if (_SCRIPT_DIR.parent / "artex-port").is_dir() and (_SCRIPT_DIR / "work_queue.py").is_file():
    WS = _SCRIPT_DIR.parent
    WQ = _SCRIPT_DIR / "work_queue.py"
else:
    WS = _SCRIPT_DIR.parent
    WQ = _SCRIPT_DIR / "work_queue.py"
TMP = pathlib.Path(tempfile.mkdtemp(prefix="selftest_work_queue_"))

results = []
FAILS = 0


def must(name, ok, detail=""):
    global FAILS
    if not ok:
        FAILS += 1
    results.append((name, bool(ok), detail))
    print(("  PASS  " if ok else "  FAIL  ") + name + (" | " + str(detail) if detail else ""))
    return ok


def cli(*args, timeout=60):
    return subprocess.run(
        [sys.executable, str(WQ)] + [str(a) for a in args],
        capture_output=True, text=True, encoding="utf-8", errors="replace",
        cwd=str(WS), timeout=timeout,
    )


def jout(cp):
    try:
        return json.loads(cp.stdout.strip())
    except ValueError:
        return None


def mk_items(name, specs):
    p = TMP / name
    p.write_text(json.dumps(specs, ensure_ascii=False), encoding="utf-8")
    return p


def newq(name):
    return TMP / name


def item(i, t, **extra):
    d = {"id": i, "type": t, "payload": {"seq": i}}
    d.update(extra)
    return d


print("work_queue selftest — TMP=%s" % TMP)

# ---------------------------------------------------------------- 1 init + stats
q1 = newq("f1.jsonl")
src1 = mk_items("f1_items.json", [item("s1", "sqli"), item("s2", "sqli"), item("s3", "sqli"),
                                  item("u1", "unauth"), item("u2", "unauth"), item("r1", "review")])
c = cli("init", "--queue", q1, "--items", src1)
st = jout(cli("stats", "--queue", q1))
must("1 init+stats: rc/总数/状态/类型计数",
     c.returncode == 0 and st == {"total": 6, "by_status": {"pending": 6},
                                  "by_type": {"sqli": 3, "unauth": 2, "review": 1}},
     "rc=%d stats=%s" % (c.returncode, st))

# ---------------------------------------------------------------- 2 type 过滤
q2 = newq("f2.jsonl")
cli("init", "--queue", q2, "--items", mk_items("f2_items.json", [
    item("s1", "sqli"), item("u1", "unauth"), item("s2", "sqli"), item("r1", "review")]))
a = jout(cli("claim", "--queue", q2, "--type", "sqli", "--worker", "w1", "--limit", "2"))
b = jout(cli("claim", "--queue", q2, "--type", "unauth", "--worker", "w1", "--limit", "2"))
must("2 claim 按 type 过滤（sqli×2 + unauth×1）",
     isinstance(a, list) and len(a) == 2 and all(x["type"] == "sqli" for x in a)
     and isinstance(b, list) and len(b) == 1 and b[0]["type"] == "unauth"
     and {x["id"] for x in a} == {"s1", "s2"} and b[0]["id"] == "u1",
     "sqli=%s unauth=%s" % ([x["id"] for x in a or []], [x["id"] for x in b or []]))

# ---------------------------------------------------------------- 3 两 worker 不重复
q3 = newq("f3.jsonl")
cli("init", "--queue", q3, "--items", mk_items("f3_items.json", [item("s1", "sqli"), item("s2", "sqli")]))
ca = jout(cli("claim", "--queue", q3, "--type", "sqli", "--worker", "wa", "--limit", "1"))
cb = jout(cli("claim", "--queue", q3, "--type", "sqli", "--worker", "wb", "--limit", "1"))
ids = [x["id"] for x in (ca or [])] + [x["id"] for x in (cb or [])]
must("3 双 worker 各 claim 1 ⇒ 不同项不重复",
     len(ids) == 2 and ids[0] != ids[1] and set(ids) == {"s1", "s2"}
     and ca[0]["claim_by"] == "wa" and cb[0]["claim_by"] == "wb", "ids=%s" % ids)

# ---------------------------------------------------------------- 4 同 worker 多次 claim
q4 = newq("f4.jsonl")
cli("init", "--queue", q4, "--items", mk_items("f4_items.json", [item("s1", "sqli"), item("s2", "sqli"),
                                                                  item("s3", "sqli")]))
got = []
for _ in range(4):
    got += [x["id"] for x in (jout(cli("claim", "--queue", q4, "--type", "sqli",
                                       "--worker", "same", "--limit", "1")) or [])]
st4 = jout(cli("stats", "--queue", q4))
must("4 同 worker 连续 claim 不重领已 claimed",
     len(got) == 3 and len(set(got)) == 3 and set(got) == {"s1", "s2", "s3"}
     and st4["by_status"].get("claimed") == 3, "ids=%s stats=%s" % (got, st4))

# ---------------------------------------------------------------- 5 result 写回
q5 = newq("f5.jsonl")
cli("init", "--queue", q5, "--items", mk_items("f5_items.json", [item("s1", "sqli")]))
jout(cli("claim", "--queue", q5, "--type", "sqli", "--worker", "w5", "--limit", "1"))
res = {"vuln": True, "severity": "high", "evidence": ["a", "b"], "n": 7}
rf = TMP / "f5_result.json"
rf.write_text(json.dumps(res, ensure_ascii=False), encoding="utf-8")
cr = cli("result", "--queue", q5, "--id", "s1", "--worker", "w5", "--result-file", rf)
listed = jout(cli("list", "--queue", q5))
must("5 result 写回 status=done 且内容一致",
     cr.returncode == 0 and listed[0]["status"] == "done" and listed[0]["result"] == res,
     "rc=%d status=%s result=%s" % (cr.returncode, listed[0]["status"], listed[0]["result"]))

# ---------------------------------------------------------------- 6 非认领者写 result 拒绝
q6 = newq("f6.jsonl")
cli("init", "--queue", q6, "--items", mk_items("f6_items.json", [item("s1", "sqli")]))
jout(cli("claim", "--queue", q6, "--type", "sqli", "--worker", "owner", "--limit", "1"))
cr = cli("result", "--queue", q6, "--id", "s1", "--worker", "intruder", "--result-file", rf)
listed = jout(cli("list", "--queue", q6))
must("6 非认领者写 result ⇒ 非0 且状态不变",
     cr.returncode != 0 and listed[0]["status"] == "claimed" and listed[0]["result"] is None,
     "rc=%d status=%s result=%s" % (cr.returncode, listed[0]["status"], listed[0]["result"]))

# ---------------------------------------------------------------- 7 release 后重新认领
q7 = newq("f7.jsonl")
cli("init", "--queue", q7, "--items", mk_items("f7_items.json", [item("s1", "sqli")]))
jout(cli("claim", "--queue", q7, "--type", "sqli", "--worker", "w7a", "--limit", "1"))
rel = cli("release", "--queue", q7, "--id", "s1", "--worker", "w7a")
mid = jout(cli("list", "--queue", q7))[0]
reclaim = jout(cli("claim", "--queue", q7, "--type", "sqli", "--worker", "w7b", "--limit", "1"))
must("7 release 回 pending 且可被他人重新 claim",
     rel.returncode == 0 and mid["status"] == "pending" and mid["claim_by"] == "" and mid["claim_at"] == ""
     and len(reclaim or []) == 1 and reclaim[0]["id"] == "s1" and reclaim[0]["claim_by"] == "w7b",
     "rc=%d mid=%s reclaim=%s" % (rel.returncode, mid, [x["id"] for x in reclaim or []]))

# ---------------------------------------------------------------- 8 越权 release 拒绝
q8 = newq("f8.jsonl")
cli("init", "--queue", q8, "--items", mk_items("f8_items.json", [item("s1", "sqli")]))
jout(cli("claim", "--queue", q8, "--type", "sqli", "--worker", "owner8", "--limit", "1"))
rel = cli("release", "--queue", q8, "--id", "s1", "--worker", "notowner")
mid = jout(cli("list", "--queue", q8))[0]
must("8 非认领者 release ⇒ 非0 且仍 claimed",
     rel.returncode != 0 and mid["status"] == "claimed" and mid["claim_by"] == "owner8",
     "rc=%d status=%s claim_by=%s" % (rel.returncode, mid["status"], mid["claim_by"]))

# ---------------------------------------------------------------- 9 并发压力：唯一性
N, P, PER = 60, 6, 20
q9 = newq("f9.jsonl")
cli("init", "--queue", q9, "--items", mk_items("f9_items.json", [item("c%03d" % i, "sqli") for i in range(N)]))
procs = [subprocess.Popen(
    [sys.executable, str(WQ), "claim", "--queue", str(q9), "--type", "sqli",
     "--worker", "pw%d" % k, "--limit", str(PER)],
    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    encoding="utf-8", errors="replace", cwd=str(WS)) for k in range(P)]
all_ids = []
ok_rc = True
for p in procs:
    out, err = p.communicate(timeout=120)
    ok_rc = ok_rc and p.returncode == 0
    if out.strip():
        try:
            all_ids += [x["id"] for x in json.loads(out.strip())]
        except ValueError:
            ok_rc = False
st9 = jout(cli("stats", "--queue", q9))
dupes = sorted({i for i in all_ids if all_ids.count(i) > 1})
must("9 并发 %d 进程认领 %d 项：全覆盖无重复(id 唯一)" % (P, N),
     ok_rc and len(all_ids) == N and len(set(all_ids)) == N and not dupes
     and st9["by_status"].get("claimed") == N,
     "rc_ok=%s claimed=%d unique=%d dupes=%s stats=%s" % (ok_rc, len(all_ids), len(set(all_ids)), dupes, st9))

# ------------------------------------------------- 10 高并发 limit=1 抢同一项（最深竞争）
M = 10
q10 = newq("f10.jsonl")
cli("init", "--queue", q10, "--items", mk_items("f10_items.json", [item("r%03d" % i, "review") for i in range(M)]))
procs = [subprocess.Popen(
    [sys.executable, str(WQ), "claim", "--queue", str(q10), "--type", "review",
     "--worker", "rx%d" % k, "--limit", "1"],
    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    encoding="utf-8", errors="replace", cwd=str(WS)) for k in range(M)]
ids10 = []
ok10 = True
for p in procs:
    out, err = p.communicate(timeout=120)
    ok10 = ok10 and p.returncode == 0
    if out.strip():
        try:
            ids10 += [x["id"] for x in json.loads(out.strip())]
        except ValueError:
            ok10 = False
st10 = jout(cli("stats", "--queue", q10))
must("10 高并发 %d×limit=1 抢同类项：每人1项且全局唯一" % M,
     ok10 and len(ids10) == M and len(set(ids10)) == M and set(ids10) == {"r%03d" % i for i in range(M)}
     and st10["by_status"].get("claimed") == M,
     "claimed=%d unique=%d stats=%s" % (len(ids10), len(set(ids10)), st10))

print("\n==== %d/%d PASS ====" % (len(results) - FAILS, len(results)))
sys.exit(1 if FAILS else 0)
