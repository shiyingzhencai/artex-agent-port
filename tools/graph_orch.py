# -*- coding: utf-8 -*-
"""graph_orch.py — 文件化的「图状态 + planner 循环」辅助 CLI。

复刻 ARTEX 编排层核心，不引 DB / Docker / 常驻服务：
  * frontier   ← ExplorationStore.Frontier()            db/exploration.go:1135-1148
  * claim      ← ExplorationStore.ClaimIntent() 的 CAS   db/exploration.go:1172-1181
  * writeback  ← worker 写回 + NotifyDone 触发            server/engine.go:1155
  * add-intents← planner 唯一意图生成者（一次 ≤4）        agent/planner.go:298-340
  * drain-triggers ← plannerLoop 的 debounce/触发消费      server/engine.go:877
   * claim-batch   ← 一把锁批量领 N 条并分给 N 个 worker（并行派单防撞单）
   * reap          ← claim_at 超时的 running 归还 open（崩溃残留补偿）
    * asset-facts   ← 列出含非空 asset 的 fact（下游 Nday 适配层读取入口）
心跳 ≥600s 由外部 schedule_create 提供，见 chain/graph/README.md。

并发约定：所有写操作先拿 <state>.lock（os.open O_CREAT|O_EXCL 自旋，5s 超时），
再写 <state>.<pid>.tmp 并 os.replace 落盘。读操作只读，因原子替换总能看到完整文件。

输出约定：所有子命令把单一 JSON 对象写到 stdout；预期失败（冲突/越权/参数非法）
返回非 0 退出码，并同样输出 {"ok": false, "reason": ...} 供调用方机检。
"""
import argparse
import contextlib
import datetime
import difflib
import json
import os
import re
import secrets
import sys
import time

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")

LOCK_TIMEOUT = 5.0
LOCK_POLL = 0.02
LOCK_STALE = 30.0
MAX_ADD_BATCH = 4
TERMINAL_STATES = ("done", "exhausted", "blocked")
INTENT_STATES = ("open", "running") + TERMINAL_STATES
GOAL_STATES = ("open", "met")
TRIGGER_KINDS = ("done", "finding", "goal", "hint")
EVIDENCE_TIERS = ("observed", "inferred", "hypothesis", "unknown", "rejected")
FAILURE_CLASSES = ("execution", "environment", "access", "reachability",
                   "method", "prerequisite", "hypothesis", "route_value")


class CommandError(Exception):
    """预期内的命令失败：转成非 0 退出码 + JSON 结果。"""

    def __init__(self, reason, detail=""):
        super().__init__(reason)
        self.reason = reason
        self.detail = detail


class LockTimeout(CommandError):
    def __init__(self, detail=""):
        super().__init__("lock_timeout", detail)


def now_iso():
    return datetime.datetime.now().astimezone().isoformat(timespec="seconds")


@contextlib.contextmanager
def file_lock(path, timeout=LOCK_TIMEOUT):
    """<state>.lock 上的互斥锁；O_CREAT|O_EXCL 保证同一时刻只有一个持有者。

    锁文件内容为 "<pid> <iso> <token>"。mtime 超过 LOCK_STALE 的陈旧锁会被清理后重试；
    释放时仅当锁文件内容仍是自己写入的 token（整行相等）才 unlink，避免误删抢占者的锁。
    """
    lock_path = str(path) + ".lock"
    deadline = time.monotonic() + timeout
    token = secrets.token_hex(8)
    content = "%d %s %s" % (os.getpid(), now_iso(), token)
    fd = None
    while fd is None:
        try:
            fd = os.open(lock_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o644)
        except FileExistsError:
            # 仅依据 mtime 判断陈旧（禁止 os.kill(pid, 0) 判活：Windows 上会终止进程）。
            stale = False
            try:
                mtime = os.path.getmtime(lock_path)
                stale = (time.time() - mtime) > LOCK_STALE
            except FileNotFoundError:
                stale = False
            except OSError:
                stale = False
            if stale:
                try:
                    with open(lock_path, "r", encoding="utf-8") as fh:
                        seen = fh.read()
                except FileNotFoundError:
                    continue
                except OSError:
                    seen = None
                try:
                    with open(lock_path, "r", encoding="utf-8") as fh:
                        still = fh.read()
                except FileNotFoundError:
                    continue
                except OSError:
                    still = None
                if seen is not None and still == seen:
                    try:
                        os.unlink(lock_path)
                    except FileNotFoundError:
                        pass
                    except OSError:
                        pass
                    continue
            if time.monotonic() >= deadline:
                raise LockTimeout("could not acquire %s within %.1fs" % (lock_path, timeout))
            time.sleep(LOCK_POLL)
    try:
        os.write(fd, content.encode("utf-8"))
        os.close(fd)
        fd = None
        yield lock_path
    finally:
        if fd is not None:
            os.close(fd)
        try:
            with open(lock_path, "r", encoding="utf-8") as fh:
                current = fh.read()
            if current == content:
                os.unlink(lock_path)
        except FileNotFoundError:
            pass
        except OSError:
            pass


def atomic_write_json(path, data):
    """先写同目录 .tmp 并 fsync，再 os.replace；失败时清理 .tmp，原文件不动。"""
    target = str(path)
    tmp = "%s.%d.tmp" % (target, os.getpid())
    try:
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(data, fh, ensure_ascii=False, indent=2)
            fh.write("\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, target)
    finally:
        if os.path.exists(tmp):
            try:
                os.unlink(tmp)
            except OSError:
                pass


def load_state(path):
    with open(path, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    if not isinstance(data, dict):
        raise CommandError("bad_state", "top level must be a JSON object")
    for key in ("intents", "goals", "facts", "findings", "triggers"):
        if key not in data:
            data[key] = []
        elif not isinstance(data[key], list):
            raise CommandError("bad_state", "%s must be a list" % key)
    return data


def next_id(items, prefix):
    top = 0
    pattern = re.compile(r"^%s-(\d+)$" % re.escape(prefix))
    for item in items:
        match = pattern.match(str(item.get("id", "")))
        if match:
            top = max(top, int(match.group(1)))
    return "%s-%03d" % (prefix, top + 1)


def load_json_arg(value):
    """--fact/--finding/--triggers 既接受 JSON 字面量，也接受存有 JSON 的文件路径。

    路径优先是为了绕开 PowerShell -> native exe 的引号剥离（本工作区已知问题）。
    """
    if value is None:
        return None
    if os.path.isfile(value):
        with open(value, "r", encoding="utf-8") as fh:
            return json.load(fh)
    return json.loads(value)


def normalize_summary(text):
    """摘要归一化，用于「summary 相似不重复加」去重。"""
    text = str(text or "").lower()
    text = re.sub(r"[\s\W_]+", "", text, flags=re.UNICODE)
    return text


def is_similar(a, b, threshold=0.85):
    na, nb = normalize_summary(a), normalize_summary(b)
    if not na or not nb:
        return False
    if na == nb or na in nb or nb in na:
        return True
    return difflib.SequenceMatcher(None, na, nb).ratio() >= threshold


def make_trigger(kind, ref):
    return {"kind": kind, "ref": ref, "ts": now_iso()}


def cmd_frontier(args):
    state = load_state(args.state)
    # 与 Frontier() 一致：open 意图按 priority desc / id asc 排序（FIFO 平局）。
    rows = [it for it in state["intents"] if it.get("state") == "open"]
    rows.sort(key=lambda it: (-int(it.get("priority", 0) or 0), str(it.get("id", ""))))
    return {"intents": rows}


def cmd_claim(args):
    with file_lock(args.state):
        state = load_state(args.state)
        target = next((it for it in state["intents"] if it.get("id") == args.id), None)
        if target is None:
            raise CommandError("intent_not_found", args.id)
        if target.get("state") != "open":
            # 对应 ClaimIntent 的 WHERE state='open'：RowsAffected != 1 ⇒ false。
            raise CommandError("claim_conflict", "state=%s owner=%s" %
                               (target.get("state"), target.get("owner", "")))
        target["state"] = "running"
        target["owner"] = args.worker
        target["claim_at"] = now_iso()
        atomic_write_json(args.state, state)
    return {"ok": True, "id": args.id, "state": "running",
            "owner": args.worker, "claim_at": target["claim_at"]}


def cmd_claim_batch(args):
    """一把文件锁内领取多意图并逐条分配 owner；并行派单前先把活分好，杜绝撞单。

    --worker 是 worker id 前缀，未给 --workers 时生成 <前缀>-1..N；
    给了 --workers（逗号分隔）则一人一条，领取数不超过 worker 数。
    """
    limit = int(args.limit)
    if limit < 1:
        raise CommandError("bad_limit", "--limit must be >= 1")
    explicit = None
    if getattr(args, "workers", None):
        explicit = [w.strip() for w in str(args.workers).split(",") if w.strip()]
        if not explicit:
            raise CommandError("bad_workers", "--workers must be a non-empty comma list")
    with file_lock(args.state):
        state = load_state(args.state)
        rows = [it for it in state["intents"] if it.get("state") == "open"]
        rows.sort(key=lambda it: (-int(it.get("priority", 0) or 0), str(it.get("id", ""))))
        take = limit if explicit is None else min(limit, len(explicit))
        chosen = rows[:take]
        ts = now_iso()
        claimed = []
        for idx, it in enumerate(chosen):
            owner = explicit[idx] if explicit else "%s-%d" % (args.worker, idx + 1)
            it["state"] = "running"
            it["owner"] = owner
            it["claim_at"] = ts
            claimed.append({"id": it["id"], "state": "running",
                            "owner": owner, "claim_at": ts})
        if claimed:
            atomic_write_json(args.state, state)
    return {"ok": True, "claimed": claimed, "count": len(claimed),
            "available": len(rows), "skipped": len(rows) - len(claimed)}


def parse_iso_ts(value):
    """解析 now_iso() 产出的 ISO8601（带 +08:00 / Z）；无时区按本地，失败返回 None。"""
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.astimezone()
    return dt


def cmd_reap(args):
    """把 claim_at 超时（崩溃残留）的 running 意图归还 open，供下一轮重新领取。"""
    seconds = float(args.older_than)
    if seconds < 0:
        raise CommandError("bad_older_than", "--older-than must be >= 0")
    cutoff = time.time() - seconds
    reaped = []
    bad_claim_at = []
    with file_lock(args.state):
        state = load_state(args.state)
        for it in state["intents"]:
            if it.get("state") != "running":
                continue
            ts = parse_iso_ts(it.get("claim_at"))
            if ts is None:
                # claim_at 缺失或无法解析：异常过期，同样归还 open 并单列。
                it["state"] = "open"
                it.pop("owner", None)
                it.pop("claim_at", None)
                reaped.append(it.get("id", ""))
                bad_claim_at.append(it.get("id", ""))
                continue
            if ts.timestamp() > cutoff:
                continue
            it["state"] = "open"
            it.pop("owner", None)
            it.pop("claim_at", None)
            reaped.append(it.get("id", ""))
        if reaped:
            atomic_write_json(args.state, state)
    return {"ok": True, "reaped": reaped, "count": len(reaped),
            "bad_claim_at": bad_claim_at, "older_than": seconds}


def cmd_writeback(args):
    if args.state_to not in TERMINAL_STATES:
        raise CommandError("bad_terminal_state", args.state_to)
    asset_warnings = []
    fact = load_json_arg(args.fact)
    finding = load_json_arg(args.finding)
    extra_triggers = load_json_arg(args.triggers)
    if extra_triggers is not None:
        if not isinstance(extra_triggers, list):
            raise CommandError("bad_triggers", "--triggers must be a JSON array")
        for tr in extra_triggers:
            if not isinstance(tr, dict) or tr.get("kind") not in TRIGGER_KINDS:
                raise CommandError("bad_trigger", "kind must be one of %s" % (TRIGGER_KINDS,))
    with file_lock(args.state):
        state = load_state(args.state)
        target = next((it for it in state["intents"] if it.get("id") == args.id), None)
        if target is None:
            raise CommandError("intent_not_found", args.id)
        if target.get("state") != "running":
            raise CommandError("bad_transition", "expected running, got %s" % target.get("state"))
        if target.get("owner") != args.worker:
            raise CommandError("owner_mismatch", "owner=%s worker=%s" %
                               (target.get("owner", ""), args.worker))
        target["state"] = args.state_to
        target["finished_at"] = now_iso()

        added_facts = 0
        if fact is not None:
            if not isinstance(fact, dict):
                raise CommandError("bad_fact", "--fact must be a JSON object")
            fact = dict(fact)
            if "id" in fact:
                fact_id = fact.get("id")
                if not isinstance(fact_id, str) or not re.match(r"^F-\d+$", fact_id):
                    raise CommandError("bad_fact",
                                       "fact id must be a string matching ^F-\\d+$")
                if any(isinstance(old, dict) and old.get("id") == fact_id
                       for old in state["facts"]):
                    raise CommandError("duplicate_id",
                                       "fact id already exists: %s" % fact_id)
            else:
                fact["id"] = next_id(state["facts"], "F")
            fact["intent_id"] = args.id
            fact.setdefault("summary", target.get("summary", ""))
            fact.setdefault("evidence", "")
            if "evidence_tier" in fact and fact["evidence_tier"] not in EVIDENCE_TIERS:
                raise CommandError("bad_fact", "evidence_tier must be one of %s" %
                                   (list(EVIDENCE_TIERS),))
            if "failure_class" in fact and fact["failure_class"] not in FAILURE_CLASSES:
                raise CommandError("bad_fact", "failure_class must be one of %s" %
                                   (list(FAILURE_CLASSES),))
            # asset 为 dict 时浅拷贝已原样保留，不补字段、不拒绝缺字段（旧夹具无 asset 亦照常）。
            asset = fact.get("asset")
            if isinstance(asset, dict):
                product = str(asset.get("product", "") or "").strip()
                if product and product != "未识别到指纹":
                    banner = str(asset.get("banner", "") or "").strip()
                    refs = asset.get("evidence_refs")
                    has_refs = isinstance(refs, list) and any(
                        str(r).strip() for r in refs)
                    if not banner and not has_refs:
                        msg = ("fact=%s asset.product=%s 未带 banner/evidence_refs，"
                               "一手身份证据不足（只警告不拒绝）" %
                               (fact["id"], product))
                        asset_warnings.append(msg)
                        print("[WARN] " + msg, file=sys.stderr)
            state["facts"].append(fact)
            added_facts = 1

        added_findings = 0
        if finding is not None:
            if not isinstance(finding, dict):
                raise CommandError("bad_finding", "--finding must be a JSON object")
            finding = dict(finding)
            if "id" in finding:
                finding_id = finding.get("id")
                if not isinstance(finding_id, str) or not re.match(r"^FND-\d+$", finding_id):
                    raise CommandError("bad_finding",
                                       "finding id must be a string matching ^FND-\\d+$")
                if any(isinstance(old, dict) and old.get("id") == finding_id
                       for old in state["findings"]):
                    raise CommandError("duplicate_id",
                                       "finding id already exists: %s" % finding_id)
            else:
                finding["id"] = next_id(state["findings"], "FND")
            finding["intent_id"] = args.id
            finding.setdefault("status", "lead")
            if finding.get("status") not in ("lead", "confirmed"):
                raise CommandError("bad_finding",
                                   "status must be one of ('lead', 'confirmed')")
            finding_type = finding.get("type")
            if not isinstance(finding_type, str) or not finding_type.strip():
                raise CommandError("bad_finding", "type must be a non-empty string")
            if finding["status"] == "confirmed":
                evidence = finding.get("evidence")
                if not isinstance(evidence, str) or not evidence.strip():
                    raise CommandError("bad_finding",
                                       "confirmed finding requires non-empty evidence")
            state["findings"].append(finding)
            added_findings = 1

        # worker done 与 finding 都会唤醒 planner（engine.go:1155 / 877 的边沿触发）。
        triggers = [make_trigger("done", args.id)]
        if finding is not None:
            triggers.append(make_trigger("finding", finding["id"]))
        if extra_triggers:
            for tr in extra_triggers:
                triggers.append({"kind": tr["kind"], "ref": tr.get("ref", args.id),
                                 "ts": now_iso()})
        state["triggers"].extend(triggers)
        atomic_write_json(args.state, state)
    return {"ok": True, "id": args.id, "state": args.state_to,
            "facts_added": added_facts, "findings_added": added_findings,
            "triggers_added": len(triggers), "asset_warnings": asset_warnings}


def cmd_add_intents(args):
    with open(args.source, "r", encoding="utf-8") as fh:
        payload = json.load(fh)
    candidates = payload.get("intents", payload) if isinstance(payload, dict) else payload
    if not isinstance(candidates, list):
        raise CommandError("bad_source", "expected a JSON array or {intents:[...]}")
    if not (1 <= len(candidates) <= MAX_ADD_BATCH):
        raise CommandError("batch_too_large", "need 1..%d intents, got %d" %
                           (MAX_ADD_BATCH, len(candidates)))
    with file_lock(args.state):
        state = load_state(args.state)
        existing = [it.get("summary", "") for it in state["intents"]]
        existing_ids = set(str(it.get("id", "")) for it in state["intents"])
        added = []
        for raw in candidates:
            if not isinstance(raw, dict):
                raise CommandError("bad_intent", "each intent must be an object")
            summary = str(raw.get("summary", "")).strip()
            if not summary:
                raise CommandError("bad_intent", "summary is required")
            # 与已有意图（含 done/exhausted）及本批已加入的逐条比对：相似即跳过。
            if any(is_similar(summary, seen) for seen in existing):
                continue
            raw_id = raw.get("id")
            if raw_id:
                if not isinstance(raw_id, str):
                    raise CommandError("bad_intent", "id must be a string")
                if raw_id in existing_ids:
                    raise CommandError("duplicate_id",
                                       "intent id already exists: %s" % raw_id)
                item_id = raw_id
            else:
                item_id = next_id(state["intents"], "I")
            item = {
                "id": item_id,
                "summary": summary,
                "state": "open",
                "priority": int(raw.get("priority", 0) or 0),
                "payload": raw.get("payload", {}),
                "goal_id": raw.get("goal_id", ""),
                "created_at": now_iso(),
            }
            for extra in ("owner", "claim_at", "finished_at"):
                if extra in raw:
                    item[extra] = raw[extra]
            state["intents"].append(item)
            existing.append(summary)
            existing_ids.add(item_id)
            added.append(item["id"])
        if added:
            atomic_write_json(args.state, state)
    return {"ok": True, "added": added,
            "skipped": len(candidates) - len(added), "total_intents": len(state["intents"])}


def cmd_add_goal(args):
    """追加一个 open 目标；id 缺省 next_id(goals, "G")，显式 id 须唯一。"""
    text = str(args.text or "").strip()
    if not text:
        raise CommandError("bad_goal", "text is required")
    with file_lock(args.state):
        state = load_state(args.state)
        existing_ids = set(str(g.get("id", "")) for g in state["goals"]
                           if isinstance(g, dict))
        if getattr(args, "id", None):
            gid = str(args.id)
            if gid in existing_ids:
                raise CommandError("duplicate_id", "goal id already exists: %s" % gid)
        else:
            gid = next_id(state["goals"], "G")
        goal = {"id": gid, "text": text, "state": "open", "created_at": now_iso()}
        if getattr(args, "target", None):
            goal["target"] = args.target
        if getattr(args, "criteria", None):
            goal["criteria"] = args.criteria
        state["goals"].append(goal)
        atomic_write_json(args.state, state)
    return {"ok": True, "id": gid, "state": "open", "goal": goal}


def cmd_set_goal(args):
    """判定目标 open/met：met 写 met_at/met_note/evidence_id 并追加 goal trigger。"""
    if args.state_to not in GOAL_STATES:
        raise CommandError("bad_goal_state", "state must be one of %s" % (GOAL_STATES,))
    with file_lock(args.state):
        state = load_state(args.state)
        goal = next((g for g in state["goals"]
                     if isinstance(g, dict) and g.get("id") == args.id), None)
        if goal is None:
            raise CommandError("goal_not_found", args.id)
        evidence = getattr(args, "evidence", None)
        if args.state_to == "met" and evidence:
            found = any(isinstance(f, dict) and f.get("id") == evidence
                        for f in state["findings"])
            if not found:
                raise CommandError("finding_not_found", evidence)
        if args.state_to == "met":
            goal["state"] = "met"
            goal["met_at"] = now_iso()
            goal["met_note"] = getattr(args, "note", None) or ""
            if evidence:
                goal["evidence_id"] = evidence
            state["triggers"].append(make_trigger("goal", args.id))
            trigger_added = True
        else:
            # 回到 open 时清理 met 判定痕迹（保留历史由 note/trigger 承载）。
            goal["state"] = "open"
            goal.pop("met_at", None)
            goal.pop("met_note", None)
            goal.pop("evidence_id", None)
            trigger_added = False
        atomic_write_json(args.state, state)
    return {"ok": True, "id": args.id, "state": goal["state"],
            "trigger_added": trigger_added, "goal": goal}


def cmd_status(args):
    state = load_state(args.state)

    def count(rows, key):
        out = {}
        for row in rows:
            value = str(row.get(key, "") or "")
            out[value] = out.get(value, 0) + 1
        return out

    intents = count(state["intents"], "state")
    goals = count(state["goals"], "state")
    return {
        "intents": {"total": len(state["intents"]), "by_state": intents,
                    "open": intents.get("open", 0), "running": intents.get("running", 0)},
        "goals": {"total": len(state["goals"]), "by_state": goals,
                  "open": goals.get("open", 0), "met": goals.get("met", 0),
                  "all_met": bool(state["goals"]) and goals.get("open", 0) == 0
                             and goals.get("met", 0) == len(state["goals"])},
        "facts": {"total": len(state["facts"]),
                  "by_evidence_tier": count(state["facts"], "evidence_tier"),
                  "by_failure_class": count(state["facts"], "failure_class")},
        "findings": {"total": len(state["findings"])},
        "triggers": {"total": len(state["triggers"]),
                     "by_kind": count(state["triggers"], "kind")},
    }


def cmd_asset_facts(args):
    """列出 state.facts[] 中 asset 为非空对象的 fact——下游 fact_to_evidence.py 的读取入口。

    不修改 state；每条输出 id/summary/asset/intent_id。给 --out 时写 JSON 数组到文件，
    stdout 回报计数；不给 --out 时直接把 JSON 数组写到 stdout。
    """
    state = load_state(args.state)
    rows = []
    for fact in state["facts"]:
        asset = fact.get("asset")
        if not isinstance(asset, dict) or not asset:
            continue
        rows.append({"id": fact.get("id", ""), "summary": fact.get("summary", ""),
                     "asset": asset, "intent_id": fact.get("intent_id", "")})
    if getattr(args, "out", None):
        with open(args.out, "w", encoding="utf-8") as fh:
            json.dump(rows, fh, ensure_ascii=False, indent=2)
            fh.write("\n")
        return {"ok": True, "count": len(rows), "out": str(args.out)}
    return rows


def cmd_drain_triggers(args):
    with file_lock(args.state):
        state = load_state(args.state)
        drained = state["triggers"]
        state["triggers"] = []
        atomic_write_json(args.state, state)
    return {"triggers": drained, "count": len(drained)}


def build_parser():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    subs = parser.add_subparsers(dest="cmd", required=True)

    def state_arg(sub):
        sub.add_argument("--state", required=True, help="state.json 路径")

    p = subs.add_parser("frontier", help="列出 state=open 的意图")
    state_arg(p)

    p = subs.add_parser("claim", help="原子 CAS：open -> running")
    state_arg(p)
    p.add_argument("--id", required=True)
    p.add_argument("--worker", required=True)

    p = subs.add_parser("claim-batch", help="一次文件锁内批量领取多意图并分配不同 owner")
    state_arg(p)
    p.add_argument("--worker", required=True,
                   help="worker id 前缀；未给 --workers 时生成 <前缀>-1..N")
    p.add_argument("--workers", help="显式逗号分隔的 worker id 列表（一人一条）")
    p.add_argument("--limit", required=True, type=int, help="最多领取的意图数")

    p = subs.add_parser("reap", help="把 claim_at 超时的 running 意图归还 open")
    state_arg(p)
    p.add_argument("--older-than", required=True, type=float, dest="older_than",
                   help="claim_at 距现在超过该秒数才 reap")

    p = subs.add_parser("writeback", help="owner 校验后写终态 + fact/finding/trigger")
    state_arg(p)
    p.add_argument("--id", required=True)
    p.add_argument("--worker", required=True)
    p.add_argument("--state-to", required=True, choices=TERMINAL_STATES)
    p.add_argument("--fact", help="JSON 对象或存有 JSON 的文件路径")
    p.add_argument("--finding", help="JSON 对象或存有 JSON 的文件路径")
    p.add_argument("--triggers", help="JSON 数组或存有 JSON 的文件路径")

    p = subs.add_parser("add-intents", help="批量追加意图（≤4，摘要相似去重）")
    state_arg(p)
    p.add_argument("--from", dest="source", required=True, help="意图 JSON 文件")

    p = subs.add_parser("status", help="意图/目标/fact 统计")
    state_arg(p)

    p = subs.add_parser("add-goal", help="追加 open 目标")
    state_arg(p)
    p.add_argument("--text", required=True, help="目标文本")
    p.add_argument("--id", help="显式目标 id（缺省 G-001 递增）")
    p.add_argument("--target", help="目标地址（可选）")
    p.add_argument("--criteria", help="验收条件（可选）")

    p = subs.add_parser("set-goal", help="判定目标 open/met（可附 evidence finding id）")
    state_arg(p)
    p.add_argument("--id", required=True, help="目标 id")
    p.add_argument("--state-to", required=True, dest="state_to",
                   help="open 或 met")
    p.add_argument("--evidence", help="finding id（仅校验存在，不要求 confirmed）")
    p.add_argument("--note", help="判定说明")

    p = subs.add_parser("asset-facts", help="列出含非空 asset 的 fact（下游适配层读取入口）")
    state_arg(p)
    p.add_argument("--out", help="JSON 数组输出路径；不给则数组直接写到 stdout")

    p = subs.add_parser("drain-triggers", help="读并清空 triggers（debounce 批量）")
    state_arg(p)
    return parser


HANDLERS = {
    "frontier": cmd_frontier,
    "claim": cmd_claim,
    "claim-batch": cmd_claim_batch,
    "reap": cmd_reap,
    "writeback": cmd_writeback,
    "add-intents": cmd_add_intents,
    "status": cmd_status,
    "add-goal": cmd_add_goal,
    "set-goal": cmd_set_goal,
    "asset-facts": cmd_asset_facts,
    "drain-triggers": cmd_drain_triggers,
}


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        result = HANDLERS[args.cmd](args)
        rc = 0 if not isinstance(result, dict) or result.get("ok", True) else 2
    except CommandError as exc:
        result = {"ok": False, "reason": exc.reason, "detail": exc.detail}
        rc = 3 if exc.reason == "lock_timeout" else 2
    except (OSError, ValueError, KeyError, TypeError) as exc:
        result = {"ok": False, "reason": "io_or_json_error", "detail": str(exc)}
        rc = 4
    text = json.dumps(result, ensure_ascii=False)
    print(text)
    if rc:
        print(text, file=sys.stderr)
    return rc


if __name__ == "__main__":
    sys.exit(main())
