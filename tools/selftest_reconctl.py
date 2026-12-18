#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""reconctl.py 自测：CLI 六命令 + 状态机 + worker 契约 + 投影层（≥10 夹具）。

用法：python tools/selftest_reconctl.py
不触任何真实目标：合成工作区 + --no-light + 合成 result。
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.abspath(__file__))
RECONCTL = os.path.join(ROOT, "reconctl.py")
PY = sys.executable
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

EXPECTED_STAGES = [
    ("T0", [], "scripts_ok"),
    ("S0", ["T0"], "waf_classified + items_done"),
    ("S1", ["S0"], "items_done + reviews_pass"),
    ("S2", ["S1"], "catalogue_done + matrix_diff_zero"),
    ("S3", ["S2"], "items_done + checks_pass"),
    ("S3.5", ["S3"], "gain_done_or_downgrade"),
    ("S4", ["S3.5"], "review_done + verdict_written"),
    ("S5", ["S4"], "gates_green + report_exists"),
]
EXPECTED_CONTRACT = ("id", "type", "task", "judge", "checks", "context")
EXPECTED_CONTEXT = ("endpoint_id", "method", "url", "path", "auth_state", "params",
                    "baseline_state", "facts", "clues", "s1_evidence", "evidence_refs")


def run_cli(*args, timeout=300):
    r = subprocess.run([PY, RECONCTL] + list(args), capture_output=True, text=True,
                       encoding="utf-8", errors="replace", cwd=ROOT, timeout=timeout)
    return r.returncode, r.stdout, r.stderr


def last_json(text):
    for line in reversed((text or "").splitlines()):
        s = line.strip()
        if s.startswith("{") or s.startswith("["):
            try:
                return json.loads(s)
            except ValueError:
                continue
    return None


def make_catalogue(ws, tags):
    os.makedirs(os.path.join(ws, "evidence"), exist_ok=True)
    recs = []
    for i, tag in enumerate(tags):
        recs.append({
            "id": "ep%02d" % i, "key": "ep%02d" % i, "path": "/api/e%d" % i,
            "method": "GET", "url": "https://synth.invalid/api/e%d" % i,
            "auth_state": "anon", "dispatch_tag": tag,
            "params": [{"name": "q", "location": "query"}],
            "baseline_state": {"status": 200, "body_len": 100 + i},
            "evidence_refs": {"body_len": 100 + i, "body_sha1_8": "abc%04d" % i},
            "s1_head_status": 200,
        })
    with open(os.path.join(ws, "evidence", "api_catalogue.json"), "w", encoding="utf-8") as fh:
        json.dump({"catalogue": recs}, fh, ensure_ascii=False)


def claim_one(ws):
    rc, out, err = run_cli("next", "--workspace", ws)
    doc = last_json(out)
    if rc != 0 or not isinstance(doc, dict) or doc.get("status") in ("empty", "error"):
        raise AssertionError("next 未认领到工作项: rc=%s out=%s err=%s" % (rc, out, err))
    return doc


def result_file(result, tmpdir, tag):
    path = os.path.join(tmpdir, "result_%s.json" % tag)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(result, fh, ensure_ascii=False)
    return path


def queue_status(ws, item_id):
    return queue_status_at(ws, "work_queue.jsonl", item_id)


def queue_status_at(ws, queue_name, item_id):
    q = os.path.join(ws, "evidence", queue_name)
    r = subprocess.run([PY, os.path.join(ROOT, "work_queue.py"), "list", "--queue", q],
                       capture_output=True, text=True, encoding="utf-8", errors="replace")
    for it in json.loads(r.stdout):
        if it["id"] == item_id:
            return it["status"]
    return None


def make_review_queue(ws, n=5):
    """合成 S4 复核队列：n 个 pending review 项，payload 带 finding_id 等复核字段。"""
    os.makedirs(os.path.join(ws, "evidence"), exist_ok=True)
    items = []
    for i in range(1, n + 1):
        items.append({
            "id": "RV-SELFTEST-%03d" % i, "type": "review",
            "payload": {
                "finding_id": "F-SELFTEST-%03d" % i,
                "finding_ref": "findings/F-SELFTEST-%03d.json" % i,
                "vuln_class": "4.1", "severity": "待复核定级", "round": 1,
                "evidence_paths": ["evidence/selftest_base.txt"],
                "discoverer": "w-selftest", "note": "selftest review item",
            },
            "status": "pending", "claim_by": "", "claim_at": "", "result": None,
        })
    with open(os.path.join(ws, "evidence", "review_queue.jsonl"), "w", encoding="utf-8") as fh:
        for it in items:
            fh.write(json.dumps(it, ensure_ascii=False) + "\n")
    return items


def claim_review(ws):
    rc, out, err = run_cli("next", "--type", "review", "--queue", "review_queue.jsonl",
                           "--workspace", ws)
    doc = last_json(out)
    if rc != 0 or not isinstance(doc, dict) or doc.get("status") in ("empty", "error"):
        raise AssertionError("next --queue review 未认领: rc=%s out=%s err=%s" % (rc, out, err))
    return doc


class ReconctlSelftest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="reconctl_selftest_")
        cls.ws = os.path.join(cls.tmp, "ws_main")
        make_catalogue(cls.ws, ["unauth", "sqli", "idor", "logic",
                                "bruteforce", "infoleak", "upload", "other"])
        rc, out, err = run_cli("init", "--target", "https://synth.invalid",
                               "--workspace", cls.ws, "--no-light", timeout=600)
        cls.init_rc, cls.init_out, cls.init_err = rc, out, err
        cls.rws = os.path.join(cls.tmp, "ws_review")
        cls.review_items = make_review_queue(cls.rws)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def _base_result(self, item_id, checks=(6,)):
        return {"id": item_id, "worker": "selftest-worker", "terminal_state": "clear",
                "finding_candidate": [], "evidence_refs": [],
                "reason": "selftest", "checks": list(checks),
                "claim_at": "2026-01-01T00:00:00+00:00", "done_at": "2026-01-01T00:01:00+00:00"}

    def _review_result(self, finding_id="F-SELFTEST-001", **overrides):
        r = {"finding_id": finding_id, "conclusion": "confirm", "class": "III",
             "challenge": "selftest 残余观察（III 类不阻断）",
             "evidence_ids": ["BASE-1", "DIFF-1", "PROOF-1"],
             "baseline_id": "BASE-1", "proof_id": "PROOF-1", "control_id": "DIFF-1",
             "evidence_hash": "a" * 64, "verified_at": "2026-12-14T20:00:00+08:00",
             "reviewer_id": "selftest-reviewer"}
        r.update(overrides)
        return r

    # --- 夹具 1：--help 六命令齐全
    def test_01_help_six_commands(self):
        rc, out, err = run_cli("--help")
        self.assertEqual(rc, 0, err)
        for cmd in ("init", "next", "submit", "status", "closeout"):
            self.assertIn(cmd, out)
        self.assertIn("reconctl", out)

    # --- 夹具 2：init 建 state.json + work_queue
    def test_02_init_creates_state_and_queue(self):
        self.assertEqual(self.init_rc, 0, self.init_err)
        self.assertTrue(os.path.isfile(os.path.join(self.ws, ".reconctl", "state.json")))
        q = os.path.join(self.ws, "evidence", "work_queue.jsonl")
        self.assertTrue(os.path.isfile(q))
        with open(q, "r", encoding="utf-8") as fh:
            n = sum(1 for line in fh if line.strip())
        self.assertGreater(n, 0)
        doc = last_json(self.init_out)
        self.assertEqual(doc.get("status"), "ok")
        self.assertEqual(doc.get("work_items"), n)

    # --- 夹具 3：next 输出 worker 契约字段齐全
    def test_03_next_contract_fields(self):
        item = claim_one(self.ws)
        for key in EXPECTED_CONTRACT:
            self.assertIn(key, item)
        for key in EXPECTED_CONTEXT:
            self.assertIn(key, item["context"])
        self.assertTrue(item["task"])
        self.assertTrue(item["judge"])
        self.assertTrue(isinstance(item["checks"], list) and item["checks"])

    # --- 夹具 4：next 原子认领（两次不同 item）
    def test_04_next_atomic_claim(self):
        a = claim_one(self.ws)
        b = claim_one(self.ws)
        self.assertNotEqual(a["id"], b["id"])

    # --- 夹具 5：next 无可用项返回 empty rc=0
    def test_05_next_empty(self):
        ws = os.path.join(self.tmp, "ws_empty")
        make_catalogue(ws, ["不测"])
        rc, _out, err = run_cli("init", "--target", "https://synth.invalid",
                                "--workspace", ws, "--no-light", timeout=600)
        self.assertEqual(rc, 0, err)
        rc, out, err = run_cli("next", "--workspace", ws)
        self.assertEqual(rc, 0, err)
        doc = last_json(out)
        self.assertEqual(doc.get("status"), "empty")
        self.assertIn("reason", doc)

    # --- 夹具 6：submit 缺 checks ⇒ 拒绝并 release
    def test_06_submit_missing_checks_rejected(self):
        item = claim_one(self.ws)
        result = self._base_result(item["id"])
        result.pop("checks")
        rc, out, err = run_cli("submit", "--id", item["id"],
                               "--result", result_file(result, self.tmp, "nochecks"),
                               "--workspace", self.ws)
        self.assertNotEqual(rc, 0)
        doc = last_json(out)
        self.assertEqual(doc.get("status"), "rejected")
        self.assertEqual(doc.get("stage"), "schema")
        self.assertIn("missing field: checks", doc.get("errors", []))
        self.assertEqual(queue_status(self.ws, item["id"]), "pending")

    # --- 夹具 7：submit 完整 result ⇒ done + subset 机检被调用
    def test_07_submit_pass_marks_done_and_invokes_subset(self):
        item = claim_one(self.ws)
        result = self._base_result(item["id"], checks=[6])
        rc, out, err = run_cli("submit", "--id", item["id"],
                               "--result", result_file(result, self.tmp, "pass"),
                               "--workspace", self.ws, timeout=600)
        self.assertEqual(rc, 0, (out, err))
        doc = last_json(out)
        self.assertEqual(doc.get("status"), "accepted")
        self.assertEqual(doc.get("decision"), "pass")
        import reconctl
        self.assertTrue(doc["subset"]["pass"])
        self.assertGreater(doc["subset"]["items_total"], 0)  # closeout_check 实跑并产出对账条目
        self.assertEqual(doc["subset"]["tool"], reconctl.TOOL_PATHS["closeout_check"])
        self.assertEqual(queue_status(self.ws, item["id"]), "done")
        with open(os.path.join(self.ws, ".reconctl", "state.json"), encoding="utf-8") as fh:
            state = json.load(fh)
        self.assertTrue(any(r["pass"] for r in state["subset_records"]))

    # --- 夹具 8：status 输出阶段表 + 队列统计 + 下一可用 type
    def test_08_status_stage_table(self):
        rc, out, err = run_cli("status", "--workspace", self.ws)
        self.assertEqual(rc, 0, err)
        doc = last_json(out)
        self.assertEqual([r["stage"] for r in doc["stage_table"]], [s[0] for s in EXPECTED_STAGES])
        self.assertIn("queue_stats", doc)
        self.assertIn("next_type", doc)
        self.assertIn("subset_checks", doc)
        self.assertGreater(doc["subset_checks"]["count"], 0)

    # --- 夹具 9：closeout 调四机检
    def test_09_closeout_four_checks(self):
        rc, out, err = run_cli("closeout", "--workspace", self.ws, timeout=600)
        doc = last_json(out)
        self.assertIsNotNone(doc, err)
        self.assertEqual([c["name"] for c in doc["checks"]],
                         ["closeout", "matrix", "todo", "egress"])
        self.assertIn("report_exists", doc)
        self.assertEqual(doc["green"], rc == 0)

    # --- 夹具 10：状态机硬前置（S2 前必须 S1 done）
    def test_10_stage_hard_dependency(self):
        import reconctl
        saved = dict(reconctl.STAGE_CHECKERS)
        try:
            reconctl.STAGE_CHECKERS["S1"] = lambda *a: (False, "S1 判据未过", {})
            reconctl.STAGE_CHECKERS["S2"] = lambda *a: (True, "S2 判据自身过", {})
            state = reconctl.new_state(self.ws, "https://synth.invalid", "", True)
            state["init"]["recon_local_rc"] = 0
            stages = reconctl.compute_stages(self.ws, state, [])
            self.assertFalse(stages["S2"]["done"])
            self.assertIn("前置未完成(S1)", stages["S2"]["detail"])
            self.assertTrue(stages["S2"]["evidence"] == {})
        finally:
            reconctl.STAGE_CHECKERS.clear()
            reconctl.STAGE_CHECKERS.update(saved)

    # --- 夹具 11：subset 机检不命中 ⇒ fail-closed + release
    def test_11_subset_fail_releases(self):
        item = claim_one(self.ws)
        result = self._base_result(item["id"], checks=[999999])
        rc, out, err = run_cli("submit", "--id", item["id"],
                               "--result", result_file(result, self.tmp, "fail"),
                               "--workspace", self.ws, timeout=600)
        self.assertEqual(rc, 1, (out, err))
        doc = last_json(out)
        self.assertEqual(doc.get("decision"), "fail")
        self.assertFalse(doc["subset"]["pass"])
        self.assertEqual(queue_status(self.ws, item["id"]), "pending")

    # --- 夹具 12：投影层 finding_candidate ⇒ findings status=pending
    def test_12_projection_findings_pending(self):
        item = claim_one(self.ws)
        result = self._base_result(item["id"], checks=[6])
        result["finding_candidate"] = [{"type": "unauth", "detail": "selftest finding"}]
        result["evidence_refs"] = ["synth://evidence/1"]
        rc, out, err = run_cli("submit", "--id", item["id"],
                               "--result", result_file(result, self.tmp, "finding"),
                               "--workspace", self.ws, timeout=600)
        self.assertEqual(rc, 0, (out, err))
        written = last_json(out)["projection"]["findings_written"]
        self.assertEqual(len(written), 1)
        with open(written[0], encoding="utf-8") as fh:
            doc = json.load(fh)
        self.assertEqual(doc["status"], "pending")
        self.assertEqual(doc["id"], item["id"])

    # --- 夹具 13：STAGES 表与规格逐字一致
    def test_13_stages_table_exact(self):
        import reconctl
        self.assertEqual([(s, d, w) for s, d, w in reconctl.STAGES], EXPECTED_STAGES)

    # --- 夹具 14：所有工具路径为绝对路径且文件存在；closeout_check 支持 --subset
    def test_14_tool_paths_absolute_existing_and_subset_capable(self):
        import reconctl
        expected = ("closeout_check", "matrix_audit", "todo_audit", "verify_egress",
                    "work_queue", "build_s3_queue", "recon_bundle")
        self.assertEqual(tuple(sorted(reconctl.TOOL_PATHS)), tuple(sorted(expected)))
        for name, path in reconctl.TOOL_PATHS.items():
            self.assertTrue(os.path.isabs(path), "%s 非绝对路径: %s" % (name, path))
            self.assertTrue(os.path.isfile(path), "%s 文件不存在: %s" % (name, path))
        closeout = reconctl.TOOL_PATHS["closeout_check"]
        self.assertTrue(closeout.startswith(reconctl.RULES_ROOT + os.sep),
                        "closeout_check 必须指向本工作区 tools，实际=%s" % closeout)
        self.assertNotEqual(closeout, os.path.join(reconctl.BASE_TOOLS, "closeout_check.py"))
        r = subprocess.run([PY, closeout, "--help"], capture_output=True, text=True,
                           encoding="utf-8", errors="replace", timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("--subset", r.stdout + r.stderr)
        self.assertTrue(reconctl._subset_supported(closeout))

    # --- 夹具 15：submit 链实际调用带 --subset 的现行版，不报 unrecognized arguments
    def test_15_subset_uses_rules_root_closeout(self):
        import reconctl
        subset = reconctl.run_subset_check(self.ws, [6])
        self.assertEqual(subset["tool"], reconctl.TOOL_PATHS["closeout_check"])
        self.assertNotIn("unrecognized", subset["stdout_tail"] + subset["stderr_tail"])
        self.assertNotIn("--subset", subset["stderr_tail"])
        self.assertTrue(subset["pass"], subset)

    # --- 夹具 16：next --queue review_queue.jsonl 从复核队列认领 + 复核 worker 契约
    def test_16_next_review_queue_and_contract(self):
        item = claim_review(self.rws)
        self.assertEqual(item["type"], "review")
        self.assertEqual(item["id"], "RV-SELFTEST-001")
        self.assertIn("复核 finding F-SELFTEST-001 的结论 I/II/III/IV 分类", item["task"])
        self.assertIn("I/II", item["judge"])
        self.assertIn("III", item["judge"])
        self.assertIn("三件套", item["judge"])
        self.assertEqual(item["checks"], ["item29b", "item32", "item34"])
        self.assertEqual(item["context"]["finding_id"], "F-SELFTEST-001")
        self.assertEqual(queue_status_at(self.rws, "review_queue.jsonl", item["id"]), "claimed")
        # --queue 仅作用于本次调用，不改默认队列
        import reconctl
        self.assertTrue(reconctl.queue_path(self.rws, {}).endswith("work_queue.jsonl"))

    # --- 夹具 17：submit 复核 schema（8 字段）被接受，不被 schema 拒绝
    def test_17_submit_review_schema_accepted(self):
        item = claim_review(self.rws)
        num = int(item["id"][-3:])
        result = self._review_result(finding_id="F-SELFTEST-%03d" % num)
        rc, out, err = run_cli("submit", "--id", item["id"],
                               "--result", result_file(result, self.tmp, "review_%03d" % num),
                               "--queue", "review_queue.jsonl", "--workspace", self.rws)
        self.assertEqual(rc, 0, (out, err))
        doc = last_json(out)
        self.assertEqual(doc.get("status"), "accepted")
        self.assertEqual(doc.get("decision"), "pass")
        self.assertEqual(doc.get("schema"), "review")
        self.assertTrue(doc["subset"]["pass"])
        self.assertEqual(doc["subset"]["checks"], ["item29b", "item32", "item34"])
        self.assertEqual(queue_status_at(self.rws, "review_queue.jsonl", item["id"]), "done")

    # --- 夹具 18：复核投影写 review-log + 专件，不改 findings/matrix（写者分离）
    def test_18_review_projection_writer_separation(self):
        item = claim_review(self.rws)
        num = int(item["id"][-3:])
        result = self._review_result(finding_id="F-SELFTEST-%03d" % num,
                                     conclusion="reject", **{"class": "I"})
        rc, out, err = run_cli("submit", "--id", item["id"],
                               "--result", result_file(result, self.tmp, "review_proj_%03d" % num),
                               "--queue", "review_queue.jsonl", "--workspace", self.rws)
        self.assertEqual(rc, 0, (out, err))
        doc = last_json(out)
        proj = doc["projection"]
        self.assertEqual(proj["findings_written"], [])
        self.assertEqual(proj["matrix_delta"], "")
        log = os.path.join(self.rws, "review-log.md")
        self.assertTrue(os.path.isfile(log))
        with open(log, encoding="utf-8") as fh:
            text = fh.read()
        self.assertIn("F-SELFTEST-%03d" % num, text)
        self.assertIn("reject", text)
        self.assertIn("| I |", text)
        self.assertTrue(os.path.isfile(proj["review_note"]))
        fdir = os.path.join(self.rws, "findings")
        if os.path.isdir(fdir):
            self.assertEqual([f for f in os.listdir(fdir) if f.startswith("reconctl_")], [])
            self.assertFalse(os.path.isfile(os.path.join(fdir, "F-SELFTEST-%03d.json" % num)))
        self.assertFalse(os.path.isfile(
            os.path.join(self.rws, ".reconctl", "coverage-matrix.delta.jsonl")))

    # --- 夹具 19：默认 schema（9 字段）行为不变（回归）
    def test_19_default_schema_regression(self):
        import reconctl
        item = claim_one(self.ws)  # 无 --queue ⇒ work_queue
        result = self._base_result(item["id"], checks=[6])
        rc, out, err = run_cli("submit", "--id", item["id"],
                               "--result", result_file(result, self.tmp, "regress"),
                               "--workspace", self.ws, timeout=600)
        self.assertEqual(rc, 0, (out, err))
        doc = last_json(out)
        self.assertEqual(doc.get("status"), "accepted")
        self.assertEqual(doc.get("schema"), "test")
        self.assertEqual(doc["subset"]["tool"], reconctl.TOOL_PATHS["closeout_check"])
        self.assertEqual(queue_status(self.ws, item["id"]), "done")
        self.assertFalse(os.path.isfile(os.path.join(self.ws, "review-log.md")))

    # --- 夹具 20：复核 schema 缺字段 ⇒ schema 拒绝而非机检拒绝
    def test_20_review_schema_missing_field_rejected(self):
        item = claim_review(self.rws)
        result = self._review_result()
        result.pop("evidence_hash")
        rc, out, err = run_cli("submit", "--id", item["id"],
                               "--result", result_file(result, self.tmp, "review_bad"),
                               "--queue", "review_queue.jsonl", "--workspace", self.rws)
        self.assertNotEqual(rc, 0)
        doc = last_json(out)
        self.assertEqual(doc.get("stage"), "schema")
        self.assertEqual(doc.get("schema"), "review")
        self.assertIn("missing field: evidence_hash", doc["errors"])
        self.assertEqual(queue_status_at(self.rws, "review_queue.jsonl", item["id"]), "pending")


if __name__ == "__main__":
    unittest.main(verbosity=2)
