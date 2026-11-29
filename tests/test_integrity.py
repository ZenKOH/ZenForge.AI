import copy
import json
import sqlite3
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from zenforge.engine import GateError
from zenforge.integrity import IntegrityEngine, event, replay


def diamond():
    return {"stages": [
        {"id": "a", "skill": "intent-discovery", "criteria": ["x", "y"], "depends": []},
        {"id": "b", "skill": "code-review", "criteria": ["x"], "depends": ["a"]},
        {"id": "c", "skill": "code-review", "criteria": ["x"], "depends": ["a"]},
        {"id": "d", "skill": "release-assurance", "criteria": ["x"], "depends": ["b", "c"]},
        {"id": "e", "skill": "intent-discovery", "criteria": ["x"], "depends": []}]}


class IntegrityTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.db = self.root / "new.sqlite3"
        self.eng = IntegrityEngine(self.db)
        self.run = self.eng.start("diamond", "Test", diamond())["run"]
        self.file = self.root / "evidence.txt"
        self.file.write_text("synthetic reviewed artefact")

    def status(self):
        return self.eng.status(self.run)

    def rec(self, sid, c="x", result="pass"):
        return self.eng.record(self.run, self.status()["revision"], sid, c, self.file, "reviewer", result)

    def approve(self, sid):
        return self.eng.approve(self.run, self.status()["revision"], sid, "owner", True)

    def fill(self, sid):
        for c in self.status()["stages"][sid]["criteria"]:
            self.rec(sid, c)
        self.approve(sid)

    def test_zf01_state_machine(self):
        with self.assertRaises(GateError):
            self.rec("b")
        self.rec("a")
        with self.assertRaises(GateError):
            self.approve("a")
        self.rec("a", "y")
        self.approve("a")
        self.assertEqual(self.status()["stages"]["b"]["state"], "ready")
        with self.assertRaises(GateError):
            self.approve("a")
        for sid in ("b", "c", "d", "e"):
            self.fill(sid)
        self.assertTrue(self.status()["complete"])

    def test_zf02_graph(self):
        for dep in ("missing", "b"):
            d = diamond()
            d["stages"][0]["depends"] = [dep]
            with self.assertRaises(GateError):
                self.eng.start("bad", "Bad", d)
        self.fill("e")
        self.assertEqual(self.status()["stages"]["a"]["state"], "ready")

    def test_zf03_roundtrip(self):
        self.rec("a", result="fail")
        self.fill("a")
        bundle = self.eng.export(self.run)
        cp = self.eng.checkpoint(self.run)
        other = IntegrityEngine(self.root / "restore.sqlite3")
        self.assertEqual(other.import_bundle(json.loads(json.dumps(bundle)), cp), self.status())
        self.assertEqual(other.export(self.run), bundle)
        with self.assertRaises(GateError):
            other.import_bundle(bundle, cp)
        with self.assertRaises(GateError):
            other.import_bundle(bundle, None)
        with self.assertRaises(GateError):
            other.import_bundle({"schema": 1, "events": bundle["events"]}, cp)

    def test_zf04_cascade(self):
        for sid in ("a", "b", "c", "d", "e"):
            self.fill(sid)
        self.eng.revoke(self.run, self.status()["revision"], "b", "owner", "new information")
        s = self.status()["stages"]
        self.assertEqual([s[k]["state"] for k in ("a", "b", "c", "d", "e")],
                         ["approved", "ready", "approved", "blocked", "approved"])
        self.assertEqual(s["b"]["criteria"]["x"], "missing")
        self.assertEqual(s["d"]["criteria"]["x"], "missing")
        self.assertTrue(any(x["kind"] == "approve" for x in self.eng.export(self.run)["events"]))
        with self.assertRaises(GateError):
            self.eng.revoke(self.run, self.status()["revision"], "b", "owner", "repeat")
        self.fill("b")
        with self.assertRaises(GateError):
            self.approve("d")

    def test_zf05_reopen_epoch(self):
        self.fill("a")
        before = self.status()["revision"]
        self.eng.reopen(self.run, before, "a", "owner", "changed brief")
        with self.assertRaises(GateError):
            self.eng.approve(self.run, before, "a", "owner", True)
        self.assertEqual(self.status()["stages"]["a"]["epoch"], 1)
        self.assertEqual(self.status()["stages"]["d"]["epoch"], 1)
        self.assertEqual(self.status()["stages"]["e"]["epoch"], 0)
        with self.assertRaises(GateError):
            self.approve("a")

    def test_zf06_restart_frozen(self):
        from unittest.mock import patch
        prompt = self.eng.prompt(self.run, "a")
        self.rec("a", result="fail")
        with patch("zenforge.integrity.skill", side_effect=RuntimeError("changed registry")):
            recovered = IntegrityEngine(self.db)
            self.assertEqual(recovered.prompt(self.run, "a"), prompt)
            self.assertEqual(recovered.status(self.run), self.status())

    def test_prompt_checks_checkpoint_in_same_read(self):
        other = self.eng.start("diamond", "Other", diamond())["run"]
        with self.assertRaises(GateError):
            self.eng.prompt(self.run, "a", self.eng.checkpoint(other))
        self.assertIn("Objective: Test", self.eng.prompt(self.run, "a", self.eng.checkpoint(self.run)))

    def test_zf07_anchor_attacks(self):
        self.rec("a")
        self.rec("a", "y")
        cp = self.eng.checkpoint(self.run)
        events = self.eng.export(self.run)["events"]
        for modified in (events[:-1], [events[0], events[2], events[1]]):
            with self.assertRaises(GateError):
                replay(modified, cp)
        changed = copy.deepcopy(events)
        changed[1]["payload"]["actor"] = "attacker"
        with self.assertRaises(GateError):
            replay(changed)
        rewritten = []
        for old in changed:
            rewritten.append(event(old["run"], old["rev"], rewritten[-1]["hash"] if rewritten else "0"*64,
                                   old["kind"], old["payload"]))
        self.assertEqual(replay(rewritten).rev, 2)  # known limitation: no external anchor
        with self.assertRaises(GateError):
            replay(rewritten, cp)
        with sqlite3.connect(self.db) as db:
            db.execute("UPDATE journal SET event=? WHERE run=? AND rev=1",
                       (json.dumps(changed[1]), self.run))
        with self.assertRaises(GateError):
            self.status()

    def test_zf08_concurrent_revision(self):
        for _ in range(12):
            rev = self.status()["revision"]
            barrier = threading.Barrier(2)
            def worker(sid):
                barrier.wait(timeout=5)
                try:
                    IntegrityEngine(self.db).record(self.run, rev, sid, "x", self.file, "worker", "pass")
                    return "commit"
                except GateError as exc:
                    self.assertIn("stale revision", str(exc))
                    return "reject"
            with ThreadPoolExecutor(max_workers=2) as pool:
                results = list(pool.map(worker, ("a", "e")))
            self.assertCountEqual(results, ["commit", "reject"])
            self.assertEqual(self.status()["revision"], rev + 1)
        self.assertEqual(len(self.eng.export(self.run)["events"]), 13)

    def test_zf08_conflicting_approval_and_failure(self):
        self.rec("a")
        self.rec("a", "y")
        rev = self.status()["revision"]
        barrier = threading.Barrier(2)
        def worker(kind):
            barrier.wait(timeout=5)
            try:
                e = IntegrityEngine(self.db)
                if kind == "approve":
                    e.approve(self.run, rev, "a", "owner", True)
                else:
                    e.record(self.run, rev, "a", "x", self.file, "critic", "fail")
                return kind
            except GateError as exc:
                self.assertIn("stale revision", str(exc))
                return "reject"
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(worker, ("approve", "fail")))
        self.assertEqual(results.count("reject"), 1)
        self.assertEqual(self.status()["revision"], rev + 1)
        if "fail" in results:
            with self.assertRaises(GateError):
                self.approve("a")
        else:
            self.assertEqual(self.status()["stages"]["a"]["state"], "approved")

    def test_zf09_negative(self):
        rev = self.status()["revision"]
        for sid, criterion, actor, result in (("a", "bad", "r", "pass"), ("unknown", "x", "r", "pass"),
                                              ("a", "x", " ", "pass"), ("a", "x", "r", "unknown")):
            with self.assertRaises(GateError):
                self.eng.record(self.run, rev, sid, criterion, self.file, actor, result)
        self.assertEqual(self.status()["revision"], rev)
        self.rec("a", result="fail")
        self.rec("a", "y")
        with self.assertRaises(GateError):
            self.approve("a")
        self.rec("a")
        with self.assertRaises(GateError):
            self.eng.approve(self.run, self.status()["revision"], "a", "owner", False)
        self.approve("a")
        self.assertTrue(any(e["payload"].get("result") == "fail" for e in self.eng.export(self.run)["events"]))
        other = self.eng.start("diamond", "Other", diamond())["run"]
        with self.assertRaises(GateError):
            self.eng.status(self.run, self.eng.checkpoint(other))
        bundle = self.eng.export(self.run)
        bundle["events"][1]["payload"]["data"] = "not base64"
        with self.assertRaises(GateError):
            replay(bundle["events"], self.eng.checkpoint(self.run))


if __name__ == "__main__":
    unittest.main()
