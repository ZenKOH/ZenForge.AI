import contextlib
import io
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from zenforge.cli import main
from zenforge.engine import Engine, GateError
from zenforge.registry import skills, skill, workflows, workflow, validate


class RegistryTests(unittest.TestCase):
    def test_bundled(self):
        self.assertEqual(len(skills()), 20)
        self.assertEqual(len(workflows()), 4)
        for w in workflows():
            d = workflow(w)
            self.assertEqual(len(d["stages"]), 7)
            for s in d["stages"]:
                self.assertTrue(skill(s["skill"]).startswith("---"))

    def test_invalid(self):
        for name in ("../README", "unknown"):
            with self.assertRaises(ValueError):
                skill(name)
        with self.assertRaises(ValueError):
            validate({"id": "x", "stages": []})


class EngineTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.db = self.root / "state.sqlite3"
        self.eng = Engine(self.db)
        self.run = self.eng.start("software-development", "Build a tool")
        self.file = self.root / "evidence.txt"
        self.file.write_text("reviewed artefact")

    def stage(self):
        return self.eng.status(self.run)["current"]["id"]

    def record(self, result="pass", criterion="brief"):
        return self.eng.record(self.run, self.stage(), criterion, self.file, "reviewer", result)

    def test_persistence_and_prompt(self):
        self.assertEqual(Engine(self.db).status(self.run)["objective"], "Build a tool")
        self.assertIn("brief", self.eng.prompt(self.run))
        self.assertEqual(self.eng.status(self.run)["completed_stages"], 0)

    def test_missing_evidence(self):
        with self.assertRaises(GateError):
            self.eng.advance(self.run, self.stage(), "owner", True)

    def test_explicit_approval(self):
        self.record()
        for actor, approved in (("owner", False), (" ", True)):
            with self.assertRaises(GateError):
                self.eng.advance(self.run, self.stage(), actor, approved)

    def test_failure_preserved_and_resolved(self):
        failed = self.record("fail")
        with self.assertRaises(GateError):
            self.eng.advance(self.run, self.stage(), "owner", True)
        passed = self.record()
        self.eng.advance(self.run, self.stage(), "owner", True)
        hist = self.eng.history(self.run)
        self.assertEqual([x["id"] for x in hist["evidence"]], [failed, passed])
        self.assertEqual(hist["approvals"][0]["evidence_ids"], [passed])
        self.assertEqual(self.eng.status(self.run)["completed_stages"], 1)

    def test_latest_failure_blocks(self):
        self.record()
        self.record("fail")
        with self.assertRaises(GateError):
            self.eng.advance(self.run, self.stage(), "owner", True)

    def test_corruption_blocks(self):
        eid = self.record()
        with sqlite3.connect(self.db) as db:
            db.execute("UPDATE evidence SET content=? WHERE id=?", (b"tampered", eid))
        self.assertEqual(self.eng.status(self.run)["criteria"]["brief"], "corrupt")
        with self.assertRaises(GateError):
            self.eng.advance(self.run, self.stage(), "owner", True)

    def test_wrong_criterion_and_stale_stage(self):
        with self.assertRaises(GateError):
            self.record(criterion="wrong")
        with self.assertRaises(GateError):
            self.eng.record(self.run, "wrong", "brief", self.file, "reviewer", "pass")
        self.record()
        old = self.stage()
        self.eng.advance(self.run, old, "owner", True)
        with self.assertRaises(GateError):
            self.eng.advance(self.run, old, "owner", True)

    def test_snapshot(self):
        self.record()
        self.file.write_text("changed")
        self.assertEqual(self.eng.status(self.run)["criteria"]["brief"], "pass")
        with sqlite3.connect(self.db) as db:
            self.assertEqual(db.execute("SELECT content FROM evidence").fetchone()[0], b"reviewed artefact")

    def test_empty_file_rejected(self):
        self.file.write_bytes(b"")
        with self.assertRaises(GateError):
            self.record()

    def test_run_isolation_and_frozen_definition(self):
        other = self.eng.start("software-development", "Other")
        self.record()
        self.assertEqual(self.eng.status(other)["criteria"]["brief"], "missing")
        with sqlite3.connect(self.db) as db:
            stored = json.loads(db.execute("SELECT definition FROM runs WHERE id=?", (self.run,)).fetchone()[0])
        self.assertEqual(stored, workflow("software-development"))

    def test_all_workflows_complete(self):
        for w in workflows():
            run = self.eng.start(w, "Example")
            for _ in range(7):
                stage = self.eng.status(run)["current"]
                for criterion in stage["criteria"]:
                    self.eng.record(run, stage["id"], criterion, self.file, "reviewer", "pass")
                self.eng.advance(run, stage["id"], "owner", True)
            self.assertTrue(self.eng.status(run)["complete"])
            self.assertEqual(len(self.eng.history(run)["approvals"]), 7)
            with self.assertRaises(GateError):
                self.eng.advance(run, stage["id"], "owner", True)

    def test_completed_run_rejects_evidence(self):
        for _ in range(7):
            stage = self.eng.status(self.run)["current"]
            for c in stage["criteria"]:
                self.eng.record(self.run, stage["id"], c, self.file, "reviewer", "pass")
            self.eng.advance(self.run, stage["id"], "owner", True)
        with self.assertRaises(GateError):
            self.eng.record(self.run, stage["id"], stage["criteria"][0], self.file, "reviewer", "pass")

    def test_multicriterion_requires_all(self):
        for _ in range(3):
            stage = self.eng.status(self.run)["current"]
            for c in stage["criteria"]:
                self.eng.record(self.run, stage["id"], c, self.file, "reviewer", "pass")
            self.eng.advance(self.run, stage["id"], "owner", True)
        stage = self.eng.status(self.run)["current"]
        first = self.eng.record(self.run, stage["id"], stage["criteria"][0], self.file, "reviewer", "pass")
        with self.assertRaises(GateError):
            self.eng.advance(self.run, stage["id"], "owner", True)
        second = self.eng.record(self.run, stage["id"], stage["criteria"][1], self.file, "reviewer", "pass")
        result = self.eng.advance(self.run, stage["id"], "owner", True)
        self.assertEqual(result["completed_stages"], 4)
        self.assertEqual(self.eng.history(self.run)["approvals"][-1]["evidence_ids"], [first, second])

    def test_cli(self):
        with contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(main(["--db", str(self.db), "status", self.run]), 0)
        self.assertEqual(json.loads(output.getvalue())["id"], self.run)
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(main(["--db", str(self.db), "advance", self.run,
                                   "--stage", self.stage(), "--actor", "owner", "--approve"]), 2)


if __name__ == "__main__":
    unittest.main()
