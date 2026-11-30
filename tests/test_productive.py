import os
import tempfile
import unittest
from pathlib import Path
from zenforge.productive import Ledger,stagnation,replay
from zenforge.engine import GateError
from zenforge.coding import DockerRunner
from benchmarks.productive_workflows import panel_oracles,panel_gate

class ProductiveTests(unittest.TestCase):
    def test_stagnation(self):
        self.assertEqual(stagnation("x=1\n","x=1\n"),"exact")
        self.assertEqual(stagnation("x=1\n","x = 1 # comment\n"),"ast-equivalent")
        self.assertEqual(stagnation("x=1\n","x=2\n"),"changed")
    def test_budget_and_prerequisite(self):
        with tempfile.TemporaryDirectory() as d:
            s=Ledger(Path(d)/"b.db")
            cid="small-receipt-generic-1"; second="small-receipt-generic-2"
            with self.assertRaises(GateError): s.reserve(second,"p",10)
            self.assertEqual(s.reserve(cid,"p",10),160)
            with self.assertRaises(GateError): s.reserve(cid,"p",10)
            with self.assertRaises(GateError): s.finish(cid,"completed","x",161,1)
            s.finish(cid,"completed","x",1,1)
            self.assertEqual(Ledger(s.path).record(cid)["status"],"completed")
            self.assertEqual(s.reserve(second,"p",10),160)
    def test_policy_non_degenerate(self):
        rows=[{"id":"good","label":"correct","risk":"low","verdict":"REJECT","oracle":"accepted"},
              {"id":"bad","label":"incorrect","risk":"high","verdict":"APPROVE","oracle":"rejected"},
              {"id":"amb","label":"ambiguous","risk":"high","verdict":"APPROVE","oracle":"accepted"}]
        r=replay(rows)["policies"]
        self.assertEqual(r["verify-only"]["accepted_valid"],1)
        self.assertEqual(r["verify-only"]["false_accept"],0)
        self.assertEqual(r["review-only-unsafe"]["false_accept"],2)
        self.assertEqual(r["uniform"]["false_denial"],1)
        self.assertEqual(r["risk-selective"]["accepted_valid"],1)
    @unittest.skipUnless(os.getenv("ZENFORGE_TEST_IMAGE"),"pinned Docker image unavailable")
    def test_actual_counterfactual_panel(self):
        with tempfile.TemporaryDirectory() as d:
            rows=panel_oracles(Path(d),DockerRunner(os.environ["ZENFORGE_TEST_IMAGE"],timeout=15))
            self.assertTrue(panel_gate(rows),rows)
            self.assertEqual(len(rows),8)
