import os,tempfile,unittest
from pathlib import Path
from zenforge.utility import Ledger,ambiguous,calibrate,choose,proof
from zenforge.adaptive import parse_patch
from zenforge.engine import GateError
from zenforge.coding import DockerRunner
from benchmarks.utility_panel import TASKS
from benchmarks.utility_workflows import oracles,panel_gate,signed
from benchmarks.productive_workflows import oracle_fixture

class UtilityTests(unittest.TestCase):
    def test_detector_and_calibration(self):
        self.assertTrue(ambiguous("Return middle element of sorted list"))
        self.assertFalse(ambiguous("Return middle element of odd length list"))
        rows=[{"label":k,"verdict":"CLARIFY","probe":"accepted"} for k in ("correct","correct","incorrect","incorrect")]
        self.assertFalse(calibrate(rows)["review_veto"])
    def test_route(self):
        tr={"small-initial":{"accepted":False,"call_status":"completed","status":"rejected","stagnation":"exact"}}
        self.assertEqual(choose(tr,"low","capability"),["small-initial","large-escalate"])
        self.assertEqual(choose(tr,"high","capability"),["large-initial"])
    def test_ledger_and_proof(self):
        with tempfile.TemporaryDirectory() as d:
            l=Ledger(Path(d)/"b.db"); t=TASKS[0]; cid="code-last-small-initial"
            with self.assertRaises(GateError): l.reserve("code-last-large-escalate","p",10)
            l.reserve(cid,"p",10)
            with self.assertRaises(GateError): l.reserve(cid,"p",10)
            text="```python\ndef solve(xs):\n    return xs[-1] if xs else -1\n```"
            l.finish(cid,"completed",text,20,1)
            patch=parse_patch(text,t["source"])
            self.assertTrue(proof(l,cid,"last",t["spec"],t["source"],patch))
            with self.assertRaises(GateError): proof(l,cid,"access",t["spec"],t["source"],patch)
            with self.assertRaises(GateError): proof(l,cid,"last",t["spec"],t["source"],b"wrong")
            l.reserve("code-last-large-escalate","p",10)
    @unittest.skipUnless(os.getenv("ZENFORGE_TEST_IMAGE"),"pinned Docker image unavailable")
    def test_actual_panel(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertTrue(panel_gate(oracles(Path(d),DockerRunner(os.environ["ZENFORGE_TEST_IMAGE"],timeout=15))))
    @unittest.skipUnless(os.getenv("ZENFORGE_TEST_IMAGE"),"pinned Docker image unavailable")
    def test_actual_signed_fixture(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d); t=TASKS[0]; l=Ledger(p/"b.db"); cid="code-last-small-initial"
            source="def solve(xs):\n    return xs[-1] if xs else -1\n"
            text="```python\n"+source+"```"
            l.reserve(cid,"labelled synthetic fixture",10); l.finish(cid,"completed",text,20,1)
            runner=DockerRunner(os.environ["ZENFORGE_TEST_IMAGE"],timeout=15)
            self.assertEqual(oracle_fixture(p/cid,t["source"],source,t["cases"],runner)["status"],"accepted")
            self.assertEqual(signed(p,l,t,{"id":cid},runner)["status"],"delivered")
