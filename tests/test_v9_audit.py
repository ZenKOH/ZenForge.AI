import tempfile,unittest
from pathlib import Path
from zenforge.utility import calibrate,choose,replay,Ledger,proof
from zenforge.engine import GateError
from zenforge.adaptive import parse_patch
from benchmarks.utility_panel import TASKS

class AuditV9(unittest.TestCase):
    def test_perfect_review_cannot_activate(self):
        rows=[{"label":k,"verdict":"APPROVE" if k=="correct" else "REJECT","probe":"accepted"} for k in ("correct","correct","incorrect","incorrect")]
        r=calibrate(rows)
        self.assertTrue(r["eligible"])
        self.assertLess(r["gain"],0)
        self.assertFalse(r["review_veto"])
    def test_invalid_policy_and_structural_probe(self):
        with self.assertRaises(GateError): choose({},"low","unknown")
        r={"id":"x","label":"correct","spec":"Return 1.","probe":"rejected","oracle":"accepted","probe_ms":1,"oracle_ms":1,"review_tokens":0,"review_ms":0,"verdict":"APPROVE"}
        self.assertEqual(replay([r],{"review_veto":False})["utility"]["accepted_valid"],1)
    def test_spec_substitution(self):
        with tempfile.TemporaryDirectory() as d:
            l=Ledger(Path(d)/"b.db"); t=TASKS[0]; cid="code-last-small-initial"
            out="```python\ndef solve(xs):\n    return xs[-1] if xs else -1\n```"
            l.reserve(cid,"fixture",10); l.finish(cid,"completed",out,20,1)
            with self.assertRaises(GateError): proof(l,cid,"last","Return first element.",t["source"],parse_patch(out,t["source"]))
