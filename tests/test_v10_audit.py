import unittest,tempfile
from pathlib import Path
from zenforge.economics import evaluate
from zenforge.justified import Ledger,policy_proof,coder_prompt
from zenforge.adaptive import parse_patch
from zenforge.engine import GateError
from benchmarks.economics_frozen import TASKS

class AuditV10(unittest.TestCase):
    def test_duplicate_and_fractional_prior(self):
        for p in ([["x",1,1],["x",0,1]],[["x",1,1.5]],[["x",0.5,1]]):
            with self.assertRaises(ValueError):evaluate(p,{})
    def test_frozen_task_substitution_even_with_matching_prompt(self):
        with tempfile.TemporaryDirectory() as d:
            l=Ledger(Path(d)/"b.db");t={**TASKS[0],"spec":"Return triple x."};cid="code-double-small-initial"
            o="```python\ndef solve(x):\n    return 3*x\n```"
            l.reserve(cid,coder_prompt(t),25);l.finish(cid,"completed",o,20,1)
            r={"id":cid,"accepted":True,"status":"accepted","call_status":"completed","output":o,"stagnation":"changed","oracle":{"status":"accepted"}}
            with self.assertRaises(GateError):policy_proof(l,t,{"small-initial":r},cid,parse_patch(o,t["source"]))
