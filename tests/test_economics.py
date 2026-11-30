import os,tempfile,unittest
from pathlib import Path
from fractions import Fraction as F
from zenforge.economics import experiment,gate
from zenforge.justified import Ledger,policy_proof,coder_prompt
from zenforge.adaptive import parse_patch
from zenforge.engine import GateError
from zenforge.coding import DockerRunner
from benchmarks.economics_frozen import WORLDS,TASKS
from benchmarks.economics_workflows import panel,panel_gate,signed,semantics
from benchmarks.productive_workflows import oracle_fixture

class EconomicsTests(unittest.TestCase):
    def test_formal_frozen(self):
        r=experiment(WORLDS)
        self.assertTrue(gate(r),r)
        self.assertEqual(r[-1]["exact"]["false_accept"],0)
        self.assertEqual(r[-1]["exact"]["false_denial"],0)
        self.assertEqual(r[-1]["exact"]["productive"],F(1,2))
    def test_semantic_panel(self):
        s=semantics()
        self.assertEqual(len(s["rows"]),12)
        self.assertEqual(s["tp"]+s["fn"],6)
        self.assertEqual(s["tn"]+s["fp"],6)
    def fixture(self,p):
        t=TASKS[0];l=Ledger(p/"budget.db");cid="code-double-small-initial"
        source="def solve(x):\n    return 2*x\n";out="```python\n"+source+"```"
        l.reserve(cid,coder_prompt(t),25);l.finish(cid,"completed",out,20,1)
        row={"id":cid,"accepted":True,"status":"accepted","call_status":"completed","output":out,"stagnation":"changed","oracle":{"status":"accepted"}}
        return t,l,source,row,{"small-initial":row}
    def test_policy_prompt_and_route(self):
        with tempfile.TemporaryDirectory() as d:
            t,l,source,row,tr=self.fixture(Path(d))
            patch=parse_patch(row["output"],t["source"])
            self.assertTrue(policy_proof(l,t,tr,row["id"],patch))
            with self.assertRaises(GateError):policy_proof(l,{**t,"spec":"Return triple x."},tr,row["id"],patch)
            with self.assertRaises(GateError):policy_proof(l,t,{**tr,"small-initial":{**row,"stagnation":"exact"}},row["id"],patch)
            with self.assertRaises(GateError):policy_proof(l,t,tr,"code-double-large-initial",patch)
    @unittest.skipUnless(os.getenv("ZENFORGE_TEST_IMAGE"),"pinned Docker image unavailable")
    def test_actual_panel(self):
        with tempfile.TemporaryDirectory() as d:self.assertTrue(panel_gate(panel(Path(d),DockerRunner(os.environ["ZENFORGE_TEST_IMAGE"],timeout=15))))
    @unittest.skipUnless(os.getenv("ZENFORGE_TEST_IMAGE"),"pinned Docker image unavailable")
    def test_actual_signed_fixture(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d);t,l,source,row,tr=self.fixture(p)
            runner=DockerRunner(os.environ["ZENFORGE_TEST_IMAGE"],timeout=15)
            o=oracle_fixture(p/row["id"],t["source"],source,t["cases"],runner)
            self.assertEqual(o["status"],"accepted");row["oracle"]=o
            self.assertEqual(signed(p,l,t,row,runner,tr)["status"],"delivered")
