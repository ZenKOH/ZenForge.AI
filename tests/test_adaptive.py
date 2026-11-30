import os
import tempfile
import unittest
from pathlib import Path
from zenforge.adaptive import Session, needs_review, parse_patch
from zenforge.authority import transaction
from zenforge.coding import DockerRunner,sha,git
from zenforge.engine import GateError
from zenforge.integrity import canonical
from benchmarks.adaptive_workflows import TASKS,fixture,SignedFixture

CORRECT="```python\nfrom helper import subtotal\ndef solve(prices, discount):\n    return max(0, subtotal(prices) - discount)\n```"
FAKE="sha256:"+"0"*64


class AdaptiveTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name); self.s=Session(self.root/"session.db")
        self.old=TASKS["receipt"][1]
        self.patch=parse_patch(CORRECT,self.old)

    def coder(self,arm="adaptive"):
        cid=self.s.reserve("receipt",arm,1,"coder","synthetic fixture",20)
        self.s.finish(cid,"completed",CORRECT,35,1)
        return cid

    def test_policy_and_reconciliation(self):
        self.assertFalse(needs_review("receipt","adaptive"))
        self.assertTrue(needs_review("permission","adaptive"))
        self.assertTrue(needs_review("receipt","uniform"))
        self.coder()
        self.assertEqual(self.s.proof("receipt","adaptive",1,self.old,self.patch),
                         Session(self.s.path).proof("receipt","adaptive",1,self.old,self.patch))
        with self.assertRaises(GateError): self.s.proof("receipt","adaptive",1,self.old,b"wrong")
        with self.assertRaises(GateError): self.s.reserve("receipt","adaptive",1,"coder","duplicate",20)
        with self.assertRaises(GateError): self.s.reserve("receipt","adaptive",1,"reviewer","not permitted",20,sha(self.patch))

    def test_review_denial_and_binding(self):
        self.coder("uniform")
        with self.assertRaises(GateError): self.s.proof("receipt","uniform",1,self.old,self.patch)
        r=self.s.reserve("receipt","uniform",1,"reviewer","synthetic review",20,"0"*64)
        self.s.finish(r,"completed","APPROVE",3,1)
        with self.assertRaises(GateError): self.s.proof("receipt","uniform",1,self.old,self.patch)
        c=self.s.reserve("receipt","uniform",2,"coder","repair",20)
        self.s.finish(c,"completed",CORRECT,35,1)
        r=self.s.reserve("receipt","uniform",2,"reviewer","review",20,sha(self.patch))
        self.s.finish(r,"completed","REJECT",3,1)
        with self.assertRaises(GateError): self.s.proof("receipt","uniform",2,self.old,self.patch)

    def test_budget_interrupted_and_tampered(self):
        c=self.s.reserve("receipt","adaptive",1,"coder","fixture",20)
        with self.assertRaises(GateError): self.s.reserve("receipt","adaptive",2,"coder","repair",20)
        with self.assertRaises(GateError): self.s.finish(c,"completed",CORRECT,161,1)
        self.assertEqual(self.s.record(c)["status"],"reserved")
        with self.assertRaises(GateError): self.s.proof("receipt","adaptive",1,self.old,self.patch)
        with self.assertRaises(GateError): self.s.reserve("extract","adaptive",1,"coder","oversize",1025)
        r=self.s.record(c); r["input_tokens"]=2048
        with transaction(self.s.path,True) as d:
            d.execute("UPDATE v7_calls SET record=?",(canonical(r).decode(),))
        with self.assertRaises(GateError): self.s.records()

    def test_tamper_after_registration(self):
        cid=self.coder()
        repo,base,v=fixture(self.root/"repo-fixture","receipt")
        f=SignedFixture(self.root/"authority",repo,base,v,self.patch,DockerRunner(FAKE),self.s,"receipt","adaptive",1)
        r=self.s.record(cid); r["result"]["output"]=CORRECT.replace("max(0,","max(1,")
        with transaction(self.s.path,True) as d:
            d.execute("UPDATE v7_calls SET record=?",(canonical(r).decode(),))
        with self.assertRaises(GateError): f.dispatch()
        self.assertEqual(f.s.count(),0)
        self.assertEqual(git(repo,"rev-parse","HEAD").decode().strip(),base)

    @unittest.skipUnless(os.getenv("ZENFORGE_TEST_IMAGE"),"pinned Docker image unavailable")
    def test_real_restricted_dispatch_reconciled(self):
        self.coder("uniform")
        r=self.s.reserve("receipt","uniform",1,"reviewer","synthetic reviewer fixture",20,sha(self.patch))
        self.s.finish(r,"completed","APPROVE",3,1)
        repo,base,v=fixture(self.root/"repo-fixture","receipt")
        f=SignedFixture(self.root/"authority",repo,base,v,self.patch,DockerRunner(os.environ["ZENFORGE_TEST_IMAGE"]),self.s,"receipt","uniform",1)
        self.assertEqual(f.dispatch()["state"],"delivered")
        self.assertEqual(f.dispatch()["state"],"delivered")
        self.assertEqual(f.s.count(),1)
        f.b.audit()
        self.assertFalse(git(repo,"status","--porcelain"))
