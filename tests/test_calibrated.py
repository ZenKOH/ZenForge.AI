import os,tempfile,unittest
from pathlib import Path
from fractions import Fraction as F
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from zenforge.authority import public
from zenforge.calibrated import experiment,gate
from zenforge.provenance import Ledger,attest,verify_attestation,prompt,HUMANEVAL_BLOB,evidence_body
from zenforge.engine import GateError
from zenforge.coding import DockerRunner
from zenforge.adaptive import parse_patch
from benchmarks.calibrated_frozen import WORLDS
from benchmarks.calibrated_workflows import run_candidate,signed_delivery,verifier_source
class CalibratedTests(unittest.TestCase):
    def test_frozen_robust(self):
        r=experiment(WORLDS);self.assertTrue(gate(r),r)
        p={x["id"]:x for x in r if x["scale"]==1}
        self.assertEqual(p["infeasible-floor"]["constrained"]["status"],"infeasible")
        self.assertFalse(p["observational-equivalence"]["zero_error_feasible"])
    def fixture(self,p):
        t={"id":"0","risk":"low","source":"def solve(x):\n    raise NotImplementedError\n","test":"def check(f):\n    assert f(2)==4\n","entry":"solve","blob":HUMANEVAL_BLOB}
        l=Ledger(p/"budget.db");cid="code-0-capability-1";o="```python\ndef solve(x):\n    return 2*x\n```"
        l.reserve(cid,prompt(t),40);l.finish(cid,"completed",o,20,1)
        return t,l,cid,o
    def test_signed_observation(self):
        with tempfile.TemporaryDirectory() as d:
            t,l,cid,o=self.fixture(Path(d));r={"id":cid,"accepted":True,"status":"accepted","verification":{"status":"pass"}}
            p=parse_patch(o,t["source"]);b=evidence_body(l,t,"capability",[r],p,verifier_source(t));k=Ed25519PrivateKey.generate();e=attest(k,b)
            self.assertTrue(verify_attestation(public(k),e,b))
            with self.assertRaises(GateError):verify_attestation(public(Ed25519PrivateKey.generate()),e,b)
            with self.assertRaises(GateError):verify_attestation(public(k),e,{**b,"policy":"tampered"})
            with self.assertRaises(GateError):evidence_body(l,{**t,"risk":"high"},"capability",[r],p,verifier_source(t))
    @unittest.skipUnless(os.getenv("ZENFORGE_TEST_IMAGE"),"pinned Docker image unavailable")
    def test_signed_external_format_fixture(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d);t,l,cid,o=self.fixture(p);runner=DockerRunner(os.environ["ZENFORGE_TEST_IMAGE"],timeout=15)
            r=run_candidate(p,cid,t,o,runner);self.assertTrue(r["accepted"],r)
            s=signed_delivery(p,l,t,[r],runner);self.assertEqual(s["status"],"delivered");self.assertTrue(s["original_unchanged"])
