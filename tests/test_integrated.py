import copy
import multiprocessing as mp
import os
import tempfile
import unittest
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PrivateFormat, NoEncryption

from benchmarks.integrated_tasks import fixture_case
from zenforge.authority import transaction
from zenforge.coding import git
from zenforge.engine import GateError
from zenforge.integrated import CodingSink
from zenforge.integrity import canonical
from zenforge.model_budget import Budget
from zenforge.transactional import Broker

FAKE="sha256:"+"0"*64


def crash_worker(folder,cfg,wkey,skey):
    folder=Path(folder)
    b=Broker(folder/"broker.db",cfg,Ed25519PrivateKey.from_private_bytes(wkey),lambda:100)
    s=CodingSink(folder/"sink.db",cfg,Ed25519PrivateKey.from_private_bytes(skey),folder/"coding.db",lambda:100)
    b.dispatch("patch",s,"after-sink-commit")


class IntegratedTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)

    def test_tampered_manifest_rejected(self):
        f=fixture_case(self.root/"case",FAKE)
        bad=copy.deepcopy(f.a); bad["spec"]="different"
        with self.assertRaises(GateError): f.sink.register("patch",bad)
        with transaction(f.sink.path,True) as d:
            d.execute("UPDATE coding_inputs SET artifact=?",(canonical(bad).decode(),))
        with self.assertRaises(GateError): f.dispatch()
        self.assertEqual(f.sink.count(),0)

    def test_revoked_and_expired(self):
        for label in ("revoked","expired"):
            f=fixture_case(self.root/label,FAKE)
            if label=="revoked": f.revoke()
            else: f.now=180
            self.assertEqual(f.dispatch()["state"],"cancelled")
            self.assertEqual(f.sink.count(),0)
            self.assertEqual(git(f.repo,"rev-parse","HEAD").decode().strip(),f.base)

    def test_wrong_signature_and_missing_runtime(self):
        f=fixture_case(self.root/"case",FAKE)
        c=f.cmd("root","revoke",{"grant":"e"})
        c["signature"]="00"*64
        with self.assertRaises(GateError): f.b.submit(c)
        with self.assertRaisesRegex(GateError,"coding verification blocked"):
            f.dispatch()
        self.assertEqual(f.sink.count(),0)
        self.assertEqual(f.b.status()["jobs"]["patch"]["state"],"pending")

    @unittest.skipUnless(os.getenv("ZENFORGE_TEST_IMAGE"),"pinned Docker image unavailable")
    def test_actual_signed_acceptance_and_wrong_code(self):
        image=os.environ["ZENFORGE_TEST_IMAGE"]
        f=fixture_case(self.root/"good",image)
        self.assertEqual(f.dispatch()["state"],"delivered")
        result=f.sink.result("patch",f.digest)
        self.assertEqual(f.sink.result("patch",f.digest),result)
        f.b.audit()
        self.assertEqual(git(f.repo,"rev-parse","HEAD").decode().strip(),f.base)
        self.assertFalse(git(f.repo,"status","--porcelain"))
        bad=fixture_case(self.root/"bad",image,"incorrect")
        with self.assertRaisesRegex(GateError,"coding verification rejected"): bad.dispatch()
        self.assertEqual(bad.sink.count(),0)

    @unittest.skipUnless(os.getenv("ZENFORGE_TEST_IMAGE"),"pinned Docker image unavailable")
    def test_actual_lost_ack_after_sink_commit(self):
        f=fixture_case(self.root/"case",os.environ["ZENFORGE_TEST_IMAGE"])
        def raw(k): return f.keys[k].private_bytes(Encoding.Raw,PrivateFormat.Raw,NoEncryption())
        p=mp.get_context("spawn").Process(target=crash_worker,args=(str(f.folder),f.cfg,raw("witness"),raw("sink")))
        p.start(); p.join(45)
        if p.is_alive(): p.kill(); p.join(); self.fail("timeout")
        self.assertEqual(p.exitcode,73); p.close()
        first=f.sink.result("patch",f.digest)
        f.revoke()
        self.assertEqual(f.dispatch()["state"],"delivered")
        self.assertEqual(f.sink.result("patch",f.digest),first)
        self.assertEqual(f.sink.count(),1)
        f.b.audit()

    @unittest.skipUnless(os.getenv("ZENFORGE_TEST_IMAGE"),"pinned Docker image unavailable")
    def test_expiry_after_verification_no_signed_effect(self):
        f=fixture_case(self.root/"case",os.environ["ZENFORGE_TEST_IMAGE"])
        times=iter([100,180])
        f.sink.clock=lambda:next(times)
        with self.assertRaisesRegex(GateError,"expired before signed"): f.dispatch()
        self.assertEqual(f.sink.count(),0)
        with self.assertRaises(GateError): f.sink.result("patch",f.digest)
        f.now=180
        self.assertEqual(f.dispatch()["state"],"cancelled")


class BudgetTests(unittest.TestCase):
    def test_reservations_and_restart(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"budget.db"; b=Budget(p,"session")
            for i in range(12): b.reserve(str(i),"prompt",1024,160)
            with self.assertRaises(GateError): b.reserve("13","prompt",1,1)
            with self.assertRaises(GateError): b.reserve("1","prompt",1,1)
            with self.assertRaises(GateError): b.finish("0","completed","text",161,1)
            b.finish("0","completed","text",2,1)
            c=Budget(p,"session")
            self.assertEqual(len(c.records()),12)
            self.assertEqual(c.records()[0]["result"]["output_tokens"],2)
            self.assertEqual(c.records()[1]["status"],"reserved")
            self.assertEqual(b.digest("0"),c.digest("0"))
            with self.assertRaises(GateError): c.finish("0","completed","changed",2,1)
    def test_invalid_caps(self):
        with tempfile.TemporaryDirectory() as d:
            b=Budget(Path(d)/"b.db","session")
            for n,m in ((0,1),(1025,1),(1,161),(True,1)):
                with self.assertRaises(GateError): b.reserve("x","p",n,m)
