import copy
import sqlite3
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from benchmarks.authority_rules import Fixture, DIGEST, trial
from zenforge.authority import Authority, Witness, WitnessReader, ReceiptAdapter, command, public, replay, trust
from zenforge.engine import GateError


class AuthorityTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.f=Fixture(Path(self.tmp.name))
        self.f.initial()

    def test_zf11_wrong_key_and_context(self):
        f=self.f
        with self.assertRaises(GateError):
            Authority(f.folder/"wrong.db",f.cfg,f.keys["root"])
        with self.assertRaises(GateError):
            Witness(f.folder/"wrong-w.db",f.cfg,f.keys["root"])
        c=f.execution()
        c["body"]["actor"]=public(f.keys["other"])
        with self.assertRaises(GateError): f.service.apply(c,f.reader)
        cfg={**f.cfg,"realm":"other"}
        with self.assertRaises(GateError): replay(cfg,f.service.export())

    def test_zf12_tamper_and_time(self):
        f=self.f
        events=f.service.export()
        for key,value in (("time",101),("previous","f"*64),("revision",1)):
            bad=copy.deepcopy(events); bad[-1]["body"][key]=value
            with self.assertRaises(GateError): replay(f.cfg,bad)
        c=f.execution()
        c["body"]["args"]["digest"]="f"*64
        with self.assertRaises(GateError): f.service.apply(c,f.reader)
        f.now=99
        c=f.execution()
        with self.assertRaises(GateError): f.service.apply(c,f.reader)

    def test_zf13_grant_revocation_and_no_reuse(self):
        f=self.f
        f.apply("root","revoke",{"grant":"r"})
        with self.assertRaises(GateError): f.service.apply(f.execution(),f.reader)
        c=f.cmd("root","grant",{"id":"r","subject":public(f.keys["review"]),"role":"reviewer","resource":"repo","until":300})
        with self.assertRaises(GateError): f.service.apply(c)
        f.grant("new-r","review","reviewer")
        with self.assertRaises(GateError): f.service.apply(f.execution(),f.reader)
        f.apply("review","approve",{"grant":"new-r","intent":"patch","digest":DIGEST,"until":180})
        self.assertIn("patch",f.service.apply(f.execution(),f.reader)["executed"])

    def test_zf14_witness_rollback_and_fork(self):
        f=self.f
        old=f.service.export()
        cp=f.witness.anchor(old)
        # Independent branch with the same trusted service key simulates equivocation.
        fork=Authority(f.folder/"fork.db",f.cfg,f.keys["service"],lambda:100)
        for e in old:
            fork.apply(e["body"]["command"])
        # Ed25519 deterministic, identical event timestamps/commands => identical prefix.
        s=fork.status()
        fork.apply(command(f.keys["root"],f.cfg,s["revision"],s["head"],"revoke",{"grant":"d"},1000))
        f.apply("root","revoke",{"grant":"r"})
        current=f.witness.anchor(f.service.export())
        self.assertNotEqual(current,cp)
        with self.assertRaises(GateError): f.witness.anchor(old)
        with self.assertRaises(GateError): f.witness.anchor(fork.export())
        with self.assertRaises(GateError): replay(f.cfg,old,current)
        # Live read also rejects rollback of service relative to already anchored head.
        with sqlite3.connect(f.service.path) as db:
            db.execute("DELETE FROM authority WHERE revision>?",(len(old),))
        c=f.cmd("exec","execute",{"grant":"e","intent":"patch","digest":DIGEST,"receipt":cp})
        with self.assertRaises(GateError): f.service.apply(c,f.reader)

    def test_zf15_expiry_boundary(self):
        f=self.f; f.now=180
        with self.assertRaises(GateError): f.service.apply(f.execution(),f.reader)

    def test_zf16_separation(self):
        f=self.f; f.grant("self","dev","reviewer")
        c=f.cmd("dev","approve",{"grant":"self","intent":"patch","digest":DIGEST,"until":180})
        with self.assertRaises(GateError): f.service.apply(c)

    def test_zf17_concurrent_execute_revoke(self):
        f=self.f; c=f.execution(); r=f.cmd("root","revoke",{"grant":"e"})
        gate=threading.Barrier(2)
        def worker(cmd):
            gate.wait(timeout=5)
            try:
                f.service.apply(cmd,f.reader)
                return True
            except GateError:
                return False
        rev=f.service.status()["revision"]
        with ThreadPoolExecutor(max_workers=2) as pool:
            result=list(pool.map(worker,(c,r)))
        self.assertEqual(sorted(result),[False,True])
        self.assertEqual(f.service.status()["revision"],rev+1)

    def test_zf18_stolen_key_is_not_detectable(self):
        f=self.f
        stolen=f.keys["exec"]
        c=f.execution()
        b=c["body"]
        forged=command(stolen,f.cfg,b["revision"],b["head"],"execute",b["args"],1000)
        self.assertIn("patch",f.service.apply(forged,f.reader)["executed"])
        with self.assertRaises(GateError): f.service.apply(forged,f.reader)

    def test_expiry_during_witness_lookup(self):
        f=self.f; c=f.execution()
        class DelayedReader(WitnessReader):
            def latest(self):
                value=super().latest()
                f.now=180
                return value
        rev=f.service.status()["revision"]
        with self.assertRaises(GateError):
            f.service.apply(c,DelayedReader(f.witness.path,f.cfg))
        self.assertEqual(f.service.status()["revision"],rev)

    def test_unanchored_revocation_rollback_limitation(self):
        f=self.f; c=f.execution()
        rev=f.service.status()["revision"]
        f.service.apply(f.cmd("root","revoke",{"grant":"e"}))
        # A committed revocation not witnessed is not protected from service DB loss.
        with sqlite3.connect(f.service.path) as db:
            db.execute("DELETE FROM authority WHERE revision>?",(rev,))
        self.assertIn("patch",f.service.apply(c,f.reader)["executed"])

    def test_malformed_command_no_write(self):
        f=self.f
        rev=f.service.status()["revision"]
        for cmd in ({}, {"body":{},"signature":""}):
            with self.assertRaises(GateError):
                f.service.apply(cmd,f.reader)
        self.assertEqual(f.service.status()["revision"],rev)

    def test_zf20_local_adapter(self):
        f=self.f; adapter=ReceiptAdapter(f.service,f.reader)
        c=f.execution()
        result=adapter.execute(c)
        self.assertEqual(result["effect"],"local-receipt-only")
        self.assertEqual(result["digest"],DIGEST)
        f.witness.anchor(f.service.export())
        with self.assertRaises(GateError): adapter.execute(c)

    def test_unanchored_suffix_rollback_limitation(self):
        f=self.f; c=f.execution()
        revision=f.service.status()["revision"]
        f.service.apply(c,f.reader)
        # Explicit negative finding: last anchored pre-execution state can be replayed
        # after loss of unanchored suffix; no external side effect exists.
        with sqlite3.connect(f.service.path) as db:
            db.execute("DELETE FROM authority WHERE revision>?",(revision,))
        self.assertIn("patch",f.service.apply(c,f.reader)["executed"])

    def test_restart_and_missing_witness(self):
        f=self.f; c=f.execution()
        recovered=Authority(f.service.path,f.cfg,f.keys["service"],lambda:100)
        with self.assertRaises(GateError): recovered.apply(c)
        self.assertIn("patch",recovered.apply(c,WitnessReader(f.witness.path,f.cfg))["executed"])


class BenchmarkTests(unittest.TestCase):
    def test_zf19_fixed_comparison(self):
        r=trial()
        self.assertEqual(len(r["decision_rows"]),19)
        self.assertEqual(len(r["integrity_rows"]),5)
        for k in ("decision_errors","integrity_errors"):
            self.assertTrue(all(v=={"false_accept":0,"false_reject":0} for v in r[k].values()),r)
        self.assertEqual([p["events"] for p in r["performance"]],[10,50])
