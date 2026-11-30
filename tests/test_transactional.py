import copy
import sqlite3
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from benchmarks.transactional_rules import Fixture, DIGEST, ACTION, trial
from zenforge.authority import public, transaction
from zenforge.engine import GateError
from zenforge.integrity import canonical, strict_json
from zenforge.transactional import Broker, ProposalAdapter, capability, execution_active

class TransactionalTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.f=Fixture(Path(self.tmp.name))

    def test_zf21_durable_revocation(self):
        f=self.f; old=f.queue()
        f.b.submit(f.revoke()); f.restart()
        with self.assertRaises(GateError): f.b.submit(old)
        with self.assertRaises(GateError): f.b.submit(f.queue())
        self.assertIn("e",f.b.status()["revoked"])

    def test_zf22_dispatch_expiry(self):
        f=self.f; f.b.submit(f.queue()); f.now=180
        self.assertEqual(f.b.dispatch("patch",f.sink)["state"],"cancelled")
        self.assertEqual(f.sink.count(),0)
        f.b.audit()

    def test_zf24_duplicate_and_collision(self):
        f=self.f; q=f.queue(); f.b.submit(q)
        self.assertTrue(f.b.submit(q)["duplicate"])
        bad=copy.deepcopy(q); bad["body"]["args"]["digest"]="0"*64
        with self.assertRaises(GateError): f.b.submit(bad)
        result=f.b.dispatch("patch",f.sink)
        self.assertEqual(f.b.dispatch("patch",f.sink),result)
        self.assertEqual(f.sink.count(),1)
        with self.assertRaises(GateError): f.sink.lookup("patch","f"*64)
        f.b.audit()

    def test_zf25_rotation(self):
        f=self.f; f.b.submit(f.queue())
        f.apply("root","rotate",{"old":"e","new":{"id":"e2","subject":public(f.keys["new"]),
            "role":"executor","resource":"repo","until":300}})
        self.assertEqual(f.b.dispatch("patch",f.sink)["state"],"cancelled")
        self.assertEqual(f.sink.count(),0)
        f.apply("dev","submit",{"grant":"d","intent":"replacement","resource":"repo","action":ACTION})
        f.apply("review","approve",{"grant":"r","intent":"replacement","digest":DIGEST,"until":180})
        with self.assertRaises(GateError):
            f.apply("exec","queue",{"grant":"e","intent":"replacement","digest":DIGEST})
        f.apply("new","queue",{"grant":"e2","intent":"replacement","digest":DIGEST})
        self.assertEqual(f.b.dispatch("replacement",f.sink)["state"],"delivered")
        f.b.audit()

    def test_zf26_history_mutation(self):
        f=self.f
        with transaction(f.b.path,True) as d:
            d.execute("UPDATE events SET event='{}' WHERE revision=1")
        # Hot path trusts signed materialized state; audit must detect altered history.
        self.assertEqual(f.b.status()["revision"],6)
        with self.assertRaises((GateError,KeyError)): f.b.audit()

    def test_zf27_evidence_update(self):
        f=self.f; f.b.submit(f.queue())
        st=f.v2.status(f.run)
        f.v2.reopen(f.run,st["revision"],"intent","owner","changed brief")
        with self.assertRaises(GateError): f.publish()
        rev=f.v2.status(f.run)["revision"]
        f.v2.record(f.run,rev,"intent","brief",f.file,"r","pass")
        f.v2.approve(f.run,rev+1,"intent","r",True)
        f.publish()
        self.assertEqual(f.b.dispatch("patch",f.sink)["state"],"cancelled")
        f.b.audit()

    def test_explicit_evidence_invalidation(self):
        f=self.f; f.b.submit(f.queue())
        f.v2.reopen(f.run,f.v2.status(f.run)["revision"],"intent","owner","changed")
        f.apply("root","invalidate",{"resource":"repo","bundle":f.v2.export(f.run),
            "checkpoint":f.v2.checkpoint(f.run),"stage":"intent","digest":DIGEST})
        self.assertFalse(f.b.status()["evidence"]["repo"]["approved"])
        self.assertEqual(f.b.dispatch("patch",f.sink)["state"],"cancelled")
        with self.assertRaises(GateError):
            f.apply("dev","submit",{"grant":"d","intent":"new","resource":"repo","action":ACTION})
        f.b.audit()

    def test_sink_clock_rollback(self):
        f=self.f; f.b.submit(f.queue())
        f.sink.clock=lambda:99
        with self.assertRaises(GateError): f.b.dispatch("patch",f.sink)
        self.assertEqual(f.sink.count(),0)
        self.assertEqual(f.b.status()["jobs"]["patch"]["state"],"pending")

    def test_zf28_adapter(self):
        f=self.f; a=ProposalAdapter(f.b,f.sink)
        with self.assertRaises(GateError): a.enqueue(f.revoke())
        a.enqueue(f.queue()); self.assertEqual(a.deliver("patch")["state"],"delivered")
        self.assertEqual(f.sink.count(),1)
        with self.assertRaises(GateError):
            f.apply("dev","submit",{"grant":"d","intent":"bad","resource":"repo","action":{"kind":"shell","label":"bad","text":"not executed"}})

    def test_zf29_concurrent_revoke_delivery(self):
        f=self.f; f.b.submit(f.queue()); r=f.revoke()
        barrier=threading.Barrier(2)
        def revoke():
            barrier.wait(timeout=5)
            try: f.b.submit(r); return True
            except GateError: return False
        def deliver():
            barrier.wait(timeout=5)
            return f.b.dispatch("patch",f.sink)["state"]
        with ThreadPoolExecutor(max_workers=2) as pool:
            x=pool.submit(revoke); y=pool.submit(deliver); revoked=x.result(); state=y.result()
        self.assertEqual((state,f.sink.count()),("cancelled",0) if revoked else ("delivered",1))
        f.b.audit()

    def test_reconcile_after_revocation(self):
        f=self.f; f.b.submit(f.queue()); s=f.b.status()
        cap=capability(f.cfg,s,"patch",execution_active(s,"patch",s["jobs"]["patch"],100),f.keys["witness"],100)
        f.sink.perform(cap)  # simulate effect committed, broker ack lost
        f.b.submit(f.revoke())
        self.assertEqual(f.b.dispatch("patch",f.sink)["state"],"delivered")
        self.assertEqual(f.sink.count(),1)
        f.b.audit()

    def test_unpublished_evidence_negative(self):
        f=self.f; f.b.submit(f.queue())
        f.v2.reopen(f.run,f.v2.status(f.run)["revision"],"intent","owner","unpublished")
        self.assertEqual(f.b.dispatch("patch",f.sink)["state"],"delivered")
        self.assertEqual(f.sink.count(),1)

    def test_witness_rollback_negative(self):
        f=self.f; f.b.submit(f.queue())
        backup=f.folder/"backup.db"
        with sqlite3.connect(f.b.path) as src, sqlite3.connect(backup) as dst: src.backup(dst)
        f.b.submit(f.revoke())
        with sqlite3.connect(backup) as src, sqlite3.connect(f.b.path) as dst: src.backup(dst)
        f.restart()
        self.assertEqual(f.b.dispatch("patch",f.sink)["state"],"delivered")
        self.assertEqual(f.sink.count(),1)

    def test_zf23_29_30_process_fault_matrix(self):
        r=trial()
        self.assertEqual(len(r["zenforge"]),10)
        self.assertEqual(r["matched_mismatches"],0)
        self.assertEqual(r["weak"]["effects"],2)
        self.assertEqual([x["audit_events"] for x in r["performance"]],[10,50])
        self.assertEqual([x["hot_history_reads"] for x in r["performance"]],[0,0])
        self.assertTrue(all(v=={"false_accept":0,"false_reject":0} for v in r["decision_errors"].values()))
