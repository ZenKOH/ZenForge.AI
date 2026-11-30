import os
import tempfile
import unittest
from pathlib import Path
from benchmarks.authority_rules import Fixture, DIGEST
from zenforge.authority import ReceiptAdapter, WitnessReader, replay
from zenforge.engine import GateError

class AuditV3(unittest.TestCase):
    def test_malformed_signed_identifiers(self):
        with tempfile.TemporaryDirectory() as d:
            f=Fixture(Path(d)); f.initial()
            rev=f.service.status()["revision"]
            for op,args in (("revoke",{"grant":[]}),("approve",{"grant":"r","intent":[],"digest":DIGEST,"until":180})):
                with self.assertRaises(GateError):
                    f.service.apply(f.cmd("root" if op=="revoke" else "review",op,args))
            self.assertEqual(f.service.status()["revision"],rev)
            with self.assertRaises(GateError):
                ReceiptAdapter(f.service,f.reader).execute({})
            with self.assertRaises(GateError):
                replay(f.cfg,f.service.export(),{"body":{},"signature":""})

    def test_hardlinked_witness_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            f=Fixture(Path(d)); f.initial(); c=f.execution()
            alias=Path(d)/"alias.db"
            os.link(f.service.path,alias)
            with self.assertRaisesRegex(GateError,"separate live witness"):
                f.service.apply(c,WitnessReader(alias,f.cfg))
