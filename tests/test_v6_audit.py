import copy
import os
import tempfile
import unittest
from pathlib import Path
from benchmarks.integrated_tasks import fixture_case
from zenforge.integrated import CodingSink, decode_artifact
from zenforge.model_budget import Budget
from zenforge.engine import GateError

class V6Audit(unittest.TestCase):
    def test_oversize_encoded_artifact(self):
        with tempfile.TemporaryDirectory() as d:
            f=fixture_case(Path(d)/"case","sha256:"+"0"*64)
            a=copy.deepcopy(f.a)
            a["patch"]="A"*100000
            with self.assertRaises(GateError): decode_artifact(a)

    def test_alias_ledger(self):
        with tempfile.TemporaryDirectory() as d:
            f=fixture_case(Path(d)/"case","sha256:"+"0"*64)
            alias=Path(d)/"alias"
            os.link(f.sink.path,alias)
            with self.assertRaises(GateError):
                CodingSink(f.sink.path,f.cfg,f.keys["sink"],alias)

    def test_completed_usage_required(self):
        with tempfile.TemporaryDirectory() as d:
            b=Budget(Path(d)/"b.db","s")
            b.reserve("x","prompt",1,10)
            with self.assertRaises(GateError): b.finish("x","completed","text",None,1)
            with self.assertRaises(GateError): b.finish("x","completed","text",1,True)
            b.finish("x","completed","text",1,1)
