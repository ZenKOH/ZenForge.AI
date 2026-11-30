import tempfile
import unittest
from pathlib import Path
from zenforge.adaptive import Session
from zenforge.authority import transaction
from zenforge.integrity import canonical
from zenforge.engine import GateError

class V7Audit(unittest.TestCase):
    def test_failed_inference_cannot_trigger_repair(self):
        with tempfile.TemporaryDirectory() as d:
            s=Session(Path(d)/"s.db")
            c=s.reserve("receipt","adaptive",1,"coder","p",10)
            s.finish(c,"timeout","deadline",None,100)
            with self.assertRaises(GateError):
                s.reserve("receipt","adaptive",2,"coder","repair",10)

    def test_deleted_prerequisite_and_wrong_cap(self):
        with tempfile.TemporaryDirectory() as d:
            s=Session(Path(d)/"s.db")
            c=s.reserve("receipt","uniform",1,"coder","p",10)
            s.finish(c,"completed","text",3,1)
            r=s.reserve("receipt","uniform",1,"reviewer","review",10,"0"*64)
            with transaction(s.path,True) as db:
                db.execute("DELETE FROM v7_calls WHERE id=?",(c,))
            with self.assertRaises(GateError): s.records()
        with tempfile.TemporaryDirectory() as d:
            s=Session(Path(d)/"s.db")
            c=s.reserve("receipt","adaptive",1,"coder","p",10)
            r=s.record(c); r["cap"]=1
            with transaction(s.path,True) as db:
                db.execute("UPDATE v7_calls SET record=?",(canonical(r).decode(),))
            with self.assertRaises(GateError): s.records()
