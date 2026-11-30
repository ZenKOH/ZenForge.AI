import tempfile
import unittest
from pathlib import Path
from benchmarks.transactional_rules import Fixture
from zenforge.authority import transaction
from zenforge.engine import GateError
from zenforge.transactional import ProposalAdapter

class V4Audit(unittest.TestCase):
    def test_sink_payload_corruption_and_loss(self):
        with tempfile.TemporaryDirectory() as d:
            f=Fixture(Path(d)); f.b.submit(f.queue())
            f.b.dispatch("patch",f.sink)
            with transaction(f.sink.path,True) as db:
                db.execute("UPDATE effects SET proposal='{}'")
            with self.assertRaises(GateError):
                f.b.dispatch("patch",f.sink)
            with transaction(f.sink.path,True) as db:
                db.execute("DELETE FROM effects")
            with self.assertRaises(GateError):
                f.b.dispatch("patch",f.sink)
            self.assertEqual(f.sink.count(),0)

    def test_invalid_adapter_envelope(self):
        with tempfile.TemporaryDirectory() as d:
            f=Fixture(Path(d))
            for bad in (None, [], {"body":None,"signature":""}):
                with self.assertRaises(GateError):
                    ProposalAdapter(f.b,f.sink).enqueue(bad)
