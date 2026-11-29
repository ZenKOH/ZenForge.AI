import os
import tempfile
import unittest
from pathlib import Path
from zenforge.integrity import strict_json, read_evidence, IntegrityEngine
from zenforge.engine import GateError

class AuditTests(unittest.TestCase):
    def test_ambiguous_json(self):
        for text in ('{"schema":2,"schema":1}', '{"x":NaN}', '{"x":Infinity}', '{"x":{"a":1,"a":2}}'):
            with self.assertRaises(GateError):
                strict_json(text)

    def test_definition_identity(self):
        with tempfile.TemporaryDirectory() as d:
            e = IntegrityEngine(Path(d)/"db")
            definition = {"id":"other","stages":[{"id":"a","skill":"intent-discovery","criteria":["x"]}]}
            with self.assertRaises(GateError):
                e.start("test","test",definition)

    @unittest.skipUnless(hasattr(os,"mkfifo"), "POSIX FIFO")
    def test_fifo_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)/"pipe"
            os.mkfifo(p)
            with self.assertRaises(GateError):
                read_evidence(p)
