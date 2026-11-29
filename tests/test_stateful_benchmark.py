import unittest
from benchmarks.stateful import trial


class StatefulBenchmarkTests(unittest.TestCase):
    def test_stateful(self):
        r = trial()
        self.assertEqual(r["cases"], 31)
        self.assertGreater(r["valid"], 0)
        self.assertGreater(r["invalid"], 0)
        self.assertEqual(r["decision_mismatches"], 0)
        self.assertEqual(r["state_mismatches"], 0)
