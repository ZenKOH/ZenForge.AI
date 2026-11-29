import unittest
from benchmarks.decision_rules import trial


class BenchmarkTests(unittest.TestCase):
    def test_zf10_matched_rules(self):
        r = trial()
        self.assertEqual(r["cases"], 38)
        self.assertEqual(r["valid"], 1)
        self.assertEqual(r["summary"]["zenforge"], {"false_accept": 0, "false_reject": 0})
        self.assertEqual(r["summary"]["strong"], r["summary"]["zenforge"])
        self.assertEqual(r["summary"]["simple"], {"false_accept": 5, "false_reject": 0})
