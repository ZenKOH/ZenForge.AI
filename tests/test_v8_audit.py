import unittest
from benchmarks.productive_panel import PANEL
from benchmarks.productive_workflows import panel_gate,calibration_metrics
from zenforge.productive import replay
from zenforge.engine import GateError

class AuditV8(unittest.TestCase):
    def test_panel_not_vacuous(self):
        self.assertFalse(panel_gate([]))
        rows=[{"id":p["id"],"label":p["label"],"oracle":"accepted" if p["label"]!="incorrect" else "rejected",
               "alternate":{"status":"rejected"}} for p in PANEL]
        self.assertFalse(panel_gate(rows))
        with self.assertRaises(GateError): replay([])
    def test_invalid_review_denominator(self):
        r=calibration_metrics([{"label":"correct","verdict":"INVALID"},{"label":"incorrect","verdict":"REJECT"}])
        self.assertEqual(r["correct_denominator"],0)
        self.assertEqual(r["all_correct"],1)
        self.assertEqual(r["operational_false_denials"],1)
