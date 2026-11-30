import unittest

from src.email_forensics import parse_email_text
from src.cost_tracker import CostTracker
from src.agent import calculate_risk


SAMPLE = """From: Billing <billing@example.test>
Reply-To: attacker@other.test
Return-Path: <bounce@example.test>
Subject: Test message
Received: from relay.example.test ([8.8.8.8]) by mx.example.test
Authentication-Results: mx.example.test; spf=fail; dkim=pass; dmarc=fail

Hello
"""


class EmailForensicsTests(unittest.TestCase):
    def test_extracts_sender_and_public_ip(self):
        evidence = parse_email_text(SAMPLE)
        self.assertEqual(evidence.from_domain, "example.test")
        self.assertEqual(evidence.reply_to_domain, "other.test")
        self.assertIn("8.8.8.8", evidence.received_ips)
        self.assertEqual(evidence.spf_status, "fail")
        self.assertEqual(evidence.dmarc_status, "fail")

    def test_risk_score_has_explanations(self):
        evidence = parse_email_text(SAMPLE)
        score, reasons, severity = calculate_risk(evidence, {"ip_enrichment": {}})
        self.assertGreaterEqual(score, 50)
        self.assertTrue(reasons)
        self.assertEqual(severity, "Medium")

    def test_cost_tracker(self):
        tracker = CostTracker(0.05)
        tracker.record("Demo", "check", latency_ms=10, estimated_cost_usd=0.01)
        self.assertEqual(tracker.total_cost_usd, 0.01)
        self.assertTrue(tracker.within_budget)


if __name__ == "__main__":
    unittest.main()
