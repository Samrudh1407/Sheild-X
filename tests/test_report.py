"""
PhishGuard AI 2.0 — Unit and Integration Tests for Threat Report & PDF Engine
"""

import unittest
from app import app
from report_engine import generate_threat_report, export_threat_report_pdf


class TestReportGenerator(unittest.TestCase):
    """Test JSON threat dossier generation."""

    def setUp(self):
        self.sample_phish = {
            "url": "http://paypal-verification-account.xyz/login",
            "verdict": "Phishing",
            "risk_score": 85,
            "confidence": 0.94,
            "risk_flags": ["Brand spoofing: paypal", "High-risk TLD: .xyz"],
            "shap_explanation": {
                "top_phishing_factors": [
                    {
                        "feature_code": "LongURL",
                        "human_name": "Excessive URL Length",
                        "category": "URL Structure",
                        "shap_value": 0.22,
                        "direction": "phishing",
                        "evidence_rationale": "Long URL hides malicious query parameters."
                    }
                ],
                "top_safe_factors": [],
                "summary_text": "Model indicates high risk."
            }
        }

        self.sample_safe = {
            "url": "https://www.google.com",
            "verdict": "Legitimate",
            "risk_score": 5,
            "confidence": 0.99,
            "risk_flags": []
        }

    def test_report_structure_phishing(self):
        rpt = generate_threat_report(self.sample_phish)
        self.assertTrue(rpt["report_id"].startswith(("SX-RPT-", "PG-RPT-")))
        self.assertEqual(rpt["model_metadata"]["severity"], "CRITICAL")
        self.assertEqual(rpt["model_metadata"]["risk_score"], 85)
        self.assertIn("paypal", rpt["executive_summary"].lower())
        self.assertEqual(len(rpt["hypothetical_attack_sequence"]), 4)
        self.assertIn("immediate_user_actions", rpt["recommendations"])
        self.assertIn("soc_and_admin_actions", rpt["recommendations"])

    def test_report_structure_safe(self):
        rpt = generate_threat_report(self.sample_safe)
        self.assertEqual(rpt["model_metadata"]["severity"], "SAFE")
        self.assertEqual(rpt["model_metadata"]["risk_score"], 5)
        self.assertIn("standard access", rpt["hypothetical_attack_sequence"][0]["stage_name"].lower())

    def test_pdf_export_binary(self):
        rpt = generate_threat_report(self.sample_phish)
        pdf_bytes = export_threat_report_pdf(rpt)
        self.assertIsInstance(pdf_bytes, bytes)
        self.assertTrue(pdf_bytes.startswith(b"%PDF-"))
        self.assertGreater(len(pdf_bytes), 2000)


class TestReportAPI(unittest.TestCase):
    """Test API routes for report generation and PDF streaming."""

    def setUp(self):
        self.client = app.test_client()

    def test_generate_report_endpoint(self):
        payload = {
            "url": "http://paypa1-security.com",
            "verdict": "Phishing",
            "risk_score": 92,
            "risk_flags": ["Typosquatting: paypal"]
        }
        res = self.client.post("/api/generate-report", json=payload)
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertIn("report_id", data)
        self.assertIn("hypothetical_attack_sequence", data)

    def test_export_pdf_endpoint_post(self):
        payload = {
            "url": "http://paypa1-security.com",
            "verdict": "Phishing",
            "risk_score": 92
        }
        res = self.client.post("/api/export-pdf", json=payload)
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.content_type, "application/pdf")
        self.assertTrue(res.data.startswith(b"%PDF-"))
        self.assertIn("attachment;", res.headers.get("Content-Disposition", ""))


if __name__ == "__main__":
    unittest.main()
