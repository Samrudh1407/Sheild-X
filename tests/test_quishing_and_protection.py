"""
Sheild-X — Unit and Integration Tests for Quishing Detection & Browser Protection
Covers QR decoding, payload classification, image validation, real-time browser check,
threat dossier integration, and PDF generation.
"""

import io
import unittest
import qrcode
from PIL import Image

from app import app
from services.qr_scanner import (
    decode_qr_image_bytes,
    identify_qr_payload_type,
    validate_qr_image,
    MAX_QR_IMAGE_BYTES
)
from report_engine import generate_threat_report, export_threat_report_pdf


def _make_qr_bytes(text: str) -> bytes:
    """Helper to generate in-memory PNG bytes of a QR code."""
    img = qrcode.make(text)
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


class TestQuishingDetection(unittest.TestCase):
    """Test QR decoding, validation, and payload typing."""

    def test_qr_legitimate_url(self):
        qr_bytes = _make_qr_bytes("https://www.google.com")
        ok, decoded, msg, info = decode_qr_image_bytes(qr_bytes)
        self.assertTrue(ok)
        self.assertEqual(decoded, "https://www.google.com")
        self.assertTrue(info["is_url"])
        self.assertEqual(info["type"], "url")

    def test_qr_suspicious_url(self):
        phish_url = "http://secure-update-paypa1.xyz/login"
        qr_bytes = _make_qr_bytes(phish_url)
        ok, decoded, msg, info = decode_qr_image_bytes(qr_bytes)
        self.assertTrue(ok)
        self.assertEqual(decoded, phish_url)
        self.assertTrue(info["is_url"])

    def test_qr_plain_text(self):
        qr_bytes = _make_qr_bytes("Hello Sheild-X Security Team")
        ok, decoded, msg, info = decode_qr_image_bytes(qr_bytes)
        self.assertTrue(ok)
        self.assertEqual(decoded, "Hello Sheild-X Security Team")
        self.assertFalse(info["is_url"])
        self.assertEqual(info["type"], "plain_text")

    def test_qr_email_and_wifi_payloads(self):
        email_info = identify_qr_payload_type("mailto:admin@company.com")
        self.assertEqual(email_info["type"], "email")
        self.assertEqual(email_info["extracted_target"], "admin@company.com")

        wifi_info = identify_qr_payload_type("WIFI:S:GuestNet;T:WPA;P:Secret123;;")
        self.assertEqual(wifi_info["type"], "wifi")

        phone_info = identify_qr_payload_type("tel:+1234567890")
        self.assertEqual(phone_info["type"], "phone")

    def test_image_with_no_qr_code(self):
        # Create a blank 100x100 RGB image with no QR code
        img = Image.new("RGB", (100, 100), color=(255, 255, 255))
        buf = io.BytesIO()
        img.save(buf, format="PNG")
        ok, decoded, msg, info = decode_qr_image_bytes(buf.getvalue())
        self.assertFalse(ok)
        self.assertEqual(decoded, "")
        self.assertIn("No QR code", msg)

    def test_invalid_image_format(self):
        garbage = b"Not an image at all - random byte stream"
        ok, decoded, msg, info = decode_qr_image_bytes(garbage)
        self.assertFalse(ok)
        self.assertIn("Invalid or corrupted image", msg)

    def test_oversized_image_rejected(self):
        huge_bytes = b"0" * (MAX_QR_IMAGE_BYTES + 500)
        valid, err, _ = validate_qr_image(huge_bytes)
        self.assertFalse(valid)
        self.assertIn("exceeds 10 MB", err)


class TestQuishingAndBrowserAPI(unittest.TestCase):
    """Test Flask endpoints for QR scanning and real-time browser check."""

    def setUp(self):
        self.client = app.test_client()

    def test_api_scan_qr_url(self):
        qr_bytes = _make_qr_bytes("http://paypa1-update.com/verify")
        data = {
            "file": (io.BytesIO(qr_bytes), "test_qr.png")
        }
        res = self.client.post("/scan-qr", data=data, content_type="multipart/form-data")
        self.assertEqual(res.status_code, 200)
        json_data = res.get_json()
        self.assertEqual(json_data["mode"], "qr")
        self.assertTrue(json_data["is_url"])
        self.assertIn("verdict", json_data)
        self.assertIn("risk_score", json_data)

    def test_api_scan_qr_plain_text(self):
        qr_bytes = _make_qr_bytes("Project Submission Room 204")
        data = {
            "file": (io.BytesIO(qr_bytes), "text_qr.png")
        }
        res = self.client.post("/scan-qr", data=data, content_type="multipart/form-data")
        self.assertEqual(res.status_code, 200)
        json_data = res.get_json()
        self.assertEqual(json_data["mode"], "qr")
        self.assertFalse(json_data["is_url"])
        self.assertEqual(json_data["risk_score"], 5.0)

    def test_api_sample_qr_generator(self):
        res = self.client.get("/api/sample-qr?text=https://sheild-x.local")
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.content_type, "image/png")
        self.assertTrue(res.data.startswith(b"\x89PNG"))

    def test_browser_check_legitimate(self):
        res = self.client.post("/api/browser-check", json={"url": "https://www.google.com"})
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertFalse(data.get("blocked"))
        self.assertTrue(data.get("is_safe"))

    def test_browser_check_suspicious(self):
        res = self.client.post("/api/browser-check", json={"url": "http://192.168.1.1/paypa1-login"})
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertTrue(data.get("blocked"))

    def test_threat_report_qr_metadata(self):
        scan_ctx = {
            "mode": "qr",
            "target": "http://paypal-verification.xyz",
            "decoded_payload": "http://paypal-verification.xyz",
            "is_url": True,
            "payload_type": "Web URL Destination",
            "verdict": "Phishing",
            "risk_score": 90,
            "risk_flags": ["Brand spoofing: paypal", "Suspicious TLD: .xyz"]
        }
        rpt = generate_threat_report(scan_ctx)
        self.assertIn("SX-RPT-", rpt["report_id"])
        self.assertIsNotNone(rpt["qr_metadata"])
        self.assertEqual(rpt["qr_metadata"]["payload_type"], "Web URL Destination")

        # Verify PDF generation
        pdf_bytes = export_threat_report_pdf(rpt)
        self.assertTrue(pdf_bytes.startswith(b"%PDF-"))
        self.assertGreater(len(pdf_bytes), 2500)

    def test_threat_report_browser_warning(self):
        scan_ctx = {
            "mode": "browser_warning",
            "target": "http://phish-bank.com/auth",
            "verdict": "Phishing Blocked",
            "risk_score": 95,
            "risk_flags": ["Proactively intercepted by real-time protection"]
        }
        rpt = generate_threat_report(scan_ctx)
        self.assertIn("Real-Time Browser Protection", rpt["executive_summary"])

        pdf_bytes = export_threat_report_pdf(rpt)
        self.assertTrue(pdf_bytes.startswith(b"%PDF-"))


if __name__ == "__main__":
    unittest.main()
