"""
Sheild-X — Production Deployment & Hardened Security Test Suite (tests/test_deployment_readiness.py)
Verifies:
  - Hardened SSRF filters (decimal/hex/octal IPs, IPv4-mapped IPv6, IPv6 IMDS, trailing dots)
  - Unsafe HTTP redirect blocking (public -> internal/metadata/file redirect)
  - DNS rebinding guard (getaddrinfo returning private IP on connection)
  - Render health endpoints (/api/status, /health, /healthz)
  - AI_ENABLED=false hosted mode graceful fallback (ML + SHAP + Investigator independent of Ollama)
  - Chrome extension config & manifest MV3 validation
"""

import json
import os
import sys
import unittest
import urllib.request
from unittest.mock import patch

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from app import app, _rate_store
from security_utils import (
    SSRFBlockedError,
    _SafeRedirectHandler,
    resolve_and_validate_host,
    safe_urlopen,
    validate_url_ssrf,
)
from ai_engine.ollama_client import check_ollama_available, get_ollama_status, is_ai_enabled
from ai_engine.explanation_service import explain_scan_result
from ai_engine.gemini_client import clear_gemini_cooldown, generate_gemini_explanation
from ai_engine.groq_client import clear_groq_cooldown
from ai_engine.privacy_guard import is_private_or_internal_target, redact_sensitive_text
from ai_engine.ai_router import select_provider_order


class TestHardenedSSRFAndRedirects(unittest.TestCase):
    """Verify SSRF, obfuscated IP, DNS rebinding, and redirect protections."""

    def test_obfuscated_decimal_hex_octal_ips_blocked(self):
        for url in [
            "http://2130706433/admin",      # 127.0.0.1 in decimal
            "http://0x7f000001/",           # 127.0.0.1 in hex
            "http://0177.0.0.1/",           # 127.0.0.1 in octal
            "http://127.1/",                # shorthand 127.0.0.1
        ]:
            safe, reason = validate_url_ssrf(url)
            self.assertFalse(safe, f"Should block obfuscated loopback IP: {url} ({reason})")

    def test_ipv4_mapped_ipv6_and_aws_v6_imds_blocked(self):
        for url in [
            "http://[::ffff:127.0.0.1]/",
            "http://[::ffff:169.254.169.254]/latest/meta-data/",
            "http://[::ffff:10.0.0.1]/",
            "http://[fd00:ec2::254]/latest/meta-data/",
            "http://[::]/",
        ]:
            safe, reason = validate_url_ssrf(url)
            self.assertFalse(safe, f"Should block IPv6/IMDS target: {url} ({reason})")

    def test_trailing_dot_and_internal_suffixes_blocked(self):
        for url in [
            "http://localhost./",
            "http://metadata.google.internal./computeMetadata/v1/",
            "http://service.internal/secret",
            "http://printer.local/admin",
        ]:
            safe, reason = validate_url_ssrf(url)
            self.assertFalse(safe, f"Should block internal/metadata host: {url} ({reason})")

    def test_unsafe_schemes_blocked(self):
        for url in [
            "gopher://127.0.0.1:6379/_INFO",
            "dict://127.0.0.1:11211/stat",
            "file:///etc/passwd",
            "javascript:alert(1)",
            "data:text/html,test",
        ]:
            safe, _ = validate_url_ssrf(url)
            self.assertFalse(safe, f"Should block unsafe scheme: {url}")

    def test_dns_rebinding_blocked_when_resolving_to_private_ip(self):
        fake_addrinfo = [
            (2, 1, 6, "", ("127.0.0.1", 80)),
        ]
        with patch("security_utils.socket.getaddrinfo", return_value=fake_addrinfo):
            safe, pinned, reason = resolve_and_validate_host("rebind-evil.example.com", port=80)
            self.assertFalse(safe)
            self.assertIsNone(pinned)
            self.assertIn("loopback", reason.lower())

    def test_unsafe_redirect_to_metadata_or_loopback_blocked(self):
        handler = _SafeRedirectHandler(max_redirects=5)
        req = urllib.request.Request("https://public-example.com/start")
        for bad_target in [
            "http://169.254.169.254/latest/meta-data/",
            "http://127.0.0.1:5000/api/status",
            "http://localhost/internal",
            "file:///etc/passwd",
        ]:
            with self.assertRaises(SSRFBlockedError, msg=f"Redirect to {bad_target} must raise SSRFBlockedError"):
                handler.redirect_request(req, None, 302, "Found", {}, bad_target)

    def test_excessive_redirect_hops_blocked(self):
        handler = _SafeRedirectHandler(max_redirects=2)
        req = urllib.request.Request("https://example.com/1")
        req._sheildx_redirects = 2
        with self.assertRaises(SSRFBlockedError):
            handler.redirect_request(req, None, 302, "Found", {}, "https://example.com/2")

    def test_safe_urlopen_blocks_internal_immediately(self):
        with self.assertRaises(SSRFBlockedError):
            safe_urlopen("http://169.254.169.254/latest/meta-data/", timeout=1.0)


class TestProductionHealthAndOptionalAI(unittest.TestCase):
    """Verify health endpoints, CORS, and AI_ENABLED=false independence."""

    def setUp(self):
        app.config["TESTING"] = True
        self.client = app.test_client()
        _rate_store.clear()

    def test_health_and_healthz_endpoints(self):
        for path in ("/api/status", "/health", "/healthz"):
            res = self.client.get(path)
            self.assertEqual(res.status_code, 200)
            data = json.loads(res.data)
            self.assertEqual(data["status"], "ok")
            self.assertTrue(data["model_ready"])

    def test_cors_allows_chrome_extension_origin(self):
        res = self.client.get(
            "/api/status",
            headers={"Origin": "chrome-extension://abcdefghijklmnopabcdefghijklmnop"},
        )
        self.assertEqual(res.status_code, 200)
        self.assertEqual(
            res.headers.get("Access-Control-Allow-Origin"),
            "chrome-extension://abcdefghijklmnopabcdefghijklmnop",
        )

    def test_ai_disabled_mode_fast_fallback(self):
        with patch.dict(os.environ, {"AI_ENABLED": "false"}):
            self.assertFalse(is_ai_enabled())
            avail, model = check_ollama_available()
            self.assertFalse(avail)
            self.assertIsNone(model)

            status = get_ollama_status()
            self.assertFalse(status["available"])
            self.assertFalse(status["enabled"])
            self.assertEqual(status["mode"], "disabled_fallback")

            res = self.client.post(
                "/scan-url",
                data=json.dumps({"url": "https://paypa1-secure-login.xyz/verify", "include_intel": False}),
                content_type="application/json",
            )
            self.assertEqual(res.status_code, 200)
            data = json.loads(res.data)
            self.assertFalse(data["is_safe"])
            self.assertEqual(data["ai_source"], "rule_based_fallback")
            self.assertTrue(len(data.get("ai_explanation", "")) > 20)
            self.assertIn("shap_explanation", data)

    def test_chrome_extension_manifest_and_config_valid(self):
        ext_dir = os.path.join(os.path.dirname(__file__), "..", "chrome-extension")
        with open(os.path.join(ext_dir, "manifest.json"), "r", encoding="utf-8") as f:
            manifest = json.load(f)
        self.assertEqual(manifest["manifest_version"], 3)
        perms = manifest.get("host_permissions", [])
        self.assertIn("http://127.0.0.1:5000/*", perms)
        self.assertIn("https://*.onrender.com/*", perms)
        self.assertTrue(os.path.exists(os.path.join(ext_dir, "config.js")))
        with open(os.path.join(ext_dir, "config.js"), "r", encoding="utf-8") as f:
            config_js = f.read()
        self.assertIn("const DEFAULT_ENVIRONMENT = 'production';", config_js)
        self.assertIn("https://sheild-x.onrender.com", config_js)
        self.assertIn("cloud-based Gemini AI", manifest["description"])


class TestHostedGeminiAndPrivacyGuard(unittest.TestCase):
    """Verify Google Gemini primary routing, Groq secondary failover, rate limits, and privacy guard."""

    def setUp(self):
        app.config["TESTING"] = True
        self.client = app.test_client()
        clear_gemini_cooldown()
        clear_groq_cooldown()

    def tearDown(self):
        clear_gemini_cooldown()
        clear_groq_cooldown()

    def test_provider_order_hosted_vs_local(self):
        with patch.dict(os.environ, {"AI_ENABLED": "true", "AI_PROVIDER": "auto", "RENDER": "true"}, clear=False):
            self.assertEqual(select_provider_order(), ["gemini", "groq", "ollama"])
        with patch.dict(os.environ, {"AI_ENABLED": "true", "AI_PROVIDER": "auto", "RENDER": "", "FLASK_ENV": "development"}, clear=False):
            self.assertEqual(select_provider_order(), ["ollama", "gemini", "groq"])
        with patch.dict(os.environ, {"AI_ENABLED": "true", "AI_PROVIDER": "gemini", "AI_ALLOW_FALLBACK_PROVIDER": "true"}, clear=False):
            self.assertEqual(select_provider_order(), ["gemini", "groq"])
        with patch.dict(os.environ, {"AI_ENABLED": "true", "AI_PROVIDER": "gemini", "AI_ALLOW_FALLBACK_PROVIDER": "false"}, clear=False):
            self.assertEqual(select_provider_order(), ["gemini"])

    def test_gemini_primary_explanation_preserves_ml_verdict(self):
        sample_scan = {
            "mode": "url",
            "target": "http://paypa1-secure.xyz/login",
            "verdict": "Phishing Website Detected!",
            "is_safe": False,
            "risk_score": 94.0,
            "confidence": 96.5,
            "risk_flags": ["Domain uses suspicious TLD (.xyz)"],
            "extracted_features": {},
        }
        with patch.dict(
            os.environ,
            {
                "AI_ENABLED": "true",
                "AI_PROVIDER": "gemini",
                "GEMINI_API_KEY": "fake-test-key-never-logged",
                "GEMINI_MODEL": "gemini-3.5-flash-lite",
            },
            clear=False,
        ):
            with patch(
                "ai_engine.explanation_service.generate_gemini_explanation",
                return_value=(True, "Risk Factors: Suspicious domain spoof detected."),
            ) as mock_gen:
                enriched = explain_scan_result(sample_scan)
                mock_gen.assert_called_once()
                self.assertEqual(enriched["ai_source"], "gemini_api")
                self.assertEqual(enriched["ai_provider"], "gemini")
                self.assertEqual(enriched["ai_model"], "gemini-3.5-flash-lite")
                self.assertTrue(enriched["ai_available"])
                self.assertEqual(enriched["verdict"], sample_scan["verdict"])
                self.assertEqual(enriched["is_safe"], sample_scan["is_safe"])
                self.assertEqual(enriched["risk_score"], sample_scan["risk_score"])
                self.assertEqual(enriched["risk_flags"], sample_scan["risk_flags"])

    def test_gemini_rate_limit_cooldown_triggers_groq_fallback(self):
        from google.genai import errors

        sample_scan = {
            "mode": "url",
            "target": "http://suspicious-login.xyz/auth",
            "verdict": "Phishing Website Detected!",
            "is_safe": False,
            "risk_score": 88.0,
            "risk_flags": ["Flag A"],
        }

        class _FakeModels:
            def generate_content(self, **kwargs):
                raise errors.APIError(429, {"error": {"status": "RESOURCE_EXHAUSTED", "message": "Quota exceeded"}})

        class _FakeClient:
            models = _FakeModels()

            def close(self):
                pass

        with patch.dict(
            os.environ,
            {
                "AI_ENABLED": "true",
                "AI_PROVIDER": "gemini",
                "AI_ALLOW_FALLBACK_PROVIDER": "true",
                "GEMINI_API_KEY": "fake-gemini-key",
                "GROQ_API_KEY": "fake-groq-key",
            },
            clear=False,
        ):
            with patch("ai_engine.gemini_client._build_client", return_value=_FakeClient()):
                ok, err_msg = generate_gemini_explanation("test prompt", "sys")
                self.assertFalse(ok)
                self.assertIn("429", err_msg)
                self.assertNotIn("fake-gemini-key", err_msg)

            with patch(
                "ai_engine.explanation_service.generate_groq_explanation",
                return_value=(True, "Groq secondary analysis response."),
            ) as mock_groq:
                enriched = explain_scan_result(sample_scan)
                mock_groq.assert_called_once()
                self.assertEqual(enriched["ai_source"], "groq_api")
                self.assertEqual(enriched["ai_provider"], "groq")

    def test_privacy_guard_redacts_secrets_and_blocks_private_targets(self):
        self.assertTrue(is_private_or_internal_target("http://127.0.0.1:8080/admin"))
        self.assertTrue(is_private_or_internal_target("http://192.168.1.50/router"))
        self.assertFalse(is_private_or_internal_target("https://example.com/login"))

        raw = (
            "Inspect https://alice:SuperSecret99@example.com/reset?token=abc123&next=home "
            "with Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
            "eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U "
            "and key AIzaSyD1234567890123456789012345 and http://192.168.0.10/secret"
        )
        redacted = redact_sensitive_text(raw)
        self.assertNotIn("SuperSecret99", redacted)
        self.assertNotIn("abc123", redacted)
        self.assertNotIn("eyJhbGci", redacted)
        self.assertNotIn("AIzaSyD", redacted)
        self.assertNotIn("192.168.0.10", redacted)

        # Private URL scan must NOT be sent to external Gemini API
        private_scan = {
            "mode": "url",
            "target": "http://127.0.0.1:5000/internal",
            "verdict": "Scan Blocked",
            "is_safe": False,
            "risk_score": 100.0,
            "risk_flags": ["Internal host"],
        }
        with patch.dict(
            os.environ,
            {"AI_ENABLED": "true", "AI_PROVIDER": "gemini", "GEMINI_API_KEY": "fake-key"},
            clear=False,
        ):
            with patch("ai_engine.explanation_service.generate_gemini_explanation") as mock_gem:
                enriched = explain_scan_result(private_scan)
                mock_gem.assert_not_called()
                self.assertEqual(enriched["ai_source"], "rule_based_fallback")

    def test_ai_status_never_exposes_api_keys(self):
        with patch.dict(
            os.environ,
            {
                "AI_ENABLED": "true",
                "AI_PROVIDER": "gemini",
                "GEMINI_API_KEY": "SECRET-GEMINI-VALUE-DO-NOT-LEAK",
                "GEMINI_MODEL": "gemini-3.5-flash-lite",
                "GROQ_API_KEY": "SECRET-GROQ-VALUE-DO-NOT-LEAK",
            },
            clear=False,
        ):
            for path in ("/api/status", "/api/ai-status"):
                res = self.client.get(path)
                self.assertEqual(res.status_code, 200)
                body_text = res.data.decode("utf-8")
                self.assertNotIn("SECRET-GEMINI-VALUE-DO-NOT-LEAK", body_text)
                self.assertNotIn("SECRET-GROQ-VALUE-DO-NOT-LEAK", body_text)

            ai_data = json.loads(self.client.get("/api/ai-status").data)
            self.assertEqual(ai_data["provider"], "gemini")
            self.assertEqual(ai_data["model"], "gemini-3.5-flash-lite")
            self.assertTrue(ai_data["available"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
