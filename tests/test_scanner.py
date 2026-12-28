"""
PhishGuard AI — Scanner Unit Tests (test_scanner.py)
Tests the feature extractor and email analyzer with controlled synthetic fixtures.
Does NOT visit real phishing sites or submit real credentials.
"""
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

import unittest
import joblib
from scanner_engine import extract_url_features, analyze_email_content

# ── Load model once for the whole test session ──
_PKL = os.path.join(os.path.dirname(__file__), '..', 'phishing_model.pkl')
try:
    _pkg          = joblib.load(_PKL)
    MODEL         = _pkg['model']
    FEATURE_NAMES = _pkg['feature_names']
    MODEL_OK      = True
except Exception as e:
    MODEL = FEATURE_NAMES = None
    MODEL_OK = False
    print(f"[WARNING] Model not loaded: {e}")


class TestUrlFeatureExtraction(unittest.TestCase):
    """Tests that feature extraction returns the correct shape and value ranges."""

    def _features(self, url):
        feats, _, _ = extract_url_features(url, perform_http_fetch=False)
        return feats

    def test_feature_count(self):
        feats = self._features("https://www.google.com")
        self.assertEqual(len(feats), 30, "Feature vector must have exactly 30 values")

    def test_feature_values_are_valid(self):
        """All features must be in {-1, 0, 1} per UCI phishing dataset convention."""
        feats = self._features("https://www.google.com")
        for v in feats:
            self.assertIn(v, (-1, 0, 1), f"Feature value {v} is not in {{-1,0,1}}")

    def test_trusted_domain_google(self):
        feats, risk_flags, safe_flags = extract_url_features("https://www.google.com", perform_http_fetch=False)
        self.assertTrue(len(safe_flags) > 0, "google.com should have safe flags")

    def test_raw_ip_url(self):
        """Raw IP in URL → F1_ip = -1 (phishing indicator)."""
        feats, risk_flags, _ = extract_url_features("http://192.168.1.1/login", perform_http_fetch=False)
        self.assertEqual(feats[0], -1, "IP-based URL should set f1_ip = -1")
        self.assertTrue(any("ip" in f.lower() or "raw" in f.lower() for f in risk_flags))

    def test_at_symbol_in_url(self):
        """@ in URL → f4_at = -1."""
        feats, risk_flags, _ = extract_url_features("http://evil.com@legit.com/path", perform_http_fetch=False)
        self.assertEqual(feats[3], -1)

    def test_url_shortener(self):
        """Bit.ly → f3_short = -1."""
        feats, risk_flags, _ = extract_url_features("https://bit.ly/3fake99", perform_http_fetch=False)
        self.assertEqual(feats[2], -1)

    def test_long_url(self):
        """URL > 75 chars → f2_long = -1."""
        long_url = "https://example.com/" + "a" * 60
        feats, _, _ = extract_url_features(long_url, perform_http_fetch=False)
        self.assertEqual(feats[1], -1)

    def test_suspicious_tld_xyz(self):
        """High-risk TLD .xyz on unknown domain → risk flag expected."""
        _, risk_flags, _ = extract_url_features("https://secure-bank-login.xyz", perform_http_fetch=False)
        tld_flag = any("top-level" in f.lower() or ".xyz" in f.lower() for f in risk_flags)
        self.assertTrue(tld_flag)

    def test_punycode_domain(self):
        """xn-- Punycode → risk flag."""
        _, risk_flags, _ = extract_url_features("https://xn--pple-43d.com", perform_http_fetch=False)
        puny_flag = any("punycode" in f.lower() or "idn" in f.lower() for f in risk_flags)
        self.assertTrue(puny_flag)

    def test_brand_spoofing_paypal(self):
        """paypa1.com typosquatting → brand spoof flag."""
        _, risk_flags, _ = extract_url_features("https://paypa1-secure.xyz/login", perform_http_fetch=False)
        spoof_flag = any("paypal" in f.lower() or "impersonation" in f.lower() or "typosquat" in f.lower() for f in risk_flags)
        self.assertTrue(spoof_flag, f"Expected brand spoof flag, got: {risk_flags}")

    def test_https_embeded_in_domain(self):
        """https-login.com embeds 'https' in domain → f12 = -1."""
        feats, _, _ = extract_url_features("http://https-login.example.com", perform_http_fetch=False)
        self.assertEqual(feats[11], -1)

    def test_malformed_url_no_crash(self):
        """Malformed URLs must not crash the feature extractor."""
        for bad_url in ["", "://", "not_a_url", "http://", "ftp://example.com"]:
            try:
                feats, _, _ = extract_url_features(bad_url, perform_http_fetch=False)
                self.assertEqual(len(feats), 30)
            except Exception as e:
                self.fail(f"extract_url_features raised {e} for input: {bad_url!r}")

    def test_http_not_https(self):
        """Plain HTTP → f8_https = -1."""
        feats, _, _ = extract_url_features("http://example.com", perform_http_fetch=False)
        self.assertEqual(feats[7], -1)

    def test_xss_in_url_no_execution(self):
        """XSS strings in URLs must be handled safely (no execution, no crash)."""
        xss_urls = [
            "https://example.com/<script>alert(1)</script>",
            "https://example.com/?q=<img src=x onerror=alert(1)>",
            "https://example.com/path?x=javascript:alert(1)",
        ]
        for url in xss_urls:
            try:
                feats, _, _ = extract_url_features(url, perform_http_fetch=False)
                self.assertEqual(len(feats), 30)
            except Exception as e:
                self.fail(f"XSS URL crashed extractor: {e}")


class TestEmailAnalysis(unittest.TestCase):
    """Tests the email social-engineering and link analyzer."""

    def setUp(self):
        if not MODEL_OK:
            self.skipTest("Model not loaded — skipping email tests")

    def test_obvious_phishing_email(self):
        result = analyze_email_content(
            sender="security@paypa1-alert.xyz",
            subject="URGENT: Your account suspended",
            body="Dear customer, click here immediately to verify your identity or your account will be permanently closed. Enter your password and credit card number.",
            model=MODEL,
            feature_names=FEATURE_NAMES,
        )
        self.assertFalse(result['is_safe'])
        self.assertGreater(result['risk_score'], 50)
        self.assertIn('risk_flags', result)
        self.assertGreater(len(result['risk_flags']), 0)

    def test_legitimate_google_email(self):
        result = analyze_email_content(
            sender="noreply@google.com",
            subject="Your monthly Google summary",
            body="Here are your Google account updates for October.",
            model=MODEL,
            feature_names=FEATURE_NAMES,
        )
        self.assertTrue(result['is_safe'])

    def test_display_name_spoofing(self):
        result = analyze_email_content(
            sender="PayPal Security <scammer@gmail.com>",
            subject="Account Alert",
            body="Your PayPal account has been limited.",
            model=MODEL,
            feature_names=FEATURE_NAMES,
        )
        self.assertFalse(result['is_safe'])
        spoof_flag = any("display name" in f.lower() or "spoofing" in f.lower() for f in result['risk_flags'])
        self.assertTrue(spoof_flag)

    def test_lottery_scam(self):
        result = analyze_email_content(
            sender="lottery@winner-fund.online",
            subject="Congratulations! You have won $1,000,000",
            body="You have won! Claim your prize now. Send your bank account details to receive the funds.",
            model=MODEL,
            feature_names=FEATURE_NAMES,
        )
        self.assertFalse(result['is_safe'])

    def test_empty_email_returns_error_or_safe(self):
        """Empty email should not crash."""
        try:
            result = analyze_email_content("", "", "", model=MODEL, feature_names=FEATURE_NAMES)
            self.assertIn('is_safe', result)
        except Exception as e:
            self.fail(f"Empty email input raised: {e}")

    def test_xss_in_email_no_execution(self):
        """XSS in email body must not crash or execute."""
        result = analyze_email_content(
            sender="test@example.com",
            subject="<script>alert(1)</script>",
            body="<img src=x onerror=alert(document.cookie)> Click here: javascript:void(0)",
            model=MODEL,
            feature_names=FEATURE_NAMES,
        )
        self.assertIn('is_safe', result)

    def test_disposable_email_domain(self):
        result = analyze_email_content(
            sender="someone@mailinator.com",
            subject="Account notice",
            body="Please verify your account.",
            model=MODEL,
            feature_names=FEATURE_NAMES,
        )
        self.assertFalse(result['is_safe'])


class TestModelIntegration(unittest.TestCase):
    """Verify the ML model is correctly integrated."""

    def test_model_loaded(self):
        self.assertTrue(MODEL_OK, "phishing_model.pkl must load successfully")

    def test_feature_names_count(self):
        if not MODEL_OK:
            self.skipTest("Model not loaded")
        self.assertEqual(len(FEATURE_NAMES), 30)

    def test_model_predicts(self):
        if not MODEL_OK:
            self.skipTest("Model not loaded")
        import pandas as pd
        feats, _, _ = extract_url_features("https://www.google.com", perform_http_fetch=False)
        df = pd.DataFrame([feats], columns=FEATURE_NAMES)
        pred = MODEL.predict(df)
        self.assertIn(int(pred[0]), (-1, 1))

    def test_false_positive_known_safe(self):
        """Well-known legitimate URLs must not be classified as phishing."""
        if not MODEL_OK:
            self.skipTest("Model not loaded")
        from scanner_engine import scan_url
        for url in ["https://www.google.com", "https://github.com"]:
            result = scan_url(url, MODEL, FEATURE_NAMES, perform_http_fetch=False)
            # These are in TRUSTED_DOMAINS — should always be safe
            self.assertTrue(result['is_safe'], f"False positive on {url}")

    def test_chatgpt_and_openai_not_false_positive(self):
        """Official OpenAI properties should not be flagged by generic ML features."""
        if not MODEL_OK:
            self.skipTest("Model not loaded")
        from scanner_engine import scan_url
        for url in ["https://chatgpt.com/", "https://openai.com/"]:
            result = scan_url(url, MODEL, FEATURE_NAMES, perform_http_fetch=False)
            self.assertTrue(result["is_safe"], f"False positive on {url}: {result}")

    def test_trusted_domain_does_not_whitelist_http_or_typosquatting(self):
        """Trusted-domain reputation must not override unsafe transport or lookalikes."""
        if not MODEL_OK:
            self.skipTest("Model not loaded")
        from scanner_engine import scan_url
        http_result = scan_url("http://chatgpt.com/", MODEL, FEATURE_NAMES, perform_http_fetch=False)
        self.assertFalse(http_result["is_safe"])
        spoof_result = scan_url("https://chatgpt-login.example.xyz/", MODEL, FEATURE_NAMES, perform_http_fetch=False)
        self.assertFalse(spoof_result["is_safe"])


if __name__ == '__main__':
    unittest.main(verbosity=2)
