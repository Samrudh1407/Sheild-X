"""
Sheild-X v2.0 — Controlled Regression Tests (tests/test_scanner_reliability.py)
Covers Groups A-E:
  - Group A: Legitimate websites (healthy mocked DNS/HTTP, no false positives, no blind allowlist)
  - Group B: Synthetic suspicious websites (calibrated non-saturated risk scoring)
  - Group C: 7-state DNS reliability classification (resolved, nxdomain, timeout, temp_failure, network_unavailable, ssrf_blocked, malformed)
  - Group D: PSL-aware hostname & subdomain analysis
  - Group E: Short-link & SSRF redirect security (Google Maps short links + private/loopback/link-local blocks)

Zero live phishing sites visited. Zero real credentials submitted.
"""

import io
import os
import socket
import sys
import unittest
import urllib.error
import urllib.request
from unittest.mock import patch

import joblib

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import scanner_engine
from scanner_engine import (
    BINARY_FEATURE_TRAINING_MODES,
    CANONICAL_FEATURE_ORDER,
    FEATURE_VALID_VALUES,
    analyze_hostname_structure,
    extract_url_features,
    extract_url_features_detailed,
    find_out_of_distribution_features,
    is_google_maps_shortlink,
    scan_url,
)
from ai_engine.shap_engine import explain_prediction
from security_utils import SSRFBlockedError, _SafeRedirectHandler, classify_and_resolve_host


_PKL = os.path.join(os.path.dirname(__file__), "..", "phishing_model.pkl")
_PKG = joblib.load(_PKL)
MODEL = _PKG["model"]
FEATURE_NAMES = _PKG["feature_names"]


class _FakeHTTPResponse:
    def __init__(self, final_url: str, body: str = "<html><title>Maps</title><body><a href='/home'>Home</a></body></html>"):
        self._final_url = final_url
        self._body = body.encode("utf-8")

    def geturl(self):
        return self._final_url

    def read(self, _n=None):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


def _healthy_dns(hostname: str, port=None, timeout=2.0):
    return {
        "ssrf_safe": True,
        "status": "resolved",
        "dns_valid": True,
        "dns_uncertain": False,
        "pinned_ip": "93.184.216.34",
        "ips": ["93.184.216.34"],
        "reason": "ok",
    }


class TestLegitimateWebsitesRegression(unittest.TestCase):
    """Group A — Legitimate websites under healthy mocked DNS/HTTP conditions."""

    def test_legitimate_sites_safe_under_mocked_healthy_network(self):
        legitimate_urls = [
            "https://www.google.com",
            "https://www.microsoft.com",
            "https://www.wikipedia.org",
            "https://github.com",
            "https://chatgpt.com",
            "https://openai.com",
            "https://maps.app.goo.gl/D9vKx43p81UBnFqa7",
            "https://accounts.google.com",
        ]

        def _fake_urlopen(url, headers=None, timeout=2.5, max_redirects=5):
            final = "https://www.google.com/maps/place/Bengaluru" if "maps.app.goo.gl" in url else url
            return _FakeHTTPResponse(final)

        with patch("scanner_engine.classify_and_resolve_host", side_effect=_healthy_dns), \
             patch("scanner_engine.inspect_ssl_certificate", return_value=(True, 400, "Google Trust Services", None)), \
             patch("scanner_engine.safe_urlopen", side_effect=_fake_urlopen):
            for url in legitimate_urls:
                res = scan_url(url, MODEL, FEATURE_NAMES, perform_http_fetch=True)
                self.assertTrue(res["is_safe"], f"False positive on {url}: {res}")
                self.assertLess(res["risk_score"], 20.0, f"Risk too high for {url}: {res['risk_score']}")
                self.assertFalse(
                    any("excessive subdomain" in f.lower() for f in res["risk_flags"]),
                    f"False subdomain warning on {url}: {res['risk_flags']}",
                )
                self.assertFalse(
                    any("failed dns" in f.lower() for f in res["risk_flags"]),
                    f"Contradictory DNS flag on {url}: {res['risk_flags']}",
                )

    def test_trusted_domain_never_overrides_strong_malicious_indicators(self):
        # 1. Plain HTTP transport on Google
        http_res = scan_url("http://www.google.com", MODEL, FEATURE_NAMES, perform_http_fetch=False)
        self.assertFalse(http_res["is_safe"])
        self.assertGreaterEqual(http_res["risk_score"], 50.0)

        # 2. '@' credential-confusion lure pointing to another host
        at_res = scan_url("https://www.google.com@evil-phish.xyz/login", MODEL, FEATURE_NAMES, perform_http_fetch=False)
        self.assertFalse(at_res["is_safe"])
        self.assertGreaterEqual(at_res["risk_score"], 60.0)


class TestSyntheticPhishingRegression(unittest.TestCase):
    """Group B — Synthetic phishing detection without artificial 99.6% saturation."""

    def test_synthetic_suspicious_urls_detected_and_not_uniformly_saturated(self):
        urls = [
            "http://google-login.example.invalid/signin",
            "http://secure-banking-login.example.invalid/verify-account",
            "http://microsoft365-security.example.invalid/owa/auth/login",
            "http://account-verify.example.invalid/login?verify=true&redirect=secure",
            "https://xn--pple-43d.com",
            "https://paypa1-secure.xyz/login",
        ]
        scores = {}
        for url in urls:
            res = scan_url(url, MODEL, FEATURE_NAMES, perform_http_fetch=False)
            self.assertFalse(res["is_safe"], f"Missed synthetic phishing URL {url}: {res}")
            self.assertGreaterEqual(res["risk_score"], 60.0, f"Score too low for {url}")
            self.assertIn("diagnostics", res)
            scores[url] = res["risk_score"]

        # Brand-spoofed sites must score strictly above plain keyword/HTTP sites without collapsing all to 99.6
        self.assertLess(len(set(scores.values())), len(urls) + 1)
        self.assertLess(scores["http://account-verify.example.invalid/login?verify=true&redirect=secure"], 99.6)
        self.assertGreater(
            scores["http://microsoft365-security.example.invalid/owa/auth/login"],
            scores["http://account-verify.example.invalid/login?verify=true&redirect=secure"],
        )

        # Brand impersonation flags must trigger cleanly
        ms_flags = " ".join(scan_url("http://microsoft365-security.example.invalid/owa/auth/login", MODEL, FEATURE_NAMES, perform_http_fetch=False)["risk_flags"]).lower()
        self.assertIn("microsoft", ms_flags)
        pp_flags = " ".join(scan_url("https://paypa1-secure.xyz/login", MODEL, FEATURE_NAMES, perform_http_fetch=False)["risk_flags"]).lower()
        self.assertIn("paypal", pp_flags)

    def test_single_weak_indicator_does_not_force_phishing(self):
        # Single hyphen + HTTPS + healthy DNS/SSL + clean page must not become malicious
        with patch("scanner_engine.classify_and_resolve_host", side_effect=_healthy_dns), \
             patch("scanner_engine.inspect_ssl_certificate", return_value=(True, 365, "Let's Encrypt", None)), \
             patch("scanner_engine.safe_urlopen", return_value=_FakeHTTPResponse("https://my-blog.org/article", "<html><body><a href='/about'>About</a><a href='/posts'>Posts</a></body></html>")):
            res = scan_url("https://my-blog.org/article", MODEL, FEATURE_NAMES, perform_http_fetch=True)
            self.assertTrue(res["is_safe"], f"Weak hyphen signal caused false positive: {res}")
            self.assertLess(res["risk_score"], 45.0)


class TestDNSReliabilityClassification(unittest.TestCase):
    """Group C — 7-state DNS reliability classification & uncertainty preservation."""

    def test_classify_dns_states(self):
        # 1. Resolved
        with patch("security_utils.socket.getaddrinfo", return_value=[(2, 1, 6, "", ("93.184.216.34", 80))]):
            info = classify_and_resolve_host("example.com")
            self.assertEqual(info["status"], "resolved")
            self.assertTrue(info["dns_valid"])
            self.assertFalse(info["dns_uncertain"])

        # 2. Confirmed NXDOMAIN (via dnspython probe)
        import dns.resolver
        with patch("security_utils.socket.getaddrinfo", side_effect=socket.gaierror(11001, "getaddrinfo failed")), \
             patch("dns.resolver.Resolver.resolve", side_effect=dns.resolver.NXDOMAIN()):
            info = classify_and_resolve_host("nonexistent-phish-test.invalid")
            self.assertEqual(info["status"], "nxdomain")
            self.assertFalse(info["dns_valid"])
            self.assertFalse(info["dns_uncertain"])

        # 3. DNS Timeout
        with patch("security_utils.socket.getaddrinfo", side_effect=socket.timeout("timed out")):
            info = classify_and_resolve_host("www.google.com")
            self.assertEqual(info["status"], "timeout")
            self.assertFalse(info["dns_valid"])
            self.assertTrue(info["dns_uncertain"])

        # 4. Temporary resolver failure (EAI_AGAIN / NoNameservers)
        with patch("security_utils.socket.getaddrinfo", side_effect=socket.gaierror(11001, "fail")), \
             patch("dns.resolver.Resolver.resolve", side_effect=dns.resolver.NoNameservers()):
            info = classify_and_resolve_host("www.google.com")
            self.assertEqual(info["status"], "temp_failure")
            self.assertTrue(info["dns_uncertain"])

        # 5. Network unavailable
        import errno
        net_err = OSError(errno.ENETUNREACH, "Network unreachable")
        with patch("security_utils.socket.getaddrinfo", side_effect=net_err):
            info = classify_and_resolve_host("www.google.com")
            self.assertEqual(info["status"], "network_unavailable")
            self.assertTrue(info["dns_uncertain"])

        # 6. SSRF rejection
        info = classify_and_resolve_host("127.0.0.1")
        self.assertEqual(info["status"], "ssrf_blocked")
        self.assertFalse(info["ssrf_safe"])

        # 7. Malformed hostname
        info = classify_and_resolve_host("not_a_valid_fqdn")
        self.assertEqual(info["status"], "malformed")

    def test_google_not_flagged_phishing_on_dns_timeout_or_temp_failure(self):
        for unc_status in ("timeout", "temp_failure", "network_unavailable"):
            mock_info = {
                "ssrf_safe": True,
                "status": unc_status,
                "dns_valid": False,
                "dns_uncertain": True,
                "pinned_ip": None,
                "ips": [],
                "reason": f"Mocked {unc_status}",
            }
            with patch("scanner_engine.classify_and_resolve_host", return_value=mock_info):
                res = scan_url("https://www.google.com", MODEL, FEATURE_NAMES, perform_http_fetch=True)
                self.assertTrue(res["is_safe"], f"Google falsely flagged under {unc_status}: {res}")
                self.assertEqual(res["dns_status"], unc_status)
                # Binary DNSRecording must stay in {-1, 1} training distribution, with uncertainty tracked in diagnostics
                self.assertIn(res["extracted_features"]["DNSRecording"], (-1, 1))
                self.assertIn("DNSRecording", res["diagnostics"]["unavailable_features"])
                self.assertTrue(res["diagnostics"]["dns_uncertain"])
                self.assertFalse(any("failed dns" in f.lower() for f in res["risk_flags"]))
                self.assertFalse(any("resolved to an active dns" in f.lower() for f in res["safe_flags"]))

    def test_nxdomain_alone_is_suspicious_not_auto_confirmed_phishing(self):
        nx_info = {
            "ssrf_safe": True,
            "status": "nxdomain",
            "dns_valid": False,
            "dns_uncertain": False,
            "pinned_ip": None,
            "ips": [],
            "reason": "NXDOMAIN",
        }
        with patch("scanner_engine.classify_and_resolve_host", return_value=nx_info):
            res = scan_url("https://cleanbrandname.example", MODEL, FEATURE_NAMES, perform_http_fetch=True)
            self.assertTrue(any("nxdomain" in f.lower() for f in res["risk_flags"]))
            self.assertLess(res["risk_score"], 50.0)

    def test_strong_phishing_still_detected_under_dns_timeout(self):
        timeout_info = {
            "ssrf_safe": True,
            "status": "timeout",
            "dns_valid": False,
            "dns_uncertain": True,
            "pinned_ip": None,
            "ips": [],
            "reason": "DNS timed out",
        }
        with patch("scanner_engine.classify_and_resolve_host", return_value=timeout_info):
            res = scan_url("http://google-login.example.invalid/signin", MODEL, FEATURE_NAMES, perform_http_fetch=True)
            self.assertFalse(res["is_safe"])
            self.assertGreaterEqual(res["risk_score"], 65.0)


class TestSubdomainPSLAnalysis(unittest.TestCase):
    """Group D — Public Suffix List hostname decomposition & subdomain detection."""

    def test_psl_separation_and_subdomain_feature(self):
        self.assertEqual(analyze_hostname_structure("maps.app.goo.gl")["registered_domain"], "goo.gl")
        self.assertEqual(analyze_hostname_structure("accounts.google.com")["registered_domain"], "google.com")
        self.assertEqual(analyze_hostname_structure("login.microsoftonline.com")["registered_domain"], "microsoftonline.com")
        self.assertEqual(analyze_hostname_structure("google-login.example.invalid")["registered_domain"], "example.invalid")
        self.assertEqual(analyze_hostname_structure("secure-login.account.example.invalid")["effective_labels"], ["secure-login", "account"])
        self.assertTrue(is_google_maps_shortlink("maps.app.goo.gl", "/D9vKx43p81UBnFqa7"))
        self.assertFalse(is_google_maps_shortlink("evil.app.goo.gl", "/D9vKx43p81UBnFqa7"))

        for legit in (
            "https://maps.app.goo.gl/D9vKx43p81UBnFqa7",
            "https://accounts.google.com",
            "https://www.google.com",
            "https://login.microsoftonline.com",
            "https://docs.v2.python.org/guide",
        ):
            feats, rflags, _ = extract_url_features(legit, perform_http_fetch=False)
            self.assertGreaterEqual(feats[6], 0, f"Subdomain feature flagged {legit}: {rflags}")
            self.assertFalse(any("subdomain" in f.lower() for f in rflags), f"Unexpected subdomain flag for {legit}: {rflags}")

        # Deceptive nested & impersonating subdomains still flagged
        feats_nest, rflags_nest, _ = extract_url_features("https://secure-login.account.example.invalid/auth", perform_http_fetch=False)
        self.assertEqual(feats_nest[6], -1)
        self.assertTrue(any("subdomain" in f.lower() for f in rflags_nest))

        _, rflags_impersonate, _ = extract_url_features("http://google-login.example.invalid/signin", perform_http_fetch=False)
        self.assertTrue(any("impersonation" in f.lower() or "subdomain" in f.lower() for f in rflags_impersonate))


class TestRedirectSecurityAndMapsShortlinks(unittest.TestCase):
    """Group E — Mocked redirect handling & SSRF safeguards."""

    def test_google_maps_shortlink_legitimate_vs_external_redirect(self):
        with patch("scanner_engine.classify_and_resolve_host", side_effect=_healthy_dns), \
             patch("scanner_engine.inspect_ssl_certificate", return_value=(True, 400, "Google Trust Services", None)):
            # 1. Legitimate Google Maps destination
            with patch("scanner_engine.safe_urlopen", return_value=_FakeHTTPResponse("https://www.google.com/maps/place/Test")):
                res_ok = scan_url("https://maps.app.goo.gl/D9vKx43p81UBnFqa7", MODEL, FEATURE_NAMES, perform_http_fetch=True)
                self.assertTrue(res_ok["is_safe"], f"Legit Maps redirect marked unsafe: {res_ok}")
                self.assertEqual(res_ok["redirect_status"], "verified_official_redirect")
                self.assertTrue(res_ok["diagnostics"]["redirect_verified_safe"])
                self.assertFalse(res_ok["diagnostics"]["redirect_uncertain"])
                self.assertLess(res_ok["risk_score"], 20.0)

            # 2. Google Maps redirect timeout -> shown as Uncertain (NEVER automatically safe or phishing)
            with patch("scanner_engine.safe_urlopen", side_effect=TimeoutError("Connect timed out")):
                res_to = scan_url("https://maps.app.goo.gl/D9vKx43p81UBnFqa7", MODEL, FEATURE_NAMES, perform_http_fetch=True)
                self.assertEqual(res_to["redirect_status"], "redirect_unverified_timeout")
                self.assertIn("Uncertain", res_to["verdict"])
                self.assertFalse(res_to["is_safe"])
                self.assertTrue(res_to["diagnostics"]["redirect_uncertain"])
                self.assertFalse(res_to["diagnostics"]["redirect_verified_safe"])
                self.assertGreaterEqual(res_to["risk_score"], 30.0)
                self.assertLess(res_to["risk_score"], 50.0)
                self.assertTrue(any("unverified" in f.lower() for f in res_to["risk_flags"]))

            # 3. Unexpected external domain redirect
            with patch("scanner_engine.safe_urlopen", return_value=_FakeHTTPResponse("https://evil-phish.xyz/login")):
                res_ext = scan_url("https://maps.app.goo.gl/D9vKx43p81UBnFqa7", MODEL, FEATURE_NAMES, perform_http_fetch=True)
                self.assertEqual(res_ext["redirect_status"], "external_redirect")
                self.assertFalse(res_ext["is_safe"])
                self.assertGreaterEqual(res_ext["risk_score"], 62.0)
                self.assertTrue(any("external domain" in f.lower() for f in res_ext["risk_flags"]))

    def test_redirect_to_localhost_private_linklocal_blocked(self):
        handler = _SafeRedirectHandler(max_redirects=5)
        req = urllib.request.Request("https://maps.app.goo.gl/D9vKx43p81UBnFqa7")
        for forbidden in (
            "http://127.0.0.1:5000/api/status",
            "http://10.0.0.1/admin",
            "http://192.168.1.1/router",
            "http://[::ffff:127.0.0.1]/",
            "http://[fd00:ec2::254]/latest/meta-data/",
            "http://169.254.169.254/latest/meta-data/",
            "file:///etc/passwd",
        ):
            with self.assertRaises(SSRFBlockedError, msg=f"Redirect to {forbidden} must raise SSRFBlockedError"):
                handler.redirect_request(req, None, 302, "Found", {}, forbidden)

        # Also verify scan_url catches SSRFBlockedError cleanly if raised during redirect fetch
        with patch("scanner_engine.classify_and_resolve_host", side_effect=_healthy_dns), \
             patch("scanner_engine.inspect_ssl_certificate", return_value=(True, 400, "Google Trust Services", None)), \
             patch("scanner_engine.safe_urlopen", side_effect=SSRFBlockedError("Unsafe redirect blocked: loopback")):
            res_ssrf = scan_url("https://maps.app.goo.gl/D9vKx43p81UBnFqa7", MODEL, FEATURE_NAMES, perform_http_fetch=True)
            self.assertEqual(res_ssrf["redirect_status"], "ssrf_blocked_redirect")
            self.assertFalse(res_ssrf["is_safe"])
            self.assertGreaterEqual(res_ssrf["risk_score"], 62.0)
            self.assertTrue(any("blocked unsafe http redirect" in f.lower() for f in res_ssrf["risk_flags"]))

    def test_google_maps_redirect_loop_blocked(self):
        # 1. Excessive hop count (> 5) in _SafeRedirectHandler
        handler = _SafeRedirectHandler(max_redirects=5)
        req = urllib.request.Request("https://maps.app.goo.gl/hop5")
        req._sheildx_redirects = 5
        with self.assertRaises(SSRFBlockedError):
            handler.redirect_request(req, None, 302, "Found", {}, "https://maps.app.goo.gl/hop6")

        # 2. Infinite loop HTTPError inside scan_url
        loop_err = urllib.error.HTTPError("https://maps.app.goo.gl/D9vKx43p81UBnFqa7", 302, "The HTTP server returned a redirect error that would lead to an infinite loop", {}, None)
        with patch("scanner_engine.classify_and_resolve_host", side_effect=_healthy_dns), \
             patch("scanner_engine.inspect_ssl_certificate", return_value=(True, 400, "Google Trust Services", None)), \
             patch("scanner_engine.safe_urlopen", side_effect=loop_err):
            res_loop = scan_url("https://maps.app.goo.gl/D9vKx43p81UBnFqa7", MODEL, FEATURE_NAMES, perform_http_fetch=True)
            self.assertEqual(res_loop["redirect_status"], "redirect_loop")
            self.assertFalse(res_loop["is_safe"])
            self.assertGreaterEqual(res_loop["risk_score"], 62.0)


class TestMLDistributionAndSHAPConsistency(unittest.TestCase):
    """Verify all 30 features remain strictly in-distribution and SHAP stays consistent."""

    def test_all_30_features_match_training_distributions_and_order(self):
        self.assertEqual(list(FEATURE_NAMES), CANONICAL_FEATURE_ORDER)
        test_urls = [
            "https://www.google.com",
            "https://maps.app.goo.gl/D9vKx43p81UBnFqa7",
            "https://my-blog.org/article",
            "http://microsoft365-security.example.invalid/owa/auth/login",
            "http://account-verify.example.invalid/login?verify=true&redirect=secure",
            "https://paypa1-secure.xyz/login",
            "https://bit.ly/3fake99",
        ]
        for url in test_urls:
            res = scan_url(url, MODEL, FEATURE_NAMES, perform_http_fetch=False)
            ood = find_out_of_distribution_features(res["extracted_features"])
            self.assertEqual(ood, [], f"Out-of-distribution values detected for {url}: {ood}")

    def test_unknown_binary_and_ternary_feature_handling_and_sensitivity(self):
        # Unfetched clean untrusted HTTPS host has unavailable binary + ternary features
        feats, _, _, meta = extract_url_features_detailed("https://cleanexample.org/article", perform_http_fetch=False)
        fmap = dict(zip(FEATURE_NAMES, feats))
        self.assertIn("DNSRecording", meta["unavailable_binary_features"])
        self.assertIn("Favicon", meta["unavailable_binary_features"])
        self.assertIn("AnchorURL", meta["unavailable_ternary_features"])
        # Binary unavailable features use training mode (never OOD 0)
        self.assertEqual(fmap["DNSRecording"], BINARY_FEATURE_TRAINING_MODES["DNSRecording"])
        self.assertEqual(fmap["DomainRegLen"], BINARY_FEATURE_TRAINING_MODES["DomainRegLen"])
        # Ternary unavailable features legitimately use 0
        self.assertEqual(fmap["AnchorURL"], 0)
        self.assertEqual(fmap["WebsiteTraffic"], 0)

        # scan_url computes valid probability sensitivity bounds
        res = scan_url("https://cleanexample.org/article", MODEL, FEATURE_NAMES, perform_http_fetch=False)
        diag = res["diagnostics"]
        p_low, p_high = diag["ml_probability_range"]
        self.assertLessEqual(p_low, diag["ml_probability"])
        self.assertGreaterEqual(p_high, diag["ml_probability"])
        self.assertEqual(round(p_high - p_low, 1), diag["ml_uncertainty_spread"])
        self.assertFalse(diag["ml_reliable"])
        self.assertTrue(res["is_safe"])

    def test_shap_explanation_consistency_with_supplied_features(self):
        res = scan_url("http://microsoft365-security.example.invalid/owa/auth/login", MODEL, FEATURE_NAMES, perform_http_fetch=False)
        feats_supplied = res["extracted_features"]
        shap_res = explain_prediction(feats_supplied)
        self.assertEqual(shap_res.get("xai_engine"), "shap_tree_explainer")
        by_code = {item["feature_code"]: item for item in shap_res.get("all_features", [])}
        self.assertEqual(len(by_code), 30)
        for fname in FEATURE_NAMES:
            self.assertEqual(by_code[fname]["value"], feats_supplied[fname])
            self.assertIn(by_code[fname]["value"], FEATURE_VALID_VALUES[fname])


class TestFlaskAPIScannerIntegration(unittest.TestCase):
    """Test real Flask /scan-url and /api/browser-check endpoints and dual-stack pinning."""

    def setUp(self):
        import app as flask_app
        flask_app.app.config["TESTING"] = True
        flask_app._rate_store.clear()
        self.flask_app = flask_app
        self.client = flask_app.app.test_client()

    def test_flask_api_verified_maps_vs_timeout_vs_phishing(self):
        # 1. Status endpoints return 200
        self.assertEqual(self.client.get("/api/status").status_code, 200)
        self.assertEqual(self.client.get("/api/ai-status").status_code, 200)

        # 2. Verified Google Maps redirect via /scan-url
        with patch("scanner_engine.classify_and_resolve_host", side_effect=_healthy_dns), \
             patch("scanner_engine.inspect_ssl_certificate", return_value=(True, 400, "Google Trust Services", None)), \
             patch("scanner_engine.safe_urlopen", return_value=_FakeHTTPResponse("https://www.google.com/maps/place/Test")):
            res = self.client.post("/scan-url", json={"url": "https://maps.app.goo.gl/D9vKx43p81UBnFqa7", "include_intel": False})
            self.assertEqual(res.status_code, 200)
            data = res.get_json()
            self.assertTrue(data["is_safe"])
            self.assertEqual(data["redirect_status"], "verified_official_redirect")
            self.assertLess(data["risk_score"], 20.0)

        # 3. Google Maps redirect timeout via /scan-url -> Uncertain, not Phishing, not blocked by Chrome pre-flight
        self.flask_app._rate_store.clear()
        with patch("scanner_engine.classify_and_resolve_host", side_effect=_healthy_dns), \
             patch("scanner_engine.safe_urlopen", side_effect=TimeoutError("timed out")):
            res_to = self.client.post("/scan-url", json={"url": "https://maps.app.goo.gl/D9vKx43p81UBnFqa7", "include_intel": False})
            self.assertEqual(res_to.status_code, 200)
            dto = res_to.get_json()
            self.assertEqual(dto["redirect_status"], "redirect_unverified_timeout")
            self.assertIn("Uncertain", dto["verdict"])
            self.assertLess(dto["risk_score"], 50.0)

        bc = self.client.post("/api/browser-check", json={"url": "https://maps.app.goo.gl/D9vKx43p81UBnFqa7"})
        self.assertEqual(bc.status_code, 200)
        self.assertFalse(bc.get_json()["blocked"])

        # 4. Synthetic phishing URL detected by both /scan-url and /api/browser-check
        self.flask_app._rate_store.clear()
        phish_url = "http://microsoft365-security.example.invalid/owa/auth/login"
        bc_ph = self.client.post("/api/browser-check", json={"url": phish_url})
        self.assertTrue(bc_ph.get_json()["blocked"])

    def test_dual_stack_socket_pinning_prefers_validated_ipv4_on_ipv6_failure(self):
        from security_utils import _connect_pinned_socket

        dual_info = {
            "ssrf_safe": True,
            "status": "resolved",
            "dns_valid": True,
            "dns_uncertain": False,
            "pinned_ip": "2405:200:1607::36",
            "ips": ["2405:200:1607::36", "142.251.221.206"],
            "reason": "ok",
        }
        calls = []

        def _fake_conn(addr, timeout=None, source_address=None):
            calls.append(addr[0])
            if ":" in addr[0]:
                raise TimeoutError("IPv6 unreachable")
            return "FAKE_SOCK_OK"

        with patch("security_utils.classify_and_resolve_host", return_value=dual_info), \
             patch("security_utils.socket.create_connection", side_effect=_fake_conn):
            sock = _connect_pinned_socket("maps.app.goo.gl", 443, 3.0)
            self.assertEqual(sock, "FAKE_SOCK_OK")
            self.assertEqual(calls[0], "142.251.221.206")


if __name__ == "__main__":
    unittest.main(verbosity=2)
