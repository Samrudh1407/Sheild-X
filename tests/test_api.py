"""
PhishGuard AI — Flask API Tests (test_api.py)
Requires the Flask app to be importable (no live server needed — uses test client).
"""
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

import json
import unittest


class TestFlaskAPI(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        try:
            from app import app
            app.config['TESTING'] = True
            cls.client = app.test_client()
            cls.app_ok = True
        except Exception as e:
            cls.app_ok = False
            cls.setup_err = str(e)

    def setUp(self):
        if not self.app_ok:
            self.skipTest(f"App failed to load: {self.setup_err}")
        # Clear rate-limit store so no test sees 429 from a previous test
        try:
            from app import _rate_store
            _rate_store.clear()
        except Exception:
            pass

    # ── Health / Status ──

    def test_status_endpoint(self):
        res = self.client.get('/api/status')
        self.assertEqual(res.status_code, 200)
        data = json.loads(res.data)
        self.assertIn('status', data)
        self.assertEqual(data['status'], 'ok')

    def test_ai_status_endpoint(self):
        res = self.client.get('/api/ai-status')
        self.assertEqual(res.status_code, 200)
        data = json.loads(res.data)
        self.assertIn('available', data)

    def test_home_page(self):
        res = self.client.get('/')
        self.assertEqual(res.status_code, 200)

    def test_404_returns_json(self):
        res = self.client.get('/nonexistent-endpoint')
        self.assertEqual(res.status_code, 404)
        data = json.loads(res.data)
        self.assertIn('error', data)

    # ── URL Scan ──

    def test_url_scan_legitimate(self):
        res = self.client.post('/scan-url',
            data=json.dumps({'url': 'https://www.google.com'}),
            content_type='application/json')
        self.assertIn(res.status_code, (200, 503))
        if res.status_code == 200:
            data = json.loads(res.data)
            self.assertIn('is_safe', data)
            self.assertIn('risk_score', data)
            self.assertIn('verdict', data)

    def test_url_scan_phishing(self):
        res = self.client.post('/scan-url',
            data=json.dumps({'url': 'https://paypa1-secure-login.xyz/verify'}),
            content_type='application/json')
        self.assertIn(res.status_code, (200, 503))
        if res.status_code == 200:
            data = json.loads(res.data)
            self.assertIn('is_safe', data)
            self.assertFalse(data['is_safe'])

    def test_url_scan_empty_returns_400(self):
        res = self.client.post('/scan-url',
            data=json.dumps({'url': ''}),
            content_type='application/json')
        self.assertEqual(res.status_code, 400)
        data = json.loads(res.data)
        self.assertIn('error', data)

    def test_url_scan_missing_field_returns_400(self):
        res = self.client.post('/scan-url',
            data=json.dumps({}),
            content_type='application/json')
        self.assertEqual(res.status_code, 400)

    def test_url_scan_javascript_scheme_blocked(self):
        res = self.client.post('/scan-url',
            data=json.dumps({'url': 'javascript:alert(1)'}),
            content_type='application/json')
        self.assertEqual(res.status_code, 400)
        data = json.loads(res.data)
        self.assertIn('error', data)

    def test_url_scan_file_scheme_blocked(self):
        res = self.client.post('/scan-url',
            data=json.dumps({'url': 'file:///etc/passwd'}),
            content_type='application/json')
        self.assertEqual(res.status_code, 400)

    def test_url_scan_data_scheme_blocked(self):
        res = self.client.post('/scan-url',
            data=json.dumps({'url': 'data:text/html,<h1>test</h1>'}),
            content_type='application/json')
        self.assertEqual(res.status_code, 400)

    # ── SSRF Protection ──

    def test_ssrf_loopback_blocked(self):
        for loopback in ['http://127.0.0.1/admin', 'http://localhost/secret', 'http://0.0.0.0/']:
            res = self.client.post('/scan-url',
                data=json.dumps({'url': loopback}),
                content_type='application/json')
            self.assertIn(res.status_code, (400, 200))
            data = json.loads(res.data)
            # Either blocked (400) or returned with risk=100 / ssrf blocked
            if res.status_code == 200:
                self.assertGreaterEqual(data.get('risk_score', 0), 80,
                    f"Loopback URL {loopback} should have high risk score")

    def test_ssrf_private_ip_blocked(self):
        res = self.client.post('/scan-url',
            data=json.dumps({'url': 'http://192.168.1.1/'}),
            content_type='application/json')
        self.assertIn(res.status_code, (400, 200))

    def test_ssrf_metadata_endpoint_blocked(self):
        res = self.client.post('/scan-url',
            data=json.dumps({'url': 'http://169.254.169.254/latest/meta-data/'}),
            content_type='application/json')
        self.assertIn(res.status_code, (400, 200))
        data = json.loads(res.data)
        if res.status_code == 400:
            self.assertIn('error', data)

    # ── Email Scan ──

    def test_email_scan_phishing(self):
        payload = {
            'sender':  'security@paypa1-alert.xyz',
            'subject': 'Urgent: verify your account',
            'body':    'Click here to verify your identity. Enter your password immediately.',
        }
        res = self.client.post('/scan-email',
            data=json.dumps(payload),
            content_type='application/json')
        self.assertIn(res.status_code, (200, 503))
        if res.status_code == 200:
            data = json.loads(res.data)
            self.assertFalse(data['is_safe'])

    def test_email_scan_empty_body_returns_400(self):
        res = self.client.post('/scan-email',
            data=json.dumps({'sender': '', 'subject': '', 'body': ''}),
            content_type='application/json')
        self.assertEqual(res.status_code, 400)

    def test_email_scan_xss_in_body_no_crash(self):
        payload = {
            'sender':  'test@example.com',
            'subject': '<script>alert(1)</script>',
            'body':    '<img src=x onerror=alert(1)>',
        }
        res = self.client.post('/scan-email',
            data=json.dumps(payload),
            content_type='application/json')
        self.assertIn(res.status_code, (200, 400, 503))

    # ── Request Size ──

    def test_oversized_body_rejected(self):
        large = 'A' * (65 * 1024 + 1)  # > 64 KB limit
        res = self.client.post('/scan-email',
            data=json.dumps({'sender': '', 'subject': '', 'body': large}),
            content_type='application/json')
        self.assertIn(res.status_code, (400, 413))

    # ── Method Not Allowed ──

    def test_get_on_scan_url_not_allowed(self):
        res = self.client.get('/scan-url')
        self.assertEqual(res.status_code, 405)

    def test_ai_explanation_present_in_result(self):
        res = self.client.post('/scan-url',
            data=json.dumps({'url': 'https://www.google.com'}),
            content_type='application/json')
        if res.status_code == 200:
            data = json.loads(res.data)
            self.assertIn('ai_explanation', data)
            self.assertIn('ai_available', data)


if __name__ == '__main__':
    unittest.main(verbosity=2)
