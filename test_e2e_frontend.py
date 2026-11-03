import sys, os, json
sys.stdout.reconfigure(encoding='utf-8')

from app import app

client = app.test_client()

print("=" * 60)
print("RUNNING E2E FRONTEND & BUTTON INTEGRATION VERIFICATION")
print("=" * 60)

# 1. Test GET /
res = client.get('/')
assert res.status_code == 200, f"GET / returned {res.status_code}"
html = res.data.decode('utf-8')
print("[PASS] GET / served successfully (200 OK)")

# Verify Color Theme in served HTML
assert "#0B1020" in html, "Theme background #0B1020 not found in served HTML"
assert "#22D3EE" in html, "Theme primary accent #22D3EE not found in served HTML"
assert "#8B5CF6" in html, "Theme secondary accent #8B5CF6 not found in served HTML"
assert "#F8FAFC" in html, "Theme main text #F8FAFC not found in served HTML"
assert "#94A3B8" in html, "Theme secondary text #94A3B8 not found in served HTML"
assert "#F43F5E" in html, "Theme danger #F43F5E not found in served HTML"
assert "#10B981" in html, "Theme safe status #10B981 not found in served HTML"
print("[PASS] Color theme variables and palette verified in served HTML")

# Verify All Critical Buttons and Handlers
required_handlers = [
    'handleUrlScan',
    'launchUrlInvestigator',
    'launchUrlReport',
    'downloadUrlPdf',
    'loadEmailPreset',
    'handleEmailScan',
    'launchEmailInvestigator',
    'launchEmailReport',
    'downloadEmailPdf',
    'executeQrScan',
    'resetQrUpload',
    'generateAndLoadSampleQr',
    'launchQrInvestigator',
    'launchQrReport',
    'downloadQrPdf',
    'closeInvestigatorModal',
    'sendInvestigatorChat',
    'quickAskInvestigator',
    'downloadActivePdfReport',
    'closeReportModal',
    'openLearningHub',
    'closeLearningModal',
    'sendLearningChat',
    'quickAskLearning',
    'toggleFeatures'
]

for h in required_handlers:
    assert f"function {h}" in html or f"{h} =" in html, f"Function {h} missing in served JS!"
print(f"[PASS] All {len(required_handlers)} button event handlers defined in served JS")

# 2. Test URL Scan Button API (Benign URL)
res = client.post('/scan-url', json={'url': 'https://www.google.com'})
assert res.status_code == 200
data_url_safe = res.get_json()
assert data_url_safe.get('is_safe') is True
print(f"[PASS] URL Scan (Safe): verdict={data_url_safe.get('verdict')} risk_score={data_url_safe.get('risk_score')}")

# 3. Test URL Scan Button API (Phishing Lure)
res = client.post('/scan-url', json={'url': 'http://paypa1-security-update.com/login.php'})
assert res.status_code == 200
data_url_phish = res.get_json()
assert data_url_phish.get('is_safe') is False
print(f"[PASS] URL Scan (Phishing): verdict={data_url_phish.get('verdict')} risk_score={data_url_phish.get('risk_score')}")

# 4. Test Email Scan Button API
res = client.post('/scan-email', json={
    'sender': 'service@paypal-update.com',
    'subject': 'URGENT: Account Suspension Notice',
    'body': 'Click here within 24 hours: http://paypal-update.com/login'
})
assert res.status_code == 200
data_email = res.get_json()
assert data_email.get('is_safe') is False
print(f"[PASS] Email Scan: verdict={data_email.get('verdict')} links_found={len(data_email.get('links', []))}")

# 5. Test Sample QR Generator Button API
res = client.get('/api/sample-qr?text=http://paypal-security-update.xyz/login')
assert res.status_code == 200
assert res.mimetype == 'image/png'
qr_png_bytes = res.data
print(f"[PASS] Sample QR Generator: returned {len(qr_png_bytes)} PNG bytes")

# 6. Test QR Scan Button API (Decode & Evaluate)
import io
data = {'file': (io.BytesIO(qr_png_bytes), 'sample_qr.png')}
res = client.post('/scan-qr', data=data, content_type='multipart/form-data')
assert res.status_code == 200
data_qr = res.get_json()
assert data_qr.get('qr_status') == 'decoded'
print(f"[PASS] QR Scan: decoded='{data_qr.get('decoded_payload')}' payload_type='{data_qr.get('payload_type')}' verdict='{data_qr.get('verdict')}'")

# 7. Test AI Threat Investigator Button API (/api/investigate)
res = client.post('/api/investigate', json={'scan_result': data_url_phish})
assert res.status_code == 200
data_inv = res.get_json()
assert data_inv.get('success') is True
session_id = data_inv.get('session_id')
inv_payload = data_inv.get('investigation')
print(f"[PASS] AI Investigator Start: session_id={session_id[:16]}... threat_summary={bool(inv_payload)}")

# 8. Test AI Investigator Chat Follow-up Button API (/api/investigate/chat)
res = client.post('/api/investigate/chat', json={
    'session_id': session_id,
    'question': 'What immediate containment steps should SOC take?'
})
assert res.status_code == 200
data_chat = res.get_json()
assert data_chat.get('success') is True
print(f"[PASS] AI Investigator Follow-up Chat: reply length={len(data_chat.get('reply', ''))}")

# 9. Test Threat Dossier Generation Button API (/api/generate-report)
res = client.post('/api/generate-report', json={'scan_result': data_url_phish})
assert res.status_code == 200
data_report = res.get_json()
report_id = data_report.get('report_id')
assert report_id and ('SX-RPT-' in report_id or 'PG-RPT-' in report_id)
print(f"[PASS] Threat Dossier Generation: report_id={report_id} stages={len(data_report.get('hypothetical_attack_sequence', []))}")

# 10. Test PDF Export Button API (/api/export-pdf)
res = client.post('/api/export-pdf', json=data_report)
assert res.status_code == 200
assert res.mimetype == 'application/pdf'
assert res.data.startswith(b'%PDF-')
print(f"[PASS] PDF Export: returned {len(res.data)} valid PDF bytes starting with %PDF-")

# 11. Test AI Cybersecurity Learning Hub Button API (/api/learning-chat)
res = client.post('/api/learning-chat', json={'question': 'What is spear phishing?'})
assert res.status_code == 200
data_learn = res.get_json()
assert data_learn.get('success') is True
print(f"[PASS] AI Learning Hub Chat: reply length={len(data_learn.get('reply', ''))}")

# 12. Test Backend & AI Status APIs
res_st = client.get('/api/status')
assert res_st.status_code == 200
print(f"[PASS] Backend Status: {res_st.get_json().get('status')}")

res_ai = client.get('/api/ai-status')
assert res_ai.status_code == 200
print(f"[PASS] AI Status: ollama_available={res_ai.get_json().get('ollama_available')}")

print("\n" + "=" * 60)
print("ALL 12 BUTTON & BACKEND INTEGRATION TESTS PASSED 100%!")
print("=" * 60)
