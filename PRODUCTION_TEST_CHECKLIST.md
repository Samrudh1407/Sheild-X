# Sheild-X — Production Deployment Test Checklist

Run through every item below **after** deploying to Render (`https://<your-app>.onrender.com`) and connecting the Chrome Extension.

---

## 1. Backend Health & Startup Verification
- [ ] Open `https://<your-app>.onrender.com/api/status` in a browser or via `curl`:
  - Returns **HTTP 200**
  - `"status": "ok"`
  - `"model_ready": true`
  - `"environment": "production"`
  - `"model": "Random Forest"`
- [ ] Open `https://<your-app>.onrender.com/health` and `/healthz`:
  - Both return **HTTP 200** and `"model_ready": true`.
- [ ] Open `https://<your-app>.onrender.com/api/ai-status`:
  - Returns **HTTP 200**.
  - With `GEMINI_API_KEY` configured: `"available": true`, `"provider": "gemini"`, `"model": "gemini-3.5-flash-lite"`, and **no API keys** in the JSON payload.
  - With `AI_ENABLED=false` (no AI key): `"available": false`, `"provider": "none"`, `"mode": "disabled_fallback"`.
  - Locally with Ollama running: `"provider": "ollama"`, `"ollama_available": true`, `"model": "qwen2.5:3b"`.

## 2. Web Dashboard & Static/Template Assets
- [ ] Open `https://<your-app>.onrender.com/` over HTTPS:
  - Cyber Command Centre dashboard loads cleanly with zero mixed-content or 404 console errors in Chrome DevTools.
- [ ] Submit a safe URL (`https://www.google.com`):
  - Returns `"Legitimate Website (Safe)"`, low risk score, SHAP features, and rule-based or LLM explanation.
- [ ] Submit a synthetic phishing URL (`http://paypa1-secure-login.xyz/verify`):
  - Returns `"Phishing Website Detected!"`, high risk score (`> 90%`), brand spoof & TLD risk flags, and SHAP attribution.
- [ ] Submit a sample phishing email in **Email Detector**:
  - Returns phishing verdict and extracted embedded link risk breakdown.
- [ ] Generate and download a QR sample via **QR Quishing** (`/api/sample-qr?text=http://paypa1-update.xyz`) and scan it:
  - OpenCV decodes payload and evaluates URL verdict.
- [ ] Click **Threat Dossier → Download PDF Report** (`/api/export-pdf`):
  - Downloads a valid `.pdf` file starting with `%PDF-`.

## 3. Security & SSRF Production Checks
Confirm Render rejects all internal/SSRF targets (never touches internal Render metadata or loopback services):
- [ ] `POST /scan-url` with `{"url": "http://127.0.0.1:10000/api/status"}` → **HTTP 400** (`Scan Blocked (Security Policy)`).
- [ ] `POST /scan-url` with `{"url": "http://169.254.169.254/latest/meta-data/"}` → **HTTP 400** (`Scan Blocked (Security Policy)`).
- [ ] `POST /scan-url` with `{"url": "http://[::ffff:127.0.0.1]/"}` → **HTTP 400** (`Scan Blocked (Security Policy)`).
- [ ] `POST /scan-url` with `{"url": "http://2130706433/"}` → **HTTP 400** (`Scan Blocked (Security Policy)`).
- [ ] `POST /scan-url` with `{"url": "javascript:alert(1)"}` or `{"url": "file:///etc/passwd"}` → **HTTP 400**.
- [ ] Inspect HTTP response headers on `/api/status`:
  - `X-Content-Type-Options: nosniff`
  - `X-Frame-Options: DENY`
  - `Referrer-Policy: no-referrer`
  - `Strict-Transport-Security` present over HTTPS.
- [ ] Verify `/nonexistent-test-page` returns JSON `{"error": "Endpoint not found."}` with **zero stack trace**.
- [ ] Confirm `.env` is not accessible/committed in the public GitHub repository.

## 4. Chrome Extension (Production & Local Dev Verification)
- [ ] Load `chrome-extension/` via `chrome://extensions` (Developer Mode → Load unpacked) with zero manifest errors.
- [ ] **Local Dev mode check**:
  - Select `Local Dev (127.0.0.1:5000)` in popup → green backend dot when `python app.py` is running locally.
- [ ] **Render Production mode check**:
  - Select `Render Cloud (HTTPS)` in popup → enter `https://<your-app>.onrender.com` → click **Save**.
  - Backend status dot turns **green** (allow up to ~40s on first wake-up if Render free tier was sleeping).
  - Click **Scan This Page** on a safe site (`https://example.com`) → returns Safe result from Render API.
  - Paste synthetic test URL (`http://paypa1-secure.xyz/login`) → returns Phishing result from Render API.
  - With **Real-Time Browser Protection** toggled ON, navigate to a flagged synthetic test URL (e.g., `http://paypa1-security-update.com/login.php` — non-existent test domain) → verify pre-flight interception redirects to `warning.html`.
  - Click **Investigate in Sheild-X** on `warning.html` → opens `https://<your-app>.onrender.com/` (not localhost).

## 5. Rate Limiting & CORS Verification
- [ ] Confirm `OPTIONS` preflight and `POST /api/browser-check` from `chrome-extension://<id>` return `Access-Control-Allow-Origin: chrome-extension://<id>`.
- [ ] Rapidly exceed `RATE_LIMIT_REQUESTS` (default 30 requests / 60s) on `/scan-url` from one client → returns **HTTP 429** (`Rate limit exceeded...`).
