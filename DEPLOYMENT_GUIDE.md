# Sheild-X — Free Public Deployment Guide (Render + GitHub + Chrome Extension)

This guide explains how to deploy **Sheild-X** publicly on **Render's Free Tier** (`$0/month`), enable hosted AI threat explanations with **Google Gemini API (`gemini-3.5-flash-lite`)** (plus optional **GroqCloud** secondary fallback), connect the **Chrome Manifest V3 Extension**, and preserve **Ollama (`qwen2.5:3b`)** for local development.

---

## 1. Architecture Overview for Render Free Tier

On Render's free web service (`512 MB RAM`, CPU-only, Linux container):

| Component | Hosted on Render Free Tier? | Notes |
|---|---|---|
| **Flask Backend (`app.py` via Gunicorn)** | **Yes** | Runs `gunicorn app:app --bind 0.0.0.0:$PORT --workers 1 --threads 4 --timeout 120` |
| **Random Forest Classifier (`phishing_model.pkl`, ~3.83 MB)** | **Yes** | Loaded once at startup into memory (`MODEL_LOADED = True`) |
| **30-Feature Extractor, Heuristics & SHAP (`scanner_engine.py`, `shap_engine.py`)** | **Yes** | Sole authority for security verdicts (`verdict`, `is_safe`, `risk_score`, `risk_flags`) |
| **Email Forensics & QR Quishing Decoder (`services/`)** | **Yes** | Uses Python `email` + `opencv-python-headless` |
| **Hosted AI Explanations & Threat Investigator (`ai_engine/`)** | **Yes (Google Gemini API)** | Primary hosted provider: `gemini-3.5-flash-lite` via `google-genai` SDK; optional `groq` secondary; deterministic rule-based fallback if offline |
| **Web Command Center Dashboard (`templates/index.html`)** | **Yes** | Uses relative API paths (`/scan-url`, `/api/...`), works automatically over HTTPS |
| **SQLite Persistence (`phishguard.db`)** | **Ephemeral** | Auto-created on boot; resets when the free container restarts or spins down |
| **Local Ollama (`qwen2.5:3b`, ~2–3 GB RAM)** | **Local Dev / Optional External** | Retained automatically for local development (`OLLAMA_BASE_URL=http://127.0.0.1:11434`) |

> **Render Free Tier Cold Start Note:** Free web services spin down after 15 minutes of inactivity and take ~30–50 seconds to wake up on the next request.

---

## 2. Pre-Deployment Verification Checklist (Before Pushing to GitHub)

1. Confirm sensitive or oversized local files are ignored in `.gitignore`:
   - `.env`, `.env.*` (only `.env.example` should be committed)
   - `phishguard.db`, `*.db`, `*.db-wal`, `*.db-shm`
   - `temp_chrome_profile/` (~124 MB local browser profile — ignored!)
   - `phishing_model_previous.pkl`
2. Verify `phishing_model.pkl` (~3.83 MB) and `phishing.csv` (~0.81 MB) are present in the project root so Render receives the trained model artifact.
3. Verify no API keys or secrets exist anywhere in tracked files (`GEMINI_API_KEY`, `GROQ_API_KEY`, `VIRUSTOTAL_API_KEY`, and `GSB_API_KEY` must only live in your untracked local `.env` or Render's Environment Variables).

---

## 3. Exact Steps You Must Perform in GitHub

1. **Create a new GitHub repository** (for example: `sheild-x-cybersecurity`), public or private.
2. **Initialize / verify Git status locally** in `c:\Users\DELL\OneDrive\Documents\Desktop\project`:
   ```powershell
   git status
   ```
   Confirm `.env`, `phishguard.db`, and `temp_chrome_profile/` do **not** appear in `git status`.
3. **Stage and commit the deployment-ready project**:
   ```powershell
   git add .
   git commit -m "Prepare Sheild-X for Render free production deployment"
   ```
4. **Add your GitHub remote and push**:
   ```powershell
   git branch -M main
   git remote add origin https://github.com/<YOUR_GITHUB_USERNAME>/<YOUR_REPO_NAME>.git
   git push -u origin main
   ```

---

## 4. Exact Steps You Must Perform in Render

You can deploy using **Option A (Blueprint via `render.yaml`)** — recommended — or **Option B (Manual Web Service)**.

### Option A: Blueprint Deploy (`render.yaml`) — Recommended
1. Sign in to [https://dashboard.render.com](https://dashboard.render.com) (using your GitHub account).
2. Click **New +** → **Blueprint**.
3. Connect and select your GitHub repository (`sheild-x-cybersecurity`).
4. Render automatically detects `render.yaml` with:
   - **Plan:** `free`
   - **Build Command:** `pip install --upgrade pip && pip install -r requirements.txt`
   - **Start Command:** `gunicorn app:app --bind 0.0.0.0:$PORT --workers 1 --threads 4 --timeout 120`
   - **Health Check Path:** `/api/status`
   - **Production Env Vars:** `FLASK_ENV=production`, `PHISHGUARD_DEBUG=0`, `TRUST_PROXY=1`, `AI_ENABLED=true`, `AI_PROVIDER=gemini`, `GEMINI_MODEL=gemini-3.5-flash-lite`
5. When Render Blueprint prompts for unsynced secrets (`sync: false`), enter your existing **Google AI Studio** key in `GEMINI_API_KEY` (and leave optional keys blank if unused).
6. Click **Apply** and wait for the initial build and deploy to complete.
7. Copy your assigned public HTTPS URL, e.g. `https://sheild-x.onrender.com` (or `https://sheild-x-xxxx.onrender.com`).

### Option B: Manual Web Service Setup & Exact Render Environment Variables
If creating a Web Service manually instead of a Blueprint:
1. Click **New +** → **Web Service** → select your GitHub repo.
2. Configure:
   - **Language / Runtime:** `Python 3`
   - **Branch:** `main`
   - **Instance Type:** `Free`
   - **Build Command:** `pip install --upgrade pip && pip install -r requirements.txt`
   - **Start Command:** `gunicorn app:app --bind 0.0.0.0:$PORT --workers 1 --threads 4 --timeout 120`
   - **Health Check Path:** `/api/status`
3. Under **Environment Variables**, configure:
   - `FLASK_ENV` = `production`
   - `PHISHGUARD_DEBUG` = `0`
   - `TRUST_PROXY` = `1`
   - `AI_ENABLED` = `true`
   - `AI_PROVIDER` = `gemini` *(or `auto` to select Gemini primary → Groq secondary; use `ollama` locally)*
   - `AI_ALLOW_FALLBACK_PROVIDER` = `true`
   - `GEMINI_API_KEY` = *(your Google AI Studio Gemini API key — never commit to Git)*
   - `GEMINI_MODEL` = `gemini-3.5-flash-lite`
   - `GEMINI_TIMEOUT` = `25`
   - *(Optional secondary AI)* `GROQ_API_KEY` = your Groq key, `GROQ_MODEL` = `llama-3.1-8b-instant`, `GROQ_TIMEOUT` = `20`
   - *(Optional Threat Intel)* `VIRUSTOTAL_API_KEY`, `GSB_API_KEY`
4. Click **Create Web Service**.

---

## 5. Chrome Extension Setup (Development vs. Render Production)

The Chrome Extension (`chrome-extension/`) supports **both** environments without code rewrites via `chrome-extension/config.js` and the popup's **BACKEND** switcher:

- **Local Development (default):** `http://127.0.0.1:5000`
- **Render Production:** `https://<your-app>.onrender.com`

### How to Switch the Extension to Your Deployed Render URL
1. Open Google Chrome → go to `chrome://extensions` → enable **Developer mode**.
2. Click **Load unpacked** (or **Reload** if already loaded) and select the `chrome-extension/` folder.
3. Click the **Sheild-X** toolbar icon to open the popup.
4. In the **BACKEND** dropdown, select **Render Cloud (HTTPS)**.
5. Click **Edit URL**, enter your exact Render URL (e.g., `https://sheild-x-xxxx.onrender.com`), and click **Save**.
   - *(Optional permanent default)*: You can also update `ENVIRONMENTS.production.baseUrl` and `DEFAULT_ENVIRONMENT` inside `chrome-extension/config.js`.
   - *(Optional tighter Manifest permissions)*: `chrome-extension/manifest.json` currently permits `"https://*.onrender.com/*"`. After Render assigns your final URL, you may optionally narrow it to `"https://your-exact-subdomain.onrender.com/*"`.

---

## 6. AI Provider Routing, Privacy Guard & Local Ollama

Sheild-X separates **threat detection authority** from **AI explanations**:

- **Detection Authority:** The Random Forest model (`phishing_model.pkl`) and 30+ heuristic rules are the **sole authorities** for `verdict`, `is_safe`, `risk_score`, and `risk_flags`. AI failures or rate limits never alter security verdicts.
- **Hosted Primary Provider (Google Gemini API):** On Render, `AI_PROVIDER=gemini` (or `auto`) routes `/scan-url`, `/scan-email`, `/scan-qr`, `/api/investigate/*`, and `/api/learn/chat` through `gemini-3.5-flash-lite` using `GEMINI_API_KEY`.
- **Optional Secondary Provider (GroqCloud):** If `GROQ_API_KEY` is configured and `AI_ALLOW_FALLBACK_PROVIDER=true`, transient Gemini rate limits (HTTP 429 cooldown) or timeouts fail over to Groq (`llama-3.1-8b-instant`), then to Sheild-X's deterministic rule-based explainer.
- **Data Privacy Sanitization (`ai_engine/privacy_guard.py`):** Before sending prompts to external AI APIs (Gemini/Groq), Sheild-X strips URL credentials (`user:pass@`), redacts sensitive query tokens/passwords/session parameters, masks API keys/JWT/Bearer secrets, and blocks external AI dispatch for private/internal targets (falling back locally instead).
- **Local Development (Ollama + `qwen2.5:3b`):** When running locally (`FLASK_ENV=development` and `AI_PROVIDER=auto` or `ollama`), Sheild-X continues using `http://127.0.0.1:11434` (`qwen2.5:3b`) seamlessly.

### Testing Gemini Locally Before Deploying
1. Create a local `.env` file (copied from `.env.example`) and add `GEMINI_API_KEY=<your-key>` — never commit `.env`.
2. Run without printing your key:
   ```powershell
   python -c "from dotenv import load_dotenv; load_dotenv(); from ai_engine.gemini_client import test_gemini_connection; print(test_gemini_connection())"
   ```
3. Confirm `"ok": True` and `"model": "gemini-3.5-flash-lite"`.

---

## 7. Security & Production Hardening Notes

- **SSRF, DNS Rebinding & Redirect Protection (`security_utils.py`):**
  - Blocks `http://127.0.0.1`, `localhost`, RFC 1918 private IPs (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), link-local / cloud metadata (`169.254.169.254`, `metadata.google.internal`, `fd00:ec2::254`), IPv4-mapped IPv6 (`::ffff:127.0.0.1`), obfuscated decimal/hex/octal IPs (`2130706433`, `0x7f000001`, `0177.0.0.1`), and unsafe schemes (`file://`, `javascript:`, `data:`, `gopher://`).
  - Pins resolved public IPs on `HTTPConnection` / `HTTPSConnection` / TLS sockets to mitigate DNS rebinding (TOCTOU).
  - Validates every HTTP `3xx` redirect hop before following and enforces a maximum of 5 hops.
- **Flask Production Safety (`app.py`):**
  - `app.config["DEBUG"]` is forced to `False` when `FLASK_ENV=production` or `RENDER` is set.
  - `ProxyFix` resolves real client IP addresses behind Render's proxy so rate limiting works per client.
  - Production error responses omit internal Python exception tracebacks/details.
