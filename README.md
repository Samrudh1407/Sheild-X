# PhishGuard AI 🛡️

**AI-powered phishing detection — local, free, private.**

A Chrome Extension + Flask backend that combines a trained scikit-learn Random Forest classifier, a deterministic cybersecurity rules engine, and an optional local Ollama LLM to detect and explain phishing threats in plain English.

> Built as a final-year BCA project. 100% free, 100% local — no paid APIs, no cloud inference, no tracking.

---

## Architecture

```
Chrome Extension (popup.html / popup.js)
        │  HTTP POST to localhost:5000
        ▼
Flask Backend (app.py)  ◄── SSRF-protected, rate-limited
        │
        ├── ML Model (phishing_model.pkl)     Random Forest, 30 UCI features
        ├── Scanner Engine (scanner_engine.py) URL + email heuristics
        └── AI Engine (ai_engine/)            Local Ollama → plain-English explanation
                │
                └── Ollama (optional)  http://127.0.0.1:11434
                    Model: qwen2.5:3b (or any compatible small model)
```

---

## Features

| Feature | Free | Local | No API Key |
|---------|------|-------|------------|
| URL phishing detection (ML) | ✅ | ✅ | ✅ |
| 30-feature heuristic analysis | ✅ | ✅ | ✅ |
| Email social-engineering analysis | ✅ | ✅ | ✅ |
| AI threat explanation (Ollama) | ✅ | ✅ | ✅ |
| Chrome Extension (MV3) | ✅ | ✅ | ✅ |
| Web dashboard | ✅ | ✅ | ✅ |
| Desktop app (pywebview) | ✅ | ✅ | ✅ |

---

## Quick Start (Windows PowerShell)

### 1 — Clone / open the project
```powershell
cd "C:\Users\DELL\OneDrive\Documents\Desktop\project"
```

### 2 — Install Python dependencies
```powershell
pip install -r requirements.txt
```

### 3 — Train the model (skip if phishing_model.pkl already exists)
```powershell
python training_model.py
```

### 4 — Start the Flask backend
```powershell
python app.py
# Server starts at http://127.0.0.1:5000
```

### 5 — (Optional) Install Ollama for AI explanations
1. Download from https://ollama.ai and install.
2. Open a new terminal:
```powershell
ollama pull qwen2.5:3b
ollama run qwen2.5:3b
```
3. Ollama runs at http://127.0.0.1:11434 — PhishGuard detects it automatically.

### 6 — Load the Chrome Extension
1. Open Chrome → `chrome://extensions`
2. Enable **Developer mode** (top-right toggle)
3. Click **Load unpacked**
4. Select: `C:\Users\DELL\OneDrive\Documents\Desktop\project\chrome-extension`
5. The PhishGuard AI shield icon appears in the toolbar.

### 7 — Launch the desktop app (optional)
```powershell
python desktop_app.py
```

---

## Running Tests

```powershell
# All tests
python -m pytest tests\ -v

# Or with built-in unittest
python -m unittest discover tests -v

# Individual suites
python -m unittest tests.test_scanner -v
python -m unittest tests.test_api -v
python -m unittest tests.test_ai -v
python -m unittest tests.test_security -v
```

---

## Model Evaluation

| Model | Accuracy | Weighted F1 | Phishing Recall |
|-------|----------|-------------|-----------------|
| Logistic Regression | 93.89% | 93.89% | 92.44% |
| SVM | 96.47% | 96.47% | 94.89% |
| Hybrid Ensemble | 96.47% | 96.47% | 94.69% |
| **Random Forest ✓** | **97.38%** | **97.37%** | **96.02%** |

Dataset: UCI Phishing Websites Dataset (11,055 samples, 30 features).  
Split: 80% train / 20% test, stratified.

### Known Limitations
- The model was trained on a static dataset (2014–era UCI features). Novel phishing techniques may evade detection.
- HTTPS/TLS inspection is limited to certificate age and validity — no full chain verification.
- Live HTML DOM analysis requires network access. Offline/static analysis is less accurate.
- The AI explanation is an interpretation, not a guarantee. Always verify via official channels.
- No real-time threat-intelligence feed is included (no paid subscription required).

---

## Project Structure

```
project/
├── app.py                    Hardened Flask API (SSRF protection, rate limiting, CORS)
├── scanner_engine.py         30-feature URL & email analysis engine (1442 lines)
├── training_model.py         Model training (Random Forest, SVM, LR, Ensemble)
├── desktop_app.py            pywebview desktop launcher
├── phishing.csv              UCI Phishing Websites Dataset
├── phishing_model.pkl        Trained production artifact (joblib)
├── requirements.txt          Python dependencies
├── README.md                 This file
├── templates/
│   └── index.html            Premium dark web dashboard (2264 lines)
├── ai_engine/
│   ├── __init__.py
│   ├── ollama_client.py      Local Ollama HTTP client (stdlib only)
│   ├── explanation_service.py Orchestration: ML result → AI explanation
│   └── prompts.py            Prompt templates + deterministic fallback
├── chrome-extension/
│   ├── manifest.json         Manifest V3
│   ├── popup.html            Extension popup UI
│   ├── popup.css             Dark premium design system
│   ├── popup.js              Safe DOM rendering (no innerHTML for untrusted data)
│   ├── background.js         Service worker (active tab URL detection)
│   └── icons/
│       ├── icon16.png
│       ├── icon48.png
│       └── icon128.png
└── tests/
    ├── __init__.py
    ├── test_scanner.py       Unit tests: feature extraction, email analysis
    ├── test_api.py           Integration tests: Flask endpoints
    ├── test_ai.py            AI engine: prompt builders, explanation service
    └── test_security.py      SSRF, XSS, input validation, security headers
```

---

## Security Design

### SSRF Protection
- Blocks loopback (127.0.0.0/8), private (RFC1918), link-local (169.254.0.0/16), multicast, and reserved IP ranges
- Blocks cloud metadata endpoints (169.254.169.254, etc.)
- DNS resolution validated before any network fetch
- Only `http://` and `https://` schemes permitted

### Input Validation
- Maximum URL length: 2048 characters
- Maximum request body: 64 KB
- Dangerous schemes rejected: `javascript:`, `file:`, `data:`, `vbscript:`, `blob:`
- Rate limit: 20 requests per 60 seconds per IP

### XSS Prevention
- Chrome Extension: all untrusted data rendered via `textContent` only — never `innerHTML`
- Flask API: JSON responses only — no HTML rendering of user input
- Security headers: `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`

### CORS
- Restricted to `localhost`, `127.0.0.1`, and Chrome extension origins only
- Not open to the public internet

### AI Safety
- AI model treats scanned URLs and email bodies as untrusted data, not instructions
- AI output never overrides the ML classifier verdict
- No passwords, cookies, or authentication tokens are sent to the model
- Ollama runs locally — no data leaves the machine

---

## Troubleshooting

| Problem | Fix |
|---------|-----|
| `ModuleNotFoundError: flask` | `pip install flask` |
| `ModuleNotFoundError: joblib` | `pip install joblib` |
| `phishing_model.pkl not found` | Run `python training_model.py` |
| Extension shows "backend offline" | Start `python app.py` first |
| No AI explanation | Install Ollama + run `ollama pull qwen2.5:3b` |
| `pywebview` missing | `pip install pywebview` |
| Port 5000 in use | Set env var `PHISHGUARD_PORT=5001` before starting |

---

## Privacy

- No browsing history is stored or transmitted.
- No analytics or telemetry.
- All inference is local — your URLs and emails never leave your machine.
- Scan history is not persisted (stateless backend).

---

## Future Revenue Model (not implemented)

The free Community Edition (this project) is fully functional. A future commercial edition could offer:

- 🏢 **Team Dashboard** — centralized policy management for organizations
- 🎓 **Institution License** — security awareness training reports for universities
- 📊 **Managed Threat Intelligence** — curated blocklist updates
- ☁️ **Optional Hosted AI** — faster GPU-accelerated explanations

> Core detection will always remain free and local-first.

---

## License

MIT License — free to use, modify, and distribute.

---

*PhishGuard AI is a college final-year project. It is not a substitute for enterprise security software. Always verify suspicious sites through official channels.*
