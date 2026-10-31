# Sheild-X 🛡️
### AI-Powered Phishing Detection & Real-Time Cybersecurity Protection Platform

**Local, Free, Private, Multi-Vector Cyber Defense Engine.**

Sheild-X is a comprehensive cybersecurity platform combining a trained scikit-learn Random Forest classifier, SHAP Explainable AI (XAI), a deterministic rules engine, local Ollama LLM (Qwen 2.5 3B), Quishing (QR code phishing) detection, and a Google Chrome Manifest V3 extension featuring **Real-Time Pre-Navigation Browser Protection**.

> Built as a final-year BCA project. 100% free, 100% local — no paid APIs, no cloud inference, no data tracking.

---

## High-Level Architecture

```
Chrome Browser (MV3 Extension)
  ├── Real-Time Navigation Monitor (webNavigation API) ──► Ultra-Fast Check (<50ms)
  ├── Warning Screen (warning.html) ◄───────────────────── Blocks Phishing Pre-Flight
  └── Popup Dashboard (popup.html / popup.js)
              │
              ▼ HTTP POST to localhost:5000
Flask Backend (app.py) ◄── SSRF-Protected, Rate-Limited
  ├── ML Classifier (phishing_model.pkl)        Random Forest (30 UCI features)
  ├── Quishing Engine (services/qr_scanner.py)  OpenCV + Pillow multi-payload decoder
  ├── Email Forensics (services/email_analyzer) SPF/DKIM/DMARC + EML file parser
  ├── Explainable AI (ai_engine/shap_engine)    SHAP TreeExplainer attribution
  ├── Threat Investigator (ai_engine/)          Local Qwen 2.5 3B grounded multi-turn agent
  ├── Report Engine (report_engine/)            Structured Threat Dossiers + PDF export
  └── Domain Telemetry (intelligence/)          RDAP, DNS, SSL, Reputation
```

---

## Key Capabilities

| Capability | Engine / Technology | Mode |
|---|---|---|
| **Real-Time Browser Protection** | Chrome MV3 `webNavigation` + in-memory cache | Automatic pre-flight blocking |
| **Quishing (QR Phishing) Detection** | OpenCV `QRCodeDetector` + PIL RGB buffer | Image upload / camera capture |
| **URL Phishing Classification** | Scikit-learn Random Forest (30 UCI vectors) | Heuristics + ML scoring |
| **Explainable AI (XAI)** | `shap.TreeExplainer` on Random Forest | Feature attributions (+ / -) |
| **AI Threat Investigator Agent** | Local Ollama + Qwen 2.5 3B | Multi-turn contextual chat |
| **Cybersecurity Learning Hub** | Interactive mentor chat | General cybersecurity Q&A |
| **Threat Dossier & PDF Export** | ReportLab document compiler | One-click downloadable PDF |
| **Email Forensics & Quishing** | Header authentication + EML inspection | Attachment & link scanning |

---

## Quick Start (Windows PowerShell)

### 1 — Start the Local Ollama Model
```powershell
ollama run qwen2.5:3b
```
*(Runs at `http://127.0.0.1:11434`)*

### 2 — Start the Sheild-X Backend & Command Center
```powershell
cd "C:\Users\DELL\OneDrive\Documents\Desktop\project"
python app.py
```
*(Or double-click `start_sheildx.bat`. Serves the dashboard at `http://127.0.0.1:5000`)*

### 3 — Load the Sheild-X Chrome Extension
1. Open Google Chrome $\rightarrow$ `chrome://extensions/`
2. Enable **Developer mode** (top-right toggle)
3. Click **Load unpacked**
4. Select the directory: `C:\Users\DELL\OneDrive\Documents\Desktop\project\chrome-extension`
5. Pin the Sheild-X shield icon in your toolbar. Real-Time Browser Protection is active immediately!

---

## Running Automated Tests

```powershell
python -m unittest discover tests -v
```
