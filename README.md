# Sheild-X 🛡️
### AI-Powered Phishing Detection, Quishing Defense & Real-Time Browser Protection Platform

[![Python Version](https://img.shields.io/badge/python-3.10%20%7C%203.11%20%7C%203.12%20%7C%203.14-blue.svg)](https://www.python.org/)
[![License](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Local AI](https://img.shields.io/badge/Local%20AI-Ollama%20%2F%20Qwen%202.5%203B-purple.svg)](https://ollama.ai/)
[![Chrome Extension](https://img.shields.io/badge/Chrome%20Extension-Manifest%20V3-yellow.svg)](chrome-extension/)
[![Tests](https://img.shields.io/badge/tests-124%20passed-emerald.svg)](tests/)

> **Local, Free, Private, Multi-Vector Cyber Defense Engine.**  
> Built as an advanced final-year BCA cybersecurity project.  
> 100% free, 100% local — zero paid cloud APIs, zero external telemetry leakage, and strict Machine Learning verdict invariance.

---

## 📌 Table of Contents
1. [Overview & Purpose](#-overview--purpose)
2. [Key Capabilities](#-key-capabilities)
3. [System Architecture](#-system-architecture)
4. [Technologies & Tools Used](#-technologies--tools-used)
5. [Prerequisites & Dependencies](#-prerequisites--dependencies)
6. [Step-by-Step Installation & Setup](#-step-by-step-installation--setup)
7. [Running the Application](#-running-the-application)
   - [Starting Local Ollama AI](#1-start-the-local-ollama-ai-model)
   - [Starting Sheild-X Web Dashboard](#2-start-the-sheild-x-backend)
   - [Loading the Chrome Extension](#3-install--load-the-chrome-extension)
8. [Automated Test Suite](#-automated-test-suite)
9. [Screenshots & UI Walkthrough](#-screenshots--ui-walkthrough)
10. [Future Roadmap](#-future-roadmap)
11. [Educational Disclaimer](#-educational-disclaimer)

---

## 🌐 Overview & Purpose

Modern phishing attacks have evolved far beyond simple typo domains. Attackers deploy **Punycode homoglyphs**, unencrypted credential harvesters, **quishing (QR code phishing)** to bypass traditional secure email gateways (SEGs), and targeted social engineering lures.

**Sheild-X** solves this via a **hybrid dual-engine architecture**:
1. **Deterministic Machine Learning Tier**: A trained Scikit-learn Random Forest classifier evaluating **30 standardized UCI features** (lexical, DNS, SSL/TLS certificates, request URL structure) to make audit-proof, low-latency (<15ms) detection decisions.
2. **Local Explainable AI (XAI) & SOC Investigation Tier**: Powered by **SHAP (SHapley Additive exPlanations)** and a locally hosted **Qwen 2.5 3B LLM via Ollama**, Sheild-X provides human-readable threat assessments, MITRE ATT&CK mappings, and incident response playbooks without transmitting private company data to external third-party cloud APIs.

---

## ⚡ Key Capabilities

- **Real-Time Browser Protection (Chrome Manifest V3)**:
  Hooks into browser navigation events (`chrome.webNavigation.onBeforeNavigate`). Submits ultra-fast pre-flight telemetry checks (`<50ms`) to `/api/browser-check`. Intercepts malicious destinations into an isolation screen (`warning.html`) before malicious scripts or HTML render.
- **Quishing (QR Code Phishing) Defense**:
  Computer vision extraction powered by OpenCV (`cv2.QRCodeDetector`) and Pillow. Autodetects payload schemes (Web URLs, Plain Text, Wi-Fi configuration credentials, vCards) and inspects decoded URLs against the 30-feature classifier.
- **Explainable Threat Intelligence Dossier & PDF Export**:
  Compiles high-resolution, audit-ready incident reports with severity classification pills, 4-stage hypothetical kill chain timelines, SHAP attribution bars, and cryptographic digital report stamps via ReportLab.
- **Interactive AI Cybersecurity Investigator Agent**:
  Multi-turn forensic dialogue grounded on immutable scan ground truth. Enables security analysts to query attack mechanisms, sandbox safety, and containment actions.
- **Deep Email Social Engineering Forensics**:
  Parses raw messages or EML files for SPF, DKIM, and DMARC alignment, extracts embedded links, and evaluates urgency signals.
- **AI Cybersecurity Learning & Mentor Hub**:
  An integrated educational hub assisting users and employees with concepts like DNS typosquatting, 2FA bypass prevention, and FIDO2 authentication.

---

## 🏗️ System Architecture

```text
                                  +---------------------------------------+
                                  |         Google Chrome Browser         |
                                  |  (Manifest V3 Real-Time Protection)   |
                                  +-------------------+-------------------+
                                                      |
                          Pre-flight URL (<50ms)      | User Scan Interaction
                                                      v
                                  +---------------------------------------+
                                  |        Sheild-X Flask Backend         |
                                  |         (http://127.0.0.1:5000)       |
                                  +-----+---------------------------+-----+
                                        |                           |
                  +---------------------+                           +---------------------+
                  v                                                                       v
     +--------------------------+                                            +--------------------------+
     |   Detection & Vision     |                                            |    Local AI & Forensic   |
     |          Tier            |                                            |           Tier           |
     +--------------------------+                                            +--------------------------+
     | • Random Forest (30 UCI) |                                            | • Local Ollama Daemon    |
     | • OpenCV Quishing Engine |                                            | • Qwen 2.5 3B LLM        |
     | • Heuristic Rule Matrix  |                                            | • SHAP TreeExplainer     |
     | • SSRF Protection & DNS  |                                            | • ReportLab PDF Compiler |
     +--------------------------+                                            +--------------------------+
                  |                                                                       |
                  +-----------------------------------+-----------------------------------+
                                                      |
                                                      v
                                  +---------------------------------------+
                                  |    Sheild-X Command Center Web UI     |
                                  |     (Deep Midnight Navy Dashboard)    |
                                  +---------------------------------------+
```

---

## 🛠️ Technologies & Tools Used

| Domain | Technology / Library | Role in Sheild-X |
|---|---|---|
| **Backend & REST APIs** | Python 3.10+, Flask | Core server, route orchestration, SSRF protection |
| **Machine Learning** | Scikit-learn, Pandas, NumPy, Joblib | Random Forest model trained on 30 UCI phishing features |
| **Explainable AI (XAI)** | SHAP (`shap.TreeExplainer`) | Feature attribution scoring & mathematical interpretability |
| **Computer Vision** | OpenCV (`cv2`), Pillow, QRCode | Quishing detection, QR decode, payload parsing |
| **Local LLM & Forensics** | Ollama, Qwen 2.5 3B (GGUF Quantized) | Grounded AI investigator, incident report synthesis |
| **Document Generation** | ReportLab (Platypus engine) | Dynamic PDF generation with custom Platypus styles |
| **Browser Extension** | JavaScript (ES6+), Chrome Manifest V3 | Real-time webNavigation interception & isolation page |
| **Frontend Dashboard** | Modern HTML5, CSS3 Variables, Vanilla JS | Midnight navy cybersecurity SOC UI, glassmorphic navbar |
| **Desktop Wrapper** | PyWebView (Optional) | Native desktop application window mode |
| **Unit Testing** | Python `unittest` | 124 comprehensive automated unit and integration tests |

---

## 📋 Prerequisites & Dependencies

1. **Operating System**: Windows 10/11, Linux, or macOS.
2. **Python**: Version `>= 3.10` (Tested up to Python 3.14).
3. **Local AI Daemon (Optional but Recommended)**:
   - Download & install [Ollama](https://ollama.ai/).
   - Pull the Qwen 2.5 3B model: `ollama pull qwen2.5:3b`.
   *(If Ollama is not installed, Sheild-X automatically falls back to deterministic rule-based explainability).*
4. **Google Chrome**: For running the Manifest V3 browser protection extension.

---

## 🚀 Step-by-Step Installation & Setup

### 1. Clone the Repository
```bash
git clone https://github.com/RDXTHEONE/Sheild-X.git
cd Sheild-X
```

### 2. Set Up a Virtual Environment (Recommended)
```bash
# Windows (PowerShell)
python -m venv venv
.\venv\Scripts\Activate.ps1

# Linux / macOS
python3 -m venv venv
source venv/bin/activate
```

### 3. Install Required Dependencies
```bash
pip install -r requirements.txt
```

---

## 💻 Running the Application

### 1. Start the Local Ollama AI Model
Ensure your Ollama daemon is active in the background. In a terminal:
```bash
ollama run qwen2.5:3b
```
*(Listens at `http://127.0.0.1:11434`)*

### 2. Start the Sheild-X Backend
In a separate terminal:
```bash
python app.py
```
*(Or double-click `start_sheildx.bat` on Windows. The web dashboard will be available at `http://127.0.0.1:5000`)*

### 3. Install & Load the Chrome Extension
1. Open Google Chrome and navigate to `chrome://extensions/`.
2. Toggle **Developer mode** (top-right corner) to **ON**.
3. Click **Load unpacked** (top-left).
4. Select the `chrome-extension` directory inside the project folder.
5. Pin the **Sheild-X** icon to your browser toolbar. Real-time pre-flight protection is now active!

---

## 🧪 Automated Test Suite

Sheild-X includes a comprehensive test suite of **124 automated unit and integration tests** verifying scanner heuristics, machine learning inference, Ollama integration, quishing decoders, PDF compilation, and browser protection endpoints:

```bash
python -m unittest discover tests -v
```

To run the complete frontend and button endpoint smoke test:
```bash
python test_e2e_frontend.py
```

---

## 📸 Screenshots & UI Walkthrough

*(Placeholder cards for repository visual documentation)*

```text
+-----------------------------------------------------------------------------------+
| [SCREENSHOT PLACEHOLDER: Sheild-X SOC Command Center Dashboard (Dark Theme)]       |
| Midnight navy #0B1020 canvas, executive KPI ribbon, and active model status pills |
+-----------------------------------------------------------------------------------+
| [SCREENSHOT PLACEHOLDER: Real-Time Pre-Navigation Warning Isolation Screen]       |
| Manifest V3 pre-flight block screen warning.html with threat metrics & safe return|
+-----------------------------------------------------------------------------------+
| [SCREENSHOT PLACEHOLDER: Interactive AI Cybersecurity Investigator Console]       |
| Multi-turn Qwen 2.5 3B forensic analysis and MITRE ATT&CK vector breakdown        |
+-----------------------------------------------------------------------------------+
| [SCREENSHOT PLACEHOLDER: Generated Threat Intelligence Dossier PDF Document]      |
| Executive summary, 4-stage kill chain timeline, and SHAP feature attribution bars |
+-----------------------------------------------------------------------------------+
```

---

## 🔮 Future Roadmap

- [ ] **BERT / RoBERTa Fine-Tuned NLP**: Upgrading email body urgency detection with fine-tuned transformers.
- [ ] **Firefox WebExtension Support**: Cross-browser porting for Firefox Manifest V3.
- [ ] **Automated Sandbox Detonation**: Headless browser screenshot rendering inside isolated containers.
- [ ] **STIX / TAXII Threat Feed Export**: Integration with enterprise SIEM platforms.

---

## ⚖️ Educational Disclaimer

**Sheild-X is developed strictly for educational, academic, and cybersecurity research purposes.**  
While the machine learning models and heuristic rules achieve high benchmark accuracy, no automated software can guarantee 100% protection against zero-day social engineering attacks or sophisticated polymorphic exploits. Always follow safe computing practices, verify SSL certificates independently, and adhere to organizational security policies.
# Sheild-X
# Sheild-X
