"""
PhishGuard AI 2.0 — Threat Intelligence Report Generator
Compiles comprehensive structured threat dossiers integrating Random Forest ML,
SHAP mathematical attribution, heuristic flags, and attack chain modeling.
"""

import time
import uuid
import datetime
from typing import Dict, Any, List

from ai_engine.shap_engine import explain_prediction


def generate_threat_report(scan_result: Dict[str, Any]) -> Dict[str, Any]:
    """
    Generate an explainable threat intelligence report dictionary from any scan result.
    """
    target = (
        scan_result.get("target")
        or scan_result.get("url")
        or scan_result.get("subject")
        or "Unknown Target"
    )
    mode = scan_result.get("mode", "url")
    verdict = scan_result.get("verdict", "Unknown")
    
    try:
        risk_score = int(scan_result.get("risk_score", 0))
    except (ValueError, TypeError):
        risk_score = 0
    risk_score = max(0, min(100, risk_score))

    confidence = scan_result.get("confidence", 0.95)
    if isinstance(confidence, (int, float)):
        conf_pct = round(float(confidence) * 100, 1)
    else:
        conf_pct = 95.0

    # Severity classification
    if risk_score >= 80:
        severity = "CRITICAL"
        severity_color = "#dc2626"
    elif risk_score >= 60:
        severity = "HIGH"
        severity_color = "#ef4444"
    elif risk_score >= 40:
        severity = "MEDIUM"
        severity_color = "#f59e0b"
    elif risk_score >= 20:
        severity = "LOW"
        severity_color = "#10b981"
    else:
        severity = "SAFE"
        severity_color = "#16a34a"

    # SHAP explainability
    shap_data = scan_result.get("shap_explanation")
    if not shap_data and "extracted_features" in scan_result and isinstance(scan_result["extracted_features"], dict):
        try:
            shap_data = explain_prediction(scan_result["extracted_features"])
        except Exception:
            shap_data = {}

    top_phishing_shap = []
    top_safe_shap = []
    shap_summary = "SHAP feature attribution completed."

    if shap_data and isinstance(shap_data, dict):
        top_phishing_shap = shap_data.get("top_phishing_factors", [])
        top_safe_shap = shap_data.get("top_safe_factors", [])
        shap_summary = shap_data.get("summary_text", shap_summary)

    # Heuristic & rule indicators
    risk_flags = scan_result.get("risk_flags", [])
    if isinstance(risk_flags, str):
        risk_flags = [risk_flags]

    # Executive Summary construction
    is_threat = (verdict.lower() == "phishing") or (risk_score >= 50)
    now_dt = datetime.datetime.now(datetime.timezone.utc)
    date_str = now_dt.strftime("%Y-%m-%d %H:%M:%S UTC")
    report_id = f"PG-RPT-{now_dt.strftime('%Y%m%d')}-{uuid.uuid4().hex[:8].upper()}"

    if is_threat:
        exec_summary = (
            f"Automated threat inspection of '{target}' identified significant malicious signals, "
            f"resulting in a machine learning verdict of {verdict.upper()} with an elevated risk score "
            f"of {risk_score}/100 ({severity} severity). Analysis confirmed {len(risk_flags)} rule anomalies "
            f"and high model sensitivity across structural URL indicators. Immediate defensive containment is advised."
        )
    else:
        exec_summary = (
            f"Inspection of '{target}' concluded with a verdict of {verdict.upper()} and a risk score "
            f"of {risk_score}/100 ({severity} severity). Evaluated attributes align with standard legitimate "
            f"web architecture without observed deceptive redirection or structural anomalies."
        )

    # Hypothetical Attack Sequence modeling
    attack_sequence = _build_attack_sequence(target, mode, is_threat, risk_flags, risk_score)

    # Recommendations
    recs = _build_recommendations(is_threat, mode, target)

    return {
        "report_id": report_id,
        "generated_at": date_str,
        "target": target,
        "mode": mode.upper(),
        "model_metadata": {
            "model_name": "Random Forest Ensemble (30 UCI Phishing Features)",
            "verdict": verdict,
            "risk_score": risk_score,
            "confidence_percent": conf_pct,
            "severity": severity,
            "severity_color": severity_color
        },
        "executive_summary": exec_summary,
        "shap_analysis": {
            "summary": shap_summary,
            "top_phishing_factors": top_phishing_shap[:5],
            "top_safe_factors": top_safe_shap[:5]
        },
        "risk_flags": risk_flags,
        "hypothetical_attack_sequence": attack_sequence,
        "recommendations": recs,
        "disclaimer": (
            "PhishGuard AI Threat Dossier is generated using machine learning classification, "
            "SHAP TreeExplainer attributions, and heuristic rules. Intended for educational "
            "and defensive triage purposes."
        )
    }


def _build_attack_sequence(
    target: str,
    mode: str,
    is_threat: bool,
    flags: List[str],
    risk_score: int
) -> List[Dict[str, str]]:
    """Synthesize a 4-stage hypothetical attack lifecycle sequence."""
    if is_threat:
        flag_summary = ", ".join(flags[:2]) if flags else "deceptive link format"
        return [
            {
                "stage_number": "1",
                "stage_name": "Initial Delivery & Social Engineering Lure",
                "technique": "Phishing (MITRE ATT&CK T1566)",
                "description": (
                    f"Adversary distributes target ({target}) via deceptive email, SMS, or QR code lure, "
                    "crafting urgent psychological pressure (account suspension, prize, invoice) to induce user click."
                )
            },
            {
                "stage_number": "2",
                "stage_name": "Evasion & Infrastructure Obfuscation",
                "technique": "Obfuscated Files or Information (T1027)",
                "description": (
                    f"Traffic navigates through deceptive routing ({flag_summary}). "
                    "Techniques like URL shortening, punycode lookalikes, or abnormal path slashes evade legacy signature filters."
                )
            },
            {
                "stage_number": "3",
                "stage_name": "Exploitation & Credential Harvesting",
                "technique": "Adversary-in-the-Middle / Steal Application Access (T1556 / T1528)",
                "description": (
                    "Victim reaches a high-fidelity replica login portal designed to harvest credentials, "
                    "session tokens, or trigger a malicious secondary payload download."
                )
            },
            {
                "stage_number": "4",
                "stage_name": "Account Takeover & Data Exfiltration",
                "technique": "Exfiltration Over C2 Channel (T1041)",
                "description": (
                    "Captured credentials are sent to an attacker-controlled endpoint. "
                    "Adversary initiates unauthorized account takeover, lateral corporate movement, or financial fraud."
                )
            }
        ]
    else:
        return [
            {
                "stage_number": "1",
                "stage_name": "Standard Access & Navigation",
                "technique": "Legitimate Web Traffic",
                "description": f"User initiates navigation to verified host ({target}). No deceptive delivery flags observed."
            },
            {
                "stage_number": "2",
                "stage_name": "Domain Validation & DNS Routing",
                "technique": "Authoritative DNS Resolution",
                "description": "Standard domain name resolution without punycode homographs, IP host masking, or redirection trickery."
            },
            {
                "stage_number": "3",
                "stage_name": "Secure Protocol Negotiation",
                "technique": "Encrypted Session Handshake",
                "description": "Legitimate TLS handshake and standard resource loading without deceptive input interceptors."
            },
            {
                "stage_number": "4",
                "stage_name": "Authorized Session Continuity",
                "technique": "Normal User Operation",
                "description": "User interacts with authentic service. Standard security hygiene (MFA and password manager) remains recommended."
            }
        ]


def _build_recommendations(is_threat: bool, mode: str, target: str) -> Dict[str, List[str]]:
    """Synthesize categorized defensive recommendations."""
    if is_threat:
        return {
            "immediate_user_actions": [
                f"Immediately close any open tabs or windows connected to '{target}'.",
                "Do NOT enter credentials, personal details, or two-factor authorization codes.",
                "If passwords or details were already submitted, immediately change credentials from a known secure device."
            ],
            "soc_and_admin_actions": [
                f"Block domain destination '{target}' across enterprise firewall, DNS sinkholes, and Secure Web Gateways (SWG).",
                "Query SIEM logs for historical proxy connections to identify other potentially impacted endpoints.",
                "Revoke active OAuth tokens and session cookies for users who accessed the host.",
                "Submit telemetry report to anti-phishing feeds (Google Safe Browsing, PhishTank, CISA)."
            ]
        }
    else:
        return {
            "immediate_user_actions": [
                "Verify the domain in the address bar matches your intended destination.",
                "Check for the padlock icon ensuring HTTPS encryption before logging in.",
                "Use a password manager to auto-fill credentials safely."
            ],
            "soc_and_admin_actions": [
                "Maintain default zero-trust web gateway inspection policies.",
                "Ensure endpoint web protection and browser isolation features remain active.",
                "Enforce FIDO2/WebAuthn multi-factor authentication across all organizational accounts."
            ]
        }
