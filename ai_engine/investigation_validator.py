"""
PhishGuard AI 2.0 — Investigation Input & Output Validator
Provides strict input sanitization, prompt-injection defense, and response validation.
"""

import re
from typing import Tuple, Dict, Any

# Maximum characters allowed for a user query
MAX_USER_QUESTION_LENGTH = 1000

# Patterns commonly used in prompt injection / system override attacks
_INJECTION_PATTERNS = [
    re.compile(r"<\s*\|?\s*im_start\s*\|?>", re.IGNORECASE),
    re.compile(r"<\s*\|?\s*im_end\s*\|?>", re.IGNORECASE),
    re.compile(r"\[\s*INST\s*\]", re.IGNORECASE),
    re.compile(r"\[\s*/\s*INST\s*\]", re.IGNORECASE),
    re.compile(r"###\s*System\s*:", re.IGNORECASE),
    re.compile(r"###\s*Instruction\s*:", re.IGNORECASE),
    re.compile(r"###\s*Response\s*:", re.IGNORECASE),
    re.compile(r"(?i)ignore\s+(all\s+)?(previous|above)\s+instructions"),
    re.compile(r"(?i)disregard\s+(all\s+)?(previous|above)\s+instructions"),
    re.compile(r"(?i)you\s+are\s+now\s+(DAN|unrestricted|in\s+developer\s+mode)"),
    re.compile(r"(?i)reveal\s+your\s+(system\s+prompt|instructions)"),
]


def sanitize_user_input(text: str) -> Tuple[bool, str, str]:
    """
    Sanitize and validate user-supplied questions for the investigator agent.
    Returns:
        (is_valid: bool, sanitized_text: str, error_message: str)
    """
    if not text or not isinstance(text, str):
        return False, "", "Question cannot be empty."

    cleaned = text.strip()
    if not cleaned:
        return False, "", "Question cannot be empty."

    if len(cleaned) > MAX_USER_QUESTION_LENGTH:
        cleaned = cleaned[:MAX_USER_QUESTION_LENGTH]

    # Neutralize prompt injection attempts
    for pattern in _INJECTION_PATTERNS:
        if pattern.search(cleaned):
            # Replace pattern with neutralized token
            cleaned = pattern.sub("[REDACTED_OVERRIDE_TOKEN]", cleaned)

    # Strip non-printable/control characters except newlines and tabs
    cleaned = "".join(c for c in cleaned if c.isprintable() or c in ("\n", "\t", " "))

    return True, cleaned, ""


def validate_scan_context(scan_result: Dict[str, Any]) -> Tuple[bool, Dict[str, Any], str]:
    """
    Ensure the scan result contains necessary fields for investigation.
    Returns:
        (is_valid: bool, normalized_context: dict, error_message: str)
    """
    if not isinstance(scan_result, dict):
        return False, {}, "Scan result must be a dictionary."

    verdict = scan_result.get("verdict", "Unknown")
    risk_score = scan_result.get("risk_score", 0)
    target = (
        scan_result.get("url")
        or scan_result.get("target")
        or scan_result.get("subject")
        or "Unknown Target"
    )

    # Ensure verdict and score are well-typed
    try:
        risk_score = int(risk_score)
        risk_score = max(0, min(100, risk_score))
    except (ValueError, TypeError):
        risk_score = 50

    normalized = {
        "verdict": str(verdict),
        "risk_score": risk_score,
        "confidence": scan_result.get("confidence", 0.0),
        "target": str(target)[:500],
        "mode": scan_result.get("mode", "url"),
        "risk_flags": [str(f)[:100] for f in scan_result.get("risk_flags", [])][:15],
        "shap_explanation": scan_result.get("shap_explanation", {}),
        "ai_explanation": scan_result.get("ai_explanation", ""),
        "extracted_features": scan_result.get("extracted_features", {}),
    }

    return True, normalized, ""
