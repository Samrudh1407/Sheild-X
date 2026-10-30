"""
PhishGuard AI — Explanation Service
Orchestrates ML scan results + local Ollama LLM to produce grounded threat explanations.

Responsibilities:
  - Never modifies the original ML verdict, risk_score, or risk_flags.
  - Clearly labels AI output as interpretation, not verified evidence.
  - Falls back to deterministic rule-based explanations when Ollama is offline.
  - Treats all scanned content as untrusted data.
"""

from .ollama_client import check_ollama_available, generate_explanation, get_ollama_status
from .prompts import (
    SYSTEM_PROMPT,
    build_url_explanation_prompt,
    build_email_explanation_prompt,
    build_fallback_explanation,
)


def explain_scan_result(scan_result: dict) -> dict:
    """
    Given a scan result dict from scan_url() or analyze_email_content(),
    add an AI explanation field and return an enriched copy.

    The original verdict, risk_score, confidence, and risk_flags are NEVER modified.
    """
    mode   = scan_result.get("mode", "url")
    result = dict(scan_result)  # shallow copy — preserve all original fields

    # Build appropriate prompt based on scan mode
    if mode == "email":
        prompt = build_email_explanation_prompt(scan_result)
    else:
        prompt = build_url_explanation_prompt(scan_result)

    # Attempt local Ollama inference
    ollama_available, active_model = check_ollama_available()

    if ollama_available and active_model:
        success, ai_text = generate_explanation(
            prompt=prompt,
            system_prompt=SYSTEM_PROMPT,
            model=active_model,
        )
        if success and ai_text:
            result["ai_explanation"] = ai_text
            result["ai_available"]   = True
            result["ai_model"]       = active_model
            result["ai_source"]      = "local_ollama"
            result["ai_disclaimer"]  = (
                "AI-generated interpretation based on scan evidence. "
                "Not a substitute for professional security advice."
            )
            return result

    # Deterministic fallback — never fabricates, never pretends to be AI
    result["ai_explanation"] = build_fallback_explanation(scan_result, mode=mode)
    result["ai_available"]   = False
    result["ai_model"]       = None
    result["ai_source"]      = "rule_based_fallback"
    result["ai_disclaimer"]  = (
        "Rule-based explanation (Ollama unavailable). "
        "Install Ollama and pull qwen2.5:3b for AI-generated explanations."
    )
    return result


def get_ai_status() -> dict:
    """Expose Ollama health status for the /api/ai-status Flask endpoint."""
    return get_ollama_status()
