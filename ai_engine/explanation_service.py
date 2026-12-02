"""
PhishGuard AI / Sheild-X — Explanation Service
Orchestrates ML scan results + configured AI providers (Gemini primary hosted,
Groq optional secondary, Ollama local dev) to produce grounded threat explanations.

Responsibilities:
  - Never modifies the original ML verdict, risk_score, or risk_flags.
  - Clearly labels AI output as interpretation, not verified evidence.
  - Redacts sensitive data and blocks private/internal URLs before external AI calls.
  - Falls back to deterministic rule-based explanations when providers are offline.
  - Treats all scanned content as untrusted data.
"""

from .ollama_client import check_ollama_available, generate_explanation, get_ollama_status
from .gemini_client import check_gemini_available, generate_gemini_explanation
from .groq_client import check_groq_available, generate_groq_explanation
from .ai_router import select_provider_order, get_unified_ai_status
from .privacy_guard import prepare_external_ai_inputs
from .shap_engine import explain_prediction
from .prompts import (
    SYSTEM_PROMPT,
    build_url_explanation_prompt,
    build_email_explanation_prompt,
    build_fallback_explanation,
)

_PROVIDER_SOURCE = {
    "gemini": "gemini_api",
    "groq": "groq_api",
    "ollama": "local_ollama",
}


def _generate_with_provider(
    provider: str,
    prompt: str,
    system_prompt: str,
    scan_result: dict,
):
    """
    Attempt explanation generation with a single configured provider.
    Returns (success, text, active_model, blocked_reason).
    """
    if provider == "ollama":
        # Preserve direct module-level ollama_client calls for local mode and existing unit mocks.
        ollama_available, active_model = check_ollama_available()
        if not (ollama_available and active_model):
            return False, "", None, ""
        success, ai_text = generate_explanation(
            prompt=prompt,
            system_prompt=system_prompt,
            model=active_model,
        )
        return bool(success and ai_text), ai_text, active_model, ""

    allowed, safe_prompt, safe_system_prompt, block_reason = prepare_external_ai_inputs(
        prompt=prompt,
        system_prompt=system_prompt,
        scan_result=scan_result,
    )
    if not allowed:
        return False, "", None, block_reason

    if provider == "gemini":
        available, active_model = check_gemini_available()
        if not (available and active_model):
            return False, "", None, ""
        success, ai_text = generate_gemini_explanation(
            prompt=safe_prompt,
            system_prompt=safe_system_prompt,
            model=active_model,
        )
        return bool(success and ai_text), ai_text, active_model, ""

    if provider == "groq":
        available, active_model = check_groq_available()
        if not (available and active_model):
            return False, "", None, ""
        success, ai_text = generate_groq_explanation(
            prompt=safe_prompt,
            system_prompt=safe_system_prompt,
            model=active_model,
        )
        return bool(success and ai_text), ai_text, active_model, ""

    return False, "", None, ""


def explain_scan_result(scan_result: dict) -> dict:
    """
    Given a scan result dict from scan_url() or analyze_email_content(),
    add SHAP explainability and an AI explanation field and return an enriched copy.

    The original verdict, risk_score, confidence, and risk_flags are NEVER modified.
    """
    mode   = scan_result.get("mode", "url")
    result = dict(scan_result)  # shallow copy — preserve all original fields

    # Compute SHAP explanation if feature vector is available
    if "extracted_features" in scan_result and isinstance(scan_result["extracted_features"], dict):
        try:
            result["shap_explanation"] = explain_prediction(scan_result["extracted_features"])
        except Exception as e:
            result["shap_explanation"] = {"error": str(e), "all_features": []}

    # Build appropriate prompt based on scan mode (includes SHAP data if present)
    if mode == "email":
        prompt = build_email_explanation_prompt(result)
    else:
        prompt = build_url_explanation_prompt(result)

    # Attempt configured providers in priority order
    privacy_block_reason = ""
    for provider in select_provider_order():
        success, ai_text, active_model, blocked_reason = _generate_with_provider(
            provider=provider,
            prompt=prompt,
            system_prompt=SYSTEM_PROMPT,
            scan_result=result,
        )
        if blocked_reason:
            privacy_block_reason = blocked_reason
        if success and ai_text:
            result["ai_explanation"] = ai_text
            result["ai_available"]   = True
            result["ai_model"]       = active_model
            result["ai_provider"]    = provider
            result["ai_source"]      = _PROVIDER_SOURCE.get(provider, provider)
            result["ai_disclaimer"]  = (
                "AI-generated interpretation based on scan evidence. "
                "Security verdicts remain determined solely by the Random Forest and heuristic engines."
            )
            return result

    # Deterministic fallback — never fabricates, never pretends to be AI
    result["ai_explanation"] = build_fallback_explanation(scan_result, mode=mode)
    result["ai_available"]   = False
    result["ai_model"]       = None
    result["ai_provider"]    = "none"
    result["ai_source"]      = "rule_based_fallback"
    if privacy_block_reason:
        result["ai_disclaimer"] = (
            f"Rule-based explanation ({privacy_block_reason}; "
            "configure local Ollama for on-device private explanations)."
        )
    else:
        result["ai_disclaimer"] = (
            "Rule-based explanation (AI providers unavailable). "
            "Configure GEMINI_API_KEY in hosted environments or local Ollama (qwen2.5:3b) for AI explanations."
        )
    return result


def get_ai_status() -> dict:
    """Expose unified AI provider health status for /api/ai-status without exposing secrets."""
    return get_unified_ai_status(ollama_checker=check_ollama_available)
