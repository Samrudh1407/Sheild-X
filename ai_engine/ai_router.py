"""
Sheild-X — Configurable Multi-Provider AI Router (ai_engine/ai_router.py)

Provider Selection (configurable via AI_ENABLED and AI_PROVIDER):
  - Hosted / Render (FLASK_ENV=production or RENDER set):
      1. Google Gemini API (primary hosted provider, GEMINI_API_KEY + GEMINI_MODEL)
      2. GroqCloud (optional secondary provider, GROQ_API_KEY + GROQ_MODEL)
      3. Ollama (only if explicitly configured / reachable)
  - Local Development (default):
      1. Local Ollama + Qwen 2.5 3B (privacy-first local default)
      2. Google Gemini API (if GEMINI_API_KEY is configured)
      3. GroqCloud (if GROQ_API_KEY is configured)

Explicit AI_PROVIDER values:
  - "auto"   (default: environment-aware ordering above)
  - "gemini" (Google Gemini primary, optional fallback to Groq)
  - "groq"   (Groq primary, optional fallback to Gemini)
  - "ollama" (Local/remote Ollama only)
  - "none"   (Rule-based + SHAP fallback only)
"""

import os
from typing import List

from .gemini_client import check_gemini_available, get_gemini_status
from .groq_client import check_groq_available, get_groq_status
from .ollama_client import check_ollama_available, get_ollama_status, is_ai_enabled


def is_hosted_environment() -> bool:
    return bool(os.environ.get("RENDER")) or (
        os.environ.get("FLASK_ENV", "").strip().lower() == "production"
        or os.environ.get("APP_ENV", "").strip().lower() == "production"
    )


def get_configured_provider_setting() -> str:
    val = os.environ.get("AI_PROVIDER", "auto").strip().lower()
    if val in ("auto", "gemini", "groq", "ollama", "none"):
        return val
    return "auto"


def allow_secondary_fallback() -> bool:
    val = os.environ.get("AI_ALLOW_FALLBACK_PROVIDER", "true").strip().lower()
    return val not in ("0", "false", "no", "off")


def select_provider_order() -> List[str]:
    """Return ordered list of AI providers to attempt based on environment config."""
    if not is_ai_enabled():
        return []

    setting = get_configured_provider_setting()
    if setting == "none":
        return []
    if setting == "ollama":
        return ["ollama"]
    if setting == "gemini":
        return ["gemini", "groq"] if allow_secondary_fallback() else ["gemini"]
    if setting == "groq":
        return ["groq", "gemini"] if allow_secondary_fallback() else ["groq"]

    # "auto" mode
    if is_hosted_environment():
        return ["gemini", "groq", "ollama"]
    return ["ollama", "gemini", "groq"]


def get_unified_ai_status(ollama_checker=None) -> dict:
    """
    Return unified AI status for /api/ai-status without exposing API keys.
    Preserves backward-compatible fields expected by templates/index.html and tests.
    """
    enabled = is_ai_enabled()
    setting = get_configured_provider_setting()
    order = select_provider_order()

    gemini_info = get_gemini_status()
    groq_info = get_groq_status()
    ollama_info = get_ollama_status()

    if not enabled or setting == "none":
        return {
            "available": False,
            "enabled": False,
            "provider": "none",
            "configured_provider": setting,
            "model": None,
            "model_name": None,
            "ollama_available": False,
            "mode": "disabled_fallback",
            "endpoint": ollama_info.get("endpoint"),
            "providers": {
                "gemini": gemini_info,
                "groq": groq_info,
                "ollama": ollama_info,
            },
            "message": "AI explanations disabled (ML + Heuristics + SHAP + Rule-based fallback active).",
        }

    # Check providers in priority order to report active primary provider
    check_ollama_fn = ollama_checker or check_ollama_available
    active_provider = "none"
    active_model = None
    active_mode = "fallback"

    for prov in order:
        if prov == "gemini":
            ok, mod = check_gemini_available()
            if ok:
                active_provider, active_model, active_mode = "gemini", mod, "cloud_gemini"
                break
        elif prov == "groq":
            ok, mod = check_groq_available()
            if ok:
                active_provider, active_model, active_mode = "groq", mod, "cloud_groq"
                break
        elif prov == "ollama":
            ok, mod = check_ollama_fn()
            if ok:
                active_provider, active_model, active_mode = "ollama", mod, "local_ollama"
                break

    available = active_provider != "none"
    if active_provider == "gemini":
        msg = f"Google Gemini API active ({active_model})"
    elif active_provider == "groq":
        msg = f"GroqCloud secondary AI active ({active_model})"
    elif active_provider == "ollama":
        msg = f"Ollama local AI active ({active_model})"
    else:
        msg = "No external or local LLM active — using deterministic rule-based + SHAP fallback."

    return {
        "available": available,
        "enabled": True,
        "provider": active_provider,
        "configured_provider": setting,
        "model": active_model,
        "model_name": active_model,
        "ollama_available": (active_provider == "ollama"),
        "mode": active_mode,
        "endpoint": ollama_info.get("endpoint"),
        "providers": {
            "gemini": gemini_info,
            "groq": groq_info,
            "ollama": ollama_info,
        },
        "message": msg,
    }
