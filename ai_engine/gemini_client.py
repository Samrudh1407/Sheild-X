"""
Sheild-X — Google Gemini Developer API Client (ai_engine/gemini_client.py)
Primary hosted AI explanation provider using the official `google-genai` SDK.

Security & Privacy:
  - Reads GEMINI_API_KEY exclusively from environment variables (never hardcoded/logged).
  - Never returns or prints the API key in errors or status payloads.
  - Supports provider-specific rate-limit (429), quota, timeout, and APIError handling.
"""

import os
import threading
import time
from typing import Optional, Tuple

DEFAULT_GEMINI_MODEL = "gemini-3.5-flash-lite"
DEFAULT_GEMINI_TIMEOUT = 25  # seconds

# Cooldown tracking when rate-limited (HTTP 429 / RESOURCE_EXHAUSTED)
_COOLDOWN_LOCK = threading.Lock()
_COOLDOWN_UNTIL = 0.0
_LAST_ERROR_SUMMARY = ""


def get_gemini_model() -> str:
    return os.environ.get("GEMINI_MODEL", DEFAULT_GEMINI_MODEL).strip() or DEFAULT_GEMINI_MODEL


def is_gemini_configured() -> bool:
    return bool(os.environ.get("GEMINI_API_KEY", "").strip())


def _set_cooldown(seconds: float, reason: str) -> None:
    global _COOLDOWN_UNTIL, _LAST_ERROR_SUMMARY
    with _COOLDOWN_LOCK:
        _COOLDOWN_UNTIL = max(_COOLDOWN_UNTIL, time.time() + seconds)
        _LAST_ERROR_SUMMARY = reason


def _in_cooldown() -> Tuple[bool, float]:
    with _COOLDOWN_LOCK:
        remaining = _COOLDOWN_UNTIL - time.time()
        return (remaining > 0), max(0.0, remaining)


def clear_gemini_cooldown() -> None:
    """Reset cooldown state (primarily for testing)."""
    global _COOLDOWN_UNTIL, _LAST_ERROR_SUMMARY
    with _COOLDOWN_LOCK:
        _COOLDOWN_UNTIL = 0.0
        _LAST_ERROR_SUMMARY = ""


def _build_client(api_key: str, timeout_seconds: int):
    from google import genai
    from google.genai import types

    return genai.Client(
        api_key=api_key,
        http_options=types.HttpOptions(timeout=max(1000, int(timeout_seconds * 1000))),
    )


def check_gemini_available() -> Tuple[bool, Optional[str]]:
    """
    Check whether Gemini Developer API is configured (and not in rate-limit cooldown).
    Does NOT make a billed/quota-consuming network call during passive status checks.
    """
    if not is_gemini_configured():
        return False, None
    in_cd, _ = _in_cooldown()
    if in_cd:
        return False, None
    try:
        from google import genai  # noqa: F401
    except ImportError:
        return False, None
    return True, get_gemini_model()


def generate_gemini_explanation(
    prompt: str,
    system_prompt: str,
    model: Optional[str] = None,
    timeout: Optional[int] = None,
    max_output_tokens: int = 650,
) -> Tuple[bool, str]:
    """
    Generate an explanation via Google Gemini Developer API using google-genai.
    Returns (success: bool, text_or_safe_error: str).
    Never raises and never logs/exposes GEMINI_API_KEY.
    """
    api_key = os.environ.get("GEMINI_API_KEY", "").strip()
    if not api_key:
        return False, "GEMINI_API_KEY is not configured."

    in_cd, remaining = _in_cooldown()
    if in_cd:
        return False, f"Gemini rate-limit cooldown active ({int(remaining)}s remaining)."

    target_model = (model or get_gemini_model()).strip()
    req_timeout = timeout if timeout is not None else int(os.environ.get("GEMINI_TIMEOUT", str(DEFAULT_GEMINI_TIMEOUT)))

    try:
        from google.genai import types, errors
    except ImportError:
        return False, "google-genai package is not installed."

    client = None
    try:
        client = _build_client(api_key, req_timeout)
        response = client.models.generate_content(
            model=target_model,
            contents=prompt,
            config=types.GenerateContentConfig(
                system_instruction=system_prompt,
                temperature=0.3,
                max_output_tokens=max_output_tokens,
            ),
        )
        text = (getattr(response, "text", None) or "").strip()
        if not text:
            return False, "Gemini returned an empty response."
        return True, text

    except errors.APIError as e:
        code = getattr(e, "code", None)
        status = getattr(e, "status", "") or ""
        if code == 429 or "RESOURCE_EXHAUSTED" in str(status).upper():
            _set_cooldown(60.0, "Rate limit or free-tier quota reached (HTTP 429).")
            return False, "Gemini API rate limit or quota exceeded (HTTP 429)."
        if code in (401, 403):
            _set_cooldown(300.0, f"Gemini authentication/permission error (HTTP {code}).")
            return False, f"Gemini API authentication failed (HTTP {code}). Check GEMINI_API_KEY."
        if code == 404:
            return False, f"Configured Gemini model '{target_model}' was not found (HTTP 404)."
        if code and int(code) >= 500:
            return False, f"Gemini service temporarily unavailable (HTTP {code})."
        return False, f"Gemini API error (HTTP {code or 'unknown'})."
    except TimeoutError:
        return False, f"Gemini API request timed out after {req_timeout}s."
    except Exception as e:
        err_name = type(e).__name__
        if "timeout" in err_name.lower() or "timed out" in str(e).lower():
            return False, f"Gemini API request timed out after {req_timeout}s."
        return False, f"Gemini client error ({err_name})."
    finally:
        if client is not None:
            try:
                client.close()
            except Exception:
                pass


def test_gemini_connection(timeout: int = 15) -> dict:
    """
    Actively probe the Gemini Developer API using GEMINI_API_KEY and GEMINI_MODEL.
    Checks model metadata availability and runs a minimal generate_content probe.
    Never returns or prints the API key.
    """
    api_key = os.environ.get("GEMINI_API_KEY", "").strip()
    model_name = get_gemini_model()

    if not api_key:
        return {
            "ok": False,
            "configured": False,
            "model": model_name,
            "error": "GEMINI_API_KEY environment variable is not set.",
        }

    try:
        from google.genai import types, errors
    except ImportError:
        return {
            "ok": False,
            "configured": True,
            "model": model_name,
            "error": "google-genai SDK is not installed.",
        }

    client = None
    try:
        client = _build_client(api_key, timeout)
        model_info = client.models.get(model=model_name)
        resolved_name = getattr(model_info, "name", model_name)

        resp = client.models.generate_content(
            model=model_name,
            contents="Reply with exactly: OK",
            config=types.GenerateContentConfig(
                max_output_tokens=16,
                temperature=0.0,
            ),
        )
        reply = (getattr(resp, "text", None) or "").strip()
        return {
            "ok": bool(reply),
            "configured": True,
            "model": model_name,
            "resolved_model": resolved_name,
            "reply_preview": reply[:40],
        }
    except errors.APIError as e:
        code = getattr(e, "code", None)
        status = getattr(e, "status", "")
        return {
            "ok": False,
            "configured": True,
            "model": model_name,
            "http_code": code,
            "status": status,
            "error": f"Gemini APIError HTTP {code} ({status or 'API error'})",
        }
    except Exception as e:
        return {
            "ok": False,
            "configured": True,
            "model": model_name,
            "error": f"{type(e).__name__}",
        }
    finally:
        if client is not None:
            try:
                client.close()
            except Exception:
                pass


def get_gemini_status() -> dict:
    """Return safe status metadata for /api/ai-status without exposing secrets."""
    configured = is_gemini_configured()
    in_cd, remaining = _in_cooldown()
    avail, model = check_gemini_available()
    return {
        "provider": "gemini",
        "configured": configured,
        "available": avail,
        "model": get_gemini_model() if configured else None,
        "rate_limited": in_cd,
        "cooldown_remaining_s": round(remaining, 1) if in_cd else 0.0,
        "message": (
            f"Google Gemini API ready ({model})"
            if avail
            else (
                f"Gemini in rate-limit cooldown ({int(remaining)}s)"
                if in_cd
                else "GEMINI_API_KEY not configured."
            )
        ),
    }
