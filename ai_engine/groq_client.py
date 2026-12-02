"""
Sheild-X — Optional Secondary GroqCloud Client (ai_engine/groq_client.py)
Used ONLY when GROQ_API_KEY is explicitly configured and either:
  - AI_PROVIDER=groq, OR
  - Gemini (primary hosted provider) is unavailable/rate-limited and fallback is enabled.
"""

import json
import os
import threading
import time
import urllib.error
import urllib.request
from typing import Optional, Tuple

GROQ_API_URL = "https://api.groq.com/openai/v1/chat/completions"
DEFAULT_GROQ_MODEL = "llama-3.1-8b-instant"
DEFAULT_GROQ_TIMEOUT = 20

_COOLDOWN_LOCK = threading.Lock()
_COOLDOWN_UNTIL = 0.0


def get_groq_model() -> str:
    return os.environ.get("GROQ_MODEL", DEFAULT_GROQ_MODEL).strip() or DEFAULT_GROQ_MODEL


def is_groq_configured() -> bool:
    return bool(os.environ.get("GROQ_API_KEY", "").strip())


def _set_cooldown(seconds: float) -> None:
    global _COOLDOWN_UNTIL
    with _COOLDOWN_LOCK:
        _COOLDOWN_UNTIL = max(_COOLDOWN_UNTIL, time.time() + seconds)


def _in_cooldown() -> Tuple[bool, float]:
    with _COOLDOWN_LOCK:
        remaining = _COOLDOWN_UNTIL - time.time()
        return (remaining > 0), max(0.0, remaining)


def clear_groq_cooldown() -> None:
    global _COOLDOWN_UNTIL
    with _COOLDOWN_LOCK:
        _COOLDOWN_UNTIL = 0.0


def check_groq_available() -> Tuple[bool, Optional[str]]:
    if not is_groq_configured():
        return False, None
    in_cd, _ = _in_cooldown()
    if in_cd:
        return False, None
    return True, get_groq_model()


def generate_groq_explanation(
    prompt: str,
    system_prompt: str,
    model: Optional[str] = None,
    timeout: Optional[int] = None,
    max_tokens: int = 650,
) -> Tuple[bool, str]:
    api_key = os.environ.get("GROQ_API_KEY", "").strip()
    if not api_key:
        return False, "GROQ_API_KEY is not configured."

    in_cd, remaining = _in_cooldown()
    if in_cd:
        return False, f"Groq rate-limit cooldown active ({int(remaining)}s remaining)."

    target_model = (model or get_groq_model()).strip()
    req_timeout = timeout if timeout is not None else int(os.environ.get("GROQ_TIMEOUT", str(DEFAULT_GROQ_TIMEOUT)))

    payload = json.dumps({
        "model": target_model,
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": prompt},
        ],
        "temperature": 0.3,
        "max_tokens": max_tokens,
    }).encode("utf-8")

    req = urllib.request.Request(
        GROQ_API_URL,
        data=payload,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {api_key}",
            "User-Agent": "Sheild-X/2.0",
        },
    )

    try:
        with urllib.request.urlopen(req, timeout=req_timeout) as resp:
            if resp.status != 200:
                return False, f"Groq returned HTTP {resp.status}."
            data = json.loads(resp.read().decode("utf-8"))
            choices = data.get("choices") or []
            text = ""
            if choices:
                text = (choices[0].get("message", {}).get("content") or "").strip()
            if not text:
                return False, "Groq returned an empty response."
            return True, text
    except urllib.error.HTTPError as e:
        if e.code == 429:
            retry_after = e.headers.get("Retry-After") if e.headers else None
            try:
                cd = min(300.0, max(15.0, float(retry_after))) if retry_after else 60.0
            except ValueError:
                cd = 60.0
            _set_cooldown(cd)
            return False, "Groq API rate limit or quota exceeded (HTTP 429)."
        if e.code in (401, 403):
            _set_cooldown(300.0)
            return False, f"Groq authentication failed (HTTP {e.code})."
        return False, f"Groq API error (HTTP {e.code})."
    except TimeoutError:
        return False, f"Groq request timed out after {req_timeout}s."
    except Exception as e:
        return False, f"Groq client error ({type(e).__name__})."


def get_groq_status() -> dict:
    configured = is_groq_configured()
    in_cd, remaining = _in_cooldown()
    avail, model = check_groq_available()
    return {
        "provider": "groq",
        "configured": configured,
        "available": avail,
        "model": get_groq_model() if configured else None,
        "rate_limited": in_cd,
        "cooldown_remaining_s": round(remaining, 1) if in_cd else 0.0,
        "message": (
            f"GroqCloud ready ({model})"
            if avail
            else (
                f"Groq in rate-limit cooldown ({int(remaining)}s)"
                if in_cd
                else "GROQ_API_KEY not configured (optional secondary provider)."
            )
        ),
    }
