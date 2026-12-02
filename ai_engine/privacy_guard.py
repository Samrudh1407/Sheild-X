"""
Sheild-X — External AI Privacy & Data Minimization Guard (ai_engine/privacy_guard.py)
Ensures credentials, private/internal URLs, session tokens, API keys, and
unnecessary sensitive data are NEVER transmitted to external AI providers
(Google Gemini API or GroqCloud).
"""

import re
from typing import Any, Dict, Optional, Tuple
from urllib.parse import urlparse

from security_utils import validate_url_ssrf

# Sensitive query parameter names to redact before external AI calls
_SENSITIVE_QUERY_RE = re.compile(
    r"([?&](?:token|access_token|id_token|refresh_token|auth|api_key|apikey|key|"
    r"secret|password|passwd|pwd|session|session_id|sid|jwt|code|otp|pin|cvv|"
    r"signature|sig)=)([^&\s]+)",
    re.IGNORECASE,
)

# URL embedded user:pass@host credentials
_URL_USERINFO_RE = re.compile(r"(https?://)([^/\s:@]+:[^/\s@]+@)", re.IGNORECASE)

# Common secret / token patterns
_BEARER_RE = re.compile(r"\b(Bearer\s+)[A-Za-z0-9\-._~+/]+=*", re.IGNORECASE)
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
_API_KEY_RE = re.compile(
    r"\b(?:AIza[0-9A-Za-z\-_]{20,}|gsk_[0-9A-Za-z]{16,}|sk-[0-9A-Za-z\-_]{16,}|"
    r"ghp_[0-9A-Za-z]{20,}|AKIA[0-9A-Z]{16})\b"
)
_KV_SECRET_RE = re.compile(
    r"\b((?:password|passwd|pwd|secret|api_key|apikey|session_id|access_token|auth_token)\s*[:=]\s*)([^\s,;]+)",
    re.IGNORECASE,
)

# Private/loopback/metadata URLs inside free text
_PRIVATE_URL_RE = re.compile(
    r"https?://(?:localhost|127\.\d{1,3}\.\d{1,3}\.\d{1,3}|"
    r"10\.\d{1,3}\.\d{1,3}\.\d{1,3}|"
    r"192\.168\.\d{1,3}\.\d{1,3}|"
    r"172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|"
    r"169\.254\.\d{1,3}\.\d{1,3}|"
    r"\[?::1\]?|\[?::ffff:[^\]]+\]?|"
    r"[^\s/]+\.(?:local|internal)\b)[^\s]*",
    re.IGNORECASE,
)


def is_private_or_internal_target(target: str) -> bool:
    """
    Return True if target looks like a private, loopback, metadata, or internal URL/host
    that must not be shared with external cloud AI providers.
    """
    if not target or not isinstance(target, str):
        return False
    clean = target.strip()
    if "://" in clean:
        lower = clean.lower()
        if not lower.startswith(("http://", "https://")):
            return True
        safe, _ = validate_url_ssrf(clean)
        return not safe

    # If it looks like a bare domain/IP (and not an email address)
    if "@" not in clean and ("." in clean or "localhost" in clean.lower()):
        safe, _ = validate_url_ssrf(f"http://{clean}")
        return not safe
    return False


def redact_sensitive_text(text: str) -> str:
    """
    Strip URL userinfo credentials, sensitive query tokens, JWTs, API keys,
    key=value secrets, and private/internal URLs before sending text externally.
    """
    if not text or not isinstance(text, str):
        return ""

    sanitized = _URL_USERINFO_RE.sub(r"\1[REDACTED_CREDENTIALS]@", text)
    sanitized = _SENSITIVE_QUERY_RE.sub(r"\1[REDACTED]", sanitized)
    sanitized = _PRIVATE_URL_RE.sub("[PRIVATE_URL_REDACTED]", sanitized)
    sanitized = _JWT_RE.sub("[JWT_REDACTED]", sanitized)
    sanitized = _API_KEY_RE.sub("[API_KEY_REDACTED]", sanitized)
    sanitized = _BEARER_RE.sub(r"\1[TOKEN_REDACTED]", sanitized)
    sanitized = _KV_SECRET_RE.sub(r"\1[REDACTED]", sanitized)
    return sanitized


def prepare_external_ai_inputs(
    prompt: str,
    system_prompt: str,
    scan_result: Optional[Dict[str, Any]] = None,
) -> Tuple[bool, str, str, str]:
    """
    Validate and sanitize prompts before transmitting to Gemini or Groq.
    Returns (allowed: bool, sanitized_prompt: str, sanitized_system_prompt: str, skip_reason: str).
    If the scan target itself is a private/internal URL, blocks external transmission.
    """
    if scan_result and isinstance(scan_result, dict):
        mode = str(scan_result.get("mode", "url")).lower()
        target = str(
            scan_result.get("target")
            or scan_result.get("url")
            or scan_result.get("decoded_payload")
            or ""
        ).strip()
        if mode in ("url", "qr", "browser_warning") and target and is_private_or_internal_target(target):
            return (
                False,
                "",
                "",
                "External AI skipped: private/internal URLs are never transmitted to third-party AI providers.",
            )

    clean_prompt = redact_sensitive_text(prompt)
    clean_sys = redact_sensitive_text(system_prompt)
    return True, clean_prompt, clean_sys, ""
