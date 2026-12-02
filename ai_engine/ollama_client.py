"""
Sheild-X — Ollama Inference Client (ai_engine/ollama_client.py)
Supports:
  - Local Ollama daemon (default: http://127.0.0.1:11434)
  - Optional remote Ollama endpoint via OLLAMA_BASE_URL (+ optional OLLAMA_API_KEY)
  - Cleanly disabled hosted mode via AI_ENABLED=false (zero-latency fallback)

Gracefully degrades to deterministic rule-based + SHAP explanations whenever
Ollama is disabled, offline, unreachable, or has no model downloaded.
"""

import json
import os
import urllib.error
import urllib.request
from typing import Optional

OLLAMA_BASE_URL = os.environ.get("OLLAMA_BASE_URL", "http://127.0.0.1:11434").strip().rstrip("/")
DEFAULT_TIMEOUT = int(os.environ.get("OLLAMA_TIMEOUT", "90"))

# Preferred models in priority order (small, free, CPU-friendly)
PREFERRED_MODELS = [
    "qwen2.5:3b", "qwen2.5:1.5b",
    "llama3.2:3b", "llama3.2:1b",
    "phi3:mini", "gemma2:2b",
]


def is_ai_enabled() -> bool:
    """Return False when AI LLM calls are explicitly disabled (e.g., Render free tier)."""
    val = os.environ.get("AI_ENABLED", "true").strip().lower()
    return val not in ("0", "false", "no", "off", "disabled")


def _get_ollama_base_url() -> str:
    return os.environ.get("OLLAMA_BASE_URL", OLLAMA_BASE_URL).strip().rstrip("/")


def _get_auth_headers() -> dict:
    headers = {"Content-Type": "application/json"}
    api_key = os.environ.get("OLLAMA_API_KEY", "").strip()
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    return headers


def check_ollama_available() -> tuple:
    """
    Check if configured Ollama server is enabled and reachable.
    Returns (is_available: bool, active_model: str | None).
    Never raises an exception.
    """
    if not is_ai_enabled():
        return False, None

    base_url = _get_ollama_base_url()
    preferred_override = os.environ.get("OLLAMA_MODEL", "").strip()

    try:
        headers = {}
        api_key = os.environ.get("OLLAMA_API_KEY", "").strip()
        if api_key:
            headers["Authorization"] = f"Bearer {api_key}"
        req = urllib.request.Request(f"{base_url}/api/tags", method="GET", headers=headers)
        with urllib.request.urlopen(req, timeout=3) as resp:
            if resp.status != 200:
                return False, None
            data = json.loads(resp.read().decode("utf-8"))
            models = [m.get("name", "") for m in data.get("models", [])]

            if preferred_override:
                for available in models:
                    if available == preferred_override or available.startswith(preferred_override.split(":")[0]):
                        return True, available

            for preferred in PREFERRED_MODELS:
                for available in models:
                    if available.startswith(preferred.split(":")[0]):
                        return True, available
            if models:
                return True, models[0]
            return False, None
    except Exception:
        return False, None


def generate_explanation(
    prompt: str,
    system_prompt: str,
    model: Optional[str] = None,
    timeout: Optional[int] = None,
) -> tuple:
    """
    Send a prompt to the configured Ollama /api/generate endpoint.
    Returns (success: bool, response_text: str).
    Never raises — returns (False, error_message) on any failure.
    """
    if not is_ai_enabled():
        return False, "AI LLM explanations are disabled in hosted mode; using rule-based fallback."

    if model is None:
        available, model = check_ollama_available()
        if not available:
            return False, "Ollama is not running. Start Ollama and download a model."

    base_url = _get_ollama_base_url()
    req_timeout = timeout if timeout is not None else int(os.environ.get("OLLAMA_TIMEOUT", str(DEFAULT_TIMEOUT)))

    payload = json.dumps({
        "model": model,
        "prompt": prompt,
        "system": system_prompt,
        "stream": False,
        "options": {
            "temperature": 0.3,
            "top_p": 0.9,
            "num_predict": 650,
            "stop": ["<|end|>", "###", "---END---"],
        },
    }).encode("utf-8")

    try:
        req = urllib.request.Request(
            f"{base_url}/api/generate",
            data=payload,
            method="POST",
            headers=_get_auth_headers(),
        )
        with urllib.request.urlopen(req, timeout=req_timeout) as resp:
            if resp.status != 200:
                return False, f"Ollama returned HTTP {resp.status}"
            data = json.loads(resp.read().decode("utf-8"))
            text = data.get("response", "").strip()
            if not text:
                return False, "Ollama returned an empty response."
            return True, text
    except urllib.error.URLError as e:
        return False, f"Cannot connect to Ollama server: {str(e)}"
    except json.JSONDecodeError:
        return False, "Ollama returned invalid JSON."
    except Exception as e:
        return False, f"Ollama error: {str(e)[:150]}"


def get_ollama_status() -> dict:
    """Return a status dict for the /api/ai-status Flask endpoint."""
    enabled = is_ai_enabled()
    base_url = _get_ollama_base_url()
    is_local = ("127.0.0.1" in base_url) or ("localhost" in base_url)

    if not enabled:
        return {
            "available": False,
            "enabled": False,
            "mode": "disabled_fallback",
            "model": None,
            "endpoint": base_url,
            "message": "Hosted mode: AI LLM disabled (ML + Heuristics + SHAP + Rule-based explanations active).",
        }

    available, model = check_ollama_available()
    mode = "local" if is_local else "remote"
    return {
        "available": available,
        "enabled": True,
        "mode": mode if available else "fallback",
        "model": model,
        "endpoint": base_url,
        "message": (
            f"Ollama ({mode}) running — model: {model}"
            if available
            else "Ollama not available. Install from https://ollama.ai and run: ollama pull qwen2.5:3b"
        ),
    }
