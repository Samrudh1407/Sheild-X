"""
PhishGuard AI — Ollama Local Inference Client
Connects ONLY to http://127.0.0.1:11434 (local Ollama — never calls remote APIs).
Gracefully degrades when Ollama is offline or no model is downloaded.
"""

import json
import urllib.request
import urllib.error
from typing import Optional

OLLAMA_BASE_URL = "http://127.0.0.1:11434"
DEFAULT_TIMEOUT  = 90   # seconds — local inference can be slow on CPU

# Preferred models in priority order (small, free, CPU-friendly)
PREFERRED_MODELS = [
    "qwen2.5:3b", "qwen2.5:1.5b",
    "llama3.2:3b", "llama3.2:1b",
    "phi3:mini", "gemma2:2b",
]


def check_ollama_available() -> tuple:
    """
    Check if local Ollama server is running.
    Returns (is_available: bool, active_model: str | None).
    Never raises an exception.
    """
    try:
        req = urllib.request.Request(f"{OLLAMA_BASE_URL}/api/tags", method="GET")
        with urllib.request.urlopen(req, timeout=3) as resp:
            if resp.status != 200:
                return False, None
            data = json.loads(resp.read().decode("utf-8"))
            models = [m.get("name", "") for m in data.get("models", [])]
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
    timeout: int = DEFAULT_TIMEOUT,
) -> tuple:
    """
    Send a prompt to the local Ollama /api/generate endpoint.
    Returns (success: bool, response_text: str).
    Never raises — returns (False, error_message) on any failure.
    """
    if model is None:
        available, model = check_ollama_available()
        if not available:
            return False, "Ollama is not running. Start Ollama and download a model."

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
            f"{OLLAMA_BASE_URL}/api/generate",
            data=payload,
            method="POST",
            headers={"Content-Type": "application/json"},
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            if resp.status != 200:
                return False, f"Ollama returned HTTP {resp.status}"
            data = json.loads(resp.read().decode("utf-8"))
            text = data.get("response", "").strip()
            if not text:
                return False, "Ollama returned an empty response."
            return True, text
    except urllib.error.URLError as e:
        return False, f"Cannot connect to local Ollama server: {str(e)}"
    except json.JSONDecodeError:
        return False, "Ollama returned invalid JSON."
    except Exception as e:
        return False, f"Ollama error: {str(e)[:150]}"


def get_ollama_status() -> dict:
    """Return a status dict for the /api/ai-status Flask endpoint."""
    available, model = check_ollama_available()
    return {
        "available": available,
        "model": model,
        "endpoint": OLLAMA_BASE_URL,
        "message": (
            f"Ollama running — model: {model}"
            if available
            else "Ollama not available. Install from https://ollama.ai and run: ollama pull qwen2.5:3b"
        ),
    }
