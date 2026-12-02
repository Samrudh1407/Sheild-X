"""
PhishGuard AI 2.0 — AI Cybersecurity Threat Investigator Service
Manages interactive threat investigation sessions, grounded multi-turn dialogue,
and the cybersecurity learning mode using local Ollama (Qwen 2.5 3B).
"""

import time
import uuid
import threading
from typing import Dict, Any, Optional, Tuple

from .ollama_client import check_ollama_available, generate_explanation
from .gemini_client import check_gemini_available, generate_gemini_explanation
from .groq_client import check_groq_available, generate_groq_explanation
from .ai_router import select_provider_order
from .privacy_guard import prepare_external_ai_inputs, redact_sensitive_text
from .investigation_validator import sanitize_user_input, validate_scan_context

_PROVIDER_SOURCE = {
    "gemini": "gemini_api",
    "groq": "groq_api",
    "ollama": "local_ollama",
}


def _run_investigation_llm(
    prompt: str,
    system_prompt: str,
    scan_context: Optional[Dict[str, Any]] = None,
    timeout: int = 90,
) -> Tuple[str, str, Optional[str]]:
    """
    Execute a threat investigation or learning-mode prompt via the configured AI router.
    Returns (response_text, ai_source, ai_model).
    """
    for provider in select_provider_order():
        if provider == "ollama":
            ollama_ok, active_model = check_ollama_available()
            if not (ollama_ok and active_model):
                continue
            success, text = generate_explanation(
                prompt=prompt,
                system_prompt=system_prompt,
                model=active_model,
                timeout=timeout,
            )
            if success and text:
                return text, _PROVIDER_SOURCE["ollama"], active_model
            continue

        allowed, safe_prompt, safe_system_prompt, _ = prepare_external_ai_inputs(
            prompt=prompt,
            system_prompt=system_prompt,
            scan_result=scan_context,
        )
        if not allowed:
            continue

        if provider == "gemini":
            available, active_model = check_gemini_available()
            if not (available and active_model):
                continue
            success, text = generate_gemini_explanation(
                prompt=safe_prompt,
                system_prompt=safe_system_prompt,
                model=active_model,
                timeout=min(timeout, 30),
                max_output_tokens=750,
            )
            if success and text:
                return text, _PROVIDER_SOURCE["gemini"], active_model

        elif provider == "groq":
            available, active_model = check_groq_available()
            if not (available and active_model):
                continue
            success, text = generate_groq_explanation(
                prompt=safe_prompt,
                system_prompt=safe_system_prompt,
                model=active_model,
                timeout=min(timeout, 25),
                max_tokens=750,
            )
            if success and text:
                return text, _PROVIDER_SOURCE["groq"], active_model

    return "", "rule_based_fallback", None
from .investigation_prompts import (
    INVESTIGATION_SYSTEM_PROMPT,
    LEARNING_SYSTEM_PROMPT,
    build_investigation_initial_prompt,
    build_investigation_chat_prompt,
    build_learning_chat_prompt,
    build_fallback_investigation,
    build_fallback_chat_reply,
    build_fallback_learning_reply,
)

# In-memory thread-safe session store
# Key: session_id (str), Value: session dict
_SESSIONS: Dict[str, Dict[str, Any]] = {}
_SESSIONS_LOCK = threading.Lock()
SESSION_TTL_SECONDS = 7200  # 2 hours


def _prune_expired_sessions():
    """Remove sessions older than SESSION_TTL_SECONDS."""
    now = time.time()
    with _SESSIONS_LOCK:
        expired = [
            sid for sid, data in _SESSIONS.items()
            if now - data.get("last_activity", now) > SESSION_TTL_SECONDS
        ]
        for sid in expired:
            _SESSIONS.pop(sid, None)


def start_investigation(scan_result: Dict[str, Any]) -> Dict[str, Any]:
    """
    Initiate a dedicated investigation session for a scan result.
    Returns:
        dict with session_id, investigation text, source, verdict, risk_score.
    """
    _prune_expired_sessions()

    # Validate and normalize scan context
    is_valid, context, err_msg = validate_scan_context(scan_result)
    if not is_valid:
        return {
            "success": False,
            "error": err_msg,
            "session_id": None
        }

    session_id = str(uuid.uuid4())
    prompt = build_investigation_initial_prompt(context)
    investigation_text, ai_source, ai_model = _run_investigation_llm(
        prompt=prompt,
        system_prompt=INVESTIGATION_SYSTEM_PROMPT,
        scan_context=context,
        timeout=90,
    )

    if not investigation_text:
        investigation_text = build_fallback_investigation(context)
        ai_source = "rule_based_fallback"
        ai_model = None

    # Store session state
    session_data = {
        "session_id": session_id,
        "type": "investigation",
        "created_at": time.time(),
        "last_activity": time.time(),
        "context": context,
        "history": [
            {
                "role": "assistant",
                "content": investigation_text,
                "timestamp": time.time()
            }
        ]
    }

    with _SESSIONS_LOCK:
        _SESSIONS[session_id] = session_data

    return {
        "success": True,
        "session_id": session_id,
        "target": context["target"],
        "verdict": context["verdict"],
        "risk_score": context["risk_score"],
        "investigation": investigation_text,
        "ai_source": ai_source,
        "ai_model": ai_model,
        "disclaimer": (
            "Forensic AI investigation generated from scan telemetry. "
            "For active incidents, consult your corporate Incident Response team."
        )
    }


def chat_investigation(session_id: str, question: str) -> Dict[str, Any]:
    """
    Continue multi-turn conversation within an existing investigation session.
    """
    _prune_expired_sessions()

    # Input validation
    valid_q, clean_q, q_err = sanitize_user_input(question)
    if not valid_q:
        return {"success": False, "error": q_err}

    with _SESSIONS_LOCK:
        session = _SESSIONS.get(session_id)

    if not session:
        return {"success": False, "error": "Investigation session not found or expired. Please start a new investigation."}

    context = session.get("context", {})
    history = session.get("history", [])

    prompt = build_investigation_chat_prompt(context, history, clean_q)
    reply_text, ai_source, ai_model = _run_investigation_llm(
        prompt=prompt,
        system_prompt=INVESTIGATION_SYSTEM_PROMPT,
        scan_context=context,
        timeout=90,
    )

    if not reply_text:
        reply_text = build_fallback_chat_reply(context, clean_q)
        ai_source = "rule_based_fallback"
        ai_model = None

    # Append to history
    with _SESSIONS_LOCK:
        session["last_activity"] = time.time()
        session["history"].append({"role": "user", "content": clean_q, "timestamp": time.time()})
        session["history"].append({"role": "assistant", "content": reply_text, "timestamp": time.time()})

    return {
        "success": True,
        "session_id": session_id,
        "reply": reply_text,
        "ai_source": ai_source,
        "ai_model": ai_model,
        "target": context.get("target")
    }


def chat_learning(session_id: Optional[str], question: str) -> Dict[str, Any]:
    """
    Ask general cybersecurity questions in learning mode (independent of any specific scan).
    """
    _prune_expired_sessions()

    valid_q, clean_q, q_err = sanitize_user_input(question)
    if not valid_q:
        return {"success": False, "error": q_err}

    # Retrieve or create session
    with _SESSIONS_LOCK:
        session = _SESSIONS.get(session_id) if session_id else None
        if not session or session.get("type") != "learning":
            session_id = str(uuid.uuid4())
            session = {
                "session_id": session_id,
                "type": "learning",
                "created_at": time.time(),
                "last_activity": time.time(),
                "history": []
            }
            _SESSIONS[session_id] = session

    history = session.get("history", [])
    prompt = build_learning_chat_prompt(history, clean_q)
    reply_text, ai_source, ai_model = _run_investigation_llm(
        prompt=prompt,
        system_prompt=LEARNING_SYSTEM_PROMPT,
        scan_context=None,
        timeout=90,
    )

    if not reply_text:
        reply_text = build_fallback_learning_reply(clean_q)
        ai_source = "rule_based_fallback"
        ai_model = None

    with _SESSIONS_LOCK:
        session["last_activity"] = time.time()
        session["history"].append({"role": "user", "content": clean_q, "timestamp": time.time()})
        session["history"].append({"role": "assistant", "content": reply_text, "timestamp": time.time()})

    return {
        "success": True,
        "session_id": session_id,
        "reply": reply_text,
        "ai_source": ai_source,
        "ai_model": ai_model
    }


def get_session_info(session_id: str) -> Optional[Dict[str, Any]]:
    """Return public summary of an active session."""
    with _SESSIONS_LOCK:
        session = _SESSIONS.get(session_id)
        if not session:
            return None
        return {
            "session_id": session["session_id"],
            "type": session["type"],
            "created_at": session["created_at"],
            "turns_count": len(session["history"]),
            "context_target": session.get("context", {}).get("target")
        }
