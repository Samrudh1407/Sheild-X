"""PhishGuard AI 2.0 — AI Engine Package"""

from .explanation_service import explain_scan_result, get_ai_status
from .gemini_client import test_gemini_connection
from .ai_router import get_unified_ai_status
from .shap_engine import explain_prediction
from .threat_investigator import (
    start_investigation,
    chat_investigation,
    chat_learning,
    get_session_info
)

__all__ = [
    "explain_scan_result",
    "get_ai_status",
    "get_unified_ai_status",
    "test_gemini_connection",
    "explain_prediction",
    "start_investigation",
    "chat_investigation",
    "chat_learning",
    "get_session_info",
]
