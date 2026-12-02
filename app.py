"""
Sheild-X — AI-Powered Phishing Detection & Cybersecurity Protection Platform (app.py)
Serves the Cyber Command Center Dashboard + Manifest V3 Chrome Extension.

Architecture & Security:
  - Multi-Vector Scanning: URLs, Emails (Raw / EML files), QR Codes (Quishing)
  - Real-Time Browser Protection: Ultra-fast pre-navigation interceptor
  - Dual AI Engine: Random Forest ML + SHAP Explainability + Local Ollama Qwen LLM
  - Domain Intelligence: RDAP (Domain Age), Authoritative DNS, SSL/TLS, Threat Reputation
  - Security Telemetry: SQLite persistence, Analytics Engine, Audit History & CSV export
  - Model Governance: User Feedback review queue & controlled held-out retraining evaluation
  - Hardened Defense: Strict SSRF filter, DNS rebinding guard, Rate Limiting, CORS, Secure Headers
"""

import os
import sys
import time
import threading
import re
import json
import base64
import joblib
from functools import wraps
from collections import defaultdict
from flask import Flask, render_template, request, jsonify, abort, Response
from werkzeug.middleware.proxy_fix import ProxyFix

try:
    from dotenv import load_dotenv
    load_dotenv(override=False)
except ImportError:
    pass

from security_utils import validate_url_ssrf
from scanner_engine import scan_url, analyze_email_content
from ai_engine.explanation_service import explain_scan_result, get_ai_status
from ai_engine.shap_engine import explain_prediction
from ai_engine.threat_investigator import (
    start_investigation,
    chat_investigation,
    chat_learning,
    get_session_info
)
from report_engine import (
    generate_threat_report,
    export_threat_report_pdf
)
from database import (
    record_scan,
    get_scan_by_id,
    delete_scan_history
)
from intelligence import analyze_domain_intelligence
from services import (
    parse_email_headers,
    parse_eml_file_bytes,
    enrich_email_scan_with_forensics,
    decode_qr_image_bytes,
    is_valid_web_url,
    get_dashboard_metrics,
    query_scan_history,
    export_history_csv,
    submit_user_feedback,
    get_feedback_list,
    review_feedback_item,
    get_current_model_evaluation,
    evaluate_retraining_candidate,
    approve_candidate_model
)


# ==============================================================================
# APP SETUP
# ==============================================================================

def resource_path(relative_path: str) -> str:
    base = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))
    return os.path.join(base, relative_path)


def _is_truthy(val: str) -> bool:
    return str(val or "").strip().lower() in ("1", "true", "yes", "on")


def _safe_err(prefix: str, exc: Exception, limit: int = 160) -> str:
    """Avoid leaking internal exception details in production responses."""
    if IS_PRODUCTION:
        return prefix
    return f"{prefix}: {str(exc)[:limit]}"


IS_RENDER = bool(os.environ.get("RENDER"))
IS_PRODUCTION = (
    os.environ.get("FLASK_ENV", "").strip().lower() == "production"
    or os.environ.get("APP_ENV", "").strip().lower() == "production"
    or IS_RENDER
)

app = Flask(__name__, template_folder=resource_path("templates"))
# Disable Flask debug mode strictly in production
app.config["DEBUG"] = False if IS_PRODUCTION else _is_truthy(os.environ.get("PHISHGUARD_DEBUG", "0"))
# Max 16 MB upload to support EML files and QR images safely
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024 * 1024

# Respect reverse-proxy headers (X-Forwarded-For, X-Forwarded-Proto) on Render
if IS_RENDER or _is_truthy(os.environ.get("TRUST_PROXY", "0")):
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1, x_prefix=1)

# Load model artifact
try:
    artifact        = joblib.load(resource_path("phishing_model.pkl"))
    model           = artifact["model"]
    feature_names   = artifact["feature_names"]
    model_name      = artifact.get("model_name", "Random Forest")
    metrics_summary = artifact.get("metrics_summary", {})
    MODEL_LOADED    = True
except Exception as _model_err:
    MODEL_LOADED    = False
    model = feature_names = model_name = None
    metrics_summary = {}
    print(f"[Sheild-X] WARNING: Could not load phishing_model.pkl — {_model_err}")


# ==============================================================================
# SSRF PROTECTION & DNS REBINDING GUARD (delegates to security_utils.py)
# ==============================================================================

def _is_safe_url_for_fetch(url: str) -> tuple:
    """
    Returns (is_safe: bool, reason: str).
    Rejects loopback, private, link-local, reserved, multicast IPs, obfuscated
    IP literals, and cloud metadata endpoints. Allows only http/https.
    """
    return validate_url_ssrf(url)


# ==============================================================================
# RATE LIMITING & SECURITY HEADERS
# ==============================================================================

_rate_store = defaultdict(list)
_rate_lock  = threading.Lock()
_RATE_LIMIT  = int(os.environ.get("RATE_LIMIT_REQUESTS", "30"))
_RATE_WINDOW = int(os.environ.get("RATE_LIMIT_WINDOW_SECONDS", "60"))


def _rate_limited(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        ip = request.remote_addr or "unknown"
        now = time.time()
        with _rate_lock:
            _rate_store[ip] = [t for t in _rate_store[ip] if now - t < _RATE_WINDOW]
            if len(_rate_store[ip]) >= _RATE_LIMIT:
                return jsonify({"error": "Rate limit exceeded. Please wait before scanning again."}), 429
            _rate_store[ip].append(now)
        return f(*args, **kwargs)
    return wrapper


def _build_allowed_origins() -> set:
    origins = {
        "http://localhost:5000",
        "http://127.0.0.1:5000",
    }
    render_url = os.environ.get("RENDER_EXTERNAL_URL", "").strip().rstrip("/")
    if render_url:
        origins.add(render_url)
    extra = os.environ.get("CORS_ALLOWED_ORIGINS", "")
    for item in extra.split(","):
        cleaned = item.strip().rstrip("/")
        if cleaned:
            origins.add(cleaned)
    return origins


ALLOWED_ORIGINS = _build_allowed_origins()
PINNED_EXTENSION_ID = os.environ.get("CHROME_EXTENSION_ID", "").strip()


def _is_origin_allowed(origin: str) -> bool:
    if not origin:
        return True
    if origin in _build_allowed_origins():
        return True
    if origin.startswith("chrome-extension://"):
        if PINNED_EXTENSION_ID:
            return origin == f"chrome-extension://{PINNED_EXTENSION_ID}"
        return True
    return False


@app.after_request
def apply_cors_and_security_headers(response):
    origin = request.headers.get("Origin", "")
    if _is_origin_allowed(origin):
        response.headers["Access-Control-Allow-Origin"]  = origin or "*"
        response.headers["Access-Control-Allow-Methods"] = "GET, POST, PATCH, DELETE, OPTIONS"
        response.headers["Access-Control-Allow-Headers"] = "Content-Type, Authorization"
        if origin:
            response.headers["Vary"] = "Origin"
    response.headers["X-Content-Type-Options"]  = "nosniff"
    response.headers["X-Frame-Options"]          = "DENY"
    response.headers["Referrer-Policy"]          = "no-referrer"
    if request.is_secure or IS_PRODUCTION:
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return response


@app.before_request
def handle_options_and_limits():
    if request.method == "OPTIONS":
        return "", 204
    # Enforce standard JSON body limit (64 KB) for plain JSON requests
    if request.is_json and request.content_length and request.content_length > 64 * 1024:
        return jsonify({"error": "Request body too large (max 64 KB for JSON endpoints)."}), 413


# ==============================================================================
# INPUT VALIDATION HELPERS
# ==============================================================================

def _get_json_or_form(field: str, default: str = "") -> str:
    data = request.get_json(silent=True) or request.form
    val = data.get(field, default)
    if not isinstance(val, str):
        return default
    return val.strip()


def _validate_url(url: str) -> tuple:
    if not url:
        return False, "Please enter a URL to scan."
    if len(url) > 2048:
        return False, "URL too long (max 2048 characters)."
    lower = url.lower()
    for scheme in ("javascript:", "file:", "data:", "vbscript:", "blob:"):
        if lower.startswith(scheme):
            return False, f"Unsupported or dangerous URL scheme: {scheme}"
    return True, "ok"


# ==============================================================================
# CORE SCAN ROUTES (URL, Email, QR)
# ==============================================================================

@app.route("/", methods=["GET"])
def home():
    return render_template("index.html", model_name=model_name or "Unavailable", metrics=metrics_summary)


@app.route("/api/status", methods=["GET"])
def api_status():
    """Health check endpoint: ML Model & Backend status."""
    ai_info = get_ai_status()
    return jsonify({
        "status":      "ok",
        "model":       model_name or "unavailable",
        "model_ready": MODEL_LOADED,
        "ai_enabled":  ai_info.get("enabled", True),
        "ai_ready":    ai_info.get("available", False),
        "ai_provider": ai_info.get("provider", "none"),
        "ai_model":    ai_info.get("model"),
        "environment": "production" if IS_PRODUCTION else "development",
        "version":     "2.0.0",
        "product":     "Sheild-X",
        "name":        "Sheild-X",
        "features":    ["url", "email", "qr", "shap", "rdap", "dns", "ssl", "feedback", "investigator", "threat_report", "browser_protection"]
    })


@app.route("/health", methods=["GET"])
@app.route("/healthz", methods=["GET"])
def health_check():
    """Lightweight Render/load-balancer health check endpoint."""
    status_code = 200 if MODEL_LOADED else 503
    return jsonify({
        "status": "ok" if MODEL_LOADED else "degraded",
        "model_ready": MODEL_LOADED,
        "product": "Sheild-X",
    }), status_code


@app.route("/api/ai-status", methods=["GET"])
def api_ai_status():
    """Ollama local LLM status."""
    return jsonify(get_ai_status())


@app.route("/scan-url", methods=["POST"])
@_rate_limited
def handle_url_scan():
    """Scans a URL with Random Forest ML + SHAP XAI + Ollama LLM + Domain Intel."""
    if not MODEL_LOADED:
        return jsonify({"error": "ML model is not loaded. Please verify phishing_model.pkl exists."}), 503

    url = _get_json_or_form("url")
    valid, reason = _validate_url(url)
    if not valid:
        return jsonify({"error": reason}), 400

    ssrf_safe, ssrf_reason = _is_safe_url_for_fetch(url)
    if not ssrf_safe:
        return jsonify({
            "error":      ssrf_reason,
            "is_safe":    False,
            "verdict":    "Scan Blocked (Security Policy)",
            "risk_score": 100,
        }), 400

    try:
        result = scan_url(url, model, feature_names, perform_http_fetch=ssrf_safe)
    except Exception as e:
        return jsonify({"error": _safe_err("Scan engine error", e, 200)}), 500

    # Enrich with SHAP explainability and Qwen LLM explanation
    try:
        result = explain_scan_result(result)
    except Exception:
        result.setdefault("ai_explanation", "AI explanation unavailable.")
        result.setdefault("ai_available", False)

    # Gather Domain Intelligence
    try:
        data = request.get_json(silent=True) or {}
        include_intel = data.get("include_intel", True)
        if include_intel:
            result["domain_intel"] = analyze_domain_intelligence(url, is_ssrf_safe=ssrf_safe)
    except Exception as intel_err:
        result["domain_intel"] = {"available": False, "error": _safe_err("Domain intelligence lookup unavailable", intel_err)}

    # Persist in SQLite audit database
    try:
        rec = record_scan(
            scan_type="url",
            target=url,
            verdict=result.get("verdict", "Unknown"),
            is_safe=result.get("is_safe", False),
            risk_score=result.get("risk_score", 0.0),
            confidence=result.get("confidence", 50.0),
            risk_flags=result.get("risk_flags", []),
            safe_flags=result.get("safe_flags", []),
            ai_explanation=result.get("ai_explanation", ""),
            ai_available=result.get("ai_available", False),
            ai_source=result.get("ai_source", ""),
            ai_model=result.get("ai_model", ""),
            shap_summary=result.get("shap_explanation", {}),
            metadata=result.get("domain_intel", {})
        )
        result["scan_id"] = rec["id"]
        result["scan_uuid"] = rec["scan_uuid"]
    except Exception as db_err:
        pass

    return jsonify(result)


@app.route("/scan-email", methods=["POST"])
@_rate_limited
def handle_email_scan():
    """Scans text-based email content and headers for phishing patterns."""
    if not MODEL_LOADED:
        return jsonify({"error": "ML model is not loaded."}), 503

    sender   = _get_json_or_form("sender")[:500]
    subject  = _get_json_or_form("subject")[:500]
    body     = _get_json_or_form("body")[:10_000]
    raw_hdrs = _get_json_or_form("headers")[:8000]

    if not sender and not subject and not body:
        return jsonify({"error": "Please provide at least a sender, subject, or email body."}), 400

    try:
        result = analyze_email_content(sender, subject, body, model, feature_names)
    except Exception as e:
        return jsonify({"error": _safe_err("Email analysis error", e, 200)}), 500

    # Parse and enrich with RFC header authentication if headers supplied
    if raw_hdrs:
        header_audit = parse_email_headers(raw_hdrs)
        result = enrich_email_scan_with_forensics(result, header_audit=header_audit)

    try:
        result = explain_scan_result(result)
    except Exception:
        result.setdefault("ai_explanation", "AI explanation unavailable.")
        result.setdefault("ai_available", False)

    try:
        rec = record_scan(
            scan_type="email",
            target=sender or subject or "Pasted Email",
            verdict=result.get("verdict", "Unknown"),
            is_safe=result.get("is_safe", False),
            risk_score=result.get("risk_score", 0.0),
            confidence=result.get("confidence", 50.0),
            risk_flags=result.get("risk_flags", []),
            safe_flags=result.get("safe_flags", []),
            ai_explanation=result.get("ai_explanation", ""),
            ai_available=result.get("ai_available", False),
            ai_source=result.get("ai_source", ""),
            ai_model=result.get("ai_model", ""),
            metadata={"subject": subject, "headers_audited": bool(raw_hdrs)}
        )
        result["scan_id"] = rec["id"]
        result["scan_uuid"] = rec["scan_uuid"]
    except Exception:
        pass

    return jsonify(result)


@app.route("/scan-email-file", methods=["POST"])
@_rate_limited
def handle_email_file_scan():
    """Upload and inspect an .eml or .msg file for headers, attachments, and links."""
    if not MODEL_LOADED:
        return jsonify({"error": "ML model is not loaded."}), 503

    if "file" not in request.files:
        return jsonify({"error": "No file uploaded. Please upload a .eml file."}), 400

    uploaded = request.files["file"]
    if not uploaded or not uploaded.filename:
        return jsonify({"error": "No file selected."}), 400

    file_bytes = uploaded.read()
    if not file_bytes:
        return jsonify({"error": "Uploaded file is empty."}), 400

    try:
        eml_data = parse_eml_file_bytes(file_bytes)
    except Exception as e:
        return jsonify({"error": _safe_err("Could not parse email file", e, 150)}), 400

    sender = eml_data["sender"]
    subject = eml_data["subject"]
    body = eml_data["body"]
    header_audit = eml_data["header_audit"]
    attachments = eml_data["attachments"]

    try:
        base_result = analyze_email_content(sender, subject, body, model, feature_names)
        result = enrich_email_scan_with_forensics(
            base_result,
            header_audit=header_audit,
            attachments=attachments
        )
        result["filename"] = uploaded.filename
        result["recipient"] = eml_data.get("recipient", "")
        result["date"] = eml_data.get("date", "")
    except Exception as e:
        return jsonify({"error": _safe_err("Email forensics error", e, 200)}), 500

    try:
        result = explain_scan_result(result)
    except Exception:
        result.setdefault("ai_explanation", "AI explanation unavailable.")
        result.setdefault("ai_available", False)

    try:
        rec = record_scan(
            scan_type="email_file",
            target=f"{uploaded.filename} ({sender})",
            verdict=result.get("verdict", "Unknown"),
            is_safe=result.get("is_safe", False),
            risk_score=result.get("risk_score", 0.0),
            confidence=result.get("confidence", 50.0),
            risk_flags=result.get("risk_flags", []),
            safe_flags=result.get("safe_flags", []),
            ai_explanation=result.get("ai_explanation", ""),
            ai_available=result.get("ai_available", False),
            ai_source=result.get("ai_source", ""),
            ai_model=result.get("ai_model", ""),
            metadata={"attachments_count": len(attachments), "filename": uploaded.filename}
        )
        result["scan_id"] = rec["id"]
        result["scan_uuid"] = rec["scan_uuid"]
    except Exception:
        pass

    return jsonify(result)


@app.route("/scan-qr", methods=["POST"])
@_rate_limited
def handle_qr_scan():
    """Decodes a QR code from image bytes and evaluates embedded destination for phishing."""
    image_bytes = None

    if "file" in request.files:
        f = request.files["file"]
        if f and f.filename:
            image_bytes = f.read()
    else:
        data = request.get_json(silent=True) or request.form
        b64_data = data.get("image_base64", "")
        if b64_data:
            if "," in b64_data:
                b64_data = b64_data.split(",", 1)[1]
            try:
                image_bytes = base64.b64decode(b64_data)
            except Exception:
                return jsonify({"error": "Invalid base64 image data."}), 400

    if not image_bytes:
        return jsonify({"error": "Please provide an image file or image_base64 string."}), 400

    ok, decoded_text, msg, payload_info = decode_qr_image_bytes(image_bytes)
    if not ok:
        return jsonify({
            "qr_status": "decode_failed",
            "message": msg,
            "error": msg,
            "verdict": "QR Decode Failed",
            "is_safe": False,
            "risk_score": 0.0
        }), 400

    is_url = is_valid_web_url(decoded_text)

    if is_url:
        ssrf_safe, ssrf_reason = _is_safe_url_for_fetch(decoded_text)
        if not ssrf_safe:
            return jsonify({
                "qr_status": "decoded",
                "decoded_text": decoded_text,
                "decoded_payload": decoded_text,
                "is_url": True,
                "payload_type": "Blocked URL Scheme",
                "error": ssrf_reason,
                "is_safe": False,
                "verdict": "Scan Blocked (Security Policy)",
                "risk_score": 100
            }), 400

        try:
            url_result = scan_url(decoded_text, model, feature_names, perform_http_fetch=ssrf_safe)
            url_result = explain_scan_result(url_result)
        except Exception as e:
            return jsonify({"error": f"URL scan error on QR payload: {e}"}), 500

        url_result["mode"] = "qr"
        url_result["qr_status"] = "decoded"
        url_result["decoded_payload"] = decoded_text
        url_result["is_url"] = True
        url_result["payload_type"] = payload_info.get("type_label", "Web URL Destination")
        url_result["payload_category"] = "url"
        url_result["dimensions"] = payload_info.get("dimensions")
        url_result["engine"] = payload_info.get("engine")

        try:
            rec = record_scan(
                scan_type="qr",
                target=decoded_text,
                verdict=url_result.get("verdict", "Unknown"),
                is_safe=url_result.get("is_safe", False),
                risk_score=url_result.get("risk_score", 0.0),
                confidence=url_result.get("confidence", 50.0),
                risk_flags=url_result.get("risk_flags", []),
                safe_flags=url_result.get("safe_flags", []),
                ai_explanation=url_result.get("ai_explanation", ""),
                ai_available=url_result.get("ai_available", False),
                ai_source=url_result.get("ai_source", ""),
                ai_model=url_result.get("ai_model", ""),
                shap_summary=url_result.get("shap_explanation", {})
            )
            url_result["scan_id"] = rec["id"]
            url_result["scan_uuid"] = rec["scan_uuid"]
        except Exception:
            pass

        return jsonify(url_result)
    else:
        # Decoded text is not a URL (plain text, phone, email, wifi, etc.)
        type_lbl = payload_info.get("type_label", "Plain Text")
        type_cat = payload_info.get("type", "plain_text")
        safety_note = payload_info.get("safety_note", "No web URL found. Verify instructions independently.")

        return jsonify({
            "mode": "qr",
            "qr_status": "decoded",
            "decoded_payload": decoded_text,
            "target": decoded_text,
            "is_url": False,
            "is_safe": True,
            "payload_type": type_lbl,
            "payload_category": type_cat,
            "verdict": f"Valid {type_lbl} (No Web URL Detected)",
            "risk_score": 5.0,
            "confidence": 99.0,
            "risk_flags": [],
            "safe_flags": [
                f"Decoded {type_lbl} format",
                "No deceptive web URL redirection found in QR payload"
            ],
            "ai_explanation": safety_note,
            "dimensions": payload_info.get("dimensions"),
            "engine": payload_info.get("engine")
        })


@app.route("/api/sample-qr", methods=["GET"])
def handle_sample_qr():
    """Generates an in-memory test QR code image for demonstration."""
    text = request.args.get("text", "https://example.com")[:500]
    try:
        import qrcode
        import io
        img = qrcode.make(text)
        buf = io.BytesIO()
        img.save(buf, format="PNG")
        return Response(buf.getvalue(), mimetype="image/png")
    except Exception as e:
        return jsonify({"error": f"Failed to generate QR: {e}"}), 500


# ==============================================================================
# REAL-TIME BROWSER PROTECTION INTERCEPTOR ENDPOINT
# ==============================================================================

@app.route("/api/browser-check", methods=["POST"])
def handle_browser_check():
    """
    Ultra-fast (< 50ms) navigation check for the Chrome extension.
    Runs Random Forest classification + heuristic rules without LLM latency.
    """
    data = request.get_json(silent=True) or {}
    url = data.get("url", "").strip()

    valid, _ = _validate_url(url)
    if not valid:
        return jsonify({"verdict": "Invalid URL", "blocked": False, "risk_score": 0.0})

    ssrf_safe, _ = _is_safe_url_for_fetch(url)
    if not ssrf_safe:
        return jsonify({
            "blocked": True,
            "verdict": "Scan Blocked (Security Policy)",
            "risk_score": 100.0,
            "reasons": ["Target resolves to private, loopback, or metadata address."],
            "is_safe": False
        })

    if not MODEL_LOADED:
        return jsonify({"verdict": "Model Unavailable", "blocked": False, "risk_score": 0.0, "error": "ML model is not loaded."}), 503

    try:
        # Perform fast static analysis without full network DOM rendering
        result = scan_url(url, model, feature_names, perform_http_fetch=False)
        score = float(result.get("risk_score", 0.0))
        is_safe = bool(result.get("is_safe", False))

        return jsonify({
            "url": url,
            "is_safe": is_safe,
            "verdict": result.get("verdict", "Unknown"),
            "risk_score": score,
            "risk_flags": result.get("risk_flags", []),
            "blocked": (not is_safe) and (score >= 60.0)
        })
    except Exception as e:
        return jsonify({"verdict": "Check Error", "blocked": False, "error": _safe_err("Browser check failed", e, 100)})


# ==============================================================================
# DOMAIN INTELLIGENCE ROUTE
# ==============================================================================

@app.route("/api/domain-intel", methods=["POST"])
@_rate_limited
def handle_domain_intel():
    """Gathers RDAP registration age, authoritative DNS, and TLS certificates."""
    target = _get_json_or_form("target")
    if not target:
        return jsonify({"error": "Target URL or domain required."}), 400

    ssrf_safe, ssrf_reason = _is_safe_url_for_fetch(target if "://" in target else "http://" + target)
    intel = analyze_domain_intelligence(target, is_ssrf_safe=ssrf_safe)
    return jsonify(intel)


# ==============================================================================
# ANALYTICS & AUDIT HISTORY ROUTES
# ==============================================================================

@app.route("/api/analytics/stats", methods=["GET"])
def handle_analytics_stats():
    """Returns aggregated threat telemetry and historical trends."""
    return jsonify(get_dashboard_metrics())


@app.route("/api/history", methods=["GET"])
def handle_get_history():
    """Retrieves paginated, filterable scan history."""
    page = int(request.args.get("page", 1))
    per_page = int(request.args.get("per_page", 25))
    scan_type = request.args.get("type")
    risk_level = request.args.get("risk")
    query = request.args.get("q")

    data = query_scan_history(
        page=page,
        per_page=per_page,
        scan_type=scan_type,
        risk_level=risk_level,
        search_query=query
    )
    return jsonify(data)


@app.route("/api/history/<int:scan_id>", methods=["GET"])
def handle_get_history_detail(scan_id: int):
    """Retrieves single scan details with full SHAP attributions and indicators."""
    rec = get_scan_by_id(scan_id)
    if not rec:
        return jsonify({"error": "Scan record not found"}), 404
    return jsonify(rec)


@app.route("/api/history", methods=["DELETE"])
def handle_delete_history():
    """Clears history or deletes a specific record."""
    scan_id = request.args.get("id", type=int)
    days = request.args.get("older_than_days", type=int)
    deleted = delete_scan_history(older_than_days=days, scan_id=scan_id)
    return jsonify({"success": True, "deleted_records": deleted})


@app.route("/api/history/export", methods=["GET"])
def handle_export_history():
    """Exports scan audit trail in RFC 4180 CSV format."""
    csv_data = export_history_csv()
    return Response(
        csv_data,
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment;filename=phishguard_scan_history.csv"}
    )


# ==============================================================================
# USER FEEDBACK & MODEL RETRAINING GOVERNANCE ROUTES
# ==============================================================================

@app.route("/api/feedback", methods=["POST"])
def handle_submit_feedback():
    """Submits user correction on scan detection."""
    data = request.get_json(silent=True) or request.form
    scan_id = data.get("scan_id")
    target = data.get("target", "")
    reported_verdict = data.get("reported_verdict", "")
    notes = data.get("user_notes", "")

    res = submit_user_feedback(
        scan_id=scan_id,
        target=target,
        reported_verdict=reported_verdict,
        user_notes=notes
    )
    return jsonify(res), (200 if res.get("success") else 400)


@app.route("/api/feedback", methods=["GET"])
def handle_list_feedback():
    """Lists feedback submissions for review."""
    status = request.args.get("status")
    return jsonify(get_feedback_list(status=status))


@app.route("/api/feedback/<int:feedback_id>", methods=["PATCH"])
def handle_review_feedback(feedback_id: int):
    """Administrator verifies or rejects user feedback."""
    data = request.get_json(silent=True) or {}
    status = data.get("status", "")
    res = review_feedback_item(feedback_id, status)
    return jsonify(res), (200 if res.get("success") else 400)


@app.route("/api/model/evaluation", methods=["GET"])
def handle_model_evaluation():
    """Returns baseline accuracy, F1 score, confusion matrix, and feature importances."""
    return jsonify(get_current_model_evaluation())


@app.route("/api/model/retrain", methods=["POST"])
def handle_model_retrain_eval():
    """Evaluates candidate retrained model on held-out split without overwriting production."""
    res = evaluate_retraining_candidate()
    return jsonify(res), (200 if res.get("success") else 400)


@app.route("/api/model/approve-retrain", methods=["POST"])
def handle_approve_retrained_model():
    """Promotes candidate model to production with automatic backup."""
    res = approve_candidate_model()
    return jsonify(res), (200 if res.get("success") else 400)


# ==============================================================================
# FEATURE 1: AI CYBERSECURITY INVESTIGATOR AGENT & LEARNING MODE
# ==============================================================================

@app.route("/api/investigate", methods=["POST"])
def handle_investigate_start():
    """
    Initiates an interactive AI threat investigation for a scan.
    Accepts full scan result JSON, or {"scan_id": <id>}.
    """
    data = request.get_json(silent=True) or {}
    scan_id = data.get("scan_id")

    scan_ctx = None
    if scan_id:
        try:
            scan_rec = get_scan_by_id(int(scan_id))
            if scan_rec:
                scan_ctx = {
                    "target": scan_rec.get("target"),
                    "url": scan_rec.get("target"),
                    "mode": scan_rec.get("scan_type", "url"),
                    "verdict": scan_rec.get("verdict"),
                    "risk_score": scan_rec.get("risk_score"),
                    "confidence": scan_rec.get("confidence"),
                    "risk_flags": scan_rec.get("risk_flags", []),
                    "shap_explanation": scan_rec.get("shap_summary", {}),
                    "ai_explanation": scan_rec.get("ai_explanation", ""),
                }
        except Exception:
            pass

    if not scan_ctx:
        # Use payload directly
        scan_ctx = data.get("scan_result") or data

    if not scan_ctx or not isinstance(scan_ctx, dict):
        return jsonify({"error": "Valid scan result or scan_id required for investigation."}), 400

    result = start_investigation(scan_ctx)
    status_code = 200 if result.get("success") else 400
    return jsonify(result), status_code


@app.route("/api/investigate/chat", methods=["POST"])
def handle_investigate_chat():
    """
    Submits a user follow-up question to an active investigation session.
    Payload: {"session_id": "...", "question": "..."}
    """
    data = request.get_json(silent=True) or {}
    session_id = data.get("session_id")
    question = data.get("question")

    if not session_id or not isinstance(session_id, str):
        return jsonify({"error": "Missing or invalid session_id."}), 400
    if not question or not isinstance(question, str):
        return jsonify({"error": "Missing or empty question."}), 400

    result = chat_investigation(session_id=session_id.strip(), question=question.strip())
    status_code = 200 if result.get("success") else 400
    return jsonify(result), status_code


@app.route("/api/learning-chat", methods=["POST"])
def handle_learning_chat():
    """
    Interactive cybersecurity mentor chat (independent of any specific scan).
    Payload: {"question": "...", "session_id": Optional[str]}
    """
    data = request.get_json(silent=True) or {}
    question = data.get("question")
    session_id = data.get("session_id")

    if not question or not isinstance(question, str):
        return jsonify({"error": "Missing or empty question."}), 400

    result = chat_learning(session_id=session_id, question=question.strip())
    status_code = 200 if result.get("success") else 400
    return jsonify(result), status_code


# ==============================================================================
# FEATURE 2: EXPLAINABLE THREAT INTELLIGENCE REPORT GENERATOR & PDF EXPORT
# ==============================================================================

def _resolve_scan_data_for_report(req_data: dict) -> dict:
    """Helper to resolve scan dictionary from scan_id or direct payload."""
    scan_id = req_data.get("scan_id")
    if scan_id:
        try:
            rec = get_scan_by_id(int(scan_id))
            if rec:
                return {
                    "target": rec.get("target"),
                    "url": rec.get("target"),
                    "mode": rec.get("scan_type", "url"),
                    "verdict": rec.get("verdict"),
                    "risk_score": rec.get("risk_score"),
                    "confidence": rec.get("confidence"),
                    "risk_flags": rec.get("risk_flags", []),
                    "shap_explanation": rec.get("shap_summary", {}),
                    "ai_explanation": rec.get("ai_explanation", "")
                }
        except Exception:
            pass
    return req_data.get("scan_result") or req_data


@app.route("/api/generate-report", methods=["POST"])
def handle_generate_report():
    """
    Generates structured threat intelligence report JSON.
    Accepts scan result JSON or {"scan_id": <id>}.
    """
    data = request.get_json(silent=True) or {}
    scan_data = _resolve_scan_data_for_report(data)

    if not scan_data or not isinstance(scan_data, dict):
        return jsonify({"error": "Valid scan result or scan_id required to generate report."}), 400

    report = generate_threat_report(scan_data)
    return jsonify(report)


@app.route("/api/export-pdf", methods=["GET", "POST"])
def handle_export_pdf():
    """
    Compiles and streams a downloadable Threat Intelligence Dossier PDF.
    Supports GET with ?scan_id=<id> or POST with report / scan JSON.
    """
    if request.method == "GET":
        scan_id = request.args.get("scan_id")
        if not scan_id:
            return jsonify({"error": "scan_id query parameter is required for GET export."}), 400
        scan_data = _resolve_scan_data_for_report({"scan_id": scan_id})
        report = generate_threat_report(scan_data)
    else:
        data = request.get_json(silent=True) or {}
        # Check if already a generated report or needs generation
        if "report_id" in data and "hypothetical_attack_sequence" in data:
            report = data
        else:
            scan_data = _resolve_scan_data_for_report(data)
            if not scan_data or not isinstance(scan_data, dict):
                return jsonify({"error": "Scan result or report data required for PDF export."}), 400
            report = generate_threat_report(scan_data)

    try:
        pdf_bytes = export_threat_report_pdf(report)
        report_id = report.get("report_id", "PG-RPT-EXPORT")
        filename = f"{report_id}.pdf"

        return Response(
            pdf_bytes,
            mimetype="application/pdf",
            headers={
                "Content-Disposition": f'attachment; filename="{filename}"',
                "Content-Length": str(len(pdf_bytes)),
                "Cache-Control": "no-cache"
            }
        )
    except Exception as e:
        return jsonify({"error": _safe_err("Failed to generate PDF report", e, 150)}), 500



# ==============================================================================
# ERROR HANDLERS — never expose stack traces
# ==============================================================================

@app.errorhandler(400)
def bad_request(e):
    return jsonify({"error": "Bad request."}), 400


@app.errorhandler(404)
def not_found(e):
    return jsonify({"error": "Endpoint not found."}), 404


@app.errorhandler(405)
def method_not_allowed(e):
    return jsonify({"error": "Method not allowed."}), 405


@app.errorhandler(413)
def payload_too_large(e):
    return jsonify({"error": "Request body too large."}), 413


@app.errorhandler(429)
def rate_limit_exceeded(e):
    return jsonify({"error": "Rate limit exceeded. Please wait before scanning again."}), 429


@app.errorhandler(500)
def server_error(e):
    return jsonify({"error": "Internal server error. Check backend logs."}), 500


# ==============================================================================
# ENTRY POINT
# ==============================================================================

if __name__ == "__main__":
    debug_mode = False if IS_PRODUCTION else _is_truthy(os.environ.get("PHISHGUARD_DEBUG", "0"))
    port = int(os.environ.get("PORT") or os.environ.get("PHISHGUARD_PORT", "5000"))
    default_host = "0.0.0.0" if (os.environ.get("PORT") or IS_PRODUCTION) else "127.0.0.1"
    host = os.environ.get("HOST", default_host)
    print(f"[Sheild-X] Starting on http://{host}:{port}  debug={debug_mode}  env={'production' if IS_PRODUCTION else 'development'}")
    app.run(host=host, port=port, debug=debug_mode, use_reloader=False)
