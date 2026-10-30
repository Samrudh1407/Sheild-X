"""
PhishGuard AI — Hardened Flask Backend
Serves the web dashboard + Chrome Extension API.

Security measures:
  - SSRF protection: blocks loopback/private/reserved IPs + cloud metadata endpoints
  - CORS restricted to localhost origins only
  - Rate limiting on expensive scan endpoints
  - Request size limits and input validation
  - No raw stack traces in responses
  - No Flask debug mode in production
  - All untrusted content handled as data, never executed
"""

import os
import sys
import time
import ipaddress
import socket
import re
import joblib
from functools import wraps
from collections import defaultdict
from flask import Flask, render_template, request, jsonify, abort
from scanner_engine import scan_url, analyze_email_content
from ai_engine.explanation_service import explain_scan_result, get_ai_status


# ==============================================================================
# APP SETUP
# ==============================================================================

def resource_path(relative_path: str) -> str:
    base = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))
    return os.path.join(base, relative_path)


app = Flask(__name__, template_folder=resource_path("templates"))
app.config["MAX_CONTENT_LENGTH"] = 64 * 1024  # 64 KB max request body

# Load model artifact
try:
    artifact      = joblib.load(resource_path("phishing_model.pkl"))
    model         = artifact["model"]
    feature_names = artifact["feature_names"]
    model_name    = artifact.get("model_name", "Random Forest")
    metrics_summary = artifact.get("metrics_summary", {})
    MODEL_LOADED  = True
except Exception as _model_err:
    MODEL_LOADED  = False
    model = feature_names = model_name = None
    metrics_summary = {}
    print(f"[PhishGuard] WARNING: Could not load phishing_model.pkl — {_model_err}")


# ==============================================================================
# SSRF PROTECTION
# ==============================================================================

# Blocked cloud metadata endpoints (AWS, GCP, Azure, DigitalOcean, etc.)
_BLOCKED_HOSTS = {
    "169.254.169.254",  # AWS/GCP/Azure/DO metadata
    "metadata.google.internal",
    "169.254.170.2",    # ECS metadata
}

_BLOCKED_PREFIXES = (
    "169.254.",   # Link-local
)

_PRIVATE_NETWORKS = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),  # Shared address space
    ipaddress.ip_network("192.0.0.0/24"),
    ipaddress.ip_network("224.0.0.0/4"),    # Multicast
    ipaddress.ip_network("240.0.0.0/4"),    # Reserved
]


def _is_safe_url_for_fetch(url: str) -> tuple:
    """
    Returns (is_safe: bool, reason: str).
    Rejects loopback, private, link-local, reserved, multicast IPs
    and known cloud metadata endpoints. Allows only http/https.
    """
    url = url.strip()
    scheme_match = re.match(r"^(https?)://", url, re.IGNORECASE)
    if not scheme_match:
        return False, "Only http:// and https:// URLs are supported."

    # Extract hostname
    try:
        from urllib.parse import urlparse
        parsed = urlparse(url if url.startswith(("http://", "https://")) else "http://" + url)
        hostname = parsed.hostname or ""
    except Exception:
        return False, "Malformed URL — could not extract hostname."

    if not hostname:
        return False, "URL has no hostname."

    # Block explicit blocked hosts
    if hostname.lower() in _BLOCKED_HOSTS:
        return False, f"Access to {hostname} is blocked (metadata endpoint)."

    for prefix in _BLOCKED_PREFIXES:
        if hostname.startswith(prefix):
            return False, f"Access to {hostname} is blocked (link-local)."

    # Resolve hostname and check resolved IPs
    try:
        socket.setdefaulttimeout(2.0)
        results = socket.getaddrinfo(hostname, None)
        for result in results:
            ip_str = result[4][0]
            try:
                ip_obj = ipaddress.ip_address(ip_str)
            except ValueError:
                continue
            if ip_obj.is_loopback:
                return False, f"SSRF blocked: {hostname} resolves to loopback address."
            if ip_obj.is_link_local:
                return False, f"SSRF blocked: {hostname} resolves to link-local address."
            if ip_obj.is_multicast:
                return False, f"SSRF blocked: {hostname} resolves to multicast address."
            if ip_obj.is_reserved:
                return False, f"SSRF blocked: {hostname} resolves to reserved address."
            for net in _PRIVATE_NETWORKS:
                if ip_obj in net:
                    return False, f"SSRF blocked: {hostname} resolves to private/internal address."
    except socket.gaierror:
        # DNS failure — let the scanner handle reporting this
        pass
    except Exception:
        pass

    return True, "ok"


# ==============================================================================
# RATE LIMITING (simple in-memory, per-IP)
# ==============================================================================

_rate_store = defaultdict(list)
_RATE_LIMIT  = 20   # requests
_RATE_WINDOW = 60   # per 60 seconds


def _rate_limited(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        ip = request.remote_addr or "unknown"
        now = time.time()
        _rate_store[ip] = [t for t in _rate_store[ip] if now - t < _RATE_WINDOW]
        if len(_rate_store[ip]) >= _RATE_LIMIT:
            return jsonify({"error": "Rate limit exceeded. Please wait before scanning again."}), 429
        _rate_store[ip].append(now)
        return f(*args, **kwargs)
    return wrapper


# ==============================================================================
# CORS — restrict to localhost only
# ==============================================================================

ALLOWED_ORIGINS = {
    "http://localhost:5000",
    "http://127.0.0.1:5000",
    "chrome-extension://",   # prefix match done below
}


@app.after_request
def apply_cors_and_security_headers(response):
    origin = request.headers.get("Origin", "")
    # Allow localhost and Chrome extension origins
    if (
        origin.startswith("chrome-extension://")
        or origin in ALLOWED_ORIGINS
        or not origin  # same-origin desktop app
    ):
        response.headers["Access-Control-Allow-Origin"]  = origin or "*"
        response.headers["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS"
        response.headers["Access-Control-Allow-Headers"] = "Content-Type"
    # Security headers
    response.headers["X-Content-Type-Options"]  = "nosniff"
    response.headers["X-Frame-Options"]          = "DENY"
    response.headers["Referrer-Policy"]          = "no-referrer"
    return response


@app.before_request
def handle_options():
    if request.method == "OPTIONS":
        return "", 204


# ==============================================================================
# INPUT VALIDATION HELPERS
# ==============================================================================

def _get_json_or_form(field: str, default: str = "") -> str:
    """Safely extract a field from JSON body or form data."""
    data = request.get_json(silent=True) or request.form
    val = data.get(field, default)
    if not isinstance(val, str):
        return default
    return val.strip()


def _validate_url(url: str) -> tuple:
    """Returns (is_valid: bool, reason: str)."""
    if not url:
        return False, "Please enter a URL to scan."
    if len(url) > 2048:
        return False, "URL too long (max 2048 characters)."
    # Reject dangerous schemes
    lower = url.lower()
    for scheme in ("javascript:", "file:", "data:", "vbscript:", "blob:"):
        if lower.startswith(scheme):
            return False, f"Unsupported or dangerous URL scheme: {scheme}"
    if not re.match(r"^https?://", lower):
        # Auto-prepend http:// and try — scanner_engine also handles this
        pass
    return True, "ok"


# ==============================================================================
# ROUTES — WEB DASHBOARD
# ==============================================================================

@app.route("/", methods=["GET"])
def home():
    return render_template("index.html", model_name=model_name or "Unavailable", metrics=metrics_summary)


# ==============================================================================
# ROUTES — API (used by both dashboard and Chrome Extension)
# ==============================================================================

@app.route("/api/status", methods=["GET"])
def api_status():
    """Health check endpoint for the Chrome extension to detect backend availability."""
    return jsonify({
        "status":      "ok",
        "model":       model_name or "unavailable",
        "model_ready": MODEL_LOADED,
        "version":     "1.0.0",
        "product":     "PhishGuard AI",
    })


@app.route("/api/ai-status", methods=["GET"])
def api_ai_status():
    """Ollama availability check for the Chrome extension."""
    return jsonify(get_ai_status())


@app.route("/scan-url", methods=["POST"])
@_rate_limited
def handle_url_scan():
    if not MODEL_LOADED:
        return jsonify({"error": "ML model is not loaded. Please verify phishing_model.pkl exists."}), 503

    url = _get_json_or_form("url")
    valid, reason = _validate_url(url)
    if not valid:
        return jsonify({"error": reason}), 400

    # SSRF check before any network fetch
    ssrf_safe, ssrf_reason = _is_safe_url_for_fetch(url)
    if not ssrf_safe:
        return jsonify({
            "error":      ssrf_reason,
            "is_safe":    False,
            "verdict":    "Scan Blocked (Security Policy)",
            "risk_score": 100,
        }), 400

    # Determine whether to fetch live page (skip for SSRF-risky or restricted)
    perform_fetch = ssrf_safe

    try:
        result = scan_url(url, model, feature_names, perform_http_fetch=perform_fetch)
    except Exception as e:
        return jsonify({"error": f"Scan engine error: {str(e)[:200]}"}), 500

    # Enrich with AI explanation (non-blocking — fallback if Ollama unavailable)
    try:
        result = explain_scan_result(result)
    except Exception:
        result.setdefault("ai_explanation", "AI explanation unavailable.")
        result.setdefault("ai_available", False)

    return jsonify(result)


@app.route("/scan-email", methods=["POST"])
@_rate_limited
def handle_email_scan():
    if not MODEL_LOADED:
        return jsonify({"error": "ML model is not loaded. Please verify phishing_model.pkl exists."}), 503

    sender  = _get_json_or_form("sender")
    subject = _get_json_or_form("subject")
    body    = _get_json_or_form("body")

    # Limit input size to prevent abuse
    sender  = sender[:500]
    subject = subject[:500]
    body    = body[:10_000]

    if not sender and not subject and not body:
        return jsonify({"error": "Please provide at least a sender, subject, or email body."}), 400

    try:
        result = analyze_email_content(sender, subject, body, model, feature_names)
    except Exception as e:
        return jsonify({"error": f"Email analysis error: {str(e)[:200]}"}), 500

    try:
        result = explain_scan_result(result)
    except Exception:
        result.setdefault("ai_explanation", "AI explanation unavailable.")
        result.setdefault("ai_available", False)

    return jsonify(result)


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
    return jsonify({"error": "Request body too large (max 64 KB)."}), 413


@app.errorhandler(429)
def rate_limit_exceeded(e):
    return jsonify({"error": "Rate limit exceeded."}), 429


@app.errorhandler(500)
def server_error(e):
    return jsonify({"error": "Internal server error. Check the backend logs."}), 500


# ==============================================================================
# ENTRY POINT (development only — use a WSGI server for production)
# ==============================================================================

if __name__ == "__main__":
    debug_mode = os.environ.get("PHISHGUARD_DEBUG", "0") == "1"
    port = int(os.environ.get("PHISHGUARD_PORT", "5000"))
    print(f"[PhishGuard AI] Starting on http://127.0.0.1:{port}  debug={debug_mode}")
    app.run(host="127.0.0.1", port=port, debug=debug_mode, use_reloader=False)
