"""
PhishGuard AI 2.0 — Threat Intelligence & Reputation Feeds (intelligence/reputation.py)
Configurable integrations for:
  - VirusTotal API v3 (optional: VIRUSTOTAL_API_KEY)
  - Google Safe Browsing API v4 (optional: GSB_API_KEY)

Strict Rules:
  - Never fake results or pretend an unconfigured key was checked.
  - Distinguish 'Clean' from 'API Key Not Configured'.
  - Cache responses to preserve rate limits.
"""

import os
import json
import base64
import time
import urllib.request
import urllib.error
from typing import Dict, Any

_REPUTATION_CACHE: Dict[str, tuple] = {}
CACHE_TTL = 3600


def check_virustotal_url(url: str, timeout: float = 4.0) -> Dict[str, Any]:
    """Queries VirusTotal API v3 for URL reputation if VIRUSTOTAL_API_KEY is configured."""
    api_key = os.environ.get("VIRUSTOTAL_API_KEY", "").strip()
    if not api_key:
        return {
            "configured": False,
            "service": "VirusTotal",
            "message": "VirusTotal API key not configured in .env. Integration is optional."
        }

    now = time.time()
    cache_key = f"vt:{url}"
    if cache_key in _REPUTATION_CACHE:
        t, val = _REPUTATION_CACHE[cache_key]
        if now - t < CACHE_TTL:
            res = dict(val)
            res["cached"] = True
            return res

    # VT URL identifier is base64url encoded without padding
    url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
    vt_endpoint = f"https://www.virustotal.com/api/v3/urls/{url_id}"

    req = urllib.request.Request(
        vt_endpoint,
        headers={"x-apikey": api_key, "Accept": "application/json", "User-Agent": "PhishGuardAI/2.0"}
    )

    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            if resp.status == 200:
                data = json.loads(resp.read().decode())
                stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
                malicious = stats.get("malicious", 0)
                suspicious = stats.get("suspicious", 0)
                harmless = stats.get("harmless", 0)

                res = {
                    "configured": True,
                    "service": "VirusTotal",
                    "malicious_votes": malicious,
                    "suspicious_votes": suspicious,
                    "harmless_votes": harmless,
                    "is_flagged": (malicious + suspicious) > 0,
                    "cached": False,
                    "source": "VirusTotal v3 API"
                }
                _REPUTATION_CACHE[cache_key] = (now, res)
                return res
            return {"configured": True, "service": "VirusTotal", "error": f"HTTP {resp.status}"}
    except urllib.error.HTTPError as e:
        if e.code == 404:
            res = {"configured": True, "service": "VirusTotal", "is_flagged": False, "message": "URL not previously indexed in VirusTotal corpus."}
            _REPUTATION_CACHE[cache_key] = (now, res)
            return res
        return {"configured": True, "service": "VirusTotal", "error": f"API error HTTP {e.code}"}
    except Exception as e:
        return {"configured": True, "service": "VirusTotal", "error": f"Request failed: {str(e)[:80]}"}


def check_google_safebrowsing_url(url: str, timeout: float = 4.0) -> Dict[str, Any]:
    """Queries Google Safe Browsing Lookup API v4 if GSB_API_KEY is configured."""
    api_key = os.environ.get("GSB_API_KEY", "").strip()
    if not api_key:
        return {
            "configured": False,
            "service": "Google Safe Browsing",
            "message": "Google Safe Browsing API key not configured in .env. Integration is optional."
        }

    now = time.time()
    cache_key = f"gsb:{url}"
    if cache_key in _REPUTATION_CACHE:
        t, val = _REPUTATION_CACHE[cache_key]
        if now - t < CACHE_TTL:
            res = dict(val)
            res["cached"] = True
            return res

    endpoint = f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={api_key}"
    payload = json.dumps({
        "client": {"clientId": "phishguard-ai", "clientVersion": "2.0.0"},
        "threatInfo": {
            "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}]
        }
    }).encode("utf-8")

    req = urllib.request.Request(
        endpoint,
        data=payload,
        headers={"Content-Type": "application/json", "User-Agent": "PhishGuardAI/2.0"},
        method="POST"
    )

    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            if resp.status == 200:
                data = json.loads(resp.read().decode())
                matches = data.get("matches", [])
                is_flagged = len(matches) > 0
                threat_types = [m.get("threatType") for m in matches]

                res = {
                    "configured": True,
                    "service": "Google Safe Browsing",
                    "is_flagged": is_flagged,
                    "threat_types": threat_types,
                    "cached": False,
                    "source": "Google Safe Browsing v4"
                }
                _REPUTATION_CACHE[cache_key] = (now, res)
                return res
            return {"configured": True, "service": "Google Safe Browsing", "error": f"HTTP {resp.status}"}
    except Exception as e:
        return {"configured": True, "service": "Google Safe Browsing", "error": f"Lookup failed: {str(e)[:80]}"}
