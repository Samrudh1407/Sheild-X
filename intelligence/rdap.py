"""
PhishGuard AI 2.0 — RDAP Domain Registration Intelligence (intelligence/rdap.py)
Queries public RDAP (Registration Data Access Protocol) endpoints
to determine domain creation date, registrar, and domain age.
"""

import time
import json
import urllib.request
import urllib.error
from datetime import datetime, timezone
from typing import Dict, Any, Optional

# In-memory cache for RDAP lookups: {domain: (timestamp, data)}
_RDAP_CACHE: Dict[str, tuple] = {}
CACHE_TTL_SECONDS = 3600  # 1 hour


def _extract_apex_domain(domain: str) -> str:
    """Extracts apex/registered domain (e.g., google.com from www.google.com)."""
    parts = domain.lower().strip(" .").split(".")
    if len(parts) <= 2:
        return ".".join(parts)
    # Check for two-part ccTLDs like .co.uk, .com.au, .co.in
    two_part_tlds = {"co.uk", "co.in", "com.au", "com.br", "co.jp", "com.mx", "gov.in", "ac.in"}
    if ".".join(parts[-2:]) in two_part_tlds and len(parts) >= 3:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def query_rdap_domain_info(domain: str, timeout: float = 3.5) -> Dict[str, Any]:
    """
    Fetches domain registration data from public RDAP endpoints.
    Safe: read-only, strict timeout, cached, no sensitive data transmitted.
    """
    clean_domain = _extract_apex_domain(domain)
    if not clean_domain or "." not in clean_domain:
        return {"available": False, "reason": "Invalid domain format"}

    # Check cache
    now = time.time()
    if clean_domain in _RDAP_CACHE:
        cached_time, cached_val = _RDAP_CACHE[clean_domain]
        if now - cached_time < CACHE_TTL_SECONDS:
            res = dict(cached_val)
            res["cached"] = True
            return res

    url = f"https://rdap.org/domain/{clean_domain}"
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "PhishGuardAI-SecurityScanner/2.0", "Accept": "application/json"}
    )

    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            if resp.status == 200:
                data = json.loads(resp.read().decode("utf-8", errors="replace"))
                info = _parse_rdap_payload(clean_domain, data)
                _RDAP_CACHE[clean_domain] = (now, info)
                return info
            return {"available": False, "reason": f"RDAP service returned status {resp.status}"}
    except urllib.error.HTTPError as e:
        if e.code == 404:
            res = {"available": True, "registered": False, "reason": "Domain not found in RDAP registry (unregistered or private TLD)"}
            _RDAP_CACHE[clean_domain] = (now, res)
            return res
        return {"available": False, "reason": f"RDAP HTTP error {e.code}"}
    except Exception as e:
        return {"available": False, "reason": f"RDAP query failed or timed out ({str(e)[:80]})"}


def _parse_rdap_payload(domain: str, data: Dict[str, Any]) -> Dict[str, Any]:
    events = data.get("events", [])
    creation_date = None
    expiration_date = None

    for ev in events:
        action = ev.get("eventAction", "")
        dt_str = ev.get("eventDate", "")
        if action == "registration":
            creation_date = dt_str
        elif action == "expiration":
            expiration_date = dt_str

    # Extract registrar name from entities
    registrar_name = "Unknown"
    for entity in data.get("entities", []):
        roles = entity.get("roles", [])
        if "registrar" in roles:
            vcard = entity.get("vcardArray", [])
            if len(vcard) > 1 and isinstance(vcard[1], list):
                for item in vcard[1]:
                    if item[0] == "fn":
                        registrar_name = item[3]
                        break

    # Calculate domain age in days
    domain_age_days = None
    age_human = "Unknown"
    if creation_date:
        try:
            # Parse ISO date (e.g., 2020-05-14T04:00:00Z)
            clean_date = creation_date.replace("Z", "+00:00")
            dt = datetime.fromisoformat(clean_date)
            now_dt = datetime.now(timezone.utc)
            delta = now_dt - dt
            domain_age_days = max(0, delta.days)

            years = domain_age_days // 365
            months = (domain_age_days % 365) // 30
            if years > 0:
                age_human = f"{years} year{'s' if years > 1 else ''}, {months} month{'s' if months > 1 else ''}"
            else:
                age_human = f"{domain_age_days} day{'s' if domain_age_days != 1 else ''}"
        except Exception:
            pass

    return {
        "available": True,
        "registered": True,
        "domain": domain,
        "creation_date": creation_date,
        "expiration_date": expiration_date,
        "domain_age_days": domain_age_days,
        "age_human": age_human,
        "is_newly_registered": (domain_age_days is not None and domain_age_days < 90),
        "registrar": registrar_name,
        "source": "RDAP (ICANN / IANA Bootstrap)",
        "cached": False
    }
