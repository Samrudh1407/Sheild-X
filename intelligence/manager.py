"""
PhishGuard AI 2.0 — Domain Intelligence Manager (intelligence/manager.py)
Orchestrates RDAP, DNS, SSL, and external reputation feeds concurrently.
Enforces SSRF prevention before initiating any external network contact.
"""

from urllib.parse import urlparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Dict, Any, Optional

from .rdap import query_rdap_domain_info
from .dns_intel import query_dns_intelligence
from .ssl_intel import query_ssl_certificate_info
from .reputation import check_virustotal_url, check_google_safebrowsing_url


def analyze_domain_intelligence(url_or_domain: str, is_ssrf_safe: bool = True) -> Dict[str, Any]:
    """
    Gathers domain intelligence across all available modules concurrently.
    Respects SSRF constraints: if not safe, returns blocked status immediately.
    """
    if not is_ssrf_safe:
        return {
            "status": "blocked_by_security_policy",
            "message": "Domain intelligence checks bypassed: target is a private, loopback, or cloud-metadata address."
        }

    raw = url_or_domain.strip()
    if raw.startswith(("http://", "https://")):
        parsed = urlparse(raw)
        hostname = parsed.hostname or ""
        target_url = raw
    else:
        hostname = raw.split("/")[0].split(":")[0].strip()
        target_url = f"https://{hostname}"

    if not hostname:
        return {"status": "error", "message": "Could not determine hostname for intelligence query."}

    results: Dict[str, Any] = {
        "hostname": hostname,
        "target_url": target_url,
        "rdap": {"available": False},
        "dns": {"available": False},
        "ssl": {"available": False},
        "virustotal": {"configured": False},
        "safebrowsing": {"configured": False}
    }

    # Execute lookups concurrently with a shared timeout
    with ThreadPoolExecutor(max_workers=5) as executor:
        future_rdap = executor.submit(query_rdap_domain_info, hostname)
        future_dns  = executor.submit(query_dns_intelligence, hostname)
        future_ssl  = executor.submit(query_ssl_certificate_info, hostname)
        future_vt   = executor.submit(check_virustotal_url, target_url)
        future_gsb  = executor.submit(check_google_safebrowsing_url, target_url)

        try:
            results["rdap"] = future_rdap.result(timeout=4.0)
        except Exception as e:
            results["rdap"] = {"available": False, "reason": str(e)}

        try:
            results["dns"] = future_dns.result(timeout=3.0)
        except Exception as e:
            results["dns"] = {"available": False, "reason": str(e)}

        try:
            results["ssl"] = future_ssl.result(timeout=3.5)
        except Exception as e:
            results["ssl"] = {"available": False, "reason": str(e)}

        try:
            results["virustotal"] = future_vt.result(timeout=4.0)
        except Exception as e:
            results["virustotal"] = {"configured": False, "error": str(e)}

        try:
            results["safebrowsing"] = future_gsb.result(timeout=4.0)
        except Exception as e:
            results["safebrowsing"] = {"configured": False, "error": str(e)}

    return results
