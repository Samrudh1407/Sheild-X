"""
PhishGuard AI 2.0 — DNS Threat & Infrastructure Intelligence (intelligence/dns_intel.py)
Inspects domain authoritative records: A, AAAA, MX, TXT (SPF), and NS.
"""

import time
from typing import Dict, Any, List
import dns.resolver

_DNS_CACHE: Dict[str, tuple] = {}
CACHE_TTL = 1800  # 30 mins


def query_dns_intelligence(domain: str, timeout: float = 2.5) -> Dict[str, Any]:
    """Resolves DNS records and checks for MX and SPF configurations."""
    clean_domain = domain.lower().strip(" .")
    now = time.time()

    if clean_domain in _DNS_CACHE:
        t, val = _DNS_CACHE[clean_domain]
        if now - t < CACHE_TTL:
            res = dict(val)
            res["cached"] = True
            return res

    resolver = dns.resolver.Resolver()
    resolver.timeout = timeout
    resolver.lifetime = timeout

    a_records: List[str] = []
    mx_records: List[str] = []
    txt_records: List[str] = []
    ns_records: List[str] = []
    has_spf = False

    # 1. A Records (IPv4)
    try:
        answers = resolver.resolve(clean_domain, "A")
        a_records = [r.to_text() for r in answers][:5]
    except Exception:
        pass

    # 2. MX Records (Mail Exchangers)
    try:
        answers = resolver.resolve(clean_domain, "MX")
        mx_records = [f"{r.preference} {r.exchange.to_text()}" for r in answers][:4]
    except Exception:
        pass

    # 3. TXT Records (SPF / DMARC verification)
    try:
        answers = resolver.resolve(clean_domain, "TXT")
        for r in answers:
            txt_str = r.to_text().strip('"')
            txt_records.append(txt_str[:120])
            if "v=spf1" in txt_str.lower():
                has_spf = True
    except Exception:
        pass

    # 4. NS Records (Nameservers)
    try:
        answers = resolver.resolve(clean_domain, "NS")
        ns_records = [r.to_text().rstrip(".") for r in answers][:4]
    except Exception:
        pass

    is_resolvable = bool(a_records)

    result = {
        "available": True,
        "is_resolvable": is_resolvable,
        "a_records": a_records,
        "mx_records": mx_records,
        "has_mail_server": bool(mx_records),
        "has_spf_record": has_spf,
        "txt_records_count": len(txt_records),
        "ns_records": ns_records,
        "cached": False,
        "source": "Authoritative DNS Resolver"
    }

    _DNS_CACHE[clean_domain] = (now, result)
    return result
