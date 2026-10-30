"""
PhishGuard AI 2.0 — SSL/TLS Certificate Intelligence (intelligence/ssl_intel.py)
Inspects live X.509 TLS certificate chains, expiration horizons, and issuer CAs.
"""

import socket
import ssl
import time
from datetime import datetime, timezone
from typing import Dict, Any

_SSL_CACHE: Dict[str, tuple] = {}
CACHE_TTL = 3600  # 1 hour


def query_ssl_certificate_info(hostname: str, port: int = 443, timeout: float = 3.0) -> Dict[str, Any]:
    """Connects via TLS handshake to retrieve and audit public certificate metadata."""
    clean_host = hostname.lower().strip()
    now = time.time()

    if clean_host in _SSL_CACHE:
        t, val = _SSL_CACHE[clean_host]
        if now - t < CACHE_TTL:
            res = dict(val)
            res["cached"] = True
            return res

    ctx = ssl.create_default_context()
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED

    try:
        with socket.create_connection((clean_host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=clean_host) as ssock:
                cert = ssock.getpeercert()
                version = ssock.version()
                cipher = ssock.cipher()

                # Extract Issuer Organization
                issuer_org = "Unknown"
                issuer_components = cert.get("issuer", ())
                for rdn in issuer_components:
                    for key, val in rdn:
                        if key == "organizationName":
                            issuer_org = val
                            break

                # Extract Subject Common Name
                subject_cn = clean_host
                for rdn in cert.get("subject", ()):
                    for key, val in rdn:
                        if key == "commonName":
                            subject_cn = val
                            break

                # Parse validity dates (format: 'May 14 00:00:00 2026 GMT')
                not_after_str = cert.get("notAfter", "")
                not_before_str = cert.get("notBefore", "")

                days_to_expire = None
                is_expired = False

                if not_after_str:
                    try:
                        exp_dt = datetime.strptime(not_after_str, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                        delta = exp_dt - datetime.now(timezone.utc)
                        days_to_expire = delta.days
                        is_expired = delta.total_seconds() <= 0
                    except Exception:
                        pass

                # SAN (Subject Alternative Names) count
                san_list = [v for k, v in cert.get("subjectAltName", ()) if k == "DNS"]

                result = {
                    "available": True,
                    "has_valid_ssl": not is_expired,
                    "is_expired": is_expired,
                    "days_until_expiration": days_to_expire,
                    "issuer_ca": issuer_org,
                    "subject_cn": subject_cn,
                    "tls_version": version,
                    "cipher_suite": cipher[0] if cipher else "Unknown",
                    "san_count": len(san_list),
                    "not_after": not_after_str,
                    "not_before": not_before_str,
                    "cached": False,
                    "source": "Direct TLS/SSL Handshake"
                }

                _SSL_CACHE[clean_host] = (now, result)
                return result

    except ssl.SSLCertVerificationError as ssl_err:
        res = {
            "available": True,
            "has_valid_ssl": False,
            "is_expired": "expired" in str(ssl_err).lower(),
            "issuer_ca": "Untrusted / Self-Signed",
            "error_detail": f"TLS Certificate verification failed: {ssl_err.verify_message}",
            "cached": False,
            "source": "Direct TLS/SSL Handshake"
        }
        _SSL_CACHE[clean_host] = (now, res)
        return res
    except Exception as e:
        return {
            "available": False,
            "has_valid_ssl": False,
            "reason": f"Could not establish TLS connection to {clean_host}:443 ({str(e)[:80]})"
        }
