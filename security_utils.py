"""
Sheild-X — SSRF, DNS Rebinding, and Unsafe Redirect Protection (security_utils.py)
Centralized network security module used by app.py, scanner_engine.py, and intelligence/.

Protections enforced:
  1. Strict URL scheme allowlist (http:// and https:// only).
  2. Hostname & metadata endpoint denylist (localhost, *.local, *.internal, AWS/GCP/Azure IMDS).
  3. Obfuscated IP literal detection (decimal, hex, octal, shorthand IPv4, IPv4-mapped IPv6).
  4. Private, loopback, link-local, CGNAT, multicast, reserved, and unspecified IP blocking.
  5. Single-resolution DNS pinning (mitigates TOCTOU / DNS rebinding attacks).
  6. Safe HTTP redirect handler (validates every redirect hop before following; caps max hops).
"""

import errno
import http.client
import ipaddress
import re
import socket
import ssl
import urllib.error
import urllib.request
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urljoin, urlparse


class SSRFBlockedError(ValueError):
    """Raised when an outbound fetch or redirect targets a disallowed resource."""


_BLOCKED_HOSTS = {
    "localhost",
    "localhost.localdomain",
    "ip6-localhost",
    "ip6-loopback",
    "169.254.169.254",          # AWS / GCP / Azure / DigitalOcean metadata
    "169.254.170.2",            # AWS ECS task metadata
    "fd00:ec2::254",            # AWS IPv6 IMDS
    "metadata.google.internal",
    "metadata.goog",
    "metadata",
    "instance-data",
    "0.0.0.0",
    "::",
    "::1",
}

_BLOCKED_HOST_SUFFIXES = (
    ".localhost",
    ".local",
    ".internal",
    ".arpa",
)

_BLOCKED_PREFIXES = ("169.254.",)

_PRIVATE_NETWORKS = [
    ipaddress.ip_network("0.0.0.0/8"),          # Current network
    ipaddress.ip_network("10.0.0.0/8"),         # RFC 1918
    ipaddress.ip_network("100.64.0.0/10"),      # RFC 6598 CGNAT
    ipaddress.ip_network("127.0.0.0/8"),        # Loopback
    ipaddress.ip_network("169.254.0.0/16"),     # Link-local / Cloud IMDS
    ipaddress.ip_network("172.16.0.0/12"),      # RFC 1918
    ipaddress.ip_network("192.0.0.0/24"),       # IETF protocol assignments
    ipaddress.ip_network("192.0.2.0/24"),       # TEST-NET-1
    ipaddress.ip_network("192.168.0.0/16"),     # RFC 1918
    ipaddress.ip_network("198.18.0.0/15"),      # Benchmarking
    ipaddress.ip_network("198.51.100.0/24"),    # TEST-NET-2
    ipaddress.ip_network("203.0.113.0/24"),     # TEST-NET-3
    ipaddress.ip_network("224.0.0.0/4"),        # Multicast
    ipaddress.ip_network("240.0.0.0/4"),        # Reserved / Broadcast
    ipaddress.ip_network("::/128"),             # Unspecified IPv6
    ipaddress.ip_network("::1/128"),            # Loopback IPv6
    ipaddress.ip_network("fc00::/7"),           # IPv6 Unique Local
    ipaddress.ip_network("fe80::/10"),          # IPv6 Link-Local
    ipaddress.ip_network("ff00::/8"),           # IPv6 Multicast
    ipaddress.ip_network("fd00:ec2::254/128"),  # AWS IPv6 IMDS
]


def _unwrap_ip(ip_obj: ipaddress._BaseAddress) -> ipaddress._BaseAddress:
    """Unwrap IPv4-mapped IPv6 addresses (e.g. ::ffff:127.0.0.1 -> 127.0.0.1)."""
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        return ip_obj.ipv4_mapped
    return ip_obj


def is_blocked_ip(ip_obj: ipaddress._BaseAddress) -> Tuple[bool, str]:
    """Check whether an IP address belongs to any disallowed internal/special range."""
    ip_obj = _unwrap_ip(ip_obj)

    if ip_obj.is_loopback:
        return True, "loopback address"
    if ip_obj.is_link_local:
        return True, "link-local address"
    if ip_obj.is_multicast:
        return True, "multicast address"
    if ip_obj.is_unspecified:
        return True, "unspecified address"
    if ip_obj.is_private:
        return True, "private/internal address"
    if ip_obj.is_reserved:
        return True, "reserved address"
    if not ip_obj.is_global:
        return True, "non-global address"

    for net in _PRIVATE_NETWORKS:
        if ip_obj.version == net.version and ip_obj in net:
            return True, f"disallowed network ({net})"

    return False, ""


def _parse_obfuscated_ip(hostname: str) -> Optional[ipaddress._BaseAddress]:
    """
    Detect standard and obfuscated IPv4/IPv6 literals (decimal integers, hex,
    octal dotted quads, shorthand IPv4 like 127.1, bracketed IPv6).
    """
    clean = hostname.strip("[]")
    try:
        return ipaddress.ip_address(clean)
    except ValueError:
        pass

    # Single decimal / hex / octal integer or octal/hex dotted IPv4 (e.g. 2130706433, 0177.0.0.1, 0x7f000001)
    if re.match(r"^(0x[0-9a-f]+|0[0-7]+|\d+)(\.(0x[0-9a-f]+|0[0-7]+|\d+)){0,3}$", clean, re.IGNORECASE):
        try:
            packed = socket.inet_aton(clean)
            return ipaddress.IPv4Address(packed)
        except OSError:
            pass

    return None


def _check_hostname_syntax(hostname: str) -> Tuple[bool, str]:
    """Check hostname string against explicit denylists and IP literals."""
    clean_host = hostname.strip().rstrip(".").lower()
    if not clean_host:
        return False, "URL has no hostname."

    if clean_host in _BLOCKED_HOSTS:
        return False, f"Access to {clean_host} is blocked (internal/metadata host)."

    for suffix in _BLOCKED_HOST_SUFFIXES:
        if clean_host.endswith(suffix):
            return False, f"Access to {clean_host} is blocked (internal domain suffix)."

    for prefix in _BLOCKED_PREFIXES:
        if clean_host.startswith(prefix):
            return False, f"Access to {clean_host} is blocked (link-local)."

    literal_ip = _parse_obfuscated_ip(clean_host)
    if literal_ip is not None:
        blocked, reason = is_blocked_ip(literal_ip)
        if blocked:
            return False, f"SSRF blocked: {clean_host} is a {reason}."

    return True, clean_host


_HOST_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?$", re.IGNORECASE)


def _is_well_formed_fqdn(clean_host: str) -> bool:
    """Validate structural hostname syntax (labels 1..63 chars, total <= 253, has TLD)."""
    if not clean_host or len(clean_host) > 253 or "." not in clean_host:
        return False
    labels = clean_host.split(".")
    if any(not label or len(label) > 63 for label in labels):
        return False
    return all(bool(_HOST_LABEL_RE.match(label)) for label in labels)


def _probe_dns_with_dnspython(clean_host: str, timeout: float = 1.5) -> Dict[str, Any]:
    """
    Distinguish NXDOMAIN vs DNS timeout vs temporary resolver failure vs network
    unavailability when system getaddrinfo fails or raises socket.gaierror.
    """
    try:
        import dns.exception
        import dns.resolver
    except ImportError:
        return {
            "ssrf_safe": True,
            "status": "temp_failure",
            "dns_valid": False,
            "dns_uncertain": True,
            "pinned_ip": None,
            "ips": [],
            "reason": "DNS resolver unavailable and dnspython is not installed.",
        }

    try:
        resolver = dns.resolver.Resolver(configure=True)
        resolver.timeout = min(max(0.5, float(timeout)), 2.0)
        resolver.lifetime = min(max(0.5, float(timeout)), 2.0)
    except Exception as exc:
        return {
            "ssrf_safe": True,
            "status": "temp_failure",
            "dns_valid": False,
            "dns_uncertain": True,
            "pinned_ip": None,
            "ips": [],
            "reason": f"Temporary DNS resolver configuration error: {type(exc).__name__}.",
        }

    collected_ips: List[str] = []
    last_noanswer = False
    for rtype in ("A", "AAAA"):
        try:
            answers = resolver.resolve(clean_host, rtype)
            for ans in answers:
                ip_text = ans.to_text().strip()
                if ip_text:
                    collected_ips.append(ip_text)
        except dns.resolver.NXDOMAIN:
            return {
                "ssrf_safe": True,
                "status": "nxdomain",
                "dns_valid": False,
                "dns_uncertain": False,
                "pinned_ip": None,
                "ips": [],
                "reason": f"Domain does not exist in DNS (NXDOMAIN) for {clean_host}.",
            }
        except dns.resolver.NoAnswer:
            last_noanswer = True
            continue
        except (dns.resolver.LifetimeTimeout, dns.exception.Timeout, TimeoutError):
            return {
                "ssrf_safe": True,
                "status": "timeout",
                "dns_valid": False,
                "dns_uncertain": True,
                "pinned_ip": None,
                "ips": [],
                "reason": f"DNS lookup timed out for {clean_host}.",
            }
        except dns.resolver.NoNameservers:
            return {
                "ssrf_safe": True,
                "status": "temp_failure",
                "dns_valid": False,
                "dns_uncertain": True,
                "pinned_ip": None,
                "ips": [],
                "reason": f"Temporary DNS resolver failure (SERVFAIL / no nameservers) for {clean_host}.",
            }
        except OSError as exc:
            net_errnos = {
                getattr(errno, "ENETUNREACH", -1),
                getattr(errno, "EHOSTUNREACH", -1),
                getattr(errno, "ENETDOWN", -1),
                getattr(errno, "ECONNREFUSED", -1),
                10051, 10065, 10061, 10050,
            }
            if getattr(exc, "errno", None) in net_errnos:
                return {
                    "ssrf_safe": True,
                    "status": "network_unavailable",
                    "dns_valid": False,
                    "dns_uncertain": True,
                    "pinned_ip": None,
                    "ips": [],
                    "reason": f"Network connectivity unavailable during DNS lookup for {clean_host}.",
                }
            return {
                "ssrf_safe": True,
                "status": "temp_failure",
                "dns_valid": False,
                "dns_uncertain": True,
                "pinned_ip": None,
                "ips": [],
                "reason": f"Temporary network/DNS failure ({type(exc).__name__}) for {clean_host}.",
            }
        except Exception as exc:
            return {
                "ssrf_safe": True,
                "status": "temp_failure",
                "dns_valid": False,
                "dns_uncertain": True,
                "pinned_ip": None,
                "ips": [],
                "reason": f"Temporary DNS error ({type(exc).__name__}) for {clean_host}.",
            }

    if collected_ips:
        pinned_ip: Optional[str] = None
        validated_ips: List[str] = []
        for ip_str in collected_ips:
            try:
                ip_obj = ipaddress.ip_address(ip_str)
            except ValueError:
                continue
            blocked, reason = is_blocked_ip(ip_obj)
            if blocked:
                return {
                    "ssrf_safe": False,
                    "status": "ssrf_blocked",
                    "dns_valid": False,
                    "dns_uncertain": False,
                    "pinned_ip": None,
                    "ips": [],
                    "reason": f"SSRF blocked: {clean_host} resolves to {reason}.",
                }
            norm_ip = str(_unwrap_ip(ip_obj))
            validated_ips.append(norm_ip)
            if pinned_ip is None:
                pinned_ip = norm_ip
        if pinned_ip:
            return {
                "ssrf_safe": True,
                "status": "resolved",
                "dns_valid": True,
                "dns_uncertain": False,
                "pinned_ip": pinned_ip,
                "ips": validated_ips,
                "reason": "ok",
            }

    if last_noanswer:
        return {
            "ssrf_safe": True,
            "status": "temp_failure",
            "dns_valid": False,
            "dns_uncertain": True,
            "pinned_ip": None,
            "ips": [],
            "reason": f"DNS returned no A/AAAA address records for {clean_host}.",
        }

    return {
        "ssrf_safe": True,
        "status": "temp_failure",
        "dns_valid": False,
        "dns_uncertain": True,
        "pinned_ip": None,
        "ips": [],
        "reason": f"DNS lookup inconclusive for {clean_host}.",
    }


def classify_and_resolve_host(
    hostname: str,
    port: Optional[int] = None,
    timeout: float = 2.0,
) -> Dict[str, Any]:
    """
    Resolve a hostname once, validate every returned IP against SSRF rules, and
    classify DNS outcomes cleanly into:
      resolved | nxdomain | timeout | temp_failure | network_unavailable | ssrf_blocked | malformed
    """
    ok, host_or_err = _check_hostname_syntax(hostname)
    if not ok:
        return {
            "ssrf_safe": False,
            "status": "ssrf_blocked",
            "dns_valid": False,
            "dns_uncertain": False,
            "pinned_ip": None,
            "ips": [],
            "reason": host_or_err,
        }
    clean_host = host_or_err

    # If already an IP literal, _check_hostname_syntax has already verified it is public
    literal_ip = _parse_obfuscated_ip(clean_host)
    if literal_ip is not None:
        norm_ip = str(_unwrap_ip(literal_ip))
        return {
            "ssrf_safe": True,
            "status": "resolved",
            "dns_valid": True,
            "dns_uncertain": False,
            "pinned_ip": norm_ip,
            "ips": [norm_ip],
            "reason": "ok",
        }

    if not _is_well_formed_fqdn(clean_host):
        return {
            "ssrf_safe": True,
            "status": "malformed",
            "dns_valid": False,
            "dns_uncertain": False,
            "pinned_ip": None,
            "ips": [],
            "reason": f"Malformed domain hostname structure: {clean_host}.",
        }

    try:
        target_port = port or 80
        results = socket.getaddrinfo(clean_host, target_port, type=socket.SOCK_STREAM)
        pinned_ip: Optional[str] = None
        validated_ips: List[str] = []
        for result in results:
            ip_str = result[4][0].split("%")[0]
            try:
                ip_obj = ipaddress.ip_address(ip_str)
            except ValueError:
                continue
            blocked, reason = is_blocked_ip(ip_obj)
            if blocked:
                return {
                    "ssrf_safe": False,
                    "status": "ssrf_blocked",
                    "dns_valid": False,
                    "dns_uncertain": False,
                    "pinned_ip": None,
                    "ips": [],
                    "reason": f"SSRF blocked: {clean_host} resolves to {reason}.",
                }
            norm_ip = str(_unwrap_ip(ip_obj))
            if norm_ip not in validated_ips:
                validated_ips.append(norm_ip)
            if pinned_ip is None:
                pinned_ip = norm_ip
        if pinned_ip:
            return {
                "ssrf_safe": True,
                "status": "resolved",
                "dns_valid": True,
                "dns_uncertain": False,
                "pinned_ip": pinned_ip,
                "ips": validated_ips,
                "reason": "ok",
            }
        return _probe_dns_with_dnspython(clean_host, timeout=timeout)
    except socket.timeout:
        return {
            "ssrf_safe": True,
            "status": "timeout",
            "dns_valid": False,
            "dns_uncertain": True,
            "pinned_ip": None,
            "ips": [],
            "reason": f"DNS lookup timed out for {clean_host}.",
        }
    except socket.gaierror as exc:
        err_no = getattr(exc, "errno", None)
        net_errnos = {
            getattr(errno, "ENETUNREACH", -1),
            getattr(errno, "EHOSTUNREACH", -1),
            getattr(errno, "ENETDOWN", -1),
            10051, 10065, 10050,
        }
        if err_no in net_errnos:
            return {
                "ssrf_safe": True,
                "status": "network_unavailable",
                "dns_valid": False,
                "dns_uncertain": True,
                "pinned_ip": None,
                "ips": [],
                "reason": f"Network connectivity unavailable during DNS lookup for {clean_host}.",
            }
        if err_no == getattr(socket, "EAI_AGAIN", -999):
            return {
                "ssrf_safe": True,
                "status": "temp_failure",
                "dns_valid": False,
                "dns_uncertain": True,
                "pinned_ip": None,
                "ips": [],
                "reason": f"Temporary DNS resolution failure (EAI_AGAIN) for {clean_host}.",
            }
        return _probe_dns_with_dnspython(clean_host, timeout=timeout)
    except OSError as exc:
        net_errnos = {
            getattr(errno, "ENETUNREACH", -1),
            getattr(errno, "EHOSTUNREACH", -1),
            getattr(errno, "ENETDOWN", -1),
            10051, 10065, 10050,
        }
        if getattr(exc, "errno", None) in net_errnos:
            return {
                "ssrf_safe": True,
                "status": "network_unavailable",
                "dns_valid": False,
                "dns_uncertain": True,
                "pinned_ip": None,
                "ips": [],
                "reason": f"Network connectivity unavailable during DNS lookup for {clean_host}.",
            }
        return {
            "ssrf_safe": True,
            "status": "temp_failure",
            "dns_valid": False,
            "dns_uncertain": True,
            "pinned_ip": None,
            "ips": [],
            "reason": f"Temporary OS resolver error ({type(exc).__name__}) for {clean_host}.",
        }
    except Exception:
        return {
            "ssrf_safe": False,
            "status": "ssrf_blocked",
            "dns_valid": False,
            "dns_uncertain": False,
            "pinned_ip": None,
            "ips": [],
            "reason": "SSRF blocked: hostname validation failed.",
        }


def resolve_and_validate_host(hostname: str, port: Optional[int] = None) -> Tuple[bool, Optional[str], str]:
    """
    Resolve hostname once and validate EVERY returned IP against SSRF rules.
    Returns (is_safe, pinned_ip_or_none, reason).
    """
    info = classify_and_resolve_host(hostname, port=port)
    return info["ssrf_safe"], info["pinned_ip"], ("ok" if info["ssrf_safe"] else info["reason"])


def validate_url_ssrf(url: str) -> Tuple[bool, str]:
    """
    Validate a URL against SSRF, unsafe schemes, metadata endpoints, and private/internal IPs.
    Returns (is_safe: bool, reason: str).
    """
    if not isinstance(url, str):
        return False, "Invalid URL type."

    clean_url = url.strip()
    if not clean_url:
        return False, "Empty URL."

    scheme_match = re.match(r"^(https?)://", clean_url, re.IGNORECASE)
    if not scheme_match:
        return False, "Only http:// and https:// URLs are supported."

    try:
        parsed = urlparse(clean_url)
    except Exception:
        return False, "Malformed URL — could not parse."

    if parsed.scheme.lower() not in ("http", "https"):
        return False, f"Unsupported URL scheme: {parsed.scheme}"

    hostname = parsed.hostname or ""
    if not hostname:
        return False, "URL has no hostname."

    try:
        port = parsed.port
    except ValueError:
        return False, "URL contains an invalid port number."

    safe, _, reason = resolve_and_validate_host(hostname, port=port)
    return safe, reason


# ==============================================================================
# DNS-PINNED HTTP/HTTPS CONNECTIONS & SAFE REDIRECT HANDLER
# ==============================================================================

def _connect_pinned_socket(
    host: str,
    port: int,
    timeout: Optional[float],
    source_address=None,
) -> socket.socket:
    """
    Resolve host once via classify_and_resolve_host (blocking if ANY IP is private/unsafe),
    then attempt TCP connection across only the validated public IPs (IPv4-first fallback).
    Prevents DNS rebinding (TOCTOU) while avoiding dual-stack single-IPv6 blackholes.
    """
    info = classify_and_resolve_host(host, port=port)
    if not info["ssrf_safe"]:
        raise SSRFBlockedError(info["reason"])

    candidate_ips = list(info.get("ips") or [])
    if not candidate_ips and info.get("pinned_ip"):
        candidate_ips = [info["pinned_ip"]]
    if not candidate_ips:
        raise socket.gaierror(f"DNS resolution failed for {host}")

    # Prefer validated IPv4 before IPv6 for reliable dual-stack reachability
    ordered_ips = sorted(
        candidate_ips,
        key=lambda ip_str: 0 if ":" not in ip_str else 1,
    )
    last_exc: Optional[Exception] = None
    for idx, ip_str in enumerate(ordered_ips):
        per_try_timeout = timeout
        if isinstance(timeout, (int, float)) and len(ordered_ips) > 1 and idx == 0:
            per_try_timeout = min(float(timeout), max(1.5, float(timeout) * 0.65))
        try:
            return socket.create_connection((ip_str, port), per_try_timeout, source_address)
        except OSError as exc:
            last_exc = exc
            continue

    if last_exc is not None:
        raise last_exc
    raise OSError(f"Failed to connect to validated IPs for {host}")


class _PinnedHTTPConnection(http.client.HTTPConnection):
    """HTTPConnection that resolves, validates against SSRF, and pins validated IPs on connect."""

    def connect(self):
        self.sock = _connect_pinned_socket(
            self.host,
            self.port or 80,
            self.timeout,
            self.source_address,
        )


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection that pins validated IPs while preserving SNI/certificate validation."""

    def connect(self):
        raw_sock = _connect_pinned_socket(
            self.host,
            self.port or 443,
            self.timeout,
            self.source_address,
        )
        try:
            self.sock = self._context.wrap_socket(raw_sock, server_hostname=self.host)
        except Exception:
            raw_sock.close()
            raise


class _PinnedHTTPHandler(urllib.request.HTTPHandler):
    def http_open(self, req):
        return self.do_open(_PinnedHTTPConnection, req)


class _PinnedHTTPSHandler(urllib.request.HTTPSHandler):
    def https_open(self, req):
        return self.do_open(_PinnedHTTPSConnection, req, context=self._context)


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Validates every HTTP redirect destination before following it."""

    def __init__(self, max_redirects: int = 5):
        super().__init__()
        self.max_redirects = max_redirects

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        redirect_count = getattr(req, "_sheildx_redirects", 0) + 1
        if redirect_count > self.max_redirects:
            raise SSRFBlockedError(f"Exceeded maximum redirect limit ({self.max_redirects}).")

        resolved_url = urljoin(req.full_url, newurl)
        safe, reason = validate_url_ssrf(resolved_url)
        if not safe:
            raise SSRFBlockedError(f"Unsafe redirect blocked: {reason}")

        new_req = super().redirect_request(req, fp, code, msg, headers, resolved_url)
        if new_req is not None:
            new_req._sheildx_redirects = redirect_count
        return new_req


def safe_urlopen(
    url: str,
    headers: Optional[dict] = None,
    timeout: float = 2.5,
    max_redirects: int = 5,
):
    """
    Safely open an HTTP/HTTPS URL with:
      - Pre-flight SSRF & DNS-rebinding IP pinning
      - Per-hop redirect SSRF validation
      - Strict redirect count limit
    """
    safe, reason = validate_url_ssrf(url)
    if not safe:
        raise SSRFBlockedError(reason)

    ssl_ctx = ssl.create_default_context()
    opener = urllib.request.build_opener(
        _PinnedHTTPHandler(),
        _PinnedHTTPSHandler(context=ssl_ctx),
        _SafeRedirectHandler(max_redirects=max_redirects),
    )
    req = urllib.request.Request(url, headers=headers or {})
    return opener.open(req, timeout=timeout)


def safe_ssl_connect(hostname: str, port: int = 443, timeout: float = 2.5):
    """
    Validate hostname against SSRF, pin the resolved IP, and open a verified TLS socket.
    Returns the wrapped ssl.SSLSocket (caller must close or use as context manager).
    """
    safe, pinned_ip, reason = resolve_and_validate_host(hostname, port=port)
    if not safe:
        raise SSRFBlockedError(reason)
    if not pinned_ip:
        raise socket.gaierror(f"Could not resolve {hostname}")

    ctx = ssl.create_default_context()
    raw_sock = socket.create_connection((pinned_ip, port), timeout=timeout)
    try:
        return ctx.wrap_socket(raw_sock, server_hostname=hostname)
    except Exception:
        raw_sock.close()
        raise
