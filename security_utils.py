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

import http.client
import ipaddress
import re
import socket
import ssl
import urllib.error
import urllib.request
from typing import Optional, Tuple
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


def resolve_and_validate_host(hostname: str, port: Optional[int] = None) -> Tuple[bool, Optional[str], str]:
    """
    Resolve hostname once and validate EVERY returned IP against SSRF rules.
    Returns (is_safe, pinned_ip_or_none, reason).
    If DNS resolution fails (gaierror) for a syntactically public hostname,
    returns (True, None, "ok") so scan_url can still classify the unregistered domain.
    """
    ok, host_or_err = _check_hostname_syntax(hostname)
    if not ok:
        return False, None, host_or_err
    clean_host = host_or_err

    # If already an IP literal, we already validated it above
    literal_ip = _parse_obfuscated_ip(clean_host)
    if literal_ip is not None:
        return True, str(_unwrap_ip(literal_ip)), "ok"

    try:
        target_port = port or 80
        results = socket.getaddrinfo(clean_host, target_port, type=socket.SOCK_STREAM)
        pinned_ip: Optional[str] = None
        for result in results:
            ip_str = result[4][0].split("%")[0]
            try:
                ip_obj = ipaddress.ip_address(ip_str)
            except ValueError:
                continue
            blocked, reason = is_blocked_ip(ip_obj)
            if blocked:
                return False, None, f"SSRF blocked: {clean_host} resolves to {reason}."
            if pinned_ip is None:
                pinned_ip = str(_unwrap_ip(ip_obj))
        return True, pinned_ip, "ok"
    except socket.gaierror:
        # Unregistered / non-existent public-looking domain: safe to pass to static/ML scanner,
        # which marks dns_valid=False and does not perform an HTTP fetch.
        return True, None, "ok"
    except Exception:
        return False, None, "SSRF blocked: hostname validation failed."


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

class _PinnedHTTPConnection(http.client.HTTPConnection):
    """HTTPConnection that resolves, validates against SSRF, and pins the IP on connect."""

    def connect(self):
        safe, pinned_ip, reason = resolve_and_validate_host(self.host, self.port or 80)
        if not safe or not pinned_ip:
            raise SSRFBlockedError(reason if not safe else f"DNS resolution failed for {self.host}")
        self.sock = socket.create_connection((pinned_ip, self.port or 80), self.timeout, self.source_address)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection that pins the validated IP while preserving SNI/certificate validation."""

    def connect(self):
        safe, pinned_ip, reason = resolve_and_validate_host(self.host, self.port or 443)
        if not safe or not pinned_ip:
            raise SSRFBlockedError(reason if not safe else f"DNS resolution failed for {self.host}")
        raw_sock = socket.create_connection((pinned_ip, self.port or 443), self.timeout, self.source_address)
        self.sock = self._context.wrap_socket(raw_sock, server_hostname=self.host)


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
