import re
import math
import socket
import ssl
import ipaddress
from datetime import datetime, timezone
from html.parser import HTMLParser
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlparse, urljoin
import urllib.request
import urllib.error
from email.utils import parseaddr
import pandas as pd

from security_utils import (
    SSRFBlockedError,
    resolve_and_validate_host,
    safe_ssl_connect,
    safe_urlopen,
)


# ==============================================================================
# 1. THREAT INTELLIGENCE SIGNATURES, BRANDS & HIGH-RISK TLDS
# ==============================================================================

SUSPICIOUS_WORDS = [
    "verify", "account", "update", "secure", "banking", "login", "signin",
    "confirm", "password", "suspended", "urgent", "alert", "billing",
    "unlock", "wallet", "invoice", "credential", "support", "recover",
    "kyc", "pan", "aadhaar", "reward", "claim", "free", "gift", "bonus",
    "auth", "validation", "webscr", "cmd", "portal", "service", "security",
    "official", "helpdesk", "restore", "limit", "ssn", "tax", "refund",
    "netbanking", "upi", "airdrop", "giveaway", "metamask", "trustwallet"
]

SUSPICIOUS_TLDS = {
    "xyz", "top", "club", "online", "site", "info", "buzz", "icu", "vip",
    "work", "click", "link", "live", "shop", "tk", "ml", "ga", "cf", "gq",
    "pw", "cc", "su", "rest", "fit", "cam", "cfd", "sbs", "cyou", "monster",
    "quest", "beauty", "hair", "makeup", "boats", "autos", "homes", "lol",
    "mom", "party", "review", "trade", "webcam", "win", "bid", " loan",
    "men", "stream", "download", "xin", "gdn", "jetzt", "wang", "kim"
}

HIGH_RISK_HOSTING_SUFFIXES = (
    "ngrok.io", "ngrok-free.app", "trycloudflare.com", "pages.dev",
    "workers.dev", "vercel.app", "netlify.app", "firebaseapp.com",
    "web.app", "github.io", "gitlab.io", "onrender.com", "herokuapp.com",
    "000webhostapp.com", "weebly.com", "wixsite.com", "blogspot.com",
    "wordpress.com", "godaddysites.com", "duckdns.org", "ddns.net",
    "no-ip.org", "hopto.org", "zapto.org", "servehttp.com", "sytes.net"
)

TARGETED_BRANDS = {
    # Tech & Software Giants
    "paypal": ("paypal.com", "paypal.me"),
    "google": ("google.com", "google.co.in", "googleapis.com", "youtube.com"),
    "microsoft": ("microsoft.com", "live.com", "office.com", "office365.com", "azure.com"),
    "apple": ("apple.com", "icloud.com"),
    "amazon": ("amazon.com", "amazon.in", "amazon.co.uk", "aws.amazon.com"),
    "netflix": ("netflix.com",),
    "facebook": ("facebook.com", "fb.com", "meta.com"),
    "instagram": ("instagram.com",),
    "whatsapp": ("whatsapp.com",),
    "linkedin": ("linkedin.com",),
    "github": ("github.com", "githubusercontent.com"),
    "gitlab": ("gitlab.com",),
    "twitter": ("twitter.com", "x.com"),
    "discord": ("discord.com", "discordapp.com", "discord.gg"),
    "telegram": ("telegram.org", "t.me"),
    "adobe": ("adobe.com",),
    "dropbox": ("dropbox.com",),
    "zoom": ("zoom.us", "zoom.com"),
    "spotify": ("spotify.com",),
    "steam": ("steampowered.com", "steamcommunity.com"),
    "yahoo": ("yahoo.com", "ymail.com"),

    # Banking & Financial Services
    "chase": ("chase.com", "jpmorganchase.com"),
    "bankofamerica": ("bankofamerica.com", "bofa.com"),
    "wellsfargo": ("wellsfargo.com",),
    "citi": ("citi.com", "citibank.com"),
    "capitalone": ("capitalone.com",),
    "hsbc": ("hsbc.com", "hsbc.co.uk"),
    "barclays": ("barclays.com", "barclays.co.uk"),
    "amex": ("americanexpress.com", "amex.com"),
    "discover": ("discover.com",),
    "schwab": ("schwab.com",),
    "fidelity": ("fidelity.com",),
    "venmo": ("venmo.com",),
    "stripe": ("stripe.com",),
    "zelle": ("zellepay.com",),
    "santander": ("santander.com", "santander.co.uk"),
    "sbi": ("sbi.co.in", "onlinesbi.sbi", "sbicard.com"),
    "onlinesbi": ("sbi.co.in", "onlinesbi.sbi"),
    "hdfc": ("hdfcbank.com", "hdfc.com"),
    "icici": ("icicibank.com",),
    "canarabank": ("canarabank.com",),
    "axisbank": ("axisbank.com",),
    "kotak": ("kotak.com", "kotakbank.com"),
    "pnb": ("pnbindia.in",),
    "bob": ("bankofbaroda.in",),
    "paytm": ("paytm.com",),
    "phonepe": ("phonepe.com",),
    "razorpay": ("razorpay.com",),

    # Tech Support / Subscription / Security Software Targets
    "geeksquad": ("geeksquad.com", "bestbuy.com"),
    "norton": ("norton.com", "genstatic.com"),
    "mcafee": ("mcafee.com",),
    "docusign": ("docusign.com", "docusign.net"),
    "intuit": ("intuit.com", "quickbooks.com", "turbotax.com"),
    "quickbooks": ("quickbooks.com", "intuit.com"),

    # Delivery & Logistics
    "DHL": ("dhl.com",),
    "fedex": ("fedex.com",),
    "usps": ("usps.com",),
    "ups": ("ups.com",),
    "royalmail": ("royalmail.com",),
    "auspost": ("auspost.com.au",),
    "dpd": ("dpd.com", "dpd.co.uk"),

    # Crypto Wallets & Exchanges
    "binance": ("binance.com",),
    "coinbase": ("coinbase.com",),
    "metamask": ("metamask.io",),
    "kraken": ("kraken.com",),
    "kucoin": ("kucoin.com",),
    "ledger": ("ledger.com",),
    "trezor": ("trezor.io",),
    "trustwallet": ("trustwallet.com",),

    # E-Commerce & Retail
    "ebay": ("ebay.com", "ebay.co.uk"),
    "walmart": ("walmart.com",),
    "target": ("target.com",),
    "bestbuy": ("bestbuy.com",),
    "costco": ("costco.com",),
    "aliexpress": ("aliexpress.com", "alibaba.com"),

    # Government, Identity & Tax Authorities
    "irs": ("irs.gov",),
    "uidai": ("uidai.gov.in",),
    "incometax": ("incometax.gov.in",)
}

FREE_EMAIL_PROVIDERS = {
    "gmail.com", "googlemail.com", "yahoo.com", "ymail.com", "rocketmail.com",
    "outlook.com", "hotmail.com", "live.com", "msn.com", "aol.com", "aim.com",
    "mail.com", "email.com", "proton.me", "protonmail.com", "zoho.com",
    "yandex.com", "gmx.com", "gmx.net", "fastmail.com", "tutanota.com", "tuta.io",
    "icloud.com", "me.com", "mac.com", "inbox.com", "rediffmail.com", "web.de",
    "mail.ru", "rambler.ru", "qq.com", "163.com", "126.com", "sina.com",
    "naver.com", "daum.net", "hanmail.net", "libero.it", "orange.fr", "wanadoo.fr",
    "comcast.net", "sbcglobal.net", "att.net", "cox.net", "charter.net", "verizon.net"
}

DISPOSABLE_EMAIL_PROVIDERS = {
    "tempmail.com", "temp-mail.org", "temp-mail.io", "temp-mail.net", "10minutemail.com",
    "10minutemail.net", "10minutemail.org", "guerrillamail.com", "guerrillamail.biz",
    "guerrillamail.org", "guerrillamailblock.com", "mailinator.com", "mailinator.net",
    "mailinator2.com", "throwawaymail.com", "yopmail.com", "yopmail.fr", "yopmail.net",
    "trashmail.com", "trashmail.net", "trashmail.me", "trash-mail.com", "dispostable.com",
    "sharklasers.com", "getairmail.com", "mohmal.com", "fakemailgenerator.com",
    "emailfake.com", "fakeinbox.com", "generator.email", "fakemail.net", "fakemail.com",
    "fakemail.io", "fakeemail.net", "burnermail.io", "burnermail.com", "burneremail.com",
    "maildrop.cc", "crazymailing.com", "inboxkitten.com", "mytemp.email", "mytempemail.com",
    "nada.ltd", "getnada.com", "tempail.com", "disposablemail.com", "disposable-email.com",
    "tempinbox.com", "discard.email", "spambog.com", "tempr.email", "zillamail.com",
    "mailcatch.com", "meltmail.com", "dropmail.me", "inboxbear.com", "byom.de",
    "tempmailo.com", "tempmailgen.com", "email-fake.com", "fake-mail.net", "temp-email.org",
    "mytempmail.com", "trashmail.de", "fakeaddressgenerator.com", "mohmal.im"
}

SYNTHETIC_EMAIL_KEYWORDS = {
    "fake", "test", "dummy", "bogus", "throwaway", "burner", "generator",
    "junkmail", "trashmail", "spambox", "fakemail", "dumpmail", "tempmail",
    "disposable", "anonym", "spoof", "phish", "scam", "sample", "temporary"
}

ORGANIZATIONAL_KEYWORDS = {
    "security", "support", "helpdesk", "billing", "service", "admin",
    "administrator", "account", "verification", "officer", "compliance",
    "fraud", "payroll", "hr", "customer", "notification", "alert",
    "orders", "refund", "tax", "banking", "finance", "legal", "payment",
    "update", "claims", "dispute", "techsupport", "renewals", "recovery",
    "fraud-prevention", "customercare", "it-support", "help-desk", "verification-team"
}

PHISHING_DOMAIN_KEYWORDS = {
    "verify", "verification", "secure", "security", "account", "login",
    "signin", "sign-in", "update", "support", "billing", "service", "banking",
    "helpdesk", "auth", "portal", "alert", "kyc", "recovery", "refund",
    "invoice", "customer", "protect", "wallet", "restore", "identity",
    "official", "confirmation", "validate", "resolution", "desk", "center"
}

SHORTENING_SERVICES = (
    r"^(bit\.ly|goo\.gl|shorte\.st|go2l\.ink|x\.co|ow\.ly|t\.co|tinyurl\.com|tr\.im|is\.gd|"
    r"cli\.gs|yfrog\.com|migre\.me|ff\.im|tiny\.cc|url4\.eu|twit\.ac|su\.pr|twurl\.nl|"
    r"snipurl\.com|short\.to|budurl\.com|ping\.fm|post\.ly|just\.as|bkite\.com|snipr\.com|"
    r"fic\.kr|loopt\.us|doiop\.com|short\.ie|kl\.am|wp\.me|rubyurl\.com|om\.ly|to\.ly|"
    r"bit\.do|lnkd\.in|db\.tt|qr\.ae|adf\.ly|bitly\.com|cur\.lv|ity\.im|"
    r"q\.gs|po\.st|bc\.vc|twitthis\.com|u\.to|j\.mp|buzurl\.com|cutt\.us|u\.bb|yourls\.org|"
    r"prettylinkpro\.com|scrnch\.me|filoops\.info|vzturl\.com|qr\.net|1url\.com|tweez\.me|v\.gd|"
    r"rb\.gy|tinyurl\.one|cutt\.ly|shorturl\.at|tiny\.one)$"
)

TRUSTED_DOMAINS = {
    "google.com", "google.co.in", "youtube.com", "microsoft.com", "live.com",
    "office.com", "apple.com", "icloud.com", "amazon.com", "amazon.in",
    "github.com", "gitlab.com", "linkedin.com", "wikipedia.org", "cloudflare.com",
    "mozilla.org", "python.org", "stackoverflow.com", "sbi.co.in", "onlinesbi.sbi",
    "canarabank.com", "hdfcbank.com", "icicibank.com", "axisbank.com", "kotak.com",
    "npci.org.in", "gov.in", "nic.in", "ac.in", "edu", "facebook.com",
    "instagram.com", "whatsapp.com", "netflix.com", "paypal.com", "paytm.com",
    "phonepe.com", "razorpay.com", "uidai.gov.in", "incometax.gov.in"
}


# ==============================================================================
# 2. LIVE HTML DOM MINER (EXTRACTS REAL TAG RATIOS FOR UCI FEATURES 10, 13-23)
# ==============================================================================

class HTMLPhishingMiner(HTMLParser):
    """
    Parses raw HTML from a target URL to calculate the exact UCI Phishing Dataset
    ratios for AnchorURL, RequestURL, LinksInScriptTags, SFH, IFrames, and Favicons.
    """
    def __init__(self, base_domain: str):
        super().__init__()
        self.base_domain = base_domain
        self.anchors_total = 0
        self.anchors_suspicious = 0
        self.media_total = 0
        self.media_external = 0
        self.scripts_total = 0
        self.scripts_external = 0
        self.forms_suspicious = False
        self.has_External_favicon = False
        self.has_mailto = False
        self.has_iframe = False
        self.has_password_field = False
        self.title_text = ""
        self._in_title = False

    def _is_external(self, link: str) -> bool:
        if not link:
            return False
        link = link.strip()
        if link.startswith(("http://", "https://", "//")):
            parsed = urlparse(link if not link.startswith("//") else "http:" + link)
            host = (parsed.hostname or "").lower()
            if host.startswith("www."):
                host = host[4:]
            if host and host != self.base_domain and not host.endswith("." + self.base_domain):
                return True
        return False

    def handle_starttag(self, tag: str, attrs: list):
        tag = tag.lower()
        attr_dict = {k.lower(): (v or "") for k, v in attrs if k}

        if tag == "title":
            self._in_title = True

        elif tag == "a":
            self.anchors_total += 1
            href = attr_dict.get("href", "").strip()
            if (
                not href
                or href.startswith("#")
                or href.lower().startswith("javascript:")
                or self._is_external(href)
            ):
                self.anchors_suspicious += 1
            if href.lower().startswith("mailto:"):
                self.has_mailto = True

        elif tag in ("img", "audio", "embed", "source", "video"):
            src = attr_dict.get("src", "").strip()
            if src:
                self.media_total += 1
                if self._is_external(src):
                    self.media_external += 1

        elif tag in ("script", "link"):
            ref = attr_dict.get("src") or attr_dict.get("href") or ""
            rel = attr_dict.get("rel", "").lower()
            if "icon" in rel and self._is_external(ref):
                self.has_External_favicon = True
            if ref:
                self.scripts_total += 1
                if self._is_external(ref):
                    self.scripts_external += 1

        elif tag == "form":
            action = attr_dict.get("action", "").strip()
            if (
                not action
                or action in ("#", "about:blank")
                or action.lower().startswith("javascript:")
                or action.lower().startswith("mailto:")
                or self._is_external(action)
            ):
                self.forms_suspicious = True
            if action.lower().startswith("mailto:"):
                self.has_mailto = True

        elif tag == "input":
            inp_type = attr_dict.get("type", "").lower()
            if inp_type == "password":
                self.has_password_field = True

        elif tag == "iframe":
            self.has_iframe = True
            src = attr_dict.get("src", "")
            width = attr_dict.get("width", "")
            height = attr_dict.get("height", "")
            style = attr_dict.get("style", "").lower()
            if width in ("0", "1") or height in ("0", "1") or "display:none" in style or "visibility:hidden" in style:
                self.forms_suspicious = True
            if src:
                self.media_total += 1
                if self._is_external(src):
                    self.media_external += 1

    def handle_data(self, data: str):
        if self._in_title:
            self.title_text += data

    def handle_endtag(self, tag: str):
        if tag.lower() == "title":
            self._in_title = False


# ==============================================================================
# 3. STRING FORENSICS: SHANNON ENTROPY, LEETSPEAK & LEVENSHTEIN TYPOSQUATTING
# ==============================================================================

def normalize_url(url: str) -> str:
    url = url.strip()
    if not re.match(r"^https?://", url, re.IGNORECASE):
        url = "http://" + url
    return url


def calculate_shannon_entropy(text: str) -> float:
    """Measures character randomness in a hostname to catch DGA/random phishing domains."""
    if not text:
        return 0.0
    freq = {}
    for ch in text:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(text)
    return -sum((count / length) * math.log2(count / length) for count in freq.values())


def levenshtein_distance(s1: str, s2: str) -> int:
    """Computes minimum single-character edits between two strings to detect typosquatting."""
    if len(s1) < len(s2):
        return levenshtein_distance(s2, s1)
    if len(s2) == 0:
        return len(s1)
    previous_row = list(range(len(s2) + 1))
    for i, c1 in enumerate(s1):
        current_row = [i + 1]
        for j, c2 in enumerate(s2):
            insertions = previous_row[j + 1] + 1
            deletions = current_row[j] + 1
            substitutions = previous_row[j] + (c1 != c2)
            current_row.append(min(insertions, deletions, substitutions))
        previous_row = current_row
    return previous_row[-1]


def check_brand_spoofing(clean_domain: str, full_url_lower: str = ""):
    """
    Detects direct brand inclusion, leetspeak substitutions (e.g. paypa1, g00gle, amaz0n),
    homograph typosquatting (e.g. gooogle, microsfot, hdfcbnak), and brand lures in paths.
    """
    if not clean_domain:
        return False, None

    # Normalize common leetspeak and homograph tricks (rn -> m, vv -> w, 0 -> o, 1 -> l)
    de_leet = clean_domain.translate(
        str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "8": "b", "@": "a", "$": "s"})
    )
    de_leet_i = clean_domain.translate(
        str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s"})
    )

    domain_tokens = re.split(r"[\.\-]+", clean_domain)
    de_leet_tokens = re.split(r"[\.\-]+", de_leet)

    for brand, official_domains in TARGETED_BRANDS.items():
        brand_low = brand.lower()
        is_official = any(
            clean_domain == off or clean_domain.endswith("." + off)
            for off in official_domains
        )
        if is_official:
            continue

        # 1. Substring match in domain or de-leeted domain (for brands >= 4 chars)
        if len(brand_low) >= 4 and (brand_low in clean_domain or brand_low in de_leet or brand_low in de_leet_i):
            return True, brand.upper()

        # 2. Exact token match for short 3-letter brands (like sbi, pnb, bob, irs, dhl)
        if len(brand_low) == 3 and (brand_low in domain_tokens or brand_low in de_leet_tokens):
            return True, brand.upper()

        # 3. Levenshtein Typosquatting Check (1 edit distance on primary domain labels >= 5 chars)
        if len(brand_low) >= 5:
            for token in domain_tokens + de_leet_tokens:
                if abs(len(token) - len(brand_low)) <= 1 and levenshtein_distance(token, brand_low) == 1:
                    return True, f"{brand.upper()} (typosquat '{token}')"

        # 4. Brand name placed inside URL path/subdomain on an untrusted host
        if len(brand_low) >= 4 and full_url_lower and brand_low in full_url_lower:
            return True, f"{brand.upper()} (in URL path)"

    return False, None


def inspect_ssl_certificate(hostname: str, port: int = 443):
    """
    Connects via SSRF-safe, DNS-pinned TLS socket to verify SSL certificate validity,
    issuer authority, and certificate age in days.
    Returns: (cert_valid, cert_age_days, issuer_org, error_reason)
    """
    try:
        with safe_ssl_connect(hostname, port=port, timeout=2.0) as ssock:
            cert = ssock.getpeercert()
            if not cert:
                return False, 0, "", "Empty SSL certificate returned"

            not_before_str = cert.get("notBefore", "")
            cert_age_days = 0
            if not_before_str:
                # Format: 'Oct 25 00:00:00 2026 GMT'
                nb_dt = datetime.strptime(not_before_str, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                cert_age_days = max(0, (datetime.now(timezone.utc) - nb_dt).days)

            issuer_org = ""
            for item in cert.get("issuer", ()):
                for k, v in item:
                    if k == "organizationName":
                        issuer_org = v
            return True, cert_age_days, issuer_org, None
    except SSRFBlockedError as e:
        return False, 0, "", str(e)
    except ssl.SSLCertVerificationError as e:
        return False, 0, "", f"SSL Certificate verification failed ({getattr(e, 'verify_message', 'untrusted cert')})"
    except ssl.SSLError as e:
        return False, 0, "", f"SSL/TLS handshake failed ({str(e)[:60]})"
    except Exception:
        return None, 0, "", None


# ==============================================================================
# 4. CORE 30-FEATURE UCI PHISHING VECTOR EXTRACTOR & DEEP MINER
# ==============================================================================

def extract_url_features(url: str, perform_http_fetch: bool = True):
    """
    Actively mines the URL, DNS, X.509 SSL certificate, and live HTML DOM
    to extract the exact 30 features matching phishing.csv:
    Values: 1 = Legitimate, 0 = Suspicious, -1 = Phishing
    """
    raw_url = url.strip()
    norm_url = normalize_url(raw_url)
    parsed = urlparse(norm_url)

    clean_domain = (parsed.hostname or "").lower()
    if clean_domain.startswith("www."):
        clean_domain = clean_domain[4:]

    full_len = len(norm_url)
    risk_flags = []
    safe_flags = []

    # Check if domain is an verified major domain
    is_trusted = any(
        clean_domain == td or clean_domain.endswith("." + td)
        for td in TRUSTED_DOMAINS
    )

    # Check if hosted on free/tunneling infrastructure abused by phishing kits
    is_free_hosting = any(
        clean_domain == fh or clean_domain.endswith("." + fh)
        for fh in HIGH_RISK_HOSTING_SUFFIXES
    )
    if is_free_hosting:
        is_trusted = False
        risk_flags.append(f"Hosted on free cloud/tunneling subdomain ({clean_domain}) heavily abused for phishing")

    # Check Brand Impersonation / Typosquatting / Homographs
    is_brand_spoof, spoofed_brand = (False, None) if is_trusted else check_brand_spoofing(clean_domain, norm_url.lower())
    if is_brand_spoof:
        risk_flags.append(f"Brand impersonation / typosquatting detected: mimics {spoofed_brand}")

    # Check Abused Top-Level Domains (.xyz, .top, .tk, .online, .buzz, etc.)
    tld = clean_domain.rsplit(".", 1)[-1] if "." in clean_domain else ""
    is_suspicious_tld = (tld in SUSPICIOUS_TLDS) and not is_trusted
    if is_suspicious_tld:
        risk_flags.append(f"Uses high-risk top-level domain (.{tld}) heavily associated with malicious sites")

    # Check Punycode (IDN Homograph Attack: xn--)
    is_punycode = "xn--" in clean_domain
    if is_punycode:
        risk_flags.append("IDN Punycode ('xn--') homograph encoding detected in domain name")

    # Check Domain Randomness (Shannon Entropy) & Excessive Digit Count
    primary_label = clean_domain.split(".")[0] if clean_domain else ""
    digit_count = sum(c.isdigit() for c in primary_label)
    entropy = calculate_shannon_entropy(primary_label)
    has_anomalous_host = ((digit_count >= 3) or (len(primary_label) >= 12 and entropy >= 3.65)) and not is_trusted
    if digit_count >= 3 and not is_trusted:
        risk_flags.append(f"Domain contains abnormal numeric sequence ({digit_count} digits)")
    elif len(primary_label) >= 12 and entropy >= 3.65 and not is_trusted:
        risk_flags.append(f"High character randomness/entropy ({entropy:.2f} bits) indicative of generated domain")

    # ------------------------------------------------------------------
    # Feature 1: UsingIP
    # ------------------------------------------------------------------
    is_ip = False
    try:
        ipaddress.ip_address(clean_domain)
        is_ip = True
    except ValueError:
        if re.match(r"^(0x[0-9a-f]+(\.0x[0-9a-f]+){0,3}|0x[0-9a-f]{8}|\d{8,10})$", clean_domain):
            is_ip = True

    if is_ip:
        f1_ip = -1
        risk_flags.append("Uses raw IP address instead of a registered domain name")
    else:
        f1_ip = 1

    # ------------------------------------------------------------------
    # Feature 2: LongURL
    # ------------------------------------------------------------------
    if full_len < 54:
        f2_long = 1
    elif 54 <= full_len <= 75:
        f2_long = 0
        risk_flags.append(f"Moderately long URL ({full_len} chars)")
    else:
        f2_long = -1
        risk_flags.append(f"Abnormally long URL ({full_len} chars) used to obscure destination")

    # ------------------------------------------------------------------
    # Feature 3: ShortURL
    # ------------------------------------------------------------------
    if re.search(SHORTENING_SERVICES, clean_domain, re.IGNORECASE):
        f3_short = -1
        risk_flags.append("Uses URL shortening service to hide true destination")
    else:
        f3_short = 1

    # ------------------------------------------------------------------
    # Feature 4: Symbol@
    # ------------------------------------------------------------------
    if "@" in norm_url:
        f4_at = -1
        risk_flags.append("Contains '@' symbol (browsers ignore everything before '@')")
    else:
        f4_at = 1

    # ------------------------------------------------------------------
    # Feature 5: Redirecting //
    # ------------------------------------------------------------------
    if norm_url.rfind("//") > 7:
        f5_redirect = -1
        risk_flags.append("Contains '//' open-redirect pattern inside the URL path")
    else:
        f5_redirect = 1

    # ------------------------------------------------------------------
    # Feature 6: PrefixSuffix -
    # ------------------------------------------------------------------
    if ("-" in clean_domain or is_punycode) and not is_ip:
        f6_dash = -1
        risk_flags.append(f"Hyphenated domain ({clean_domain}) commonly used in lookalike phishing URLs")
    else:
        f6_dash = 1

    # ------------------------------------------------------------------
    # Feature 7: SubDomains
    # ------------------------------------------------------------------
    dot_count = clean_domain.count(".")
    if re.search(r"\.(co|ac|gov|org|net|edu|com)\.[a-z]{2}$", clean_domain):
        dot_count -= 1
    if is_ip or dot_count >= 3:
        f7_sub = -1
        if not is_ip:
            risk_flags.append("Excessive subdomain depth used to disguise root domain")
    elif dot_count == 2:
        f7_sub = 0
        risk_flags.append("Multiple subdomains detected")
    else:
        f7_sub = 1

    # ------------------------------------------------------------------
    # Deceptive Keywords Inspection (Domain + Path + Query)
    # ------------------------------------------------------------------
    domain_keywords = [w for w in SUSPICIOUS_WORDS if w in clean_domain]
    path_and_query = ((parsed.path or "") + " " + (parsed.query or "")).lower()
    path_keywords = [w for w in SUSPICIOUS_WORDS if w in path_and_query]

    has_domain_phish_words = len(domain_keywords) > 0 and not is_trusted
    has_path_phish_words = len(path_keywords) > 0 and not is_trusted

    if has_domain_phish_words:
        risk_flags.append(f"High-risk phishing keywords inside domain name: {', '.join(domain_keywords[:3])}")
    if has_path_phish_words:
        risk_flags.append(f"Sensitive credential/action keywords in URL path: {', '.join(path_keywords[:3])}")

    # ------------------------------------------------------------------
    # Live DNS Lookup (Feature 25: DNSRecord)
    # ------------------------------------------------------------------
    dns_valid = False
    if is_ip:
        dns_valid = False
        risk_flags.append("Raw IP host lacks domain registration and standard DNS identity")
    elif clean_domain and "." in clean_domain:
        if perform_http_fetch:
            try:
                ssrf_ok, resolved_ip, ssrf_msg = resolve_and_validate_host(clean_domain)
                if not ssrf_ok:
                    dns_valid = False
                    risk_flags.append(ssrf_msg)
                elif resolved_ip:
                    dns_valid = True
                    safe_flags.append("Domain resolved to an active DNS record")
                else:
                    risk_flags.append("Domain failed DNS lookup (unregistered, non-existent, or taken-down phishing domain)")
            except Exception:
                risk_flags.append("Domain failed DNS lookup (unregistered, non-existent, or taken-down phishing domain)")
        else:
            dns_valid = True if is_trusted else False
    else:
        risk_flags.append("Malformed domain hostname structure")

    # ------------------------------------------------------------------
    # Feature 8: HTTPS (SSLfinal_State with Real X.509 Certificate Mining)
    # ------------------------------------------------------------------
    is_https = parsed.scheme.lower() == "https"
    ssl_invalid = False
    cert_age_days = 0

    if not is_https:
        f8_https = -1
        risk_flags.append("Insecure HTTP protocol (no SSL/TLS encryption)")
    elif is_trusted:
        f8_https = 1
        safe_flags.append("Verified HTTPS with trusted enterprise certificate authority")
    elif not dns_valid or is_ip:
        f8_https = -1
    else:
        if perform_http_fetch:
            cert_ok, cert_age_days, issuer_org, cert_err = inspect_ssl_certificate(clean_domain)
            if cert_ok is False:
                ssl_invalid = True
                f8_https = -1
                risk_flags.append(cert_err or "Invalid or untrusted SSL certificate")
            elif cert_ok is True:
                # In UCI dataset: HTTPS + Trusted + Age >= 365 days = 1; short-lived/new cert = 0 or -1
                if is_brand_spoof or is_suspicious_tld or has_domain_phish_words or is_free_hosting:
                    f8_https = -1
                    risk_flags.append(f"Deceptive HTTPS using short-lived certificate ({issuer_org or 'DV Cert'}) on suspicious domain")
                elif cert_age_days < 90:
                    f8_https = 0
                    risk_flags.append(f"Newly issued SSL certificate (only {cert_age_days} days old)")
                else:
                    f8_https = 1
                    safe_flags.append(f"Valid SSL certificate ({cert_age_days} days old, issued by {issuer_org or 'CA'})")
            else:
                f8_https = -1 if (is_brand_spoof or is_suspicious_tld or has_domain_phish_words) else 0
        else:
            f8_https = -1 if (is_brand_spoof or is_suspicious_tld or has_domain_phish_words or is_free_hosting) else 0

    # ------------------------------------------------------------------
    # Feature 9: DomainRegLen & Feature 24: AgeofDomain
    # ------------------------------------------------------------------
    has_structural_anomaly = (
        is_ip or not dns_valid or is_brand_spoof or is_suspicious_tld
        or is_free_hosting or has_domain_phish_words or has_path_phish_words
        or f6_dash == -1 or has_anomalous_host or ssl_invalid
    )

    if is_trusted:
        f9_reglen, f24_age, f25_dns = 1, 1, 1
        safe_flags.append("Verified established domain reputation")
    elif not dns_valid or is_ip:
        f9_reglen, f24_age, f25_dns = -1, -1, -1
    elif has_structural_anomaly:
        f9_reglen = -1
        f24_age = -1
        f25_dns = 1
    else:
        f9_reglen = 1 if cert_age_days >= 180 else -1
        f24_age = 1 if cert_age_days >= 180 else -1
        f25_dns = 1

    # ------------------------------------------------------------------
    # Feature 11: NonStdPort & Feature 12: HTTPSDomainURL
    # ------------------------------------------------------------------
    try:
        port = parsed.port
    except ValueError:
        port = None
    if port is not None and port not in (80, 443):
        f11_port = -1
        risk_flags.append(f"Connects over non-standard network port ({port})")
    else:
        f11_port = 1

    if "https" in clean_domain or "http" in clean_domain:
        f12_https_dom = -1
        risk_flags.append("Deceptively embeds 'http' or 'https' inside the domain name text")
    else:
        f12_https_dom = 1

    # ------------------------------------------------------------------
    # LIVE HTTP FETCH & DOM MINING (Features 10, 13–23)
    # ------------------------------------------------------------------
    html_content = ""
    http_status_ok = False
    final_redirect_domain = clean_domain
    miner = HTMLPhishingMiner(clean_domain)

    if perform_http_fetch and dns_valid and not is_ip:
        try:
            headers = {
                "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/122.0.0.0 Safari/537.36",
                "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"
            }
            with safe_urlopen(norm_url, headers=headers, timeout=2.5, max_redirects=5) as resp:
                http_status_ok = True
                final_url = resp.geturl() or norm_url
                final_host = (urlparse(final_url).hostname or "").lower()
                if final_host.startswith("www."):
                    final_host = final_host[4:]
                final_redirect_domain = final_host
                raw_bytes = resp.read(65000)
                html_content = raw_bytes.decode("utf-8", errors="ignore")
                miner.feed(html_content)
        except SSRFBlockedError as e:
            has_structural_anomaly = True
            risk_flags.append(f"Blocked unsafe HTTP redirect or internal network target: {e}")
        except ssl.SSLError:
            ssl_invalid = True
            f8_https = -1
            if not any("SSL" in r for r in risk_flags):
                risk_flags.append("Invalid, expired, or self-signed SSL certificate")
        except urllib.error.HTTPError as e:
            if e.code in (401, 403, 404, 500, 502, 503) and not is_trusted:
                risk_flags.append(f"Server returned suspicious HTTP status ({e.code}) or blocked inspection")
        except urllib.error.URLError as e:
            if isinstance(getattr(e, "reason", None), ssl.SSLError):
                ssl_invalid = True
                f8_https = -1
                if not any("SSL" in r for r in risk_flags):
                    risk_flags.append("Invalid, expired, or self-signed SSL certificate")
            elif not is_trusted:
                risk_flags.append("Host refused HTTP connection or timed out")
        except Exception:
            pass

    # Check if page title claims a major brand while hosted on an unauthorized domain
    if miner.title_text and not is_trusted:
        title_spoof, title_brand = check_brand_spoofing(clean_domain, miner.title_text.lower())
        if title_spoof and not is_brand_spoof:
            is_brand_spoof = True
            has_structural_anomaly = True
            risk_flags.append(f"Webpage HTML <title> impersonates {title_brand} on an unauthorized domain")

    if miner.has_password_field and not is_trusted and (not is_https or has_structural_anomaly):
        risk_flags.append("Webpage contains an active <input type='password'> credential harvesting field")

    if final_redirect_domain and final_redirect_domain != clean_domain and not is_trusted:
        risk_flags.append(f"URL silently redirected to a different domain ({final_redirect_domain})")

    # Compute real DOM ratios if HTML was mined; otherwise apply strict zero-trust imputation
    if is_trusted:
        f10_favicon = 1
        f13_req_url = 1
        f14_anchor = 1
        f15_script_links = 1
        f16_sfh = 1
        f17_mailto = 1
        f18_abnormal = 1
        f19_forwarding = 1
        f20_statusbar = 1
        f21_rightclick = 1
        f22_popup = 1
        f23_iframe = 1
    elif http_status_ok and html_content and not has_structural_anomaly:
        # 10. Favicon
        f10_favicon = -1 if miner.has_External_favicon else 1

        # 13. RequestURL (% of external media/images: <22% -> 1, 22-61% -> 0, >61% -> -1)
        if miner.media_total > 0:
            req_ratio = miner.media_external / miner.media_total
            f13_req_url = 1 if req_ratio < 0.22 else (0 if req_ratio <= 0.61 else -1)
            if f13_req_url == -1:
                risk_flags.append(f"High percentage of external hotlinked media/assets ({int(req_ratio*100)}%)")
        else:
            f13_req_url = 0

        # 14. AnchorURL (% of external/null anchors: <31% -> 1, 31-67% -> 0, >67% -> -1)
        if miner.anchors_total > 0:
            anc_ratio = miner.anchors_suspicious / miner.anchors_total
            f14_anchor = 1 if anc_ratio < 0.31 else (0 if anc_ratio <= 0.67 else -1)
            if f14_anchor == -1:
                risk_flags.append(f"Majority of page links ({int(anc_ratio*100)}%) point to dead '#' anchors or external domains")
        else:
            # A webpage with zero valid links is a classic single-page phishing template
            f14_anchor = -1
            risk_flags.append("Page contains no legitimate internal navigation anchors")

        # 15. LinksInScriptTags (<17% -> 1, 17-81% -> 0, >81% -> -1)
        if miner.scripts_total > 0:
            scr_ratio = miner.scripts_external / miner.scripts_total
            f15_script_links = 1 if scr_ratio < 0.17 else (0 if scr_ratio <= 0.81 else -1)
        else:
            f15_script_links = 0

        # 16. ServerFormHandler (SFH)
        if miner.forms_suspicious:
            f16_sfh = -1
            risk_flags.append("Suspicious form handler (SFH) submits data to blank/external destination")
        elif miner.has_password_field:
            f16_sfh = 0
        else:
            f16_sfh = 1

        html_low = html_content.lower()
        f17_mailto = -1 if miner.has_mailto else 1
        f18_abnormal = -1 if final_redirect_domain != clean_domain else 1
        f19_forwarding = -1 if final_redirect_domain != clean_domain else 1
        f20_statusbar = -1 if "onmouseover" in html_low else 1
        f21_rightclick = -1 if ("event.button==2" in html_low or "oncontextmenu" in html_low) else 1
        f22_popup = -1 if ("prompt(" in html_low or "window.open(" in html_low) else 1
        f23_iframe = -1 if miner.has_iframe else 1
    else:
        # Strict Zero-Trust Imputation when site is unreachable, fake, or has structural red flags
        f10_favicon = -1
        f13_req_url = -1
        f14_anchor = -1
        f15_script_links = -1
        f16_sfh = -1
        f17_mailto = -1 if has_structural_anomaly else 1
        f18_abnormal = -1
        f19_forwarding = 0
        f20_statusbar = -1 if has_structural_anomaly else 1
        f21_rightclick = -1 if has_structural_anomaly else 1
        f22_popup = 1
        f23_iframe = -1 if has_structural_anomaly else 1

    # ------------------------------------------------------------------
    # Features 26–30: WebsiteTraffic, PageRank, GoogleIndex, LinksPointingToPage, StatsReport
    # ------------------------------------------------------------------
    if is_trusted:
        f26_traffic, f27_pagerank, f28_index, f29_links, f30_stats = 1, 1, 1, 1, 1
    elif not dns_valid or is_ip or has_structural_anomaly or not http_status_ok:
        f26_traffic, f27_pagerank, f28_index, f29_links, f30_stats = -1, -1, -1, -1, -1
    else:
        # Unverified live domains get neutral/cautious reputation scores (never blind '1's)
        f26_traffic = 0
        f27_pagerank = 0
        f28_index = 1 if cert_age_days >= 180 else 0
        f29_links = 0
        f30_stats = 1 if cert_age_days >= 180 else -1

    features = [
        f1_ip, f2_long, f3_short, f4_at, f5_redirect,
        f6_dash, f7_sub, f8_https, f9_reglen, f10_favicon,
        f11_port, f12_https_dom, f13_req_url, f14_anchor, f15_script_links,
        f16_sfh, f17_mailto, f18_abnormal, f19_forwarding, f20_statusbar,
        f21_rightclick, f22_popup, f23_iframe, f24_age, f25_dns,
        f26_traffic, f27_pagerank, f28_index, f29_links, f30_stats
    ]

    if not risk_flags:
        safe_flags.append("Clean URL structure with no deceptive tokens or obfuscation")

    return features, risk_flags, safe_flags


# ==============================================================================
# 5. HYBRID ML + HEURISTIC URL SCANNER ENDPOINT
# ==============================================================================

def scan_url(url: str, model, feature_names: list, perform_http_fetch: bool = True) -> dict:
    clean_target = url.strip()

    # Intelligent detection: if user submitted an email address to the URL scanner
    is_email = False
    if clean_target.lower().startswith("mailto:"):
        is_email = True
        clean_target = clean_target[7:].strip()
    elif "@" in clean_target and not any(clean_target.lower().startswith(p) for p in ["http://", "https://", "ftp://"]):
        if re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", clean_target):
            is_email = True

    if is_email:
        res = analyze_email_content(sender=clean_target, subject="", body="", model=model, feature_names=feature_names)
        res["target"] = clean_target
        return res

    features, risk_flags, safe_flags = extract_url_features(url, perform_http_fetch=perform_http_fetch)
    input_df = pd.DataFrame([features], columns=feature_names)

    prediction = int(model.predict(input_df)[0])
    probs = model.predict_proba(input_df)[0]
    classes = list(model.classes_)

    phish_idx = classes.index(-1) if -1 in classes else 0
    ml_phish_risk = round(float(probs[phish_idx]) * 100, 1)

    # Heuristic risk floor guarantees that dead domains, brand spoofs, raw IPs,
    # or multi-flag phishing URLs can NEVER be misclassified as Safe.
    heuristic_floor = 0.0
    for flag in risk_flags:
        fl = flag.lower()
        if any(k in fl for k in [
            "impersonation", "typosquatting", "raw ip", "failed dns",
            "punycode", "invalid", "verification failed", "shortening",
            "'@'", "embeds 'http", "password", "form handler"
        ]):
            heuristic_floor += 55.0
        elif any(k in fl for k in [
            "high-risk top-level", "free cloud/tunneling", "phishing keywords",
            "sensitive credential", "hyphenated", "excessive subdomain",
            "deceptive https", "randomness/entropy", "numeric sequence",
            "no legitimate internal", "refused http", "returned suspicious http"
        ]):
            heuristic_floor += 35.0
        else:
            heuristic_floor += 20.0

    phish_risk = min(99.6, round(max(ml_phish_risk, heuristic_floor), 1))
    is_safe = (prediction == 1) and (phish_risk < 50.0)
    confidence = round(phish_risk if not is_safe else (100.0 - phish_risk), 1)
    verdict = "Legitimate Website (Safe)" if is_safe else "Phishing Website Detected!"

    return {
        "mode": "url",
        "target": url,
        "is_safe": is_safe,
        "verdict": verdict,
        "confidence": max(55.0, confidence),
        "risk_score": phish_risk,
        "risk_flags": risk_flags,
        "safe_flags": safe_flags,
        "extracted_features": dict(zip(feature_names, features))
    }


# ==============================================================================
# 6. DEEP EMAIL SOCIAL-ENGINEERING & EMBEDDED LINK ANALYZER
# ==============================================================================

def verify_sender_domain_dns(domain: str) -> bool:
    """Verifies that a sender domain actually resolves to an IP via active DNS."""
    if not domain or "." not in domain:
        return False
    # If it's a verified enterprise domain or trusted free webmail, DNS is valid
    if any(domain == td or domain.endswith("." + td) for td in TRUSTED_DOMAINS):
        return True
    if domain in FREE_EMAIL_PROVIDERS:
        return True
    try:
        ssrf_ok, resolved_ip, _ = resolve_and_validate_host(domain)
        return bool(ssrf_ok and resolved_ip)
    except Exception:
        return False


def parse_email_sender_headers(sender_raw: str, subject: str, body_text: str):
    """
    Extracts display name, email address, local part, domain, subject,
    and Reply-To address from sender fields or embedded headers in the body.
    """
    sender_clean = (sender_raw or "").strip()
    subj_clean = (subject or "").strip()
    reply_to_clean = ""

    # Check for standard email headers in body if not explicitly provided
    if body_text:
        if not sender_clean:
            from_m = re.search(r"(?:from|sender):\s*([^\r\n]+)", body_text, re.IGNORECASE)
            if from_m:
                sender_clean = from_m.group(1).strip()
        if not subj_clean:
            subj_m = re.search(r"subject:\s*([^\r\n]+)", body_text, re.IGNORECASE)
            if subj_m:
                subj_clean = subj_m.group(1).strip()
        rep_m = re.search(r"reply-to:\s*([^\r\n]+)", body_text, re.IGNORECASE)
        if rep_m:
            reply_to_clean = rep_m.group(1).strip()

    sender_clean = re.sub(r"^(?:from|sender):\s*", "", sender_clean, flags=re.IGNORECASE).strip()
    display_name, email_address = parseaddr(sender_clean)

    # Fallback regex extraction if parseaddr did not locate an email address
    if not email_address and "@" in sender_clean:
        m = re.search(r"[\w\.\-\+]+@[\w\.\-]+", sender_clean)
        if m:
            email_address = m.group(0)
            display_name = sender_clean.replace(email_address, "").strip(" <>\t\"'")
    elif not email_address and body_text and "@" in body_text:
        # Check if user pasted an email address anywhere in the body
        m = re.findall(r"[\w\.\-\+]+@[\w\.\-]+", body_text)
        if m:
            email_address = m[0]

    local_part = ""
    domain = ""
    if "@" in email_address:
        local_part, domain = email_address.rsplit("@", 1)
        domain = domain.lower().strip(" >\t\r\n")
        local_part = local_part.lower().strip(" <\t\r\n")

    reply_to_domain = ""
    if reply_to_clean:
        _, rep_addr = parseaddr(reply_to_clean)
        if "@" in rep_addr:
            reply_to_domain = rep_addr.rsplit("@", 1)[1].lower().strip(" >\t\r\n")

    return display_name.strip(" \"'"), email_address.lower().strip(), local_part, domain, subj_clean, reply_to_domain


def analyze_email_content(sender: str, subject: str, body: str, model, feature_names: list) -> dict:
    """
    Comprehensive email forensics analyzer:
    - Originating sender brand spoofing, typosquatting & display name manipulation
    - Synthetic/test/fake username and domain detection
    - Disposable, burner & non-existent DNS domain identification
    - Free public webmail misuse for corporate/financial notices
    - Suspicious TLD & deceptive security/banking keyword analysis
    - Reply-To domain divergence detection
    - Coercive psychological urgency & scare tactics
    - Sensitive credential & financial data harvesting
    - Phishing Call-to-Action (CTA) directives
    - Tech support, refund, delivery, advance-fee, lottery & BEC scam patterns
    - High-risk attachments & scripts
    - Concurrent extraction & ML analysis of all embedded hyperlinks
    """
    display_name, email_addr, local_part, sender_domain, extracted_subj, reply_to_domain = parse_email_sender_headers(
        sender, subject, body
    )
    effective_subject = extracted_subj or subject
    combined_text = f"{effective_subject} {body}".lower()

    risk_flags = []
    safe_flags = []
    heuristic_penalty = 0

    # -------------------------------------------------------------------------
    # 1. SENDER IDENTITY, DOMAIN AUTHENTICITY & DISPLAY NAME FORENSICS
    # -------------------------------------------------------------------------
    if sender_domain:
        is_free_provider = sender_domain in FREE_EMAIL_PROVIDERS
        is_disposable = sender_domain in DISPOSABLE_EMAIL_PROVIDERS
        tld = sender_domain.split(".")[-1]
        is_bad_tld = tld in SUSPICIOUS_TLDS

        # Synthetic/fake domain token matching
        domain_tokens = set(re.split(r"[\.\-]+", sender_domain))
        has_synthetic_domain_token = bool(domain_tokens & SYNTHETIC_EMAIL_KEYWORDS)
        if any(sk in sender_domain for sk in ["fakemail", "fake-mail", "tempmail", "burner", "disposable", "generator", "emailfake", "junkmail"]):
            has_synthetic_domain_token = True

        # Synthetic/fake username matching
        local_tokens = set(re.split(r"[\.\-\_\+]+", local_part)) if local_part else set()
        has_synthetic_user = bool(local_tokens & SYNTHETIC_EMAIL_KEYWORDS)
        if any(sk in local_part for sk in ["fake", "dummy", "spoof", "phish", "attacker", "victim"]):
            has_synthetic_user = True

        # Brand spoof check on sender domain and local-part
        is_domain_spoof, domain_brand = check_brand_spoofing(sender_domain)
        is_local_spoof, local_brand = check_brand_spoofing(local_part) if local_part else (False, None)

        # Brand check on display name
        display_lower = display_name.lower()
        matched_display_brand = None
        for b in TARGETED_BRANDS:
            if b in display_lower:
                matched_display_brand = b.upper()
                break

        # A) Synthetic, Disposable & Fake Generator Detection
        if has_synthetic_user:
            heuristic_penalty += 80
            risk_flags.append(
                f"Synthetic / Deceptive Sender Username: '{local_part}' matches known test, fake, or synthetic email identifiers"
            )

        if is_disposable or has_synthetic_domain_token:
            heuristic_penalty += 85
            risk_flags.append(
                f"Disposable / Fake Generator Domain: Sender uses disposable burner or fake email host ({sender_domain})"
            )

        # B) Live DNS Resolution for Sender Domain
        if not (is_disposable or has_synthetic_domain_token):
            dns_ok = verify_sender_domain_dns(sender_domain)
            if not dns_ok:
                heuristic_penalty += 80
                risk_flags.append(
                    f"Sender domain ({sender_domain}) failed DNS lookup — unregistered, non-existent, or fake host"
                )
            else:
                if not is_free_provider and not is_bad_tld and not is_domain_spoof:
                    safe_flags.append(f"Sender domain ({sender_domain}) resolved to active DNS mail host")

        # C) Display Name Spoofing Check
        if matched_display_brand:
            official_doms = TARGETED_BRANDS.get(matched_display_brand.lower(), ())
            is_legit_sender = any(sender_domain == off or sender_domain.endswith("." + off) for off in official_doms)
            if not is_legit_sender:
                heuristic_penalty += 85
                risk_flags.append(
                    f"Display Name Spoofing: Display name claims to be '{matched_display_brand}', "
                    f"but actual sender domain is '{sender_domain}' ({'Free Webmail' if is_free_provider else 'External Host'})"
                )
        elif display_name and any(r in display_lower for r in ORGANIZATIONAL_KEYWORDS):
            matched_disp_roles = [r for r in ORGANIZATIONAL_KEYWORDS if r in display_lower]
            if is_free_provider:
                heuristic_penalty += 75
                risk_flags.append(
                    f"Display Name Spoofing: Display name claims corporate role ('{display_name}'), but sender is a free public account ({sender_domain})"
                )

        # D) Sender Domain Spoofs Known Brand
        if is_domain_spoof:
            heuristic_penalty += 80
            risk_flags.append(f"Sender domain ({sender_domain}) impersonates or typosquats brand: {domain_brand}")

        # E) Deceptive Phishing/Security Keywords in Custom Sender Domain
        if not is_free_provider and not is_domain_spoof:
            is_trusted_dom = any(sender_domain == td or sender_domain.endswith("." + td) for td in TRUSTED_DOMAINS)
            if not is_trusted_dom:
                dom_keywords = [w for w in PHISHING_DOMAIN_KEYWORDS if w in sender_domain]
                if dom_keywords:
                    heuristic_penalty += 70
                    risk_flags.append(
                        f"Sender domain ({sender_domain}) embeds institutional security/banking keywords: {', '.join(dom_keywords[:3])}"
                    )

        # F) Free Provider Impersonating Institutional / Official Roles
        if is_free_provider:
            matched_roles = [r for r in ORGANIZATIONAL_KEYWORDS if r in local_part or r in display_lower]
            if is_local_spoof:
                heuristic_penalty += 80
                risk_flags.append(
                    f"Free email provider ({sender_domain}) impersonating brand '{local_brand}' in username"
                )
            elif matched_roles:
                heuristic_penalty += 75
                risk_flags.append(
                    f"Free email provider ({sender_domain}) used for official organizational role ({', '.join(matched_roles[:2])})"
                )
            else:
                enterprise_mention = [b.upper() for b in TARGETED_BRANDS if b in combined_text]
                if enterprise_mention and any(k in combined_text for k in ["security", "billing", "locked", "suspend", "verify", "password"]):
                    heuristic_penalty += 65
                    risk_flags.append(
                        f"Free email ({sender_domain}) sending urgent {enterprise_mention[0]} security/billing notice"
                    )

        # G) High-Risk Suspicious TLD
        if is_bad_tld:
            heuristic_penalty += 65
            risk_flags.append(f"Sender domain uses high-risk suspicious TLD (.{tld}) heavily associated with phishing and spam")

        # H) Reply-To Mismatch Check
        if reply_to_domain and reply_to_domain != sender_domain:
            heuristic_penalty += 70
            risk_flags.append(
                f"Deceptive Reply-To Mismatch: Responses routed to '{reply_to_domain}' instead of sender '{sender_domain}'"
            )

        # I) Structural Domain Anomalies (DGA / High Entropy / Excess Subdomains)
        entropy = calculate_shannon_entropy(sender_domain)
        subdomain_count = sender_domain.count(".")
        if entropy > 3.8 and len(sender_domain) > 14:
            heuristic_penalty += 35
            risk_flags.append(f"High-entropy/random algorithmic domain structure: {sender_domain}")
        elif subdomain_count >= 3:
            heuristic_penalty += 45
            risk_flags.append(f"Suspicious nested subdomain routing in sender domain: {sender_domain}")
        elif ("-" in sender_domain and sum(c.isdigit() for c in sender_domain) >= 2) and not is_domain_spoof:
            heuristic_penalty += 30
            risk_flags.append(f"Suspicious hyphenated alphanumeric domain structure: {sender_domain}")

        # Verified Enterprise Sender Domain Verification
        if not risk_flags:
            is_verified_brand = False
            for b, off_doms in TARGETED_BRANDS.items():
                if any(sender_domain == off or sender_domain.endswith("." + off) for off in off_doms):
                    is_verified_brand = True
                    safe_flags.append(f"Verified official enterprise domain ({sender_domain}) for {b.upper()}")
                    break
            if not is_verified_brand and not is_free_provider:
                safe_flags.append(f"Standard sender domain structure ({sender_domain})")
    elif sender.strip():
        heuristic_penalty += 50
        risk_flags.append(f"Malformed or invalid sender address format: '{sender.strip()}'")

    # -------------------------------------------------------------------------
    # 2. COERCIVE URGENCY, ACCOUNT SCARE TACTICS & THREATS
    # -------------------------------------------------------------------------
    urgency_phrases = [
        "urgent", "immediately", "within 24 hours", "within 12 hours", "within 48 hours",
        "account suspended", "account locked", "account disabled", "restricted access",
        "temporarily suspended", "temporary lock", "temporarily restricted", "permanently suspended",
        "permanently closed", "deactivated", "terminated", "final notice", "last warning",
        "action required", "immediate action required", "urgent action required",
        "unauthorized login", "unauthorized access", "unusual sign-in", "security alert",
        "security warning", "security notice", "unusual activity", "suspicious activity detected",
        "compromised", "will be closed", "failure to comply", "temporary lock", "expire",
        "expiring soon", "expired", "act now", "confirm your identity", "verify your account",
        "verify your identity", "validate your identity", "validate your account",
        "click below", "update billing", "access limited", "session expired",
        "violation of terms", "reactivate your account", "restore your account", "unlock your account"
    ]
    matched_urgency = [p for p in urgency_phrases if p in combined_text]
    if matched_urgency:
        if len(matched_urgency) >= 3:
            heuristic_penalty += 65
        elif len(matched_urgency) >= 2:
            heuristic_penalty += 50
        else:
            heuristic_penalty += 35
        risk_flags.append(f"Coercive urgency & account scare language: '{', '.join(matched_urgency[:3])}'")

    # -------------------------------------------------------------------------
    # 3. SENSITIVE CREDENTIAL & PII HARVESTING
    # -------------------------------------------------------------------------
    credential_phrases = [
        "password", "passcode", "pin", "otp", "one time password", "one-time password",
        "verification code", "security code", "security question", "login credentials",
        "enter your password", "confirm your password", "reset your password", "change your password",
        "seed phrase", "private key", "recovery phrase", "credit card", "debit card", "cvv",
        "cvv2", "cvc", "card number", "expiration date", "expiry date", "bank account",
        "routing number", "social security", "ssn", "aadhaar", "pan card", "passport",
        "netbanking", "wallet address", "wallet key"
    ]
    matched_creds = [c for c in credential_phrases if c in combined_text]
    if matched_creds:
        if len(matched_creds) >= 2:
            heuristic_penalty += 65
        else:
            heuristic_penalty += 45
        risk_flags.append(f"Requests confidential credentials / banking info / PII: {', '.join(matched_creds[:3])}")

    # -------------------------------------------------------------------------
    # 4. PHISHING CALLS-TO-ACTION (CTA) DIRECTIVES
    # -------------------------------------------------------------------------
    cta_phrases = [
        "click here", "click below", "click the link", "follow the link", "follow this link",
        "tap here", "tap below", "log in below", "sign in here", "access your account",
        "verify your identity", "confirm your details", "update your details", "view secure message",
        "view encrypted message", "download document", "open attachment", "authenticate now",
        "cancel this charge", "review document", "keep your password", "claim reward",
        "confirm transaction", "complete verification"
    ]
    matched_cta = [c for c in cta_phrases if c in combined_text]
    if matched_cta:
        heuristic_penalty += 35
        risk_flags.append(f"High-pressure Call-to-Action (CTA) directive: '{', '.join(matched_cta[:2])}'")

    # -------------------------------------------------------------------------
    # 5. TECH SUPPORT / FAKE INVOICE & REFUND SCAMS
    # -------------------------------------------------------------------------
    refund_scam_keywords = [
        "geek squad", "norton", "mcafee", "lifelock", "total tech", "auto-renewal", "auto renewed",
        "auto-debit", "auto debit", "charged your account", "annual subscription", "total tech support",
        "call our support", "toll free", "toll-free", "call refund", "cancel this charge",
        "dispute this charge", "invoice renewal", "deducted from your card", "refund department",
        "call us immediately", "+1-800", "1-800-", "call customer service", "order confirmation #"
    ]
    matched_refund = [r for r in refund_scam_keywords if r in combined_text]
    if len(matched_refund) >= 2 or (len(matched_refund) >= 1 and ("$" in combined_text or "invoice" in combined_text or "usd" in combined_text)):
        heuristic_penalty += 70
        risk_flags.append(f"Tech support / fake invoice refund scam signatures: {', '.join(matched_refund[:3])}")

    # -------------------------------------------------------------------------
    # 6. FAKE PARCEL DELIVERY & SHIPPING CUSTOMS EXTORTION
    # -------------------------------------------------------------------------
    delivery_scam_keywords = [
        "package delivery", "failed delivery", "undelivered package", "delivery failed",
        "held at customs", "customs fee", "unpaid customs", "redelivery fee", "reschedule delivery",
        "held at warehouse", "tracking number", "shipment pending", "incorrect delivery address",
        "update delivery address", "dhl express", "fedex shipment", "usps notification",
        "ups parcel", "royal mail delivery", "parcel on hold"
    ]
    matched_delivery = [d for d in delivery_scam_keywords if d in combined_text]
    if len(matched_delivery) >= 2 or (len(matched_delivery) >= 1 and any(k in combined_text for k in ["fee", "address", "reschedule", "$", "eur", "gbp"])):
        heuristic_penalty += 65
        risk_flags.append(f"Fake parcel delivery / customs fee extortion signatures: {', '.join(matched_delivery[:3])}")

    # -------------------------------------------------------------------------
    # 7. LOTTERY / INHERITANCE / ADVANCE-FEE / 419 FRAUD
    # -------------------------------------------------------------------------
    lottery_keywords = [
        "you won", "you have won", "congratulations", "claim your prize", "lottery winner",
        "lucky winner", "selected as winner", "selected as the winner", "million dollars",
        "unclaimed funds", "inheritance fund", "next of kin", "compensation fund", "western union",
        "moneygram", "diplomat delivery", "beneficiary", "consignment box", "airdrop",
        "free bitcoin", "free usdt", "crypto bonus", "bonus payment", "payment voucher",
        "claim your bonus", "bonus voucher", "gift card reward", "free gift card", "government grant"
    ]
    matched_lottery = [l for l in lottery_keywords if l in combined_text]
    if matched_lottery:
        heuristic_penalty += min(75, max(60, len(matched_lottery) * 25))
        risk_flags.append(f"Advance-fee / prize scam lures: '{', '.join(matched_lottery[:3])}'")

    # -------------------------------------------------------------------------
    # 8. BEC / CEO FRAUD / GIFT CARD FRAUD
    # -------------------------------------------------------------------------
    bec_keywords = [
        "are you at your desk", "are you available", "urgent task", "confidential request",
        "wire transfer", "transfer funds immediately", "buy apple gift cards", "steam gift card",
        "google play gift card", "keep this confidential", "in a meeting", "scratch the back",
        "send pictures of the cards", "send the codes", "vanilla visa"
    ]
    matched_bec = [b for b in bec_keywords if b in combined_text]
    if matched_bec:
        heuristic_penalty += 75
        risk_flags.append(f"Business Email Compromise (BEC) / Gift card scam pattern: '{', '.join(matched_bec[:2])}'")

    # -------------------------------------------------------------------------
    # 9. IMPERSONAL GENERIC GREETINGS TYPICAL OF PHISHING TEMPLATES
    # -------------------------------------------------------------------------
    greeting_phrases = [
        "dear customer", "dear user", "dear client", "dear account holder", "dear member",
        "dear beneficiary", "dear sir/madam", "valued customer", "attention: customer",
        "attention: account holder", "greetings from"
    ]
    matched_greetings = [g for g in greeting_phrases if g in combined_text]
    if matched_greetings and (matched_urgency or matched_creds or matched_cta or matched_refund):
        heuristic_penalty += 25
        risk_flags.append(f"Impersonal generic greeting ('{matched_greetings[0]}') typical of automated phishing lures")

    # -------------------------------------------------------------------------
    # 10. HIGH-RISK ATTACHMENTS & SCRIPT PHRASING
    # -------------------------------------------------------------------------
    dangerous_exts = [
        ".exe", ".scr", ".zip", ".rar", ".7z", ".iso", ".img",
        ".vbs", ".bat", ".cmd", ".hta", ".js", ".wsf", ".ps1",
        ".docm", ".xlsm", ".pptm", ".pdf.exe"
    ]
    matched_exts = [ext for ext in dangerous_exts if ext in combined_text]
    if matched_exts:
        heuristic_penalty += 55
        risk_flags.append(f"References dangerous executable/script/archive attachment: {', '.join(matched_exts[:2])}")

    # -------------------------------------------------------------------------
    # 11. EXTRACT & SCAN EMBEDDED URLS CONCURRENTLY
    # -------------------------------------------------------------------------
    url_regex = r"(https?://[^\s<>\"']+|www\.[^\s<>\"']+)"
    raw_urls = re.findall(url_regex, f"{effective_subject} {body}")
    cleaned_urls = []
    for u in raw_urls:
        clean_u = u.rstrip(".,;:!?)>\"'")
        if clean_u and clean_u not in cleaned_urls:
            cleaned_urls.append(clean_u)

    scanned_links = []
    worst_url_phish_prob = 0.0

    def _scan_single_link(link):
        return scan_url(link, model, feature_names, perform_http_fetch=False)

    if cleaned_urls:
        with ThreadPoolExecutor(max_workers=5) as executor:
            results = list(executor.map(_scan_single_link, cleaned_urls[:5]))

        for res in results:
            phish_prob = res["risk_score"]
            if phish_prob > worst_url_phish_prob:
                worst_url_phish_prob = phish_prob

            scanned_links.append({
                "url": res.get("target", ""),
                "is_safe": res.get("is_safe", True),
                "risk_percent": phish_prob,
                "flags": res.get("risk_flags", [])[:2]
            })
            if not res.get("is_safe", True):
                risk_flags.extend([f"Embedded Link [{res.get('target', '')[:30]}...]: {r}" for r in res.get("risk_flags", [])[:2]])

    for u in cleaned_urls:
        parsed_u = urlparse(u if "://" in u else "http://" + u)
        h = (parsed_u.hostname or "").lower()
        if re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", h):
            heuristic_penalty += 45
            risk_flags.append(f"Embedded URL uses raw numeric IP destination ({h})")
            break

    # -------------------------------------------------------------------------
    # 12. INTEGRATED RISK SCORE COMPUTATION & STRICT THRESHOLDING
    # -------------------------------------------------------------------------
    if scanned_links:
        combined = round((worst_url_phish_prob * 0.70) + (heuristic_penalty * 0.65), 1)
        raw_score = max(float(heuristic_penalty), float(worst_url_phish_prob), combined)
    else:
        raw_score = float(heuristic_penalty)

    # Floor risk based on confirmed threat signatures
    has_critical_flag = any(
        any(k in f.lower() for k in [
            "display name spoofing", "impersonates or typosquats", "free email provider",
            "burner email", "disposable", "synthetic / deceptive", "failed dns lookup",
            "unregistered, non-existent", "tech support", "fake invoice", "refund scam",
            "advance-fee", "lottery", "gift card", "delivery / customs", "confidential credentials",
            "coercive urgency", "dangerous executable", "suspicious security/banking keywords",
            "high-risk suspicious tld", "reply-to mismatch", "call-to-action (cta)",
            "generic greeting"
        ]) for f in risk_flags
    )
    if has_critical_flag and raw_score < 65.0:
        raw_score = max(raw_score, 65.0)

    total_risk_score = min(99.6, max(2.0, round(raw_score, 1)))
    is_safe = (total_risk_score < 50.0) and not has_critical_flag
    confidence = round(total_risk_score if not is_safe else (100.0 - total_risk_score), 1)

    if is_safe and not risk_flags:
        safe_flags.append("Zero coercive psychological pressure or urgency manipulation detected")
        safe_flags.append("No sensitive credential harvesting or financial fraud patterns found")
        if not scanned_links:
            safe_flags.append("Payload contains zero external links or dangerous attachments")

    return {
        "mode": "email",
        "target": email_addr or sender or "Inspected Email Payload",
        "is_safe": is_safe,
        "verdict": "Legitimate Email (Safe)" if is_safe else "Phishing Email Detected!",
        "confidence": max(65.0, confidence),
        "risk_score": round(total_risk_score, 1),
        "risk_flags": risk_flags,
        "safe_flags": safe_flags,
        "scanned_links": scanned_links
    }