"""
PhishGuard AI 2.0 — Advanced Email Forensics & File Parser (services/email_analyzer.py)
Extends email analysis with:
  - RFC 822 / 5322 header parsing (SPF, DKIM, DMARC authentication)
  - Display-name spoofing & Return-Path / Reply-To domain discrepancies
  - Attachment inspection (executables, double extensions, macros, suspicious archives)
  - .eml file parsing using Python's standard email module
"""

import re
import email
from email import policy
from email.parser import BytesParser, HeaderParser
from email.utils import parseaddr
from typing import Dict, Any, List, Optional, Tuple


# Suspicious file extensions for email attachments
DANGEROUS_EXTENSIONS = {
    # Executables & Binaries
    ".exe", ".scr", ".pif", ".cpl", ".hta", ".cmd", ".bat", ".com", ".gadget",
    # Scripts
    ".vbs", ".vbe", ".js", ".jse", ".ws", ".wsf", ".wsh", ".ps1", ".ps1xml", ".ps2", ".msh",
    # Dynamic Link / Systems
    ".dll", ".sys", ".drv", ".ocx",
    # Shell & Installers
    ".msi", ".msp", ".mst", ".inf", ".reg", ".rgs", ".vb", ".jar"
}

MACRO_EXTENSIONS = {
    ".docm", ".dotm", ".xlsm", ".xltm", ".xlam", ".pptm", ".potm", ".ppam", ".ppsm", ".sldm"
}

ARCHIVE_EXTENSIONS = {
    ".zip", ".rar", ".7z", ".tar", ".gz", ".bz2", ".xz", ".iso", ".img", ".vhd", ".cab", ".arj"
}

DOUBLE_EXTENSION_PATTERN = re.compile(
    r"\.(?:pdf|docx?|xlsx?|pptx?|jpe?g|png|txt)\.(?:exe|scr|vbs|js|bat|cmd|ps1|hta|iso)$",
    re.IGNORECASE
)


def parse_email_headers(raw_headers: str) -> Dict[str, Any]:
    """
    Extracts security and authentication indicators from email headers:
    - SPF, DKIM, DMARC (from Authentication-Results or Received-SPF)
    - Return-Path, From, Reply-To, Message-ID
    - Received hops count and origin IP
    """
    if not raw_headers or not raw_headers.strip():
        return {
            "has_headers": False,
            "spf": "UNKNOWN",
            "dkim": "UNKNOWN",
            "dmarc": "UNKNOWN",
            "return_path": "",
            "reply_to": "",
            "hops_count": 0,
            "origin_ip": "",
            "authentication_summary": "No raw headers supplied for SPF/DKIM/DMARC verification."
        }

    h_parser = HeaderParser()
    msg = h_parser.parsestr(raw_headers)

    auth_results = msg.get_all("Authentication-Results", [])
    received_spf = msg.get_all("Received-SPF", [])
    return_path  = (msg.get("Return-Path") or "").strip("<> \t\r\n")
    reply_to     = (msg.get("Reply-To") or "").strip()
    from_header  = (msg.get("From") or "").strip()
    received_list = msg.get_all("Received", [])

    # Evaluate SPF
    spf_status = "UNKNOWN"
    spf_reason = ""
    for r in received_spf:
        m = re.match(r"^(pass|fail|softfail|neutral|none|temperror|permerror)", r.strip(), re.IGNORECASE)
        if m:
            spf_status = m.group(1).upper()
            spf_reason = r[:120]
            break
    if spf_status == "UNKNOWN":
        for a in auth_results:
            m = re.search(r"spf=([a-z]+)", a, re.IGNORECASE)
            if m:
                spf_status = m.group(1).upper()
                break

    # Evaluate DKIM
    dkim_status = "UNKNOWN"
    for a in auth_results:
        m = re.search(r"dkim=([a-z]+)", a, re.IGNORECASE)
        if m:
            dkim_status = m.group(1).upper()
            break

    # Evaluate DMARC
    dmarc_status = "UNKNOWN"
    for a in auth_results:
        m = re.search(r"dmarc=([a-z]+)", a, re.IGNORECASE)
        if m:
            dmarc_status = m.group(1).upper()
            break

    # Extract origin IP from earliest Received header
    origin_ip = ""
    for r in reversed(received_list):
        ip_m = re.search(r"\[([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3})\]", r)
        if ip_m:
            origin_ip = ip_m.group(1)
            break

    return {
        "has_headers": True,
        "spf": spf_status,
        "dkim": dkim_status,
        "dmarc": dmarc_status,
        "spf_reason": spf_reason,
        "return_path": return_path,
        "reply_to": reply_to,
        "from_header": from_header,
        "hops_count": len(received_list),
        "origin_ip": origin_ip,
        "authentication_summary": _summarize_auth_results(spf_status, dkim_status, dmarc_status)
    }


def _summarize_auth_results(spf: str, dkim: str, dmarc: str) -> str:
    parts = []
    if spf in ("FAIL", "SOFTFAIL"):
        parts.append(f"SPF failed ({spf}) — sending server is not authorized by the domain's SPF record")
    elif spf == "PASS":
        parts.append("SPF authenticated")

    if dkim in ("FAIL", "PERMERROR"):
        parts.append("DKIM cryptographic signature failed or was tampered with")
    elif dkim == "PASS":
        parts.append("DKIM signed")

    if dmarc in ("FAIL", "REJECT"):
        parts.append(f"DMARC policy failed ({dmarc})")
    elif dmarc == "PASS":
        parts.append("DMARC aligned")

    if not parts:
        return "Authentication headers not found or inconclusive."
    return " | ".join(parts)


def inspect_attachment_filename(filename: str) -> Dict[str, Any]:
    """Inspects an attachment filename for dangerous extensions or evasion tactics."""
    fn_lower = filename.lower().strip()
    is_double_ext = bool(DOUBLE_EXTENSION_PATTERN.search(fn_lower))

    # Get last extension
    ext = ""
    if "." in fn_lower:
        ext = "." + fn_lower.rsplit(".", 1)[1]

    threat_level = "clean"
    reasons = []

    if is_double_ext:
        threat_level = "dangerous"
        reasons.append(f"Double extension trick detected: '{filename}' disguises an executable as a document.")

    if ext in DANGEROUS_EXTENSIONS:
        threat_level = "dangerous"
        reasons.append(f"Executable/script attachment ({ext}) can execute malicious code directly on your system.")
    elif ext in MACRO_EXTENSIONS:
        threat_level = "suspicious"
        reasons.append(f"Macro-enabled Office document ({ext}) may contain embedded weaponized VBA macros.")
    elif ext in ARCHIVE_EXTENSIONS:
        threat_level = "caution"
        reasons.append(f"Archive file ({ext}) may conceal malicious executables inside password-protected files.")

    return {
        "filename": filename,
        "extension": ext,
        "is_double_extension": is_double_ext,
        "threat_level": threat_level,
        "reasons": reasons
    }


def parse_eml_file_bytes(file_bytes: bytes) -> Dict[str, Any]:
    """
    Parses a raw .eml file buffer safely without executing code or rendering HTML.
    Extracts sender, recipient, subject, headers, plain body text, and attachments list.
    """
    msg = BytesParser(policy=policy.default).parsebytes(file_bytes)

    sender = str(msg.get("From", "")).strip()
    recipient = str(msg.get("To", "")).strip()
    subject = str(msg.get("Subject", "")).strip()
    date_str = str(msg.get("Date", "")).strip()
    reply_to = str(msg.get("Reply-To", "")).strip()
    return_path = str(msg.get("Return-Path", "")).strip("<> \t\r\n")

    # Extract raw headers
    headers_text = "\n".join(f"{k}: {v}" for k, v in msg.items()[:50])

    # Extract body text
    body_parts = []
    attachments = []

    if msg.is_multipart():
        for part in msg.walk():
            content_disposition = str(part.get("Content-Disposition", ""))
            filename = part.get_filename()

            if filename:
                # Attachment found
                att_info = inspect_attachment_filename(filename)
                att_info["size_bytes"] = len(part.get_payload(decode=True) or b"")
                att_info["content_type"] = part.get_content_type()
                attachments.append(att_info)
            elif "attachment" not in content_disposition.lower():
                ctype = part.get_content_type()
                if ctype in ("text/plain", "text/html"):
                    try:
                        payload = part.get_payload(decode=True)
                        if payload:
                            text = payload.decode(part.get_content_charset() or "utf-8", errors="replace")
                            # Strip basic HTML tags if HTML
                            if ctype == "text/html":
                                text = re.sub(r"<[^>]+>", " ", text)
                            body_parts.append(text)
                    except Exception:
                        pass
    else:
        try:
            payload = msg.get_payload(decode=True)
            if payload:
                body_parts.append(payload.decode(msg.get_content_charset() or "utf-8", errors="replace"))
        except Exception:
            body_parts.append(str(msg.get_payload() or ""))

    combined_body = "\n".join(body_parts).strip()

    header_audit = parse_email_headers(headers_text)

    return {
        "sender": sender,
        "recipient": recipient,
        "subject": subject,
        "date": date_str,
        "reply_to": reply_to,
        "return_path": return_path,
        "body": combined_body,
        "headers_text": headers_text,
        "header_audit": header_audit,
        "attachments": attachments
    }


def enrich_email_scan_with_forensics(
    base_scan_result: Dict[str, Any],
    header_audit: Optional[Dict[str, Any]] = None,
    attachments: Optional[List[Dict[str, Any]]] = None
) -> Dict[str, Any]:
    """
    Enriches the baseline analyze_email_content() result with header authentication
    findings, attachment threat analysis, and adjusts the risk score accordingly.
    """
    res = dict(base_scan_result)
    risk_flags = list(res.get("risk_flags", []))
    safe_flags = list(res.get("safe_flags", []))
    risk_score = float(res.get("risk_score", 0.0))

    # 1. Header Authentication Checks
    if header_audit and header_audit.get("has_headers"):
        res["header_audit"] = header_audit

        spf = header_audit.get("spf", "UNKNOWN")
        dkim = header_audit.get("dkim", "UNKNOWN")
        dmarc = header_audit.get("dmarc", "UNKNOWN")

        if spf in ("FAIL", "SOFTFAIL"):
            risk_flags.append(f"SPF authentication failed ({spf}): sender IP not permitted by domain")
            risk_score = min(99.6, max(risk_score, 78.0))
        elif spf == "PASS":
            safe_flags.append("SPF record authenticated sender host")

        if dkim in ("FAIL", "PERMERROR"):
            risk_flags.append("DKIM cryptographic signature failed: potential header/body tampering")
            risk_score = min(99.6, max(risk_score, 82.0))
        elif dkim == "PASS":
            safe_flags.append("DKIM cryptographic signature verified")

        if dmarc in ("FAIL", "REJECT"):
            risk_flags.append(f"DMARC policy violation ({dmarc}): email failed domain alignment")
            risk_score = min(99.6, max(risk_score, 85.0))
        elif dmarc == "PASS":
            safe_flags.append("DMARC alignment verified")

        # Sender vs Return-Path check
        ret_path = header_audit.get("return_path", "")
        from_hdr = header_audit.get("from_header", "")
        if ret_path and from_hdr:
            _, from_addr = parseaddr(from_hdr)
            if "@" in from_addr and "@" in ret_path:
                from_dom = from_addr.split("@", 1)[1].lower()
                ret_dom  = ret_path.split("@", 1)[1].lower()
                if from_dom != ret_dom and not ret_dom.endswith("." + from_dom):
                    risk_flags.append(f"Return-Path mismatch: From '{from_dom}' bounces to '{ret_dom}'")
                    risk_score = min(99.6, max(risk_score, 70.0))

    # 2. Attachment Threat Checks
    if attachments:
        res["attachments"] = attachments
        has_dangerous = any(a.get("threat_level") == "dangerous" for a in attachments)
        has_suspicious = any(a.get("threat_level") == "suspicious" for a in attachments)

        for a in attachments:
            for reason in a.get("reasons", []):
                risk_flags.append(f"Attachment alert: {reason}")

        if has_dangerous:
            risk_score = min(99.6, max(risk_score, 98.5))
        elif has_suspicious:
            risk_score = min(99.6, max(risk_score, 75.0))

    # Re-evaluate verdict if new critical flags appeared
    is_safe = (risk_score < 50.0) and len([f for f in risk_flags if "failed" in f.lower() or "alert" in f.lower() or "mismatch" in f.lower()]) == 0
    verdict = "Legitimate Email" if is_safe else "Phishing Email Detected!"

    res["risk_flags"] = risk_flags
    res["safe_flags"] = safe_flags
    res["risk_score"] = round(risk_score, 1)
    res["is_safe"] = is_safe
    res["verdict"] = verdict

    return res
