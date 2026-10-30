"""
PhishGuard AI 2.0 — Explainable AI (XAI) Engine with SHAP
Provides instance-level mathematical attribution for Random Forest predictions
using shap.TreeExplainer.

Responsibilities:
  - Decomposes Random Forest URL prediction into positive and negative feature contributions.
  - Maps 30 cryptic UCI feature codes to clear cybersecurity descriptions.
  - Distinguishes features increasing Phishing risk from features confirming Legitimacy.
  - Supplies evidence for Qwen 2.5 3B prompt grounding.
"""

import os
import joblib
import pandas as pd
import numpy as np
from typing import Dict, Any, List, Optional

# Lazy-loaded singleton explainer
_EXPLAINER = None
_FEATURE_NAMES = None
_MODEL = None

FEATURE_METADATA = {
    "UsingIP": {
        "human_name": "IP Address as Domain",
        "category": "Domain Structure",
        "description": "Using a raw numeric IP address (e.g., 192.168.1.1) instead of a domain name.",
        "phishing_cue": "Attackers use IP addresses to bypass domain reputation filters.",
        "safe_cue": "Legitimate organizations always use registered domain names."
    },
    "LongURL": {
        "human_name": "Excessive URL Length",
        "category": "URL Composition",
        "description": "URLs exceeding standard character lengths (typically > 75 characters).",
        "phishing_cue": "Excessive length often hides redirect tokens or obfuscates target hostnames.",
        "safe_cue": "Standard short URL length typical of clean navigation."
    },
    "ShortURL": {
        "human_name": "URL Shortener Service",
        "category": "Obfuscation",
        "description": "Use of URL shorteners (bit.ly, tinyurl, t.co, etc.).",
        "phishing_cue": "Shorteners mask the true destination domain from users and basic filters.",
        "safe_cue": "Direct full domain destination without intermediary shorteners."
    },
    "Symbol@": {
        "human_name": "@ Symbol in URL",
        "category": "Obfuscation",
        "description": "Presence of '@' character which causes browsers to ignore all preceding text.",
        "phishing_cue": "Browsers treat text before '@' as userinfo, disguising the actual host.",
        "safe_cue": "Clean URL syntax without credential/userinfo redirection trickery."
    },
    "Redirecting//": {
        "human_name": "Double Slash Redirection",
        "category": "Obfuscation",
        "description": "Secondary '//' in URL path redirecting to another destination.",
        "phishing_cue": "Technique to redirect legacy browser engines to an external site.",
        "safe_cue": "Proper single protocol prefix without path double-slashes."
    },
    "PrefixSuffix-": {
        "human_name": "Hyphen in Domain Name",
        "category": "Brand Impersonation",
        "description": "Domain containing dashes (e.g. paypal-security.com).",
        "phishing_cue": "Phishers use hyphens to pair trusted brand names with deceptive keywords.",
        "safe_cue": "Unmodified corporate domain without suspicious hyphenated affixes."
    },
    "SubDomains": {
        "human_name": "Multi-Level Subdomains",
        "category": "Domain Structure",
        "description": "Multiple subdomains nested together (e.g. login.verify.paypal.com.xyz).",
        "phishing_cue": "Deep subdomain nesting is engineered to confuse mobile URL bars.",
        "safe_cue": "Standard single or double subdomain depth typical of clean sites."
    },
    "HTTPS": {
        "human_name": "HTTPS & SSL/TLS State",
        "category": "Transport Security",
        "description": "Presence of valid TLS encryption issued by a trusted Certificate Authority.",
        "phishing_cue": "Insecure plain HTTP or untrusted/self-signed SSL certificates.",
        "safe_cue": "Encrypted HTTPS connection with valid CA chain of trust."
    },
    "DomainRegLen": {
        "human_name": "Domain Registration Longevity",
        "category": "Domain Age",
        "description": "Remaining duration on the domain's registration record.",
        "phishing_cue": "Phishing domains are registered for minimal duration (<= 1 year).",
        "safe_cue": "Established domain registered for multiple years in advance."
    },
    "Favicon": {
        "human_name": "Cross-Origin Favicon",
        "category": "Resource Integrity",
        "description": "Whether the website icon is loaded from an external third-party domain.",
        "phishing_cue": "Cloned sites often hotlink favicons from the legitimate target's CDN.",
        "safe_cue": "Favicon loaded from the primary origin or trusted first-party CDN."
    },
    "NonStdPort": {
        "human_name": "Non-Standard Port Number",
        "category": "Network Services",
        "description": "Using ports other than standard web ports 80 (HTTP) or 443 (HTTPS).",
        "phishing_cue": "Unusual ports (e.g. 8080, 8443, 2082) are common in ephemeral phishing servers.",
        "safe_cue": "Standard web ports 80/443."
    },
    "HTTPSDomainURL": {
        "human_name": "'HTTPS' Token in Domain",
        "category": "Deception",
        "description": "Domain embedding 'https' into its text (e.g., https-secure-update.com).",
        "phishing_cue": "Designed to deceive users who scan URL text for the word 'https'.",
        "safe_cue": "Domain name does not mimic protocol names."
    },
    "RequestURL": {
        "human_name": "External Request Resources",
        "category": "Page Content",
        "description": "Proportion of images, stylesheets, and media loaded from external domains.",
        "phishing_cue": "Scraped pages link external assets from the original brand's servers.",
        "safe_cue": "Assets predominantly hosted on the first-party domain."
    },
    "AnchorURL": {
        "human_name": "Anchor Tag Integrity",
        "category": "Page Content",
        "description": "Percentage of <a> links pointing to empty, javascript:, or external targets.",
        "phishing_cue": "Phishing pages often point hyperlinks to '#', 'javascript:void(0)', or fake targets.",
        "safe_cue": "Normal internal navigational anchors pointing within the site."
    },
    "LinksInScriptTags": {
        "human_name": "Script & Metadata Links",
        "category": "Page Content",
        "description": "Percentage of <meta>, <script>, and <link> tags pointing off-domain.",
        "phishing_cue": "High proportion of external script sources indicates cloned source code.",
        "safe_cue": "Clean script architecture hosted on the origin or verified CDNs."
    },
    "ServerFormHandler": {
        "human_name": "Form Action Handler (SFH)",
        "category": "Credential Harvesting",
        "description": "Destination URL where submitted forms (logins, passwords) send data.",
        "phishing_cue": "Form submissions directed to external domains, 'about:blank', or mailto:.",
        "safe_cue": "Forms submit data to legitimate same-origin endpoints."
    },
    "InfoEmail": {
        "human_name": "Mailto Form Submission",
        "category": "Credential Harvesting",
        "description": "Use of mailto: in form actions to capture submitted credentials via email.",
        "phishing_cue": "Credentials directly dispatched to an attacker's email inbox.",
        "safe_cue": "Server-side API processing without mailto: interception."
    },
    "AbnormalURL": {
        "human_name": "Hostname in Whois Identity",
        "category": "Domain Identity",
        "description": "Whether the hostname identity matches the WHOIS registered identity.",
        "phishing_cue": "Discrepancy between the apparent identity and WHOIS registrant.",
        "safe_cue": "Coherent domain registration records matching public identity."
    },
    "WebsiteForwarding": {
        "human_name": "Redirect Chain Count",
        "category": "Network Routing",
        "description": "Number of intermediate HTTP redirects before reaching the final page.",
        "phishing_cue": "Phishing attacks use multiple hops to evade static scanners.",
        "safe_cue": "Direct page load (0 to 1 standard canonical redirects)."
    },
    "StatusBarCust": {
        "human_name": "Status Bar Manipulation",
        "category": "Client-Side Scripting",
        "description": "JavaScript onmouseover events altering the displayed status bar URL.",
        "phishing_cue": "Hides the true destination when the user hovers over a hyperlink.",
        "safe_cue": "Unmodified browser status bar reflecting genuine destinations."
    },
    "DisableRightClick": {
        "human_name": "Right-Click Disablement",
        "category": "Anti-Analysis",
        "description": "JavaScript blocking context menus and view-source commands.",
        "phishing_cue": "Attempts to prevent users and researchers from inspecting page source.",
        "safe_cue": "Standard browser context menu available."
    },
    "UsingPopupWindow": {
        "human_name": "Pop-up Window Login",
        "category": "UI Spoofing",
        "description": "Displaying credential prompts in modal pop-ups without address bars.",
        "phishing_cue": "Pop-ups with fake browser chrome mimicking OAuth login dialogs.",
        "safe_cue": "Standard in-page authentication flows."
    },
    "IframeRedirection": {
        "human_name": "Invisible Iframe Overlay",
        "category": "UI Spoofing",
        "description": "Use of borderless <iframe> elements covering the viewport.",
        "phishing_cue": "Clickjacking or embedding external login pages inside transparent frames.",
        "safe_cue": "Clean DOM structure without deceptive iframe layers."
    },
    "AgeofDomain": {
        "human_name": "Domain Registration Age",
        "category": "Domain Age",
        "description": "Time elapsed since the domain was first registered.",
        "phishing_cue": "Newly created domains (less than 6 months old) carry high phishing correlation.",
        "safe_cue": "Aged domain with years of established operational history."
    },
    "DNSRecording": {
        "human_name": "DNS Record Resolution",
        "category": "Network Services",
        "description": "Successful resolution of the domain through authoritative DNS nameservers.",
        "phishing_cue": "Domain failed DNS lookup (sinkholed, non-existent, or ephemeral host).",
        "safe_cue": "Active domain with valid authoritative A/AAAA records."
    },
    "WebsiteTraffic": {
        "human_name": "Global Web Traffic Rank",
        "category": "Reputation",
        "description": "Global visitor traffic ranking (Tranco / Cisco Umbrella / Alexa).",
        "phishing_cue": "Zero web traffic or unranked domain indicates an unvetted or disposable site.",
        "safe_cue": "Top-ranked domain with consistent global user traffic."
    },
    "PageRank": {
        "human_name": "Search Engine PageRank",
        "category": "Reputation",
        "description": "Search authority score based on incoming link topology.",
        "phishing_cue": "No PageRank authority; disconnected from the global web of trust.",
        "safe_cue": "Demonstrated web authority with legitimate inbound links."
    },
    "GoogleIndex": {
        "human_name": "Search Engine Indexation",
        "category": "Reputation",
        "description": "Whether the website is indexed by major search engines.",
        "phishing_cue": "Unindexed web pages created recently to evade web crawlers.",
        "safe_cue": "Indexed website verified by search engine crawlers."
    },
    "LinksPointingToPage": {
        "human_name": "Inbound Hyperlinks Count",
        "category": "Reputation",
        "description": "Number of external web pages pointing to this specific URL.",
        "phishing_cue": "Zero external inbound links typical of private scam campaigns.",
        "safe_cue": "Substantial network of legitimate external references."
    },
    "StatsReport": {
        "human_name": "Threat Feed Signature Match",
        "category": "Threat Intelligence",
        "description": "Known match against historical PhishTank / OpenPhish / Spamhaus blacklists.",
        "phishing_cue": "Host matches known malicious infrastructure or spam signatures.",
        "safe_cue": "No matching active threat feed signatures."
    }
}


def _load_model_and_explainer():
    """Load model artifact and initialize TreeExplainer once."""
    global _EXPLAINER, _FEATURE_NAMES, _MODEL
    if _EXPLAINER is not None:
        return _EXPLAINER, _FEATURE_NAMES, _MODEL

    model_path = os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        "phishing_model.pkl"
    )
    if not os.path.exists(model_path):
        return None, None, None

    try:
        import shap
        artifact = joblib.load(model_path)
        _MODEL = artifact["model"]
        _FEATURE_NAMES = artifact["feature_names"]

        # TreeExplainer is fast and exact for RandomForestClassifier
        _EXPLAINER = shap.TreeExplainer(_MODEL)
        return _EXPLAINER, _FEATURE_NAMES, _MODEL
    except Exception as e:
        print(f"[XAI] Warning: could not initialize SHAP explainer: {e}")
        return None, None, None


def explain_prediction(features_dict: Dict[str, Any]) -> Dict[str, Any]:
    """
    Compute sample-level SHAP values for the 30 extracted features.
    
    Returns structured explanation including:
      - base_value: Expected value of phishing probability
      - top_phishing_factors: Features pushing prediction TOWARDS phishing
      - top_safe_factors: Features pushing prediction TOWARDS legitimate
      - feature_attributions: Complete sorted list of feature contributions
      - visual_summary: Simple human summary for UI rendering
    """
    explainer, feature_names, model = _load_model_and_explainer()
    if explainer is None or feature_names is None or model is None:
        return _generate_fallback_attribution(features_dict)

    try:
        # Build vector matching expected feature ordering
        feature_vector = [int(features_dict.get(fn, 0)) for fn in feature_names]
        input_df = pd.DataFrame([feature_vector], columns=feature_names)

        # Compute SHAP values for single instance
        shap_values = explainer.shap_values(input_df)

        # Classes in model are [-1, 1] where -1 = Phishing, 1 = Legitimate
        classes = list(model.classes_)
        phish_idx = classes.index(-1) if -1 in classes else 0

        # Handle different SHAP output format versions (3D array vs list of 2D arrays)
        if isinstance(shap_values, list):
            sample_shap = shap_values[phish_idx][0]
        elif isinstance(shap_values, np.ndarray) and len(shap_values.shape) == 3:
            sample_shap = shap_values[0, :, phish_idx]
        else:
            sample_shap = np.array(shap_values[0])

        # Base value (model prior expectation for phishing)
        expected_val = explainer.expected_value
        if isinstance(expected_val, (list, np.ndarray)):
            base_val = float(expected_val[phish_idx])
        else:
            base_val = float(expected_val)

        contributions = []
        for i, fn in enumerate(feature_names):
            val = feature_vector[i]
            shap_val = float(sample_shap[i])
            meta = FEATURE_METADATA.get(fn, {
                "human_name": fn,
                "category": "General",
                "description": fn,
                "phishing_cue": "Observed suspicious indicator.",
                "safe_cue": "Observed legitimate signal."
            })

            # Direction:
            # Positive SHAP value on class -1 pushes TOWARDS phishing
            # Negative SHAP value on class -1 pushes TOWARDS legitimate
            is_pushing_phishing = shap_val > 0.001
            is_pushing_safe     = shap_val < -0.001

            contributions.append({
                "feature_code": fn,
                "human_name": meta["human_name"],
                "category": meta["category"],
                "value": val,
                "value_label": "Phishing (-1)" if val == -1 else ("Suspicious (0)" if val == 0 else "Legitimate (+1)"),
                "shap_value": round(shap_val, 4),
                "absolute_impact": round(abs(shap_val), 4),
                "direction": "phishing" if is_pushing_phishing else ("safe" if is_pushing_safe else "neutral"),
                "description": meta["description"],
                "evidence_rationale": meta["phishing_cue"] if val <= 0 else meta["safe_cue"]
            })

        # Sort contributions by absolute impact
        contributions_sorted = sorted(contributions, key=lambda x: x["absolute_impact"], reverse=True)

        top_phishing = [c for c in contributions_sorted if c["direction"] == "phishing"][:5]
        top_safe     = [c for c in contributions_sorted if c["direction"] == "safe"][:5]

        return {
            "xai_engine": "shap_tree_explainer",
            "base_value": round(base_val, 4),
            "top_phishing_factors": top_phishing,
            "top_safe_factors": top_safe,
            "all_features": contributions_sorted,
            "summary_text": _format_shap_summary(top_phishing, top_safe)
        }

    except Exception as e:
        print(f"[XAI] Error computing SHAP values: {e}")
        return _generate_fallback_attribution(features_dict)


def _format_shap_summary(top_phishing: List[Dict], top_safe: List[Dict]) -> str:
    """Format clear plain-text explanation of model attributions."""
    parts = []
    if top_phishing:
        names = [f"{f['human_name']} (+{int(f['shap_value']*100)}% risk)" for f in top_phishing[:3]]
        parts.append(f"Top indicators increasing phishing risk: {', '.join(names)}.")
    if top_safe:
        names = [f"{f['human_name']} ({int(f['shap_value']*100)}% risk)" for f in top_safe[:3]]
        parts.append(f"Top indicators reducing risk: {', '.join(names)}.")
    return " ".join(parts) if parts else "Balanced feature contributions."


def _generate_fallback_attribution(features_dict: Dict[str, Any]) -> Dict[str, Any]:
    """Deterministic fallback if SHAP is temporarily unavailable."""
    phishing_factors = []
    safe_factors = []
    for k, v in features_dict.items():
        meta = FEATURE_METADATA.get(k, {"human_name": k, "category": "General", "description": k, "phishing_cue": "", "safe_cue": ""})
        if v == -1:
            phishing_factors.append({
                "feature_code": k,
                "human_name": meta["human_name"],
                "category": meta["category"],
                "value": -1,
                "value_label": "Phishing (-1)",
                "shap_value": 0.1,
                "absolute_impact": 0.1,
                "direction": "phishing",
                "description": meta["description"],
                "evidence_rationale": meta["phishing_cue"]
            })
        elif v == 1:
            safe_factors.append({
                "feature_code": k,
                "human_name": meta["human_name"],
                "category": meta["category"],
                "value": 1,
                "value_label": "Legitimate (+1)",
                "shap_value": -0.1,
                "absolute_impact": 0.1,
                "direction": "safe",
                "description": meta["description"],
                "evidence_rationale": meta["safe_cue"]
            })
    return {
        "xai_engine": "heuristic_attribution_fallback",
        "base_value": 0.5,
        "top_phishing_factors": phishing_factors[:5],
        "top_safe_factors": safe_factors[:5],
        "all_features": phishing_factors + safe_factors,
        "summary_text": f"Heuristic analysis detected {len(phishing_factors)} phishing indicators and {len(safe_factors)} legitimate signals."
    }
