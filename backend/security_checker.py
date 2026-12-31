"""
ScamShield AI — URL & Link Security Checker
Performs evidence-based URL inspections without blindly fetching untrusted hosts.
Note: HTTPS only encrypts transit; it does NOT guarantee a website is trustworthy.
"""

from __future__ import annotations

import ipaddress
import re
import socket
import urllib.parse
from typing import Any

SHORTENER_DOMAINS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "rb.gy", "cutt.ly", "shorturl.at", "tiny.cc", "s.id", "rebrand.ly",
    "lnkd.in", "t.ly", "clk.sh", "adf.ly", "bit.do", "v.gd",
}

SUSPICIOUS_TLDS = {
    "xyz", "top", "click", "zip", "mov", "tk", "ml", "ga", "cf", "gq",
    "buzz", "loan", "win", "vip", "cam", "work", "support", "rest", "icu",
    "monster", "quest", "cfd", "sbs", "cyou", "shop", "online", "site", "info",
}

# Known official brand domains used strictly for lookalike/impersonation checks
BRAND_DOMAINS: dict[str, list[str]] = {
    "sbi": ["sbi.co.in", "onlinesbi.sbi", "bank.sbi"],
    "hdfc": ["hdfcbank.com", "hdfcbank.net"],
    "icici": ["icicibank.com"],
    "axisbank": ["axisbank.com"],
    "paytm": ["paytm.com"],
    "phonepe": ["phonepe.com"],
    "gpay": ["pay.google.com", "google.com"],
    "npci": ["npci.org.in"],
    "amazon": ["amazon.in", "amazon.com"],
    "flipkart": ["flipkart.com"],
    "whatsapp": ["whatsapp.com", "wa.me"],
    "irctc": ["irctc.co.in"],
    "incometax": ["incometax.gov.in"],
    "uidai": ["uidai.gov.in"],
    "indiapost": ["indiapost.gov.in"],
    "epfo": ["epfindia.gov.in"],
    "microsoft": ["microsoft.com", "live.com"],
    "google": ["google.com"],
    "apple": ["apple.com", "icloud.com"],
    "netflix": ["netflix.com"],
    "tcs": ["tcs.com"],
    "infosys": ["infosys.com"],
    "wipro": ["wipro.com"],
}

# Demo local database of known suspicious / phishing URL patterns
KNOWN_MALICIOUS_SIGNATURES = [
    ("free-prize-claim", "Known prize phishing pattern"),
    ("sbi-kyc-update", "Impersonated banking KYC phishing pattern"),
    ("hdfc-pan-verify", "Impersonated PAN/KYC phishing pattern"),
    ("paytm-cashback-win", "Fake cashback phishing pattern"),
    ("upi-refund-claim", "UPI refund/collect phishing pattern"),
    ("electricity-bill-cut", "Utility disconnection scam link pattern"),
    ("pm-free-laptop", "Fake government scheme phishing pattern"),
    ("claim-lottery-now", "Lottery claim phishing pattern"),
    ("download-kyc-apk", "Malicious APK sideloading pattern"),
    ("verify-whatsapp-otp", "Account takeover phishing pattern"),
    ("amazon-lucky-draw", "Fake shopping prize phishing pattern"),
]

PATH_SUSPICIOUS_KEYWORDS = [
    "login", "signin", "verify", "kyc", "otp", "prize", "claim", "reward",
    "lottery", "cashback", "refund", "urgent", "suspend", "blocked", "update",
    "wallet", "password", "pin", "cvv", "bank", "upi", "free-gift", "bonus",
    ".apk", "install", "collect", "winner", "pan-link", "aadhaar",
]


def _normalize_leet(text: str) -> str:
    """Normalize common visual character substitutions for lookalike checks."""
    table = str.maketrans({
        "0": "o",
        "1": "l",
        "3": "e",
        "4": "a",
        "5": "s",
        "7": "t",
        "@": "a",
        "$": "s",
    })
    return text.lower().translate(table).replace("rn", "m").replace("vv", "w")


def is_private_or_reserved_ip(ip_str: str) -> bool:
    """SSRF guard: identify loopback, private, link-local, or reserved IPs."""
    try:
        ip = ipaddress.ip_address(ip_str)
        return (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_multicast
            or ip.is_reserved
            or ip.is_unspecified
        )
    except ValueError:
        return False


def _is_official_domain(host: str, official_list: list[str]) -> bool:
    host = host.lower().rstrip(".")
    for official in official_list:
        if host == official or host.endswith("." + official):
            return True
    return False


def extract_urls(text: str) -> list[str]:
    """Extract candidate URLs safely from raw text."""
    pattern = re.compile(
        r"(?:https?://|www\.)[^\s<>\"'`)\]]+",
        re.IGNORECASE,
    )
    matches = pattern.findall(text or "")
    cleaned: list[str] = []
    seen: set[str] = set()
    for raw in matches:
        url = raw.rstrip(".,;:!?")
        if url.lower() not in seen:
            seen.add(url.lower())
            cleaned.append(url)
    return cleaned[:10]


def _risk_meta(score: int, lang: str = "en") -> dict[str, str]:
    capped = max(0, min(95, score))
    if capped >= 70:
        key = "high"
        labels = {
            "en": "High Risk Signals",
            "hi": "उच्च जोखिम संकेत",
            "as": "উচ্চ আশংকাৰ সংকেত",
        }
        color = "red"
    elif capped >= 45:
        key = "elevated"
        labels = {
            "en": "Elevated Risk Signals",
            "hi": "बढ़े हुए जोखिम संकेत",
            "as": "বৃদ্ধি পোৱা আশংকাৰ সংকেত",
        }
        color = "amber"
    elif capped >= 20:
        key = "moderate"
        labels = {
            "en": "Moderate Risk Signals",
            "hi": "मध्यम जोखिम संकेत",
            "as": "মধ্যম আশংকাৰ সংকেত",
        }
        color = "amber"
    else:
        key = "low"
        labels = {
            "en": "Low Risk Signals",
            "hi": "कम जोखिम संकेत",
            "as": "কম আশংকাৰ সংকেত",
        }
        color = "green"
    return {"level": key, "label": labels.get(lang, labels["en"]), "color": color, "score": str(capped)}


def _safe_dns_check(host: str) -> dict[str, Any]:
    """Perform a non-intrusive DNS check while refusing private/internal resolution."""
    result: dict[str, Any] = {
        "dns_resolved": False,
        "ip_safety": "unknown",
        "note": "Live DNS lookup skipped or unavailable in sandboxed environment.",
    }
    if not host:
        return result
    try:
        # Check if literal IP first
        ip_obj = ipaddress.ip_address(host)
        if is_private_or_reserved_ip(str(ip_obj)):
            result["ip_safety"] = "blocked_private"
            result["note"] = "Private, loopback, or reserved IP address — blocked by SSRF protection."
        else:
            result["ip_safety"] = "public_ip_literal"
            result["dns_resolved"] = True
            result["note"] = "URL points directly to a public IP literal rather than a registered domain."
        return result
    except ValueError:
        pass

    try:
        old_timeout = socket.getdefaulttimeout()
        socket.setdefaulttimeout(1.2)
        try:
            infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
        finally:
            socket.setdefaulttimeout(old_timeout)
        ips = sorted({info[4][0] for info in infos if info and info[4]})
        if not ips:
            return result
        if any(is_private_or_reserved_ip(ip) for ip in ips):
            result["ip_safety"] = "blocked_private"
            result["note"] = "Domain resolves to a private or reserved address — active probing blocked."
        else:
            result["dns_resolved"] = True
            result["ip_safety"] = "public"
            result["note"] = f"Domain resolved to public address space ({len(ips)} record(s)). Active page fetch skipped for safety."
    except Exception:
        result["note"] = "Domain could not be resolved live right now (offline/sandboxed or unregistered domain)."
    return result


def analyze_url(
    raw_url: str,
    custom_patterns: list[dict[str, Any]] | None = None,
    lang: str = "en",
) -> dict[str, Any]:
    """Analyze a URL for suspicious indicators using evidence-based heuristics."""
    url_text = (raw_url or "").strip()
    if not url_text:
        return {"error": "Please enter a URL to check."}

    # Disallow dangerous non-web schemes immediately
    lower_raw = url_text.lower()
    if lower_raw.startswith(("javascript:", "data:", "vbscript:", "file:")):
        return {
            "scan_type": "link",
            "input_preview": url_text[:180],
            "score": 95,
            "risk_level": "high",
            "risk_label": _risk_meta(95, lang)["label"],
            "risk_color": "red",
            "disclaimer": _disclaimer_text(lang),
            "summary": "This input uses a dangerous browser execution scheme rather than a standard website address.",
            "signals": [
                {
                    "title": "Dangerous URL Scheme",
                    "severity": "high",
                    "points": 95,
                    "description": f"Links starting with '{lower_raw.split(':', 1)[0]}:' can execute scripts or access local files. Never open them.",
                }
            ],
            "flagged_terms": [lower_raw.split(":", 1)[0] + ":"],
            "url_details": {
                "scheme": lower_raw.split(":", 1)[0],
                "https": False,
                "domain": "(none)",
                "is_shortened": False,
                "malicious_db_match": False,
                "redirect_status": "Not followed — dangerous scheme rejected.",
            },
            "verification_checks": [
                "Scheme validation: Failed (non-HTTP/HTTPS scheme).",
                "Live redirect inspection: Blocked for security.",
            ],
            "recommendations": _link_recommendations(True, lang),
            "untrusted_excerpt": url_text[:300],
        }

    # Add scheme for parsing if omitted
    candidate = url_text if "://" in url_text else f"http://{url_text}"
    parsed = urllib.parse.urlsplit(candidate)
    scheme = (parsed.scheme or "http").lower()
    if scheme not in ("http", "https"):
        scheme = "unknown"

    has_at_trick = "@" in (parsed.netloc or "")
    host = (parsed.hostname or "").lower().rstrip(".")
    path_and_query = f"{parsed.path or ''}?{parsed.query or ''}".lower()
    full_lower = f"{host}{path_and_query}"
    normalized_host = _normalize_leet(host)

    score = 0
    signals: list[dict[str, Any]] = []
    flagged_terms: list[str] = []

    def add_signal(title: str, severity: str, points: int, description: str, term: str | None = None) -> None:
        nonlocal score
        score += points
        signals.append({
            "title": title,
            "severity": severity,
            "points": points,
            "description": description,
        })
        if term and term not in flagged_terms:
            flagged_terms.append(term)

    # 1. HTTPS check (with explicit caveat)
    uses_https = scheme == "https" and "://" in url_text
    if not uses_https:
        add_signal(
            "No HTTPS Encryption",
            "medium",
            22,
            "The link does not explicitly use HTTPS. Data sent over plain HTTP can be intercepted or tampered with.",
            "http://",
        )

    # 2. Embedded '@' userinfo obfuscation
    if has_at_trick:
        add_signal(
            "Misleading '@' Trick in URL",
            "high",
            35,
            "Browsers ignore text before '@' in a URL and actually connect to the domain after it. Attackers use this to disguise fake links.",
            "@",
        )

    # 3. Direct IP address instead of domain
    is_ip = False
    try:
        ip_obj = ipaddress.ip_address(host)
        is_ip = True
        if is_private_or_reserved_ip(str(ip_obj)):
            add_signal(
                "Private / Internal IP Address",
                "high",
                30,
                "This link targets a private or local network address. Legitimate public services do not ask users to open internal IPs.",
                host,
            )
        else:
            add_signal(
                "Raw IP Address URL",
                "high",
                32,
                "Public banks, courier services, and government portals use verified domain names, not raw IP addresses.",
                host,
            )
    except ValueError:
        pass

    # 4. Punycode / IDN Homograph check
    if "xn--" in host:
        add_signal(
            "Punycode / Lookalike Characters",
            "high",
            30,
            "The domain contains 'xn--' encoding, which can be used to imitate familiar letters with visually similar Unicode characters.",
            "xn--",
        )

    # 5. Shortened URL warning
    is_shortened = host in SHORTENER_DOMAINS or any(host.endswith("." + s) for s in SHORTENER_DOMAINS)
    if is_shortened:
        add_signal(
            "Shortened URL Hides Final Destination",
            "medium",
            26,
            f"'{host}' is a URL shortener. Because the real destination is hidden until clicked, treat unexpected shortened links cautiously.",
            host,
        )

    # 6. Suspicious TLD check
    tld = host.rsplit(".", 1)[-1] if "." in host and not is_ip else ""
    if tld in SUSPICIOUS_TLDS:
        add_signal(
            "Commonly Abused Top-Level Domain",
            "medium",
            18,
            f"The '.{tld}' extension is frequently used for disposable scam and phishing pages. Verify ownership carefully.",
            f".{tld}",
        )

    # 7. Excessive subdomains / hyphens
    dot_count = host.count(".")
    if not is_ip and dot_count >= 4:
        add_signal(
            "Unusually Deep Subdomain Structure",
            "medium",
            16,
            "Long chains of subdomains are often used to push a trusted brand word to the left while hiding the real domain on the right.",
            host,
        )
    if host.count("-") >= 3:
        add_signal(
            "Heavy Hyphenation in Domain",
            "medium",
            12,
            "Multiple hyphens in a domain name are a common indicator of hastily created lookalike sites.",
            host,
        )

    # 8. Brand impersonation / lookalike check
    impersonated: list[str] = []
    if host:
        for brand, officials in BRAND_DOMAINS.items():
            if (brand in host or brand in normalized_host) and not _is_official_domain(host, officials):
                impersonated.append(brand.upper())
                add_signal(
                    f"Possible {brand.upper()} Lookalike Domain",
                    "high",
                    38,
                    f"The domain references '{brand.upper()}' but does not match known official domains ({', '.join(officials)}).",
                    brand,
                )

    # 9. Known local malicious signature DB
    db_match_reasons: list[str] = []
    for sig, reason in KNOWN_MALICIOUS_SIGNATURES:
        if sig in full_lower:
            db_match_reasons.append(reason)
            add_signal(
                "Known Malicious Pattern Match",
                "high",
                45,
                f"Matches ScamShield local threat signature: {reason}.",
                sig,
            )

    # 10. Dynamic admin-managed custom patterns
    if custom_patterns:
        for cp in custom_patterns:
            pat = str(cp.get("pattern", "")).strip().lower()
            if not pat or not cp.get("is_active", True):
                continue
            if pat in full_lower:
                sev = cp.get("severity", "medium")
                pts = 38 if sev == "high" else (22 if sev == "medium" else 12)
                db_match_reasons.append(cp.get("description") or f"Matched custom rule '{pat}'")
                add_signal(
                    "Admin Threat Rule Match",
                    sev,
                    pts,
                    cp.get("description") or f"Matched community/admin-flagged pattern '{pat}'.",
                    pat,
                )

    # 11. Suspicious path & query keywords
    matched_kw: list[str] = []
    for kw in PATH_SUSPICIOUS_KEYWORDS:
        if kw in path_and_query or (kw in host and not is_shortened):
            matched_kw.append(kw)
    if matched_kw:
        shown = matched_kw[:6]
        pts = min(28, 8 + len(shown) * 4)
        add_signal(
            "Sensitive / Action Keywords in URL",
            "medium" if ".apk" not in shown else "high",
            pts + (14 if ".apk" in shown else 0),
            f"The URL contains words often seen in phishing or malware traps: {', '.join(shown)}.",
            shown[0],
        )
        for kw in shown:
            if kw not in flagged_terms:
                flagged_terms.append(kw)

    # 12. Unusual port
    if parsed.port and parsed.port not in (80, 443):
        add_signal(
            "Non-Standard Web Port",
            "medium",
            16,
            f"The link specifies port {parsed.port} instead of standard web ports (80/443).",
            f":{parsed.port}",
        )

    # 13. DNS / SSRF-safe inspection
    dns_info = _safe_dns_check(host)
    if dns_info["ip_safety"] == "blocked_private" and not is_ip:
        add_signal(
            "Domain Resolves to Private Network",
            "high",
            32,
            "This domain resolves to a private/loopback IP address and cannot be probed safely.",
            host,
        )

    # Redirect detection honest note
    redirect_status = (
        "Live redirect following is disabled in safe mode to prevent SSRF or malware contact."
        if not is_shortened
        else "Shortened link detected — use a trusted preview service or verify with the sender offline before opening."
    )

    meta = _risk_meta(score, lang)
    final_score = int(meta["score"])
    if final_score >= 70:
        summary = "Multiple high-risk indicators were detected in this URL. Do not click it or enter credentials until independently verified."
    elif final_score >= 45:
        summary = "Several suspicious domain or link patterns were found. Treat this URL with high caution."
    elif final_score >= 20:
        summary = "Some cautionary indicators were detected. Remember: having HTTPS alone does NOT guarantee a website is safe."
    else:
        summary = "Few heuristic risk signals were found in the URL structure. Always verify the exact domain name before signing in or paying."

    verification_checks = [
        f"Transport security: {'HTTPS scheme present (note: HTTPS does NOT prove legitimacy).' if uses_https else 'No HTTPS scheme detected.'}",
        f"Domain parsed: {host or 'Unavailable'}",
        f"URL shortener check: {'Shortened link detected — destination hidden.' if is_shortened else 'Not a known common shortener.'}",
        f"Local malicious signature DB: {len(db_match_reasons)} match(es) found.",
        f"DNS safety check: {dns_info['note']}",
        "Domain registration age / WHOIS: Not queried offline — verify using an official registrar lookup if unsure.",
    ]

    return {
        "scan_type": "link",
        "input_preview": url_text[:180],
        "score": final_score,
        "risk_level": meta["level"],
        "risk_label": meta["label"],
        "risk_color": meta["color"],
        "disclaimer": _disclaimer_text(lang),
        "summary": summary,
        "signals": signals or [
            {
                "title": "No Major Structural Red Flags Found",
                "severity": "low",
                "points": 0,
                "description": "This does not guarantee the site is genuine. New phishing domains can still look ordinary.",
            }
        ],
        "flagged_terms": flagged_terms[:10],
        "url_details": {
            "scheme": scheme,
            "https": uses_https,
            "https_note": "HTTPS only encrypts traffic; phishing sites also use HTTPS.",
            "domain": host or "(invalid)",
            "tld": f".{tld}" if tld else "N/A",
            "is_shortened": is_shortened,
            "is_ip_literal": is_ip,
            "has_punycode": "xn--" in host,
            "impersonated_brands": impersonated,
            "malicious_db_match": len(db_match_reasons) > 0,
            "redirect_status": redirect_status,
            "dns_status": dns_info["ip_safety"],
        },
        "verification_checks": verification_checks,
        "recommendations": _link_recommendations(final_score >= 45, lang),
        "untrusted_excerpt": url_text[:300],
    }


def _disclaimer_text(lang: str) -> str:
    if lang == "hi":
        return "महत्वपूर्ण: ScamShield AI साक्ष्य-आधारित जोखिम आकलन देता है। यह किसी संदेश, लिंक या नौकरी को 100% असली या नकली घोषित नहीं करता।"
    if lang == "as":
        return "গুৰুত্বপূৰ্ণ: ScamShield AI-এ প্ৰমাণ-ভিত্তিক আশংকাৰ মূল্যায়ন দিয়ে। ই কোনো বাৰ্তা, লিংক বা চাকৰিক ১০০% আচল বা নকল ঘোষণা নকৰে।"
    return "Important: ScamShield AI provides an evidence-based risk assessment. It cannot declare any message, link, or job offer 100% genuine or fake."


def _link_recommendations(elevated: bool, lang: str) -> list[str]:
    if lang == "hi":
        base = [
            "याद रखें: सिर्फ HTTPS (ताला आइकन) होने का मतलब वेबसाइट सुरक्षित होना नहीं है।",
            "किसी अनजान लिंक पर UPI PIN, OTP या बैंक पासवर्ड कभी न डालें।",
        ]
        if elevated:
            base.insert(0, "इस लिंक पर क्लिक न करें। आधिकारिक ऐप या वेबसाइट खुद ब्राउज़र में टाइप करके खोलें।")
        base.append("संदिग्ध लिंक मिलने पर cybercrime.gov.in या 1930 पर रिपोर्ट कर सकते हैं।")
        return base
    if lang == "as":
        base = [
            "মনত ৰাখিব: কেৱল HTTPS (তলা চিহ্ন) থকা মানেই ৱেবছাইটটো নিৰাপদ নহয়।",
            "অচিনাকি লিংকত কেতিয়াও UPI PIN, OTP বা বেংক পাছৱৰ্ড নিদিব।",
        ]
        if elevated:
            base.insert(0, "এই লিংকত ক্লিক নকৰিব। চৰকাৰী বা কোম্পানীৰ মূল ৱেবছাইট নিজে টাইপ কৰি খোলক।")
        base.append("সন্দেহজনক লিংক cybercrime.gov.in বা 1930 নম্বৰত ৰিপ'ৰ্ট কৰিব পাৰে।")
        return base
    base = [
        "Remember: HTTPS (padlock icon) only encrypts traffic — phishing sites frequently use HTTPS too.",
        "Never enter OTPs, UPI PINs, banking passwords, or card CVVs on a page reached via a chat or SMS link.",
    ]
    if elevated:
        base.insert(0, "Do not open this link. Navigate manually by typing the official website address or using the official app.")
    base.append("If you suspect fraud or lost money in India, call 1930 or report at cybercrime.gov.in immediately.")
    return base
