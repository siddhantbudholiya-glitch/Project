import base64
import ipaddress
import re
from typing import Any
from urllib.parse import urlparse

import httpx

from app.config import settings
from app.services.email_parser import ExtractedLink

SHORTENER_DOMAINS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
    "buff.ly", "rebrand.ly", "cutt.ly", "rb.gy", "shorturl.at",
}

SUSPICIOUS_TLDS = {
    ".xyz", ".top", ".ru", ".tk", ".ml", ".ga", ".cf", ".gq",
    ".pw", ".cc", ".buzz", ".click", ".work", ".zip", ".mov",
}

KNOWN_MALICIOUS_KEYWORDS = [
    "verify-account", "secure-login", "update-kyc", "paypa1", "micros0ft",
    "appleid-support", "webmail-portal", "wallet-restore", "urgent-invoice",
    "credential", "signin-confirm", "sbi-kyc", "hdfc-alert",
]

_URL_CACHE: dict[str, dict[str, Any]] = {}


def _is_ip_host(domain: str) -> bool:
    try:
        ipaddress.ip_address(domain)
        return True
    except ValueError:
        return False


def _query_urlhaus(url: str) -> str:
    if not settings.enable_live_external_lookups:
        return "skipped"
    try:
        with httpx.Client(timeout=3.0) as client:
            resp = client.post("https://urlhaus-api.abuse.ch/v1/url/", data={"url": url})
            if resp.status_code == 200:
                data = resp.json()
                qstatus = data.get("query_status", "")
                if qstatus == "ok":
                    return f"malicious ({data.get('threat', 'malware')})"
                if qstatus == "no_results":
                    return "clean"
    except Exception:
        pass
    return "unavailable"


def _query_virustotal(url: str) -> tuple[str, int]:
    api_key = settings.virustotal_api_key.strip()
    if not api_key or not settings.enable_live_external_lookups:
        return "unconfigured", 0
    try:
        url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
        headers = {"x-apikey": api_key}
        with httpx.Client(timeout=4.0) as client:
            resp = client.get(f"https://www.virustotal.com/api/v3/urls/{url_id}", headers=headers)
            if resp.status_code == 200:
                stats = resp.json().get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
                malicious_cnt = int(stats.get("malicious", 0))
                suspicious_cnt = int(stats.get("suspicious", 0))
                total_bad = malicious_cnt + suspicious_cnt
                return ("malicious" if total_bad > 0 else "clean"), total_bad
            if resp.status_code == 404:
                return "not_in_vt", 0
    except Exception:
        pass
    return "unavailable", 0


def inspect_urls(links: list[ExtractedLink]) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    for link in links:
        if link.url in _URL_CACHE:
            cached = dict(_URL_CACHE[link.url])
            cached["anchor_text"] = link.anchor_text
            cached["is_anchor_mismatch"] = link.is_anchor_mismatch
            results.append(cached)
            continue

        domain = link.domain or urlparse(link.url).netloc.lower().split(":")[0]
        patterns: list[str] = []
        is_shortened = domain in SHORTENER_DOMAINS
        if is_shortened:
            patterns.append("URL Shortener")
        if _is_ip_host(domain):
            patterns.append("Raw IP Address Host")
        if "xn--" in domain:
            patterns.append("Punycode / Homograph Domain")
        if any(domain.endswith(tld) for tld in SUSPICIOUS_TLDS):
            patterns.append("High-Risk TLD")
        if link.url.lower().startswith("http://"):
            patterns.append("Unencrypted HTTP")
        if link.is_anchor_mismatch:
            patterns.append("Anchor-Text vs Href Mismatch")
        if "@" in link.url:
            patterns.append("Embedded Credentials (@) in URL")
        if domain.count("-") >= 3 or domain.count(".") >= 4:
            patterns.append("Excessive Subdomains/Hyphens")

        low_url = link.url.lower()
        for kw in KNOWN_MALICIOUS_KEYWORDS:
            if kw in low_url:
                patterns.append(f"Phishing Pattern ({kw})")
                break

        urlhaus_status = _query_urlhaus(link.url)
        vt_status, vt_mal_count = _query_virustotal(link.url)

        # Determine combined risk level
        if (
            vt_mal_count > 0
            or urlhaus_status.startswith("malicious")
            or _is_ip_host(domain)
            or any(p.startswith("Phishing Pattern") for p in patterns)
            or (link.is_anchor_mismatch and len(patterns) >= 2)
        ):
            risk_level = "malicious"
        elif len(patterns) >= 2 or is_shortened or link.is_anchor_mismatch or any(domain.endswith(tld) for tld in SUSPICIOUS_TLDS):
            risk_level = "suspicious"
        else:
            risk_level = "clean"

        entry = {
            "url": link.url,
            "domain": domain,
            "anchor_text": link.anchor_text,
            "is_shortened": is_shortened,
            "is_anchor_mismatch": link.is_anchor_mismatch,
            "suspicious_patterns": patterns,
            "vt_status": vt_status,
            "vt_malicious_count": vt_mal_count,
            "urlhaus_status": urlhaus_status,
            "risk_level": risk_level,
        }
        _URL_CACHE[link.url] = dict(entry)
        results.append(entry)
    return results
