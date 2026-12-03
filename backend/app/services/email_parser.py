from dataclasses import dataclass, field
from datetime import datetime, timezone
from email import policy
from email.parser import BytesParser, Parser
from email.utils import getaddresses, parsedate_to_datetime
import hashlib
from html.parser import HTMLParser
import ipaddress
import re
from typing import Any
from urllib.parse import urlparse

import dns.resolver

from app.config import settings

URL_REGEX = re.compile(r"https?://[^\s<>\"'\)\]]+", re.IGNORECASE)
IPV4_REGEX = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
SUSPICIOUS_EXTENSIONS = {
    ".exe", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".jse",
    ".hta", ".iso", ".img", ".lnk", ".dll", ".jar", ".xlsm", ".docm", ".html", ".htm", ".zip", ".rar",
}


class _AnchorParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.links: list[tuple[str, str]] = []
        self._current_href: str | None = None
        self._current_text: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() == "a":
            attr_dict = dict(attrs)
            href = attr_dict.get("href")
            if href and href.lower().startswith(("http://", "https://")):
                self._current_href = href.strip()
                self._current_text = []

    def handle_data(self, data: str) -> None:
        if self._current_href is not None:
            self._current_text.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "a" and self._current_href is not None:
            text = " ".join("".join(self._current_text).split())
            self.links.append((self._current_href, text))
            self._current_href = None
            self._current_text = []


@dataclass
class ParsedAttachment:
    filename: str
    content_type: str
    size_bytes: int
    sha256: str
    md5: str
    is_suspicious_ext: bool


@dataclass
class ExtractedLink:
    url: str
    domain: str
    anchor_text: str
    is_anchor_mismatch: bool


@dataclass
class ParsedEmail:
    message_id: str
    sender: str
    sender_name: str
    sender_domain: str
    reply_to: str
    recipient: str
    subject: str
    body_text: str
    body_html: str
    received_at: datetime
    raw_headers: dict[str, Any]
    received_ips: list[str] = field(default_factory=list)
    links: list[ExtractedLink] = field(default_factory=list)
    attachments: list[ParsedAttachment] = field(default_factory=list)
    spf_result: str = "none"
    dkim_result: str = "none"
    dmarc_result: str = "none"
    return_path: str = ""
    x_mailer: str = ""
    mx_records: list[str] = field(default_factory=list)


def _is_public_ip(ip_str: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        return not (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_reserved
            or ip_obj.is_multicast
            or ip_obj.is_link_local
        )
    except ValueError:
        return False


def _parse_address(header_val: str) -> tuple[str, str]:
    pairs = getaddresses([header_val or ""])
    if not pairs:
        return "", ""
    name, addr = pairs[0]
    return name.strip(), addr.strip().lower()


def _extract_auth_result(auth_header: str, key: str) -> str:
    if not auth_header:
        return "none"
    pattern = re.compile(rf"\b{key}\s*=\s*(pass|fail|softfail|neutral|temperror|permerror|none|bestguesspass)", re.IGNORECASE)
    match = pattern.search(auth_header)
    return match.group(1).lower() if match else "none"


def _lookup_mx_records(domain: str) -> list[str]:
    if not settings.enable_live_external_lookups or not domain or "." not in domain:
        return []
    try:
        resolver = dns.resolver.Resolver()
        resolver.lifetime = 1.0
        resolver.timeout = 1.0
        answers = resolver.resolve(domain, "MX")
        return sorted(str(rdata.exchange).rstrip(".") for rdata in answers)[:5]
    except Exception:
        return []


def parse_raw_email(raw_content: str | bytes, resolve_dns: bool = True) -> ParsedEmail:
    if isinstance(raw_content, bytes):
        msg = BytesParser(policy=policy.default).parsebytes(raw_content)
    else:
        msg = Parser(policy=policy.default).parsestr(raw_content)

    sender_name, sender_addr = _parse_address(msg.get("From", ""))
    _, reply_to_addr = _parse_address(msg.get("Reply-To", ""))
    _, recipient_addr = _parse_address(msg.get("To", ""))
    _, return_path_addr = _parse_address(msg.get("Return-Path", ""))
    sender_domain = sender_addr.split("@")[-1] if "@" in sender_addr else ""

    message_id = (msg.get("Message-ID") or f"<generated-{hashlib.md5((sender_addr + (msg.get('Subject') or '')).encode()).hexdigest()[:12]}@local>").strip()
    subject = (msg.get("Subject") or "(No Subject)").strip()

    date_str = msg.get("Date")
    try:
        received_at = parsedate_to_datetime(date_str) if date_str else datetime.now(timezone.utc)
        if received_at.tzinfo is None:
            received_at = received_at.replace(tzinfo=timezone.utc)
    except Exception:
        received_at = datetime.now(timezone.utc)

    # Headers dictionary (preserving multi-value headers like Received)
    raw_headers: dict[str, Any] = {}
    for k in msg.keys():
        vals = msg.get_all(k, [])
        raw_headers[k] = vals if len(vals) > 1 else (vals[0] if vals else "")

    # Extract Received chain IPs (chronological order: oldest/origin first -> newest relay last)
    received_headers = msg.get_all("Received", [])
    ordered_ips: list[str] = []
    for hdr in reversed(received_headers):
        for candidate in IPV4_REGEX.findall(hdr):
            if _is_public_ip(candidate) and candidate not in ordered_ips:
                ordered_ips.append(candidate)

    # Also inspect X-Originating-IP / X-Sender-IP if present
    for ip_hdr in ("X-Originating-IP", "X-Sender-IP", "X-Real-IP"):
        val = msg.get(ip_hdr, "")
        for candidate in IPV4_REGEX.findall(val):
            if _is_public_ip(candidate) and candidate not in ordered_ips:
                ordered_ips.insert(0, candidate)

    # Auth results
    auth_combined = " ".join(msg.get_all("Authentication-Results", []) + msg.get_all("Received-SPF", []))
    spf_res = _extract_auth_result(auth_combined, "spf")
    if spf_res == "none" and msg.get("Received-SPF"):
        first_word = msg.get("Received-SPF", "").strip().split(" ")[0].lower()
        if first_word in {"pass", "fail", "softfail", "neutral", "none"}:
            spf_res = first_word
    dkim_res = _extract_auth_result(auth_combined, "dkim")
    dmarc_res = _extract_auth_result(auth_combined, "dmarc")

    body_text_parts: list[str] = []
    body_html_parts: list[str] = []
    attachments: list[ParsedAttachment] = []

    if msg.is_multipart():
        for part in msg.walk():
            cdisp = (part.get_content_disposition() or "").lower()
            ctype = (part.get_content_type() or "").lower()
            filename = part.get_filename()

            if cdisp == "attachment" or filename:
                payload = part.get_payload(decode=True) or b""
                fname = filename or "unnamed_attachment"
                ext = "." + fname.rsplit(".", 1)[-1].lower() if "." in fname else ""
                attachments.append(
                    ParsedAttachment(
                        filename=fname,
                        content_type=ctype,
                        size_bytes=len(payload),
                        sha256=hashlib.sha256(payload).hexdigest(),
                        md5=hashlib.md5(payload).hexdigest(),
                        is_suspicious_ext=ext in SUSPICIOUS_EXTENSIONS,
                    )
                )
            elif ctype == "text/plain" and cdisp != "attachment":
                try:
                    body_text_parts.append(part.get_content())
                except Exception:
                    payload = part.get_payload(decode=True) or b""
                    body_text_parts.append(payload.decode("utf-8", errors="replace"))
            elif ctype == "text/html" and cdisp != "attachment":
                try:
                    body_html_parts.append(part.get_content())
                except Exception:
                    payload = part.get_payload(decode=True) or b""
                    body_html_parts.append(payload.decode("utf-8", errors="replace"))
    else:
        ctype = (msg.get_content_type() or "text/plain").lower()
        try:
            content = msg.get_content()
        except Exception:
            payload = msg.get_payload(decode=True) or b""
            content = payload.decode("utf-8", errors="replace")
        if ctype == "text/html":
            body_html_parts.append(str(content))
        else:
            body_text_parts.append(str(content))

    body_text = "\n".join(body_text_parts).strip()
    body_html = "\n".join(body_html_parts).strip()

    # Extract URLs from HTML anchors and plain text
    links_map: dict[str, ExtractedLink] = {}
    if body_html:
        anchor_parser = _AnchorParser()
        try:
            anchor_parser.feed(body_html)
        except Exception:
            pass
        for href, anchor_text in anchor_parser.links:
            parsed = urlparse(href)
            domain = parsed.netloc.lower().split(":")[0]
            # Check if anchor text looks like a different URL/domain than href
            mismatch = False
            anchor_urls = URL_REGEX.findall(anchor_text)
            if anchor_urls:
                anchor_domain = urlparse(anchor_urls[0]).netloc.lower().split(":")[0]
                if anchor_domain and domain and anchor_domain != domain:
                    mismatch = True
            elif "." in anchor_text and " " not in anchor_text.strip() and "@" not in anchor_text:
                clean_anchor = anchor_text.strip().lower().lstrip("www.")
                clean_dom = domain.lstrip("www.")
                if "." in clean_anchor and clean_anchor != clean_dom and not clean_dom.endswith("." + clean_anchor):
                    mismatch = True
            links_map[href] = ExtractedLink(
                url=href,
                domain=domain,
                anchor_text=anchor_text[:250],
                is_anchor_mismatch=mismatch,
            )

    for raw_url in URL_REGEX.findall(body_text + "\n" + body_html):
        cleaned = raw_url.rstrip(".,;:!?)\"'")
        if cleaned not in links_map:
            parsed = urlparse(cleaned)
            domain = parsed.netloc.lower().split(":")[0]
            links_map[cleaned] = ExtractedLink(
                url=cleaned,
                domain=domain,
                anchor_text="",
                is_anchor_mismatch=False,
            )

    mx_records = _lookup_mx_records(sender_domain) if resolve_dns else []

    return ParsedEmail(
        message_id=message_id,
        sender=sender_addr,
        sender_name=sender_name,
        sender_domain=sender_domain,
        reply_to=reply_to_addr,
        recipient=recipient_addr,
        subject=subject,
        body_text=body_text,
        body_html=body_html,
        received_at=received_at,
        raw_headers=raw_headers,
        received_ips=ordered_ips,
        links=list(links_map.values()),
        attachments=attachments,
        spf_result=spf_res,
        dkim_result=dkim_res,
        dmarc_result=dmarc_res,
        return_path=return_path_addr,
        x_mailer=(msg.get("X-Mailer") or msg.get("User-Agent") or "").strip(),
        mx_records=mx_records,
    )
