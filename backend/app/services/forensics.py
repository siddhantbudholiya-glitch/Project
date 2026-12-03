from datetime import datetime, timezone
from typing import Any

from app.services.email_parser import ParsedEmail


def build_forensic_artifact(
    parsed: ParsedEmail,
    url_reports: list[dict[str, Any]],
    geo_records: list[dict[str, Any]],
    risk_score: int,
    classification: str,
) -> dict[str, Any]:
    # Assess spoofing risk from SPF/DKIM/DMARC & Return-Path alignment
    fails = sum(
        1
        for res in (parsed.spf_result, parsed.dkim_result, parsed.dmarc_result)
        if res in {"fail", "softfail"}
    )
    if fails >= 2 or (parsed.reply_to and parsed.reply_to.split("@")[-1] != parsed.sender_domain):
        auth_spoofing_risk = "high"
    elif fails == 1 or (parsed.spf_result == "none" and parsed.dkim_result == "none"):
        auth_spoofing_risk = "medium"
    else:
        auth_spoofing_risk = "low"

    now_iso = datetime.now(timezone.utc).isoformat()
    timeline = [
        {
            "timestamp": parsed.received_at.isoformat(),
            "stage": "Email Originated",
            "detail": f"Message {parsed.message_id} composed from {parsed.sender or 'unknown sender'}.",
        }
    ]
    for geo in geo_records:
        role = "Originating IP" if geo["is_origin"] else f"Relay Hop #{geo['hop_order']}"
        timeline.append({
            "timestamp": parsed.received_at.isoformat(),
            "stage": f"Network Trace ({role})",
            "detail": f"Routed via {geo['ip_address']} ({geo['city']}, {geo['country']} - {geo['isp']}).",
        })
    timeline.append({
        "timestamp": now_iso,
        "stage": "AI & Threat Intel Inspection",
        "detail": f"Classified as {classification.upper()} (Risk Score {risk_score}/100); inspected {len(url_reports)} URL(s) and {len(parsed.attachments)} attachment(s).",
    })

    iocs = {
        "ips": [g["ip_address"] for g in geo_records],
        "domains": sorted({u["domain"] for u in url_reports if u["domain"]} | ({parsed.sender_domain} if parsed.sender_domain else set())),
        "urls": [u["url"] for u in url_reports],
        "malicious_urls": [u["url"] for u in url_reports if u["risk_level"] in {"malicious", "suspicious"}],
        "file_hashes_sha256": [
            {"filename": a.filename, "sha256": a.sha256, "md5": a.md5}
            for a in parsed.attachments
        ],
    }

    compliance_tags = [
        "CERT-In Incident Reporting Ready",
        "IT Act 2000 Section 66C/66D Evidence Log",
        "DPDP Act 2022 Audit Trail",
        "ISO/IEC 27001 A.16 Forensic Chain",
    ]

    attachments_serialized = [
        {
            "filename": a.filename,
            "content_type": a.content_type,
            "size_bytes": a.size_bytes,
            "sha256": a.sha256,
            "md5": a.md5,
            "is_suspicious_ext": a.is_suspicious_ext,
        }
        for a in parsed.attachments
    ]

    return {
        "spf_result": parsed.spf_result,
        "dkim_result": parsed.dkim_result,
        "dmarc_result": parsed.dmarc_result,
        "auth_spoofing_risk": auth_spoofing_risk,
        "return_path": parsed.return_path,
        "x_mailer": parsed.x_mailer,
        "mx_records": parsed.mx_records,
        "attachments": attachments_serialized,
        "timeline": timeline,
        "iocs": iocs,
        "compliance_tags": compliance_tags,
    }
