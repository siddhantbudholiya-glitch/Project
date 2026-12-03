import json
from typing import Any
from sqlalchemy.orm import Session

from app.models import (
    AlertRecord,
    EmailRecord,
    ForensicArtifact,
    GeolocationRecord,
    UrlIndicator,
)
from app.services.ai_detector import evaluate_email_threat
from app.services.email_parser import ParsedEmail, parse_raw_email
from app.services.forensics import build_forensic_artifact
from app.services.geolocation import trace_email_geolocation
from app.services.threat_intel import inspect_urls


def serialize_email_summary(email: EmailRecord) -> dict[str, Any]:
    origin_geo = next((g for g in email.geolocations if g.is_origin), None) or (
        email.geolocations[0] if email.geolocations else None
    )
    attachments = []
    if email.forensic_artifact and email.forensic_artifact.attachments_json:
        attachments = json.loads(email.forensic_artifact.attachments_json)

    malicious_urls = sum(1 for u in email.urls if u.risk_level in {"malicious", "suspicious"})
    return {
        "id": email.id,
        "message_id": email.message_id,
        "sender": email.sender,
        "sender_name": email.sender_name,
        "sender_domain": email.sender_domain,
        "recipient": email.recipient,
        "subject": email.subject,
        "received_at": email.received_at,
        "ingested_at": email.ingested_at,
        "source_type": email.source_type,
        "risk_score": email.risk_score,
        "classification": email.classification,
        "ai_confidence": email.ai_confidence,
        "summary": email.summary,
        "origin_country": origin_geo.country if origin_geo else "Unknown",
        "origin_city": origin_geo.city if origin_geo else "Unknown",
        "origin_ip": origin_geo.ip_address if origin_geo else "",
        "latitude": origin_geo.latitude if origin_geo else 0.0,
        "longitude": origin_geo.longitude if origin_geo else 0.0,
        "url_count": len(email.urls),
        "malicious_url_count": malicious_urls,
        "attachment_count": len(attachments),
    }


def serialize_email_detail(email: EmailRecord) -> dict[str, Any]:
    base = serialize_email_summary(email)
    art = email.forensic_artifact
    base.update({
        "reply_to": email.reply_to,
        "body_text": email.body_text,
        "body_html": email.body_html,
        "raw_headers": json.loads(email.raw_headers_json or "{}"),
        "ai_explanation": json.loads(email.ai_explanation_json or "[]"),
        "urls": [
            {
                "id": u.id,
                "url": u.url,
                "domain": u.domain,
                "anchor_text": u.anchor_text,
                "is_shortened": u.is_shortened,
                "is_anchor_mismatch": u.is_anchor_mismatch,
                "suspicious_patterns": json.loads(u.suspicious_patterns_json or "[]"),
                "vt_status": u.vt_status,
                "vt_malicious_count": u.vt_malicious_count,
                "urlhaus_status": u.urlhaus_status,
                "risk_level": u.risk_level,
            }
            for u in email.urls
        ],
        "geolocations": [
            {
                "id": g.id,
                "ip_address": g.ip_address,
                "hop_order": g.hop_order,
                "is_origin": g.is_origin,
                "country": g.country,
                "country_code": g.country_code,
                "city": g.city,
                "region": g.region,
                "isp": g.isp,
                "org": g.org,
                "asn": g.asn,
                "latitude": g.latitude,
                "longitude": g.longitude,
                "is_suspicious_origin": g.is_suspicious_origin,
                "lookup_source": g.lookup_source,
            }
            for g in sorted(email.geolocations, key=lambda x: x.hop_order)
        ],
        "forensic_artifact": {
            "spf_result": art.spf_result,
            "dkim_result": art.dkim_result,
            "dmarc_result": art.dmarc_result,
            "auth_spoofing_risk": art.auth_spoofing_risk,
            "return_path": art.return_path,
            "x_mailer": art.x_mailer,
            "mx_records": json.loads(art.mx_records_json or "[]"),
            "attachments": json.loads(art.attachments_json or "[]"),
            "timeline": json.loads(art.timeline_json or "[]"),
            "iocs": json.loads(art.iocs_json or "{}"),
            "compliance_tags": json.loads(art.compliance_tags_json or "[]"),
        } if art else None,
    })
    return base


def process_and_store_raw_email(
    db: Session,
    raw_content: str | bytes,
    source_type: str = "manual",
    resolve_dns: bool = True,
) -> tuple[EmailRecord, AlertRecord | None]:
    parsed = parse_raw_email(raw_content, resolve_dns=resolve_dns)
    return process_and_store_parsed_email(db, parsed, source_type=source_type)


def process_and_store_parsed_email(
    db: Session,
    parsed: ParsedEmail,
    source_type: str = "manual",
) -> tuple[EmailRecord, AlertRecord | None]:
    url_reports = inspect_urls(parsed.links)
    geo_records = trace_email_geolocation(parsed.received_ips)
    ai_res = evaluate_email_threat(parsed, url_reports, geo_records)
    forensic_data = build_forensic_artifact(
        parsed,
        url_reports,
        geo_records,
        risk_score=ai_res.risk_score,
        classification=ai_res.classification,
    )

    email_rec = EmailRecord(
        message_id=parsed.message_id,
        sender=parsed.sender,
        sender_name=parsed.sender_name,
        sender_domain=parsed.sender_domain,
        reply_to=parsed.reply_to,
        recipient=parsed.recipient,
        subject=parsed.subject,
        body_text=parsed.body_text,
        body_html=parsed.body_html,
        raw_headers_json=json.dumps(parsed.raw_headers),
        received_at=parsed.received_at,
        source_type=source_type,
        risk_score=ai_res.risk_score,
        classification=ai_res.classification,
        ai_confidence=ai_res.ai_confidence,
        ai_explanation_json=json.dumps(ai_res.explanation),
        summary=ai_res.summary,
    )
    db.add(email_rec)
    db.flush()

    for u in url_reports:
        db.add(
            UrlIndicator(
                email_id=email_rec.id,
                url=u["url"],
                domain=u["domain"],
                anchor_text=u["anchor_text"],
                is_shortened=u["is_shortened"],
                is_anchor_mismatch=u["is_anchor_mismatch"],
                suspicious_patterns_json=json.dumps(u["suspicious_patterns"]),
                vt_status=u["vt_status"],
                vt_malicious_count=u["vt_malicious_count"],
                urlhaus_status=u["urlhaus_status"],
                risk_level=u["risk_level"],
            )
        )

    for g in geo_records:
        db.add(
            GeolocationRecord(
                email_id=email_rec.id,
                ip_address=g["ip_address"],
                hop_order=g["hop_order"],
                is_origin=g["is_origin"],
                country=g["country"],
                country_code=g["country_code"],
                city=g["city"],
                region=g["region"],
                isp=g["isp"],
                org=g.get("org", ""),
                asn=g.get("asn", ""),
                latitude=g["latitude"],
                longitude=g["longitude"],
                is_suspicious_origin=g["is_suspicious_origin"],
                lookup_source=g.get("lookup_source", "fallback"),
            )
        )

    db.add(
        ForensicArtifact(
            email_id=email_rec.id,
            spf_result=forensic_data["spf_result"],
            dkim_result=forensic_data["dkim_result"],
            dmarc_result=forensic_data["dmarc_result"],
            auth_spoofing_risk=forensic_data["auth_spoofing_risk"],
            return_path=forensic_data["return_path"],
            x_mailer=forensic_data["x_mailer"],
            mx_records_json=json.dumps(forensic_data["mx_records"]),
            attachments_json=json.dumps(forensic_data["attachments"]),
            timeline_json=json.dumps(forensic_data["timeline"]),
            iocs_json=json.dumps(forensic_data["iocs"]),
            compliance_tags_json=json.dumps(forensic_data["compliance_tags"]),
        )
    )

    alert_rec: AlertRecord | None = None
    if ai_res.classification in {"malicious", "suspicious"}:
        severity = "critical" if ai_res.risk_score >= 82 else ("high" if ai_res.risk_score >= 70 else "medium")
        origin_label = (
            f"{geo_records[0]['city']}, {geo_records[0]['country']} ({geo_records[0]['ip_address']})"
            if geo_records
            else "Unknown origin"
        )
        alert_rec = AlertRecord(
            email_id=email_rec.id,
            severity=severity,
            title=f"{ai_res.classification.upper()} Email Detected (Risk {ai_res.risk_score}/100)",
            message=f"Subject: '{parsed.subject}' from {parsed.sender} | Origin: {origin_label}",
        )
        db.add(alert_rec)

    db.commit()
    db.refresh(email_rec)
    if alert_rec:
        db.refresh(alert_rec)
    return email_rec, alert_rec
