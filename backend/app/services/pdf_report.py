from datetime import datetime, timezone
import json
from fpdf import FPDF

from app.models import EmailRecord


def _safe_text(text: str, max_len: int = 240) -> str:
    cleaned = (text or "").replace("\r", " ").replace("\n", " ")
    # Replace non-latin-1 characters so standard Helvetica PDF font never errors
    cleaned = cleaned.encode("latin-1", errors="replace").decode("latin-1")
    return cleaned[:max_len]


def _mc(pdf: FPDF, text: str, h: float = 5.5) -> None:
    pdf.set_x(pdf.l_margin)
    pdf.multi_cell(
        pdf.epw,
        h,
        text,
        new_x="LMARGIN",
        new_y="NEXT",
        wrapmode="CHAR",
    )


def generate_forensic_pdf(email: EmailRecord) -> bytes:
    pdf = FPDF()
    pdf.set_auto_page_break(auto=True, margin=15)
    pdf.add_page()

    # Header banner
    pdf.set_fill_color(10, 22, 48)
    pdf.rect(0, 0, 210, 32, style="F")
    pdf.set_text_color(0, 212, 255)
    pdf.set_font("Helvetica", "B", 16)
    pdf.set_xy(12, 8)
    pdf.cell(0, 8, "EMAIL THREAT DETECTION - DIGITAL FORENSIC REPORT", new_x="LMARGIN", new_y="NEXT")
    pdf.set_text_color(210, 225, 245)
    pdf.set_font("Helvetica", "", 9)
    pdf.set_x(12)
    pdf.cell(
        0,
        6,
        f"Report Generated: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')} | Evidence ID: SM-{email.id:05d}",
        new_x="LMARGIN",
        new_y="NEXT",
    )

    pdf.ln(10)
    pdf.set_text_color(20, 25, 35)

    # 1. Executive Summary
    pdf.set_font("Helvetica", "B", 12)
    pdf.set_fill_color(235, 243, 255)
    pdf.set_x(pdf.l_margin)
    pdf.cell(pdf.epw, 8, "1. EXECUTIVE THREAT ASSESSMENT", fill=True, new_x="LMARGIN", new_y="NEXT")
    pdf.ln(2)
    rows = [
        ("Classification", email.classification.upper()),
        ("AI Risk Score", f"{email.risk_score} / 100 (Confidence: {email.ai_confidence * 100:.1f}%)"),
        ("Subject", _safe_text(email.subject, 140)),
        ("From", _safe_text(f"{email.sender_name} <{email.sender}>", 140)),
        ("Reply-To", _safe_text(email.reply_to or "Same as From", 140)),
        ("Recipient", _safe_text(email.recipient, 140)),
        ("Message-ID", _safe_text(email.message_id, 140)),
        ("Received At", str(email.received_at)),
    ]
    for label, val in rows:
        pdf.set_x(pdf.l_margin)
        pdf.set_font("Helvetica", "B", 9)
        pdf.cell(42, 6, f"{label}:")
        pdf.set_font("Helvetica", "", 9)
        pdf.multi_cell(
            pdf.epw - 42,
            6,
            val or "-",
            new_x="LMARGIN",
            new_y="NEXT",
            wrapmode="CHAR",
        )

    pdf.ln(2)
    pdf.set_font("Helvetica", "I", 9)
    _mc(pdf, f"Assessment Summary: {_safe_text(email.summary, 400)}", h=5)
    pdf.ln(4)

    # 2. Explainable AI Indicators
    pdf.set_font("Helvetica", "B", 12)
    pdf.set_x(pdf.l_margin)
    pdf.cell(pdf.epw, 8, "2. EXPLAINABLE AI (XAI) RISK FACTORS", fill=True, new_x="LMARGIN", new_y="NEXT")
    pdf.ln(2)
    explanations = json.loads(email.ai_explanation_json or "[]")
    pdf.set_font("Helvetica", "", 9)
    if not explanations:
        _mc(pdf, "No risk indicators recorded.", h=6)
    else:
        for idx, item in enumerate(explanations, start=1):
            sign = "+" if item.get("impact", 0) >= 0 else ""
            pdf.set_font("Helvetica", "B", 9)
            _mc(
                pdf,
                _safe_text(
                    f"{idx}. [{item.get('category', 'AI')}] {item.get('indicator', '')} ({sign}{item.get('impact', 0)} pts)",
                    220,
                ),
                h=5.5,
            )
            pdf.set_font("Helvetica", "", 9)
            _mc(pdf, _safe_text(f"   {item.get('detail', '')}", 260), h=5)
    pdf.ln(3)

    # 3. Geolocation & Network Hop Trace
    pdf.set_font("Helvetica", "B", 12)
    pdf.set_x(pdf.l_margin)
    pdf.cell(pdf.epw, 8, "3. IP GEOLOCATION & ROUTING TRACE", fill=True, new_x="LMARGIN", new_y="NEXT")
    pdf.ln(2)
    pdf.set_font("Helvetica", "", 9)
    if not email.geolocations:
        _mc(pdf, "No public IP hops extracted from Received headers.", h=6)
    else:
        for geo in sorted(email.geolocations, key=lambda g: g.hop_order):
            tag = "ORIGIN" if geo.is_origin else f"HOP {geo.hop_order}"
            susp = " [SUSPICIOUS]" if geo.is_suspicious_origin else ""
            line = f"[{tag}]{susp} IP: {geo.ip_address} | {geo.city}, {geo.country} | ISP: {geo.isp} ({geo.asn}) | Coords: {geo.latitude:.3f}, {geo.longitude:.3f}"
            _mc(pdf, _safe_text(line, 220), h=5)
    pdf.ln(3)

    # 4. URLs & Threat Intelligence
    pdf.set_font("Helvetica", "B", 12)
    pdf.set_x(pdf.l_margin)
    pdf.cell(pdf.epw, 8, "4. EXTRACTED URLS & THREAT INTELLIGENCE", fill=True, new_x="LMARGIN", new_y="NEXT")
    pdf.ln(2)
    pdf.set_font("Helvetica", "", 9)
    if not email.urls:
        _mc(pdf, "No external URLs detected in message body.", h=6)
    else:
        for u in email.urls:
            pats = ", ".join(json.loads(u.suspicious_patterns_json or "[]")) or "None"
            _mc(
                pdf,
                _safe_text(
                    f"- [{u.risk_level.upper()}] {u.url} (VT: {u.vt_status}, URLhaus: {u.urlhaus_status}, Patterns: {pats})",
                    260,
                ),
                h=5,
            )
    pdf.ln(3)

    # 5. Header Forensics, Attachments & Compliance
    art = email.forensic_artifact
    if art:
        pdf.set_font("Helvetica", "B", 12)
        pdf.set_x(pdf.l_margin)
        pdf.cell(pdf.epw, 8, "5. HEADER FORENSICS, HASHES & COMPLIANCE", fill=True, new_x="LMARGIN", new_y="NEXT")
        pdf.ln(2)
        pdf.set_font("Helvetica", "", 9)
        _mc(
            pdf,
            f"SPF: {art.spf_result.upper()} | DKIM: {art.dkim_result.upper()} | DMARC: {art.dmarc_result.upper()} | Spoofing Risk: {art.auth_spoofing_risk.upper()}",
            h=5.5,
        )
        _mc(pdf, _safe_text(f"Return-Path: {art.return_path or 'N/A'} | Mailer: {art.x_mailer or 'N/A'}"), h=5.5)
        mx = json.loads(art.mx_records_json or "[]")
        _mc(pdf, _safe_text(f"Sender MX Records: {', '.join(mx) if mx else 'None resolved'}"), h=5)

        attachments = json.loads(art.attachments_json or "[]")
        if attachments:
            pdf.ln(1)
            pdf.set_font("Helvetica", "B", 9)
            _mc(pdf, "Attachment Cryptographic Hashes:", h=5.5)
            pdf.set_font("Helvetica", "", 8)
            for att in attachments:
                _mc(
                    pdf,
                    _safe_text(
                        f"- {att['filename']} ({att['size_bytes']} bytes) | SHA256: {att['sha256']} | MD5: {att['md5']}",
                        260,
                    ),
                    h=5,
                )

        tags = json.loads(art.compliance_tags_json or "[]")
        if tags:
            pdf.ln(2)
            pdf.set_font("Helvetica", "I", 8)
            _mc(pdf, _safe_text("Regulatory & Audit Alignment: " + " | ".join(tags), 240), h=5)

    raw_bytes = pdf.output()
    return bytes(raw_bytes)
