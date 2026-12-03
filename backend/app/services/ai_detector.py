from dataclasses import dataclass
from pathlib import Path
import re
from typing import Any

import joblib
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline

from app.config import settings
from app.services.email_parser import ParsedEmail

# Curated multi-domain training dataset (Phishing / BEC / Malware Lures vs Safe Corporate/Transactional)
TRAINING_SAMPLES: list[tuple[str, int]] = [
    # Phishing / Malicious (label = 1)
    ("URGENT: Your account has been suspended. Verify your password immediately at http://secure-login-update.xyz/verify", 1),
    ("Action Required: Unusual sign-in attempt detected on your Microsoft 365 account. Click here to confirm identity", 1),
    ("Dear Customer, your SBI KYC is expiring today. Update PAN and OTP now to avoid account freeze", 1),
    ("Invoice #99482 overdue. Download attached remittance_advice.html and enter your corporate credentials", 1),
    ("Security Alert: Your PayPal wallet is temporarily limited. Login to restore access within 24 hours", 1),
    ("CEO Request: Are you at your desk? Need you to process an urgent wire transfer of $48,500 quietly today", 1),
    ("Congratulations! You won a $1,000 Amazon gift card. Claim your prize now before link expires", 1),
    ("IT Helpdesk: Mandatory password reset required. Failure to validate will lock your mailbox", 1),
    ("DHL Express: Package delivery failed due to unpaid customs fee. Pay $2.99 via tracking link", 1),
    ("Your Netflix subscription payment failed. Update credit card billing details immediately", 1),
    ("DocuSign: Review and sign confidential acquisition agreement immediately using your email password", 1),
    ("Apple ID locked for suspicious activity. Verify billing and SSN at appleid-support-center.top", 1),
    ("HR Notice: Updated salary bonus structure attached in Payroll_2026.xlsm enable macros to view", 1),
    ("Binance Security: Unauthorized withdrawal initiated from Moscow IP. Cancel transaction immediately", 1),
    ("Tax Refund Notification: You are eligible for $1,420 refund. Submit bank routing details now", 1),
    ("Admin Notice: Mailbox storage 99% full. Upgrade quota by authenticating at webmail-portal.ru", 1),
    ("Important: Your bank debit card has been blocked due to suspicious activity. Re-activate immediately", 1),
    ("Shared OneDrive Document: Q4_Layoff_List.zip password protected archive download now", 1),
    ("Crypto Wallet Backup Required: Connect MetaMask seed phrase to prevent permanent asset loss", 1),
    ("Final Warning: Domain registration expiring in 2 hours. Renew SSL and DNS credentials immediately", 1),
    # Safe / Legitimate (label = 0)
    ("Hi team, please find the agenda for tomorrow's sprint planning meeting at 10:00 AM in Conference Room B.", 0),
    ("Your GitHub pull request #412 was merged into main by @alex-dev. View the diff and CI check results.", 0),
    ("Monthly AWS Billing Statement: Your invoice for March is available in the AWS Billing Console.", 0),
    ("Thanks for your order! Your textbook shipment has been dispatched and will arrive on Thursday.", 0),
    ("Reminder: Minor Project progress presentation is scheduled for Friday at 2 PM in the CSE seminar hall.", 0),
    ("Weekly engineering digest: Latency improvements in FastAPI microservice and SQLite migration notes.", 0),
    ("Hi Siddhant, can you share the updated system architecture slide before we submit to our project guide?", 0),
    ("Receipt for your subscription renewal. No action is needed on your part. Thank you for using our service.", 0),
    ("Google Calendar invitation: Architecture Review @ Wed 3:30pm - 4:30pm with engineering leads.", 0),
    ("Coursera: You completed Week 4 of Applied Machine Learning. Continue to the next module anytime.", 0),
    ("Hello, attached are the lecture notes and reading list for Network Security CS-304.", 0),
    ("Jira notification: Issue SEC-108 moved to In Review. Assigned to Somendra Deshmukh.", 0),
    ("Quarterly town hall recording and Q&A summary are now posted on the internal company intranet.", 0),
    ("Flight itinerary confirmation for your upcoming trip. Boarding passes will be available 24 hours prior.", 0),
    ("Python Software Foundation newsletter: Python 3.13 release highlights and performance benchmarks.", 0),
    ("Hi Tanuj, let's meet at the library at 4 PM to test the Leaflet geolocation map component.", 0),
    ("Docker Hub automated build succeeded for repository minor-project/backend:latest.", 0),
    ("Thank you for submitting your research paper draft. Reviewers will send feedback next week.", 0),
    ("University Exam Cell: Practical viva schedule for B.Tech CSE 3rd Year students has been published.", 0),
    ("Slack digest: 3 unread messages in #cybersecurity-lab regarding dataset preprocessing.", 0),
]

URGENCY_PATTERNS = [
    r"\burgent\b", r"\bimmediately\b", r"\bwithin 24 hours\b", r"\bsuspended\b",
    r"\baccount.{0,15}locked\b", r"\bverify.{0,15}account\b", r"\baction required\b",
    r"\bfinal warning\b", r"\bexpire[sd]?\b", r"\bunauthorized\b", r"\bwire transfer\b",
]
CREDENTIAL_PATTERNS = [
    r"\bpassword\b", r"\blogin\b", r"\bcredential", r"\botp\b", r"\bkyc\b",
    r"\bseed phrase\b", r"\bcredit card\b", r"\bbank account\b", r"\bpin\b",
]
BRAND_SPOOF_KEYWORDS = [
    "paypal", "microsoft", "apple", "amazon", "netflix", "sbi", "hdfc",
    "icici", "binance", "docusign", "dhl", "fedex", "google", "office365",
]
FREE_WEBMAIL_DOMAINS = {"gmail.com", "yahoo.com", "outlook.com", "hotmail.com", "proton.me", "mail.ru"}


@dataclass
class AiAssessment:
    risk_score: int
    classification: str
    ai_confidence: float
    ml_probability: float
    explanation: list[dict[str, Any]]
    summary: str


def _build_or_load_model() -> Pipeline:
    model_file = Path(settings.model_path)
    if model_file.exists():
        try:
            return joblib.load(model_file)
        except Exception:
            pass

    texts = [t for t, _ in TRAINING_SAMPLES]
    labels = [y for _, y in TRAINING_SAMPLES]
    pipeline = Pipeline([
        ("tfidf", TfidfVectorizer(ngram_range=(1, 2), max_features=3000, stop_words="english")),
        ("clf", LogisticRegression(C=2.5, max_iter=500, random_state=42)),
    ])
    pipeline.fit(texts, labels)
    model_file.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(pipeline, model_file)
    return pipeline


_MODEL: Pipeline | None = None


def get_model() -> Pipeline:
    global _MODEL
    if _MODEL is None:
        _MODEL = _build_or_load_model()
    return _MODEL


def evaluate_email_threat(
    parsed: ParsedEmail,
    url_reports: list[dict[str, Any]],
    geo_records: list[dict[str, Any]],
) -> AiAssessment:
    model = get_model()
    combined_text = f"{parsed.subject}\n{parsed.body_text}\n{parsed.sender}"
    proba = float(model.predict_proba([combined_text])[0][1])

    explanation: list[dict[str, Any]] = []
    score = int(round(proba * 45))  # ML baseline up to 45 points

    explanation.append({
        "indicator": "NLP Phishing Classifier (TF-IDF + Logistic Regression)",
        "category": "AI Model",
        "impact": score,
        "detail": f"Scikit-learn text classifier assigns {proba * 100:.1f}% phishing probability based on language patterns.",
    })

    lowered = combined_text.lower()

    # 1. Urgency / coercion signals
    urgency_hits = [p.strip(r"\b") for p in URGENCY_PATTERNS if re.search(p, lowered)]
    if urgency_hits:
        pts = min(14, 5 + len(urgency_hits) * 3)
        score += pts
        explanation.append({
            "indicator": "Urgency & Social Engineering Language",
            "category": "Behavioral Analysis",
            "impact": pts,
            "detail": f"Detected high-pressure phrasing ({len(urgency_hits)} triggers) designed to rush victim action.",
        })

    # 2. Credential / financial harvesting signals
    cred_hits = [p.strip(r"\b") for p in CREDENTIAL_PATTERNS if re.search(p, lowered)]
    if cred_hits:
        pts = min(14, 5 + len(cred_hits) * 3)
        score += pts
        explanation.append({
            "indicator": "Credential or Financial Harvesting Intent",
            "category": "Content Analysis",
            "impact": pts,
            "detail": f"References sensitive authentication or financial terms ({', '.join(cred_hits[:4])}).",
        })

    # 3. Authentication failures (SPF / DKIM / DMARC)
    auth_fails = []
    if parsed.spf_result in {"fail", "softfail"}:
        auth_fails.append(f"SPF={parsed.spf_result}")
    if parsed.dkim_result == "fail":
        auth_fails.append("DKIM=fail")
    if parsed.dmarc_result == "fail":
        auth_fails.append("DMARC=fail")
    if auth_fails:
        pts = min(20, len(auth_fails) * 8)
        score += pts
        explanation.append({
            "indicator": "Email Authentication Failure",
            "category": "Header Forensics",
            "impact": pts,
            "detail": f"Failed sender verification checks: {', '.join(auth_fails)}. High spoofing likelihood.",
        })

    # 4. Reply-To / Display-Name spoofing
    if parsed.reply_to and parsed.sender and parsed.reply_to.split("@")[-1] != parsed.sender_domain:
        score += 12
        explanation.append({
            "indicator": "Reply-To Domain Mismatch",
            "category": "Spoofing Detection",
            "impact": 12,
            "detail": f"From domain ({parsed.sender_domain}) differs from Reply-To ({parsed.reply_to}).",
        })

    # Brand impersonation from mismatched domain or webmail
    sender_name_low = parsed.sender_name.lower()
    for brand in BRAND_SPOOF_KEYWORDS:
        if brand in sender_name_low and brand not in parsed.sender_domain:
            score += 15
            explanation.append({
                "indicator": f"Display Name Brand Impersonation ({brand.title()})",
                "category": "Spoofing Detection",
                "impact": 15,
                "detail": f"Display name claims '{parsed.sender_name}' while sending domain is '{parsed.sender_domain}'.",
            })
            break

    # 5. Malicious / suspicious URLs
    malicious_urls = [u for u in url_reports if u["risk_level"] == "malicious"]
    suspicious_urls = [u for u in url_reports if u["risk_level"] == "suspicious"]
    mismatch_urls = [u for u in url_reports if u.get("is_anchor_mismatch")]
    if malicious_urls:
        pts = min(28, 18 + len(malicious_urls) * 5)
        score += pts
        explanation.append({
            "indicator": "Malicious URL / Threat Intel Match",
            "category": "Link Intelligence",
            "impact": pts,
            "detail": f"{len(malicious_urls)} link(s) flagged malicious by threat intelligence or URL heuristics.",
        })
    elif suspicious_urls:
        pts = min(16, 8 + len(suspicious_urls) * 4)
        score += pts
        explanation.append({
            "indicator": "Suspicious URL Characteristics",
            "category": "Link Intelligence",
            "impact": pts,
            "detail": f"{len(suspicious_urls)} link(s) use suspicious TLDs, shorteners, or lookalike domains.",
        })
    if mismatch_urls:
        score += 12
        explanation.append({
            "indicator": "Deceptive Hyperlink Anchor Mismatch",
            "category": "Link Intelligence",
            "impact": 12,
            "detail": "Visible link text advertises a trusted domain that differs from the actual destination URL.",
        })

    # 6. Suspicious attachments
    bad_attachments = [a for a in parsed.attachments if a.is_suspicious_ext]
    if bad_attachments:
        pts = min(20, 12 + len(bad_attachments) * 4)
        score += pts
        names = ", ".join(a.filename for a in bad_attachments[:3])
        explanation.append({
            "indicator": "High-Risk Attachment Extension",
            "category": "Attachment Forensics",
            "impact": pts,
            "detail": f"Contains potentially weaponized attachment(s): {names}.",
        })

    # 7. Suspicious origin IP geolocation
    suspicious_geos = [g for g in geo_records if g.get("is_suspicious_origin")]
    if suspicious_geos:
        g0 = suspicious_geos[0]
        score += 10
        explanation.append({
            "indicator": "Anomalous Sender Origin Infrastructure",
            "category": "Geolocation Intelligence",
            "impact": 10,
            "detail": f"Origin IP {g0['ip_address']} traced to {g0['city']}, {g0['country']} ({g0['isp']}).",
        })

    # 8. Legitimate auth bonus reduction when SPF+DKIM+DMARC all pass and no bad URLs
    if (
        parsed.spf_result == "pass"
        and parsed.dkim_result == "pass"
        and parsed.dmarc_result == "pass"
        and not malicious_urls
        and not bad_attachments
        and not mismatch_urls
    ):
        score = max(3, score - 12)
        explanation.append({
            "indicator": "Verified Sender Authentication (SPF/DKIM/DMARC Pass)",
            "category": "Header Forensics",
            "impact": -12,
            "detail": "Cryptographic DKIM signature and SPF/DMARC alignment passed.",
        })

    final_score = max(1, min(100, score))

    if final_score >= 70:
        classification = "malicious"
    elif final_score >= 38:
        classification = "suspicious"
    else:
        classification = "safe"

    # Sort explanation factors by absolute impact descending
    explanation.sort(key=lambda item: abs(item["impact"]), reverse=True)

    confidence = round(min(0.99, max(0.62, 0.55 + abs(final_score - 50) / 110)), 3)
    top_reasons = [f["indicator"] for f in explanation if f["impact"] > 0][:3]
    if classification == "safe":
        summary = f"Classified as SAFE (Risk {final_score}/100). No high-risk phishing or malware indicators detected."
    else:
        reason_str = "; ".join(top_reasons) if top_reasons else "elevated heuristic score"
        summary = f"Classified as {classification.upper()} (Risk {final_score}/100) driven by: {reason_str}."

    return AiAssessment(
        risk_score=final_score,
        classification=classification,
        ai_confidence=confidence,
        ml_probability=round(proba, 4),
        explanation=explanation,
        summary=summary,
    )
