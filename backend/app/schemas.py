from datetime import datetime
from typing import Any
from pydantic import BaseModel, Field


class ExplanationFactor(BaseModel):
    indicator: str
    category: str
    impact: int
    detail: str


class UrlIndicatorOut(BaseModel):
    id: int
    url: str
    domain: str
    anchor_text: str
    is_shortened: bool
    is_anchor_mismatch: bool
    suspicious_patterns: list[str] = Field(default_factory=list)
    vt_status: str
    vt_malicious_count: int
    urlhaus_status: str
    risk_level: str


class GeolocationOut(BaseModel):
    id: int
    ip_address: str
    hop_order: int
    is_origin: bool
    country: str
    country_code: str
    city: str
    region: str
    isp: str
    org: str
    asn: str
    latitude: float
    longitude: float
    is_suspicious_origin: bool
    lookup_source: str


class AttachmentArtifact(BaseModel):
    filename: str
    content_type: str
    size_bytes: int
    sha256: str
    md5: str
    is_suspicious_ext: bool = False


class TimelineEvent(BaseModel):
    timestamp: str
    stage: str
    detail: str


class ForensicArtifactOut(BaseModel):
    spf_result: str
    dkim_result: str
    dmarc_result: str
    auth_spoofing_risk: str
    return_path: str
    x_mailer: str
    mx_records: list[str] = Field(default_factory=list)
    attachments: list[AttachmentArtifact] = Field(default_factory=list)
    timeline: list[TimelineEvent] = Field(default_factory=list)
    iocs: dict[str, Any] = Field(default_factory=dict)
    compliance_tags: list[str] = Field(default_factory=list)


class EmailSummaryOut(BaseModel):
    id: int
    message_id: str
    sender: str
    sender_name: str
    sender_domain: str
    recipient: str
    subject: str
    received_at: datetime
    ingested_at: datetime
    source_type: str
    risk_score: int
    classification: str
    ai_confidence: float
    summary: str
    origin_country: str = "Unknown"
    origin_city: str = "Unknown"
    origin_ip: str = ""
    latitude: float = 0.0
    longitude: float = 0.0
    url_count: int = 0
    malicious_url_count: int = 0
    attachment_count: int = 0


class EmailDetailOut(EmailSummaryOut):
    reply_to: str
    body_text: str
    body_html: str
    raw_headers: dict[str, Any] = Field(default_factory=dict)
    ai_explanation: list[ExplanationFactor] = Field(default_factory=list)
    urls: list[UrlIndicatorOut] = Field(default_factory=list)
    geolocations: list[GeolocationOut] = Field(default_factory=list)
    forensic_artifact: ForensicArtifactOut | None = None


class AlertOut(BaseModel):
    id: int
    email_id: int
    severity: str
    title: str
    message: str
    is_read: bool
    created_at: datetime


class DashboardStatsOut(BaseModel):
    total_emails: int
    malicious_count: int
    suspicious_count: int
    safe_count: int
    avg_risk_score: float
    unread_alerts: int
    unique_countries: int
    malicious_urls_total: int
    classification_breakdown: list[dict[str, Any]]
    top_countries: list[dict[str, Any]]
    recent_timeline: list[dict[str, Any]]


class RawEmailAnalyzeRequest(BaseModel):
    raw_email: str = Field(..., min_length=10, description="Full RFC822 raw email including headers and body")
    source_type: str = "manual"


class QuickComposeAnalyzeRequest(BaseModel):
    sender: str
    recipient: str = "soc-analyst@enterprise.local"
    reply_to: str = ""
    subject: str
    body: str
    sender_ip: str = ""
    spf_result: str = "none"
    dkim_result: str = "none"
    dmarc_result: str = "none"


class ImapConfigRequest(BaseModel):
    host: str = "imap.gmail.com"
    port: int = 993
    username: str
    password: str
    folder: str = "INBOX"
    limit: int = 5


class ApiKeysUpdateRequest(BaseModel):
    virustotal_api_key: str = ""
    shodan_api_key: str = ""
