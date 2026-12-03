from datetime import datetime, timezone
from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class EmailRecord(Base):
    __tablename__ = "emails"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    message_id: Mapped[str] = mapped_column(String(255), index=True)
    sender: Mapped[str] = mapped_column(String(255), index=True)
    sender_name: Mapped[str] = mapped_column(String(255), default="")
    sender_domain: Mapped[str] = mapped_column(String(255), index=True, default="")
    reply_to: Mapped[str] = mapped_column(String(255), default="")
    recipient: Mapped[str] = mapped_column(String(255), default="")
    subject: Mapped[str] = mapped_column(String(500), default="(No Subject)")
    body_text: Mapped[str] = mapped_column(Text, default="")
    body_html: Mapped[str] = mapped_column(Text, default="")
    raw_headers_json: Mapped[str] = mapped_column(Text, default="{}")
    received_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    ingested_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    source_type: Mapped[str] = mapped_column(String(50), default="manual")
    risk_score: Mapped[int] = mapped_column(Integer, default=0, index=True)
    classification: Mapped[str] = mapped_column(String(32), default="safe", index=True)
    ai_confidence: Mapped[float] = mapped_column(Float, default=0.0)
    ai_explanation_json: Mapped[str] = mapped_column(Text, default="[]")
    summary: Mapped[str] = mapped_column(Text, default="")

    urls: Mapped[list["UrlIndicator"]] = relationship(
        "UrlIndicator", back_populates="email", cascade="all, delete-orphan"
    )
    geolocations: Mapped[list["GeolocationRecord"]] = relationship(
        "GeolocationRecord", back_populates="email", cascade="all, delete-orphan"
    )
    forensic_artifact: Mapped["ForensicArtifact | None"] = relationship(
        "ForensicArtifact", back_populates="email", uselist=False, cascade="all, delete-orphan"
    )
    alerts: Mapped[list["AlertRecord"]] = relationship(
        "AlertRecord", back_populates="email", cascade="all, delete-orphan"
    )


class UrlIndicator(Base):
    __tablename__ = "url_indicators"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    email_id: Mapped[int] = mapped_column(ForeignKey("emails.id", ondelete="CASCADE"), index=True)
    url: Mapped[str] = mapped_column(Text)
    domain: Mapped[str] = mapped_column(String(255), index=True, default="")
    anchor_text: Mapped[str] = mapped_column(String(500), default="")
    is_shortened: Mapped[bool] = mapped_column(Boolean, default=False)
    is_anchor_mismatch: Mapped[bool] = mapped_column(Boolean, default=False)
    suspicious_patterns_json: Mapped[str] = mapped_column(Text, default="[]")
    vt_status: Mapped[str] = mapped_column(String(64), default="unchecked")
    vt_malicious_count: Mapped[int] = mapped_column(Integer, default=0)
    urlhaus_status: Mapped[str] = mapped_column(String(64), default="unchecked")
    risk_level: Mapped[str] = mapped_column(String(32), default="clean")

    email: Mapped["EmailRecord"] = relationship("EmailRecord", back_populates="urls")


class GeolocationRecord(Base):
    __tablename__ = "geolocation_records"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    email_id: Mapped[int] = mapped_column(ForeignKey("emails.id", ondelete="CASCADE"), index=True)
    ip_address: Mapped[str] = mapped_column(String(64), index=True)
    hop_order: Mapped[int] = mapped_column(Integer, default=1)
    is_origin: Mapped[bool] = mapped_column(Boolean, default=False)
    country: Mapped[str] = mapped_column(String(128), default="Unknown")
    country_code: Mapped[str] = mapped_column(String(16), default="")
    city: Mapped[str] = mapped_column(String(128), default="Unknown")
    region: Mapped[str] = mapped_column(String(128), default="")
    isp: Mapped[str] = mapped_column(String(255), default="Unknown")
    org: Mapped[str] = mapped_column(String(255), default="")
    asn: Mapped[str] = mapped_column(String(64), default="")
    latitude: Mapped[float] = mapped_column(Float, default=0.0)
    longitude: Mapped[float] = mapped_column(Float, default=0.0)
    is_suspicious_origin: Mapped[bool] = mapped_column(Boolean, default=False)
    lookup_source: Mapped[str] = mapped_column(String(64), default="fallback")

    email: Mapped["EmailRecord"] = relationship("EmailRecord", back_populates="geolocations")


class ForensicArtifact(Base):
    __tablename__ = "forensic_artifacts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    email_id: Mapped[int] = mapped_column(ForeignKey("emails.id", ondelete="CASCADE"), unique=True)
    spf_result: Mapped[str] = mapped_column(String(64), default="none")
    dkim_result: Mapped[str] = mapped_column(String(64), default="none")
    dmarc_result: Mapped[str] = mapped_column(String(64), default="none")
    auth_spoofing_risk: Mapped[str] = mapped_column(String(32), default="low")
    return_path: Mapped[str] = mapped_column(String(255), default="")
    x_mailer: Mapped[str] = mapped_column(String(255), default="")
    mx_records_json: Mapped[str] = mapped_column(Text, default="[]")
    attachments_json: Mapped[str] = mapped_column(Text, default="[]")
    timeline_json: Mapped[str] = mapped_column(Text, default="[]")
    iocs_json: Mapped[str] = mapped_column(Text, default="{}")
    compliance_tags_json: Mapped[str] = mapped_column(Text, default="[]")

    email: Mapped["EmailRecord"] = relationship("EmailRecord", back_populates="forensic_artifact")


class AlertRecord(Base):
    __tablename__ = "alerts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    email_id: Mapped[int] = mapped_column(ForeignKey("emails.id", ondelete="CASCADE"), index=True)
    severity: Mapped[str] = mapped_column(String(32), default="medium")
    title: Mapped[str] = mapped_column(String(255))
    message: Mapped[str] = mapped_column(Text)
    is_read: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)

    email: Mapped["EmailRecord"] = relationship("EmailRecord", back_populates="alerts")


class IngestionConfig(Base):
    __tablename__ = "ingestion_configs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    provider: Mapped[str] = mapped_column(String(64), unique=True)
    email_address: Mapped[str] = mapped_column(String(255), default="")
    settings_json: Mapped[str] = mapped_column(Text, default="{}")
    is_active: Mapped[bool] = mapped_column(Boolean, default=False)
    last_sync_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
