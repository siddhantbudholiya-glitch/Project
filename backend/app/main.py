from contextlib import asynccontextmanager
from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, File, HTTPException, Query, UploadFile, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, Response
from fastapi.staticfiles import StaticFiles
from sqlalchemy import desc
from sqlalchemy.orm import Session, selectinload

from app.config import settings
from app.database import SessionLocal, get_db, init_db
from app.models import AlertRecord, EmailRecord, GeolocationRecord, IngestionConfig, UrlIndicator
from app.schemas import (
    AlertOut,
    ApiKeysUpdateRequest,
    DashboardStatsOut,
    EmailDetailOut,
    EmailSummaryOut,
    ImapConfigRequest,
    QuickComposeAnalyzeRequest,
    RawEmailAnalyzeRequest,
)
from app.services.ai_detector import get_model
from app.services.demo_data import build_simulated_raw_email, seed_initial_data
from app.services.ingestion import (
    fetch_gmail_oauth_emails,
    fetch_imap_emails,
    get_gmail_oauth_status,
)
from app.services.pdf_report import generate_forensic_pdf
from app.services.pipeline import (
    process_and_store_raw_email,
    serialize_email_detail,
    serialize_email_summary,
)


class AlertConnectionManager:
    def __init__(self) -> None:
        self.active_connections: list[WebSocket] = []

    async def connect(self, websocket: WebSocket) -> None:
        await websocket.accept()
        self.active_connections.append(websocket)

    def disconnect(self, websocket: WebSocket) -> None:
        if websocket in self.active_connections:
            self.active_connections.remove(websocket)

    async def broadcast(self, payload: dict[str, Any]) -> None:
        dead: list[WebSocket] = []
        for ws in self.active_connections:
            try:
                await ws.send_json(payload)
            except Exception:
                dead.append(ws)
        for ws in dead:
            self.disconnect(ws)


ws_manager = AlertConnectionManager()


@asynccontextmanager
async def lifespan(_: FastAPI):
    init_db()
    get_model()
    with SessionLocal() as db:
        seed_initial_data(db)
    yield


app = FastAPI(
    title=settings.app_name,
    version=settings.app_version,
    lifespan=lifespan,
)

origins = [o.strip() for o in settings.cors_origins.split(",") if o.strip()]
app.add_middleware(
    CORSMiddleware,
    allow_origins=origins or ["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


def _email_query(db: Session):
    return db.query(EmailRecord).options(
        selectinload(EmailRecord.urls),
        selectinload(EmailRecord.geolocations),
        selectinload(EmailRecord.forensic_artifact),
    )


async def _broadcast_analysis_event(email_rec: EmailRecord, alert_rec: AlertRecord | None) -> None:
    payload: dict[str, Any] = {
        "type": "email_analyzed",
        "email": {
            "id": email_rec.id,
            "subject": email_rec.subject,
            "sender": email_rec.sender,
            "risk_score": email_rec.risk_score,
            "classification": email_rec.classification,
        },
    }
    if alert_rec is not None:
        payload["alert"] = {
            "id": alert_rec.id,
            "email_id": alert_rec.email_id,
            "severity": alert_rec.severity,
            "title": alert_rec.title,
            "message": alert_rec.message,
            "is_read": alert_rec.is_read,
            "created_at": alert_rec.created_at.isoformat(),
        }
    await ws_manager.broadcast(payload)


@app.get("/api/health")
def health_check():
    return {
        "status": "healthy",
        "service": settings.app_name,
        "version": settings.app_version,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


@app.get("/api/dashboard/stats", response_model=DashboardStatsOut)
def get_dashboard_stats(db: Session = Depends(get_db)):
    emails = _email_query(db).order_by(desc(EmailRecord.ingested_at)).all()
    total = len(emails)
    malicious = sum(1 for e in emails if e.classification == "malicious")
    suspicious = sum(1 for e in emails if e.classification == "suspicious")
    safe = sum(1 for e in emails if e.classification == "safe")
    avg_score = round(sum(e.risk_score for e in emails) / total, 1) if total else 0.0
    unread_alerts = db.query(AlertRecord).filter(AlertRecord.is_read.is_(False)).count()

    countries: dict[str, int] = {}
    for e in emails:
        origin = next((g for g in e.geolocations if g.is_origin), None)
        if origin and origin.country:
            countries[origin.country] = countries.get(origin.country, 0) + 1

    malicious_urls_total = (
        db.query(UrlIndicator)
        .filter(UrlIndicator.risk_level.in_(["malicious", "suspicious"]))
        .count()
    )

    top_countries = [
        {"country": c, "count": cnt}
        for c, cnt in sorted(countries.items(), key=lambda x: x[1], reverse=True)[:6]
    ]

    recent_timeline = [
        {
            "id": e.id,
            "label": e.subject[:24] + ("..." if len(e.subject) > 24 else ""),
            "risk_score": e.risk_score,
            "classification": e.classification,
        }
        for e in reversed(emails[:10])
    ]

    return {
        "total_emails": total,
        "malicious_count": malicious,
        "suspicious_count": suspicious,
        "safe_count": safe,
        "avg_risk_score": avg_score,
        "unread_alerts": unread_alerts,
        "unique_countries": len(countries),
        "malicious_urls_total": malicious_urls_total,
        "classification_breakdown": [
            {"name": "Malicious", "value": malicious, "color": "#ef4444"},
            {"name": "Suspicious", "value": suspicious, "color": "#f59e0b"},
            {"name": "Safe", "value": safe, "color": "#10b981"},
        ],
        "top_countries": top_countries,
        "recent_timeline": recent_timeline,
    }


@app.get("/api/emails", response_model=list[EmailSummaryOut])
def list_emails(
    classification: str | None = Query(default=None),
    search: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    db: Session = Depends(get_db),
):
    query = _email_query(db)
    if classification and classification in {"safe", "suspicious", "malicious"}:
        query = query.filter(EmailRecord.classification == classification)
    if search:
        like = f"%{search.strip()}%"
        query = query.filter(
            (EmailRecord.subject.ilike(like))
            | (EmailRecord.sender.ilike(like))
            | (EmailRecord.sender_domain.ilike(like))
        )
    rows = query.order_by(desc(EmailRecord.id)).limit(limit).all()
    return [serialize_email_summary(r) for r in rows]


@app.get("/api/emails/{email_id}", response_model=EmailDetailOut)
def get_email_detail(email_id: int, db: Session = Depends(get_db)):
    email_rec = _email_query(db).filter(EmailRecord.id == email_id).first()
    if not email_rec:
        raise HTTPException(status_code=404, detail="Email record not found")
    return serialize_email_detail(email_rec)


@app.delete("/api/emails/{email_id}")
def delete_email(email_id: int, db: Session = Depends(get_db)):
    email_rec = db.query(EmailRecord).filter(EmailRecord.id == email_id).first()
    if not email_rec:
        raise HTTPException(status_code=404, detail="Email record not found")
    db.delete(email_rec)
    db.commit()
    return {"deleted": True, "id": email_id}


@app.get("/api/emails/{email_id}/report.pdf")
def download_forensic_pdf(email_id: int, db: Session = Depends(get_db)):
    email_rec = _email_query(db).filter(EmailRecord.id == email_id).first()
    if not email_rec:
        raise HTTPException(status_code=404, detail="Email record not found")
    pdf_bytes = generate_forensic_pdf(email_rec)
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="Email_Threat_Forensic_Report_{email_id}.pdf"'
        },
    )


@app.post("/api/analyze/raw", response_model=EmailDetailOut)
async def analyze_raw_email(payload: RawEmailAnalyzeRequest, db: Session = Depends(get_db)):
    email_rec, alert_rec = process_and_store_raw_email(
        db,
        payload.raw_email,
        source_type=payload.source_type,
    )
    email_rec = _email_query(db).filter(EmailRecord.id == email_rec.id).first()
    assert email_rec is not None
    await _broadcast_analysis_event(email_rec, alert_rec)
    return serialize_email_detail(email_rec)


@app.post("/api/analyze/upload", response_model=EmailDetailOut)
async def upload_eml_file(file: UploadFile = File(...), db: Session = Depends(get_db)):
    content = await file.read()
    if not content:
        raise HTTPException(status_code=400, detail="Uploaded file is empty")
    email_rec, alert_rec = process_and_store_raw_email(
        db,
        content,
        source_type="eml_upload",
    )
    email_rec = _email_query(db).filter(EmailRecord.id == email_rec.id).first()
    assert email_rec is not None
    await _broadcast_analysis_event(email_rec, alert_rec)
    return serialize_email_detail(email_rec)


@app.post("/api/analyze/compose", response_model=EmailDetailOut)
async def analyze_quick_compose(payload: QuickComposeAnalyzeRequest, db: Session = Depends(get_db)):
    headers = [
        f"From: {payload.sender}",
        f"To: {payload.recipient}",
    ]
    if payload.reply_to:
        headers.append(f"Reply-To: {payload.reply_to}")
    headers.append(f"Subject: {payload.subject}")
    headers.append(f"Date: {datetime.now(timezone.utc).strftime('%a, %d %b %Y %H:%M:%S +0000')}")
    headers.append(
        f"Authentication-Results: mx.sentinelmail.local; spf={payload.spf_result}; dkim={payload.dkim_result}; dmarc={payload.dmarc_result}"
    )
    if payload.sender_ip.strip():
        headers.append(
            f"Received: from sender-host ([{payload.sender_ip.strip()}]) by mx.sentinelmail.local with ESMTP"
        )
    headers.append('Content-Type: text/plain; charset="utf-8"')
    raw_email = "\n".join(headers) + "\n\n" + payload.body

    email_rec, alert_rec = process_and_store_raw_email(
        db,
        raw_email,
        source_type="quick_compose",
    )
    email_rec = _email_query(db).filter(EmailRecord.id == email_rec.id).first()
    assert email_rec is not None
    await _broadcast_analysis_event(email_rec, alert_rec)
    return serialize_email_detail(email_rec)


@app.post("/api/simulate/incoming", response_model=EmailDetailOut)
async def simulate_incoming_email(db: Session = Depends(get_db)):
    raw = build_simulated_raw_email()
    email_rec, alert_rec = process_and_store_raw_email(
        db,
        raw,
        source_type="live_simulation",
        resolve_dns=False,
    )
    email_rec = _email_query(db).filter(EmailRecord.id == email_rec.id).first()
    assert email_rec is not None
    await _broadcast_analysis_event(email_rec, alert_rec)
    return serialize_email_detail(email_rec)


@app.get("/api/map/markers")
def get_map_markers(db: Session = Depends(get_db)):
    emails = _email_query(db).order_by(desc(EmailRecord.id)).limit(100).all()
    markers = []
    for e in emails:
        geos = sorted(e.geolocations, key=lambda g: g.hop_order)
        if not geos:
            continue
        origin = next((g for g in geos if g.is_origin), geos[0])
        markers.append({
            "email_id": e.id,
            "subject": e.subject,
            "sender": e.sender,
            "risk_score": e.risk_score,
            "classification": e.classification,
            "ip_address": origin.ip_address,
            "country": origin.country,
            "city": origin.city,
            "isp": origin.isp,
            "latitude": origin.latitude,
            "longitude": origin.longitude,
            "is_suspicious_origin": origin.is_suspicious_origin,
            "hops": [
                {
                    "hop_order": g.hop_order,
                    "ip_address": g.ip_address,
                    "city": g.city,
                    "country": g.country,
                    "latitude": g.latitude,
                    "longitude": g.longitude,
                }
                for g in geos
            ],
        })
    return markers


@app.get("/api/alerts", response_model=list[AlertOut])
def list_alerts(limit: int = Query(default=30, ge=1, le=200), db: Session = Depends(get_db)):
    return db.query(AlertRecord).order_by(desc(AlertRecord.created_at)).limit(limit).all()


@app.post("/api/alerts/{alert_id}/read")
def mark_alert_read(alert_id: int, db: Session = Depends(get_db)):
    alert = db.query(AlertRecord).filter(AlertRecord.id == alert_id).first()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    alert.is_read = True
    db.commit()
    return {"ok": True}


@app.post("/api/alerts/read-all")
def mark_all_alerts_read(db: Session = Depends(get_db)):
    db.query(AlertRecord).update({AlertRecord.is_read: True})
    db.commit()
    return {"ok": True}


@app.get("/api/ingestion/status")
def ingestion_status(db: Session = Depends(get_db)):
    imap_cfg = db.query(IngestionConfig).filter(IngestionConfig.provider == "imap").first()
    return {
        "gmail_oauth": get_gmail_oauth_status(),
        "imap": {
            "configured": bool(imap_cfg and imap_cfg.is_active),
            "email_address": imap_cfg.email_address if imap_cfg else "",
            "last_sync_at": imap_cfg.last_sync_at.isoformat() if (imap_cfg and imap_cfg.last_sync_at) else None,
            "settings": json.loads(imap_cfg.settings_json) if imap_cfg else {},
        },
        "threat_intel": {
            "virustotal_configured": bool(settings.virustotal_api_key.strip()),
            "shodan_configured": bool(settings.shodan_api_key.strip()),
            "urlhaus_enabled": settings.enable_live_external_lookups,
        },
    }


@app.post("/api/ingestion/imap/sync")
async def sync_imap(payload: ImapConfigRequest, db: Session = Depends(get_db)):
    try:
        emails = fetch_imap_emails(
            db,
            host=payload.host,
            port=payload.port,
            username=payload.username,
            password=payload.password,
            folder=payload.folder,
            limit=payload.limit,
        )
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"IMAP sync failed: {exc}") from exc

    for e in emails:
        await _broadcast_analysis_event(e, None)
    return {"synced_count": len(emails), "email_ids": [e.id for e in emails]}


@app.post("/api/ingestion/gmail/sync")
async def sync_gmail(limit: int = Query(default=5, ge=1, le=20), db: Session = Depends(get_db)):
    try:
        emails = fetch_gmail_oauth_emails(db, limit=limit)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    for e in emails:
        await _broadcast_analysis_event(e, None)
    return {"synced_count": len(emails), "email_ids": [e.id for e in emails]}


@app.post("/api/settings/apikeys")
def update_api_keys(payload: ApiKeysUpdateRequest):
    if payload.virustotal_api_key.strip():
        settings.virustotal_api_key = payload.virustotal_api_key.strip()
    if payload.shodan_api_key.strip():
        settings.shodan_api_key = payload.shodan_api_key.strip()
    return {
        "virustotal_configured": bool(settings.virustotal_api_key.strip()),
        "shodan_configured": bool(settings.shodan_api_key.strip()),
    }


@app.websocket("/ws/alerts")
async def websocket_alerts(websocket: WebSocket):
    await ws_manager.connect(websocket)
    try:
        await websocket.send_json({"type": "connected", "message": "Real-time threat stream active"})
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        ws_manager.disconnect(websocket)


# Serve built React frontend when available (single-container / production deployment)
FRONTEND_DIST = Path(__file__).resolve().parent.parent.parent / "frontend" / "dist"
if (FRONTEND_DIST / "assets").exists():
    app.mount("/assets", StaticFiles(directory=str(FRONTEND_DIST / "assets")), name="assets")


@app.get("/{full_path:path}")
def serve_frontend(full_path: str):
    if full_path.startswith(("api/", "ws/")):
        raise HTTPException(status_code=404, detail="Endpoint not found")
    index_file = FRONTEND_DIST / "index.html"
    if not index_file.exists():
        raise HTTPException(status_code=404, detail="Frontend bundle not built")
    candidate = FRONTEND_DIST / full_path
    if full_path and candidate.is_file():
        return FileResponse(str(candidate))
    return FileResponse(str(index_file))
