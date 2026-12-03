from datetime import datetime, timezone
import imaplib
import json
from pathlib import Path
from typing import Any
from sqlalchemy.orm import Session

from app.config import settings
from app.models import EmailRecord, IngestionConfig
from app.services.pipeline import process_and_store_raw_email


def fetch_imap_emails(
    db: Session,
    host: str,
    port: int,
    username: str,
    password: str,
    folder: str = "INBOX",
    limit: int = 5,
) -> list[EmailRecord]:
    ingested: list[EmailRecord] = []
    mail = imaplib.IMAP4_SSL(host, port)
    try:
        mail.login(username, password)
        status, _ = mail.select(folder, readonly=True)
        if status != "OK":
            raise RuntimeError(f"Could not select IMAP folder '{folder}'")

        status, data = mail.search(None, "ALL")
        if status != "OK" or not data or not data[0]:
            return []

        msg_ids = data[0].split()[-max(1, min(limit, 20)):]
        for num in reversed(msg_ids):
            res_status, msg_data = mail.fetch(num, "(RFC822)")
            if res_status != "OK" or not msg_data:
                continue
            raw_bytes = None
            for part in msg_data:
                if isinstance(part, tuple) and len(part) >= 2:
                    raw_bytes = part[1]
                    break
            if not raw_bytes:
                continue
            email_rec, _ = process_and_store_raw_email(db, raw_bytes, source_type="imap")
            ingested.append(email_rec)

        # Save non-secret config status
        cfg = db.query(IngestionConfig).filter(IngestionConfig.provider == "imap").first()
        if not cfg:
            cfg = IngestionConfig(provider="imap")
            db.add(cfg)
        cfg.email_address = username
        cfg.settings_json = json.dumps({"host": host, "port": port, "folder": folder})
        cfg.is_active = True
        cfg.last_sync_at = datetime.now(timezone.utc)
        db.commit()
    finally:
        try:
            mail.logout()
        except Exception:
            pass
    return ingested


def get_gmail_oauth_status() -> dict[str, Any]:
    secrets_exists = Path(settings.gmail_client_secrets_path).exists()
    token_exists = Path(settings.gmail_token_path).exists()
    return {
        "provider": "gmail_oauth",
        "client_secrets_configured": secrets_exists,
        "token_present": token_exists,
        "ready": secrets_exists and token_exists,
        "client_secrets_path": settings.gmail_client_secrets_path,
        "scopes": ["https://www.googleapis.com/auth/gmail.readonly"],
    }


def fetch_gmail_oauth_emails(db: Session, limit: int = 5) -> list[EmailRecord]:
    status = get_gmail_oauth_status()
    if not status["token_present"]:
        raise RuntimeError(
            "Gmail OAuth token not found. Place credentials.json in backend/ and authorize via Gmail OAuth flow, or use IMAP with an App Password."
        )

    import base64
    from google.oauth2.credentials import Credentials  # type: ignore
    from googleapiclient.discovery import build  # type: ignore

    creds = Credentials.from_authorized_user_file(
        settings.gmail_token_path,
        ["https://www.googleapis.com/auth/gmail.readonly"],
    )
    service = build("gmail", "v1", credentials=creds)
    results = service.users().messages().list(userId="me", maxResults=max(1, min(limit, 20))).execute()
    messages = results.get("messages", [])
    ingested: list[EmailRecord] = []
    for item in messages:
        msg = service.users().messages().get(userId="me", id=item["id"], format="raw").execute()
        raw_b64 = msg.get("raw", "")
        if not raw_b64:
            continue
        raw_bytes = base64.urlsafe_b64decode(raw_b64)
        email_rec, _ = process_and_store_raw_email(db, raw_bytes, source_type="gmail_oauth")
        ingested.append(email_rec)
    return ingested
