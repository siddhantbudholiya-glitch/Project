# Email Threat Detection — AI Geolocation & Forensic Intelligence Platform

A full-stack working prototype for **AI-Powered Email Threat Detection, Geolocation and Forensic Intelligence** built with **FastAPI**, **Scikit-learn**, **SQLite**, **React**, **Tailwind CSS**, and **Leaflet**.

## Architecture
- **Backend (`backend/`)**:
  - `app/main.py`: FastAPI REST API + WebSocket (`/ws/alerts`) push alerts
  - `app/database.py` & `app/models.py`: SQLite storage (`emails`, `url_indicators`, `geolocation_records`, `forensic_artifacts`, `alerts`, `ingestion_configs`)
  - `app/services/email_parser.py`: RFC822 parser, HTML anchor vs `href` mismatch detection, `Received` IP chain extraction, attachment SHA-256 & MD5 hashing, SPF/DKIM/DMARC & `dnspython` MX lookups
  - `app/services/ai_detector.py`: Scikit-learn (`TfidfVectorizer` + `LogisticRegression`) + Explainable AI (XAI) risk scoring (`1–100`)
  - `app/services/threat_intel.py`: URLhaus API + VirusTotal API v3 + heuristic inspection
  - `app/services/geolocation.py`: MaxMind GeoLite2 / IP-API + local GeoIP fallback for multi-hop traceroute mapping
  - `app/services/pdf_report.py`: One-click PDF Forensic Investigation Report generator (`fpdf2`)
  - `app/services/ingestion.py`: IMAP polling & Gmail OAuth 2.0 integration

- **Frontend (`frontend/`)**:
  - React + Vite + Tailwind CSS v4 + Leaflet (`react-leaflet`) dark SOC dashboard
  - Real-time WebSocket threat feed, interactive global threat map, triage inbox, forensic dossier modal, email analyzer lab, and Gmail/IMAP/API settings

## Quick Start (Windows PowerShell)

### 1. Run Backend (FastAPI on port 8000)
```powershell
cd backend
.\.venv\Scripts\uvicorn.exe app.main:app --reload --port 8000
```

### 2. Run Frontend (Vite on port 5173)
```powershell
cd frontend
npm run dev
```

Or run both together from the project root:
```powershell
.\start-dev.ps1
```

Then open **http://localhost:5173** in your browser.
