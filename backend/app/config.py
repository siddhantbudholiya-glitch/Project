from pathlib import Path
from pydantic import ConfigDict
from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    model_config = ConfigDict(env_file=".env", extra="ignore")

    app_name: str = "Email Threat Detection — AI Geolocation & Forensics Platform"
    app_version: str = "1.0.0"
    database_url: str = f"sqlite:///{(Path(__file__).resolve().parent.parent / 'data' / 'sentinelmail.db').as_posix()}"
    model_path: str = str(Path(__file__).resolve().parent.parent / "data" / "phishing_model.joblib")
    geoip_db_path: str = str(Path(__file__).resolve().parent.parent / "data" / "GeoLite2-City.mmdb")
    virustotal_api_key: str = ""
    shodan_api_key: str = ""
    gmail_client_secrets_path: str = str(Path(__file__).resolve().parent.parent / "credentials.json")
    gmail_token_path: str = str(Path(__file__).resolve().parent.parent / "data" / "gmail_token.json")
    cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173,http://localhost:3000"
    enable_live_external_lookups: bool = True


settings = Settings()
