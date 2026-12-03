from pathlib import Path
from typing import Any
import hashlib

import httpx

from app.config import settings

# Built-in fallback GeoIP intelligence for demo / offline / synthetic IPs
FALLBACK_GEO_DB: dict[str, dict[str, Any]] = {
    "185.220.101.42": {
        "country": "Russia",
        "country_code": "RU",
        "city": "Moscow",
        "region": "Moscow",
        "isp": "Tor Exit / Bulletproof Hosting",
        "org": "AS205100",
        "asn": "AS205100",
        "latitude": 55.7558,
        "longitude": 37.6173,
        "is_suspicious_origin": True,
    },
    "45.142.212.61": {
        "country": "Netherlands",
        "country_code": "NL",
        "city": "Amsterdam",
        "region": "North Holland",
        "isp": "Offshore VPS Hosting B.V.",
        "org": "AS49981",
        "asn": "AS49981",
        "latitude": 52.3676,
        "longitude": 4.9041,
        "is_suspicious_origin": True,
    },
    "103.214.112.18": {
        "country": "Singapore",
        "country_code": "SG",
        "city": "Singapore",
        "region": "Central Singapore",
        "isp": "CloudAsia Relay Ltd",
        "org": "AS138915",
        "asn": "AS138915",
        "latitude": 1.3521,
        "longitude": 103.8198,
        "is_suspicious_origin": False,
    },
    "196.201.214.77": {
        "country": "Nigeria",
        "country_code": "NG",
        "city": "Lagos",
        "region": "Lagos",
        "isp": "West Africa Telecom",
        "org": "AS37148",
        "asn": "AS37148",
        "latitude": 6.5244,
        "longitude": 3.3792,
        "is_suspicious_origin": True,
    },
    "140.82.112.26": {
        "country": "United States",
        "country_code": "US",
        "city": "San Francisco",
        "region": "California",
        "isp": "GitHub Inc.",
        "org": "GitHub Mail Relay",
        "asn": "AS36459",
        "asn_org": "GitHub",
        "latitude": 37.7749,
        "longitude": -122.4194,
        "is_suspicious_origin": False,
    },
    "209.85.220.41": {
        "country": "United States",
        "country_code": "US",
        "city": "Mountain View",
        "region": "California",
        "isp": "Google LLC",
        "org": "Google Mail Servers",
        "asn": "AS15169",
        "latitude": 37.3861,
        "longitude": -122.0839,
        "is_suspicious_origin": False,
    },
    "54.240.48.10": {
        "country": "United States",
        "country_code": "US",
        "city": "Ashburn",
        "region": "Virginia",
        "isp": "Amazon SES",
        "org": "Amazon.com Inc.",
        "asn": "AS16509",
        "latitude": 39.0438,
        "longitude": -77.4874,
        "is_suspicious_origin": False,
    },
    "103.21.58.14": {
        "country": "India",
        "country_code": "IN",
        "city": "Bhopal",
        "region": "Madhya Pradesh",
        "isp": "National Knowledge Network",
        "org": "OIST Academic Relay",
        "asn": "AS55836",
        "latitude": 23.2599,
        "longitude": 77.4126,
        "is_suspicious_origin": False,
    },
    "91.132.147.88": {
        "country": "Germany",
        "country_code": "DE",
        "city": "Frankfurt",
        "region": "Hesse",
        "isp": "FastHost EU GmbH",
        "org": "AS209588",
        "asn": "AS209588",
        "latitude": 50.1109,
        "longitude": 8.6821,
        "is_suspicious_origin": True,
    },
}

_FALLBACK_REGIONS = [
    ("United States", "US", "New York", "New York", "DigitalOcean LLC", "AS14061", 40.7128, -74.0060, False),
    ("India", "IN", "Bengaluru", "Karnataka", "Bharti Airtel Ltd", "AS24560", 12.9716, 77.5946, False),
    ("United Kingdom", "GB", "London", "England", "Cloudflare UK", "AS13335", 51.5072, -0.1276, False),
    ("Romania", "RO", "Bucharest", "Bucharest", "M247 Europe SRL", "AS9009", 44.4268, 26.1025, True),
    ("Brazil", "BR", "Sao Paulo", "SP", "Latam Cloud Hosting", "AS262589", -23.5505, -46.6333, False),
]

_GEO_CACHE: dict[str, dict[str, Any]] = {}


def _lookup_geolite2(ip: str) -> dict[str, Any] | None:
    db_path = Path(settings.geoip_db_path)
    if not db_path.exists():
        return None
    try:
        import geoip2.database  # type: ignore

        with geoip2.database.Reader(str(db_path)) as reader:
            resp = reader.city(ip)
            return {
                "country": resp.country.name or "Unknown",
                "country_code": resp.country.iso_code or "",
                "city": resp.city.name or "Unknown",
                "region": resp.subdivisions.most_specific.name or "",
                "isp": "GeoLite2 City DB",
                "org": "",
                "asn": "",
                "latitude": float(resp.location.latitude or 0.0),
                "longitude": float(resp.location.longitude or 0.0),
                "is_suspicious_origin": False,
                "lookup_source": "maxmind_geolite2",
            }
    except Exception:
        return None


def _lookup_ip_api(ip: str) -> dict[str, Any] | None:
    if not settings.enable_live_external_lookups:
        return None
    try:
        with httpx.Client(timeout=2.5) as client:
            resp = client.get(
                f"http://ip-api.com/json/{ip}",
                params={"fields": "status,country,countryCode,regionName,city,lat,lon,isp,org,as,proxy,hosting"},
            )
            if resp.status_code == 200:
                data = resp.json()
                if data.get("status") == "success":
                    is_susp = bool(data.get("proxy") or data.get("hosting"))
                    return {
                        "country": data.get("country") or "Unknown",
                        "country_code": data.get("countryCode") or "",
                        "city": data.get("city") or "Unknown",
                        "region": data.get("regionName") or "",
                        "isp": data.get("isp") or "Unknown",
                        "org": data.get("org") or "",
                        "asn": (data.get("as") or "").split(" ")[0],
                        "latitude": float(data.get("lat") or 0.0),
                        "longitude": float(data.get("lon") or 0.0),
                        "is_suspicious_origin": is_susp,
                        "lookup_source": "ip_api",
                    }
    except Exception:
        pass
    return None


def geolocate_ip(ip: str, hop_order: int = 1, is_origin: bool = False) -> dict[str, Any]:
    if ip in _GEO_CACHE:
        rec = dict(_GEO_CACHE[ip])
        rec["ip_address"] = ip
        rec["hop_order"] = hop_order
        rec["is_origin"] = is_origin
        return rec

    if ip in FALLBACK_GEO_DB:
        rec = dict(FALLBACK_GEO_DB[ip])
        rec["lookup_source"] = "local_threat_geo_db"
    else:
        rec = _lookup_geolite2(ip) or _lookup_ip_api(ip)
        if not rec:
            idx = int(hashlib.md5(ip.encode()).hexdigest(), 16) % len(_FALLBACK_REGIONS)
            c, cc, city, reg, isp, asn, lat, lon, susp = _FALLBACK_REGIONS[idx]
            rec = {
                "country": c,
                "country_code": cc,
                "city": city,
                "region": reg,
                "isp": isp,
                "org": isp,
                "asn": asn,
                "latitude": lat,
                "longitude": lon,
                "is_suspicious_origin": susp,
                "lookup_source": "deterministic_fallback",
            }

    _GEO_CACHE[ip] = dict(rec)
    rec["ip_address"] = ip
    rec["hop_order"] = hop_order
    rec["is_origin"] = is_origin
    return rec


def trace_email_geolocation(ips: list[str]) -> list[dict[str, Any]]:
    if not ips:
        return []
    records = []
    for idx, ip in enumerate(ips, start=1):
        records.append(geolocate_ip(ip, hop_order=idx, is_origin=(idx == 1)))
    return records
