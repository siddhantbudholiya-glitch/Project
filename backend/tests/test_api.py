import asyncio
import httpx

from app.config import settings
from app.database import SessionLocal, init_db
from app.main import app
from app.services.ai_detector import get_model
from app.services.demo_data import seed_initial_data


def test_full_pipeline_and_pdf_report():
    settings.enable_live_external_lookups = False
    init_db()
    get_model()
    with SessionLocal() as db:
        seed_initial_data(db)

    async def _run():
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            health = await client.get("/api/health")
            assert health.status_code == 200
            assert health.json()["status"] == "healthy"

            stats = await client.get("/api/dashboard/stats")
            assert stats.status_code == 200
            data = stats.json()
            assert data["total_emails"] >= 6

            compose_resp = await client.post(
                "/api/analyze/compose",
                json={
                    "sender": "Microsoft Security <alert@micros0ft-verify.xyz>",
                    "recipient": "analyst@oist-enterprise.edu",
                    "reply_to": "attacker@mail.ru",
                    "subject": "URGENT: Account Suspended - Verify Password Immediately",
                    "body": "Click http://micros0ft-verify.xyz/secure-login to enter your password and OTP within 24 hours.",
                    "sender_ip": "185.220.101.42",
                    "spf_result": "fail",
                    "dkim_result": "fail",
                    "dmarc_result": "fail",
                },
            )
            assert compose_resp.status_code == 200
            detail = compose_resp.json()
            assert detail["classification"] == "malicious"
            assert detail["risk_score"] >= 70
            assert detail["origin_country"] == "Russia"
            assert len(detail["ai_explanation"]) >= 3

            pdf_resp = await client.get(f"/api/emails/{detail['id']}/report.pdf")
            assert pdf_resp.status_code == 200
            assert pdf_resp.headers["content-type"] == "application/pdf"
            assert pdf_resp.content.startswith(b"%PDF")

            del_resp = await client.delete(f"/api/emails/{detail['id']}")
            assert del_resp.status_code == 200

    asyncio.run(_run())
