import random
from sqlalchemy.orm import Session

from app.models import EmailRecord
from app.services.pipeline import process_and_store_raw_email

SAMPLE_RAW_EMAILS: list[str] = [
    # 1. High-risk credential phishing (Microsoft 365 lookalike, Russia Tor origin, SPF/DMARC fail)
    """From: "Microsoft 365 Security" <security-alert@micros0ft-support.xyz>
To: soc-team@oist-enterprise.edu
Reply-To: verify-desk@mail.ru
Subject: URGENT: Unusual sign-in detected - Account suspended within 24 hours
Date: Thu, 03 Dec 2026 14:15:00 +0000
Message-ID: <phish-ms365-001@micros0ft-support.xyz>
Return-Path: <bounce@micros0ft-support.xyz>
X-Mailer: BulkPhish v4.2
Authentication-Results: mx.oist-enterprise.edu; spf=fail smtp.mailfrom=micros0ft-support.xyz; dkim=fail; dmarc=fail
Received: from relay.oist-enterprise.edu ([103.21.58.14]) by mx.oist-enterprise.edu with ESMTPS; Thu, 03 Dec 2026 14:15:02 +0000
Received: from node-exit.tor-relay.ru ([185.220.101.42]) by relay.oist-enterprise.edu with ESMTP; Thu, 03 Dec 2026 14:14:58 +0000
Content-Type: text/html; charset="utf-8"

<html><body>
<p><b>Action Required:</b> Unusual sign-in attempt detected on your Microsoft 365 mailbox from an unrecognized device.</p>
<p>Your account has been temporarily locked. Verify your password immediately to restore access:</p>
<p><a href="http://micros0ft-support.xyz/secure-login/verify-account">https://login.microsoftonline.com/verify</a></p>
<p>Failure to confirm within 24 hours will result in permanent deletion.</p>
</body></html>
""",
    # 2. BEC / Wire Transfer Fraud from Netherlands offshore VPS
    """From: "Vipul Pardeshi (Director)" <director.office@gmail.com>
To: accounts@oist-enterprise.edu
Reply-To: finance-urgent@proton.me
Subject: Urgent Wire Transfer Request - Confidential Vendor Invoice #99482
Date: Thu, 03 Dec 2026 12:40:00 +0000
Message-ID: <bec-wire-002@gmail.com>
Return-Path: <spoof@offshore-vps.nl>
X-Mailer: PHPMailer 6.8
Authentication-Results: mx.oist-enterprise.edu; spf=softfail; dkim=none; dmarc=fail
Received: from edge.cloudasia.sg ([103.214.112.18]) by mx.oist-enterprise.edu with ESMTPS; Thu, 03 Dec 2026 12:40:03 +0000
Received: from vps-991.offshore.nl ([45.142.212.61]) by edge.cloudasia.sg with ESMTP; Thu, 03 Dec 2026 12:39:55 +0000
Content-Type: text/plain; charset="utf-8"

Hi,

Are you at your desk? I am in a confidential board meeting and need you to process an urgent wire transfer of $48,500 today before bank cutoff.
Do not call, just reply to this email or review the payment portal at http://185.220.101.42/invoice-99482 and confirm your bank credentials.

Regards,
Director Office
""",
    # 3. Banking KYC Scam with attachment & URL shortener (Lagos origin)
    """From: "SBI KYC Compliance" <kyc-update@sbi-kyc-portal.top>
To: student.user@oist-enterprise.edu
Subject: Final Warning: Your SBI KYC is expiring today - Update PAN & OTP now
Date: Thu, 03 Dec 2026 10:20:00 +0000
Message-ID: <kyc-sbi-003@sbi-kyc-portal.top>
Return-Path: <mailer@sbi-kyc-portal.top>
Authentication-Results: mx.oist-enterprise.edu; spf=fail; dkim=fail; dmarc=none
Received: from mail.westafrica-gw.ng ([196.201.214.77]) by mx.oist-enterprise.edu with ESMTP; Thu, 03 Dec 2026 10:20:01 +0000
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="BOUNDARY123"

--BOUNDARY123
Content-Type: text/plain; charset="utf-8"

Dear Customer,
Your bank account and debit card will be blocked tonight because your KYC verification expired.
Submit your PAN, OTP, and login password immediately at https://bit.ly/sbi-kyc-verify-now or open the attached HTML form.

--BOUNDARY123
Content-Type: text/html; name="SBI_KYC_Form.html"
Content-Disposition: attachment; filename="SBI_KYC_Form.html"

<html><body><form action="http://sbi-kyc-portal.top/steal">Enter OTP and PIN</form></body></html>
--BOUNDARY123--
""",
    # 4. Suspicious Promotional / Crypto Lure (Germany host)
    """From: "Crypto Airdrop Desk" <rewards@token-claim-bonus.cc>
To: siddhant@oist-enterprise.edu
Subject: Action Required: Claim your $1,000 Wallet Backup Reward before expiration
Date: Thu, 03 Dec 2026 09:05:00 +0000
Message-ID: <crypto-004@token-claim-bonus.cc>
Authentication-Results: mx.oist-enterprise.edu; spf=neutral; dkim=none; dmarc=none
Received: from host88.fasthost-eu.de ([91.132.147.88]) by mx.oist-enterprise.edu with ESMTP; Thu, 03 Dec 2026 09:05:01 +0000
Content-Type: text/plain; charset="utf-8"

Connect your MetaMask wallet seed phrase to verify eligibility and claim your bonus tokens:
https://tinyurl.com/claim-wallet-bonus
Offer expires in 2 hours.
""",
    # 5. Safe GitHub PR Notification (US GitHub IP, SPF/DKIM/DMARC pass)
    """From: "GitHub" <notifications@github.com>
To: somendra@oist-enterprise.edu
Subject: [OIST-CSE/sentinelmail-ai] Pull request #42 merged: Add Leaflet Threat Map
Date: Thu, 03 Dec 2026 08:30:00 +0000
Message-ID: <pr-42@github.com>
Return-Path: <noreply@github.com>
Authentication-Results: mx.oist-enterprise.edu; spf=pass; dkim=pass; dmarc=pass
Received: from smtp.github.com ([140.82.112.26]) by mx.oist-enterprise.edu with ESMTPS; Thu, 03 Dec 2026 08:30:01 +0000
Content-Type: text/plain; charset="utf-8"

Your pull request #42 in OIST-CSE/sentinelmail-ai was merged into main.
View the diff and CI checks at https://github.com/OIST-CSE/sentinelmail-ai/pull/42
No further action is required.
""",
    # 6. Safe Academic / Project Meeting Email (OIST India IP, Auth Pass)
    """From: "Tanuj Sharma" <tanuj.sharma@oist-enterprise.edu>
To: sonu.kumar@oist-enterprise.edu
Subject: Minor Project Architecture Slides & Lab Testing Schedule
Date: Thu, 03 Dec 2026 07:45:00 +0000
Message-ID: <oist-proj-006@oist-enterprise.edu>
Return-Path: <tanuj.sharma@oist-enterprise.edu>
Authentication-Results: mx.oist-enterprise.edu; spf=pass; dkim=pass; dmarc=pass
Received: from mail.oist-enterprise.edu ([103.21.58.14]) by mx.oist-enterprise.edu with ESMTPS; Thu, 03 Dec 2026 07:45:01 +0000
Content-Type: text/plain; charset="utf-8"

Hi team,
Please find the updated architecture notes for our Minor Project review tomorrow at 2:00 PM in the CSE seminar hall.
Let's test the FastAPI backend and React dashboard together after class.
""",
]

SIMULATED_STREAM_TEMPLATES: list[str] = [
    """From: "PayPal Billing Support" <service@paypa1-resolution-center.xyz>
To: user@oist-enterprise.edu
Reply-To: billing@mail.ru
Subject: URGENT: Your PayPal wallet is temporarily limited - Restore within 24 hours
Date: Thu, 03 Dec 2026 16:45:00 +0000
Message-ID: <sim-paypal-{rand}@paypa1-resolution-center.xyz>
Authentication-Results: mx.oist-enterprise.edu; spf=fail; dkim=fail; dmarc=fail
Received: from exit.tor-node.ru ([185.220.101.42]) by mx.oist-enterprise.edu with ESMTP; Thu, 03 Dec 2026 16:45:00 +0000
Content-Type: text/html; charset="utf-8"

<html><body>
<p>Security Alert: Unusual activity detected on your PayPal account. Verify your credit card and password immediately:</p>
<p><a href="http://paypa1-resolution-center.xyz/wallet-restore">https://www.paypal.com/signin</a></p>
</body></html>
""",
    """From: "DocuSign Electronic Signature" <docs@docusign-viewer-portal.top>
To: hr@oist-enterprise.edu
Subject: Action Required: Review and sign confidential acquisition agreement
Date: Thu, 03 Dec 2026 16:46:00 +0000
Message-ID: <sim-docusign-{rand}@docusign-viewer-portal.top>
Authentication-Results: mx.oist-enterprise.edu; spf=softfail; dkim=none; dmarc=fail
Received: from vps.offshore.nl ([45.142.212.61]) by mx.oist-enterprise.edu with ESMTP; Thu, 03 Dec 2026 16:46:00 +0000
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="SIMBOUNDARY"

--SIMBOUNDARY
Content-Type: text/plain; charset="utf-8"

Please sign the urgent salary bonus document at http://docusign-viewer-portal.top/credential-login or open the attached archive.

--SIMBOUNDARY
Content-Type: application/zip; name="Confidential_Agreement.zip"
Content-Disposition: attachment; filename="Confidential_Agreement.zip"

PKSimulatedMaliciousArchivePayload
--SIMBOUNDARY--
""",
    """From: "AWS Billing" <no-reply@amazonaws.com>
To: devops@oist-enterprise.edu
Subject: Monthly AWS Billing Statement Available
Date: Thu, 03 Dec 2026 16:47:00 +0000
Message-ID: <sim-aws-{rand}@amazonaws.com>
Authentication-Results: mx.oist-enterprise.edu; spf=pass; dkim=pass; dmarc=pass
Received: from a48-10.smtp-out.amazonses.com ([54.240.48.10]) by mx.oist-enterprise.edu with ESMTPS; Thu, 03 Dec 2026 16:47:00 +0000
Content-Type: text/plain; charset="utf-8"

Your AWS billing statement for the previous month is ready in the AWS Billing Console at https://console.aws.amazon.com/billing.
No action is needed if autopay is enabled.
""",
]


def seed_initial_data(db: Session) -> int:
    existing_count = db.query(EmailRecord).count()
    if existing_count > 0:
        return 0
    seeded = 0
    for raw in SAMPLE_RAW_EMAILS:
        process_and_store_raw_email(db, raw, source_type="demo_seed", resolve_dns=False)
        seeded += 1
    return seeded


def build_simulated_raw_email() -> str:
    template = random.choice(SIMULATED_STREAM_TEMPLATES)
    return template.replace("{rand}", str(random.randint(1000, 99999)))
