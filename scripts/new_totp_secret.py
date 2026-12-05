"""Make a new TOTP key for RB_ADMIN_TOTP and a QR code your authenticator app can scan. Standard library only.

Usage: python scripts/new_totp_secret.py you@example.com
Writes riskbyte-authenticator-qr.svg next to where you run it: open it in a browser and scan it with your phone."""
import base64, secrets, sys
from pathlib import Path
from urllib.parse import quote
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from app.qr import svg  # noqa: E402  (pure Python, no dependencies)

email = sys.argv[1] if len(sys.argv) > 1 else "admin"
key = base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")
uri = f"otpauth://totp/{quote('RiskByte')}:{quote(email)}?secret={key}&issuer=RiskByte&algorithm=SHA1&digits=6&period=30"
out = Path("riskbyte-authenticator-qr.svg"); out.write_text(svg(uri))
print("RB_ADMIN_TOTP =", key)
print(f"QR code saved to {out.resolve()}  (open it and scan it with your authenticator app)")
print("Delete the QR file after scanning: anyone who has it can generate your codes.")
