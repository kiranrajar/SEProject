"""Print a new TOTP key for RB_ADMIN_TOTP and a link your authenticator app can open. Standard library only."""
import base64, secrets, sys
from urllib.parse import quote
email = sys.argv[1] if len(sys.argv) > 1 else "admin"
key = base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")
print("RB_ADMIN_TOTP =", key)
print("Add it to your authenticator app manually, or open:")
print(f"otpauth://totp/RiskByte:{quote(email)}?secret={key}&issuer=RiskByte&digits=6&period=30")
