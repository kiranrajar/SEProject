"""RiskByte vendor tool: create the licence signing key, and issue licence keys after a customer has paid.

    python tools/license.py keygen --out vendor-private-key.pem
        Prints the public key. Put it in RB_LICENSE_PUBLIC_KEY (or app/billing.py VENDOR_KEY). Keep the .pem file secret.

    python tools/license.py issue --key vendor-private-key.pem --workspace WS-1A2B3C4D --ref RB-9F21C0 --plan professional --months 12
        Prints the licence key to send to the customer. The workspace ID and order reference are on the customer's
        Subscription page. --seats overrides the plan's user limit (0 = unlimited).
"""
import sys, json, time, base64, argparse
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization

SEATS = {"starter": 5, "professional": 20, "enterprise": 0}
b64u = lambda b: base64.urlsafe_b64encode(b).decode().rstrip("=")


def keygen(a):
    k = Ed25519PrivateKey.generate()
    Path(a.out).write_bytes(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    pub = k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    print("Private key written to", a.out, "- keep it secret.\nPublic key (RB_LICENSE_PUBLIC_KEY):", base64.b64encode(pub).decode())


def issue(key_pem, workspace, ref, plan, months=None, seats=None, expires=None):
    if plan not in SEATS: raise SystemExit("plan must be starter, professional or enterprise")
    k = serialization.load_pem_private_key(Path(key_pem).read_bytes() if not isinstance(key_pem, bytes) else key_pem, None)
    exp = expires if expires is not None else time.time() + (months or 1) * 30 * 86400
    payload = json.dumps({"ws": workspace, "ref": ref, "plan": plan, "seats": SEATS[plan] if seats is None else seats, "exp": int(exp), "iat": int(time.time())},
                         separators=(",", ":"), sort_keys=True).encode()
    return "RB1." + b64u(payload) + "." + b64u(k.sign(b"RB1." + payload))


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter); sp = p.add_subparsers(dest="cmd", required=True)
    g = sp.add_parser("keygen"); g.add_argument("--out", default="vendor-private-key.pem")
    i = sp.add_parser("issue"); i.add_argument("--key", required=True); i.add_argument("--workspace", required=True); i.add_argument("--ref", required=True)
    i.add_argument("--plan", required=True); i.add_argument("--months", type=int, default=1); i.add_argument("--seats", type=int)
    a = p.parse_args()
    if a.cmd == "keygen": keygen(a)
    else: print(issue(a.key, a.workspace, a.ref, a.plan, a.months, a.seats))


if __name__ == "__main__": main()
