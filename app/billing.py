"""Subscriptions for RiskByte.

One deployment is one organisation's workspace. The workspace can only be used while it has an active subscription.
The organisation's administrator chooses a plan, which creates an order with a reference number. They pay (bank
transfer, JazzCash or EasyPaisa) and send the transaction reference. The vendor checks the payment and issues a licence
key signed with the vendor's private Ed25519 key (tools/license.py). The administrator pastes the key into RiskByte,
which checks the signature with the vendor's public key, so a key cannot be forged or moved to another workspace.

RB_PAYMENT_MODE=demo adds a "pay now (demo)" button that activates an order at once, for classroom demonstrations.
RB_TRIAL_DAYS=N gives a new workspace an N-day free trial (default 0: buy first, then use)."""
import os, json, time, base64, secrets
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.exceptions import InvalidSignature
from . import db
from .db import q, x
from .core import audit

DAY = 86400
PLANS = {
    "starter": {"name": "Starter", "seats": 5, "monthly": 15000, "about": "For a small team starting its first SOC: up to 5 users."},
    "professional": {"name": "Professional", "seats": 20, "monthly": 35000, "about": "For growing security teams: up to 20 users."},
    "enterprise": {"name": "Enterprise", "seats": 0, "monthly": 75000, "about": "For large organisations: unlimited users and priority support."},
}
CYCLES = {"monthly": (1, 1), "yearly": (12, 10)}           # cycle: (months of access, months charged) - yearly is 2 months free
CURRENCY = "PKR"
# The vendor's public key. Only the matching private key (kept by the vendor, never in this repository) can sign licences.
VENDOR_KEY = "COILqI+PNVn8mhKWns3pI/ZYW7kVN6sBn0ooqdc5Lno="
DEFAULT_PAY = ("Pay the order amount by bank transfer, JazzCash or EasyPaisa to the RiskByte account given on your invoice, "
               "and quote your order reference. Then enter the transaction ID below. You will receive a licence key once the payment is confirmed.")


def mode(): return "demo" if os.environ.get("RB_PAYMENT_MODE", "").lower() == "demo" else "manual"
def instructions(): return os.environ.get("RB_PAY_INSTRUCTIONS", DEFAULT_PAY)
def public_key():
    raw = os.environ.get("RB_LICENSE_PUBLIC_KEY", VENDOR_KEY).strip()
    return Ed25519PublicKey.from_public_bytes(base64.b64decode(raw))
def price(plan, cycle): return PLANS[plan]["monthly"] * CYCLES[cycle][1]
def seats_label(n): return "Unlimited users" if not n else f"Up to {n} users"


def _meta(k):
    r = q("select v from meta where k=?", (k,), one=True); return r["v"] if r else None
def _set_meta(t, k, v):
    if t.q("select 1 from meta where k=?", (k,), one=True): t.x("update meta set v=? where k=?", (v, k))
    else: t.x("insert into meta(k,v) values(?,?)", (k, v))


def workspace_id():
    """A random ID for this workspace. Licence keys name it, so a key only works where it was issued."""
    w = _meta("workspace_id")
    if w: return w
    with db.tx() as t:
        t.lock(424205)
        r = t.q("select v from meta where k='workspace_id'", one=True)
        if r: return r["v"]
        w = "WS-" + secrets.token_hex(4).upper(); t.x("insert into meta(k,v) values('workspace_id',?)", (w,)); return w


def start_trial(t):
    """Called when the first account is created. Only gives a trial when RB_TRIAL_DAYS is set."""
    days = int(os.environ.get("RB_TRIAL_DAYS", "0") or 0)
    if days > 0 and not t.q("select 1 from meta where k='subscription'", one=True):
        _set_meta(t, "subscription", json.dumps({"plan": "trial", "seats": 0, "expires": time.time() + days * DAY, "ref": "TRIAL", "since": time.time()}))


def current():
    s = _meta("subscription")
    return json.loads(s) if s else None


def state():
    s, now = current(), time.time()
    used = q("select count(*) n from users", one=True)["n"]
    if not s: return {"active": False, "status": "none", "plan": None, "plan_name": "No plan", "seats": None, "used_seats": used, "expires": None, "days_left": 0}
    active = s["expires"] > now
    status = ("trial" if s["plan"] == "trial" else "active") if active else "expired"
    return {"active": active, "status": status, "plan": s["plan"], "plan_name": "Free trial" if s["plan"] == "trial" else PLANS.get(s["plan"], {}).get("name", s["plan"]),
            "seats": s["seats"], "used_seats": used, "expires": s["expires"], "days_left": max(0, int((s["expires"] - now) // DAY)), "ref": s.get("ref", "")}


def is_active():
    s = current(); return bool(s) and s["expires"] > time.time()


def seat_check(t, adding=1):
    """Refuse a new account when the plan's user limit is reached. Before any plan exists, people may still sign up."""
    s = t.q("select v from meta where k='subscription'", one=True)
    if not s: return
    s = json.loads(s["v"])
    if s["seats"] and s["expires"] > time.time():
        n = t.q("select count(*) n from users", one=True)["n"]
        if n + adding > s["seats"]:
            raise PermissionError(f"Your organisation's {PLANS.get(s['plan'], {}).get('name', '')} plan allows {s['seats']} users, and all are in use. "
                                  "An administrator can upgrade the plan on the Subscription page.")


def _activate(t, plan, seats, expires, ref, by, how):
    _set_meta(t, "subscription", json.dumps({"plan": plan, "seats": seats, "expires": expires, "ref": ref, "since": time.time(), "by": by, "how": how}))
    t.x("update orders set status='paid', paid=? where ref=? and status!='paid'", (time.time(), ref))


# ---------- orders ----------
def create_order(plan, cycle, who):
    if plan not in PLANS: raise ValueError("Choose Starter, Professional or Enterprise")
    if cycle not in CYCLES: raise ValueError("Choose monthly or yearly billing")
    users = q("select count(*) n from users", one=True)["n"]
    if PLANS[plan]["seats"] and users > PLANS[plan]["seats"]:
        raise ValueError(f"This workspace already has {users} users, but the {PLANS[plan]['name']} plan allows {PLANS[plan]['seats']}. Choose a larger plan or remove some users first.")
    ref = "RB-" + secrets.token_hex(3).upper()
    oid = x("insert into orders(ref,plan,cycle,amount,currency,status,created_by,created,method,txn,paid) values(?,?,?,?,?,?,?,?,?,?,?)",
            (ref, plan, cycle, price(plan, cycle), CURRENCY, "awaiting_payment", who, time.time(), "", "", 0))
    audit(who, "order_created", f"{ref} {plan} {cycle} {CURRENCY} {price(plan, cycle)}")
    return order(oid)


def order(oid):
    o = q("select * from orders where id=?", (oid,), one=True)
    if not o: raise LookupError("Order not found")
    d = dict(o); d["plan_name"] = PLANS.get(d["plan"], {}).get("name", d["plan"]); return d


def orders(): return [order(o["id"]) for o in q("select id from orders order by id desc limit 50")]


def submit_payment(oid, method, txn, who):
    o = order(oid)
    if o["status"] == "paid": raise ValueError("This order is already paid")
    x("update orders set status='pending_verification', method=?, txn=? where id=?", (method, txn, oid))
    audit(who, "payment_submitted", f"{o['ref']} via {method} txn={txn}")
    return order(oid)


def demo_pay(oid, who):
    if mode() != "demo": raise PermissionError("Instant payment is only available in demo mode")
    o = order(oid)
    if o["status"] == "paid": raise ValueError("This order is already paid")
    months = CYCLES[o["cycle"]][0]
    with db.tx() as t:
        cur = t.q("select v from meta where k='subscription'", one=True)
        base = max(time.time(), json.loads(cur["v"])["expires"]) if cur and json.loads(cur["v"])["plan"] == o["plan"] else time.time()
        t.x("update orders set method='demo', txn='DEMO' where id=?", (oid,))
        _activate(t, o["plan"], PLANS[o["plan"]]["seats"], base + months * 30 * DAY, o["ref"], who, "demo")
    audit(who, "subscription_activated", f"{o['ref']} {o['plan']} (demo payment)")
    return state()


# ---------- licence keys ----------
def _b64d(s): return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def read_licence(key):
    """Check a licence key and return its contents. Format: RB1.<payload>.<signature>, both base64url."""
    key = "".join((key or "").split())
    parts = key.split(".")
    if len(parts) != 3 or parts[0] != "RB1": raise ValueError("That is not a RiskByte licence key")
    try:
        payload, sig = _b64d(parts[1]), _b64d(parts[2])
        public_key().verify(sig, b"RB1." + payload)
        lic = json.loads(payload)
    except (InvalidSignature, ValueError, TypeError):
        raise ValueError("This licence key is not valid. Check that it was copied completely.")
    for k in ("ws", "ref", "plan", "seats", "exp"):
        if k not in lic: raise ValueError("This licence key is incomplete")
    if lic["plan"] not in PLANS: raise ValueError("This licence key is for an unknown plan")
    if lic["ws"] != workspace_id(): raise ValueError(f"This licence key was issued for workspace {lic['ws']}, not this one ({workspace_id()})")
    if lic["exp"] <= time.time(): raise ValueError("This licence key has expired")
    return lic


def activate_licence(key, who):
    lic = read_licence(key)
    with db.tx() as t:
        t.lock(424206)
        if t.q("select 1 from meta where k=?", ("licence:" + lic["ref"],), one=True): raise ValueError("This licence key has already been used")
        users = t.q("select count(*) n from users", one=True)["n"]
        if lic["seats"] and users > lic["seats"]: raise ValueError(f"This licence allows {lic['seats']} users, but the workspace has {users}. Remove some users first.")
        t.x("insert into meta(k,v) values(?,?)", ("licence:" + lic["ref"], str(time.time())))
        _activate(t, lic["plan"], lic["seats"], lic["exp"], lic["ref"], who, "licence")
    audit(who, "subscription_activated", f"{lic['ref']} {lic['plan']} until {time.strftime('%Y-%m-%d', time.gmtime(lic['exp']))}")
    return state()


def plan_list():
    return [{"id": k, **v, "seats_label": seats_label(v["seats"]), "yearly": price(k, "yearly")} for k, v in PLANS.items()]
