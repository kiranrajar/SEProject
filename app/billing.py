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
    "free": {"name": "Free", "seats": 2, "monthly": 0, "about": "Try every feature on your own logs: 2 users, 5 uploads and 2,000 events a month."},
    "starter": {"name": "Starter", "seats": 5, "monthly": 15000, "about": "For a small team starting its first SOC: up to 5 users."},
    "professional": {"name": "Professional", "seats": 20, "monthly": 35000, "about": "For growing security teams: up to 20 users."},
    "enterprise": {"name": "Enterprise", "seats": 0, "monthly": 75000, "about": "For large organisations: unlimited users and priority support."},
}
PAID = ["starter", "professional", "enterprise"]
FREE_LIMITS = {"uploads": 5, "events": 2000}                 # per calendar month (UTC); sample incidents do not count
CYCLES = {"monthly": (1, 1), "yearly": (12, 10)}           # cycle: (months of access, months charged) - yearly is 2 months free
CURRENCY = "PKR"                                             # home currency
# Regional price lists (monthly; yearly = 10 months). Fixed per currency, not converted at a live exchange rate.
PRICES = {
    "PKR": (15000, 35000, 75000), "USD": (59, 139, 299), "EUR": (55, 129, 279), "GBP": (47, 109, 239), "AED": (219, 509, 1099),
    "SAR": (219, 519, 1119), "CAD": (79, 189, 399), "AUD": (89, 209, 449), "INR": (4900, 11500, 24900),
}
CURRENCY_NAMES = {"PKR": "Pakistani rupees", "USD": "US dollars", "EUR": "euros", "GBP": "British pounds", "AED": "UAE dirhams",
                  "SAR": "Saudi riyals", "CAD": "Canadian dollars", "AUD": "Australian dollars", "INR": "Indian rupees"}
EURO = "AT BE CY DE EE ES FI FR GR HR IE IT LT LU LV MT NL PT SI SK".split()
COUNTRIES = {"PK": "Pakistan", "AE": "United Arab Emirates", "SA": "Saudi Arabia", "QA": "Qatar", "OM": "Oman", "KW": "Kuwait", "BH": "Bahrain",
             "GB": "United Kingdom", "US": "United States", "CA": "Canada", "AU": "Australia", "NZ": "New Zealand", "IN": "India", "BD": "Bangladesh",
             "LK": "Sri Lanka", "MY": "Malaysia", "SG": "Singapore", "TR": "Turkey", "EG": "Egypt", "ZA": "South Africa", "NG": "Nigeria", "KE": "Kenya",
             "CN": "China", "JP": "Japan", "KR": "South Korea", "CH": "Switzerland", "NO": "Norway", "SE": "Sweden", "DK": "Denmark", "PL": "Poland",
             "AT": "Austria", "BE": "Belgium", "CY": "Cyprus", "DE": "Germany", "EE": "Estonia", "ES": "Spain", "FI": "Finland", "FR": "France",
             "GR": "Greece", "HR": "Croatia", "IE": "Ireland", "IT": "Italy", "LT": "Lithuania", "LU": "Luxembourg", "LV": "Latvia", "MT": "Malta",
             "NL": "Netherlands", "PT": "Portugal", "SI": "Slovenia", "SK": "Slovakia", "ZZ": "Another country"}
def currency_for(country):
    c = (country or "").upper()
    if c in EURO: return "EUR"
    return {"PK": "PKR", "US": "USD", "GB": "GBP", "AE": "AED", "SA": "SAR", "CA": "CAD", "AU": "AUD", "IN": "INR"}.get(c, "USD")
# The vendor's public key. Only the matching private key (kept by the vendor, never in this repository) can sign licences.
VENDOR_KEY = "COILqI+PNVn8mhKWns3pI/ZYW7kVN6sBn0ooqdc5Lno="
DEFAULT_PAY = ("Pay the order amount with any method below and quote your order reference. Then enter the reference from your receipt. "
               "You will receive a licence key once the payment is confirmed.")

# Payment methods. Payments are made outside RiskByte and confirmed by the vendor, who then issues a licence key.
# group: how the dialog groups them; ref: what the customer copies from their receipt; bank: ask which bank paid.
METHODS = {
    # where: "pk" = Pakistani rupee orders only, "intl" = foreign-currency orders only, "all" = both
    "bank_transfer": {"label": "Bank transfer (IBFT)", "group": "Bank", "ref": "IBFT / transaction reference", "bank": True, "where": "pk"},
    "raast": {"label": "Raast", "group": "Bank", "ref": "Raast transaction ID (TID)", "bank": True, "where": "pk"},
    "intl_wire": {"label": "International bank transfer (SWIFT)", "group": "Bank", "ref": "SWIFT / wire reference", "where": "intl"},
    "easypaisa": {"label": "EasyPaisa", "group": "Mobile wallet", "ref": "EasyPaisa transaction ID", "where": "pk"},
    "jazzcash": {"label": "JazzCash", "group": "Mobile wallet", "ref": "JazzCash TID", "where": "pk"},
    "nayapay": {"label": "NayaPay", "group": "Mobile wallet", "ref": "NayaPay transaction ID", "where": "pk"},
    "sadapay": {"label": "SadaPay", "group": "Mobile wallet", "ref": "SadaPay transaction ID", "where": "pk"},
    "card": {"label": "Debit or credit card", "group": "Card and digital wallet", "ref": "Payment link receipt number", "where": "all"},
    "google_pay": {"label": "Google Pay", "group": "Card and digital wallet", "ref": "Payment link receipt number", "where": "all"},
    "apple_pay": {"label": "Apple Pay", "group": "Card and digital wallet", "ref": "Payment link receipt number", "where": "all"},
    "paypal": {"label": "PayPal", "group": "International", "ref": "PayPal transaction ID", "where": "intl"},
}
DEFAULT_METHODS = [m for m in METHODS if m != "paypal"]          # PayPal does not accept Pakistani merchants; switch it on only with an account abroad
BANKS = ["Allied Bank", "Askari Bank", "Bank Al Habib", "Bank Alfalah", "Bank of Khyber", "Bank of Punjab", "BankIslami", "Dubai Islamic Bank Pakistan",
         "Faysal Bank", "First Women Bank", "Habib Bank (HBL)", "Habib Metropolitan Bank", "JS Bank", "MCB Bank", "MCB Islamic Bank", "Meezan Bank",
         "National Bank of Pakistan", "Samba Bank", "Sindh Bank", "Soneri Bank", "Standard Chartered Pakistan", "United Bank (UBL)", "Al Baraka Bank",
         "Easypaisa Digital Bank", "Mobilink Microfinance Bank", "Khushhali Microfinance Bank", "U Microfinance Bank", "HBL Microfinance Bank", "Zindigi (JS Bank)",
         "Other bank"]
DEFAULT_PAYEE = {"Bank": "Account title, bank, IBAN and SWIFT code are on your invoice.", "Mobile wallet": "The wallet number is on your invoice.",
                 "Card and digital wallet": "Use the secure payment link on your invoice; it accepts cards, Google Pay and Apple Pay.",
                 "International": "The PayPal address is on your invoice."}


def mode(): return "demo" if os.environ.get("RB_PAYMENT_MODE", "").lower() == "demo" else "manual"
def instructions(): return os.environ.get("RB_PAY_INSTRUCTIONS", DEFAULT_PAY)
def enabled_methods():
    want = [m.strip() for m in os.environ.get("RB_PAY_METHODS", "").split(",") if m.strip()]
    return [m for m in (want or DEFAULT_METHODS) if m in METHODS]
def payee(method):
    """What to pay to, per method. RB_PAY_DETAILS is JSON keyed by method or group, e.g. {"bank_transfer": "Riskurity, Meezan Bank, IBAN PK..."}."""
    try: cfg = json.loads(os.environ.get("RB_PAY_DETAILS", "") or "{}")
    except ValueError: cfg = {}
    m = METHODS[method]; return cfg.get(method) or cfg.get(m["group"]) or DEFAULT_PAYEE[m["group"]]
def methods_for(currency):
    return [m for m in enabled_methods() if METHODS[m]["where"] == "all" or METHODS[m]["where"] == ("pk" if currency == "PKR" else "intl")]
def method_list(currency): return [{"id": k, **METHODS[k], "payee": payee(k)} for k in methods_for(currency)]
def public_key():
    raw = os.environ.get("RB_LICENSE_PUBLIC_KEY", VENDOR_KEY).strip()
    return Ed25519PublicKey.from_public_bytes(base64.b64decode(raw))
def price(plan, cycle, currency=CURRENCY): return 0 if plan == "free" else PRICES[currency][PAID.index(plan)] * CYCLES[cycle][1]
def free_on(): return os.environ.get("RB_FREE_TIER", "on").lower() != "off"


def profile(detected_country=""):
    """The organisation's country and billing currency. Until the admin chooses, it follows where they connect from (default Pakistan)."""
    p = _meta("billing_profile")
    if p: return {**json.loads(p), "chosen": True}
    c = (detected_country or "").upper(); c = c if c in COUNTRIES else ("ZZ" if c else "PK")
    return {"country": c, "currency": currency_for(c), "chosen": False}


def set_profile(country, who):
    country = (country or "").upper()
    if country not in COUNTRIES: raise ValueError("Choose your organisation's country from the list")
    p = {"country": country, "currency": currency_for(country)}
    with db.tx() as t: _set_meta(t, "billing_profile", json.dumps(p))
    audit(who, "billing_country_set", f"{COUNTRIES[country]} -> {p['currency']}")
    return p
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


FREE = {"plan": "free", "seats": PLANS["free"]["seats"], "expires": None, "ref": "FREE"}
def effective():
    """The plan in force now: a paid plan or trial until it ends, otherwise the Free tier (unless RB_FREE_TIER=off)."""
    s = current()
    if s and s["expires"] > time.time(): return s
    return dict(FREE) if free_on() else None


def month_start():
    import calendar
    t = time.gmtime(); return calendar.timegm((t.tm_year, t.tm_mon, 1, 0, 0, 0))


def usage():
    r = q("select count(*) n, coalesce(sum(parsed),0) e from files where ts>=? and name not like 'sample-%'", (month_start(),), one=True)
    return {"uploads": r["n"], "events": int(r["e"])}


def check_quota(new_events):
    """Free tier limits, per workspace and calendar month. Paid plans and trials have none."""
    e = effective()
    if not e or e["plan"] != "free": return
    u = usage()
    if u["uploads"] >= FREE_LIMITS["uploads"]:
        raise PermissionError(f"The Free plan includes {FREE_LIMITS['uploads']} uploads a month and this workspace has used them. Upgrade on the Subscription page to keep going.")
    if u["events"] + new_events > FREE_LIMITS["events"]:
        raise PermissionError(f"This file has {new_events:,} events, which would take the workspace past the Free plan's {FREE_LIMITS['events']:,} events a month "
                              f"({u['events']:,} used). Upgrade on the Subscription page, or upload a smaller file.")


def state():
    s, e, now = current(), effective(), time.time()
    used = user_count()
    if not e: return {"active": False, "status": "expired" if s else "none", "plan": None, "plan_name": "No plan", "seats": None, "used_seats": used, "expires": None, "days_left": 0}
    if e["plan"] == "free":
        return {"active": True, "status": "free", "plan": "free", "plan_name": "Free", "seats": e["seats"], "used_seats": used, "expires": None, "days_left": None,
                "lapsed": bool(s and s["plan"] != "trial"), "lapsed_plan": PLANS.get(s["plan"], {}).get("name", "") if s else "",
                "usage": usage(), "limits": FREE_LIMITS, "ref": "FREE"}
    return {"active": True, "status": "trial" if e["plan"] == "trial" else "active", "plan": e["plan"],
            "plan_name": "Free trial" if e["plan"] == "trial" else PLANS.get(e["plan"], {}).get("name", e["plan"]),
            "seats": e["seats"], "used_seats": used, "expires": e["expires"], "days_left": max(0, int((e["expires"] - now) // DAY)), "ref": e.get("ref", "")}


def is_active(): return effective() is not None


def user_count(t=None):
    """People who take a seat: everyone except the platform developer, who operates RiskByte rather than using a seat."""
    from .perms import is_developer
    return sum(1 for u in (t.q if t else q)("select email from users") if not is_developer(u["email"]))


def seat_check(t, adding=1):
    """Refuse a new account when the plan's user limit is reached (the Free tier allows 2 users)."""
    row = t.q("select v from meta where k='subscription'", one=True); s = json.loads(row["v"]) if row else None
    if not (s and s["expires"] > time.time()):
        if not free_on(): return
        s = dict(FREE)
    if s["seats"]:
        n = user_count(t)
        if n + adding > s["seats"]:
            raise PermissionError(f"Your organisation's {PLANS.get(s['plan'], {}).get('name', 'current')} plan allows {s['seats']} users, and all are in use. "
                                  "An administrator can upgrade the plan on the Subscription page.")


def _activate(t, plan, seats, expires, ref, by, how):
    _set_meta(t, "subscription", json.dumps({"plan": plan, "seats": seats, "expires": expires, "ref": ref, "since": time.time(), "by": by, "how": how}))
    t.x("update orders set status='paid', paid=? where ref=? and status!='paid'", (time.time(), ref))


# ---------- orders ----------
def create_order(plan, cycle, who, detected_country=""):
    if plan == "free": raise ValueError("The Free plan needs no order: every workspace has it until it chooses a paid plan")
    if plan not in PLANS: raise ValueError("Choose Starter, Professional or Enterprise")
    if cycle not in CYCLES: raise ValueError("Choose monthly or yearly billing")
    users = user_count()
    if PLANS[plan]["seats"] and users > PLANS[plan]["seats"]:
        raise ValueError(f"This workspace already has {users} users, but the {PLANS[plan]['name']} plan allows {PLANS[plan]['seats']}. Choose a larger plan or remove some users first.")
    cur = profile(detected_country)["currency"]; amount = price(plan, cycle, cur)
    ref = "RB-" + secrets.token_hex(3).upper()
    oid = x("insert into orders(ref,plan,cycle,amount,currency,status,created_by,created,method,txn,paid) values(?,?,?,?,?,?,?,?,?,?,?)",
            (ref, plan, cycle, amount, cur, "awaiting_payment", who, time.time(), "", "", 0))
    audit(who, "order_created", f"{ref} {plan} {cycle} {cur} {amount}")
    return order(oid)


def order(oid):
    o = q("select * from orders where id=?", (oid,), one=True)
    if not o: raise LookupError("Order not found")
    d = dict(o); d["plan_name"] = PLANS.get(d["plan"], {}).get("name", d["plan"])
    d["method_label"] = METHODS.get(d["method"], {}).get("label", {"demo": "Demo payment", "paddle": "Paid online (Paddle)"}.get(d["method"], d["method"])); return d


def orders(): return [order(o["id"]) for o in q("select id from orders order by id desc limit 50")]


def submit_payment(oid, method, txn, who, bank=""):
    o = order(oid)
    if o["status"] == "paid": raise ValueError("This order is already paid")
    if method not in methods_for(o["currency"]): raise ValueError(f"That payment method is not available for orders in {CURRENCY_NAMES.get(o['currency'], o['currency'])}")
    if METHODS[method].get("bank"):
        if bank not in BANKS: raise ValueError("Choose the bank you paid from")
    else: bank = ""
    x("update orders set status='pending_verification', method=?, txn=?, bank=?, note='' where id=?", (method, txn, bank, oid))
    audit(who, "payment_submitted", f"{o['ref']} via {METHODS[method]['label']}{' (' + bank + ')' if bank else ''} txn={txn}")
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


def verify_payment(oid, who):
    """The developer has matched the payment to our account: activate the plan straight away (single-workspace deployment)."""
    o = order(oid)
    if o["status"] != "pending_verification": raise ValueError("Only payments that are under review can be verified")
    months = CYCLES[o["cycle"]][0]
    with db.tx() as t:
        t.lock(424206)
        users = user_count(t)
        if PLANS[o["plan"]]["seats"] and users > PLANS[o["plan"]]["seats"]:
            raise ValueError(f"This workspace has {users} users, but the {PLANS[o['plan']]['name']} plan allows {PLANS[o['plan']]['seats']}")
        cur = t.q("select v from meta where k='subscription'", one=True)
        base = max(time.time(), json.loads(cur["v"])["expires"]) if cur and json.loads(cur["v"])["plan"] == o["plan"] else time.time()
        _activate(t, o["plan"], PLANS[o["plan"]]["seats"], base + months * 30 * DAY, o["ref"], who, "verified")
    audit(who, "payment_verified", f"{o['ref']} {o['plan']} {o['cycle']} {o['currency']} {o['amount']}")
    return order(oid)


def reject_payment(oid, who, reason):
    o = order(oid)
    if o["status"] != "pending_verification": raise ValueError("Only payments that are under review can be rejected")
    reason = " ".join((reason or "").split())[:200] or "We could not match this payment to our account."
    x("update orders set status='rejected', note=? where id=?", (reason, oid))
    audit(who, "payment_rejected", f"{o['ref']}: {reason}")
    return order(oid)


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
    if lic["plan"] not in PAID: raise ValueError("This licence key is for an unknown plan")
    if lic["ws"] != workspace_id(): raise ValueError(f"This licence key was issued for workspace {lic['ws']}, not this one ({workspace_id()})")
    if lic["exp"] <= time.time(): raise ValueError("This licence key has expired")
    return lic


def activate_licence(key, who):
    lic = read_licence(key)
    with db.tx() as t:
        t.lock(424206)
        if t.q("select 1 from meta where k=?", ("licence:" + lic["ref"],), one=True): raise ValueError("This licence key has already been used")
        users = user_count(t)
        if lic["seats"] and users > lic["seats"]: raise ValueError(f"This licence allows {lic['seats']} users, but the workspace has {users}. Remove some users first.")
        t.x("insert into meta(k,v) values(?,?)", ("licence:" + lic["ref"], str(time.time())))
        _activate(t, lic["plan"], lic["seats"], lic["exp"], lic["ref"], who, "licence")
    audit(who, "subscription_activated", f"{lic['ref']} {lic['plan']} until {time.strftime('%Y-%m-%d', time.gmtime(lic['exp']))}")
    return state()


def plan_list(currency=CURRENCY):
    """All plans, Free first, with prices in the given currency."""
    return [{"id": k, **v, "monthly": price(k, "monthly", currency), "yearly": price(k, "yearly", currency), "currency": currency, "seats_label": seats_label(v["seats"])}
            for k, v in PLANS.items()]


# ---------- Paddle (online checkout: cards, PayPal, Apple Pay, Google Pay; Paddle is the merchant of record and handles tax) ----------
# PADDLE_ENV=sandbox|production, PADDLE_CLIENT_TOKEN (client-side token), PADDLE_WEBHOOK_SECRET (pdl_ntfset_...),
# PADDLE_PRICES = JSON mapping "plan:cycle" to a Paddle price ID, e.g. {"starter:monthly": "pri_01h...", "starter:yearly": "pri_01h..."}.
import hmac, hashlib
PADDLE_TOLERANCE = 30          # seconds; Paddle signs every delivery afresh, so old signatures mean a replay


def paddle_prices():
    try: return json.loads(os.environ.get("PADDLE_PRICES", "") or "{}")
    except ValueError: return {}


def paddle_on():
    return bool(os.environ.get("PADDLE_CLIENT_TOKEN") and os.environ.get("PADDLE_WEBHOOK_SECRET") and paddle_prices())


class PaddleConfigError(RuntimeError):
    """Paddle settings are missing or point at the wrong account. Callers answer 503 with the message."""


def paddle_env():
    """'sandbox' or 'production' from PADDLE_ENV. There is no default: an unset or misspelt value raises, so the app never
    quietly talks to the wrong Paddle account. The client-side token must belong to the same environment (test_ / live_)."""
    env = os.environ.get("PADDLE_ENV", "").strip().lower()
    if env not in ("sandbox", "production"): raise PaddleConfigError("PADDLE_ENV must be set to 'sandbox' or 'production'")
    tok = os.environ.get("PADDLE_CLIENT_TOKEN", "")
    if tok and not tok.startswith("test_" if env == "sandbox" else "live_"):
        raise PaddleConfigError(f"PADDLE_CLIENT_TOKEN is not a {env} token (sandbox tokens start with test_, live ones with live_)")
    return env


def paddle_live(): return paddle_env() == "production"


def paddle_config(country=""):
    """Public settings for the pricing page: environment, client-side token, price IDs and the visitor's country. No secrets.
    country is only passed on when it is a real two-letter code; otherwise Paddle works out the location from the visitor's IP."""
    tok, prices = os.environ.get("PADDLE_CLIENT_TOKEN", ""), paddle_prices()
    if not tok or not prices: raise PaddleConfigError("Online payment is not set up on this deployment")
    c = (country or "").strip().upper()
    return {"environment": paddle_env(), "token": tok,
            "prices": {k: v for k, v in prices.items() if k.split(":")[0] in PAID and k.split(":")[-1] in CYCLES},
            "country": c if len(c) == 2 and c.isalpha() and c not in ("XX", "ZZ") else None}


_ips = {"at": 0.0, "nets": None}
def paddle_ips():
    """Paddle's webhook source addresses, from Paddle's own /ips endpoint (never hard-coded). Cached for an hour."""
    import ipaddress, urllib.request
    if _ips["nets"] is not None and time.time() - _ips["at"] < 3600: return _ips["nets"]
    url = "https://api.paddle.com/ips" if paddle_live() else "https://sandbox-api.paddle.com/ips"
    with urllib.request.urlopen(url, timeout=5) as r: data = json.load(r)
    _ips.update(at=time.time(), nets=[ipaddress.ip_network(c) for c in data["data"]["ipv4_cidrs"]]); return _ips["nets"]


def webhook_ip_ok(ip):
    """True if the request comes from one of Paddle's addresses. Raises if the list cannot be fetched (the caller answers 503 so Paddle retries)."""
    import ipaddress
    if os.environ.get("PADDLE_IP_ALLOWLIST", "on").lower() == "off": return True
    try: addr = ipaddress.ip_address((ip or "").strip())
    except ValueError: return False
    return any(addr in n for n in paddle_ips())


def paddle_checkout(oid, email):
    """What the checkout page needs to open Paddle's overlay for an order."""
    if not paddle_on(): raise PermissionError("Online payment is not set up on this deployment")
    env = paddle_env()                                     # before anything else: never open a checkout against a guessed account
    o = order(oid)
    if o["status"] == "paid": raise ValueError("This order is already paid")
    price = paddle_prices().get(f"{o['plan']}:{o['cycle']}")
    if not price: raise ValueError("Online payment is not available for this plan yet. Choose another payment method.")
    return {"environment": env, "token": os.environ["PADDLE_CLIENT_TOKEN"],
            "price_id": price, "email": email, "custom_data": {"order_ref": o["ref"], "workspace": workspace_id()}, "order": o,
            "pw_customer": _meta("paddle_customer") or ""}        # Paddle customer ID (ctm_...) for Paddle Retain, once Paddle has told us


def paddle_verify(raw, header, now=None):
    """Check the Paddle-Signature header: ts=<unix>;h1=<hex HMAC-SHA256 of 'ts:raw body'>. h1 may repeat during secret rotation."""
    secret = os.environ.get("PADDLE_WEBHOOK_SECRET", "")
    parts = [p.split("=", 1) for p in (header or "").split(";") if "=" in p]
    ts = next((v for k, v in parts if k == "ts"), ""); sigs = [v for k, v in parts if k == "h1"]
    if not secret or not ts.isdigit() or not sigs: return False
    if abs((now or time.time()) - int(ts)) > PADDLE_TOLERANCE: return False
    want = hmac.new(secret.encode(), ts.encode() + b":" + raw, hashlib.sha256).hexdigest()
    return any(hmac.compare_digest(want, s) for s in sigs)


def paddle_event(ev):
    """Handle a verified webhook. Returns a short status for the response; only transaction.completed changes anything.
    The first payment for an order activates its plan. Paddle then renews the subscription itself, and every renewal arrives
    as another transaction.completed with the same order reference: each new transaction ID extends the plan by one cycle.
    Retries of a transaction already handled change nothing."""
    if ev.get("event_type") != "transaction.completed": return "ignored"
    d = ev.get("data") or {}; cd = d.get("custom_data") or {}
    if cd.get("workspace") != workspace_id(): return "other workspace"
    o = q("select * from orders where ref=?", (cd.get("order_ref", ""),), one=True)
    if not o: return "unknown order"
    months = CYCLES[o["cycle"]][0]; txn = str(d.get("id", ""))[:60]
    if o["status"] == "paid" and (not txn or txn == o["txn"]): return "already paid"
    tot = ((d.get("details") or {}).get("totals") or {}); cur = d.get("currency_code") or o["currency"]
    with db.tx() as t:
        t.lock(424206)
        now = t.q("select status, txn from orders where id=?", (o["id"],), one=True)
        renewal = now["status"] == "paid"
        if renewal and (now["txn"] == txn or t.q("select 1 from meta where k=?", ("paddle_txn:" + txn,), one=True)): return "already paid"
        cs = t.q("select v from meta where k='subscription'", one=True)
        base = max(time.time(), json.loads(cs["v"])["expires"] or 0) if cs and json.loads(cs["v"])["plan"] == o["plan"] else time.time()
        if renewal: _set_meta(t, "paddle_txn:" + txn, str(int(time.time())))
        else: t.x("update orders set method='paddle', txn=? where id=?", (txn, o["id"]))
        if str(d.get("customer_id", "")).startswith("ctm_"): _set_meta(t, "paddle_customer", d["customer_id"])
        _activate(t, o["plan"], PLANS[o["plan"]]["seats"], base + months * 30 * DAY, o["ref"], "paddle", "paddle")
    audit("paddle", "subscription_renewed" if renewal else "subscription_activated", f"{o['ref']} {o['plan']} paid online {cur} {tot.get('grand_total', '')} txn={txn}")
    return "renewed" if renewal else "activated"
