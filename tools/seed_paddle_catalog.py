"""Create the RiskByte subscription catalog in the Paddle SANDBOX account.

Usage (PowerShell):
    $env:PADDLE_API_KEY = "pdl_sdbx_apikey_..."   # sandbox key with product.write + price.write
    python tools/seed_paddle_catalog.py            # dry run: prints what it would create
    python tools/seed_paddle_catalog.py --create   # creates it and prints the ID mapping

Sandbox only: it refuses any key that is not a sandbox key. Safe to re-run: products that already
exist (same name, active) are reused, and a price is only created if that product has no active
price with the same description.
Amounts are strings in the lowest denomination (USD 10.00 = "1000").
"""
import json, os, sys, urllib.error, urllib.request

API = "https://sandbox-api.paddle.com"
# Mirrors the site's plans and regional price list in app/billing.py (PLANS, PRICES, CYCLES). Keep them in step.
# Monthly amounts in major units; yearly = 10 x monthly (two months free). No trial: the Free plan covers trying it out.
# Paddle does not accept PKR, AED or SAR, so Pakistan, the UAE and Saudi Arabia pay the USD base price.
PRICES = {"USD": (59, 139, 299), "EUR": (55, 129, 279), "GBP": (47, 109, 239), "CAD": (79, 189, 399), "AUD": (89, 209, 449), "INR": (4900, 11500, 24900)}
EURO = "AT BE CY DE EE ES FI FR GR HR IE IT LT LU LV MT NL PT SI SK".split()
COUNTRY = {"EUR": EURO, "GBP": ["GB"], "CAD": ["CA"], "AUD": ["AU"], "INR": ["IN"]}
PLANS = [
    {"name": "Starter", "description": "For a small team starting its first SOC: up to 5 users."},
    {"name": "Professional", "description": "For growing security teams: up to 20 users."},
    {"name": "Enterprise", "description": "For large organisations: unlimited users and priority support."},
]
for i, plan in enumerate(PLANS):
    plan["monthly"] = {c: str(v[i] * 100) for c, v in PRICES.items()}        # lowest denomination: USD 59.00 = "5900"
    plan["yearly"] = {c: str(v[i] * 10 * 100) for c, v in PRICES.items()}
CYCLE = {"monthly": {"interval": "month", "frequency": 1}, "yearly": {"interval": "year", "frequency": 1}}


def call(method, path, body=None):
    req = urllib.request.Request(API + path, method=method, data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Authorization": "Bearer " + os.environ["PADDLE_API_KEY"], "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=30) as r: return json.load(r)["data"]
    except urllib.error.HTTPError as e:
        sys.exit(f"Paddle said {e.code} for {method} {path}: {e.read().decode()[:500]}")


def price_body(product_id, plan, cycle):
    amounts = plan[cycle]
    return {"product_id": product_id, "description": f"{plan['name']} {cycle}", "name": f"{plan['name']} ({cycle})",
            "unit_price": {"amount": amounts["USD"], "currency_code": "USD"}, "billing_cycle": CYCLE[cycle],
            "unit_price_overrides": [{"country_codes": COUNTRY[c], "unit_price": {"amount": amounts[c], "currency_code": c}} for c in COUNTRY]}


def main():
    key = os.environ.get("PADDLE_API_KEY", "")
    if not key.startswith("pdl_sdbx_"):
        sys.exit("Set PADDLE_API_KEY to a SANDBOX key (starts with pdl_sdbx_). This script never touches the live account.")
    create = "--create" in sys.argv
    existing = {p["name"]: p for p in call("GET", "/products?status=active&include=prices&per_page=200")}
    out = []
    for plan in PLANS:
        prod = existing.get(plan["name"])
        if prod: print(f"= product {plan['name']} exists: {prod['id']}")
        elif create:
            prod = call("POST", "/products", {"name": plan["name"], "tax_category": "saas", "description": plan["description"]}); prod["prices"] = []
            print(f"+ product {plan['name']}: {prod['id']}")
        else: print(f"would create product {plan['name']} (tax_category saas)")
        row = {"product": plan["name"], "product_id": prod["id"] if prod else None}
        for cycle in ("monthly", "yearly"):
            body = price_body(prod["id"] if prod else "pro_?", plan, cycle)
            have = next((p for p in (prod or {}).get("prices", []) if p["description"] == body["description"] and p["status"] == "active"), None)
            if have: print(f"  = price {body['description']} exists: {have['id']}"); row[cycle] = have["id"]
            elif create:
                pr = call("POST", "/prices", body); print(f"  + price {body['description']}: {pr['id']}"); row[cycle] = pr["id"]
            else: print(f"  would create price {body['description']}: " + ", ".join(f"{c} {int(a)/100:.2f}" for c, a in plan[cycle].items()))
        out.append(row)
    if create:
        print("\nID mapping:\n" + json.dumps(out, indent=2))
        print("\nPADDLE_PRICES for the app:\n" + json.dumps({f"{r['product'].lower()}:{c}": r[c] for r in out for c in ("monthly", "yearly")}))


if __name__ == "__main__":
    main()
