"""Role-based access tests: sign in as each role and probe every resource through the real API.

Every check is recorded (role, resource, expected, actual, pass). Set RB_ACCESS_REPORT=path to write them out as JSON.
"""
import os, json
import pytest
from tests import test_app as T          # sets up the environment and shared helpers (imported as a module so its tests are not collected twice)
from app import db, perms as PM, billing as B
from app.main import ROUTES

PW = T.PW
RESULTS = []
DEV, ADM, ANA, ANA2, MEM = "dev@riskbyte.io", "a@x.io", "ana@roles.io", "ana2@roles.io", "mem@roles.io"


def check(role, resource, expected, actual):
    ok = expected == actual
    RESULTS.append({"role": role, "resource": resource, "expected": expected, "actual": actual, "pass": ok})
    assert ok, f"{role}: {resource}: expected {expected}, got {actual}"


def st(r): return {200: "allowed", 403: "denied (403)", 404: "not found (404)", 401: "not signed in (401)", 400: "rejected (400)"}.get(r.status_code, str(r.status_code))


@pytest.fixture(scope="module")
def world():
    c = T.mk()
    if c.get("/api/session").json().get("first"):
        assert T.signup(ADM, name="Admin").status_code == 200
    a = T.mk(); T.login(a, ADM)
    if B.state()["status"] in ("free", "none", "expired"):
        assert a.post("/api/billing/activate", json={"licence": T.licence("enterprise", months=12)}).status_code == 200
    if not db.q("select 1 from users where email=?", (DEV,), one=True):
        os.environ["RB_DEVELOPER_SETUP"] = "1"
        try: assert T.signup(DEV, name="Developer").status_code == 200
        finally: del os.environ["RB_DEVELOPER_SETUP"]
    d = T.mk(); T.login(d, DEV)
    for email, role in ((ANA, "analyst"), (ANA2, "analyst"), (MEM, "member")):
        if not db.q("select 1 from users where email=?", (email,), one=True):
            assert a.post("/api/users", json={"name": email.split("@")[0], "email": email, "password": PW, "role": role}).status_code == 200
    n1, n2, m = T.mk(), T.mk(), T.mk(); T.login(n1, ANA); T.login(n2, ANA2); T.login(m, MEM)
    files = dict(T.sample_logs.build())
    if not n1.get("/api/alerts").json():
        assert T.up(n1, "auth.log", files["sample-auth.log"]).status_code == 200
        assert T.up(n2, "access.log", files["sample-access.log"]).status_code == 200
    # an order placed and paid by the admin, waiting for the developer
    o = a.post("/api/billing/orders", json={"plan": "enterprise", "cycle": "monthly"}).json()
    assert a.post(f"/api/billing/orders/{o['id']}/payment", json={"method": "jazzcash", "reference": "JC-SECRET-77"}).status_code == 200
    return {"developer": d, "admin": a, "analyst": n1, "analyst2": n2, "member": m, "order": o}


ROLES = ("developer", "admin", "analyst", "member")


def test_permission_registry_is_deny_by_default():
    with pytest.raises(KeyError): PM.has("admin", "orders.vieww")                    # a typo never grants anything
    assert PM.role_of("superuser", "x@y.io") is None and PM.role_of("viewer", "x@y.io") == "member"
    assert PM.role_of("member", DEV) == "developer"
    from app.main import api
    with pytest.raises(RuntimeError): api("/no-permission-named")
    check("(code)", "endpoint registered without a permission", "refused at start-up", "refused at start-up")


def test_every_private_endpoint_needs_sign_in():
    public = {"/api/health", "/api/signup", "/api/login", "/api/session", "/api/paddle/webhook", "/api/paddle/config", "/pricing", "/welcome", "/terms", "/privacy", "/refunds", "/contact"}
    c = T.mk()
    for r in ROUTES:
        if r.path in public or "{" in r.path: continue
        for m in r.methods - {"HEAD"}:
            resp = c.request(m, r.path)
            check("anonymous", f"{m} {r.path}", "not signed in (401)", st(resp))


def test_orders_and_payments(world):
    oid = world["order"]["id"]
    for role in ROLES:
        b = world[role].get("/api/billing").json(); raw = json.dumps(b)
        orders = b.get("orders")
        if role == "developer":
            full = next(o for o in orders if o["id"] == oid)
            check(role, "order list with payment reference, bank and payer", "visible", "visible" if full["txn"] == "JC-SECRET-77" and full["created_by"] == ADM else "missing")
        elif role == "admin":
            mine = next(o for o in orders if o["id"] == oid)
            check(role, "own order progress (ref, amount, status)", "visible", "visible" if mine["status"] == "pending_verification" and mine["ref"] else "missing")
            check(role, "payment reference, bank, payer, method in any billing response", "absent", "absent" if not ({"txn", "bank", "created_by", "method", "method_label"} & set(mine)) and "JC-SECRET-77" not in raw else "present")
        else:
            check(role, "orders in billing response", "absent", "absent" if orders is None and "JC-SECRET-77" not in raw else "present")
            check(role, "current plan and usage", "visible", "visible" if b["plan_name"] else "missing")
        exp = "allowed" if role in ("developer", "admin") else "denied (403)"
        check(role, "place an order", exp, st(world[role].post("/api/billing/orders", json={"plan": "enterprise"})))
        check(role, "submit payment details", exp if role != "developer" else "allowed",
              st(world[role].post(f"/api/billing/orders/{oid}/payment", json={"method": "jazzcash", "reference": "JC-SECRET-77"})))
        check(role, "change organisation country", exp, st(world[role].post("/api/billing/profile", json={"country": "PK"})))
        check(role, "activate a licence key", "rejected (400)" if role in ("developer", "admin") else "denied (403)", st(world[role].post("/api/billing/activate", json={"licence": "RB1.x.y"})))
        if role != "developer":
            check(role, "verify a payment", "denied (403)", st(world[role].post(f"/api/billing/orders/{oid}/verify")))
            check(role, "reject a payment", "denied (403)", st(world[role].post(f"/api/billing/orders/{oid}/reject", json={"reason": "x"})))
    # the developer rejects, the admin sees why and pays again, the developer verifies and the plan switches on
    d, a = world["developer"], world["admin"]
    check("developer", "reject a payment", "allowed", st(d.post(f"/api/billing/orders/{oid}/reject", json={"reason": "No JazzCash payment with that reference"})))
    seen = next(o for o in a.get("/api/billing").json()["orders"] if o["id"] == oid)
    check("admin", "rejected order shows reason", "Rejected: No JazzCash payment with that reference", f"{seen['status'].title()}: {seen['note']}")
    check("developer", "verify a rejected order", "rejected (400)", st(d.post(f"/api/billing/orders/{oid}/verify")))
    assert a.post(f"/api/billing/orders/{oid}/payment", json={"method": "jazzcash", "reference": "JC-RETRY-88"}).status_code == 200
    check("developer", "verify a payment", "allowed", st(d.post(f"/api/billing/orders/{oid}/verify")))
    seen = next(o for o in a.get("/api/billing").json()["orders"] if o["id"] == oid)
    check("admin", "verified order activates the plan", "paid, enterprise active", f"{seen['status']}, {a.get('/api/billing').json()['plan']} {'active' if a.get('/api/billing').json()['active'] else 'inactive'}")
    check("developer", "verify the same order twice", "rejected (400)", st(d.post(f"/api/billing/orders/{oid}/verify")))


def test_audit_trail_and_exports(world):
    for role in ROLES:
        c = world[role]; rows = c.get("/api/audit").json(); acts = {r["action"] for r in rows}; actors = {r["actor"] for r in rows}
        system = acts & set(PM.SYSTEM_ACTIONS)
        if role == "developer":
            check(role, "payment, licence and failed sign-in entries", "visible", "visible" if {"payment_submitted", "payment_verified", "payment_rejected"} <= acts else "missing")
        else:
            check(role, "payment, licence and failed sign-in entries", "absent", "absent" if not system and "JC-SECRET-77" not in json.dumps(rows) else f"present {sorted(system)}")
        if role == "admin":
            check(role, "team activity from other people", "visible", "visible" if {ANA, ANA2} & actors else "missing")
        if role in ("analyst", "member"):
            email = ANA if role == "analyst" else MEM
            check(role, "only own activity", "only own", "only own" if actors <= {email} else f"also {sorted(actors - {email})}")
        check(role, "download complete signed log", "allowed" if role == "developer" else "denied (403)", st(c.get("/api/audit/export")))
        check(role, "check audit integrity", "allowed", st(c.get("/api/audit/verify")))


def test_team_management(world):
    dev_id = next(u["id"] for u in world["admin"].get("/api/users").json() if u["email"] == DEV)
    mem_id = next(u["id"] for u in world["admin"].get("/api/users").json() if u["email"] == MEM)
    for role in ROLES:
        c = world[role]; exp = "allowed" if role in ("developer", "admin") else "denied (403)"
        check(role, "list team members", exp, st(c.get("/api/users")))
        check(role, "add a teammate", exp if role != "developer" else "allowed",
              st(c.post("/api/users", json={"name": "T", "email": f"t-{role}@roles.io", "password": PW, "role": "member"})))
        check(role, "change a teammate's role", exp, st(c.post(f"/api/users/{mem_id}/role", json={"role": "member"})))
    a = world["admin"]
    users = a.get("/api/users").json(); d = next(u for u in users if u["email"] == DEV)
    check("admin", "developer account is labelled", "Developer", d["role_label"])
    check("admin", "change the developer's role", "denied (403)", st(a.post(f"/api/users/{dev_id}/role", json={"role": "analyst"})))
    check("admin", "remove the developer account", "denied (403)", st(a.delete(f"/api/users/{dev_id}")))
    check("admin", "grant the developer role", "rejected (400)", st(a.post(f"/api/users/{mem_id}/role", json={"role": "developer"})))
    check("admin", "create an account with the developer's email", "denied (403)", st(a.post("/api/users", json={"name": "x", "email": "DEV@riskbyte.io", "password": PW, "role": "admin"})))
    check("anonymous", "sign up with the developer's email", "denied (403)", st(T.signup(DEV)))
    check("(seats)", "developer takes a customer seat", "no", "no" if B.user_count() == db.q("select count(*) n from users", one=True)["n"] - 1 else "yes")


def test_alert_scope_and_object_level_access(world):
    a, n1, n2, m = world["admin"], world["analyst"], world["analyst2"], world["member"]
    own1 = n1.get("/api/alerts").json(); own2 = n2.get("/api/alerts").json()
    assert own1 and own2
    check("analyst", "own alerts only", "only own", "only own" if all(x["owner"] == ANA for x in own1) else "others leaked")
    x1 = own1[0]["id"]
    check("analyst", "open another analyst's alert by ID", "not found (404)", st(n2.get(f"/api/alerts/{x1}")))
    check("analyst", "change another analyst's alert by ID", "not found (404)", st(n2.post(f"/api/alerts/{x1}/status", json={"status": "closed"})))
    check("member", "alerts before any assignment", "none", "none" if m.get("/api/alerts").json() == [] else "some")
    check("member", "open an unassigned alert by ID", "not found (404)", st(m.get(f"/api/alerts/{x1}")))
    # the admin assigns one of analyst 1's alerts to the team member
    assert a.post(f"/api/alerts/{x1}/assign", json={"assignee": MEM}).status_code == 200
    seen = [x["id"] for x in m.get("/api/alerts").json()]
    check("member", "alerts after one is assigned", f"only #{x1}", f"only #{x1}" if seen == [x1] else str(seen))
    det = m.get(f"/api/alerts/{x1}").json()
    check("member", "open assigned alert with evidence", "allowed", "allowed" if det["events"] else "no evidence")
    check("member", "related alerts outside their scope", "hidden", "hidden" if det["related"] == [] else f"leaked {[r['id'] for r in det['related']]}")
    others = [x["id"] for x in own1 if x["id"] != x1]
    if others: check("member", "open the uploader's other alert by ID", "not found (404)", st(m.get(f"/api/alerts/{others[0]}")))
    k = m.get("/api/kpis").json()
    check("member", "dashboard counts cover only the assigned alert", "1 alert", f"{k['alerts']} alert{'s' if k['alerts'] != 1 else ''}")
    check("member", "agent answers about an unassigned alert", "nothing found", "nothing found" if others and "no alert" in m.post("/api/agent/ask", json={"question": f"alert #{others[0]}"}).json()["answer"].lower() else "answered")
    for path, body in ((f"/api/alerts/{x1}/status", {"status": "closed"}), (f"/api/alerts/{x1}/notes", {"body": "x"}), (f"/api/alerts/{x1}/propose", {"type": "block_ip"}), ("/api/agent/triage", None), ("/api/iocs", {"value": "1.2.3.4"})):
        check("member", f"POST {path.replace(str(x1), '{id}')}", "denied (403)", st(m.post(path, json=body)))
    check("member", "upload logs", "denied (403)", st(T.up(m, "a.log", b"x")))
    check("member", "ingested files of others", "none", "none" if m.get("/api/files").json() == [] else "visible")
    check("analyst", "assign an alert to someone else", "denied (403)", st(n1.post(f"/api/alerts/{x1}/assign", json={"assignee": ANA2})))
    # actions: proposed on analyst 1's alert; analyst 2 cannot see or decide it
    i = n1.post(f"/api/alerts/{x1}/propose", json={"type": "block_ip"}).json().get("id") or next(x["id"] for x in n1.get("/api/actions").json() if x["alert_id"] == x1)
    check("analyst", "approve another analyst's action by ID", "not found (404)", st(n2.post(f"/api/actions/{i}/approve", json={"password": PW})))
    check("member", "see action on assigned alert", "visible", "visible" if any(x["id"] == i for x in m.get("/api/actions").json()) else "missing")
    check("member", "approve an action", "denied (403)", st(m.post(f"/api/actions/{i}/approve", json={"password": PW})))
    check("admin", "all teammates' alerts", "visible", "visible" if {x["id"] for x in own1 + own2} <= {x["id"] for x in a.get("/api/alerts").json()} else "missing")


def test_unknown_or_old_roles(world):
    db.x("update users set role='viewer' where email=?", (MEM,))
    check("member (stored as old 'viewer')", "sign in and see assigned alerts", "allowed", st(world["member"].get("/api/alerts")))
    db.x("update users set role='superuser' where email=?", (MEM,))
    check("unknown stored role", "any signed-in endpoint", "denied (403)", st(world["member"].get("/api/alerts")))
    db.x("update users set role='member' where email=?", (MEM,))


def test_write_report():
    out = os.environ.get("RB_ACCESS_REPORT")
    if out: open(out, "w").write(json.dumps(RESULTS, indent=1))
    assert RESULTS and all(r["pass"] for r in RESULTS)
