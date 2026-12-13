"""Who may do what in RiskByte. The single source of truth for authorisation.

Every signed-in API endpoint names the permission it needs (see main.api). Anything not granted here is denied.
Roles are stored in users.role ('admin', 'analyst', 'member'). The Developer role is never stored: it belongs to the
platform operator, whose email is listed in RB_DEVELOPER_EMAILS, and nobody inside a workspace can grant or remove it.
"""
import os

# ---------- permissions ----------
P = {
    "account.self": "Sign in and out, see and change your own account",
    # security operations
    "alerts.view": "See alerts in your scope, with their evidence and notes",
    "alerts.manage": "Change status, add notes, propose responses, ask the local model",
    "alerts.assign_any": "Assign alerts to any teammate",
    "logs.upload": "Upload log files and load the sample incident",
    "files.view": "See ingested files in your scope",
    "actions.view": "See proposed and decided response actions in your scope",
    "actions.decide": "Approve or reject response actions",
    "agent.use": "Ask the agent about data in your scope",
    "agent.triage": "Re-run triage",
    "watchlist.view": "See watchlist indicators in your scope",
    "watchlist.manage": "Add and remove watchlist indicators",
    "analytics.view": "Overview, dashboard statistics and reports for your scope",
    "data.view_all": "Scope covers every teammate's operational data, not just your own and what is assigned to you",
    # team
    "teams.view": "See team members, their roles and account status",
    "teams.manage": "Add and remove teammates and change their roles",
    # logs
    "logs.view": "See your own activity in the audit trail and check its integrity",
    "logs.view_team": "See the whole team's activity in the audit trail",
    "logs.view_system": "See payment, licence, sign-in failure and system entries in the audit trail",
    "logs.export": "Download the complete signed audit log",
    # subscription
    "billing.view": "See the current plan and usage",
    "billing.purchase": "Choose a plan, place an order, pay and see that order's progress",
    "settings.manage": "Change the organisation country used for prices",
    "orders.view": "See every order with its full record",
    "payments.view": "See how each order was paid",
    "payments.view_sensitive": "See payment references, banks, payer accounts and processor IDs",
    "payments.verify": "Verify or reject submitted payments, which activates or refuses the plan",
    "users.view_sensitive": "See failed sign-in attempts, including unknown emails",
}

MEMBER = {"account.self", "alerts.view", "files.view", "actions.view", "agent.use", "watchlist.view", "analytics.view", "logs.view", "billing.view"}
ANALYST = MEMBER | {"alerts.manage", "logs.upload", "actions.decide", "agent.triage", "watchlist.manage"}
ADMIN = ANALYST | {"data.view_all", "alerts.assign_any", "teams.view", "teams.manage", "logs.view_team", "billing.purchase", "settings.manage"}
DEVELOPER = set(P)

ROLES = {"developer": DEVELOPER, "admin": ADMIN, "analyst": ANALYST, "member": MEMBER}
LABELS = {"developer": "Developer", "admin": "Administrator", "analyst": "Analyst", "member": "Team member"}
ASSIGNABLE = ("admin", "analyst", "member")                 # roles a workspace administrator can give; never 'developer'
ALIASES = {"viewer": "member"}                              # the old name for Team member, still accepted by the API
assert all(perms <= set(P) for perms in ROLES.values())


def developers():
    return {e.strip().lower() for e in os.environ.get("RB_DEVELOPER_EMAILS", "kiranrajar00@gmail.com").split(",") if e.strip()}


def is_developer(email): return (email or "").lower() in developers()


def role_of(stored_role, email):
    """Effective role: the platform developer by email, otherwise the stored role (old 'viewer' rows count as 'member')."""
    if is_developer(email): return "developer"
    r = ALIASES.get(stored_role, stored_role)
    return r if r in ROLES else None                       # an unknown stored role gets nothing (deny by default)


def has(role, perm):
    if perm not in P: raise KeyError(f"Unknown permission {perm}")   # a typo in code must fail loudly, not grant access
    return perm in ROLES.get(role, set())


def granted(role): return sorted(ROLES.get(role, set()))


# ---------- data scope ----------
# Each scoped query appends one of these with three parameters: (o, o, o). o is '' when the session may see everything
# (data.view_all), otherwise the person's email. Without data.view_all a person sees what they uploaded plus alerts
# assigned to them, and the events and actions tied to those alerts.
SA = "(?='' or owner=? or assignee=?)"                                                                       # alerts
SE = "(?='' or owner=? or id in (select ae.event_id from alert_events ae join alerts al on al.id=ae.alert_id where al.assignee=?))"   # events
SX = "(?='' or owner=? or alert_id in (select id from alerts where assignee=?))"                              # actions


def scope(role, email): return "" if has(role, "data.view_all") else (email or "").lower()


# ---------- audit visibility ----------
# Entries about money, licences, failed sign-ins and the platform itself are for the developer only.
SYSTEM_ACTIONS = ("order_created", "payment_submitted", "payment_verified", "payment_rejected", "subscription_activated", "subscription_renewed",
                  "licence_activated", "billing_country_set", "login_failed", "audit_exported", "paddle_webhook")


# ---------- response shaping ----------
ORDER_PUBLIC = ("id", "ref", "plan", "plan_name", "cycle", "amount", "currency", "status", "created", "paid", "note")


def order_view(o, role):
    """What an order looks like to this role. Buyers see its progress; only the developer sees how it was paid."""
    if has(role, "payments.view_sensitive"): return o
    out = {k: o.get(k) for k in ORDER_PUBLIC}
    out["payment_sent"] = o.get("status") in ("pending_verification", "paid", "rejected")
    return out
