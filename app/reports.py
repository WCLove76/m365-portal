"""Internal (MSP) reports across all tenants: license waste, admins, guests, stale accounts, MFA gaps, tech activity.

Each tenant's raw data (users with last sign-in, MFA registration, admins, subscriptions) is gathered once and kept
for 4 hours (cache kind "report_data"), so switching between reports is instant. Every report also downloads as CSV.
"""
import asyncio
import csv
import io
import logging
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import Response

from . import auth, cache, db
from .graph import GraphClient, GraphError
from .protection import admin_accounts, short_role
from .users import USER_SELECT, sku_map
from .web import render, templates, visible_tenants

log = logging.getLogger(__name__)
router = APIRouter()
MAX_AGE = 4 * 3600
STALE_DAYS = 90

REPORTS = {
    "license-waste": ("License waste", "Paid seats doing nothing: unused seats, and licenses on blocked, never-used or inactive accounts."),
    "admins": ("Admin inventory", "Everyone holding an Entra admin role in every tenant, with MFA and last sign-in."),
    "mfa": ("MFA gaps", "Enabled member accounts with no MFA method registered."),
    "stale": ("Stale accounts", f"Enabled accounts that haven't signed in for {STALE_DAYS} days or never have."),
    "guests": ("Guests", "Every guest account, whether they accepted the invite, and when they last signed in."),
    "activity": ("Portal activity", "What each person did in the portal in the last 30 days, from the audit log."),
}


def _days_since(iso: str | None) -> int | None:
    if not iso:
        return None
    try:
        dt = datetime.fromisoformat(iso.replace("Z", "+00:00"))
    except ValueError:
        return None
    return (datetime.now(timezone.utc) - dt).days


async def gather(tenant: dict) -> dict:
    g = GraphClient(tenant["tenant_id"])
    out = {"signins": True, "mfa": True, "errors": []}
    try:
        out["users"] = await g.get_all("/users", params={"$select": USER_SELECT + ",signInActivity,externalUserState", "$top": "100"})
    except GraphError as e:
        if e.status not in (400, 403):
            raise
        out["signins"] = False  # signInActivity needs Entra ID P1
        out["users"] = await g.get_all("/users", params={"$select": USER_SELECT + ",externalUserState", "$top": "999"})
    try:
        regs = await g.get_all("/reports/authenticationMethods/userRegistrationDetails", params={"$top": "999"})
        out["mfa_registered"] = {r["id"]: bool(r.get("isMfaRegistered")) for r in regs}
    except GraphError:
        out["mfa"], out["mfa_registered"] = False, {}
    out["skus"] = await sku_map(g)
    adm = await admin_accounts(tenant["tenant_id"])
    out["admins"] = adm["admins"]
    if adm["error"]:
        out["errors"].append("Admin roles: " + adm["error"])
    return out


async def tenant_data(tenant: dict, refresh: bool) -> tuple[dict | None, float | None, str | None]:
    c = None if refresh else cache.get("report_data", tenant["id"])
    if c and datetime.now().timestamp() - c["at"] < MAX_AGE:
        return c["data"], c["at"], None
    try:
        data = await gather(tenant)
        return data, cache.put("report_data", tenant["id"], data)["at"], None
    except GraphError as e:
        return None, None, e.message
    except Exception as e:  # one broken tenant shouldn't sink the whole report
        log.exception("report data failed for %s", tenant["domain"])
        return None, None, str(e)[:200]


def last_signin(u: dict) -> str | None:
    a = u.get("signInActivity") or {}
    dates = [d for d in (a.get("lastSignInDateTime"), a.get("lastNonInteractiveSignInDateTime"),
                         a.get("lastSuccessfulSignInDateTime")) if d]
    return max(dates) if dates else None


# ---------- report builders: each returns (columns, rows) ----------

def r_license_waste(tenant, d):
    rows = []
    names = {k: v["name"] for k, v in d["skus"].items()}
    for sid, s in d["skus"].items():
        free = s["total"] - s["used"]
        if free > 0 and s["total"] < 10000:  # skip free/viral SKUs with huge counts
            rows.append([tenant["name"], "", s["name"], "Unused seats", free, ""])
    for u in d["users"]:
        lic = [names.get(l["skuId"], "") for l in u.get("assignedLicenses", [])]
        lic = [x for x in lic if x]
        if not lic:
            continue
        seen = last_signin(u)
        days = _days_since(seen)
        if not u.get("accountEnabled"):
            reason = "Blocked but licensed"
        elif d["signins"] and seen is None and (_days_since(u.get("createdDateTime")) or 0) > 30:
            reason = "Never signed in"
        elif d["signins"] and days is not None and days >= STALE_DAYS:
            reason = f"No sign-in for {days} days"
        else:
            continue
        rows.append([tenant["name"], u.get("userPrincipalName"), ", ".join(lic), reason, len(lic), (seen or "")[:10]])
    return ["Tenant", "User", "Licenses", "Why", "Seats", "Last sign-in"], rows


def r_admins(tenant, d):
    users = {u["id"]: u for u in d["users"]}
    rows = []
    for a in d["admins"]:
        u = users.get(a["id"], {})
        mfa = d["mfa_registered"].get(a["id"]) if d["mfa"] else None
        rows.append([tenant["name"], a["name"], a["upn"], ", ".join(short_role(r) for r in a["active"]),
                     ", ".join(short_role(r) for r in a["eligible"]),
                     "Yes" if mfa else ("No" if mfa is False else "Unknown"),
                     "Enabled" if u.get("accountEnabled", True) else "Blocked",
                     (last_signin(u) or "")[:10] if d["signins"] else "n/a"])
    return ["Tenant", "Name", "Sign-in", "Active roles", "Eligible (PIM)", "MFA registered", "Account", "Last sign-in"], rows


def r_mfa(tenant, d):
    if not d["mfa"]:
        return None, "MFA registration couldn't be read (needs Entra ID P1 and AuditLog.Read.All)."
    admins = {a["id"] for a in d["admins"]}
    rows = []
    for u in d["users"]:
        if u.get("userType") != "Member" or not u.get("accountEnabled"):
            continue
        if d["mfa_registered"].get(u["id"]) is False:
            rows.append([tenant["name"], u.get("displayName"), u.get("userPrincipalName"),
                         "Yes" if u["id"] in admins else "", "Yes" if u.get("assignedLicenses") else "No",
                         (last_signin(u) or "")[:10] if d["signins"] else "n/a"])
    return ["Tenant", "Name", "Sign-in", "Admin", "Licensed", "Last sign-in"], rows


def r_stale(tenant, d):
    if not d["signins"]:
        return None, "Last sign-in times need Entra ID P1 in this tenant."
    rows = []
    for u in d["users"]:
        if not u.get("accountEnabled"):
            continue
        seen = last_signin(u)
        days = _days_since(seen)
        age = _days_since(u.get("createdDateTime")) or 0
        if seen is None and age > 30:
            why = "Never signed in"
        elif days is not None and days >= STALE_DAYS:
            why = f"{days} days"
        else:
            continue
        rows.append([tenant["name"], u.get("displayName"), u.get("userPrincipalName"), u.get("userType"),
                     why, "Yes" if u.get("assignedLicenses") else "No", (u.get("createdDateTime") or "")[:10]])
    return ["Tenant", "Name", "Sign-in", "Type", "Inactive", "Licensed", "Created"], rows


def r_guests(tenant, d):
    rows = []
    for u in d["users"]:
        if u.get("userType") != "Guest":
            continue
        rows.append([tenant["name"], u.get("displayName"), u.get("mail") or u.get("userPrincipalName"),
                     {"PendingAcceptance": "Invite not accepted", "Accepted": "Accepted"}.get(u.get("externalUserState"), u.get("externalUserState") or ""),
                     (u.get("createdDateTime") or "")[:10],
                     ((last_signin(u) or "never")[:10]) if d["signins"] else "n/a",
                     "Enabled" if u.get("accountEnabled") else "Blocked"])
    return ["Tenant", "Name", "Email", "Invite", "Added", "Last sign-in", "Account"], rows


BUILDERS = {"license-waste": r_license_waste, "admins": r_admins, "mfa": r_mfa, "stale": r_stale, "guests": r_guests}


def activity_report(user) -> tuple[list, list]:
    since = (datetime.now(timezone.utc) - timedelta(days=30)).isoformat()
    names = {t["domain"] for t in visible_tenants(user)}
    with db.connect() as c:
        rows = c.execute("SELECT actor, tenant, action, result, COUNT(*) n, MAX(ts) last FROM audit_log"
                         " WHERE ts >= ? AND actor != 'system' GROUP BY actor, tenant, action, result"
                         " ORDER BY actor, n DESC", (since,)).fetchall()
    out = [[r["actor"], r["tenant"] or "", r["action"], r["result"], r["n"], templates.env.filters["localdt"](r["last"]) if r["last"] else ""]
           for r in rows if not r["tenant"] or r["tenant"] in names]
    return ["Who", "Tenant", "Action", "Result", "Times", "Last"], out


# ---------- pages ----------

@router.get("/reports")
async def reports_index(request: Request, user=Depends(auth.current_user)):
    return render(request, "reports.html", reports=REPORTS, report=None)


@router.get("/reports/{name}")
async def report_page(request: Request, name: str, refresh: int = 0, format: str = "html",
                      user=Depends(auth.current_user)):
    if name not in REPORTS:
        raise HTTPException(404)
    title, desc = REPORTS[name]
    notes, updated = [], []
    if name == "activity":
        if not user["is_admin"]:
            raise HTTPException(403)
        cols, rows = activity_report(user)
    else:
        tenants = [t for t in visible_tenants(user) if t["tenant_id"]]
        results = await asyncio.gather(*(tenant_data(t, bool(refresh)) for t in tenants))
        cols, rows = None, []
        for t, (data, at, err) in zip(tenants, results):
            if err:
                notes.append(f"{t['name']}: couldn't read ({err})")
                continue
            updated.append(at)
            for e in data.get("errors", []):
                notes.append(f"{t['name']}: {e}")
            res = BUILDERS[name](t, data)
            if res[0] is None:
                notes.append(f"{t['name']}: {res[1]}")
                continue
            cols = res[0]
            rows.extend(res[1])
        if cols is None:
            cols = []
    if format == "csv":
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(cols)
        for r in rows:
            # neutralize spreadsheet formulas in values that came from tenants
            w.writerow([("'" + v) if isinstance(v, str) and v[:1] in "=+-@" else v for v in r])
        day = datetime.now().strftime("%Y-%m-%d")
        return Response(buf.getvalue(), media_type="text/csv",
                        headers={"Content-Disposition": f'attachment; filename="{name}-{day}.csv"'})
    tenant_col = cols.index("Tenant") if "Tenant" in cols else None
    counts = {}
    if tenant_col is not None:
        for r in rows:
            counts[r[tenant_col]] = counts.get(r[tenant_col], 0) + 1
    seats = sum(r[4] for r in rows) if name == "license-waste" else None
    return render(request, "reports.html", reports=REPORTS, report=name, title=title, desc=desc, cols=cols,
                  rows=rows, notes=notes, counts=sorted(counts.items(), key=lambda x: -x[1]), seats=seats,
                  updated=min(updated) if updated else None)
