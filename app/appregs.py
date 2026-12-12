"""App registrations: every app in a tenant that isn't Microsoft's (its own app registrations plus third-party
enterprise apps), with when it was last used, when it was added, and whether its secrets/certificates have expired.
Admins can disable an app (reversible) as a first step before deleting it in Entra.

Last used comes from Graph's servicePrincipalSignInActivities report (beta; AuditLog.Read.All, needs Entra ID P1).
Disabling needs Application.ReadWrite.All."""
import asyncio
import json
import re
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import RedirectResponse

from . import auth, cache, db
from .config import get_settings
from .graph import GraphClient, GraphError
from .security import MICROSOFT_TENANTS
from .web import connected_tenant, flash, render

router = APIRouter(prefix="/tenants/{pk}")
GUID = re.compile(r"^[0-9a-fA-F-]{36}$")
STALE_DAYS = 90
REPORT = "https://graph.microsoft.com/beta/reports/servicePrincipalSignInActivities"
KINDS = [("delegatedClientSignInActivity", "for users"), ("applicationAuthenticationClientSignInActivity", "as itself"),
         ("delegatedResourceSignInActivity", "for users"), ("applicationAuthenticationResourceSignInActivity", "as itself")]


def _creds(app: dict, now: str) -> dict:
    ends = [c.get("endDateTime") for c in (app.get("passwordCredentials") or []) + (app.get("keyCredentials") or [])
            if c.get("endDateTime")]
    live = sorted(e for e in ends if e > now)
    return {"count": len(ends), "expired": sum(1 for e in ends if e <= now), "next": live[0] if live else None}


async def collect(g: GraphClient) -> dict:
    now = datetime.now(timezone.utc).isoformat()
    errors = []
    try:
        apps, sps = await asyncio.gather(
            g.get_all("/applications", params={"$select": "id,appId,displayName,createdDateTime,passwordCredentials,"
                                                          "keyCredentials,signInAudience", "$top": "999"}),
            g.get_all("/servicePrincipals", params={"$select": "id,appId,displayName,appOwnerOrganizationId,"
                                                             "accountEnabled,createdDateTime,servicePrincipalType,"
                                                             "publisherName,verifiedPublisher", "$top": "999"}))
    except GraphError as e:
        return {"rows": [], "error": e.message, "signins": False}
    activity, signins = {}, True
    try:
        for a in await g.get_all(REPORT):
            activity[(a.get("appId") or "").lower()] = a
    except GraphError as e:
        signins = False
        errors.append("Last-used dates need Entra ID P1 in this tenant." if e.status == 403 or "licen" in e.message.lower()
                      else f"Couldn't read last-used dates: {e.message}")
    own = get_settings().client_id.lower()
    by_app = {a["appId"].lower(): a for a in apps}
    rows = {}
    for sp in sps:
        aid = (sp.get("appId") or "").lower()
        if sp.get("servicePrincipalType") not in (None, "Application"):
            continue   # managed identities, legacy
        if sp.get("appOwnerOrganizationId") in MICROSOFT_TENANTS and aid not in by_app:
            continue
        vp = (sp.get("verifiedPublisher") or {}).get("displayName")
        rows[aid] = {"app_id": aid, "sp_id": sp["id"], "name": sp.get("displayName") or aid, "enabled": sp.get("accountEnabled", True),
                     "created": sp.get("createdDateTime"), "publisher": vp or sp.get("publisherName") or "",
                     "verified": bool(vp), "registered": aid in by_app, "creds": None}
    for aid, a in by_app.items():
        r = rows.setdefault(aid, {"app_id": aid, "sp_id": None, "name": a.get("displayName") or aid, "enabled": None,
                                  "created": None, "publisher": "", "verified": False, "registered": True})
        r["created"] = a.get("createdDateTime") or r["created"]
        r["creds"] = _creds(a, now)
        r["multi"] = (a.get("signInAudience") or "").startswith("AzureADMultiple")
    cutoff = (datetime.now(timezone.utc) - timedelta(days=STALE_DAYS)).isoformat()
    out = []
    for aid, r in rows.items():
        act = activity.get(aid) or {}
        last, how = None, set()
        for key, label in KINDS:
            t = (act.get(key) or {}).get("lastSignInDateTime")
            if t:
                how.add(label)
                last = max(last or t, t)
        overall = (act.get("lastSignInActivity") or {}).get("lastSignInDateTime")
        last = max(filter(None, [last, overall]), default=None)
        r.update(last=last, how=sorted(how), portal=aid == own,
                 stale=signins and (last or "") < cutoff and (r["created"] or "") < cutoff)
        out.append(r)
    out.sort(key=lambda r: (not r["stale"], r["last"] or "", r["name"].lower()))
    return {"rows": out, "error": "; ".join(errors) or None, "signins": signins}


@router.get("/security/app-registrations")
async def appregs_page(request: Request, pk: int, refresh: int = 0, show: str = "all", user=Depends(auth.current_user)):
    tenant = connected_tenant(pk, user)
    c = None if refresh else cache.get("appregs", pk)
    if not c:
        data = await collect(GraphClient(tenant["tenant_id"]))
        c = cache.put("appregs", pk, data) if data["rows"] or not data["error"] else {"at": None, "data": data}
    d = c["data"]
    allr = d["rows"]
    tests = {"stale": lambda r: r["stale"], "never": lambda r: not r["last"],
             "expired": lambda r: r.get("creds") and r["creds"]["expired"] and not r["creds"]["next"],
             "disabled": lambda r: r["enabled"] is False, "own": lambda r: r["registered"],
             "third": lambda r: not r["registered"]}
    counts = {k: sum(1 for r in allr if f(r)) for k, f in tests.items()}
    rows = [r for r in allr if tests[show](r)] if show in tests else allr
    return render(request, "app_registrations.html", tenant=tenant, updated=c["at"], rows=rows, total=len(allr),
                  counts=counts, show=show, error=d["error"], signins=d["signins"], stale_days=STALE_DAYS)


@router.post("/security/app-registrations/change")
async def appregs_change(request: Request, pk: int, sp: str = Form(...), op: str = Form(...),
                         user=Depends(auth.recent_admin)):
    tenant = connected_tenant(pk, user)
    back = f"/tenants/{pk}/security/app-registrations"
    raw = db.kv_get(f"cache:appregs:{pk}")
    rows = json.loads(raw)["data"]["rows"] if raw else []
    app = next((r for r in rows if r["sp_id"] == sp), None) if GUID.match(sp) else None
    if not app or op not in ("disable", "enable") or app.get("portal"):
        flash(request, "That app isn't in the current list (or is this portal). Refresh and try again.", "error")
        return RedirectResponse(back, status_code=303)
    try:
        await GraphClient(tenant["tenant_id"]).request("PATCH", f"/servicePrincipals/{sp}",
                                                        json={"accountEnabled": op == "enable"})
        db.audit(user["upn"], f"appreg.{op}", "ok", tenant=tenant["domain"], target=app["name"],
                 detail=f"last used {app['last'] or 'never'}")
        flash(request, f"{app['name']} {'is enabled again' if op == 'enable' else 'is disabled. If nothing breaks after a while, delete it in Entra'}.", "ok")
    except GraphError as e:
        db.audit(user["upn"], f"appreg.{op}", "failed", tenant=tenant["domain"], target=app["name"], detail=e.message)
        hint = " The portal's app needs Application.ReadWrite.All (add it, then Re-consent)." if e.status == 403 else ""
        flash(request, f"Couldn't change {app['name']}: {e.message}{hint}", "error")
    return RedirectResponse(back + "?refresh=1", status_code=303)
