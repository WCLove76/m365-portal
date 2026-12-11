"""Guest review: every guest account in a tenant with who they are, whether they accepted, when they last signed in,
and what groups / Teams they're in; disable or remove them (one or many at once)."""
import asyncio
import re
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, Request
from fastapi.responses import RedirectResponse

from . import auth, cache, db
from .graph import GraphClient, GraphError
from .protection import blocked
from .web import connected_tenant, flash, render

router = APIRouter(prefix="/tenants/{pk}")
GUID = re.compile(r"^[0-9a-fA-F-]{36}$")
STALE_DAYS = 90
SELECT = "id,displayName,mail,userPrincipalName,accountEnabled,createdDateTime,externalUserState," \
         "externalUserStateChangeDateTime,creationType,companyName"


def _last(u: dict) -> str | None:
    si = u.get("signInActivity") or {}
    vals = [v for v in (si.get("lastSignInDateTime"), si.get("lastNonInteractiveSignInDateTime"),
                        si.get("lastSuccessfulSignInDateTime")) if v]
    return max(vals) if vals else None


def _email(u: dict) -> str:
    if u.get("mail"):
        return u["mail"]
    upn = u.get("userPrincipalName") or ""
    if "#EXT#" in upn:   # alice_contoso.com#EXT#@tenant.onmicrosoft.com
        left = upn.split("#EXT#")[0]
        i = left.rfind("_")
        return left[:i] + "@" + left[i + 1:] if i > 0 else left
    return upn


async def collect(g: GraphClient) -> dict:
    flt = {"$filter": "userType eq 'Guest'", "$top": "999"}
    signins = True
    try:
        users = await g.get_all("/users", params={**flt, "$select": SELECT + ",signInActivity"})
    except GraphError as e:
        if e.status not in (400, 403):
            return {"guests": [], "error": e.message, "signins": False}
        signins = False   # signInActivity needs Entra ID P1
        try:
            users = await g.get_all("/users", params={**flt, "$select": SELECT})
        except GraphError as e2:
            return {"guests": [], "error": e2.message, "signins": False}

    sem = asyncio.Semaphore(8)

    async def groups(uid: str) -> list[dict]:
        async with sem:
            try:
                rows = await g.get_all(f"/users/{uid}/memberOf/microsoft.graph.group",
                                       params={"$select": "id,displayName,resourceProvisioningOptions"})
            except GraphError:
                return []
        return [{"name": r.get("displayName"), "team": "Team" in (r.get("resourceProvisioningOptions") or [])}
                for r in rows]

    memberships = await asyncio.gather(*(groups(u["id"]) for u in users))
    now = datetime.now(timezone.utc)
    cutoff = (now - timedelta(days=STALE_DAYS)).isoformat()
    out = []
    for u, grp in zip(users, memberships):
        email = _email(u)
        last = _last(u)
        created = u.get("createdDateTime") or ""
        pending = u.get("externalUserState") == "PendingAcceptance"
        stale = signins and (last or "") < cutoff and created < cutoff
        out.append({"id": u["id"], "name": u.get("displayName") or email, "email": email,
                    "domain": email.split("@")[-1].lower() if "@" in email else "",
                    "company": u.get("companyName") or "", "enabled": u.get("accountEnabled", True),
                    "created": created, "pending": pending, "last": last, "stale": bool(stale),
                    "groups": grp})
    out.sort(key=lambda x: (not x["enabled"], not (x["stale"] or x["pending"]), (x["last"] or ""), x["name"].lower()))
    return {"guests": out, "error": None, "signins": signins}


@router.get("/security/guests")
async def guests_page(request: Request, pk: int, refresh: int = 0, show: str = "all", domain: str = "",
                      user=Depends(auth.current_user)):
    tenant = connected_tenant(pk, user)
    c = None if refresh else cache.get("guests", pk)
    if not c:
        data = await collect(GraphClient(tenant["tenant_id"]))
        c = cache.put("guests", pk, data) if not data["error"] else {"at": None, "data": data}
    data = c["data"]
    allg = data["guests"]
    rows = allg
    if show == "stale":
        rows = [x for x in rows if x["stale"] and x["enabled"]]
    elif show == "pending":
        rows = [x for x in rows if x["pending"]]
    elif show == "never":
        rows = [x for x in rows if not x["last"]]
    elif show == "disabled":
        rows = [x for x in rows if not x["enabled"]]
    elif show == "teams":
        rows = [x for x in rows if any(gr["team"] for gr in x["groups"])]
    if domain:
        rows = [x for x in rows if x["domain"] == domain.lower()]
    domains: dict[str, int] = {}
    for x in allg:
        if x["domain"]:
            domains[x["domain"]] = domains.get(x["domain"], 0) + 1
    counts = {"stale": sum(1 for x in allg if x["stale"] and x["enabled"]),
              "pending": sum(1 for x in allg if x["pending"]),
              "never": sum(1 for x in allg if not x["last"]),
              "disabled": sum(1 for x in allg if not x["enabled"]),
              "teams": sum(1 for x in allg if any(gr["team"] for gr in x["groups"]))}
    return render(request, "guests.html", tenant=tenant, updated=c["at"], rows=rows, total=len(allg),
                  error=data["error"], signins=data["signins"], show=show, domain=domain, counts=counts,
                  domains=sorted(domains.items(), key=lambda kv: (-kv[1], kv[0])), stale_days=STALE_DAYS)


@router.post("/security/guests/change")
async def guests_change(request: Request, pk: int, user=Depends(auth.recent_auth)):
    tenant = connected_tenant(pk, user)
    form = await request.form()
    op = form.get("op")
    ids = [i for i in form.getlist("ids") if GUID.match(i)][:200]
    back = f"/tenants/{pk}/security/guests"
    if op not in ("disable", "enable", "remove") or not ids:
        flash(request, "Tick at least one guest first.", "error")
        return RedirectResponse(back, status_code=303)
    g = GraphClient(tenant["tenant_id"])
    done, failed = [], []
    for uid in ids:
        try:
            # act only on accounts Microsoft says are guests, whatever the browser sent
            u = await g.get(f"/users/{uid}", params={"$select": "id,userPrincipalName,mail,userType"})
            if u.get("userType") != "Guest":
                failed.append(f"{u.get('userPrincipalName')} (not a guest)")
                continue
            who = _email(u)
            if await blocked(request, tenant, user, u["id"], u.get("userPrincipalName") or who, f"guest.{op}"):
                continue
            if op == "remove":
                await g.request("DELETE", f"/users/{uid}")
            else:
                await g.request("PATCH", f"/users/{uid}", json={"accountEnabled": op == "enable"})
            db.audit(user["upn"], f"guest.{op}", "ok", tenant=tenant["domain"], target=who)
            done.append(who)
        except GraphError as e:
            db.audit(user["upn"], f"guest.{op}", "failed", tenant=tenant["domain"], target=uid, detail=e.message)
            failed.append(f"{uid}: {e.message}")
    verb = {"disable": "Blocked sign-in for", "enable": "Allowed sign-in for", "remove": "Removed"}[op]
    if done:
        extra = " Removed guests can be restored from Deleted users in Entra for 30 days." if op == "remove" else ""
        flash(request, f"{verb} {len(done)} guest{'s' if len(done) != 1 else ''}: {', '.join(done[:10])}"
                       f"{'…' if len(done) > 10 else ''}.{extra}", "ok")
    if failed:
        flash(request, "Couldn't change: " + "; ".join(failed[:5]), "error")
    return RedirectResponse(back + "?refresh=1", status_code=303)
