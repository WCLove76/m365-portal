"""App consents: third-party apps users or admins have let into the tenant, what they can reach, and who allowed
them; disable an app (reversible) or remove its permissions. Changes are admin only.

Needs (on the portal's app registration, then Re-consent): Application.Read.All to list, and to change:
Application.ReadWrite.All (disable), DelegatedPermissionGrant.ReadWrite.All and AppRoleAssignment.ReadWrite.All
(remove permissions).
"""
import asyncio
import re

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import RedirectResponse

from . import auth, cache, db
from .config import get_settings
from .graph import GraphClient, GraphError
from .security import MICROSOFT_TENANTS, RISKY_SCOPES
from .web import connected_tenant, flash, render

router = APIRouter(prefix="/tenants/{pk}")
GUID = re.compile(r"^[0-9a-fA-F-]{36}$")
GRAPH_APP_ID = "00000003-0000-0000-c000-000000000000"
RISKY_APP_ROLES = {"Mail.Read", "Mail.ReadWrite", "Mail.Send", "Files.Read.All", "Files.ReadWrite.All",
                   "Sites.Read.All", "Sites.ReadWrite.All", "Directory.ReadWrite.All", "User.ReadWrite.All",
                   "full_access_as_app", "MailboxSettings.ReadWrite", "Application.ReadWrite.All",
                   "RoleManagement.ReadWrite.Directory", "AppRoleAssignment.ReadWrite.All"}


def _hint(e: GraphError, perm: str) -> str:
    return e.message + (f" The portal's app needs {perm} (add it, then Re-consent this tenant)." if e.status == 403 else "")


async def collect(g: GraphClient) -> dict:
    """Third-party service principals that hold delegated grants or application permissions."""
    grants, sps_err = [], None
    try:
        grants = await g.get_all("/oauth2PermissionGrants")
    except GraphError as e:
        return {"apps": [], "error": _hint(e, "Directory.Read.All")}
    by_sp: dict[str, dict] = {}
    for gr in grants:
        a = by_sp.setdefault(gr["clientId"], {"delegated": set(), "users": set(), "tenant_wide": False, "grant_ids": []})
        a["delegated"] |= set((gr.get("scope") or "").split())
        a["grant_ids"].append(gr["id"])
        if gr.get("consentType") == "AllPrincipals":
            a["tenant_wide"] = True
        elif gr.get("principalId"):
            a["users"].add(gr["principalId"])
    own = get_settings().client_id
    apps = []
    graph_roles: dict[str, str] = {}
    try:
        gsp = await g.get("/servicePrincipals", params={"$filter": f"appId eq '{GRAPH_APP_ID}'",
                                                         "$select": "id,appRoles"})
        for sp in gsp.get("value") or []:
            graph_roles = {r["id"]: r["value"] for r in sp.get("appRoles") or []}
    except GraphError:
        pass

    async def one(sp_id: str, a: dict):
        try:
            sp = await g.get(f"/servicePrincipals/{sp_id}", params={
                "$select": "id,displayName,appId,appOwnerOrganizationId,publisherName,accountEnabled,"
                           "verifiedPublisher,createdDateTime,homepage"})
        except GraphError:
            return None
        if sp.get("appOwnerOrganizationId") in MICROSOFT_TENANTS or sp.get("appId") == own:
            return None
        roles, role_ids = set(), []
        try:
            for ra in await g.get_all(f"/servicePrincipals/{sp_id}/appRoleAssignments"):
                roles.add(graph_roles.get(ra.get("appRoleId"), ra.get("resourceDisplayName") or "app permission"))
                role_ids.append(ra["id"])
        except GraphError:
            pass
        risky = sorted((a["delegated"] & RISKY_SCOPES) | (roles & RISKY_APP_ROLES))
        users = []
        for uid in list(a["users"])[:15]:
            try:
                u = await g.get(f"/users/{uid}", params={"$select": "userPrincipalName"})
                users.append(u["userPrincipalName"])
            except GraphError:
                users.append(uid)
        vp = (sp.get("verifiedPublisher") or {}).get("displayName")
        return {"id": sp["id"], "name": sp.get("displayName") or sp.get("appId"), "publisher": vp or sp.get("publisherName") or "",
                "verified": bool(vp), "enabled": sp.get("accountEnabled", True), "created": sp.get("createdDateTime"),
                "delegated": sorted(a["delegated"]), "roles": sorted(roles), "risky": risky,
                "tenant_wide": a["tenant_wide"], "user_count": len(a["users"]), "users": users,
                "grant_ids": a["grant_ids"], "role_ids": role_ids}

    results = await asyncio.gather(*(one(sp_id, a) for sp_id, a in by_sp.items()))
    apps = [r for r in results if r]
    apps.sort(key=lambda a: (not a["risky"], a["verified"], (a["name"] or "").lower()))
    return {"apps": apps, "error": sps_err}


@router.get("/security/apps")
async def apps_page(request: Request, pk: int, refresh: int = 0, user=Depends(auth.current_user)):
    tenant = connected_tenant(pk, user)
    c = None if refresh else cache.get("apps", pk)
    if not c:
        data = await collect(GraphClient(tenant["tenant_id"]))
        c = cache.put("apps", pk, data) if not data["error"] else {"at": None, "data": data}
    return render(request, "apps.html", tenant=tenant, updated=c["at"], **c["data"])


def _find(pk: int, sp_id: str) -> dict | None:
    import json
    raw = db.kv_get(f"cache:apps:{pk}")
    if not raw:
        return None
    return next((a for a in json.loads(raw)["data"]["apps"] if a["id"] == sp_id), None)


@router.post("/security/apps/change")
async def apps_change(request: Request, pk: int, sp: str = Form(...), op: str = Form(...),
                      user=Depends(auth.recent_admin)):
    tenant = connected_tenant(pk, user)
    app = _find(pk, sp) if GUID.match(sp) else None
    if not app:   # only apps the page listed
        flash(request, "That app isn't in the current list. Refresh the page and try again.", "error")
        return RedirectResponse(f"/tenants/{pk}/security/apps", status_code=303)
    g = GraphClient(tenant["tenant_id"])
    try:
        if op in ("disable", "enable"):
            await g.request("PATCH", f"/servicePrincipals/{sp}", json={"accountEnabled": op == "enable"})
            msg = f"{app['name']} {'can sign in again' if op == 'enable' else 'is disabled: nobody can sign in to it'}."
        elif op == "remove":
            for gid in app["grant_ids"]:
                await g.request("DELETE", f"/oauth2PermissionGrants/{gid}")
            for rid in app["role_ids"]:
                await g.request("DELETE", f"/servicePrincipals/{sp}/appRoleAssignments/{rid}")
            msg = f"Removed {app['name']}'s permissions. Users would have to consent again to use it."
        else:
            raise GraphError(400, "Unknown action")
        db.audit(user["upn"], f"app.{op}", "ok", tenant=tenant["domain"], target=app["name"],
                 detail=", ".join(app["risky"] or app["delegated"])[:300])
        flash(request, msg, "ok")
    except GraphError as e:
        perm = "Application.ReadWrite.All" if op in ("disable", "enable") else \
            "DelegatedPermissionGrant.ReadWrite.All and AppRoleAssignment.ReadWrite.All"
        db.audit(user["upn"], f"app.{op}", "failed", tenant=tenant["domain"], target=app["name"], detail=e.message)
        flash(request, f"Couldn't change {app['name']}: {_hint(e, perm)}", "error")
    return RedirectResponse(f"/tenants/{pk}/security/apps?refresh=1", status_code=303)
