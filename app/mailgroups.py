"""Groups and shared mailboxes, seen from the group side: every group / distribution list with its members (add and
remove), and every shared, room and equipment mailbox with who can open it or send as it.

Microsoft 365 and security groups change through Graph; distribution lists and mail-enabled security groups through
Exchange (the same paths the user page uses). Shared mailbox access is read in one Exchange session and changed on the
mailbox's own page."""
import re

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse

from . import auth, cache, db, exo
from .graph import GraphClient, GraphError
from .groups import KIND_LABEL, add_to_groups, ca_group_ids, kind as group_kind, tenant_groups, GROUP_SELECT
from .protection import blocked
from .web import connected_tenant, flash, render, templates

router = APIRouter(prefix="/tenants/{pk}")
GUID = re.compile(r"^[0-9a-fA-F-]{36}$")
TYPE_LABEL = {"SharedMailbox": "Shared", "RoomMailbox": "Room", "EquipmentMailbox": "Equipment"}


@router.get("/groups")
async def groups_page(request: Request, pk: int, kind: str = "", q: str = "", user=Depends(auth.current_user)):
    tenant = connected_tenant(pk, user)
    error, groups = None, []
    try:
        groups = await tenant_groups(GraphClient(tenant["tenant_id"]))
    except GraphError as e:
        error = e.message
    counts = {}
    for grp in groups:
        counts[grp["kind"]] = counts.get(grp["kind"], 0) + 1
    if kind:
        groups = [x for x in groups if x["kind"] == kind]
    if q:
        ql = q.lower()
        groups = [x for x in groups if ql in (x.get("displayName") or "").lower() or ql in (x.get("mail") or "").lower()]
    return render(request, "groups.html", tenant=tenant, groups=groups, error=error, kind=kind, q=q,
                  counts=counts, KIND_LABEL=KIND_LABEL)


async def _group(g: GraphClient, gid: str) -> dict:
    grp = await g.get(f"/groups/{gid}", params={"$select": GROUP_SELECT})
    grp["kind"] = group_kind(grp)
    grp["kind_label"] = KIND_LABEL[grp["kind"]]
    return grp


def _member(m: dict) -> dict:
    t = (m.get("@odata.type") or "").rsplit(".", 1)[-1]
    return {"id": m["id"], "name": m.get("displayName") or m.get("mail") or m["id"],
            "email": m.get("userPrincipalName") or m.get("mail") or "", "type": t,
            "guest": "#EXT#" in (m.get("userPrincipalName") or "")}


@router.get("/groups/{gid}")
async def group_page(request: Request, pk: int, gid: str, user=Depends(auth.current_user)):
    tenant = connected_tenant(pk, user)
    if not GUID.match(gid):
        return RedirectResponse(f"/tenants/{pk}/groups", status_code=303)
    g = GraphClient(tenant["tenant_id"])
    grp = await _group(g, gid)
    sel = {"$select": "id,displayName,mail,userPrincipalName"}
    members = [_member(m) for m in await g.get_all(f"/groups/{gid}/members", params=sel)]
    owners = []
    if grp["kind"] in ("m365", "security"):
        try:
            owners = [_member(m) for m in await g.get_all(f"/groups/{gid}/owners", params=sel)]
        except GraphError:
            pass
    members.sort(key=lambda m: (m["type"] != "user", m["name"].lower()))
    have = {m["id"] for m in members}
    candidates = []
    if grp["kind"] != "readonly":
        users = await g.get_all("/users", params={"$select": "id,displayName,userPrincipalName,accountEnabled,userType",
                                                  "$top": "999"})
        candidates = sorted((u for u in users if u["id"] not in have and u.get("accountEnabled", True)),
                            key=lambda u: (u.get("userType") == "Guest", (u.get("displayName") or "").lower()))
    ca = grp["id"] in await ca_group_ids(g)
    locked = (bool(grp.get("isAssignableToRole")) or ca) and not user["is_admin"]
    return render(request, "group.html", tenant=tenant, grp=grp, members=members, owners=owners,
                  candidates=candidates, locked=locked, ca=ca)


async def _may_change(request, tenant, user, grp: dict, g: GraphClient | None = None) -> bool:
    if grp["kind"] == "readonly":
        flash(request, f"{grp['displayName']} is a dynamic or synced group; its members are managed elsewhere.", "error")
        return False
    if grp.get("isAssignableToRole") and not user["is_admin"]:
        db.audit(user["upn"], "group.members", "denied", tenant=tenant["domain"], target=grp["displayName"],
                 detail="role-assignable group")
        flash(request, f"{grp['displayName']} can hold admin roles, so only an admin can change its members.", "error")
        return False
    if g and not user["is_admin"] and grp["id"] in await ca_group_ids(g):
        db.audit(user["upn"], "group.members", "denied", tenant=tenant["domain"], target=grp["displayName"],
                 detail="used by Conditional Access")
        flash(request, f"{grp['displayName']} is used by a Conditional Access policy (it decides who must use MFA "
                       "or is exempt), so only an admin can change its members.", "error")
        return False
    return True


@router.post("/groups/{gid}/add")
async def group_add(request: Request, pk: int, gid: str, user=Depends(auth.current_user)):
    tenant = connected_tenant(pk, user)
    back = f"/tenants/{pk}/groups/{gid}"
    if not GUID.match(gid):
        return RedirectResponse(f"/tenants/{pk}/groups", status_code=303)
    g = GraphClient(tenant["tenant_id"])
    grp = await _group(g, gid)
    if not await _may_change(request, tenant, user, grp, g):
        return RedirectResponse(back, status_code=303)
    form = await request.form()
    ids = [i for i in form.getlist("users") if GUID.match(i)][:50]
    if not ids:
        flash(request, "Pick at least one person to add.")
        return RedirectResponse(back, status_code=303)
    ok, bad, dl_members = [], [], []
    for uid in ids:
        try:
            u = await g.get(f"/users/{uid}", params={"$select": "id,userPrincipalName"})
        except GraphError as e:
            bad.append(f"{uid} ({e.message})")
            continue
        if await blocked(request, tenant, user, u["id"], u["userPrincipalName"], "group.add"):
            continue
        if grp["kind"] == "distribution":
            dl_members.append(u["userPrincipalName"])   # done together below, in one Exchange session
            continue
        r = (await add_to_groups(tenant, g, uid, u["userPrincipalName"], [grp]))[0]
        (ok if r["ok"] else bad).append(u["userPrincipalName"] if r["ok"] else f"{u['userPrincipalName']} ({r['detail']})")
    if dl_members:
        try:
            for r in await exo.run(tenant["tenant_id"], "addDistributionGroupMembers", timeout=max(180, 10 * len(dl_members)),
                                   group=grp.get("mail") or gid, members=dl_members) or []:
                (ok if r["ok"] else bad).append(r["member"] if r["ok"] else f"{r['member']} ({r['detail']})")
        except exo.ExoError as e:
            bad.extend(f"{m} ({e})" for m in dl_members)
    db.audit(user["upn"], "group.add", "ok" if not bad else "partial", tenant=tenant["domain"], target=grp["displayName"],
             detail=f"added: {', '.join(ok)}; failed: {'; '.join(bad)}"[:500])
    if ok:
        flash(request, f"Added {', '.join(ok)} to {grp['displayName']}.", "ok")
    if bad:
        flash(request, "Couldn't add " + "; ".join(bad[:5]), "error")
    return RedirectResponse(back, status_code=303)


@router.post("/groups/{gid}/remove")
async def group_remove(request: Request, pk: int, gid: str, member: str = Form(...), user=Depends(auth.current_user)):
    tenant = connected_tenant(pk, user)
    back = f"/tenants/{pk}/groups/{gid}"
    if not (GUID.match(gid) and GUID.match(member)):
        return RedirectResponse(f"/tenants/{pk}/groups", status_code=303)
    g = GraphClient(tenant["tenant_id"])
    grp = await _group(g, gid)
    if not await _may_change(request, tenant, user, grp, g):
        return RedirectResponse(back, status_code=303)
    try:
        m = await g.get(f"/directoryObjects/{member}")
    except GraphError as e:
        flash(request, f"Couldn't find that member: {e.message}", "error")
        return RedirectResponse(back, status_code=303)
    mm = _member(m)
    if mm["type"] == "user" and await blocked(request, tenant, user, member, mm["email"], "group.remove"):
        return RedirectResponse(back, status_code=303)
    try:
        if grp["kind"] == "distribution":
            await exo.run(tenant["tenant_id"], "removeFromDistributionGroup", identity=mm["email"] or member,
                          group=grp.get("mail") or gid)
        else:
            await g.request("DELETE", f"/groups/{gid}/members/{member}/$ref")
        db.audit(user["upn"], "group.remove", "ok", tenant=tenant["domain"], target=grp["displayName"], detail=mm["email"] or mm["name"])
        flash(request, f"Removed {mm['name']} from {grp['displayName']}.", "ok")
    except (GraphError, exo.ExoError) as e:
        msg = getattr(e, "message", str(e))
        db.audit(user["upn"], "group.remove", "failed", tenant=tenant["domain"], target=grp["displayName"], detail=msg)
        flash(request, f"Couldn't remove {mm['name']}: {msg}", "error")
    return RedirectResponse(back, status_code=303)


@router.get("/shared-mailboxes")
async def shared_page(request: Request, pk: int, user=Depends(auth.current_user)):
    tenant = connected_tenant(pk, user)
    return render(request, "shared_mailboxes.html", tenant=tenant)


@router.get("/shared-mailboxes/list", response_class=HTMLResponse)
async def shared_fragment(request: Request, pk: int, refresh: int = 0, user=Depends(auth.current_user)):
    tenant = connected_tenant(pk, user)
    c = None if refresh else cache.get("sharedmb", pk)
    if not c:
        try:
            rows = await exo.run(tenant["tenant_id"], "sharedMailboxes", timeout=300) or []
            rows.sort(key=lambda r: (r.get("type") != "SharedMailbox", (r.get("name") or "").lower()))
            c = cache.put("sharedmb", pk, {"rows": rows, "error": None})
        except exo.ExoError as e:
            c = {"at": None, "data": {"rows": [], "error": str(e)}}
    return templates.TemplateResponse(request, "_shared_mailboxes.html", dict(
        tenant=tenant, user=user, updated=c["at"], TYPE_LABEL=TYPE_LABEL, **c["data"]))
