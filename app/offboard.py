"""Offboarding wizard: everything for a leaver in one form."""
from fastapi import APIRouter, Depends, Request
from fastapi.responses import RedirectResponse

from . import auth, db, exo, onedrive
from .graph import GraphClient, GraphError
from .protection import guard
from .users import generate_password, get_user
from .web import connected_tenant, render

router = APIRouter(prefix="/tenants/{pk}")


@router.get("/users/{uid}/offboard")
async def offboard_page(request: Request, pk: int, uid: str, user=Depends(auth.current_user)):
    tenant = connected_tenant(pk, user)
    g = GraphClient(tenant["tenant_id"])
    if (denied := await guard(request, tenant, user, g, uid, "user.offboard")):
        return denied
    target = await get_user(g, uid)
    manager = None
    try:
        m = await g.get(f"/users/{uid}/manager", params={"$select": "userPrincipalName,displayName"})
        manager = m.get("userPrincipalName")
    except GraphError:
        pass
    return render(request, "offboard.html", tenant=tenant, target=target, manager=manager or "",
                  od_target=onedrive.archive_target(pk))


@router.post("/users/{uid}/offboard")
async def offboard_run(request: Request, pk: int, uid: str, user=Depends(auth.current_user)):
    tenant = connected_tenant(pk, user)
    g = GraphClient(tenant["tenant_id"])
    if (denied := await guard(request, tenant, user, g, uid, "user.offboard")):
        return denied
    f = await request.form()
    on = lambda k: f.get(k) == "on"
    target = await get_user(g, uid)
    upn = target["userPrincipalName"]
    steps, password = [], None

    async def graph_step(name, coro, ok_detail=""):
        try:
            await coro
            steps.append({"step": name, "ok": True, "detail": ok_detail})
            return True
        except GraphError as e:
            steps.append({"step": name, "ok": False, "detail": e.message})
            return False

    # 0. OneDrive copy runs in the background (inside Microsoft), so start it first.
    if on("onedrive_copy") and onedrive.archive_target(pk):
        onedrive.start(tenant, uid, upn, target["displayName"], user["upn"])
        t = onedrive.archive_target(pk)
        steps.append({"step": "Copy OneDrive", "ok": True,
                      "detail": f"Started in the background to {t['siteName']} / {t['driveName']} / {t['folder']}. Progress is on the user's page."})

    # 1. Lock the account first so nothing else happens while we work.
    if on("block"):
        await graph_step("Block sign-in", g.request("PATCH", f"/users/{uid}", json={"accountEnabled": False}))
    if on("revoke"):
        await graph_step("Sign out everywhere", g.request("POST", f"/users/{uid}/revokeSignInSessions"))
    if on("reset_password"):
        password = generate_password(20)
        await graph_step("Reset password", g.request("PATCH", f"/users/{uid}", json={
            "passwordProfile": {"password": password, "forceChangePasswordNextSignIn": False}}),
            "Set to a random password nobody knows")

    # 2. Exchange in one PowerShell session.
    exo_args = {
        "identity": upn,
        "convertShared": on("convert_shared"),
        "fullAccess": (f.get("full_access") or "").strip() if on("grant_access") else "",
        "forwardTo": (f.get("forward_to") or "").strip() if on("forward") else "",
        "autoReply": (f.get("auto_reply") or "").strip() if on("set_auto_reply") else "",
        "hideFromGal": on("hide_gal"),
        "removeDistributionGroups": on("remove_groups"),
    }
    needs_license, converted = False, False
    if any(v for k, v in exo_args.items() if k != "identity"):
        try:
            result = await exo.run(tenant["tenant_id"], "offboard", timeout=300, **exo_args)
            steps.extend(result["steps"])
            needs_license = result.get("needsLicense", False)
            converted = any(s["step"].startswith("Convert") and s["ok"] for s in result["steps"])
        except exo.ExoError as e:
            steps.append({"step": "Exchange changes", "ok": False, "detail": str(e)})

    # 3. Cloud groups (Microsoft 365 groups / Teams and security groups).
    if on("remove_groups"):
        try:
            groups = await g.get_all(f"/users/{uid}/memberOf/microsoft.graph.group", params={
                "$select": "id,displayName,groupTypes,mailEnabled,membershipRule,onPremisesSyncEnabled"})
            removed, skipped, failed = [], [], []
            for grp in groups:
                types = grp.get("groupTypes") or []
                if "DynamicMembership" in types or grp.get("onPremisesSyncEnabled"):
                    skipped.append(grp["displayName"])
                    continue
                if grp.get("mailEnabled") and "Unified" not in types:
                    continue  # distribution lists are handled in Exchange above
                try:
                    await g.request("DELETE", f"/groups/{grp['id']}/members/{uid}/$ref")
                    removed.append(grp["displayName"])
                except GraphError as e:
                    failed.append(f"{grp['displayName']} ({e.message})")
            detail = f"Removed from {len(removed)}: {', '.join(removed)}" if removed else "Not in any groups"
            if skipped:
                detail += f". Skipped dynamic/synced: {', '.join(skipped)}"
            if failed:
                detail += f". Failed: {'; '.join(failed)}"
            steps.append({"step": "Remove from groups and Teams", "ok": not failed, "detail": detail})
        except GraphError as e:
            hint = " (Needs the GroupMember.ReadWrite.All permission; re-consent this tenant.)" if e.status == 403 else ""
            steps.append({"step": "Remove from groups and Teams", "ok": False, "detail": e.message + hint})

    # 4. Licenses last, once the mailbox is safely shared.
    if on("remove_licenses"):
        direct = [s["skuId"] for s in target.get("licenseAssignmentStates", []) if not s.get("assignedByGroup")]
        if needs_license:
            steps.append({"step": "Remove licenses", "ok": False,
                          "detail": "Kept: the mailbox is over 50 GB or on hold, so it still needs an Exchange license."})
        elif on("convert_shared") and not converted:
            steps.append({"step": "Remove licenses", "ok": False,
                          "detail": "Kept: the shared mailbox conversion didn't succeed, and removing the license now would lose the mail after 30 days."})
        elif direct:
            await graph_step("Remove licenses", g.request("POST", f"/users/{uid}/assignLicense",
                             json={"addLicenses": [], "removeLicenses": direct}), f"Removed {len(direct)}")
        else:
            steps.append({"step": "Remove licenses", "ok": True, "detail": "No direct licenses to remove"})

    ok_all = all(s["ok"] for s in steps)
    db.audit(user["upn"], "user.offboard", "ok" if ok_all else "partial", tenant=tenant["domain"], target=upn,
             detail="; ".join(f"{s['step']}: {'ok' if s['ok'] else 'FAILED ' + s['detail']}" for s in steps)[:2000])
    return render(request, "offboard_result.html", tenant=tenant, target=target, steps=steps, ok_all=ok_all)
