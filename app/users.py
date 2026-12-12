"""Step 2: user management and the user data check."""
import json
import secrets
import string

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import RedirectResponse

from . import auth, db, exo
from .fields import (
    DEFAULT_REQUIRED, FIELD_LABELS, PROFILE_FIELDS, USER_SELECT,
    field_value, missing_fields, to_graph_patch, wrong_values,
)
from .graph import GraphClient, GraphError
from . import onedrive
from .groups import KIND_LABEL, add_to_groups, ca_group_ids, kind as group_kind, tenant_groups
from .skus import friendly
from .protection import admin_accounts, guard, protected_ids, protection_reason, role_holders, short_role
from .web import connected_tenant, flash, render

router = APIRouter(prefix="/tenants/{pk}")

ACTION_LABELS = {
    "user.update": "Update",
    "user.revoke_sessions": "Sign-out",
    "user.enable": "Enable",
    "user.disable": "Block sign-in",
    "user.delete": "Delete",
    "user.license": "License change",
}


# ---------- helpers ----------

def generate_password(length: int = 16) -> str:
    """Random password with upper, lower, digit and symbol; no look-alike characters."""
    upper = "ABCDEFGHJKLMNPQRSTUVWXYZ"
    lower = "abcdefghijkmnopqrstuvwxyz"
    digits = "23456789"
    symbols = "!@#$%*-_=+?"
    pool = upper + lower + digits + symbols
    while True:
        pw = "".join(secrets.choice(pool) for _ in range(length))
        if (any(c in upper for c in pw) and any(c in lower for c in pw)
                and any(c in digits for c in pw) and any(c in symbols for c in pw)):
            return pw


async def sku_map(g: GraphClient) -> dict:
    """skuId -> {part, name, used, total}, enabled subscriptions only."""
    skus = await g.get_all("/subscribedSkus")
    return {
        s["skuId"]: {
            "part": s["skuPartNumber"],
            "name": friendly(s["skuPartNumber"]),
            "used": s["consumedUnits"],
            "total": s["prepaidUnits"]["enabled"],
        }
        for s in skus
        if s.get("capabilityStatus") in ("Enabled", "Warning")
    }


async def list_users(g: GraphClient) -> list[dict]:
    return await g.get_all("/users", params={"$select": USER_SELECT, "$top": "999"})


async def get_user(g: GraphClient, uid: str) -> dict:
    select = USER_SELECT + ",licenseAssignmentStates"
    try:
        return await g.get(f"/users/{uid}", params={"$select": select + ",signInActivity"})
    except GraphError as e:
        if e.status in (400, 403):  # signInActivity needs Entra ID P1; fall back without it
            return await g.get(f"/users/{uid}", params={"$select": select})
        raise


# "Your products" in the client's Microsoft 365 admin center, where direct-billed seats are bought.
BUY_URL = "https://admin.microsoft.com/Adminportal/Home#/subscriptions"


async def assign_licenses(g, tenant, actor, uid, upn, sku_ids) -> str | None:
    """Assign licenses; returns an error message or None."""
    try:
        await g.request("POST", f"/users/{uid}/assignLicense", json={
            "addLicenses": [{"skuId": s, "disabledPlans": []} for s in sku_ids],
            "removeLicenses": [],
        })
    except GraphError as e:
        db.audit(actor["upn"], "user.license", "failed", tenant=tenant["domain"], target=upn, detail=e.message)
        return e.message
    db.audit(actor["upn"], "user.license", "ok", tenant=tenant["domain"], target=upn,
             detail=f"added {len(sku_ids)}")
    return None


def back_to_user(pk: int, uid: str, next: str = ""):
    # Only follow "next" within this tenant, never to another site.
    if next and next.startswith(f"/tenants/{pk}/") and "//" not in next and "\\" not in next:
        return RedirectResponse(next, status_code=303)
    return RedirectResponse(f"/tenants/{pk}/users/{uid}", status_code=303)


async def run_action(request, tenant, actor, action, target, coro, ok_message):
    """Run a Graph call, audit it, and flash the outcome. Returns True on success."""
    try:
        await coro
    except GraphError as e:
        db.audit(actor, action, "failed", tenant=tenant["domain"], target=target, detail=e.message)
        flash(request, f"{ACTION_LABELS.get(action, action)} failed: {e.message}", "error")
        return False
    db.audit(actor, action, "ok", tenant=tenant["domain"], target=target)
    flash(request, ok_message, "ok")
    return True


# ---------- list ----------

@router.get("/users")
async def users_page(request: Request, pk: int, q: str = "", show: str = "members",
                     user=Depends(auth.current_user)):
    tenant = connected_tenant(pk, user)
    g = GraphClient(tenant["tenant_id"])
    try:
        users, skus = await list_users(g), await sku_map(g)
    except GraphError as e:
        return render(request, "users.html", tenant=tenant, users=[], error=e.message, q=q, show=show)
    if show == "members":
        users = [u for u in users if u.get("userType") == "Member"]
    elif show == "disabled":
        users = [u for u in users if not u.get("accountEnabled")]
    elif show == "unlicensed":
        users = [u for u in users if not u.get("assignedLicenses") and u.get("userType") == "Member"]
    if q:
        ql = q.lower()
        users = [u for u in users if ql in (u.get("displayName") or "").lower()
                 or ql in (u.get("userPrincipalName") or "").lower()]
    users.sort(key=lambda u: (u.get("displayName") or "").lower())
    holders = await role_holders(tenant["tenant_id"])
    if show == "admins":
        users = [u for u in users if u["id"] in holders]
    protected = await protected_ids(tenant, users)
    for u in users:
        u["protected"] = u["id"] in protected
        u["roles"] = [short_role(r) for r in sorted(holders.get(u["id"], []), key=lambda n: (n != "Global Administrator", n))]
    for u in users:
        u["license_names"] = [skus[l["skuId"]]["name"] for l in u.get("assignedLicenses", []) if l["skuId"] in skus]
    return render(request, "users.html", tenant=tenant, users=users, q=q, show=show)


# ---------- create ----------

@router.get("/users/new")
async def user_new_page(request: Request, pk: int, user=Depends(auth.current_user)):
    tenant = connected_tenant(pk, user)
    g = GraphClient(tenant["tenant_id"])
    org = (await g.get("/organization"))["value"][0]
    domains = sorted(
        (d["name"] for d in org.get("verifiedDomains", [])),
        key=lambda d: (d.endswith(".onmicrosoft.com"), d),
    )
    onboarding = db.get_onboarding(pk)
    if onboarding.get("domain") in domains:
        domains.remove(onboarding["domain"])
        domains.insert(0, onboarding["domain"])
    try:
        groups = [x for x in await tenant_groups(g) if x["kind"] != "readonly"]
    except GraphError:
        groups = []
    default_groups = {x["id"] for x in onboarding.get("groups", [])}
    groups.sort(key=lambda x: (x["id"] not in default_groups, (x.get("displayName") or "").lower()))
    return render(request, "user_new.html", tenant=tenant, domains=domains,
                  groups=groups, default_groups=default_groups,
                  default_licenses=set(onboarding.get("licenses", [])),
                  skus=await sku_map(g), fields=PROFILE_FIELDS,
                  expected=(lambda st: st["expected_values"] if st["enabled"] else {})(
                      db.get_data_check_settings(pk, DEFAULT_REQUIRED)),
                  usage_location=onboarding.get("usageLocation") or org.get("countryLetterCode") or "US")


@router.post("/users/new")
async def user_create(request: Request, pk: int, user=Depends(auth.current_user)):
    tenant = connected_tenant(pk, user)
    form = await request.form()
    g = GraphClient(tenant["tenant_id"])
    alias = form["alias"].strip().lower()
    upn = f"{alias}@{form['domain']}"
    password = generate_password()
    body = {
        "accountEnabled": True,
        "displayName": form["displayName"].strip(),
        "mailNickname": alias,
        "userPrincipalName": upn,
        "usageLocation": form.get("usageLocation", "US").strip().upper(),
        "passwordProfile": {"password": password, "forceChangePasswordNextSignIn": True},
    }
    body.update({k: v for k, v in to_graph_patch(dict(form), {}).items() if v not in (None, [])})
    try:
        created = await g.request("POST", "/users", json=body)
    except GraphError as e:
        db.audit(user["upn"], "user.create", "failed", tenant=tenant["domain"], target=upn, detail=e.message)
        flash(request, f"Could not create {upn}: {e.message}", "error")
        return RedirectResponse(f"/tenants/{pk}/users/new", status_code=303)
    db.audit(user["upn"], "user.create", "ok", tenant=tenant["domain"], target=upn)

    license_ids = form.getlist("licenses")
    license_error, pending = None, []
    if license_ids:
        skus = await sku_map(g)
        pending = [i for i in license_ids if i in skus and skus[i]["used"] >= skus[i]["total"]]
        ready = [i for i in license_ids if i not in pending]
        if ready:
            license_error = await assign_licenses(g, tenant, user, created["id"], upn, ready)
        pending_info = [{"id": i, "name": skus[i]["name"]} for i in pending]
    else:
        pending_info = []

    group_results = []
    group_ids = form.getlist("groups")
    if group_ids:
        all_groups = {x["id"]: x for x in await tenant_groups(g)}
        chosen = [all_groups[i] for i in group_ids if i in all_groups]
        group_results = await add_to_groups(tenant, g, created["id"], upn, chosen)
        failed = [r for r in group_results if not r["ok"]]
        db.audit(user["upn"], "user.groups_add", "ok" if not failed else "partial", tenant=tenant["domain"],
                 target=upn, detail=", ".join(r["name"] + ("" if r["ok"] else " (failed)") for r in group_results))
    retry_groups = [gid for gid in group_ids if gid in all_groups and all_groups[gid]["displayName"] in
                    {r["name"] for r in group_results if not r["ok"]}] if group_ids else []

    return render(request, "user_password.html", user=user, tenant=tenant, target=created, password=password,
                  heading="User created", license_error=license_error, pending=pending_info,
                  buy_url=BUY_URL, group_results=group_results, retry_groups=retry_groups)


# ---------- detail ----------

@router.get("/users/{uid}")
async def user_page(request: Request, pk: int, uid: str, user=Depends(auth.current_user)):
    tenant = connected_tenant(pk, user)
    g = GraphClient(tenant["tenant_id"])
    try:
        target = await get_user(g, uid)
    except GraphError as e:
        flash(request, f"Could not load user: {e.message}", "error")
        return RedirectResponse(f"/tenants/{pk}/users", status_code=303)
    skus = await sku_map(g)
    by_group = {s["skuId"] for s in target.get("licenseAssignmentStates", []) if s.get("assignedByGroup")}
    direct = {s["skuId"] for s in target.get("licenseAssignmentStates", []) if not s.get("assignedByGroup")}
    settings = db.get_data_check_settings(pk, DEFAULT_REQUIRED)
    reason = await protection_reason(tenant, target["id"], target["userPrincipalName"])
    try:
        member_of = await g.get_all(f"/users/{uid}/memberOf/microsoft.graph.group",
                                    params={"$select": "id,displayName,groupTypes,mailEnabled,membershipRule,onPremisesSyncEnabled,mail"})
        for m in member_of:
            m["kind"] = group_kind(m)
            m["kind_label"] = KIND_LABEL[m["kind"]]
        member_of.sort(key=lambda x: (x.get("displayName") or "").lower())
        mine = {m["id"] for m in member_of}
        addable = [x for x in await tenant_groups(g) if x["kind"] != "readonly" and x["id"] not in mine]
    except GraphError:
        member_of, addable = None, []
    return render(
        request, "user.html", tenant=tenant, target=target, skus=skus,
        protected_reason=reason, can_edit=user["is_admin"] or not reason,
        member_of=member_of, addable_groups=addable,
        assigned_direct=direct, assigned_group=by_group,
        fields=PROFILE_FIELDS, value=field_value,
        buy_url=BUY_URL,
        missing=missing_fields(target, settings["required_fields"]) if settings["enabled"] else [],
        wrong=wrong_values(target, settings["expected_values"]) if settings["enabled"] else [],
        expected=settings["expected_values"] if settings["enabled"] else {},
        labels=FIELD_LABELS,
        od_job=onedrive.job(pk, uid), od_target=onedrive.archive_target(pk),
    )


@router.post("/users/{uid}/profile")
async def user_profile(request: Request, pk: int, uid: str, user=Depends(auth.current_user)):
    tenant = connected_tenant(pk, user)
    g = GraphClient(tenant["tenant_id"])
    if (denied := await guard(request, tenant, user, g, uid, "user.update")):
        return denied
    current = await get_user(g, uid)
    form = dict(await request.form())
    patch = to_graph_patch(form, current)
    if form.get("displayName", "").strip() and form["displayName"].strip() != current.get("displayName"):
        patch["displayName"] = form["displayName"].strip()
    if form.get("usageLocation", "").strip().upper() not in ("", current.get("usageLocation") or ""):
        patch["usageLocation"] = form["usageLocation"].strip().upper()
    if not patch:
        flash(request, "Nothing changed.")
        return back_to_user(pk, uid)
    await run_action(request, tenant, user["upn"], "user.update", current["userPrincipalName"],
                     g.request("PATCH", f"/users/{uid}", json=patch),
                     f"Updated {', '.join(FIELD_LABELS.get(k, k) for k in patch)}.")
    return back_to_user(pk, uid, form.get("next", ""))


# ---------- actions ----------

@router.post("/users/{uid}/reset-password")
async def user_reset_password(request: Request, pk: int, uid: str, user=Depends(auth.recent_auth)):
    tenant = connected_tenant(pk, user)
    g = GraphClient(tenant["tenant_id"])
    if (denied := await guard(request, tenant, user, g, uid, "user.reset_password")):
        return denied
    target = await g.get(f"/users/{uid}", params={"$select": "id,displayName,userPrincipalName"})
    form = await request.form()
    password = generate_password()
    try:
        await g.request("PATCH", f"/users/{uid}", json={"passwordProfile": {
            "password": password,
            "forceChangePasswordNextSignIn": form.get("force_change") == "on",
        }})
    except GraphError as e:
        db.audit(user["upn"], "user.reset_password", "failed", tenant=tenant["domain"],
                 target=target["userPrincipalName"], detail=e.message)
        hint = (" Make sure the M365 Portal app has the User Administrator role in this tenant."
                if e.status == 403 else "")
        flash(request, f"Password reset failed: {e.message}{hint}", "error")
        return back_to_user(pk, uid)
    db.audit(user["upn"], "user.reset_password", "ok", tenant=tenant["domain"], target=target["userPrincipalName"])
    if form.get("revoke") == "on":
        await run_action(request, tenant, user["upn"], "user.revoke_sessions", target["userPrincipalName"],
                         g.request("POST", f"/users/{uid}/revokeSignInSessions"),
                         "Signed the user out of all sessions.")
    return render(request, "user_password.html", user=user, tenant=tenant, target=target, password=password,
                  heading="Password reset", license_error=None, pending=[], buy_url=BUY_URL,
                  group_results=[], retry_groups=[])


@router.post("/users/{uid}/revoke")
async def user_revoke(request: Request, pk: int, uid: str, upn: str = Form(...),
                      user=Depends(auth.current_user)):
    tenant = connected_tenant(pk, user)
    g = GraphClient(tenant["tenant_id"])
    if (denied := await guard(request, tenant, user, g, uid, "user.revoke_sessions")):
        return denied
    await run_action(request, tenant, user["upn"], "user.revoke_sessions", upn,
                     g.request("POST", f"/users/{uid}/revokeSignInSessions"),
                     "Signed the user out of all sessions. It can take a few minutes to take effect everywhere.")
    return back_to_user(pk, uid)


@router.post("/users/{uid}/enabled")
async def user_enabled(request: Request, pk: int, uid: str, upn: str = Form(...), enable: str = Form(...),
                       next: str = Form(""), user=Depends(auth.current_user)):
    tenant = connected_tenant(pk, user)
    g = GraphClient(tenant["tenant_id"])
    if (denied := await guard(request, tenant, user, g, uid, "user.enable")):
        return denied
    on = enable == "1"
    ok = await run_action(request, tenant, user["upn"], "user.enable" if on else "user.disable", upn,
                          g.request("PATCH", f"/users/{uid}", json={"accountEnabled": on}),
                          "Sign-in enabled." if on else "Sign-in blocked.")
    if ok and not on:  # blocking sign-in should also kick existing sessions
        await run_action(request, tenant, user["upn"], "user.revoke_sessions", upn,
                         g.request("POST", f"/users/{uid}/revokeSignInSessions"),
                         "Signed the user out of all sessions.")
    return back_to_user(pk, uid, next)


@router.post("/users/{uid}/remove-licenses")
async def user_remove_licenses(request: Request, pk: int, uid: str, next: str = Form(""),
                               user=Depends(auth.current_user)):
    tenant = connected_tenant(pk, user)
    g = GraphClient(tenant["tenant_id"])
    if (denied := await guard(request, tenant, user, g, uid, "user.license")):
        return denied
    target = await get_user(g, uid)
    direct = [s["skuId"] for s in target.get("licenseAssignmentStates", []) if not s.get("assignedByGroup")]
    if not direct:
        flash(request, f"{target['userPrincipalName']} has no directly assigned licenses to remove.")
    else:
        await run_action(request, tenant, user["upn"], "user.license", target["userPrincipalName"],
                         g.request("POST", f"/users/{uid}/assignLicense",
                                   json={"addLicenses": [], "removeLicenses": direct}),
                         f"Removed {len(direct)} license(s) from {target['userPrincipalName']}.")
    return back_to_user(pk, uid, next)


@router.post("/users/{uid}/delete")
async def user_delete(request: Request, pk: int, uid: str, upn: str = Form(...), confirm: str = Form(""),
                      user=Depends(auth.recent_auth)):
    tenant = connected_tenant(pk, user)
    g = GraphClient(tenant["tenant_id"])
    # confirm against the account Microsoft says this is, not the name the browser sent
    upn = (await g.get(f"/users/{uid}", params={"$select": "userPrincipalName"}))["userPrincipalName"]
    if confirm.strip().lower() != upn.lower():
        flash(request, "Type the user's sign-in name exactly to confirm deletion.", "error")
        return back_to_user(pk, uid)
    if (denied := await guard(request, tenant, user, g, uid, "user.delete")):
        return denied
    ok = await run_action(request, tenant, user["upn"], "user.delete", upn,
                          g.request("DELETE", f"/users/{uid}"),
                          f"Deleted {upn}. It can be restored from Deleted users in Entra for 30 days.")
    return RedirectResponse(f"/tenants/{pk}/users" if ok else f"/tenants/{pk}/users/{uid}", status_code=303)


@router.post("/users/{uid}/retry-licenses")
async def user_retry_licenses(request: Request, pk: int, uid: str, upn: str = Form(...),
                              user=Depends(auth.current_user)):
    tenant = connected_tenant(pk, user)
    g = GraphClient(tenant["tenant_id"])
    if (denied := await guard(request, tenant, user, g, uid, "user.license")):
        return denied
    form = await request.form()
    wanted = form.getlist("licenses")
    skus = await sku_map(g)
    still_short = [i for i in wanted if i in skus and skus[i]["used"] >= skus[i]["total"]]
    if still_short:
        target = {"id": uid, "userPrincipalName": upn, "displayName": form.get("displayName", upn)}
        flash(request, "No free seats yet. Microsoft can take a few minutes to show newly bought licenses.", "error")
        return render(request, "license_pending.html", user=user, tenant=tenant, target=target,
                      pending=[{"id": i, "name": skus[i]["name"]} for i in wanted if i in skus],
                      buy_url=BUY_URL)
    error = await assign_licenses(g, tenant, user, uid, upn, wanted)
    if error:
        flash(request, f"License change failed: {error}", "error")
    else:
        flash(request, "Licenses assigned: " + ", ".join(skus.get(i, {}).get("name", i) for i in wanted), "ok")
    return back_to_user(pk, uid)


@router.post("/users/{uid}/licenses")
async def user_licenses(request: Request, pk: int, uid: str, user=Depends(auth.current_user)):
    tenant = connected_tenant(pk, user)
    g = GraphClient(tenant["tenant_id"])
    if (denied := await guard(request, tenant, user, g, uid, "user.license")):
        return denied
    target = await get_user(g, uid)
    form = await request.form()
    wanted = set(form.getlist("licenses"))
    direct = {s["skuId"] for s in target.get("licenseAssignmentStates", []) if not s.get("assignedByGroup")}
    add, remove = wanted - direct, direct - wanted
    if not add and not remove:
        flash(request, "No license changes.")
        return back_to_user(pk, uid)
    if add and not target.get("usageLocation"):
        loc = (form.get("usageLocation") or "US").upper()
        await g.request("PATCH", f"/users/{uid}", json={"usageLocation": loc})
    skus = await sku_map(g)
    short = [i for i in add if i in skus and skus[i]["used"] >= skus[i]["total"]]
    if short:
        if remove:  # do the removals now; the additions wait for seats
            await run_action(request, tenant, user["upn"], "user.license", target["userPrincipalName"],
                             g.request("POST", f"/users/{uid}/assignLicense",
                                       json={"addLicenses": [], "removeLicenses": list(remove)}),
                             "Removed licenses.")
        ready = [i for i in add if i not in short]
        if ready:
            err = await assign_licenses(g, tenant, user, uid, target["userPrincipalName"], ready)
            flash(request, f"License change failed: {err}" if err else "Assigned the licenses that had free seats.",
                  "error" if err else "ok")
        return render(request, "license_pending.html", user=user, tenant=tenant, target=target,
                      pending=[{"id": i, "name": skus[i]["name"]} for i in short], buy_url=BUY_URL)
    names = lambda ids: ", ".join(skus.get(i, {}).get("name", i) for i in ids)
    summary = "; ".join(filter(None, [add and f"added {names(add)}", remove and f"removed {names(remove)}"]))
    await run_action(request, tenant, user["upn"], "user.license", target["userPrincipalName"],
                     g.request("POST", f"/users/{uid}/assignLicense", json={
                         "addLicenses": [{"skuId": s, "disabledPlans": []} for s in add],
                         "removeLicenses": list(remove),
                     }),
                     f"Licenses updated: {summary}.")
    return back_to_user(pk, uid)


# ---------- data check (CodeTwo) ----------

@router.get("/data-check")
async def data_check(request: Request, pk: int, user=Depends(auth.current_user)):
    tenant = connected_tenant(pk, user)
    settings = db.get_data_check_settings(pk, DEFAULT_REQUIRED)
    if not settings["enabled"]:
        flash(request, "User data check is turned off for this tenant. Turn it on in Settings.")
        return RedirectResponse(f"/tenants/{pk}/settings", status_code=303)
    g = GraphClient(tenant["tenant_id"])
    try:
        users = await list_users(g)
    except GraphError as e:
        return render(request, "data_check.html", tenant=tenant, rows=[], error=e.message,
                      settings=settings, fields=PROFILE_FIELDS, labels=FIELD_LABELS, checked=0)
    users = [u for u in users if u.get("userType") == "Member" and u.get("accountEnabled")]
    if settings["licensed_only"]:
        users = [u for u in users if u.get("assignedLicenses")]
    skipped = data_check_skips(pk)
    skipped_users = sorted((u for u in users if u["id"] in skipped), key=lambda u: (u.get("displayName") or "").lower())
    users = [u for u in users if u["id"] not in skipped]
    rows = []
    expected = settings["expected_values"]
    for u in users:
        miss = missing_fields(u, settings["required_fields"])
        wrong = wrong_values(u, expected)
        if miss or wrong:
            rows.append({"user": u, "missing": miss, "wrong": wrong})
    rows.sort(key=lambda r: (-len(r["missing"]) - len(r["wrong"]), (r["user"].get("displayName") or "").lower()))
    return render(request, "data_check.html", tenant=tenant, rows=rows, settings=settings, expected=expected,
                  fields=PROFILE_FIELDS, labels=FIELD_LABELS, checked=len(users), value=field_value,
                  skipped_users=skipped_users, user=user)


def data_check_skips(pk: int) -> dict:
    """Users left out of the data check for this tenant: {user id: UPN}."""
    try:
        return json.loads(db.kv_get(f"datacheck:skip:{pk}") or "{}")
    except ValueError:
        return {}


@router.post("/data-check/skip")
async def data_check_skip(request: Request, pk: int, uid: str = Form(...), upn: str = Form(""),
                          skip: str = Form("1"), user=Depends(auth.require_admin)):
    tenant = db.get_tenant(pk)
    skips = data_check_skips(pk)
    if skip == "1":
        skips[uid] = upn[:256]
    else:
        skips.pop(uid, None)
    db.kv_set(f"datacheck:skip:{pk}", json.dumps(skips))
    db.audit(user["upn"], "datacheck.skip" if skip == "1" else "datacheck.unskip", "ok",
             tenant=tenant["domain"], target=upn or uid)
    flash(request, f"{upn or 'User'} {'is no longer checked' if skip == '1' else 'is checked again'}.", "ok")
    return RedirectResponse(f"/tenants/{pk}/data-check", status_code=303)


# ---------- tenant settings ----------

@router.get("/settings")
async def tenant_settings(request: Request, pk: int, user=Depends(auth.require_admin)):
    tenant = db.get_tenant(pk)
    onboarding, ob_groups, ob_skus, ob_domains = db.get_onboarding(pk), [], {}, []
    if tenant["tenant_id"]:
        g = GraphClient(tenant["tenant_id"])
        try:
            ob_groups = [x for x in await tenant_groups(g) if x["kind"] != "readonly"]
            ob_skus = await sku_map(g)
            org = (await g.get("/organization"))["value"][0]
            ob_domains = sorted(d["name"] for d in org.get("verifiedDomains", []))
        except GraphError:
            pass
    pax8_companies, pax8_error = [], None
    from . import pax8
    if pax8.configured():
        try:
            pax8_companies = await pax8.companies()
        except pax8.Pax8Error as e:
            pax8_error = str(e)
    suggested = next((c["id"] for c in pax8_companies if (c.get("name") or "").lower() == tenant["name"].lower()), "")
    admins = await admin_accounts(tenant["tenant_id"]) if tenant["tenant_id"] else {"admins": [], "eligible_checked": False, "error": None}
    from .emailsec_base import PROVIDERS, module, public_config
    es_forms = [(k, v, module(k).FIELDS, module(k).HELP) for k, v in PROVIDERS.items()]
    return render(request, "tenant_settings.html", cfg=public_config(pk), providers=PROVIDERS, emailsec_forms=es_forms, tenant=tenant, protected=db.list_protected(pk), admins=admins, od_target=onedrive.archive_target(pk),
                  pax8_companies=pax8_companies, pax8_error=pax8_error, pax8_configured=pax8.configured(),
                  pax8_selected=tenant["pax8_company_id"] or suggested,
                  onboarding=onboarding, ob_groups=ob_groups, ob_skus=ob_skus, ob_domains=ob_domains,
                  ob_group_ids={x["id"] for x in onboarding.get("groups", [])},
                  settings=db.get_data_check_settings(pk, DEFAULT_REQUIRED),
                  fields=PROFILE_FIELDS)


@router.post("/settings")
async def tenant_settings_save(request: Request, pk: int, user=Depends(auth.require_admin)):
    tenant = db.get_tenant(pk)
    form = await request.form()
    enabled = form.get("data_check_enabled") == "on"
    required = [f for f, _ in PROFILE_FIELDS if f in form.getlist("required")]
    expected = {f: form.get(f"expected_{f}", "").strip() for f, _ in PROFILE_FIELDS
                if form.get(f"expected_{f}", "").strip()}
    db.set_data_check_settings(pk, enabled, required, form.get("licensed_only") == "on", expected)
    if form.get("billing") in ("csp", "direct"):
        db.set_billing(pk, form["billing"])
    db.set_admin_only(pk, form.get("admin_only") == "on")
    db.audit(user["upn"], "tenant.settings", "ok", tenant=tenant["domain"],
             detail=f"admin_only {form.get('admin_only') == 'on'}; billing {form.get('billing')}; data check {'on' if enabled else 'off'}: required {','.join(required)};"
                    f" expected {expected}")
    flash(request, "Settings saved.", "ok")
    return RedirectResponse(f"/tenants/{pk}/settings", status_code=303)


@router.post("/protected")
async def protected_add(request: Request, pk: int, upn: str = Form(...), note: str = Form(""),
                        user=Depends(auth.require_admin)):
    tenant = db.get_tenant(pk)
    db.add_protected(pk, upn, note)
    db.audit(user["upn"], "tenant.protect", "ok", tenant=tenant["domain"], target=upn.lower(), detail=note)
    flash(request, f"{upn} is now protected from technicians.", "ok")
    return RedirectResponse(f"/tenants/{pk}/settings", status_code=303)


@router.post("/protected/remove")
async def protected_remove(request: Request, pk: int, upn: str = Form(...), user=Depends(auth.require_admin)):
    tenant = db.get_tenant(pk)
    db.remove_protected(pk, upn)
    db.audit(user["upn"], "tenant.unprotect", "ok", tenant=tenant["domain"], target=upn)
    flash(request, f"{upn} removed from the protected list.", "ok")
    return RedirectResponse(f"/tenants/{pk}/settings", status_code=303)


@router.post("/onboarding")
async def onboarding_save(request: Request, pk: int, user=Depends(auth.require_admin)):
    tenant = db.get_tenant(pk)
    form = await request.form()
    g = GraphClient(tenant["tenant_id"])
    all_groups = {x["id"]: x for x in await tenant_groups(g)}
    data = {
        "domain": form.get("domain", ""),
        "usageLocation": (form.get("usageLocation") or "").strip().upper()[:2],
        "licenses": form.getlist("licenses"),
        "groups": [{"id": i, "name": all_groups[i]["displayName"]} for i in form.getlist("groups") if i in all_groups],
    }
    db.set_onboarding(pk, data)
    db.audit(user["upn"], "tenant.onboarding", "ok", tenant=tenant["domain"],
             detail=f"groups: {', '.join(x['name'] for x in data['groups'])}; licenses: {len(data['licenses'])}")
    flash(request, "New user defaults saved.", "ok")
    return RedirectResponse(f"/tenants/{pk}/settings#onboarding", status_code=303)


# ---------- group membership on the user page ----------

@router.post("/users/{uid}/groups/add")
async def user_groups_add(request: Request, pk: int, uid: str, user=Depends(auth.current_user)):
    tenant = connected_tenant(pk, user)
    g = GraphClient(tenant["tenant_id"])
    if (denied := await guard(request, tenant, user, g, uid, "user.groups_add")):
        return denied
    form = await request.form()
    target = await g.get(f"/users/{uid}", params={"$select": "userPrincipalName"})
    all_groups = {x["id"]: x for x in await tenant_groups(g)}
    chosen = [all_groups[i] for i in form.getlist("groups") if i in all_groups]
    if not user["is_admin"]:
        ca, locked = await ca_group_ids(g), []
        locked = [x["displayName"] for x in chosen if x["id"] in ca or x.get("isAssignableToRole")]
        chosen = [x for x in chosen if x["id"] not in ca and not x.get("isAssignableToRole")]
        if locked:
            db.audit(user["upn"], "user.groups_add", "denied", tenant=tenant["domain"],
                     target=target["userPrincipalName"], detail=f"admin-only groups: {', '.join(locked)}")
            flash(request, "Only an admin can add people to " + ", ".join(locked) +
                  " (used by Conditional Access or can hold admin roles).", "error")
    if not chosen:
        flash(request, "Pick at least one group.")
        return back_to_user(pk, uid)
    results = await add_to_groups(tenant, g, uid, target["userPrincipalName"], chosen)
    ok = [r["name"] for r in results if r["ok"]]
    bad = [f"{r['name']} ({r['detail']})" for r in results if not r["ok"]]
    db.audit(user["upn"], "user.groups_add", "ok" if not bad else "partial", tenant=tenant["domain"],
             target=target["userPrincipalName"], detail=f"added: {', '.join(ok)}; failed: {'; '.join(bad)}")
    if ok:
        flash(request, "Added to " + ", ".join(ok) + ".", "ok")
    if bad:
        flash(request, "Couldn't add to " + "; ".join(bad) + ". New mailboxes can take a few minutes to "
              "appear in Exchange; try again shortly.", "error")
    return back_to_user(pk, uid, form.get("next", ""))


@router.post("/users/{uid}/groups/remove")
async def user_groups_remove(request: Request, pk: int, uid: str, group_id: str = Form(...),
                             user=Depends(auth.current_user)):
    tenant = connected_tenant(pk, user)
    g = GraphClient(tenant["tenant_id"])
    if (denied := await guard(request, tenant, user, g, uid, "user.groups_remove")):
        return denied
    target = await g.get(f"/users/{uid}", params={"$select": "userPrincipalName"})
    grp = await g.get(f"/groups/{group_id}", params={"$select": "id,displayName,groupTypes,mailEnabled,membershipRule,onPremisesSyncEnabled,mail,isAssignableToRole"})
    k = group_kind(grp)
    upn = target["userPrincipalName"]
    if not user["is_admin"] and (grp.get("isAssignableToRole") or group_id in await ca_group_ids(g)):
        db.audit(user["upn"], "user.groups_remove", "denied", tenant=tenant["domain"], target=upn,
                 detail=f"{grp['displayName']}: admin-only group")
        flash(request, f"Only an admin can remove people from {grp['displayName']} (used by Conditional Access or "
                       "can hold admin roles).", "error")
        return back_to_user(pk, uid)
    try:
        if k == "readonly":
            raise GraphError(400, "Dynamic or synced group; membership is managed elsewhere")
        if k == "distribution":
            await exo.run(tenant["tenant_id"], "removeFromDistributionGroup", identity=upn, group=grp.get("mail") or group_id)
        else:
            await g.request("DELETE", f"/groups/{group_id}/members/{uid}/$ref")
    except (GraphError, exo.ExoError) as e:
        msg = getattr(e, "message", str(e))
        db.audit(user["upn"], "user.groups_remove", "failed", tenant=tenant["domain"], target=upn,
                 detail=f"{grp['displayName']}: {msg}")
        flash(request, f"Couldn't remove from {grp['displayName']}: {msg}", "error")
        return back_to_user(pk, uid)
    db.audit(user["upn"], "user.groups_remove", "ok", tenant=tenant["domain"], target=upn, detail=grp["displayName"])
    flash(request, f"Removed from {grp['displayName']}.", "ok")
    return back_to_user(pk, uid)
