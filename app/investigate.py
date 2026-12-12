"""Compromise triage and MFA reset for a single user."""
import asyncio

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse

from . import auth, db, exo
from .graph import GraphClient, GraphError
from .protection import guard, protection_reason
from .web import connected_tenant, flash, render, templates

router = APIRouter(prefix="/tenants/{pk}/users/{uid}")

# Graph @odata.type -> (friendly name, endpoint segment for delete). Password can't be removed.
METHOD_TYPES = {
    "#microsoft.graph.microsoftAuthenticatorAuthenticationMethod": ("Microsoft Authenticator", "microsoftAuthenticatorMethods"),
    "#microsoft.graph.phoneAuthenticationMethod": ("Phone (SMS/call)", "phoneMethods"),
    "#microsoft.graph.softwareOathAuthenticationMethod": ("Authenticator app code (OATH)", "softwareOathMethods"),
    "#microsoft.graph.fido2AuthenticationMethod": ("Security key / passkey (FIDO2)", "fido2Methods"),
    "#microsoft.graph.emailAuthenticationMethod": ("Email (password reset only)", "emailMethods"),
    "#microsoft.graph.windowsHelloForBusinessAuthenticationMethod": ("Windows Hello for Business", "windowsHelloForBusinessMethods"),
    "#microsoft.graph.temporaryAccessPassAuthenticationMethod": ("Temporary Access Pass", "temporaryAccessPassMethods"),
    "#microsoft.graph.platformCredentialAuthenticationMethod": ("Platform credential (Mac)", "platformCredentialMethods"),
    "#microsoft.graph.passwordAuthenticationMethod": ("Password", None),
}
SUSPICIOUS_FOLDERS = ("rss", "archive", "deleted items", "conversation history", "junk")


def describe_method(m: dict) -> dict:
    name, segment = METHOD_TYPES.get(m.get("@odata.type"), (m.get("@odata.type", "Unknown").split(".")[-1], None))
    detail = (m.get("displayName") or m.get("phoneNumber") or m.get("emailAddress") or m.get("model")
              or m.get("deviceTag") or "")
    if m.get("phoneType"):
        detail = f"{m.get('phoneType')}: {detail}"
    return {"id": m["id"], "name": name, "segment": segment, "detail": detail,
            "created": (m.get("createdDateTime") or "")[:10]}


def flag_rule(r: dict) -> list[str]:
    flags = []
    if r.get("forwardTo"):
        flags.append("forwards mail")
    if r.get("delete"):
        flags.append("deletes mail")
    if any(f in (r.get("moveTo") or "").lower() for f in SUSPICIOUS_FOLDERS):
        flags.append(f"moves mail to {r['moveTo']}")
    if r.get("markRead") and (r.get("delete") or r.get("moveTo")):
        flags.append("marks as read")
    if len((r.get("name") or "").strip(" .,;'-_")) <= 2:
        flags.append("odd name")
    return flags


async def _signins(g: GraphClient, uid: str):
    try:
        data = await g.get("/auditLogs/signIns", params={"$filter": f"userId eq '{uid}'", "$top": "50"})
        return data.get("value", []), None
    except GraphError as e:
        note = ("Needs Entra ID P1/P2 (Business Premium includes it)." if e.status == 403 and "license" in e.message.lower()
                else e.message)
        return None, note


async def _methods(g: GraphClient, uid: str):
    try:
        return [describe_method(m) for m in await g.get_all(f"/users/{uid}/authentication/methods")], None
    except GraphError as e:
        hint = " Add UserAuthenticationMethod.ReadWrite.All to the app and re-consent." if e.status == 403 else ""
        return None, e.message + hint


@router.get("/investigate")
async def investigate(request: Request, pk: int, uid: str, user=Depends(auth.recent_auth)):
    tenant = connected_tenant(pk, user)
    g = GraphClient(tenant["tenant_id"])
    target = await g.get(f"/users/{uid}", params={
        "$select": "id,displayName,userPrincipalName,accountEnabled,usageLocation,country"})
    (signins, signin_err), (methods, methods_err) = await asyncio.gather(_signins(g, target["id"]), _methods(g, target["id"]))
    home = (target.get("usageLocation") or "US").upper()
    rows = []
    for s in signins or []:
        loc = s.get("location") or {}
        status = s.get("status") or {}
        ok = status.get("errorCode") == 0
        country = loc.get("countryOrRegion") or ""
        rows.append({
            "time": s.get("createdDateTime"), "app": s.get("appDisplayName"), "ip": s.get("ipAddress"),
            "where": ", ".join(x for x in (loc.get("city"), loc.get("state"), country) if x),
            "ok": ok, "reason": "" if ok else (status.get("failureReason") or f"Error {status.get('errorCode')}"),
            "client": s.get("clientAppUsed") or "", "device": (s.get("deviceDetail") or {}).get("operatingSystem") or "",
            "foreign": bool(country) and country.upper() != home,
            "legacy": (s.get("clientAppUsed") or "") not in ("", "Browser", "Mobile Apps and Desktop clients"),
            "mfa": s.get("conditionalAccessStatus"),
        })
    reason = await protection_reason(tenant, uid, target["userPrincipalName"])
    db.audit(user["upn"], "user.investigate", "ok", tenant=tenant["domain"], target=target["userPrincipalName"])
    return render(request, "investigate.html", tenant=tenant, target=target, signins=rows, signin_err=signin_err,
                  methods=methods, methods_err=methods_err, home=home,
                  can_edit=user["is_admin"] or not reason, protected_reason=reason)


@router.get("/inbox-rules", response_class=HTMLResponse)
async def inbox_rules(request: Request, pk: int, uid: str, user=Depends(auth.current_user)):
    tenant = connected_tenant(pk, user)
    g = GraphClient(tenant["tenant_id"])
    target = await g.get(f"/users/{uid}", params={"$select": "id,userPrincipalName"})
    rules, error = None, None
    try:
        rules = await exo.run(tenant["tenant_id"], "inboxRules", identity=target["userPrincipalName"]) or []
        for r in rules:
            r["flags"] = flag_rule(r)
    except exo.ExoError as e:
        error = str(e)
    reason = await protection_reason(tenant, uid, target["userPrincipalName"])
    return templates.TemplateResponse(request, "_inbox_rules.html", dict(
        tenant=tenant, target=target, rules=rules or [], error=error, can_edit=user["is_admin"] or not reason))


@router.post("/inbox-rules/change")
async def inbox_rule_change(request: Request, pk: int, uid: str, rule: str = Form(...), op: str = Form(...),
                            user=Depends(auth.current_user)):
    tenant = connected_tenant(pk, user)
    g = GraphClient(tenant["tenant_id"])
    if (denied := await guard(request, tenant, user, g, uid, "exchange.inbox_rule")):
        return denied
    upn = (await g.get(f"/users/{uid}", params={"$select": "userPrincipalName"}))["userPrincipalName"]
    try:
        await exo.run(tenant["tenant_id"], "disableInboxRule", identity=upn, rule=rule, remove=op == "remove")
        db.audit(user["upn"], "exchange.inbox_rule", "ok", tenant=tenant["domain"], target=upn, detail=f"{op} {rule}")
        flash(request, f"Inbox rule {'removed' if op == 'remove' else 'disabled'}.", "ok")
    except exo.ExoError as e:
        db.audit(user["upn"], "exchange.inbox_rule", "failed", tenant=tenant["domain"], target=upn, detail=str(e))
        flash(request, f"Couldn't change the rule: {e}", "error")
    return RedirectResponse(f"/tenants/{pk}/users/{uid}/investigate", status_code=303)


# ---------- MFA ----------

@router.post("/mfa/remove")
async def mfa_remove(request: Request, pk: int, uid: str, user=Depends(auth.recent_auth)):
    """Remove selected MFA methods so the user re-registers (e.g. new phone)."""
    tenant = connected_tenant(pk, user)
    g = GraphClient(tenant["tenant_id"])
    if (denied := await guard(request, tenant, user, g, uid, "user.mfa_reset")):
        return denied
    form = await request.form()
    upn = (await g.get(f"/users/{uid}", params={"$select": "userPrincipalName"}))["userPrincipalName"]
    methods = {m["id"]: m for m in [describe_method(x) for x in await g.get_all(f"/users/{uid}/authentication/methods")]}
    chosen = [methods[i] for i in form.getlist("methods") if i in methods and methods[i]["segment"]]
    if not chosen:
        flash(request, "Pick at least one method to remove.")
        return RedirectResponse(f"/tenants/{pk}/users/{uid}/investigate#mfa", status_code=303)
    # Remove non-default-looking methods first; Microsoft refuses to delete the default while others remain.
    done, failed = [], []
    for attempt in range(2):
        for m in [m for m in chosen if m not in done]:
            try:
                await g.request("DELETE", f"/users/{uid}/authentication/{m['segment']}/{m['id']}")
                done.append(m)
            except GraphError as e:
                if attempt == 1:
                    failed.append(f"{m['name']} ({e.message})")
    if form.get("revoke") == "on":
        try:
            await g.request("POST", f"/users/{uid}/revokeSignInSessions")
        except GraphError:
            pass
    db.audit(user["upn"], "user.mfa_reset", "ok" if not failed else "partial", tenant=tenant["domain"], target=upn,
             detail=f"removed: {', '.join(m['name'] for m in done)}; failed: {'; '.join(failed)}")
    if done:
        flash(request, f"Removed {', '.join(m['name'] for m in done)}. They'll be asked to set up MFA again at next sign-in"
                       " (issue a Temporary Access Pass if they need help getting in).", "ok")
    if failed:
        flash(request, "Couldn't remove: " + "; ".join(failed), "error")
    return RedirectResponse(f"/tenants/{pk}/users/{uid}/investigate#mfa", status_code=303)


@router.post("/mfa/tap")
async def mfa_tap(request: Request, pk: int, uid: str, hours: int = Form(1), user=Depends(auth.recent_auth)):
    """Temporary Access Pass: a time-limited code to sign in and register a new phone."""
    tenant = connected_tenant(pk, user)
    g = GraphClient(tenant["tenant_id"])
    if (denied := await guard(request, tenant, user, g, uid, "user.mfa_tap")):
        return denied
    target = await g.get(f"/users/{uid}", params={"$select": "id,displayName,userPrincipalName"})
    try:
        tap = await g.request("POST", f"/users/{uid}/authentication/temporaryAccessPassMethods",
                              json={"lifetimeInMinutes": max(1, min(hours, 8)) * 60, "isUsableOnce": False})
    except GraphError as e:
        hint = (" Turn on Temporary Access Pass in Entra → Protection → Authentication methods → Policies."
                if "policy" in e.message.lower() or e.status == 400 else "")
        db.audit(user["upn"], "user.mfa_tap", "failed", tenant=tenant["domain"], target=target["userPrincipalName"], detail=e.message)
        flash(request, f"Couldn't create a Temporary Access Pass: {e.message}{hint}", "error")
        return RedirectResponse(f"/tenants/{pk}/users/{uid}/investigate#mfa", status_code=303)
    db.audit(user["upn"], "user.mfa_tap", "ok", tenant=tenant["domain"], target=target["userPrincipalName"],
             detail=f"{hours}h")
    return render(request, "tap.html", tenant=tenant, target=target, tap=tap)
