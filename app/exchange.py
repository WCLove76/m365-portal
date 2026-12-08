"""Step 3: Exchange tasks (message trace, mailbox type)."""
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse

from . import auth, db, exo
from .graph import GraphClient, GraphError
from .protection import guard, protected_ids, protection_reason
from .web import connected_tenant, flash, render, templates

router = APIRouter(prefix="/tenants/{pk}")

RANGES = [("1", "Last hour"), ("6", "Last 6 hours"), ("24", "Last 24 hours"), ("48", "Last 2 days"),
          ("168", "Last 7 days"), ("240", "Last 10 days")]
STATUSES = ["", "Delivered", "Failed", "Pending", "Quarantined", "FilteredAsSpam", "Expanded", "GettingStatus"]
SHARED_LIMIT_BYTES = 50 * 1024**3  # shared mailboxes over 50 GB need a license


# ---------- message trace ----------

@router.get("/message-trace")
async def message_trace(request: Request, pk: int, sender: str = "", recipient: str = "", subject: str = "",
                        status: str = "", hours: str = "48", run: str = "", user=Depends(auth.current_user)):
    tenant = connected_tenant(pk, user)
    ctx = dict(tenant=tenant, sender=sender, recipient=recipient, subject=subject, status=status,
               hours=hours, ranges=RANGES, statuses=STATUSES, rows=None, error=None)
    if run:
        end = datetime.now(timezone.utc)
        start = end - timedelta(hours=min(int(hours or 48), 240))
        try:
            rows = await exo.run(tenant["tenant_id"], "messageTrace", start=start.isoformat(), end=end.isoformat(),
                                 sender=sender.strip(), recipient=recipient.strip(), subject=subject.strip(),
                                 status=status, resultSize=1000)
            ctx["rows"] = sorted(rows or [], key=lambda r: r["received"], reverse=True)
            db.audit(user["upn"], "exchange.message_trace", "ok", tenant=tenant["domain"],
                     detail=f"sender={sender} recipient={recipient} subject={subject} hours={hours}")
        except exo.ExoError as e:
            ctx["error"] = str(e)
    return render(request, "message_trace.html", **ctx)


@router.get("/message-trace/detail")
async def message_trace_detail(request: Request, pk: int, traceId: str, recipient: str, sender: str = "",
                               subject: str = "", user=Depends(auth.current_user)):
    tenant = connected_tenant(pk, user)
    rows, error = None, None
    try:
        rows = await exo.run(tenant["tenant_id"], "messageTraceDetail", traceId=traceId, recipient=recipient)
    except exo.ExoError as e:
        error = str(e)
    return render(request, "message_trace_detail.html", tenant=tenant, rows=rows or [], error=error,
                  recipient=recipient, sender=sender, subject=subject)


# ---------- mailbox on the user page ----------

@router.get("/users/{uid}/mailbox", response_class=HTMLResponse)
async def mailbox_fragment(request: Request, pk: int, uid: str, user=Depends(auth.current_user)):
    tenant = connected_tenant(pk, user)
    target = await GraphClient(tenant["tenant_id"]).get(
        f"/users/{uid}", params={"$select": "id,userPrincipalName,assignedLicenses,accountEnabled"})
    mailbox, error = None, None
    try:
        mailbox = await exo.run(tenant["tenant_id"], "getMailbox", identity=target["userPrincipalName"])
    except exo.ExoError as e:
        error = str(e)
    can_edit = user["is_admin"] or not await protection_reason(tenant, target["id"], target["userPrincipalName"])
    return templates.TemplateResponse(request, "_mailbox.html", dict(
        tenant=tenant, target=target, mailbox=mailbox, error=error, limit=SHARED_LIMIT_BYTES, can_edit=can_edit,
        cal_rights=CAL_RIGHTS))


@router.post("/users/{uid}/mailbox-type")
async def mailbox_type(request: Request, pk: int, uid: str, type: str = Form(...),
                       user=Depends(auth.current_user)):
    tenant = connected_tenant(pk, user)
    form = await request.form()
    g = GraphClient(tenant["tenant_id"])
    if (denied := await guard(request, tenant, user, g, uid, "exchange.mailbox_type")):
        return denied
    target = await g.get(f"/users/{uid}", params={"$select": "id,userPrincipalName,licenseAssignmentStates"})
    upn = target["userPrincipalName"]
    want = "Shared" if type == "Shared" else "Regular"
    try:
        before = await exo.run(tenant["tenant_id"], "getMailbox", identity=upn)
        await exo.run(tenant["tenant_id"], "setMailboxType", identity=upn, type=want)
    except exo.ExoError as e:
        db.audit(user["upn"], "exchange.mailbox_type", "failed", tenant=tenant["domain"], target=upn, detail=str(e))
        flash(request, f"Mailbox conversion failed: {e}", "error")
        return RedirectResponse(f"/tenants/{pk}/users/{uid}", status_code=303)
    db.audit(user["upn"], "exchange.mailbox_type", "ok", tenant=tenant["domain"], target=upn, detail=want)
    flash(request, f"Mailbox converted to {'shared' if want == 'Shared' else 'a regular user mailbox'}.", "ok")

    if want == "Shared" and form.get("block_signin") == "on":
        try:
            await g.request("PATCH", f"/users/{uid}", json={"accountEnabled": False})
            await g.request("POST", f"/users/{uid}/revokeSignInSessions")
            db.audit(user["upn"], "user.disable", "ok", tenant=tenant["domain"], target=upn, detail="with shared conversion")
            flash(request, "Sign-in blocked and sessions revoked.", "ok")
        except GraphError as e:
            flash(request, f"Block sign-in failed: {e.message}", "error")

    if want == "Shared" and form.get("remove_licenses") == "on":
        too_big = (before or {}).get("sizeBytes") and before["sizeBytes"] > SHARED_LIMIT_BYTES
        on_hold = (before or {}).get("litigationHold")
        direct = [s["skuId"] for s in target.get("licenseAssignmentStates", []) if not s.get("assignedByGroup")]
        if too_big or on_hold:
            flash(request, "Licenses kept: shared mailboxes over 50 GB or on litigation hold still need an "
                           "Exchange license.", "error")
        elif direct:
            try:
                await g.request("POST", f"/users/{uid}/assignLicense",
                                json={"addLicenses": [], "removeLicenses": direct})
                db.audit(user["upn"], "user.license", "ok", tenant=tenant["domain"], target=upn,
                         detail=f"removed {len(direct)} after shared conversion")
                flash(request, f"Removed {len(direct)} license(s). They're free for someone else now.", "ok")
            except GraphError as e:
                flash(request, f"License removal failed: {e.message}", "error")
    return RedirectResponse(f"/tenants/{pk}/users/{uid}", status_code=303)


RIGHT_LABELS = {"FullAccess": "Full Access", "SendAs": "Send As", "SendOnBehalf": "Send on Behalf"}


@router.post("/users/{uid}/mailbox-permission")
async def mailbox_permission(request: Request, pk: int, uid: str, right: str = Form(...), op: str = Form(...),
                             who: str = Form(...), automap: str = Form(""), user=Depends(auth.current_user)):
    tenant = connected_tenant(pk, user)
    g = GraphClient(tenant["tenant_id"])
    if (denied := await guard(request, tenant, user, g, uid, "exchange.permission")):
        return denied
    if right not in RIGHT_LABELS or op not in ("add", "remove") or not who.strip():
        flash(request, "Pick a permission and a person.", "error")
        return RedirectResponse(f"/tenants/{pk}/users/{uid}", status_code=303)
    target = await g.get(f"/users/{uid}", params={"$select": "userPrincipalName"})
    upn, who = target["userPrincipalName"], who.strip()
    label = RIGHT_LABELS[right]
    try:
        await exo.run(tenant["tenant_id"], "setPermission", identity=upn, user=who, right=right, op=op,
                      automap=automap == "on")
    except exo.ExoError as e:
        db.audit(user["upn"], "exchange.permission", "failed", tenant=tenant["domain"], target=upn,
                 detail=f"{op} {label} for {who}: {e}")
        flash(request, f"Couldn't {op} {label} for {who}: {e}", "error")
        return RedirectResponse(f"/tenants/{pk}/users/{uid}#mailbox", status_code=303)
    db.audit(user["upn"], "exchange.permission", "ok", tenant=tenant["domain"], target=upn, detail=f"{op} {label} for {who}")
    flash(request, f"{label} {'granted to' if op == 'add' else 'removed from'} {who}. "
                   "Outlook can take up to an hour to show the change.", "ok")
    return RedirectResponse(f"/tenants/{pk}/users/{uid}#mailbox", status_code=303)


# ---------- out of office and calendar sharing ----------

CAL_RIGHTS = {"AvailabilityOnly": "Free/busy only", "LimitedDetails": "Free/busy + subject and location",
              "Reviewer": "Can view all details", "Editor": "Can view and edit", "None": "No access"}


def _local_to_utc(value: str) -> str:
    """'2026-12-24T17:00' typed in the portal's time zone -> UTC ISO string."""
    from datetime import datetime
    from zoneinfo import ZoneInfo
    from .config import get_settings
    d = datetime.fromisoformat(value).replace(tzinfo=ZoneInfo(get_settings().tz))
    return d.astimezone(ZoneInfo("UTC")).isoformat()


@router.post("/users/{uid}/auto-reply")
async def auto_reply(request: Request, pk: int, uid: str, state: str = Form(...), internal: str = Form(""),
                     external: str = Form(""), audience: str = Form("All"), start: str = Form(""), end: str = Form(""),
                     user=Depends(auth.current_user)):
    tenant = connected_tenant(pk, user)
    g = GraphClient(tenant["tenant_id"])
    if (denied := await guard(request, tenant, user, g, uid, "exchange.auto_reply")):
        return denied
    target = await g.get(f"/users/{uid}", params={"$select": "userPrincipalName"})
    upn = target["userPrincipalName"]
    if state not in ("Enabled", "Disabled", "Scheduled") or audience not in ("All", "Known", "None"):
        flash(request, "Pick a valid option.", "error")
        return RedirectResponse(f"/tenants/{pk}/users/{uid}#mailbox", status_code=303)
    args = dict(identity=upn, state=state, internal=internal.strip(), external=(external.strip() or internal.strip()),
                audience=audience)
    if state == "Scheduled":
        try:
            args.update(start=_local_to_utc(start), end=_local_to_utc(end))
        except ValueError:
            flash(request, "Enter a start and end time for a scheduled reply.", "error")
            return RedirectResponse(f"/tenants/{pk}/users/{uid}#mailbox", status_code=303)
    try:
        await exo.run(tenant["tenant_id"], "setAutoReply", **args)
    except exo.ExoError as e:
        db.audit(user["upn"], "exchange.auto_reply", "failed", tenant=tenant["domain"], target=upn, detail=str(e))
        flash(request, f"Couldn't set the automatic reply: {e}", "error")
        return RedirectResponse(f"/tenants/{pk}/users/{uid}#mailbox", status_code=303)
    db.audit(user["upn"], "exchange.auto_reply", "ok", tenant=tenant["domain"], target=upn, detail=state)
    flash(request, {"Disabled": "Automatic reply turned off.", "Enabled": "Automatic reply turned on.",
                    "Scheduled": "Automatic reply scheduled."}[state], "ok")
    return RedirectResponse(f"/tenants/{pk}/users/{uid}#mailbox", status_code=303)


@router.post("/users/{uid}/calendar-permission")
async def calendar_permission(request: Request, pk: int, uid: str, who: str = Form(...), rights: str = Form("Reviewer"),
                              op: str = Form("add"), user=Depends(auth.current_user)):
    tenant = connected_tenant(pk, user)
    g = GraphClient(tenant["tenant_id"])
    if (denied := await guard(request, tenant, user, g, uid, "exchange.calendar")):
        return denied
    who = who.strip()
    if rights not in CAL_RIGHTS or op not in ("add", "remove") or not who:
        flash(request, "Pick a person and a permission.", "error")
        return RedirectResponse(f"/tenants/{pk}/users/{uid}#mailbox", status_code=303)
    target = await g.get(f"/users/{uid}", params={"$select": "userPrincipalName"})
    upn = target["userPrincipalName"]
    try:
        await exo.run(tenant["tenant_id"], "setCalendarPermission", identity=upn, user=who, rights=rights, op=op)
    except exo.ExoError as e:
        db.audit(user["upn"], "exchange.calendar", "failed", tenant=tenant["domain"], target=upn, detail=f"{op} {who} {rights}: {e}")
        flash(request, f"Couldn't change calendar sharing: {e}", "error")
        return RedirectResponse(f"/tenants/{pk}/users/{uid}#mailbox", status_code=303)
    db.audit(user["upn"], "exchange.calendar", "ok", tenant=tenant["domain"], target=upn, detail=f"{op} {who} {rights}")
    flash(request, f"Calendar access for {who} {'removed' if op == 'remove' else 'set to ' + CAL_RIGHTS[rights]}.", "ok")
    return RedirectResponse(f"/tenants/{pk}/users/{uid}#mailbox", status_code=303)
