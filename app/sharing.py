"""External sharing (light): tenant sharing settings plus sharing events from the unified audit log.

Needs no access to file contents. Permissions (application, Microsoft Graph):
- SharePointTenantSettings.Read.All      tenant sharing settings
- AuditLogsQuery-SharePoint.Read.All     sharing events on SharePoint sites
- AuditLogsQuery-OneDrive.Read.All       sharing events in OneDrive

Audit searches are asynchronous on Microsoft's side (often 5-20 minutes). We start one, poll it in the background,
then keep the processed events in kv so the page opens instantly afterwards.
"""
import asyncio
import json
import logging
import re
import time
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import JSONResponse, RedirectResponse

from . import auth, cache, db
from .graph import GraphClient, GraphError
from .web import connected_tenant, flash, render

log = logging.getLogger(__name__)
router = APIRouter(prefix="/tenants/{pk}")

OPERATIONS = [
    "AnonymousLinkCreated", "AnonymousLinkUpdated", "AnonymousLinkUsed", "AnonymousLinkRemoved",
    "SharingInvitationCreated", "AddedToSecureLink", "SharingSet",
]
OP_LABEL = {
    "AnonymousLinkCreated": "Created an Anyone link",
    "AnonymousLinkUpdated": "Changed an Anyone link",
    "AnonymousLinkUsed": "Anyone link opened",
    "AnonymousLinkRemoved": "Removed an Anyone link",
    "SharingInvitationCreated": "Invited a guest",
    "AddedToSecureLink": "Shared with a guest",
    "SharingSet": "Gave a guest access",
}
LEVEL = {
    "externalUserAndGuestSharing": ("Anyone (links that need no sign-in)", "p-high",
                                    "Anyone with the link can open shared files without signing in."),
    "externalUserSharingOnly": ("New and existing guests", "p-medium",
                                "Users can share with any outside email address; guests must sign in or use a code."),
    "existingExternalUserSharingOnly": ("Existing guests only", "p-ok",
                                        "Only guests already in the directory can be shared with."),
    "disabled": ("Only people in the organization", "p-ok", "External sharing is turned off."),
}
MAX_RECORDS = 5000
POLL_SECONDS = 30
POLL_LIMIT = 90 * 60
GUID = re.compile(r"^[0-9a-fA-F-]{8,64}$")
_tasks: set = set()


def perm_hint(e: GraphError, perm: str) -> str:
    if e.status in (401, 403):
        return (f"Permission missing: add {perm} (Microsoft Graph, Application) to the portal's app registration, "
                "grant admin consent, then Re-consent this tenant on the Tenants page.")
    return e.message


# ---------- tenant settings ----------

async def read_settings(tenant: dict) -> dict:
    s = await GraphClient(tenant["tenant_id"]).get("/admin/sharepoint/settings")
    cap = s.get("sharingCapability") or ""
    label, pill, note = LEVEL.get(cap, (cap or "Unknown", "p-medium", ""))
    mode = s.get("sharingDomainRestrictionMode") or "none"
    return {
        "level": label, "pill": pill, "note": note, "capability": cap,
        "domain_mode": mode,
        "allowed": s.get("sharingAllowedDomainList") or [],
        "blocked": s.get("sharingBlockedDomainList") or [],
        "reshare": s.get("isResharingByExternalUsersEnabled"),
        "match_invited": s.get("isRequireAcceptingUserToMatchInvitedUserEnabled"),
        "onedrive_retention_days": s.get("deletedUserPersonalSiteRetentionPeriodInDays"),
    }


# ---------- audit search ----------

def state(pk: int) -> dict:
    try:
        return json.loads(db.kv_get(f"sharing:audit:{pk}") or "{}")
    except ValueError:
        return {}


def save_state(pk: int, st: dict):
    db.kv_set(f"sharing:audit:{pk}", json.dumps(st, default=str))


def _is_external(target: str, target_type: str, own_domains: set[str]) -> bool:
    t = (target or "").lower()
    if (target_type or "").lower() in ("guest", "external", "externaluser"):
        return True
    if "#ext#" in t:
        return True
    if "@" in t:
        return t.rsplit("@", 1)[1] not in own_domains
    return False


def pretty_target(t: str) -> str:
    """Guest UPNs (sue_vendor.com#EXT#@tenant.onmicrosoft.com) and SharePoint claims (urn:spo:guest#sue@vendor.com)
    shown as the person's real address."""
    t = (t or "").strip()
    if t.lower().startswith("urn:spo:guest#"):
        t = t[len("urn:spo:guest#"):]
    low = t.lower()
    if "#ext#" in low:
        local = t[:low.index("#ext#")]
        if "_" in local:
            name, dom = local.rsplit("_", 1)
            return f"{name}@{dom}"
    return t


def process(records: list[dict], own_domains: set[str]) -> list[dict]:
    """Audit records -> external sharing events, newest first."""
    out = []
    for r in records:
        op = r.get("operation") or ""
        d = r.get("auditData") or {}
        target = pretty_target(d.get("TargetUserOrGroupName") or "")
        ttype = d.get("TargetUserOrGroupType") or ""
        anonymous = op.startswith("AnonymousLink")
        if not anonymous and not _is_external(target, ttype, own_domains):
            continue
        item = d.get("SourceFileName") or d.get("ObjectId") or r.get("objectId") or ""
        url = d.get("ObjectId") or r.get("objectId") or ""
        out.append({
            "at": r.get("createdDateTime") or d.get("CreationTime"),
            "op": op, "label": OP_LABEL.get(op, op),
            "anonymous": anonymous,
            "by": r.get("userPrincipalName") or d.get("UserId") or "",
            "item": item, "url": url if url.startswith("https://") else "",
            "site": d.get("SiteUrl") or "",
            "onedrive": "-my.sharepoint.com" in (d.get("SiteUrl") or url),
            "to": "Anyone with the link" if anonymous else target,
            "ip": r.get("clientIp") or d.get("ClientIP") or "",
        })
    out.sort(key=lambda e: e["at"] or "", reverse=True)
    return out


def summarize(events: list[dict]) -> dict:
    created = [e for e in events if e["op"] == "AnonymousLinkCreated"]
    used = [e for e in events if e["op"] == "AnonymousLinkUsed"]
    guests = [e for e in events if not e["anonymous"]]
    domains: dict[str, int] = {}
    for e in guests:
        to = e["to"] or ""
        if "@" in to:
            dom = to.rsplit("@", 1)[1].lower()
            domains[dom] = domains.get(dom, 0) + 1
    sharers: dict[str, int] = {}
    for e in events:
        if e["op"] != "AnonymousLinkUsed" and e["by"]:
            sharers[e["by"]] = sharers.get(e["by"], 0) + 1
    return {
        "anyone_created": len(created), "anyone_used": len(used), "guest_shares": len(guests),
        "domains": sorted(domains.items(), key=lambda x: -x[1])[:10],
        "sharers": sorted(sharers.items(), key=lambda x: -x[1])[:10],
    }


async def start_search(tenant: dict, pk: int, days: int) -> dict:
    g = GraphClient(tenant["tenant_id"])
    end = datetime.now(timezone.utc)
    body = {
        "@odata.type": "#microsoft.graph.security.auditLogQuery",
        "displayName": f"M365 Portal external sharing {end:%Y-%m-%d %H:%M}",
        "filterStartDateTime": (end - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "filterEndDateTime": end.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "operationFilters": OPERATIONS,
    }
    q = await g.request("POST", "/security/auditLog/queries", json=body)
    st = state(pk)
    st.update({"query_id": q["id"], "status": q.get("status") or "notStarted", "started": time.time(),
               "days": days, "error": None})
    save_state(pk, st)
    return st


async def poll_once(tenant: dict, pk: int) -> dict:
    """Check the running search; when it succeeds, fetch and keep the events."""
    st = state(pk)
    qid = st.get("query_id")
    if not qid or st.get("status") in ("succeeded", "failed", "cancelled") or not GUID.match(qid):
        return st
    g = GraphClient(tenant["tenant_id"])
    try:
        q = await g.get(f"/security/auditLog/queries/{qid}")
        st["status"] = q.get("status") or st.get("status")
        if st["status"] == "succeeded":
            records, data = [], await g.get(f"/security/auditLog/queries/{qid}/records")
            while True:
                records.extend(data.get("value", []))
                nxt = data.get("@odata.nextLink")
                if not nxt or len(records) >= MAX_RECORDS:
                    break
                data = await g.get(nxt)
            org = (await g.get("/organization"))["value"][0]
            own = {d["name"].lower() for d in org.get("verifiedDomains", [])}
            st["events"] = process(records, own)
            st["truncated"] = len(records) >= MAX_RECORDS
            st["at"] = time.time()
            st["result_days"] = st.get("days")
        elif st["status"] in ("failed", "cancelled"):
            st["error"] = f"Microsoft reported the audit search as {st['status']}. Try again."
        elif time.time() - st.get("started", 0) > POLL_LIMIT:
            st["status"], st["error"] = "failed", "The audit search took longer than 90 minutes. Try a shorter period."
    except GraphError as e:
        st["status"], st["error"] = "failed", perm_hint(e, "AuditLogsQuery-SharePoint.Read.All and AuditLogsQuery-OneDrive.Read.All")
    save_state(pk, st)
    return st


async def _watch(tenant: dict, pk: int):
    try:
        while True:
            await asyncio.sleep(POLL_SECONDS)
            st = await poll_once(tenant, pk)
            if st.get("status") not in ("notStarted", "running"):
                return
    except Exception:
        log.exception("sharing audit watch failed for tenant %s", pk)


def watch(tenant: dict, pk: int):
    t = asyncio.get_running_loop().create_task(_watch(tenant, pk))
    _tasks.add(t)
    t.add_done_callback(_tasks.discard)


# ---------- routes ----------

@router.get("/sharing")
async def sharing_page(request: Request, pk: int, refresh: int = 0, show: str = "all", user=Depends(auth.current_user)):
    tenant = connected_tenant(pk, user)
    settings, settings_error, updated = None, None, None
    c = None if refresh else cache.get("sharing_settings", pk)
    if c:
        settings, updated = c["data"], c["at"]
    else:
        try:
            settings = await read_settings(tenant)
            updated = cache.put("sharing_settings", pk, settings)["at"]
        except GraphError as e:
            settings_error = perm_hint(e, "SharePointTenantSettings.Read.All")
    st = state(pk)
    if st.get("status") in ("notStarted", "running"):
        st = await poll_once(tenant, pk)
    events = st.get("events") or []
    summary = summarize(events)
    if show == "anyone":
        events = [e for e in events if e["anonymous"]]
    elif show == "guests":
        events = [e for e in events if not e["anonymous"]]
    return render(request, "sharing.html", tenant=tenant, settings=settings, settings_error=settings_error,
                  updated=updated, st=st, events=events[:500], total=len(events), summary=summary, show=show,
                  running=st.get("status") in ("notStarted", "running"), user=user)


@router.post("/sharing/search")
async def sharing_search(request: Request, pk: int, days: int = Form(90), user=Depends(auth.current_user)):
    tenant = connected_tenant(pk, user)
    days = days if days in (7, 30, 90, 180) else 90
    st = state(pk)
    if st.get("status") in ("notStarted", "running") and time.time() - st.get("started", 0) < POLL_LIMIT:
        flash(request, "A search is already running for this tenant.")
    else:
        try:
            await start_search(tenant, pk, days)
            watch(tenant, pk)
            flash(request, f"Searching the last {days} days of the audit log. Microsoft usually takes 5 to 20 minutes; "
                           "you can leave this page.", "ok")
        except GraphError as e:
            flash(request, perm_hint(e, "AuditLogsQuery-SharePoint.Read.All and AuditLogsQuery-OneDrive.Read.All"), "error")
    return RedirectResponse(f"/tenants/{pk}/sharing", status_code=303)


@router.get("/sharing/status")
async def sharing_status(pk: int, user=Depends(auth.current_user)):
    tenant = connected_tenant(pk, user)
    st = await poll_once(tenant, pk)
    return JSONResponse({"status": st.get("status"), "error": st.get("error")})
