"""OneDrive archive for leavers: copy a user's OneDrive into a SharePoint library chosen per tenant.

Needs Graph application permissions Files.ReadWrite.All and Sites.ReadWrite.All. The copy runs inside Microsoft
(driveItem copy is asynchronous); the portal starts one copy per top-level item and follows the progress.
"""
import asyncio
import json
import logging
from datetime import datetime, timezone
from urllib.parse import quote

import httpx
from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import RedirectResponse

from . import auth, db
from .graph import GRAPH, GraphClient, GraphError, _token
from .protection import guard
from .web import connected_tenant, flash, render

log = logging.getLogger("onedrive")
router = APIRouter(prefix="/tenants/{pk}")
DEFAULT_FOLDER = "Former employees"
POLL_SECONDS = 15
MAX_HOURS = 8
_tasks: set = set()


def archive_target(pk: int) -> dict | None:
    raw = db.kv_get(f"onedrive:archive:{pk}")
    return json.loads(raw) if raw else None


def job(pk: int, uid: str) -> dict | None:
    raw = db.kv_get(f"onedrive:job:{pk}:{uid}")
    return json.loads(raw) if raw else None


def _save(pk, uid, j):
    db.kv_set(f"onedrive:job:{pk}:{uid}", json.dumps(j))


def _now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _perm_hint(e: GraphError) -> str:
    return (" The app needs Files.ReadWrite.All and Sites.ReadWrite.All (then Re-consent this tenant)."
            if e.status in (401, 403) else "")


async def _start_copy(tenant_id: str, drive_id: str, item_id: str, body: dict) -> str:
    """POST .../copy returns 202 with a Location monitor URL (no auth needed to read it)."""
    token = await _token(tenant_id)
    async with httpx.AsyncClient(timeout=30) as h:
        r = await h.post(f"{GRAPH}/drives/{drive_id}/items/{item_id}/copy", json=body,
                         headers={"Authorization": f"Bearer {token}"})
    if r.status_code >= 400:
        try:
            msg = r.json()["error"]["message"]
        except Exception:
            msg = r.text[:300]
        raise GraphError(r.status_code, msg)
    return r.headers.get("Location", "")


async def _monitor(url: str) -> dict:
    async with httpx.AsyncClient(timeout=30, follow_redirects=False) as h:
        r = await h.get(url)
    if r.status_code in (303, 302) or (r.status_code == 200 and r.json().get("status") == "completed"):
        return {"status": "completed"}
    if r.status_code == 200:
        return r.json()  # {status: inProgress|notStarted|failed, percentageComplete, error?}
    return {"status": "unknown", "detail": f"HTTP {r.status_code}"}


async def ensure_folder(g: GraphClient, drive_id: str, parent_id: str, name: str, rename: bool) -> dict:
    if not rename:
        try:
            return await g.get(f"/drives/{drive_id}/items/{parent_id}:/{quote(name, safe='')}")
        except GraphError as e:
            if e.status != 404:
                raise
    return await g.request("POST", f"/drives/{drive_id}/items/{parent_id}/children", json={
        "name": name, "folder": {}, "@microsoft.graph.conflictBehavior": "rename" if rename else "fail"})


async def run_copy(tenant, uid: str, upn: str, display: str, actor: str):
    pk = tenant["id"]
    tgt = archive_target(pk)
    j = {"status": "starting", "started": _now(), "total": 0, "done": 0, "failed": [], "dest": None, "error": None}
    _save(pk, uid, j)
    g = GraphClient(tenant["tenant_id"])
    try:
        try:
            src = await g.get(f"/users/{uid}/drive", params={"$select": "id,quota"})
        except GraphError as e:
            if e.status == 404:
                j.update(status="done", error="This user has no OneDrive (never opened, or already deleted).", finished=_now())
                _save(pk, uid, j)
                return
            raise
        items = await g.get_all(f"/drives/{src['id']}/root/children", params={"$select": "id,name,size"})
        if not items:
            j.update(status="done", total=0, finished=_now(), error="OneDrive is empty; nothing to copy.")
            _save(pk, uid, j)
            return
        parent = await ensure_folder(g, tgt["driveId"], "root", tgt.get("folder") or DEFAULT_FOLDER, rename=False)
        dest = await ensure_folder(g, tgt["driveId"], parent["id"],
                                   f"{display} ({upn}) {datetime.now():%Y-%m-%d}", rename=True)
        j.update(status="copying", total=len(items), dest=dest.get("webUrl"),
                 size=sum(i.get("size") or 0 for i in items))
        _save(pk, uid, j)
        monitors = {}
        for it in items:
            try:
                monitors[it["name"]] = await _start_copy(tenant["tenant_id"], src["id"], it["id"], {
                    "parentReference": {"driveId": tgt["driveId"], "id": dest["id"]}, "name": it["name"]})
            except GraphError as e:
                j["failed"].append(f"{it['name']}: {e.message}")
        _save(pk, uid, j)
        deadline = asyncio.get_running_loop().time() + MAX_HOURS * 3600
        while monitors and asyncio.get_running_loop().time() < deadline:
            await asyncio.sleep(POLL_SECONDS)
            for name, url in list(monitors.items()):
                try:
                    st = await _monitor(url) if url else {"status": "completed"}
                except (httpx.HTTPError, ValueError):
                    continue
                if st.get("status") == "completed":
                    j["done"] += 1
                    monitors.pop(name)
                elif st.get("status") == "failed":
                    j["failed"].append(f"{name}: {(st.get('error') or {}).get('message', 'copy failed')}")
                    monitors.pop(name)
            _save(pk, uid, j)
        for name in monitors:
            j["failed"].append(f"{name}: still copying after {MAX_HOURS} hours; check the library")
        j.update(status="done", finished=_now())
        _save(pk, uid, j)
        db.audit(actor, "onedrive.archive", "ok" if not j["failed"] else "partial", tenant=tenant["domain"], target=upn,
                 detail=f"{j['done']}/{j['total']} items to {j['dest']}" + (f"; failed: {'; '.join(j['failed'])[:800]}" if j["failed"] else ""))
    except GraphError as e:
        j.update(status="done", error=e.message + _perm_hint(e), finished=_now())
        _save(pk, uid, j)
        db.audit(actor, "onedrive.archive", "failed", tenant=tenant["domain"], target=upn, detail=e.message)
    except Exception as e:  # never leave a job stuck in "copying"
        log.exception("onedrive copy failed")
        j.update(status="done", error=str(e)[:300], finished=_now())
        _save(pk, uid, j)


def start(tenant, uid, upn, display, actor) -> None:
    t = asyncio.create_task(run_copy(tenant, uid, upn, display, actor))
    _tasks.add(t)
    t.add_done_callback(_tasks.discard)


# ---------- settings: pick the archive library ----------

@router.get("/onedrive-archive")
async def archive_page(request: Request, pk: int, q: str = "", site: str = "", user=Depends(auth.require_admin)):
    tenant = connected_tenant(pk, user)
    g = GraphClient(tenant["tenant_id"])
    sites, drives, error, site_obj = [], [], None, None
    try:
        if site:
            site_obj = await g.get(f"/sites/{site}", params={"$select": "id,displayName,webUrl"})
            drives = await g.get_all(f"/sites/{site}/drives", params={"$select": "id,name,webUrl"})
        elif q:
            sites = (await g.get("/sites", params={"search": q, "$select": "id,displayName,webUrl"})).get("value", [])
    except GraphError as e:
        error = e.message + _perm_hint(e)
    return render(request, "onedrive_archive.html", tenant=tenant, q=q, sites=sites, drives=drives, site=site_obj,
                  current=archive_target(pk), error=error, default_folder=DEFAULT_FOLDER)


@router.post("/onedrive-archive")
async def archive_save(request: Request, pk: int, site_id: str = Form(...), site_name: str = Form(...),
                       drive_id: str = Form(...), drive_name: str = Form(...), web_url: str = Form(""),
                       folder: str = Form(DEFAULT_FOLDER), user=Depends(auth.recent_admin)):
    tenant = connected_tenant(pk, user)
    folder = folder.strip().strip("/") or DEFAULT_FOLDER
    db.kv_set(f"onedrive:archive:{pk}", json.dumps({"siteId": site_id, "siteName": site_name, "driveId": drive_id,
                                                    "driveName": drive_name, "webUrl": web_url, "folder": folder}))
    db.audit(user["upn"], "onedrive.archive_target", "ok", tenant=tenant["domain"], detail=f"{site_name} / {drive_name} / {folder}")
    flash(request, f"OneDrive archive set to {site_name} → {drive_name} → {folder}.", "ok")
    return RedirectResponse(f"/tenants/{pk}/settings", status_code=303)


@router.post("/onedrive-archive/clear")
async def archive_clear(request: Request, pk: int, user=Depends(auth.require_admin)):
    tenant = connected_tenant(pk, user)
    db.kv_set(f"onedrive:archive:{pk}", "")
    db.audit(user["upn"], "onedrive.archive_target", "cleared", tenant=tenant["domain"])
    flash(request, "OneDrive archive turned off for this tenant.", "ok")
    return RedirectResponse(f"/tenants/{pk}/settings", status_code=303)


@router.post("/users/{uid}/onedrive-archive")
async def archive_user(request: Request, pk: int, uid: str, user=Depends(auth.recent_auth)):
    """Start (or re-run) the copy from the user page."""
    tenant = connected_tenant(pk, user)
    if not archive_target(pk):
        flash(request, "Pick an archive library in Settings first.", "error")
        return RedirectResponse(f"/tenants/{pk}/users/{uid}", status_code=303)
    g = GraphClient(tenant["tenant_id"])
    if (denied := await guard(request, tenant, user, g, uid, "onedrive.archive")):
        return denied
    j = job(pk, uid)
    if j and j.get("status") in ("starting", "copying"):
        flash(request, "A copy is already running for this user.", "error")
        return RedirectResponse(f"/tenants/{pk}/users/{uid}", status_code=303)
    t = await g.get(f"/users/{uid}", params={"$select": "userPrincipalName,displayName"})
    start(tenant, uid, t["userPrincipalName"], t["displayName"], user["upn"])
    flash(request, "OneDrive copy started. Progress shows on this page; large OneDrives can take hours.", "ok")
    return RedirectResponse(f"/tenants/{pk}/users/{uid}", status_code=303)
