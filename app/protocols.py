"""Mail protocols per mailbox: POP, IMAP, SMTP AUTH (with the organization default), ActiveSync, EWS, MAPI, OWA.
Read in one Exchange session (Get-CASMailbox) and kept (cache kind "protocols"); turn POP / IMAP / SMTP AUTH /
ActiveSync off or on for one or many mailboxes."""
import asyncio
import json
import time

from fastapi import APIRouter, Depends, Request
from fastapi.responses import HTMLResponse, RedirectResponse

from . import auth, cache, db, exo
from .mailchecks import _guard_upn
from .web import connected_tenant, flash, render, templates

router = APIRouter(prefix="/tenants/{pk}")
OPS = {  # op: (label, args for setMailProtocols)
    "legacy_off": ("Turn off POP + IMAP", {"pop": False, "imap": False}),
    "pop_off": ("Turn off POP", {"pop": False}), "pop_on": ("Turn on POP", {"pop": True}),
    "imap_off": ("Turn off IMAP", {"imap": False}), "imap_on": ("Turn on IMAP", {"imap": True}),
    "smtp_off": ("Block SMTP AUTH", {"smtp": "off"}), "smtp_on": ("Allow SMTP AUTH", {"smtp": "on"}),
    "smtp_org": ("SMTP AUTH: follow org setting", {"smtp": "org"}),
    "eas_off": ("Turn off ActiveSync", {"activeSync": False}), "eas_on": ("Turn on ActiveSync", {"activeSync": True}),
}
TYPE_LABEL = {"UserMailbox": "User", "SharedMailbox": "Shared", "RoomMailbox": "Room", "EquipmentMailbox": "Equipment"}


def enrich(d: dict) -> dict:
    org_off = bool(d.get("orgSmtpAuthDisabled"))
    for m in d.get("mailboxes") or []:
        m["smtp"] = m.get("smtpSetting") == "on" or (m.get("smtpSetting") == "org" and not org_off)
        m["legacy"] = [k for k, on in (("POP", m.get("pop")), ("IMAP", m.get("imap")), ("SMTP AUTH", m["smtp"])) if on]
    return d


@router.get("/security/protocols")
async def protocols_page(request: Request, pk: int, show: str = "legacy", user=Depends(auth.current_user)):
    tenant = connected_tenant(pk, user)
    return render(request, "protocols.html", tenant=tenant, show=show)


@router.get("/security/protocols/list", response_class=HTMLResponse)
async def protocols_list(request: Request, pk: int, refresh: int = 0, show: str = "legacy", type: str = "",
                         user=Depends(auth.current_user)):
    tenant = connected_tenant(pk, user)
    c = None if refresh else cache.get("protocols", pk)
    if not c:
        try:
            c = cache.put("protocols", pk, enrich(await exo.run(tenant["tenant_id"], "mailProtocols", timeout=300) or {}))
        except exo.ExoError as e:
            c = {"at": None, "data": {"mailboxes": [], "error": str(e)}}
    d = c["data"]
    rows = d.get("mailboxes") or []
    counts = {"all": len(rows), "legacy": sum(1 for m in rows if m["legacy"]), "pop": sum(1 for m in rows if m["pop"]),
              "imap": sum(1 for m in rows if m["imap"]), "smtp": sum(1 for m in rows if m["smtp"]),
              "eas": sum(1 for m in rows if m.get("activeSync"))}
    test = {"legacy": lambda m: m["legacy"], "pop": lambda m: m["pop"], "imap": lambda m: m["imap"],
            "smtp": lambda m: m["smtp"], "eas": lambda m: m.get("activeSync")}.get(show)
    shown = [m for m in rows if (not test or test(m)) and (not type or m.get("type") == type)]
    shown.sort(key=lambda m: (not m["legacy"], (m.get("name") or "").lower()))
    return templates.TemplateResponse(request, "_protocols.html", dict(
        tenant=tenant, user=user, updated=c["at"], rows=shown, counts=counts, show=show, type=type,
        org_off=bool(d.get("orgSmtpAuthDisabled")), error=d.get("error"), OPS=OPS, TYPE_LABEL=TYPE_LABEL,
        job=job_state(pk)))


_tasks: set = set()


def job_state(pk: int) -> dict | None:
    raw = db.kv_get(f"protocols:job:{pk}")
    return json.loads(raw) if raw else None


async def _apply(tenant: dict, user_upn: str, label: str, args: dict, upns: list[str]):
    """One Exchange session for the whole batch, in the background (a page request would time out at Cloudflare)."""
    pk = tenant["id"]
    job = {"status": "running", "label": label, "count": len(upns), "started": time.time(), "done": [], "failed": []}
    db.kv_set(f"protocols:job:{pk}", json.dumps(job))
    try:
        results = await exo.run(tenant["tenant_id"], "setMailProtocols", timeout=max(180, 20 * len(upns)),
                                identities=upns, **args) or []
    except Exception as e:  # noqa: BLE001 - whole batch failed (connection, permissions)
        results = [{"identity": u, "ok": False, "detail": str(e)[:200]} for u in upns]
    for r in results:
        ok = r.get("ok")
        (job["done"] if ok else job["failed"]).append(r["identity"] if ok else f"{r['identity']}: {(r.get('detail') or '')[:150]}")
        db.audit(user_upn, "exchange.protocols", "ok" if ok else "failed", tenant=tenant["domain"],
                 target=r["identity"], detail=label if ok else (r.get("detail") or "")[:200])
    raw = db.kv_get(f"cache:protocols:{pk}")
    if raw and job["done"]:   # keep the saved list in step without another Exchange read
        store = json.loads(raw)
        done = {u.lower() for u in job["done"]}
        for m in store["data"].get("mailboxes") or []:
            if m["upn"].lower() in done:
                for k, v in args.items():
                    m["smtpSetting" if k == "smtp" else k] = v
        enrich(store["data"])
        store["at"] = time.time()   # newer than the changes' "stale" mark, so the page uses it
        db.kv_set(f"cache:protocols:{pk}", json.dumps(store))
    job.update(status="done", finished=time.time())
    db.kv_set(f"protocols:job:{pk}", json.dumps(job))


@router.post("/security/protocols/change")
async def protocols_change(request: Request, pk: int, user=Depends(auth.recent_auth)):
    tenant = connected_tenant(pk, user)
    form = await request.form()
    op, wanted = form.get("op"), form.getlist("mailboxes")[:200]
    back = f"/tenants/{pk}/security/protocols?show={form.get('show') or 'legacy'}"
    raw = db.kv_get(f"cache:protocols:{pk}")
    store = json.loads(raw) if raw else None
    known = {m["upn"].lower(): m for m in ((store or {}).get("data") or {}).get("mailboxes") or []}
    targets = [known[w.lower()]["upn"] for w in wanted if w.lower() in known]   # only mailboxes the last check listed
    if op not in OPS or not targets:
        flash(request, "Tick at least one mailbox and pick an action.", "error")
        return RedirectResponse(back, status_code=303)
    job = job_state(pk)
    if job and job.get("status") == "running" and time.time() - job.get("started", 0) < 1800:
        flash(request, "A change is still running for this tenant. Wait for it to finish, then try again.", "error")
        return RedirectResponse(back, status_code=303)
    allowed = [u for u in targets if not await _guard_upn(request, tenant, user, u, "exchange.protocols")]
    if not allowed:
        return RedirectResponse(back, status_code=303)
    label, args = OPS[op]
    t = asyncio.get_running_loop().create_task(_apply(dict(tenant), user["upn"], label, args, allowed))
    _tasks.add(t)
    t.add_done_callback(_tasks.discard)
    flash(request, f"{label} for {len(allowed)} mailbox{'es' if len(allowed) != 1 else ''}: running in the background "
                   "(about a minute). You can leave this page; the list updates when it's done.", "ok")
    return RedirectResponse(back, status_code=303)
