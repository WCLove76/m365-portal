"""Email security tab: threats caught by the client's email-security product, restore requests, search, release,
allow/block lists, and per-user threats on the user and investigate pages.

Technicians can search, release spam / suspicious mail, quarantine mail and decline restore requests.
Releasing mail the product called phishing or malware, changing allow/block lists and connecting a product are
admin only.
"""
import logging
import re
import time
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse

from . import auth, cache, db
from .emailsec_base import PROVIDERS, ProviderError, get_config, module, public_config, remove_config, save_config
from .graph import GraphClient
from .web import connected_tenant, flash, render, templates

log = logging.getLogger(__name__)
router = APIRouter(prefix="/tenants/{pk}")
EID = re.compile(r"^[A-Za-z0-9_\-]{1,128}$")
FRESH_SECONDS = 900
DANGEROUS = {"phishing", "malware"}


def _cfg_or_none(pk: int) -> dict | None:
    cfg = get_config(pk)
    return cfg if cfg and cfg.get("_secrets_ok") else None


def _need(pk: int) -> dict:
    cfg = _cfg_or_none(pk)
    if not cfg:
        raise HTTPException(400, "This tenant isn't linked to an email security product.")
    return cfg


def _check_eid(eid: str) -> str:
    if not EID.match(eid or ""):
        raise HTTPException(400, "Invalid message id")
    return eid


def _back(pk: int, nxt: str) -> RedirectResponse:
    base = f"/tenants/{pk}/email-security"
    if nxt and nxt.startswith(base) and "//" not in nxt and "\\" not in nxt:
        return RedirectResponse(nxt, status_code=303)
    return RedirectResponse(base, status_code=303)


def summarize(events: list[dict], restore: list[dict]) -> dict:
    by_type: dict[str, int] = {}
    for e in events:
        by_type[e["type_label"]] = by_type.get(e["type_label"], 0) + 1
    week = (datetime.now(timezone.utc) - timedelta(days=7)).isoformat()
    return {
        "total": len(events), "by_type": sorted(by_type.items(), key=lambda x: -x[1]),
        "serious_7d": sum(1 for e in events if e["serious"] and (e["created"] or "") >= week),
        "open": sum(1 for e in events if e["state"] in ("new", "detected")),
        "restore_pending": len(restore),
        "clicks": sum(1 for e in events if e["type"] == "malicious_url_click"),
        "delivered_7d": sum(1 for e in events if e["state"] == "delivered" and (e["created"] or "") >= week),
    }


async def overview_data(pk: int, refresh: bool = False) -> dict:
    """Events (30 days) + pending restore requests; cached for 15 minutes."""
    c = None if refresh else cache.get("emailsec", pk)
    if c and time.time() - c["at"] < FRESH_SECONDS:
        return {**c["data"], "updated": c["at"]}
    cfg = _need(pk)
    mod = module(cfg["provider"])
    events = await mod.events(cfg, days=30)
    restore = await mod.search(cfg, days=14, show="restore") if "restore_requests" in getattr(mod, "CAPS", ()) else []
    data = {"events": events[:500], "restore": restore, "summary": summarize(events, restore)}
    if getattr(mod, "syncing", lambda _: False)(pk):  # first load still running in the background: don't keep a partial result
        return {**data, "updated": time.time()}
    return {**data, "updated": cache.put("emailsec", pk, data)["at"]}


def _audit(user, tenant, action, result, m: dict | None, detail=""):
    target = ", ".join(m["recipients"][:3]) if m else None
    what = f"{m['from']} · {m['subject'][:80]}" if m else ""
    db.audit(user["upn"], f"emailsec.{action}", result, tenant=tenant["domain"], target=target,
             detail=" — ".join(x for x in (what, detail) if x))


# ---------- pages ----------

def _filters(request: Request, pk: int) -> dict:
    """Threat-event filters from the query string; remembered in the session per tenant."""
    qp, key = request.query_params, f"esf:{pk}"
    if qp.get("reset"):
        request.session.pop(key, None)
    elif qp.get("f"):
        sev = qp.get("sev", "")
        request.session[key] = {
            "types": [t for t in qp.getlist("types") if re.match(r"^[a-z_]{1,40}$", t)],
            "sev": int(sev) if sev.isdigit() else 0, "state": qp.get("state", "")[:20],
            "mailbox": qp.get("mailbox", "").strip()[:100], "sender": qp.get("sender", "").strip()[:100], "q": qp.get("q", "").strip()[:100]}
    f = request.session.get(key) or {}
    return {"types": [], "sev": 0, "state": "", "mailbox": "", "sender": "", "q": "", **f}


def apply_filters(events: list[dict], f: dict, tab: str = "") -> list[dict]:
    out = [e for e in events if e["type"] == tab] if tab else events
    if f["types"] and not tab:
        out = [e for e in out if e["type"] in f["types"]]
    if f["sev"]:
        out = [e for e in out if e["severity"] >= f["sev"]]
    if f["state"]:
        out = [e for e in out if e["state"] == f["state"]]
    if f["mailbox"]:
        out = [e for e in out if f["mailbox"].lower() in (e.get("mailbox") or "").lower()]
    if f["sender"]:
        out = [e for e in out if f["sender"].lower() in (e.get("sender") or e["description"]).lower()]
    if f["q"]:
        out = [e for e in out if f["q"].lower() in e["description"].lower()]
    return out


@router.get("/email-security")
async def page(request: Request, pk: int, refresh: int = 0, user=Depends(auth.current_user)):
    tenant = connected_tenant(pk, user)
    cfg = public_config(pk)
    data, error = None, None
    if cfg and cfg.get("secret_ok"):
        try:
            data = await overview_data(pk, bool(refresh))
        except ProviderError as e:
            error = str(e)
    all_events = (data or {}).get("events") or []
    f = _filters(request, pk)
    tab = request.query_params.get("tab", "")
    tab = tab if re.match(r"^[a-z_]{0,40}$", tab) else ""
    events = apply_filters(all_events, f, tab)
    tab_total = sum(1 for e in all_events if e["type"] == tab) if tab else len(all_events)
    types = {}
    for e in all_events:
        types.setdefault(e["type"], [e["type_label"], 0])[1] += 1
    syncing = bool(cfg and cfg.get("provider") == "proofpoint" and __import__("app.proofpoint", fromlist=["x"]).syncing(pk))
    return render(request, "email_security.html", syncing=syncing, tenant=tenant, cfg=cfg, data=data, error=error,
                  events=events[:200], matched=len(events), f=f, tab=tab, tab_total=tab_total,
                  filtered=any(v for k, v in f.items() if not (tab and k == "types")),
                  types=sorted(types.items(), key=lambda x: -x[1][1]),
                  states=sorted({e["state"] for e in all_events if e["state"]}), providers=PROVIDERS,
                  updated=(data or {}).get("updated"))


@router.get("/email-security/search")
async def search_page(request: Request, pk: int, sender: str = "", recipient: str = "", subject: str = "",
                      days: int = 7, show: str = "threats", user=Depends(auth.current_user)):
    tenant = connected_tenant(pk, user)
    cfg = _need(pk)
    days = max(1, min(days, 30))
    show = show if show in ("threats", "quarantined", "restore", "all") else "threats"
    rows, error = [], None
    if show != "all" or sender or recipient or subject:
        try:
            rows = await module(cfg["provider"]).search(cfg, days=days, sender=sender.strip(), recipient=recipient.strip(),
                                                        subject=subject.strip(), show=show)
        except ProviderError as e:
            error = str(e)
    else:
        error = "Searching all mail needs a sender, recipient or subject."
    return render(request, "email_security_search.html", tenant=tenant, rows=rows[:300], error=error,
                  q={"sender": sender, "recipient": recipient, "subject": subject, "days": days, "show": show},
                  next=str(request.url.path) + ("?" + request.url.query if request.url.query else ""))


@router.get("/email-security/email/{eid}")
async def email_page(request: Request, pk: int, eid: str, sender: str = "", subject: str = "", at: str = "",
                     mailbox: str = "", user=Depends(auth.current_user)):
    tenant = connected_tenant(pk, user)
    cfg = _need(pk)
    m, error = None, None
    try:
        m = await module(cfg["provider"]).get_email(cfg, _check_eid(eid))
    except ProviderError as e:
        error = str(e)
    if not m and not error:
        error = "Message not found."
    fallback = None
    if not m and (sender.strip() or subject.strip()):
        from urllib.parse import urlencode
        fallback = f"/tenants/{pk}/messages/view?" + urlencode(
            {"eid": eid, "sender": sender[:300], "subject": subject[:300], "at": at[:40],
             "recipient": mailbox[:300] if "@" in mailbox else ""})
    return render(request, "email_security_email.html", tenant=tenant, m=m, error=error, dangerous=DANGEROUS,
                  fallback=fallback)


@router.post("/email-security/action")
async def do_action(request: Request, pk: int, eid: str = Form(...), action: str = Form(...), reason: str = Form(""),
                    next: str = Form(""), user=Depends(auth.current_user)):
    tenant = connected_tenant(pk, user)
    cfg = _need(pk)
    _check_eid(eid)
    names = {"release": "restore", "quarantine": "quarantine", "decline": "decline_restore_request"}
    if action not in names:
        raise HTTPException(400, "Unknown action")
    mod = module(cfg["provider"])
    m = None
    try:
        m = await mod.get_email(cfg, eid)
        if not m:
            raise ProviderError("Message not found.")
        if action == "release" and m["verdict"] in DANGEROUS and not user["is_admin"]:
            _audit(user, tenant, action, "denied", m, f"verdict {m['verdict']}")
            flash(request, f"Check Point marked this message as {m['verdict']}. Only a portal admin can release it.", "error")
            return _back(pk, next)
        task_id = await mod.action(cfg, eid, names[action], reason.strip()[:300])
        _audit(user, tenant, action, "ok", m, f"task {task_id}" + (f"; reason: {reason.strip()[:200]}" if reason.strip() else ""))
        msg = {"release": "Release requested. Check Point delivers it to the inbox within a minute or two.",
               "quarantine": "Quarantine requested. Check Point pulls it from the mailbox within a minute or two.",
               "decline": "Restore request declined."}[action]
        flash(request, msg, "ok")
    except ProviderError as e:
        _audit(user, tenant, action, "failed", m, str(e))
        flash(request, str(e), "error")
    return _back(pk, next)


# ---------- allow / block lists ----------

@router.get("/email-security/lists")
async def lists_page(request: Request, pk: int, user=Depends(auth.current_user)):
    tenant = connected_tenant(pk, user)
    cfg = _need(pk)
    mod = module(cfg["provider"])
    lists, error = {}, None
    try:
        for kind in ("allow", "block"):
            lists[kind] = await mod.list_exceptions(cfg, kind)
    except ProviderError as e:
        error = str(e)
    return render(request, "email_security_lists.html", tenant=tenant, lists=lists, error=error)


VALUE = re.compile(r"^(?:[^@\s<>\"]+@)?[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")


@router.post("/email-security/lists/add")
async def lists_add(request: Request, pk: int, kind: str = Form(...), value: str = Form(...), comment: str = Form(""),
                    next: str = Form(""), user=Depends(auth.require_admin)):
    tenant = connected_tenant(pk, user)
    cfg = _need(pk)
    value = value.strip().lower()
    if kind not in ("allow", "block") or not VALUE.match(value):
        flash(request, "Enter a sender address (name@example.com) or a domain (example.com).", "error")
        return _back(pk, next or f"/tenants/{pk}/email-security/lists")
    note = (comment.strip() or "Added from the M365 Portal")[:200] + f" ({user['upn']})"
    try:
        await module(cfg["provider"]).add_exception(cfg, kind, value, note)
        db.audit(user["upn"], f"emailsec.{kind}_add", "ok", tenant=tenant["domain"], target=value, detail=comment[:200])
        flash(request, f"{value} added to the {'allow' if kind == 'allow' else 'block'} list.", "ok")
    except ProviderError as e:
        db.audit(user["upn"], f"emailsec.{kind}_add", "failed", tenant=tenant["domain"], target=value, detail=str(e))
        flash(request, str(e), "error")
    return _back(pk, next or f"/tenants/{pk}/email-security/lists")


@router.post("/email-security/lists/delete")
async def lists_delete(request: Request, pk: int, kind: str = Form(...), exc_id: str = Form(...), what: str = Form(""),
                       user=Depends(auth.require_admin)):
    tenant = connected_tenant(pk, user)
    cfg = _need(pk)
    if kind not in ("allow", "block"):
        raise HTTPException(400, "Unknown list")
    if not re.match(r"^[A-Za-z0-9@._+\-]{1,200}$", exc_id):
        raise HTTPException(400, "Invalid list entry")
    try:
        await module(cfg["provider"]).delete_exception(cfg, kind, exc_id)
        db.audit(user["upn"], f"emailsec.{kind}_remove", "ok", tenant=tenant["domain"], target=what[:200])
        flash(request, f"Removed {what} from the {kind} list.", "ok")
    except ProviderError as e:
        db.audit(user["upn"], f"emailsec.{kind}_remove", "failed", tenant=tenant["domain"], target=what[:200], detail=str(e))
        flash(request, str(e), "error")
    return RedirectResponse(f"/tenants/{pk}/email-security/lists", status_code=303)


# ---------- connection ----------

@router.post("/email-security/connect")
async def connect(request: Request, pk: int, user=Depends(auth.recent_admin)):
    tenant = connected_tenant(pk, user)
    form = await request.form()
    provider = str(form.get("provider", ""))
    if provider not in PROVIDERS:
        raise HTTPException(400, "Unknown product")
    mod = module(provider)
    old = get_config(pk) or {}
    same = old.get("provider") == provider
    fields, secrets, cfg = {}, {}, {"provider": provider, "pk": pk}
    try:
        for f in mod.FIELDS:
            v = str(form.get(f["name"], "")).strip()[:500]
            if f["kind"] == "secret":
                v = v or (old.get(f["name"]) or "" if same else "")  # blank keeps the saved secret
                secrets[f["name"]] = v
            else:
                if f["kind"] == "select" and v not in f["options"]:
                    v = next(iter(f["options"]))
                fields[f["name"]] = v
            if f.get("required") and not v:
                raise ProviderError(f"Enter {f['label']}.")
            cfg[f["name"]] = v
        msg = await mod.test(cfg)
    except ProviderError as e:
        db.audit(user["upn"], "emailsec.connect", "failed", tenant=tenant["domain"], detail=f"{PROVIDERS[provider]}: {e}")
        flash(request, str(e), "error")
        return RedirectResponse(f"/tenants/{pk}/settings#emailsec", status_code=303)
    if not same and old:
        cache.mark_dirty(pk)
    save_config(pk, provider, fields, secrets, user["upn"])
    db.audit(user["upn"], "emailsec.connect", "ok", tenant=tenant["domain"], detail=PROVIDERS[provider])
    flash(request, msg, "ok")
    return RedirectResponse(f"/tenants/{pk}/email-security?refresh=1", status_code=303)


@router.post("/email-security/disconnect")
async def disconnect(request: Request, pk: int, user=Depends(auth.recent_admin)):
    tenant = connected_tenant(pk, user)
    remove_config(pk)
    db.audit(user["upn"], "emailsec.disconnect", "ok", tenant=tenant["domain"])
    flash(request, "Email security product unlinked; its API key was deleted from the portal.", "ok")
    return RedirectResponse(f"/tenants/{pk}/settings#emailsec", status_code=303)


# ---------- user / investigate fragment ----------

@router.get("/users/{uid}/email-threats", response_class=HTMLResponse)
async def user_threats(request: Request, pk: int, uid: str, days: int = 30, user=Depends(auth.current_user)):
    tenant = connected_tenant(pk, user)
    cfg = _cfg_or_none(pk)
    rows, sent, clicks, error, upn = [], [], [], None, ""
    if cfg:
        try:
            target = await GraphClient(tenant["tenant_id"]).get(f"/users/{uid}", params={"$select": "userPrincipalName,mail"})
            upn = (target.get("mail") or target["userPrincipalName"]).lower()
            mod = module(cfg["provider"])
            days = max(1, min(days, 30))
            rows = await mod.search(cfg, days=days, recipient=upn, show="threats")
            sent = await mod.search(cfg, days=days, sender=upn, show="threats")
            data = await overview_data(pk)
            clicks = [e for e in data["events"] if e["type"] == "malicious_url_click"
                      and upn in (e.get("mailbox", "") + " " + e["description"]).lower()]
        except ProviderError as e:
            error = str(e)
    return templates.TemplateResponse(request, "_email_threats.html", dict(
        tenant=tenant, cfg=cfg, rows=rows[:50], sent=sent[:50], clicks=clicks, error=error, upn=upn, days=days,
        user=user, next=f"/tenants/{pk}/email-security"))


# ---------- used by alerts, dashboard and client report ----------

async def alert_events(tenant: dict) -> list[tuple]:
    """New serious threats and restore requests, as (key, title, detail) for alerts.py."""
    cfg = _cfg_or_none(tenant["id"])
    if not cfg:
        return []
    mod = module(cfg["provider"])
    events = await mod.events(cfg, days=1, pages=2)
    restore = await mod.search(cfg, days=3, show="restore", pages=1)
    data = {"events": events, "restore": restore}
    out = []
    for e in data["events"]:
        if e["serious"] and e["state"] not in ("dismissed", "exception"):
            out.append((f"es:{e['id']}", f"{e['type_label']}" + (f" ({e['mailbox']})" if e.get("mailbox") else "") + f": {e['description'][:140]}",
                        f"Severity {e['severity_label'] or '?'}, state {e['state']}. Open Email security in the portal."))
    for m in data["restore"]:
        out.append((f"esr:{m['id']}", f"Restore request: {m['subject'][:100]}",
                    f"From {m['from']} to {', '.join(m['recipients'][:3])}. Check Point verdict: {m['verdict']}. "
                    "Release or decline it on the Email security page."))
    return out


def cached_summary(pk: int) -> dict | None:
    c = cache.get("emailsec", pk)
    return c["data"]["summary"] if c else None


async def period_summary(pk: int, start: datetime, end: datetime) -> dict | None:
    """Threat counts for the client report period (the API looks back at most ~90 days)."""
    cfg = _cfg_or_none(pk)
    if not cfg:
        return None
    days = max(1, min(90, (datetime.now(timezone.utc) - start).days + 1))
    events = await module(cfg["provider"]).events(cfg, days=days, pages=10)
    s, e = start.isoformat(), end.isoformat()
    events = [x for x in events if s <= (x["created"] or "") < e]
    by_type: dict[str, int] = {}
    for x in events:
        by_type[x["type_label"]] = by_type.get(x["type_label"], 0) + 1
    return {"total": len(events), "by_type": sorted(by_type.items(), key=lambda x: -x[1]),
            "product": PROVIDERS.get(cfg["provider"], cfg["provider"])}
