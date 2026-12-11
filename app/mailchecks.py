"""Mailbox checks on the Security tab: accounts Microsoft blocked from sending (outbound spam, usually a compromised
account) with unblock, and a tenant-wide scan of inbox rules for the kind attackers create."""
import asyncio
import json
import logging
import time
from datetime import datetime, timezone
from urllib.parse import quote

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse

from . import auth, cache, db, exo
from .graph import GraphClient, GraphError
from .investigate import flag_rule
from .protection import blocked as protection_blocked
from .web import connected_tenant, flash, render, templates

log = logging.getLogger(__name__)
router = APIRouter(prefix="/tenants/{pk}")
SCAN_TIMEOUT = 900
_scanning: set[int] = set()


# ---------- blocked from sending ----------

@router.get("/security/blocked", response_class=HTMLResponse)
async def blocked_fragment(request: Request, pk: int, refresh: int = 0, user=Depends(auth.current_user)):
    tenant = connected_tenant(pk, user)
    c = None if refresh else cache.get("blocked", pk)
    if not c:
        rows, error = None, None
        try:
            rows = await exo.run(tenant["tenant_id"], "blockedSenders") or []
        except exo.ExoError as e:
            error = str(e)
        c = cache.put("blocked", pk, {"rows": rows or [], "error": error}) if not error else \
            {"at": None, "data": {"rows": [], "error": error}}
    return templates.TemplateResponse(request, "_blocked.html", dict(tenant=tenant, user=user, updated=c["at"],
                                                                    **c["data"]))


async def _guard_upn(request, tenant, user, upn: str, action: str) -> bool:
    """True if a technician may not touch this mailbox (protected account)."""
    if user["is_admin"]:
        return False
    try:
        u = await GraphClient(tenant["tenant_id"]).get(f"/users/{quote(upn, safe='')}", params={"$select": "id"})
    except GraphError:
        return False   # not a user object (e.g. a shared mailbox without one): nothing to protect
    return await protection_blocked(request, tenant, user, u["id"], upn, action)


@router.post("/security/unblock")
async def unblock(request: Request, pk: int, sender: str = Form(...), user=Depends(auth.recent_auth)):
    tenant = connected_tenant(pk, user)
    sender = sender.strip()[:320]
    if not await _guard_upn(request, tenant, user, sender, "exchange.unblock_sender"):
        try:
            await exo.run(tenant["tenant_id"], "unblockSender", sender=sender)
            db.audit(user["upn"], "exchange.unblock_sender", "ok", tenant=tenant["domain"], target=sender)
            flash(request, f"{sender} can send email again. It can take up to an hour to take effect.", "ok")
            raw = db.kv_get(f"cache:blocked:{pk}")   # the audit above made it stale: keep it, minus this sender
            if raw:
                d = json.loads(raw)["data"]
                cache.put("blocked", pk, {**d, "rows": [r for r in d.get("rows") or []
                                                        if (r.get("sender") or "").lower() != sender.lower()]})
        except exo.ExoError as e:
            db.audit(user["upn"], "exchange.unblock_sender", "failed", tenant=tenant["domain"], target=sender,
                     detail=str(e))
            flash(request, f"Couldn't unblock {sender}: {e}", "error")
    return RedirectResponse(f"/tenants/{pk}/security#blocked", status_code=303)


# ---------- inbox rule scan ----------

def _scan_key(pk: int) -> str:
    return f"rulescan:{pk}"


def scan_state(pk: int) -> dict | None:
    raw = db.kv_get(_scan_key(pk))
    return json.loads(raw) if raw else None


async def _scan(tenant: dict):
    pk = tenant["id"]
    started = datetime.now(timezone.utc).isoformat(timespec="seconds")
    try:
        data = await exo.run(tenant["tenant_id"], "inboxRuleScan", timeout=SCAN_TIMEOUT) or {}
        rules = data.get("rules") or []
        for r in rules:
            r["flags"] = flag_rule(r)
        rules.sort(key=lambda r: (not r["flags"], r.get("mailbox") or "", r.get("name") or ""))
        db.kv_set(_scan_key(pk), json.dumps({"status": "done", "started": started,
                                             "finished": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                                             "rules": rules, "errors": data.get("errors") or 0,
                                             "mailboxes": len({r.get("mailbox") for r in rules})}))
    except Exception as e:  # noqa: BLE001 - report any failure on the page
        log.exception("inbox rule scan failed for tenant %s", pk)
        prev = scan_state(pk) or {}
        db.kv_set(_scan_key(pk), json.dumps({**prev, "status": "failed", "error": str(e)[:300], "started": started}))
    finally:
        _scanning.discard(pk)


@router.get("/security/inbox-rules")
async def rules_page(request: Request, pk: int, show: str = "flagged", user=Depends(auth.current_user)):
    tenant = connected_tenant(pk, user)
    st = scan_state(pk)
    rules = (st or {}).get("rules") or []
    shown = rules if show == "all" else [r for r in rules if r.get("flags")]
    return render(request, "inbox_rule_scan.html", tenant=tenant, st=st, rules=shown, total=len(rules),
                  flagged=sum(1 for r in rules if r.get("flags")), show=show, running=pk in _scanning)


@router.post("/security/inbox-rules/scan")
async def rules_scan(request: Request, pk: int, user=Depends(auth.current_user)):
    tenant = connected_tenant(pk, user)
    if pk not in _scanning:
        _scanning.add(pk)
        asyncio.get_running_loop().create_task(_scan(dict(tenant)))
        db.audit(user["upn"], "exchange.inbox_rule_scan", "ok", tenant=tenant["domain"])
    return RedirectResponse(f"/tenants/{pk}/security/inbox-rules", status_code=303)


@router.post("/security/inbox-rules/change")
async def rules_change(request: Request, pk: int, mailbox: str = Form(...), rule: str = Form(...),
                       op: str = Form(...), user=Depends(auth.current_user)):
    tenant = connected_tenant(pk, user)
    if op not in ("disable", "remove"):
        op = "disable"
    st = scan_state(pk) or {}
    known = next((r for r in st.get("rules") or [] if r.get("mailbox") == mailbox and r.get("id") == rule), None)
    if not known:   # only rules the scan found, so the form can't be pointed at anything else
        flash(request, "That rule isn't in the last scan. Run the scan again.", "error")
        return RedirectResponse(f"/tenants/{pk}/security/inbox-rules", status_code=303)
    if not await _guard_upn(request, tenant, user, mailbox, "exchange.inbox_rule"):
        try:
            await exo.run(tenant["tenant_id"], "disableInboxRule", identity=mailbox, rule=rule, remove=op == "remove")
            db.audit(user["upn"], "exchange.inbox_rule", "ok", tenant=tenant["domain"], target=mailbox,
                     detail=f"{op} {known.get('name')}")
            if op == "remove":
                st["rules"] = [r for r in st["rules"] if not (r.get("mailbox") == mailbox and r.get("id") == rule)]
            else:
                known["enabled"] = False
            db.kv_set(_scan_key(pk), json.dumps(st))
            flash(request, f"Rule \"{known.get('name')}\" {'removed' if op == 'remove' else 'disabled'} for {mailbox}.",
                  "ok")
        except exo.ExoError as e:
            db.audit(user["upn"], "exchange.inbox_rule", "failed", tenant=tenant["domain"], target=mailbox,
                     detail=str(e))
            flash(request, f"Couldn't change the rule: {e}", "error")
    return RedirectResponse(f"/tenants/{pk}/security/inbox-rules", status_code=303)


# ---------- alert ----------

_last_blocked: dict[int, float] = {}
BLOCKED_EVERY = 900


async def blocked_alerts(g, tenant) -> list:
    if time.time() - _last_blocked.get(tenant["id"], 0) < BLOCKED_EVERY:
        return []
    _last_blocked[tenant["id"]] = time.time()
    rows = await exo.run(tenant["tenant_id"], "blockedSenders") or []
    cache.put("blocked", tenant["id"], {"rows": rows, "error": None})
    return [(f"blocked:{r['sender']}:{r.get('created')}".lower(), f"{r['sender']} is blocked from sending email",
             "Microsoft blocked it for sending spam, which usually means the account is compromised. Use "
             "Compromised account on the user's page, then unblock it on the Security page.")
            for r in rows]
