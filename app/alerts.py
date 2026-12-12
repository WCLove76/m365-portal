"""Near-real-time alerts: admin sign-ins, new admin roles, app consents, risky users, new external forwarding.

Every few minutes each tenant is polled for recent events (with a look-back window, because Entra logs can
arrive 5-15 minutes late). Each event is remembered so it's only sent once. Alerts go to email and/or a Teams
channel and are listed on the Alerts page.
"""
import asyncio
import json
import logging
import time
from datetime import datetime, timedelta, timezone
from html import escape
from zoneinfo import ZoneInfo

import httpx
from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import RedirectResponse

from . import auth, db, exo
from .config import get_settings
from .emailsec_base import ProviderError
from .graph import GraphClient, GraphError
from .protection import role_holders
from .web import flash, render, visible_tenants

log = logging.getLogger("alerts")
router = APIRouter()
POLL_SECONDS = 300
LOOKBACK = timedelta(hours=3)
FORWARDING_EVERY = 3600

KINDS = {
    "admin_signin": ("Admin sign-ins", "Every sign-in by an account holding an admin role (success or failure). Needs Entra ID P1."),
    "role_added": ("New admin role", "Someone was given an admin role."),
    "app_consent": ("App consent", "Someone consented to an app (could be a mail-stealing app)."),
    "risky_user": ("Risky user", "Microsoft flagged a user as at risk. Needs Entra ID P2."),
    "forwarding": ("External forwarding", "A mailbox started forwarding outside the company (checked hourly)."),
    "email_threat": ("Email threats", "Serious threats caught by the tenant's email security product (phishing, malware, "
                     "malicious link clicks, data leaks) and users asking to release quarantined mail. Check Point only for now."),
    "blocked_sender": ("Blocked from sending", "Microsoft blocked an account from sending email for sending spam, "
                       "which usually means it's compromised (checked every 15 minutes)."),
    "suspicious_rule": ("Suspicious inbox rules", "The inbox rule scan (scheduled nightly, or run by hand) found a new "
                        "rule that forwards, deletes or hides mail, or has an odd name."),
    "service_incident": ("Microsoft incidents", "A new Microsoft 365 service incident (outage or degradation, not "
                         "advisories) affecting a client tenant. Each incident alerts once. Off by default; needs "
                         "ServiceHealth.Read.All."),
    "app_signin": ("Portal app used elsewhere", "The portal's own app signed in to a client tenant from an IP the portal "
                   "has never had. That would mean someone else is using its certificate. Needs Entra ID P1."),
}
SELF_IP_DAYS = 30
IP_SOURCES = ["https://api.ipify.org", "https://api64.ipify.org"]


async def refresh_self_ips() -> dict:
    """Remember the portal's own public IPs (IPv4 and IPv6), so a changing home IP doesn't cause false alarms."""
    known = json.loads(db.kv_get("alerts:self_ips") or "{}")
    now = datetime.now(timezone.utc)
    async with httpx.AsyncClient(timeout=10) as h:
        for url in IP_SOURCES:
            try:
                ip = (await h.get(url)).text.strip()
                if ip and len(ip) < 60:
                    known[ip] = now.isoformat(timespec="seconds")
            except httpx.HTTPError:
                pass
    cutoff = now - timedelta(days=SELF_IP_DAYS)
    known = {ip: t for ip, t in known.items() if datetime.fromisoformat(t) >= cutoff}
    db.kv_set("alerts:self_ips", json.dumps(known))
    return known
_last_forwarding: dict[int, float] = {}


DEFAULT_OFF = {"service_incident"}


def enabled_kinds() -> set[str]:
    raw = db.kv_get("alerts:kinds")
    if not raw:
        return set(KINDS) - DEFAULT_OFF
    known = set(json.loads(db.kv_get("alerts:kinds_known") or "[]"))
    # alert types added since the last save start on (except noisy ones)
    return set(json.loads(raw)) | (set(KINDS) - known - DEFAULT_OFF)


def set_status(pk: int, kind: str, msg: str | None):
    db.kv_set(f"alerts:status:{pk}:{kind}", msg or "")


def get_status(pk: int, kind: str) -> str:
    return db.kv_get(f"alerts:status:{pk}:{kind}") or ""


def _since() -> str:
    return (datetime.now(timezone.utc) - LOOKBACK).strftime("%Y-%m-%dT%H:%M:%SZ")


def _t(iso: str | None) -> str:
    """Graph timestamp -> 'Dec 8, 2:30 PM' in the portal's time zone."""
    if not iso:
        return "?"
    try:
        d = datetime.fromisoformat(iso[:19]).replace(tzinfo=timezone.utc).astimezone(ZoneInfo(get_settings().tz))
        return d.strftime("%b %-d, %-I:%M %p")
    except ValueError:
        return iso


def _why(e: GraphError) -> str:
    m = e.message.lower()
    if e.status == 403 and ("premium" in m or "license" in m or "p1" in m or "p2" in m):
        return "Needs Entra ID P1/P2 in this tenant"
    if e.status == 403:
        return "Permission missing (Re-consent)"
    return e.message[:200]


# ---------- collectors: each returns a list of (key, title, detail) ----------

async def admin_signins(g: GraphClient, tenant) -> list:
    holders = await role_holders(tenant["tenant_id"])
    admins = [uid for uid in holders if uid != "*"]
    out = []
    for i in range(0, len(admins), 10):  # keep the $filter short
        chunk = " or ".join(f"userId eq '{u}'" for u in admins[i:i + 10])
        rows = await g.get_all("/auditLogs/signIns", params={
            "$filter": f"createdDateTime ge {_since()} and ({chunk})", "$top": "200"})
        for r in rows:
            st = r.get("status") or {}
            ok = st.get("errorCode", 0) == 0
            loc = r.get("location") or {}
            where = ", ".join(x for x in (loc.get("city"), loc.get("state"), loc.get("countryOrRegion")) if x)
            roles = ", ".join(holders.get(r.get("userId"), []))
            out.append((f"signin:{r['id']}",
                        f"Admin sign-in {'succeeded' if ok else 'FAILED'}: {r.get('userPrincipalName')}",
                        f"{roles}. {r.get('appDisplayName') or 'app?'} from {r.get('ipAddress')} ({where or 'unknown location'}) "
                        f"at {_t(r.get('createdDateTime'))}" + ("" if ok else f". Reason: {st.get('failureReason') or st.get('errorCode')}")))
    return out


async def audits(g: GraphClient, activity: str) -> list:
    return await g.get_all("/auditLogs/directoryAudits", params={
        "$filter": f"activityDateTime ge {_since()} and activityDisplayName eq '{activity}'", "$top": "200"})


def _actor(a) -> str:
    ib = a.get("initiatedBy") or {}
    return ((ib.get("user") or {}).get("userPrincipalName") or (ib.get("app") or {}).get("displayName") or "someone")


def _prop(a, name) -> str:
    for t in a.get("targetResources") or []:
        for p in t.get("modifiedProperties") or []:
            if p.get("displayName") == name:
                return (p.get("newValue") or "").strip('"')
    return ""


async def roles_added(g, tenant) -> list:
    out = []
    for act in ("Add member to role", "Add eligible member to role"):
        for a in await audits(g, act):
            target = next((t.get("userPrincipalName") or t.get("displayName") for t in a.get("targetResources") or []
                           if t.get("type") == "User"), "a user")
            role = _prop(a, "Role.DisplayName") or "a role"
            out.append((f"audit:{a['id']}", f"{target} was given {role}",
                        f"By {_actor(a)} at {_t(a.get('activityDateTime'))}" + (" (eligible via PIM)" if "eligible" in act else "")))
    return out


async def app_consents(g, tenant) -> list:
    out = []
    for a in await audits(g, "Consent to application"):
        app = next((t.get("displayName") for t in a.get("targetResources") or []), "an app")
        scope = _prop(a, "ConsentAction.Permissions")
        out.append((f"audit:{a['id']}", f"{_actor(a)} consented to {app}",
                    f"At {_t(a.get('activityDateTime'))}. {scope[:400]}"))
    return out


async def risky(g, tenant) -> list:
    rows = await g.get_all("/identityProtection/riskyUsers", params={
        "$filter": f"riskLastUpdatedDateTime ge {_since()}"})
    return [(f"risk:{r['id']}:{r.get('riskLastUpdatedDateTime')}",
             f"{r.get('userPrincipalName')} flagged {r.get('riskLevel')} risk",
             f"State: {r.get('riskState')}. Detail: {r.get('riskDetail')}. Investigate in the portal.")
            for r in rows if r.get("riskState") == "atRisk"]


async def forwarding(g, tenant) -> list:
    if time.time() - _last_forwarding.get(tenant["id"], 0) < FORWARDING_EVERY:
        return []
    _last_forwarding[tenant["id"]] = time.time()
    rows = await exo.run(tenant["tenant_id"], "forwarding") or []
    return [(f"fwd:{r['upn']}:{r['forwardTo']}".lower(), f"{r['upn']} forwards mail to {r['forwardTo']}",
             f"{r.get('type')}{', keeps a copy' if r.get('keepCopy') else ', no copy kept'}. Remove it on the Security page if unexpected.")
            for r in rows if r.get("external")]


async def app_signins(g: GraphClient, tenant) -> list:
    """Sign-ins by the portal's own app (service principal) from IPs the portal hasn't used."""
    app_id = get_settings().client_id
    rows = await g.get_all("https://graph.microsoft.com/beta/auditLogs/signIns", params={
        "$filter": f"createdDateTime ge {_since()} and appId eq '{app_id}' and "
                   "signInEventTypes/any(t: t eq 'servicePrincipal')", "$top": "200"})
    known = json.loads(db.kv_get("alerts:self_ips") or "{}")
    strange = [r for r in rows if r.get("ipAddress") and r["ipAddress"] not in known]
    if strange:  # our IP may have just changed: look again before crying wolf
        known = await refresh_self_ips()
        strange = [r for r in strange if r["ipAddress"] not in known]
    out = []
    for r in strange:
        loc = r.get("location") or {}
        where = ", ".join(x for x in (loc.get("city"), loc.get("state"), loc.get("countryOrRegion")) if x)
        out.append((f"appsignin:{r['id']}", f"Portal app signed in from unknown IP {r['ipAddress']}",
                    f"{where or 'Unknown location'} at {_t(r.get('createdDateTime'))}. The portal's known IPs: "
                    f"{', '.join(sorted(known)) or 'none yet'}. If this wasn't you, rotate the certificate now "
                    "(remove it from the app registration in Entra)."))
    return out


async def blocked_senders(g, tenant) -> list:
    from .mailchecks import blocked_alerts
    return await blocked_alerts(g, tenant)


async def suspicious_rules(g, tenant) -> list:
    from .mailchecks import scan_state
    st = scan_state(tenant["id"]) or {}
    if st.get("status") != "done":
        return []
    return [(f"rule:{r.get('mailbox')}:{r.get('id')}".lower(), f"Suspicious inbox rule in {r.get('mailbox')}",
             f"\"{r.get('name')}\": {', '.join(r['flags'])}. {(r.get('description') or '')[:250]} "
             "Check it on Security → Inbox rule scan; if the user didn't make it, use Compromised account.")
            for r in st.get("rules") or [] if r.get("flags") and r.get("enabled", True)]


async def service_incidents(g, tenant) -> list:
    from .svchealth import incident_alerts
    return await incident_alerts(g, tenant)


async def email_threats(g, tenant) -> list:
    from . import emailsec
    return await emailsec.alert_events(tenant)


COLLECTORS = {"email_threat": email_threats, "admin_signin": admin_signins, "role_added": roles_added, "app_consent": app_consents,
              "risky_user": risky, "forwarding": forwarding, "app_signin": app_signins,
              "blocked_sender": blocked_senders, "service_incident": service_incidents,
              "suspicious_rule": suspicious_rules}


async def poll_tenant(tenant, kinds: set[str]) -> list[int]:
    """Collect new events for one tenant; returns new alert ids."""
    g = GraphClient(tenant["tenant_id"])
    new_ids = []
    for kind in kinds:
        try:
            events = await COLLECTORS[kind](g, tenant)
            set_status(tenant["id"], kind, None)
        except GraphError as e:
            set_status(tenant["id"], kind, _why(e))
            continue
        except (exo.ExoError, ProviderError) as e:
            set_status(tenant["id"], kind, str(e)[:200])
            continue
        first_run = not db.kv_get(f"alerts:init:{tenant['id']}:{kind}")
        for key, title, detail in events:
            if db.alert_seen(tenant["id"], key):
                continue
            db.mark_alert_seen(tenant["id"], key)
            if not first_run:  # the first poll only learns what already exists, so you aren't flooded
                new_ids.append(db.add_alert(tenant["id"], tenant["name"], kind, title, detail))
        if first_run:
            db.kv_set(f"alerts:init:{tenant['id']}:{kind}", "1")
    return new_ids


# ---------- delivery ----------

def _email_to() -> list[str]:
    s = get_settings()
    return [a.strip() for a in (s.alert_email_to or s.digest_to).split(",") if a.strip()]


def channels() -> dict:
    s = get_settings()
    return {"email": bool(s.digest_from and _email_to()), "teams": bool(s.alert_teams_webhook)}


async def deliver(alerts: list) -> str:
    if not alerts:
        return ""
    s = get_settings()
    ch = channels()
    tz = ZoneInfo(s.tz)
    done = []
    subject = (f"[{alerts[0]['tenant']}] {alerts[0]['title']}" if len(alerts) == 1
               else f"{len(alerts)} M365 Portal alerts")
    if ch["email"]:
        rows = "".join(
            f"<tr><td style='padding:6px 10px;border-bottom:1px solid #eee'><b>{escape(a['tenant'] or '')}</b><br>"
            f"<span style='color:#667085'>{escape(KINDS.get(a['kind'], (a['kind'],))[0])}</span></td>"
            f"<td style='padding:6px 10px;border-bottom:1px solid #eee'><b>{escape(a['title'])}</b><br>{escape(a['detail'] or '')}</td></tr>"
            for a in alerts)
        html = (f"<div style='font-family:Segoe UI,Arial,sans-serif;font-size:14px'><table style='border-collapse:collapse'>{rows}</table>"
                f"<p style='color:#667085'>Sent {datetime.now(tz):%b %d %I:%M %p} · <a href='{s.base_url}/alerts'>All alerts</a></p></div>")
        try:
            g = GraphClient(s.home_tenant_id)
            await g.request("POST", f"/users/{s.digest_from}/sendMail", json={"message": {
                "subject": subject, "body": {"contentType": "HTML", "content": html},
                "toRecipients": [{"emailAddress": {"address": a}} for a in _email_to()]}, "saveToSentItems": False})
            done.append("email")
        except GraphError as e:
            log.warning("alert email failed: %s", e.message)
    if ch["teams"]:
        body = [{"type": "TextBlock", "text": subject, "weight": "Bolder", "size": "Medium", "wrap": True}]
        for a in alerts[:20]:
            body.append({"type": "TextBlock", "text": f"**{a['tenant']}** · {a['title']}", "wrap": True, "spacing": "Medium"})
            body.append({"type": "TextBlock", "text": a["detail"] or "", "wrap": True, "isSubtle": True, "spacing": "None"})
        if len(alerts) > 20:
            body.append({"type": "TextBlock", "text": f"…and {len(alerts) - 20} more", "isSubtle": True})
        card = {"type": "message", "attachments": [{"contentType": "application/vnd.microsoft.card.adaptive", "content": {
            "$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "type": "AdaptiveCard", "version": "1.4",
            "body": body, "actions": [{"type": "Action.OpenUrl", "title": "Open alerts", "url": f"{s.base_url}/alerts"}]}}]}
        try:
            async with httpx.AsyncClient(timeout=20) as h:
                r = await h.post(s.alert_teams_webhook, json=card)
            if r.status_code < 300:
                done.append("teams")
            else:
                log.warning("teams webhook %s: %s", r.status_code, r.text[:200])
        except httpx.HTTPError as e:
            log.warning("teams webhook failed: %s", e)
    return ",".join(done)


async def run_once() -> int:
    kinds = enabled_kinds()
    ids = []
    if "app_signin" in kinds:
        await refresh_self_ips()
    for t in [t for t in db.list_tenants() if t["tenant_id"]]:
        try:
            ids += await poll_tenant(t, kinds)
        except Exception:
            log.exception("alert poll failed for %s", t["domain"])
    if ids:
        rows = [dict(r) for r in db.list_alerts(500) if r["id"] in set(ids)]
        how = await deliver(rows)
        db.set_alert_delivered(ids, how or "not sent")
    return len(ids)


async def scheduler():
    await asyncio.sleep(60)
    n = 0
    while True:
        try:
            await run_once()
            n += 1
            if n % 288 == 0:
                db.prune_alert_seen()
        except Exception:
            log.exception("alerts loop")
        await asyncio.sleep(POLL_SECONDS)


# ---------- pages ----------

@router.get("/alerts")
async def alerts_page(request: Request, user=Depends(auth.current_user)):
    ts = visible_tenants(user)
    ids = {t["id"] for t in ts}
    status = []
    for t in ts:
        if not t["tenant_id"]:
            continue
        issues = {k: get_status(t["id"], k) for k in KINDS if get_status(t["id"], k)}
        if issues:
            status.append({"tenant": t, "issues": issues})
    return render(request, "alerts.html", alerts=db.list_alerts(200, ids), kinds=KINDS, enabled=enabled_kinds(),
                  self_ips=json.loads(db.kv_get("alerts:self_ips") or "{}"),
                  channels=channels(), email_to=_email_to(), status=status, tz=get_settings().tz)


@router.post("/alerts/settings")
async def alerts_settings(request: Request, kinds: list[str] = Form(default=[]), user=Depends(auth.require_admin)):
    chosen = [k for k in kinds if k in KINDS]
    db.kv_set("alerts:kinds", json.dumps(chosen))
    db.kv_set("alerts:kinds_known", json.dumps(list(KINDS)))
    db.audit(user["upn"], "alerts.settings", "ok", detail=", ".join(chosen) or "none")
    flash(request, "Alert types saved.", "ok")
    return RedirectResponse("/alerts", status_code=303)


@router.post("/alerts/test")
async def alerts_test(request: Request, user=Depends(auth.require_admin)):
    how = await deliver([{"tenant": "Test", "kind": "admin_signin", "title": "Test alert from the M365 Portal",
                          "detail": f"Sent by {user['upn']}. If you can read this, alerts are working."}])
    flash(request, f"Test alert sent via {how}." if how else
          "Nothing was sent. Set up email (DIGEST_FROM) or a Teams webhook (ALERT_TEAMS_WEBHOOK) first; see docs/ALERTS.md.",
          "ok" if how else "error")
    return RedirectResponse("/alerts", status_code=303)


@router.post("/alerts/check-now")
async def alerts_check_now(request: Request, user=Depends(auth.require_admin)):
    n = await run_once()
    flash(request, f"Checked all tenants: {n} new alert{'s' if n != 1 else ''}.", "ok")
    return RedirectResponse("/alerts", status_code=303)
