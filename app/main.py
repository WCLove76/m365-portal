import logging
import secrets
from pathlib import Path
from urllib.parse import urlencode

from fastapi import Depends, FastAPI, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from starlette.middleware.sessions import SessionMiddleware

import asyncio
import re

from . import alerts, auth, baseline, bulk, cache, db, onedrive, digest, domains, exchange, investigate, offboard, overview, pax8, security, sharing, users
from . import help as helpdocs
from . import backup, client_report, emailsec, reports, research, cases, compromise, mailchecks, apps, guests, licwaste, svchealth, mailgroups, appregs, schedule, protocols
from .hardening import HardeningMiddleware
from .config import get_settings
from .credentials import certificate_expiry, key_file_warning
from .graph import GraphError, tenant_summary
from .web import VERSION, flash, render, visible_tenant, visible_tenants

BASE = Path(__file__).parent
settings = get_settings()

app = FastAPI(title="M365 Portal", version=VERSION, docs_url=None, redoc_url=None, openapi_url=None)
app.add_middleware(
    SessionMiddleware,
    secret_key=settings.session_secret,
    https_only=settings.base_url.startswith("https://"),
    same_site="lax",
    max_age=settings.session_hours * 3600,
)
app.add_middleware(HardeningMiddleware, base_url=settings.base_url)
app.mount("/static", StaticFiles(directory=BASE / "static"), name="static")
app.include_router(bulk.router)
app.include_router(users.router)
app.include_router(exchange.router)
app.include_router(research.router)
app.include_router(cases.router)
app.include_router(compromise.router)
app.include_router(mailchecks.router)
app.include_router(apps.router)
app.include_router(guests.router)
app.include_router(licwaste.router)
app.include_router(svchealth.router)
app.include_router(mailgroups.router)
app.include_router(appregs.router)
app.include_router(schedule.router)
app.include_router(protocols.router)
app.include_router(security.router)
app.include_router(offboard.router)
app.include_router(investigate.router)
app.include_router(digest.router)
app.include_router(pax8.router)
app.include_router(overview.router)
app.include_router(domains.router)
app.include_router(alerts.router)
app.include_router(baseline.router)
app.include_router(onedrive.router)
app.include_router(sharing.router)
app.include_router(helpdocs.router)
app.include_router(reports.router)
app.include_router(backup.router)
app.include_router(client_report.router)
app.include_router(emailsec.router)


@app.on_event("startup")
async def _startup():
    db.init()
    app.state.digest_task = asyncio.create_task(digest.scheduler())
    app.state.overview_task = asyncio.create_task(overview.scheduler())
    app.state.alerts_task = asyncio.create_task(alerts.scheduler())
    app.state.backup_task = asyncio.create_task(backup.scheduler())
    app.state.schedule_task = asyncio.create_task(schedule.scheduler())
    from . import skus
    app.state.skus_task = asyncio.create_task(skus.scheduler())


@app.exception_handler(auth.LoginRequired)
async def _login_required(request: Request, exc):
    return RedirectResponse("/login")


@app.exception_handler(auth.ReauthRequired)
async def _reauth_required(request: Request, exc):
    # Come back to the page the button was on; the person clicks it again after confirming.
    if request.method == "GET":  # a page that leads to dangerous actions: confirm first, then open it
        nxt = request.url.path + (f"?{request.url.query}" if request.url.query else "")
    else:
        ref = request.headers.get("referer", "")
        base = settings.base_url.rstrip("/")
        nxt = ref[len(base):] if ref.startswith(base + "/") else "/"
    if not nxt.startswith("/") or nxt.startswith("//") or "\\" in nxt:
        nxt = "/"
    request.session["reauth_next"] = nxt
    return RedirectResponse("/login/start?reauth=1", status_code=303)


@app.exception_handler(GraphError)
async def _graph_error(request: Request, exc: GraphError):
    """Microsoft hiccups (throttling, timeouts, a missing permission) get a page with Try again, not a bare 500."""
    logging.getLogger("app").warning("Graph error on %s: %s %s", request.url.path, exc.status, exc.message)
    busy = exc.status in (429, 500, 502, 503, 504)
    resp = render(request, "error.html", path=request.url.path, message=exc.message, busy=busy)
    resp.status_code = 502 if busy else 500
    return resp


@app.exception_handler(Exception)
async def _unexpected(request: Request, exc: Exception):
    """Log the full error with a short reference; show the reason only to signed-in portal users."""
    ref = secrets.token_hex(3)
    logging.getLogger("app").exception("Unhandled error [ref %s] on %s", ref, request.url.path)
    from html import escape
    try:
        signed_in = bool(request.session.get("user"))
    except Exception:  # session not available this early
        signed_in = False
    reason = f"<p>{escape(type(exc).__name__)}: {escape(str(exc))[:300]}</p>" if signed_in else ""
    return HTMLResponse(
        "<!doctype html><meta charset=utf-8><title>Something went wrong</title>"
        "<body style='font-family:Segoe UI,Arial,sans-serif;max-width:640px;margin:60px auto;color:#1d2939'>"
        "<h1 style='font-size:20px'>Something went wrong loading this page</h1>" + reason +
        f"<p><a href='{escape(request.url.path)}'>Try again</a> · <a href='/'>Dashboard</a></p>"
        f"<p style='color:#667085;font-size:13px'>Reference {ref}: the full details are in the portal's container log.</p>",
        status_code=500)


@app.exception_handler(auth.AdminRequired)
async def _admin_required(request: Request, exc):
    flash(request, "That page is for portal admins only.", "error")
    return RedirectResponse("/", status_code=303)


# ---------- Sign-in ----------

@app.get("/login", response_class=HTMLResponse)
def login_page(request: Request):
    return render(request, "login.html", error=request.query_params.get("error"))


@app.get("/login/start")
def login_start(request: Request, reauth: int = 0):
    return RedirectResponse(auth.start_login(request, reauth=bool(reauth)))


@app.get("/auth/callback")
def auth_callback(request: Request):
    reauth = bool(request.session.get("reauth"))
    error = auth.finish_login(request)
    ip = request.headers.get("cf-connecting-ip") or (request.client.host if request.client else "")
    if error:
        db.audit("anonymous", "sign-in", "denied", detail=f"{error} (from {ip})")
        return RedirectResponse("/login?" + urlencode({"error": error}))
    db.audit(request.session["user"]["upn"], "sign-in.confirm" if reauth else "sign-in", "ok", detail=f"from {ip}")
    if reauth:
        flash(request, f"Confirmed. For the next {settings.reauth_minutes} minutes you won't be asked again"
                       " (click the button again if you were in the middle of something).", "ok")
        return RedirectResponse(request.session.pop("reauth_next", "/") or "/", status_code=303)
    return RedirectResponse("/")


@app.get("/logout")
def logout(request: Request):
    request.session.clear()
    return RedirectResponse("/login")


@app.post("/logout/everywhere")
def logout_everywhere(request: Request, user=Depends(auth.current_user)):
    auth.end_all_sessions(user["upn"])
    db.audit(user["upn"], "portal.sign_out_everywhere", "ok", target=user["upn"])
    request.session.clear()
    return RedirectResponse("/login", status_code=303)


# ---------- Dashboard ----------

@app.get("/", response_class=HTMLResponse)
def dashboard(request: Request, user=Depends(auth.current_user)):
    return render(
        request, "index.html",
        tenants=visible_tenants(user),
        rows=(rows := overview.rows_for(user)),
        totals=overview.totals(rows),
        cert_expiry=certificate_expiry(),
        key_warning=(key_file_warning() or backup.warning()) if user["is_admin"] else None,
    )


# ---------- Tenants ----------

@app.get("/tenants", response_class=HTMLResponse)
def tenants_page(request: Request, user=Depends(auth.current_user)):
    return render(request, "tenants.html", tenants=visible_tenants(user),
                  message=request.query_params.get("msg"))


@app.post("/tenants")
def tenants_add(request: Request, name: str = Form(...), domain: str = Form(...),
                user=Depends(auth.require_admin)):
    pk = db.add_tenant(name.strip(), domain.strip().lower())
    db.audit(user["upn"], "tenant.add", "ok", tenant=domain, detail=name)
    return RedirectResponse(f"/tenants/{pk}/consent", status_code=303)


@app.get("/tenants/{pk}/consent")
def tenants_consent(request: Request, pk: int, user=Depends(auth.require_admin)):
    """Send a client's Global Admin to Microsoft's admin consent page for this app."""
    tenant = db.get_tenant(pk)
    state = secrets.token_urlsafe(16)
    request.session["consent"] = {"state": state, "pk": pk}
    query = urlencode({
        "client_id": settings.client_id,
        "redirect_uri": settings.consent_redirect_uri,
        "state": state,
    })
    return RedirectResponse(f"https://login.microsoftonline.com/{tenant['domain']}/adminconsent?{query}")


@app.get("/tenants/consent-callback")
async def tenants_consent_callback(request: Request, user=Depends(auth.require_admin)):
    q = request.query_params
    pending = request.session.pop("consent", None)
    if not pending or q.get("state") != pending["state"]:
        return RedirectResponse("/tenants?msg=Consent+session+expired,+try+again.")
    tenant = db.get_tenant(pending["pk"])
    if q.get("error") or q.get("admin_consent", "").lower() != "true":
        detail = q.get("error_description") or q.get("error") or "Consent was not granted."
        db.audit(user["upn"], "tenant.consent", "failed", tenant=tenant["domain"], detail=detail)
        return RedirectResponse("/tenants?" + urlencode({"msg": f"Consent failed: {detail}"}))

    tenant_id = q.get("tenant") or ""
    if not re.fullmatch(r"[0-9a-fA-F-]{36}", tenant_id):
        return RedirectResponse("/tenants?" + urlencode({"msg": "Consent returned an invalid tenant ID."}))
    try:
        summary = await tenant_summary(tenant_id)
    except GraphError as e:
        # Consent can take a minute to propagate; keep the tenant ID so you can retest.
        db.mark_consented(tenant["id"], tenant_id)
        return RedirectResponse("/tenants?" + urlencode({
            "msg": f"Consent recorded, but the first connection test failed ({e.message}). "
                   "Wait a minute and open the tenant to retest."}))
    if tenant["domain"] not in [d.lower() for d in summary["domains"]]:
        db.audit(user["upn"], "tenant.consent", "mismatch", tenant=tenant["domain"], detail=tenant_id)
        return RedirectResponse("/tenants?" + urlencode({
            "msg": f"Consent came from {summary['display_name']}, which doesn't own "
                   f"{tenant['domain']}. Make sure the admin signs in to the right tenant."}))
    db.mark_consented(tenant["id"], tenant_id)
    db.audit(user["upn"], "tenant.consent", "ok", tenant=tenant["domain"], detail=tenant_id)
    return RedirectResponse(f"/tenants/{tenant['id']}", status_code=303)


@app.get("/tenants/{pk}", response_class=HTMLResponse)
async def tenant_detail(request: Request, pk: int, refresh: int = 0, user=Depends(auth.current_user)):
    tenant = visible_tenant(pk, user)
    summary, error, updated = None, None, None
    if tenant and tenant["tenant_id"]:
        c = None if refresh else cache.get("licenses", pk)
        if c:
            summary, updated = c["data"], c["at"]
        else:
            try:
                summary = await tenant_summary(tenant["tenant_id"])
                updated = cache.put("licenses", pk, summary)["at"]
            except GraphError as e:
                error = e.message
    return render(request, "tenant.html", tenant=tenant, summary=summary, error=error, updated=updated)


@app.post("/tenants/{pk}/delete")
def tenant_delete(request: Request, pk: int, user=Depends(auth.recent_admin)):
    tenant = db.get_tenant(pk)
    db.delete_tenant(pk)
    db.audit(user["upn"], "tenant.remove", "ok", tenant=tenant["domain"] if tenant else str(pk))
    return RedirectResponse("/tenants?msg=Tenant+removed+from+the+portal.", status_code=303)


# ---------- Audit ----------

@app.get("/audit", response_class=HTMLResponse)
def audit_page(request: Request, user=Depends(auth.require_admin)):
    return render(request, "audit.html", entries=db.recent_audit(200))


# ---------- Portal users (admins only) ----------

@app.get("/portal-users", response_class=HTMLResponse)
def portal_users_page(request: Request, user=Depends(auth.require_admin)):
    return render(request, "portal_users.html", users=db.list_portal_users(),
                  server_admins=sorted(settings.allowed_user_set))


@app.post("/portal-users")
def portal_users_add(request: Request, upn: str = Form(...), role: str = Form(...),
                     user=Depends(auth.recent_admin)):
    upn = upn.strip().lower()
    role = "admin" if role == "admin" else "technician"
    db.set_portal_user(upn, role, user["upn"])
    db.audit(user["upn"], "portal.user_set", "ok", target=upn, detail=role)
    flash(request, f"{upn} can sign in as {role}.", "ok")
    return RedirectResponse("/portal-users", status_code=303)


@app.post("/portal-users/remove")
def portal_users_remove(request: Request, upn: str = Form(...), user=Depends(auth.recent_admin)):
    db.remove_portal_user(upn)
    auth.end_all_sessions(upn)
    db.audit(user["upn"], "portal.user_remove", "ok", target=upn)
    flash(request, f"{upn} removed. They're signed out on their next click.", "ok")
    return RedirectResponse("/portal-users", status_code=303)


@app.post("/portal-users/sign-out")
def portal_users_sign_out(request: Request, upn: str = Form(...), user=Depends(auth.require_admin)):
    auth.end_all_sessions(upn)
    db.audit(user["upn"], "portal.sign_out_everywhere", "ok", target=upn)
    flash(request, f"{upn} is signed out of the portal everywhere.", "ok")
    return RedirectResponse("/portal-users", status_code=303)


@app.get("/favicon.ico", include_in_schema=False)
def favicon():
    return RedirectResponse("/static/favicon.svg", status_code=301)


@app.get("/healthz")
def healthz():
    return {"ok": True, "version": VERSION}
