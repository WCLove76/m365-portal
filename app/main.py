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
from . import backup, reports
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
    max_age=8 * 3600,
)
app.add_middleware(HardeningMiddleware, base_url=settings.base_url)
app.mount("/static", StaticFiles(directory=BASE / "static"), name="static")
app.include_router(bulk.router)
app.include_router(users.router)
app.include_router(exchange.router)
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


@app.on_event("startup")
async def _startup():
    db.init()
    app.state.digest_task = asyncio.create_task(digest.scheduler())
    app.state.overview_task = asyncio.create_task(overview.scheduler())
    app.state.alerts_task = asyncio.create_task(alerts.scheduler())
    app.state.backup_task = asyncio.create_task(backup.scheduler())


@app.exception_handler(auth.LoginRequired)
async def _login_required(request: Request, exc):
    return RedirectResponse("/login")


@app.exception_handler(auth.AdminRequired)
async def _admin_required(request: Request, exc):
    flash(request, "That page is for portal admins only.", "error")
    return RedirectResponse("/", status_code=303)


# ---------- Sign-in ----------

@app.get("/login", response_class=HTMLResponse)
def login_page(request: Request):
    return render(request, "login.html", error=request.query_params.get("error"))


@app.get("/login/start")
def login_start(request: Request):
    return RedirectResponse(auth.start_login(request))


@app.get("/auth/callback")
def auth_callback(request: Request):
    error = auth.finish_login(request)
    if error:
        db.audit("anonymous", "sign-in", "denied", detail=error)
        return RedirectResponse("/login?" + urlencode({"error": error}))
    db.audit(request.session["user"]["upn"], "sign-in", "ok")
    return RedirectResponse("/")


@app.get("/logout")
def logout(request: Request):
    request.session.clear()
    return RedirectResponse("/login")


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
def tenant_delete(request: Request, pk: int, user=Depends(auth.require_admin)):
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
                     user=Depends(auth.require_admin)):
    upn = upn.strip().lower()
    role = "admin" if role == "admin" else "technician"
    db.set_portal_user(upn, role, user["upn"])
    db.audit(user["upn"], "portal.user_set", "ok", target=upn, detail=role)
    flash(request, f"{upn} can sign in as {role}.", "ok")
    return RedirectResponse("/portal-users", status_code=303)


@app.post("/portal-users/remove")
def portal_users_remove(request: Request, upn: str = Form(...), user=Depends(auth.require_admin)):
    db.remove_portal_user(upn)
    db.audit(user["upn"], "portal.user_remove", "ok", target=upn)
    flash(request, f"{upn} removed. They're signed out on their next click.", "ok")
    return RedirectResponse("/portal-users", status_code=303)


@app.get("/healthz")
def healthz():
    return {"ok": True, "version": VERSION}
