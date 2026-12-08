import secrets
from pathlib import Path
from urllib.parse import urlencode

from fastapi import Depends, FastAPI, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.middleware.sessions import SessionMiddleware

from . import auth, db
from .config import get_settings
from .credentials import certificate_expiry
from .graph import GraphError, tenant_summary

BASE = Path(__file__).parent
settings = get_settings()

app = FastAPI(title="M365 Portal", docs_url=None, redoc_url=None)
app.add_middleware(
    SessionMiddleware,
    secret_key=settings.session_secret,
    https_only=settings.base_url.startswith("https://"),
    same_site="lax",
    max_age=8 * 3600,
)
app.mount("/static", StaticFiles(directory=BASE / "static"), name="static")
templates = Jinja2Templates(directory=BASE / "templates")


@app.on_event("startup")
def _startup():
    db.init()


@app.exception_handler(auth.LoginRequired)
async def _login_required(request: Request, exc):
    return RedirectResponse("/login")


def render(request: Request, name: str, **ctx):
    ctx.setdefault("user", request.session.get("user"))
    return templates.TemplateResponse(request, name, ctx)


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
        tenants=db.list_tenants(),
        cert_expiry=certificate_expiry(),
    )


# ---------- Tenants ----------

@app.get("/tenants", response_class=HTMLResponse)
def tenants_page(request: Request, user=Depends(auth.current_user)):
    return render(request, "tenants.html", tenants=db.list_tenants(),
                  message=request.query_params.get("msg"))


@app.post("/tenants")
def tenants_add(request: Request, name: str = Form(...), domain: str = Form(...),
                user=Depends(auth.current_user)):
    pk = db.add_tenant(name.strip(), domain.strip().lower())
    db.audit(user["upn"], "tenant.add", "ok", tenant=domain, detail=name)
    return RedirectResponse(f"/tenants/{pk}/consent", status_code=303)


@app.get("/tenants/{pk}/consent")
def tenants_consent(request: Request, pk: int, user=Depends(auth.current_user)):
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
async def tenants_consent_callback(request: Request, user=Depends(auth.current_user)):
    q = request.query_params
    pending = request.session.pop("consent", None)
    if not pending or q.get("state") != pending["state"]:
        return RedirectResponse("/tenants?msg=Consent+session+expired,+try+again.")
    tenant = db.get_tenant(pending["pk"])
    if q.get("error") or q.get("admin_consent", "").lower() != "true":
        detail = q.get("error_description") or q.get("error") or "Consent was not granted."
        db.audit(user["upn"], "tenant.consent", "failed", tenant=tenant["domain"], detail=detail)
        return RedirectResponse("/tenants?" + urlencode({"msg": f"Consent failed: {detail}"}))

    tenant_id = q.get("tenant")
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
async def tenant_detail(request: Request, pk: int, user=Depends(auth.current_user)):
    tenant = db.get_tenant(pk)
    summary, error = None, None
    if tenant and tenant["tenant_id"]:
        try:
            summary = await tenant_summary(tenant["tenant_id"])
        except GraphError as e:
            error = e.message
    return render(request, "tenant.html", tenant=tenant, summary=summary, error=error)


@app.post("/tenants/{pk}/delete")
def tenant_delete(request: Request, pk: int, user=Depends(auth.current_user)):
    tenant = db.get_tenant(pk)
    db.delete_tenant(pk)
    db.audit(user["upn"], "tenant.remove", "ok", tenant=tenant["domain"] if tenant else str(pk))
    return RedirectResponse("/tenants?msg=Tenant+removed+from+the+portal.", status_code=303)


# ---------- Audit ----------

@app.get("/audit", response_class=HTMLResponse)
def audit_page(request: Request, user=Depends(auth.current_user)):
    return render(request, "audit.html", entries=db.recent_audit(200))


@app.get("/healthz")
def healthz():
    return {"ok": True}
