"""Shared template rendering and small request helpers."""
from pathlib import Path

from fastapi import HTTPException, Request
from fastapi.templating import Jinja2Templates

from . import db

templates = Jinja2Templates(directory=Path(__file__).parent / "templates")
VERSION = (Path(__file__).parent / "VERSION").read_text().strip()
templates.env.globals["version"] = VERSION
def _pax8_on():
    from .pax8 import configured
    return configured()


templates.env.globals["pax8_on"] = _pax8_on
# Which help article explains each tenant tab (the ? link in the tab bar).
HELP_FOR_SECTION = {
    "users": "users", "groups": "users", "shared-mailboxes": "users", "message-trace": "exchange", "messages": "exchange", "cases": "exchange", "security": "security", "sharing": "sharing",
    "domains": "email-domains", "baseline": "baseline", "settings": "tenant-settings", "data-check": "data-check",
    "offboard": "offboarding", "investigate": "investigate", "": "licenses", "licenses": "licenses",
    "new": "new-users", "import": "new-users", "report": "client-report", "email-security": "email-security", "onedrive-archive": "offboarding",
}
templates.env.globals["help_article"] = lambda sec: HELP_FOR_SECTION.get(sec, "getting-started")
templates.env.globals["emailsec_on"] = lambda pk: __import__("app.emailsec_base", fromlist=["x"]).connected(pk)
def _es_info(pk):
    from .emailsec_base import caps, get_config, module
    cfg = get_config(pk)
    if not cfg:
        return {"caps": set(), "name": "", "console": ""}
    mod = module(cfg["provider"])
    return {"caps": caps(cfg["provider"]), "name": mod.NAME,
            "console": mod.console_url(cfg) if hasattr(mod, "console_url") else ""}


templates.env.globals["emailsec_info"] = _es_info
templates.env.globals["data_check_on"] = lambda pk: db.get_data_check_settings(pk, [])["enabled"]


def _localdt(iso, fmt="%b %-d, %Y %-I:%M %p"):
    """UTC ISO string -> the portal's time zone (TZ)."""
    from datetime import datetime, timezone
    from zoneinfo import ZoneInfo
    from .config import get_settings
    if not iso:
        return ""
    try:
        d = datetime.fromisoformat(str(iso).replace("Z", "+00:00"))
        if d.tzinfo is None:
            d = d.replace(tzinfo=timezone.utc)
        return d.astimezone(ZoneInfo(get_settings().tz)).strftime(fmt)
    except ValueError:
        return str(iso)


templates.env.filters["localdt"] = _localdt


def _localts(epoch):
    from datetime import datetime, timezone
    return _localdt(datetime.fromtimestamp(float(epoch), timezone.utc).isoformat()) if epoch else ""


templates.env.filters["localts"] = _localts


def flash(request: Request, message: str, kind: str = "notice"):
    request.session.setdefault("flash", []).append({"kind": kind, "text": message})


def render(request: Request, name: str, **ctx):
    if "user" not in ctx:
        from .auth import role_for
        u = request.session.get("user")
        ctx["user"] = {**u, "is_admin": role_for(u["upn"]) == "admin"} if u else None
    if ctx["user"] and "nav_tenants" not in ctx:
        try:
            ctx["nav_tenants"] = visible_tenants(ctx["user"])
        except Exception:
            ctx["nav_tenants"] = []
    pk = request.path_params.get("pk")
    ctx.setdefault("current_tenant_id", int(pk) if pk and str(pk).isdigit() else None)
    ctx["flashes"] = request.session.pop("flash", [])
    return templates.TemplateResponse(request, name, ctx)


def visible_tenant(pk: int, user: dict):
    """The tenant, if this portal user may see it (admin-only tenants are hidden from technicians)."""
    tenant = db.get_tenant(pk)
    if not tenant or (tenant["admin_only"] and not user["is_admin"]):
        raise HTTPException(404, "Tenant not found")
    return tenant


def visible_tenants(user: dict):
    return [t for t in db.list_tenants() if user["is_admin"] or not t["admin_only"]]


def connected_tenant(pk: int, user: dict):
    tenant = visible_tenant(pk, user)
    if not tenant["tenant_id"]:
        raise HTTPException(400, "This tenant hasn't granted consent yet")
    return tenant
