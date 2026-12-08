"""Shared template rendering and small request helpers."""
from pathlib import Path

from fastapi import HTTPException, Request
from fastapi.templating import Jinja2Templates

from . import db

templates = Jinja2Templates(directory=Path(__file__).parent / "templates")
VERSION = (Path(__file__).parent / "VERSION").read_text().strip()
templates.env.globals["version"] = VERSION
templates.env.globals["data_check_on"] = lambda pk: db.get_data_check_settings(pk, [])["enabled"]


def flash(request: Request, message: str, kind: str = "notice"):
    request.session.setdefault("flash", []).append({"kind": kind, "text": message})


def render(request: Request, name: str, **ctx):
    ctx.setdefault("user", request.session.get("user"))
    ctx["flashes"] = request.session.pop("flash", [])
    return templates.TemplateResponse(request, name, ctx)


def connected_tenant(pk: int):
    tenant = db.get_tenant(pk)
    if not tenant:
        raise HTTPException(404, "Tenant not found")
    if not tenant["tenant_id"]:
        raise HTTPException(400, "This tenant hasn't granted consent yet")
    return tenant
