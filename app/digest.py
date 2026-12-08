"""Weekly security digest across all tenants, emailed to the admin."""
import asyncio
import logging
from datetime import datetime
from zoneinfo import ZoneInfo

from fastapi import APIRouter, Depends, Request
from fastapi.responses import HTMLResponse, RedirectResponse

from . import auth, db, exo
from .config import get_settings
from .graph import GraphClient, GraphError
from .security import run_checks
from .web import VERSION, flash, render, templates

log = logging.getLogger("digest")
router = APIRouter()
DAYS = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"]


async def tenant_summary(tenant) -> dict:
    out = {"tenant": tenant, "error": None, "findings": [], "secure_score": None, "forwarding": None, "unused": []}
    try:
        res = await run_checks(tenant)
        out["raw_security"] = res
        out["findings"] = [f for f in res["findings"] if f["severity"] in ("critical", "high", "medium", "cleanup")]
        out["secure_score"] = res["secure_score"]
        g = GraphClient(tenant["tenant_id"])
        from .users import sku_map
        out["unused"] = [s for s in (await sku_map(g)).values()
                         if s["total"] - s["used"] > 0 and s["total"] < 10000]  # skip free/viral SKUs
    except GraphError as e:
        out["error"] = e.message
    try:
        rows = await exo.run(tenant["tenant_id"], "forwarding") or []
        out["forwarding"] = [r for r in rows if r.get("external")]
    except exo.ExoError:
        out["forwarding"] = None
    return out


async def build() -> list[dict]:
    tenants = [t for t in db.list_tenants() if t["tenant_id"]]
    results = []
    for t in tenants:  # one at a time to stay well inside Microsoft's throttling limits
        results.append(await tenant_summary(t))
    return results


def render_html(summaries: list[dict]) -> str:
    return templates.get_template("digest_email.html").render(
        summaries=summaries, base_url=get_settings().base_url, version=VERSION,
        when=datetime.now(ZoneInfo(get_settings().tz)).strftime("%A %b %d, %Y"))


async def send(html: str) -> None:
    s = get_settings()
    g = GraphClient(s.home_tenant_id)
    await g.request("POST", f"/users/{s.digest_from}/sendMail", json={
        "message": {
            "subject": f"M365 Portal weekly security digest ({datetime.now().strftime('%b %d')})",
            "body": {"contentType": "HTML", "content": html},
            "toRecipients": [{"emailAddress": {"address": a.strip()}} for a in s.digest_to.split(",") if a.strip()],
        },
        "saveToSentItems": False,
    })


async def scheduler():
    """Checks every 10 minutes whether the weekly digest is due."""
    s = get_settings()
    if not (s.digest_to and s.digest_from):
        return
    while True:
        try:
            now = datetime.now(ZoneInfo(s.tz))
            week = now.strftime("%G-W%V")
            due = DAYS[now.weekday()] == s.digest_day.lower()[:3] and now.hour >= s.digest_hour
            if due and db.kv_get("digest_last_week") != week:
                db.kv_set("digest_last_week", week)  # mark first so a crash doesn't send repeatedly
                html = render_html(await build())
                await send(html)
                db.audit("system", "digest.send", "ok", detail=s.digest_to)
        except Exception as e:  # never let the loop die
            log.exception("digest failed")
            db.audit("system", "digest.send", "failed", detail=str(e)[:500])
        await asyncio.sleep(600)


@router.get("/digest", response_class=HTMLResponse)
async def digest_preview(request: Request, user=Depends(auth.require_admin)):
    html = render_html(await build())
    s = get_settings()
    return render(request, "digest_preview.html", html=html, configured=bool(s.digest_to and s.digest_from),
                  settings=s, last=db.kv_get("digest_last_week"))


@router.post("/digest/send")
async def digest_send_now(request: Request, user=Depends(auth.require_admin)):
    s = get_settings()
    if not (s.digest_to and s.digest_from):
        flash(request, "Set DIGEST_TO and DIGEST_FROM in the stack first (see docs/DIGEST.md).", "error")
        return RedirectResponse("/digest", status_code=303)
    try:
        await send(render_html(await build()))
        db.audit(user["upn"], "digest.send", "ok", detail=s.digest_to)
        flash(request, f"Digest sent to {s.digest_to}.", "ok")
    except GraphError as e:
        db.audit(user["upn"], "digest.send", "failed", detail=e.message)
        flash(request, f"Sending failed: {e.message}. Check the mailbox permission steps in docs/DIGEST.md.", "error")
    return RedirectResponse("/digest", status_code=303)
