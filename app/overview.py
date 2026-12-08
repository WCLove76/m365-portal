"""All-tenants overview: a cached security/licensing summary per tenant, refreshed in the background."""
import asyncio
import json
import logging
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, Request
from fastapi.responses import RedirectResponse

from . import auth, db
from .web import flash, visible_tenants

log = logging.getLogger("overview")
router = APIRouter()
REFRESH_HOURS = 4
_running: set[int] = set()

# finding titles (app/security.py) -> overview column
MFA_GAP = {"Admins without MFA registered", "Users without MFA registered"}
NO_MFA_POLICY = "Nothing enforces MFA"
RISKY = "Users flagged as at risk"
BLOCKED_LICENSED = "Blocked users still holding licenses"


def summarize(s: dict) -> dict:
    """Shrink a digest-style tenant summary to the numbers the dashboard shows."""
    f = s["findings"]
    count = lambda titles: sum(len(x["items"]) for x in f if x["title"] in titles)
    sev = {k: sum(1 for x in f if x["severity"] == k) for k in ("critical", "high", "medium", "cleanup")}
    return {
        "checked": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "error": s["error"],
        "sev": sev,
        "no_mfa_policy": any(x["title"] == NO_MFA_POLICY for x in f),
        "mfa_gaps": count(MFA_GAP),
        "risky": count({RISKY}),
        "blocked_licensed": count({BLOCKED_LICENSED}),
        "unused": [{"name": u["name"], "free": u["total"] - u["used"]} for u in s["unused"]],
        "unused_total": sum(u["total"] - u["used"] for u in s["unused"]),
        "forwarding": None if s["forwarding"] is None else len(s["forwarding"]),
        "score": s["secure_score"],
        "top": [{"severity": x["severity"], "title": x["title"], "n": len(x["items"])} for x in f
                if x["severity"] in ("critical", "high")][:4],
    }


def cached(pk: int) -> dict | None:
    raw = db.kv_get(f"overview:{pk}")
    return json.loads(raw) if raw else None


async def refresh_tenant(tenant) -> None:
    from .digest import tenant_summary  # avoid import cycle
    if tenant["id"] in _running:
        return
    _running.add(tenant["id"])
    try:
        s = await tenant_summary(tenant)
        out = summarize(s)
        from . import cache
        if s.get("raw_security"):
            cache.put("security", tenant["id"], s["raw_security"])
        try:
            from .domains import check_tenant
            d = await check_tenant(tenant)
            cache.put("domains", tenant["id"], d)
            out["domains"] = [{"domain": x["domain"], "worst": x["worst"], "issues": x["issues"]} for x in d["domains"]]
        except Exception:
            log.exception("domain check failed for %s", tenant["domain"])
            out["domains"] = None
        out["emailsec"] = None
        try:
            from . import emailsec
            from .emailsec_base import connected
            if connected(tenant["id"]):
                out["emailsec"] = (await emailsec.overview_data(tenant["id"], refresh=True))["summary"]
        except Exception:
            log.exception("email security check failed for %s", tenant["domain"])
        try:
            from . import baseline
            await baseline.refresh(tenant)
        except Exception:
            log.exception("baseline check failed for %s", tenant["domain"])
        db.kv_set(f"overview:{tenant['id']}", json.dumps(out, default=str))
        try:
            from . import baseline
            snap = {k: out.get(k) for k in ("sev", "mfa_gaps", "risky", "blocked_licensed", "unused_total", "forwarding", "score", "emailsec")}
            snap["baseline"] = baseline.score(tenant["id"], baseline.cached(tenant["id"]))
            snap["findings"] = [{"title": f["title"], "severity": f["severity"], "n": len(f.get("items") or [])}
                                for f in s["findings"]]
            db.save_snapshot(tenant["id"], out["checked"][:10], snap)
        except Exception:
            log.exception("snapshot failed for %s", tenant["domain"])
    except Exception as e:  # keep the last good result, note the failure
        log.exception("overview refresh failed for %s", tenant["domain"])
        old = cached(tenant["id"]) or {}
        old.update(refresh_error=str(e)[:300])
        db.kv_set(f"overview:{tenant['id']}", json.dumps(old, default=str))
    finally:
        _running.discard(tenant["id"])


async def refresh_all() -> None:
    for t in [t for t in db.list_tenants() if t["tenant_id"]]:
        await refresh_tenant(t)  # one at a time to stay inside Microsoft's throttling limits


def is_stale(c: dict | None) -> bool:
    if not c or "checked" not in c:
        return True
    age = datetime.now(timezone.utc) - datetime.fromisoformat(c["checked"])
    return age.total_seconds() > REFRESH_HOURS * 3600


async def scheduler():
    await asyncio.sleep(30)
    while True:
        try:
            for t in [t for t in db.list_tenants() if t["tenant_id"]]:
                if is_stale(cached(t["id"])):
                    await refresh_tenant(t)
        except Exception:
            log.exception("overview scheduler")
        await asyncio.sleep(600)


def rows_for(user) -> list[dict]:
    """Dashboard rows, worst tenant first."""
    rows = []
    for t in visible_tenants(user):
        c = cached(t["id"]) if t["tenant_id"] else None
        score = 0
        if c and c.get("sev"):
            score = c["sev"]["critical"] * 1000 + c["sev"]["high"] * 100 + c["sev"]["medium"] * 10 + c["sev"]["cleanup"]
        from . import baseline
        bl = baseline.score(t["id"], baseline.cached(t["id"])) if t["tenant_id"] else None
        rows.append({"t": t, "c": c, "running": t["id"] in _running, "score": score, "bl": bl})
    rows.sort(key=lambda r: (not r["t"]["tenant_id"], -r["score"], r["t"]["name"].lower()))
    return rows


def totals(rows) -> dict:
    cs = [r["c"] for r in rows if r["c"] and r["c"].get("sev")]
    return {
        "tenants": len(rows),
        "attention": sum(1 for c in cs if c["sev"]["critical"] or c["sev"]["high"]),
        "risky": sum(c["risky"] for c in cs),
        "mfa_gaps": sum(c["mfa_gaps"] for c in cs),
        "unused": sum(c["unused_total"] for c in cs),
        "running": any(r["running"] for r in rows),
    }


@router.post("/overview/refresh")
async def refresh(request: Request, user=Depends(auth.current_user)):
    ts = [t for t in visible_tenants(user) if t["tenant_id"]]

    async def go():
        for t in ts:
            await refresh_tenant(t)
    asyncio.create_task(go())
    flash(request, "Refreshing all tenants in the background. This takes about 30 seconds per tenant.", "ok")
    return RedirectResponse("/", status_code=303)
