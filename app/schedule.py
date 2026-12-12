"""Scheduled checks: slow or on-demand checks re-run overnight for every connected tenant, so pages open with fresh
results. (Security findings, email domains, email security and the baseline already refresh every 4 hours with the
dashboard.) Each job can be Daily, Weekly (Sundays) or Off; they run one tenant at a time from RUN hour (local time).
Settings in kv sched:jobs; last run per job and tenant in kv sched:last:{job}:{pk}."""
import asyncio
import json
import logging
import time
from datetime import datetime
from zoneinfo import ZoneInfo

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import RedirectResponse

from . import auth, cache, db, exo
from .config import get_settings
from .graph import GraphClient
from .web import flash, render

log = logging.getLogger(__name__)
router = APIRouter()

# key: (label, what it does, default frequency)
JOBS = {
    "inbox_rules": ("Inbox rule scan", "Every mailbox's inbox rules; new suspicious rules raise an alert.", "daily"),
    "sharing": ("Sharing activity", "Audit-log search for external sharing (same period as the last manual search, "
                "30 days if none).", "daily"),
    "apps": ("App consents", "Third-party apps and their permissions.", "daily"),
    "appregs": ("App registrations", "All non-Microsoft apps with last-used dates.", "daily"),
    "guests": ("Guest review", "Guests, last sign-in, groups and Teams.", "daily"),
    "licwaste": ("License waste", "Unused seats, blocked/inactive users, overlaps, Pax8 cost.", "daily"),
    "protocols": ("Mail protocols", "POP, IMAP and SMTP AUTH per mailbox.", "weekly"),
    "sharedmb": ("Shared mailboxes", "Who can open or send as each shared mailbox.", "weekly"),
}
FREQS = {"daily": "Daily", "weekly": "Weekly (Sundays)", "off": "Off"}
DEFAULT_HOUR = 2
_running: dict = {}


def config() -> dict:
    raw = json.loads(db.kv_get("sched:jobs") or "{}")
    jobs = {k: raw.get("jobs", {}).get(k, v[2]) for k, v in JOBS.items()}
    return {"hour": int(raw.get("hour", DEFAULT_HOUR)), "jobs": jobs}


def _now() -> datetime:
    return datetime.now(ZoneInfo(get_settings().tz))


def last_run(job: str, pk: int) -> dict | None:
    raw = db.kv_get(f"sched:last:{job}:{pk}")
    return json.loads(raw) if raw else None


def due(job: str, freq: str, pk: int, now: datetime, hour: int) -> bool:
    if freq == "off" or now.hour < hour:
        return False
    if freq == "weekly" and now.weekday() != 6:
        return False
    lr = last_run(job, pk)
    return not lr or datetime.fromtimestamp(lr["at"], now.tzinfo).date() < now.date()


async def run_job(job: str, t: dict):
    pk, g = t["id"], GraphClient(t["tenant_id"])
    if job == "inbox_rules":
        from . import mailchecks
        if pk not in mailchecks._scanning:
            mailchecks._scanning.add(pk)
            await mailchecks._scan(dict(t))
        st = mailchecks.scan_state(pk) or {}
        if st.get("status") == "failed":
            raise RuntimeError(st.get("error") or "scan failed")
    elif job == "sharing":
        from . import sharing
        st = sharing.state(pk)
        if st.get("status") in ("notStarted", "running") and time.time() - st.get("started", 0) < sharing.POLL_LIMIT:
            return
        await sharing.start_search(dict(t), pk, st.get("days") or 30)
        sharing.watch(dict(t), pk)
    elif job == "apps":
        from . import apps
        d = await apps.collect(g)
        if d["error"]:
            raise RuntimeError(d["error"])
        cache.put("apps", pk, d)
    elif job == "appregs":
        from . import appregs
        d = await appregs.collect(g)
        if not d["rows"] and d["error"]:
            raise RuntimeError(d["error"])
        cache.put("appregs", pk, d)
    elif job == "guests":
        from . import guests
        d = await guests.collect(g)
        if d["error"]:
            raise RuntimeError(d["error"])
        cache.put("guests", pk, d)
    elif job == "licwaste":
        from . import licwaste
        d = await licwaste.collect(g, dict(t))
        if d["error"]:
            raise RuntimeError(d["error"])
        cache.put("licwaste", pk, d)
    elif job == "protocols":
        from .protocols import enrich
        cache.put("protocols", pk, enrich(await exo.run(t["tenant_id"], "mailProtocols", timeout=300) or {}))
    elif job == "sharedmb":
        rows = await exo.run(t["tenant_id"], "sharedMailboxes", timeout=300) or []
        rows.sort(key=lambda r: (r.get("type") != "SharedMailbox", (r.get("name") or "").lower()))
        cache.put("sharedmb", pk, {"rows": rows, "error": None})


async def run_one(job: str, t: dict):
    started = time.time()
    _running[(job, t["id"])] = started
    try:
        await run_job(job, t)
        rec = {"at": time.time(), "ok": True, "secs": round(time.time() - started)}
    except Exception as e:  # noqa: BLE001 - record and move on to the next tenant
        log.warning("scheduled %s failed for %s: %s", job, t["domain"], e)
        rec = {"at": time.time(), "ok": False, "error": str(e)[:300], "secs": round(time.time() - started)}
    finally:
        _running.pop((job, t["id"]), None)
    db.kv_set(f"sched:last:{job}:{t['id']}", json.dumps(rec))


async def tick(now: datetime | None = None):
    cfg = config()
    now = now or _now()
    for t in [t for t in db.list_tenants() if t["tenant_id"]]:
        for job, freq in cfg["jobs"].items():
            if due(job, freq, t["id"], now, cfg["hour"]):
                await run_one(job, t)   # one at a time to stay inside Microsoft's throttling limits


async def scheduler():
    await asyncio.sleep(120)
    while True:
        try:
            await tick()
        except Exception:
            log.exception("scheduled checks")
        await asyncio.sleep(600)


@router.get("/schedule")
async def schedule_page(request: Request, user=Depends(auth.require_admin)):
    cfg = config()
    tenants = [t for t in db.list_tenants() if t["tenant_id"]]
    grid = {(j, t["id"]): last_run(j, t["id"]) for j in JOBS for t in tenants}
    return render(request, "schedule.html", cfg=cfg, jobs=JOBS, freqs=FREQS, tenants=tenants, grid=grid,
                  running=set(_running), tz=get_settings().tz)


@router.post("/schedule")
async def schedule_save(request: Request, user=Depends(auth.recent_admin)):
    form = await request.form()
    hour = form.get("hour", str(DEFAULT_HOUR))
    hour = int(hour) if hour.isdigit() and 0 <= int(hour) <= 23 else DEFAULT_HOUR
    jobs = {k: (form.get(f"job_{k}") if form.get(f"job_{k}") in FREQS else v[2]) for k, v in JOBS.items()}
    db.kv_set("sched:jobs", json.dumps({"hour": hour, "jobs": jobs}))
    db.audit(user["upn"], "schedule.save", "ok", detail=f"hour {hour}; " + ", ".join(f"{k}={v}" for k, v in jobs.items()))
    flash(request, "Schedule saved.", "ok")
    return RedirectResponse("/schedule", status_code=303)


@router.post("/schedule/run")
async def schedule_run_now(request: Request, job: str = Form(...), user=Depends(auth.require_admin)):
    if job not in JOBS:
        return RedirectResponse("/schedule", status_code=303)
    tenants = [t for t in db.list_tenants() if t["tenant_id"]]

    async def go():
        for t in tenants:
            await run_one(job, t)
    asyncio.get_running_loop().create_task(go())
    db.audit(user["upn"], "schedule.run", "ok", detail=job)
    flash(request, f"{JOBS[job][0]} started for {len(tenants)} tenant{'s' if len(tenants) != 1 else ''}. "
                   "It runs in the background; refresh this page to see progress.", "ok")
    return RedirectResponse("/schedule", status_code=303)
