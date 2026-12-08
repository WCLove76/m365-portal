"""Nightly copy of the portal database to BACKUP_DIR (a folder on the server), keeping 30 days.

Uses SQLite's online backup, so it's safe while the portal is running. The certificate key and the stack's
environment variables are deliberately not included (see the Backups help article).
"""
import asyncio
import json
import logging
import sqlite3
import time
from datetime import datetime

from fastapi import APIRouter, Depends, Request
from fastapi.responses import RedirectResponse

from . import auth, db
from .config import get_settings
from .web import flash, render

log = logging.getLogger(__name__)
router = APIRouter()
KEEP_DAYS = 30
RUN_HOUR = 2  # local time


def status() -> dict:
    try:
        return json.loads(db.kv_get("backup:last") or "{}")
    except ValueError:
        return {}


def run_backup() -> dict:
    folder = get_settings().backup_dir
    st = {"at": time.time()}
    try:
        folder.mkdir(parents=True, exist_ok=True)
        dest = folder / f"portal-{datetime.now():%Y-%m-%d}.db"
        tmp = dest.with_suffix(".tmp")
        src = sqlite3.connect(get_settings().data_dir / "portal.db")
        out = sqlite3.connect(tmp)
        try:
            src.backup(out)
        finally:
            out.close()
            src.close()
        tmp.chmod(0o600)
        tmp.replace(dest)
        cutoff = time.time() - KEEP_DAYS * 86400
        for f in folder.glob("portal-*.db"):
            if f.stat().st_mtime < cutoff:
                f.unlink()
        st.update(ok=True, file=dest.name, size=dest.stat().st_size)
    except Exception as e:
        log.exception("database backup failed")
        hint = " The folder isn't writable by the portal: on the server run the commands in Help → Backups." \
            if isinstance(e, PermissionError) else ""
        st.update(ok=False, error=f"{e}{hint}"[:300])
    db.kv_set("backup:last", json.dumps(st))
    return st


def files() -> list[dict]:
    folder = get_settings().backup_dir
    try:
        return sorted(({"name": f.name, "size": f.stat().st_size, "at": f.stat().st_mtime}
                       for f in folder.glob("portal-*.db")), key=lambda x: x["name"], reverse=True)
    except OSError:
        return []


def warning() -> str | None:
    """Shown to admins on the dashboard when the last backup failed or is more than 2 days old."""
    st = status()
    if not st:
        return None
    if not st.get("ok"):
        return f"Last database backup failed: {st.get('error')}"
    if time.time() - st["at"] > 2 * 86400:
        return "The database hasn't been backed up for more than 2 days."
    return None


async def scheduler():
    await asyncio.sleep(60)
    while True:
        try:
            st = status()
            now = datetime.now()
            due = not st or (now.hour >= RUN_HOUR and datetime.fromtimestamp(st["at"]).date() < now.date())
            if due:
                await asyncio.to_thread(run_backup)
        except Exception:
            log.exception("backup scheduler")
        await asyncio.sleep(600)


@router.get("/backups")
async def backups_page(request: Request, user=Depends(auth.require_admin)):
    return render(request, "backups.html", st=status(), files=files(), keep=KEEP_DAYS,
                  folder=str(get_settings().backup_dir), user=user)


@router.post("/backups/run")
async def backups_run(request: Request, user=Depends(auth.require_admin)):
    st = await asyncio.to_thread(run_backup)
    db.audit(user["upn"], "backup.run", "ok" if st.get("ok") else "failed", detail=st.get("file") or st.get("error"))
    flash(request, f"Backed up to {st['file']}." if st.get("ok") else f"Backup failed: {st.get('error')}",
          "ok" if st.get("ok") else "error")
    return RedirectResponse("/backups", status_code=303)
