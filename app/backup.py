"""Nightly copy of the portal database to /data/backups, plus a copy on the NAS (BACKUP_COPY_DIR), keeping 30 days each.

Uses SQLite's online backup, so it's safe while the portal is running. The certificate key and the stack's
environment variables are deliberately not included (see the Backups help article).
"""
import asyncio
import json
import shutil
import logging
import sqlite3
import time
from datetime import datetime
from pathlib import Path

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


def _prune(folder: Path):
    cutoff = time.time() - KEEP_DAYS * 86400
    for f in folder.glob("portal-*.db"):
        if f.stat().st_mtime < cutoff:
            f.unlink()


def nas_dir() -> Path | None:
    d = get_settings().backup_copy_dir
    return Path(d) if d else None


def run_backup() -> dict:
    folder = (get_settings().data_dir / "backups")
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
        _prune(folder)
        st.update(ok=True, file=dest.name, size=dest.stat().st_size)
    except Exception as e:
        log.exception("database backup failed")
        st.update(ok=False, error=str(e)[:300])
        db.kv_set("backup:last", json.dumps(st))
        return st
    nas = nas_dir()
    if nas:
        try:  # a NAS that's down never stops the local backup
            if not nas.is_dir():
                raise OSError(f"{nas} isn't available (is the NAS share mounted?)")
            shutil.copyfile(dest, nas / dest.name)
            _prune(nas)
            st["nas"] = True
        except Exception as e:
            log.exception("copying the backup to the NAS failed")
            st.update(nas=False, nas_error=str(e)[:300])
    db.kv_set("backup:last", json.dumps(st))
    return st


def files(folder: Path | None = None) -> list[dict]:
    folder = folder or (get_settings().data_dir / "backups")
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
    if st.get("nas") is False:
        return f"Last database backup was saved on the server but not copied to the NAS: {st.get('nas_error')}"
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
    nas = nas_dir()
    return render(request, "backups.html", st=status(), files=files(), keep=KEEP_DAYS, nas=str(nas) if nas else None,
                  nas_files=files(nas) if nas else [], user=user)


@router.post("/backups/run")
async def backups_run(request: Request, user=Depends(auth.require_admin)):
    st = await asyncio.to_thread(run_backup)
    db.audit(user["upn"], "backup.run", "ok" if st.get("ok") else "failed", detail=st.get("file") or st.get("error"))
    if not st.get("ok"):
        flash(request, f"Backup failed: {st.get('error')}", "error")
    elif st.get("nas") is False:
        flash(request, f"Saved {st['file']} on the server, but copying it to the NAS failed: {st.get('nas_error')}", "error")
    else:
        flash(request, f"Backed up to {st['file']}{' and copied to the NAS' if st.get('nas') else ''}.", "ok")
    return RedirectResponse("/backups", status_code=303)
