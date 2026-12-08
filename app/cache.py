"""Saved results for slow pages: show the last result with "Last updated", refresh on request or in the background.

Any successful change logged for a tenant (db.audit) marks that tenant's saved results stale, so a page never shows
something you just fixed.
"""
import json
import time

from . import db


def get(kind: str, pk: int) -> dict | None:
    """{"at": epoch, "data": ...} if saved and not made stale by a later change."""
    raw = db.kv_get(f"cache:{kind}:{pk}")
    if not raw:
        return None
    c = json.loads(raw)
    dirty = float(db.kv_get(f"cache:dirty:{pk}") or 0)
    return None if dirty >= c["at"] else c


def put(kind: str, pk: int, data) -> dict:
    c = {"at": time.time(), "data": data}
    db.kv_set(f"cache:{kind}:{pk}", json.dumps(c, default=str))
    return c


def mark_dirty(pk: int):
    db.kv_set(f"cache:dirty:{pk}", str(time.time()))
