"""Small SQLite store: client tenants and an audit log."""
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone

from .config import get_settings

SCHEMA = """
CREATE TABLE IF NOT EXISTS tenants (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    domain TEXT NOT NULL,
    tenant_id TEXT UNIQUE,
    consented_at TEXT,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY,
    ts TEXT NOT NULL,
    actor TEXT NOT NULL,
    tenant TEXT,
    action TEXT NOT NULL,
    target TEXT,
    detail TEXT,
    result TEXT NOT NULL
);
"""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@contextmanager
def connect():
    path = get_settings().data_dir / "portal.db"
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def init():
    with connect() as c:
        c.executescript(SCHEMA)


def list_tenants():
    with connect() as c:
        return c.execute("SELECT * FROM tenants ORDER BY name").fetchall()


def get_tenant(pk: int):
    with connect() as c:
        return c.execute("SELECT * FROM tenants WHERE id = ?", (pk,)).fetchone()


def add_tenant(name: str, domain: str) -> int:
    with connect() as c:
        cur = c.execute(
            "INSERT INTO tenants (name, domain, created_at) VALUES (?, ?, ?)",
            (name, domain, _now()),
        )
        return cur.lastrowid


def mark_consented(pk: int, tenant_id: str):
    with connect() as c:
        c.execute(
            "UPDATE tenants SET tenant_id = ?, consented_at = ? WHERE id = ?",
            (tenant_id, _now(), pk),
        )


def delete_tenant(pk: int):
    with connect() as c:
        c.execute("DELETE FROM tenants WHERE id = ?", (pk,))


def audit(actor: str, action: str, result: str, tenant: str | None = None,
          target: str | None = None, detail: str | None = None):
    with connect() as c:
        c.execute(
            "INSERT INTO audit_log (ts, actor, tenant, action, target, detail, result)"
            " VALUES (?, ?, ?, ?, ?, ?, ?)",
            (_now(), actor, tenant, action, target, detail, result),
        )


def recent_audit(limit: int = 100):
    with connect() as c:
        return c.execute(
            "SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
