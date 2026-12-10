"""Small SQLite store: client tenants and an audit log."""
import json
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
    created_at TEXT NOT NULL,
    billing TEXT NOT NULL DEFAULT 'csp',
    admin_only INTEGER NOT NULL DEFAULT 0,
    pax8_company_id TEXT
);
CREATE TABLE IF NOT EXISTS tenant_settings (
    tenant_pk INTEGER PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,
    required_fields TEXT NOT NULL,
    licensed_only INTEGER NOT NULL DEFAULT 1,
    data_check_enabled INTEGER NOT NULL DEFAULT 0,
    expected_values TEXT NOT NULL DEFAULT '{}'
);
CREATE TABLE IF NOT EXISTS portal_users (
    upn TEXT PRIMARY KEY,
    role TEXT NOT NULL,
    added_by TEXT,
    added_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS protected_accounts (
    tenant_pk INTEGER NOT NULL,
    upn TEXT NOT NULL,
    note TEXT,
    PRIMARY KEY (tenant_pk, upn)
);
CREATE TABLE IF NOT EXISTS tenant_onboarding (
    tenant_pk INTEGER PRIMARY KEY,
    data TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS snapshots (
    tenant_pk INTEGER NOT NULL,
    day TEXT NOT NULL,
    data TEXT NOT NULL,
    PRIMARY KEY (tenant_pk, day)
);
CREATE TABLE IF NOT EXISTS kv (
    k TEXT PRIMARY KEY,
    v TEXT
);
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY,
    ts TEXT NOT NULL,
    tenant_id INTEGER,
    tenant TEXT,
    kind TEXT NOT NULL,
    title TEXT NOT NULL,
    detail TEXT,
    delivered TEXT
);
CREATE TABLE IF NOT EXISTS alert_seen (
    tenant_id INTEGER NOT NULL,
    key TEXT NOT NULL,
    ts TEXT NOT NULL,
    PRIMARY KEY (tenant_id, key)
);
CREATE TABLE IF NOT EXISTS cases (
    id INTEGER PRIMARY KEY,
    tenant_pk INTEGER NOT NULL,
    title TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open',
    created_by TEXT NOT NULL,
    created TEXT NOT NULL,
    updated TEXT NOT NULL,
    data TEXT NOT NULL DEFAULT '{}'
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
        tcols = {r["name"] for r in c.execute("PRAGMA table_info(tenants)")}
        if "billing" not in tcols:
            c.execute("ALTER TABLE tenants ADD COLUMN billing TEXT NOT NULL DEFAULT 'csp'")
        if "pax8_company_id" not in tcols:
            c.execute("ALTER TABLE tenants ADD COLUMN pax8_company_id TEXT")
        if "admin_only" not in tcols:
            c.execute("ALTER TABLE tenants ADD COLUMN admin_only INTEGER NOT NULL DEFAULT 0")
        cols = {r["name"] for r in c.execute("PRAGMA table_info(tenant_settings)")}
        if "data_check_enabled" not in cols:  # upgrade from the first step 2 release
            c.execute("ALTER TABLE tenant_settings ADD COLUMN data_check_enabled INTEGER NOT NULL DEFAULT 0")
        if "expected_values" not in cols:
            c.execute("ALTER TABLE tenant_settings ADD COLUMN expected_values TEXT NOT NULL DEFAULT '{}'")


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


def set_admin_only(pk: int, admin_only: bool):
    with connect() as c:
        c.execute("UPDATE tenants SET admin_only = ? WHERE id = ?", (int(admin_only), pk))


# ---------- portal users ----------

def get_portal_role(upn: str) -> str | None:
    with connect() as c:
        row = c.execute("SELECT role FROM portal_users WHERE upn = ?", (upn.lower(),)).fetchone()
    return row["role"] if row else None


def list_portal_users():
    with connect() as c:
        return c.execute("SELECT * FROM portal_users ORDER BY upn").fetchall()


def set_portal_user(upn: str, role: str, added_by: str):
    with connect() as c:
        c.execute(
            "INSERT INTO portal_users (upn, role, added_by, added_at) VALUES (?, ?, ?, ?)"
            " ON CONFLICT(upn) DO UPDATE SET role = excluded.role",
            (upn.lower(), role, added_by, _now()),
        )


def remove_portal_user(upn: str):
    with connect() as c:
        c.execute("DELETE FROM portal_users WHERE upn = ?", (upn.lower(),))


# ---------- protected accounts ----------

def list_protected(pk: int):
    with connect() as c:
        return c.execute("SELECT * FROM protected_accounts WHERE tenant_pk = ? ORDER BY upn", (pk,)).fetchall()


def add_protected(pk: int, upn: str, note: str = ""):
    with connect() as c:
        c.execute("INSERT OR REPLACE INTO protected_accounts (tenant_pk, upn, note) VALUES (?, ?, ?)",
                  (pk, upn.strip().lower(), note.strip()))


def remove_protected(pk: int, upn: str):
    with connect() as c:
        c.execute("DELETE FROM protected_accounts WHERE tenant_pk = ? AND upn = ?", (pk, upn.lower()))


def get_onboarding(pk: int) -> dict:
    with connect() as c:
        row = c.execute("SELECT data FROM tenant_onboarding WHERE tenant_pk = ?", (pk,)).fetchone()
    return json.loads(row["data"]) if row else {"licenses": [], "groups": [], "domain": "", "usageLocation": ""}


def set_onboarding(pk: int, data: dict):
    with connect() as c:
        c.execute("INSERT INTO tenant_onboarding (tenant_pk, data) VALUES (?, ?)"
                  " ON CONFLICT(tenant_pk) DO UPDATE SET data = excluded.data", (pk, json.dumps(data)))


def save_snapshot(pk: int, day: str, data: dict):
    """One row per tenant per day (the last check of the day wins); used for trends in reports."""
    with connect() as c:
        c.execute("INSERT INTO snapshots (tenant_pk, day, data) VALUES (?, ?, ?)"
                  " ON CONFLICT(tenant_pk, day) DO UPDATE SET data = excluded.data",
                  (pk, day, json.dumps(data, default=str)))


def snapshots(pk: int, since_day: str) -> list[dict]:
    with connect() as c:
        rows = c.execute("SELECT day, data FROM snapshots WHERE tenant_pk = ? AND day >= ? ORDER BY day",
                         (pk, since_day)).fetchall()
    return [{"day": r["day"], **json.loads(r["data"])} for r in rows]


def kv_get(k: str) -> str | None:
    with connect() as c:
        row = c.execute("SELECT v FROM kv WHERE k = ?", (k,)).fetchone()
    return row["v"] if row else None


def kv_set(k: str, v: str):
    with connect() as c:
        c.execute("INSERT INTO kv (k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v", (k, v))


def set_pax8_company(pk: int, company_id: str | None):
    with connect() as c:
        c.execute("UPDATE tenants SET pax8_company_id = ? WHERE id = ?", (company_id or None, pk))


def set_billing(pk: int, billing: str):
    with connect() as c:
        c.execute("UPDATE tenants SET billing = ? WHERE id = ?", (billing, pk))


def delete_tenant(pk: int):
    with connect() as c:
        c.execute("DELETE FROM tenant_settings WHERE tenant_pk = ?", (pk,))
        c.execute("DELETE FROM protected_accounts WHERE tenant_pk = ?", (pk,))
        c.execute("DELETE FROM tenant_onboarding WHERE tenant_pk = ?", (pk,))
        c.execute("DELETE FROM cases WHERE tenant_pk = ?", (pk,))
        c.execute("DELETE FROM tenants WHERE id = ?", (pk,))


def get_data_check_settings(pk: int, default_fields: list[str]) -> dict:
    with connect() as c:
        row = c.execute("SELECT * FROM tenant_settings WHERE tenant_pk = ?", (pk,)).fetchone()
    if not row:
        return {"enabled": False, "required_fields": list(default_fields), "licensed_only": True,
                "expected_values": {}}
    return {
        "enabled": bool(row["data_check_enabled"]),
        "required_fields": json.loads(row["required_fields"]),
        "licensed_only": bool(row["licensed_only"]),
        "expected_values": json.loads(row["expected_values"] or "{}"),
    }


def set_data_check_settings(pk: int, enabled: bool, required_fields: list[str], licensed_only: bool,
                            expected_values: dict | None = None):
    with connect() as c:
        c.execute(
            "INSERT INTO tenant_settings"
            " (tenant_pk, data_check_enabled, required_fields, licensed_only, expected_values)"
            " VALUES (?, ?, ?, ?, ?)"
            " ON CONFLICT(tenant_pk) DO UPDATE SET data_check_enabled = excluded.data_check_enabled,"
            " required_fields = excluded.required_fields, licensed_only = excluded.licensed_only,"
            " expected_values = excluded.expected_values",
            (pk, int(enabled), json.dumps(required_fields), int(licensed_only),
             json.dumps(expected_values or {})),
        )


def audit(actor: str, action: str, result: str, tenant: str | None = None,
          target: str | None = None, detail: str | None = None):
    with connect() as c:
        c.execute(
            "INSERT INTO audit_log (ts, actor, tenant, action, target, detail, result)"
            " VALUES (?, ?, ?, ?, ?, ?, ?)",
            (_now(), actor, tenant, action, target, detail, result),
        )
        if tenant and result in ("ok", "partial") and actor != "system":
            row = c.execute("SELECT id FROM tenants WHERE domain = ?", (tenant,)).fetchone()
            if row:  # a change was made: saved page results for this tenant are now out of date
                import time
                c.execute("INSERT INTO kv (k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v",
                          (f"cache:dirty:{row['id']}", str(time.time())))


def recent_audit(limit: int = 100):
    with connect() as c:
        return c.execute(
            "SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()


# ---------- alerts ----------

def alert_seen(tenant_id: int, key: str) -> bool:
    with connect() as c:
        return c.execute("SELECT 1 FROM alert_seen WHERE tenant_id = ? AND key = ?", (tenant_id, key)).fetchone() is not None


def mark_alert_seen(tenant_id: int, key: str):
    with connect() as c:
        c.execute("INSERT OR IGNORE INTO alert_seen (tenant_id, key, ts) VALUES (?, ?, ?)", (tenant_id, key, _now()))


def prune_alert_seen(days: int = 14):
    with connect() as c:
        c.execute("DELETE FROM alert_seen WHERE ts < datetime('now', ?)", (f"-{days} days",))


def add_alert(tenant_id, tenant, kind, title, detail) -> int:
    with connect() as c:
        cur = c.execute("INSERT INTO alerts (ts, tenant_id, tenant, kind, title, detail) VALUES (?, ?, ?, ?, ?, ?)",
                        (_now(), tenant_id, tenant, kind, title, detail))
        return cur.lastrowid


def set_alert_delivered(ids: list[int], how: str):
    with connect() as c:
        c.executemany("UPDATE alerts SET delivered = ? WHERE id = ?", [(how, i) for i in ids])


def list_alerts(limit: int = 200, visible_ids: set | None = None):
    with connect() as c:
        rows = c.execute("SELECT * FROM alerts ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    return [r for r in rows if visible_ids is None or r["tenant_id"] in visible_ids or r["tenant_id"] is None]


# ---------- cases (message research) ----------

def case_create(pk: int, title: str, by: str, data: dict) -> int:
    import json
    with connect() as c:
        now = _now()
        return c.execute("INSERT INTO cases (tenant_pk, title, status, created_by, created, updated, data)"
                         " VALUES (?, ?, 'open', ?, ?, ?, ?)", (pk, title, by, now, now, json.dumps(data))).lastrowid


def case_get(pk: int, case_id: int) -> dict | None:
    import json
    with connect() as c:
        r = c.execute("SELECT * FROM cases WHERE id = ? AND tenant_pk = ?", (case_id, pk)).fetchone()
    if not r:
        return None
    d = dict(r)
    d["data"] = json.loads(d["data"] or "{}")
    return d


def case_list(pk: int) -> list[dict]:
    with connect() as c:
        return [dict(r) for r in c.execute("SELECT id, title, status, created_by, created, updated FROM cases"
                                           " WHERE tenant_pk = ? ORDER BY status = 'closed', updated DESC", (pk,))]


def case_save(pk: int, case_id: int, *, data: dict | None = None, status: str | None = None, title: str | None = None):
    import json
    sets, args = ["updated = ?"], [_now()]
    if data is not None:
        sets.append("data = ?"); args.append(json.dumps(data, default=str))
    if status is not None:
        sets.append("status = ?"); args.append(status)
    if title is not None:
        sets.append("title = ?"); args.append(title)
    with connect() as c:
        c.execute(f"UPDATE cases SET {', '.join(sets)} WHERE id = ? AND tenant_pk = ?", (*args, case_id, pk))
