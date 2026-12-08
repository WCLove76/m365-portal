"""Client report: a printable monthly summary for one tenant, written for the client (not for techs).

Sections: headline numbers, security (open issues, what was fixed, trend), users and licenses, email domains,
external sharing, and the work done for them (from the audit log). Trends come from the daily snapshots.
"""
import calendar
from datetime import date, datetime, timedelta, timezone

from fastapi import APIRouter, Depends, Request

from . import auth, cache, db
from .config import get_settings
from .graph import GraphError
from .web import connected_tenant, render

router = APIRouter(prefix="/tenants/{pk}")

# Audit actions grouped the way a client thinks about them. Only successful actions count.
WORK = [
    ("New staff set up", {"user.create"}),
    ("Staff offboarded", {"user.offboard"}),
    ("Password and sign-in help", {"user.reset_password", "user.revoke_sessions", "user.mfa_reset", "user.mfa_tap",
                                   "user.enable", "user.disable"}),
    ("Security fixes and investigations", {"baseline.fix", "domains.enable_dkim", "exchange.remove_forwarding",
                                           "security.dismiss_risk", "user.investigate", "exchange.inbox_rule"}),
    ("License changes", {"user.license", "pax8.add_seat"}),
    ("Mailbox and calendar changes", {"exchange.auto_reply", "exchange.calendar", "exchange.permission",
                                      "exchange.mailbox_type"}),
    ("Group and profile updates", {"user.groups_add", "user.groups_remove", "user.update"}),
    ("Email delivery checks", {"exchange.message_trace"}),
    ("Quarantined email handled", {"emailsec.release", "emailsec.quarantine", "emailsec.decline", "emailsec.allow_add",
                                   "emailsec.block_add"}),
]


def period(month: str | None) -> tuple[date, date, str]:
    """(start, end inclusive, label). month='YYYY-MM' or None for the last 30 days."""
    today = date.today()
    if month:
        try:
            y, m = (int(x) for x in month.split("-"))
            start = date(y, m, 1)
            end = min(date(y, m, calendar.monthrange(y, m)[1]), today)
            return start, end, start.strftime("%B %Y")
        except ValueError:
            pass
    start = today - timedelta(days=29)
    return start, today, f"{start:%b %-d} to {today:%b %-d, %Y}"


def month_options() -> list[tuple[str, str]]:
    out, d = [], date.today().replace(day=1)
    for _ in range(12):
        out.append((d.strftime("%Y-%m"), d.strftime("%B %Y")))
        d = (d - timedelta(days=1)).replace(day=1)
    return out


def work_done(tenant: dict, start: date, end: date) -> list[dict]:
    lo = datetime(start.year, start.month, start.day, tzinfo=timezone.utc).isoformat()
    hi = datetime(end.year, end.month, end.day, tzinfo=timezone.utc) + timedelta(days=1)
    with db.connect() as c:
        rows = c.execute("SELECT action, target FROM audit_log WHERE tenant = ? AND ts >= ? AND ts < ?"
                         " AND result IN ('ok', 'partial') AND actor != 'system'",
                         (tenant["domain"], lo, hi.isoformat())).fetchall()
    out = []
    for label, actions in WORK:
        hits = [r for r in rows if r["action"] in actions]
        if hits:
            names = sorted({r["target"] for r in hits if r["target"] and "@" in r["target"]})
            out.append({"label": label, "n": len(hits), "names": names[:12], "more": max(0, len(names) - 12)})
    return out


def series(snaps: list[dict], key) -> list[tuple[str, float]]:
    pts = []
    for s in snaps:
        v = key(s)
        if v is not None:
            pts.append((s["day"], v))
    return pts


def spark(points: list[tuple[str, float]], w=280, h=70, pct=False) -> dict | None:
    """Single-series line chart geometry for an inline SVG (no JS needed, prints cleanly)."""
    if len(points) < 2:
        return None
    vals = [v for _, v in points]
    lo, hi = min(vals), max(vals)
    if pct:
        lo, hi = min(lo, 0), 100
    if hi == lo:
        hi = lo + 1
    pad = 6
    xs = [pad + i * (w - 2 * pad) / (len(points) - 1) for i in range(len(points))]
    ys = [h - pad - (v - lo) * (h - 2 * pad) / (hi - lo) for v in vals]
    return {"w": w, "h": h, "path": " ".join(f"{'M' if i == 0 else 'L'}{x:.1f},{y:.1f}" for i, (x, y) in enumerate(zip(xs, ys))),
            "end": (xs[-1], ys[-1]), "pts": [{"x": x, "y": y, "day": d, "v": v} for x, y, (d, v) in zip(xs, ys, points)],
            "first": (_short(points[0][0]), points[0][1]), "last": (_short(points[-1][0]), points[-1][1])}


def _short(day: str) -> str:
    try:
        return date.fromisoformat(day).strftime("%b %-d")
    except ValueError:
        return day


@router.get("/report")
async def client_report(request: Request, pk: int, month: str | None = None, names: int = 1,
                        user=Depends(auth.current_user)):
    tenant = connected_tenant(pk, user)
    start, end, label = period(month)
    notes = []

    # security: saved results (refreshed every 4 hours), or check now
    sec = cache.get("security", pk)
    if sec:
        security = sec["data"]
    else:
        from .security import run_checks
        try:
            security = await run_checks(tenant)
            cache.put("security", pk, security)
        except GraphError as e:
            security = {"findings": [], "secure_score": None}
            notes.append(f"Security checks: {e.message}")
    findings = security.get("findings", [])
    open_issues = [f for f in findings if f["severity"] in ("critical", "high", "medium")]
    passed = [f for f in findings if f["severity"] == "ok"]
    score = security.get("secure_score")

    # users, MFA and licenses
    from .reports import tenant_data
    data, _, err = await tenant_data(tenant, False)
    users = {}
    if err:
        notes.append(f"Users and licenses: {err}")
    else:
        members = [u for u in data["users"] if u.get("userType") == "Member" and u.get("accountEnabled")]
        licensed = [u for u in members if u.get("assignedLicenses")]
        mfa_ok = sum(1 for u in licensed if data["mfa_registered"].get(u["id"])) if data["mfa"] else None
        users = {
            "active": len(members), "licensed": len(licensed),
            "guests": sum(1 for u in data["users"] if u.get("userType") == "Guest"),
            "admins": len(data["admins"]),
            "mfa_pct": round(100 * mfa_ok / len(licensed)) if mfa_ok is not None and licensed else None,
            "mfa_missing": (len(licensed) - mfa_ok) if mfa_ok is not None else None,
            "new": sum(1 for u in members if (u.get("createdDateTime") or "")[:10] >= start.isoformat()),
            "licenses": sorted(({"name": s["name"], "used": s["used"], "total": s["total"]}
                                for s in data["skus"].values() if s["total"] < 10000), key=lambda x: x["name"]),
        }

    # trends and what got fixed, from daily snapshots
    snaps = db.snapshots(pk, (start - timedelta(days=60)).isoformat())
    in_period = [s for s in snaps if start.isoformat() <= s["day"] <= end.isoformat()]
    fixed = []
    if in_period and in_period[0].get("findings") is not None:
        # anything still listed in any state other than OK (including "couldn't check") doesn't count as fixed
        now_titles = {f["title"] for f in findings if f["severity"] != "ok"}
        fixed = [f for f in in_period[0]["findings"]
                 if f["severity"] in ("critical", "high", "medium") and f["title"] not in now_titles]
    score_line = spark(series(snaps, lambda s: round(100 * s["score"]["current"] / s["score"]["max"])
                              if s.get("score") and s["score"].get("max") else None), pct=True)
    mfa_line = spark(series(snaps, lambda s: s.get("mfa_gaps")))

    from .baseline import cached as bl_cached, score as bl_score
    bl = bl_score(pk, bl_cached(pk))
    dom = cache.get("domains", pk)
    domains = dom["data"]["domains"] if dom else []
    from .sharing import state as sharing_state, summarize
    sh = sharing_state(pk)
    sharing = summarize(sh["events"]) if sh.get("events") else None

    threats = None
    try:
        from .emailsec import period_summary
        threats = await period_summary(pk, datetime.combine(start, datetime.min.time(), timezone.utc),
                                       datetime.combine(end + timedelta(days=1), datetime.min.time(), timezone.utc))
    except Exception as e:
        notes.append(f"Email security: {e}")

    s = get_settings()
    return render(request, "client_report.html", threats=threats, tenant=tenant, label=label, month=month or "",
                  months=month_options(), start=start, end=end, notes=notes, open_issues=open_issues, passed=passed,
                  fixed=fixed, score=score, users=users, bl=bl, domains=domains, sharing=sharing,
                  sharing_days=sh.get("result_days"), work=work_done(tenant, start, end), show_names=bool(names),
                  score_line=score_line, mfa_line=mfa_line, msp_name=s.msp_name, msp_contact=s.msp_contact,
                  generated=datetime.now(), user=user)
