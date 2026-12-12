"""Microsoft service health and message center across all tenants.

Issues and message-center posts are mostly the same in every tenant, so they're merged by id and each one lists the
tenants that report it. Needs ServiceHealth.Read.All and ServiceMessage.Read.All (then Re-consent each tenant).
Each tenant's data is kept for 30 minutes (cache kind "svchealth")."""
import asyncio
import html
import re
import time
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, Request

from . import auth, cache, db
from .graph import GraphClient, GraphError
from .web import render, visible_tenants

router = APIRouter()
MAX_AGE = 30 * 60
MSG_DAYS = 30
BASE = "/admin/serviceAnnouncement"
CATEGORY = {"preventOrFixIssue": "Prevent or fix issue", "planForChange": "Plan for change",
            "stayInformed": "Stay informed"}
STATUS = {"serviceOperational": "Healthy", "investigating": "Investigating", "restoringService": "Restoring service",
          "verifyingService": "Verifying", "serviceRestored": "Restored", "postIncidentReviewPublished": "Review published",
          "serviceDegradation": "Degraded", "serviceInterruption": "Interruption", "extendedRecovery": "Extended recovery",
          "falsePositive": "False positive", "investigationSuspended": "Investigation suspended", "resolved": "Resolved",
          "mitigatedExternal": "Mitigated", "mitigated": "Mitigated", "resolvedExternal": "Resolved", "confirmed": "Confirmed",
          "reported": "Reported"}


def text(h: str | None, limit: int = 4000) -> str:
    """Microsoft's HTML as plain text (never rendered as HTML here)."""
    if not h:
        return ""
    t = re.sub(r"(?i)<br\s*/?>|</p>|</li>|</div>|</h\d>", "\n", h)
    t = re.sub(r"(?i)<li[^>]*>", "• ", t)
    t = html.unescape(re.sub(r"<[^>]+>", "", t))
    t = re.sub(r"\n\s*\n+", "\n\n", t).strip()
    return t[:limit] + ("…" if len(t) > limit else "")


def _hint(e: GraphError, perm: str) -> str:
    return e.message + (f" Add {perm} to the portal's app and Re-consent this tenant." if e.status in (401, 403) else "")


async def collect(g: GraphClient) -> dict:
    out = {"issues": [], "messages": [], "overview": [], "errors": []}
    try:
        try:
            rows = await g.get_all(f"{BASE}/issues", params={"$filter": "isResolved eq false"})
        except GraphError as e:
            if e.status != 400:
                raise
            rows = await g.get_all(f"{BASE}/issues")   # filter not accepted: filter here instead
        out["issues"] = [{"id": r["id"], "title": r.get("title"), "service": r.get("service"), "feature": r.get("feature"),
                          "classification": r.get("classification"), "status": r.get("status"),
                          "impact": r.get("impactDescription"), "start": r.get("startDateTime"),
                          "updated": r.get("lastModifiedDateTime"),
                          "latest": text((sorted(r.get("posts") or [], key=lambda p: p.get("createdDateTime") or "")
                                          or [{}])[-1].get("description", {}).get("content"))}
                         for r in rows if not r.get("isResolved")]
        ov = await g.get_all(f"{BASE}/healthOverviews", params={"$select": "service,status"})
        out["overview"] = [{"service": o.get("service"), "status": o.get("status")} for o in ov]
    except GraphError as e:
        out["errors"].append(_hint(e, "ServiceHealth.Read.All"))
    since = (datetime.now(timezone.utc) - timedelta(days=MSG_DAYS)).strftime("%Y-%m-%dT%H:%M:%SZ")
    try:
        try:
            rows = await g.get_all(f"{BASE}/messages", params={"$filter": f"lastModifiedDateTime ge {since}"})
        except GraphError as e:
            if e.status != 400:
                raise
            rows = [m for m in await g.get_all(f"{BASE}/messages") if (m.get("lastModifiedDateTime") or "") >= since]
        out["messages"] = [{"id": m["id"], "title": m.get("title"), "category": m.get("category"),
                            "severity": m.get("severity"), "major": bool(m.get("isMajorChange")),
                            "action_by": m.get("actionRequiredByDateTime"), "services": m.get("services") or [],
                            "tags": m.get("tags") or [], "start": m.get("startDateTime"),
                            "updated": m.get("lastModifiedDateTime"),
                            "body": text((m.get("body") or {}).get("content"))} for m in rows]
    except GraphError as e:
        out["errors"].append(_hint(e, "ServiceMessage.Read.All"))
    return out


async def tenant_data(t, refresh: bool = False) -> tuple[dict, float]:
    c = None if refresh else cache.get("svchealth", t["id"])
    if c and time.time() - c["at"] < MAX_AGE:
        return c["data"], c["at"]
    data = await collect(GraphClient(t["tenant_id"]))
    if data["errors"] and c:   # keep showing the last good data
        return {**c["data"], "errors": data["errors"]}, c["at"]
    return data, cache.put("svchealth", t["id"], data)["at"]


def merge(per_tenant: list[tuple[dict, dict]]):
    issues, messages, services = {}, {}, {}
    for t, d in per_tenant:
        for i in d["issues"]:
            x = issues.setdefault(i["id"], {**i, "tenants": []})
            x["tenants"].append(t["name"])
        for m in d["messages"]:
            x = messages.setdefault(m["id"], {**m, "tenants": []})
            x["tenants"].append(t["name"])
        for o in d["overview"]:
            if o["status"] != "serviceOperational":
                services.setdefault(o["service"], set()).add(t["name"])
    iss = sorted(issues.values(), key=lambda i: (i["classification"] != "incident", -(len(i["tenants"])),
                                                   i["updated"] or ""), reverse=False)
    msgs = sorted(messages.values(), key=lambda m: m["updated"] or "", reverse=True)
    return iss, msgs, {k: sorted(v) for k, v in sorted(services.items())}


@router.get("/service-health")
async def health_page(request: Request, view: str = "issues", refresh: int = 0, tenant: int = 0, cat: str = "",
                      service: str = "", flag: str = "", user=Depends(auth.current_user)):
    ts = [t for t in visible_tenants(user) if t["tenant_id"] and (not tenant or t["id"] == tenant)]
    results = await asyncio.gather(*(tenant_data(t, bool(refresh)) for t in ts), return_exceptions=True)
    per, errors, oldest = [], [], None
    for t, r in zip(ts, results):
        if isinstance(r, Exception):
            errors.append((t["name"], str(r)[:200]))
            continue
        d, at = r
        per.append((t, d))
        oldest = at if oldest is None else min(oldest, at)
        for e in d["errors"]:
            errors.append((t["name"], e))
    issues, msgs, degraded = merge(per)
    all_services = sorted({s for m in msgs for s in m["services"]})
    if cat:
        msgs = [m for m in msgs if m["category"] == cat]
    if service:
        msgs = [m for m in msgs if service in m["services"]]
    if flag == "major":
        msgs = [m for m in msgs if m["major"]]
    elif flag == "action":
        msgs = [m for m in msgs if m["action_by"]]
    return render(request, "service_health.html", view=view, issues=issues, msgs=msgs, degraded=degraded,
                  errors=errors, updated=oldest, tenants=[t for t in visible_tenants(user) if t["tenant_id"]],
                  tenant=tenant, cat=cat, service=service, flag=flag, all_services=all_services,
                  CATEGORY=CATEGORY, STATUS=STATUS, msg_days=MSG_DAYS, count=len(ts))


async def incident_alerts(g, t) -> list:
    """New Microsoft incidents (not advisories) reported for this tenant; each incident alerts once, not per tenant."""
    data, _ = await tenant_data(t)
    seeded = db.kv_get(f"svc:seeded:{t['id']}")
    db.kv_set(f"svc:seeded:{t['id']}", "1")   # first run: remember what's already open, don't alert on it
    out = []
    for i in data["issues"]:
        if i["classification"] != "incident":
            continue
        k = f"svc:alerted:{i['id']}"
        if db.kv_get(k):
            continue
        db.kv_set(k, str(time.time()))
        if not seeded:
            continue
        out.append((f"svc:{i['id']}", f"Microsoft incident {i['id']}: {i['title']}",
                    f"{i['service']}{' · ' + i['feature'] if i.get('feature') else ''}. {STATUS.get(i['status'], i['status'])}. "
                    f"{(i.get('impact') or '')[:300]} See Service health in the portal."))
    return out
