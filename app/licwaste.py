"""License waste: seats paid for but not doing anything. Unassigned seats, licenses on blocked or long-inactive
accounts, and overlapping licenses (a suite plus a standalone mail plan, or two suites). With Pax8 connected for the
tenant, each line carries the Pax8 unit price so the page shows what the waste costs."""
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, Request

from . import auth, cache, pax8
from .graph import GraphClient, GraphError
from .skus import friendly
from .web import connected_tenant, render

router = APIRouter(prefix="/tenants/{pk}")
STALE_DAYS = 90
FREE = {"FLOW_FREE", "POWER_BI_STANDARD", "TEAMS_EXPLORATORY", "POWERAPPS_VIRAL", "WINDOWS_STORE", "STREAM",
        "CCIBOTS_PRIVPREV_VIRAL", "POWERAPPS_DEV", "RIGHTSMANAGEMENT_ADHOC", "MICROSOFT_BUSINESS_CENTER",
        "TEAMS_FREE", "POWER_PAGES_VTRIAL_FOR_MAKERS", "FORMS_PRO", "DYN365_ENTERPRISE_SALES_CUSTOMERSERVICE_TRIAL",
        "MCOMEETADV_TRIAL", "PROJECT_MADEIRA_PREVIEW_IW_SKU", "Microsoft_Teams_Rooms_Basic"}
SUITES = {"O365_BUSINESS_ESSENTIALS", "O365_BUSINESS_PREMIUM", "SPB", "STANDARDPACK", "ENTERPRISEPACK",
          "ENTERPRISEPREMIUM", "ENTERPRISEPREMIUM_NOPSTNCONF", "SPE_E3", "SPE_E5", "SPE_F1", "DESKLESSPACK",
          "M365_F1", "Office_365_E3_(no_Teams)", "Microsoft_365_Business_Standard_(no_Teams)",
          "Microsoft_365_Business_Premium_(no_Teams)", "Microsoft_365_E3_(no_Teams)", "Microsoft_365_E5_(no_Teams)"}
MAIL_ONLY = {"EXCHANGESTANDARD", "EXCHANGEENTERPRISE", "EXCHANGEDESKLESS", "EXCHANGEESSENTIALS"}


def _last(u: dict) -> str | None:
    si = u.get("signInActivity") or {}
    vals = [v for v in (si.get("lastSignInDateTime"), si.get("lastNonInteractiveSignInDateTime"),
                        si.get("lastSuccessfulSignInDateTime")) if v]
    return max(vals) if vals else None


def _unit(subs: list[dict]) -> float | None:
    """Pax8 cost per seat: partner cost if Pax8 gives it, else price. Largest subscription wins."""
    for s in sorted(subs, key=lambda s: -int(s.get("quantity") or 0)):
        for k in ("partnerCost", "price"):
            try:
                v = float(s.get(k))
            except (TypeError, ValueError):
                continue
            if v > 0:
                return v
    return None


async def collect(g: GraphClient, tenant: dict) -> dict:
    try:
        skus = await g.get_all("/subscribedSkus")
    except GraphError as e:
        return {"error": e.message}
    sel = "id,displayName,userPrincipalName,accountEnabled,assignedLicenses,createdDateTime,userType"
    signins = True
    try:
        users = await g.get_all("/users", params={"$select": sel + ",signInActivity", "$top": "999"})
    except GraphError as e:
        if e.status not in (400, 403):
            return {"error": e.message}
        signins = False
        try:
            users = await g.get_all("/users", params={"$select": sel, "$top": "999"})
        except GraphError as e2:
            return {"error": e2.message}

    prices, pax8_err, pax8_qty = {}, None, {}
    if pax8.configured() and tenant.get("pax8_company_id"):
        try:
            for sku_id, subs in (await pax8.subscriptions_by_sku(tenant["pax8_company_id"])).items():
                prices[sku_id] = _unit(subs)
                pax8_qty[sku_id] = sum(int(s.get("quantity") or 0) for s in subs)
        except Exception as e:   # Pax8 down shouldn't hide the Microsoft side
            pax8_err = str(e)[:200]

    info = {}
    for s in skus:
        if s.get("capabilityStatus") not in ("Enabled", "Warning"):
            continue
        part = s["skuPartNumber"]
        total = int((s.get("prepaidUnits") or {}).get("enabled") or 0)
        free = part in FREE or total >= 10000
        sid = s["skuId"].lower()
        info[sid] = {"sku_id": sid, "part": part, "name": friendly(part), "total": total,
                     "used": int(s.get("consumedUnits") or 0), "free": free, "unit": prices.get(sid),
                     "pax8_qty": pax8_qty.get(sid)}

    unassigned = []
    for x in info.values():
        spare = x["total"] - x["used"]
        if spare > 0 and not x["free"]:
            unassigned.append({**x, "spare": spare, "cost": spare * x["unit"] if x["unit"] else None})
    unassigned.sort(key=lambda x: (-(x["cost"] or 0), -x["spare"]))

    cutoff = (datetime.now(timezone.utc) - timedelta(days=STALE_DAYS)).isoformat()
    blocked, stale, overlap = [], [], []
    for u in users:
        paid = [info[a["skuId"].lower()] for a in u.get("assignedLicenses") or []
                if a["skuId"].lower() in info and not info[a["skuId"].lower()]["free"]]
        if not paid:
            continue
        row = {"id": u["id"], "name": u.get("displayName"), "upn": u.get("userPrincipalName"),
               "licenses": [p["name"] for p in paid], "last": _last(u),
               "cost": sum(p["unit"] for p in paid if p["unit"]) or None}
        if not u.get("accountEnabled", True):
            blocked.append(row)
        elif signins and (row["last"] or "") < cutoff and (u.get("createdDateTime") or "") < cutoff:
            stale.append(row)
        parts = {p["part"] for p in paid}
        suites, mail = parts & SUITES, parts & MAIL_ONLY
        if len(suites) > 1 or (suites and mail):
            extra = sorted(mail) if suites and mail else sorted(suites)[1:]
            ex = [info_p for info_p in paid if info_p["part"] in extra]
            overlap.append({**row, "why": (f"{friendly(sorted(suites)[0])} already includes a mailbox"
                                           if suites and mail else "Has more than one Microsoft 365 suite"),
                            "extra": [p["name"] for p in ex], "cost": sum(p["unit"] for p in ex if p["unit"]) or None})
    key = lambda r: (-(r["cost"] or 0), (r["name"] or "").lower())
    for lst in (blocked, stale, overlap):
        lst.sort(key=key)

    def tot(rows):
        return round(sum(r["cost"] or 0 for r in rows), 2)
    totals = {"unassigned": tot(unassigned), "blocked": tot(blocked), "stale": tot(stale), "overlap": tot(overlap)}
    totals["all"] = round(sum(totals.values()), 2)
    mismatch = [x for x in info.values() if x["pax8_qty"] is not None and x["pax8_qty"] != x["total"]]
    return {"error": None, "signins": signins, "unassigned": unassigned, "blocked": blocked, "stale": stale,
            "overlap": overlap, "totals": totals, "priced": bool(prices), "pax8_err": pax8_err,
            "pax8_on": bool(pax8.configured() and tenant.get("pax8_company_id")), "mismatch": mismatch}


@router.get("/licenses/waste")
async def waste_page(request: Request, pk: int, refresh: int = 0, user=Depends(auth.current_user)):
    tenant = connected_tenant(pk, user)
    c = None if refresh else cache.get("licwaste", pk)
    if not c:
        data = await collect(GraphClient(tenant["tenant_id"]), dict(tenant))
        c = cache.put("licwaste", pk, data) if not data["error"] else {"at": None, "data": data}
    return render(request, "license_waste.html", tenant=tenant, updated=c["at"], stale_days=STALE_DAYS, d=c["data"])
