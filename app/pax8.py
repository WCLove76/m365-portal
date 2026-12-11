"""Pax8 partner API: add seats to a client's CSP subscription when a license runs out."""
import time

import httpx
from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import RedirectResponse

from . import auth, db
from .config import get_settings
from .web import connected_tenant, flash, render

API = "https://api.pax8.com/v1"
router = APIRouter(prefix="/tenants/{pk}")
_token: dict = {}
_sku_cache: dict[str, str | None] = {}  # pax8 subscription id -> Microsoft skuId


class Pax8Error(Exception):
    pass


def configured() -> bool:
    s = get_settings()
    return bool(s.pax8_client_id and s.pax8_client_secret)


async def _get_token() -> str:
    if _token.get("value") and _token["expires"] > time.time() + 60:
        return _token["value"]
    s = get_settings()
    async with httpx.AsyncClient(timeout=30) as c:
        r = await c.post(f"{API}/token", json={
            "client_id": s.pax8_client_id, "client_secret": s.pax8_client_secret,
            "audience": "https://api.pax8.com", "grant_type": "client_credentials"})
    if r.status_code != 200:
        raise Pax8Error(f"Pax8 sign-in failed ({r.status_code}). Check PAX8_CLIENT_ID and PAX8_CLIENT_SECRET.")
    data = r.json()
    _token.update(value=data["access_token"], expires=time.time() + int(data.get("expires_in", 3600)))
    return _token["value"]


async def call(method: str, path: str, **kw):
    token = await _get_token()
    async with httpx.AsyncClient(timeout=30) as c:
        r = await c.request(method, f"{API}{path}", headers={"Authorization": f"Bearer {token}"}, **kw)
    if r.status_code >= 400:
        try:
            body = r.json()
            msg = body.get("message") or body.get("details") or body.get("error") or r.text
        except Exception:
            msg = r.text
        raise Pax8Error(f"Pax8 said {r.status_code}: {str(msg)[:300]}")
    return r.json() if r.content else None


async def paged(path: str, params: dict | None = None) -> list[dict]:
    items, page = [], 0
    while True:
        data = await call("GET", path, params={**(params or {}), "page": page, "size": 200})
        items.extend(data.get("content", []))
        info = data.get("page") or {}
        if page + 1 >= int(info.get("totalPages", 1)):
            return items
        page += 1


async def companies() -> list[dict]:
    return sorted(await paged("/companies"), key=lambda c: (c.get("name") or "").lower())


async def find_subscription(company_id: str, sku_id: str) -> dict | None:
    """The client's active Pax8 subscription for this Microsoft SKU (largest one if several)."""
    subs = [s for s in await paged("/subscriptions", {"companyId": company_id}) if (s.get("status") or "").lower() == "active"]
    matches = []
    for sub in subs:
        if sub["id"] not in _sku_cache:
            detail = await call("GET", f"/subscriptions/{sub['id']}")
            _sku_cache[sub["id"]] = (detail.get("vendorSkuId") or "").lower() or None
            sub.update({k: v for k, v in detail.items() if k not in sub})
        if _sku_cache[sub["id"]] == sku_id.lower():
            matches.append(sub)
    return max(matches, key=lambda s: int(s.get("quantity") or 0)) if matches else None


async def subscriptions_by_sku(company_id: str) -> dict[str, list[dict]]:
    """Active Pax8 subscriptions for a client, keyed by Microsoft skuId (lower case)."""
    subs = [s for s in await paged("/subscriptions", {"companyId": company_id}) if (s.get("status") or "").lower() == "active"]
    out: dict[str, list[dict]] = {}
    for sub in subs:
        if sub["id"] not in _sku_cache or not any(k in sub for k in ("price", "partnerCost")):
            detail = await call("GET", f"/subscriptions/{sub['id']}")
            _sku_cache[sub["id"]] = (detail.get("vendorSkuId") or "").lower() or None
            sub.update({k: v for k, v in detail.items() if k not in sub})
        if _sku_cache[sub["id"]]:
            out.setdefault(_sku_cache[sub["id"]], []).append(sub)
    return out


@router.post("/pax8/company")
async def set_company(request: Request, pk: int, company_id: str = Form(""), user=Depends(auth.require_admin)):
    tenant = db.get_tenant(pk)
    db.set_pax8_company(pk, company_id)
    db.audit(user["upn"], "tenant.pax8_company", "ok", tenant=tenant["domain"], detail=company_id or "none")
    flash(request, "Pax8 company saved." if company_id else "Pax8 link removed.", "ok")
    return RedirectResponse(f"/tenants/{pk}/settings#pax8", status_code=303)


@router.post("/users/{uid}/pax8-add-seat")
async def add_seat(request: Request, pk: int, uid: str, sku_id: str = Form(...), upn: str = Form(...),
                   display_name: str = Form(""), user=Depends(auth.recent_admin)):
    tenant = connected_tenant(pk, user)
    target = {"id": uid, "userPrincipalName": upn, "displayName": display_name or upn}
    from .users import BUY_URL, sku_map
    from .graph import GraphClient
    skus = await sku_map(GraphClient(tenant["tenant_id"]))
    name = skus.get(sku_id, {}).get("name", sku_id)
    pending = [{"id": sku_id, "name": name}]
    try:
        if not (configured() and tenant["pax8_company_id"]):
            raise Pax8Error("This tenant isn't linked to a Pax8 company yet (Settings → Pax8).")
        sub = await find_subscription(tenant["pax8_company_id"], sku_id)
        if not sub:
            raise Pax8Error(f"No active Pax8 subscription for {name} at this client. Order it in Pax8 first.")
        new_qty = int(sub.get("quantity") or 0) + 1
        await call("PUT", f"/subscriptions/{sub['id']}", json={"quantity": new_qty})
    except Pax8Error as e:
        db.audit(user["upn"], "pax8.add_seat", "failed", tenant=tenant["domain"], target=upn, detail=f"{name}: {e}")
        flash(request, str(e), "error")
        return render(request, "license_pending.html", user=user, tenant=tenant, target=target, pending=pending, buy_url=BUY_URL,
                      pax8_ready=False)
    db.audit(user["upn"], "pax8.add_seat", "ok", tenant=tenant["domain"], target=upn,
             detail=f"{name}: subscription {sub['id']} now {new_qty}")
    flash(request, f"Pax8 subscription for {name} is now {new_qty} seats. Microsoft usually shows the new seat within "
                   "a few minutes; then click Retry license.", "ok")
    return render(request, "license_pending.html", user=user, tenant=tenant, target=target, pending=pending, buy_url=BUY_URL,
                  pax8_ready=False)
