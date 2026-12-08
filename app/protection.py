"""Protected accounts: technicians can view them but not change them.

An account is protected if it holds any Entra directory role in its tenant (Global Admin,
User Admin, Exchange Admin, ...) or is on the tenant's manual protected list.
"""
import time

from fastapi import Request

from . import db
from .graph import GraphClient, GraphError
from .web import flash

_role_cache: dict[str, tuple[float, dict]] = {}
CACHE_SECONDS = 300


async def role_holders(tenant_id: str) -> dict[str, list[str]]:
    """user id -> names of directory roles they hold (cached for a few minutes)."""
    hit = _role_cache.get(tenant_id)
    if hit and time.time() - hit[0] < CACHE_SECONDS:
        return hit[1]
    holders: dict[str, list[str]] = {}
    try:
        roles = await GraphClient(tenant_id).get_all(
            "/directoryRoles", params={"$select": "id,displayName", "$expand": "members($select=id)"})
        for r in roles:
            for m in r.get("members", []):
                if m.get("@odata.type", "#microsoft.graph.user") == "#microsoft.graph.user":
                    holders.setdefault(m["id"], []).append(r["displayName"])
    except GraphError:
        # Fail closed: if we can't read roles we can't tell who's privileged, so treat it as unknown.
        holders = {"*": ["(could not read admin roles)"]}
    _role_cache[tenant_id] = (time.time(), holders)
    return holders


async def protection_reason(tenant, uid: str, upn: str) -> str | None:
    """Why this account is protected, or None."""
    manual = {r["upn"]: r["note"] for r in db.list_protected(tenant["id"])}
    if upn.lower() in manual:
        note = manual[upn.lower()]
        return f"On the protected list{': ' + note if note else ''}"
    holders = await role_holders(tenant["tenant_id"])
    if "*" in holders:
        return "Admin roles couldn't be checked, so all accounts are locked for technicians right now"
    if uid in holders:
        return "Holds admin role: " + ", ".join(sorted(holders[uid]))
    return None


async def protected_ids(tenant, users: list[dict]) -> set[str]:
    manual = {r["upn"] for r in db.list_protected(tenant["id"])}
    holders = await role_holders(tenant["tenant_id"])
    if "*" in holders:
        return {u["id"] for u in users}
    return {u["id"] for u in users if u["id"] in holders or (u.get("userPrincipalName") or "").lower() in manual}


async def blocked(request: Request, tenant, user: dict, uid: str, upn: str, action: str) -> bool:
    """True (and flashes + audits) if this portal user may not change this account."""
    if user["is_admin"]:
        return False
    reason = await protection_reason(tenant, uid, upn)
    if not reason:
        return False
    db.audit(user["upn"], action, "denied", tenant=tenant["domain"], target=upn, detail=f"protected: {reason}")
    flash(request, f"{upn} is a protected account ({reason}). Only an admin can change it.", "error")
    return True


async def guard(request: Request, tenant, user: dict, g: GraphClient, uid: str, action: str):
    """Redirect response if a technician tries to change a protected account, else None.
    Looks the account up in Graph rather than trusting anything sent by the browser."""
    if user["is_admin"]:
        return None
    from fastapi.responses import RedirectResponse
    target = await g.get(f"/users/{uid}", params={"$select": "id,userPrincipalName"})
    if await blocked(request, tenant, user, target["id"], target["userPrincipalName"], action):
        return RedirectResponse(f"/tenants/{tenant['id']}/users/{uid}", status_code=303)
    return None
