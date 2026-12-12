"""Group helpers shared by onboarding, offboarding and the user page.

Microsoft 365 groups (Teams) and security groups are changed through Graph.
Distribution lists and mail-enabled security groups can only be changed in Exchange.
"""
from . import exo
from .graph import GraphClient, GraphError

GROUP_SELECT = "id,displayName,groupTypes,mailEnabled,securityEnabled,membershipRule,onPremisesSyncEnabled,mail,description,isAssignableToRole"


def kind(grp: dict) -> str:
    types = grp.get("groupTypes") or []
    if "DynamicMembership" in types or grp.get("onPremisesSyncEnabled"):
        return "readonly"
    if "Unified" in types:
        return "m365"
    if grp.get("mailEnabled"):
        return "distribution"
    return "security"


KIND_LABEL = {"m365": "Microsoft 365 / Teams", "security": "Security", "distribution": "Distribution list",
              "readonly": "Dynamic or synced (read-only)"}


_ca_cache: dict[str, tuple[float, set]] = {}


async def ca_group_ids(g: GraphClient) -> set[str]:
    """Groups that Conditional Access policies include or exclude. Changing their members changes who gets MFA (or
    who skips it), so only admins may. Empty if the tenant has no CA (no P1) or the policies can't be read."""
    import time
    hit = _ca_cache.get(g.tenant_id)
    if hit and time.time() - hit[0] < 900:
        return hit[1]
    ids: set[str] = set()
    try:
        for p in await g.get_all("/identity/conditionalAccess/policies", params={"$select": "id,conditions"}):
            users = (p.get("conditions") or {}).get("users") or {}
            ids |= set(users.get("includeGroups") or []) | set(users.get("excludeGroups") or [])
    except GraphError:
        pass
    _ca_cache[g.tenant_id] = (time.time(), ids)
    return ids


async def tenant_groups(g: GraphClient) -> list[dict]:
    groups = await g.get_all("/groups", params={"$select": GROUP_SELECT, "$top": "999"})
    for grp in groups:
        grp["kind"] = kind(grp)
        grp["kind_label"] = KIND_LABEL[grp["kind"]]
    return sorted(groups, key=lambda x: (x.get("displayName") or "").lower())


async def add_to_groups(tenant, g: GraphClient, uid: str, upn: str, groups: list[dict]) -> list[dict]:
    """Add a user to groups. Returns one result per group: {name, ok, detail}."""
    results, exchange_groups = [], []
    for grp in groups:
        k = grp.get("kind") or kind(grp)
        if k == "readonly":
            results.append({"name": grp["displayName"], "ok": False, "detail": "Dynamic or synced group; can't add members here"})
        elif k == "distribution":
            exchange_groups.append({"id": grp.get("mail") or grp["id"], "name": grp["displayName"]})
        else:
            try:
                await g.request("POST", f"/groups/{grp['id']}/members/$ref",
                                json={"@odata.id": f"https://graph.microsoft.com/v1.0/directoryObjects/{uid}"})
                results.append({"name": grp["displayName"], "ok": True, "detail": ""})
            except GraphError as e:
                already = "already exist" in e.message.lower()
                results.append({"name": grp["displayName"], "ok": already,
                                "detail": "Already a member" if already else e.message})
    if exchange_groups:
        try:
            for r in await exo.run(tenant["tenant_id"], "addToDistributionGroups", identity=upn, groups=exchange_groups):
                results.append({"name": r["name"], "ok": r["ok"], "detail": r["detail"]})
        except exo.ExoError as e:
            for grp in exchange_groups:
                results.append({"name": grp["name"], "ok": False, "detail": str(e)})
    return results
