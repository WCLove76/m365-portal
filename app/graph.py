"""App-only connections to client tenants through Microsoft Graph."""
from functools import lru_cache

import httpx
import msal
from starlette.concurrency import run_in_threadpool

from .config import get_settings
from .credentials import client_credential
from .skus import friendly

GRAPH = "https://graph.microsoft.com/v1.0"


class GraphError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(f"{status}: {message}")
        self.status = status
        self.message = message


@lru_cache(maxsize=64)
def _tenant_app(tenant_id: str) -> msal.ConfidentialClientApplication:
    # One MSAL client per tenant; MSAL caches the token in memory until it nears expiry.
    return msal.ConfidentialClientApplication(
        get_settings().client_id,
        authority=f"https://login.microsoftonline.com/{tenant_id}",
        client_credential=client_credential(),
    )


async def _token(tenant_id: str, resource: str = "https://graph.microsoft.com") -> str:
    result = await run_in_threadpool(
        _tenant_app(tenant_id).acquire_token_for_client, [f"{resource}/.default"]
    )
    if "access_token" not in result:
        raise GraphError(401, result.get("error_description", "Could not get a token for this tenant."))
    return result["access_token"]


class GraphClient:
    def __init__(self, tenant_id: str):
        self.tenant_id = tenant_id

    async def request(self, method: str, path: str, *, params=None, json=None, headers=None):
        if not path.startswith("https://") and (".." in path or any(ch in path for ch in "?#\\\r\n")):
            # ids come from URLs; never let one walk to another Graph path or smuggle a query string
            raise GraphError(400, "Invalid object id")
        if path.startswith("https://") and not path.startswith("https://graph.microsoft.com/"):
            # absolute URLs only come from Graph paging links; never send the token anywhere else
            raise GraphError(400, "Refusing to send the Graph token to a non-Graph address")
        token = await _token(self.tenant_id)
        hdrs = {"Authorization": f"Bearer {token}", **(headers or {})}
        url = path if path.startswith("https://") else f"{GRAPH}{path}"
        async with httpx.AsyncClient(timeout=30) as client:
            resp = await client.request(method, url, params=params, json=json, headers=hdrs)
        if resp.status_code >= 400:
            try:
                msg = resp.json()["error"]["message"]
            except Exception:
                msg = resp.text
            raise GraphError(resp.status_code, msg)
        if resp.status_code == 204 or not resp.content:
            return None
        if resp.headers.get("content-type", "").startswith("text/plain"):
            return resp.text
        return resp.json()

    async def get(self, path: str, **kw):
        return await self.request("GET", path, **kw)

    async def get_all(self, path: str, **kw) -> list:
        """Follow @odata.nextLink paging and return every item."""
        items, data = [], await self.get(path, **kw)
        while True:
            items.extend(data.get("value", []))
            nxt = data.get("@odata.nextLink")
            if not nxt:
                return items
            data = await self.get(nxt, headers=kw.get("headers"))


async def tenant_summary(tenant_id: str) -> dict:
    """Connection test: organization, user count, and licenses."""
    g = GraphClient(tenant_id)
    org = (await g.get("/organization"))["value"][0]
    user_count = await g.get("/users/$count", headers={"ConsistencyLevel": "eventual"})
    skus = await g.get_all("/subscribedSkus")
    licenses = sorted(
        (
            {
                "sku": friendly(s["skuPartNumber"]),
                "used": s["consumedUnits"],
                "total": s["prepaidUnits"]["enabled"],
            }
            for s in skus
            if s.get("capabilityStatus") == "Enabled"
        ),
        key=lambda x: x["sku"],
    )
    return {
        "display_name": org["displayName"],
        "domains": [d["name"] for d in org.get("verifiedDomains", [])],
        "user_count": int(user_count),
        "licenses": licenses,
    }
