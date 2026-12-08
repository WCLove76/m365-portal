"""Exchange Online actions, run through PowerShell (ExchangeOnlineManagement) with the app certificate."""
import asyncio
import json
from pathlib import Path

from .config import get_settings
from .graph import GraphClient

SCRIPT = Path(__file__).parent / "ps" / "exo.ps1"
_initial_domains: dict[str, str] = {}


class ExoError(Exception):
    pass


async def initial_domain(tenant_id: str) -> str:
    """Exchange app-only sign-in needs the tenant's *.onmicrosoft.com domain."""
    if tenant_id not in _initial_domains:
        org = (await GraphClient(tenant_id).get("/organization"))["value"][0]
        _initial_domains[tenant_id] = next(
            d["name"] for d in org["verifiedDomains"] if d.get("isInitial")
        )
    return _initial_domains[tenant_id]


async def run(tenant_id: str, action: str, timeout: int = 180, **args):
    s = get_settings()
    request = {
        "org": await initial_domain(tenant_id),
        "appId": s.client_id,
        "certPath": str(s.cert_path),
        "keyPath": str(s.key_path),
        "action": action,
        "args": args,
    }
    try:
        proc = await asyncio.create_subprocess_exec(
            "pwsh", "-NoLogo", "-NoProfile", "-NonInteractive", "-File", str(SCRIPT),
            stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
        )
    except FileNotFoundError:
        raise ExoError("PowerShell isn't installed in this container. Rebuild the image from the latest code.")
    try:
        out, err = await asyncio.wait_for(proc.communicate(json.dumps(request).encode()), timeout)
    except asyncio.TimeoutError:
        proc.kill()
        raise ExoError("Exchange Online didn't respond in time. Try again, or narrow the search.")
    try:
        result = json.loads(out.decode() or "{}")
    except json.JSONDecodeError:
        raise ExoError((err.decode() or out.decode() or "PowerShell failed").strip()[:500])
    if not result.get("ok"):
        msg = result.get("error") or err.decode().strip()[:500] or "Unknown Exchange error"
        if "401" in msg or "Unauthorized" in msg or "permission" in msg.lower():
            msg += " (Check that the app has the Exchange Administrator role in this tenant and that consent includes Exchange.ManageAsApp.)"
        raise ExoError(msg)
    return result.get("data")
