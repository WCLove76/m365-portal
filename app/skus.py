"""Friendly license names.

Microsoft publishes the official list ("Product names and service plan identifiers for licensing", a CSV); the
portal downloads it at startup and then every 2 weeks, keeping it in the database. The short list below is used
until then (and if the download fails), and anything still unknown gets a tidied part number.
"""
import csv
import io
import json
import logging
import re
import time

log = logging.getLogger(__name__)
CATALOG_URL = ("https://download.microsoft.com/download/e/3/e/e3e9faf2-f28b-490a-9ada-c6089a1fc5b0/"
               "Product%20names%20and%20service%20plan%20identifiers%20for%20licensing.csv")
REFRESH_SECONDS = 14 * 86400
_catalog: dict | None = None

FRIENDLY = {
    "O365_BUSINESS_ESSENTIALS": "Microsoft 365 Business Basic",
    "O365_BUSINESS_PREMIUM": "Microsoft 365 Business Standard",
    "SPB": "Microsoft 365 Business Premium",
    "O365_BUSINESS": "Microsoft 365 Apps for business",
    "OFFICESUBSCRIPTION": "Microsoft 365 Apps for enterprise",
    "STANDARDPACK": "Office 365 E1",
    "ENTERPRISEPACK": "Office 365 E3",
    "ENTERPRISEPREMIUM": "Office 365 E5",
    "SPE_E3": "Microsoft 365 E3",
    "SPE_E5": "Microsoft 365 E5",
    "SPE_F1": "Microsoft 365 F3",
    "M365_F1": "Microsoft 365 F1",
    "DESKLESSPACK": "Office 365 F3",
    "EXCHANGESTANDARD": "Exchange Online (Plan 1)",
    "EXCHANGEENTERPRISE": "Exchange Online (Plan 2)",
    "EXCHANGEDESKLESS": "Exchange Online Kiosk",
    "EXCHANGEARCHIVE_ADDON": "Exchange Online Archiving",
    "AAD_PREMIUM": "Microsoft Entra ID P1",
    "AAD_PREMIUM_P2": "Microsoft Entra ID P2",
    "EMS": "Enterprise Mobility + Security E3",
    "INTUNE_A": "Microsoft Intune Plan 1",
    "MCOEV": "Teams Phone Standard",
    "MCOPSTN1": "Teams Domestic Calling Plan",
    "MCOMEETADV": "Teams Audio Conferencing",
    "Microsoft_Teams_Audio_Conferencing_select_dial_out": "Teams Audio Conferencing (select dial-out)",
    "Microsoft_Teams_Premium": "Teams Premium",
    "Microsoft_Teams_Exploratory_Dept": "Teams Exploratory",
    "TEAMS_EXPLORATORY": "Teams Exploratory",
    "POWER_BI_STANDARD": "Power BI (free)",
    "POWER_BI_PRO": "Power BI Pro",
    "FLOW_FREE": "Power Automate Free",
    "POWERAPPS_DEV": "Power Apps Developer",
    "PROJECTPROFESSIONAL": "Project Plan 3",
    "VISIOCLIENT": "Visio Plan 2",
    "ATP_ENTERPRISE": "Defender for Office 365 (Plan 1)",
    "Microsoft_365_Copilot": "Microsoft 365 Copilot",
    "WINDOWS_STORE": "Windows Store for Business",
}


def _load() -> dict:
    global _catalog
    if _catalog is None:
        from . import db
        try:
            raw = db.kv_get("skus:catalog")
            _catalog = json.loads(raw)["names"] if raw else {}
        except Exception:
            _catalog = {}
    return _catalog


def tidy(part_number: str) -> str:
    """MICROSOFT_TEAMS_THING_X -> Microsoft Teams Thing X (last resort)."""
    words = re.split(r"[_\s]+", part_number.strip())
    return " ".join(w if any(c.islower() for c in w) or len(w) <= 3 else w.capitalize() for w in words if w) or part_number


def friendly(part_number: str) -> str:
    return FRIENDLY.get(part_number) or _load().get(part_number) or _load().get(part_number.upper()) or tidy(part_number)


async def refresh_catalog(force: bool = False) -> int:
    """Download Microsoft's product-name CSV into kv. Returns the number of names."""
    global _catalog
    import httpx
    from . import db
    raw = db.kv_get("skus:catalog")
    if raw and not force and time.time() - json.loads(raw).get("at", 0) < REFRESH_SECONDS:
        return len(_load())
    async with httpx.AsyncClient(timeout=60, follow_redirects=True) as c:
        r = await c.get(CATALOG_URL)
    r.raise_for_status()
    text = r.content.decode("utf-8-sig", errors="replace")
    names = {}
    for row in csv.DictReader(io.StringIO(text)):
        sid, name = (row.get("String_Id") or "").strip(), (row.get("Product_Display_Name") or "").strip()
        if sid and name:
            names[sid] = name
            names.setdefault(sid.upper(), name)
    if len(names) < 50:
        raise ValueError(f"License name list looks wrong ({len(names)} rows)")
    db.kv_set("skus:catalog", json.dumps({"at": time.time(), "names": names}))
    _catalog = names
    return len(names)


async def scheduler():
    import asyncio
    await asyncio.sleep(20)
    while True:
        try:
            n = await refresh_catalog()
            log.info("license name list: %d names", n)
        except Exception as e:
            log.warning("could not download Microsoft's license name list: %s", e)
        await asyncio.sleep(86400)
