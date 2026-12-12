"""Email domain health: MX, SPF, DKIM, DMARC (and optional URIports DMARC stats) for each tenant domain."""
import asyncio
import json
import re
import time

import dns.asyncresolver
import dns.exception
import dns.resolver
import httpx
from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import RedirectResponse

from . import auth, cache, db, exo
from .config import get_settings
from .graph import GraphClient, GraphError
from .web import connected_tenant, flash, render

router = APIRouter(prefix="/tenants/{pk}")
URIPORTS = "https://app.uriports.com/api/v1"
URIPORTS_CACHE_SECONDS = 6 * 3600  # their data updates daily; /dmarc allows 10 calls an hour

_resolver = dns.asyncresolver.Resolver()
_resolver.lifetime = 6


async def txt(name: str) -> list[str] | None:
    """TXT strings for name; [] if none; None if the lookup itself failed."""
    try:
        ans = await _resolver.resolve(name, "TXT")
        return [b"".join(r.strings).decode(errors="replace") for r in ans]
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return []
    except (dns.exception.DNSException, OSError):
        return None


async def mx(name: str) -> list[str] | None:
    try:
        ans = await _resolver.resolve(name, "MX")
        return [str(r.exchange).rstrip(".").lower() for r in sorted(ans, key=lambda r: r.preference)]
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return []
    except (dns.exception.DNSException, OSError):
        return None


async def cname(name: str) -> str | None:
    try:
        ans = await _resolver.resolve(name, "CNAME")
        return str(ans[0].target).rstrip(".").lower()
    except (dns.exception.DNSException, OSError):
        return None


async def spf_lookups(record: str, depth: int = 0, seen: set | None = None) -> int:
    """Count DNS-querying mechanisms (RFC 7208 limit is 10), following include/redirect."""
    seen = seen if seen is not None else set()
    n = 0
    for term in record.split()[1:]:
        t = term.lstrip("+-~?").lower()
        if t.startswith(("include:", "redirect=")):
            n += 1
            target = t.split(":", 1)[1] if t.startswith("include:") else t.split("=", 1)[1]
            if depth < 10 and target not in seen:
                seen.add(target)
                recs = [r for r in (await txt(target) or []) if r.lower().startswith("v=spf1")]
                if recs:
                    n += await spf_lookups(recs[0], depth + 1, seen)
        elif t in ("a", "mx", "ptr") or t.startswith(("a:", "a/", "mx:", "mx/", "ptr:", "exists:")):
            n += 1
    return n


def chk(name, status, value, advice=""):
    return {"name": name, "status": status, "value": value, "advice": advice}


async def check_domain(domain: str, dkim_cfg: dict | None) -> dict:
    """status: ok / warn / bad / info / unknown."""
    mx_r, spf_r, dmarc_r, s1, s2 = await asyncio.gather(
        mx(domain), txt(domain), txt(f"_dmarc.{domain}"),
        cname(f"selector1._domainkey.{domain}"), cname(f"selector2._domainkey.{domain}"))
    checks = []

    # MX
    if mx_r is None:
        checks.append(chk("MX", "unknown", "DNS lookup failed"))
    elif not mx_r:
        checks.append(chk("MX", "info", "No MX record", "Fine if this domain never receives mail."))
    elif any(h.endswith(".mail.protection.outlook.com") for h in mx_r):
        checks.append(chk("MX", "ok", ", ".join(mx_r)))
    else:
        checks.append(chk("MX", "info", ", ".join(mx_r),
                          "Mail goes through a third-party filter first. Make sure Exchange only accepts mail from it."))

    # SPF
    sends = bool(mx_r)
    spfs = [r for r in (spf_r or []) if r.lower().startswith("v=spf1")]
    if spf_r is None:
        checks.append(chk("SPF", "unknown", "DNS lookup failed"))
    elif not spfs:
        checks.append(chk("SPF", "bad" if sends else "warn", "Missing",
                          "Add TXT: v=spf1 include:spf.protection.outlook.com -all" if sends else
                          "For a domain that never sends mail, add TXT: v=spf1 -all"))
    elif len(spfs) > 1:
        checks.append(chk("SPF", "bad", " | ".join(spfs), "More than one SPF record makes SPF fail. Merge them into one."))
    else:
        rec = spfs[0]
        low = rec.lower()
        lookups = await spf_lookups(rec)
        problems = []
        status = "ok"
        if "+all" in low or "?all" in low or not re.search(r"[-~]all\b", low) and "redirect=" not in low:
            problems.append("doesn't end with -all or ~all, so anyone can send as this domain")
            status = "bad"
        if sends and "spf.protection.outlook.com" not in low and "redirect=" not in low:
            problems.append("doesn't include spf.protection.outlook.com")
            status = "bad" if status == "bad" else "warn"
        if lookups > 10:
            problems.append(f"needs {lookups} DNS lookups (limit is 10), so receivers may treat it as failed")
            status = "bad"
        elif lookups >= 8:
            problems.append(f"uses {lookups} of 10 allowed DNS lookups")
            status = "warn" if status == "ok" else status
        checks.append(chk("SPF", status, rec, "; ".join(problems).capitalize() + "." if problems else
                          f"{lookups} of 10 DNS lookups."))

    # DKIM
    cfg = (dkim_cfg or {}).get(domain)
    if not sends:
        checks.append(chk("DKIM", "info", "Skipped: no MX record, so this domain looks unused for mail"))
    elif cfg and cfg.get("enabled"):
        checks.append(chk("DKIM", "ok", "Enabled in Exchange Online"))
    elif s1 and s2:
        checks.append(chk("DKIM", "warn", "DNS records published but signing is off",
                          "Turn on DKIM signing (button below)." if cfg is not None or dkim_cfg is not None else
                          "Turn on DKIM signing in Defender → Email authentication."))
        checks[-1]["fix"] = "enable_dkim"
    else:
        if cfg and cfg.get("selector1"):
            checks.append(chk("DKIM", "warn", "Not set up: DNS records needed",
                              "Add these two CNAME records at the domain's DNS host. Once they show up (usually "
                              "minutes, up to a day), click Turn on DKIM signing."))
            checks[-1]["dkim_records"] = [
                {"host": "selector1._domainkey", "fqdn": f"selector1._domainkey.{domain}", "target": cfg["selector1"],
                 "found": bool(s1)},
                {"host": "selector2._domainkey", "fqdn": f"selector2._domainkey.{domain}", "target": cfg["selector2"],
                 "found": bool(s2)}]
            checks[-1]["fix"] = "enable_dkim"
        else:
            checks.append(chk("DKIM", "warn", "Not set up",
                              "Unsigned mail is more likely to land in junk and DMARC relies on SPF alone."
                              + (" Click Get DNS records: Exchange creates the signing keys (signing stays off) and "
                                 "shows the two CNAME records to add." if dkim_cfg is not None else "")))
            if dkim_cfg is not None:
                checks[-1]["fix"] = "prepare_dkim"

    # DMARC
    dm = [r for r in (dmarc_r or []) if r.lower().startswith("v=dmarc1")]
    if dmarc_r is None:
        checks.append(chk("DMARC", "unknown", "DNS lookup failed"))
    elif not dm:
        checks.append(chk("DMARC", "bad", "Missing",
                          "Without DMARC anyone can spoof this domain. Start with: v=DMARC1; p=none; rua=mailto:<your report address>"))
    else:
        rec = dm[0]
        tags = {k.strip().lower(): v.strip() for k, _, v in (p.partition("=") for p in rec.split(";")) if k.strip()}
        p = tags.get("p", "").lower()
        pct = tags.get("pct", "100")
        notes, status = [], "ok"
        if p == "none":
            status = "warn"
            notes.append("Policy is monitor-only (p=none); spoofed mail is still delivered. Move to quarantine, then reject")
        elif p not in ("quarantine", "reject"):
            status = "bad"
            notes.append("Policy (p=) is missing or invalid")
        if pct != "100" and p != "none":
            notes.append(f"Only applies to {pct}% of mail")
            status = "warn" if status == "ok" else status
        if "rua" not in tags:
            notes.append("No rua= report address, so nobody sees who is sending as this domain")
            status = "warn" if status == "ok" else status
        checks.append(chk("DMARC", status, rec, ". ".join(notes) + "." if notes else ""))
        checks[-1]["uriports"] = "uriports.com" in tags.get("rua", "").lower()
    worst = max((c["status"] for c in checks), key=lambda s: ["ok", "info", "unknown", "warn", "bad"].index(s))
    return {"domain": domain, "checks": checks, "worst": worst,
            "issues": sum(1 for c in checks if c["status"] in ("warn", "bad"))}


async def tenant_domains(g: GraphClient) -> list[str]:
    org = (await g.get("/organization"))["value"][0]
    return sorted(d["name"].lower() for d in org.get("verifiedDomains", [])
                  if not d["name"].lower().endswith((".onmicrosoft.com", ".mail.onmicrosoft.com")))


async def dkim_configs(tenant_id: str) -> dict | None:
    try:
        rows = await exo.run(tenant_id, "dkim", timeout=90) or []
        return {r["domain"]: r for r in rows}
    except exo.ExoError:
        return None


async def check_tenant(tenant, with_dkim: bool = True) -> dict:
    g = GraphClient(tenant["tenant_id"])
    domains = await tenant_domains(g)
    dkim = await dkim_configs(tenant["tenant_id"]) if with_dkim else None
    results = await asyncio.gather(*(check_domain(d, dkim) for d in domains))
    return {"domains": list(results), "dkim_checked": dkim is not None}


# ---------- URIports ----------

async def uriports_dmarc() -> dict | None:
    """domain -> {p, dmarc, dkim, spf, count}; cached because the API allows 10 calls an hour."""
    key = get_settings().uriports_api_key
    if not key:
        return None
    raw = db.kv_get("uriports:dmarc")
    if raw:
        c = json.loads(raw)
        if time.time() - c["at"] < URIPORTS_CACHE_SECONDS:
            return c["data"]
    try:
        async with httpx.AsyncClient(timeout=20) as h:
            r = await h.get(f"{URIPORTS}/dmarc", headers={"Authorization": f"Bearer {key}"})
        body = r.json()
        if not body.get("success"):
            return {"_error": (body.get("error") or {}).get("message") or f"HTTP {r.status_code}"}
        data = {str(d.get("domain", "")).lower(): d for d in body.get("data") or []}
        db.kv_set("uriports:dmarc", json.dumps({"at": time.time(), "data": data}))
        return data
    except (httpx.HTTPError, ValueError) as e:
        return {"_error": str(e)[:200]}


RUA_RE = re.compile(r"mailto:([^,;\s!]+@[^,;\s!]*uriports\.com)", re.I)


def uriports_rua() -> str:
    """Your URIports report address: the setting, else the first one seen in any tenant's DMARC record."""
    if get_settings().uriports_rua:
        return get_settings().uriports_rua.removeprefix("mailto:")
    for t in db.list_tenants():
        raw = db.kv_get(f"cache:domains:{t['id']}")
        for d in (json.loads(raw)["data"].get("domains", []) if raw else []):
            for c in d.get("checks", []):
                m = RUA_RE.search(c["value"]) if c.get("name") == "DMARC" else None
                if m:
                    return m.group(1)
    return ""


def suggested_dmarc(current: str | None, rua: str) -> str:
    """DMARC record that keeps the current policy and adds the URIports address to rua=."""
    if not current or not current.lower().startswith("v=dmarc1"):
        return f"v=DMARC1; p=none; rua=mailto:{rua}"
    parts = [p.strip() for p in current.split(";") if p.strip()]
    out, done = [], False
    for p in parts:
        k, _, v = p.partition("=")
        if k.strip().lower() == "rua":
            addrs = [a.strip() for a in v.split(",") if a.strip()]
            if f"mailto:{rua}".lower() not in (a.lower() for a in addrs):
                addrs.append(f"mailto:{rua}")
            out.append("rua=" + ",".join(addrs))
            done = True
        else:
            out.append(p)
    if not done:
        out.append(f"rua=mailto:{rua}")
    return "; ".join(out)


async def uriports_add(domain: str) -> str | None:
    """Add a domain to URIports monitoring. Returns an error message, or None when it worked."""
    try:
        async with httpx.AsyncClient(timeout=20) as h:
            r = await h.post(f"{URIPORTS}/domains", json={"domains": [domain]},
                             headers={"Authorization": f"Bearer {get_settings().uriports_api_key}"})
        body = r.json()
    except (httpx.HTTPError, ValueError) as e:
        return str(e)[:200]
    if body.get("success"):
        return None
    err = body.get("error") or {}
    return err.get("message") or err.get("code") or f"HTTP {r.status_code}"


def uriports_added() -> set[str]:
    return set(json.loads(db.kv_get("uriports:added") or "[]"))


# ---------- pages ----------

@router.get("/domains")
async def domains_page(request: Request, pk: int, refresh: int = 0, user=Depends(auth.current_user)):
    tenant = connected_tenant(pk, user)
    error, result, updated = None, {"domains": [], "dkim_checked": False}, None
    c = None if refresh else cache.get("domains", pk)
    if c:
        result, updated = c["data"], c["at"]
    else:
        try:
            result = await check_tenant(tenant)
            updated = cache.put("domains", pk, result)["at"]
        except GraphError as e:
            error = e.message
    up = await uriports_dmarc()
    rua = uriports_rua() if get_settings().uriports_api_key else ""
    dmarc_fix = {}
    for d in result.get("domains", []):
        dm = next((c for c in d["checks"] if c["name"] == "DMARC"), None)
        if rua and dm and not dm.get("uriports") and dm["status"] != "unknown":
            new = dm["value"] == "Missing"
            dmarc_fix[d["domain"]] = {"record": suggested_dmarc(None if new else dm["value"], rua), "new": new}
    return render(request, "domains.html", tenant=tenant, error=error, uriports=up, updated=updated,
                  uriports_on=bool(get_settings().uriports_api_key), uriports_rua=rua, dmarc_fix=dmarc_fix,
                  uriports_added=uriports_added(), **result)


@router.post("/domains/uriports-add")
async def uriports_add_route(request: Request, pk: int, domain: str = Form(...), user=Depends(auth.require_admin)):
    tenant = connected_tenant(pk, user)
    if not get_settings().uriports_api_key:
        flash(request, "URIports isn't set up (URIPORTS_API_KEY).", "error")
        return RedirectResponse(f"/tenants/{pk}/domains", status_code=303)
    c = cache.get("domains", pk) or {}
    if domain not in [d["domain"] for d in (c.get("data") or {}).get("domains", [])]:
        flash(request, "That domain isn't one of this tenant's domains.", "error")
        return RedirectResponse(f"/tenants/{pk}/domains", status_code=303)
    err = await uriports_add(domain)
    if err:
        db.audit(user["upn"], "domains.uriports_add", "failed", tenant=tenant["domain"], target=domain, detail=err)
        flash(request, f"URIports didn't add {domain}: {err}", "error")
    else:
        added = uriports_added() | {domain}
        db.kv_set("uriports:added", json.dumps(sorted(added)))
        db.audit(user["upn"], "domains.uriports_add", "ok", tenant=tenant["domain"], target=domain)
        flash(request, f"{domain} added to URIports. Publish the DMARC record shown below so reports start arriving.",
              "ok")
    return RedirectResponse(f"/tenants/{pk}/domains#d-{domain}", status_code=303)


@router.post("/domains/enable-dkim")
async def enable_dkim(request: Request, pk: int, domain: str = Form(...), user=Depends(auth.require_admin)):
    tenant = connected_tenant(pk, user)
    try:
        await exo.run(tenant["tenant_id"], "enableDkim", domain=domain)
        db.audit(user["upn"], "domains.enable_dkim", "ok", tenant=tenant["domain"], target=domain)
        flash(request, f"DKIM signing turned on for {domain}.", "ok")
        return RedirectResponse(f"/tenants/{pk}/domains?refresh=1#d-{domain}", status_code=303)
    except exo.ExoError as e:
        db.audit(user["upn"], "domains.enable_dkim", "failed", tenant=tenant["domain"], target=domain, detail=str(e))
        flash(request, f"Couldn't turn on DKIM for {domain}: {e}", "error")
    return RedirectResponse(f"/tenants/{pk}/domains", status_code=303)


@router.post("/domains/prepare-dkim")
async def prepare_dkim(request: Request, pk: int, domain: str = Form(...), user=Depends(auth.require_admin)):
    """Create the DKIM keys with signing off, so Exchange hands out the two CNAME targets."""
    tenant = connected_tenant(pk, user)
    try:
        await exo.run(tenant["tenant_id"], "prepareDkim", domain=domain)
        db.audit(user["upn"], "domains.prepare_dkim", "ok", tenant=tenant["domain"], target=domain)
        flash(request, f"DKIM keys created for {domain}. Add the two CNAME records shown below, then turn signing on.",
              "ok")
    except exo.ExoError as e:
        db.audit(user["upn"], "domains.prepare_dkim", "failed", tenant=tenant["domain"], target=domain, detail=str(e))
        flash(request, f"Couldn't create DKIM keys for {domain}: {e}", "error")
        return RedirectResponse(f"/tenants/{pk}/domains", status_code=303)
    return RedirectResponse(f"/tenants/{pk}/domains?refresh=1#d-{domain}", status_code=303)
