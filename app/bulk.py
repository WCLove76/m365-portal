"""Bulk user import from CSV: upload, preview with validation, then create with the tenant's new-user defaults."""
import csv
import io
import json
import re

from fastapi import APIRouter, Depends, Request, UploadFile
from fastapi.responses import PlainTextResponse, RedirectResponse

from . import auth, db
from .fields import PROFILE_FIELDS
from .graph import GraphClient, GraphError
from .groups import add_to_groups, tenant_groups
from .users import assign_licenses, generate_password, sku_map
from .web import connected_tenant, flash, render

router = APIRouter(prefix="/tenants/{pk}")
MAX_ROWS = 300

# CSV header (case/space-insensitive) -> Graph field
COLUMNS = {
    "displayname": "displayName", "firstname": "givenName", "givenname": "givenName", "lastname": "surname",
    "surname": "surname", "username": "alias", "alias": "alias", "userprincipalname": "upn", "upn": "upn",
    "email": "upn", "jobtitle": "jobTitle", "title": "jobTitle", "department": "department",
    "company": "companyName", "companyname": "companyName", "office": "officeLocation",
    "officelocation": "officeLocation", "mobilephone": "mobilePhone", "mobile": "mobilePhone",
    "businessphone": "businessPhones", "officephone": "businessPhones", "phone": "businessPhones",
    "fax": "faxNumber", "streetaddress": "streetAddress", "street": "streetAddress", "city": "city",
    "state": "state", "postalcode": "postalCode", "zip": "postalCode", "country": "country",
    "usagelocation": "usageLocation",
}
TEMPLATE = ("DisplayName,FirstName,LastName,Username,JobTitle,Department,Company,Office,BusinessPhone,MobilePhone,"
            "StreetAddress,City,State,PostalCode,Country\n"
            "Jane Doe,Jane,Doe,jdoe,Office Manager,Admin,Contoso Inc,Main,555-123-4567,,123 Main St,Akron,OH,44308,United States\n")
ALIAS_OK = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")


def parse(text: str, domains: list[str], default_domain: str, existing: set[str]) -> list[dict]:
    reader = csv.DictReader(io.StringIO(text.lstrip("﻿")))
    rows, seen = [], set()
    for n, raw in enumerate(reader, start=2):
        if len(rows) >= MAX_ROWS:
            break
        rec = {}
        for k, v in raw.items():
            key = COLUMNS.get(re.sub(r"[\s_-]", "", (k or "").lower()))
            if key and v and v.strip():
                rec[key] = v.strip()
        if not rec:
            continue
        errors = []
        if "upn" in rec:
            alias, _, dom = rec["upn"].lower().partition("@")
            dom = dom or default_domain
        else:
            alias = (rec.get("alias") or "").lower()
            if not alias and rec.get("givenName") and rec.get("surname"):
                alias = re.sub(r"[^a-z0-9]", "", (rec["givenName"][0] + rec["surname"]).lower())
            dom = default_domain
        if not rec.get("displayName"):
            if rec.get("givenName") or rec.get("surname"):
                rec["displayName"] = f"{rec.get('givenName', '')} {rec.get('surname', '')}".strip()
            else:
                errors.append("No display name")
        if not alias or not ALIAS_OK.match(alias):
            errors.append("No valid username")
        if dom not in domains:
            errors.append(f"Domain {dom} isn't in this tenant")
        upn = f"{alias}@{dom}"
        if upn in existing:
            errors.append("Already exists")
        if upn in seen:
            errors.append("Duplicate in file")
        seen.add(upn)
        rec.update(alias=alias, upn=upn)
        rows.append({"line": n, "rec": rec, "errors": errors})
    return rows


async def _context(g, pk):
    org = (await g.get("/organization"))["value"][0]
    domains = sorted(d["name"].lower() for d in org.get("verifiedDomains", []))
    ob = db.get_onboarding(pk)
    default_domain = (ob.get("domain") or next((d for d in domains if not d.endswith(".onmicrosoft.com")), domains[0])).lower()
    return org, domains, ob, default_domain


@router.get("/users/import")
async def import_page(request: Request, pk: int, user=Depends(auth.current_user)):
    tenant = connected_tenant(pk, user)
    g = GraphClient(tenant["tenant_id"])
    org, domains, ob, default_domain = await _context(g, pk)
    skus = await sku_map(g)
    return render(request, "bulk_import.html", tenant=tenant, rows=None, default_domain=default_domain,
                  ob=ob, skus=skus, group_count=len(ob.get("groups", [])))


@router.get("/users/import/template.csv")
async def import_template(pk: int, user=Depends(auth.current_user)):
    return PlainTextResponse(TEMPLATE, media_type="text/csv",
                             headers={"Content-Disposition": 'attachment; filename="new-users.csv"'})


@router.post("/users/import/preview")
async def import_preview(request: Request, pk: int, file: UploadFile, user=Depends(auth.current_user)):
    tenant = connected_tenant(pk, user)
    g = GraphClient(tenant["tenant_id"])
    org, domains, ob, default_domain = await _context(g, pk)
    raw = await file.read(2_000_000)
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        text = raw.decode("cp1252", errors="replace")  # Excel "CSV" on Windows
    existing = {u["userPrincipalName"].lower() for u in await g.get_all("/users", params={"$select": "userPrincipalName", "$top": "999"})}
    rows = parse(text, domains, default_domain, existing)
    if not rows:
        flash(request, "No rows found. Use the template's column names (DisplayName, FirstName, LastName, Username…).", "error")
        return RedirectResponse(f"/tenants/{pk}/users/import", status_code=303)
    skus = await sku_map(g)
    good = [r["rec"] for r in rows if not r["errors"]]
    return render(request, "bulk_import.html", tenant=tenant, rows=rows, default_domain=default_domain, ob=ob,
                  skus=skus, group_count=len(ob.get("groups", [])), payload=json.dumps(good),
                  fields=[f for f, _ in PROFILE_FIELDS])


@router.post("/users/import/create")
async def import_create(request: Request, pk: int, user=Depends(auth.current_user)):
    tenant = connected_tenant(pk, user)
    form = await request.form()
    g = GraphClient(tenant["tenant_id"])
    org, domains, ob, _ = await _context(g, pk)
    try:
        recs = json.loads(form.get("payload") or "[]")[:MAX_ROWS]
    except ValueError:
        recs = []
    apply_defaults = form.get("defaults") == "on"
    usage = (ob.get("usageLocation") or org.get("countryLetterCode") or "US").upper()
    licenses = ob.get("licenses", []) if apply_defaults else []
    all_groups = {x["id"]: x for x in await tenant_groups(g)} if apply_defaults and ob.get("groups") else {}
    groups = [all_groups[x["id"]] for x in ob.get("groups", []) if x["id"] in all_groups]
    allowed = {f for f, _ in PROFILE_FIELDS}
    results = []
    for rec in recs:
        upn = rec.get("upn", "")
        if upn.split("@")[-1] not in domains:
            results.append({"upn": upn, "name": rec.get("displayName"), "ok": False, "detail": "Domain not in tenant"})
            continue
        password = generate_password()
        body = {"accountEnabled": True, "displayName": rec["displayName"], "mailNickname": rec["alias"],
                "userPrincipalName": upn, "usageLocation": (rec.get("usageLocation") or usage).upper()[:2],
                "passwordProfile": {"password": password, "forceChangePasswordNextSignIn": True}}
        for k, v in rec.items():
            if k in allowed:
                body[k] = [v] if k == "businessPhones" else v
        try:
            created = await g.request("POST", "/users", json=body)
        except GraphError as e:
            db.audit(user["upn"], "user.create", "failed", tenant=tenant["domain"], target=upn, detail=f"bulk: {e.message}")
            results.append({"upn": upn, "name": rec["displayName"], "ok": False, "detail": e.message})
            continue
        db.audit(user["upn"], "user.create", "ok", tenant=tenant["domain"], target=upn, detail="bulk import")
        notes = []
        if licenses:
            skus = await sku_map(g)  # re-read: each user uses a seat
            ready = [s for s in licenses if s in skus and skus[s]["used"] < skus[s]["total"]]
            short = [skus[s]["name"] for s in licenses if s in skus and s not in ready]
            if ready and (err := await assign_licenses(g, tenant, user, created["id"], upn, ready)):
                notes.append(f"license failed: {err}")
            if short:
                notes.append(f"no free seat: {', '.join(short)}")
        if groups:
            gr = await add_to_groups(tenant, g, created["id"], upn, groups)
            failed = [r["name"] for r in gr if not r["ok"]]
            if failed:
                notes.append(f"groups failed: {', '.join(failed)} (retry from the user page)")
        results.append({"upn": upn, "name": rec["displayName"], "ok": True, "uid": created["id"],
                        "password": password, "detail": "; ".join(notes)})
    return render(request, "bulk_result.html", tenant=tenant, results=results)
