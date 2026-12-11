"""Security review: findings that are cause for concern, with fixes where they make sense."""
import asyncio
from urllib.parse import quote
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse

from . import auth, cache, db, exo
from .graph import GraphClient, GraphError
from .protection import guard, role_holders
from .web import connected_tenant, flash, render, templates

router = APIRouter(prefix="/tenants/{pk}")

STALE_DAYS = 90
RISK_RECENT_DAYS = 30
GA_ROLE = "Global Administrator"
MICROSOFT_TENANTS = {"f8cdef31-a31e-4b4a-93e4-5f571e91255a", "72f988bf-86f1-41af-91ab-2d7cd011db47"}
# Delegated scopes that let an app read or send mail, or read and write files, as the user.
RISKY_SCOPES = {
    "Mail.Read", "Mail.ReadWrite", "Mail.Send", "Mail.Read.Shared", "Mail.ReadWrite.Shared", "Mail.Send.Shared",
    "MailboxSettings.ReadWrite", "Files.Read.All", "Files.ReadWrite.All", "Sites.Read.All", "Sites.ReadWrite.All",
    "Contacts.ReadWrite", "full_access_as_user", "EWS.AccessAsUser.All", "Directory.ReadWrite.All",
    "Directory.AccessAsUser.All", "User.ReadWrite.All",
}
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "cleanup": 3, "ok": 4, "unavailable": 5}


def finding(severity, title, detail, items=None, action=None, link=None):
    return {"severity": severity, "title": title, "detail": detail, "items": items or [], "action": action,
            "link": link}


def unavailable(title, why):
    return finding("unavailable", title, why)


def _license_note(e: GraphError) -> str:
    msg = e.message
    if e.status == 403 and ("premium" in msg.lower() or "license" in msg.lower() or "P1" in msg or "P2" in msg):
        return "Needs Entra ID P1/P2 (included in Business Premium and E3/E5)."
    if e.status == 403:
        return "Permission missing. Click Re-consent on the Tenants page (needs a client Global Admin)."
    return msg


def _parse_dt(v):
    if not v:
        return None
    try:
        return datetime.fromisoformat(v[:19]).replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _ago(when, now):
    if not when:
        return "at an unknown date"
    days = (now - when).days
    if days < 1:
        return "today"
    if days < 60:
        return f"{days} day{'s' if days != 1 else ''} ago"
    if days < 730:
        return f"{days // 30} months ago"
    return f"{days // 365} years ago ({when:%b %Y})"


async def _try(coro):
    try:
        return await coro, None
    except GraphError as e:
        return None, e


async def run_checks(tenant) -> dict:
    g = GraphClient(tenant["tenant_id"])
    select = "id,displayName,userPrincipalName,accountEnabled,userType,assignedLicenses,createdDateTime"
    (users_si, users_err), (reg, reg_err), (sd, sd_err), (ca, ca_err), (risky, risky_err), (score, score_err), \
        (grants, grants_err), holders = await asyncio.gather(
            _try(g.get_all("/users", params={"$select": select + ",signInActivity", "$top": "999"})),
            _try(g.get_all("/reports/authenticationMethods/userRegistrationDetails", params={"$top": "999"})),
            _try(g.get("/policies/identitySecurityDefaultsEnforcementPolicy")),
            _try(g.get_all("/identity/conditionalAccess/policies")),
            _try(g.get_all("/identityProtection/riskyUsers", params={"$filter": "riskState eq 'atRisk'"})),
            _try(g.get("/security/secureScores", params={"$top": "1"})),
            _try(g.get_all("/oauth2PermissionGrants")),
            role_holders(tenant["tenant_id"]),
        )
    users = users_si
    if users is None:  # signInActivity needs P1; fall back to the basic list
        users = await g.get_all("/users", params={"$select": select, "$top": "999"})
    by_id = {u["id"]: u for u in users}
    members = [u for u in users if u.get("userType") == "Member"]
    findings = []

    def item(u, extra=""):
        return {"uid": u["id"], "upn": u.get("userPrincipalName"), "name": u.get("displayName"), "extra": extra}

    # --- MFA protection at the tenant level ---
    if sd_err and ca_err:
        findings.append(unavailable("MFA enforcement", _license_note(sd_err)))
    else:
        sd_on = bool(sd and sd.get("isEnabled"))
        ca_on = [p for p in (ca or []) if p.get("state") == "enabled"]
        if not sd_on and not ca_on:
            findings.append(finding("critical", "Nothing enforces MFA",
                "Security defaults are off and there are no enabled Conditional Access policies. "
                "Anyone with a password can sign in. Turn on security defaults, or create a Conditional Access "
                "policy that requires MFA for all users."))
        else:
            how = "Security defaults are on." if sd_on else f"{len(ca_on)} Conditional Access policies are enabled."
            findings.append(finding("ok", "MFA enforcement", how))

    # --- admin roles ---
    if "*" not in holders:
        gas = [by_id[uid] for uid, roles in holders.items() if GA_ROLE in roles and uid in by_id]
        if len(gas) > 4:
            findings.append(finding("high", f"{len(gas)} Global Admins",
                "Microsoft recommends fewer than 5. Each one is a full-takeover risk if compromised.",
                [item(u) for u in gas]))
        elif len(gas) == 1:
            findings.append(finding("medium", "Only one Global Admin",
                "If that account is locked out there's no way back in. Add a second (break-glass) admin.",
                [item(u) for u in gas]))

    # --- MFA registration ---
    if reg_err:
        findings.append(unavailable("MFA registration", _license_note(reg_err)))
    else:
        enabled_ids = {u["id"] for u in members if u.get("accountEnabled")}
        no_mfa = [r for r in reg if not r.get("isMfaRegistered") and r["id"] in enabled_ids]
        admins = [r for r in no_mfa if r.get("isAdmin") or r["id"] in holders]
        others = [r for r in no_mfa if r not in admins and by_id.get(r["id"], {}).get("assignedLicenses")]
        if admins:
            findings.append(finding("critical", "Admins without MFA registered",
                "Admin accounts with only a password. Register MFA for them now, or block sign-in until they do.",
                [item(by_id[r["id"]], ", ".join(holders.get(r["id"], ["Admin"]))) for r in admins if r["id"] in by_id],
                action="block"))
        if others:
            findings.append(finding("medium", "Users without MFA registered",
                "Licensed, enabled users with no MFA method. They'll be prompted if MFA is enforced, "
                "but until then a stolen password is enough.",
                [item(by_id[r["id"]]) for r in others if r["id"] in by_id]))
        if not admins and not others:
            findings.append(finding("ok", "MFA registration", "Every enabled, licensed user has MFA registered."))

    # --- risky users ---
    if risky_err:
        findings.append(unavailable("Risky users", _license_note(risky_err)))
    elif risky:
        now = datetime.now(timezone.utc)

        def risk_item(r):
            u = by_id.get(r["id"], {"id": r["id"], "userPrincipalName": r.get("userPrincipalName"),
                                    "displayName": r.get("userDisplayName")})
            when = _parse_dt(r.get("riskLastUpdatedDateTime"))
            it = item(u, f"{r.get('riskLevel', '')} risk, flagged {_ago(when, now)}")
            it["when"] = when
            return it
        items = sorted((risk_item(r) for r in risky), key=lambda i: i["when"] or now, reverse=True)
        recent_cut = now - timedelta(days=RISK_RECENT_DAYS)
        recent = [i for i in items if i["when"] and i["when"] >= recent_cut]
        stale = [i for i in items if not (i["when"] and i["when"] >= recent_cut)]
        if recent:
            findings.append(finding("critical", "Users flagged as at risk",
                f"Microsoft flagged these accounts in the last {RISK_RECENT_DAYS} days (leaked credentials, "
                "impossible travel, etc.). Investigate, sign them out and reset the password, then dismiss the flag.",
                recent, action="compromised"))
        if stale:
            findings.append(finding("cleanup", "Old risk flags never cleared",
                f"Flagged more than {RISK_RECENT_DAYS} days ago and never dismissed. If the password has been "
                "changed since, dismiss them so new alerts stand out.",
                stale, action="dismiss_risk"))
    else:
        findings.append(finding("ok", "Risky users", "No users are currently flagged as at risk."))

    # --- stale accounts and guests (need signInActivity) ---
    cutoff = datetime.now(timezone.utc) - timedelta(days=STALE_DAYS)

    def last_sign_in(u):
        si = u.get("signInActivity") or {}
        vals = [v for v in (si.get("lastSignInDateTime"), si.get("lastNonInteractiveSignInDateTime"),
                            si.get("lastSuccessfulSignInDateTime")) if v]
        return max(vals) if vals else None

    def older_than_cutoff(ts):
        return ts is None or datetime.fromisoformat(ts.replace("Z", "+00:00")) < cutoff

    if users_si is None:
        findings.append({**unavailable("Inactive accounts", _license_note(users_err)),
                         "link": ("Open guest review", "security/guests")})
    else:
        stale = []
        for u in members:
            if not u.get("accountEnabled") or not u.get("assignedLicenses"):
                continue
            created = u.get("createdDateTime")
            if created and datetime.fromisoformat(created.replace("Z", "+00:00")) > cutoff:
                continue  # new accounts get a grace period
            ls = last_sign_in(u)
            if older_than_cutoff(ls):
                stale.append(item(u, f"last sign-in {ls[:10] if ls else 'never'}"))
        if stale:
            findings.append(finding("medium", f"No sign-in for {STALE_DAYS}+ days",
                "Enabled, licensed accounts nobody seems to use. Old accounts are a favorite target. "
                "Block them (and reclaim the license) if they're not needed. Shared mailboxes shouldn't be licensed "
                "user accounts; convert them on the user page.", stale, action="block"))
        guests = [u for u in users if u.get("userType") == "Guest" and u.get("accountEnabled")]
        stale_guests = [item(u, f"last sign-in {last_sign_in(u)[:10] if last_sign_in(u) else 'never'}")
                        for u in guests if older_than_cutoff(last_sign_in(u))]
        if stale_guests:
            findings.append(finding("medium", f"Guests inactive for {STALE_DAYS}+ days",
                "Outside people who still have access but haven't used it. Remove guests who no longer need it.",
                stale_guests, action="block", link=("Open guest review", "security/guests")))
        else:
            findings.append(finding("ok", "Guests", f"No guests inactive for {STALE_DAYS}+ days.",
                                    link=("Open guest review", "security/guests")))

    # --- disabled users still licensed ---
    lic_disabled = [item(u) for u in members if not u.get("accountEnabled") and u.get("assignedLicenses")]
    if lic_disabled:
        findings.append(finding("cleanup", "Blocked users still holding licenses",
            "These licenses are paid for but unusable. Remove them, or convert the mailbox to shared first if "
            "someone needs the mail.", lic_disabled, action="remove_licenses"))

    # --- risky app consents ---
    if grants_err:
        findings.append(unavailable("App permissions", _license_note(grants_err)))
    else:
        from .config import get_settings
        own_app = get_settings().client_id
        apps: dict[str, dict] = {}
        for gr in grants:
            scopes = set((gr.get("scope") or "").split())
            bad = scopes & RISKY_SCOPES
            if not bad:
                continue
            a = apps.setdefault(gr["clientId"], {"scopes": set(), "users": set(), "tenant_wide": False})
            a["scopes"] |= bad
            if gr.get("consentType") == "AllPrincipals":
                a["tenant_wide"] = True
            elif gr.get("principalId"):
                a["users"].add(gr["principalId"])
        items = []
        for sp_id, a in apps.items():
            try:
                sp = await g.get(f"/servicePrincipals/{sp_id}",
                                 params={"$select": "displayName,appId,appOwnerOrganizationId,publisherName"})
            except GraphError:
                continue
            if sp.get("appOwnerOrganizationId") in MICROSOFT_TENANTS or sp.get("appId") == own_app:
                continue
            who = "everyone (admin consent)" if a["tenant_wide"] else f"{len(a['users'])} user(s)"
            items.append({"uid": None, "upn": sp.get("publisherName") or "", "name": sp.get("displayName"),
                          "extra": f"{', '.join(sorted(a['scopes']))} · granted for {who}"})
        if items:
            findings.append(finding("high", "Third-party apps with access to mail or files",
                "Apps that can read or send mail or read files on users' behalf. Make sure you recognise each one; "
                "unknown apps here are a classic phishing outcome. Disable them or remove their permissions on the App "
                "consents page.", items, link=("Review app consents", "security/apps")))
        else:
            findings.append(finding("ok", "App permissions", "No third-party apps have access to mail or files.",
                                    link=("See all app consents", "security/apps")))

    secure = None
    if score and score.get("value"):
        s = score["value"][0]
        secure = {"current": round(s.get("currentScore", 0)), "max": round(s.get("maxScore", 0)),
                  "date": (s.get("createdDateTime") or "")[:10]}
    findings.sort(key=lambda f: SEVERITY_ORDER[f["severity"]])
    return {"findings": findings, "secure_score": secure,
            "secure_score_error": _license_note(score_err) if score_err else None}


@router.get("/security")
async def security_page(request: Request, pk: int, refresh: int = 0, user=Depends(auth.current_user)):
    tenant = connected_tenant(pk, user)
    c = None if refresh else cache.get("security", pk)
    if not c:
        c = cache.put("security", pk, await run_checks(tenant))
    from .mailchecks import scan_state
    return render(request, "security.html", tenant=tenant, updated=c["at"], rule_scan=scan_state(pk), **c["data"])


@router.get("/security/forwarding", response_class=HTMLResponse)
async def forwarding_fragment(request: Request, pk: int, refresh: int = 0, user=Depends(auth.current_user)):
    tenant = connected_tenant(pk, user)
    c = None if refresh else cache.get("forwarding", pk)
    if c:
        return templates.TemplateResponse(request, "_forwarding.html", dict(tenant=tenant, **c["data"], updated=c["at"]))
    rows, error = None, None
    try:
        rows = await exo.run(tenant["tenant_id"], "forwarding")
    except exo.ExoError as e:
        error = str(e)
    uids = {}
    if rows:
        g = GraphClient(tenant["tenant_id"])
        for r in rows:
            try:
                u = await g.get(f"/users/{quote(r['upn'], safe='')}", params={"$select": "id"})
                uids[r["upn"]] = u["id"]
            except GraphError:
                pass
    data = dict(rows=rows or [], error=error, uids=uids)
    c = cache.put("forwarding", pk, data) if not error else {"at": None}
    return templates.TemplateResponse(request, "_forwarding.html", dict(tenant=tenant, **data, updated=c["at"]))


@router.post("/users/{uid}/remove-forwarding")
async def remove_forwarding(request: Request, pk: int, uid: str, user=Depends(auth.current_user)):
    tenant = connected_tenant(pk, user)
    g = GraphClient(tenant["tenant_id"])
    if (denied := await guard(request, tenant, user, g, uid, "exchange.remove_forwarding")):
        return denied
    target = await g.get(f"/users/{uid}", params={"$select": "userPrincipalName"})
    upn = target["userPrincipalName"]
    try:
        await exo.run(tenant["tenant_id"], "removeForwarding", identity=upn)
        db.audit(user["upn"], "exchange.remove_forwarding", "ok", tenant=tenant["domain"], target=upn)
        flash(request, f"Forwarding removed from {upn}.", "ok")
    except exo.ExoError as e:
        db.audit(user["upn"], "exchange.remove_forwarding", "failed", tenant=tenant["domain"], target=upn, detail=str(e))
        flash(request, f"Removing forwarding failed: {e}", "error")
    return RedirectResponse(f"/tenants/{pk}/security", status_code=303)


@router.post("/security/dismiss-risk")
async def dismiss_risk(request: Request, pk: int, uids: list[str] = Form(...), user=Depends(auth.current_user)):
    """Tell Identity Protection these users are no longer at risk (needs IdentityRiskyUser.ReadWrite.All)."""
    tenant = connected_tenant(pk, user)
    g = GraphClient(tenant["tenant_id"])
    uids = [u for u in uids if u][:60]
    if not user["is_admin"]:
        from .protection import protection_reason
        keep = []
        for uid in uids:
            try:
                t = await g.get(f"/users/{uid}", params={"$select": "id,userPrincipalName"})
            except GraphError:
                continue
            if await protection_reason(tenant, t["id"], t["userPrincipalName"]):
                db.audit(user["upn"], "security.dismiss_risk", "denied", tenant=tenant["domain"],
                         target=t["userPrincipalName"], detail="protected account")
                flash(request, f"{t['userPrincipalName']} is a protected account; only an admin can dismiss its risk flag.", "error")
            else:
                keep.append(uid)
        uids = keep
        if not uids:
            return RedirectResponse(f"/tenants/{pk}/security", status_code=303)
    try:
        await g.request("POST", "/identityProtection/riskyUsers/dismiss", json={"userIds": uids})
        db.audit(user["upn"], "security.dismiss_risk", "ok", tenant=tenant["domain"], detail=f"{len(uids)} user(s)")
        flash(request, f"Dismissed the risk flag on {len(uids)} user{'s' if len(uids) != 1 else ''}.", "ok")
    except GraphError as e:
        db.audit(user["upn"], "security.dismiss_risk", "failed", tenant=tenant["domain"], detail=e.message)
        msg = ("The app needs the IdentityRiskyUser.ReadWrite.All permission (then Re-consent)."
               if e.status == 403 else e.message)
        flash(request, f"Dismiss failed: {msg}", "error")
    return RedirectResponse(f"/tenants/{pk}/security", status_code=303)
