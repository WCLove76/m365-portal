"""Tenant baseline: your standard settings, and which tenants drift from them."""
import asyncio
import json
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import RedirectResponse

from . import auth, db, exo
from .graph import GraphClient, GraphError
from .protection import role_holders
from .web import connected_tenant, flash, render, visible_tenants

router = APIRouter()

GA = "Global Administrator"
RESTRICTED_GUEST = "2af84b1e-32c8-42b7-82bc-daa82404023b"
LOW_RISK_CONSENT = "ManagePermissionGrantsForSelf.microsoft-user-default-low"
ENTRA = "https://entra.microsoft.com"

# id: (title, why, how to fix manually, one-click fix item for EXO or None, warning shown before a fix)
CHECKS = {
    "mfa": ("MFA required for everyone", "A stolen password alone shouldn't get anyone in.",
            "Turn on Security defaults, or a Conditional Access policy requiring MFA for all users.", None, None),
    "legacy_auth": ("Legacy sign-in blocked", "Old protocols (IMAP/POP/basic SMTP) skip MFA and are used in password spraying.",
                    "Security defaults block it, or a Conditional Access policy blocking 'Other clients' and 'Exchange ActiveSync'.", None, None),
    "ga_count": ("2 to 4 Global Admins", "One admin is a lockout risk; many admins is a big attack surface.",
                 "Keep a break-glass account plus your own; remove Global Admin from everyone else.", None, None),
    "user_consent": ("Users can't consent to risky apps", "Consent phishing grants attackers mail access without a password.",
                     f"Entra → Enterprise apps → Consent and permissions → 'Allow user consent for apps from verified publishers' or 'Do not allow'.", None, None),
    "admin_consent_workflow": ("Admin consent requests on", "Lets users ask for an app instead of being blocked silently.",
                               "Entra → Enterprise apps → Admin consent settings → Users can request admin consent: Yes.", None, None),
    "app_registration": ("Users can't register apps", "App registrations by users are a common persistence trick.",
                         "Entra → Users → User settings → 'Users can register applications': No.", None, None),
    "agent_blueprints": ("Users can't register agent identity blueprints",
                         "Blueprints are app-registration-like templates for AI agents; whoever creates one owns its "
                         "credentials and can create agent identities. On for all users by default since Nov 4, 2026.",
                         "Entra → Users → User settings → 'Users can register agent identity blueprints': No.", None, None),
    "tenant_creation": ("Users can't create tenants", "Stops shadow tenants outside your control.",
                        "Entra → Users → User settings → 'Restrict non-admin users from creating tenants': Yes.", None, None),
    "guest_invites": ("Only admins invite guests", "Keeps outside access deliberate.",
                      "Entra → External Identities → External collaboration settings → Guest invite settings.", None, None),
    "guest_access": ("Guests can't browse the directory", "Guests shouldn't see your user and group list.",
                     "Entra → External Identities → External collaboration settings → Guest user access: most restrictive.", None, None),
    "audit_log": ("Audit logging on", "Without it you can't investigate a compromise.",
                  "Purview → Audit → Start recording.", "auditLog", None),
    "mailbox_audit": ("Mailbox auditing on", "Records who read, moved or deleted mail.",
                      "Set-OrganizationConfig -AuditDisabled $false", "mailboxAudit", None),
    "auto_forward": ("Automatic external forwarding blocked", "Attackers set forwarding rules to quietly copy mail out.",
                     "Defender → Anti-spam → Outbound policy (Default) → Automatic forwarding: Off.", "autoForward",
                     "This stops ALL automatic forwarding to outside addresses, including any legitimate ones. Check the Security page's forwarding list first."),
    "smtp_auth": ("SMTP AUTH off", "Basic-auth SMTP bypasses MFA.",
                  "Set-TransportConfig -SmtpClientAuthenticationDisabled $true (re-enable per mailbox for scanners/printers).", "smtpAuth",
                  "Scanners, printers and apps that send through smtp.office365.com with a username/password will STOP sending. Only do this if none are in use, or re-enable it on their mailboxes."),
    "external_tag": ("External sender tag in Outlook", "The 'External' tag helps users spot impersonation.",
                     "Set-ExternalInOutlook -Enabled $true", "externalTag", None),
    "modern_auth": ("Modern authentication for Exchange", "Required for MFA in Outlook.",
                    "Set-OrganizationConfig -OAuth2ClientProfileEnabled $true", "modernAuth", None),
}
DEFAULT_ON = list(CHECKS)
ADDED_LATER = {"agent_blueprints"}   # checks added after "baseline:known" tracking began (0.41.2)


def standard() -> list[str]:
    raw = db.kv_get("baseline:standard")
    if not raw:
        return DEFAULT_ON
    chosen = json.loads(raw)
    # checks added since the standard was last saved start on (like new alert types)
    raw_known = db.kv_get("baseline:known")
    known = set(json.loads(raw_known)) if raw_known else set(CHECKS) - ADDED_LATER
    return [k for k in CHECKS if k in chosen or k not in known]


def exceptions(pk: int) -> dict:
    raw = db.kv_get(f"baseline:except:{pk}")
    return json.loads(raw) if raw else {}


def res(status, detail=""):
    return {"status": status, "detail": detail}  # pass / fail / unknown


async def _get(coro):
    try:
        return await coro, None
    except GraphError as e:
        return None, e


def _err(e: GraphError) -> str:
    if e.status == 403:
        m = e.message.lower()
        return "Needs Entra ID P1 to read" if ("premium" in m or "license" in m) else "Permission missing (Re-consent)"
    return e.message[:150]


async def evaluate(tenant) -> dict:
    g = GraphClient(tenant["tenant_id"])
    (sd, sd_e), (ca, ca_e), (authz, az_e), (acr, acr_e), (authz_b, azb_e), holders, exo_r = await asyncio.gather(
        _get(g.get("/policies/identitySecurityDefaultsEnforcementPolicy")),
        _get(g.get_all("/identity/conditionalAccess/policies")),
        _get(g.get("/policies/authorizationPolicy")),
        _get(g.get("/policies/adminConsentRequestPolicy")),
        _get(g.get("https://graph.microsoft.com/beta/policies/authorizationPolicy")),
        role_holders(tenant["tenant_id"]),
        _exo(tenant),
    )
    r = {}
    sd_on = bool(sd and sd.get("isEnabled"))
    live = [p for p in (ca or []) if p.get("state") == "enabled"]

    def ca_all_users(p):
        return "All" in (((p.get("conditions") or {}).get("users") or {}).get("includeUsers") or [])

    def grant(p):
        return ((p.get("grantControls") or {}).get("builtInControls") or [])

    if sd_e and ca_e:
        r["mfa"] = r["legacy_auth"] = res("unknown", _err(sd_e))
    else:
        mfa_ca = [p for p in live if ca_all_users(p) and ("mfa" in grant(p) or (p.get("grantControls") or {}).get("authenticationStrength"))]
        r["mfa"] = res("pass", "Security defaults on") if sd_on else \
            res("pass", f"Conditional Access: {mfa_ca[0]['displayName']}") if mfa_ca else \
            res("fail", "Neither Security defaults nor an all-users MFA policy is on")
        legacy = [p for p in live if "block" in grant(p) and ca_all_users(p) and
                  {"other", "exchangeActiveSync"} & set((p.get("conditions") or {}).get("clientAppTypes") or [])]
        r["legacy_auth"] = res("pass", "Security defaults on") if sd_on else \
            res("pass", f"Conditional Access: {legacy[0]['displayName']}") if legacy else \
            res("fail", "No policy blocks legacy authentication")

    if "*" in holders:
        r["ga_count"] = res("unknown", "Couldn't read admin roles")
    else:
        n = sum(1 for roles in holders.values() if GA in roles)
        r["ga_count"] = res("pass" if 2 <= n <= 4 else "fail", f"{n} Global Admin{'s' if n != 1 else ''}")

    if az_e:
        for k in ("user_consent", "app_registration", "tenant_creation", "guest_invites", "guest_access"):
            r[k] = res("unknown", _err(az_e))
    else:
        perms = authz.get("defaultUserRolePermissions") or {}
        grants = perms.get("permissionGrantPoliciesAssigned") or []
        risky_consent = [x for x in grants if x.startswith("ManagePermissionGrantsForSelf") and x != LOW_RISK_CONSENT]
        r["user_consent"] = res("fail", "Users can consent to any app") if risky_consent else \
            res("pass", "Verified publishers / low-risk only" if grants else "User consent off")
        r["app_registration"] = res("fail" if perms.get("allowedToCreateApps", True) else "pass",
                                    "Users can register apps" if perms.get("allowedToCreateApps", True) else "Blocked")
        r["tenant_creation"] = res("fail" if perms.get("allowedToCreateTenants", True) else "pass",
                                   "Users can create tenants" if perms.get("allowedToCreateTenants", True) else "Blocked")
        inv = authz.get("allowInvitesFrom", "everyone")
        r["guest_invites"] = res("pass" if inv in ("adminsAndGuestInviters", "none") else "fail", f"Invites allowed from: {inv}")
        gr = authz.get("guestUserRoleId", "")
        r["guest_access"] = res("pass" if gr == RESTRICTED_GUEST else "fail",
                                "Most restrictive" if gr == RESTRICTED_GUEST else "Guests can see directory objects")

    # agent identity blueprints: only on the beta policy so far, and the property name may still change
    if azb_e:
        r["agent_blueprints"] = res("unknown", _err(azb_e))
    else:
        pol = (authz_b.get("value") or [authz_b])[0] if isinstance(authz_b, dict) else {}
        bp = (pol.get("defaultUserRolePermissions") or {}).get("allowedToCreateAgentIdentityBlueprints")
        r["agent_blueprints"] = res("unknown", "Microsoft doesn't report this setting for this tenant yet") if bp is None \
            else res("fail", "Users can register blueprints") if bp else res("pass", "Blocked")

    r["admin_consent_workflow"] = res("unknown", _err(acr_e)) if acr_e else \
        res("pass" if acr.get("isEnabled") else "fail", "On" if acr.get("isEnabled") else "Off")

    x, xerr = exo_r
    if xerr:
        for k in ("audit_log", "mailbox_audit", "auto_forward", "smtp_auth", "external_tag", "modern_auth"):
            r[k] = res("unknown", xerr)
    else:
        def b(key, err, good, ok_txt, bad_txt):
            if key not in x:
                return res("unknown", (x.get(err) or "Not readable")[:150])
            return res("pass", ok_txt) if x[key] == good else res("fail", bad_txt)
        r["audit_log"] = b("auditLog", "auditLogError", True, "On", "Off")
        r["mailbox_audit"] = b("mailboxAudit", "orgError", True, "On", "Disabled for the organization")
        r["modern_auth"] = b("modernAuth", "orgError", True, "On", "Off")
        r["smtp_auth"] = b("smtpAuthDisabled", "smtpError", True, "Off org-wide", "On org-wide")
        r["external_tag"] = b("externalTag", "externalTagError", True, "On", "Off")
        if "autoForward" in x:
            mode = x["autoForward"]
            r["auto_forward"] = res("pass", "Off" if mode == "Off" else "Automatic (Microsoft blocks it)") \
                if mode in ("Off", "Automatic") else res("fail", f"Mode: {mode}")
        else:
            r["auto_forward"] = res("unknown", (x.get("autoForwardError") or "Not readable")[:150])
    return {"checked": datetime.now(timezone.utc).isoformat(timespec="seconds"), "results": r}


async def _exo(tenant):
    try:
        return await exo.run(tenant["tenant_id"], "baseline", timeout=120) or {}, None
    except exo.ExoError as e:
        return None, str(e)[:150]


def cached(pk: int) -> dict | None:
    raw = db.kv_get(f"baseline:result:{pk}")
    return json.loads(raw) if raw else None


async def refresh(tenant) -> dict:
    out = await evaluate(tenant)
    db.kv_set(f"baseline:result:{tenant['id']}", json.dumps(out))
    return out


def score(pk: int, c: dict | None) -> dict:
    """pass/fail counts against the standard, minus this tenant's exceptions."""
    if not c:
        return {"pass": 0, "fail": 0, "unknown": 0, "total": 0}
    ex = exceptions(pk)
    items = [k for k in standard() if k not in ex and k in c["results"]]
    out = {"pass": 0, "fail": 0, "unknown": 0, "total": len(items)}
    for k in items:
        out[c["results"][k]["status"]] += 1
    return out


# ---------- pages ----------

@router.get("/baseline")
async def baseline_page(request: Request, user=Depends(auth.current_user)):
    rows = []
    for t in visible_tenants(user):
        if t["tenant_id"]:
            c = cached(t["id"])
            rows.append({"t": t, "c": c, "ex": exceptions(t["id"]), "score": score(t["id"], c)})
    return render(request, "baseline.html", rows=rows, checks=CHECKS, std=standard())


@router.post("/baseline/standard")
async def save_standard(request: Request, items: list[str] = Form(default=[]), user=Depends(auth.require_admin)):
    chosen = [k for k in CHECKS if k in items]
    db.kv_set("baseline:standard", json.dumps(chosen))
    db.kv_set("baseline:known", json.dumps(list(CHECKS)))
    db.audit(user["upn"], "baseline.standard", "ok", detail=", ".join(chosen))
    flash(request, "Baseline saved.", "ok")
    return RedirectResponse("/baseline", status_code=303)


@router.get("/tenants/{pk}/baseline")
async def tenant_baseline(request: Request, pk: int, user=Depends(auth.current_user)):
    tenant = connected_tenant(pk, user)
    c = cached(pk) or await refresh(tenant)
    return render(request, "tenant_baseline.html", tenant=tenant, c=c, checks=CHECKS, std=standard(),
                  ex=exceptions(pk), score=score(pk, c))


@router.post("/tenants/{pk}/baseline/refresh")
async def tenant_baseline_refresh(request: Request, pk: int, user=Depends(auth.current_user)):
    tenant = connected_tenant(pk, user)
    await refresh(tenant)
    flash(request, "Baseline re-checked.", "ok")
    return RedirectResponse(f"/tenants/{pk}/baseline", status_code=303)


@router.post("/tenants/{pk}/baseline/exception")
async def tenant_baseline_exception(request: Request, pk: int, item: str = Form(...), note: str = Form(""),
                                    remove: str = Form(""), user=Depends(auth.require_admin)):
    tenant = connected_tenant(pk, user)
    ex = exceptions(pk)
    if remove:
        ex.pop(item, None)
    elif item in CHECKS:
        ex[item] = note.strip()[:200] or "Not applicable"
    db.kv_set(f"baseline:except:{pk}", json.dumps(ex))
    db.audit(user["upn"], "baseline.exception", "removed" if remove else "added", tenant=tenant["domain"], target=item, detail=note)
    return RedirectResponse(f"/tenants/{pk}/baseline", status_code=303)


@router.post("/tenants/{pk}/baseline/fix")
async def tenant_baseline_fix(request: Request, pk: int, item: str = Form(...), user=Depends(auth.require_admin)):
    tenant = connected_tenant(pk, user)
    fix = CHECKS.get(item, (None,) * 5)[3]
    if not fix:
        flash(request, "That one can't be fixed from the portal.", "error")
        return RedirectResponse(f"/tenants/{pk}/baseline", status_code=303)
    try:
        await exo.run(tenant["tenant_id"], "baselineFix", item=fix)
        db.audit(user["upn"], "baseline.fix", "ok", tenant=tenant["domain"], target=item)
        flash(request, f"Fixed: {CHECKS[item][0]}. Exchange can take up to an hour to show the change.", "ok")
        await refresh(tenant)
    except exo.ExoError as e:
        db.audit(user["upn"], "baseline.fix", "failed", tenant=tenant["domain"], target=item, detail=str(e))
        flash(request, f"Fix failed: {e}", "error")
    return RedirectResponse(f"/tenants/{pk}/baseline", status_code=303)
