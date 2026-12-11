"""Compromised account: one action that locks the account down and gathers what happened into a case.

Steps (each optional, each reported on its own so one failure doesn't hide the rest):
block sign-in, sign out everywhere, reset the password, remove recently added MFA methods, remove suspicious inbox
rules and mailbox forwarding (one Exchange session, which also checks whether Microsoft blocked the account from
sending and pulls the last 48 hours of mail it sent), then email-security events for the mailbox, and a new case.
"""
from collections import Counter
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, Request
from fastapi.responses import RedirectResponse

from . import auth, db, exo
from .cases import store_snapshot
from .graph import GraphClient, GraphError
from .investigate import _methods
from .protection import guard, protection_reason
from .users import generate_password
from .web import connected_tenant, flash, render

router = APIRouter(prefix="/tenants/{pk}/users/{uid}")
RECENT_MFA_DAYS = 7
TRACE_HOURS = 48


async def _target(g: GraphClient, uid: str) -> dict:
    return await g.get(f"/users/{uid}", params={"$select": "id,displayName,userPrincipalName,accountEnabled,mail"})


def _recent(methods: list[dict] | None) -> list[dict]:
    cutoff = (datetime.now(timezone.utc) - timedelta(days=RECENT_MFA_DAYS)).date().isoformat()
    return [m for m in methods or [] if m.get("segment") and m.get("created") and m["created"] >= cutoff]


@router.get("/compromised")
async def page(request: Request, pk: int, uid: str, user=Depends(auth.recent_auth)):
    tenant = connected_tenant(pk, user)
    g = GraphClient(tenant["tenant_id"])
    target = await _target(g, uid)
    methods, methods_err = await _methods(g, uid)
    reason = await protection_reason(tenant, uid, target["userPrincipalName"])
    return render(request, "compromised.html", tenant=tenant, target=target, recent=_recent(methods),
                  methods_err=methods_err, can_edit=user["is_admin"] or not reason, protected_reason=reason,
                  days=RECENT_MFA_DAYS, result=None)


@router.post("/compromised")
async def run(request: Request, pk: int, uid: str, user=Depends(auth.recent_auth)):
    tenant = connected_tenant(pk, user)
    g = GraphClient(tenant["tenant_id"])
    if (denied := await guard(request, tenant, user, g, uid, "user.compromised")):
        return denied
    form = await request.form()
    on = lambda k: form.get(k) == "on"  # noqa: E731
    target = await _target(g, uid)
    upn = target["userPrincipalName"]
    steps: list[dict] = []

    async def step(name, coro, ok_detail=""):
        try:
            await coro
            steps.append({"name": name, "ok": True, "detail": ok_detail})
            return True
        except GraphError as e:
            steps.append({"name": name, "ok": False, "detail": e.message})
            return False

    if on("block"):
        await step("Block sign-in", g.request("PATCH", f"/users/{uid}", json={"accountEnabled": False}))
    password = None
    if on("reset"):
        pw = generate_password()
        if await step("Reset password", g.request("PATCH", f"/users/{uid}", json={"passwordProfile": {
                "password": pw, "forceChangePasswordNextSignIn": True}}), "must change it at next sign-in"):
            password = pw
    if on("revoke"):
        await step("Sign out everywhere", g.request("POST", f"/users/{uid}/revokeSignInSessions"),
                   "can take a few minutes to reach every app")
    chosen = set(form.getlist("mfa"))
    if chosen:
        methods, _ = await _methods(g, uid)
        for m in [m for m in _recent(methods) if m["id"] in chosen]:
            await step(f"Remove MFA: {m['name']}", g.request(
                "DELETE", f"/users/{uid}/authentication/{m['segment']}/{m['id']}"), m.get("detail") or "")

    mail: dict = {}
    if True:   # the Exchange session also gathers evidence (blocked status, sent mail), so it always runs
        try:
            mail = await exo.run(tenant["tenant_id"], "compromiseCleanup", timeout=240, identity=upn,
                                 removeRules=on("rules"), removeForwarding=on("forwarding"), traceHours=TRACE_HOURS) or {}
            steps += mail.get("steps") or []
        except exo.ExoError as e:
            steps.append({"name": "Exchange clean-up", "ok": False, "detail": str(e)})

    sent = mail.get("sent") or []
    doms = {tenant["domain"].lower()}
    ext = [s for s in sent if (s.get("recipient") or "").rsplit("@", 1)[-1].lower() not in doms]
    subjects = Counter((s.get("subject") or "(no subject)") for s in sent).most_common(5)
    sent_summary = {"total": len(sent), "external": len(ext), "recipients": len({s.get("recipient") for s in sent}),
                    "subjects": subjects, "hours": TRACE_HOURS}

    threats = []
    try:
        from .emailsec import _cfg_or_none, overview_data
        if _cfg_or_none(pk):
            data = await overview_data(pk)
            threats = [e for e in data.get("events") or [] if (e.get("mailbox") or "").lower() == upn.lower()][:20]
    except Exception:  # noqa: BLE001 - evidence only
        threats = []

    ok = all(s["ok"] for s in steps)
    db.audit(user["upn"], "user.compromised", "ok" if ok else "partial", tenant=tenant["domain"], target=upn,
             detail="; ".join(f"{s['name']}: {'ok' if s['ok'] else 'FAILED'} {s.get('detail') or ''}".strip()
                              for s in steps)[:1000])

    snap = {"label": f"Compromised account: {upn}", "upn": upn, "steps": steps,
            "rules_removed": mail.get("rulesRemoved") or [], "forwarding_was": mail.get("forwardingWas") or "",
            "blocked_sending": bool(mail.get("blocked")), "sent": sent_summary,
            "threats": [{k: e.get(k) for k in ("created", "type_label", "what", "sender", "subject")} for e in threats],
            "by": user["upn"]}
    token = store_snapshot(pk, "compromise", f"{upn}:{datetime.now(timezone.utc).isoformat()}", snap)
    case_id = None
    if on("case"):
        from .cases import _load_snapshot
        case_id = db.case_create(pk, f"Compromised account: {target.get('displayName') or upn}", user["upn"],
                                 {"items": [_load_snapshot(pk, token)], "notes": [], "client_summary": "",
                                  "client_actions": "", "client_next": ""})
        db.audit(user["upn"], "case.create", "ok", tenant=tenant["domain"], target=f"case {case_id}",
                 detail=f"Compromised account: {upn}")
    result = {"steps": steps, "password": password, "mail": mail, "sent": sent_summary, "threats": threats,
              "case_id": case_id, "ok": ok}
    return render(request, "compromised.html", tenant=tenant, target=target, recent=[], methods_err=None,
                  can_edit=True, protected_reason=None, days=RECENT_MFA_DAYS, result=result)


@router.post("/unblock-sending")
async def unblock_sending(request: Request, pk: int, uid: str, user=Depends(auth.recent_auth)):
    tenant = connected_tenant(pk, user)
    g = GraphClient(tenant["tenant_id"])
    if (denied := await guard(request, tenant, user, g, uid, "exchange.unblock_sender")):
        return denied
    upn = (await _target(g, uid))["userPrincipalName"]
    try:
        await exo.run(tenant["tenant_id"], "unblockSender", sender=upn)
        db.audit(user["upn"], "exchange.unblock_sender", "ok", tenant=tenant["domain"], target=upn)
        flash(request, f"{upn} can send email again. It can take up to an hour to take effect.", "ok")
    except exo.ExoError as e:
        db.audit(user["upn"], "exchange.unblock_sender", "failed", tenant=tenant["domain"], target=upn, detail=str(e))
        flash(request, f"Couldn't unblock: {e}", "error")
    return RedirectResponse(f"/tenants/{pk}/users/{uid}", status_code=303)
