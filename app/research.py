"""Message research: one search across Exchange message trace and the tenant's email-security product
(Proofpoint Essentials or Check Point), joined on the Internet Message-ID, with a plain-English account of what
happened to each message and a per-message timeline.

Proofpoint sits in front of Microsoft 365 (a gateway), so "Proofpoint has it, Exchange doesn't" means it was held
upstream. Check Point scans inside Microsoft 365 after Exchange accepts the mail, so it acts after delivery.
"""
import asyncio
import logging
import re
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, Request
from fastapi.responses import RedirectResponse

from . import auth, db, exo
from .cases import open_cases, store_snapshot
from .emailsec_base import ProviderError, get_config, module
from .web import connected_tenant, render

log = logging.getLogger(__name__)
router = APIRouter(prefix="/tenants/{pk}")

RANGES = [("1", "Last hour"), ("6", "Last 6 hours"), ("24", "Last 24 hours"), ("48", "Last 2 days"),
          ("168", "Last 7 days"), ("240", "Last 10 days")]
STATUSES = ["", "Delivered", "Failed", "Pending", "Quarantined", "FilteredAsSpam", "Expanded", "GettingStatus"]
EID = re.compile(r"^[A-Za-z0-9_\-]{1,128}$")
MATCH_WINDOW = timedelta(minutes=20)   # fallback match when a message has no usable Message-ID
STATUS_TEXT = {
    "Delivered": "delivered it",
    "FilteredAsSpam": "filtered it as spam (Junk folder or quarantine)",
    "Junk": "delivered it to the Junk Email folder",
    "SentToCheckPoint": "sent it to Check Point for scanning",
    "Quarantined": "put it in Microsoft's quarantine",
    "Failed": "couldn't deliver it",
    "Pending": "is still trying to deliver it",
    "Expanded": "expanded it to the members of a group",
    "GettingStatus": "is still working out what happened (check again in a few minutes)",
}
THREATS = {"phishing", "malware", "impostor", "suspected phishing", "suspected malware", "spam", "dlp"}


def norm_mid(v: str | None) -> str:
    return (v or "").strip().strip("<>").strip().lower()


def bracket(v: str) -> str:
    core = (v or "").strip().strip("<>").strip()
    return f"<{core}>" if core else ""


def _dt(v: str | None) -> datetime | None:
    if not v:
        return None
    try:
        d = datetime.fromisoformat(str(v).replace("Z", "+00:00"))
        return d if d.tzinfo else d.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _provider(pk: int):
    cfg = get_config(pk)
    if not cfg or not cfg.get("_secrets_ok"):
        return None, None
    return cfg, module(cfg["provider"])


async def _provider_rows(cfg, mod, *, days, sender, recipient, subject, mid) -> list[dict]:
    show = "all" if "search_all" in getattr(mod, "CAPS", ()) else "threats"
    kw = dict(days=days, sender=sender, recipient=recipient, subject=subject, show=show, pages=3)
    try:
        rows = await mod.search(cfg, message_id=mid, **kw)
    except ProviderError:
        if not mid or not (sender or recipient or subject):
            raise
        rows = await mod.search(cfg, **kw)   # the product may not filter on Message-ID: filter here instead
    if mid:
        rows = [r for r in rows if norm_mid(r.get("message_id")) == norm_mid(mid)]
    return rows


async def _clicks(pk: int) -> list[dict]:
    """Link-click events from the email-security page's (cached) event list."""
    try:
        from .emailsec import overview_data
        data = await overview_data(pk)
    except Exception:  # noqa: BLE001 - clicks are a bonus; never fail the lookup for them
        return []
    return [e for e in data.get("events") or [] if "click" in (e.get("type") or "")]


def _same(a: str, b: str) -> bool:
    return (a or "").strip().lower() == (b or "").strip().lower()


def _is_hop_by_events(t: dict) -> bool:
    ev = t.get("events") or []
    return any((e.get("event") or "").lower() == "send external" for e in ev) and \
        any("check point" in (e.get("detail") or "").lower() for e in ev)


def mark_hops(trace: list[dict], stage: str, doms: set[str]) -> list[dict]:
    """Check Point "Protect" (inline) sends each message out to Check Point and gets it back as a second message.
    The outbound copy shows in trace as Delivered with an external ToIP. Mark it as a scan hop and point it at the
    returned copy, using only fields trace already gives us. Only for Check Point tenants."""
    if stage != "api":
        return trace
    for t in trace:
        rcpt = (t.get("recipient") or "").lower()
        if _is_hop_by_events(t):
            t["hop"] = True
        if not t.get("toIP") or rcpt.rsplit("@", 1)[-1] not in doms:
            continue
        tt = _dt(t.get("received"))
        for o in trace:
            if o is t or o.get("toIP") or (o.get("recipient") or "").lower() != rcpt:
                continue
            ot = _dt(o.get("received"))
            if (_same(o.get("sender"), t.get("sender")) and _same(o.get("subject"), t.get("subject"))
                    and tt and ot and abs(ot - tt) <= timedelta(minutes=15)):
                t["hop"] = True
                t["hop_key"] = norm_mid(o.get("messageId")) or f"t:{o.get('traceId')}"
                break
    return trace


def join(trace: list[dict], prov: list[dict]) -> list[dict]:
    """Group trace rows (one per recipient) and email-security rows into messages."""
    msgs: dict[str, dict] = {}

    def new(key, mid):
        return msgs.setdefault(key, {"key": key, "mid": mid, "trace": [], "prov": [], "clicks": []})

    for t in sorted(trace, key=lambda t: bool(t.get("hop_key"))):   # returned copies first, hops join them
        k = t.get("hop_key") or norm_mid(t.get("messageId")) or f"t:{t.get('traceId')}"
        new(k, t.get("messageId") or "")["trace"].append(t)
    for p in prov:
        k = norm_mid(p.get("message_id"))
        if k and k in msgs:
            msgs[k]["prov"].append(p)
            continue
        # no shared Message-ID: same sender + subject, close in time, a recipient in common
        pt, precips = _dt(p.get("received")), {r.lower() for r in p.get("recipients") or []}
        hit = None
        for m in msgs.values():
            if not m["trace"] or m["prov"]:
                continue
            t0 = m["trace"][0]
            tt = _dt(t0.get("received"))
            if (_same(t0.get("sender"), p.get("from")) and _same(t0.get("subject"), p.get("subject")) and pt and tt
                    and abs(tt - pt) <= MATCH_WINDOW
                    and (not precips or precips & {x["recipient"].lower() for x in m["trace"]})):
                hit = m
                break
        if hit:
            hit["prov"].append(p)
        else:
            new(k or f"p:{p.get('id')}", p.get("message_id") or "")["prov"].append(p)
    for m in msgs.values():
        _fill(m)
    return sorted(msgs.values(), key=lambda m: m["received"] or "", reverse=True)


def _fill(m: dict):
    times = [x.get("received") for x in m["trace"] + m["prov"] if x.get("received")]
    m["received"] = min(times) if times else ""
    src = m["trace"][0] if m["trace"] else m["prov"][0]
    m["sender"] = src.get("sender") or src.get("from") or ""
    m["subject"] = src.get("subject") or ""
    recips: list[str] = []
    for t in m["trace"]:
        if t["recipient"].lower() not in {x.lower() for x in recips}:
            recips.append(t["recipient"])
    for p in m["prov"]:
        recips += [r for r in p.get("recipients") or [] if r.lower() not in {x.lower() for x in recips}]
    m["recipients"] = recips
    by_status: dict[str, list[str]] = {}
    real = [t for t in m["trace"] if not t.get("hop")]
    m["hop_only"] = bool(m["trace"]) and not real
    for t in (real or m["trace"]):
        st = "SentToCheckPoint" if t.get("hop") else (t.get("status") or "Unknown")
        if st == "Delivered" and any("junk" in (e.get("detail") or "").lower() for e in t.get("events") or []):
            st = "Junk"
        by_status.setdefault(st, []).append(t["recipient"])
    m["by_status"] = by_status
    m["p"] = m["prov"][0] if m["prov"] else None
    m["eid"] = m["p"]["id"] if m["p"] else ""


def attach_clicks(msgs: list[dict], clicks: list[dict]):
    for m in msgs:
        ids = {p.get("id") for p in m["prov"]}
        for c in clicks:
            if (c.get("entity_id") and c["entity_id"] in ids) or \
                    (c.get("message_id") and norm_mid(c["message_id"]) == m["key"]):
                m["clicks"].append(c)


def _who(addrs: list[str], total: int) -> str:
    if total > 1 and len(addrs) == total:
        return "every recipient" if total > 2 else "both recipients"
    if len(addrs) <= 2:
        return " and ".join(addrs)
    return f"{addrs[0]}, {addrs[1]} and {len(addrs) - 2} more"


def explain(m: dict, name: str, stage: str, tenant_domains: set[str]) -> tuple[list[str], tuple[str, str]]:
    """Plain-English lines on what happened, plus an outcome tag (label, pill class)."""
    lines: list[str] = []
    p = m["p"]
    verdict = (p or {}).get("verdict") or ""
    flagged = verdict in THREATS
    total = len({t["recipient"].lower() for t in m["trace"]})
    inbound = (m["sender"].rsplit("@", 1)[-1].lower() not in tenant_domains) if m["sender"] else True

    if p and stage == "gateway":
        if p.get("quarantined") and not m["trace"]:
            lines.append(f"{name} quarantined it as {verdict}, so it never reached Microsoft 365. "
                         f"Release it in {name} if it's safe.")
        elif p.get("quarantined"):
            lines.append(f"{name} quarantined it as {verdict}, then it was released to Microsoft 365.")
        elif flagged:
            lines.append(f"{name} flagged it as {verdict} but let it through.")
        if p.get("reasons"):
            lines.append("Why: " + "; ".join(p["reasons"][:3]) + ".")
    elif not p and name and stage == "gateway" and inbound and m["trace"]:
        lines.append(f"{name} didn't report a threat on it (its API only reports messages it flagged).")

    for status, addrs in sorted(m["by_status"].items(), key=lambda kv: kv[0] != "Delivered"):
        if m.get("hop_only"):
            break
        what = STATUS_TEXT.get(status, f"marked it {status}")
        lines.append(f"Exchange {what} for {_who(addrs, total)}.")
    if m.get("hop_only"):
        lines.append("This copy is Check Point's scan step: Exchange sent it out to Check Point, which returns it as "
                     "a new message. The returned copy shows the real result; search by sender or subject to see it.")
    if not m["trace"]:
        if p and stage == "gateway" and not p.get("quarantined"):
            lines.append("Exchange has no record of it in this time range. Trace data can lag by a few minutes; "
                         "if it's older, widen the range.")
        elif p and stage == "api":
            lines.append("Exchange has no record of it in this time range. It may be older than the trace window "
                         "(10 days); widen the range.")

    if p and stage == "api":
        if p.get("quarantined"):
            lines.append(f"{name} then moved it to quarantine as {verdict}.")
        elif flagged:
            lines.append(f"{name} flagged it as {verdict} but left it in the mailbox.")
        elif verdict == "clean":
            lines.append(f"{name} found nothing wrong with it.")
        if p.get("reasons") and (p.get("quarantined") or flagged):
            lines.append("Why: " + "; ".join(p["reasons"][:3]) + ".")
        if p.get("restore_requested") and not p.get("restored") and not p.get("restore_declined"):
            lines.append("The user asked for it to be released.")
        if p.get("restored"):
            lines.append("It was later released to the mailbox.")
        if p.get("restore_declined"):
            lines.append("A request to release it was declined.")

    for c in m["clicks"]:
        ok = c.get("state") == "permitted" or c.get("type") == "malicious_url_click"
        who = c.get("mailbox") or "A recipient"
        lines.append(f"{who} clicked a link in it" + ("" if ok else f", and {name} blocked the click") + ".")

    # outcome tag, worst first
    st = set(m["by_status"])
    if any(c.get("state") == "permitted" or c.get("type") == "malicious_url_click" for c in m["clicks"]):
        tag = ("Link clicked", "p-critical")
    elif p and p.get("quarantined") and not p.get("restored") and (stage == "api" or not m["trace"]):
        tag = (f"Held by {name}", "p-high")
    elif "Failed" in st:
        tag = ("Failed", "p-critical")
    elif "Quarantined" in st:
        tag = ("Microsoft quarantine", "p-high")
    elif st & {"FilteredAsSpam", "Junk"}:
        tag = ("Junk / spam", "p-medium")
    elif p and flagged and not p.get("quarantined"):
        tag = (f"Flagged, delivered", "p-high")
    elif "Delivered" in st:
        tag = ("Delivered", "p-ok")
    elif st & {"Pending", "GettingStatus"}:
        tag = ("In progress", "p-cleanup")
    elif not m["trace"]:
        tag = (f"Only in {name}", "p-cleanup")
    elif "SentToCheckPoint" in st:
        tag = ("Sent to Check Point", "p-cleanup")
    else:
        tag = (", ".join(sorted(st)), "p-cleanup")
    return lines, tag


def _domains(tenant: dict) -> set[str]:
    doms = {tenant["domain"].lower()}
    try:
        from .proofpoint import _doms
        doms |= {d.lower() for d in _doms({"org_domain": tenant["domain"], "pk": tenant["id"]})}
    except Exception:  # noqa: BLE001
        pass
    return doms


def _link(pk: int, m: dict, hours: str) -> str:
    from urllib.parse import urlencode
    q = {}
    if m.get("mid"):
        q["mid"] = m["mid"]
    if m.get("eid"):
        q["eid"] = m["eid"]
    if not q and m["trace"]:   # no Message-ID and no email-security record: the old per-recipient detail page
        t = m["trace"][0]
        return f"/tenants/{pk}/message-trace/detail?" + urlencode(
            {"traceId": t.get("traceId"), "recipient": t["recipient"], "sender": t.get("sender") or "",
             "subject": t.get("subject") or ""})
    q["hours"] = hours
    return f"/tenants/{pk}/messages/view?" + urlencode(q)


# ---------- pages ----------

@router.get("/message-trace")
async def old_trace(request: Request, pk: int):
    q = request.url.query
    return RedirectResponse(f"/tenants/{pk}/messages" + (f"?{q}" if q else ""), status_code=307)


@router.get("/messages")
async def search_page(request: Request, pk: int, sender: str = "", recipient: str = "", subject: str = "",
                      mid: str = "", status: str = "", hours: str = "48", run: str = "",
                      user=Depends(auth.current_user)):
    tenant = connected_tenant(pk, user)
    cfg, mod = _provider(pk)
    name = getattr(mod, "NAME", "") if mod else ""
    hours = hours if hours in dict(RANGES) else "48"
    status = status if status in STATUSES else ""
    sender, recipient, subject, mid = (x.strip()[:300] for x in (sender, recipient, subject, mid))
    ctx = dict(tenant=tenant, q={"sender": sender, "recipient": recipient, "subject": subject, "mid": mid,
                                 "status": status, "hours": hours},
               ranges=RANGES, statuses=STATUSES, provider=name, msgs=None, errors=[], trace_n=0, prov_n=0)
    if not run:
        return render(request, "messages.html", **ctx)
    if not (sender or recipient or subject or mid):
        ctx["errors"].append("Enter a sender, recipient, subject or Message-ID.")
        return render(request, "messages.html", **ctx)
    end = datetime.now(timezone.utc)
    start = end - timedelta(hours=int(hours))
    days = max(1, -(-int(hours) // 24))

    async def trace():
        return await exo.run(tenant["tenant_id"], "messageTrace", start=start.isoformat(), end=end.isoformat(),
                             sender=sender, recipient=recipient, subject=subject, status=status,
                             messageId=bracket(mid), resultSize=1000) or []

    async def prov():
        if not cfg:
            return []
        return await _provider_rows(cfg, mod, days=days, sender=sender, recipient=recipient, subject=subject, mid=mid)

    tr, pr, clicks = await asyncio.gather(trace(), prov(), _clicks(pk) if cfg else asyncio.sleep(0, []),
                                          return_exceptions=True)
    if isinstance(tr, Exception):
        ctx["errors"].append(f"Message trace: {tr}" if isinstance(tr, exo.ExoError) else "Message trace failed.")
        if not isinstance(tr, exo.ExoError):
            log.exception("message trace failed", exc_info=tr)
        tr = []
    if isinstance(pr, Exception):
        ctx["errors"].append(f"{name}: {pr}" if isinstance(pr, ProviderError) else f"{name} search failed.")
        if not isinstance(pr, ProviderError):
            log.exception("email security search failed", exc_info=pr)
        pr = []
    if isinstance(clicks, Exception):
        clicks = []
    pr = [p for p in pr if (p.get("received") or "") >= start.isoformat()[:19]]
    doms, stage = _domains(tenant), getattr(mod, "STAGE", "") if mod else ""
    msgs = join(mark_hops(tr, stage, doms), pr)
    attach_clicks(msgs, clicks or [])
    for m in msgs:
        m["lines"], m["tag"] = explain(m, name, stage, doms)
        m["link"] = _link(pk, m, hours)
    ctx.update(msgs=msgs[:500], trace_n=len(tr), prov_n=len(pr), stage=stage)
    db.audit(user["upn"], "exchange.message_trace", "ok", tenant=tenant["domain"],
             detail=f"sender={sender} recipient={recipient} subject={subject} mid={mid} hours={hours}")
    return render(request, "messages.html", **ctx)


@router.get("/messages/view")
async def view_page(request: Request, pk: int, mid: str = "", eid: str = "", recipient: str = "",
                    hours: str = "240", sender: str = "", subject: str = "", at: str = "",
                    user=Depends(auth.current_user)):
    tenant = connected_tenant(pk, user)
    cfg, mod = _provider(pk)
    name = getattr(mod, "NAME", "") if mod else ""
    stage = getattr(mod, "STAGE", "") if mod else ""
    errors: list[str] = []
    mid = mid.strip()[:300]
    prov: list[dict] = []
    if eid and cfg:
        if not EID.match(eid):
            eid = ""
        else:
            try:
                p = await mod.get_email(cfg, eid)
                if p:
                    prov.append(p)
                    mid = mid or p.get("message_id") or ""
            except ProviderError as e:
                errors.append(f"{name}: {e}")
    if mid and cfg and not prov:
        try:
            prov = await _provider_rows(cfg, mod, days=30 if stage == "gateway" else 14, sender="", recipient="",
                                        subject="", mid=mid)
        except ProviderError as e:
            errors.append(f"{name}: {e}")
    trace: list[dict] = []
    if mid:
        end = datetime.now(timezone.utc)
        try:
            trace = await exo.run(tenant["tenant_id"], "messageTimeline", start=(end - timedelta(days=10)).isoformat(),
                                  end=end.isoformat(), messageId=bracket(mid), recipient=recipient.strip(),
                                  maxDetail=5) or []
        except exo.ExoError as e:
            errors.append(f"Message trace: {e}")
    elif not prov:
        if sender.strip() or subject.strip():
            # the product couldn't return the message by its id (or it has no Message-ID): search for it instead
            from urllib.parse import urlencode
            from .web import flash
            when = _dt(at)
            age_h = (datetime.now(timezone.utc) - when).total_seconds() / 3600 if when else 240
            rng = next((v for v, _ in RANGES if int(v) >= age_h + 1), "240")
            flash(request, f"{name or 'The email-security product'} couldn't open that message directly, "
                           "so here's a search by sender and subject instead.")
            q = {"run": "1", "hours": rng, "sender": sender.strip()[:300], "subject": subject.strip()[:300]}
            if recipient.strip():
                q["recipient"] = recipient.strip()[:300]
            return RedirectResponse(f"/tenants/{pk}/messages?" + urlencode(q), status_code=303)
        errors.append("This message has no Message-ID to look up.")
    msgs = join(mark_hops(trace, stage, _domains(tenant)), prov)
    m = msgs[0] if msgs else None
    if m and len(msgs) > 1:   # the same Message-ID always joins; anything else is a separate copy
        for extra in msgs[1:]:
            m["trace"] += extra["trace"]
            m["prov"] += extra["prov"]
        _fill(m)
    timeline: list[dict] = []
    if m:
        attach_clicks([m], await _clicks(pk) if cfg else [])
        m["lines"], m["tag"] = explain(m, name, stage, _domains(tenant))
        timeline = build_timeline(m, name)
        snap = store_snapshot(pk, "message", m.get("mid") or eid or m["key"], {
            "label": m["subject"] or "(no subject)", "subject": m["subject"], "sender": m["sender"],
            "received": m["received"], "recipients": m["recipients"][:100], "tag": list(m["tag"]),
            "lines": m["lines"], "mid": m.get("mid") or "", "eid": m.get("eid") or "", "provider": name,
            "timeline": [{k: v for k, v in t.items() if k != "trace"} for t in timeline[:100]]})
        db.audit(user["upn"], "exchange.message_trace", "ok", tenant=tenant["domain"],
                 detail=f"timeline mid={m.get('mid') or mid} eid={eid}")
    return render(request, "message_view.html", tenant=tenant, m=m, timeline=timeline, errors=errors,
                  snap=snap if m else "", cases=open_cases(pk),
                  provider=name, stage=stage, mid=mid, hours=hours,
                  console=getattr(mod, "console_url", lambda c: "")(cfg) if cfg else "")


def build_timeline(m: dict, name: str) -> list[dict]:
    out = []
    for p in m["prov"]:
        v = p.get("verdict") or ""
        out.append({"at": p.get("received"), "source": name, "who": ", ".join((p.get("recipients") or [])[:3]),
                    "what": f"Scanned: {v}" + (" · quarantined" if p.get("quarantined") else ""),
                    "detail": "; ".join((p.get("reasons") or [])[:4]),
                    "cls": "p-critical" if v in ("phishing", "malware") else "p-high" if v in THREATS else "p-ok"})
        if p.get("restore_request_time"):
            out.append({"at": p["restore_request_time"], "source": name, "who": "", "what": "User asked for release",
                        "detail": "", "cls": "p-medium"})
    for t in m["trace"]:
        if t.get("events"):
            for e in t["events"]:
                ev = (e.get("event") or "").strip()
                low = (ev + " " + (e.get("detail") or "")).lower()
                cls = "p-critical" if "fail" in low else "p-high" if ("spam" in low or "quarantin" in low or "junk" in low) \
                    else "p-ok" if "deliver" in low else ""
                detail = e.get("detail") or e.get("action") or ""
                if t.get("hop") and ev.lower() == "send external":
                    ev, cls = "Sent to Check Point", "p-cleanup"
                    detail = "Check Point's scan step (the message comes back as a new copy). " + detail
                out.append({"at": e.get("date"), "source": "Exchange", "who": t["recipient"], "what": ev,
                            "detail": detail, "cls": cls})
        else:
            out.append({"at": t.get("received"), "source": "Exchange", "who": t["recipient"],
                        "what": "Sent to Check Point" if t.get("hop") else t.get("status") or "", "detail": "",
                        "cls": "p-cleanup" if t.get("hop") else "", "trace": t})
    for c in m["clicks"]:
        ok = c.get("state") == "permitted" or c.get("type") == "malicious_url_click"
        out.append({"at": c.get("created"), "source": name, "who": c.get("mailbox") or "",
                    "what": "Clicked a link" if ok else "Click blocked", "detail": c.get("subject") or "",
                    "cls": "p-critical" if ok else "p-medium"})
    return sorted(out, key=lambda x: x["at"] or "")


# ---------- who else got it ----------

async def _search_tenant(tenant: dict, *, sender: str, subject: str, hours: int, with_trace: bool) -> dict:
    """One tenant's copies of a message: trace (optional) + its email-security product, joined and explained."""
    cfg, mod = _provider(tenant["id"])
    name = getattr(mod, "NAME", "") if mod else ""
    end = datetime.now(timezone.utc)
    start = end - timedelta(hours=hours)
    errors = []

    async def trace():
        if not with_trace:
            return []
        return await exo.run(tenant["tenant_id"], "messageTrace", start=start.isoformat(), end=end.isoformat(),
                             sender=sender, subject=subject, resultSize=1000) or []

    async def prov():
        if not cfg:
            return []
        psender = sender.lstrip("*")   # products match "contains", not wildcards
        return await _provider_rows(cfg, mod, days=max(1, -(-hours // 24)), sender=psender, recipient="",
                                    subject=subject, mid="")

    tr, pr, clicks = await asyncio.gather(trace(), prov(), _clicks(tenant["id"]) if cfg else asyncio.sleep(0, []),
                                          return_exceptions=True)
    for label, res in (("Message trace", tr), (name, pr)):
        if isinstance(res, Exception):
            errors.append(f"{label}: {res}" if isinstance(res, (exo.ExoError, ProviderError)) else f"{label} failed.")
    tr = [] if isinstance(tr, Exception) else tr
    pr = [] if isinstance(pr, Exception) else [p for p in pr if (p.get("received") or "") >= start.isoformat()[:19]]
    stage = getattr(mod, "STAGE", "") if mod else ""
    doms = _domains(tenant)
    msgs = join(mark_hops(tr, stage, doms), pr)
    attach_clicks(msgs, [] if isinstance(clicks, Exception) else clicks or [])
    rows = []
    for m in msgs:
        m["lines"], m["tag"] = explain(m, name, stage, doms)
        m["link"] = _link(tenant["id"], m, str(hours))
        status_of: dict[str, str] = {}
        for t in sorted(m["trace"], key=lambda t: not t.get("hop")):   # hops first, real rows overwrite them
            status_of[t["recipient"].lower()] = "Sent to Check Point" if t.get("hop") else t.get("status") or ""
        clicked = {(c.get("mailbox") or "").lower() for c in m["clicks"]
                   if c.get("state") == "permitted" or c.get("type") == "malicious_url_click"}
        for r in m["recipients"]:
            rows.append({"recipient": r, "received": m["received"], "subject": m["subject"], "sender": m["sender"],
                         "status": status_of.get(r.lower(), ""), "verdict": (m["p"] or {}).get("verdict") or "",
                         "held": bool(m["p"] and m["p"].get("quarantined") and not m["p"].get("restored")),
                         "clicked": r.lower() in clicked, "link": m["link"], "eid": m["eid"]})
    rows.sort(key=lambda r: (not r["clicked"], r["held"], r["recipient"].lower()))
    summary = {
        "messages": len(msgs), "recipients": len({r["recipient"].lower() for r in rows}),
        "clicked": sum(1 for r in rows if r["clicked"]),
        "held": sum(1 for r in rows if r["held"]),
        "in_mailbox": sum(1 for r in rows if not r["held"] and r["status"] == "Delivered"),
    }
    return {"tenant": tenant, "provider": name, "rows": rows, "summary": summary, "errors": errors,
            "traced": with_trace}


@router.get("/messages/related")
async def related_page(request: Request, pk: int, sender: str = "", subject: str = "", scope: str = "address",
                       hours: str = "240", others: str = "", others_trace: str = "",
                       user=Depends(auth.current_user)):
    from .web import visible_tenants
    tenant = connected_tenant(pk, user)
    hours = hours if hours in dict(RANGES) else "240"
    sender, subject = sender.strip()[:300], subject.strip()[:300]
    scope = scope if scope in ("address", "domain", "subject") else "address"
    q = {"sender": sender, "subject": subject, "scope": scope, "hours": hours, "others": others,
         "others_trace": others_trace}
    if not sender and not subject:
        return render(request, "message_related.html", tenant=tenant, q=q, ranges=RANGES, here=None, elsewhere=[],
                      error="Open this from a message, or give a sender or subject.")
    s_sender = ("*@" + sender.rsplit("@", 1)[-1]) if scope == "domain" and "@" in sender else \
        ("" if scope == "subject" else sender)
    s_subject = subject if scope == "subject" else ""
    if not (s_sender or s_subject):
        return render(request, "message_related.html", tenant=tenant, q=q, ranges=RANGES, here=None, elsewhere=[],
                      error="Searching by subject needs a subject.")
    here = await _search_tenant(tenant, sender=s_sender, subject=s_subject, hours=int(hours), with_trace=True)
    elsewhere = []
    if others:
        sem = asyncio.Semaphore(4)
        others_list = [t for t in visible_tenants(user) if t["id"] != pk and t["tenant_id"]]

        async def one(t):
            async with sem:
                return await _search_tenant(t, sender=s_sender, subject=s_subject, hours=int(hours),
                                            with_trace=bool(others_trace))
        elsewhere = [r for r in await asyncio.gather(*(one(t) for t in others_list)) if r["rows"] or r["errors"]]
    def slim(res, n):
        return {"tenant": res["tenant"]["name"], "provider": res["provider"], "summary": res["summary"],
                "rows": [{k: r[k] for k in ("recipient", "received", "subject", "sender", "status", "verdict", "held",
                                            "clicked")} for r in res["rows"][:n]], "traced": res["traced"]}
    label = f"Who else got it: {s_sender or s_subject}"
    snap = store_snapshot(pk, "related", f"{s_sender}|{s_subject}|{hours}|{bool(others)}", {
        "label": label, "query": {"sender": s_sender, "subject": s_subject, "hours": hours},
        "here": slim(here, 300), "elsewhere": [slim(r, 100) for r in elsewhere], "searched_others": bool(others)})
    db.audit(user["upn"], "exchange.message_trace", "ok", tenant=tenant["domain"],
             detail=f"who else got it: sender={s_sender} subject={s_subject} hours={hours} others={bool(others)}")
    return render(request, "message_related.html", tenant=tenant, q=q, ranges=RANGES, here=here, elsewhere=elsewhere, error=None,
                  snap=snap, cases=open_cases(pk),
                  searched_others=bool(others))
