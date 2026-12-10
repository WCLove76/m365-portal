"""Proofpoint Essentials.

Two APIs, both optional per feature:
- Essentials Threat API (https://us-siem.proofpointessentials.com/v2/siem/...): threat messages that were blocked
  (quarantined) or delivered, and malicious-link clicks. Integration key (principal + secret), Basic auth, GET only,
  at most 1 hour per request and 3 days back, so the portal polls and keeps its own 30-day history per tenant.
- Admin API (https://<stack>.proofpointessentials.com/api/v1, X-User / X-Password): the organization's safe and
  block sender lists.

Proofpoint's APIs can't search all mail or release quarantined messages, so those buttons link to the Proofpoint
console instead.
"""
import json
import time
from datetime import datetime, timedelta, timezone

import httpx

from . import db
from .emailsec_base import ProviderError

NAME = "Proofpoint"
STAGE = "gateway"   # filters mail before it reaches Microsoft 365 (MX points at Proofpoint)
SIEM = {"us": "https://us-siem.proofpointessentials.com", "eu": "https://eu-siem.proofpointessentials.com"}
FIELDS = [
    {"name": "org_domain", "label": "Org domain", "kind": "text", "required": True, "placeholder": "client.com"},
    {"name": "siem_region", "label": "Region", "kind": "select", "options": {"us": "US", "eu": "EU"}, "required": True},
    {"name": "siem_principal", "label": "Integration key principal", "kind": "text", "required": True},
    {"name": "siem_secret", "label": "Integration key secret", "kind": "secret", "required": True},
    {"name": "username", "label": "Admin login (for sender lists)", "kind": "text", "required": False},
    {"name": "password", "label": "Admin password", "kind": "secret", "required": False},
]
HELP = ("Threats: in Proofpoint Essentials open <strong>Administration → Account Management → API Keys</strong> (or the "
        "partner-level API Keys page) and create an <strong>Integration key</strong>; paste its principal and secret. A partner "
        "key works for every client; the portal keeps only this org's mail. Sender lists (optional): an admin login with API "
        "access; a dedicated API admin account without MFA prompts is best.")
CAPS = {"lists", "console"}
TYPE = {"phish": ("phishing", "Phishing"), "malware": ("malware", "Malware"), "impostor": ("impostor", "Impostor (BEC)"),
        "spam": ("spam", "Spam")}
SEV = {"phishing": 5, "malware": 5, "impostor": 4, "spam": 2}
KEEP_DAYS = 30
MAX_STORED = 5000


def console_url(cfg: dict) -> str:
    return cfg.get("_stack") or "https://us1.proofpointessentials.com"


# ---------- Threat API ----------

async def _siem(cfg: dict, params: dict) -> dict:
    base = SIEM.get(cfg.get("siem_region") or "us", SIEM["us"])
    async with httpx.AsyncClient(timeout=60, auth=(cfg["siem_principal"], cfg["siem_secret"])) as c:
        r = await c.get(f"{base}/v2/siem/all", params={"format": "json", **params})
    if r.status_code == 401:
        raise ProviderError("Proofpoint refused the integration key (401). Check the principal and secret.")
    if r.status_code == 403:
        raise ProviderError("The integration key isn't allowed to read this data (403).")
    if r.status_code == 429:
        raise ProviderError("Proofpoint's Threat API limit was reached (1,800 calls a day); try again later.")
    if r.status_code == 204:
        return {}
    if r.status_code >= 400:
        raise ProviderError(f"Proofpoint Threat API error {r.status_code}: {r.text[:200]}")
    try:
        return r.json()
    except ValueError:
        return {}


def _domain_of(addr: str) -> str:
    return (addr or "").rsplit("@", 1)[-1].lower().strip(">")


def _doms(cfg: dict) -> set[str]:
    doms = {cfg["org_domain"].lower()}
    if cfg.get("pk"):
        from . import cache
        t = db.get_tenant(cfg["pk"])
        if t:
            doms.add(t["domain"].lower())
        c = cache.get("domains", cfg["pk"])
        if c:
            doms |= {d["domain"].lower() for d in c["data"].get("domains") or []}
    return doms


def _ours(cfg: dict, rec: dict) -> bool:
    """With a partner key events from every client come back; keep this org's."""
    doms = cfg.get("_doms") or _doms(cfg)
    addrs = [rec.get("recipient")] if isinstance(rec.get("recipient"), str) else list(rec.get("recipient") or [])
    addrs += list(rec.get("toAddresses") or []) + list(rec.get("ccAddresses") or [])
    return any(any(_domain_of(a) == d or _domain_of(a).endswith("." + d) for d in doms) for a in addrs if a) or \
        (cfg.get("_eid") and str(rec.get("customerEid")) == str(cfg["_eid"]))


def _classify(rec: dict) -> str:
    for t in rec.get("threatsInfoMap") or []:
        c = (t.get("classification") or "").lower()
        if c in TYPE:
            return c
    scores = [("malware", rec.get("malwareScore")), ("phish", rec.get("phishScore")),
              ("impostor", rec.get("impostorScore")), ("spam", rec.get("spamScore"))]
    for name, s in scores:
        if (s or 0) >= 80:
            return name
    return (rec.get("classification") or "spam").lower() if (rec.get("classification") or "").lower() in TYPE else "spam"


def _first(v):
    return (v[0] if v else "") if isinstance(v, list) else (v or "")


def _message(rec: dict, blocked: bool) -> dict:
    cls = _classify(rec)
    t, label = TYPE.get(cls, ("spam", "Spam"))
    recips = rec.get("toAddresses") or ([rec["recipient"]] if isinstance(rec.get("recipient"), str) else rec.get("recipient") or [])
    reasons = []
    for th in rec.get("threatsInfoMap") or []:
        bits = [th.get("classification"), th.get("threatType"), th.get("threat")]
        reasons.append(" · ".join(str(b) for b in bits if b))
    for k, n in (("phishScore", "Phish score"), ("malwareScore", "Malware score"), ("impostorScore", "Impostor score"),
                 ("spamScore", "Spam score")):
        if rec.get(k):
            reasons.append(f"{n} {rec[k]}")
    if rec.get("quarantineRule"):
        reasons.append(f"Quarantine rule: {rec['quarantineRule']}")
    return {
        "id": rec.get("GUID") or rec.get("id") or rec.get("messageID"),
        "received": rec.get("messageTime"), "from": rec.get("sender") or _first(rec.get("fromAddress")) or "",
        "from_name": "", "reply_to": _first(rec.get("replyToAddress")) or "",
        "subject": rec.get("subject") or "", "recipients": list(recips),
        "direction": "incoming", "quarantined": blocked, "restored": False, "restore_requested": False,
        "restore_declined": False, "restore_request_time": None,
        "verdict": {"phishing": "phishing", "malware": "malware", "impostor": "impostor", "spam": "spam"}[t],
        "reasons": [r for r in reasons if r],
        "links": [], "attachments": [p.get("filename") for p in rec.get("messageParts") or [] if p.get("filename")
                                     and p.get("disposition") == "attached"],
        "spf": "", "message_id": rec.get("messageID") or "",
        "_type": t, "_label": label, "_folder": rec.get("quarantineFolder") or "",
    }


def _event_from_message(m: dict) -> dict:
    t = m["_type"]
    sev = SEV.get(t, 3) + (0 if m["quarantined"] else 1)
    sev = min(sev, 5)
    what = f"{m['_label']} {'quarantined' if m['quarantined'] else 'delivered to the inbox'}"
    if m.get("_folder"):
        what += f" ({m['_folder']})"
    from .checkpoint import SEVERITY
    return {"id": f"m:{m['id']}", "created": m["received"], "type": t, "type_label": m["_label"], "severity": sev,
            "severity_label": SEVERITY.get(sev, ""), "state": "quarantined" if m["quarantined"] else "delivered",
            "description": f"{what}: '{m['subject']}' from {m['from']}", "what": what,
            "mailbox": ", ".join(m["recipients"][:2]), "sender": m["from"], "subject": m["subject"],
            "entity_id": m["id"], "serious": t in ("phishing", "malware", "impostor") or not m["quarantined"]}


def _event_from_click(rec: dict, permitted: bool) -> dict:
    from .checkpoint import SEVERITY
    sev = 5 if permitted else 3
    t = "malicious_url_click" if permitted else "click_blocked"
    what = "Clicked a malicious link" if permitted else "Malicious link click blocked"
    url = rec.get("url") or ""
    return {"id": f"c:{rec.get('id') or rec.get('GUID')}:{rec.get('clickTime')}", "created": rec.get("clickTime"),
            "type": t, "type_label": "Malicious link clicked" if permitted else "Click blocked",
            "severity": sev, "severity_label": SEVERITY.get(sev, ""), "state": "permitted" if permitted else "blocked",
            "description": f"{what}: {url[:200]}", "what": f"{what} · {(rec.get('classification') or '').lower()}",
            "mailbox": rec.get("recipient") or "", "sender": rec.get("sender") or "", "subject": url[:300],
            "entity_id": None, "serious": permitted, "message_id": rec.get("messageID") or ""}


def _store_key(pk) -> str:
    return f"proofpoint:store:{pk}"


def _load(pk) -> dict:
    raw = db.kv_get(_store_key(pk))
    return json.loads(raw) if raw else {"messages": {}, "clicks": {}, "synced": None}


def _save(pk, st: dict):
    cutoff = (datetime.now(timezone.utc) - timedelta(days=KEEP_DAYS)).isoformat()
    st["messages"] = dict(sorted(((k, v) for k, v in st["messages"].items() if (v.get("received") or "") >= cutoff),
                                 key=lambda kv: kv[1].get("received") or "", reverse=True)[:MAX_STORED])
    st["clicks"] = {k: v for k, v in st["clicks"].items() if (v.get("created") or "") >= cutoff}
    db.kv_set(_store_key(pk), json.dumps(st, default=str))


_last_sync: dict = {}
_own_only: set = set()   # tenants whose (org-level) key refuses customerData
_running: set = set()


async def _siem_window(cfg: dict, interval: str) -> dict:
    pk = cfg["pk"]
    if pk not in _own_only:
        try:
            return await _siem(cfg, {"interval": interval, "customerData": "true", "ownData": "true"})
        except ProviderError as e:
            if "403" not in str(e):
                raise
            _own_only.add(pk)
    return await _siem(cfg, {"interval": interval})


async def sync(cfg: dict, min_gap: int = 120) -> dict:
    """Fetch new Threat API events since the last sync (at most 3 days back) into the tenant's store.

    A short gap is fetched inline (one call). A long one (first load, or after downtime) runs in the background so
    pages don't wait; they show what's stored so far.
    """
    pk = cfg["pk"]
    st = _load(pk)
    if pk in _running or (time.time() - _last_sync.get(pk, 0) < min_gap and st.get("synced")):
        return st
    if not st.get("synced") or datetime.now(timezone.utc) - datetime.fromisoformat(st["synced"]) > timedelta(hours=2):
        import asyncio
        _running.add(pk)

        async def bg():
            try:
                await _sync(cfg)
            except Exception:
                import logging
                logging.getLogger(__name__).exception("Proofpoint sync failed for tenant %s", pk)
            finally:
                _running.discard(pk)
        asyncio.get_running_loop().create_task(bg())
        return st
    return await _sync(cfg)


def syncing(pk) -> bool:
    return pk in _running


async def _sync(cfg: dict) -> dict:
    pk = cfg["pk"]
    st = _load(pk)
    cfg["_doms"] = _doms(cfg)
    now = datetime.now(timezone.utc).replace(microsecond=0)
    start = datetime.fromisoformat(st["synced"]) if st.get("synced") else now - timedelta(days=3)
    start = max(start - timedelta(minutes=10), now - timedelta(days=3) + timedelta(minutes=5))
    while start < now:
        end = min(start + timedelta(hours=1), now)
        if (end - start).total_seconds() < 30:
            start = end - timedelta(seconds=30)
        data = await _siem_window(cfg, f"{start.strftime('%Y-%m-%dT%H:%M:%SZ')}/{end.strftime('%Y-%m-%dT%H:%M:%SZ')}")
        for key, blocked in (("messagesBlocked", True), ("messagesDelivered", False)):
            for rec in data.get(key) or []:
                if _ours(cfg, rec):
                    m = _message(rec, blocked)
                    st["messages"][m["id"]] = m
        for key, permitted in (("clicksPermitted", True), ("clicksBlocked", False)):
            for rec in data.get(key) or []:
                if _ours(cfg, rec):
                    e = _event_from_click(rec, permitted)
                    st["clicks"][e["id"]] = e
        start = end
        st["synced"] = end.isoformat()
        _save(pk, st)  # keep progress if a later window fails
    _last_sync[pk] = time.time()
    return st


# ---------- Admin API (sender lists) ----------

async def _admin(cfg: dict, method: str, path: str, body: dict | None = None) -> dict:
    if not (cfg.get("username") and cfg.get("password")):
        raise ProviderError("Add a Proofpoint admin login in Settings → Email security to manage sender lists.")
    hdrs = {"X-User": cfg["username"], "X-Password": cfg["password"], "X-Terms-Update": "true",
            "Accept": "application/json"}
    async with httpx.AsyncClient(timeout=30) as c:
        base = cfg.get("_stack")
        if not base:
            r = await c.get(f"https://us1.proofpointessentials.com/api/v1/endpoints/{cfg['org_domain']}", headers=hdrs)
            eps = (r.json() if r.status_code < 400 else {}).get("endpoints") or []
            base = eps[0] if eps else "https://us1.proofpointessentials.com"
            cfg["_stack"] = base
        r = await c.request(method, f"{base}/api/v1/{path}", headers=hdrs, json=body)
    if r.status_code == 401:
        raise ProviderError("Proofpoint refused the admin login (401). It needs API access and no interactive MFA.")
    if r.status_code == 403:
        raise ProviderError("That Proofpoint admin can't manage this organization (403).")
    if r.status_code >= 400:
        raise ProviderError(f"Proofpoint error {r.status_code}: {r.text[:200]}")
    try:
        return r.json()
    except ValueError:
        return {}


def _as_list(v) -> list[str]:
    if isinstance(v, str):
        return [x.strip() for x in v.replace(";", ",").split(",") if x.strip()]
    return [str(x).strip() for x in (v or []) if str(x).strip()]


LIST_FIELD = {"allow": "safe_list_senders", "block": "block_list_senders"}


async def list_exceptions(cfg: dict, kind: str) -> list[dict]:
    org = await _admin(cfg, "GET", f"orgs/{cfg['org_domain']}")
    return [{"id": v, "what": v, "field": "Sender" if "@" in v else "Domain", "comment": "", "added_by": "", "updated": ""}
            for v in _as_list(org.get(LIST_FIELD[kind]))]


async def add_exception(cfg: dict, kind: str, value: str, comment: str) -> None:
    org = await _admin(cfg, "GET", f"orgs/{cfg['org_domain']}")
    cur = _as_list(org.get(LIST_FIELD[kind]))
    if value.lower() not in (x.lower() for x in cur):
        await _admin(cfg, "PUT", f"orgs/{cfg['org_domain']}", {LIST_FIELD[kind]: cur + [value]})


async def delete_exception(cfg: dict, kind: str, exc_id: str) -> None:
    org = await _admin(cfg, "GET", f"orgs/{cfg['org_domain']}")
    cur = _as_list(org.get(LIST_FIELD[kind]))
    await _admin(cfg, "PUT", f"orgs/{cfg['org_domain']}", {LIST_FIELD[kind]: [x for x in cur if x.lower() != exc_id.lower()]})


# ---------- operations used by emailsec.py ----------

async def test(cfg: dict) -> str:
    cfg["org_domain"] = cfg["org_domain"].lower().strip()
    try:
        await _siem(cfg, {"sinceSeconds": "300", "customerData": "true", "ownData": "true"})
    except ProviderError as e:
        if "403" not in str(e):
            raise
        await _siem(cfg, {"sinceSeconds": "300"})  # an org-level key may not ask for customer data
    msg = "Connected to Proofpoint (threats)."
    if cfg.get("username"):
        await _admin(cfg, "GET", f"orgs/{cfg['org_domain']}")
        msg = "Connected to Proofpoint (threats and sender lists)."
    return msg + " The first load reads the last 3 days; history builds up from there."


async def events(cfg: dict, days: int = 30, pages: int = 5) -> list[dict]:
    st = await sync(cfg)
    cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
    evs = [_event_from_message(m) for m in st["messages"].values()] + list(st["clicks"].values())
    return sorted((e for e in evs if (e["created"] or "") >= cutoff), key=lambda e: e["created"] or "", reverse=True)


async def search(cfg: dict, *, days: int = 7, sender: str = "", recipient: str = "", subject: str = "",
                 show: str = "threats", pages: int = 2, message_id: str = "") -> list[dict]:
    if show == "restore":
        return []
    st = await sync(cfg)
    cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
    rows = [m for m in st["messages"].values() if (m.get("received") or "") >= cutoff]
    if show == "quarantined":
        rows = [m for m in rows if m["quarantined"]]
    if sender:
        rows = [m for m in rows if sender.lower() in m["from"].lower()]
    if recipient:
        rows = [m for m in rows if any(recipient.lower() in r.lower() for r in m["recipients"])]
    if subject:
        rows = [m for m in rows if subject.lower() in m["subject"].lower()]
    if message_id:
        want = message_id.strip().strip("<>").lower()
        rows = [m for m in rows if (m.get("message_id") or "").strip().strip("<>").lower() == want]
    return sorted(rows, key=lambda m: m["received"] or "", reverse=True)


async def get_email(cfg: dict, entity_id: str) -> dict | None:
    return _load(cfg["pk"])["messages"].get(entity_id)


async def action(cfg: dict, entity_id: str, name: str, reason: str = "") -> str:
    raise ProviderError("Proofpoint Essentials can't release or quarantine through its API. Use the Proofpoint console.")


async def task(cfg: dict, task_id: str) -> dict:
    return {"status": "unknown", "failed": 0, "message": ""}
