"""Check Point Harmony Email & Collaboration (formerly Avanan) through the Infinity Portal API.

Each client has its own Infinity Portal account, so each tenant gets its own API key (Infinity Portal → Settings →
API Keys → New, service "Email & Collaboration"). Calls go to /app/hec-api/v1.0/... on the region's gateway.

Field names follow Check Point's API reference and their own XSOAR integration (Packs/CheckPointHEC).
Everything here returns plain dicts in the portal's own shape (see emailsec.py), so other products can plug in.
"""
import re
import time
import uuid
from datetime import datetime, timedelta, timezone

import httpx

from .emailsec_base import ProviderError

REGIONS = {
    "us": ("United States", "https://cloudinfra-gw-us.portal.checkpoint.com"),
    "eu": ("Europe", "https://cloudinfra-gw.portal.checkpoint.com"),
    "uk": ("United Kingdom", "https://cloudinfra-gw.uk.portal.checkpoint.com"),
    "ca": ("Canada", "https://cloudinfra-gw.ca.portal.checkpoint.com"),
    "ap": ("Australia", "https://cloudinfra-gw.ap.portal.checkpoint.com"),
    "in": ("India", "https://cloudinfra-gw.in.portal.checkpoint.com"),
    "ae": ("UAE", "https://cloudinfra-gw.ae.portal.checkpoint.com"),
    "sg": ("Singapore", "https://cloudinfra-gw.sg.portal.checkpoint.com"),
}
FIELDS = [
    {"name": "region", "label": "Region", "kind": "select", "options": {k: v[0] for k, v in REGIONS.items()}, "required": True},
    {"name": "client_id", "label": "Client ID", "kind": "text", "required": True},
    {"name": "secret", "label": "Secret", "kind": "secret", "required": True},
]
HELP = ("In this client's Infinity Portal open <strong>Settings → API Keys → New</strong>, choose <strong>Account API key</strong>, "
        "service <strong>Email &amp; Collaboration</strong>, role Admin, and copy the Client ID and Secret. The region is in "
        "the portal's address (us.portal.checkpoint.com = United States).")
CAPS = {"release", "quarantine", "decline", "restore_requests", "search_all", "lists", "message_page"}
NAME = "Check Point"
STAGE = "api"   # scans mail inside Microsoft 365, after Exchange accepts it
SAAS = "office365_emails"
ENTITY_TYPE = "office365_emails_email"
SEVERITY = {5: "Critical", 4: "High", 3: "Medium", 2: "Low", 1: "Very low"}
EVENT_TYPES = {
    "phishing": "Phishing", "suspicious_phishing": "Suspected phishing", "malware": "Malware",
    "suspicious_malware": "Suspected malware", "malicious_url": "Malicious link", "malicious_url_click": "Malicious link clicked",
    "dlp": "Data leak (DLP)", "spam": "Spam", "anomaly": "Anomaly", "shadow_it": "Shadow IT", "alert": "Alert",
    "graymail": "Graymail",
}
SERIOUS_TYPES = {"phishing", "malware", "malicious_url_click", "dlp", "anomaly"}

FROM_SUBJECT = re.compile(r"^(?P<what>.*?)\s+in an email from\s+(?P<sender>\S+)\s+-\s+'(?P<subject>.*)'\s*$", re.S)
USER_FIRST = [  # "jdoe@x.com performed geo-suspicious events: ..." / "Shadow IT - jdoe@x.com is using box.com (Storage)"
    re.compile(r"^(?:Shadow IT\s*-\s*)?(?P<user>[^\s@]+@[^\s@]+\.[A-Za-z]{2,})\s+(?P<what>(?:performed|is using|used|has)\b.*)$", re.S),
]
MAILBOX = re.compile(r"\s*\(([^()]+?)'s mailbox\)\s*$")
_tokens: dict[tuple, tuple[str, float]] = {}


def _base(cfg: dict) -> str:
    region = REGIONS.get(cfg.get("region") or "us")
    if not region:
        raise ProviderError("Unknown Check Point region.")
    return region[1]


async def _token(cfg: dict, client: httpx.AsyncClient) -> str:
    key = (cfg["client_id"], cfg.get("region"))
    tok = _tokens.get(key)
    if tok and tok[1] > time.time() + 60:
        return tok[0]
    base = _base(cfg)
    r = await client.post(f"{base}/auth/external", json={"clientId": cfg["client_id"], "accessKey": cfg["secret"]})
    if r.status_code >= 400:  # older gateways: v2 with the id in a header
        r = await client.post(f"{base}/v2/auth/external", json={"accessKey": cfg["secret"]},
                              headers={"cloudinfra-external-client-id": cfg["client_id"]})
    try:
        body = r.json()
    except ValueError:
        body = {}
    data = body.get("data") or {}
    if r.status_code >= 400 or not data.get("token"):
        msg = body.get("message") or (body.get("errors") or [{}])[0].get("message") if isinstance(body, dict) else ""
        raise ProviderError(f"Check Point refused the API key ({r.status_code}{': ' + msg if msg else ''}). "
                            "Check the region, Client ID and Secret, and that the key is for Email & Collaboration.")
    _tokens[key] = (data["token"], time.time() + float(data.get("expiresIn") or 1800))
    return data["token"]


async def call(cfg: dict, method: str, path: str, body: dict | None = None, params: dict | None = None) -> dict:
    async with httpx.AsyncClient(timeout=45) as client:
        token = await _token(cfg, client)
        # x-av-req-id: every Check Point example sends a fresh request id; the API returns 500 without it
        r = await client.request(method, f"{_base(cfg)}/app/hec-api/v1.0/{path}", json=body, params=params,
                                 headers={"Authorization": f"Bearer {token}", "x-av-req-id": str(uuid.uuid4()),
                                          "Accept": "application/json"})
        if r.status_code == 401:
            _tokens.pop((cfg["client_id"], cfg.get("region")), None)
    try:
        data = r.json()
    except ValueError:
        data = {}
    env = data.get("responseEnvelope") or {}
    code = env.get("responseCode") or r.status_code
    if r.status_code >= 400 or (isinstance(code, int) and code >= 400):
        why = env.get("responseText") or env.get("additionalText") or r.text[:200]
        raise ProviderError(f"Check Point error {code} on {path.split('/')[0]}{': ' + why if why else ''}")
    return data


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")


def console_url(cfg: dict) -> str:
    r = cfg.get("region") or "us"
    return "https://portal.checkpoint.com" if r == "eu" else f"https://{r}.portal.checkpoint.com"


# ---------- normalizing ----------

def _verdict(sec: dict) -> str:
    cv = (sec or {}).get("combinedVerdict") or {}
    av, ap, dlp = (cv.get("av") or ""), (cv.get("ap") or ""), (cv.get("dlp") or "")
    if av and av not in ("clean", "safe"):
        return "malware"
    if ap and "phish" in ap:
        return "phishing" if ap == "phishing" else "suspected phishing"
    if ap == "spam":
        return "spam"
    if ap and ap not in ("clean", "safe"):
        return ap.replace("_", " ")
    if dlp and dlp not in ("clean", "safe"):
        return "dlp"
    return "clean"


def _reasons(sec: dict) -> list[str]:
    out = []
    for tool in ("ap", "av", "dlp", "clicktimeProtection"):
        for r in (sec or {}).get(tool) or []:
            p = r.get("payload") or {}
            for items in (p.get("reasons_by_category") or {}).values():
                out += [i.get("short_text") or i.get("full_text") for i in items if isinstance(i, dict)]
            out += [x for x in (p.get("reasons") or []) if isinstance(x, str)]
            if tool == "dlp":
                out += [f"DLP rule: {m}" for m in (p.get("matches_dlp_rules") or []) if isinstance(m, str)]
    seen, uniq = set(), []
    for r in out:
        if r and r not in seen:
            seen.add(r)
            uniq.append(r)
    return uniq


def email(entity: dict) -> dict:
    info, p = entity.get("entityInfo") or {}, entity.get("entityPayload") or {}
    sec = entity.get("entitySecurityResult") or {}
    direction = "outgoing" if p.get("isOutgoing") else "internal" if p.get("isInternal") else "incoming"
    return {
        "id": info.get("entityId") or entity.get("entityId"),
        "received": p.get("received") or info.get("entityCreated"),
        "from": p.get("fromEmail") or "", "from_name": p.get("fromName") or "",
        "reply_to": p.get("replyToEmail") or "",
        "subject": p.get("subject") or "", "recipients": p.get("recipients") or p.get("to") or [],
        "direction": direction,
        "quarantined": bool(p.get("isQuarantined")), "restored": bool(p.get("isRestored")),
        "restore_requested": bool(p.get("isRestoreRequested")), "restore_declined": bool(p.get("isRestoreDeclined")),
        "restore_request_time": p.get("restoreRequestTime"),
        "verdict": _verdict(sec), "reasons": _reasons(sec),
        "links": p.get("emailLinks") or [],
        "attachments": [a.get("name") or a.get("fileName") or "attachment" for a in (p.get("attachments") or [])
                        if isinstance(a, dict)],
        "spf": p.get("SpfResult") or "", "message_id": p.get("internetMessageId") or "",
    }


def event(e: dict) -> dict:
    try:
        sev = int(e.get("severity") or 0)
    except ValueError:
        sev = 0
    t = e.get("type") or ""
    desc = e.get("description") or ""
    m = MAILBOX.search(desc)
    mailbox = m.group(1).strip() if m else ""
    if m:
        desc = desc[:m.start()].rstrip()
    fs = FROM_SUBJECT.match(desc)
    sender, subject, what = (fs.group("sender"), fs.group("subject"), fs.group("what")) if fs else ("", "", desc)
    if not fs and not mailbox:
        for rx in USER_FIRST:
            um = rx.match(desc)
            if um:
                mailbox, what = um.group("user"), um.group("what")
                what = re.sub(r"^performed\s+", "", what)
                what = re.sub(r"^is using\s+", "Using ", what)
                what = what[0].upper() + what[1:]
                desc = what
                break
    return {"id": e.get("eventId"), "created": e.get("eventCreated"), "type": t,
            "type_label": EVENT_TYPES.get(t, t.replace("_", " ").title()), "severity": sev,
            "severity_label": SEVERITY.get(sev, ""), "state": e.get("state") or "",
            "description": desc, "mailbox": mailbox, "sender": sender, "subject": subject, "what": what, "entity_id": e.get("entityId"),
            "serious": t in SERIOUS_TYPES}


# ---------- operations used by emailsec.py ----------

async def test(cfg: dict) -> str:
    try:
        data = await call(cfg, "GET", "scopes")
    except ProviderError as e:
        # some accounts don't serve /scopes; a small event query proves the key works just as well
        try:
            await events(cfg, days=1, pages=1)
        except ProviderError:
            raise e
        return "Connected to Check Point."
    scopes = data.get("responseData") or []
    if len(scopes) > 1:
        return f"Connected, but this key can see {len(scopes)} customers. Use a key from this client's own account."
    return "Connected to Check Point."


async def events(cfg: dict, days: int = 30, pages: int = 5) -> list[dict]:
    now = datetime.now(timezone.utc)
    req = {"startDate": _iso(now - timedelta(days=days)), "endDate": _iso(now), "saas": [SAAS]}
    out = []
    for _ in range(pages):
        data = await call(cfg, "POST", "event/query", {"requestData": req})
        out += data.get("responseData") or []
        env = data.get("responseEnvelope") or {}
        if not env.get("scrollId") or len(out) >= int(env.get("recordsNumber") or 0):
            break
        req["scrollId"] = env["scrollId"]
    return sorted((event(e) for e in out), key=lambda e: e["created"] or "", reverse=True)


async def search(cfg: dict, *, days: int = 7, sender: str = "", recipient: str = "", subject: str = "",
                 show: str = "threats", pages: int = 2, message_id: str = "") -> list[dict]:
    """show: threats (anything not clean), quarantined, restore (restore requests), all."""
    now = datetime.now(timezone.utc)
    req: dict = {"entityFilter": {"saas": SAAS, "startDate": _iso(now - timedelta(days=days)), "endDate": _iso(now)}}
    ext = []
    if sender:
        ext.append({"saasAttrName": "entityPayload.fromEmail", "saasAttrOp": "contains", "saasAttrValue": sender})
    if recipient:
        ext.append({"saasAttrName": "entityPayload.recipients", "saasAttrOp": "contains", "saasAttrValue": recipient})
    if subject:
        ext.append({"saasAttrName": "entityPayload.subject", "saasAttrOp": "contains", "saasAttrValue": subject})
    if message_id:
        ext.append({"saasAttrName": "entityPayload.internetMessageId", "saasAttrOp": "is", "saasAttrValue": message_id})
    if show == "restore":
        ext.append({"saasAttrName": "entityPayload.isRestoreRequested", "saasAttrOp": "is", "saasAttrValue": "true"})
    if ext:
        req["entityExtendedFilter"] = ext
    if show == "quarantined":
        req["entityDetectionResolutionFilter"] = {"cpQuarantinedState": "all"}
    elif show == "threats":
        req["entityDetectionResolutionFilter"] = {
            "cpDetection": ["cp_phishing", "cp_ap_suspicious", "cp_malicious", "cp_av_suspicious", "cp_spam",
                            "cp_leak", "cp_malicious_url", "cp_malicious_url_click"]}
    out = []
    for _ in range(pages):
        data = await call(cfg, "POST", "search/query", {"requestData": req})
        out += data.get("responseData") or []
        env = data.get("responseEnvelope") or {}
        if not env.get("scrollId") or len(out) >= int(env.get("recordsNumber") or 0):
            break
        req["scrollId"] = env["scrollId"]
    rows = [email(e) for e in out]
    if show == "restore":
        rows = [r for r in rows if r["restore_requested"] and not r["restored"] and not r["restore_declined"]]
    return sorted(rows, key=lambda r: r["received"] or "", reverse=True)


async def get_email(cfg: dict, entity_id: str) -> dict | None:
    try:
        data = await call(cfg, "GET", f"search/entity/{entity_id}")
    except ProviderError as e:
        if " 404 " not in f"{e} ":
            raise
        # some events point at an entity the search index no longer holds; the SOAR endpoint sometimes still has it
        try:
            data = await call(cfg, "GET", f"soar/entity/{entity_id}")
        except ProviderError:
            raise ProviderError("Check Point no longer has this message (it may have been deleted, or it's past "
                                "Check Point's retention).")
    rows = data.get("responseData") or []
    rows = [r for r in rows if isinstance(r, dict) and (r.get("entityPayload") or r.get("entityInfo"))]
    return email(rows[0]) if rows else None


async def action(cfg: dict, entity_id: str, name: str, reason: str = "") -> str:
    """name: quarantine | restore | decline_restore_request. Returns Check Point's task id."""
    req = {"entityIds": [entity_id], "entityType": ENTITY_TYPE, "entityActionName": name}
    if reason:
        req["restoreDeclineReason"] = reason
    data = await call(cfg, "POST", "action/entity", {"requestData": req})
    rows = data.get("responseData") or []
    if not rows:
        raise ProviderError("Check Point didn't accept the action.")
    return str(rows[0].get("taskId") or "")


async def task(cfg: dict, task_id: str) -> dict:
    data = await call(cfg, "GET", f"task/{task_id}")
    t = data.get("responseData") or {}
    msgs = [a.get("action_message") for a in t.get("actions") or [] if a.get("action_message")]
    return {"status": t.get("status") or "unknown", "failed": t.get("failed") or 0, "message": "; ".join(msgs)}


LIST_TYPES = {"allow": "whitelist", "block": "blacklist", "spam_allow": "spam_whitelist"}


async def list_exceptions(cfg: dict, kind: str) -> list[dict]:
    data = await call(cfg, "GET", f"exceptions/{LIST_TYPES[kind]}")
    out = []
    for x in data.get("responseData") or []:
        what = x.get("senderEmail") or x.get("senderDomain") or x.get("senderIp") or x.get("subject") or \
            x.get("senderName") or x.get("attachmentMd5") or x.get("recipient") or "(other rule)"
        field = "Sender" if x.get("senderEmail") else "Domain" if x.get("senderDomain") else \
            "IP" if x.get("senderIp") else "Subject" if x.get("subject") else "Rule"
        out.append({"id": x.get("entityId"), "what": what, "field": field, "comment": x.get("comment") or "",
                    "added_by": x.get("addedBy") or "", "updated": x.get("updateTime") or ""})
    return out


async def add_exception(cfg: dict, kind: str, value: str, comment: str) -> None:
    req = {"comment": comment}
    if "@" in value:
        req.update(senderEmail=value, senderEmailMatching="exact")
    else:
        req.update(senderDomain=value, senderDomainMatching="ends_with")
    await call(cfg, "POST", f"exceptions/{LIST_TYPES[kind]}", {"requestData": req})


async def delete_exception(cfg: dict, kind: str, exc_id: str) -> None:
    await call(cfg, "POST", f"exceptions/{LIST_TYPES[kind]}/delete/{exc_id}")
