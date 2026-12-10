"""Cases: keep what was found while researching a message (timelines, who-else-got-it results), notes, and a
client-facing incident summary that prints to PDF.

What gets saved is a snapshot the research pages stored server-side (kv research:snap:{pk}:{token}); the form only
carries the token, so a case can't be filled with made-up results.
"""
import hashlib
import json
import re
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import RedirectResponse

from . import auth, db
from .config import get_settings
from .web import connected_tenant, flash, render

router = APIRouter(prefix="/tenants/{pk}")
TOKEN = re.compile(r"^[a-f0-9]{16}$")
MAX_ITEMS, MAX_NOTES = 50, 300


def _snap_key(pk: int, token: str) -> str:
    return f"research:snap:{pk}:{token}"


def store_snapshot(pk: int, kind: str, ident: str, data: dict) -> str:
    """Called by the research pages; returns the token a "Save to case" form posts back."""
    token = hashlib.sha256(f"{kind}:{ident}".encode()).hexdigest()[:16]
    db.kv_set(_snap_key(pk, token), json.dumps({"kind": kind, **data,
                                                "captured": datetime.now(timezone.utc).isoformat(timespec="seconds")},
                                               default=str))
    return token


def _load_snapshot(pk: int, token: str) -> dict:
    if not TOKEN.match(token or ""):
        raise HTTPException(400, "Invalid snapshot")
    raw = db.kv_get(_snap_key(pk, token))
    if not raw:
        raise HTTPException(400, "That result has expired. Open the message again, then save it.")
    return json.loads(raw)


def open_cases(pk: int) -> list[dict]:
    return [c for c in db.case_list(pk) if c["status"] == "open"]


def _case(pk: int, cid: int) -> dict:
    c = db.case_get(pk, cid)
    if not c:
        raise HTTPException(404, "Case not found")
    c["data"].setdefault("items", [])
    c["data"].setdefault("notes", [])
    return c


def _audit(user, tenant, action, case, detail=""):
    db.audit(user["upn"], f"case.{action}", "ok", tenant=tenant["domain"], target=f"case {case['id']}",
             detail=(case["title"] + (f" — {detail}" if detail else ""))[:500])


@router.get("/cases")
async def list_page(request: Request, pk: int, user=Depends(auth.current_user)):
    tenant = connected_tenant(pk, user)
    return render(request, "cases.html", tenant=tenant, cases=db.case_list(pk))


@router.post("/cases")
async def create(request: Request, pk: int, title: str = Form(""), snap: str = Form(""), case_id: str = Form(""),
                 user=Depends(auth.current_user)):
    tenant = connected_tenant(pk, user)
    item = _load_snapshot(pk, snap) if snap else None
    if case_id and case_id != "new":   # "Save to case" picked an existing case
        return await add_item(request, pk, int(case_id), snap=snap, user=user)
    title = (title.strip() or (f"{item.get('subject') or item.get('label') or 'Message'}" if item else ""))[:200]
    if not title:
        flash(request, "Give the case a title.", "error")
        return RedirectResponse(f"/tenants/{pk}/cases", status_code=303)
    data = {"items": [item] if item else [], "notes": [], "client_summary": "", "client_actions": "",
            "client_next": ""}
    cid = db.case_create(pk, title, user["upn"], data)
    _audit(user, tenant, "create", {"id": cid, "title": title})
    return RedirectResponse(f"/tenants/{pk}/cases/{cid}", status_code=303)


@router.get("/cases/{cid}")
async def case_page(request: Request, pk: int, cid: int, user=Depends(auth.current_user)):
    tenant = connected_tenant(pk, user)
    return render(request, "case.html", tenant=tenant, case=_case(pk, cid))


@router.post("/cases/{cid}/add")
async def add_item(request: Request, pk: int, cid: int, snap: str = Form(...), user=Depends(auth.current_user)):
    tenant = connected_tenant(pk, user)
    case = _case(pk, cid)
    item = _load_snapshot(pk, snap)
    items = case["data"]["items"]
    if len(items) >= MAX_ITEMS:
        flash(request, f"A case holds up to {MAX_ITEMS} saved results.", "error")
    else:
        items.append(item)
        db.case_save(pk, cid, data=case["data"])
        _audit(user, tenant, "add", case, item.get("subject") or item.get("label") or "")
        flash(request, "Saved to the case.")
    return RedirectResponse(f"/tenants/{pk}/cases/{cid}", status_code=303)


@router.post("/cases/{cid}/note")
async def add_note(request: Request, pk: int, cid: int, text: str = Form(...), client: str = Form(""),
                   user=Depends(auth.current_user)):
    tenant = connected_tenant(pk, user)
    case = _case(pk, cid)
    text = text.strip()[:4000]
    if text and len(case["data"]["notes"]) < MAX_NOTES:
        case["data"]["notes"].append({"at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                                      "by": user["upn"], "text": text, "client": bool(client)})
        db.case_save(pk, cid, data=case["data"])
        _audit(user, tenant, "note", case)
    return RedirectResponse(f"/tenants/{pk}/cases/{cid}#notes", status_code=303)


@router.post("/cases/{cid}/edit")
async def edit(request: Request, pk: int, cid: int, title: str = Form(...), client_summary: str = Form(""),
               client_actions: str = Form(""), client_next: str = Form(""), user=Depends(auth.current_user)):
    tenant = connected_tenant(pk, user)
    case = _case(pk, cid)
    d = case["data"]
    d["client_summary"], d["client_actions"], d["client_next"] = (x.strip()[:6000] for x in
                                                                    (client_summary, client_actions, client_next))
    db.case_save(pk, cid, data=d, title=title.strip()[:200] or case["title"])
    _audit(user, tenant, "edit", case)
    flash(request, "Saved.")
    return RedirectResponse(f"/tenants/{pk}/cases/{cid}#client", status_code=303)


@router.post("/cases/{cid}/item/{idx}/remove")
async def remove_item(request: Request, pk: int, cid: int, idx: int, user=Depends(auth.current_user)):
    tenant = connected_tenant(pk, user)
    case = _case(pk, cid)
    items = case["data"]["items"]
    if 0 <= idx < len(items):
        gone = items.pop(idx)
        db.case_save(pk, cid, data=case["data"])
        _audit(user, tenant, "remove_item", case, gone.get("subject") or gone.get("label") or "")
    return RedirectResponse(f"/tenants/{pk}/cases/{cid}", status_code=303)


@router.post("/cases/{cid}/status")
async def set_status(request: Request, pk: int, cid: int, status: str = Form(...), user=Depends(auth.current_user)):
    tenant = connected_tenant(pk, user)
    case = _case(pk, cid)
    if status not in ("open", "closed"):
        raise HTTPException(400, "Invalid status")
    db.case_save(pk, cid, status=status)
    _audit(user, tenant, "close" if status == "closed" else "reopen", case)
    return RedirectResponse(f"/tenants/{pk}/cases/{cid}", status_code=303)


@router.post("/cases/{cid}/delete")
async def delete(request: Request, pk: int, cid: int, user=Depends(auth.recent_admin)):
    tenant = connected_tenant(pk, user)
    case = _case(pk, cid)
    with db.connect() as c:
        c.execute("DELETE FROM cases WHERE id = ? AND tenant_pk = ?", (cid, pk))
    _audit(user, tenant, "delete", case)
    flash(request, "Case deleted.")
    return RedirectResponse(f"/tenants/{pk}/cases", status_code=303)


@router.get("/cases/{cid}/summary")
async def summary(request: Request, pk: int, cid: int, user=Depends(auth.current_user)):
    tenant = connected_tenant(pk, user)
    case = _case(pk, cid)
    s = get_settings()
    _audit(user, tenant, "summary", case)
    return render(request, "case_summary.html", tenant=tenant, case=case, msp_name=s.msp_name,
                  msp_contact=s.msp_contact)
