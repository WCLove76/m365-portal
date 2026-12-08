"""Portal sign-in: you and your tech sign in with your own Microsoft accounts (MFA via your tenant)."""
from functools import lru_cache

import time

import msal
from fastapi import Request

from . import db
from .config import get_settings
from .credentials import client_credential


class LoginRequired(Exception):
    pass


class ReauthRequired(Exception):
    """A dangerous action needs a fresh Microsoft sign-in."""


@lru_cache
def _app() -> msal.ConfidentialClientApplication:
    s = get_settings()
    return msal.ConfidentialClientApplication(
        s.client_id,
        authority=f"https://login.microsoftonline.com/{s.home_tenant_id}",
        client_credential=client_credential(),
    )


def start_login(request: Request, reauth: bool = False) -> str:
    kw = {}
    user = request.session.get("user")
    if reauth and user:
        # prompt=login makes Microsoft ask for the credentials (and MFA, per your tenant's policy) again
        kw = {"prompt": "login", "login_hint": user["upn"]}
        request.session["reauth"] = True
    else:
        request.session.pop("reauth", None)
    flow = _app().initiate_auth_code_flow(["User.Read"], redirect_uri=get_settings().redirect_uri, **kw)
    request.session["auth_flow"] = flow
    return flow["auth_uri"]


def finish_login(request: Request) -> str | None:
    """Complete sign-in. Returns an error message, or None on success."""
    flow = request.session.pop("auth_flow", None)
    if not flow:
        return "Sign-in session expired. Please try again."
    result = _app().acquire_token_by_auth_code_flow(flow, dict(request.query_params))
    if "error" in result:
        return result.get("error_description", result["error"])
    claims = result.get("id_token_claims", {})
    upn = (claims.get("preferred_username") or "").lower()
    if claims.get("tid") != get_settings().home_tenant_id:
        return "This account is not from the MSP tenant."
    if not role_for(upn):
        return f"{upn} hasn't been added to the portal. Ask an admin to add you under Portal users."
    now = int(time.time())
    current = request.session.get("user")
    if request.session.pop("reauth", None) and current:
        if current["upn"] != upn:
            request.session.clear()
            return "You confirmed with a different account, so you've been signed out."
        request.session["authed"] = now
        request.session["seen"] = now
        return None
    request.session.clear()  # fresh session on sign-in
    request.session["user"] = {"upn": upn, "name": claims.get("name", upn)}
    request.session["started"] = request.session["authed"] = request.session["seen"] = now
    return None


def session_epoch(upn: str) -> float:
    """Sessions started before this time are void ("Sign out everywhere")."""
    return float(db.kv_get(f"session_epoch:{upn.lower()}") or 0)


def end_all_sessions(upn: str):
    db.kv_set(f"session_epoch:{upn.lower()}", str(int(time.time())))


class AdminRequired(Exception):
    pass


def role_for(upn: str) -> str | None:
    """Admins listed in ALLOWED_USERS (server settings) always win; everyone else comes from Portal users."""
    if upn.lower() in get_settings().allowed_user_set:
        return "admin"
    return db.get_portal_role(upn)


def current_user(request: Request) -> dict:
    user = request.session.get("user")
    if not user:
        raise LoginRequired()
    s = get_settings()
    now = int(time.time())
    started = request.session.get("started", 0)
    if (now - request.session.get("seen", 0) > s.idle_minutes * 60
            or now - started > s.session_hours * 3600
            or started < session_epoch(user["upn"])):
        request.session.clear()
        raise LoginRequired()
    request.session["seen"] = now
    role = role_for(user["upn"])  # checked every request, so removing someone takes effect immediately
    if not role:
        request.session.clear()
        raise LoginRequired()
    return {**user, "role": role, "is_admin": role == "admin"}


def recent_auth(request: Request) -> dict:
    """For dangerous actions: the Microsoft sign-in must be recent, otherwise confirm it first."""
    user = current_user(request)
    if time.time() - request.session.get("authed", 0) > get_settings().reauth_minutes * 60:
        raise ReauthRequired()
    return user


def recent_admin(request: Request) -> dict:
    user = recent_auth(request)
    if not user["is_admin"]:
        raise AdminRequired()
    return user


def require_admin(request: Request) -> dict:
    user = current_user(request)
    if not user["is_admin"]:
        raise AdminRequired()
    return user
